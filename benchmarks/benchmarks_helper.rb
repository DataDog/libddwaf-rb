# frozen_string_literal: true

require "benchmark/ips"
require "json"
require "libddwaf"

module BenchmarksHelper
  VALIDATE_MODE = ENV["VALIDATE_BENCHMARK"] == "true"
  RULESET_PATH = File.expand_path("fixtures/ruleset.json", __dir__)
  DEFAULT_TIMEOUT_US = 5_000

  REGULAR_HTTP_REQUEST = {
    "server.request.method" => "POST",
    "server.request.uri.raw" => "/api/v1/orders?page=2&sort=created_at",
    "server.request.query" => {"page" => "2", "sort" => "created_at"},
    "server.request.headers.no_cookies" => {
      "host" => "api.example.com",
      "user-agent" => "Mozilla/5.0",
      "content-type" => "application/json",
      "accept" => "application/json",
      "x-request-id" => "req-0123456789abcdef",
    },
    "server.request.cookies" => {"session_id" => "s9876543210fedcba"},
    "server.request.body" => {
      "customer_id" => "cust_42",
      "currency" => "USD",
      "items" => [{"sku" => "ITEM-100", "qty" => 2}, {"sku" => "ITEM-205", "qty" => 1}],
    },
  }.freeze

  HEAVY_HTTP_REQUEST = REGULAR_HTTP_REQUEST.merge(
    "server.request.body" => (1..40).map do |i|
      ["field_#{i}", "select * from users where id=#{i} and name='#{"a" * 200}' union all #{i}"]
    end.to_h,
  ).freeze

  GRAPHQL_HTTP_REQUEST = {
    "server.request.method" => "POST",
    "server.request.uri.raw" => "/api/graphql",
    "server.request.headers.no_cookies" => {
      "host" => "api.example.com",
      "user-agent" => "apollo-client/3.8",
      "content-type" => "application/json",
      "accept" => "application/json",
    },
    "server.request.body" => {
      "operationName" => "GetProjectPipelines",
      "variables" => {"fullPath" => "org/project", "first" => 20, "status" => "SUCCESS"},
      "query" => "query GetProjectPipelines($fullPath: ID!, $first: Int, $status: PipelineStatusEnum) { project(fullPath: $fullPath) { id name pipelines(first: $first, status: $status) { nodes { id iid status duration createdAt jobs { nodes { id name stage { name } } } } } } }",
    },
  }.freeze

  SQL_QUERIES = [
    "SELECT * FROM tokens WHERE token = 'tok_abc123' LIMIT 1",
    "SELECT id, email, name, state FROM users WHERE id = 42 LIMIT 1",
    "SELECT * FROM routes WHERE source_type = 'Project' AND path = 'org/project' LIMIT 1",
    "SELECT id, name, path, namespace_id, visibility_level FROM projects WHERE id = 101 LIMIT 1",
    "SELECT MAX(access_level), user_id FROM authorizations WHERE project_id = 101 AND user_id = 42 GROUP BY user_id",
    "SELECT * FROM features WHERE project_id = 101 LIMIT 1",
    "SELECT id, status, ref, sha, created_at FROM pipelines WHERE project_id = 101 ORDER BY id DESC LIMIT 20",
    "SELECT id, name, status, stage_id FROM builds WHERE pipeline_id = 555 AND type = 'Build' LIMIT 50",
    "SELECT id, name, position FROM stages WHERE pipeline_id = 555 ORDER BY position ASC",
    "UPDATE users SET last_activity_on = '2026-12-10' WHERE id = 42",
  ].freeze

  def self.build_handle(ruleset_path = ARGV[0] || RULESET_PATH)
    builder = Datadog::AppSec::WAF::HandleBuilder.new
    builder.add_or_update_config(JSON.parse(File.read(ruleset_path)), path: "benchmark")
    [builder, builder.build_handle]
  end

  def self.benchmark_config
    VALIDATE_MODE ? {time: 0.01, warmup: 0} : {time: 5, warmup: 1}
  end

  def self.contention_threads
    VALIDATE_MODE ? 1 : 4
  end

  def self.results_path(file, variant)
    "#{File.basename(file, ".rb")}-#{variant}-results.json"
  end

  def self.with_cpu_contention(threads: contention_threads)
    stop = false
    workers = threads.times.map do
      Thread.new do
        x = 0
        until stop
          10_000.times { |i| x = (x + i) & 0xffff }
        end
        x
      end
    end
    sleep(0.02)
    yield
  ensure
    stop = true
    workers&.each(&:join)
  end

  def self.run_scenario(file, label, &block)
    Benchmark.ips do |x|
      x.config(**benchmark_config)
      x.report("#{label} - single thread", &block)
      x.save!(results_path(file, "single")) unless VALIDATE_MODE
    end

    with_cpu_contention do
      Benchmark.ips do |x|
        x.config(**benchmark_config)
        x.report("#{label} - GVL contention", &block)
        x.save!(results_path(file, "gvl")) unless VALIDATE_MODE
      end
    end
  end

  def self.run_sql_checks(context, count)
    count.times do |i|
      sql = SQL_QUERIES[i % SQL_QUERIES.length]
      context.build_subcontext do |subcontext|
        subcontext.eval(
          {"server.db.statement" => sql, "server.db.system" => "postgresql"},
          DEFAULT_TIMEOUT_US,
        )
      end
    end
  end
end
