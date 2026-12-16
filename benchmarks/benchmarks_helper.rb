# frozen_string_literal: true

require "benchmark/ips"
require "json"
require "libddwaf"

module BenchmarksHelper
  VALIDATE_MODE = ENV["VALIDATE_BENCHMARK"] == "true"
  RULESET_PATH = File.expand_path("fixtures/ruleset.json", __dir__)
  DEFAULT_TIMEOUT_US = 5_000
  VALIDATE_BENCHMARK_CONFIG = {time: 0.01, warmup: 0}.freeze
  SINGLE_THREAD_BENCHMARK_CONFIG = {time: 5, warmup: 1}.freeze
  CONCURRENT_BENCHMARK_CONFIG = {time: 10, warmup: 2}.freeze
  CONCURRENT_WORKERS = 4

  REALISTIC_HEADERS = {
    "host" => "api.example.com",
    "user-agent" => "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "accept" => "application/json, text/plain, */*",
    "accept-encoding" => "gzip, deflate, br",
    "accept-language" => "en-US,en;q=0.9",
    "content-type" => "application/json; charset=utf-8",
    "origin" => "https://app.example.com",
    "referer" => "https://app.example.com/orders",
    "x-request-id" => "req-0123456789abcdef0123456789abcdef",
    "x-forwarded-for" => "203.0.113.42, 10.0.1.12",
    "x-forwarded-proto" => "https",
    "x-forwarded-host" => "api.example.com",
    "x-csrf-token" => "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9dE",
    "authorization" => "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzQyIn0.signature",
    "sec-fetch-mode" => "cors",
    "sec-fetch-site" => "same-site",
  }.freeze

  REALISTIC_COOKIES = {
    "_app_session" => "dGhpcyBpcyBhIHJlYWxpc3RpYyBlbmNyeXB0ZWQgcmFpbHMgc2Vzc2lvbiBjb29raWU=--a1b2c3d4e5f60718293a4b5c6d7e8f90--1234567890abcdef1234567890abcdef",
    "_dd_s" => "rum=0&expire=1797340000000",
  }.freeze

  REGULAR_RACK_REQUEST = {
    "server.request.method" => "POST",
    "server.request.uri.raw" => "/api/v1/orders/42?page=2&sort=created_at",
    "server.request.query" => {"page" => "2", "sort" => "created_at"},
    "server.request.headers.no_cookies" => REALISTIC_HEADERS,
    "server.request.cookies" => REALISTIC_COOKIES,
    "http.client_ip" => "203.0.113.42",
  }.freeze

  REGULAR_BODY = {
    "customer_id" => "cust_42",
    "currency" => "USD",
    "items" => [{"sku" => "ITEM-100", "qty" => 2}, {"sku" => "ITEM-205", "qty" => 1}],
  }.freeze

  REGULAR_RAILS_ACTION = {
    "server.request.path_params" => {"controller" => "api/v1/orders", "action" => "update", "id" => "42"},
    "server.request.body.byte_length" => JSON.generate(REGULAR_BODY).bytesize,
    "server.request.body" => REGULAR_BODY,
  }.freeze

  HEAVY_BODY = (1..40).map do |i|
    ["field_#{i}", "select * from users where id=#{i} and name='#{"a" * 200}' union all #{i}"]
  end.to_h.freeze

  HEAVY_RAILS_ACTION = {
    "server.request.path_params" => {"controller" => "api/v1/orders", "action" => "update", "id" => "42"},
    "server.request.body.byte_length" => JSON.generate(HEAVY_BODY).bytesize,
    "server.request.body" => HEAVY_BODY,
  }.freeze

  GRAPHQL_RACK_REQUEST = {
    "server.request.method" => "POST",
    "server.request.uri.raw" => "/api/graphql",
    "server.request.headers.no_cookies" => REALISTIC_HEADERS.merge("user-agent" => "apollo-client/3.8"),
    "server.request.cookies" => REALISTIC_COOKIES,
    "http.client_ip" => "203.0.113.42",
  }.freeze

  GRAPHQL_BODY = {
    "operationName" => "GetProjectPipelines",
    "variables" => {"fullPath" => "org/project", "first" => 20, "status" => "SUCCESS"},
    "query" => "query GetProjectPipelines($fullPath: ID!, $first: Int, $status: PipelineStatusEnum) { project(fullPath: $fullPath) { id name pipelines(first: $first, status: $status) { nodes { id iid status duration createdAt jobs { nodes { id name stage { name } } } } } } }",
  }.freeze

  GRAPHQL_RAILS_ACTION = {
    "server.request.path_params" => {"controller" => "graphql", "action" => "execute"},
    "server.request.body.byte_length" => JSON.generate(GRAPHQL_BODY).bytesize,
    "server.request.body" => GRAPHQL_BODY,
  }.freeze

  GRAPHQL_RESOLVERS = {
    "graphql.server.all_resolvers" => {
      "project" => [{"fullPath" => "org/project"}],
      "pipelines" => [{"first" => 20, "status" => "SUCCESS"}],
    },
  }.freeze

  RESPONSE_BODY = {
    "order" => {"id" => 42, "status" => "confirmed", "currency" => "USD", "total_cents" => 12_500},
  }.freeze

  RAILS_RESPONSE_BODY = {
    "server.response.body.byte_length" => JSON.generate(RESPONSE_BODY).bytesize,
    "server.response.body" => RESPONSE_BODY,
  }.freeze

  RACK_RESPONSE = {
    "server.response.status" => "200",
    "server.response.headers.no_cookies" => {
      "content-type" => "application/json; charset=utf-8",
      "cache-control" => "max-age=0, private, must-revalidate",
      "x-request-id" => "req-0123456789abcdef0123456789abcdef",
      "x-runtime" => "0.014201",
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
    config_result = builder.add_or_update_config(JSON.parse(File.read(ruleset_path)), path: "benchmark")
    raise "Failed to load ruleset: #{config_result.diagnostics.inspect}" unless config_result.success?

    handle = builder.build_handle
    raise "Failed to build WAF handle" unless handle

    [builder, handle]
  end

  def self.eval_checked(target, data)
    result = target.eval(data, DEFAULT_TIMEOUT_US)
    status = result.status
    unless status == :ok || status == :match
      raise "WAF eval failed: status=#{status.inspect} status_code=#{result.status_code.inspect}"
    end
    raise "WAF eval timed out" if result.timeout?

    result
  end

  def self.benchmark_config(concurrent: false)
    return VALIDATE_BENCHMARK_CONFIG if VALIDATE_MODE

    concurrent ? CONCURRENT_BENCHMARK_CONFIG : SINGLE_THREAD_BENCHMARK_CONFIG
  end

  def self.results_path(file, variant)
    "#{File.basename(file, ".rb")}-#{variant}-results.json"
  end

  IO_PAYLOAD = ("x" * 256).freeze

  def self.with_worker_pool(work, size: CONCURRENT_WORKERS)
    jobs = Queue.new
    done = Queue.new
    pipes = size.times.map { IO.pipe }
    workers = pipes.map do |reader, writer|
      Thread.new do
        loop do
          msg = jobs.pop
          break if msg == :stop

          error = nil
          begin
            work.call
            writer.write(IO_PAYLOAD)
            reader.read(IO_PAYLOAD.bytesize)
            JSON.parse(JSON.generate(RESPONSE_BODY))
          rescue => e
            error = e
          end
          done << error
        end
      end
    end

    run_batch = proc do
      size.times { jobs << :run }
      first_error = nil
      size.times do
        err = done.pop
        first_error ||= err
      end
      raise first_error if first_error
    end

    yield run_batch
  ensure
    size.times { jobs << :stop }
    workers&.each(&:join)
    pipes&.each do |reader, writer|
      reader.close unless reader.closed?
      writer.close unless writer.closed?
    end
  end

  def self.run_scenario(file, label, &block)
    Benchmark.ips do |x|
      x.config(**benchmark_config)
      x.report("#{label} - single thread", &block)
      x.save!(results_path(file, "single")) unless VALIDATE_MODE
    end

    GC.start

    with_worker_pool(block) do |run_batch|
      Benchmark.ips do |x|
        x.config(**benchmark_config(concurrent: true))
        x.report("#{label} - #{CONCURRENT_WORKERS} threads", &run_batch)
        x.save!(results_path(file, "concurrent")) unless VALIDATE_MODE
      end
    end
  end

  def self.run_http_request(context, rack_request, rails_action)
    eval_checked(context, rack_request)
    eval_checked(context, rails_action)
  end

  def self.run_http_response(context)
    eval_checked(context, RAILS_RESPONSE_BODY)
    eval_checked(context, RACK_RESPONSE)
  end

  def self.run_sql_checks(context, count)
    count.times do |i|
      sql = SQL_QUERIES[i % SQL_QUERIES.length]
      context.build_subcontext do |subcontext|
        eval_checked(
          subcontext,
          {"server.db.statement" => sql, "server.db.system" => "postgresql"},
        )
      end
    end
  end
end
