# frozen_string_literal: true

require "benchmark/ips"
require "json"
require "libddwaf"

VALIDATE_BENCHMARK_MODE = ENV["VALIDATE_BENCHMARK"] == "true"

WAF = Datadog::AppSec::WAF

ruleset_path = ARGV[0] || File.expand_path("../spec/fixtures/valid_config.json", __dir__)
builder = WAF::HandleBuilder.new
builder.add_or_update_config(JSON.parse(File.read(ruleset_path)), path: "benchmark")
handle = builder.build_handle

req_data = {
  "server.request.method" => "GET",
  "server.request.uri.raw" => "/api/v1/users/1",
  "server.request.query" => {"id" => "1"},
  "server.request.headers.no_cookies" => {"host" => "example.com", "user-agent" => "bench"},
}
heavy_body = (1..40).map do |i|
  ["field_#{i}", "select * from users where id=#{i} and name='#{"a" * 200}' union all #{i}"]
end.to_h
heavy_req = req_data.merge("server.request.body" => heavy_body)
sql_data = {
  "server.db.statement" => "SELECT * FROM users WHERE id = 1 LIMIT 1",
  "server.db.system" => "mysql",
}

def with_cpu_contention(threads:)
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

benchmark_time = VALIDATE_BENCHMARK_MODE ? {time: 0.01, warmup: 0} : {time: 5, warmup: 1}

shared_ctx = handle.build_context
shared_ctx.eval(req_data, 5_000)

with_cpu_contention(threads: VALIDATE_BENCHMARK_MODE ? 1 : 4) do
  Benchmark.ips do |x|
    x.config(**benchmark_time)

    x.report("subcontext eval under GVL contention") do
      shared_ctx.build_subcontext { |sub| sub.eval(sql_data, 5_000) }
    end

    x.report("context eval heavy payload under GVL contention") do
      ctx = handle.build_context
      ctx.eval(heavy_req, 5_000)
      ctx.finalize!
    end

    x.save!("#{File.basename(__FILE__, ".rb")}-results.json") unless VALIDATE_BENCHMARK_MODE
  end
end

shared_ctx.finalize!
handle.finalize!
builder.finalize!
