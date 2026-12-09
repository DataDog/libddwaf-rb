# frozen_string_literal: true

require "json"
require "libddwaf"

WAF = Datadog::AppSec::WAF

ruleset_path = ARGV[0] || File.expand_path("../spec/fixtures/valid_config.json", __dir__)
builder = WAF::HandleBuilder.new
builder.add_or_update_config(JSON.parse(File.read(ruleset_path)), path: "benchmark")
handle = builder.build_handle

small_req = {
  "server.request.method" => "GET",
  "server.request.uri.raw" => "/api/v1/users/1",
  "server.request.headers.no_cookies" => {"host" => "example.com", "user-agent" => "bench"},
}
heavy_body = (1..40).to_h do |i|
  ["field_#{i}", "select * from users where id=#{i} and name='#{"a" * 200}' union all #{i}"]
end
heavy_req = small_req.merge("server.request.body" => heavy_body)
sql_data = {
  "server.db.statement" => "SELECT * FROM users WHERE id = 1 LIMIT 1",
  "server.db.system" => "postgresql",
}

def burn_cpu_ms(ms)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + (ms / 1000.0)
  x = 0
  while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
    500.times { |i| x = (x + i) & 0xffff }
  end
  x
end

def percentile(values, ratio)
  sorted = values.sort
  sorted[((sorted.size - 1) * ratio).round]
end

def run_scenario(name, handle, small_req, heavy_req, sql_data, threads:, duration_s:, cpu_ms:, io_ms:, heavy_ratio:, rasp_count:)
  stop = false
  latencies = []
  waf_ext = []
  rasp_ext = []
  timeouts = 0
  mutex = Mutex.new

  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  workers = threads.times.map do |tid|
    Thread.new do
      local_lat = []
      local_waf = []
      local_rasp = []
      local_timeouts = 0
      iter = 0
      until stop
        iter += 1
        r0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        ctx = handle.build_context
        req = ((iter + tid) % 10 < (heavy_ratio * 10)) ? heavy_req : small_req

        w0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        res = ctx.eval(req, 5_000)
        w1 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        local_timeouts += 1 if res.timeout?
        local_waf << ((w1 - w0) * 1000.0)

        burn_cpu_ms(cpu_ms) if cpu_ms > 0
        sleep(io_ms / 1000.0) if io_ms > 0

        rasp_sum = 0.0
        rasp_count.times do
          s0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          rres = ctx.build_subcontext { |sub| sub.eval(sql_data, 5_000) }
          s1 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          local_timeouts += 1 if rres.timeout?
          rasp_sum += (s1 - s0) * 1000.0
        end
        local_rasp << rasp_sum if rasp_count > 0

        ctx.finalize!
        r1 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        local_lat << ((r1 - r0) * 1000.0)
      end

      mutex.synchronize do
        latencies.concat(local_lat)
        waf_ext.concat(local_waf)
        rasp_ext.concat(local_rasp)
        timeouts += local_timeouts
      end
    end
  end

  sleep(duration_s)
  stop = true
  workers.each(&:join)

  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  rps = latencies.size / elapsed
  printf(
    "%-30s | req/s=%6.1f | req p50=%6.1f p95=%6.1f ms | waf p95=%5.1f ms | rasp p95=%5.1f ms | to=%d\n",
    name,
    rps,
    percentile(latencies, 0.50),
    percentile(latencies, 0.95),
    percentile(waf_ext, 0.95),
    rasp_ext.empty? ? 0.0 : percentile(rasp_ext, 0.95),
    timeouts,
  )
end

run_scenario("Mixed Puma (CPU+IO+WAF+RASP)", handle, small_req, heavy_req, sql_data,
  threads: 5, duration_s: 3.0, cpu_ms: 10, io_ms: 5, heavy_ratio: 0.2, rasp_count: 10)
run_scenario("CPU-heavy Puma + RASP", handle, small_req, heavy_req, sql_data,
  threads: 5, duration_s: 3.0, cpu_ms: 25, io_ms: 0, heavy_ratio: 0.1, rasp_count: 14)
run_scenario("100% Heavy WAF + Ruby CPU", handle, small_req, heavy_req, sql_data,
  threads: 5, duration_s: 3.0, cpu_ms: 5, io_ms: 0, heavy_ratio: 1.0, rasp_count: 0)

handle.finalize!
builder.finalize!
