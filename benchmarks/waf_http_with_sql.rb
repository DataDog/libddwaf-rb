# frozen_string_literal: true

require_relative "benchmarks_helper"

builder, handle = BenchmarksHelper.build_handle

begin
  BenchmarksHelper.run_scenario(__FILE__, "http + 10 sql") do |check_timeout|
    ctx = handle.build_context
    BenchmarksHelper.run_http_request(ctx, BenchmarksHelper::REGULAR_RACK_REQUEST, BenchmarksHelper::REGULAR_RAILS_ACTION, check_timeout: check_timeout)
    BenchmarksHelper.run_sql_checks(ctx, 10, check_timeout: check_timeout)
    BenchmarksHelper.run_http_response(ctx, check_timeout: check_timeout)
    ctx.finalize!
  end
ensure
  handle.finalize!
  builder.finalize!
end
