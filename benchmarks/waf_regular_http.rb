# frozen_string_literal: true

require_relative "benchmarks_helper"

builder, handle = BenchmarksHelper.build_handle

begin
  BenchmarksHelper.run_scenario(__FILE__, "regular http") do
    ctx = handle.build_context
    BenchmarksHelper.run_http_request(ctx, BenchmarksHelper::REGULAR_RACK_REQUEST, BenchmarksHelper::REGULAR_RAILS_ACTION)
    BenchmarksHelper.run_http_response(ctx)
    ctx.finalize!
  end
ensure
  handle.finalize!
  builder.finalize!
end
