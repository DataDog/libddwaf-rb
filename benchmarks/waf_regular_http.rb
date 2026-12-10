# frozen_string_literal: true

require_relative "benchmarks_helper"

builder, handle = BenchmarksHelper.build_handle

begin
  BenchmarksHelper.run_scenario(__FILE__, "regular http") do
    ctx = handle.build_context
    ctx.eval(BenchmarksHelper::REGULAR_HTTP_REQUEST, BenchmarksHelper::DEFAULT_TIMEOUT_US)
    ctx.finalize!
  end
ensure
  handle.finalize!
  builder.finalize!
end
