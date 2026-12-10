# frozen_string_literal: true

require_relative "benchmarks_helper"

builder, handle = BenchmarksHelper.build_handle

begin
  BenchmarksHelper.run_scenario(__FILE__, "graphql + 50 sql") do
    ctx = handle.build_context
    ctx.eval(BenchmarksHelper::GRAPHQL_HTTP_REQUEST, BenchmarksHelper::DEFAULT_TIMEOUT_US)
    BenchmarksHelper.run_sql_checks(ctx, 50)
    ctx.finalize!
  end
ensure
  handle.finalize!
  builder.finalize!
end
