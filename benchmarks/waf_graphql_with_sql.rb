# frozen_string_literal: true

require_relative "benchmarks_helper"

builder, handle = BenchmarksHelper.build_handle

begin
  BenchmarksHelper.run_scenario(__FILE__, "graphql + 50 sql") do
    ctx = handle.build_context
    BenchmarksHelper.run_http_request(ctx, BenchmarksHelper::GRAPHQL_RACK_REQUEST, BenchmarksHelper::GRAPHQL_RAILS_ACTION)
    BenchmarksHelper.eval_checked(ctx, BenchmarksHelper::GRAPHQL_RESOLVERS)
    BenchmarksHelper.run_sql_checks(ctx, 50)
    BenchmarksHelper.run_http_response(ctx)
    ctx.finalize!
  end
ensure
  handle.finalize!
  builder.finalize!
end
