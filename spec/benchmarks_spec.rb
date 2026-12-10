# frozen_string_literal: true

require "spec_helper"
require "open3"
require "rbconfig"

RSpec.describe "Benchmarks" do
  let(:lib_dir) { File.expand_path("../lib", __dir__) }

  Dir[File.expand_path("../benchmarks/*.rb", __dir__)].sort.each do |benchmark_path|
    describe File.basename(benchmark_path) do
      it "runs without raising errors" do
        stdout, stderr, status = Open3.capture3(
          {"VALIDATE_BENCHMARK" => "true"},
          RbConfig.ruby,
          "-I#{lib_dir}",
          benchmark_path,
        )

        expect(status).to be_success, "#{stdout}\n#{stderr}"
      end
    end
  end
end
