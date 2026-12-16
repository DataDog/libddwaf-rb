# frozen_string_literal: true

require "spec_helper"
require "open3"
require "rbconfig"
require "yaml"

RSpec.describe "Benchmarks" do
  let(:lib_dir) { File.expand_path("../lib", __dir__) }

  Dir[File.expand_path("../benchmarks/waf_*.rb", __dir__)].sort.each do |benchmark_path|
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

  it "registers all waf benchmarks in benchmarks/execution.yml" do
    content = File.read(File.expand_path("../benchmarks/execution.yml", __dir__))
    execution = YAML.respond_to?(:unsafe_load) ? YAML.unsafe_load(content) : YAML.load(content)
    registered = execution.dig(".execution", "variables", "BENCHMARKS_waf").split
    files = Dir[File.expand_path("../benchmarks/waf_*.rb", __dir__)].map { |path| File.basename(path) }

    expect(registered).to contain_exactly(*files)
  end
end
