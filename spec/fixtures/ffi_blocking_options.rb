# frozen_string_literal: true

require "ffi"
require "json"

recorded = {}

FFI::Library.prepend(Module.new do
  define_method(:attach_function) do |name, *args, **kwargs|
    options = (kwargs.empty? && args.last.is_a?(Hash)) ? args.last : kwargs
    recorded[name] = options[:blocking]
    super(name, *args, **kwargs)
  end
end)

require "datadog/appsec/waf/lib_ddwaf"

puts JSON.generate(
  ddwaf_context_eval: recorded[:ddwaf_context_eval],
  ddwaf_subcontext_eval: recorded[:ddwaf_subcontext_eval],
)
