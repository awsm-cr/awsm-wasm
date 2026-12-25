require "spec"

# `crystal spec -Dmt` spreads the fibers of the specs over several threads.
{% if flag?(:mt) %}
  Fiber::ExecutionContext.default.resize(4)
{% end %}

require "file_utils"

FileUtils.mkdir_p("spec/fixtures")

require "../src/awsm-wasm"
