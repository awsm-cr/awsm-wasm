# Checks the binary codec with the official WebAssembly testsuite.
#
#     crystal build --release conformance/roundtrip.cr -o roundtrip
#     crystal run conformance/run.cr -- ./roundtrip
#
# Every valid binary module must decode, and its re-encoding must pass `wasm-tools
# validate` and print exactly like the original, so nothing is lost. Every module that the
# suite calls malformed must be rejected with a typed error. There is no list of known
# failures.
#
# Needs `wasm-tools` on PATH (or WASM_TOOLS).
require "awsm-ast/conformance/testsuite"
require "awsm-ast/conformance/printed"

# A valid module, and where its re-encoding goes.
record Valid, original : String, encoded : String do
  def problem(tools : String) : String?
    return "#{original}\twas not encoded again" unless File.exists?(encoded)
    outcome = Driver.run(tools, ["validate", "--features", "all", encoded])
    return "#{original}\tre-encoding is invalid: #{outcome.ending} #{outcome.error.strip[0, 200]}" unless outcome.success?
    Printed.difference(tools, original, encoded).try { |difference| "#{original}\tre-encoding #{difference}" }
  end
end

Testsuite.main("run", "roundtrip.cr", __DIR__) do |checker, tools, work, jobs|
  output = Driver.empty(File.join(work, "roundtrip"))
  valid, malformed = [] of Valid, [] of String
  Testsuite.scripts(work, tools, jobs).each do |script|
    script.modules.each do |type, path|
      next unless path.ends_with?(".wasm")
      case type
      when "assert_malformed" then malformed << path
      when "assert_invalid" # The validator's business.
      else
        valid << Valid.new(path, File.join(output, "#{script.file_name}_#{File.basename(path)}"))
      end
    end
  end
  Driver.fail("there are no modules") if valid.empty? || malformed.empty?
  problems, _ = Testsuite.ask(checker, valid.map { |mod| "accept\t#{mod.original}\t#{mod.encoded}" } + malformed.map { |path| "reject\t#{path}" })
  problems.concat(Driver.map(valid, jobs, &.problem(tools)).compact)
  {problems, "#{valid.size} valid and #{malformed.size} malformed modules"}
end
