# Decodes and re-encodes modules for run.py. Reads one request per line:
#
#   accept IN OUT   decode IN and write its re-encoding to OUT
#   reject IN       decoding IN must raise an Awsm::Error::Base
#
# Prints a line for each request that fails, and "done COUNT" at the end.
require "../src/awsm-wasm"

count = 0
STDIN.each_line do |line|
  action, input, output = (line.split('\t') + [""])[0, 3]
  count += 1
  begin
    mod = Awsm::Binary::Parser.parse(File.open(input, &.getb_to_end))
    if action == "reject"
      puts "#{input}\taccepted malformed input"
    else
      bytes = Awsm::Binary::Encoder.encode(mod)
      File.write(output, bytes)
      again = Awsm::Binary::Encoder.encode(Awsm::Binary::Parser.parse(bytes))
      puts "#{input}\tencoding is not stable" unless again == bytes
    end
  rescue error : Awsm::Error::Base
    puts "#{input}\t#{error.class}: #{error.message}" unless action == "reject"
  rescue error
    puts "#{input}\tuntyped #{error.class}: #{error.message}"
  end
end
puts "done #{count}"
