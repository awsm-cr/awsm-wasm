require "../../spec_helper"

private def leb(value : Int) : Bytes
  io = IO::Memory.new
  loop do
    byte = (value & 0x7f).to_u8
    value >>= 7
    io.write_byte(value == 0 ? byte : byte | 0x80)
    return io.to_slice if value == 0
  end
end

private def join(parts : Array(Bytes)) : Bytes
  io = IO::Memory.new
  parts.each { |part| io.write(part) }
  io.to_slice
end

private def section(id : UInt8, content : Bytes) : Bytes
  join([Bytes[id], leb(content.size), content])
end

# A module with *count* functions of this *body*.
private def functions(count : Int32, body : Bytes) : Bytes
  sized = join([leb(body.size), body])
  join([
    "\0asm\1\0\0\0".to_slice,
    section(1_u8, Bytes[1, 0x60, 0, 0]),
    section(3_u8, join([leb(count), Bytes.new(count)])),
    section(10_u8, join([leb(count), join(Array.new(count, sized))])),
  ])
end

describe Awsm::Binary::Parser do
  it "limits the locals of all functions together" do
    # 50 thousand locals take five bytes, but a list with as many elements.
    many = join([Bytes[1], leb(50_000), Bytes[0x7f, 0x0b]])
    Awsm::Binary::Parser.parse(functions(2, many)).functions.size.should eq 2
    expect_raises(Awsm::Error::ParseError, "too many locals") { Awsm::Binary::Parser.parse(functions(1000, many)) }
  end

  it "stops at a limit on work" do
    bytes = functions(1, join([Bytes[0], Bytes.new(30_000, 1_u8), Bytes[0x0b]]))
    limit = Awsm::WorkLimit.new
    limit.apply { Awsm::Binary::Parser.parse(bytes) }
    limit.used.should be_close(30_000, 1000)
    expect_raises(Awsm::Error::WorkLimitExceeded) do
      Awsm::WorkLimit.new(29_000_u64).apply { Awsm::Binary::Parser.parse(bytes) }
    end
  end
end
