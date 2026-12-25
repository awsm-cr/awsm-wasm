require "../../spec_helper"

# A module with an empty function type, one memory, and a function with *code*.
private def threads_module(memory : Bytes, code : Bytes) : Bytes
  io = IO::Memory.new
  io.write Bytes[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00]
  io.write Bytes[0x05, memory.size + 1, 0x01]
  io.write memory
  io.write Bytes[0x0a, code.size + 4, 0x01, code.size + 2, 0x00]
  io.write code
  io.write Bytes[0x0b]
  io.to_slice
end

private SHARED = Bytes[0x03, 0x01, 0x02]

describe "Threads" do
  it "reads and writes shared memories" do
    {Bytes[0x03, 0x01, 0x02] => {true, false}, Bytes[0x01, 0x01, 0x02] => {false, false}, Bytes[0x07, 0x01, 0x02] => {true, true}}.each do |memory, (shared, wide)|
      bytes = threads_module(memory, Bytes.empty)
      mod = Awsm::Binary::Parser.parse(bytes)
      type = mod.memories.first
      {type.shared?, type.limits.memory64?, type.limits.min, type.limits.max}.should eq({shared, wide, 1, 2})
      Awsm::Binary::Encoder.encode(mod).should eq bytes
    end
  end

  it "leaves a missing maximum of a shared memory to validation" do
    type = Awsm::Binary::Parser.parse(threads_module(Bytes[0x02, 0x01], Bytes.empty)).memories.first
    {type.shared?, type.limits.max}.should eq({true, nil})
  end

  it "rejects unknown flags, and shared tables" do
    expect_raises(Awsm::Error::ParseError) { Awsm::Binary::Parser.parse(threads_module(Bytes[0x0b, 0x01, 0x02], Bytes.empty)) }
    table = Bytes[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x04, 0x05, 0x01, 0x70, 0x03, 0x01, 0x02]
    expect_raises(Awsm::Error::ParseError) { Awsm::Binary::Parser.parse(table) }
  end

  it "reads and writes every atomic instruction" do
    Awsm::AST::AtomicOpcode.each do |opcode|
      code = opcode.atomic_fence? ? Bytes[0xfe, 0x03, 0x00] : Bytes[0xfe, opcode.value, 0x02, 0x05]
      bytes = threads_module(SHARED, code)
      mod = Awsm::Binary::Parser.parse(bytes)
      case instruction = mod.functions.first.body.first
      when Awsm::AST::AtomicMemInstruction
        instruction.atomic_opcode.should eq opcode
        {instruction.memarg.align, instruction.memarg.offset}.should eq({2, 5})
      else
        instruction.should be_a(Awsm::AST::AtomicFenceInstruction)
      end
      Awsm::Binary::Encoder.encode(mod).should eq bytes
    end
  end

  it "rejects unknown atomic instructions, and a fence of another kind" do
    [Bytes[0xfe, 0x04, 0x00], Bytes[0xfe, 0x4f, 0x00, 0x00], Bytes[0xfe, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x00]].each do |code|
      expect_raises(Awsm::Error::ParseError) { Awsm::Binary::Parser.parse(threads_module(SHARED, code)) }
    end
    expect_raises(Awsm::Error::ParseError, "zero byte expected") do
      Awsm::Binary::Parser.parse(threads_module(SHARED, Bytes[0xfe, 0x03, 0x01]))
    end
  end
end
