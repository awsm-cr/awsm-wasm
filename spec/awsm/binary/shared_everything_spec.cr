require "../../spec_helper"

private alias AST = Awsm::AST
private alias T = Awsm::Types

private SHARED = T::Sharedness::Shared

# A module of the given sections, each an identifier and contents.
private def sections(*sections : {Int32, Bytes}) : Bytes
  io = IO::Memory.new
  io.write(Bytes[0, 0x61, 0x73, 0x6d, 1, 0, 0, 0])
  sections.each do |id, contents|
    io.write_byte(id.to_u8)
    io.write_byte(contents.size.to_u8)
    io.write(contents)
  end
  io.to_slice
end

# Requires that *bytes* can be parsed and encoded to the same again.
private def parse(bytes : Bytes) : AST::Module
  mod = Awsm::Binary::Parser.parse(bytes)
  Awsm::Binary::Encoder.encode(mod).should eq bytes
  mod
end

private def code(*instruction : Int32) : Bytes
  code(instruction.to_a)
end

private def code(instruction : Array(Int32)) : Bytes
  body = instruction.map(&.to_u8)
  bytes = [1_u8, (body.size + 2).to_u8, 0_u8] + body + [0x0b_u8]
  sections({1, Bytes[1, 0x60, 0, 0]}, {3, Bytes[1, 0]}, {10, Slice.new(bytes.to_unsafe, bytes.size)})
end

describe "Shared everything" do
  it "reads and writes shared types" do
    # (shared (func)) (sub (shared (struct (ref null (shared any)) (ref (shared eq)))))
    types = parse(sections({1, Bytes[2, 0x65, 0x60, 0, 0, 0x50, 0, 0x65, 0x5f, 2, 0x63, 0x65, 0x6e, 0, 0x64, 0x65, 0x6d, 1]})).types
    types.map(&.shared?).should eq [true, true]
    types.struct_type(1_u32).fields.map(&.unpacked).should eq [
      T::ValueType.ref(T::AbstractHeapType::Any, sharedness: SHARED),
      T::ValueType.ref(T::AbstractHeapType::Eq, false, SHARED),
    ]
  end

  it "reads and writes shared tables and globals" do
    mod = parse(sections({4, Bytes[1, 0x63, 0x65, 0x70, 3, 1, 2]}, {6, Bytes[2, 0x7f, 2, 0x41, 0, 0x0b, 0x7f, 3, 0x41, 0, 0x0b]}))
    mod.tables[0].table_type.shared?.should be_true
    mod.tables[0].table_type.elem_type.should eq T::ValueType.ref(T::AbstractHeapType::Func, sharedness: SHARED)
    mod.globals.map { |global| {global.global_type.shared?, global.global_type.mutable} }.should eq [{true, false}, {true, true}]
    {4, 5, 10, 11, 16, 0x82}.each do |flags|
      expect_raises(Awsm::Error::ParseError, "malformed mutability") do
        Awsm::Binary::Parser.parse(sections({6, Bytes[1, 0x7f, flags, 0x41, 0, 0x0b]}))
      end
    end
  end

  it "reads and writes shared segments" do
    elements = parse(sections({9, Bytes[3, 9, 0, 1, 0, 8, 0x41, 0, 0x0b, 1, 0, 13, 0x63, 0x65, 0x6e, 0]})).elements
    elements.map(&.shared?).should eq [true, true, true]
    elements[0].elem_type.should eq T::ValueType.ref(T::AbstractHeapType::Func, false, SHARED)
    data = parse(sections({11, Bytes[3, 9, 1, 65, 8, 0x41, 0, 0x0b, 0, 10, 1, 0x41, 0, 0x0b, 0]})).data
    data.map(&.shared?).should eq [true, true, true]
    data.map(&.mem_idx).should eq [nil, 0, 1]
    [{9, Bytes[1, 16, 0]}, {11, Bytes[1, 11, 0]}].each do |section|
      expect_raises(Awsm::Error::ParseError, "segment kind") { Awsm::Binary::Parser.parse(sections(section)) }
    end
  end

  it "reads and writes every atomic access to an object" do
    AST::AtomicObjectOpcode.each do |opcode|
      AST::MemoryOrdering.each do |ordering|
        flags = opcode.operation.read_modify_write? ? ordering.value * 0x11 : ordering.value
        field = opcode.place.struct? ? [4] : [] of Int32
        instruction = parse(code([0xfe, opcode.value.to_i32, flags.to_i32, 3] + field)).functions.first.body.first.as(AST::AtomicObjectInstruction)
        {instruction.object_opcode, instruction.ordering, instruction.index}.should eq({opcode, ordering, 3})
        instruction.field_idx.should eq(opcode.place.struct? ? 4 : 0)
      end
      wrong = opcode.operation.read_modify_write? ? {0x01, 0x10, 0x22} : {0x11, 0x10, 0x02}
      wrong.each do |flags|
        expect_raises(Awsm::Error::ParseError, "malformed memory ordering") do
          Awsm::Binary::Parser.parse(code(0xfe, opcode.value.to_i32, flags, 3, 4))
        end
      end
    end
  end

  it "reads and writes thread-local globals" do
    mod = parse(sections({6, Bytes[2, 0x7f, 8, 0x41, 0, 0x0b, 0x7f, 9, 0x41, 0, 0x0b]}))
    mod.globals.map { |global| {global.global_type.thread_local?, global.global_type.mutable, global.global_type.shared?} }
      .should eq [{true, false, false}, {true, true, false}]
  end

  it "reads and writes wait queues" do
    # Written by Binaryen: (ref null (shared nowaitqueue)), waitqueueref
    types = parse(sections({1, Bytes[1, 0x60, 2, 0x63, 0x65, 0x5b, 0x5c, 0]})).types.func_type(0_u32)
    types.params.to_a.should eq [T::ValueType.ref(T::AbstractHeapType::NoWaitQueue, sharedness: SHARED), T::ValueType::WaitQueueRef]
    AST::WaitQueueOpcode.each do |opcode|
      immediates = opcode.struct_wait? ? [3, 4] : opcode.place ? [3] : [] of Int32
      instruction = parse(code([0xfe, opcode.value.to_i32] + immediates)).functions.first.body.first.as(AST::WaitQueueInstruction)
      instruction.wait_opcode.should eq opcode
      {instruction.index, instruction.field_idx}.should eq({immediates[0]? || 0, immediates[1]? || 0})
    end
    # The shorter form, which wasm-tools writes
    Awsm::Binary::Reader.new(Bytes[0x65, 0x5b]).read_value_type.should eq types.params[0]
    parse(code(0xfe, 0x0f)).functions.first.body.first.should be_a(AST::PublishInstruction)
    # The next free numbers.
    {0x0d, 0x0e, 0x72}.each do |unknown|
      expect_raises(Awsm::Error::ParseError, "illegal opcode") { Awsm::Binary::Parser.parse(code(0xfe, unknown)) }
    end
  end

  it "reads and writes the ordering of accesses to memory" do
    # `i32.atomic.load acqrel offset=4` and `i32.atomic.rmw.add acqrel offset=4`, as Binaryen writes them.
    load = parse(code(0xfe, 0x10, 0x12, 0x01, 0x04)).functions.first.body.first.as(AST::AtomicMemInstruction)
    {load.ordering, load.memarg.align, load.memarg.offset}.should eq({AST::MemoryOrdering::AcqRel, 2, 4})
    parse(code(0xfe, 0x1e, 0x12, 0x11, 0x04))
    parse(code(0xfe, 0x1e, 0x12, 0x00, 0x04))
    parse(code(0xfe, 0x10, 0x52, 0x01, 0x01, 0x04)).functions.first.body.first.as(AST::AtomicMemInstruction).memarg.mem_idx.should eq 1
    parse(code(0xfe, 0x03, 0x01)).functions.first.body.first.as(AST::AtomicFenceInstruction).ordering.acq_rel?.should be_true
    [[0xfe, 0x1e, 0x12, 0x01, 0x04], [0xfe, 0x10, 0x12, 0x11, 0x04], [0xfe, 0x10, 0x12, 0x02, 0x04], [0xfe, 0x03, 0x11]].each do |wrong|
      expect_raises(Awsm::Error::ParseError, "malformed memory ordering") { Awsm::Binary::Parser.parse(code(wrong)) }
    end
  end

  it "reads and writes ref.i31_shared" do
    parse(code(0xfb, 0x1f)).functions.first.body.first.name.should eq "ref.i31_shared"
  end
end
