require "../../spec_helper"

private alias T = Awsm::Types
private alias AST = Awsm::AST

# A module holding one function whose body is *code*.
private def function_module(*code : UInt8) : Bytes
  body = Bytes[0x00] + Bytes.new(code.size) { |i| code[i] }
  Bytes[0x00, 0x61, 0x73, 0x6D, 1, 0, 0, 0, 1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 10, body.size + 2, 1, body.size] + body
end

private def reencode(mod : AST::Module) : AST::Module
  Awsm::Binary::Parser.parse(Awsm::Binary::Encoder.encode(mod))
end

private def const(value) : AST::Expression
  [AST::I32ConstInstruction.new(value)] of AST::Instruction
end

describe "module encoding" do
  it "keeps 3.0 types and definitions" do
    mod = AST::Module.new
    mod.types.add_group([
      T::SubType.new(T::StructType.new([T::FieldType.new(T::PackedType::I8, true), T::FieldType.new(T::ValueType.ref(1_u32, false))]), final: false),
      T::SubType.new(T::ArrayType.new(T::FieldType.new(T::ValueType::V128))),
    ])
    mod.types << T::SubType.new(T::StructType.new([T::FieldType.new(T::PackedType::I8, true), T::FieldType.new(T::ValueType.ref(1_u32, false))]), final: true, super_types: [0_u32])
    mod.types << T::FuncType.new([T::ValueType::I32], [] of T::ValueType)
    table = T::TableType.new(T::Limits.new(1, UInt64::MAX, memory64: true), T::ValueType.ref(3_u32))
    mod.imports << AST::Import.new("m", "t", AST::Import::TagImport.new(T::TagType.new(3_u32)))
    mod.imports << AST::Import.new("m", "f", AST::Import::FunctionImport.new(3_u32))
    mod.imports << AST::Import.new("m", "g", AST::Import::GlobalImport.new(T::GlobalType.new(T::ValueType::I32, true)))
    mod.imports << AST::Import.new("m", "b", AST::Import::TableImport.new(table))
    mod.imports << AST::Import.new("m", "e", AST::Import::MemoryImport.new(T::MemType.new(T::Limits.new(1))))
    mod.tags << T::TagType.new(3_u32)
    mod.tables << AST::Table.new(table, [AST::RefFuncInstruction.new(0_u32)] of AST::Instruction)
    mod.tables << AST::Table.new(table)
    mod.globals << AST::Global.new(T::GlobalType.new(T::ValueType::I32, false), const(1))
    mod.start = 0_u32

    copy = reencode(mod)
    copy.types.groups.should eq(mod.types.groups)
    copy.types.to_a.should eq(mod.types.to_a)
    copy.imports.should eq(mod.imports)
    copy.tags.should eq(mod.tags)
    copy.tables.map(&.table_type).should eq([table, table])
    copy.tables[0].init.not_nil!.first.should be_a(AST::RefFuncInstruction)
    copy.tables[1].init.should be_nil
    copy.start.should eq(0)
  end

  it "keeps every element segment variant" do
    function = [AST::RefFuncInstruction.new(0_u32)] of AST::Instruction
    null = [AST::RefNullInstruction.new(T::HeapType.abstract(T::AbstractHeapType::Func))] of AST::Instruction
    non_null = T::ValueType.ref(T::AbstractHeapType::Func, false)
    mod = AST::Module.new
    {T::ValueType::FuncRef => null, non_null => function, T::ValueType::ExternRef => null}.each do |type, init|
      mod.elements << AST::Element.active(0_u32, const(0), type, [init])
      mod.elements << AST::Element.active(7_u32, const(0), type, [init])
      mod.elements << AST::Element.passive(type, [init, init])
      mod.elements << AST::Element.declarative(type, [init])
    end
    copy = reencode(mod)
    copy.elements.map(&.elem_type).should eq(mod.elements.map(&.elem_type))
    copy.elements.map(&.mode).should eq(mod.elements.map(&.mode))
    copy.elements.map(&.table_idx).should eq(mod.elements.map(&.table_idx))
    copy.elements.map(&.init.map(&.map(&.class))).should eq(mod.elements.map(&.init.map(&.map(&.class))))
  end

  it "keeps the memory index of data segments and memory accesses" do
    mod = AST::Module.new
    mod.types << T::FuncType.new([] of T::ValueType, [] of T::ValueType)
    mod.data << AST::Data.active(2_u32, const(0), Bytes[1, 2]) << AST::Data.passive(Bytes[3])
    body = [
      AST::MemoryInstruction.new(AST::Opcode::I32Load, AST::MemArg.new(2_u32, UInt64::MAX, 3_u32)),
      AST::MemoryInitInstruction.new(1_u32, 2_u32),
    ] of AST::Instruction
    mod.functions << AST::Function.new(0_u32, [T::ValueType::I32, T::ValueType::I32, T::ValueType::F64], body)
    copy = reencode(mod)
    copy.data[0].mem_idx.should eq(2)
    copy.data[1].init.should eq(Bytes[3])
    copy.functions[0].locals.should eq(mod.functions[0].locals)
    copy.functions[0].body[0].as(AST::MemoryInstruction).memarg.should eq(AST::MemArg.new(2_u32, UInt64::MAX, 3_u32))
    copy.functions[0].body[1].as(AST::MemoryInitInstruction).mem_idx.should eq(2)
  end

  it "keeps custom sections where they were" do
    mod = AST::Module.new
    mod.memories << T::MemType.new(T::Limits.new(1))
    mod.custom_sections << AST::CustomSection.new("dylink.0", Bytes[1], nil)
    mod.custom_sections << AST::CustomSection.new("middle", Bytes[2], AST::SectionKind::Memory)
    copy = reencode(mod)
    copy.custom_sections.map { |c| {c.name, c.data, c.after} }
      .should eq(mod.custom_sections.map { |c| {c.name, c.data, c.after} })
  end

  it "raises typed errors for modules it cannot represent" do
    mod = AST::Module.new
    mod.exports << AST::Export.new("\xFF", T::ExternalKind::Function, 0_u32)
    expect_raises(Awsm::Error::ValidationError) { Awsm::Binary::Encoder.encode(mod) }
    mod = AST::Module.new
    mod.globals << AST::Global.new(T::GlobalType.new(T::ValueType.bottom, false), const(0))
    expect_raises(Awsm::Error::ParseError) { Awsm::Binary::Encoder.encode(mod) }
  end
end

describe Awsm::Binary::Parser do
  it "limits nesting instead of overflowing the stack" do
    depth = AST::Module::MAX_BLOCK_DEPTH
    nested = ->(levels : Int32) do
      body = IO::Memory.new
      body.write_byte(0)
      levels.times { body.write(Bytes[0x02, 0x40]) }
      (levels + 1).times { body.write_byte(0x0B) }
      io = IO::Memory.new
      writer = Awsm::Binary::Writer.new(io)
      writer.write_bytes(Bytes[0x00, 0x61, 0x73, 0x6D, 1, 0, 0, 0, 1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 10])
      writer.write_sized do |code|
        code.write_byte(1)
        code.write_sized(&.write_bytes(body.to_slice))
      end
      io.to_slice
    end
    mod = Awsm::Binary::Parser.parse(nested.call(depth))
    reencode(mod).functions.size.should eq(1)
    expect_raises(Awsm::Error::ParseError, "nested") { Awsm::Binary::Parser.parse(nested.call(depth + 1)) }
  end

  it "rejects malformed code" do
    {
      function_module(0x05_u8, 0x0B_u8),                                     # else outside if
      function_module(0x04_u8, 0x40_u8, 0x05_u8, 0x05_u8, 0x0B_u8, 0x0B_u8), # two elses
      function_module(0xFF_u8, 0x0B_u8),                                     # unknown opcode
      function_module(0xFC_u8, 0x7F_u8, 0x0B_u8),                            # unknown prefixed opcodes
      function_module(0xFB_u8, 0x7F_u8, 0x0B_u8),
      function_module(0xFD_u8, 0xFF_u8, 0x7F_u8, 0x0B_u8),
      function_module(0xFB_u8, 0x18_u8, 0x04_u8, 0x00_u8, 0x6E_u8, 0x6E_u8, 0x0B_u8), # cast flags
      function_module(0x1F_u8, 0x40_u8, 0x01_u8, 0x04_u8, 0x00_u8, 0x0B_u8, 0x0B_u8), # catch kind
      function_module(0x0B_u8, 0x0B_u8),                                              # code after the end
      function_module(0xFC_u8, 0x09_u8, 0x00_u8, 0x0B_u8),                            # needs a data count
      function_module(0x01_u8),                                                       # no end
    }.each do |bytes|
      expect_raises(Awsm::Error::ParseError) { Awsm::Binary::Parser.parse(bytes) }
    end
  end

  it "does not allocate locals the input cannot justify" do
    bytes = Bytes[0x00, 0x61, 0x73, 0x6D, 1, 0, 0, 0, 1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0,
      10, 10, 1, 8, 1, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F, 0x7F, 0x0B]
    expect_raises(Awsm::Error::ParseError, "too many locals") { Awsm::Binary::Parser.parse(bytes) }
  end

  it "requires sections in order" do
    header = Bytes[0x00, 0x61, 0x73, 0x6D, 1, 0, 0, 0]
    {Bytes[3, 1, 0, 1, 1, 0], Bytes[1, 1, 0, 1, 1, 0], Bytes[6, 1, 0, 13, 1, 0]}.each do |sections|
      expect_raises(Awsm::Error::ParseError) { Awsm::Binary::Parser.parse(header + sections) }
    end
  end
end
