require "../../spec_helper"

describe Awsm::Binary::Parser do
  describe ".parse" do
    it "parses an empty WASM module" do
      # Empty WASM module: magic + version only
      bytes = Bytes[
        0x00, 0x61, 0x73, 0x6D, # Magic: \0asm
        0x01, 0x00, 0x00, 0x00, # Version: 1
      ]

      mod = Awsm::Binary::Parser.parse(bytes)
      mod.should be_a(Awsm::AST::Module)
      mod.types.size.should eq(0)
      mod.functions.size.should eq(0)
    end

    it "rejects invalid magic number" do
      bytes = Bytes[
        0x00, 0x00, 0x00, 0x00, # Invalid magic
        0x01, 0x00, 0x00, 0x00,
      ]

      expect_raises(Awsm::Error::InvalidMagic) do
        Awsm::Binary::Parser.parse(bytes)
      end
    end

    it "rejects invalid version" do
      bytes = Bytes[
        0x00, 0x61, 0x73, 0x6D, # Magic
        0x02, 0x00, 0x00, 0x00, # Version: 2 (invalid)
      ]

      expect_raises(Awsm::Error::InvalidVersion) do
        Awsm::Binary::Parser.parse(bytes)
      end
    end

    it "parses a module with a simple function" do
      # Module with one function: (func (result i32) i32.const 42)
      bytes = Bytes[
        0x00, 0x61, 0x73, 0x6D, # Magic
        0x01, 0x00, 0x00, 0x00, # Version

        # Type section
        0x01,       # Section ID: Type
        0x05,       # Section size: 5 bytes
        0x01,       # 1 type
        0x60,       # func type tag
        0x00,       # 0 params
        0x01, 0x7F, # 1 result: i32

        # Function section
        0x03, # Section ID: Function
        0x02, # Section size: 2 bytes
        0x01, # 1 function
        0x00, # type index 0

        # Code section
        0x0A,       # Section ID: Code
        0x06,       # Section size: 6 bytes
        0x01,       # 1 function body
        0x04,       # body size: 4 bytes
        0x00,       # 0 locals
        0x41, 0x2A, # i32.const 42
        0x0B,       # end
      ]

      mod = Awsm::Binary::Parser.parse(bytes)
      mod.types.size.should eq(1)
      mod.functions.size.should eq(1)
      mod.functions.size.should eq(1)

      # Check function type
      func_type = mod.types.func_type(0_u32)
      func_type.params.size.should eq(0)
      func_type.results.size.should eq(1)
      func_type.results[0].should eq(Awsm::Types::ValueType::I32)

      # Check function
      func = mod.functions[0]
      func.type_idx.should eq(0)
      func.locals.size.should eq(0)
      func.body.size.should eq(1)
      func.body[0].should be_a(Awsm::AST::I32ConstInstruction)
      const_instr = func.body[0].as(Awsm::AST::I32ConstInstruction)
      const_instr.value.should eq(42)
    end

    it "parses a module with an export" do
      # Module with exported function
      bytes = Bytes[
        0x00, 0x61, 0x73, 0x6D, # Magic
        0x01, 0x00, 0x00, 0x00, # Version

        # Type section
        0x01,       # Section ID: Type
        0x05,       # Section size
        0x01,       # 1 type
        0x60,       # func type
        0x00,       # 0 params
        0x01, 0x7F, # 1 result: i32

        # Function section
        0x03, # Section ID: Function
        0x02, # Section size
        0x01, # 1 function
        0x00, # type index 0

        # Export section
        0x07,             # Section ID: Export
        0x07,             # Section size
        0x01,             # 1 export
        0x03,             # name length: 3
        0x61, 0x64, 0x64, # name: "add"
        0x00,             # kind: function
        0x00,             # index: 0

        # Code section
        0x0A,       # Section ID: Code
        0x06,       # Section size
        0x01,       # 1 function body
        0x04,       # body size
        0x00,       # 0 locals
        0x41, 0x00, # i32.const 0
        0x0B,       # end
      ]

      mod = Awsm::Binary::Parser.parse(bytes)
      mod.exports.size.should eq(1)
      export = mod.exports[0]
      export.name.should eq("add")
      export.kind.should eq(Awsm::Types::ExternalKind::Function)
      export.index.should eq(0)
    end
  end
end

describe "Limits of the binary format" do
  it "bounds the size of a function body" do
    io = IO::Memory.new
    io.write(Bytes[0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 10])
    Awsm::Binary::Writer.new(io).write_sized do |section|
      section.write_u32(1_u32)
      section.write_sized(&.write_bytes(Bytes.new(7_654_322)))
    end
    expect_raises(Awsm::Error::ParseError, "function body too large") { Awsm::Binary::Parser.parse(io.to_slice) }
  end
end
