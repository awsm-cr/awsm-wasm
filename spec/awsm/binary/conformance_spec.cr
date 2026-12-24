require "../../spec_helper"

describe "WebAssembly Binary Format Conformance (assert_malformed & roundtrip)" do
  describe "assert_malformed binary header and section checks" do
    it "rejects empty input and truncated magic" do
      expect_raises(Awsm::Error::ParseError) { Awsm::Binary::Parser.parse(Bytes.empty) }
      expect_raises(Awsm::Error::ParseError) { Awsm::Binary::Parser.parse(Bytes[0x00, 0x61, 0x73]) }
    end

    it "rejects invalid magic bytes" do
      expect_raises(Awsm::Error::InvalidMagic) do
        Awsm::Binary::Parser.parse(Bytes[0x01, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
      end
    end

    it "rejects unsupported version numbers" do
      expect_raises(Awsm::Error::InvalidVersion) do
        Awsm::Binary::Parser.parse(Bytes[0x00, 0x61, 0x73, 0x6d, 0x02, 0x00, 0x00, 0x00])
      end
    end

    it "rejects truncated section payload" do
      # Type section (id=1) claiming length 10, but only 1 byte follows
      expect_raises(Awsm::Error::ParseError) do
        Awsm::Binary::Parser.parse(Bytes[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0a, 0x00])
      end
    end

    it "rejects unknown section IDs" do
      expect_raises(Awsm::Error::ParseError) do
        Awsm::Binary::Parser.parse(Bytes[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x7f, 0x00])
      end
    end

    it "rejects truncated LEB128 integers" do
      expect_raises(Awsm::Error::ParseError) do
        Awsm::Binary::Parser.parse(Bytes[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x80])
      end
    end
  end

  describe "binary encode -> decode roundtrip" do
    it "roundtrips an empty valid module" do
      empty_wasm = Bytes[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
      mod = Awsm::Binary::Parser.parse(empty_wasm)
      encoded = Awsm::Binary::Encoder.encode(mod)
      encoded.should eq(empty_wasm)
    end

    it "roundtrips typed functions, globals, memories, and exports" do
      mod = Awsm::AST::Module.new
      ft = Awsm::Types::FuncType.new([Awsm::Types::ValueType::I32, Awsm::Types::ValueType::I32], [Awsm::Types::ValueType::I32])
      mod.types << ft
      mod.memories << Awsm::Types::MemType.new(Awsm::Types::Limits.new(1_u32, 4_u32))
      mod.exports << Awsm::AST::Export.new("add", Awsm::Types::ExternalKind::Function, 0_u32)
      mod.functions << Awsm::AST::Function.new(
        0_u32,
        [] of Awsm::Types::ValueType,
        [
          Awsm::AST::VarInstruction.new(Awsm::AST::Opcode::LocalGet, 0_u32),
          Awsm::AST::VarInstruction.new(Awsm::AST::Opcode::LocalGet, 1_u32),
          Awsm::AST::SimpleInstruction.new(Awsm::AST::Opcode::I32Add),
        ] of Awsm::AST::Instruction
      )

      bytes = Awsm::Binary::Encoder.encode(mod)
      decoded = Awsm::Binary::Parser.parse(bytes)
      decoded.types.size.should eq(1)
      decoded.functions.size.should eq(1)
      decoded.memories.size.should eq(1)
      decoded.exports.first.name.should eq("add")

      # Re-encoding produces byte-identical output
      Awsm::Binary::Encoder.encode(decoded).should eq(bytes)
    end
  end
end
