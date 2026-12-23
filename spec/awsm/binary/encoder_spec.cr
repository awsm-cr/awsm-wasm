require "../../spec_helper"

describe "Awsm::Binary::Encoder" do
  describe "roundtrip encoding" do
    it "produces byte-identical output when encoding a parsed module" do
      # Read an existing WASM file
      original_bytes = File.read("spec/fixtures/hello.wasm")

      # Parse it
      module_ast = Awsm::Binary::Parser.parse(original_bytes.to_slice)

      # Encode it back
      encoded_bytes = Awsm::Binary::Encoder.encode(module_ast)

      # Should be byte-identical
      encoded_bytes.should eq(original_bytes.to_slice)
    end

    it "roundtrips the exit_code example" do
      original_bytes = File.read("spec/fixtures/exit_code.wasm")
      module_ast = Awsm::Binary::Parser.parse(original_bytes.to_slice)
      encoded_bytes = Awsm::Binary::Encoder.encode(module_ast)

      encoded_bytes.should eq(original_bytes.to_slice)
    end

    it "roundtrips the args_demo example" do
      original_bytes = File.read("spec/fixtures/args_demo.wasm")
      module_ast = Awsm::Binary::Parser.parse(original_bytes.to_slice)
      encoded_bytes = Awsm::Binary::Encoder.encode(module_ast)

      encoded_bytes.should eq(original_bytes.to_slice)
    end
  end

  describe "encoding individual components" do
    it "encodes a minimal module" do
      module_ast = Awsm::AST::Module.new

      encoded = Awsm::Binary::Encoder.encode(module_ast)

      # Should have magic number and version
      encoded.size.should eq(8)
      encoded[0, 4].should eq(Bytes[0x00, 0x61, 0x73, 0x6D]) # \0asm
      encoded[4, 4].should eq(Bytes[0x01, 0x00, 0x00, 0x00]) # version 1
    end

    it "encodes and decodes a simple function" do
      # Create a module with a simple function that returns i32.const 42
      module_ast = Awsm::AST::Module.new

      # Add function type: [] -> [i32]
      func_type = Awsm::Types::FuncType.new(
        Awsm::Types::ResultType.new([] of Awsm::Types::ValueType),
        Awsm::Types::ResultType.new([Awsm::Types::ValueType::I32])
      )
      module_ast.types << func_type

      # Add function
      module_ast.function_types << 0_u32
      func_body = [
        Awsm::AST::I32ConstInstruction.new(42),
      ] of Awsm::AST::Instruction
      func = Awsm::AST::Function.new(
        type_idx: 0_u32,
        locals: [] of Awsm::Types::ValueType,
        body: func_body
      )
      module_ast.functions << func

      # Export the function
      export = Awsm::AST::Export.new("answer", Awsm::Types::ExternalKind::Function, 0_u32)
      module_ast.exports << export

      # Encode it
      encoded = Awsm::Binary::Encoder.encode(module_ast)

      # Parse it back
      decoded = Awsm::Binary::Parser.parse(encoded)

      # Verify structure
      decoded.types.size.should eq(1)
      decoded.functions.size.should eq(1)
      decoded.exports.size.should eq(1)
      decoded.exports[0].name.should eq("answer")
      decoded.functions[0].body.size.should eq(1)
      decoded.functions[0].body[0].should be_a(Awsm::AST::I32ConstInstruction)
    end
  end
end
