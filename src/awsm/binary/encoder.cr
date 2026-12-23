require "./writer"
require "./section_encoder"
require "awsm-ast"

# Binary format parsing and encoding for WebAssembly (`.wasm`) modules.
#
# ```
# mod = Awsm::AST::Module.new
# bytes = Awsm::Binary::Encoder.encode(mod)
# parsed = Awsm::Binary::Parser.parse(bytes)
# ```
module Awsm::Binary
  # Encoder for WebAssembly binary format modules.
  #
  # This module provides functionality to encode an Abstract Syntax Tree (AST)
  # representation of a WebAssembly module into the binary format (`.wasm` files).
  # The binary format follows the WebAssembly specification defined at
  # https://webassembly.github.io/spec/core/binary/
  #
  # The encoder produces:
  # - A magic number (`\0asm`) and version number header
  # - A sequence of sections in the required order containing module components
  #
  # ## Example
  #
  # ```
  # # Encode to bytes
  # module_ast = Awsm::AST::Module.new
  # wasm_bytes = Awsm::Binary::Encoder.encode(module_ast)
  # File.write("output.wasm", wasm_bytes)
  #
  # # Encode to IO
  # File.open("output.wasm", "w") do |file|
  #   Awsm::Binary::Encoder.encode(module_ast, file)
  # end
  # ```
  module Encoder
    extend self

    # WebAssembly magic number: `\0asm` (0x00 0x61 0x73 0x6D)
    MAGIC_NUMBER = 0x6D736100_u32

    # WebAssembly binary format version (currently version 1)
    VERSION = 1_u32

    # Encodes a WebAssembly module AST to a byte slice.
    #
    # Writes the binary format starting with the magic number and version,
    # then encodes all sections in the proper order to produce a valid WebAssembly
    # binary module.
    #
    # *module_ast* - The WebAssembly module AST to encode.
    #
    # Returns the encoded `.wasm` binary as `Bytes`.
    #
    # ```
    # module_ast = Awsm::AST::Module.new
    # wasm_bytes = Awsm::Binary::Encoder.encode(module_ast)
    # File.write("output.wasm", wasm_bytes)
    # ```
    def encode(module_ast : AST::Module) : Bytes
      io = IO::Memory.new
      encode(module_ast, io)
      io.to_slice
    end

    # Encodes a WebAssembly module AST to an `IO` stream.
    #
    # Writes the binary format to any `IO` destination (file, memory buffer, socket, etc.),
    # starting with the magic number and version, then encodes all sections in the
    # proper order to produce a valid WebAssembly binary module.
    #
    # Sections are written in the order required by the WebAssembly specification:
    # Type, Import, Function, Table, Memory, Global, Export, Start, Element, Code, Data.
    #
    # *module_ast* - The WebAssembly module AST to encode.
    # *io* - The destination `IO` stream to write the binary module to.
    #
    # Returns `Nil`.
    #
    # ```
    # module_ast = Awsm::AST::Module.new
    # File.open("output.wasm", "w") do |file|
    #   Awsm::Binary::Encoder.encode(module_ast, file)
    # end
    # ```
    def encode(module_ast : AST::Module, io : IO) : Nil
      writer = Writer.new(io)

      # Write magic number and version
      writer.write_u32_le(MAGIC_NUMBER)
      writer.write_u32_le(VERSION)

      # Write sections in order
      # Custom sections can appear anywhere, but we'll write them at the beginning
      module_ast.custom_sections.each do |custom|
        SectionEncoder.encode_custom_section(writer, custom)
      end

      # Standard sections must appear in this order
      SectionEncoder.encode_type_section(writer, module_ast.types)
      SectionEncoder.encode_import_section(writer, module_ast.imports)
      SectionEncoder.encode_function_section(writer, module_ast.function_types)
      SectionEncoder.encode_table_section(writer, module_ast.tables)
      SectionEncoder.encode_memory_section(writer, module_ast.memories)
      SectionEncoder.encode_global_section(writer, module_ast.globals)
      SectionEncoder.encode_export_section(writer, module_ast.exports)
      SectionEncoder.encode_start_section(writer, module_ast.start)
      SectionEncoder.encode_element_section(writer, module_ast.elements)
      SectionEncoder.encode_code_section(writer, module_ast.functions)
      SectionEncoder.encode_data_section(writer, module_ast.data)
    end
  end
end
