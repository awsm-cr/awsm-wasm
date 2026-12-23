require "logit"
require "./reader"
require "./section_parser"
require "awsm-ast"

module Awsm::Binary
  # Parser for WebAssembly binary format modules.
  #
  # The WebAssembly binary format is a header (magic + version) followed by a
  # sequence of sections. Each section is encoded as:
  #   - id: u8
  #   - size: u32 (unsigned LEB128)
  #   - payload: `size` bytes
  #
  # Conformance suites include deliberately malformed binaries where section payloads
  # may be truncated or otherwise inconsistent. The parser must never accidentally
  # read beyond a section boundary while parsing a *valid* module, but also must not
  # rely on nested IO wrappers that may have limited EOF semantics.
  #
  # This implementation:
  # - Reads section payload bytes directly from the outer reader into an in-memory buffer
  # - Parses that buffer with a nested Reader backed by IO::Memory
  # - Ensures section-local parsing cannot consume bytes from the next section
  module Parser
    extend self

    MAGIC_NUMBER = 0x6D736100_u32 # "\0asm" little-endian
    VERSION      =          1_u32

    @[Logit::Log]
    def parse(bytes : Bytes, filename : String? = nil) : AST::Module
      io = IO::Memory.new(bytes)
      reader = Reader.new(io, filename)
      parse_module(reader, filename)
    end

    @[Logit::Log]
    def parse(io : IO, filename : String? = nil) : AST::Module
      reader = Reader.new(io, filename)
      parse_module(reader, filename)
    end

    @[Logit::Log]
    private def parse_module(reader : Reader, filename : String? = nil) : AST::Module
      magic = reader.read_u32_le
      raise Error::InvalidMagic.new unless magic == MAGIC_NUMBER

      version = reader.read_u32_le
      raise Error::InvalidVersion.new(version) unless version == VERSION

      mod = AST::Module.new(filename)

      until reader.eof?
        section_id_byte = reader.read_byte
        section_size = reader.read_u32

        section_id = begin
          SectionParser::SectionID.new(section_id_byte)
        rescue
          raise Error::UnknownSection.new(section_id_byte)
        end

        # Read the section payload bytes *from the outer reader* so we never depend on
        # EOF semantics of nested IO wrappers.
        #
        # If the module is truncated, this will raise UnexpectedEnd, which is correct
        # behavior for normal parsing; malformed-module tests should handle that at the
        # runner/assertion layer.
        payload = reader.read_bytes(section_size.to_i32)

        section_reader = Reader.new(IO::Memory.new(payload))

        case section_id
        when .custom?
          mod.custom_sections << SectionParser.parse_custom_section(section_reader, section_size)
        when .type?
          sub_types = SectionParser.parse_type_section_v3(section_reader)
          sub_types.each do |st|
            mod.sub_types << st
            # Keep mod.types aligned by index (placeholder empty FuncType for non-func GC types)
            mod.types << (st.func_type? || Types::FuncType.new(Types::ResultType.empty, Types::ResultType.empty))
          end
        when .tag?
          mod.tags.concat(SectionParser.parse_tag_section(section_reader))
        when .import?
          mod.imports.concat(SectionParser.parse_import_section(section_reader))
        when .function?
          mod.function_types.concat(SectionParser.parse_function_section(section_reader))
        when .table?
          mod.tables.concat(SectionParser.parse_table_section(section_reader))
        when .memory?
          mod.memories.concat(SectionParser.parse_memory_section(section_reader))
        when .global?
          mod.globals.concat(SectionParser.parse_global_section(section_reader))
        when .export?
          mod.exports.concat(SectionParser.parse_export_section(section_reader))
        when .start?
          mod.start = SectionParser.parse_start_section(section_reader)
        when .element?
          mod.elements.concat(SectionParser.parse_element_section(section_reader))
        when .code?
          mod.functions.concat(SectionParser.parse_code_section(section_reader, mod.function_types))
        when .data?
          mod.data.concat(SectionParser.parse_data_section(section_reader))
        when .data_count?
          # Post-MVP. We don't currently model this in AST::Module; consume if present.
          # The section payload has already been bounded by `section_size`.
          section_reader.read_u32
        end
      end

      mod
    end
  end
end
