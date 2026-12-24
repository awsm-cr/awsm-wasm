require "./section_decoder"

module Awsm::Binary
  # Parses the WebAssembly binary format.
  #
  # Parsing only establishes that the input is well-formed. Run it through
  # `Awsm::Validation::Validator` before trusting indices and types.
  #
  # ```
  # mod = Awsm::Binary::Parser.parse(File.open("add.wasm", &.getb_to_end))
  # mod.exports.map(&.name)
  # ```
  module Parser
    extend self

    # `"\0asm"` as a little-endian integer.
    MAGIC_NUMBER = 0x6D736100_u32
    # Version of the core binary format.
    VERSION = 1_u32

    # Parses a module. Raises `Error::ParseError` for malformed input.
    # *filename* is recorded in the module for diagnostics.
    def parse(bytes : Bytes, filename : String? = nil) : AST::Module
      parse(Reader.new(bytes), filename)
    end

    # Parses a module from everything left in *io*.
    def parse(io : IO, filename : String? = nil) : AST::Module
      parse(Reader.new(io), filename)
    end

    private def parse(reader : Reader, filename : String?) : AST::Module
      raise Error::InvalidMagic.new unless reader.read_u32_le == MAGIC_NUMBER
      version = reader.read_u32_le
      raise Error::InvalidVersion.new(version) unless version == VERSION

      mod = AST::Module.new(filename)
      sections = SectionDecoder.new(mod)
      last = nil.as(AST::SectionKind?)
      until reader.eof?
        id = reader.read_byte
        contents = reader.read_sized
        if id == 0
          mod.custom_sections << AST::CustomSection.new(contents.read_name, contents.read_bytes(contents.remaining), last)
          next
        end
        kind = AST::SectionKind.from_id?(id) || raise Error::UnknownSection.new(id)
        if last && kind <= last
          raise Error::ParseError.new("unexpected content after last section")
        end
        sections.decode(kind, contents)
        last = kind
      end
      sections.finish
      mod
    end
  end
end
