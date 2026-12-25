require "./instruction_decoder"

module Awsm::Binary
  # :nodoc:
  # Decodes the contents of the non-custom sections into a module.
  class SectionDecoder
    # Most locals a function may declare, the limit all major engines share.
    # Without it a few bytes could demand gigabytes of memory.
    MAX_LOCALS = 50_000
    # Most locals that all functions may declare, plus some for every byte of the
    # code section. Ordinary functions use most of theirs, which takes two bytes
    # each time.
    MAX_TOTAL_LOCALS = 1_000_000_u64
    private LOCALS_PER_BYTE  =             4
    # Most bytes a function body may have, another shared limit.
    MAX_BODY_SIZE = 7_654_321

    @data_count : UInt32?
    @locals_left = 0_u64
    @function_types = [] of UInt32

    def initialize(@module : AST::Module)
    end

    # Decodes a section of the given kind that spans all of *reader*.
    def decode(kind : AST::SectionKind, reader : Reader) : Nil
      case kind
      in .type?       then reader.read_vector { @module.types.add_group(reader.read_rec_group) }
      in .import?     then @module.imports.concat(reader.read_vector { decode_import(reader) })
      in .function?   then @function_types = reader.read_vector { reader.read_u32 }
      in .table?      then @module.tables.concat(reader.read_vector { decode_table(reader) })
      in .memory?     then @module.memories.concat(reader.read_vector { reader.read_mem_type })
      in .tag?        then @module.tags.concat(reader.read_vector { reader.read_tag_type })
      in .global?     then @module.globals.concat(reader.read_vector { decode_global(reader) })
      in .export?     then @module.exports.concat(reader.read_vector { decode_export(reader) })
      in .start?      then @module.start = reader.read_u32
      in .element?    then @module.elements.concat(reader.read_vector { decode_element(reader) })
      in .data_count? then @data_count = reader.read_u32
      in .code?       then decode_code(reader)
      in .data?       then @module.data.concat(reader.read_vector { decode_data(reader) })
      end
      raise Error::ParseError.new("section size mismatch") unless reader.eof?
    end

    # Checks the constraints that span several sections.
    def finish : Nil
      unless @function_types.size == @module.functions.size
        raise Error::ParseError.new("function and code section have inconsistent lengths")
      end
      if (count = @data_count) && count != @module.data.size
        raise Error::ParseError.new("data count and data section have inconsistent lengths")
      end
    end

    private def decode_import(reader) : AST::Import
      module_name = reader.read_name
      name = reader.read_name
      descriptor = case Types::ExternalKind.from_byte(reader.read_byte)
                   in .function? then AST::Import::FunctionImport.new(reader.read_u32)
                   in .table?    then AST::Import::TableImport.new(reader.read_table_type)
                   in .memory?   then AST::Import::MemoryImport.new(reader.read_mem_type)
                   in .global?   then AST::Import::GlobalImport.new(reader.read_global_type)
                   in .tag?      then AST::Import::TagImport.new(reader.read_tag_type)
                   end
      AST::Import.new(module_name, name, descriptor)
    end

    private def decode_table(reader) : AST::Table
      return AST::Table.new(reader.read_table_type) unless reader.peek_byte == 0x40
      reader.read_byte
      raise Error::ParseError.new("malformed table") unless reader.read_byte == 0
      type = reader.read_table_type
      AST::Table.new(type, decode_expression(reader))
    end

    private def decode_global(reader) : AST::Global
      type = reader.read_global_type
      AST::Global.new(type, decode_expression(reader))
    end

    private def decode_export(reader) : AST::Export
      name = reader.read_name
      kind = Types::ExternalKind.from_byte(reader.read_byte)
      AST::Export.new(name, kind, reader.read_u32)
    end

    # The low bits of the leading flags select the variant: bit 0 means "not
    # active", bit 1 means "explicit table" or "declarative", and bit 2 means
    # that elements are expressions instead of function indices. Bit 3 marks a
    # shared segment.
    private def decode_element(reader) : AST::Element
      flags = reader.read_u32
      raise Error::ParseError.new("malformed element segment kind") if flags > 15
      shared = flags.bit(3) == 1
      expressions = flags.bit(2) == 1
      explicit = flags & 3 != 0
      mode = AST::Element::Mode::Active
      if flags.bit(0) == 1
        mode = flags.bit(1) == 1 ? AST::Element::Mode::Declarative : AST::Element::Mode::Passive
      else
        table = explicit ? reader.read_u32 : 0_u32
        offset = decode_expression(reader)
      end
      type = decode_element_type(reader, expressions, explicit, shared)
      init = expressions ? reader.read_vector { decode_expression(reader) } : reader.read_vector { decode_function_element(reader) }
      AST::Element.new(mode, table, offset, type, init, shared)
    end

    private def decode_element_type(reader, expressions : Bool, explicit : Bool, shared : Bool) : Types::ValueType
      sharedness = shared ? Types::Sharedness::Shared : Types::Sharedness::Unshared
      if expressions
        explicit ? reader.read_ref_type : Types::ValueType.ref(Types::AbstractHeapType::Func, sharedness: sharedness)
      else
        raise Error::ParseError.new("malformed element kind") if explicit && reader.read_byte != 0
        Types::ValueType.ref(Types::AbstractHeapType::Func, false, sharedness)
      end
    end

    private def decode_function_element(reader) : AST::Expression
      [AST::RefFuncInstruction.new(reader.read_u32)] of AST::Instruction
    end

    private def decode_code(reader) : Nil
      index = 0
      @locals_left = MAX_TOTAL_LOCALS + reader.remaining.to_u64 * LOCALS_PER_BYTE
      functions = reader.read_vector do
        type = @function_types[index]? || raise Error::ParseError.new("function and code section have inconsistent lengths")
        index += 1
        contents = reader.read_sized
        raise Error::ParseError.new("function body too large") if contents.remaining > MAX_BODY_SIZE
        decode_function(contents, type)
      end
      @module.functions.concat(functions)
    end

    private def decode_function(reader, type : UInt32) : AST::Function
      locals = [] of Types::ValueType
      declared = 0_u64
      reader.read_u32.times do
        count = reader.read_u32
        declared += count
        raise Error::ParseError.new("too many locals") if declared > MAX_LOCALS || declared > @locals_left
        type_of_locals = reader.read_value_type
        count.times { locals << type_of_locals }
      end
      @locals_left -= declared
      Work.spend(declared // 16)
      decoder = InstructionDecoder.new(reader)
      body = decoder.decode_expression
      raise Error::ParseError.new("function body size mismatch") unless reader.eof?
      if decoder.uses_data_segments? && @data_count.nil?
        raise Error::ParseError.new("data count section required")
      end
      AST::Function.new(type, locals, body)
    end

    private def decode_data(reader) : AST::Data
      flags = reader.read_u32
      # As in element segments.
      shared = flags.bit(3) == 1
      case flags & ~8_u32
      when 0, 2
        memory = flags.bit(1) == 1 ? reader.read_u32 : 0_u32
        offset = decode_expression(reader)
        AST::Data.active(memory, offset, reader.read_bytes(reader.read_u32), shared)
      when 1
        AST::Data.passive(reader.read_bytes(reader.read_u32), shared)
      else
        raise Error::ParseError.new("malformed data segment kind")
      end
    end

    private def decode_expression(reader) : AST::Expression
      InstructionDecoder.new(reader).decode_expression
    end
  end
end
