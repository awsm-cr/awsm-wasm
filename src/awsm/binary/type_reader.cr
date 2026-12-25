require "./reader"

module Awsm::Binary
  # Type encodings.
  class Reader
    # Set in the flags of the limits of shared memories and tables, and in the
    # mutability of shared globals.
    private SHARED = 0x02_u8
    # Set in the mutability of globals of which every thread has its own.
    private THREAD_LOCAL = AST::ProvisionalEncoding::THREAD_LOCAL
    # Precedes shared abstract heap types and shared composite types.
    private SHARED_PREFIX = 0x65_u8

    # Reads a value type.
    def read_value_type : Types::ValueType
      case byte = read_byte
      when 0x63 then Types::ValueType.ref(read_heap_type, nullable: true)
      when 0x64 then Types::ValueType.ref(read_heap_type, nullable: false)
      when SHARED_PREFIX
        Types::ValueType.ref(read_abstract_type(:shared))
      else Types::ValueType.from_byte(byte)
      end
    end

    # Reads a reference type.
    def read_ref_type : Types::ValueType
      type = read_value_type
      raise Error::ParseError.new("malformed reference type") unless type.reference?
      type
    end

    # Reads a heap type.
    def read_heap_type : Types::HeapType
      if peek_byte == SHARED_PREFIX
        read_byte
        read_abstract_type(:shared)
      elsif negative_byte?(peek_byte)
        read_abstract_type(:unshared)
      else
        Types::HeapType.concrete(read_type_index)
      end
    end

    private def read_abstract_type(sharedness : Types::Sharedness) : Types::HeapType
      type = Types::AbstractHeapType.from_value?(read_byte) || raise Error::ParseError.new("malformed heap type")
      Types::HeapType.abstract(type, sharedness)
    end

    # Reads the type of a structured control instruction.
    def read_block_type : AST::BlockType
      if peek_byte == 0x40
        read_byte
        AST::BlockType.empty
      elsif negative_byte?(peek_byte)
        AST::BlockType.value(read_value_type)
      else
        AST::BlockType.type_idx(read_type_index)
      end
    end

    # Type indices share their encoding space with one-byte negative numbers,
    # so they are written as signed integers.
    private def read_type_index : UInt32
      index = read_s33
      raise Error::ParseError.new("malformed type index") if index < 0
      index.to_u32
    end

    private def negative_byte?(byte : UInt8) : Bool
      byte & 0xC0 == 0x40
    end

    # Reads the parameters or results of a function type.
    def read_result_type : Types::ResultType
      Types::ResultType.new(read_vector { read_value_type })
    end

    # Reads a struct field or array element.
    def read_field_type : Types::FieldType
      storage = if packed = Types::PackedType.from_value?(peek_byte)
                  read_byte
                  packed
                else
                  read_value_type
                end
      Types::FieldType.new(storage, read_mutability)
    end

    # Reads a function, struct or array type, and whether it is shared.
    private def read_shared_type : {Types::CompositeType, Bool}
      return {read_composite_type, false} unless peek_byte == SHARED_PREFIX
      read_byte
      {read_composite_type, true}
    end

    # Reads a function, struct or array type.
    def read_composite_type : Types::CompositeType
      case byte = read_byte
      when 0x5E then Types::ArrayType.new(read_field_type)
      when 0x5F then Types::StructType.new(read_vector { read_field_type })
      when 0x60 then Types::FuncType.new(read_result_type, read_result_type)
      else           raise Error::ParseError.new("malformed composite type 0x#{byte.to_s(16)}")
      end
    end

    # Reads a type definition.
    def read_sub_type : Types::SubType
      final = peek_byte != 0x50
      if final && peek_byte != 0x4F
        composite, shared = read_shared_type
        return Types::SubType.new(composite, shared: shared)
      end
      read_byte
      super_types = read_vector { read_u32 }
      composite, shared = read_shared_type
      Types::SubType.new(composite, final, super_types, shared)
    end

    # Reads a recursion group.
    def read_rec_group : Array(Types::SubType)
      return [read_sub_type] unless peek_byte == 0x4E
      read_byte
      read_vector { read_sub_type }
    end

    # Reads table limits.
    def read_limits : Types::Limits
      read_limits(read_byte)
    end

    # Reads the limits that *flags* announce.
    private def read_limits(flags : UInt8) : Types::Limits
      raise Error::ParseError.new("malformed limits flags") unless flags.in?(0x00, 0x01, 0x04, 0x05)
      min = read_u64
      max = read_u64 if flags.bit(0) == 1
      Types::Limits.new(min, max, memory64: flags.bit(2) == 1)
    end

    # Reads a memory type. A shared one may lack a maximum, which is for
    # validation to reject.
    def read_mem_type : Types::MemType
      flags = read_byte
      Types::MemType.new(read_limits(flags & ~SHARED), shared: flags & SHARED != 0)
    end

    # Reads a table type.
    def read_table_type : Types::TableType
      elem_type = read_ref_type
      flags = read_byte
      Types::TableType.new(read_limits(flags & ~SHARED), elem_type, shared: flags & SHARED != 0)
    end

    # Reads a global type.
    def read_global_type : Types::GlobalType
      value_type = read_value_type
      flags = read_byte
      shared, thread_local = flags & SHARED != 0, flags & THREAD_LOCAL != 0
      raise Error::ParseError.new("malformed mutability") if shared && thread_local
      Types::GlobalType.new(value_type, mutability(flags & ~(SHARED | THREAD_LOCAL)), shared, thread_local)
    end

    # Reads a tag type.
    def read_tag_type : Types::TagType
      raise Error::ParseError.new("malformed tag attribute") unless read_byte == 0
      Types::TagType.new(read_u32)
    end

    private def read_mutability : Bool
      mutability(read_byte)
    end

    private def mutability(flags : UInt8) : Bool
      case flags
      when 0 then false
      when 1 then true
      else        raise Error::ParseError.new("malformed mutability")
      end
    end
  end
end
