require "./reader"

module Awsm::Binary
  # Type encodings.
  class Reader
    # Set in the flags of the limits of shared memory.
    private SHARED = 0x02_u8

    # Reads a value type.
    def read_value_type : Types::ValueType
      case byte = read_byte
      when 0x63 then Types::ValueType.ref(read_heap_type, nullable: true)
      when 0x64 then Types::ValueType.ref(read_heap_type, nullable: false)
      else           Types::ValueType.from_byte(byte)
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
      if negative_byte?(peek_byte)
        type = Types::AbstractHeapType.from_value?(read_byte) || raise Error::ParseError.new("malformed heap type")
        Types::HeapType.abstract(type)
      else
        Types::HeapType.concrete(read_type_index)
      end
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
      return Types::SubType.new(read_composite_type) unless final == false || peek_byte == 0x4F
      read_byte
      super_types = read_vector { read_u32 }
      Types::SubType.new(read_composite_type, final, super_types)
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
      Types::TableType.new(read_limits, elem_type)
    end

    # Reads a global type.
    def read_global_type : Types::GlobalType
      Types::GlobalType.new(read_value_type, read_mutability)
    end

    # Reads a tag type.
    def read_tag_type : Types::TagType
      raise Error::ParseError.new("malformed tag attribute") unless read_byte == 0
      Types::TagType.new(read_u32)
    end

    private def read_mutability : Bool
      case read_byte
      when 0 then false
      when 1 then true
      else        raise Error::ParseError.new("malformed mutability")
      end
    end
  end
end
