require "./writer"

module Awsm::Binary
  # Type encodings.
  class Writer
    # Writes a value type, using the one-byte form where there is one. References to
    # what is shared could leave out the first of three bytes, but V8 and Binaryen do
    # not read that.
    def write_value_type(type : Types::ValueType) : Nil
      ref = type.ref_type
      if ref.nil?
        write_byte(type.to_byte)
      elsif ref.nullable? && ref.heap_type.abstract? && !ref.heap_type.sharedness.try(&.shared?)
        write_heap_type(ref.heap_type)
      else
        write_byte(ref.nullable? ? 0x63_u8 : 0x64_u8)
        write_heap_type(ref.heap_type)
      end
    end

    # Writes a heap type.
    def write_heap_type(type : Types::HeapType) : Nil
      return write_i64(type.code) unless abstract_type = type.abstract_type
      write_byte(0x65_u8) if type.sharedness.try(&.shared?)
      write_byte(abstract_type.value)
    end

    # Writes the type of a structured control instruction.
    def write_block_type(type : AST::BlockType) : Nil
      case type.kind
      in .empty?      then write_byte(0x40_u8)
      in .value_type? then write_value_type(type.value_type.not_nil!)
      in .type_index? then write_i64(type.type_index.not_nil!.to_i64)
      end
    end

    # Writes the parameters or results of a function type.
    def write_result_type(type : Types::ResultType) : Nil
      write_vector(type.types) { |value_type| write_value_type(value_type) }
    end

    # Writes a struct field or array element.
    def write_field_type(field : Types::FieldType) : Nil
      case type = field.storage_type
      in Types::PackedType then write_byte(type.value)
      in Types::ValueType  then write_value_type(type)
      end
      write_mutability(field.mutable?)
    end

    # Writes a function, struct or array type.
    def write_composite_type(type : Types::CompositeType) : Nil
      case type
      in Types::ArrayType
        write_byte(0x5E_u8)
        write_field_type(type.element)
      in Types::StructType
        write_byte(0x5F_u8)
        write_vector(type.fields) { |field| write_field_type(field) }
      in Types::FuncType
        write_byte(0x60_u8)
        write_result_type(type.params)
        write_result_type(type.results)
      end
    end

    # Writes a type definition.
    def write_sub_type(type : Types::SubType) : Nil
      unless type.final? && type.super_types.empty?
        write_byte(type.final? ? 0x4F_u8 : 0x50_u8)
        write_vector(type.super_types) { |index| write_u32(index) }
      end
      write_byte(0x65_u8) if type.shared?
      write_composite_type(type.composite)
    end

    # Writes a recursion group.
    def write_rec_group(types : Array(Types::SubType)) : Nil
      return write_sub_type(types.first) if types.size == 1
      write_byte(0x4E_u8)
      write_vector(types) { |type| write_sub_type(type) }
    end

    # Writes memory or table limits. Bit 1 of the flags marks either as *shared*.
    def write_limits(limits : Types::Limits, shared : Bool = false) : Nil
      flags = limits.max ? 1_u8 : 0_u8
      flags |= 2 if shared
      flags |= 4 if limits.memory64?
      write_byte(flags)
      write_u64(limits.min)
      limits.max.try { |max| write_u64(max) }
    end

    # Writes a memory type.
    def write_mem_type(type : Types::MemType) : Nil
      write_limits(type.limits, type.shared?)
    end

    # Writes a table type.
    def write_table_type(type : Types::TableType) : Nil
      write_value_type(type.elem_type)
      write_limits(type.limits, type.shared?)
    end

    # Writes a global type.
    def write_global_type(type : Types::GlobalType) : Nil
      write_value_type(type.value_type)
      thread_local = type.thread_local? ? AST::ProvisionalEncoding::THREAD_LOCAL : 0_u8
      write_byte((type.mutable ? 1_u8 : 0_u8) | (type.shared? ? 2_u8 : 0_u8) | thread_local)
    end

    # Writes a tag type.
    def write_tag_type(type : Types::TagType) : Nil
      write_byte(0_u8)
      write_u32(type.type_idx)
    end

    private def write_mutability(mutable : Bool) : Nil
      write_byte(mutable ? 1_u8 : 0_u8)
    end
  end
end
