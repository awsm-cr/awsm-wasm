require "./type_reader"

module Awsm::Binary
  # :nodoc:
  # Decodes instruction sequences.
  #
  # Nested blocks are tracked on the heap, so deep nesting in untrusted input
  # cannot overflow the stack; it is limited to
  # `AST::Module::MAX_BLOCK_DEPTH`.
  class InstructionDecoder
    # Set in the alignment of an atomic access whose ordering follows.
    ORDERED = 0x10_u32

    # A block whose `end` has not been reached yet.
    private class Frame
      getter opcode : AST::Opcode
      getter block_type : AST::BlockType
      getter catches : Array(AST::CatchClause)
      property body = [] of AST::Instruction
      property then_body : AST::Expression?

      def initialize(@opcode, @block_type, @catches = [] of AST::CatchClause)
      end

      def finish : AST::Instruction
        case @opcode
        when .if?
          if then_body = @then_body
            AST::IfInstruction.new(@block_type, then_body, @body)
          else
            AST::IfInstruction.new(@block_type, @body, [] of AST::Instruction)
          end
        when .try_table?
          AST::TryTableInstruction.new(@block_type, @catches, @body)
        else
          AST::BlockInstruction.new(@opcode, @block_type, @body)
        end
      end
    end

    # Whether any decoded instruction refers to a data segment, which requires
    # a data count section.
    getter? uses_data_segments = false

    # Collects where each instruction starts in *offsets*, except for `else` and
    # `end`.
    def initialize(@reader : Reader, @offsets : Array(UInt32)? = nil)
      @work = Work.current?
    end

    # Decodes instructions up to and including the final `end`.
    def decode_expression : AST::Expression
      frames = [] of Frame
      outermost = body = [] of AST::Instruction
      loop do
        @work.try(&.spend(1))
        start = @reader.position
        opcode = read_opcode
        @offsets.try(&.push(start.to_u32)) unless opcode.end? || opcode.else?
        case opcode
        when .end?
          return body unless frame = frames.pop?
          body = frames.last?.try(&.body) || outermost
          body << frame.finish
        when .else?
          frame = frames.last?
          raise Error::ParseError.new("unexpected else") unless frame && frame.opcode.if? && frame.then_body.nil?
          frame.then_body = frame.body
          body = frame.body = [] of AST::Instruction
        when .block?, .loop?, .if?, .try_table?
          raise Error::ParseError.new("blocks are nested too deeply") if frames.size >= AST::Module::MAX_BLOCK_DEPTH
          block_type = @reader.read_block_type
          catches = opcode.try_table? ? @reader.read_vector { decode_catch } : [] of AST::CatchClause
          frames << Frame.new(opcode, block_type, catches)
          body = frames.last.body
        else
          body << decode_plain(opcode)
        end
      end
    end

    private def read_opcode : AST::Opcode
      byte = @reader.read_byte
      AST::Opcode.from_value?(byte.to_u16) || raise Error::UnknownOpcode.new(byte)
    end

    private def decode_plain(opcode : AST::Opcode) : AST::Instruction
      case opcode
      when .br?, .br_if?, .br_on_null?, .br_on_non_null?
        AST::BrInstruction.new(opcode, index)
      when .br_table?
        AST::BrTableInstruction.new(@reader.read_vector { index }, index)
      when .call?                 then AST::CallInstruction.new(index)
      when .call_indirect?        then AST::CallIndirectInstruction.new(index, index)
      when .return_call?          then AST::ReturnCallInstruction.new(index)
      when .return_call_indirect? then AST::ReturnCallIndirectInstruction.new(index, index)
      when .call_ref?             then AST::CallRefInstruction.new(index)
      when .return_call_ref?      then AST::ReturnCallRefInstruction.new(index)
      when .throw?                then AST::ThrowInstruction.new(index)
      when .select_typed?
        AST::SelectTypedInstruction.new(@reader.read_vector { @reader.read_value_type })
      when .local_get?, .local_set?, .local_tee?, .global_get?, .global_set?
        AST::VarInstruction.new(opcode, index)
      when .table_get?, .table_set? then AST::TableInstruction.new(opcode, index)
      when AST::Opcode::I32Load..AST::Opcode::I64Store32
        AST::MemoryInstruction.new(opcode, decode_memarg)
      when .memory_size?, .memory_grow? then AST::MemorySizeGrowInstruction.new(opcode, index)
      when .i32_const?                  then AST::I32ConstInstruction.new(@reader.read_i32)
      when .i64_const?                  then AST::I64ConstInstruction.new(@reader.read_i64)
      when .f32_const?                  then AST::F32ConstInstruction.new(@reader.read_f32_le)
      when .f64_const?                  then AST::F64ConstInstruction.new(@reader.read_f64_le)
      when .ref_null?                   then AST::RefNullInstruction.new(@reader.read_heap_type)
      when .ref_func?                   then AST::RefFuncInstruction.new(index)
      when .gc_prefix?                  then decode_gc
      when .fc_prefix?                  then decode_fc
      when .atomic_prefix?              then decode_atomic
      when .simd_prefix?                then decode_simd
      else                                   AST::SimpleInstruction.new(opcode)
      end
    end

    private def decode_fc : AST::Instruction
      code = @reader.read_u32
      opcode = AST::FcOpcode.from_value?(code) || raise unknown(0xFC, code)
      case opcode
      in .memory_init?
        @uses_data_segments = true
        AST::MemoryInitInstruction.new(index, index)
      in .data_drop?
        @uses_data_segments = true
        AST::DataDropInstruction.new(index)
      in .memory_copy? then AST::MemoryCopyInstruction.new(index, index)
      in .memory_fill? then AST::MemoryFillInstruction.new(index)
      in .table_init?  then AST::TableInitInstruction.new(index, index)
      in .elem_drop?   then AST::ElemDropInstruction.new(index)
      in .table_copy?  then AST::TableCopyInstruction.new(index, index)
      in .table_grow?  then AST::TableGrowInstruction.new(index)
      in .table_size?  then AST::TableSizeInstruction.new(index)
      in .table_fill?  then AST::TableFillInstruction.new(index)
      in .i32_trunc_sat_f32_s?, .i32_trunc_sat_f32_u?, .i32_trunc_sat_f64_s?, .i32_trunc_sat_f64_u?,
         .i64_trunc_sat_f32_s?, .i64_trunc_sat_f32_u?, .i64_trunc_sat_f64_s?, .i64_trunc_sat_f64_u?
        AST::FcInstruction.new(opcode)
      end
    end

    private def decode_gc : AST::Instruction
      code = @reader.read_u32
      opcode = AST::GcOpcode.from_value?(code) || raise unknown(0xFB, code)
      case opcode
      in .struct_new?, .struct_new_default?, .array_new?, .array_new_default?,
         .array_get?, .array_get_s?, .array_get_u?, .array_set?, .array_fill?
        AST::GcTypeInstruction.new(opcode, index)
      in .struct_get?, .struct_get_s?, .struct_get_u?, .struct_set?
        AST::GcStructFieldInstruction.new(opcode, index, index)
      in .array_new_fixed? then AST::GcArrayNewFixedInstruction.new(index, index)
      in .array_new_data?, .array_init_data?
        @uses_data_segments = true
        AST::GcArraySegInstruction.new(opcode, index, index)
      in .array_new_elem?, .array_init_elem?
        AST::GcArraySegInstruction.new(opcode, index, index)
      in .array_copy? then AST::GcArrayCopyInstruction.new(index, index)
      in .ref_test?, .ref_test_null?, .ref_cast?, .ref_cast_null?
        AST::GcRefCastInstruction.new(opcode, @reader.read_heap_type)
      in .br_on_cast?, .br_on_cast_fail? then decode_br_on_cast(opcode)
      in .array_len?, .any_convert_extern?, .extern_convert_any?, .ref_i31?, .i31_get_s?, .i31_get_u?,
         .ref_i31_shared?
        AST::GcSimpleInstruction.new(opcode)
      end
    end

    private def decode_br_on_cast(opcode : AST::GcOpcode) : AST::Instruction
      flags = @reader.read_byte
      raise Error::ParseError.new("malformed br_on_cast flags") if flags > 3
      label = index
      source = Types::RefType.new(@reader.read_heap_type, flags.bit(0) == 1)
      target = Types::RefType.new(@reader.read_heap_type, flags.bit(1) == 1)
      AST::GcBrOnCastInstruction.new(opcode, label, source, target)
    end

    private def decode_simd : AST::Instruction
      code = @reader.read_u32
      opcode = AST::SimdOpcode.from_value?(code) || raise unknown(0xFD, code)
      case opcode
      when .v128_const?    then AST::SimdConstInstruction.new(sixteen_bytes)
      when .i8x16_shuffle? then AST::SimdShuffleInstruction.new(sixteen_bytes)
      when .mem_op?        then AST::SimdMemInstruction.new(opcode, decode_memarg)
      when .mem_lane_op?   then AST::SimdMemLaneInstruction.new(opcode, decode_memarg, @reader.read_byte)
      when .lane_op?       then AST::SimdLaneInstruction.new(opcode, @reader.read_byte)
      else                      AST::SimdInstruction.new(opcode)
      end
    end

    private def decode_atomic : AST::Instruction
      code = @reader.read_u32
      if object_opcode = AST::AtomicObjectOpcode.from_value?(code)
        return decode_atomic_object(object_opcode)
      end
      if wait_opcode = AST::WaitQueueOpcode.from_value?(code)
        return AST::WaitQueueInstruction.new(wait_opcode, wait_opcode.place ? index : 0_u32, wait_opcode.struct_wait? ? index : 0_u32)
      end
      opcode = AST::AtomicOpcode.from_value?(code) || raise unknown(0xFE, code)
      case opcode.operation
      when .pause?          then AST::AtomicPauseInstruction.new
      when .publish?        then AST::PublishInstruction.new
      when .fence?          then AST::AtomicFenceInstruction.new(decode_ordering(opcode.operation))
      when .wait?, .notify? then AST::AtomicMemInstruction.new(opcode, decode_memarg)
      else                       decode_atomic_access(opcode)
      end
    end

    # An atomic access to memory. Its ordering is between the index of the memory and
    # the offset, if bit 4 of the alignment announces one.
    private def decode_atomic_access(opcode : AST::AtomicOpcode) : AST::Instruction
      ordering = nil
      memarg = decode_memarg(ORDERED) { ordering = decode_ordering(opcode.operation) }
      AST::AtomicMemInstruction.new(opcode, memarg, ordering)
    end

    private def decode_ordering(operation : AST::AtomicOperation) : AST::MemoryOrdering
      flags = @reader.read_byte
      # Instructions that read and write have two orderings, which have to agree.
      read = flags
      read, write = flags & 0xF, flags >> 4 if operation.read_modify_write?
      ordering = AST::MemoryOrdering.from_value?(read)
      if ordering.nil? || (write && write != read)
        raise Error::ParseError.new("malformed memory ordering 0x#{flags.to_s(16)}")
      end
      ordering
    end

    private def decode_atomic_object(opcode : AST::AtomicObjectOpcode) : AST::Instruction
      ordering = decode_ordering(opcode.operation)
      AST::AtomicObjectInstruction.new(opcode, ordering, index, opcode.place.struct? ? index : 0_u32)
    end

    private def sixteen_bytes : StaticArray(UInt8, 16)
      bytes = StaticArray(UInt8, 16).new(0_u8)
      @reader.read_slice(16).copy_to(bytes.to_slice)
      bytes
    end

    private def decode_catch : AST::CatchClause
      kind = AST::CatchClause::Kind.from_value?(@reader.read_byte) || raise Error::ParseError.new("malformed catch clause")
      tag = index if kind.catch? || kind.catch_ref?
      AST::CatchClause.new(kind, index, tag)
    end

    private def decode_memarg : AST::MemArg
      decode_memarg(0_u32) { }
    end

    # Yields after the index of the memory if any of the bits in *special* is set.
    private def decode_memarg(special : UInt32, & : ->) : AST::MemArg
      flags = @reader.read_u32
      raise Error::ParseError.new("malformed memop flags") if flags >= 0x80
      memory = flags >= 0x40 ? index : 0_u32
      yield if flags & special != 0
      AST::MemArg.new(flags & 0x3F & ~special, @reader.read_u64, memory)
    end

    private def index : UInt32
      @reader.read_u32
    end

    private def unknown(prefix : Int32, code : UInt32) : Error::ParseError
      Error::ParseError.new("illegal opcode 0x#{prefix.to_s(16)} 0x#{code.to_s(16)}")
    end
  end
end
