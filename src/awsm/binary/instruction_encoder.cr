require "./type_writer"
require "./instruction_decoder"

module Awsm::Binary
  # :nodoc:
  # Encodes instruction sequences.
  class InstructionEncoder
    private ORDERED = InstructionDecoder::ORDERED

    # Whether any encoded instruction refers to a data segment, which requires
    # a data count section.
    getter? uses_data_segments = false

    def initialize(@writer : Writer)
    end

    # Encodes *body* followed by the final `end`.
    def encode_expression(body : AST::Expression) : Nil
      encode_all(body)
      write_opcode(AST::Opcode::End)
    end

    private def encode_all(body : AST::Expression) : Nil
      body.each { |instruction| encode(instruction) }
    end

    private def encode(instruction : AST::Instruction) : Nil
      case instruction
      when AST::SimpleInstruction then write_opcode(instruction.opcode)
      when AST::BlockInstruction, AST::IfInstruction, AST::TryTableInstruction
        encode_block(instruction)
      else
        write_opcode(instruction.opcode)
        case instruction.opcode
        when .gc_prefix?     then encode_gc(instruction)
        when .fc_prefix?     then encode_fc(instruction)
        when .simd_prefix?   then encode_simd(instruction)
        when .atomic_prefix? then encode_atomic(instruction)
        else                      encode_immediates(instruction)
        end
      end
    end

    private def encode_block(instruction) : Nil
      write_opcode(instruction.opcode)
      @writer.write_block_type(instruction.block_type)
      case instruction
      in AST::BlockInstruction then encode_all(instruction.body)
      in AST::IfInstruction
        encode_all(instruction.then_body)
        unless instruction.else_body.empty?
          write_opcode(AST::Opcode::Else)
          encode_all(instruction.else_body)
        end
      in AST::TryTableInstruction
        @writer.write_vector(instruction.catches) { |clause| encode_catch(clause) }
        encode_all(instruction.body)
      end
      write_opcode(AST::Opcode::End)
    end

    private def encode_catch(clause : AST::CatchClause) : Nil
      @writer.write_byte(clause.kind.value)
      clause.tag_idx.try { |tag| indices(tag) }
      indices(clause.label_idx)
    end

    private def encode_immediates(instruction : AST::Instruction) : Nil
      case instruction
      when AST::BrInstruction then indices(instruction.label_idx)
      when AST::BrTableInstruction
        @writer.write_vector(instruction.labels) { |label| indices(label) }
        indices(instruction.default_label)
      when AST::CallInstruction, AST::ReturnCallInstruction, AST::RefFuncInstruction
        indices(instruction.func_idx)
      when AST::CallIndirectInstruction, AST::ReturnCallIndirectInstruction
        indices(instruction.type_idx, instruction.table_idx)
      when AST::CallRefInstruction, AST::ReturnCallRefInstruction
        indices(instruction.type_idx)
      when AST::ThrowInstruction then indices(instruction.tag_idx)
      when AST::SelectTypedInstruction
        @writer.write_vector(instruction.types) { |type| @writer.write_value_type(type) }
      when AST::VarInstruction            then indices(instruction.index)
      when AST::TableInstruction          then indices(instruction.table_idx)
      when AST::MemoryInstruction         then encode_memarg(instruction.memarg)
      when AST::MemorySizeGrowInstruction then indices(instruction.mem_idx)
      when AST::I32ConstInstruction       then @writer.write_i32(instruction.value)
      when AST::I64ConstInstruction       then @writer.write_i64(instruction.value)
      when AST::F32ConstInstruction       then @writer.write_f32_le(instruction.value)
      when AST::F64ConstInstruction       then @writer.write_f64_le(instruction.value)
      when AST::RefNullInstruction        then @writer.write_heap_type(instruction.heap_type)
      else                                     raise unsupported(instruction)
      end
    end

    private def encode_fc(instruction : AST::Instruction) : Nil
      case instruction
      when AST::FcInstruction then fc(instruction.fc_opcode)
      when AST::MemoryInitInstruction
        @uses_data_segments = true
        fc(:memory_init, instruction.data_idx, instruction.mem_idx)
      when AST::DataDropInstruction
        @uses_data_segments = true
        fc(:data_drop, instruction.data_idx)
      when AST::MemoryCopyInstruction then fc(:memory_copy, instruction.dest_mem, instruction.src_mem)
      when AST::MemoryFillInstruction then fc(:memory_fill, instruction.mem_idx)
      when AST::TableInitInstruction  then fc(:table_init, instruction.elem_idx, instruction.table_idx)
      when AST::ElemDropInstruction   then fc(:elem_drop, instruction.elem_idx)
      when AST::TableCopyInstruction  then fc(:table_copy, instruction.dest_table, instruction.src_table)
      when AST::TableGrowInstruction  then fc(:table_grow, instruction.table_idx)
      when AST::TableSizeInstruction  then fc(:table_size, instruction.table_idx)
      when AST::TableFillInstruction  then fc(:table_fill, instruction.table_idx)
      else                                 raise unsupported(instruction)
      end
    end

    private def fc(opcode : AST::FcOpcode, *immediates : UInt32) : Nil
      @writer.write_u32(opcode.value)
      indices(*immediates)
    end

    private def fc(opcode : AST::FcOpcode) : Nil
      @writer.write_u32(opcode.value)
    end

    private def encode_gc(instruction : AST::Instruction) : Nil
      case instruction
      when AST::GcSimpleInstruction then gc(instruction.gc_opcode)
      when AST::GcTypeInstruction   then gc(instruction.gc_opcode, instruction.type_idx)
      when AST::GcStructFieldInstruction
        gc(instruction.gc_opcode, instruction.type_idx, instruction.field_idx)
      when AST::GcArrayNewFixedInstruction
        gc(:array_new_fixed, instruction.type_idx, instruction.count)
      when AST::GcArraySegInstruction
        @uses_data_segments ||= instruction.gc_opcode.array_new_data? || instruction.gc_opcode.array_init_data?
        gc(instruction.gc_opcode, instruction.type_idx, instruction.seg_idx)
      when AST::GcArrayCopyInstruction
        gc(:array_copy, instruction.dst_type_idx, instruction.src_type_idx)
      when AST::GcRefCastInstruction
        gc(instruction.gc_opcode)
        @writer.write_heap_type(instruction.heap_type)
      when AST::GcBrOnCastInstruction
        gc(instruction.gc_opcode)
        source, target = instruction.source_type, instruction.target_type
        @writer.write_byte((source.nullable? ? 1_u8 : 0_u8) | (target.nullable? ? 2_u8 : 0_u8))
        indices(instruction.label_idx)
        @writer.write_heap_type(source.heap_type)
        @writer.write_heap_type(target.heap_type)
      else
        raise unsupported(instruction)
      end
    end

    private def gc(opcode : AST::GcOpcode, *immediates : UInt32) : Nil
      @writer.write_u32(opcode.value)
      indices(*immediates)
    end

    private def gc(opcode : AST::GcOpcode) : Nil
      @writer.write_u32(opcode.value)
    end

    private def encode_simd(instruction : AST::Instruction) : Nil
      case instruction
      when AST::SimdInstruction then simd(instruction.simd_opcode)
      when AST::SimdConstInstruction
        simd(:v128_const)
        @writer.write_bytes(instruction.bytes.to_slice)
      when AST::SimdShuffleInstruction
        simd(:i8x16_shuffle)
        @writer.write_bytes(instruction.lanes.to_slice)
      when AST::SimdLaneInstruction
        simd(instruction.simd_opcode)
        @writer.write_byte(instruction.lane)
      when AST::SimdMemInstruction
        simd(instruction.simd_opcode)
        encode_memarg(instruction.memarg)
      when AST::SimdMemLaneInstruction
        simd(instruction.simd_opcode)
        encode_memarg(instruction.memarg)
        @writer.write_byte(instruction.lane)
      else
        raise unsupported(instruction)
      end
    end

    private def encode_atomic(instruction : AST::Instruction) : Nil
      case instruction
      when AST::AtomicMemInstruction
        opcode, ordering = instruction.atomic_opcode, instruction.ordering
        @writer.write_u32(opcode.value)
        if ordering
          encode_memarg(instruction.memarg, ORDERED) { encode_ordering(ordering, opcode.operation) }
        else
          encode_memarg(instruction.memarg)
        end
      when AST::AtomicFenceInstruction
        @writer.write_u32(AST::AtomicOpcode::AtomicFence.value)
        encode_ordering(instruction.ordering, :fence)
      when AST::AtomicPauseInstruction then @writer.write_u32(AST::AtomicOpcode::Pause.value)
      when AST::AtomicObjectInstruction
        opcode = instruction.object_opcode
        @writer.write_u32(opcode.value)
        encode_ordering(instruction.ordering, opcode.operation)
        indices(instruction.index)
        indices(instruction.field_idx) if opcode.place.struct?
      when AST::PublishInstruction then @writer.write_u32(AST::AtomicOpcode::Publish.value)
      when AST::WaitQueueInstruction
        opcode = instruction.wait_opcode
        @writer.write_u32(opcode.value)
        indices(instruction.index) if opcode.place
        indices(instruction.field_idx) if opcode.struct_wait?
      else
        raise unsupported(instruction)
      end
    end

    # Instructions that read and write say both orderings.
    private def encode_ordering(ordering : AST::MemoryOrdering, operation : AST::AtomicOperation) : Nil
      @writer.write_byte(operation.read_modify_write? ? ordering.value * 0x11_u8 : ordering.value)
    end

    private def simd(opcode : AST::SimdOpcode) : Nil
      @writer.write_u32(opcode.value)
    end

    # Bit 6 of the alignment announces an explicit memory index.
    private def encode_memarg(memarg : AST::MemArg) : Nil
      encode_memarg(memarg, 0_u32) { }
    end

    # Sets the *special* bits too, and yields after the index of the memory.
    private def encode_memarg(memarg : AST::MemArg, special : UInt32, & : ->) : Nil
      raise Error::ValidationError.new("Alignment 2**#{memarg.align} is too large") if memarg.align >= 0x40 || memarg.align & special != 0
      if memarg.mem_idx == 0
        indices(memarg.align | special)
      else
        indices(memarg.align | special | 0x40, memarg.mem_idx)
      end
      yield
      @writer.write_u64(memarg.offset)
    end

    private def indices(*values : UInt32) : Nil
      values.each { |value| @writer.write_u32(value) }
    end

    private def write_opcode(opcode : AST::Opcode) : Nil
      @writer.write_byte(opcode.value.to_u8)
    end

    private def unsupported(instruction) : Error::ValidationError
      Error::ValidationError.new("Cannot encode #{instruction.class}")
    end
  end
end
