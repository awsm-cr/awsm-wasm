require "./writer"
require "awsm-ast"

# Binary format parsing and encoding for WebAssembly (`.wasm`) modules.
#
# ```
# io = IO::Memory.new
# writer = Awsm::Binary::Writer.new(io)
# Awsm::Binary::InstructionEncoder.encode_instruction(writer, Awsm::AST::I32ConstInstruction.new(42))
# ```
module Awsm::Binary
  # Encoder for WebAssembly instructions to the binary format.
  #
  # This module handles encoding AST instruction nodes to their binary representation.
  # Instructions are the fundamental building blocks of WebAssembly code, and each
  # instruction type has specific encoding rules.
  #
  # WebAssembly instructions are encoded as:
  # - A single-byte opcode (or multi-byte for extended opcodes like `0xFB`, `0xFC`, `0xFD` prefixes)
  # - Optional immediate operands (indices, memory arguments, constants, etc.)
  #
  # Instructions are organized into categories:
  # - Control: block, loop, if, br, return, call, try_table
  # - Parametric: drop, select
  # - Variable: local.get, local.set, global.get, global.set
  # - Memory: load, store, memory.size, memory.grow
  # - Numeric: const, arithmetic, comparison, conversion operations
  # - Reference: ref.null, ref.func, ref.is_null
  # - Table: table.get, table.set, and bulk operations
  # - SIMD and GC: `0xFD`- and `0xFB`-prefixed instructions
  #
  # See: https://webassembly.github.io/spec/core/binary/instructions.html
  #
  # ```
  # io = IO::Memory.new
  # writer = Awsm::Binary::Writer.new(io)
  # expr = [Awsm::AST::I32ConstInstruction.new(42).as(Awsm::AST::Instruction)]
  # Awsm::Binary::InstructionEncoder.encode_expression(writer, expr)
  # ```
  # :nodoc:
  module InstructionEncoder
    extend self

    # Encodes a sequence of instructions forming an expression.
    #
    # An expression is a sequence of instructions terminated by an `END` opcode (`0x0B`).
    # Expressions are used in function bodies, initializers, and control structures.
    #
    # Binary format: `instruction* END`
    #
    # *writer* - The binary writer to write the instructions to.
    # *instructions* - Array of instruction AST nodes to encode.
    #
    # Returns `Nil`.
    #
    # ```
    # # Encode a simple expression like (i32.const 42) -> 0x41 0x2A 0x0B
    # io = IO::Memory.new
    # writer = Awsm::Binary::Writer.new(io)
    # expr = [Awsm::AST::I32ConstInstruction.new(42).as(Awsm::AST::Instruction)]
    # Awsm::Binary::InstructionEncoder.encode_expression(writer, expr)
    # ```
    def encode_expression(writer : Writer, instructions : AST::Expression) : Nil
      instructions.each do |instr|
        encode_instruction(writer, instr)
      end
      writer.write_byte(AST::Opcode::End.value.to_u8)
    end

    # Encodes a single instruction to the binary format.
    #
    # Instructions consist of an opcode byte followed by zero or more immediate
    # operands. The operand types and count depend on the specific instruction type.
    #
    # Extended instructions use prefix bytes (`0xFB` for GC, `0xFC` for bulk memory
    # and table operations, `0xFD` for SIMD).
    #
    # Binary format: `opcode [immediates...]`
    #
    # *writer* - The binary writer to write the instruction to.
    # *instr* - The instruction AST node to encode.
    #
    # Returns `Nil`. Raises an error if an unknown instruction type is encountered.
    #
    # ```
    # # Encode i32.const 42 -> 0x41 0x2A
    # io = IO::Memory.new
    # writer = Awsm::Binary::Writer.new(io)
    # instr = Awsm::AST::I32ConstInstruction.new(42)
    # Awsm::Binary::InstructionEncoder.encode_instruction(writer, instr)
    # ```
    def encode_instruction(writer : Writer, instr : AST::Instruction) : Nil
      case instr
      when AST::SimpleInstruction
        writer.write_byte(instr.opcode.value.to_u8)
      when AST::BlockInstruction
        encode_block(writer, instr)
      when AST::IfInstruction
        encode_if(writer, instr)
      when AST::BrInstruction
        writer.write_byte(instr.opcode.value.to_u8)
        writer.write_u32(instr.label_idx)
      when AST::BrTableInstruction
        encode_br_table(writer, instr)
      when AST::CallInstruction
        writer.write_byte(AST::Opcode::Call.value.to_u8)
        writer.write_u32(instr.func_idx)
      when AST::CallIndirectInstruction
        writer.write_byte(AST::Opcode::CallIndirect.value.to_u8)
        writer.write_u32(instr.type_idx)
        writer.write_u32(instr.table_idx)
      when AST::SelectTypedInstruction
        encode_select_typed(writer, instr)
      when AST::VarInstruction
        writer.write_byte(instr.opcode.value.to_u8)
        writer.write_u32(instr.index)
      when AST::TableInstruction
        writer.write_byte(instr.opcode.value.to_u8)
        writer.write_u32(instr.table_idx)
      when AST::MemoryInstruction
        encode_memory_instr(writer, instr)
      when AST::MemorySizeGrowInstruction
        writer.write_byte(instr.opcode.value.to_u8)
        writer.write_u32(instr.mem_idx)
      when AST::I32ConstInstruction
        writer.write_byte(AST::Opcode::I32Const.value.to_u8)
        writer.write_i32(instr.value)
      when AST::I64ConstInstruction
        writer.write_byte(AST::Opcode::I64Const.value.to_u8)
        writer.write_i64(instr.value)
      when AST::F32ConstInstruction
        writer.write_byte(AST::Opcode::F32Const.value.to_u8)
        writer.write_f32_le(instr.value)
      when AST::F64ConstInstruction
        writer.write_byte(AST::Opcode::F64Const.value.to_u8)
        writer.write_f64_le(instr.value)
      when AST::RefNullInstruction
        writer.write_byte(AST::Opcode::RefNull.value.to_u8)
        writer.write_value_type(instr.ref_type)
      when AST::RefFuncInstruction
        writer.write_byte(AST::Opcode::RefFunc.value.to_u8)
        writer.write_u32(instr.func_idx)
      when AST::FcInstruction
        writer.write_byte(0xFC_u8) # FC prefix
        writer.write_u32(instr.fc_opcode.value.to_u32)
      when AST::MemoryInitInstruction
        writer.write_byte(0xFC_u8) # FC prefix
        writer.write_u32(AST::FcOpcode::MemoryInit.value.to_u32)
        writer.write_u32(instr.data_idx)
        writer.write_u32(instr.mem_idx)
      when AST::DataDropInstruction
        writer.write_byte(0xFC_u8) # FC prefix
        writer.write_u32(AST::FcOpcode::DataDrop.value.to_u32)
        writer.write_u32(instr.data_idx)
      when AST::MemoryCopyInstruction
        writer.write_byte(0xFC_u8) # FC prefix
        writer.write_u32(AST::FcOpcode::MemoryCopy.value.to_u32)
        writer.write_u32(instr.dest_mem)
        writer.write_u32(instr.src_mem)
      when AST::MemoryFillInstruction
        writer.write_byte(0xFC_u8) # FC prefix
        writer.write_u32(AST::FcOpcode::MemoryFill.value.to_u32)
        writer.write_u32(instr.mem_idx)
      when AST::TableInitInstruction
        writer.write_byte(0xFC_u8) # FC prefix
        writer.write_u32(AST::FcOpcode::TableInit.value.to_u32)
        writer.write_u32(instr.elem_idx)
        writer.write_u32(instr.table_idx)
      when AST::ElemDropInstruction
        writer.write_byte(0xFC_u8) # FC prefix
        writer.write_u32(AST::FcOpcode::ElemDrop.value.to_u32)
        writer.write_u32(instr.elem_idx)
      when AST::TableCopyInstruction
        writer.write_byte(0xFC_u8) # FC prefix
        writer.write_u32(AST::FcOpcode::TableCopy.value.to_u32)
        writer.write_u32(instr.dest_table)
        writer.write_u32(instr.src_table)
      when AST::TableGrowInstruction
        writer.write_byte(0xFC_u8) # FC prefix
        writer.write_u32(AST::FcOpcode::TableGrow.value.to_u32)
        writer.write_u32(instr.table_idx)
      when AST::TableSizeInstruction
        writer.write_byte(0xFC_u8) # FC prefix
        writer.write_u32(AST::FcOpcode::TableSize.value.to_u32)
        writer.write_u32(instr.table_idx)
      when AST::TableFillInstruction
        writer.write_byte(0xFC_u8) # FC prefix
        writer.write_u32(AST::FcOpcode::TableFill.value.to_u32)
        writer.write_u32(instr.table_idx)
      when AST::SimdInstruction
        writer.write_byte(0xFD_u8)
        writer.write_u32(instr.simd_opcode.value)
      when AST::SimdConstInstruction
        writer.write_byte(0xFD_u8)
        writer.write_u32(AST::SimdOpcode::V128Const.value)
        writer.write_bytes(instr.bytes.to_slice)
      when AST::SimdShuffleInstruction
        writer.write_byte(0xFD_u8)
        writer.write_u32(AST::SimdOpcode::I8x16Shuffle.value)
        writer.write_bytes(instr.lanes.to_slice)
      when AST::SimdLaneInstruction
        writer.write_byte(0xFD_u8)
        writer.write_u32(instr.simd_opcode.value)
        writer.write_byte(instr.lane)
      when AST::SimdMemInstruction
        writer.write_byte(0xFD_u8)
        writer.write_u32(instr.simd_opcode.value)
        encode_memarg(writer, instr.memarg)
      when AST::SimdMemLaneInstruction
        writer.write_byte(0xFD_u8)
        writer.write_u32(instr.simd_opcode.value)
        encode_memarg(writer, instr.memarg)
        writer.write_byte(instr.lane)
      when AST::ReturnCallInstruction
        writer.write_byte(0x12_u8)
        writer.write_u32(instr.func_idx)
      when AST::ReturnCallIndirectInstruction
        writer.write_byte(0x13_u8)
        writer.write_u32(instr.type_idx)
        writer.write_u32(instr.table_idx)
      when AST::CallRefInstruction
        writer.write_byte(0x14_u8)
        writer.write_u32(instr.type_idx)
      when AST::ReturnCallRefInstruction
        writer.write_byte(0x15_u8)
        writer.write_u32(instr.type_idx)
      when AST::BrOnNullInstruction
        writer.write_byte(instr.opcode.value.to_u8)
        writer.write_u32(instr.label_idx)
      when AST::ThrowInstruction
        writer.write_byte(0x08_u8)
        writer.write_u32(instr.tag_idx)
      when AST::TryTableInstruction
        writer.write_byte(0x1F_u8)
        encode_block_type(writer, instr.block_type)
        writer.write_u32(instr.catches.size.to_u32)
        instr.catches.each do |c|
          writer.write_byte(c.kind.value)
          if tidx = c.tag_idx
            writer.write_u32(tidx)
          end
          writer.write_u32(c.label_idx)
        end
        instr.body.each { |b| encode_instruction(writer, b) }
        writer.write_byte(0x0B_u8)
      when AST::GcSimpleInstruction
        writer.write_byte(0xFB_u8)
        writer.write_u32(instr.gc_opcode.value)
      when AST::GcTypeInstruction
        writer.write_byte(0xFB_u8)
        writer.write_u32(instr.gc_opcode.value)
        writer.write_u32(instr.type_idx)
      when AST::GcStructFieldInstruction
        writer.write_byte(0xFB_u8)
        writer.write_u32(instr.gc_opcode.value)
        writer.write_u32(instr.type_idx)
        writer.write_u32(instr.field_idx)
      when AST::GcArrayNewFixedInstruction
        writer.write_byte(0xFB_u8)
        writer.write_u32(AST::GcOpcode::ArrayNewFixed.value)
        writer.write_u32(instr.type_idx)
        writer.write_u32(instr.count)
      when AST::GcArraySegInstruction
        writer.write_byte(0xFB_u8)
        writer.write_u32(instr.gc_opcode.value)
        writer.write_u32(instr.type_idx)
        writer.write_u32(instr.seg_idx)
      when AST::GcArrayCopyInstruction
        writer.write_byte(0xFB_u8)
        writer.write_u32(AST::GcOpcode::ArrayCopy.value)
        writer.write_u32(instr.dst_type_idx)
        writer.write_u32(instr.src_type_idx)
      when AST::GcRefCastInstruction
        writer.write_byte(0xFB_u8)
        writer.write_u32(instr.gc_opcode.value)
        encode_heap_type(writer, instr.heap_type)
      when AST::GcBrOnCastInstruction
        writer.write_byte(0xFB_u8)
        writer.write_u32(instr.gc_opcode.value)
        writer.write_byte(instr.flags)
        writer.write_u32(instr.label_idx)
        encode_heap_type(writer, instr.source_type)
        encode_heap_type(writer, instr.target_type)
      else
        raise "Unknown instruction type: #{instr.class}"
      end
    end

    # Encode block instruction (block/loop)
    private def encode_block(writer : Writer, instr : AST::BlockInstruction) : Nil
      writer.write_byte(instr.opcode.value.to_u8)
      encode_block_type(writer, instr.block_type)

      instr.body.each do |body_instr|
        encode_instruction(writer, body_instr)
      end

      writer.write_byte(AST::Opcode::End.value.to_u8)
    end

    # Encode if instruction
    private def encode_if(writer : Writer, instr : AST::IfInstruction) : Nil
      writer.write_byte(AST::Opcode::If.value.to_u8)
      encode_block_type(writer, instr.block_type)

      instr.then_body.each do |then_instr|
        encode_instruction(writer, then_instr)
      end

      unless instr.else_body.empty?
        writer.write_byte(AST::Opcode::Else.value.to_u8)
        instr.else_body.each do |else_instr|
          encode_instruction(writer, else_instr)
        end
      end

      writer.write_byte(AST::Opcode::End.value.to_u8)
    end

    # Encode block type
    private def encode_block_type(writer : Writer, block_type : AST::BlockType) : Nil
      case block_type.kind
      when .empty?
        writer.write_byte(0x40_u8)
      when .value_type?
        if vt = block_type.value_type
          writer.write_value_type(vt)
        end
      when .type_index?
        if idx = block_type.type_index
          # Type index is encoded as signed LEB128
          writer.write_byte(idx.to_u8)
        end
      end
    end

    # Encode br_table instruction
    private def encode_br_table(writer : Writer, instr : AST::BrTableInstruction) : Nil
      writer.write_byte(AST::Opcode::BrTable.value.to_u8)
      writer.write_vector(instr.labels) { |label| writer.write_u32(label) }
      writer.write_u32(instr.default_label)
    end

    # Encode select with types
    private def encode_select_typed(writer : Writer, instr : AST::SelectTypedInstruction) : Nil
      writer.write_byte(AST::Opcode::SelectTyped.value.to_u8)
      writer.write_vector(instr.types) { |type| writer.write_value_type(type) }
    end

    # Encode memory argument (supports multi-memory and memory64)
    private def encode_memarg(writer : Writer, memarg : AST::MemArg) : Nil
      if memarg.mem_idx != 0
        writer.write_u32(memarg.align | 0x40_u32)
        writer.write_u32(memarg.mem_idx)
      else
        writer.write_u32(memarg.align)
      end
      writer.write_u64(memarg.offset)
    end

    # Encode memory instruction (load/store)
    private def encode_memory_instr(writer : Writer, instr : AST::MemoryInstruction) : Nil
      writer.write_byte(instr.opcode.value.to_u8)
      encode_memarg(writer, instr.memarg)
    end

    # Encode a Wasm 3.0 heap type
    private def encode_heap_type(writer : Writer, ht : Types::HeapType) : Nil
      if at = ht.abstract_type
        writer.write_byte(at.value)
      elsif idx = ht.type_index
        writer.write_i64(idx.to_i64)
      end
    end
  end
end
