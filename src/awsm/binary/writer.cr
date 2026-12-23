module Awsm::Binary
  # Binary writer for WASM binary format
  #
  # Provides convenient methods for writing WASM data types to a binary stream,
  # with position tracking for debugging.
  class Writer
    getter io : IO
    getter position : Int64
    @scratch_section : IO::Memory? = nil
    @scratch_body : IO::Memory? = nil

    def initialize(@io : IO)
      @position = 0_i64
    end

    # Reusable scratch IO::Memory for section framing (eliminates per-section allocations)
    def with_section_buffer(&) : Bytes
      buf = (@scratch_section ||= IO::Memory.new(128))
      buf.clear
      w = Writer.new(buf)
      yield w
      buf.to_slice
    end

    # Reusable scratch IO::Memory for function body framing
    def with_body_buffer(&) : Bytes
      buf = (@scratch_body ||= IO::Memory.new(128))
      buf.clear
      w = Writer.new(buf)
      yield w
      buf.to_slice
    end

    # Write a single byte
    @[AlwaysInline]
    def write_byte(value : UInt8) : Nil
      @io.write_byte(value)
      @position += 1
    end

    # Write bytes
    @[AlwaysInline]
    def write_bytes(bytes : Bytes) : Nil
      @io.write(bytes)
      @position += bytes.size
    end

    # Write a UInt32 in little-endian format (zero heap allocation!)
    @[AlwaysInline]
    def write_u32_le(value : UInt32) : Nil
      buf = uninitialized StaticArray(UInt8, 4)
      IO::ByteFormat::LittleEndian.encode(value, buf.to_slice)
      write_bytes(buf.to_slice)
    end

    # Write a UInt64 in little-endian format (zero heap allocation!)
    @[AlwaysInline]
    def write_u64_le(value : UInt64) : Nil
      buf = uninitialized StaticArray(UInt8, 8)
      IO::ByteFormat::LittleEndian.encode(value, buf.to_slice)
      write_bytes(buf.to_slice)
    end

    # Write a Float32 in little-endian format (zero heap allocation!)
    @[AlwaysInline]
    def write_f32_le(value : Float32) : Nil
      write_u32_le(value.unsafe_as(UInt32))
    end

    # Write a Float64 in little-endian format (zero heap allocation!)
    @[AlwaysInline]
    def write_f64_le(value : Float64) : Nil
      write_u64_le(value.unsafe_as(UInt64))
    end

    # Write unsigned LEB128-encoded integer (stack-buffered fast path)
    @[AlwaysInline]
    def write_unsigned_leb128(value : UInt64) : Nil
      if value < 0x80_u64
        write_byte(value.to_u8)
        return
      end
      buf = uninitialized StaticArray(UInt8, 10)
      i = 0
      v = value
      loop do
        byte = (v & 0x7F_u64).to_u8
        v >>= 7
        if v != 0
          buf.unsafe_put(i, byte | 0x80_u8)
          i += 1
        else
          buf.unsafe_put(i, byte)
          i += 1
          break
        end
      end
      write_bytes(buf.to_slice[0, i])
    end

    # Write signed LEB128-encoded integer (stack-buffered fast path)
    @[AlwaysInline]
    def write_signed_leb128(value : Int64) : Nil
      if value >= -64_i64 && value < 64_i64
        write_byte((value & 0x7F_i64).to_u8)
        return
      end
      buf = uninitialized StaticArray(UInt8, 10)
      i = 0
      v = value
      loop do
        byte = (v & 0x7F_i64).to_u8
        v >>= 7
        sign_bit = (byte & 0x40_u8) != 0
        if (v == 0 && !sign_bit) || (v == -1 && sign_bit)
          buf.unsafe_put(i, byte)
          i += 1
          break
        else
          buf.unsafe_put(i, byte | 0x80_u8)
          i += 1
        end
      end
      write_bytes(buf.to_slice[0, i])
    end

    # Write UInt32 as unsigned LEB128
    @[AlwaysInline]
    def write_u32(value : UInt32) : Nil
      write_unsigned_leb128(value.to_u64)
    end

    # Write UInt64 as unsigned LEB128
    @[AlwaysInline]
    def write_u64(value : UInt64) : Nil
      write_unsigned_leb128(value)
    end

    # Write Int32 as signed LEB128
    @[AlwaysInline]
    def write_i32(value : Int32) : Nil
      write_signed_leb128(value.to_i64)
    end

    # Write Int64 as signed LEB128
    @[AlwaysInline]
    def write_i64(value : Int64) : Nil
      write_signed_leb128(value)
    end

    # Write a UTF-8 encoded string
    # Format: length (u32) followed by UTF-8 bytes
    def write_name(name : String) : Nil
      bytes = name.to_slice
      write_u32(bytes.size.to_u32)
      write_bytes(bytes)
    end

    # Write a value type
    def write_value_type(type : Types::ValueType) : Nil
      write_byte(type.value)
    end

    # Write a result type (vector of value types)
    def write_result_type(result_type : Types::ResultType) : Nil
      write_u32(result_type.types.size.to_u32)
      result_type.types.each do |type|
        write_value_type(type)
      end
    end

    # Write a function type
    def write_func_type(func_type : Types::FuncType) : Nil
      write_byte(0x60_u8) # Function type tag
      write_result_type(func_type.params)
      write_result_type(func_type.results)
    end

    # Write limits (supports memory32, memory64, and shared flags)
    def write_limits(limits : Types::Limits) : Nil
      flags = 0x00_u8
      flags |= 0x01_u8 if limits.max
      flags |= 0x02_u8 if limits.shared?
      flags |= 0x04_u8 if limits.memory64?
      write_byte(flags)
      if limits.memory64?
        write_u64(limits.min)
        if max = limits.max
          write_u64(max)
        end
      else
        write_u32(limits.min.to_u32)
        if max = limits.max
          write_u32(max.to_u32)
        end
      end
    end

    # Write memory type
    def write_mem_type(mem_type : Types::MemType) : Nil
      write_limits(mem_type.limits)
    end

    # Write table type
    def write_table_type(table_type : Types::TableType) : Nil
      write_value_type(table_type.elem_type)
      write_limits(table_type.limits)
    end

    # Write global type
    def write_global_type(global_type : Types::GlobalType) : Nil
      write_value_type(global_type.value_type)
      write_byte(global_type.mutable ? 0x01_u8 : 0x00_u8)
    end

    # Write a vector (length-prefixed array)
    def write_vector(items : Array(T), &block : T -> Nil) : Nil forall T
      write_u32(items.size.to_u32)
      items.each { |item| yield item }
    end

    private def update_position
      # LEB128 writing updates the IO position but not our position tracker
      # We need to sync them
      if @io.responds_to?(:pos)
        @position = @io.pos.to_i64
      end
    end
  end
end
