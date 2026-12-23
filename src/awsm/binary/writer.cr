# Binary format parsing and encoding for WebAssembly (`.wasm`) modules.
#
# ```
# io = IO::Memory.new
# writer = Awsm::Binary::Writer.new(io)
# writer.write_u32_le(0x6D736100_u32)
# ```
module Awsm::Binary
  # Binary writer for the WebAssembly binary format.
  #
  # Provides low-level and type-level methods for encoding WebAssembly primitives
  # (fixed-width integers, floats, LEB128 integers, UTF-8 names, value types,
  # function/memory/table/global types, limits, and length-prefixed vectors) to an
  # `IO` stream, with byte-position tracking and reusable scratch buffers for
  # section and function-body framing.
  #
  # ```
  # io = IO::Memory.new
  # writer = Awsm::Binary::Writer.new(io)
  # writer.write_u32(42_u32)
  # writer.write_name("main")
  # io.to_slice # => Bytes[0x2A, 0x04, 0x6D, 0x61, 0x69, 0x6E]
  # ```
  class Writer
    # Underlying destination `IO` stream.
    getter io : IO

    # Total number of bytes written to `#io` so far.
    getter position : Int64
    @scratch_section : IO::Memory? = nil
    @scratch_body : IO::Memory? = nil

    # Creates a new `Writer` targeting *io*.
    #
    # *io* - Destination `IO` stream to write binary WebAssembly data into.
    #
    # ```
    # io = IO::Memory.new
    # writer = Awsm::Binary::Writer.new(io)
    # ```
    def initialize(@io : IO)
      @position = 0_i64
    end

    # Yields a temporary `Writer` backed by a reusable scratch `IO::Memory` buffer
    # for section framing, avoiding per-section heap allocations.
    #
    # Yields a `Writer` positioned at the start of the cleared scratch buffer.
    #
    # Returns a `Bytes` slice of the bytes written during the block (valid until the
    # next call to `#with_section_buffer`).
    def with_section_buffer(&) : Bytes
      buf = (@scratch_section ||= IO::Memory.new(128))
      buf.clear
      w = Writer.new(buf)
      yield w
      buf.to_slice
    end

    # Yields a temporary `Writer` backed by a reusable scratch `IO::Memory` buffer
    # for function body framing, avoiding per-body heap allocations.
    #
    # Yields a `Writer` positioned at the start of the cleared scratch buffer.
    #
    # Returns a `Bytes` slice of the bytes written during the block (valid until the
    # next call to `#with_body_buffer`).
    def with_body_buffer(&) : Bytes
      buf = (@scratch_body ||= IO::Memory.new(128))
      buf.clear
      w = Writer.new(buf)
      yield w
      buf.to_slice
    end

    # Writes a single unsigned byte to the stream.
    #
    # *value* - The `UInt8` byte to write.
    #
    # Returns `Nil`.
    @[AlwaysInline]
    def write_byte(value : UInt8) : Nil
      @io.write_byte(value)
      @position += 1
    end

    # Writes a slice of raw bytes to the stream.
    #
    # *bytes* - The `Bytes` slice to write.
    #
    # Returns `Nil`.
    @[AlwaysInline]
    def write_bytes(bytes : Bytes) : Nil
      @io.write(bytes)
      @position += bytes.size
    end

    # Writes a fixed-width 32-bit unsigned integer in little-endian byte order
    # without heap allocation.
    #
    # *value* - The `UInt32` value to encode.
    #
    # Returns `Nil`.
    @[AlwaysInline]
    def write_u32_le(value : UInt32) : Nil
      buf = uninitialized StaticArray(UInt8, 4)
      IO::ByteFormat::LittleEndian.encode(value, buf.to_slice)
      write_bytes(buf.to_slice)
    end

    # Writes a fixed-width 64-bit unsigned integer in little-endian byte order
    # without heap allocation.
    #
    # *value* - The `UInt64` value to encode.
    #
    # Returns `Nil`.
    @[AlwaysInline]
    def write_u64_le(value : UInt64) : Nil
      buf = uninitialized StaticArray(UInt8, 8)
      IO::ByteFormat::LittleEndian.encode(value, buf.to_slice)
      write_bytes(buf.to_slice)
    end

    # Writes an IEEE 754 32-bit floating-point number in little-endian byte order
    # without heap allocation.
    #
    # *value* - The `Float32` value to encode.
    #
    # Returns `Nil`.
    @[AlwaysInline]
    def write_f32_le(value : Float32) : Nil
      write_u32_le(value.unsafe_as(UInt32))
    end

    # Writes an IEEE 754 64-bit floating-point number in little-endian byte order
    # without heap allocation.
    #
    # *value* - The `Float64` value to encode.
    #
    # Returns `Nil`.
    @[AlwaysInline]
    def write_f64_le(value : Float64) : Nil
      write_u64_le(value.unsafe_as(UInt64))
    end

    # Writes an unsigned 64-bit integer using unsigned LEB128 encoding
    # (stack-buffered fast path).
    #
    # *value* - The `UInt64` value to encode.
    #
    # Returns `Nil`.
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

    # Writes a signed 64-bit integer using signed LEB128 encoding
    # (stack-buffered fast path).
    #
    # *value* - The `Int64` value to encode.
    #
    # Returns `Nil`.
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

    # Writes a `UInt32` using unsigned LEB128 encoding.
    #
    # *value* - The `UInt32` value to encode.
    #
    # Returns `Nil`.
    @[AlwaysInline]
    def write_u32(value : UInt32) : Nil
      write_unsigned_leb128(value.to_u64)
    end

    # Writes a `UInt64` using unsigned LEB128 encoding.
    #
    # *value* - The `UInt64` value to encode.
    #
    # Returns `Nil`.
    @[AlwaysInline]
    def write_u64(value : UInt64) : Nil
      write_unsigned_leb128(value)
    end

    # Writes an `Int32` using signed LEB128 encoding.
    #
    # *value* - The `Int32` value to encode.
    #
    # Returns `Nil`.
    @[AlwaysInline]
    def write_i32(value : Int32) : Nil
      write_signed_leb128(value.to_i64)
    end

    # Writes an `Int64` using signed LEB128 encoding.
    #
    # *value* - The `Int64` value to encode.
    #
    # Returns `Nil`.
    @[AlwaysInline]
    def write_i64(value : Int64) : Nil
      write_signed_leb128(value)
    end

    # Writes a length-prefixed UTF-8 encoded WebAssembly name.
    #
    # Binary format: `length:u32` followed by `length` UTF-8 bytes.
    #
    # *name* - The UTF-8 `String` to encode.
    #
    # Returns `Nil`.
    def write_name(name : String) : Nil
      bytes = name.to_slice
      write_u32(bytes.size.to_u32)
      write_bytes(bytes)
    end

    # Writes a WebAssembly value type byte.
    #
    # *type* - The `Types::ValueType` to encode.
    #
    # Returns `Nil`.
    def write_value_type(type : Types::ValueType) : Nil
      write_byte(type.value)
    end

    # Writes a result type as a length-prefixed vector of value types.
    #
    # *result_type* - The `Types::ResultType` to encode.
    #
    # Returns `Nil`.
    def write_result_type(result_type : Types::ResultType) : Nil
      write_u32(result_type.types.size.to_u32)
      result_type.types.each do |type|
        write_value_type(type)
      end
    end

    # Writes a function type (`0x60` tag followed by parameter and result types).
    #
    # *func_type* - The `Types::FuncType` to encode.
    #
    # Returns `Nil`.
    def write_func_type(func_type : Types::FuncType) : Nil
      write_byte(0x60_u8) # Function type tag
      write_result_type(func_type.params)
      write_result_type(func_type.results)
    end

    # Writes memory or table limits (supports memory32, memory64, and shared flags).
    #
    # *limits* - The `Types::Limits` to encode.
    #
    # Returns `Nil`.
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

    # Writes a linear memory type (its `Types::Limits`).
    #
    # *mem_type* - The `Types::MemType` to encode.
    #
    # Returns `Nil`.
    def write_mem_type(mem_type : Types::MemType) : Nil
      write_limits(mem_type.limits)
    end

    # Writes a table type (element reference type followed by `Types::Limits`).
    #
    # *table_type* - The `Types::TableType` to encode.
    #
    # Returns `Nil`.
    def write_table_type(table_type : Types::TableType) : Nil
      write_value_type(table_type.elem_type)
      write_limits(table_type.limits)
    end

    # Writes a global variable type (value type followed by mutability byte).
    #
    # *global_type* - The `Types::GlobalType` to encode.
    #
    # Returns `Nil`.
    def write_global_type(global_type : Types::GlobalType) : Nil
      write_value_type(global_type.value_type)
      write_byte(global_type.mutable ? 0x01_u8 : 0x00_u8)
    end

    # Writes a WebAssembly vector (a `u32` element count followed by each encoded element).
    #
    # Yields each element of *items* to *block* to encode it.
    #
    # *items* - The `Array(T)` of elements to encode.
    #
    # Returns `Nil`.
    #
    # ```
    # io = IO::Memory.new
    # writer = Awsm::Binary::Writer.new(io)
    # writer.write_vector([1_u32, 2_u32]) { |n| writer.write_u32(n) }
    # ```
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
