require "json"

# Binary format parsing and encoding for WebAssembly (`.wasm`) modules.
#
# ```
# reader = Awsm::Binary::Reader.new(Bytes[0x00, 0x61, 0x73, 0x6D])
# magic = reader.read_u32_le
# ```
module Awsm::Binary
  # Binary reader for the WebAssembly binary format.
  #
  # Provides low-level and type-level methods for decoding WebAssembly primitives
  # (fixed-width integers, floats, LEB128 integers, UTF-8 names, value types,
  # composite/GC types, limits, and length-prefixed vectors) from an `IO` or
  # `Bytes` slice, with byte-position tracking for error reporting.
  #
  # ```
  # reader = Awsm::Binary::Reader.new(Bytes[0x2A, 0x03, 0x66, 0x6F, 0x6F])
  # value = reader.read_u32 # => 42_u32
  # name = reader.read_name # => "foo"
  # ```
  class Reader
    # Underlying `IO` stream being read.
    getter io : IO

    # Current byte offset from the start of the stream.
    getter position : Int64

    # Optional source filename used for error reporting.
    getter filename : String?
    @buf : Bytes?
    @buf_pos : Int32

    # Creates a new `Reader` wrapping an `IO` stream.
    #
    # When *io* is an `IO::Memory` positioned at offset `0`, the reader enables a
    # zero-dispatch fast path directly over its underlying byte slice.
    #
    # *io* - The `IO` stream to read binary WebAssembly data from.
    # *filename* - Optional source filename for diagnostics.
    #
    # ```
    # io = IO::Memory.new(Bytes[0x01, 0x02])
    # reader = Awsm::Binary::Reader.new(io, "example.wasm")
    # ```
    def initialize(@io : IO, @filename : String? = nil)
      @position = 0_i64
      if (mem = @io.as?(IO::Memory)) && mem.pos == 0
        @buf = mem.to_slice
        @buf_pos = 0
      else
        @buf = nil
        @buf_pos = 0
      end
    end

    # Creates a new `Reader` directly backed by a `Bytes` slice.
    #
    # *bytes* - The raw byte slice to read from.
    # *filename* - Optional source filename for diagnostics.
    #
    # ```
    # reader = Awsm::Binary::Reader.new(Bytes[0x41, 0x2A], "snippet.wasm")
    # ```
    def initialize(bytes : Bytes, @filename : String? = nil)
      @io = IO::Memory.new(bytes, writeable: false)
      @position = 0_i64
      @buf = bytes
      @buf_pos = 0
    end

    # Serializes the reader's diagnostic metadata (`filename` and `position`) to JSON.
    #
    # *json* - The `JSON::Builder` to write the object fields into.
    #
    # Returns `Nil`.
    def to_json(json : JSON::Builder) : Nil
      json.object do
        json.field "filename", @filename
        json.field "position", @position
      end
    end

    # Reads a single unsigned byte from the stream (zero-dispatch fast path on `Bytes`).
    #
    # Returns the next `UInt8` byte. Raises `Error::UnexpectedEnd` if at EOF.
    @[AlwaysInline]
    def read_byte : UInt8
      if buf = @buf
        raise Error::UnexpectedEnd.new("byte") if @buf_pos >= buf.size
        b = buf.unsafe_fetch(@buf_pos)
        @buf_pos += 1
        @position = @buf_pos.to_i64
        return b
      end
      byte = @io.read_byte
      raise Error::UnexpectedEnd.new("byte") if byte.nil?
      @position += 1
      byte
    end

    # Reads *n* bytes, returning a zero-copy sub-slice when backed by `Bytes`, or
    # allocating a new `Bytes` buffer otherwise.
    #
    # *n* - Number of bytes to read.
    #
    # Returns a `Bytes` slice of length *n*. Raises `Error::UnexpectedEnd` if fewer
    # than *n* bytes remain or if *n* is negative.
    def read_slice(n : Int32) : Bytes
      if buf = @buf
        raise Error::UnexpectedEnd.new("bytes") if n < 0 || @buf_pos + n > buf.size
        slice = buf[@buf_pos, n]
        @buf_pos += n
        @position = @buf_pos.to_i64
        return slice
      end
      read_bytes(n)
    end

    # Reads exactly *n* bytes into a newly allocated `Bytes` buffer.
    #
    # *n* - Number of bytes to read.
    #
    # Returns a newly allocated `Bytes` of length *n*. Raises `Error::UnexpectedEnd`
    # if EOF is reached before *n* bytes are read or if *n* is negative.
    def read_bytes(n : Int32) : Bytes
      if buf = @buf
        raise Error::UnexpectedEnd.new("bytes") if n < 0 || @buf_pos + n > buf.size
        res = Bytes.new(n)
        buf[@buf_pos, n].copy_to(res) if n > 0
        @buf_pos += n
        @position = @buf_pos.to_i64
        return res
      end

      bytes = Bytes.new(n)

      offset = 0
      while offset < n
        # Read into the remaining slice
        read_n = @io.read(bytes[offset, n - offset])

        # `IO#read` returns 0 at EOF for many IOs; treat as short read/EOF
        break if read_n == 0

        offset += read_n
      end

      raise Error::UnexpectedEnd.new("bytes") if offset != n
      @position += n
      bytes
    end

    # Reads a fixed-width 32-bit unsigned integer in little-endian byte order.
    #
    # Returns the decoded `UInt32`. Raises `Error::UnexpectedEnd` if fewer than 4 bytes remain.
    @[AlwaysInline]
    def read_u32_le : UInt32
      if buf = @buf
        raise Error::UnexpectedEnd.new("bytes") if @buf_pos + 4 > buf.size
        val = IO::ByteFormat::LittleEndian.decode(UInt32, buf[@buf_pos, 4])
        @buf_pos += 4
        @position = @buf_pos.to_i64
        return val
      end
      bytes = read_bytes(4)
      IO::ByteFormat::LittleEndian.decode(UInt32, bytes)
    end

    # Reads a fixed-width 64-bit unsigned integer in little-endian byte order.
    #
    # Returns the decoded `UInt64`. Raises `Error::UnexpectedEnd` if fewer than 8 bytes remain.
    @[AlwaysInline]
    def read_u64_le : UInt64
      if buf = @buf
        raise Error::UnexpectedEnd.new("bytes") if @buf_pos + 8 > buf.size
        val = IO::ByteFormat::LittleEndian.decode(UInt64, buf[@buf_pos, 8])
        @buf_pos += 8
        @position = @buf_pos.to_i64
        return val
      end
      bytes = read_bytes(8)
      IO::ByteFormat::LittleEndian.decode(UInt64, bytes)
    end

    # Reads an IEEE 754 32-bit floating-point number in little-endian byte order.
    #
    # Returns the decoded `Float32`. Raises `Error::UnexpectedEnd` if fewer than 4 bytes remain.
    @[AlwaysInline]
    def read_f32_le : Float32
      read_u32_le.unsafe_as(Float32)
    end

    # Reads an IEEE 754 64-bit floating-point number in little-endian byte order.
    #
    # Returns the decoded `Float64`. Raises `Error::UnexpectedEnd` if fewer than 8 bytes remain.
    @[AlwaysInline]
    def read_f64_le : Float64
      read_u64_le.unsafe_as(Float64)
    end

    # Reads an unsigned LEB128-encoded 64-bit integer.
    #
    # Returns the decoded `UInt64`. Raises `Error::ParseError` on overflow or
    # overlong encoding, or `Error::UnexpectedEnd` on truncated input.
    def read_unsigned_leb128 : UInt64
      if buf = @buf
        b0 = read_byte
        return b0.to_u64 if b0 < 0x80_u8
        result = (b0 & 0x7F_u8).to_u64
        shift = 7_u32
        loop do
          b = read_byte
          if shift == 63 && b > 1_u8
            raise Error::ParseError.new("LEB128 integer overflow")
          end
          result |= (b & 0x7F_u8).to_u64 << shift
          return result if b < 0x80_u8
          shift += 7_u32
          raise Error::ParseError.new("LEB128 integer representation too long") if shift > 63
        end
      end
      LEB128.read_unsigned(@io).tap { |_| update_position }
    end

    # Reads a signed LEB128-encoded 64-bit integer.
    #
    # Returns the decoded `Int64`. Raises `Error::ParseError` on overlong encoding,
    # or `Error::UnexpectedEnd` on truncated input.
    def read_signed_leb128 : Int64
      if buf = @buf
        b0 = read_byte
        if b0 < 0x80_u8
          return (b0 & 0x40_u8) != 0 ? (b0.to_i64 | -128_i64) : b0.to_i64
        end
        result = (b0 & 0x7F_u8).to_u64
        shift = 7_u32
        loop do
          b = read_byte
          result |= (b & 0x7F_u8).to_u64 << shift
          shift += 7_u32
          if b < 0x80_u8
            if shift < 64 && (b & 0x40_u8) != 0
              result |= (~0_u64) << shift
            end
            return result.unsafe_as(Int64)
          end
          raise Error::ParseError.new("LEB128 integer representation too long") if shift >= 70
        end
      end
      LEB128.read_signed(@io).tap { |_| update_position }
    end

    # Reads an unsigned LEB128-encoded integer as a `UInt32` (with a 1-byte fast path).
    #
    # Returns the decoded `UInt32`. Raises `Error::ParseError` if the value exceeds
    # `UInt32::MAX`, or `Error::UnexpectedEnd` on truncated input.
    @[AlwaysInline]
    def read_u32 : UInt32
      if buf = @buf
        raise Error::UnexpectedEnd.new("byte") if @buf_pos >= buf.size
        b0 = buf.unsafe_fetch(@buf_pos)
        if b0 < 0x80_u8
          @buf_pos += 1
          @position = @buf_pos.to_i64
          return b0.to_u32
        end
        val = read_unsigned_leb128
        raise Error::ParseError.new("LEB128 value #{val} exceeds UInt32::MAX") if val > UInt32::MAX
        return val.to_u32
      end
      LEB128.read_u32(@io).tap { |_| update_position }
    end

    # Reads an unsigned LEB128-encoded integer as a `UInt64`.
    #
    # Returns the decoded `UInt64`. Raises `Error::ParseError` on overflow or
    # `Error::UnexpectedEnd` on truncated input.
    def read_u64 : UInt64
      return read_unsigned_leb128 if @buf
      LEB128.read_u64(@io).tap { |_| update_position }
    end

    # Reads a signed LEB128-encoded integer as an `Int32` (with a 1-byte fast path).
    #
    # Returns the decoded `Int32`. Raises `Error::ParseError` if the value is outside
    # the `Int32` range, or `Error::UnexpectedEnd` on truncated input.
    @[AlwaysInline]
    def read_i32 : Int32
      if buf = @buf
        raise Error::UnexpectedEnd.new("byte") if @buf_pos >= buf.size
        b0 = buf.unsafe_fetch(@buf_pos)
        if b0 < 0x80_u8
          @buf_pos += 1
          @position = @buf_pos.to_i64
          return (b0 & 0x40_u8) != 0 ? (b0.to_i32 | -128_i32) : b0.to_i32
        end
        val = read_signed_leb128
        raise Error::ParseError.new("LEB128 value #{val} out of Int32 range") if val < Int32::MIN || val > Int32::MAX
        return val.to_i32
      end
      LEB128.read_i32(@io).tap { |_| update_position }
    end

    # Reads a signed LEB128-encoded integer as an `Int64`.
    #
    # Returns the decoded `Int64`. Raises `Error::ParseError` on overlong encoding
    # or `Error::UnexpectedEnd` on truncated input.
    def read_i64 : Int64
      return read_signed_leb128 if @buf
      LEB128.read_i64(@io).tap { |_| update_position }
    end

    # Reads a signed 33-bit LEB128 integer (used for WebAssembly block types and heap types).
    #
    # Returns the decoded value as an `Int64`.
    def read_s33 : Int64
      read_i64
    end

    # Reads a length-prefixed UTF-8 encoded WebAssembly name.
    #
    # Binary format: `length:u32` followed by `length` UTF-8 bytes.
    #
    # Returns the decoded `String`. Raises `Error::ParseError` if the bytes are not
    # valid UTF-8, or `Error::UnexpectedEnd` on truncated input.
    def read_name : String
      length = read_u32
      bytes = read_slice(length.to_i32)
      String.new(bytes)
    rescue ex : ArgumentError
      raise Error::ParseError.new("Invalid UTF-8 in name: #{ex.message}")
    end

    # Reads a WebAssembly value type, including Wasm 3.0 abstract and concrete reference types.
    #
    # Returns the decoded `Types::ValueType`.
    def read_value_type : Types::ValueType
      byte = read_byte
      if byte == 0x63_u8 || byte == 0x64_u8
        # Concrete typed reference: (ref null ht) or (ref ht)
        _ht = read_heap_type
        return byte == 0x63_u8 ? Types::ValueType::TypedRefNull : Types::ValueType::TypedRef
      end
      Types::ValueType.from_byte(byte)
    end

    # Reads a Wasm 3.0 heap type encoded as a signed 33-bit LEB128 integer.
    #
    # Negative values denote abstract heap types; non-negative values denote concrete
    # type indices in the module's type section.
    #
    # Returns the decoded `Types::HeapType`. Raises `Error::ParseError` if an
    # abstract heap type byte is unrecognized.
    def read_heap_type : Types::HeapType
      val = read_s33
      if val < 0
        byte = (val & 0x7F).to_u8
        at = Types::AbstractHeapType.from_value?(byte)
        raise Error::ParseError.new("Invalid abstract heap type: 0x#{byte.to_s(16)}") unless at
        Types::HeapType.abstract(at)
      else
        Types::HeapType.concrete(val.to_u32)
      end
    end

    # Reads a WasmGC storage type (a value type, typed reference, or packed `i8`/`i16`).
    #
    # Returns the decoded `Types::StorageType`.
    def read_storage_type : Types::StorageType
      byte = read_byte
      case byte
      when 0x78_u8 then Types::PackedType::I8
      when 0x77_u8 then Types::PackedType::I16
      when 0x63_u8 then Types::RefType.new(read_heap_type, nullable: true)
      when 0x64_u8 then Types::RefType.new(read_heap_type, nullable: false)
      else              Types::ValueType.from_byte(byte)
      end
    end

    # Reads a WasmGC struct/array field type (storage type followed by mutability flag).
    #
    # Returns the decoded `Types::FieldType`. Raises `Error::ParseError` if the
    # mutability byte is neither `0x00` nor `0x01`.
    def read_field_type : Types::FieldType
      st = read_storage_type
      mut = read_byte
      raise Error::ParseError.new("Invalid field mutability: 0x#{mut.to_s(16)}") unless mut == 0x00 || mut == 0x01
      Types::FieldType.new(st, mutable: mut == 0x01)
    end

    # Reads a WasmGC composite type given its already-consumed leading tag byte.
    #
    # Supports function (`0x60`), struct (`0x5F`), and array (`0x5E`) composite types.
    #
    # *tag* - Leading composite type tag byte (`0x60`, `0x5F`, or `0x5E`).
    #
    # Returns the decoded `Types::CompositeType`. Raises `Error::ParseError` for unknown tags.
    def read_composite_type(tag : UInt8) : Types::CompositeType
      case tag
      when 0x60_u8
        params = read_result_type
        results = read_result_type
        Types::FuncType.new(params, results)
      when 0x5F_u8
        fields = read_vector { read_field_type }
        Types::StructType.new(fields)
      when 0x5E_u8
        elem = read_field_type
        Types::ArrayType.new(elem)
      else
        raise Error::ParseError.new("Invalid composite type tag: 0x#{tag.to_s(16)}")
      end
    end

    # Reads a WasmGC subtype definition (`0x50` non-final `sub`, `0x4F` `sub final`,
    # or a bare composite type treated as final with no supertypes).
    #
    # Returns the decoded `Types::SubType`.
    def read_sub_type : Types::SubType
      tag = read_byte
      case tag
      when 0x50_u8 # sub (non-final)
        supers = read_vector { read_u32 }
        comp = read_composite_type(read_byte)
        Types::SubType.new(comp, is_final: false, super_types: supers)
      when 0x4F_u8 # sub final
        supers = read_vector { read_u32 }
        comp = read_composite_type(read_byte)
        Types::SubType.new(comp, is_final: true, super_types: supers)
      else
        comp = read_composite_type(tag)
        Types::SubType.new(comp, is_final: true)
      end
    end

    # Reads a Wasm 3.0 exception tag type (attribute byte `0x00` followed by a type index).
    #
    # Returns the decoded `Types::TagType`. Raises `Error::ParseError` if the
    # attribute byte is not `0x00`.
    def read_tag_type : Types::TagType
      attr = read_byte
      raise Error::ParseError.new("Invalid tag attribute: 0x#{attr.to_s(16)}") unless attr == 0x00_u8
      type_idx = read_u32
      Types::TagType.new(type_idx, attr)
    end

    # Reads a result type encoded as a length-prefixed vector of value types.
    #
    # Returns the decoded `Types::ResultType`.
    def read_result_type : Types::ResultType
      count = read_u32
      types = Array(Types::ValueType).new(count.to_i32)
      count.times do
        types << read_value_type
      end
      Types::ResultType.new(types)
    end

    # Reads a function type (`0x60` tag followed by parameter and result types).
    #
    # Returns the decoded `Types::FuncType`. Raises `Error::ParseError` if the
    # leading tag byte is not `0x60`.
    def read_func_type : Types::FuncType
      tag = read_byte
      raise Error::ParseError.new("Invalid function type tag: 0x#{tag.to_s(16)}") unless tag == 0x60

      params = read_result_type
      results = read_result_type
      Types::FuncType.new(params, results)
    end

    # Reads memory or table limits (supports 32-bit, 64-bit memory64/table64, and shared flags).
    #
    # Returns the decoded `Types::Limits`. Raises `Error::ParseError` for invalid flags bytes.
    def read_limits : Types::Limits
      flags = read_byte
      case flags
      when 0x00
        min = read_u32.to_u64
        Types::Limits.new(min)
      when 0x01
        min = read_u32.to_u64
        max = read_u32.to_u64
        Types::Limits.new(min, max)
      when 0x02
        min = read_u32.to_u64
        Types::Limits.new(min, shared: true)
      when 0x03
        min = read_u32.to_u64
        max = read_u32.to_u64
        Types::Limits.new(min, max, shared: true)
      when 0x04
        min = read_u64
        Types::Limits.new(min, memory64: true)
      when 0x05
        min = read_u64
        max = read_u64
        Types::Limits.new(min, max, memory64: true)
      when 0x06
        min = read_u64
        Types::Limits.new(min, memory64: true, shared: true)
      when 0x07
        min = read_u64
        max = read_u64
        Types::Limits.new(min, max, memory64: true, shared: true)
      else
        raise Error::ParseError.new("Invalid limits flags: 0x#{flags.to_s(16)}")
      end
    end

    # Reads a linear memory type (its `Types::Limits`).
    #
    # Returns the decoded `Types::MemType`.
    def read_mem_type : Types::MemType
      limits = read_limits
      Types::MemType.new(limits)
    end

    # Reads a table type (element reference type followed by `Types::Limits`).
    #
    # Returns the decoded `Types::TableType`.
    def read_table_type : Types::TableType
      elem_type = read_value_type
      limits = read_limits
      Types::TableType.new(limits, elem_type)
    end

    # Reads a global variable type (value type followed by mutability flag).
    #
    # Returns the decoded `Types::GlobalType`. Raises `Error::ParseError` if the
    # mutability byte is neither `0x00` nor `0x01`.
    def read_global_type : Types::GlobalType
      value_type = read_value_type
      mutability = read_byte
      case mutability
      when 0x00
        Types::GlobalType.new(value_type, false)
      when 0x01
        Types::GlobalType.new(value_type, true)
      else
        raise Error::ParseError.new("Invalid mutability: 0x#{mutability.to_s(16)}")
      end
    end

    # Reads a WebAssembly vector (a `u32` element count followed by that many elements).
    #
    # Yields to *block* once per element to decode each item.
    #
    # Returns an `Array(T)` containing all decoded elements.
    #
    # ```
    # reader = Awsm::Binary::Reader.new(Bytes[0x02, 0x0A, 0x14])
    # nums = reader.read_vector { reader.read_u32 } # => [10_u32, 20_u32]
    # ```
    def read_vector(&block : -> T) : Array(T) forall T
      count = read_u32
      Array(T).new(count.to_i32) { yield }
    end

    # Returns `true` if the reader has reached the end of input, `false` otherwise.
    #
    # Some `IO` wrappers used during binary parsing may not support `#peek`; in that
    # case this method returns `false` and callers rely on explicit section sizing.
    def eof? : Bool
      if buf = @buf
        return @buf_pos >= buf.size
      end
      if @io.responds_to?(:peek)
        @io.peek.try(&.empty?) || false
      else
        false
      end
    end

    # Advances the reader forward by *n* bytes, discarding the skipped bytes.
    #
    # *n* - Number of bytes to skip.
    #
    # Returns `Nil`. Raises `Error::UnexpectedEnd` if fewer than *n* bytes remain
    # or if *n* is negative.
    def skip(n : Int32) : Nil
      if buf = @buf
        raise Error::UnexpectedEnd.new("bytes") if n < 0 || @buf_pos + n > buf.size
        @buf_pos += n
        @position = @buf_pos.to_i64
        return
      end
      read_bytes(n)
      nil
    end

    private def update_position
      # LEB128 reading updates the IO position but not our position tracker.
      # We need to sync them, but only if the underlying IO supports `#pos` AND
      # calling it is safe (some IO wrappers define `#pos` but raise at runtime).
      begin
        if @io.responds_to?(:pos)
          @position = @io.pos.to_i64
        end
      rescue
        # If the IO doesn't support pos (or can't report it), we can't track accurately.
        # This is fine for most cases as we mainly use position for error reporting.
      end
    end
  end
end
