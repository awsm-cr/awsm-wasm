require "json"

module Awsm::Binary
  # Binary reader for WASM binary format
  #
  # Provides convenient methods for reading WASM data types from a binary stream,
  # with position tracking for error reporting.
  class Reader
    getter io : IO
    getter position : Int64
    getter filename : String?

    def initialize(@io : IO, @filename : String? = nil)
      @position = 0_i64
    end

    def to_json(json : JSON::Builder) : Nil
      json.object do
        json.field "filename", @filename
        json.field "position", @position
      end
    end

    # Read a single byte
    def read_byte : UInt8
      byte = @io.read_byte
      raise Error::UnexpectedEnd.new("byte") if byte.nil?
      @position += 1
      byte
    end

    # Read exactly n bytes
    def read_bytes(n : Int32) : Bytes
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

    # Read a UInt32 in little-endian format
    def read_u32_le : UInt32
      bytes = read_bytes(4)
      IO::ByteFormat::LittleEndian.decode(UInt32, bytes)
    end

    # Read a UInt64 in little-endian format
    def read_u64_le : UInt64
      bytes = read_bytes(8)
      IO::ByteFormat::LittleEndian.decode(UInt64, bytes)
    end

    # Read a Float32 in little-endian format
    def read_f32_le : Float32
      bytes = read_bytes(4)
      IO::ByteFormat::LittleEndian.decode(Float32, bytes)
    end

    # Read a Float64 in little-endian format
    def read_f64_le : Float64
      bytes = read_bytes(8)
      IO::ByteFormat::LittleEndian.decode(Float64, bytes)
    end

    # Read unsigned LEB128-encoded integer
    def read_unsigned_leb128 : UInt64
      LEB128.read_unsigned(@io).tap { |_| update_position }
    end

    # Read signed LEB128-encoded integer
    def read_signed_leb128 : Int64
      LEB128.read_signed(@io).tap { |_| update_position }
    end

    # Read unsigned LEB128 as UInt32
    def read_u32 : UInt32
      LEB128.read_u32(@io).tap { |_| update_position }
    end

    # Read unsigned LEB128 as UInt64
    def read_u64 : UInt64
      LEB128.read_u64(@io).tap { |_| update_position }
    end

    # Read signed LEB128 as Int32
    def read_i32 : Int32
      LEB128.read_i32(@io).tap { |_| update_position }
    end

    # Read signed LEB128 as Int64
    def read_i64 : Int64
      LEB128.read_i64(@io).tap { |_| update_position }
    end

    # Read signed 33-bit LEB128 (used for block types and heap types)
    def read_s33 : Int64
      read_i64
    end

    # Read a UTF-8 encoded string
    # Format: length (u32) followed by UTF-8 bytes
    def read_name : String
      length = read_u32
      bytes = read_bytes(length.to_i32)
      String.new(bytes)
    rescue ex : ArgumentError
      raise Error::ParseError.new("Invalid UTF-8 in name: #{ex.message}")
    end

    # Read a value type (supports Wasm 3.0 abstract & concrete reference types)
    def read_value_type : Types::ValueType
      byte = read_byte
      if byte == 0x63_u8 || byte == 0x64_u8
        # Concrete typed reference: (ref null ht) or (ref ht)
        _ht = read_heap_type
        return byte == 0x63_u8 ? Types::ValueType::TypedRefNull : Types::ValueType::TypedRef
      end
      Types::ValueType.from_byte(byte)
    end

    # Read a Wasm 3.0 heap type (s33: negative = abstract, non-negative = concrete type index)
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

    # Read a WasmGC storage type (valtype or packed i8/i16)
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

    # Read a WasmGC field type (storage_type + mutability)
    def read_field_type : Types::FieldType
      st = read_storage_type
      mut = read_byte
      raise Error::ParseError.new("Invalid field mutability: 0x#{mut.to_s(16)}") unless mut == 0x00 || mut == 0x01
      Types::FieldType.new(st, mutable: mut == 0x01)
    end

    # Read a WasmGC composite type (func 0x60, struct 0x5F, array 0x5E)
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

    # Read a WasmGC subtype (0x50 sub, 0x4F sub final, or bare composite type)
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

    # Read a Wasm 3.0 exception tag type
    def read_tag_type : Types::TagType
      attr = read_byte
      raise Error::ParseError.new("Invalid tag attribute: 0x#{attr.to_s(16)}") unless attr == 0x00_u8
      type_idx = read_u32
      Types::TagType.new(type_idx, attr)
    end

    # Read a result type (vector of value types)
    def read_result_type : Types::ResultType
      count = read_u32
      types = Array(Types::ValueType).new(count.to_i32)
      count.times do
        types << read_value_type
      end
      Types::ResultType.new(types)
    end

    # Read a function type
    def read_func_type : Types::FuncType
      tag = read_byte
      raise Error::ParseError.new("Invalid function type tag: 0x#{tag.to_s(16)}") unless tag == 0x60

      params = read_result_type
      results = read_result_type
      Types::FuncType.new(params, results)
    end

    # Read limits (supports 32-bit, 64-bit memory64/table64, and shared flags)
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

    # Read memory type
    def read_mem_type : Types::MemType
      limits = read_limits
      Types::MemType.new(limits)
    end

    # Read table type
    def read_table_type : Types::TableType
      elem_type = read_value_type
      limits = read_limits
      Types::TableType.new(limits, elem_type)
    end

    # Read global type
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

    # Read a vector (length-prefixed array)
    def read_vector(&block : -> T) : Array(T) forall T
      count = read_u32
      Array(T).new(count.to_i32) { yield }
    end

    # Check if we've reached the end of input
    #
    # Some IO wrappers used during binary parsing (e.g. size-limited section readers)
    # may not support `#peek`. In that case, treat EOF as unknown/false and rely on
    # higher-level bounds checks and section sizing.
    def eof? : Bool
      if @io.responds_to?(:peek)
        @io.peek.try(&.empty?) || false
      else
        false
      end
    end

    # Skip n bytes
    def skip(n : Int32) : Nil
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
