module Awsm::Binary
  # Writes the primitives of the binary format to an `IO`.
  #
  # ```
  # io = IO::Memory.new
  # Awsm::Binary::Writer.new(io).write_name("add")
  # io.to_slice # => Bytes[3, 97, 100, 100]
  # ```
  class Writer
    # Creates a writer that appends to *io*.
    def initialize(@io : IO)
    end

    # Yields a writer for a separate buffer and returns what it wrote.
    def with_section_buffer(& : Writer ->) : Bytes
      buffer = IO::Memory.new
      yield Writer.new(buffer)
      buffer.to_slice
    end

    # Writes what the block writes, preceded by its size in bytes.
    def write_sized(& : Writer ->) : Nil
      bytes = with_section_buffer { |writer| yield writer }
      write_u32(size(bytes))
      write_bytes(bytes)
    end

    # Writes one byte.
    def write_byte(value : UInt8) : Nil
      @io.write_byte(value)
    end

    # Writes raw bytes.
    def write_bytes(bytes : Bytes) : Nil
      @io.write(bytes)
    end

    # Writes a little-endian 32-bit integer.
    def write_u32_le(value : UInt32) : Nil
      @io.write_bytes(value, IO::ByteFormat::LittleEndian)
    end

    # Writes a little-endian 64-bit integer.
    def write_u64_le(value : UInt64) : Nil
      @io.write_bytes(value, IO::ByteFormat::LittleEndian)
    end

    # Writes a 32-bit float, preserving NaN payloads.
    def write_f32_le(value : Float32) : Nil
      write_u32_le(value.unsafe_as(UInt32))
    end

    # Writes a 64-bit float, preserving NaN payloads.
    def write_f64_le(value : Float64) : Nil
      write_u64_le(value.unsafe_as(UInt64))
    end

    # Writes a LEB128 unsigned 32-bit integer.
    def write_u32(value : UInt32) : Nil
      LEB128.write_unsigned(@io, value.to_u64)
    end

    # Writes a LEB128 unsigned 64-bit integer.
    def write_u64(value : UInt64) : Nil
      LEB128.write_unsigned(@io, value)
    end

    # Writes a LEB128 signed 32-bit integer.
    def write_i32(value : Int32) : Nil
      LEB128.write_signed(@io, value.to_i64)
    end

    # Writes a LEB128 signed 64-bit integer.
    def write_i64(value : Int64) : Nil
      LEB128.write_signed(@io, value)
    end

    # Writes a length-prefixed string. Raises `Error::ValidationError` if it
    # is not valid UTF-8.
    def write_name(name : String) : Nil
      raise Error::ValidationError.new("Name is not valid UTF-8") unless name.valid_encoding?
      write_u32(size(name.to_slice))
      write_bytes(name.to_slice)
    end

    # Writes the number of *items*, then yields each of them.
    def write_vector(items : Array(T), & : T ->) : Nil forall T
      write_u32(size(items))
      items.each { |item| yield item }
    end

    private def size(items) : UInt32
      items.size.to_u32
    end
  end
end
