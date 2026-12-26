module Awsm::Binary
  # Cursor over the bytes of a WebAssembly binary.
  #
  # Every method checks bounds: reading past the end raises
  # `Error::UnexpectedEnd` and malformed values raise `Error::ParseError`.
  #
  # ```
  # reader = Awsm::Binary::Reader.new(Bytes[0x03, 0x61, 0x64, 0x64])
  # reader.read_name # => "add"
  # reader.eof?      # => true
  # ```
  class Reader
    # Offset of the next byte to read.
    getter position : Int32 = 0

    # Creates a reader over *bytes*, which must not change while reading.
    def initialize(@bytes : Bytes)
    end

    # Creates a reader over everything left in *io*.
    def self.new(io : IO) : self
      new(io.getb_to_end)
    end

    # Whether all bytes were read.
    def eof? : Bool
      @position >= @bytes.size
    end

    # Number of bytes left.
    def remaining : Int32
      @bytes.size - @position
    end

    # Returns the next byte without consuming it.
    def peek_byte : UInt8
      raise Error::UnexpectedEnd.new("byte") if eof?
      @bytes.unsafe_fetch(@position)
    end

    # Reads one byte.
    @[AlwaysInline]
    def read_byte : UInt8
      byte = peek_byte
      @position += 1
      byte
    end

    # Reads *count* bytes as a view of the underlying buffer.
    def read_slice(count : Int) : Bytes
      raise Error::UnexpectedEnd.new("bytes") unless 0 <= count <= remaining
      slice = @bytes[@position, count]
      @position += count.to_i32
      slice
    end

    # Reads *count* bytes into a new buffer.
    def read_bytes(count : Int) : Bytes
      read_slice(count).dup
    end

    # Reads a sub-reader over a `u32` byte count followed by that many bytes.
    def read_sized : Reader
      Reader.new(read_slice(read_u32))
    end

    # Reads four bytes as a little-endian integer.
    def read_u32_le : UInt32
      IO::ByteFormat::LittleEndian.decode(UInt32, read_slice(4))
    end

    # Reads eight bytes as a little-endian integer.
    def read_u64_le : UInt64
      IO::ByteFormat::LittleEndian.decode(UInt64, read_slice(8))
    end

    # Reads a 32-bit float, preserving NaN payloads.
    def read_f32_le : Float32
      read_u32_le.unsafe_as(Float32)
    end

    # Reads a 64-bit float, preserving NaN payloads.
    def read_f64_le : Float64
      read_u64_le.unsafe_as(Float64)
    end

    # Reads a LEB128 unsigned 32-bit integer.
    def read_u32 : UInt32
      LEB128.decode_unsigned(32) { read_byte }.to_u32
    end

    # Reads a LEB128 unsigned 64-bit integer.
    def read_u64 : UInt64
      LEB128.decode_unsigned(64) { read_byte }
    end

    # Reads a LEB128 signed 32-bit integer.
    def read_i32 : Int32
      LEB128.decode_signed(32) { read_byte }.to_i32
    end

    # Reads a LEB128 signed 33-bit integer.
    def read_s33 : Int64
      LEB128.decode_signed(33) { read_byte }
    end

    # Reads a LEB128 signed 64-bit integer.
    def read_i64 : Int64
      LEB128.decode_signed(64) { read_byte }
    end

    # Reads a length-prefixed UTF-8 string.
    def read_name : String
      bytes = read_slice(read_u32)
      raise Error::ParseError.new("malformed UTF-8 encoding") unless Unicode.valid?(bytes)
      String.new(bytes)
    end

    # Elements to make room for before any was read.
    private INITIAL_CAPACITY = 4096

    # Reads a `u32` element count followed by that many elements, each read by
    # the block, which must consume at least one byte.
    def read_vector(& : -> T) : Array(T) forall T
      count = read_u32
      # Rejecting impossible counts up front, and making room for more elements only
      # once there are some, keeps allocation proportional to the input.
      raise Error::UnexpectedEnd.new("vector") if count > remaining
      Work.spend(count)
      items = Array(T).new(Math.min(count, INITIAL_CAPACITY))
      count.times { items << yield }
      items
    end
  end
end
