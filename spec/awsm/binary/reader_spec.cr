require "../../spec_helper"

describe Awsm::Binary::Reader do
  describe "#read_byte" do
    it "reads a single byte" do
      io = IO::Memory.new(Bytes[0x42, 0x43])
      reader = Awsm::Binary::Reader.new(io)
      reader.read_byte.should eq(0x42)
      reader.read_byte.should eq(0x43)
    end

    it "raises on unexpected end" do
      io = IO::Memory.new(Bytes.empty)
      reader = Awsm::Binary::Reader.new(io)
      expect_raises(Awsm::Error::UnexpectedEnd) do
        reader.read_byte
      end
    end
  end

  describe "#read_bytes" do
    it "reads multiple bytes" do
      io = IO::Memory.new(Bytes[0x01, 0x02, 0x03, 0x04])
      reader = Awsm::Binary::Reader.new(io)
      bytes = reader.read_bytes(3)
      bytes.should eq(Bytes[0x01, 0x02, 0x03])
    end
  end

  describe "#read_u32_le" do
    it "reads UInt32 in little-endian" do
      io = IO::Memory.new(Bytes[0x01, 0x02, 0x03, 0x04])
      reader = Awsm::Binary::Reader.new(io)
      reader.read_u32_le.should eq(0x04030201_u32)
    end
  end

  describe "#read_f32_le" do
    it "reads Float32 in little-endian" do
      io = IO::Memory.new
      IO::ByteFormat::LittleEndian.encode(3.14_f32, io)
      io.rewind
      reader = Awsm::Binary::Reader.new(io)
      reader.read_f32_le.should be_close(3.14_f32, 0.001)
    end
  end

  describe "#read_u32" do
    it "reads LEB128 encoded UInt32" do
      io = IO::Memory.new(Bytes[0xE5, 0x8E, 0x26]) # 624485
      reader = Awsm::Binary::Reader.new(io)
      reader.read_u32.should eq(624485_u32)
    end
  end

  describe "#read_i32" do
    it "reads LEB128 encoded Int32" do
      io = IO::Memory.new(Bytes[0x9B, 0xF1, 0x59]) # -624485
      reader = Awsm::Binary::Reader.new(io)
      reader.read_i32.should eq(-624485_i32)
    end
  end

  describe "#read_name" do
    it "reads a UTF-8 string" do
      io = IO::Memory.new
      Awsm::LEB128.write_u32(io, 5_u32)
      io.write("hello".to_slice)
      io.rewind
      reader = Awsm::Binary::Reader.new(io)
      reader.read_name.should eq("hello")
    end
  end

  describe "#read_value_type" do
    it "reads value types" do
      io = IO::Memory.new(Bytes[0x7F, 0x7E, 0x7D, 0x7C])
      reader = Awsm::Binary::Reader.new(io)
      reader.read_value_type.should eq(Awsm::Types::ValueType::I32)
      reader.read_value_type.should eq(Awsm::Types::ValueType::I64)
      reader.read_value_type.should eq(Awsm::Types::ValueType::F32)
      reader.read_value_type.should eq(Awsm::Types::ValueType::F64)
    end
  end

  describe "#read_result_type" do
    it "reads result types" do
      io = IO::Memory.new
      Awsm::LEB128.write_u32(io, 2_u32)
      io.write_byte(0x7F) # i32
      io.write_byte(0x7E) # i64
      io.rewind
      reader = Awsm::Binary::Reader.new(io)
      result_type = reader.read_result_type
      result_type.size.should eq(2)
      result_type[0].should eq(Awsm::Types::ValueType::I32)
      result_type[1].should eq(Awsm::Types::ValueType::I64)
    end
  end

  describe "#read_composite_type" do
    it "reads function types" do
      io = IO::Memory.new
      io.write_byte(0x60)               # func type tag
      Awsm::LEB128.write_u32(io, 2_u32) # 2 params
      io.write_byte(0x7F)               # i32
      io.write_byte(0x7F)               # i32
      Awsm::LEB128.write_u32(io, 1_u32) # 1 result
      io.write_byte(0x7F)               # i32
      io.rewind
      reader = Awsm::Binary::Reader.new(io)
      func_type = reader.read_composite_type.as(Awsm::Types::FuncType)
      func_type.params.size.should eq(2)
      func_type.results.size.should eq(1)
    end
  end

  describe "#read_limits" do
    it "reads limits with min only" do
      io = IO::Memory.new
      io.write_byte(0x00)
      Awsm::LEB128.write_u32(io, 10_u32)
      io.rewind
      reader = Awsm::Binary::Reader.new(io)
      limits = reader.read_limits
      limits.min.should eq(10_u32)
      limits.max.should be_nil
    end

    it "reads limits with min and max" do
      io = IO::Memory.new
      io.write_byte(0x01)
      Awsm::LEB128.write_u32(io, 10_u32)
      Awsm::LEB128.write_u32(io, 100_u32)
      io.rewind
      reader = Awsm::Binary::Reader.new(io)
      limits = reader.read_limits
      limits.min.should eq(10_u32)
      limits.max.should eq(100_u32)
    end
  end

  describe "#read_vector" do
    it "reads a vector using a block" do
      io = IO::Memory.new
      Awsm::LEB128.write_u32(io, 3_u32)
      io.write_byte(0x7F)
      io.write_byte(0x7E)
      io.write_byte(0x7D)
      io.rewind
      reader = Awsm::Binary::Reader.new(io)
      vec = reader.read_vector { reader.read_value_type }
      vec.size.should eq(3)
      vec[0].should eq(Awsm::Types::ValueType::I32)
      vec[1].should eq(Awsm::Types::ValueType::I64)
      vec[2].should eq(Awsm::Types::ValueType::F32)
    end
  end

  it "bounds every read" do
    {% for call in ["read_byte", "peek_byte", "read_u32_le", "read_u64_le", "read_f64_le", "read_u32", "read_u64",
                    "read_i64", "read_s33", "read_name", "read_value_type", "read_heap_type", "read_sub_type", "read_sized"] %}
      expect_raises(Awsm::Error::UnexpectedEnd) { Awsm::Binary::Reader.new(Bytes.empty).{{call.id}} }
    {% end %}
    expect_raises(Awsm::Error::UnexpectedEnd) { Awsm::Binary::Reader.new(Bytes[1]).read_slice(-1) }
    expect_raises(Awsm::Error::UnexpectedEnd) { Awsm::Binary::Reader.new(Bytes[1]).read_slice(UInt32::MAX) }
    expect_raises(Awsm::Error::UnexpectedEnd) do
      reader = Awsm::Binary::Reader.new(Bytes[0xFF, 0xFF, 0xFF, 0xFF, 0x0F, 0x00])
      reader.read_vector { reader.read_byte }
    end
  end

  it "rejects malformed values" do
    {
      "name"        => Bytes[1, 0xFF],
      "heap_type"   => Bytes[0x40],
      "ref_type"    => Bytes[0x7F],
      "value_type"  => Bytes[0x40],
      "limits"      => Bytes[2, 0],
      "global_type" => Bytes[0x7F, 2],
      "tag_type"    => Bytes[1, 0],
      "sub_type"    => Bytes[0x5D],
      "block_type"  => Bytes[0xC0, 0x7F],
    }.each do |method, bytes|
      reader = Awsm::Binary::Reader.new(bytes)
      expect_raises(Awsm::Error::ParseError) do
        case method
        when "name"        then reader.read_name
        when "heap_type"   then reader.read_heap_type
        when "ref_type"    then reader.read_ref_type
        when "value_type"  then reader.read_value_type
        when "limits"      then reader.read_limits
        when "global_type" then reader.read_global_type
        when "tag_type"    then reader.read_tag_type
        when "sub_type"    then reader.read_sub_type
        when "block_type"  then reader.read_block_type
        end
      end
    end
  end

  it "tracks its position" do
    reader = Awsm::Binary::Reader.new(Bytes[2, 7, 8, 9])
    reader.read_sized.read_bytes(2).should eq(Bytes[7, 8])
    {reader.position, reader.remaining, reader.eof?}.should eq({3, 1, false})
  end
end
