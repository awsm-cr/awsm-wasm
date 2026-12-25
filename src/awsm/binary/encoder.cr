require "./instruction_encoder"

# The binary format of core modules. See `Binary::Parser` and `Binary::Encoder`.
module Awsm::Binary
  # Encodes modules in the WebAssembly binary format.
  #
  # Integers are written in their shortest form and empty sections are
  # omitted, so encoding a parsed module may produce fewer bytes than the
  # original, but always the same module.
  #
  # ```
  # bytes = Awsm::Binary::Encoder.encode(Awsm::AST::Module.new)
  # bytes # => Bytes[0, 97, 115, 109, 1, 0, 0, 0]
  # ```
  module Encoder
    extend self

    # Encodes *mod* and returns the bytes.
    def encode(mod : AST::Module) : Bytes
      io = IO::Memory.new
      encode(mod, io)
      io.to_slice
    end

    # Encodes *mod* to *io*.
    def encode(mod : AST::Module, io : IO) : Nil
      writer = Writer.new(io)
      writer.write_u32_le(Parser::MAGIC_NUMBER)
      writer.write_u32_le(Parser::VERSION)
      code, uses_data_segments = encode_code(writer, mod)
      write_custom_sections(writer, mod, nil)
      AST::SectionKind.each do |kind|
        case kind
        in .type?
          section(writer, kind, mod.types.groups) { |sub, group| sub.write_rec_group(group.map { |index| mod.types[index] }) }
        in .import?   then section(writer, kind, mod.imports) { |sub, import| encode_import(sub, import) }
        in .function? then section(writer, kind, mod.functions) { |sub, function| sub.write_u32(function.type_idx) }
        in .table?    then section(writer, kind, mod.tables) { |sub, table| encode_table(sub, table) }
        in .memory?   then section(writer, kind, mod.memories) { |sub, memory| sub.write_mem_type(memory) }
        in .tag?      then section(writer, kind, mod.tags) { |sub, tag| sub.write_tag_type(tag) }
        in .global?   then section(writer, kind, mod.globals) { |sub, global| encode_global(sub, global) }
        in .export?   then section(writer, kind, mod.exports) { |sub, export| encode_export(sub, export) }
        in .start?    then mod.start.try { |index| number_section(writer, kind, index) }
        in .element?  then section(writer, kind, mod.elements) { |sub, element| encode_element(sub, element) }
        in .data_count?
          number_section(writer, kind, mod.data.size.to_u32) if uses_data_segments
        in .code?
          section(writer, kind, code) { |sub, function| sub.write_bytes(function) }
        in .data? then section(writer, kind, mod.data) { |sub, data| encode_data(sub, data) }
        end
        write_custom_sections(writer, mod, kind)
      end
    end

    private def section(writer : Writer, kind : AST::SectionKind, items : Array(T), & : Writer, T ->) : Nil forall T
      return if items.empty?
      writer.write_byte(kind.id)
      writer.write_sized do |sub|
        sub.write_vector(items) { |item| yield sub, item }
      end
    end

    private def number_section(writer : Writer, kind : AST::SectionKind, value : UInt32) : Nil
      writer.write_byte(kind.id)
      writer.write_sized(&.write_u32(value))
    end

    private def write_custom_sections(writer : Writer, mod : AST::Module, after : AST::SectionKind?) : Nil
      mod.custom_sections.each do |custom|
        next unless custom.after == after
        writer.write_byte(0_u8)
        writer.write_sized do |sub|
          sub.write_name(custom.name)
          sub.write_bytes(custom.data)
        end
      end
    end

    private def encode_import(writer : Writer, import : AST::Import) : Nil
      writer.write_name(import.module_name)
      writer.write_name(import.name)
      writer.write_byte(import.kind.value)
      case descriptor = import.descriptor
      in AST::Import::FunctionImport then writer.write_u32(descriptor.type_idx)
      in AST::Import::TableImport    then writer.write_table_type(descriptor.table_type)
      in AST::Import::MemoryImport   then writer.write_mem_type(descriptor.mem_type)
      in AST::Import::GlobalImport   then writer.write_global_type(descriptor.global_type)
      in AST::Import::TagImport      then writer.write_tag_type(descriptor.tag_type)
      end
    end

    private def encode_table(writer : Writer, table : AST::Table) : Nil
      if init = table.init
        writer.write_bytes(Bytes[0x40, 0x00])
        writer.write_table_type(table.table_type)
        encode_expression(writer, init)
      else
        writer.write_table_type(table.table_type)
      end
    end

    private def encode_global(writer : Writer, global : AST::Global) : Nil
      writer.write_global_type(global.global_type)
      encode_expression(writer, global.init)
    end

    private def encode_export(writer : Writer, export : AST::Export) : Nil
      writer.write_name(export.name)
      writer.write_byte(export.kind.value)
      writer.write_u32(export.index)
    end

    # See `SectionDecoder` for the meaning of the leading flags. The short
    # forms without a type only exist for active segments of table 0.
    private def encode_element(writer : Writer, element : AST::Element) : Nil
      functions = function_indices(element)
      default_type = function_type(element, nullable: functions.nil?)
      table = element.table_idx || 0_u32
      flags = case element.mode
              in .active?      then table == 0 && element.elem_type == default_type ? 0_u32 : 2_u32
              in .passive?     then 1_u32
              in .declarative? then 3_u32
              end
      writer.write_u32(flags | (functions ? 0 : 4) | (element.shared? ? 8 : 0))
      writer.write_u32(table) if flags == 2
      if element.mode.active?
        offset = element.offset || raise Error::ValidationError.new("Active element segment has no offset")
        encode_expression(writer, offset)
      end
      if flags != 0
        functions ? writer.write_byte(0_u8) : writer.write_value_type(element.elem_type)
      end
      if functions
        writer.write_vector(functions) { |index| writer.write_u32(index) }
      else
        writer.write_vector(element.init) { |init| encode_expression(writer, init) }
      end
    end

    # The type of the functions in an element segment without an explicit one.
    private def function_type(element : AST::Element, nullable : Bool) : Types::ValueType
      sharedness = element.shared? ? Types::Sharedness::Shared : Types::Sharedness::Unshared
      Types::ValueType.ref(Types::AbstractHeapType::Func, nullable, sharedness)
    end

    # The functions an element segment lists if it can use the compact form.
    private def function_indices(element : AST::Element) : Array(UInt32)?
      return unless element.elem_type == function_type(element, nullable: false)
      element.init.map do |init|
        reference = init.first?.as?(AST::RefFuncInstruction)
        return unless reference && init.size == 1
        reference.func_idx
      end
    end

    # Encodes all functions up front, because the data count section precedes
    # the code but depends on it.
    private def encode_code(writer : Writer, mod : AST::Module) : {Array(Bytes), Bool}
      uses_data_segments = false
      code = mod.functions.map do |function|
        writer.with_section_buffer do |outer|
          outer.write_sized do |sub|
            sub.write_vector(function.locals.chunks(&.itself)) do |(type, run)|
              sub.write_u32(run.size.to_u32)
              sub.write_value_type(type)
            end
            encoder = InstructionEncoder.new(sub)
            encoder.encode_expression(function.body)
            uses_data_segments ||= encoder.uses_data_segments?
          end
        end
      end
      {code, uses_data_segments}
    end

    private def encode_data(writer : Writer, data : AST::Data) : Nil
      memory = data.mem_idx || 0_u32
      shared = data.shared? ? 8_u32 : 0_u32
      if data.mode.passive?
        writer.write_u32(1_u32 | shared)
      else
        writer.write_u32((memory == 0 ? 0_u32 : 2_u32) | shared)
        writer.write_u32(memory) unless memory == 0
        encode_expression(writer, data.offset || raise Error::ValidationError.new("Active data segment has no offset"))
      end
      writer.write_u32(data.init.size.to_u32)
      writer.write_bytes(data.init)
    end

    private def encode_expression(writer : Writer, body : AST::Expression) : Nil
      InstructionEncoder.new(writer).encode_expression(body)
    end
  end
end
