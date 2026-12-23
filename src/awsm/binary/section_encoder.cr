require "./writer"
require "./instruction_encoder"
require "awsm-ast"

# Binary format parsing and encoding for WebAssembly (`.wasm`) modules.
#
# ```
# io = IO::Memory.new
# writer = Awsm::Binary::Writer.new(io)
# Awsm::Binary::SectionEncoder.encode_start_section(writer, 0_u32)
# ```
module Awsm::Binary
  # Encoder for WebAssembly module sections.
  #
  # This module handles encoding individual sections of a WebAssembly binary module.
  # Each section type (Type, Import, Function, etc.) has a dedicated encoding method
  # that writes AST nodes to the binary format.
  #
  # Sections are written in the order required by the WebAssembly specification:
  # 1. Custom sections (can appear anywhere)
  # 2. Type section - function type signatures
  # 3. Import section - imported functions, tables, memories, and globals
  # 4. Function section - type indices for function bodies
  # 5. Table section - table definitions
  # 6. Memory section - memory definitions
  # 7. Global section - global variable definitions
  # 8. Export section - exported entities
  # 9. Start section - start function index
  # 10. Element section - table initializers
  # 11. Code section - function bodies
  # 12. Data section - memory initializers
  #
  # Each section is written with a section ID byte followed by a size-prefixed payload.
  #
  # See: https://webassembly.github.io/spec/core/binary/modules.html#sections
  #
  # ```
  # io = IO::Memory.new
  # writer = Awsm::Binary::Writer.new(io)
  # Awsm::Binary::SectionEncoder.encode_function_section(writer, [0_u32])
  # ```
  # :nodoc:
  module SectionEncoder
    extend self

    # Section ID enumeration mapping section types to their byte values.
    #
    # Each section in a WebAssembly binary is prefixed with a single-byte ID
    # indicating its type.
    #
    # ```
    # id = Awsm::Binary::SectionEncoder::SectionID::Type
    # id.value # => 1_u8
    # ```
    enum SectionID : UInt8
      Custom    =  0
      Type      =  1
      Import    =  2
      Function  =  3
      Table     =  4
      Memory    =  5
      Global    =  6
      Export    =  7
      Start     =  8
      Element   =  9
      Code      = 10
      Data      = 11
      DataCount = 12 # Post-MVP
    end

    # Encodes the type section containing function type signatures.
    #
    # The type section defines all function signatures used in the module.
    # Each type consists of parameter types and result types.
    # Empty arrays are skipped (no section written).
    #
    # Binary format: section ID (1), size, vector of function types
    #
    # *writer* - The binary writer to write the section to.
    # *types* - Array of function type signatures.
    #
    # Returns `Nil`.
    #
    # ```
    # io = IO::Memory.new
    # writer = Awsm::Binary::Writer.new(io)
    # ft = Awsm::Types::FuncType.new(Awsm::Types::ResultType.empty, Awsm::Types::ResultType.empty)
    # Awsm::Binary::SectionEncoder.encode_type_section(writer, [ft])
    # ```
    def encode_type_section(writer : Writer, types : Array(Types::FuncType)) : Nil
      return if types.empty?

      write_section(writer, SectionID::Type) do |section_writer|
        section_writer.write_vector(types) do |func_type|
          section_writer.write_func_type(func_type)
        end
      end
    end

    # Encodes the import section containing imported entities.
    #
    # Imports allow a WebAssembly module to use entities defined externally.
    # Each import specifies a module name, entity name, and the entity's type.
    # Empty arrays are skipped (no section written).
    #
    # Binary format: section ID (2), size, vector of imports
    #
    # *writer* - The binary writer to write the section to.
    # *imports* - Array of import declarations.
    #
    # Returns `Nil`.
    def encode_import_section(writer : Writer, imports : Array(AST::Import)) : Nil
      return if imports.empty?

      write_section(writer, SectionID::Import) do |section_writer|
        section_writer.write_vector(imports) do |import|
          section_writer.write_name(import.module_name)
          section_writer.write_name(import.name)

          case import.kind
          when .function?
            section_writer.write_byte(0x00_u8)
            descriptor = import.descriptor.as(AST::Import::FunctionImport)
            section_writer.write_u32(descriptor.type_idx)
          when .table?
            section_writer.write_byte(0x01_u8)
            descriptor = import.descriptor.as(AST::Import::TableImport)
            section_writer.write_table_type(descriptor.table_type)
          when .memory?
            section_writer.write_byte(0x02_u8)
            descriptor = import.descriptor.as(AST::Import::MemoryImport)
            section_writer.write_mem_type(descriptor.mem_type)
          when .global?
            section_writer.write_byte(0x03_u8)
            descriptor = import.descriptor.as(AST::Import::GlobalImport)
            section_writer.write_global_type(descriptor.global_type)
          end
        end
      end
    end

    # Encodes the function section containing type indices for function definitions.
    #
    # The function section declares the types of all locally-defined functions.
    # Each entry is an index into the type section. The actual function bodies
    # are stored in the code section, with entries corresponding by position.
    # Empty arrays are skipped (no section written).
    #
    # Binary format: section ID (3), size, vector of type indices
    #
    # *writer* - The binary writer to write the section to.
    # *type_indices* - Array of type indices for each function.
    #
    # Returns `Nil`.
    def encode_function_section(writer : Writer, type_indices : Array(UInt32)) : Nil
      return if type_indices.empty?

      write_section(writer, SectionID::Function) do |section_writer|
        section_writer.write_vector(type_indices) do |type_idx|
          section_writer.write_u32(type_idx)
        end
      end
    end

    # Encodes the table section containing table definitions.
    #
    # Tables are typed arrays of references used for indirect calls and other purposes.
    # Each table has a type (element type and limits).
    # Empty arrays are skipped (no section written).
    #
    # Binary format: section ID (4), size, vector of table types
    #
    # *writer* - The binary writer to write the section to.
    # *tables* - Array of table type definitions.
    #
    # Returns `Nil`.
    def encode_table_section(writer : Writer, tables : Array(Types::TableType)) : Nil
      return if tables.empty?

      write_section(writer, SectionID::Table) do |section_writer|
        section_writer.write_vector(tables) do |table_type|
          section_writer.write_table_type(table_type)
        end
      end
    end

    # Encodes the memory section containing linear memory definitions.
    #
    # Linear memories are contiguous, mutable arrays of raw bytes. Each memory
    # has initial and optional maximum page counts (1 page = 64KiB).
    # Empty arrays are skipped (no section written).
    #
    # Binary format: section ID (5), size, vector of memory types
    #
    # *writer* - The binary writer to write the section to.
    # *memories* - Array of memory type definitions.
    #
    # Returns `Nil`.
    def encode_memory_section(writer : Writer, memories : Array(Types::MemType)) : Nil
      return if memories.empty?

      write_section(writer, SectionID::Memory) do |section_writer|
        section_writer.write_vector(memories) do |mem_type|
          section_writer.write_mem_type(mem_type)
        end
      end
    end

    # Encodes the global section containing global variable definitions.
    #
    # Globals are typed values that can be either mutable or immutable.
    # Each global has a type and an initializer expression.
    # Empty arrays are skipped (no section written).
    #
    # Binary format: section ID (6), size, vector of globals
    #
    # *writer* - The binary writer to write the section to.
    # *globals* - Array of global variable definitions.
    #
    # Returns `Nil`.
    def encode_global_section(writer : Writer, globals : Array(AST::Global)) : Nil
      return if globals.empty?

      write_section(writer, SectionID::Global) do |section_writer|
        section_writer.write_vector(globals) do |global|
          section_writer.write_global_type(global.global_type)
          InstructionEncoder.encode_expression(section_writer, global.init)
        end
      end
    end

    # Encodes the export section containing exported entities.
    #
    # Exports make functions, tables, memories, and globals accessible externally.
    # Each export has a name and references an entity by index.
    # Empty arrays are skipped (no section written).
    #
    # Binary format: section ID (7), size, vector of exports
    #
    # *writer* - The binary writer to write the section to.
    # *exports* - Array of export declarations.
    #
    # Returns `Nil`.
    def encode_export_section(writer : Writer, exports : Array(AST::Export)) : Nil
      return if exports.empty?

      write_section(writer, SectionID::Export) do |section_writer|
        section_writer.write_vector(exports) do |export|
          section_writer.write_name(export.name)
          section_writer.write_byte(export.kind.value)
          section_writer.write_u32(export.index)
        end
      end
    end

    # Encodes the start section containing the start function index.
    #
    # The start section declares a function that is automatically executed when
    # the module is instantiated. The function must have type [] → [].
    # Nil values are skipped (no section written).
    #
    # Binary format: section ID (8), size, function index
    #
    # *writer* - The binary writer to write the section to.
    # *start_func* - Optional start function index (`nil` if no start function).
    #
    # Returns `Nil`.
    def encode_start_section(writer : Writer, start_func : UInt32?) : Nil
      return unless start_func

      write_section(writer, SectionID::Start) do |section_writer|
        section_writer.write_u32(start_func)
      end
    end

    # Encodes the element section containing table initializers.
    #
    # Element segments initialize portions of tables with references. Supports
    # active (initialize at instantiation), passive (used with table.init), and
    # declarative (for validation only) modes. Uses appropriate encoding format
    # based on table index and element type.
    # Empty arrays are skipped (no section written).
    #
    # Binary format: section ID (9), size, vector of element segments
    #
    # *writer* - The binary writer to write the section to.
    # *elements* - Array of element segment definitions.
    #
    # Returns `Nil`.
    def encode_element_section(writer : Writer, elements : Array(AST::Element)) : Nil
      return if elements.empty?

      write_section(writer, SectionID::Element) do |section_writer|
        section_writer.write_vector(elements) do |elem|
          case elem.mode
          when .active?
            # Active element with table index 0 (legacy format)
            if elem.table_idx == 0 && elem.elem_type.func_ref?
              section_writer.write_byte(0x00_u8)
              if offset = elem.offset
                InstructionEncoder.encode_expression(section_writer, offset)
              end
              section_writer.write_vector(elem.init) do |init_expr|
                # Legacy format expects just function indices
                InstructionEncoder.encode_expression(section_writer, init_expr)
              end
            else
              # Active element with explicit table index
              section_writer.write_byte(0x02_u8)
              section_writer.write_u32(elem.table_idx || 0_u32)
              if offset = elem.offset
                InstructionEncoder.encode_expression(section_writer, offset)
              end
              section_writer.write_byte(0x00_u8) # elemkind = funcref
              section_writer.write_vector(elem.init) do |init_expr|
                InstructionEncoder.encode_expression(section_writer, init_expr)
              end
            end
          when .passive?
            section_writer.write_byte(0x01_u8)
            section_writer.write_byte(0x00_u8) # elemkind = funcref
            section_writer.write_vector(elem.init) do |init_expr|
              InstructionEncoder.encode_expression(section_writer, init_expr)
            end
          when .declarative?
            section_writer.write_byte(0x03_u8)
            section_writer.write_byte(0x00_u8) # elemkind = funcref
            section_writer.write_vector(elem.init) do |init_expr|
              InstructionEncoder.encode_expression(section_writer, init_expr)
            end
          end
        end
      end
    end

    # Encodes the code section containing function bodies.
    #
    # The code section contains the actual bytecode for locally-defined functions.
    # Each function body includes compressed local variable declarations and a
    # sequence of instructions. Function bodies correspond by position to the
    # function section's type indices.
    # Empty arrays are skipped (no section written).
    #
    # Binary format: section ID (10), size, vector of function bodies
    #
    # *writer* - The binary writer to write the section to.
    # *functions* - Array of function definitions with bodies.
    #
    # Returns `Nil`.
    def encode_code_section(writer : Writer, functions : Array(AST::Function)) : Nil
      return if functions.empty?

      write_section(writer, SectionID::Code) do |section_writer|
        section_writer.write_vector(functions) do |func|
          # Function body is itself a size-prefixed blob
          encode_function_body(section_writer, func)
        end
      end
    end

    # Encodes the data section containing memory initializers.
    #
    # Data segments initialize portions of linear memory with byte sequences.
    # Supports active (initialize at instantiation) and passive (used with memory.init)
    # modes. Active segments include an offset expression.
    # Empty arrays are skipped (no section written).
    #
    # Binary format: section ID (11), size, vector of data segments
    #
    # *writer* - The binary writer to write the section to.
    # *data* - Array of data segment definitions.
    #
    # Returns `Nil`.
    def encode_data_section(writer : Writer, data : Array(AST::Data)) : Nil
      return if data.empty?

      write_section(writer, SectionID::Data) do |section_writer|
        section_writer.write_vector(data) do |segment|
          case segment.mode
          when .active?
            section_writer.write_byte(0x00_u8)
            if offset = segment.offset
              InstructionEncoder.encode_expression(section_writer, offset)
            end
            section_writer.write_u32(segment.init.size.to_u32)
            section_writer.write_bytes(segment.init)
          when .passive?
            section_writer.write_byte(0x01_u8)
            section_writer.write_u32(segment.init.size.to_u32)
            section_writer.write_bytes(segment.init)
          end
        end
      end
    end

    # Encodes a custom section containing user-defined data.
    #
    # Custom sections contain arbitrary data with a name. They can appear anywhere
    # in the module and are commonly used for debugging information, source maps,
    # or other metadata. The WebAssembly runtime ignores unknown custom sections.
    #
    # Binary format: section ID (0), size, name, data bytes
    #
    # *writer* - The binary writer to write the section to.
    # *custom* - The custom section to encode.
    #
    # Returns `Nil`.
    #
    # ```
    # io = IO::Memory.new
    # writer = Awsm::Binary::Writer.new(io)
    # custom = Awsm::AST::CustomSection.new("name", Bytes[1, 2, 3])
    # Awsm::Binary::SectionEncoder.encode_custom_section(writer, custom)
    # ```
    def encode_custom_section(writer : Writer, custom : AST::CustomSection) : Nil
      write_section(writer, SectionID::Custom) do |section_writer|
        section_writer.write_name(custom.name)
        section_writer.write_bytes(custom.data)
      end
    end

    # Helper: write a section with size prefix using reusable scratch buffer
    private def write_section(writer : Writer, section_id : SectionID, &block) : Nil
      writer.write_byte(section_id.value)

      section_bytes = writer.with_section_buffer do |temp_writer|
        yield temp_writer
      end

      writer.write_u32(section_bytes.size.to_u32)
      writer.write_bytes(section_bytes)
    end

    # Helper: encode function body with locals compression using reusable scratch buffer
    private def encode_function_body(writer : Writer, func : AST::Function) : Nil
      body_bytes = writer.with_body_buffer do |temp_writer|
        # Encode locals with RLE compression
        compressed_locals = compress_locals(func.locals)
        temp_writer.write_vector(compressed_locals) do |local|
          temp_writer.write_u32(local[:count])
          temp_writer.write_value_type(local[:type])
        end

        # Encode function body
        InstructionEncoder.encode_expression(temp_writer, func.body)
      end

      writer.write_u32(body_bytes.size.to_u32)
      writer.write_bytes(body_bytes)
    end

    # Compress locals using run-length encoding
    private def compress_locals(locals : Array(Types::ValueType)) : Array(NamedTuple(count: UInt32, type: Types::ValueType))
      return [] of NamedTuple(count: UInt32, type: Types::ValueType) if locals.empty?

      compressed = [] of NamedTuple(count: UInt32, type: Types::ValueType)
      current_type = locals[0]
      count = 1_u32

      locals[1..].each do |local_type|
        if local_type == current_type
          count += 1
        else
          compressed << {count: count, type: current_type}
          current_type = local_type
          count = 1_u32
        end
      end

      # Add the last group
      compressed << {count: count, type: current_type}
      compressed
    end
  end
end
