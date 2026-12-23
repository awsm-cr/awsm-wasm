require "./reader"
require "./instruction_parser"
require "awsm-ast"

# Binary format parsing and encoding for WebAssembly (`.wasm`) modules.
#
# ```
# reader = Awsm::Binary::Reader.new(Bytes[0x01, 0x00])
# type_indices = Awsm::Binary::SectionParser.parse_function_section(reader)
# ```
module Awsm::Binary
  # Parser for WebAssembly module sections.
  #
  # This module handles parsing individual sections of a WebAssembly binary module.
  # Each section type (Type, Import, Function, etc.) has a dedicated parsing method
  # that reads the binary data and constructs the corresponding AST nodes.
  #
  # WebAssembly modules are composed of sections that appear in a specific order:
  # 1. Custom sections (can appear anywhere)
  # 2. Type section - function type signatures and WasmGC subtypes
  # 3. Import section - imported functions, tables, memories, globals, and tags
  # 4. Function section - type indices for function bodies
  # 5. Table section - table definitions
  # 6. Memory section - memory definitions
  # 7. Global section - global variable definitions
  # 8. Export section - exported entities
  # 9. Start section - start function index
  # 10. Element section - table initializers
  # 11. Code section - function bodies
  # 12. Data section - memory initializers
  # 13. DataCount section - count of data segments (post-MVP)
  # 14. Tag section - exception tag definitions (Wasm 3.0)
  #
  # See: https://webassembly.github.io/spec/core/binary/modules.html#sections
  #
  # ```
  # reader = Awsm::Binary::Reader.new(Bytes[0x01, 0x00])
  # type_indices = Awsm::Binary::SectionParser.parse_function_section(reader)
  # ```
  # :nodoc:
  module SectionParser
    extend self

    # Section ID enumeration mapping section types to their byte values.
    #
    # Each section in a WebAssembly binary is prefixed with a single-byte ID
    # indicating its type.
    #
    # ```
    # id = Awsm::Binary::SectionParser::SectionID.from_value?(1_u8)
    # id # => Awsm::Binary::SectionParser::SectionID::Type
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
      Tag       = 13 # Wasm 3.0 Exception Handling
    end

    # Parses a custom section from the binary format.
    #
    # Custom sections contain user-defined data and have a name and arbitrary byte payload.
    # They can appear anywhere in the module and are often used for debugging information,
    # source maps, or other metadata.
    #
    # Binary format:
    # - name (vector of bytes as UTF-8 string)
    # - data (remaining bytes in section)
    #
    # *reader* - The binary reader positioned at the start of the custom section content.
    # *size* - The total size of the custom section payload in bytes.
    #
    # Returns the parsed `AST::CustomSection`.
    #
    # ```
    # payload = Bytes[0x04, 0x6E, 0x61, 0x6D, 0x65, 0xAA, 0xBB]
    # reader = Awsm::Binary::Reader.new(payload)
    # custom = Awsm::Binary::SectionParser.parse_custom_section(reader, payload.size.to_u32)
    # ```
    def parse_custom_section(reader : Reader, size : UInt32) : AST::CustomSection
      # Custom section payload layout:
      # - name: name_len:u32 (LEB128), then name_len bytes
      # - payload: remaining bytes in section
      #
      # The `size` passed here is the total payload byte length for the section (excluding id+size header).
      #
      # Conformance tests include binaries with intentionally malformed name lengths. We must not let those
      # crash the parser with `UnexpectedEnd` while trying to read past the end of the section payload.
      # Instead, clamp the read to what is actually available in the section.
      name_len = reader.read_u32
      name_len_header = LEB128.encoded_size(name_len)

      # Clamp name read to the section payload size (after accounting for the LEB name length itself).
      # If the declared name_len is larger than the remaining bytes in this section, read only what's there.
      available_for_name =
        if size > name_len_header
          size - name_len_header
        else
          0_u32
        end
      name_bytes_to_read = name_len > available_for_name ? available_for_name : name_len

      name = String.new(reader.read_bytes(name_bytes_to_read.to_i32))

      # Read remaining bytes as data.
      header_len = name_len_header + name_bytes_to_read
      remaining = size > header_len ? (size - header_len) : 0_u32
      data = reader.read_bytes(remaining.to_i32)

      AST::CustomSection.new(name, data)
    end

    # Parses the type section containing function type signatures.
    #
    # The type section defines all function signatures used in the module,
    # including those for imports, exports, and locally-defined functions.
    # Each type consists of parameter types and result types.
    #
    # Binary format: vector of function types (parameter types → result types)
    #
    # *reader* - The binary reader positioned at the start of the type section content.
    #
    # Returns an `Array(Types::FuncType)` of parsed function signatures.
    def parse_type_section(reader : Reader) : Array(Types::FuncType)
      reader.read_vector { reader.read_func_type }
    end

    # Parses the Wasm 3.0 type section, supporting recursive type groups (`0x4E`),
    # `sub` (`0x50`) / `sub final` (`0x4F`), struct (`0x5F`), array (`0x5E`), and
    # function (`0x60`) types.
    #
    # *reader* - The binary reader positioned at the start of the type section content.
    #
    # Returns a flat `Array(Types::SubType)` containing all defined subtypes in index order.
    #
    # ```
    # reader = Awsm::Binary::Reader.new(Bytes[0x01, 0x60, 0x00, 0x00])
    # subtypes = Awsm::Binary::SectionParser.parse_type_section_v3(reader)
    # ```
    def parse_type_section_v3(reader : Reader) : Array(Types::SubType)
      count = reader.read_u32
      result = [] of Types::SubType
      count.times do
        tag = reader.read_byte
        if tag == 0x4E_u8 # rec group
          rec_count = reader.read_u32
          rec_count.times do
            result << reader.read_sub_type
          end
        elsif tag == 0x50_u8 # sub (non-final)
          supers = reader.read_vector { reader.read_u32 }
          comp = reader.read_composite_type(reader.read_byte)
          result << Types::SubType.new(comp, is_final: false, super_types: supers)
        elsif tag == 0x4F_u8 # sub final
          supers = reader.read_vector { reader.read_u32 }
          comp = reader.read_composite_type(reader.read_byte)
          result << Types::SubType.new(comp, is_final: true, super_types: supers)
        else
          comp = reader.read_composite_type(tag)
          result << Types::SubType.new(comp, is_final: true)
        end
      end
      result
    end

    # Parses the Wasm 3.0 tag section (section ID 13) containing exception tag definitions.
    #
    # *reader* - The binary reader positioned at the start of the tag section content.
    #
    # Returns an `Array(Types::TagType)` of parsed tag types.
    def parse_tag_section(reader : Reader) : Array(Types::TagType)
      reader.read_vector { reader.read_tag_type }
    end

    # Parses the import section containing imported entities.
    #
    # Imports allow a WebAssembly module to use entities (functions, tables, memories,
    # globals) defined in other modules or the host environment. Each import specifies
    # a module name, entity name, and the entity's type.
    #
    # Binary format: vector of imports (module name, entity name, import descriptor)
    #
    # *reader* - The binary reader positioned at the start of the import section content.
    #
    # Returns an `Array(AST::Import)` of parsed import declarations.
    def parse_import_section(reader : Reader) : Array(AST::Import)
      reader.read_vector { parse_import(reader) }
    end

    private def parse_import(reader : Reader) : AST::Import
      module_name = reader.read_name
      name = reader.read_name
      kind_byte = reader.read_byte

      case kind_byte
      when 0x00 # function
        type_idx = reader.read_u32
        descriptor = AST::Import::FunctionImport.new(type_idx)
        AST::Import.new(module_name, name, AST::Import::ImportKind::Function, descriptor)
      when 0x01 # table
        table_type = reader.read_table_type
        descriptor = AST::Import::TableImport.new(table_type)
        AST::Import.new(module_name, name, AST::Import::ImportKind::Table, descriptor)
      when 0x02 # memory
        mem_type = reader.read_mem_type
        descriptor = AST::Import::MemoryImport.new(mem_type)
        AST::Import.new(module_name, name, AST::Import::ImportKind::Memory, descriptor)
      when 0x03 # global
        global_type = reader.read_global_type
        descriptor = AST::Import::GlobalImport.new(global_type)
        AST::Import.new(module_name, name, AST::Import::ImportKind::Global, descriptor)
      when 0x04 # tag (Wasm 3.0 Exception Handling)
        tag_type = reader.read_tag_type
        descriptor = AST::Import::TagImport.new(tag_type)
        AST::Import.new(module_name, name, AST::Import::ImportKind::Tag, descriptor)
      else
        raise Error::ParseError.new("Invalid import kind: 0x#{kind_byte.to_s(16)}")
      end
    end

    # Parses the function section containing type indices for function definitions.
    #
    # The function section declares the types of all locally-defined functions in the module.
    # Each entry is an index into the type section. The actual function bodies are stored
    # in the code section, and entries correspond by position.
    #
    # Binary format: vector of type indices (u32)
    #
    # *reader* - The binary reader positioned at the start of the function section content.
    #
    # Returns an `Array(UInt32)` of type section indices for each locally-defined function.
    def parse_function_section(reader : Reader) : Array(UInt32)
      reader.read_vector { reader.read_u32 }
    end

    # Parses the table section containing table definitions.
    #
    # Tables are typed arrays of references (e.g., function references) used for
    # indirect calls and other purposes. Each table has a type (element type and limits).
    #
    # Binary format: vector of table types (element type, limits)
    #
    # *reader* - The binary reader positioned at the start of the table section content.
    #
    # Returns an `Array(Types::TableType)` of parsed table types.
    def parse_table_section(reader : Reader) : Array(Types::TableType)
      reader.read_vector { reader.read_table_type }
    end

    # Parses the memory section containing linear memory definitions.
    #
    # Linear memories are contiguous, mutable arrays of raw bytes. Each memory has
    # initial and optional maximum page counts (1 page = 64KiB).
    #
    # Binary format: vector of memory types (limits)
    #
    # *reader* - The binary reader positioned at the start of the memory section content.
    #
    # Returns an `Array(Types::MemType)` of parsed memory types.
    def parse_memory_section(reader : Reader) : Array(Types::MemType)
      reader.read_vector { reader.read_mem_type }
    end

    # Parses the global section containing global variable definitions.
    #
    # Globals are typed values that can be either mutable or immutable. Each global
    # has a type and an initializer expression that must be a constant expression.
    #
    # Binary format: vector of globals (global type, initializer expression)
    #
    # *reader* - The binary reader positioned at the start of the global section content.
    #
    # Returns an `Array(AST::Global)` of parsed global variable definitions.
    def parse_global_section(reader : Reader) : Array(AST::Global)
      reader.read_vector { parse_global(reader) }
    end

    private def parse_global(reader : Reader) : AST::Global
      global_type = reader.read_global_type
      init = InstructionParser.parse_expression(reader)
      AST::Global.new(global_type, init)
    end

    # Parses the export section containing exported entities.
    #
    # Exports make functions, tables, memories, and globals accessible to the host
    # environment or other modules. Each export has a name and references an entity
    # by index.
    #
    # Binary format: vector of exports (name, external kind, entity index)
    #
    # *reader* - The binary reader positioned at the start of the export section content.
    #
    # Returns an `Array(AST::Export)` of parsed export declarations.
    def parse_export_section(reader : Reader) : Array(AST::Export)
      reader.read_vector { parse_export(reader) }
    end

    private def parse_export(reader : Reader) : AST::Export
      name = reader.read_name
      kind = Types::ExternalKind.from_byte(reader.read_byte)
      index = reader.read_u32
      AST::Export.new(name, kind, index)
    end

    # Parses the start section containing the start function index.
    #
    # The start section declares a function that is automatically executed when
    # the module is instantiated, similar to a main() function. The function must
    # have type [] → [] (no parameters or results).
    #
    # Binary format: function index (u32)
    #
    # *reader* - The binary reader positioned at the start of the start section content.
    #
    # Returns the `UInt32` function index of the start function.
    def parse_start_section(reader : Reader) : UInt32
      reader.read_u32
    end

    # Parses the element section containing table initializers.
    #
    # Element segments initialize portions of tables with references. They can be
    # active (initialize at instantiation), passive (used with table.init), or
    # declarative (for validation only). Supports multiple encoding formats from
    # different WebAssembly proposals.
    #
    # Binary format: vector of element segments (mode, table index, offset, type, initializers)
    #
    # *reader* - The binary reader positioned at the start of the element section content.
    #
    # Returns an `Array(AST::Element)` of parsed element segments.
    def parse_element_section(reader : Reader) : Array(AST::Element)
      reader.read_vector { parse_element(reader) }
    end

    private def parse_element(reader : Reader) : AST::Element
      flags = reader.read_u32

      case flags
      when 0 # Active with table index 0, funcidx expressions
        offset = InstructionParser.parse_expression(reader)
        init = reader.read_vector do
          func_idx = reader.read_u32
          [AST::RefFuncInstruction.new(func_idx).as(AST::Instruction)]
        end
        AST::Element.active(0_u32, offset, Types::ValueType::FuncRef, init)
      when 1                        # Passive, elemkind, funcidx expressions
        elemkind = reader.read_byte # 0x00 = funcref
        init = reader.read_vector do
          func_idx = reader.read_u32
          [AST::RefFuncInstruction.new(func_idx).as(AST::Instruction)]
        end
        AST::Element.passive(Types::ValueType::FuncRef, init)
      when 2 # Active with explicit table index, funcidx expressions
        table_idx = reader.read_u32
        offset = InstructionParser.parse_expression(reader)
        elemkind = reader.read_byte
        init = reader.read_vector do
          func_idx = reader.read_u32
          [AST::RefFuncInstruction.new(func_idx).as(AST::Instruction)]
        end
        AST::Element.active(table_idx, offset, Types::ValueType::FuncRef, init)
      when 3 # Declarative, elemkind, funcidx expressions
        elemkind = reader.read_byte
        init = reader.read_vector do
          func_idx = reader.read_u32
          [AST::RefFuncInstruction.new(func_idx).as(AST::Instruction)]
        end
        AST::Element.declarative(Types::ValueType::FuncRef, init)
      when 4 # Active with table index 0, expression initializers
        offset = InstructionParser.parse_expression(reader)
        init = reader.read_vector { InstructionParser.parse_expression(reader) }
        AST::Element.active(0_u32, offset, Types::ValueType::FuncRef, init)
      when 5 # Passive, reftype, expression initializers
        ref_type = reader.read_value_type
        init = reader.read_vector { InstructionParser.parse_expression(reader) }
        AST::Element.passive(ref_type, init)
      when 6 # Active with explicit table index, expression initializers
        table_idx = reader.read_u32
        offset = InstructionParser.parse_expression(reader)
        ref_type = reader.read_value_type
        init = reader.read_vector { InstructionParser.parse_expression(reader) }
        AST::Element.active(table_idx, offset, ref_type, init)
      when 7 # Declarative, reftype, expression initializers
        ref_type = reader.read_value_type
        init = reader.read_vector { InstructionParser.parse_expression(reader) }
        AST::Element.declarative(ref_type, init)
      else
        raise Error::ParseError.new("Invalid element flags: #{flags}")
      end
    end

    # Parses the code section containing function bodies.
    #
    # The code section contains the actual bytecode for locally-defined functions.
    # Each function body includes local variable declarations and a sequence of
    # instructions. Function bodies correspond by position to the function section's
    # type indices.
    #
    # Binary format: vector of function bodies (size, locals, instructions)
    #
    # *reader* - The binary reader positioned at the start of the code section content.
    # *type_indices* - Array of type indices from the function section.
    #
    # Returns an `Array(AST::Function)` of parsed function definitions.
    def parse_code_section(reader : Reader, type_indices : Array(UInt32)) : Array(AST::Function)
      count = reader.read_u32
      Array(AST::Function).new(count.to_i32) do |i|
        parse_function_body(reader, type_indices[i]? || 0_u32)
      end
    end

    private def parse_function_body(reader : Reader, type_idx : UInt32) : AST::Function
      size = reader.read_u32
      # Parse locals
      locals = [] of Types::ValueType
      local_count = reader.read_u32
      local_count.times do
        count = reader.read_u32
        vt = reader.read_value_type
        count.times { locals << vt }
      end

      # Parse function body
      body = InstructionParser.parse_expression(reader)

      AST::Function.new(type_idx, locals, body)
    end

    # Parses the data section containing memory initializers.
    #
    # Data segments initialize portions of linear memory with byte sequences. They can be
    # active (initialize at instantiation) or passive (used with memory.init). Active
    # segments include an offset expression to determine where in memory to place the data.
    #
    # Binary format: vector of data segments (mode, memory index, offset, bytes)
    #
    # *reader* - The binary reader positioned at the start of the data section content.
    #
    # Returns an `Array(AST::Data)` of parsed data segments.
    def parse_data_section(reader : Reader) : Array(AST::Data)
      reader.read_vector { parse_data(reader) }
    end

    private def parse_data(reader : Reader) : AST::Data
      flags = reader.read_u32

      case flags
      when 0 # Active with memory index 0
        offset = InstructionParser.parse_expression(reader)
        init_size = reader.read_u32
        init = reader.read_bytes(init_size.to_i32)
        AST::Data.active(0_u32, offset, init)
      when 1 # Passive
        init_size = reader.read_u32
        init = reader.read_bytes(init_size.to_i32)
        AST::Data.passive(init)
      when 2 # Active with explicit memory index
        mem_idx = reader.read_u32
        offset = InstructionParser.parse_expression(reader)
        init_size = reader.read_u32
        init = reader.read_bytes(init_size.to_i32)
        AST::Data.active(mem_idx, offset, init)
      else
        raise Error::ParseError.new("Invalid data flags: #{flags}")
      end
    end

    # Helper to get LEB128 encoded size (approximation)
    private module LEB128
      # Returns the number of bytes required to unsigned-LEB128-encode `value`.
      #
      # Parameters:
      # - `value`: unsigned 32-bit integer to measure.
      #
      # Returns the encoded byte length as an `Int32`.
      def self.encoded_size(value : UInt32) : Int32
        size = 0
        loop do
          size += 1
          value >>= 7
          break if value == 0
        end
        size
      end
    end
  end
end
