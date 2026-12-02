#ifndef SCDBG_DEBUG_INFO_HPP
#define SCDBG_DEBUG_INFO_HPP

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace scdbg {
    struct source_line {
        uint64_t address = 0;
        unsigned line = 0;
        std::string file;
        bool end_sequence = false;
        bool is_stmt = true;
    };

    struct function_info {
        std::string name;
        uint64_t low_pc = 0;
        uint64_t high_pc = 0;
        bool valid() const { return high_pc > low_pc; }
    };

    struct inline_function {
        std::string name;
        std::string call_file;
        unsigned call_line = 0;
    };

    struct frame_base_info {
        enum class kind { cfa, reg, unavailable };
        kind type = kind::unavailable;
        unsigned regnum = 0;
    };

    struct type_info;

    struct type_member {
        std::string name;
        std::uint64_t offset = 0;
        std::uint32_t bit_size = 0;
        std::uint32_t bit_offset = 0;
        std::shared_ptr<type_info> type;
    };

    // Purely data-facing type graph. It deliberately contains no libdw types.
    struct type_info {
        enum class kind {
            base,
            pointer,
            array,
            struct_type,
            union_type,
            enum_type,
            alias,
            unknown
        };
        kind type = kind::unknown;
        std::string name;
        std::size_t size = 0;
        bool is_signed = false;
        std::shared_ptr<type_info> target; // pointer/array/alias target
        std::uint64_t count = 0;           // array element count
        std::vector<type_member> members;
    };

    struct debug_variable {
        enum class location { memory, reg, immediate, unavailable };
        std::string name;
        std::shared_ptr<type_info> type;
        std::string type_name;
        std::size_t size = 8;
        location kind = location::unavailable;
        uint64_t address = 0;
        uint64_t value = 0;
        unsigned regnum = 0;
        int64_t cfa_offset = 0;
        bool has_cfa_offset = false;
        bool relocate = false;
        bool reg_relative = false;
        int64_t reg_offset = 0;
    };

    // ELF/DWARF addresses are link-time addresses. Only variables with relocate
    // set need the module load bias; frame-relative addresses are already live.
    class debug_info {
    public:
        explicit debug_info(const std::string &path);
        bool available() const;
        bool loaded() const;
        const std::vector<source_line> &lines() const;
        source_line find_line(uint64_t link_pc) const;
        function_info find_function(uint64_t link_pc) const;
        std::vector<function_info> functions(const std::string &name) const;
        std::vector<uint64_t> source_addresses(const std::string &file, unsigned line) const;
        std::shared_ptr<type_info> type_by_name(const std::string &name) const;
        // Logical inline scopes, innermost first; the physical function is excluded.
        std::vector<inline_function> inline_chain(uint64_t link_pc) const;
        frame_base_info frame_base(uint64_t link_pc) const;
        std::vector<debug_variable> variables(uint64_t link_pc, uint64_t frame_base) const;

    private:
        struct impl;
        std::shared_ptr<impl> m_impl;
    };
} // namespace scdbg

#endif
