#ifndef SCDBG_ELF_IMAGE_HPP
#define SCDBG_ELF_IMAGE_HPP

#include "symbol.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace scdbg {
    struct elf_section_view {
        std::uint64_t addr{0};
        const unsigned char *data{nullptr};
        std::size_t size{0};

        bool valid() const { return data != nullptr && size > 0; }
    };

    struct elf_segment_info {
        std::uint32_t type{0};
        std::uint32_t flags{0};
    };

    struct elf_symbol_entry {
        symbol_type type{symbol_type::notype};
        std::string name;
        std::uint64_t value{0};
        std::uint64_t size{0};
    };

    // Pure data-facing ELF reader backed by system libelf; hides libelf types from headers.
    class elf_image {
    public:
        static elf_image open(const std::string &path);

        bool valid() const;
        bool is_pie() const;
        std::uint16_t machine() const;
        bool has_section(const std::string &name) const;
        elf_section_view get_section(const std::string &name) const;
        std::vector<elf_segment_info> segments() const;
        const std::vector<elf_symbol_entry> &symbols() const;
        const std::vector<elf_symbol_entry> &dynamic_symbols() const;

    private:
        struct impl;
        std::shared_ptr<impl> m_impl;
    };
} // namespace scdbg

#endif
