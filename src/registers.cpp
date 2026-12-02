#include "registers.hpp"

#include "target.hpp"

#include <algorithm>
#include <stdexcept>

namespace scdbg {
    const std::array<reg_descriptor, n_registers> g_register_descriptors{{
        {reg::r15, 15, "r15"},
        {reg::r14, 14, "r14"},
        {reg::r13, 13, "r13"},
        {reg::r12, 12, "r12"},
        {reg::rbp, 6, "rbp"},
        {reg::rbx, 3, "rbx"},
        {reg::r11, 11, "r11"},
        {reg::r10, 10, "r10"},
        {reg::r9, 9, "r9"},
        {reg::r8, 8, "r8"},
        {reg::rax, 0, "rax"},
        {reg::rcx, 2, "rcx"},
        {reg::rdx, 1, "rdx"},
        {reg::rsi, 4, "rsi"},
        {reg::rdi, 5, "rdi"},
        {reg::orig_rax, -1, "orig_rax"},
        {reg::rip, -1, "rip"},
        {reg::cs, 51, "cs"},
        {reg::rflags, 49, "eflags"},
        {reg::rsp, 7, "rsp"},
        {reg::ss, 52, "ss"},
        {reg::fs_base, 58, "fs_base"},
        {reg::gs_base, 59, "gs_base"},
        {reg::ds, 53, "ds"},
        {reg::es, 50, "es"},
        {reg::fs, 54, "fs"},
        {reg::gs, 55, "gs"},
    }};

    uint64_t get_register_value(target &t, reg r) {
        std::uint64_t value = 0;
        if (!t.read_register(r, value)) {
            return 0;
        }
        return value;
    }

    bool set_register_value(target &t, reg r, uint64_t value) {
        return t.write_register(r, value);
    }

    uint64_t get_register_value_from_dwarf_register(target &t, unsigned regnum) {
        auto it =
            std::find_if(begin(g_register_descriptors), end(g_register_descriptors),
                         [regnum](auto &&rd) { return rd.dwarf_r == static_cast<int>(regnum); });

        if (it == end(g_register_descriptors)) {
            throw std::out_of_range{"Unknown dwarf register"};
        }

        return get_register_value(t, it->r);
    }

    std::string get_register_name(reg r) {
        auto it = std::find_if(begin(g_register_descriptors), end(g_register_descriptors),
                               [r](auto &&rd) { return rd.r == r; });
        if (it == end(g_register_descriptors)) {
            return "<register unavailable>";
        }
        return it->name;
    }

    bool find_register(const std::string &name, reg &out) {
        auto it = std::find_if(begin(g_register_descriptors), end(g_register_descriptors),
                               [name](auto &&rd) { return rd.name == name; });
        if (it == end(g_register_descriptors)) {
            return false;
        }
        out = it->r;
        return true;
    }
} // namespace scdbg
