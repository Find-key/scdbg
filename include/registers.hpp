#ifndef MINIDBG_REGISTERS_HPP
#define MINIDBG_REGISTERS_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <sys/types.h>

namespace minidbg {
    class target;

    enum class reg {
        rax,
        rbx,
        rcx,
        rdx,
        rdi,
        rsi,
        rbp,
        rsp,
        r8,
        r9,
        r10,
        r11,
        r12,
        r13,
        r14,
        r15,
        rip,
        rflags,
        cs,
        orig_rax,
        fs_base,
        gs_base,
        fs,
        gs,
        ss,
        ds,
        es
    };

    constexpr std::size_t n_registers = 27;

    struct reg_descriptor {
        reg r;
        int dwarf_r;
        std::string name;
    };

    extern const std::array<reg_descriptor, n_registers> g_register_descriptors;

    uint64_t get_register_value(target &t, reg r);
    bool set_register_value(target &t, reg r, uint64_t value);
    uint64_t get_register_value_from_dwarf_register(target &t, unsigned regnum);
    std::string get_register_name(reg r);

    // 找不到名字时返回 false，不返回 end() 解引用。
    bool find_register(const std::string &name, reg &out);
} // namespace minidbg

#endif