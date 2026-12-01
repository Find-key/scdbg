#ifndef MINIDBG_PWN_HPP
#define MINIDBG_PWN_HPP

#include <cstdint>
#include <string>

namespace minidbg {
    class debugger;

    // x/<count><size><format> <expr>，地址支持表达式、0x...、$reg(+offset)。
    void print_examine(debugger &dbg, const std::string &spec, const std::string &address);
    bool resolve_address(debugger &dbg, const std::string &text, std::uint64_t &out);

    // nearpc / disassemble：从 PC 或指定地址/符号开始反汇编。
    void print_nearpc(debugger &dbg, int count, const std::string &address);
    void print_disassemble(debugger &dbg, const std::string &target, int count);

    // search / find：在可读映射中搜索 8 字节数值或带引号的字符串。
    void search_memory(debugger &dbg, const std::string &pattern);

    // got / plt：从 .rela.plt + .dynsym 解析 GOT / PLT。
    void print_got(debugger &dbg);
    void print_plt(debugger &dbg);

    // checksec：PIE / NX / RELRO / Canary / Fortify。
    void print_checksec(debugger &dbg);
} // namespace minidbg

#endif
