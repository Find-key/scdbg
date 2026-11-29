#ifndef MINIDBG_SYMBOL_HPP
#define MINIDBG_SYMBOL_HPP

#include <cstdint>
#include <elf/elf++.hh>
#include <string>

namespace minidbg {

    enum class symbol_type { notype, object, func, section, file };

    struct symbol {
        symbol_type type{symbol_type::notype};
        std::string name;
        std::uintptr_t addr{0}; // 运行时地址
        std::uint64_t size{0};
        std::string module;     // 模块 basename（主程序 / libc.so.6 / ld-linux...）
    };

    std::string to_string(symbol_type st);
    symbol_type to_symbol_type(elf::stt sym);

} // namespace minidbg

#endif
