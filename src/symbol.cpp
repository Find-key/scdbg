#include "symbol.hpp"

#include <elf.h>

namespace scdbg {
    std::string to_string(symbol_type st) {
        switch (st) {
        case symbol_type::notype:
            return "notype";
        case symbol_type::object:
            return "object";
        case symbol_type::func:
            return "func";
        case symbol_type::section:
            return "section";
        case symbol_type::file:
            return "file";
        default:
            return "notype";
        }
    }

    symbol_type to_symbol_type(unsigned elf_stt) {
        switch (elf_stt) {
        case STT_NOTYPE:
            return symbol_type::notype;
        case STT_OBJECT:
            return symbol_type::object;
        case STT_FUNC:
            return symbol_type::func;
        case STT_SECTION:
            return symbol_type::section;
        case STT_FILE:
            return symbol_type::file;
        default:
            return symbol_type::notype;
        }
    }
} // namespace scdbg