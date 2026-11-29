#include "variables.hpp"

#include "debugger.hpp"
#include "registers.hpp"

#include <algorithm>
#include <cstdint>
#include <exception>
#include <iostream>
#include <string>
#include <vector>

namespace minidbg {
    namespace {
        void print_one_variable(debugger &dbg, const debug_variable &variable) {
            std::cout << "  " << variable.name;
            std::uint64_t value = variable.value;
            const auto size = variable.size;
            if (variable.kind == debug_variable::location::unavailable || size == 0) {
                std::cout << " = <unavailable>\n";
                return;
            }
            if (variable.kind == debug_variable::location::memory) {
                std::cout << " @ 0x" << std::hex << variable.address;
                if (size > sizeof(value)) {
                    std::cout << " = <" << std::dec << size << " bytes; value unavailable>\n";
                    return;
                }
                unsigned char bytes[sizeof(value)]{};
                if (!dbg.read_bytes(variable.address, bytes, size)) {
                    std::cout << " = <cannot read>\n" << std::dec;
                    return;
                }
                value = 0;
                for (std::size_t i = 0; i < size; ++i)
                    value |= std::uint64_t(bytes[i]) << (i * 8);
            } else if (variable.kind == debug_variable::location::reg) {
                std::cout << " (in reg " << std::dec << variable.regnum << ")";
                try {
                    value = get_register_value_from_dwarf_register(dbg.get_target(),
                                                                  variable.regnum);
                } catch (const std::exception &) {
                    std::cout << " = <unavailable>\n";
                    return;
                }
            }
            if (size < sizeof(value)) value &= (std::uint64_t(1) << (size * 8)) - 1;
            std::cout << " = 0x" << std::hex << value << " (" << std::dec << size
                      << " bytes)\n";
        }
    } // namespace

    void print_variables(debugger &dbg) {
        const auto pc = dbg.get_pc();
        try {
            (void)dbg.get_function_from_pc(pc);
            // Frame-pointer unwinding remains the fallback until CFI support is added.
            const auto frame_base = get_register_value(dbg.get_target(), reg::rbp) + 16;
            const auto variables = dbg.variables_at(pc, frame_base);
            for (const auto &variable : variables) print_one_variable(dbg, variable);
            if (variables.empty()) std::cout << "(no local variables at this scope)\n";
        } catch (const std::exception &e) {
            std::cout << "Cannot inspect variables: " << e.what() << ".\n";
        }
    }

    std::vector<variable_info> collect_local_variables(debugger &dbg, uint64_t runtime_pc,
                                                       uint64_t frame_base) {
        std::vector<variable_info> out;
        for (const auto &variable : dbg.variables_at(runtime_pc, frame_base)) {
            if (variable.kind == debug_variable::location::memory &&
                variable.has_cfa_offset)
                out.push_back({variable.name, variable.cfa_offset, variable.address});
        }
        return out;
    }
} // namespace minidbg
