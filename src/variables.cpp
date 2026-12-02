#include "variables.hpp"

#include "debugger.hpp"
#include "expr.hpp"
#include "registers.hpp"

#include <algorithm>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace scdbg {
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
                if (variable_is_aggregate(variable)) {
                    std::cout << " = ";
                    print_debug_variable_value(dbg, variable);
                    std::cout << "\n";
                    return;
                }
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
                value = variable.value;
            }
            if (size < sizeof(value))
                value &= (std::uint64_t(1) << (size * 8)) - 1;
            std::cout << " = 0x" << std::hex << value << " (" << std::dec << size << " bytes)\n";
        }
    } // namespace

    void print_variables(debugger &dbg) {
        const auto pc = dbg.get_pc();
        try {
            (void)dbg.get_function_from_pc(pc);
            const auto &snapshot = dbg.stack_frames();
            if (snapshot.frames.empty())
                throw std::runtime_error(snapshot.error.empty() ? "no current frame"
                                                                : snapshot.error);
            const auto &frame = snapshot.frames.front();
            const auto variables =
                dbg.variables_at(frame.lookup_pc, frame.cfa_known ? frame.cfa : 0);
            for (const auto &variable : variables)
                print_one_variable(dbg, variable);
            if (variables.empty())
                std::cout << "(no local variables at this scope)\n";
        } catch (const std::exception &e) {
            std::cout << "Cannot inspect variables: " << e.what() << ".\n";
        }
    }

    std::vector<variable_info> collect_local_variables(debugger &dbg, uint64_t runtime_pc,
                                                       uint64_t frame_base) {
        std::vector<variable_info> out;
        for (const auto &variable : dbg.variables_at(runtime_pc, frame_base)) {
            if (variable.kind == debug_variable::location::memory && variable.has_cfa_offset)
                out.push_back({variable.name, variable.cfa_offset, variable.address});
        }
        return out;
    }
} // namespace scdbg
