#include "stack.hpp"

#include "debugger.hpp"
#include "maps.hpp"
#include "registers.hpp"
#include "theme.hpp"
#include "variables.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace scdbg {
    namespace {
        constexpr int kDefaultCount = 16;
        constexpr int kMaxTelescopeDepth = 4;

        std::string offset_suffix(int64_t off) {
            if (off == 0)
                return " (cfa)";
            if (off < 0)
                return " (cfa-" + std::to_string(-off) + ")";
            return " (cfa+" + std::to_string(off) + ")";
        }
    } // namespace

    void print_stack(debugger &dbg, int count) {
        if (count <= 0)
            count = kDefaultCount;
        uint64_t rsp = get_register_value(dbg.get_target(), reg::rsp);
        print_telescope(dbg, rsp, count);
    }

    void print_telescope(debugger &dbg, uint64_t base, int count) {
        uint64_t rsp = get_register_value(dbg.get_target(), reg::rsp);
        uint64_t rbp = get_register_value(dbg.get_target(), reg::rbp);
        const auto maps = read_process_maps(dbg.get_pid());
        const bool color = dbg.config().color;
        for (int i = 0; i < count; ++i) {
            uint64_t addr = base + 8 * (uint64_t)i;
            std::ostringstream idx;
            idx << std::hex << std::setw(2) << std::setfill('0') << i << ":" << std::setw(4)
                << (addr - base);
            if (color)
                std::cout << "\033[36m" << idx.str() << "\033[0m│";
            else
                std::cout << idx.str() << "│";

            if (addr == rsp && addr == rbp) {
                std::cout << (color ? " \033[1;35mrbp rsp\033[0m " : " rbp rsp ");
            } else if (addr == rbp) {
                std::cout << (color ? " \033[1;35mrbp\033[0m     " : " rbp     ");
            } else if (addr == rsp) {
                std::cout << (color ? " \033[1;35mrsp\033[0m     " : " rsp     ");
            } else {
                std::ostringstream off;
                off << "+" << std::hex << std::setw(3) << std::setfill('0') << (addr - base);
                std::cout << off.str() << "     ";
            }

            uint64_t value = 0;
            if (!dbg.try_read_memory(addr, value)) {
                std::cout << "<invalid address>\n";
                continue;
            }
            std::cout << render_telescope_value(dbg, value, maps, color, kMaxTelescopeDepth)
                      << "\n";
        }
        std::cout << std::dec << std::setfill(' ');
    }

    void print_frames(debugger &dbg) {
        const auto &snapshot = dbg.stack_frames();
        std::cout << "frames (" << snapshot.frames.size() << "):\n";
        for (size_t i = 0; i < snapshot.frames.size(); ++i) {
            const auto &f = snapshot.frames[i];
            // frames is a detailed view: load this frame's DWARF before naming
            // it so separate-debug shared libraries get the same names as locals.
            const bool have_debug = dbg.dwarf_ok_at(f.lookup_pc);
            auto inlines =
                have_debug ? dbg.inline_frames_at(f.lookup_pc) : std::vector<inline_function>{};
            auto name = dbg.symbolize(f.lookup_pc);
            if (name.empty())
                name = "<symbol unavailable>";
            std::cout << "frame " << std::dec << i << ": " << name << "  pc=0x" << std::hex << f.pc;
            if (f.known[6])
                std::cout << "  rbp=0x" << f.rbp;
            else
                std::cout << "  rbp=<unavailable>";
            if (f.cfa_known)
                std::cout << "  cfa=0x" << f.cfa;
            else
                std::cout << "  cfa=<unavailable>";
            if (f.cfa_known && f.known[7] && f.cfa >= f.sp)
                std::cout << "  size=0x" << (f.cfa - f.sp);
            if (f.fallback)
                std::cout << "  [frame-pointer fallback]";
            std::cout << std::dec << "\n";
            std::cout << "         ret=0x" << std::hex << f.return_address << std::dec;
            if (i + 1 == snapshot.frames.size() && snapshot.error.empty())
                std::cout << "  (stack bottom)";
            std::cout << "\n";
            for (const auto &inlined : inlines)
                std::cout << "         [inline] " << inlined.name << "\n";
            if (f.cfa_known && have_debug) {
                try {
                    const auto vars = collect_local_variables(dbg, f.lookup_pc, f.cfa);
                    if (!vars.empty()) {
                        std::cout << "         locals:";
                        for (const auto &v : vars)
                            std::cout << " " << v.name << " @ 0x" << std::hex << v.address
                                      << std::dec << offset_suffix(v.cfa_offset);
                        std::cout << "\n";
                    }
                } catch (const std::exception &error) {
                    std::cout << "         (locals unavailable: " << error.what() << ")\n";
                }
            }
        }
        if (!snapshot.error.empty())
            std::cout << "  (unwind stopped: " << snapshot.error << ")\n";
        if (snapshot.truncated)
            std::cout << "  (frames truncated)\n";
    }
} // namespace scdbg
