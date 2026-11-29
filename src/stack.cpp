#include "stack.hpp"

#include "debugger.hpp"
#include "registers.hpp"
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

namespace minidbg {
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

        std::string hex_str(uint64_t v) {
            std::ostringstream os;
            os << "0x" << std::hex << v;
            return os.str();
        }


        int probe_mapping(pid_t pid, uint64_t addr) {
            if (addr == 0 || addr >= 0x800000000000ULL)
                return 0;
            std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
            std::string line;
            while (std::getline(maps, line)) {
                uint64_t start = 0, end = 0;
                char perms[8] = {0};
                if (std::sscanf(line.c_str(), "%lx-%lx %7s", &start, &end, perms) != 3)
                    continue;
                if (addr >= start && addr < end)
                    return std::strchr(perms, 'x') ? 2 : 1;
            }
            return 0;
        }

        std::string code_symbol(debugger &dbg, uint64_t addr) {
            const std::string name = dbg.symbolize(addr);
            return name.empty() ? "" : "(" + name + ")";
        }

        // Raw bytes at addr as "48 8b 45 f8 ..." (8 bytes; Capstone disassembly would be a nicer follow-up).
        std::string instr_bytes(debugger &dbg, uint64_t addr) {
            uint64_t v = 0;
            if (!dbg.try_read_memory(addr, v)) {
                return "<unreadable>";
            }
            std::ostringstream os;
            for (int i = 7; i >= 0; --i)
                os << std::hex << std::setw(2) << std::setfill('0') << ((v >> (8 * i)) & 0xff)
                   << (i ? " " : "");
            return os.str();
        }

        std::string render_slot_value(debugger &dbg, uint64_t value) {
            std::string out = hex_str(value);
            int probe = probe_mapping(dbg.get_pid(), value);
            if (probe == 0)
                return out;
            if (probe == 2) {
                std::string sym = code_symbol(dbg, value);
                out += (sym.empty() ? " " : " " + sym + " ");
                out += "◂— " + instr_bytes(dbg, value);
                return out;
            }
            uint64_t cur = value;
            for (int depth = 0; depth < kMaxTelescopeDepth; ++depth) {
                uint64_t next = 0;
                if (!dbg.try_read_memory(cur, next)) {
                    out += " —▸ <unreadable>";
                    break;
                }
                int p = probe_mapping(dbg.get_pid(), next);
                if (p == 0) {
                    out += " ◂— " + hex_str(next);
                    break;
                }
                out += " —▸ " + hex_str(next);
                if (p == 2) {
                    std::string sym = code_symbol(dbg, next);
                    out += (sym.empty() ? " " : " " + sym + " ");
                    out += "◂— " + instr_bytes(dbg, next);
                    break;
                }
                cur = next;
            }
            return out;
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
        for (int i = 0; i < count; ++i) {
            uint64_t addr = base + 8 * (uint64_t)i;
            std::ostringstream idx;
            idx << std::hex << std::setw(2) << std::setfill('0') << i << ":" << std::setw(4)
                << (addr - base);
            std::cout << idx.str() << "│";

            if (addr == rsp && addr == rbp) {
                std::cout << " rbp rsp ";
            } else if (addr == rbp) {
                std::cout << " rbp     ";
            } else if (addr == rsp) {
                std::cout << " rsp     ";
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
            std::cout << render_slot_value(dbg, value) << "\n";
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
            auto inlines = have_debug ? dbg.inline_frames_at(f.lookup_pc)
                                      : std::vector<inline_function>{};
            auto name = dbg.symbolize(f.lookup_pc);
            if (name.empty()) name = "<unknown>";
            std::cout << "frame " << std::dec << i << ": " << name << "  pc=0x" << std::hex << f.pc;
            if (f.known[6]) std::cout << "  rbp=0x" << f.rbp;
            else std::cout << "  rbp=<unavailable>";
            if (f.cfa_known) std::cout << "  cfa=0x" << f.cfa;
            else std::cout << "  cfa=<unavailable>";
            if (f.cfa_known && f.known[7] && f.cfa >= f.sp)
                std::cout << "  size=0x" << (f.cfa - f.sp);
            if (f.fallback) std::cout << "  [frame-pointer fallback]";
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
                            std::cout << " " << v.name << " @ 0x" << std::hex << v.address << std::dec
                                      << offset_suffix(v.cfa_offset);
                        std::cout << "\n";
                    }
                } catch (const std::exception &error) {
                    std::cout << "         (locals unavailable: " << error.what() << ")\n";
                }
            }
        }
        if (!snapshot.error.empty()) std::cout << "  (unwind stopped: " << snapshot.error << ")\n";
        if (snapshot.truncated) std::cout << "  (frames truncated)\n";
    }
} // namespace minidbg
