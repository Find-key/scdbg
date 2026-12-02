#include "theme.hpp"

#include "debugger.hpp"
#include "disasm.hpp"

#include <algorithm>
#include <cctype>
#include <iomanip>
#include <sstream>
#include <sys/ioctl.h>
#include <unistd.h>

namespace scdbg {
    namespace {
        std::string hex_str(std::uint64_t v) {
            std::ostringstream os;
            os << "0x" << std::hex << v;
            return os.str();
        }

        const map_entry *find_map(std::uint64_t addr, const std::vector<map_entry> &maps) {
            if (addr == 0 || addr >= 0x800000000000ULL)
                return nullptr;
            for (const auto &m : maps) {
                if (m.contains(addr))
                    return &m;
            }
            return nullptr;
        }

        std::string code_preview(debugger &dbg, std::uint64_t addr) {
            std::uint8_t buf[16]{};
            std::size_t len = sizeof(buf);
            if (!dbg.read_bytes(addr, buf, len)) {
                len = 8;
                if (!dbg.read_bytes(addr, buf, len))
                    return "<unreadable>";
            }
            if (disassembler_available()) {
                const auto insns = disassemble(addr, buf, len, 1);
                if (!insns.empty())
                    return insns[0].text;
            }
            std::ostringstream os;
            const std::size_t n = std::min<std::size_t>(len, 8);
            for (std::size_t i = 0; i < n; ++i)
                os << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(buf[i])
                   << (i + 1 < n ? " " : "");
            return os.str();
        }
    } // namespace

    int terminal_width() {
        struct winsize ws {};
        if (isatty(STDOUT_FILENO) && ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0)
            return std::max(60, std::min<int>(ws.ws_col, 140));
        return 80;
    }

    const char *ansi_reset(bool color) {
        return color ? "\033[0m" : "";
    }

    const char *ansi_color_for_entry(const map_entry &entry, bool color) {
        if (!color)
            return "";
        if (entry.executable())
            return "\033[31m"; // red: executable code
        if (entry.path == "[stack]" || entry.path.find("[stack:") == 0)
            return "\033[35m"; // magenta/pink: stack
        if (entry.path == "[heap]")
            return "\033[32m"; // green: heap
        if (entry.writable())
            return "\033[33m"; // yellow: writable data
        if (entry.readable())
            return "\033[34m"; // blue: read-only data
        return "\033[2m";
    }

    const char *ansi_color_for_address(std::uint64_t addr, const std::vector<map_entry> &maps,
                                       bool color) {
        if (!color)
            return "";
        const auto *entry = find_map(addr, maps);
        if (!entry)
            return "";
        return ansi_color_for_entry(*entry, color);
    }

    std::string format_eflags(std::uint64_t rflags, bool color) {
        static const struct {
            const char *name;
            unsigned bit;
        } flags[] = {
            {"cf", 0}, {"pf", 2}, {"af", 4},  {"zf", 6},
            {"sf", 7}, {"if", 9}, {"df", 10}, {"of", 11},
        };
        std::string out = "[ ";
        for (const auto &f : flags) {
            const bool set = ((rflags >> f.bit) & 1ULL) != 0;
            std::string label = f.name;
            if (set) {
                for (char &c : label)
                    c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
                if (color)
                    out += "\033[1;32m" + label + "\033[0m ";
                else
                    out += label + " ";
            } else {
                if (color)
                    out += "\033[2m" + label + "\033[0m ";
                else
                    out += label + " ";
            }
        }
        out += "]";
        return out;
    }

    int predict_conditional_jump(const std::string &mnemonic, std::uint64_t rflags) {
        const bool cf = (rflags & (1ULL << 0)) != 0;
        const bool pf = (rflags & (1ULL << 2)) != 0;
        const bool zf = (rflags & (1ULL << 6)) != 0;
        const bool sf = (rflags & (1ULL << 7)) != 0;
        const bool of = (rflags & (1ULL << 11)) != 0;

        if (mnemonic == "je" || mnemonic == "jz")
            return zf ? 1 : 0;
        if (mnemonic == "jne" || mnemonic == "jnz")
            return !zf ? 1 : 0;
        if (mnemonic == "jb" || mnemonic == "jc" || mnemonic == "jnae")
            return cf ? 1 : 0;
        if (mnemonic == "jae" || mnemonic == "jnc" || mnemonic == "jnb")
            return !cf ? 1 : 0;
        if (mnemonic == "jbe" || mnemonic == "jna")
            return (cf || zf) ? 1 : 0;
        if (mnemonic == "ja" || mnemonic == "jnbe")
            return (!cf && !zf) ? 1 : 0;
        if (mnemonic == "jl" || mnemonic == "jnge")
            return (sf != of) ? 1 : 0;
        if (mnemonic == "jge" || mnemonic == "jnl")
            return (sf == of) ? 1 : 0;
        if (mnemonic == "jle" || mnemonic == "jng")
            return (zf || sf != of) ? 1 : 0;
        if (mnemonic == "jg" || mnemonic == "jnle")
            return (!zf && sf == of) ? 1 : 0;
        if (mnemonic == "js")
            return sf ? 1 : 0;
        if (mnemonic == "jns")
            return !sf ? 1 : 0;
        if (mnemonic == "jo")
            return of ? 1 : 0;
        if (mnemonic == "jno")
            return !of ? 1 : 0;
        if (mnemonic == "jp" || mnemonic == "jpe")
            return pf ? 1 : 0;
        if (mnemonic == "jnp" || mnemonic == "jpo")
            return !pf ? 1 : 0;
        return -1;
    }

    std::string try_read_ascii_preview(debugger &dbg, std::uint64_t addr) {
        unsigned char buf[48]{};
        if (!dbg.read_bytes(addr, buf, 4))
            return "";
        std::size_t n = sizeof(buf);
        while (n > 4 && !dbg.read_bytes(addr, buf, n))
            n /= 2;
        std::string s;
        bool terminated = false;
        for (std::size_t i = 0; i < n; ++i) {
            const unsigned char c = buf[i];
            if (c == 0) {
                terminated = true;
                break;
            }
            if (c == '\n') {
                s += "\\n";
            } else if (c == '\t') {
                s += "\\t";
            } else if (c >= 32 && c < 127) {
                s.push_back(static_cast<char>(c));
            } else {
                return "";
            }
        }
        if (s.size() < 4)
            return "";
        if (!terminated && s.size() >= 32)
            s = s.substr(0, 32) + "...";
        return "'" + s + "'";
    }

    std::string render_telescope_value(debugger &dbg, std::uint64_t value,
                                       const std::vector<map_entry> &maps, bool color,
                                       int max_depth) {
        auto colored_hex = [&](std::uint64_t v) {
            const char *c = ansi_color_for_address(v, maps, color);
            return std::string(c) + hex_str(v) + (*c ? "\033[0m" : "");
        };

        std::string out = colored_hex(value);
        const auto *entry = find_map(value, maps);
        if (!entry)
            return out;

        if (entry->executable()) {
            const std::string sym = dbg.symbolize(value);
            if (!sym.empty()) {
                out += color ? " (\033[1;31m" + sym + "\033[0m)" : " (" + sym + ")";
            }
            out += " ◂— ";
            out += color ? "\033[36m" + code_preview(dbg, value) + "\033[0m"
                         : code_preview(dbg, value);
            return out;
        }

        const std::string preview = try_read_ascii_preview(dbg, value);
        if (!preview.empty()) {
            out += " ◂— ";
            out += color ? "\033[33m" + preview + "\033[0m" : preview;
            return out;
        }

        std::uint64_t cur = value;
        for (int depth = 0; depth < max_depth; ++depth) {
            std::uint64_t next = 0;
            if (!dbg.try_read_memory(cur, next)) {
                out += " —▸ <unreadable>";
                break;
            }
            const auto *next_entry = find_map(next, maps);
            if (!next_entry) {
                out += " ◂— " + hex_str(next);
                break;
            }
            out += " —▸ " + colored_hex(next);
            if (next_entry->executable()) {
                const std::string sym = dbg.symbolize(next);
                if (!sym.empty()) {
                    out += color ? " (\033[1;31m" + sym + "\033[0m)" : " (" + sym + ")";
                }
                out += " ◂— ";
                out += color ? "\033[36m" + code_preview(dbg, next) + "\033[0m"
                             : code_preview(dbg, next);
                break;
            }
            const std::string str_preview = try_read_ascii_preview(dbg, next);
            if (!str_preview.empty()) {
                out += " ◂— ";
                out += color ? "\033[33m" + str_preview + "\033[0m" : str_preview;
                break;
            }
            cur = next;
        }
        return out;
    }
} // namespace scdbg
