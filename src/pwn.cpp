#include "pwn.hpp"

#include "expr.hpp"

#include "debugger.hpp"
#include "disasm.hpp"
#include "registers.hpp"
#include "target.hpp"
#include "theme.hpp"
#include "utils.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <elf.h>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace minidbg {
    namespace {
        struct examine_spec {
            std::size_t count{1};
            std::size_t size{8};
            char format{'x'};
        };

        bool parse_examine_spec(const std::string &spec, examine_spec &out) {
            std::string digits;
            std::size_t size = 8;
            char format = 'x';
            bool have_size = false;

            for (char c : spec) {
                if (std::isdigit(static_cast<unsigned char>(c))) {
                    digits.push_back(c);
                    continue;
                }
                if (c == 'b' || c == 'h' || c == 'w' || c == 'g') {
                    if (have_size) {
                        return false;
                    }
                    have_size = true;
                    size = c == 'b' ? 1 : c == 'h' ? 2 : c == 'w' ? 4 : 8;
                    continue;
                }
                if (std::strchr("xduotcs", c) != nullptr) {
                    format = c;
                    continue;
                }
                if (c == 'i') {
                    format = 'i';
                    continue;
                }
                return false;
            }

            std::size_t count = 1;
            if (!digits.empty()) {
                char *end = nullptr;
                const unsigned long long value = std::strtoull(digits.c_str(), &end, 10);
                if (end == digits.c_str() || *end != '\0' || value == 0 || value > 4096) {
                    return false;
                }
                count = static_cast<std::size_t>(value);
            }

            if (format == 's') {
                size = 1;
            }
            if (format == 'i') {
                size = 8;
            }

            out.count = count;
            out.size = size;
            out.format = format;
            return true;
        }

        bool evaluate_address(debugger &dbg, const std::string &token, std::uint64_t &out) {
            const std::string text = trim(token);
            if (text.empty())
                return false;

            expr_value value;
            std::string error;
            if (evaluate_expression(dbg, text, value, error) && value.available) {
                auto type = value.type;
                while (type && type->type == type_info::kind::alias && type->target)
                    type = type->target;
                if (type && (type->type == type_info::kind::array ||
                             type->type == type_info::kind::struct_type ||
                             type->type == type_info::kind::union_type) &&
                    value.address != 0)
                    out = value.address;
                else
                    out = value.scalar;
                return true;
            }

            for (const auto &symbol : dbg.lookup_symbol(text)) {
                if (symbol.addr != 0 &&
                    (symbol.type == symbol_type::func || symbol.type == symbol_type::object ||
                     symbol.type == symbol_type::notype)) {
                    out = symbol.addr;
                    return true;
                }
            }
            return false;
        }

        bool read_le(debugger &dbg, std::uint64_t addr, std::size_t size, std::uint64_t &value) {
            if (size == 0 || size > 8) {
                return false;
            }
            std::uint8_t buffer[8]{};
            if (!dbg.read_bytes(addr, buffer, size)) {
                return false;
            }
            value = 0;
            for (std::size_t i = 0; i < size; ++i) {
                value |= static_cast<std::uint64_t>(buffer[i]) << (8 * i);
            }
            return true;
        }

        std::string format_value(char format, std::size_t size, std::uint64_t value) {
            std::ostringstream os;
            switch (format) {
            case 'x':
                os << "0x" << std::hex << std::setw(static_cast<int>(size * 2))
                   << std::setfill('0') << value;
                break;
            case 'd': {
                std::int64_t signed_value;
                if (size < 8) {
                    const int shift = 64 - static_cast<int>(size * 8);
                    signed_value = static_cast<std::int64_t>(value << shift) >> shift;
                } else {
                    signed_value = static_cast<std::int64_t>(value);
                }
                os << std::dec << signed_value;
                break;
            }
            case 'u':
                os << std::dec << value;
                break;
            case 'o':
                os << "0" << std::oct << value;
                break;
            case 't': {
                for (int bit = static_cast<int>(size * 8) - 1; bit >= 0; --bit) {
                    os << ((value >> bit) & 1U);
                }
                break;
            }
            case 'c': {
                const char c = static_cast<char>(value & 0xff);
                if (std::isprint(static_cast<unsigned char>(c))) {
                    os << "'" << c << "'";
                } else {
                    os << "\\x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<int>(static_cast<unsigned char>(c));
                }
                break;
            }
            default:
                os << "0x" << std::hex << value;
                break;
            }
            return os.str();
        }

        struct plt_reloc {
            std::string name;
            std::uint64_t got_link{0};
            std::uint64_t got_runtime{0};
            std::uint64_t value{0};
            bool readable{false};
        };

        bool collect_plt_relocs(debugger &dbg, std::vector<plt_reloc> &out, std::string &error) {
            const auto &elf = dbg.elf_image();
            const auto &rela = elf.get_section(".rela.plt");
            const auto &dynsym_section = elf.get_section(".dynsym");

            if (!rela.valid() || rela.data() == nullptr) {
                error = "no .rela.plt section (statically linked or stripped?)";
                return false;
            }
            if (!dynsym_section.valid()) {
                error = "no .dynsym section";
                return false;
            }

            std::vector<elf::sym> dynamic_symbols;
            for (const auto &symbol : dynsym_section.as_symtab()) {
                dynamic_symbols.push_back(symbol);
            }

            const auto *data = static_cast<const unsigned char *>(rela.data());
            constexpr std::size_t kRelaSize = 24;
            for (std::size_t offset = 0; offset + kRelaSize <= rela.size();
                 offset += kRelaSize) {
                std::uint64_t r_offset = 0;
                std::uint64_t r_info = 0;
                std::memcpy(&r_offset, data + offset, sizeof(r_offset));
                std::memcpy(&r_info, data + offset + 8, sizeof(r_info));

                const std::uint32_t symbol_index = static_cast<std::uint32_t>(r_info >> 32);
                const std::uint32_t type = static_cast<std::uint32_t>(r_info & 0xffffffffU);
                if (type != R_X86_64_JUMP_SLOT) {
                    continue;
                }
                if (symbol_index >= dynamic_symbols.size()) {
                    continue;
                }

                plt_reloc relocation;
                relocation.name = dynamic_symbols[symbol_index].get_name();
                if (relocation.name.empty()) {
                    relocation.name = "<unnamed>";
                }
                relocation.got_link = r_offset;
                relocation.got_runtime = dbg.offset_dwarf_address(r_offset);
                relocation.readable =
                    dbg.get_target().read_word(relocation.got_runtime, relocation.value);
                out.push_back(relocation);
            }

            return true;
        }

        bool resolve_target(debugger &dbg, const std::string &token, std::uint64_t &address) {
            return !token.empty() && evaluate_address(dbg, token, address);
        }

        void print_disassembly(debugger &dbg, std::uint64_t start, std::size_t count) {
            if (!disassembler_available()) {
                std::cout << "(disassembler unavailable; rebuild with Capstone for real "
                             "disassembly)\n";
                for (std::size_t i = 0; i < count; ++i) {
                    const std::uint64_t addr = start + i * 8;
                    std::uint8_t bytes[8]{};
                    if (!dbg.read_bytes(addr, bytes, sizeof(bytes))) {
                        std::cout << "0x" << std::hex << addr << ": <invalid>\n";
                        break;
                    }
                    std::cout << "0x" << std::hex << std::setw(16) << std::setfill('0') << addr
                              << ": ";
                    for (std::size_t k = 0; k < sizeof(bytes); ++k) {
                        std::cout << std::setw(2) << std::setfill('0')
                                  << static_cast<unsigned>(bytes[k])
                                  << (k + 1 == sizeof(bytes) ? "" : " ");
                    }
                    std::cout << "\n";
                }
                std::cout << std::dec << std::setfill(' ');
                return;
            }

            const std::uint64_t pc = dbg.get_pc();
            std::uint64_t addr = start;
            std::string last_source;
            unsigned last_line = 0;

            for (std::size_t i = 0; i < count;) {
                std::uint8_t buffer[16]{};
                std::size_t read_length = sizeof(buffer);
                if (!dbg.read_bytes(addr, buffer, read_length)) {
                    if (!dbg.read_bytes(addr, buffer, 8)) {
                        std::cout << "0x" << std::hex << addr << ": <invalid>\n";
                        break;
                    }
                    read_length = 8;
                }

                const auto instructions = disassemble(addr, buffer, read_length, 1);
                if (instructions.empty()) {
                    std::cout << "0x" << std::hex << std::setw(16) << std::setfill('0') << addr
                              << "  <bad instruction>\n";
                    break;
                }
                const auto &instruction = instructions[0];

                try {
                    auto line = dbg.get_line_entry_from_pc(instruction.address);
                    if (!line.file.empty() &&
                        (line.line != last_line || line.file != last_source)) {
                        std::cout << "   ; " << line.file << ":" << std::dec
                                  << line.line << "\n";
                        last_line = line.line;
                        last_source = line.file;
                    }
                } catch (const std::exception &) {
                }

                const bool here = instruction.address == pc ||
                                  (pc > instruction.address &&
                                   pc < instruction.address + instruction.size);
                const bool color = dbg.config().color;
                if (color && here) {
                    std::cout << "\033[1;32m►  0x" << std::right << std::hex << std::setw(16)
                              << std::setfill('0') << instruction.address << std::dec
                              << "\033[0m  " << std::setfill(' ');
                } else {
                    std::cout << (here ? "-> " : "   ") << std::right << "0x" << std::hex
                              << std::setw(16) << std::setfill('0') << instruction.address
                              << std::dec << "  " << std::setfill(' ');
                }

                std::string symbol = dbg.symbolize(instruction.address);
                if (!symbol.empty()) {
                    symbol = "<" + symbol + ">";
                }
                if (color && !symbol.empty()) {
                    std::cout << "\033[35m" << std::left << std::setw(24) << symbol << "\033[0m  ";
                } else {
                    std::cout << std::left << std::setw(24) << symbol << "  ";
                }
                if (color) {
                    std::cout << "\033[2m" << std::setw(24) << instruction.bytes << "\033[0m  ";
                } else {
                    std::cout << std::setw(24) << instruction.bytes << "  ";
                }

                const auto sp = instruction.text.find(' ');
                const std::string mnemonic =
                    sp == std::string::npos ? instruction.text : instruction.text.substr(0, sp);
                const std::string operands =
                    sp == std::string::npos ? "" : instruction.text.substr(sp);
                if (color) {
                    const char *mc = "\033[0m";
                    if (mnemonic == "call" || mnemonic == "ret" || mnemonic == "syscall" ||
                        mnemonic == "int" || mnemonic == "int3" ||
                        (!mnemonic.empty() && mnemonic[0] == 'j')) {
                        mc = "\033[1;31m";
                    } else if (mnemonic.rfind("mov", 0) == 0 || mnemonic == "lea" ||
                               mnemonic == "push" || mnemonic == "pop") {
                        mc = "\033[36m";
                    } else if (mnemonic == "cmp" || mnemonic == "test") {
                        mc = "\033[33m";
                    }
                    std::cout << mc << mnemonic << "\033[0m" << operands;
                } else {
                    std::cout << instruction.text;
                }

                if (here) {
                    const auto rflags = get_register_value(dbg.get_target(), reg::rflags);
                    const int taken = predict_conditional_jump(mnemonic, rflags);
                    if (taken == 1) {
                        std::cout << (color ? "  \033[1;32m✔ JUMP TAKEN\033[0m"
                                            : "  [JUMP TAKEN]");
                    } else if (taken == 0) {
                        std::cout << (color ? "  \033[2;31m✘ NOT TAKEN\033[0m"
                                            : "  [NOT TAKEN]");
                    }
                }
                std::cout << "\n";

                addr += instruction.size;
                ++i;
            }
            std::cout << std::dec << std::setfill(' ');
        }

        void print_usage(const char *usage) {
            std::cerr << "usage: " << usage << "\n";
        }
    } // namespace

    bool resolve_address(debugger &dbg, const std::string &text, std::uint64_t &out) {
        return evaluate_address(dbg, text, out);
    }

    void print_examine(debugger &dbg, const std::string &spec, const std::string &address) {
        examine_spec format;
        if (!parse_examine_spec(spec, format)) {
            print_usage("x/<count><size><format> <address>   (formats: x d u o t c s i, "
                        "sizes: b h w g)");
            return;
        }

        std::uint64_t base = 0;
        if (!evaluate_address(dbg, address, base)) {
            std::cerr << "error: invalid address: " << address << "\n";
            return;
        }

        if (format.format == 'i') {
            print_disassembly(dbg, base, format.count);
            return;
        }

        if (format.format == 's') {
            std::string text;
            for (std::size_t i = 0; i < 256; ++i) {
                char c = 0;
                if (!dbg.read_bytes(base + i, &c, 1) || c == '\0') {
                    break;
                }
                if (c == '\\' || c == '"') {
                    text.push_back('\\');
                    text.push_back(c);
                } else if (c == '\n') {
                    text += "\\n";
                } else if (c == '\t') {
                    text += "\\t";
                } else if (c == '\r') {
                    text += "\\r";
                } else if (std::isprint(static_cast<unsigned char>(c))) {
                    text.push_back(c);
                } else {
                    char escaped[8];
                    std::snprintf(escaped, sizeof(escaped), "\\x%02x",
                                  static_cast<unsigned char>(c));
                    text += escaped;
                }
            }
            std::cout << "0x" << std::hex << base << ": \"" << text << "\"\n" << std::dec;
            return;
        }

        for (std::size_t i = 0; i < format.count; ++i) {
            const std::uint64_t addr = base + i * format.size;
            std::cout << "0x" << std::hex << addr << ": ";

            std::uint64_t value = 0;
            if (!read_le(dbg, addr, format.size, value)) {
                std::cout << "<invalid>\n";
                break;
            }
            std::cout << format_value(format.format, format.size, value);

            if (format.size == 8 && format.format == 'x') {
                const std::string symbol = dbg.symbolize(value);
                if (!symbol.empty()) {
                    std::cout << "  <" << symbol << ">";
                }
            }
            std::cout << "\n";
        }
        std::cout << std::dec << std::setfill(' ');
    }

    void print_nearpc(debugger &dbg, int count, const std::string &address) {
        std::uint64_t start = dbg.get_pc();
        if (!address.empty() && !resolve_target(dbg, address, start)) {
            std::cerr << "error: invalid address or symbol: " << address << "\n";
            return;
        }
        print_disassembly(dbg, start, static_cast<std::size_t>(count));
    }

    void print_disassemble(debugger &dbg, const std::string &target, int count) {
        std::uint64_t start = dbg.get_pc();
        if (target.empty()) {
            try {
                auto function = dbg.get_function_from_pc(start);
                if (function.valid()) {
                    start = function.low_pc;
                }
            } catch (const std::exception &) {
            }
        } else if (!resolve_target(dbg, target, start)) {
            std::cerr << "error: invalid address or symbol: " << target << "\n";
            return;
        }
        print_disassembly(dbg, start, static_cast<std::size_t>(count));
    }

    void search_memory(debugger &dbg, const std::string &raw_pattern) {
        std::string pattern = raw_pattern;
        const bool quoted =
            pattern.size() >= 2 &&
            ((pattern.front() == '"' && pattern.back() == '"') ||
             (pattern.front() == '\'' && pattern.back() == '\''));

        std::vector<std::uint8_t> needle;
        if (quoted) {
            const std::string body = pattern.substr(1, pattern.size() - 2);
            needle.assign(body.begin(), body.end());
        } else {
            std::uint64_t value = 0;
            if (!parse_u64(pattern, value)) {
                std::cerr << "error: pattern must be a number or a quoted string\n";
                return;
            }
            needle.resize(8);
            for (std::size_t i = 0; i < 8; ++i) {
                needle[i] = static_cast<std::uint8_t>((value >> (8 * i)) & 0xff);
            }
        }

        if (needle.empty()) {
            std::cerr << "error: empty search pattern\n";
            return;
        }

        constexpr std::size_t kChunk = 64 * 1024;
        constexpr std::size_t kMaxMatches = 32;
        constexpr std::uint64_t kMaxScan = 512ULL * 1024 * 1024;
        const std::size_t overlap = needle.size() - 1;

        std::size_t matches = 0;
        std::uint64_t scanned = 0;

        for (const auto &region : dbg.regions()) {
            if (!region.readable()) {
                continue;
            }

            for (std::uint64_t pos = region.start;
                 pos < region.end && matches < kMaxMatches && scanned < kMaxScan;) {
                const std::size_t available =
                    static_cast<std::size_t>(std::min<std::uint64_t>(kChunk, region.end - pos));
                const std::size_t read_length = static_cast<std::size_t>(
                    std::min<std::uint64_t>(available + overlap, region.end - pos));
                if (read_length < needle.size()) {
                    break;
                }

                std::vector<std::uint8_t> buffer(read_length);
                if (!dbg.read_bytes(pos, buffer.data(), read_length)) {
                    pos += available;
                    scanned += available;
                    continue;
                }

                const std::size_t limit =
                    std::min(available, read_length - needle.size() + 1);
                for (std::size_t i = 0; i < limit; ++i) {
                    if (std::memcmp(buffer.data() + i, needle.data(), needle.size()) != 0) {
                        continue;
                    }
                    std::cout << "0x" << std::hex << (pos + i) << "  "
                              << (region.path.empty() ? "[anonymous]" : region.path) << "\n";
                    if (++matches >= kMaxMatches) {
                        break;
                    }
                }

                pos += available;
                scanned += available;
            }

            if (matches >= kMaxMatches || scanned >= kMaxScan) {
                break;
            }
        }

        if (matches == 0) {
            std::cout << "Not found.\n";
        } else {
            std::cout << std::dec << matches << " match(es)\n";
        }
    }

    void print_got(debugger &dbg) {
        std::vector<plt_reloc> relocations;
        std::string error;
        if (!collect_plt_relocs(dbg, relocations, error)) {
            std::cerr << "error: " << error << "\n";
            return;
        }

        std::cout << "GOT entries (" << relocations.size() << "):\n";
        for (const auto &relocation : relocations) {
            std::cout << "  0x" << std::hex << relocation.got_runtime << "  " << std::left
                      << std::setw(28) << relocation.name << std::right << " = ";
            if (!relocation.readable) {
                std::cout << "<unreadable>";
            } else {
                std::cout << "0x" << std::hex << relocation.value;
                const std::string symbol = dbg.symbolize(relocation.value);
                if (!symbol.empty()) {
                    std::cout << "  (" << symbol << ")";
                }
            }
            std::cout << std::dec << "\n";
        }
    }

    void print_plt(debugger &dbg) {
        std::vector<plt_reloc> relocations;
        std::string error;
        if (!collect_plt_relocs(dbg, relocations, error)) {
            std::cerr << "error: " << error << "\n";
            return;
        }

        std::map<std::uint64_t, std::string> by_got;
        for (const auto &relocation : relocations) {
            by_got[relocation.got_link] = relocation.name;
        }

        struct plt_entry {
            std::uint64_t link;
            std::uint64_t runtime;
            std::string name;
        };
        std::vector<plt_entry> entries;

        for (const char *section_name : {".plt", ".plt.sec"}) {
            const auto &section = dbg.elf_image().get_section(section_name);
            if (!section.valid() || section.data() == nullptr || section.size() < 6) {
                continue;
            }

            const auto *bytes = static_cast<const unsigned char *>(section.data());
            const std::uint64_t section_addr = section.get_hdr().addr;
            const std::size_t size = section.size();

            for (std::size_t i = 0; i + 6 <= size; ++i) {
                if (bytes[i] != 0xff || bytes[i + 1] != 0x25) {
                    continue;
                }

                std::int32_t displacement = 0;
                std::memcpy(&displacement, bytes + i + 2, sizeof(displacement));
                const std::int64_t target = static_cast<std::int64_t>(section_addr + i + 6) +
                                            static_cast<std::int64_t>(displacement);
                const auto it = by_got.find(static_cast<std::uint64_t>(target));
                if (it == by_got.end()) {
                    continue;
                }

                std::size_t start = i;
                if (i >= 4 && bytes[i - 4] == 0xf3 && bytes[i - 3] == 0x0f &&
                    bytes[i - 2] == 0x1e && bytes[i - 1] == 0xfa) {
                    start = i - 4; // endbr64
                } else if (i >= 1 && bytes[i - 1] == 0xf2) {
                    start = i - 1; // bnd jmp
                }

                entries.push_back(plt_entry{section_addr + start,
                                            dbg.offset_dwarf_address(section_addr + start),
                                            it->second});
            }
        }

        std::sort(entries.begin(), entries.end(),
                  [](const plt_entry &a, const plt_entry &b) { return a.link < b.link; });
        entries.erase(std::unique(entries.begin(), entries.end(),
                                  [](const plt_entry &a, const plt_entry &b) {
                                      return a.link == b.link;
                                  }),
                      entries.end());

        std::cout << "PLT entries (" << entries.size() << "):\n";
        for (const auto &entry : entries) {
            std::cout << "  0x" << std::hex << entry.runtime << "  " << entry.name << "@plt\n";
        }
        std::cout << std::dec;
    }

    void print_checksec(debugger &dbg) {
        const auto &elf = dbg.elf_image();
        const auto &header = elf.get_hdr();

        const bool pie = header.type == elf::et::dyn;
        bool nx = true;
        bool relro = false;

        for (const auto &segment : elf.segments()) {
            const std::uint32_t type = static_cast<std::uint32_t>(segment.get_hdr().type);
            const std::uint32_t flags = static_cast<std::uint32_t>(segment.get_hdr().flags);
            if (type == PT_GNU_STACK) {
                nx = (flags & PF_X) == 0;
            }
            if (type == PT_GNU_RELRO) {
                relro = true;
            }
        }

        bool bind_now = false;
        const auto &dynamic = elf.get_section(".dynamic");
        if (dynamic.valid() && dynamic.data() != nullptr) {
            const auto *data = static_cast<const unsigned char *>(dynamic.data());
            for (std::size_t offset = 0; offset + 16 <= dynamic.size(); offset += 16) {
                std::int64_t tag = 0;
                std::uint64_t value = 0;
                std::memcpy(&tag, data + offset, sizeof(tag));
                std::memcpy(&value, data + offset + 8, sizeof(value));
                if (tag == DT_NULL) {
                    break;
                }
                if (tag == DT_BIND_NOW || (tag == DT_FLAGS && (value & DF_BIND_NOW)) ||
                    (tag == DT_FLAGS_1 && (value & DF_1_NOW))) {
                    bind_now = true;
                }
            }
        }

        bool canary = false;
        bool fortify = false;
        for (const auto &section : elf.sections()) {
            if (section.get_hdr().type != elf::sht::symtab &&
                section.get_hdr().type != elf::sht::dynsym) {
                continue;
            }
            for (const auto &symbol : section.as_symtab()) {
                const std::string name = symbol.get_name();
                if (name == "__stack_chk_fail") {
                    canary = true;
                }
                if (name.size() > 4 && name.compare(name.size() - 4, 4, "_chk") == 0) {
                    fortify = true;
                }
            }
        }

        std::cout << "checksec:\n";
        std::cout << "  Arch:     "
                  << (header.machine == 62 ? "amd64"
                                           : std::to_string(static_cast<int>(header.machine)))
                  << "\n";
        std::cout << "  RELRO:    "
                  << (relro ? (bind_now ? "Full RELRO" : "Partial RELRO") : "No RELRO") << "\n";
        std::cout << "  Stack:    " << (canary ? "Canary found" : "No canary found") << "\n";
        std::cout << "  NX:       " << (nx ? "NX enabled" : "NX disabled") << "\n";
        std::cout << "  PIE:      " << (pie ? "PIE enabled" : "No PIE") << "\n";
        std::cout << "  Fortify:  " << (fortify ? "Enabled" : "Disabled") << "\n";
    }
} // namespace minidbg
