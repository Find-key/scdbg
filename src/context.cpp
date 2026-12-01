#include "context.hpp"

#include "debugger.hpp"
#include "pwn.hpp"
#include "registers.hpp"
#include "stack.hpp"

#include <iomanip>
#include <iostream>
#include <sstream>

namespace minidbg {
    namespace {
        void print_banner(const std::string &title, bool color) {
            const std::string line(40, '-');
            if (color) {
                std::cout << "\033[1;36m[ " << title << " ]\033[0m " << line << "\n";
            } else {
                std::cout << "[ " << title << " ] " << line << "\n";
            }
        }

        void print_compact_registers(debugger &dbg, bool color) {
            static const struct {
                const char *name;
                reg r;
            } gprs[] = {
                {"rax", reg::rax}, {"rbx", reg::rbx}, {"rcx", reg::rcx}, {"rdx", reg::rdx},
                {"rsi", reg::rsi}, {"rdi", reg::rdi}, {"rbp", reg::rbp}, {"rsp", reg::rsp},
                {"r8", reg::r8},   {"r9", reg::r9},   {"r10", reg::r10}, {"r11", reg::r11},
                {"r12", reg::r12}, {"r13", reg::r13}, {"r14", reg::r14}, {"r15", reg::r15},
                {"rip", reg::rip}, {"eflags", reg::rflags},
            };
            auto &t = dbg.get_target();
            const std::size_t count = sizeof(gprs) / sizeof(gprs[0]);
            for (std::size_t i = 0; i < count; i += 2) {
                for (std::size_t col = 0; col < 2 && i + col < count; ++col) {
                    const auto &entry = gprs[i + col];
                    const auto val = get_register_value(t, entry.r);
                    if (col > 0)
                        std::cout << "  ";
                    if (color)
                        std::cout << "\033[1;33m";
                    std::cout << std::left << std::setw(6) << entry.name;
                    if (color)
                        std::cout << "\033[0m";
                    std::cout << " 0x" << std::right << std::hex << std::setw(16)
                              << std::setfill('0') << val << std::setfill(' ') << std::dec;
                }
                std::cout << "\n";
            }
        }

        void print_source_section(debugger &dbg) {
            try {
                const auto loc = dbg.get_line_entry_from_pc(dbg.get_pc());
                if (!loc.file.empty()) {
                    dbg.print_source(loc.file, loc.line, 2);
                    return;
                }
            } catch (const std::exception &) {
            }
            std::cout << "  (no source line at current PC)\n";
        }
    } // namespace

    bool is_valid_context_section(const std::string &name) {
        return name == "regs" || name == "disasm" || name == "source" ||
               name == "stack" || name == "backtrace";
    }

    void print_context(debugger &dbg, const debugger_config &cfg,
                       const std::vector<std::string> &override_sections) {
        const auto &sections =
            override_sections.empty() ? cfg.context_sections : override_sections;
        for (const auto &section : sections) {
            if (section == "regs") {
                print_banner("REGISTERS", cfg.color);
                print_compact_registers(dbg, cfg.color);
            } else if (section == "disasm") {
                print_banner("DISASM", cfg.color);
                print_nearpc(dbg, cfg.context_disasm_lines, "");
            } else if (section == "source") {
                print_banner("SOURCE", cfg.color);
                print_source_section(dbg);
            } else if (section == "stack") {
                print_banner("STACK", cfg.color);
                print_stack(dbg, cfg.context_stack_lines);
            } else if (section == "backtrace") {
                print_banner("BACKTRACE", cfg.color);
                dbg.print_backtrace();
            }
        }
    }

    void print_config(const debugger_config &cfg, std::ostream &out,
                      const std::string &option) {
        auto join_sections = [&]() {
            std::string s;
            for (std::size_t i = 0; i < cfg.context_sections.size(); ++i) {
                if (i)
                    s += " ";
                s += cfg.context_sections[i];
            }
            return s;
        };
        if (option.empty() || option == "context")
            out << "context: " << (cfg.auto_context ? "on" : "off") << "\n";
        if (option.empty() || option == "context-sections")
            out << "context-sections: " << join_sections() << "\n";
        if (option.empty() || option == "color")
            out << "color: " << (cfg.color ? "on" : "off") << "\n";
        if (option.empty() || option == "prompt")
            out << "prompt: " << (cfg.status_prompt ? "status" : "default") << "\n";
        if (option.empty() || option == "logging") {
            out << "logging: " << (cfg.logging_enabled ? "on" : "off")
                << " (file: " << cfg.logging_file << ")\n";
        }
    }
} // namespace minidbg
