#include "context.hpp"

#include "debugger.hpp"
#include "maps.hpp"
#include "pwn.hpp"
#include "registers.hpp"
#include "stack.hpp"
#include "theme.hpp"

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace scdbg {
    namespace {
        void print_banner(const std::string &title, bool color) {
            const int width = terminal_width();
            const std::string label = "[ " + title + " ]";
            const int fill = std::max(4, width - static_cast<int>(label.size()) - 2);
            const int left = fill / 2;
            const int right = fill - left;

            auto repeat_bar = [](int n) {
                std::string s;
                s.reserve(static_cast<std::size_t>(n) * 3);
                for (int i = 0; i < n; ++i)
                    s += "─";
                return s;
            };

            if (color) {
                std::cout << "\033[2m" << repeat_bar(left) << "\033[0m "
                          << "\033[1;36m" << label << "\033[0m "
                          << "\033[2m" << repeat_bar(right) << "\033[0m\n";
            } else {
                std::cout << repeat_bar(left) << " " << label << " " << repeat_bar(right) << "\n";
            }
        }

        void print_pwndbg_registers(debugger &dbg, debugger_config &cfg) {
            static const struct {
                const char *name;
                reg r;
            } gprs[] = {
                {"RAX", reg::rax}, {"RBX", reg::rbx}, {"RCX", reg::rcx}, {"RDX", reg::rdx},
                {"RDI", reg::rdi}, {"RSI", reg::rsi}, {"R8", reg::r8},   {"R9", reg::r9},
                {"R10", reg::r10}, {"R11", reg::r11}, {"R12", reg::r12}, {"R13", reg::r13},
                {"R14", reg::r14}, {"R15", reg::r15}, {"RBP", reg::rbp}, {"RSP", reg::rsp},
                {"RIP", reg::rip},
            };

            auto &t = dbg.get_target();
            const auto maps = read_process_maps(dbg.get_pid());
            std::unordered_map<int, std::uint64_t> current;

            for (const auto &entry : gprs) {
                const auto val = get_register_value(t, entry.r);
                const int key = static_cast<int>(entry.r);
                current[key] = val;
                const bool changed = cfg.has_prev_regs && cfg.prev_regs.count(key) &&
                                     cfg.prev_regs[key] != val;

                if (changed) {
                    if (cfg.color)
                        std::cout << "\033[1;31m*" << std::left << std::setw(4) << entry.name
                                  << "\033[0m ";
                    else
                        std::cout << "*" << std::left << std::setw(4) << entry.name << " ";
                } else {
                    if (cfg.color)
                        std::cout << " \033[1;33m" << std::left << std::setw(4) << entry.name
                                  << "\033[0m ";
                    else
                        std::cout << " " << std::left << std::setw(4) << entry.name << " ";
                }
                std::cout << render_telescope_value(dbg, val, maps, cfg.color, 3) << "\n";
            }

            const auto rflags = get_register_value(t, reg::rflags);
            const int fkey = static_cast<int>(reg::rflags);
            current[fkey] = rflags;
            const bool fchanged = cfg.has_prev_regs && cfg.prev_regs.count(fkey) &&
                                  cfg.prev_regs[fkey] != rflags;
            if (fchanged) {
                std::cout << (cfg.color ? "\033[1;31m*EFLAGS\033[0m " : "*EFLAGS ");
            } else {
                std::cout << (cfg.color ? " \033[1;33mEFLAGS\033[0m " : " EFLAGS ");
            }
            std::cout << "0x" << std::hex << rflags << std::dec << " "
                      << format_eflags(rflags, cfg.color) << "\n";

            cfg.prev_regs = std::move(current);
            cfg.has_prev_regs = true;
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

    bool is_setting_keyword(const std::string &word) {
        return word == "context" || word == "context-clear" || word == "context-sections" ||
               word == "color" || word == "prompt" || word == "logging";
    }

    void print_context(debugger &dbg, debugger_config &cfg,
                       const std::vector<std::string> &override_sections) {
        if (cfg.context_clear)
            std::cout << "\033[2J\033[H";
        const auto &sections =
            override_sections.empty() ? cfg.context_sections : override_sections;
        for (const auto &section : sections) {
            if (section == "regs") {
                print_banner("REGISTERS", cfg.color);
                print_pwndbg_registers(dbg, cfg);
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
        if (option.empty() || option == "context-clear")
            out << "context-clear: " << (cfg.context_clear ? "on" : "off") << "\n";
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
} // namespace scdbg
