#ifndef SCDBG_CONTEXT_HPP
#define SCDBG_CONTEXT_HPP

#include <cstdint>
#include <iosfwd>
#include <string>
#include <unordered_map>
#include <vector>

namespace scdbg {
    class debugger;

    struct debugger_config {
        bool auto_context{false};
        bool context_clear{false};
        std::vector<std::string> context_sections{"regs", "disasm", "source", "stack", "backtrace"};
        int context_disasm_lines{6};
        int context_stack_lines{8};
        bool color{false};
        bool color_explicit{false};
        bool status_prompt{false};
        bool logging_enabled{false};
        std::string logging_file{"scdbg.log"};

        // Previous stop register snapshot for diff highlighting.
        std::unordered_map<int, std::uint64_t> prev_regs;
        bool has_prev_regs{false};
    };

    bool is_valid_context_section(const std::string &name);
    bool is_setting_keyword(const std::string &word);
    void print_context(debugger &dbg, debugger_config &cfg,
                       const std::vector<std::string> &override_sections = {});
    void print_config(const debugger_config &cfg, std::ostream &out,
                      const std::string &option = "");
} // namespace scdbg

#endif
