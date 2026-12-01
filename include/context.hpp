#ifndef MINIDBG_CONTEXT_HPP
#define MINIDBG_CONTEXT_HPP

#include <iosfwd>
#include <string>
#include <vector>

namespace minidbg {
    class debugger;

    struct debugger_config {
        bool auto_context{false};
        std::vector<std::string> context_sections{"regs", "disasm", "source", "stack", "backtrace"};
        int context_disasm_lines{6};
        int context_stack_lines{8};
        bool color{false};
        bool status_prompt{false};
        bool logging_enabled{false};
        std::string logging_file{"scdbg.log"};
    };

    bool is_valid_context_section(const std::string &name);
    void print_context(debugger &dbg, const debugger_config &cfg,
                       const std::vector<std::string> &override_sections = {});
    void print_config(const debugger_config &cfg, std::ostream &out,
                      const std::string &option = "");
} // namespace minidbg

#endif
