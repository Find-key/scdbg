#ifndef MINIDBG_EXPR_HPP
#define MINIDBG_EXPR_HPP

#include "debug_info.hpp"
#include "registers.hpp"

#include <cstdint>
#include <memory>
#include <string>

namespace minidbg {
    class debugger;

    struct expr_value {
        std::shared_ptr<type_info> type;
        std::uint64_t scalar{0};
        std::uint64_t address{0};
        std::uint32_t bit_size{0};
        std::uint32_t bit_offset{0};
        bool lvalue{false};
        bool register_value{false};
        bool available{false};
        reg register_id{reg::rax};
    };

    // Evaluate a C-like subset: variables, $reg, *, &, ., ->, [], casts, + and -.
    bool evaluate_expression(debugger &dbg, const std::string &text, expr_value &out,
                             std::string &error);
    bool assign_expression(debugger &dbg, const std::string &text, std::string &error);

    // format: 0/default, 'x', 'd', 'u', 'c', 's'
    void print_expression(debugger &dbg, const std::string &text, char format);
    void print_type_expression(debugger &dbg, const std::string &text);

    bool variable_is_aggregate(const debug_variable &variable);
    void print_debug_variable_value(debugger &dbg, const debug_variable &variable);
} // namespace minidbg

#endif
