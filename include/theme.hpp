#ifndef MINIDBG_THEME_HPP
#define MINIDBG_THEME_HPP

#include "maps.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace minidbg {
    class debugger;

    int terminal_width();

    const char *ansi_reset(bool color);
    const char *ansi_color_for_entry(const map_entry &entry, bool color);
    const char *ansi_color_for_address(std::uint64_t addr, const std::vector<map_entry> &maps,
                                       bool color);

    // Format x86-64 EFLAGS into pwndbg-style "[ cf PF af ZF sf IF df of ]".
    std::string format_eflags(std::uint64_t rflags, bool color);

    // Evaluate x86-64 conditional jump mnemonic against rflags.
    // Returns 1 if taken, 0 if not taken, -1 if not a conditional jump.
    int predict_conditional_jump(const std::string &mnemonic, std::uint64_t rflags);

    // If addr points to a printable ASCII C-string (len >= 4), returns "'...'".
    std::string try_read_ascii_preview(debugger &dbg, std::uint64_t addr);

    // pwndbg-style telescope rendering with semantic memory colors, ASCII
    // string preview, and Capstone instruction preview for code pointers.
    std::string render_telescope_value(debugger &dbg, std::uint64_t value,
                                       const std::vector<map_entry> &maps, bool color,
                                       int max_depth = 4);
} // namespace minidbg

#endif
