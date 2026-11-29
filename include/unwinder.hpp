#ifndef MINIDBG_UNWINDER_HPP
#define MINIDBG_UNWINDER_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace minidbg {
    class target;

    // Register arrays are indexed by the x86-64 DWARF register number.
    struct stack_frame {
        std::uint64_t pc = 0;
        std::uint64_t lookup_pc = 0;
        std::uint64_t sp = 0;
        std::uint64_t rbp = 0;
        std::uint64_t cfa = 0;
        std::uint64_t return_address = 0;
        bool cfa_known = false;
        bool activation = false;
        bool fallback = false;
        std::array<std::uint64_t, 17> registers{};
        std::array<bool, 17> known{};
    };

    struct unwind_result {
        std::vector<stack_frame> frames;
        std::string error;
        bool truncated = false;
    };

    class unwinder {
    public:
        unwind_result unwind(target &t, std::size_t max_frames = 128) const;
    };
} // namespace minidbg

#endif
