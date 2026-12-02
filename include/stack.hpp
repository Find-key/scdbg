#ifndef SCDBG_STACK_HPP
#define SCDBG_STACK_HPP

#include <cstdint>

namespace scdbg {
    class debugger;

    void print_stack(debugger &dbg, int count = 16);

    void print_telescope(debugger &dbg, uint64_t address, int count);

    void print_frames(debugger &dbg);
} // namespace scdbg

#endif
