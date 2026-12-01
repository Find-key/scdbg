#ifndef MINIDBG_HEAP_HPP
#define MINIDBG_HEAP_HPP

namespace minidbg {
    class debugger;

    void print_heap(debugger &dbg, int max_chunks = 64);
    void print_tcache(debugger &dbg);
    void print_bins(debugger &dbg);
    void print_vis_heap_chunks(debugger &dbg, int max_chunks = 8);
    void print_errno(debugger &dbg);
} // namespace minidbg

#endif
