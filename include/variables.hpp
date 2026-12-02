#ifndef SCDBG_VARIABLES_HPP
#define SCDBG_VARIABLES_HPP

#include <cstdint>
#include <string>
#include <vector>

namespace scdbg {
    class debugger;

    struct variable_info {
        std::string name;
        int64_t cfa_offset;
        uint64_t address;
    };


    std::vector<variable_info> collect_local_variables(debugger &dbg, uint64_t runtime_pc,
                                                       uint64_t frame_base);

    void print_variables(debugger &dbg);
} // namespace scdbg

#endif
