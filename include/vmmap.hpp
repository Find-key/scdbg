#ifndef SCDBG_VMMAP_HPP
#define SCDBG_VMMAP_HPP
#include <cstdint>
#include <sys/types.h>

namespace scdbg {
    void print_vmmap(pid_t pid, uint64_t pc, bool color = false);

} // namespace scdbg

#endif
