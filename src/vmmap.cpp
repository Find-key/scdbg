#include "vmmap.hpp"

#include "maps.hpp"

#include <cstdio>
#include <iomanip>
#include <iostream>
#include <string>

namespace minidbg {
    void print_vmmap(pid_t pid, uint64_t pc) {
        const auto entries = read_process_maps(pid);
        if (entries.empty()) {
            std::cerr << "cannot read /proc/" << pid << "/maps" << std::endl;
            return;
        }

        std::cout << std::left << std::setw(3) << "" << std::setw(34) << "address-range"
                  << std::setw(6) << "perms" << std::setw(10) << "offset" << std::setw(8) << "dev"
                  << std::setw(8) << "inode"
                  << "object" << std::endl;
        std::cout << std::string(72, '-') << std::endl;

        for (const auto &entry : entries) {
            char range[64];
            std::snprintf(range, sizeof(range), "%lx-%lx", static_cast<unsigned long>(entry.start),
                          static_cast<unsigned long>(entry.end));

            char offset[32];
            std::snprintf(offset, sizeof(offset), "%08lx",
                          static_cast<unsigned long>(entry.offset));

            const bool hit = entry.contains(pc);

            std::cout << std::left << std::setw(3) << (hit ? ">" : " ") << std::setw(34) << range
                      << std::setw(6) << entry.perms << std::setw(10) << offset << std::setw(8)
                      << entry.dev << std::setw(8) << entry.inode << entry.path << std::endl;
        }
    }

} // namespace minidbg
