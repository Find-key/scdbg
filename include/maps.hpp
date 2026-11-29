#ifndef MINIDBG_MAPS_HPP
#define MINIDBG_MAPS_HPP

#include <cstdint>
#include <string>
#include <sys/types.h>
#include <vector>

namespace minidbg {
    struct map_entry {
        std::uint64_t start{0};
        std::uint64_t end{0};
        std::uint64_t offset{0};
        std::string perms;
        std::string dev;
        std::string inode;
        std::string path;

        bool readable() const { return perms.size() > 0 && perms[0] == 'r'; }
        bool writable() const { return perms.size() > 1 && perms[1] == 'w'; }
        bool executable() const { return perms.size() > 2 && perms[2] == 'x'; }
        bool contains(std::uint64_t addr) const { return addr >= start && addr < end; }
    };

    // 解析 /proc/<pid>/maps。失败时返回空 vector。
    std::vector<map_entry> read_process_maps(pid_t pid);
} // namespace minidbg

#endif
