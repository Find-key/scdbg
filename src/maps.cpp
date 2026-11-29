#include "maps.hpp"

#include <cstdlib>
#include <fstream>
#include <sstream>

namespace minidbg {
    std::vector<map_entry> read_process_maps(pid_t pid) {
        std::vector<map_entry> entries;
        std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
        if (!maps) {
            return entries;
        }

        std::string line;
        while (std::getline(maps, line)) {
            std::istringstream ss{line};
            std::string range, perms, offset, dev, inode;
            if (!(ss >> range >> perms >> offset >> dev >> inode)) {
                continue;
            }

            const auto dash = range.find('-');
            if (dash == std::string::npos) {
                continue;
            }

            map_entry entry;
            entry.start = std::strtoull(range.substr(0, dash).c_str(), nullptr, 16);
            entry.end = std::strtoull(range.substr(dash + 1).c_str(), nullptr, 16);
            entry.offset = std::strtoull(offset.c_str(), nullptr, 16);
            entry.perms = perms;
            entry.dev = dev;
            entry.inode = inode;

            std::string path;
            std::getline(ss, path);
            const auto first = path.find_first_not_of(" \t");
            if (first != std::string::npos) {
                entry.path = path.substr(first);
            }

            const std::string deleted = " (deleted)";
            if (entry.path.size() > deleted.size() &&
                entry.path.compare(entry.path.size() - deleted.size(), deleted.size(),
                                   deleted) == 0) {
                entry.path.resize(entry.path.size() - deleted.size());
            }

            entries.push_back(entry);
        }

        return entries;
    }
} // namespace minidbg
