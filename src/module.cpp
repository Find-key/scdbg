#include "module.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <limits.h>
#include <unistd.h>

namespace minidbg {
    namespace {
        unsigned load_le16(const unsigned char *p) {
            return static_cast<unsigned>(p[0] | (p[1] << 8));
        }

        std::uint32_t load_le32(const unsigned char *p) {
            return static_cast<std::uint32_t>(p[0]) |
                   (static_cast<std::uint32_t>(p[1]) << 8) |
                   (static_cast<std::uint32_t>(p[2]) << 16) |
                   (static_cast<std::uint32_t>(p[3]) << 24);
        }

        std::string real_path(const std::string &path) {
            char resolved[PATH_MAX];
            if (realpath(path.c_str(), resolved) != nullptr) {
                return resolved;
            }
            return path;
        }

        struct module_group {
            std::string path;
            std::uintptr_t base{static_cast<std::uintptr_t>(-1)};
            std::vector<map_entry> mappings;
        };
    } // namespace

    int elf_dwarf_version(const elf::elf &image) {
        if (!image.valid()) {
            return 0;
        }

        const auto &section = image.get_section(".debug_info");
        if (!section.valid() || section.data() == nullptr || section.size() < 6) {
            return 0;
        }

        const auto *p = static_cast<const unsigned char *>(section.data());
        const std::uint32_t length = load_le32(p);
        if (length == 0xffffffffU) {
            if (section.size() < 14) {
                return 0;
            }
            return static_cast<int>(load_le16(p + 12));
        }
        return static_cast<int>(load_le16(p + 4));
    }

    bool module::contains(std::uintptr_t runtime_addr) const {
        for (const auto &mapping : mappings) {
            if (mapping.contains(runtime_addr)) {
                return true;
            }
        }
        return false;
    }

    bool module::has_debug_section() const {
        if (!elf.valid())
            return false;
        const auto &info = elf.get_section(".debug_info");
        const auto &compressed = elf.get_section(".zdebug_info");
        return (info.valid() && info.size() > 0) || (compressed.valid() && compressed.size() > 0);
    }

    std::string module::basename() const {
        const auto slash = path.find_last_of('/');
        return slash == std::string::npos ? path : path.substr(slash + 1);
    }

    void address_space::refresh(pid_t pid, const std::string &main_path,
                                std::uintptr_t main_base, const elf::elf &main_elf,
                                const std::shared_ptr<debug_info> &main_debug) {
        m_main_real = real_path(main_path);

        std::vector<module_group> groups;
        for (const auto &mapping : read_process_maps(pid)) {
            if (mapping.path.empty() || mapping.path[0] != '/') {
                continue;
            }

            auto it = std::find_if(groups.begin(), groups.end(),
                                   [&mapping](const module_group &group) {
                                       return group.path == mapping.path;
                                   });
            if (it == groups.end()) {
                module_group group;
                group.path = mapping.path;
                groups.push_back(std::move(group));
                it = groups.end() - 1;
            }

            it->mappings.push_back(mapping);
            const std::uintptr_t candidate =
                static_cast<std::uintptr_t>(mapping.start - mapping.offset);
            if (candidate < it->base) {
                it->base = candidate;
            }
        }

        auto base_for = [&](const module_group &group) -> std::uintptr_t {
            return group.path == m_main_real ? main_base : group.base;
        };

        bool unchanged = groups.size() == m_modules.size();
        if (unchanged) {
            for (std::size_t i = 0; i < groups.size(); ++i) {
                if (m_modules[i]->path != groups[i].path ||
                    m_modules[i]->base != base_for(groups[i]) ||
                    !m_modules[i]->elf.valid()) {
                    unchanged = false;
                    break;
                }
            }
        }
        if (unchanged) {
            return;
        }

        auto old_modules = std::move(m_modules);
        m_modules.clear();

        for (const auto &group : groups) {
            auto old = std::find_if(old_modules.begin(), old_modules.end(),
                [&](const std::unique_ptr<module> &candidate) {
                    return candidate && candidate->path == group.path &&
                           candidate->base == base_for(group) && candidate->elf.valid();
                });
            auto mod = old == old_modules.end()
                ? std::unique_ptr<module>(new module()) : std::move(*old);
            const bool cached = mod->elf.valid();
            mod->path = group.path;
            mod->base = base_for(group);
            mod->mappings = group.mappings;
            if (cached) {
                m_modules.push_back(std::move(mod));
                continue;
            }
            if (group.path == m_main_real) {
                mod->is_main = true;
                mod->elf = main_elf;
                mod->debug = main_debug;
            } else {
                const int fd = open(group.path.c_str(), O_RDONLY);
                if (fd < 0) {
                    continue;
                }
                try {
                    mod->elf = elf::elf{elf::create_mmap_loader(fd)};
                } catch (const std::exception &) {
                    continue;
                }

                try {
                    mod->debug = std::make_shared<debug_info>(group.path);
                } catch (const std::exception &) {
                    // Missing or malformed debug information leaves ELF symbols usable.
                }
            }

            m_modules.push_back(std::move(mod));
        }
    }

    module *address_space::find(std::uintptr_t runtime_addr) {
        for (auto &mod : m_modules) {
            if (mod->contains(runtime_addr)) {
                return mod.get();
            }
        }
        return nullptr;
    }

    const module *address_space::find(std::uintptr_t runtime_addr) const {
        for (const auto &mod : m_modules) {
            if (mod->contains(runtime_addr)) {
                return mod.get();
            }
        }
        return nullptr;
    }

    module *address_space::find_by_path(const std::string &path) {
        for (auto &mod : m_modules) {
            if (mod->path == path) {
                return mod.get();
            }
        }
        return nullptr;
    }

    module *address_space::main_module() {
        for (auto &mod : m_modules) {
            if (mod->is_main) {
                return mod.get();
            }
        }
        return nullptr;
    }

    bool find_elf_symbol(const elf::elf &image, std::uint64_t link_addr, symbol &out,
                         std::uint64_t &offset) {
        bool found = false;
        for (const auto &section : image.sections()) {
            if (section.get_hdr().type != elf::sht::symtab &&
                section.get_hdr().type != elf::sht::dynsym) {
                continue;
            }
            for (const auto &sym : section.as_symtab()) {
                const auto &data = sym.get_data();
                if (data.type() != elf::stt::func && data.type() != elf::stt::notype) {
                    continue;
                }
                if (data.value == 0 || link_addr < data.value) {
                    continue;
                }
                if (data.size != 0) {
                    if (link_addr >= data.value + data.size) {
                        continue;
                    }
                } else if (link_addr != data.value) {
                    continue;
                }

                if (!found || data.value > out.addr) {
                    out = symbol{to_symbol_type(data.type()), sym.get_name(), data.value,
                                 data.size, ""};
                    offset = link_addr - data.value;
                    found = true;
                }
            }
        }
        return found;
    }
} // namespace minidbg
