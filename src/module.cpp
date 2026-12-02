#include "module.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <limits.h>
#include <unistd.h>

namespace scdbg {
    namespace {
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

    bool module::contains(std::uintptr_t runtime_addr) const {
        for (const auto &mapping : mappings) {
            if (mapping.contains(runtime_addr)) {
                return true;
            }
        }
        return false;
    }

    bool module::has_debug_section() const {
        return elf.valid() && (elf.has_section(".debug_info") || elf.has_section(".zdebug_info"));
    }

    std::string module::basename() const {
        const auto slash = path.find_last_of('/');
        return slash == std::string::npos ? path : path.substr(slash + 1);
    }

    void address_space::refresh(pid_t pid, const std::string &main_path, std::uintptr_t main_base,
                                const elf_image &main_elf,
                                const std::shared_ptr<debug_info> &main_debug) {
        m_main_real = real_path(main_path);

        std::vector<module_group> groups;
        for (const auto &mapping : read_process_maps(pid)) {
            if (mapping.path.empty() || mapping.path[0] != '/') {
                continue;
            }

            auto it =
                std::find_if(groups.begin(), groups.end(), [&mapping](const module_group &group) {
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
                    m_modules[i]->base != base_for(groups[i]) || !m_modules[i]->elf.valid()) {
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
                                               candidate->base == base_for(group) &&
                                               candidate->elf.valid();
                                    });
            auto mod =
                old == old_modules.end() ? std::unique_ptr<module>(new module()) : std::move(*old);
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
                try {
                    mod->elf = elf_image::open(group.path);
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

    bool find_elf_symbol(const elf_image &image, std::uint64_t link_addr, symbol &out,
                         std::uint64_t &offset) {
        bool found = false;
        for (const auto &entry : image.symbols()) {
            if (entry.type != symbol_type::func && entry.type != symbol_type::notype) {
                continue;
            }
            if (entry.value == 0 || link_addr < entry.value) {
                continue;
            }
            if (entry.size != 0) {
                if (link_addr >= entry.value + entry.size) {
                    continue;
                }
            } else if (link_addr != entry.value) {
                continue;
            }

            if (!found || entry.value > out.addr) {
                out = symbol{entry.type, entry.name, entry.value, entry.size, ""};
                offset = link_addr - entry.value;
                found = true;
            }
        }
        return found;
    }
} // namespace scdbg
