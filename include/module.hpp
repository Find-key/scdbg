#ifndef SCDBG_MODULE_HPP
#define SCDBG_MODULE_HPP

#include "debug_info.hpp"
#include "elf_image.hpp"
#include "maps.hpp"
#include "symbol.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <sys/types.h>
#include <vector>

namespace scdbg {
    // 一个已加载的 ELF 模块（主程序 / 共享库 / ld.so）。
    struct module {
        std::string path;
        std::uintptr_t base{0}; // load bias；非 PIE 主程序为 0
        bool is_main{false};

        elf_image elf;
        std::shared_ptr<debug_info> debug;
        std::vector<map_entry> mappings;

        bool contains(std::uintptr_t runtime_addr) const;
        std::uintptr_t relocate(std::uint64_t link_addr) const { return base + link_addr; }
        std::uint64_t unrelocate(std::uintptr_t runtime_addr) const {
            return runtime_addr - base;
        }
        std::string basename() const;
        bool has_debug_section() const;
    };

    // 当前进程的模块表。按 /proc/<pid>/maps 刷新；主程序与共享库都在这里。
    class address_space {
    public:
        void refresh(pid_t pid, const std::string &main_path, std::uintptr_t main_base,
                     const elf_image &main_elf,
                     const std::shared_ptr<debug_info> &main_debug);

        module *find(std::uintptr_t runtime_addr);
        const module *find(std::uintptr_t runtime_addr) const;
        module *find_by_path(const std::string &path);
        module *main_module();
        const std::vector<std::unique_ptr<module>> &modules() const { return m_modules; }

    private:
        std::vector<std::unique_ptr<module>> m_modules;
        std::string m_main_real;
    };

    // 在指定模块的 DWARF / ELF 符号表中查找包含 link_pc 的函数 / 符号。
    bool find_elf_symbol(const elf_image &image, std::uint64_t link_addr, symbol &out,
                         std::uint64_t &offset);
} // namespace scdbg

#endif
