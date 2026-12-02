#ifndef SCDBG_TARGET_HPP
#define SCDBG_TARGET_HPP

#include "maps.hpp"
#include "registers.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <sys/types.h>
#include <vector>

namespace scdbg {
    using memory_region = map_entry;

    enum class resume_mode { cont, step_insn };

    struct signal_delivery {
        int signo{0};
        bool pass{false};
    };

    struct stop_event {
        enum class kind {
            trap,      // SIGTRAP: breakpoint / exec stop / int3
            step,      // single-step completed
            watchpoint,
            signal,    // other signal
            exited,
            signalled,
            unknown
        };

        kind type{kind::unknown};
        pid_t pid{0};
        int signal{0};
        int signal_code{0};
        std::uintptr_t fault_addr{0};
        int exit_code{-1};
        int term_signal{0};
        bool initial{false}; // PTRACE_ATTACH 的初始 SIGSTOP
        unsigned watch_mask{0};
    };

    // target 是进程控制的唯一入口。所有 ptrace 调用都应落在 ptrace_target 中，
    // debugger / breakpoint / registers 只依赖这个接口。
    class target {
    public:
        virtual ~target() = default;

        virtual pid_t pid() const = 0;
        virtual bool alive() const = 0;

        virtual bool read_memory(std::uintptr_t addr, void *buf, std::size_t len) = 0;
        virtual bool write_memory(std::uintptr_t addr, const void *buf, std::size_t len) = 0;
        virtual bool read_word(std::uintptr_t addr, std::uint64_t &value) = 0;
        virtual bool write_word(std::uintptr_t addr, std::uint64_t value) = 0;

        virtual bool read_register(reg r, std::uint64_t &value) = 0;
        virtual bool write_register(reg r, std::uint64_t value) = 0;

        virtual bool resume(resume_mode mode, const signal_delivery &sig) = 0;
        virtual bool wait(stop_event &event) = 0;
        virtual bool interrupt() = 0;

        virtual bool detach() = 0;
        virtual bool kill() = 0;

        virtual std::vector<memory_region> regions() const = 0;

        virtual bool set_exitkill() = 0;
        virtual bool set_watchpoint(int slot, std::uintptr_t addr, unsigned size, bool access) = 0;
        virtual bool clear_watchpoint(int slot) = 0;
    };

    class ptrace_target : public target {
    public:
        explicit ptrace_target(pid_t pid);
        ~ptrace_target() override;

        // 附加到一个已存在的进程，并消费 PTRACE_ATTACH 产生的初始 stop。
        static std::unique_ptr<ptrace_target> attach(pid_t pid, std::string &error);

        pid_t pid() const override { return m_pid; }
        bool alive() const override { return m_alive; }

        bool read_memory(std::uintptr_t addr, void *buf, std::size_t len) override;
        bool write_memory(std::uintptr_t addr, const void *buf, std::size_t len) override;
        bool read_word(std::uintptr_t addr, std::uint64_t &value) override;
        bool write_word(std::uintptr_t addr, std::uint64_t value) override;

        bool read_register(reg r, std::uint64_t &value) override;
        bool write_register(reg r, std::uint64_t value) override;

        bool resume(resume_mode mode, const signal_delivery &sig) override;
        bool wait(stop_event &event) override;
        bool interrupt() override;

        bool detach() override;
        bool kill() override;

        std::vector<memory_region> regions() const override;

        bool set_exitkill() override;
        bool set_watchpoint(int slot, std::uintptr_t addr, unsigned size, bool access) override;
        bool clear_watchpoint(int slot) override;

    private:
        explicit ptrace_target(pid_t pid, bool attached);
        void invalidate_register_cache();

        struct regs_cache;
        pid_t m_pid{-1};
        bool m_alive{true};
        bool m_attached{false};
        bool m_has_pending{false};
        stop_event m_pending;
        std::unique_ptr<regs_cache> m_regs_cache;
        bool m_vm_readv_disabled{false};
    };
} // namespace scdbg

#endif
