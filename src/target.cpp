#include "target.hpp"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <csignal>
#include <cstring>
#include <elf.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __WALL
#define __WALL 0x40000000
#endif

namespace scdbg {
    namespace {
        unsigned long long *register_field(user_regs_struct &regs, reg r) {
            switch (r) {
            case reg::rax:
                return &regs.rax;
            case reg::rbx:
                return &regs.rbx;
            case reg::rcx:
                return &regs.rcx;
            case reg::rdx:
                return &regs.rdx;
            case reg::rdi:
                return &regs.rdi;
            case reg::rsi:
                return &regs.rsi;
            case reg::rbp:
                return &regs.rbp;
            case reg::rsp:
                return &regs.rsp;
            case reg::r8:
                return &regs.r8;
            case reg::r9:
                return &regs.r9;
            case reg::r10:
                return &regs.r10;
            case reg::r11:
                return &regs.r11;
            case reg::r12:
                return &regs.r12;
            case reg::r13:
                return &regs.r13;
            case reg::r14:
                return &regs.r14;
            case reg::r15:
                return &regs.r15;
            case reg::rip:
                return &regs.rip;
            case reg::rflags:
                return &regs.eflags;
            case reg::cs:
                return &regs.cs;
            case reg::orig_rax:
                return &regs.orig_rax;
            case reg::fs_base:
                return &regs.fs_base;
            case reg::gs_base:
                return &regs.gs_base;
            case reg::fs:
                return &regs.fs;
            case reg::gs:
                return &regs.gs;
            case reg::ss:
                return &regs.ss;
            case reg::ds:
                return &regs.ds;
            case reg::es:
                return &regs.es;
            }
            return nullptr;
        }

        bool read_regs(pid_t pid, user_regs_struct &regs) {
            struct iovec iov {
                &regs, sizeof(regs)
            };
            return ptrace(PTRACE_GETREGSET, pid, reinterpret_cast<void *>(NT_PRSTATUS), &iov) != -1;
        }

        bool write_regs(pid_t pid, const user_regs_struct &regs) {
            struct iovec iov {
                const_cast<user_regs_struct *>(&regs), sizeof(regs)
            };
            return ptrace(PTRACE_SETREGSET, pid, reinterpret_cast<void *>(NT_PRSTATUS), &iov) != -1;
        }
    } // namespace

    struct ptrace_target::regs_cache {
        bool valid{false};
        user_regs_struct regs{};
    };

    ptrace_target::ptrace_target(pid_t pid)
        : m_pid{pid}, m_alive{true}, m_attached{false}, m_regs_cache{new regs_cache()} {}

    ptrace_target::ptrace_target(pid_t pid, bool attached)
        : m_pid{pid}, m_alive{true}, m_attached{attached}, m_regs_cache{new regs_cache()} {}

    ptrace_target::~ptrace_target() = default;

    void ptrace_target::invalidate_register_cache() {
        if (m_regs_cache) {
            m_regs_cache->valid = false;
        }
    }

    std::unique_ptr<ptrace_target> ptrace_target::attach(pid_t pid, std::string &error) {
        if (ptrace(PTRACE_ATTACH, pid, nullptr, nullptr) == -1) {
            error = std::strerror(errno);
            return nullptr;
        }

        int status = 0;
        pid_t waited = -1;
        do {
            waited = waitpid(pid, &status, __WALL);
        } while (waited == -1 && errno == EINTR);

        if (waited == -1 || !WIFSTOPPED(status)) {
            error = "target did not stop after PTRACE_ATTACH";
            return nullptr;
        }

        std::unique_ptr<ptrace_target> result{new ptrace_target(pid, true)};
        stop_event event;
        event.type = stop_event::kind::signal;
        event.pid = pid;
        event.signal = WSTOPSIG(status);
        event.initial = true;
        result->m_pending = event;
        result->m_has_pending = true;
        return result;
    }

    bool ptrace_target::read_word(std::uintptr_t addr, std::uint64_t &value) {
        if (!m_alive) {
            return false;
        }
        errno = 0;
        const long data = ptrace(PTRACE_PEEKDATA, m_pid, addr, nullptr);
        if (data == -1 && errno != 0) {
            return false;
        }
        value = static_cast<std::uint64_t>(data);
        return true;
    }

    bool ptrace_target::write_word(std::uintptr_t addr, std::uint64_t value) {
        if (!m_alive) {
            return false;
        }
        return ptrace(PTRACE_POKEDATA, m_pid, addr, value) != -1;
    }

    bool ptrace_target::read_memory(std::uintptr_t addr, void *buf, std::size_t len) {
        if (!m_alive) {
            return false;
        }
        if (len == 0) {
            return true;
        }
        if (buf == nullptr) {
            return false;
        }
        if (!m_vm_readv_disabled && len <= static_cast<std::size_t>(SSIZE_MAX)) {
            struct iovec local_iov {
                buf, len
            };
            struct iovec remote_iov {
                reinterpret_cast<void *>(addr), len
            };
            const ssize_t nread = ::process_vm_readv(m_pid, &local_iov, 1, &remote_iov, 1, 0);
            if (nread == static_cast<ssize_t>(len)) {
                return true;
            }
            if (nread == -1 && (errno == ENOSYS || errno == EPERM)) {
                m_vm_readv_disabled = true;
            }
        }
        const std::size_t word_size = sizeof(long);
        std::size_t done = 0;
        while (done < len) {
            const std::uintptr_t current = addr + done;
            const std::uintptr_t aligned = current & ~(word_size - 1);
            const std::size_t offset = current - aligned;
            std::uint64_t word = 0;
            if (!read_word(aligned, word)) {
                return false;
            }
            const std::size_t n = std::min(len - done, word_size - offset);
            std::memcpy(static_cast<char *>(buf) + done,
                        reinterpret_cast<const char *>(&word) + offset, n);
            done += n;
        }
        return true;
    }

    bool ptrace_target::write_memory(std::uintptr_t addr, const void *buf, std::size_t len) {
        const std::size_t word_size = sizeof(long);
        std::size_t done = 0;
        while (done < len) {
            const std::uintptr_t current = addr + done;
            const std::uintptr_t aligned = current & ~(word_size - 1);
            const std::size_t offset = current - aligned;
            std::uint64_t word = 0;
            if (!read_word(aligned, word)) {
                return false;
            }
            const std::size_t n = std::min(len - done, word_size - offset);
            std::memcpy(reinterpret_cast<char *>(&word) + offset,
                        static_cast<const char *>(buf) + done, n);
            if (!write_word(aligned, word)) {
                return false;
            }
            done += n;
        }
        return true;
    }

    bool ptrace_target::read_register(reg r, std::uint64_t &value) {
        if (!m_alive || !m_regs_cache) {
            return false;
        }
        if (!m_regs_cache->valid) {
            if (!read_regs(m_pid, m_regs_cache->regs)) {
                return false;
            }
            m_regs_cache->valid = true;
        }
        unsigned long long *field = register_field(m_regs_cache->regs, r);
        if (!field) {
            return false;
        }
        value = static_cast<std::uint64_t>(*field);
        return true;
    }

    bool ptrace_target::write_register(reg r, std::uint64_t value) {
        if (!m_alive || !m_regs_cache) {
            return false;
        }
        if (!m_regs_cache->valid) {
            if (!read_regs(m_pid, m_regs_cache->regs)) {
                return false;
            }
            m_regs_cache->valid = true;
        }
        user_regs_struct updated = m_regs_cache->regs;
        unsigned long long *field = register_field(updated, r);
        if (!field) {
            return false;
        }
        *field = static_cast<unsigned long long>(value);
        invalidate_register_cache();
        return write_regs(m_pid, updated);
    }

    bool ptrace_target::resume(resume_mode mode, const signal_delivery &sig) {
        if (!m_alive) {
            return false;
        }
        invalidate_register_cache();
        const long request = mode == resume_mode::step_insn ? PTRACE_SINGLESTEP : PTRACE_CONT;
        const long data = sig.pass ? sig.signo : 0;
        return ptrace(static_cast<enum __ptrace_request>(request), m_pid, nullptr,
                      reinterpret_cast<void *>(data)) != -1;
    }

    bool ptrace_target::wait(stop_event &event) {
        invalidate_register_cache();
        if (m_has_pending) {
            event = m_pending;
            m_has_pending = false;
            return true;
        }

        if (!m_alive) {
            return false;
        }

        int status = 0;
        pid_t waited = -1;
        do {
            waited = waitpid(m_pid, &status, __WALL);
        } while (waited == -1 && errno == EINTR);

        if (waited == -1) {
            m_alive = false;
            return false;
        }

        event = stop_event{};
        event.pid = m_pid;

        if (WIFEXITED(status)) {
            event.type = stop_event::kind::exited;
            event.exit_code = WEXITSTATUS(status);
            m_alive = false;
            return true;
        }
        if (WIFSIGNALED(status)) {
            event.type = stop_event::kind::signalled;
            event.term_signal = WTERMSIG(status);
            m_alive = false;
            return true;
        }
        if (!WIFSTOPPED(status)) {
            event.type = stop_event::kind::unknown;
            return true;
        }

        event.signal = WSTOPSIG(status);

        siginfo_t info{};
        const bool have_info = ptrace(PTRACE_GETSIGINFO, m_pid, nullptr, &info) != -1;
        if (have_info) {
            event.signal_code = info.si_code;
            event.fault_addr = reinterpret_cast<std::uintptr_t>(info.si_addr);
        }

        if (event.signal == SIGTRAP) {
            if (have_info && (info.si_code == TRAP_HWBKPT || info.si_code == TRAP_TRACE)) {
                errno = 0;
                const long dr6 =
                    ptrace(PTRACE_PEEKUSER, m_pid, offsetof(struct user, u_debugreg[6]), nullptr);
                if (dr6 == -1 && errno)
                    return false;
                if (ptrace(PTRACE_POKEUSER, m_pid, offsetof(struct user, u_debugreg[6]), 0) == -1)
                    return false;
                event.watch_mask = static_cast<unsigned>(dr6) & 15U;
                event.type =
                    event.watch_mask ? stop_event::kind::watchpoint : stop_event::kind::step;
            } else {
                event.type = stop_event::kind::trap;
            }
        } else {
            event.type = stop_event::kind::signal;
        }

        return true;
    }

    bool ptrace_target::interrupt() {
        if (!m_alive) {
            return false;
        }
        return ::kill(m_pid, SIGSTOP) == 0;
    }

    bool ptrace_target::detach() {
        if (!m_alive) {
            return false;
        }
        invalidate_register_cache();
        if (ptrace(PTRACE_DETACH, m_pid, nullptr, nullptr) == -1) {
            return false;
        }
        m_alive = false;
        return true;
    }

    bool ptrace_target::kill() {
        if (!m_alive) {
            return true;
        }
        invalidate_register_cache();
        if (::kill(m_pid, SIGKILL) == -1 && errno != ESRCH) {
            return false;
        }
        int status = 0;
        while (waitpid(m_pid, &status, __WALL) == -1 && errno == EINTR) {
        }
        m_alive = false;
        return true;
    }

    std::vector<memory_region> ptrace_target::regions() const {
        return read_process_maps(m_pid);
    }

    bool ptrace_target::clear_watchpoint(int slot) {
        if (!m_alive || slot < 0 || slot >= 4)
            return false;
        errno = 0;
        const long dr7 =
            ptrace(PTRACE_PEEKUSER, m_pid, offsetof(struct user, u_debugreg[7]), nullptr);
        if (dr7 == -1 && errno)
            return false;
        const auto mask = (3UL << (slot * 2)) | (15UL << (16 + slot * 4));
        return ptrace(PTRACE_POKEUSER, m_pid, offsetof(struct user, u_debugreg[7]),
                      static_cast<unsigned long>(dr7) & ~mask) != -1;
    }

    bool ptrace_target::set_watchpoint(int slot, std::uintptr_t addr, unsigned size, bool access) {
        if (!m_alive || slot < 0 || slot >= 4 ||
            (size != 1 && size != 2 && size != 4 && size != 8) || addr % size)
            return false;
        errno = 0;
        const long dr7 =
            ptrace(PTRACE_PEEKUSER, m_pid, offsetof(struct user, u_debugreg[7]), nullptr);
        if (dr7 == -1 && errno)
            return false;
        const unsigned length = size == 8 ? 2 : size == 4 ? 3 : size == 2 ? 1 : 0;
        const unsigned control = (access ? 3U : 1U) | (length << 2);
        const auto mask = (3UL << (slot * 2)) | (15UL << (16 + slot * 4));
        const auto updated = (static_cast<unsigned long>(dr7) & ~mask) | (1UL << (slot * 2)) |
                             (static_cast<unsigned long>(control) << (16 + slot * 4));
        const auto offset = offsetof(struct user, u_debugreg) + slot * sizeof(unsigned long long);
        if (ptrace(PTRACE_POKEUSER, m_pid, offset, addr) == -1)
            return false;
        return ptrace(PTRACE_POKEUSER, m_pid, offsetof(struct user, u_debugreg[7]), updated) != -1;
    }

    bool ptrace_target::set_exitkill() {
        if (!m_alive) {
            return false;
        }
#ifdef PTRACE_O_EXITKILL
        return ptrace(PTRACE_SETOPTIONS, m_pid, nullptr, PTRACE_O_EXITKILL) != -1;
#else
        return true;
#endif
    }
} // namespace scdbg
