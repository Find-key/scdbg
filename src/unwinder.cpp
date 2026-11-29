#include "unwinder.hpp"

#include "target.hpp"

#include <dwarf.h>
#include <elfutils/libdwfl.h>
#include <elfutils/version.h>

#include <algorithm>
#include <cstdlib>
#include <memory>

namespace minidbg {
    namespace {
        constexpr std::size_t dwarf_rbp = 6;
        constexpr std::size_t dwarf_rsp = 7;
        constexpr std::size_t dwarf_rip = 16;
        constexpr std::uint64_t max_frame_span = 8 * 1024 * 1024;
        constexpr std::size_t hard_frame_limit = 4096;

        struct session_deleter {
            void operator()(Dwfl *dwfl) const { dwfl_end(dwfl); }
        };
        using session_ptr = std::unique_ptr<Dwfl, session_deleter>;
        using cfi_frame_ptr = std::unique_ptr<Dwarf_Frame, decltype(&std::free)>;

        struct unwind_context {
            target &process;
            unwind_result &result;
            stack_frame initial;
            std::vector<memory_region> regions;
            std::size_t limit;
            Dwfl *session = nullptr;
            bool callback_failed = false;
            bool memory_failed = false;
            bool invalid_frame = false;
            bool limit_reached = false;
        };

        bool executable(const unwind_context &context, std::uint64_t pc) {
            return std::any_of(context.regions.begin(), context.regions.end(),
                               [pc](const memory_region &region) {
                                   return region.executable() && region.contains(pc);
                               });
        }

        const memory_region *stack_region(const unwind_context &context,
                                          std::uint64_t sp) {
            for (const auto &region : context.regions)
                if (region.readable() && region.contains(sp))
                    return &region;
            return nullptr;
        }

        // No exception may escape any callback into elfutils' C stack.
        pid_t next_thread(Dwfl *, void *arg, void **thread_arg) noexcept {
            auto &context = *static_cast<unwind_context *>(arg);
            if (*thread_arg)
                return 0;
            *thread_arg = &context;
            try {
                return context.process.pid();
            } catch (...) {
                context.callback_failed = true;
                return -1;
            }
        }

        bool get_thread(Dwfl *, pid_t tid, void *arg, void **thread_arg) noexcept {
            auto &context = *static_cast<unwind_context *>(arg);
            try {
                if (tid != context.process.pid())
                    return false;
                *thread_arg = &context;
                return true;
            } catch (...) {
                context.callback_failed = true;
                return false;
            }
        }

        bool read_memory(Dwfl *, Dwarf_Addr address, Dwarf_Word *word,
                         void *arg) noexcept {
            auto &context = *static_cast<unwind_context *>(arg);
            try {
                if (context.process.read_memory(address, word, sizeof(*word)))
                    return true;
                context.memory_failed = true;
                return false;
            } catch (...) {
                context.callback_failed = true;
                return false;
            }
        }

        bool initial_registers(Dwfl_Thread *thread, void *arg) noexcept {
            auto &context = *static_cast<unwind_context *>(arg);
            for (std::size_t i = 0; i < context.initial.registers.size(); ++i) {
                if (!context.initial.known[i])
                    continue;
                Dwarf_Word value = context.initial.registers[i];
                if (!dwfl_thread_state_registers(thread, static_cast<int>(i), 1, &value))
                    return false;
            }
            dwfl_thread_state_register_pc(thread, context.initial.pc);
            return true;
        }

        bool has_cfi(Dwfl *session, std::uint64_t pc) {
            if (!session)
                return false;
            Dwfl_Module *module = dwfl_addrmodule(session, pc);
            if (!module)
                return false;
            for (int source = 0; source < 2; ++source) {
                Dwarf_Addr bias = 0;
                Dwarf_CFI *cfi = source == 0 ? dwfl_module_eh_cfi(module, &bias)
                                             : dwfl_module_dwarf_cfi(module, &bias);
                if (!cfi || pc < bias)
                    continue;
                Dwarf_Frame *raw = nullptr;
                if (dwarf_cfi_addrframe(cfi, pc - bias, &raw) == 0) {
                    cfi_frame_ptr frame(raw, &std::free);
                    return true;
                }
            }
            return false;
        }

        int collect_frame(Dwfl_Frame *state, void *arg) noexcept {
            auto &context = *static_cast<unwind_context *>(arg);
            try {
                stack_frame frame;
                Dwarf_Addr pc = 0;
                if (!dwfl_frame_pc(state, &pc, &frame.activation)) {
                    context.invalid_frame = true;
                    return DWARF_CB_ABORT;
                }
                if (pc == 0)
                    return DWARF_CB_ABORT;
                frame.pc = pc;
                frame.lookup_pc = frame.activation ? pc : pc - 1;
                for (std::size_t i = 0; i < frame.registers.size(); ++i) {
                    Dwarf_Word value = 0;
                    if (dwfl_frame_reg(state, static_cast<unsigned>(i), &value) == 0) {
                        frame.registers[i] = value;
                        frame.known[i] = true;
                    }
                }
                frame.registers[dwarf_rip] = frame.pc;
                frame.known[dwarf_rip] = true;
                frame.sp = frame.registers[dwarf_rsp];
                frame.rbp = frame.registers[dwarf_rbp];

                if (context.result.frames.empty()) {
                    // The top frame is always the stopped register state, even if
                    // no module or CFI covers it.
                    context.result.frames.push_back(context.initial);
                    return DWARF_CB_OK;
                }
#if _ELFUTILS_VERSION >= 193
                // Use our bounded, mapping-checked frame-pointer fallback rather
                // than accepting the architecture backend's unvalidated chain.
                if (dwfl_frame_unwound_source(state) == DWFL_UNWOUND_EBL) {
                    return DWARF_CB_ABORT;
                }
#else
                const auto &previous = context.result.frames.back();
                if (!has_cfi(context.session, previous.lookup_pc))
                    return DWARF_CB_ABORT;
#endif
                if (!executable(context, frame.lookup_pc)) {
                    context.invalid_frame = true;
                    return DWARF_CB_ABORT;
                }
                for (const auto &previous : context.result.frames) {
                    if (previous.pc == frame.pc && previous.sp == frame.sp) {
                        context.invalid_frame = true;
                        return DWARF_CB_ABORT;
                    }
                }
                const auto &previous = context.result.frames.back();
                if (!frame.activation && previous.known[dwarf_rsp] &&
                    frame.known[dwarf_rsp] && frame.sp < previous.sp) {
                    context.invalid_frame = true;
                    return DWARF_CB_ABORT;
                }
                if (context.result.frames.size() >= context.limit) {
                    context.limit_reached = true;
                    return DWARF_CB_ABORT;
                }
                context.result.frames.push_back(frame);
                return DWARF_CB_OK;
            } catch (...) {
                context.callback_failed = true;
                return DWARF_CB_ABORT;
            }
        }

        bool at_function_entry(Dwfl *session, std::uint64_t pc) {
            if (!session)
                return false;
            Dwfl_Module *module = dwfl_addrmodule(session, pc);
            if (!module)
                return false;
            GElf_Off offset = 0;
            GElf_Sym symbol{};
            return dwfl_module_addrinfo(module, pc, &offset, &symbol,
                                        nullptr, nullptr, nullptr) &&
                   offset == 0 && GELF_ST_TYPE(symbol.st_info) == STT_FUNC;
        }

        void entry_caller(unwind_context &context) {
            const auto current = context.result.frames.back();
            const auto *region = stack_region(context, current.sp);
            if (!current.known[dwarf_rsp] || !region || (current.sp & 7) ||
                region->end < 8 || current.sp > region->end - 8) {
                context.invalid_frame = true;
                return;
            }
            std::uint64_t pc = 0;
            if (!context.process.read_memory(current.sp, &pc, sizeof(pc))) {
                context.memory_failed = true;
                return;
            }
            if (pc == 0 || !executable(context, pc - 1)) {
                context.invalid_frame = true;
                return;
            }
            // At the exact function entry no instruction has run: the call's
            // return PC is at RSP and RBP still belongs to the caller. Do not
            // inspect instruction bytes, which may currently contain INT3.
            auto &entry = context.result.frames.back();
            entry.cfa = current.sp + 8;
            entry.cfa_known = true;
            entry.return_address = pc;
            if (context.result.frames.size() >= context.limit) {
                context.limit_reached = true;
                return;
            }
            stack_frame caller;
            caller.pc = pc;
            caller.lookup_pc = pc - 1;
            caller.sp = current.sp + 8;
            caller.rbp = current.rbp;
            caller.fallback = true;
            caller.registers[dwarf_rsp] = caller.sp;
            caller.registers[dwarf_rbp] = caller.rbp;
            caller.registers[dwarf_rip] = pc;
            caller.known[dwarf_rsp] = true;
            caller.known[dwarf_rbp] = current.known[dwarf_rbp];
            caller.known[dwarf_rip] = true;
            context.result.frames.push_back(caller);
        }

        void frame_pointer_tail(unwind_context &context) {
            while (!context.result.frames.empty()) {
                const auto current = context.result.frames.back();
                if (!current.known[dwarf_rsp] || !current.known[dwarf_rbp])
                    return;
                const auto *region = stack_region(context, current.sp);
                const auto bp = current.rbp;
                if (!region || (bp & 7) || bp < current.sp ||
                    bp - current.sp > max_frame_span || region->end < 16 ||
                    bp > region->end - 16)
                    return;
                std::array<std::uint64_t, 2> record{};
                if (!context.process.read_memory(bp, record.data(), sizeof(record))) {
                    context.memory_failed = true;
                    return;
                }
                const auto saved_bp = record[0];
                const auto pc = record[1];
                if (pc == 0 || !executable(context, pc - 1))
                    return;
                // Zero is a valid terminator, but a nonzero predecessor must be
                // an aligned, increasing pointer in the same stack mapping.
                if (saved_bp != 0 &&
                    ((saved_bp & 7) || saved_bp <= bp ||
                     saved_bp - bp > max_frame_span || saved_bp > region->end - 16))
                    return;
                const auto sp = bp + 16;
                for (const auto &previous : context.result.frames)
                    if (previous.pc == pc && previous.sp == sp)
                        return;
                if (context.result.frames.size() >= context.limit) {
                    context.limit_reached = true;
                    return;
                }
                stack_frame caller;
                caller.pc = pc;
                caller.lookup_pc = pc - 1;
                caller.sp = sp;
                caller.rbp = saved_bp;
                caller.fallback = true;
                caller.registers[dwarf_rsp] = sp;
                caller.registers[dwarf_rbp] = saved_bp;
                caller.registers[dwarf_rip] = pc;
                caller.known[dwarf_rsp] = true;
                caller.known[dwarf_rbp] = true;
                caller.known[dwarf_rip] = true;
                context.result.frames.push_back(caller);
            }
        }

        std::string dwfl_error(const char *prefix) {
            const char *detail = dwfl_errmsg(-1);
            return std::string(prefix) + (detail ? detail : "unknown elfutils error");
        }
    } // namespace

    unwind_result unwinder::unwind(target &process, std::size_t max_frames) const {
        unwind_result result;
        if (max_frames == 0) {
            result.truncated = true;
            return result;
        }
        unwind_context context{process, result, {}, {},
                               std::min(max_frames, hard_frame_limit)};
        try {
            bool registers_failed = false;
            for (const auto &descriptor : g_register_descriptors) {
                const int number = descriptor.r == reg::rip
                                       ? static_cast<int>(dwarf_rip) : descriptor.dwarf_r;
                if (number < 0 || number >= static_cast<int>(context.initial.registers.size()))
                    continue;
                std::uint64_t value = 0;
                if (process.read_register(descriptor.r, value)) {
                    context.initial.registers[number] = value;
                    context.initial.known[number] = true;
                } else {
                    registers_failed = true;
                }
            }
            context.initial.pc = context.initial.registers[dwarf_rip];
            context.initial.lookup_pc = context.initial.pc;
            context.initial.activation = true;
            context.initial.sp = context.initial.registers[dwarf_rsp];
            context.initial.rbp = context.initial.registers[dwarf_rbp];
            if (!context.initial.known[dwarf_rip]) {
                result.error = "Cannot read target instruction pointer";
                return result;
            }
            result.frames.push_back(context.initial);
            context.regions = process.regions();
            if (!context.initial.known[dwarf_rsp]) {
                result.error = "Cannot read target stack pointer";
                return result;
            }
            Dwfl_Callbacks callbacks{};
            callbacks.find_elf = dwfl_linux_proc_find_elf;
            callbacks.find_debuginfo = dwfl_standard_find_debuginfo;
            callbacks.section_address = dwfl_offline_section_address;
            session_ptr session(dwfl_begin(&callbacks));
            context.session = session.get();
            bool ready = false;
            int status = -1;
            std::string status_error;
            if (!session) {
                result.error = dwfl_error("Cannot create unwind session: ");
            } else {
                const int report_status = dwfl_linux_proc_report(session.get(), process.pid());
                const int end_status = dwfl_report_end(session.get(), nullptr, nullptr);
                if (report_status != 0 || end_status != 0) {
                    result.error = dwfl_error("Cannot report target modules: ");
                } else {
                    static const Dwfl_Thread_Callbacks thread_callbacks{
                        next_thread, get_thread, read_memory, initial_registers, nullptr, nullptr};
                    if (!dwfl_attach_state(session.get(), nullptr, process.pid(),
                                           &thread_callbacks, &context)) {
                        result.error = dwfl_error("Cannot initialize target unwind state: ");
                    } else {
                        ready = true;
                        // The initial frame has already been captured, but is
                        // emitted again by the iterator before caller frames.
                        result.frames.clear();
                        status = dwfl_getthread_frames(session.get(), process.pid(),
                                                       collect_frame, &context);
                        if (status < 0)
                            status_error = dwfl_error("Cannot unwind further: ");
                        if (result.frames.empty())
                            result.frames.push_back(context.initial);
                    }
                }
            }
            const auto cfi_count = result.frames.size();
            if (!context.limit_reached &&
                (!ready || !has_cfi(session.get(), result.frames.back().lookup_pc))) {
                const bool initial_entry = result.frames.size() == 1 &&
                                           at_function_entry(session.get(), context.initial.pc);
                if (initial_entry)
                    entry_caller(context);
                // If the entry return slot cannot be validated, an inherited
                // RBP must not manufacture a different caller or finish target.
                if (!initial_entry || result.frames.size() > 1)
                    frame_pointer_tail(context);
            }
            result.truncated = context.limit_reached;
            if (context.callback_failed)
                result.error = "Target access or allocation failed while unwinding";
            else if (context.invalid_frame)
                result.error = "Stopped at an invalid or cyclic unwind frame";
            else if (context.memory_failed && status != 0 && result.frames.size() == cfi_count)
                result.error = "Cannot read target memory while unwinding";
            else if (ready && status < 0 && result.frames.size() == cfi_count)
                result.error = status_error;
            else if (registers_failed && result.error.empty())
                result.error = "Some target registers are unavailable";
        } catch (...) {
            result.error = "Target access or allocation failed while unwinding";
        }
        // A frame's CFA is the caller's recovered stack pointer. Never guess
        // rbp+16 for CFI frames or claim a CFA for an unknown final caller.
        for (std::size_t i = 0; i + 1 < result.frames.size(); ++i) {
            auto &frame = result.frames[i];
            const auto &caller = result.frames[i + 1];
            frame.return_address = caller.pc;
            if (caller.known[dwarf_rsp]) {
                frame.cfa = caller.sp;
                frame.cfa_known = true;
            }
        }
        return result;
    }
} // namespace minidbg
