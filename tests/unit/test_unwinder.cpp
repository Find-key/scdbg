#include "target.hpp"
#include "unwinder.hpp"
// Deliberate synthetic memory map: exercise safety bounds without a real inferior.
#include <cstring>
#include <iostream>
#include <map>
#include <stdexcept>
using namespace scdbg;
#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition))                                                                          \
            throw std::runtime_error("unwind edge check failed: " #condition);                     \
    } while (false)
struct test_target : target {
    std::map<std::uint64_t, std::uint64_t> memory{
        {0x8100, 0x8200}, {0x8108, 0x1200}, {0x8200, 0}, {0x8208, 0x1300}};
    bool fail_sp = false, fail_pc = false, fail_memory = false, throw_memory = false;
    pid_t pid() const override { return 2147483000; }
    bool alive() const override { return true; }
    bool read_memory(std::uintptr_t a, void *p, std::size_t n) override {
        if (throw_memory)
            throw std::runtime_error("test memory unavailable");
        if (fail_memory || n % 8)
            return false;
        for (std::size_t i = 0; i < n; i += 8) {
            auto it = memory.find(a + i);
            if (it == memory.end())
                return false;
            std::memcpy(static_cast<char *>(p) + i, &it->second, 8);
        }
        return true;
    }
    bool write_memory(std::uintptr_t, const void *, std::size_t) override { return false; }
    bool read_word(std::uintptr_t a, std::uint64_t &v) override { return read_memory(a, &v, 8); }
    bool write_word(std::uintptr_t, std::uint64_t) override { return false; }
    bool read_register(reg r, std::uint64_t &v) override {
        if ((r == reg::rsp && fail_sp) || (r == reg::rip && fail_pc))
            return false;
        v = r == reg::rip ? 0x1100 : r == reg::rsp ? 0x8000 : r == reg::rbp ? 0x8100 : 0;
        return true;
    }
    bool write_register(reg, std::uint64_t) override { return false; }
    bool resume(resume_mode, const signal_delivery &) override { return false; }
    bool wait(stop_event &) override { return false; }
    bool interrupt() override { return false; }
    bool detach() override { return false; }
    bool kill() override { return false; }
    std::vector<memory_region> regions() const override {
        memory_region code, stack;
        code.start = 0x1000;
        code.end = 0x3000;
        code.perms = "r-xp";
        stack.start = 0x8000;
        stack.end = 0x9000;
        stack.perms = "rw-p";
        return {code, stack};
    }
    bool set_exitkill() override { return false; }
    bool set_watchpoint(int, std::uintptr_t, unsigned, bool) override { return false; }
    bool clear_watchpoint(int) override { return false; }
};
int main() {
    test_target t;
    auto r = unwinder{}.unwind(t);
    CHECK(r.frames.size() == 3);
    CHECK(r.frames[0].pc == 0x1100);
    CHECK(r.frames[0].lookup_pc == 0x1100);
    CHECK(r.frames[0].cfa == 0x8110);
    CHECK(r.frames[0].return_address == 0x1200);
    CHECK(r.frames[1].fallback);
    CHECK(r.frames[1].lookup_pc == 0x11ff);
    CHECK(!r.frames.back().cfa_known);
    r = unwinder{}.unwind(t, 2);
    CHECK(r.frames.size() == 2 && r.truncated);
    r = unwinder{}.unwind(t, 0);
    CHECK(r.frames.empty() && r.truncated);
    t.memory[0x8100] = 0x8100;
    r = unwinder{}.unwind(t);
    CHECK(r.frames.size() == 1);
    t.memory[0x8100] = 0x8200;
    t.fail_memory = true;
    r = unwinder{}.unwind(t);
    CHECK(r.frames.size() == 1 && !r.error.empty());
    t.fail_memory = false;
    t.throw_memory = true;
    r = unwinder{}.unwind(t);
    CHECK(r.frames.size() == 1 && !r.error.empty());
    t.throw_memory = false;
    t.fail_sp = true;
    r = unwinder{}.unwind(t);
    CHECK(r.frames.size() == 1 && !r.error.empty());
    t.fail_sp = false;
    t.fail_pc = true;
    r = unwinder{}.unwind(t);
    CHECK(r.frames.empty() && !r.error.empty());
    std::cout << "synthetic unwind edge checks passed\n";
}
