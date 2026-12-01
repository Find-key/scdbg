#include "heap.hpp"

#include "debugger.hpp"
#include "maps.hpp"
#include "registers.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace minidbg {
    namespace {
        struct heap_region {
            std::uint64_t start{0};
            std::uint64_t end{0};
            bool valid() const { return end > start; }
            bool contains(std::uint64_t addr) const { return addr >= start && addr < end; }
        };

        struct chunk_info {
            std::uint64_t addr{0};
            std::uint64_t prev_size{0};
            std::uint64_t size{0};
            std::uint64_t flags{0};
            std::uint64_t fd{0};
            std::uint64_t bk{0};
            bool is_top{false};
            bool prev_inuse() const { return (flags & 1ULL) != 0; }
            bool is_mmapped() const { return (flags & 2ULL) != 0; }
            bool non_main_arena() const { return (flags & 4ULL) != 0; }
        };

        struct tcache_bin {
            std::size_t index{0};
            std::uint64_t chunk_size{0};
            std::uint16_t raw_slot{0};
            std::vector<std::uint64_t> entries; // user pointers (chunk + 0x10)
            bool cycle{false};
            bool corrupted{false};
        };

        struct tcache_info {
            bool found{false};
            std::uint64_t chunk_addr{0};
            std::uint64_t chunk_size{0};
            std::size_t max_bins{0};
            bool remaining_slots_encoding{false};
            std::vector<tcache_bin> non_empty_bins;
            std::unordered_map<std::uint64_t, std::uint64_t> chunk_to_bin_size;
        };

        std::string hex64(std::uint64_t v) {
            std::ostringstream os;
            os << "0x" << std::hex << v;
            return os.str();
        }

        std::string flags_str(std::uint64_t flags) {
            std::string s;
            if (flags & 1ULL) s += 'P';
            if (flags & 2ULL) s += 'M';
            if (flags & 4ULL) s += 'A';
            return s.empty() ? "-" : s;
        }

        bool find_heap_region(pid_t pid, heap_region &out) {
            for (const auto &entry : read_process_maps(pid)) {
                if (entry.path == "[heap]") {
                    out.start = entry.start;
                    out.end = entry.end;
                    return true;
                }
            }
            return false;
        }

        bool find_libc_rw_regions(pid_t pid, std::vector<map_entry> &out) {
            for (const auto &entry : read_process_maps(pid)) {
                if (entry.path.find("libc") != std::string::npos && entry.readable() &&
                    entry.writable())
                    out.push_back(entry);
            }
            return !out.empty();
        }

        bool read_u64(debugger &dbg, std::uint64_t addr, std::uint64_t &out) {
            unsigned char buf[8]{};
            if (!dbg.read_bytes(addr, buf, sizeof(buf)))
                return false;
            std::uint64_t v = 0;
            for (int i = 0; i < 8; ++i)
                v |= static_cast<std::uint64_t>(buf[i]) << (i * 8);
            out = v;
            return true;
        }

        bool read_u16(debugger &dbg, std::uint64_t addr, std::uint16_t &out) {
            unsigned char buf[2]{};
            if (!dbg.read_bytes(addr, buf, sizeof(buf)))
                return false;
            out = static_cast<std::uint16_t>(buf[0] | (static_cast<std::uint16_t>(buf[1]) << 8));
            return true;
        }

        std::vector<chunk_info> walk_heap_chunks(debugger &dbg, const heap_region &heap,
                                                 std::size_t limit) {
            std::vector<chunk_info> chunks;
            std::uint64_t cur = heap.start;
            while (chunks.size() < limit && cur + 0x10 <= heap.end) {
                std::uint64_t prev_sz = 0, sz_field = 0;
                if (!read_u64(dbg, cur, prev_sz) || !read_u64(dbg, cur + 8, sz_field))
                    break;
                const std::uint64_t sz = sz_field & ~7ULL;
                const std::uint64_t fl = sz_field & 7ULL;
                chunk_info c;
                c.addr = cur;
                c.prev_size = prev_sz;
                c.size = sz;
                c.flags = fl;
                if (cur + 0x18 <= heap.end)
                    read_u64(dbg, cur + 0x10, c.fd);
                if (cur + 0x20 <= heap.end)
                    read_u64(dbg, cur + 0x18, c.bk);

                if (sz < 0x20 || cur + sz >= heap.end || (sz & 0xfULL) != 0) {
                    c.is_top = true;
                    chunks.push_back(c);
                    break;
                }
                chunks.push_back(c);
                cur += sz;
            }
            return chunks;
        }

        // Demangle glibc 2.32+ safe-linked pointer (or accept raw pointer on older glibc).
        std::uint64_t demangle_next(std::uint64_t slot_addr, std::uint64_t stored,
                                    const heap_region &heap) {
            if (stored == 0)
                return 0;
            const std::uint64_t demangled = stored ^ (slot_addr >> 12);
            if (demangled == 0)
                return 0;
            if (heap.contains(demangled))
                return demangled;
            // Fallback for pre-2.32 glibc without safe-linking.
            if (heap.contains(stored))
                return stored;
            return demangled;
        }

        bool looks_like_tcache_chunk(debugger &dbg, const chunk_info &chunk,
                                     const heap_region &heap, std::size_t &bins_out,
                                     std::uint64_t &entries_off_out,
                                     bool &remaining_slots_out) {
            if (chunk.is_top)
                return false;
            const std::uint64_t body = chunk.addr + 0x10;
            if (chunk.size == 0x300) {
                // glibc 2.42+ tcache_perthread_struct: uint16_t num_slots[76] + void *entries[76]
                std::uint16_t s0 = 0, s1 = 0, s2 = 0, s3 = 0;
                if (!read_u16(dbg, body, s0) || !read_u16(dbg, body + 2, s1) ||
                    !read_u16(dbg, body + 4, s2) || !read_u16(dbg, body + 6, s3))
                    return false;
                if (s0 <= 64 && s1 <= 64 && s2 <= 64 && s3 <= 64 &&
                    (s0 > 0 || s1 > 0 || s2 > 0 || s3 > 0)) {
                    bins_out = 76;
                    entries_off_out = 0x98;
                    remaining_slots_out = true;
                    return true;
                }
            } else if (chunk.size == 0x290) {
                // glibc 2.30-2.41 tcache_perthread_struct: uint16_t counts[64] + void *entries[64]
                std::uint16_t c0 = 0, c1 = 0, c2 = 0, c3 = 0;
                if (!read_u16(dbg, body, c0) || !read_u16(dbg, body + 2, c1) ||
                    !read_u16(dbg, body + 4, c2) || !read_u16(dbg, body + 6, c3))
                    return false;
                if (c0 <= 16 && c1 <= 16 && c2 <= 16 && c3 <= 16) {
                    // Verify any non-zero entry looks like a heap pointer.
                    bool valid_entries = true;
                    for (std::size_t i = 0; i < 64; ++i) {
                        std::uint64_t ent = 0;
                        if (read_u64(dbg, body + 0x80 + i * 8, ent) && ent != 0 &&
                            !heap.contains(ent)) {
                            valid_entries = false;
                            break;
                        }
                    }
                    if (valid_entries) {
                        bins_out = 64;
                        entries_off_out = 0x80;
                        remaining_slots_out = false;
                        return true;
                    }
                }
            }
            return false;
        }

        tcache_info inspect_tcache(debugger &dbg, const heap_region &heap,
                                   const std::vector<chunk_info> &chunks) {
            tcache_info info;
            std::size_t max_bins = 0;
            std::uint64_t entries_off = 0;
            bool remaining_slots = false;
            for (const auto &chunk : chunks) {
                if (looks_like_tcache_chunk(dbg, chunk, heap, max_bins, entries_off,
                                            remaining_slots)) {
                    info.found = true;
                    info.chunk_addr = chunk.addr;
                    info.chunk_size = chunk.size;
                    info.max_bins = max_bins;
                    info.remaining_slots_encoding = remaining_slots;
                    break;
                }
            }
            if (!info.found)
                return info;

            const std::uint64_t body = info.chunk_addr + 0x10;
            for (std::size_t idx = 0; idx < info.max_bins; ++idx) {
                std::uint64_t head = 0;
                if (!read_u64(dbg, body + entries_off + idx * 8, head) || head == 0)
                    continue;
                tcache_bin bin;
                bin.index = idx;
                bin.chunk_size = 0x20ULL + static_cast<std::uint64_t>(idx) * 0x10ULL;
                read_u16(dbg, body + idx * 2, bin.raw_slot);

                std::set<std::uint64_t> seen;
                std::uint64_t cur = head;
                for (int step = 0; step < 32 && cur != 0; ++step) {
                    if (!seen.insert(cur).second) {
                        bin.cycle = true;
                        break;
                    }
                    bin.entries.push_back(cur);
                    if (cur >= 0x10)
                        info.chunk_to_bin_size[cur - 0x10] = bin.chunk_size;
                    if (!heap.contains(cur)) {
                        bin.corrupted = true;
                        break;
                    }
                    std::uint64_t stored_next = 0;
                    if (!read_u64(dbg, cur, stored_next)) {
                        bin.corrupted = true;
                        break;
                    }
                    cur = demangle_next(cur, stored_next, heap);
                }
                info.non_empty_bins.push_back(std::move(bin));
            }
            return info;
        }

        void print_tcache_bins_body(const tcache_info &tc) {
            if (!tc.found) {
                std::cout << "  (tcache_perthread_struct not allocated yet)\n";
                return;
            }
            if (tc.non_empty_bins.empty()) {
                std::cout << "  (empty)\n";
                return;
            }
            for (const auto &bin : tc.non_empty_bins) {
                std::cout << "  " << hex64(bin.chunk_size) << " [" << std::dec << bin.entries.size()
                          << "]: ";
                for (std::size_t i = 0; i < bin.entries.size(); ++i) {
                    if (i)
                        std::cout << " —▸ ";
                    std::cout << hex64(bin.entries[i]);
                }
                if (bin.cycle)
                    std::cout << " —▸ [cycle]";
                else if (bin.corrupted)
                    std::cout << " —▸ [corrupted]";
                else
                    std::cout << " ◂— 0x0";
                std::cout << "\n";
            }
        }
    } // namespace

    void print_heap(debugger &dbg, int max_chunks) {
        if (max_chunks <= 0)
            max_chunks = 64;
        heap_region heap;
        if (!find_heap_region(dbg.get_pid(), heap)) {
            std::cout << "No [heap] mapping found (process has not allocated heap memory yet).\n";
            return;
        }
        const auto chunks = walk_heap_chunks(dbg, heap, static_cast<std::size_t>(max_chunks));
        const auto tc = inspect_tcache(dbg, heap, chunks);

        std::cout << "Heap: " << hex64(heap.start) << " - " << hex64(heap.end) << " ("
                  << hex64(heap.end - heap.start) << ")\n";
        for (std::size_t i = 0; i < chunks.size(); ++i) {
            const auto &c = chunks[i];
            std::string role;
            if (c.is_top) {
                role = "Top chunk";
            } else if (tc.found && c.addr == tc.chunk_addr) {
                role = "tcache_perthread_struct";
            } else if (tc.chunk_to_bin_size.count(c.addr)) {
                role = "Free chunk (tcache " + hex64(tc.chunk_to_bin_size.at(c.addr)) + ")";
            } else if (i + 1 < chunks.size() && !chunks[i + 1].prev_inuse()) {
                role = "Free chunk (bin)";
            } else {
                role = "Allocated chunk";
            }

            std::cout << "  " << hex64(c.addr) << "  size=" << std::left << std::setw(9)
                      << hex64(c.size) << "  flags=" << std::setw(3) << flags_str(c.flags)
                      << "  [" << role << "]";
            if (role.find("Free chunk") == 0)
                std::cout << "  fd=" << hex64(c.fd) << " bk=" << hex64(c.bk);
            std::cout << "\n";
        }
    }

    void print_tcache(debugger &dbg) {
        heap_region heap;
        if (!find_heap_region(dbg.get_pid(), heap)) {
            std::cout << "No [heap] mapping found.\n";
            return;
        }
        const auto chunks = walk_heap_chunks(dbg, heap, 512);
        const auto tc = inspect_tcache(dbg, heap, chunks);
        if (!tc.found) {
            std::cout << "tcache_perthread_struct not found in [heap].\n";
            return;
        }
        std::cout << "tcache_perthread_struct @ " << hex64(tc.chunk_addr)
                  << " (size=" << hex64(tc.chunk_size) << ", bins=" << std::dec << tc.max_bins
                  << ")\n";
        print_tcache_bins_body(tc);
    }

    void print_bins(debugger &dbg) {
        heap_region heap;
        if (!find_heap_region(dbg.get_pid(), heap)) {
            std::cout << "No [heap] mapping found.\n";
            return;
        }
        const auto chunks = walk_heap_chunks(dbg, heap, 512);
        const auto tc = inspect_tcache(dbg, heap, chunks);
        std::vector<map_entry> libc_rw;
        find_libc_rw_regions(dbg.get_pid(), libc_rw);

        auto in_libc_rw = [&](std::uint64_t addr) {
            for (const auto &m : libc_rw)
                if (m.contains(addr))
                    return true;
            return false;
        };

        std::cout << "tcachebins\n";
        print_tcache_bins_body(tc);

        std::vector<chunk_info> arena_free;
        for (std::size_t i = 0; i < chunks.size(); ++i) {
            const auto &c = chunks[i];
            if (c.is_top)
                continue;
            if (tc.found && c.addr == tc.chunk_addr)
                continue;
            if (tc.chunk_to_bin_size.count(c.addr))
                continue;
            const bool next_marks_free = (i + 1 < chunks.size() && !chunks[i + 1].prev_inuse());
            if (next_marks_free)
                arena_free.push_back(c);
        }

        std::cout << "unsortedbin / smallbins / largebins\n";
        if (arena_free.empty()) {
            std::cout << "  (empty)\n";
        } else {
            for (const auto &c : arena_free) {
                std::cout << "  " << hex64(c.addr) << " (size=" << hex64(c.size)
                          << ")  fd=" << hex64(c.fd) << (in_libc_rw(c.fd) ? " <main_arena>" : "")
                          << "  bk=" << hex64(c.bk) << (in_libc_rw(c.bk) ? " <main_arena>" : "")
                          << "\n";
            }
        }
    }

    void print_vis_heap_chunks(debugger &dbg, int max_chunks) {
        if (max_chunks <= 0)
            max_chunks = 8;
        if (max_chunks > 64)
            max_chunks = 64;
        heap_region heap;
        if (!find_heap_region(dbg.get_pid(), heap)) {
            std::cout << "No [heap] mapping found.\n";
            return;
        }
        const auto chunks = walk_heap_chunks(dbg, heap, static_cast<std::size_t>(max_chunks));
        const auto tc = inspect_tcache(dbg, heap, chunks);
        const bool color = dbg.config().color;
        static const char *palette[] = {"\033[36m", "\033[33m", "\033[35m", "\033[32m"};

        for (std::size_t idx = 0; idx < chunks.size(); ++idx) {
            const auto &c = chunks[idx];
            const std::uint64_t show_bytes =
                c.is_top ? 0x20ULL : std::min<std::uint64_t>(c.size, 0x80ULL);
            const char *ansi = color ? palette[idx % 4] : "";
            const char *reset = color ? "\033[0m" : "";
            for (std::uint64_t off = 0; off < show_bytes && c.addr + off + 16 <= heap.end;
                 off += 16) {
                unsigned char raw[16]{};
                if (!dbg.read_bytes(c.addr + off, raw, sizeof(raw)))
                    break;
                std::uint64_t q0 = 0, q1 = 0;
                for (int b = 0; b < 8; ++b) {
                    q0 |= static_cast<std::uint64_t>(raw[b]) << (b * 8);
                    q1 |= static_cast<std::uint64_t>(raw[b + 8]) << (b * 8);
                }
                std::string ascii;
                for (int b = 0; b < 16; ++b)
                    ascii += (raw[b] >= 32 && raw[b] < 127) ? static_cast<char>(raw[b]) : '.';

                std::cout << ansi << hex64(c.addr + off) << "  0x" << std::hex << std::setw(16)
                          << std::setfill('0') << q0 << "  0x" << std::setw(16) << q1
                          << std::setfill(' ') << std::dec << "  |" << ascii << "|";
                if (off == 0) {
                    if (c.is_top) {
                        std::cout << "  <-- Top chunk (size=" << hex64(c.size) << ")";
                    } else if (tc.found && c.addr == tc.chunk_addr) {
                        std::cout << "  <-- tcache_perthread_struct (size=" << hex64(c.size)
                                  << ")";
                    } else {
                        std::cout << "  <-- chunk (size=" << hex64(c.size)
                                  << ", flags=" << flags_str(c.flags) << ")";
                    }
                }
                std::cout << reset << "\n";
            }
            if (!c.is_top && c.size > show_bytes)
                std::cout << "  ... (" << hex64(c.size - show_bytes) << " more bytes)\n";
        }
    }

    void print_errno(debugger &dbg) {
        const auto syms = dbg.lookup_symbol("__errno_location");
        if (syms.empty()) {
            std::cerr << "error: __errno_location symbol not found in loaded modules\n";
            return;
        }
        std::uint64_t fn_addr = 0;
        for (const auto &s : syms) {
            if (s.addr != 0) {
                fn_addr = s.addr;
                break;
            }
        }
        unsigned char code[24]{};
        if (!fn_addr || !dbg.read_bytes(fn_addr, code, sizeof(code))) {
            std::cerr << "error: cannot read __errno_location\n";
            return;
        }
        // Scan for `48 8b 05 <disp32>` (mov rax, [rip + disp32]) loading errno@GOTTPOFF.
        std::uint64_t got_slot = 0;
        for (std::size_t i = 0; i + 7 <= sizeof(code); ++i) {
            if (code[i] == 0x48 && code[i + 1] == 0x8b && code[i + 2] == 0x05) {
                std::int32_t disp = 0;
                std::memcpy(&disp, &code[i + 3], sizeof(disp));
                got_slot = fn_addr + i + 7 + static_cast<std::int64_t>(disp);
                break;
            }
        }
        if (!got_slot) {
            std::cerr << "error: unrecognized __errno_location sequence\n";
            return;
        }
        std::uint64_t tpoff_raw = 0;
        if (!read_u64(dbg, got_slot, tpoff_raw)) {
            std::cerr << "error: cannot read errno GOT TPOFF slot\n";
            return;
        }
        const std::uint64_t fs_base = get_register_value(dbg.get_target(), reg::fs_base);
        const std::uint64_t errno_addr = fs_base + tpoff_raw;
        unsigned char val_buf[4]{};
        if (!dbg.read_bytes(errno_addr, val_buf, sizeof(val_buf))) {
            std::cerr << "error: cannot read errno at " << hex64(errno_addr) << "\n";
            return;
        }
        std::int32_t err = 0;
        std::memcpy(&err, val_buf, sizeof(err));
        std::cout << "errno = " << std::dec << err << " (" << std::strerror(err) << ") @ "
                  << hex64(errno_addr) << "\n";
    }
} // namespace minidbg
