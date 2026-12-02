#include "debug_info.hpp"

#include <dwarf.h>
#include <elfutils/libdw.h>
#include <elfutils/libdwfl.h>

#include <algorithm>
#include <cstdlib>
#include <limits>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>
#include <unordered_map>
#include <utility>

namespace scdbg {
    namespace {
        std::string attribute_string(Dwarf_Die &die, unsigned code) {
            Dwarf_Attribute attr;
            auto *found = dwarf_attr_integrate(&die, code, &attr);
            const char *value = found ? dwarf_formstring(found) : nullptr;
            return value ? value : "";
        }

        bool is_type_tag(int tag) {
            switch (tag) {
            case DW_TAG_base_type:
            case DW_TAG_pointer_type:
            case DW_TAG_reference_type:
            case DW_TAG_rvalue_reference_type:
            case DW_TAG_array_type:
            case DW_TAG_structure_type:
            case DW_TAG_class_type:
            case DW_TAG_union_type:
            case DW_TAG_enumeration_type:
            case DW_TAG_typedef:
            case DW_TAG_const_type:
            case DW_TAG_volatile_type:
            case DW_TAG_restrict_type:
            case DW_TAG_atomic_type:
            case DW_TAG_subroutine_type:
            case DW_TAG_unspecified_type:
                return true;
            default:
                return false;
            }
        }

        bool file_matches(const std::string &actual, const std::string &requested) {
            if (requested.empty() || requested.size() > actual.size())
                return false;
            auto start = actual.size() - requested.size();
            return actual.compare(start, requested.size(), requested) == 0 &&
                   (start == 0 || requested.front() == '/' || actual[start - 1] == '/');
        }

        std::size_t variable_size(Dwarf_Die &variable) {
            Dwarf_Attribute attr;
            Dwarf_Die type;
            auto *ref = dwarf_attr_integrate(&variable, DW_AT_type, &attr);
            if (!ref || !dwarf_formref_die(ref, &type))
                return 8;
            std::set<void *> visited;
            for (unsigned depth = 0; depth < 64 && visited.insert(type.addr).second; ++depth) {
                Dwarf_Word size = 0;
                if (dwarf_aggregate_size(&type, &size) == 0 &&
                    size <= std::numeric_limits<std::size_t>::max())
                    return static_cast<std::size_t>(size);
                int tag = dwarf_tag(&type);
                if (tag == DW_TAG_pointer_type || tag == DW_TAG_reference_type ||
                    tag == DW_TAG_rvalue_reference_type) {
                    Dwarf_Die cu;
                    uint8_t address_size = 0;
                    if (dwarf_diecu(&type, &cu, &address_size, nullptr) && address_size)
                        return address_size;
                    return 8;
                }
                if (tag != DW_TAG_typedef && tag != DW_TAG_const_type &&
                    tag != DW_TAG_volatile_type && tag != DW_TAG_restrict_type &&
                    tag != DW_TAG_atomic_type)
                    break;
                ref = dwarf_attr_integrate(&type, DW_AT_type, &attr);
                if (!ref || !dwarf_formref_die(ref, &type))
                    break;
            }
            return 8;
        }

        // This deliberately evaluates only expressions that need no inferior
        // register/memory reads. Unsupported or composite expressions stay unavailable.
        void decode_location(debug_variable &out, Dwarf_Attribute &attr, Dwarf_Op *ops,
                             std::size_t count, uint64_t frame_base, bool frame_base_is_cfa) {
            if (!ops || !count)
                return;
            using location = debug_variable::location;
            const auto atom = ops[0].atom;
            if (count == 1 && atom == DW_OP_fbreg) {
                out.cfa_offset = static_cast<int64_t>(ops[0].number);
                out.has_cfa_offset = true;
                out.address = frame_base + static_cast<uint64_t>(out.cfa_offset);
                out.kind = location::memory;
            } else if (count == 1 && atom >= DW_OP_reg0 && atom <= DW_OP_reg31) {
                out.regnum = atom - DW_OP_reg0;
                out.kind = location::reg;
            } else if (count == 1 && atom == DW_OP_regx &&
                       ops[0].number <= std::numeric_limits<unsigned>::max()) {
                out.regnum = static_cast<unsigned>(ops[0].number);
                out.kind = location::reg;
            } else if (count == 1 && atom >= DW_OP_breg0 && atom <= DW_OP_breg31) {
                out.regnum = atom - DW_OP_breg0;
                out.reg_offset = static_cast<int64_t>(ops[0].number);
                out.reg_relative = true;
                out.kind = location::memory;
            } else if (count == 1 && atom == DW_OP_bregx &&
                       ops[0].number <= std::numeric_limits<unsigned>::max()) {
                out.regnum = static_cast<unsigned>(ops[0].number);
                out.reg_offset = static_cast<int64_t>(ops[0].number2);
                out.reg_relative = true;
                out.kind = location::memory;
            } else if (count == 1 && atom == DW_OP_addr) {
                out.address = ops[0].number;
                out.relocate = true;
                out.kind = location::memory;
            } else if (count == 1 && atom == DW_OP_call_frame_cfa && frame_base_is_cfa) {
                out.address = frame_base;
                out.cfa_offset = 0;
                out.has_cfa_offset = true;
                out.kind = location::memory;
            } else if (count == 1 && atom == DW_OP_implicit_value) {
                Dwarf_Block block;
                if (dwarf_getlocation_implicit_value(&attr, &ops[0], &block) == 0 &&
                    block.length <= sizeof(out.value)) {
                    // The debugger targets Linux x86-64 (little endian).
                    for (Dwarf_Word i = 0; i < block.length; ++i)
                        out.value |= static_cast<uint64_t>(block.data[i]) << (i * 8);
                    out.kind = location::immediate;
                }
            } else if (count == 2 && ops[1].atom == DW_OP_stack_value) {
                if (atom >= DW_OP_lit0 && atom <= DW_OP_lit31) {
                    out.value = atom - DW_OP_lit0;
                    out.kind = location::immediate;
                } else if (atom == DW_OP_constu || atom == DW_OP_consts || atom == DW_OP_const1u ||
                           atom == DW_OP_const1s || atom == DW_OP_const2u ||
                           atom == DW_OP_const2s || atom == DW_OP_const4u ||
                           atom == DW_OP_const4s || atom == DW_OP_const8u ||
                           atom == DW_OP_const8s) {
                    out.value = ops[0].number;
                    out.kind = location::immediate;
                } else if (atom >= DW_OP_breg0 && atom <= DW_OP_breg31) {
                    out.regnum = atom - DW_OP_breg0;
                    out.reg_offset = static_cast<int64_t>(ops[0].number);
                    out.reg_relative = true;
                    out.kind = location::immediate;
                } else if (atom == DW_OP_bregx &&
                           ops[0].number <= std::numeric_limits<unsigned>::max()) {
                    out.regnum = static_cast<unsigned>(ops[0].number);
                    out.reg_offset = static_cast<int64_t>(ops[0].number2);
                    out.reg_relative = true;
                    out.kind = location::immediate;
                }
            }
        }

        debug_variable read_variable(Dwarf_Die &die, uint64_t pc, uint64_t frame_base,
                                     frame_base_info::kind frame_base_kind) {
            debug_variable out;
            out.name = attribute_string(die, DW_AT_name);
            out.size = variable_size(die);
            Dwarf_Attribute attr;
            if (auto *location = dwarf_attr_integrate(&die, DW_AT_location, &attr)) {
                Dwarf_Op *ops = nullptr;
                std::size_t count = 0;
                // Works for both expression blocks and DWARF2-5 location lists.
                // Zero matches is optimized out at this PC; never use another range.
                int matches = dwarf_getlocation_addr(location, pc, &ops, &count, 1);
                if (matches == 1)
                    decode_location(out, *location, ops, count, frame_base,
                                    frame_base_kind == frame_base_info::kind::cfa);
            } else if (auto *value = dwarf_attr_integrate(&die, DW_AT_const_value, &attr)) {
                Dwarf_Word unsigned_value = 0;
                Dwarf_Sword signed_value = 0;
                if (dwarf_formudata(value, &unsigned_value) == 0) {
                    out.value = unsigned_value;
                    out.kind = debug_variable::location::immediate;
                } else if (dwarf_formsdata(value, &signed_value) == 0) {
                    out.value = static_cast<uint64_t>(signed_value);
                    out.kind = debug_variable::location::immediate;
                }
            }
            if (out.has_cfa_offset && frame_base_kind == frame_base_info::kind::unavailable) {
                out.kind = debug_variable::location::unavailable;
                out.address = 0;
                out.cfa_offset = 0;
                out.has_cfa_offset = false;
            }
            return out;
        }
    } // namespace

    struct debug_info::impl {
        struct function_record {
            function_info info;
            std::string source_name;
            std::string linkage_name;
            Dwarf_Die die;
            Dwarf_Die cu;
            std::vector<std::pair<uint64_t, uint64_t>> ranges;
        };
        struct line_span {
            source_line line;
            uint64_t end;
        };

        Dwfl_Callbacks callbacks{};
        Dwfl *session = nullptr;
        Dwarf *dwarf = nullptr;
        bool ready = false;
        bool is_loaded = false;
        std::string path;
        std::vector<source_line> all_lines;
        std::vector<line_span> spans;
        std::vector<uint64_t> span_max_end;
        std::vector<function_record> all_functions;
        std::vector<Dwarf_Die> type_dies;
        std::unordered_map<Dwarf_Off, std::shared_ptr<type_info>> type_cache;

        explicit impl(std::string p) : path{std::move(p)} {}

        // Construction must stay cheap: modules are discovered on every stop
        // and most of them are never asked for line/function information.
        void ensure_loaded() {
            if (is_loaded)
                return;
            is_loaded = true;

            callbacks.find_elf = dwfl_build_id_find_elf;
            callbacks.find_debuginfo = dwfl_standard_find_debuginfo;
            callbacks.section_address = dwfl_offline_section_address;
            session = dwfl_begin(&callbacks);
            if (!session)
                return;
            auto *module = dwfl_report_offline(session, path.c_str(), path.c_str(), -1);
            if (!module || dwfl_report_end(session, nullptr, nullptr) != 0)
                return;
            Dwarf_Addr offline_bias = 0;
            dwarf = dwfl_module_getdwarf(module, &offline_bias);
            if (!dwarf)
                return;
            // The DWFL bias is for its synthetic offline module layout. Raw
            // libdw DIEs/lines already use the ELF's link-time address space.
            Dwarf_CU *unit = nullptr;
            Dwarf_CU *next = nullptr;
            Dwarf_Die cu;
            std::size_t budget = 2000000;
            while (dwarf_get_units(dwarf, unit, &next, nullptr, nullptr, &cu, nullptr) == 0) {
                if (!next || next == unit)
                    break;
                unit = next;
                if (dwarf_tag(&cu) != DW_TAG_compile_unit &&
                    dwarf_tag(&cu) != DW_TAG_partial_unit && dwarf_tag(&cu) != DW_TAG_skeleton_unit)
                    continue;
                ready = true;
                load_lines(cu);
                walk_functions(cu, cu, 0, budget);
            }
            std::stable_sort(
                all_lines.begin(), all_lines.end(),
                [](const source_line &a, const source_line &b) { return a.address < b.address; });
            std::stable_sort(spans.begin(), spans.end(),
                             [](const line_span &a, const line_span &b) {
                                 return a.line.address < b.line.address;
                             });

            // Prefix maximum lets find_line() skip spans that cannot contain
            // the query address even when line ranges from CUs overlap.
            span_max_end.resize(spans.size());
            uint64_t max_end = 0;
            for (std::size_t i = 0; i < spans.size(); ++i) {
                max_end = std::max(max_end, spans[i].end);
                span_max_end[i] = max_end;
            }
        }

        ~impl() {
            // Self-referential pointer types (struct node { node *next; })
            // would otherwise leave shared_ptr cycles behind.
            for (auto &entry : type_cache) {
                if (!entry.second)
                    continue;
                entry.second->target.reset();
                for (auto &member : entry.second->members)
                    member.type.reset();
            }
            type_cache.clear();
            type_dies.clear();
            if (session)
                dwfl_end(session);
        }

        void load_lines(Dwarf_Die &cu) {
            Dwarf_Lines *table = nullptr;
            std::size_t count = 0;
            if (dwarf_getsrclines(&cu, &table, &count) != 0)
                return;
            source_line previous;
            bool have_previous = false;
            const auto compilation_dir = attribute_string(cu, DW_AT_comp_dir);
            for (std::size_t i = 0; i < count; ++i) {
                auto *entry = dwarf_onesrcline(table, i);
                Dwarf_Addr address = 0;
                int number = 0;
                bool terminal = false, statement = false;
                if (!entry || dwarf_lineaddr(entry, &address) != 0 ||
                    dwarf_lineendsequence(entry, &terminal) != 0) {
                    have_previous = false;
                    continue;
                }
                dwarf_lineno(entry, &number);
                dwarf_linebeginstatement(entry, &statement);
                source_line row;
                row.address = address;
                row.line = number > 0 ? static_cast<unsigned>(number) : 0;
                row.end_sequence = terminal;
                row.is_stmt = statement;
                const char *file = dwarf_linesrc(entry, nullptr, nullptr);
                if (file) {
                    row.file = file;
                    if (!row.file.empty() && row.file.front() != '/' && !compilation_dir.empty())
                        row.file = compilation_dir + "/" + row.file;
                }
                all_lines.push_back(row);
                if (have_previous && row.address > previous.address && previous.line &&
                    !previous.file.empty())
                    spans.push_back({previous, row.address});
                previous = row;
                have_previous = !terminal;
            }
        }

        std::shared_ptr<type_info> resolve_type(Dwarf_Die &die, unsigned depth = 0) {
            if (depth > 32)
                return nullptr;
            const Dwarf_Off offset = dwarf_dieoffset(&die);
            const auto cached = type_cache.find(offset);
            if (cached != type_cache.end())
                return cached->second;

            auto info = std::make_shared<type_info>();
            type_cache.emplace(offset, info); // insert before recursion to survive cycles
            const int tag = dwarf_tag(&die);
            const std::string name = attribute_string(die, DW_AT_name);
            const int bytes = dwarf_bytesize(&die);
            if (bytes > 0)
                info->size = static_cast<std::size_t>(bytes);
            if (info->size == 0) {
                Dwarf_Word aggregate = 0;
                if (dwarf_aggregate_size(&die, &aggregate) == 0 &&
                    aggregate <= std::numeric_limits<std::size_t>::max())
                    info->size = static_cast<std::size_t>(aggregate);
            }

            auto referenced_type = [&](Dwarf_Die &out) -> bool {
                Dwarf_Attribute attr;
                auto *ref = dwarf_attr_integrate(&die, DW_AT_type, &attr);
                return ref && dwarf_formref_die(ref, &out);
            };

            switch (tag) {
            case DW_TAG_base_type: {
                info->type = type_info::kind::base;
                info->name = name.empty() ? "<type unavailable>" : name;
                Dwarf_Attribute attr;
                Dwarf_Word encoding = 0;
                auto *enc = dwarf_attr_integrate(&die, DW_AT_encoding, &attr);
                if (enc && dwarf_formudata(enc, &encoding) == 0)
                    info->is_signed = encoding == DW_ATE_signed || encoding == DW_ATE_signed_char;
                break;
            }
            case DW_TAG_pointer_type:
            case DW_TAG_reference_type:
            case DW_TAG_rvalue_reference_type: {
                info->type = type_info::kind::pointer;
                info->size = 8;
                Dwarf_Die target;
                if (referenced_type(target))
                    info->target = resolve_type(target, depth + 1);
                if (!info->target) {
                    info->target = std::make_shared<type_info>();
                    info->target->type = type_info::kind::base;
                    info->target->name = "void";
                }
                info->name = info->target->name + (tag == DW_TAG_pointer_type     ? " *"
                                                   : tag == DW_TAG_reference_type ? " &"
                                                                                  : " &&");
                break;
            }
            case DW_TAG_array_type: {
                info->type = type_info::kind::array;
                Dwarf_Die target;
                std::shared_ptr<type_info> elem;
                if (referenced_type(target))
                    elem = resolve_type(target, depth + 1);
                std::vector<std::uint64_t> dims;
                Dwarf_Die child;
                if (dwarf_child(&die, &child) == 0) {
                    do {
                        if (dwarf_tag(&child) == DW_TAG_subrange_type) {
                            std::uint64_t dim = 0;
                            Dwarf_Attribute attr;
                            Dwarf_Word value = 0;
                            auto *count_attr = dwarf_attr_integrate(&child, DW_AT_count, &attr);
                            if (count_attr && dwarf_formudata(count_attr, &value) == 0) {
                                dim = value;
                            } else {
                                Dwarf_Attribute upper_buf;
                                Dwarf_Attribute lower_buf;
                                auto *upper_attr =
                                    dwarf_attr_integrate(&child, DW_AT_upper_bound, &upper_buf);
                                Dwarf_Word lower = 0;
                                auto *lower_attr =
                                    dwarf_attr_integrate(&child, DW_AT_lower_bound, &lower_buf);
                                if (lower_attr)
                                    dwarf_formudata(lower_attr, &lower);
                                if (upper_attr && dwarf_formudata(upper_attr, &value) == 0 &&
                                    value >= lower)
                                    dim = value - lower + 1;
                            }
                            dims.push_back(dim);
                        }
                        Dwarf_Die sibling;
                        if (dwarf_siblingof(&child, &sibling) != 0 || sibling.addr == child.addr)
                            break;
                        child = sibling;
                    } while (true);
                }
                if (dims.empty()) {
                    std::uint64_t count = 0;
                    if (elem && elem->size && info->size >= elem->size)
                        count = info->size / elem->size;
                    dims.push_back(count);
                } else if (dims.size() == 1 && dims[0] == 0 && elem && elem->size &&
                           info->size >= elem->size) {
                    dims[0] = info->size / elem->size;
                }
                const std::string base_name = elem ? elem->name : std::string("<type unavailable>");
                auto build_array_name = [&](std::size_t from) {
                    std::string out = base_name + " ";
                    for (std::size_t i = from; i < dims.size(); ++i)
                        out += "[" + std::to_string(dims[i]) + "]";
                    return out;
                };
                std::shared_ptr<type_info> current = elem;
                for (std::size_t i = dims.size(); i > 1; --i) {
                    auto sub = std::make_shared<type_info>();
                    sub->type = type_info::kind::array;
                    sub->target = current;
                    sub->count = dims[i - 1];
                    if (current)
                        sub->size = current->size * static_cast<std::size_t>(sub->count);
                    sub->name = build_array_name(i - 1);
                    current = std::move(sub);
                }
                info->target = current;
                info->count = dims[0];
                if (info->target)
                    info->size = info->target->size * static_cast<std::size_t>(info->count);
                info->name = build_array_name(0);
                break;
            }
            case DW_TAG_structure_type:
            case DW_TAG_class_type:
            case DW_TAG_union_type: {
                const bool is_union = tag == DW_TAG_union_type;
                info->type = is_union ? type_info::kind::union_type : type_info::kind::struct_type;
                info->name = (is_union ? "union " : "struct ") +
                             (name.empty() ? std::string("<anonymous>") : name);
                Dwarf_Die child;
                if (dwarf_child(&die, &child) == 0) {
                    do {
                        if (dwarf_tag(&child) != DW_TAG_member) {
                            Dwarf_Die sibling;
                            if (dwarf_siblingof(&child, &sibling) != 0 ||
                                sibling.addr == child.addr)
                                break;
                            child = sibling;
                            continue;
                        }
                        Dwarf_Attribute attr;
                        Dwarf_Word member_offset = 0;
                        auto *location =
                            dwarf_attr_integrate(&child, DW_AT_data_member_location, &attr);
                        if (location) {
                            if (dwarf_formudata(location, &member_offset) != 0) {
                                Dwarf_Op *ops = nullptr;
                                std::size_t count = 0;
                                if (dwarf_getlocation(location, &ops, &count) == 0 && ops &&
                                    count == 1 && ops[0].atom == DW_OP_plus_uconst)
                                    member_offset = ops[0].number;
                            }
                        }
                        type_member member;
                        member.name = attribute_string(child, DW_AT_name);
                        member.offset = member_offset;
                        Dwarf_Attribute type_attr;
                        Dwarf_Die member_type;
                        auto *ref = dwarf_attr_integrate(&child, DW_AT_type, &type_attr);
                        if (ref && dwarf_formref_die(ref, &member_type))
                            member.type = resolve_type(member_type, depth + 1);

                        bool valid_member = member.type != nullptr;
                        Dwarf_Attribute bit_size_attr;
                        auto *bit_size_found =
                            dwarf_attr_integrate(&child, DW_AT_bit_size, &bit_size_attr);
                        Dwarf_Attribute data_bit_off_attr;
                        auto *data_bit_off_found =
                            dwarf_attr_integrate(&child, DW_AT_data_bit_offset, &data_bit_off_attr);
                        Dwarf_Attribute bit_off_attr;
                        auto *bit_off_found =
                            dwarf_attr_integrate(&child, DW_AT_bit_offset, &bit_off_attr);
                        if (valid_member &&
                            (bit_size_found || data_bit_off_found || bit_off_found)) {
                            Dwarf_Word bsize = 0;
                            if (!bit_size_found || dwarf_formudata(bit_size_found, &bsize) != 0 ||
                                bsize == 0 || bsize > 64) {
                                valid_member = false;
                            } else if (data_bit_off_found) {
                                Dwarf_Word total_bits = 0;
                                if (dwarf_formudata(data_bit_off_found, &total_bits) == 0) {
                                    member.offset = total_bits / 8;
                                    member.bit_offset = static_cast<std::uint32_t>(total_bits % 8);
                                    member.bit_size = static_cast<std::uint32_t>(bsize);
                                } else {
                                    valid_member = false;
                                }
                            } else if (bit_off_found) {
                                Dwarf_Word boff_msb = 0;
                                const int child_bytes = dwarf_bytesize(&child);
                                std::uint64_t storage_bytes =
                                    child_bytes > 0 ? static_cast<std::uint64_t>(child_bytes)
                                                    : (member.type->size ? member.type->size : 4);
                                const std::uint64_t storage_bits = storage_bytes * 8;
                                if (dwarf_formudata(bit_off_found, &boff_msb) == 0 &&
                                    boff_msb + bsize <= storage_bits) {
                                    const std::uint64_t total_bits =
                                        member_offset * 8 + (storage_bits - boff_msb - bsize);
                                    member.offset = total_bits / 8;
                                    member.bit_offset = static_cast<std::uint32_t>(total_bits % 8);
                                    member.bit_size = static_cast<std::uint32_t>(bsize);
                                } else {
                                    valid_member = false;
                                }
                            } else {
                                valid_member = false;
                            }
                        }

                        if (valid_member) {
                            auto unwrapped = member.type;
                            while (unwrapped && unwrapped->type == type_info::kind::alias &&
                                   unwrapped->target)
                                unwrapped = unwrapped->target;
                            const bool is_anon_aggregate =
                                member.name.empty() && member.bit_size == 0 && unwrapped &&
                                (unwrapped->type == type_info::kind::struct_type ||
                                 unwrapped->type == type_info::kind::union_type);
                            if (!member.name.empty() || is_anon_aggregate)
                                info->members.push_back(std::move(member));
                        }
                        Dwarf_Die sibling;
                        if (dwarf_siblingof(&child, &sibling) != 0 || sibling.addr == child.addr)
                            break;
                        child = sibling;
                    } while (true);
                }
                break;
            }
            case DW_TAG_typedef: {
                info->type = type_info::kind::alias;
                info->name = name.empty() ? "<type unavailable>" : name;
                Dwarf_Die target;
                if (referenced_type(target))
                    info->target = resolve_type(target, depth + 1);
                if (info->target && info->size == 0)
                    info->size = info->target->size;
                break;
            }
            case DW_TAG_const_type:
            case DW_TAG_volatile_type:
            case DW_TAG_restrict_type:
            case DW_TAG_atomic_type: {
                info->type = type_info::kind::alias;
                Dwarf_Die target;
                if (referenced_type(target))
                    info->target = resolve_type(target, depth + 1);
                const char *prefix = tag == DW_TAG_const_type      ? "const "
                                     : tag == DW_TAG_volatile_type ? "volatile "
                                     : tag == DW_TAG_restrict_type ? "restrict "
                                                                   : "atomic ";
                info->name =
                    std::string(prefix) +
                    (info->target ? info->target->name : std::string("<type unavailable>"));
                if (info->target && info->size == 0)
                    info->size = info->target->size;
                break;
            }
            case DW_TAG_enumeration_type: {
                info->type = type_info::kind::enum_type;
                info->name = "enum " + (name.empty() ? std::string("<anonymous>") : name);
                break;
            }
            case DW_TAG_unspecified_type: {
                info->type = type_info::kind::base;
                info->name = name.empty() ? "void" : name;
                info->size = 0;
                break;
            }
            default:
                info->type = type_info::kind::unknown;
                info->name = name.empty() ? "<type unavailable>" : name;
                break;
            }
            return info;
        }

        void walk_functions(Dwarf_Die die, Dwarf_Die cu, unsigned depth, std::size_t &budget) {
            if (depth > 128 || !budget)
                return;
            --budget;
            const int tag = dwarf_tag(&die);
            if (is_type_tag(tag))
                type_dies.push_back(die);
            if (tag == DW_TAG_subprogram) {
                function_record record;
                record.source_name = attribute_string(die, DW_AT_name);
                record.info.name = record.source_name;
                record.linkage_name = attribute_string(die, DW_AT_linkage_name);
                if (record.linkage_name.empty())
                    record.linkage_name = attribute_string(die, DW_AT_MIPS_linkage_name);
                if (!record.linkage_name.empty())
                    record.info.name = record.linkage_name;
                record.die = die;
                record.cu = cu;
                ptrdiff_t offset = 0;
                Dwarf_Addr base = 0, low = 0, high = 0;
                for (unsigned n = 0; n < 100000; ++n) {
                    auto next = dwarf_ranges(&die, offset, &base, &low, &high);
                    if (next <= 0 || next == offset)
                        break;
                    offset = next;
                    if (high > low) {
                        record.ranges.emplace_back(low, high);
                        if (!record.info.valid() || low < record.info.low_pc)
                            record.info.low_pc = low;
                        record.info.high_pc = std::max(record.info.high_pc, high);
                    }
                }
                if (record.info.valid() && !record.info.name.empty())
                    all_functions.push_back(std::move(record));
            }
            Dwarf_Die child;
            if (dwarf_child(&die, &child) != 0)
                return;
            do {
                walk_functions(child, cu, depth + 1, budget);
                if (!budget)
                    break;
                Dwarf_Die sibling;
                if (dwarf_siblingof(&child, &sibling) != 0 || sibling.addr == child.addr)
                    break;
                child = sibling;
            } while (true);
        }

        const function_record *function_at(uint64_t pc) const {
            const function_record *found = nullptr;
            uint64_t smallest_range = std::numeric_limits<uint64_t>::max();
            for (const auto &record : all_functions) {
                for (const auto &range : record.ranges) {
                    if (range.first <= pc && pc < range.second &&
                        range.second - range.first < smallest_range) {
                        smallest_range = range.second - range.first;
                        found = &record;
                    }
                }
            }
            return found;
        }

        void scope_variables(Dwarf_Die scope, uint64_t pc, uint64_t frame_base,
                             frame_base_info::kind frame_base_kind, std::set<std::string> &names,
                             std::vector<debug_variable> &out) {
            Dwarf_Die child;
            if (dwarf_child(&scope, &child) != 0)
                return;
            do {
                int tag = dwarf_tag(&child);
                if (tag == DW_TAG_variable || tag == DW_TAG_formal_parameter) {
                    auto variable = read_variable(child, pc, frame_base, frame_base_kind);
                    if (!variable.name.empty()) {
                        Dwarf_Attribute type_attr;
                        Dwarf_Die type_die;
                        auto *ref = dwarf_attr_integrate(&child, DW_AT_type, &type_attr);
                        if (ref && dwarf_formref_die(ref, &type_die)) {
                            variable.type = resolve_type(type_die);
                            if (variable.type) {
                                variable.type_name = variable.type->name;
                                if (variable.type->size)
                                    variable.size = variable.type->size;
                            }
                        }
                    }
                    if (!variable.name.empty() && names.insert(variable.name).second)
                        out.push_back(std::move(variable));
                }
                Dwarf_Die sibling;
                if (dwarf_siblingof(&child, &sibling) != 0 || sibling.addr == child.addr)
                    break;
                child = sibling;
            } while (true);
        }
    };

    debug_info::debug_info(const std::string &path) : m_impl(std::make_shared<impl>(path)) {}

    bool debug_info::available() const {
        if (!m_impl)
            return false;
        m_impl->ensure_loaded();
        return m_impl->ready;
    }

    bool debug_info::loaded() const {
        return m_impl && m_impl->is_loaded;
    }

    const std::vector<source_line> &debug_info::lines() const {
        m_impl->ensure_loaded();
        return m_impl->all_lines;
    }

    source_line debug_info::find_line(uint64_t link_pc) const {
        m_impl->ensure_loaded();
        const auto &spans = m_impl->spans;
        auto it =
            std::upper_bound(spans.begin(), spans.end(), link_pc,
                             [](uint64_t pc, const auto &span) { return pc < span.line.address; });
        std::size_t index = static_cast<std::size_t>(it - spans.begin());
        while (index > 0) {
            --index;
            if (m_impl->span_max_end[index] <= link_pc)
                break;
            const auto &span = spans[index];
            if (link_pc >= span.line.address && link_pc < span.end)
                return span.line;
        }
        throw std::out_of_range("No source line at this address");
    }

    function_info debug_info::find_function(uint64_t link_pc) const {
        m_impl->ensure_loaded();
        const auto *record = m_impl->function_at(link_pc);
        if (!record)
            throw std::out_of_range("No DWARF function at this address");
        return record->info;
    }

    std::vector<function_info> debug_info::functions(const std::string &name) const {
        m_impl->ensure_loaded();
        std::vector<function_info> result;
        std::set<std::pair<uint64_t, uint64_t>> seen;
        for (const auto &record : m_impl->all_functions) {
            if ((record.source_name == name || record.linkage_name == name) &&
                seen.emplace(record.info.low_pc, record.info.high_pc).second)
                result.push_back(record.info);
        }
        return result;
    }

    std::vector<uint64_t> debug_info::source_addresses(const std::string &file,
                                                       unsigned line) const {
        m_impl->ensure_loaded();
        std::vector<uint64_t> result;
        for (const auto &row : m_impl->all_lines) {
            if (row.line == line && row.is_stmt && !row.end_sequence &&
                file_matches(row.file, file))
                result.push_back(row.address);
        }
        std::sort(result.begin(), result.end());
        result.erase(std::unique(result.begin(), result.end()), result.end());
        return result;
    }

    std::vector<inline_function> debug_info::inline_chain(uint64_t link_pc) const {
        m_impl->ensure_loaded();
        std::vector<inline_function> result;
        const auto *record = m_impl->function_at(link_pc);
        if (!record)
            return result;
        Dwarf_Die cu = record->cu;
        Dwarf_Die *raw_scopes = nullptr;
        int count = dwarf_getscopes(&cu, link_pc, &raw_scopes);
        std::unique_ptr<Dwarf_Die, decltype(&std::free)> scopes(raw_scopes, &std::free);
        if (count <= 0)
            return result;

        // Recover the lexical parents of the innermost active scope as well:
        // dwarf_getscopes may omit enclosing inline instances from its result.
        Dwarf_Die *raw_parents = nullptr;
        int parent_count = dwarf_getscopes_die(&raw_scopes[0], &raw_parents);
        std::unique_ptr<Dwarf_Die, decltype(&std::free)> parents(raw_parents, &std::free);
        auto *chain = parent_count > 0 ? raw_parents : raw_scopes;
        int chain_count = parent_count > 0 ? parent_count : count;
        Dwarf_Files *files = nullptr;
        std::size_t file_count = 0;
        dwarf_getsrcfiles(&cu, &files, &file_count);
        const auto compilation_dir = attribute_string(cu, DW_AT_comp_dir);
        for (int i = 0; i < chain_count; ++i) {
            auto &die = chain[i];
            if (dwarf_tag(&die) != DW_TAG_inlined_subroutine || dwarf_haspc(&die, link_pc) != 1)
                continue;
            inline_function frame;
            frame.name = attribute_string(die, DW_AT_linkage_name);
            if (frame.name.empty())
                frame.name = attribute_string(die, DW_AT_MIPS_linkage_name);
            if (frame.name.empty())
                frame.name = attribute_string(die, DW_AT_name);
            if (frame.name.empty())
                continue;

            // Call-site attributes belong to this concrete inline instance,
            // rather than to its abstract origin or declaration.
            Dwarf_Attribute attr;
            Dwarf_Word index = 0, line = 0;
            auto *call_file = dwarf_attr(&die, DW_AT_call_file, &attr);
            if (files && call_file && dwarf_formudata(call_file, &index) == 0 &&
                index < file_count) {
                // libdw preserves the producer's file indices, including the
                // DWARF4 reserved slot zero and DWARF5's valid zero index.
                const char *file =
                    dwarf_filesrc(files, static_cast<std::size_t>(index), nullptr, nullptr);
                if (file) {
                    frame.call_file = file;
                    if (!frame.call_file.empty() && frame.call_file.front() != '/' &&
                        !compilation_dir.empty())
                        frame.call_file = compilation_dir + "/" + frame.call_file;
                }
            }
            auto *call_line = dwarf_attr(&die, DW_AT_call_line, &attr);
            if (call_line && dwarf_formudata(call_line, &line) == 0 &&
                line <= std::numeric_limits<unsigned>::max())
                frame.call_line = static_cast<unsigned>(line);
            result.push_back(std::move(frame));
        }
        return result;
    }

    std::shared_ptr<type_info> debug_info::type_by_name(const std::string &name) const {
        m_impl->ensure_loaded();
        for (auto &die : m_impl->type_dies) {
            const std::string candidate = attribute_string(die, DW_AT_name);
            if (candidate.empty())
                continue;
            if (candidate == name || "struct " + candidate == name ||
                "union " + candidate == name || "enum " + candidate == name)
                return m_impl->resolve_type(die);
        }
        return nullptr;
    }

    frame_base_info debug_info::frame_base(uint64_t link_pc) const {
        m_impl->ensure_loaded();
        frame_base_info result;
        const auto *record = m_impl->function_at(link_pc);
        if (!record)
            return result;
        Dwarf_Die die = record->die;
        Dwarf_Attribute attr;
        auto *location = dwarf_attr_integrate(&die, DW_AT_frame_base, &attr);
        Dwarf_Op *ops = nullptr;
        std::size_t count = 0;
        if (!location || dwarf_getlocation_addr(location, link_pc, &ops, &count, 1) != 1 || !ops ||
            count != 1)
            return result;
        const auto atom = ops[0].atom;
        if (atom == DW_OP_call_frame_cfa) {
            result.type = frame_base_info::kind::cfa;
        } else if ((atom == DW_OP_breg6 && static_cast<int64_t>(ops[0].number) == 16) ||
                   (atom == DW_OP_bregx && ops[0].number == 6 &&
                    static_cast<int64_t>(ops[0].number2) == 16)) {
            // Older GCC emits the x86-64 frame-pointer CFA directly in
            // DWARF2/3 frame-base location lists. RSP-based expressions remain
            // unavailable until the unwinder can supply an actual CFA.
            result.type = frame_base_info::kind::cfa;
        } else if (atom >= DW_OP_reg0 && atom <= DW_OP_reg31) {
            result.type = frame_base_info::kind::reg;
            result.regnum = atom - DW_OP_reg0;
        } else if (atom == DW_OP_regx && ops[0].number <= std::numeric_limits<unsigned>::max()) {
            result.type = frame_base_info::kind::reg;
            result.regnum = static_cast<unsigned>(ops[0].number);
        }
        return result;
    }

    std::vector<debug_variable> debug_info::variables(uint64_t link_pc, uint64_t frame_base) const {
        m_impl->ensure_loaded();
        std::vector<debug_variable> result;
        const auto *record = m_impl->function_at(link_pc);
        if (!record)
            return result;
        Dwarf_Die cu = record->cu;
        Dwarf_Die *raw_scopes = nullptr;
        int count = dwarf_getscopes(&cu, link_pc, &raw_scopes);
        std::unique_ptr<Dwarf_Die, decltype(&std::free)> scopes(raw_scopes, &std::free);
        std::set<std::string> names;
        auto frame_base_kind = this->frame_base(link_pc).type;
        if (count > 0) {
            // Recover lexical parents (including enclosing inline instances)
            // because dwarf_getscopes may omit intermediate inline scopes.
            Dwarf_Die *raw_parents = nullptr;
            int parent_count = dwarf_getscopes_die(&raw_scopes[0], &raw_parents);
            std::unique_ptr<Dwarf_Die, decltype(&std::free)> parents(raw_parents, &std::free);
            auto *chain = parent_count > 0 ? raw_parents : raw_scopes;
            int chain_count = parent_count > 0 ? parent_count : count;
            for (int i = 0; i < chain_count; ++i) {
                const int tag = dwarf_tag(&chain[i]);
                if ((tag == DW_TAG_inlined_subroutine || tag == DW_TAG_lexical_block) &&
                    dwarf_haspc(&chain[i], link_pc) != 1)
                    continue;
                m_impl->scope_variables(chain[i], link_pc, frame_base, frame_base_kind, names,
                                        result);
            }
        } else {
            m_impl->scope_variables(record->die, link_pc, frame_base, frame_base_kind, names,
                                    result);
        }
        // Some producers omit the CU from an inline scope chain.
        m_impl->scope_variables(cu, link_pc, frame_base, frame_base_kind, names, result);
        return result;
    }
} // namespace scdbg
