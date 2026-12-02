#include "expr.hpp"

#include "debugger.hpp"
#include "utils.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>
#include <vector>

namespace scdbg {
    namespace {
        using type_ptr = std::shared_ptr<type_info>;

        type_ptr underlying(type_ptr type) {
            while (type && type->type == type_info::kind::alias && type->target)
                type = type->target;
            return type;
        }

        std::size_t type_size(type_ptr type) {
            if (!type)
                return 8;
            if (type->size)
                return type->size;
            auto base = underlying(type);
            return base && base->size ? base->size : 8;
        }

        bool is_scalar(type_ptr type) {
            auto base = underlying(type);
            if (!base)
                return true;
            return base->type == type_info::kind::base || base->type == type_info::kind::pointer ||
                   base->type == type_info::kind::enum_type;
        }

        bool is_aggregate(type_ptr type) {
            auto base = underlying(type);
            return base && (base->type == type_info::kind::struct_type ||
                            base->type == type_info::kind::union_type ||
                            base->type == type_info::kind::array);
        }

        bool is_char(type_ptr type) {
            auto base = underlying(type);
            if (!base || base->type != type_info::kind::base)
                return false;
            return base->name == "char" || base->name == "signed char" ||
                   base->name == "unsigned char";
        }

        type_ptr pointer_to(type_ptr target) {
            auto result = std::make_shared<type_info>();
            result->type = type_info::kind::pointer;
            result->size = 8;
            result->target = target;
            result->name = (target ? target->name : std::string("void")) + " *";
            return result;
        }

        expr_value decay(expr_value value) {
            auto type = underlying(value.type);
            if (type && type->type == type_info::kind::array) {
                value.type = pointer_to(type->target);
                value.scalar = value.address;
                value.address = 0;
                value.lvalue = false;
            }
            return value;
        }

        bool read_scalar(debugger &dbg, std::uint64_t address, type_ptr type, std::uint64_t &out) {
            const auto size = type_size(type);
            if (size == 0 || size > sizeof(out))
                return false;
            unsigned char bytes[sizeof(out)]{};
            if (!dbg.read_bytes(address, bytes, size))
                return false;
            out = 0;
            for (std::size_t i = 0; i < size; ++i)
                out |= static_cast<std::uint64_t>(bytes[i]) << (i * 8);
            return true;
        }

        bool read_bitfield(debugger &dbg, std::uint64_t address, std::uint32_t bit_offset,
                           std::uint32_t bit_size, type_ptr type, std::uint64_t &out) {
            if (bit_size == 0 || bit_size > 64 || bit_offset >= 8)
                return false;
            const std::size_t byte_count = (bit_offset + bit_size + 7) / 8;
            unsigned char bytes[9]{};
            if (byte_count > sizeof(bytes) || !dbg.read_bytes(address, bytes, byte_count))
                return false;
            std::uint64_t value = 0;
            for (std::uint32_t i = 0; i < bit_size; ++i) {
                const std::uint32_t bit_pos = bit_offset + i;
                const std::uint64_t bit = (bytes[bit_pos / 8] >> (bit_pos % 8)) & 1U;
                value |= bit << i;
            }
            auto base = underlying(type);
            if (base && base->is_signed && bit_size < 64) {
                const std::uint64_t sign_bit = std::uint64_t(1) << (bit_size - 1);
                if (value & sign_bit)
                    value |= ~((std::uint64_t(1) << bit_size) - 1);
            }
            out = value;
            return true;
        }

        bool write_bitfield(debugger &dbg, std::uint64_t address, std::uint32_t bit_offset,
                            std::uint32_t bit_size, std::uint64_t value) {
            if (!address || bit_size == 0 || bit_size > 64 || bit_offset >= 8)
                return false;
            const std::size_t byte_count = (bit_offset + bit_size + 7) / 8;
            unsigned char bytes[9]{};
            if (byte_count > sizeof(bytes) || !dbg.read_bytes(address, bytes, byte_count))
                return false;
            for (std::uint32_t i = 0; i < bit_size; ++i) {
                const std::uint32_t bit_pos = bit_offset + i;
                const unsigned char mask = static_cast<unsigned char>(1U << (bit_pos % 8));
                if ((value >> i) & 1U)
                    bytes[bit_pos / 8] |= mask;
                else
                    bytes[bit_pos / 8] &= static_cast<unsigned char>(~mask);
            }
            return dbg.get_target().write_memory(address, bytes, byte_count);
        }

        bool find_member(const type_ptr &type, const std::string &name, std::uint64_t base_offset,
                         type_member &out, std::uint64_t &out_offset, unsigned depth = 0) {
            if (!type || depth > 16)
                return false;
            for (const auto &candidate : type->members) {
                if (candidate.name == name) {
                    out = candidate;
                    out_offset = base_offset + candidate.offset;
                    return true;
                }
                if (candidate.name.empty() && candidate.bit_size == 0) {
                    auto sub = underlying(candidate.type);
                    if (sub && (sub->type == type_info::kind::struct_type ||
                                sub->type == type_info::kind::union_type)) {
                        if (find_member(sub, name, base_offset + candidate.offset, out, out_offset,
                                        depth + 1))
                            return true;
                    }
                }
            }
            return false;
        }

        std::string read_cstring(debugger &dbg, std::uint64_t address) {
            std::string out;
            for (int i = 0; i < 256; ++i) {
                unsigned char c = 0;
                if (!dbg.read_bytes(address + static_cast<std::uint64_t>(i), &c, 1))
                    break;
                if (c == 0)
                    return out;
                if (c == '\n')
                    out += "\\n";
                else if (c == '\t')
                    out += "\\t";
                else if (c == '"')
                    out += "\\\"";
                else if (c >= 32 && c < 127)
                    out += static_cast<char>(c);
                else {
                    std::ostringstream os;
                    os << "\\x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(c);
                    out += os.str();
                }
            }
            return out;
        }

        enum class token_kind { ident, reg, number, op, end };
        struct token {
            token_kind kind{token_kind::end};
            std::string text;
            std::uint64_t number{0};
        };

        class parser {
        public:
            parser(debugger &dbg, const std::string &text) : m_dbg{dbg}, m_text{text} {
                tokenize();
            }

            bool run(expr_value &out, std::string &error) {
                if (!m_error.empty()) {
                    error = m_error;
                    return false;
                }
                auto value = parse_logical();
                if (!m_error.empty()) {
                    error = m_error;
                    return false;
                }
                if (peek().kind != token_kind::end) {
                    error = "unexpected token '" + peek().text + "'";
                    return false;
                }
                if (!value.available) {
                    error = "expression is unavailable at this stop";
                    return false;
                }
                out = value;
                return true;
            }

        private:
            debugger &m_dbg;
            std::string m_text;
            std::vector<token> m_tokens;
            std::size_t m_pos{0};
            std::string m_error;
            bool m_vars_loaded{false};
            std::vector<debug_variable> m_vars;
            const stack_frame *m_frame{nullptr};

            const token &peek(std::size_t ahead = 0) const {
                const auto index = std::min(m_pos + ahead, m_tokens.size() - 1);
                return m_tokens[index];
            }

            token take() {
                token result = peek();
                if (m_pos + 1 < m_tokens.size())
                    ++m_pos;
                return result;
            }

            bool accept(const std::string &text) {
                if (peek().kind == token_kind::op && peek().text == text) {
                    take();
                    return true;
                }
                return false;
            }

            bool expect(const std::string &text) {
                if (accept(text))
                    return true;
                m_error = "expected '" + text + "'";
                return false;
            }

            bool peek_ident(const std::string &text) const {
                return peek().kind == token_kind::ident && peek().text == text;
            }

            static bool is_type_word(const std::string &word) {
                static const char *words[] = {"struct",   "union",  "enum",  "const",  "volatile",
                                              "unsigned", "signed", "short", "long",   "int",
                                              "char",     "void",   "float", "double", "bool",
                                              "_Bool",    "size_t"};
                for (const auto *candidate : words)
                    if (word == candidate)
                        return true;
                return false;
            }

            void tokenize() {
                std::size_t i = 0;
                while (i < m_text.size()) {
                    if (std::isspace(static_cast<unsigned char>(m_text[i]))) {
                        ++i;
                        continue;
                    }
                    const char c = m_text[i];
                    if (c == '$') {
                        std::size_t start = ++i;
                        while (i < m_text.size() &&
                               (std::isalnum(static_cast<unsigned char>(m_text[i])) ||
                                m_text[i] == '_'))
                            ++i;
                        if (i == start) {
                            m_error = "empty register name";
                            return;
                        }
                        m_tokens.push_back({token_kind::reg, m_text.substr(start, i - start), 0});
                        continue;
                    }
                    if (std::isdigit(static_cast<unsigned char>(c))) {
                        const std::size_t start = i;
                        if (c == '0' && i + 1 < m_text.size() &&
                            (m_text[i + 1] == 'x' || m_text[i + 1] == 'X'))
                            i += 2;
                        while (i < m_text.size() &&
                               std::isalnum(static_cast<unsigned char>(m_text[i])))
                            ++i;
                        const std::string text = m_text.substr(start, i - start);
                        char *end = nullptr;
                        const auto value = std::strtoull(text.c_str(), &end, 0);
                        if (!end || *end != '\0') {
                            m_error = "invalid number '" + text + "'";
                            return;
                        }
                        m_tokens.push_back({token_kind::number, text, value});
                        continue;
                    }
                    if (std::isalpha(static_cast<unsigned char>(c)) || c == '_') {
                        const std::size_t start = i++;
                        while (i < m_text.size() &&
                               (std::isalnum(static_cast<unsigned char>(m_text[i])) ||
                                m_text[i] == '_' || m_text[i] == ':'))
                            ++i;
                        m_tokens.push_back({token_kind::ident, m_text.substr(start, i - start), 0});
                        continue;
                    }
                    if (c == '-' && i + 1 < m_text.size() && m_text[i + 1] == '>') {
                        m_tokens.push_back({token_kind::op, "->", 0});
                        i += 2;
                        continue;
                    }
                    if (i + 1 < m_text.size()) {
                        const std::string two = m_text.substr(i, 2);
                        if (two == "==" || two == "!=" || two == "<=" || two == ">=" ||
                            two == "&&" || two == "||") {
                            m_tokens.push_back({token_kind::op, two, 0});
                            i += 2;
                            continue;
                        }
                    }
                    const std::string op(1, c);
                    if (std::strchr("()[]*&.,+-!<>", c)) {
                        m_tokens.push_back({token_kind::op, op, 0});
                        ++i;
                        continue;
                    }
                    m_error = std::string("unexpected character '") + c + "'";
                    return;
                }
                m_tokens.push_back({token_kind::end, "", 0});
            }

            void load_frame() {
                if (m_frame)
                    return;
                try {
                    const auto &snapshot = m_dbg.stack_frames();
                    if (!snapshot.frames.empty())
                        m_frame = &snapshot.frames.front();
                } catch (const std::exception &) {
                }
            }

            void load_vars() {
                if (m_vars_loaded)
                    return;
                m_vars_loaded = true;
                load_frame();
                if (!m_frame)
                    return;
                try {
                    m_vars = m_dbg.variables_at(m_frame->lookup_pc,
                                                m_frame->cfa_known ? m_frame->cfa : 0);
                } catch (const std::exception &) {
                }
            }

            expr_value scalar_value(std::uint64_t value, type_ptr type) {
                expr_value out;
                out.type = type;
                out.scalar = value;
                out.available = true;
                return out;
            }

            expr_value variable_value(const debug_variable &var) {
                expr_value out;
                out.type = var.type;
                if (!out.type) {
                    out.type = m_dbg.lookup_type("unsigned long");
                    if (!out.type) {
                        out.type = std::make_shared<type_info>();
                        out.type->name = "unsigned long";
                        out.type->size = 8;
                    }
                }
                switch (var.kind) {
                case debug_variable::location::memory:
                    out.address = var.address;
                    out.lvalue = true;
                    out.available = true;
                    if (is_scalar(out.type) &&
                        !read_scalar(m_dbg, out.address, out.type, out.scalar))
                        out.available = false;
                    break;
                case debug_variable::location::reg:
                    out.register_value = true;
                    out.lvalue = true;
                    out.available = true;
                    for (const auto &descriptor : g_register_descriptors) {
                        if (descriptor.dwarf_r == static_cast<int>(var.regnum)) {
                            out.register_id = descriptor.r;
                            break;
                        }
                    }
                    if (m_frame && var.regnum < m_frame->known.size() &&
                        m_frame->known[var.regnum]) {
                        out.scalar = m_frame->registers[var.regnum];
                    } else {
                        out.scalar = get_register_value(m_dbg.get_target(), out.register_id);
                    }
                    break;
                case debug_variable::location::immediate:
                    out.scalar = var.value;
                    out.available = true;
                    break;
                case debug_variable::location::unavailable:
                    out.available = false;
                    break;
                }
                return out;
            }

            bool global_value(const std::string &name, expr_value &out) {
                // lookup_symbol refreshes the module table and invalidates the
                // frame cache; drop the borrowed frame/variable views first.
                m_frame = nullptr;
                m_vars_loaded = false;
                m_vars.clear();
                const auto symbols = m_dbg.lookup_symbol(name);
                for (const auto &symbol : symbols) {
                    if (symbol.addr == 0)
                        continue;
                    if (symbol.type != symbol_type::object && symbol.type != symbol_type::notype)
                        continue;
                    out.type = std::make_shared<type_info>();
                    out.type->type = type_info::kind::base;
                    out.type->name = "unsigned long";
                    out.type->size =
                        symbol.size == 1 || symbol.size == 2 || symbol.size == 4 || symbol.size == 8
                            ? symbol.size
                            : 8;
                    out.address = symbol.addr;
                    out.lvalue = true;
                    out.available = read_scalar(m_dbg, out.address, out.type, out.scalar);
                    return out.available;
                }
                return false;
            }

            expr_value parse_additive() {
                auto left = parse_unary();
                while (m_error.empty()) {
                    bool minus = false;
                    if (accept("+")) {
                        minus = false;
                    } else if (accept("-")) {
                        minus = true;
                    } else {
                        break;
                    }
                    auto right = parse_unary();
                    left = decay(left);
                    right = decay(right);
                    if (!left.available || !right.available) {
                        left.available = false;
                        continue;
                    }
                    const bool register_origin = left.register_value || right.register_value;
                    const auto left_type = underlying(left.type);
                    const auto right_type = underlying(right.type);
                    const bool left_pointer =
                        left_type && left_type->type == type_info::kind::pointer;
                    const bool right_pointer =
                        right_type && right_type->type == type_info::kind::pointer;
                    if (left_pointer && !right_pointer && !is_aggregate(right.type)) {
                        const auto scale = type_size(left_type->target);
                        left.scalar = minus ? left.scalar - right.scalar * scale
                                            : left.scalar + right.scalar * scale;
                        left.lvalue = false;
                    } else if (!minus && !left_pointer && right_pointer &&
                               !is_aggregate(left.type)) {
                        const auto scale = type_size(right_type->target);
                        const auto offset = left.scalar * scale;
                        left = right;
                        left.scalar += offset;
                        left.lvalue = false;
                    } else {
                        left.scalar =
                            minus ? left.scalar - right.scalar : left.scalar + right.scalar;
                        left.lvalue = false;
                    }
                    left.address = 0;
                    left.register_value = register_origin;
                }
                return left;
            }

            expr_value parse_comparison() {
                auto left = parse_additive();
                while (m_error.empty()) {
                    const auto &token = peek();
                    if (token.kind != token_kind::op ||
                        (token.text != "==" && token.text != "!=" && token.text != "<" &&
                         token.text != "<=" && token.text != ">" && token.text != ">="))
                        break;
                    const std::string op = take().text;
                    auto right = parse_additive();
                    if (!left.available || !right.available) {
                        left.available = false;
                        continue;
                    }
                    bool result = false;
                    if (op == "==")
                        result = left.scalar == right.scalar;
                    else if (op == "!=")
                        result = left.scalar != right.scalar;
                    else if (op == "<")
                        result = left.scalar < right.scalar;
                    else if (op == "<=")
                        result = left.scalar <= right.scalar;
                    else if (op == ">")
                        result = left.scalar > right.scalar;
                    else
                        result = left.scalar >= right.scalar;
                    left = scalar_value(result ? 1 : 0, m_dbg.lookup_type("int"));
                }
                return left;
            }

            expr_value parse_and() {
                auto left = parse_comparison();
                while (accept("&&")) {
                    auto right = parse_comparison();
                    left = scalar_value(
                        (left.available && right.available && left.scalar != 0 && right.scalar != 0)
                            ? 1
                            : 0,
                        m_dbg.lookup_type("int"));
                }
                return left;
            }

            expr_value parse_logical() {
                auto left = parse_and();
                while (accept("||")) {
                    auto right = parse_and();
                    left = scalar_value((left.available && right.available &&
                                         (left.scalar != 0 || right.scalar != 0))
                                            ? 1
                                            : 0,
                                        m_dbg.lookup_type("int"));
                }
                return left;
            }

            expr_value parse_unary() {
                if (accept("*")) {
                    auto value = parse_unary();
                    return dereference(value);
                }
                if (accept("&")) {
                    auto value = parse_unary();
                    expr_value out;
                    if (value.bit_size > 0) {
                        m_error = "cannot take the address of a bitfield";
                        return out;
                    }
                    if (!value.lvalue || !value.available || value.address == 0) {
                        m_error = "cannot take the address of a non-lvalue";
                        return out;
                    }
                    out.type = pointer_to(value.type);
                    out.scalar = value.address;
                    out.available = true;
                    return out;
                }
                if (peek().kind == token_kind::op && peek().text == "-") {
                    take();
                    auto value = parse_unary();
                    value.scalar = 0 - value.scalar;
                    value.lvalue = false;
                    value.address = 0;
                    value.register_value = false;
                    return value;
                }
                if (accept("!")) {
                    auto value = parse_unary();
                    return scalar_value(value.available && value.scalar == 0 ? 1 : 0,
                                        m_dbg.lookup_type("int"));
                }
                return parse_postfix(parse_primary());
            }

            expr_value parse_primary() {
                if (peek().kind == token_kind::number) {
                    const auto token = take();
                    return scalar_value(token.number, m_dbg.lookup_type("unsigned long"));
                }
                if (peek().kind == token_kind::reg) {
                    const auto token = take();
                    reg r;
                    if (!find_register(token.text, r)) {
                        m_error = "unknown register '$" + token.text + "'";
                        return {};
                    }
                    load_frame();
                    expr_value out;
                    out.type = m_dbg.lookup_type("unsigned long");
                    out.register_value = true;
                    out.register_id = r;
                    out.lvalue = true;
                    out.available = true;
                    int dwarf = -1;
                    for (const auto &descriptor : g_register_descriptors) {
                        if (descriptor.r == r) {
                            dwarf = descriptor.dwarf_r;
                            break;
                        }
                    }
                    if (r == reg::rip)
                        dwarf = 16;
                    if (m_frame && dwarf >= 0 &&
                        static_cast<std::size_t>(dwarf) < m_frame->known.size() &&
                        m_frame->known[dwarf]) {
                        out.scalar = m_frame->registers[dwarf];
                    } else {
                        out.scalar = get_register_value(m_dbg.get_target(), r);
                    }
                    return out;
                }
                if (peek().kind == token_kind::ident) {
                    const std::string name = take().text;
                    load_vars();
                    for (const auto &var : m_vars) {
                        if (var.name == name)
                            return variable_value(var);
                    }
                    expr_value out;
                    if (global_value(name, out))
                        return out;
                    m_error = "no symbol '" + name + "' in the current frame";
                    return {};
                }
                if (accept("(")) {
                    --m_pos;
                    expr_value cast;
                    if (try_cast(cast))
                        return cast;
                    expect("(");
                    auto value = parse_logical();
                    if (!expect(")"))
                        return {};
                    return value;
                }
                m_error = "expected an expression";
                return {};
            }

            bool try_cast(expr_value &out) {
                const auto saved = m_pos;
                if (!accept("("))
                    return false;
                std::vector<std::string> words;
                if (peek_ident("struct") || peek_ident("union") || peek_ident("enum")) {
                    words.push_back(take().text);
                    if (peek().kind != token_kind::ident) {
                        m_pos = saved;
                        return false;
                    }
                    words.push_back(take().text);
                } else {
                    while (peek().kind == token_kind::ident && is_type_word(peek().text))
                        words.push_back(take().text);
                    if (words.empty() && peek().kind == token_kind::ident) {
                        // A typedef or a struct name used directly.
                        words.push_back(take().text);
                    }
                }
                int stars = 0;
                while (accept("*"))
                    ++stars;
                if (!accept(")")) {
                    m_pos = saved;
                    return false;
                }
                if (words.empty()) {
                    m_pos = saved;
                    return false;
                }
                std::string name;
                for (const auto &word : words) {
                    if (!name.empty())
                        name += " ";
                    name += word;
                }
                auto type = m_dbg.lookup_type(name);
                if (!type) {
                    m_pos = saved;
                    return false;
                }
                for (int i = 0; i < stars; ++i)
                    type = pointer_to(type);
                auto operand = parse_unary();
                if (!m_error.empty())
                    return false;
                out.type = type;
                out.scalar =
                    operand.lvalue && is_aggregate(operand.type) ? operand.address : operand.scalar;
                out.available = operand.available;
                return true;
            }

            expr_value parse_postfix(expr_value value) {
                while (m_error.empty()) {
                    if (accept(".")) {
                        if (peek().kind != token_kind::ident) {
                            m_error = "expected member name";
                            return {};
                        }
                        value = member(value, take().text, false);
                    } else if (accept("->")) {
                        if (peek().kind != token_kind::ident) {
                            m_error = "expected member name";
                            return {};
                        }
                        value = member(value, take().text, true);
                    } else if (accept("[")) {
                        auto index = parse_logical();
                        if (!expect("]"))
                            return {};
                        value = index_value(value, index);
                    } else {
                        break;
                    }
                }
                return value;
            }

            expr_value dereference(expr_value value) {
                value = decay(value);
                auto type = underlying(value.type);
                if (!type || type->type != type_info::kind::pointer) {
                    m_error = "cannot dereference a non-pointer";
                    return {};
                }
                expr_value out;
                out.type = type->target;
                out.address = value.scalar;
                out.lvalue = true;
                out.available = value.available;
                if (out.available && is_scalar(out.type) &&
                    !read_scalar(m_dbg, out.address, out.type, out.scalar))
                    out.available = false;
                return out;
            }

            expr_value member(expr_value value, const std::string &name, bool arrow) {
                if (arrow) {
                    value = dereference(value);
                    if (!m_error.empty())
                        return {};
                }
                auto type = underlying(value.type);
                if (!type || (type->type != type_info::kind::struct_type &&
                              type->type != type_info::kind::union_type)) {
                    m_error = "member access on a non-struct value";
                    return {};
                }
                type_member found;
                std::uint64_t member_offset = 0;
                if (find_member(type, name, 0, found, member_offset)) {
                    expr_value out;
                    out.type = found.type;
                    out.address = value.address + member_offset;
                    out.bit_size = found.bit_size;
                    out.bit_offset = found.bit_offset;
                    out.lvalue = true;
                    out.available = value.available;
                    if (out.available && out.bit_size > 0) {
                        if (!read_bitfield(m_dbg, out.address, out.bit_offset, out.bit_size,
                                           out.type, out.scalar))
                            out.available = false;
                    } else if (out.available && is_scalar(out.type) &&
                               !read_scalar(m_dbg, out.address, out.type, out.scalar)) {
                        out.available = false;
                    }
                    return out;
                }
                m_error = "no member named '" + name + "'";
                return {};
            }

            expr_value index_value(expr_value value, const expr_value &index) {
                auto type = underlying(value.type);
                type_ptr element;
                std::uint64_t base = 0;
                if (type && type->type == type_info::kind::pointer) {
                    element = type->target;
                    base = value.scalar;
                } else if (type && type->type == type_info::kind::array) {
                    element = type->target;
                    base = value.address;
                } else {
                    m_error = "subscript on a non-array value";
                    return {};
                }
                if (!index.available) {
                    m_error = "array index is unavailable";
                    return {};
                }
                expr_value out;
                out.type = element;
                out.address = base + index.scalar * type_size(element);
                out.lvalue = true;
                out.available = value.available;
                if (out.available && is_scalar(out.type) &&
                    !read_scalar(m_dbg, out.address, out.type, out.scalar))
                    out.available = false;
                return out;
            }
        };

        std::string scalar_string(std::uint64_t value, type_ptr type, char format) {
            std::ostringstream os;
            auto base = underlying(type);
            const bool pointer = base && base->type == type_info::kind::pointer;
            const bool is_signed = base && base->is_signed;
            if (format == 'c') {
                if (value >= 32 && value < 127)
                    os << '\'' << static_cast<char>(value) << '\'';
                else
                    os << "0x" << std::hex << value;
                return os.str();
            }
            if (format == 'x') {
                os << "0x" << std::hex << value;
                return os.str();
            }
            if (format == 'd') {
                os << (is_signed ? static_cast<std::int64_t>(value)
                                 : static_cast<std::uint64_t>(value));
                return os.str();
            }
            if (format == 'u') {
                os << value;
                return os.str();
            }
            if (pointer) {
                os << "0x" << std::hex << value;
                return os.str();
            }
            if (is_signed)
                os << static_cast<std::int64_t>(value);
            else
                os << value;
            return os.str();
        }

        void print_value(debugger &dbg, const expr_value &value, char format, int depth);

        void print_members(debugger &dbg, const expr_value &value, char format, int depth) {
            auto type = underlying(value.type);
            if (!type || !value.address)
                return;
            std::cout << "{";
            bool first = true;
            std::size_t shown = 0;
            for (const auto &member : type->members) {
                if (shown++ >= 16)
                    break;
                if (!first)
                    std::cout << ", ";
                first = false;
                if (!member.name.empty())
                    std::cout << member.name << " = ";
                expr_value child;
                child.type = member.type;
                child.address = value.address + member.offset;
                child.bit_size = member.bit_size;
                child.bit_offset = member.bit_offset;
                child.lvalue = true;
                child.available = true;
                if (child.bit_size > 0) {
                    if (!read_bitfield(dbg, child.address, child.bit_offset, child.bit_size,
                                       member.type, child.scalar))
                        child.available = false;
                } else if (is_scalar(member.type) &&
                           !read_scalar(dbg, child.address, member.type, child.scalar)) {
                    child.available = false;
                }
                print_value(dbg, child, format, depth + 1);
            }
            std::cout << "}";
        }

        void print_array(debugger &dbg, const expr_value &value, char format, int depth) {
            auto type = underlying(value.type);
            if (!type || !value.address)
                return;
            std::cout << "{";
            const auto count = std::min<std::uint64_t>(type->count, 16);
            for (std::uint64_t i = 0; i < count; ++i) {
                if (i)
                    std::cout << ", ";
                expr_value child;
                child.type = type->target;
                child.address = value.address + i * type_size(type->target);
                child.lvalue = true;
                child.available = true;
                if (is_scalar(child.type) &&
                    !read_scalar(dbg, child.address, child.type, child.scalar))
                    child.available = false;
                print_value(dbg, child, format, depth + 1);
            }
            if (type->count > count)
                std::cout << ", ...";
            std::cout << "}";
        }

        void print_value(debugger &dbg, const expr_value &value, char format, int depth) {
            if (!value.available) {
                std::cout << "<unavailable>";
                return;
            }
            if (format == 0 && value.register_value)
                format = 'x';
            auto type = underlying(value.type);
            if (!type) {
                std::cout << "<type unavailable>";
                return;
            }
            if (type->type == type_info::kind::pointer) {
                if (format == 's' && is_char(type->target)) {
                    std::cout << '"' << read_cstring(dbg, value.scalar) << '"';
                    return;
                }
                std::cout << scalar_string(value.scalar, type, format == 0 ? 'x' : format);
                return;
            }
            if (type->type == type_info::kind::struct_type ||
                type->type == type_info::kind::union_type) {
                if (depth > 4) {
                    std::cout << "...";
                    return;
                }
                print_members(dbg, value, format, depth);
                return;
            }
            if (type->type == type_info::kind::array) {
                if (format == 's' && is_char(type->target) && value.address) {
                    std::cout << '"' << read_cstring(dbg, value.address) << '"';
                    return;
                }
                if (depth > 4) {
                    std::cout << "...";
                    return;
                }
                print_array(dbg, value, format, depth);
                return;
            }
            std::cout << scalar_string(value.scalar, value.type, format);
        }

        void print_members_decl(const type_ptr &type, int indent) {
            if (!type || indent > 32)
                return;
            for (const auto &member : type->members) {
                auto sub = underlying(member.type);
                if (member.name.empty() && sub &&
                    (sub->type == type_info::kind::struct_type ||
                     sub->type == type_info::kind::union_type)) {
                    std::cout << std::string(static_cast<std::size_t>(indent), ' ')
                              << (sub->type == type_info::kind::union_type ? "union" : "struct")
                              << " {\n";
                    print_members_decl(sub, indent + 4);
                    std::cout << std::string(static_cast<std::size_t>(indent), ' ') << "};\n";
                    continue;
                }
                std::cout << std::string(static_cast<std::size_t>(indent), ' ')
                          << (member.type ? member.type->name : std::string("<type unavailable>"))
                          << " " << member.name;
                if (member.bit_size > 0)
                    std::cout << " : " << member.bit_size;
                std::cout << ";\n";
            }
        }
    } // namespace

    bool evaluate_expression(debugger &dbg, const std::string &text, expr_value &out,
                             std::string &error) {
        parser p{dbg, text};
        return p.run(out, error);
    }

    bool assign_expression(debugger &dbg, const std::string &text, std::string &error) {
        int depth = 0;
        std::size_t equal = std::string::npos;
        for (std::size_t i = 0; i < text.size(); ++i) {
            const char c = text[i];
            if (c == '(' || c == '[')
                ++depth;
            else if (c == ')' || c == ']')
                --depth;
            else if (c == '=' && depth == 0) {
                const bool compare = (i + 1 < text.size() && text[i + 1] == '=') ||
                                     (i > 0 && (text[i - 1] == '=' || text[i - 1] == '!' ||
                                                text[i - 1] == '<' || text[i - 1] == '>'));
                if (!compare) {
                    equal = i;
                    break;
                }
            }
        }
        if (equal == std::string::npos) {
            error = "usage: set <lvalue> = <expression>";
            return false;
        }
        expr_value lhs, rhs;
        if (!evaluate_expression(dbg, text.substr(0, equal), lhs, error) ||
            !evaluate_expression(dbg, text.substr(equal + 1), rhs, error))
            return false;
        if (!lhs.lvalue || !rhs.available) {
            error = "left side is not an assignable location";
            return false;
        }
        if (lhs.register_value) {
            if (!dbg.get_target().write_register(lhs.register_id, rhs.scalar)) {
                error = "cannot write register";
                return false;
            }
        } else if (lhs.bit_size > 0) {
            if (!write_bitfield(dbg, lhs.address, lhs.bit_offset, lhs.bit_size, rhs.scalar)) {
                error = "cannot write target memory";
                return false;
            }
        } else {
            const auto size = type_size(lhs.type);
            if (size == 0 || size > sizeof(rhs.scalar)) {
                error = "assignment to aggregate or oversized value is not supported";
                return false;
            }
            if (!lhs.address || !dbg.get_target().write_memory(lhs.address, &rhs.scalar, size)) {
                error = "cannot write target memory";
                return false;
            }
        }
        dbg.invalidate_frames();
        return true;
    }

    void print_expression(debugger &dbg, const std::string &text, char format) {
        expr_value value;
        std::string error;
        if (!evaluate_expression(dbg, text, value, error)) {
            std::cerr << "error: " << error << "\n";
            return;
        }
        print_value(dbg, value, format, 0);
        std::cout << "\n";
    }

    void print_type_expression(debugger &dbg, const std::string &text) {
        expr_value value;
        std::string error;
        type_ptr type;
        if (evaluate_expression(dbg, text, value, error))
            type = value.type;
        else
            type = dbg.lookup_type(text);
        if (!type) {
            std::cerr << "error: unknown type or expression '" << text << "'\n";
            return;
        }
        std::cout << type->name;
        auto base = underlying(type);
        if (base && (base->type == type_info::kind::struct_type ||
                     base->type == type_info::kind::union_type)) {
            std::cout << " {\n";
            print_members_decl(base, 4);
            std::cout << "}";
        }
        std::cout << "\n";
    }
    bool variable_is_aggregate(const debug_variable &variable) {
        auto type = underlying(variable.type);
        return type &&
               (type->type == type_info::kind::struct_type ||
                type->type == type_info::kind::union_type || type->type == type_info::kind::array);
    }

    void print_debug_variable_value(debugger &dbg, const debug_variable &variable) {
        expr_value value;
        value.type = variable.type;
        if (!value.type) {
            value.type = dbg.lookup_type("unsigned long");
            if (!value.type) {
                value.type = std::make_shared<type_info>();
                value.type->name = "unsigned long";
                value.type->size = 8;
            }
        }
        switch (variable.kind) {
        case debug_variable::location::memory:
            value.address = variable.address;
            value.lvalue = true;
            value.available = true;
            if (is_scalar(value.type))
                value.available = read_scalar(dbg, value.address, value.type, value.scalar);
            break;
        case debug_variable::location::reg:
            value.register_value = true;
            value.lvalue = true;
            value.available = true;
            for (const auto &descriptor : g_register_descriptors) {
                if (descriptor.dwarf_r == static_cast<int>(variable.regnum)) {
                    value.register_id = descriptor.r;
                    break;
                }
            }
            value.scalar = get_register_value(dbg.get_target(), value.register_id);
            break;
        case debug_variable::location::immediate:
            value.scalar = variable.value;
            value.available = true;
            break;
        case debug_variable::location::unavailable:
            value.available = false;
            break;
        }
        print_value(dbg, value, 0, 0);
    }

} // namespace scdbg
