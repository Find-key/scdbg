#include "utils.hpp"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <sstream>

namespace minidbg {
    std::vector<std::string> split(const std::string &s, char delimiter) {
        std::vector<std::string> out{};
        std::stringstream ss{s};
        std::string item;

        while (std::getline(ss, item, delimiter)) {
            if (!item.empty()) {
                out.push_back(item);
            }
        }

        return out;
    }

    std::vector<std::string> split_ws(const std::string &s) {
        std::vector<std::string> out{};
        std::istringstream ss{s};
        std::string item;
        while (ss >> item) {
            out.push_back(item);
        }
        return out;
    }

    std::string trim(const std::string &s) {
        const char *ws = " \t\r\n\v\f";
        auto begin = s.find_first_not_of(ws);
        if (begin == std::string::npos) {
            return "";
        }
        auto end = s.find_last_not_of(ws);
        return s.substr(begin, end - begin + 1);
    }

    bool is_prefix(const std::string &s, const std::string &of) {
        if (s.size() > of.size())
            return false;
        return std::equal(s.begin(), s.end(), of.begin());
    }

    bool is_suffix(const std::string &s, const std::string &of) {
        if (s.size() > of.size())
            return false;
        auto diff = of.size() - s.size();
        return std::equal(s.begin(), s.end(), of.begin() + diff);
    }

    bool parse_u64(const std::string &s, std::uint64_t &out) {
        if (s.empty() || s[0] == '-') {
            return false;
        }

        int base = 10;
        const char *p = s.c_str();
        if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
            base = 16;
            p += 2;
        }

        errno = 0;
        char *end = nullptr;
        unsigned long long value = std::strtoull(p, &end, base);
        if (errno == ERANGE || end == p || end == nullptr || *end != '\0') {
            return false;
        }

        out = static_cast<std::uint64_t>(value);
        return true;
    }

    bool parse_int(const std::string &s, int &out) {
        if (s.empty()) {
            return false;
        }

        errno = 0;
        char *end = nullptr;
        long value = std::strtol(s.c_str(), &end, 10);
        if (errno == ERANGE || end == s.c_str() || end == nullptr || *end != '\0') {
            return false;
        }
        if (value < INT_MIN || value > INT_MAX) {
            return false;
        }

        out = static_cast<int>(value);
        return true;
    }
} // namespace minidbg
