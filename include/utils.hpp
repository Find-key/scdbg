#ifndef MINIDBG_UTILS_HPP
#define MINIDBG_UTILS_HPP

#include <cstdint>
#include <string>
#include <vector>

namespace minidbg {
    // 按分隔符分割字符串，忽略空片段。
    std::vector<std::string> split(const std::string &s, char delimiter);

    // 按任意空白（空格 / tab）分割，忽略空片段。
    std::vector<std::string> split_ws(const std::string &s);

    // 去掉首尾空白。
    std::string trim(const std::string &s);

    bool is_prefix(const std::string &s, const std::string &of);
    bool is_suffix(const std::string &s, const std::string &of);

    // 解析非负整数。支持十进制与 0x/0X 十六进制；拒绝负号、空串、尾随垃圾和溢出。
    bool parse_u64(const std::string &s, std::uint64_t &out);

    // 解析 int（允许负号），用于行号 / 计数等。
    bool parse_int(const std::string &s, int &out);
} // namespace minidbg

#endif
