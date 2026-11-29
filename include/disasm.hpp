#ifndef MINIDBG_DISASM_HPP
#define MINIDBG_DISASM_HPP

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace minidbg {
    struct disasm_instruction {
        std::uint64_t address{0};
        std::size_t size{0};
        std::string bytes;
        std::string text;
    };

    // 是否编译进了真正的反汇编后端。
    bool disassembler_available();
    std::string disassembler_backend();

    // 反汇编 code 处最多 max_instructions 条指令。
    // 未启用 Capstone 时返回空 vector，由调用方降级为原始字节。
    std::vector<disasm_instruction> disassemble(std::uint64_t address, const std::uint8_t *code,
                                                std::size_t length, std::size_t max_instructions);
} // namespace minidbg

#endif
