#include "disasm.hpp"

#include <iomanip>
#include <sstream>

#ifdef MINIDBG_HAVE_CAPSTONE
#include <capstone/capstone.h>
#endif

namespace minidbg {
    namespace {
#ifdef MINIDBG_HAVE_CAPSTONE
        std::string format_bytes(const std::uint8_t *bytes, std::size_t size) {
            std::ostringstream os;
            for (std::size_t i = 0; i < size; ++i) {
                os << std::hex << std::setw(2) << std::setfill('0')
                   << static_cast<unsigned>(bytes[i]) << (i + 1 == size ? "" : " ");
            }
            return os.str();
        }
#endif
    } // namespace

    bool disassembler_available() {
#ifdef MINIDBG_HAVE_CAPSTONE
        return true;
#else
        return false;
#endif
    }

    std::string disassembler_backend() {
#ifdef MINIDBG_HAVE_CAPSTONE
        std::ostringstream os;
        os << "capstone " << CS_API_MAJOR << "." << CS_API_MINOR;
        return os.str();
#else
        return "none";
#endif
    }

    std::vector<disasm_instruction> disassemble(std::uint64_t address,
                                                const std::uint8_t *code, std::size_t length,
                                                std::size_t max_instructions) {
        std::vector<disasm_instruction> result;
#ifdef MINIDBG_HAVE_CAPSTONE
        if (code == nullptr || length == 0 || max_instructions == 0) {
            return result;
        }

        csh handle = 0;
        if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
            return result;
        }
        cs_option(handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL);

        cs_insn *instructions = nullptr;
        const std::size_t count =
            cs_disasm(handle, code, length, address, max_instructions, &instructions);

        for (std::size_t i = 0; i < count; ++i) {
            disasm_instruction instruction;
            instruction.address = instructions[i].address;
            instruction.size = instructions[i].size;
            instruction.bytes = format_bytes(instructions[i].bytes, instructions[i].size);
            instruction.text = std::string(instructions[i].mnemonic);
            if (instructions[i].op_str[0] != '\0') {
                instruction.text += " ";
                instruction.text += instructions[i].op_str;
            }
            result.push_back(instruction);
        }

        if (instructions != nullptr) {
            cs_free(instructions, count);
        }
        cs_close(&handle);
#else
        (void)address;
        (void)code;
        (void)length;
        (void)max_instructions;
#endif
        return result;
    }
} // namespace minidbg
