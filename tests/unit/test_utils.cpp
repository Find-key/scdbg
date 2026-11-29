#include "cli.hpp"
#include "dwarf_util.hpp"
#include "utils.hpp"

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace {
    int failures = 0;

    void check(bool condition, const char *what) {
        if (!condition) {
            std::cerr << "FAIL: " << what << "\n";
            ++failures;
        }
    }

    minidbg::cli_options parse(std::vector<std::string> args) {
        std::vector<char *> argv;
        for (auto &arg : args) {
            argv.push_back(&arg[0]);
        }
        return minidbg::parse_cli(static_cast<int>(argv.size()), argv.data());
    }
} // namespace

int main() {
    using namespace minidbg;

    // split / trim / parse
    {
        const auto parts = split("a::b:", ':');
        check(parts.size() == 2 && parts[0] == "a" && parts[1] == "b", "split ignores empties");

        const auto words = split_ws(" \tbreak   main\t");
        check(words.size() == 2 && words[0] == "break" && words[1] == "main",
              "split_ws handles tabs and runs of spaces");

        check(trim("  x \r\n") == "x", "trim");
    }

    {
        std::uint64_t value = 0;
        check(parse_u64("0x10", value) && value == 16, "parse_u64 hex");
        check(parse_u64("16", value) && value == 16, "parse_u64 decimal");
        check(parse_u64("010", value) && value == 10, "parse_u64 does not treat leading 0 as octal");
        check(parse_u64("0", value) && value == 0, "parse_u64 zero");
        check(!parse_u64("0x", value), "parse_u64 rejects bare 0x");
        check(!parse_u64("", value), "parse_u64 rejects empty");
        check(!parse_u64("-1", value), "parse_u64 rejects negative");
        check(!parse_u64("12x", value), "parse_u64 rejects trailing junk");
        check(!parse_u64("18446744073709551616", value), "parse_u64 rejects overflow");
    }

    {
        int value = 0;
        check(parse_int("12", value) && value == 12, "parse_int positive");
        check(parse_int("-3", value) && value == -3, "parse_int negative");
        check(!parse_int("abc", value), "parse_int rejects junk");
        check(!parse_int("99999999999999999999", value), "parse_int rejects overflow");
    }

    // LEB128
    {
        const std::uint8_t uleb[] = {0xE5, 0x8E, 0x26};
        unsigned value = 0;
        check(read_uleb128(uleb, &value) == 3 && value == 624485, "ULEB128 624485");

        std::int64_t svalue = 0;
        const std::uint8_t s1[] = {0x7f};
        check(read_sleb128(s1, &svalue) == 1 && svalue == -1, "SLEB128 -1");

        const std::uint8_t s2[] = {0x40};
        check(read_sleb128(s2, &svalue) == 1 && svalue == -64, "SLEB128 -64");

        const std::uint8_t s3[] = {0xbf, 0x7f};
        check(read_sleb128(s3, &svalue) == 2 && svalue == -65, "SLEB128 -65");
    }

    // CLI
    {
        auto opts = parse({"mydbg", "prog"});
        check(opts.ok && opts.program == "prog" && opts.program_args.empty(),
              "cli: program only");

        opts = parse({"mydbg", "prog", "a", "b"});
        check(opts.ok && opts.program == "prog" && opts.program_args.size() == 2 &&
                  opts.program_args[0] == "a" && opts.program_args[1] == "b",
              "cli: program args");

        opts = parse({"mydbg", "--args", "prog", "a"});
        check(opts.ok && opts.program == "prog" && opts.program_args.size() == 1 &&
                  opts.program_args[0] == "a",
              "cli: --args");

        opts = parse({"mydbg", "--", "prog", "a"});
        check(opts.ok && opts.program == "prog" && opts.program_args.size() == 1,
              "cli: -- separator");

        opts = parse({"mydbg", "-ex", "c", "--batch", "prog"});
        check(opts.ok && opts.batch && opts.commands.size() == 1 && opts.commands[0] == "c" &&
                  opts.program == "prog",
              "cli: -ex + --batch");

        opts = parse({"mydbg", "--command=bt", "prog"});
        check(opts.ok && opts.commands.size() == 1 && opts.commands[0] == "bt",
              "cli: --command=");

        opts = parse({"mydbg", "prog", "-ex", "c"});
        check(opts.ok && opts.commands.empty() && opts.program_args.size() == 2 &&
                  opts.program_args[0] == "-ex",
              "cli: options after program go to target");

        opts = parse({"mydbg", "--attach", "1234"});
        check(opts.ok && opts.attach_pid == 1234 && opts.program.empty(), "cli: --attach");

        opts = parse({"mydbg", "-p", "1234"});
        check(opts.ok && opts.attach_pid == 1234, "cli: -p");

        opts = parse({"mydbg", "--attach=1234"});
        check(opts.ok && opts.attach_pid == 1234, "cli: --attach=");

        opts = parse({"mydbg", "--attach", "0"});
        check(!opts.ok, "cli: --attach rejects pid 0");

        opts = parse({"mydbg", "--attach", "abc"});
        check(!opts.ok, "cli: --attach rejects junk pid");

        opts = parse({"mydbg", "--attach", "1234", "prog"});
        check(!opts.ok, "cli: --attach and program are exclusive");

        opts = parse({"mydbg", "--help"});
        check(opts.ok && opts.help, "cli: help");

        opts = parse({"mydbg"});
        check(!opts.ok, "cli: missing program is an error");

        opts = parse({"mydbg", "--nope", "prog"});
        check(!opts.ok, "cli: unknown option is an error");

        opts = parse({"mydbg", "--args"});
        check(!opts.ok, "cli: --args without program is an error");

        check(!usage_text().empty(), "usage text");
    }

    if (failures != 0) {
        std::cerr << failures << " unit check(s) failed\n";
        return 1;
    }

    std::cout << "unit tests passed\n";
    return 0;
}
