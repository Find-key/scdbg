#ifndef MINIDBG_CLI_HPP
#define MINIDBG_CLI_HPP

#include <string>
#include <sys/types.h>
#include <vector>

namespace minidbg {
    struct cli_options {
        std::string program;
        std::vector<std::string> program_args;
        std::vector<std::string> commands;
        pid_t attach_pid{-1};
        bool batch{false};
        bool help{false};
        bool version{false};
        bool ok{true};
        std::string error;
    };

    // 解析命令行。支持：
    //   minidbg [options] PROGRAM [ARGS...]
    //   minidbg [options] --args PROGRAM [ARGS...]
    //   minidbg [options] -- PROGRAM [ARGS...]
    //   minidbg [options] --attach PID
    //   -ex/--command CMD（可重复）、--batch、--help、--version
    cli_options parse_cli(int argc, char *argv[]);

    std::string usage_text();
} // namespace minidbg

#endif
