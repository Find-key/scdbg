#ifndef SCDBG_CLI_HPP
#define SCDBG_CLI_HPP

#include <string>
#include <sys/types.h>
#include <vector>

namespace scdbg {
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
    //   scdbg [options] PROGRAM [ARGS...]
    //   scdbg [options] --args PROGRAM [ARGS...]
    //   scdbg [options] -- PROGRAM [ARGS...]
    //   scdbg [options] --attach PID
    //   -ex/--command CMD（可重复）、--batch、--help、--version
    cli_options parse_cli(int argc, char *argv[]);

    std::string usage_text();
} // namespace scdbg

#endif
