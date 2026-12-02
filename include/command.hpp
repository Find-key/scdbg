#ifndef SCDBG_COMMAND_HPP
#define SCDBG_COMMAND_HPP

#include <functional>
#include <iosfwd>
#include <string>
#include <vector>

namespace scdbg {
    class debugger;

    struct command_context {
        debugger &dbg;
        std::string raw_line;
        std::vector<std::string> args;
        std::string command;     // canonical command name
        std::string format_spec; // optional /<fmt> suffix for print or examine
    };

    using command_handler = std::function<bool(const command_context &)>;

    struct command_spec {
        command_spec() = default;
        command_spec(std::string name_in, std::vector<std::string> aliases_in,
                     std::string usage_in, std::string summary_in,
                     std::vector<std::string> subcommands_in = {},
                     bool allow_exited_in = false, bool completes_symbols_in = false,
                     command_handler handler_in = {})
            : name{std::move(name_in)}, aliases{std::move(aliases_in)},
              usage{std::move(usage_in)}, summary{std::move(summary_in)},
              subcommands{std::move(subcommands_in)}, allow_exited{allow_exited_in},
              completes_symbols{completes_symbols_in}, handler{std::move(handler_in)} {}

        std::string name;
        std::vector<std::string> aliases;
        std::string usage;
        std::string summary;
        std::vector<std::string> subcommands;
        bool allow_exited{false};
        bool completes_symbols{false};
        command_handler handler;
    };

    class command_registry {
    public:
        void add(command_spec spec);
        bool bind(const std::string &name, command_handler handler);
        bool all_bound() const;

        // Exact name, exact alias, or unique prefix of a command name.
        const command_spec *find(const std::string &token) const;
        // Resolve command token, including x/<fmt>, p/<fmt>, print/<fmt>, and b*0x... forms.
        const command_spec *resolve(const std::string &token,
                                    std::string *format_spec = nullptr) const;
        std::string resolve_name(const std::string &token) const;
        bool allowed_when_exited(const std::string &token) const;

        // Tab completion for commands, subcommands, and optional symbol candidates.
        std::vector<std::string> complete(
            const std::string &line,
            const std::vector<std::string> &symbols = {}) const;

        // Print summary of all commands, or detailed help for one command/alias.
        bool print_help(std::ostream &out, const std::string &topic = "") const;

        const std::vector<command_spec> &specs() const { return m_specs; }

    private:
        std::vector<command_spec> m_specs;
    };

    // Build the default registry covering every scdbg command.
    command_registry default_command_registry();
} // namespace scdbg

#endif
