#ifndef MINIDBG_COMMAND_HPP
#define MINIDBG_COMMAND_HPP

#include <iosfwd>
#include <string>
#include <vector>

namespace minidbg {
    struct command_spec {
        std::string name;
        std::vector<std::string> aliases;
        std::string usage;
        std::string summary;
        std::vector<std::string> subcommands;
        bool allow_exited{false};
        bool completes_symbols{false};
    };

    class command_registry {
    public:
        void add(command_spec spec);

        // Exact name, exact alias, or unique prefix of a command name.
        const command_spec *find(const std::string &token) const;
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
} // namespace minidbg

#endif
