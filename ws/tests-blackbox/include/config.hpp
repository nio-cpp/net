// <> and not "": clang for MSVC looks for a quoted name next to every including header first and takes the
// options.def of this directory instead of the one of the program
#define program_options_file <options.def>

#include <nio/core/cli.hpp>
#include <nio/io/executor.hpp>

#include "clinok/cli_interface.hpp"

using Config = cli::options;

#define MAIN                                                     \
    int main(int argc, char** argv)                              \
    {                                                            \
        using namespace nio;                                     \
                                                                 \
        try {                                                    \
            Config cfg = cli::parse_or_exit(argc, argv);         \
            nio::core::log::set_log_level(cfg.log_level);        \
            nio::core::log::set_direct_sink_fn(cfg.log_output);  \
            daemon_main(cfg);                                    \
        } catch (std::exception & exc) {                         \
            NIO_LOG_ERROR("Failed daemon_main: {}", exc.what()); \
            return -1;                                           \
        }                                                        \
    }
