#pragma once

#define program_options_file "options.def"

#include <nio/core/cli.hpp>
#include <nio/core/log.hpp>
#include <nio/io/executor.hpp>

#include "clinok/cli_interface.hpp"

using Config = cli::options;

// daemon_main(cfg) returns the exit code of the program
#define MAIN                                                     \
    int main(int argc, char** argv)                              \
    {                                                            \
        using namespace nio;                                     \
                                                                 \
        try {                                                    \
            Config cfg = cli::parse_or_exit(argc, argv);         \
            nio::core::log::set_log_level(cfg.log_level);        \
            nio::core::log::set_direct_sink_fn(cfg.log_output);  \
            return daemon_main(cfg);                             \
        } catch (std::exception & exc) {                         \
            NIO_LOG_ERROR("Failed daemon_main: {}", exc.what()); \
            return -1;                                           \
        }                                                        \
    }
