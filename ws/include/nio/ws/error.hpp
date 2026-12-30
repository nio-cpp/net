#pragma once

#include <string_view>

#include <nio/core/error.hpp>
#include <nio/io/errc.hpp>

namespace nio::ws
{

/*
What ws throws. `ec` is why a read or a write of a connection failed (client, server_connection), with
io::errc::connection_closed for the close by the peer; io::errc::ok for the rest (setup, TLS settings)

    } catch (const ws::error& exc) {
        if (exc.ec != io::errc::connection_closed)
            throw;
    }
*/
struct error : core::error
{
    using core::error::error;

    io::errc ec = io::errc::ok;
};

[[noreturn]] inline void throw_io_error(std::string_view what, io::errc ec)
{
    ws::error exc("{} failed: {}", what, ec);
    exc.ec = ec;
    throw exc;
}

}
