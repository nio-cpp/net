#pragma once

#include <expected>
#include <string>
#include <vector>

#include <nio/core/log.hpp>
#include <nio/core/string/utils.hpp>
#include <nio/http/parse.hpp>
#include <nio/http/utils.hpp>
#include <nio/io/errc.hpp>
#include <nio/io/tasks.hpp>
#include <nio/io/transport.hpp>

namespace nio::ws::impl
{

struct parsed_upgrade
{
    std::string path;
    std::string ws_key;
    std::vector<std::byte> leftover;

    http::headers_t headers;
};

io::task<std::expected<parsed_upgrade, io::errc>> read_upgrade_request(io::io_transport& transport);

io::task<io::errc> send_101(io::io_transport& transport, std::string_view ws_key);
io::task<io::errc> send_404(io::io_transport& transport);

}
