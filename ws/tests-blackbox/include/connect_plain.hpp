#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include "nio/io/plain_transport.hpp"
#include "nio/io/socket.hpp"
#include "nio/ws/client.hpp"
#include "nio/ws/error.hpp"

namespace nio
{

// `host` is an IPv4 address; the mask is random
inline io::task<ws::client> connect_plain(io::executor& executor, std::string_view host, uint16_t port, std::string_view path = "/", ws::client_settings_t settings = {})
{
    io::errc ec {};
    auto socket = co_await io::socket::async_connect(io::tcp, executor, core::ipv4(std::string(host)), port, ec);
    if (ec != io::errc::ok)
        throw ws::error("TCP connect failed: {}", ec);

    settings.mask = ws::consts::generate_mask();
    auto result = co_await ws::basic_client::connect(io::make_plain_transport(executor, std::move(socket)), host, path, std::move(settings));
    if (!result)
        throw ws::error("Handshake failed: {}", result.error());
    co_return ws::client(std::move(*result));
}

}
