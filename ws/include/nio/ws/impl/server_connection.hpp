#pragma once

#include <expected>
#include <string_view>
#include <vector>

#include <nio/core/memory/intrusive_ptr.hpp>
#include <nio/io/errc.hpp>
#include <nio/io/gate.hpp>
#include <nio/io/tasks.hpp>
#include <nio/io/transport.hpp>
#include <nio/ws/impl/connection.hpp>
#include <nio/ws/settings.hpp>

namespace nio::ws
{

struct server_connection_impl : connection_core
{
    // `ws_key` is the raw Sec-WebSocket-Key; sends 101. `gate` is held while the impl lives
    static io::task<std::expected<core::intrusive_ptr<server_connection_impl>, io::errc>> create(
        io::io_transport transport, std::string_view ws_key, std::vector<std::byte> leftover, connection_settings_t settings, io::gate::holder gate = {});

    // RFC 6455 5.1: https://www.rfc-editor.org/rfc/rfc6455#section-5.1
    // a server must not mask its frames
    server_connection_impl(io::io_transport transport, std::vector<std::byte> recv_buf, connection_settings_t settings, io::gate::holder gate = {})
        : connection_core(std::move(transport), std::move(recv_buf), 0, settings)
        , gate_(std::move(gate))
    {
    }

    io::task<io::errc> write(opcode_e opcode, std::span<const std::byte> data)
    {
        return connection_core::write(opcode, data, 0);
    }

    io::task<io::errc> write_with(frame_filler_cref fill)
    {
        return connection_core::write_with(fill, 0);
    }

    using connection_core::start;

private:
    io::gate::holder gate_;
};

using server_connection_impl_ptr = core::intrusive_ptr<server_connection_impl>;

}
