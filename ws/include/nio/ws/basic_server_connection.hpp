#pragma once

#include <expected>
#include <span>
#include <string_view>
#include <vector>

#include <nio/io/errc.hpp>
#include <nio/io/plain_transport.hpp>
#include <nio/io/tasks.hpp>
#include <nio/ws/impl/server_connection.hpp>
#include <nio/ws/impl/upgrade.hpp>
#include <nio/ws/settings.hpp>
#include <nio/ws/utils/batch.hpp>
#include <nio/ws/utils/frame.hpp>

namespace nio::ws
{

struct router_impl;

// Copies share one connection; dropping the last copy closes it in the background, after the writes queued before
struct basic_server_connection
{
    // `transport` has done its TLS handshake, if any; the upgrade is bounded by `settings.handshake`
    static io::task<std::expected<basic_server_connection, io::errc>> accept(io::io_transport transport, server_settings_t settings = {});

    // after accept ONLY
    explicit basic_server_connection(server_connection_impl_ptr impl)
        : impl_(std::move(impl))
    {
    }

    basic_server_connection() = default;

    bool is_closed() const noexcept;

    // `frame_view.data` points into `out`. `connection_closed` comes only after the frames received before the close
    // are read
    io::task<std::expected<frame_view, io::errc>> read(std::vector<std::byte>& out);
    // When cancelled, the connection goes on: a queued frame is dropped, one being written goes out whole
    io::task<io::errc> write(opcode_e opcode, std::span<const std::byte> data);

    io::task<io::errc> write_with(frame_filler_cref fill);

    // Returns once the connection is down: the peer has answered the close, `settings.connection.pong` has passed or it
    // failed. When the caller's scope ends first, the connection is dropped at once, without the peer's answer
    io::task<void> close();

private:
    server_connection_impl_ptr impl_;
};

}
