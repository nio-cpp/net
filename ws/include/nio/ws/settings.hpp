#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include <nio/io/errc.hpp>
#include <nio/io/timeout.hpp>
#include <nio/ws/consts.hpp>

namespace nio::ws
{

/*
Past any of these timeouts the connection fails with io::errc::connection_broken; io::errc::timeout comes only from
the cancel_scope of the caller, and the connection goes on
*/
struct connection_settings_t
{
    // Keepalive: a ping is sent if no frame arrives for `idle`; if nothing arrives for another `pong` after it,
    // the connection fails. `pong` also bounds the wait for the peer's close
    io::timeout_t idle { std::chrono::seconds(30) };
    io::timeout_t pong { std::chrono::seconds(10) };
    // One transport write: a frame or a batch of write_with()
    io::timeout_t write { std::chrono::seconds(10) };

    // Received frames the consumer has not read yet, with the overhead of each; past it the transport is not read
    std::size_t max_pending_bytes = 1024 * 1024;
    // A bigger received frame fails the connection with io::errc::connection_broken
    std::size_t max_frame_bytes = 64 * 1024 * 1024;
    // Pongs owed to a peer that does not read our data; past it the connection fails with io::errc::connection_broken
    std::size_t max_queued_pongs = 16;
};

// NOTE: the upgrade has no timeout of its own, bound connect() with a cancel_scope
struct client_settings_t
{
    connection_settings_t connection {};

    // Masks every frame of the client, unless write() is given another one
    uint32_t mask = consts::default_mask;

    // Empty: not sent. `subprotocol` is Sec-WebSocket-Protocol
    // NOTE: the subprotocol of the reply is not checked
    std::string subprotocol {};
    std::string origin {};

    // Extra headers of the upgrade request: { { "Authorization", "Bearer ..." } }
    // NOTE: the headers of the upgrade itself (Host, Upgrade, Sec-WebSocket-*, ...) can't be replaced
    std::vector<std::pair<std::string, std::string>> headers {};
};

// `router` serves connections in the background with no caller's cancel_scope, so `handshake` bounds their upgrade
struct server_settings_t
{
    connection_settings_t connection {};

    // For the request and the reply to it. Past it the connection fails with io::errc::connection_broken
    io::timeout_t handshake { std::chrono::seconds(10) };
};

namespace impl
{
    inline io::errc own_timeout_errc(io::errc ec, io::deadline_t own) noexcept
    {
        if (ec == io::errc::timeout && own.is_expired())
            return io::errc::connection_broken;
        return ec;
    }
}

}
