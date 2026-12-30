#pragma once

#include <expected>
#include <optional>
#include <span>
#include <vector>

#include <nio/io/errc.hpp>
#include <nio/io/tasks.hpp>
#include <nio/io/transport.hpp>
#include <nio/ws/impl/client.hpp>
#include <nio/ws/settings.hpp>
#include <nio/ws/utils/frame.hpp>

namespace nio::ws
{

// Copies share one connection; dropping the last copy closes it in the background, after the writes queued before
struct basic_client
{
    // runs the TLS handshake of the connected `transport` unless it is done already
    static io::task<std::expected<basic_client, io::errc>> connect(io::io_transport transport, std::string_view host, std::string_view path = "/", client_settings_t settings = {});

    // after handshake ONLY
    explicit basic_client(basic_client_impl_ptr impl)
        : impl_(std::move(impl))
    {
    }

    bool is_closed() const noexcept;

    // `frame_view.data` points into `out`. `connection_closed` comes only after the frames received before the close
    // are read
    io::task<std::expected<frame_view, io::errc>> read(std::vector<std::byte>& out);

    /*
    `mask` defaults to `client_settings_t::mask`. When cancelled, the connection goes on: a queued frame is dropped, one
    being written goes out whole
    */
    io::task<io::errc> write(opcode_e opcode, std::span<const std::byte> data, std::optional<uint32_t> mask = std::nullopt);
    io::task<io::errc> write_with(frame_filler_cref fill, std::optional<uint32_t> mask = std::nullopt);

    // Returns once the connection is down: the peer has answered the close, `settings.connection.pong` has passed or it
    // failed. When the caller's scope ends first, the connection is dropped at once, without the peer's answer
    io::task<void> close();

private:
    basic_client_impl_ptr impl_;
};

}
