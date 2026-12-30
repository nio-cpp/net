#pragma once

#include <cstdint>
#include <expected>
#include <span>
#include <vector>

#include <nio/io/errc.hpp>
#include <nio/io/recv_buffer.hpp>
#include <nio/io/socket.hpp>
#include <nio/io/tasks.hpp>
#include <nio/io/transport.hpp>
#include <nio/ws/utils/frame.hpp>

namespace nio::ws
{

// `recv` keeps the bytes after the frame for the next call; `frame_view.data` points into `out`.
// A frame over `max_payload` fails with connection_broken once its header is read
io::task<std::expected<frame_view, io::errc>> read_frame(
    io::io_transport& transport, io::recv_buffer& recv, std::vector<std::byte>& out,
    std::size_t max_payload);

/*
RFC 6455 5.3: https://www.rfc-editor.org/rfc/rfc6455#section-5.3
a client masks every frame with an unpredictable key.

RFC 6455 5.1: https://www.rfc-editor.org/rfc/rfc6455#section-5.1
a server must not mask its frames, so `mask` is 0.
*/
io::task<io::errc> write_frame(
    io::io_transport& transport, opcode_e opcode, std::span<const std::byte> data, uint32_t mask = 0);

}
