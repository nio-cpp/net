#include <algorithm>
#include <array>
#include <cstring>

#include <nio/core/log.hpp>
#include <nio/io/transport.hpp>
#include <nio/ws/utils/io.hpp>

namespace nio::ws
{

io::task<std::expected<frame_view, io::errc>> read_frame(
    io::io_transport& transport, io::recv_buffer& recv, std::vector<std::byte>& out,
    std::size_t max_payload)
{
    constexpr std::size_t read_chunk = 8192;

    for (;;) {
        std::span<std::byte> received = recv.data();
        if (received.size() >= 2) {
            std::size_t consumed = 0;
            frame_view frame;
            errc ec = ok;
            decode_frame_inplace(received, consumed, frame, ec, max_payload);

            if (ec == ok) {
                out.assign(frame.data.begin(), frame.data.end());
                recv.consume(consumed + frame.data.size());
                co_return frame_view { .opcode = frame.opcode, .data = std::span(out) };
            }

            if (ec == frame_too_large) {
                NIO_LOG_DEBUG("[ws] frame is over the limit of {} bytes", max_payload);
                co_return std::unexpected(io::errc::connection_broken);
            }
            if (ec != incomplete_header && ec != incomplete_extended_size && ec != incomplete_mask && ec != incomplete_data) {
                co_return std::unexpected(io::errc::connection_broken);
            }
        }

        io::errc io_ec = io::errc::ok;
        std::size_t n = co_await transport.async_read_some(recv.prepare(read_chunk), io_ec);
        if (io_ec != io::errc::ok)
            co_return std::unexpected(io_ec);
        recv.commit(n);
    }
}

io::task<io::errc> write_frame(
    io::io_transport& transport, opcode_e opcode, std::span<const std::byte> data, uint32_t mask)
{
    frame_view fv {
        .opcode = opcode,
        .data = std::span<std::byte>(const_cast<std::byte*>(data.data()), data.size()),
    };

    std::vector<std::byte> buf(frame_sizeof(fv, mask) + fv.data.size());
    std::size_t encoded = 0;
    errc enc_ec = ok;
    encode_frame_inplace(buf, encoded, fv, mask, enc_ec);

    if (enc_ec != ok)
        co_return io::errc::connection_broken;

    io::errc io_ec = io::errc::ok;
    (void) co_await transport.async_write(std::span(buf.data(), encoded), io_ec);
    co_return io_ec;
}

}
