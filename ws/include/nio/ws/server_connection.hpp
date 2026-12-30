#pragma once

#include <span>
#include <string_view>
#include <vector>

#include <nio/io/executor.hpp>
#include <nio/io/tasks.hpp>
#include <nio/ws/basic_server_connection.hpp>
#include <nio/ws/utils/batch.hpp>
#include <nio/ws/utils/frame.hpp>

namespace nio::ws
{

struct router;

/*
Throwing variant of `basic_server_connection`: a failure is `ws::error`, a close by the peer too (`ec` is
io::errc::connection_closed). close() does not throw.
*/
struct server_connection
{
    // after handshake ONLY
    explicit server_connection(basic_server_connection c)
        : conn_(std::move(c))
    {
    }

    io::task<frame_view> read(std::vector<std::byte>& buf);

    io::task<void> write(opcode_e opcode, std::span<const std::byte> data);
    io::task<void> write(opcode_e opcode, std::string_view data);

    io::task<void> write_with(frame_filler_cref fill);

    io::task<void> close() { return conn_.close(); }

    bool is_closed() const noexcept;

    basic_server_connection get_basic_connection();

private:
    basic_server_connection conn_;
};

}
