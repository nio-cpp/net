#pragma once

#include <optional>

#include <nio/core/error.hpp>
#include <nio/io/tasks.hpp>
#include <nio/ws/basic_client.hpp>
#include <nio/ws/settings.hpp>

namespace nio::ws
{

/*
Throwing variant of `basic_client`: a failure is `ws::error`, a close by the peer too (`ec` is
io::errc::connection_closed). close() does not throw.
*/
struct client
{
    explicit client(basic_client c)
        : client_(std::move(c))
    {
    }

    io::task<frame_view> read(std::vector<std::byte>& buf);

    io::task<void> write(opcode_e opcode, std::span<const std::byte> data, std::optional<uint32_t> mask = std::nullopt);
    io::task<void> write(opcode_e opcode, std::string_view data, std::optional<uint32_t> mask = std::nullopt);
    io::task<void> write_with(frame_filler_cref fill, std::optional<uint32_t> mask = std::nullopt);

    io::task<void> close() { return client_.close(); }

    bool is_closed() const noexcept { return client_.is_closed(); }

private:
    basic_client client_;
};

}
