#include "nio/ws/client.hpp"

#include <optional>

#include "nio/ws/error.hpp"

namespace nio::ws
{

io::task<frame_view> client::read(std::vector<std::byte>& buf)
{
    auto result = co_await client_.read(buf);
    if (!result)
        throw_io_error("Read", result.error());
    co_return *result;
}

io::task<void> client::write(opcode_e opcode, std::span<const std::byte> data, std::optional<uint32_t> mask)
{
    auto ec = co_await client_.write(opcode, data, mask);
    if (ec != io::errc::ok)
        throw_io_error("Write", ec);
}

io::task<void> client::write(opcode_e opcode, std::string_view data, std::optional<uint32_t> mask)
{
    auto ec = co_await client_.write(opcode, std::as_bytes(std::span { data.data(), data.size() }), mask);
    if (ec != io::errc::ok)
        throw_io_error("Write", ec);
}

io::task<void> client::write_with(frame_filler_cref fill, std::optional<uint32_t> mask)
{
    auto ec = co_await client_.write_with(fill, mask);
    if (ec != io::errc::ok)
        throw_io_error("Write", ec);
}

}
