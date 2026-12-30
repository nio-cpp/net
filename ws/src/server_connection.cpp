#include "nio/ws/server_connection.hpp"

#include "nio/ws/error.hpp"

namespace nio::ws
{

io::task<frame_view> server_connection::read(std::vector<std::byte>& buf)
{
    auto result = co_await conn_.read(buf);
    if (!result)
        throw_io_error("Read", result.error());
    co_return *result;
}

io::task<void> server_connection::write(opcode_e opcode, std::span<const std::byte> data)
{
    auto ec = co_await conn_.write(opcode, data);
    if (ec != io::errc::ok)
        throw_io_error("Write", ec);
}

io::task<void> server_connection::write(opcode_e opcode, std::string_view data)
{
    auto ec = co_await conn_.write(opcode, std::as_bytes(std::span { data.data(), data.size() }));
    if (ec != io::errc::ok)
        throw_io_error("Write", ec);
}

io::task<void> server_connection::write_with(frame_filler_cref fill)
{
    auto ec = co_await conn_.write_with(fill);
    if (ec != io::errc::ok)
        throw_io_error("Write", ec);
}

bool server_connection::is_closed() const noexcept
{
    return conn_.is_closed();
}

basic_server_connection server_connection::get_basic_connection()
{
    return conn_;
}

}
