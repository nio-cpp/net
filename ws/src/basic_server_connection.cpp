#include "nio/ws/basic_server_connection.hpp"

#include "nio/ws/impl/server_connection.hpp"

namespace nio::ws
{

io::task<std::expected<basic_server_connection, io::errc>> basic_server_connection::accept(io::io_transport transport, server_settings_t settings)
{
    const io::deadline_t handshake = settings.handshake.to_deadline();
    auto parsed = co_await impl::read_upgrade_request(transport).with_deadline(handshake);
    if (!parsed)
        co_return std::unexpected(impl::own_timeout_errc(parsed.error(), handshake));
    auto r = co_await server_connection_impl::create(
        std::move(transport), parsed->ws_key, std::move(parsed->leftover), settings.connection)
                 .with_deadline(handshake);
    if (!r)
        co_return std::unexpected(impl::own_timeout_errc(r.error(), handshake));
    co_return basic_server_connection { std::move(*r) };
}

bool basic_server_connection::is_closed() const noexcept
{
    return !impl_ || impl_->is_closed();
}

io::task<std::expected<frame_view, io::errc>> basic_server_connection::read(std::vector<std::byte>& out)
{
    // not is_closed(): the frames received before the peer's close are still to be read
    if (!impl_)
        co_return std::unexpected(io::errc::connection_closed);
    co_return co_await impl_->read(out);
}

io::task<io::errc> basic_server_connection::write(opcode_e opcode, std::span<const std::byte> data)
{
    if (is_closed())
        co_return io::errc::connection_closed;
    co_return co_await impl_->write(opcode, data);
}

io::task<io::errc> basic_server_connection::write_with(frame_filler_cref fill)
{
    if (is_closed())
        co_return io::errc::connection_closed;
    co_return co_await impl_->write_with(fill);
}

io::task<void> basic_server_connection::close()
{
    if (!impl_)
        return {};
    return impl_->close();
}

}
