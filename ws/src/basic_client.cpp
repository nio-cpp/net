#include "nio/ws/basic_client.hpp"

namespace nio::ws
{

io::task<std::expected<basic_client, io::errc>> basic_client::connect(
    io::io_transport transport, std::string_view host, std::string_view path, client_settings_t settings)
{
    auto r = co_await basic_client_impl::connect(std::move(transport), host, path, std::move(settings));
    if (!r)
        co_return std::unexpected(r.error());
    co_return basic_client { std::move(*r) };
}

bool basic_client::is_closed() const noexcept
{
    return !impl_ || impl_->is_closed();
}

io::task<std::expected<frame_view, io::errc>> basic_client::read(std::vector<std::byte>& out)
{
    // not is_closed(): the frames received before the peer's close are still to be read
    if (!impl_) {
        co_return std::unexpected { io::errc::connection_closed };
    }
    co_return co_await impl_->read(out);
}

io::task<io::errc> basic_client::write(opcode_e opcode, std::span<const std::byte> data, std::optional<uint32_t> mask)
{
    if (is_closed()) {
        co_return { io::errc::connection_closed };
    }
    co_return co_await impl_->write(opcode, data, mask.value_or(impl_->control_mask()));
}

io::task<io::errc> basic_client::write_with(frame_filler_cref fill, std::optional<uint32_t> mask)
{
    if (is_closed()) {
        co_return { io::errc::connection_closed };
    }
    co_return co_await impl_->write_with(fill, mask.value_or(impl_->control_mask()));
}

io::task<void> basic_client::close()
{
    if (!impl_)
        return {};

    return impl_->close();
}

}
