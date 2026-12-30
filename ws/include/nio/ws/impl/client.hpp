#pragma once

#include <expected>
#include <string_view>
#include <vector>

#include <nio/core/memory/intrusive_ptr.hpp>
#include <nio/io/errc.hpp>
#include <nio/io/tasks.hpp>
#include <nio/io/transport.hpp>
#include <nio/ws/impl/connection.hpp>
#include <nio/ws/settings.hpp>

namespace nio::ws
{

struct basic_client_impl : connection_core
{
    static io::task<std::expected<core::intrusive_ptr<basic_client_impl>, io::errc>> connect(
        io::io_transport transport, std::string_view host, std::string_view path, client_settings_t settings);

    basic_client_impl(io::io_transport transport, std::vector<std::byte> recv_buf, const client_settings_t& settings)
        : connection_core(std::move(transport), std::move(recv_buf), settings.mask, settings.connection)
    {
    }

    using connection_core::start;
};

using basic_client_impl_ptr = core::intrusive_ptr<basic_client_impl>;

}
