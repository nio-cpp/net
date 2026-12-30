#include <nio/core/encoding/sha1.hpp>
#include <nio/core/log.hpp>
#include <nio/http/parse.hpp>
#include <nio/http/serialize.hpp>
#include <nio/http/utils.hpp>
#include <nio/ws/impl/server_connection.hpp>

#include "nio/ws/impl/upgrade.hpp"

using namespace nio;

namespace nio::ws
{

io::task<std::expected<core::intrusive_ptr<server_connection_impl>, io::errc>> server_connection_impl::create(
    io::io_transport transport, std::string_view ws_key, std::vector<std::byte> leftover, connection_settings_t settings, io::gate::holder gate)
{
    NIO_LOG_DEBUG("[server_conn] create: leftover_bytes={}", leftover.size());
    auto io_ec = co_await impl::send_101(transport, ws_key);
    if (io_ec != io::errc::ok) {
        NIO_LOG_DEBUG("[server_conn] send_101 failed: {}", io_ec);
        co_return std::unexpected(io_ec);
    }
    NIO_LOG_DEBUG("[server_conn] send_101 ok, constructing impl");
    auto conn = core::make_intrusive<server_connection_impl>(core::add_ref,
        std::move(transport),
        std::move(leftover),
        settings,
        std::move(gate));
    conn->start();
    co_return conn;
}

}
