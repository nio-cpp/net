#include "nio/ws/router.hpp"

#include <nio/core/log.hpp>
#include <nio/core/memory/intrusive_ptr.hpp>

#include "nio/ws/error.hpp"
#include "nio/ws/impl/server_connection.hpp"
#include "nio/ws/impl/upgrade.hpp"

namespace nio::ws
{

void router_impl::add(std::string path, handler h)
{
    routes_.emplace(std::move(path), std::move(h));
}

io::task<void> router_impl::handle(io::io_transport transport)
{
    router_impl_ptr self = intrusive_from_this();
    io::gate::holder gate;
    if (gate_) {
        if (gate_->is_closed())
            co_return; // the server is stopping: the transport goes with this frame
        gate = gate_->hold();
    }

    NIO_LOG_DEBUG("[router] new connection, reading upgrade request");
    const io::deadline_t handshake = settings_.handshake.to_deadline();
    auto parsed = co_await impl::read_upgrade_request(transport).with_deadline(handshake);
    if (!parsed) {
        NIO_LOG_DEBUG("[router] read_upgrade_request failed: {}", impl::own_timeout_errc(parsed.error(), handshake));
        co_return;
    }

    NIO_LOG_DEBUG("[router] upgrade parsed, path={}", parsed->path);

    auto it = routes_.find(parsed->path);
    if (it == routes_.end()) {
        NIO_LOG_DEBUG("[router] path not found, sending 404");
        (void) co_await impl::send_404(transport).with_deadline(handshake);
        co_return;
    }

    NIO_LOG_DEBUG("[router] found route, creating server_connection");
    auto r = co_await server_connection_impl::create(
        std::move(transport), parsed->ws_key, std::move(parsed->leftover), settings_.connection, std::move(gate))
                 .with_deadline(handshake);
    if (!r) {
        NIO_LOG_DEBUG("[router] server_connection_impl::create failed: {}", impl::own_timeout_errc(r.error(), handshake));
        co_return;
    }

    NIO_LOG_DEBUG("[router] server_connection created, calling handler");
    // an exception of one handler must not take the server down
    try {
        co_await it->second(server_connection(basic_server_connection(std::move(*r))), std::move(parsed->path), std::move(parsed->headers));
        NIO_LOG_DEBUG("[router] handler done");
    } catch (const ws::error& exc) {
        // the peer has closed, or the server is stopping: the waits of the handler end with stopping_executor
        if (exc.ec == io::errc::connection_closed || exc.ec == io::errc::stopping_executor) {
            NIO_LOG_DEBUG("[router] handler ended: {}", exc.what());
        } else {
            NIO_LOG_ERROR("[router] handler threw: {}", exc.what());
        }
    } catch (std::exception& exc) {
        NIO_LOG_ERROR("[router] handler threw: {}", exc.what());
    } catch (...) {
        NIO_LOG_ERROR("[router] handler threw a non-std::exception");
    }
}

}
