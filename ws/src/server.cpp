#include "nio/ws/server.hpp"

#include <nio/core/log.hpp>
#include <nio/io/acceptor.hpp>

#include "nio/io/plain_transport.hpp"
#include "nio/ws/error.hpp"

namespace nio::ws
{

io::task<void> server_loop(io::executor& executor, std::string host, uint16_t port, router r)
{
    NIO_LOG_DEBUG("[server] starting on {}:{}", host, port);
    io::acceptor acceptor(executor, io::tcp, std::move(host), port);
    if (acceptor.closed())
        throw ws::error("Failed to listen on port {}", port);

    NIO_LOG_DEBUG("[server] listening");
    int conn_id = 0;
    for (;;) {
        io::socket socket;
        io::errc ec = io::errc::ok;
        co_await acceptor.accept(socket, ec);
        NIO_LOG_DEBUG("[server] accept: conn_id={}, ec={}", conn_id, ec);
        if (ec == io::errc::stopping_executor || ec == io::errc::cancelled || ec == io::errc::connection_closed)
            co_return;
        if (ec != io::errc::ok)
            throw ws::error("accept failed on port {}: {}", port, ec);

        auto transport = io::make_plain_transport(executor, std::move(socket));
        [](router r, io::io_transport transport, int id) -> io::cancellable_bg_task {
            NIO_LOG_DEBUG("[server] handling connection {}", id);
            co_await r.handle(std::move(transport));
            NIO_LOG_DEBUG("[server] connection {} done", id);
        }(r, std::move(transport), conn_id++);
    }
}

}
