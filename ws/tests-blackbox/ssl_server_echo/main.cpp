#include <nio/core/log.hpp>
#include <nio/core/scope_exit.hpp>
#include <nio/io/acceptor.hpp>

#include "config.hpp"
#include "nio/tls/tls_transport.hpp"
#include "nio/ws/error.hpp"
#include "nio/ws/router.hpp"
#include "nio/ws/server_connection.hpp"
#include "tls_versions_arg.hpp"

namespace nio
{

io::task<void> echo_handler(ws::server_connection conn, std::string path, ws::router::headers_t headers)
{
    NIO_LOG_DEBUG("[echo] connected, path={}, headers={}", path, headers);
    std::vector<std::byte> buf;
    for (;;) {
        auto frame = co_await conn.read(buf);
        co_await conn.write(frame.opcode, std::span(buf));
    }
}

io::bg_task start_server(io::executor& executor, const Config& cfg, tls::tls_settings& tls)
{
    ws::router r;
    r.add("/echo", echo_handler);

    NIO_LOG_DEBUG("[ssl_server] starting on {}:{}", cfg.host, cfg.port);
    io::acceptor acceptor(executor, io::tcp, cfg.host, cfg.port);
    if (acceptor.closed())
        throw ws::error("Failed to listen on port {}", cfg.port);

    NIO_LOG_DEBUG("[ssl_server] listening");
    int conn_id = 0;
    for (;;) {
        io::socket socket;
        io::errc ec = io::errc::ok;
        co_await acceptor.accept(socket, ec);
        NIO_LOG_DEBUG("[ssl_server] accept: conn_id={}, ec={}", conn_id, ec);
        if (ec != io::errc::ok)
            co_return;

        [](io::executor& executor, ws::router r, tls::tls_settings& tls, io::socket socket, int id) -> io::cancellable_bg_task {
            NIO_LOG_DEBUG("[ssl_server] handling connection {}", id);
            auto transport = tls::make_tls_transport(executor, std::move(socket), tls, tls::tls_role::server);

            auto shaken = co_await transport.handshake();
            if (!shaken) {
                NIO_LOG_ERROR("[ssl_server] TLS handshake failed for conn {}: {} {}", id, shaken.error().ec, shaken.error().message);
                co_return;
            }
            NIO_LOG_DEBUG("[ssl_server] TLS handshake done for conn {}", id);

            co_await r.handle(std::move(transport));
            NIO_LOG_DEBUG("[ssl_server] connection {} done", id);
        }(executor, r, tls, std::move(socket), conn_id++);
    }
}

void daemon_main(Config cfg)
{
    // Before the executor: a rejected setting ends main() with an error, the server does not start
    tls::tls_settings tls(cfg.cert, cfg.key);
    tls.set_versions(parse_tls_versions(cfg.tls_versions));
    if (!cfg.groups.empty())
        tls.set_groups(cfg.groups);
    if (!cfg.ciphersuites.empty())
        tls.set_ciphersuites(cfg.ciphersuites);

    io::executor e;
    start_server(e, cfg, tls);
    e.run();
}

} // namespace nio

MAIN;
