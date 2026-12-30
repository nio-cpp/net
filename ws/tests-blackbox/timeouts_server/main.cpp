#include <cstdio>
#include <print>

#include "config.hpp"
#include "nio/io/acceptor.hpp"
#include "nio/ws/basic_server_connection.hpp"
#include "nio/ws/error.hpp"
#include "nio/ws/server.hpp"
#include "nio/ws/server_connection.hpp"
#include "nio/ws/settings.hpp"

namespace nio
{

io::task<void> echo_handler(ws::server_connection conn, std::string, ws::router::headers_t)
{
    std::vector<std::byte> buf;
    for (;;) {
        auto frame = co_await conn.read(buf);
        co_await conn.write(frame.opcode, std::span(buf));
    }
}

// One connection at a time; the tests read `ACCEPT: <errc>` of each
io::task<void> start_accepting(io::executor& executor, const Config& cfg, ws::server_settings_t settings)
{
    io::acceptor acceptor(executor, io::tcp, cfg.host, cfg.port);
    if (acceptor.closed())
        throw ws::error("Failed to listen on port {}", cfg.port);

    for (;;) {
        io::socket socket;
        io::errc ec = io::errc::ok;
        co_await acceptor.accept(socket, ec);
        if (ec != io::errc::ok)
            co_return;

        auto accept = ws::basic_server_connection::accept(io::make_plain_transport(executor, std::move(socket)), settings);
        auto result = cfg.accept_timeout.count() > 0 ? co_await std::move(accept).with_timeout(cfg.accept_timeout)
                                                     : co_await std::move(accept);
        std::println("ACCEPT: {}", result ? io::errc::ok : result.error());
        std::fflush(stdout);
    }
}

io::bg_task start_server(io::executor& executor, const Config& cfg)
{
    ws::server_settings_t settings;
    settings.connection.idle = cfg.idle;
    settings.connection.pong = cfg.infinite_pong ? io::timeout_t {} : io::timeout_t { cfg.pong };
    settings.handshake = cfg.handshake;

    if (cfg.accept) {
        co_await start_accepting(executor, cfg, settings);
        co_return;
    }

    ws::router r(settings);
    r.add("/ws", echo_handler);

    co_await ws::server_loop(executor, cfg.host, cfg.port, r);
}

void daemon_main(Config cfg)
{
    io::executor e;
    start_server(e, cfg);
    e.run();
}

} // namespace nio

MAIN;
