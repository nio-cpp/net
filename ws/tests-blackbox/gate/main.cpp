#include "config.hpp"
#include "nio/io/gate.hpp"
#include "nio/ws.hpp"

namespace nio
{

/*
Reads one frame and drops the connection: the router closes it in the background and holds the gate until it is gone.
The process exits only after that, so a connection that never goes down shows up as a test timeout.
*/
io::bg_task start_stopping_when_gone(io::executor& executor, io::gate& gate)
{
    co_await gate.close();
    NIO_LOG_INFO("gate closed, active={}", gate.active_count());
    executor.stop();
}

io::task<void> gate_handler(io::executor& executor, io::gate& gate, ws::server_connection conn)
{
    std::vector<std::byte> buf;
    (void) co_await conn.read(buf);
    start_stopping_when_gone(executor, gate);
}

// The caller's scope ends while the peer stays silent: close() must drop the connection, not wait for the peer or `pong`
io::task<void> cancelled_close_handler(io::executor& executor, io::gate& gate, ws::server_connection conn)
{
    std::vector<std::byte> buf;
    (void) co_await conn.read(buf);
    (void) co_await conn.close().with_timeout(std::chrono::milliseconds(200));
    start_stopping_when_gone(executor, gate);
}

io::bg_task start_server(io::executor& executor, io::gate& gate, const Config& cfg)
{
    ws::server_settings_t settings;
    settings.connection.pong = cfg.pong;

    ws::router r(settings, &gate);
    r.add("/gate", [&](ws::server_connection conn, std::string, ws::router::headers_t) {
        return gate_handler(executor, gate, std::move(conn));
    });

    r.add("/cancelled_close", [&](ws::server_connection conn, std::string, ws::router::headers_t) {
        return cancelled_close_handler(executor, gate, std::move(conn));
    });

    co_await ws::server_loop(executor, cfg.host, cfg.port, r);
}

void daemon_main(Config cfg)
{
    io::executor e;
    io::gate gate;
    start_server(e, gate, cfg);
    e.run();
}

} // namespace nio

MAIN;
