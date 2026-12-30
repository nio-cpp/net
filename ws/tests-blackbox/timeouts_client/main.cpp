#include <cstdio>
#include <print>
#include <span>
#include <vector>

#include "config.hpp"
#include "connect_plain.hpp"
#include "nio/core/scope_exit.hpp"
#include "nio/ws.hpp"
#include "nio/ws/settings.hpp"

namespace nio
{

io::bg_task start_ws_client(io::executor& executor, const Config& cfg)
{
    NIO_ON_SCOPE_EXIT
    {
        executor.stop();
    };

    ws::client_settings_t settings;
    settings.connection.idle = cfg.idle;
    settings.connection.pong = cfg.pong;

    auto client = co_await connect_plain(executor, cfg.host, cfg.port, "/ws", settings).with_timeout(std::chrono::seconds(10));

    if (cfg.write_timeout.count() > 0) {
        // the first writes fill the socket of a server that does not read, the last one waits behind them. Windows
        // accepts the whole first write however big it is, so it takes two of them to get stuck
        const std::vector<std::byte> big_payload(64 * 1024 * 1024);
        const std::vector<std::byte> small_payload(1);
        for (const std::vector<std::byte>* data : { &big_payload, &big_payload, &small_payload }) {
            try {
                co_await client.write(ws::opcode_e::binary, std::span(*data)).with_timeout(cfg.write_timeout);
                std::println("WRITE: done");
            } catch (const ws::error& exc) {
                std::println("WRITE: {}, closed: {}", exc.what(), client.is_closed());
            }
        }
        std::fflush(stdout);
        co_return;
    }

    std::vector<std::byte> buf;
    // the connection may fail meanwhile: read() must tell why even though nobody was waiting in it
    (void) co_await executor.async_sleep_for(cfg.hold);
    try {
        for (;;) {
            auto frame = co_await client.read(buf);
            co_await client.write(frame.opcode, std::span(buf));
        }
    } catch (std::exception& exc) {
        // plain stdout: the test greps this marker, and the log format depends on the --log-* options
        std::println("CLOSED: {}", exc.what());
    }
    std::fflush(stdout);
}

void daemon_main(Config cfg)
{
    io::executor e;
    start_ws_client(e, cfg);
    e.run();
}

} // namespace nio

MAIN;
