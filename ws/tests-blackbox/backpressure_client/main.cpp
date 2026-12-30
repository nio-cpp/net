#include <algorithm>
#include <cstdio>
#include <print>
#include <vector>

#include "config.hpp"
#include "connect_plain.hpp"
#include "nio/core/scope_exit.hpp"
#include "nio/ws.hpp"

namespace nio
{

// Connects and holds the connection without calling read(): the incoming data must not pile up in memory
// without a bound.
io::bg_task start_ws_client(io::executor& executor, const Config& cfg)
{
    NIO_ON_SCOPE_EXIT
    {
        executor.stop();
    };

    auto client = co_await connect_plain(executor, cfg.host, cfg.port).with_timeout(std::chrono::seconds(10));
    std::println("CONNECTED");
    std::fflush(stdout);

    (void) co_await executor.async_sleep_for(cfg.hold);
    std::println("DONE");
    std::fflush(stdout);

    // the reader was paused by now: it must resume and lose nothing
    std::vector<std::byte> buf;
    for (int64_t i = 0; i < cfg.read; i++) {
        auto frame = co_await client.read(buf);
        const auto expected = static_cast<std::byte>(i % 256);
        if (frame.data.empty() || !std::ranges::all_of(frame.data, [&](std::byte b) { return b == expected; })) {
            std::println("CORRUPTED {}", i); // the tests look for "READ"
            co_return;
        }
    }
    std::println("READ {}", cfg.read);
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
