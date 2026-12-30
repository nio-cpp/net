#include <string_view>

#include "config.hpp"
#include "connect_plain.hpp"
#include "nio/core/scope_exit.hpp"
#include "nio/ws.hpp"

namespace nio
{

io::bg_task start_ws_client(io::executor& executor, const Config& cfg)
{
    NIO_ON_SCOPE_EXIT
    {
        executor.stop();
    };

    ws::client_settings_t settings;
    if (!cfg.header.empty()) {
        const std::string_view header = cfg.header;
        const auto separator = header.find(": ");
        if (separator == std::string_view::npos)
            throw ws::error("--header must be `Name: value`");
        settings.headers.emplace_back(header.substr(0, separator), header.substr(separator + 2));
    }

    auto client = co_await connect_plain(executor, cfg.host, cfg.port, "/", std::move(settings)).with_timeout(std::chrono::seconds(10));

    std::vector<std::byte> buf;
    try {
        for (;;) {
            auto frame = co_await client.read(buf);
            if (cfg.batch) {
                co_await client.write_with([&](ws::frame_writer& out) noexcept { (void) out.append(frame.opcode, std::span(buf)); });
            } else {
                co_await client.write(frame.opcode, std::span(buf));
            }
        }
    } catch (const ws::error& exc) {
        // the server closes it when the test is over; a failure of the client is its exit code
        if (exc.ec != io::errc::connection_closed) {
            throw;
        }
        NIO_LOG_INFO("connection ended: {}", exc.what());
    }
}

void daemon_main(Config cfg)
{
    io::executor e;
    start_ws_client(e, cfg);
    e.run();
}

} // namespace nio

MAIN;
