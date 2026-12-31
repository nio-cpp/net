#include <array>
#include <optional>
#include <string_view>
#include <variant>

#include <nio/formats/json.hpp>

#include "config.hpp"
#include "nio/ws/server.hpp"
#include "nio/ws/server_connection.hpp"

namespace nio
{

io::task<void> echo_headers(ws::server_connection& conn, ws::router::headers_t headers)
{
    if (headers.empty()) {
        co_return;
    }

    auto x_headers = headers
        | std::views::filter([](const auto& p) { return core::iequals(std::string_view(p.first).substr(0, 2), "x-"); })
        | std::ranges::to<ws::router::headers_t>();

    if (x_headers.empty()) {
        co_return;
    }

    co_await conn.write(ws::opcode_e::text, x_headers | formats::json::to_json_str);
    NIO_LOG_DEBUG("writed: `{}`", x_headers);
}

io::task<void> echo_frame(std::vector<std::byte>& buf, ws::server_connection& conn)
{
    auto frame = co_await conn.read(buf);
    co_await conn.write(frame.opcode, std::span(buf));
}

io::task<void> echo_handler(ws::server_connection conn, std::string path, ws::router::headers_t headers)
{
    NIO_LOG_DEBUG("[echo] connected, path={}, headers={}", path, headers);
    try {
        co_await echo_headers(conn, std::move(headers));

        std::vector<std::byte> buf;
        for (;;) {
            co_await echo_frame(buf, conn);
        }
    } catch (std::exception& exc) {
        NIO_LOG_ERROR("exc: {}", exc.what());
        throw;
    }
}

// the size of the i-th frame of /batch: from an empty one to the lengths that change the header (126, 65536)
std::size_t batch_frame_size(std::size_t i)
{
    constexpr std::array<std::size_t, 8> sizes { 0, 1, 100, 125, 126, 1500, 65535, 65536 };
    return sizes[i % sizes.size()];
}

std::vector<std::byte> batch_frame_payload(std::size_t i)
{
    std::vector<std::byte> payload(batch_frame_size(i));
    for (std::size_t j = 0; j < payload.size(); ++j)
        payload[j] = static_cast<std::byte>((i + j) % 251);
    return payload;
}

/*
JSON requests of /batch, the discriminator is "command":
  {"command": "batch", "count": N, "limit": L}: N binary frames sent with write_with(), at most L bytes in a batch;
                                                answered with {"batches": M}
  {"command": "invalid"}: an invalid frame between two good ones must not get into the batch;
                          answered with {"rejected": true} after the two good frames
*/
struct batch_command
{
    int64_t count {};
    int64_t limit {};
};

struct invalid_command
{
};

enum struct command_e
{
    batch,
    invalid,
};

struct batch_request
{
    std::variant<batch_command, invalid_command> oneof_value;
    static constexpr std::string_view discriminator = "command";

    command_e type() const { return static_cast<command_e>(oneof_value.index()); }
};

struct batch_done
{
    int64_t batches {};
};

struct invalid_done
{
    bool rejected {};
};

} // namespace nio

template <>
struct nio::core::enum_parser<nio::command_e>
{
    static std::optional<nio::command_e> parse(std::string_view s)
    {
        if (s == "batch")
            return nio::command_e::batch;
        if (s == "invalid")
            return nio::command_e::invalid;
        return std::nullopt;
    }
};

namespace nio
{

io::task<void> send_batch(ws::server_connection& conn, batch_command command)
{
    batch_done done;
    std::size_t sent = 0;
    while (sent < static_cast<std::size_t>(command.count)) {
        co_await conn.write_with([&](ws::frame_writer& out) noexcept {
            do {
                (void) out.append(ws::opcode_e::binary, batch_frame_payload(sent));
                ++sent;
            } while (sent < static_cast<std::size_t>(command.count) && out.size() < static_cast<std::size_t>(command.limit));
        });
        ++done.batches;
    }
    co_await conn.write(ws::opcode_e::text, formats::json::to_json_str(done));
}

io::task<void> send_with_invalid_frame(ws::server_connection& conn)
{
    invalid_done done;
    const std::vector<std::byte> first(10, std::byte { 1 }), second(20, std::byte { 2 }), too_long(200, std::byte { 3 });
    co_await conn.write_with([&](ws::frame_writer& out) noexcept {
        (void) out.append(ws::opcode_e::binary, first);
        done.rejected = out.append(ws::opcode_e::ping, too_long) != ws::ok; // a control frame is 125 bytes at most
        (void) out.append(ws::opcode_e::binary, second);
    });
    co_await conn.write(ws::opcode_e::text, formats::json::to_json_str(done));
}

io::task<void> batch_handler(ws::server_connection conn, std::string, ws::router::headers_t)
{
    std::vector<std::byte> buf;
    for (;;) {
        (void) co_await conn.read(buf);
        const auto request = formats::json::from_json_str<batch_request>(std::string_view(reinterpret_cast<const char*>(buf.data()), buf.size()));

        switch (request.type()) {
            case command_e::batch:
                co_await send_batch(conn, std::get<batch_command>(request.oneof_value));
                break;
            case command_e::invalid:
                co_await send_with_invalid_frame(conn);
                break;
        }
    }
}

// Answers one frame and returns without close(): the connection is closed when its last copy is gone
io::task<void> leave_handler(ws::server_connection conn, std::string, ws::router::headers_t)
{
    co_await conn.write(ws::opcode_e::text, std::string_view("bye"));
}

io::task<void> throw_handler(ws::server_connection conn, std::string, ws::router::headers_t)
{
    co_await conn.write(ws::opcode_e::text, std::string_view("bye"));
    throw std::runtime_error("the handler failed");
}

io::bg_task start_server(io::executor& executor, const Config& cfg)
{
    ws::router r;
    r.add("/echo", echo_handler);
    r.add("/batch", batch_handler);
    r.add("/leave", leave_handler);
    r.add("/throw", throw_handler);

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
