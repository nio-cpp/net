#include "config.hpp"
#include "nio/io/base/wait_queue.hpp"
#include "nio/ws/server.hpp"
#include "nio/ws/server_connection.hpp"

namespace nio
{

struct chat_room
{
    explicit chat_room(io::executor& e)
        : e_(e)
    {
    }

    struct message
    {
        std::string from;
        std::string text;
    };

    struct poll_messages
    {
        std::uint64_t version;
        std::vector<message> messages;
    };

    void publish(std::string from, std::string text)
    {
        history_.push_back({ std::move(from), std::move(text) });
        version_++;
        notify_.resume_all(io::errc::ok);
    }

    // empty: the room is closed
    io::task<poll_messages> poll(std::uint64_t from_version)
    {
        if (version_ == from_version && !closed_)
            (void) co_await notify_.wait(e_);

        if (closed_)
            co_return { version_, {} };

        std::vector<message> msgs(history_.begin() + from_version, history_.end());
        co_return { version_, std::move(msgs) };
    }

    void close()
    {
        closed_ = true;
        notify_.resume_all(io::errc::ok);
    }

    std::uint64_t version() const noexcept { return version_; }

private:
    io::executor& e_;
    std::vector<message> history_;
    std::uint64_t version_ = 0;
    bool closed_ = false;
    io::wait_queue<> notify_;
};

std::string as_string(std::span<const std::byte> buf)
{
    return std::string { reinterpret_cast<const char*>(buf.data()), buf.size() };
}

io::bg_task start_chat_writer(ws::basic_server_connection conn, chat_room& room, std::uint64_t seen, std::string username)
{
    NIO_LOG_DEBUG("[{}] started, seen={}", username, seen);
    for (;;) {
        auto [ver, msgs] = co_await room.poll(seen);
        seen = ver;
        if (msgs.empty()) {
            NIO_LOG_DEBUG("[{}] room closed, stopping", username);
            co_return;
        }
        for (auto& m : msgs) {
            std::string line = std::format("{}: {}", m.from, m.text);
            NIO_LOG_DEBUG("[{}] start_chat_writer: sending '{}'", username, line);
            auto ec = co_await conn.write(ws::opcode_e::text, std::as_bytes(std::span(line)));
            if (ec != io::errc::ok) {
                NIO_LOG_DEBUG("[{}] write failed: {}", username, ec);
                co_return;
            }
        }
    }
}

io::task<void> chat_handler(ws::basic_server_connection conn, chat_room& room, int64_t id)
{
    NIO_LOG_DEBUG("[{}]: reading username", id);
    std::vector<std::byte> buf;
    auto name_frame = co_await conn.read(buf);
    if (!name_frame) {
        NIO_LOG_DEBUG("[{}]: read username failed: {}", id, name_frame.error());
        co_return;
    }
    auto username = as_string(buf);
    NIO_LOG_DEBUG("[{}]: user '{}' connected", id, username);

    std::uint64_t writer_seen = 0;
    room.publish("server", std::format("{} joined", username));

    NIO_LOG_DEBUG("[{}]: '{}' starting writer at seen={}", id, username, writer_seen);
    start_chat_writer(conn, room, writer_seen, username);

    for (;;) {
        std::vector<std::byte> rbuf;
        auto f = co_await conn.read(rbuf);
        if (!f) {
            NIO_LOG_DEBUG("[{}]: disconnected: {}", username, f.error());
            co_return;
        }
        auto text = as_string(rbuf);
        NIO_LOG_DEBUG("[{}] sent: {}", username, text);
        room.publish(username, text);
    }
}

io::bg_task start_server(io::executor& executor, const Config& cfg)
{
    chat_room room(executor);
    ws::router r;
    r.add("/chat", [&room](ws::server_connection conn, std::string, ws::router::headers_t) -> io::task<void> {
        static int id = 0;
        co_await chat_handler(conn.get_basic_connection(), room, id++);
    });

    NIO_LOG_INFO("chat server listening on port {}", cfg.port);
    co_await ws::server_loop(executor, cfg.host, cfg.port, r);
    room.close();
}

void daemon_main(Config cfg)
{
    io::executor e;
    start_server(e, cfg);
    e.run();
}

} // namespace nio

MAIN;
