#include "config.hpp"
#include "connect_plain.hpp"
#include "nio/core/scope_exit.hpp"
#include "nio/formats/json.hpp"
#include "nio/ws.hpp"

namespace nio
{

struct calc_request
{
    std::string op {};
    std::vector<int64_t> args {};
};

struct calc_response
{
    std::optional<int64_t> result {};
    std::optional<std::string> error {};
};

calc_response evaluate(const calc_request& req)
{
    if (req.args.empty())
        return { .error = "args is empty" };

    if (req.op == "add") {
        int64_t r = 0;
        for (auto a : req.args)
            r += a;
        return { .result = r };
    }
    if (req.op == "sub") {
        int64_t r = req.args[0];
        for (std::size_t i = 1; i < req.args.size(); ++i)
            r -= req.args[i];
        return { .result = r };
    }
    if (req.op == "mul") {
        int64_t r = 1;
        for (auto a : req.args)
            r *= a;
        return { .result = r };
    }
    if (req.op == "div") {
        for (std::size_t i = 1; i < req.args.size(); ++i)
            if (req.args[i] == 0)
                return { .error = "division by zero" };
        int64_t r = req.args[0];
        for (std::size_t i = 1; i < req.args.size(); ++i)
            r /= req.args[i];
        return { .result = r };
    }
    if (req.op == "mod") {
        if (req.args.size() < 2)
            return { .error = "mod requires 2 args" };
        if (req.args[1] == 0)
            return { .error = "division by zero" };
        return { .result = req.args[0] % req.args[1] };
    }
    return { .error = std::format("unknown op: {}", req.op) };
}

io::bg_task start_ws_client(io::executor& executor, const Config& cfg)
{
    NIO_ON_SCOPE_EXIT
    {
        executor.stop();
    };

    auto client = co_await connect_plain(executor, cfg.host, cfg.port).with_timeout(std::chrono::seconds(10));

    std::vector<std::byte> buf;
    try {
        for (;;) {
            auto frame = co_await client.read(buf);
            if (frame.opcode != ws::opcode_e::text) {
                throw core::error("unexpected opcode: {}", frame.opcode);
            }
            std::string_view text((char*) frame.data.data(), frame.data.size());
            auto req = formats::json::from_json_str<calc_request>(text);
            auto resp = evaluate(req);
            auto s = formats::json::to_json_str(resp);
            co_await client.write(ws::opcode_e::text, s);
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
