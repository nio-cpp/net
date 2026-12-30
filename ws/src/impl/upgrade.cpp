#include "nio/ws/impl/upgrade.hpp"

#include <nio/core/log.hpp>

#include "nio/core/encoding/base64.hpp"
#include "nio/core/encoding/sha1.hpp"
#include "nio/core/string/utils.hpp"
#include "nio/http/serialize.hpp"
#include "nio/ws/utils/frame.hpp"

namespace nio::ws::impl
{

io::task<std::expected<parsed_upgrade, io::errc>> read_upgrade_request(io::io_transport& transport)
{
    constexpr std::size_t max_http_request_size = 16 * 1024;
    std::vector<std::byte> buf;
    buf.reserve(4096);
    std::array<std::byte, 4096> tmp;

    NIO_LOG_DEBUG("[upgrade] reading HTTP upgrade request");

    for (;;) {
        io::errc ec = io::errc::ok;
        std::size_t n = co_await transport.async_read_some(tmp, ec);
        NIO_LOG_DEBUG("[upgrade] async_read_some: n={}, ec={}", n, ec);
        if (ec != io::errc::ok) {
            NIO_LOG_DEBUG("[upgrade] read error: {}", ec);
            co_return std::unexpected(ec);
        }
        buf.insert(buf.end(), tmp.begin(), tmp.begin() + n);

        if (buf.size() > max_http_request_size) {
            NIO_LOG_DEBUG("[upgrade] request too large: {} bytes", buf.size());
            co_return std::unexpected(io::errc::connection_broken);
        }

        std::string_view sv((char*) buf.data(), buf.size());
        if (sv.find("\r\n\r\n") == std::string_view::npos)
            continue;

        NIO_LOG_DEBUG("[upgrade] got full HTTP request ({} bytes)", buf.size());

        http::request_view req;
        std::size_t consumed = 0;
        http::errc http_ec = http::errc::ok;
        http::parse_request_inplace(sv, consumed, req, http_ec);
        if (http_ec != http::errc::ok) {
            NIO_LOG_DEBUG("[upgrade] parse_request_inplace failed: {}", http_ec);
            co_return std::unexpected(io::errc::connection_broken);
        }

        NIO_LOG_DEBUG("[upgrade] parsed request: method={}, path={}", req.method, req.path);

        auto it_upgrade = req.headers.find(http::hdr_upgrade);
        auto it_conn = req.headers.find(http::hdr_connection);
        auto it_ver = req.headers.find(http::hdr_ws_version);
        auto it_key = req.headers.find(http::hdr_ws_key);

        bool method_ok = req.method == http::method_e::GET;
        bool upgrade_ok = it_upgrade != req.headers.end() && core::icontains(it_upgrade->second, "websocket");
        bool conn_ok = it_conn != req.headers.end() && core::icontains(it_conn->second, "upgrade");
        bool ver_ok = it_ver != req.headers.end() && it_ver->second == "13";
        bool key_ok = it_key != req.headers.end();

        NIO_LOG_DEBUG("[upgrade] checks: method={}, upgrade={}, conn={}, ver={}, key={}",
            method_ok, upgrade_ok, conn_ok, ver_ok, key_ok);

        if (!method_ok || !upgrade_ok || !conn_ok || !ver_ok || !key_ok) {
            co_return std::unexpected(io::errc::connection_broken);
        }

        NIO_LOG_DEBUG("[upgrade] upgrade OK, path={}", req.path);

        co_return parsed_upgrade {
            .path = std::string(req.path),
            .ws_key = std::string(it_key->second),
            .leftover = std::vector<std::byte>(buf.begin() + consumed, buf.end()),
            .headers = http::headers_t(req.headers.begin(), req.headers.end()),
        };
    }
}

io::task<io::errc> send_101(io::io_transport& transport, std::string_view ws_key)
{
    NIO_LOG_DEBUG("[upgrade] sending 101, key={}", ws_key);

    std::string ext(ws_key);
    ext.append(ws::key_add);
    std::array<std::byte, 20> sha_out;
    core::sha1_encode(std::as_bytes(std::span(ext.data(), ext.size())), sha_out);
    std::string accept_val = core::to_base64(sha_out);

    http::response_view resp;
    resp.code = 101;
    resp.reason_phrase = "Switching Protocols";
    resp.headers[http::hdr_upgrade] = "websocket";
    resp.headers[http::hdr_connection] = "Upgrade";
    resp.headers[http::hdr_ws_accept] = accept_val;

    std::array<std::byte, 4096> hs_buf;
    std::size_t written = 0;
    http::errc http_ec = http::errc::ok;
    http::inplace_serialize_response(resp, std::span(hs_buf), written, http_ec);
    if (http_ec != http::errc::ok)
        co_return io::errc::connection_broken;

    io::errc io_ec = io::errc::ok;
    (void) co_await transport.async_write(std::span(hs_buf.data(), written), io_ec);
    NIO_LOG_DEBUG("[upgrade] send_101 done: written={}, ec={}", written, io_ec);
    co_return io_ec;
}

io::task<io::errc> send_404(io::io_transport& transport)
{
    NIO_LOG_DEBUG("[upgrade] sending 404");

    http::response_view resp;
    resp.code = 404;
    resp.reason_phrase = "Not Found";

    std::array<std::byte, 256> buf;
    std::size_t written = 0;
    http::errc ec = http::errc::ok;
    http::inplace_serialize_response(resp, std::span(buf), written, ec);
    if (ec != http::errc::ok)
        co_return io::errc::connection_broken;

    io::errc io_ec = io::errc::ok;
    (void) co_await transport.async_write(std::span(buf.data(), written), io_ec);
    co_return io_ec;
}

}
