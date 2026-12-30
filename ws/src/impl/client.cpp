#include <algorithm>
#include <array>
#include <random>

#include <nio/core/encoding/base64.hpp>
#include <nio/core/encoding/sha1.hpp>
#include <nio/core/string/utils.hpp>
#include <nio/http/parse.hpp>
#include <nio/http/serialize.hpp>
#include <nio/http/utils.hpp>
#include <nio/ws/impl/client.hpp>
#include <nio/ws/utils/io.hpp>

using namespace nio;

namespace nio::ws
{

namespace
{

    std::array<std::byte, 16> generate_ws_key()
    {
        std::array<std::byte, 16> bytes;
        std::mt19937 gen(std::random_device {}());
        std::uniform_int_distribution<int> dist(0, 255);
        for (auto& b : bytes)
            b = static_cast<std::byte>(dist(gen));
        return bytes;
    }

    io::task<std::expected<std::vector<std::byte>, io::errc>> read_http_response(
        io::io_transport& transport, std::size_t& consumed, http::response_view& resp)
    {
        // the same limit as for the request on the server side: a peer must not grow the memory while the caller waits
        constexpr std::size_t max_http_response_size = 16 * 1024;
        constexpr std::string_view headers_end = "\r\n\r\n";

        std::vector<std::byte> buf;
        buf.reserve(4096);
        std::array<std::byte, 4096> tmp;

        for (;;) {
            io::errc ec = io::errc::ok;
            std::size_t n = co_await transport.async_read_some(tmp, ec);
            if (ec != io::errc::ok)
                co_return std::unexpected(ec);
            // the end of the headers may start in the bytes read before: the search starts that much earlier
            const std::size_t search_from = buf.size() - std::min(buf.size(), headers_end.size() - 1);
            buf.insert(buf.end(), tmp.begin(), tmp.begin() + n);

            std::string_view sv((char*) buf.data(), buf.size());
            if (sv.find(headers_end, search_from) == std::string_view::npos) {
                if (buf.size() > max_http_response_size)
                    co_return std::unexpected(io::errc::connection_broken);
                continue;
            }

            http::errc http_ec = http::errc::ok;
            http::parse_response_inplace(sv, consumed, resp, http_ec);
            if (http_ec == http::errc::ok)
                co_return buf;
            co_return std::unexpected(io::errc::connection_broken);
        }
    }

} // namespace

io::task<std::expected<core::intrusive_ptr<basic_client_impl>, io::errc>> basic_client_impl::connect(
    io::io_transport transport, std::string_view host, std::string_view path, client_settings_t settings)
{
    auto shaken = co_await transport.handshake();
    if (!shaken)
        co_return std::unexpected(shaken.error().ec);

    auto raw_key = generate_ws_key();
    auto b64_key = core::to_base64(raw_key);

    http::request_view req;
    req.method = http::method_e::GET;
    req.path = path;
    for (const auto& [name, value] : settings.headers)
        req.headers[name] = value;
    req.headers[http::hdr_host] = host;
    req.headers[http::hdr_upgrade] = "websocket";
    req.headers[http::hdr_connection] = "Upgrade";
    req.headers[http::hdr_ws_key] = b64_key;
    req.headers[http::hdr_ws_version] = "13";
    if (!settings.subprotocol.empty())
        req.headers[http::hdr_ws_protocol] = settings.subprotocol;
    if (!settings.origin.empty())
        req.headers[http::hdr_origin] = settings.origin;

    std::array<std::byte, 4096> hs_buf;
    std::size_t written = 0;
    http::errc http_ec = http::errc::ok;
    http::inplace_serialize_request(req, std::span(hs_buf), written, http_ec);
    if (http_ec != http::errc::ok)
        co_return std::unexpected(io::errc::connection_broken);

    io::errc io_ec = io::errc::ok;
    (void) co_await transport.async_write(std::span(hs_buf.data(), written), io_ec);
    if (io_ec != io::errc::ok)
        co_return std::unexpected(io_ec);

    http::response_view resp;
    std::size_t consumed = 0;
    auto buf_result = co_await read_http_response(transport, consumed, resp);
    if (!buf_result)
        co_return std::unexpected(buf_result.error());

    if (resp.code != 101)
        co_return std::unexpected(io::errc::connection_broken);

    // RFC 6455 4.1: https://www.rfc-editor.org/rfc/rfc6455#section-4.1
    // the client fails the connection if the response has no `Upgrade: websocket` or `Connection: Upgrade`
    auto it_upgrade = resp.headers.find(http::hdr_upgrade);
    auto it_conn = resp.headers.find(http::hdr_connection);
    if (it_upgrade == resp.headers.end() || !core::icontains(it_upgrade->second, "websocket")
        || it_conn == resp.headers.end() || !core::icontains(it_conn->second, "upgrade"))
        co_return std::unexpected(io::errc::connection_broken);

    {
        std::string ext = b64_key;
        ext.append(ws::key_add);
        std::array<std::byte, 20> sha_out;
        core::sha1_encode(std::as_bytes(std::span(ext.data(), ext.size())), sha_out);
        if (core::to_base64(sha_out) != resp.headers[http::hdr_ws_accept])
            co_return std::unexpected(io::errc::connection_broken);
    }

    auto& raw_buf = *buf_result;
    auto client = core::make_intrusive<basic_client_impl>(core::add_ref,
        std::move(transport),
        std::vector<std::byte>(raw_buf.begin() + consumed, raw_buf.end()),
        settings);
    client->start();
    co_return client;
}

}
