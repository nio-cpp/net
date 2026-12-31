#pragma once

#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include <nio/core/string/zstring_view.hpp>
#include <nio/io/errc.hpp>
#include <nio/io/socket.hpp>
#include <nio/io/transport.hpp>
#include <nio/tls/tls_settings.hpp>
#include <nio/tls/trust_store.hpp>

namespace nio::tls
{

struct tls_verify
{
    const trust_store& roots;
    /*
    Empty: only the chain is checked. An IP matches only iPAddress entries

    RFC 6125 6.4: https://www.rfc-editor.org/rfc/rfc6125#section-6.4
    a wildcard covers only the leftmost label
    */
    std::string_view identity;
};

// Client role only; the views need to live only through the constructor
struct tls_connect_options
{
    /*
    SNI, empty: not sent

    RFC 6066 3: https://www.rfc-editor.org/rfc/rfc6066#section-3
    must not be an IP address
    */
    std::string_view server_name;
    // in preference order; empty: ALPN is not offered
    std::span<const std::string_view> alpn;
    // offered whatever the context allows
    tls_versions versions;
    // Empty: any certificate of the server is accepted
    std::optional<tls_verify> verify = std::nullopt;
};

struct tls_transport : io::transport_base
{
    tls_transport(io::executor& executor, io::socket socket, tls_settings& settings, tls_role role = tls_role::client, const tls_connect_options& options = {});
    tls_transport(tls_transport&& rhs) noexcept;
    tls_transport& operator=(tls_transport&&) = delete;
    ~tls_transport();

    io::task<std::size_t> async_read_some(std::span<std::byte> buffer, io::errc& ec);
    io::task<std::size_t> async_write(std::span<const std::byte> data, io::errc& ec);
    io::task<io::handshake_result> handshake();

    void close();
    bool closed() const noexcept { return closed_; }

    // empty if none; valid after a successful handshake()
    std::string_view alpn_selected() const noexcept;

    // The negotiated key exchange group as OpenSSL names it (SSL_get0_group_name(3)), e.g. "X25519MLKEM768";
    // nullopt before a successful handshake() and with the TLS 1.2 RSA key exchange
    std::optional<core::zstring_view> group() const noexcept;

    // Checks the server after a handshake without `verify`, so roots added later apply to this connection
    // NOTE: send nothing before it passes
    io::handshake_result verify_peer(const tls_verify& verify) const;

    // in DER, the server's own first; after a failed handshake() too, empty if none came
    std::vector<std::vector<std::byte>> peer_chain() const;

private:
    io::task<io::errc> flush();
    // `room` is only scratch space: the bytes go to rbio_
    io::task<io::errc> fill(std::span<std::byte> room);

    // flush() is a coroutine, so awaiting it costs a frame allocation: skip it when there is nothing to send
    bool has_pending_output() const noexcept;

    io::socket socket_;
    SSL* ssl_;
    BIO* rbio_ = nullptr; // incoming data from the socket, owned by ssl_
    BIO* wbio_ = nullptr; // outgoing data to the socket, owned by ssl_

    tls_role role_;
    bool verifies_ = false;
    bool closed_ = false;
};

io::io_transport make_tls_transport(io::executor& executor, io::socket socket, tls_settings& settings, tls_role role = tls_role::client, const tls_connect_options& options = {});

} // namespace nio::tls

namespace std
{

template <>
struct formatter<nio::tls::tls_role> : formatter<std::string_view>
{
    static auto format(nio::tls::tls_role role, auto& ctx) -> decltype(ctx.out()) { return std::format_to(ctx.out(), "{}", to_string(role)); }
};

}
