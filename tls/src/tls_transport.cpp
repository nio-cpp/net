#include "nio/tls/tls_transport.hpp"

#include <array>
#include <cstring>
#include <format>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nio/core/invariant.hpp>
#include <nio/core/log.hpp>
#include <nio/core/scope_exit.hpp>
#include <nio/tls/error.hpp>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include "nio/tls/details/openssl_str.hpp"

namespace nio::tls
{

namespace
{

    bool is_fatal(int err)
    {
        return err != SSL_ERROR_NONE && err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE;
    }

    /*
    libssl may use another libcrypto than ours, so a stale error in our queue turns "need more data" into SSL_ERROR_SSL:
    the retry is taken from SSL_want(). The queue is shared by all connections, so it is cleared before every SSL_*
    call and a fatal error is logged before the coroutine can suspend.
    */
    int ssl_result(SSL* ssl, int ret, std::string_view operation)
    {
        int err = SSL_ERROR_NONE;
        if (ret <= 0) {
            switch (SSL_want(ssl)) {
                case SSL_READING:
                    err = SSL_ERROR_WANT_READ;
                    break;
                case SSL_WRITING:
                    err = SSL_ERROR_WANT_WRITE;
                    break;
                default:
                    err = SSL_get_error(ssl, ret);
                    break;
            }
        }
        if (is_fatal(err))
            NIO_LOG_WARN("[tls] {} failed: {}", operation, details::ssl_error_to_str(err));
        return err;
    }

} // namespace

namespace
{
    io::certificate_problem_e certificate_problem(long verified)
    {
        switch (verified) {
            case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT:
            case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
            case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
            case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
            case X509_V_ERR_CERT_UNTRUSTED:
            case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE:
                return io::certificate_problem_e::untrusted;
            case X509_V_ERR_HOSTNAME_MISMATCH:
            case X509_V_ERR_IP_ADDRESS_MISMATCH:
                return io::certificate_problem_e::name_mismatch;
            case X509_V_ERR_CERT_HAS_EXPIRED:
                return io::certificate_problem_e::expired;
            case X509_V_ERR_CERT_NOT_YET_VALID:
                return io::certificate_problem_e::not_yet_valid;
            case X509_V_ERR_CERT_REVOKED:
                return io::certificate_problem_e::revoked;
            case X509_V_ERR_CERT_SIGNATURE_FAILURE:
            case X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE:
            case X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY:
            case X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD:
            case X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD:
            case X509_V_ERR_INVALID_CA:
            case X509_V_ERR_INVALID_PURPOSE:
            case X509_V_ERR_PATH_LENGTH_EXCEEDED:
            case X509_V_ERR_PERMITTED_VIOLATION:
            case X509_V_ERR_EXCLUDED_VIOLATION:
            case X509_V_ERR_KEYUSAGE_NO_CERTSIGN:
            case X509_V_ERR_INVALID_EXTENSION:
                return io::certificate_problem_e::invalid;
            default:
                return io::certificate_problem_e::other;
        }
    }

    // false: OpenSSL refused the name
    bool set_identity(X509_VERIFY_PARAM* param, std::string_view identity)
    {
        if (identity.empty())
            return true;
        const std::string zidentity(identity);
        // an IP literal: matched against the iPAddress entries; anything else is a name
        const bool is_ip = X509_VERIFY_PARAM_set1_ip_asc(param, zidentity.c_str()) == 1;
        ERR_clear_error();
        if (is_ip)
            return true;
        // a name: the dNSName entries, the CN only if there are none
        X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        return X509_VERIFY_PARAM_set1_host(param, zidentity.c_str(), 0) == 1;
    }

    io::handshake_error certificate_error(long verified)
    {
        return io::handshake_error {
            .kind = io::handshake_error_e::certificate,
            .message = X509_verify_cert_error_string(verified),
            .certificate = certificate_problem(verified),
        };
    }

    void apply_verify(SSL* ssl, const tls_verify& verify)
    {
        if (SSL_set1_verify_cert_store(ssl, verify.roots.native()) != 1)
            throw nio::tls::error("[tls] unable to set the trusted roots");
        SSL_set_verify(ssl, SSL_VERIFY_PEER, nullptr);
        if (!set_identity(SSL_get0_param(ssl), verify.identity))
            throw nio::tls::error("[tls] unable to set the identity '{}'", verify.identity);
    }

    void apply_options(SSL* ssl, const tls_connect_options& options)
    {
        if (!set_versions(ssl, options.versions))
            throw nio::tls::error("[tls] unable to set the TLS versions");
        if (!options.server_name.empty()) {
            const std::string name(options.server_name);
            if (SSL_set_tlsext_host_name(ssl, name.c_str()) != 1)
                throw nio::tls::error("[tls] unable to set SNI '{}'", name);
        }
        if (!options.alpn.empty()) {
            // wire format: every protocol is prefixed with its length
            std::vector<unsigned char> wire;
            for (std::string_view protocol : options.alpn) {
                if (protocol.empty() || protocol.size() > 255)
                    throw nio::tls::error("[tls] invalid ALPN protocol '{}'", protocol);
                wire.push_back(static_cast<unsigned char>(protocol.size()));
                wire.insert(wire.end(), protocol.begin(), protocol.end());
            }
            // unlike most of OpenSSL, returns 0 on success
            if (SSL_set_alpn_protos(ssl, wire.data(), static_cast<unsigned>(wire.size())) != 0)
                throw nio::tls::error("[tls] unable to set ALPN protocols");
        }
        if (options.verify)
            apply_verify(ssl, *options.verify);
    }
}

std::string_view to_string(tls_role r)
{
    switch (r) {
        case tls_role::client:
            return "client";
        case tls_role::server:
            return "server";
    }

    NIO_FATAL_ERROR("unexpected tls_role: {:x}", std::to_underlying(r));
}

io::io_transport make_tls_transport(io::executor& executor, io::socket socket, tls_settings& settings, tls_role role, const tls_connect_options& options)
{
    return tls_transport(executor, std::move(socket), settings, role, options);
}

tls_transport::tls_transport(io::executor& executor, io::socket socket, tls_settings& settings, tls_role role, const tls_connect_options& options)
    : io::transport_base(executor)
    , socket_(std::move(socket))
    , ssl_(role == tls_role::server ? settings.new_ssl_server() : settings.new_ssl())
    , role_(role)
{
    if (!ssl_) {
        throw nio::tls::error("[tls] new_ssl() failed, role={}", role);
    }
    NIO_ON_SCOPE_FAILURE(ssl_clean)
    {
        SSL_free(std::exchange(ssl_, nullptr));
    };
    rbio_ = SSL_get_rbio(ssl_);
    wbio_ = SSL_get_wbio(ssl_);

    if (role == tls_role::client) {
        apply_options(ssl_, options);
        verifies_ = options.verify.has_value();
    } else if (!options.server_name.empty() || !options.alpn.empty() || options.verify) {
        throw nio::tls::error("[tls] connect options are for the client role only");
    }
    ssl_clean.no_longer_needed();
}

tls_transport::tls_transport(tls_transport&& rhs) noexcept
    : io::transport_base(rhs)
    , socket_(std::move(rhs.socket_))
    , ssl_(std::exchange(rhs.ssl_, nullptr))
    , rbio_(std::exchange(rhs.rbio_, nullptr))
    , wbio_(std::exchange(rhs.wbio_, nullptr))
    , role_(rhs.role_)
    , verifies_(rhs.verifies_)
    , closed_(std::exchange(rhs.closed_, true))
{
}

tls_transport::~tls_transport()
{
    tls_transport::close();
}

bool tls_transport::has_pending_output() const noexcept
{
    return BIO_ctrl_pending(wbio_) != 0;
}

io::task<io::handshake_result> tls_transport::handshake()
{
    const auto io_failure = [](io::errc ec) {
        return std::unexpected(io::handshake_error { .kind = io::handshake_error_e::io, .ec = ec });
    };
    // the handshake has no caller's buffer to read the socket into: this one lives until it is over
    std::vector<std::byte> room;

    for (;;) {
        if (closed_)
            co_return io_failure(io::errc::connection_closed);
        ERR_clear_error();
        int ret = SSL_do_handshake(ssl_);
        // the text of a `protocol` failure, before ssl_result() drains the queue; best effort: libssl on another
        // libcrypto writes to another queue
        const unsigned long last_error = ERR_peek_last_error();
        int err = ssl_result(ssl_, ret, "SSL_do_handshake");

        NIO_LOG_DEBUG("[tls] handshake, role={}, ret={}, err={}", role_, ret, err);

        // a fatal error leaves an alert for the peer: it goes out too
        if (const io::errc flush_ec = has_pending_output() ? co_await flush() : io::errc::ok; flush_ec != io::errc::ok)
            co_return io_failure(flush_ec);

        if (ret == 1)
            co_return io::handshake_result {};

        if (err == SSL_ERROR_WANT_READ) {
            constexpr std::size_t handshake_room = 8192;
            room.resize(handshake_room);
            io::errc fill_ec = co_await fill(room);
            if (fill_ec != io::errc::ok)
                co_return io_failure(fill_ec);
            continue;
        }
        if (err == SSL_ERROR_WANT_WRITE)
            continue; // flushed above

        // fatal, from TLS itself: socket failures come from fill() and flush(); the verdict on the certificate is
        // kept by the connection
        const long verified = SSL_get_verify_result(ssl_);
        if (verifies_ && verified != X509_V_OK)
            co_return std::unexpected(certificate_error(verified));
        const char* reason = last_error ? ERR_reason_error_string(last_error) : nullptr;
        co_return std::unexpected(io::handshake_error {
            .kind = io::handshake_error_e::protocol,
            .message = reason ? reason : "unknown TLS failure",
        });
    }
}

io::task<io::errc> tls_transport::fill(std::span<std::byte> room)
{
    if (should_yield())
        co_await executor_.jump_to_return_void();
    std::size_t read = 0;
    io::errc ec = io::errc::ok;
    co_await socket_.async_read_some(room, read, ec);
    NIO_LOG_DEBUG("[tls] fill: read={} ec={}", read, ec);
    if (ec != io::errc::ok)
        co_return ec;
    if (closed_)
        co_return io::errc::connection_closed; // rbio_ went away with ssl_ while the socket was read
    if (BIO_write(rbio_, room.data(), (int) read) != (int) read)
        co_return io::errc::connection_broken;
    co_return io::errc::ok;
}

io::task<io::errc> tls_transport::flush()
{
    /*
    The reader and the writer both flush, so nothing may suspend between taking records out of wbio_ and handing them
    to the socket, or another flush could send the next records first; the yield goes before.
    */
    if (should_yield())
        co_await executor_.jump_to_return_void();
    if (closed_)
        co_return io::errc::connection_closed;
    std::size_t pending = BIO_ctrl_pending(wbio_);
    if (pending == 0)
        co_return io::errc::ok;
    std::vector<std::byte> buf(pending);
    int n = BIO_read(wbio_, buf.data(), (int) pending);
    if (n <= 0)
        co_return io::errc::connection_broken;
    buf.resize(n);
    NIO_LOG_DEBUG("[tls] flush: {} bytes", buf.size());
    std::size_t written = 0;
    io::errc ec = io::errc::ok;
    co_await socket_.async_write(std::span(buf), written, ec);
    if (ec != io::errc::ok) {
        NIO_LOG_DEBUG("[tls] socket write failed: {}, written={} of {}", ec, written, buf.size());
    }
    co_return ec;
}

io::task<std::size_t> tls_transport::async_read_some(std::span<std::byte> buffer, io::errc& ec)
{
    ec = io::errc::ok;
    if (buffer.empty())
        co_return 0;

    for (;;) {
        if (closed_) { // ssl_ is freed, possibly while fill() or flush() waited
            ec = io::errc::connection_closed;
            co_return 0;
        }
        ERR_clear_error();
        int n = SSL_read(ssl_, buffer.data(), (int) buffer.size());
        int err = ssl_result(ssl_, n, "SSL_read");
        if (const io::errc flush_ec = has_pending_output() ? co_await flush() : io::errc::ok; flush_ec != io::errc::ok) {
            ec = flush_ec;
            co_return 0;
        }

        if (n > 0)
            co_return static_cast<std::size_t>(n);

        NIO_LOG_DEBUG("[tls] async_read_some: SSL_read n={} err={}", n, err);
        if (err == SSL_ERROR_WANT_READ) {
            // nothing is decrypted into `buffer` yet, so its room takes the ciphertext: BIO_write copies it out
            // before the next SSL_read puts the plaintext there
            io::errc fill_ec = co_await fill(buffer);
            if (fill_ec != io::errc::ok) {
                ec = fill_ec;
                co_return 0;
            }
        } else if (err == SSL_ERROR_WANT_WRITE) {
            // flushed above
        } else {
            ec = io::errc::connection_broken;
            co_return 0;
        }
    }
}

io::task<std::size_t> tls_transport::async_write(std::span<const std::byte> data, io::errc& ec)
{
    std::size_t total = 0;
    ec = io::errc::ok;

    while (total < data.size()) {
        if (closed_) { // ssl_ is freed, possibly while flush() waited
            ec = io::errc::connection_closed;
            co_return total;
        }
        ERR_clear_error();
        int n = SSL_write(ssl_, data.data() + total, (int) (data.size() - total));
        ssl_result(ssl_, n, "SSL_write");
        if (const io::errc flush_ec = has_pending_output() ? co_await flush() : io::errc::ok; flush_ec != io::errc::ok) {
            ec = flush_ec;
            co_return total;
        }

        if (n <= 0) {
            ec = io::errc::connection_broken;
            co_return total;
        }

        total += n;
    }

    co_return total;
}

std::string_view tls_transport::alpn_selected() const noexcept
{
    if (!ssl_)
        return {};
    const unsigned char* data = nullptr;
    unsigned len = 0;
    SSL_get0_alpn_selected(ssl_, &data, &len);
    return data ? std::string_view(reinterpret_cast<const char*>(data), len) : std::string_view {};
}

std::optional<core::zstring_view> tls_transport::group() const noexcept
{
    const char* name = SSL_get0_group_name(ssl_);
    if (!name)
        return std::nullopt;
    return core::zstring_view(name);
}

io::handshake_result tls_transport::verify_peer(const tls_verify& verify) const
{
    X509* leaf = ssl_ ? SSL_get0_peer_certificate(ssl_) : nullptr;
    if (!leaf)
        return std::unexpected(io::handshake_error {
            .kind = io::handshake_error_e::certificate,
            .message = "no certificate",
        });
    X509_STORE_CTX* context = X509_STORE_CTX_new();
    if (!context)
        throw nio::tls::error("[tls] X509_STORE_CTX_new failed");
    NIO_ON_SCOPE_EXIT
    {
        X509_STORE_CTX_free(context);
    };
    // on the client side the chain sent starts with the leaf: the rest are the intermediates to build from
    if (X509_STORE_CTX_init(context, verify.roots.native(), leaf, SSL_get_peer_cert_chain(ssl_)) != 1)
        throw nio::tls::error("[tls] X509_STORE_CTX_init failed");
    // the purpose a handshake with SSL_VERIFY_PEER checks
    X509_STORE_CTX_set_default(context, "ssl_server");
    if (!set_identity(X509_STORE_CTX_get0_param(context), verify.identity))
        throw nio::tls::error("[tls] unable to set the identity '{}'", verify.identity);
    const int verified = X509_verify_cert(context);
    ERR_clear_error();
    if (verified == 1)
        return io::handshake_result {};
    return std::unexpected(certificate_error(X509_STORE_CTX_get_error(context)));
}

std::vector<std::vector<std::byte>> tls_transport::peer_chain() const
{
    std::vector<std::vector<std::byte>> chain;
    if (!ssl_)
        return chain;
    // on the client side it starts with the certificate of the server
    STACK_OF(X509)* sent = SSL_get_peer_cert_chain(ssl_);
    for (int i = 0; sent && i < sk_X509_num(sent); ++i) {
        X509* certificate = sk_X509_value(sent, i);
        const int size = i2d_X509(certificate, nullptr);
        if (size <= 0)
            continue;
        std::vector<std::byte> der(static_cast<std::size_t>(size));
        auto* out = reinterpret_cast<unsigned char*>(der.data());
        i2d_X509(certificate, &out);
        chain.push_back(std::move(der));
    }
    return chain;
}

void tls_transport::close()
{
    if (closed_)
        return;
    closed_ = true;
    socket_.close();
    rbio_ = nullptr; // owned by ssl_
    wbio_ = nullptr;
    SSL_free(std::exchange(ssl_, nullptr));
}

} // namespace nio::tls
