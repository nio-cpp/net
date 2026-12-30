#pragma once

#include <string_view>

#include <nio/core/string/zstring_view.hpp>
#include <nio/tls/details/openssl_fwd.hpp>

namespace nio::tls
{

enum class tls_role
{
    client,
    server
};

std::string_view to_string(tls_role r);

enum struct tls_version_e
{
    tls1_2,
    tls1_3,
};

// Inclusive; the default is every version the library supports
struct tls_versions
{
    tls_version_e min = tls_version_e::tls1_2;
    tls_version_e max = tls_version_e::tls1_3;
};

// Overrides the range of the context for one connection; false: `min` is above `max` or OpenSSL refuses the range
bool set_versions(SSL* ssl, tls_versions versions);

struct tls_settings
{
    tls_settings();
    tls_settings(core::zstring_view cert_file, core::zstring_view key_file);

    tls_settings(tls_settings&& rhs);
    tls_settings& operator=(tls_settings&& rhs);

    void reset();

    ~tls_settings();

    SSL* new_ssl();
    SSL* new_ssl_server();

    void set_verify_mode(int mode);

    // For server connections: a client offers `tls_connect_options::versions` whatever is set here. tls::error if `min`
    // is above `max`
    void set_versions(tls_versions versions);

    // Key exchange groups for new connections, in the OpenSSL list format (SSL_CTX_set1_groups_list(3)), e.g.
    // "X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768". Groups do not restrict the TLS 1.2 RSA key exchange: to
    // require them, also limit set_versions() to TLS 1.3. tls::error if OpenSSL rejects the list, e.g. an unknown group.
    // NOTE: an empty (or whitespace-only) list is accepted, and then every TLS 1.3 handshake fails
    void set_groups(core::zstring_view groups);

    // TLS 1.3 cipher suites for new connections in preference order. tls::error if OpenSSL recognizes none of the names.
    // NOTE: unknown names among known ones are dropped, and an empty list makes every TLS 1.3 handshake fail
    void set_ciphersuites(core::zstring_view ciphersuites);

    // For new_ssl() connections; tls::error if the PEM is not loaded
    void use_client_cert_pem(std::string_view cert_pem, std::string_view key_pem);

private:
    SSL_CTX* ctx = nullptr;
};

}
