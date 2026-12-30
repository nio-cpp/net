#include <utility>

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "nio/core/scope_exit.hpp"
#include "nio/tls/error.hpp"
#include "nio/tls/tls_transport.hpp"

namespace nio::tls
{

namespace
{

    int openssl_version(tls_version_e version)
    {
        return version == tls_version_e::tls1_3 ? TLS1_3_VERSION : TLS1_2_VERSION;
    }

    bool valid(tls_versions versions)
    {
        return versions.min <= versions.max;
    }

    SSL_CTX* make_ctx(const SSL_METHOD* method)
    {
        SSL_CTX* ctx = SSL_CTX_new(method);
        if (!ctx) {
            throw tls::error("[tls_settings] SSL_CTX_new failed");
        }
        // a client replaces it per connection, see `tls_connect_options::versions`
        constexpr tls_versions versions {};
        if (SSL_CTX_set_min_proto_version(ctx, openssl_version(versions.min)) != 1 || SSL_CTX_set_max_proto_version(ctx, openssl_version(versions.max)) != 1) {
            SSL_CTX_free(ctx);
            throw tls::error("[tls_settings] failed to set the default TLS versions");
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
        return ctx;
    }

    SSL* make_ssl(SSL_CTX* ctx)
    {
        SSL* ssl = SSL_new(ctx);
        if (!ssl)
            return nullptr;
        BIO* rbio = BIO_new(BIO_s_mem());
        BIO* wbio = BIO_new(BIO_s_mem());
        if (!rbio || !wbio) {
            BIO_free(rbio);
            BIO_free(wbio);
            SSL_free(ssl);
            return nullptr;
        }
        // an empty rbio must give WANT_READ, not EOF
        BIO_set_mem_eof_return(rbio, -1);
        BIO_set_mem_eof_return(wbio, -1);
        SSL_set_bio(ssl, rbio, wbio); // ssl takes ownership of the BIOs
        return ssl;
    }

}

tls_settings::tls_settings()
    : ctx(make_ctx(TLS_client_method()))
{
}

tls_settings::tls_settings(core::zstring_view cert_file, core::zstring_view key_file)
    : ctx(make_ctx(TLS_server_method()))
{
    NIO_ON_SCOPE_FAILURE(ctx_clean)
    {
        SSL_CTX_free(ctx);
    };
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_file.c_str()) != 1) {
        throw tls::error("[tls_settings] failed to load certificate");
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, key_file.c_str(), SSL_FILETYPE_PEM) != 1) {
        throw tls::error("[tls_settings] failed to load private key");
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
        throw tls::error("[tls_settings] private key does not match certificate");
    }
    ctx_clean.no_longer_needed();
}

tls_settings::tls_settings(tls_settings&& rhs)
    : ctx(std::exchange(rhs.ctx, nullptr))
{
}

tls_settings& tls_settings::operator=(tls_settings&& rhs)
{
    if (&rhs == this) {
        return *this;
    }
    reset();
    std::swap(ctx, rhs.ctx);
    return *this;
}

void tls_settings::reset()
{
    SSL_CTX_free(std::exchange(ctx, nullptr));
}

tls_settings::~tls_settings()
{
    reset();
}

SSL* tls_settings::new_ssl()
{
    SSL* ssl = make_ssl(ctx);
    if (ssl)
        SSL_set_connect_state(ssl);
    return ssl;
}

SSL* tls_settings::new_ssl_server()
{
    SSL* ssl = make_ssl(ctx);
    if (ssl)
        SSL_set_accept_state(ssl);
    return ssl;
}

bool set_versions(SSL* ssl, tls_versions versions)
{
    return valid(versions) && SSL_set_min_proto_version(ssl, openssl_version(versions.min)) == 1
        && SSL_set_max_proto_version(ssl, openssl_version(versions.max)) == 1;
}

void tls_settings::set_versions(tls_versions versions)
{
    if (!valid(versions) || SSL_CTX_set_min_proto_version(ctx, openssl_version(versions.min)) != 1
        || SSL_CTX_set_max_proto_version(ctx, openssl_version(versions.max)) != 1)
        throw tls::error("[tls_settings] failed to set the TLS versions");
}

void tls_settings::set_groups(core::zstring_view groups)
{
    if (SSL_CTX_set1_groups_list(ctx, groups.c_str()) != 1)
        throw tls::error("[tls_settings] OpenSSL rejected the groups `{}`", groups.c_str());
}

void tls_settings::set_ciphersuites(core::zstring_view ciphersuites)
{
    if (SSL_CTX_set_ciphersuites(ctx, ciphersuites.c_str()) != 1)
        throw tls::error("[tls_settings] OpenSSL rejected the TLS 1.3 cipher suites `{}`", ciphersuites.c_str());
}

void tls_settings::set_verify_mode(int mode)
{
    SSL_CTX_set_verify(ctx, mode, nullptr);
}

void tls_settings::use_client_cert_pem(std::string_view cert_pem, std::string_view key_pem)
{
    BIO* cert_bio = BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size()));
    if (!cert_bio)
        throw tls::error("[tls_settings] BIO_new_mem_buf failed for cert");
    NIO_ON_SCOPE_EXIT
    {
        BIO_free(cert_bio);
    };

    X509* x509 = PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr);
    if (!x509)
        throw tls::error("[tls_settings] failed to parse client certificate PEM");
    NIO_ON_SCOPE_EXIT
    {
        X509_free(x509);
    };

    if (SSL_CTX_use_certificate(ctx, x509) != 1)
        throw tls::error("[tls_settings] SSL_CTX_use_certificate failed");

    BIO* key_bio = BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size()));
    if (!key_bio)
        throw tls::error("[tls_settings] BIO_new_mem_buf failed for key");
    NIO_ON_SCOPE_EXIT
    {
        BIO_free(key_bio);
    };

    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(key_bio, nullptr, nullptr, nullptr);
    if (!pkey)
        throw tls::error("[tls_settings] failed to parse client private key PEM");
    NIO_ON_SCOPE_EXIT
    {
        EVP_PKEY_free(pkey);
    };

    if (SSL_CTX_use_PrivateKey(ctx, pkey) != 1)
        throw tls::error("[tls_settings] SSL_CTX_use_PrivateKey failed");

    if (SSL_CTX_check_private_key(ctx) != 1)
        throw tls::error("[tls_settings] client key does not match certificate");
}

} // namespace nio::tls
