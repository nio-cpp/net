#include "nio/tls/trust_store.hpp"

#include <utility>

#include <nio/core/scope_exit.hpp>
#include <nio/tls/error.hpp>

#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

namespace nio::tls
{

trust_store::trust_store()
    : store_(X509_STORE_new())
{
    if (!store_)
        throw tls::error("[tls] X509_STORE_new failed");
}

trust_store::trust_store(const trust_store& other) noexcept
    : store_(other.store_)
{
    X509_STORE_up_ref(store_);
}

trust_store& trust_store::operator=(const trust_store& other) noexcept
{
    trust_store copy(other);
    std::swap(store_, copy.store_);
    return *this;
}

trust_store::~trust_store()
{
    X509_STORE_free(store_);
}

bool trust_store::add_der(std::span<const std::byte> certificate)
{
    const auto* data = reinterpret_cast<const unsigned char*>(certificate.data());
    X509* parsed = d2i_X509(nullptr, &data, static_cast<long>(certificate.size()));
    if (!parsed)
        return false;
    // the store takes its own reference; a certificate already there is not an error
    const bool added = data == reinterpret_cast<const unsigned char*>(certificate.data() + certificate.size()) && X509_STORE_add_cert(store_, parsed) == 1;
    X509_free(parsed);
    ERR_clear_error();
    return added;
}

std::size_t trust_store::size() const
{
    STACK_OF(X509)* certificates = X509_STORE_get1_all_certs(store_);
    NIO_ON_SCOPE_EXIT
    {
        sk_X509_pop_free(certificates, X509_free);
    };
    return certificates ? static_cast<std::size_t>(sk_X509_num(certificates)) : 0;
}

bool trust_store::add_pem_file(core::zstring_view path)
{
    const bool added = X509_STORE_load_file(store_, path.c_str()) == 1;
    ERR_clear_error();
    return added;
}

}
