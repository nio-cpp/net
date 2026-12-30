#pragma once

#include <cstddef>
#include <span>

#include <nio/core/string/zstring_view.hpp>
#include <nio/tls/details/openssl_fwd.hpp>

namespace nio::tls
{

/*
Roots for `tls_verify`; copies share one store

    tls::trust_store roots;
    roots.add_pem_file("/etc/pki/tls/certs/ca-bundle.crt");
    tls::tls_transport transport(e, std::move(socket), tls, tls::tls_role::client,
        { .verify = tls::tls_verify { .roots = roots, .identity = "example.com" } });
*/
struct trust_store
{
    // Empty: nothing is trusted
    trust_store();

    trust_store(const trust_store& other) noexcept;
    trust_store& operator=(const trust_store& other) noexcept;

    ~trust_store();

    // false: not a certificate in DER
    bool add_der(std::span<const std::byte> certificate);

    // false: the file is not read or has no certificate
    bool add_pem_file(core::zstring_view path);

    std::size_t size() const;

    // owned by this
    X509_STORE* native() const noexcept { return store_; }

private:
    X509_STORE* store_;
};

}
