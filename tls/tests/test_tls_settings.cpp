#include "gtest/gtest.h"
#include "nio/tls/error.hpp"
#include "nio/tls/tls_settings.hpp"

namespace
{

TEST(tls_settings, set_groups_accepts_known_groups)
{
    nio::tls::tls_settings tls;
    EXPECT_NO_THROW(tls.set_groups("X25519:secp256r1"));
}

TEST(tls_settings, set_groups_rejects_an_unknown_group)
{
    nio::tls::tls_settings tls;
    EXPECT_THROW(tls.set_groups("NoSuchGroup"), nio::tls::error);
}

TEST(tls_settings, set_ciphersuites_accepts_known_suites)
{
    nio::tls::tls_settings tls;
    EXPECT_NO_THROW(tls.set_ciphersuites("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"));
}

TEST(tls_settings, set_ciphersuites_rejects_only_unknown_suites)
{
    nio::tls::tls_settings tls;
    EXPECT_THROW(tls.set_ciphersuites("NoSuchSuite"), nio::tls::error);
}

}
