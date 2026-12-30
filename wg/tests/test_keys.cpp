#include <type_traits>

#include <nio/wg/details/crypto.hpp>
#include <nio/wg/keys.hpp>

#include <gtest/gtest.h>

#include "hex.hpp"

using namespace nio::wg;

static_assert(std::is_aggregate_v<nio::core::secret_t<key_size>>);
static_assert(std::is_aggregate_v<private_key_t>);
static_assert(std::is_aggregate_v<preshared_key_t>);
static_assert(std::is_aggregate_v<public_key_t>);

namespace
{

// RFC 7748 6.1: https://www.rfc-editor.org/rfc/rfc7748#section-6.1
// Alice; base64 from Python's base64.b64encode
constexpr std::string_view alice_private = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
constexpr std::string_view alice_public = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";

}

TEST(Keys, PublicKeyOfAKnownPrivateKey)
{
    const auto priv = private_key_t::from_base64(alice_private);
    ASSERT_TRUE(priv);
    EXPECT_EQ(to_hex(priv->bytes), "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    EXPECT_EQ(priv->public_key().to_base64(), alice_public);
    EXPECT_EQ(priv->to_base64(), alice_private);
}

TEST(Keys, Base64RoundTrip)
{
    const auto pub = public_key_t::from_base64(alice_public);
    ASSERT_TRUE(pub);
    EXPECT_EQ(to_hex(pub->bytes), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    EXPECT_EQ(pub->to_base64(), alice_public);

    const auto psk = preshared_key_t::from_base64(alice_public);
    ASSERT_TRUE(psk);
    EXPECT_EQ(psk->to_base64(), alice_public);
}

TEST(Keys, GeneratedKeyMatchesItsPublicKey)
{
    const auto priv = private_key_t::generate();
    EXPECT_EQ(priv.public_key().bytes, details::public_key(priv.bytes));
    EXPECT_NE(priv.public_key(), private_key_t::generate().public_key());
}

TEST(Keys, OnlyTheCanonicalBase64IsAKey)
{
    EXPECT_FALSE(public_key_t::from_base64(""));
    EXPECT_FALSE(public_key_t::from_base64(alice_public.substr(1)));
    EXPECT_FALSE(public_key_t::from_base64(std::string(alice_public) + "A"));
    EXPECT_FALSE(public_key_t::from_base64("hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTm=="));
    EXPECT_FALSE(public_key_t::from_base64("hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTm!="));
    EXPECT_FALSE(public_key_t::from_base64("hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmp=")); // the 2 spare bits set
    EXPECT_FALSE(private_key_t::from_base64("hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTm o="));
}
