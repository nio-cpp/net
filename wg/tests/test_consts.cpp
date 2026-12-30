#include <nio/wg/consts.hpp>

#include <gtest/gtest.h>

using namespace nio::wg;

namespace
{

// type and three reserved bytes
constexpr std::size_t type_size = 4;
constexpr std::size_t index_size = 4;

}

TEST(Consts, MessageSizesAreTheSumsOfTheirFields)
{
    EXPECT_EQ(initiation_size, type_size + index_size + key_size + (key_size + aead_tag_size) + (tai64n_size + aead_tag_size) + mac_size + mac_size);
    EXPECT_EQ(response_size, type_size + index_size + index_size + key_size + aead_tag_size + mac_size + mac_size);
    EXPECT_EQ(cookie_reply_size, type_size + index_size + cookie_nonce_size + mac_size + aead_tag_size);
    EXPECT_EQ(keepalive_size, 32u);
}

TEST(Consts, MessageTypeNames)
{
    EXPECT_EQ(to_string(message_type_e::initiation), "initiation");
    EXPECT_EQ(to_string(message_type_e::transport), "transport");
}
