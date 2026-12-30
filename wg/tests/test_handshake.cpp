#include <array>
#include <chrono>

#include <nio/core/memory/bytes.hpp>
#include <nio/wg/handshake.hpp>
#include <nio/wg/messages.hpp>

#include <gtest/gtest.h>

#include "responder.hpp"

using namespace nio;
using namespace nio::wg;
using namespace std::chrono_literals;

namespace
{

using initiation_bytes = std::array<std::byte, initiation_size>;

const std::chrono::system_clock::time_point wall { std::chrono::seconds(1'800'000'000) };
const std::chrono::steady_clock::time_point now { std::chrono::seconds(1000) };

struct pair_t
{
    private_key_t client_key = private_key_t::generate();
    responder_t server;
    initiator client;

    explicit pair_t(const preshared_key_t& client_psk = {}, const preshared_key_t& server_psk = {})
        : client(make(client_key, server, client_psk))
    {
        server.initiator_key = client_key.public_key();
        server.psk = server_psk;
    }

    static initiator make(const private_key_t& own, const responder_t& server, const preshared_key_t& psk)
    {
        auto i = initiator::create(own, server.own.public_key(), psk);
        EXPECT_TRUE(i);
        return *i;
    }

    initiation_bytes initiation(std::chrono::system_clock::time_point at = wall, std::chrono::steady_clock::time_point mono = now)
    {
        initiation_bytes out;
        EXPECT_TRUE(client.make_initiation(out, at, mono));
        return out;
    }
};

}

TEST(Handshake, BothSidesGetTheSameKeys)
{
    pair_t p;
    const auto init = p.initiation();
    EXPECT_EQ(message_type(init), message_type_e::initiation);

    const auto answer = p.server.answer(init);
    ASSERT_TRUE(answer);
    const auto keys = p.client.consume_response(answer->response);
    ASSERT_TRUE(keys);

    EXPECT_EQ(keys->send, answer->keys.receive);
    EXPECT_EQ(keys->receive, answer->keys.send);
    EXPECT_NE(keys->send, keys->receive);
    EXPECT_EQ(keys->local_index, answer->keys.remote_index);
    EXPECT_EQ(keys->remote_index, answer->keys.local_index);
    EXPECT_EQ(keys->local_index, p.client.last_sender_index());
}

TEST(Handshake, NoMac2WithoutACookie)
{
    pair_t p;
    const auto init = p.initiation();
    EXPECT_EQ(parse_initiation(init)->mac2, (std::array<std::byte, mac_size> {}));
}

// the peer ignores an initiation whose timestamp is not greater than the last one; the clock may stand still or go back
TEST(Handshake, TimestampGrowsEvenIfTheClockDoesNot)
{
    pair_t p;
    const auto first = p.initiation(wall);
    ASSERT_TRUE(p.server.answer(first));
    EXPECT_TRUE(p.server.answer(p.initiation(wall)));
    EXPECT_TRUE(p.server.answer(p.initiation(wall - 1h)));
    EXPECT_FALSE(p.server.answer(first));
}

TEST(Handshake, OnlyTheLastInitiationIsAnswered)
{
    pair_t p;
    const auto old_answer = p.server.answer(p.initiation());
    ASSERT_TRUE(old_answer);
    const auto new_answer = p.server.answer(p.initiation());
    ASSERT_TRUE(new_answer);

    EXPECT_FALSE(p.client.consume_response(old_answer->response));
    EXPECT_TRUE(p.client.consume_response(new_answer->response));
    EXPECT_FALSE(p.client.consume_response(new_answer->response));
}

TEST(Handshake, AnyChangedByteOfTheResponseIsRefusedAndTheRealOneIsStillTaken)
{
    pair_t p;
    const auto answer = p.server.answer(p.initiation());
    ASSERT_TRUE(answer);

    // up to mac2: the responder does not use the cookie, mac2 is not checked
    for (std::size_t i = 0; i < response_t::mac2_offset; ++i) {
        auto forged = answer->response;
        forged[i] ^= std::byte { 0x01 };
        EXPECT_FALSE(p.client.consume_response(forged)) << "byte " << i;
    }
    EXPECT_TRUE(p.client.consume_response(answer->response));
}

TEST(Handshake, AnotherServerKeyIsRefusedByTheServer)
{
    pair_t p;
    responder_t stranger;
    stranger.initiator_key = p.client_key.public_key();
    EXPECT_FALSE(stranger.answer(p.initiation())); // mac1 is of another key
}

TEST(Handshake, PresharedKeyMustBeTheSame)
{
    const auto psk = preshared_key_t::from_base64("hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=");
    ASSERT_TRUE(psk);

    pair_t same(*psk, *psk);
    auto answer = same.server.answer(same.initiation());
    ASSERT_TRUE(answer);
    EXPECT_TRUE(same.client.consume_response(answer->response));

    pair_t differ(*psk, {});
    answer = differ.server.answer(differ.initiation());
    ASSERT_TRUE(answer); // the psk is mixed only into the response
    EXPECT_FALSE(differ.client.consume_response(answer->response));
}

TEST(Handshake, CookieGivesMac2UntilItIsOld)
{
    pair_t p;
    p.server.under_load = true;
    const auto source = core::to_bytes("10.0.0.2:51820");

    const auto first = p.initiation(wall, now);
    EXPECT_FALSE(p.server.answer(first, source));
    const auto reply = p.server.cookie_reply(first, source);
    EXPECT_EQ(message_type(reply), message_type_e::cookie_reply);
    ASSERT_TRUE(p.client.consume_cookie_reply(reply, now));

    const auto with_cookie = p.initiation(wall, now + 10s);
    const auto answer = p.server.answer(with_cookie, source);
    ASSERT_TRUE(answer);
    EXPECT_TRUE(p.client.consume_response(answer->response));

    // a cookie binds to the address
    EXPECT_FALSE(p.server.answer(p.initiation(wall, now + 20s), core::to_bytes("10.0.0.3:51820")));

    const auto late = p.initiation(wall, now + 115s);
    EXPECT_EQ(parse_initiation(late)->mac2, (std::array<std::byte, mac_size> {}));
}

TEST(Handshake, CookieReplyMustAnswerTheLastInitiation)
{
    pair_t p;
    const auto first = p.initiation();
    const auto reply = p.server.cookie_reply(first);
    const auto newer = p.initiation();
    EXPECT_NE(parse_initiation(newer)->sender_index, parse_initiation(first)->sender_index);
    EXPECT_FALSE(p.client.consume_cookie_reply(reply, now));

    const auto last = p.initiation();
    auto forged = p.server.cookie_reply(last);
    forged[40] ^= std::byte { 1 };
    EXPECT_FALSE(p.client.consume_cookie_reply(forged, now));
    EXPECT_TRUE(p.client.consume_cookie_reply(p.server.cookie_reply(last), now));
}

TEST(Handshake, SmallOrderPeerKeyIsRefused)
{
    EXPECT_FALSE(initiator::create(private_key_t::generate(), public_key_t {}));
}
