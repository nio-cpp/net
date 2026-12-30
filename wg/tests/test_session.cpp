#include <chrono>
#include <type_traits>
#include <vector>

#include <nio/core/memory/bytes.hpp>
#include <nio/wg/messages.hpp>
#include <nio/wg/session.hpp>

#include <gtest/gtest.h>

#include "responder.hpp"

using namespace nio;
using namespace nio::wg;

static_assert(std::is_aggregate_v<session_keys_t>);

namespace
{

const std::chrono::steady_clock::time_point now { std::chrono::seconds(1000) };

struct pair_t
{
    session_t client;
    session_t server;

    pair_t()
        : client(keys(1, 2, 0x11, 0x22), now)
        , server(keys(2, 1, 0x22, 0x11), now)
    {
    }

    static session_keys_t keys(uint32_t local, uint32_t remote, unsigned char send, unsigned char receive)
    {
        session_keys_t k;
        k.send.fill(static_cast<std::byte>(send));
        k.receive.fill(static_cast<std::byte>(receive));
        k.local_index = local;
        k.remote_index = remote;
        return k;
    }
};

std::vector<std::byte> encrypt(session_t& session, std::span<const std::byte> packet, std::size_t mtu = 1420)
{
    std::vector<std::byte> out(transport_size(packet.size(), mtu));
    EXPECT_TRUE(session.encrypt(packet, out));
    return out;
}

}

TEST(ReplayWindow, EachCounterOnce)
{
    replay_window_t w;
    EXPECT_TRUE(w.accept(0));
    EXPECT_TRUE(w.accept(1));
    EXPECT_FALSE(w.accept(1));
    EXPECT_FALSE(w.accept(0));
}

TEST(ReplayWindow, LateButInTheWindow)
{
    replay_window_t w;
    EXPECT_TRUE(w.accept(100));
    EXPECT_TRUE(w.accept(50));
    EXPECT_FALSE(w.accept(50));
    EXPECT_TRUE(w.accept(99));
}

TEST(ReplayWindow, TooOld)
{
    replay_window_t w;
    const uint64_t top = 20000;
    EXPECT_TRUE(w.accept(top));
    EXPECT_TRUE(w.accept(top - replay_window_t::window_size + 1));
    EXPECT_FALSE(w.accept(top - replay_window_t::window_size));
    EXPECT_FALSE(w.accept(0));
}

TEST(ReplayWindow, JumpForwardClearsTheReusedBlocks)
{
    replay_window_t w;
    for (uint64_t c = 0; c < 200; ++c)
        ASSERT_TRUE(w.accept(c));
    EXPECT_TRUE(w.accept(replay_window_t::bits + 10)); // the same block slot as 10, a new counter
    EXPECT_TRUE(w.accept(replay_window_t::bits + 11));
    EXPECT_FALSE(w.accept(replay_window_t::bits + 11));

    EXPECT_TRUE(w.accept(1'000'000));
    EXPECT_TRUE(w.accept(1'000'000 - 1));
}

TEST(ReplayWindow, NotPastTheLimit)
{
    replay_window_t w;
    EXPECT_FALSE(w.accept(reject_after_messages));
    EXPECT_TRUE(w.accept(reject_after_messages - 1));
}

TEST(Session, TransportSize)
{
    EXPECT_EQ(transport_size(0, 1420), keepalive_size);
    EXPECT_EQ(transport_size(84, 1420), 16u + 96 + 16);
    EXPECT_EQ(transport_size(1419, 1420), 16u + 1420 + 16); // padded up to the MTU, not to 1424
    EXPECT_EQ(transport_size(1420, 1420), 16u + 1420 + 16);
    EXPECT_EQ(transport_size(1421, 1420), 16u + 1421 + 16);
    EXPECT_EQ(transport_size(1408, 1420), 16u + 1408 + 16);
}

TEST(Session, PacketGoesThroughWithItsPadding)
{
    pair_t p;
    const auto packet = core::to_bytes("an IP packet of thirty-two bytes");
    auto datagram = encrypt(p.client, packet);

    const auto header = parse_transport_header(datagram);
    ASSERT_TRUE(header);
    EXPECT_EQ(header->receiver_index, 2u);
    EXPECT_EQ(header->counter, 0u);
    EXPECT_EQ(p.client.send_counter(), 1u);

    const auto got = p.server.decrypt(datagram);
    ASSERT_TRUE(got);
    EXPECT_EQ(core::to_string_view(*got), core::to_string_view(packet));
}

TEST(Session, PaddingIsZeros)
{
    pair_t p;
    auto datagram = encrypt(p.client, core::to_bytes("abc"));
    ASSERT_EQ(datagram.size(), transport_header_size + 16 + aead_tag_size);

    const auto got = p.server.decrypt(datagram);
    ASSERT_TRUE(got);
    ASSERT_EQ(got->size(), 16u);
    EXPECT_EQ(core::to_string_view(got->first(3)), "abc");
    for (std::byte b : got->subspan(3))
        EXPECT_EQ(b, std::byte { 0 });
}

TEST(Session, Keepalive)
{
    pair_t p;
    auto datagram = encrypt(p.client, {});
    EXPECT_EQ(datagram.size(), keepalive_size);
    const auto got = p.server.decrypt(datagram);
    ASSERT_TRUE(got);
    EXPECT_TRUE(got->empty());
}

TEST(Session, BothDirections)
{
    pair_t p;
    auto to_server = encrypt(p.client, core::to_bytes("ping"));
    auto to_client = encrypt(p.server, core::to_bytes("pong"));
    EXPECT_TRUE(p.server.decrypt(to_server));
    EXPECT_TRUE(p.client.decrypt(to_client));

    // a session does not take its own messages: another index, another key
    auto own = encrypt(p.client, core::to_bytes("ping"));
    EXPECT_FALSE(p.client.decrypt(own));
}

TEST(Session, ReplayAndOutOfOrder)
{
    pair_t p;
    auto first = encrypt(p.client, core::to_bytes("1"));
    auto second = encrypt(p.client, core::to_bytes("2"));
    const auto first_copy = first;

    EXPECT_TRUE(p.server.decrypt(second));
    EXPECT_TRUE(p.server.decrypt(first));

    auto again = first_copy;
    EXPECT_FALSE(p.server.decrypt(again));
}

TEST(Session, ForgedMessagesAreRefusedAndDoNotMoveTheWindow)
{
    pair_t p;
    auto real = encrypt(p.client, core::to_bytes("real"));

    auto forged = real;
    core::store_le<uint64_t>(std::span(forged).subspan<8, 8>(), 1'000'000);
    EXPECT_FALSE(p.server.decrypt(forged));

    auto changed = real;
    changed[transport_header_size] ^= std::byte { 1 };
    EXPECT_FALSE(p.server.decrypt(changed));

    auto wrong_index = real;
    core::store_le<uint32_t>(std::span(wrong_index).subspan<4, 4>(), 7);
    EXPECT_FALSE(p.server.decrypt(wrong_index));

    EXPECT_TRUE(p.server.decrypt(real));
}

TEST(Session, FromAHandshake)
{
    const auto client_key = private_key_t::generate();
    responder_t server;
    server.initiator_key = client_key.public_key();
    auto client = initiator::create(client_key, server.own.public_key());
    ASSERT_TRUE(client);

    std::array<std::byte, initiation_size> init;
    ASSERT_TRUE(client->make_initiation(init, std::chrono::system_clock::now(), now));
    const auto answer = server.answer(init);
    ASSERT_TRUE(answer);
    const auto keys = client->consume_response(answer->response);
    ASSERT_TRUE(keys);

    session_t client_session(*keys, now);
    session_t server_session(answer->keys, now);

    auto to_server = encrypt(client_session, core::to_bytes("ping"));
    const auto got = server_session.decrypt(to_server);
    ASSERT_TRUE(got);
    EXPECT_EQ(core::to_string_view(got->first(4)), "ping");

    auto to_client = encrypt(server_session, core::to_bytes("pong"));
    EXPECT_TRUE(client_session.decrypt(to_client));
}
