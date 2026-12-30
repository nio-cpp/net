#include <chrono>
#include <optional>
#include <vector>

#include <nio/core/memory/bytes.hpp>
#include <nio/io/datagram_batch.hpp>
#include <nio/wg/messages.hpp>
#include <nio/wg/tunnel.hpp>

#include <gtest/gtest.h>

#include "responder.hpp"

using namespace nio;
using namespace nio::wg;
using namespace std::chrono_literals;

namespace
{

const time_point t0 { std::chrono::seconds(1000) };

std::vector<std::byte> ipv4(std::size_t payload, unsigned char fill = 0xab)
{
    std::vector<std::byte> p(20 + payload, static_cast<std::byte>(fill));
    p[0] = std::byte { 0x45 };
    core::store_be<uint16_t>(std::span(p).subspan<2, 2>(), static_cast<uint16_t>(p.size()));
    return p;
}

std::vector<std::byte> ipv6(std::size_t payload)
{
    std::vector<std::byte> p(40 + payload, std::byte { 0xcd });
    p[0] = std::byte { 0x60 };
    core::store_be<uint16_t>(std::span(p).subspan<4, 2>(), static_cast<uint16_t>(payload));
    return p;
}

struct server_t
{
    responder_t responder;
    std::optional<session_t> session;
    std::optional<session_t> old_session;

    std::vector<std::byte> answer(std::span<const std::byte> initiation, time_point now)
    {
        auto a = responder.answer(initiation);
        EXPECT_TRUE(a);
        old_session = std::move(session);
        session.emplace(a->keys, now);
        return { a->response.begin(), a->response.end() };
    }

    // the result keeps the padding
    std::optional<std::vector<std::byte>> decrypt(std::span<const std::byte> datagram)
    {
        std::vector<std::byte> copy(datagram.begin(), datagram.end());
        const auto packet = session->decrypt(copy);
        if (!packet)
            return std::nullopt;
        return std::vector<std::byte>(packet->begin(), packet->end());
    }

    std::vector<std::byte> encrypt(std::span<const std::byte> packet, session_t& with)
    {
        std::vector<std::byte> out(transport_size(packet.size(), 1420));
        EXPECT_TRUE(with.encrypt(packet, out));
        return out;
    }

    std::vector<std::byte> encrypt(std::span<const std::byte> packet) { return encrypt(packet, *session); }
};

struct fixture_t
{
    private_key_t client_key = private_key_t::generate();
    server_t server;
    std::optional<tunnel> client;
    io::datagram_vector out;

    explicit fixture_t(settings_t settings = {})
    {
        server.responder.initiator_key = client_key.public_key();
        client = tunnel::create(client_key, server.responder.own.public_key(), settings);
        EXPECT_TRUE(client);
    }

    std::vector<message_type_e> sent_types()
    {
        std::vector<message_type_e> types;
        for (std::size_t i = 0; i < out.count(); ++i)
            types.push_back(*message_type(out[i]));
        return types;
    }

    std::vector<std::byte> take(std::size_t i) { return { out[i].begin(), out[i].end() }; }

    receive_result receive(std::vector<std::byte> datagram, time_point now)
    {
        // the tunnel decrypts in place, the result points into it: keep it alive in the fixture
        received_ = std::move(datagram);
        return client->receive(received_, out, now);
    }

    // a handshake at `now`: the client starts it, the server answers; the confirming keepalive is left in `out`.
    // With a session older than rekey_after_time the start goes over it first, the initiation is the last datagram
    void handshake(time_point now)
    {
        out.clear();
        client->start(out, now);
        const auto types = sent_types();
        ASSERT_FALSE(types.empty());
        ASSERT_EQ(types.back(), message_type_e::initiation);
        auto response = server.answer(take(out.count() - 1), now);
        out.clear();
        ASSERT_TRUE(std::holds_alternative<nothing_t>(receive(response, now)));
    }

    int run_until(time_point until)
    {
        int initiations = 0;
        for (time_point next = client->next_deadline(); next <= until; next = client->next_deadline()) {
            out.clear();
            client->tick(out, next);
            for (auto type : sent_types())
                initiations += type == message_type_e::initiation;
        }
        return initiations;
    }

private:
    std::vector<std::byte> received_;
};

settings_t quiet()
{
    settings_t s;
    s.persistent_keepalive = {};
    return s;
}

}

TEST(Tunnel, FirstPacketStartsAHandshakeAndGoesAfterIt)
{
    fixture_t f;
    const auto packet = ipv4(44);
    f.client->send(packet, f.out, t0);
    ASSERT_EQ(f.sent_types(), std::vector { message_type_e::initiation });
    EXPECT_FALSE(f.client->status(t0).up);

    auto response = f.server.answer(f.take(0), t0);
    f.out.clear();
    EXPECT_TRUE(std::holds_alternative<nothing_t>(f.receive(response, t0 + 10ms)));

    ASSERT_EQ(f.sent_types(), std::vector { message_type_e::transport });
    const auto got = f.server.decrypt(f.take(0));
    ASSERT_TRUE(got);
    EXPECT_TRUE(std::ranges::equal(std::span(*got).first(packet.size()), packet));

    const auto status = f.client->status(t0 + 10ms);
    EXPECT_TRUE(status.up);
    EXPECT_EQ(status.last_handshake, t0 + 10ms);
}

TEST(Tunnel, KeepaliveConfirmsTheSessionWhenNothingWaits)
{
    fixture_t f;
    f.handshake(t0);
    ASSERT_EQ(f.out.count(), 1u);
    EXPECT_EQ(f.out[0].size(), keepalive_size);
    const auto got = f.server.decrypt(f.take(0));
    ASSERT_TRUE(got);
    EXPECT_TRUE(got->empty());
}

TEST(Tunnel, PacketsAfterTheHandshakeGoAtOnce)
{
    fixture_t f;
    f.handshake(t0);
    f.out.clear();
    f.client->send(ipv4(10), f.out, t0 + 1s);
    f.client->send(ipv4(20), f.out, t0 + 1s);
    ASSERT_EQ(f.sent_types(), (std::vector { message_type_e::transport, message_type_e::transport }));
    EXPECT_TRUE(f.server.decrypt(f.take(0)));
    EXPECT_TRUE(f.server.decrypt(f.take(1)));
}

TEST(Tunnel, ReceivedPacketLosesItsPadding)
{
    fixture_t f;
    f.handshake(t0);

    const auto v4 = ipv4(1); // 21 bytes, padded to 32
    auto result = f.receive(f.server.encrypt(v4), t0 + 1s);
    ASSERT_TRUE(std::holds_alternative<received_packet_t>(result));
    EXPECT_TRUE(std::ranges::equal(std::get<received_packet_t>(result).packet, v4));

    const auto v6 = ipv6(3);
    result = f.receive(f.server.encrypt(v6), t0 + 1s);
    ASSERT_TRUE(std::holds_alternative<received_packet_t>(result));
    EXPECT_TRUE(std::ranges::equal(std::get<received_packet_t>(result).packet, v6));

    EXPECT_TRUE(std::holds_alternative<nothing_t>(f.receive(f.server.encrypt({}), t0 + 1s)));

    const std::vector<std::byte> garbage(30, std::byte { 0x11 });
    result = f.receive(f.server.encrypt(garbage), t0 + 1s);
    ASSERT_TRUE(std::holds_alternative<rejected_t>(result));
    EXPECT_EQ(std::get<rejected_t>(result).reason, reject_reason_e::invalid_packet);
}

TEST(Tunnel, WhatIsRejected)
{
    fixture_t f;
    auto reason = [&](std::vector<std::byte> datagram) {
        const auto r = f.receive(std::move(datagram), t0 + 1s);
        return std::holds_alternative<rejected_t>(r) ? std::optional(std::get<rejected_t>(r).reason) : std::nullopt;
    };

    EXPECT_EQ(reason(std::vector<std::byte>(10)), reject_reason_e::malformed);

    std::vector<std::byte> initiation(initiation_size);
    write(initiation_t {}, std::span(initiation).first<initiation_size>());
    EXPECT_EQ(reason(initiation), reject_reason_e::unexpected);

    EXPECT_EQ(reason(std::vector<std::byte>(response_size)), reject_reason_e::malformed); // type 0

    f.client->start(f.out, t0);
    std::vector<std::byte> response(response_size);
    write(response_t {}, std::span(response).first<response_size>());
    EXPECT_EQ(reason(response), reject_reason_e::stale_handshake);

    f.handshake(t0 + 6s); // after rekey_timeout: one initiation per 5 s
    auto transport = f.server.encrypt(ipv4(5));
    auto unknown = transport;
    core::store_le<uint32_t>(std::span(unknown).subspan<4, 4>(), f.server.session->local_index() + 1000);
    EXPECT_EQ(reason(unknown), reject_reason_e::unknown_session);
    auto forged = transport;
    forged[transport_header_size] ^= std::byte { 1 };
    EXPECT_EQ(reason(forged), reject_reason_e::not_authentic);
    EXPECT_FALSE(reason(transport));
    EXPECT_EQ(reason(transport), reject_reason_e::not_authentic);
}

TEST(Tunnel, OneInitiationPerRekeyTimeout)
{
    fixture_t f(quiet());
    f.client->send(ipv4(1), f.out, t0);
    f.client->send(ipv4(2), f.out, t0 + 1s);
    f.client->send(ipv4(3), f.out, t0 + 4s);
    EXPECT_EQ(f.sent_types(), std::vector { message_type_e::initiation });

    auto response = f.server.answer(f.take(0), t0 + 4s);
    f.out.clear();
    f.receive(response, t0 + 4s);
    EXPECT_EQ(f.out.count(), 3u);
}

TEST(Tunnel, QueueKeepsTheNewest)
{
    settings_t s = quiet();
    s.queue_limit = 2;
    fixture_t f(s);
    f.client->send(ipv4(1, 1), f.out, t0);
    f.client->send(ipv4(1, 2), f.out, t0);
    f.client->send(ipv4(1, 3), f.out, t0);
    auto response = f.server.answer(f.take(0), t0);
    f.out.clear();
    f.receive(response, t0);
    ASSERT_EQ(f.out.count(), 2u);
    EXPECT_EQ((*f.server.decrypt(f.take(0)))[20], std::byte { 2 });
    EXPECT_EQ((*f.server.decrypt(f.take(1)))[20], std::byte { 3 });
}

TEST(Tunnel, RetransmitAfterRekeyTimeoutWithJitter)
{
    fixture_t f(quiet());
    f.client->send(ipv4(7), f.out, t0);
    const auto first = f.client->next_deadline();
    EXPECT_GE(first, t0 + 5s);
    EXPECT_LE(first, t0 + 5333ms);
}

// 5 s apart until 90 s after the first: 17 retransmits, then the handshake and its packets are given up
TEST(Tunnel, RetransmitsThenGivesUp)
{
    settings_t s = quiet();
    s.rekey_timeout_jitter = {};
    fixture_t f(s);
    f.client->send(ipv4(7), f.out, t0);

    EXPECT_EQ(f.run_until(t0 + 5min), 17);
    // only the timer that forgets the keys is left
    EXPECT_GT(f.client->next_deadline(), t0 + 5min);

    // the packet was dropped: a new handshake confirms with a keepalive only
    f.handshake(t0 + 6min);
    ASSERT_EQ(f.out.count(), 1u);
    EXPECT_EQ(f.out[0].size(), keepalive_size);
}

TEST(Tunnel, RekeyAttemptTimeBoundsRetransmits)
{
    settings_t s = quiet();
    s.rekey_timeout_jitter = {};
    s.rekey_attempt_time = 12s;
    fixture_t f(s);
    f.client->send(ipv4(7), f.out, t0);
    // at 5 s and 10 s; at 15 s it is given up
    EXPECT_EQ(f.run_until(t0 + 5min), 2);
    EXPECT_GT(f.client->next_deadline(), t0 + 5min);
}

TEST(Tunnel, PassiveKeepaliveAfterReceivedData)
{
    fixture_t f(quiet());
    f.handshake(t0);
    f.out.clear();
    f.receive(f.server.encrypt(ipv4(4)), t0 + 1s);
    EXPECT_EQ(f.client->next_deadline(), t0 + 11s);

    f.client->tick(f.out, t0 + 11s);
    ASSERT_EQ(f.out.count(), 1u);
    EXPECT_EQ(f.out[0].size(), keepalive_size);
}

TEST(Tunnel, NoPassiveKeepaliveIfDataWentBack)
{
    fixture_t f(quiet());
    f.handshake(t0);
    f.receive(f.server.encrypt(ipv4(4)), t0 + 1s);
    f.client->send(ipv4(4), f.out, t0 + 2s);
    f.out.clear();
    f.client->tick(f.out, t0 + 11s);
    EXPECT_EQ(f.out.count(), 0u);
}

TEST(Tunnel, NewHandshakeWhenTheDataIsNotAnswered)
{
    fixture_t f(quiet());
    f.handshake(t0);
    f.out.clear();
    f.client->send(ipv4(4), f.out, t0 + 1s);
    // 10 s of keepalive and 5 s of rekey, plus up to 333 ms
    EXPECT_EQ(f.run_until(t0 + 16s - 1ms), 0);
    EXPECT_EQ(f.run_until(t0 + 16400ms), 1);
}

TEST(Tunnel, AnsweredDataNeedsNoNewHandshake)
{
    fixture_t f(quiet());
    f.handshake(t0);
    f.client->send(ipv4(4), f.out, t0 + 1s);
    f.receive(f.server.encrypt(ipv4(4)), t0 + 2s);
    f.client->send(ipv4(4), f.out, t0 + 3s);
    f.receive(f.server.encrypt(ipv4(4)), t0 + 4s);
    EXPECT_EQ(f.run_until(t0 + 60s), 0);
}

TEST(Tunnel, RekeyAfter120sOnSend)
{
    fixture_t f(quiet());
    f.handshake(t0);
    f.out.clear();
    f.client->send(ipv4(4), f.out, t0 + 119s);
    EXPECT_EQ(f.sent_types(), std::vector { message_type_e::transport });
    f.out.clear();
    f.client->send(ipv4(4), f.out, t0 + 121s);
    EXPECT_EQ(f.sent_types(), (std::vector { message_type_e::transport, message_type_e::initiation }));
}

TEST(Tunnel, RekeyBeforeTheEndWhenThePeerTalks)
{
    fixture_t f(quiet());
    f.handshake(t0);
    f.out.clear();
    f.receive(f.server.encrypt(ipv4(4)), t0 + 164s);
    EXPECT_EQ(f.out.count(), 0u);
    f.receive(f.server.encrypt(ipv4(4)), t0 + 166s);
    EXPECT_EQ(f.sent_types(), std::vector { message_type_e::initiation });
    f.out.clear();
    f.receive(f.server.encrypt(ipv4(4)), t0 + 172s);
    EXPECT_EQ(f.out.count(), 0u);
}

TEST(Tunnel, OldSessionIsNotUsed)
{
    fixture_t f(quiet());
    f.handshake(t0);
    f.out.clear();
    f.client->send(ipv4(4), f.out, t0 + 181s);
    EXPECT_EQ(f.sent_types(), std::vector { message_type_e::initiation });
    EXPECT_FALSE(f.client->status(t0 + 181s).up);

    const auto r = f.receive(f.server.encrypt(ipv4(4)), t0 + 181s);
    ASSERT_TRUE(std::holds_alternative<rejected_t>(r));
    EXPECT_EQ(std::get<rejected_t>(r).reason, reject_reason_e::unknown_session);
}

TEST(Tunnel, PreviousSessionStillReceives)
{
    fixture_t f(quiet());
    f.handshake(t0);
    f.handshake(t0 + 130s);
    EXPECT_TRUE(std::holds_alternative<received_packet_t>(f.receive(f.server.encrypt(ipv4(4), *f.server.old_session), t0 + 131s)));
    EXPECT_TRUE(std::holds_alternative<received_packet_t>(f.receive(f.server.encrypt(ipv4(4)), t0 + 131s)));
}

TEST(Tunnel, PersistentKeepalive)
{
    fixture_t f; // 30 s
    f.handshake(t0);
    EXPECT_EQ(f.client->next_deadline(), t0 + 30s);
    f.out.clear();
    f.client->tick(f.out, t0 + 30s);
    ASSERT_EQ(f.out.count(), 1u);
    EXPECT_EQ(f.out[0].size(), keepalive_size);
    EXPECT_EQ(f.client->next_deadline(), t0 + 60s);
}

TEST(Tunnel, KeysAreForgottenAfterThreeRejectTimes)
{
    fixture_t f(quiet());
    f.handshake(t0);
    EXPECT_EQ(f.client->next_deadline(), t0 + 540s);
    f.client->tick(f.out, t0 + 540s);
    EXPECT_FALSE(f.client->status(t0 + 540s).up);
    EXPECT_EQ(f.client->next_deadline(), time_point::max());
}

TEST(Tunnel, Counters)
{
    fixture_t f(quiet());
    f.handshake(t0);
    f.receive(f.server.encrypt(ipv4(4)), t0 + 1s);
    const auto s = f.client->status(t0 + 1s);
    EXPECT_EQ(s.tx_bytes, initiation_size + keepalive_size);
    EXPECT_EQ(s.rx_bytes, response_size + transport_size(24, 1420));
}
