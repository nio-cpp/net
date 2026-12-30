#pragma once

#include <algorithm>
#include <array>
#include <optional>
#include <span>
#include <string_view>

#include <nio/core/memory/bytes.hpp>
#include <nio/wg/details/crypto.hpp>
#include <nio/wg/handshake.hpp>
#include <nio/wg/keys.hpp>
#include <nio/wg/messages.hpp>

/*
Written from the whitepaper apart from the initiator, so that the two meet only on the wire

WireGuard 5.4: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.5.4
the responder's side of the initiation, the response and the cookie reply
*/
struct responder_t
{
    nio::wg::private_key_t own = nio::wg::private_key_t::generate();
    nio::wg::public_key_t initiator_key;
    nio::wg::preshared_key_t psk;
    // the server is under load: an initiation needs a valid mac2, otherwise it gets a cookie reply
    bool under_load = false;

    struct answer_t
    {
        nio::wg::session_keys_t keys;
        std::array<std::byte, nio::wg::response_size> response;
    };

    // `source` is the address of the initiator, the cookie binds to it; nullopt: the initiation is refused
    std::optional<answer_t> answer(std::span<const std::byte> datagram, std::span<const std::byte> source = {})
    {
        using namespace nio::wg;
        const auto m = parse_initiation(datagram);
        if (!m)
            return std::nullopt;
        const auto own_public = own.public_key().bytes;
        if (!details::equal(m->mac1, details::mac(details::hash(text(label_mac1), own_public), datagram.first(initiation_t::mac1_offset))))
            return std::nullopt;
        if (under_load && !details::equal(m->mac2, details::mac(cookie_of(source), datagram.first(initiation_t::mac2_offset))))
            return std::nullopt;

        details::hash_t chain = details::hash(text(construction));
        details::hash_t hash = details::hash(details::hash(chain, text(identifier)), own_public);
        details::key_t shared;

        chain = details::kdf<1>(chain, m->ephemeral)[0];
        hash = details::hash(hash, m->ephemeral);

        if (!details::dh(own.bytes, m->ephemeral, shared))
            return std::nullopt;
        auto [c1, k1] = details::kdf<2>(chain, shared);
        chain = c1;
        details::key_t static_key;
        if (!details::aead_t(k1).open(0, m->encrypted_static, hash, static_key) || static_key != initiator_key.bytes)
            return std::nullopt;
        hash = details::hash(hash, m->encrypted_static);

        if (!details::dh(own.bytes, static_key, shared))
            return std::nullopt;
        auto [c2, k2] = details::kdf<2>(chain, shared);
        chain = c2;
        details::tai64n_t timestamp;
        if (!details::aead_t(k2).open(0, m->encrypted_timestamp, hash, timestamp))
            return std::nullopt;
        // big-endian, so the bytes compare as the numbers
        if (last_timestamp && !std::ranges::lexicographical_compare(*last_timestamp, timestamp))
            return std::nullopt;
        last_timestamp = timestamp;
        hash = details::hash(hash, m->encrypted_timestamp);

        response_t r;
        const auto ephemeral = details::generate_private_key();
        r.ephemeral = details::public_key(ephemeral);
        chain = details::kdf<1>(chain, r.ephemeral)[0];
        hash = details::hash(hash, r.ephemeral);
        if (!details::dh(ephemeral, m->ephemeral, shared))
            return std::nullopt;
        chain = details::kdf<1>(chain, shared)[0];
        if (!details::dh(ephemeral, static_key, shared))
            return std::nullopt;
        chain = details::kdf<1>(chain, shared)[0];
        auto [c3, tau, k3] = details::kdf<3>(chain, psk.bytes);
        chain = c3;
        hash = details::hash(hash, tau);
        details::aead_t(k3).seal(0, {}, hash, r.encrypted_nothing);

        r.sender_index = next_index++;
        r.receiver_index = m->sender_index;
        answer_t a;
        write(r, a.response);
        r.mac1 = details::mac(details::hash(text(label_mac1), initiator_key.bytes), std::span(a.response).first(response_t::mac1_offset));
        write(r, a.response);

        // the responder receives with the first key and sends with the second
        auto [t1, t2] = details::kdf<2>(chain, {});
        a.keys.receive = { t1 };
        a.keys.send = { t2 };
        a.keys.local_index = r.sender_index;
        a.keys.remote_index = m->sender_index;
        return a;
    }

    std::array<std::byte, nio::wg::cookie_reply_size> cookie_reply(std::span<const std::byte> datagram, std::span<const std::byte> source = {})
    {
        using namespace nio::wg;
        const auto m = parse_initiation(datagram);
        cookie_reply_t r;
        r.receiver_index = m->sender_index;
        details::random_bytes(r.nonce);
        const auto cookie = cookie_of(source);
        details::xaead_seal(details::hash(text(label_cookie), own.public_key().bytes), r.nonce, cookie, m->mac1, r.encrypted_cookie);
        std::array<std::byte, cookie_reply_size> out;
        write(r, out);
        return out;
    }

private:
    static std::span<const std::byte> text(std::string_view s) { return nio::core::to_bytes(s); }

    nio::wg::details::mac_t cookie_of(std::span<const std::byte> source) { return nio::wg::details::mac(cookie_secret, source); }

    nio::wg::details::key_t cookie_secret = nio::wg::details::generate_private_key();
    std::optional<nio::wg::details::tai64n_t> last_timestamp;
    uint32_t next_index = 0x1000;
};
