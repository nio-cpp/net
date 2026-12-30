#include "nio/wg/handshake.hpp"

#include <algorithm>
#include <array>

#include <nio/core/memory/bytes.hpp>
#include <nio/core/scope_exit.hpp>

#include "nio/wg/messages.hpp"

namespace nio::wg
{

namespace
{
    // how long a cookie is used for mac2: the peer made it before we got it and changes its secret every two minutes,
    // so a cookie close to that age is likely stale already
    constexpr std::chrono::seconds cookie_lifetime { 120 - 5 };

    std::span<const std::byte> text(std::string_view s) noexcept
    {
        return core::to_bytes(s);
    }

    // WireGuard 5.4: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.5.4
    // C = KDF1(C, input)
    void mix_key(details::hash_t& chain, std::span<const std::byte> input)
    {
        chain = details::kdf<1>(chain, input)[0];
    }

    // (C, κ) = KDF2(C, input): the next chaining key and a key to encrypt with
    details::key_t mix_key_and_take(details::hash_t& chain, std::span<const std::byte> input)
    {
        auto [next, key] = details::kdf<2>(chain, input);
        chain = next;
        core::wipe(next);
        return key;
    }

    // H = Hash(H ‖ data)
    void mix_hash(details::hash_t& hash, std::span<const std::byte> data)
    {
        hash = details::hash(hash, data);
    }

    uint32_t random_index()
    {
        std::array<std::byte, 4> bytes;
        details::random_bytes(bytes);
        return core::load_le<uint32_t>(bytes);
    }
} // namespace

std::optional<initiator> initiator::create(const private_key_t& own, const public_key_t& peer, const preshared_key_t& psk)
{
    initiator i;
    i.own_private_ = own.bytes;
    i.own_public_ = own.public_key().bytes;
    i.peer_public_ = peer.bytes;
    i.psk_ = psk.bytes;
    if (!details::dh(i.own_private_, i.peer_public_, i.static_static_))
        return std::nullopt;

    // WireGuard 5.4.2: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.2
    // C = Hash(Construction), H = Hash(Hash(C ‖ Identifier) ‖ Spub_r)
    i.initial_chain_ = details::hash(text(construction));
    i.initial_hash_ = details::hash(details::hash(i.initial_chain_, text(identifier)), i.peer_public_);
    i.mac1_key_ = details::hash(text(label_mac1), i.peer_public_);
    i.response_mac1_key_ = details::hash(text(label_mac1), i.own_public_);
    i.cookie_key_ = details::hash(text(label_cookie), i.peer_public_);
    return i;
}

void initiator::forget_attempt() noexcept
{
    waiting_ = false;
    core::wipe(ephemeral_private_);
    core::wipe(chain_);
    core::wipe(hash_);
}

bool initiator::make_initiation(std::span<std::byte, initiation_size> out, std::chrono::system_clock::time_point wall, std::chrono::steady_clock::time_point now)
{
    forget_attempt();

    initiation_t m;
    core::secret_t<details::hash_size> chain { initial_chain_ };
    core::secret_t<details::hash_size> hash { initial_hash_ };
    const auto ephemeral = details::generate_private_key();
    core::secret_t<key_size> shared;

    // WireGuard 5.4.2: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.2
    // e: C = KDF1(C, Epub_i), H = Hash(H ‖ Epub_i)
    m.ephemeral = details::public_key(ephemeral);
    mix_key(chain, m.ephemeral);
    mix_hash(hash, m.ephemeral);

    // es: (C, κ) = KDF2(C, DH(Epriv_i, Spub_r)), the static key encrypted with κ
    if (!details::dh(ephemeral, peer_public_, shared))
        return false;
    details::key_t key = mix_key_and_take(chain, shared);
    details::aead_t(key).seal(0, own_public_, hash, m.encrypted_static);
    mix_hash(hash, m.encrypted_static);

    // ss: (C, κ) = KDF2(C, DH(Spriv_i, Spub_r)), the timestamp encrypted with κ
    key = mix_key_and_take(chain, static_static_);
    wall = std::max(wall, last_timestamp_ + std::chrono::system_clock::duration(1));
    details::aead_t(key).seal(0, details::tai64n(wall), hash, m.encrypted_timestamp);
    core::wipe(key);
    mix_hash(hash, m.encrypted_timestamp);

    m.sender_index = random_index();
    write(m, out); // the macs are zeros yet

    // WireGuard 5.4.4: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.4
    // mac1 over everything before it; mac2 over everything before it, mac1 included, and only with a fresh cookie
    m.mac1 = details::mac(mac1_key_, out.first<initiation_t::mac1_offset>());
    std::ranges::copy(m.mac1, out.subspan<initiation_t::mac1_offset, mac_size>().begin());
    if (cookie_ && now - cookie_received_ < cookie_lifetime) {
        m.mac2 = details::mac(*cookie_, out.first<initiation_t::mac2_offset>());
        std::ranges::copy(m.mac2, out.subspan<initiation_t::mac2_offset, mac_size>().begin());
    }

    waiting_ = true;
    sender_index_ = m.sender_index;
    ephemeral_private_ = ephemeral;
    chain_ = chain;
    hash_ = hash;
    last_mac1_ = m.mac1;
    last_timestamp_ = wall;
    return true;
}

std::optional<session_keys_t> initiator::consume_response(std::span<const std::byte> datagram)
{
    const auto m = parse_response(datagram);
    if (!waiting_ || !m || m->receiver_index != sender_index_)
        return std::nullopt;
    // WireGuard 5.3: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.5.3
    // a message with an invalid mac1 is always rejected
    if (!details::equal(m->mac1, details::mac(response_mac1_key_, datagram.first(response_t::mac1_offset))))
        return std::nullopt;

    // on copies: a forged response must not spoil the attempt
    auto chain = chain_;
    auto hash = hash_;
    core::secret_t<key_size> shared;

    // WireGuard 5.4.3: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.3
    // e: C = KDF1(C, Epub_r), H = Hash(H ‖ Epub_r)
    mix_key(chain, m->ephemeral);
    mix_hash(hash, m->ephemeral);

    // ee and se: C = KDF1(C, DH(Epriv_i, Epub_r)), C = KDF1(C, DH(Spriv_i, Epub_r))
    if (!details::dh(ephemeral_private_, m->ephemeral, shared))
        return std::nullopt;
    mix_key(chain, shared);
    if (!details::dh(own_private_, m->ephemeral, shared))
        return std::nullopt;
    mix_key(chain, shared);

    // psk: (C, τ, κ) = KDF3(C, Q), H = Hash(H ‖ τ); the empty message encrypted with κ proves the peer has all keys
    auto [next, tau, key] = details::kdf<3>(chain, psk_);
    NIO_ON_SCOPE_EXIT
    {
        core::wipe(next);
        core::wipe(tau);
        core::wipe(key);
    };
    chain = { next };
    mix_hash(hash, tau);
    std::array<std::byte, 0> nothing;
    if (!details::aead_t(key).open(0, m->encrypted_nothing, hash, nothing))
        return std::nullopt;

    // WireGuard 5.4.5: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.5
    // (Tsend, Trecv) = KDF2(C, ε)
    auto [send, receive] = details::kdf<2>(chain, {});
    session_keys_t keys { .send = { send }, .receive = { receive }, .local_index = sender_index_, .remote_index = m->sender_index };
    core::wipe(send);
    core::wipe(receive);

    forget_attempt();
    return keys;
}

bool initiator::consume_cookie_reply(std::span<const std::byte> datagram, std::chrono::steady_clock::time_point now)
{
    const auto m = parse_cookie_reply(datagram);
    if (!waiting_ || !m || m->receiver_index != sender_index_)
        return false;

    // WireGuard 5.4.7: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.7
    // the cookie is encrypted with the mac1 of our message as the associated data
    details::mac_t cookie;
    if (!details::xaead_open(cookie_key_, m->nonce, m->encrypted_cookie, last_mac1_, cookie))
        return false;
    cookie_ = cookie;
    cookie_received_ = now;
    return true;
}

}
