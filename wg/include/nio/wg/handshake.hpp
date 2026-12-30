#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <span>

#include <nio/wg/consts.hpp>
#include <nio/wg/details/crypto.hpp>
#include <nio/wg/keys.hpp>

namespace nio::wg
{

/*
The keys of a session that a handshake gave, with the indices that name it on both sides. Zeroed when it goes away.

WireGuard 5.4.5: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.5
*/
struct session_keys_t
{
    core::secret_t<key_size> send {};
    core::secret_t<key_size> receive {};
    // ours: the peer puts it into its messages to us
    uint32_t local_index = 0;
    // the peer's: we put it into our messages to the peer
    uint32_t remote_index = 0;
};

/*
The handshake of WireGuard (Noise IKpsk2) from the side of the initiator: makes the initiations, takes the response
or the cookie reply to the last of them. The time is given by the caller, who also decides when to retransmit.

Only the last initiation is answered: a new one forgets the one before, and a response is taken once. A message that
is not the answer (a wrong index, a bad mac1, a tag that does not match) changes nothing, so the right answer after
it is still taken.

WireGuard 5.4.2: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.2
The initiation.

WireGuard 5.4.3: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.3
The response.
*/
struct initiator
{
    // The constant parts of the handshake with this peer. nullopt: the peer's key is of a small order
    static std::optional<initiator> create(const private_key_t& own, const public_key_t& peer, const preshared_key_t& psk = {});

    /*
    A new initiation into `out`. `wall` is the time of day for the timestamp: it is made strictly greater than the
    one of the previous initiation, because the peer ignores one that is not. `now` decides whether the cookie is
    still fresh for mac2. false: the ephemeral key happened to be unusable, nothing was written.

    WireGuard 5.1: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.5.1
    The responder discards an initiation whose timestamp is not greater than the greatest it has seen.
    */
    [[nodiscard]] bool make_initiation(std::span<std::byte, initiation_size> out, std::chrono::system_clock::time_point wall, std::chrono::steady_clock::time_point now);

    // The keys of the new session if `datagram` is the response to the last initiation
    std::optional<session_keys_t> consume_response(std::span<const std::byte> datagram);

    // Takes the cookie from a cookie reply to the last initiation; the next initiations carry mac2 with it.
    // false: the message is not that reply
    bool consume_cookie_reply(std::span<const std::byte> datagram, std::chrono::steady_clock::time_point now);

    // The sender index of the last initiation
    uint32_t last_sender_index() const noexcept { return sender_index_; }

private:
    initiator() = default;

    void forget_attempt() noexcept;

    // the same for every handshake with this peer
    core::secret_t<key_size> own_private_ {};
    details::key_t own_public_ {};
    details::key_t peer_public_ {};
    core::secret_t<key_size> psk_ {};
    core::secret_t<key_size> static_static_ {};
    details::hash_t initial_chain_ {};
    details::hash_t initial_hash_ {};
    details::hash_t mac1_key_ {}; // of the peer: our messages carry it
    details::hash_t response_mac1_key_ {}; // ours: the responses carry it
    details::hash_t cookie_key_ {};

    // the last initiation
    bool waiting_ = false;
    uint32_t sender_index_ = 0;
    core::secret_t<key_size> ephemeral_private_ {};
    core::secret_t<details::hash_size> chain_ {};
    core::secret_t<details::hash_size> hash_ {};
    details::mac_t last_mac1_ {};
    std::chrono::system_clock::time_point last_timestamp_ {};

    std::optional<details::mac_t> cookie_;
    std::chrono::steady_clock::time_point cookie_received_ {};
};

}
