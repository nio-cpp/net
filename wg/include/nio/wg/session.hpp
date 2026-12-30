#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include <nio/wg/consts.hpp>
#include <nio/wg/details/crypto.hpp>
#include <nio/wg/handshake.hpp>

namespace nio::wg
{

/*
The counters received in a session: each is accepted once, and only if it is not more than window_size behind the
greatest one seen. Older ones and repeats are replays.

RFC 6479 2: https://www.rfc-editor.org/rfc/rfc6479#section-2
A ring of blocks of bits: one block is the one being rotated in, so the window is one block less than the ring.
*/
struct replay_window_t
{
    static constexpr std::size_t bits = 8192;
    // the last block of the bitmap is the one being rotated in, so it does not count
    static constexpr uint64_t window_size = bits - 64;

    // Records the counter if it may be accepted
    // NOTE: only for a message whose tag matched, otherwise a forged counter would move the window
    [[nodiscard]] bool accept(uint64_t counter) noexcept;

private:
    std::array<uint64_t, bits / 64> blocks_ {};
    uint64_t greatest_ = 0;
};

// The size of the transport message for a packet: the packet is padded with zeros to a multiple of 16, but not
// past the MTU (a packet already bigger than the MTU is not padded)
std::size_t transport_size(std::size_t packet_size, std::size_t mtu) noexcept;

/*
The keys of one session and what goes with them: the counter of the sent messages and the window of the received
ones. The caller decides when the session is too old to use.

WireGuard 5.4.6: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.6
The counter of a message is the nonce of its encryption and goes up by one with every message.
*/
struct session_t
{
    session_t(const session_keys_t& keys, std::chrono::steady_clock::time_point created);

    uint32_t local_index() const noexcept { return local_index_; }
    uint32_t remote_index() const noexcept { return remote_index_; }
    std::chrono::steady_clock::time_point created() const noexcept { return created_; }
    // the counter of the next message to send, so also how many were sent
    uint64_t send_counter() const noexcept { return send_counter_; }

    // A transport message with `packet` into `out`, which is transport_size() of it: the header, the packet with its
    // padding encrypted, the tag. An empty packet is a keepalive. false: the counters are spent, nothing was
    // written, the session must not send any more
    [[nodiscard]] bool encrypt(std::span<const std::byte> packet, std::span<std::byte> out);

    // Decrypts a transport message to this session in place. The packet with its padding is returned as a part of
    // `datagram`, empty for a keepalive. nullopt: not a transport message to this session, the tag does not match,
    // or the counter is a replay
    std::optional<std::span<std::byte>> decrypt(std::span<std::byte> datagram);

private:
    details::aead_t send_;
    details::aead_t receive_;
    uint32_t local_index_;
    uint32_t remote_index_;
    std::chrono::steady_clock::time_point created_;
    uint64_t send_counter_ = 0;
    replay_window_t window_;
};

}
