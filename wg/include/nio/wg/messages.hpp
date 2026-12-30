#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include <nio/wg/consts.hpp>

/*
The four messages of WireGuard on the wire: the fields as structs, and the conversion between them and the bytes of
a datagram. Integers are little-endian. The first four bytes are the type and three zero bytes: the type is read as
one 32-bit word, so a datagram with anything in the reserved bytes is not a message.

WireGuard 5.4: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.5.4
All integers are little-endian unless said otherwise.

WireGuard 5.4.6: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.6
The three reserved zero bytes make the first four bytes readable together as one little-endian integer.

mac1 and mac2 are computed over the message bytes before them, so their offsets are given too.
*/
namespace nio::wg
{

// WireGuard 5.4.2: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.2
struct initiation_t
{
    uint32_t sender_index = 0;
    std::array<std::byte, key_size> ephemeral {};
    std::array<std::byte, key_size + aead_tag_size> encrypted_static {};
    std::array<std::byte, tai64n_size + aead_tag_size> encrypted_timestamp {};
    std::array<std::byte, mac_size> mac1 {};
    std::array<std::byte, mac_size> mac2 {};

    bool operator==(const initiation_t&) const = default;

    static constexpr std::size_t mac1_offset = 116;
    static constexpr std::size_t mac2_offset = mac1_offset + mac_size;
};

// WireGuard 5.4.3: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.3
struct response_t
{
    uint32_t sender_index = 0;
    uint32_t receiver_index = 0;
    std::array<std::byte, key_size> ephemeral {};
    std::array<std::byte, aead_tag_size> encrypted_nothing {};
    std::array<std::byte, mac_size> mac1 {};
    std::array<std::byte, mac_size> mac2 {};

    bool operator==(const response_t&) const = default;

    static constexpr std::size_t mac1_offset = 60;
    static constexpr std::size_t mac2_offset = mac1_offset + mac_size;
};

// WireGuard 5.4.7: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.7
struct cookie_reply_t
{
    uint32_t receiver_index = 0;
    std::array<std::byte, cookie_nonce_size> nonce {};
    std::array<std::byte, mac_size + aead_tag_size> encrypted_cookie {};

    bool operator==(const cookie_reply_t&) const = default;
};

// WireGuard 5.4.6: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.6
// The header of a transport message; the encrypted packet and its tag follow it
struct transport_header_t
{
    uint32_t receiver_index = 0;
    uint64_t counter = 0;

    bool operator==(const transport_header_t&) const = default;
};

static_assert(initiation_t::mac2_offset + mac_size == initiation_size);
static_assert(response_t::mac2_offset + mac_size == response_size);

// The type of a datagram if it is a message of WireGuard: a known type, zero reserved bytes, the size of that type
// (a transport message is at least a header and a tag)
std::optional<message_type_e> message_type(std::span<const std::byte> datagram) noexcept;

// nullopt if the datagram is not a message of this type, see message_type()
std::optional<initiation_t> parse_initiation(std::span<const std::byte> datagram) noexcept;
std::optional<response_t> parse_response(std::span<const std::byte> datagram) noexcept;
std::optional<cookie_reply_t> parse_cookie_reply(std::span<const std::byte> datagram) noexcept;
std::optional<transport_header_t> parse_transport_header(std::span<const std::byte> datagram) noexcept;

void write(const initiation_t& message, std::span<std::byte, initiation_size> out) noexcept;
void write(const response_t& message, std::span<std::byte, response_size> out) noexcept;
void write(const cookie_reply_t& message, std::span<std::byte, cookie_reply_size> out) noexcept;
void write(const transport_header_t& header, std::span<std::byte, transport_header_size> out) noexcept;

}
