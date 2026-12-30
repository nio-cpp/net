#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

/*
WireGuard has no RFC: the protocol is described by the whitepaper, draft revision e2da747 of June 1, 2020, at its
static link; the references to it name its sections: https://www.wireguard.com/papers/wireguard.pdf
*/
namespace nio::wg
{

// WireGuard 5.4: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.5.4
// The first byte of every message, followed by three zero bytes
enum struct message_type_e : uint8_t
{
    initiation = 1,
    response = 2,
    cookie_reply = 3,
    transport = 4,
};

std::string_view to_string(message_type_e type) noexcept;

inline constexpr std::size_t key_size = 32;
inline constexpr std::size_t aead_tag_size = 16;
inline constexpr std::size_t mac_size = 16;
// WireGuard 5.1: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.5.1
inline constexpr std::size_t tai64n_size = 12;
inline constexpr std::size_t cookie_nonce_size = 24;

/*
The sizes of the messages on the wire.

WireGuard 5.4.2: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.2

WireGuard 5.4.3: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.3

WireGuard 5.4.7: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.7
*/
inline constexpr std::size_t initiation_size = 148;
inline constexpr std::size_t response_size = 92;
inline constexpr std::size_t cookie_reply_size = 64;
// WireGuard 5.4.6: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsubsection.5.4.6
// type and reserved, receiver index, counter; the encrypted packet and its tag follow
inline constexpr std::size_t transport_header_size = 16;
// WireGuard 6.5: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.6.5
// a transport message with nothing inside
inline constexpr std::size_t keepalive_size = transport_header_size + aead_tag_size;
// the packet inside a transport message is padded with zeros to a multiple of this
inline constexpr std::size_t padding_multiple = 16;

// A session is renewed after so many messages sent
inline constexpr uint64_t rekey_after_messages = 1ULL << 60;
/*
A session never sends or accepts a counter past the limit.

WireGuard 6.2: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.6.2
After Reject-After-Messages (2^64 - 2^13 - 1, section 6.1) the peer refuses the messages of the session.
*/
inline constexpr uint64_t reject_after_messages = ~0ULL - 8192 - 1;

// WireGuard 5.4: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.5.4
// The strings mixed into the handshake
inline constexpr std::string_view construction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
inline constexpr std::string_view identifier = "WireGuard v1 zx2c4 Jason@zx2c4.com";
inline constexpr std::string_view label_mac1 = "mac1----";
inline constexpr std::string_view label_cookie = "cookie--";

}
