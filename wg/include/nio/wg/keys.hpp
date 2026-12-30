#pragma once

#include <array>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

#include <nio/core/memory/secret.hpp>
#include <nio/wg/consts.hpp>

namespace nio::wg
{

struct public_key_t;

/*
The key types are distinct so that a private key can not be passed where a public one is expected. In text they are
base64 of the 32 bytes, as WireGuard writes them (44 characters with one '='). from_base64() accepts only that
canonical form and gives nothing for anything else.
*/

// The own X25519 key of the client. Zeroed when it goes away
struct private_key_t
{
    core::secret_t<key_size> bytes {};

    // A new random key, clamped as `wg genkey` makes it
    static private_key_t generate();
    static std::optional<private_key_t> from_base64(std::string_view text);

    public_key_t public_key() const;
    std::string to_base64() const;
};

struct public_key_t
{
    std::array<std::byte, key_size> bytes {};

    static std::optional<public_key_t> from_base64(std::string_view text);
    std::string to_base64() const;

    bool operator==(const public_key_t&) const = default;
};

// The optional symmetric key mixed into the handshake; all zeros means none. Zeroed when it goes away
struct preshared_key_t
{
    core::secret_t<key_size> bytes {};

    static std::optional<preshared_key_t> from_base64(std::string_view text);
    std::string to_base64() const;
};

}
