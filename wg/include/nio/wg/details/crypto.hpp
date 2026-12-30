#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>

#include <nio/core/memory/secret.hpp>
#include <nio/wg/consts.hpp>

#include <openssl/types.h>

/*
The primitives of WireGuard over OpenSSL: X25519, BLAKE2s, keyed BLAKE2s, HMAC-BLAKE2s and the KDF made of it,
ChaCha20-Poly1305 and XChaCha20-Poly1305.

WireGuard 5.4: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.5.4
DH, Hash, Mac, Hmac, Kdf, Aead, Xaead and Timestamp are defined there.

A failure of OpenSSL that is not about the data (no memory, an algorithm missing from the build) is thrown as
core::error: the library can not work at all then.
*/
namespace nio::wg::details
{

using key_t = std::array<std::byte, key_size>;
inline constexpr std::size_t hash_size = 32;

using hash_t = std::array<std::byte, hash_size>;
using mac_t = std::array<std::byte, mac_size>;
using tai64n_t = std::array<std::byte, tai64n_size>;
using xnonce_t = std::array<std::byte, cookie_nonce_size>;

// RFC 7748 5: https://www.rfc-editor.org/rfc/rfc7748#section-5
// A new X25519 private key, clamped as decodeScalar25519 does it, so it is stored the way `wg genkey` writes it
core::secret_t<key_size> generate_private_key();
key_t public_key(const key_t& private_key);
/*
The shared secret of X25519. false: the peer's key is of a small order, the secret would be all zeros.

RFC 7748 6.1: https://www.rfc-editor.org/rfc/rfc7748#section-6.1
Both sides MAY check whether the secret is all zeros and abort if so; it is checked here.
*/
[[nodiscard]] bool dh(const key_t& private_key, const key_t& peer_public_key, key_t& shared);

// RFC 7693 4: https://www.rfc-editor.org/rfc/rfc7693#section-4
// BLAKE2s-256 of a ‖ b
hash_t hash(std::span<const std::byte> a, std::span<const std::byte> b = {});
// RFC 7693 3.3: https://www.rfc-editor.org/rfc/rfc7693#section-3.3
// BLAKE2s keyed with `key`, 16 bytes out: mac1, mac2 and the cookie
// Precondition: !key.empty() && key.size() <= 32
mac_t mac(std::span<const std::byte> key, std::span<const std::byte> data);
// RFC 2104 2: https://www.rfc-editor.org/rfc/rfc2104#section-2
// HMAC over BLAKE2s-256
hash_t hmac(std::span<const std::byte> key, std::span<const std::byte> data);
/*
The KDF of WireGuard: N outputs, N is 1, 2 or 3.

WireGuard 5.4: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.5.4
Kdf_n: τ0 = Hmac(key, input), τ1 = Hmac(τ0, 0x1), τi = Hmac(τ0, τ(i-1) ‖ i).

RFC 5869 2.2: https://www.rfc-editor.org/rfc/rfc5869#section-2.2
This is HKDF-Extract with `key` as the salt and `input` as the key material, then HKDF-Expand without info.
*/
template <std::size_t N>
std::array<hash_t, N> kdf(std::span<const std::byte> key, std::span<const std::byte> input);

/*
ChaCha20-Poly1305 with its key and an OpenSSL context kept: a transport key encrypts every packet of its session,
and the packets do not allocate. The nonce is 32 zero bits followed by the counter, little-endian.

RFC 8439 2.8: https://www.rfc-editor.org/rfc/rfc8439#section-2.8
AEAD_CHACHA20_POLY1305; the whitepaper cites RFC 7539, which this one obsoletes.

WireGuard 5.4: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.5.4
Aead: the nonce of WireGuard is 32 bits of zeros followed by the 64-bit little-endian counter.

`out` may be the same memory as the input (in place), but must not overlap it otherwise.
*/
struct aead_t
{
    explicit aead_t(const key_t& key);
    aead_t(aead_t&& rhs) noexcept;
    aead_t& operator=(aead_t&& rhs) noexcept;
    ~aead_t();

    // `out` is plaintext.size() + padding + aead_tag_size bytes: the ciphertext and the tag after it. `padding` zero
    // bytes (less than padding_multiple) are encrypted after the plaintext, as if it ended with them
    void seal(uint64_t counter, std::span<const std::byte> plaintext, std::span<const std::byte> aad, std::span<std::byte> out, std::size_t padding = 0);
    // `out` is ciphertext.size() - aead_tag_size bytes. false: the tag does not match, `out` is garbage then
    [[nodiscard]] bool open(uint64_t counter, std::span<const std::byte> ciphertext, std::span<const std::byte> aad, std::span<std::byte> out);

private:
    void reset() noexcept;

    EVP_CIPHER_CTX* ctx_ = nullptr;
    key_t key_ {};
};

// draft-irtf-cfrg-xchacha-03 2.2: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2.2
// HChaCha20: the subkey of XChaCha20 from a key and the first 16 bytes of its nonce
key_t hchacha20(const key_t& key, std::span<const std::byte, 16> nonce);

/*
XChaCha20-Poly1305, the cookie reply only. Same contract as aead_t::seal()/open().

draft-irtf-cfrg-xchacha-03 2: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2
The subkey from HChaCha20 and the last 8 bytes of the nonce, after 4 zero bytes, go to ChaCha20-Poly1305.
*/
void xaead_seal(const key_t& key, const xnonce_t& nonce, std::span<const std::byte> plaintext, std::span<const std::byte> aad, std::span<std::byte> out);
[[nodiscard]] bool xaead_open(const key_t& key, const xnonce_t& nonce, std::span<const std::byte> ciphertext, std::span<const std::byte> aad, std::span<std::byte> out);

/*
TAI64N label of a moment, as WireGuard writes it into the initiation.

WireGuard 5.4: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.5.4
Timestamp(): 8 bytes of big-endian seconds since 1970 TAI, then 4 bytes of big-endian nanoseconds.

TAI64: https://cr.yp.to/libtai/tai64.html#tai64
The label of the second s after the beginning of 1970 TAI is 2^62 + s.
*/
tai64n_t tai64n(std::chrono::system_clock::time_point tp);

void random_bytes(std::span<std::byte> out);
// Compares in a time that does not depend on where the bytes differ: for macs and tags
bool equal(std::span<const std::byte> a, std::span<const std::byte> b) noexcept;

}
