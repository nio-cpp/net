#include "nio/wg/details/crypto.hpp"

#include <functional>
#include <ranges>
#include <utility>

#include <nio/core/error.hpp>
#include <nio/core/invariant.hpp>
#include <nio/core/memory/bytes.hpp>
#include <nio/core/scope_exit.hpp>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>

namespace nio::wg::details
{

namespace
{
    [[noreturn]] void fail(const char* what)
    {
        const char* reason = ERR_reason_error_string(ERR_get_error());
        throw core::error("wg: {} failed: {}", what, reason ? reason : "no reason from OpenSSL");
    }

    // The memory of a byte container as OpenSSL takes it. By reference: the pointer is into the container's memory
    template <typename Bytes>
    const unsigned char* in(const Bytes& bytes) noexcept
    {
        return reinterpret_cast<const unsigned char*>(std::ranges::data(bytes));
    }

    template <typename Bytes>
    unsigned char* out_ptr(Bytes&& bytes) noexcept
    {
        return reinterpret_cast<unsigned char*>(std::ranges::data(bytes));
    }

    int length(std::span<const std::byte> s) noexcept
    {
        return static_cast<int>(s.size());
    }

    // WireGuard 5.4: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.5.4
    // 32 zero bits, then the counter: the nonce of ChaCha20-Poly1305 in WireGuard
    std::array<std::byte, 12> nonce_of(uint64_t counter) noexcept
    {
        std::array<std::byte, 12> nonce {};
        core::store_le<uint64_t>(std::span(nonce).subspan<4>(), counter);
        return nonce;
    }

    uint32_t rotl(uint32_t v, int n) noexcept
    {
        return (v << n) | (v >> (32 - n));
    }

    // RFC 8439 2.1: https://www.rfc-editor.org/rfc/rfc8439#section-2.1
    void quarter_round(std::array<uint32_t, 16>& x, int a, int b, int c, int d) noexcept
    {
        x[a] += x[b];
        x[d] = rotl(x[d] ^ x[a], 16);
        x[c] += x[d];
        x[b] = rotl(x[b] ^ x[c], 12);
        x[a] += x[b];
        x[d] = rotl(x[d] ^ x[a], 8);
        x[c] += x[d];
        x[b] = rotl(x[b] ^ x[c], 7);
    }
    bool same_or_apart(std::span<const std::byte> in, std::span<std::byte> out) noexcept
    {
        const std::less<const std::byte*> before;
        const std::byte* o = out.data();
        return in.data() == o || !before(o, in.data() + in.size()) || !before(in.data(), o + out.size());
    }
} // namespace

core::secret_t<key_size> generate_private_key()
{
    core::secret_t<key_size> key;
    random_bytes(key);
    key[0] &= std::byte { 248 };
    key[31] = (key[31] & std::byte { 127 }) | std::byte { 64 };
    return key;
}

key_t public_key(const key_t& private_key)
{
    EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, in(private_key), private_key.size());
    if (!pkey)
        fail("EVP_PKEY_new_raw_private_key");
    NIO_ON_SCOPE_EXIT
    {
        EVP_PKEY_free(pkey);
    };

    key_t pub;
    std::size_t len = pub.size();
    if (EVP_PKEY_get_raw_public_key(pkey, out_ptr(pub), &len) != 1 || len != pub.size())
        fail("EVP_PKEY_get_raw_public_key");
    return pub;
}

bool dh(const key_t& private_key, const key_t& peer_public_key, key_t& shared)
{
    EVP_PKEY* own = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, in(private_key), private_key.size());
    EVP_PKEY* peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, in(peer_public_key), peer_public_key.size());
    EVP_PKEY_CTX* ctx = own ? EVP_PKEY_CTX_new(own, nullptr) : nullptr;
    NIO_ON_SCOPE_EXIT
    {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(peer);
        EVP_PKEY_free(own);
    };
    if (!own || !peer || !ctx)
        fail("X25519 keys");

    // OpenSSL refuses to derive an all-zero secret, which is exactly the case WireGuard rejects
    std::size_t len = shared.size();
    const bool ok = EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, peer) == 1 && EVP_PKEY_derive(ctx, out_ptr(shared), &len) == 1 && len == shared.size();
    if (!ok) {
        ERR_clear_error();
        core::wipe(shared);
    }
    return ok;
}

hash_t hash(std::span<const std::byte> a, std::span<const std::byte> b)
{
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    NIO_ON_SCOPE_EXIT
    {
        EVP_MD_CTX_free(ctx);
    };

    hash_t out;
    unsigned int len = 0;
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_blake2s256(), nullptr) != 1 || EVP_DigestUpdate(ctx, a.data(), a.size()) != 1
        || EVP_DigestUpdate(ctx, b.data(), b.size()) != 1 || EVP_DigestFinal_ex(ctx, out_ptr(out), &len) != 1 || len != out.size())
        fail("BLAKE2s");
    return out;
}

mac_t mac(std::span<const std::byte> key, std::span<const std::byte> data)
{
    NIO_INVARIANT(!key.empty() && key.size() <= 32);

    std::size_t size = mac_size;
    const OSSL_PARAM params[] = {
        OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &size),
        OSSL_PARAM_construct_end(),
    };
    mac_t out;
    std::size_t len = 0;
    if (!EVP_Q_mac(nullptr, "BLAKE2SMAC", nullptr, nullptr, params, key.data(), key.size(), in(data), data.size(), out_ptr(out), out.size(), &len) || len != out.size())
        fail("BLAKE2SMAC");
    return out;
}

hash_t hmac(std::span<const std::byte> key, std::span<const std::byte> data)
{
    hash_t out;
    std::size_t len = 0;
    if (!EVP_Q_mac(nullptr, "HMAC", nullptr, "BLAKE2S-256", nullptr, key.data(), key.size(), in(data), data.size(), out_ptr(out), out.size(), &len) || len != out.size())
        fail("HMAC-BLAKE2s");
    return out;
}

template <std::size_t N>
std::array<hash_t, N> kdf(std::span<const std::byte> key, std::span<const std::byte> input)
{
    static_assert(N >= 1 && N <= 3);

    hash_t prk = hmac(key, input);
    NIO_ON_SCOPE_EXIT
    {
        core::wipe(prk);
    };

    // τi = HMAC(τ0, τ(i-1) ‖ i), with nothing before 1
    std::array<hash_t, N> out;
    std::array<std::byte, sizeof(hash_t) + 1> block;
    for (std::size_t i = 0; i < N; ++i) {
        std::size_t size = 0;
        if (i > 0) {
            std::ranges::copy(out[i - 1], block.begin());
            size = sizeof(hash_t);
        }
        block[size] = static_cast<std::byte>(i + 1);
        out[i] = hmac(prk, std::span(block).first(size + 1));
    }
    core::wipe(block);
    return out;
}

template std::array<hash_t, 1> kdf<1>(std::span<const std::byte>, std::span<const std::byte>);
template std::array<hash_t, 2> kdf<2>(std::span<const std::byte>, std::span<const std::byte>);
template std::array<hash_t, 3> kdf<3>(std::span<const std::byte>, std::span<const std::byte>);

aead_t::aead_t(const key_t& key)
    : ctx_(EVP_CIPHER_CTX_new())
    , key_(key)
{
    if (!ctx_)
        fail("EVP_CIPHER_CTX_new");
}

aead_t::aead_t(aead_t&& rhs) noexcept
    : ctx_(std::exchange(rhs.ctx_, nullptr))
    , key_(rhs.key_)
{
    core::wipe(rhs.key_);
}

aead_t& aead_t::operator=(aead_t&& rhs) noexcept
{
    if (&rhs == this)
        return *this;
    reset();
    std::swap(ctx_, rhs.ctx_);
    key_ = rhs.key_;
    core::wipe(rhs.key_);
    return *this;
}

aead_t::~aead_t()
{
    reset();
}

void aead_t::reset() noexcept
{
    EVP_CIPHER_CTX_free(std::exchange(ctx_, nullptr));
    core::wipe(key_);
}

void aead_t::seal(uint64_t counter, std::span<const std::byte> plaintext, std::span<const std::byte> aad, std::span<std::byte> out, std::size_t padding)
{
    NIO_INVARIANT(ctx_ && padding < padding_multiple && out.size() == plaintext.size() + padding + aead_tag_size);
    NIO_INVARIANT(same_or_apart(plaintext, out));
    static constexpr std::array<std::byte, padding_multiple> zeros {};

    const auto nonce = nonce_of(counter);
    int len = 0;
    if (EVP_EncryptInit_ex(ctx_, EVP_chacha20_poly1305(), nullptr, in(key_), in(nonce)) != 1)
        fail("ChaCha20-Poly1305 init");
    if (!aad.empty() && EVP_EncryptUpdate(ctx_, nullptr, &len, in(aad), length(aad)) != 1)
        fail("ChaCha20-Poly1305 aad");
    if (!plaintext.empty() && EVP_EncryptUpdate(ctx_, out_ptr(out), &len, in(plaintext), length(plaintext)) != 1)
        fail("ChaCha20-Poly1305 encrypt");
    const auto padding_out = out.subspan(plaintext.size(), padding);
    if (padding > 0 && EVP_EncryptUpdate(ctx_, out_ptr(padding_out), &len, in(std::span(zeros).first(padding)), static_cast<int>(padding)) != 1)
        fail("ChaCha20-Poly1305 padding");
    if (EVP_EncryptFinal_ex(ctx_, out_ptr(out), &len) != 1)
        fail("ChaCha20-Poly1305 final");
    if (EVP_CIPHER_CTX_ctrl(ctx_, EVP_CTRL_AEAD_GET_TAG, aead_tag_size, out_ptr(out.subspan(plaintext.size() + padding))) != 1)
        fail("ChaCha20-Poly1305 tag");
}

bool aead_t::open(uint64_t counter, std::span<const std::byte> ciphertext, std::span<const std::byte> aad, std::span<std::byte> out)
{
    NIO_INVARIANT(ctx_);
    if (ciphertext.size() < aead_tag_size)
        return false;
    NIO_INVARIANT(out.size() == ciphertext.size() - aead_tag_size);
    NIO_INVARIANT(same_or_apart(ciphertext, out));

    const auto encrypted = ciphertext.first(out.size());
    // the tag is copied out first: with `out` in place the ciphertext is overwritten while it is decrypted
    std::array<std::byte, aead_tag_size> tag;
    std::ranges::copy(ciphertext.subspan(out.size()), tag.begin());

    const auto nonce = nonce_of(counter);
    int len = 0;
    if (EVP_DecryptInit_ex(ctx_, EVP_chacha20_poly1305(), nullptr, in(key_), in(nonce)) != 1)
        fail("ChaCha20-Poly1305 init");
    if (!aad.empty() && EVP_DecryptUpdate(ctx_, nullptr, &len, in(aad), length(aad)) != 1)
        fail("ChaCha20-Poly1305 aad");
    if (!encrypted.empty() && EVP_DecryptUpdate(ctx_, out_ptr(out), &len, in(encrypted), length(encrypted)) != 1)
        fail("ChaCha20-Poly1305 decrypt");
    if (EVP_CIPHER_CTX_ctrl(ctx_, EVP_CTRL_AEAD_SET_TAG, aead_tag_size, out_ptr(std::span(tag))) != 1)
        fail("ChaCha20-Poly1305 tag");
    if (EVP_DecryptFinal_ex(ctx_, out_ptr(out), &len) != 1) {
        ERR_clear_error();
        return false;
    }
    return true;
}

key_t hchacha20(const key_t& key, std::span<const std::byte, 16> nonce)
{
    /*
    draft-irtf-cfrg-xchacha-03 2.2: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2.2
    "expand 32-byte k", the key, the nonce: the state of ChaCha20 with the nonce in place of counter and nonce.
    */
    std::array<uint32_t, 16> x = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 };
    for (std::size_t i = 0; i < 8; ++i)
        x[4 + i] = core::load_le<uint32_t>(std::span(key).subspan(i * 4).first<4>());
    for (std::size_t i = 0; i < 4; ++i)
        x[12 + i] = core::load_le<uint32_t>(nonce.subspan(i * 4).first<4>());

    for (int round = 0; round < 10; ++round) {
        quarter_round(x, 0, 4, 8, 12);
        quarter_round(x, 1, 5, 9, 13);
        quarter_round(x, 2, 6, 10, 14);
        quarter_round(x, 3, 7, 11, 15);
        quarter_round(x, 0, 5, 10, 15);
        quarter_round(x, 1, 6, 11, 12);
        quarter_round(x, 2, 7, 8, 13);
        quarter_round(x, 3, 4, 9, 14);
    }

    // unlike a ChaCha20 block, the input is not added back: the first and the last row are the subkey
    key_t subkey;
    for (std::size_t i = 0; i < 4; ++i) {
        core::store_le<uint32_t>(std::span(subkey).subspan(i * 4).first<4>(), x[i]);
        core::store_le<uint32_t>(std::span(subkey).subspan(16 + i * 4).first<4>(), x[12 + i]);
    }
    core::wipe(std::as_writable_bytes(std::span(x)));
    return subkey;
}

void xaead_seal(const key_t& key, const xnonce_t& nonce, std::span<const std::byte> plaintext, std::span<const std::byte> aad, std::span<std::byte> out)
{
    // the last 8 bytes of the nonce take the place of the counter in the nonce of ChaCha20-Poly1305
    aead_t aead(hchacha20(key, std::span(nonce).first<16>()));
    aead.seal(core::load_le<uint64_t>(std::span(nonce).subspan<16>()), plaintext, aad, out);
}

bool xaead_open(const key_t& key, const xnonce_t& nonce, std::span<const std::byte> ciphertext, std::span<const std::byte> aad, std::span<std::byte> out)
{
    aead_t aead(hchacha20(key, std::span(nonce).first<16>()));
    return aead.open(core::load_le<uint64_t>(std::span(nonce).subspan<16>()), ciphertext, aad, out);
}

tai64n_t tai64n(std::chrono::system_clock::time_point tp)
{
    using namespace std::chrono;
    const auto since_epoch = tp.time_since_epoch();
    const auto secs = floor<seconds>(since_epoch);
    const auto nanos = duration_cast<nanoseconds>(since_epoch - secs);

    /*
    2^62 marks TAI64, and 37 s is the offset of TAI from UTC since 2017.

    WireGuard 5.1: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.5.1
    The timestamp need not be accurate, only greater for every initiation to the peer: the peer drops an
    initiation whose timestamp is not greater than the greatest it has seen from this key.
    */
    tai64n_t out;
    core::store_be<uint64_t>(std::span(out).first<8>(), (uint64_t { 1 } << 62) + 37 + static_cast<uint64_t>(secs.count()));
    core::store_be<uint32_t>(std::span(out).subspan<8>(), static_cast<uint32_t>(nanos.count()));
    return out;
}

void random_bytes(std::span<std::byte> out)
{
    if (RAND_bytes(out_ptr(out), length(out)) != 1)
        fail("RAND_bytes");
}

bool equal(std::span<const std::byte> a, std::span<const std::byte> b) noexcept
{
    return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

}
