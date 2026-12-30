#include <algorithm>
#include <array>
#include <chrono>
#include <string_view>

#include <nio/core/memory/bytes.hpp>
#include <nio/wg/details/crypto.hpp>

#include <gtest/gtest.h>

#include "hex.hpp"

using namespace nio;
using namespace nio::wg;

namespace
{

std::span<const std::byte> text(std::string_view s)
{
    return core::to_bytes(s);
}

details::key_t counting_key()
{
    details::key_t key;
    for (std::size_t i = 0; i < key.size(); ++i)
        key[i] = static_cast<std::byte>(i);
    return key;
}

}

// RFC 7693 B: https://www.rfc-editor.org/rfc/rfc7693#appendix-B
TEST(Crypto, Blake2sOfAbc)
{
    EXPECT_EQ(to_hex(details::hash(text("abc"))), "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
}

TEST(Crypto, HashOfTwoPartsIsHashOfTheirConcatenation)
{
    // hashlib.blake2s(b'abcd')
    EXPECT_EQ(to_hex(details::hash(text("ab"), text("cd"))), "716748cce97a0abc942e1d491bc25102f5b6ff71ee62a86abd605a6c40120169");
}

// Keyed BLAKE2s with a 16-byte digest has no published vector; the expected value is from Python:
// hashlib.blake2s(b'WireGuard', key=bytes(range(32)), digest_size=16)
TEST(Crypto, Mac)
{
    EXPECT_EQ(to_hex(details::mac(counting_key(), text("WireGuard"))), "c44bc1a201f2ff374d10eda15244ad8a");
}

// hmac.new(bytes(range(32)), b'abc', hashlib.blake2s)
TEST(Crypto, Hmac)
{
    EXPECT_EQ(to_hex(details::hmac(counting_key(), text("abc"))), "82623be5bc0a391b24dce53e67d028eff92d586de0485ac37822e597d049c74f");
}

// τ0 = HMAC(key, input), τi = HMAC(τ0, τ(i-1) ‖ i), computed in Python as above
TEST(Crypto, KdfGivesTheSamePrefixForEveryN)
{
    const auto k3 = details::kdf<3>(counting_key(), text("input"));
    EXPECT_EQ(to_hex(k3[0]), "87b7f70b24183c6db5dc4f6d9f4c47cdb203321aa2a0bef714896adb3107a040");
    EXPECT_EQ(to_hex(k3[1]), "538a02e1eb2e31b7e4d4b82476d1fe2acf50085d3fb584537279195f5d1f5824");
    EXPECT_EQ(to_hex(k3[2]), "9ad858025593be88de0f9442a589cfe84a88dc19e4753d93684d1c5efc4837f9");

    const auto k2 = details::kdf<2>(counting_key(), text("input"));
    const auto k1 = details::kdf<1>(counting_key(), text("input"));
    EXPECT_EQ(k2[0], k3[0]);
    EXPECT_EQ(k2[1], k3[1]);
    EXPECT_EQ(k1[0], k3[0]);
}

// RFC 7748 6.1: https://www.rfc-editor.org/rfc/rfc7748#section-6.1
TEST(Crypto, X25519)
{
    const auto alice = array_from_hex<32>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const auto bob = array_from_hex<32>("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");

    const auto alice_pub = details::public_key(alice);
    const auto bob_pub = details::public_key(bob);
    EXPECT_EQ(to_hex(alice_pub), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    EXPECT_EQ(to_hex(bob_pub), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");

    details::key_t a {};
    details::key_t b {};
    ASSERT_TRUE(details::dh(alice, bob_pub, a));
    ASSERT_TRUE(details::dh(bob, alice_pub, b));
    EXPECT_EQ(to_hex(a), "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    EXPECT_EQ(a, b);
}

TEST(Crypto, X25519RefusesASmallOrderPeerKey)
{
    details::key_t shared {};
    EXPECT_FALSE(details::dh(details::generate_private_key(), details::key_t {}, shared));
}

TEST(Crypto, GeneratedPrivateKeyIsClamped)
{
    const auto key = details::generate_private_key();
    EXPECT_EQ(key[0] & std::byte { 7 }, std::byte { 0 });
    EXPECT_EQ(key[31] & std::byte { 0xc0 }, std::byte { 0x40 });
}

// ChaCha20Poly1305(bytes(range(32))).encrypt(b'\0' * 4 + struct.pack('<Q', 0x0102030405060708), b'hello wireguard', b'aad'),
// the `cryptography` package: checks the nonce layout of WireGuard
TEST(Crypto, AeadNonceIsZerosAndLittleEndianCounter)
{
    details::aead_t aead(counting_key());
    const auto plain = text("hello wireguard");
    std::vector<std::byte> out(plain.size() + aead_tag_size);
    aead.seal(0x0102030405060708, plain, text("aad"), out);
    EXPECT_EQ(to_hex(out), "982cc188c4199d7116ce4db9120a05f535fd9fd7934dcb0b99a1bcef922ae2");
}

// an empty message is only the tag: that is a keepalive and the encrypted_nothing of the response
TEST(Crypto, AeadOfNothingIsTheTag)
{
    details::aead_t aead(counting_key());
    std::array<std::byte, aead_tag_size> out;
    aead.seal(0, {}, {}, out);
    EXPECT_EQ(to_hex(out), "10324f800a160bd9a1794255be7ec29d");

    std::array<std::byte, 0> nothing;
    EXPECT_TRUE(aead.open(0, out, {}, nothing));
}

TEST(Crypto, AeadInPlaceRoundTripAndTampering)
{
    details::aead_t aead(counting_key());
    const auto plain = text("an IP packet, more or less");

    std::vector<std::byte> buffer(plain.size() + aead_tag_size);
    std::ranges::copy(plain, buffer.begin());
    aead.seal(7, std::span(buffer).first(plain.size()), {}, buffer);

    std::vector<std::byte> copy = buffer;
    ASSERT_TRUE(aead.open(7, buffer, {}, std::span(buffer).first(plain.size())));
    EXPECT_TRUE(std::ranges::equal(std::span(buffer).first(plain.size()), plain));

    std::vector<std::byte> out(plain.size());
    EXPECT_FALSE(aead.open(8, copy, {}, out));
    copy[3] ^= std::byte { 1 };
    EXPECT_FALSE(aead.open(7, copy, {}, out));
    EXPECT_FALSE(aead.open(7, std::span(copy).first(aead_tag_size - 1), {}, {}));
}

TEST(Crypto, AeadMovesWithItsKey)
{
    details::aead_t first(counting_key());
    details::aead_t second = std::move(first);
    std::array<std::byte, aead_tag_size> out;
    second.seal(0, {}, {}, out);
    EXPECT_EQ(to_hex(out), "10324f800a160bd9a1794255be7ec29d");
}

// draft-irtf-cfrg-xchacha-03 2.2.1: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2.2.1
TEST(Crypto, HChaCha20)
{
    const auto nonce = from_hex("000000090000004a0000000031415927");
    const auto subkey = details::hchacha20(counting_key(), std::span(nonce).first<16>());
    EXPECT_EQ(to_hex(subkey), "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");
}

// draft-irtf-cfrg-xchacha-03 A.3.1: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#appendix-A.3.1
TEST(Crypto, XChaCha20Poly1305)
{
    const std::string_view plain = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const auto aad = from_hex("50515253c0c1c2c3c4c5c6c7");
    const auto key = array_from_hex<32>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    const auto nonce = array_from_hex<24>("404142434445464748494a4b4c4d4e4f5051525354555657");

    std::vector<std::byte> out(plain.size() + aead_tag_size);
    details::xaead_seal(key, nonce, text(plain), aad, out);
    EXPECT_EQ(to_hex(out),
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e"
        "c0875924c1c7987947deafd8780acf49");

    std::vector<std::byte> back(plain.size());
    ASSERT_TRUE(details::xaead_open(key, nonce, out, aad, back));
    EXPECT_EQ(core::to_string_view(back), plain);
}

TEST(Crypto, Tai64n)
{
    using namespace std::chrono;
    // microseconds: the tick of system_clock on libc++ (macOS)
    const system_clock::time_point tp { seconds(1) + microseconds(5) };
    EXPECT_EQ(to_hex(details::tai64n(tp)), "400000000000002600001388");
}

TEST(Crypto, WipeZeroes)
{
    auto key = counting_key();
    core::wipe(key);
    EXPECT_EQ(key, details::key_t {});
}

TEST(Crypto, Equal)
{
    const auto a = counting_key();
    auto b = a;
    EXPECT_TRUE(details::equal(a, b));
    b[31] ^= std::byte { 1 };
    EXPECT_FALSE(details::equal(a, b));
    EXPECT_FALSE(details::equal(a, std::span(b).first(31)));
}

TEST(Crypto, AeadPaddingIsZerosAfterThePlaintext)
{
    details::aead_t aead(counting_key());
    const auto plain = text("fourteen bytes");
    std::vector<std::byte> padded(plain.begin(), plain.end());
    padded.insert(padded.end(), 2, std::byte { 0 });

    std::vector<std::byte> expected(padded.size() + aead_tag_size);
    aead.seal(5, padded, {}, expected);
    std::vector<std::byte> out(padded.size() + aead_tag_size);
    aead.seal(5, plain, {}, out, 2);
    EXPECT_EQ(out, expected);
}
