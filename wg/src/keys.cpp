#include "nio/wg/keys.hpp"

#include <cstring>
#include <span>

#include <openssl/evp.h>

#include "nio/wg/details/crypto.hpp"

namespace nio::wg
{

namespace
{
    // 32 bytes are 43 characters of base64 and one '='
    constexpr std::size_t base64_size = 44;

    std::string encode(const std::array<std::byte, key_size>& key)
    {
        std::array<unsigned char, base64_size + 1> out {}; // and the terminating zero EVP_EncodeBlock writes
        EVP_EncodeBlock(out.data(), reinterpret_cast<const unsigned char*>(key.data()), static_cast<int>(key.size()));
        return std::string(reinterpret_cast<const char*>(out.data()), base64_size);
    }

    std::optional<core::secret_t<key_size>> decode(std::string_view text)
    {
        if (text.size() != base64_size || text.back() != '=' || text[base64_size - 2] == '=')
            return std::nullopt;

        // the '=' decodes to a zero byte of its own, so there is one byte more than the key
        std::array<unsigned char, key_size + 1> out {};
        if (EVP_DecodeBlock(out.data(), reinterpret_cast<const unsigned char*>(text.data()), static_cast<int>(text.size())) != static_cast<int>(out.size()))
            return std::nullopt;

        core::secret_t<key_size> key;
        std::memcpy(key.data(), out.data(), key.size());
        core::wipe(std::as_writable_bytes(std::span(out)));
        // the last character carries 2 bits that are not in the key: only the form with them zero is the key's own
        if (encode(key) != text)
            return std::nullopt;
        return key;
    }
} // namespace

private_key_t private_key_t::generate()
{
    return private_key_t { details::generate_private_key() };
}

std::optional<private_key_t> private_key_t::from_base64(std::string_view text)
{
    const auto key = decode(text);
    if (!key)
        return std::nullopt;
    return private_key_t { *key };
}

public_key_t private_key_t::public_key() const
{
    return public_key_t { details::public_key(bytes) };
}

std::string private_key_t::to_base64() const
{
    return encode(bytes);
}

std::optional<public_key_t> public_key_t::from_base64(std::string_view text)
{
    auto key = decode(text);
    if (!key)
        return std::nullopt;
    return public_key_t { *key };
}

std::string public_key_t::to_base64() const
{
    return encode(bytes);
}

std::optional<preshared_key_t> preshared_key_t::from_base64(std::string_view text)
{
    const auto key = decode(text);
    if (!key)
        return std::nullopt;
    return preshared_key_t { *key };
}

std::string preshared_key_t::to_base64() const
{
    return encode(bytes);
}

}
