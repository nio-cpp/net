#pragma once

#include <cstddef>
#include <span>
#include <string>
#include <string_view>
#include <vector>

inline std::vector<std::byte> from_hex(std::string_view hex)
{
    auto digit = [](char c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; };
    std::vector<std::byte> out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
        out.push_back(static_cast<std::byte>(digit(hex[i]) * 16 + digit(hex[i + 1])));
    return out;
}

inline std::string to_hex(std::span<const std::byte> bytes)
{
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    for (std::byte b : bytes) {
        out += digits[std::to_integer<unsigned>(b) >> 4];
        out += digits[std::to_integer<unsigned>(b) & 0xf];
    }
    return out;
}

template <std::size_t N>
std::array<std::byte, N> array_from_hex(std::string_view hex)
{
    std::array<std::byte, N> out {};
    const auto bytes = from_hex(hex);
    std::copy_n(bytes.begin(), std::min(N, bytes.size()), out.begin());
    return out;
}
