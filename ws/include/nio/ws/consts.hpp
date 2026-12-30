#pragma once

#include <cstdint>
#include <limits>
#include <random>

namespace nio::ws::consts
{

/*
A deliberate departure from the RFC; generate_mask() gives a random one.

RFC 6455 5.3: https://www.rfc-editor.org/rfc/rfc6455#section-5.3
the masking key must be unpredictable.

RFC 6455 10.3: https://www.rfc-editor.org/rfc/rfc6455#section-10.3
masking keeps untrusted code that chooses the payload (a script in a browser) from making the bytes look like an HTTP
request to a transparent caching proxy and poisoning its cache. Here the payload comes from the application, so a fixed
key does not open the attack: https://www.ieee-security.org/TC/W2SP/2011/papers/websocket.pdf
*/
inline constexpr uint32_t default_mask = 0x37FA213D;

// never 0, which means unmasked
inline uint32_t generate_mask()
{
    static thread_local std::mt19937 gen { std::random_device {}() };
    std::uniform_int_distribution<uint32_t> dist(1, std::numeric_limits<uint32_t>::max());
    return dist(gen);
}

}
