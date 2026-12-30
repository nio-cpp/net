#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <print>
#include <set>
#include <span>
#include <vector>

#include <nio/core/ip/ipv4.hpp>
#include <nio/core/memory/bytes.hpp>
#include <nio/core/scope_exit.hpp>
#include <nio/io/datagram_batch.hpp>
#include <nio/wg/client.hpp>

#include "config.hpp"

// Pings an address through the tunnel, prints the changes of the state, the replies and the final state; exits with 0
// only if every reply came
namespace nio
{

namespace
{

    constexpr uint16_t echo_id = 0x7767; // "wg"
    constexpr std::size_t ipv4_header = 20;
    constexpr std::size_t icmp_header = 8;

    uint16_t checksum(std::span<const std::byte> data) noexcept
    {
        uint32_t sum = 0;
        for (std::size_t i = 0; i + 1 < data.size(); i += 2)
            sum += core::load_be<uint16_t>(data.subspan(i).first<2>());
        if (data.size() % 2)
            sum += std::to_integer<uint32_t>(data.back()) << 8;
        while (sum >> 16)
            sum = (sum & 0xffff) + (sum >> 16);
        return static_cast<uint16_t>(~sum);
    }

    std::vector<std::byte> echo_request(core::ipv4 from, core::ipv4 to, uint16_t seq)
    {
        std::vector<std::byte> p(ipv4_header + icmp_header + 32, std::byte { 0x5a });
        const std::span<std::byte> packet(p);
        std::ranges::fill(packet.first(ipv4_header + icmp_header), std::byte { 0 });
        packet[0] = std::byte { 0x45 }; // version 4, 5 words of header
        core::store_be<uint16_t>(packet.subspan<2, 2>(), static_cast<uint16_t>(p.size()));
        packet[8] = std::byte { 64 }; // ttl
        packet[9] = std::byte { 1 }; // icmp
        core::store_be<uint32_t>(packet.subspan<12, 4>(), from.as_native());
        core::store_be<uint32_t>(packet.subspan<16, 4>(), to.as_native());
        core::store_be<uint16_t>(packet.subspan<10, 2>(), checksum(packet.first(ipv4_header)));

        const auto icmp = packet.subspan(ipv4_header);
        icmp[0] = std::byte { 8 }; // echo request
        core::store_be<uint16_t>(icmp.subspan<4, 2>(), echo_id);
        core::store_be<uint16_t>(icmp.subspan<6, 2>(), seq);
        core::store_be<uint16_t>(icmp.subspan<2, 2>(), checksum(icmp));
        return p;
    }

    std::optional<uint16_t> echo_reply_seq(std::span<const std::byte> p) noexcept
    {
        if (p.size() < ipv4_header + icmp_header || (std::to_integer<unsigned>(p[0]) >> 4) != 4 || p[9] != std::byte { 1 })
            return std::nullopt;
        const std::size_t header = (std::to_integer<unsigned>(p[0]) & 0xf) * 4;
        if (p.size() < header + icmp_header)
            return std::nullopt;
        const auto icmp = p.subspan(header);
        if (icmp[0] != std::byte { 0 } || core::load_be<uint16_t>(icmp.subspan<4, 2>()) != echo_id)
            return std::nullopt;
        return core::load_be<uint16_t>(icmp.subspan<6, 2>());
    }

    io::bg_task start_printing_states(wg::client_ptr client, int watcher)
    {
        wg::client_state_e known = client->status().state;
        for (;;) {
            io::errc ec = io::errc::ok;
            known = co_await client->async_wait_state_change(known, ec);
            if (ec != io::errc::ok)
                co_return;
            std::println("state changed to {} ({})", wg::to_string(known), watcher);
            std::fflush(stdout);
        }
    }

    struct state_t
    {
        std::set<uint16_t> replies;
        bool receiving = true;
    };

    io::bg_task start_receiving(wg::client_ptr client, state_t& state)
    {
        NIO_ON_SCOPE_EXIT
        {
            state.receiving = false;
        };
        io::datagram_vector batch;
        for (;;) {
            batch.clear();
            for (int i = 0; i < 16; ++i)
                batch.append(2048);
            io::errc ec = io::errc::ok;
            co_await client->async_recv(batch, ec);
            if (ec != io::errc::ok) {
                NIO_LOG_INFO("receive ends: {}", ec);
                co_return;
            }
            for (std::size_t i = 0; i < batch.count(); ++i)
                if (const auto seq = echo_reply_seq(batch[i]))
                    state.replies.insert(*seq);
        }
    }

    io::cancellable_bg_task start_ping(io::executor& e, const Config& cfg, int& exit_code)
    {
        NIO_ON_SCOPE_EXIT
        {
            e.stop();
        };

        const auto own = wg::private_key_t::from_base64(cfg.private_key);
        const auto peer = wg::public_key_t::from_base64(cfg.server_public_key);
        const auto server = core::ipv4::parse(cfg.server_host);
        const auto address = core::ipv4::parse(cfg.address);
        const auto target = core::ipv4::parse(cfg.target);
        if (!own || !peer || !server || !address || !target) {
            NIO_LOG_ERROR("bad keys or addresses");
            co_return;
        }

        wg::client_config_t config;
        config.own = *own;
        config.peer = *peer;
        config.address = *server;
        config.port = static_cast<uint16_t>(cfg.server_port);
        if (cfg.rekey_after.count() > 0)
            config.settings.rekey_after_time = cfg.rekey_after;
        if (cfg.rekey_timeout.count() > 0)
            config.settings.rekey_timeout = cfg.rekey_timeout;
        if (cfg.reject_after.count() > 0)
            config.settings.reject_after_time = cfg.reject_after;

        io::errc ec = io::errc::ok;
        wg::client_ptr client = wg::client::connect(e, config, ec);
        if (!client) {
            NIO_LOG_ERROR("connect: {}", ec);
            co_return;
        }

        state_t state;
        start_receiving(client, state);
        start_printing_states(client, 1);
        start_printing_states(client, 2);

        for (int64_t seq = 0; seq < cfg.count; ++seq) {
            const auto request = echo_request(*address, *target, static_cast<uint16_t>(seq));
            io::datagram_vector packets;
            std::ranges::copy(request, packets.append(request.size()).begin());
            co_await client->async_send(packets, ec);
            if (ec != io::errc::ok)
                NIO_LOG_WARN("send {}: {}", seq, ec);
            (void) co_await e.async_sleep_for(cfg.interval);
        }

        const auto deadline = std::chrono::steady_clock::now() + cfg.timeout;
        while (state.replies.size() < static_cast<std::size_t>(cfg.count) && std::chrono::steady_clock::now() < deadline)
            (void) co_await e.async_sleep_for(std::chrono::milliseconds(10));
        if (cfg.linger.count() > 0)
            (void) co_await e.async_sleep_for(cfg.linger);

        std::println("received {} of {}", state.replies.size(), cfg.count);
        std::println("state {}", wg::to_string(client->status().state));
        std::fflush(stdout);
        client->close();
        // let the receiver see the close before the executor stops
        (void) co_await e.async_sleep_for(std::chrono::milliseconds(10));

        exit_code = state.replies.size() == static_cast<std::size_t>(cfg.count) ? 0 : 1;
    }

} // namespace

int daemon_main(Config cfg)
{
    io::executor e;
    int exit_code = 2;
    start_ping(e, cfg, exit_code);
    e.run();
    return exit_code;
}

} // namespace nio

MAIN;
