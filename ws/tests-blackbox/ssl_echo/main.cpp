#include <print>
#include <ranges>
#include <string>
#include <vector>

#include "config.hpp"
#include "nio/core/scope_exit.hpp"
#include "nio/core/system/read_file.hpp"
#include "nio/tls/tls_transport.hpp"
#include "nio/ws/basic_client.hpp"
#include "tls_versions_arg.hpp"

namespace nio
{

std::string_view handshake_kind(io::handshake_error_e kind)
{
    switch (kind) {
        case io::handshake_error_e::io:
            return "io";
        case io::handshake_error_e::protocol:
            return "protocol";
        case io::handshake_error_e::certificate:
            return "certificate";
    }
    return "unknown";
}

std::string_view certificate_problem(io::certificate_problem_e problem)
{
    switch (problem) {
        case io::certificate_problem_e::untrusted:
            return "untrusted";
        case io::certificate_problem_e::name_mismatch:
            return "name_mismatch";
        case io::certificate_problem_e::expired:
            return "expired";
        case io::certificate_problem_e::not_yet_valid:
            return "not_yet_valid";
        case io::certificate_problem_e::revoked:
            return "revoked";
        case io::certificate_problem_e::invalid:
            return "invalid";
        case io::certificate_problem_e::other:
            return "other";
    }
    return "unknown";
}

io::bg_task start_ws_client(io::executor& executor, const Config& cfg)
{
    NIO_ON_SCOPE_EXIT
    {
        executor.stop();
    };

    io::errc ec {};
    std::string host_str(cfg.host);
    auto socket = co_await io::socket::async_connect(io::tcp, executor, core::ipv4(host_str), cfg.port, ec);
    if (ec != io::errc::ok)
        throw std::runtime_error("TCP connect failed");

    tls::tls_settings tls;
    if (!std::string_view(cfg.client_cert).empty())
        tls.use_client_cert_pem(core::read_file(std::string(cfg.client_cert)), core::read_file(std::string(cfg.client_key)));
    if (!std::string_view(cfg.groups).empty())
        tls.set_groups(cfg.groups);

    std::vector<std::string_view> alpn;
    if (!std::string_view(cfg.alpn).empty()) {
        for (auto part : std::string_view(cfg.alpn) | std::views::split(','))
            alpn.emplace_back(part.begin(), part.end());
    }
    tls::trust_store roots;
    tls::tls_connect_options options {
        .server_name = cfg.server_name,
        .alpn = alpn,
        .versions = parse_tls_versions(cfg.tls_versions),
    };
    if (!std::string_view(cfg.ca).empty()) {
        if (!roots.add_pem_file(std::string(cfg.ca)))
            throw std::runtime_error("CA file is not read");
        if (!cfg.verify_after)
            options.verify.emplace(tls::tls_verify { .roots = roots, .identity = cfg.verify_identity });
    }

    tls::tls_transport transport(executor, std::move(socket), tls, tls::tls_role::client, options);
    auto shaken = co_await transport.handshake();
    if (shaken && cfg.verify_after)
        shaken = transport.verify_peer(tls::tls_verify { .roots = roots, .identity = cfg.verify_identity });
    // the tests read it from stdout
    std::println("peer_chain={}", transport.peer_chain().size());
    if (!shaken) {
        const io::handshake_error& error = shaken.error();
        if (error.kind == io::handshake_error_e::certificate)
            std::println("handshake_error=certificate {} {}", certificate_problem(error.certificate), error.message);
        else
            std::println("handshake_error={} {}", handshake_kind(error.kind), error.message);
        co_return;
    }
    // the tests read it from stdout
    std::println("alpn_selected={}", transport.alpn_selected());
    std::println("group={}", transport.group().value_or(""));

    ws::client_settings_t settings { .subprotocol = std::string(cfg.subprotocol), .origin = std::string(cfg.origin) };
    auto result = co_await ws::basic_client::connect(io::io_transport(std::move(transport)), cfg.host, "/", settings)
                      .with_timeout(std::chrono::seconds(10));
    if (!result)
        throw std::runtime_error("WebSocket handshake failed");

    ws::basic_client client = std::move(*result);

    std::vector<std::byte> buf;
    for (;;) {
        auto frame = co_await client.read(buf);
        if (!frame)
            break;
        auto write_ec = co_await client.write(frame->opcode, std::span(buf));
        if (write_ec != io::errc::ok)
            break;
    }
}

void daemon_main(Config cfg)
{
    io::executor e;
    start_ws_client(e, cfg);
    e.run();
}

} // namespace nio

MAIN;
