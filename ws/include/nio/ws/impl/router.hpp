#pragma once

#include <functional>
#include <string>
#include <unordered_map>

#include <nio/core/memory/intrusive_ptr.hpp>
#include <nio/core/memory/intrusive_ref_counter.hpp>
#include <nio/http/utils.hpp>
#include <nio/io/gate.hpp>
#include <nio/io/tasks.hpp>
#include <nio/io/transport.hpp>
#include <nio/ws/server_connection.hpp>
#include <nio/ws/settings.hpp>

namespace nio::ws
{

struct router_impl : core::intrusive_ref_counter<router_impl>
{
    using headers_t = http::headers_t;
    // a ws::error with connection_closed or stopping_executor ends the handler quietly
    using handler = std::function<io::task<void>(server_connection conn, std::string path, headers_t headers)>;

    explicit router_impl(server_settings_t settings = {}, io::gate* gate = nullptr)
        : settings_(settings)
        , gate_(gate)
    {
    }

    void add(std::string path, handler h);

    io::task<void> handle(io::io_transport transport);

private:
    std::unordered_map<std::string, handler> routes_;
    server_settings_t settings_;
    io::gate* gate_;
};

using router_impl_ptr = core::intrusive_ptr<router_impl>;

}
