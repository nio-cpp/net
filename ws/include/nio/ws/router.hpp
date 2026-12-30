#pragma once

#include <functional>
#include <string>
#include <unordered_map>

#include <nio/core/memory/intrusive_ptr.hpp>
#include <nio/io/tasks.hpp>
#include <nio/io/transport.hpp>
#include <nio/ws/impl/router.hpp>
#include <nio/ws/server_connection.hpp>

namespace nio::ws
{

struct router
{
    using handler = router_impl::handler;
    using headers_t = router_impl::headers_t;

    /*
    `gate` is held from the upgrade until the connection is gone, its background close included, so a closed gate
    refuses new connections and `co_await gate.close()` waits for the served ones
    */
    explicit router(server_settings_t settings = {}, io::gate* gate = nullptr);

    void add(std::string path, handler h);

    io::task<void> handle(io::io_transport transport);

    router_impl_ptr impl() const noexcept;

private:
    router_impl_ptr impl_;
};

}
