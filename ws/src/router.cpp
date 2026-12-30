#include "nio/ws/router.hpp"

namespace nio::ws
{

router::router(server_settings_t settings, io::gate* gate)
    : impl_(core::make_intrusive<router_impl>(core::add_ref, settings, gate))
{
}

void router::add(std::string path, handler h)
{
    impl_->add(std::move(path), std::move(h));
}

io::task<void> router::handle(io::io_transport transport)
{
    return impl_->handle(std::move(transport));
}

router_impl_ptr router::impl() const noexcept
{
    return impl_;
}

}
