#pragma once

#include <nio/io/executor.hpp>
#include <nio/io/tasks.hpp>
#include <nio/ws/router.hpp>

namespace nio::ws
{

// Accepts connections until the executor stops; an accept that fails otherwise throws ws::error
io::task<void> server_loop(io::executor& executor, std::string host, uint16_t port, router r);

}
