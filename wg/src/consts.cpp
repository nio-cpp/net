#include "nio/wg/consts.hpp"

#include <nio/core/unreachable.hpp>

namespace nio::wg
{

std::string_view to_string(message_type_e type) noexcept
{
    switch (type) {
        case message_type_e::initiation:
            return "initiation";
        case message_type_e::response:
            return "response";
        case message_type_e::cookie_reply:
            return "cookie_reply";
        case message_type_e::transport:
            return "transport";
    }
    core::unreachable();
}

}
