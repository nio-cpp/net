#pragma once

#include <format>

//-V::1061
namespace std
{

template <typename T>
    requires formattable<T, char>
void PrintTo(const T& t, std::ostream* os)
{
    std::format_to(std::ostreambuf_iterator(*os), "{}", t);
}
}
