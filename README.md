<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/nio-cpp/logo/main/svg/nio-logo-dark-transparent.svg">
    <img alt="nio" src="https://raw.githubusercontent.com/nio-cpp/logo/main/svg/nio-logo-light-transparent.svg" height="88">
  </picture>
</p>

<h3 align="center">nio-net</h3>

<p align="center">TLS, HTTP/1.1, WebSocket and WireGuard on coroutines</p>

<p align="center">
  <img alt="C++23" src="https://img.shields.io/badge/C%2B%2B-23-A3A3A3">
  <img alt="Linux, macOS, Windows" src="https://img.shields.io/badge/Linux%20%7C%20macOS%20%7C%20Windows-22C55E">
  <img alt="MIT or Apache 2.0" src="https://img.shields.io/badge/license-MIT%20%7C%20Apache--2.0-FBBF24">
</p>

<!-- shared:usage -->

## Usage

```cpp
#include <nio/core/log.hpp>
#include <nio/http/parse.hpp>

int main()
{
    namespace http = nio::http;

    std::string_view raw = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
    http::request_view request {};
    std::size_t consumed = 0;
    http::errc error = http::errc::ok;
    http::parse_request_inplace(raw, consumed, request, error);

    if (error == http::errc::ok)
        NIO_LOG_INFO("requested {}", request.path);
}
```

<!-- /shared -->

## Get it

Requirements:

- CMake 3.25+
- [CPM.cmake](https://github.com/cpm-cmake/CPM.cmake) 0.40+

```cmake
CPMAddPackage("gh:nio-cpp/net#main")
target_link_libraries(app PRIVATE nio::net::http)
```

Dependencies, downloaded at configure time:

| Dependency | Used for |
|---|---|
| [nio-cpp/core](https://github.com/nio-cpp/core) | base utilities, with its dependencies |
| [nio-cpp/io](https://github.com/nio-cpp/io) | sockets and coroutine tasks, with its dependencies |
| [OpenSSL](https://github.com/jimmy-park/openssl-cmake) | TLS and cryptography, built from sources |

To list a dependency explicitly, put it before the libraries which depend on it.

If you prefer to manage the dependencies yourself, set `NIO_FETCH_DEPENDENCIES=OFF`: nothing is downloaded,
and the library looks for them with `find_package()`.
See the [own-dependencies](https://github.com/nio-cpp/examples/tree/main/own-dependencies) example.

More examples are in [nio-cpp/examples](https://github.com/nio-cpp/examples).

<!-- shared:components -->

## Components

| Component | Target | Headers | Namespace | What it is |
|---|---|---|---|---|
| `tls` | `nio::net::tls` | `nio/tls/` | `nio::tls` | TLS transport on OpenSSL, trust store |
| `http` | `nio::net::http` | `nio/http/` | `nio::http` | HTTP/1.1 parsing and serialization, header only |
| `ws` | `nio::net::ws` | `nio/ws/` | `nio::ws` | WebSocket client, server and router |
| `wg` | `nio::net::wg` | `nio/wg/` | `nio::wg` | WireGuard client |

<!-- /shared -->

<!-- shared:options -->

## Options

| Option | Own build | As a dependency | What it controls |
|---|---|---|---|
| `NIO_ENABLE_TESTING` | ON | OFF | tests |
| `NIO_ENABLE_INSTALL` | ON | OFF | install rules |
| `NIO_ENABLE_BLACKBOX` | OFF | OFF | tests of `wg` against wireguard-go; need Go, pytest and the Go modules |
| `NIO_ENABLE_WINE_SETUP` | ON | OFF | set up wine to run the tests of a Windows cross build |
| `NIO_DEPS_TAG` | `main` | `main` | git tag of the nio dependencies <!-- public --> |

<!-- /shared -->

## Development

```sh
cmake --preset debug-linux      # debug-macos, debug-windows
cmake --build build
ctest --test-dir build
```

<!-- shared:formatting -->

## Formatting

The code is formatted with `clang-format` of the major version pinned in `cmake/clang-format-version.cmake`.

```sh
cmake -S . -B build
cmake --build build --target format-check       # prints what differs
cmake --build build --target format             # reformats
cmake -DMODE=check -P cmake/format-run.cmake    # without configuring the project; -DMODE=format reformats
```

`clang-format-<version>` (or `clang-format` of that major version) is taken from `PATH`. Another path: `-DNIO_CLANG_FORMAT=<path>`, any version: `-DNIO_FORMAT_USE_SYSTEM=ON`.

<!-- /shared -->

### Installing clang-format

Static binaries of the pinned version for Linux, macOS and Windows: [clang-format-static](https://github.com/nio-cpp/clang-format-static/blob/main/docs/install.md).
