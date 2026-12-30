import os
import shlex

import pytest

# websockets>=15 sends connections through the system proxy, but the servers are local
for _var in ("http_proxy", "https_proxy", "all_proxy"):
    os.environ.pop(_var, None)
    os.environ.pop(_var.upper(), None)


def pytest_addoption(parser):
    parser.addoption("--binaries-dir", required=True, help="directory containing functional-* binaries")
    parser.addoption(
        "--exe-suffix",
        default="",
        help="executable suffix on the target platform (e.g. .exe on Windows)",
    )
    parser.addoption(
        "--emulator",
        default="",
        help=(
            "command to prepend when running a functional-* binary that was cross-compiled "
            "for a different platform than the one running pytest (e.g. wine for a mingw build)"
        ),
    )
    parser.addoption(
        "--manual-port",
        default=None,
        type=int,
        help=(
            "Manual debug mode. "
            "For server tests: connect to a binary already running on this port. "
            "For client tests: start the WS server on this port and print the command to run the binary."
        ),
    )
    parser.addoption("--bin-log-output", default="stdout-colored", help="Log output for the binary (e.g. stdout, file path)")
    parser.addoption("--bin-log-level", default="debug", help="Log level for the binary (e.g. debug, info, warn)")
    parser.addoption(
        "--test-timeout",
        default=20,
        type=float,
        help="Timeout in seconds for each individual test (default: 20)",
    )
    parser.addoption("--py-verbose", action="store_true", default=False, help="Enable Python-side test logging")


@pytest.fixture
def binary(request):
    binaries_dir = request.config.getoption("--binaries-dir")
    exe_suffix = request.config.getoption("--exe-suffix")
    test_dir = os.path.basename(os.path.dirname(str(request.fspath)))
    binary_path = os.path.join(binaries_dir, f"functional-{test_dir}{exe_suffix}")

    emulator = request.config.getoption("--emulator")
    return [*shlex.split(emulator), binary_path]


@pytest.fixture
def manual_port(request):
    return request.config.getoption("--manual-port")


@pytest.fixture
def test_timeout(request):
    return request.config.getoption("--test-timeout")


@pytest.fixture
def py_verbose(request):
    return request.config.getoption("--py-verbose")


@pytest.fixture
def binary_extra_args(request):
    args = []
    log_output = request.config.getoption("--bin-log-output")
    log_level = request.config.getoption("--bin-log-level")
    args += ["--log-output", log_output, "--log-level", log_level]
    return args
