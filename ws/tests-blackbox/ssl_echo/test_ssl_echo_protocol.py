import os

import pytest

import raw_ws
from ws_helpers import server_ssl_context


def test_ssl_client_pong_during_big_echo(binary, binary_extra_args, request):
    if request.config.getoption("--emulator"):
        pytest.skip("24 MB through TLS under an emulator (wine) does not fit the per-frame timeout; plain variant covers the framing")
    raw_ws.check_client_pong_during_big_echo(binary, binary_extra_args, server_ssl_context(os.path.dirname(__file__)))


def test_ssl_client_replies_to_close(binary, binary_extra_args):
    raw_ws.check_client_replies_to_close(binary, binary_extra_args, server_ssl_context(os.path.dirname(__file__)))
