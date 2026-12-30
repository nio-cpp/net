import struct

import pytest

import raw_ws
from raw_ws import OP_CLOSE, OP_PING, build_frame


def test_server_pong_during_big_echo(binary, binary_extra_args):
    raw_ws.check_server_pong_during_big_echo(binary, binary_extra_args)


def test_server_replies_to_close(binary, binary_extra_args):
    raw_ws.check_server_replies_to_close(binary, binary_extra_args)


def test_server_fails_on_long_control_frame(binary, binary_extra_args):
    raw_ws.check_server_fails_on(binary, binary_extra_args, build_frame(OP_PING, b"x" * 126, mask=True))


@pytest.mark.parametrize(
    "payload",
    [b"", b"\x03", struct.pack(">H", 1005), struct.pack(">H", 1000) + b"bye"],
    ids=["empty", "one_byte", "1005", "with_reason"],
)
def test_server_answers_any_close_with_empty_close(binary, binary_extra_args, payload):
    seen = raw_ws.check_server_fails_on(binary, binary_extra_args, build_frame(OP_CLOSE, payload, mask=True))
    assert seen == [(OP_CLOSE, b"")]


@pytest.mark.parametrize("rst", [False, True], ids=["fin", "rst"])
def test_server_survives_peer_gone_mid_frame(binary, binary_extra_args, rst):
    raw_ws.check_server_survives_peer_gone_mid_frame(binary, binary_extra_args, rst)
