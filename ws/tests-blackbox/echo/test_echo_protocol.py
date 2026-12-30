import struct

import pytest

import raw_ws
from raw_ws import OP_CLOSE, accept_value, build_frame


def test_client_pong_during_big_echo(binary, binary_extra_args):
    raw_ws.check_client_pong_during_big_echo(binary, binary_extra_args)


def test_client_replies_to_close(binary, binary_extra_args):
    raw_ws.check_client_replies_to_close(binary, binary_extra_args)


def test_client_drops_too_large_frame(binary, binary_extra_args):
    raw_ws.check_client_drops_too_large_frame(binary, binary_extra_args)


def test_client_drops_ping_flood(binary, binary_extra_args):
    raw_ws.check_client_drops_ping_flood(binary, binary_extra_args)


@pytest.mark.parametrize("payload", [b"\x03", struct.pack(">H", 1005)], ids=["one_byte", "1005"])
def test_client_answers_any_close_with_empty_close(binary, binary_extra_args, payload):
    seen = raw_ws.check_client_fails_on(binary, binary_extra_args, build_frame(OP_CLOSE, payload))
    assert seen == [(OP_CLOSE, b"")]


def test_client_closes_on_peer_gone_mid_frame(binary, binary_extra_args):
    raw_ws.check_client_closes_on_peer_gone_mid_frame(binary, binary_extra_args)


def _response(status="101 Switching Protocols", upgrade=True, connection=True, accept=True):
    def make(key):
        head = f"HTTP/1.1 {status}\r\n"
        if upgrade:
            head += "Upgrade: websocket\r\n"
        if connection:
            head += "Connection: Upgrade\r\n"
        head += f"Sec-WebSocket-Accept: {accept_value(key) if accept else accept_value('wrong')}\r\n\r\n"
        return head.encode()

    return make


@pytest.mark.parametrize(
    "response",
    [_response(upgrade=False), _response(connection=False), _response(accept=False), _response(status="200 OK")],
    ids=["no_upgrade", "no_connection", "wrong_accept", "status_200"],
)
def test_client_rejects_bad_upgrade_response(binary, binary_extra_args, response):
    raw_ws.check_client_fails_on(binary, binary_extra_args, b"", response=response)
