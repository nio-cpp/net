import asyncio
import os
import socket
import ssl

import pytest
import websockets

from ws_helpers import free_port, stop_process, wait_listening


_CERTS_DIR = os.path.join(os.path.dirname(__file__), "..", "ssl_echo")
_SERVER_CERT = os.path.normpath(os.path.join(_CERTS_DIR, "server-cert.pem"))
_SERVER_KEY = os.path.normpath(os.path.join(_CERTS_DIR, "server-key.pem"))


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


async def run_against_ssl_server(
    binary: list[str], port: int, path: str, handler, manual_port, timeout: float, extra_args, client_ctx: ssl.SSLContext | None = None
):
    client_ctx = client_ctx or _ssl_context()
    extra = list(extra_args or [])
    cert_args = ["--cert", _SERVER_CERT, "--key", _SERVER_KEY]

    if manual_port is not None:
        url = f"wss://127.0.0.1:{manual_port}{path}"
        async with websockets.connect(url, ssl=client_ctx) as ws:
            await handler(ws)
        return

    proc = await asyncio.create_subprocess_exec(
        *binary, "--port", str(port), *cert_args, *extra,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        url = f"wss://127.0.0.1:{port}{path}"

        async def _connect_and_run():
            await wait_listening(port, proc, output_on_exit=True)

            async with websockets.connect(url, ssl=client_ctx) as ws:
                await handler(ws)

        await asyncio.wait_for(_connect_and_run(), timeout=timeout)
    finally:
        await stop_process(proc)


@pytest.mark.parametrize(
    "version, expected",
    [(ssl.TLSVersion.TLSv1_2, "TLSv1.2"), (ssl.TLSVersion.TLSv1_3, "TLSv1.3")],
    ids=["tls1_2", "tls1_3"],
)
def test_server_accepts_both_tls_versions(binary, manual_port, test_timeout, binary_extra_args, version, expected):
    ctx = _ssl_context()
    ctx.minimum_version = ctx.maximum_version = version

    async def handler(ws):
        assert ws.transport.get_extra_info("ssl_object").version() == expected

    asyncio.run(run_against_ssl_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, binary_extra_args, ctx))


@pytest.mark.parametrize(
    "server_versions, expected",
    [("1.2", "TLSv1.2"), ("1.3", "TLSv1.3"), ("1.2-1.3", "TLSv1.3")],
    ids=["tls1_2", "tls1_3", "tls1_2_to_1_3"],
)
def test_server_tls_versions(binary, manual_port, test_timeout, binary_extra_args, server_versions, expected):
    async def handler(ws):
        # the client allows both versions, so it is the server that decides
        assert ws.transport.get_extra_info("ssl_object").version() == expected

    extra = binary_extra_args + ["--tls-versions", server_versions]
    asyncio.run(run_against_ssl_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, extra))


def test_server_refuses_a_version_it_does_not_allow(binary, manual_port, test_timeout, binary_extra_args):
    ctx = _ssl_context()
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2

    async def handler(ws):
        raise AssertionError("the handshake must fail")

    extra = binary_extra_args + ["--tls-versions", "1.3"]
    with pytest.raises(ssl.SSLError):
        asyncio.run(run_against_ssl_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, extra, ctx))


_POST_QUANTUM_GROUPS = "X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768"
_needs_set_groups = pytest.mark.skipif(not hasattr(ssl.SSLContext, "set_groups"), reason="ssl.SSLContext.set_groups needs Python 3.15")


@_needs_set_groups
def test_server_groups_accept_a_client_with_them(binary, manual_port, test_timeout, binary_extra_args):
    ctx = _ssl_context()
    ctx.set_groups("X25519MLKEM768:X25519")

    async def handler(ws):
        assert ws.transport.get_extra_info("ssl_object").group() == "X25519MLKEM768"

    extra = binary_extra_args + ["--tls-versions", "1.3", "--groups", _POST_QUANTUM_GROUPS]
    asyncio.run(run_against_ssl_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, extra, ctx))


@_needs_set_groups
def test_server_groups_refuse_a_client_without_them(binary, manual_port, test_timeout, binary_extra_args):
    ctx = _ssl_context()
    ctx.set_groups("X25519:secp256r1:secp384r1")

    async def handler(ws):
        raise AssertionError("the handshake must fail")

    extra = binary_extra_args + ["--tls-versions", "1.3", "--groups", _POST_QUANTUM_GROUPS]
    with pytest.raises(ssl.SSLError):
        asyncio.run(run_against_ssl_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, extra, ctx))


def _assert_server_does_not_start(binary, manual_port, test_timeout, binary_extra_args, option, value):
    if manual_port is not None:
        pytest.skip("starts its own server")

    async def run():
        proc = await asyncio.create_subprocess_exec(
            *binary, "--port", str(free_port()), "--cert", _SERVER_CERT, "--key", _SERVER_KEY, *binary_extra_args,
            "--tls-versions", "1.3", option, value,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=test_timeout)
        finally:
            if proc.returncode is None:
                await stop_process(proc)
        assert proc.returncode != 0, f"server exited {proc.returncode}\nstdout: {stdout.decode()}\nstderr: {stderr.decode()}"
        assert value.encode() in stdout + stderr

    asyncio.run(run())


def test_server_does_not_start_with_unknown_groups(binary, manual_port, test_timeout, binary_extra_args):
    _assert_server_does_not_start(binary, manual_port, test_timeout, binary_extra_args, "--groups", "NoSuchGroup")


def test_server_ciphersuites_choose_the_suite(binary, manual_port, test_timeout, binary_extra_args):
    # the client prefers TLS_AES_256_GCM_SHA384 (the OpenSSL default order), so AES-128 can come only from the server
    async def handler(ws):
        assert ws.transport.get_extra_info("ssl_object").cipher()[0] == "TLS_AES_128_GCM_SHA256"

    extra = binary_extra_args + ["--tls-versions", "1.3", "--ciphersuites", "TLS_AES_128_GCM_SHA256"]
    asyncio.run(run_against_ssl_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, extra))


def test_server_does_not_start_with_unknown_ciphersuites(binary, manual_port, test_timeout, binary_extra_args):
    _assert_server_does_not_start(binary, manual_port, test_timeout, binary_extra_args, "--ciphersuites", "NoSuchSuite")


def test_echo_text(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        await ws.send("hello world")
        resp = await asyncio.wait_for(ws.recv(), timeout=5)
        assert resp == "hello world"

    asyncio.run(run_against_ssl_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, binary_extra_args))


def test_echo_binary(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        data = bytes(range(256))
        await ws.send(data)
        resp = await asyncio.wait_for(ws.recv(), timeout=5)
        assert isinstance(resp, bytes)
        assert resp == data

    asyncio.run(run_against_ssl_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, binary_extra_args))


def test_echo_large_binary(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        data = os.urandom(64 * 1024)
        await ws.send(data)
        resp = await asyncio.wait_for(ws.recv(), timeout=5)
        assert resp == data

    asyncio.run(run_against_ssl_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, binary_extra_args))


def test_echo_multiple_messages(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        for i in range(10):
            data = bytes([i] * (i + 1))
            await ws.send(data)
            resp = await asyncio.wait_for(ws.recv(), timeout=5)
            assert resp == data

    asyncio.run(run_against_ssl_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, binary_extra_args))


def test_pongs_do_not_corrupt_the_stream_of_data(binary, manual_port, test_timeout, binary_extra_args):
    # the server answers every ping while it is still writing the echo of a big message: the records must not get mixed up
    async def handler(ws):
        payload = os.urandom(256 * 1024)
        count = 50
        sending = True

        async def send_all():
            nonlocal sending
            for _ in range(count):
                await ws.send(payload)
            sending = False

        async def ping_while_sending():
            while sending:
                await (await ws.ping())

        async def receive_all():
            for _ in range(count):
                assert await ws.recv() == payload

        await asyncio.wait_for(asyncio.gather(send_all(), ping_while_sending(), receive_all()), timeout=8)

    asyncio.run(run_against_ssl_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, binary_extra_args))


def _garbage_after_tls_handshake(port: int) -> None:
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = _ssl_context().wrap_bio(incoming, outgoing, server_side=False)
        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                raw.sendall(outgoing.read())
                incoming.write(raw.recv(65536))
        raw.sendall(outgoing.read())

        # not a TLS record: the server fails this connection inside SSL_read
        raw.sendall(b"this is not a tls record after a successful handshake")
        try:
            raw.recv(1)
        except OSError:
            pass
    finally:
        raw.close()


def test_failed_tls_connection_does_not_break_the_others(binary, test_timeout):
    """
    OpenSSL keeps the errors of a failed connection in a per-thread queue. If it is not cleared before the
    next SSL_* call, SSL_get_error() reports that stale error for an unrelated healthy connection.
    The log level is info on purpose: at debug the queue happens to be drained by the log formatting.
    """
    port = free_port()

    async def run():
        proc = await asyncio.create_subprocess_exec(
            *binary, "--port", str(port), "--cert", _SERVER_CERT, "--key", _SERVER_KEY, "--log-level", "info",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await wait_listening(port, proc)

            async with websockets.connect(f"wss://127.0.0.1:{port}/echo", ssl=_ssl_context()) as ws:
                await ws.send("before")
                assert await asyncio.wait_for(ws.recv(), timeout=5) == "before"

                await asyncio.get_running_loop().run_in_executor(None, _garbage_after_tls_handshake, port)

                for text in ("after", "and once more"):
                    await ws.send(text)
                    assert await asyncio.wait_for(ws.recv(), timeout=5) == text
        finally:
            await stop_process(proc)

    asyncio.run(asyncio.wait_for(run(), timeout=test_timeout))
