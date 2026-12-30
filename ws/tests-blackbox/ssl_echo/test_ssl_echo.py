import asyncio
import os
import ssl

import pytest

from ws_helpers import free_port, serve_checked, server_ssl_context, stop_process


_CERTS_DIR = os.path.dirname(__file__)
_SERVER_CERT = os.path.join(_CERTS_DIR, "server-cert.pem")
_SERVER_KEY = os.path.join(_CERTS_DIR, "server-key.pem")
_CLIENT_CERT = os.path.join(_CERTS_DIR, "client-cert.pem")
_CLIENT_KEY = os.path.join(_CERTS_DIR, "client-key.pem")


async def echo_once(ws, data):
    await ws.send(data)
    return await asyncio.wait_for(ws.recv(), timeout=5)


async def run_ssl_client_against(binary: list[str], port: int, handler, manual_port, timeout: float, extra_args, ctx=None) -> str:
    """
    Starts a WSS server (by default with the context server_ssl_context(_CERTS_DIR)) and connects the TLS client binary to it.
    Returns the client stdout.
    """
    extra = extra_args or []

    if manual_port is not None:
        args_str = " ".join(extra)
        print(f"\n[manual mode] run the binary:\n  {' '.join(binary)} --host 127.0.0.1 --port {manual_port} {args_str}\n")
        async with serve_checked(handler, "127.0.0.1", manual_port, ssl=ctx or server_ssl_context(_CERTS_DIR)):
            print(f"[manual mode] WSS server listening on {manual_port}, waiting for connection...")
            await asyncio.Future()
        return

    async def _run():
        async with serve_checked(handler, "127.0.0.1", port, ssl=ctx or server_ssl_context(_CERTS_DIR)):
            proc = await asyncio.create_subprocess_exec(
                *binary, "--host", "127.0.0.1", "--port", str(port), *extra,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, stderr = await proc.communicate()
            finally:
                await stop_process(proc)
        assert proc.returncode == 0, (
            f"client exited {proc.returncode}\n"
            f"stdout: {stdout.decode()}\n"
            f"stderr: {stderr.decode()}"
        )
        return stdout.decode(errors="replace")

    return await asyncio.wait_for(_run(), timeout=timeout)


@pytest.mark.parametrize(
    "extra, expected",
    [
        ([], "TLSv1.2"),  # the default of the client
        (["--tls-versions", "1.2"], "TLSv1.2"),
        (["--tls-versions", "1.3"], "TLSv1.3"),
        (["--tls-versions", "1.2-1.3"], "TLSv1.3"),  # the server allows both, so the best one wins
    ],
    ids=["default", "tls1_2", "tls1_3", "tls1_2_to_1_3"],
)
def test_client_tls_versions(binary, manual_port, test_timeout, binary_extra_args, extra, expected):
    versions = []

    async def handler(ws):
        # the server allows both versions, so it is the client that decides
        versions.append(ws.transport.get_extra_info("ssl_object").version())

    asyncio.run(run_ssl_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args + extra))
    assert versions == [expected]


def test_echo_text(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        resp = await echo_once(ws, "hello world")
        assert resp == "hello world"

    asyncio.run(run_ssl_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_echo_binary(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        data = bytes(range(256))
        resp = await echo_once(ws, data)
        assert isinstance(resp, bytes)
        assert resp == data

    asyncio.run(run_ssl_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_echo_large_binary(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        data = os.urandom(64 * 1024)
        resp = await echo_once(ws, data)
        assert resp == data

    asyncio.run(run_ssl_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_echo_multiple_messages(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        for i in range(10):
            data = bytes([i] * (i + 1))
            resp = await echo_once(ws, data)
            assert resp == data

    asyncio.run(run_ssl_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def _alpn_selected(stdout: str) -> str:
    return next(line.split("=", 1)[1] for line in stdout.splitlines() if line.startswith("alpn_selected="))


def test_client_sends_sni(binary, manual_port, test_timeout, binary_extra_args):
    names = []
    ctx = server_ssl_context(_CERTS_DIR)
    ctx.sni_callback = lambda ssl_obj, name, context: names.append(name)

    async def handler(ws):
        pass

    asyncio.run(run_ssl_client_against(binary, free_port(), handler, manual_port, test_timeout,
                                       binary_extra_args + ["--server-name", "server.example"], ctx))
    assert names == ["server.example"]


def test_client_without_sni(binary, manual_port, test_timeout, binary_extra_args):
    names = []
    ctx = server_ssl_context(_CERTS_DIR)
    ctx.sni_callback = lambda ssl_obj, name, context: names.append(name)

    async def handler(ws):
        pass

    asyncio.run(run_ssl_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args, ctx))
    assert names == [None]


_needs_set_groups = pytest.mark.skipif(not hasattr(ssl.SSLContext, "set_groups"), reason="ssl.SSLContext.set_groups needs Python 3.15")


def _group(stdout: str) -> str:
    return next(line.split("=", 1)[1] for line in stdout.splitlines() if line.startswith("group="))


@_needs_set_groups
@pytest.mark.parametrize(
    "server_groups, expected",
    [("X25519MLKEM768:X25519", "X25519MLKEM768"), ("X25519", "x25519")],
    ids=["post_quantum", "classic_fallback"],
)
def test_client_group(binary, manual_port, test_timeout, binary_extra_args, server_groups, expected):
    ctx = server_ssl_context(_CERTS_DIR)
    ctx.set_groups(server_groups)

    async def handler(ws):
        pass

    extra = ["--tls-versions", "1.3", "--groups", "*X25519MLKEM768:*X25519"]
    stdout = asyncio.run(run_ssl_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args + extra, ctx))
    assert _group(stdout) == expected


@pytest.mark.parametrize(
    "offered, expected",
    [("mqtt", "mqtt"), ("h2,mqtt", "mqtt"), ("h2", ""), ("", "")],
    ids=["one", "the_server_picks", "no_common", "not_offered"],
)
def test_client_alpn(binary, manual_port, test_timeout, binary_extra_args, offered, expected):
    seen = []
    ctx = server_ssl_context(_CERTS_DIR)
    ctx.set_alpn_protocols(["mqtt"])

    async def handler(ws):
        seen.append(ws.transport.get_extra_info("ssl_object").selected_alpn_protocol())

    extra = ["--alpn", offered] if offered else []
    stdout = asyncio.run(run_ssl_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args + extra, ctx))
    assert seen == [expected or None]
    assert _alpn_selected(stdout) == expected


def test_client_certificate(binary, manual_port, test_timeout, binary_extra_args):
    subjects = []
    ctx = server_ssl_context(_CERTS_DIR)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(_CLIENT_CERT)

    async def handler(ws):
        cert = ws.transport.get_extra_info("peercert")
        subjects.append(dict(rdn[0] for rdn in cert["subject"]))

    asyncio.run(run_ssl_client_against(binary, free_port(), handler, manual_port, test_timeout,
                                       binary_extra_args + ["--client-cert", _CLIENT_CERT, "--client-key", _CLIENT_KEY], ctx))
    assert subjects == [{"commonName": "ws-test-client"}]


def test_upgrade_headers(binary, manual_port, test_timeout, binary_extra_args):
    headers = []

    async def handler(ws):
        headers.append((ws.request.headers.get("Sec-WebSocket-Protocol"), ws.request.headers.get("Origin")))

    asyncio.run(run_ssl_client_against(binary, free_port(), handler, manual_port, test_timeout,
                                       binary_extra_args + ["--subprotocol", "mqtt", "--origin", "https://server.example"]))
    assert headers == [("mqtt", "https://server.example")]


def test_upgrade_headers_not_sent_by_default(binary, manual_port, test_timeout, binary_extra_args):
    headers = []

    async def handler(ws):
        headers.append((ws.request.headers.get("Sec-WebSocket-Protocol"), ws.request.headers.get("Origin")))

    asyncio.run(run_ssl_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))
    assert headers == [(None, None)]


_VERIFY_CA = os.path.join(_CERTS_DIR, "verify-ca.pem")


def _verify_server_context(name: str = "verify-server") -> ssl.SSLContext:
    """verify-server: certificate from verify-ca.pem; verify-expired: self-signed, expired in 2021. SAN of both: DNS:localhost, IP:127.0.0.1."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(_CERTS_DIR, f"{name}-cert.pem"), os.path.join(_CERTS_DIR, f"{name}-key.pem"))
    return ctx


@pytest.mark.parametrize(
    "ca, identity, expected",
    [
        (_VERIFY_CA, "localhost", ["peer_chain=1", "alpn_selected="]),
        (_VERIFY_CA, "127.0.0.1", ["peer_chain=1", "alpn_selected="]),
        (_VERIFY_CA, "", ["peer_chain=1", "alpn_selected="]),
        (_VERIFY_CA, "other.example.com", ["peer_chain=1", "handshake_error=certificate name_mismatch hostname mismatch"]),
        (_VERIFY_CA, "127.0.0.2", ["peer_chain=1", "handshake_error=certificate name_mismatch IP address mismatch"]),
        (os.path.join(_CERTS_DIR, "client-cert.pem"), "localhost",
         ["peer_chain=1", "handshake_error=certificate untrusted unable to get local issuer certificate"]),
    ],
    ids=["name", "ip", "chain_only", "other_name", "other_ip", "other_root"],
)
@pytest.mark.parametrize("when", [[], ["--verify-after"]], ids=["in_handshake", "after_handshake"])
def test_client_verifies_server(binary, manual_port, test_timeout, binary_extra_args, ca, identity, expected, when):
    async def handler(ws):
        pass

    stdout = asyncio.run(run_ssl_client_against(binary, free_port(), handler, manual_port, test_timeout,
                                                binary_extra_args + ["--ca", ca, "--verify-identity", identity] + when, _verify_server_context()))
    assert [line for line in stdout.splitlines() if line.startswith(("peer_chain=", "alpn_selected=", "handshake_error="))] == expected


@pytest.mark.parametrize("when", [[], ["--verify-after"]], ids=["in_handshake", "after_handshake"])
def test_client_rejects_expired(binary, manual_port, test_timeout, binary_extra_args, when):
    async def handler(ws):
        pass

    stdout = asyncio.run(run_ssl_client_against(binary, free_port(), handler, manual_port, test_timeout,
                                                binary_extra_args + ["--ca", os.path.join(_CERTS_DIR, "verify-expired-cert.pem"),
                                                                     "--verify-identity", "localhost"] + when,
                                                _verify_server_context("verify-expired")))
    assert [line for line in stdout.splitlines() if line.startswith(("peer_chain=", "alpn_selected=", "handshake_error="))] == [
        "peer_chain=1", "handshake_error=certificate expired certificate has expired"]
