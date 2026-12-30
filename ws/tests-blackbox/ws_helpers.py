import asyncio
import contextlib
import os
import socket as socket_lib
import logging
import ssl
import sys

import pytest
import websockets

logger = logging.getLogger(__name__)


# Process memory limit in the backpressure tests: room for kernel buffers and the allocator, but not for the whole data stream
RSS_LIMIT_MB = 64


def require_rss(request) -> None:
    """Skips the test if the process memory cannot be measured: needs /proc (Linux) and not an emulator."""
    if not sys.platform.startswith("linux"):
        pytest.skip("needs /proc/<pid>/status")
    if request.config.getoption("--emulator"):
        pytest.skip("RSS of an emulated process cannot be measured")


def rss_mb(pid: int) -> float:
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) / 1024
    raise RuntimeError("no VmRSS")


def server_ssl_context(cert_dir: str) -> ssl.SSLContext:
    """TLS context of the server with server-cert.pem and server-key.pem from `cert_dir`."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(cert_dir, "server-cert.pem"), os.path.join(cert_dir, "server-key.pem"))
    return ctx


def free_port() -> int:
    with socket_lib.socket(socket_lib.AF_INET, socket_lib.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def drain(stream: asyncio.StreamReader | None, chunks: list[bytes]) -> None:
    if stream is None:
        return
    while True:
        chunk = await stream.read(4096)
        if not chunk:
            return
        chunks.append(chunk)


async def stop_process(proc: asyncio.subprocess.Process) -> None:
    """Stops the process without failing if it has already exited on its own
    (typical under Wine, where the timeouts inside the binary and in the test can race)."""
    if proc.returncode is not None:
        return
    try:
        proc.terminate()
    except ProcessLookupError:
        return
    try:
        await asyncio.wait_for(proc.wait(), timeout=5)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except ProcessLookupError:
            pass


async def wait_listening(port: int, proc: asyncio.subprocess.Process | None = None, output_on_exit: bool = False) -> None:
    """Waits until 127.0.0.1:port starts accepting connections. With `proc` fails as soon as the process
    has exited; `output_on_exit` adds its stdout/stderr to the error (only if nobody else reads them)."""
    for _ in range(50):
        if proc is not None and proc.returncode is not None:
            message = f"server exited prematurely with code {proc.returncode}"
            if output_on_exit:
                stdout, stderr = await proc.communicate()
                message += f"\nstdout: {(stdout or b'').decode(errors='replace')}\nstderr: {(stderr or b'').decode(errors='replace')}"
            raise RuntimeError(message)
        try:
            _, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.close()
            await writer.wait_closed()
            return
        except OSError:
            await asyncio.sleep(0.1)
    raise RuntimeError(f"server did not start listening on {port}")


def log_binary_output(stdout_chunks: list[bytes], stderr_chunks: list[bytes]) -> None:
    stdout = b"".join(stdout_chunks).decode(errors="replace")
    stderr = b"".join(stderr_chunks).decode(errors="replace")
    logger.info("[bin] stdout:\n%s", stdout)
    logger.info("[bin] stderr:\n%s", stderr)


@contextlib.asynccontextmanager
async def serve_checked(handler, *args, **kwargs):
    """
    `websockets.serve`, after which the first exception of `handler` is raised: the server itself only writes it to the log,
    and a test with checks in the handler would pass.
    """
    errors = []

    async def checked(ws):
        try:
            await handler(ws)
        except Exception as exc:
            errors.append(exc)
            raise

    async with websockets.serve(checked, *args, **kwargs) as server:
        yield server
    if errors:
        raise errors[0]


async def run_client_against(binary: list[str], port: int, handler, manual_port: int = None, timeout: float = 15, extra_args: list = None) -> None:
    """
    Starts a WS server and connects the client binary to it.
    """
    extra = extra_args or []

    if manual_port is not None:
        args_str = " ".join(extra)
        print(f"\n[manual mode] run the binary:\n  {' '.join(binary)} --host 127.0.0.1 --port {manual_port} {args_str}\n")
        async with serve_checked(handler, "127.0.0.1", manual_port):
            print(f"[manual mode] WS server listening on {manual_port}, waiting for connection...")
            await asyncio.Future()
        return

    async def _run():
        async with serve_checked(handler, "127.0.0.1", port):
            proc = await asyncio.create_subprocess_exec(
                *binary, "--host", "127.0.0.1", "--port", str(port), *extra,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            logger.debug("[py] client process started, pid=%d, port=%d", proc.pid, port)
            stdout_chunks: list[bytes] = []
            stderr_chunks: list[bytes] = []
            drain_out = asyncio.create_task(drain(proc.stdout, stdout_chunks))
            drain_err = asyncio.create_task(drain(proc.stderr, stderr_chunks))
            try:
                await proc.wait()
            finally:
                await stop_process(proc)
                await asyncio.gather(drain_out, drain_err)
                log_binary_output(stdout_chunks, stderr_chunks)
        assert proc.returncode == 0, (
            f"client exited {proc.returncode}\n"
            f"stdout: {b''.join(stdout_chunks).decode(errors='replace')}\n"
            f"stderr: {b''.join(stderr_chunks).decode(errors='replace')}"
        )

    await asyncio.wait_for(_run(), timeout=timeout)


async def run_against_server(
    binary: list[str],
    port: int,
    path: str,
    handler,
    manual_port: int = None,
    timeout: float = 15,
    extra_args: list = None,
    additional_headers: dict[str, str] | None = None,
) -> None:
    """
    Starts the server binary and connects to it as a WS client.
    """
    extra = extra_args or []

    if manual_port is not None:
        args_str = " ".join(extra)
        print(f"\n[manual mode] start the binary:\n  {' '.join(binary)} --port {manual_port} {args_str}\n")
        url = f"ws://127.0.0.1:{manual_port}{path}"
        print(f"[manual mode] connecting to {url} ...")
        async with websockets.connect(url, additional_headers=additional_headers) as ws:
            await handler(ws)
        return

    proc = await asyncio.create_subprocess_exec(
        *binary, "--port", str(port), *extra,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    logger.debug("[py] server process started, pid=%d, port=%d", proc.pid, port)
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    drain_out = asyncio.create_task(drain(proc.stdout, stdout_chunks))
    drain_err = asyncio.create_task(drain(proc.stderr, stderr_chunks))
    try:
        url = f"ws://127.0.0.1:{port}{path}"

        async def _connect_and_run():
            await wait_listening(port, proc)
            logger.debug("[py] connecting WS to %s", url)
            await _run_handler(url, handler, additional_headers=additional_headers)
            logger.debug("[py] handler done")

        await asyncio.wait_for(_connect_and_run(), timeout=timeout)
    finally:
        logger.debug("[py] terminating server process pid=%d", proc.pid)
        await stop_process(proc)
        await asyncio.gather(drain_out, drain_err)
        log_binary_output(stdout_chunks, stderr_chunks)


async def _run_handler(url, handler, additional_headers=None):
    logger.debug("[py] websockets.connect(%s)", url)
    async with websockets.connect(url, additional_headers=additional_headers) as ws:
        logger.debug("[py] connected, calling handler")
        await handler(ws)
        logger.debug("[py] handler returned")
