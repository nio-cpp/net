import asyncio
import json

import pytest

from ws_helpers import free_port, run_client_against


async def send_recv(ws, op: str, args: list) -> dict:
    await ws.send(json.dumps({"op": op, "args": args}))
    return json.loads(await asyncio.wait_for(ws.recv(), timeout=5))


def test_add(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        resp = await send_recv(ws, "add", [1, 2, 3, 4, 5])
        assert resp == {"result": 15}

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_sub(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        resp = await send_recv(ws, "sub", [100, 30, 15])
        assert resp == {"result": 55}

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_mul(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        resp = await send_recv(ws, "mul", [2, 3, 4])
        assert resp == {"result": 24}

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_div(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        resp = await send_recv(ws, "div", [1000, 4, 5])
        assert resp == {"result": 50}

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_div_by_zero(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        resp = await send_recv(ws, "div", [42, 0])
        assert "result" not in resp
        assert "division by zero" in resp["error"]

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_mod(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        resp = await send_recv(ws, "mod", [10, 3])
        assert resp == {"result": 1}

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_mod_by_zero(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        resp = await send_recv(ws, "mod", [10, 0])
        assert "result" not in resp
        assert "division by zero" in resp["error"]

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_unknown_op(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        resp = await send_recv(ws, "unknown", [1, 2])
        assert "result" not in resp
        assert "unknown" in resp["error"]

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_empty_args(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        resp = await send_recv(ws, "add", [])
        assert "result" not in resp
        assert "error" in resp

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))
