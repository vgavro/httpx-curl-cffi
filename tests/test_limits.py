"""`httpx.Limits` of transports, connections reuse checked by connections
accepted by keep-alive server, compared with httpx transports.
"""

import asyncio
import socket
import threading
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from httpx_curl_cffi import AsyncCurlTransport
from tests.conftest import PolymorphClient, httpx


class _Server:
    """Keep-alive HTTP/1.1 server, counting accepted and open connections"""

    def __init__(self) -> None:
        self.accepted = 0
        self.open = 0
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen()
        self.url = f"http://127.0.0.1:{self._sock.getsockname()[1]}/"
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:  # closed
                return
            self.accepted += 1
            self.open += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        buf = b""
        with conn:
            try:
                while data := conn.recv(65536):
                    buf += data
                    while b"\r\n\r\n" in buf:
                        _, buf = buf.split(b"\r\n\r\n", 1)
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            except OSError:
                pass
            finally:
                self.open -= 1

    def close(self) -> None:
        self._sock.close()


@pytest.fixture
def server_factory() -> Iterator[Callable[[], _Server]]:
    servers: list[_Server] = []

    def factory() -> _Server:
        servers.append(_Server())
        return servers[-1]

    yield factory
    for server in servers:
        server.close()


@pytest.fixture
def server(server_factory: Callable[[], _Server]) -> _Server:
    return server_factory()


# NOTE: sync curl transport doesn't reuse connections in stream mode
# (curl_cffi>=0.15), as curl handle is duplicated for each request
_REUSING_TRANSPORTS: dict[str, Callable[[dict[str, Any]], Any]] = {
    "httpx": lambda kwargs: httpx.HTTPTransport(**kwargs),
    "httpx_async": lambda kwargs: httpx.AsyncHTTPTransport(**kwargs),
    "curl_async": lambda kwargs: AsyncCurlTransport(**kwargs),
}


def _client(transport: str, limits: httpx.Limits) -> PolymorphClient:
    return PolymorphClient(
        transport=_REUSING_TRANSPORTS[transport]({"limits": limits}),
        trust_env=False,
    )


@pytest.mark.parametrize("transport", list(_REUSING_TRANSPORTS))
async def test_connection_reused(server: _Server, transport: str) -> None:
    async with _client(transport, httpx.Limits()) as client:
        for _ in range(3):
            (await client.get(server.url)).raise_for_status()
    assert server.accepted == 1


@pytest.mark.parametrize("transport", list(_REUSING_TRANSPORTS))
async def test_keepalive_expiry(server: _Server, transport: str) -> None:
    async with _client(transport, httpx.Limits(keepalive_expiry=1)) as client:
        await client.get(server.url)
        await asyncio.sleep(2.1)
        await client.get(server.url)
    assert server.accepted == 2  # noqa: PLR2004


@pytest.mark.parametrize("transport", list(_REUSING_TRANSPORTS))
async def test_max_keepalive_connections_zero(server: _Server, transport: str) -> None:
    async with _client(transport, httpx.Limits(max_keepalive_connections=0)) as client:
        for _ in range(3):
            await client.get(server.url)
    assert server.accepted == 3  # noqa: PLR2004


@pytest.mark.parametrize("transport", ["httpx_async", "curl_async"])
async def test_max_keepalive_connections(
    server_factory: Callable[[], _Server],
    transport: str,
) -> None:
    servers = server_factory(), server_factory()
    async with _client(transport, httpx.Limits(max_keepalive_connections=1)) as client:
        # both connections opened by concurrent streams, only one is kept
        # (read, as connection of not read stream is closed by httpx)
        async with (
            client.stream("GET", servers[0].url) as resp0,
            client.stream("GET", servers[1].url) as resp1,
        ):
            await resp0.aread()
            await resp1.aread()
        await asyncio.sleep(0.1)  # closed connections handled by server
        assert servers[0].open + servers[1].open == 1


async def test_max_connections_unlimited(server: _Server) -> None:
    transport = AsyncCurlTransport(limits=httpx.Limits(max_connections=None))
    async with (
        httpx.AsyncClient(transport=transport, trust_env=False) as client,
        client.stream("GET", server.url),
        client.stream("GET", server.url),
        client.stream("GET", server.url),
    ):
        await client.get(server.url, timeout=httpx.Timeout(5, pool=0.5))


def test_max_connections_and_limits() -> None:
    with pytest.raises(TypeError):
        AsyncCurlTransport(max_connections=1, limits=httpx.Limits())
