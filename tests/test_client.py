import asyncio
import gzip
import socket
import threading
import time
import zlib
from collections.abc import Callable, Iterator

import brotli  # type: ignore[import-untyped]
import pytest
import zstandard
from pytest_httpserver import HTTPServer

from httpx_curl_cffi import CurlTransport
from tests.conftest import PolymorphClient, httpx

HTTPX_USER_AGENT = httpx.Client().headers["user-agent"]


async def test_ok(httpserver: HTTPServer, client: PolymorphClient) -> None:
    httpserver.expect_request(
        "/test",
        headers={"user-agent": HTTPX_USER_AGENT},
    ).respond_with_data(
        "OK",
        200,
    )
    resp = await client.get(httpserver.url_for("/test"))
    resp.raise_for_status()
    assert resp.text == "OK"


async def test_redirect(httpserver: HTTPServer, client: PolymorphClient) -> None:
    httpserver.expect_ordered_request(
        "/redirect",
        headers={"user-agent": HTTPX_USER_AGENT},
    ).respond_with_data(
        "redirect",
        301,
        headers={"location": httpserver.url_for("/test")},
    )
    httpserver.expect_ordered_request(
        "/test",
        headers={"user-agent": HTTPX_USER_AGENT},
    ).respond_with_data(
        "OK",
        200,
    )
    resp = await client.get(httpserver.url_for("/redirect"), follow_redirects=True)
    resp.raise_for_status()
    assert resp.history[0].text == "redirect"
    assert resp.text == "OK"


async def test_404(httpserver: HTTPServer, client: PolymorphClient) -> None:
    httpserver.expect_request(
        "/test",
        headers={"user-agent": HTTPX_USER_AGENT},
    ).respond_with_data(
        "not_found",
        404,
    )
    resp = await client.get(httpserver.url_for("/test"))
    with pytest.raises(httpx.HTTPStatusError) as exc:
        resp.raise_for_status()
    assert exc.value.response.status_code == httpx.codes.NOT_FOUND
    assert resp.text == "not_found"


async def test_post(httpserver: HTTPServer, client: PolymorphClient) -> None:
    httpserver.expect_request(
        "/test",
        headers={"user-agent": HTTPX_USER_AGENT},
        json={"hello": "world"},
    ).respond_with_data(
        "OK",
        200,
    )
    resp = await client.post(httpserver.url_for("/test"), json={"hello": "world"})
    resp.raise_for_status()
    assert resp.text == "OK"


async def test_stream(httpserver: HTTPServer, client: PolymorphClient) -> None:
    httpserver.expect_request(
        "/test",
        headers={"user-agent": HTTPX_USER_AGENT},
    ).respond_with_data(
        "OK",
        200,
    )
    async with client.stream(
        "POST",
        httpserver.url_for("/test"),
    ) as resp:
        resp.raise_for_status()
        if isinstance(resp.stream, httpx.SyncByteStream):
            assert resp.read() == b"OK"
        else:
            assert isinstance(resp.stream, httpx.AsyncByteStream)
            assert await resp.aread() == b"OK"
        assert resp.text == "OK"


_ENCODERS: dict[str, Callable[[bytes], bytes]] = {
    "gzip": gzip.compress,
    "deflate": zlib.compress,
    "br": brotli.compress,
    "zstd": zstandard.compress,
}


@pytest.mark.parametrize("encoding", list(_ENCODERS))
async def test_encoded(
    httpserver: HTTPServer,
    client: PolymorphClient,
    encoding: str,
) -> None:
    httpserver.expect_request("/test").respond_with_data(
        _ENCODERS[encoding](b"OK"),
        200,
        headers={"content-encoding": encoding},
    )
    resp = await client.get(httpserver.url_for("/test"))
    resp.raise_for_status()
    assert resp.headers["content-encoding"] == encoding
    assert resp.text == "OK"


@pytest.mark.parametrize("encoding", list(_ENCODERS))
async def test_encoded_raw(
    httpserver: HTTPServer,
    client: PolymorphClient,
    encoding: str,
) -> None:
    # raw content isn't decoded by curl, as by httpx transports, so responses
    # may be created of it again (e.g. by transports wrapping this one)
    encoded = _ENCODERS[encoding](b"OK")
    httpserver.expect_request("/test").respond_with_data(
        encoded,
        200,
        headers={"content-encoding": encoding},
    )
    async with client.stream("GET", httpserver.url_for("/test")) as resp:
        if isinstance(resp.stream, httpx.SyncByteStream):
            raw = b"".join(resp.iter_raw())
        else:
            raw = b"".join([chunk async for chunk in resp.aiter_raw()])
    assert raw == encoded
    assert httpx.Response(200, headers=resp.headers, content=raw).text == "OK"


class _EndlessServer:
    """Raw socket server of endless chunked response (limited by 3 seconds,
    so test isn't hanging if transfer isn't aborted), counting open connections
    """

    def __init__(self) -> None:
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
            self.open += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        chunk = b"400\r\n" + b"x" * 1024 + b"\r\n"
        deadline = time.monotonic() + 3
        try:
            conn.recv(65536)
            conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            while time.monotonic() < deadline:
                conn.sendall(chunk)  # fails when closed by client
                time.sleep(0.01)
            conn.sendall(b"0\r\n\r\n")
        except OSError:
            pass
        finally:
            conn.close()
            self.open -= 1

    def close(self) -> None:
        self._sock.close()


@pytest.fixture
def endless_server() -> Iterator[_EndlessServer]:
    server = _EndlessServer()
    yield server
    server.close()


async def test_stream_closed_early(
    endless_server: _EndlessServer,
    client: PolymorphClient,
) -> None:
    if not client.is_async and not CurlTransport._stream_enabled:  # noqa: SLF001
        pytest.skip("response is read on request, as stream mode is disabled")

    start = time.monotonic()
    async with client.stream("GET", endless_server.url) as resp:
        if isinstance(resp.stream, httpx.SyncByteStream):
            next(resp.iter_raw())
        else:
            await anext(resp.aiter_raw())
    # transfer aborted on close, not waiting for the whole body
    assert time.monotonic() - start < 1
    # connection closed (receiving stopped by curl), not only not read
    await asyncio.sleep(0.1)
    assert endless_server.open == 0


async def test_timeout_none(httpserver: HTTPServer, client: PolymorphClient) -> None:
    httpserver.expect_request("/test").respond_with_data("OK")
    for timeout in [None, httpx.Timeout(None, read=5), httpx.Timeout(5, read=None)]:
        resp = await client.get(httpserver.url_for("/test"), timeout=timeout)
        assert resp.text == "OK"
