import asyncio
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import pytest
from pytest_httpserver import HTTPServer
from werkzeug import Request, Response

from httpx_curl_cffi import AsyncCurlTransport, CurlOpt, CurlTransport
from tests.conftest import PolymorphClient, httpx

CHUNK = b"x" * 1024
CHUNKS = 300
SIZE = len(CHUNK) * CHUNKS


def _iter_body(chunk: bytes, count: int) -> Iterator[bytes]:
    for _ in range(count):
        yield chunk


async def _aiter_body(chunk: bytes, count: int) -> AsyncIterator[bytes]:
    for _ in range(count):
        await asyncio.sleep(0)
        yield chunk


def _body(
    client: PolymorphClient,
    chunk: bytes = CHUNK,
    count: int = CHUNKS,
) -> Iterator[bytes] | AsyncIterator[bytes]:
    if client.is_async:
        return _aiter_body(chunk, count)
    return _iter_body(chunk, count)


def _echo_framing(req: Request) -> Response:
    # framing headers and body size as received by the server
    return Response(
        f"{req.headers.get('transfer-encoding')} "
        f"{req.headers.get('content-length')} "
        f"{req.headers.get('expect')} "
        f"{len(req.get_data())}",
    )


async def test_body_iterator(
    httpserver: HTTPServer,
    client: PolymorphClient,
) -> None:
    httpserver.expect_request("/test", method="POST").respond_with_handler(
        _echo_framing,
    )
    resp = await client.post(httpserver.url_for("/test"), content=_body(client))
    resp.raise_for_status()
    assert resp.text == f"chunked None None {SIZE}"


async def test_body_iterator_parallel(
    httpserver: HTTPServer,
    ca_cert_pem_path: str,
) -> None:
    httpserver.expect_request("/test", method="POST").respond_with_handler(
        _echo_framing,
    )
    transport = AsyncCurlTransport(curl_options={CurlOpt.CAINFO: ca_cert_pem_path})
    async with httpx.AsyncClient(transport=transport) as client:
        resps = await asyncio.gather(
            *(
                client.post(
                    httpserver.url_for("/test"),
                    content=_aiter_body(CHUNK, CHUNKS),
                )
                for _ in range(5)
            ),
        )
    for resp in resps:
        resp.raise_for_status()
        assert resp.text == f"chunked None None {SIZE}"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"content": b"hello"},
        {"content": "hello"},
        {"json": {"hello": "world"}},
        {"data": {"hello": "world"}},
    ],
)
async def test_body_in_memory(
    httpserver: HTTPServer,
    client: PolymorphClient,
    kwargs: dict[str, Any],
) -> None:
    request = httpx.Request("POST", httpserver.url_for("/test"), **kwargs)
    httpserver.expect_request(
        "/test",
        method="POST",
        data=request.read(),
    ).respond_with_handler(
        lambda req: Response(
            f"{req.headers.get('content-type')} {req.headers.get('content-length')}",
        ),
    )
    resp = await client.post(httpserver.url_for("/test"), **kwargs)
    resp.raise_for_status()
    # NOTE: curl_cffi sets `application/octet-stream` for raw content
    content_type = request.headers.get("content-type", "application/octet-stream")
    assert resp.text == f"{content_type} {len(request.content)}"


async def test_body_empty(httpserver: HTTPServer, client: PolymorphClient) -> None:
    httpserver.expect_request("/test", method="GET").respond_with_handler(
        _echo_framing,
    )
    resp = await client.get(httpserver.url_for("/test"))
    resp.raise_for_status()
    assert resp.text == "None None None 0"


async def test_body_multipart(
    httpserver: HTTPServer,
    client: PolymorphClient,
    tmp_path: Path,
) -> None:
    path = tmp_path / "file.txt"
    path.write_bytes(CHUNK * CHUNKS)

    def handler(req: Request) -> Response:
        file = req.files["file"]
        return Response(
            f"{req.headers.get('transfer-encoding')} "
            f"{req.headers.get('content-length') is not None} "
            f"{file.filename} {len(file.read())} {req.form['field']}",
        )

    httpserver.expect_request("/test", method="POST").respond_with_handler(handler)
    with path.open("rb") as file:
        resp = await client.post(
            httpserver.url_for("/test"),
            data={"field": "value"},
            files={"file": file},
        )
    resp.raise_for_status()
    assert resp.text == f"None True file.txt {SIZE} value"


async def test_body_large(httpserver: HTTPServer, client: PolymorphClient) -> None:
    # curl sends `Expect: 100-continue` for bodies over 1 MB by default
    size = 2 * 1024 * 1024
    httpserver.expect_request("/test", method="POST").respond_with_handler(
        _echo_framing,
    )
    resp = await client.post(httpserver.url_for("/test"), content=b"x" * size)
    resp.raise_for_status()
    assert resp.text == f"None {size} None {size}"

    content = _body(client, CHUNK * 1024, size // (len(CHUNK) * 1024))
    resp = await client.post(httpserver.url_for("/test"), content=content)
    resp.raise_for_status()
    assert resp.text == f"chunked None None {size}"


async def test_body_iterator_redirect(
    httpserver: HTTPServer,
    client: PolymorphClient,
) -> None:
    httpserver.expect_request("/redirect", method="POST").respond_with_data(
        "redirect",
        307,
        headers={"location": httpserver.url_for("/test")},
    )
    httpserver.expect_request("/test", method="POST").respond_with_handler(
        _echo_framing,
    )
    url = httpserver.url_for("/redirect")
    if CurlTransport._stream_request_enabled:  # noqa: SLF001
        # as native httpx transports, streams are not replayed
        with pytest.raises(httpx.StreamConsumed):
            await client.post(url, content=_body(client), follow_redirects=True)
    else:
        # read into memory before
        resp = await client.post(url, content=_body(client), follow_redirects=True)
        resp.raise_for_status()
        assert resp.text.endswith(f" None {SIZE}")
