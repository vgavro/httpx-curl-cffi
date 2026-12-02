import asyncio
import math
import re
import ssl
import sys
from asyncio import AbstractEventLoop
from collections.abc import AsyncIterator, Iterator, Sequence
from contextvars import ContextVar
from datetime import timedelta
from functools import cache
from http.cookiejar import Cookie, CookieJar
from importlib.metadata import version
from pathlib import PurePath
from types import ModuleType
from typing import (
    TYPE_CHECKING,
    Any,
    ClassVar,
    Generic,
    Literal,
    TypeAlias,
    TypedDict,
    TypeVar,
    cast,
    overload,
)

if sys.version_info < (3, 11):
    from typing_extensions import Unpack
else:
    from typing import Unpack

import httpx
from curl_cffi import (
    AsyncCurl,
    Curl,
    CurlECode,
    CurlHttpVersion,
    CurlInfo,
    CurlMOpt,
    CurlOpt,
)
from curl_cffi._wrapper import ffi as _ffi
from curl_cffi._wrapper import lib as _lib
from curl_cffi.requests import Response as _CurlResponse
from curl_cffi.requests.impersonate import (
    ExtraFingerprints,
    ExtraFpDict,
)
from curl_cffi.requests.session import (
    AsyncSession as _AsyncSession,
)
from curl_cffi.requests.session import (
    BaseSession as _BaseSession,
)
from curl_cffi.requests.session import (
    Session as _SyncSession,
)
from curl_cffi.requests.session import ThreadType

# Transports are compatible with both httpx and httpx2 (if installed),
# `httpx.Client` and `httpx2.Client` are accepted (by type checkers too)
# as transports are subclasses of both, responses and errors are created
# of the same module as request (also httpx aliased by `httpx2.alias_httpx()`).
if TYPE_CHECKING:
    import httpx2  # type: ignore[import-not-found, unused-ignore]
else:
    try:
        import httpx2
    except ImportError:
        httpx2 = None

if TYPE_CHECKING:
    from curl_cffi.requests.impersonate import (
        BrowserTypeLiteral,
    )
else:
    try:
        from curl_cffi.requests.impersonate import (
            BrowserTypeLiteral,
        )
    except ImportError:
        # marked to be removed in curl_cffi>=1.0
        from curl_cffi.requests.impersonate import BrowserType

        BrowserTypeLiteral = Literal[tuple(e.value for e in BrowserType)]

if TYPE_CHECKING:
    from curl_cffi.requests.session import (
        BaseSessionParams as _BaseSessionParams,
    )
else:
    try:
        from curl_cffi.requests.session import (
            BaseSessionParams as _BaseSessionParams,
        )
    except ImportError:
        _BaseSessionParams = dict[str, Any]

if TYPE_CHECKING:
    from curl_cffi.requests.exceptions import RequestException as _RequestError
else:
    try:
        from curl_cffi.requests.exceptions import RequestException as _RequestError
    except ImportError:
        from curl_cffi.requests.errors import RequestsError as _RequestError


_Request: TypeAlias = "httpx.Request | httpx2.Request"
_Response: TypeAlias = "httpx.Response | httpx2.Response"

if TYPE_CHECKING:
    _Proxy: TypeAlias = httpx.Proxy | httpx2.Proxy
    _Limits: TypeAlias = httpx.Limits | httpx2.Limits
else:
    _Proxy = httpx.Proxy | httpx2.Proxy if httpx2 else httpx.Proxy
    _Limits = httpx.Limits | httpx2.Limits if httpx2 else httpx.Limits


def _bases(*bases: type | None) -> tuple[type, ...]:
    # deduplicated, as httpx is httpx2 when aliased by `httpx2.alias_httpx()`
    return tuple(dict.fromkeys(base for base in bases if base))


def _httpx_of(request: _Request) -> ModuleType:
    if httpx2 and isinstance(request, httpx2.Request):
        return httpx2
    return httpx


@cache
def _httpx_default_headers(httpx_: ModuleType) -> list[tuple[str, str]]:
    return list(httpx_.Client(trust_env=False).headers.items())


# NOTE: by int, as `CurlError.code` is `int | CurlECode` (`CurlECode` is `IntEnum`)
# names of `httpx.RequestError` subclasses, as module depends on request,
# matching errors raised by httpx transports in the same cases (see tests);
# too generic codes are mapped by libcurl error message substrings,
# first matched, ending with "" as default (codes and messages differ by versions)
_CURL_ERRORS: dict[int, str | dict[str, str]] = {
    CurlECode.UNSUPPORTED_PROTOCOL: {
        "not supported": "UnsupportedProtocol",
        # unsupported HTTP version in response
        "": "RemoteProtocolError",
    },
    CurlECode.COULDNT_CONNECT: {
        # proxy responded to CONNECT not with 2xx (libcurl>=8.21 at least)
        "CONNECT tunnel failed": "ProxyError",
        "": "ConnectError",
    },
    CurlECode.COULDNT_RESOLVE_HOST: "ConnectError",
    # proxy connection errors are not `ProxyError` in httpx transports
    CurlECode.COULDNT_RESOLVE_PROXY: "ConnectError",
    CurlECode.PROXY: "ProxyError",
    CurlECode.SSL_CONNECT_ERROR: "ConnectError",
    CurlECode.SSL_CERTPROBLEM: "ConnectError",
    CurlECode.SSL_CIPHER: "ConnectError",
    CurlECode.PEER_FAILED_VERIFICATION: "ConnectError",
    CurlECode.SSL_CACERT_BADFILE: "ConnectError",
    CurlECode.SSL_CRL_BADFILE: "ConnectError",
    CurlECode.SSL_ISSUER_ERROR: "ConnectError",
    CurlECode.SSL_PINNEDPUBKEYNOTMATCH: "ConnectError",
    CurlECode.SSL_INVALIDCERTSTATUS: "ConnectError",
    CurlECode.SSL_CLIENTCERT: "ConnectError",
    CurlECode.ECH_REQUIRED: "ConnectError",
    CurlECode.QUIC_CONNECT_ERROR: "ConnectError",
    # NOTE: READ_ERROR and WRITE_ERROR are about request content and
    # response callback, not network, still the closest
    CurlECode.READ_ERROR: "ReadError",
    CurlECode.WRITE_ERROR: "WriteError",
    CurlECode.RECV_ERROR: {
        # proxy responded to CONNECT not with 2xx (libcurl 8.15)
        "CONNECT tunnel failed": "ProxyError",
        # invalid chunked encoding in response
        "chunk": "RemoteProtocolError",
        "": "ReadError",
    },
    CurlECode.SEND_ERROR: "WriteError",
    CurlECode.WEIRD_SERVER_REPLY: "RemoteProtocolError",
    CurlECode.GOT_NOTHING: "RemoteProtocolError",
    # peer closed connection before complete body
    CurlECode.PARTIAL_FILE: "RemoteProtocolError",
    CurlECode.HTTP2: "RemoteProtocolError",
    CurlECode.HTTP2_STREAM: "RemoteProtocolError",
    CurlECode.HTTP3: "RemoteProtocolError",
    CurlECode.BAD_CONTENT_ENCODING: "DecodingError",
    CurlECode.OPERATION_TIMEDOUT: {
        "Resolving timed out": "ConnectTimeout",
        "Connection timed out": "ConnectTimeout",
        # libcurl 8.7
        "Failed to connect": "ConnectTimeout",
        "SSL connection timeout": "ConnectTimeout",
        # NOTE: write timeouts are indistinguishable (as "Operation too slow")
        "": "ReadTimeout",
    },
}

_CURL_HTTP_VERSIONS: dict[CurlHttpVersion, bytes] = {
    # string enums compatible with native httpx transports
    CurlHttpVersion.V1_0: b"HTTP/1.0",
    CurlHttpVersion.V1_1: b"HTTP/1.1",
    CurlHttpVersion.V2_0: b"HTTP/2",
    CurlHttpVersion.V3: b"HTTP/3",
}


def _create_error(req: _Request, exc: _RequestError) -> Exception:
    assert exc.code, "Curl error code undefined"
    msg = exc.args[0]
    names = _CURL_ERRORS.get(exc.code, "RequestError")
    if isinstance(names, dict):
        name = next(name for substr, name in names.items() if substr in msg)
    else:
        name = names
    error_cls = getattr(_httpx_of(req), name)
    # NOTE: we're loosing curl error code here
    return error_cls(msg, request=req)  # type: ignore[no-any-return]


class _DummyCookieJar(CookieJar):
    def set_cookie(self, cookie: Cookie) -> None:  # noqa:ARG002
        return


if TYPE_CHECKING:
    # NOTE: base classes of httpx and httpx2 are not compatible for type checkers
    # (different request and response types), still methods are overloaded

    class _AsyncByteStream(httpx.AsyncByteStream, httpx2.AsyncByteStream): ...

    class _SyncByteStream(httpx.SyncByteStream, httpx2.SyncByteStream): ...

    class _BaseTransport(  # type: ignore[misc]
        httpx.BaseTransport,
        httpx2.BaseTransport,
    ): ...

    class _AsyncBaseTransport(  # type: ignore[misc]
        httpx.AsyncBaseTransport,
        httpx2.AsyncBaseTransport,
    ): ...

else:

    class _AsyncByteStream(
        *_bases(httpx.AsyncByteStream, httpx2.AsyncByteStream if httpx2 else None),
    ): ...

    class _SyncByteStream(
        *_bases(httpx.SyncByteStream, httpx2.SyncByteStream if httpx2 else None),
    ): ...

    class _BaseTransport(
        *_bases(httpx.BaseTransport, httpx2.BaseTransport if httpx2 else None),
    ): ...

    class _AsyncBaseTransport(
        *_bases(
            httpx.AsyncBaseTransport,
            httpx2.AsyncBaseTransport if httpx2 else None,
        ),
    ): ...


class CurlAsyncByteStream(_AsyncByteStream):
    _req: _Request
    _resp: _CurlResponse

    def __init__(self, req: _Request, resp: _CurlResponse) -> None:
        self._req = req
        self._resp = resp

    async def __aiter__(self) -> AsyncIterator[bytes]:
        if not self._resp.queue:
            # stream mode disabled
            yield self._resp.content
            return
        try:
            async for data in self._resp.aiter_content():
                yield data
        except _RequestError as _exc:
            raise _create_error(self._req, _exc) from _exc

    async def aclose(self) -> None:
        # transfer is aborted on next chunk, as `Response.aclose` waits for the
        # whole body in curl_cffi<0.17.1 (`quit_now` set by sync `close` only),
        # aborting itself since (`quit_now` removed)
        quit_now = getattr(self._resp, "quit_now", None)
        if quit_now:
            quit_now.set()
        await self._resp.aclose()


class CurlSyncByteStream(_SyncByteStream):
    _req: _Request
    _resp: _CurlResponse

    def __init__(self, req: _Request, resp: _CurlResponse) -> None:
        self._req = req
        self._resp = resp

    def __iter__(self) -> Iterator[bytes]:
        if not self._resp.queue:
            # stream mode disabled
            yield self._resp.content
            return
        try:
            yield from self._resp.iter_content()
        except _RequestError as _exc:
            raise _create_error(self._req, _exc) from _exc

    def close(self) -> None:
        self._resp.close()


def _adapt_cert(
    cert: PurePath | tuple[PurePath, PurePath] | None,
) -> str | tuple[str, str] | None:
    if not cert:
        return None
    if isinstance(cert, tuple):
        cert_len = 2
        if not all(isinstance(x, PurePath) for x in cert) or not len(cert) == cert_len:
            raise TypeError("cert expected to be `Path | tuple[Path, Path]`")
        return str(cert[0]), str(cert[1])
    if not isinstance(cert, PurePath):
        raise TypeError("cert expected to be `Path | tuple[Path, Path]`")
    return str(cert)


class CurlTransportParams(TypedDict, total=False):
    """httpx-compatible Transport parameters,
    corresponds to `curl_cffi.requests.session.BaseSessionParams`
    """

    debug: bool

    ## ---- Request arguments set on `httpx.HTTPTransport` by httpx design,
    ## still it's request parameters in `curl_cffi.requests.Session`
    ## and we may override them in `Request.extensions`

    proxy: str | _Proxy | None

    verify: bool
    # Deprecated with httpx if favor of passing `verify` as `ssl.SSLContext`,
    # in `httpx` it's (certfile, keyfile=None, password=None)
    # `str | tuple[str, str] | tuple[str, str, str]`
    # here it's certfile, keyfile without password?
    # TODO: make this in-memory data instead of filenames
    cert: PurePath | tuple[PurePath, PurePath] | None

    ## in `httpx.HTTPTransport` it's http1=True, http2=false arguments,
    ## don't try to mimic that
    http_version: CurlHttpVersion | None

    ## name compatible with `httpx.HTTPTransport`
    ## binds to "interfrace" `curl_cffi` parameter
    local_address: str | None

    ## compatible with `httpx.HTTPTransport`, while libcurl defaults
    ## are kept if not set (not `httpx` defaults), `max_connections`
    ## is ignored by `CurlTransport` (no limit), see README
    limits: _Limits | None

    ## --- Curl-impersonate related params,
    ## should be passed in `Request.extensions`, but may be set on transport
    impersonate: BrowserTypeLiteral | None
    ja3: str | None
    akamai: str | None
    extra_fp: ExtraFingerprints | ExtraFpDict | None
    default_headers: bool

    ## --- Curl related params
    curl_options: dict[CurlOpt, Any]
    # https://curl.se/libcurl/c/curl_easy_getinfo.html
    curl_infos: list[CurlInfo]


# libcurl `long` max (32 bit on Windows)
_CURL_LONG_MAX = 2**31 - 1


def _create_limits_options(limits: _Limits) -> dict[CurlOpt, Any]:
    # `max_connections` is implemented by transports
    options: dict[CurlOpt, Any] = {}
    if limits.keepalive_expiry is not None:
        # idle seconds of connection to be reused (libcurl default 118)
        options[CurlOpt.MAXAGE_CONN] = math.ceil(limits.keepalive_expiry)
    else:
        options[CurlOpt.MAXAGE_CONN] = _CURL_LONG_MAX
    if limits.max_keepalive_connections == 0:
        # connections are closed after each request
        options[CurlOpt.FORBID_REUSE] = 1
    elif limits.max_keepalive_connections is not None:
        # connections cache of easy handle (libcurl default 5), for
        # sync transport, while async transport sets cache of multi handle
        options[CurlOpt.MAXCONNECTS] = limits.max_keepalive_connections
    return options


# not split by ".", as pre-releases may be "0.16rc1" (not "0.16.0rc1")
_CURL_CFFI_VERSION = tuple(int(x) for x in re.findall(r"\d+", version("curl-cffi"))[:2])


SessionT = TypeVar("SessionT", bound=_BaseSession)


class BaseCurlTransport(Generic[SessionT]):
    _session_cls: type[SessionT]
    _session: SessionT
    _stream_wrap_cls: ClassVar[type[CurlSyncByteStream | CurlAsyncByteStream]]

    # Transport API should always return responses in stream mode,
    # still you may force curl-cffi not to use stream ONLY in case of bugs,
    # which should be fixed in curl-cffi anyway.
    _stream_enabled: bool = True

    # Request content is streamed by curl as iterable in curl_cffi>=0.16
    # (pausing on async iterables), read into memory before
    _stream_request_enabled: bool = _CURL_CFFI_VERSION >= (0, 16)

    @staticmethod
    def _create_session_params(
        params: CurlTransportParams,
    ) -> _BaseSessionParams:
        if isinstance(params.get("verify"), ssl.SSLContext):
            raise TypeError(
                "verify parameter can't be `ssl.SSLContext` "
                "because OpenSSL may not be used",
            )

        # See https://github.com/lexiforest/curl_cffi/issues/345
        # curl is always using environ,
        # We're explicitly setting PROXY and NOPROXY options below
        # to override proxy usage from environ (unless set in curl_options).
        # Fixed the same way for trust_env=False in curl_cffi>=0.17
        # (still needed before) https://github.com/lexiforest/curl_cffi/pull/867
        # With httpx it's expected that proxy environ
        # read by `httpx.Client` with trust_env=True (default),
        # and separate mounts created with separate transports.
        assert not params.get("trust_env")

        curl_options = dict(params.get("curl_options") or {})
        # Content is decoded by httpx (as for its own transports) by
        # `content-encoding` header, so raw content of responses is encoded.
        # https://github.com/lexiforest/curl_cffi/issues/438
        curl_options[CurlOpt.HTTP_CONTENT_DECODING] = 0

        proxy = params.get("proxy", None)
        if proxy:
            if isinstance(proxy, str):
                proxy = httpx.Proxy(url=proxy)
        else:
            proxy = None
            # """
            # Setting the proxy string to "" (an empty string)
            # explicitly disables the use of a proxy,
            # even if there is an environment variable set for it.
            # """
            # https://curl.se/libcurl/c/CURLOPT_PROXY.html
            curl_options.setdefault(CurlOpt.PROXY, "")
        # """
        # Setting the noproxy string to "" (an empty string)
        # explicitly enables the proxy for all hostnames,
        # even if there is an environment variable set for it.
        # """
        # https://curl.se/libcurl/c/CURLOPT_NOPROXY.html
        curl_options.setdefault(CurlOpt.NOPROXY, "")

        limits = params.get("limits")
        if limits:
            for opt, value in _create_limits_options(limits).items():
                curl_options.setdefault(opt, value)

        return {
            "debug": params.get("debug", False),
            "proxy": str(proxy.url) if proxy else None,
            "proxy_auth": proxy.auth if proxy and proxy.auth else None,
            # NOTE: `proxy_headers` is not currently
            # supported in Session, while it's achievable
            # in `curl-cffi` in general.
            "verify": params.get("verify", True),
            "cert": _adapt_cert(params.get("cert")),
            "http_version": params.get("http_version"),
            "interface": params.get("local_address"),
            "impersonate": params.get("impersonate"),
            "ja3": params.get("ja3"),
            "akamai": params.get("akamai"),
            "extra_fp": params.get("extra_fp"),
            "default_headers": params.get("default_headers", False),
            "curl_options": curl_options,
            "curl_infos": params.get("curl_infos"),
            # NOTE: trust_env isn't working, see ticket above
            "trust_env": False,
            "cookies": _DummyCookieJar(),
            "allow_redirects": False,
        }

    @staticmethod
    def _create_headers(
        raw_headers: Sequence[tuple[bytes, bytes | None]],
    ) -> list[tuple[bytes, bytes]]:
        return [(h, v or b"") for h, v in raw_headers]

    def _is_request_streamed(self, req: _Request) -> bool:
        # in-memory content (also empty) is not streamed, as curl uploads
        # with `Transfer-Encoding: chunked` streams without `Content-Length`
        return self._stream_request_enabled and not isinstance(
            req.stream,
            _httpx_of(req).ByteStream,
        )

    @staticmethod
    def _create_timeout(req: _Request) -> tuple[float, float] | None:
        # `request.extensions["timeout"]["write"]` is ignored,
        # make this write+read sum?
        connect = req.extensions["timeout"]["connect"]
        read = req.extensions["timeout"]["read"]
        # NOTE: `None` (no timeout) isn't supported in curl_cffi tuple,
        # which is summed as read timeout (or total timeout without stream mode)
        if read is None:
            # no timeout, while connect timeout is libcurl default (300 seconds)
            return None
        # 0 is libcurl default connect timeout (300 seconds)
        return (0 if connect is None else connect, read)

    def _create_request_params(self, req: _Request) -> dict[str, Any]:
        # as httpx transports, while curl supports more protocols
        if req.url.scheme not in {"http", "https"}:
            msg = f"Request URL has an unsupported protocol '{req.url.scheme}://'."
            raise _httpx_of(req).UnsupportedProtocol(msg, request=req)

        if self._session.default_headers:
            # drop httpx default headers
            for header, value in _httpx_default_headers(_httpx_of(req)):
                if req.headers.get(header) == value:
                    req.headers.pop(header, None)

        # httpx has `pool`, `write`, `read`, `connect` timeouts
        # curl has `--connect-timeout` and overall `--max-time` timeouts,
        # `pool` timeout is implemented by `AsyncCurlTransport` only
        # (see `_PoolTimeoutAsyncSession`)
        assert "timeout" in req.extensions

        return {
            "method": req.method,
            "url": str(req.url),
            # expected `req.read` or `req.aread` was called unless streamed
            # (stream iterated by curl, `httpx.StreamConsumed` raised on replay)
            **(
                {"content": req.stream}
                if self._is_request_streamed(req)
                else {"data": req.content}
            ),
            "headers": req.headers.raw,
            "timeout": self._create_timeout(req),
            "interface": req.extensions.get("local_address"),
            "stream": self._stream_enabled,
        }

    def _create_response(
        self,
        req: _Request,
        _resp: _CurlResponse,
    ) -> Any:
        httpx_ = _httpx_of(req)
        # TODO: curl_cffi has always empty headers in `_resp.request.headers`
        # https://github.com/lexiforest/curl_cffi/issues/368
        # especially needed for cases when `_session.default_headers` was used
        if _resp.request and _resp.request.headers:
            req.headers = httpx_.Headers(
                self._create_headers(_resp.request.headers.raw),
            )

        resp = httpx_.Response(
            status_code=_resp.status_code,
            request=req,
            headers=self._create_headers(_resp.headers.raw),
            stream=self._stream_wrap_cls(req, _resp),
            extensions={
                "curl": {
                    "response": _resp,
                    "infos": _resp.infos,
                },
            },
        )
        http_version = CurlHttpVersion(_resp.http_version)
        if http_version in _CURL_HTTP_VERSIONS:
            resp.extensions["http_version"] = _CURL_HTTP_VERSIONS[http_version]

        # there is no actual reason in HTTP/2 and HTTP/3
        if _resp.reason:
            resp.extensions["reason_phrase"] = _resp.reason.encode("ascii", "ignore")

        # `response.elapsed` will be updated by `httpx.Client` one more time
        # when stream will be closed
        if isinstance(_resp.elapsed, timedelta):
            resp.elapsed = _resp.elapsed
        else:
            resp.elapsed = timedelta(seconds=_resp.elapsed)
        return resp


class CurlTransport(BaseCurlTransport[_SyncSession], _BaseTransport):
    _session_cls: type[_SyncSession] = _SyncSession
    _stream_wrap_cls = CurlSyncByteStream
    # NOTE: stream mode crashes in curl_cffi<0.15 on errors before response headers,
    # as curl handle is reset by two threads concurrently (heap corruption)
    # https://github.com/lexiforest/curl_cffi/issues/471
    # https://github.com/lexiforest/curl_cffi/pull/697
    _stream_enabled = _CURL_CFFI_VERSION >= (0, 15)

    def __init__(
        self,
        *,
        curl: Curl | None = None,
        thread: ThreadType | None = None,
        use_thread_local_curl: bool = True,
        **kwargs: Unpack[CurlTransportParams],
    ) -> None:
        self._session = self._session_cls(
            curl=curl,
            thread=thread,
            use_thread_local_curl=use_thread_local_curl,
            **self._create_session_params(kwargs),
        )

    @overload
    def handle_request(self, request: httpx.Request) -> httpx.Response: ...
    # NOTE: never matched when httpx2 isn't installed (`Any` type),
    # quoted as annotations are evaluated on definition in python<3.14
    @overload
    def handle_request(  # type: ignore[overload-cannot-match, unused-ignore]
        self,
        request: "httpx2.Request",
    ) -> "httpx2.Response": ...
    def handle_request(self, request: _Request) -> _Response:
        if not self._is_request_streamed(request):
            request.read()
        try:
            # NOTE: cast as `Response | None` inferred by pyright
            # of unannotated `Session.request` in curl_cffi 0.15
            _resp = cast(
                "_CurlResponse",
                self._session.request(**self._create_request_params(request)),
            )
            return self._create_response(request, _resp)
        except _RequestError as _exc:
            raise _create_error(request, _exc) from _exc

    def close(self) -> None:
        self._session.close()


class _RequestContext:
    """Set per request by `AsyncCurlTransport`, as `pop_curl` has no arguments"""

    def __init__(self, pool_timeout: float | None) -> None:
        # seconds of `request.extensions["timeout"]["pool"]` (`None` is no timeout)
        self.pool_timeout = pool_timeout
        # popped for request, to abort transfer on cancellation
        self.curl: Curl | None = None


_request_context: ContextVar[_RequestContext | None] = ContextVar(
    "request_context",
    default=None,
)


class _PoolTimeoutError(Exception):
    pass


class _PoolTimeoutAsyncSession(_AsyncSession):  # type: ignore[type-arg, unused-ignore]
    """Waits for free curl handle (of `max_clients`) at most `pool_timeout`,
    raising `_PoolTimeoutError` (`AsyncSession.pop_curl` waits indefinitely),
    handles are created on demand (not `max_clients` slots queued on init),
    so `max_clients` may be unlimited (`sys.maxsize`)
    """

    # connections cache size of owned `AsyncCurl` (multi handle)
    maxconnects: int | None = None
    _not_created: int

    def init_pool(self) -> None:
        # idle handles, put back by `push_curl` (never full)
        self.pool: asyncio.LifoQueue[Curl | None] = asyncio.LifoQueue()
        self._not_created = self.max_clients

    @property
    def acurl(self) -> AsyncCurl:
        created = self._acurl is not None
        acurl = cast("AsyncCurl", _AsyncSession.acurl.fget(self))  # type: ignore[attr-defined]
        if not created and self.maxconnects:
            if hasattr(_lib, "_curl_multi_setopt"):
                acurl.setopt(CurlMOpt.MAXCONNECTS, self.maxconnects)
            else:
                # NOTE: not by `AsyncCurl.setopt` before curl_cffi 0.17.1,
                # as long values are passed by pointer in curl_cffi>=0.15
                # (pointer address is used as value by libcurl),
                # and not accepted in curl_cffi<0.15
                # https://github.com/lexiforest/curl_cffi/issues/901
                _lib.curl_multi_setopt(
                    acurl._curlm,  # noqa: SLF001
                    CurlMOpt.MAXCONNECTS,
                    _ffi.cast("void *", self.maxconnects),
                )
        return acurl

    async def pop_curl(self) -> Curl:
        if self.pool.empty() and self._not_created > 0:
            self._not_created -= 1
            # got by `pop_curl` without waiting, creating handle
            self.pool.put_nowait(None)
        context = _request_context.get()
        if not context:
            return await super().pop_curl()
        try:
            context.curl = await asyncio.wait_for(
                super().pop_curl(),
                context.pool_timeout,
            )
        except asyncio.TimeoutError as _exc:
            raise _PoolTimeoutError from _exc
        return context.curl

    def abort_transfer(self, curl: Curl) -> None:
        # Streamed request cancelled before response headers keeps running
        # in background with its curl handle (until ended, never for endless
        # response), fixed in curl_cffi 0.17.1, while handle has no pending
        # transfer (released) in other cases
        # https://github.com/lexiforest/curl_cffi/issues/845
        if curl in self.acurl._curl2future:  # noqa: SLF001
            # transfer future is cancelled, so handle is released by stream task
            self.acurl.remove_handle(curl)


class AsyncCurlTransport(BaseCurlTransport[_AsyncSession], _AsyncBaseTransport):
    _session_cls: type[_AsyncSession] = _PoolTimeoutAsyncSession
    _stream_wrap_cls = CurlAsyncByteStream

    def __init__(
        self,
        *,
        loop: AbstractEventLoop | None = None,
        async_curl: AsyncCurl | None = None,
        # shortcut of `limits.max_connections`, 10 (curl_cffi default) if not set
        max_connections: int | None = None,
        **kwargs: Unpack[CurlTransportParams],
    ) -> None:
        limits = kwargs.get("limits")
        if limits and max_connections is not None:
            raise TypeError("max_connections and limits are mutually exclusive")
        if limits:
            max_connections = limits.max_connections
            if max_connections is None:
                # no limit, as handles are created on demand
                max_connections = sys.maxsize
        elif max_connections is None:
            max_connections = 10
        session = self._session_cls(
            loop=loop,
            async_curl=async_curl,
            max_clients=max_connections,
            **self._create_session_params(kwargs),
        )
        if (
            limits
            and limits.max_keepalive_connections
            and async_curl is None
            and isinstance(session, _PoolTimeoutAsyncSession)
        ):
            # not set on passed `async_curl`, as it may be shared
            session.maxconnects = limits.max_keepalive_connections
        self._session = session

    @overload
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response: ...
    # NOTE: never matched when httpx2 isn't installed (`Any` type),
    # quoted as annotations are evaluated on definition in python<3.14
    @overload
    async def handle_async_request(  # type: ignore[overload-cannot-match, unused-ignore]
        self,
        request: "httpx2.Request",
    ) -> "httpx2.Response": ...
    async def handle_async_request(self, request: _Request) -> _Response:
        if not self._is_request_streamed(request):
            await request.aread()
        context = _RequestContext(request.extensions["timeout"].get("pool"))
        token = _request_context.set(context)
        try:
            _resp = await self._session.request(
                **self._create_request_params(request),
            )
            return self._create_response(request, _resp)
        except _RequestError as _exc:
            raise _create_error(request, _exc) from _exc
        except _PoolTimeoutError as _exc:
            msg = "Timed out waiting for a free connection"
            raise _httpx_of(request).PoolTimeout(msg, request=request) from _exc
        except asyncio.CancelledError:
            if context.curl and isinstance(self._session, _PoolTimeoutAsyncSession):
                self._session.abort_transfer(context.curl)
            raise
        finally:
            _request_context.reset(token)

    async def aclose(self) -> None:
        await self._session.close()
