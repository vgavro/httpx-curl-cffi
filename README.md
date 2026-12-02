# httpx-curl-cffi

[httpx](https://github.com/encode/httpx) transport for
[curl_cffi](https://github.com/lexiforest/curl_cffi) -
python binding for [curl-impersonate fork](https://github.com/lexiforest/curl-impersonate)

Unlike other pure python http clients
like `httpx` (with **native** transport) or `requests`,
`curl_cffi` can impersonate browser's TLS/JA3 and HTTP/2 fingerprints.

Browser simulation implemented by low-level customizations
and usage of native browser TLS libraries
(`BoringSSL` for Chrome, `nss` for Firefox) -
which is impossible to achieve with Python's `OpenSSL` binding.

If you are blocked by some website for no obvious reason,
you can give `curl_cffi` a try.

## Install

```shell
pip install httpx-curl-cffi
```

## Usage

```python
from httpx import Client, AsyncClient
from httpx_curl_cffi import CurlTransport, AsyncCurlTransport

client = Client(transport=CurlTransport(impersonate="chrome", default_headers=True))
client.get("https://tools.scrapfly.io/api/fp/ja3")

async_client = AsyncClient(
    transport=AsyncCurlTransport(impersonate="chrome", default_headers=True),
)
```

## httpx2

[httpx2](https://github.com/pydantic/httpx2) is supported along with httpx
(installed as dependency) without any changes, the same transports are
accepted by `httpx2.Client` and `httpx2.AsyncClient` (by type checkers too):

```shell
pip install httpx-curl-cffi[httpx2]
```

The `httpx2` extra installs `httpx2[brotli,zstd]` - decoders of encodings
accepted by impersonated browsers
(e.g. chrome sends `Accept-Encoding: gzip, deflate, br, zstd`).

```python
from httpx2 import Client
from httpx_curl_cffi import CurlTransport

client = Client(transport=CurlTransport(impersonate="chrome", default_headers=True))
```

Responses and errors are created of the request's module,
e.g. `httpx2.ConnectError` raised for `httpx2.Client`.
httpx aliased by `httpx2.alias_httpx()` is supported as well.

## Concurrency

`httpx.Limits` (or `httpx2.Limits`) is accepted by transports as `limits`
argument, as by native transports. Note that `limits` argument of
`httpx.Client` is ignored on providing `transport` (as for native transports).

```python
import httpx
from httpx_curl_cffi import AsyncCurlTransport

client = httpx.AsyncClient(
    transport=AsyncCurlTransport(
        limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
    ),
)
```

### Limits

* `max_connections`
  * `AsyncCurlTransport` - concurrent requests, waiting for free connection
    at most `httpx.Timeout.pool` (`httpx.PoolTimeout` raised), `None` is no limit,
    `AsyncCurlTransport(max_connections=...)` shortcut is supported as well.
    It's curl handles limit, which is the same as connections limit for HTTP/1.1,
    but with HTTP/2 requests are multiplexed to the same connection by curl,
    so it's still requests limit (while connections limit with native transports)
  * `CurlTransport` - ignored, concurrent requests (of different threads)
    are not limited, so `httpx.Timeout.pool` is ignored too
    (`curl_cffi.requests.Session` has no curl handles pool)
* `max_keepalive_connections` - connections cache size of curl
  (`CURLMOPT_MAXCONNECTS` for `AsyncCurlTransport`,
  `CURLOPT_MAXCONNECTS` for `CurlTransport`),
  `0` is closing connections after each request (`CURLOPT_FORBID_REUSE`),
  not set on `AsyncCurlTransport(async_curl=...)` as it may be shared
* `keepalive_expiry` - seconds of connection idle to be reused
  (`CURLOPT_MAXAGE_CONN`), rounded up to integer

Without `limits` libcurl and curl_cffi defaults are used (not httpx defaults):
`AsyncCurlTransport` has 10 `max_connections`,
cache size is 4 times of curl handles for `AsyncCurlTransport`
and 5 for `CurlTransport`, `keepalive_expiry` is 118 seconds.

### Connections reuse

* `AsyncCurlTransport` reuses connections of all requests
  (connections cache of curl multi handle)
* `CurlTransport` doesn't reuse connections with `curl_cffi>=0.15`,
  as curl handle is duplicated (with empty connections cache)
  for each request in stream mode, so `max_keepalive_connections`
  and `keepalive_expiry` have effect with `curl_cffi<0.15` only
  (curl handle per thread, responses are not streamed)
  <https://github.com/lexiforest/curl_cffi/issues/741>
* Simultaneous asynchronous requests reusing HTTP/2 connection
  fail with `curl_cffi<0.16` (curl errors 55, 56), which requires to set
  `AsyncCurlTransport(curl_options={CurlOpt.FRESH_CONNECT: True})`
  (connections are not reused then)
  <https://github.com/lexiforest/curl_cffi/issues/302>
  <https://github.com/lexiforest/curl_cffi/issues/319>

### Connections release

* Streamed response holds its connection until closed (as with native transports)
* Closing response before body is read aborts transfer with `curl_cffi<0.17.1`
  only on next received chunk (waiting for it, up to `httpx.Timeout.read`),
  while it's aborted at once since
  (`AsyncCurlTransport` sets `Response.quit_now` on close,
  as `curl_cffi.requests.Response.aclose` waits for the whole body before)
  <https://github.com/lexiforest/curl_cffi/pull/888>
* `AsyncCurlTransport` request cancelled before response headers
  keeps transfer running in background with `curl_cffi<0.17.1`
  (holding connection until response ended, never for endless response),
  aborted by `AsyncCurlTransport` (removing curl handle of request)
  <https://github.com/lexiforest/curl_cffi/issues/845>

## Proxy from environment variables

Note that `httpx.Client` and `httpx.AsyncClient`
disables proxy configuration from environment variables
on providing `transport` argument even with `trust_env=True` (default),
to have this configured in the same way as native transport use snippet below:

```python
import httpx
from httpx._utils import get_environment_proxies
from httpx_curl_cffi import CurlTransport  # or AsyncCurlTransport


def transport_factory(proxy: httpx.Proxy | None = None) -> httpx.BaseTransport:
    return CurlTransport(  # or AsyncCurlTransport
        proxy=proxy,
        verify=False,  # and other custom options
    )


client = httpx.Client(  # or httpx.AsyncClient
    transport=transport_factory(),
    mounts={
        k: transport_factory(httpx.Proxy(url=v)) if v else None
        for k, v in get_environment_proxies().items()
    },
)
```

## TODO

* `CurlTransport.cert` argument should support in-memory data instead of filenames,
  `pathlib.Path` (instead of strings in `httpx._types.CertTypes`) is forced

## `curl_cffi` issues

* Responses streamed with `curl_cffi<0.17.1` are received by curl
  without backpressure (to unbounded queue, regardless of reading),
  so slowly read large body is buffered in memory
  <https://github.com/lexiforest/curl_cffi/issues/798>
  <https://github.com/lexiforest/curl_cffi/pull/888>
* `AsyncCurl.setopt` passes long values by pointer in `curl_cffi>=0.15,<0.17.1`
  (pointer address is used as value by libcurl),
  `CURLMOPT_MAXCONNECTS` is set by `curl_multi_setopt` directly before
  <https://github.com/lexiforest/curl_cffi/issues/901>
* `CurlTransport` (sync) responses are read in memory (not streamed)
  with `curl_cffi<0.15`, as its stream mode crashes the process
  on errors before response headers (connection refused, timeouts etc.)
  <https://github.com/lexiforest/curl_cffi/issues/471>
  <https://github.com/lexiforest/curl_cffi/pull/697>
* `httpx.Request` streamed content (iterators, async iterators, multipart files)
  is read in memory before sending with `curl_cffi<0.16`,
  as iterable content isn't supported before,
  so non-replayable streams are replayed on redirects
  (instead of raising `httpx.StreamConsumed` as native transports)

## Known limitations

* `httpx.Timeout.write` is ignored (`libcurl` limitation)
* `httpx.Timeout.connect` is libcurl default (300 seconds)
  if `httpx.Timeout.read` is `None` (no timeout) or `connect` is `None`,
  as `curl_cffi` request timeout is `(connect, read)` (summed) or `None`
* `CurlTransport.verify` as `ssl.SSLContext` isn't supported
  (because `OpenSSL` is not used)
* `CurlTransport.trust_env` argument is ignored,
  `libcurl` is always using environment variables for configuration,
  which is disabled for proxies using `CurlOpt.NOPROXY` setting
  to make `proxy` argument have complete control on proxy usage,
  but may have effect in TLS configuration
  (but may not be used by `curl-impersonate` fork, idk)
  <https://github.com/lexiforest/curl_cffi/issues/345>
* `httpx.Response.request.headers` isn't updated with default
  `curl-impersonate` headers,
  which can be unexpected on `CurlTransport.default_headers=True`
  <https://github.com/lexiforest/curl_cffi/issues/368>

* `CurlTransport.cert` argument isn't compatible
  with (deprecated) `httpx._types.CertTypes` -
  impossible to pass password as third tuple element,
  `pathlib.Path` (instead of strings in `httpx._types.CertTypes`) is forced
