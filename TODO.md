# TODO

## `curl_cffi>=0.17.1` compatibility

Checked with `curl_cffi==0.17.1b1`: 66 tests fail on
`AttributeError: 'Response' object has no attribute 'queue'`.

Streaming of `curl_cffi.requests.Response` is reimplemented: `queue`,
`stream_task`, `astream_task` and `quit_now` attributes are removed in favor
of private `Response._stream` (`_StreamBody` / `_AsyncStreamBody` of
`curl_cffi.requests.streams`).

* [ ] stream mode not detected by `Response.queue` (`CurlAsyncByteStream.__aiter__`,
  `CurlSyncByteStream.__iter__`),
  but by transport `_stream_enabled` (passed to byte streams),
  not depending on private `Response._stream`
* [ ] errors on reading body still converted to httpx errors
  (`_StreamBody.read` raises errors converted by session `to_error`,
  expected to be `RequestException` as before, check with `tests/test_errors.py`)
* [ ] `cffi0171` tox env (`curl-cffi>=0.17.1,<0.18`, or `==0.17.1b1` until released)
* [ ] `Response.aclose` aborts transfer since 0.17.1, `quit_now` workaround
  in `CurlAsyncByteStream.aclose` is skipped (attribute removed),
  check `test_stream_closed_early` passes, README note of
  backpressure and closing early to be limited to `curl_cffi<0.17.1`
* [ ] request cancelled before response headers is handled since 0.17.1
  (https://github.com/lexiforest/curl_cffi/pull/888), check
  `_PoolTimeoutAsyncSession.abort_transfer` is no-op (by private
  `AsyncCurl._curl2future`, still existing in 0.17.1b1), or skip it by version,
  `test_cancelled_before_headers` passes
* nothing to do, unchanged: `AsyncSession.init_pool`, `pop_curl`, `push_curl`,
  `acurl` (overridden by `_PoolTimeoutAsyncSession`)
* nothing to do, handled: `AsyncCurl.setopt` passes long values by value since 0.17.1
  (https://github.com/lexiforest/curl_cffi/issues/901), used if
  `lib._curl_multi_setopt` exists (raw `lib.curl_multi_setopt` binding removed),
  checked with `0.17.1b1`

## `CurlTransport` (sync) connections reuse

Still not reused in stream mode with `curl_cffi>=0.15` (including 0.17.1b1),
as `Session._request_once` duplicates curl handle (with empty connections cache)
for each streamed request.

* [ ] check `Session(curl_share=CurlShare(...))` with `CurlLockData.CONNECT`
  (`curl_share` argument since 0.17) for sharing connections cache
  between duplicated handles, see https://github.com/lexiforest/curl_cffi/issues/741

## GitHub Actions on deprecated Node.js 20

Runs warn "Node.js 20 is deprecated ... forced to run on Node.js 24",
all JavaScript actions used are `node20` (checked 2026-12-01):

| action | used | latest | node24 since |
| --- | --- | --- | --- |
| `actions/checkout` | v4 | v7 | v5 |
| `astral-sh/setup-uv` | v5 | v10 | v7 |
| `actions/upload-artifact` | v4 | v7 | v6 |
| `actions/download-artifact` | v4 | v8 | v7 |
| `softprops/action-gh-release` | v2 | v3 | v3 |
| `pypa/gh-action-pypi-publish` | release/v1 | v1.14.3 | composite, not affected |

* [ ] `test.yml`: `actions/checkout@v7`, `astral-sh/setup-uv@v10`
* [ ] `release.yml`: `actions/checkout@v7` (`fetch-depth: 0` kept),
  `astral-sh/setup-uv@v10`, `actions/upload-artifact@v7`,
  `actions/download-artifact@v8`, `softprops/action-gh-release@v3`
* [ ] check release on a test tag (e.g. `v0.0.0-test` pushed to a fork,
  or `release.yml` dry run without `pypi-publish`), as it runs on tags only
* breaking changes checked, none affecting current usage:
  * `setup-uv`: v6 venv activation by `activate-environment` (not used,
    `uvx` only), v9 `prune-cache: false` by default (more cache usage),
    v10 cache disabled for `pull_request_target`, `workflow_run`, `release`
    events with `enable-cache: auto` only (`enable-cache: true` is set,
    workflows run on `push`)
  * `checkout`: v6 credentials persisted to a separate file,
    v7 fork PRs not checked out for `pull_request_target` / `workflow_run`
  * `download-artifact`: v5 path changed for downloads by artifact ID only
    (all artifacts downloaded to `artifact/`, unchanged),
    v8 digest mismatch is an error by default
  * `upload-artifact`: v7 adds `archive: false` (zipped by default, unchanged);
    v4+ upload / download majors are compatible with each other
