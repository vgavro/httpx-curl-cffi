# TODO

## `curl_cffi>=0.17.1`

Compatible (tested by `cffi0171b1` tox env), streaming is reimplemented
(https://github.com/lexiforest/curl_cffi/pull/888), so workarounds of
`curl_cffi<0.17.1` are skipped (checked with 0.17.1b1): `quit_now` on
`CurlAsyncByteStream.aclose` (attribute removed), `abort_transfer` of request
cancelled before response headers (no pending transfer, handle already released),
`curl_multi_setopt` called directly (`lib._curl_multi_setopt` exists).

* [ ] on 0.17.1 release: `cffi0171b1` tox env replaced by `cffi0170`
  (`curl-cffi==0.17.0`), as `cffi017` resolves 0.17.1
* [ ] workarounds of `curl_cffi<0.17.1` encapsulated in `_Legacy*` classes
  (`_LegacyAsyncSession`, `_LegacyCurlAsyncByteStream`) by version flag,
  instead of feature detection spread in code (`hasattr`, `getattr`,
  `_curl2future` check), to be removed with `curl_cffi<0.17.1` support

## `CurlTransport` (sync) connections reuse

Still not reused in stream mode (including 0.17.1b1),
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
