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
