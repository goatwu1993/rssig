# CRL-T087 fix: Decide whether the built-in source reads HTTP/1.1 interim, chunked and kept-open responses (owner decision)

Task detail for **CRL-T087** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From the review of PR #154 (CRL-T086).

Since CRL-T086, `HttpCrlSource` (`src/crl.rs`) sends HTTP/1.1 requests, which
the owner approved on 2026-12-02. It still reads responses by the rules it had
for HTTP/1.0, where a server sends none of the following. Under HTTP/1.1 a
server may:

- **Send an interim 1xx response** (103 Early Hints, 100 Continue) before the
  final one. RFC 9110 section 15.2 asks a client to read past it. Today the
  first head's status decides, so it fails as `crl_fetch_failed` with that
  `http_status` (`an_interim_1xx_response_is_still_the_status_that_fails`).
- **Chunk a 200 body** (`Transfer-Encoding: chunked`). A server that sent an
  EOF-terminated body to an HTTP/1.0 request may now chunk it. It is refused
  as `crl_fetch_denied`.
- **Chunk or encode a redirect's body.** The body is never read, but such a
  redirect is refused, not followed
  (`a_refused_status_is_reported_as_itself_whatever_its_framing`). Before
  CRL-T086 the same server, asked in HTTP/1.0, sent an unchunked redirect
  that was followed.
- **Keep the connection open after a `Content-Length` body**, ignoring
  `Connection: close` (RFC 9112 section 9.6 requires the server to close).
  The source reads to EOF, so this costs a 5-second read timeout and fails.

Each change accepts a response refused today, so each is an ask-first change
(AGENTS.md, "Ask the owner first"). Bounded chunked decoding has to keep the existing
byte, header and time limits. www.microsoft.com, the server CRL-T086 was
fixed for, does none of these: on 2026-12-02 it answered the request with
`HTTP/1.1 200`, `content-length` and `connection: close`, and closed the
connection.
