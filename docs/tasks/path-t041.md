# PATH-T041 fix: Read a certificate whose validity begins before 1970

Task detail for **PATH-T041** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## Owner decision

2026-12-23, in the Claude conversation: "Read the date". It was not the
recommended option (which kept the rejection). Its text: "Accepts more than
today: files whose certificate starts before 1970. Pro: matches RFC 5280,
OpenSSL and Bouncy Castle. Con: the certificate library cannot hold the date,
so it needs a workaround in the decoder, and not_before in the JSON result
must allow negative numbers. Revocation-list dates use the same reader."

## Today

A UTCTime of 1950 to 1969, or a GeneralizedTime before 1970, is not read
(PATH-020, Observed). x509-cert refuses it first, so a signed file fails as
malformed CMS; the path builder refuses it too (`read_time` in
`engine/src/trust/rssig_path/mod.rs`, `BadDerTime`). NIST PKITS 4.2.3, a valid
path whose end entity is valid from 1950-01-01, fails
([PKITS triage](../pkits.md#fail-closed)). RFC 5280 section 4.1.2.5 sets no
lower bound.

## What it costs

- **The decoder.** x509-cert cannot hold the time. One way is a stand-in put
  in before decoding and undone in every encoding, as
  `engine/src/universal_string.rs` does for a UniversalString; the signature
  must still be verified over the file's own bytes (PATH-032).
- **The result.** `not_before` is a `u64` (`engine/src/domain.rs`), and
  `read_time` returns one. Both become signed: an incompatible change of the
  JSON result and the library, so it needs a migration note.
- **CRL dates.** Decide what a thisUpdate or an entry's revocationDate before
  1970 does: the CRL reader uses the same `read_time`, and x509-cert decodes
  the CRL too.
- webpki refuses the time, so it is a predicted difference.
