# TSA-T014 fix: Reject an RFC 3161 token that has no signed signingCertificate or signingCertificateV2 attribute

Task detail for **TSA-T014** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## What happens today

rssig reads neither attribute of a timestamp token's signer
(`engine/src/verify/timestamp.rs` and `engine/src/cms.rs` do not name their
OIDs), so a token without one, or with one that names another certificate,
verifies. [docs/timestamp-profile.md](../timestamp-profile.md) says the ESS
signing-certificate attributes "are not validated".

## What the sources say

- RFC 3161, section 2.4.2: the certificate identifier of the TSA certificate
  "MUST be included as a signerInfo attribute inside a SigningCertificate
  attribute". RFC 5816 lets a token carry signingCertificateV2 in its place.
- OpenSSL refuses a token that has neither (`crypto/ts/ts_rsp_verify.c:161`,
  `crypto/ess/ess_lib.c:339-342`), and so does Bouncy Castle
  (`TimeStampToken.java:127-156`); each accepts a token that has
  signingCertificateV2 alone, and each checks that the attribute names the
  certificate that signed.

## Why the owner is asked

[CMS-011](../cms.md) (Decided, pins acceptance) says an unknown attribute
stays opaque: its value does not bear on the verdict. Requiring one of these
two in a token, and checking what it names, makes an attribute's value decide
acceptance, which changes that entry's rule (AGENTS.md, "Pre-1.0 flow",
item 1). CMS-T013 and F5 of [cms-t012.md](cms-t012.md) weigh where these
attributes may sit and whether they may repeat; this task is their presence
in a token.

## The work, once answered

Require one of the two among the token signer's signed attributes, check that
it names the certificate that signed, record the rule in an entry, and
regenerate every committed fixture that carries an RFC 3161 token: no file
under `tests/fixtures/` holds either attribute's OID (read on 2026-12-23), so
each such token lacks both, `good-rfc3161.exe`'s among them.
