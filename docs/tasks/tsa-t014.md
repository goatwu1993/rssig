# TSA-T014 fix: Reject an RFC 3161 token whose signed signingCertificate or signingCertificateV2 is missing or does not name its signer first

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
- They differ on the later IDs. OpenSSL looks for a certificate for every ID
  (`crypto/ess/ess_lib.c:348-358`); Bouncy Castle reads the first alone, of
  signingCertificate when the token has both (`TimeStampToken.java:135-172`).
- Microsoft's .NET `Rfc3161TimestampToken.VerifySignatureForSignerInfo`
  (https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.pkcs.rfc3161timestamptoken.verifysignatureforsignerinfo,
  updated 2026-07-01, read 2026-12-23) requires that the TSA certificate
  "matches the token's embedded ESSCertID or ESSCertID2 identifier".
  Microsoft's Authenticode documents say nothing of it, by a research
  subagent's search.

## Owner decision

2026-12-23, in the Claude conversation: "Require and match (Recommended)":
"Rejects more: the note must exist and its first entry must name the signer.
Pro: as Bouncy Castle and Microsoft's .NET library do (both versions built); no
real file changed in either run. Con: looser than OpenSSL, which checks every
entry; changes decided CMS-011; 87 passing test cases fail until about 150 test
files are rebuilt."

It approves changing the rule of [CMS-011](../cms.md) (Decided, acceptance),
by which an unknown attribute's value does not bear on the verdict.

The first entry only, because of two runs on 2026-12-23 over 245 signed files
of Microsoft's packages on nuget.org (`docs/tasks/tsa-t012.md` at commit
`019386d` lists them). Every RFC 3161 token in both carries the attribute,
signed, and its first ID names the signer. In the first run (141 files, 117
with a token) every token's second ID names no certificate of the token, so
OpenSSL's reading fails them all: OpenSSL 3.0.13 refuses the 117
(`openssl cms -verify -cades`, "ess cert id not found"). The second run did
not try that reading.

## The work

- Require one of the two among the token signer's signed attributes, and its
  first ID to name the certificate that signed: the hash, and the issuer and
  serial when the ID has them. Settle what a token with both does when they
  disagree.
- Record the rule in an entry and correct
  [timestamp-profile.md](../timestamp-profile.md), which says the attributes
  "are not validated".
- Regenerate every committed fixture that carries an RFC 3161 token: no file
  under `tests/fixtures/` holds either attribute's OID (read on 2026-12-23),
  so each such token lacks both, `good-rfc3161.exe`'s among them.
- A legacy countersignature has no such rule.
- CMS-T013 rules where these attributes may sit and that they may not repeat;
  this task is their presence in a token. One reader serves both.

## Where to judge

By reading where the counts are charged; no code exists yet. Under
`--signatures any`, rejecting a token before a certificate path is searched
spares work ([the budget effect](limit-t027.md#the-budget-effect)).

- Judge the attribute after the token's signature is verified
  (`token.verify` in `verify_timestamp`, `engine/src/verify/timestamp.rs`).
  Its report is counted by then.
- Until LIMIT-T027 merges, also judge it after both certificate paths, so
  that nothing new is accepted, or ask the owner for this rule. The paths are
  the TSA's (`trust.verify` in the same function) and the signature's own,
  which `verify_signer` (`engine/src/verify/authenticode.rs`) searches after
  `verify_timestamp` returns.
