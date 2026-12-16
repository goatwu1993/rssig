# PATH-T068 fix: Decide what a path certificate's authorityKeyIdentifier must say of its issuer

Task detail for **PATH-T068** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found in PATH-T032 (PR #298), whose
[PATH-039](../path.md#path-039-a-path-certificate-must-carry-the-key-identifiers-rfc-5280-requires-of-it)
requires a signer's and an intermediate's authorityKeyIdentifier to be
present and to name something, and judges nothing in it.

## What OpenSSL does that rssig does not

- **The identifier against the issuer.** OpenSSL 3a3f1356 refuses a
  candidate issuer when the keyIdentifier differs from its
  subjectKeyIdentifier, the authorityCertSerialNumber from its serial, or
  the first directoryName of authorityCertIssuer from its own issuer name
  (the issuer of the issuer, `v3_purp.c:1381`), by default, while it looks for the
  issuer (`X509_check_akid`,
  `crypto/x509/v3_purp.c:1319` and `:1351-1385`). rssig and webpki
  0.103.16 chain by name and signature alone.
- **Unpaired fields.** Under `-x509_strict` it refuses an
  authorityCertIssuer without its serial, or the reverse
  (`crypto/x509/x509_vfy.c:728-738`).
- **Self-issued certificates taken as self-signed.** OpenSSL takes a
  self-issued certificate as self-signed when its authorityKeyIdentifier is
  absent, has no keyIdentifier, or names its own subjectKeyIdentifier, or
  when it has no subjectKeyIdentifier, provided `X509_check_akid` passes
  and its signature algorithm suits its key (`v3_purp.c:779-803`, the test
  at `:793-796`). It then looks for no issuer of it (`x509_vfy.c:4176`) and
  refuses a chain that ends at it below a trust anchor, strict or not
  (`:4245-4249`). PATH-039 refuses the first case (no
  authorityKeyIdentifier); rssig accepts the others, a self-issued
  certificate with an authorityKeyIdentifier but no subjectKeyIdentifier,
  for one (measured with `openssl verify` 3.0.13 in review round 6 of
  PR #298: "self-signed certificate", with and without `-x509_strict`).

## To decide

Each of the three rejects more than rssig does today, so each is the
agent's call (AGENTS.md, "Pre-1.0 flow" item 2), compared with Bouncy
Castle e03fee0b, which uses an authorityKeyIdentifier only in CRL
processing (`RFC3280CertPathUtilities.java:373-390`, `:667-688`).
