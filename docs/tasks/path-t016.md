# PATH-T016 fix: Fail a path that ends at a configured root with one of the eight extensions that does not decode, even beside a clean copy

Task detail for **PATH-T016** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## Owner decision

- **2026-12-01** (PR #143), in the Claude conversation: a configured root whose
  basicConstraints, keyUsage or extKeyUsage does not decode keeps failing the
  path, and a clean copy does not serve beside a malformed one.
- **2026-12-23** (PR #375), in the Claude conversation, on the other five
  extensions [PATH-013](../path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path)
  names (subjectAltName, nameConstraints, cRLDistributionPoints,
  subjectKeyIdentifier and authorityKeyIdentifier): "Reject all eight
  (Recommended)": "Rejects more: any of the other 5 damaged fails, even beside
  a good copy. Pro: one rule, as your extended key usage answer; all 120 Linux
  system roots here read fine (another decoder; Windows roots not checked).
  Con: stricter than OpenSSL and Bouncy Castle; also fails a few values OpenSSL
  accepts. 1 unit test changes; no test case result should move (not run).
  Changes PATH-011, PATH-013 (Decided)."

The second answer approves changing the rules of
[PATH-011](../path.md#path-011-configured-anchors-are-keys) and PATH-013 (both
Decided, acceptance).

## Today

Measured on 2026-12-23 with the debug build of main `3022497`: `rssig verify`
of `good-path-basic.exe` with its root `path-root.der` patched to hold one
damaged extension (its own signature not renewed, which nothing checks), alone
and beside the clean root in both orders.

| Damaged extension of the root | Alone | Clean copy first | Damaged copy first |
| --- | --- | --- | --- |
| basicConstraints, extKeyUsage | fails | **verifies** | fails |
| keyUsage | fails | **verifies** without revocation; with it fails (CRL-053) | fails |
| subjectAltName, cRLDistributionPoints, subjectKeyIdentifier, authorityKeyIdentifier | verifies | verifies | verifies |
| nameConstraints `30 03 02 05 00` | fails, `bad_der` | verifies | verifies |
| nameConstraints with a damaged otherName, ediPartyName or registeredID | verifies | verifies | verifies |
| nameConstraints with an x400Address, or a byte above 0x7F in a dNSName, rfc822Name or URI | verifies | verifies | verifies |

- basicConstraints, keyUsage and extKeyUsage fail alone because a root whose
  report could not be built once failed the path, and PATH-T010 (PR #108) kept
  that failure when it made the report mark the extension. That is the kept
  rejection below.
- The first two rows are the clean copy the answer of 2026-12-01 refuses:
  `TrustStore::chain_report` (`engine/src/trust.rs`) judges
  `anchor_roots.first()` only.
- **So it was wrong that five of the eight are not judged**, as this document
  said: a path fails under some damaged nameConstraints, because the builder
  applies a root's. It reads them in part: `general_name`
  (`engine/src/trust/rssig_path/names.rs`) reads the value of no form but
  dNSName and iPAddress, and `conforms` skips a subtree of another form than
  the name it checks.
- A basicConstraints, extKeyUsage, subjectAltName, nameConstraints or
  cRLDistributionPoints that is no SEQUENCE (`05 00`) is refused when the root
  is loaded (TRUST-003); a key identifier that is `05 00` is not.

## What the references do

- **OpenSSL 3a3f1356** marks a certificate `EXFLAG_INVALID` when one of the
  eight does not decode (`crypto/x509/v3_purp.c:663`, `:711`, `:755`, `:773`,
  `:777`, `:809`, `:812`, `:819`), and such a root is then no issuer of the
  certificate below it (`:1297-1299`; `crypto/x509/x509_vfy.c:505-516`).
- OpenSSL 3.0.13, run on the same roots and not at that commit: each of the
  eight damaged fails alone, the damaged otherName, ediPartyName and
  registeredID constraints too, and each verifies beside a clean copy in either
  order. It accepts the x400Address and the bytes above 0x7F.
- **Bouncy Castle e03fee0b**, read and not run: decodes a root's
  basicConstraints and keyUsage when it builds the certificate
  (`X509CertificateObject.java:43`, `:311-360`), and takes the anchor's name
  constraints from `TrustAnchor.getNameConstraints()`
  (`RFC3280CertPathUtilities.java:1441`), not from its certificate.
- RFC 5280 section 6.1.1 (d) needs only the anchor's name and key.

So the rule is stricter than each reference: Bouncy Castle judges two of the
eight, and OpenSSL lets a clean copy serve.

## The work

- **State the rule** in PATH-011 and PATH-013: a path fails when a configured
  root of its anchor carries one of the eight and it does not decode, by
  PATH-013's reading of "decode". That reading refuses an x400Address
  (PATH-T012) and a byte above 0x7F, the "few values OpenSSL accepts".
- **Every copy counts.** The copies of a root are those of its subject and key,
  as in CRL-053. `anchor_roots` is too narrow: it groups by name constraints
  too, so a copy with damaged ones is another anchor.
- **Decode is not judge.** A cRLDistributionPoints whose point names no CRL
  decodes, so `path-011-a-root-whose-distribution-point-names-no-crl-is-a-key`
  stays (PATH-T060).
- **The report.** `undecoded_extensions` lists three extensions (PATH-015), and
  `chain_report` rests on it: judge the other five apart from it, or change
  PATH-015 on purpose.
- **A typed error.** The kept rejection is untyped: it carries no detail, not
  the signer's `certificate` or `required_eku`, nor `lifetime_signing` or
  `signing_time`, which
  [TIME-013](../time.md#time-013-validity-failure-details-name-the-failing-certificate-or-the-signer)'s
  other rejections of the signer's path carry (found in the TIME-T014 review,
  PR #337). Give the failure those, the root and the extension, or say in the
  entry why not.
- **Order with CRL-053.** With revocation on, a CRL from a root whose keyUsage
  does not decode fails first, as `invalid_key_usage` at `revocation`
  (`a_root_whose_key_usage_does_not_decode_issues_no_usable_crl`). Say which
  failure is reported. The same choice decides whether
  `crl-042-issuer-with-malformed-ski-cannot-disprove-another-keys-crl`, whose
  root has a damaged subjectKeyIdentifier and which is rejected today, keeps
  its error.
- **Tests.** The answer's "1 unit test" is
  `a_path_to_a_root_whose_reported_extension_does_not_decode_still_fails`,
  which pins that a damaged subjectKeyIdentifier passes. Add root fixtures and
  cases: each extension alone, and beside a clean copy in both orders. No case
  pins the kept rejection today. A root that repeats basicConstraints, keyUsage
  or extKeyUsage never gets this far: it is refused when the roots are loaded.
- **Comments and texts** that call it open or say a root is not judged:
  `chain_report` in `engine/src/trust.rs`, `RootCrlSign` in
  `engine/src/trust/issuer_key.rs`, three comments in
  `engine/src/tests/certificate_paths.rs`, [boundaries.md](../boundaries.md),
  the Sources and the note of CRL-053, and TIME-013 on this task. Three
  entries say a root's extensions are not judged: CRL-015's Note ("PATH-011
  still judges no anchor extension as a path rule") in
  [crl.md](../crl.md), and PATH-006 and PATH-014 ("A configured root is a key
  (PATH-011)") in [path.md](../path.md); the last two can narrow to "not
  judged by this rule".
- **OS stores.** Roots of an OS store go through the same rule, so one damaged
  root fails the files whose path ends at it. A decoder that is not rssig's
  read all 120 roots of one Linux store; run rssig's own, and a Windows and a
  macOS list if one can be had.
