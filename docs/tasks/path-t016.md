# PATH-T016 fix: Fail a path that ends at a configured root with one of the eight extensions that does not decode, even beside a clean copy

Record of **PATH-T016**, finished in PR #392.

## Task scope

```yaml
outcome: >-
  A path the search accepts fails, as `certificate_chain_invalid` with
  `details.reason` `malformed_extension`, when the configured root it ends at,
  or another configured root of that root's subject and key, carries a
  basicConstraints, keyUsage, extKeyUsage, subjectAltName, nameConstraints,
  cRLDistributionPoints, subjectKeyIdentifier or authorityKeyIdentifier that
  does not decode. Before, a root damaged in one of the last five passed (but
  for a nameConstraints the path builder reads), and a clean copy configured
  first hid any damage but a keyUsage's under revocation.
changelog: "A file whose path ends at a configured root is refused when that root, or another configured root of its subject and key, has one of the eight extensions PATH-013 names that does not decode, even beside a clean copy; the failure is `certificate_chain_invalid` with `details.reason` `malformed_extension`, a timestamp's chain included."
changes:
  - "`engine/src/trust/extensions.rs`: the reading of the eight apart from the policy extensions, which `malformed_extension` keeps using, and `undecodable_extension` (new), the first of the eight in a certificate that does not decode, an extKeyUsage with a purpose that is no DER OID included; PATH-038's nameless point is no such defect"
  - "`tests/repository/name_decoders.rs`: the listed path of the moved decoder"
  - "`engine/src/trust/cache.rs`, `ReadRoots`: the first configured root, in configuration order, of a root's subject (compared as CRL-053 compares it) and key that has one, kept for each root of that subject and key for the verification; only the roots of that key are decoded, and the doc comment of `report` says so; `engine/src/trust/counts.rs` counts them, and `Anchor::same_key` (new) in `engine/src/trust/rssig_path/cert.rs` finds them"
  - "`engine/src/trust.rs`, `verify_with_policy`: the check after the search and after the `ambiguous_issuer_keys` rejection, where `chain_report` made it, as a typed error; `chain_report` judges nothing; and, in the verification before the first request only, a search that goes on past a path that ends at such a root (`passes_over`), but for the first path when main already failed it"
  - "`engine/src/retrieval.rs`, `authenticate`, and `TrustCache::before_requests` in `engine/src/trust/cache.rs`: how that verification is marked; `PathRejection::UndecodableRoot` in `engine/src/trust/path.rs`, ranked as a missing keyCertSign in `rssig_path/mod.rs` and `webpki_path.rs`, and the comment of `verdict` in `differential.rs`"
  - "`engine/src/trust/signer.rs`, `SignerRequirements`: read for the error's `required_eku`, `lifetime_signing` and `signing_time`; the doc comment of `lifetime_details` names the new caller"
  - "`engine/src/trust/issuer_key.rs`, `RootCrlSign`: its doc comment"
  - "`engine/src/tests/certificate_paths.rs`: twelve roots for `regenerate_path_fixtures`, `a_path_to_a_root_whose_reported_extension_does_not_decode_still_fails` replaced by tests of the rule that keep its half on a repeat refused at load, and the comments of two other tests"
  - "`engine/src/trust/extensions/tests.rs` and `engine/src/trust/cache/tests.rs`: which values count, and that a root is read once, that no root of another key is decoded, and that each root's answer is its own"
  - "`tests/fixtures/manifest.json`, `tests/cases.json`, `tests/cli/certificate_paths.rs`: the fixtures' entries, the cases and their named test"
  - "`docs/path.md`: PATH-011 and PATH-013 state the rule; PATH-006, PATH-014 and PATH-038 say `not judged by this rule`, PATH-033 names a root's extKeyUsage, and PATH-025 and PATH-035 name the failure of a path passed over for its root"
  - "`docs/crl.md`: CRL-015's Note, CRL-011's and CRL-017's Notes, CRL-042, CRL-053's Sources and Note; `docs/crl-retrieval.md`, step 1; `docs/time.md`: TIME-013 on the root's rejection"
  - "`docs/boundaries.md`, `docs/certificate-paths.md`, `docs/problems.md`, `docs/glossary.md` (undecoded extension), `docs/limbo.md` (the critical-aki row), `docs/library.md` (a migration note, and two older notes that say a root is not judged)"
  - "`docs/tasks/limit-t043.md`, the PATH-013 item of the code that reads report types: that the final check reads the root and no report, that `passes_over` reads one, and the cases that pin both"
  - "`docs/tasks/path-t055.md`, which quoted a sentence of PATH-013 that leaves; `docs/tasks/path-t065.md` and its entry in `TODO.md`: PATH-013 compares keys so too"
  - "`engine/src/rdp.rs`: a test that the next usage is still tried"
  - "`engine/src/tests/cms_audit.rs`: a test of what the answer of 2026-12-24 allows, and `countersigned_primary_beside_a_nested_signature` split so that it can name the TSA"
  - "`CHANGELOG.md`; `TODO.md`: this entry leaves, PATH-T075 and PATH-T076 come; `milestones/0.4.0.txt`: their lines"
must_not_change:
  - "a path to a root whose extKeyUsage lists a purpose that is no DER OID still fails (PATH-033: its report does not decode it), and a path certificate with one still passes (`good-path-ca-eku-padded-purpose.exe`)"
  - "no file that fails today verifies, but for the one the owner allowed (`ask_first`, 2026-12-24): within one search the check is final, so a rejected root never sends the search to another path (`docs/tasks/limit-t043.md`); an RDP signer's next usage is still tried, as after the untyped failure"
  - "a file a source completes on main still verifies with a damaged root at the end of its other, revoked path (CRL-017, CRL-022, CRL-027), but where the failure is this rule's; a fetch run main fails for the root still fails"
  - "no source is asked about a file whose every path ends at a damaged root (CRL-011)"
  - "what `--signatures any` sets aside (POLICY-001, POLICY-002): the caller typed the untyped failure, so it was set aside before too"
  - "the rules of PATH-006, PATH-014, PATH-038, CRL-015, CRL-042 and CRL-053: only their sentences about a root change"
  - "only the path's anchor is judged, not a configured root whose key an intermediate has (unlike PATH-007)"
  - "the failure reported when a path fails before this check: a CRL from a root whose keyUsage does not decode stays `invalid_key_usage` at `revocation` (CRL-053, CRL-054), `crl-042-issuer-with-malformed-ski-cannot-disprove-another-keys-crl` keeps its error, a damaged nameConstraints the builder reads stays `bad_der`, and PATH-007's `chain_carries_eku` comes first"
  - "a root whose cRLDistributionPoints decodes and names no CRL (PATH-038), or whose certificate policies do not decode, is not judged; a repeat is no defect by itself, but each instance must decode"
  - "a configured root of the same key and another subject, or of the same subject and another key, fails nothing"
  - "`undecoded_extensions` lists three extensions (PATH-015); integrity-only verification judges no root"
  - "which roots load (TRUST-003)"
  - "the verdict and the error of every existing case"
entries_read: [CRL-011, CRL-017, CRL-022, CRL-027, CRL-029, PATH-005, PATH-006, PATH-007, PATH-009, PATH-011, PATH-012, PATH-013, PATH-014, PATH-015, PATH-025, PATH-033, PATH-035, PATH-038, CRL-008, CRL-015, CRL-041, CRL-042, CRL-053, CRL-054, TIME-013, TRUST-003, POLICY-001, POLICY-002]
entries_changed: [PATH-006, PATH-011, PATH-013, PATH-014, PATH-025, PATH-033, PATH-035, PATH-038, CRL-011, CRL-015, CRL-017, CRL-042, CRL-053, TIME-013]
cases:
  - "`path-013-bad-root-malformed-<x>` for bc, ku, eku, san, nc, crldp, ski, aki, nc-other-name and eku-padded-purpose: the damaged root alone, under `--no-revocation`; `-nc` pins `bad_der`, as on main"
  - "`path-013-bad-root-malformed-<x>-beside-a-clean-copy` and `-before-a-clean-copy`: the clean root first, and last, under `--no-revocation`"
  - "`path-013-bad-root-malformed-aki-with-revocation` and `path-013-bad-root-malformed-aki-beside-a-clean-copy-with-revocation`: the path's CRLs are good and the root still fails it"
  - "`path-013-bad-tsa-root-malformed-ski`: a timestamp's chain, with `crl-root-malformed-ski.der`"
  - "`path-013-bad-root-malformed-aki-for-a-signer-without-an-eku`: a signer without an extKeyUsage (PATH-007)"
  - "`path-013-bad-root-malformed-{bc,ski}-with-a-path-to-another-root`: the failure is final (`good-path-cross-last.exe`, which verifies under the other root)"
  - "`path-013-bad-root-malformed-aki-and-ambiguous-issuer-keys`: that failure comes first"
  - "`path-013-good-damaged-root-of-another-key`: a damaged root the path does not end at, `crl-root-malformed-ski.der`"
  - "`path-013-good-fetch-completes-a-path-beside-a-revoked-one-to-a-damaged-root`, `path-013-good-fetch-beside-a-revoked-path-to-a-root-with-a-copy-with-malformed-bc`, `path-013-bad-fetch-keeps-the-revocation-of-a-path-to-a-damaged-root`, `path-013-bad-fetch-completes-the-path-to-a-damaged-root`, `path-013-bad-fetch-reports-a-ca-without-key-cert-sign-under-a-damaged-root`, `path-013-bad-fetch-names-the-damaged-root-of-the-first-of-two-paths`, `path-013-bad-fetch-reports-the-damaged-root-beside-a-path-the-builder-refuses`, `path-013-bad-fetch-asks-nothing-for-a-path-to-a-damaged-root`, `path-013-bad-fetch-beside-a-revoked-path-to-a-root-with-malformed-bc`: with `--fetch-crls`"
  - "fixtures `path-root-undecodable-<x>.der`, ten, and `path-other-root-undecodable-{ski,bc}.der`"
done_when:
  - "each new bad case but nc alone and the `ambiguous_issuer_keys` one, which pins an order, and the two that keep a revocation and a missing keyCertSign, fails on main's engine with another result, and passes with the change"
  - "`make verdict-report` lists no REJECT-TO-ACCEPT line and no moved verdict of a case main has"
  - "a named test pins the error's details for a lifetime signer: `certificate`, `required_eku`, `lifetime_signing`, `signing_time`, `extension`, `certificate_sha256`"
  - "a named test pins that, before the first request, a damaged root the search passed over lets it pass over the next, and that a first one main already failed ends the run"
  - "a named test pins that a timestamp signer's search before the first request goes on too"
  - "a named test pins that a refused unit of work is reported before a damaged root the search passed over (LIMIT-001)"
  - "a named test pins that every configured copy counts whatever its name constraints and its name's spelling, and that another key's or another subject's does not"
  - "`a_damaged_tsa_root_sets_a_signature_aside_before_its_path` pins what the answer of 2026-12-24 allows; no case can, since it lowers the budget"
  - "\"Real stores\" below names each list read with rssig's own decoder, its SHA-256, its root count and the count that would fail"
  - "x509-limbo's CI run agrees with `limbo/triaged.txt`"
  - "the tests of what changed pass, and CI's checks of the head are green"
ask_first: "answered 2026-12-23: which of a configured root's extensions that do not decode fail its path, and whether a clean copy serves: 'Reject all eight (Recommended)' (PR #375); a clean copy does not serve (2026-12-01, PR #143). Answered 2026-12-24: whether, under `--signatures any`, a signature whose timestamp's path ends at such a root may be set aside before its own path work, so that a budget only that work would exhaust no longer fails a file another signature passes: 'Allow it now (Recommended)'"
depends_on: []
touches: [CRL-T092, CRL-T128, LIMIT-T012, LIMIT-T043, PATH-T008, PATH-T012, PATH-T021, PATH-T037, PATH-T052, PATH-T055, PATH-T065, PATH-T070, PATH-T073]
review: "opus: it changes engine/src, cases, fixtures, the rule of two Decided acceptance entries and the text of others"
risk: "high: product code, cases, fixtures and acceptance entries"
milestone: 0.4.0
checked_against: 6270cec 2026-12-23
open_points:
  - "whether a real root of a macOS store has one of the eight that rssig's decoder refuses: PATH-T075"
  - "whether a fetch run that main ends at a root whose basicConstraints, keyUsage or extKeyUsage does not decode should go on to another path, which accepts more: PATH-T076"
```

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

- **2026-12-24**, in the Claude conversation, on the one thing the rule accepts
  that main refused: under `--signatures any`, a signature whose timestamp's
  path ends at a damaged root is set aside before its own certificate-path
  work, so another signature can pass a file whose work budget that work would
  have exhausted. The first two times it was asked, the owner answered
  "citation please" and "another worker is removing the total limit. consider
  that and coordinate with it"; then "Allow it now (Recommended)", over
  keeping the rejection with code LIMIT-T027 would delete and over waiting for
  LIMIT-T027, which removes that budget. It is the effect allowed for CMS-019
  (PR #302) and TSA-005 (PR #393). Found in round 12 of the review.

The second answer approves changing the rules of
[PATH-011](../path.md#path-011-configured-anchors-are-keys) and PATH-013 (both
Decided, acceptance).

## Before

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

## Real stores

Read on 2026-12-23 by a temporary unit test: each certificate of the list alone
through `TrustStore::add_roots`, then `undecodable_extension`.

| List | SHA-256 | Roots | Refused at load | Would fail a path |
| --- | --- | --- | --- | --- |
| `/etc/ssl/certs/ca-certificates.crt` of the container (Ubuntu 24.04) | `efbc02b153c8d241397433f68c84faf3654f0996bbef4dcf330f76dad8f11706` | 115 | 0 | 0 |
| `trustedroots/codesignctl.pem` of Ubuntu's `dotnet-sdk-8.0` 8.0.134, Microsoft's code signing roots | `77f5a5ab1d70964e0efabe14840decbd87a909990c48f55be2dda42702a17018` | 313 | 0 | 0 |
| `trustedroots/timestampctl.pem` of the same package, its timestamping roots | `42188f73a3ddf2c10a24827def3a2ee004a4672851103c5a8fb3571e7e41760e` | 335 | 0 | 0 |

One root can stand in more than one list: the 763 entries are 449 distinct
roots. A macOS list was not reachable
(PATH-T075).
