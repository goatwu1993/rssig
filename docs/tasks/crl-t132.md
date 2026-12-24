# CRL-T132 fix: Use a partition whose issuingDistributionPoint names its point relative to the issuer

Record of **CRL-T132**, finished in PR #399.

## Task scope

```yaml
outcome: >-
  A CRL whose issuingDistributionPoint names its point relative to the CRL's
  issuer is used as one that names the expanded directoryName: it clears,
  revokes and releases a certificate its name matches, and counts beside other
  CRLs as any usable CRL does, where rssig's CRL reader rejected it as
  `issuing_distribution_point`; for a certificate that lists other points only,
  the error is `revocation_unknown`.
changelog: "A CRL whose issuingDistributionPoint names its point relative to the CRL issuer is now used, as OpenSSL and Bouncy Castle use it; before, it was `invalid_crl` with `details.reason` `issuing_distribution_point` for a certificate that lists distribution points; for a certificate that lists other points only it is now `revocation_unknown`. As the newest usable CRL it decides over an older one that revokes the certificate; a certificate that such a CRL can decide is no longer released by a removeFromCRL listing in another CRL at least as new, and on a CA key rollover such a CRL that names no key can cause `ambiguous_issuer_keys`."
changes:
  - "`engine/src/trust/rssig_crl.rs`, `issuing_distribution_point`: under `Rules::Rssig` a nameRelativeToCRLIssuer that holds something is admitted; an empty one stays rejected as naming no point; a fault of its own under `Rules::Webpki`, and `named_in_full`, test-only, which gives the CRL with the name's tag made a fullName's"
  - "`engine/src/trust/loaded_crl.rs`, the names of an issuingDistributionPoint, and `engine/src/trust/listed_points.rs`, `authority_for`: a relative name, expanded, decides as a fullName does; the `full` field goes"
  - "`engine/src/trust/crl_reading.rs`, `CrlDefect::IssuingDistributionPoint`: its message, which says there is no fullName"
  - "`engine/src/trust/crl_differential.rs`: the predicted difference `IssuerRelativePoint`: webpki must reject the CRL, and reads the renamed one, which is compared as any CRL is"
  - "`engine/src/trust/crosscheck.rs`: the predicted difference `IssuerRelativePoint` for a certificate such a CRL decides (`WithoutNextUpdate` where the CRL also lacks nextUpdate), its scope always proved by `scope_name_holds`, which reads a relative scope; the comments that rely on CRL-056; its count in `engine/src/lib.rs`, printed by `limbo/src/main.rs`, `pkits/src/main.rs` and `tests/spec.rs`"
  - "the unit tests of these modules, `engine/src/trust/revocation/tests.rs`, `engine/src/trust/webpki_crl/tests.rs`, `engine/src/trust/tests/boundary_tests.rs`, `engine/src/trust/loaded_crl/tests/crl_scopes_read_once.rs`, and `engine/src/trust/loaded_crl/tests/fresh_crl_scope.rs`, the fresh reading they are compared with"
  - "`tests/fixtures/crl-issuer-idp-role-only.crl` (new), a role-only partition, and `tests/fixtures/crl-issuer-revoked-relative-older.crl` (new), an older CRL that revokes the relative signer; both in `engine/src/tests/certificate_paths.rs` and the manifest"
  - "`tests/cases.json`, `tests/coverage-inventory.json`, `tests/decision-claims.json`, `tests/fixtures/manifest.json` (case lists and the description of the relative partition)"
  - "`tests/cli/crl_applicability.rs` and `tests/cli/crl_fetch.rs` (two rows): the tests that pin the rejection"
  - "`pkits/src/main.rs` (two comments), `pkits/triaged.txt` and `docs/pkits.md`: rows 4.14.5 to 4.14.8 leave the triage, with the counts and the prose about them"
  - "`docs/crl.md`: CRL-056's rule, CRL-010's note, and the word fullName in CRL-009, which the owner's answers in PR #281 (3 B) and PR #375 settle; the answer of 2026-12-23 is recorded in the three"
  - "`docs/boundaries.md`, `docs/glossary.md`, `docs/testing.md`, `docs/security-review.md`, `docs/library.md` (migration note), `docs/fuzzing.md` and `fuzz/fuzz_targets/compare_crls.rs` (the differences named), `CHANGELOG.md`, `TODO.md` (TEST-T041)"
must_not_change:
  - "the reading of any other CRL: a role-only partition, one of some reasons, an indirect one, one for attribute certificates, one whose fields are out of order, and one with an empty relative name stay rejected with the same reason"
  - "a CRL with a relative name and a later defect (fields out of order, octets after the CRL, a bad entry) is rejected for that defect"
  - "which certificates a CRL's listing counts for (`listing_in_scope`), and the cap of 16 relative points of a certificate (CRL-010)"
  - "a relative name that x509-cert cannot decode decides nothing (`invalid_crl`, `issuing_distribution_point`; an expired CRL with one is `crl_expired`, as with a fullName that does not decode): CRL-T130"
  - "that the differential and the cross-check panic on every other difference"
entries_read: [CRL-002, CRL-008, CRL-009, CRL-010, CRL-012, CRL-016, CRL-020, CRL-025, CRL-030, CRL-036, CRL-041, CRL-056, CRL-057, CRL-060, CRL-061, CRL-067, TIME-015]
entries_changed: [CRL-009, CRL-010, CRL-056]
cases:
  - "crl-010-relative-partition-alone-decides-for-a-relative-point (renamed from crl-dp-relative-idp-unsupported; now verifies)"
  - "crl-010-relative-partition-alone-decides-for-a-directory-name-point (new)"
  - "crl-010-relative-partition-listing-alone-revokes (new)"
  - "crl-010-relative-partition-newer-than-a-listing-decides (new)"
  - "crl-010-relative-partition-for-another-point-decides-nothing (new; the inputs crl-036-fetch-unusable-scope-supplied-crl-stands-without-answer had)"
  - "crl-020-fetch-unusable-scope-supplied-crl-refreshed and crl-036-fetch-unusable-scope-supplied-crl-stands-without-answer (a role-only partition in place of the relative one, so that each still pins an unusable scope; expectations as before)"
done_when:
  - "the renamed and the new cases fail without the change and pass with it"
  - "a unit test fails when the cross-check takes a relative partition for another point, and one when the differential meets another reading of such a CRL"
  - "`make pkits` agrees on 4.14.5 to 4.14.8"
  - "the tests of what changed pass, and CI's checks of the head are green"
ask_first: "answered 2026-12-23: should a CRL whose issuingDistributionPoint names its point relative to the issuer be used? The owner's words: Use the list (Recommended)"
depends_on: []
touches: [CRL-T092, CRL-T095, CRL-T096, CRL-T128, CRL-T130, CRL-T133, CRL-T144, LIMIT-T054, TEST-T041]
review: "opus: code under engine/src, cases and acceptance entries change"
risk: "high: product code, cases and acceptance entries change"
milestone: "0.4.0"
checked_against: 0cbbf7e 2026-12-24
open_points:
  - "a relative name of several attributes: rssig and Bouncy Castle append it as one RDN, as RFC 5280 says; OpenSSL 3a3f1356 appends each attribute as an RDN of its own (`X509_NAME_add_entry`), so against a fullName the two match different names. Stated in CRL-010's note"
  - "what the rules on any usable CRL, decided by the owner (CRL-016, TIME-015), do with one the answer makes usable: as the newest it decides over an older listing, its removeFromCRL listing releases, a late listing is discounted; the other way, a removeFromCRL listing of another CRL at least as new no longer releases beside it, and on a CA key rollover one that names no key can make the path `ambiguous_issuer_keys` (CRL-008). Stated in CRL-010's note and told to the owner"
```

## Detail

rssig's reader rejects such a CRL, as webpki does (CRL-056), so since CRL-T126
matches every other name form, PKITS 4.14.5 and 4.14.7 fail closed and 4.14.6
and 4.14.8 are rejected for another reason
(`invalid_crl:issuing_distribution_point`), where OpenSSL 3a3f1356 and Bouncy
Castle expand the name (`crldp_full_name`, `checkDistributionPointName` :99)
and use the CRL. Admitting it lets such a partition decide. Found in CRL-T126.

- **Owner decision**, 2026-12-23, in the Claude conversation: "Use the list
  (Recommended)": "Accepts more: a matching list alone can clear a certificate.
  OpenSSL and Bouncy Castle do this by default. Pro: 4 NIST tests become right;
  small change; the list must still be validly signed. Con: 2 existing test
  cases change; one more recorded difference from the webpki comparison." It
  changes CRL-056 (Observed) and what CRL-010's note (Decided) says of such a
  partition.
- **Where.** `issuing_distribution_point` in `engine/src/trust/rssig_crl.rs`
  refuses the name; the matcher (`point_names` in `engine/src/trust/loaded_crl.rs`)
  expands it already. The revocation cross-check's `scope_name_holds`
  (`engine/src/trust/crosscheck.rs`) takes only a fullName scope, and the
  comment in `confirm` there relies on CRL-056 admitting only that: a signer
  without points under a partition named relative to the issuer would stop the
  cross-check, so both change with this task. CRL-T130 changes the same
  proof's input. [boundaries.md](../boundaries.md) lists "or one without a
  fullName point" among what no CRL may carry: that goes too.
- **The two cases**, by the research's prototype:
  `crl-dp-relative-idp-unsupported` verifies, and
  `crl-036-fetch-unusable-scope-supplied-crl-stands-without-answer` would
  change its error (it keeps it: the case now supplies a role-only partition).
- CRL-T130 changes the same reading of the scope after it.
