# CRL-T143 fix: Reject a CRL whose issuingDistributionPoint has a field out of order or repeated

Record of **CRL-T143**, finished in PR #365.

x509-cert reads an issuingDistributionPoint's fields by tag number and discards
one that stands after a higher numbered one (der 0.7, its context-specific
field reader), while rssig's CRL reader admits the fields in any order. So `onlyContainsUserCerts` before the `distributionPoint` reads as a
partition that names no point, and decides a certificate that lists none,
whatever the point names. Found in CRL-T136.

## Task scope

```yaml
outcome: >-
  A CRL whose issuingDistributionPoint has its fields repeated or out of tag
  order is unusable, as to OpenSSL 3a3f1356 and Bouncy Castle, so no such
  partition decides a certificate's status. One that an earlier rule of the
  reader rejects keeps its reason; one the reader admits today it rejects as
  `malformed_extensions`,
  reported where that rejection is what is reported (CRL-057).
changelog: "Reject a CRL whose issuingDistributionPoint has a field repeated or out of order; rssig could accept a certificate under a partition for another point."
changes:
  - "`engine/src/trust/rssig_crl.rs`, `issuing_distribution_point`: after its other rules, a value whose fields are not in strictly ascending tag order is rejected, under `Rules::Rssig` alone; the module doc and `webpki_reading`'s doc say so"
  - "`engine/src/trust/crl_differential.rs`: a second predicted difference the reading can show (CRL-067), its branch in `compare` and the module doc"
  - "`engine/src/trust/rssig_crl/tests.rs` (the row of a repeated onlyContainsCACerts in `each_rule_reads_as_webpki_reads_it` changes) and `engine/src/trust/crl_differential/tests.rs`"
  - "`engine/src/trust.rs`, `a_point_that_cannot_be_read_is_reported_alike_every_time`: its pinned counts, as one of its forms is out of order"
  - "`engine/src/tests/certificate_paths.rs`: new CRLs from `regenerate_path_fixtures`, with their `tests/fixtures/manifest.json` entries"
  - "`tests/cases.json` and `tests/cli/crl_applicability.rs`: the cases and their named test"
  - "`docs/crl.md`: CRL-067 (new) with its index row; CRL-056, CRL-057 (order of defects) and CRL-060 (no longer the one rule beyond webpki)"
  - "`docs/glossary.md`, `docs/testing.md` (CRL differential) and `docs/boundaries.md`"
  - "`engine/src/trust/crl_reading.rs` (module doc), `docs/fuzzing.md`, `docs/security-review.md` and `fuzz/fuzz_targets/compare_crls.rs` (a comment), which list the differences from webpki"
  - "CRL-067 states what both references do with the CRL, and the ways a verdict moves to accept: a source's newer CRL replacing one that lists the signer, a removeFromCRL listing releasing beside it, and `ambiguous_issuer_keys` no longer arising from it"
  - "`CHANGELOG.md`, under Unreleased; `TODO.md`: the entries of CRL-T143 and CRL-T104 leave"
must_not_change:
  - "the reading, reason and details of a CRL the reader rejects today, but for one a later rule (an entry's, or octets after the CRL) would have rejected"
  - "which certificates a CRL covers for listings (`Coverage`), and `IssuingPoint::of`"
  - "the verdict of every existing case"
entries_read: [CRL-008, CRL-009, CRL-013, CRL-016, CRL-020, CRL-025, CRL-028, CRL-056, CRL-057, CRL-058, CRL-060]
entries_changed: [CRL-056, CRL-057, CRL-060, CRL-067]
cases: [crl-067-partition-whose-point-follows-its-role-is-rejected, crl-067-partition-with-a-repeated-role-is-rejected, crl-067-source-replaces-such-a-partition-that-lists-the-signer, crl-067-remove-from-crl-releases-beside-such-a-partition, crl-067-rollover-with-such-a-partition-that-names-no-key-verifies]
done_when:
  - "`crl-067-partition-whose-point-follows-its-role-is-rejected` (`good-path-basic.exe`, no points) and `crl-067-partition-with-a-repeated-role-is-rejected` (`crl-leaf-crl-dp.exe`, which lists the point) verify without the change and are `invalid_crl` with it"
  - "`crl-067-source-replaces-such-a-partition-that-lists-the-signer` and `crl-067-remove-from-crl-releases-beside-such-a-partition` are `certificate_revoked` without the change and verify with it: the first with `crl-leaf-crl-dp.exe` under a repeated-role partition that lists it and is older than the source's CRL, the second with `good-path-basic.exe`, listed only as removeFromCRL in a full CRL no older than the partition"
  - "`crl-067-rollover-with-such-a-partition-that-names-no-key-verifies` is `ambiguous_issuer_keys` without the change and verifies with it"
  - "`cargo test --locked`, `make limbo` and `make pkits` pass"
ask_first: "answered 2026-12-23: how should rssig treat a CRL whose issuingDistributionPoint has a field out of order or repeated (unusable as CRL-060, although a source may then replace one that lists the signer and a removeFromCRL listing beside it may release; never let it clear; or keep as is)? The owner's words: why? if not authenticode need it, follow openssl and bc"
depends_on: []
touches: [CRL-T095, CRL-T130, CRL-T136, PATH-T071]
review: "opus: code under engine/src, fixtures, cases and an acceptance entry change"
milestone: "0.4.0"
checked_against: 5b4a0a3 2026-12-23
open_points:
  - "the claim covers the issuingDistributionPoint's own fields, not those inside a GeneralName (an ediPartyName): PATH-T071"
```
