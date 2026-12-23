# CRL-T134 test: Prove a partition matched only by CRL-041's comparison in the revocation cross-check

Record of **CRL-T134**, finished in PR #358. Found in the CRL-T126 review.

## Task scope

```yaml
outcome: >-
  The revocation cross-check's `ScopeName` proof compares directoryNames as
  CRL-041 compares names, so a partition CRL-010 lets decide on a name
  spelled otherwise no longer panics it, and a point whose cRLIssuer names
  the CRL's issuer that way keeps the issuer name from being predicted.
changelog: none
changes:
  - "`engine/src/trust/crosscheck.rs`, `scope_name_holds`: a directoryName
    (in the partition, a point, an issuer-relative expansion, a cRLIssuer
    against the CRL's issuer, the certificate's issuer, an issuerAltName
    entry) compares by `CanonicalName`; any other GeneralName by its DER, as
    before. The doc comment says so, and names rssig's matcher as it is now
    (`ListedPoints`), not `scope_matches`, which is gone"
  - "`engine/src/trust/crosscheck/tests.rs`: one test for each direction, a
    partition matched only under CRL-041 (proved) and a cRLIssuer naming the
    CRL's issuer only under CRL-041 (the issuer name not predicted); the
    comment on `a_relative_point_expands_under_the_restored_issuer` no longer
    names `scope_matches`"
  - "`engine/src/trust.rs`, `a_point_that_cannot_be_read_is_reported_alike_every_time`:
    the values it skips for CRL-T134 are read too, the skip and its comment
    go, and the pinned counts take in their results"
  - "`TODO.md`, TEST-T041: `ScopeName` is one more prediction made with
    `CanonicalName`, and its proof does not apply CRL-010's cap of 16
    relative points"
  - "`docs/testing.md`, the `ScopeName` bullet: \"by exact encodings\"
    becomes CRL-041's comparison for directoryNames"
  - "CRL-010, \"Unit tests\": the two new tests"
must_not_change:
  - "any verdict or JSON: the cross-check is compiled only with the test-only
    `revocation-crosscheck` feature"
  - "rssig's matcher and `CanonicalName`"
  - "what the proof does not compare as CRL-041 does: a non-ASCII case or
    space keeps two names apart, and names from extensions are as written
    (`the_scope_proof_compares_issuers_restored_and_extension_names_as_written`)"
  - "the proof stays apart from rssig's matcher (`PointName`, `ScopeNames`):
    it shares only the name comparison, as the `IssuerEncoding` prediction
    does"
  - "the role check, which points decide, and `webpki_authoritative`, which
    compares bytes as webpki does"
  - "the cap of 16 relative points (`asks_too_many_names`), which the proof
    did not apply before this change either: TEST-T041 takes it"
entries_read: [CRL-009, CRL-010, CRL-041, PATH-034]
entries_changed: [CRL-010]
cases: []
done_when:
  - "`a_partition_matched_only_by_crl_041_is_a_predicted_difference` (new, in
    `engine/src/trust/crosscheck/tests.rs`) panics in the cross-check without
    the change and passes with it"
  - "`a_crl_issuer_named_only_by_crl_041_leaves_the_issuer_name_unpredicted`
    (new, same file) fails without the change and passes with it"
  - "`a_point_that_cannot_be_read_is_reported_alike_every_time` skips no value
    and passes"
  - "`cargo test --locked` passes"
ask_first: none
depends_on: []
touches: [CRL-T129, CRL-T130, CRL-T132, CRL-T135, CRL-T136, TEST-T041]
review: "opus: code changes under `engine/src`"
milestone: "0.4.0"
checked_against: e51a512 2026-12-23
```
