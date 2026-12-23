# CRL-T135 test: Prove a scoped CRL's scope in the cross-check's `IssuerNameSpelling` prediction

Record of **CRL-T135**, finished in PR #359.

The cross-check chose `IssuerNameSpelling` before any scope proof, and webpki
stops building the chain (`UnknownIssuer`) before it judges the CRL, so a
scope regression on a certificate under a respelled issuer was predicted.
Found in the CRL-T126 review.

## Task scope

```yaml
outcome: >-
  The revocation cross-check predicts `IssuerNameSpelling` only where the
  chosen CRL's scope is proved for the certificate, by webpki's matching with
  its role flags or by `scope_name_holds`, so a scope regression on a
  certificate under a respelled issuer panics instead of being predicted (for
  a certificate that lists no points only the role is proved; the name is
  CRL-T136).
changelog: none
changes:
  - "`engine/src/trust/crosscheck.rs`, `confirm`: every certificate judged `IssuerNameSpelling`, one whose issuer also differs from its CRL's included, has its chosen CRL's issuingDistributionPoint scope proved, or the run panics"
  - "`engine/src/trust/crosscheck.rs`, a new helper for webpki's scope: `webpki_authoritative` and webpki's role flags (by position, as `IssuingDistributionPoint::authoritative_for` reads them); cRLDistributionPoints that do not decode are unproved under a CRL with an issuingDistributionPoint"
  - "`engine/src/trust/crosscheck.rs`, `scope_name_holds`: cRLDistributionPoints that do not decode are no longer read as none"
  - "`engine/src/trust/crosscheck.rs`: the module doc, the doc of `webpki_authoritative` and that of `PredictedDifference::IssuerNameSpelling` say what is proved and by whom"
  - "`engine/src/trust/crosscheck/tests.rs`: the tests `done_when` names, and three for an extension that does not decode"
  - "`docs/testing.md`, the cross-check: the `IssuerNameSpelling` item and the sentence on what TEST-T041 still holds"
  - "CRL-010 in `docs/crl.md`, its \"Unit tests\" field: the new tests"
  - "`TODO.md`: TEST-T041 also names the signature and expiry of a CRL under `IssuerNameSpelling` and `ScopeName`, which webpki stops before checking; CRL-T136 also names the certificate without points under `IssuerNameSpelling`"
must_not_change:
  - "any verdict or any JSON a result carries (the cross-check is test-only)"
  - "which certificates are judged `IssuerNameSpelling`, any predicted outcome of webpki, or any count"
  - "how a certificate that is not under a respelled issuer is judged (`webpki_authoritative` itself keeps the role unread)"
entries_read: [PATH-013, PATH-037, CRL-009, CRL-013, CRL-041]
entries_changed: [CRL-010]
cases: []
done_when:
  - "`a_respelled_signer_with_a_partition_for_another_point_is_caught` (new), `a_respelled_signer_with_a_partition_its_role_leaves_it_out_of_is_caught` (new) (its partition's URI matches, so only the role leaves it out), `a_partition_for_another_point_above_a_respelled_signer_is_caught` (new) and `a_user_only_partition_above_a_respelled_signer_is_caught` (new) fail without the change and pass with it; no case can show it, as no result or exit code carries it"
  - "`a_respelled_signer_with_a_partition_of_its_scope_is_predicted` (new) passes, for a partition webpki matches by URI, one only `scope_name_holds` matches, a full CRL and a signer without points"
  - "`cargo test --locked` passes"
ask_first: none
depends_on: []
touches: [CRL-T129, CRL-T130, CRL-T134, CRL-T136, TEST-T041]
review: "opus: code under engine/src changes"
milestone: 0.4.0
checked_against: f91c876 2026-12-23
```
