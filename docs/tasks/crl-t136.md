# CRL-T136 test: Prove CRL-009's issuer-named partition in the cross-check for a certificate without points

Record of **CRL-T136**, finished in PR #363.

webpki finds any partition authoritative for a certificate that lists no
points, so the cross-check confirms whatever rssig decides there. Found in the
CRL-T126 review.

## Task scope

```yaml
outcome: >-
  On a path it cross-checks, the revocation cross-check panics when rssig
  judges a certificate that lists no points by a partition that does not cover
  it by its issuer's name or an issuerAltName entry (CRL-009), or whose role
  flags leave it out, whatever the certificate's predicted difference.
changelog: none
changes:
  - "`engine/src/trust/crosscheck.rs`, `confirm`: every certificate whose chosen CRL has an issuingDistributionPoint and that carries no cRLDistributionPoints, an empty one, or one that does not decode, passes `scope_name_holds` or the run panics; checked after webpki's runs, so that a failure webpki shows is reported as before"
  - "`engine/src/trust/crosscheck.rs`: the module doc and the docs of `PredictedDifference::IssuerNameSpelling`, `webpki_authoritative` and `webpki_scope_holds` say what is proved and by whom"
  - "`engine/src/trust/crosscheck/tests.rs`: the tests `done_when` names; two tests whose data rssig would not accept: the last case of `a_respelled_signer_with_a_partition_of_its_scope_is_predicted` (a signer without points under a partition for another URI) becomes partitions that name its issuer, its doc with it, and the signer's user-only CRL in `an_ambiguous_rollover_webpki_cannot_pair_is_counted_unconfirmed` becomes a partition for another URI that the signer lists"
  - "`docs/testing.md`, the cross-check: the `IssuerNameSpelling` and `ScopeName` items, and the sentence on what TEST-T041 holds"
  - "CRL-010 in `docs/crl.md`, its \"Unit tests\" field: the new tests"
  - "`TODO.md`, TEST-T041: the scope left unproved under a CRL without nextUpdate or of another spelling is that of a certificate that lists a point, and the new proof compares names with `CanonicalName` too"
must_not_change:
  - "any verdict or any JSON a result carries (the cross-check is test-only)"
  - "which predicted difference a certificate gets, webpki's predicted outcomes and every count"
  - "what is proved for a certificate that lists a point"
entries_read: [PATH-003, PATH-013, PATH-037, CRL-002, CRL-009, CRL-010, CRL-025, CRL-041, CRL-056]
entries_changed: [CRL-010]
cases: []
done_when:
  - "`a_signer_without_points_under_a_partition_for_another_name_is_caught` (new), `a_partition_for_another_name_above_a_signer_without_points_is_caught` (new), `a_respelled_signer_without_points_under_a_partition_for_another_name_is_caught` (new), `a_signer_without_points_is_caught_under_a_crl_without_next_update` (new) (another name, or its own name with onlyContainsCACerts), `a_signer_without_points_is_caught_under_a_crl_of_another_spelling` (new), `a_signer_with_an_empty_list_of_points_is_caught_under_a_crl_without_next_update` (new) and `a_signer_whose_points_do_not_decode_is_caught_under_a_crl_without_next_update` (new) fail without the change and pass with it; no case can show it, as no result or exit code carries it"
  - "`a_signer_without_points_under_a_partition_that_names_it_is_confirmed` (new) passes: its issuer's name as written and as CRL-041 matches it, and an issuerAltName entry"
  - "`cargo test --locked`, `make limbo` and `make pkits` report no cross-check panic"
ask_first: none
depends_on: [CRL-T143]
touches: [CRL-T130, CRL-T132, CRL-T143, TEST-T041]
review: "opus: code under engine/src changes"
milestone: "0.4.0"
checked_against: 6f98c47 2026-12-23
```
