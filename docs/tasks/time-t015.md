# TIME-T015 test: Cross-check TIME-015's conditions across CRLs in the revocation cross-check

Record of **TIME-T015**, finished in PR #379.

The cross-check's `RevokedAfterSigning` prediction read the chosen CRL alone,
so a regression in TIME-015's conditions across CRLs still agreed with webpki
on that CRL, and only unit tests and cases could catch it. Found in review
round 6 of PR #282 (TIME-T012).

## Task scope

```yaml
outcome: >-
  On a path it cross-checks, the revocation cross-check panics when rssig
  clears a timestamped signer, or a TSA, that a counting CRL lists, unless
  TIME-015's conditions hold across every CRL and refused body of its issuer
  or the chosen CRL alone releases it (CRL-016); before, it read the chosen
  CRL alone.
changelog: none
changes:
  - "`engine/src/trust/crosscheck.rs`, `confirm`: takes the refused bodies and the time revocation is judged at, and after webpki's runs and CRL-T136's proof calls a new function, `confirm_discount`, for the path's first certificate when it has a signing time (a TSA's token's time included, TIME-017); its doc says so"
  - "`engine/src/trust/crosscheck.rs`, `confirm_discount`: does nothing when no counting listing (authenticated, current, covering, in a CRL at least as new as the chosen one) stands, or when the chosen CRL releases the certificate (CRL-016) and no CRL of other bytes has a counting listing; else panics, naming the condition, for (1) an authenticated, current listing that does not qualify, in a CRL that covers the certificate, whatever its age, (2) the same in one whose scope does not cover it or cannot be read, (3) an authenticated, current, covering listing in a CRL that is not usable, (4) a listing, whatever the CRL's dates, in a CRL of the issuer's name that cannot be authenticated under the path's key, but for a CRL whose issuer matches only by CRL-041's comparison, not in bytes, and whose authorityKeyIdentifier does not claim this issuer, (5) a current refused body that claims the issuer, whatever its age (CRL-061)"
  - "the same function decodes the certificate again from its bytes, as rssig's scope and name helpers read a `DecodedCertificate`, and reads the issuer from the certificate above it, or from every configured root its anchor stands for, each as an `IssuerKey`: a CRL claims the issuer when it claims any of them, as `PathEvaluator::anchor_key` merges them"
  - "`engine/src/trust/crosscheck.rs`: the module doc and the doc of `PredictedDifference::RevokedAfterSigning` say what is proved across CRLs"
  - "`engine/src/trust/revocation.rs`, `claims_issuer`: visible to the cross-check, which reads condition (4) with it"
  - "`engine/src/trust.rs`: the call of `crosscheck::confirm` passes the two new arguments"
  - "`engine/src/trust/crosscheck/tests.rs`: the tests `done_when` names, and what they need of `Case` (refused bodies, a TSA's time) and of the test CRL builder"
  - "`docs/testing.md`, the cross-check: the `RevokedAfterSigning` item, a new paragraph on `confirm_discount`, and the sentence on what TEST-T041 holds; `docs/security-review.md`, the cross-check's row"
  - "TIME-015 and TIME-017 in `docs/time.md`: \"Unit tests\" and \"Note\" only"
  - "`TODO.md`: TEST-T041 names the helpers of rssig's own this check reads with; a new task, CRL-T144, for the conditions across CRLs that stay unchecked, and another, TIME-T020, for the cases TIME-015's conditions lack; their lines in `milestones/0.4.0.txt`"
must_not_change:
  - "any verdict or any JSON a result carries (the cross-check is test-only and no product build compiles it)"
  - "which predicted difference a certificate gets, webpki's predicted outcomes, every `RevocationCrosscheckCounts` and what the tests of `engine/src/trust/counts.rs` pin"
  - "the rule of TIME-015, TIME-017, CRL-016, CRL-018 or CRL-061, and `evaluate_crls`"
entries_read: [CRL-004, CRL-010, CRL-016, CRL-018, CRL-041, CRL-042, CRL-043, CRL-052, CRL-061, PATH-027, TIME-015, TIME-016, TIME-017]
entries_changed: [TIME-015, TIME-017]
cases: []
done_when:
  - "in `engine/src/trust/crosscheck/tests.rs`, one new test for each of the conditions (1) to (5) passes, each fails when its condition alone is dropped from the new function, condition (3)'s covers each part of what makes a CRL usable, and condition (4)'s covers a forged CRL, one whose authorityKeyIdentifier names another key, one of an algorithm rssig cannot verify, and one named only by CRL-041's comparison that claims the issuer; no case can show it, as no result or exit code carries it"
  - "new tests there show no panic where rssig rightly clears: every listing qualifies, one in a CRL that does not cover the certificate included; a newer CRL decides; no listing counts, as its CRL is forged, stale or of another scope; a release, beside a byte-identical copy too; a stale CRL's listing; a refused body that is expired, not yet valid or of another issuer; and a CRL named only by CRL-041's comparison that does not claim the issuer"
  - "one more verifies a timestamped fixture whose signer's listing is discounted, and fails when `trust.rs` hands `confirm` another time than the one revocation is judged at, or not the store's refused bodies; `confirm_discount` notes both for it, in the engine's unit tests alone"
  - "one of those tests has a TSA's time, where an unspecified listing qualifies, and shows that it does not for a signer"
  - "with condition (1) removed by hand from `evaluate_crls`, the case `time-015-superseded-after-signing-beside-key-compromise-after-signing-revokes` panics in `confirm`, so the check is wired to a verification; the description says which of (2) to (5) a case reaches in the same way"
  - "the engine's and the spec tests pass, and CI's checks of the head are green"
ask_first: none
depends_on: []
touches: [CRL-T130, CRL-T144, TEST-T041, TIME-T013, TIME-T016, TIME-T020]
review: "opus: code under engine/src changes"
risk: "high: `engine/src` changes"
milestone: 0.4.0
checked_against: 0965a48 2026-12-23
open_points:
  - "the scope, the usability of a CRL and whether an entry qualifies are read with rssig's own helpers (`CertificateScope::coverage`, `CanonicalName::matches`, the methods of `LoadedCrl`, `listed_after_signing`, `lists_releasing`, `claims_issuer`, `RefusedCrls::could_count`), so a regression inside one of those hides itself; that is TEST-T041's subject"
```
