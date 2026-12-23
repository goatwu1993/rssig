# CRL-T129 test: Pair a CRL-008 rejection's CRLs by raw issuer bytes in the revocation cross-check

Task detail for **CRL-T129** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found in PR #277's review (round 3).

## Task scope

```yaml
outcome: >-
  The revocation cross-check asks webpki to confirm a CRL-008 rejection only
  when the ambiguous pair's issuers are equal in the bytes webpki compares,
  so issuers that differ only in how a SET OF is written no longer make it
  panic.
changelog: none
changes:
  - "`engine/src/trust/crosscheck.rs`, `confirm`: the `in_bytes` comparison
    takes the pair's issuers as the certificates write them
    (`PathCertificate.issuer`), not `ChosenCrl.issuer_name.der()`. `chosen`
    pairs with the path's certificates by position (`confirm` asserts equal
    lengths) and `ChosenCrl.index` indexes `crls`, so each of the pair's
    certificates is found by its CRL's position in `chosen`, with no new
    field"
  - "`engine/src/trust/crosscheck/tests.rs`: a rollover whose two issuers
    differ only in the order of a SET OF as written, each with a CRL spelled
    as its certificate writes its issuer, which panics before the change"
must_not_change:
  - "any verdict: the cross-check is compiled only with the test-only
    `revocation-crosscheck` feature"
  - "`ChosenCrl` and every other type of the product build"
  - "the cross-check's other comparisons of re-encoded names, which are not
    this finding; one that is wrong the same way is a new task"
  - "the tallies `tests/spec.rs` asserts for the cross-check, unless the new
    rollover is a committed case, which this task does not need"
entries_read: [CRL-008, CRL-041, PATH-037]
entries_changed: []
cases: []
done_when:
  - "the new test,
    `a_rollover_whose_issuers_differ_only_as_written_is_not_asked_of_webpki` (new)
    in `engine/src/trust/crosscheck/tests.rs`, panics with the cross-check's
    disagreement message without the change and passes with it. No case
    can show it: the verdict and the result are the same with and without
    the change, and only a build with the test-only `revocation-crosscheck`
    feature panics"
  - "`cargo test --locked` passes"
  - "`make verdict-report` prints no moved case: the diff is under
    `engine/src/trust/`, so the report is run and put in the PR"
ask_first: none
depends_on: []
touches: []
review: "opus: code changes under `engine/src`"
milestone: "0.4.0"
checked_against: 525c902 2026-12-22
open_points:
  - "Whether the rollover is built in memory, as `rollover` in
    `engine/src/trust/crosscheck/tests.rs` builds its cases, or needs a
    committed fixture; the task text says \"fixture\" and the in-memory
    builder is the smaller reading."
```

The test-only cross-check (`engine/src/trust/crosscheck.rs`, `confirm`) asks webpki to show a CRL-008 rejection when an ambiguous pair's issuer names are equal in `ChosenCrl.issuer_name.der()`, the re-encoded Name, but webpki pairs a CRL with a certificate by the raw issuer bytes (`PathCertificate.issuer`). Two issuers whose names differ only in a SET OF's order as written, each with a CRL spelled as its certificate writes its issuer, would make webpki accept and the cross-check panic: a false alarm in test builds, never a verdict. It predates PR #277 (the old rule compared re-encoded bytes too). Fix: compare the pair's raw issuer fields, with a rollover fixture of out-of-order names that fails without it. Found in PR #277's review (round 3).
