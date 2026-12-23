# CRL-T129 test: Pair a CRL-008 rejection's CRLs by raw issuer bytes in the revocation cross-check

Record of **CRL-T129**, finished in PR #354. Found in PR #277's review
(round 3).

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
    field. The comment above `in_bytes` says which bytes"
  - "`engine/src/tests/issuer_names.rs`, `write`: a self-issued rollover
    whose two issuers, one name of one RDN of two attributes, differ only in
    the order of that SET OF as written, with its root and a CRL of each key
    naming no key and spelling its issuer as that key's certificates do; and
    `the_set_order_rollover_fixture_writes_one_name_two_ways`, which pins
    those bytes"
  - "`tests/cases.json` and `tests/fixtures/manifest.json`: the case and the
    fixtures it reads"
  - "`engine/src/lib.rs`, the comment on
    `RevocationCrosscheckCounts::unconfirmed_rejections`, and
    `docs/testing.md`, on the ambiguous-key check: issuers written in other
    bytes are a reason a rejection is unconfirmed"
must_not_change:
  - "any verdict: the cross-check is compiled only with the test-only
    `revocation-crosscheck` feature"
  - "`ChosenCrl` and every other type of the product build"
  - "a pair whose issuers are written in the same bytes is still put to
    webpki, as `an_ambiguous_rollover_webpki_cannot_pair_is_counted_unconfirmed`
    (its paired assertion) and
    `the_whole_path_check_fires_when_webpki_does_not_fail` check"
  - "the cross-check's other comparisons of re-encoded names, which are not
    this finding; one that is wrong the same way is a new task"
entries_read: [CRL-008, CRL-041, PATH-037]
entries_changed: []
cases:
  - "crl-008-self-issued-rollover-whose-issuers-differ-in-set-order-is-rejected"
done_when:
  - "without the change to `confirm`, `cargo test --locked --test spec` fails
    with the new case panicking in the cross-check (webpki accepts the path
    rssig rejects); with it, the case passes"
  - "`the_set_order_rollover_fixture_writes_one_name_two_ways` fails if the
    two issuers are written in the same bytes, or a CRL's issuer otherwise
    than its certificate's"
  - "`cargo test --locked` passes"
  - "`make verdict-report` lists no REJECT-TO-ACCEPT, and no moved case but
    the new one, whose base verdict is the cross-check's panic"
ask_first: none
depends_on: []
touches: [CRL-T135, TEST-T041, TIME-T015]
review: "opus: code changes under `engine/src`, and a case and fixtures"
milestone: "0.4.0"
checked_against: 05a5ee0 2026-12-23
```

The test-only cross-check (`engine/src/trust/crosscheck.rs`, `confirm`) asks webpki to show a CRL-008 rejection when an ambiguous pair's issuer names are equal in `ChosenCrl.issuer_name.der()`, the re-encoded Name, but webpki pairs a CRL with a certificate by the raw issuer bytes (`PathCertificate.issuer`). Two issuers whose names differ only in a SET OF's order as written, each with a CRL spelled as its certificate writes its issuer, would make webpki accept and the cross-check panic: a false alarm in test builds, never a verdict. It predates PR #277 (the old rule compared re-encoded bytes too). Fix: compare the pair's raw issuer fields, with a rollover fixture of out-of-order names that fails without it. Found in PR #277's review (round 3).
