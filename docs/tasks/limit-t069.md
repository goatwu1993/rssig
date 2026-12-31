# LIMIT-T069 test: Measure what a verification holds with a CRL source over many requests

Task detail for **LIMIT-T069**.

## Task form

```yaml
goal: >-
  Committed rows show the memory a verification holds with a CRL source that
  answers many requests, and assert its bound.
facts:
  - fact: no row of `held_memory_figures` verifies with a CRL source
    source: "`engine/src/tests/held_memory.rs`, `held_memory_figures`"
    reason: with a source the file is verified again over the CRLs returned so far, and what a CRL keeps stays from one verification to the next
  - fact: a CRL keeps the digest of a key it was checked under, not the key
    source: the test `the_crls_checked_under_a_key_hold_none_of_it`
    reason: it holds what a CRL keeps, not the peak of a process
  - fact: "57 CRLs over 19 requests, 7 keys of 3 MB: 113 MB of 864 allowed"
    source: "PR #395's description, the judgement at `29116a4`"
    reason: the judge's probe was not committed, so it is no evidence
  - fact: "56 CRLs over 7 rounds, 7 keys of 1.5 MB in each: 268 MB of 2,965"
    source: "PR #395's description, the judgement at `29116a4`"
    reason: as above
  - fact: "56 CRLs of 33 MB in all over 7 rounds, a file of 9.6 MB: 290 MB of 1,970"
    source: "as above; the size of the file is from the judge's report alone"
    reason: as above
  - fact: "a definite failure kept while the file is verified again, certificates of the costliest names: 397 to 401 MB of 484"
    source: "PR #395's description, the judgement at `29116a4`"
    reason: the nearest of these to its bound; `retrieve_capped` (`engine/src/retrieval.rs`) holds that failure
  - fact: "an MSI whose token has one unused certificate (1 MB names, Cns), a CRL source: 105 MB of 105, over by 0.12% in 2 of 12 runs"
    source: "PR #432, the judgement at `3071c31`"
    reason: the failure kept holds the verified signatures
  - fact: "Pairs in the signature's own certificates: 101 MB of 105; over by up to 3% before LIMIT-T043"
    source: as above
    reason: the costliest of these shapes holds less now
change:
  - "rows of both shapes above, an MSI with one unused certificate and a CRL from a source; keep less of a failure while the file is verified again, or give the bound a term for it"
  - "`engine/src/tests/held_memory.rs`: rows with a source, three CRLs a request and eight CRLs a request"
  - "the judge's shape for eight: seven signatures, each with an issuer of its own, certificates of long keys, and CRLs signed by another certified key"
  - "a row with a source in which a definite failure is kept while the file is verified again, with certificates of the costliest names"
  - the command in the test's comment and in `docs/verification-budgets.md`, as such a row needs the `retrieval` feature too
done_when:
  - the rows with a source pass in a release build with the margin `print_held` asserts within the bound of `docs/verification-budgets.md` (40 times the file and its roots, 50 times the CRLs, 24 MiB)
ask: []
waits_for: []
```
