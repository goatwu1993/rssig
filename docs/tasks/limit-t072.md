# LIMIT-T072 fix: Compare a CRL's named certificates' keys once in a path search

Task detail for **LIMIT-T072** in [TODO.md](../../TODO.md). Found by the scope of LIMIT-T040.

## Task form

```yaml
goal: A path search parses and compares the key of each certificate a CRL names once, however many CRLs, certificates and paths ask.
facts:
  - fact: "`embedded_signer` and `names_embedded_signer` go through every certificate a CRL names, for each CRL and certificate of each path, parsing and comparing a key each time"
    source: "`engine/src/trust/crl_signer.rs`"
    reason: the cost grows with all four together
  - fact: one with the certificate's own key is skipped before any charge or signature check
    source: "`embedded_signer`"
    reason: neither the eight tries of LIMIT-011 nor the count of LIMIT-012 bounds it
  - fact: "only the budget's `certificates` holds it down, and LIMIT-T027 removes that counter"
    source: "`engine/src/verify/budget.rs`"
    reason: LIMIT-T027 waits for this task
  - fact: "15,000 certificates of the signer's key, 60 CRLs, 26 paths (6.3 MB): 3.6 s with one signer, 19.8 s with four, counters off; 0.9 s and 1.2 s before CRL-T092"
    source: the judge of PR #395; no test yet
    reason: the file to build
change:
  - "group the certificates a CRL names by key once for a search, keeping the file's order, in `engine/src/trust/crl_signer.rs`"
done_when:
  - a test counts the key comparisons of one search and fails on today's code
  - a figure test builds the costly file, its bound in time stated before it is measured
ask: []
waits_for: []
```
