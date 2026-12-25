# LIMIT-T074 fix: Read a file's certificates once for all of a path search's CRL signers' searches

Task detail for **LIMIT-T074** in [TODO.md](../../TODO.md). Found by the scope of LIMIT-T073.

## Task form

```yaml
goal: The searches for the paths of one path search's CRL signers read each certificate of the file once together, not once each.
facts:
  - fact: "each search that needs an issuer reads every candidate, `Cert::read_as`, and numbers its names and key"
    source: "`Search::issuers` in `engine/src/trust/rssig_path/mod.rs`"
    reason: with eight CRL signers one path search reads the file's certificates nine times
  - fact: "the CRL signers' searches are given the same candidates and read them in the same way, `Reading::Rssig`"
    source: "`standing` in `engine/src/trust/crl_signer.rs`"
    reason: what one of them read serves the others
  - fact: "a file may hold 16,384 certificates a signature, and only budget counters hold the reading down: `certificates`, `report_certificates`, `path_searches` and the byte counts"
    source: "`MAX_CHILDREN` in `engine/src/der.rs`; `engine/src/verify/budget.rs`"
    reason: LIMIT-T027 removes them all, so it waits for this task
  - fact: "192 searches of an RDP file read their candidates in 12 s, by no committed test; nine times that is 108 s by arithmetic"
    source: "[limit-t027.md](limit-t027.md)"
    reason: that was judged safe to leave before each search could start eight more
change:
  - "keep the candidates as read, with the numbers of their names and keys, beside the CRL signers of a path search, and give them to each signer's search"
  - "each signer's search keeps its own limits (LIMIT-011)"
done_when:
  - "a test counts the candidates read (`READ`) in a path search with eight CRL signers, and fails on today's code"
  - a figure test builds a file of the most certificates with eight CRL signers, its bound in time and memory stated before it is measured
  - the verdict report moves nothing
ask: []
waits_for: []
```
