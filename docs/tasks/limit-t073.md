# LIMIT-T073 fix: Share one 100 of certificate signature checks among a search's CRL signers' searches

Task detail for **LIMIT-T073** in [TODO.md](../../TODO.md). Found by the scope of LIMIT-T040.

## Task form

```yaml
goal: The searches for one path search's CRL signers share one count of certificate signature checks, so that a search makes 200 at most and not 900.
facts:
  - fact: "each of up to eight CRL signers' searches has 100 certificate signature checks of its own, beside the search's 100"
    source: "`Limits::check_signature` in `engine/src/trust/rssig_path/mod.rs`; LIMIT-011's note"
    reason: 900 for one search, where LIMIT-001 states 100
  - fact: "one shared 100 refuses a file main verifies, built to be costly, whose signers' searches make 800 checks"
    source: "`the_costliest_crl_signers_stay_within_the_totals`"
    reason: it rejects more; the task says which real files could need more than 100
  - fact: eight direct paths of the longest kind need 56 checks
    source: by the code, six intermediates a path
    reason: the room an honest file needs
  - fact: the worst file is about 148 s by arithmetic with 900 a search, and 94 s with 200
    source: docs/tasks/limit-t027.md
    reason: LIMIT-T027 waits for this task
  - fact: "each CRL signer's search also has its own subtrees and path-build calls; one built to spend them took 4.4 to 4.5 s"
    source: "`Limits`; the judge of PR #451, in no test yet"
    reason: sharing signature checks alone may leave it
change:
  - "one counter for the CRL signers' searches of a search, in `engine/src/trust/crl_signer.rs`; the file's signer's search keeps its own 100, which the path differential compares with webpki"
done_when:
  - "a search whose CRL signers' searches need 101 checks together is refused, and one of 100 verifies"
  - the verdict report lists each file that moves, and the description names it
  - "a figure test builds a search whose CRL signers' searches spend their subtrees, its bound stated first; what stays unshared is bounded here or is a task"
ask: []
waits_for: []
```
