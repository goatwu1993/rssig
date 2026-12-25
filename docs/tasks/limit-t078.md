# LIMIT-T078 fix: Decide where a CRL signer's depth limit need not fail a file (owner decision)

Task detail for **LIMIT-T078** in [TODO.md](../../TODO.md). Found by the reviews of PR #489.

## Task form

```yaml
goal: A CRL signer's search that met the depth limit fails a file only where the owner decided it must.
facts:
  - fact: "a search that finds no path and met the depth limit fails the verification, whatever another path failed for"
    source: "`no_other_failure_hides_a_crl_signers_depth_limit`"
    reason: a path not followed may certify the signer; in the cases below it cannot, or need not
  - fact: "two certificates of the signer's key: the first tried met the limit, the second is certified: the file fails, and in the other order verifies"
    source: "`embedded_signer` and `standing`, `engine/src/trust/crl_signer.rs`"
    reason: "`unfinished` keeps the first search's limit"
  - fact: "a path refused for its depth that already holds the certificate's own key counts, though such a path never does"
    source: "`standing`: `apart_from` is asked only of a whole path"
    reason: the builder does not know the key
  - fact: "a copy of the root as the seventh issuer counts where the failure kept ranks below the depth, such as a missing keyCertSign"
    source: "`search`, `engine/src/trust/rssig_path/mod.rs`"
    reason: "`repeats_the_root` only keeps the limit from replacing a failure ranked above it"
  - fact: "that copy counts too where the root's name with another key stands below it on the path, as after a key rollover"
    source: "`Search::repeats_the_root`"
    reason: that certificate is taken as one that could stand above the copy
  - fact: "a signer its issuer revoked fails the file beside a chain too deep; before PR #489 the file verified"
    source: "`standing`, `engine/src/trust/crl_signer.rs`"
    reason: a revocation on one path does not say which certificate it is of, nor by whose key
  - fact: "a signer whose search under one configured root met the limit fails the file, though a path to another root is accepted"
    source: "`unfinished`, `engine/src/trust.rs`"
    reason: the limit is kept for the file's whole search, not for the path that asked
change:
  - "for each case decided: the function named as its source, and LIMIT-011"
done_when:
  - "a test for each case decided holds its result in both orders of the file, and `no_other_failure_hides_a_crl_signers_depth_limit` still passes"
ask:
  - "Whether a file verifies where another certificate of the signer's key is certified, or the same one under another root, though the first tried met the depth limit: refused today."
  - "Whether a path that cannot count (the certificate's own key, a copy of the root, a signer its issuer revoked) is left out of the depth limit: refused today."
waits_for: []
```
