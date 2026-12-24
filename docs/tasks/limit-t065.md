# LIMIT-T065 fix: Name a path's certificates by the digests their reports hold, so that none is hashed again without revocation

Task detail for **LIMIT-T065** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

- Since CLI-T021 (PR #401) a verified signature and a verified timestamp
  name their path in `path`. `chain_report` (`engine/src/trust.rs`) makes
  each name with `NamedCertificate::of`, which asks the verification's scope
  for the certificate's SHA-256; a configured root's name is made once with
  its report, from the digest the report holds
  (`NamedCertificate::of_reported`, `engine/src/trust/cache.rs`).
- With revocation checked, a path's check has asked the scope for those
  digests already, and `a_path_certificates_names_are_read_once_for_every_path_and_search`
  (`engine/src/trust/listed_points/tests.rs`) passes as before CLI-T021.
  Without it nothing has, so each certificate of an accepted path but the
  root is hashed once more for its name, once for a certificate in a
  verification. The subagent that judged PR #401's figures counted none
  before that change and two after it in the first search, then none; the
  reviewer of the pull request that opened this task counted two for a
  signer, an intermediate and a root. The judge found it "within the
  eightfold reservation each search already charges".
- The sentence that is not exact: "a `path` is made from what a path's
  check has read" in [verification-budgets.md](../verification-budgets.md),
  which is true of the octets and not of the digest when revocation is not
  checked.
- To do: take the digest from the certificate's report, as for a root, and
  pin the count without revocation in a test; or correct the sentence.
- Waits for LIMIT-T043: step 4 of the redesigned result
  ([limit-t043.md](limit-t043.md)) replaces the reports of a result, and may
  leave no report to take a digest from, or nothing to do.
