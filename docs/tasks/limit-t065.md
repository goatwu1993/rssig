# LIMIT-T065 fix: Name a path's certificates by the digests their reports hold, so that none is hashed again without revocation

Task detail for **LIMIT-T065** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

- What opened it: after CLI-T021 (PR #401) a `path` named each certificate
  of an accepted path with a digest asked of the verification's scope, which
  nothing had asked before when revocation is not checked, so each
  certificate but the root was hashed once more for its name. The subagent
  that judged PR #401's figures counted none before that change and two
  after it in the first search, then none; the reviewer of the pull request
  that opened this task counted two for a signer, an intermediate and a
  root. The judge found it "within the eightfold reservation each search
  already charges".
- Since LIMIT-T043 a `path`, a `signer` and the library's result name a
  certificate by its object (`x509::Certificate::sha256`), and a
  verification makes the object of a certificate once
  (`DecodedCertificate::object`, `engine/src/report.rs`), with the digest
  the scope makes of its octets once (`engine/src/trust/listed_points.rs`),
  whoever asks first. So no certificate is hashed "again" for a name; with
  revocation not checked, the digest is made when the result is built.
- With revocation checked,
  `a_path_certificates_names_are_read_once_for_every_path_and_search`
  (`engine/src/trust/listed_points/tests.rs`) holds the count.
- To do: pin the count without revocation in a test beside that one (each
  certificate a result gives is hashed once), and check that
  [verification-budgets.md](../verification-budgets.md) says of the digest
  what is true in both modes; with both done, nothing is left.
