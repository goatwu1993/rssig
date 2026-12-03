# TEST-T036 test: Make the PKITS harness's agreement mean the rule PKITS tests was evaluated

Task detail for **TEST-T036** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From the review of PR #166 (PATH-T038).

The [PKITS harness](../pkits.md) counts a row as agreeing when rssig's
rejection is the reason PKITS names. rssig gives one rejection for a rule it
evaluated and for a form it never evaluates:

- `revocation_unknown` for a CRL that does not cover the certificate, and for
  any directoryName distribution point or indirect CRL: 4.14.3, 4.14.26 and
  4.14.27 agree, and the valid rows beside them fail closed the same way.
- `NameConstraintViolation` for a name outside a subtree, and for any name
  under a directoryName, rfc822Name or URI constraint: 19 of the 22 agreeing
  invalid rows of 4.13.
- `PathLenConstraintViolated` for a path that is too long, and for any
  self-issued CA under a pathLenConstraint: 4.6.16, beside the valid 4.6.15
  and 4.6.17.
- `certificate_revoked` for a listing it does not interpret: 4.15.4 (a delta
  CRL's entry, as for the valid 4.15.7) and 4.15.6 (a hold in the complete
  CRL, as for the valid 4.15.5).

[docs/pkits.md](../pkits.md#triage-of-2026-12-03) says which rows are weak;
the harness still counts them. Pair each such row with the valid row beside
it (an invalid row agrees only if its valid twin is accepted), or name the
form in `pkits/expected.tsv`, so that the count is honest.
