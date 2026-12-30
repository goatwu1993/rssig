# TEST-T036 test: Make the PKITS harness's agreement mean the rule PKITS tests was evaluated

Task detail for **TEST-T036** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From the review of PR #166 (PATH-T038).

The [PKITS harness](../pkits.md) counts a row as agreeing when rssig's
rejection is the reason PKITS names. rssig gives one rejection for a rule it
evaluated and for a form it never evaluates:

- `PathLenConstraintViolated` was one, for a path that is too long and for any
  self-issued CA under a pathLenConstraint (4.6.16), until PATH-004 exempted
  the latter: the valid rows beside it, 4.6.15 and 4.6.17, are now accepted.
  Nothing looks for another such row.

Rows that PKITS's own capability rules decide (a name form, distribution
point or CRL form rssig does not process) are not among them: PKITS says what such an
application must do. [docs/pkits.md](../pkits.md#triage-of-2026-12-08) says
which rows are weak;
the harness still counts them. Pair each such row with the valid row beside
it (an invalid row agrees only if its valid twin is accepted), or name the
form in `pkits/expected.tsv`, so that the count is honest.
