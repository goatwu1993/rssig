# Inspection decisions

**Skeleton.** This index is not numbered yet. It answers one question: **What does `parse` report about a file?** Its format and the rule for placing a decision are in [Decision indexes](decisions.md#which-index).

## Scope

Inspection output: views of the CMS a signed PE, CAB or NAVX file embeds and of standalone CMS structures, preserved DER for unfamiliar values, recursion into nested signatures and timestamps.

## Boundaries

- Verification results are other indexes; inspection never claims trust.
- A report writes an OID as it was written: the dotted arcs of a DER OID of any length, and a file with an OID that is not DER fails as `malformed_cms` ([CMS-016](cms.md#cms-016-every-oid-of-the-envelope-is-a-der-oid-read-as-it-was-written), TSA-005, INSPECT-T004). A certificate's or CRL's OIDs are written from their octets, and a certificate or CRL with a padded one is refused ([PATH-033](path.md#path-033-a-certificate-or-crl-is-read-only-when-every-oid-in-it-is-a-der-oid-and-each-is-written-from-its-octets)); reading the valid ones const-oid refuses is ALG-T009.
- The nesting depth limit is `LIMIT-`, shared with verification.
- A report leaves out a value it does not have (a detached CMS's `content_der`, an algorithm's `parameters_der`, an opaque certificate choice's `certificate`, a child's `cms`, `countersigner` and `parsed_time`, `tst_info`, a time's `fractional_seconds`) and never writes `null`: [CLI candidate rule `absent-values`](cli.md#candidate-rules), INSPECT-T002.

## Sources

- [library.md](library.md)

## Order

When numbered, entries follow the tiers of [CRL decisions](crl.md#order): fail-open, availability, result diagnostics.

## Candidate rules

Unnumbered. `tests/decision-claims.json` assigns every unindexed case to one of these keys; numbering them is the task for this index in `TODO.md`.

- `views`: inspection reports structure and preserves unfamiliar DER without verifying it.
- `malformed`: malformed or unsigned input, including a malformed nested token, is reported with a typed error.
- `recursion`: inspection recurses into nested signatures, timestamps and countersignatures and reports each; how deep it may go is [LIMIT-008](limit.md#limit-008-parse-inspects-nested-cms-within-its-own-budget-of-depth-objects-bytes-and-nodes).
