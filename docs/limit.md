# Limit decisions

**Skeleton.** This index is not numbered yet. It answers one question: **When does rssig stop work?** Its format and the rule for placing a decision are in [Decision indexes](decisions.md#which-index).

## Scope

Aggregate verification budgets, nesting depth, host input and report size, batch counts, the number of CRLs.

## Boundaries

- Retrieval limits (URIs per certificate, the built-in source's bounds) stay `CRL-`; the count of loaded CRLs, supplied and fetched together, is here.

## Sources

- [verification-budgets.md](verification-budgets.md) (LIMIT-T002)
- [host-limits.md](host-limits.md) (LIMIT-T003)

## Order

When numbered, entries follow the tiers of [CRL decisions](crl.md#order): fail-open, availability, result diagnostics.

## Candidate rules

Unnumbered. `tests/decision-claims.json` assigns every unindexed case to one of these keys; numbering them is the task for this index in `TODO.md`.

- `budgets`: per-file budgets bound entries, width and nesting depth (eight, for verification and `parse` alike); exceeding one is `resource_limit_exceeded` or a fail-closed parse error. An RDP signer's usages are searched only until a failure no other usage can change, so that failure reserves one path search, not one per usage (LIMIT-T007, [verification budgets](verification-budgets.md)).
- `host-input`: input, report and batch sizes are bounded by the host.
- `path-search`: one path search stops at the first of 100 signature checks, 200,000 issuers tried (also the path work one search reserves from the verification budget, `SEARCH_WORK`) and 250,000 name-constraint subtrees read; the failure is `certificate_chain_invalid` at `certificate_chain`, ranked below every other (PATH-025) but deciding whenever it stops the search. These are rssig's path builder's own constants (`MAX_SIGNATURE_CHECKS`, `MAX_PATH_BUILD_CALLS`, `MAX_NAME_CONSTRAINT_COMPARISONS` in `engine/src/trust/rssig_path/mod.rs`), matched against webpki 0.103.16's `Budget::default` (`verify_cert.rs`), and are not yet charged to the caller's budget (LIMIT-T015). The depth bound, which rejects a candidate and stops nothing, is PATH-024 (PATH-T029).
- `crl-count`: the number of supplied and fetched CRLs is bounded; a fetched body past it is not loaded and is recorded (`retrieval_crl_artifacts`), a certificate reached with the store full is not asked and its points are recorded as not tried, and the verifier's result with the evidence held stands (LIMIT-T004).
