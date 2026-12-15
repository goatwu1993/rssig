# Limit decisions

This index answers one question: **When does rssig stop work?** Its format and the rule for placing a decision are in [Decision indexes](decisions.md#which-index). It is numbered one entry at a time as its candidate rules are filled (LIMIT-T005 numbers the rest): the entry below was numbered with LIMIT-T015, so the order set when the rest are numbered will place the later ones around it.

## Scope

Aggregate verification budgets, nesting depth, host input and report size, batch counts, the number of CRLs.

## Boundaries

- Retrieval limits (URIs per certificate, the built-in source's bounds) stay `CRL-`; the count of loaded CRLs, supplied and fetched together, is here.

## Sources

- [verification-budgets.md](verification-budgets.md) (LIMIT-T002)
- [host-limits.md](host-limits.md) (LIMIT-T003)

## Order

Entries follow the tiers of [CRL decisions](crl.md#order): fail-open, availability, result diagnostics. A new entry takes the next free number, whatever its tier.

## Index

| ID | Decision | Area | Status | Pins |
|---|---|---|---|---|
| [LIMIT-001](#limit-001-a-path-search-stops-at-its-own-limits-or-when-the-verification-budget-refuses-its-work) | A path search stops at its own limits or when the verification budget refuses its work | Path search | Observed | acceptance |

## Tier 2: availability

### LIMIT-001: A path search stops at its own limits or when the verification budget refuses its work

One path search stops at the first of:

- 100 signature checks, 200,000 issuers tried (path-build calls) and 250,000
  name-constraint subtrees read, its own limits (`MAX_SIGNATURE_CHECKS`,
  `MAX_PATH_BUILD_CALLS`, `MAX_NAME_CONSTRAINT_COMPARISONS` in
  `engine/src/trust/rssig_path/mod.rs`). The failure is
  `certificate_chain_invalid` at `certificate_chain`, reported as PATH-026
  reports it, ranked below every other failure
  (PATH-025) but deciding whenever it stops the search. It is one signature's
  own failure, which `--signatures any` sets aside (POLICY-002).
- A refusal by the verification's budget of one unit of work the search
  charges as it does it (`Budget` in `engine/src/verify/budget.rs`):
  `path_work`, one per issuer tried, `name_constraint_comparisons`, one per
  subtree read, and `policy_steps`, the steps the policy trees take, charged
  before they are taken (PATH-029). The search ends once the candidate being checked returns (rssig's check
  still finishes that candidate), and the
  verification fails `resource_limit_exceeded` with `details.resource` naming
  the counter, as for any budget (POLICY-001: fatal, not set aside), even if
  the search would have found a path or ended in another failure. With the
  engine's fixed budget this cannot happen for these three counters: each
  allowance is 64 searches' worth of the search's own limit, so the own limit
  always stops a search first (`the_allowances_are_the_searches_worth_of_each_own_limit`).
  The stop is what a smaller budget, as the tests give, would meet. Which of
  the two stops a search is decided by order: a unit is charged to the budget
  only after the search's own limit has passed it, so a search that hits its
  own limit charges nothing for the unit it stops at. rssig's check meeting a refusal from an earlier search does not by itself
  end this one (`a_search_stops_when_rssigs_check_runs_the_budget_out`); the
  verification fails after the search that met it.

A search is itself counted, in `path_searches`, 64 per verification, an RDP
usage retry included, before anything else of it is judged (the 65th is
`resource_limit_exceeded`, `path_searches`). It is the one refusal of `path_searches`, `path_work`,
`name_constraint_comparisons` and `policy_steps` that a CLI input reaches:
an RDP signature of 33 signers whose CA admits serverAuth only makes two searches per signer,
so the 33rd signer's first search is the 65th (`limit-001-rdp-searches-32` succeeds with
exactly 64, `limit-001-rdp-searches-33` is refused; `the_65th_path_search_is_refused_path_searches`
in `tests/cli/budgets.rs`). Nothing is reserved up front: an
unused allowance stays in the budget. The signature checks of a search are
charged to `crypto_operations` per attempt by the algorithm adapter, as
those of CMS and CRLs are, not to a counter of their own.

The verification's allowances are 64 searches' worth of each own limit (12,800,000
issuers, 16,000,000 subtrees, 6,400,000 policy steps), so 64 searches that
each stay within their own limits never exhaust them: the budget bounds a
verification whatever its number of signers, and a search's own limits are what bound one
signer's. The depth bound, which rejects a candidate and stops nothing, is
PATH-024; the policy tree's node cap (1,000), a bound on one tree's size and
not on work, stays PATH-029's.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - webpki 0.103.16 `verify_cert.rs`, `Budget::default` (`signatures` 100,
    `build_chain_calls` 200,000, `name_constraint_comparisons` 250,000): the
    per-search values rssig's builder was matched against, and the path
    differential's second search stops at them too, so a result they decide
    is the same in both. They are webpki's own, not a rule of OpenSSL or
    Bouncy Castle, neither of which bounds chain building by such counts.
  - Written argument for the verification's counters: a limit per search
    alone bounds one search, not a verification that makes many; the
    verification's `Budget` is the one place the library bounds those, so the
    builder charges it as it works and the whole-search reservation
    (`SEARCH_WORK`, 200,000 per search, 64 searches) that stood for it is
    gone. The allowances equal what the reservation allowed (64 searches'
    worth), the search count is bounded as before, and the stop in the middle
    of a search is new: nothing a search finds is accepted that was refused,
    since a refusal only ever ends a search earlier and fails the
    verification. `make verdict-report` of the PR that made the change moved
    no case.
- **Unit tests:** `a_search_stops_after_its_path_build_calls`,
  `a_search_stops_after_its_signature_checks`,
  `a_search_stops_after_its_name_constraint_comparisons`,
  `a_search_charges_the_path_build_calls_it_makes`,
  `a_search_stops_when_the_budget_refuses_a_path_build_call`,
  `a_hostile_chain_stops_within_the_budget`,
  `a_search_charges_the_name_constraint_comparisons_it_reads`,
  `a_search_stops_when_the_budget_refuses_a_name_constraint_comparison`,
  `a_search_stops_when_rssigs_check_runs_the_budget_out`
  (`engine/src/trust/rssig_path/tests.rs`),
  `the_meter_is_charged_only_for_steps_the_cap_admits`
  (`engine/src/trust/policy/tests.rs`),
  `policy_steps_are_charged_to_the_budget` and
  `the_allowances_are_the_searches_worth_of_each_own_limit` (`engine/src/trust.rs`),
  `path_work_refusal_keeps_typed_error`, `path_searches_are_shared`
  (`engine/src/verify/budget.rs`),
  `rdp_stops_after_a_path_failure_no_other_eku_can_change`,
  `rdp_eku_retry_propagates_later_budget_exhaustion` (`engine/src/rdp.rs`).

## Candidate rules

Unnumbered. `tests/decision-claims.json` assigns every unindexed case to one of these keys; numbering them is the task for this index in `TODO.md`.

- `budgets`: per-file budgets bound entries, reports (the `reports` budget, shared by every certificate-table entry) and nesting depth (eight, for verification and `parse` alike); exceeding one is `resource_limit_exceeded` or a fail-closed parse error. An RDP signer's usages are searched only until a failure no other usage can change, so that failure costs one path search, not one per usage (LIMIT-T007, [verification budgets](verification-budgets.md)). Format detection runs before anything is charged to the budget and is not charged itself: one pass over the input in which each start position reads a bounded number of bytes. So input of no supported format is `unsupported_format` at any size, a detection failure (`invalid_wsh` for mixed WSH styles) is reported as such, and only input detection names a format reaches the container reservation (LIMIT-T014, [format detection](verification-budgets.md#format-detection); `detection_decides_before_the_container_reservation` in `engine/tests/format_selection.rs`).
- `host-input`: input, report and batch sizes are bounded by the host. The host limit applies when the file is read, before format detection, also for input of no supported format; its per-file ceiling equals the container reservation (128 MiB), so the reservation itself never refuses CLI input, though input at the ceiling leaves no `decoded_bytes` for later charges, which can then end in `resource_limit_exceeded` (case `limit-input-of-no-format`, test `over_the_input_limit_the_host_limit_decides_before_detection` in `tests/cli/format_detection.rs`, LIMIT-T014).
- `crl-count`: the number of supplied and fetched CRLs is bounded; a fetched body past it is not loaded and is recorded (`retrieval_crl_artifacts`), a certificate reached with the store full is not asked and its points are recorded as not tried, and the verifier's result with the evidence held stands (LIMIT-T004).
