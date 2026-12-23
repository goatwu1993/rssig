# PATH-T053 docs: Narrow the claims that every chain error names the signer and the required EKU

Record of **PATH-T053**, finished in PR #353. Found in the review of PR #268
(PATH-T009), where the same clause was removed from PATH-035.

## Task scope

```yaml
outcome: >-
  No document or comment says that every chain error carries the signer's
  report and `required_eku`, and a test pins that the fractional-expiry error
  has no `required_eku`, `lifetime_signing` or `signing_time`.
changelog: none
changes:
  - "`docs/problems.md`, the `certificate_chain_invalid` row: remove \"as
    every path failure\" from the policy reasons' `required_eku`"
  - "`engine/src/trust.rs`, the comment in
    `an_intermediate_with_an_unknown_critical_extension_is_named`: say which
    errors the claim holds for"
  - "`tests/cli/certificate_paths.rs`, the same comment in
    `malformed_extension_fails_the_path` and
    `repeated_extension_fails_the_path`"
  - "`tests/cli/validation_time.rs`: one named test, or an assertion in
    `time_leaf_fraction_after_not_after_is_expired`, that the
    fractional-expiry error's details hold no `required_eku`,
    `lifetime_signing` or `signing_time`"
  - "TIME-013 (`docs/time.md`): qualify \"as a failed path search's errors
    do\" in the words PATH-006 uses today, say that the fractional-expiry
    error has no `required_eku`, which no entry says, record the call under
    `Decided by` and name the test in its Note"
already_done:
  - "PATH-006 and PATH-030 already say \"every error a failed path search
    reports but the signing-time and fractional-expiry ones (TIME-013)\",
    since PR #267, which merged after this task was opened; do not edit them"
  - "PATH-013 says the signer's own failure has no `required_eku`; it needs
    no change"
must_not_change:
  - "any verdict or any JSON a result carries"
  - "`tests/cases.json`, the fixtures and the manifest"
  - "the text of PATH-006, PATH-013, PATH-030, TIME-009 and TIME-014"
entries_read: [PATH-006, PATH-013, PATH-014, PATH-030, TIME-009, TIME-013,
  TIME-014]
entries_changed: [TIME-013]
cases: []
done_when:
  - "the new assertion fails when `required_eku` is added to the
    fractional-expiry error's details, shown once and undone"
  - "`grep -rn 'every chain error\\|every path failure' docs engine/src src
    tests` matches only under `docs/tasks/`"
  - "`cargo test --locked` passes"
ask_first: none
depends_on: []
touches: [PATH-T011, PATH-T019, PATH-T070]
review: "sonnet: under `engine/src` only a comment changes, TIME-013 pins
  diagnostics, and no case, fixture or verdict moves"
milestone: "0.4.0"
checked_against: 814bc32 2026-12-23
```

## The exceptions

- [TIME-009](../time.md#time-009-the-signing-time-rejection-ranks-as-a-validity-error): `path_error` returns early with `not_valid_at_signing`, which
  names the CA issued after the lifetime signing time and carries
  `required_eku` (case `time-009-lifetime-intermediate-late-ca-usage`).
- [TIME-014](../time.md#time-014-the-fractional-expiry-rejection-is-reported-last-on-its-path): `path_error` returns early for the fractional expiry, naming the
  certificate that expired within the fraction, giving it only `certificate`,
  `validation_time` and `fractional_seconds`: no `required_eku`,
  `lifetime_signing` or `signing_time` (cases
  `time-005-intermediate-not-after-fraction`, `rfc3161-fractional-expired`).
- The signer's own extension failure (PATH-006, PATH-013, PATH-014) is
  `certificate_chain_invalid` at `certificate_chain` without `required_eku`
  (case `path-013-bad-leaf-malformed-bc`).
