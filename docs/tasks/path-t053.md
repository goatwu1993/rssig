# PATH-T053 docs: Narrow the claims that every chain error names the signer and the required EKU

Task detail for **PATH-T053** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found in the review of PR #268 (PATH-T009), where the
same clause was removed from PATH-035.

## The claims

- [PATH-006](../path.md#path-006-unknown-critical-extensions-are-rejected),
  [PATH-013](../path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path)
  and [PATH-030](../path.md#path-030-a-path-rejected-for-its-policies-names-the-rule) say "as in every chain
  error, `details.certificate` is the signer's report". PATH-006 and PATH-030
  also say `required_eku` (with `lifetime_signing` and `signing_time` where
  they apply) is present "as in every chain error"; PATH-013 already says the
  signer's own failure has none.
- [`docs/problems.md`](../problems.md#certificate_chain_invalid), the
  `certificate_chain_invalid` row, says `required_eku`
  is present "as every path failure", while the same row says the signer's own
  failure has none.
- Three comments repeat "details.certificate is the signer, as in every chain
  error": one in `engine/src/trust.rs` and two in
  `tests/cli/certificate_paths.rs`. Each is true of the case it asserts.

## The exceptions

- [TIME-009](../time.md#time-009-the-signing-time-rejection-ranks-as-a-validity-error): `path_error` returns early with `not_valid_at_signing`, which
  names the CA issued after the lifetime signing time and carries
  `required_eku` (case `time-009-lifetime-intermediate-late-ca-usage`).
- [TIME-014](../time.md#time-014-the-fractional-expiry-rejection-is-reported-last-on-its-path): `path_error` returns early for the fractional expiry, naming the
  certificate that expired within the fraction, with `certificate`,
  `validation_time` and `fractional_seconds` only: no `required_eku`,
  `lifetime_signing` or `signing_time` (cases
  `time-005-intermediate-not-after-fraction`, `rfc3161-fractional-expired`).
- The signer's own extension failure (PATH-006, PATH-013, PATH-014) is
  `certificate_chain_invalid` at `certificate_chain` without `required_eku`
  (case `path-013-bad-leaf-malformed-bc`).

## The work

Qualify each claim and comment to the failures it holds for. No case pins
that the TIME-014 report has no `required_eku` (a case's JSON matches a
subset), so add a test that asserts its absence.
