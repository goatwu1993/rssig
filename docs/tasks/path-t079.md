# PATH-T079 test: Show each claim of PATH-013 that nothing shows

Task detail for **PATH-T079** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## The claims

- Refusing an intermediate can accept more: a file refused before for
  `ambiguous_issuer_keys`, for a first path that ended at a damaged root, or at
  a work limit now verifies (four claims; two cases show the verdict alone).
- The signer fails before any path is built.
- The builder itself rejects a cRLDistributionPoints that is no SEQUENCE.
- A malformed intermediate is reported before the other path checks.
- The rule holds for an intermediate of a timestamp signer's chain.
- What a countersignature's basicConstraints or keyUsage gives (PATH-T021).
- Keys compare as encoded (PATH-T065).
- BER that OpenSSL takes (a TRUE other than 0xFF, a non-minimal INTEGER) fails.
- An ediPartyName with a BMPString or UniversalString does not decode.
- An empty keyUsage decodes and is PATH-008's.

## Before adding a test

"Nothing shows" rests on a search of cases, tests and comments at `751f223f`.
For each claim, first break what it says in a copy of the code: a test that
then fails shows it already.
