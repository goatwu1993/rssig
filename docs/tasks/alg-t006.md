# ALG-T006 fix: Leave out an unsupported_algorithm error's `details.oid` when the OID does not decode

Record of **ALG-T006**, finished in PR #206. Found in the review of PR #204 (TEST-T039).

## Why

`unsupported_algorithm` in `engine/src/crypto.rs` writes `details.oid` as
`ObjectIdentifier::from_bytes(oid).ok().map(..)`, so an OID that does not
decode is `"oid": null` beside `oid_value_hex`. rssig leaves an absent value
out instead ([absent versus null](../compatibility.md#absent-versus-null)); the
member is the last known `null` in an error's `details`, which the compatibility
state table cannot see and no case reaches.

## Repro

A SignerInfo's digestAlgorithm is not decoded before `crypto::algorithm`, so
the primary signer reaches it (a countersigner's does too). Change the last
content byte of the SHA-256 digestAlgorithm OID of a signed PE from 0x01 to
0x81: `good-pe32.exe` byte 2008, or `good-countersignature.exe` byte 2424
(primary) or 2661 (countersignature). With `rssig verify --no-system-roots
--roots fixtures/root.der --no-revocation --time 1800000000` the result is
`unsupported_algorithm` whose `details` are `{"oid": null, "oid_value_hex":
"608648016503040281"}`, at `/results/0/error` and at
`/results/0/error/signature_outcomes/0/error`. The verdict is a rejection
either way.

## Needs

- A fixture: one more `CmsFault` variant in
  `engine/src/tests/fixture_faults.rs`, which already rewrites the primary
  SignerInfo's fields (`fields[2]` is the digestAlgorithm), with a manifest
  entry paired with its good file.
- A case with `json_absent` under the `absent-values` rule (docs/cli.md's list
  and `tests/decision-claims.json`), and a test that fails on the null.
- A CHANGELOG line: the JSON result changes; no verdict does.
- `details.crl` is the other `absent-values` member no case reaches
  (`a_crl_index_with_no_report_leaves_crl_out` keeps it); add a case for it only
  if one is cheap.
