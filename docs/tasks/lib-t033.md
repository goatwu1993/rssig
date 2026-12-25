# LIB-T033 refactor: Decide what to narrow in the path builder's and CRL reader's dependencies on the rest of the engine

Task detail for **LIB-T033** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. It follows LIB-T032, whose lists it uses (`UNITS` and
`DIFFERENTIAL_REACH` in `engine/src/trust/tests/boundary_tests.rs`), and is the
agent's decision under the pre-1.0 flow (AGENTS.md, "Ask the owner first"),
told to the owner when its PR merges.

This task does no refactor itself. For each candidate below it opens a task in
TODO.md (a refactor with no verdict and no JSON change, checked by
`make verdict-report` showing 0 moves and by the existing cases) or records,
in a decision entry where the rule it protects lives, why the dependency
stays. A candidate with neither is unfinished.

- A small budget interface instead of `Budget` (LIMIT-T015 charges the builder's work there).
- The path reports of `error.rs` turned into `VerificationError` outside the
  builder, so it names no `serde_json` or `anyhow`.
- `PathBuilder`'s signatures (`trust/path.rs`, crate-internal today) without
  `anyhow::Result`, and the `DecodedCertificate` its rejection types carry:
  a package would make the trait public, and [architecture.md](../architecture.md#constraints) keeps `anyhow` out of a
  public API.
- `not_before` and `not_after` moved out of `trust.rs` next to the certificate
  reading that needs them; LIB-T036 left them in `trust.rs`, which its modules share.
- Every other name the units take from `trust` by `super::` (`trust_names` of
  `UNITS` in `boundary_tests`, LIB-T032): `ExtensionDefect` and `policy` in
  `path.rs`, `crl_reading` and `rssig_path` in the reader, `path` in the builder.
- The differentials' reach into the builder reduced to one test-only module.
- One DER reader for the engine (`der.rs` and `rssig_path/reader.rs`), or a
  recorded reason for two.
