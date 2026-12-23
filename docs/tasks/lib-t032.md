# LIB-T032 test: Guard what rssig's path builder and CRL reader may name outside `trust/`

Record of **LIB-T032**, finished in PR #264. Raised by the owner on
2026-12-15 in the Claude conversation, after the 0.3.0 release (PR #259), as a
question whether the path builder is worth a package of its own; the answer
then was "not yet". [LIB-T033](lib-t033.md) and [LIB-T034](lib-t034.md) follow
from the evidence below, which both cite.

## What the code showed (engine at `main` f2cab79)

rssig's path builder (`engine/src/trust/rssig_path/`: about 2,300 lines, plus
2,665 of tests) and CRL reader (`engine/src/trust/rssig_crl.rs`, 645 lines,
built on the builder's DER reader) are already behind a seam:
`trust/path.rs` defines `PathBuilder`, `PathRequest` and the accepted and
rejected path types, and `trust.rs` runs `type Builder = rssig_path::Rssig`.
Outside `trust/` the non-test code takes only:

| From | What | Why |
| --- | --- | --- |
| `crate::verify::budget` | `Budget` | the builder charges its work (LIMIT-T015) |
| `crate::crypto` | `BudgetedAlgorithm` | signature checks are charged |
| `crate::domain` | `ErrorCode`, `Stage`, `VerificationError`, `hex` | `error.rs` writes the path reports of the JSON contract (LIB-T021) |
| `crate::oid` | `exact_oid`, and since PATH-T073 `is_oid_content` | a path error names an OID from its octets; an attribute or otherName type that is no DER OID counts as an email name's (PATH-022) |
| `crate::universal_string` | `crl_der` | the CRL reader re-encodes the CRL and its stand-in copy |

Beyond the engine's own modules, `error.rs` writes its reports with
`serde_json::json!` and `anyhow` (`signer_error`; `mod.rs` names `anyhow::Result` too), and the seam itself
(`trust/path.rs`) names `anyhow::Result` in `PathBuilder`'s signatures,
`DecodedCertificate` (`trust.rs`'s import of `crate::report::DecodedCertificate`,
see "What PR #264 did"), `VerificationError` and `Budget`.
`PathBuilder` is crate-internal today; AGENTS.md keeps `anyhow` out of a
public API, so a package could not expose it as it is.

Inside `trust/`, the pieces that make it hard to lift out are these:

- `trust.rs` is 7,554 lines (at that `main`; `boundary_tests` has since added about 1,200): `TrustStore`, the path evaluation
  (`PathEvaluator`), loaded CRLs and issuer keys, revocation and their inline
  tests together; the builder reads `super::not_before` and `super::not_after`
  from it.
- Every reader item is `pub(in crate::trust)`, so the DER reader is shared by
  the builder and the CRL reader, and by nothing else; `engine/src/der.rs` is a
  second bounded DER reader (the PKCS#7 envelope, `anyhow` errors), so the
  engine has two.
- The test-only differentials (`differential.rs`, `crl_differential.rs`,
  `crosscheck.rs`, `webpki_path.rs`) reach into builder internals
  (`readings`, `Prediction`, `purpose_text`, `algorithm_oid`,
  `required_eku_message`, `rssig_crl::reading`).
- The builder must stay `no_std + alloc` (`verify-core`, built for
  `thumbv7em-none-eabi`).

So the builder is not tangled with the engine's parsers and verification; what
a separate package would have to carry or abstract is the budget, the report
types and the differentials. The monolith around it, `trust.rs`, is the bigger
coupling.

## What was asked

Add a test, in the style of `no_production_module_names_webpki`, that lists the
`crate::` paths `rssig_path/` and `rssig_crl.rs` may name outside `trust/` (the
table above) and every external crate their non-test code and `path.rs` name
(`serde_json`, `anyhow`, `rustls_pki_types`, `x509_cert`, `alloc` and the rest
the test finds), and fails on a new one, so the dependency cannot grow unseen.
The test-only differentials' reach into the builder (`readings`, `Prediction`,
`purpose_text`, `algorithm_oid`, `required_eku_message`, `rssig_crl::reading`)
is listed in it as allowed, behind their test-only `cfg`s. The test changes no
code and no verdict.

## What PR #264 did

The table above was checked against `main` f6549e3 and holds: outside `trust/`
the builder and the reader name exactly those `crate::` paths. The external
crates are `alloc`, `anyhow`, `core`, `rustls_pki_types` and `serde_json` in
`rssig_path/`; `alloc`, `der` (`::der::Result`, in the reader's non-test code)
and `x509_cert` in `rssig_crl.rs`; `alloc`, `anyhow`, `core` and `rustls_pki_types` in `path.rs`.

The `crate::` paths are not the whole of what the units take from the rest of
the engine: a child of `trust` also reaches what `trust.rs` itself imports
through `super::` (or `crate::trust::`). The evidence above named
`DecodedCertificate` as "a `trust.rs` type"; it is `trust.rs`'s import of
`crate::report::DecodedCertificate`, and `path.rs` takes two more things that
way. The names each unit takes from `trust` by `super::` (`UNITS`,
`trust_names`) are `not_after`, `not_before` and `path` for `rssig_path/`;
`crl_reading` and `rssig_path` for `rssig_crl.rs`; `DecodedCertificate`,
`ExtensionDefect` and `policy` for `path.rs`. LIB-T033 takes them with the rest
([lib-t033.md](lib-t033.md)).

Two tests in `boundary_tests` (`engine/src/trust.rs`) hold them, with no change
to code or verdict:

- `the_path_builder_and_crl_reader_name_only_what_is_listed` reads the three
  units of `UNITS` without comments, strings and any item a `cfg` limits to
  tests and the test-only features, and fails on a `crate::` path, a name taken
  from `trust` by `super::` or an external crate they name that the list does
  not, and on one the list names that they no longer do. It also refuses a
  glob import, an extern-crate item, an `include!`, an inline module, a
  `#[path]` outside tests and a `super::` that climbs past `trust`, which the
  scan could not follow, and a unit of one file that declares a module but its
  tests.
- `the_test_only_modules_reach_only_the_listed_builder_internals` lists, per
  test-only module, the builder and reader items it names (`readings`,
  `Prediction`, `purpose_text`, `algorithm_oid`, `required_eku_message`,
  `has_predicted_difference`, `webpki_reading`, and the production `PathError`,
  `Rssig`, `read`, `reading` and `verdict`), and holds that an item only they
  need is declared behind a test-only `cfg`, so a product build cannot name it.

`the_boundary_scans_read_what_they_must` pins the scans on fixed text and on
the real sources with one violation planted in each form. The listed paths
spell the full path as written, so a longer path to a listed item
(`crate::domain::Stage::Verify`) is a finding until it is listed: that is
louder than needed, not looser.
