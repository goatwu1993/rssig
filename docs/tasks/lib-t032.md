# LIB-T032 test: Guard what rssig's path builder and CRL reader may name outside `trust/`

Task detail for **LIB-T032** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Raised by the owner on 2026-12-15 in the Claude
conversation, after the 0.3.0 release (PR #259), as a question whether the
path builder is worth a package of its own; the answer then was "not yet".
[LIB-T033](lib-t033.md) and [LIB-T034](lib-t034.md) follow from the evidence
below, which both cite.

## What the code shows (engine at `main` f2cab79)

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
| `crate::oid` | `exact_oid` | a path error names an OID from its octets |
| `crate::universal_string` | `crl_der` | the CRL reader re-encodes the CRL and its stand-in copy |

Beyond the engine's own modules, `error.rs` writes its reports with
`serde_json::json!` and `anyhow` (`signer_error`; `mod.rs` names `anyhow::Result` too), and the seam itself
(`trust/path.rs`) names `anyhow::Result` in `PathBuilder`'s signatures,
`DecodedCertificate` (a `trust.rs` type), `VerificationError` and `Budget`.
`PathBuilder` is crate-internal today; AGENTS.md keeps `anyhow` out of a
public API, so a package could not expose it as it is.

Inside `trust/`, the pieces that make it hard to lift out are these:

- `trust.rs` is 7,554 lines: `TrustStore`, the path evaluation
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

## What to do

Add a test, in the style of `no_production_module_names_webpki`, that lists the
`crate::` paths `rssig_path/` and `rssig_crl.rs` may name outside `trust/` (the
table above) and every external crate their non-test code and `path.rs` name
(`serde_json`, `anyhow`, `rustls_pki_types`, `x509_cert`, `alloc` and the rest
the test finds), and fails on a new one, so the dependency cannot grow unseen.
The test-only differentials' reach into the builder (`readings`, `Prediction`,
`purpose_text`, `algorithm_oid`, `required_eku_message`, `rssig_crl::reading`)
is listed in it as allowed, behind their test-only `cfg`s. The test changes no
code and no verdict.
