# LIB-T036 refactor: Split `engine/src/trust.rs` into modules, each with its tests

Record of **LIB-T036**, finished in PR #372.

The owner asked for it on 2026-12-23: "do the trustrs split only for now."
LIB-T033 listed the split among what it judges; it no longer does.

`engine/src/trust.rs` was the engine's largest file, and most of it was test
modules, which followed the production code. A pull request that changes path
building, revocation or a CRL rule often added its tests there, so two open pull
requests often changed the same file and the second to rebase resolved a
conflict by hand.

## Task scope

```yaml
outcome: >-
  `engine/src/trust.rs`, which held them all, holds the trust store and the
  search; the path callback, revocation, a loaded CRL, the signer's
  requirements, extension defects and the issuer's key are modules under
  `engine/src/trust/`, and each test module that was in it is, whole, in the
  module most of it tests.
changelog: none
changes:
  - "`engine/src/trust.rs`: keeps `TrustStore`, `ChainRequest`, the notes of refused CRL bodies (`note_body_in`), the search limits and the two EKU constants, `Builder`, the validity helpers (`not_before`, `not_after`, `issued_after`), `no_trust_anchors`, the test build's readings (`time_compared` and the two after it), the re-exports and the empty `webpki` module; the rest moves out"
  - "`engine/src/trust/path_check.rs` (new): the path callback (`PathState`, `PathEvaluator`), `path_error`, the path-check failures and the signature cache"
  - "`engine/src/trust/revocation.rs` (new): `evaluate_crls`, what it keeps of the evidence, and the ranks of an unusable CRL"
  - "`engine/src/trust/loaded_crl.rs` (new): `LoadedCrl`, its scope and entries, and what one says of a certificate"
  - "`engine/src/trust/signer.rs` (new): `SignerRequirements`, `SigningTime`, `fails_before_any_path`, `signer_eku_failure`"
  - "`engine/src/trust/extensions.rs` (new): `ExtensionDefect`, the extension defects and the extKeyUsage helpers"
  - "`engine/src/trust/issuer_key.rs` (new): `IssuerKey`, `CertificateName`, `RootCrlSign`, `IssuerIdentity`"
  - "`engine/src/trust/counts.rs` (new): the test build's counters"
  - "`engine/src/trust/tests.rs` (new) and `engine/src/trust/tests/` (new): `boundary_tests`, `signer_without_roots`"
  - "`engine/src/trust/cache/tests.rs` (new), `engine/src/trust/extensions/tests.rs` (new), `engine/src/trust/listed_points/tests.rs` (new), `engine/src/trust/revocation/tests.rs` (new): the modules `trust_inputs_read_once`, `malformed_extensions`, `certificate_points_read_once`, `revocation_reporting`"
  - "`engine/src/trust/loaded_crl/tests.rs` (new), `engine/src/trust/path_check/tests.rs` (new) and the directories beside them: the other test modules, under their own names"
  - "`engine/src/trust/tests/boundary_tests.rs` (new): the list of child modules, the files that may name webpki, and the paths it reads follow the move; `production_builds_paths_with_rssigs_builder` reads the new modules too"
  - "`engine/src/tests/certificate_oids.rs`: its three source scans take a file under a `tests/` directory for a test file, as `engine/Cargo.toml` does"
  - "`engine/tests/chain_harness.rs`: the file that reads `NO_SIGNER_USAGE` is `engine/src/trust/signer.rs`"
  - "`tests/repository.rs`: its check of `docs/security-review.md` finds `evaluate_crls` in `engine/src/trust/revocation.rs`"
  - "the other files under `engine/src/trust/` and `engine/src/crypto.rs`: `use` lines, paths and comments that name a moved item"
  - "`TODO.md`: this task's entry goes, and LIB-T033 no longer waits for it; `docs/tasks/lib-t033.md`: the candidate this task did goes, and `not_before` and `not_after` are said to have stayed"
  - "`docs/architecture.md`, `docs/comparison.md`, `docs/path-builder.md`, `docs/security-review.md`, `docs/cli.md`, `TODO.md`, the entries in `entries_changed` and the documents of open tasks: the file an item or a test is in"
must_not_change:
  - "any verdict, any JSON a result carries, any public name of either package"
  - "the text of a moved production item, apart from its visibility, its line breaks, the path a doc link names and its `use` lines"
  - "the tests: none removed, ignored or weakened, and the count that ran"
  - "what `boundary_tests`, the source scans and `engine/tests/chain_harness.rs` guard"
  - "the rule of any decision entry; only file paths in their text change"
entries_read: []
entries_changed: [ALG-002, ALG-006, CRL-008, CRL-010, CRL-016, CRL-028, CRL-031, CRL-032, CRL-042, CRL-052, CRL-057, CRL-058, CRL-059, CRL-061, CRL-062, CRL-064, CRL-065, LIMIT-001, PATH-006, PATH-025, PATH-028, PATH-029, PATH-031, PATH-032, PATH-035, PATH-037, PATH-038, TIME-005, TIME-013, TIME-015, TIME-017]
cases: []
done_when:
  - "`cargo test --locked` passes, with as many tests passed and as many ignored as on main"
  - "`cargo test --locked -- --list` on main and on the branch gives the same list once each name is cut to its last `::` segment"
  - "`make verdict-report` shows no move"
  - "`make lint` and `make package-check` pass"
  - "`grep -nE '^mod [a-z_]+ [{]' engine/src/trust.rs` prints only the empty `mod webpki {}`"
ask_first: none
depends_on: []
touches: [LIB-T033, CRL-T007, CRL-T010, CRL-T028, CRL-T128, CRL-T130, LIMIT-T053, LIMIT-T054, ALG-T009, PATH-T019, TIME-T013, TIME-T015]
review: "opus: production code under `engine/src` moves"
milestone: 0.4.0
checked_against: 1df2178 2026-12-23
```

## What the task does

- Moves production code into modules under `engine/src/trust/`, beside the
  ones already there, the path callback and revocation each into a module
  of their own, and each test module into the module whose code it tests.
- Divides no test module and moves no test on its own; an inline test module
  that another file under `engine/src/trust/` already had stays there.
- Changes no behavior: no verdict, result JSON or public name changes, and
  no test is removed or weakened. The verdict report shows no move, and the
  count of tests that ran is the same before and after.
- A test that reads a source file or names a file or module path changes
  only to follow the move, as do the documents that name `trust.rs`. Such
  tests exist: one keeps a list of `trust`'s child modules
  (`no_child_module_reexports_webpki`), several read `trust.rs` with
  `include_str!`, some hold a test's path as a string, and
  `engine/tests/chain_harness.rs` names the files that read
  `NO_SIGNER_USAGE`.
- No task has to merge before it. Every open
  pull request that touches the file conflicts with it, so its description
  lists them (the pr-maintenance skill's commands), and each rebases after
  this one merges, moving its change to where the code went.
