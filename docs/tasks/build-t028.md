# BUILD-T028 build: Check the documentation of `cfg(test)` modules with `-D warnings`

Record of **BUILD-T028**, finished in PR #362: its scope and why the check is
built as it is.

## Task scope

```yaml
outcome: >-
  `make lint-doc`, and so `make lint`, fails on a rustdoc warning in the docs
  of test code (unit and integration tests of both packages, under every
  feature set it documents), which it did not read before; the run over a
  library's unit tests reads its `#[doc(hidden)]` items too.
changelog: none
changes:
  - "`scripts/lint-doc-tests.sh` (new): copies the tree under `CARGO_TARGET_DIR`, or `target`, in the copy makes each `#[test]` that is first on its line, after indentation, a `#[cfg(test)]` and takes off each such `#[doc(hidden)]`, and runs `cargo check --all-targets` there with the wrapper, once with every feature and once for each reduced set the Makefile gives it"
  - "`scripts/rustdoc-test-wrapper.sh` (new): Cargo's workspace rustc wrapper; for the build of a test target it fails one that reads a source outside the copy and first runs rustdoc on the same arguments with `--cfg test`, private items and warnings denied"
  - "`Makefile`, `lint-doc`: runs the first script with the reduced sets it already reads, and says so in its comment and help line"
  - "`tests/repository/lint_doc.rs` (new): runs the script on a small workspace, and holds the manifests to no rustdoc lint table; `tests/repository.rs`: the module"
  - "`tests/repository/cycle.rs`, `lint_checks_the_documentation_without_warnings`: the calls the script adds, and that its failure fails the target"
  - "`docs/testing.md`: what the check reads and what rustdoc does not, the sentence that names BUILD-T028 as open, and, under \"Repository checks\", the new module's row and the \"Development commands\" row"
  - "`engine/src/tests/certificate_oids.rs`, `engine/src/tests/crl_applicability.rs` and `engine/src/trust/crosscheck/tests.rs`: the doc comments rustdoc reports"
  - "`TODO.md`: the BUILD-T028 entry leaves, and BUILD-T041 and BUILD-T042 enter, each with its line in `milestones/0.4.0.txt`"
must_not_change:
  - "any line of `engine/src` or `src` but the doc comments above and any a hidden product item's docs need, and so any verdict, JSON or exit code of rssig"
  - "`make lint-doc` changes no tracked file: the copy and its build are under the target directory"
  - "what the `cargo doc` runs of `lint-doc` pass or fail"
  - "the CI workflows: the lint job runs the check through `make lint`"
entries_read: []
entries_changed: []
cases: []
done_when:
  - "`make lint-doc` passes on the head and fails with a broken link added to the doc of a `#[test]` function in either package"
  - "the new module's test, whose broken links are on indented `#[test]` functions among others, fails when the script leaves `#[test]` in place or the wrapper does not run rustdoc"
  - "`cargo test --locked`, `cargo fmt --check` and Clippy pass"
ask_first: none
depends_on: []
touches: [BUILD-T022, BUILD-T024]
review: "sonnet: two scripts, the Makefile, tests and comments; no product code, case, fixture or entry"
milestone: 0.4.0
checked_against: 391d87c 2026-12-23
```

## Why a copy and a wrapper

`cargo doc` documents no test target, and on the stable toolchain the pieces
that come close each miss something:

- `cargo rustdoc --lib -- --cfg test` links no dev-dependency, so the test
  modules do not resolve.
- rustdoc with `--cfg test` drops every `#[test]` function, as any build
  without the test harness does, and rustdoc has no flag that keeps them. Many
  doc comments in test code are on such functions.

Cargo hands a workspace rustc wrapper the arguments of each test target's
build, dev-dependencies linked, so the wrapper runs rustdoc on them. In a
copy the attribute is `#[cfg(test)]`, which keeps the function in a test
build and leaves it out of any other; `cargo fmt --check` keeps each
attribute first on its line outside a macro (BUILD-T041).

`#[doc(hidden)]` comes off the copy too: rustdoc reads no doc of a function
marked so, nor of some other items, with private items documented or not. The
run over a library's unit tests therefore also reads its hidden product items.
