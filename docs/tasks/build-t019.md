# BUILD-T019 build: Run `make pkits` in CI

Task detail for **BUILD-T019** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. The job is described in [pkits.md](../pkits.md#a-ci-job),
"A CI job".

It needs no answer from the owner while it does nothing that
[AGENTS.md](../../AGENTS.md#ask-the-owner-first), "Ask the owner first", lists: `limbo.yml` is such a
job, with read permission and actions at their pinned commits.

## What says that PKITS is not in CI

Each goes stale with the job (cold-start audit of PR #404):

- [pkits.md](../pkits.md), its opening and "A CI job";
- [testing.md](../testing.md#development-cycle): the paragraph on
  `make limbo` and `make pkits`, the one on the `x509-limbo` workflow under
  [CI](../testing.md#ci), and [NIST PKITS harness](../testing.md#nist-pkits-harness);
- [security-review.md](../security-review.md), the row of the harness and
  "No full conformance gate";
- the comment over `pkits` in the `Makefile`;
- [doc-t049.md](doc-t049.md), "The triage lists".

## To settle

- Run `make pkits` on main first: if it fails there, that is fixed before the
  job is added.
- Whether a repository test pins the new workflow. `tests/repository/ci.rs` and
  `tests/repository/fuzz_workflow.rs` pin parts of `ci.yml` and `fuzz.yml`; no
  test names `limbo.yml`.
