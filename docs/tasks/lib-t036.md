# LIB-T036 refactor: Split `engine/src/trust.rs` into modules, each with its tests

Task detail for **LIB-T036** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

The owner asked for it on 2026-12-23: "do the trustrs split only for now."
LIB-T033 listed the split among what it judges; it no longer does.

`engine/src/trust.rs` is the engine's largest file, and most of it is test
modules, which follow the production code. A pull request that changes path
building, revocation or a CRL rule often adds its tests there, so two open pull
requests often change the same file and the second to rebase resolves a
conflict by hand.

## What the task does

- Moves production code into modules under `engine/src/trust/`, beside the
  ones already there, the path callback and revocation each into a module
  of their own, and each test module into the module whose code it tests.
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
