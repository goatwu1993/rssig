# BUILD-T053 build: Keep two sessions' builds out of one target directory

Task detail for **BUILD-T053** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by DOC-T043 (PR #383).

## The failure

The coordinating session reported on 2026-12-23 that two agents each ran
`make quick` with `CARGO_TARGET_DIR` naming the same directory, and that one
got a stale result: the tests of the other's branch.

It reproduces with cargo 1.97.0 and two copies of one small package, `a` and
`b`, whose tests differ:

1. write `b`, then, a little later, `a`;
2. run `cargo test` in `a`, then in `b`, both with one `CARGO_TARGET_DIR`.

The second run compiles nothing and runs `a`'s tests.

## What is missing

No skill or document says where a session's build goes, and nothing fails when
two share a directory. A session in its own worktree with no
`CARGO_TARGET_DIR` builds under that worktree's `target/`.

The failure was met in `make quick`, so the make targets a session is told to
run are inside the task. A bare `cargo test` is inside only if the means chosen
reaches it without a build script, which every build of the published crates
would run too.

The `review-loop` skill, "Each review", has one case: a reviewer's scratch copy
of the tree builds in a target directory of its own. This task is what keeps any
two checkouts from sharing one.

[BUILD-T022](build-t022.md) holds a narrower case, two runs of
`make package-check` sharing the private Cargo home of one target directory.
