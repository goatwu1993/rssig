# BUILD-T050 docs: Check that a task adding a parser or a public parse or verify entry point adds its fuzz target

Task detail for **BUILD-T050** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

- **Owner decision (PR #388), 2026-12-23,** in the Claude conversation: "keep the
  word. make sure task add fuzz target. and also make sure a agent do not run it
  unnecessary". The second sentence is this task. The rest is done: the first
  and the third are in [harness-history.md](../harness-history.md), version 8.
- **What holds today.** AGENTS.md, "Fuzzing", asks for a target in the same change
  as a new parser or public parse or verify entry point, and
  [fuzzing.md](../fuzzing.md#maintenance) says it again. These
  checks read `fuzz/targets.txt`:
  - `fuzz/check.sh`, in `make lint`: the file, `fuzz/fuzz_targets/` and the
    `[[bin]]` entries name the same targets;
  - `tests/repository/fuzz_seed_exclude.rs`: the seeds each target gets against
    the input limit;
  - `engine/tests/chain_harness.rs`, `engine/tests/retrieval_harness.rs` and
    `engine/src/tests/tsa_name_seeds.rs`: the seeds of `verify_chain`,
    `verify_retrieval` and `match_tsa_name`.
- **The gap.** Each compares the targets with one another or with their seeds.
  None compares them with the engine's entry points, so a new one without a
  target passes every check. No scheduled run shows it either: it fuzzes only
  the targets listed.
- **What it may change.** To a skill it only adds a check, which is skill upkeep
  (docs/glossary.md) and is not asked first.

## Open points

Candidates for the task's session to weigh, none of them decided:

- a question in the task scope (`.claude/skills/take-task/scope.md`): a task that
  adds such an entry point names its target under `changes`;
- a line in the `review-loop` skill, "Before round 1": the reviewer is told to
  look for the target;
- a repository test that compares the engine's public parse and verify entry
  points with the "Entry points" column of the table in
  [fuzzing.md](../fuzzing.md#targets). The column is prose today, and a parser
  that is not public would stay unseen.
