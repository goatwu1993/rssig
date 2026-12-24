# BUILD-T055 build: Upload the crashing inputs of a fuzz run that is cancelled or times out

Task detail for **BUILD-T055** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found while [BUILD-T047](build-t047.md)'s question was
prepared.

- **Today.** The step "Upload crashing inputs" of
  [fuzz.yml](../../.github/workflows/fuzz.yml) runs `if: failure()`. A run that
  is cancelled, by hand or at the job's timeout, is no failure, so what its
  targets had found by then is not uploaded.
- **Reported, not verified.** Runs 48481491826, 48496722836 and 48500198529, under
  the earlier cancelling of a run by a newer one, each had a timeout finding and
  no artifact.
- **Not verified either.** Whether a step can still upload once the job has
  reached its timeout.
- **The agent's to decide**: it uploads more, with an action the workflow has
  ([AGENTS.md](../../AGENTS.md#pre-10-flow), items 1 and 2).
- **The test.** `tests/repository/fuzz_workflow.rs` pins the step's
  `if: failure()`, so it changes with it. BUILD-T047 edits the same job and
  test.
- **The proof is open.** That test shows no upload, no pull request runs
  `fuzz.yml`, and a session starts it by hand for none; a
  run on `main` that a task needs is named in its scope
  ([fuzzing.md](../fuzzing.md#continuous-integration)). A run that found nothing uploads nothing (`if-no-files-found: ignore`),
  so cancelling one shows nothing unless `fuzz/artifacts/` holds a file.
