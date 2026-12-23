# BUILD-T043 build: Fuzz main once a night instead of on every push

Task detail for **BUILD-T043** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

- **Owner decision**, 2026-12-23, in the Claude conversation: "One nightly
  run". It was not the recommended option. Its text: "Nothing rssig accepts or
  rejects changes. No fuzz run per push; one each night; PRs as today. Pro:
  pushes no longer cut runs off. Con: a crash on main shows a day or more late
  (GitHub has started scheduled runs hours late), not tied to one commit." The
  answer is the approval a CI change needs
  ([release.md](../release.md#proposed-ci-jobs)).
- **Why.** `.github/workflows/fuzz.yml` runs on every push to main in one
  concurrency group with `cancel-in-progress: true`, so a newer push cancels
  the run before it, and the steps that minimize and save the corpus, which
  come last, never run.
- **The work.** Drop the push trigger. Add a nightly schedule, 60 seconds a
  target as a push has now. Pull requests stay as they are: they read the
  corpus and never save it.
- **The weekly long run stays** (900 seconds a target), in a concurrency group
  of its own, so that neither it nor the nightly run cancels the other. Tell
  the two schedules apart by `github.event.schedule`: `FUZZ_SECONDS` takes any
  scheduled run for the weekly one today.
- **The corpus** is saved by the nightly, the weekly and a manual run. Two
  that overlap each save under their own run ID, and the next run restores the
  newer only: keep their hours apart.
- **The texts**: the trigger table and the paragraphs under it in
  [fuzzing.md](../fuzzing.md#continuous-integration), the comments of
  `fuzz.yml`, and the fuzz row of [security-review.md](../security-review.md),
  which says the targets run on "every push to `main` and weekly".
