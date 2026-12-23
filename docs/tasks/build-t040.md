# BUILD-T040 build: Run the macOS tests daily instead of on every push, and correct the texts

Task detail for **BUILD-T040** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

- **Owner decision**, 2026-12-23, in the Claude conversation: "Daily macOS run
  (Recommended)": "Nothing rssig accepts or rejects changes. No macOS job per
  push; run daily (today weekly) and by hand before releases; correct the
  texts. Pro: far less false red. Con: far fewer macOS runs; a break shows a
  day or more later." The answer is the approval a CI change needs
  ([release.md](../release.md#proposed-ci-jobs)).
- **Why.** GitHub cancels `Verify (macos-latest)` when no macOS runner takes
  the job, and nothing runs it again for that commit.
- **The workflow** (`.github/workflows/ci.yml`): the `verify` matrix has
  `macos-latest` on a schedule and on demand, not on a push. The schedule is
  daily. Decide whether the other jobs run on it too.
- **The texts that say otherwise**: the comments over `schedule`, over
  `concurrency` and in the matrix of `ci.yml`; README.md ("on macOS for every
  commit on main"); [testing.md](../testing.md#ci); and in release.md the macOS
  rows of [Targets](../release.md#targets) and [Supported
  toolchain](../release.md#supported-toolchain), which says the `verify` jobs
  run "on main, weekly and on demand, on macOS".
- **A text to check, not to change unless it turns false**: the
  `pr-maintenance` skill's "Merge" excuses a `Verify (macos-latest)` job
  cancelled for want of a runner when main's checks are read after a merge. A
  push then has no such job, but a daily or by-hand run of that commit may.
- **"A run on main always finishes" is false too.** `cancel-in-progress` is
  false on main, but GitHub keeps one waiting run in a concurrency group and
  a newer push replaces it. A daily run can be cancelled for want of a runner
  as well: say what a cancelled one means.
- **The release checklist** ([release.md](../release.md#release-checklist))
  needs a line: run the workflow by hand on the release commit and see the
  macOS job pass.
