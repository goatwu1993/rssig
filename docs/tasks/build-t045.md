# BUILD-T045 build: Show how the scheduled fuzz runs ended where a session looks, and check the first ones

Task detail for **BUILD-T045** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

- **Why.** No push to main (BUILD-T043) and no pull request (BUILD-T048) is
  fuzzed, so the only runs that start by themselves are the scheduled ones; the
  release checklist adds one by hand before a tag. GitHub notifies only the user
  who last changed a `cron` line, and the run shows on no pull request. So
  between releases a crash that a scheduled run finds can go unseen, and 0.4.0
  requires this task.
- **The signal.** `make status` can print how the newest scheduled runs ended,
  with the read access it has; the command is in
  [fuzzing.md](../fuzzing.md#continuous-integration). A GitHub issue would need
  `issues: write`, which is the owner's to grant.
- **A pass does not clear a failure.** Since BUILD-T047 a run in which a target
  fails on an input can save the corpus without it, so the next run can pass
  while the bug is still there. The signal must show a failed run until its finding is handled,
  not only how the newest run ended. A green run whose `-shrink` artifact holds a
  `crash-`, `timeout-` or `oom-` file has a finding too.
- **The first runs**, which nothing could show before the `cron` lines were on
  main. Record what each showed here:
  - the first six-hourly runs fuzz each target for 60 seconds, their step "Add a
    corpus saved meanwhile" succeeds, and each saves one cache;
  - the first weekly run fuzzes each target for 900 seconds, or 16,200 divided
    by the number of targets if less. A weekly run of 60 seconds means that
    `github.event.schedule` is not the `cron` line `FUZZ_SECONDS` names;
  - a six-hourly run and the weekly run that overlap both finish, and in the one
    that ends later the log of "Add a corpus saved meanwhile" names the other's
    key, `fuzz-corpus-`, its run ID and its attempt, as restored. The step succeeds too when
    it finds only the save the run started from, as in every run so far;
  - a six-hourly run that arrives while another runs waits for it;
  - how many of the four runs due each day GitHub starts, and how late.
  - the first run after BUILD-T047 in which a target fails on an input is red, uploads
    `fuzz-artifacts-1` and `fuzz-artifacts-1-shrink`, and saves one cache.
