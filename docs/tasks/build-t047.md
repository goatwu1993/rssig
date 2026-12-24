# BUILD-T047 build: Save what the other fuzz targets found when one fails

Task detail for **BUILD-T047** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## Owner decision

2026-12-24, in the coordinating session's selection prompt; the question was
checked before it was shown:

> When one of the 23 fuzz test programs fails, the run saves none of the new test inputs any of them found. In December, 9 failed runs on main saved nothing. A usual passing run grows the saved set by about 90 to 240. Crash files are still uploaded. What should a failed run do?

The owner chose "Shrink and save (Recommended)":

> Shrink the set as a passing run does, which drops inputs that crash or hang, then save. Pro: other programs' finds are kept; the set stays small; only the workflow, its test and docs change. Con: a failed run takes about 6 minutes longer.

This answers the CI change the task needs
([release.md](../release.md#proposed-ci-jobs)): the workflow is changed as the
chosen words say, and no other change to CI is approved by it.

## Notes for whoever builds it

From the check of the question, read and not run:

- The step "Add a corpus saved meanwhile" of
  [fuzz.yml](../../.github/workflows/fuzz.yml) must also run after a failure.
- A target that no longer builds still stops `make fuzz-cmin`, so the save step's
  condition decides whether anything is saved then.

The input that failed must not enter the saved set, or stop `make fuzz-cmin`. The
chosen option says that shrinking drops inputs that crash or hang. As the
question's checker reported:

- **Run:** the lockfile's libfuzzer-sys 0.4.13, built with clang without the
  sanitizer, merged one crashing, one hanging and two good inputs: exit 0, only
  the two good ones kept.
- **Read:** the source of `cargo fuzz cmin` in cargo-fuzz 0.13.2 replaces the
  corpus only if the merge succeeds.
- **Not run:** `cargo fuzz cmin` itself, an AddressSanitizer build, or
  `make fuzz-cmin` after a failed target.

The builder shows what was not run before relying on the chosen option's words.
