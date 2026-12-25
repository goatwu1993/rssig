# BUILD-T057 build: Measure the build cache from runs on main and after, and tell the owner the result

Task detail for **BUILD-T057** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by BUILD-T052 (PR #403): a cache is saved only
from main.

## What is known

- The owner chose "Split Lint, add cache" (2026-12-24) by this estimate: "if it loads
  in 10 seconds: about 5.4 minutes, and 7 fewer runner-minutes a push". Without a
  cache a push took 8.0 and 10.7 minutes, against 9.0 before, and about 2
  runner-minutes more
  ([the runs](../testing.md#job-times-without-a-cache)). Looking for a cache and
  finding none took a job 2 seconds at most in the same runs.
- The owner was told these estimates of the options not chosen, on 2026-12-24, and
  neither was measured: the split alone, "9.7 to about 7.7 minutes"; the cache alone,
  "about 7.3 minutes".
- **Not observed**: a real save or hit, its load time, GitHub's own sizes, and that
  the fuzz corpus survives the saves.
- One set of the first seven caches is about 1.8 GB by zstd (session, 2026-12-24, Cargo
  1.100.1): `lint` 596 MB, `library-features` 277, `lint-sets` 267, `package` 238,
  `verify` 148 (before #465's release build), `coverage` 148, `verification-features` 128. Each job's
  commands, and both sides of the verdict report on the copy of `verify`, compiled no
  registry package again from it.
- The passes of the two lint jobs without a cache, in seconds, runs 51503520380 and
  51509190918. `lint`: `fuzz-lint` 27, 20; `limbo-lint` 31, 26; `pkits-lint` 30, 26;
  `lint-workspace` 50, 42; `lint-decoders` 139, 116; Clippy for macOS 31, 28.
  `lint-sets`: `lint-release` 75, 61; `lint-features` 94, 71; `lint-doc` 172, 126.

## What to measure

From finished runs after BUILD-T052's merge, by run ID, none started by hand:

- **The first run on main that saved each cache**: the size of each build folder
  and the compressed size, from the step "Save the build cache" of each job.
- **A hit**: how long the step "Restore the build cache" takes in each job and in
  the verdict report, and that no `Compiling` or `Checking` line of the job names
  a package other than the repository's (`msrv` aside).
- **From a push to the end of its last check**, `msrv` aside, for pushes to pull requests whose
  jobs all had a hit, beside the owner's "about 5.4 minutes", and the
  runner-minutes of such a push beside "7 fewer runner-minutes a push".
- **How often a push misses**: a commit on main that changes an input
  (`scripts/build-cache.sh`, `inputs`) makes a new set of caches, and the pull
  requests that start before its run has saved them miss.
- **Whether the caches fit** in the 10 GB GitHub keeps
  ([testing](../testing.md#the-build-cache)): the size of one set, and whether
  the step "Restore the accumulated corpus" of `fuzz.yml` still finds the corpus.
  An evicted corpus is lost: the next run starts from the committed seeds.
- **Whether the corpus outlives the saves**, which is reasoned and not observed
  ([why](../testing.md#the-build-cache)). After the first save on
  main, and again once the caches have passed 10 GB: the step "Restore the fuzz
  corpus, so that GitHub does not evict it" names the cache it restored, the
  list of caches (`gh api repos/<owner>/<name>/actions/caches`, or the page
  "Caches" under "Actions", since a session's proxy may refuse the first) still
  holds it with that time as its last use, and the next fuzz run restores it.
- **Whether the two lint jobs are balanced** on a hit, from the times of their
  steps. A pass may move between them ([testing](../testing.md#ci)).

## What to do with it

Tell the owner the figures beside the estimate, also when they are worse. If the
cache saves little or evicts the corpus, ask what should change, with leaving the
cache out among the options (the `owner-question` skill).
