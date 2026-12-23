# BUILD-T049 build: Build the fuzz targets on a pull request that changes `fuzz/`, `engine/` or `src/`

Task detail for **BUILD-T049** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

- **Why.** No pull request is fuzzed (BUILD-T048). `make lint`, in CI's Lint job,
  still runs Clippy on the fuzz crate for every pull request, so a target that no
  longer type-checks fails there. A break that only `cargo fuzz` shows, on
  nightly, with the sanitizer or at the link, appears in a run on main: the
  target is not fuzzed, and the run fails and saves no corpus (BUILD-T047).
- **The work.** One job, for a pull request that changes `fuzz/`, `engine/` or
  `src/` (the `check_url` target compiles `rssig::crl::check_public_http_url`),
  that installs nightly and cargo-fuzz as `fuzz.yml` does and builds every target
  (`cargo fuzz build`) without running one. It needs no secret and only
  `contents: read`. It is a CI change, so the owner decides it
  ([release.md](../release.md#proposed-ci-jobs)).
- **What it costs.** Most pull requests change `engine/`, so most would start it.

## The build's time on a runner

Eight of the pull-request fuzz runs that passed on 2026-12-23, on
`ubuntu-latest` and with no build cache. `gh api
repos/<owner>/<name>/actions/runs/<run>/jobs --jq '.jobs[0].id'` gives the job of
a run, and `gh api repos/<owner>/<name>/actions/jobs/<job>/logs` its log, which
stamps each line. A target's build lasts from its line `== <target> (60s)` to
libFuzzer's first, `INFO: Running with entropic power schedule`.

| Part | Seconds |
| --- | --- |
| Checkout, nightly, cargo-fuzz, corpus cache and seeds, before the first target | 20 to 23 |
| The first target, with the engine and every dependency | 73 to 112 |
| The other targets together | 10 to 15 |

The run IDs: 51382662728, 51382738200, 51382819167, 51382870088, 51383225725,
51385745096, 51386421798 and 51387183076.
