# BUILD-T046 test: Confirm that RDP-T007 cured the RDP input `verify_trusted` timed out on in CI's fuzz runs

Record of **BUILD-T046**, finished in PR #387.

## Task scope

```yaml
outcome: >-
  RDP-T007 is shown to have cured the `verify_trusted` timeout on the input itself, the seed
  `limit-rdp-report-certificates-31.rdp`; building the certificate reports once is what holds its time down.
changelog: none
changes:
  - "`docs/tasks/build-t046.md`: the input, the figures and the commands that give them, under a record's header"
  - "`TODO.md`: this entry leaves"
  - "`docs/fuzzing.md`, \"Handling a finding\": the time a single-file run prints may cover two executions unless `-detect_leaks=0`"
  - "only if a change of RDP-T007 that must be held has no test: a test under `engine/src` that fails without it"
  - "only if RDP-T007 is not the cure: the fix, its fixture, its case in `tests/cases.json` and its named test, as `docs/fuzzing.md`, \"Handling a finding\", says"
must_not_change:
  - "any product code, test, fixture, case or decision entry, other than what the two conditional lines of `changes` name"
  - "`tests/fixtures/limit-rdp-report-certificates-31.rdp` stays a seed of `verify_trusted`, outside `fuzz/seed-exclude.txt`"
entries_read: [LIMIT-003]
entries_changed: []
cases: []
done_when:
  - "the input is shown to be `tests/fixtures/limit-rdp-report-certificates-31.rdp` by the SHA-1 in the crash file's name"
  - "the cure: CI's last failing run, at `fe13b8f`, times out on the input; CI's passing fuzz runs of main from `21344b4` on print no `Slowest unit:` line, which libFuzzer prints for a surviving input of 10 s or more; and on one host `21344b4` takes at most three quarters of `fe13b8f`'s time, by the median of the ratios of runs taken by turns"
  - "each of RDP-T007's two changes (reports built once, `hex` from a table) is undone alone at `21344b4`: one without which the run takes more than five quarters of `21344b4`'s time, by the same median, has a test on main that fails when main undoes it"
  - "`rdp_signers_share_one_report_of_each_certificate` fails when each signer builds its own reports"
  - "if RDP-T007 is not the cure, `docs/fuzzing.md`, \"Handling a finding\", is followed"
  - "a fresh subagent produces each figure again with the record's commands and judges it and its bound (`docs/testing.md`, \"Measured figures\"); its judgement is in the description"
  - "the tests of what changed pass, and CI's checks of the head are green"
ask_first: none
depends_on: []
touches: []
review: "sonnet: documents only; decided again if a conditional line of `changes` applies"
risk: "low: documents only; either conditional line of `changes` makes it high"
milestone: 0.4.0
checked_against: 2465736 2026-12-23
```

- **The finding.** From 2026-12-16 to 2026-12-22 six fuzz runs on main failed in
  `verify_trusted`, each on the same input, which took 10 to 15 seconds against
  a limit of 10. It is an RDP file of the corpus the target starts with, not a
  mutation. The weekly run of 2026-12-21 (run 50781054826, job 156707254486, at
  commit `0153a57`) is one; the last is run 50981980041, at `fe13b8f`.
- **What it cost.** A failed run saves no corpus, so all six restored the save of
  run 49725771011, of 2026-12-16, and lost what they had found. An input like it
  would stop every scheduled run from saving in the same way (BUILD-T047).

## Result

RDP-T007 cured it. The input is
`tests/fixtures/limit-rdp-report-certificates-31.rdp`: its SHA-1,
`79cf98f31b51dc458f91414946b38557dd69c9cf`, is the one in the crash file's name,
`timeout-79cf98f31b51dc458f91414946b38557dd69c9cf`.

- **In CI**, where the limit applies. The six failing runs time out on the input.
  libFuzzer prints `Slowest unit:` for a surviving input of 10 s or more; the 13
  passing fuzz runs of main from 50999323265 (`21344b4`) to 51381451959
  (`e9c6021`) print none.

While GitHub keeps the logs, this prints for each of those runs of main, the
cancelled ones aside, the timed-out input or the `Slowest unit` of its log:

```sh
repo=<owner>/<name>
for page in 1 2 3; do
  gh api "repos/$repo/actions/workflows/fuzz.yml/runs?branch=main&per_page=100&page=$page" \
    --jq '.workflow_runs[] | select(.id >= 49742583980 and .id <= 51381451959
      and .conclusion != "cancelled") | "\(.id) \(.head_sha[0:7]) \(.conclusion)"'
done | while read -r run commit conclusion; do
  job=$(gh api "repos/$repo/actions/runs/$run/jobs" --jq '.jobs[0].id')
  echo "$run $commit $conclusion $(gh api "repos/$repo/actions/jobs/$job/logs" |
    grep -oE 'Slowest unit|timeout-[0-9a-f]{40}' | sort -u | tr '\n' ' ')"
done
```
- **One build against another**, on one 4-core x86-64 virtual machine, rustc
  nightly of 2026-12-22, cargo-fuzz 0.13.2. Seconds there differ by a factor of
  two between batches, so only runs taken by turns are compared: the median
  (least and most) of 15 rounds' ratios of one execution's time.

| Build | Against | Ratio |
| --- | --- | --- |
| `21344b4`, RDP-T007 | `fe13b8f`, the last failing run | 0.53 (0.39 to 0.74) |
| `2465736`, main | `fe13b8f` | 0.44 (0.25 to 0.57) |
| `21344b4`, each signer building its own reports | `21344b4` | 1.55 (0.92 to 2.01) |
| `21344b4`, `hex` by `format!` | `21344b4` | 1.09 (0.59 to 1.40) |

With `fe13b8f/` and `21344b4/` as checkouts of those commits, this prints each
round's two times; a ratio is the one over the other, and each other row is the
same loop with its two checkouts:

```sh
for round in $(seq 15); do
  for commit in fe13b8f 21344b4; do
    (cd "$commit" && cargo +nightly fuzz run verify_trusted \
      tests/fixtures/limit-rdp-report-certificates-31.rdp \
      -- -detect_leaks=0 -timeout=120 2>&1 | grep '^Executed')
  done
done
```

Each variant is a checkout of `21344b4` with one file as at its parent:
`git checkout 5cd024b -- engine/src/rdp.rs` (each signer builds its own
reports) or `git checkout 5cd024b -- engine/src/domain.rs` (`hex`).

- **What holds it.** `rdp_signers_share_one_report_of_each_certificate` fails on
  main when each signer builds its own reports in place of the shared list. The
  `hex` table makes little difference to this input, and no test times it.
  Every fuzz run starts with this input.
