# TEST-T031 test: Report every verdict a change moves, before review

Task detail for **TEST-T031** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## Why

A study of the review loops of ten merged PRs (2026-12-02, from the session
transcripts) found 44 real defects in review round 4 or later: 20 introduced by
an earlier round's fix, 14 present in the first push, 9 re-raised after being
judged, 1 in later scope. The most serious first-push miss was in CRL-T063
(PR #130): the PR said it only rejected more, yet with `--fetch-crls` a listing
in a CRL whose cRLNumber is critical became replaceable, so a file rejected
before could verify after a fetch. Rounds 1 to 6 described the path and called
it sound; round 7 found it. The owner then approved the behaviour (CRL-052).

Reviewers read an acceptance change as prose. A comparison measures it.

## What to build

- An on-demand comparison (a `make` target or an ignored test, never part of
  `cargo test --locked` and never a product CLI command) that builds the base
  commit and the head, runs every case in `tests/cases.json` under both, and
  reports each case whose exit code, `ok`, error `code` or `stage` differs.
- Beyond the cases: every fixture under `--signatures all` and `any`, and each
  CRL-retrieval case with its scripted source, so a change reachable only with
  `--fetch-crls` (the CRL-T063 path) shows.
- Output sorted with reject-to-accept first, then accept-to-reject, then
  code or stage changes, each with the case or fixture and both results.
- Offline and deterministic, like every test (AGENTS.md "Required TDD
  workflow"): pinned `--time`, explicit roots, no network.

## Use

A PR that changes what rssig accepts or rejects pastes the report in its
description; an empty "reject-to-accept" section is the evidence, for the
inputs the cases run, for a claim that it only rejects more. AGENTS.md "Pre-1.0
flow" and the review-loop skill require it; the owner approved both edits in
the Claude conversation on 2026-12-02, in the same PR.

## Done (PR #149)

`make verdict-report` runs `scripts/verdict-report.sh`: a worktree at the
merge-base of BASE and HEAD gets the head's cases, fixtures, decision indexes
and (where it builds against the base) specification runner, both sides write
the runner's `RSSIG_SPEC_REPORT`, a second pass adds `--signatures any` after
`verify` to every `verify` case that does not already set `--signatures`
(`RSSIG_SPEC_EXTRA_ARGS`, read only in a report run), and the ignored test
`verdict_report` prints the differences. In a report run a case that panics
is recorded as that case's verdict instead of losing the report. Checked end to end by disabling the digitalSignature
check on the head: the report listed exactly the five cases that pin it, as
REJECT-TO-ACCEPT, in both passes. Acceptance is compared per input, so a
multi-input case that loosens one input is REJECT-TO-ACCEPT though the
document stays `ok: false`. Not yet covered (TEST-T032): cases the runner does
not run (the built-in CRL source; counted, not compared), every fixture under
`--fetch-crls` with a scripted source, cases that set `--signatures` themselves
(a case pinned to `any` never runs under `all`, one pinned to `all` never under
`any`), a self-test of the script's fallback and skip paths, and fixtures no
case reads.
