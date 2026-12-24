# TEST-T064 test: Compare main, the head and OpenSSL on generated inputs for a change to CRL or path handling

Task detail for **TEST-T064** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## Source

PR #409 (CRL-T130, twelve rounds). Its rounds 9, 10 and 11 each found a wrong
acceptance, all of one cause: names OpenSSL finds equal and rssig keeps apart.
Rounds 9 and 10 fixed it one path at a time and round 11 at the cause; the
findings are in the pull request's "Review ledger". Its session judged that a
three-way random comparison (main, the head, OpenSSL) with loosely equal names
would probably have caught them (reported).

## What is on main

- `make verdict-report` compares main's verdicts with the head's on what the
  cases run, and on nothing else
  ([testing.md](../testing.md#verdict-report)). TEST-T032, open, is to widen
  it to every input.
- The path and CRL differentials compare rssig with webpki, in test builds and
  in the `compare_paths` and `compare_crls` fuzz targets.
- `make limbo` and `make pkits` run fixed corpora.
- For a disputed revocation, path or CRL result, an entry's Sources compare
  OpenSSL and Bouncy Castle
  ([Disputed results](../decisions.md#disputed-results)).

## The task

For a change to CRL or path handling:

- generate inputs, loosely equal names among them;
- run each through main, the head and OpenSSL;
- show, before round 1, each difference between the head and main that OpenSSL
  does not share.

It is a separate maintenance step: never inside `cargo test` or the product,
and OpenSSL is no dependency of either package (AGENTS.md, "Architecture and
constraints").

Its session decides how inputs are generated and replayed, which OpenSSL build
is run and how its version is recorded (docs/decisions.md, "Reference
sources", says the clones are read, never built: the task says where its
binary comes from, or changes that sentence), and how its verdict is matched with
rssig's. Naming the run in the `review-loop` skill's "Before round 1" adds a
command and changes neither who decides, the rounds nor what merges.
