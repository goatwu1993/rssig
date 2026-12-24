# LIMIT-T059 fix: Hold an MSI's directory by its entries, not by the depth of their paths

Task detail for **LIMIT-T059** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by LIMIT-T056, whose bound on what a verification
holds leaves a file's own structure out ([the bound](../verification-budgets.md#what-a-verification-holds-and-takes)).

## The inputs and what they cost

An integrity-only MSI of empty streams below storages one in another, every name of
31 characters of three octets in UTF-8. Each verifies under today's counters and
with only `reports` left, at the same cost. "Allowed" is 40 times the file and
24 MiB, which hold for its signatures and not for this.

The committed rows, printed on 2026-12-24 on 267ee17 with LIMIT-T056 in, at a load average of about 1:

| Streams | Depth | File | Holds | Allowed | Time |
|---|---|---|---|---|---|
| 10,000 | 0 | 1,262 KB | 12 MB | 73 MB | 0.1 s |
| 10,000 | 62 | 1,270 KB | **108 MB**, 88 times | 73 MB | 1.1 s |

`(ulimit -v 9000000; RSSIG_FIGURE_ONLY="(i)" cargo test --release --locked -p rssig-engine --lib held_memory_figures -- --ignored --nocapture)`

prints them, from `deep_streams` in `engine/src/tests/held_memory.rs`. The deep one
only prints; the change that ends this has it assert.

The runs of the judge of PR #386, who found it, on files of its own:

| Streams | Depth | File | Holds | Allowed | Time |
|---|---|---|---|---|---|
| 10,000 | 62 | 1.3 MB | 108 MB | 73 MB | 1.3 s |
| 50,000 | 62 | 6.3 MB | 524 MB | 270 MB | 7.9 s |
| 99,000 | 62 | 12.5 MB | 1,034 MB | 511 MB | 11 s |
| 50,000 | 0 | 6.3 MB | 49 MB | | |

## Where the cost is

- `feed` (`engine/src/parse/msi.rs`) collects every entry of a storage to
  sort them by name, and holds the lists of the storages above while it goes down.
- `cfb` 0.15.0 (`Cargo.lock`): each `Entry` holds its whole path
  (`cfb` `src/internal/entry.rs:14`), made by joining it to its parent's (`join_path`,
  `cfb` `src/internal/entry.rs:185-191`), and the iterator holds a copy of the parent's path for
  each entry on its stack (`cfb` `src/internal/entry.rs:128` and `:153`).
- `Msi::validate` reads each storage the same way but one entry at a time.

`MAX_DEPTH` (64) and `MAX_ENTRIES` (100,000), both in `engine/src/parse/msi.rs`, are what bounds it: a
path of at most about 6 KB, 100,000 times, near 1 GB as measured. No counter of
the budget holds it down today, so LIMIT-T027 does not wait for this.

## What to do

1. Establish what the references do. Microsoft's documents first: the
   Compound File Binary format's limits on names and depth, and what Windows Installer
   reads. Then osslsigncode, jsign and relic together: how each walks the storages, and what
   it limits. Not established here; OpenSSL and Bouncy Castle do not apply.
2. State the bound in time and memory before measuring it
   ([docs/testing.md](../testing.md#measured-figures)).
3. Choose the fix. A cap on the depth, or on what the paths take together,
   rejects more than today; reading the entries without their whole paths rejects
   nothing. Either is the agent's call (AGENTS.md, "Pre-1.0 flow", item 2).
4. State the result in [parser-bounds.md](../parser-bounds.md#what-reading-a-structure-holds).
