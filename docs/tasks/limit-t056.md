# LIMIT-T056 fix: Hold a certificate whose name is millions of RDNs within the bound of a file that verifies

Task detail for **LIMIT-T056** in [TODO.md](../../TODO.md).

## What was found

The record of LIMIT-T049 states, under [The bound](limit-t049.md#the-bound),
that a file of 1 MB or more takes at most 40 times its octets, "whatever fills
its X.509 certificates". One filling passes it. A certificate whose issuer's
name is millions of RDNs, each one attribute with a value of one letter (12
octets: `31 0a 30 08 06 03 55 04 03 0c 01 61`), carried unused in a signature
that verifies:

| File | Budget | Peak, less what an empty process holds | Times the file | Processor time |
|---|---|---|---|---|
| 32 MB, 2,795,869 RDNs | today's, and only `reports` | 1,358 MB | 42.4 | 15 s |
| 48 MB | only `reports` (today's refuses it, `decoded_bytes`) | 2,036 MB | 42.4 | 23 s |

They are the `LongName` rows of a `VerifyingPe` in `set_aside_figures`
([limit-t052.md](limit-t052.md#the-figures) has the command, the machine and
the rows; release build, 2026-12-23). The independent judge of PR #371, who
found the filling, counted the whole peak of a run of its own: 1,389 MB for
32 MB, 43.4 times. The same certificate in a nested signature that `any` sets
aside whole holds 31.0 times its octets, within LIMIT-T052's bound.

Not measured: the same filling at the command line's 128 MiB of input. By the
ratio and the time above it would take about 5.4 GB and 60 s there, more than
the file of 127 MiB of 2,050 certificates that
[limit-t027.md](limit-t027.md#what-the-removal-costs) puts to the owner
(3.8 GB, 43 to 55 s), and past the 40 times of LIMIT-T049's record for a file
of that size.
LIMIT-T027's question waits for a measured row.

Not known: why a one-letter value costs more than the NULL of the `NULL` rows
of `held_memory_figures`, and whether a name's cost follows its RDNs, its
attributes or its values.

## What the task asks

- Build the filling in `held_memory` (`engine/src/tests/held_memory.rs`), at
  32 MB and at the largest size the test can hold, so that LIMIT-T049's bound
  is measured on its costliest input.
- Then one of two: lower what such a name holds until the 40 is met, or
  restate the bound in LIMIT-T049's record with the reason the higher figure is
  safe. docs/testing.md, "Measured figures", holds for either.
- LIMIT-T027 waits for it: its bound in memory for a file rests on this ratio.
