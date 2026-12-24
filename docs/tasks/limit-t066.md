# LIMIT-T066 test: Give the row of `held_memory_figures` for a signer and a countersigner of 1 MB a margin over a process's spread

Task detail for **LIMIT-T066** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

- The row: "(f) an MSI of a signer and a countersigner of 1 MB, Pairs" of
  `held_memory_figures` (`engine/src/tests/held_memory.rs`), whose bound is
  the one of [verification-budgets.md](../verification-budgets.md#what-a-verification-holds-and-takes):
  105 MB for this input.
- What was seen, by the subagent that judged the figures of PR #401
  (CLI-T021) with main at `c4a65f3`: the row "failed main's harness in 3 of
  its first 4 runs", printing 105 MB of 105, "over by about 0.1%", which
  ended main's whole run; with both trees built again with one more print,
  neither failed "over about 85 more alternated runs each", and in 25 of
  those the highest peak was 109,932,544 octets on main and 109,871,104 at
  that pull request's head, of 110,170,704 allowed: "The margin is about
  0.5%".
- Seen again by round 12's reviewer of that pull request, at its head
  `abe0cac`: a whole run stopped at this row at 105 MB of 105 while builds
  and tests ran beside it, and 16 alternated runs of the row alone, eight a
  tree, passed (104 to 105 MB on main, 103 to 104 at the head). Nine runs by
  the reviewer of the pull request that opened this task passed at 104 MB.
- So the change of PR #401 does not raise the row; the row's margin is under
  what a process's own memory varies by between runs, and the harness stops
  at the first row over its bound, so the rows after it are not printed.
  `RSSIG_FIGURE_ONLY` runs a row alone.
- To do: find what the row holds beside its input (the allocator's, the
  process's, or the verification's), then fit the row, or state for it a
  bound that holds whatever else the machine does, by
  [Measured figures](../testing.md#measured-figures) if a bound changes.
