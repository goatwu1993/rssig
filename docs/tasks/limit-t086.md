# LIMIT-T086 test: State the memory bound and the figures of the rows (k) and (l) by what they hold now

Task detail for **LIMIT-T086**.

## Task form

```yaml
goal: >-
  The memory bound is stated from what the rows of `held_memory_figures` hold
  now, and the tables of the rows (k) and (l) print today's figures.
facts:
  - fact: "the row nearest its bound, an MSI of 1 unused of two names, holds 79 MB of 105"
    source: "`held_memory_figures`, one run of every row at 9b8e1ed"
    reason: the bound was set before LIMIT-T043, when such a row held 101 MB
  - fact: "(l) a TSA of a long name before the match holds 512 MB, not the table's 892"
    source: as above
    reason: a TSA of short names holds 907 MB, not 1,545
  - fact: "(k) a messageDigest of 10 MB, the file's own, holds 114 MB in a whole run and 94 with `RSSIG_FIGURE_ONLY`, not 54"
    source: as above
    reason: 63 revocations hold 16 MB, not 11; neither rise is explained
  - fact: no row has a CRL source, with which an MSI held 105 MB of 105
    source: "`docs/tasks/limit-t069.md`, its facts"
    reason: a bound lowered before that task's rows exist could be one a file already exceeds
change:
  - find what raised the two rows (k), and why the first depends on how it is run, and take it back where nothing needs it
  - "`docs/verification-budgets.md`: the tables of the rows (k) and (l)"
  - "a lower bound where every row keeps the margin `print_held` asserts, in `docs/verification-budgets.md`, `docs/parser-bounds.md` and `print_held`; or the reason to keep today's"
done_when:
  - every row of `held_memory_figures` passes in a release build within the bound as stated
  - each figure of the two tables is one the harness prints
ask: []
waits_for: [LIMIT-T069]
```
