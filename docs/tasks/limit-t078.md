# LIMIT-T078 fix: Bound what following the chains of an MSI's small streams costs

Task detail for **LIMIT-T078**.

## Task form

```yaml
goal: Hashing an MSI's streams takes at most 1 s and 1 s for each MiB of the file, for each digest algorithm, in a release build, however its streams share chains.
facts:
  - fact: "`cfb` 0.15.0 follows a mini stream's chain to its end at each read, whatever the stream's length"
    source: "`MiniChain::new`, `cfb` `src/internal/minichain.rs`"
    reason: the cost is the streams times the length of the chain
  - fact: "strict mode accepts streams that start at one mini sector, and a chain longer than its stream, at 4 octets an entry"
    source: the judge of LIMIT-T059's figures, who built such files
    reason: a small file makes both numbers large
  - fact: "40,000 streams of one octet over one chain of 1,000,000 entries, 8.8 MiB, take 61 s"
    source: the same judge, 2026-12-25; the writer is not committed
    reason: the size of the defect, which is older than LIMIT-T059
  - fact: osslsigncode follows a chain only as far as the length asked for
    source: "`read_mini_stream`, `msi.c`, osslsigncode at 62d28e2"
    reason: a reader need not pay this
change:
  - "`engine/src/parse/msi.rs`: before hashing, refuse a chain longer than its stream needs, as streams can share one from different starts; or read no further than the length"
  - "a row of `held_memory_figures` with such a file, or a case when it is refused"
  - docs/parser-bounds.md, the row of the MSI directory, which leaves this out
done_when:
  - the file above is refused, or verifies inside the goal's bound
  - regular chains, which streams of 4,096 octets or more use, are measured too
  - every MSI and MSP case keeps its result
ask: []
waits_for: []
```
