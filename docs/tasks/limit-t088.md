# LIMIT-T088 fix: Refuse or read once a package's deflated entries of blocks that hold nothing

Task detail for **LIMIT-T088**.

## Task form

```yaml
goal: >-
  A package whose deflated entries are mostly blocks that hold nothing takes no
  longer for each MiB than one of any other content.
facts:
  - fact: an empty block of fixed codes takes 10 bits, and 3 s for each MiB each time it is inflated
    source: the rows of `held_memory_figures` named for empty DEFLATE blocks
    reason: the decoder builds its tables again for each
  - fact: an entry is inflated up to four times, as the manifest of a bundle or of its member is
    source: "`Entry::read` and `compressed_blocks`, by their callers"
    reason: each reading pays the whole cost again
  - fact: a package of 128 MiB would take 11 to 27 minutes, by extrapolation from 4 MiB
    source: "PR #544, the second and third judgements"
    reason: no option of the caller shortens it
change:
  - "`engine/src/parse/appx/zip.rs`, `engine/src/parse/appx.rs`: bound the empty blocks or the compressed octets for each one expanded, or inflate an entry once"
  - "`docs/parser-bounds.md`, \"The other formats\": the time of a package without its 16 s for each MiB"
done_when:
  - "the rows of empty DEFLATE blocks take at most 1 s and 0.05 s for each MiB, or say how the file is refused"
  - a package that a known tool writes, with its flush blocks, still verifies
ask: []
waits_for: []
```
