# INSPECT-T007 feat: Print each part of a signature once from `parse`, and raw bytes only when asked (owner decision)

Task detail for **INSPECT-T007**.

## Task form

```yaml
goal: "`rssig parse` prints each part of a file once and its raw bytes only when asked, and the library's `inspect` gives objects."
facts:
  - fact: "`parse` of limit-depth-8.exe, 11,520 octets, prints 454,715, and of parse-limit-der-nodes-65536.der, 7,942 octets, 407,619"
    source: "`rssig parse --format pe` and `--format cms` on the two fixtures"
    reason: "the same octets come back in `der`, `signer_infos_der` and `value_der` at each level"
  - fact: "a file whose output is over `--max-report-bytes` (8 MiB at most) is refused"
    source: "`src/cli/batch.rs`; `src/cli/limits.rs`"
    reason: with a smaller output such a file passes, which accepts more
  - fact: "the owner answered `yes for parse` to parts printed once, raw bytes only when asked, and files refused only for size then passing"
    source: "2026-12-29, Claude conversation of LIMIT-T043"
    reason: it accepts more
change:
  - "`engine/src/inspect.rs` gives objects in place of report types"
  - "`parse` prints each part once; an option adds raw bytes"
  - "the 118 `parse` cases of `tests/cases.json`: each assertion made at the new place or given a row (docs/testing.md)"
  - "`docs/cli.md`, `docs/library.md`, and the entries that name a moved member"
done_when:
  - no result of `verify` changes
  - "each case that moves was refused only for the size of its output, under `--max-report-bytes`"
  - the counts of LIMIT-008 are as they were
ask: []
waits_for: []
```
