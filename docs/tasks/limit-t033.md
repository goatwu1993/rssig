# LIMIT-T033 fix: Decide which of the command line's limits stay, as no reference has them (owner decision)

Task detail for **LIMIT-T033**.

## Task form

```yaml
goal: Each limit of the command line stays as the application's stated own, or goes.
facts:
  - fact: "the limits are 128 MiB a file and 512 MiB a command, and 128 paths of 4,096 octets"
    source: LIMIT-005 and LIMIT-006
    reason: rssig's own
  - fact: "they are 64 root and CRL files of 8 MiB each and 32 MiB together, 4,096 roots, 64 CRLs, and reports of 8 MiB, 32 MiB and 64 KiB"
    source: LIMIT-006 and LIMIT-007
    reason: the list to decide
  - fact: OpenSSL reads `INT_MAX` octets, and neither reference caps a store or writes a report
    source: "`docs/verification-budgets.md`, What the references bound"
    reason: none has a figure to take
  - fact: "`add_roots`, `from_system_roots` and `add_crl` drop repeats with a linear search"
    source: "`engine/src/trust/loading.rs`"
    reason: the counts of roots and CRLs, checked after each file, keep that search to one file's worth
  - fact: the command line's count of CRLs must not pass the engine's 64
    source: "`the_cli_never_supplies_more_than_the_engine_retains`"
    reason: CRL-T141 decides that one
change:
  - LIMIT-005 to LIMIT-007, `src/cli/limits.rs` and `docs/host-limits.md`
done_when:
  - the owner's answers are in the three entries
  - no count goes before its loader drops repeats with a set (LIMIT-T023)
ask:
  - "Which limits stay. Recommended: those on octets read and on the report written, as the application's own."
  - "Whether the counts of files, roots and CRLs go. Recommended: once each loader uses a set, and for CRLs once CRL-T141 drops the engine's 64."
waits_for: [CRL-T141]
```
