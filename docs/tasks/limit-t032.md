# LIMIT-T032 fix: Bound `parse` by the limits of each structure, as verification is (owner decision)

Task detail for **LIMIT-T032**.

## Task form

```yaml
goal: "`parse` reads as deep as verification reads, and keeps no count of objects, octets or nodes."
facts:
  - fact: "`parse` stops at depth 8, 64 objects, 16 MiB, 65,536 nodes and 97 DER levels, rssig's own figures"
    source: LIMIT-008
    reason: no reference has an inspection mode
  - fact: its depth counts a timestamp token and a countersigner as well as a nested signature
    source: "`engine/src/parse/nested.rs`"
    reason: LIMIT-004's counts nested signatures alone, so the two figures are not the same rule
  - fact: "Bouncy Castle reads 64 constructed levels, counted from the top of the whole object"
    source: "`docs/verification-budgets.md`, What the references bound"
    reason: "`parse`'s 97 count from each CMS object and include the leaf, so the figure is stated in those units first"
  - fact: "`parse` verifies nothing"
    source: "`docs/inspect.md`"
    reason: its bounds decide only what is reported
change:
  - "`InspectionBudget` in `engine/src/parse/nested.rs`, LIMIT-008 and its cases"
done_when:
  - the owner's answer is in LIMIT-008
  - "`parse` of a file reads every signature, token and countersigner that verification reads"
ask:
  - "Whether `parse` keeps a depth alone. Recommended: the depth of LIMIT-T031's nesting and, below it, a token and its countersigner; with the depth bounded the work grows with the file. Dropping a count reads more."
waits_for: [LIMIT-T031]
```
