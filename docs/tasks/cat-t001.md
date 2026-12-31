# CAT-T001 docs: Design catalog signature and membership verification

Task detail for **CAT-T001**. The owner put it in 0.5.0 on 2026-12-31.

The first pull request holds the design and the owner's answers, in a new index of `CAT` entries
([which index](../decisions.md#which-index)). The work follows in tasks of its own: a catalog's own signature, then a
file's membership, then the catalog inside an AppX package.

## Task form

```yaml
goal: The design of catalog verification is written with the owner's answers, and each part of the work has a task.
facts:
  - fact: "a standalone catalog is `unsupported_format`, and is named"
    source: CLI-005
    reason: this rejection is replaced
  - fact: a root list such as authroot.stl has a catalog's content type and is none
    source: CLI-005
    reason: it stays refused
  - fact: "a package's catalog is hashed, and its signature is reported as not verified"
    source: "`catalog_not_verified` in docs/cli.md"
    reason: it stays so until the third part
  - fact: osslsigncode, jsign and relic each open a catalog
    source: "the sources of CLI-005"
    reason: whether one verifies a file through it is not yet read; where Microsoft documents nothing, the three are read together
change:
  - "design first: the hash of each member kind, the member attributes, and the sources of each"
  - "an index of `CAT` entries, with no change of any verdict"
  - "a task for each part; the parser's names its fuzz target, docs/boundaries.md and docs/cli.md"
done_when:
  - the owner has answered each question below, and each part that goes in 0.5.0 has a task in `milestones/0.5.0.txt`
ask:
  - Does a catalog verify alone, or only together with a file it lists?
  - How does the command line name a catalog and the file it covers?
  - Does an unsigned file that a trusted catalog lists count as signed, and what does the result say of it?
  - Does the catalog inside an AppX package follow in 0.5.0?
waits_for: []
```
