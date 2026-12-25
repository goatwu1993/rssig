# LIMIT-T031 fix: Read nested signatures on the primary signature only, as osslsigncode and jsign do

Task detail for **LIMIT-T031**.

Owner, 2026-12-16 (PR #324): option B, read the primary's nested signatures only; one inside a nested signature fails the file.
Not chosen: keep depth eight, a figure with no reference; or ignore a deeper one, which leaves a signature unchecked.

## Task form

```yaml
goal: A nested signature is read on the primary signature alone, and one inside a nested signature fails the file.
facts:
  - fact: nested signatures are read to depth eight, rssig's own figure
    source: LIMIT-004
    reason: it goes
  - fact: osslsigncode and jsign read those of the primary signer into one list, and relic reads none
    source: LIMIT-004
    reason: the two tools that write nested signatures write them there
  - fact: "Microsoft's `WINTRUST_SIGNATURE_SETTINGS` has a flat index of secondary signatures and states no nesting"
    source: "`docs/verification-budgets.md`, What the references bound"
    reason: it fits the reading and does not state it
  - fact: "`failed_whole` reads nothing nested in a signature set aside whole, and `unread_nested` none where the unsigned attributes cannot be read"
    source: "`engine/src/verify/authenticode.rs`"
    reason: a nested signature below one of these stays unseen, and the file can verify under `any`
change:
  - "`verify_signature` and `nesting` in `engine/src/verify/authenticode.rs`"
  - "LIMIT-004's three cases, POLICY-001's case of the nesting limit, and the glossary's fatal error"
done_when:
  - a file nested two deep is refused under both policies, for each format that carries nested signatures
  - "a test says what a nested signature below each of the two unread kinds gives"
ask: []
waits_for: []
```
