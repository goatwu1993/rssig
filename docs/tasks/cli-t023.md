# CLI-T023 fix: Print one prose member on an error, not `message` and `detail` both

Task detail for **CLI-T023**.

## Task form

```yaml
goal: An error object prints the sentence of its failure once.
facts:
  - fact: an error's `message` always equals its `detail`
    source: "`check_detail_is_message`, `tests/spec.rs`"
    reason: one of the two says nothing
  - fact: a rejected file's result repeats the deciding signature's error as the file's `error`, and the command's document repeats the first failure's `type`, `title` and `detail`
    source: "POLICY-003; `docs/problems.md`"
    reason: with `causes`, one sentence is printed up to seven times
change:
  - count what the cases and the Rust tests read of `title`, `type`, `message` and `detail`, then keep one prose member
  - print `causes` only when it adds something to the sentence
done_when:
  - the count is in the pull request's description, beside the command that prints it
  - no code, stage or member other than prose of a case's result changes
ask: []
waits_for: []
```
