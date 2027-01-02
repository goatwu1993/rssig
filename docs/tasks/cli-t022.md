# CLI-T022 feat: Say in a result's `warnings` what only the log says of an accepted signature

Task detail for **CLI-T022**.

## Task form

```yaml
goal: Each fact that qualifies an accepted signature and that only a log record says today is a warning of the result.
facts:
  - fact: a listing that was not counted, and a release by removeFromCRL, are log records only
    source: "`warn_ignored_listings`, `engine/src/trust/path_check.rs`; CRL-013, CRL-016, CRL-086, CRL-087"
    reason: each would be a signature's warning, with the certificate and, on a CRL signer's own path, the signer
  - fact: a weak algorithm permitted is a log record only
    source: "`logged`, `engine/src/verify/mod.rs`; ALG-001"
    reason: to settle whether the warning marks the permission or a digest accepted through it, and whether it is the file's or the signature's
  - fact: nested signatures not examined are a log record only
    source: "`unread_nested`, `engine/src/verify/authenticode.rs`"
    reason: it would be the first warning of a failed signature, whose `warnings` is always empty today
  - fact: no document says that a verified answer with no warnings is an unqualified yes
    source: "`docs/cli.md`, \"Warnings\""
    reason: the sentence is true only once these four are warnings
change:
  - a warning code for each of the four facts, each record kept as it is
  - "`docs/cli.md` then states the rule: a verified answer with no warnings is an unqualified yes under the printed policy"
done_when:
  - a case for each new warning, written first, fails on main and passes
  - "each `warn` record of the engine (`grep -rn 'log.warn' engine/src`) is said by a warning, a failed entry, the error or `policy`"
  - no verdict of a case moves
ask: []
waits_for: []
```
