# LIMIT-T075 fix: Settle the error of a CRL signer's search at a limit before a ninth try (owner decision)

Task detail for **LIMIT-T075** in [TODO.md](../../TODO.md). Found by LIMIT-T073.

## Task form

```yaml
goal: Which error a file gets when one CRL signer's search ends at a limit and a ninth signer is then tried is decided, and a test holds it.
facts:
  - fact: "the ninth try ends the verification with `resource_limit_exceeded`, `crl_signers`, whatever the search found, under `--signatures any` too"
    source: LIMIT-011
    reason: its words cover the file
  - fact: "a signer's search that ends at its own limit fails one signature, `certificate_chain_invalid`, which `any` sets aside"
    source: LIMIT-011
    reason: the same file fails for this where fewer than eight more certificates stand behind that signer
  - fact: "with eight more certificates behind it the error is `crl_signers`: `verify_with_policy` asks `tried` before `unfinished`"
    source: "`engine/src/trust.rs`"
    reason: "a run of LIMIT-T073 showed it; with the order turned round, the engine's `--lib` tests still passed"
change:
  - "keep the order: a test of the file, named in LIMIT-011"
  - "or report the limit reached first and try no signer after it, in `embedded_signer` and `verify_with_policy`"
done_when:
  - a test holds the error of the file with eight more certificates, and fails with the order turned round
ask:
  - "Whether the limit reached first is reported: `any` then sets that signature aside, so a file with another good signature verifies, which main refuses."
waits_for: []
```
