# CAT-T003 feat: Verify a security catalog's own signature

Task detail for **CAT-T003**. The owner's answers and the sources: [cat-decisions.md](../cat-decisions.md).

## Task form

```yaml
goal: "`verify` on a security catalog checks its signature, and says that no file was checked against it."
facts:
  - fact: "a catalog is `unsupported_format`, and is named"
    source: CLI-005 and its tests
    reason: this rejection is replaced
  - fact: a trust list of another usage, such as authroot.stl, is no catalog
    source: "`a_trust_list_of_another_usage_is_an_unsupported_format_without_a_name`"
    reason: it stays refused
  - fact: a catalog of the references holds its trust list directly, as legacy PKCS #7 does, not in an OCTET STRING
    source: "`hyperv.cat` of relic, `unsigned.cat` of osslsigncode"
    reason: the signed octets are those of an Authenticode content, without its header
change:
  - "a parser of the trust list and its members in `engine/src/parse/`, with its fuzz target or the one that reaches it, and bounds on the members and the work"
  - a catalog as a format of detection and of the result, and the warning
  - "the first `CAT` entries; CLI-005, docs/boundaries.md, docs/cli.md, docs/library.md, docs/problems.md, docs/comparison.md, docs/inspect.md, README.md and the output schema"
done_when:
  - "a signed catalog verifies with the warning, each with a case: trusted, integrity-only and without revocation"
  - a catalog with a changed member, an untrusted signer, a revoked signer, no signer, or trailing bytes is refused, each with a case
  - a trust list of another usage stays `unsupported_format`
ask: []
waits_for: []
```
