# TEST-T079 test: State the output of `verify` and `parse` as a JSON schema that every case meets

Task detail for **TEST-T079**.

## Task form

```yaml
goal: Another implementation can check its output of `verify` and `parse` against a JSON schema in the repository.
facts:
  - fact: the answer of `verify` is documented member by member, with when each is written, in prose tables
    source: docs/cli.md, "A file that verifies" and "A rejected file"
    reason: the schema starts from them
  - fact: the certificate metadata of `parse` is described as "the existing `CertificateReport` fields, including" some; `organizations`, `organizational_units` and `countries` stand in no document
    source: docs/library.md, "Parse command"; `DistinguishedName` in engine/src/domain.rs
    reason: a reader has to open the Rust types
  - fact: an error's `details` holds members no document names, such as `trailing_bytes`
    source: the case `policy-001-all-rejects-a-certificate-table-error`
    reason: the schema says which errors have which details, or that `details` is open
  - fact: a case's `json` is a subset, so no case shows that a member is always written
    source: docs/testing.md, "Portable CLI specification"
    reason: presence needs the schema
  - fact: the validator is there
    source: tests/common/case_schema.rs
    reason: no new dependency
change:
  - tests/output.schema.json, both commands, successes and failures, with each member's type and whether it is required; unknown members stay allowed or not as docs/compatibility.md, "Reading conventions", has it
  - tests/spec.rs, each case's JSON output judged by it
  - docs/cli.md and docs/library.md, a link to it and the missing members
done_when:
  - every JSON output the specification run makes meets the schema
  - a member of a report type in engine/src/domain.rs that the schema lacks fails a test
ask: []
waits_for: []
```
