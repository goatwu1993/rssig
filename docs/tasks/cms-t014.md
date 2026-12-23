# CMS-T014 test: Pin what a nested-signature or timestamp attribute among the signed attributes does

Record of **CMS-T014**, finished in PR #376. Found in PR #302 (CMS-T011),
review round 5.

## Task scope

```yaml
outcome: >-
  A new CMS decision (CMS-020) and cases pin that the verifier does not read
  SpcNestedSignature, Microsoft's RFC 3161 timestamp attribute or
  id-aa-timeStampToken among the signed attributes of any SignerInfo it
  verifies: no nested signature and no timestamp comes from one.
changelog: none
changes:
  - "CMS-020 (new) in `docs/cms.md`, with its index row, its Sources quoting Microsoft's documents, RFC 3161, the references and the written argument; CMS-019's sentence that leaves this to CMS-T014 names CMS-020"
  - "`docs/tsa.md`: a Note on TSA-004 that points to CMS-020; its rule is unchanged"
  - "`engine/src/tests/cms_audit.rs`: the builder of the new fixtures, its regeneration command, a test that pairs them with their builders, and `rfc3161_pe_attributes` over a helper that also takes the parent signer's signed attributes"
  - "`engine/src/tests.rs`, `CLI_GENERATORS`: the new generator"
  - "`tests/cli/cms_audit.rs`: the named test of the new fixtures"
  - "`tests/cases.json` and `tests/fixtures/manifest.json`: the cases and fixtures"
  - "`docs/cms-security.md`, the row \"Signed attribute sets\", `docs/boundaries.md`, the paragraph on attribute placement, `docs/timestamp-profile.md`, its first paragraph, and `docs/rdp.md`, the sentence on nested RDP signatures: say that only the unsigned attributes are read"
  - "`docs/tasks/cms-t012.md`, F9: names the two `docs/limit.md` lines that repeat CMS-013's source, for CMS-T012 to correct"
  - "`TODO.md` and `milestones/0.4.0.txt`: the entry leaves; a new task, CMS-T019, to pin what these attributes do among the unsigned attributes of a timestamp's signer"
must_not_change:
  - "any verdict or JSON result of an existing case"
  - "any code that is not a test (`engine/src/tests/` and `engine/src/tests.rs` hold tests): the rule is what `verify_signer`, `cms::nested_signatures`, `verify_timestamp` and `rdp::verify_budget`'s nested refusal do today"
  - "what `parse` reports: inspection is outside CMS-020"
  - "the rule of CMS-009, CMS-011, CMS-019 and TSA-004"
entries_read: [CMS-009, CMS-011, CMS-013, CMS-019, TSA-004, POLICY-001]
entries_changed: [CMS-019, CMS-020, TSA-004]
cases:
  - "cms-020-signed-nested-signature (new): `good-cms-signed-nested.exe`, two nested-signature attributes, one that would fail, among the signed attributes"
  - "cms-020-signed-nested-signature-beside-unsigned (new): `good-cms-signed-nested-beside-unsigned.exe`, the same with an unknown unsigned attribute, as a reader takes another path for a signer that has none"
  - "cms-020-any-does-not-read-a-signed-nested-signature (new): `bad-cms-signed-nested-beside-failure.exe`, a failing primary with a valid nested signature among its signed attributes, under `--signatures any`"
  - "cms-020-any-does-not-read-a-signed-nested-signature-integrity-only (new): the same under `--integrity-only` (POLICY-009)"
  - "cms-020-any-does-not-read-a-signed-nested-signature-beside-unsigned (new): `bad-cms-signed-nested-beside-failure-and-unsigned.exe`, the failing primary with an unknown unsigned attribute"
  - "cms-020-signed-timestamp-attributes (new): `good-cms-signed-timestamps.exe`, both RFC 3161 attribute OIDs, each twice, among the signed attributes, their tokens of another imprint"
  - "cms-020-signed-timestamp-beside-unsigned (new): `good-rfc3161-signed-timestamp.exe`, one among the signed attributes beside a good unsigned one"
  - "cms-020-countersigner-signed-attributes (new): `good-countersignature-signed-attributes.exe`, the three among a countersigner's signed attributes"
  - "cms-020-token-signer-signed-attributes (new): `good-rfc3161-token-signed-attributes.exe`, the three among a token signer's signed attributes"
  - "cms-020-rdp-signed-nested-signature (new): `good-rdp-attributes-signed-nested.rdp`"
  - "cms-020-rdp-signed-nested-signature-beside-unsigned (new): `good-rdp-attributes-signed-nested-beside-unsigned.rdp`"
done_when:
  - "the eleven cases and `an_attribute_read_only_when_unsigned_is_ignored_when_signed` (new) pass"
  - "each of these edits, made alone, fails a new case: `verify_signer`'s filter for nested signatures also reading `signer.signed`; `cms::nested_signatures` also reading the signed set; `verify_timestamp`'s count and loop also reading `signer.signed`; `rdp::verify_budget`'s nested refusal also reading `signer.signed`. Each also fails one when made only for a signer with unsigned attributes, or only for one without"
  - "`make verdict-report` moves no existing case"
  - "the tests of what changed pass, and CI's checks of the head are green"
ask_first: none
depends_on: []
touches: [CMS-T007, CMS-T012, CMS-T013, CMS-T017, TSA-T014]
review: "opus: new cases, fixtures and an acceptance-pinning entry"
risk: "high: cases, fixtures and acceptance-pinning entries"
milestone: "0.4.0"
checked_against: 015d32c 2026-12-23
```
