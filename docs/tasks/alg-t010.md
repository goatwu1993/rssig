# ALG-T010 fix: Report a SHA-1 SignerInfo digest and a SHA-1 timestamp imprint without `--allow-sha1` as `weak_algorithm`

Record of **ALG-T010**, finished in PR #381. The section on an Authenticode
SignerInfo was added by PR #291 (CMS-T009), whose
round-6 review found it.

## Task scope

```yaml
outcome: >-
  A SHA-1 messageImprint, and a SHA-1 SignerInfo digest in a timestamp token or
  countersignature, without `--allow-sha1` is `weak_algorithm` at `timestamp`,
  where it was `invalid_timestamp`; an Authenticode signer that digests with
  SHA-1 over a content digest that is not SHA-1 stays `invalid_signature` at
  `cms`, and its message no longer advises the
  opt-in, which cannot help it (CMS-018).
changelog: >-
  A SHA-1 digest in a timestamp without `--allow-sha1` is `weak_algorithm` at
  `timestamp`, where it was `invalid_timestamp`
changes:
  - "`engine/src/cms.rs`, `verify_signer_inner`: the refusal of a SHA-1 signer digest without the opt-in is typed by what the SignerInfo signs: a timestamp (TSTInfo content or a countersignature), Authenticode content, or other content (RDP's id-data, as before)"
  - "`engine/src/verify/timestamp.rs`, `verify_timestamp`: the refusal of a SHA-1 messageImprint is typed"
  - "`engine/src/tests/sha1_digests.rs` (new): the generator of the five fixtures and their checks; `engine/src/tests.rs`: the module, its generator's line, and the RSA publisher's builders split so that a TSA certificate can hold the same test key; `engine/src/tests/digest_algorithms.rs`: `rsa_signed` is visible to the new module"
  - "`tests/cases.json`, `tests/fixtures/manifest.json`: the cases and fixtures below"
  - "`tests/cli/timestamp_structure.rs`, `tests/cli/cms_audit.rs`: the tests `done_when` names"
  - "ALG-001 in `docs/alg.md`: the timestamp and Authenticode signer digests in its rule, code, unit tests and note"
  - "`docs/problems.md`, the `weak_algorithm` row: a timestamp's digest; `docs/timestamp-profile.md`: the code of a SHA-1 digest; `docs/library.md`: a migration note"
  - "`docs/tasks/alg-t001.md`: the item these cases pin goes, but for an RDP signer's timestamp, which no case here has"
  - "CMS-018 in `docs/cms.md`: its unit tests name the new test"
  - "TSA-T016, a new task in `TODO.md` and `milestones/0.4.0.txt`: the report of a timestamp accepted with the opt-in does not name its digests"
  - "`tests/coverage-inventory.json`, `sha1-policy`: a timestamp's cases"
  - "`CHANGELOG.md`, the entry in `TODO.md` and this document's header"
must_not_change:
  - "any verdict: each file accepted or rejected before is so after, with and without `--allow-sha1`, under both signature policies"
  - "the code and stage of a SHA-1 content digest, SHA-1 page hashes and an RDP signer's SHA-1 digest"
  - "the code and stage of every other failure of a timestamp's signer, a weak RSA key's `weak_algorithm` at `cms` (ALG-002) included"
  - "the order of the checks in `verify_signer_inner` and `verify_timestamp`"
  - "a token whose digestAlgorithms lists SHA-1 beside a signer that digests with SHA-256 is accepted without the opt-in, as before: ALG-001 judges the digest used"
  - "the bytes of every committed fixture (`committed_fixtures_match_their_generators`)"
entries_read: [ALG-001, ALG-002, ALG-004, ALG-005, CMS-007, CMS-017, CMS-018, POLICY-001, POLICY-002, TSA-001, TSA-002]
entries_changed: [ALG-001, CMS-018]
cases:
  - "added, without the opt-in: `alg-001-sha1-timestamp-imprint`, `alg-001-sha1-timestamp-token-signer`, `alg-001-sha1-countersignature-signer`, `alg-001-sha1-signer-over-a-sha256-content-digest`"
  - "added, with it: the first three with `-allowed`, which verify, and `cms-018-rejects-a-sha1-signer-over-a-sha256-content-digest-with-allow-sha1`"
  - "added, which verifies without the opt-in: `alg-001-a-timestamp-token-that-only-lists-sha1-needs-no-opt-in`"
  - "fixtures added: `alg-sha1-listed-by-timestamp-token.exe`, `alg-sha1-timestamp-imprint.exe`, `alg-sha1-timestamp-token-signer.exe`, `alg-sha1-countersignature-signer.exe`, `alg-sha1-signer-over-sha256-content.exe`"
done_when:
  - "`a_sha1_timestamp_digest_is_weak_without_the_opt_in` (new) fails without the change, as the code is `invalid_timestamp`, and passes with it; with the opt-in its three fixtures (the imprint, the token signer and the countersignature signer) verify"
  - "`a_sha1_digest_a_timestamp_token_only_lists_needs_no_opt_in` (new) fails when `verify_signer_inner` refuses a token for a SHA-1 it only lists, and passes on main's code as on this one"
  - "`a_sha1_signer_over_a_sha256_content_digest_is_not_told_to_opt_in` (new) fails without the change, on the message, and passes with it; the fixture's code and stage are the same with and without the opt-in"
  - "`make verdict-report` lists the new timestamp cases without the opt-in alone, each rejected before and after"
  - "the tests of what changed pass, and CI's checks of the head are green"
ask_first: none
depends_on: []
touches: [ALG-T001, ALG-T011, CMS-T014, CMS-T015, CMS-T017, TSA-T014]
review: "opus: engine/src, cases, fixtures and an acceptance entry change"
risk: "high: product code, cases, fixtures and an acceptance entry change"
milestone: "0.4.0"
checked_against: e9c6021 2026-12-23
```

## An Authenticode SignerInfo is a case of its own

Since [CMS-018](../cms.md#cms-018-an-authenticode-signature-names-one-digest-algorithm-its-signers),
an Authenticode signature names one digest algorithm: its signer's, which its
SpcIndirectDataContent digests the file with too. Without `--allow-sha1`, a
SHA-1 content digest is refused first, `weak_algorithm` at the format's digest
stage (in MSIX/AppX, `unsupported_algorithm`, ALG-004) ([ALG-001](../alg.md#alg-001-a-sha-1-content-digest-is-rejected-unless---allow-sha1-is-given)).
So an Authenticode SignerInfo reaches its own SHA-1 check (`engine/src/cms.rs`,
"SHA-1 requires --allow-sha1", `invalid_signature` at `cms`) only over a
content digest that is not SHA-1, and CMS-018 rejects that signature with or
without the opt-in.

There the opt-in cannot help: the message's advice is wrong, and so would be
the remedy `docs/problems.md` gives `weak_algorithm` ("allow SHA-1 only through
the explicit `--allow-sha1` opt-in"). Decide that case apart from a timestamp
token's, a countersignature's and an RDP SignerInfo, where the opt-in does
help, and give its fixture and case (ALG-T001) a content digest of another
algorithm, so the case shows CMS-018 rejecting it once the opt-in is given.
