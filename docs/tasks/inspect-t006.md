# INSPECT-T006 test: Give each decoded-field check of a `verify` case a home in a `parse` case or a Rust test

Record of **INSPECT-T006**, finished in PR #394. It is step 2 of the
redesigned verification result ([limit-t043.md](limit-t043.md#tests)): it
adds the homes and removes nothing.

## Task scope

```yaml
outcome: >-
  Each check a `verify` case makes of a decoded field in a certificate's or
  a CRL's report, 330 checks in 72 cases by the rule this document states, is also
  made by a `parse` case on the same file or by a Rust test that reads the
  object, and a table names the home of each. Before, three `parse` cases
  made 29 of them.
changelog: none
changes:
  - "`tests/cases.json`: 38 `parse` cases (new), one for each PE fixture whose certificates a counted check reads and no `parse` case reads the same way; each names a certificate choice by its `sha256` and asserts the members the `verify` cases assert of it, with the same values, absences and fragments. By the entry of the `verify` cases it takes over: 13 for PATH-013's and PATH-014's cases name PATH-015 (what a report says of an extension it decodes or cannot), 3 for PATH-033's cases name PATH-033, and 22 name no entry: 20 that give a validity date, one that takes over `cli-absent-values-extended-key-usage-without-a-name` and one for `good-pe64.exe` (a purpose's and an attribute's names)"
  - "`tests/cases.json`, the 28 counted `verify` cases that assert a certificate's validity date or version and not its `sha256`: each gains the `sha256` of that certificate, so that the case still says which certificate once the decoded member goes; a name would not, since the rollover fixtures hold two certificates of one subject. No assertion is removed or changed"
  - "`tests/decision-claims.json`: the 20 date cases are claimed by INSPECT `views`, and the other two where the `verify` cases they take over are, CLI `absent-values` and CLI `report-vocabulary`"
  - "`engine/tests/x509.rs`: tests (new) that read through `x509::Certificate` and `x509::Crl` the committed `.der` and `.crl` files the counted checks are about: the name forms of a CRL's issuer and of a root's names, a root's version, a root with no keyUsage, a CRL's signature algorithm and its extensions"
  - "`tests/cli/signer_certificates.rs` (new), declared in `tests/cli.rs`: tests (new) for the files `parse` does not read (MSI, MSIX, PowerShell, RDP): each verifies the file as its case does, makes an `x509::Certificate` of the DER the result gives for the certificate, and asserts through the readers what the case asserts"
  - "`tests/decoded-field-homes.tsv` (new): one row for each counted check: the case, the kind of assertion (`json`, `json_absent` or `contains`), its pointer, and its home, `case:<id>:<pointer>` (the `parse` case and where it makes the check) or `test:<file>::<function>`. A row lives while its assertion is in its case: the step that removes the assertion (CLI-T021 for a path's, LIMIT-T043, LIMIT-T053) moves the row to the table the design names for removed assertions, and LIMIT-T053, the last that removes a member, deletes this table and its test (a row left then is of a member the result keeps). A task that renames a listed case or test renames it here"
  - "`tests/repository/decoded_field_homes.rs` (new), declared in `tests/repository.rs`: the rule that counts, and the tests of the table named under `done_when`; `docs/testing.md`: its row among the repository checks"
  - "`docs/tasks/limit-t043.md`: step 2's two open points say how they were settled, 'Tests' gives the recount in place of the estimates of 24 and 49, 'The guard for assertions' says where the rows of step 2's table go, when that table is deleted, and names the table of removed assertions `tests/moved-assertions.tsv` (a file under `docs/tasks/` is named for a task alone), and 'Order of work' says what steps 4 and 5 owe the tests of `tests/cli/signer_certificates.rs` and what a step that removes a listed assertion does with its row"
  - "`TODO.md`: the entry goes and CLI-T021 no longer waits for it, which the order table of `docs/tasks/limit-t043.md` says too; this document becomes the record, with the rule, the counts and how each home was checked"
must_not_change:
  - "any verdict, exit code or JSON the command writes: nothing under `engine/src` or `src` changes"
  - "any assertion `tests/cases.json` holds on main: a case gains members, none loses or changes one"
  - "which certificate a case is about: each `sha256` a `verify` case gains is the hash of the certificate the result holds at that place, the one its date or version tells apart today, and not of another certificate of the same subject"
  - "the fixtures and `tests/fixtures/manifest.json`; `Cargo.lock` and `fuzz/Cargo.lock`"
  - "what a new `verify` case must do: no test that runs by default fails because a case the table does not name asserts a decoded field (the recount is on demand). The default test does fail, until the table follows, when a case the table names gains, loses or renames a counted check, or a case or test function it names is renamed"
entries_read: [PATH-013, PATH-014, PATH-015, PATH-031, PATH-033, PATH-034, CRL-065, TRUST-006, CMS-012]
entries_changed: []
cases:
  - "`parse` cases added: `cli-report-vocabulary-parse-purpose-and-attribute-names`, `cli-absent-values-parse-extended-key-usage-without-a-name`, `path-015-good-parse-leaf-malformed-ku`, `path-015-good-parse-leaf-malformed-eku`, `path-015-good-parse-ca-malformed-bc`, `path-015-good-parse-ca-malformed-ku`, `path-015-good-parse-ca-malformed-eku`, `path-015-good-parse-ca-malformed-bc-first`, `path-015-good-parse-tsa-malformed-ski`, `path-015-good-parse-tsa-malformed-eku`, `path-015-good-parse-tsa-malformed-bc`, `path-015-good-parse-tsa-malformed-ku`, `path-015-good-parse-tsa-counter-malformed-eku`, `path-015-good-parse-leaf-repeated-eku`, `path-015-good-parse-ca-repeated-bc`, `path-033-parse-ca-extension-oid-wide-arc`, `path-033-parse-leaf-name-oid-wide-arc`, `path-033-parse-ca-eku-padded-purpose`, `parse-certificate-fields-time-leaf-not-after-fraction`, `parse-certificate-fields-time-intermediate-not-after-fraction`, `parse-certificate-fields-time-intermediate-not-after-fraction-rollover`, `parse-certificate-fields-time-intermediate-rollover-not-after-fraction`, `parse-certificate-fields-time-tsa-intermediate-not-after-fraction`, `parse-certificate-fields-time-tsa-intermediate-not-after-fraction-rollover`, `parse-certificate-fields-time-root-not-after-fraction`, `parse-certificate-fields-time-lifetime-intermediate-rollover`, `parse-certificate-fields-time-lifetime-intermediate-late-ca-usage`, `parse-certificate-fields-time-lifetime-intermediate-ca-usage-late`, `parse-certificate-fields-time-lifetime-chain-ca-usage-late`, `parse-certificate-fields-time-lifetime-chain-late-ca-usage`, `parse-certificate-fields-time-lifetime-leaf-not-before-exact`, `parse-certificate-fields-time-lifetime-intermediate-not-before-exact`, `parse-certificate-fields-time-lifetime-intermediate-not-before-early`, `parse-certificate-fields-time-intermediate-expired-then-not-after-fraction`, `parse-certificate-fields-time-lifetime-leaf-late-intermediate`, `parse-certificate-fields-time-lifetime-leaf-late-unknown-issuer`, `parse-certificate-fields-time-lifetime-wrongly-signed-intermediate-late`, `parse-certificate-fields-time-lifetime-intermediate-late`"
  - "`verify` cases that gain a certificate's `sha256`: `trust-003-root-v1`, `time-005-leaf-not-after-fraction`, `time-005-intermediate-not-after-fraction`, `time-005-intermediate-not-after-fraction-rollover`, `time-005-intermediate-not-after-fraction-rollover-revocation`, `time-005-intermediate-rollover-not-after-fraction`, `time-005-rdp-intermediate-not-after-fraction`, `time-005-rdp-intermediate-not-after-fraction-rollover`, `time-005-tsa-intermediate-not-after-fraction`, `time-005-tsa-intermediate-not-after-fraction-rollover`, `time-005-root-not-after-fraction`, `time-008-lifetime-intermediate-rollover`, `time-009-lifetime-intermediate-late-ca-usage`, `time-009-lifetime-intermediate-ca-usage-late`, `time-009-lifetime-chain-ca-usage-late`, `time-009-lifetime-chain-late-ca-usage`, `time-007-lifetime-rollover-revocation`, `time-011-lifetime-rollover-revoked-issuer`, `time-002-lifetime-leaf-not-before-exact`, `time-002-lifetime-intermediate-not-before-exact`, `time-002-lifetime-intermediate-not-before-early`, `time-014-fraction-expiry-after-expired-issuer`, `time-009-lifetime-leaf-late-revocation-unknown`, `time-009-lifetime-leaf-late-revoked`, `time-009-lifetime-leaf-late-unknown-issuer`, `time-011-lifetime-wrongly-signed-issuer-late`, `time-013-lifetime-not-valid-at-signing-details`, `time-013-lifetime-builder-not-yet-valid-names-leaf`"
done_when:
  - "`every_row_names_a_check_a_verify_case_makes_and_a_home_that_makes_it` (new) passes: each row of the table of homes names a `verify` case and an assertion that case makes and the rule counts; a `case:` home names a `parse` case on the same file that makes, at the pointer the row gives, an assertion of the same kind, of the same member of a certificate and with the same value, and of the same certificate where both cases assert its `sha256`; a `test:` home names a function that is in the tree; and a case the table names has a row for each of its counted checks. Its unit test `a_row_is_wrong_when_its_case_pointer_or_home_is_not_there` (new) gives it the wrong rows its comments name, and each is refused"
  - "`cargo test --locked --test repository every_counted_check_has_a_row -- --ignored` (new, on demand) passes: every counted check of every `verify` case has a row"
  - "the rule's unit test `the_rule_counts_decoded_members_and_not_what_names_or_bounds` (new) passes: it gives the rule one pointer of each kind it counts and each it leaves out, and shows that an asserted empty list or object is one check"
  - "each `case:` home reads the certificate its check reads: with every case's whole output written by `RSSIG_SPEC_REPORT=<file> cargo test --locked --test spec cli_conforms_to_committed_json_specification -- --exact`, the `sha256` of the report at the row's pointer in the `verify` case's output is the `sha256` at the home's certificate in the `parse` case's output, for every row; and each `sha256` a `verify` case gains is the one that output holds at that place. The record gives the script"
  - "each Rust test asserts, of the file its rows' cases read, the values those cases assert"
  - "each new `parse` case and each new Rust test fails against a copy of the engine in which the member it reads is changed, one mutation for each kind of member (a validity date, the version, basicConstraints, keyUsage, the purposes and criticality of extKeyUsage, `undecoded_extensions`, an attribute's `oid`, `name`, `asn1_tag`, `value` and `raw_value_hex`, a certificate extension's `oid`; a CRL's issuer, signature algorithm, and an extension's `oid`, `critical` and `value_der_hex`); the description lists them"
  - "`cargo test --locked --test spec` passes with the new cases, and CI's verdict report for the head lists no move"
  - "the tests of what changed pass, and CI's checks of the head are green"
ask_first: none
depends_on: []
touches: [CLI-T021, LIMIT-T043, LIMIT-T053, CLI-T001, INSPECT-T001, MSI-T001, PS-T001, RDP-T002, PATH-T070]
review: "opus: cases change"
risk: "high: it changes cases and adds a checking test"
milestone: 0.4.0
checked_against: 6270cec 2026-12-23
open_points: []
```

## The rule that counts

A check is counted when a `verify` case asserts, by `json`, `json_absent` or
`contains`, a decoded member under a certificate's report or a CRL's report.
The redesigned result writes a certificate as `{subject, sha256}` and a CRL
that an error names as `{sha256, issuer, this_update, next_update}`, the two
names as text ([limit-t043.md](limit-t043.md#the-library)), so every other
decoded member of a report needs a home before its step removes it.

- A certificate's report is `certificate`, an element of
  `embedded_certificates`, of a `chain` or of one of the three
  `certificates_...` lists of an error. Every member is counted but `sha256`,
  which stays, and `subject.display` and `subject.common_names`, which the
  text of `subject` takes over in the case itself.
- A CRL's report is an element of `crls` or the `crl` of an error's details.
  Every member is counted but `sha256`, `this_update` and `next_update`, which
  stay; `issuer.display` and `issuer.common_names`, which the text of `issuer`
  takes over; `role`, which goes and is no decoded field (TRUST-006: it is
  always `supplied`); and what CRL-065's bounds write or leave out, which is
  no decoded field either and which step 5 (LIMIT-T053) keeps or removes with
  its cases: `issuer_length`, `issuer_sha256`, `extensions_omitted`, an
  extension's `value_length` and `value_sha256`, and an assertion that
  `issuer`, `der_hex`, `revoked_certificates` or an extension's
  `value_der_hex` is absent.
- The design says of an element of `crls` only that it gains `pem` and loses
  `role`. Its `issuer.rdns`, `signature_algorithm` and `extensions` are
  counted all the same (53 of the 330 checks, in 8 cases): a home costs
  little, and a step that keeps the member leaves the row where it is, until the
  last step deletes the table.

Not counted, because they are no decoded field of a certificate or of a CRL's
header and another step moves or keeps them:

- an opaque certificate choice (CMS-012; `--include certificates`, step 3, and
  an accessor, step 4);
- `trust.required_eku` and `trust.lifetime_signing` (step 4's tests of the
  path), and `fractional_seconds`;
- `crl_entries`, which the design keeps as bounded today;
- the members of `revoked_after_signing` and `decided_without_next_update`,
  which become the warnings of those codes (step 4).

Not counted either, though they are decoded values of a certificate: what an
error's `details` hold outside a report, as `not_before`, `not_after` and
`present_ekus` (and an MSIX signer's `certificate_subject`, which no case
asserts). They are the error's own details: the design changes how an error
names a certificate and removes none of them.

## The counts

330 checks in 72 `verify` cases: 308 by `json`, 18 by `json_absent` and 4 by
`contains`; 202 of a certificate and 128 of a CRL.

| Home | Checks | `verify` cases |
| --- | --- | --- |
| a `parse` case that was there (3 cases) | 29 | |
| a new `parse` case (38 cases, one for each PE fixture) | 108 | |
| all `parse` cases | 137 | 52 |
| `engine/tests/x509.rs`: a root or a CRL the command is given as a file (12 files) | 138 | |
| `tests/cli/signer_certificates.rs`: a certificate of a file `parse` does not read (7 files) | 55 | |
| all Rust tests | 193 | 21 |

One case, `path-034-chain-with-universal-string-names-verifies`, has checks of
both kinds: `parse` prints the two certificates its file carries and not the
root.

## How each home was checked

The repository test compares a `parse` home with its check by file, kind,
member and value, and by the certificate's `sha256` where both cases assert
it. Where the `verify` case does not, that the home reads the same
certificate needs both cases' output, which the case runner writes whole:

```sh
RSSIG_SPEC_REPORT=/tmp/report.json cargo test --locked --test spec \
  cli_conforms_to_committed_json_specification -- --exact
```

```python
import csv, json, re
out = {r["id"]: r["output"] for r in json.load(open("/tmp/report.json"))["results"]}
cases = {c["id"]: c for c in json.load(open("tests/cases.json"))["cases"]}
def at(value, pointer):
    for token in pointer.strip("/").split("/"):
        value = value[int(token)] if isinstance(value, list) else value[token]
    return value
def report(pointer):  # the innermost report a pointer is under
    return re.match(r"(.*/(?:certificate|embedded_certificates/\d+|chain/\d+))(?:/|$)", pointer).group(1)
for case, kind, pointer, home in list(csv.reader(open("tests/decoded-field-homes.tsv"), delimiter="\t"))[1:]:
    if home.startswith("case:"):
        _, parse, there = home.split(":", 2)
        assert at(out[case], report(pointer))["sha256"] == at(out[parse], report(there))["sha256"], (case, pointer)
# each `sha256` a case asserts of a certificate is the one its output holds there
def hashes(value, pointer=""):
    if isinstance(value, dict):
        for name, member in value.items():
            if name == "sha256" and re.search(r"/(certificate|chain/\d+)$", pointer):
                yield pointer, member
            yield from hashes(member, f"{pointer}/{name}")
    elif isinstance(value, list):
        for number, element in enumerate(value):
            yield from hashes(element, f"{pointer}/{number}")
for case in cases.values():
    for pointer, value in hashes(case["expect"].get("json", {})):
        assert at(out[case["id"]], pointer)["sha256"] == value, (case["id"], pointer)
```

The second loop is what the case runner checks too: a `sha256` a case gains is
an assertion, and the case fails when the result holds another certificate
there.
