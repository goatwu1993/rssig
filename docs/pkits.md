# NIST PKITS harness

The Public Key Interoperability Test Suite (PKITS) is NIST's conformance
suite for X.509 certification path validation: 16 sections of test paths,
each with the result RFC 5280 section 6 requires. The harness in
[`pkits/`](../pkits/) (PATH-T038) runs every test through rssig's own path
builder (PATH-T028, [path builder](path-builder.md)), the one rssig uses since
PATH-T029, and webpki with the
[path differential](testing.md#path-differential) on, and through rssig's
trust step, and records each verdict beside the result PKITS expects of an
application that can do what rssig can (below). The
differential shows the two builders agree; PKITS says whether they are right.
It was a gate for the switch to rssig's builder (PATH-T029), and stays clean
after it.

It runs on demand (`make pkits`, [how](testing.md#nist-pkits-harness)), never
in `cargo test --locked` and not in CI, and the test data is not committed.
Six things fail a run: a difference between the two builders, a panic (a
difference the [CRL differential](testing.md#crl-differential) finds between
rssig's CRL reader and webpki's is one), a test the harness cannot read, a
search the path differential did not compare, a run whose rows carry CRLs
and whose CRL differential compared no CRL reading (CRL-T093), and any
disagreement between the run and the triage below
(`pkits/triaged.txt`). A triaged test is not a failure: the gate holds the
triage in place, it does not make rssig agree with PKITS. A difference
between the builders is never triaged.

## Sources

- **The tests and expected results.** "Public Key Interoperability Test Suite
  (PKITS): Certification Path Validation", NIST, version 1.0.1 of April 14,
  2011 (`PKITS.pdf`, published by NIST's PKI Testing project at
  <https://csrc.nist.gov/projects/pki-testing> beside the data): section 4
  holds the tests, section 3 the default settings. csrc.nist.gov is not
  reachable from where the table was written; the PDF was read from the copy
  apple-oss-distributions/Security vendors at
  `db15acbe6a7f257a859ad9a3bb86097bfe0679d9` (`SecurityTests/PKITS.pdf`,
  SHA-256 `506913f4b727704ee1b52b17aa472dc6fbcf01e41e7ad88ba505f29c1a74d9ea`,
  title page "Version 1.0.1, April 14, 2011"). The committed table
  [`pkits/expected.tsv`](../pkits/expected.tsv) has one row per test, named
  by its section number (`4.1.1`), or per numbered item of a test's procedure
  (`4.8.1.2`): 249 rows. Its tests, files and items were transcribed from
  `pkits_testcases-inl.h` of google/boringssl
  `20687c7c50164d5c6fb73e451ef7bfba7c77eec8` (`pki/testdata/nist-pkits/`),
  which that project generates from the PDF, and checked against the PDF
  text: all 224 test names match, and so does the result of every test whose
  procedure has one item. The conditional results (below) were written from
  the PDF. Three procedures differ from what the references list. The PDF
  gives only the default settings for 4.10.13, where BoringSSL adds items 2
  and 3, which the table keeps (judged with their inputs, below), and for
  4.8.15, where Bouncy Castle adds a second item,
  which the table does not. For 4.8.20 the PDF says "using the default
  settings" and only recommends initial-explicit-policy, where BoringSSL sets
  it and an initial policy set: the table follows the PDF.
- **The cross-check.** Bouncy Castle `e03fee0b`
  (`prov/src/test/java/org/bouncycastle/jce/provider/test/nist/NistCertPathTest2.java`,
  which quotes each test's section number, name and purpose): all 224 tests
  have the name and the expected result, for an application that processes
  policies, of the table. Bouncy Castle does, so it expects 4.8.4 and the
  other policyConstraints tests to fail. The reason each rejected path is
  expected to fail (the table's third column) is this harness's classification
  of the test. Bouncy Castle's expected exception messages are consistent with
  it (a revocation, a missing CRL, a subtree check, a path length, a policy
  tree) where it gives one; for the two name-chaining rows (4.3.1, 4.3.2) its
  message is a missing CRL, and for seven rows it expects a failure without
  naming it.
- **The test data.** NIST's `PKITS_data.zip` version 1.0.1: 405 certificates
  and 173 CRLs. [`pkits/corpus.sha256`](../pkits/corpus.sha256) pins the
  SHA-256 of each of the 578 files, and `pkits/run.sh` refuses a directory, a
  download or an archive in which any file differs. The digests were taken
  from pyca/cryptography `aaa284de8f1aba0dc35a2ba6e1807946b0e41413`
  (`vectors/cryptography_vectors/x509/PKITS_data/`), which is where
  `pkits/run.sh` downloads from, and every file is identical in google/boringssl
  at the commit above, whose README records the data as "version 1.0.1,
  fetched 2011-04-14" and as a United States Government work in the public
  domain. **Not verified:** the files against NIST's own archive, and so the
  archive has no pinned digest of its own; `make pkits PKITS_CORPUS=PKITS_data.zip`
  checks one against the same 578 digests. (The archive Heimdal vendors beside
  the 2004 PDF is that edition's data, RSA 1024 with SHA-1, and matches none.)
- **The edition.** Checked on the files: 400 of the 405 certificates have RSA
  2048 keys and SHA-256 with RSA signatures, and 171 of the 173 CRLs are
  signed with SHA-256 with RSA, all algorithms rssig verifies. The rest are
  the DSA tests of section 4.1 (4.1.4 to 4.1.6): five certificates and two
  CRLs with DSA keys or DSA with SHA-1 signatures. No file uses SHA-1 with
  RSA or an RSA key under 2048 bits. (The 2004 edition, which Bouncy Castle
  vendors, is RSA 1024 with SHA-1 throughout and would test nothing behind a
  signature.) No certificate carries an extended key usage.

## What rssig is asked

A PKITS test has no signed file. Each row is asked three times, with the
certificates and CRLs the test lists:

| Layer | What runs | Inputs |
| --- | --- | --- |
| The builders | `harness::compare_paths_reported` (features `chain-harness` and `path-differential`, in [`engine/src/harness.rs`](../engine/src/harness.rs)): rssig's builder and webpki on the files as given, not re-encoded, each path they build passed without rssig's check. What both report is recorded; any difference panics. | The end entity as the signer, the test's other certificates as candidates in the table's order, the trust anchor as the one configured root. No CRL. Usage codeSigning, which no PKITS certificate restricts. |
| The trust step | `harness::verify_chain_without_signer_usage`: the trust step every format runs on a signer after its signature verifies (`TrustStore::verify`), with revocation off. The signer's extension checks (PATH-006, PATH-013, PATH-014), digitalSignature when it has a keyUsage (PATH-008), the path search by both builders under the differential, and rssig's check of each candidate path (keyCertSign in each CA, PATH-008, and the rest of `PathEvaluator::check`). | The same, with the trust anchor loaded by `TrustStore::add_roots`. |
| The trust step with CRLs | The same call with revocation on: rssig's revocation check of every certificate on each candidate path. **This is rssig's verdict on the test.** | The same, and each CRL the test lists loaded with `TrustStore::add_crl`. |

One rule is not asked. PKITS end entities carry no extended key usage, and
before PATH-T054 the trust step rejected every signer without one (PATH-007),
so it would have rejected every test before any rule PKITS tests.
`verify_chain_without_signer_usage` lifts that one requirement, in the
test-only `chain-harness` feature and only for the usage it asks for
(anyExtendedKeyUsage, which no format asks); `verify_chain` and every product
build keep PATH-007
(`only_codesigning_and_the_harness_without_signer_usage_take_a_signer_without_an_eku`
in `engine/tests/chain_harness.rs`). The path is searched for
anyExtendedKeyUsage, so a certificate with an extended key usage would have
to list it; PKITS has none. Since PATH-T054 PATH-007 accepts, for code
signing, a signer without an extended key usage whose chain, root included,
carries none, which every PKITS path is; asking PKITS through the
code-signing trust step instead is PATH-T061.

Also not asked: a signature, CMS, a timestamp, a file format, the OS root
store, CRL retrieval, or a signing time (so no lifetime-signing rule).

**Policy inputs.** rssig fixes the four inputs of policy processing
(initial-policy-set, initial-explicit-policy, initial-policy-mapping-inhibit
and initial-inhibit-any-policy; PATH-027), and nothing public takes others.
An item that sets them (34 rows) is asked, in both trust layers, through
`harness::verify_chain_without_signer_usage_with_policy_inputs`, the same
trust step with those inputs, test-only like the rest of the harness; PKITS's
`NIST-test-policy-N` is 2.16.840.1.101.3.2.1.48.N. Those rows are judged
against PKITS's results but counted apart, as a reading of a run rssig itself
never makes.

**Validation time:** 2026-12-03T00:00:00Z for every test, the day of the
first triage. PKITS is written to be run at the current time: its ordinary
certificates and CRLs are valid from 2010-01-01 to 2030-12-31, the expired
ones ended by 2011-01-01 and the not yet valid ones begin in 2047, so any
time between 2011 and the end of 2030 gives the same results, and after 2030
every test fails.

## What PKITS expects of rssig

PKITS makes some results depend on what the application can process. rssig
processes certificate policies (PATH-027, since PATH-T039), but no name
constraint of the directoryName, rfc822Name or uniformResourceIdentifier form, no delta CRL,
and no reason-partitioned,
indirect, role-only (standing alone) or attribute certificate CRL. It matches
every distribution point name RFC 5280 matches (CRL-T126), so its reader's
rejection of an issuingDistributionPoint that names its point relative to the
issuer (CRL-056, CRL-T132), and a name x509-cert cannot decode (CRL-T130),
are counted as disagreements, not as a missing capability. The result
that applies to it is the one PKITS gives an application without each of
those and with policy processing (`CAPABILITIES` in `pkits/src/main.rs`; the
table writes both results, `<with>|<without>:<capability>`), or, where neither
PKITS nor a requirement it tests settles one (4.15.2 to 4.15.10), this
harness's own reading:

- **Certificate policies (4.8 to 4.12).** rssig processes policies, so each
  row's result is PKITS's for an application that does: 4.8.4, 4.8.5, 4.8.7,
  4.8.8, 4.8.9 and 4.8.12, whose requireExplicitPolicy leaves no valid policy,
  are invalid ("If the application can not process the policyConstraints
  extension, then the path should validate successfully" no longer applies),
  and every row of 4.9 to 4.12 has its own result, not the rejection of a
  critical extension rssig does not process. For 4.8.19 the PDF also lets an
  application reject the path, whose user notice is over 200 characters;
  rssig accepts it (PATH-028 does not check the length).
- **Name constraints (4.13).** "If a certificate includes a nameConstraints
  extension that includes a permitted or excluded subtree for a name form for
  which the application can not process name constraints, and a name of that
  name form appears in the subject field or subjectAltName extension or a
  subsequent certificate, then the application must reject the path." Every
  path constrained by a directoryName, rfc822Name or URI subtree has a name
  of that form below the constraint (checked on the certificates), so each is
  invalid for rssig; the DNS rows keep their result.
- **Distribution points (4.14).** "If an application is unable to determine
  the status of a certificate in one or more of the tests below as a result
  of being unable to process all aspects of the cRLDistributionPoints
  extension or issuingDistributionPoint extension, then the application must
  reject the path or provide a warning to the user that it is unable to
  determine the status of the certificate." rssig matches a distribution
  point by every name RFC 5280 matches (CRL-010, since CRL-T126), so the rows
  that need only that (4.14.1 to 4.14.9) keep their result; of those, 4.14.5
  to 4.14.8 name their point relative to the issuer in the CRL's
  issuingDistributionPoint, which rssig's reader rejects (CRL-056, CRL-T132),
  and are judged and triaged against PKITS's result. Every other row of 4.14
  but 4.14.10 needs a reason-partitioned, indirect, role-only or attribute
  certificate CRL (checked on the certificates and CRLs), so each is invalid
  for rssig, its status undetermined. 4.14.10 has a complete CRL without an
  issuingDistributionPoint and keeps its result.
- **Delta CRLs (4.15).** "Applications that can not process the
  deltaCRLIndicator extension should reject the path in the first test since
  the CRL issued by the intermediate CA includes a critical extension that the
  application can not process. The remaining tests in this section are only
  relevant to those applications that can process the deltaCRLIndicator
  extension." So PKITS gives no result for rssig there. The harness keeps them
  as regression expectations of its own (`~` in the table, its result and its
  reason): each test carries a non-critical FreshestCRL, which an application
  that does not process delta CRLs ignores, so it decides by the complete CRL
  alone (PKITS says the same of any application: "According to X.509, the
  application may decide based on local policy whether to obtain and check"
  such a CRL). So 4.15.4 (listed only in the delta CRL) is valid and 4.15.5
  (on hold in the complete CRL, released by the delta CRL) invalid, and the
  others keep PKITS's result. These rows are judged and triaged like any
  other, so a change in rssig's verdict fails the run, but they are counted
  apart from PKITS's results: they are this harness's reading, not NIST's.

When rssig gains a capability, its entry in `CAPABILITIES` changes in the
same change, and every row whose verdict then moves fails the run until its
triage changes.

## How a test is judged

- **Judged against PKITS's results** (206 rows): every row that applies to
  rssig, PKITS gives a result for, and sets no input.
- **Judged against this harness's own reading** (9 rows): 4.15.2 to 4.15.10,
  counted apart.
- **Judged with the inputs the test sets** (34 rows): the items of 4.8, 4.10
  and 4.12 that set a policy input, asked through the test-only entry that
  takes it and judged against PKITS's results, counted apart.

A row that is not judged still runs through all three layers under the path
differential: the builders must agree on its certificates whatever the
verdict.

A judged row is one of the following, where "PKITS" reads as the
harness's own reading for a row of 4.15.2 to 4.15.10:

- **Agree:** rssig accepts a valid path, or rejects an invalid one for the
  reason PKITS names (for rssig).
- **Fail-open:** PKITS expects a rejection and rssig accepts.
- **Fail-closed:** PKITS expects the path to validate and rssig rejects.
- **Rejected for another reason:** both reject, and rssig's rejection is not
  the reason PKITS names. "Rejected, so it agrees" is not enough: a path
  rssig rejects for an unrelated rule says nothing of the rule the test is
  for.

The table gives each invalid row its reason, and the harness holds the
rejections of rssig that are that reason (`REASONS` in `pkits/src/main.rs`).
A rejection is named by its error code, then `details.reason` when it has
one, or `details.failure`, the path builder's failure, for a
`certificate_chain_invalid` from the search or from a signer neither builder
reads (LIB-T021); `invalid_key_usage`, one code
for three rules, is named with its stage:

| PKITS's reason | Meaning | rssig's rejection |
| --- | --- | --- |
| `signature` | A certificate's signature does not verify | `certificate_chain_invalid:invalid_signature` |
| `not-yet-valid`, `expired` | Outside the validity period | `certificate_not_yet_valid`, `certificate_expired` |
| `name-chaining` | No issuer has the certificate's issuer name | `untrusted_root` |
| `not-a-ca` | An issuer has no basicConstraints, or cA false | `certificate_chain_invalid:end_entity_used_as_ca` |
| `path-length` | A pathLenConstraint is exceeded | `certificate_chain_invalid:path_length_constraint_violated` |
| `key-usage` | An issuer's keyUsage lacks keyCertSign | `invalid_key_usage:certificate_chain` |
| `name-constraints` | A name is outside the permitted subtrees or inside an excluded one | `certificate_chain_invalid:name_constraint_violation` |
| `unknown-critical-extension` | A critical extension that is not processed | `certificate_chain_invalid:unknown_critical_extension` (the signer), `certificate_chain_invalid:unsupported_critical_extension` (an issuer) |
| `policy` | Certificate policy processing leaves no valid policy, or maps anyPolicy | `certificate_chain_invalid:no_valid_policy`, `certificate_chain_invalid:any_policy_mapped` (PATH-027) |
| `revoked` | A CRL that covers the certificate lists it | `certificate_revoked` |
| `no-crl` | No CRL of the certificate's issuer is given | `revocation_unknown` |
| `crl-unprocessable` | For rssig, in 4.14: the status cannot be determined because a distribution point or CRL form it needs is one rssig does not process | only the rejections of a capability the row lacks (`CAPABILITY_REJECTIONS` in `pkits/src/main.rs`), per capability: `crl-distribution-point-names`: `revocation_unknown`, `invalid_crl:issuing_distribution_point`, `invalid_crl:distribution_point_scope`; `reason-partitioned-crls`: `invalid_crl:revocation_reasons_partitioning`; `indirect-crls`: `invalid_crl:indirect_crl`, `revocation_unknown`; `role-only-crls`: `invalid_crl:issuing_distribution_point`; `attribute-certificate-crls`: `invalid_crl:malformed_extensions` |
| `crl-scope` | The issuer's CRLs do not cover the certificate: another distribution point, another kind of certificate, some reasons only, a CRL issuer the certificate does not name | `revocation_unknown`, `invalid_crl:distribution_point_scope` (a CRL scoped to a point, for a certificate that lists none: CRL-009) |
| `crl-signature` | The CRL's signature does not verify | `invalid_crl_signature` |
| `crl-stale` | The CRL's nextUpdate has passed | `crl_expired` |
| `crl-critical-extension` | The CRL, or its entry for the certificate, has a critical extension that is not processed | `invalid_crl:unknown_critical_extension`, `invalid_crl:delta_crl` (a deltaCRLIndicator, which marks a delta CRL rssig does not process) |
| `crl-sign` | The CRL's issuer has a keyUsage without cRLSign | `invalid_key_usage:revocation` |
| `crl-issuer-revoked` | The certificate of the key that signed the CRL is revoked | none: rssig takes no CRL signed by another key than the path's issuer key |
| `delta-without-base` | The only CRL is a delta CRL | `invalid_crl:delta_crl` |

The layer counts too. The reasons
from `signature` to `policy` must be rejected by the path rules, that is by
the trust step without CRLs as well, and for that reason there too; those
from `revoked` on must be
rejected by the revocation check alone, the trust step without CRLs
accepting the path. The same rejection from the other layer is another
reason.

A panic in any layer is recorded with its message and fails the run; a panic
of the path differential is reported as a difference between the builders.
A file of the test that is missing fails the run too, and is never counted as
a rejection. A root or CRL that `TrustStore` does not load is rssig's
rejection (`trust_load:<kind>:<code>`); none occurs.

**Proof that the differential ran.** For each row the harness reads what the
path differential compared on its thread, layer by layer. A row fails the
run when a layer accepted the path without a compared accepted search, when
the builders' layer compared no search (unless neither builder read the
signer, which is compared as a reading), when a trust step rejected the path
after a search and none was compared, or when a search was skipped. Whether
a trust step searched is read from its rejection, not from the
differential's counts: only a file that does not load or decode, a check of
the signer alone, and a signer neither builder reads come before the search (an extension defect is taken for the signer's); and
a signer the differential compared must be followed by a compared search. A
search that reads a certificate with a critical policy extension, which
webpki rejects by design, is compared with the differential's prediction
(PATH-027, [testing](testing.md#path-differential)) and counts as compared.

## Triage of 2026-12-08

Corpus: pyca/cryptography `aaa284de8f1aba0dc35a2ba6e1807946b0e41413`
`PKITS_data`, every file with its pinned digest. rssig with PATH-T039's
policy processing (PATH-027), on main `9d28064`, with this harness; the
counts below are of the run of 2026-12-15 on PR #277's head (PATH-037),
which moved 4.3.3, 4.3.4, 4.3.5, 4.3.10 and 4.3.11 from fail-closed to agree
and changed no other row, and of the run on PR #281's head (CRL-T126's
distribution point names), which moved 4.5.3 and 4.14.1 to 4.14.9. (The
triage of 2026-12-03 judged every row against PKITS's result for an
application that processes policies, delta CRLs, every name form and every
distribution point and CRL form, which is not rssig: it counted four
fail-open rows that PKITS's text allows, and fail-closed rows of 4.13 and
4.14 that it requires. The run before PATH-T039 judged 233 rows against
PKITS's results, as an application without policy processing: 195 agreed,
103 of them only because rssig lacked a capability, 52 of those in 4.9 to
4.12; none was fail-open, 23 failed closed and 15 were rejected for another
reason.)

| | Tests |
| --- | ---: |
| Rows of the table | 249 |
| Judged for rssig against PKITS's results | 206 |
| rssig agrees with PKITS | 161 |
| of them, only because rssig lacks a capability | 37 |
| rssig fail-open | 0 |
| rssig fail-closed | 19 |
| rssig rejects for another reason than PKITS names | 26 |
| Judged against this harness's own reading, not PKITS's | 9 |
| of them: agree, fail-open, fail-closed, other reason | 6, 0, 2, 1 |
| Not judged: applies only with a capability rssig lacks | 0 |
| Judged with the inputs the test sets, through the test-only entry | 34 |
| of them: agree, fail-open, fail-closed, other reason | 32, 0, 1, 1 |
| The two builders differ | 0 |
| Panics | 0 |
| Not read by the harness | 0 |

| Section | Tests | Judged | Agree | Fail-open | Fail-closed | Other reason | Own reading | With inputs | Not judged |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 4.1 Signature verification | 6 | 6 | 2 | 0 | 2 | 2 | 0 | 0 | 0 |
| 4.2 Validity periods | 8 | 8 | 7 | 0 | 1 | 0 | 0 | 0 | 0 |
| 4.3 Verifying name chaining | 11 | 11 | 10 | 0 | 1 | 0 | 0 | 0 | 0 |
| 4.4 Basic certificate revocation tests | 21 | 21 | 18 | 0 | 1 | 2 | 0 | 0 | 0 |
| 4.5 Verifying paths with self-issued certificates | 8 | 8 | 1 | 0 | 3 | 4 | 0 | 0 | 0 |
| 4.6 Verifying basic constraints | 17 | 17 | 10 | 0 | 4 | 3 | 0 | 0 | 0 |
| 4.7 Key usage | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| 4.8 Certificate policies | 35 | 16 | 13 | 0 | 1 | 2 | 0 | 19 | 0 |
| 4.9 Require explicit policy | 8 | 8 | 5 | 0 | 1 | 2 | 0 | 0 | 0 |
| 4.10 Policy mappings | 23 | 9 | 9 | 0 | 0 | 0 | 0 | 14 | 0 |
| 4.11 Inhibit policy mapping | 11 | 11 | 6 | 0 | 1 | 4 | 0 | 0 | 0 |
| 4.12 Inhibit any policy | 11 | 10 | 6 | 0 | 2 | 2 | 0 | 1 | 0 |
| 4.13 Name constraints | 38 | 38 | 37 | 0 | 0 | 1 | 0 | 0 | 0 |
| 4.14 Distribution points | 35 | 35 | 29 | 0 | 2 | 4 | 0 | 0 | 0 |
| 4.15 Delta-CRLs | 10 | 1 | 1 | 0 | 0 | 0 | 9 | 0 | 0 |
| 4.16 Private certificate extensions | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| Total | 249 | 206 | 161 | 0 | 19 | 26 | 9 | 34 | 0 |

**The two builders never differ but where they must.** The path
differential compared 270 accepted and 292 rejected searches and 743 signer
readings over the 249 rows (the run of 2026-12-15, PATH-T032), judged or not, and skipped none. 174 searches
were compared with a prediction (a predicted difference): those that read a
certificate with a critical policy extension, which rssig processes
(PATH-027) and webpki 0.103.16 rejects, and since PATH-037 (2026-12-15) the
15 of 4.3.3, 4.3.4, 4.3.5, 4.3.10 and 4.3.11, whose names are the same as
OpenSSL compares names and not the same bytes, which webpki tells apart; in
each, webpki did exactly what rssig's builder with that reading undone
predicts. On every other search,
of every file of the suite, as given and re-encoded, with and without
rssig's check and its revocation verdicts, rssig's builder reads, searches,
accepts and reports as webpki does.
The CRL differential (CRL-T093) compared 566 admitted and 50 rejected CRL
readings on 2026-12-08, with no difference: rssig's CRL reader reads every
CRL the rows' trust steps load (those whose issuer names a root or a
supplied certificate) as webpki does.

**Policy processing against Bouncy Castle.** Bouncy Castle e03fee0b
(`NistCertPathTest2.java`) expects the same verdict as PKITS on every row of
4.8 to 4.12 it runs (87; it runs 4.10.13 with the default settings only, and
adds a second item to 4.8.15 that the table does not have). rssig's verdict
differs from Bouncy Castle's on 4.8.6.1, 4.8.6.2 (the end entity is a CA,
PATH-003) and 4.9.6, 4.11.7, 4.12.7, 4.12.9 (a self-issued key rollover whose
CRL rssig does not use, CRL-007), all of them rejections of valid paths, each
listed below; on every other row of those sections the two agree.

**What the agreement is worth.** 37 of the 161 agreeing rows agree only
because rssig lacks a capability and rejects or ignores what it cannot
process, as PKITS requires of such an application: 23 of 4.14 (a
reason-partitioned, indirect, role-only or attribute certificate CRL, each
accepting only the rejections that form's absence produces), 13 of 4.13 (a name form; the 19 invalid rows there
under such a form it would reject either way) and 4.15.1 (a delta CRL as an
unprocessed critical extension). They are no evidence for name constraints
beyond DNS, or for reason partitions, indirect CRLs or delta CRLs. The
other 124 are the suite's core: signatures, validity, name chaining (by
OpenSSL's name comparison since PATH-037), basicConstraints and path length, keyCertSign and cRLSign, DNS name
constraints, unknown critical extensions, certificate policies (4.8 to 4.12,
with rssig's fixed inputs; 32 more rows agree with the inputs their tests
set), revocation by a complete CRL of the path's issuer key (revoked,
missing, stale, bad signature, unknown critical extension, wrong issuer),
and partitions matched by a distribution point name (4.5.3, 4.14.1 to
4.14.4, 4.14.9, since CRL-T126).

One of those is weaker than its count: 4.6.16 exceeds its path length with a
self-issued CA on the path, which both builders count against
pathLenConstraint, so the valid rows beside it (4.6.15, 4.6.17) fail closed
for that count, and 4.6.16 would be rejected without its real violation. The
harness cannot tell it from a rule that was evaluated: rssig reports the same
rejection either way. TEST-T036 tracks that.

The rows of 4.8, 4.10 and 4.12 judged with their inputs are listed below with
the others; 4.8.6.2 (fail-closed) and 4.8.6.3 (other reason) are the two that
disagree, both for the end entity that is a CA (PATH-003).

### Fail-open

PKITS expects a rejection and rssig accepts.

| Test | rssig | Entry or task | Why |
| --- | --- | --- | --- |

None. The four rows of 4.8 that the triage of 2026-12-03 counted here (4.8.4,
4.8.5, 4.8.9, 4.8.12), which PKITS lets an application without policy
processing accept, rssig now rejects for their policies (PATH-027).

### Fail-closed

PKITS expects the path to validate and rssig rejects. Both builders reject
each row that the path decides.

| Test | rssig | Entry or task | Why |
| --- | --- | --- | --- |
| `4.1.4`, `4.1.5` | `certificate_chain_invalid:unsupported_signature_algorithm` | PATH-021, ALG-005 | The CA and the end entity have DSA keys and DSA with SHA-1 signatures, which rssig does not verify ([boundaries](boundaries.md)). Deliberate; PATH-021 says how the builder reports it, and [ALG-005](alg.md#alg-005-a-signature-is-rsa-pkcs1-v15-or-ecdsa-with-the-signers-own-digest-and-any-other-is-unsupported) which signature algorithms are supported. |
| `4.2.3` | `invalid_certificate` | PATH-T041 | The end entity's notBefore is 1950-01-01 as a UTCTime. x509-cert does not decode a time before 1970, so the harness's decode fails (`invalid_certificate`), and both builders refuse it too (`BadDerTime`). PATH-020 holds the rule, which PATH-T041 changes. |
| `4.3.6` | `certificate_chain_invalid:trailing_data` | PATH-T052 | The CA and end entity carry issuerUniqueID and subjectUniqueID, which both builders refuse to read (`trailing_data` after the certificate's extensions, on the signer), as webpki does. |
| `4.4.19` | `revocation_unknown` | CRL-042, CRL-T092 | The CA has one certificate for signing certificates and another, with another key, for signing CRLs. rssig authenticates a CRL under the path's issuer key only; a CRL of the same name whose authorityKeyIdentifier names another key is another issuer's and is set aside (CRL-042), so the end entity has no CRL. A new finding: CRL-T092. |
| `4.5.1` | `revocation_unknown` | CRL-007, CRL-T092 | A key rollover: the end entity is issued under the CA's old key and the only CRL is signed by the new one. Each certificate uses its own key's CRL (CRL-007), so the end entity has none. CRL-T092. |
| `4.5.4`, `4.5.6` | `invalid_crl:distribution_point_scope` | CRL-009, CRL-T092 | The only CRL under the key that issued the end entity is scoped to a distribution point, and the end entity lists none (CRL-009); the full CRL is signed by the CA's other key, which rssig does not use for it. CRL-T092. |
| `4.14.5`, `4.14.7` | `invalid_crl:issuing_distribution_point` | CRL-056, CRL-T132 | The CRL's issuingDistributionPoint names its point relative to the issuer (`nameRelativeToCRLIssuer`), which rssig's CRL reader rejects as webpki does (CRL-056), so the end entity has no usable CRL. OpenSSL and Bouncy Castle expand the name and use the CRL. CRL-T132. |
| `4.6.8`, `4.6.14`, `4.8.6.1`, `4.8.6.2` | `certificate_chain_invalid:ca_used_as_end_entity` | PATH-003 | The end entity is a CA certificate, and a CA certificate cannot sign (PATH-003). Deliberate: every PKITS path ends at the certificate rssig would take as the signer. (4.8.6.2 is judged with its initial policy set.) |
| `4.9.6`, `4.11.7`, `4.12.7`, `4.12.9` | `revocation_unknown` | CRL-007, CRL-T092 | A self-issued key rollover in the path, which the policy rules let through (counted as Bouncy Castle and RFC 5280 section 6.1.4 (h) count it). The certificate below the self-issued one is issued under the CA's new key and the only CRL is signed by the old one (or the reverse), so it has no CRL of its own key (CRL-007), as in 4.5.1. CRL-T092. Before PATH-T039 each was rejected for its critical policy extension. |
| `4.6.15`, `4.6.17` | `certificate_chain_invalid:invalid_signature` | PATH-T036 | A self-issued intermediate: rssig's builder, as webpki, counts it against pathLenConstraint, where RFC 5280 section 6.1.4 (l) exempts it. The search then reports the signature failure of the path without that certificate, which ranks higher. |

### Rejected for another reason

Both PKITS and rssig reject, and rssig's rejection is not the reason PKITS
names (for rssig), so the row is no evidence for the rule it tests.

| Test | rssig | Entry or task | Why |
| --- | --- | --- | --- |
| `4.1.2` | `certificate_chain_invalid:bad_der` | PATH-017 | PKITS: an invalid signature on the CA certificate. The corruption is in the first octet of the signature BIT STRING, its count of unused bits (1, not 0), so both builders refuse to read the certificate (`BadDer`) before any signature is verified (PATH-017). |
| `4.1.6` | `certificate_chain_invalid:bad_der` | PATH-017 | PKITS: an invalid DSA signature on the end entity. The same corruption of the BIT STRING, so the signer does not read (`invalid signer certificate: a certificate is not valid DER`); a DSA signature would not verify either (4.1.4). |
| `4.4.20`, `4.4.21` | `revocation_unknown` | CRL-042, CRL-T092 | PKITS: the end entity is revoked in the CRL the CA's CRL-signing key signs (4.4.20), or that key's certificate is itself revoked (4.4.21). rssig sets the CRL aside as another key's (CRL-042) and reports no status. CRL-T092. |
| `4.5.2` | `revocation_unknown` | CRL-007, CRL-T092 | PKITS: revoked in the CRL the CA's new key signs. The end entity is issued under the old key and uses only that key's CRL (CRL-007), so it has none. CRL-T092. |
| `4.5.5`, `4.5.7` | `invalid_crl:distribution_point_scope` | CRL-009, CRL-T092 | PKITS: revoked in the full CRL the CA's other key signs. rssig stops at the point-scoped CRL under the issuing key (CRL-009). CRL-T092. |
| `4.5.8` | `certificate_chain_invalid:invalid_signature` | PATH-003, PATH-025 | PKITS: the end entity is signed by the CA's CRL-signing certificate, whose keyUsage has no keyCertSign. Both builders reject that certificate as an issuer because it is no CA (PATH-003), and the path through the CA's other certificate fails its signature; the search reports the signature failure, which ranks higher (PATH-025). |
| `4.6.6`, `4.6.10`, `4.6.12`, `4.8.6.3`, `4.8.7`, `4.8.8`, `4.12.10`, `4.14.11`, `4.14.13` | `certificate_chain_invalid:ca_used_as_end_entity` | PATH-003 | PKITS: a path length, a policy the path does not keep (4.8.6.3 with its initial policy set, 4.8.7, 4.8.8, 4.12.10), or for rssig a role-only CRL (4.14.11, 4.14.13) it does not process, that the path breaks. The end entity is a CA certificate, which cannot sign (PATH-003), and that ranks first, so the rule PKITS tests is never reached. |
| `4.14.6`, `4.14.8` | `invalid_crl:issuing_distribution_point` | CRL-056, CRL-T132 | PKITS: revoked in (4.14.6), or out of the scope of (4.14.8), a CRL whose issuingDistributionPoint names its point relative to the issuer, which rssig's CRL reader rejects (CRL-056). CRL-T132. |
| `4.9.7`, `4.9.8`, `4.11.8`, `4.11.9`, `4.11.10`, `4.11.11`, `4.12.8` | `revocation_unknown` | CRL-007, CRL-T092 | PKITS: the policies of a path with a self-issued certificate leave no valid policy. With its CRLs the path has a certificate without a CRL of its own key, as in 4.12.7 (CRL-007), which rssig reports first: its policy check runs after revocation (PATH-027). Without CRLs the trust step reports another candidate's signature failure, which ranks above a policy rejection (PATH-025). CRL-T092. |
| `4.13.19` | `certificate_chain_invalid:invalid_signature` | PATH-T036 | PKITS, for rssig: a name under a directoryName constraint, which an application that cannot process that form must reject. Both builders also apply the constraint to the self-issued intermediate, which RFC 5280 section 6.1.3 (b) exempts, and the search reports the signature failure of the path without that certificate, which ranks higher. |

### Against this harness's own reading

The rows of 4.15.2 to 4.15.10 that differ from this harness's reading (by
the complete CRL alone), which PKITS does not give for an application like
rssig. They are not counted as PKITS's fail-closed or other reason.

| Test | Class | rssig | Entry or task | Why |
| --- | --- | --- | --- | --- |
| `4.15.4` | fail-closed | `certificate_revoked` | CRL-016, CRL-T079 | Only the delta CRL lists the certificate; the complete CRL, which is current, does not. An application that does not check delta CRLs decides by the complete CRL and accepts the path. rssig takes the delta CRL's listing, the newest, as revoking (CRL-016). CRL-T079 adds delta CRLs. |
| `4.15.7` | fail-closed | `certificate_revoked` | CRL-T076 | Only the delta CRL names the certificate, with removeFromCRL, and the complete CRL does not list it, so the path validates with delta CRLs or without them. rssig takes the delta entry as revoking beside the complete CRL. Already decided, not yet done: CRL-T076. |
| `4.15.10` | other-reason | `invalid_crl:delta_crl` | CRL-012, CRL-T079 | By the complete CRL alone: its nextUpdate has passed, so without delta CRLs there is no current status. rssig reports the delta CRL it cannot use rather than the stale complete CRL (CRL-012). CRL-T079 adds delta CRLs. |

## Changing the triage

`pkits/triaged.txt` lists every row above as `<test> <class> <rssig's verdict>
<references>`, those against this harness's own reading included, and the list
is exact: `make pkits` fails on a row that disagrees with PKITS, or with the
harness's reading where neither PKITS nor a requirement it tests settles the
result for rssig (4.15.2 to 4.15.10), and is not listed, and on a line whose
row now agrees, or disagrees in another class or with another verdict. A row
of 4.9 to 4.12 that rssig comes to accept is fail-open there. A change that
moves a row changes its line and its table row here in the same change; a test
of the pkits crate fails when the list and these tables differ, and when a
reference is not a decision entry under `docs/` or an open task in `TODO.md`.
A fail-open row is added only with the entry that allows it or the task that
decides it.

## A CI job

The harness is not in CI: the owner decides CI changes. A job would be the
`x509-limbo` workflow with `pkits` for `limbo`: on a pull request or a push
to `main` that touches `engine/`, `pkits/`, the root `Cargo.toml` or
`Cargo.lock`, the `Makefile` or the workflow itself, weekly, and by manual
dispatch; restore `target/pkits/corpus-<commit>` from a cache keyed by the
commit `pkits/run.sh` pins, run `make pkits`, and upload
`target/pkits/summary.md` and `results.jsonl`. It would be the second job
that downloads test data (578 small files from raw.githubusercontent.com,
about 8 seconds uncached). `make lint` already runs `make pkits-lint` in CI,
which needs neither the corpus nor the network.
