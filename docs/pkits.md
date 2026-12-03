# NIST PKITS harness

The Public Key Interoperability Test Suite (PKITS) is NIST's conformance
suite for X.509 certification path validation: 16 sections of test paths,
each with the result RFC 5280 section 6 requires. The harness in
[`pkits/`](../pkits/) (PATH-T038) runs every test through rssig's own path
builder (PATH-T028, [path builder](path-builder.md)) and webpki with the
[path differential](testing.md#path-differential) on, and through rssig's
trust step, and records each verdict beside PKITS's expected one. The
differential shows the two builders agree; PKITS says whether they are right.
It is a gate for the switch to rssig's builder (PATH-T029).

It runs on demand (`make pkits`, [how](testing.md#nist-pkits-harness)), never
in `cargo test --locked` and not in CI, and the test data is not committed.
Five things fail a run: a difference between the two builders, a panic, a
test the harness cannot read, a search the path differential did not compare,
and any disagreement between the run and the triage below
(`pkits/triaged.txt`). A triaged test is not a failure: the gate holds the
triage in place, it does not make rssig agree with PKITS. A difference
between the builders is never triaged.

## Sources

- **The tests and expected results.** "Public Key Interoperability Test Suite
  (PKITS): Certification Path Validation", NIST (`PKITS.pdf`, published by
  NIST's PKI Testing project at <https://csrc.nist.gov/projects/pki-testing>,
  beside the data; the version that goes with test data 1.0.1): section 4
  holds the tests, section 3 the default settings. The committed table
  [`pkits/expected.tsv`](../pkits/expected.tsv) has one row per test, named
  by its section number (`4.1.1`), or per numbered item of a test's procedure
  (`4.8.1.2`): 249 rows. csrc.nist.gov was not reachable from where the table
  was written, so it was not transcribed from the PDF itself: it was
  transcribed from `pkits_testcases-inl.h` of google/boringssl
  `20687c7c50164d5c6fb73e451ef7bfba7c77eec8`
  (`pki/testdata/nist-pkits/`), which that project generates from the text of
  `PKITS.pdf` with its `generate_tests.py` (test number, name, certificates,
  CRLs, inputs and expected result of every test and item), and then checked
  against Bouncy Castle (below). **Not verified:** the rows against the PDF.
- **The cross-check.** Bouncy Castle `e03fee0b`
  (`prov/src/test/java/org/bouncycastle/jce/provider/test/nist/NistCertPathTest2.java`,
  which quotes each test's section number, name and purpose): all 224 tests
  have the name and the expected result of the table, for every item of the
  procedure both list. Two tests differ in which items are listed, neither in
  a judged row: Bouncy Castle adds an item to 4.8.15 (initial-policy-set
  NIST-test-policy-2, expected to fail) that the table does not have, and has
  only the first of the table's three items of 4.10.13. The reason each
  rejected path is expected to fail (the table's third column) is this
  harness's own reading of the test. Bouncy Castle's expected exception
  messages are consistent with it (a revocation, a missing CRL, a subtree
  check, a path length, a policy tree) where it gives one; for the two
  name-chaining rows (4.3.1, 4.3.2) its message is a missing CRL, and for
  seven rows it expects a failure without naming it.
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
  checks one against the same 578 digests.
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

One rule is not asked. PKITS end entities carry no extended key usage, and an
Authenticode signer must list its usage explicitly (PATH-007), so the
ordinary trust step would reject every test before any rule PKITS tests.
`verify_chain_without_signer_usage` lifts that one requirement, in the
test-only `chain-harness` feature and only for the usage it asks for
(anyExtendedKeyUsage, which no format asks); `verify_chain` and every product
build keep it (`only_the_harness_without_signer_usage_takes_a_signer_without_an_eku`
in `engine/tests/chain_harness.rs`). The path is searched for
anyExtendedKeyUsage, so a certificate with an extended key usage would have
to list it; PKITS has none.

Also not asked: a signature, CMS, a timestamp, a file format, the OS root
store, CRL retrieval, a signing time (so no lifetime-signing rule), or any
input to policy processing: rssig has no initial-policy-set,
initial-explicit-policy, initial-policy-mapping-inhibit or
initial-inhibit-any-policy.

**Validation time:** 2026-12-03T00:00:00Z for every test, the day of the
first triage. PKITS is written to be run at the current time: its ordinary
certificates and CRLs are valid from 2010-01-01 to 2030-12-31, the expired
ones ended by 2011-01-01 and the not yet valid ones begin in 2047, so any
time between 2011 and the end of 2030 gives the same results, and after 2030
every test fails.

## How a test is judged

- **Judged** (176 rows): sections 4.1 to 4.8 and 4.13 to 4.16, under the
  default settings.
- **Not judged: no policy tree** (53 rows): every row of sections 4.9 to 4.12
  (requireExplicitPolicy, policy mappings, inhibitPolicyMapping,
  inhibitAnyPolicy). Their expected results follow from policy processing,
  which rssig does not do.
- **Not judged: an input rssig does not take** (20 rows): the items of
  section 4.8 that set an initial policy set or initial-explicit-policy.

A row that is not judged still runs through all three layers under the path
differential: the builders must agree on its certificates whatever the
verdict.

A judged row is one of:

- **Agree:** rssig accepts a valid path, or rejects an invalid one for the
  reason PKITS names.
- **Fail-open:** PKITS expects a rejection and rssig accepts.
- **Fail-closed:** PKITS expects the path to validate and rssig rejects.
- **Rejected for another reason:** both reject, and rssig's rejection is not
  the reason PKITS names. "Rejected, so it agrees" is not enough: a path
  rssig rejects for an unrelated rule says nothing of the rule the test is
  for.

The table gives each invalid row its reason, and the harness holds the
rejections of rssig that are that reason (`REASONS` in `pkits/src/main.rs`).
A rejection is named by its error code, then `details.reason` when it has
one, or the path builder's error for a `certificate_chain_invalid` from the
search or from a signer neither builder reads; `invalid_key_usage`, one code
for three rules, is named with its stage:

| PKITS's reason | Meaning | rssig's rejection |
| --- | --- | --- |
| `signature` | A certificate's signature does not verify | `certificate_chain_invalid:InvalidSignatureForPublicKey` |
| `not-yet-valid`, `expired` | Outside the validity period | `certificate_not_yet_valid`, `certificate_expired` |
| `name-chaining` | No issuer has the certificate's issuer name | `untrusted_root` |
| `not-a-ca` | An issuer has no basicConstraints, or cA false | `certificate_chain_invalid:EndEntityUsedAsCa` |
| `path-length` | A pathLenConstraint is exceeded | `certificate_chain_invalid:PathLenConstraintViolated` |
| `key-usage` | An issuer's keyUsage lacks keyCertSign | `invalid_key_usage:certificate_chain` |
| `name-constraints` | A name is outside the permitted subtrees or inside an excluded one | `certificate_chain_invalid:NameConstraintViolation` |
| `unknown-critical-extension` | A critical extension that is not processed | `certificate_chain_invalid:unknown_critical_extension` (the signer), `certificate_chain_invalid:UnsupportedCriticalExtension` (an issuer) |
| `policy` | Certificate policy processing | none: rssig does none |
| `revoked` | A CRL that covers the certificate lists it | `certificate_revoked` |
| `no-crl` | No CRL of the certificate's issuer is given | `revocation_unknown` |
| `crl-scope` | The issuer's CRLs do not cover the certificate: another distribution point, another kind of certificate, some reasons only, a CRL issuer the certificate does not name | `revocation_unknown` |
| `crl-signature` | The CRL's signature does not verify | `invalid_crl_signature` |
| `crl-stale` | The CRL's nextUpdate has passed | `crl_expired` |
| `crl-critical-extension` | The CRL, or its entry for the certificate, has a critical extension that is not processed | `invalid_crl:unknown_critical_extension` |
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
a signer the differential compared must be followed by a compared search.

## Triage of 2026-12-03

Corpus: pyca/cryptography `aaa284de8f1aba0dc35a2ba6e1807946b0e41413`
`PKITS_data`, every file with its pinned digest. rssig at main `7b4f12b` with
this harness.

| | Tests |
| --- | ---: |
| Rows of the table | 249 |
| Judged for rssig | 176 |
| rssig agrees with PKITS | 92 |
| rssig fail-open | 4 |
| rssig fail-closed | 49 |
| rssig rejects for another reason than PKITS names | 31 |
| Not judged: no policy tree (4.9 to 4.12) | 53 |
| Not judged: an input rssig does not take | 20 |
| The two builders differ | 0 |
| Panics | 0 |
| Not read by the harness | 0 |

| Section | Tests | Judged | Agree | Fail-open | Fail-closed | Other reason | Not judged |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 4.1 Signature verification | 6 | 6 | 2 | 0 | 2 | 2 | 0 |
| 4.2 Validity periods | 8 | 8 | 7 | 0 | 1 | 0 | 0 |
| 4.3 Verifying name chaining | 11 | 11 | 5 | 0 | 6 | 0 | 0 |
| 4.4 Basic certificate revocation tests | 21 | 21 | 18 | 0 | 1 | 2 | 0 |
| 4.5 Verifying paths with self-issued certificates | 8 | 8 | 0 | 0 | 4 | 4 | 0 |
| 4.6 Verifying basic constraints | 17 | 17 | 10 | 0 | 4 | 3 | 0 |
| 4.7 Key usage | 5 | 5 | 5 | 0 | 0 | 0 | 0 |
| 4.8 Certificate policies | 35 | 15 | 8 | 4 | 1 | 2 | 20 |
| 4.9 Require explicit policy | 8 | 0 | 0 | 0 | 0 | 0 | 8 |
| 4.10 Policy mappings | 23 | 0 | 0 | 0 | 0 | 0 | 23 |
| 4.11 Inhibit policy mapping | 11 | 0 | 0 | 0 | 0 | 0 | 11 |
| 4.12 Inhibit any policy | 11 | 0 | 0 | 0 | 0 | 0 | 11 |
| 4.13 Name constraints | 38 | 38 | 24 | 0 | 14 | 0 | 0 |
| 4.14 Distribution points | 35 | 35 | 4 | 0 | 14 | 17 | 0 |
| 4.15 Delta-CRLs | 10 | 10 | 7 | 0 | 2 | 1 | 0 |
| 4.16 Private certificate extensions | 2 | 2 | 2 | 0 | 0 | 0 | 0 |
| Total | 249 | 176 | 92 | 4 | 49 | 31 | 73 |

**The two builders never differ.** The path differential compared 285
accepted and 451 rejected searches and 743 signer readings over the 249 rows,
judged or not, and skipped none. On every file of the suite, as given and
re-encoded, with and without rssig's check and its revocation verdicts,
rssig's builder reads, searches, accepts and reports as webpki does.

**What the agreement is worth.** The 92 agreeing rows are the suite's core:
signatures, validity, name chaining by exact names, basicConstraints and path
length, keyCertSign and cRLSign, DNS name constraints, unknown critical
extensions, and revocation by a complete CRL of the path's issuer key
(revoked, missing, stale, bad signature, unknown critical extension, wrong
issuer). Some of the agreement is weaker than its count:

- Of the 22 invalid rows of 4.13 that agree, 19 are under a directoryName,
  rfc822Name or URI constraint, which neither builder processes: every name
  of that form is rejected, so the 13 valid rows under the same constraints
  fail closed (below). Only the three DNS rows (4.13.31, 4.13.33, 4.13.38)
  are rejected by a constraint the builders evaluate; the two valid DNS rows
  (4.13.30, 4.13.32) are accepted.
- The three invalid rows of 4.14 that agree (4.14.3, 4.14.26, 4.14.27) end
  without a status, as PKITS expects, but so do the valid rows beside them:
  rssig matches no directoryName distribution point and uses no indirect CRL.
  Only 4.14.10 (no issuingDistributionPoint) is a path rssig accepts there.
- 4.6.16 exceeds its path length with a self-issued CA on the path, which
  both builders count against pathLenConstraint: the valid rows beside it
  (4.6.15, 4.6.17) fail closed for that count, so it would be rejected
  without its real violation.
- Two of the five invalid rows of 4.15 that agree are revoked by a listing
  rssig does not interpret: 4.15.4 by a delta CRL's entry, which revokes
  whatever its reason (the valid 4.15.7 is revoked the same way, by a
  removeFromCRL entry), and 4.15.6 by its hold in the complete CRL, which
  the delta CRL would have to change (as it does for the valid 4.15.5).

The harness cannot tell these 25 rows from a rule that was evaluated: rssig
reports the same rejection either way. TEST-T036 tracks that.

The 53 rows of sections 4.9 to 4.12 are all rejected, valid and invalid
alike: each has a critical policyConstraints, policyMappings or
inhibitAnyPolicy, which rssig does not process (PATH-006; 52 as
`UnsupportedCriticalExtension`, one because its end entity is a CA). Of the
20 unjudged rows of 4.8, rssig accepts 18 (13 that PKITS expects valid under
their inputs and five it expects invalid) and rejects two whose end entity is
a CA.

### Fail-open

PKITS expects a rejection and rssig accepts. Both builders accept each: none
is a case one builder rejects.

| Test | rssig | Entry or task | Why |
| --- | --- | --- | --- |
| `4.8.4`, `4.8.5`, `4.8.9`, `4.8.12` | `accepted` | PATH-006, PATH-T039 | A CA certificate's policyConstraints sets requireExplicitPolicy to 0 and no policy is valid for the path, so RFC 5280 section 6.1.5 (g) rejects it. The extension is noncritical in these certificates and rssig does not process it, so it is ignored (PATH-006); rssig builds no policy tree. Both builders accept. A new finding: PATH-T039. |

These four are the only fail-open results. Their cause is that rssig builds
no policy tree; whether that matters for code signing, where rssig takes no
policy input and reports no policy, is the owner's question in PATH-T039.

### Fail-closed

PKITS expects the path to validate and rssig rejects. Both builders reject
each row that the path decides.

| Test | rssig | Entry or task | Why |
| --- | --- | --- | --- |
| `4.1.4`, `4.1.5` | `certificate_chain_invalid:UnsupportedSignatureAlgorithmContext` | PATH-T029, ALG-T002 | The CA and the end entity have DSA keys and DSA with SHA-1 signatures, which rssig does not verify ([boundaries](boundaries.md)). Deliberate; the rule has no numbered entry yet (PATH-T029 adds the builder's, ALG-T002 numbers the algorithm index). |
| `4.2.3` | `invalid_certificate` | PATH-T041 | The end entity's notBefore is 1950-01-01 as a UTCTime. x509-cert does not decode a time before 1970, so the harness's decode fails (`invalid_certificate`), and both builders refuse it too (`BadDerTime`). No entry owns the rule: PATH-T041. |
| `4.3.3`, `4.3.4`, `4.3.5`, `4.3.10`, `4.3.11` | `untrusted_root` | PATH-002, PATH-T040 | The issuer's name differs from the certificate's issuer field in white space (4.3.3, 4.3.4), in case (4.3.5, 4.3.11) or as PrintableString against UTF8String (4.3.10); RFC 5280 section 7.1 compares them equal. Both builders find an issuer by its name octet for octet, then by its key (PATH-002). A new finding: PATH-T040. |
| `4.3.6` | `certificate_chain_invalid:TrailingData` | PATH-T034 | The CA and end entity carry issuerUniqueID and subjectUniqueID, which both builders refuse to read (`TrailingData(CertificateExtensions)` on the signer), as webpki does. |
| `4.4.19` | `revocation_unknown` | CRL-042, CRL-T092 | The CA has one certificate for signing certificates and another, with another key, for signing CRLs. rssig authenticates a CRL under the path's issuer key only; a CRL of the same name whose authorityKeyIdentifier names another key is another issuer's and is set aside (CRL-042), so the end entity has no CRL. A new finding: CRL-T092. |
| `4.5.1` | `revocation_unknown` | CRL-007, CRL-T092 | A key rollover: the end entity is issued under the CA's old key and the only CRL is signed by the new one. Each certificate uses its own key's CRL (CRL-007), so the end entity has none. CRL-T092. |
| `4.5.3`, `4.14.1`, `4.14.4` | `revocation_unknown` | CRL-010 | The certificate names its CRL by a distribution point that is a directoryName, or a name relative to the issuer, and the CRL's issuingDistributionPoint matches it. rssig matches a partition only by a fullName URI (CRL-010), so the partition is not the certificate's. Deliberate. |
| `4.5.4`, `4.5.6` | `invalid_crl:distribution_point_scope` | CRL-009, CRL-T092 | The only CRL under the key that issued the end entity is scoped to a distribution point, and the end entity lists none (CRL-009); the full CRL is signed by the CA's other key, which rssig does not use for it. CRL-T092. |
| `4.6.8`, `4.6.14`, `4.8.6.1`, `4.14.13` | `certificate_chain_invalid:CaUsedAsEndEntity` | PATH-003 | The end entity is a CA certificate, and a CA certificate cannot sign (PATH-003). Deliberate: every PKITS path ends at the certificate rssig would take as the signer. |
| `4.6.15`, `4.6.17`, `4.13.19` | `certificate_chain_invalid:InvalidSignatureForPublicKey` | PATH-T036 | A self-issued intermediate: webpki, and rssig's builder with it, counts it against pathLenConstraint (4.6.15, 4.6.17) and applies name constraints to it (4.13.19), where RFC 5280 sections 6.1.4 (l) and 6.1.3 (b) exempt it. The search then reports the signature failure of the path without that certificate, which ranks higher. |
| `4.13.1`, `4.13.4`, `4.13.5`, `4.13.6`, `4.13.11`, `4.13.14`, `4.13.18`, `4.13.21`, `4.13.23`, `4.13.25`, `4.13.27`, `4.13.34`, `4.13.36` | `certificate_chain_invalid:NameConstraintViolation` | PATH-T036 | A CA constrains names by directoryName (4.13.1, 4.13.4 to 4.13.6, 4.13.11, 4.13.14, 4.13.18), rfc822Name (4.13.21, 4.13.23, 4.13.25, 4.13.27) or URI (4.13.34, 4.13.36). Neither builder processes those forms: a name of the form is rejected under any constraint of it, inside the subtree or not. |
| `4.14.5`, `4.14.7` | `invalid_crl:issuing_distribution_point` | CRL-010, CRL-012 | As above, and the CRL's issuingDistributionPoint names its point relative to the issuer, a form rssig cannot use; alone, an unusable CRL keeps its own error (CRL-012). |
| `4.14.18`, `4.14.19` | `invalid_crl:revocation_reasons_partitioning` | CRL-012, CRL-T006 | The CRLs each cover some revocation reasons (onlySomeReasons) and together all of them. rssig uses no reasons-partitioned CRL; alone it keeps its own error (CRL-012; CRL-T006 holds the decision on unsupported CRL forms). |
| `4.14.22` | `invalid_crl:indirect_crl` | CRL-012, CRL-T006 | The CRL's issuingDistributionPoint sets indirectCRL, though the certificate's own issuer signs it. rssig uses no CRL marked indirect (CRL-T006); alone it keeps its own error (CRL-012). |
| `4.14.24`, `4.14.25`, `4.14.28`, `4.14.29`, `4.14.30`, `4.14.33` | `revocation_unknown` | CRL-001, CRL-T006 | The certificate's CRL is an indirect one, issued by the CA its cRLIssuer names. rssig uses no indirect CRL (the owner's decision recorded in CRL-T006), so no CRL of the certificate's own issuer applies (CRL-001). |
| `4.15.5` | `certificate_revoked` | CRL-016, CRL-T079 | The complete CRL lists the certificate on hold and the delta CRL removes it. rssig uses no delta CRL, so the complete CRL's listing stands (CRL-016). CRL-T079 adds delta CRLs. |
| `4.15.7` | `certificate_revoked` | CRL-T076 | Only the delta CRL names the certificate, with removeFromCRL, and that entry revokes beside the complete CRL. Already decided, not yet done: CRL-T076. |

### Rejected for another reason

Both PKITS and rssig reject, and rssig's rejection is not the reason PKITS
names, so the row is no evidence for the rule it tests.

| Test | rssig | Entry or task | Why |
| --- | --- | --- | --- |
| `4.1.2` | `certificate_chain_invalid:BadDer` | PATH-T029 | PKITS: an invalid signature on the CA certificate. The corruption is in the first octet of the signature BIT STRING, its count of unused bits (1, not 0), so both builders refuse to read the certificate (`BadDer`) before any signature is verified. The rule has no entry yet: PATH-T029 adds it. |
| `4.1.6` | `certificate_chain_invalid:BadDer` | PATH-T029, ALG-T002 | PKITS: an invalid DSA signature on the end entity. The same corruption of the BIT STRING, so the signer does not read (`invalid signer certificate: BadDer`); a DSA signature would not verify either (4.1.4). |
| `4.4.20`, `4.4.21` | `revocation_unknown` | CRL-042, CRL-T092 | PKITS: the end entity is revoked in the CRL the CA's CRL-signing key signs (4.4.20), or that key's certificate is itself revoked (4.4.21). rssig sets the CRL aside as another key's (CRL-042) and reports no status. CRL-T092. |
| `4.5.2` | `revocation_unknown` | CRL-007, CRL-T092 | PKITS: revoked in the CRL the CA's new key signs. The end entity is issued under the old key and uses only that key's CRL (CRL-007), so it has none. CRL-T092. |
| `4.5.5`, `4.5.7` | `invalid_crl:distribution_point_scope` | CRL-009, CRL-T092 | PKITS: revoked in the full CRL the CA's other key signs. rssig stops at the point-scoped CRL under the issuing key (CRL-009). CRL-T092. |
| `4.5.8` | `certificate_chain_invalid:InvalidSignatureForPublicKey` | PATH-003, PATH-T009 | PKITS: the end entity is signed by the CA's CRL-signing certificate, whose keyUsage has no keyCertSign. Both builders reject that certificate as an issuer because it is no CA (PATH-003), and the path through the CA's other certificate fails its signature; the search reports the signature failure, which ranks higher (the ranking has no entry yet: PATH-T009). |
| `4.6.6`, `4.6.10`, `4.6.12`, `4.8.7`, `4.8.8`, `4.14.11` | `certificate_chain_invalid:CaUsedAsEndEntity` | PATH-003 | PKITS: a path length, a policy or a CRL scope (4.14.11) that the end entity breaks. The end entity is a CA certificate, which cannot sign (PATH-003), so the rule PKITS tests is never reached. |
| `4.14.2` | `revocation_unknown` | CRL-010 | PKITS: revoked in the CRL for its distribution point, a directoryName. rssig matches a point only by a fullName URI (CRL-010), so the CRL is not the certificate's and there is no status. |
| `4.14.6`, `4.14.8` | `invalid_crl:issuing_distribution_point` | CRL-010, CRL-012 | PKITS: revoked (4.14.6), or a point the CRL does not match (4.14.8). The CRL's issuingDistributionPoint names its point relative to the issuer, a form rssig cannot use at all, and alone it keeps its own error (CRL-010, CRL-012). |
| `4.14.9` | `invalid_crl:distribution_point_scope` | CRL-009 | PKITS: the certificate lists no distribution point and the CRL is for one, so it does not cover it. rssig rejects for the same mismatch, but as an unusable CRL, not a missing one (CRL-009). |
| `4.14.12` | `invalid_crl:issuing_distribution_point` | CRL-025 | PKITS: the CRL holds CA certificates only and the end entity is none. rssig cannot use a role-only partition that stands alone, whatever the certificate (CRL-025). |
| `4.14.14` | `invalid_crl:malformed_extensions` | CRL-013, CRL-012 | PKITS: the CRL holds attribute certificates only. webpki does not read an issuingDistributionPoint with onlyContainsAttributeCerts, so the CRL is malformed to rssig and never read (CRL-013); alone it keeps that error (CRL-012). |
| `4.14.15`, `4.14.16`, `4.14.17`, `4.14.20`, `4.14.21` | `invalid_crl:revocation_reasons_partitioning` | CRL-012, CRL-T006 | PKITS: revoked in one of the CRLs that partition the reasons (4.14.15, 4.14.16, 4.14.20, 4.14.21), or reasons no CRL covers (4.14.17). rssig uses no reasons-partitioned CRL (CRL-012, CRL-T006). |
| `4.14.23`, `4.14.34`, `4.14.35` | `invalid_crl:indirect_crl` | CRL-012, CRL-T006 | PKITS: revoked in a CRL marked indirect (4.14.23, 4.14.34), or a point that CRL does not match (4.14.35). rssig uses no CRL marked indirect (CRL-012, CRL-T006). |
| `4.14.31`, `4.14.32` | `revocation_unknown` | CRL-001, CRL-T006 | PKITS: revoked in the indirect CRL of the CA its cRLIssuer names. rssig uses no indirect CRL (CRL-T006), so no CRL applies (CRL-001). |
| `4.15.10` | `invalid_crl:delta_crl` | CRL-012, CRL-T079 | PKITS: the complete CRL's nextUpdate has passed and the delta CRL belongs to a later base. rssig cannot use a delta CRL, and reports that rather than the stale complete CRL (CRL-012). CRL-T079. |

## Changing the triage

`pkits/triaged.txt` lists every row above as `<test> <class> <rssig's
verdict> <references>`, and the list is exact: `make pkits` fails on a row
that disagrees with PKITS and is not listed, and on a line whose row now
agrees, or disagrees in another class or with another verdict. A change that
moves a row changes its line and its table row here in the same change; a
test of the pkits crate fails when the list and these tables differ, and when
a reference is not a decision entry under `docs/` or an open task in
`TODO.md`. A fail-open row is added only with the entry that allows it or the
task that decides it.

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
