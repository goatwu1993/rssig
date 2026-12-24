# LIMIT-T043 fix: Return signature objects from the library, and print only the answer from `verify`

Task detail for **LIMIT-T043** in [TODO.md](../../TODO.md). It is also the
design of the redesigned verification result, which six tasks build: LIB-T037,
INSPECT-T006, CLI-T021 and LIMIT-T043 in that order (steps 1 to 4 below), and
LIMIT-T053 (step 5), with LIMIT-T055, a refactor, before it (both done). The owner
chose on 2026-12-24 to take step 5 before step 4, in a narrow form ("T053 first
(Recommended)", PR #408): the steps keep their numbers.

**Two kinds of statement.** This document fixes the owner's answers and [the
differences from
them](#the-owners-answers-2026-12-23-in-the-claude-conversation), [the order of
work](#order-of-work) with each step's goal and acceptance lines (the [rules
for every step](#tests) among them), [what rssig accepts
more](#rssig-accepts-more-in-one-way) and [the entries
table](#what-stays-and-the-decision-entries). The type sketch and the JSON
examples are [illustration](#illustration-for-step-4-to-settle), and bind no
step. The other sections explain the proposal and bind no step, except these,
which are fixed: a rejected file is never a value that reads as success;
`from_der` fails closed; `--include` never changes the code a rejected file
reports; `rdp` and `appx` stay whole in step 4, but for a bundle member's
nested result, which takes the result's shape; the redesign changes the rule
of no Decided entry that pins acceptance; and no step moves a final check into
the path search.
Where the text says "the proposal" or "the recommended shape", it means what
the agents who wrote and commented on this document propose, for step 4 to
settle; the owner has not chosen it.

Counts of cases here are of the `verify` cases of `tests/cases.json` at
`c3ad62a`, read from each case's `expect.json`, `expect.contains` and
`expect.json_absent`, except those of the owner's answers, which come from a
script's classification at `6f98c47`, made for an earlier sketch and not
checked by a second reader. Each step derives its own counts and lists again
before it starts.

A certificate report that signers share is printed once for each of them: 64
RDP signers naming one certificate of 8 MB make a result of 4.1 GB from a file
of 10.7 MB (release build with the budget's counters out of reach, 2026-12-22,
LIMIT-T039). The command refuses a result over 8 MiB (LIMIT-007); a library
caller that serializes one has no such guard once LIMIT-T027 removes the
counters that refuse the file today.

## The owner's answers (2026-12-23, in the Claude conversation)

Typed, in order, in reply to earlier questions about the result's layout, none
of which was chosen: "maybe redesign the output?"; "is this why openssl and bc
such cryptolib tends not to return a full report"; "why the output size
explodes"; "redesign with logger considered ( some can be in report as detail
in logger"; "how does openssl and bc let caller ask for detail"; "according to
openssl and bc, and assumign api can be broke ( pre 1.0), what is the correct
long term solution as a library as well as a cli ( must be almost correct now
better then post 1.0)"; "why cannot redsign totally to be openssl and bc. let
caller get the detail. stop feeding me existing options".

Then, asked how `rssig verify` should hand out certificates when asked, with
this part of the design fixed whichever option was chosen:

- The library returns signature and certificate objects your code reads detail
  from; today's report types go.
- `verify` prints only a short answer: verified or not, why, warnings, signer
  name and SHA-256. No certificates or CRLs unless asked. For key usage or
  dates you read the certificate (`rssig parse` does that only for PE, CAB,
  NAVX and CMS files).
- The logger only narrates, as now.
- Failed signatures are listed beside good ones: with `--signatures any`,
  check `verified` on each.
- tsa-good.exe: 982 lines today, about 66 after (estimate).
- Cost: at least 400 of 2,037 verify test cases change; about 49 lose a check
  in the shared case list, which Rust tests must take over.
- No rule for judging a signature changes (9 Decided entries are reworded).
  rssig accepts more in one way: a file refused only because its result is too
  big would pass.

The owner chose "Inside the JSON (Recommended)":

> `--include certificates` adds each certificate once, as PEM text, to the same
> JSON (`--include crls` for CRLs). Pro: still one output; with many input
> files, each result keeps its own; nothing is written to disk. Con: `openssl`
> needs one `jq` step to read them (tried on a mock-up); with the option, a
> file whose certificates total over about 6 MB (estimate) is still refused.
> tsa-good.exe with certificates: about 100 lines.

Asked whether the redesign belongs in 0.4.0, the owner chose "In 0.4.0
(Recommended)":

> Pro: 0.4.0 ships the short answer, and LIMIT-T053 is fixed once, on the new
> types. Con: 0.4.0 waits for 3 more pull requests; one is large, and the
> limits work, including removing the total limits (LIMIT-T027), waits behind
> it. Files refused only for result size start to pass in 0.4.0.

The design has moved since these answers, in ways a reader of the list and the
choices above needs:

- With the shape now recommended ([The command](#the-command)), thirteen
  Decided entries that pin acceptance are reworded, not nine. No acceptance
  rule changes.
- More than about 49 cases may lose a check ([Tests](#tests)).
- `--include` adds nothing to a rejected file's result
  ([`--include`](#--include)).
- The redesign is six tasks, four of them new to 0.4.0 (LIB-T037,
  INSPECT-T006, CLI-T021 and LIMIT-T055). The question of 0.4.0 said about five
  pull requests, and the chosen option three more.
- The default answer also names each certificate of a path, by subject and
  SHA-256, beyond the signer's.
- The owner was told `verify` prints only verified or not, why, warnings,
  signer name and SHA-256. The proposal also prints `policy`,
  `digest_algorithm`, `digests`, `time` and `timestamp`, a signature's
  `nested_depth` and `parent`, and the file's members that
  [stay](#what-stays-and-the-decision-entries). The chosen option's preview
  showed `trust: {..., chain}`; the proposal has `path` and no `trust` object.
- For a verified signature of a rejected file the proposal prints no signer
  name or SHA-256 ([What a result holds](#what-a-result-holds)).
- Some report types stay public, though the list says today's report types go:
  `CertificateReport` and its parts, for `rssig parse` and
  `inspect::certificate`; `RdpCoverage`, `AppxReport` and `CrlRetrievalReport`
  and their parts, which a result keeps (but for a bundle member's nested
  result, which takes the result's shape); and `RevokedCertificateReport` with its
  `FailureExtensionReport`, which `crl_entries` holds.
- The [passing example](#the-json) is 72 lines, not about 66.

## The references

OpenSSL 3a3f1356 and bc-java e03fee0b. Paths of Bouncy Castle are under
`pkix/src/main/java/org/bouncycastle/`, its path builder under
`prov/src/main/java/org/bouncycastle/jce/provider/`.

| Question | Where OpenSSL or Bouncy Castle answers it |
| --- | --- |
| What does verifying return? | OpenSSL `CMS_verify` returns an `int` (include/openssl/cms.h.in:184); Bouncy Castle `SignerInformation.verify` a boolean (cms/SignerInformation.java:647) |
| Who signed? | OpenSSL `CMS_get0_signers` (include/openssl/cms.h.in:190), only signers whose verification result is set (crypto/cms/cms_sd.c:850); Bouncy Castle `getSID` (cms/SignerInformation.java:159) |
| How did each signer do? | OpenSSL with partial verification (include/openssl/cms.h.in:112; crypto/cms/cms_smime.c:356, :561) keeps a result for each signer (crypto/cms/cms_local.h:118-121), which `CMS_SignerInfo_get_verification_result` reads (include/openssl/cms.h.in:311; crypto/cms/cms_sd.c:1061); when the whole call fails it clears them (crypto/cms/cms_smime.c:570-573) |
| What does the message carry? | OpenSSL `CMS_get1_certs`, `CMS_get1_crls` (include/openssl/cms.h.in:284, :289); Bouncy Castle `getCertificates`, `getCRLs` (cms/CMSSignedData.java:387, :397) |
| Which path, error and depth? | OpenSSL `X509_STORE_CTX_get0_chain`, `X509_STORE_CTX_get_error` and `X509_STORE_CTX_get_error_depth` (crypto/x509/x509_vfy.c:2971, :2941, :2951), and the current certificate and CRL (:2961, :2988); Bouncy Castle's builder result holds the path and anchor (PKIXCertPathBuilderSpi.java:216), and its path validator's exception the path and index (PKIXCertPathValidatorSpi.java:332) |
| A certificate's fields? | OpenSSL readers on `X509` (include/openssl/x509.h.in:660-674, :917), printing apart (`X509_print`, :838); Bouncy Castle's certificate holder getters and `getEncoded` (cert/X509CertificateHolder.java:117, :195, :405) |
| A timestamp? | Bouncy Castle `validate` returns nothing or throws; `getSID`, `getCertificates`, `getTimeStampInfo` are apart (tsp/TimeStampToken.java:309, :240, :264, :232) |
| Printing certificates? | OpenSSL commands, on request, as PEM: `-certsout` before verifying (apps/cms.c:1073-1083), `-signer` after (apps/cms.c:1433-1443), `pkcs7 -print_certs` (apps/pkcs7.c:150-200) |

| Part of the design | Basis |
| --- | --- |
| A small answer; detail through accessors on objects | both references |
| A certificate is one object with its DER | both |
| One list of signatures, each with its own result, failed ones beside good ones | OpenSSL, partial verification |
| Certificates printed only on request, as PEM | OpenSSL's commands |
| The logger only narrates | OpenSSL's verify callback, without its power to change the answer |
| Path and anchor on the result | argued: OpenSSL's `CMS_verify` turns the error into text and frees its context (crypto/cms/cms_smime.c:326-339), so its caller gets signers and certificates but not the chain, error or depth unless it sets a verify callback on the store (apps/cms.c:1109 sets one); `X509_verify_cert`'s caller and Bouncy Castle's builder result get the path |
| A JSON document, its members and size | argued: neither reference has one |
| The warnings that qualify a yes | argued: neither reports a revocation status for each certificate, a CRL without nextUpdate, a listing after signing or the policy in force, and OpenSSL checks CRLs only when told to (crypto/x509/x509_vfy.c:1186) |

A small answer that dropped those warnings would be less safe, not more like
OpenSSL.

## Today

Every result type is in `engine/src/domain.rs`, is public and is the JSON. In
memory `SignatureReport` shares one report of a certificate among signer,
carried certificates and path; JSON prints each use in full. A verification
result gives a certificate's DER only as hex text (`der_hex`), a CRL's not at
all (CRL-065); since step 1 (LIB-T037) an object a caller decodes gives its
own. The crate-internal `DecodedCertificate` (`engine/src/report.rs`)
already holds a certificate with its DER. `TrustStore` hands out no certificate
or CRL.
`rssig parse` reads PE, CMS, CAB and NAVX (`src/cli/parse.rs`), not MSI,
script, RDP or MSIX/AppX files.

## The library

A verify function returns `Result<Verification, Rejection>` (new).
[The type sketch](#the-types) shows the other names, which are proposals.

- A rejected file is never a value that reads as success: it is the `Err`. A
  failed signature cannot be read as a good one: `result()` gives the signer
  only on success. OpenSSL's partial verification is the model
  ([The references](#the-references)).
- `answer` builds the `Answer` when called. Only an accepted file's takes what
  to include, since a rejected file's result carries no PEM.
- `SignatureReport`, `SignatureOutcome`, `TrustReport`, `RevocationReport`,
  `TimestampReport`, `CrlReport` and `VerificationBundle` go, at step 4.
  `Answer` and `VerificationError` stay serializable. The command prints
  `Answer`, so command and library cannot drift apart.
- Step 1 adds `from_der`, so that `inspect::certificate(&Certificate)` and
  step 2's Rust tests can be written before `Verification` exists. It fails
  closed on DER that does not decode, and as a new public parse entry point it
  gets a fuzz target in the same pull request (AGENTS.md, "Fuzzing").
- One decoded certificate report remains, `CertificateReport`, for `rssig
  parse` and for a caller who wants a printout:
  `inspect::certificate(&Certificate)`. It is never part of a verdict.
  `ExtensionReport`, `KeyUsageReport` and `EkuReport` stay as its parts, and
  as what the object's readers return (step 1, LIB-T037: a reader gives the
  report's own type for the field; `sha256` lends a `&str`, and a reader of
  a decoded extension gives the type in a `Result`).
- Certificates compare and hash by their DER, and `sha256()` is computed once.
- A reader that can fail returns a `Result`; `Result<Option<..>>` keeps
  PATH-015's rule: absent, and present but not decodable, stay different
  answers.
- An error holds the shared objects, behind `certificate()`, `certificates()`
  by role and `crl()` (since step 5 it holds each named certificate's DER, behind
  `certificate_der`, and step 4 puts the objects in its place), and prints only what tells each apart: a certificate as
  `{subject, sha256}`, a CRL as `{sha256, issuer, this_update, next_update}`.
  For a CRL an error names, CRL-065's bound stays: an `issuer` whose DER is
  over 256 octets is left out, with `issuer_length` and `issuer_sha256` in its
  place. `crl_entries` stays as bounded today. A `VerificationError` read back
  from JSON has no objects.
- No x509-cert type becomes public.
- `Certificate` must be `Send + Sync`: `Rc` becomes `Arc`, and the report
  built on first use goes at the step that drops the reports (step 4, with
  what [Open points](#open-points) says of step 1), as `alloc` has no
  `OnceLock`. Step 1's object holds its DER and the decoded certificate, as
  `DecodedCertificate` does, and a reader builds its value when called
  (`sha256` is made once, in `from_der`);
  `to_pem` uses `base64ct`, already a dependency.
  `make lint`'s feature sets and the CI jobs "Library features and no_std" and
  "Verification and retrieval features" check each step.
- The logger is unchanged: it narrates and cannot change an answer.

## The command

[The examples](#the-json) show the shape.

### What a result holds

- Every result of a verification that ran, a rejected file's included, has one
  `policy` object. One verification uses one mode
  ([compatibility.md](../compatibility.md#verification-states)), so no
  signature repeats it.
- A signature keeps only its own: `verified`, `nested_depth`, `parent`,
  `digest_algorithm`, `digests`, `signer`, `path`, `time` (the time its path
  was judged at, and whether that is the timestamp's or the validation time),
  `timestamp` (`kind`, `signing_time`, `signer`, `path`) and `warnings`.
  `Path::required_eku` and `Path::lifetime_signing` stay in the library. A
  failed one has `verified`, `nested_depth`, `parent`, `error` and `warnings`.
- `path` is a list of `{subject, sha256}`, signer first, anchor last; PATH-012's
  anchor is the last element. They print no certificate, so they need no
  option, and they leave room for what CRL-T002 adds about each certificate's
  revocation.
- Today `signatures[].timestamp` is a number, the signing time, and the
  timestamp's detail is `timestamp_verification`. So step 3 adds
  `signatures[].path` and `timestamp_verification.path`, and step 4, which
  makes `timestamp` the object, moves the latter to `timestamp.path`. A case
  that reads a signer's `trust.chain` moves once, in step 3; one that reads a
  timestamp's moves in step 3 and again in step 4.
- `signatures` lists failed signatures too, so its length no longer counts the
  good ones. `docs/cli.md` says so first.
- On a failing file `signatures` moves out of `error` to the file's result, and
  `policy` takes the place of `signature_policy`. The file's `error` still
  repeats the deciding signature's (POLICY-003), so a script reads one place.
  An error that belongs to no signature has no `signatures`.
- A rejected file's result keeps the 64 KiB reserve of a failing result
  (LIMIT-007). Printing 64 verified signatures with their signers and paths
  could pass it (arithmetic, not measured), so step 4 settles what a verified
  signature of a rejected file prints. The proposal is `verified`,
  `nested_depth` and `parent`, as today's outcome, with the rest in the
  library's `Signature`.
- `schema_version` is 2 from step 4. That departs from the convention "Before
  1.0, every `schema_version` stays 1"
  ([compatibility.md](../compatibility.md#schema-versions)), which step 4
  rewrites. Every case that asserts the member changes.

### Warnings

Each signature and each file has `warnings: [{code, ...}]`, an open
vocabulary. The rule, which `docs/cli.md` states: a verified answer with no
warnings is an unqualified yes under the printed policy.

| Code | Where | Rule | Said today by |
| --- | --- | --- | --- |
| `trust_not_checked` (new) | file | POLICY-011 | `chain_trusted: false` |
| `revocation_not_checked` (new) | file | POLICY-008, POLICY-011 | `revocation_checked: false` |
| `decided_without_next_update`, with the certificate and CRL | signature | CRL-002 | `trust.revocation.decided_without_next_update` |
| `revoked_after_signing` | signature | TIME-016, TIME-017 | `trust.revocation.revoked_after_signing` |
| `listing_not_counted` (new), with the certificate | signature | CRL-016 | a log record only (`warn_ignored_listings`, `engine/src/trust/path_check.rs`) |
| `released_by_remove_from_crl` (new), with the certificate | signature | CRL-016 | a log record only (the same) |
| `unsigned_settings` | RDP | | `rdp.unsigned_settings` |
| `catalog_not_verified` (new) | AppX | | `appx.code_integrity_catalog.signature_verified: false` |
| `weak_algorithm_permitted` (new) | step 4 settles | ALG-001 | a log record only (`logged`, `engine/src/verify/mod.rs`) |
| `nested_signatures_not_examined` (new) | signature, a failed one | | a log record only (`unread_nested`, `engine/src/verify/authenticode.rs`) |

The four facts that are log records only today get their cases before the
members exist, as every new member does (AGENTS.md, "Required TDD workflow"),
and their records stay. With them, what each `warn` record of the engine says
(`grep -rn 'log.warn' engine/src`) is in a warning, a failed entry, the error
or `policy`; `revoked_after_signing` covers the record of further discounted
listings. Other records narrate
([logging.md](../logging.md#what-is-logged)). The whole `rdp` and `appx`
objects stay as they are in step 4, the members a warning repeats included;
nothing goes from them unless step 4 asks the owner. A bundle member's nested
result is the exception: it follows the result's shape
([Open points](#open-points)). No Decided entry that pins acceptance changes
its rule: a member it names moves into a warning, and the entry is reworded.

### `--include`

- `--include certificates` and `--include crls`, repeatable, add PEM only to a
  result that is not a rejection. `certificates` holds
  `{"sha256": "...", "pem": "..."}`, each distinct certificate once for a
  file: those the signatures and their timestamp tokens carry, their paths name
  and a failed entry's error names. Step 3 (CLI-T021) lists them
  in the order the rule `include` states
  ([cli.md](../cli.md#candidate-rules)); those only a failed entry's error
  names come from the DER the error holds since step 5 (`certificate_der`). A `crls` entry
  gains `pem`; from step 4 `crls` is written only with the option.
  `jq -r '.results[].certificates[]?.pem'` gives PEM in the form OpenSSL's
  `-certsout` writes. The set differs: `-certsout` writes the certificates of
  one message (`CMS_get1_certs`, apps/cms.c:1073-1083), and `certificates`
  also holds those of paths, the configured root among them, of timestamp
  tokens and those an error names.
- A rejected file's result names certificates and CRLs, and holds no PEM. A
  failing result has a reserve of its own, 64 KiB of compact JSON
  (`FAILURE_REPORT_BYTES` in `src/cli/batch.rs`; LIMIT-007), where an accepted
  file has 8 MiB and a command's successes 32 MiB. PEM past the reserve would
  replace the file's own error code with `resource_limit_exceeded`,
  `failure_report_bytes`, so `--include` never changes the code a rejected
  file reports.
- On an accepted file the PEM counts toward LIMIT-007, so a file whose
  certificates together pass it is refused, as it is today.
- `rssig parse` keeps its output: it is where decoded fields live. It prints no
  certificate of the files it cannot read, so their checks move to Rust tests.
- PEM files written by the command, as OpenSSL's, were the option refused: a
  second output, with rules for overwriting and half-written files.

## What stays, and the decision entries

Beside what [What a result holds](#what-a-result-holds) lists, a result keeps
`file`, `file_hex`, `file_sha256`, `format`, `ok`, `error`, `crl_retrieval`, and `rdp` and
`appx` whole, as today, but for the shape of a bundle member's nested result.

No rule for judging a signature changes, so rewording the entries below is the
agent's, Decided acceptance entries included (AGENTS.md "Pre-1.0 flow" item 2);
the owner was told of nine. The step that changes what an entry names rewords
or rewrites it.

| Entry | Status, pins | What happens | Step |
| --- | --- | --- | --- |
| CMS-010, CMS-017, PE-008 | Decided, acceptance | "with no outcomes" and "no signature outcomes" become a rejection that lists no signature | 4 |
| CMS-012 | Decided, acceptance | opaque certificate choices: an accessor and `parse` | 4 |
| PATH-006, PATH-007 | Decided, acceptance | `details.certificate`, the signer's report, becomes subject and hash (done) | 5 |
| PATH-013 | Decided, acceptance | the same (5, done); "every embedded certificate is reported" becomes by `parse` and the accessor (4) | 4, 5 |
| PATH-033 | Decided, acceptance | how OIDs and `display` print: holds for `subject`, the accessors and `parse` | 4 |
| PATH-034 | Decided, acceptance | `asn1_tag`, `value`, `raw_value_hex`: `parse` and the accessor | 4 |
| PATH-037 | Decided, acceptance | "the report keeps every name as the file writes it": accessor and `parse` | 4 |
| POLICY-002 | Decided, acceptance | "only signatures in `signatures` take part" becomes only the verified ones; the binding reads the certificate's DER from the object | 4 |
| CRL-002 | Decided, acceptance | `trust.revocation.decided_without_next_update` becomes the warning of that code | 4 |
| TIME-017 | Decided, acceptance | `timestamp_verification.trust.revocation.revoked_after_signing` becomes the warning of that code | 4 |
| POLICY-003 | Decided, diagnostics | rewritten: one list, moved out of `error` (4); its Note on what failures hold of certificates (5, done) | 4, 5 |
| POLICY-004 | Observed, diagnostics | "a file's error carries `signature_policy` and `signature_outcomes`" becomes the rejection's signatures and the result's `policy` | 4 |
| POLICY-005, POLICY-006 | Observed, diagnostics | the member moves to `policy`, which a rejected file's result has too, so "A failure does not carry it" goes | 4 |
| POLICY-011 | Observed, diagnostics | `chain_trusted` and `revocation_checked` become `policy.trust`, `policy.revocation` and two warnings; its three cases are repointed | 4 |
| TIME-016 | Observed, diagnostics | `timestamp_verification.trust` and `revocation.revoked_after_signing` become the warning | 4 |
| CRL-059 | Observed, diagnostics | the CRL it says `decided_without_next_update` names is the warning's | 4 |
| ALG-001 | Observed, acceptance | the digest members it names, if step 4 folds them into `digests` | 4 |
| CRL-065 | Observed, diagnostics | a listing gains `pem` under `--include crls` (3); rewritten: CRLs listed only with `--include crls`, and an error names one by four fields, with the 256-octet bound on `issuer` (4); what it says of the certificates in an error (5, done) | 3, 4, 5 |
| CRL-024, CRL-061, LIMIT-002 | Decided, acceptance | kept; the members they name stay | none |
| PATH-012 | Decided, diagnostics | the anchor is the last element of `path` | 3 |
| TIME-013 | Decided, diagnostics | what it says of `TrustReport`'s members holds for `Path`'s readers (4); the certificate becomes `{subject, sha256}`, and the fractional expiry gains `not_after` (5, done) | 4, 5 |
| CRL-031, CRL-036 | Decided, diagnostics | the certificate lists in `details` hold `{subject, sha256}` (done) | 5 |
| CRL-026, CRL-047 | Decided, diagnostics | kept | none |
| TRUST-006 | Observed, acceptance | a CRL's `role` goes: it is always `supplied` | 4 (result and errors) |
| PATH-015, PATH-031 | Observed, diagnostics | `parse` and the accessors; `der()` replaces `der_hex` (4); the certificate in an error's details becomes `{subject, sha256}` (5, done) | 4, 5 |
| PATH-014, PATH-030, PATH-035, TSA-008, TSA-009 | Observed | the certificate becomes `{subject, sha256}` (done) | 5 |
| PATH-042 | Observed, diagnostics | how an error names a certificate (added by step 5); step 3 extended it to `path` (done) | 3, 5 |
| PATH-026 | Observed, diagnostics | the purposes a usage failure lists are cut at 16, and one over 64 octets is given by length and SHA-256 (done) | 5 |
| LIMIT-007 | Observed, acceptance | rule kept; more files fit (below): its Note says which, for step 5 (done) and step 4 | 4, 5 |
| POLICY-008 | Observed, acceptance | rule kept; its Note's `chain_trusted` and `revocation_checked` become `policy.trust` and `policy.revocation` | 4 |
| ALG-004, POLICY-007, POLICY-009, CRL-046, CRL-049, CRL-055, CRL-057, PATH-025 | | kept | none |
| CRL-053, LIMIT-003, LIMIT-004, LIMIT-010, PATH-028, PATH-038, POLICY-010 | | wording at most (judged by the member they name, not read in full) | 4 |

The search for entries was by member name and the word "report"; step 4
searches again before it rewords one ([Open points](#open-points)).

**The code that reads today's report types or `details`.** Each reader needs a
new source before what it reads goes. This list was made by reading and is not
claimed whole; [Order of work](#order-of-work) says how a step proves it.

Report types, which step 4 deletes (`CertificateReport` stays; errors build none
since step 5):

- PATH-013 judges a configured root: a path that ends at one fails when it, or
  another configured root of its subject and key, has one of eight extensions
  that does not decode (PATH-T016). Since that task the check
  (`TrustStore::undecodable_root`, called by `verify_with_policy`) reads the
  root `Certificate` and no report. One reader
  is left for step 4 to move: `TrustStore::passes_over`, in the verification
  before the first request, reads `undecoded_extensions` of the root's report,
  and its answer must stay until the owner settles PATH-T076
  (`path-013-bad-fetch-beside-a-revoked-path-to-a-root-with-malformed-bc`
  pins it). The check stays after the search, its failure final: inside
  the path builder a failed candidate lets the search go on to another path or
  root, and a file rejected today would verify. No step moves a final check
  into the search. The cases
  `path-013-bad-root-malformed-{bc,ski}-with-a-path-to-another-root` pin it.
- `SigningTime::of` (`engine/src/trust/signer.rs`) takes a `TimestampReport`, for the
  callers in `engine/src/rdp.rs` and `engine/src/verify/authenticode.rs`, and
  gives the path the time TIME-005 judges at. Step 4 takes it from the verified
  timestamp.
- The POLICY-002 bundle binding, `binding_digest`
  (`engine/src/verify/appx.rs`), reads `certificate.der_hex` of a signature's
  report. Step 4 moves it to `Certificate::der()`, verdicts unchanged.
- CRL-011's `first_set_aside` (`engine/src/retrieval.rs`) reads the
  `signature_outcomes` of the bundle and of each member. Step 4 takes the
  first failed `Signature`.
- The functions of `engine/src/harness.rs`, public under the test-only
  `chain-harness` feature, return `TrustReport`, and
  `engine/tests/chain_harness.rs` reads its members. Step 4 gives them another
  type.
- CRL retrieval read certificate reports back out of `details` to know what
  `--fetch-crls` asks for. LIMIT-T055 removed that.

`details`, which LIMIT-T055 removed (PR #384). What each read is carried by the
error beside `details`, crate-private and not serialized (`Carried` in
`engine/src/domain.rs`), or is a value of its own:

- Retrieval (`uncovered`) read the reason of a failure and the three lists
  `certificates_without_crl`, `certificates_with_expired_crl` and
  `certificates_with_replaceable_crl`; the RDP usage ranking
  (`choose_usage_failure`, `completable_by_crl`) and `completable_path` read the
  lists too. They read `VerificationError::asked`. Step 5 changed what the
  lists' one writer, `VerificationError::ask_about`, puts in `details`, and
  the error now carries the certificate `details.certificate` names too.
- `signer_alone` read `lifetime_signing`, which the error carries too.
- The list of retrieval failures kept its count of omitted entries there, and
  the index of a failing CRL stood there until the error was returned.
- The test-only `predicted_report` (`engine/src/trust/differential.rs`, under
  `path-differential`) reads a serialized error's `details.failure` and
  `details.present_ekus` by JSON key, which renaming the field does not flag.
  LIMIT-T055 left it as it is: what it reads is the output, which did not
  change. Step 5 kept both keys and cut `present_ekus`, which `predicted_report`
  follows.

## rssig accepts more in one way

A file refused today only for `report_bytes` or `total_report_bytes`
(LIMIT-007) is accepted, because its result is smaller. The owner approved it
with the choice above. Nothing else is accepted that is rejected today. Step 5
causes the effect too, for a file that verifies under `--signatures any` beside a
failure that named certificates; the file then counts toward `total_report_bytes`, so
a later file of the same command that fitted can be refused for it. Step 3
adds `path` beside today's output, so a result just under a size limit could be
refused there until step 4 shrinks it.

## Tests

The owner was told that at least 400 cases change and that about 49 lose a
check which Rust tests must take over. Where those checks go:

| Checks of | New home |
| --- | --- |
| `undecoded_extensions` in an error | none needed: `details.extension` and `details.reason` already say it in each such case |
| decoded fields on files `parse` reads | a new `parse` case on the same fixture (step 2) |
| validity dates, or a root's version or keyUsage, used to say which certificate | the certificate's hash in the case, and a Rust test of the accessor |
| CRL header fields, a root's name forms (PATH-034) | Rust tests on `Crl` and `Certificate` |
| decoded fields on MSI, script, RDP, MSIX | Rust tests |

INSPECT-T006 counted them again, by the rule of `counted` in
`tests/repository/decoded_field_homes.rs`: 330 checks of a
decoded field in a certificate's or a CRL's report, in 72 `verify` cases, where a
script had found 24 cases for `parse` and the owner was told of about 49 for
Rust tests. Each now has a home, which `tests/decoded-field-homes.tsv` names, or `tests/moved-assertions.tsv` once step 3 took the check out of its case (43 rows): 137 checks, of 52
cases, are made by a `parse` case on the same fixture (3 cases that were
there and 38 new ones), and 193, of 21 cases, by a Rust test that reads the
object (one case has both). The table above was the estimate, and two of its rows
went otherwise: the validity dates of a certificate that a PE file carries
have their home in a `parse` case, and `undecoded_extensions` in an error has
a home as every other counted member has. The count leaves out what is no
decoded field:
the recommended shape also drops `trust.required_eku` and
`trust.lifetime_signing` from the answer, which 65 cases assert on a
signature, and step 4 gives those their Rust tests.

| Assertion today | New home |
| --- | --- |
| `timestamp`, a number, and `timestamp_verification` | `timestamp.signing_time` and the other members of the `timestamp` object (step 4) |
| a signer's `trust.chain` | `signatures[].path` (step 3) |
| a timestamp's `trust.chain` | `timestamp_verification.path` (step 3), then `timestamp.path` (step 4) |
| the certificates a signature carries | `--include certificates` |
| `chain_trusted`, `revocation_checked`, a revocation's status and method | `policy.trust`, `policy.revocation` and two warnings |
| `signature_policy` and the two allowances | `policy` |
| `trust.validation_time` | `time` |
| `trust.required_eku`, `trust.lifetime_signing` | Rust tests of `Path`, which step 4 adds in the same commit |
| `decided_without_next_update`, `revoked_after_signing` | the warning of that code |
| a failing file's `signature_outcomes` | `signatures`, one level up, repointed also where a case asserts it absent |
| a passing file's `signature_outcomes` | `signatures` |
| the exact length of `signatures` under `any` | the failed entries too |
| the signer certificate's name or hash | `signer` |
| the CRL list | `--include crls` |
| a certificate's name in an error | `details.certificate.subject`, now text |
| a result's file digest, `expected` and `computed` | one `value` in `digests` |

**What `make verdict-report` proves, and does not.** It runs the head's cases
through the base's verifier and the head's and compares each case's exit code,
`ok`, and each input's error code and stage
([testing.md](../testing.md#verdict-report)). So it shows that no verdict the
cases reach moved. It does not see a qualifying member that was dropped, a
check of a decoded field that left a case, or an assertion that a list is
absent which now names a member nothing writes. A case that adds `--include`
exits 2 on the base verifier, which does not know the option, and is listed:
step 3's pull request lists those as expected.

**The guard for assertions.** Each step that removes or renames something a
case asserts adds rows to `tests/moved-assertions.tsv` (a file under
`docs/tasks/` is named for a task alone, which a repository test requires),
which stays as the record of the move: one row for each case and removed
pointer of `json`, `json_absent` or `contains`, and one of kind `length` for
each list whose asserted length leaves, with the case or Rust test that
now checks it, or why nothing has to. `tests/repository/moved_assertions.rs`
(step 3) holds each row to an assertion that is gone from its case and to a
home that is there; a step that needs a row with a reason in place of a home
adds that form to the test. From step 3 on it also fails a `verify` case that
asserts under a `trust.chain`, so a case written while the steps are open is
written against `path`. A `json_absent` pointer under a member
the step renames or drops takes a row too, or is repointed: left alone it names
a member nothing writes, and checks nothing. The pull request's reviewer lists
both kinds again from the base's and the head's `tests/cases.json` and requires
a row or a repointing for each. Nothing merges with an assertion that has no
new home. A step that merges before `tests/moved-assertions.tsv` (new) exists
lists its rows in its pull request's description, each with case, kind, pointer and home, and the task
that creates the table copies them in: step 5's were in PR #408's, under
"The assertions that moved", and step 3 copied them (the four of the case step 5
renamed that the case still makes under its new name are no rows). Step 2's table, `tests/decoded-field-homes.tsv`, already names
the home of each decoded-field check, and a repository test holds each of its
rows to an assertion that is still in its case: a step that removes one moves
its row here, after it has run that table's recount for the `verify` cases
added since (`cargo test --locked --test repository
every_counted_check_has_a_row -- --ignored`). Step 4, now the last that removes a member, deletes that table and
its test (`tests/repository/decoded_field_homes.rs`): a row left then is of a
member the result keeps, whose check stays in its `verify` case and needs no
other home.

Rules for every step:

- No check leaves a case before its replacement is on main or in the same
  commit.
- No `exit_code`, `ok`, `code` or `stage` of a case changes but where a
  result's size does it, and the pull request names each such case:
  `limit-007-total-report-over-the-limit` needs a lower limit (an estimate),
  `crl-065-a-failure-of-two-signatures-fits-the-reserve` (step 5 renamed it) reports
  its own code in place of `failure_report_bytes`, and at step 3 `path` may push a result over a size limit.

## The limits work

- LIMIT-T043: the answer no longer grows with certificates times signers.
- LIMIT-007's limits are 8 MiB a successful file, 32 MiB a command's
  successes, and a reserve of 64 KiB for a failing result.
- LIMIT-T027 keeps its order (what its entry in `TODO.md` waits for), and
  the owner's count of 64 reports stays.
- The budget's charges stay as they are until LIMIT-T027, those made for
  reports included (`reports`, `report_certificates`): dropping one with the
  report it is named for would accept more than the owner approved.
  `report_certificates` is charged for every path search too
  (`TrustStore::verify`), so the reports' going does not empty it.
- LIMIT-T053 was fixed on today's types (the owner's order of 2026-12-24): a
  failed signature holds the DER of the certificates it names, shared, not JSON
  copies. Each member changed once.
- LIMIT-T049 bounds what is held in memory for reports, and rejected building
  them only when read because their fields were public; accessors remove that
  reason.
- LIMIT-T033: the 8 MiB result limit still bounds a result with `--include`.
- Step 5 let more files pass a limit, and step 4 lets more, so
  [Measured figures](../testing.md#measured-figures) applies to it.

## Order of work

One task and one pull request each, each leaving main green. Steps 1 to 3 come
first so that a check has its new home before step 4 removes the old one; the
homes only step 4's types can give, such as Rust tests of `Path`, step 4 adds
in the same commit.
Step 4 is large and cannot be split without a layer that keeps both shapes,
which AGENTS.md forbids. LIMIT-T055 changed no output and has landed (PR #384).
Step 5 came before steps 3 and 4 (LIMIT-T053, PR #408), as LIMIT-T027 waited for it.

| Step | Task | What changes | Cases | Waits for |
| --- | --- | --- | --- | --- |
| 1 | LIB-T037 | public certificate and CRL objects with `from_der` and readers, `inspect::certificate`; only additions | none | none (LIB-T036, the split of `engine/src/trust.rs`, merged as PR #372) |
| 2 | INSPECT-T006 | the new `parse` cases, and Rust tests for the checks that leave the case list; nothing removed | added only | none (LIB-T037 merged as PR #385) |
| 3 | CLI-T021 | `--include`, PEM for results that are not rejections; `signatures[].path` and `timestamp_verification.path`; both beside today's output | added; the chain checks move to `path` | none (INSPECT-T006 merged as PR #394) |
| 4 | LIMIT-T043 | `Verification`, `Rejection`, `Signature`, `Answer`, `policy`, `warnings`, `timestamp` as an object, `schema_version` 2; POLICY-003 and CRL-065 rewritten; the report types it replaces deleted. Of errors: `details` private, the outcomes out of `error`, a CRL by four fields and `FailureCrlReport` gone, the objects in place of the DER, and `tests/decoded-field-homes.tsv` and its test deleted | most of the 400 | none (CLI-T021 merged as PR #401) |
| before 5 | LIMIT-T055 | a failure that names certificates to ask about carries them as typed values; no product code in the engine reads a value out of `details` (copying the map whole stays), which a source scan guards | none | none |
| 5 | LIMIT-T053 | done, before step 4: errors name certificates by subject and SHA-256 and build no `CertificateReport`, and list at most 16 of a CA's purposes; `certificate_der` gives the DER | 45 edited, one renamed, 7 added | none (LIMIT-T055 merged as PR #384) |

Step 4 also settles what an error quotes from the file, with LIMIT-T062 or after it: that
task writes long digests, names and OIDs of `details` by length and SHA-256, on the same errors.

The first acceptance line of LIMIT-T055, of step 4 and of step 5 is to list
every reader again:

```sh
# LIMIT-T055
grep -rnw details engine/src --include=*.rs --exclude=domain.rs
# step 4 (LIMIT-T043)
grep -rnwE 'SignatureReport|SignatureOutcome|TimestampReport|TrustReport|RevocationReport|CrlReport|VerificationBundle|der_hex|undecoded_extensions' \
  engine/src --include=*.rs --exclude=domain.rs
# step 5 (LIMIT-T053)
grep -rnwE 'CertificateReport|FailureCrlReport' engine/src --include=*.rs --exclude=domain.rs
```

A text search misses a read made through an inferred type, so the task then
proves its list with the compiler: with `details` renamed, or the types
deleted, in every feature set `make lint` checks, each reader left is an error.

Neither search reads `tests/`. The tests of `tests/cli/signer_certificates.rs`
(INSPECT-T006) are the home of decoded-field checks on MSI, MSIX, PowerShell
and RDP files, and take a certificate's DER from `der_hex` in the command's
result, but for the certificate an error names, which they take from the
library's `certificate_der` since step 5. Step 4, which removes the member for a signer and
a path's certificate, gives those
tests the object from the library's result in its place, in the same pull
request. A step that removes an assertion which a row of
`tests/decoded-field-homes.tsv` names, step 3 for a path's among them, runs
that table's recount first and
moves the row, and step 4 deletes the table and its test, as "The guard for
assertions" says.

Step 3 restates [compatibility.md](../compatibility.md#raw-der), which says an
encoding is printed as lowercase hexadecimal: PEM is the same bytes in base64.
Step 4 changes `docs/cli.md` ("Output contract"), `docs/library.md` (with the
migration note), `docs/compatibility.md` ("Schema versions", "Supplied
artifacts and selected evidence" and the states table), `docs/glossary.md`
("signature outcome", "selected evidence", "verification state" and
"discounted listing" name members that go), `docs/boundaries.md` and the format
pages that describe members that move; each other step documents what it adds or removes. CRL-T002
follows step 4, where the CRL a path used has a place (`Path::revocation`).
CRL-T070 reads `signature_outcomes`, which step 4 moves.

CRL-T142 is finished by step 3 for accepted files only. Left are which CRLs
an accepted result should hold, as none fits beside more than about 6 MiB of
them and each file's result of a command holds them all
([host-limits.md](../host-limits.md)), and the
retrieved CRLs of a rejected file, which wait for step 4 (LIMIT-T043), where errors
name a CRL by SHA-256 and header: step 5 left what an error says of a CRL as it was. Whether a rejection gets an allowance of its own for
them is that task's question: a diagnostic choice that accepts nothing new,
unless it changes a code.

## Risks, and what not to copy from OpenSSL

- A script that counts `signatures`, or ignores `verified`, now sees failed
  signatures.
- A saved result holds no certificates unless `--include` was given, and a
  rejected file's holds none at all.
- Some 400 edited cases could hide a regression; the guards are the verdict
  report and the table of moved assertions ([Tests](#tests)).
- A reader builds its value on each call, but for `sha256` and a CRL's two
  dates, so a caller in a loop pays each time.
- Not copied: a verdict as text on stderr (apps/cms.c:1395); silence when
  revocation was not checked; certificates written over an existing file before
  anything is verified (apps/cms.c:1073-1083, :1549-1562); a path that a
  caller keeps only by setting a callback.

## Illustration, for step 4 to settle

Nothing in this section binds a step: a step's task document is its
specification, and the sketch and the examples only show one shape, which step 4
settles with cases first.

### The types

```text
pub struct Verification            // an accepted file; replaces VerificationBundle
  answer(&self, include: Include) -> Answer   // what `verify` prints
  signatures(&self) -> &[Signature]           // file order, failed ones included
  warnings(&self) -> &[Warning]               // the file's own
  crls(&self) -> &[Crl]                       // what the store held, retrieved ones too
  format(&self) -> VerifiedFormat
  file_sha256(&self) -> &str
  policy(&self) -> &Policy                    // the printed `policy`
  rdp(&self) -> Option<&RdpCoverage>
  appx(&self) -> Option<&AppxReport>
  crl_retrieval(&self) -> Option<&CrlRetrievalReport>

pub struct Rejection               // a rejected file; a std Error
  error(&self) -> &VerificationError          // the deciding signature's, or the file's
  signatures(&self) -> &[Signature]           // empty when the error belongs to none
  answer(&self) -> Answer
  policy(&self) -> &Policy
  warnings(&self) -> &[Warning]               // the file's own
  // converts into VerificationError

pub struct Signature               // replaces SignatureOutcome + SignatureReport
  nested_depth(&self) -> usize
  parent(&self) -> Option<usize>
  result(&self) -> Result<&VerifiedSignature, &VerificationError>
  warnings(&self) -> &[Warning]             // a failed signature has them too

pub struct VerifiedSignature
  digest_algorithm(&self) -> DigestAlgorithm
  digests(&self) -> &Digests
  time(&self) -> Time                       // judged at, and from what
  signer(&self) -> &Certificate
  certificates(&self) -> &[Certificate]     // carried; untrusted
  path(&self) -> Option<&Path>              // None: integrity only
  timestamp(&self) -> Option<&Timestamp>    // kind(), signer(), path(),
    // signing_time(), other_certificate_choices() (CMS-012: the token's)
  other_certificate_choices(&self) -> &[CertificateChoice]

pub struct Path                    // replaces TrustReport + RevocationReport
  certificates(&self) -> &[Certificate]     // signer first, anchor last
  anchor, validation_time, required_eku, lifetime_signing
  revocation(&self) -> &Revocation          // status, method

pub struct Certificate             // cheap to clone; shared (as step 1 built it)
  from_der(der: &[u8]) -> Result<Certificate, DecodeError>   // fails closed
  der, to_pem, sha256, subject, issuer, serial_number,
  not_before, not_after, version, extensions,
  public_key_algorithm, signature_algorithm
  key_usage(&self) -> Result<Option<KeyUsageReport>, UndecodedReason>
  extended_key_usage, basic_constraints: the same shape

pub struct Crl                     // (as step 1 built it)
  from_der, der, to_pem, sha256, issuer, this_update, next_update,
  signature_algorithm, extensions
```

### The JSON

The examples are the end state, after step 4, and drop the `fixtures/` prefix
from `file`. They are not the pinned schema: where a choice of an error's shape is open
they show today's members. A script made them by reshaping today's output;
nothing was built.

A passing file (`tsa-good.exe`):

```json
{
  "command": "verify",
  "ok": true,
  "results": [
    {
      "file": "tsa-good.exe",
      "file_sha256": "5e7a2e5696619a50e2262033879dfe7e6e0bf17bf3753d8ac4501200fc639276",
      "format": "pe_authenticode",
      "ok": true,
      "policy": {
        "allow_countersignature_content_type": false,
        "require_critical_tsa_eku": false,
        "revocation": "crl",
        "signatures": "all",
        "trust": "roots",
        "validation_time": 1800000000
      },
      "signatures": [
        {
          "digest_algorithm": "sha256",
          "digests": {
            "image": {
              "algorithm": "sha256",
              "value": "dea5b51087a941e1757bc435b116fc1a7dfc9c8343bf4cb27b7fc9431a9dd30f"
            }
          },
          "nested_depth": 0,
          "path": [
            {
              "sha256": "c7c035de80f09cba3d044a9879f12fea45541bdd6d8957c47f59521b3f9051d8",
              "subject": "CN=rssig test publisher"
            },
            {
              "sha256": "240a0d897e8088d327bf395e4b083d3ef395189a3e001e6f367a01b91cbae844",
              "subject": "CN=rssig test root"
            }
          ],
          "signer": {
            "sha256": "c7c035de80f09cba3d044a9879f12fea45541bdd6d8957c47f59521b3f9051d8",
            "subject": "CN=rssig test publisher"
          },
          "time": {
            "at": 1800000000,
            "from": "timestamp"
          },
          "timestamp": {
            "kind": "rfc3161",
            "path": [
              {
                "sha256": "1cf96e8602f698babc145f570772149e09a3adaef25b2f4cc91d04f07cebc3a8",
                "subject": "CN=rssig test TSA"
              },
              {
                "sha256": "240a0d897e8088d327bf395e4b083d3ef395189a3e001e6f367a01b91cbae844",
                "subject": "CN=rssig test root"
              }
            ],
            "signer": {
              "sha256": "1cf96e8602f698babc145f570772149e09a3adaef25b2f4cc91d04f07cebc3a8",
              "subject": "CN=rssig test TSA"
            },
            "signing_time": 1800000000
          },
          "verified": true,
          "warnings": []
        }
      ],
      "warnings": []
    }
  ],
  "schema_version": 2
}
```

The same file with a CRL that revokes the signer:

```json
{
  "command": "verify",
  "detail": "certificate chain validation failed: a certificate in the path is revoked",
  "ok": false,
  "results": [
    {
      "error": {
        "causes": [
          "certificate chain validation failed: a certificate in the path is revoked"
        ],
        "code": "certificate_revoked",
        "detail": "certificate chain validation failed: a certificate in the path is revoked",
        "details": {
          "affected_certificate": "c7c035de80f09cba3d044a9879f12fea45541bdd6d8957c47f59521b3f9051d8",
          "certificate": {
            "sha256": "c7c035de80f09cba3d044a9879f12fea45541bdd6d8957c47f59521b3f9051d8",
            "subject": "CN=rssig test publisher"
          },
          "crl": {
            "issuer": "CN=rssig test root",
            "next_update": 1800001000,
            "sha256": "03d7b931fce4ea3bf9aeb2a7eac6cd412abb96e54e94b1d8ee21cd99dc648752",
            "this_update": 1799999800
          },
          "crl_entries": [
            {
              "extensions": [],
              "revocation_time": 1799999850,
              "serial_number": "02"
            }
          ],
          "required_eku": "1.3.6.1.5.5.7.3.3"
        },
        "message": "certificate chain validation failed: a certificate in the path is revoked",
        "stage": "revocation",
        "title": "Certificate revoked",
        "type": "https://github.com/goatwu1993/rssig/blob/main/docs/problems.md#certificate_revoked"
      },
      "file": "tsa-good.exe",
      "ok": false,
      "policy": {
        "allow_countersignature_content_type": false,
        "require_critical_tsa_eku": false,
        "revocation": "crl",
        "signatures": "all",
        "trust": "roots",
        "validation_time": 1800000000
      },
      "signatures": [
        {
          "error": {
            "causes": [
              "certificate chain validation failed: a certificate in the path is revoked"
            ],
            "code": "certificate_revoked",
            "detail": "certificate chain validation failed: a certificate in the path is revoked",
            "details": {
              "affected_certificate": "c7c035de80f09cba3d044a9879f12fea45541bdd6d8957c47f59521b3f9051d8",
              "certificate": {
                "sha256": "c7c035de80f09cba3d044a9879f12fea45541bdd6d8957c47f59521b3f9051d8",
                "subject": "CN=rssig test publisher"
              },
              "crl": {
                "issuer": "CN=rssig test root",
                "next_update": 1800001000,
                "sha256": "03d7b931fce4ea3bf9aeb2a7eac6cd412abb96e54e94b1d8ee21cd99dc648752",
                "this_update": 1799999800
              },
              "crl_entries": [
                {
                  "extensions": [],
                  "revocation_time": 1799999850,
                  "serial_number": "02"
                }
              ],
              "required_eku": "1.3.6.1.5.5.7.3.3"
            },
            "message": "certificate chain validation failed: a certificate in the path is revoked",
            "stage": "revocation",
            "title": "Certificate revoked",
            "type": "https://github.com/goatwu1993/rssig/blob/main/docs/problems.md#certificate_revoked"
          },
          "nested_depth": 0,
          "verified": false,
          "warnings": []
        }
      ],
      "warnings": []
    }
  ],
  "schema_version": 2,
  "title": "Certificate revoked",
  "type": "https://github.com/goatwu1993/rssig/blob/main/docs/problems.md#certificate_revoked"
}
```

`--signatures any` with one good and one bad signature:

```json
{
  "command": "verify",
  "ok": true,
  "results": [
    {
      "file": "bad-nested-signature.exe",
      "file_sha256": "61f99e2ff1668f46999066f4d87c5a8322f9add25d7702ae45b7793bf0fd767b",
      "format": "pe_authenticode",
      "ok": true,
      "policy": {
        "allow_countersignature_content_type": false,
        "require_critical_tsa_eku": false,
        "revocation": "crl",
        "signatures": "any",
        "trust": "roots",
        "validation_time": 1800000000
      },
      "signatures": [
        {
          "digest_algorithm": "sha256",
          "digests": {
            "image": {
              "algorithm": "sha256",
              "value": "dea5b51087a941e1757bc435b116fc1a7dfc9c8343bf4cb27b7fc9431a9dd30f"
            }
          },
          "nested_depth": 0,
          "path": [
            {
              "sha256": "c7c035de80f09cba3d044a9879f12fea45541bdd6d8957c47f59521b3f9051d8",
              "subject": "CN=rssig test publisher"
            },
            {
              "sha256": "240a0d897e8088d327bf395e4b083d3ef395189a3e001e6f367a01b91cbae844",
              "subject": "CN=rssig test root"
            }
          ],
          "signer": {
            "sha256": "c7c035de80f09cba3d044a9879f12fea45541bdd6d8957c47f59521b3f9051d8",
            "subject": "CN=rssig test publisher"
          },
          "time": {
            "at": 1800000000,
            "from": "validation_time"
          },
          "verified": true,
          "warnings": []
        },
        {
          "error": {
            "causes": [
              "CMS signature verification",
              "signature error"
            ],
            "code": "invalid_signature",
            "detail": "CMS signature verification: signature error",
            "details": {},
            "message": "CMS signature verification: signature error",
            "stage": "cms",
            "title": "Invalid signature",
            "type": "https://github.com/goatwu1993/rssig/blob/main/docs/problems.md#invalid_signature"
          },
          "nested_depth": 1,
          "parent": 0,
          "verified": false,
          "warnings": []
        }
      ],
      "warnings": []
    }
  ],
  "schema_version": 2
}
```

## Open points

The design leaves these undecided or unverified; the step named settles each.

Step 1 (LIB-T037) settled its three, in PR #385
([library.md](../library.md#certificate-and-crl-objects-lib-t037)):

- The names: the module `x509`, `Certificate`, `Crl` and `DecodeError`, and a
  reader named for the report field it gives and returning that field's
  type (`sha256` lends a `&str`, and a reader of a decoded extension gives
  the type in a `Result`). `Path`, which would share a name with the standard library's, is
  step 4's to name.
- The public objects share no data with `DecodedCertificate`: they are types
  of their own until step 4, made only by a caller's `from_der`. A
  `Certificate` holds its DER, the SHA-256 of it, computed in `from_der`, and
  the decoded certificate; a `Crl` its DER, that digest and its decoded
  header without its entries. Neither holds a report: `inspect::certificate`
  builds one on each call. So LIMIT-T039 and LIMIT-T049 are as they were.
- Only `basic_constraints`, `key_usage` and `extended_key_usage` can fail,
  with the `UndecodedReason`. The object holds the decoding, so no other
  reader can fail.

Step 2 (INSPECT-T006) settled its two, in PR #394:

- Case by case, 52 cases have decoded-field checks that a `parse` case makes:
  `parse` prints every member they assert of a certificate a PE file
  carries, the certificates of a timestamp token among them. It prints no
  decoded field of a root that only the store holds or of a CRL, and nothing
  of a file it does not read.
- Those are the checks of the Rust tests, in `engine/tests/x509.rs` for a
  root or a CRL the command is given as a file and in
  `tests/cli/signer_certificates.rs` for a certificate of an MSI, MSIX,
  PowerShell or RDP file. The recount is in "Tests", and what step 4
  owes the tests of the second file is in "Order of work".

Step 3 (CLI-T021) settled its two, in PR #401:

- A `subject` in `path` follows PATH-042, which step 5 fixed for errors: over 1,024
  octets of DER it is left out, with `subject_length`, and the hash is always given.
  A `path` and an error use the same type (`NamedCertificate`), and the case
  `cli-path-list-a-subject-over-1024-octets-is-left-out` pins the cut in `path`.
  The text stands whole in `trust.chain` beside it until step 4, which takes the
  reports out of a result; the paths that share a certificate's report share the
  path's text in memory.
- The certificates only a failed entry's error names are written by
  `--include certificates` too, after those of `signatures` (the case
  `cli-include-certificates-lists-what-a-failed-entry-names`): their DER is
  `certificate_der`'s, so a result read back from JSON lists none of them anew.
- The description of PR #401 gives the measured sizes of results without and with each value
  of `--include`. The largest result among the cases, of a file whose
  signature carries a certificate with a name of 1 MiB, is 6.3 MB and with
  `--include certificates` 7.7 MB, under the 8 MiB of LIMIT-007. With
  `--include crls` a result holds four thirds of the DER of every CRL its
  store held, so beside more than about 6 MiB of CRLs no result fits, and
  each file of a command counts them toward the batch's limit
  (arithmetic; [host-limits.md](../host-limits.md)); CRL-T142 keeps that.

Step 4 (LIMIT-T043):

- The exact member names and warning codes, cases first.
- What a verified signature of a rejected file prints, with a case at the
  64 KiB reserve.
- Whether an empty `warnings` is written or left out, and how a signature's
  warning says it is about the timestamp's path.
- Whether `weak_algorithm_permitted` (new) marks the permission or a digest
  that was accepted through it.
- Whether `VerificationError` keeps `Deserialize`. Proposed: drop it, as a
  value read back has no objects; `Answer`'s errors would then need a type of
  their own.
- Whether `crl_retrieval` keeps only its failures. Proposed: the retrieved CRLs
  appear under `--include crls` with a source and URL. That would change
  [what a result keeps](#what-stays-and-the-decision-entries), and would leave a
  rejected file's retrieved CRLs to be settled (CRL-T142), as `--include` adds
  nothing to its result.
- Search every decision index again for entries whose rule or wording names a
  member that moves, before any is reworded.
- What `parse` writes as `schema_version`: it shares the constant with
  `verify`.
- The members the design does not name: `fractional_seconds`, and a bundle
  member's nested result.
- "Answer" and "Rejection" as terms in the [glossary](../glossary.md), which
  uses "answer" for what a CRL source returns.
- The counts of "Tests" made again; the Rust tests that must change were not
  counted.
- The bound that "Measured figures" asks for.
- Whether the object keeps the decoded certificate beside its DER, as step 1
  built it, once a verification holds one for every certificate of a file in
  place of `DecodedCertificate`, or holds DER alone and decodes when read
  (LIMIT-T049's bound). The readers' signatures allow either, but for a
  reader that would then decode and could fail.
- `DecodedCertificate` also shares what the trust checks have read of a
  certificate (`CertificateScope`), which the object does not hold and which
  must be `Sync` if it moves into it.
- The source scan `a_certificate_or_crl_is_decoded_only_through_the_oid_check`
  (`engine/src/tests/certificate_oids.rs`) refuses the text of a call of the
  object's constructor in product code under `engine/src`, taking it for
  x509-cert's decoder: step 4 names the object so that the scan tells the two
  apart, or changes the scan with a test of both.

Step 5 (LIMIT-T053) settled two, in PR #408:

- Holding DER closes LIMIT-T053: a failure holds each named certificate's DER once. Step 1's
  object holds the decoded certificate too, and step 4 settles whether it still does.
- No error holds a subject as a `DistinguishedName` of JSON values:
  `appx_publisher_mismatch` names the signer in `details.certificate`.

Of errors, step 4 settles what is left:

- One prose member on an error. `message` always equals `detail`, and the
  rejected example prints one sentence seven times. Cases assert a result
  error's `title` (487), `type` (141), `message` (174) and `detail` (146), so
  count what each reads before choosing; print `causes` only when it adds
  something.
- `details.affected_certificate`, a bare hash, beside `details.certificate`:
  keep one.
- `certificate_der` gives octets and not an `x509::Certificate`: whether accessors
  by role that give the object replace it or join it.
- A new name for the budget resource `reports`, which LIMIT-T052 is written
  against.
- Making `VerificationError::details` private to `engine/src/domain.rs`, with an
  accessor for callers: the compiler then holds the rule that only the writers
  LIMIT-T055 adds write it. It changes the public API and the tests that read the
  field, so it goes with the error's new shape: step 5 left the field public.
