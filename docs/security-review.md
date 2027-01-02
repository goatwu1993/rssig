# Security review

What assurance rssig has today, what it does not have, and where an
independent reviewer should start. How to report a vulnerability, and which
versions are supported, is in [SECURITY.md](../SECURITY.md).

rssig is pre-release (0.x). **It has had no independent security review or
audit.** Its code, its decision entries, its tests and the reviews of its
pull requests are written with AI assistance; the repository owner answers
the questions [AGENTS.md](../AGENTS.md#ask-the-owner-first) reserves for them. A
passing test suite, a fuzz run with no findings, or high coverage shows that
the code does what its cases pin, not that the pins are right
([decisions](decisions.md#pinned-expectations)), and it is not an audit or a
certification. rssig does not reproduce Windows trust policy
([boundaries](boundaries.md)). Do not describe it as audited, certified or
Windows-equivalent.

## Assurance today

### Evidence that exists

| Evidence | What it shows | Its limit |
| --- | --- | --- |
| [Decision indexes](decisions.md) | A numbered entry states a rule, its status (Decided or Observed) and its sources: OpenSSL and Bouncy Castle at the commits in the [entry format](decisions.md#entry-format) for CMS, signatures, timestamps, paths and CRLs; Microsoft's documentation, then osslsigncode, jsign and relic, for Windows formats. | Written and checked with AI assistance. Observed entries record current behavior, not an argued result; the owner reviews them at the 1.0 gate (DOC-T012). |
| The specification: [`tests/cases.json`](../tests/cases.json), its schema, the [output's schema](../tests/output.schema.json), the fixtures and [manifest](../tests/fixtures/manifest.json) | Language-independent cases, each a pinned result with its decision; good fixtures paired with narrowly changed bad ones ([testing](testing.md)). | Pins what the verifier does. A case written from the same understanding as the code shares its mistakes. |
| Rust tests and coverage | Named CLI tests, engine tests, unit tests of parser bounds and cryptographic invariants, and repository checks, all in `cargo test --locked`, on Linux and macOS in CI, with a coverage report ([testing](testing.md)). | No coverage threshold; covered code is not proved correct. |
| [Fuzz targets](fuzzing.md) | Targets for the parsers and the public parse and verify entry points, listed in [`fuzz/targets.txt`](../fuzz/targets.txt) and run on `main` every six hours and longer once a week, and on no pull request. | Short runs find shallow bugs; the [recorded runs](fuzzing.md#recorded-runs) are minutes per target. No findings is not evidence of absence. |
| [Parser bounds audit](parser-bounds.md), [what a verification counts and holds](verification-budgets.md), [host limits](host-limits.md) | Structural arithmetic, each structure, each path search, the reports of a file and host input are bounded, with tests at the bounds. | The parser audit "does not establish exhaustive input safety". |
| CRL differential (`engine/src/trust/crl_differential.rs`, CRL-T093) | In every test build, the limbo and PKITS runs and every fuzz target, webpki 0.103.16 reads every CRL rssig's own CRL reader (`engine/src/trust/rssig_crl.rs`), the one production uses since CRL-T093, reads, and panics on any difference in the reading or its report but the predicted differences (CRL-T094, which only a library caller's store reaches, CRL-060, CRL-067, a date before 1970 and an invalidityDate that is a UTCTime, CRL-071, a long value, CRL-076, a v1 CRL and one without extensions, CRL-077, a point named relative to the issuer, CRL-089, and a role without a point, CRL-006); the `compare_crls` fuzz target does the same on raw octets. On 2026-12-08: the `tests/cases.json` run (1,423 admitted, 32 rejected), the limbo run (21 admitted, 2 rejected) and the PKITS run (566 admitted, 50 rejected) found no difference, none skipped ([testing](testing.md#crl-differential)). | Test-only. It proves agreement with webpki, not that webpki's rules are right (CRL-056, CRL-089 and CRL-090 list the departures). |
| Revocation cross-check (`engine/src/trust/crosscheck.rs`, CRL-T011) | In test builds, webpki's own revocation check re-runs on each accepted path with the CRLs rssig chose and panics if the two disagree. | Test-only. It cannot judge which CRL rssig chose. For a timestamped signer or a TSA that a counting CRL lists, it also proves TIME-015's conditions across the issuer's CRLs and refused bodies. |
| [x509-limbo harness](limbo.md) (TEST-T028) | `make limbo` runs every case of the [x509-limbo](https://github.com/C2SP/x509-limbo) corpus, at a pinned commit and digest, through rssig's path validation and plain webpki ([how to run it](testing.md#x509-limbo-harness)). The run of 2026-12-02 judged 6,964 of 9,807 cases for rssig: 56 fail-open, none of them a case webpki rejects, and 14 fail-closed; each is classified in the [triage](limbo.md#triage-of-2026-12-02), and the candidate bugs are tasks. An earlier one-off run (2026-11-29) found that rssig used a CRL marking its cRLNumber critical (`crl::crlnumber-critical`), fixed as [CRL-052](crl.md#crl-052-a-crl-that-marks-its-crlnumber-critical-is-unusable) (CRL-T063). | In CI it fails on a panic, a case it cannot read, a disagreement with its triaged list (a new acceptance, a stale line, a listed case webpki stops accepting, or in class 6 rejecting), or a run that accepted a case without comparing an accepted search in the path differential, or that has cases carrying CRLs and compared no CRL reading in the CRL differential (CRL-T093), on the pull requests that touch the engine or the harness and weekly; the triaged cases themselves are accepted, and the corpus is not committed. It asks rssig for a path only, with serverAuth or clientAuth usage, no signature, timestamp or file format, and no peer name, so a name-only case is not judged, though each one outside `bettertls` is triaged ([what rssig is asked](limbo.md#what-rssig-is-asked)). |
| Path differential (`engine/src/trust/differential.rs`, PATH-T028) | In every test build, the limbo run and every fuzz target, webpki runs beside rssig's own path builder (`engine/src/trust/rssig_path/`), the one production uses since PATH-T029, on each search and each root loaded, with the verdicts rssig's check gave rssig's builder replayed to it, and panics on any difference in reading, candidates offered, result, or the signature checks and hashed octets of each builder. On 2026-12-08, with rssig's builder authoritative (PR #169): 927 accepted and 339 rejected searches over `tests/cases.json`, 3,820 and 5,454 over x509-limbo, 285 and 451 over NIST PKITS, the same counts as webpki-authoritative runs of 2026-12-03, none differing; and 1,141 and 9,812 roots compared as loaded over the cases and x509-limbo. Since PATH-T039 a certificate with a critical policy extension, which rssig processes (PATH-027) and webpki rejects, is a predicted difference: webpki must do exactly what rssig's builder does with that reading undone. Then: 937 accepted, 345 rejected and 16 predicted searches, 1 such signer and 1,171 roots loaded over the cases, 3,820, 5,454 and 0 over x509-limbo, 267, 310 and 159 over NIST PKITS, none differing otherwise. | Test-only, and against webpki only: it shows the builder is webpki's twin, not that either is right; x509-limbo and NIST PKITS say where both are wrong. Where a certificate is read otherwise by design, webpki is compared with a prediction built from rssig's own builder, so a defect in what the prediction shares with rssig's builder is not caught there. |
| [NIST PKITS harness](pkits.md) (PATH-T038) | `make pkits` runs every test of NIST's path validation suite (the RSA 2048 and SHA-256 edition, 249 rows, each file pinned by digest) through rssig's own path builder and webpki on the files as given, and through rssig's trust step with the test's CRLs ([how to run it](testing.md#nist-pkits-harness)). Each row is judged against the result PKITS gives an application that, like rssig, processes certificate policies (PATH-027) but no delta CRL, or distribution point or CRL form beyond a partition or complete CRL matched by any distribution point name RFC 5280 matches (CRL-T126, CRL-T132) or scoped by role alone (CRL-006), or, where neither PKITS nor a requirement it tests settles the result for rssig (4.15.2 to 4.15.10, which PKITS calls relevant only to an application that processes delta CRLs), against the harness's own reading. The run of 2027-01-01 (CRL-T153's CRLs scoped by role alone, after CRL-T076's delta CRL entries, PATH-T083's signers that are CAs, PATH-T082's URI constraints, PATH-T036's directory name constraints and self-issued issuers, PATH-020's dates before 1970, PATH-T074's email name constraints, PATH-045's unique identifiers, CRL-T092's CRLs of another certified key, CRL-T132's issuer-relative partitions, CRL-T126's distribution point names, PATH-T039's policy processing and PATH-037's name comparison) judged 206 rows against PKITS's results: rssig agrees with PKITS on 192, for the reason PKITS names; none is fail-open; 3 are fail-closed; 11 are rejected for another reason than PKITS names. The 34 items that set a policy input are judged with it through a test-only entry and counted apart (all 34 agree). On the rows of 4.8 to 4.12 both run, rssig and Bouncy Castle e03fee0b agree. The two builders differ on none of the 249 but as the differential predicts where a certificate has a critical policy extension, a unique identifier or (PATH-020) a date before 1970, which webpki rejects, or the signer is a CA (PATH-003), or a candidate does not read (PATH-044), or an email name is under an rfc822Name constraint (PATH-022, where webpki rejects an rfc822Name and compares no other), or a name is under a directoryName constraint or a URI under a URI one (PATH-022), which webpki does not process, or a self-issued issuer is under a path length or name constraint (PATH-004, PATH-005), or a search holds names equal under OpenSSL's comparison and not in bytes (PATH-037), which webpki tells apart. Each disagreement is in the [triage](pkits.md#triage-of-2026-12-08) with its decision entry or task. | NIST's site is not reachable from where it was built: the expected results were transcribed from BoringSSL's table of the suite and checked against a vendored copy of NIST's PDF (version 1.0.1) and Bouncy Castle's tests, and the test data comes from two vendored copies that agree, not from NIST's archive ([sources](pkits.md#sources)). The trust step is asked without the signer's extended-key-usage requirement, which PKITS certificates cannot meet. 23 of the agreeing rows agree only because rssig lacks a capability and rejects or ignores what it cannot process, as PKITS requires (in 4.14, only with a rejection that the missing capability produces): they are no evidence for reason partitions, indirect CRLs or delta CRLs. PKITS gives no result for 4.15.2 to 4.15.10 without delta CRLs; the harness judges those 9 rows against its own reading, as regression expectations counted apart from PKITS's totals (7 agree, 1 fail-closed, 1 other reason). rssig itself fixes the policy inputs, so the rows judged with others are evidence for the policy algorithm, not for a run rssig makes. |
| [Reference harness](testing.md#reference-harness) (TEST-T084) | `make references` builds OpenSSL and Bouncy Castle at the commits in the [reference sources](decisions.md#reference-sources) and asks both about the signatures, timestamps, paths and CRLs of the cases. [`references/differences.txt`](../references/differences.txt) lists each case on which the three do not agree, with the entry or task that explains it. | Run by hand, not in CI. It judges what the cases hold, and nothing of a Windows format around the signature. |
| [certval comparison](comparison.md#certval-a-path-validator-not-taken) (PATH-T026) | rssig's own fixtures run through a second pure-Rust RFC 5280 validator in PR #123: it accepted 24 cases rssig then rejected and rejected some rssig accepts, each by a rule named there. | A comparison on rssig's own fixtures, not an independent corpus, and certval is itself a release candidate. |

### What does not exist

- **No independent review or audit** of the code, the decision entries or
  the specification, by a person or organization outside the project.
- **No Windows oracle.** No result has been compared with WinVerifyTrust or
  SignTool on a shared corpus; that comparison (TEST-T013) is deferred at the
  owner's request. rssig makes no claim of Windows policy parity.
- **Mostly synthetic fixtures.** Most fixtures are generated by the
  repository's own generators with its own public test keys. Others are
  signed by jsign 7.6 (MSI, CAB, PowerShell and other formats), but jsign is
  one of rssig's own reference implementations, so a mistake rssig took from
  it would pass both. Independently produced artifacts are few: two
  unmodified upstream SignTool fixtures (an MSI and an MSIX package) and RDP
  files signed with nfedera/rdpsign, published by RAWeb or signed by Azure
  Virtual Desktop
  ([manifest](../tests/fixtures/manifest.json)). There is no independently
  produced PE corpus or trusted chain and CRL combination yet (TEST-T011).
- **No full conformance gate.** The [x509-limbo harness](limbo.md) fails CI
  on a panic, an unread case, a change against its triaged list or a run
  without the path differential, not on any disagreement with limbo. The
  [NIST PKITS harness](pkits.md) fails the same way, and on any difference
  between rssig's two path builders; on
  2027-01-01 (CRL-T153) rssig agreed with PKITS on 192 of the 206 rows it judges
  against PKITS's results (23 of them only because it lacks a capability),
  and the rest are triaged, not fixed.
- **No automated dependency advisory or native-code boundary check**
  (BUILD-T003), and no 32-bit execution of the parsers (BUILD-T002).
- **No owner review of Observed entries yet** (DOC-T012).

A stronger claim than "pre-release, AI-assisted, unaudited" needs at least an
independent review of the areas below and a comparison with an independent
corpus (TEST-T011); x509-limbo and NIST PKITS judge certificate paths and
CRLs only.

## Where to review first

Ranked by what a mistake would cost: an acceptance bug before a denial of
service, and the code that decides trust before the code that feeds it.
A repository check fails when a path or name cited here in code type no
longer exists, and another fails when a Markdown link or heading anchor of
the repository reaches nothing ([Markdown links](testing.md#repository-checks)).

1. **Certificate path building.**
   `engine/src/trust.rs` (the search, `TrustStore`),
   `engine/src/trust/path_check.rs` (rssig's path check, `PathEvaluator`, and
   `path_error`, which ranks the results), `engine/src/trust/signer.rs` (the
   signer's usage), `engine/src/trust/extensions.rs` (certificate defects), the
   path-building seam
   `engine/src/trust/path.rs` (PATH-T027) and the builder production uses
   since PATH-T029, rssig's own `engine/src/trust/rssig_path/` (PATH-T028:
   its reader, certificate and anchor reading, name constraints, distrusted
   keys, ranking and reports; rules in [path-builder.md](path-builder.md)),
   root loading `engine/src/trust/loading.rs`, which reads each root with that
   builder, `engine/src/trust/names.rs`, and `engine/src/crypto.rs`, the
   RustCrypto signature adapter the builder uses. webpki's builder
   (`engine/src/trust/webpki_path.rs`) runs only in test builds, beside it
   (`engine/src/trust/differential.rs`). Check that a path ends only at a
   configured root, that embedded certificates are only candidates, the EKU
   and key-usage checks for signers and timestamp signers, the
   certificate-defect checks the builder does not make (PATH-013, PATH-014,
   PATH-050),
   that the builder reads untrusted DER within its bounds (PATH-016 to
   PATH-018), and how its failures are ranked and reported (PATH-025,
   PATH-026). Rules: [path.md](path.md),
   [certificate-paths.md](certificate-paths.md).
2. **CMS and Authenticode binding.** `engine/src/cms.rs`,
   `engine/src/parse/cms.rs`, `engine/src/parse/signer.rs`,
   `engine/src/verify/mod.rs`, `engine/src/verify/container.rs` (which bytes
   of each container are its embedded signature),
   `engine/src/verify/authenticode.rs`, `engine/src/verify/integrity.rs`,
   `engine/src/verify/listed.rs` (a file and the catalog that lists it) and
   `engine/src/verify/appx.rs` (bundle members' identity and signer),
   `engine/src/format.rs` (which verifier an input is sent to) and
   `engine/src/der.rs` (the DER reader under the PKCS#7 envelope), then the
   format parsers under `engine/src/parse/` and the hashers
   `engine/src/pe.rs`, `engine/src/msi.rs`, `engine/src/cab.rs`,
   `engine/src/navx.rs`, `engine/src/appx.rs` (with
   `engine/src/parse/appx/`), `engine/src/powershell.rs`, `engine/src/wsh.rs`
   and `engine/src/rdp.rs`. Check that the signed digest is bound to the
   bytes the format says are signed, that nothing outside the hashed ranges
   can change what a user runs, signer identification, signed attributes,
   and nested signatures. Rules: [cms.md](cms.md),
   [cms-security.md](cms-security.md) and the format indexes in
   [decisions.md](decisions.md#format-indexes).
3. **CRL usability and retrieval.** CRL selection and revocation in the path
   callback (`engine/src/trust/revocation.rs`, `evaluate_crls`, called in
   `engine/src/trust/path_check.rs`), a CRL's scope and entries
   (`engine/src/trust/loaded_crl.rs`; `engine/src/trust/written_names.rs`
   reads its names, untrusted DER, where x509-cert does not decode them), the points a certificate lists
   (`engine/src/trust/listed_points.rs`), the second verification of an accepted
   file with the names only OpenSSL finds equal, and a CRL signer's depth limit a failure, and the one after it without the bodies that did not load (`judged_last` in
   `engine/src/verify/mod.rs`, which every entry point ends with; `read_as_openssl` and `spoiled_by_a_body` in
   `engine/src/trust/path_check.rs`), the issuer's key
   (`engine/src/trust/issuer_key.rs`), CRL loading (`engine/src/trust/loading.rs`) and retrieval
   (`engine/src/retrieval.rs`), and rssig's CRL reader
   (`engine/src/trust/rssig_crl.rs`, CRL-T093, with the shared DER reader in
   `engine/src/trust/rssig_path/reader.rs`), which decides which CRLs are
   usable apart from rssig's own rules and reads untrusted DER. Check that a
   CRL decides only within its scope, issuer key and validity, that unknown
   status fails closed, that the reader reads within its bounds (CRL-056),
   and that fetched evidence is authenticated like supplied evidence. Rules:
   [crl.md](crl.md), [crl-retrieval.md](crl-retrieval.md).
4. **Timestamps and validation time.** `engine/src/verify/timestamp.rs`:
   which time a certificate is checked at, and when a timestamp token or
   countersignature is trusted at all. Rules: [tsa.md](tsa.md),
   [time.md](time.md), [validation-time.md](validation-time.md),
   [timestamp-profile.md](timestamp-profile.md).
5. **Limits.** `engine/src/verify/budget.rs`, the parsers under
   `engine/src/parse/`, and the host limits in `src/cli/limits.rs`. Check
   that hostile input cannot cause unbounded memory or time, and that a limit
   reached fails closed. Rules: [verification-budgets.md](verification-budgets.md),
   [parser-bounds.md](parser-bounds.md), [host-limits.md](host-limits.md).
6. **The HTTP CRL source.** `src/crl.rs` (`HttpCrlSource`,
   `check_public_http_url`): the only network code. Check that an input
   cannot make rssig reach a private, reserved or local address, including
   through DNS answers and redirects, and that requests, URLs, time and bytes
   stay within the documented limits. Rules:
   [crl-retrieval.md](crl-retrieval.md).
7. **Root loading.** `src/roots.rs` and `engine/src/trust/loading.rs`: that
   only roots, never embedded certificates, become trust anchors, and that a
   partial or malformed root set is rejected. Rules:
   [trust-loading.md](trust-loading.md).

A reviewer's findings are reported as [SECURITY.md](../SECURITY.md) says when
they are vulnerabilities, and otherwise as tasks in [TODO.md](../TODO.md).
