# Prioritized roadmap

One short entry per task (AGENTS.md, "Task tracking"): ID, title, checkbox,
and a link to `docs/tasks/` for anything longer. Finished items keep one line
with their PR; their full records are in [docs/tasks/done.md](docs/tasks/done.md).
Within each priority, tasks are grouped by scope under a `### <SCOPE>` heading,
in the order of the scope's first task. Confirmed correctness regressions come
before planned refactoring. Unchecked
audit items are work to investigate, not confirmed vulnerabilities. New
algorithms, formats and network access need their own evidence and decision
entries ([docs/decisions.md](docs/decisions.md)); completing a task follows the
TDD workflow and checks in AGENTS.md.

### Task IDs

An ID is `<SCOPE>-T<NNN>`, such as `CRL-T012`: the scope, a `T` that
keeps a search for a decision entry (`CRL-012`) from matching a task, and a
three-digit number counted per scope from `001`. A number is never reused;
a finished task stays here as one line. Its document, when it has one, is
`docs/tasks/<scope>-t<nnn>.md` in lowercase. The scope is one of the closed
list in [scopes.yml](scopes.yml): every decision prefix in
[docs/decisions.md](docs/decisions.md), the formats with no decision index
yet (`CAT`, `P7S`), and `TEST`, `LIB`, `DOC` and `BUILD` for work on the
repository itself. The same scope, lowercase, is the scope of the PR title.

A task takes the scope where its change is decided, by the
[Which index](docs/decisions.md#which-index) rule; a task about tests for
one subject belongs to that subject. A task for a format with no scope yet
waits for the owner to add one to `scopes.yml`. An entry starts with its type
(`feat`, `fix`, `refactor`, `test`, `docs` or `build`) and its title; with the
scope and ID they make the PR title, `type(scope): ID title`
(AGENTS.md, "Pull request titles"). An open task that waits on the owner's
decision adds "(owner decision)" after the title.
Fixtures, case IDs and test functions are named after the decision entry
they pin or what they check, never after a task.

## P0 — Verification correctness and bounded work

### LIMIT

- [x] **LIMIT-T001** fix: Audit arithmetic and structural bounds across every parser. Done; [record](docs/tasks/done.md#limit-t001-fix-audit-arithmetic-and-structural-bounds-across-every-parser).
- [x] **LIMIT-T002** fix: Enforce aggregate verification budgets. Done; [record](docs/tasks/done.md#limit-t002-fix-enforce-aggregate-verification-budgets).
- [x] **LIMIT-T003** fix: Bound host input and report memory. Done; [record](docs/tasks/done.md#limit-t003-fix-bound-host-input-and-report-memory).
- [x] **LIMIT-T004** fix: Finish with the gathered evidence when an engine limit is reached. Done; [record](docs/tasks/done.md#limit-t004-fix-finish-with-the-gathered-evidence-when-an-engine-limit-is-reached).
- [ ] **LIMIT-T008** test: Pin in a case that supplied roots and CRLs filling the retained-byte cap leave every certificate unasked (`retrieval_trust_bytes`), the verifier's result standing. Only the unit test `supplied_evidence_over_the_retained_byte_cap_asks_nothing_and_the_result_stands` pins it; the CLI supplies at most the cap (`the_cli_never_supplies_more_than_the_engine_retains`), so a case needs 32 MiB of supplied evidence, as CRL-T050 does for fetched CRLs. Pin each failure's `message` and `detail` too (`not tried: ...`, CRL-T060).
- [ ] **LIMIT-T013** test: Pin how many candidate paths one search offers rssig's check, and what each keeps.
  A candidate rejected as `ExtensionDefect`, `IssuedAfterSigning` or
  `ExpiredAtFraction` keeps a certificate in `SearchFailure::rejections`
  (PATH-T027), and each revocation-checked one every certificate's DER in
  `PathState::outcomes`, uncharged; webpki's signature-check limit is the only
  bound, and no test pins it (found in PR #144 review).
- [ ] **LIMIT-T010** docs: Say that a supplied store may exceed the retained-byte cap.
  The comment in `Retrieval::request` and the "Combined trust evidence" row of
  `docs/crl-retrieval.md` still say the store holds at most 32 MiB; since
  LIMIT-T004 a library store over it is verified as supplied and retrieval adds
  nothing. CRL-039 pins diagnostics but its "Decided by" line states the
  acceptance change: keep that statement in CRL-024 and refer to it. From LIMIT-T004.
- [x] **LIMIT-T007** fix: Stop the RDP path search after an EKU-independent failure. Done ([PR #119](https://github.com/goatwu1993/rssig/pull/119)).

### CMS

- [x] **CMS-T001** fix: Audit CMS structure and signature binding. Done; [record](docs/tasks/done.md#cms-t001-fix-audit-cms-structure-and-signature-binding).
- [x] **CMS-T002** fix: Define ambiguous signer-certificate handling. Done; [record](docs/tasks/done.md#cms-t002-fix-define-ambiguous-signer-certificate-handling).
- [x] **CMS-T003** fix: Narrow CMS-009 to the attributes RFC 5652 limits. Done ([PR #73](https://github.com/goatwu1993/rssig/pull/73)); [CMS-009](docs/cms.md#cms-009-single-instance-attributes-occur-at-most-once-in-a-signerinfo).
- [x] **CMS-T005** fix: Decide whether `--signatures any` accepts a SignerInfo that repeats the nested-signature attribute. Done (PR #143): keep rejecting it under both policies (option A); CMS-009 unchanged.
  Owner decision (PR #143, 2026-12-01, in the Claude conversation).

### PATH

- [x] **PATH-T001** fix: Expand certificate-path rule coverage. Done; [record](docs/tasks/done.md#path-t001-fix-expand-certificate-path-rule-coverage).
- [x] **PATH-T002** fix: Decide whether a malformed extension in a CA certificate fails the path. Done ([PR #97](https://github.com/goatwu1993/rssig/pull/97)); [PATH-013](docs/path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path).
- [x] **PATH-T010** fix: Report an embedded certificate whose extension does not decode instead of failing the signature. Done ([PR #108](https://github.com/goatwu1993/rssig/pull/108)); [PATH-013](docs/path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path).
- [ ] **PATH-T011** test: Pin how the PATH-013 callback rejection ranks against webpki's errors.
  Detail in [path-t011.md](docs/tasks/path-t011.md).
- [ ] **PATH-T012** fix: Read an x400Address in a certificate's GeneralNames.
  `x509-cert` 0.2 has no x400Address [3] choice, so since PATH-013 a path
  certificate whose subjectAltName (or another GeneralNames) holds one fails
  the path, where OpenSSL reads it (`GEN_X400`; found in PR #97).
- [x] **PATH-T013** fix: Fail the path on a certificate that repeats an extension. Done ([PR #102](https://github.com/goatwu1993/rssig/pull/102)); [PATH-014](docs/path.md#path-014-a-path-certificate-that-repeats-an-extension-fails-the-path).
- [x] **PATH-T014** test: Pin the rest of PATH-014 in `tests/cases.json`. Done ([PR #107](https://github.com/goatwu1993/rssig/pull/107)); [PATH-014](docs/path.md#path-014-a-path-certificate-that-repeats-an-extension-fails-the-path).
- [ ] **PATH-T015** fix: Decide whether an extension OID with a padded arc is rejected.
  `const-oid` 0.9 is reported to accept a base-128 arc with a leading 0x80
  octet, so `55 1D 80 0E` would read as an extension other than 2.5.29.14 and
  PATH-014 would not see it as a repeat; OpenSSL is believed to refuse such an
  encoding. Check both first (from the PR #102 review).
- [ ] **PATH-T016** fix: Decide whether a path may end at a configured root whose basicConstraints, keyUsage or extKeyUsage does not decode.
  Owner decision (2026-12-01, delegated to the references where OpenSSL and Bouncy Castle agree; PR #143): a configured root
  whose basicConstraints or keyUsage does not decode keeps failing the path (OpenSSL 3a3f1356 `v3_purp.c:662-663`,
  `:691-692`, `x509_vfy.c:505-516`; bc-java e03fee0b `X509CertificateObject.java:311-358`), to be stated in PATH-011.
  Still the owner's: extKeyUsage (OpenSSL rejects, Bouncy Castle accepts), judging all eight extensions in a root,
  and letting a clean copy of the same root serve when a malformed copy is also configured (both references do; accepts more).
  It fails today, a leftover of the report that could not be built (found in
  PR #108), while a root with a malformed subjectKeyIdentifier verifies.
  Detail in [path-t016.md](docs/tasks/path-t016.md).
  Owner decision (PR #143, 2026-12-01, in the Claude conversation): keep rejecting a root whose extKeyUsage does not decode too, and do not let a clean copy serve beside a malformed one; state the rule in PATH-011.
- [ ] **PATH-T017** fix: Report `untrusted_root` for an RDP signer with a malformed extKeyUsage when no root is configured.
  `rdp::verify_trust` reads the EKU before `TrustStore::verify` checks for a
  root, so the result is `certificate_chain_invalid` with a decoder message
  where every other format reports `untrusted_root` (found in PR #108).
- [x] **PATH-T018** test: Pin a timestamp signer whose basicConstraints, keyUsage or extKeyUsage does not decode. Done for extKeyUsage ([PR #116](https://github.com/goatwu1993/rssig/pull/116)); the rest is PATH-T020; [PATH-013](docs/path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path).
- [ ] **PATH-T019** fix: Decide whether an embedded certificate webpki cannot parse is blamed when no path is found.
  It replaces `untrusted_root`, and hides PATH-008's `invalid_key_usage`.
  Detail in [path-t019.md](docs/tasks/path-t019.md).
- [x] **PATH-T020** test: Pin the rest of PATH-013 for a timestamp signer. Done ([PR #118](https://github.com/goatwu1993/rssig/pull/118)); [PATH-013](docs/path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path).
- [ ] **PATH-T021** test: Pin a countersignature's TSA basicConstraints and keyUsage that do not decode.
  PATH-T020 pinned the countersignature form for extKeyUsage only; add
  `counter-malformed-bc` and `counter-malformed-ku` faults, each with a
  trusted and an `--integrity-only` case, then drop the "no case pins" note in
  PATH-013 and point TSA-003's keyUsage check to it (found in PR #118).
- [ ] **PATH-T023** test: Pin the path callback's PATH-006 rejection of an intermediate end to end.
  webpki 0.103.16 rejects such an intermediate before the callback, so only
  a unit test of `path_error` covers it; with a webpki that keeps the SCT list
  (0.103.17), make `path-006-bad-ca-critical-sct` pin `reason`, `extension`
  and `certificate_sha256` and drop its either-branch test. The webpki
  upgrade that makes it reachable fails the exact-version guard
  `only_a_certificate_that_can_be_on_the_path_steers_it` (found in PR #124).
- [ ] **PATH-T025** test: Check that each PATH-006 SCT fixture differs from its pair only by the SCT list.
  `bad-rdp-critical-sct.rdp`, `tsa-critical-sct.exe`, `tsa-counter-critical-sct.exe`
  and the path SCT fixtures are described as a good signer plus one critical
  extension; add tests like `the_repeated_eku_rdp_signer_differs_only_by_the_appended_copy`
  that strip it and compare with the pair (found in PR #124).
- [x] **PATH-T022** fix: Judge unknown critical extensions in rssig instead of webpki. Done ([PR #124](https://github.com/goatwu1993/rssig/pull/124)); [PATH-006](docs/path.md#path-006-unknown-critical-extensions-are-rejected).
- [ ] **PATH-T006** fix: Decode certificate names that carry a UniversalString.
  `der` 0.7 has no tag for UniversalString (0x1C), so a certificate or CRL
  whose name carries one does not decode (RFC 5280 section 7.1: optional).
  Check how it is reported and whether to read it.
- [ ] **PATH-T007** fix: Report the keyCertSign rejection per candidate path. The agent decides and tells (AGENTS.md "Pre-1.0 flow" item 2: diagnostics, requests or a reindex; PR #143).
  `path_error` asks whether any candidate's rejection is `LacksCertSign`
  (once a shared flag), so a later unknown-issuer failure is reported as
  `invalid_key_usage`. This changes a rule kept in
  TIME-T002: PATH-T009 adds its entry first.
- [x] **PATH-T026** docs: Evaluate certval as the path and CMS layer. Done ([PR #123](https://github.com/goatwu1993/rssig/pull/123)); [evaluation](docs/tasks/path-t026.md).
- [x] **PATH-T024** refactor: Decide whether certval replaces webpki as the path validator. Done ([PR #123](https://github.com/goatwu1993/rssig/pull/123)); [question](docs/tasks/path-t026.md#owner-question).
  Owner decision (PR #123): 1 A, stay on webpki; then a seam, an rssig path
  builder behind a differential check, and the switch before 1.0.
- [x] **PATH-T027** refactor: Put path building behind an internal seam with webpki as its only implementation. Done ([PR #144](https://github.com/goatwu1993/rssig/pull/144)); [architecture](docs/architecture.md).
- [ ] **PATH-T028** feat: Build rssig's own path builder behind the seam, checked against webpki.
  Run both on every `tests/cases.json` case and every fuzz input and fail on
  any difference; x509-limbo and NIST PKITS are gates too. It needs a
  caller-controlled budget (LIMIT-T002). The certval evaluation
  ([path-t026.md](docs/tasks/path-t026.md)) lists where an RFC 5280
  validator and rssig's profile differ. Detail in
  [path-t028.md](docs/tasks/path-t028.md).
- [ ] **PATH-T029** refactor: Switch path building to rssig's builder and keep webpki as a dev-only cross-check.
  Only when PATH-T028's differential check is clean, before 1.0. webpki moves
  to a dev-dependency, as `revocation-crosscheck` uses it, and the PATH- and
  CRL- entries that cite webpki 0.103.16 cite rssig's rule instead. Detail
  in [path-t029.md](docs/tasks/path-t029.md).
- [ ] **PATH-T030** fix: Name a certificate in `details.certificate_sha256` by the bytes it was given in.
  PATH-013 and CRL-054 hash the certificate re-encoded (`with_extension_defect`),
  so a configured root or certificate whose DER is not canonical is named by a
  hash no supplied file has; on a failure no chain report shows the match
  (found in the review of PR #135).

### TRUST

- [x] **TRUST-T001** fix: Make root/CRL loading diagnostics explicit. Done; [record](docs/tasks/done.md#trust-t001-fix-make-rootcrl-loading-diagnostics-explicit).

### TSA

- [x] **TSA-T001** fix: Complete timestamp structure and multiplicity tests. Done; [record](docs/tasks/done.md#tsa-t001-fix-complete-timestamp-structure-and-multiplicity-tests).

### TIME

- [x] **TIME-T001** fix: Define lifetime-signing and time-boundary rules. Done ([PR #43](https://github.com/goatwu1993/rssig/pull/43)); [record](docs/tasks/done.md#time-t001-fix-define-lifetime-signing-and-time-boundary-rules).
- [x] **TIME-T002** fix: Lifetime-signing review decisions and deferred follow-ups. Done ([PR #96](https://github.com/goatwu1993/rssig/pull/96)); [record](docs/tasks/done.md#time-t002-fix-lifetime-signing-review-decisions-and-deferred-follow-ups).
- [x] **TIME-T005** fix: Check fractional expiry during path building. Done ([PR #109](https://github.com/goatwu1993/rssig/pull/109)). Owner decision (PR #109): check it in path building, for the signer's path and the TSA's.
- [ ] **TIME-T006** fix: Replace the free-text `certificate_report_error` detail with a typed one.
  A late lifetime certificate whose report cannot be built gets prose instead
  of `certificate`, and no fixture reaches it. Since PATH-T010 a report fails
  only for a certificate that does not re-encode, so first show whether any
  certificate can parse and not be reported; if none can, remove the detail.
  Otherwise type it, reach it with a fixture, and extend TIME-013. The
  fractional-expiry error (TIME-005) omits `certificate` in the same
  situation; treat both alike.
- [ ] **TIME-T010** test: Pin the fractional-expiry orderings TIME-014 leaves open.
  Since TIME-T005 the comparison runs inside path building, so three results
  may differ from before and no fixture reaches them: an RDP signer with two
  accepted usages where the other usage fails differently
  (`choose_usage_failure`), a path also rejected for `ambiguous_issuer_keys`
  after selection, and another path that only lacks a CRL (CRL-027). Also
  unpinned: a revocation on another path that fails a path check of its own
  is reported over the expiry, and a webpki search limit reached after a
  fractional rejection is reported instead of it. Add fixtures and cases;
  restore the earlier result where it is the better diagnostic.

### CRL

- [x] **CRL-T001** fix: Audit CRL applicability and competing evidence. Done; detail in [crl-t001.md](docs/tasks/crl-t001.md).
- [ ] **CRL-T002** feat: Report CRL evidence actually used. Distinguish supplied artifacts from CRLs authenticated and used for each selected chain. Detail in [crl-t002.md](docs/tasks/crl-t002.md).
- [x] **CRL-T003** fix: Select CRLs against the selected chain, not every candidate. Done; [record](docs/tasks/done.md#crl-t003-fix-select-crls-against-the-selected-chain-not-every-candidate).
- [x] **CRL-T004** fix: Tighten AKI/SKI matching edge cases. Done ([PR #79](https://github.com/goatwu1993/rssig/pull/79)); [CRL-041](docs/crl.md#crl-041-a-crls-issuer-name-matches-by-rfc-5280-name-comparison) to [CRL-044](docs/crl.md#crl-044-a-crl-that-verifies-is-used-whatever-its-authoritykeyidentifier-names-by-issuer-and-serial).
- [x] **CRL-T005** refactor: Remove repeated CRL name and root work. Done ([PR #80](https://github.com/goatwu1993/rssig/pull/80)); the budgeting and caching it also listed are CRL-T033, and the retrieval re-ask is CRL-T032.
- [ ] **CRL-T006** fix: Decide unsupported-but-applicable CRL handling. Partly decided in PR #60: the best CRL decides, as in OpenSSL and Bouncy Castle, so a stale, delta, indirect, unsupported or out-of-scope CRL is set aside when another CRL of the issuer is usable and authoritative (full-plus-delta and old-beside-current deployments verify). Detail in [crl-t006.md](docs/tasks/crl-t006.md).
  Owner decision (2026-12-01, delegated to the references where OpenSSL and Bouncy Castle agree; PR #143), carried out by CRL-T076 and CRL-T077:
  a `removeFromCRL` entry in a delta CRL, and an indirect CRL entry whose certificateIssuer names another CA,
  do not revoke beside a full CRL (CRL-T076); a CRL whose signature algorithm is unsupported and whose
  authorityKeyIdentifier names another key is set aside like a failing CRL naming another key (CRL-T077).
  Both accept more than today. Still the owner's (the references disagree or have no equivalent): delta-CRL
  support itself, an indirect CRL as the only CRL, and reporting set-aside CRLs (CRL-T002).
  Owner decision (PR #143, 2026-12-01, in the Claude conversation): add delta-CRL support (CRL-T079); an indirect CRL that is the only CRL stays unusable; reporting set-aside CRLs is CRL-T002.
- [ ] **CRL-T007** test: Finish CRL rejection reason coverage. Deliberately skipped in PR #46. Detail in [crl-t007.md](docs/tasks/crl-t007.md).
- [x] **CRL-T008** fix: Revisit revocation_unknown precedence over path errors. Done; [record](docs/tasks/done.md#crl-t008-fix-revisit-revocation_unknown-precedence-over-path-errors).
- [x] **CRL-T009** fix: Bind listed-serial revocation to the verified path. Done; [record](docs/tasks/done.md#crl-t009-fix-bind-listed-serial-revocation-to-the-verified-path).
- [ ] **CRL-T010** refactor: Pass uncovered certificates to retrieval as typed data. From the PR #60 review. Detail in [crl-t010.md](docs/tasks/crl-t010.md).
- [x] **CRL-T011** refactor: Make rssig the only revocation authority. Done; detail in [crl-t011.md](docs/tasks/crl-t011.md).
- [x] **CRL-T012** fix: Compare more string types in CRL issuer names. Done ([PR #82](https://github.com/goatwu1993/rssig/pull/82)); [CRL-041](docs/crl.md#crl-041-a-crls-issuer-name-matches-by-rfc-5280-name-comparison).
- [ ] **CRL-T013** feat: Identify a CRL's issuer by issuer and serial outside verification.
  Retrieval and CRL-008 read only key identifiers. Detail in
  [crl-t013.md](docs/tasks/crl-t013.md).
- [ ] **CRL-T014** feat: Bound CRL retrieval across a batch. The CLI's fetch
  limits are per file (up to 16 requests, 32 MiB and 30 s each), so a batch
  is bounded only by its file count. Consider an optional batch-wide cap.
- [ ] **CRL-T015** fix: Reopen the built-in CRL source after a DNS timeout. A DNS
  timeout closes `HttpCrlSource` for the rest of the run, even when only a
  short remaining deadline caused it. Reopening once the stale resolver
  finished was reverted in PR #60 (timing-dependent results, and the source
  stopped being `Sync`); find a deterministic, `Sync`-safe way.
- [ ] **CRL-T016** fix: Classify over-allowance CRL bodies consistently. With
  `fetch_each`, a request's first over-allowance body is the engine's
  `resource_limit_exceeded` and later ones the source's `crl_fetch_failed`;
  the allowance counts accepted bodies only.
- [ ] **CRL-T017** fix: Record the points of a URL-less retrieval failure. A
  URL-less failure beside an answer by certificate is recorded without the
  points it concerned.
- [x] **CRL-T018** fix: Refuse more private-use DNS suffixes before resolving. Done ([PR #111](https://github.com/goatwu1993/rssig/pull/111)); [CRL-037](docs/crl.md#crl-037-the-built-in-source-refuses-what-it-does-not-fetch).
- [x] **CRL-T019** fix: Decide case-insensitive distribution-point matching. Done (PR #143): keep byte-for-byte URI matching.
  Owner decision (2026-12-01, delegated to the references where OpenSSL and Bouncy Castle agree): both compare
  a distribution-point URI byte for byte (OpenSSL 3a3f1356 `x509_vfy.c:2073-2079`, `v3_genn.c:136-137`;
  bc-java e03fee0b `PKIXCRLValidator.java:144`), measured with OpenSSL 3.0.13; nothing changes.
- [ ] **CRL-T020** fix: Decide which certificates `unknown_status` names. The agent decides and tells (AGENTS.md "Pre-1.0 flow" item 2: diagnostics, requests or a reindex; PR #143). When no
  completable path has a gap, it falls back to every path and names
  certificates on stuck paths too (forged or no-cRLSign CRL), so
  `--fetch-crls` asks about them in vain. Pinned on purpose by
  `a_revocation_then_a_missing_crl_then_the_most_specific_failure_decides`;
  covers the expired and replaceable lists too. Owner's decision. Whatever
  is decided, make the stuck-path exclusion part of `unknown_status` (today
  its callers, `completable_first` and `revocation_failure`, must do it).
  Since CRL-T071 (PR #135) any configured root without cRLSign reaches it.
- [x] **CRL-T021** fix: Decide whether a newer CRL without nextUpdate clears a listing beside a usable CRL. Done (PR #143): no, the listing still revokes (OpenSSL clears it, Bouncy Castle depends on order; CRL-002).
  Owner decision (PR #143, 2026-12-01, in the Claude conversation).
- [x] **CRL-T022** fix: Decide removeFromCRL beside a usable CRL. Done (PR #143): no, any authenticated listing beside it still revokes (PR #60 rule).
  Owner decision (PR #143, 2026-12-01, in the Claude conversation).
- [x] **CRL-T023** fix: Decide whether a CRL missing only nextUpdate is offered to a source. Done (PR #143): it is not offered.
  Owner decision (2026-12-01, delegated to the references where OpenSSL and Bouncy Castle agree): OpenSSL, BoringSSL
  and Bouncy Castle use such a CRL and do not look again (`crl-035-no-next-update-local-asks-nothing`); nothing changes.
- [ ] **CRL-T024** feat: Log listings that a newer CRL cleared. Only an accepted
  path's ignored listings reach the logger.
- [ ] **CRL-T032** fix: Re-ask retrieval about a certificate an earlier answer did not cover.
  A certificate whose points, issuer, key and role were already asked about
  stayed `revocation_unknown` even when that answer added no CRL covering it.
  CRL-T041 removed that skip (every such certificate is asked); what remains is
  a paired fixture case pinning it. From CRL-T005.
- [ ] **CRL-T033** refactor: Cache trust inputs and charge the remaining CRL work.
  Results unchanged except where noted. Detail in
  [crl-t033.md](docs/tasks/crl-t033.md).
- [ ] **CRL-T034** fix: Decide whether an answer by certificate matches its issuer by the compared name.
  A fetched CRL counts as an answer by certificate only by exact issuer bytes.
  Retrieval keeps no asked issuers since CRL-T041, so the asking side is gone.
  Detail in [crl-t034.md](docs/tasks/crl-t034.md).
- [ ] **CRL-T035** fix: Decide whether CRL-008 compares issuer names canonically.
  It compares the path's issuers by exact bytes, as webpki does; OpenSSL
  compares canonically. Detail in [crl-t035.md](docs/tasks/crl-t035.md).
  References disagree (2026-12-01, PR #143): OpenSSL rejects (canonical names, `x509_vfy.c:1829`, `x509_cmp.c:293-326`); Bouncy Castle has no CRL-008 rule and tries the next CRL; stays the owner's.
  Owner decision (PR #143, 2026-12-01, in the Claude conversation): compare canonically, as OpenSSL and BoringSSL do and CRL-041 already does (rejects more).
- [x] **CRL-T036** test: Express a point shared by certificates of two issuers in the case format. Done ([PR #86](https://github.com/goatwu1993/rssig/pull/86); [CRL-050](docs/crl.md#crl-050-each-request-carries-every-point-the-certificate-lists-whatever-was-asked-before), [CRL-051](docs/crl.md#crl-051-each-certificate-records-what-its-own-request-yielded-reuse-is-the-sources)).
- [x] **CRL-T037** test: Pin a spent byte allowance in a case. Done ([PR #98](https://github.com/goatwu1993/rssig/pull/98)); [CRL-046](docs/crl.md#crl-046-a-retrieved-crl-over-the-size-cap-is-reported-with-the-cap-it-hit).
- [x] **CRL-T038** test: Express an answer naming a point by its normalized URL. Done ([PR #106](https://github.com/goatwu1993/rssig/pull/106)).
- [ ] **CRL-T053** refactor: Give the spent-allowance rule an entry that asks its question. The agent decides and tells (AGENTS.md "Pre-1.0 flow" item 2: diagnostics, requests or a reindex; PR #143).
  A reindex. CRL-046's title asks how an over-cap body
  is reported, but it also decides that points left once accepted bodies spend
  a request's allowance are not tried, which the two
  `crl-046-a-spent-byte-allowance-` and `-a-byte-short-` cases pin. From CRL-T037.
- [x] **CRL-T054** fix: Record a refused URL-less body as the answer to the points it left. Done in #121; [record](docs/tasks/done.md#crl-t054-fix-record-a-refused-url-less-body-as-the-answer-to-the-points-it-left).
- [x] **CRL-T055** test: Pin the refused CRL URL names in the portable specification. Done ([PR #133](https://github.com/goatwu1993/rssig/pull/133); [CRL-037](docs/crl.md#crl-037-the-built-in-source-refuses-what-it-does-not-fetch)).
- [ ] **CRL-T056** docs: Decide whether CRL-037's refusals need an acceptance entry.
  CRL-037 pins diagnostics, but a URL it refuses can turn a verified result
  into `revocation_unknown` (its Note, split-horizon names); check the index
  and reindex if the refusal is an acceptance pin. The `crl-037-fetch-*`
  cases (CRL-T055) pin that result and a verified one under CRL-037.
  From CRL-T018.
- [x] **CRL-T057** fix: Record an entry a source names by a withheld spelling of a listed point under the point as listed. Done ([PR #141](https://github.com/goatwu1993/rssig/pull/141)); [CRL-055](docs/crl.md#crl-055-a-retrieval-entry-records-only-a-points-url-a-withheld-spelling-as-listed-and-no-redirect-target-for-a-body-naming-no-url).
- [x] **CRL-T058** fix: Withhold the `final_url` of a body that names no `url`. Done ([PR #128](https://github.com/goatwu1993/rssig/pull/128)).
- [ ] **CRL-T059** test: Let a scripted answer name a URL outside the request, and pin CRL-055's handling of one in `tests/cases.json` with a named test. The runner fails a scripted `url` that is not a listed point (`specification_an_answer_with_a_problem_is_never_sent`), so only unit tests in `engine/src/retrieval.rs` pin it; a case needs an explicit marker that the URL is foreign on purpose.
- [x] **CRL-T060** fix: Keep `detail` equal to `message` for a retrieval failure recorded at an engine limit. Done ([PR #132](https://github.com/goatwu1993/rssig/pull/132)).
- [ ] **CRL-T061** fix: Find a usage failure's typed error as `from_internal` does. Detail in [crl-t061.md](docs/tasks/crl-t061.md).
- [ ] **CRL-T062** fix: Record the held failure naming no URL when the work budget ends a request.
  `Retrieval::request` holds a response's first URL-less failure until its
  bodies are loaded; when a body's charge exhausts the LIMIT-T002 budget, the
  `?` on `load_all` returns before it is recorded, so the report loses it.
  Record it as it is first, as the held refused body is (found in PR #121 review).
- [x] **CRL-T063** fix: Treat a CRL that marks its cRLNumber critical as unusable. Done ([PR #130](https://github.com/goatwu1993/rssig/pull/130)); [CRL-052](docs/crl.md#crl-052-a-crl-that-marks-its-crlnumber-critical-is-unusable).
- [ ] **CRL-T064** test: Let a scripted body report a redirect target, and pin CRL-055's handling of one in `tests/cases.json` with a named test. A scripted body has no `final_url`, so only Rust tests (`a_body_naming_no_url_is_recorded_without_its_redirect_target` in `engine/src/retrieval.rs`, `crl_fetch_by_certificate_a_body_is_recorded_without_its_redirect_target` in `tests/cli/crl_fetch.rs`) pin that a body naming no `url` is recorded without one (from CRL-T058).
- [x] **CRL-T065** docs: Give the rules on which URL a retrieval failure or artifact records an entry of their own. Done ([PR #136](https://github.com/goatwu1993/rssig/pull/136)); [CRL-055](docs/crl.md#crl-055-a-retrieval-entry-records-only-a-points-url-a-withheld-spelling-as-listed-and-no-redirect-target-for-a-body-naming-no-url).
- [ ] **CRL-T066** fix: Decide whether a CRL that marks its authorityKeyIdentifier critical is usable.
  webpki and OpenSSL (`x_crl.c:303-306`) accept it; Bouncy Castle
  (`X509CRLImpl.hasUnsupportedCriticalExtension`) rejects it as an unsupported
  critical extension, and RFC 5280 section 5.2.1 requires it non-critical.
  From CRL-T063, which left it out of CRL-052.
- [ ] **CRL-T067** fix: Decide whether a CRL with a critical reasonCode or invalidityDate entry extension is usable.
  webpki accepts both (`crl/types.rs:730-739`); OpenSSL marks the whole CRL
  unhandled-critical for any critical entry extension but certificateIssuer
  (`x_crl.c:198-201`); Bouncy Castle rejects only the certificate's own entry
  with an unsupported critical extension (`checkCRLEntryCriticalExtensions`).
  Found in the review of PR #130. CRL-016's removeFromCRL release (PR #150) does not apply in a CRL with a critical
  entry extension (`lists_releasing`): the CRL is still used and its listing revokes. The answer here must keep CRL-016
  consistent with it.
- [ ] **CRL-T068** fix: Reject a CRL that repeats an extension.
  webpki rejects a repeated issuingDistributionPoint but reads a repeated
  cRLNumber or authorityKeyIdentifier without complaint, so rssig uses such a
  CRL; OpenSSL fails a repeated cRLNumber at decode (`x_crl.c:271-276`) and
  marks a repeated authorityKeyIdentifier invalid, and Bouncy Castle's
  `Extensions` refuses any repeat. Found in the review of PR #130.
- [ ] **CRL-T069** fix: Rank an unusable partition for another point below the certificate's own CRL failure.
  Such a partition (one with a feature webpki rejects, so its scope is not
  trusted) is reported as a replaceable `invalid_crl`, which outranks the
  certificate's own expired CRL, so the error describes a CRL that does not
  cover the certificate (found in the review of PR #130).
- [ ] **CRL-T070** fix: Ask a source about every failing signature's certificates under `--signatures any`.
  Retrieval reads the file's error, which under `any` is the primary's
  (POLICY-002), so a nested signature that fails only for want of a CRL is not
  asked about when the primary fails for another reason (a SHA-1 primary
  beside a SHA-256 nested signature, say); the file fails where a fetched CRL
  could let it verify. Read `signature_outcomes` instead (from POLICY-T001).
  Only matters once POLICY-T005 lets `any` ask while a signature fails.
- [x] **CRL-T071** fix: Require cRLSign from a configured root that has KeyUsage. Done ([PR #135](https://github.com/goatwu1993/rssig/pull/135)); [CRL-015](docs/crl.md#crl-015-a-crl-issuer-whose-keyusage-lacks-crlsign-signs-no-usable-crl-a-configured-root-included). Owner decision (2026-12-01, Claude conversation): 2 B.
- [ ] **CRL-T072** fix: Decide whether a certificate whose issuer lacks cRLSign is offered to a source when no CRL from that issuer was supplied.
  It is offered, though a fetched CRL cannot be usable
  (`crl-015-fetched-root-crl-without-crl-sign-is-not-used`), so the request
  only reveals what is checked. Not offering it would report
  `invalid_key_usage` without a CRL instead of `revocation_unknown` and widen
  Decided CRL-018. Since CRL-T071 a configured root reaches it (found in the
  review of PR #135).
  Owner decision (PR #143, 2026-12-01, in the Claude conversation): stop offering such a certificate to a source; report `invalid_key_usage` instead of `revocation_unknown` (changes Decided CRL-018).
- [ ] **CRL-T073** docs: Give the screening of a redirect target a source returns an entry.
  A returned `final_url` with credentials, whitespace or control characters
  that is not a spelling of the body's own point (CRL-055 records that one
  as `url`), one naming another listed point included, is withheld from the
  report (`hygienic_url`), as docs/crl-retrieval.md and
  docs/library.md say, but no CRL- entry pins it: CRL-038 screens listed URIs
  before a source sees them, and CRL-055 covers a returned `url` (outside the
  request, or since CRL-T057 a point's spelling that fails screening,
  recorded as listed) (found in PR #136 review).
- [ ] **CRL-T074** test: Pin the two conditions under which `fetch_each` keeps a closure's other `url` as a body's `final_url`.
  `fetched_from` drops it when it is a spelling of the point itself or fails
  `hygienic_url`, as CRL-055 says, but
  `fetch_each_records_every_answer_under_the_point_it_was_fetched_for` sets
  only a distinct, hygienic mirror, so neither branch is guarded (found in PR
  #136 review).
- [ ] **CRL-T075** fix: Decide whether `fetch_each` keeps another listed point as a body's `final_url`.
  `fetched_from` drops a closure's other `url` only when it is a spelling of
  the point fetched for or fails screening, so a body fetched for A whose
  closure names listed point B is recorded with `final_url` B beside B's own
  entry, which CRL-055 rejects for a body naming no URL (found in PR #136
  review).
- [ ] **CRL-T080** refactor: Reindex the case that names a point by its normalized URL under CRL-055.
  `crl-026-a-failure-naming-the-point-by-its-normalized-url-is-recorded-for-it`
  pins which spelling a failure is recorded under, the question CRL-055 has
  answered since CRL-T057, while it names CRL-026 (the outcome kinds); move
  and rename it, with its guard test, in a reindex PR (the agent's call
  before 1.0, AGENTS.md "Pre-1.0 flow"; found in PR #141 review).
- [ ] **CRL-T082** fix: Decide whether a clean redirect target that respells the body's own point is a redirect.
  A body naming point P that reports `final_url` as another clean spelling of
  P (an upper-case host, an explicit default port) keeps that target as
  given, so `final_url` differs from `url` without a redirect, while a
  withheld spelling of P is recorded as `url` (CRL-055, CRL-T057). Record it
  as `url` too, or keep it (found in PR #141 review).
- [ ] **CRL-T081** fix: Keep a spelling of a point that the URL parser rewrites but screening passes out of the report.
  `Url::parse` maps the host with IDNA, which drops format characters such as
  U+00AD and U+200B and folds fullwidth letters, and it drops an empty
  userinfo (`http://:@host/...`) and reads backslashes as separators, so a
  returned `url` carrying them names a listed point and passes `hygienic_url`
  (it screens control and whitespace characters and non-empty credentials):
  the report records a spelling that looks like the point but differs byte
  for byte. Record such a spelling as the point as listed, or screen it out
  (found in PR #141 review; predates CRL-T057).
- [ ] **CRL-T084** docs: Reword the retrieval comment that says webpki rejected a path rssig accepted.
  `Retrieval` (`engine/src/retrieval.rs`, `uncovered`) explains a result that
  names no certificate as webpki rejecting a path rssig's evaluation accepted;
  since CRL-T011 webpki checks no revocation outside the test-only
  cross-check, so only "no path passes the path checks" remains (found in PR
  #144 review).
- [ ] **CRL-T083** refactor: Put webpki's CRL parse and revocation messages behind the webpki adapter.
  After PATH-T027 every `webpki::` use left in `engine/src/trust.rs`
  outside tests is CRL glue: `LoadedCrl::webpki`, `stand_in_verdict`,
  `crl_rejection_reason` and the webpki errors `webpki_revocation_error`
  takes its message from. PATH-T029 cannot make webpki dev-only while rssig's
  CRL rules read them; no behavior change.
- [ ] **CRL-T085** feat: Report a certificate released by removeFromCRL in the revocation report.
  A certificate the only usable CRL lists only with reasonCode removeFromCRL verifies (CRL-016) with revocation status
  `good`; the release is visible only in a warn log line and in the CRL entry's raw extension bytes. Add a typed field
  (spec case and serialized-field assertions first). Found in the review of PR #150.

### POLICY

- [ ] **CRL-T076** fix: Let neither a delta CRL's removeFromCRL entry nor an indirect entry naming another CA revoke beside a full CRL.
  Owner decision (2026-12-01, delegated: OpenSSL 3a3f1356 `x509_vfy.c:1511`, `:1817`, `:1821`, `x_crl.c:495-517`, `:553`
  and bc-java e03fee0b `PKIXCRLStoreSelector.java:214`, `RFC3280CertPathUtilities.java:1706-1708`,
  `CertPathValidatorUtilities.java:803-810` agree). Accepts more: a certificate the full CRL leaves good verifies. From CRL-T006.
- [ ] **CRL-T077** fix: Set aside a CRL with an unsupported signature algorithm whose authorityKeyIdentifier names another key.
  Owner decision (2026-12-01, delegated: OpenSSL 3a3f1356 `x509_vfy.c:1847`, `:2319-2320` and bc-java e03fee0b
  `RFC3280CertPathUtilities.java:577-583`, `:1716-1718` agree): treat it like a failing CRL naming another key, so another
  CRL or a source can decide. Accepts more. From CRL-T006.
- [x] **CRL-T078** fix: Release a certificate listed with reason removeFromCRL when that CRL alone decides. Done ([PR #150](https://github.com/goatwu1993/rssig/pull/150)); [CRL-016](docs/crl.md#crl-016-a-listing-counts-only-from-a-current-crl-and-the-newest-decides).
- [ ] **CRL-T079** feat: Add delta-CRL support following RFC 5280 section 6.3.3.
  Owner decision (PR #143, 2026-12-01, in the Claude conversation). Today a delta CRL is set aside beside a full CRL and unusable alone (CRL-T006, PR #60). Decide the
  preconditions (OpenSSL requires freshestCRL and a matching base CRL number; Bouncy Castle does not) in the entry.
- [x] **POLICY-T001** feat: Add the signature policy and pin multi-signature semantics. Done ([PR #134](https://github.com/goatwu1993/rssig/pull/134)); [POLICY-001](docs/policy.md#policy-001-the-signature-policy-selects-which-signatures-must-verify), detail in [policy-t001.md](docs/tasks/policy-t001.md).
- [x] **POLICY-T003** fix: Decide whether `--signatures any` binds a bundle member through any verified signer it shares with the bundle. Done ([PR #146](https://github.com/goatwu1993/rssig/pull/146)): owner chose option B (PR #143); POLICY-002 Decided.
- [ ] **POLICY-T004** fix: Give an MSIX/AppX signature whose digest algorithm differs from the block map's a code `--signatures any` can set aside.
  It is `invalid_appx` today (an untyped check in `appx::block_map`), a
  container code, so under `any` it fails the file although it is that
  signature's own defect and another signature may verify. A new code moves
  the `all` result too (found in the review of PR #134).
- [x] **POLICY-T005** fix: Decide whether `--fetch-crls --signatures any` asks a source while a signature `any` sets aside fails. Done (PR #143): no request (option A); CRL-011 unchanged.
  Owner decision (PR #143, 2026-12-01, in the Claude conversation).
- [ ] **POLICY-T006** refactor: Split the bundle binding out of POLICY-002 so its other statements return to Observed.
  PR #146 made the whole entry Decided with the owner's bundle-binding point
  (PR #143); the `own_failure` placement and the untyped-error rule were never
  decided. A reindex: needs the owner's approval (found in the review of PR #146).
- [ ] **POLICY-T007** fix: Decide whether every primary SignerInfo of a bundle or member binds under `--signatures all`.
  Binding compares only the first primary of each side, so a second
  SignerInfo by another certificate is never compared with the other side
  (found in the review of PR #146).
- [ ] **POLICY-T008** fix: Report the bundle's signature policy and outcomes on a bundle-binding `appx_publisher_mismatch`.
  The error is raised after the bundle's walk ended, so it carries neither,
  and POLICY-004 does not place it; under `any` a consumer cannot see which
  bundle signatures verified (found in the review of PR #146).
- [ ] **POLICY-T009** refactor: Settle the one index for the bundle binding under `all`.
  POLICY-002 states it, while `tests/decision-claims.json` gives
  `appxbundle-different-signer` to the APPX `publisher` candidate rule. Point
  the case at POLICY-002 (renaming it) or keep the rule in `APPX-`; a reindex
  needs the owner (found in the review of PR #146).

### ALG

- [ ] **ALG-T001** test: Complete cryptographic algorithm invariant coverage. Inventory
  existing SHA-384/512 and P-384 cases before adding missing key/digest/signature
  combinations. Cover malformed RSA/ECDSA encodings, weak and excessive key
  sizes, incompatible OIDs/parameters, and certificate/CRL algorithm mismatches.
  Keep SHA-1 content opt-in separate from unsupported SHA-1 chains; weak RSA must
  remain rejected even with `--allow-sha1`.

### RDP

- [x] **RDP-T001** fix: Keep the outer error's causes on the RDP revocation fallback. Done in #89; [record](docs/tasks/done.md#rdp-t001-fix-keep-the-outer-errors-causes-on-the-rdp-revocation-fallback).
- [x] **RDP-T004** test: Cover RDP usage-failure causes through `rssig::cli::run`. Done; [record](docs/tasks/done.md#rdp-t004-test-cover-rdp-usage-failure-causes-through-rssigclirun).
- [x] **RDP-T005** fix: Report `untrusted_root` before reading the signer's EKU. Done in #113; [record](docs/tasks/done.md#rdp-t005-fix-report-untrusted_root-before-reading-the-signers-eku).

## P1 — Clean parse/verify interfaces

### PE

- [x] **PE-T001** fix: Follow up on generic PE digest correctness. Done ([PR #21](https://github.com/goatwu1993/rssig/pull/21)); [record](docs/tasks/done.md#pe-t001-fix-follow-up-on-generic-pe-digest-correctness).

### LIB

- [x] **LIB-T001** feat: Expose CAB and NAVX parsing on `no_std + alloc`. Done ([PR #23](https://github.com/goatwu1993/rssig/pull/23)); [record](docs/tasks/done.md#lib-t001-feat-expose-cab-and-navx-parsing-on-no_std--alloc).
- [x] **LIB-T002** feat: Expose structured CMS signer and attribute inspection. Done ([PR #24](https://github.com/goatwu1993/rssig/pull/24)); [record](docs/tasks/done.md#lib-t002-feat-expose-structured-cms-signer-and-attribute-inspection).
- [x] **LIB-T003** feat: Add bounded nested-signature and timestamp inspection. Done; [record](docs/tasks/done.md#lib-t003-feat-add-bounded-nested-signature-and-timestamp-inspection).
- [x] **LIB-T004** refactor: Extract script and RDP parsing boundaries. Done; [record](docs/tasks/done.md#lib-t004-refactor-extract-script-and-rdp-parsing-boundaries).
- [x] **LIB-T005** refactor: Extract MSI/MSP and AppX structural state. Done; [record](docs/tasks/done.md#lib-t005-refactor-extract-msimsp-and-appx-structural-state).
- [x] **LIB-T006** feat: Make format selection consistent for library callers. Done; [record](docs/tasks/done.md#lib-t006-feat-make-format-selection-consistent-for-library-callers).
- [x] **LIB-T007** feat: Clarify verification policy construction. Done; [record](docs/tasks/done.md#lib-t007-feat-clarify-verification-policy-construction).
- [x] **LIB-T008** refactor: Audit borrowing, errors, and public API stability. Done; [record](docs/tasks/done.md#lib-t008-refactor-audit-borrowing-errors-and-public-api-stability).
- [x] **LIB-T009** feat: Evaluate a `no_std` shared verification core. Done; [record](docs/tasks/done.md#lib-t009-feat-evaluate-a-no_std-shared-verification-core).
- [x] **LIB-T010** docs: Reassess shared interfaces and crate extraction after reuse. Done; [record](docs/tasks/done.md#lib-t010-docs-reassess-shared-interfaces-and-crate-extraction-after-reuse).
- [x] **LIB-T011** refactor: Remove the hidden public `cli::command()`. Done ([PR #115](https://github.com/goatwu1993/rssig/pull/115)).
- [ ] **LIB-T014** refactor: Mark the report structs `#[non_exhaustive]`.
  Give the application constructors for the report structs it builds as literals. From DOC-T006.
- [ ] **LIB-T016** refactor: Type the closed string vocabularies as enums.
  The plain-string list in [vocabularies](docs/compatibility.md#vocabularies): an enum each, same JSON, or a reason it stays a string. From DOC-T006.
- [ ] **LIB-T017** refactor: Retire the report members kept only for historical reports.
  The `LIB-T017` rows of [inconsistencies](docs/compatibility.md#inconsistencies-found), with `docs/problems.md`. From DOC-T006.

## P1 — Tests, portable specification, and engineering checks

### TEST

- [x] **TEST-T001** test: Maintain a coverage inventory by invariant. Done; [record](docs/tasks/done.md#test-t001-test-maintain-a-coverage-inventory-by-invariant).
- [ ] **TEST-T002** test: Extend invariant and mutation testing. Verify that excluded
  checksum/signature fields and authenticated payload/metadata mutate as
  documented, and that digest, CMS, timestamp, and trust faults stay isolated.
  Use generated inputs for structural properties, never to regenerate expected
  fixture results during ordinary tests or hide target failures behind setup errors.
- [ ] **TEST-T003** test: Validate the specification and schemas together. Check
  `cases.json` against `cases.schema.json` in the Rust workflow, reconcile schema
  rules with the Serde loader, and detect invalid references or duplicate IDs.
  Audit whether public verification/inspection report schemas suffice for another
  implementation; add missing schema detail before extending output.
- [x] **TEST-T004** test: Strengthen fixture-manifest consistency checks. Done; [record](docs/tasks/done.md#test-t004-test-strengthen-fixture-manifest-consistency-checks).
- [ ] **TEST-T005** test: Automate complete-output compatibility comparisons. Preserve
  PR #18's in-process comparison approach for refactors: exit codes, complete
  JSON, stdout, and stderr. Normalize only unavoidable checkout paths, never
  security-relevant fields. Keep portable partial expectations and add exact
  snapshots/assertions where they protect schema, ordering, or diagnostic causes.
- [ ] **TEST-T006** test: Measure performance and allocation budgets. Benchmark parsing,
  hashing, CMS verification, candidate-chain work, CRLs, and bundles separately
  on representative sizes and adversarial bounded inputs. Track peak memory and
  repeated metadata conversion. Consider streaming/caching or batch parallelism
  with measured benefit, immutable input, bounded work, and deterministic results.
- [x] **TEST-T007** refactor: Rename task-named library cases. Done
  ([PR #81](https://github.com/goatwu1993/rssig/pull/81)), which renamed every
  task-named case, fixture and test by subject.
- [x] **TEST-T008** test: Let a spec case assert that a field is absent. Done ([PR #83](https://github.com/goatwu1993/rssig/pull/83)); `expect.json_absent` in [docs/testing.md](docs/testing.md).
- [x] **TEST-T009** test: Express retrieval edge cases in the case format and reindex the abort cases. Done ([PR #84](https://github.com/goatwu1993/rssig/pull/84), with the CRL-047 reindex at the owner's request); [scripted answers](docs/testing.md).
- [x] **TEST-T010** test: Guard the manifest-sources scratch directory. Done (PR number added when opened).
- [ ] **TEST-T014** test: Remove the duplicated parser-boundary cases. Five
  cases repeat another case's input, command and expectation exactly:
  `powershell-independent-jsign-parser`, `powershell-independent-tampered-parser`,
  `rdp-independent-nfedera-parser`, `psxml-independent-ascii-parser` and
  `appx-publisher-parser` (found in the task reindex). Drop them or make each
  pin what its named test checks.
- [x] **TEST-T015** test: Derive the fixture count from the checked list. Done ([PR #105](https://github.com/goatwu1993/rssig/pull/105)).
- [ ] **TEST-T016** test: Share the RFC 3161/PKCS#9 token builders across test modules.
  Share them across `engine/src/tests.rs` and `engine/src/tests/`
  `timestamp_structure.rs`, `validation_time.rs`, `rdp_fixtures.rs` and
  `cms_audit.rs` without changing committed bytes; keep their regeneration commands consistent with
  `regenerate_cli_fixtures`.
- [x] **TEST-T017** test: Check that committed path fixtures match their generator. Done ([PR #110](https://github.com/goatwu1993/rssig/pull/110)).
- [x] **TEST-T018** test: State every key the path fixtures use. Done ([PR #131](https://github.com/goatwu1993/rssig/pull/131)).
- [x] **TEST-T019** test: Fail when two fixture generators write one name. Done ([PR #139](https://github.com/goatwu1993/rssig/pull/139)).
- [ ] **TEST-T020** test: Require each fixture's manifest `cases` to list every
  case that reads it. `tests/manifest.rs` does not check that the lists are
  complete, so a new case on an existing fixture can be left out silently.
  Found in the review of PR #113.
- [x] **TEST-T021** test: Check that committed TSA fixtures match their generator. Done ([PR #127](https://github.com/goatwu1993/rssig/pull/127)).
- [x] **TEST-T022** test: Check every other fixture generator's committed bytes. Done ([PR #142](https://github.com/goatwu1993/rssig/pull/142)).
- [ ] **TEST-T023** test: Check the keys the RDP EKU-retry fixtures' provenance
  names. Their manifest `source` names a CA key `[46; 32]` beside the root and
  signer keys, and nothing compares it with `rdp_fixtures.rs`; list the keys
  exactly and check them as TEST-T018 does. Found in the review of PR #131.
- [ ] **TEST-T024** test: Count only external provenance as third-party in
  `tests/manifest.rs`. Any artifact with a `provenance` object is third-party
  there, synthetic ones included (every path fixture), so a file derived from
  one must state its own license. Found in the review of PR #131.
- [ ] **TEST-T025** test: Reject a manifest artifact whose top-level and
  provenance `generator` disagree. `generated_fixtures::artifacts_of` reads the
  top-level one first, so such an artifact escapes the other generator's byte
  and key checks. Found in the review of PR #131.
- [ ] **TEST-T026** test: Let a case assert that no source was asked about a certificate.
  `expect.crl_requests` lists only URL requests, and the schema says an empty
  one asserts no provider calls, but a request about a certificate with no
  points adds nothing to it. So `crl-018-supplied-root-crl-without-crl-sign-asks-nothing`
  pins only the result, and `crl_fetch_root_crl_without_crl_sign_is_not_used`
  counts the calls (found in the review of PR #135).
- [ ] **TEST-T027** test: Check that fixture generators read no fixture from
  disk but through `Generated`. A generator can still call `std::fs::read`,
  a module's own `committed` helper or `include_bytes!`, which the ordering and committed-input
  checks of `generate_each` do not see. Extend `only_write_files_writes_fixtures`
  to the root package's sources too. Found in the review of PR #139.
- [ ] **TEST-T028** test: Keep an x509-limbo harness runnable on demand.
  Run every limbo case through `TrustStore::verify` and plain webpki, report agreement and every case rssig
  accepts that limbo rejects, without committing the suite. Found in the limbo evaluation of 2026-11-29.
- [ ] **TEST-T029** test: Give the hand-derived fixtures a generator. Build the
  `HAND_DERIVED` fixtures in generators and record the provenance of those no
  generator builds. Detail in [test-t029.md](docs/tasks/test-t029.md).
- [ ] **TEST-T030** test: Read fixtures through one directory helper in the
  test modules beside the code. The `#[cfg(test)]` modules of
  `engine/src/rdp.rs`, `appx.rs`, `navx.rs`, `cab.rs`, `wsh.rs`, `der.rs`,
  `powershell.rs` and `parse/appx/zip.rs` build the fixtures path from
  `CARGO_MANIFEST_DIR` themselves; `generated_fixtures::fixtures_dir` is
  private to `engine/src/tests`. Found in the review of TEST-T022.
- [x] **TEST-T031** test: Report every verdict a change moves, before review. Done ([PR #149](https://github.com/goatwu1993/rssig/pull/149)); `make verdict-report`, required by AGENTS.md "Pre-1.0 flow" and the review-loop skill. Detail in [test-t031.md](docs/tasks/test-t031.md).
- [ ] **TEST-T032** test: Widen the verdict report to every input.
  `make verdict-report` (TEST-T031) compares only the cases the runner runs: a case using
  the built-in CRL source is counted, not compared, no fixture runs under `--fetch-crls` with a
  scripted source unless a case scripts it (the CRL-T063 path), and a fixture no case reads is
  not run at all, and a case that sets `--signatures` itself runs only under that value (`any` cases
  never under `all`, `all` cases never under `any`). Add those passes, and a self-test of
  `scripts/verdict-report.sh`'s fallback and skip paths.
  Found in the review of PR #149.
- [ ] **TEST-T033** test: Cross-check the rest of a path whose certificate a removeFromCRL listing releases.
  The test-only webpki cross-check (CRL-T011, `engine/src/trust/crosscheck.rs`) stops at a path whose chosen CRL
  releases a certificate (CRL-016), after checking that webpki sees the listing; the other certificates' CRLs on that
  path are not compared. Re-run webpki without the releasing CRLs, unknown status allowed, and add an intermediate-path
  fixture whose signer is released so the re-run executes. Also skip its `CertRevoked` assertion where webpki may pick
  another CRL of the same issuer name first (an ambiguous-key rollover path, which rssig rejects), with a fixture for it.
  Found in the review of PR #150.

### BUILD

- [x] **BUILD-T001** test: Add local parser and verifier fuzz targets. Done; [record](docs/tasks/done.md#build-t001-test-add-local-parser-and-verifier-fuzz-targets).
- [ ] **BUILD-T002** build: Exercise 32-bit behavior and independent consumers. Current
  bare-metal checks compile the parser but do not execute it there. Add a
  practical 32-bit execution path for bounds regressions and tiny external
  consumer builds that avoid dev-dependency feature unification. Cover minimal,
  `std`, verifier-only, native-root, and CLI feature combinations and doctests.
- [ ] **BUILD-T003** build: Automate dependency and native-code boundary checks. Inspect
  resolved normal dependencies/features on Linux/macOS and minimal builds.
  Reject OpenSSL, ring, aws-lc, native validation, and subprocess crypto; examine
  build scripts/linkage as well as package names. Allow native root enumeration
  explicitly. Add dependency advisory/license review without making offline
  fixture tests require network access.
- [ ] **BUILD-T004** build: Improve CI evidence and regression visibility. Keep existing
  Linux/macOS, lint, coverage, and no_std jobs. Surface missing fixture/schema
  checks and relevant uncovered production branches; distinguish the thin
  process adapter from in-process engine coverage. Evaluate a coverage regression
  policy after measuring the baseline, without redundant tests or exclusions
  that hide production code.
- [ ] **BUILD-T006** build: Keep fixture bytes unchanged on checkout. No
  `.gitattributes` marks `tests/fixtures/` binary, so `core.autocrlf=true`
  rewrites every text fixture (`.pem`, `.rdp`, `.ps1`, `.vbs`, `.json`, ...)
  with CRLF and the manifest SHA-256 check fails, as it already did before
  PR #110 added the generator byte check. Mark them `-text`, with a check that
  fails without it. Found in the review of PR #110.
- [ ] **BUILD-T007** build: Release 0.2.0, tagged on GitHub only.
  Owner decision (PR #143, 2026-12-01, in the Claude conversation): scope B, the release foundation (BUILD-T005, DOC-T006, DOC-T008, TEST-T028 and a TEST-T011
  corpus run); no crates.io publish until DOC-T006's compatibility rules exist.

### CRL

- [ ] **CRL-T025** test: Consolidate CRL fixture builders and CRL-T001 fixture provenance. Recorded from PR #44 to #53 reviews; none affects verifier behavior. Detail in [crl-t025.md](docs/tasks/crl-t025.md).
- [x] **CRL-T026** docs: Link CRL retrieval rules to their entries. Done ([PR #88](https://github.com/goatwu1993/rssig/pull/88)); [CRL retrieval](docs/crl-retrieval.md).
- [ ] **CRL-T027** refactor: Attach the claimed `CRL-` cases. Name existing
  entries for the cases claimed under `attach` (remaining CRL-T001 audit
  cases, every format's revocation case).
- [ ] **CRL-T028** test: Commit fixtures for CRLs without nextUpdate. When such a
  CRL revokes, clears an older listing or is set aside is pinned by unit
  tests on `evaluate_crls` (`engine/src/trust.rs`); the cRLSign, delta,
  removeFromCRL, not-yet-valid, malformed-AKI and unreadable-point variants
  have no fixture or spec case.
- [x] **CRL-T039** refactor: Move the request-count limit from the CRL retrieval engine to the `CrlSource` implementations. Done ([PR #91](https://github.com/goatwu1993/rssig/pull/91)); [CRL-039](docs/crl.md#crl-039-fetch-limits-bound-one-verification), [CRL retrieval](docs/crl-retrieval.md).
- [x] **CRL-T040** refactor: Offer every listed point to the source and cap only the report. Done ([PR #92](https://github.com/goatwu1993/rssig/pull/92)); [CRL-024](docs/crl.md#crl-024-one-certificates-distribution-points-never-end-the-run).
- [x] **CRL-T041** refactor: Move the engine's reuse of earlier answers to the source. Done ([PR #95](https://github.com/goatwu1993/rssig/pull/95)); [CRL-033](docs/crl.md#crl-033-retrieval-asks-per-certificate-only-about-what-lacks-a-crl), [CRL-050](docs/crl.md#crl-050-each-request-carries-every-point-the-certificate-lists-whatever-was-asked-before), [CRL-051](docs/crl.md#crl-051-each-certificate-records-what-its-own-request-yielded-reuse-is-the-sources).
- [ ] **CRL-T042** test: Add a `tests/cases.json` case and CLI test for a certificate listing more than 16 distribution points (CRL-024): all reach the source, and the report keeps 16 entries plus one `details.omitted` entry. Needs a fixture with a many-point certificate.
- [ ] **CRL-T043** refactor: Bound the engine's per-point state for a certificate listing many URIs; measure again after CRL-T041. Detail in [crl-t043.md](docs/tasks/crl-t043.md).
- [x] **CRL-T044** refactor: Give `HttpCrlSource` a per-request point limit. Done in [PR #92](https://github.com/goatwu1993/rssig/pull/92) with CRL-T040; [CRL-039](docs/crl.md#crl-039-fetch-limits-bound-one-verification).
- [ ] **CRL-T045** feat: Decide whether the CLI reuses fetched CRLs across the files of one invocation. Detail in [crl-t045.md](docs/tasks/crl-t045.md).
  Owner decision (PR #143, 2026-12-01, in the Claude conversation): request behavior only: the agent decides and tells (AGENTS.md "Pre-1.0 flow" item 2).
- [ ] **CRL-T046** refactor: Share a cached CRL body, and its digest, between the requests that repeat it. Detail in [crl-t046.md](docs/tasks/crl-t046.md).
- [ ] **CRL-T047** fix: Decide whether a URL the built-in source refuses before any network work uses a distinct-URL slot. `HttpCrlSource::fetch_one_keyed` counts it toward `MAX_SOURCE_URLS` before its policy check, as `the_built_in_source_aborts_past_its_distinct_url_cap_until_a_new_verification` pins, so private or local names can spend slots a public point needs.
  Owner decision (PR #143, 2026-12-01, in the Claude conversation): request behavior only: the agent decides and tells (AGENTS.md "Pre-1.0 flow" item 2).
- [x] **CRL-T048** refactor: Drop the always-false `spent_before` argument of `HttpCrlSource::classify`. Done ([PR #103](https://github.com/goatwu1993/rssig/pull/103)).
- [x] **CRL-T049** fix: Record a response's failure or body naming a URL outside the request without it. Done ([PR #112](https://github.com/goatwu1993/rssig/pull/112)).
- [ ] **CRL-T050** test: Pin in `tests/cases.json` that a certificate reached once retrieved CRLs fill the 32 MiB the store retains is not asked and its points are recorded as not tried (`retrieval_trust_bytes`), the verifier's result standing. Only the unit test `a_certificate_with_no_room_left_is_not_asked_and_the_run_goes_on` pins it: a case needs CRL bodies that load and total near 32 MiB (a large CRL fixture or a generator).
- [ ] **CRL-T051** fix: Decide how the engine offers a listed spelling that normalizes to another listed point. It offers each point once by its normalized URL, so a spelling `HttpCrlSource` refuses before parsing (a backslash, over 2,048 bytes) listed first stands in for the clean URL, which is then not offered. Keying offers by raw text keeps both but must still match answers and report entries by the normalized URL.
  Owner decision (PR #143, 2026-12-01, in the Claude conversation): request behavior only: the agent decides and tells (AGENTS.md "Pre-1.0 flow" item 2).
- [ ] **CRL-T052** fix: Decide whether a request whose byte allowance cannot hold any CRL is made. The engine skips a certificate only when no retained byte is left; with a few left, `HttpCrlSource` still makes HTTP requests that must fail on `crl_response_bytes`, spending its 16-request and 64-URL caps now that every certificate is asked.

### TIME

- [x] **TIME-T003** refactor: Index time decisions as `TIME-NNN`. Done ([PR #68](https://github.com/goatwu1993/rssig/pull/68)); [time decisions](docs/time.md).
- [ ] **TIME-T004** refactor: Attach the claimed `TIME-` cases. The cases claimed under
  `TIME` `attach` (the pre-TIME-T001 time cases and every format's
  expired-with-timestamp copy) name their TIME entries.
- [ ] **TIME-T007** test: Add lifetime-signing fixtures for the formats without one.
  The `*-lifetime-*` cases cover PE (primary and nested) and RDP; MSI, MSP,
  CAB, NAVX, PowerShell, WSH and MSIX/AppX use the same trust call without one.
- [ ] **TIME-T008** docs: Extend and narrow `TIME-` entries for the TIME-T002 rules not yet pinned.
  The [record](docs/tasks/done.md#time-t002-fix-lifetime-signing-review-decisions-and-deferred-follow-ups)
  maps each to its entry: extend TIME-009, TIME-011 and TIME-013 and narrow
  TIME-010 to intermediates where marked; the candidate-path rules are PATH-T009.
- [x] **TIME-T009** fix: Make `TrustReport.lifetime_signing` required. Done ([PR #96](https://github.com/goatwu1993/rssig/pull/96)); owner-approved removal of the pre-TIME-T001 `serde(default)`.

### PATH

- [x] **PATH-T003** refactor: Index certificate-path decisions as `PATH-NNN`. Done ([PR #69](https://github.com/goatwu1993/rssig/pull/69)); [certificate-path decisions](docs/path.md).
- [ ] **PATH-T004** refactor: Attach the claimed `PATH-` cases. Name existing
  entries for the cases claimed under `attach` (every format's untrusted-root
  case), and add a PATH entry for `certificate-signature`.
- [ ] **PATH-T008** test: Pin a root re-issued after a lifetime signing time.
  [PATH-011](docs/path.md#path-011-configured-anchors-are-keys) accepts such a
  path, but its cases pin anchors at the validation time only; add a paired
  fixture.
- [ ] **PATH-T009** docs: Add decision entries for how candidate-path failures are reported.
  Rules kept in TIME-T002: equal-rank failures report the first encountered,
  and once any candidate lacked keyCertSign, a final unknown-issuer failure
  from another path is reported as `invalid_key_usage`.

### TSA

- [x] **TSA-T002** refactor: Index timestamp decisions as `TSA-NNN`. Done ([PR #70](https://github.com/goatwu1993/rssig/pull/70)); [timestamp decisions](docs/tsa.md).
- [ ] **TSA-T003** refactor: Attach the claimed `TSA-` cases. Name existing
  entries for the cases claimed under `attach`.

### CMS

- [x] **CMS-T004** refactor: Index CMS decisions as `CMS-NNN`. Done ([PR #72](https://github.com/goatwu1993/rssig/pull/72)); [CMS decisions](docs/cms.md).

### TRUST

- [ ] **TRUST-T002** refactor: Number the `TRUST-` index. Fill [docs/trust.md](docs/trust.md);
  number the `trust-*` cases it claims (the other cases from the same
  task belong to LIMIT-T005, CRL-T027 and PATH-T004).

### LIMIT

- [ ] **LIMIT-T005** refactor: Number the `LIMIT-` index. Fill [docs/limit.md](docs/limit.md);
  number the `limit-*` cases.
- [ ] **LIMIT-T011** test: Pin the RDP usage-search stop in a case. LIMIT-T007
  reserves one path search for an RDP usage failure no other usage can change;
  only engine unit tests pin it. A case needs a file that reaches it with one
  search left, such as an RDP signature whose 64th signer fails that way. From LIMIT-T007.
- [ ] **LIMIT-T012** fix: Charge reading configured roots' KeyUsage to the verification budget.
  With revocation on, each verification decodes every configured root's
  KeyUsage once for CRL-053 (`RootCrlSign::of`), and a CRL-054 failure hashes
  the root, outside the LIMIT-T002 budgets; with a large system store and many
  nested signatures that grows with roots times signatures (found in the
  review of PR #135).
- [ ] **LIMIT-T006** test: Pin the CRL response-entry limit in a case. A
  scripted answer can now carry more than 64 bodies and failures
  (`crl_response_entries`), which only a unit test pins; claim the case under a
  candidate rule until LIMIT-T005 numbers the index. From TEST-T009. Pin the
  failure's `message` and `detail` too (`not used: ...`, CRL-T060).

### MSI

- [ ] **MSI-T001** refactor: Number the `MSI-` index. Fill
  [docs/msi-decisions.md](docs/msi-decisions.md) from its skeleton. Move an
  `embedded-signature` case to `CMS-` where its rule is shared.

### CAB

- [ ] **CAB-T001** refactor: Number the `CAB-` index. Fill
  [docs/cab-decisions.md](docs/cab-decisions.md) from its skeleton. Move an
  `embedded-signature` case to `CMS-` where its rule is shared.

### NAVX

- [ ] **NAVX-T001** refactor: Number the `NAVX-` index. Fill
  [docs/navx-decisions.md](docs/navx-decisions.md) from its skeleton. Move an
  `embedded-signature` case to `CMS-` where its rule is shared.

### PS

- [ ] **PS-T001** refactor: Number the `PS-` index. Fill
  [docs/ps-decisions.md](docs/ps-decisions.md) from its skeleton. Move an
  `embedded-signature` case to `CMS-` where its rule is shared.

### WSH

- [ ] **WSH-T001** refactor: Number the `WSH-` index. Fill
  [docs/wsh-decisions.md](docs/wsh-decisions.md) from its skeleton. Move an
  `embedded-signature` case to `CMS-` where its rule is shared.

### RDP

- [ ] **RDP-T002** refactor: Number the `RDP-` index. Fill
  [docs/rdp-decisions.md](docs/rdp-decisions.md) from its skeleton. Move an
  `embedded-signature` case to `CMS-` where its rule is shared.

### APPX

- [ ] **APPX-T001** refactor: Number the `APPX-` index. Fill
  [docs/appx-decisions.md](docs/appx-decisions.md) from its skeleton. Move an
  `embedded-signature` case to `CMS-` where its rule is shared.
- [ ] **APPX-T003** fix: Make `AppxReport.kind` required.
  Its bare `#[serde(default)]` only reads reports written before the field, the
  compatibility shim the release-status rule in AGENTS.md rules out, as
  TIME-T009 removed for `lifetime_signing`; `engine/src/appx.rs` tests reading one.

### DOC

- [x] **DOC-T001** refactor: Reindex misplaced decisions. Done ([PR #70](https://github.com/goatwu1993/rssig/pull/70)); mapping in that PR.
- [x] **DOC-T002** feat: Scaffold the remaining decision indexes. Done ([PR #71](https://github.com/goatwu1993/rssig/pull/71)); claims in `tests/decision-claims.json`.
- [x] **DOC-T003** feat: Use one meaning per term. Done ([PR #71](https://github.com/goatwu1993/rssig/pull/71), together with DOC-T002 at the owner's request); [glossary](docs/glossary.md).
- [x] **DOC-T004** refactor: Remove duplicate and overlapping decisions. Done ([PR #74](https://github.com/goatwu1993/rssig/pull/74)); mapping in that PR.
- [x] **DOC-T005** refactor: Settle the shared format-skeleton rules. Done ([PR #75](https://github.com/goatwu1993/rssig/pull/75)); [format indexes](docs/decisions.md#format-indexes).
- [x] **DOC-T009** docs: Require a guard for review findings judged invalid. Done ([PR #85](https://github.com/goatwu1993/rssig/pull/85)); [Review findings](AGENTS.md#review-findings).
- [ ] **DOC-T010** test: Check `scopes.yml` against its users. Every scope has a
  decision-index row when its kind is `decision` or `format` with an index, every
  `TODO.md` task ID and `### <SCOPE>` heading names a listed scope, and the file
  list in `docs/decisions.md` matches. Adding a YAML parser is a dependency
  decision (fuzz `Cargo.lock` must stay in step): reuse `yaml-rust2`, chosen
  by DOC-T013, in `tests/repository.rs`.
- [x] **DOC-T011** docs: Define the pre-1.0 flow: who decides, how to ask, how a PR is kept. Done ([PR #101](https://github.com/goatwu1993/rssig/pull/101)); [AGENTS.md](AGENTS.md#pre-10-flow).
- [ ] **DOC-T012** docs: Hold the 1.0 gate for decisions (owner decision). Detail in [doc-t012.md](docs/tasks/doc-t012.md).
- [x] **DOC-T013** test: Check the frontmatter of the project skills. Done ([PR #114](https://github.com/goatwu1993/rssig/pull/114)); [Repository checks](docs/testing.md#repository-checks).
- [x] **DOC-T014** docs: Let Claude start `/review-loop` itself, with up to ten rounds. Done ([PR #104](https://github.com/goatwu1993/rssig/pull/104)); [review-loop](.claude/skills/review-loop/SKILL.md).
- [x] **DOC-T015** test: Check each project skill's `name` format and the length of `name` and `description`. Done ([PR #137](https://github.com/goatwu1993/rssig/pull/137)); [Skill field limits](docs/testing.md#skill-field-limits).
- [ ] **DOC-T016** test: Decide what counts as an XML tag in a project skill's `description`, which the Agent Skills field requirements forbid without defining, and check it in `tests/repository.rs`; Claude Code shows a description's angle brackets escaped ([Skill field limits](docs/testing.md#skill-field-limits)).
- [ ] **DOC-T017** docs: Enable GitHub private vulnerability reporting (owner decision).
  [SECURITY.md](SECURITY.md) names the Security tab's "Report a vulnerability"
  as the reporting channel, but it is disabled (`private-vulnerability-reporting`
  answered `enabled: false` on 2026-12-01). Only the owner can turn it on, in the
  repository settings' security section ("Private vulnerability reporting"); then drop SECURITY.md's fallback. From DOC-T008.
- [ ] **DOC-T018** test: Check the repository's Markdown links and their fragments.
  The DOC-T008 check reads only the links that README.md, SECURITY.md and
  docs/boundaries.md must have, decodes no percent-encoding or raw HTML link,
  and drops each `#fragment`. A renamed heading or a moved document breaks
  other links silently; check every relative link and its heading anchor as
  GitHub renders them. Then correct a description that claims more than the
  check does: docs/testing.md's "Security documents" row (and `linked_paths`)
  says backslashes fail loudly, but CommonMark escapes (`SECURITY\.md`) and
  entities are decoded and count. Found in the review of PR #145.

### ALG

- [ ] **ALG-T002** refactor: Number the `ALG-` index. Fill [docs/alg.md](docs/alg.md):
  unsupported algorithms and the SHA-1 opt-in in every format.

### POLICY

- [ ] **POLICY-T002** refactor: Number the `POLICY-` index. Fill [docs/policy.md](docs/policy.md):
  every format's integrity-only case and the library policy cases.
- [ ] **POLICY-T006** test: Pin every cell of the verification-state table in cases.
  The cells [states](docs/compatibility.md#verification-states) names as pinned by no case yet. From DOC-T006.

### CLI

- [ ] **CLI-T001** refactor: Number the `CLI-` index. Fill [docs/cli.md](docs/cli.md).

### INSPECT

- [ ] **INSPECT-T001** refactor: Number the `INSPECT-` index. Fill [docs/inspect.md](docs/inspect.md).

### PE

- [x] **PE-T002** refactor: Number the `PE-` index. Done ([PR #76](https://github.com/goatwu1993/rssig/pull/76)); [PE decisions](docs/pe-decisions.md).

## P1 — CLI, reporting, and distribution

### CLI

- [ ] **CLI-T002** fix: Make remaining failure classifications precise. Audit
  generic anyhow conversions for unsupported structures, invalid certificates,
  root/CRL loading, timestamps, and exhausted limits. Preserve stable code/stage,
  structured context, and causes. Test conversion from every parser error kind
  and avoid requiring consumers to match prose.
- [ ] **CLI-T003** fix: Audit file/stream edge cases. Cover non-UTF-8 paths, path
  serialization failures, directories/unreadable inputs, repeated files, mixed
  batches, and writer/flush failures through in-process CLI entry points. Prevent
  panic paths while preserving one JSON document where output is writable;
  argument/configuration errors remain plain stderr with exit 2.
- [x] **CLI-T004** fix: Keep the causes an inner conversion already reported. Done in #117; [record](docs/tasks/done.md#cli-t004-fix-keep-the-causes-an-inner-conversion-already-reported).
- [x] **CLI-T005** fix: Recognise every typed layer in `from_internal`. Done in #120; [record](docs/tasks/done.md#cli-t005-fix-recognise-every-typed-layer-in-from_internal).
- [ ] **CLI-T006** fix: Do not repeat a source's text in `causes` or `message`. Detail in [cli-t006.md](docs/tasks/cli-t006.md).
- [x] **CLI-T007** fix: Keep the contexts above a parser error `parse::Error::new` unwraps. Done ([PR #129](https://github.com/goatwu1993/rssig/pull/129)).
- [ ] **CLI-T008** test: Guard that no code hands anyhow a boxed typed error.
  Detail in [cli-t008.md](docs/tasks/cli-t008.md).
- [x] **CLI-T009** refactor: Drop the typed-context lookup from `from_internal`. Done ([PR #122](https://github.com/goatwu1993/rssig/pull/122)).
- [x] **CLI-T010** fix: Take a parser error's kind from the chain `from_internal` walks. Done ([PR #138](https://github.com/goatwu1993/rssig/pull/138)).
- [ ] **CLI-T011** fix: Print a nested parser error's summary once in `{:#}`.
  Detail in [cli-t011.md](docs/tasks/cli-t011.md).
- [ ] **CLI-T012** fix: Say which code decides where a caller strips a parser error's layer.
  Detail in [cli-t012.md](docs/tasks/cli-t012.md).
- [ ] **CLI-T013** test: Guard that no code rewords a `VerificationError` without its `detail`.
  `message` and `problem.detail` are public fields, and `with_message`
  (CRL-T060) is crate-private behind `retrieval`; an assignment to `message`
  compiles and only a spec case that reaches it shows the stale `detail`.
  Found in PR #132's review.
- [x] **CLI-T014** fix: Find an unsupported signscope entry that is another error's `source()`. Done ([PR #140](https://github.com/goatwu1993/rssig/pull/140)).

### DOC

- [x] **DOC-T006** docs: Document result and schema evolution. Done ([PR #148](https://github.com/goatwu1993/rssig/pull/148)); [compatibility conventions](docs/compatibility.md).
- [ ] **DOC-T007** docs: Keep public API and decision documentation current. Add
  compiling examples for parse-only and explicit trusted verification, feature
  combinations, and error handling. Update stale source paths in the comparison
  document; keep format limits, CLI help, README tables, architecture, and tests
  aligned. External comparisons retain pinned revisions and stated evidence limits.
  CRL applicability, distribution-point and competing-evidence rules live in
  one table cell of `docs/validation-time.md` (the CRL row), which is hard to read
  and to cite. Move it to its own document with one rule per line and its
  pinning cases, and link it from the README and from `AGENTS.md`'s current
  boundaries, which describe CRL handling only in general terms.
- [x] **DOC-T008** docs: Document security review and reporting boundaries. Done ([PR #145](https://github.com/goatwu1993/rssig/pull/145)); [SECURITY.md](SECURITY.md), [security review](docs/security-review.md).

### CRL

- [ ] **CRL-T029** fix: Serialize absent retrieval URLs one way.
  Omit `CrlRetrievalFailure.url` when absent, as `CrlRetrievalArtifact.url` is
  (DOC-T006, [absent versus null](docs/compatibility.md#absent-versus-null)); an output change with cases.

### BUILD

- [x] **BUILD-T005** build: Define compiler, target, and release support. Done ([PR #147](https://github.com/goatwu1993/rssig/pull/147)); [release support](docs/release.md).
- [ ] **BUILD-T008** build: Add an MSRV CI job (owner decision). Build and test
  both packages and the engine's no_std `verify-core` build on the declared
  MSRV (1.89.0), the only check that catches a newer language feature in our
  code. Detail and the proposed job in [build-t008.md](docs/tasks/build-t008.md).
- [ ] **BUILD-T009** build: Build reproducible release artifacts in CI (owner
  decision). On a `v*` tag, build the runtime-tested Linux and macOS targets
  twice from different paths, fail on differing digests, and upload archives
  with `SHA256SUMS`. Whether 0.2.0 ships binaries at all is this decision.
  Detail and the proposed workflow in [build-t009.md](docs/tasks/build-t009.md).

### LIB

- [ ] **LIB-T012** fix: Omit absent certificate and CRL report values instead of writing `null`.
  The `LIB-T012` rows of [Serialized as null today](docs/compatibility.md#serialized-as-null-today): an output change with cases that deletes them. From DOC-T006.
- [ ] **LIB-T013** fix: Omit absent signature, timestamp and revocation report values instead of writing `null`.
  The `LIB-T013` rows of [Serialized as null today](docs/compatibility.md#serialized-as-null-today), as LIB-T012. From DOC-T006.
- [ ] **LIB-T015** fix: Report digest algorithms and ASN.1 tags as documented values, not Rust `Debug` text.
  See [inconsistencies](docs/compatibility.md#inconsistencies-found); AppX publisher matching formats `asn1_tag` too, so keep its result. From DOC-T006.
- [ ] **LIB-T018** fix: Report a certificate's DER and fingerprints from the bytes it was decoded from.
  Not `cert.to_der()`; test `der_hex` against the embedded bytes ([raw DER](docs/compatibility.md#raw-der)). From DOC-T006.

### RDP

- [ ] **RDP-T006** fix: Omit `details.certificate` when the signer certificate cannot be reported, instead of writing `null`.
  `engine/src/rdp.rs` writes `CertificateReport::parse(leaf).ok()`; an output change with a case. From DOC-T006.

### APPX

- [ ] **APPX-T004** fix: Omit absent AppX architectures instead of writing `null`.
  The `APPX-T004` rows of [Serialized as null today](docs/compatibility.md#serialized-as-null-today), as LIB-T012. From DOC-T006.

### INSPECT

- [ ] **INSPECT-T002** fix: Omit absent parse-report values instead of writing `null`.
  The `INSPECT-T002` rows of [Serialized as null today](docs/compatibility.md#serialized-as-null-today), as LIB-T012, and the parse command's
  "Absent values are `null`" in `docs/library.md`. From DOC-T006.

## P2 — Interoperability and existing-format coverage

### TEST

- [ ] **TEST-T011** test: Expand independently produced fixtures. Build on existing
  Jsign MSI/MSP/CAB/NAVX/script/AppX, upstream SignTool, and independent RDP
  artifacts. Prioritize independent PE, nested CMS, timestamps, and trusted
  chain/CRL combinations, including Relic where useful. Record producer/version,
  license, provenance, digest, and narrow bad counterparts. Separate integrity-only
  evidence from trusted verification and keep normal tests offline.
- [ ] **TEST-T012** test: Record reproducible cross-tool differences. Pin tools,
  roots, time, algorithms, revocation/network settings, and each verifier's actual
  checks. Resolve disagreements against format evidence and explicit rssig decisions,
  then commit portable expectations. A competitor's success exit is not necessarily
  a trusted verdict; competitors remain maintenance tools.

### PE

- [ ] **PE-T003** test: Extend PE layout evidence before broadening support. Cover
  PE layouts, page sizes and certificate placement, and add a case for each PE
  rule no case pins yet. Detail in [pe-t003.md](docs/tasks/pe-t003.md).
- [ ] **PE-T004** fix: Decide skipped WIN_CERTIFICATE entries. PE-004 rejects
  entries Microsoft's documents allow and osslsigncode and jsign skip. Detail
  in [pe-t004.md](docs/tasks/pe-t004.md).

### MSI

- [ ] **MSI-T002** test: Audit MSI/MSP CFB and metadata variants. Extend independent
  v3/v4, stream-name/order, FAT/miniFAT, metadata, and legacy/extended-signature
  coverage. Pin duplicate/aliased signature-stream handling and file-time details.
  New layouts need bounded traversal and hash evidence; MSP applicability,
  installation semantics, and patch authorization remain outside verification.

### CAB

- [ ] **CAB-T002** test: Expand CAB envelope interoperability. Add independent
  reserve/padding/hash-range cases. Consider CAB layouts with unambiguous
  hashing rules and producer evidence; multipart handling needs a separate
  design.

### NAVX

- [ ] **NAVX-T002** test: Expand NAVX envelope interoperability. Add independent
  envelope/back-pointer cases. NAVX payloads remain opaque, and signature
  success does not imply extension validity or installability.

### PS

- [ ] **PS-T002** test: Expand PowerShell signature encoding evidence. Cover
  BOM/newline, terminator, comment delimiter, Unicode, and duplicate-block
  behavior across PowerShell and PowerShell XML. Pin unsupported legacy
  encodings before adding decoders. No script execution, XMLDSig substitution,
  DTD/entity fetching, or script execution-policy claims.

### WSH

- [ ] **WSH-T002** test: Expand WSH signature encoding evidence. Cover
  BOM/newline, terminator, comment delimiter, Unicode, and duplicate-block
  behavior across WSH scripts. Pin unsupported legacy encodings and
  encoded-script behavior before adding decoders. No script execution,
  DTD/entity fetching, or script execution-policy claims.

### RDP

- [ ] **RDP-T003** test: Extend RDP scope mappings only with evidence. Maintain
  display-name/key/type mappings and canonicalization tests. Unknown signed scope
  entries continue to fail; unscoped properties remain explicitly unsigned.
  More settings/encodings or nested signatures need isolated fixtures and a
  documented rules; never open fixtures in an RDP client.

### APPX

- [ ] **APPX-T002** test: Audit AppX edge cases and rule gaps. Extend
  ZIP64/descriptors, compression/block boundaries, filename collisions, namespace
  parsing, publisher DN comparison, and bundle child identity/signature cases.
  Evaluate Unicode names and additional manifest/bundle profiles individually
  with producer evidence and aggregate budgets. Keep unsupported external/stub/
  nested bundles explicit; deployment selection and Windows Store acceptance
  are not established by package integrity.

## P3 — Additional capabilities requiring separate design

### CRL

- [x] **CRL-T030** feat: Add bounded opt-in CRL retrieval. Done; [record](docs/tasks/done.md#crl-t030-feat-add-bounded-opt-in-crl-retrieval).
- [ ] **CRL-T031** feat: Add OCSP with explicit evidence rules. Require responder
  authorization, signature/freshness checks, issuer/serial binding, and tested
  unknown/revoked/error behavior. Define interaction with CRLs, caches, offline
  operation, and timestamped verification. Network failure must not silently
  become good revocation status.
  OCSP follows the path-builder switch (PATH-T029), per the owner's PATH-T024
  decision (PR #123).

### PATH

- [ ] **PATH-T005** feat: Add bounded AIA issuer retrieval. Extend the retrieval
  boundary to missing intermediate certificates, always as untrusted candidates,
  never new trust anchors. Define pre-trust destination discovery, loop/work
  limits and provenance. HTTPS transport and persistent caching also remain
  separate follow-ups requiring a decision and dependency review.

### ALG

- [ ] **ALG-T003** feat: Add RSA-PSS where interoperability justifies it. Specify
  digest/MGF/salt/trailer parameters and rules for CMS, certificates, CRLs, and
  timestamps independently. Add good/bad parameter and key fixtures and audit
  RustCrypto/webpki support; never reinterpret PSS as v1.5.

### CAT

- [ ] **CAT-T001** feat: Add catalog signature and membership verification. Verify
  trusted catalog signatures and target membership separately. Design standalone
  catalogs first, then explicitly wire AppX CodeIntegrity catalogs into reports
  if supported. Until then retain `signature_verified: false` for package-hashed
  embedded catalogs.

### P7S

- [ ] **P7S-T001** feat: Design generic detached signature verification. Specify
  how a sidecar binds to supplied content, format/SIP selection, CMS profile,
  algorithms, trust, timestamps, and revocation. Reuse the engine while keeping
  RDP canonicalization separate. Parsing a `.p7s` alone must never be presented
  as verification of an unspecified file.

## Deferred and outside the current verification scope

- [ ] **TEST-T013** test: Add a Windows oracle integration. Deferred at the
  user's request. Do not add a Windows/SignTool/WinVerifyTrust runner as part of these
  tasks. If explicitly resumed, pin tool/OS versions, roots, time, revocation/
  network configuration, and behavior differences; replay captured expectations
  locally without native verification in the engine.
- Signing, installation, execution, patch applicability, device/deployment policy,
  Windows-specific trust/distrust lists, and full Windows policy parity are not
  implied by this roadmap. Add them only through a separately agreed scope.

## Completed baseline

- [x] Pure Rust verification for PE, MSI/MSP, CAB, NAVX, PowerShell/XML, WSH,
  signed RDP settings, and AppX/MSIX packages and embedded bundles, within the
  limits in [README.md](README.md) and the format documents.
- [x] Image/package/script/content binding, supported RustCrypto signatures,
  nested Authenticode signatures, RFC 3161/PKCS#9 timestamps, configured-root
  paths, and supplied local CRLs; explicit reduced-verification reports.
- [x] Serializable verification/inspection types, parsed certificate
  CN/RDNs/EKUs/KeyUsage/validity, selected chains, timestamp signer, CRL artifacts,
  opaque DER preservation, and typed Problem Details errors with causes.
- [x] Committed good/bad fixtures with provenance and SHA-256 manifest checks,
  native in-process CLI tests, and the Serde-loaded portable specification.
  Ordinary tests never spawn the product binary or regenerate expected data.
- [x] Linux/macOS tests, formatting, Clippy, coverage artifacts, and specification
  reports. Optional-feature CI includes a bare-metal parser compile check.
- [x] PE/CMS parser and verification responsibility separation, independent
  inspection CLI, and reusable parsed PE verification
  ([PR #17](https://github.com/goatwu1993/rssig/pull/17)).
- [x] `no_std + alloc` PE/CMS parsing, typed parser errors, borrowed signer/digest
  input, and separate verifier/CLI/native-root features
  ([PR #18](https://github.com/goatwu1993/rssig/pull/18)). Full verification
  still requires `std`; see [library notes](docs/library.md).
- [x] Canonical fractional timestamp and opaque CertificateChoices coverage,
  unsupported algorithm diagnostics, and isolated nonzero certificate payload
  and PE maximum-header-offset regressions.
