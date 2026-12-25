# Prioritized roadmap

Open tasks only, grouped by priority and then by scope, a confirmed correctness
regression first. An unchecked audit item is work to investigate, not a
confirmed vulnerability.

- **An entry** is an ID, a type, a title, a checkbox and at most three lines of
  120 characters, the marker lines ("Waits for", "Owner decision") counted.
  `make quick` fails a longer or wider one; those listed in
  `tests/repository/task-entries.txt` (lines) and `task-entry-widths.txt` (the
  widest line) were so before the check, and only shrink.
- **The rest** goes in the task's document, `docs/tasks/<id>.md`
  ([its form](.claude/skills/take-task/scope.md)).
- **A finished task** leaves this file, with its document, in the pull request
  that finishes it. Its record is that squash commit: `git log --grep CRL-T078`.
- **An owner's answer** to an open task is a line in its entry until the task's
  pull request moves it to where its rule lives.
- **A task is one pull request.** GitHub issues track none.
- Tasks finished before 2026-12-02: `git show 1116b09:TODO.md`.

### Task IDs

An ID is `<SCOPE>-T<NNN>`, such as `CRL-T012`: the scope, a `T` that
keeps a search for a decision entry (`CRL-012`) from matching a task, and a
three-digit number counted per scope from `001`. A number is never reused:
a new task takes its scope's number from [Next task numbers](#next-task-numbers)
and raises it by one in the same change. Its document, when it has one, is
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
(the `pr-maintenance` skill, "Titles and merge messages"). A task adds "(owner decision)", or
"(owner decision: why)", after the title, before its full stop, when it cannot be finished without the owner: its goal is a change AGENTS.md, "Ask the owner
first", lists, or to decide whether to make one, or it needs what only the owner may do or
has reserved (a tag, a repository setting, the 1.0 review). A task that can be finished
without asking, a reindex included, is not marked, though its session may still ask (owner, PR #348).
One that must not start before another task merges says "Waits for <ID>" in its entry: the IDs
follow those words directly, joined by commas or "and", before any other
words, and the clause ends at a colon, a semicolon or the sentence's full stop. `make status` reads both
markers, so a rewrite of an entry keeps them, and `each_open_entry_spells_its_marker_and_wait_one_way`
fails the other spellings it lists. An owner's answer reads "Owner decision (PR #N)" or "Owner decision (date, ...)".
Fixtures, case IDs and test functions are named after the decision entry
they pin or what they check, never after a task.

### Next task numbers

The number the next task of each scope takes. A number is never reused, so
this counts past every task ever opened, finished or not: a new task takes
its scope's number here, raises it by one and writes its own ID, type and
title as the row's last taken, in the same change. Two PRs that take the same
number then write different rows, so the second to rebase gets a conflict on
the row and takes the number again from main (the pr-maintenance skill); the
last taken stays when its task is finished. A test
(`tests/repository/tasks.rs`) fails when a task ID named in any tracked text
of the tree is not below its scope's number, when a row's last taken is not
the ID just below its next one with a title, or when a scope in `scopes.yml`
has no row or two. It cannot tell a new task that takes an old, lower number
from an old open task; taking the number from this table is what prevents
that.

| Scope | Next ID | Last taken |
|---|---|---|
| `CRL` | `CRL-T155` | CRL-T154 docs: State the CRL rules that cases pin and no entry states |
| `TIME` | `TIME-T022` | TIME-T021 docs: Trim the TIME entries over the word limit |
| `PATH` | `PATH-T082` | PATH-T081 fix: Give a signer's own failure the typed code and `details.failure` that PATH-016 states, or correct the four texts |
| `TSA` | `TSA-T018` | TSA-T017 docs: Trim the TSA entries over the word limit |
| `CMS` | `CMS-T025` | CMS-T024 fix: Reject a second signingTime value in a publisher's, a token's or an RDP signer |
| `ALG` | `ALG-T017` | ALG-T016 docs: Trim the ALG entries over the word limit |
| `TRUST` | `TRUST-T008` | TRUST-T007 docs: Trim the TRUST entries over the word limit |
| `LIMIT` | `LIMIT-T074` | LIMIT-T073 fix: Share one 100 of certificate signature checks among a search's CRL signers' searches |
| `POLICY` | `POLICY-T016` | POLICY-T015 docs: Trim the POLICY entries over the word limit |
| `CLI` | `CLI-T022` | CLI-T021 feat: Add `--include certificates` and `--include crls` to `verify`, as PEM in the JSON |
| `INSPECT` | `INSPECT-T007` | INSPECT-T006 test: Give each decoded-field check of a `verify` case a home in a `parse` case or a Rust test |
| `PE` | `PE-T009` | PE-T008 docs: Trim the PE entries over the word limit |
| `MSI` | `MSI-T003` | MSI-T002 test: Audit MSI/MSP CFB and metadata variants |
| `CAB` | `CAB-T011` | CAB-T010 docs: Trim the CAB entries over the word limit |
| `NAVX` | `NAVX-T005` | NAVX-T004 test: Read the SIP identity of a NAVX file signed outside Microsoft's build |
| `PS` | `PS-T005` | PS-T004 docs: Correct what PS-006 says jsign reads without a byte order mark |
| `WSH` | `WSH-T004` | WSH-T003 fix: Decide whether to accept scripts a source writes or signs and rssig refuses (owner decision) |
| `RDP` | `RDP-T014` | RDP-T013 fix: Decide whether `signscope` may name `RedirectWebAuthn` and `EnableRdsAadAuth` (owner decision) |
| `APPX` | `APPX-T018` | APPX-T017 fix: Name the package in the details of every failure of a bundle's package |
| `CAT` | `CAT-T003` | CAT-T002 fix: Report a file of no supported format as `unsupported_format`, naming a security catalog |
| `P7S` | `P7S-T002` | P7S-T001 feat: Design generic detached signature verification |
| `TEST` | `TEST-T076` | TEST-T075 test: Tell in `make break-conditions` a test that breaks a copy of a file from one that reads it |
| `LIB` | `LIB-T038` | LIB-T037 feat: Give a library caller certificate and CRL objects that hold their DER and answer questions about them |
| `DOC` | `DOC-T071` | DOC-T070 docs: Class the cut of a true sentence that restates a test |
| `BUILD` | `BUILD-T075` | BUILD-T074 test: Refuse a checkout of another ref in the checks of the lint and library jobs |

## P0 — Verification correctness and bounded work

### LIMIT

- [ ] **LIMIT-T027** fix: Remove the per-verification budget, which no reference has.
  OpenSSL and Bouncy Castle bound each structure and keep no total. Accepts
  more, asked first. Owner (2026-12-16, in the Claude conversation): "some
  existing limitation/crl decision flip is acceptable if that make things
  easier for the future", and "ok go" to the fixes first (LIMIT-T028, CRL-T140,
  LIMIT-T029, APPX-T013), then the removal. Owner (2026-12-22, on the measured
  cost, in the question dialog): one count stays as rssig's own, today's 64
  reports for a file (a signature's and a timestamp's each one); every other
  counter goes.
  Research, design and order of work in [limit-t027.md](docs/tasks/limit-t027.md).
  [docs/testing.md, "Measured figures"](docs/testing.md#measured-figures) holds for the removal. Before its figures are measured again, its document states the bound
  in time and memory for the worst files of [What the removal costs](docs/tasks/limit-t027.md#what-the-removal-costs). What LIMIT-012 leaves to it:
  [Order of work](docs/tasks/limit-t027.md#order-of-work). Waits for LIMIT-T072 and LIMIT-T073.
  Its bound must cover path-search time: with only `reports` left, a package of 250 KB (60 signatures spending the name-constraint subtrees over
  250-octet names) verifies in 48 to 63 s, and one of 6 KB (63 spending the P-384 signature checks) in 15 to 21 s; today `certificates` and
  `crypto_operations` refuse them (`bundle_report_figures`, `ConstraintSearches` and `SignatureSearches`; independent judge of PR #355).
- [ ] **LIMIT-T072** fix: Compare a CRL's named certificates' keys once in a path search.
  `embedded_signer` walks every certificate a CRL names for each CRL and certificate of each path; only
  `certificates` holds that down today. Detail in [limit-t072.md](docs/tasks/limit-t072.md).
- [ ] **LIMIT-T073** fix: Share one 100 of certificate signature checks among a search's CRL signers' searches.
  Each of up to eight signers' searches makes 100 beside the search's own: 900 for one search (LIMIT-011).
  Sharing refuses a file main verifies. Detail in [limit-t073.md](docs/tasks/limit-t073.md).
- [ ] **LIMIT-T043** fix: Return signature objects from the library, and print only the answer from `verify`.
  Step 4 of the redesigned result ([limit-t043.md](docs/tasks/limit-t043.md)): the report types it replaces go.
  Of errors it still owes: `details` private, the outcomes out of `error`, a CRL by four fields, and the certificate objects in place of
  the DER LIMIT-T053 gave them ([limit-t043.md](docs/tasks/limit-t043.md#open-points)).
  Owner decision (PR #373): "Inside the JSON (Recommended)" and "In 0.4.0 (Recommended)" (2026-12-23).
- [ ] **LIMIT-T054** fix: Read a CRL's issuingDistributionPoint without holding every name decoded.
  `IssuingPoint::of` (`engine/src/trust/loaded_crl.rs`) decodes the whole extension and lists its names before it sorts them. A CRL of 8 MB whose
  fullName is 4,000,000 empty URIs, beside a file of 1 KB, verifies under today's counters and holds 742 MB, 97 times its octets; three hold
  803 MB (row of `held_memory_figures`, release build, 2026-12-23). Only the 8 MiB a CRL may take bounds it. An authorityKeyIdentifier of
  8 MB of empty URIs takes 44.5 times, within the 50 of [verification-budgets.md](docs/verification-budgets.md), and a CRL of 1 MB filled by 550,000 such names 100 times. Read the names one at a time. Found by the independent judge of PR #351.
  LIMIT-T061's reader of one name (`OneName`, `engine/src/set_order.rs`) and its comparison with the whole decode are there to use; what is left is also what a CRL
  keeps of its names, an allocation each, to look them up.
- [ ] **LIMIT-T062** fix: Write long text an error quotes from a file by its length and SHA-256.
  A digest, a timestamp's `tsa_name`, an algorithm's parameters, an OID and other text of the file go into `details` and the message at any length, and
  are held up to 12 times (LIMIT-T053's measurement). Settled with step 4 of the redesigned result (LIMIT-T043) or before it, as both
  change the same errors. Shorter errors can let a file pass LIMIT-007, the effect the owner approved for the redesign (2026-12-23), and
  `limit-007-failure-over-the-reserve` depends on a long `tsa_name`. Detail in [limit-t062.md](docs/tasks/limit-t062.md).
- [ ] **LIMIT-T057** fix: Restate the time bound of LIMIT-T049's rows (a) on what a product build does.
  The bound is stated on a test build that also runs the comparison with webpki, and main no longer meets it. Find what slowed the
  row since LIMIT-T049, or restate the bound without that part. Detail in
  [verification-budgets.md](docs/verification-budgets.md#what-a-verification-holds-and-takes).
- [ ] **LIMIT-T059** fix: Hold an MSI's directory by its entries, not by the depth of their paths.
  Each entry read from a storage holds its whole path, and a storage's are held together, so many streams in deep storages hold
  far more than their directory entries. Detail in [limit-t059.md](docs/tasks/limit-t059.md).
- [ ] **LIMIT-T060** test: Measure what each format's own structure costs to read and state each bound in parser-bounds.md.
  LIMIT-T056's bound is of signatures, certificates and CRLs alone. Detail in [limit-t060.md](docs/tasks/limit-t060.md).
- [ ] **LIMIT-T063** test: Count what `include_certificates` and `include_crls` allocate, which peak resident memory hides.
  A second copy made while a PEM is written, or of a token's certificates when a result takes them, would pass today's
  tests; [limit-t063.md](docs/tasks/limit-t063.md) has what is pinned, what to count and what stands in the way.
- [ ] **LIMIT-T066** test: Give the row of `held_memory_figures` for a signer and a countersigner of 1 MB a margin over a process's spread.
  The row "(f) an MSI of a signer and a countersigner of 1 MB, Pairs" holds nearly all its bound allows, and a run can end over it.
  Find what the row holds beside its input, and fit the row or restate its bound so that it passes whatever else the machine does;
  [limit-t066.md](docs/tasks/limit-t066.md) has the runs.
- [ ] **LIMIT-T069** test: Measure what a verification holds with a CRL source over many requests.
  No committed row shows the memory bound where a source returns CRLs of another key over many requests (CRL-T092):
  [limit-t069.md](docs/tasks/limit-t069.md).
- [ ] **LIMIT-T065** fix: Name a path's certificates by the digests their reports hold, so that none is hashed again without revocation.
  A `path` (CLI-T021) names a configured root by its report's digest, and hashes each other certificate of an accepted path once more for
  its name when revocation is not checked. Waits for LIMIT-T043, whose result may leave no report to take a digest from;
  [limit-t065.md](docs/tasks/limit-t065.md) has the count and the sentence to correct.
- [ ] **LIMIT-T070** fix: Refuse an XML document that would make the parser reserve more than it may hold, before the parser reserves it.
  A slot is reserved for each `<` and `=`, a comment's too, so a large unsigned `.wsf` can abort the process under a limit on its
  memory, with no JSON for any file of the command. Detail in [limit-t070.md](docs/tasks/limit-t070.md).
- [ ] **LIMIT-T030** fix: Bound the issuers one path search tries by Bouncy Castle's 262,144 nodes.
  LIMIT-001's 100 signature checks, 200,000 issuers and 250,000
  name-constraint subtrees are webpki's. Bouncy Castle bounds a search by
  262,144 nodes and OpenSSL name constraints by 2^20 for each pair of
  certificates; neither counts signature checks. Owner (2026-12-16, in the
  Claude conversation): "ok keep backtrack for now", so the search stays and
  OpenSSL's one chain is no option. Options and a recommendation in
  [limit-t027.md](docs/tasks/limit-t027.md#one-path-search-limit-t030), with
  PATH-029's 100,000 policy steps.
  Owner decision (PR #324): Bouncy Castle's 262,144 nodes in place of the
  200,000 issuers; the 100 signature checks, the 250,000 subtrees and
  PATH-029's policy steps stay as the search's own (2026-12-16, option C).
- [ ] **LIMIT-T031** fix: Read nested signatures on the primary signature only, as osslsigncode and jsign do.
  LIMIT-004's depth of eight is rssig's own figure; relic reads no nested
  signature. A nested signature inside a nested one would fail the file,
  which rejects files nested two to eight deep that verify today. Options in
  [limit-t027.md](docs/tasks/limit-t027.md#nested-signatures-limit-t031).
  Owner decision (PR #324): read the primary's nested signatures only; one
  inside a nested signature fails the file (2026-12-16, option B).
  Not yet said: whether it must find one below a nested signature that is set
  aside whole (`failed_whole`) or whose unsigned attributes cannot be read
  (`unread_nested`); if not, a rule that rejects such a signature sooner hides
  it and the file can verify under `any`.
- [ ] **LIMIT-T032** fix: Bound `parse` by the limits of each structure, as verification is (owner decision).
  LIMIT-008's depth of eight, 64 objects, 16 MiB, 65,536 nodes and 97 DER
  levels are rssig's own; Bouncy Castle reads 64 constructed levels and
  OpenSSL 30 calls for one decode. `parse` counts a timestamp token and a
  countersigner as levels, so it reads what verification reads after
  LIMIT-T031; dropping a count accepts more, so it is asked first. Step 8 of
  [limit-t027.md](docs/tasks/limit-t027.md#order-of-work).
  Waits for LIMIT-T027 and LIMIT-T031.
- [ ] **LIMIT-T033** fix: Decide which of the command line's limits stay, as no reference has them (owner decision).
  LIMIT-005 to LIMIT-007: bytes read for a file and a command, counts of
  files, roots and CRLs, and bytes of a report. OpenSSL reads `INT_MAX`
  octets and neither reference caps a store or writes a report. The counts
  of roots and CRLs, checked after each file, also keep the loaders' linear
  search for repeats to a file's worth, so each stays until its loader uses
  a set (LIMIT-T023), and the count of CRLs until CRL-T141 drops the
  engine's 64 as well. Step 10 of
  [limit-t027.md](docs/tasks/limit-t027.md#order-of-work); a recommendation is
  [there](docs/tasks/limit-t027.md#the-command-line-limit-t033-and-retrieval-crl-t141).
  Waits for LIMIT-T027 and CRL-T141.
- [ ] **LIMIT-T035** fix: Decide the figures of one structure that are no reference's (owner decision).
  The path length of six (PATH-024; OpenSSL 100, Bouncy Castle 5), 64
  SignerInfos (CMS-010), 16,384 children of a DER element, an opaque
  certificate choice of 33 levels and 16,384 elements (CMS-012) and a path
  certificate's and a CRL's values of 65,534 octets and a CRL of 2^32 − 2
  (PATH-016, CRL-056) are webpki's or rssig's own. Each
  takes a reference's figure or stays as a stated departure; raising one
  accepts more. Step 11 of [limit-t027.md](docs/tasks/limit-t027.md#order-of-work).
  Owner decision (PR #324), for the path length: five, counted as today,
  every intermediate (2026-12-16). The other figures are still the owner's.
- [ ] **LIMIT-T023** fix: Bound a system-root listing before the engine reads it.
  `src/cli/verify.rs` hands the whole listing, the OS's or an embedder's
  (`Host::with_system_roots`), to `TrustStore::from_system_roots`, which reads
  every root as an anchor and drops repeats with a linear search, so the work
  grows with the square of the listing; the CLI's 4096-root and 32 MiB
  bounds (`check_trust`) apply only after it. A listing of 200,000 roots
  stalls the command before it fails. Bound the count and bytes before the
  engine reads them, or give the engine a cap and a set. Found in the review
  of PR #284 (TRUST-T004).
  `TrustStore::add_roots` and `add_crl` drop repeats the same way, for root
  and CRL files: a set covers all three loaders (LIMIT-T033 keeps the counts
  of roots and CRLs at least until it does).
- [ ] **LIMIT-T025** fix: Stop the configured roots from spending a verification's certificate slots on every path search (owner decision).
  Each path search charges `report_certificates` (4,096, LIMIT-003) with the
  file's certificates and every configured root (`verify_with_policy`,
  `engine/src/trust.rs`), so the 4,096-root store LIMIT-006 loads fails every
  signed file (`a_command_loads_4096_roots_and_refuses_the_4097th`), and a store
  of 100 roots, smaller than an OS store, fails `limit-reports-64.exe` with
  `resource_limit_exceeded`, which verifies with one root
  (`limit-003-64-reports-verify`). Decide how roots are charged, or bound the
  store below the slots; charging them less accepts files refused today.
  Found in LIMIT-T020.
  Waits for LIMIT-T027 (limits redesign), which may drop or change it: with no budget, roots spend no slot.
- [ ] **LIMIT-T008** test: Pin in a case that supplied roots and CRLs filling the retained-byte cap leave every certificate unasked (`retrieval_trust_bytes`), the verifier's result standing. Only the unit test `supplied_evidence_over_the_retained_byte_cap_asks_nothing_and_the_result_stands` pins it; the CLI supplies at most the cap (`the_cli_never_supplies_more_than_the_engine_retains`), so a case needs 32 MiB of supplied evidence, as CRL-T050 does for fetched CRLs. Pin each failure's `message` and `detail` too (`not tried: ...`, CRL-T060).
  Waits for CRL-T141, which decides whether the retained-byte cap stays.
- [ ] **LIMIT-T013** test: Pin how many candidate paths one search offers rssig's check, and what each keeps.
  A candidate rejected as `ExtensionDefect`, `IssuedAfterSigning` or
  `ExpiredAtFraction` keeps a certificate in `SearchFailure::rejections`
  (PATH-T027), and each revocation-checked one every certificate's DER in
  `PathState::outcomes`, uncharged; webpki's signature-check limit is the only
  bound, and no test pins it (found in PR #144 review).
  Waits for LIMIT-T030, which decides what bounds one search.
- [ ] **LIMIT-T010** docs: Say that a supplied store may exceed the retained-byte cap.
  The comment in `Retrieval::request` and the "Combined trust evidence" row of
  `docs/crl-retrieval.md` still say the store holds at most 32 MiB; since
  LIMIT-T004 a library store over it, or over the 64 CRLs of LIMIT-002, is verified as supplied and retrieval adds
  nothing. CRL-039 pins diagnostics but its "Decided by" line states the
  acceptance change: keep that statement in CRL-024 and refer to it. From LIMIT-T004.
  Waits for CRL-T141, which decides whether the retained caps stay.
- [ ] **LIMIT-T017** test: Pin the `crypto_operations` refusal inside a path search's signature checks.
  A search's signature checks are charged to `crypto_operations` (1,024), less than 64 searches' worth of `MAX_SIGNATURE_CHECKS` (100), so a CLI input reaches that refusal before any other counter: `good-rdp-eku-retry-ca.rdp` with its SignerInfo repeated 8 times and 30 decoy CA certificates (the CA's subject and SKI, a bogus signature) ahead of the CMS certificate set fails `resource_limit_exceeded` (`crypto_operations`, used 1024) after 16 searches. No case or test pins it (found in review of LIMIT-T016).
  Waits for LIMIT-T027 (limits redesign), which may drop or change it: the counter goes.

### PATH

- [ ] **PATH-T011** test: Pin how the PATH-013 callback rejection ranks against webpki's errors.
  Detail in [path-t011.md](docs/tasks/path-t011.md).
- [ ] **PATH-T012** fix: Read an x400Address in a certificate's GeneralNames (owner decision: it accepts more).
  `x509-cert` 0.2 has no x400Address [3] choice, so since PATH-013 a path
  certificate whose subjectAltName (or another GeneralNames) holds one fails
  the path, where OpenSSL reads it (`GEN_X400`; found in PR #97).
- [ ] **PATH-T019** fix: Decide whether an embedded certificate webpki cannot parse is blamed when no path is found.
  It replaces `untrusted_root`, and hides PATH-008's `invalid_key_usage`.
  Detail in [path-t019.md](docs/tasks/path-t019.md).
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
- [ ] **PATH-T007** fix: Report the keyCertSign rejection per candidate path. The agent decides and tells (AGENTS.md, "Ask the owner first": diagnostics, requests or a reindex; PR #143).
  `path_error` asks whether any candidate's rejection is `LacksCertSign`
  (once a shared flag), so a later unknown-issuer failure is reported as
  `invalid_key_usage`. This changes PATH-035's rule.
- [ ] **PATH-T068** fix: Decide what a path certificate's authorityKeyIdentifier must say of its issuer.
  PATH-039 requires it present only; OpenSSL also matches it against the
  issuer and takes some self-issued certificates as self-signed, refusing
  chains rssig accepts ([detail](docs/tasks/path-t068.md)). Found in PATH-T032.
  Owner decision (PR #324): a candidate issuer's key identifier is not read
  in choosing it, name alone, as Bouncy Castle (2026-12-16, "1 A", of the
  [options](docs/tasks/limit-t027.md#choosing-an-issuer-path-t068)); PATH-039
  records it. The rest stays the agent's only as checks on a path rssig's
  check has accepted.
- [ ] **PATH-T034** fix: Decide the RFC 5280 certificate rules webpki does not enforce on a signer or intermediate.
  A serial number of zero, a noncritical subjectAltName beside an empty
  subject, a dNSName with an underscore or holding an IP address, and a non-CA leaf asserting
  keyCertSign are all accepted. x509-limbo `rfc5280::serial::zero`,
  `rfc5280::san::noncritical-with-empty-subject`, `rfc5280::san::underscore-dns`,
  `rfc5280::san::ip-in-dns` (an IP address as a dNSName),
  `rfc5280::leaf-ku-keycertsign` ([limbo triage](docs/limbo.md#fail-open)).
  The other way round, refusing a certificate with an issuerUniqueID or
  subjectUniqueID, is PATH-T052. Where: `engine/src/trust/rssig_path/cert.rs`, `Cert::read_with`; `engine/src/trust/rssig_path/names.rs`, `valid_dns`.
- [ ] **PATH-T035** fix: Decide whether a signer that lists anyExtendedKeyUsage beside the required usage is accepted.
  PATH-007 requires the usage listed explicitly and says nothing of anyExtendedKeyUsage beside it; rssig and webpki
  accept. x509-limbo `webpki::eku::ee-anyeku` ([limbo triage](docs/limbo.md#fail-open)). Also pin with a test that a
  signer listing it alone is refused, for an Authenticode format and for RDP.
- [ ] **PATH-T036** fix: Exempt a self-issued certificate from pathLenConstraint and name constraints, and process directoryName constraints.
  Owner decision (PR #375): "Exempt from both (Recommended)" and, for directoryName, "Names, emails, URIs (Recommended)" (2026-12-23); the first
  changes the rules of PATH-004 and PATH-005 (Decided). Emails and URIs are PATH-T074's. Detail in [path-t036.md](docs/tasks/path-t036.md).
- [ ] **PATH-T074** fix: Process rfc822Name and URI name constraints.
  Owner decision (PR #375): "Names, emails, URIs (Recommended)" (2026-12-23). Split from PATH-T036, which takes directoryName.
  Detail in [path-t074.md](docs/tasks/path-t074.md).
- [ ] **PATH-T077** fix: Say, and ask the owner about, what PATH-023 and PATH-039 newly accept other than at a work limit (owner decision).
  By an uncommitted probe, a path they refuse can let a file verify on a second path where it would otherwise have failed; neither entry
  says so. Detail in [path-t077.md](docs/tasks/path-t077.md).
- [ ] **PATH-T037** fix: Decide whether a configured root's extendedKeyUsage restricts the usages its chain accepts (owner decision).
  PATH-011 reads only whether a configured root carries an EKU (for
  PATH-007's rule for a signer without one, PATH-T054), not what it lists, so
  a code signature whose signer lists codeSigning and that chains to a root
  whose EKU lists only serverAuth verifies; Windows' chain engine is
  believed to treat a root's EKU as a restriction (not verified). Observe
  Windows first, then decide. Restricting rejects more, but it changes the
  rule of PATH-011 (Decided, acceptance: a root's EKU is not checked), so it
  is ask-first (AGENTS.md, "Ask the owner first"). x509-limbo `webpki::eku::root-has-eku` is a different question (a TLS
  rule that a root has no EKU at all).
  PATH-T054's answer (PR #290) counts the configured root as part of "the
  entire certificate chain" in Microsoft's rule, which argues for restricting
  but does not decide it.
- [ ] **PATH-T041** fix: Read a certificate whose validity begins before 1970.
  Owner decision (PR #375): "Read the date" (2026-12-23), not the recommended option: the decoder needs a workaround and the JSON
  `not_before` must allow negative numbers. Changes PATH-020 (Observed). Detail in [path-t041.md](docs/tasks/path-t041.md).
- [ ] **PATH-T047** fix: Let a signer written twice verify through the copy its issuer signed (owner decision: it accepts more).
  CMS-004 picks the smaller encoding of a signer the file holds twice, written two ways, and the builder verifies that one over its own bytes (PATH-032), so a file whose issuer signed only the larger copy fails though it holds a copy that verifies. Choosing a copy that verifies accepts more: ask first. Found in PATH-032's review of the signer.
- [ ] **PATH-T050** fix: Read a UniversalString in the names of extensions and in a multi-valued RDN (owner decision).
  PATH-034 reads one in an issuer, a subject and a TSTInfo `tsa` name. One in a directoryName of a subjectAltName, nameConstraints, authorityKeyIdentifier, cRLDistributionPoints or a CRL entry's certificateIssuer, or in an ediPartyName, still does not decode (x509-cert's `GeneralName`), so the extension is malformed (PATH-013) and the certificate or CRL fails as before; OpenSSL reads them. A UniversalString in an RDN of several attributes is left as it is as well (`der` sorts the attributes, and the placeholder tag could reorder them; `a_universal_string_in_a_multi_valued_rdn_is_left_for_x509_cert_to_refuse`). Reading them accepts more: ask first. Guarded by `an_extension_name_with_a_universal_string_does_not_decode`. Found in PATH-T006.
- [ ] **PATH-T075** test: Read the roots of a macOS store for extensions that do not decode.
  A path that ends at such a root fails (PATH-013, PATH-T016). Of Ubuntu 24.04's `ca-certificates.crt` and Microsoft's code signing
  and timestamping lists (`codesignctl.pem`, `timestampctl.pem` in Ubuntu's `dotnet-sdk-8.0`), 449 roots in all, none has one, each read
  alone through `TrustStore::add_roots` for `undecodable_extension` (2026-12-23). No macOS list was reachable.
- [ ] **PATH-T076** fix: Let a source complete a path beside a revoked one to a root whose reported extension does not decode (owner decision: it accepts more).
  With `--fetch-crls`, when the first path ends at a root whose basicConstraints, keyUsage or extKeyUsage does not decode, the check before
  the first request ends the run (PATH-013), though the same file verifies when the other path's CRL is supplied and the first path is revoked or lacks one (CRL-017). For the other
  five extensions the search goes on. Going on for all eight (`passes_over` in `engine/src/trust.rs`) accepts more: ask first. Pinned by
  `path-013-bad-fetch-beside-a-revoked-path-to-a-root-with-malformed-bc`. Found in PATH-T016.
- [ ] **PATH-T070** docs: Reindex the PATH index so Decided PATH-033, PATH-034, PATH-037 and PATH-040 come before Observed entries of their tiers.
  The index's Order puts Decided entries before Observed ones within a tier, but PATH-040 (Decided,
  tier 1, PR #319) took the next free number after Observed PATH-014 to PATH-038, and Decided
  PATH-033, PATH-034 and PATH-037 sit after Observed entries in tier 3. A reindex PR renumbers them,
  their cases, fixtures and tests; a reindex is the agent's call, decided and reported (AGENTS.md,
  "Ask the owner first"). Found in PR #319's review (round 4).
- [ ] **PATH-T072** docs: Record that a certificate or CRL whose RDN repeats an attribute is refused.
  `der` refuses it (`SetDuplicate`); OpenSSL 3a3f1356 pushes every member (`crypto/asn1/tasn_dec.c:662-692`) and Bouncy Castle e03fee0b keeps them (`ASN1InputStream.java:215-216`, `DLSet.java:70-96`).
  TSA-006 records this for a `tsa` name, PATH-037's departures do not. Reading one would accept more: ask first. Guarded by `what_is_put_in_order_decodes_as_what_was_written`. Found in LIMIT-T051.
- [ ] **PATH-T069** fix: Decide whether a directoryName in an extension whose BMPString or UTF8String is no Unicode text fails its certificate or CRL.
  PATH-040 refuses such a value in a certificate's or CRL's issuer or subject and in a TSTInfo `tsa` name;
  in a directoryName of an authorityKeyIdentifier, subjectAltName, nameConstraints, cRLDistributionPoints,
  issuingDistributionPoint or a CRL entry's certificateIssuer it still decodes and compares by its bytes
  only. OpenSSL decodes extensions apart from the certificate and may mark it invalid instead of refusing it
  (`crypto/x509/v3_purp.c`, not yet read for this); find what OpenSSL and Bouncy Castle do there.
  Refusing rejects more. A fix that changes the rule of a Decided entry that pins acceptance is asked
  first. Among them, PATH-040 and CRL-041 compare such a name by its bytes, PATH-013 fails a certificate
  whose extension does not decode, CRL-013 never reads a CRL whose issuingDistributionPoint is malformed
  (such a name beside one x509-cert does not decode makes it so), CRL-044 uses a CRL that verifies
  whatever its authorityKeyIdentifier names by issuer and serial, and CRL-005 counts a listing in a CRL whose authorityKeyIdentifier is malformed beside a usable CRL. A fix
  that changes no such rule is the agent's call. Found in PATH-T057.
- [ ] **PATH-T059** fix: Charge the path builder's name preparation to the budget.
  The search decodes each distinct name once (`Names::class`, PATH-037) and charges nothing,
  where `rdp::usage_steers_the_path` charges `decoded_bytes` for the same work. Linear, so a
  budget gap rather than amplification. Found in PR #277's post-merge review.
  Waits for LIMIT-T027 (limits redesign), which may drop or change it: with no budget there is nothing to charge.
- [ ] **PATH-T052** fix: Read a certificate or configured root that carries issuerUniqueID or subjectUniqueID, and ignore the field.
  Owner decision (PR #375): "Read and ignore (Recommended)" (2026-12-23). Changes PATH-017 and TRUST-003 (both Observed). NIST PKITS 4.3.6.
  Detail in [path-t052.md](docs/tasks/path-t052.md).

### TIME

- [ ] **TIME-T016** fix: Decide whether a listing TIME-015 or TIME-017 discounts must be dated after genTime plus the token's accuracy (owner decision).
  Both compare the revocationDate with genTime alone; the TSTInfo accuracy
  (RFC 3161 section 2.4.2) is parsed and dropped, so a token with genTime T
  and accuracy one hour is kept valid beside a superseded listing at T+1,
  though it may have been made after the revocation. Requiring a date after
  T plus the accuracy rejects more and changes TIME-015's Decided rule, so
  it is ask-first. Found by PR #295's review round 6.

- [ ] **TIME-T010** test: Pin the fractional-expiry orderings TIME-014 leaves open.
  Since TIME-T005 the comparison runs inside path building, so three results
  may differ from before and no fixture reaches them: an RDP signer with two
  accepted usages where the other usage fails differently
  (`choose_usage_failure`), a path also rejected for `ambiguous_issuer_keys`
  after selection, and another path that only lacks a CRL (CRL-027). Also
  unpinned: a revocation on another path that fails a path check of its own
  is reported over the expiry, and a webpki search limit reached after a
  fractional rejection is reported instead of it, and a CA issued after the
  lifetime signing time tried before the fractional-expiry path is reported
  over it (`path_error` returns for TIME-009 first; TIME-014 says "another
  candidate's validity failure"; found in the review of PR #268). Add fixtures
  and cases; restore the earlier result where it is the better diagnostic.

### TSA

- [ ] **TSA-T014** fix: Reject an RFC 3161 token whose signed signingCertificate or signingCertificateV2 is missing or does not name its signer first.
  Owner decision (PR #375): "Require and match (Recommended)" (2026-12-23); it changes CMS-011 (Decided).
  Detail in [tsa-t014.md](docs/tasks/tsa-t014.md).
- [ ] **TSA-T015** docs: Correct the count of signed files under `tools/wv2winrt/` in docs/tsa.md.
  TSA-003's count of signed files is stale: count again and give the command. Detail in [tsa-t015.md](docs/tasks/tsa-t015.md).

### CRL

- [ ] **CRL-T002** feat: Report CRL evidence actually used. Distinguish supplied artifacts from CRLs authenticated and used for each selected chain. Detail in [crl-t002.md](docs/tasks/crl-t002.md).
  Waits for LIMIT-T043: the redesigned result gives the CRL a path used its place ([limit-t043.md](docs/tasks/limit-t043.md#order-of-work)).
- [ ] **CRL-T142** feat: Give a caller of the CLI the CRLs `--fetch-crls` retrieved.
  An accepted file's result holds them as PEM under `--include crls` (CLI-T021). Left: a rejected file's result names a CRL without
  its bytes ([limit-t043.md](docs/tasks/limit-t043.md#--include)), and which CRLs an accepted result should hold, as none fits beside
  more than about 6 MiB of them and each file's holds them all ([host-limits.md](docs/host-limits.md)): only the retrieved, or those a path used (CRL-T002). Waits for LIMIT-T043.
- [ ] **CRL-T141** fix: Take CRL retrieval's limits from OpenSSL and Bouncy Castle (owner decision).
  OpenSSL fetches a CRL of at most 32 MiB over at most 50 redirections, and
  Bouncy Castle waits 15 s; neither caps the CRLs or the bytes a store holds,
  which LIMIT-002 (Decided) and CRL-039 do. Decide which of the engine's and
  `HttpCrlSource`'s limits stay and with which figures
  ([limit-t027.md](docs/tasks/limit-t027.md#crl-retrieval-limit-002-crl-039-crl-045-crl-046)).
  LIMIT-T006 and LIMIT-T008 pin today's, and LIMIT-T010 documents it.
  Check also whether a rule that rejects a signature early spares a retrieval allowance ([limit-t027.md](docs/tasks/limit-t027.md#the-command-line-limit-t033-and-retrieval-crl-t141)).
  Waits for LIMIT-T027.
- [ ] **CRL-T006** fix: Decide unsupported-but-applicable CRL handling. Partly decided in PR #60: the best CRL decides, as in OpenSSL and Bouncy Castle, so a stale, delta, indirect, unsupported or out-of-scope CRL is set aside when another CRL of the issuer is usable and authoritative (full-plus-delta and old-beside-current deployments verify). Detail in [crl-t006.md](docs/tasks/crl-t006.md).
  Owner decision (2026-12-01, delegated to the references where OpenSSL and Bouncy Castle agree; PR #143), carried out by CRL-T076 and CRL-T077:
  a `removeFromCRL` entry in a delta CRL, and an indirect CRL entry whose certificateIssuer names another CA,
  do not revoke beside a full CRL (CRL-T076); a CRL whose signature algorithm is unsupported and whose
  authorityKeyIdentifier names another key is set aside like a failing CRL naming another key (CRL-T077).
  Both accept more than today. Still the owner's (the references disagree or have no equivalent): delta-CRL
  support itself, an indirect CRL as the only CRL, and reporting set-aside CRLs (CRL-T002).
  Owner decision (PR #143, 2026-12-01, in the Claude conversation): add delta-CRL support (CRL-T079); an indirect CRL that is the only CRL stays unusable; reporting set-aside CRLs is CRL-T002.
- [ ] **CRL-T007** test: Finish CRL rejection reason coverage. Deliberately skipped in PR #46. Detail in [crl-t007.md](docs/tasks/crl-t007.md).
- [ ] **CRL-T013** feat: Identify a CRL's issuer by issuer and serial outside verification (owner decision).
  Retrieval and CRL-008 read only key identifiers. Detail in
  [crl-t013.md](docs/tasks/crl-t013.md).
- [ ] **CRL-T014** feat: Bound CRL retrieval across a batch. The CLI's fetch
  limits are per file (up to 16 requests, 32 MiB and 30 s each), so a batch
  is bounded only by its file count. Consider an optional batch-wide cap.
- [ ] **CRL-T016** fix: Classify over-allowance CRL bodies consistently. With
  `fetch_each`, a request's first over-allowance body is the engine's
  `resource_limit_exceeded` and later ones the source's `crl_fetch_failed`;
  the allowance counts accepted bodies only.
- [ ] **CRL-T017** fix: Record the points of a URL-less retrieval failure. A
  URL-less failure beside an answer by certificate is recorded without the
  points it concerned.
- [ ] **CRL-T020** fix: Decide which certificates `unknown_status` names. The agent decides and tells (AGENTS.md, "Ask the owner first": diagnostics, requests or a reindex; PR #143). When no
  completable path has a gap, it falls back to every path and names
  certificates on stuck paths too (forged or no-cRLSign CRL), so
  `--fetch-crls` asks about them in vain. Pinned on purpose by
  `a_revocation_then_a_missing_crl_then_the_most_specific_failure_decides`;
  covers the expired and replaceable lists too. Whatever
  is decided, make the stuck-path exclusion part of `unknown_status` (today
  its callers, `completable_first` and `revocation_failure`, must do it).
  Since CRL-T071 (PR #135) any configured root without cRLSign reaches it.
- [ ] **CRL-T024** feat: Log listings that a newer CRL cleared. Only an accepted
  path's ignored listings reach the logger.
- [ ] **CRL-T032** fix: Re-ask retrieval about a certificate an earlier answer did not cover.
  A certificate whose points, issuer, key and role were already asked about
  stayed `revocation_unknown` even when that answer added no CRL covering it.
  CRL-T041 removed that skip (every such certificate is asked); what remains is
  a paired fixture case pinning it. From CRL-T005.
- [ ] **CRL-T033** refactor: Cache trust inputs and charge the remaining CRL work.
  Results unchanged except where noted. LIMIT-T029 did its first part, each
  root and CRL read once for a verification; the rest is in
  [crl-t033.md](docs/tasks/crl-t033.md).
- [ ] **CRL-T034** fix: Decide whether an answer by certificate matches its issuer by the compared name.
  A fetched CRL counts as an answer by certificate only by exact issuer bytes.
  Retrieval keeps no asked issuers since CRL-T041, so the asking side is gone.
  Detail in [crl-t034.md](docs/tasks/crl-t034.md).
- [ ] **CRL-T053** refactor: Give the spent-allowance rule an entry that asks its question. The agent decides and tells (AGENTS.md, "Ask the owner first": diagnostics, requests or a reindex; PR #143).
  A reindex. CRL-046's title asks how an over-cap body
  is reported, but it also decides that points left once accepted bodies spend
  a request's allowance are not tried, which the two
  `crl-046-a-spent-byte-allowance-` and `-a-byte-short-` cases pin. From CRL-T037.
- [ ] **CRL-T056** docs: Decide whether CRL-037's refusals need an acceptance entry.
  CRL-037 pins diagnostics, but a URL it refuses can turn a verified result
  into `revocation_unknown` (its Note, split-horizon names); check the index
  and reindex if the refusal is an acceptance pin. The `crl-037-fetch-*`
  cases (CRL-T055) pin that result and a verified one under CRL-037.
  From CRL-T018.
- [ ] **CRL-T059** test: Let a scripted answer name a URL outside the request, and pin CRL-055's handling of one in `tests/cases.json` with a named test. The runner fails a scripted `url` that is not a listed point (`specification_an_answer_with_a_problem_is_never_sent`), so only unit tests in `engine/src/retrieval.rs` pin it; a case needs an explicit marker that the URL is foreign on purpose.
- [ ] **CRL-T062** fix: Record the held failure naming no URL when the work budget ends a request.
  `Retrieval::request` holds a response's first URL-less failure until its
  bodies are loaded; when a body's charge exhausts the LIMIT-T002 budget, the
  `?` on `load_all` returns before it is recorded, so the report loses it.
  Record it as it is first, as the held refused body is (found in PR #121 review).
- [ ] **CRL-T064** test: Let a scripted body report a redirect target, and pin CRL-055's handling of one in `tests/cases.json` with a named test. A scripted body has no `final_url`, so only Rust tests (`a_body_naming_no_url_is_recorded_without_its_redirect_target` in `engine/src/retrieval.rs`, `crl_fetch_by_certificate_a_body_is_recorded_without_its_redirect_target` in `tests/cli/crl_fetch.rs`) pin that a body naming no `url` is recorded without one (from CRL-T058).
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
- [ ] **CRL-T069** fix: Rank an unusable partition for another point below the certificate's own CRL failure.
  Such a partition (one with a feature webpki rejects, so its scope is not
  trusted) is reported as a replaceable `invalid_crl`, which outranks the
  certificate's own expired CRL, so the error describes a CRL that does not
  cover the certificate (found in the review of PR #130).
- [ ] **CRL-T070** fix: Ask a source about every failing signature's certificates under `--signatures any` (owner
  decision). Retrieval reads the file's error, which under `any` is the primary's (POLICY-003), so a nested signature
  that fails only for want of a CRL is not asked about when the primary fails for another reason (a SHA-1 primary beside
  a SHA-256 nested signature, say); the file fails where a fetched CRL could let it verify. Read `signature_outcomes`
  instead (from POLICY-T001). Only matters if `any` comes to ask while a signature fails, which the owner declined in PR
  #143 (POLICY-T005, CRL-011).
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
  before 1.0, AGENTS.md, "Ask the owner first"; found in PR #141 review).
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
- [ ] **CRL-T096** docs: Compare CRL-056's reading rules with OpenSSL and Bouncy Castle.
  Except for a point relative to the issuer and a role-only partition, CRL-056 cites only webpki 0.103.16, which rssig's
  reader matches, and RFC 5280. Cite, rule by rule, what OpenSSL and Bouncy Castle do at the commits in
  docs/decisions.md, and open a task for each rule where they reject or admit otherwise (found in PR #174 review).
- [ ] **CRL-T153** fix: Decide whether a role-only partition decides alone (owner decision).
  OpenSSL and Bouncy Castle use a CRL scoped by onlyContainsUserCerts or onlyContainsCACerts alone for a certificate of
  that role; rssig's reader refuses it as webpki does (CRL-056, "Sources"). Using it accepts more: ask first.
- [ ] **CRL-T154** docs: State the CRL rules that cases pin and no entry states.
  When a CRL with a nextUpdate is current, its boundaries included (`crl-012-next-update-exact` and three beside it),
  and that a named partition excluding the certificate's role leaves it unknown (`crl-013-dp-ca-scope-excludes-signer`).
- [ ] **CRL-T146** refactor: Classify the built-in CRL source's failures by typed values, not by what `details` holds.
  `HttpCrlSource` (`src/crl.rs`) reads `source_spent` and `io_error`, which it writes itself, and `resource`, `limit`, `used` and `requested`,
  which the engine's public `retrieval::limit` writes, back out of `details` to choose an error's kind and what it keeps. No output changes.
  The readers are `cacheable`, `seen_size`, `source_error_kind`, `crls`, `answer` and `classify`.
- [ ] **CRL-T085** feat: Report a certificate released by removeFromCRL in the revocation report.
  A certificate the only usable CRL lists only with reasonCode removeFromCRL verifies (CRL-016) with revocation status
  `good`; the release is visible only in a warn log line and in the CRL entry's raw extension bytes. Add a typed field
  (spec case and serialized-field assertions first). Found in the review of PR #150.
- [ ] **CRL-T087** fix: Decide whether the built-in source reads HTTP/1.1 interim, chunked and kept-open responses (owner decision).
  Since CRL-T086 it asks in HTTP/1.1 but still refuses a 1xx head, a chunked 200 or redirect, and waits for EOF after
  `Content-Length`; each accepts more. Detail in [crl-t087.md](docs/tasks/crl-t087.md).
- [ ] **CRL-T088** fix: Try each checked address of a CRL host until one connects (owner decision).
  `HttpCrlSource::resolve` returns only the first address of the answer, so on a host without IPv6 a name whose answer
  lists an IPv6 address first fails to connect and the file ends `revocation_unknown`, with the other addresses never
  tried. Trying them within the deadline accepts more: ask first. Found in the review of PR #154.
- [ ] **CRL-T089** test: Fuzz the built-in source's HTTP response parser.
  No fuzz target feeds response bytes to `receive` and `headers` in `src/crl.rs` (`verify_retrieval` uses scripted
  sources), though they read a remote server's bytes; the fuzz crate needs a way to reach them. Found in the review of
  PR #154.
- [ ] **CRL-T121** fix: Leave an issuer's status unknown when HttpCrlSource refuses a body over the per-body cap.
  `HttpCrlSource` stops reading a body at 8 MiB (`MAX_CRL_BYTES`) or the request's room and returns a
  `crl_response_bytes` failure with no bytes, so the engine reads no envelope and the body is no evidence (CRL-062
  covers only bodies the engine was given, or a source passed to `note_unread_body`). A custom source handing the same body over gets `revocation_unknown`: one
  input, two verdicts by source. The URL is the certificate's own distribution point, so the body plausibly is its
  issuer's CRL. Pass on a bounded prefix flagged as over the cap (the envelope's issuer is near the start), or mark the
  issuer from the URL. Rejects more: CAs whose CRLs exceed 8 MiB become unknown where another current CRL of the issuer
  would decide. Raised by the orchestrator on 2026-12-10; the owner has not ruled on it. After 0.3.0. CRL-T118 added
  `CrlResponse::note_unread_body`, but it reads a whole envelope: a prefix of a CRL has no complete outer SEQUENCE and
  leaves no marker (it is still charged), so a prefix needs a reader of a truncated envelope first.
- [ ] **CRL-T124** fix: Decide whose issuer a marker a source notes may name (owner decision).
  `fetch_each` and `CrlResponse::note_unread_body` read a body against the issuer of the `CrlRequest` the source passes,
  and `settle_unread` keeps the markers whatever issuer they name (the engine compares nothing with the issuer it asked
  about). A delegating source that passes another request marks another issuer, so a certificate of that issuer can
  become unknown. That rejects more, but only because of the source's mistake; dropping markers not of the asked issuer
  would accept more than today for such a source, so it is the owner's call. Found in the review of
  PR #256 (CRL-T118).
- [ ] **CRL-T125** fix: Reconcile CRL-027 with a higher-ranked failure on another path that hides a revocation.
  Decided CRL-027 says a revocation is reported over another path's failure, with a lifetime-signing validity failure
  (TIME-011) the one exception. But `path_error` replaces the kept failure with the revocation only when the builder
  kept a revocation or unknown status (PATH-025), or beside a path that failed only the fractional comparison
  (TIME-014), so any other failure ranked above 270 wins: `crl-path-cross-expired-first.exe` with both roots,
  `crl-path-root-revoked-issuer.crl`, `path-issuer.crl` and `path-other-root.crl` reports `certificate_expired` though
  the issuer path is revoked. No case pins it. Narrow CRL-027's statement to the ranking (with that case), or report the
  revocation as it says; a diagnostics change of a Decided entry, so the agent decides (AGENTS.md, "Ask the owner first"). Found in the review of PR #268 (PATH-T009).
- [ ] **CRL-T119** fix: Record the held failure of a response when the work budget ends the load of its bodies.
  `Retrieval::request` holds a failure naming no URL (`whole_request`) and a refused body naming none (`loaded.refused`)
  until the response is settled. When `load_all` ends the run on the work budget it records `loaded.refused` but drops
  `whole_request`, where the new `settle_unread` error branch records both, so the report of a run the budget ends
  differs by where it ended. Diagnostics only, no verdict. Found in the review of PR #254 (CRL-T116).
- [ ] **CRL-T120** feat: Let a source combine two `fetch_each` responses without losing what they read.
  `fetch_each` keeps what it read of the later over-cap bodies of a request in a `pub(crate)` field of the response it
  returns (CRL-062), and `CrlResponse` has no public way to merge. A source that builds its response from the bodies and
  failures of two (a primary and a fallback) leaves the claims behind, and a revoking CRL that was a later over-cap
  body of either is no evidence again (CRL-T116's gap, for that source). A public merge, with a test that the claims
  and the bytes read survive it, closes it; the `fetch_each` documentation says today to return or edit the response.
  Found in the review of PR #254 (CRL-T116).
- [ ] **CRL-T122** fix: Read the envelope of a CRL whose issuer Name holds a constructed string.
  CRL-061's envelope reader claims each issuer Name as the body wrote it and with its lengths in DER's minimal form
  (CRL-T113), so a Name whose string value is a BER constructed string (a UTF8String of OCTET STRING segments, with a
  definite or an indefinite length) does not decode and compares byte for byte, and a revoking CRL written so is still
  skipped when it is fetched beside another current CRL of its issuer. OpenSSL reads such a value
  (`asn1_d2i_ex_primitive`, crypto/asn1/tasn_dec.c at 3a3f1356, :808-830, `asn1_collect`), so a verifier may read the CRL
  rssig refuses; joining the segments of a constructed string for this one purpose closes it. That rejects more. Found
  in CRL-T113.
- [ ] **CRL-T123** fix: Check whether CRL-061's unknown status can send a certificate that was never asked about to a source.
  A marker makes the status of a certificate of the issuer unknown, so it is listed in `certificates_without_crl`
  (`retrieval.rs`) and may be asked in the next round, where CRL-061 says nothing is asked again (CRL-033). Found by
  reading the code in the review of PR #250 (CRL-T113), not probed: if a certificate good by a supplied CRL is asked
  and the source's answer loads a CRL that covers another certificate, that one is accepted where it was rejected
  before. Probe it with a case; then fix the entry's claim, or decide with the owner whether the candidate-path
  approval covers it.
- [ ] **CRL-T110** fix: Ask a source once about a certificate that two paths verify with one signature over both of its encodings.
  Retrieval's `asked` set and the lists' dedup key a certificate by the SHA-256 of the bytes it was given in (CRL-T109). Since PATH-032 copies of one certificate that re-encode alike carry one signature, and each copy is verified over its own bytes, so a copy is reached by a source only if that signature verifies over its bytes. One signature can verify over both encodings: an ECDSA issuer key can be chosen so that one (r, s) verifies over two given messages, or two issuer keys of one name can each verify it (the builder matches an issuer by name, `Search::extend`). Put one copy in each of two paths of one file (nested, or `--signatures any`) and the source is asked twice about one certificate, where CRL-033 asks once per certificate. It needs an issuer certified by a configured root. Key `asked` by the decoded certificate and pin it with a fixture (the single-key construction will do). Without such a key at most one of the copies verifies, as `a_certificate_signature_is_verified_over_the_bytes_the_file_holds` and `an_intermediate_held_twice_is_one_candidate_the_first_copy` pin. Found in PATH-032's review.
- [ ] **CRL-T137** fix: Decide whether a CRL with absent or empty crlExtensions, a v1 CRL included, is usable (owner decision).
  The reader rejects them, as webpki does: `malformed_extensions` if absent,
  `unsupported_or_malformed` (`trailing_data`) if empty, a v1 CRL as
  `unsupported_or_malformed` (`bad_der`) or `crl_version`. OpenSSL and Bouncy
  Castle decode the version and crlExtensions as optional.
  CRL-063 covers a CRL with other extensions only (PR #305 review).
- [ ] **CRL-T150** feat: Ask a CRL source for the CRLs that a CRL signer's own path lacks (owner decision). A CRL that
  another certified key of the issuer signed (CRL-T092) counts only when that key's certificate has a status on a path
  of its own. With `--fetch-crls` rssig asks for the CRLs of the accepted path's certificates only, so where the store
  lacks one that path needs, the status stays `revocation_unknown`. Count its requests in CRL-039's limits.
- [ ] **CRL-T152** feat: Report what the status of a CRL signer relied on.
  `decided_without_next_update` names nothing for the certificates of a CRL signer's own path (CRL-T092),
  where a CRL without nextUpdate may have decided, and what is logged of the accepted path (a listing that did not count or was
  released) is not logged of that one. CRL-002 names the chain only; no verdict depends on it (PR #395 review).
- [ ] **CRL-T151** test: Hold two guards of the CRLs of another key that no test does.
  Found in round 11 of PR #395; the code is right, and each break passes today. (1) `CertificateScope::known_apart` reading
  `*only_ca_certs || *only_user_certs`, the certificate's role left out: another key's CRL then clears a signer that a users-only partition
  of the issuer's own lists under a name only OpenSSL finds equal. Add to `a_listing_of_the_issuers_own_that_does_not_count_is_not_cleared_by_another_key`
  that partition with onlyContainsUserCerts. (2) `confirm_discount` of the test-only cross-check without `own(crl) && !own(chosen)`:
  add to `a_discount_in_a_crl_of_another_key_is_proved_alike` an older revoking CRL of the issuer's own beside another key's.
- [ ] **CRL-T149** test: Predict what webpki says of a respelled issuer when its anchor has the name of a lower certificate's issuer.
  Found in the review of PR #395, on main too; test builds only. Where a
  certificate's issuer is spelled otherwise than the subject above it, the
  revocation cross-check (`IssuerNameSpelling`) predicts `UnknownIssuer`. When
  that subject is byte for byte the issuer of a certificate lower on the path,
  under another key, webpki tries it there and says
  `InvalidSignatureForPublicKey`, and the check panics. Smallest input: root `X`
  (key 1), CA `X` (key 2) issued by `x` and signed by key 1, signer issued by
  `X` (key 2), a clean CRL of each key. Predict each outcome exactly, and
  correct the variant's comment and `docs/testing.md`.

- [ ] **CRL-T145** fix: Keep using a CRL whose authorityKeyIdentifier has a field the decoder drops, and pin it.
  Owner decision (PR #402): "Keep using it (Recommended)" (2026-12-24). Record it in CRL-005 (Decided), pin which forms are used and
  which are refused, and complete CRL-067's `tasn_dec.c` citation. Detail in [crl-t145.md](docs/tasks/crl-t145.md).
- [ ] **CRL-T147** fix: Fail closed where OpenSSL finds a name of a CRL equal and rssig keeps it apart.
  Owner decision (PR #429): fail closed in all four ways; the fourth is a revoking full CRL whose issuer name only OpenSSL finds
  equal to the certificate's, which rssig skips beside a clean CRL and OpenSSL can revoke by. Changes CRL-010 and CRL-041 (Decided)
  that far and no further: nothing rssig rejects today is accepted. Detail in [crl-t147.md](docs/tasks/crl-t147.md).
- [ ] **CRL-T133** fix: Reverify the certificates a fetched partition named after their issuer covers (owner decision).
  Since CRL-T126 such a partition decides for every certificate of its issuer
  that no point matches, but retrieval reverifies only after a full CRL
  (`crl_issuers`), so it still asks the source about the issuer's other
  certificates. Not asking may accept more where the source would have
  answered a second certificate with a newer CRL: settled before any code
  (the take-task skill, section 3). Found in the CRL-T126 review.
- [ ] **CRL-T076** fix: Let neither a delta CRL's removeFromCRL entry nor an indirect entry naming another CA revoke beside a full CRL.
  Owner decision (2026-12-01, delegated: OpenSSL 3a3f1356 `x509_vfy.c:1511`, `:1817`, `:1821`, `x_crl.c:495-517`, `:553`
  and bc-java e03fee0b `PKIXCRLStoreSelector.java:214`, `RFC3280CertPathUtilities.java:1706-1708`,
  `CertPathValidatorUtilities.java:803-810` agree). Accepts more: a certificate the full CRL leaves good verifies. From CRL-T006.
- [ ] **CRL-T077** fix: Set aside a CRL with an unsupported signature algorithm whose authorityKeyIdentifier names another key.
  Owner decision (2026-12-01, delegated: OpenSSL 3a3f1356 `x509_vfy.c:1847`, `:2319-2320` and bc-java e03fee0b
  `RFC3280CertPathUtilities.java:577-583`, `:1716-1718` agree): treat it like a failing CRL naming another key, so another
  CRL or a source can decide. Accepts more. From CRL-T006.
- [ ] **CRL-T079** feat: Add delta-CRL support following RFC 5280 section 6.3.3.
  Owner decision (PR #143, 2026-12-01, in the Claude conversation). Today a delta CRL is set aside beside a full CRL and unusable alone (CRL-T006, PR #60). Decide the
  preconditions (OpenSSL requires freshestCRL and a matching base CRL number; Bouncy Castle does not) in the entry,
  including a delta over a base without cRLNumber, which CRL-063 admits as a full CRL.

### POLICY

- [ ] **POLICY-T004** fix: Give an MSIX/AppX signature whose digest algorithm differs from the block map's a code
  `--signatures any` can set aside (owner decision). It is `invalid_appx` today (an untyped check in `appx::block_map`),
  a container code, so under `any` it fails the file although it is that signature's own defect and another signature
  may verify. A new code moves the `all` result too (found in the review of PR #134).
- [ ] **POLICY-T008** fix: Report the bundle's signature policy and outcomes on a bundle-binding `appx_publisher_mismatch`.
  The error is raised after the bundle's walk ended, so it carries neither,
  and POLICY-004 does not place it; under `any` a consumer cannot see which
  bundle signatures verified (found in the review of PR #146).

### ALG

- [ ] **ALG-T001** test: Complete cryptographic algorithm invariant coverage. Inventory
  existing SHA-384/512 and P-384 cases before adding missing key/digest/signature
  combinations. Cover malformed RSA/ECDSA encodings, weak and excessive key
  sizes (the RSA maximum is ALG-T012's), incompatible OIDs/parameters, and certificate/CRL algorithm mismatches.
  Keep SHA-1 content opt-in separate from unsupported SHA-1 chains; weak RSA must
  remain rejected even with `--allow-sha1`. The paths the `ALG-` entries state but no case
  pins are in [docs/tasks/alg-t001.md](docs/tasks/alg-t001.md).
- [ ] **ALG-T012** fix: Decide the RSA modulus and public exponent limits rssig applies, and pin them (owner decision).
  The `rsa` crate rejects a modulus over 4096 bits and an exponent outside 3 to 2^33 - 1,
  where OpenSSL and Bouncy Castle read more; no entry decides these and no case pins them.
  Detail in [alg-t012.md](docs/tasks/alg-t012.md).
- [ ] **ALG-T015** docs: Reindex the ALG index so Decided ALG-006 and ALG-008 come before Observed ALG-004, ALG-005 and ALG-007.
  The index's Order puts Decided entries before Observed ones within a tier,
  but in tier 2 ALG-006 (Decided, PR #285) and ALG-008 (Decided, PR #310) each took
  the next free number after Observed entries. A reindex PR renumbers them, their
  cases, fixtures and tests; a reindex is the agent's call, decided and reported
  (AGENTS.md, "Ask the owner first").
- [ ] **ALG-T005** test: Pin that a signer whose key is DSA or P-192 fails its signature.
  The limbo triage judges `webpki::forbidden-dsa-leaf` and
  `webpki::forbidden-p192-leaf` not applicable because rssig verifies a
  signature only with RSA, P-256 or P-384; no case pins that for a signer's own
  key ([limbo triage](docs/limbo.md#fail-open)). Its outcome is `unsupported_algorithm`
  for an unlisted identifier and `invalid_signature` for a listed one over a key of
  another type (ALG-005).

### CMS

- [ ] **CMS-T012** docs: Correct the PE-, POLICY-, CMS- and LIMIT- entries' sources and departures the decision audit found.
  Sixteen findings, six finished on their own (F2 done as CMS-018 in
  PR #291, CMS-T009; F1 done as CMS-010's version rule in PR #292, CMS-T010;
  F3 done as PE-008 in PR #294, PE-T005, which also corrected POLICY-002's
  and PE-004's Sources; F4 done as CMS-019 in PR #302, CMS-T011; F7 done in CMS-008 in
  PR #389, CMS-T017; F14 done in CMS-009 in PR #435, CMS-T022). The rest:
  wrong "Decided by" labels, references described wrongly (LIMIT-001's
  bounds), unrecorded departures (CMS-003, the SpcSpOpusInfo profile) and drifted citations. No verdict
  changes. F5 and F6 now belong to CMS-T013, and F8 to
  CMS-T015: F8 stays here if CMS-T015 has not merged first.
  Detail in [cms-t012.md](docs/tasks/cms-t012.md).
- [ ] **CMS-T013** fix: Reject a misplaced or repeated ESS or cmsAlgorithmProtect attribute, and one that names other algorithms.
  Owner decision (PR #375): "Also repeats and algorithms" (2026-12-23), not the recommended option: it needs new parsing. Changes
  CMS-011 and CMS-009 (both Decided) and CMS-019 (Observed). Detail in [cms-t013.md](docs/tasks/cms-t013.md).
- [ ] **CMS-T015** fix: Match a signer's issuer name as OpenSSL compares names.
  Owner decision (PR #375): "Match like OpenSSL (Recommended)" (2026-12-23); it changes CMS-003 and CMS-004 (both Decided).
  Detail in [cms-t015.md](docs/tasks/cms-t015.md).
- [ ] **CMS-T016** fix: Give the right octet in the message for a certificate that does not decode.
  A PE of 218,552 octets reports `at DER byte 432069`, past its end: the position `der` 0.7 gives from inside nested readers is not the octet's
  (it reports 6 for a bad tag at octet 11, 23, 35 and 71 alike). The message's text alone is wrong, no code or verdict. Found in LIMIT-T051.
- [ ] **CMS-T018** fix: Refuse an embedded certificate with a stray field after its subjectPublicKeyInfo.
  x509-cert skips a `[0]` there, or a second `[1]` (PATH-T071), and OpenSSL's
  template does not read such a certificate. rssig's path builder refuses it
  on a path; integrity-only verification accepts one that no signature uses
  (run in LIMIT-T056); whether it accepts a signer's is to be measured.
- [ ] **CMS-T019** test: Pin what a nested-signature or timestamp attribute among a timestamp signer's unsigned attributes does.
  rssig reads neither among the unsigned attributes of an RFC 3161 token's signer or a legacy countersignature, and no
  case or entry pins that (CMS-020 covers the signed set). Honouring one there is ask-first. Found in CMS-T014.
- [ ] **CMS-T020** test: Pin that a misplaced attribute of a token's signer is judged before the TSA's certificate path.
  `a_misplaced_attribute_sets_a_signature_aside_before_its_budgeted_work` still passes with the check (CMS-019) moved after that
  path: it takes the smallest crypto budget the file passes, which then holds the path's work too. Compare that budget with one
  of a file that builds no path, as `a_forbidden_signing_time_sets_a_signature_aside_before_its_paths` does. Found in TSA-T012.
- [ ] **CMS-T021** test: Pin that a PowerShell, MSIX/AppX or MSI signature of another content type is rejected.
  Each reader in `engine/src/cms.rs` (`script_digest`, `appx_digest`,
  `package_digest`) asks for an SpcIndirectDataContent by its type, and no engine, CLI or spec test fails with
  that check removed. The CAB one has `a_cab_signature_of_another_content_type_is_rejected`
  (`engine/src/cab.rs`), and the PE one a case. Found in CAB-T001.
- [ ] **CMS-T023** docs: Say in CMS-005 which code a missing messageDigest has.
  The entry says `content_digest_mismatch` for every failure; a missing one is `invalid_signature`
  (`signed_attributes_without_content_type_or_message_digest_are_refused`). A second value too is to be checked. Found in CMS-T022.

### APPX

## P1 — Clean parse/verify interfaces

### LIB

## P1 — Tests, portable specification, and engineering checks

### TEST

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
- [ ] **TEST-T016** test: Share the RFC 3161/PKCS#9 token builders across test modules.
  Share them across `engine/src/tests.rs` and `engine/src/tests/`
  `timestamp_structure.rs`, `validation_time.rs`, `rdp_fixtures.rs` and
  `cms_audit.rs` without changing committed bytes; keep their regeneration commands consistent with
  `regenerate_cli_fixtures`.
- [ ] **TEST-T020** test: Require each fixture's manifest `cases` to list every
  case that reads it. `tests/manifest.rs` does not check that the lists are
  complete, so a new case on an existing fixture can be left out silently.
  Found in the review of PR #113.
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
- [ ] **TEST-T029** test: Give the hand-derived fixtures a generator. Build the
  `HAND_DERIVED` fixtures in generators and record the provenance of those no
  generator builds. Detail in [test-t029.md](docs/tasks/test-t029.md).
- [ ] **TEST-T030** test: Read fixtures through one directory helper in the
  test modules beside the code. The `#[cfg(test)]` modules of
  `engine/src/rdp.rs`, `appx.rs`, `navx.rs`, `cab.rs`, `wsh.rs`, `der.rs`,
  `powershell.rs` and `parse/appx/zip.rs` build the fixtures path from
  `CARGO_MANIFEST_DIR` themselves; `generated_fixtures::fixtures_dir` is
  private to `engine/src/tests`. Found in the review of TEST-T022.
- [ ] **TEST-T032** test: Widen the verdict report to every input.
  `make verdict-report` (TEST-T031) compares only the cases the runner runs: a case using
  the built-in CRL source is counted, not compared, no fixture runs under `--fetch-crls` with a
  scripted source unless a case scripts it (the CRL-T063 path), and a fixture no case reads is
  not run at all, and a case that sets `--signatures` itself runs only under that value (`any` cases
  never under `all`, `all` cases never under `any`). Add those passes, and a self-test of
  `scripts/verdict-report.sh`'s fallback and skip paths.
  Found in the review of PR #149.
- [ ] **TEST-T035** test: Decide whether the test-only `chain-harness` feature needs more than being hidden.
  Cargo features are public, so any dependent crate can enable it and call
  `harness::verify_chain`, which skips the signature. Consider a build-time
  warning, a name that says unsupported, or keeping the module out of the
  published crate. From the review of PR #160. Since PATH-T038 the feature
  also lifts the signer's extended-key-usage requirement (PATH-007) when the
  trust step is asked for anyExtendedKeyUsage
  (`harness::verify_chain_without_signer_usage`).
- [ ] **TEST-T040** test: Flag a bare positional argument the CLI reads as an input outside the fixture directory.
  `Case::files_read` flags a plain argument only when it holds a path
  separator, so `["verify", ".", …]` or `["verify", "src", …]` reads a
  directory from the CLI's working directory unflagged (docs/testing.md, Case
  inputs, says bare ones appear only in argument errors; nothing checks it).
  Tell Clap's FILES positionals from option values, flag them, and test both.
  From the review of PR #196 (LIB-T022).
- [ ] **TEST-T041** test: Check the signature, expiry and scope of a CRL the revocation cross-check predicts instead of comparing, and predict from webpki's own reading.
  In `crosscheck.rs` a certificate decided by a CRL without nextUpdate, or one whose CRL matches its issuer only by
  CRL-041's comparison, not in bytes, is checked only for the CRL's listing and issuer name: webpki is not handed (or cannot match) the CRL, so its
  signature under the issuer's key, its expiry and, for a certificate that lists a point, its scope (unless the CRL names its
  point relative to its issuer, CRL-T132) go unchecked. And `RemoveFromCrl`, `IssuerEncoding` and the key-rollover ambiguity are
  predicted with rssig's own helpers (`lists_releasing`, `CanonicalName::matches`, `names_issuer`), so a regression in
  one of those rules hides itself. `ScopeName`, and the same proof under `IssuerNameSpelling`, compares names with
  `CanonicalName` too, as does that of a certificate that lists no points (CRL-T136), and reads names x509-cert does not
  decode with `written_names`, as the rules do (CRL-T130); and
  none of `ScopeName`, `IssuerNameSpelling` and `IssuerRelativePoint` applies CRL-010's cap of 16 relative points. Verify the signature with the adapter's algorithms, check expiry, and derive each
  prediction from webpki's parse (`find_serial`, the entry's reason code) and the CRL's authorityKeyIdentifier. Also
  check the scope (issuingDistributionPoint) of such a CRL for a certificate that lists a point, and that a run's `Accepted` or `Stopped` proves webpki
  verified every certificate of the run (record the signature checks in `Watch`), not only the one it stops at.
  Found in the review of PR #195. A CRL under `IssuerNameSpelling` (whose scope CRL-T135 proves), `ScopeName` or
  `IssuerRelativePoint` (CRL-T132) has its signature and expiry unchecked too: webpki stops before it judges either, or
  is not handed the CRL.
  `confirm_discount` (TIME-T015) reads what each CRL of the issuer says with rssig's helpers as well (`signed_under`,
  `coverage`, `rejection`, `listed_after_signing`, `lists_releasing`, `claims_issuer`, `RefusedCrls::could_count`).
- [ ] **TEST-T036** test: Make the PKITS harness's agreement mean the rule PKITS tests was evaluated.
  rssig gives one rejection for a rule it evaluated and for a form it never
  evaluates, so an agreeing row (4.6.16) is weak evidence. TEST-T038 already
  narrowed `crl-unprocessable` to the rejections of the capability each 4.14
  row lacks; this task is about a rejection that names no capability.
  From the review of PR #166. Detail in [test-t036.md](docs/tasks/test-t036.md).
- [ ] **TEST-T042** test: Check the PKITS corpus against NIST's own downloads.
  PATH-T038 (PR #166) could not reach csrc.nist.gov, so `pkits/corpus.sha256` and the PKITS document were not checked against NIST's PKITS_data.zip; do it from an environment that can reach it and record the result in docs/pkits.md (found in the audit of task reports, 2026-12-09).
- [ ] **TEST-T043** test: Fail the file-permission test in CI instead of skipping it.
  `an_input_that_cannot_be_opened_for_lack_of_permission_is_read_failed` (tests/cli/input_files.rs) prints "skipped" and passes when the process can open a mode-000 file, resting on the comment that CI's runners are not root; a passing log cannot show it ran. Fail when it would skip under CI (found in the audit of task reports, 2026-12-09; from CLI-T003, PR #186).
- [ ] **TEST-T045** test: Make the `check_url` fuzz target assert what its doc comment and the product check promise.
  `fuzz/fuzz_targets/check_url.rs` says an accepted URL has no credentials and asserts only the `http:` scheme and no NUL, while `checked_url` (src/crl.rs) refuses every control character, any user name or password, and any port but 80. Assert no control character and no credentials in an accepted URL (parse it with `url`). Found in the round 3 review of PR #251 (CRL-T114).
- [ ] **TEST-T046** test: Delete `tests/decision-claims.json` once every case names a decision.
  When the last numbering or attaching task leaves no case claimed, delete the
  file, its check in `tests/spec.rs` and every mention: docs/glossary.md, docs/decisions.md,
  docs/compatibility.md and the "Unnumbered" sections of the index documents.
  Exit criterion 1 of 0.4.0 ([build-t027.md](docs/tasks/build-t027.md)).
  Waits for CLI-T001, INSPECT-T001, MSI-T001,
  TSA-T003 and PATH-T019.
- [ ] **TEST-T048** test: Match `.rs` in any case in every repository walker of Rust sources.
  `only_the_parse_command_uses_the_cms_inspector` (`tests/repository.rs`), the
  report-compatibility scan (`tests/repository/compatibility.rs`), `tests/manifest.rs`'s
  source reader and `engine/tests/chain_harness.rs` match only a lowercase `.rs`, so
  on a case-insensitive file system a `mod foo;` that opens `foo.RS` escapes them.
  CLI-T019 made `rust_files` and the unsafe-scope check case-insensitive; share one
  predicate. From the CLI-T019 review (PR #287).
- [ ] **TEST-T049** test: Make the unsafe-scope check read doc tests, comments and Cargo configs as Rust and Cargo do.
  `doc_test_findings` (`tests/repository/unsafe_scope.rs`, CLI-T019) takes an
  indented block as code only at five spaces after `///`, and ends a fenced block
  at any line that is not a doc comment; rustdoc strips the common indentation
  and joins an item's doc lines across attributes, so an `unsafe` doc test in
  either layout passes the check. The same check also reads `/***…*/`, a plain
  comment, as a block doc comment, and its `cargo_configs` skips a `.cargo`
  that is a symbolic link to a directory, which Cargo follows. From the
  CLI-T019 review (PR #287, rounds 11 and 12).
- [ ] **TEST-T053** test: Fail when a milestone file names an ID that no task ever had.
  A number below its scope's next one that no task took counts as done in `make status`, and no test fails. Some
  finished tasks are named nowhere else in the tree, so the check needs git history or a list of finished IDs.
  Nothing guards "a line is never deleted" from an open milestone's file either; the same check can.
- [ ] **TEST-T055** test: Fail on a count of tests, cases or fixtures written by hand in a document.
  Such a count goes stale as the tree grows, and `make pr-check` reads only a description and a commit
  message; a dated record of one run keeps its count. Found in review of TIME-T018 (see TIME-T019).
- [ ] **TEST-T058** test: Find an encode of a decoded name that bypasses `universal_string`, by the compiled code.
  `a_name_is_decoded_and_encoded_only_through_the_universal_string_boundary` matches `.issuer.to_der(` and a few
  other spellings, so a name bound to another variable writes the placeholder tag unseen. Found in TEST-T057.
- [ ] **TEST-T059** test: Close what the compiled-code check of decoders of names misses.
  `make lint-decoders` passes a `TryFrom` or `TryInto` into a helper's type parameter from a type that names no
  attribute, a decode by a type parameter or associated type named like a type of `NO_NAME`, code under a `cfg`
  none of its builds sets, a function named like a listed one in a build without that one, and a `der` re-exported to the
  application. Found in TEST-T057.
- [ ] **TEST-T060** test: Find, or record as accepted, what the scan of `details` cannot see.
  `product_code_reads_nothing_out_of_details` misses a read that never writes the word (an error serialized and walked), a name a macro
  builds, and what a listed use does with a copy or a result; the compiled-code check of TEST-T057 (`make lint-decoders`) may reach them.
- [ ] **TEST-T061** test: Give the scratch directory of `the_seed_script_skips_and_purges_an_excluded_fixture` a name per process, and check the other fixed scratch names.
  `tests/repository/fuzz_seed_exclude.rs` names it `rssig-seed-exclude`, so two runs in one checkout collide. Two more names are fixed: `rssig-msi-test-signing`
  (`engine/src/tests/msi_fixtures.rs`, in the system's temporary directory) and `builds` in `tests/repository/name_decoders.rs`, kept on purpose so a later run compiles nothing again.
- [ ] **TEST-T063** test: Give each gap `make break-conditions` lists for `cycle.rs` and `milestones.rs` a row, or a reason.
  BUILD-T054 made the run for changed checks; the checks already on main were never broken so. These two come first. Detail, with what the
  run lists for every check, in
  [test-t063.md](docs/tasks/test-t063.md).
- [ ] **TEST-T064** test: Compare main, the head and OpenSSL on generated inputs for a change to CRL or path handling.
  `make verdict-report` compares main and the head on what the cases run alone. Before a review, show each difference
  between the two that OpenSSL does not share. Detail in [test-t064.md](docs/tasks/test-t064.md).
- [ ] **TEST-T065** test: Show in the verdict report a case the branch deletes and judge a case only one side ran.
  Both sides run the head's cases, so a deleted rejecting case leaves no line, and `only one side ran`
  needs no owner's answer even where the head accepts (`scripts/ci-state.sh verdicts`). Found building PR #439.
- [ ] **TEST-T066** test: Give a case whose command line the base refuses its own kind in the verdict report.
  The kind needs no `covers` and may be named by family; until then a renamed option's cases are named one by one. A root
  or CRL the base cannot read is `exit 2 []` too: only `stderr`, which `Verdict` in `tests/spec.rs` drops, tells them apart.
- [ ] **TEST-T067** test: Name how each row of `listed_points/tests.rs`'s figure tests ends, and have CI catch a limit that refuses a figure row.
  `certificate_point_figures` and `path_name_figures` assert no ending, and with `RSSIG_FIGURE_ROW` preset they and `held_memory_figures` run one row and pass.
  CI runs no short form of the rows of `Chains` but with `Purposes`, of `Unused` and `Trusted`, or of the widest files of `bundle_report_figures`.
- [ ] **TEST-T068** test: Fail a form value a YAML comment cuts, give a figures judgement its own ledger row, and name the item over 40 words.
  `what: PR #395's figures` is read as `PR` and passes `tests/repository/forms.rs`; say so in take-task's `scope.md`. A ledger row's first cell takes a number, `rebase`,
  `wording` or `task` alone, so PR #422 numbered its figures judge's rows like reviews (pr-maintenance, "Description"). `an item of ... words, over 40` does not name the item.
- [ ] **TEST-T069** test: Check that a measured figure in a task document or a doc comment stands beside the command or test row that prints it.
  `make pr-check` asks it of counts of tests, cases and fixtures alone (`a count with no command on its line`). PR #414's review 3 found two figures of
  `limit-t027.md` that no row prints. "Figures in prose" of [doc-t048.md](docs/tasks/doc-t048.md) asks for a table instead: who takes either weighs both.
- [ ] **TEST-T070** test: Catch a pull request that cites a decision entry for a rule a merged reindex moved to another entry.
  PR #447 split POLICY-002; PR #437's `docs/rdp-decisions.md` still cited it for several signers, and no git conflict showed it.
  Rebased on 8a511a7, `cargo test --test repository` passed all 253 tests. A pull request need not sit on the latest main (`pr-maintenance`, "Merge").
- [ ] **TEST-T071** test: Fail a width row above its entry's line, and an unmarked entry whose document asks first.
  A width row above its entry lets a longer line pass, and an entry whose document asks first shows as ready unmarked.
  Found in TEST-T054.
- [ ] **TEST-T073** test: Report a faulty claim by the claim form's faults alone, and name `date` in `take-task`.
  A claim whose `owner_answers` item had no `date` printed a fault for each field of the whole form (PR #452's session):
  report by the claim's form when no field but `task` and `owner_answers` is there. `take-task`, 4.1, names no `date`.
- [ ] **TEST-T074** test: Fail a ledger row that tracks a finding and names no task that `follow_ups` holds.
  `make pr-check` reads neither the Found nor the Fixed cell, so a finding judged "valid, elsewhere" can merge
  with no task: PR #465's session reports one. Say in `review-loop` that the row names the task's ID.
- [ ] **TEST-T075** test: Tell in `make break-conditions` a test that breaks a copy of a file from one that reads it.
  Of 58 conditions of `tests/repository/ci.rs`, 50 are under "only a test that reads the checkout fails without"
  ([test-t063.md](docs/tasks/test-t063.md)), so the list does not show which of them a broken copy fails.

### BUILD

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
- [ ] **BUILD-T012** test: Check that package-check builds every feature combination the engine's `cfg`s use.
  A combination of features (`all(feature = "path-differential",
  not(feature = "std"))` today, which no packaged build compiles) is built only
  where a set in `scripts/package-features.txt` has it; nothing fails when new
  code adds one no set builds. Without a fragile text scan (PR #165).
- [ ] **BUILD-T013** build: Build the packaged application under its reduced feature sets too.
  `make package-check` builds the packaged `rssig` with its default features
  only, so its `cfg(not(feature = ...))` code (`not(feature =
  "system-roots")` in `src/cli/verify.rs`) and the `crl-fetch`,
  `system-roots`, `cli` and no-feature sets are never built from the packaged
  copy, as BUILD-T010 did for the engine.
- [ ] **BUILD-T014** test: Read the package-check sets CI's library jobs build from the workflow.
  `REQUIRED_PACKAGE_SETS` in `tests/repository/release.rs` copies the engine
  feature sets of `library-features` and `verification-features` by hand, so a set they gain is not required of
  `scripts/package-features.txt`. Read them from `.github/workflows/ci.yml`
  without a fragile text scan, or from `LIBRARY_COMMANDS` in
  `tests/repository/ci.rs`, which a test holds to the jobs, or drop the copy. `make lint-features`
  (BUILD-T016) copies the jobs' other sets the same way: the engine's
  `verify` and the application's `crl-fetch`, `system-roots` and `cli`.
- [ ] **BUILD-T015** test: Reject a package-check no_std set whose features enable std.
  `scripts/package-features.txt` may list `no_std msi` (which enables `std`)
  and every check passes; CI's `package` job skips the no_std builds
  (BUILD-T011), so it fails only where the target is installed. Read the
  feature graph from `cargo metadata`.
- [ ] **BUILD-T006** build: Keep fixture bytes unchanged on checkout. No
  `.gitattributes` marks `tests/fixtures/` binary, so `core.autocrlf=true`
  rewrites every text fixture (`.pem`, `.rdp`, `.ps1`, `.vbs`, `.json`, ...)
  with CRLF and the manifest SHA-256 check fails, as it already did before
  PR #110 added the generator byte check. Mark them `-text`, with a check that
  fails without it. Found in the review of PR #110.
- [ ] **BUILD-T019** build: Run `make pkits` in CI. Detail in [build-t019.md](docs/tasks/build-t019.md).
  The PKITS harness runs only by hand (docs/pkits.md says "not in CI"); x509-limbo has its own workflow. A job would download the corpus, check `pkits/corpus.sha256` and fail on any problem (found in the audit of task reports, 2026-12-09; from PATH-T038, PR #166).
- [ ] **BUILD-T021** build: Make `make lint-release` refuse to run when the environment turns debug assertions on.
  `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS` with `-Cdebug-assertions`, or a user-level Cargo config, still turns them on despite `--config` (only a Makefile comment says so, BUILD-T018, PR #203); check and fail instead (found in the audit of task reports, 2026-12-09).
- [ ] **BUILD-T022** build: Give every agent one development cycle (the later steps remain).
  Step 1 is done (`make help`, `make quick`, the private `CARGO_HOME` of `make package-check`, BUILD-T020). Remaining, one small PR each and measured before and after: `BLOCKED:` lines, a parallel runner, the verdict report's two sides run side by side, and the edges of the private `CARGO_HOME`. DOC-T040 took the rest: docs/testing.md names the commands, and no command picks pre-push checks from the changed files, since CI runs the heavy ones. The list, the owner's decisions and the measurements are in [docs/tasks/build-t022.md](docs/tasks/build-t022.md).
- [ ] **BUILD-T024** build: Add local commands for CI's reduced-feature tests and its no_std and macOS Clippy.
  CI's `library-features` and `verification-features` jobs test `rssig-engine` and `rssig` under each reduced feature set (`cargo test --locked -p rssig-engine --no-default-features ...`), the first also runs `cargo clippy ... --target thumbv7em-none-eabi -- -D warnings` three times (a check the host Clippy lacks, such as `absurd_extreme_comparisons` on a 32-bit `usize`), and the lint job runs Clippy for `aarch64-apple-darwin`; `make lint` only lints the reduced sets on the host and no local command runs the others, so a branch can pass the local commands and fail CI. Add `make` targets for both and name them in docs/testing.md, "Development cycle".
- [ ] **BUILD-T037** build: Push the tags `v0.2.0` and `v0.3.0`, or correct the texts that name them (owner decision).
  `git ls-remote --tags origin` prints nothing, while [docs/release.md](docs/release.md#versioning-before-10) says 0.2.0 and
  0.3.0 "are tagged on GitHub only" and gives an install line with `--tag v<version>`. The release
  commits are `dc49015` (0.2.0, PR #164) and `f2cab79` (0.3.0, PR #259); a tag is the owner's to push. SECURITY.md's
  supported versions rest on the tags too. If the owner pushes them, the pull request waits as a draft until `ls-remote`
  prints them.
- [ ] **BUILD-T038** build: List in `make status` the open pull requests that name no task.
  It prints only those whose title names a task, so PR #257, open since 2026-12-12 and in conflict with main, is
  invisible to a coordinator. Print the others in a list of their own.
- [ ] **BUILD-T039** build: Run a break-each-rule check of `scripts/pr-check.sh` before review.
  `make mutants` mutates the Rust of the two packages only. Before a review of a change to that script, break each documented
  rule in turn, run `tests/repository/pr_check.rs` and list the rules no test fails without; document the run in
  docs/testing.md.
- [ ] **BUILD-T044** build: Check that the first daily run on main tests on macOS and a push's run does not.
  GitHub runs a schedule only from main, so no pull request can show it. The first scheduled run of
  `.github/workflows/ci.yml` after BUILD-T040 merges has a `Verify (macos-latest)` job, and a push's run none.
  Check too that a push to main made while that run is unfinished gets a run that neither waits for it nor cancels it.
- [ ] **BUILD-T041** build: Check the test docs the copy's rewrite misses.
  `scripts/lint-doc-tests.sh` rewrites `#[test]` only where it is first on its line, in a file that is no
  symlink, so the docs stay unread behind a `cfg_attr`, in a macro body rustfmt leaves as written, or in
  a linked source; nor does it set `cfg(doctest)`, so the headers of the two `doc_examples` modules stay
  unread too. No link is in any doc unread for these reasons today (BUILD-T028 review).
- [ ] **BUILD-T042** test: Pass the lint-doc Makefile test with a space in the target directory.
  `lint_checks_the_documentation_without_warnings` hands `make` its stand-in Cargo as `CARGO=`, a path under
  the target directory, which the Makefile expands unquoted, so a space there fails the test (on main at
  `c191409` too; found in the BUILD-T028 review). `scripts/lint-doc-tests.sh` splits `CARGO` into words too.
- [ ] **BUILD-T045** build: Show how the scheduled fuzz runs ended where a session looks, and check the first ones.
  Required for 0.4.0: no pull request is fuzzed (BUILD-T048), so only the scheduled runs start by themselves, and nothing
  in the repository reports one that fails; GitHub notifies only the user who last changed a `cron` line.
  Detail in [build-t045.md](docs/tasks/build-t045.md).
- [ ] **BUILD-T050** docs: Check that a task adding a parser or a public parse or verify entry point adds its fuzz target.
  Owner decision (PR #388): "make sure task add fuzz target" (2026-12-23). docs/fuzzing.md asks for the target,
  and nothing checks it. Detail in [build-t050.md](docs/tasks/build-t050.md).
- [ ] **BUILD-T053** build: Keep two sessions' builds out of one target directory.
  Two checkouts that name one `CARGO_TARGET_DIR` can run each other's test binaries. Make the sharing fail, or
  the name unique. Detail in [build-t053.md](docs/tasks/build-t053.md).
- [ ] **BUILD-T055** build: Upload the crashing inputs of a fuzz run that is cancelled or times out.
  `fuzz.yml` uploads them on `failure()`, after the fuzzing, so a run cancelled or timed out while it fuzzes uploads none.
  Detail in [build-t055.md](docs/tasks/build-t055.md).
- [ ] **BUILD-T056** build: Show when a fuzz corpus could not be shrunk.
  `cargo fuzz cmin` exits 0 when its merge fails, so `make fuzz-cmin` passes and the corpus is saved unshrunk.
  Detail in [build-t056.md](docs/tasks/build-t056.md).
- [ ] **BUILD-T057** build: Measure the build cache from runs on main and after, and tell the owner the result.
  BUILD-T052's runs could not: a cache is saved only from main. The load time, the size against GitHub's 10 GB and the time from
  a push to its last check stand beside the estimate the owner chose by. Detail in [build-t057.md](docs/tasks/build-t057.md).
- [ ] **BUILD-T063** build: Try the conditions inside `ensure!` and `matches!` in `make mutants`.
  cargo-mutants 27.1.0 changes nothing inside a macro call, and product code has 339 `ensure!` and 67 `matches!` (2026-12-24), among
  them most checks of the parsers: `engine/src/parse/cab.rs` has 23 `ensure!` and no mutant of a condition in one. The session finds out whether the
  copy that is mutated can have them written as `if`, or whether another tool or a script does it. Found by the review of BUILD-T035 (PR #425).
- [ ] **BUILD-T064** test: Write the stand-in programs of every repository test from a process of its own.
  A test that writes a program and runs it can fail with "Text file busy" when another test starts a program while the first still has the
  file open. PR #425's own tests did, in CI and in 4 of 600 runs here, until `stand_in` in `tests/repository.rs` wrote theirs. The other modules
  that call `set_permissions` under `tests/repository/` still write their own.
- [ ] **BUILD-T065** build: Make `scripts/ci-state.sh` see a check that never started and a daily run on main.
  `wait` judges only checks that exist (a limbo run that never started is not missed), reads a daily run's cancelled macOS job on a main
  commit as red, and takes a run cancelled by hand for replaced; `main` reads push runs only, so a macOS-only break leaves main green. Found building PR #439.
- [ ] **BUILD-T066** build: Move to roxmltree 0.21.3 without refusing a `.wsf` that opens with `<?XML ... ?>`.
  Microsoft documents that opening. Check that the count of APPX-015, derived for 0.21.2, is still an upper bound, then end the
  exact pin. Detail in [build-t066.md](docs/tasks/build-t066.md).
- [ ] **BUILD-T067** test: Fail each condition of the CI workflow check that no broken copy fails without.
  `make break-conditions CHECK=tests/repository/ci.rs` lists them; the library and lint checks also pass a
  workflow-level `defaults` whose shell runs nothing. Found in BUILD-T008.
- [ ] **BUILD-T068** build: Move CI's pinned actions off Node.js 20 (owner decision: a new action commit is asked
  first). GitHub runs `actions/checkout`, `actions/cache` and `actions/upload-artifact` on Node.js 24 instead and warns.
  The pins are also in `tests/repository/build_cache.rs`. Found in BUILD-T008.
- [ ] **BUILD-T069** build: Have `make pr-check` report a milestone-file conflict that GitHub sees.
  It merges with the clone's git, which applies `merge=union` of `.gitattributes`; GitHub does not, so `make pr-check`
  says no rebase is needed while the pull request is in conflict and CI does not run. Found on PR #444 (BUILD-T008).
- [ ] **BUILD-T070** build: Run the repository tests on a pull request merged with current main before it merges.
  The latest main stays not needed, but a new check and a text that fails it can merge apart and turn main red, as
  #443 and #449 did (repaired in #459). One more check is not asked first (`owner-question`). Found in TEST-T054.
- [ ] **BUILD-T072** build: Have cargo-mutants in a new session's machine (owner decision: the environment's setup).
  PRs #451 and #452 report it not installed and broke conditions by hand. `check-mutants-tools` of the `Makefile` names
  the command and the version. Who takes this proposes the setup to the owner.
- [ ] **BUILD-T073** build: Refuse `--list` in `MUTANTS_FLAGS` with a message.
  PR #432's session reported that `make mutants MUTANTS_FLAGS='--list'` fails; nobody ran it for this entry.
  `listed` passes `--list` itself, and the flags follow it. See it fail first.
- [ ] **BUILD-T074** test: Refuse a checkout of another ref in the checks of the lint and library jobs.
  With `ref: main` on the checkout of `lint`, `lint-sets`, `library-features` or `verification-features`, every
  repository test passes; on `verify` one fails. Copy `verify_job_problems`. Found in BUILD-T029 (PR #465).

### CRL

- [ ] **CRL-T025** test: Consolidate CRL fixture builders and CRL-T001 fixture provenance. Recorded from PR #44 to #53 reviews; none affects verifier behavior. Detail in [crl-t025.md](docs/tasks/crl-t025.md).
- [ ] **CRL-T028** test: Commit fixtures for CRLs without nextUpdate. When such a
  CRL revokes, clears an older listing or is set aside is pinned by unit
  tests on `evaluate_crls` (`engine/src/trust/revocation.rs`); the cRLSign, delta,
  removeFromCRL, not-yet-valid, malformed-AKI and unreadable-point variants
  have no fixture or spec case.
- [ ] **CRL-T099** refactor: Merge CRL-004 and CRL-028 into the entries that now decide them.
  Since CRL-T098 a CRL without nextUpdate is current (CRL-002), so CRL-004 is
  CRL-016's rule for one more current CRL and CRL-028's outcomes are CRL-016's
  and CRL-052's; CRL-028 and CRL-035 now pin acceptance from the diagnostics tiers, and
  CRL-002 also holds the agent's diagnostics rule for
  `decided_without_next_update`, which belongs in its own Observed entry (CRL-059, CRL-T101, now holds which CRL the member names on a tie). A
  reindex, the agent's call unless it changes the rule of a Decided entry that
  pins acceptance (AGENTS.md, "Ask the owner first").
- [ ] **CRL-T108** docs: Say, and guard, why equally ranked `unknown_status` failures need no content order. `unknown_status` keeps the first of equally ranked failures across certificates or paths; CRL-T102 judged that order to come from the certificate and path, not from `--crl`, but named no test that fails when it does. Add one (the same failures with the `--crl` arguments reversed) or order them by content as CRL-059 does (found while doing CRL-T102, PR #214).
- [ ] **CRL-T105** fix: Compare a CRL's extnIDs as OIDs, not as the octets of their encoding.
  The reader's repeat check (CRL-060) takes `55 1d 14` and `55 1d 80 14`, which
  x509-cert both decodes to 2.5.29.20, for two extensions; OpenSSL and Bouncy
  Castle reject the second encoding. Found in the review of PR #210.
- [ ] **CRL-T106** fix: Judge a CRL that repeats authorityKeyIdentifier without reading the first one first.
  `LoadedCrl::load` keeps the first, so a malformed first one is reported
  `malformed_authority_key_identifier`, and one naming another key beside a
  failing signature sets the CRL aside silently, before CRL-060's rejection is
  reported. Acceptance is unchanged. Found in the review of PR #210.
- [ ] **CRL-T144** test: Cross-check a listing or a release across the CRLs of an issuer in the revocation cross-check.
  `crosscheck::confirm` reads a certificate's chosen CRL alone, but for a signer or TSA with a signing time
  (TIME-T015). So it passes a regression that clears a CA or an untimestamped signer another CRL lists and
  counts against it (CRL-016: authenticated, current, covering, at least as new as the chosen one), that
  releases a certificate on a removeFromCRL listing though another CRL of the issuer is usable, or that clears a
  certificate beside a refused body no older than the chosen CRL (CRL-061). Only the unit tests of `evaluate_crls`
  and the cases catch those. Found in TIME-T015.
- [ ] **CRL-T042** test: Add a `tests/cases.json` case and CLI test for a certificate listing more than 16 distribution points (CRL-024): all reach the source, and the report keeps 16 entries plus one `details.omitted` entry. Needs a fixture with a many-point certificate.
- [ ] **CRL-T043** refactor: Bound the engine's per-point state for a certificate listing many URIs; measure again after CRL-T041. Detail in [crl-t043.md](docs/tasks/crl-t043.md).
- [ ] **CRL-T045** feat: Decide whether the CLI reuses fetched CRLs across the files of one invocation. Detail in [crl-t045.md](docs/tasks/crl-t045.md).
  Owner decision (PR #143, 2026-12-01, in the Claude conversation): request behavior only: the agent decides and tells (AGENTS.md, "Ask the owner first").
- [ ] **CRL-T046** refactor: Share a cached CRL body, and its digest, between the requests that repeat it. Detail in [crl-t046.md](docs/tasks/crl-t046.md).
- [ ] **CRL-T047** fix: Decide whether a URL the built-in source refuses before any network work uses a distinct-URL slot. `HttpCrlSource::fetch_one_keyed` counts it toward `MAX_SOURCE_URLS` before its policy check, as `the_built_in_source_aborts_past_its_distinct_url_cap_until_a_new_verification` pins, so private or local names can spend slots a public point needs.
  Owner decision (PR #143, 2026-12-01, in the Claude conversation): request behavior only: the agent decides and tells (AGENTS.md, "Ask the owner first").
- [ ] **CRL-T050** test: Pin in `tests/cases.json` that a certificate reached once retrieved CRLs fill the 32 MiB the store retains is not asked and its points are recorded as not tried (`retrieval_trust_bytes`), the verifier's result standing. Only the unit test `a_certificate_with_no_room_left_is_not_asked_and_the_run_goes_on` pins it: a case needs CRL bodies that load and total near 32 MiB (a large CRL fixture or a generator).
- [ ] **CRL-T051** fix: Decide how the engine offers a listed spelling that normalizes to another listed point. It offers each point once by its normalized URL, so a spelling `HttpCrlSource` refuses before parsing (a backslash, over 2,048 bytes) listed first stands in for the clean URL, which is then not offered. Keying offers by raw text keeps both but must still match answers and report entries by the normalized URL.
  Owner decision (PR #143, 2026-12-01, in the Claude conversation): request behavior only: the agent decides and tells (AGENTS.md, "Ask the owner first").
- [ ] **CRL-T052** fix: Decide whether a request whose byte allowance cannot hold any CRL is made. The engine skips a certificate only when no retained byte is left; with a few left, `HttpCrlSource` still makes HTTP requests that must fail on `crl_response_bytes`, spending its 16-request and 64-URL caps now that every certificate is asked.

- [ ] **CRL-T128** docs: Correct the CRL- entries' sources and departures the decision audit found.
  Eighteen findings across CRL-001 to CRL-062, two of them tracked as
  CRL-T126 and CRL-T127, and F7 done in CRL-056: references described wrongly (CRL-012, CRL-014,
  CRL-015, CRL-024, CRL-053), unrecorded departures (CRL-009, CRL-021,
  CRL-056), missing Sources, BoringSSL tiebreakers without a commit,
  and drifted citations. No verdict changes. CRL-015's rejected option rested
  on a wrong reading of Bouncy Castle; the PR tells the owner. Detail in
  [crl-t128.md](docs/tasks/crl-t128.md).
- [ ] **CRL-T148** docs: Trim the CRL entries over the word limit.
  They are on `LONGER_ENTRIES` in `tests/spec.rs`; [Length and shape](docs/decisions.md#length-and-shape) says how.
  CRL-T128 corrects some of their sources; either may go first, and the second takes what is left.

### TIME

- [ ] **TIME-T007** test: Add lifetime-signing fixtures for the formats without one.
  The `*-lifetime-*` cases cover PE (primary and nested) and RDP; MSI, MSP,
  CAB, NAVX, PowerShell, WSH and MSIX/AppX use the same trust call without one.
- [ ] **TIME-T020** test: Pin TIME-015's conditions across CRLs in `tests/cases.json`.
  Of what keeps a qualifying listing counting, the cases hold only a covering CRL whose own listing does not qualify
  (`time-015-superseded-after-signing-beside-key-compromise-after-signing-revokes`). None has such a listing in a CRL
  that does not cover the signer, a qualifying one in a CRL that is not usable, a listing in a CRL that cannot be
  authenticated, or a refused body of the issuer, each beside a CRL whose listing is discounted: with any of the four
  taken out of `evaluate_crls`, only unit tests fail. Found in TIME-T015.
- [ ] **TIME-T019** docs: Take the counts out of docs/validation-time.md.
  Its "Evidence and maintenance" section counts fixtures, CRLs, cases and named tests by hand,
  and the counts no longer match the tree. Found in review of TIME-T018.
- [ ] **TIME-T013** docs: Correct the TIME- and TSA- entries' sources and departures the decision audit found.
  Eleven findings, two of them tracked as TIME-T012 and TSA-T012: Microsoft
  documents uncited (lifetime signing, the TSA EKU, the binding), choices
  where the references differ left unrecorded (TIME-003, TSA-003, TSA-004,
  TIME-004), and "written choice" where the RFC or Microsoft states the rule.
  It also records that rssig revocation-checks the TSA chain, which
  Windows does not by default. No verdict changes. Detail in [time-t013.md](docs/tasks/time-t013.md).
- [ ] **TIME-T021** docs: Trim the TIME entries over the word limit.
  They are on `LONGER_ENTRIES` in `tests/spec.rs`; [Length and shape](docs/decisions.md#length-and-shape) says how.
  TIME-T013 corrects some of their sources; either may go first, and the second takes what is left.

### PATH

- [ ] **PATH-T081** fix: Give a signer's own failure the typed code and `details.failure` that PATH-016 states, or correct the four texts.
  Either add `details.failure` to its error and, for a timestamp's signer, change the code from `invalid_timestamp` to PATH-016's `certificate_chain_invalid` (asked
  of the owner first if it moves a pinned case); or correct PATH-016, PATH-026, docs/problems.md and docs/library.md to what `signer_error` gives. Found by LIMIT-T061.
- [ ] **PATH-T008** test: Pin a root re-issued after a lifetime signing time.
  [PATH-011](docs/path.md#path-011-configured-anchors-are-keys) accepts such a
  path, but its cases pin anchors at the validation time only; add a paired
  fixture.

- [ ] **PATH-T055** docs: Correct the PATH- entries' sources and departures the decision audit found.
  Eleven findings, one of them (F1) settled by PATH-T054 in PR #290: departures from OpenSSL
  or Bouncy Castle left unrecorded (PATH-002, 003, 005, 007, 008, 009, 011,
  023, 029), PATH-014's false claim about OpenSSL, "written argument" where
  the references agree, and drifted citations. It records the choice for a
  signer that lists serverAuth beside codeSigning, which OpenSSL rejects and
  Bouncy Castle accepts. No verdict changes. Detail in
  [path-t055.md](docs/tasks/path-t055.md).
- [ ] **PATH-T056** test: Compare rssig's own result in a search the path differential predicts.
  Where a search has a predicted difference (PATH-022, PATH-023, PATH-027, PATH-036, PATH-037, PATH-039),
  `compare_predicted` compares webpki with the prediction only, so rssig's own
  result there is compared with nothing, even when no predicted rule fired in
  it. Record which predicted rules rssig's search hit, and require its result
  to equal the prediction's when none did. Found in PR #275's review.
- [ ] **PATH-T063** fix: Decide whether an MSIX/AppX signer without an EKU is accepted on a chain free of EKUs (owner decision).
  MSIX/AppX keep rejecting one; accepting accepts more, so ask first. Detail
  in [path-t063.md](docs/tasks/path-t063.md).
- [ ] **PATH-T064** test: Observe how Windows treats Microsoft's Application Policies in Authenticode's EKU-free rule
  (owner decision). PATH-007 does not read it as an EKU (owner); Windows unobserved. Detail in
  [path-t064.md](docs/tasks/path-t064.md).
- [ ] **PATH-T065** fix: Decide whether one public key encoded two ways is one key for CRL-053, PATH-007 and PATH-013 (owner decision).
  Each compares keys as SubjectPublicKeyInfo bytes, so a compressed and an
  uncompressed EC point, or RSA parameters written differently, are two keys.
  Detail in [path-t065.md](docs/tasks/path-t065.md).
- [ ] **PATH-T061** test: Ask NIST PKITS through the code-signing trust step.
  PKITS paths carry no EKU, so `verify_chain` for codeSigning may replace the
  anyExtendedKeyUsage lift. Detail in [path-t061.md](docs/tasks/path-t061.md).
- [ ] **PATH-T067** fix: Say which field of a root the path builder cannot read stops it, not that the root is not valid DER.
  A root that decodes as X.509 but that the builder cannot read is refused
  ([TRUST-003](docs/trust.md#trust-003-a-root-the-path-builder-cannot-read-as-an-anchor-is-refused-when-it-is-loaded))
  with the builder's text as its cause: `root-v1-extensions.der` (no version
  field, extensions after the key) says "a certificate is not valid DER", and
  `root-unique-id.der` "trailing data after a certificate's extensions",
  though the builder stops at the issuerUniqueID before them. Both are valid
  DER. Diagnostics only (PATH-016, Observed). Found in TRUST-T004.
- [ ] **PATH-T078** docs: Give how a malformed certificate is reported a short entry of its own.
  PATH-013 holds it among its other rules, and PATH-006, PATH-014, PATH-028 and PATH-038 defer to it there.
- [ ] **PATH-T079** test: Show each claim of PATH-013 that nothing shows.
  Each ends as a case, a test or a task. The claims are in [path-t079.md](docs/tasks/path-t079.md).
- [ ] **PATH-T080** docs: Trim the PATH entries over the word limit.
  Waits for PATH-T078 and PATH-T079. PATH-T055 corrects some of their sources; either may go first, and the second takes what is left.
  They are on `LONGER_ENTRIES` in `tests/spec.rs`; how, and what a trial found, is in [path-t080.md](docs/tasks/path-t080.md).

### TSA

- [ ] **TSA-T003** refactor: Attach the claimed `TSA-` cases. Name existing
  entries for the cases claimed under `attach`.
- [ ] **TSA-T006** fix: Decode the TSA subjectAltName once for the tsa name
  check (owner decision). Iterate the decoded `SubjectAltName` instead of re-reading it with
  the DER reader, whose 16,384-element cap rejects a larger well-formed one,
  and report PATH-013's `malformed_extension` details for one that does not
  decode, which TSA-006's check now reports as a bare `invalid_timestamp`
  (found in PR #153). The fix moves `match_tsa_name`'s oversized edge seed,
  whose rejection its seed tests pin, to a match. Lifting the cap accepts more,
  so it is asked first; and the names are to be read one at a time, as
  LIMIT-T061 judges them, or every one is held decoded again.
- [ ] **TSA-T007** test: Pin a malformed tsa field and TSA subjectAltName in
  the portable spec. Only unit tests pin TSA-006's rejection of a `tsa`
  field that is not one GeneralName and of an undecodable subjectAltName
  before a matching one; add fixtures, cases and CLI tests asserting
  `invalid_timestamp` at `timestamp` without `details.reason` (found in
  PR #153).
- [ ] **TSA-T010** docs: Re-cite TSA-010's OpenSSL and Bouncy Castle lines at
  the commits `docs/decisions.md` names (OpenSSL 3a3f1356, bc-java e03fee0b).
  The entry cites OpenSSL 3.3.2 and bcpkix 1.84, the releases whose sources
  were readable when it was written (found in PR #200).
- [ ] **TSA-T016** feat: Report the digest algorithms of a timestamp.
  `TimestampReport` names neither the messageImprint's digest nor its
  signer's, so a result does not show that `--allow-sha1` let a SHA-1
  timestamp through (ALG-001); a file's own digest is in `digest_algorithm`.
  The `timestamp` object that replaces it ([limit-t043.md](docs/tasks/limit-t043.md)) names neither too.
  Adds members and changes no verdict (found in ALG-T010). Waits for LIMIT-T043.
- [ ] **TSA-T017** docs: Trim the TSA entries over the word limit.
  They are on `LONGER_ENTRIES` in `tests/spec.rs`; [Length and shape](docs/decisions.md#length-and-shape) says how.
  TIME-T013 corrects some of their sources; either may go first, and the second takes what is left.

### TRUST

- [ ] **TRUST-T006** docs: Reindex the TRUST index so Decided TRUST-009 comes before Observed TRUST-006 and TRUST-007.
  TRUST-009 (TRUST-T005, PR #303) is Decided and in tier 2 but took the
  next free number after the Observed TRUST-006 and TRUST-007, while the
  index's Order puts Decided entries first within a tier. A reindex PR
  renumbers them, their cases, fixtures and tests; a reindex is the agent's
  call, decided and reported (AGENTS.md, "Ask the owner first"). Found in
  the review of TRUST-T005 (round 6).
- [ ] **TRUST-T003** docs: Say what `--system-roots` trusts for code signing, and decide whether to narrow it.
  The OS store on Linux (Mozilla's bundle) and macOS is built for TLS and
  email; Windows keeps a per-root code-signing trust that rssig does not
  read, so the system roots trust more roots for code signing than Windows.
  State it in docs/boundaries.md and docs/trust-loading.md. Narrowing it by
  macOS trust settings rejects more and no Decided entry states it, so it is
  the agent's call (AGENTS.md, "Ask the owner first"), recorded as a `TRUST-`
  entry; narrowing it by root EKUs is PATH-T037, the owner's call because
  it changes PATH-011's rule (PATH-T054's answer counts the root in
  PATH-007's chain-wide rule, but leaves this open).
- [ ] **TRUST-T007** docs: Trim the TRUST entries over the word limit.
  They are on `LONGER_ENTRIES` in `tests/spec.rs`; [Length and shape](docs/decisions.md#length-and-shape) says how.

### LIMIT

- [ ] **LIMIT-T067** fix: Read a certificate's distribution points one name at a time in the public `crl_distribution_points`.
  It decodes the whole cRLDistributionPoints, many times its octets, before it stops at `MAX_LISTED_URLS`. Only a library caller reaches it
  with a certificate over 65,534 octets, on input it chose; retrieval asks about path certificates alone. Found by LIMIT-T061.
- [ ] **LIMIT-T068** fix: Bound what a directoryName that TSA-006 compares with a token's `tsa` field holds.
  `CanonicalName` (`engine/src/trust/names.rs`) decodes such a name whole, at any length. Prepare it one RDN at a time, or refuse one over OpenSSL's 1 MiB among
  those TSA-006 compares alone: a cap on every GeneralName accepts more (PATH-041). Found by LIMIT-T061. Detail in [limit-t068.md](docs/tasks/limit-t068.md).
- [ ] **LIMIT-T034** docs: Compare each format's structural caps with Microsoft's documentation, then osslsigncode, jsign and relic.
  [parser-bounds.md](docs/parser-bounds.md) and the format indexes hold caps
  on ZIP, XML, MSI, RDP and script input that OpenSSL and Bouncy Castle
  cannot have; only the AppX publisher's 8,192 characters is known to be
  Microsoft's ([limit-t027.md](docs/tasks/limit-t027.md#formats)). For the XML limit of APPX-015 and WSH-010 nobody counted real manifests, block maps and `.wsf` files, read ECMA-376 Part 2 and [MS-OE376] on content types, or found what `signtool` and Windows refuse.
- [ ] **LIMIT-T026** test: Pin that `parse` of a PE inspects within LIMIT-008's budget.
  `inspect::pe` (`engine/src/inspect.rs`) builds its own `InspectionBudget`
  beside `inspect::cms`'s, and every LIMIT-008 case runs `parse --format cms`:
  a PE path with other limits passes every test. Add a PE case at and one past
  a limit a small file reaches, or one budget constructor both paths use.
  Found in PR #315's review (round 6).
  LIMIT-T032 changes what `parse` is bounded by.
- [ ] **LIMIT-T011** test: Pin the RDP usage-search stop in a case. LIMIT-T007
  makes one path search for an RDP usage failure no other usage can change;
  only engine unit tests pin it. A case needs a file that reaches it with one
  search left, such as an RDP signature whose 64th signer fails that way. From LIMIT-T007.
  Waits for LIMIT-T027 (limits redesign), which may drop or change it: no file reaches the stop with one search left once searches are not counted.
- [ ] **LIMIT-T022** fix: Charge PATH-007's reading of configured roots to the verification budget.
  `roots_with_eku` reads, compares by key and clones roots outside the
  budgets. Detail in [limit-t022.md](docs/tasks/limit-t022.md).
  Waits for LIMIT-T027 (limits redesign), which may drop or change it: with no budget nothing is left to charge, and since LIMIT-T029 a verification's path searches read each root once between them.
- [ ] **LIMIT-T012** fix: Charge reading configured roots' KeyUsage to the verification budget.
  With revocation on, each verification decodes every configured root's
  KeyUsage once for CRL-053 (`RootCrlSign::of`), and a CRL-054 failure hashes
  the root, outside the LIMIT-T002 budgets; with a large system store and many
  nested signatures that grew with roots times signatures until LIMIT-T029
  (found in the review of PR #135).
  Waits for LIMIT-T027 (limits redesign), which may drop or change it: with no budget nothing is left to charge, and since LIMIT-T029 a verification's path searches read each root once between them.
- [ ] **LIMIT-T006** test: Pin the CRL response-entry limit in a case. A
  scripted answer can now carry more than 64 bodies and failures
  (`crl_response_entries`), which only a unit test pins; the case names CRL-039,
  which states the response bound (a retrieval limit stays `CRL-`,
  [LIMIT index boundaries](docs/limit.md#boundaries)). From TEST-T009. Pin the
  failure's `message` and `detail` too (`not used: ...`, CRL-T060).
  Waits for CRL-T141, which decides whether the response bound stays.
- [ ] **LIMIT-T064** docs: Trim the LIMIT entries over the word limit.
  They are on `LONGER_ENTRIES` in `tests/spec.rs`; [Length and shape](docs/decisions.md#length-and-shape) says how.
  CMS-T012 corrects some of their sources; either may go first, and the second takes what is left.
- [ ] **LIMIT-T071** test: Give the two sets of `held_memory_figures` rows lettered (l) a letter each.
  4 rows of CRL signers' keys (`engine/src/tests/held_memory.rs`, PR #395) and 35 of `held_memory/names.rs` (PR #414): `RSSIG_FIGURE_ONLY="(l)"` prints all 39.
  "The rows (l)" of [verification-budgets.md](docs/verification-budgets.md) says what is true of the 35 alone, and `docs/limit.md` cites one of the 4 as "row (l)".

### MSI

- [ ] **MSI-T001** refactor: Number the `MSI-` index. Fill
  [docs/msi-decisions.md](docs/msi-decisions.md) from its skeleton. Move an
  `embedded-signature` case to `CMS-` where its rule is shared.

### PS

- [ ] **PS-T003** fix: Decide what a script without a byte order mark that Windows signed in its ANSI code page gives
  (owner decision). Read as UTF-8, non-ASCII text gives `invalid_powershell` (PS-005) or, if valid UTF-8, "file was
  modified" (PS-008); Windows can verify it. Accept it by an option, or name the cause. Get a Windows-signed file first.


### APPX

- [ ] **APPX-T010** fix: Decide whether a package whose ProcessorArchitecture is `x86a64` is read (owner decision).
  Microsoft's Identity page lists `x86a64` among the values; rssig rejects it (`invalid_appx`, "unsupported package architecture") for want of a fixture or reference showing how a bundle or signer treats it (docs/compatibility.md, `AppxArchitecture`). Reading it makes rssig accept more, so it is ask-first (found in LIB-T027, PR #216).
- [ ] **APPX-T011** test: Pin through a bundle fixture that a member and its bundle signed by one certificate written two ways bind (POLICY-002).
  `binds` is unit-tested (`one_certificate_written_two_ways_binds_alike`) but `verify_bundle` is reached by no fixture whose bundle or member embeds a certificate that does not re-encode to itself (PATH-031). Rewrite the certificate set of an `AppxSignature.p7x` as `noncanonical_certificates::with_explicit_false` does for a PE; check that the block map leaves the file out. Found in LIB-T018's review.
- [ ] **APPX-T012** fix: Decide whether a bundle may list one package identity under several file names.
  `bundle_identity_inner` (`engine/src/parse/appx.rs`) requires only distinct
  file names, so a bundle listing one application package under 64 names
  verifies up to the budget (`limit-containers-65.msixbundle`, LIMIT-003).
  Read the AppxBundleManifest schema's uniqueness constraints and Microsoft's
  bundle documentation; if two entries of one Type, Architecture and
  ResourceId are invalid there, reject them and rebuild that fixture with
  distinct members. Found in LIMIT-T021's review.
  Waits for LIMIT-T027 (limits redesign), which changes what refuses the fixture: it takes 65 reports, so `reports` refuses it once every other counter goes.
- [ ] **APPX-T014** docs: Trim the APPX entries over the word limit.
  They are on `LONGER_ENTRIES` in `tests/spec.rs`; [Length and shape](docs/decisions.md#length-and-shape) says how.
- [ ] **APPX-T015** refactor: Read each XML part of a package once for a verification.
  A bundle's manifest and each member's are parsed twice, and content types, block map and manifest again for a nested signature
  of another digest algorithm. Keep what was read; no verdict changes. Found in LIMIT-T058.
- [ ] **APPX-T016** fix: Decide whether a bundle entry without `Type` is read as a resource package (owner decision).
  Microsoft's [Package](https://learn.microsoft.com/en-us/uwp/schemas/bundlemanifestschema/element-package) page makes `Type` optional with the default `resource`; rssig refuses such an entry (`invalid_appx`, APPX-011). Reading it accepts more. From APPX-T001.
- [ ] **APPX-T017** fix: Name the package in the details of every failure of a bundle's package.
  `verify_bundle_within` (`engine/src/verify/appx.rs`) sets `details.bundle_package` only from its size caps on. An unsigned package and a malformed `ResourcePackage` name none; a nested bundle and another signer give `file_name`. No verdict moves. From APPX-T001.

### DOC

- [ ] **DOC-T022** docs: Say that an on-path attacker can replay any still-current CRL, not only one without nextUpdate.
  docs/boundaries.md says retrieval is plain HTTP only for the no-nextUpdate
  shape (CRL-002). Any CA-signed CRL older than a revocation can be replayed
  until its nextUpdate; blocking a CRL only yields `revocation_unknown`. Say so
  in docs/boundaries.md and docs/crl-retrieval.md, and name the mitigations:
  supplied CRLs over a trusted channel, CRL-T117, OCSP (CRL-T031).
- [ ] **DOC-T010** test: Check `scopes.yml` against its users. Every scope has a
  decision-index row when its kind is `decision` or `format` with an index, every
  `TODO.md` task ID and `### <SCOPE>` heading names a listed scope, and the file
  list in `docs/decisions.md` matches. Adding a YAML parser is a dependency
  decision (fuzz `Cargo.lock` must stay in step): reuse `yaml-rust2`, chosen
  by DOC-T013, in `tests/repository.rs`.
- [ ] **DOC-T012** docs: Hold the 1.0 gate for decisions (owner decision). Detail in [doc-t012.md](docs/tasks/doc-t012.md).
- [ ] **DOC-T016** test: Decide what counts as an XML tag in a project skill's `description`, which the Agent Skills field requirements forbid without defining, and check it in `tests/repository.rs`; Claude Code shows a description's angle brackets escaped ([Skill field limits](docs/testing.md#skill-field-limits)).
- [ ] **DOC-T023** test: Confirm against GitHub's rendering the link check's assumptions that no offline source settles. Detail in [doc-t023.md](docs/tasks/doc-t023.md).

### ALG

- [ ] **ALG-T011** docs: Compare ALG-001, ALG-002, ALG-004 and ALG-005 with OpenSSL 3a3f1356 and bc-java e03fee0b.
  The session that numbered the index (ALG-T002) could not read either source: its
  network policy refused `git.openssl.org` and every GitHub repository but rssig's. So
  the four entries cite no line of a reference. Read OpenSSL's `CMS_verify` and
  `X509_verify_cert` (security level) and Bouncy Castle's `SignerInformation.verify` and
  its digest and signature finders, add the lines to each entry's Sources, record where a
  reference accepts what rssig rejects, and promote an entry to Decided where the
  references agree with it ([docs/alg.md](docs/alg.md#sources)).
- [ ] **ALG-T016** docs: Trim the ALG entries over the word limit.
  They are on `LONGER_ENTRIES` in `tests/spec.rs`; [Length and shape](docs/decisions.md#length-and-shape) says how.
  ALG-T011 adds to the Sources of four of them; either may go first, and the second takes what is left.

### POLICY

- [ ] **POLICY-T006** test: Pin every cell of the verification-state table in cases.
  The cells [states](docs/compatibility.md#verification-states) names as pinned by no case yet. From DOC-T006.
- [ ] **POLICY-T015** docs: Trim the POLICY entries over the word limit.
  They are on `LONGER_ENTRIES` in `tests/spec.rs`; [Length and shape](docs/decisions.md#length-and-shape) says how.
  CMS-T012 corrects some of their sources; either may go first, and the second takes what is left.

### CLI

- [ ] **CLI-T001** refactor: Number the `CLI-` index. Fill [docs/cli.md](docs/cli.md).
  Its PR also finishes CLI-T018.
  Waits for LIMIT-T043.

### INSPECT

- [ ] **INSPECT-T001** refactor: Number the `INSPECT-` index. Fill [docs/inspect.md](docs/inspect.md).

## P1 — CLI, reporting, and distribution

### CLI

- [ ] **CLI-T018** test: Rename the `rfc9457-invalid-arguments` cases and tests, which pin plain stderr.
  Cases `rfc9457-invalid-arguments` and `msi-rfc9457-invalid-arguments` (with `pe::rfc9457_invalid_arguments`, `msi::rfc9457_invalid_arguments` and the manifest's `msi::rfc9457_invalid_arguments`) assert a plain usage error, not an RFC 9457 `invalid_arguments` problem, which LIB-T017 removed. From the review of PR #219.
  Waits for CLI-T001, whose PR finishes it.
- [ ] **CLI-T020** fix: Find an unwritable stdout at start where the startup probe cannot.
  The binary's startup probe (`src/startup.rs`, CLI-T019) runs on Linux and
  macOS only; elsewhere a closed stdout, or one not open for writing, still
  exits 0 or 1 with the output lost. Windows needs another mechanism (a missing
  standard handle, which Rust's `Stdout` also counts as written); other Unix ELF
  targets could take the `.init_array` entry, untested. A set-user-ID or
  file-capability run with musl or on macOS gets a writable `/dev/null` for a
  closed stdout before any constructor (musl's start code, the macOS kernel),
  which no in-process probe sees: decide whether that is a documented boundary
  or needs a launcher check. From CLI-T019.
- [ ] **CLI-T002** fix: Make remaining failure classifications precise. Audit
  generic anyhow conversions for unsupported structures, invalid certificates,
  root/CRL loading, timestamps, and exhausted limits. Preserve stable code/stage,
  structured context, and causes. Test conversion from every parser error kind
  and avoid requiring consumers to match prose.
- [ ] **CLI-T006** fix: Do not repeat a source's text in `causes` or `message`. Detail in [cli-t006.md](docs/tasks/cli-t006.md).
- [ ] **CLI-T008** test: Guard that no code hands anyhow a boxed typed error.
  Detail in [cli-t008.md](docs/tasks/cli-t008.md).
- [ ] **CLI-T011** fix: Print a nested parser error's summary once in `{:#}`.
  Detail in [cli-t011.md](docs/tasks/cli-t011.md).
- [ ] **CLI-T012** fix: Say which code decides where a caller strips a parser error's layer.
  Detail in [cli-t012.md](docs/tasks/cli-t012.md).
- [ ] **CLI-T013** test: Guard that no code rewords a `VerificationError` without its `detail`.
  `message` and `problem.detail` are public fields, and `with_message`
  (CRL-T060) is crate-private behind `retrieval`; an assignment to `message`
  compiles and only a spec case that reaches it shows the stale `detail`.
  Found in PR #132's review.
- [ ] **CLI-T016** test: Apply the no-panic lints to `src/crl.rs` and `src/roots.rs`.
  CLI-T003 (PR #186) linted the CLI's own modules and LIB-T023 parts of the engine; the application's CRL source and root loader have neither the lints nor a recorded reason. Apply them, or record each place they cannot hold (found in the audit of task reports, 2026-12-09).
- [ ] **CLI-T017** test: Pin that a Unix-socket input is `read_failed` with `io_kind` `other`.
  docs give EOPNOTSUPP for a socket on macOS (LIB-T020, PR #182) but no test opens one on either OS; only the errno-to-name mapping is unit-tested (found in the audit of task reports, 2026-12-09).

### DOC

- [ ] **DOC-T007** docs: Keep public API and decision documentation current. Add
  compiling examples for parse-only and explicit trusted verification, feature
  combinations, and error handling. Update stale source paths in the comparison
  document; keep format limits, CLI help, README tables, architecture, and tests
  aligned. External comparisons retain pinned revisions and stated evidence limits.
  CRL applicability, distribution-point and competing-evidence rules live in
  one table cell of `docs/validation-time.md` (the CRL row), which is hard to read
  and to cite. Move it to its own document with one rule per line and its
  pinning cases, and link it from the README and from docs/boundaries.md, which describe CRL handling only in general terms.
- [ ] **DOC-T020** docs: Record architecture and process decisions in an `ARCH-` index.
  The behavior rules are numbered, sourced entries; the architecture and process ones (own path builder, engine/application split, no OpenSSL, absent values omitted, one OID reader, the development cycle) are a line of docs/architecture.md or AGENTS.md with their reasons in PRs and the owner's answers. Detail in [doc-t020.md](docs/tasks/doc-t020.md).
  Waits for CLI-T001, INSPECT-T001 and MSI-T001.
- [ ] **DOC-T031** docs: Say where the calls made without asking are listed for the 1.0 gate.
  docs/release.md, "Before 1.0.0", has the owner review each of them; they are in each PR's description under
  "Decided without asking", or `decided_without_asking` of its form. Say how DOC-T012 collects them.
- [ ] **DOC-T033** docs: Say that a pull request's title says what changed and keeps the task ID.
  Owner decision (PR #375): "say what change but keep task id in title" (2026-12-23), typed by the owner, who picked no option. Changes
  "Task IDs" above. Detail in [doc-t033.md](docs/tasks/doc-t033.md).
- [ ] **DOC-T035** docs: Say how a pull request stacked on another lands, and who notices one that conflicts with main.
  The cold-start audit of DOC-T027 found neither stated.
- [ ] **DOC-T036** docs: Close the coordinator's gaps that the cold-start audit of PR #349 found.
  In-flight and stopped sessions, the release gate, merge reports and what may run together; the list is in
  [doc-t036.md](docs/tasks/doc-t036.md).
- [ ] **DOC-T037** docs: Close the gaps a session taking a task met in the cold-start audit of PR #349.
  Commands a skill needs and lacks, and the review's level; the list is in
  [doc-t037.md](docs/tasks/doc-t037.md).
- [ ] **DOC-T041** docs: Say what jsign commit cf5d2ce is, where documents call it 7.6.
  The 7.6 tag is edc7b87 and is not its ancestor: cf5d2ce is a later `master` commit, "Merged Jsign 7.6
  changes from the 7.x branch". From DOC-T032's review.
- [ ] **DOC-T044** docs: Hold each open task in a file of its own (owner decision: the skill steps the move replaces).
  Owner decision (PR #383): "One file per task (Recommended)" (2026-12-23): the list and the next number are
  derived from the files, and the milestone file goes. Detail in [doc-t044.md](docs/tasks/doc-t044.md).
- [ ] **DOC-T046** docs: Say in a skill when a change raises the harness's version.
  No skill or check makes a session read the rules of `docs/harness.md` for the version and for the history's
  answered rows. Detail in [doc-t046.md](docs/tasks/doc-t046.md).
- [ ] **DOC-T048** docs: Add the checks the LIMIT-T052 review named (owner decision: some items change a skill).
  Candidates for its session to weigh, some held in part by other tasks and some asked first. Detail in
  [doc-t048.md](docs/tasks/doc-t048.md).
- [ ] **DOC-T049** docs: Close the gaps the cold-start audit of PR #382 found outside its change (owner decision: some items change AGENTS.md or what a skill asks).
  How tasks are ordered and a claim is given up, what a scope and a report must hold, and rules two texts give differently; the list is in
  [doc-t049.md](docs/tasks/doc-t049.md), which says which items are asked first.
- [ ] **DOC-T050** docs: Check a change's new sentences against the code before a review.
  A review that finds wording alone costs as much as any; one read of the sentences before it may spare
  several. Detail in [doc-t050.md](docs/tasks/doc-t050.md).
- [ ] **DOC-T054** docs: Shrink the user and how-to documents to what no test holds.
  Which documents, and what is stale in them, is in [doc-t054.md](docs/tasks/doc-t054.md).
- [ ] **DOC-T058** docs: Add what the sessions of 2026-12-24 reported about reviews (owner decision: some items change how a change is reviewed).
  What a rule-text or workflow change does before its review; what a
  reviewer subagent needs. The items are in [doc-t058.md](docs/tasks/doc-t058.md).
- [ ] **DOC-T061** docs: Say whether something a task's text lacks is a gap or a document nit (owner decision: it changes a skill).
  `review-loop`, "Stop", goes on while a gap is left, and calls a wrong count, name or link in a task text a document nit. In PR #436 the reviewer
  called a measured input left out of a task's text a gap, and the session a nit (ledger row 2).
- [ ] **DOC-T062** docs: Say who cuts what when two pull requests add words to one task document at its listed length.
  PRs #397 and #422 each cut notes of finished steps from one table of `limit-t027.md`, listed at 11,401 words (the file had 11,398 before #397), and #422's
  rebase put that table together by hand. `docs/harness.md`, "Size limits", says what to cut, not who cuts it.
- [ ] **DOC-T063** docs: Say four things the first sessions under the new forms had to guess.
  Whether a tasks-only pull request opens as a draft; that a task added outside a follow-up takes its class by coordinate-release, "The lines" (`take-task` sends a follow-up alone there);
  that an entry's title line is one of its "three lines" (`long_entries`); and which lines end a description: the form shows one, `is_attribution` takes more.
- [ ] **DOC-T065** docs: Say what a trim does when a source does not fit the word limit, or an entry is wrong on main.
  `docs/decisions.md`, "Length and shape", says never to cut a source and gives 250 words: PR #435 could not keep both.
  It also found a Decided entry wrong on main: say whether a trim corrects it with the owner's answer, or opens a task.
- [ ] **DOC-T066** docs: Say whether a head red from main's own failure rebases once main is repaired.
  `pr-maintenance` has a rebase only when GitHub reports a conflict. PR #462 had none and rebased over #459, the repair
  of main's width check, so that its CI could pass. Waits for BUILD-T070, which changes that sentence.
- [ ] **DOC-T068** docs: Decide whether one prompt may take the owner's open questions past three (owner decision).
  `coordinate-release` allows three open at once and `owner-question` up to four in one prompt, which the coordinator
  cannot count before it is asked. Cap a prompt, or say that the limit only holds back new sessions.
- [ ] **DOC-T069** docs: Say how a session shows a macOS-only effect before a merge (owner decision: runner minutes).
  No pull request runs the macOS job. The session of PR #465 started `ci.yml` by hand on its branch; only
  docs/release.md names that step, and docs/fuzzing.md limits it for the fuzz workflow (owner, 2026-12-23).
- [ ] **DOC-T070** docs: Class the cut of a true sentence that restates a test (owner decision: when a review stops).
  By `review-loop`, "Stop", it corrects no fact, so it is wording and the review stops; it is also a small point in
  a document, so a document nit and one more review. PR #465's last push. Ask with DOC-T061.

### BUILD

- [ ] **BUILD-T027** build: Release 0.4.0, the release where every verdict names its reason (owner decision).
  The milestone: every case names a decision, every index is numbered, the
  limbo class-4 and PKITS fail-closed rows are decided, and the known contract
  changes are made before the 1.0 freeze. Its exit criteria, workstreams and
  order of work are in [build-t027.md](docs/tasks/build-t027.md).
- [ ] **BUILD-T009** build: Build reproducible release artifacts in CI (owner
  decision). On a `v*` tag, build the runtime-tested Linux and macOS targets
  twice from different paths, fail on differing digests, and upload archives
  with `SHA256SUMS`. Whether a release ships binaries at all is this decision
  (0.2.0 and 0.3.0 did not), and the job needs `contents: write`.
  Detail and the proposed workflow in [build-t009.md](docs/tasks/build-t009.md).
- [ ] **BUILD-T011** build: Install `thumbv7em-none-eabi` in CI's `package` job.
  Without it `make package-check` skips the packaged engine's no_std builds there (BUILD-T010); the job's
  `dtolnay/rust-toolchain` step needs `targets: thumbv7em-none-eabi`.

### LIB

- [ ] **LIB-T033** refactor: Decide what to narrow in the path builder's and CRL reader's dependencies on the rest of the engine.
  After LIB-T032: for each of a budget interface, the report conversion out of `error.rs`, `PathBuilder`'s `anyhow` signatures, `not_before`/`not_after` and the other names `UNITS` lists as taken from `trust` by `super::`, the differentials' reach and the second DER reader, open a refactor task or record in a decision entry why it stays; it refactors nothing itself. Detail in [lib-t033.md](docs/tasks/lib-t033.md).
- [ ] **LIB-T034** refactor: Decide whether the path builder and CRL reader become a package of their own (owner decision).
  After LIB-T032 and LIB-T033 show the cost; it changes AGENTS.md's two-package architecture. Detail in [lib-t034.md](docs/tasks/lib-t034.md).
  Waits for LIB-T033.
- [ ] **LIB-T035** test: Show the spec runner's log-record checks failing where they should.
  `execute` in `tests/spec.rs` compares a case's logged run with its pinned run six ways (exit code, stdout, stderr, CRL requests, certificates asked about, source problems), and no test fails if one comparison is broken; and `single_quoted_words_emptied` sets aside a Debug name in single quotes (`'InvalidSignature'`), a shape no record writes today. Found in PR #289's round 11 (LIB-T026).

### INSPECT

- [ ] **INSPECT-T003** fix: Decide whether `parse` detects the input format when `--format` is not given (owner decision).
  Today it runs the PE parser, so a security catalog or text file is `invalid_pe`
  "missing MZ" where `verify` reports `unsupported_format` (`parse-pe-catalog`,
  CLI `format-detection`). Detecting could turn a rejection into a successful
  inspection (`parse-pe-catalog` would exit 0), so it is asked first (AGENTS.md,
  "Ask the owner first"). From CAT-T002.

### ALG

- [ ] **ALG-T009** fix: Read the valid DER OIDs in a certificate or CRL that const-oid cannot hold.
  Owner decision (2026-12-10, Claude conversation, ALG-T008; recorded in PATH-033): read any valid
  DER OID in a certificate or CRL exactly, as OpenSSL and Bouncy Castle do; a reject-to-accept move, approved.
  x509-cert refuses the whole certificate or CRL for a valid DER OID (X.690 8.19) of
  fewer than three or more than 39 content octets, with a first sub-identifier of
  120 or more, or with an arc of five octets whose last is 0x10 or more or of six
  or more, in an AlgorithmIdentifier, a name attribute's type or an extension id,
  because its `ObjectIdentifier` holds at most 39 octets. Reading them needs a
  decoder that holds an OID as its octets in place of x509-cert's (an own
  certificate and CRL model, or one of x509-cert's types with a wider OID; the
  engine reads x509-cert's types in `trust.rs` and its modules and in `report.rs`), and the
  `oid::certificate_from_der` and `oid::crl_from_der` boundary is where it goes.
  The fixtures `bad-cert-oid-{short,long,root-2,six-octet-arc}.exe` and their
  `path-033-name-oid-*-const-oid-refuses` cases pin today's refusal only: their certificates are rewritten and
  not re-signed, so they would fail on signature once read. This task builds re-signed fixtures with a matching
  root, one per class and position (an algorithm, a name attribute, an extension id) and for a CRL, and flips the cases to accepted.
  From PR #238 (ALG-T008).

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

### CMS

- [ ] **CMS-T007** refactor: Move CMS-006's countersignature contentType
  diagnostics to their own entry. CMS-006 (Decided, acceptance) also states the
  `details.reason` values `countersignature_content_type_not_allowed` and
  `countersignature_content_type_not_id_data`, and the cases pinning them carry
  CMS-006; a rule with both sides is two entries, as TSA-003 (acceptance) and
  TSA-009 (diagnostics) are, so renaming a reason does not touch a Decided
  acceptance entry. Add an Observed diagnostics entry, retag those cases and
  leave POLICY-006 to report the option only (found in PR #190).

### PE

- [ ] **PE-T003** test: Extend PE layout evidence before broadening support. Cover
  PE layouts, page sizes and certificate placement, and add a case for each PE
  rule no case pins yet. Detail in [pe-t003.md](docs/tasks/pe-t003.md).
- [ ] **PE-T004** fix: Decide skipped WIN_CERTIFICATE entries (owner decision). PE-004 rejects
  entries Microsoft's documents allow and osslsigncode and jsign skip. Detail
  in [pe-t004.md](docs/tasks/pe-t004.md).
- [ ] **PE-T007** docs: Reindex the PE index so Decided PE-008 comes before Observed PE-004 and PE-005.
  The index's Order puts Decided entries before Observed ones within a tier,
  but PE-008 (Decided, tier 1, PR #294) took the next free number after
  Observed PE-004 and PE-005. A reindex PR renumbers them, their cases and
  fixtures; a reindex is the agent's call, decided and reported (AGENTS.md,
  "Ask the owner first").
  Found in PR #294's review.
- [ ] **PE-T008** docs: Trim the PE entries over the word limit.
  They are on `LONGER_ENTRIES` in `tests/spec.rs`; [Length and shape](docs/decisions.md#length-and-shape) says how.
  CMS-T012 corrects some of their sources; either may go first, and the second takes what is left.

### MSI

- [ ] **MSI-T002** test: Audit MSI/MSP CFB and metadata variants. Extend independent
  v3/v4, stream-name/order, FAT/miniFAT, metadata, and legacy/extended-signature
  coverage. Pin duplicate/aliased signature-stream handling and file-time details.
  New layouts need bounded traversal and hash evidence; MSP applicability,
  installation semantics, and patch authorization remain outside verification.

### CAB

- [ ] **CAB-T002** test: Expand CAB envelope interoperability (owner decision). Add independent
  reserve/padding/hash-range cases. Consider CAB layouts with unambiguous
  hashing rules and producer evidence; multipart handling needs a separate
  design. Include jsign's signature of a per-folder-reserve cabinet (a 20-byte
  header reserve beside a nonempty `cbCFFolder`), which is `invalid_cab` today;
  verifying it would accept what rssig rejects, so it is an owner question.
- [ ] **CAB-T004** fix: Decide whether a CAB header reserve with empty structures and zero padding is unsigned.
  jsign's `mscab/sample4.cab` (makecab `ReservePerCabinetSize=6144`: `cbCFHeader` = 6144, all zero) is
  `invalid_cab` today; jsign and relic read it as an empty signature reserve,
  osslsigncode refuses it. See the Note of CAB-003 in
  [docs/cab-decisions.md](docs/cab-decisions.md).
- [ ] **CAB-T006** test: Pin a makecab-produced folder-reserve cabinet.
  Build one with makecab from jsign's `mscab/sample3.ddf` directives
  (`ReservePerFolderSize=128`, MSZIP) over inert, freely licensed content and
  pin it `unsigned` beside the synthetic `unsigned-cab-folder-reserve-128.cab`;
  makecab is Windows tooling. Waits for TEST-T013. Never commit
  `sample3.cab`, which packs Microsoft's MORE.exe.
- [ ] **CAB-T007** test: Pin a continuation-marker iFolder in a cabinet with 0xFFFE or more folders.
  The walk rejects iFolder 0xFFFD to 0xFFFF whatever `cFolders` is, guarded
  only by an in-memory engine test: such a cabinet needs a folder table of
  0xFFFE * 8 = 524,272 bytes, more than twice the 204 KB
  `limit-containers-65.msixbundle` (LIMIT-003's `containers` case) and past the 128 KiB fuzz input limit the
  Makefile sets (`FUZZ_FLAGS`).
  Decide whether to commit a fixture that size, or how else to pin it in
  `tests/cases.json`, signed and unsigned.
- [ ] **CAB-T008** test: Pin in `tests/cases.json` the CAB layout checks that only Rust tests hold.
  Find them by dropping each check of CAB-003, CAB-004 and CAB-005 in turn and running
  `cargo test --locked --test spec`: one that still passes needs a narrowly changed
  fixture and case. Known, on a cabinet with a signature reserve: the version, the
  reserved header fields, a flag other than PREV_CABINET, iCabinet, a per-folder or
  per-datablock reserve beside the signature reserve, the reserve's own structure lengths
  and trailing fields, the table walk but for the first folder's data offset, CAB-004's
  content type and its bound of one value beside the data type, and CAB-005's bound,
  seven zero bytes accepted and eight rejected. The Rust tests are those these three
  entries name.
- [ ] **CAB-T009** docs: Read Microsoft's KB 287547 for the OID of the CAB data type and cite it in CAB-004.
  CAB-004 says no page on learn.microsoft.com names a data type for a cabinet
  (searched 2026-12-24). A search result says the withdrawn article KB 287547,
  "Object IDs associated with Microsoft cryptography", lists SPC_CAB_DATA_OBJID;
  only a third party's mirror was found, and it was not read. If the article says
  so, cite it with a copy's URL; it can name the OID, not a check, so the rule stays.
- [ ] **CAB-T010** docs: Trim the CAB entries over the word limit.
  They are on `LONGER_ENTRIES` in `tests/spec.rs`; [Length and shape](docs/decisions.md#length-and-shape) says how.

### NAVX

- [ ] **NAVX-T002** test: Expand NAVX envelope interoperability. Add independent
  envelope/back-pointer cases. NAVX payloads remain opaque, and signature
  success does not imply extension validity or installability.
- [ ] **NAVX-T004** test: Read the SIP identity of a NAVX file signed outside Microsoft's build.
  NAVX-003 rests on Microsoft's own build: no partner's file was read, and none SignTool or the Sign CLI signed
  with NavSip.dll. Read one from a public source, and whether rssig verifies it. A field NAVX-003 refuses: the owner.

### PS

- [ ] **PS-T002** test: Expand PowerShell signature encoding evidence. Cover
  BOM/newline, terminator, comment delimiter, Unicode, and duplicate-block
  behavior across PowerShell and PowerShell XML. Pin unsupported legacy
  encodings before adding decoders. No script execution, XMLDSig substitution,
  DTD/entity fetching, or script execution-policy claims.
- [ ] **PS-T004** docs: Correct what PS-006 says jsign reads without a byte order mark.
  Its command line passes no encoding, and PowerShell XML is then UTF-8, as WSH-002 says of a `.vbs`; Windows-1252
  is what `--encoding UTF-8` gives (`SignableScript.java:93-109`). Check the entry's argument again. Found in WSH-T001.

### WSH

- [ ] **WSH-T002** test: Expand WSH signature encoding evidence. Cover
  BOM/newline, terminator, comment delimiter, Unicode, and duplicate-block
  behavior across WSH scripts. Pin unsupported legacy encodings and
  encoded-script behavior before adding decoders. No script execution,
  DTD/entity fetching, or script execution-policy claims.
- [ ] **WSH-T003** fix: Decide whether to accept scripts a source writes or signs and rssig refuses (owner decision).
  Beyond ASCII with no byte order mark: jsign signs as UTF-8 or, as it says signtool does, Windows-1252 (WSH-002). A
  `.wsf` of a `<package>`, or raw `<` or `&`, as Microsoft writes (WSH-005). A `.js` osslsigncode signs (WSH-006).

### RDP

- [ ] **RDP-T003** test: Extend RDP scope mappings only with evidence. Maintain
  display-name/key/type mappings and canonicalization tests. Unknown signed scope
  entries continue to fail; unscoped properties remain explicitly unsigned.
  More settings/encodings or nested signatures need isolated fixtures and a
  documented rules; never open fixtures in an RDP client.
- [ ] **RDP-T008** fix: Decide whether to accept RDP settings that a source writes and rssig refuses (owner decision).
  Names with a hyphen, two of which `signscope` may name (RDP-002), and with a capital: `SmartRawPrinters:s:<value>`
  (RDP-004). Type `i` for the two scoped RemoteApp settings that RDP-002 names, as Microsoft writes them.
- [ ] **RDP-T009** test: Pin in `tests/cases.json` the RDP checks that only Rust tests hold.
  Each needs a narrowly changed fixture and a case: list them by removing or loosening each check of the `RDP-` entries
  and of CMS-021 (token signer, countersigner) in turn and running `cargo test --locked --test spec`.
- [ ] **RDP-T010** fix: Decide whether an unsigned `alternate full address` beside a signed `Full Address` is refused.
  rssig lists it as unsigned (RDP-001), though it may name the host connected to; nfedera/rdpsign adds a signed one to
  "prevent hacks via alternate full address". Look first for what Microsoft's client does with it.
- [ ] **RDP-T011** docs: Read two Microsoft pages on RDP signing and check RDP-001, RDP-002 and RDP-003 against them.
  Not reachable on 2026-12-24: TechNet's ee216791 and the Ask the Performance Team post "Unknown publisher", part two
  (373416). They may give the OID of the RDP Signing certificate, or say what `signscope` covers.
- [ ] **RDP-T013** fix: Decide whether `signscope` may name `RedirectWebAuthn` and `EnableRdsAadAuth` (owner decision).
  Both are `unsupported_rdp_scope` (RDP-002). RAWeb signs them, type `i` (82d30f15, `RdpSignableProperties.cs:59-60`),
  and its `Sign_MatchesRdpSignExeOutput` expects the first of `rdpsign.exe`: rssig may refuse what Windows signs today.

### APPX

- [ ] **APPX-T002** test: Audit AppX edge cases and rule gaps. Extend
  ZIP64/descriptors, compression/block boundaries, filename collisions, namespace
  parsing, publisher DN comparison, and bundle child identity/signature cases.
  Evaluate Unicode names and additional manifest/bundle profiles individually
  with producer evidence and aggregate budgets. Keep unsupported external/stub/
  nested bundles explicit; deployment selection and Windows Store acceptance
  are not established by package integrity.
- [ ] **APPX-T007** fix: Decide whether an AppX manifest Publisher may hold a literal backslash or a newline (owner decision).
  Microsoft's Publisher pattern reads `\` in a value as a character, and
  Windows does not quote one, but rssig refuses a backslash anywhere since
  APPX-T006 (the owner rejected backslash escapes). A value with a newline
  (LF), or a CR Windows would quote, has no spelling rssig reads
  (docs/appx.md); relic reads a newline, or a CR in a value it quotes,
  quoted, and otherwise a CR at an edge unquoted. A signer whose
  subject holds either cannot match. Reading them accepts more. From APPX-T006.
- [ ] **APPX-T009** fix: Decode a name attribute as text only when it holds its string type's characters.
  `attribute_text` (`engine/src/report.rs`) accepts any UTF-8 for IA5String, PrintableString, NumericString and VisibleString, and UTF-16 surrogates in a BMPString, so a Publisher `CN=é` matches an IA5String holding `c3 a9`. A fixture with an out-of-alphabet value. From LIB-T015 review.
- [ ] **APPX-T008** fix: Never match a manifest Publisher value to a signer attribute that is not a string.
  An undecoded signer value is compared as `<der Debug tag>:<hex>`, so a Publisher spelled that way matches it (a UniversalString too, PATH-034: `Tag(0x1c: UniversalString):<hex>`).
  Detail: [docs/tasks/appx-t008.md](docs/tasks/appx-t008.md). From APPX-T006 review.

## P3 — Additional capabilities requiring separate design

### CRL

- [ ] **CRL-T117** feat: Add an option that refuses a CRL without nextUpdate.
  CRL-002 makes such a CRL current however old it is (owner, CRL-T098), so a
  replayed old one never goes stale. An opt-in `VerifyOptions` field and CLI
  flag would make it unusable instead, for users who prefer failing closed;
  default unchanged. It changes the CLI and library contract (a migration note). Files
  timestamped under Microsoft's Time-Stamp PCA 2010 (`MicTimStaPCA_2010-07-01.crl`,
  no nextUpdate) then fail revocation, so the docs say so. The owner declined a
  general maximum CRL age (2026-12-10). After 0.3.0.
- [ ] **CRL-T031** feat: Add OCSP with explicit evidence rules (owner decision). Require responder
  authorization, signature/freshness checks, issuer/serial binding, and tested
  unknown/revoked/error behavior. Define interaction with CRLs, caches, offline
  operation, and timestamped verification. Network failure must not silently
  become good revocation status.
  OCSP follows the path-builder switch (PATH-T029), per the owner's PATH-T024
  decision (PR #123).

### PATH

- [ ] **PATH-T005** feat: Add bounded AIA issuer retrieval (owner decision). Extend the retrieval
  boundary to missing intermediate certificates, always as untrusted candidates,
  never new trust anchors. Define pre-trust destination discovery, loop/work
  limits and provenance. HTTPS transport and persistent caching also remain
  separate follow-ups requiring a decision and dependency review.

### ALG

- [ ] **ALG-T003** feat: Add RSA-PSS where interoperability justifies it (owner decision). Specify
  digest/MGF/salt/trailer parameters and rules for CMS, certificates, CRLs, and
  timestamps independently. Add good/bad parameter and key fixtures and audit
  RustCrypto/webpki support; never reinterpret PSS as v1.5.

### CAT

- [ ] **CAT-T001** feat: Add catalog signature and membership verification (owner decision). Verify
  trusted catalog signatures and target membership separately. Design standalone
  catalogs first, then explicitly wire AppX CodeIntegrity catalogs into reports
  if supported. Until then retain `signature_verified: false` for package-hashed
  embedded catalogs. `verify` already names a standalone catalog
  (`unsupported_format`, `details.recognized_format: security_catalog`, CLI
  `format-detection`); this task replaces that rejection.

### P7S

- [ ] **P7S-T001** feat: Design generic detached signature verification (owner decision). Specify
  how a sidecar binds to supplied content, format/SIP selection, CMS profile,
  algorithms, trust, timestamps, and revocation. Reuse the engine while keeping
  RDP canonicalization separate. Parsing a `.p7s` alone must never be presented
  as verification of an unspecified file.

### POLICY

- [ ] **POLICY-T011** feat: Add presets that bundle the legacy options for signatures of an era (owner decision).
  The owner's rule of thumb ([Defaults and legacy options](docs/policy.md#defaults-and-legacy-options),
  2026-12-09): a signature made today verifies with no option, a legacy one
  needs each legacy option named until presets exist, such as `--preset
  legacy` or `--preset 2010`. Design the presets: what each era enables
  (`--allow-sha1`, `--allow-countersignature-content-type`, later ones), how the
  result reports a preset and the options it set, and how a preset combines
  with explicit options. Detail in [policy-t011.md](docs/tasks/policy-t011.md).

## Deferred and outside the current verification scope

- [ ] **TEST-T013** test: Add a Windows oracle integration (owner decision). Deferred at the
  user's request. Do not add a Windows/SignTool/WinVerifyTrust runner as part of these
  tasks. If explicitly resumed, pin tool/OS versions, roots, time, revocation/
  network configuration, and behavior differences; replay captured expectations
  locally without native verification in the engine.
- Signing, installation, execution, patch applicability, device/deployment policy,
  Windows-specific trust/distrust lists, and full Windows policy parity are not
  implied by this roadmap. Add them only through a separately agreed scope.
