# BUILD-T027 build: Release 0.4.0, the release where every verdict names its reason

Task detail for **BUILD-T027** in [TODO.md](../../TODO.md), which keeps the
ID, title and checkbox. Asked for by the owner on 2026-12-15 in the Claude
conversation ("design 0.4.0 milestone"), after 0.3.0 (BUILD-T026, PR #259).
This document is the milestone: what 0.4.0 must contain, what it may
contain, what it leaves out, and which answers it needs from the owner. It
sets the scope only and gives no answer the owner has not given: the session
that takes an ask-first task asks it then, with the `owner-question` skill
(owner, 2026-12-15).
The owner chose, one by one on 2026-12-15, to name seven more tasks in the
scope: POLICY-T006, TEST-T014, CLI-T018, CRL-T035, CRL-T034, DOC-T020 and
POLICY-T007. The same day it added the follow-ups TEST-T047 (from TEST-T014),
BUILD-T028 (from BUILD-T023) and DOC-T023 (from DOC-T018), and CMS-T008 and
CMS-T009, which the multi-signer research for POLICY-T007 found; then the
follow-ups ALG-T010 and ALG-T011 (from ALG-T002) and TIME-T011 (from
APPX-T003). Last that day it added the
twelve tasks of its audit of every decision entry and widened CMS-T009 with
a thirteenth finding: TIME-T012, TSA-T012, CRL-T126, CRL-T127, PATH-T054,
CMS-T010, CMS-T011 and PE-T005 change a rule; TIME-T013, CRL-T128, PATH-T055
and CMS-T012 correct the entries' records. Later that day it named nine
follow-ups found in this milestone's own work: TRUST-T004 and TRUST-T005
(from TRUST-T002), TSA-T013 (from TIME-T012), PATH-T057 (from PATH-T040),
PATH-T058, PATH-T060, CRL-T130 and CRL-T132 (from PATH-T040 and CRL-T126),
and DOC-T024 (from the review-loop change, PR #286), and asked for
BUILD-T030, which stops CI posting the coverage report on pull requests
(finished in PR #301). On 2026-12-16 it asked for LIMIT-T027, the
redesign of rssig's limits after OpenSSL and Bouncy Castle (PR #322). It
left the scope of the other follow-ups to the coordinating session (owner,
2026-12-15: "you should decide if task should be in 0.4.0"); a task whose
rule is ask-first is still asked by the session that takes it. Both lists
are in [workstream E](#e-follow-ups-found-in-040s-own-work). The release
itself follows [docs/release.md](../release.md#release-checklist), as 0.3.0 did.

## Where 0.3.0 leaves rssig

Measured on `main` 96db899 (2026-12-15):

- **223 open tasks**: 85 in P0, 89 in P1 tests and specification, 23 in P1
  CLI and distribution, 18 in P2, 7 in P3 and 1 deferred.
- **781 of 1,608 cases (49%) name no decision.** `tests/decision-claims.json`
  holds them under a candidate rule of an index until an entry exists.
  AGENTS.md ("Pinned expectations", rule 1) says every pinned result needs a
  reason, and the 1.0 gate (DOC-T012) reviews entries, so a case with no
  entry is a verdict the gate cannot review.

  | Index | Claimed cases | Task |
  | --- | --- | --- |
  | `WSH-` | 118 | WSH-T001 |
  | `APPX-` | 101 | APPX-T001 |
  | `CRL-` | 89 | CRL-T027 |
  | `PS-` | 72 | PS-T001 |
  | `CLI-` | 55 | CLI-T001 |
  | `RDP-` | 53 | RDP-T002 |
  | `MSI-` | 50 | MSI-T001 |
  | `CAB-` | 38 | CAB-T001 |
  | `TIME-` | 27 | TIME-T004 |
  | `ALG-` | 26 | ALG-T002 |
  | `INSPECT-` | 25 | INSPECT-T001 |
  | `TSA-` | 25 | TSA-T003 |
  | `PATH-` | 22 | PATH-T004 |
  | `LIMIT-` | 20 | LIMIT-T005 |
  | `NAVX-` | 20 | NAVX-T001 |
  | `POLICY-` | 20 | POLICY-T002 |
  | `TRUST-` | 20 | TRUST-T002 |

- **rssig's own path builder decides alone** since PATH-T029, but the
  [x509-limbo triage](../limbo.md#fail-open) still lists 20 class-4 rows,
  "inherited from webpki" (19 in its fail-open table, one in its name-only
  table): PATH-T033 (7), PATH-T034 (5), PATH-T032 (3), ALG-T004 (2),
  PATH-T035, CRL-T090 and CRL-T091 (1 each). With webpki only a
  test-time cross-check, "webpki accepts it too" is no longer a reason. The
  [PKITS triage](../pkits.md#fail-closed) has the other side: valid paths rssig
  rejects, 17 fail-closed tests waiting on PATH-T052 (1), PATH-T036 (2),
  PATH-T040 (5), PATH-T041 (1) and CRL-T092 (8).
- **The 0.3.0 cycle** was about 95 merged PRs (#165 to #259) between
  2026-12-03 and 2026-12-15, many of them tasks found along the way. This
  milestone named about 88 tasks without [workstream
  E](#e-follow-ups-found-in-040s-own-work) and about 155 with it, some of
  them small, and leaves room for the same kind of found work.

## Goal

0.4.0 makes the 1.0 gate a review rather than a writing exercise. Every case
names a decision entry, every index is numbered, every certificate and CRL
rule that the conformance suites find open is decided by rssig rather than
inherited, and the contract changes the backlog already knows of (members,
codes, what an error names) are made while incompatible changes are still
free. 0.4.0 adds no format, algorithm, network capability or option.

## Exit criteria

0.4.0 is released when all of these hold, not on a date:

1. No case is claimed in `tests/decision-claims.json`: every case in
   `tests/cases.json` names a decision, and TEST-T044 checks that its ID
   starts with that decision's prefix and number. TEST-T014, TEST-T047 and
   CLI-T018 are finished. TEST-T046 is answered, and
   when the answer is yes the empty file and its mentions are deleted, as its
   own description says to do.
2. Every index in [docs/decisions.md](../decisions.md#which-index) is
   numbered: none is marked "(skeleton)" and none keeps an "Unnumbered"
   section of candidate rules. DOC-T020 has given the `ARCH-` index its
   entries, and its AGENTS.md step is answered. The record corrections of
   [workstream A](#a-every-case-names-a-decision) step 5 are finished, so
   each entry's Sources say what the references do.
3. The limbo triage has no class-4 row: each is fixed (class 1), allowed by a
   decision entry (class 2) or shown not to apply to code signing (class 3).
   Every PKITS fail-closed row names an entry or an owner's answer; none says
   "a new finding". CRL-T035 and POLICY-T007 are finished, and CRL-T034 is
   finished or, when its decision accepts more, answered like the owner's
   calls of workstream B.
4. Every task of [Workstream C](#c-contract-changes-before-the-10-freeze) is
   finished, and the 0.4.0 changelog opens with "Migrating from 0.3".
5. The [release checklist](../release.md#release-checklist) passes, with the
   MSRV measured again and the WebView2 re-check that 0.3.0's "Known to fail"
   list came from repeated on the same inputs (Microsoft.Web.WebView2
   1.0.4370.26 against the Microsoft roots, `--fetch-crls`), so a rule that
   rejects more is seen on real files. The checklist has no such step today:
   BUILD-T027 adds it, with the inputs and commands, so later releases repeat
   it the same way.
6. Workstream D's guards (BUILD-T023, DOC-T018), their follow-ups
   (BUILD-T028, DOC-T023) and LIB-T032 are finished, and BUILD-T008 and
   DOC-T017 are answered, and finished when the answer is yes.
7. Every other task a workstream below names is finished, or answered where
   this document says the answer is what counts: among them PATH-T009,
   TIME-T008, the reindexes of workstream A step 4, PATH-T016 and PATH-T042.

## Workstreams

Every task keeps its own PR, title and checks (AGENTS.md, "Pre-1.0 flow"
item 3), except that CLI-T001's PR also finishes CLI-T018 and names it in its
commit body (AGENTS.md, "Task tracking"). A PR that may move a verdict carries `make verdict-report`; a PR of
workstream A that only names, numbers or moves entries must move no verdict,
and one that does is wrong.

Workstreams A to D are the plan as this milestone was written, and they
are not kept current as their tasks finish: a few lines say a task was
answered, as PATH-T040's does, but most do not. A task still open has its
entry in [TODO.md](../../TODO.md), and a finished one's record is its PR
and squash commit (AGENTS.md, "Task tracking"). Workstream E, which grows
as follow-ups join it, names the PR of each of its tasks that has finished.

### A. Every case names a decision

Gates exit criteria 1 and 2.

1. **TEST-T044** first: the prefix check, so each later PR is held to it.
   Then TEST-T014 and TEST-T047, which drop or repurpose the ten repeated
   cases, so the numbering does not number cases it then deletes. Then
   PATH-T009 (how
   candidate-path failures are reported) and TIME-T008,
   the entries for the TIME-T002 rules no entry states yet, before the
   numbering, because PATH-T007 in workstream C changes the rule PATH-T009
   records.
2. **Number the 13 indexes**: the 11 skeletons get their first entries, and
   LIMIT and POLICY, which have some, take their remaining claimed cases. One
   PR each, one after another (each rewrites `tests/cases.json` and
   `tests/decision-claims.json`, so parallel PRs only conflict): ALG-T002, TRUST-T002, LIMIT-T005, POLICY-T002, CLI-T001,
   INSPECT-T001, MSI-T001, CAB-T001, NAVX-T001, PS-T001, WSH-T001, RDP-T002,
   APPX-T001. CLI-T001's PR also finishes CLI-T018, renaming the misnamed
   `rfc9457-invalid-arguments` cases once, to their `cli-` IDs, rather than
   twice. Each new entry is Observed unless Microsoft or the references
   settle it (AGENTS.md, "Pre-1.0 flow" item 2), and is audited against every
   index first ("Pinned expectations", rule 7).
3. **Attach the claimed cases** of the numbered indexes: CRL-T027, TIME-T004,
   PATH-T004, TSA-T003. The two cases claimed under the PATH candidate rule
   `unparsed-candidate` are PATH-T019's (workstream C), which decides their
   rule and gives them an entry.
4. **Settle the known reindexes**, each as its own PR: CRL-T080, CRL-T053,
   CMS-T007, CRL-T095 with CRL-T097, CRL-T099, POLICY-T009 and POLICY-T010.
   A reindex is the agent's call (AGENTS.md, "Pre-1.0 flow" item 2, which
   wins over "Pinned expectations" rule 8), unless it changes the rule of a
   Decided entry that pins acceptance, which is asked first (item 1). The
   entries of CRL-T095, CRL-T097, CRL-T099, POLICY-T009 and POLICY-T010 still
   say they need the owner's approval; the session that takes each judges it
   by item 1, asks when it changes such a rule, and otherwise decides, tells
   and corrects the entry's wording.
5. **Correct the records**: CRL-T128, TIME-T013, PATH-T055 and CMS-T012,
   from the decision audit, and ALG-T011, which cites OpenSSL and Bouncy
   Castle in the `ALG-` entries. Each corrects Sources, "Decided by" and the
   departures an entry leaves unstated, and moves no verdict; a finding that
   would move one is a task of its own in workstream B. Each runs after the
   numbering, attaching and reindex PRs that rewrite its index, so that it
   edits the entries in their final place.
6. **DOC-T020**, after the numbering, so that its audit against every index
   (its step 3) sees the numbered entries and it does not edit the index
   table of `docs/decisions.md` beside them: an `ARCH-` index for the
   architecture and process decisions (the own path builder, the
   engine/application split, no OpenSSL, absent values omitted, one OID
   reader), so that the 1.0 gate has an entry to review for each. Its step
   that links them from AGENTS.md is ask-first. Its development-cycle entry
   depends on BUILD-T022, which 0.4.0 does not name: the session that takes
   DOC-T020 moves that entry into a new task to follow BUILD-T022, and
   finishes DOC-T020 without it.
7. **TEST-T046** last, after every task that numbers or attaches a claimed
   case, PATH-T019 included: delete `tests/decision-claims.json`, its check in
   `tests/spec.rs` and every mention of it, AGENTS.md's "Pinned expectations"
   rule 1 included, which makes it an owner decision.

### B. rssig's builder and CRL reader decide for themselves

Gates exit criteria 3 and 7. Each task but LIB-T032, a guard test, decides
its rule (CRL-T035 and
PATH-T016 only implement an answer). A certificate, CRL or algorithm rule is
compared with OpenSSL and Bouncy Castle ("Pinned expectations", rule 6);
POLICY-T007, CMS-T008, CMS-T009, CMS-T010, PE-T005, PATH-T054 and
TIME-T012, Windows-format rules, follow Microsoft's documents first and then
osslsigncode, jsign and relic (AGENTS.md); the decision audit's crypto rules
(CRL-T126, CRL-T127, CMS-T011 and TSA-T012) follow the RFCs, OpenSSL and
Bouncy Castle. A task with triage rows runs
`make limbo` and `make pkits` and moves them.

- **The agent's calls** (rejecting more): PATH-T032, PATH-T033, PATH-T034,
  PATH-T035, PATH-T042, ALG-T004, CRL-T090,
  CRL-T091, and POLICY-T007 (whether every primary SignerInfo of a bundle
  and its member binds under `--signatures all`). PATH-T016 is already
  answered (PR #143) and only needs the rule stated in PATH-011 and its
  cases; CRL-T035 is answered too (PR #143, 2026-12-01: CRL-008 compares
  issuer names canonically, which rejects more) and only needs implementing.
- **One signer per Authenticode signature**, which Microsoft's Authenticode
  specification states ([cms-t008.md](cms-t008.md#evidence)): CMS-T008
  rejects a SignedData with more than one SignerInfo in every Authenticode
  format, after POLICY-T007, and is asked first because it changes the rules
  of POLICY-002 and CMS-010. For exit criterion 7 its answer is what counts: a
  "no" keeps today's rule and finishes the task;
  CMS-T009, after CMS-T008, requires digestAlgorithms to hold exactly the
  signer's algorithm, the agent's call unless it changes CMS-007's rule. Both
  rest on Microsoft's PE specification, and the other formats need their
  reason recorded; neither is a builder or CRL-reader rule, and they sit here
  as Windows-format rules like POLICY-T007.
- **What the decision audit found** (2026-12-15), each a rule its authority
  states otherwise. The agent's calls, rejecting more: CMS-T009's second
  half (the signed content's digest algorithm matches the signer's, as a
  new entry; written into CMS-007's or PE-001's rule it is asked first) and
  CMS-T011 (an attribute where RFC 5652 forbids it, as a new entry beside
  CMS-009; written into CMS-009's rule it is asked first). Asked first, rejecting
  more but changing a Decided rule: CRL-T127 (CRL issuer names fold US-ASCII
  case only), TSA-T012 (signingTime by RFC 5652's encoding), CMS-T010
  (SignedData version 1) and PE-T005 (unique certificate-table entries), the
  last two after CMS-T008. Asked first, rejecting and accepting more:
  CRL-T126 (a partition CRL matched by every name form RFC 5280 matches;
  today rssig accepts a certificate such a partition revokes, and an
  issuer-named partition would also clear a certificate CRL-009 rejects).
  Asked first, accepting more as Microsoft documents: TIME-T012 (a
  revocation after the timestamp) and PATH-T054 (a chain with no EKU). For
  exit criterion 7 the answer of each asked-first task is what counts, as
  for the owner's calls below.
- **Issuer names on the CRL side**, beside PATH-T040: CRL-T035 above, and
  CRL-T034 (how a fetched CRL is credited to a certificate whose issuer name
  matches only by CRL-041's comparison, which since CRL-T127 (PR #293) folds
  US-ASCII case and white space only, as OpenSSL's does). The session that
  takes CRL-T034 asks first if its answer accepts more.
- **The owner's calls** (accepting more, asked by the session that takes
  each one): PATH-T036 (a self-issued intermediate and RFC 5280's
  exemptions), PATH-T040 (finding an issuer by name comparison; answered in
  PR #277 as PATH-037, which also decided PATH-T048), PATH-T041 (validity
  before 1970), PATH-T052 (reading issuerUniqueID and subjectUniqueID, PKITS
  4.3.6) and CRL-T092 (a CRL signed by another certified key of the issuer).
  For exit criterion 3 the answer is what counts. A "yes" is implemented in
  0.4.0 when its change is bounded, as PATH-T040's was and PATH-T036's looks
  to be. PATH-T041 needs a time decoder that x509-cert lacks, and CRL-T092
  needs CRL issuer-key discovery: either one that is answered "yes" may be
  tracked for after 0.4.0, and its triage row then names the answer and the
  task.
- **LIB-T032** (exit criterion 6), the boundary test of what the builder
  and CRL reader may name, goes first in this workstream, so that its
  changes cannot widen that boundary unseen.

### C. Contract changes before the 1.0 freeze

Gates exit criterion 4. The first group changes a member, a code or what
an error names, which is not additive by
[compatibility](../compatibility.md#how-rssig-changes), so it is cheaper now
than after 1.0. The others change nothing 1.0 freezes (prose, log lines and
stderr never are), but they settle what consumers read beside the contract
before it is frozen, or check the contract itself. Diagnostics are the
agent's call (AGENTS.md, "Pre-1.0 flow" item 2).

- JSON result and errors: ALG-T010 (`weak_algorithm` for a SHA-1
  SignerInfo digest and timestamp imprint), APPX-T003 (`AppxReport.kind` required), LIB-T031
  (no `null` through a `Value` detail), CLI-T002 (precise failure
  classifications), CRL-T020 (which certificates `unknown_status` names), PATH-T007 (the keyCertSign rejection per candidate path), PATH-T019
  (whether an unparsable embedded certificate is blamed), POLICY-T008 (the
  bundle's outcomes on a bundle-binding `appx_publisher_mismatch`).
- Prose, logs and stderr: CLI-T006 (no repeated source text in `causes` or
  `message`), CLI-T011 (a nested parser error's summary once), LIB-T026 (log
  lines without Rust `Debug` text), CLI-T015 (say on stderr why the binary
  exits 2), TIME-T011 (the stale `lifetime_signing` default in
  `docs/validation-time.md`).
- Verification states: POLICY-T006 pins every cell of the
  [verification-state table](../compatibility.md#verification-states) that no
  case pins yet, since 1.0 freezes the members that tell the states apart.
- Specification: TEST-T003 (`cases.json` against its schema, and whether the
  report schemas suffice for another implementation), so the portable
  specification is checked before it is frozen.

### D. Release engineering

Gates exit criterion 6, with LIB-T032.

- **BUILD-T023** (`cargo doc` with `-D warnings`) and **DOC-T018** (every
  Markdown link and anchor checked) early: workstream A rewrites the decision
  documents, and a renamed heading breaks links silently today.
- **BUILD-T028** (`cfg(test)` documentation under `-D warnings`) and
  **DOC-T023** (the link check's assumptions confirmed against GitHub's
  rendering), the follow-ups of those two guards.
- **BUILD-T008**, the MSRV CI job (an owner decision: a CI change).
  [Release support](../release.md#supported-toolchain) says nothing catches a
  newer language feature in our own code; the release re-measures by hand.
- **DOC-T017**, GitHub private vulnerability reporting: a repository setting
  only the owner can turn on.
- **BUILD-T027** last: the release, as BUILD-T026 did, a GitHub tag with
  source only.

### E. Follow-ups found in 0.4.0's own work

Gates exit criterion 7. Each was found while working on this milestone,
except BUILD-T030 and LIMIT-T027, the owner's own requests, and each keeps
its own PR. A task whose answer may make rssig accept more, change the rule
of a Decided entry that pins acceptance, or change AGENTS.md or a skill is
asked first, by the session that takes it (AGENTS.md, "Pre-1.0 flow" item
1), and so is a CI change, which the owner reserved
([release.md](../release.md#proposed-ci-jobs)). For exit criterion 7 the
answer of an asked-first task is what counts, as in workstream B: a "no"
finishes the task, and a "yes" is implemented in 0.4.0 when its change is
bounded and may otherwise be tracked for after 0.4.0. TSA-T013 and DOC-T024,
answered before this list was written, finish in 0.4.0; TSA-T013 finished in
PR #295 and DOC-T024 in PR #300.

- **Named by the owner:** TRUST-T004 (pin the TRUST- loading rules in cases;
  finished in PR #284), TRUST-T005 (PEM line width and whitespace; asked
  first, answered "1 A", read what both OpenSSL and Bouncy Castle read and
  no more, and finished in PR #303, TRUST-009), TSA-T013 (a TSA certificate
  revoked after the token's time for a reason RFC 3161 section 4 keeps,
  after TIME-T012; finished in PR #295), PATH-T057 (a BMPString or
  UTF8String name that is no Unicode text; asked first, answered "1 A",
  refuse such a name as OpenSSL does, and finished in PR #319, PATH-040),
  PATH-T058 (self-issued judged from the names as written; finished in
  PR #319 as unreachable once PATH-040 refuses such a name), PATH-T060 (a
  distribution point with neither a name nor a cRLIssuer; finished in
  PR #309, which added PATH-038 and left CRL-010's and PATH-013's rules as
  they are), CRL-T130 (a distribution point name x509-cert cannot decode;
  asked first, because failing closed and letting such a name decide each
  change CRL-013's rule, and CRL-010's rule or note, and the second accepts
  more), CRL-T132 (a partition named relative to its issuer; asked first),
  DOC-T024 (whole-PR review rounds for a change pushed after the tenth
  round, which changes AGENTS.md, the review-loop and pr-maintenance skills
  and the glossary; finished in PR #300), BUILD-T030 (no coverage comment or
  check on pull requests; finished in PR #301, where the owner's request
  also answered the CI reservation), and LIMIT-T027 (remove the
  per-verification budget, which no reference has, as part of moving rssig's
  limits to ones OpenSSL or Bouncy Castle also has; the owner answered its
  accepting more on 2026-12-16 ("some existing limitation/crl decision flip
  is acceptable if that make things easier for the future", "ok go") and its
  measured cost on 2026-12-22: one count stays as rssig's own, 64 reports
  for a file; added in PR #322 with the research in
  [limit-t027.md](limit-t027.md)).
- **Added by the coordinating session**, which the owner left the scope to:
  - path builder and its records: PATH-T053, PATH-T056, TIME-T014, PATH-T062
    (finished in PR #333), PATH-T066 (found in PATH-T054's review: cases and
    `invalid_eku` details for PATH-007), PATH-T069 (a directoryName in an
    extension whose BMPString or UTF8String is no Unicode text, found in
    PATH-T057's work, PR #319; asked first if its fix changes the rule of a
    Decided entry that pins acceptance (PATH-040, CRL-041, PATH-013,
    CRL-013, CRL-044 and CRL-005 among them), and the agent's call
    otherwise), and PATH-T068 (what a path certificate's
    authorityKeyIdentifier must say of its issuer, and a self-issued
    certificate OpenSSL takes as self-signed and refuses below its root,
    which rssig accepts; found in PATH-T032's work, PR #298; asked and
    answered: a candidate issuer's key identifier is not read in choosing
    it, as Bouncy Castle does (PR #324, PATH-039), and the serial, issuer
    and unpaired fields and the self-issued certificates stay the agent's
    only as checks on a path rssig's check has accepted);
  - CRL reader and revocation cross-check: CRL-T125 (which failure CRL-027
    reports), CRL-T129, CRL-T131 (finished in PR #334, CRL-066), CRL-T133,
    CRL-T134, CRL-T135, CRL-T136 and TIME-T015, and TIME-T017 (cases that
    TIME-015 and TIME-017 read every entry a CRL holds for the certificate,
    found in CRL-T091's review, PR #311; finished in PR #316);
  - limits: LIMIT-T028 (hash a file once per digest algorithm; finished in
    PR #325), CRL-T140 (report each of the store's CRLs once per result;
    finished in PR #326, CRL-065; it accepts more, which the owner's "some
    existing limitation/crl decision flip is acceptable if that make things
    easier for the future" answers), LIMIT-T029 (read the configured roots
    and CRLs once per verification; finished in PR #327) and APPX-T013 (a
    bundle's members counted against its expansion cap; finished in
    PR #328), steps 1 to 4 of [limit-t027.md](limit-t027.md#order-of-work),
    which the owner answered "ok go" to before LIMIT-T027 removes the
    budget; LIMIT-T036 (read each candidate certificate once per path
    search, step 4a, found by the measurement of LIMIT-T027's cost; the
    owner chose to fix it first; finished in PR #329), LIMIT-T037 (an RDP
    signature's signers share one list of its certificates, step 4b, which
    the owner chose to fix before LIMIT-T027; finished in PR #331),
    LIMIT-T039 (those signers share one report of a certificate too, step
    4c; found in LIMIT-T037's work; finished in PR #335), LIMIT-T043
    (whether an RDP result lists once what its signers share, since its JSON
    still repeats it and LIMIT-T027 removes the counters that refuse the
    largest files; found in LIMIT-T039's work; asked first, as an owner
    decision), LIMIT-T038 (a CRL's signature under an issuer key checked
    once per verification, step 4d, which the owner chose to fix before
    LIMIT-T027; finished in PR #332), LIMIT-T041 (a certificate's serial
    found in a CRL without reading every entry for each offered path, step
    4e; found in LIMIT-T038's work; finished in PR #336), LIMIT-T044 (a CRL
    read whole once per verification, not again for each path search's
    result, step 4f; found in LIMIT-T041's work; finished in PR #338),
    LIMIT-T045 (a bound on the CRL entries and extensions one failure's
    details hold, step 4g, before LIMIT-T027; it changes what an error
    reports; found in LIMIT-T044's work), LIMIT-T046 (a CRL's
    issuingDistributionPoint read once per verification and two CRLs' bytes
    compared once, step 4h, before LIMIT-T027; found in LIMIT-T044's work),
    LIMIT-T040 (whether the CRL signatures of one path search need a bound
    of their own once the budget's counter goes and only the store's CRLs
    times the search's issuer keys is left; found in LIMIT-T038's work;
    asked first, as an owner decision) and LIMIT-T042 (keep a search's
    prepared names in fewer octets, which only the budget bounds today;
    found in LIMIT-T036's review); LIMIT-T018 (a bound on CRL-010's name
    matching; asked first if the bound is written into CRL-010's rule, the
    agent's call otherwise), PATH-T059 (name preparation charged to the
    budget), LIMIT-T019 (finished in PR #315) and LIMIT-T026 (a case that
    `parse` of a PE inspects within LIMIT-008's budget, found in
    LIMIT-T019's review), LIMIT-T020 (finished in PR #306), LIMIT-T021
    (finished in PR #317), RDP-T007 (a fuzz timeout on an RDP seed
    LIMIT-T021 added, fixed by building a signature's certificate reports
    once; finished in PR #323), and LIMIT-T025 (every configured root
    charged to LIMIT-003's `report_certificates` allowance on each path
    search, found in LIMIT-T020's work; asked first, because a fix accepts
    files refused today). LIMIT-T018, PATH-T059, LIMIT-T025, LIMIT-T026 and
    APPX-T012 wait for LIMIT-T027, which may drop or change each;
  - algorithms: ALG-T013 (an entry and a case for the rule that an RSA
    signature is one modulus long in octets, found in ALG-T004's review;
    finished in PR #304) and ALG-T014 (ALG-008 and a case for the rule that
    an RSA signature's integer is below its modulus, found in ALG-T013's
    work; finished in PR #310);
  - policy and the entry format: POLICY-T012 (cases for POLICY-008 in every
    format that no case accepts under `--no-revocation`, found in
    POLICY-T002's work; finished in PR #312) and POLICY-T014 (POLICY-009's
    Note without case IDs, as the entry format asks, and a guard that no
    entry names a case, found in POLICY-T012's work; finished in PR #314),
    and CRL-T139 (the case IDs the other entries name, dropped until the
    guard's allowlist is empty, found in POLICY-T014's work; finished in PR
    #320);
  - formats: PE-T006 (return the one PE signature from `Pe::signature()`,
    which replaced `Pe::signatures()`, and from the verifier's container,
    after PE-008; found in PE-T005's work; finished in PR #313), and, found
    in PE-T006's work, INSPECT-T005 (every `format` a `parse` result can
    name, listed in docs/library.md; finished in PR #321) and TEST-T050 (the
    Rust examples of README.md and docs/ run as doc tests; finished in PR
    #318), and TEST-T051 (check the doc-example tag model against the
    running rustdoc, as CI's stable toolchain floats; found in TEST-T050's
    review, PR #318; the agent's call, and asked first if its fix pins CI's
    toolchain, a CI change), and APPX-T012 (whether a bundle may list one
    package identity under several file names, found in LIMIT-T021's review,
    PR #317; the agent's call if Microsoft's bundle schema forbids it and
    rssig rejects more, asked first if its fix accepts more);
  - CMS: CMS-T013 (where the ESS and cmsAlgorithmProtect attributes may sit;
    asked first, because rssig reads none of them, so each is an unknown
    attribute under CMS-011, Decided and pinning acceptance, and rejecting
    one where it sits changes CMS-011's rule) and CMS-T014 (cases for a
    nested-signature or timestamp attribute among the signed attributes,
    which rssig ignores today; asked first if its rule accepts more, by
    honouring such an attribute, or changes CMS-011's rule), both found in
    CMS-T011's work, PR #302;
  - CLI and release engineering: CLI-T019 (exit 2 for an unwritable stdout
    at start, finished in PR #287), BUILD-T029 (the binary's unit tests
    under the release profile in CI, which guard CLI-T019's probe; asked
    first, as a CI change, like BUILD-T008 and BUILD-T019), BUILD-T031 (drop
    `x509-cert/pem` from the engine's product features, which no product
    code reads PEM through once TRUST-T005's own reader landed; found in
    TRUST-T005's work, PR #303; no verdict moves; finished in PR #330), and
    BUILD-T032 (why the `verify_retrieval` fuzz target spends over 600 s on
    its seeds, found in RDP-T007's work, PR #323);
  - review process: DOC-T025 (whether a push that only carries an owner's
    answer may be made from the tenth review round on, and whether one after
    the twelfth merges unreviewed; found in DOC-T024's review, PR #300;
    asked first, as an owner decision whose answer goes into the review
    rules of AGENTS.md "Pre-1.0 flow" item 3 and the review-loop and
    pr-maintenance skills).

## In 0.4.0 if ready

Every open task this document does not name is neither required nor
excluded: it lands if it is ready and adds no option, and one that may make
rssig accept more still waits for the owner's answer. Among them, these keep
going as they are found, and nothing waits for them: the P0 CRL
tasks this document names nowhere else, except the `feat` ones (out, below),
the CRL reader rules in P1 (CRL-T104, CRL-T105, CRL-T106), the LIMIT and PATH
test tasks (LIMIT-T008, LIMIT-T010,
LIMIT-T013, LIMIT-T017, PATH-T011, PATH-T021, PATH-T023, PATH-T025),
TIME-T010, the rest of P1 TEST and BUILD, and steps 6 to 12 of the limits
redesign ([limit-t027.md](limit-t027.md#order-of-work): LIMIT-T030 to
LIMIT-T035 and CRL-T141), each of which refines or checks a limit that
stays in force until it lands.

## Out of 0.4.0

- **New capabilities** (P3, and the P0 `feat` CRL-T079): OCSP (CRL-T031), AIA issuer retrieval
  (PATH-T005), RSA-PSS (ALG-T003), catalogs (CAT-T001), detached signatures
  (P7S-T001), delta CRLs (CRL-T079), legacy presets (POLICY-T011) and a
  refusal of CRLs without nextUpdate (CRL-T117), and the P0 CRL `feat` tasks
  that add a member or an option to the result (CRL-T002, CRL-T013,
  CRL-T014, CRL-T024, CRL-T085, CRL-T120, CRL-T142): members are additive
  after 1.0 too.
- **A package for the path builder** (LIB-T033, LIB-T034): the owner's answer
  on 2026-12-15 was "not yet"; LIB-T032 in workstream B only guards the
  boundary.
- **Binaries and crates.io** (BUILD-T009): 0.4.0 is a tag with source only,
  unless the owner decides otherwise.
- **Questions not asked for 0.4.0**: PATH-T037 needs Windows observed first,
  which this project has no way to do (TEST-T013 is deferred); the remaining
  encoding questions (PATH-T047, PATH-T050), APPX-T007, APPX-T010,
  INSPECT-T003 and the built-in source's transport (CRL-T087, CRL-T088).
  Five answers in 0.4.0 touch them: PATH-T054's (PR #290) counts the
  configured root in its chain-wide EKU rule and leaves PATH-T037 open, so
  PATH-T037 is still not asked for 0.4.0; CRL-T127's (PR #293) finished
  PATH-T051, whose premise was that CRL-041 folds Unicode; CRL-T130's, if it
  lets a name x509-cert cannot read decide, reads part of what PATH-T050
  asks (a UniversalString in an extension's names); PATH-T057's (PR #319,
  PATH-040) refuses a BMPString or UTF8String that is no Unicode text in
  every RDN, multi-valued ones included, where PATH-T050 asks about a
  UniversalString; and PATH-T069's decides the BMPString and UTF8String
  values of an extension's names, beside PATH-T050's UniversalString there.
  PATH-T050 is not otherwise asked for 0.4.0.
- **P2 interoperability fixtures**: they widen evidence, and the gate does
  not need them.

## Order

1. Guards: TEST-T044, LIB-T032, BUILD-T023, DOC-T018; then TEST-T014,
   TEST-T047, PATH-T009 and TIME-T008 (workstream A, step 1).
2. The owner's questions ([listed below](#owner-answers-the-milestone-needs)),
   each asked by the session that takes its task. Dispatching those tasks early keeps an answer off the
   critical path.
3. Workstream A in series. B, C and E run beside it; their verdict and
   diagnostics changes add and change cases in `tests/cases.json` too (the
   TDD workflow), so each of their PRs rebases over every renaming PR of A
   that merges first (`pr-maintenance`) and takes the new case IDs.
   TEST-T046 waits for PATH-T019 in C as well as for A, and in B CMS-T008
   waits for POLICY-T007, and CMS-T010, PE-T005 and the first half of
   CMS-T009 for CMS-T008. In E, LIMIT-T020 waited for the root-enumeration
   seam TRUST-T004 added in PR #284, and PATH-T058 waited for PATH-T057,
   whose answer made PATH-T058's case unreachable (both finished in
   PR #319), and LIMIT-T027 waited for LIMIT-T028 (finished in PR #325),
   CRL-T140 (finished in PR #326), LIMIT-T029 (finished in PR #327),
   APPX-T013 (finished in PR #328), LIMIT-T036 (finished in PR #329),
   LIMIT-T037 (finished in PR #331), LIMIT-T038 (finished in PR #332),
   LIMIT-T039 (finished in PR #335), LIMIT-T041 (finished in PR #336) and
   LIMIT-T044 (finished in PR #338), and waits for LIMIT-T045 and
   LIMIT-T046; the tasks that wait for LIMIT-T027 wait in turn.
4. The WebView2 re-check, then BUILD-T027.

## Owner answers the milestone needs

The A, B and D items are not kept current as their tasks finish. An answer
the owner has not given is not given here; it is asked by the session that
takes the task (AGENTS.md, "Pre-1.0 flow" item 1):

- **A:** TEST-T046 and DOC-T020's AGENTS.md step (each changes AGENTS.md),
  and any reindex of step 4 that
  changes the rule of a Decided entry that pins acceptance.
- **B:** PATH-T036, PATH-T040 (its answer also decides PATH-T048), PATH-T041,
  PATH-T052 and CRL-T092, each of which accepts more, CRL-T034 if its
  answer does, and CMS-T008, which rejects more but changes the rules of
  POLICY-002 and CMS-010, Decided entries that pin acceptance. From the
  decision audit: TIME-T012 and PATH-T054, which accept more, CRL-T126,
  which accepts and rejects more, and CRL-T127, TSA-T012, CMS-T010 and
  PE-T005, which reject more but change the rule of a Decided entry that
  pins acceptance.
- **D:** BUILD-T008 (a CI change) and DOC-T017 (a repository setting).
- **E:** CRL-T130, CRL-T132, LIMIT-T025, LIMIT-T040, LIMIT-T043, CMS-T013,
  DOC-T025 and BUILD-T029, which TODO.md marks as owner decisions (CRL-T130
  changes the rule of CRL-013 and CRL-010's rule or note, and CMS-T013 that
  of CMS-011, Decided entries that pin acceptance; a fix of LIMIT-T025
  accepts files refused today; DOC-T025's answer goes into the review rules
  of AGENTS.md "Pre-1.0 flow" item 3 and the review-loop and pr-maintenance
  skills; BUILD-T029 is a CI change); TEST-T051 if its fix pins CI's
  toolchain; CMS-T014 if its rule accepts more or changes CMS-011's;
  LIMIT-T018 if its bound is written into CRL-010's rule; PATH-T069 if its
  fix changes the rule of a Decided entry that pins acceptance (PATH-040,
  CRL-041, PATH-013, CRL-013, CRL-044 and CRL-005 among them); and any other
  task of workstream E whose answer accepts more, changes such a rule,
  changes AGENTS.md or a skill, or is a CI change. DOC-T024 was answered and
  finished in PR #300, TSA-T013 was answered and finished in PR #295
  (TIME-017), and PATH-T057 was answered and finished in PR #319 (PATH-040),
  which also finished PATH-T058 as unreachable. PATH-T068's key identifier
  was answered in PR #324 (PATH-039), TRUST-T005 was answered and finished
  in PR #303 (TRUST-009), and LIMIT-T027 was answered on 2026-12-16 and
  2026-12-22 (its entry in TODO.md).

## Risks

- **Rejecting more breaks real files.** Workstreams B and E turn accepted
  inputs into rejections. `make verdict-report` shows only the committed
  cases; the WebView2 re-check before release (exit criterion 5) is the one
  test on signed files that rssig did not make.
- **Case churn.** Numbering renames cases (a case's ID starts with its
  decision's prefix and number), CLI-T018 renames two more, and TEST-T014
  and TEST-T047 remove or repurpose ten. A consumer of `tests/cases.json`
  sees new IDs
  and no new verdicts; the 0.4.0 changelog's "Migrating from 0.3" names the
  renames and removals under "cases schema".
- **Size.** About 88 named tasks before workstream E, about 155 with it,
  more than 0.3.0's 95 merges. If the
  owner's answers take long, the work in A to E that needs no answer
  still finishes, and the release waits for the answers listed under
  [Owner answers the milestone needs](#owner-answers-the-milestone-needs), not
  for implementing those that the document says the answer settles.
