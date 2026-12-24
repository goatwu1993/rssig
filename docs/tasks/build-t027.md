# BUILD-T027 build: Release 0.4.0, the release where every verdict names its reason

Task detail for **BUILD-T027** in [TODO.md](../../TODO.md), which keeps the
ID, title and checkbox. Asked for by the owner on 2026-12-15 in the Claude
conversation ("design 0.4.0 milestone"), after 0.3.0 (BUILD-T026, PR #259).
The tasks of the milestone are the lines of `milestones/0.4.0.txt`, which
`make status` counts; where a list or a count below differs, the file is
right. This document holds the goal, the exit criteria and the order of
work. It sets the scope only and gives no answer the owner has not given: the
session that takes an ask-first task asks it then, with the `owner-question`
skill (owner, 2026-12-15).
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
and CMS-T012 correct the entries' records. The owner also named further
follow-ups (PR #296's head lists them), asked for BUILD-T030 and, on
2026-12-16, for LIMIT-T027, the redesign of rssig's limits after OpenSSL and
Bouncy Castle (PR #322), and left the scope of the rest to the coordinating
session (owner, 2026-12-15: "you should decide if task should be in 0.4.0").
On 2026-12-24 the owner was asked, in the coordinating session, what must
finish before 0.4.0 is released, with 86 required tasks open, and chose "Keep
all 86": no task leaves the milestone, and none of the 86 changes its class.
The release itself follows [docs/release.md](../release.md#release-checklist),
as 0.3.0 did.

## Goal

0.4.0 makes the 1.0 gate a review rather than a writing exercise. Every case
names a decision entry, every index is numbered, every certificate and CRL
rule that the conformance suites find open is decided by rssig rather than
inherited, and the contract changes the backlog already knows of (members,
codes, what an error names) are made while incompatible changes are still
free. 0.4.0 adds no format, algorithm or network capability, and no option but
`--include certificates` and `--include crls`, part of the redesigned result
([limit-t043.md](limit-t043.md)) that the owner put in 0.4.0 ("In 0.4.0
(Recommended)", 2026-12-23, PR #373).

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
7. Every other task a workstream below names, and every task
   `milestones/0.4.0.txt` marks `required`, is finished, or answered where
   this document says the answer is what counts: among them PATH-T009,
   TIME-T008, the reindexes of workstream A step 4, PATH-T016 and PATH-T042.

## Workstreams

Every task keeps its own PR, title and checks (AGENTS.md, "Pre-1.0 flow"
item 3), except that CLI-T001's PR also finishes CLI-T018 and names it in its
commit body (AGENTS.md, "Task tracking"). A PR that may move a verdict carries `make verdict-report`; a PR of
workstream A that only names, numbers or moves entries must move no verdict,
and one that does is wrong.

Workstreams A to D are the plan as this milestone was written, and they are
not kept current as their tasks finish. A task still open has its entry in
[TODO.md](../../TODO.md), whose "Waits for" lines carry the order `make status`
reads, and a finished one's record is its PR and squash commit (AGENTS.md,
"Task tracking").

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
   PR each: ALG-T002, TRUST-T002, LIMIT-T005, POLICY-T002, CLI-T001,
   INSPECT-T001, MSI-T001, CAB-T001, NAVX-T001, PS-T001, WSH-T001, RDP-T002,
   APPX-T001. The last nine run [up to three at
   once](#which-renaming-tasks-may-run-together). CLI-T001's PR also finishes
   CLI-T018, renaming the misnamed `rfc9457-invalid-arguments` cases once, to
   their `cli-` IDs, rather than twice. Each new entry is Observed unless
   Microsoft or the references settle it (AGENTS.md, "Pre-1.0 flow" item 2),
   and is audited against every index first ("Pinned expectations", rule 7).
3. **Attach the claimed cases** of the numbered indexes: CRL-T027, TIME-T004,
   PATH-T004, TSA-T003, which run up to three at once with those nine. The two
   cases claimed under the PATH candidate rule `unparsed-candidate` are
   PATH-T019's (workstream C), which decides their rule and gives them an
   entry.
4. **Settle the known reindexes**, each as its own PR: CRL-T080, CRL-T053,
   CMS-T007, CRL-T095 with CRL-T097, CRL-T099, POLICY-T009 and POLICY-T010.
   A reindex is the agent's call (AGENTS.md, "Pre-1.0 flow" item 2, which
   wins over "Pinned expectations" rule 8), unless it changes the rule of a
   Decided entry that pins acceptance, which is asked first (item 1).
5. **Correct the records**: CRL-T128, TIME-T013, PATH-T055 and CMS-T012,
   from the decision audit, and ALG-T011, which cites OpenSSL and Bouncy
   Castle in the `ALG-` entries. Each corrects Sources, "Decided by" and the
   departures an entry leaves unstated, and moves no verdict; a finding that
   would move one is a task of its own in workstream B. Each runs after the
   numbering, attaching and step 4 reindex PRs that rewrite its index, so that
   it edits the entries in their final place.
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

#### Which renaming tasks may run together

Asked on 2026-12-24 whether these tasks may run side by side, the owner chose
"Yes, up to three (Recommended)", whose text adds that "merging stays one at a
time, with the same reviews". The `coordinate-release` skill, section 3, calls
all of them numbering tasks and has the exception for them.

**These nine numbering and four attaching tasks may, at most three at once.**
The figure is the cases `tests/decision-claims.json` claims for the index at
`89ffdc43`:

| Wave | Changelog place 1 | Changelog place 2 | Changelog place 3 |
|---|---|---|---|
| 1 | CAB-T001 (38) | RDP-T002 (51) | TSA-T003 (25) |
| 2 | MSI-T001 (48) | PS-T001 (69) | TIME-T004 (27) |
| 3 | CRL-T027 (86) | NAVX-T001 (20) | |
| 4 | INSPECT-T001 (45) | WSH-T001 (117) | |
| 5 | | APPX-T001 (99) | PATH-T004 (22, two of them PATH-T019's) |
| last | CLI-T001 (57) | | |

- A task starts when those its "Waits for" line names have merged, not when
  the whole wave before it has. Each one open counts against the working
  sessions that the skill or the owner sets.
- The owner was asked about these tasks, so the skill's clause "two tasks that
  name the same file under `changes`" (section 3, "How many") does not keep
  them apart. Each changes `tests/cases.json`, `tests/decision-claims.json` and
  `tests/fixtures/manifest.json`, and each numbering one `docs/decisions.md`.
  Some also change `tests/coverage-inventory.json`,
  `tests/decoded-field-homes.tsv` (until LIMIT-T043 deletes it),
  `tests/spec.rs` and the Note of POLICY-009 in `docs/policy.md`, which lists
  the format indexes. On a conflict, keep both edits.
- Numbering a format index can add cases: that Note asks an integrity-only case
  of each acceptance entry, and every format index numbered here but `MSI-` has
  candidate rules with no `--integrity-only` case today. RDP-T002 also takes `("RDP", "eku")` out of `FORMAT_PATH_CLAIMS` in
  `tests/spec.rs` and puts the entry of those cases in `PATH_ENTRIES`.
- MSI-T001 waits for RDP-T002 because both have cases under
  `embedded-signature`, whose rule may move to `CMS-`, and two sessions could
  write that entry twice.
- WSH-T001 and APPX-T001 wait for LIMIT-T058, whose scope (PR #397) writes the
  first `WSH-` entry and an `APPX-` one.
- CLI-T001 waits for LIMIT-T043, which waits for CLI-T021. CLI-T021 adds the
  candidate rules `include` and `path-list` (PR #401), which CLI-T001 must
  number; LIMIT-T043 and LIMIT-T053 replace members that its other rules state
  ([limit-t043.md](limit-t043.md#order-of-work)).
- The other waits among these tasks only cap the count at three and keep apart
  pairs that conflicted in the trial below.
- A task that renames cases and is not listed here, such as PATH-T019, runs
  beside none of them.

**What the trial showed** (2026-12-24, at `751f223`; its script is not kept).
The script made each task's mechanical edits in a throwaway clone: cases
renamed, `decision` added, claims dropped, the lists changed. `git merge-tree`
then put each over each other one.

- No pair conflicted in `tests/cases.json`.
- The most conflicts were in `tests/fixtures/manifest.json`: TIME-T004 with
  TSA-T003 10, CRL-T027 with PATH-T004 8.
- Four pairs that may be open together conflicted once each: PS-T001 with
  PATH-T004, NAVX-T001 with PATH-T004 and WSH-T001 with TSA-T003 in
  `tests/decision-claims.json`, and CLI-T001 with PATH-T004 in the manifest.
  The second of such a pair to merge resolves that list by hand.
- Changelog bullets put at one place always conflicted; those of wave 1, put
  apart, did not.
- Not tried: new cases that two PRs add at the same place, which are expected
  to conflict; prose that two tasks share; and `tests/spec.rs`.

So each of these PRs puts its changelog bullet at the place of its column, in
"Unreleased": 1 is directly above the bullet "The `POLICY-` index is
numbered", 2 above the `LIMIT-` one and 3 above the `TRUST-` one. No two tasks
of a column are open together. The bullet is due because `tests/cases.json` is
a contract its users see ([compatibility.md](../compatibility.md)), and the
earlier numbering PRs wrote one for their renamed cases. Its follow-ups' lines
in the milestone file go beside its index's own lines, not at the end. When
another PR has merged first, a numbering PR also renames each case of its own
index that the merged one added, and each of its own old IDs that the merged
one wrote into a file: PR #401 names `cab-trusted` and `rdp-trusted` in its
`tests/moved-assertions.tsv`.

**The eight later tasks stay one after another:** CRL-T080, CRL-T053,
CMS-T007, CRL-T095 (with CRL-T097), CRL-T099, POLICY-T009, POLICY-T010 and
CMS-T012. The trial did not cover them, so CRL-T080 waits for the last of
waves 1 to 5, and the longest chain of "Waits for" is 13 tasks: those five
waves and these eight. It would be 11 if they could start beside wave 4.
DOC-T051 tries them. CLI-T001 is not in that line and never runs beside one of
them.

### B. rssig's builder and CRL reader decide for themselves

Gates exit criteria 3 and 7. Each task but LIB-T032, a guard test, decides
its rule (CRL-T035 and PATH-T016 only implement an answer). A certificate, CRL or algorithm rule is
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
  and its member binds under `--signatures all`). PATH-T016 is answered
  (PR #143, PR #375): a configured root with any of the eight extensions
  damaged fails the path, a clean copy beside it or not. CRL-T035 is answered too (PR #143, 2026-12-01: CRL-008 compares
  issuer names canonically, which rejects more) and only needs implementing.
- **One signer per Authenticode signature**, which Microsoft's Authenticode
  specification states
  ([CMS-017](../cms.md#cms-017-an-authenticode-signeddata-holds-one-signerinfo)): CMS-T008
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
- **The owner's calls** (accepting more), all answered, those but
  PATH-T040 in PR #375 and each with a "yes": PATH-T036 (a self-issued intermediate and RFC 5280's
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
- **BUILD-T008**, the MSRV CI job (the owner's answer is in PR #375).
  [Release support](../release.md#supported-toolchain) says nothing catches a
  newer language feature in our own code; the release re-measures by hand.
- **DOC-T017**, GitHub private vulnerability reporting: a repository setting
  only the owner can turn on.
- **BUILD-T027** last: the release, as BUILD-T026 did, a GitHub tag with
  source only.

### E. Follow-ups found in 0.4.0's own work

Its `required` follow-ups gate exit criterion 7, and an `if-ready` one gates
nothing. They are those found while working on this milestone, and the owner's
requests BUILD-T030 and LIMIT-T027; the milestone file names them, and each
keeps its own PR. A task whose answer may need a change that AGENTS.md
"Pre-1.0 flow" item 1 lists is asked first, by the session that takes it.
For exit criterion 7 the
answer of an asked-first task is what counts, as in workstream B: a "no"
finishes the task, and a "yes" is implemented in 0.4.0 when its change is
bounded and may otherwise be tracked for after 0.4.0.
The `take-task` skill, section 6, classes each new follow-up (owner,
2026-12-24: "Real risk blocks (Recommended)"); the tasks open on that day keep
their class ("Keep all 86").

## Out of 0.4.0

- **New capabilities** (P3, and the P0 `feat` CRL-T079): OCSP (CRL-T031), AIA issuer retrieval
  (PATH-T005), RSA-PSS (ALG-T003), catalogs (CAT-T001), detached signatures
  (P7S-T001), delta CRLs (CRL-T079), legacy presets (POLICY-T011) and a
  refusal of CRLs without nextUpdate (CRL-T117), and the P0 CRL `feat` tasks
  that add a member or an option to the result (CRL-T002, CRL-T013,
  CRL-T014, CRL-T024, CRL-T085, CRL-T120, CRL-T142): members are additive
  after 1.0 too. Of CRL-T142, CLI-T021 gives an accepted file's retrieved CRLs
  in 0.4.0, with the redesigned result the owner put there ("In 0.4.0
  (Recommended)", PR #373); a rejected file's stay out.
- **A package for the path builder** (LIB-T033, LIB-T034): the owner's answer
  on 2026-12-15 was "not yet"; LIB-T032 in workstream B only guards the
  boundary.
- **Binaries and crates.io** (BUILD-T009): 0.4.0 is a tag with source only,
  unless the owner decides otherwise.
- **Questions not asked for 0.4.0**: PATH-T037 needs Windows observed first,
  which this project has no way to do (TEST-T013 is deferred); the remaining
  encoding questions (PATH-T047, PATH-T050), APPX-T007, APPX-T010,
  INSPECT-T003 and the built-in source's transport (CRL-T087, CRL-T088).
  Some of 0.4.0's answers touch them, or will: PATH-T054's (PR #290) counts the
  configured root in its chain-wide EKU rule and leaves PATH-T037 open, so
  PATH-T037 is still not asked for 0.4.0; CRL-T127's (PR #293) finished
  PATH-T051, whose premise was that CRL-041 folds Unicode; CRL-T130's (PR #375)
  lets a name x509-cert cannot read decide, so it reads part of what PATH-T050
  asks (a UniversalString in an extension's names); PATH-T057's (PR #319,
  PATH-040) refuses a BMPString or UTF8String that is no Unicode text in
  every RDN, multi-valued ones included, where PATH-T050 asks about a
  UniversalString; and PATH-T069's decides the BMPString and UTF8String
  values of an extension's names, beside PATH-T050's UniversalString there.
  PATH-T050 is not otherwise asked for 0.4.0.
- **P2 interoperability fixtures**: they widen evidence, and the gate does
  not need them.

## Order

The order of the open tasks is in their entries' "Waits for" lines. One
session holds the LIMIT chain (owner, 2026-12-22, "One worker session"), so no
other session takes a LIMIT task while it runs; the limits redesign's order is in
[limit-t027.md](limit-t027.md#order-of-work).

1. Guards: TEST-T044, LIB-T032, BUILD-T023, DOC-T018; then TEST-T014,
   TEST-T047, PATH-T009 and TIME-T008 (workstream A, step 1).
2. The owner's questions, each asked by the session that takes its task.
   Dispatching those tasks early keeps an answer off the critical path.
3. Workstream A: its nine open numbering and four attaching tasks [up to three
   at once](#which-renaming-tasks-may-run-together), then its reindexes and record
   corrections in the order of their "Waits for" lines. B, C and E run beside
   it; their verdict and diagnostics changes add and change cases in
   `tests/cases.json` too (the TDD workflow), so each of their PRs rebases over
   every renaming PR of A that merges first (`pr-maintenance`) and takes the
   new case IDs.
   TEST-T046 waits for PATH-T019 in C as well as for A, and in B CMS-T008
   waits for POLICY-T007, and CMS-T010, PE-T005 and the first half of
   CMS-T009 for CMS-T008.
4. The WebView2 re-check, then BUILD-T027.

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
