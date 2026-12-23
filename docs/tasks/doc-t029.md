# DOC-T029 docs: Land what PR #296 holds besides its task lists and counts, and put the plan's order into the entries

Record of **DOC-T029**, finished in PR #347.

## Task scope

```yaml
outcome: >-
  `make status` offers only the tasks the plan's order allows, and the plan,
  the open entries and `crl-t130.md` hold what PR #296 held besides lists and
  counts, with their stale lines corrected.
changelog: none
changes:
  - "`TODO.md`, numbering chain: a \"Waits for\" line from INSPECT-T001, MSI-T001, CAB-T001, NAVX-T001, PS-T001, WSH-T001, RDP-T002 and APPX-T001, each on the one before it, starting at CLI-T001"
  - "`TODO.md`, attaching then reindexes, one after another: CRL-T027 on APPX-T001, then TIME-T004, PATH-T004, TSA-T003, CRL-T080, CRL-T053, CMS-T007, CRL-T095, CRL-T099, POLICY-T009 and POLICY-T010, each on the one before; CRL-T097 on CRL-T095, whose PR finishes it"
  - "`TODO.md`, corrections: CRL-T128 on CRL-T099; TIME-T013 on TIME-T004 and TSA-T003; PATH-T055 on PATH-T004; CMS-T012 on CMS-T007 and POLICY-T010"
  - "`TODO.md`: DOC-T020 on APPX-T001; TEST-T046 on TSA-T003 and PATH-T019; LIMIT-T030 to LIMIT-T035 and CRL-T141 on LIMIT-T027; DOC-T021 on BUILD-T022; LIB-T034 on LIB-T033"
  - "`TODO.md`, reindex wording: CRL-T095, CRL-T097, CRL-T099, POLICY-T009, POLICY-T010 and PE-T007 no longer say a reindex needs the owner"
  - "`TODO.md`, from PR #296: the sentences of PATH-T069, CMS-T014, TEST-T049 and TEST-T051, and TEST-T049's title"
  - "`TODO.md`: the `### POLICY` heading moves below CRL-T079; BUILD-T027's entry stops naming the plan's cut section; TEST-T054's sentence on DOC-T020; DOC-T029's entry goes"
  - "`docs/tasks/build-t027.md`: PR #296's prose (workstreams not kept current, workstream E without its list, \"Order\" step 3 with E beside A but not its list of LIMIT waits, CRL-T034, PATH-T050, CRL-T142, risks), the owner's \"One worker session\", exit criterion 7 by the milestone file, PATH-T016's answer; cut \"Where 0.3.0 leaves rssig\", \"In 0.4.0 if ready\", \"Owner answers the milestone needs\", the size risk and DOC-T029's two lines"
  - "`docs/tasks/crl-t130.md`: PR #296's analysis of what each fix changes, citing `engine/src/trust/listed_points.rs`"
  - "`docs/glossary.md`, milestone: the plan records an owner's answer, so it no longer says it records none"
  - "`docs/tasks/doc-t029.md`: becomes a record"
already_done:
  - "the markers of BUILD-T029 and CRL-T130"
  - "\"(owner decision)\" against each open entry's text: no other marker is wrong"
  - "LIMIT-T018, whose sentence PR #296 also held, finished in PR #345"
must_not_change:
  - "anything under `engine/`, `src/`, `tests/` and `milestones/`; `AGENTS.md`; every skill; every decision entry"
  - "the entries of LIMIT-T027, LIMIT-T042 and LIMIT-T048, which PR #346 rewrites or removes"
  - "what a task is: no entry's title but TEST-T049's, no marker \"(owner decision)\""
entries_read: [CMS-011, CRL-005, CRL-010, CRL-013, CRL-041, CRL-044, PATH-013, PATH-040]
entries_changed: []
cases: []
done_when:
  - "of the nine numbering tasks, `STATUS_OFFLINE=1 make status` lists only CLI-T001 as ready"
  - "it lists under \"waiting for an open task\" each of CRL-T027, TIME-T004, PATH-T004, TSA-T003, CRL-T080, CRL-T053, CMS-T007, CRL-T095, CRL-T097, CRL-T099, POLICY-T009, POLICY-T010, CRL-T128, TIME-T013, PATH-T055, CMS-T012, DOC-T020, TEST-T046, CRL-T141 and LIMIT-T030 to LIMIT-T035"
  - "the entries of DOC-T021 and LIB-T034, in no milestone, say \"Waits for BUILD-T022\" and \"Waits for LIB-T033\""
  - "`git grep -nE \"owner's approval|owner-approved|needs the owner\" -- TODO.md` prints nothing"
  - "`cargo test --locked` passes"
ask_first: none
depends_on: []
touches: [BUILD-T027, CRL-T130, LIMIT-T042, LIMIT-T048, PATH-T016, TEST-T054]
review: "sonnet: documents and `TODO.md` only"
milestone: 0.4.0
checked_against: 202a4ba 2026-12-23
open_points:
  - "ALG-T015, PATH-T070, PE-T007 and TRUST-T006 are reindexes the plan does not name and no milestone lists; a required correction cannot wait for an unlisted task, so ALG-T011, PATH-T055 and CMS-T012 do not wait for them"
  - "Whether LIMIT-T042 waits for the open LIMIT pull requests: PR #346 finishes it, so nothing is written for it unless that PR closes unmerged"
```

## What the owner said

On 2026-12-22 the owner chose to close PR #296 unmerged; its head stays at
`git fetch origin pull/296/head`. The same day the owner chose "One worker
session" for the limits redesign, which
[build-t027.md](build-t027.md#order) now states.
