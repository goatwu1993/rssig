# DOC-T029 docs: Land what PR #296 holds besides its task lists and counts, and put the plan's order into the entries

Task detail for **DOC-T029** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From BUILD-T036 and the cold-start audit of
[DOC-T027](doc-t027.md)'s PR.

`milestones/0.4.0.txt` holds the tasks of 0.4.0 and `make status` counts
them, so the plan, [build-t027.md](build-t027.md), keeps what is prose: the
goal, the exit criteria and the order of work. Until this task is done the
ready list of `make status` offers tasks the plan says must wait, which is
why it is started first.

## From PR #296

The owner chose on 2026-12-22 to close it unmerged. PR #296 is closed
unmerged by the coordinating session once `milestones/0.4.0.txt` is on
main; if it is still open, close it. Besides lists and counts, its head
(`git fetch origin pull/296/head`) holds:

- the plan's later changes to its workstreams, its order and its risks, and
  a workstream of follow-ups: bring what is not a list or a count;
- sentences in the entries of PATH-T069, CMS-T014, TEST-T049 and TEST-T051
  that say which fix is asked first and which is the agent's call, and a
  wider title and two more findings for TEST-T049. Its sentence for
  LIMIT-T018 is not brought: main's entry records the owner's answer since
  (PR #342);
- an analysis in [crl-t130.md](crl-t130.md) of what each fix changes.

The markers of BUILD-T029 and CRL-T130 are on main already.

## The plan's order, as "Waits for"

`make status` reads "Waits for <ID>" in an entry
([TODO.md](../../TODO.md#task-ids)). The plan orders workstream A in prose
("Workstreams", A, steps 2 to 7), so its tasks print as ready. Write the
order into the entries:

- the numbering PRs run one after another: CLI-T001, INSPECT-T001,
  MSI-T001, CAB-T001, NAVX-T001, PS-T001, WSH-T001, RDP-T002, APPX-T001;
- attaching (CRL-T027, TIME-T004, PATH-T004, TSA-T003) and the reindexes
  (CRL-T080, CRL-T053, CMS-T007, CRL-T095 with CRL-T097, CRL-T099,
  POLICY-T009, POLICY-T010) wait as the plan says;
- the corrections (CRL-T128, TIME-T013, PATH-T055, CMS-T012, ALG-T011) wait
  for the numbering, attaching and reindex PRs that rewrite their index;
- DOC-T020 waits for the numbering;
- TEST-T046 waits for every task that numbers or attaches a claimed case,
  PATH-T019 included;
- the tasks that [limit-t027.md](limit-t027.md) "Order of work" puts after
  LIMIT-T027 wait for it: LIMIT-T030, LIMIT-T031 and LIMIT-T034, and its
  steps 8 to 11 (LIMIT-T032, CRL-T141, LIMIT-T033, LIMIT-T035), which the
  owner's decision holds today;
- whether LIMIT-T042 waits for the open LIMIT pull requests: its `NameKey`
  is in `engine/src/trust/names.rs`, which PR #345 edits.

The owner chose "One worker session" for the limits redesign on
2026-12-22: one session holds the LIMIT chain, so no other session takes a
LIMIT task while it runs. The plan does not say this; DOC-T029 adds it.

## Stale lines to correct

- [build-t027.md](build-t027.md) says an open task it does not name "is
  neither required nor excluded"; the milestone file names required tasks
  the plan does not. Cut it, with "In 0.4.0 if ready", "Owner answers the
  milestone needs" and the risk that counts the tasks.
- The same document's section "Where 0.3.0 leaves rssig" is cut: its
  figures are stale ("781 of 1,608 cases (49%) name no decision", "still
  lists 20 class-4 rows").
- [build-t027.md](build-t027.md) says "PATH-T016 is already answered (PR
  #143)". The answers its entry records settle basicConstraints, keyUsage,
  extKeyUsage and the clean copy; whether all eight extensions of a root
  are judged is still open, and its session asks. PATH-013's sentence that
  calls the three open is stale too, and PATH-T016 corrects it.
- Each open entry's marker against its text: "(owner decision)" where all
  that remains is the owner's, "Waits for <ID>" where the entry says it
  waits. PATH-T012, BUILD-T022 and CAB-T006 were found by reading in
  BUILD-T036's review and corrected there; no check finds the next.
- The entries of CRL-T095, CRL-T097, CRL-T099, POLICY-T009 and POLICY-T010
  say a reindex needs the owner's approval. AGENTS.md "Pre-1.0 flow" item 2
  gives a reindex to the agent unless it changes the rule of a Decided
  entry that pins acceptance: correct the wording.
