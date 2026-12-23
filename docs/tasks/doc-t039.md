# DOC-T039 docs: Judge again the markers two new rules bear on, and close the gaps DOC-T038's work and its cold-start audit found in the skills

Task detail for **DOC-T039** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From [DOC-T038](doc-t038.md): its work, its review and
the cold-start audit of its pull request, run in both roles.

## The markers

Two rules land close together: DOC-T038's, which change to a skill is the
agent's (AGENTS.md, "Pre-1.0 flow", items 1 and 2, and "skill upkeep" in the
[glossary](../glossary.md)), and TEST-T052's, when a task gets the "(owner
decision)" marker. TEST-T054 marks the entries by TEST-T052's rule, so this
task waits for it and judges only what it left of:

- the markers of DOC-T028 and DOC-T033, whose entries give a change to a
  skill as the reason, or as one of two, and of DOC-T036 and DOC-T037,
  each marked "it changes a skill", with what DOC-T037's document says is
  asked first of BUILD-T034;
- DOC-T021, which lost its marker in DOC-T038: it puts a pointer where the
  review-loop skill names a re-run of `make verdict-report`, and if the
  re-run would no longer be required, that removes a check.

A marker stays or goes by those rules alone; an entry states no rule of its
own for when its session asks.

## The take-task skill

- Section 1 stops at a task with no open entry. A task born from an owner's
  answer has none: say who writes the entry, takes the number and adds the
  milestone line. DOC-T038's claim commit did.
- A new task's number can be one an open pull request has taken: DOC-T038
  first took a number BUILD-T033's pull request, then open, held. Say to read the
  "Next task numbers" rows of the open pull requests at the claim.
- Section 5 says a test of what the code already does has no fixture or
  case to add. A task that adds a missing acceptance pin (TIME-T018) adds a
  case for behavior the code already has: say which holds.
- Section 6 never names the cold-start audit (the coordinate-release
  skill, section 6), which the pr-maintenance skill has a pull request that
  changes AGENTS.md or a skill list under "Checks": name it. Whether skill
  upkeep needs the whole audit is a change to a check, asked first, and no
  part of this task.

## The scope template

- Two questions share one `ask_first` string: number them, and say that
  the field is not answered until each is.

## The pr-maintenance skill

- The wait for CI in its commands can pass before every workflow has
  registered a run.

## The coordinate-release skill

- Section 5 tells the owner of a task that waits for a decision and has
  no session yet by ID alone: add what its entry asks in a line.
- Section 3 allows three questions open to the owner at once, and one
  session's prompt may hold four (the owner-question skill, section 2):
  say whether the limit counts questions or sessions, and whether a
  question from a session whose task is not marked counts. Changing the
  limit is asked first.
