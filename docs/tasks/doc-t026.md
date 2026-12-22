# DOC-T026 docs: Write the review retrospective's rules into the skills and docs/testing.md

Record of **DOC-T026**, finished in PR #339. The owner asked on 2026-12-22,
in the Claude conversation, what reviews usually find, why a PR runs so many
rounds, and for a change to the harness: "after each session done, can you
ask rask sessikn what the review usually found and cause review round count
be massive? you then suggest some harness update and open pr".

The PR first put four questions to the owner, each a change to AGENTS.md or
a skill, with the evidence below. The owner answered in the Claude
conversation on 2026-12-22, in the three messages listed here and then
through the selection prompt ("Written into the rules" below):

- "i think instead of fixing the llop maybe should fix the document harness
  with something more schemaful/structured?" That direction is
  [DOC-T027](doc-t027.md).
- Asked whether to keep Questions 2 and 4: "maybe keep only question 2".
  So Question 2 is carried out, in the
  [review-loop](../../.claude/skills/review-loop/SKILL.md) skill's "Each
  round", and Questions 1, 3 and 4 are not taken: how many rounds a PR
  gets and which push reopens the loop stay as they were.
- "maybe you should update skills and agents md instead sending them
  message". It answers two things then done by message, and both are now
  rules ("Written into the rules" below): asking each finished session what
  its review rounds found, and three conditions proposed for the merge of
  LIMIT-T027.

## Evidence

Source: the "Review ledger" in the description of each of the 75 PRs merged
from #260 to #336, read on 2026-12-22, each finding classified by hand. The
per-PR table and per-round notes were scratch files and are not kept; the
ledgers stay in the PR descriptions. PRs #296 and #334, open at the read,
are not counted.

**Rounds.** 556, median 8 a PR, mean 7.4. 32 PRs reached round 10, 12 ran
11 rounds and 11 ran all 12. The 37 fix PRs have a median of 9, the 15 test
and 15 docs PRs 7 each. The 12 PRs merged on 2026-12-22 ran a median of 3;
AGENTS.md and the skills had last changed in #300, merged on 2026-12-16.

**Findings.** 2,109.

| Kind | All | Rounds 1 to 3 | Rounds 4+ |
|---|---|---|---|
| a fact in docs, entries, tasks or comments | 41.2% | 46.4% | 36.9% |
| a test, case or guard | 19.4% | 21.3% | 18.0% |
| a fact in the commit message or description | 9.0% | 7.1% | 11.0% |
| judged invalid | 6.8% | 5.3% | 8.4% |
| a count, ID, link or cross-reference | 5.5% | 5.9% | 5.2% |
| a defect in production code | 5.2% | 6.1% | 4.4% |
| a wording nit | 4.2% | 2.3% | 6.2% |
| format, such as line width | 4.1% | 3.3% | 5.1% |
| stale after a rebase or another PR's merge | 2.4% | 1.0% | 3.9% |

The other 2.2% is about the flow's own rules or could not be classified.
61% of the rounds are round 4 or later and bring half the findings: a
whole-PR read acts on 5.9 findings in round 1 and still 2.0 in round 10.

**Rounds a push caused.** "Stop" ends the loop at a round with no finding
in code or tests unless the PR changed afterwards, and that round's wording
fixes are such a change. 238 rounds (43%) followed such a round. Of them 45
brought nothing to act on, 20 only description or rebase staleness, 138
only more prose, and 35 a code or test finding, 9 with a production defect.
A rebase alone caused 12 rounds, and 11 found no defect.

**Causes.**

- A whole-PR read always finds prose, so any fix reopens the loop. Ten docs
  PRs never had a code or test finding; #322, #300 and #320 still ran 12,
  11 and 10 rounds.
- Fixes make findings: at least 220, 159 of them in round 4 or later (#265,
  #268, #281, #290, #299, #302, #326). 34 rounds held nothing else.
- The description, commit message and ledger are read every round: a
  verdict report of an earlier head in 16 PRs, the attribution lines the
  host rewrites in 18, the title's form in 15.
- Main moves under the PR. The conflicts are in the changelog's
  "Unreleased", the "Next task numbers" table, and a number main took
  first. `git patch-id` over the default diff changes when only a context
  line does, so a clean rebase counted as a changed commit in #285, #297,
  #298, #306, #310, #315 and #318.
- The same classes recur across PRs ([test-t052.md](test-t052.md) has the
  checks they lack), and line width with no stated width (25 PRs).
- Guards are attacked one hole a round: 176 of the 248 rounds with a code
  or test finding had test findings only (#287, #303, #318).
- 58 judged points were raised again (#289, #297, #298).
- The loop's rule is written in four places, which disagreed: #286 and #300
  spent 23 rounds between them.

**Against a lower cap.** 45 production defects were found in round 4 or
later, in 13 PRs, almost all fix PRs, and only 5 were made by a fix: the
rest were in the first push and missed (#277 round 9, #282 rounds 9 and 10,
#293, #298 rounds 5 and 12, #302 round 9). Of the 38 PRs that were not
fixes, 37 could be replayed (#286 does not itemise its first five rounds).
In them the rounds after a round with no code or test finding brought 443
prose findings, 56 test or guard findings and 3 production findings, the 3
in #284 and #313, which touch trust and a parser.

**One session's account** (the limits redesign, ten PRs from #322 to #336,
asked on 2026-12-22): about 120 of its 190 findings were false or stale
statements; each fix added sentences the next round faulted; one fact is
written in the commit message, the description, the task document and the
entry; a finding in the description alone still cost a round. Its point
that a measured number should live in one place is stage 4 of DOC-T027.

**Limits.** PR type stands in for the reviewer's strength, which a ledger
does not always state. "Made by a fix" is a lower bound. PR counts of the
recurring classes are keyword matches. Rounds saved replay the ledgers and
are upper bounds.

## The questions and their outcome

### Question 1: May a PR the Sonnet reviewer takes merge its last wording fixes with no further round?

**Not taken.** Today's rule stays: a push after the last round gets another
whole-PR round (owner, 2026-12-15).

The option offered: for a PR the skill sends to the Sonnet reviewer, the
first round with no new valid finding in code or tests is the last, the
wording fixes after it merge unreviewed if the push changes prose only, and
a PR with no code and no test runs at most three rounds. It would have
saved up to 168 of the 255 rounds of the 37 replayed PRs that were not
fixes, at the
risk that a false sentence merges unread, as would the 56 late test or
guard findings. A lesser option was the three-round cap alone (up to 58
rounds in 10 PRs). The same rule for every PR was not offered: fix PRs
would have lost 21 production defects.

### Question 2: May a fix add no new claim, and the reviewer be told what is not under review?

**Taken, both parts.** "Each round" now says:

- A wording fix removes the false clause or replaces it with what the
  code, a measurement or the cited source shows. A fix that has to state
  something new has that statement checked by a fresh subagent before the
  push, which is no review and no round.
- The reviewer is told that the description's prose and its ledger are
  context, that the attribution lines are the host's, that line width is a
  finding only against a stated rule, and which points the ledger judged.
  The commit message stays under review, and so does what AGENTS.md or
  docs/testing.md "Measured figures" requires of a description, among it
  its verdict report, the owner's answers, what was decided without asking
  and the judgement of the figures.

Evidence: 34 rounds held only findings a fix made; 42 held only
description, rebase, format or wording findings. Risk accepted: a true,
useful sentence may be dropped, and a false claim in the description is
not read by the reviewer.

### Question 3: May a rebase that moves only context lines leave the commit unchanged?

**Not taken.** The unchanged-commit test keeps the default diff.

The option offered: compare `git diff -U0`, so that a change in a
neighbouring line the commit did not touch gives the same ID. It would
have saved at most 12 rounds. Its risk was round 12 of #298, run for such a
rebase, which found a real reject-to-accept effect present since round 1,
by another read and not by anything the rebase changed.

### Question 4: May the loop's counts be stated in one place?

**Not taken.** AGENTS.md item 3, the review-loop skill's "Stop", the
pr-maintenance skill's "Merge" and the glossary each keep their statement
of the rule, and the pr-maintenance skill does not name `make pr-check`
(BUILD-T033 asks when it adds the target).

## Written into the rules

The first two follow the owner's third answer above, the third a later one.

**The review's cost in the merge report.** The review-loop skill's "Stop"
now has the report of a finished loop say, from the ledger: how many rounds
ran, what each found by kind, what made the number grow, and which findings
a mechanical check could have caught before round 1; a class of real defect
or coverage gap that a check could catch and no task holds becomes a task.
The pr-maintenance skill's "Merge"
puts it in what the owner is told. Before, the coordinating session asked
sessions for it by message.

**Measured figures** (docs/testing.md). The coordinating session had proposed to
send the session doing LIMIT-T027 three conditions for its merge: "1.
Before the removal merges, have the worst-case files committed as tests
with generous time and memory bounds. 2. Treat LIMIT-T040 and LIMIT-T042 as
prerequisites too, or record why they're safe to leave. 3. Have the worker
put the final numbers and the full verdict report to you before it merges,
not only to its own reviewers." This PR first wrote them as a section
"Removing a limit", with such a merge added to the ask-first list. Round 1
reviewed that text, and two questions about it went to the owner, who
answered through the selection prompt on 2026-12-22:

- Should the rule cover every change that removes or loosens a limit, or
  only LIMIT-T027? "should not you update the generic harness instead of
  writing how limit work in agents md"
- Should the merge of such a change wait for the owner's reply to the
  measured figures and the full verdict report, or go ahead once they are
  posted? "a subagent should decide whether the number is acceptable"

So "Removing a limit" and the ask-first bullet were withdrawn, and "Pre-1.0
flow" is as it was. In their place "Measured figures" names no limit and
covers a change that removes or loosens a bound on the time, memory or work
a file can cost, or whose task says a figure of time, memory or work must be
met. Its third rule is the owner's second answer: a subagent that did not
write the change judges the figures before the merge. Its other three are
the author's text built on the two answers: the figures can be produced
again from the tree; the task states the bound; and what a removed check or
limit alone held down is fixed first or is a task. They went to the owner
through the selection prompt on 2026-12-22, with the four rules shown above
it: "PR #339 adds a generic AGENTS.md section "Measured figures" for changes
that remove or loosen a time, memory or work bound. You approved that a
subagent judges the number. Which of the other rules I wrote around it
should go in with it?" The options were "All four rules (Recommended)",
"Only the subagent judgement" and "None now, design it later", and the owner
selected "All four rules (Recommended)". After that answer the author
changed five wordings, and docs/testing.md has the text as merged: rule 2's
sentence, "costliest" for "largest", the sentence that says which figures a
covered change has, rule 3's judgement of the bound itself in place of a
fallback where the task states none, and "a task's bound" where a changed
bound is meant. The last rule also settles when a cost found while removing
a limit is fixed first. LIMIT-T027's entry names the section and the two
tasks of condition 2.

The section was written into AGENTS.md at first. The owner, in the Claude
conversation on 2026-12-22: "i think agent md should only kept very meta
wordings( like code start readyness, tdd, must read xxx when xxx, skills)
etc?" So the four rules sit in docs/testing.md, their text unchanged but
for naming AGENTS.md before "Pre-1.0 flow", and AGENTS.md has one sentence,
under "Commands", that says when to read them.

**The selection prompt** (the owner-question skill). The owner, just
before: "you start asking me to type again. you should research , list
pros cons ( citation if normal tasks) and prompt me to select ( wht is the
feature call". Asked
whether the skill should have sessions ask through the selection prompt
whenever the tool is available: "Yes, selection prompt (Recommended)". The
skill's "The question" now says so, and that what the owner types in place
of an option is read for what it says: the two typed answers above
redirected their questions rather than choosing.

## Related tasks

- DOC-T027 (owner decision) is the owner's direction: structured,
  schema-checked records, a written scope for each task, and a harness a session
  with no memory can start from.
- DOC-T025 (may a push that only carries an owner's answer be made from
  round ten on) stays open; nothing here answers it.
- The checks a script or a test can make are tasks of their own:
  BUILD-T033 (`make pr-check`), TEST-T052, BUILD-T034 (the changelog's
  merges, a renaming script) and BUILD-T035 (a mutation run before round
  1). TEST-T020 has the manifest's `cases` lists; BUILD-T022 and BUILD-T024
  have the local commands for what CI runs.
- From the session of PR #334, asked the same on 2026-12-22: the check
  that wants a PR number before the PR exists went into BUILD-T033.
  DOC-T028 (owner decision) is its other point. It reported that main
  moved four times after its last round, each rebase with the same patch ID
  and each followed by the local checks and CI, over an hour from the
  review's end to the merge; that it was unsure whether the verdict report
  is run again each time; and that CI reports the suite finished only when
  the fuzz job ends.
