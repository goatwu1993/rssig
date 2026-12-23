# DOC-T038 docs: Let an agent add a check, a command or clearer wording to a skill without asking

Record of **DOC-T038**, finished in PR #352.

The owner, in the Claude conversation on 2026-12-23, after three prompts
from two sessions within ten minutes (one asked because its change names a
check in a skill, one corrected an option of its own that AGENTS.md
contradicts): "updatw the harness so future afent wont prompt me again?"
Asked through the selection prompt "Which prompts should the harness
stop?", the owner chose "Skill upkeep is the agent's (Recommended)", whose
description read: "AGENTS.md's ask-first list narrows: a skill change that
adds a check, a command or clearer wording becomes decide-and-tell,
reported at merge. Still asked first: AGENTS.md itself, anything that
changes who decides, review rounds or what merges, and accepting more. Also
adds the mistake check below." The mistake check, from the option below it:
"a separate subagent checks the question and every option against AGENTS.md
before you see it, and a task asks everything it has in one prompt."

## Task scope

```yaml
outcome: >-
  An agent changes a skill without asking where the change only adds a check
  or a command or words a rule more clearly and leaves who decides, the
  review rounds and what merges alone. A question to the owner is checked by
  a second agent and goes out with the task's others in one prompt. Before,
  every change to a skill was asked first.
changelog: none
changes:
  - "AGENTS.md, \"Pre-1.0 flow\": item 1's third bullet gains an exception
    that points to item 2, and item 2's list gains a change to a skill that
    only adds a check or a command or words a rule more clearly"
  - "`.claude/skills/owner-question/SKILL.md`, section 2: a task's known
    questions go in one prompt, a dependent choice folded into the options
    where four allow; a subagent that did not write the question checks it
    and each option against AGENTS.md and the tree before it is shown, and
    the description says so"
  - "`docs/tasks/doc-t034.md`, the proposed file: items 1 and 2 of
    \"Pre-1.0 flow\" as AGENTS.md has them after this change; \"Order of
    work\": the proposed file first takes every later change to AGENTS.md"
  - "`docs/glossary.md`: two rows, \"skill upkeep\" (removing, weakening or
    replacing a check or a step is not adding one) and what \"the review
    rounds\" cover"
  - "`docs/tasks/build-t027.md`, workstream E: what is asked first is a
    pointer to AGENTS.md \"Pre-1.0 flow\" item 1, not a second list"
  - "`docs/tasks/build-t022.md`: the note beside DOC-T021 no longer says a
    change to a skill is asked first"
  - "TODO.md, entries only: DOC-T021 and DOC-T035 lose the marker and gain
    nothing; DOC-T039's entry; the DOC row of \"Next task numbers\""
  - "`milestones/0.4.0.txt`: `required DOC-T038` and `required DOC-T039`"
  - "`docs/tasks/doc-t038.md` (new): this record"
  - "`docs/tasks/doc-t039.md` (new): the follow-up's detail"
must_not_change:
  - "any verdict, any JSON a result carries, anything under `engine/` or
    `src/`, any case or fixture"
  - "a change to AGENTS.md is still asked first, and so are making rssig
    accept more and the rule of a Decided entry that pins acceptance"
  - "a change to a skill that removes or weakens a check or a step, or
    that changes who decides, the review rounds (who reviews, what a round
    reviews, what is fixed, when the loop stops, which push reopens it) or
    what merges, is still asked first"
  - "item 3 of \"Pre-1.0 flow\", the review-loop skill and the
    pr-maintenance skill are not edited, so a pull request changing
    AGENTS.md or a skill still lists the cold-start audit under \"Checks\""
  - "the entry and the document of a task an open pull request holds,
    and the sentences of TODO.md above its first task"
  - "a marker whose reason is who decides, what merges, the review rounds,
    acceptance, CI or a change to AGENTS.md; and the entries of DOC-T028,
    DOC-T033, DOC-T036 and DOC-T037, left to TEST-T054 and DOC-T039"
  - "every other row of `docs/glossary.md`, the \"review round\" row
    included, and every other statement of `docs/tasks/build-t027.md`: its
    exit criteria, its workstreams and what it says of a CI change"
  - "an entry of TODO.md states no rule of its own for when its session
    asks: AGENTS.md says when"
entries_read: []
entries_changed: []
cases: []
done_when:
  - "`grep -c 'except as item 2' AGENTS.md docs/tasks/doc-t034.md` prints
    1 for each file"
  - >-
    this prints nothing, so the proposed file of DOC-T034 has items 1 to 3
    word for word:
    `f(){ awk '/^1\. \*\*Ask first/{f=1} /^4\. \*\*The 1\.0|^## /{f=0} f' "$1" | grep -v '^$'; }; diff <(f AGENTS.md) <(f docs/tasks/doc-t034.md)`
  - "`git diff origin/main -- AGENTS.md` shows changes in items 1 and 2 of
    \"Pre-1.0 flow\" and nowhere else"
  - "`git diff --name-only origin/main -- .claude/skills` names
    `.claude/skills/owner-question/SKILL.md` alone"
  - "a reading of items 1 and 2 against the owner's chosen description,
    quoted above this block, finds nothing freed beyond a check, a command
    or clearer wording; no test fails on wrong wording there"
  - "a reading of section 2 of `.claude/skills/owner-question/SKILL.md`
    finds both rules: one prompt a task, and the check by a subagent before
    a question is shown"
  - "`grep -c '^| \\*\\*skill upkeep\\*\\*\\|^| \\*\\*the review rounds\\*\\*' docs/glossary.md`
    prints 2, and `git diff origin/main -- docs/glossary.md` shows no line
    removed"
  - "`grep -c 'AGENTS.md or a skill is asked first' docs/tasks/build-t027.md`
    prints 0"
  - "`make status` lists DOC-T035 as ready and not as waiting for the
    owner's decision"
  - "`cargo test --locked`, `cargo fmt --check`, Clippy and `make lint`
    pass"
  - "the cold-start audit of the coordinate-release skill's section 6 ran
    on the head marked ready, and each thing it reported ended as a fix or
    a task"
ask_first: >-
  answered 2026-12-23: "Which prompts should the harness stop?" The owner
  chose "Skill upkeep is the agent's (Recommended)".
depends_on: []
touches: [DOC-T030, DOC-T034, DOC-T036, DOC-T037, TEST-T054]
review: "sonnet: AGENTS.md, two skills, task entries and documents; nothing under engine/src or src, no case, fixture or decision entry"
milestone: 0.4.0
checked_against: e51a512 2026-12-23
open_points:
  - "TODO.md \"Task IDs\" says, from TEST-T052, when a task gets the
    \"(owner decision)\" marker, and points to item 1 for what is asked
    first; DOC-T036 and DOC-T037, which BUILD-T033's pull request opened,
    are marked \"it changes a skill\", and TEST-T054 and DOC-T039 judge
    them; DOC-T030, open, edits the same list of item 1, and whichever
    merges second rebases and makes its statement agree."
```
