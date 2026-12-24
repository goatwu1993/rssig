# DOC-T030 docs: Say in AGENTS.md that a CI change is asked first only when it weakens a check or widens what a job may do

Record of **DOC-T030**, finished in PR #404.

## Task scope

```yaml
outcome: >-
  A change to `.github/workflows/`, or to a toolchain file CI would read, waits
  for the owner only when a check runs less often or checks less, or a job can do
  more: a permission more than read, a secret, a new third-party action, an action
  used off its pinned commit, a `pull_request_target` trigger or a self-hosted
  runner; before, every change to the workflows waited.
changelog: none
changes:
  - "`AGENTS.md`, \"Pre-1.0 flow\": item 1 gains the change to
    `.github/workflows/`, or to a toolchain file CI would read, that is
    asked first, item 2 names any other as the
    agent's"
  - "`docs/tasks/doc-t034.md`, the proposed AGENTS.md: the same words in its
    items 1 and 2"
  - "`TODO.md`, \"Task IDs\": a CI change leaves what the owner has reserved"
  - "`TODO.md`, the entries of BUILD-T011, BUILD-T019, BUILD-T052 and
    BUILD-T055: the \"(owner decision)\" marker goes, and with BUILD-T055's
    the sentence that lets BUILD-T047's session take it; BUILD-T019 links its
    new document; BUILD-T009: it stays, with why;
    TEST-T051: pinning CI's toolchain is still asked first, since it checks
    less; this task's entry goes"
  - "`docs/release.md`, \"Proposed CI jobs\": the rule of 2026-12-01 gives way
    to a link to AGENTS.md and three readings of its words: a check includes a
    scheduled run, a new third-party action is one no workflow uses, and added run time
    alone is not asked"
  - "`docs/pkits.md`, \"A CI job\": the owner no longer decides every CI change"
  - "`docs/tasks/build-t008.md`, `docs/tasks/build-t009.md`,
    `docs/tasks/build-t027.md`, `docs/tasks/build-t052.md`,
    `docs/tasks/build-t055.md` and `docs/tasks/doc-t048.md`: each sentence
    that rests on the rule of 2026-12-01"
  - "`docs/tasks/doc-t037.md`: the two gaps items 1 to 3 now answer go: whether
    a session may push a workflow file, and who makes and merges a CI change"
  - "`docs/harness.md`: version 10; `docs/harness-history.md`: its section, and
    the answer's row leaves \"Answered, not yet on main\""
  - "what the cold-start audit and the review found:
    `docs/tasks/build-t019.md` (new), `docs/tasks/build-t009.md`,
    `docs/tasks/build-t055.md`, `docs/tasks/doc-t036.md` and
    `docs/tasks/doc-t049.md`"
  - "`docs/tasks/doc-t030.md`: becomes a record"
must_not_change:
  - "what else items 1 and 2 of \"Pre-1.0 flow\" ask first or leave to the
    agent, and all of items 3 and 4"
  - "that a pull request changing anything under `.github/` is high risk
    (docs/glossary.md, \"checking script\")"
  - "any file under `.github/`: the freed tasks are not carried out here"
  - "an answer the owner gave about CI (BUILD-T008, BUILD-T029, BUILD-T047),
    and `docs/tasks/build-t047.md`, whose sentence on it stays true"
entries_read: []
entries_changed: []
cases: []
done_when:
  - "items 1 and 2 of AGENTS.md's \"Pre-1.0 flow\" and of the proposed file in
    `docs/tasks/doc-t034.md` are the same text, and hold each condition of the
    owner's two answers and no other"
  - "of the entries of BUILD-T009, BUILD-T011, BUILD-T019, BUILD-T052 and
    BUILD-T055 in `TODO.md`, only BUILD-T009's holds \"(owner decision\", and
    `make status` lists BUILD-T055 as ready"
  - "a reading of what `git grep -n -i -E 'CI change|reserved|decides CI' -- '*.md'`
    prints finds no sentence outside a record or `docs/harness-history.md` that says every CI
    change is the owner's"
  - "`cargo test --locked --test repository` passes, and CI's checks of the
    head are green"
  - "the cold-start audit of the coordinate-release skill's section 6 ran on
    the head marked ready, and each thing it reported ended as a fix or a task"
ask_first: >-
  answered 2026-12-24: (1) 2026-12-23, "When should a session ask you about
  CI?": "Only when checks weaken (Recommended)" (PR #375); (2) 2026-12-24,
  "Should these three stay asked first?": "Keep all three asked (Recommended)".
depends_on: []
touches: [BUILD-T008, BUILD-T009, BUILD-T011, BUILD-T019, BUILD-T027, BUILD-T052, BUILD-T055, DOC-T025, DOC-T033, DOC-T034, DOC-T036, DOC-T037, DOC-T048, DOC-T049, TEST-T051]
review: "sonnet: AGENTS.md, task entries and documents; nothing under engine/src or src, no case, fixture or decision entry"
risk: "high: AGENTS.md changes"
milestone: 0.4.0
checked_against: 89ffdc4 2026-12-24
open_points:
  - "BUILD-T052 is held by an open pull request, #403, whose session may ask
    the owner under the old rule; whichever merges second rebases"
```

## Owner decision

2026-12-23, in the Claude conversation: "Only when checks weaken
(Recommended)": "A session may add or speed up a check, and tell you, if
nothing runs less often or checks less, rights stay read-only, with no secret
and no new third-party action. Pro: T011, T019 stop waiting. Con: loosens your
2026-12-01 rule; added run time is not asked. Today's daily macOS and nightly
fuzz answers would still be asked: they run less. Changes AGENTS.md."

The question was "When should a session ask you about CI?" (PR #375).

2026-12-24, in the Claude conversation, after the review of PR #404 found that
those words leave three changes to the agent: a `pull_request_target` trigger,
a self-hosted runner, and pointing an action already in use at another commit
or at a tag. "Should these three stay asked first?": "Keep all three asked
(Recommended)": "AGENTS.md names the three beside the four conditions you chose.
Pro: each can widen a job's reach or run other code with no new permission line
to notice. Con: a routine update of an action's pinned commit waits for you.
Now: a few lines in #404 and one more review round. Later: easy to loosen." Not
chosen: "Ask, except for pin updates" and "Merge as answered". Item 1 says "off
its pinned commit", so that a branch is asked about as a tag
is, and a new step that uses an action by either as well as a changed one.

The rule of 2026-12-01, given with BUILD-T005, was that every change under
`.github/workflows/` is asked first. TEST-T051's entry held a `rust-toolchain`
file to it, so item 1 names that file: a session that reads AGENTS.md alone
would otherwise pin the toolchain without asking.

## How the words are read

[AGENTS.md](../../AGENTS.md#pre-10-flow), items 1 and 2, holds the rule and
[release.md](../release.md#proposed-ci-jobs) how its words are read. The tasks
it was read against:

| Task | Its change | Asked first |
|---|---|---|
| BUILD-T011 | one target more in a step the job has | no: it checks more |
| BUILD-T019 | a new job that runs `make pkits` | no, while it is built as `limbo.yml` is: the workflows' actions at their pinned commits, and read permission |
| BUILD-T052 | a split Lint job, a build cache | no, while every pass still runs as often and no new third-party action is added |
| BUILD-T055 | an upload in more cases, by an action the workflow has | no |
| BUILD-T009 | a job with `contents: write` that drafts a release | yes |
| TEST-T051 | CI's toolchain pinned, in a workflow or by a toolchain file its jobs would read | yes: newer releases go unchecked |
