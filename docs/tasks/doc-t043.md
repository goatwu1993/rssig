# DOC-T043 docs: Give the harness a version and a history page

Record of **DOC-T043**, finished in PR #383.

The owner, in the coordinating session's conversation on 2026-12-23: "also for
version the harness, so future new main/ochestator/release session know the
history and evolution of the harness in order to pickup and update ( just as
you do".

## Task scope

```yaml
outcome: >-
  `docs/harness.md` gives the harness a version number and the rule for raising
  it, and `docs/harness-history.md` says what each version changed; before, a
  new session had the current rules and no record of how they came.
changelog: none
changes:
  - "`docs/harness-history.md` (new): the versions, each with its main
    changes, not every pull request; the answers not yet on main, what was
    offered and not taken and how the owner works; \"Picking it up\", \"Where a
    figure comes from\" and \"What changing the harness has shown\""
  - "`docs/harness.md`: the version line and the rule under the title, and
    \"Not taken\" made to agree with the owner's answers of 2026-12-23"
  - "`docs/glossary.md`: the row **harness version**"
  - "`tests/repository/harness.rs`, `version_problems` and its two tests: the
    version line and the history's headings agree"
  - "`docs/testing.md`: the row \"Harness version\""
  - "`TODO.md`: the entries of DOC-T044 to DOC-T048 and BUILD-T053 and
    the DOC and BUILD rows of \"Next task numbers\""
  - "`docs/tasks/doc-t043.md`, `docs/tasks/doc-t044.md`,
    `docs/tasks/doc-t045.md`, `docs/tasks/doc-t046.md`,
    `docs/tasks/doc-t047.md`, `docs/tasks/doc-t048.md` and
    `docs/tasks/build-t053.md` (new): this record and the follow-ups' detail"
  - "`milestones/0.4.0.txt`: the lines of DOC-T043 to DOC-T048 and BUILD-T053"
must_not_change:
  - "AGENTS.md, anything under `.claude/` or `scripts/`, product code, cases
    and fixtures"
  - "what any rule asks of a session, but for raising the version, with its
    section, and moving the row of an answer that a pull request builds;
    \"Picking it up\" on the history page is a reading order, not a rule"
entries_read: []
entries_changed: []
cases: []
done_when:
  - "`cargo test --locked --test repository harness` and `make quick` pass"
  - "`a_harness_version_that_disagrees_with_its_history_is_named` names each
    broken copy, and `the_harness_version_is_the_history_pages_last` fails
    when the line of `docs/harness.md` is raised with no new heading"
  - "each pull request number, task ID, date, figure and quotation of the
    history page is one a command, a record in the tree or a pull request
    gives, but for what `open_points` names"
ask_first: none
depends_on: []
touches: [DOC-T025, DOC-T030, DOC-T033, DOC-T039, DOC-T042, DOC-T044, DOC-T046, DOC-T047, DOC-T048, TEST-T054, TEST-T055, BUILD-T035, BUILD-T008, BUILD-T029, BUILD-T040, BUILD-T043, BUILD-T048, BUILD-T050, DOC-T034, BUILD-T022, BUILD-T039, DOC-T020, DOC-T012, BUILD-T051, BUILD-T052]
review: "sonnet: documents, task entries and a repository test; nothing under engine/src or src, no case, fixture or decision entry"
risk: "high: a repository check is a checking script"
milestone: "0.4.0"
checked_against: 6bd8a66 2026-12-23
open_points:
  - "the coordinating session's log of the owner's selection prompts of
    2026-12-23 is the only source of the options not chosen: \"Description
    from the scope\", \"Follow-ups as pointers\", \"Decision entries as
    files, after 0.4.0\", \"No shared file (Recommended)\" and \"Whenever
    there is no conflict\""
  - "it is also the only source of the merge practice that
    `docs/tasks/doc-t047.md` records"
  - "PR #382, open, takes DOC-T043 too and merges after this one, so it is
    the one to renumber"
```

## What the page rests on

The coordinating session drafted the page. Each claim kept was read against
`git log`, the records under `docs/tasks/`, the descriptions and times of the
pull requests (`gh api repos/goatwu1993/rssig/pulls/<n>`) and the files each
changed. What no such source holds is named in `open_points`: among it, the
merge-order options not chosen and the practice DOC-T047 records.
