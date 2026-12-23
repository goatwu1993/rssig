# BUILD-T033 build: Add `make pr-check`, the checks of a PR's commit and description to run before each push

Record of **BUILD-T033**, finished in PR #349. From
[DOC-T026](doc-t026.md), the study of the review ledgers of the 75 PRs merged
from #260 to #336; the PR counts are keyword matches over the ledgers.

## Task scope

```yaml
outcome: >-
  `make pr-check` fails a branch whose commit or pull request breaks one of the
  checks `changes` lists for `scripts/pr-check.sh`, before a review round reads
  for it.
changelog: none
changes:
  - "`scripts/pr-check.sh` (new), commit: it fetches main; one commit on main; main an ancestor; the subject's form; no message line starting with `#`"
  - "the same script, text: a backticked snake_case name in the message that no `fn` has and no tracked file but Markdown writes; a count of tests, cases or fixtures with no command on its line; a field over five lines that is not a list; a code block that is not closed"
  - "the same script, not read for counts or fields: the subject, code blocks, the attribution lines, and the description's verdict report and review ledger; not read for counts: inline code, a number that names a thing (after `RFC`, `PR`, `exit`, `step` and the like), and the owner's answers, the message's `Owner:` field included"
  - "the same script, pull request: the title equals the subject; the description's verdict report was made from the head's inputs. A description with no report passes"
  - "the same script, sources: title and description from the open pull request of the branch pushed to, or the description from the file `PR_CHECK_DESCRIPTION` names. It exits 1 on a failure, 3 when a check could not run, 0 with no pull request yet"
  - "`scripts/verdict-inputs.sh` (new): one digest, of the working tree or of a commit, of the two packages' sources and manifests, the lockfile, and the cases, fixtures and specification runner under `tests/`. Documents and test-only sources are left out, as they move no verdict"
  - "`scripts/verdict-report.sh`: prints a `head:` line with the commit and that digest"
  - "`Makefile`, `pr-check`: the target, phony, with its help text"
  - "`tests/repository/pr_check.rs` (new): each check on a small repository; `tests/repository.rs`: the module"
  - "`docs/testing.md`: what the target checks, the report's `head:` line, and the new module's row under \"Repository checks\""
  - "`docs/harness.md`, \"Write less, check by machine\": the sentence that says the check will come"
  - "`.claude/skills/take-task/SKILL.md`, section 5, \"The work\": `make pr-check` before every push, on the description about to be sent"
  - "`TODO.md`: the DOC-T028 entry says what the check now asks of a rebase; DOC-T036 and DOC-T037 (new entries and documents) hold what the cold-start audit found that predates the task, each with its line in `milestones/0.4.0.txt`"
already_done:
  - "the record header a first push could not pass: the take-task skill opens the draft at the claim, so the number is known before the header is written"
must_not_change:
  - "anything under `engine/src` or `src`, any case or fixture, and so any verdict, JSON or exit code of rssig"
  - "what `make verdict-report` compares: its output only gains a line"
  - "what CI runs"
entries_read: []
entries_changed: []
cases: []
done_when:
  - "for each check, a test of the new module passes on a good branch and fails on one broken in that way only"
  - "`make pr-check` exits 0 on this pull request's head"
  - "`make verdict-report` prints the `head:` line"
  - "`cargo test --locked`, `cargo fmt --check` and Clippy pass"
  - "the description lists the cold-start audit under \"Checks\", as a change to a skill needs"
ask_first: "answered 2026-12-23: Should a skill name `make pr-check` as a check before each push? The owner chose \"take-task only\": section 5 of that skill, and not the pr-maintenance skill."
depends_on: []
touches: [BUILD-T022, TEST-T052, DOC-T021, DOC-T028]
review: "sonnet: scripts, tests and documents; nothing under `engine/src` or `src`, no case, fixture or entry"
milestone: 0.4.0
checked_against: 202a4ba 2026-12-23
```

## What it was to check

One script behind a `make` target, run before each push, for what a review
round otherwise finds by reading:

| Class | PRs | Check |
|---|---|---|
| more than one commit on main | | `git rev-list --count origin/main..HEAD` prints 1 |
| a branch that main has moved past | | `origin/main`, fetched, is an ancestor of the head (the session of PR #338 pushed once without noticing that main had moved) |
| the title's or the subject's form | 15 | the subject is `<type>(<scope>): <TASK-ID> <description>` with a scope of `scopes.yml`, or the form without scope and ID that the pr-maintenance skill allows a PR of no task, and the PR's title equals it |
| a commit-message line that starts with `#` | | none does |
| a stale verdict report | 16 | the report in the description names a head, and no verification code changed between that head and the current one (the review-loop skill's step 6 runs it again only then) |
| a test the commit message names that the tree lacks | | each is a `fn` in the tree |
| a count in the commit message or description that the tree does not bear out | 11 | each "N tests", "N cases" or "N fixtures" is counted again, or none is written |

The task also held the two limits of the fixed form (the pr-maintenance
skill, "Title and description"): five lines a field, and a figure only beside
its command. Owner, 2026-12-23, asked which skill names the target:
"take-task only".
