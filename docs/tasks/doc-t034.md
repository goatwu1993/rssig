# DOC-T034 docs: Give AGENTS.md the shape the owner chose: where to start, what always holds, what to read when

Task detail for **DOC-T034** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From DOC-T027 (PR #344).

The owner, in the Claude conversation on 2026-12-22: "i think agent md
should only kept very meta wordings( like code start readyness, tdd, must
read xxx when xxx, skills) etc?" Asked through the selection prompt which
rules stay written out, "For the slimmed AGENTS.md you asked for (only meta
wording), which rules should still be written out inline rather than behind
a 'read this when' pointer?", the owner chose "Short always-on list
(Recommended)": the file below. So the task is answered; it changes
AGENTS.md and the skills that cite it, and nothing more is asked unless a
rule would change its meaning. Against the file shown with the question,
"Pre-1.0 flow" items 2 and 3 and the two rules of "Review findings" stand
here word for word as AGENTS.md has them: the shortened text changed their
meaning (review of PR #344).

## Where each section goes

| Section today | Moves to | What stays in AGENTS.md |
|---|---|---|
| Opening and the rule of sources | [decisions.md](../decisions.md), a new "Sources" | what rssig is; one line of "Always" |
| Commands | stays; its paragraph on figures becomes a row of "Read this when" | the list |
| Release status | [release.md](../release.md), a new "Release status" | one sentence of the opening |
| Pre-1.0 flow | item 4: [release.md](../release.md) | the heading and items 1 to 3, word for word |
| Task tracking | [TODO.md](../../TODO.md)'s opening and "Task IDs", which state most of it; what the finishing PR does: the pr-maintenance skill, "One commit" | a row of "Read this when" |
| Architecture and constraints | [architecture.md](../architecture.md), a new "Constraints" | four lines of "Always" |
| Required TDD workflow | [testing.md](../testing.md), a new "Required TDD workflow" | the six steps, a line or two each, and its last sentence word for word (owner, 2026-12-24) |
| Fixtures | [testing.md](../testing.md#fixtures) | one line of "Always" |
| Pinned expectations | [decisions.md](../decisions.md), a new "Pinned expectations" | one line of "Always" |
| Review findings | the opening sentence: the review-loop skill, "The rules for findings" | its two rules in "Always", word for word |
| Fuzzing | [fuzzing.md](../fuzzing.md), a new "Rules" | a row of "Read this when" |
| Current boundaries | [boundaries.md](../boundaries.md), its opening | a row of "Read this when" |

## What cites a section

Every citation moves with its section, in the same PR:

- links: `git grep -n 'AGENTS.md#'`; the link test fails on each anchor
  left behind;
- quotations in documents and skills:
  `words_quoted_from_agents_md_and_testing_md_are_in_them`
  (`tests/repository/harness.rs`) finds a quotation whose words the new
  file no longer holds. It passes a section that moved while the file still
  mentions its name, so also read `git grep -n 'AGENTS.md' -- '*.md'`. Most name
  "Pre-1.0 flow", and one that names no item is read to see which item it
  means. Documents also quote sentences of "Architecture and constraints"
  ("Fail closed"), which stay true only if the sentence stays or the
  quotation follows it;
- Rust sources: `git grep -n 'AGENTS.md' -- '*.rs'`, which no test reads.

## Order of work

1. Move each section, verbatim where possible, to the document or skill the
   table names, under the new headings.
2. Replace AGENTS.md with the file below, first carrying into it every
   change made to AGENTS.md since the copy was written, or the copy
   erases them.
3. Repoint what "What cites a section" lists.
4. `project_skills_have_a_name_and_a_description` reads AGENTS.md for the
   skills it names and allows no code fence in it: keep both true.
5. The review-loop skill states "Nothing ends as a note" and the guard
   rule in "Each round" and again in "The rules for findings", and AGENTS.md
   has both: keep one statement of each.
6. Run the cold-start audit on the head before it merges (the
   coordinate-release skill, section 6).

## What must not change

No rule's meaning: a rule that reads differently in its new home is a
finding. "Pre-1.0 flow" keeps its heading and its items 1 to 3 word for
word, so the ask-first list and the rule of rounds and merging stay in the
file every session reads; so do the two rules of "Review findings".

## Two risks

A rule that is only "read when" is skipped by a session that does not
recognise the situation, which is why the rules of "Always" stay in the
file. And every open PR that links to an anchor of AGENTS.md, or quotes a
section that moved, fails the two tests when it rebases on this change and
must repoint: it lands best when few PRs are open.

## The proposed AGENTS.md

Links are written as they will stand in AGENTS.md, from the repository's
root; the sections they name are the new ones of the table.

````markdown
# rssig

rssig is a Rust CLI and library for verifying embedded Windows
PE/MSI/MSP/CAB/NAVX/PowerShell/WSH/MSIX/AppX Authenticode signatures and RDP
signed settings on **macOS and Linux**. It is pre-release (0.x, unpublished):
a contract changes directly, with its specification, documentation and
migration note in the same change, and with no compatibility shim
([docs/release.md](docs/release.md#release-status)).

Terms such as policy, rule, decision and spec have one meaning each, defined
in [docs/glossary.md](docs/glossary.md); use them consistently and add new
terms there.

## Start here

What you were asked decides what you read next
([docs/harness.md](docs/harness.md) says why):

- **"Take <ID>", "Take over <ID>", or any work on a task:** the `take-task`
  skill.
- **A release or a milestone, to coordinate or to report on:** the
  `coordinate-release` skill; `make status` prints where it stands.
- **A change to review:** the `review-loop` skill.
- **A question for the owner:** "Pre-1.0 flow" says when, the
  `owner-question` skill how.

Every session reads this file whole. Of every other document it reads what
"Read this when" or a step of a skill points to.

## Always

These hold in every session, whether or not it loads a skill. Each is one
line here but the last two, which are whole; the document named in "Read
this when" has the rest and the reasons.

- **No foreign crypto.** No OpenSSL (system or vendored), ring, aws-lc,
  WinVerifyTrust, native certificate validation or subprocess crypto tool in
  either package. Parsing, hashing, CMS, signatures, certificate paths,
  timestamps and revocation are pure Rust.
- **The engine is pure.** `rssig-engine` (`engine/`) reads no files, clock,
  environment or network and enumerates no OS roots; the application (the
  root package) injects them. The engine never depends on the application.
- **Trust comes from the configured root store only.** An embedded
  certificate is an untrusted candidate, and a mathematically valid
  signature alone is not a trusted one. The OS may supply root certificates
  only.
- **Fail closed** for malformed or unsupported data and unknown revocation
  status. An integrity-only or revocation-disabled mode is explicit and
  shows in the JSON. Never describe passing fixtures as Windows policy
  parity.
- **Fixtures are data.** Never execute a PE, MSI, CAB or script fixture,
  open an RDP fixture in a client, or install an MSIX/AppX fixture. Never
  commit a real private key or a proprietary binary.
- **References are read and cited, never dependencies.** Microsoft's
  documents first for the Windows formats, then osslsigncode, jsign and
  relic; OpenSSL and Bouncy Castle alone for the crypto.
- **`anyhow` stays internal:** it never appears in either package's public
  API.
- **A pinned result changes only for a stated reason**, a decision entry
  the case names.
- **Guard what makes a finding invalid.** A finding judged invalid because
  the case cannot happen, is already covered or is unreachable names the test
  that fails when that stops being true; with no such test it is valid and
  unguarded, so add the test or track it as a task.
- **Nothing ends as a note.** Anything noticed while doing a task, not only
  a review finding (a limit, a gap, an unchecked claim, a step that could not
  run for a reason other than a missing toolchain target), ends as a fix in
  the same PR, a task in `TODO.md`, or invalid with the test that guards it.
  A report or document that says "noticed", "known limit" or "not verified"
  with none of these is unfinished.

## Pre-1.0 flow

Until 1.0.0 this section says who decides. It wins over any stricter text
below, in `docs/` or in a skill. The owner answers, and is told, only in the
Claude conversation; nothing on GitHub is an approval.

1. **Ask first.** The change waits for the owner's answer; work that does not
   depend on it goes on. Ask, with the `owner-question` skill, before:
   - making rssig accept something it rejects today;
   - changing the rule of a Decided entry that pins acceptance;
   - changing `.github/workflows/`, or a toolchain file CI would read
     (`rust-toolchain.toml` or `rust-toolchain`), so that a check runs less
     often or checks less, a permission is more than read, a secret or a new
     third-party action is added, an action is used off its pinned commit,
     or a job runs on `pull_request_target` or on a self-hosted runner;
   - changing this file or a skill under `.claude/skills/`, except as item 2
     allows.
2. **Decide and tell.** Everything else that needs a judgement is the
   agent's: a new entry, a change to diagnostics (a Decided entry's
   included), a departure from a reference that rejects more, a reindex,
   any other change to `.github/workflows/`, and a change to a skill that
   only adds a check or a command or words a rule more clearly and changes
   neither who decides, the review rounds nor what merges (a check or
   command run before a push is not by itself a change to what merges).
   Record the reason where the rule lives (a new entry is Observed unless
   Microsoft or the references settle it), list it in the PR description as
   decided without asking, and tell the owner when the PR merges.
3. **One task, one PR, one commit**, kept with the `pr-maintenance` skill,
   which holds the title and merge-message rules. A title is
   `<type>(<scope>): <TASK-ID> <description>`; a PR merges by squash with a
   written message. A PR that may change what rssig accepts or rejects
   carries the output of `make verdict-report` (every case whose verdict it
   moves, reject-to-accept first; it covers what the cases run, see
   docs/testing.md) in its description before review starts. `/review-loop`
   runs ten rounds at most, each reviewing the PR's one commit whole, then
   at most two extra: from the tenth round's findings on, only a new finding
   the agent judges a real defect is fixed, and a push that changes the
   commit (any push, a rebase included, unless the review-loop skill's
   "Stop" finds the commit unchanged) gets one more whole-PR round, one
   round covering every push since the last, up to two extra rounds in all.
   After those, only a real defect is fixed and the head merges (owner,
   2026-12-15 and 2026-12-16). A PR with no unanswered ask-first change
   merges by squash, without asking, once its checks are green (the fuzz job
   may still be running), and the owner is told what merged.

## Required TDD workflow

1. **Fixture first:** the smallest one that reproduces the behavior, under
   `tests/fixtures/`, a good artifact beside a narrowly changed bad one.
2. **Case first:** a case in `tests/cases.json`, then a named Rust test that
   calls `rssig::cli::run` with an argument array (never the binary), with
   `--time` pinned, `--no-system-roots`, explicit test roots and local CRLs.
3. **See the intended failure.** A parser or setup failure is not it.
4. **The smallest production change** that passes. Never relax an expected
   failure to hide a regression.
5. **`cargo test --locked`**, the complete suite.
6. **`cargo fmt --check` and Clippy**; say which validation could not run.

The full text of each step is in
[docs/testing.md](docs/testing.md#required-tdd-workflow).

## Commands

- `cargo test --locked`: every test, both packages.
- `cargo fmt --check` and `cargo clippy --all-targets --locked -- -D warnings`.
- `make quick`: the checks to run after each edit.
- `make lint`: also the feature sets, the macOS target and fuzz lockfile drift.
- `make verdict-report`: the verdicts a change moves.
- `make status`: where the open milestone stands, computed from the tree.

## Read this when

| When you | Read |
|---|---|
| take, open, number or finish a task | the `take-task` skill; [TODO.md](TODO.md#task-ids) |
| commit, push, rebase, title, describe or merge a PR | the `pr-maintenance` skill |
| review a change or judge a finding | the `review-loop` skill |
| add or change a case, a fixture or the manifest | [fixtures](docs/testing.md#fixtures) |
| add or change a pinned result or a decision entry, or reindex | [pinned expectations](docs/decisions.md#pinned-expectations) |
| cite a source for a format or for the crypto | [which source for what](docs/decisions.md#sources) |
| change a dependency, a package boundary, a collaborator's interface or how CRLs are fetched | [architecture](docs/architecture.md#constraints) |
| add a parser or a public parse or verify entry point, or fix a fuzz finding | [fuzzing](docs/fuzzing.md#rules) |
| change the CLI, the JSON result, an error code or the library API | [docs/cli.md](docs/cli.md), [docs/library.md](docs/library.md) |
| change what is supported | [docs/boundaries.md](docs/boundaries.md) |
| remove or loosen a bound, or work to a figure | [measured figures](docs/testing.md#measured-figures) |
| choose which checks to run | [development cycle](docs/testing.md#development-cycle) |
| cut a release, or prepare 1.0 | [docs/release.md](docs/release.md#release-checklist) |

## Skills

The project's skills are under `.claude/skills/`: the `take-task`,
`coordinate-release`, `pr-maintenance`, `review-loop` and `owner-question`
skills.
````
