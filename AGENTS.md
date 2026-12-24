# rssig

rssig is a Rust CLI and library for verifying embedded Windows PE/MSI/MSP/CAB/NAVX/PowerShell/WSH/MSIX/AppX Authenticode
signatures and RDP signed settings on **macOS and Linux**.

Reference implementations are read-only sources to read and cite, never
dependencies; do not require any of them at build or runtime.

- **Windows formats only** (how PE, MSI/MSP, CAB, NAVX, PowerShell, WSH,
  RDP and MSIX/AppX files are parsed, hashed and embed their signature):
  Microsoft's documentation comes first: its format specifications, the
  learn.microsoft.com pages, and its security bulletins and advisories, which
  record what Windows enforces. Cite each by title, URL and date, and quote
  it; do not commit a copy whose licence forbids it. Where Microsoft documents
  nothing, or its documents conflict, use osslsigncode, jsign and relic
  together (local `osslsigncode/`, `jsign/` and `relic/` clones). Where those
  disagree, another implementation may break the tie, named with its commit
  in the entry that uses it. A rule that departs from what Microsoft
  documents says so and why.
- **Never for the underlying crypto.** CMS/PKCS#7, signatures, timestamps,
  certificates, certificate paths, CRLs and revocation use OpenSSL and Bouncy
  Castle, at the commits in [docs/decisions.md](docs/decisions.md#entry-format).
  Do not cite osslsigncode, jsign or relic as evidence there, even where they
  wrap one of those libraries.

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

Every session reads this file whole. Of `TODO.md` and `docs/testing.md` it
reads what a step points to.

## Commands

Before a push a session runs `make quick`, the tests of what it changed and
`make pr-check`; CI runs those marked "CI's" for each pushed head (owner,
2026-12-23).

- `make quick`: formatting, lockfile drift, the repository checks and Clippy.
- `make pr-check`: the commit and its pull request.
- `cargo test --locked`: every test, both packages. CI's.
- `cargo fmt --check` and `cargo clippy --all-targets --locked -- -D warnings`.
- `make lint`: also the feature sets, the macOS target and fuzz lockfile drift.
  CI's.
- `make verdict-report`: the verdicts a change moves (see "Pre-1.0 flow").
  CI's, for a pull request.
- `make status`: where the open milestone stands, computed from the tree and
  the open pull requests.

Layout, coverage, CI and the harnesses (`make limbo`, `make pkits`,
`make package-check`) are in [docs/testing.md](docs/testing.md).
A change that removes or loosens a bound on the time, memory or work a file
can cost, or whose task says a figure of time, memory or work must be met,
follows [Measured figures](docs/testing.md#measured-figures) before it is
measured and before it merges.

## Release status

rssig is pre-release (0.x, unpublished): the library API, CLI, JSON result
and error codes, `tests/cases.json` and the fixture manifest may change
without notice. Change a contract directly, with its specification,
documentation and migration note in the same change; add no compatibility
shims, deprecation periods or migration layers. A pinned result still changes
only for a stated reason ("Pinned expectations").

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
   docs/testing.md), as CI made it for the head, in its description before
   review starts. A PR's risk class decides its review and its rebase
   (owner, 2026-12-23). High risk: product code (`engine/src`, `src`), a
   case, a fixture, an acceptance entry, AGENTS.md, a skill or a checking
   script; low risk: everything else (docs/glossary.md has the detail). A
   high-risk PR merges from the latest main, and `/review-loop`
   runs ten rounds at most, each reviewing the PR's one commit whole, then
   at most two extra: from the tenth round's findings on, only a new finding
   the agent judges a real defect is fixed, and a push that changes the
   commit (any push, a rebase included, unless the review-loop skill's
   "Stop" finds the commit unchanged) gets one more whole-PR round, one
   round covering every push since the last, up to two extra rounds in all.
   After those, only a real defect is fixed and the head merges (owner,
   2026-12-15 and 2026-12-16). A low-risk PR has one such round; the fixes
   of a round's findings are checked by the test suite, which CI runs, and
   by `make pr-check`, with no further round. Any other change to its
   commit gets a round, a rebase for a conflict included unless, once a
   renumbered new task has its new number, nothing but the three lists (the
   changelog, the task-number table and the release task list) and that
   task's own entry beside main's was in conflict (docs/glossary.md,
   "list-only rebase"; owner, 2026-12-23). Any change, a fix included, that
   makes the PR high risk puts it under the rules above, where it stays. A
   low-risk PR merges without a rebase when git reports no conflict. A PR
   with no unanswered ask-first change merges by squash, without asking,
   once its checks are green (the fuzz job may still be running) and the
   `pr-maintenance` skill's "Merge" conditions hold, and the owner is told
   what merged.
4. **The 1.0 gate** (DOC-T012). Before 1.0.0 the owner reviews every
   Observed entry and every call made under item 2, and this section is
   replaced.

## Task tracking

Two files track work: `TODO.md` holds the open tasks and `CHANGELOG.md` one
line for each merged pull request. A task in `TODO.md` is one short entry: ID,
title, checkbox and at most a few lines. An ID is `<SCOPE>-T<NNN>` (`CRL-T012`), from
the closed scope list in [scopes.yml](scopes.yml) and the rules in
[TODO.md](TODO.md#task-ids); a new task takes its scope's number from
[Next task numbers](TODO.md#next-task-numbers) and raises it in the same
change. The entry's type and title make the PR title.
Detail longer than that goes in `docs/tasks/<id>.md` (`docs/tasks/crl-t012.md`),
linked from the entry. The PR that finishes a task removes its entry; its
record is that PR and its squash commit, whose subject names the task ID (a
PR that finishes other tasks too, as one recording an owner's answers does,
names each in the commit body). The
same PR records any owner answer where its rule lives (a decision entry), and
deletes the task's document, if it has one, after moving any fact only it
holds to where its rule lives (a decision entry, or the document a user or
agent reads for it) and any open gap to a task. Every
PR, one with no task included, adds one line under "Unreleased" (the PR that
makes a release, under that release) in [CHANGELOG.md](CHANGELOG.md), in its
own commit: under Features for a `feat`, Fixes for a `fix` and Others for every
other type, at most 120 characters that end with the PR's number, in the form
that file's first lines show. A fact a user needs about the change goes in its
specification or its migration note ("Release status"), not in the line. A task
is the scope of one PR: work found along the way becomes a new task, not a
larger branch. Do not create or reference
GitHub issues to track tasks or sub-items.

## Architecture and constraints

- The workspace has two packages. `rssig-engine` (`engine/`) is the engine:
  pure logic, policy options (`VerifyOptions`) and the interfaces of its
  collaborators (`CrlSource`, `Logger`); it reads no files, clock, environment or network
  and enumerates no OS roots. `rssig` (the root) is the application: the CLI
  and the defaults it injects, namely `HttpCrlSource` (`src/crl.rs`), OS roots
  (`src/roots.rs`), host limits and the default policy built from CLI flags.
  The engine never depends on the application; put a default in the
  application and give the engine an interface for it.
- Use pure Rust for PE/MSI/CAB/NAVX/PowerShell/MSIX/AppX parsing/hashing, CMS/PKCS#7, signature verification,
  certificate path validation, timestamps, and revocation validation.
- The OS may supply root certificates only. `rustls-native-certs` is the current
  adapter, in the application (`src/roots.rs`); the engine receives the roots
  and enumeration errors through `TrustStore::from_system_roots`, rejects a
  partial enumeration and validates each root. macOS framework calls are allowed for root enumeration, never for
  signature, chain, timestamp, or revocation verification.
- Do not introduce OpenSSL (system or vendored), ring, aws-lc, WinVerifyTrust,
  native certificate validation, or subprocess crypto tools into either package.
- RustCrypto implements the cryptographic primitives. rssig's own path
  builder (`engine/src/trust/rssig_path/`) and CRL reader
  (`engine/src/trust/rssig_crl.rs`) use our RustCrypto algorithm adapter.
  rssig alone decides revocation, in the path callback. webpki is a test-only
  dependency: the test-only features run it beside rssig's builder and reader
  and fail on any difference that is not a predicted difference (typed, with
  webpki's outcome predicted exactly; see the glossary); no product build
  compiles it. Review the resolved dependency graph of both
  packages when changing dependencies.
- `anyhow` is internal error plumbing only and must not leak into either
  package's public API; convert at the public boundary to rssig's own error
  types or `std`/`core` ones.
- Fetch policy belongs to the `CrlSource`, not the engine: put a new request,
  URL, time or transport limit in `HttpCrlSource`, never in `Retrieval`
  ([docs/crl-retrieval.md](docs/crl-retrieval.md#where-the-engine-ends-and-the-application-begins), CRL-039).
- Trust anchors must come from the configured root store. Embedded certificates
  are untrusted chain candidates. A mathematically valid signature alone is not
  a trusted signature.
- Fail closed for malformed/unsupported data and unknown revocation status.
  Any integrity-only or revocation-disabled mode must be explicit and reflected
  in JSON. Unsupported policies must be documented; do not claim Windows policy
  equivalence.
- The output contract (one JSON document on stdout, stderr and exit codes,
  what a result and an error carry, codes matched never prose) is in
  [docs/cli.md](docs/cli.md) and [docs/library.md](docs/library.md). Add
  declarative spec cases and Rust assertions for serialized domain fields
  before extending the schema.

## Required TDD workflow

1. Before changing behavior, commit or add the smallest fixture reproducing it
   under `tests/fixtures/`. Pair a good artifact with a narrowly changed bad
   artifact when possible. Never execute PE/MSI/CAB or script fixtures, open RDP fixtures in a client, or install MSIX/AppX fixtures.
2. Add a case to `tests/cases.json` first; it and the fixtures/manifest are the
   language-independent specification. Add a named Rust test under `tests/cli/`
   for implementation-specific checks of the fixture, CLI argv, exit
   code, and serialized domain result; a library-API check that needs no CLI
   goes under `engine/tests/`. Invoke the Clap-based `rssig::cli::run`
   directly with an argument array and captured writer; never spawn the binary.
   Pin `--time`, use `--no-system-roots` with explicit test roots, and provide
   local CRLs so tests are independent of wall time, network, OS roots, and paths.
3. Run the focused Cargo test and observe the intended **failure**. A parser or
   setup failure is not evidence of the target cryptographic failure.
4. Make the smallest production change that passes the testcase. Preserve all
   existing good and bad expectations; never relax expected failures to hide a
   verifier regression. Changing a pinned expectation on purpose follows
   "Pinned expectations" below.
5. Run the tests of what changed; CI runs `cargo test --locked`, the
   complete suite, for each pushed head. Add focused unit tests
   for parser bounds and cryptographic invariants where black-box cases cannot
   isolate the issue. Refactor only while the suite stays green.
6. Before a push run `make quick` and `make pr-check`; CI runs `make lint`
   and, for a pull request, `make verdict-report`.
   Record any validation that could not run, including missing target platforms.

Fixtures, cases and the manifest under `tests/` are shared by both packages
(the engine reads them as `../tests/fixtures`); with `tests/cases.json` and
its schema they are the portable specification another language could
implement the CLI from, so do not add test commands to the product CLI.

What a test can hold, a test holds: a document names the test and gives the
reason, and does not describe the behaviour again.

## Fixtures

Commit binary fixtures with provenance, SHA-256 digests and intended outcomes
in `tests/fixtures/manifest.json`. Ordinary tests never regenerate or
overwrite fixtures; regeneration is the explicit maintenance command in
[docs/testing.md](docs/testing.md#fixtures), followed by a review of every
binary change. Use public, deterministic test-only keys and a fixed
validation time; never commit real private keys or proprietary binaries.

## Pinned expectations

A case pins what the verifier does, not proof that it is right.

1. **Every pinned result needs a reason:** a numbered decision entry (format
   and the index for each prefix, such as `CRL-`, `TIME-` and `PATH-`, in
   [docs/decisions.md](docs/decisions.md)) that the case names in
   `"decision"`. "The code did this" is not a reason. Until it names one, a
   case is claimed by an index and candidate rule in
   `tests/decision-claims.json`.
2. **Decided or observed:** a Decided entry changes only with the repository
   owner's approval, recorded in the PR; an Observed one may change when a
   better result is argued.
3. **Safety or wording:** an entry pins acceptance or diagnostics. A wording
   disagreement never blocks a correct fix; an acceptance pin is never
   loosened without a Decided reason.
4. **Conflicts go to the owner:** judge a review finding that contradicts a
   pinned case on its merits; if it may be right, ask the owner and name the
   case in the PR.
5. **Only `main` is existing:** a case added earlier in the same branch or PR
   is no reason to decline a fix.
6. **Compare with a second implementation** for a disputed revocation, path
   or CRL result, as [docs/decisions.md](docs/decisions.md) describes.
7. **Audit before adding:** before adding or changing an entry, check it
   against every index ([which index](docs/decisions.md#which-index)): it must
   not duplicate, contradict or overlap another entry, and it must sit in the
   index that asks its question.
8. **Reindex on a real conflict:** when an entry turns out to duplicate,
   contradict or sit in the wrong index, record it as a task and fix it in a
   reindex PR: merge or move the entry, renumber and reorder the affected
   indexes, and rename its cases and fixtures, in one owner-approved PR that
   says so and lists the old-to-new mapping in its description; the
   repository keeps no tombstones or mapping tables. Doing it in the PR that
   found it also needs the owner's approval.

## Review findings

How to judge and close each finding is in the `review-loop` skill. Two
rules hold for all work:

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

## Fuzzing

Fuzz targets live in the detached `fuzz/` crate and need nightly
([docs/fuzzing.md](docs/fuzzing.md)); they are never part of
`cargo test --locked`.

- Adding a parser or public parse/verify entry point: add a fuzz target in the
  same change (source file, `[[bin]]`, and a `fuzz/targets.txt` line).
- Fixing a fuzz finding: commit the minimized input as a fixture with a spec
  case and named test, per the TDD workflow. Never weaken a target to pass.
- `make lint` fails when `fuzz/Cargo.lock` drifts from the root lock.

## Current boundaries

Supported formats, algorithms, CRL handling and what is not implemented are
listed in [docs/boundaries.md](docs/boundaries.md); keep it current with each
change. Never describe passing fixtures as Windows policy parity.
