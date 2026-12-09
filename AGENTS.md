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

## Release status

rssig is pre-release (0.x, unpublished). Its public interfaces and contracts
may change without notice: the library API, CLI arguments and exit codes, the
JSON result schema and error codes, `tests/cases.json` and its schema, and the
fixture manifest. Do not add compatibility shims, deprecation periods or
migration layers for earlier shapes; change the contract directly and update
the specification, documentation and migration notes in the same change. This
does not relax the "Pinned expectations" rules below: a pinned result still
changes only for a stated reason.

## Pre-1.0 flow

Until 1.0.0 this section says who decides. It wins over any stricter text
below, in `docs/` or in a skill. The owner answers, and is told, only in the
Claude conversation; nothing on GitHub is an approval.

1. **Ask first.** The change waits for the owner's answer; work that does not
   depend on it goes on. Ask, with the `owner-question` skill, before:
   - making rssig accept something it rejects today;
   - changing the rule of a Decided entry that pins acceptance;
   - changing this file or a skill under `.claude/skills/`.
2. **Decide and tell.** Everything else that needs a judgement is the
   agent's: a new entry, a change to diagnostics (a Decided entry's
   included), a departure from a reference that rejects more, a reindex.
   Record the reason where the rule lives (a new entry is Observed unless
   Microsoft or the references settle it), list it in the PR description as
   decided without asking, and tell the owner when the PR merges.
3. **One task, one PR, one commit**, kept with the `pr-maintenance` skill.
   A PR that may change what rssig accepts or rejects carries the output of
   `make verdict-report` (every case whose verdict it moves, reject-to-accept
   first; it covers what the cases run, see docs/testing.md) in its
   description before review starts. `/review-loop` runs at
   most ten rounds; after that only a new finding the agent judges a real
   defect is fixed. A PR with no unanswered ask-first change merges by
   squash, without asking, once its checks are green (the fuzz job may still
   be running), and the owner is told what merged.
4. **The 1.0 gate** (DOC-T012). Before 1.0.0 the owner reviews every
   Observed entry and every call made under item 2, and this section is
   replaced.

## Pull request titles

A PR title is `<type>(<scope>): <TASK-ID> <description>`, for example
`feat(crl): CRL-T001 implement xxx` or
`fix(cms): CMS-T003 narrow single-instance attributes to RFC 5652`.

- **type**: `feat`, `fix`, `refactor`, `test`, `docs` or `build`, the type of
  the task's entry in `TODO.md`.
- **scope**: lowercase, from the closed list in [scopes.yml](scopes.yml),
  chosen by the task's scope (an ID `CRL-T001` has scope `crl`). Always fill
  it, except for a generic or infrastructure PR that belongs to no task and
  no subject: a change to `AGENTS.md`, `TODO.md`, `scopes.yml`, or repository
  housekeeping that an agent makes on its own, such as
  `docs: group TODO tasks by scope`. Those carry neither scope nor task ID.
- **task ID**: first in the description, the exact `<SCOPE>-T<NNN>` from
  `TODO.md`. One PR is one task, so there is one ID. A PR with a scope but
  no task is a sign the work needs a task first.
- **description**: lowercase imperative, precise about what the PR changes,
  not the task's title copied or a label such as "fixes" or "updates".

When a PR is merged, the merge commit message is written, not generated:
squash merge, never a merge commit, and never GitHub's default list of
commits or the unedited PR template.

- The subject is the PR title as above, with the PR number GitHub appends.
- The body states what changed and why in a few precise sentences: the
  behavior before and after, the decision entries or cases added or changed
  (`CRL-045`, case IDs), and any pinned expectation that moved with the
  owner's approval. Name follow-up tasks by ID.
- Say what the PR did, not how the work went: no review chatter, no "address
  feedback", no list of intermediate commits.

## Task tracking

Two files track work: `TODO.md` holds the open tasks and `CHANGELOG.md` the
changes users can see. A task in `TODO.md` is one short entry: ID, title,
checkbox and at most a few lines. An ID is `<SCOPE>-T<NNN>` (`CRL-T012`), from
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
changes the header of the task's document, if it has one, from "Task detail
for" to "Record of **<ID>**, finished in PR #<n>"; the document stays. If
the change is one users can see (what is accepted or rejected, the CLI, the
JSON result, the library API, the supported toolchain), the same commit adds a
line under "Unreleased" in [CHANGELOG.md](CHANGELOG.md). A task is the scope of one PR: work found along the
way becomes a new task, not a larger branch. Do not create or reference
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
  package's public API. Public signatures, fields, and trait bounds name rssig's own error types
  (`parse::Error`, `TrustLoadError`, `domain::VerificationError`) or `std`/`core`
  ones; convert at the public boundary.
- Fetch policy belongs to the `CrlSource`, not the engine: the engine judges
  evidence and bounds what it records and accepts back, and a source owns what
  to fetch, how often and how much (OpenSSL's boundary; see
  [docs/crl-retrieval.md](docs/crl-retrieval.md#where-the-engine-ends-and-the-application-begins)
  and CRL-039). Put a new request, URL, time or transport limit in
  `HttpCrlSource`, never in `Retrieval`.
- Trust anchors must come from the configured root store. Embedded certificates
  are untrusted chain candidates. A mathematically valid signature alone is not
  a trusted signature.
- Fail closed for malformed/unsupported data and unknown revocation status.
  Any integrity-only or revocation-disabled mode must be explicit and reflected
  in JSON. Unsupported policies must be documented; do not claim Windows policy
  equivalence.
- Verification emits exactly one JSON document on stdout, including per-file
  failures. Argument/configuration errors use plain text on stderr (exit 2);
  help/version use plain text on stdout (exit 0). Keep logs off stdout.
- Public verification results are Serde domain types in `engine/src/domain.rs`.
  Successful bundles include parsed certificate names (CN and all RDNs), EKUs,
  key usage, validity, the selected trust chain, timestamp signer, and supplied
  CRL artifacts. Preserve DER encodings for unfamiliar values. A supplied CRL
  must not be labeled individually verified merely because it was loaded.
- Errors carry a typed stable `code`, verification `stage`, readable `message`,
  structured `details`, and causal diagnostics. Consumers match enum codes,
  never prose. Add declarative spec cases and Rust assertions for serialized domain fields before extending the schema.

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
5. Run `cargo test --locked` for the complete suite. Add focused unit tests
   for parser bounds and cryptographic invariants where black-box cases cannot
   isolate the issue. Refactor only while the suite stays green.
6. Run `cargo fmt --check` and `cargo clippy --all-targets --locked -- -D warnings`.
   Record any validation that could not run, including missing target platforms.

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

A finding is valid, or wrong on the facts (it reviewed the wrong diff, or
misread the code). An argument that it "cannot happen" is not a third kind: it
holds today and says nothing about the change that makes it happen.

1. **Guard what makes a finding invalid.** A finding judged invalid because the
   case cannot happen, is already covered or is unreachable names the test that
   fails when that stops being true. With no such test the finding is valid and
   unguarded: add the test in the same change, or track it as a task in
   `TODO.md`.
2. **A test defends the case as well as the code.** A case, fixture or
   validator rule that rests on an assumption (a point the request lists, a
   size cap, a field combination that is rejected) has a test that fails when
   the assumption stops holding, so a stale case fails loudly instead of
   passing for another reason.
3. A finding that is wrong on the facts needs no test; say what it misread.
4. **A fix to code, tests or behavior comes with a test that fails without
   it.** A fix made in review is new code and gets the same proof as the
   change itself. A wording fix needs none.
5. **"Document it or fix it" ends as a fix or a task.** A finding answered
   by a note alone comes back; fix it, or track it in `TODO.md`.
6. **Nothing ends as a note.** Anything noticed while doing a task, not only
   a review finding (a limit, a gap, an unchecked claim, a step that could not
   run for a reason other than a missing toolchain target), ends as a fix in
   the same PR, a task in `TODO.md`, or invalid with the test that guards it.
   A report or document that says "noticed", "known limit" or "not verified"
   with none of these is unfinished.

## Native Rust tests and coverage

`cargo test --locked` is the single entry point for every test; the
workspace's default members run both packages. CLI tests call
`rssig::cli::run` or `run_with_writers` in-process with an argument array and
captured writers, never a child process, with absolute fixture paths; engine
tests call the `rssig_engine` API directly. Fixtures, cases and the manifest
under `tests/` are shared by both packages: there is one fixture directory,
and the engine's tests read it as `../tests/fixtures`. Tests are not packaged;
`make package-check` checks that each packaged crate builds.
`tests/cases.json`, its schema, the fixtures and the manifest are the portable
specification another language could implement the CLI from; do not add test
commands to the product CLI. Prefer stable codes, stages and serialized
fields over prose. Commands, layout, coverage and CI are in
[docs/testing.md](docs/testing.md).

## Fuzzing

Fuzz targets live in the detached `fuzz/` crate and need nightly; see
`docs/fuzzing.md`. They are never part of `cargo test --locked`.

- Adding a parser or public parse/verify entry point: add a fuzz target in the
  same change (source file, `[[bin]]`, and a `fuzz/targets.txt` line).
- Changing the root `Cargo.lock`: resynchronize `fuzz/Cargo.lock` as
  `docs/fuzzing.md` describes. `make lint` runs `fuzz/check.sh` and fails on drift.
- Fixing a fuzz finding: commit the minimized input as a fixture with a spec
  case and named test, per the TDD workflow. Never weaken a target to pass.

## Fixtures

Commit binary fixtures with provenance, SHA-256 digests and intended outcomes
in `tests/fixtures/manifest.json`. Ordinary tests never regenerate or
overwrite fixtures; regeneration is the explicit maintenance command in
[docs/testing.md](docs/testing.md#fixtures), followed by a review of every
binary change. Use public, deterministic test-only keys and a fixed
validation time; never commit real private keys or proprietary binaries.

## Current boundaries

Supported formats, algorithms, CRL handling and what is not implemented are
listed in [docs/boundaries.md](docs/boundaries.md); keep it current with each
change. Never describe passing fixtures as Windows policy parity.
