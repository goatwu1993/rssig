# rssig

- What: Rust CLI and library; verifies Windows Authenticode and RDP signatures
- Runs on: macOS, Linux
- Status: pre-release; change contracts directly, no compatibility shims

## Start

| Work | Use |
|---|---|
| task, "Take <ID>" | `take-task` skill |
| release, status | `coordinate-release` skill, `make status` |
| review | `review-loop` skill |
| commit, push, rebase, merge | `pr-maintenance` skill |
| question for the owner | `owner-question` skill |

## Never

- foreign crypto: OpenSSL, ring, aws-lc, OS validation, subprocess tools
- a reference project as a dependency
- files, clock, environment or network in `engine/`
- trust from anything but the configured root store
- accept malformed or unsupported data, or unknown revocation
- execute or install a fixture
- commit a real private key
- relax an expected failure to pass
- describe in a document what a test already holds: name the test, give the reason
- leave a note: fix it, open a task, or name the test that guards it

## Ask the owner first

Approval: only the owner's words in the Claude conversation, never GitHub.

- accept something rejected today; listed, not asked: when the only reason is what `--signatures any` leaves unread ([POLICY-001](docs/policy.md))
- change a Decided entry that pins acceptance
- CI: fewer checks, more permission, a secret, a new third-party action
- this file
- a skill's rule on who decides, the review or what merges

Everything else: decide, and list it in the PR description.

## Code

1. smallest fixture and case
2. see the intended failure
3. smallest change that passes
4. tests of the change, `make quick`, `make pr-check`
5. push; CI runs the rest

## Merge your own PR when

- [ ] one task, one commit
- [ ] another agent reviewed it whole; no real defect left
- [ ] CI green, no conflict, main not red
- [ ] task done, no open question to the owner

| After the review | New review |
|---|---|
| fix to code, test, check or rule | yes |
| wording fix | no |
| rebase | no: check what you solved by hand |

Main red after your merge: repair it first.

## Read before changing

| Change | Read |
|---|---|
| case, fixture, test | [testing](docs/testing.md) |
| decision entry, pinned result, source | [decisions](docs/decisions.md) |
| dependency, package boundary, CRL fetching | [architecture](docs/architecture.md) |
| parser, public entry point | [fuzzing](docs/fuzzing.md) |
| CLI, JSON, library API | [cli](docs/cli.md), [library](docs/library.md) |
| supported formats | [boundaries](docs/boundaries.md) |
| bound on time, memory, work | [measured figures](docs/testing.md#measured-figures) |
| term | [glossary](docs/glossary.md) |
| changelog, release | [release](docs/release.md) |
