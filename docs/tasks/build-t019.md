# BUILD-T019 build: Run `make pkits` in CI

Task detail for **BUILD-T019**. The job is described in [pkits.md](../pkits.md#a-ci-job), "A CI job".

## Task form

```yaml
goal: A workflow runs NIST PKITS on each change of the engine or the harness, weekly and by hand, and a verdict that moves fails it.
facts:
  - fact: "`limbo.yml` is such a job, with read permission and actions at their pinned commits"
    source: "`.github/workflows/limbo.yml`"
    reason: a copy of it asks the owner nothing
  - fact: only the workflows it names may use the cache action, and `limbo.yml` is one
    source: "`use_problems` in `tests/repository/build_cache.rs`"
    reason: a new `pkits.yml` fails it until it is named there
  - fact: a check that was cancelled and replaced is known by its name
    source: "`all_replaced` in `scripts/ci-state.sh`"
    reason: a replaced PKITS run would otherwise read as a red main
  - fact: PKITS passes by hand on 7d93a09e, 192 of 206 rows agreeing and none accepted against the suite
    source: "`make pkits`, 2026-12-31"
    reason: nothing is to be fixed first
change:
  - "`.github/workflows/pkits.yml`, with limbo's step that fails when the triage was not compared"
  - "`tests/repository/build_cache.rs`, with its broken copies, and `scripts/ci-state.sh` with `tests/repository/ci_state.rs`"
  - "what says PKITS is not in CI: docs/pkits.md (opening, A CI job), docs/testing.md (Development cycle, CI, NIST PKITS harness), docs/security-review.md, the `Makefile`'s comment, doc-t049.md (The triage lists)"
  - "`commands.md` of the pr-maintenance skill, the checks that run for some paths only"
done_when:
  - the workflow is green on the pull request
  - a wrong line in `pkits/triaged.txt` makes it fail, seen once
ask: []
waits_for: []
```
