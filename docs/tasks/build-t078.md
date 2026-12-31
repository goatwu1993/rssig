# BUILD-T078 build: Release 0.5.0, where each difference from OpenSSL and Bouncy Castle is settled

Task detail for **BUILD-T078**. The tasks are the lines of `milestones/0.5.0.txt`.

The owner set the scope on 2026-12-31, in this order: "1. faster fuzz 2. pkit in ci 3. reaudit rssig differnce with
openssl/bc 4. cat". Ready-made binaries (BUILD-T009) were offered and are not in it.

## Order

The fuzz job comes first, since each later run of it is shorter then. The differences already known need not wait for
the audit: those the owner has answered come before those that ask. Catalogs start with their design and its questions.

## Task form

```yaml
goal: 0.5.0 is released, with each verdict that differs from both OpenSSL and Bouncy Castle fixed or allowed by an entry, and catalog-signed files verified.
facts:
  - fact: the release has two pull requests, this task's and the bot's
    source: "`docs/release.md`, Release checklist"
    reason: this task does steps 1 and 2
change:
  - "docs/compatibility.md, the section From 0.4 to 0.5"
  - "docs/release.md, the measurements of the checklist's step 2"
done_when:
  - "`make status` shows every required task of `milestones/0.5.0.txt` done but this one"
  - a scheduled run of `fuzz.yml` with four targets at a time has passed on main
  - PKITS runs in CI and is green on main
  - each row of TEST-T084's list names a decision entry or a finished task
  - a file whose signature is in a security catalog verifies, and one the catalog does not list is refused, each with a case
  - a real catalog of Microsoft and a file it lists verify, in a run recorded in docs/release.md
ask: []
waits_for: []
```
