# DOC-T020 docs: Record architecture and process decisions in an `ARCH-` index

Task detail for **DOC-T020** in [TODO.md](../../TODO.md), which keeps the
ID, title and checkbox.

The owner asked on 2026-12-09 whether rssig suits architecture decision
records, and chose to make them a task in the Claude conversation on
2026-12-10.

## Why

`docs/decisions.md` already records every behavior rule as a numbered,
sourced entry (`CRL-`, `PATH-`, `TSA-` and the rest) pinned by cases. The
architecture and process decisions have no such record. Their rule is a line
of AGENTS.md and their reasons live in task documents, PR descriptions and
the owner's answers in the conversation, where a later agent cannot find them.

## What to do

1. Add an `ARCH-` index to `docs/decisions.md` ("Which index": "Why is rssig
   built or run this way?"), with the same entry format: status (Decided when
   the owner chose it), context, decision, consequences, sources, the owner's
   approval with its date and PR. Say in "Cases" that an `ARCH-` entry is
   pinned by the test that enforces it (a repository or unit test), not by a
   spec case, and make the repository tests accept that, failing on an
   `ARCH-` entry that names no enforcing test or task.
2. Write the first entries from the records that exist, each citing them:
   - rssig's own path builder and CRL reader decide; webpki only beside them
     in test-only differentials (PATH-T029, PATH-T039, CRL-T093, AGENTS.md
     approval 2026-12-09);
   - the engine/application split, and fetch policy in `HttpCrlSource`
     (CRL-039);
   - no OpenSSL, ring or aws-lc; RustCrypto for primitives;
   - absent values are omitted, never `null` (LIB-T012, TEST-T039, LIB-T028,
     LIB-T030);
   - one OID reader, `exact_oid`, everywhere (PATH-T044, ALG-T007, TSA-T011,
     INSPECT-T004);
   - certificate signatures are verified over the bytes the file holds
     (PATH-T045);
   - the development cycle (BUILD-T022, once merged);
   - nothing ends as a note (PR #220);
   - the rule of thumb for defaults and legacy options (docs/policy.md,
     POLICY-T011).
3. Audit each against every index (AGENTS.md "Pinned expectations" item 7): a
   rule that is already a behavior entry stays there and the `ARCH-` entry
   links it rather than restating it.
4. Link the entries from the AGENTS.md lines they explain (for example
   "webpki is a test-only dependency (ARCH-001)"). This edits AGENTS.md, so
   it is ask-first: put the exact lines to the owner before the PR merges.

## Not in scope

Behavior rules (they are already decision records with cases), and any change
to what rssig accepts or rejects.

## Release

Not in 0.3.0: it changes no contract and fixes no wrong result. It goes
after the release.
