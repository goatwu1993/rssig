# DOC-T053 docs: Trim each decision entry to its rule, who decided it, its reason with the source, and its tests

Task detail for **DOC-T053** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## What the trial found

At `751f223f` PATH-013 made 109 claims in 2,493 words: a case shows 41, a Rust
test alone 25, nothing 13; another entry holds 15, and 15 are reference readings
or history. Its rule, decider and reasons fit in 249 words.

## The order

An entry lists no case (`no_entry_names_a_case`) and names a test only for an
effect on acceptance that no case shows; the other tests name the entry in a
comment. Each owner's answer stays, and so does a sentence for what a rule newly
accepts that no test shows.

1. A short entry on how a malformed certificate is reported: PATH-006, PATH-014,
   PATH-028 and PATH-038 defer to PATH-013 for it.
2. A case, a test or a task for each claim of PATH-013 that nothing shows.
3. The test beside `no_entry_names_a_case`: a word limit without "Decided by" and
   "Unit tests" (250 was tried), with a list of the longer entries that only
   shrinks; Sources required; "Unit tests" required where no case names the
   entry.
4. One task an index. PATH-T055 and CRL-T128 correct citations a trim would drop;
   a trim that runs after them cuts what they left. A Decided rule that pins
   acceptance keeps its meaning: each pull request shows the old rule beside the
   new.

## Claims of PATH-013 that nothing shows

- Refusing an intermediate can accept more: a file refused before for
  `ambiguous_issuer_keys`, for a first path that ended at a damaged root, or at
  a work limit now verifies (four claims; two cases show the verdict alone).
- The signer fails before any path is built.
- The builder itself rejects a cRLDistributionPoints that is no SEQUENCE.
- A malformed intermediate is reported before the other path checks.
- The rule holds for an intermediate of a timestamp signer's chain.
- What a countersignature's basicConstraints or keyUsage gives (PATH-T021).
- Keys compare as encoded (PATH-T065).
- BER that OpenSSL takes (a TRUE other than 0xFF, a non-minimal INTEGER) fails.
- An ediPartyName with a BMPString or UniversalString does not decode.
- An empty keyUsage decodes and is PATH-008's.

## Not verified

The trial read no reference at its source, and "nothing shows" means that a
search of cases, tests and comments found nothing; no mutation was run.
