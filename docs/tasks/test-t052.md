# TEST-T052 test: Check the names that documents and tasks give against the tree, and the form of "Decided by", the manifest and the predicted differences

Task detail for **TEST-T052** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From [DOC-T026](doc-t026.md), the study of the review
ledgers of the 75 PRs merged from #260 to #336.

Classes of finding that recurred across those PRs and that a test can catch
(the PR counts are keyword matches over the ledgers):

| Class | PRs | Check |
|---|---|---|
| a function, type or test named in prose that a rename left stale | 32 | a name of rssig's own code resolves in `engine/`, `src/` or `tests/` |
| an entry's "Unit tests" naming a missing or renamed test | 10 | each name is a `fn` in the file the line names |
| a "Decided by" without its PR or answer | 12 | it is one of the forms the [entry format](../decisions.md#entry-format) lists, and `owner` comes with `PR #N` |
| a line number cited into rssig's own source | 3 | none is cited; the function is named |
| `manifest.json` escapes rewritten by a tool | 6 | the file equals its canonical print |
| a predicted difference missing from the glossary or docs/testing.md | 2 | each variant is named in both |

Two classes need a rule before a check; the PR that takes this task asks:
how many lines a TODO entry may have (11 PRs), and when a follow-up task
needs "(owner decision)" (7 PRs).

`the_security_review_cites_paths_and_names_that_exist`
(`security_review_problems`, `tests/repository.rs`, DOC-T008) checks the
paths and Rust names that docs/security-review.md gives. This task extends
that resolver to the other documents rather than writing a second.

TEST-T020 has the manifest's `cases` lists.
