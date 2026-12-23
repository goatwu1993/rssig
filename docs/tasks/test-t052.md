# TEST-T052 test: Check the names that documents and tasks give against the tree, and the form of "Decided by", the manifest and the predicted differences

Record of **TEST-T052**, finished in PR #348. From [DOC-T026](doc-t026.md), the study of the review
ledgers of the 75 PRs merged from #260 to #336.

## Task scope

```yaml
outcome: >-
  Repository tests fail when a document or open task names rssig code the tree
  does not have, cites a line of rssig's own source or quotes AGENTS.md or
  testing.md words it does not hold; when a "Decided by" or "Unit tests" field
  is out of form; when the manifest is not in its canonical print; and when a
  predicted difference has no name in the glossary or docs/testing.md.
changelog: none
changes:
  - "`tests/repository/names.rs` (new): in every tracked `.md` file but
    finished records, CHANGELOG.md and docs/rfc, each code span (in a task
    document, its scope block's too) shaped as a
    Rust name resolves in the tree's code (Rust, scripts, workflows, manifests,
    file names; of names.rs only what it defines) or is listed, and no line of
    rssig's own source is cited, by a path under `engine/` or another with no
    reference named before it; each variant of the three `PredictedDifference` enums is named in both
    documents; in a \"Unit tests\" field, each snake_case span outside
    parentheses is a `fn` or `mod` in one of the `.rs` files the field names, a
    field that names a file names one or takes them as \"those of\" it, and no
    entry labels the field otherwise"
  - "`tests/repository/foreign-names.txt` (new): the names documents give that
    are another project's or that rssig removed, grouped by owner; no `*` line
    takes a name rssig defines"
  - "`tests/repository.rs`: declare the module; `security_review_problems` and
    it share one whole-word lookup"
  - "`tests/repository/harness.rs`, `words_quoted_from_agents_md_and_testing_md_are_in_them`:
    a quote of one or two words is a heading or opens a paragraph, item or
    cell; a second quotation and one before the name are read. A code span that
    holds a quotation mark is no citation, in a record too; otherwise a finished
    record keeps today's check"
  - "`tests/spec.rs`, `parse_decisions`: the form of \"Decided by\", read with
    its continuation lines"
  - "`tests/manifest.rs`: the manifest equals its canonical print"
  - "`docs/decisions.md`, Entry format: the `review fix` form, the PR number an
    owner's answer takes and the form of \"Unit tests\""
  - "CMS-009 in `docs/cms.md` and the open task documents `docs/tasks/cms-t012.md`,
    `docs/tasks/path-t055.md`, `docs/tasks/time-t013.md` and
    `docs/tasks/crl-t128.md`: name the function in place of a line of rssig's source"
  - "CMS-016, CRL-039, CRL-041, PATH-011, PATH-033, PATH-034, TSA-006: the PR
    number of an owner's answer"
  - "ALG-001, ALG-003, CRL-024, CRL-027, CRL-028, CRL-031, CRL-032, CRL-038, CRL-058,
    CRL-062, PATH-017 to PATH-022 and PATH-024: \"Unit tests\" names each test's file, and a span
    that is no test sits in parentheses"
  - "`docs/tasks/crl-t129.md`: mark the test its scope plans \"(new)\""
  - "`docs/glossary.md`, the \"Decided by\" row: a review fix"
  - "`docs/testing.md`: name `RepeatedExtension`, and describe the new checks
    under Repository checks"
  - "`docs/harness.md`, \"A name is checked\": the checks in place of
    \"TEST-T052 will\""
  - "`TODO.md`, Task IDs: a task takes \"(owner decision)\" only when it cannot
    be finished without the owner (an ask-first change or the decision on one,
    or what only the owner may do or has reserved), and a reindex can be
    (`ask_first`);
    no task's marker changes here: TEST-T054 applies the rule to the entries,
    and its entry says so. The TEST-T052 entry leaves TODO.md"
already_done:
  - "`the_security_review_cites_paths_and_names_that_exist` checks the paths
    and names of docs/security-review.md, in the files it names"
  - "`words_quoted_from_agents_md_and_testing_md_are_in_them` checks the
    quotation that directly follows the name, whatever its length"
must_not_change:
  - "any verdict or any JSON a result carries; nothing under `engine/src` or `src`"
  - "`tests/cases.json`, the fixtures and the bytes of `tests/fixtures/manifest.json`"
  - "the rule, Status and Pins of every decision entry"
  - "what `security_review_problems` reports for docs/security-review.md"
  - "the text of a finished task's record"
entries_read: []
entries_changed: [ALG-001, ALG-003, CMS-009, CMS-016, CRL-024, CRL-027,
  CRL-028, CRL-031, CRL-032, CRL-038, CRL-039, CRL-041, CRL-058, CRL-062,
  PATH-011, PATH-017, PATH-018, PATH-019, PATH-020, PATH-021, PATH-022,
  PATH-024, PATH-033, PATH-034, TSA-006]
cases: []
done_when:
  - "each new check has a test on constructed input that fails when the fault
    it names is planted: a stale name, a line citation, each bad field form, a
    rewritten escape, an unnamed variant, a stale short, second or preceding
    quote"
  - "`cargo test --locked` passes"
  - "TODO.md's Task IDs paragraph states the marker rule with PR #348"
  - "`cargo fmt --check` and `cargo clippy --all-targets --locked -- -D warnings`
    pass"
ask_first: >-
  answered 2026-12-23: when does a follow-up task take the \"(owner decision)\"
  marker? \"Only if unfinishable (Recommended)\": \"Mark it when its goal is an
  ask-first change (accepts more, changes a Decided acceptance rule, AGENTS.md
  or a skill, a reindex) or deciding whether to make one. A task that can be
  finished without asking is not marked, though its session may still ask.\"
  Asked again the same day, as AGENTS.md makes a reindex the agent's call: \"No
  marker (Recommended)\", so a reindex is not in the list.
depends_on: []
touches: [TEST-T054, TEST-T020, BUILD-T033, DOC-T029]
review: "opus: acceptance-pinning entries change in their \"Decided by\" or
  \"Unit tests\" fields, though no rule does"
milestone: "0.4.0"
checked_against: 202a4ba 2026-12-23
```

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

One class needs a rule before a check; the PR that takes this task asks
when a follow-up task needs "(owner decision)" (7 PRs). How many lines a
TODO entry may have (11 PRs) is settled, three, and TEST-T054 will check it.

The citation check of DOC-T027
(`words_quoted_from_agents_md_and_testing_md_are_in_them`,
`tests/repository/harness.rs`) passes a quote of one or two words wherever
the quoted document holds them, so a short name of a section that moved can
pass. The indexes quote two words that are no heading ("Fail closed"), so a
floor on the length fails them: this task gives short quotes their check.
The check reads only the quotation that directly follows the name. A second
one (`AGENTS.md "Commands" and "No such section"`) and one before the name
(`the "Nor this one" rule of AGENTS.md`) pass unread, and words quoted right
after the name that are not the document's, such as a command's output, fail
though they cite nothing: this task reads the first two and lets the third
be written.

`the_security_review_cites_paths_and_names_that_exist`
(`security_review_problems`, `tests/repository.rs`, DOC-T008) checks the
paths and Rust names that docs/security-review.md gives. This task extends
that resolver to the other documents rather than writing a second.

TEST-T020 has the manifest's `cases` lists.
