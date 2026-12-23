# DOC-T032 docs: Say where a session gets the OpenSSL and Bouncy Castle sources the decisions cite

Record of **DOC-T032**, finished in PR #370.

## Task scope

```yaml
outcome: >-
  `docs/decisions.md` says where to get OpenSSL, Bouncy Castle, BoringSSL,
  osslsigncode, jsign and relic at the commits entries cite, with the commands
  that fetch them; before, it gave commits and no place to get them.
changelog: none
changes:
  - "`docs/decisions.md`, a new \"Reference sources\" section after \"Entry format\": OpenSSL, Bouncy Castle, BoringSSL, osslsigncode, jsign and relic, each with its directory, URL and checkout commit, the commands, which leave each repository's agent instructions out of its checkout, and where webpki's sources are; releases and runs without a commit, and other tiebreakers, are left out"
  - "`docs/decisions.md`, \"Entry format\", the Sources bullet: that \"3.3\" is read at 7f736187, and a link to the new section"
  - "`.gitignore`, the \"Reference clones\" block: the OpenSSL, Bouncy Castle and BoringSSL directories"
  - "`Cargo.toml`, the workspace `exclude` list: the same three names"
  - "`TODO.md`: the entry is removed, and DOC-T041 added with its line in `milestones/0.4.0.txt`; this document becomes a record"
must_not_change:
  - "any decision entry, its citations included"
  - "any citation in an index, its lines and stated version included; wrong or drifted ones are CRL-T128's and TSA-T010's"
  - "`AGENTS.md`, the skills, and every file under `engine/src` or `src`"
entries_read: []
entries_changed: []
cases: []
done_when:
  - "each command of the new section, run at the repository root of a fresh checkout, succeeds, and every commit its table lists resolves in the clone it names"
  - "every commit of the six repositories that `docs/decisions.md` or an index cites resolves in the clone its row of the section makes"
  - "at 7f736187, OpenSSL's x509_vfy.c defines get_crl_delta at line 1564, where the citations of \"3.3\" in `docs/crl.md` put it"
  - "no clone made by the section's commands has a CLAUDE.md, AGENTS.md or .claude directory in its working tree"
  - "`git status --porcelain` lists none of the six clones"
  - "`cargo test --locked` passes with the six clones at the repository root"
  - "`reference_clones_are_excluded_from_the_workspace` in `tests/manifest.rs` fails with the three new names in `.gitignore` and not in `Cargo.toml`, and passes with both"
ask_first: none
depends_on: []
touches: [DOC-T012, DOC-T034, TSA-T010, CRL-T128]
review: "sonnet: documents, ignore patterns and the workspace exclude list"
milestone: 0.4.0
checked_against: 6f98c47 2026-12-23
```
