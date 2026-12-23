# BUILD-T032: the verify_retrieval fuzz target's seed time

Record of **BUILD-T032**, finished in PR #366.

## Task scope

```yaml
outcome: >-
  The `verify_retrieval` target gives its `Padded` source about one input in sixteen instead of
  every DER input, and the search for a PEM header or footer in a CRL body that was not loaded no
  longer compares the whole marker at every octet.
changelog: none
changes:
  - "`engine/tests/common/retrieval_padding.rs` (new): `gets_padded`, the target's choice of inputs for `Padded`"
  - "`fuzz/fuzz_targets/verify_retrieval.rs`: `fuzz_target!` asks `gets_padded`; its comments"
  - "`engine/tests/retrieval_harness.rs` (new): the share of the committed seeds that are padded, that one of them claims the padded artifact's issuer, and that the target uses `gets_padded`"
  - "`engine/src/trust/loading.rs`, `refused_crls_each` and its new helpers `pem_blocks` and `marker_offsets`: the header and footer searches compare the marker only where its first octet stands, with a unit test of `pem_blocks`"
  - "`docs/fuzzing.md`, the `verify_retrieval` row: how the one input in sixteen is chosen"
must_not_change:
  - "any verdict or any JSON a result carries"
  - "which PEM blocks `refused_crls_each` reads, in which order, and where it stops (CRL-061, CRL-062)"
  - "the sources `verify_retrieval` runs and what each returns; only which inputs reach `Padded` changes"
  - "`fuzz/seed-exclude.txt`: no seed is left out"
entries_read: [CRL-061, CRL-062]
entries_changed: []
cases: []
done_when:
  - "in `engine/tests/retrieval_harness.rs`, `the_padded_source_gets_about_one_seed_in_sixteen` fails if `gets_padded` chooses by the first octet, and `the_verify_retrieval_target_pads_what_gets_padded_chooses` if the target does not ask `gets_padded`"
  - "`a_pem_marker_is_compared_only_where_its_first_octet_stands` in `engine/src/trust/loading.rs` fails if any search in `pem_blocks` compares at every offset (`refused_crls_each` not calling `pem_blocks` is dead code, which Clippy rejects); no case can show it, as only the cost differs"
  - "the total under \"What the time was\" is produced again by the command it names"
  - "`cargo test --locked` passes"
  - "`make fuzz FUZZ_TARGETS=verify_retrieval` passes"
ask_first: none
depends_on: []
touches: [CRL-T121]
review: "opus: code under engine/src changes, in the reading of CRL bodies that did not load"
milestone: "0.4.0"
checked_against: 5b4a0a3 2026-12-23
```

## What the time was

Measured on the 865 fixture seeds at `5b4a0a3`, each run once through the fuzz
build, which prints each one's time: `make fuzz-seed`, then in `fuzz/`,
`target/<host>/release/verify_retrieval -timeout=60 -rss_limit_mb=4096`
followed by the files of `corpus/verify_retrieval/`.

- The seeds took 1,321 s; with this task's change, 67 s.
- CI adds its cached corpus to them. The `make fuzz` job's log prints
  `verify_retrieval`'s reading of all of it: `Done 2086 runs in 1212 second(s)`
  on a run without this change, `Done 2087 runs in 89 second(s)` on PR #366's.
- The 308 seeds whose first octet is a multiple of sixteen took 1,298 s of the
  1,321, about 4.2 s each. A DER SEQUENCE starts `0x30`, which is one, so the
  target's `Padded` source, meant for one input in sixteen, got every input
  starting with one (303 of the 308).
- One `Padded` call took 3.6 s, of which making its three 8 MiB bodies was
  0.23 s. The same call takes 32 ms in a release build.
- `refused_crls_each` looked for the PEM header with
  `windows(n).position(|w| w == HEADER)`, a `memcmp` at every octet of each
  body, which the fuzz build's sanitizer and libFuzzer intercept. Comparing
  only where the first octet matches brought the call to 0.48 s.
