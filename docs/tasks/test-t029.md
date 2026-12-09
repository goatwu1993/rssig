# TEST-T029 test: Give the hand-derived fixtures a generator

Task detail for **TEST-T029** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found in TEST-T022 (PR #142) and its review.

`committed_fixtures_match_their_generators` (`engine/src/tests.rs`) compares
every file a listed generator builds with the committed bytes, and requires
every other manifest fixture to be listed in `SIGNED_OUTSIDE` (signed by
jsign, signtool or nfedera/rdpsign) or `HAND_DERIVED`. Three gaps remain:

- The fixtures in `HAND_DERIVED` (the `limit-` and `bad-pe-` PEs, `limit-rdp-searches-32.rdp` and `-33.rdp`,
  `bad-cms-eoc-parameter.der`, `cli-missing-files.json` and the one-byte
  mutations of independently signed fixtures) are built by no generator, so
  nothing checks how their bytes were made, and those derived from generated
  fixtures (`good-pe64.exe`, `parse-attached-cms.der`, `good-rdp-eku-retry-ca.rdp`) keep their old bytes
  when those are regenerated, with no test failing. Build each in a listed generator,
  a mutation as `msp_fixtures::write_jsign_mutation` does, and drop it from
  the list.
- None of the `HAND_DERIVED` or `SIGNED_OUTSIDE` artifacts records a
  `generator`, so each inherits the manifest's default
  `engine/src/tests.rs::regenerate_cli_fixtures`, which does not build it.
  Record each one's own provenance.
- Nothing checks which of the two lists a fixture belongs in: one listed in
  the wrong one passes. Once the provenance is recorded, check each list
  against it.
