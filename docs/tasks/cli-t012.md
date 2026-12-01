# CLI-T012 fix: Say which code decides where a caller strips a parser error's layer

Task detail for **CLI-T012** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found in the review of PR #129 (CLI-T007).

Some verifiers drop a parser error's typed layer with `.map_err(|e| e.inner)`
so that `VerificationError::from_internal` reports their own code and stage:
`engine/src/appx.rs` (`block_map_bytes`, `BlockMap::parse`, `hash_method`,
`BlockMapBlock::hash`) and `engine/src/verify/timestamp.rs` (`TstInfo::parse`,
`ParsedTime::parse`).

Before CLI-T007, `inner` never held a parser error on the context path,
because `parse::Error::new` unwrapped a nested one. Now a nested parser error
under contexts stays in `inner`, and the CLI candidate rule `typed-layer`
would let its kind decide instead of the caller's default. No parser behind
these call sites adds a context above a nested parser error today; only
`Msi::parse` does (`MSI container`). So no result moves, and no test fails if
one starts to.

Decide which code should win at these sites. Then either convert
explicitly there, or add a test that fails when one of these paths yields a
chain holding a parser error.
