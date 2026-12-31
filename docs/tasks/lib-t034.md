# LIB-T034 refactor: Decide whether the path builder and CRL reader become a package of their own (owner decision)

Task detail for **LIB-T034** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. It follows LIB-T032, whose lists (`UNITS` and
`DIFFERENTIAL_REACH` in `engine/src/trust/tests/boundary_tests.rs`) show what a
package would have to carry or abstract: the budget, the report types and the
test-only differentials. It follows [LIB-T033](lib-t033.md) too, whose refactors
show the rest of the cost, and is put to the owner with the `owner-question`
skill then.

A package changes AGENTS.md's two-package architecture and adds a third public
API to version, document in [library migration notes](../library.md#migration-notes),
package ([release](../release.md#packaged-crates)), fuzz, and run through limbo
and PKITS. It is worth asking for only if a second consumer wants the builder,
or a Cargo-enforced boundary is wanted over LIB-T032's boundary test. The
builder must stay `no_std + alloc` ([release targets](../release.md#targets):
`verify-core` is type-checked for `thumbv7em-none-eabi`).

The owner's answer on 2026-12-15 was "not yet": two packages stay.
