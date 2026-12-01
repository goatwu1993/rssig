# CLI-T011 fix: Print a nested parser error's summary once in `{:#}`

Task detail for **CLI-T011** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found in the review of PR #129 (CLI-T007).

Since CLI-T007 a parser error raised under contexts inside another parser
stays in the outer error's chain, and the outer error takes its kind; since
CLI-T010 so does one that is another error's `source()`, which no parser
builds today. Both
layers print that kind's summary, so `{:#}` and a walk of `source()` repeat
it: an unsigned MSI or MSP prints
`unsigned MSI/MSP: MSI container: unsigned MSI/MSP: no embedded MSI signature`.
`VerificationError` `causes` and `message` are not affected; the summary of
the parser error that decides is not a cause.

Moving the contexts into the nested error's own chain prints the summary once,
but `message` then gains them (`MSI container: no embedded MSI signature`),
which CLI-T007 was not allowed to change. Decide which result to keep, pin it
with the engine test `an_unsigned_package_keeps_the_container_context`
(engine/tests/parse_packages.rs) and the CLI-T007 cases, and keep the
formatting contract in docs/library.md.
