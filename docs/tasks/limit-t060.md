# LIMIT-T060 test: Measure what each format's own structure costs to read and state each bound in parser-bounds.md

Task detail for **LIMIT-T060** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Opened by LIMIT-T056, whose bound on what a verification
holds is of its signatures, certificates and CRLs alone, after a bound claimed for every file
was found false for packages, for XML and for MSI in turn ([the bound](../verification-budgets.md#what-a-verification-holds-and-takes)).

## What is not measured

- CAB: its folder, file and data tables.
- NAVX.
- RDP: its settings and signed scope.
- PE: its sections, page hashes and certificate table.
- PowerShell and WSH script text, and PowerShell XML.
- A package of many small entries, and one with a code-integrity catalog beside a
  payload. The judge of PR #386 could not build these two.
- Two inputs of the [bound](../verification-budgets.md#what-a-verification-holds-and-takes) on certificates and CRLs:
  an MSI or a script of many certificates, whose signature is copied out of the
  file (by arithmetic within the 40 times; the rows (f) run MSIs of at most two
  certificates with long names, and no script), and a CRL whose issuer's name is
  filled otherwise than in the rows (d).

A package's payloads and XML are measured by the rows (g) of `held_memory_figures`;
what is over them is LIMIT-T058's, and an MSI's directory by the rows (i).

## What to do

For each, find the costliest structure that verifies, integrity only, with only
`reports` left; state a bound in time and memory before measuring it; commit the
input as a row of `held_memory_figures` that asserts it
([docs/testing.md](../testing.md#measured-figures)); and write it in
[parser-bounds.md](../parser-bounds.md#what-reading-a-structure-holds). A structure
found to cost more than it should becomes a `fix` task of its own.

No counter is known to hold any of these down today, so LIMIT-T027 does not wait
for this; one found here that a counter does hold is added to its "Waits for".
