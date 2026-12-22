# PATH-T062 test: Pin PATH-007's rule for a signer without an EKU in the other Authenticode formats

Record of **PATH-T062**, finished in PR #333. Found in PATH-T054's review.

PATH-T054 (PR #290) pinned PATH-007's rule for an Authenticode signer without
an extKeyUsage for PE and MSI only. CAB, MSP, NAVX, PowerShell, PowerShell XML
and WSH now each have a good case (a chain free of EKUs verifies) and a bad
one (under an issuer that carries an extKeyUsage, `invalid_eku` at
`certificate`, `chain_carries_eku`): `path-007-<format>-good-leaf-no-eku` and
`path-007-<format>-bad-leaf-no-eku-under-ca-eku`. Each file is its generator's
own content signed by the path generator's signer (`write_formats` in
`engine/src/tests/certificate_paths.rs`). Every format followed the rule, so
production code did not change.

The rule is chosen by container, not by reported format
(`authenticode::absent_eku`): MSP is read as MSI, PowerShell XML as
PowerShell, and JScript and WSF as WSH, whose case is VBScript's. MSIX/AppX's
case is PATH-T063's.
