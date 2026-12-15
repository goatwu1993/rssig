# PATH-T062 test: Pin PATH-007's rule for a signer without an EKU in the other Authenticode formats

Task detail for **PATH-T062** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

PATH-T054 (PR #290) pins PATH-007's rule for an Authenticode signer without
an extKeyUsage for PE and MSI only. CAB, MSP, NAVX and the script formats
(PowerShell, WSH) take the rule through the Authenticode verifier's one call
(`verify_signer`, `authenticode::absent_eku`, `AbsentEku::EkuFreeChain`), but
no case reaches it with such a signer, so a format that stopped passing the
rule would fail no case. Add a good and a bad case per format whose generator
can sign with the path generator's signer (`write_msi` in
`engine/src/tests/certificate_paths.rs` shows how for MSI). MSIX/AppX's case
is PATH-T063's. Found in PATH-T054's review.
