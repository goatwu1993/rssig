# CRL-T129 test: Pair a CRL-008 rejection's CRLs by raw issuer bytes in the revocation cross-check

Task detail for **CRL-T129** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found in PR #277's review (round 3).

The test-only cross-check (`engine/src/trust/crosscheck.rs`, `confirm`) asks webpki to show a CRL-008 rejection when an ambiguous pair's issuer names are equal in `ChosenCrl.issuer_name.der()`, the re-encoded Name, but webpki pairs a CRL with a certificate by the raw issuer bytes (`PathCertificate.issuer`). Two issuers whose names differ only in a SET OF's order as written, each with a CRL spelled as its certificate writes its issuer, would make webpki accept and the cross-check panic: a false alarm in test builds, never a verdict. It predates PR #277 (the old rule compared re-encoded bytes too). Fix: compare the pair's raw issuer fields, with a rollover fixture of out-of-order names that fails without it. Found in PR #277's review (round 3).
