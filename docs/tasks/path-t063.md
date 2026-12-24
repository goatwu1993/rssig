# PATH-T063 fix: Decide whether an MSIX/AppX signer without an EKU is accepted on a chain free of EKUs (owner decision)

Task detail for **PATH-T063** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

PATH-T054 (PR #290) follows Microsoft's Authenticode PE rule for every
Authenticode format but MSIX/AppX: a signer without an extKeyUsage verifies on
a chain where no certificate carries one (PATH-007). MSIX/AppX keep rejecting
such a signer (`authenticode::absent_eku` returns `AbsentEku::Rejected` for an
AppX container), as before PATH-T054.

- Microsoft, *Create a certificate for package signing* (MSIX),
  https://learn.microsoft.com/en-us/windows/msix/package/create-certificate-package-signing
  (updated 2025-06-10, read 2026-12-15): "For a self-signing certificate, this
  parameter should include the extension string
  "2.5.29.37={text}1.3.6.1.5.5.7.3.3", which indicates that the certificate is
  to be used for code signing." It is guidance for making a self-signed
  certificate; no MSIX page found states a verification rule.
- Microsoft, *Sign an app package using SignTool* (MSIX),
  https://learn.microsoft.com/en-us/windows/msix/package/sign-app-package-using-signtool
  (updated 2026-04-20, read 2026-12-15): its only certificate prerequisite is
  "A valid signing certificate", with a link to the page above; it states no
  EKU requirement.

Accepting such a signer accepts more, so it is ask-first (AGENTS.md, "Ask the owner first"). The case `path-007-appx-bad-signer-no-eku` (PATH-T066) and the
unit test `a_pe_takes_the_eku_free_chain_and_an_msix_package_does_not` pin the
rejection: an answer that accepts moves that case, and this task then pins the
acceptance and the chain that carries an EKU. Found in PATH-T054's review
(rounds 3 and 4).
