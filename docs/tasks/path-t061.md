# PATH-T061 test: Ask NIST PKITS through the code-signing trust step

Task detail for **PATH-T061** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

Since PATH-T054 (PR #290), PATH-007 accepts a code-signing signer without an
extended key usage whose chain, root included, carries none. Every PKITS path
is such a chain, so `harness::verify_chain_without_signer_usage`, which asks
the trust step for anyExtendedKeyUsage to lift PATH-007 for PKITS
([pkits.md](../pkits.md)), may no longer be needed. Run PKITS through
`harness::verify_chain` for codeSigning, compare the verdicts with the
current run, and remove the test-only lift (`NO_SIGNER_USAGE`) if nothing else
uses it. Found in PATH-T054.
