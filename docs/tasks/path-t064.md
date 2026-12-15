# PATH-T064 test: Observe how Windows treats Microsoft's Application Policies in Authenticode's EKU-free rule

Task detail for **PATH-T064** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

PATH-007 (since PATH-T054, PR #290) does not read Microsoft's Application
Policies extension (1.3.6.1.4.1.311.21.10) as an EKU: a signer without an
extKeyUsage verifies when it, an intermediate or the root carries Application
Policies and nothing carries an extKeyUsage (owner, Question 2, B; cases
`path-007-good-leaf-app-policies-no-eku`,
`path-007-good-leaf-no-eku-under-ca-app-policies` and
`path-007-good-leaf-no-eku-under-root-app-policies`). No Microsoft page on the
extension was found. Check WinVerifyTrust on such a signer with the extension
on the signer, an intermediate and the root, record the result in PATH-007's
Sources, and, if Windows rejects what rssig accepts, open an owner-decision
task to count it (that rejects more, but changes a Decided acceptance rule).
Needs a Windows machine. Found in PATH-T054's review (round 6).
