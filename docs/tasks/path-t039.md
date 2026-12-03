# PATH-T039 fix: Decide whether rssig processes certificate policy extensions

Task detail for **PATH-T039** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From PATH-T038, the NIST PKITS run
([PKITS harness](../pkits.md#what-pkits-expects-of-rssig)).

rssig builds no policy tree (RFC 5280 section 6.1.5 (g)) and takes no policy
input. A noncritical policyConstraints, policyMappings or inhibitAnyPolicy is
an extension it does not process and is ignored (PATH-006), and a critical
one fails the path whatever it says.

- **What PKITS says.** NIST PKITS 1.0.1 section 4.8: "All of the tests in
  this section should validate successfully if the explicit-policy-indicator
  is not set during path validation", and for 4.8.4, 4.8.5, 4.8.7, 4.8.8,
  4.8.9 and 4.8.12, whose paths hold a noncritical policyConstraints with
  requireExplicitPolicy 0 and no policy valid for the path: "If the
  application can not process the policyConstraints extension, then the path
  should validate successfully." rssig accepts 4.8.4, 4.8.5, 4.8.9 and 4.8.12,
  as that allows (4.8.7 and 4.8.8 fail only because their end entity is a CA,
  PATH-003). An application that processes policies rejects them, as Bouncy
  Castle e03fee0b does ("No valid policy tree found when one expected",
  `NistCertPathTest2.java`).
- **Sections 4.9 to 4.12.** Every path carries a critical policy extension,
  which rssig rejects; the harness fails a run that accepts one.
- **The question.** Whether a code-signing verifier that takes no policy
  input should process policies at all. Processing them rejects more (the
  four paths above), but a policy tree also decides what PATH-T031 (a
  critical certificatePolicies) accepts, so the two are decided together.
  Either way the PKITS harness's capability (`policy-processing` in
  `pkits/src/main.rs`) changes with it.
- **Where.** `engine/src/trust/rssig_path/cert.rs`, `Cert::read_with`.
