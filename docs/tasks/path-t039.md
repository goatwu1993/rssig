# PATH-T039 fix: Decide whether a path that needs an explicit certificate policy and has none is rejected

Task detail for **PATH-T039** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From PATH-T038, the NIST PKITS run
([triage](../pkits.md#fail-open)).

rssig builds no policy tree (RFC 5280 section 6.1.5 (g)). A noncritical
policyConstraints, policyMappings or inhibitAnyPolicy is an extension it does
not process and is ignored (PATH-006), and a critical one fails the path
whatever it says.

- **What PKITS found.** Tests 4.8.4, 4.8.5, 4.8.9 and 4.8.12 have a CA
  certificate with a noncritical policyConstraints that sets
  requireExplicitPolicy to 0, and no policy valid for the path. Both of
  rssig's path builders accept them. PKITS expects a rejection, and Bouncy
  Castle e03fee0b rejects ("No valid policy tree found when one expected",
  `NistCertPathTest2.java`). Tests 4.8.7 and 4.8.8 are rejected only because
  their end entity is a CA (PATH-003).
- **Not judged by the harness.** Sections 4.9 to 4.12 (53 rows) and the 20
  items of 4.8 that set a policy input. rssig rejects all of 4.9 to 4.12 for
  a critical policy extension, valid and invalid alike.
- **The question.** Whether a code-signing verifier that takes no policy
  input should process policies at all. Rejecting these paths rejects more,
  but a policy tree also decides what PATH-T031 (a critical
  certificatePolicies) accepts, so the two are decided together.
- **Where.** `engine/src/trust/rssig_path/cert.rs`, `Cert::read_with`.
