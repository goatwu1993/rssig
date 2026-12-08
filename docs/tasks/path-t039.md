# PATH-T039 fix: Decide whether rssig processes certificate policy extensions

Record of **PATH-T039**, finished in PR #175, which also finished
PATH-T031 (PATH-027 to PATH-030). From PATH-T038, the NIST PKITS run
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

## Owner decision

Asked in the Claude conversation on 2026-12-08 and answered **C**, recorded
in PR #173. rssig processes certificate policies by RFC 5280 section 6.1:
certificatePolicies, policyConstraints, policyMappings and inhibitAnyPolicy,
critical or not, with the inputs fixed at anyPolicy as the initial policy set
and no explicit policy, policy-mapping inhibition or anyPolicy inhibition
required. A path whose constraints leave no valid policy where one is required
fails; a critical policy extension that the tree processes no longer fails
under PATH-006. The tree is bounded by a work limit, since a policy tree can
grow exponentially (OpenSSL CVE-2023-0464). PATH-T031 (Microsoft Time-Stamp
PCA 2010's critical certificatePolicies) is done by the same change.

The options put to the owner:

- **A.** Decode a critical certificatePolicies only; keep rejecting the other
  three when critical; build no tree.
- **B.** Decode all four and build no tree (OpenSSL's default).
- **C.** Full section 6.1 processing with fixed inputs (Bouncy Castle,
  Windows). Chosen.
- **D.** Keep rejecting every critical policy extension.

Evidence the question rested on:

- OpenSSL 3a3f1356 counts all four extensions as supported
  (`crypto/x509/v3_purp.c:320-338`, used at `:550-553`), and checks policies
  only with `X509_V_FLAG_POLICY_CHECK` (`crypto/x509/x509_vfy.c:299-301`),
  which no default verify profile sets (`crypto/x509/x509_vpm.c:935-975`;
  setting a policy flag or policies turns it on, `:540-541`, `:657`).
- bc-java e03fee0b always builds the tree and takes all four as processed
  when critical (`PKIXCertPathValidatorSpi.java:400-415`), fails "No valid
  policy tree found when one expected" (`RFC3280CertPathUtilities.java:930-932`)
  and "Explicit policy requested but none available" (`:2265-2276`), and
  fails a policy qualifier set that does not decode (`:839-843`).
- Microsoft's CERT_TRUST_STATUS
  (https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/ns-wincrypt-cert_trust_status,
  2018): "CERT_TRUST_INVALID_POLICY_CONSTRAINTS ... The certificate or one of
  the certificates in the certificate chain has a policy constraints
  extension, and one of the issued certificates has a disallowed policy
  mapping extension or does not have a required issuance policies
  extension."
