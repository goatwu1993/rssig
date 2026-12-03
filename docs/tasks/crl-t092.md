# CRL-T092 feat: Decide whether a CRL signed by another certified key of the certificate's issuer gives its status

Task detail for **CRL-T092** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From PATH-T038, the NIST PKITS run
([triage](../pkits.md#fail-closed)).

rssig authenticates a CRL under the key of the path's issuer only: a CRL of
the same issuer name signed by another key is another issuer's (CRL-007,
CRL-042). RFC 5280 section 6.3.3 (f) instead validates a certification path
for the CRL's issuer, and Bouncy Castle's `processCRLF` collects every
candidate CRL-signing certificate of that name (the sources of CRL-053).

- **A separate CRL-signing certificate.** The CA has one certificate with
  keyCertSign and another, with another key, with cRLSign. PKITS 4.4.19
  (valid) fails closed as `revocation_unknown`; 4.4.20 (revoked in that CRL)
  and 4.4.21 (the CRL-signing certificate itself revoked) are rejected, but
  as `revocation_unknown`, not for the reason PKITS names.
- **A key rollover whose CRL the other key signs.** PKITS 4.5.1 and 4.5.2
  (the end entity under the old key, the CRL under the new one), and 4.5.4
  to 4.5.7 (the full CRL under the other key, and only a point-scoped CRL
  under the issuing key, CRL-009).
- **The question.** Whether such a CRL is used, and how its signer is
  authenticated: a path for the CRL's issuer, as RFC 5280 has it, with the
  signer's own revocation (4.4.21). Using it accepts more, so the owner is
  asked first.
