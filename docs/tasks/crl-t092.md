# CRL-T092 feat: Use a CRL signed by another certified key of the certificate's issuer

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

## Owner decision

2026-12-23, in the Claude conversation: "Any certified signer". It was not the
recommended option (which took only a same-named CA certificate higher on the
same path). Its text: "Any same-named certificate that chains to the same root
and is not revoked. Accepts most, and rejects more. Close to Bouncy Castle's
default (no same-root check seen there); OpenSSL only with a flag that is off.
Pro: should fix all 8 (not prototyped). Con: a second chain search and
revocation check; a mistake could let another CA hide a revocation."

"All 8" are valid PKITS tests that fail closed for want of such a CRL
([triage](../pkits.md#fail-closed)). The answer approves changing the rule of
CRL-007 (Decided, acceptance); CRL-042 (Decided, diagnostics) changes with it.

## What the references do

- RFC 5280 section 6.3.3 (f) validates a path for the CRL's issuer, whose
  trust anchor must be that of the certificate's path.
- OpenSSL 3a3f1356 (`crypto/x509/x509_vfy.c`) takes a same-named CA
  certificate higher on the certificate's own path by default (`:1884-1891`).
  Any other needs `X509_V_FLAG_EXTENDED_CRL_SUPPORT`, off by default
  (`:1893-1908`): it is verified on a path of its own, which must end in the
  same anchor, with no such search inside that one (`:1927-1973`).
- Bouncy Castle e03fee0b (`RFC3280CertPathUtilities.java`, `processCRLF`)
  tries every same-named certificate of its stores by default, narrowed by
  the CRL's authority key identifier when it has a keyIdentifier, each on a
  path with revocation checked unless the signer is already on the
  certificate's path. No comparison of the two anchors was seen.

## The work

- **The same root.** The signer's path ends at the root the certificate's path
  ends at. Without that, another CA of the same name could clear a revoked
  certificate.
- **The signer's own status.** It must not be revoked (4.4.21), and needs the
  key usage CRL-015 asks for. Say what gives that status, and stop the
  recursion.
- **A bound of its own.** The second chain search and revocation check are the
  cost the option states: a file can provoke more searches, signature checks
  and CRL checks. State the bound, and what a file that reaches it gets, before
  measuring ([testing.md](../testing.md#measured-figures)).
- **CRL-008 stays as it is** (Decided, acceptance): two issuers of one name on
  the path, with CRLs that name no key, are `ambiguous_issuer_keys`. OpenSSL
  accepts a signer higher on the same path and still rejects that case. If the
  work would change it, ask first: the answer covers CRL-007 only.
- **LIMIT-T040 waits for this task**: more keys may sign a CRL, so its figures
  are measured again before the owner is asked.
- **CRL-007's "Decided by"** says the references agree on its rule. Both take a
  CRL signed by another key of the issuer in some of the cases above (OpenSSL
  by default only where the signer is higher on the same path): correct it
  with the rule.
- **The PKITS rows.** Twelve tests that expect a rejection are
  [rejected for another reason](../pkits.md#rejected-for-another-reason)
  today, and their rows name this task: move each as its result changes.
- **What else states today's rule**, none of it under this ID: CRL-010's
  Note (rssig departs from OpenSSL "in that only a CRL this path's issuer
  key signed counts") in [crl.md](../crl.md): correct it. CRL-041's and
  CRL-044's rules speak of a CRL authenticated "under the path's issuer
  key": read each and correct what the new rule makes false. In
  `pkits/src/main.rs` the reason `crl-issuer-revoked` has no rejection of
  rssig's and a comment that says why (PKITS 4.4.21): give it its rejection
  and correct the comment.
