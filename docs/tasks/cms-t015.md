# CMS-T015 fix: Match a signer's issuer name as OpenSSL compares names

Task detail for **CMS-T015** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found in CRL-T129.

- **Owner decision**, 2026-12-23, in the Claude conversation: "Match like
  OpenSSL (Recommended)": "Accepts more: other letter case, spacing, text
  type, or order inside a multi-value part. Pro: both references do it, and
  rssig compares path and CRL names this way; no existing case seen to move.
  Also rejects more: two certificates with one serial and issuers differing
  only in spelling fail as ambiguous." It approves changing the rules of
  CMS-003 and CMS-004 (both Decided).
- **Today** `verify_signer_inner` (`engine/src/cms.rs`) compares the
  certificate's issuer, re-encoded with each SET OF sorted, with the
  SignerInfo's bytes. Another spelling of the same name is
  `invalid_signature`, and so is an exact copy of an issuer whose SET OF is
  out of DER order.
- **References.** OpenSSL 3a3f1356 compares with `X509_NAME_cmp`
  (`crypto/cms/cms_lib.c:711-718`), Bouncy Castle e03fee0b with `X500Name`'s
  equality (`X509CertificateHolderSelector.java:124-125`).
- **The work.** Compare with `CanonicalName` (`engine/src/trust/names.rs`), as
  PATH-037 and CRL-041 do, wherever a signer is matched: file signatures,
  timestamp tokens, countersignatures and RDP. The serial stays exact. Two
  distinct certificates that then match are `ambiguous_signer_certificate`
  (CMS-004). CMS-003's Sources then lose the departure they record.
  [cms-security.md](../cms-security.md) says "exact issuer and serial" and
  links CMS-003 by its title: both change with the rule.
