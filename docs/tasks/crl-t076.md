# CRL-T076 fix: Let neither a delta CRL's removeFromCRL entry nor an indirect entry naming another CA revoke beside a full CRL

Task detail for **CRL-T076**. The owner delegated the call on 2026-12-01: follow OpenSSL and Bouncy Castle, which agree.

## Task form

```yaml
goal: A certificate that a usable full CRL leaves good is not revoked by a delta CRL's removeFromCRL entry, nor by an indirect CRL's entry of another CA.
facts:
  - fact: both entries revoke today
    source: "CRL-016, and PKITS 4.15.7 in docs/pkits.md"
    reason: this is what changes
  - fact: neither reference revokes for either entry
    source: "OpenSSL 3a3f1356 `x509_vfy.c:1511`, `:1817`, `:1821`, `x_crl.c:495-517`, `:553`; bc-java e03fee0b `PKIXCRLStoreSelector.java:214`, `RFC3280CertPathUtilities.java:1706-1708`, `CertPathValidatorUtilities.java:803-810`"
    reason: the owner's answer follows them, and CRL-016's Sources need them
  - fact: a full CRL's removeFromCRL listing beside another usable CRL revokes, by the owner's choice
    source: "`crl-016-remove-from-crl-listing-beside-good-crl-revokes`"
    reason: it stays
  - fact: a delta CRL's other listings revoke
    source: "PKITS 4.15.4 in docs/pkits.md, and CRL-T079"
    reason: they stay
  - fact: an entry without certificateIssuer takes the one of the entry before it, and the first defaults to the CRL's own issuer
    source: RFC 5280, section 5.3.3
    reason: it says which CA an indirect entry names
  - fact: a full CRL's entry with a critical extension does not release
    source: "`engine/src/trust/revocation/tests.rs`"
    reason: say the same, or why not, of a delta's entry
  - fact: OpenSSL excepts certificateIssuer from that, since it matches it per entry
    source: "CRL-016, and `lists_releasing` in `engine/src/trust/loaded_crl.rs`"
    reason: both leave this to CRL-T076
  - fact: an indirect CRL that is the only CRL stays unusable, and an entry with certificateIssuer makes a CRL indirect
    source: "the owner's answer in CRL-T006's entry, and `IndirectCrl` in `engine/src/trust/crl_reading.rs`"
    reason: only its listing beside a usable full CRL changes
change:
  - "the reading of listings in `engine/src/trust/revocation/`, and CRL-016's rule"
  - "`pkits/triaged.txt` and docs/pkits.md, for 4.15.7"
done_when:
  - CRL-016 says why no usable CRL has an entry with certificateIssuer, and no comment names CRL-T076
  - a CRL with such an entry, alone, is still `invalid_crl`, by a case
  - a good and a bad fixture for each of the two entries, each with a case
  - PKITS 4.15.7 agrees and no other row moves
ask: []
waits_for: []
```
