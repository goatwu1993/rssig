# LIMIT-T035 fix: Decide the figures of one structure that are no reference's (owner decision)

Task detail for **LIMIT-T035**.

Owner, 2026-12-16 (PR #324), for the path length: five, counted as today, every intermediate.

## Task form

```yaml
goal: Each figure of one structure is a reference's, or stays as a stated departure.
facts:
  - fact: "a path has at most six intermediates; OpenSSL allows 100 and Bouncy Castle five"
    source: PATH-024
    reason: Bouncy Castle is the reference that searches as rssig does
  - fact: Bouncy Castle leaves self-issued intermediates out of its count
    source: "`countIntermediates` in `PKIXCertPathBuilderSpi.java`, bc-java e03fee0b"
    reason: with its count, some paths of seven that PATH-024 refuses would verify, which the owner did not take
  - fact: "a SignedData has at most 64 SignerInfos, a DER element 16,384 children, an opaque certificate choice 33 levels and 16,384 elements"
    source: CMS-010 and CMS-012
    reason: "neither reference counts them, but for levels: OpenSSL 30 calls, Bouncy Castle 64"
  - fact: "a path certificate's and a CRL's values have at most 65,534 octets, and a CRL 2^32 - 2, webpki's figures"
    source: PATH-016 and CRL-056
    reason: "OpenSSL's figure for one object is `INT_MAX`, Bouncy Castle's the input's length"
change:
  - PATH-024 and its cases, for the owner's five
  - each other entry above, by its answer
done_when:
  - a path of six intermediates is refused and one of five verifies
  - each other figure has its answer in its entry
ask:
  - "Whether an opaque certificate choice takes what is left of Bouncy Castle's 64 levels where it sits. Recommended: yes, stated in rssig's units."
  - "Whether 64 SignerInfos, 16,384 children and 16,384 elements stay as departures. Recommended: yes, unless a case shows a real file refused, since raising one accepts more."
  - "Whether the two sizes stay webpki's. Recommended: yes; `INT_MAX` accepts more for a value and less for a CRL."
waits_for: []
```
