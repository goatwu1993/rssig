# CRL-T035 fix: Decide whether CRL-008 compares issuer names canonically (owner decision)

Record of **CRL-T035**, finished in PR #277. Found in the review of CRL-T012.

[CRL-008](../crl.md#crl-008-a-rollover-path-with-crls-that-name-no-key-is-rejected)'s
rule for issuers of one name with different keys compares the names of the
issuers on the path by exact bytes, so two issuers on one path whose names
differ only in case, spacing or string type are two issuers to it, as to
webpki. OpenSSL compares names canonically and would treat them as one, and so
reject the path when their CRLs name no key.

Decide which, and pin it with a path fixture: two issuers whose names differ
only in case, with CRLs without and with key identifiers. Making the rule
canonical rejects more paths, so it needs the owner's approval.

The owner answered on 2026-12-01 (PR #143): compare canonically. PR #277
carried it out, needed by then: since PATH-037 the builder links a signer to
an issuer whose subject matches its issuer field only under OpenSSL's name
comparison, so comparing the issuer fields by bytes let a signer whose issuer
is spelled in another case escape CRL-008. CRL-008 compares the issuer names
as CRL-041 matches a CRL to an issuer (then `ComparableName`; since
CRL-T127, PR #293, `CanonicalName`, the builder's own ASCII-only comparison),
which takes every pair the builder links as one name. Fixtures `good-path-self-issued-rollover-signer-issuer-case.exe` and
`good-path-self-issued-rollover-subject-case.exe`, cases `crl-008-…-in-another-case-is-rejected`,
`crl-008-…-differ-in-case-is-rejected` and their `crl-007-…` twins with
key-identified CRLs.
