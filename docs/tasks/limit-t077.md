# LIMIT-T077 fix: Keep one list of the certificates that CRLs of one issuer and key identifier name

Task detail for **LIMIT-T077** in [TODO.md](../../TODO.md). Found by the judge of LIMIT-T072.

## Task form

```yaml
goal: What a path search keeps of the certificates its CRLs name grows with the certificates and the CRLs, not with their product.
facts:
  - fact: "each CRL a search asks about keeps 8 octets for each embedded certificate it names"
    source: "`named_signers` in `engine/src/trust/crl_signer.rs`"
    reason: "LIMIT-012 ends the asking at about 1,015 CRLs, so 16,300 certificates take 132 MB"
  - fact: "16,300 certificates with a compressed point and a short issuer name and 1,015 CRLs hold 209 MB of 194 MB allowed"
    source: "the judge of PR #468, on main alike; no test yet"
    reason: "the bound is stated for any file"
  - fact: "the command line's 64 CRLs stay under half the bound, and `certificates` (256) refuses the file until LIMIT-T027"
    source: "the same judge; `engine/src/verify/budget.rs`"
    reason: LIMIT-T027 removes that counter, so it waits for this task
  - fact: "a CRL names a certificate by its issuer's name and either its key identifier alone or, without one, a serial number and any of several issuer names"
    source: "`names_signer` in `engine/src/trust/revocation.rs`"
    reason: these are what a list is kept for
  - fact: "CRLs unlike in their other issuer names may name the same certificates"
    source: "the same; run by the reviewer of PR #468"
    reason: a list for each authorityKeyIdentifier would keep the product
change:
  - "a list for each subject and key identifier, and for each subject, issuer and serial number, two at most a certificate; a CRL of several issuer names reads one list for each, merged in the file's order (LIMIT-011)"
  - "or, if that does not hold, a term for certificates times CRLs in the bound of docs/verification-budgets.md, with its reason"
done_when:
  - "a test: a CRL of two issuer names, certificates of each in turn; the signer standing first in the file is taken, and no ninth try is made"
  - "the file above is a row of a figure test that asserts the bound, and fails on today's code"
  - "a test counts what is kept for many CRLs that name the same certificates, by one key identifier and by unlike issuer names: once"
  - "docs/verification-budgets.md no longer lists the exception under \"Not in it\""
  - the verdict report moves nothing
ask: []
waits_for: []
```
