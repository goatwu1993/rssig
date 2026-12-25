# LIMIT-T079 fix: Name a CRL in an error by four fields, its certificates as objects; make `details` private

Task detail for **LIMIT-T079**.

## Task form

```yaml
goal: An error of a rejected file names a CRL by four fields, gives its certificates as objects, and keeps `details` private.
facts:
  - fact: an error's `details.crl` and an `unusable_crl` entry are a `FailureCrlReport` with `role`, which has one value
    source: "`engine/src/domain.rs`, `FailureCrlReport` and `CrlRole`; TRUST-006"
    reason: an accepted file's answer names a CRL by `sha256` alone and the library gives the object (`Verification::crls`)
  - fact: an error gives the octets of a certificate it names, not an object
    source: "`VerificationError::certificate_der` (LIMIT-T053)"
    reason: a `Verification` gives `x509::Certificate` objects
  - fact: "`details.affected_certificate`, a bare hash, stands beside `details.certificate`"
    source: "`engine/src/domain.rs`, `NamedCertificate`; PATH-042"
    reason: two names of one thing
  - fact: "`VerificationError::details` is a public field"
    source: "`engine/src/domain.rs`"
    reason: private, the compiler holds that only the writers LIMIT-T055 added write it
  - fact: "`VerificationError` reads back from JSON and then has no certificate to give"
    source: "`VerificationError::certificate_der`, `None` for a value read back"
    reason: an answer's errors (`RejectedAnswer`, a failed `SignatureAnswer`) may need a type of their own
  - fact: the budget resource `reports` counts what a result holds for each signature, which is no report since LIMIT-T043
    source: "`engine/src/verify/budget.rs`"
    reason: its name is in `details.resource` of a `resource_limit_exceeded`; LIMIT-T052 is written against it
change:
  - decide the four fields an error keeps of a CRL; delete `FailureCrlReport` and `CrlRole` if nothing else needs them; keep CRL-065's bounds on what stays
  - accessors by role that give an `x509::Certificate`, in place of `certificate_der` or beside it
  - keep one of `details.affected_certificate` and `details.certificate`
  - make `details` private to `engine/src/domain.rs`, with an accessor
  - decide whether `VerificationError` keeps `Deserialize`
  - give the resource `reports` a name of what it counts
  - leave what an error quotes from the file (long digests, names, OIDs) to LIMIT-T062; either goes first
done_when:
  - a case for each member that changes, written first, fails on main and passes
  - the migration note of `docs/library.md` names each member and code that changed
  - no layer keeps both shapes
ask: []
waits_for: []
```
