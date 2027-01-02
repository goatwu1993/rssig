# Timestamp structure and multiplicity (TSA-T001)

The shared Authenticode/RDP verifier accepts one timestamp per signer: either
RFC 3161 (Microsoft or CMS timestamp attribute OID) or a PKCS#9 countersignature.
Either kind is taken only from the unsigned attributes: among the signed ones
an RFC 3161 attribute is not read
([CMS-020](cms.md#cms-020-a-nested-signature-or-timestamp-among-the-signed-attributes-is-not-read))
and a countersignature is rejected
([CMS-019](cms.md#cms-019-an-attribute-sits-only-in-the-set-rfc-5652-allows-it)).
Multiple attribute values, mixed types, and the two RFC 3161 aliases together
are rejected, as are two attributes with the same timestamp OID (CMS-009
limits repeats of its own attributes only, so the CMS layer lets repeated
unsigned timestamp attributes through
([CMS-009](cms.md#cms-009-single-instance-attributes-occur-at-most-once-in-a-signerinfo));
which set an attribute may sit in is
[CMS-019](cms.md#cms-019-an-attribute-sits-only-in-the-set-rfc-5652-allows-it)'s). All multiplicity failures use
`invalid_timestamp`, `timestamp`. There is no timestamp selection rule.
The numbered decisions behind this page, with their status and sources, are
[Timestamp token decisions](tsa.md) (`TSA-001` to `TSA-010`).

A PKCS#9 countersignature's signed attributes need messageDigest (of the
countersigned signature) and a signingTime
([TSA-010](tsa.md#tsa-010-a-pkcs9-countersignature-needs-a-signingtime);
a missing one fails with or without the option below) that is a Time in the
form RFC 5652 section 11.3 gives its year, a UTCTime before 2050 and a
GeneralizedTime without a fraction from 2050 on
([TSA-005](tsa.md#tsa-005-tstinfo-must-follow-the-rfc-3161-profile-exactly)),
and occurs once with one value
([CMS-009](cms.md#cms-009-single-instance-attributes-occur-at-most-once-in-a-signerinfo)),
and must omit contentType. With the
option `--allow-countersignature-content-type` an Authenticode countersignature
(not an RDP one) may instead carry it with the value id-data, as Microsoft's
legacy Authenticode timestamps do. Any contentType without the option, any
other value, id-data on an RDP countersignature, a second value or a second
contentType attribute is `invalid_timestamp` at `timestamp`; a contentType
without the option, with another value, or on an RDP countersignature names
`details.reason`
([CMS-006](cms.md#cms-006-the-signed-contenttype-must-match-the-encapsulated-content),
[CMS-026](cms.md#cms-026-a-countersignatures-contenttype-failure-names-what-it-failed),
[CMS-009](cms.md#cms-009-single-instance-attributes-occur-at-most-once-in-a-signerinfo),
[POLICY-006](policy.md#policy-006-a-result-reports-whether-a-countersignature-could-carry-contenttype-id-data)).
An RFC 3161 token's signer must name TSTInfo
([CMS-006](cms.md#cms-006-the-signed-contenttype-must-match-the-encapsulated-content)),
and a signingTime it carries, which is not read, has one value
([CMS-009](cms.md#cms-009-single-instance-attributes-occur-at-most-once-in-a-signerinfo)).

## Supported TSTInfo profile

The verifier uses the same borrowed TSTInfo structural parser as inspection:

- Version must be the canonical INTEGER 1 in verification. Inspection preserves
  other well-formed unsigned versions without claiming support or trust.
- Policy must be a DER OBJECT IDENTIFIER
  ([TSA-005](tsa.md#tsa-005-tstinfo-must-follow-the-rfc-3161-profile-exactly)):
  one of any length, so `2a 03` is read, and a padded arc such as `2a 80 01`
  or a sub-identifier past 128 bits is rejected. Unknown policies are accepted as identifiers; rssig does not
  evaluate TSA policy documents or require a policy allowlist.
- Serial and nonce are canonical nonnegative DER INTEGERs. Their original DER
  is preserved by inspection. No global serial-uniqueness or request/nonce
  matching claim is made for embedded timestamps.
- MessageImprint has exactly an AlgorithmIdentifier and OCTET STRING. Existing
  digest, parameter and SHA-1 rules apply (a SHA-1 imprint or signer digest
  without `--allow-sha1` is `weak_algorithm` at `timestamp`,
  [ALG-001](alg.md#alg-001-a-sha-1-content-digest-is-rejected-unless---allow-sha1-is-given));
  its digest must bind the parent's exact
  signature bytes, independently of image/CMS content hashes.
- genTime is GeneralizedTime, with the existing strict calendar, UTC and exact
  fractional-decimal checks. A PKCS#9 signingTime is not one: its form is
  above.
- Optional fields have unique tags in RFC order: accuracy, ordering, nonce,
  tsa, extensions. Unknown fields and trailing fields fail closed.
- Accuracy seconds is a canonical nonnegative INTEGER; implicitly tagged
  millis/micros are canonical integers from 1 through 999, in order. Empty
  accuracy is allowed by the ASN.1 shape. Accuracy is authenticated metadata;
  it does not widen certificate validity or future-time checks. Ordering may be
  omitted (default false) or encoded as DER TRUE; explicit FALSE is noncanonical.
- An optional tsa name must name the TSA certificate that verified the token:
  a directoryName its subject or a directoryName in its subjectAltName
  (OpenSSL's name comparison, CRL-041's), any other GeneralName a
  subjectAltName entry with the same DER, once the field and each
  subjectAltName searched decode with the decoder PATH-013 applies to a
  subjectAltName. A name that matches nothing is `invalid_timestamp` at
  `timestamp` with `details.reason` `tsa_name_mismatch`; a malformed tsa
  field is `invalid_timestamp` without a reason, and a subjectAltName that must
  be searched and does not decode is so with `malformed_extension`
  ([TSA-006](tsa.md#tsa-006-a-tstinfo-tsa-name-must-name-the-tsa-certificate-and-extensions-are-rejected),
  [TSA-008](tsa.md#tsa-008-a-tsa-name-mismatch-reports-the-name-and-the-certificate-after-the-token-verifies)).
- TSTInfo extensions are unsupported in verification, including noncritical
  ones. They fail with `invalid_timestamp` at `timestamp` rather than being
  ignored; extension rules require separately scoped work. Inspection retains
  the framed DER of the tsa name and the extensions without authenticating or
  interpreting it.

The field layout and accuracy bounds follow
[RFC 3161 section 2.4.2](https://www.rfc-editor.org/rfc/rfc3161.html#section-2.4.2).
This is an embedded-signature profile, not a complete RFC 3161 request/response
client: TSA policy semantics are not validated. The token's signer must sign an
ESS signing-certificate attribute whose first ID names the TSA certificate
([TSA-011](tsa.md#tsa-011-an-rfc-3161-tokens-signer-signs-a-signing-certificate-that-names-it-first)); where one may sit and that it does not repeat is a rule of every signer
([CMS-023](cms.md#cms-023-an-ess-or-cmsalgorithmprotect-attribute-is-signed-occurs-once-and-names-the-signers-algorithms)). It does not establish Windows policy equivalence.

## TSA and trust

Trusted verification requires an EKU holding only timeStamping, critical or
not, and, when KeyUsage is present, digitalSignature;
`--require-critical-tsa-eku` also requires the EKU to be critical, as RFC 3161
section 2.3 does
([TSA-003](tsa.md#tsa-003-the-tsa-certificate-needs-an-exclusive-timestamping-eku-critical-only-on-request)). These checks
apply to both timestamp kinds; until TSA-T008 the critical requirement was
the default. Integrity-only mode authenticates the signature
and parent binding but explicitly omits certificate-path, EKU/KeyUsage and
revocation policy. Embedded TSA certificates remain untrusted candidates;
configured roots and current local CRLs determine trust. Certificate/time
boundaries and lifetime signing are documented in [validation time](validation-time.md).

## Evidence and maintenance

The committed deterministic test-only PE fixtures (`tsa-*.exe`) have portable
specification cases and individually named in-process CLI tests. They include
trusted good RFC 3161/countersignature controls and a good optional-field
control; malformed structure, unsupported fields, duplicate/mixed timestamps,
parent substitution, malformed signingTime, and TSA EKU/KeyUsage faults have
isolated counterparts. The non-critical TSA EKU fixtures
(`tsa-eku-noncritical.exe`, `tsa-counter-eku-noncritical.exe`) are not faults
by default: they verify, and fail only under the critical-TSA-EKU policy
(`--require-critical-tsa-eku`, TSA-003). Native assertions independently verify every parent/TSA
signature and issuer signature and the unchanged PE image hash, including
malformed TSTInfo cases, except the TSA signature of
`tsa-name-mismatch-bad-signature.exe`, which is built to fail its own
verification and is asserted to (TSA-008).
Parser tests cover accuracy integer boundaries and every truncated prefix.

Before the production change, the focused CLI suite accepted malformed version,
policy, serial, optional ordering, accuracy and unknown-field tokens, as well
as the tsa and extensions fields, then explicitly unsupported; since TSA-T004 a
tsa name is matched against the TSA certificate (TSA-006), and only
extensions stay unsupported. Duplicate attribute
and countersignature digest expectations were aligned with their existing typed
CMS rejection, preserving failure precedence. A corrected UTCTime-tag mutation
also pins the GeneralizedTime requirement.

Maintenance: `cargo test --locked regenerate_tsa_fixtures -- --ignored`.
Ordinary tests consume committed bytes, and
`committed_fixtures_match_their_generators` builds the fixtures in memory and
fails while any committed one differs from what the generator writes, so a
generator change needs a regeneration and a review of the binaries. These
synthetic fixtures extend security invariant coverage; independent timestamp
producer diversity remains TEST-T011.
