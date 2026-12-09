# CMS structure decisions

Numbered decisions that answer one question: **is the CMS SignedData and its
signer binding acceptable?** SignedData and SignerInfo structure, signer
identification, the signer's signature, content and attribute binding,
CertificateChoices and nested signatures. The entry format is defined in
[Decision indexes](decisions.md); the profile and its limits are explained in
[CMS structure and signature binding](cms-security.md), and the history is in
PR #37 (CMS-T001) and PR #38 (CMS-T002). An unmodified copy
of RFC 5652 is in [rfc/rfc5652.txt](rfc/rfc5652.txt).

## Boundaries

- Algorithm acceptance is `ALG-`; where an algorithm identifier sits in CMS
  and whether it agrees with the signer key is here (CMS-002).
- Timestamp tokens are `TSA-`, except CMS structure inside a token, such as
  CertificateChoices (CMS-012) and repeated attributes (CMS-009), which is
  here.
- Nesting depth limits are `LIMIT-`.
- A format's own embedding of the CMS blob is that format's index.
- Whether every signature of a file must verify, and which failure is
  reported, is the signature policy, `POLICY-` (POLICY-001 to POLICY-004);
  CMS-013 pins only that a nested signature is checked like the primary one.

## Order

Entries are numbered from most to least important, in the tiers used by
[CRL decisions](crl.md#order); within a tier, Decided entries come before
Observed ones. A new entry takes the next free number.

1. **Fail-open:** a broken rule could accept a signature that does not bind
   the signer's key to the signed content, or accept a structure outside the
   supported profile.
2. **Availability:** a broken rule would reject a well-formed signature.
   No entry is in this tier at present; legacy version 1 support is part of
   CMS-010.
3. **Result diagnostics:** the error code, stage or details a consumer
   matches; both outcomes reject.

## Index

| ID | Decision | Status | Pins |
|---|---|---|---|
| [CMS-001](#cms-001-the-signers-signature-must-verify-with-the-signer-certificates-key) | The signer's signature must verify with the signer certificate's key | Decided | acceptance |
| [CMS-002](#cms-002-the-signature-algorithm-must-agree-with-the-signer-key-and-take-no-forbidden-parameters) | The signature algorithm must agree with the signer key and take no forbidden parameters | Decided | acceptance |
| [CMS-003](#cms-003-the-signer-certificate-is-matched-by-exact-issuer-and-serial) | The signer certificate is matched by exact issuer and serial | Decided | acceptance |
| [CMS-004](#cms-004-distinct-certificates-matching-the-signer-identifier-are-rejected) | Distinct certificates matching the signer identifier are rejected | Decided | acceptance |
| [CMS-005](#cms-005-the-messagedigest-attribute-must-match-the-content) | The messageDigest attribute must match the content | Decided | acceptance |
| [CMS-006](#cms-006-the-signed-contenttype-must-match-the-encapsulated-content) | The signed contentType must match the encapsulated content | Decided | acceptance |
| [CMS-007](#cms-007-the-signers-digest-algorithm-must-be-listed-in-digestalgorithms) | The signer's digest algorithm must be listed in digestAlgorithms | Decided | acceptance |
| [CMS-008](#cms-008-signed-attributes-are-verified-exactly-as-encoded-in-canonical-order) | Signed attributes are verified exactly as encoded, in canonical order | Decided | acceptance |
| [CMS-009](#cms-009-single-instance-attributes-occur-at-most-once-in-a-signerinfo) | Single-instance attributes occur at most once in a SignerInfo | Decided | acceptance |
| [CMS-010](#cms-010-signeddata-and-signerinfo-must-be-well-formed-with-supported-versions) | SignedData and SignerInfo must be well-formed with supported versions | Decided | acceptance |
| [CMS-011](#cms-011-unknown-attributes-stay-opaque-and-their-oids-must-be-minimally-encoded) | Unknown attributes stay opaque, and their OIDs must be minimally encoded | Decided | acceptance |
| [CMS-012](#cms-012-non-x509-certificatechoices-stay-opaque-and-cannot-supply-a-signer) | Non-X.509 CertificateChoices stay opaque and cannot supply a signer | Decided | acceptance |
| [CMS-013](#cms-013-a-nested-signature-is-verified-like-the-primary-one) | A nested signature is verified like the primary one | Decided | acceptance |
| [CMS-014](#cms-014-an-ambiguous-signer-reports-the-number-of-matching-certificates) | An ambiguous signer reports the number of matching certificates | Decided | diagnostics |
| [CMS-015](#cms-015-envelope-defects-are-malformed_cms-signerinfo-defects-invalid_signature) | Envelope defects are malformed_cms, SignerInfo defects invalid_signature | Observed | diagnostics |

## Tier 1: fail-open

### CMS-001: The signer's signature must verify with the signer certificate's key

The SignerInfo signature must verify, under the declared algorithm, with the
public key of the selected signer certificate over the exact signed bytes (the
signed attributes with only their implicit tag replaced by SET). A corrupted
signature, or a signer certificate carrying a different key, is
`invalid_signature` at `cms` (CMS-008 pins that the signed bytes are never
re-encoded), in every format: PE, MSI and MSP, CAB, NAVX, PowerShell and
PowerShell XML, WSH, RDP, and MSIX/AppX packages and bundle members.

- **Status:** Decided
- **Decided by:** written argument, PR #37 (CMS-T001)
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 sections 5.4 and 5.6: the signature is computed over the DER
    SET encoding of signedAttrs and verified with the signer's public key.
  - [cms-security.md](cms-security.md), rows "Signed bytes" and "Signature
    parameters".
  - References agree: OpenSSL `crypto/cms/cms_sd.c:1303-1393`
    (`CMS_SignerInfo_verify`, over the re-tagged signed attributes) and
    Bouncy Castle `cms/SignerInformation.java:357-496` (`doVerify`) reject
    a signature that does not verify with the signer's key.
- **Unit tests:** `cms_structure_fixtures_preserve_signature_math` in
  `engine/src/tests/cms_audit.rs` proves each CMS structure fixture is signed
  correctly, so its failure comes from the targeted check.

### CMS-002: The signature algorithm must agree with the signer key and take no forbidden parameters

The SignerInfo signature algorithm must match the signer certificate's key
type and the signer's digest algorithm. Supported RSA identifiers accept
absent or NULL parameters; supported ECDSA identifiers require absent
parameters. A mathematically valid signature under a mismatched or wrongly
parameterized identifier is `invalid_signature` at `cms`.

- **Status:** Decided
- **Decided by:** written choice, PR #37 (CMS-T001)
- **Pins:** acceptance
- **Sources:**
  - RFC 5758 section 3.2: the ECDSA with SHA-2 identifiers MUST omit the
    parameters field; RFC 5753 for ECDSA in CMS.
  - [cms-security.md](cms-security.md), row "Signature parameters".

### CMS-003: The signer certificate is matched by exact issuer and serial

The signer is identified by IssuerAndSerialNumber (SignerInfo version 1),
compared with the embedded candidates by canonical DER issuer and serial. A
SignerInfo whose issuer or serial matches no embedded certificate, or a
SignedData without the signer certificate, is `invalid_signature` at `cms`.
A subjectKeyIdentifier identity is inspectable but not supported for
verification. The same rule applies to RFC 3161 tokens, PKCS#9
countersignatures and RDP signatures.

- **Status:** Decided
- **Decided by:** written choice, PR #37 (CMS-T001) and PR #38 (CMS-T002)
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 section 5.3: `sid` identifies the signer's certificate.
  - [cms-security.md](cms-security.md), row "SignerInfo version and
    identity" and "Signer certificate selection".
  - References agree: OpenSSL `crypto/cms/cms_smime.c:408-413` (`CMS_verify`,
    `CMS_R_SIGNER_CERTIFICATE_NOT_FOUND`) fails when no certificate matches;
    Bouncy Castle `cms/SignerInformation.java:85-97` reads the same `sid`
    and leaves certificate lookup to the caller's store.

### CMS-004: Distinct certificates matching the signer identifier are rejected

When more than one distinct embedded certificate matches the signer's issuer
and serial, verification fails with `ambiguous_signer_certificate` at `cms`
before the signature or any path is checked, in either order and even when
the candidates share the public key or one of them is trusted. Byte-identical
duplicates are one candidate, and certificate order never changes the result
or the selected signer. So are certificates that decode alike but are written
differently (one with an explicit `critical FALSE`): the one reported is the
smaller encoding, whichever comes first (PATH-031). (Embedded duplicates do not supply trust: PATH-001.)

- **Status:** Decided
- **Decided by:** written choice, PR #38 (CMS-T002)
- **Pins:** acceptance
- **Sources:**
  - [cms-security.md](cms-security.md#signer-certificate-selection-cms-t002).
  - References differ from rssig: OpenSSL `crypto/cms/cms_sd.c:890-935`
    (`CMS_set1_signers_certs`) takes the first matching certificate, and
    Bouncy Castle hands the caller every match
    (`cms/CMSSignedData.java:387-390`, `getCertificates`, used as
    `getMatches(signer.getSID())` in its class documentation, `:45-53`) and
    leaves the choice to the caller. rssig deliberately rejects
    distinct matches, so that certificate order cannot select a different
    signer.
- **Unit tests:** `cms_signer_selection_shared_timestamp_and_detached` and
  `cms_signer_embedded_duplicates_do_not_supply_trust` in
  `engine/src/tests/signer_selection.rs` cover RFC 3161, countersignature and RDP
  selection;
  `the_order_of_two_encodings_of_the_signer_does_not_change_the_reported_one`
  in `engine/src/tests/noncanonical_certificates.rs` covers two encodings of
  one signer certificate.

### CMS-005: The messageDigest attribute must match the content

Exactly one signed messageDigest value is required and must equal the
computed digest of the encapsulated content; otherwise the result is
`content_digest_mismatch` at `cms`. A countersignature's digest of the
parent signature is TSA-001.

- **Status:** Decided
- **Decided by:** written argument, PR #37 (CMS-T001)
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 sections 5.4 and 11.2.
  - [cms-security.md](cms-security.md), row "Content binding".
  - References agree: OpenSSL `crypto/cms/cms_sd.c:1426-1474`
    (`CMS_SignerInfo_verify_content`) and Bouncy Castle
    `cms/SignerInformation.java:555-576` (`CMSSignerDigestMismatchException`).

### CMS-006: The signed contentType must match the encapsulated content

The signed contentType attribute must equal the encapsulated content type
(`invalid_signature` at `cms`). A PKCS#9 countersignature (not an RFC 3161
token) must omit it (`invalid_timestamp` at `timestamp`, `details.reason`
`countersignature_content_type_not_allowed`), except that with the option
`--allow-countersignature-content-type` a legacy Authenticode countersignature
(a timestamp on a PE, MSI, CAB or other Authenticode signer, not on an RDP
signature) may carry it with the value id-data (1.2.840.113549.1.7.1) only; any
other value, or a value that is not an OBJECT IDENTIFIER, still fails (`details.reason`
`countersignature_content_type_not_id_data`). A second value or a second
contentType attribute is CMS-009's. The countersignature's messageDigest
(CMS-005, TSA-001) is unchanged, and POLICY-006 says how a result reports the
option.

- **Status:** Decided
- **Decided by:** written argument, PR #37 (CMS-T001); owner, PR #190
  (2026-12-09, in the Claude conversation, CMS-T006): strict by default,
  unchanged; id-data allowed in a legacy Authenticode countersignature by an
  opt-in option, any other value still failing. The owner first answered "1 A",
  id-data allowed by default, and the same day revised it to the option.
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 sections 5.3 and 11.1: contentType must be present in signed
    attributes and match eContentType; section 11.4: a countersignature's
    signedAttrs "MUST NOT contain a content-type attribute".
  - [cms-security.md](cms-security.md), row "Content binding".
  - Bouncy Castle followed for SignedData signers and, by default, for
    countersignatures: `cms/SignerInformation.java:518-545` rejects a
    mismatched contentType, and `:528-531` any contentType on a
    countersignature ("the signedAttributes field MUST NOT contain a
    content-type attribute").
  - **The option departs from them.** OpenSSL has no equivalent rule: it never
    verifies a PKCS#9 countersignature, and for a SignerInfo with signed
    attributes it requires contentType exactly once with one value without
    comparing it (`crypto/cms/cms_att.c:44`, checked at `:213-232`). Microsoft,
    *Windows Authenticode Portable Executable Signature Format*, version 1.0,
    March 21, 2008
    ([Authenticode PE](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx),
    read 2026-12-09), "Authenticode Timestamp", lists the timestamp
    SignerInfo's authenticatedAttributes: "ContentType (1.2.840.113549.1.9.3)
    is set to PKCS #7 Data (1.2.840.113549.1.7.1)." Windows accepts such
    timestamps (the SHA-1 signature of `tools/wv2winrt/System.Numerics.Vectors.dll`
    in Microsoft.Web.WebView2 1.0.4370.26, not committed). The attribute is
    signed and cannot change what the countersignature binds, the
    messageDigest of the countersigned signature, so only the value Microsoft
    documents is allowed. The option does remove one separation the omission
    rule gave: a SignerInfo made for an ordinary id-data signature
    (contentType id-data, messageDigest, signingTime) is then shaped like a
    countersignature. It still verifies as a timestamp only if its
    messageDigest is over the parent's exact signature (TSA-001), its
    signature verifies (TSA-002) and it carries signingTime
    ([TSA-010](tsa.md#tsa-010-a-pkcs9-countersignature-needs-a-signingtime)); in trusted verification its signer also needs the exclusive
    timeStamping EKU and a trusted path (TSA-003), which integrity-only mode
    does not check. A countersignature without contentType verifies with or
    without the option, which departs from Microsoft's text, which sets the
    attribute, and follows RFC 5652 section 11.4 and Bouncy Castle. RFC 3161
    tokens and every other signer keep the rule above, with or without the
    option; a token signer's mismatch is reported as the timestamp's failure,
    `invalid_timestamp` at `timestamp`
    (unit test `only_a_countersignature_may_carry_content_type_id_data`, case
    `cms-006-bad-rfc3161-token-content-type-data`; that failure carries no
    `details.reason`, which `legacy_countersignature_content_type` in
    `tests/cli/cms_audit.rs` pins). An RDP signature's
    countersignature keeps the omission rule even with the option
    (`cms-006-bad-rdp-countersignature-content-type-data`): Microsoft documents
    the attribute only for Authenticode timestamps.

### CMS-007: The signer's digest algorithm must be listed in digestAlgorithms

For attached and detached signatures, the SignerInfo digest algorithm must
appear in SignedData.digestAlgorithms (`invalid_signature` at `cms`).
Countersignatures have no enclosing set to check.

- **Status:** Decided
- **Decided by:** written choice, PR #37 (CMS-T001)
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 sections 5.1 and 5.3: digestAlgorithms lists the digest
    algorithms of all signers; the signer's algorithm SHOULD be among them,
    and "Implementations MAY fail to validate signatures that use a digest
    algorithm that is not included in this set." Rejecting is the permitted
    choice rssig takes.
  - OpenSSL followed, implicitly: it digests the content only with the
    algorithms in digestAlgorithms (`crypto/cms/cms_sd.c:1395-1424`,
    `ossl_cms_SignedData_init_bio`) and then looks up the signer's algorithm
    among them (`cms_sd.c:1457`, `crypto/cms/cms_lib.c:442-467`,
    `CMS_R_NO_MATCHING_DIGEST`), so `CMS_verify` fails
    (`crypto/cms/cms_smime.c:540-546`); the PKCS#7 API does the same
    (`crypto/pkcs7/pk7_doit.c:265` and `:1056-1125`,
    `PKCS7_R_UNABLE_TO_FIND_MESSAGE_DIGEST`). It skips this when the caller
    passes `CMS_NO_CONTENT_VERIFY`.
  - Bouncy Castle differs by API: in-memory `CMSSignedData` digests with the
    signer's own algorithm and never consults the set
    (`cms/SignerInformation.java:381-435`), so it accepts; the streaming
    `CMSSignedDataParser` digests only the listed algorithms
    (`cms/CMSSignedDataParser.java:177-205`, `:352-373`), so an unlisted
    signer fails its messageDigest comparison.
  - BoringSSL (main, 289645a4) has no SignedData verifier;
    `crypto/pkcs7/pkcs7.cc:73` skips the set when parsing.
  - [cms-security.md](cms-security.md), row "Digest algorithms".

### CMS-008: Signed attributes are verified exactly as encoded, in canonical order

Signed attributes and each attribute's value SET must be in DER
(lexicographic) order as signed. Verification never sorts or re-encodes them,
so a correctly signed but non-canonical set is `invalid_signature` at `cms`.

- **Status:** Decided
- **Decided by:** written choice, PR #37 (CMS-T001)
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 section 5.3: SignedAttributes MUST be DER encoded; X.690
    section 11.6 orders SET OF components.
  - [cms-security.md](cms-security.md), rows "Signed attribute sets" and
    "Signed bytes".

### CMS-009: Single-instance attributes occur at most once in a SignerInfo

The signed contentType, messageDigest and signingTime attributes and the
unsigned nested-signature attribute (SpcNestedSignature) occur at most once in
a SignerInfo. A repeat, and an attribute with an empty value SET, are
`invalid_signature` at `cms`. A repeat of any other OID, signed or unsigned,
passes the CMS layer: rssig keeps such attributes opaque and never acts on
them. That includes repeated countersignature and RFC 3161 timestamp
attributes, which RFC 5652 section 11.4 allows and which TSA-004 then rejects
as a second timestamp (`invalid_timestamp` at `timestamp`). In a timestamp
signer (a legacy countersignature or an RFC 3161 token's signer) a repeat or
a second value fails as the timestamp does, `invalid_timestamp` at
`timestamp`.

- **Status:** Decided
- **Decided by:** owner, PR #72 (moved from TSA-004) and PR #73 (CMS-T003,
  narrowed to the attributes the references limit); first a written choice
  in PR #37 (CMS-T001) and PR #42 (TSA-T001); owner, PR #143 (2026-12-01,
  in the Claude conversation, CMS-T005, option A), for `--signatures any`: a repeated nested-signature attribute fails the
  file under both policies
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 sections 11.1, 11.2 and 11.3: each of the three attributes "MUST
    have a single attribute value", and the SignedAttributes "MUST NOT
    include multiple instances" of it. OpenSSL `crypto/cms/cms_att.c:44-46`
    (`CMS_ATTR_F_ONLY_ONE`, `CMS_ATTR_F_ONE_ATTR_VALUE`) checked at
    `:213-232` and `:254-273`, and Bouncy Castle
    `cms/SignerInformation.java:678-715` (`getSingleValuedSignedAttribute`)
    agree.
  - RFC 5652 section 11.4: "The UnsignedAttributes in a signerInfo may
    include multiple instances of the countersignature attribute", each with
    "one or more" values. Bouncy Castle `cms/SignerInformation.java:293-300`
    reads every instance and `:305-312` rejects an empty one; OpenSSL
    `crypto/cms/cms_att.c:47` lists countersignature without
    `CMS_ATTR_F_ONLY_ONE` and rejects a zero count (`:231-232`) for the
    attributes it checks.
  - RFC 5652 section 5.3 defines `attrValues SET OF AttributeValue` with no
    minimum, so rejecting an empty SET on an attribute outside the RFC's list
    is a written choice: an attribute without a value states nothing.
  - RFC 3161 Appendix A defines the timestamp attribute with no limit on
    instances; RFC 5126 section 6.1.1 (no local copy): "Several instances of
    this attribute may occur with an electronic signature, from different
    TSAs." Neither OpenSSL nor Bouncy Castle limits it
    (`crypto/cms/cms_att.c:39-53`). The count of timestamps is TSA-004's rule,
    enforced at `engine/src/verify/timestamp.rs:22-28` and `:114-118`.
  - RFC 5652 section 5.3: both attribute sets are
    `SET SIZE (1..MAX) OF Attribute` with no uniqueness rule, and OpenSSL and
    Bouncy Castle restrict only the listed attributes, so a repeated unknown
    OID is accepted.
  - The nested-signature attribute is a written choice. No RFC covers it
    (Microsoft, OID 1.3.6.1.4.1.311.2.4.1) and the Windows-format references
    disagree: osslsigncode `osslsigncode.c:3387-3411` collects nested
    signatures from every instance of the attribute, while jsign
    `SignatureUtils.java:100-105` reads only the first. rssig acts on this
    attribute, so a repeat would make "which signatures exist" ambiguous;
    several values in one attribute remain the supported form.
  - [cms-security.md](cms-security.md), row "Signed attribute sets";
    [timestamp profile](timestamp-profile.md).
- **Unit tests:** `cms_attribute_and_integer_boundaries` in
  `engine/src/tests/cms_audit.rs` and `cms_attribute_multiplicity` in
  `tests/cli/cms_audit.rs`.
- **Note:** the library's `Attributes::parse` accepts a repeated OID; the
  single-instance check is part of verification.

### CMS-010: SignedData and SignerInfo must be well-formed with supported versions

SignedData and SignerInfo must use bounded, definite, minimal DER lengths,
consume their input completely, use the supported tags and canonical INTEGER
encodings, and carry a supported version: SignedData version 1, or 3, 4 or 5
as the envelope indicates (version 1 for detached RDP), and SignerInfo
version 1. A SignedData needs at least one and at most 64 SignerInfos.
Anything else fails closed in every format: `malformed_cms` at `cms` for the
envelope (truncated or trailing data, an unsupported SignedData version, an
empty or oversized signer set), and `invalid_signature` at `cms` for a
SignerInfo field such as its version (CMS-015). Legacy version 1 is
deliberately supported: a well-formed SignedData with version 1, a version 1
SignerInfo and correctly ordered unknown signed attributes verifies. rssig
does not enforce RFC 5652's version-selection algorithm on a version 1
envelope, which would require version 3 for non-data content such as
Authenticode's SpcIndirectDataContent.

- **Status:** Decided
- **Decided by:** written choice, PR #37 (CMS-T001)
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 sections 5.1 and 5.3 (versions) and X.690 section 10 (DER).
  - RFC 5652 section 5.1 (version selection) and RFC 2315 (PKCS#7 version 1):
    legacy version 1 is retained for the Authenticode and historical timestamp
    corpus; this is a compatibility profile
    ([cms-security.md](cms-security.md)).
  - [cms-security.md](cms-security.md), rows "SignedData version",
    "SignerInfo version and identity" and "DER framing".
  - OpenSSL `crypto/cms/cms_smime.c:391-394` (`CMS_R_NO_SIGNERS`) rejects
    an empty signer set. Neither reference enforces the version rules on
    verification.
- **Note:** the 64-signer bound is a parser bound reported as
  `malformed_cms`; budgets in general are `LIMIT-`.

### CMS-011: Unknown attributes stay opaque, and their OIDs must be minimally encoded

An unknown attribute's value is kept as opaque DER and does not affect
verification, whatever the length of its OID. Its OID must still be a valid,
minimally encoded OBJECT IDENTIFIER: a subidentifier starting with 0x80 is
`invalid_signature` at `cms`, signed or unsigned.

- **Status:** Decided
- **Decided by:** written choice, PR #24 (LIB-T002) and PR #37 (CMS-T001)
- **Pins:** acceptance
- **Sources:**
  - X.690 section 8.19.2: a subidentifier is encoded in the fewest octets.
  - References agree on the encoding: OpenSSL `crypto/asn1/a_object.c:254-292`
    (`ossl_c2i_ASN1_OBJECT`) rejects a leading 0x80 subidentifier octet with
    `ASN1_R_INVALID_OBJECT_ENCODING`, and Bouncy Castle
    `asn1/ASN1RelativeOID.java:364-383` (`isValidContents`, used by
    `asn1/ASN1ObjectIdentifier.java:364-368`) throws "invalid OID contents"
    unless the `org.bouncycastle.asn1.allow_wrong_oid_enc` override is set.
    Both keep an unknown attribute's value as opaque ASN.1. Bouncy Castle
    caps OID contents at 4096 bytes (`ASN1ObjectIdentifier.java:34`); OpenSSL
    and rssig have no OID-specific cap beyond their DER bounds.
  - [cms-security.md](cms-security.md), rows "Signed attribute sets" and
    "DER framing"; LIB-T002 (PR #24).

### CMS-012: Non-X.509 CertificateChoices stay opaque and cannot supply a signer

RFC 5652 CertificateChoices other than an X.509 certificate are kept as opaque
DER in the publisher CMS and in an RFC 3161 token and never become a signer
certificate, a chain candidate or a trust anchor. A malformed choice or an
unknown choice tag fails, and an attribute certificate cannot replace a
missing signer certificate; inside a timestamp token these are
`invalid_timestamp` at `timestamp`. A failing TSA signature on such a token is
TSA-002.

- **Status:** Decided
- **Decided by:** written choice, PR #37 (CMS-T001)
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 section 10.2.2 (CertificateChoices).
  - OpenSSL followed: `crypto/cms/cms_sd.c:923-927`
    (`CMS_set1_signers_certs`) skips every choice that is not an X.509
    certificate when it looks for the signer.
  - [cms-security.md](cms-security.md): opaque certificate and revocation
    choices do not become trust anchors or CRL evidence.

### CMS-013: A nested signature is verified like the primary one

Every nested Authenticode signature (SpcNestedSignature) is checked with the
same CMS, signer, timestamp, path and revocation rules as the primary
signature, under the same verification mode and options, in every format that
carries one; a corrupted nested signature fails as `invalid_signature` at
`cms`. Whether that failure fails the file is the signature policy: under the
default `all` it does, even when the primary one verifies
([POLICY-001](policy.md#policy-001-the-signature-policy-selects-which-signatures-must-verify)).

- **Status:** Decided
- **Decided by:** owner, PR #72 (POLICY-T001)
- **Pins:** acceptance
- **Sources:**
  - Microsoft Authenticode PE format (SpcNestedSignature, OID
    1.3.6.1.4.1.311.2.4.1).
  - Neither OpenSSL nor Bouncy Castle has an equivalent: nested
    Authenticode signatures are an unsigned attribute that generic CMS
    verification ignores.
  - Windows-format references: osslsigncode 2.16 `osslsigncode.c:3387-3411`
    collects every nested signature and `:3319-3346` verifies each, but it
    succeeds when any one is valid; jsign 7.6 `SignatureUtils.java:91-112`
    lists them. rssig requiring all of them is its own, stricter rule.
- **Note:** only "checked with the same rules" is fixed here. Whether every
  signature must verify has no RFC, OpenSSL or Bouncy Castle answer; it is the
  policy POLICY-001 ([POLICY-T001](tasks/policy-t001.md)), default `all`,
  opt-in `any`.

## Tier 3: result diagnostics

### CMS-014: An ambiguous signer reports the number of matching certificates

The CMS-004 rejection is `ambiguous_signer_certificate` at `cms`, with
`details.matching_certificates` counting every matching entry, exact
duplicates included.

- **Status:** Decided
- **Decided by:** written choice, PR #38 (CMS-T002)
- **Pins:** diagnostics
- **Sources:**
  - [cms-security.md](cms-security.md#signer-certificate-selection-cms-t002).
- **Unit tests:** `cms_signer_selection_is_independent_of_certificate_order`
  in `tests/cli/signer_selection.rs`.

### CMS-015: Envelope defects are malformed_cms, SignerInfo defects invalid_signature

A defect in the SignedData envelope is `malformed_cms` at `cms`; a defect in
a SignerInfo field or its attributes (version, attribute order, a repeated
single-instance attribute, malformed attribute OID) is `invalid_signature` at
`cms`, although the library's standalone `Attributes::parse` reports the
structural attribute defects (order, empty value SET, malformed OID) as
`MalformedCms`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Current behavior; no reference library distinguishes these codes.
