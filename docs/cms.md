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
  reported, is the signature policy, `POLICY-` (POLICY-001 to POLICY-004,
  POLICY-012, POLICY-013);
  CMS-013 pins only that a nested signature is checked like the primary one.

## Order

Entries are numbered from most to least important, in the tiers used by
[CRL decisions](crl.md#order); within a tier, Decided entries come before
Observed ones. A new entry takes the next free number.

1. **Fail-open:** a broken rule could accept a signature that does not bind
   the signer's key to the signed content, or accept a structure outside the
   supported profile.
2. **Availability:** a broken rule would reject a well-formed signature.
   No entry is in this tier at present; version 1, Authenticode's own and
   a timestamp token's legacy version, is part of CMS-010.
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
| [CMS-008](#cms-008-signed-attributes-are-verified-exactly-as-encoded-in-the-order-received) | Signed attributes are verified exactly as encoded, in the order received | Decided | acceptance |
| [CMS-009](#cms-009-single-instance-attributes-occur-at-most-once-in-a-signerinfo) | Single-instance attributes occur at most once in a SignerInfo | Decided | acceptance |
| [CMS-010](#cms-010-signeddata-and-signerinfo-must-be-well-formed-with-supported-versions) | SignedData and SignerInfo must be well-formed with supported versions | Decided | acceptance |
| [CMS-011](#cms-011-unknown-attributes-stay-opaque-and-their-oids-must-be-minimally-encoded) | Unknown attributes stay opaque, and their OIDs must be minimally encoded | Decided | acceptance |
| [CMS-012](#cms-012-non-x509-certificatechoices-stay-opaque-and-cannot-supply-a-signer) | Non-X.509 CertificateChoices stay opaque and cannot supply a signer | Decided | acceptance |
| [CMS-013](#cms-013-a-nested-signature-is-verified-like-the-primary-one) | A nested signature is verified like the primary one | Decided | acceptance |
| [CMS-014](#cms-014-an-ambiguous-signer-reports-the-number-of-matching-certificates) | An ambiguous signer reports the number of matching certificates | Decided | diagnostics |
| [CMS-015](#cms-015-envelope-defects-are-malformed_cms-signerinfo-defects-invalid_signature) | Envelope defects are malformed_cms, SignerInfo defects invalid_signature | Observed | diagnostics |
| [CMS-016](#cms-016-every-oid-of-the-envelope-is-a-der-oid-read-as-it-was-written) | Every OID of the envelope is a DER OID, read as it was written | Decided | acceptance |
| [CMS-017](#cms-017-an-authenticode-signeddata-holds-one-signerinfo) | An Authenticode SignedData holds one SignerInfo | Decided | acceptance |
| [CMS-018](#cms-018-an-authenticode-signature-names-one-digest-algorithm-its-signers) | An Authenticode signature names one digest algorithm, its signer's | Observed | acceptance |
| [CMS-019](#cms-019-an-attribute-sits-only-in-the-set-rfc-5652-allows-it) | An attribute sits only in the set RFC 5652 allows it | Observed | acceptance |
| [CMS-020](#cms-020-a-nested-signature-or-timestamp-among-the-signed-attributes-is-not-read) | A nested signature or timestamp among the signed attributes is not read | Observed | acceptance |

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
parameters. A mathematically valid signature under an identifier that does not
fit the signer's key type, or that is wrongly parameterized, is
`invalid_signature` at `cms`. An identifier outside
the supported pairs, such as an ECDSA one that names another digest than the
signer's, is `unsupported_algorithm` before the key is read (unless its
parameters fail first, as the generic error ALG-005 describes)
([ALG-005](alg.md#alg-005-a-signature-is-rsa-pkcs1-v15-or-ecdsa-with-the-signers-own-digest-and-any-other-is-unsupported)).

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
smaller encoding, whichever comes first (PATH-031), and it is the copy the
path builder verifies, so a signer whose issuer signed only the larger copy
fails (PATH-032, PATH-T047). (Embedded duplicates do not supply trust: PATH-001.)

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
  one signer certificate,
  and `a_signer_held_twice_reports_the_smaller_encoding_whichever_comes_first`
  in `tests/cli/certificate_paths.rs` pins it through the CLI: two cases
  hold the signer canonical and written, both with the signature its
  issuer made over the canonical bytes, in each order, and verify reporting the
  canonical copy (`good-explicit-false-signer-twice.exe` and
  `good-explicit-false-signer-twice-reversed.exe`).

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
    (unit test `only_a_countersignature_may_carry_content_type_id_data`, and
    a case whose token signer's contentType is id-data, which fails even
    with the option; that failure carries no `details.reason`, which
    `legacy_countersignature_content_type` in `tests/cli/cms_audit.rs` pins).
    An RDP signature's countersignature keeps the omission rule even with the
    option (a case whose RDP countersignature's contentType is id-data fails
    with it as `invalid_timestamp`): Microsoft documents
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

### CMS-008: Signed attributes are verified exactly as encoded, in the order received

The signature is checked over the signed attributes as the file holds them.
Verification never sorts or re-encodes them, so a list in any order is
accepted when it was signed in that order, and one put in another order after
signing fails. The values inside one signed attribute must be in DER
(lexicographic) order, whatever was signed. A failure is `invalid_signature`
at `cms`, or `invalid_timestamp` at `timestamp` in a timestamp's signer. The
rule is the same for every signer: a file's own, nested or not, an RDP
file's, and a timestamp's (an RFC 3161 token's or a PKCS#9 countersignature).

This accepts what the RFC forbids: DER orders the list too. Some real
timestamps, signed out of that order by DigiCert's responder in 2018, need it:
those of the signed files under `lib/net462/` in four nuget.org packages,
Microsoft.Toolkit.Win32.UI.Controls 3.0.0 and 4.0.3,
Microsoft.Toolkit.Wpf.UI.Controls.WebView 5.0.0 and
Microsoft.Toolkit.Forms.UI.Controls.WebView 5.0.0 (none committed).

- **Status:** Decided
- **Decided by:** owner, PR #375 (2026-12-23, in the Claude conversation,
  CMS-T017: "Accept, like OpenSSL (Recommended)"), for the order of the list;
  written choice, PR #37 (CMS-T001), for the order of one attribute's values,
  stricter than both references for values put out of order after signing
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 section 5.3: "SignedAttributes MUST be DER encoded, even if the
    rest of the structure is BER encoded"; X.690 section 11.6 orders SET OF
    components.
  - OpenSSL verifies the list in the order received
    (`crypto/cms/cms_asn1.c:405-412`: "When verifying attributes we need to
    use the received order", used at `crypto/cms/cms_sd.c:1374-1375`; for
    PKCS#7 and RFC 3161 tokens `crypto/pkcs7/pk7_asn1.c:250-257`, used at
    `crypto/pkcs7/pk7_doit.c:1141-1142`). It sorts each attribute's values
    again (`crypto/x509/x_attrib.c:33`, a SET OF).
  - Bouncy Castle sorts the list and the values before it digests them
    (`cms/SignerInformation.java:346-351`, `asn1/ASN1Set.java:368-385`). So
    it refuses a list signed out of order, and accepts one put out of order
    after it was signed sorted, which rssig and OpenSSL refuse.
  - As both sort the values again, both refuse values signed out of order, and
    both accept values put out of order after they were signed sorted. rssig
    refuses those too: section 5.3 requires DER, and the signature is not over
    the bytes the file holds.
  - Both were run on 2026-12-23. OpenSSL verifies the tokens of the four files
    above (`openssl ts -verify`) and Bouncy Castle refuses them
    (`SignerInformation.verify`). On fixtures with the list, or one
    attribute's values, out of order, signed so or put so after signing, each
    did what is said here (`docs/tasks/cms-t017.md` at commit `019386d` has
    the commands, the results and the packages' SHA-256).
  - [cms-security.md](cms-security.md), rows "Signed attribute sets" and
    "Signed bytes".
- **Unit tests:** `attribute_order_fixtures_differ_only_by_the_order_of_the_list`,
  `a_list_out_of_order_hides_no_repeated_or_misplaced_attribute` and
  `values_put_out_of_order_after_signing_are_refused` in
  `engine/src/tests/cms_audit.rs`;
  `structured_signer_bounds_and_attribute_rules_are_explicit` in
  `engine/tests/parse_core.rs`.

### CMS-009: Single-instance attributes occur at most once in a SignerInfo

The signed contentType, messageDigest and signingTime attributes and the
unsigned nested-signature attribute (SpcNestedSignature) occur at most once in
a SignerInfo. A repeat, and an attribute with an empty value SET, are
`invalid_signature` at `cms`. A repeat of any other OID, signed or unsigned,
passes this rule, which leaves such attributes opaque; another rule may
still reject one (TSA-004 a second timestamp, CMS-019 a misplaced
attribute). That includes repeated countersignature and RFC 3161 timestamp
attributes, which RFC 5652 section 11.4 allows and which TSA-004 then rejects
as a second timestamp (`invalid_timestamp` at `timestamp`). In a timestamp
signer (a legacy countersignature or an RFC 3161 token's signer) a repeat or
a second value fails as the timestamp does, `invalid_timestamp` at
`timestamp`. Which set an attribute may sit in is
[CMS-019](#cms-019-an-attribute-sits-only-in-the-set-rfc-5652-allows-it)'s.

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
    enforced by `verify_timestamp` in `engine/src/verify/timestamp.rs`.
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
encodings, and carry a supported version. An Authenticode SignedData, in
every Authenticode format (PE, MSI and MSP, CAB, PowerShell scripts and
signed XML, WSH, NAVX and MSIX/AppX packages and bundles), primary and nested
alike, has version 1. An RFC 3161 timestamp token's SignedData has version 1
or the 3, 4 or 5 its content, CertificateChoices and revocation choices
indicate, a detached RDP
SignedData version 1, and every SignerInfo version 1. A SignedData needs at
least one and at most 64 SignerInfos; an Authenticode one holds exactly one
(CMS-017), so the cap is reached in an RDP signature, which may hold several.
Anything else fails closed in every format: `malformed_cms` at `cms` for the
envelope (truncated or trailing data, an unsupported SignedData version, an
empty or oversized signer set), and `invalid_signature` at `cms` for a
SignerInfo field such as its version (CMS-015). Inside an RFC 3161
timestamp token the same defects, an unsupported token version among them,
are the timestamp's: `invalid_timestamp` at `timestamp`. An Authenticode SignedData of
another version is found once the envelope is framed, before its digest
algorithms are interpreted (so whatever they are) and before CMS-017's
signer count, and carries no `details` of its own (a bundle member's failure keeps
the bundle's `details.bundle_package`). A primary one fails the file under
`--signatures all` and `any`, with no outcomes, as a primary envelope that
does not parse does (POLICY-001); a nested one is that nested signature's own
failure, which `any` sets aside (POLICY-013). Version 1 is Authenticode's
profile, not RFC 5652's version-selection algorithm, which derives 3 for
non-data content such as SpcIndirectDataContent (4 beside a version 2
attribute certificate, 5 beside another certificate or revocation choice):
rssig follows Microsoft for an Authenticode SignedData and accepts the
derived version only in a timestamp token, beside legacy version 1. A
well-formed SignedData with version 1, a version 1 SignerInfo and an unknown
signed attribute whose values are in DER order (CMS-008) verifies.

- **Status:** Decided
- **Decided by:** written choice, PR #37 (CMS-T001); owner, PR #280
  (CMS-T008, 2026-12-15: the 64 cap stays the parser's bound, and an
  Authenticode SignedData holds one SignerInfo, CMS-017); owner, PR #292
  (CMS-T010, 2026-12-15: version 1 in every Authenticode format, primary and
  nested; `malformed_cms` at `cms`, before CMS-017's count, with no
  `details`; a nested one set aside under `any`; RFC 3161 tokens and RDP
  unchanged); Microsoft documents (PE)
- **Pins:** acceptance
- **Sources:**
  - Microsoft,
    [Windows Authenticode Portable Executable Signature Format](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    (version 1.0, 21 March 2008, read 2026-12-15), section "SignedData":
    "The Authenticode profile of SignedData assigns the following values:
    version — This field must be set to 1." Its "SignerInfo" section says the
    same of a SignerInfo.
  - **Departure from what Microsoft documents.** Microsoft states the
    SignedData version for PE only and documents nothing on it for MSI, CAB,
    PowerShell, WSH, NAVX or MSIX/AppX. rssig applies it to every
    Authenticode format, as CMS-017 does the signer count, because each
    embeds the same Authenticode SignedData over its own
    SpcIndirectDataContent, and every Windows-format reference signs every
    format with version 1 (below).
  - **Departure from the Windows-format references' verifiers**, which
    reject less: each signs with version 1 and checks no version when it
    verifies. osslsigncode 04c9aa7e `helpers.c:171-176` (`pkcs7_create`) signs
    with OpenSSL's `PKCS7_set_type(p7, NID_pkcs7_signed)`, version 1, and
    reads a signature with `d2i_PKCS7` (`pe.c:624`, `msi.c:787`, `cab.c:343`,
    `appx.c:525`) and `d2i_PKCS7_bio` (`script.c:414`), neither of
    which checks a version. jsign cf5d2ce
    `jsign-core/src/main/java/net/jsign/asn1/authenticode/AuthenticodeSignedData.java:31-35,53`
    signs with `new ASN1Integer(1)); // version, must be 1` and says Windows
    does not recognize version 3: "If the version is set to 3 as required by
    RFC 2630 (and later revisions) when the content type is not id-data, the
    signature is not recognized"; it verifies through Bouncy Castle's
    `CMSSignedData` (`SignatureUtils.java:69,103`), which checks no version.
    relic 02c54d58 `lib/pkcs7/builder.go:132` signs with `Version: 1`, and
    `lib/pkcs7/structs.go:53` reads it with no check. rssig follows
    Microsoft's text and jsign's report of Windows. Read at those commits
    from clones made outside the repository.
  - RFC 5652 section 5.1 (version selection), sections 5.1 and 5.3
    (versions), RFC 2315 (PKCS#7 version 1) and X.690 section 10 (DER). A
    generic CMS signer emits 3 for SpcIndirectDataContent, so a tool built on
    one without Authenticode's profile signs with a version rssig rejects:
    OpenSSL 3a3f1356 `crypto/cms/cms_sd.c:93-95` (`cms_sd_set_version`),
    Bouncy Castle e03fee0b
    `util/src/main/java/org/bouncycastle/asn1/cms/SignedData.java:223-226`
    (`calculateVersion`; its constructor at `:122-128` takes an explicit
    version "for example Microsoft Authenticode signatures pin version 1")
    and .NET's `SignedCms` (dotnet/runtime 3031fbc4
    `src/libraries/System.Security.Cryptography.Pkcs/src/System/Security/Cryptography/Pkcs/SignedCms.cs:475-496`).
    No committed Authenticode or timestamp-token fixture had version 3, 4
    or 5 before CMS-T010 (two parse-only CMS fixtures of another content
    type, `parse-signer-views.der` and `parse-signer-bad-signature-tag.der`,
    have version 3): every Authenticode envelope had version 1 but
    `bad-cms-signeddata-version.exe` (version 9, already refused), and
    `make verdict-report` moved no existing case.
  - [cms-security.md](cms-security.md), rows "SignedData version",
    "SignerInfo version and identity" and "DER framing".
  - OpenSSL `crypto/cms/cms_smime.c:391-394` (`CMS_R_NO_SIGNERS`) rejects
    an empty signer set. Neither OpenSSL nor Bouncy Castle enforces a
    SignedData version on verification: OpenSSL's `cms_sd_set_version`
    (`cms_sd.c:64-111`) sets one only while it signs (`:1404-1405`), and
    Bouncy Castle's `SignedData` reads it as written
    (`SignedData.java:256`). So the Authenticode, token and RDP version
    rules reject more than both.
- **Note:** the 64-signer bound is a parser bound reported as
  `malformed_cms` ("invalid signer count"), in every format; budgets in
  general are `LIMIT-`. RDP signatures pin it, at 64 and 65 signers.
- **Unit tests:** `wide_signer_sets_meet_the_one_signer_rule_first` in
  `tests/cli/budgets.rs`; `an_authenticode_signed_data_has_version_1` in
  `tests/cli/cms_audit.rs`;
  `an_authenticode_signed_data_version_other_than_1_is_malformed`,
  `each_signed_data_version_fixture_verifies_at_version_1`,
  `a_timestamp_token_keeps_the_version_rfc_5652_derives`,
  `a_timestamp_token_takes_only_1_or_the_version_rfc_5652_derives` and
  `the_version_is_checked_before_the_digest_algorithms` in
  `engine/src/tests/signed_data_version.rs`.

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
  - RFC 5652 section 10.2.2 (CertificateChoices). The OIDs inside an opaque
    choice are read as DER OIDs by CMS-016.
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
  policy POLICY-001, default `all`, opt-in `any`.

### CMS-016: Every OID of the envelope is a DER OID, read as it was written

The OIDs of the SignedData envelope that the parser reads (an
AlgorithmIdentifier's, the encapsulated content type and those inside an opaque
CertificateChoice) must be DER OIDs (X.690 8.19) and are read as written,
whatever their length and however large their arcs, up to 128 bits
(`exact_oid`, `engine/src/oid.rs`: PATH-T044, ALG-T007, TSA-005): the content
octets are not empty, the last ends an arc and no arc starts with a padding
0x80 octet. They are the `digestAlgorithms` entries, a TSTInfo's messageImprint
hashAlgorithm (this entry's rule; TSA-005 points here), a SignerInfo's digest
and signature algorithms (as `SignerInfo::parse` reads them, so as `parse`
does, not verification, below), the encapsulated content type and the OIDs
inside an opaque CertificateChoice (`otherCertFormat` of `[3]`, and the
`signatureAlgorithm` of `[0]` to `[2]`). An attribute's OID is CMS-011's.

One that is not a DER OID, a padded arc such as `2a 80 01` (or an arc past 128
bits, which is a valid OID that no report could write exactly), is
`malformed_cms` at `cms` (`invalid_timestamp` at `timestamp` in a token), and
the file is not read further. A valid OID is judged on what it names: a
digestAlgorithms entry no digest names (`2a 03`, 1.2.3) is
`unsupported_algorithm` as ALG-T007 reports a SignerInfo's, and a content type
that is not SpcIndirectDataContent is `malformed_cms` ("not an Authenticode
signature", CMS-006), as before. The OID inside an opaque choice names nothing
rssig uses, so a valid one does not fail the file (CMS-012).

Verification reads a SignerInfo's digest and signature algorithm by their
octets, not through `SignerInfo::parse` (ALG-T007): `2a 80 01` there is
`unsupported_algorithm` with `details.oid_value_hex` and no `oid`, where `parse`
fails the file as `malformed_cms`. Both reject; `parse` is the stricter reader
(one file, `bad-signer-digest-algorithm-oid-non-minimal.exe`, pins both: its
`verify` case the first, its `parse` case the second).

Inspection reads the rest the same way as verification, as `parse` and
verification share the parser: `content_type`, `digest_algorithms[].oid` and
`tst_info.imprint_algorithm.oid` are the dotted arcs as written, and a file
with an OID that is not DER fails as `malformed_cms`. Before this entry the
parser read them with const-oid's `ObjectIdentifier::from_der`, which refused a
valid OID of fewer than three content octets (`2a 03`), of more than 39 or
with a first sub-identifier of 120 or more (`88 37 01`, 2.999.1), cut
an arc past `u32::MAX` to 32 bits or refused it (`2a ff ff ff ff 0f` was
1.2.4294967183, `2a 90 80 80 80 0f 01` 1.2.15.1), and misread a padded arc as
another OID (`2a 80 01` as 1.2.1). So a file with a valid OID of the refused
classes failed `malformed_cms` (`invalid_timestamp` in a token) before anything
judged what the OID names, and a padded one passed the parser: an opaque choice
with one verified, and a digestAlgorithms entry or an imprint algorithm with
one was an unsupported algorithm.

- **Status:** Decided
- **Decided by:** references agree on the encoding (OpenSSL and Bouncy Castle
  below); the reading follows the owner's answer for a TSTInfo policy, owner,
  PR #229 (TSA-T011, 2026-12-09, Claude conversation): read any valid DER OID,
  reject a non-minimal one, no length limit. The OIDs inside an opaque
  CertificateChoice: owner, 2026-12-10 (Claude conversation, INSPECT-T004,
  relayed by the parent session; PR #234): accept both, a valid DER OID const-oid
  refuses in an opaque CertificateChoice (`[3]` otherCertFormat, `[2]`
  attribute-certificate signatureAlgorithm) is read, so
  `oid-other-choice-short.exe` and `oid-opaque-choice-short.exe` verify (they
  failed `malformed_cms`), and a non-minimal one is `malformed_cms`. The code
  is one branch for `[0]`, `[1]` and `[2]` (opaque envelopes with a
  signatureAlgorithm) and one for `[3]`, and the answer is read as covering
  the class: a valid OID of any length or arc size in any of the four (an
  agent's reading, reported to the owner in the PR and pinned by
  `opaque_choice_oids_are_read_as_der_oids`). The two committed `verify` cases
  are the verdicts this entry moves from reject to accept; `parse` moves too
  (this entry's `parse` cases of the files whose OID is short).
- **Pins:** acceptance
- **Sources:**
  - X.690 8.19.2 (the subidentifier encoding) and RFC 5652 sections 5.1 and
    10.2.2 (where these OIDs sit).
  - OpenSSL decodes an OBJECT IDENTIFIER with `ossl_c2i_ASN1_OBJECT`
    (`crypto/asn1/a_object.c:246`), whether it is an `X509_ALGOR`'s, a
    `ContentInfo`'s content type or an `OtherCertificateFormat`'s (`[3]`,
    `crypto/cms/cms_asn1.c:23-26`); it keeps `[0]` to `[2]` opaque
    (`cms_asn1.c:28-29`) and never reads the OID inside them, so rejecting a
    padded one there is rssig rejecting more than OpenSSL, on the owner's
    answer and CMS-012's structure check (it rejects an
    OID with no content octets, a last octet with its continuation bit set
    (`:259`) or a subidentifier starting with 0x80 (`:289`) and sets no limit
    on length or arcs). Bouncy Castle reads each with
    `ASN1ObjectIdentifier.getInstance` (`ASN1RelativeOID.isValidContents`,
    `ASN1RelativeOID.java:364-383`: non-empty, no subidentifier starting with
    0x80, the last octet ends an arc), with the 4096-octet limit rssig does not
    take (TSA-005, which records both references and the arc past 128 bits
    they accept and rssig rejects). They agree on what a DER OID is where they
    read one, and one reader serves every site.
  - CMS-011 asks the same of an attribute's OID; CMS-012 keeps the choices
    opaque.
- **Unit tests:** `envelope_oids_are_read_as_der_oids` and
  `opaque_choice_oids_are_read_as_der_oids` in `engine/tests/parse_nested.rs`
  (the table of OID octets for an AlgorithmIdentifier and a content type, and
  for each opaque choice tag) and `exact_oid`'s in `engine/src/oid.rs`.

### CMS-017: An Authenticode SignedData holds one SignerInfo

In every Authenticode format (PE, MSI and MSP, CAB, PowerShell scripts and
signed XML, WSH, NAVX and MSIX/AppX packages and bundles), a SignedData holds
exactly one SignerInfo: a primary signature's and each nested signature's
(SpcNestedSignature) alike. One whose signerInfos holds two to 64 is
`malformed_cms` at `cms` with `details.signer_infos`, the number it holds,
found once the envelope parses with version 1 (CMS-010) and before any of
its SignerInfos is checked;
65 or more stays CMS-010's parser bound (`malformed_cms`, "invalid signer
count"), and none CMS-010's empty signer set. A primary SignedData that holds
more than one fails the file under `--signatures all` and `any`, with no
outcomes, as a primary envelope that does not parse does (POLICY-001). A
nested one is that nested signature's own failure: the file fails under
`all`, and under `any` it is set aside, like any other malformed nested
SignedData, and the file can pass through another signature (POLICY-013).
An RDP signature is not Authenticode and keeps several signers (POLICY-012,
CMS-010). RFC 5652 allows several signers; this is the Authenticode profile.

- **Status:** Decided
- **Decided by:** owner, PR #280 (CMS-T008, 2026-12-15: every Authenticode
  format, `malformed_cms` at `cms`, nested signatures included and set aside
  under `any`, the 64 cap kept); Microsoft documents (PE)
- **Pins:** acceptance
- **Sources:**
  - Microsoft,
    [Windows Authenticode Portable Executable Signature Format](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    (version 1.0, 21 March 2008, read 2026-12-15), section "SignedData":
    "Because Authenticode supports only one signer, only one SignerInfo
    structure is in signerInfos", and "For Authenticode signatures,
    SignerInfos contains one SignerInfo structure."
  - **Departure from what Microsoft documents.** Of the formats rssig reads,
    Microsoft states the rule for PE only; elsewhere it states it for VBA
    projects
    ([SignedData Constraints](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-oshared/70846261-7bc1-4c30-94fe-29ebf7f697ff),
    updated 2025-11-13: "The signerInfos field MUST contain a single
    SignerInfo structure") and NuGet packages
    ([NU3009](https://learn.microsoft.com/en-us/nuget/reference/errors-and-warnings/nu3009),
    updated 2021-01-25). No document of its found on 2026-12-15 speaks of the
    signer count of MSI, CAB, PowerShell, WSH, NAVX or MSIX/AppX, or of what
    WinVerifyTrust does with a second SignerInfo. rssig applies it to every
    Authenticode format because each embeds the same Authenticode SignedData
    over its own SpcIndirectDataContent, and the Windows-format references
    disagree, so a tiebreaker decides (below).
  - osslsigncode 04c9aa7e `osslsigncode.c:3242-3246` (`verify_signature`)
    fails a signature unless `PKCS7_get0_signers` returns exactly one signer,
    in every format. `signature_list_create` (`:3362-3411`) lists each
    nested SignedData as a signature of its own, and `verify_signed_file`
    (`:3319-3346`) passes a file when one of them verifies: a nested
    SignedData with two signers fails on its own, as `any` sets it aside.
    jsign cf5d2ce
    `jsign-core/src/main/java/net/jsign/verify/SignatureVerifier.java:95`
    verifies the first SignerInfo and ignores the rest; relic 02c54d58
    `lib/pkcs7/verify.go:73-90` checks every SignerInfo's signature and keeps
    the last for the chain and timestamp. Read at those commits from clones
    made outside the repository.
  - Tiebreakers, read on 2026-12-15:
    NuGet.Client 7a84dac7 (Microsoft)
    `src/NuGet.Core/NuGet.Packaging/Signing/Signatures/PrimarySignature.cs:57-60`
    rejects a package signature with several SignerInfos (NU3009), LIEF
    d04f3068 `src/PE/signature/Signature.cpp:255-269`, signify 60fa494a
    `signify/authenticode/signed_data.py:80-86` and saferwall/pe 0e24b5cd
    (`GetOnlySigner`) reject it; Microsoft's MSIX SDK 25a65f5c verifies every
    signer in its OpenSSL build
    (`src/msix/PAL/Signature/OpenSSL/SignatureValidator.cpp:465-498`) and the
    first in its Windows build, and Wine
    wintrust 7a89cb87 `dlls/wintrust/softpub.c:918-933` verifies every
    signer. Following Microsoft's PE text and osslsigncode rejects more than
    jsign, relic, the MSIX SDK and Wine.
  - The code is CMS-015's for an envelope defect, the same code as 65 or
    more SignerInfos, and lets `any` set a nested violation aside as it sets
    aside any malformed nested SignedData (owner, PR #280). It replaces PR
    #269's `invalid_appx` at `appx` for an MSIX/AppX primary SignedData.
- **Note:** PR #294 (PE-T005) removed this entry's case of a certificate
  table whose first entry holds 63 SignerInfos and whose second holds two,
  with its fixture `limit-wide-65.exe`: a second certificate-table entry is
  now PE-008's `duplicate_certificate_entry`, found before any SignedData is
  read. A case of one PE signature with 64 SignerInfos still pins this rule
  in a PE.
- **Unit tests:** `an_authenticode_signed_data_holds_one_signer_info` and
  `an_msix_signed_data_holds_one_signer_info` in
  `tests/cli/signature_policy.rs`; `wide_signer_sets_meet_the_one_signer_rule_first`
  in `tests/cli/budgets.rs`;
  `each_signer_info_of_a_two_signer_fixture_verifies_alone`,
  `the_signer_count_is_found_before_integrity_or_any_signer_info` and
  `signatures_set_aside_whole_are_charged_to_the_reports_budget` in
  `engine/src/tests/signature_policy.rs`.

### CMS-018: An Authenticode signature names one digest algorithm, its signer's

In every Authenticode format (PE, MSI and MSP, CAB, PowerShell scripts and
signed XML, WSH, NAVX and MSIX/AppX packages and bundles), a SignedData's
digestAlgorithms holds exactly one AlgorithmIdentifier, the digest algorithm
of its one SignerInfo (CMS-017), and the DigestInfo of its
SpcIndirectDataContent, which digests the file, names that algorithm too. A
SignedData whose digestAlgorithms lists another supported algorithm beside
the signer's, or the signer's twice, or whose content digest algorithm is not
the signer's, is `invalid_signature` at `cms`. Every entry of
digestAlgorithms is read before this rule applies, so an unsupported one is
ALG-004's `unsupported_algorithm`, and parameters other than absent or NULL
`malformed_cms` ([cms-security.md](cms-security.md), row "Digest
algorithms"). Algorithms are compared as algorithms: absent and NULL
parameters name the same one. The check runs once the signer's signature has verified (CMS-001 to
CMS-007) and before its timestamp and certificate path are checked; the file
digest is compared before the signer, so a SHA-1 content digest without
`--allow-sha1` is still `weak_algorithm` at the format's digest stage
(ALG-001), and in MSIX/AppX, where SHA-1 is never a content digest,
`unsupported_algorithm` (ALG-004). It applies to a primary signature and to each nested signature
alike, and a signature that breaks it fails on its own: the file fails under
`--signatures all`, and under `any` it passes only through another signature
that verifies (POLICY-001, POLICY-013). CMS-007 still applies to
every SignedData; RFC 3161 timestamp tokens and RDP signatures are not
Authenticode signatures and keep CMS-007 alone, and a countersignature has no
digestAlgorithms to check (CMS-007).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft,
    [Windows Authenticode Portable Executable Signature Format](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    (version 1.0, 21 March 2008, read 2026-12-15), section "SignedData":
    "Because Authenticode signatures support only one signer,
    digestAlgorithms must contain only one digestAlgorithmIdentifier
    structure and the structure must match the value set in the SignerInfo
    structure's digestAlgorithm field. If not, the signature has been
    tampered with."; section "SignerInfo": "The digestAlgorithm value in the
    parent SignedData structure must match the digestAlgorithm value
    assigned in signerInfo."; section "DigestInfo": "This field specifies
    the digest algorithm that is used to hash the file. The value must match
    the digestAlgorithm value specified in SignerInfo and the parent PKCS #7
    digestAlgorithms fields." ([cms-t012.md](tasks/cms-t012.md), F2).
  - Microsoft,
    [Sign an app package using SignTool](https://learn.microsoft.com/en-us/windows/msix/package/sign-app-package-using-signtool)
    (updated 2026-04-20, read 2026-12-15): "When using SignTool to sign your
    app package or bundle, the hash algorithm used in SignTool must be the
    same algorithm you used to package your app." The packaging algorithm is
    the block map's `HashMethod` (ALG-003), which rssig already requires to
    be the content digest's (`engine/src/appx.rs`, `block_map`), so an
    MSIX/AppX signer digesting with another algorithm than its content is
    one Microsoft's tool does not make.
  - **Departure from what Microsoft documents.** Microsoft states the rule
    for PE, and for MSIX/AppX only its content-digest half. It documents
    nothing on the digest algorithms of an MSI, MSP, CAB, PowerShell, WSH or
    NAVX signature, or on digestAlgorithms in MSIX/AppX. rssig applies the
    whole rule to every Authenticode format, as CMS-017 applies the
    one-signer rule: each embeds the same Authenticode SignedData over its
    own SpcIndirectDataContent, whose DigestInfo is the structure the PE
    specification describes, and the producers write one algorithm in all
    three places. osslsigncode 04c9aa7e signs with `options->md`
    (`helpers.c:184`, `PKCS7_add_signature`, which lists that algorithm
    alone) and digests the file with it (`helpers.c:759`), except for
    MSIX/AppX, where it digests with the block map's algorithm
    (`helpers.c:755-757`), the case the SignTool text above forbids
    mismatching; jsign cf5d2ce builds the content and the signer with one
    `digestAlgorithm` (`jsign-core/src/main/java/net/jsign/AuthenticodeSigner.java:391`
    and `:297-313`); relic 02c54d58 names the signing hash in the DigestInfo
    (`lib/authenticode/authenticode.go:36-44`) and in the SignerInfo and
    digestAlgorithms (`authenticode.go:50`, `lib/pkcs7/builder.go:133`).
  - **The Windows-format references reject less.** None compares the
    algorithms of one signature. What a verifier accepts in digestAlgorithms
    is CMS, so it is OpenSSL's and Bouncy Castle's behaviour, as CMS-007
    records it (what an Authenticode signature holds there is the format's
    profile, which the producers above write):
    OpenSSL's PKCS#7 API digests the content with every listed algorithm and
    looks the signer's up among them (`crypto/pkcs7/pk7_doit.c:265` and
    `:1056-1125`), so a set beyond the signer's verifies, and Bouncy
    Castle's in-memory `SignerInformation` digests with the signer's own
    algorithm and never consults the set
    (`cms/SignerInformation.java:381-435`). For the content digest, the
    Windows-format references take the file digest's algorithm from the
    DigestInfo alone: osslsigncode (`pe.c:241-259`,
    `pkcs7_get_content_digest`, `helpers.c:353`); jsign
    (`verify/FileIntegrityRule.java:49`), apart from the signer's
    (`verify/SignatureVerifier.java:111`); and relic takes the file
    digest's algorithm from the DigestInfo (`lib/authenticode/peverify.go:166`,
    `msiverify.go:96`, `cabfile.go:72`, `powershell.go:231`) and the
    signer's from the SignerInfo (`lib/pkcs7/verify.go:117`). rssig follows Microsoft and rejects more than all
    three. Read at those commits from clones made outside the repository on
    2026-12-15.
  - **Compared as algorithms, not encodings.** Microsoft's "must match the
    value set in the SignerInfo structure's digestAlgorithm field" is read
    as the same algorithm: RFC 5754 section 2 says SHA-2 parameters may be
    absent or NULL, and implementations must accept both (ALG-004 does), so
    an AlgorithmIdentifier that writes them otherwise than the SignerInfo
    names the same digest and nothing it covers differs. Requiring equal
    encodings would reject more than any reference or producer gives a
    reason for (decided without asking; a case whose digestAlgorithms writes
    SHA-256 without parameters beside a signer that writes NULL ones
    verifies).
  - The code is CMS-007's, `invalid_signature` at `cms` for a signer whose
    algorithm digestAlgorithms does not list, as the rule narrows that
    relation between the signer and its envelope (decided without asking: a
    diagnostics choice, AGENTS.md, "Ask the owner first").
- **Unit tests:** `an_authenticode_signature_names_its_signers_digest_algorithm_alone`
  and `a_sha1_signer_over_a_sha256_content_digest_is_not_told_to_opt_in`
  in `tests/cli/cms_audit.rs`;
  `each_cms_018_fixture_breaks_only_its_digest_algorithms` in
  `engine/src/tests/digest_algorithms.rs`.
- **Note:** added in PR #291 (CMS-T009), decided without asking as a rule
  beside CMS-007 and PE-001 that only rejects more (AGENTS.md, "Ask the owner first"). Microsoft documents it for PE, and its content-digest half for
  MSIX/AppX; the other formats rest on the written argument in Sources, which
  neither Microsoft nor the references settle, so the entry is Observed
  until the owner's 1.0 review (DOC-T012).

### CMS-019: An attribute sits only in the set RFC 5652 allows it

In every SignerInfo rssig verifies, a contentType, messageDigest or
signingTime attribute among the unsigned attributes, or a countersignature
attribute among the signed ones, is rejected:

- in a primary or nested signature in every format, RDP signers with or
  without signed attributes included, `invalid_signature` at `cms`;
- in a timestamp's own signer (an RFC 3161 token's SignerInfo and a legacy
  PKCS#9 countersignature), as the timestamp fails, `invalid_timestamp` at
  `timestamp`, as CMS-009's rejections are in a timestamp signer.

The detail names the attribute ("contentType must be a signed attribute",
"countersignature must be an unsigned attribute"). The attribute need not be
read for this: a misplaced one fails however well-formed it is. A misplaced
attribute fails its own signature only: under `--signatures all` the file
fails, and under `any` a nested signature beside it is still read and may
pass the file, as a primary beside a misplaced attribute in a nested
signature may (POLICY-001), unlike a repeated nested-signature attribute
(CMS-009), which leaves the nested signatures ambiguous. Such a signature is
set aside before the work that follows the check, as any signature that
fails on its own is: for an attribute misplaced in its own SignerInfo,
before its timestamp and certificate-chain work; for one in its timestamp's
signer, once that signer is read, before the TSA's and its own
certificate-chain work. So under `any` a verification budget that work
would have exhausted does not fail the file (the owner's answer, below).
This rule places these four attributes only: what any other attribute does
is its own entry's (CMS-011's for an unknown one, CMS-020's for a
nested-signature or timestamp attribute among the signed ones), and where
the ESS and cmsAlgorithmProtect attributes may sit is CMS-T013's question.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 ([rfc5652.txt](rfc/rfc5652.txt)) sections 11.1, 11.2 and 11.3:
    the content-type, message-digest and signing-time attribute each "MUST be
    a signed attribute or an authenticated attribute; it MUST NOT be an
    unsigned attribute, unauthenticated attribute, or unprotected attribute"
    (lines 2201-2203, 2247-2249, 2277-2279); section 11.4: "The
    countersignature attribute MUST be an unsigned attribute; it MUST NOT be
    a signed attribute, an authenticated attribute, an unauthenticated
    attribute, or an unprotected attribute" (lines 2359-2361). The rule is
    stated for every SignerInfo, with or without signed attributes: an RFC
    3161 token is a SignedData (RFC 3161 section 2.4.2), and
    "Countersignature values have the same meaning as SignerInfo values for
    ordinary signatures" (RFC 5652 section 11.4).
  - **Bouncy Castle rejects in every SignerInfo rssig verifies.**
    `cms/SignerInformation.java:678-685` (`getSingleValuedSignedAttribute`)
    throws "The ... attribute MUST NOT be an unsigned attribute", whatever
    the signed set holds, reached for contentType and messageDigest from
    `doVerify` (`:466`, `:472`, through `:518` and `:555`) and for
    signingTime from `verify` (`:650`, through `:718`);
    `verifyCounterSignatureAttribute` (`:612-619`, run at `:475`) throws "A
    countersignature attribute MUST NOT be a signed attribute". It decodes
    an Authenticode eContent, which is not an OCTET STRING, as a
    `PKCS7ProcessableObject` (`cms/CMSSignedData.java:257-264`,
    `cms/PKCS7ProcessableObject.java:31-42`); `TimeStampToken` verifies a
    token's signer with the same `SignerInformation.verify`
    (`tsp/TimeStampToken.java:417`, `:459`); and `getCounterSignatures`
    reads a countersignature as an ordinary `SignerInformation`
    (`cms/SignerInformation.java:277-339`, built at `:334`).
  - **OpenSSL rejects only an RDP signer with signed attributes.** Its CMS
    verifier marks contentType, messageDigest and signingTime
    `CMS_ATTR_F_SIGNED` and countersignature `CMS_ATTR_F_UNSIGNED`
    (`crypto/cms/cms_att.c:44-47`); `cms_check_attribute` fails an attribute
    found in the other set (`:224`, `(flags & type) == 0`), and
    `ossl_cms_si_check_attributes` (`:254-273`) checks both sets, run by
    `CMS_SignerInfo_verify` (`crypto/cms/cms_sd.c:1320`). But:
    - it cannot decode an Authenticode SignedData: it reads eContent only as
      an OCTET STRING (`crypto/cms/cms_asn1.c:36-37`), and an Authenticode
      eContent is a SEQUENCE (SpcIndirectDataContent). OpenSSL reads one
      only through its PKCS#7 API, which takes that content as ANY
      (`crypto/pkcs7/pk7_asn1.c:21`) and checks no attribute's placement
      (`PKCS7_signatureVerify` reads messageDigest from the signed set,
      `crypto/pkcs7/pk7_doit.c:1123`, `:1218-1221`), as CMS-018 records of
      the same API;
    - `TS_RESP_verify_signature` verifies an RFC 3161 token's signer with
      that PKCS#7 verifier (`crypto/ts/ts_rsp_verify.c:169`);
    - it never verifies a legacy countersignature (TSA-010);
    - `CMS_verify` skips `CMS_SignerInfo_verify`, and with it the placement
      check, for a SignerInfo without signed attributes
      (`crypto/cms/cms_smime.c:458-461`), the bare RDP signer.
  - **rssig follows Bouncy Castle and RFC 5652 and rejects more than
    OpenSSL** (decided without asking: it only rejects more), so one rule
    holds for every SignerInfo rssig verifies, a timestamp's signer is no
    weaker than the signature it timestamps, and an RDP signer gains nothing
    by omitting its signed attributes. The entry is Observed because the
    references differ.
  - Before this rule a misplaced attribute was ignored and the signature
    verified: rssig reads contentType, messageDigest and signingTime only
    from the signed set, and countersignatures, RFC 3161 tokens and nested
    signatures only from the unsigned set (`engine/src/cms.rs`,
    `verify_signer_inner`, for contentType and messageDigest;
    `engine/src/verify/timestamp.rs` and `engine/src/verify/authenticode.rs`
    for the rest), as Bouncy Castle reads countersignatures
    (`cms/SignerInformation.java:277-298`).
- **Unit tests:** `an_attribute_sits_only_where_rfc_5652_allows_it` in
  `tests/cli/cms_audit.rs`;
  `attribute_placement_fixtures_differ_only_by_the_attribute`,
  `signed_attribute_placement_fixtures_preserve_signature_math` and
  `a_misplaced_attribute_sets_a_signature_aside_before_its_budgeted_work` in
  `engine/src/tests/cms_audit.rs`.
- **Note:** added in PR #302 (CMS-T011), decided without asking as a rule
  beside CMS-009 that only rejects more (AGENTS.md, "Ask the owner first");
  CMS-009's rule, how often an attribute may occur, is unchanged. Found by
  the decision audit ([cms-t012.md](tasks/cms-t012.md), F4). One input it
  accepts that main rejected was asked first: owner, PR #302 (2026-12-16, in
  the Claude conversation, option A), a signature this rule rejects is set
  aside under `any` before the timestamp and chain work that would follow,
  so a verification budget only that work would exhaust no longer fails a
  file another signature passes; for an attribute misplaced in a
  timestamp's signer, the token's own parsing and signature are already
  done, and the TSA's and the signer's chains are skipped. The budget bounds work, not validity, and every
  signature that fails on its own before that work (a bad signature,
  CMS-018) is set aside the same way.

### CMS-020: A nested signature or timestamp among the signed attributes is not read

In every SignerInfo rssig verifies, an SpcNestedSignature
(1.3.6.1.4.1.311.2.4.1), Microsoft RFC 3161 timestamp
(1.3.6.1.4.1.311.3.3.1) or id-aa-timeStampToken
(1.2.840.113549.1.9.16.2.14) attribute among the signed attributes is not
read: it is signed like any other attribute, and its value is taken for
neither a signature nor a token. rssig reads a nested signature and a
timestamp only among the unsigned attributes. So such an attribute, repeated
or not (CMS-009 limits only the unsigned nested-signature attribute to one),
adds no signature and no timestamp and fails nothing of its own:

- a nested signature there is not verified under `--signatures all`, and
  passes nothing under `any`;
- a timestamp there does not date the signature, and is not counted toward
  [TSA-004](tsa.md#tsa-004-a-signer-has-at-most-one-timestamp)'s one
  timestamp;
- an RDP signer with a nested signature there is not refused, as one with it
  among the unsigned attributes is.

A countersignature among the signed attributes is rejected instead (CMS-019).
These are not the unknown attributes of CMS-011: rssig reads all three, in
the other set.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft,
    [Windows Authenticode Portable Executable Signature Format](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    (version 1.0, 21 March 2008, read 2026-12-23): the timestamp "is a PKCS #9
    v1 countersignature located in the software publisher's SignerInfo
    unauthenticatedAttributes". It names none of the three attributes.
  - Microsoft,
    [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)
    (updated 2026-11-20, read 2026-12-23), `remove` option `/u`: "Remove the
    unauthenticated attributes from the signature e.g. dual signatures and
    timestamps." Microsoft documents nothing on either among the signed
    attributes.
  - RFC 3161 ([rfc3161.txt](rfc/rfc3161.txt)) Appendix A: "A sensible place to
    store a time-stamp is in a [CMS] structure as an unsigned attribute."
    RFC 5126 section 6.1.1 (no local copy) says of the same attribute OID,
    "it is an unsigned attribute". Neither says what a verifier does with one
    among the signed attributes.
  - Timestamps: Bouncy Castle reads id-aa-timeStampToken only from the
    unsigned attributes (`tsp/TSPUtil.java:105-114`,
    `getSignatureTimestamps`), and OpenSSL's placement table
    (`crypto/cms/cms_att.c:39-52`) does not list it.
  - Nested signatures: osslsigncode `osslsigncode.c:3386-3411` and jsign
    `SignatureUtils.java:100-105` read them only from the unsigned
    attributes. relic 02c54d58 reads no nested signature.
  - Written argument: a timestamp's imprint is over the signer's signature,
    which is computed over the signed attributes, so a token among them
    cannot timestamp that signature. Only the signer can put an attribute
    there or take it out, and the signature is judged as it would be without
    it, so reading past it passes no file that would fail without it.
    Rejecting it instead would refuse files these sources give no reason to
    refuse.
- **Unit tests:** `an_attribute_read_only_when_unsigned_is_ignored_when_signed`
  in `tests/cli/cms_audit.rs`;
  `signed_set_fixtures_differ_only_by_the_signed_attributes` in
  `engine/src/tests/cms_audit.rs`.
- **Note:** added by CMS-T014, decided without asking: it pins what rssig
  already did and changes neither what it accepts nor CMS-011's rule.
  `parse` is outside this rule.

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

A defect in the SignedData envelope is `malformed_cms` at `cms`, an
Authenticode SignedData with more than one SignerInfo included (CMS-017,
with `details.signer_infos`); a defect in
a SignerInfo field or its attributes (version, the order of one signed attribute's
values, a repeated single-instance attribute, malformed attribute OID) is `invalid_signature` at
`cms`, although the library's standalone `Attributes::parse` reports the
structural attribute defects (value order, empty value SET, malformed OID) as
`MalformedCms`. A disagreement between the signer's digest algorithm and the
rest of the SignedData is a SignerInfo defect, `invalid_signature` at `cms`,
though the other side may be the wrong one: the signer's algorithm missing
from digestAlgorithms (CMS-007), or, in an Authenticode signature, any other
supported algorithm in digestAlgorithms, or an SpcIndirectDataContent
DigestInfo of another supported algorithm (CMS-018); an unsupported one is
ALG-004's `unsupported_algorithm` first.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Current behavior; no reference library distinguishes these codes.
