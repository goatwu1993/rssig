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
| [CMS-003](#cms-003-the-signer-certificate-is-matched-by-issuer-name-and-exact-serial) | The signer certificate is matched by issuer name and exact serial | Decided | acceptance |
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
| [CMS-021](#cms-021-only-an-rdp-signer-may-lack-signed-attributes) | Only an RDP signer may lack signed attributes | Observed | acceptance |
| [CMS-022](#cms-022-a-signingtime-attribute-holds-one-value) | A signingTime attribute holds one value | Observed | acceptance |
| [CMS-023](#cms-023-an-ess-or-cmsalgorithmprotect-attribute-is-signed-occurs-once-and-names-the-signers-algorithms) | An ESS or cmsAlgorithmProtect attribute is signed, occurs once and names the signer's algorithms | Decided | acceptance |
| [CMS-024](#cms-024-an-authenticode-signature-signs-an-spcindirectdatacontent) | An Authenticode signature signs an SpcIndirectDataContent | Observed | acceptance |
| [CMS-025](#cms-025-an-authenticode-signer-needs-no-spcspopusinfo-and-may-hold-several-unsigned-attributes) | An Authenticode signer needs no SpcSpOpusInfo and may hold several unsigned attributes | Observed | acceptance |
| [CMS-026](#cms-026-a-countersignatures-contenttype-failure-names-what-it-failed) | A countersignature's contentType failure names what it failed | Observed | diagnostics |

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
- **Decided by:** references agree, PR #37 (CMS-T001)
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
- **Decided by:** written choice, PR #37 (CMS-T001), stricter than both references
- **Pins:** acceptance
- **Sources:**
  - RFC 5758 section 3.2: the ECDSA with SHA-2 identifiers MUST omit the
    parameters field; RFC 5753 for ECDSA in CMS.
  - RFC 5754 section 3.2, of RSA with SHA-2: "the parameters MUST be NULL.
    Implementations MUST accept the parameters being absent". **Departure:** RFC
    3370 section 3.2 has only NULL for rsaEncryption and sha1WithRSAEncryption;
    rssig takes absent there too, as both references do.
  - OpenSSL accepts more: its CMS verifier refuses an identifier of another key
    type with an RSA key alone (`crypto/cms/cms_rsa.c:253-277`,
    `crypto/cms/cms_sd.c:238-275`) and reads neither its digest nor these
    parameters; its PKCS#7 verifier never reads it
    (`crypto/pkcs7/pk7_doit.c:1056-1165`).
  - Bouncy Castle verifies with the algorithm it names, so another key type
    fails, but compares no digest and reads only RSASSA-PSS parameters
    (`cms/SignerInformationVerifier.java:37-44`,
    `operator/jcajce/OperatorHelper.java:442-492`).
  - Written argument: an identifier that contradicts the key or digest leaves
    unclear what was signed.
  - [cms-security.md](cms-security.md), row "Signature parameters".

### CMS-003: The signer certificate is matched by issuer name and exact serial

The signer is identified by IssuerAndSerialNumber (SignerInfo version 1),
compared with the embedded candidates: the serial by its bytes, the issuer as a
name, by the comparison of PATH-037 and CRL-041. Letter case, spacing, text type
and the order inside an RDN do not count; a non-ASCII letter's case and the order
of the RDNs do. An issuer with a value of a type OpenSSL refuses in a name, such
as VisibleString, or calls unknown (`B_ASN1_UNKNOWN`), matches only the bytes of the certificate's issuer with each
RDN in DER order; one over 1 MiB, as OpenSSL reads none
(`crypto/x509/x_name.c:24`), matches nothing. A SignerInfo whose issuer or serial matches no embedded certificate, or a
SignedData without the signer certificate, is `invalid_signature` at `cms`.
A subjectKeyIdentifier identity is inspectable but not supported for
verification. The same rule applies to RFC 3161 tokens, PKCS#9
countersignatures and RDP signatures.

- **Status:** Decided
- **Decided by:** owner, PR #375 ("Match like OpenSSL (Recommended)", 2026-12-23,
  offered as "Accepts more: other letter case, spacing, text type, or order inside
  a multi-value part"); the rest written choice, PR #37 (CMS-T001) and PR #38
  (CMS-T002)
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 section 5.3: `sid` identifies the signer's certificate.
  - [cms-security.md](cms-security.md), row "SignerInfo version and
    identity" and "Signer certificate selection".
  - No match: OpenSSL `crypto/cms/cms_smime.c:408-413` (`CMS_verify`,
    `CMS_R_SIGNER_CERTIFICATE_NOT_FOUND`) fails too; Bouncy Castle
    `cms/SignerInformation.java:85-97` leaves the lookup to the caller.
  - Both compare the issuer as a name: OpenSSL `crypto/cms/cms_lib.c:711-718`
    with `crypto/x509/x509_cmp.c:293-323` (`X509_NAME_cmp`), Bouncy Castle
    `cert/selector/X509CertificateHolderSelector.java:119-125` with
    `asn1/x500/X500Name.java:265-293`.
  - **Departure:** Bouncy Castle also matches a VisibleString, and RDNs in
    another order. OpenSSL reads no name with a value outside `B_ASN1_PRINTABLE`
    (`include/openssl/asn1.h.in:498`, `crypto/asn1/tasn_dec.c:275`), where rssig
    still matches those bytes.
- **Unit tests:** `a_signers_issuer_openssl_does_not_read_matches_its_octets_alone`
  and `a_signers_issuer_is_read_within_its_bound_and_a_certificates_once` in
  `engine/src/tests/signer_selection.rs`.

### CMS-004: Distinct certificates matching the signer identifier are rejected

When more than one distinct embedded certificate matches the signer's issuer
and serial (CMS-003), two whose issuers differ only in spelling included,
verification fails with `ambiguous_signer_certificate` at `cms`
before the signature or any path is checked, in either order and even when
the candidates share the public key or one of them is trusted. Byte-identical
duplicates are one candidate, and certificate order never changes the result
or the selected signer. So are certificates that decode alike but are written
differently (one with an explicit `critical FALSE`): the one reported is the
smaller encoding, whichever comes first (PATH-031), and it is the copy the
path builder verifies, so a signer whose issuer signed only the larger copy
fails (PATH-032, PATH-T047). (Embedded duplicates do not supply trust: PATH-001.)

- **Status:** Decided
- **Decided by:** written choice, PR #38 (CMS-T002); owner, PR #375 (2026-12-23:
  "two certificates with one serial and issuers differing only in spelling fail as
  ambiguous")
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
computed digest of the encapsulated content; another value is
`content_digest_mismatch` at `cms`, while no attribute, a repeated one
(CMS-009) or a second value in it is `invalid_signature` there, or
`invalid_timestamp` at `timestamp` in a timestamp's signer. A
countersignature's digest of the parent signature is TSA-001's.

- **Status:** Decided
- **Decided by:** references agree, PR #37 (CMS-T001)
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 sections 5.4 and 11.2.
  - [cms-security.md](cms-security.md), row "Content binding".
  - References agree: OpenSSL `crypto/cms/cms_sd.c:1426-1474`
    (`CMS_SignerInfo_verify_content`) and Bouncy Castle
    `cms/SignerInformation.java:555-576` (`CMSSignerDigestMismatchException`).
- **Unit tests:**
  `signed_attributes_without_content_type_or_message_digest_are_refused` and
  `a_second_message_digest_value_is_an_invalid_signature` in
  `engine/src/tests/cms_audit.rs`.

### CMS-006: The signed contentType must match the encapsulated content

Signed attributes must hold a contentType equal to the encapsulated content
type, or the result is `invalid_signature` at `cms` (`invalid_timestamp` at
`timestamp` in an RFC 3161 token's signer). A PKCS#9 countersignature must omit
it (`invalid_timestamp` at `timestamp`), except that with the option
`--allow-countersignature-content-type` a legacy Authenticode countersignature,
not an RDP signature's, may carry it with the value id-data
(1.2.840.113549.1.7.1) only; any other value, or one that is not an OBJECT
IDENTIFIER, still fails (reasons: CMS-026). One without the attribute verifies
with or without the option. A second value or attribute is CMS-009's, and
POLICY-006 says how a result reports the option.

- **Status:** Decided
- **Decided by:** written argument, PR #37 (CMS-T001); owner, PR #190
  (2026-12-09, in the Claude conversation, CMS-T006): strict by default,
  unchanged; id-data allowed in a legacy Authenticode countersignature by an
  opt-in option, any other value still failing. The owner first answered "1 A",
  id-data allowed by default, and the same day revised it to the option.
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 section 5.3: signed attributes "MUST contain, at a minimum," a
    content-type; section 11.1: it "MUST match the encapContentInfo
    eContentType value"; section 11.4: a countersignature's signedAttributes
    "MUST NOT contain a content-type attribute".
  - Bouncy Castle followed: `cms/SignerInformation.java:516-545` rejects all three.
  - **The option departs from them.** Microsoft,
    [Windows Authenticode Portable Executable Signature Format](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    (version 1.0, March 21, 2008), "Authenticode Timestamp": "ContentType
    (1.2.840.113549.1.9.3) is set to PKCS #7 Data (1.2.840.113549.1.7.1)." So
    only that value is allowed, and only for Authenticode. It does not change
    what the countersignature binds, the parent signature's digest (TSA-001).
    The default, and taking one without the attribute, follow the RFC and
    depart from this text.
    The separation the option gives up is in
    [cms-security.md](cms-security.md), row "Content binding".
  - OpenSSL never verifies a PKCS#9 countersignature, and requires contentType
    among signed attributes without comparing it
    (`crypto/cms/cms_att.c:213-232`).
- **Unit tests:**
  `signed_attributes_without_content_type_or_message_digest_are_refused` in
  `engine/src/tests/cms_audit.rs`.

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

This accepts what the RFC forbids, since DER orders the list too: real
timestamps DigiCert's responder signed in 2018 need it (the files and both
references' results are in `docs/tasks/cms-t017.md` at commit `019386d`).

- **Status:** Decided
- **Decided by:** owner, PR #375 (2026-12-23, in the Claude conversation,
  CMS-T017: "Accept, like OpenSSL (Recommended)"), for the order of the list;
  written choice, PR #37 (CMS-T001), for the order of one attribute's values,
  stricter than both references for values put out of order after signing
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 section 5.3: "SignedAttributes MUST be DER encoded, even if the
    rest of the structure is BER encoded"; X.690 section 11.6 orders a SET OF.
  - The list: OpenSSL verifies it in the order received
    (`crypto/cms/cms_asn1.c:405-412`; for a token
    `crypto/pkcs7/pk7_asn1.c:250-257`). Bouncy Castle sorts it first
    (`cms/SignerInformation.java:346-351`), so it refuses a list signed out of
    order and accepts one put out of order after signing.
  - One attribute's values: both sort them again
    (`crypto/x509/x_attrib.c:33`, `asn1/ASN1Set.java:368-385`), so both accept
    values put out of order after they were signed sorted. rssig refuses
    those: the RFC requires DER, and the signature is not over the bytes the
    file holds.
- **Unit tests:** `values_put_out_of_order_after_signing_are_refused` in
  `engine/src/tests/cms_audit.rs`.

### CMS-009: Single-instance attributes occur at most once in a SignerInfo

The signed contentType, messageDigest and signingTime attributes and the
unsigned nested-signature attribute (SpcNestedSignature) occur at most once in
a SignerInfo. A repeat, and an attribute with an empty value SET, are
`invalid_signature` at `cms`; in a timestamp's signer (a legacy
countersignature or an RFC 3161 token's) either, or a second value, is
`invalid_timestamp` at `timestamp`. A repeat of any other OID, signed or
unsigned, passes this rule; another may still reject it (TSA-004 a second
timestamp, CMS-019 a misplaced attribute, CMS-023 four more attributes).

- **Status:** Decided
- **Decided by:** owner, PR #72 (moved from TSA-004) and PR #73 (CMS-T003,
  narrowed to those RFC 5652 limits); first a written choice in
  PR #37 (CMS-T001) and PR #42 (TSA-T001); owner, PR #143 (2026-12-01, in the
  Claude conversation, CMS-T005, option A), for `--signatures any`: a repeated
  nested-signature attribute fails the file under both policies; owner, PR #435
  (CMS-T022, 2026-12-25: an empty value SET in a timestamp's signer is the
  timestamp's failure, as rssig already did)
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 sections 11.1 to 11.3: each of the three "MUST have a single
    attribute value", and the SignedAttributes "MUST NOT include multiple
    instances" of it. References agree: OpenSSL `crypto/cms/cms_att.c:44-46`,
    checked at `:213-232`, and Bouncy Castle
    `cms/SignerInformation.java:678-715`.
  - Any other OID: RFC 5652 section 5.3 sets no uniqueness rule, and section 11.4
    allows "multiple instances of the countersignature attribute", as RFC 5126
    section 6.1.1 does of a timestamp; TSA-004 rejects more. CMS-023 has
    four of those another RFC limits; the rest stay unknown (CMS-011).
  - An empty value SET: a written choice where the RFC sets no minimum, since
    an attribute without a value states nothing.
  - The nested-signature attribute: a written choice. No RFC covers it, and the
    Windows-format references disagree: osslsigncode
    `osslsigncode.c:3387-3411` reads every instance, jsign
    `SignatureUtils.java:100-105` the first. rssig acts on it, so a repeat
    would leave unclear which signatures exist; several values in one
    attribute are the supported form.
- **Unit tests:**
  `a_list_out_of_order_hides_no_repeated_or_misplaced_attribute` and
  `cms_attribute_and_integer_boundaries` in `engine/src/tests/cms_audit.rs`.

### CMS-010: SignedData and SignerInfo must be well-formed with supported versions

SignedData and SignerInfo must use bounded, definite, minimal DER lengths,
consume their input completely, use the supported tags and canonical INTEGER
encodings, and carry a supported version:

- an Authenticode SignedData, primary or nested, in CMS-017's formats: 1;
- an RFC 3161 token's: 1, or the 3, 4 or 5 RFC 5652 derives from its content,
  CertificateChoices and revocation choices;
- a detached RDP SignedData, and every SignerInfo: 1.

An RDP SignedData holds one to 64 SignerInfos, an Authenticode one (CMS-017)
and a token's exactly one. Anything else fails closed: `malformed_cms` at `cms`
for the envelope, `invalid_signature` at `cms` for a SignerInfo field
(CMS-015), and `invalid_timestamp` at `timestamp` for either in a timestamp. An
Authenticode version is checked before digest algorithms and CMS-017's signer
count. A primary of another version fails the file under `--signatures all` and
`any`, with no `signatures` in the result (POLICY-001); `any` sets a nested
one aside (POLICY-013).

- **Status:** Decided
- **Decided by:** written choice, PR #37 (CMS-T001); owner, PR #280 (CMS-T008,
  2026-12-15: the 64 cap stays the parser's bound, and an Authenticode
  SignedData holds one SignerInfo, CMS-017); owner, PR #292 (CMS-T010,
  2026-12-15: version 1 in every Authenticode format, primary and nested;
  `malformed_cms` at `cms`, before CMS-017's count, with no `details`; a nested
  one set aside under `any`; RFC 3161 tokens and RDP unchanged); Microsoft
  documents (PE); owner, PR #435 (CMS-T022, 2026-12-25: a token holds one
  SignerInfo, and a countersignature's field fails as the timestamp does, as
  rssig already did)
- **Pins:** acceptance
- **Sources:**
  - Microsoft,
    [Windows Authenticode Portable Executable Signature Format](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    (version 1.0, March 21, 2008), "SignedData" and "SignerInfo": "This field
    must be set to 1."
  - **Departure:** Microsoft says so for PE only. rssig applies it to all, as
    CMS-017 does; osslsigncode `helpers.c:176`, jsign
    `AuthenticodeSignedData.java:53` and relic `lib/pkcs7/builder.go:132`
    write 1. jsign says a 3 "is not recognized" (`:31-35`).
  - RFC 5652 sections 5.1 and 5.3, RFC 2315 and X.690 section 10. OpenSSL
    rejects an empty signer set (`crypto/cms/cms_smime.c:391-394`), and both
    a token's second signer (`crypto/ts/ts_rsp_verify.c:134-137`,
    `tsp/TimeStampToken.java:99-106`); neither checks a version
    (`crypto/cms/cms_sd.c:64-111`, `asn1/cms/SignedData.java:256`).
- **Unit tests:**
  `a_detached_rdp_signed_data_has_version_1` and
  `a_timestamp_token_takes_only_1_or_the_version_rfc_5652_derives` in
  `engine/src/tests/signed_data_version.rs`;
  `cms_attribute_and_integer_boundaries` and
  `a_token_holds_one_signer_and_an_rdp_file_at_least_one` in
  `engine/src/tests/cms_audit.rs`.

### CMS-011: Unknown attributes stay opaque, and their OIDs must be minimally encoded

An unknown attribute's value is kept as opaque DER and does not affect
verification, whatever the length of its OID. Its OID must still be a valid,
minimally encoded OBJECT IDENTIFIER: a subidentifier starting with 0x80 is
`invalid_signature` at `cms`, signed or unsigned. The four attributes of CMS-023
are not unknown ones, and [TSA-011](tsa.md#tsa-011-an-rfc-3161-tokens-signer-signs-a-signing-certificate-that-names-it-first) reads two of
them in an RFC 3161 token's signer.

- **Status:** Decided
- **Decided by:** written choice, PR #24 (LIB-T002) and PR #37 (CMS-T001);
  owner, PR #375 (2026-12-23, CMS-T013: CMS-023's attributes are judged)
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
- **Decided by:** references agree, PR #37 (CMS-T001), that such a choice
  supplies no signer; OpenSSL followed on an unknown tag; written choice, the
  same PR, on a malformed choice
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 section 10.2.2 (CertificateChoices). The OIDs inside an opaque
    choice are read as DER OIDs by CMS-016.
  - Both references look for the signer among the X.509 certificates alone:
    OpenSSL `crypto/cms/cms_sd.c:921-931` (`CMS_set1_signers_certs`), Bouncy
    Castle `cms/CMSSignedHelper.java:295-315` (`getCertificates`).
  - Another choice beside the signer's certificate: OpenSSL's CMS decoder and
    Bouncy Castle take it. **Departure:** OpenSSL reads Authenticode signatures
    and tokens with its PKCS#7 API (CMS-019), which decodes X.509 certificates
    alone (`crypto/pkcs7/pk7_asn1.c:134`), so rssig accepts more there; the
    RFC allows the choice, and it supplies nothing.
  - An unknown tag: OpenSSL cannot decode the SignedData
    (`crypto/cms/cms_asn1.c:28-29`); Bouncy Castle passes over it.
  - A malformed choice: a written choice, stricter than both. OpenSSL reads the
    fields of `[3]` alone, its otherCert optional (`:23-29`); Bouncy Castle
    reads none.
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
  - Microsoft documents that a file holds nested signatures, not the attribute
    or its OID (1.3.6.1.4.1.311.2.4.1), which the Windows-format references
    below give:
    [SignerSignEx2](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signersignex2)
    (updated 2021-01-07) signs "allowing multiple nested signatures", its flag
    `SIG_APPEND` "The signature will be nested";
    [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)
    (updated 2026-11-20), `/as`: "Appends this signature." That the 2008
    Authenticode specification has no place for one is CMS-025's.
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

The OIDs of the SignedData envelope (a digestAlgorithms entry's, a TSTInfo's
messageImprint hashAlgorithm, a SignerInfo's digest and signature algorithms,
the encapsulated content type and an opaque CertificateChoice's
`signatureAlgorithm` or `otherCertFormat`) must be DER OIDs: the content octets
are not empty, the last ends an arc and no arc starts with a padding 0x80
octet. They are read as written, whatever their length, with arcs of up to 128
bits. An attribute's OID is CMS-011's.

One that is not a DER OID, or that has a wider arc (a valid OID no report could
write exactly), is `malformed_cms` at `cms`, or `invalid_timestamp` at
`timestamp` in a token. A valid one is judged on what it names: an
unsupported digest algorithm is `unsupported_algorithm` (ALG-004), and, in an
Authenticode signature, a content type other than SpcIndirectDataContent is
`malformed_cms` (CMS-024). One inside an opaque choice names nothing rssig uses and does
not fail the file (CMS-012).

Verification reads a SignerInfo's digest and signature algorithm by their
octets, so any such OID there is `unsupported_algorithm`, where `parse` fails
the file as `malformed_cms`.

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
  - X.690 section 8.19.2; RFC 5652 sections 5.1 and 10.2.2 say where the OIDs
    sit.
  - OpenSSL `crypto/asn1/a_object.c:246-292` and Bouncy Castle
    `asn1/ASN1RelativeOID.java:364-383` hold every OID they read to the same
    encoding, OpenSSL with no limit on length. rssig rejects more: an arc
    past 128 bits, and a padded `signatureAlgorithm` OID in a choice of tag
    `[0]` to `[2]`, which OpenSSL keeps opaque
    (`crypto/cms/cms_asn1.c:28-29`).
- **Unit tests:** `envelope_oids_are_read_as_der_oids` and
  `opaque_choice_oids_are_read_as_der_oids` in `engine/tests/parse_nested.rs`;
  `the_first_subidentifier_as_a_whole_must_fit_128_bits` in `engine/src/oid.rs`.

### CMS-017: An Authenticode SignedData holds one SignerInfo

In every Authenticode format (PE, MSI and MSP, CAB, PowerShell scripts and
signed XML, WSH, NAVX and MSIX/AppX packages and bundles), a SignedData holds
exactly one SignerInfo, a primary signature's and a nested one's
(SpcNestedSignature) alike. One with two to 64 is `malformed_cms` at `cms` with
`details.signer_infos`, the number it holds, found once the envelope parses
with version 1 and before any SignerInfo is checked; none, or 65 or more, is
CMS-010's. A primary with more than one fails the file under `--signatures all`
and `any`, with no `signatures` in the result (POLICY-001). A nested one fails the file under
`all`, and `any` sets it aside (POLICY-013). An RDP signature is not
Authenticode and may hold several (CMS-010).

- **Status:** Decided
- **Decided by:** owner, PR #280 (CMS-T008, 2026-12-15: every Authenticode
  format, `malformed_cms` at `cms`, nested signatures included and set aside
  under `any`, the 64 cap kept); Microsoft documents (PE)
- **Pins:** acceptance
- **Sources:**
  - Microsoft,
    [Windows Authenticode Portable Executable Signature Format](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    (version 1.0, March 21, 2008), "SignedData": "Because Authenticode supports
    only one signer, only one SignerInfo structure is in signerInfos."
  - **Departure:** of these formats Microsoft says so for PE only. rssig
    applies it to each, as each embeds the same SignedData. The references
    disagree: osslsigncode `osslsigncode.c:3242-3246` rejects a second signer,
    jsign `verify/SignatureVerifier.java:95` ignores it, and relic
    `lib/pkcs7/verify.go:73-90` checks both.
  - Microsoft says the same of VBA projects
    ([SignedData Constraints](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-oshared/70846261-7bc1-4c30-94fe-29ebf7f697ff),
    updated 2025-11-13) and NuGet packages
    ([NU3009](https://learn.microsoft.com/en-us/nuget/reference/errors-and-warnings/nu3009),
    updated 2021-01-25).
  - Tiebreakers: NuGet.Client 7a84dac7 (`PrimarySignature.cs:57-60`), LIEF
    d04f3068 (`Signature.cpp:255-269`), signify 60fa494a
    (`signed_data.py:80-86`) and saferwall/pe 0e24b5cd (`security.go:383-386`)
    reject a second signer. Microsoft's MSIX SDK 25a65f5c
    (`SignatureValidator.cpp:496`, OpenSSL build) and Wine 7a89cb87
    (`dlls/wintrust/softpub.c:918-933`) verify each.

### CMS-018: An Authenticode signature names one digest algorithm, its signer's

In every Authenticode format (CMS-017), a SignedData's digestAlgorithms holds
exactly one AlgorithmIdentifier, the digest algorithm of its one SignerInfo,
and the DigestInfo of its SpcIndirectDataContent, which digests the file, names
that algorithm too. Another supported algorithm in either place, or the
signer's listed twice, is `invalid_signature` at `cms`, as in CMS-007; an
unsupported one, or a SHA-1 content digest in MSIX/AppX, is ALG-004's first,
and one elsewhere without `--allow-sha1` ALG-001's. Absent and NULL
parameters name the same algorithm (RFC 5754 section 2).

The check runs once the signer's signature has verified, before its timestamp
and certificate path. A primary or nested signature that breaks the rule fails
on its own, so under `--signatures any` another may pass the file (POLICY-001).
RFC 3161 tokens and RDP signatures keep CMS-007 alone.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft,
    [Windows Authenticode Portable Executable Signature Format](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    (version 1.0, March 21, 2008), "SignedData": "digestAlgorithms must contain
    only one digestAlgorithmIdentifier structure and the structure must match
    the value set in the SignerInfo structure's digestAlgorithm field";
    "DigestInfo": "The value must match the digestAlgorithm value specified in
    SignerInfo".
  - **Departure:** Microsoft says so for PE, and for MSIX/AppX only that the
    signing hash must be the package's
    ([Sign an app package using SignTool](https://learn.microsoft.com/en-us/windows/msix/package/sign-app-package-using-signtool),
    updated 2026-04-20). rssig applies it to all, as CMS-017 does.
  - The references reject less: OpenSSL and Bouncy Castle accept a longer set
    (CMS-007), and osslsigncode (`helpers.c:353-372`), jsign
    (`verify/FileIntegrityRule.java:49`) and relic
    (`lib/authenticode/peverify.go:166`) take the file digest's algorithm
    from the DigestInfo alone.

### CMS-019: An attribute sits only in the set RFC 5652 allows it

In every SignerInfo rssig verifies, a contentType, messageDigest or
signingTime attribute among the unsigned attributes, or a countersignature
among the signed ones, is rejected, however well-formed: `invalid_signature`
at `cms` in a primary, nested or RDP signer, with or without signed
attributes, and `invalid_timestamp` at `timestamp` in a timestamp's signer (an
RFC 3161 token's or a legacy countersignature).

Only the signature that carries it fails, so under `--signatures any` another
may pass the file (POLICY-001). It is set aside before the certificate-path
work that would follow, and one in the publisher's SignerInfo before its
timestamp takes one of the 64 reports (LIMIT-003), which can leave room for
another signature (owner, PR #302, 2026-12-16, option A). Other
attributes are CMS-011's, CMS-020's and CMS-023's.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 sections 11.1 to 11.3: each of the three "MUST NOT be an unsigned
    attribute"; section 11.4: a countersignature "MUST NOT be a signed
    attribute".
  - Bouncy Castle followed: it rejects both in every SignerInfo
    (`cms/SignerInformation.java:612-619`, `:678-685`).
  - OpenSSL's CMS verifier rejects both (`crypto/cms/cms_att.c:224`), but of
    these signers only an RDP one with signed attributes reaches that check. It
    reads Authenticode signatures and RFC 3161 tokens
    (`crypto/ts/ts_rsp_verify.c:169`) with its PKCS#7 API, which checks no
    placement (`crypto/pkcs7/pk7_doit.c:1056-1222`), never verifies a legacy
    countersignature, and skips a signer without signed attributes
    (`crypto/cms/cms_smime.c:458-461`). So rssig rejects more than OpenSSL, and
    the entry is Observed.
- **Unit tests:**
  `a_misplaced_attribute_sets_a_signature_aside_before_the_work_that_follows` in
  `engine/src/tests/cms_audit.rs`.

### CMS-020: A nested signature or timestamp among the signed attributes is not read

In every SignerInfo rssig verifies, an SpcNestedSignature
(1.3.6.1.4.1.311.2.4.1), Microsoft RFC 3161 timestamp
(1.3.6.1.4.1.311.3.3.1) or id-aa-timeStampToken
(1.2.840.113549.1.9.16.2.14) attribute among the signed attributes, repeated or
not, is signed like any other attribute and read as neither a signature nor a
timestamp. rssig reads them only among the unsigned attributes. So a nested
signature there is not verified under `--signatures all`, passes nothing under
`any` and does not get an RDP file refused, and a timestamp there dates nothing
and is not counted toward
[TSA-004](tsa.md#tsa-004-a-signer-has-at-most-one-timestamp)'s one timestamp. A
countersignature there is rejected (CMS-019). `parse` is outside this rule.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft,
    [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)
    (updated 2026-11-20), `remove` option `/u`: "Remove the unauthenticated
    attributes from the signature e.g. dual signatures and timestamps." It
    documents nothing on either among the signed attributes; its Authenticode
    specification (CMS-010) puts the timestamp in "unauthenticatedAttributes".
  - RFC 3161 Appendix A stores a time-stamp "as an unsigned attribute"; RFC 5126
    section 6.1.1: "it is an unsigned attribute". Neither speaks of one among
    the signed attributes.
  - Bouncy Castle `tsp/TSPUtil.java:105-114` reads id-aa-timeStampToken, and
    osslsigncode `osslsigncode.c:3386-3411` and jsign
    `SignatureUtils.java:100-105` a nested signature, only from the unsigned
    attributes.
  - Written argument: a token's imprint is over the signature, which covers the
    signed attributes, so a token among them cannot timestamp it. Only the
    signer can put an attribute there, and the signature is judged as it would
    be without it, so this passes no file that would fail without it.

### CMS-021: Only an RDP signer may lack signed attributes

A SignerInfo without signed attributes is refused before its certificate is
looked for and before CMS-005 asks for a messageDigest, whether or not its
signature over the content would verify. An Authenticode signer's, nested or
not, is `invalid_signature` at `cms`; that of an RFC 3161 token or a
countersignature, on an RDP file too, is `invalid_timestamp` at `timestamp`.
A signer of an RDP file may have none and then signs the content directly
([RDP-006](rdp-decisions.md#rdp-006-the-cms-is-detached-id-data-with-signed-attributes-or-without)).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 section 5.3: signedAttrs "is optional, but it MUST be present if
    the content type of the EncapsulatedContentInfo value being signed is not
    id-data". Authenticode's content is an SpcIndirectDataContent and a token's
    a TSTInfo; RDP's is id-data.
  - Microsoft,
    [Windows Authenticode Portable Executable Signature Format](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    (version 1.0, 21 March 2008, read 2026-12-24), of a SignerInfo's
    authenticatedAttributes: "The following attributes are always present",
    contentType and messageDigest among them. It lists the same two and the
    signing time for the timestamp's SignerInfo.
  - Authenticode: rssig rejects more than both references. OpenSSL
    (`PKCS7_signatureVerify`, `crypto/pkcs7/pk7_doit.c:1114-1115`) and Bouncy
    Castle (`cms/SignerInformation.java:399-413`) verify such a signer over the
    content.
  - Tokens: both references reject. A signer without a signed signing-certificate
    attribute fails in OpenSSL (`crypto/ts/ts_rsp_verify.c:268`,
    `crypto/ess/ess_lib.c:339-342`), and one with no signed attributes in Bouncy
    Castle (`tsp/TimeStampToken.java:123-128`).
  - Written argument: for a countersignature, whose content has no type, the RFC
    requires none, but a time needs a signed signingTime (TSA-010).
- **Unit tests:** `only_an_rdp_signer_may_lack_signed_attributes` in
  `engine/src/tests/rdp_fixtures.rs`;
  `direct_signatures_do_not_relax_authenticode_or_countersignature_policy` in
  `engine/src/rdp.rs`.

### CMS-022: A signingTime attribute holds one value

The signed signingTime attribute of a primary, nested or RDP signer holds
exactly one value. A second is `invalid_signature` at `cms`; in a timestamp's
signer it is
[CMS-009](#cms-009-single-instance-attributes-occur-at-most-once-in-a-signerinfo)'s.
The value itself is not read (TSA-005). The count is judged after the signer's
own checks and signature, whose errors stay, and before every later check of the
file: CMS-018, an AppX Publisher (APPX-003), timestamps, paths and nested
signatures.

Only the signature that carries it fails, so under `--signatures any` another
may pass an Authenticode file (POLICY-001). It is set aside before the timestamp
and certificate-path work that would follow (owner, PR #458, 2026-12-25, "Drop
it at once"), whether the value is the publisher's or its token's. The
publisher's spares its timestamp's report too (LIMIT-003); a token's has taken
its own by then.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 section 11.3: a signingTime attribute "MUST have a single attribute
    value, even though the syntax is defined as a SET OF AttributeValue".
  - Bouncy Castle followed: it rejects a second value in every SignerInfo it
    verifies (`cms/SignerInformation.java:650`, `:678-705`).
  - OpenSSL's CMS verifier rejects it (`crypto/cms/cms_att.c:46`, `:229-230`), but of
    these signers only an RDP one reaches that check: OpenSSL reads Authenticode
    with its PKCS#7 API, which counts no values (CMS-019's Sources). So rssig
    rejects more than OpenSSL, and the entry is Observed.
  - A file passes on any valid signature in osslsigncode too
    (`osslsigncode.c:3343-3344`) and in jsign (`VerificationResult.java:39-51`),
    whatever a refused one cost.
- **Unit tests:**
  `a_second_signing_time_sets_a_signature_aside_before_its_paths` and
  `a_second_signing_time_is_judged_after_the_signers_own_checks` in
  `engine/src/tests/cms_audit.rs`.

### CMS-023: An ESS or cmsAlgorithmProtect attribute is signed, occurs once and names the signer's algorithms

In every SignerInfo rssig verifies, a signingCertificate, signingCertificateV2,
receiptRequest or cmsAlgorithmProtect attribute sits among the signed
attributes, once, with one value. A cmsAlgorithmProtect names the SignerInfo's
digest and signature algorithms by the same OIDs and parameters; NULL parameters
are the same as none. Anything else is `invalid_signature` at `cms`; in a
timestamp's signer, `invalid_timestamp` at `timestamp`.

It is judged after the signature's timestamp and both certificate paths, so it
spares no work that a limit counts and an earlier failure stays the error, but
before a CRL source is asked (CRL-011); the signer comes before its timestamp's. Which
certificate a signingCertificate names is checked in an RFC 3161 token's signer
alone ([TSA-011](tsa.md#tsa-011-an-rfc-3161-tokens-signer-signs-a-signing-certificate-that-names-it-first)). A file refused only for
size (LIMIT-007), or because an earlier one closed a CRL source they share (CRL-039),
can pass where this rule refuses a signature or file.

- **Status:** Decided
- **Decided by:** owner, PR #375 (2026-12-23, CMS-T013: "Also repeats and
  algorithms") and PR #482 (2026-12-25, in the Claude conversation, "Allow for
  CMS-023"; for a later file, by size and by CRL source, "Allow, CMS-023 only")
- **Pins:** acceptance
- **Sources:**
  - RFC 2634 sections 1.3.4 and 5.4, RFC 5035 sections 3 and 5 and RFC 6211
    section 2: signed, one instance, one value. RFC 6211 section 3.1: where an
    algorithm is not the same "(modulo encoding), then signature validation MUST
    fail"; section 3 leaves NULL against absent parameters to the implementer.
  - OpenSSL holds the first three to it (`crypto/cms/cms_att.c:49-51`, checked at
    `:213-232`), in the signers CMS-019 names, and does not read
    cmsAlgorithmProtect.
  - Bouncy Castle holds cmsAlgorithmProtect to it
    (`cms/SignerInformation.java:585-605`), takes NULL as absent
    (`cms/CMSUtils.java:200-220`) and does not limit the first three. So rssig
    rejects more than either.
- **Unit tests:** `each_guarded_attribute_is_signed_once_with_one_value`,
  `an_algorithm_protection_names_the_signers_algorithms`,
  `a_guarded_attribute_spares_none_of_a_signatures_work`,
  `a_guarded_attribute_hides_no_other_error` and
  `a_guarded_attribute_leaves_the_crl_source_open_for_a_later_file` in
  `engine/src/tests/cms_audit.rs`.

### CMS-024: An Authenticode signature signs an SpcIndirectDataContent

In every Authenticode format (CMS-017), the encapsulated content type of a
primary or nested SignedData is SpcIndirectDataContent
(1.3.6.1.4.1.311.2.1.4). Any other, id-data included, is `malformed_cms` at
`cms`, however well signed: Microsoft defines no other content for a
signature embedded in its file. An RDP
file's is id-data (RDP-006), and a timestamp token's a TSTInfo.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft,
    [Windows Authenticode Portable Executable Signature Format](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    (version 1.0, March 21, 2008), "ContentInfo": "contentType must be set to
    SPC_INDIRECT_DATA_OBJID (1.3.6.1.4.1.311.2.1.4)."
  - **Departure:** Microsoft says so for PE only. rssig applies it to all, as
    CMS-017 does.
  - osslsigncode (`helpers.c:389-392`) and relic
    (`lib/authenticode/peverify.go:151`, and the same check for each other
    format it verifies) refuse another type too. jsign also takes id-data, whose
    content it reads as the file's digest (`SignatureUtils.java:217-230`); no
    Microsoft document gives a file that form.
- **Unit tests:** `only_an_indirect_data_content_is_an_authenticode_signature`
  in `engine/src/tests/cms_audit.rs`.

### CMS-025: An Authenticode signer needs no SpcSpOpusInfo and may hold several unsigned attributes

A primary or nested signature verifies without a signed SpcSpOpusInfo attribute
(1.3.6.1.4.1.311.2.1.12), and one that is there is an unknown attribute
(CMS-011). Its SignerInfo may hold more unsigned attributes than a timestamp:
a nested signature (CMS-013), a timestamp of either kind (TSA-004 allows one)
and unknown ones.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - **Departure** from Microsoft,
    [Windows Authenticode Portable Executable Signature Format](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    (version 1.0, March 21, 2008), "SignerInfo". Of SPC_SP_OPUS_INFO_OBJID: "The
    follow signed attribute is always present in an Authenticode signature". Of
    unauthenticatedAttributes: "this set contains only one Attribute object,
    which contains an Authenticode timestamp."
  - SpcSpOpusInfo: it holds a program name and a link, which bind nothing and
    which rssig does not report. osslsigncode (`osslsigncode.c:2755`) and jsign
    (`SignatureUtils.java:238-242`) read it only to print it, and relic takes a
    signature without one (`lib/authenticode/peverify.go:186-195`).
  - Unsigned attributes: Microsoft's own tools write others since. SignTool's
    `/u` removes "the unauthenticated attributes from the signature e.g. dual
    signatures and timestamps" (CMS-020), and `/as` appends a signature
    (CMS-013). Each that rssig acts on is verified by its own rule.
- **Unit tests:**
  `an_authenticode_signer_needs_no_opus_info_and_may_hold_several_unsigned_attributes`
  in `engine/src/tests/cms_audit.rs`.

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
- **Unit tests:** `cms_structure_and_binding` and `cms_attribute_multiplicity`
  in `tests/cli/cms_audit.rs`;
  `structured_signer_bounds_and_attribute_rules_are_explicit` in
  `engine/tests/parse_core.rs` for `Attributes::parse`.

### CMS-026: A countersignature's contentType failure names what it failed

A PKCS#9 countersignature that fails
[CMS-006](#cms-006-the-signed-contenttype-must-match-the-encapsulated-content)
for its contentType has a `details.reason`:

- `countersignature_content_type_not_allowed`: a contentType is present,
  whatever its value, and `--allow-countersignature-content-type` is not in
  force or does not apply, as on an RDP signature. The message is
  `countersignature must omit contentType`.
- `countersignature_content_type_not_id_data`: the option is in force and the
  value is not id-data, or is not an OBJECT IDENTIFIER. The message is
  `countersignature contentType must be id-data`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written choice (CMS-T006): with the option, one code no longer says
    whether the attribute or its value failed, and consumers match codes and
    documented details, never prose. The allowance is judged before the value,
    so without it the reason does not depend on the value. Bouncy Castle
    rejects any contentType there with a message only
    (`cms/SignerInformation.java:516-545`); OpenSSL verifies no
    countersignature.
- **Unit tests:** `countersignature_content_type_is_allowed_only_by_the_option`
  in `engine/tests/verification_policy.rs`, for another value without the
  option.
