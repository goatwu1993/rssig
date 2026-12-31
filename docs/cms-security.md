# CMS structure and signature binding (CMS-T001)

The verifier supports legacy Authenticode PKCS#7 envelopes, attached RFC 3161
CMS tokens, and detached RDP id-data. Parsing metadata does not establish trust;
verification applies the following profile before accepting a signature. The
rules themselves, with their status and sources, are the numbered
[CMS decisions](cms.md); this page explains the profile and its limits.

| Boundary | Decision | Profile notes |
| --- | --- | --- |
| SignedData version | [CMS-010](cms.md#cms-010-signeddata-and-signerinfo-must-be-well-formed-with-supported-versions) | An Authenticode SignedData, in every Authenticode format and nested or not, requires version 1, as Microsoft's Authenticode profile sets. An RFC 3161 token's SignedData takes version 1 or the one RFC 5652 derives from the envelope: 3 for attached non-data content, 4 beside a v2 attribute certificate, 5 beside another certificate or revocation choice. Detached RDP requires version 1. |
| SignerInfo version and identity | [CMS-003](cms.md#cms-003-the-signer-certificate-is-matched-by-issuer-name-and-exact-serial), [CMS-010](cms.md#cms-010-signeddata-and-signerinfo-must-be-well-formed-with-supported-versions) | Includes countersignatures. Versions and serials use canonical nonnegative INTEGER encodings. |
| Signed attribute sets | [CMS-008](cms.md#cms-008-signed-attributes-are-verified-exactly-as-encoded-in-the-order-received), [CMS-009](cms.md#cms-009-single-instance-attributes-occur-at-most-once-in-a-signerinfo), [CMS-011](cms.md#cms-011-unknown-attributes-stay-opaque-and-their-oids-must-be-minimally-encoded), [CMS-019](cms.md#cms-019-an-attribute-sits-only-in-the-set-rfc-5652-allows-it), [CMS-020](cms.md#cms-020-a-nested-signature-or-timestamp-among-the-signed-attributes-is-not-read) | The list may be in any order; the values of one attribute must be in DER order, and a correctly signed out-of-order value SET is paired with its valid counterpart. Only the single-instance attributes of CMS-009 and those of CMS-023 may not repeat. contentType, messageDigest and signingTime may only be signed, and a countersignature only unsigned (CMS-019). A nested-signature or RFC 3161 timestamp attribute among the signed attributes is not read (CMS-020). A signingTime has one value, in a signer whose time is not read too ([CMS-022](cms.md#cms-022-a-signingtime-attribute-holds-one-value)). An ESS signing-certificate or receipt-request attribute and a cmsAlgorithmProtect are signed, once and with one value, and the last names the signer's algorithms ([CMS-023](cms.md#cms-023-an-ess-or-cmsalgorithmprotect-attribute-is-signed-occurs-once-and-names-the-signers-algorithms)); an RFC 3161 token's signer has a signing-certificate attribute that names it ([TSA-011](tsa.md#tsa-011-an-rfc-3161-tokens-signer-signs-a-signing-certificate-that-names-it-first)). |
| Signed bytes | [CMS-001](cms.md#cms-001-the-signers-signature-must-verify-with-the-signer-certificates-key), [CMS-008](cms.md#cms-008-signed-attributes-are-verified-exactly-as-encoded-in-the-order-received) | Only the implicit signed-attributes tag is replaced with the SET tag. Original lengths and bodies are retained; nothing is sorted or re-encoded. A focused test verifies the mathematics of every structure fixture independently of the verification checks. |
| Digest algorithms | [CMS-007](cms.md#cms-007-the-signers-digest-algorithm-must-be-listed-in-digestalgorithms), [CMS-018](cms.md#cms-018-an-authenticode-signature-names-one-digest-algorithm-its-signers) | An Authenticode SignedData lists its signer's digest algorithm alone, and its SpcIndirectDataContent digests the file with it (CMS-018). Unsupported digest algorithms are `ALG-` ([ALG-004](alg.md#alg-004-a-digest-is-sha-1-sha-256-sha-384-or-sha-512-and-any-other-is-unsupported)); absent and NULL digest parameters remain supported, and others fail as a generic error: `malformed_cms` in a primary SignedData's digestAlgorithms and SpcIndirectData, `invalid_signature` in a primary SignerInfo, `invalid_timestamp` in a messageImprint and in a timestamp token's or countersignature's SignerInfo and digestAlgorithms. |
| Signature parameters | [CMS-002](cms.md#cms-002-the-signature-algorithm-must-agree-with-the-signer-key-and-take-no-forbidden-parameters) | Crypto dispatch checks key type, digest/OID agreement, key size and signature mathematics. |
| Content binding | [CMS-005](cms.md#cms-005-the-messagedigest-attribute-must-match-the-content), [CMS-006](cms.md#cms-006-the-signed-contenttype-must-match-the-encapsulated-content) | A countersignature must omit contentType, as RFC 5652 section 11.4 requires. The option `--allow-countersignature-content-type` lets a legacy Authenticode countersignature (not an RDP one) carry id-data, as Microsoft's legacy timestamps do; any other value fails. The attribute is signed and does not change what the countersignature binds (its messageDigest of the countersigned signature); the option does let a SignerInfo shaped for an ordinary id-data signature stand as a countersignature, which still needs the parent's exact signature digest and a valid signature (TSA-001, TSA-002), a signingTime ([TSA-010](tsa.md#tsa-010-a-pkcs9-countersignature-needs-a-signingtime)), and in trusted verification an exclusive timeStamping EKU and a trusted path (TSA-003). RFC 3161 tokens keep the full rule. |
| Direct signatures | [CMS-021](cms.md#cms-021-only-an-rdp-signer-may-lack-signed-attributes), [RDP-006](rdp-decisions.md#rdp-006-the-cms-is-detached-id-data-with-signed-attributes-or-without) | Only the detached RDP entry point permits omission of signed attributes. Authenticode, timestamp tokens and countersignatures require attributes. RDP-to-PE rejection fixtures and focused token and countersigner tests cover this separation. |
| DER framing | [CMS-010](cms.md#cms-010-signeddata-and-signerinfo-must-be-well-formed-with-supported-versions), [CMS-011](cms.md#cms-011-unknown-attributes-stay-opaque-and-their-oids-must-be-minimally-encoded), [CMS-012](cms.md#cms-012-non-x509-certificatechoices-stay-opaque-and-cannot-supply-a-signer) | Unknown attribute payloads are opaque; the engine does not claim recursive validation of every unfamiliar ASN.1 schema. |

Version 1 is Authenticode's own profile (Microsoft's Authenticode PE
specification: "This field must be set to 1"), and legacy version 1 is
retained for historical timestamp tokens. This is a compatibility profile,
not universal enforcement of the RFC 5652 version-selection algorithm, which
an Authenticode SignedData does not follow.
The envelope's unsigned collections are not normalized or claimed to be fully
canonical DER SETs. Of the signed attributes, each one's values must be in DER
order; the list itself is verified in the order received (CMS-008).
Opaque embedded certificate/revocation choices do not become trust anchors or
configured CRL evidence. Empty unsigned attribute containers convey no evidence;
empty signed containers fail the required binding checks.

References: [RFC 5652 sections 5 and 11](https://www.rfc-editor.org/rfc/rfc5652)
and [RFC 5753 ECDSA CMS algorithms](https://www.rfc-editor.org/rfc/rfc5753).
No Windows policy equivalence is claimed. Certificate-path coverage and limits are documented in
[PATH-T001](certificate-paths.md).

New committed fixtures are generated by `engine/src/tests/cms_audit.rs` using the
repository's deterministic public test keys. Their SHA-256 hashes, provenance
and declarative CLI cases are recorded in the fixture manifest and
`tests/cases.json`. Ordinary tests never regenerate or execute them.

## Signer certificate selection (CMS-T002)

The rules are
[CMS-003](cms.md#cms-003-the-signer-certificate-is-matched-by-issuer-name-and-exact-serial)
(the issuer as a name, the exact serial; no match fails),
[CMS-004](cms.md#cms-004-distinct-certificates-matching-the-signer-identifier-are-rejected)
(distinct matches are rejected, duplicates and order do not matter) and
[CMS-014](cms.md#cms-014-an-ambiguous-signer-reports-the-number-of-matching-certificates)
(the reported match count).

Identical decoded certificates are duplicates; all fields participate in
equality, including the certificate signature. Selection scans the complete
bounded candidate list and retains one borrowed candidate plus a count; it
allocates no candidate search tree. The engine never searches for
whichever match happens to verify or be trusted.

This applies to Authenticode, RFC 3161 (including candidates inherited from the
parent envelope), PKCS#9 countersignatures and RDP direct/attributed signatures.
Success still requires the configured trust store and selected revocation policy.
Embedded roots and duplicate signers do not establish trust. Candidate ambiguity
is rejected in integrity-only mode too.

Seven committed PE fixtures (`good-cms-signer-duplicate.exe`,
`good-cms-signer-reordered.exe`, `bad-cms-signer-key-first.exe`,
`bad-cms-signer-key-last.exe`, `bad-cms-signer-policy-first.exe`,
`bad-cms-signer-policy-last.exe` and `bad-cms-signer-missing.exe`) cover
duplicate/reordered success, both orders of different-key and same-key
conflicts, and a missing signer. Their CMS signature and image content are
unchanged; conflicting test certificates are signed by the test root. Focused
tests exercise the shared timestamp/countersignature/detached paths and prove
embedded duplicates cannot supply a missing trust anchor.
