# Algorithm decisions

Numbered decisions behind which algorithms rssig accepts. The entry format,
Status values and how cases name an entry are defined in
[Decision indexes](decisions.md). This index answers one question: **Is this
algorithm acceptable here, and are a signature value's octets what the algorithm defines?** The rule for placing a decision is in
[Which index](decisions.md#which-index).

## Scope

Digest and signature algorithms, SHA-1 and its explicit opt-in, key types and sizes, and the octets a signature algorithm defines for its value (the length of an RSA signature: ALG-007; its integer below the modulus: ALG-008).

## Boundaries

- Where an algorithm sits in CMS is `CMS-`; whether a certificate path is valid is `PATH-`.
- Which algorithms are supported is decided here; what an unusable CRL signature means for revocation is CRL-003, and which error a certificate whose signature algorithm is unsupported reports is PATH-021.
- What bytes a format hashes is the format's own index (PE-001 for an image); whether the digest's algorithm is allowed is here, in every format.
- How an algorithm's OID is read from the file (a DER OID of any length, written as it was) is CMS-016 and PATH-033; whether the algorithm it names is supported is here.
- Under `--signatures any`, an `unsupported_algorithm` or `weak_algorithm` failure is one signature's own and is set aside (POLICY-013); this index decides the failure, not what the policy does with it.
- That a SignerInfo's signature must verify with its signer's key is CMS-001 for a file signer's and TSA-002 for a timestamp token's or countersignature's; which octets are an RSA signature at all, wherever one is verified, is ALG-007 (their length) and ALG-008 (their integer).
- How the BIT STRING around a certificate's or a CRL's signature is read (whole octets, no unused bits) is PATH-017 and rssig's CRL reader (CRL-056); the octets it holds are ALG-007's and ALG-008's.

## Sources

- [boundaries.md](boundaries.md)
- [cms-security.md](cms-security.md)
- Microsoft, [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) (Microsoft Learn, `ms.date` 2026-10-28, updated 2026-11-20, read 2026-12-15): "The SignTool sign command requires the file digest algorithm option (/fd) and the time stamp digest algorithm option (/td) during signing and time stamping, respectively. [...] We recommend SHA256. SHA384 and stronger validation require Windows 11 or Windows 10 with the November 2022 update."
- Microsoft, [BlockMap](https://learn.microsoft.com/en-us/uwp/schemas/blockmapschema/element-blockmap) (Microsoft Learn, UWP package block map schema, `ms.date` 2017-04-05, read 2026-12-15).
- RFC 3370 section 3.2 (RSA PKCS #1 v1.5 in CMS), RFC 5754 sections 2 and 3.2 (SHA-2 and RSA with SHA-2 in CMS) and RFC 5758 section 3.2 (ECDSA with SHA-2).

The SignTool page states no rule for verifying a SHA-1 file digest, no minimum RSA key size and no list of signature algorithms, and OpenSSL 3a3f1356 and bc-java e03fee0b each accept by default some of what ALG-001, ALG-002, ALG-004 and ALG-005 reject. So those four are Observed: what rssig does, narrower than either reference, pinned so that a change shows. The BlockMap page lists the hash methods a block map may name, which settles ALG-003.

## Order

Entries are numbered from most to least important, in the tiers of [CRL decisions](crl.md#order): fail-open, availability, result diagnostics; within a tier, Decided entries come before Observed ones. A new entry takes the next free number, whatever its tier.

1. **Fail-open:** a broken rule would accept a digest or a key that is too weak: ALG-001, ALG-002.
2. **Availability:** a broken rule would reject a file signed with an algorithm rssig means to support: ALG-003 to ALG-009. ALG-007 and ALG-008 are here and not in tier 1, as read too loosely neither forges anything: ALG-007 then accepts the same integer in other octets, and ALG-008 another integer with the same residue modulo the modulus, each another encoding of a signature the key made. Read too strictly, ALG-007 rejects a signature that starts with a zero octet, as between one in 256 and one in 128 do under a 2048-bit key, and ALG-008, checked against a wrong bound (2^(8(k-1)), say, rather than the modulus), rejects a signature that is below the modulus but not below that bound, as a signature from 2^2048 to n - 1 is under a 2052-bit key. ALG-006, ALG-008 and ALG-009, Decided, follow Observed entries in this tier, as each took the next free number; ALG-T015 reindexes them.
3. **Result diagnostics:** none yet. The code a rejected algorithm reports is part of each rule above, and its `details.oid` is ALG-004's.

## Index

| ID | Decision | Area | Status | Pins |
|---|---|---|---|---|
| [ALG-001](#alg-001-a-sha-1-content-digest-is-rejected-unless---allow-sha1-is-given) | A SHA-1 content digest is rejected unless `--allow-sha1` is given | SHA-1 | Observed | acceptance |
| [ALG-002](#alg-002-an-rsa-key-below-2048-bits-is-weak_algorithm-even-with---allow-sha1) | An RSA key below 2048 bits is `weak_algorithm`, even with `--allow-sha1` | Key size | Observed | acceptance |
| [ALG-003](#alg-003-the-appx-block-map-hash-method-is-sha-256-sha-384-or-sha-512) | The AppX block map hash method is SHA-256, SHA-384 or SHA-512 | Digests | Decided | acceptance |
| [ALG-004](#alg-004-a-digest-is-sha-1-sha-256-sha-384-or-sha-512-and-any-other-is-unsupported) | A digest is SHA-1, SHA-256, SHA-384 or SHA-512, and any other is unsupported | Digests | Observed | acceptance |
| [ALG-005](#alg-005-a-signature-is-rsa-pkcs1-v15-or-ecdsa-with-the-signers-own-digest-and-any-other-is-unsupported) | A signature is RSA PKCS#1 v1.5 or ECDSA with the signer's own digest, and any other is unsupported | Signatures | Observed | acceptance |
| [ALG-006](#alg-006-an-rsa-key-is-accepted-whether-or-not-its-modulus-length-is-a-multiple-of-8) | An RSA key is accepted whether or not its modulus length is a multiple of 8 | Key size | Decided | acceptance |
| [ALG-007](#alg-007-an-rsa-signature-is-exactly-as-many-octets-as-its-modulus) | An RSA signature is exactly as many octets as its modulus | Signatures | Observed | acceptance |
| [ALG-008](#alg-008-an-rsa-signatures-integer-is-below-its-modulus) | An RSA signature's integer is below its modulus | Signatures | Decided | acceptance |
| [ALG-009](#alg-009-an-rsa-modulus-has-at-most-16384-bits-and-its-exponent-at-most-64) | An RSA modulus has at most 16384 bits and its exponent at most 64 | Key size | Decided | acceptance |

## Tier 1: fail-open

### ALG-001: A SHA-1 content digest is rejected unless `--allow-sha1` is given

The digest a signature carries over the signed content is SHA-1 only when
the caller allows it (`--allow-sha1`, library
`VerifyOptions::allow_sha1`). That digest is the image digest of a PE, the
package digest of an MSI, MSP, CAB or NAVX package, the script
digest of a PowerShell, PowerShell XML, VBScript, JScript or WSF script, and,
for RDP signed settings and a security catalog, which have no format digest, the
SignerInfo digest of the canonical settings or of the trust list. Without the opt-in the verification fails
`weak_algorithm` before the digest is compared: at `image_digest`,
`package_digest` or `script_digest` for the first three, at `cms` for the last two.
With it, the file verifies as it does under SHA-256 and the result names
`sha1` (`digest_algorithm`, and the `algorithm` of `digests.image`,
`digests.package` or `digests.script`). The opt-in permits a digest and nothing else: a key below 2048
bits is still `weak_algorithm` (ALG-002), no certificate or CRL signature
made with SHA-1 becomes supported (PATH-021, CRL-003), and an MSIX/AppX
package digest and block-map hash never take SHA-1, whatever the opt-in
(ALG-003, ALG-004).

The same opt-in decides a timestamp's SHA-1 digests: an RFC 3161 token's
messageImprint, and the SignerInfo digest of a token's or a PKCS#9
countersignature's signer. Without it each is `weak_algorithm` at
`timestamp`; with it the digest is allowed, and the result does not name it
(TSA-T016). An Authenticode SignerInfo over a digest of the file is different. Its content digest
is judged first, so one that digests with SHA-1 is reached without the opt-in
only over a content digest that is not SHA-1, a signature
[CMS-018](cms.md#cms-018-an-authenticode-signature-names-one-digest-algorithm-its-signers)
rejects with the opt-in too. So without the opt-in it is `invalid_signature`
at `cms`, not `weak_algorithm`, whose remedy is to opt in. Only a digest that is
used is judged: SHA-1 listed in a token's digestAlgorithms beside a signer
that digests with SHA-256 needs no opt-in.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's SignTool page (Sources above) recommends SHA-256 and
    documents no rule that Windows applies to a SHA-1 file digest: the
    default is rssig's, and it rejects a legacy file that Windows may open.
    It follows the owner's rule of thumb for defaults (2026-12-09, in the
    Claude conversation, recorded in
    [policy.md](policy.md#defaults-and-legacy-options)): "a feature only legacy
    signatures carry is rejected by default and allowed by its own option:
    `--allow-sha1` (SHA-1 digests)", so that a file signed today verifies with
    no option and a legacy file names what it needs.
  - RFC 3370 section 3.2: "CMS implementations that include the RSA (PKCS #1
    v1.5) signature algorithm MUST also implement the SHA-1 message digest
    algorithm." SHA-1 is a conforming CMS digest; rejecting it by default is
    policy, not an RFC rule.
  - rssig's code: `engine/src/verify/integrity.rs` (`verify`: the digest the
    SIP carries is read, and a SHA-1 one is refused before anything is hashed
    when the opt-in is off), `engine/src/cms.rs` (`sha1_signer_refused`: a
    SignerInfo's digest, by what it signs), `engine/src/verify/timestamp.rs`
    (`verify_timestamp`: the messageImprint),
    `src/cli/verify.rs` (the flag).
  - OpenSSL 3a3f1356 accepts it with no option. It fetches a digest by its OID,
    for a CMS content (`crypto/cms/cms_lib.c:398-407`), a SignerInfo with signed
    attributes (`crypto/cms/cms_sd.c:1333-1351`), a token's signer
    (`crypto/pkcs7/pk7_doit.c:1135`) and a messageImprint
    (`crypto/ts/ts_rsp_verify.c:470-475`), and the default provider has SHA-1 (`providers/defltprov.c:99`). The
    security level rates SHA-1 at 63 bits (`crypto/x509/x509_set.c:250-256`), but
    judges only certificates (`crypto/x509/x509_vfy.c:222-247`) and is unset by
    default (`crypto/x509/x509_vpm.c:382`).
  - bc-java e03fee0b accepts it with no option:
    `pkix/src/main/java/org/bouncycastle/operator/bc/BcDefaultDigestProvider.java:54-60`
    (its lightweight API) and `operator/jcajce/OperatorHelper.java:383-421` (its
    JCA one) for a SignerInfo's digest, and `ALLOWED` in
    `pkix/src/main/java/org/bouncycastle/tsp/TSPAlgorithms.java:51` for a
    messageImprint's, which a caller or a property can narrow
    (`TimeStampToken.java:316-360`).
- **Unit tests:** `cab_sha1_denied`, `cab_sha1_allowed` (`tests/cli/cab.rs`),
  `good_sha1`, `sha1_explicit_opt_in` (`tests/cli/msi.rs`), `navx_sha1_denied`,
  `navx_sha1_allowed`, `powershell_sha1_denied`, `powershell_sha1_allowed`,
  `psxml_sha1_denied`, `psxml_sha1_allowed`, `rdp_sha1_denied`,
  `rdp_sha1_allowed`, `wsh_good_sha1_js`, `wsh_good_sha1_js_allowed`,
  `wsh_good_sha1_vbs`, `wsh_good_sha1_vbs_allowed`, `wsh_good_sha1_wsf` and
  `wsh_good_sha1_wsf_allowed` (each format's CLI test, the last fourteen in
  `tests/cli/navx.rs`, `tests/cli/powershell.rs`, `tests/cli/psxml.rs`,
  `tests/cli/rdp.rs` and `tests/cli/wsh.rs`);
  `an_authenticode_signature_names_its_signers_digest_algorithm_alone`
  (`tests/cli/cms_audit.rs`) for the PE image digest refused before CMS-018;
  `a_sha1_timestamp_digest_is_weak_without_the_opt_in` and
  `a_sha1_digest_a_timestamp_token_only_lists_needs_no_opt_in`
  (`tests/cli/timestamp_structure.rs`),
  `a_sha1_signer_over_a_sha256_content_digest_is_not_told_to_opt_in`
  (`tests/cli/cms_audit.rs`) and
  `each_sha1_digest_fixture_differs_only_by_its_sha1_digest`
  (`engine/src/tests/sha1_digests.rs`) for the timestamp and Authenticode
  signer digests.
- **Note:** The same opt-in gates PE page hashes, `weak_algorithm` at
  `page_hashes` (PE-002's note), by the code and pinned by no case
  (ALG-T001). A timestamp's digests keep the stage of the timestamp's own
  failures, while a timestamp signer's RSA key below 2048 bits is
  `weak_algorithm` at `cms` (ALG-002). A PE image digest is pinned by the
  signature-policy cases of
  POLICY-001 and by a case whose SHA-1 image digest has a SHA-256 signer
  (`cms-018-sha1-content-sha256-signer.exe`) and is `weak_algorithm` at
  `image_digest`, which shows the refusal comes before CMS-018 compares the
  signer.

### ALG-002: An RSA key below 2048 bits is `weak_algorithm`, even with `--allow-sha1`

A CMS signature made with an RSA key whose modulus is shorter than 2048 bits
fails `weak_algorithm` at `cms` before the signature is checked, with
`details.key_bits` (the key's) and `details.minimum_key_bits` (2048). The
length is the modulus's bit length, which need not be a multiple of 8 (a
2052-bit key is accepted: ALG-006). It holds whatever the mode (`--integrity-only` checks no
trust, and the rule still applies) and with `--allow-sha1` (the case's run:
the opt-in ALG-001 allows a digest, never a weaker key); the check does not
read the option.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - rssig's code: `engine/src/crypto.rs` (`verify_spki`: the RSA branch reads
    the key and compares `key.n().bits()` with 2048 before verifying).
  - NIST SP 800-57 Part 1 Revision 5, Table 2: RSA with a 2048-bit modulus
    provides 112 bits of security strength, a 1024-bit one at most 80. The SignTool
    page (Sources above) states no minimum RSA key size, so the minimum is
    rssig's own choice, and it rejects a file that Windows may accept.
  - OpenSSL 3a3f1356 has no minimum by default. `CMS_SignerInfo_verify`
    (`crypto/cms/cms_sd.c:1303-1392`) checks no key size. `X509_verify_cert`
    compares each key's security bits with the security level
    (`crypto/x509/x509_vfy.c:386`, `:237`, `check_key_level` at `:4322-4343`),
    which is unset, so no check, unless the caller sets it
    (`crypto/x509/x509_vpm.c:382`). Level 2 asks for 112 bits, the strength
    OpenSSL gives a 2048-bit key (`crypto/rsa/rsa_lib.c:307-308`).
  - bc-java e03fee0b has no minimum by default:
    `core/src/main/java/org/bouncycastle/crypto/params/RSAKeyParameters.java:46-97`
    sets a maximum size and no minimum, and the strength that
    `crypto/engines/RSACoreEngine.java:46` reports is judged by constraints,
    of which there are none unless configured
    (`crypto/CryptoServicesRegistrar.java:526-547`).
- **Unit tests:** `independent_signtool` (`tests/cli/msi.rs`: asserts
  `details.key_bits` 1024 and `details.minimum_key_bits` 2048).
- **Note:** The case is an unmodified jsign test resource,
  `msi-independent-signtool.msi` ([msi.md](msi.md)), signed with a 1024-bit
  RSA key. The same minimum applies to a certificate's signature, which
  `RustCryptoAlgorithm::verify_signature` fails as an invalid signature, and to
  a CRL's, which `verify_spki` fails through `signed_by` (`engine/src/trust/loaded_crl.rs`),
  so the CRL's signature does not verify, and
  the limbo triage ([limbo.md](limbo.md#fail-open)) rests on the case above for
  `webpki::forbidden-weak-rsa-in-leaf`; no ALG case pins the certificate and CRL
  side (ALG-T001); the RSA maximum is ALG-009.

## Tier 2: availability

### ALG-003: The AppX block map hash method is SHA-256, SHA-384 or SHA-512

An MSIX/AppX package's block map names the method that hashes each block
(`HashMethod`): `http://www.w3.org/2001/04/xmlenc#sha256`,
`http://www.w3.org/2001/04/xmldsig-more#sha384` or
`http://www.w3.org/2001/04/xmlenc#sha512`. Any other, SHA-1 included, is
`unsupported_algorithm` at `block_map`, whether or not `--allow-sha1` is
given: the opt-in of ALG-001 does not reach the block map.

- **Status:** Decided
- **Decided by:** Microsoft documents
- **Pins:** acceptance
- **Sources:**
  - Microsoft, BlockMap (Sources above): "While the schema allows any Uniform
    Resource Identifier (URI) value to be specified, the value must be a
    well-known URI defined by World Wide Web Consortium (W3C) for a hash
    algorithm. Specifically, the following algorithm identifiers are currently
    supported:" SHA2-256 `http://www.w3.org/2001/04/xmlenc#sha256`, SHA2-384
    `http://www.w3.org/2001/04/xmldsig-more#sha384`, SHA2-512
    `http://www.w3.org/2001/04/xmlenc#sha512`.
  - rssig's code: `engine/src/appx.rs` (`block_map`), and [appx.md](appx.md):
    "SHA-1 package/block hashes remain unsupported even with `--allow-sha1`."
- **Unit tests:** `appx_block_algorithm` (`tests/cli/appx.rs`, the run
  without the opt-in; a case of `bad-appx-block-algorithm.msix` with
  `--allow-sha1`, still `unsupported_algorithm` at `block_map`, is the only
  pin of the run with it).
- **Note:** The fixture `bad-appx-block-algorithm.msix` is a SHA-256 package
  whose block map says `xmlenc#sha1`; the case with `--allow-sha1` changes
  nothing. A package signed with a SHA-1 package digest is
  refused earlier, before the block map (ALG-004); no case signs one
  (ALG-T001). That the block map's method must also be the algorithm of the
  signed package digest is
  [APPX-002](appx-decisions.md#appx-002-the-block-map-lists-every-payload-part-in-order-and-each-64-kib-block-matches-its-hash).

### ALG-004: A digest is SHA-1, SHA-256, SHA-384 or SHA-512, and any other is unsupported

Every digest algorithm of a SignerInfo, the SignedData's digestAlgorithms, a
format's SpcIndirectData and an RFC 3161 messageImprint is read through one
table (a PE page-hash attribute and an AppX block map have their own, ALG-001
and ALG-003): SHA-1 (only with the opt-in, ALG-001), SHA-256,
SHA-384 and SHA-512. A digest outside it, whether an unassigned OID or a
real algorithm such as SHA-224, SHA-3 or MD5, is `unsupported_algorithm` at
`cms`, with `details.oid` (when the octets are a DER OID that writes back to
exactly them) and `details.oid_value_hex`
(a long one as [LIMIT-013](limit.md#limit-013-an-error-gives-a-long-value-of-the-file-by-its-length-and-sha-256) says). One exception to SHA-1's opt-in: an
MSIX/AppX package's SpcIndirectData digest is SHA-256, SHA-384 or SHA-512
only, and SHA-1 there is `unsupported_algorithm` at `package_digest` whether
or not `--allow-sha1` is given.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - rssig's code: `engine/src/crypto.rs` (`Hash::from_oid`, and
    `unsupported_algorithm` for the error's details), `engine/src/cms.rs`
    (`algorithm`; `appx_digest`: "MSIX/AppX requires SHA-256, SHA-384, or
    SHA-512").
  - RFC 5754 section 2: the SHA-2 digest algorithm identifiers. Microsoft's
    SignTool page (Sources above): SHA-256 is recommended, and SHA-384 and
    stronger validate on Windows 11 and Windows 10 from the November 2022
    update. Neither lists the digests Windows verifies, so the table is
    rssig's own, narrower than RFC 5754's (SHA-224 is left out).
  - Both references reject a SignerInfo's digest OID they do not know, as the
    cases' is, and both accept SHA-224, SHA-3 and MD5 beside an RSA signature,
    which rssig rejects. OpenSSL 3a3f1356 fetches the digest by its OID
    (`crypto/cms/cms_sd.c:1333-1351`) from the default provider
    (`providers/defltprov.c:99-164`), and its RSA verification allows them
    (`providers/common/digest_to_nid.c:43-55`,
    `providers/common/securitycheck_default.c:23-31`). bc-java e03fee0b has them in
    `pkix/src/main/java/org/bouncycastle/operator/bc/BcDefaultDigestProvider.java:50-226`
    and pairs them with RSA in
    `pkix/src/main/java/org/bouncycastle/operator/DefaultSignatureAlgorithmIdentifierFinder.java:104-158`.
  - An unknown OID that only the SignedData's digestAlgorithms lists fails in
    OpenSSL (`crypto/cms/cms_lib.c:398-407`), as in rssig, and not in Bouncy
    Castle, whose `SignerInformation.java:357-508` does not read that list.
  - Whether rssig should take more is ALG-T017.
- **Unit tests:** `unsupported_digest` (`tests/cli/pe.rs`,
  `tests/cli/msi.rs`).
- **Note:** The cases give a SignerInfo the digest OID
  `2.16.840.1.101.3.4.2.127`, in the NIST hash arc and unassigned; SHA-224,
  SHA-3 and MD5 have no case (ALG-T001). How an OID that is not minimal or
  not decodable is read is CMS-016's, some of whose cases pin
  that the same code is reported for a short or wide-arc digest OID.

### ALG-005: A signature is RSA PKCS#1 v1.5 or ECDSA with the signer's own digest, and any other is unsupported

A SignerInfo's signature is verified only as one of:

- RSA PKCS#1 v1.5, when the algorithm identifier is `rsaEncryption` or the
  `sha1`, `sha256`, `sha384` or `sha512WithRSAEncryption` that names the
  signer's own digest;
- ECDSA over P-256 with SHA-256 (`ecdsa-with-SHA256`) or over P-384 with
  SHA-384 (`ecdsa-with-SHA384`), each only beside its own digest.

Any other identifier that reaches the algorithm check (the parameters below
pass) is `unsupported_algorithm` at `cms`, with `details.oid` and
`details.oid_value_hex` as in ALG-004: another signature algorithm (DSA, RSA-PSS without parameters,
which is never read as PKCS#1 v1.5: ALG-T003) and an identifier that names a
different digest from the signer's, such as `ecdsa-with-SHA384` beside a
SHA-256 SignerInfo. The error says "unsupported signature algorithm", or, for
an RSA identifier, "unsupported or inconsistent RSA signature algorithm". The
parameters are checked first: parameters other than absent or NULL on any
identifier ("unsupported signature parameters"), and any parameters on
`ecdsa-with-SHA256` or `ecdsa-with-SHA384` ("ECDSA signature parameters must be
absent"), fail as a generic error, `invalid_signature` at `cms` in a primary,
nested or RDP signature and `invalid_timestamp` at `timestamp` in a timestamp
token or countersignature. A real RSA-PSS SignerInfo carries
RSASSA-PSS-params, so it is that error. Past the parameters only the
identifier is tested here: a key of another type or curve behind a
listed identifier (P-384, P-192 or DSA under `ecdsa-with-SHA256`) is read
afterwards and fails as `invalid_signature` (CMS-002's territory). SHA-1 with
ECDSA is not in the list. A certificate's or CRL's signature is verified with
the same pairs minus SHA-1, and with only the named `shaNWithRSAEncryption`
identifiers (`ALGORITHMS`); an identifier outside them is reported by PATH-021
and CRL-003.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - rssig's code: `engine/src/crypto.rs` (`verify_spki`). Certificates and
    CRLs are verified through `ALGORITHMS` in the same file, the same
    algorithms without SHA-1 (PATH-021).
  - RFC 3370 section 3.2: CMS implementations that include RSA "MUST support
    the rsaEncryption signature value algorithm identifier, and [...] MAY
    support RSA (PKCS #1 v1.5) signature value algorithm identifiers that
    specify both the RSA (PKCS #1 v1.5) signature algorithm and the message
    digest algorithm". RFC 5754 section 3.2 (RSA with SHA-2) and RFC 5758
    section 3.2 (the `ecdsa-with-SHA2` identifiers).
  - The SignTool page (Sources above) lists no signature algorithms Windows
    verifies; the set is rssig's own, and it rejects what Windows may accept
    (DSA, other curves, RSA-PSS).
  - Both references accept more. For a CMS signer with an RSA key, OpenSSL
    3a3f1356 takes `rsaEncryption`, any `...WithRSAEncryption` it knows whatever
    digest it names, and RSA-PSS (`crypto/cms/cms_rsa.c:253-277`); for an EC or
    DSA key it does not read the identifier (`crypto/cms/cms_sd.c:238-275`). For
    a timestamp token's signer it reads the identifier for no key, and an
    `rsaEncryption` key's signature is PKCS#1 v1.5 (`PKCS7_signatureVerify`,
    `crypto/pkcs7/pk7_doit.c:1056-1177`). bc-java e03fee0b takes RSA, RSA-PSS,
    DSA, ECDSA on other curves and more
    (`pkix/src/main/java/org/bouncycastle/cms/DefaultCMSSignatureAlgorithmNameGenerator.java:67-276`),
    `id-ecPublicKey` as an ECDSA identifier included (`:165`).
  - An identifier that names another digest than the signer's: OpenSSL verifies
    with the signer's digest (`crypto/cms/cms_sd.c:1363`, `:1508`). Bouncy Castle
    verifies with the identifier's (`:352-359` of the file above), but for a
    signer without signed attributes its JCA API uses the signer's too
    (`SignerInformation.java:479-493`, `operator/jcajce/OperatorHelper.java:494-525`).
    So with signed attributes no one signature verifies in both, and without
    them, a form rssig reads in an RDP file, both accept what rssig rejects.
  - Which of the algorithms and forms both accept rssig should take is ALG-T017;
    RSA-PSS is ALG-T003.
- **Unit tests:** `unsupported_signature`, `bad_signature_digest_algorithm`
  (`tests/cli/pe.rs`, `tests/cli/msi.rs`).
- **Note:** CMS-002's `invalid_signature` covers the key's type and the
  ECDSA parameters; an identifier naming another digest is this entry's. The
  cases of both entries pin them apart: `bad-signature-digest-algorithm.exe`
  ([mismatch-fixtures.md](mismatch-fixtures.md)) is this entry's, and
  `bad-signature-key-algorithm.exe` is CMS-002's. A signer whose key is DSA
  or P-192 fails its own signature: `unsupported_algorithm` if its identifier
  is outside the list and its parameters pass,
  `invalid_signature` if the identifier is listed and the key does not read as
  that type, or its parameters fail. No case pins any of them (ALG-T005,
  and ALG-T001 for the parameters).

### ALG-006: An RSA key is accepted whether or not its modulus length is a multiple of 8

An RSA key whose modulus has a bit length that is not a multiple of 8 is
used as one whose length is: 2052 bits verifies as 2048 or 2056 bits would.
It holds for every use of the key: a signer's key over its SignerInfo and a
root's or intermediate's key over a CRL (`verify_spki`, for a CRL through
`signed_by` in `engine/src/trust/loaded_crl.rs`), and a root's or intermediate's key over
a certificate (`RustCryptoAlgorithm::verify_signature`, in the path
builder). The entry decides only the multiple of 8:
the sizes and exponents rssig reads at all are ALG-002's and ALG-009's.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle), PR #285
- **Pins:** acceptance
- **Sources:**
  - RFC 8017 section 2 defines `k` as the "length in octets of the RSA modulus
    n", and section 3.1 defines a valid RSA public key by its primes and its
    exponent, with no rule on the modulus's bit length. Section 8.2.2 step 1:
    "If the length of the signature S is not k octets, output "invalid
    signature" and stop." RSASSA-PSS (sections 8.1.1 and 9.1.1) encodes into
    "\ceil ((modBits - 1)/8) octets" and notes "the octet length of EM will be
    one less than k if modBits - 1 is divisible by 8 and equal to k
    otherwise": the standard expects a modulus whose length is not a multiple
    of 8.
  - RFC 3279 section 2.3.1: "The RSA public key MUST be encoded using the
    ASN.1 type RSAPublicKey", whose `modulus` is an unconstrained INTEGER.
    RFC 4055 section 1.2 adds no size rule, and its section 8 only asks
    implementations to "support" key sizes ("Current implementations MUST
    support 1024-bit RSA public key sizes"). RFC 5280 section 4.1.2.7 defers
    the encoding of a public key to RFC 3279, RFC 4055 and RFC 4491 and states
    no key size.
  - OpenSSL 3a3f1356 accepts it. `crypto/rsa/rsa_ossl.c:711-727`
    (`rsa_ossl_public_decrypt`, the verify operation) rejects a modulus over
    `OPENSSL_RSA_MAX_MODULUS_BITS` (16384), an exponent not below the
    modulus and, for a large modulus, an exponent over 64 bits; `:738` and
    `:747` size the input by `BN_num_bytes(rsa->n)`. `crypto/rsa/rsa_sign.c:352`
    requires the signature to be `RSA_size(rsa)` octets. Path validation
    checks a key only against the security level
    (`crypto/x509/x509_vfy.c:4322-4342`, `check_key_level`, from
    `RSA_security_bits`, `crypto/rsa/rsa_lib.c:356-369`, which reads
    `BN_num_bits`). Nothing tests the bit length modulo 8; the explicit key
    check `ossl_rsa_sp800_56b_check_public`
    (`crypto/rsa/rsa_sp800_56b_check.c:282-312`), which verification does
    not call, requires an odd modulus and no multiple of 8 either.
  - bc-java e03fee0b accepts it. `core/src/main/java/org/bouncycastle/crypto/params/RSAKeyParameters.java:46-96`
    (`validate`) requires a positive, odd, composite modulus of at most
    16384 bits with no small prime factor; `crypto/engines/RSACoreEngine.java:56-90`
    sizes blocks as `(bitSize + 7) / 8`; `crypto/signers/RSADigestSigner.java:187-247`
    (`verifySignature`) has no size check of its own.
  - webpki 0.103.16 accepts both x509-limbo cases below with its own ring
    0.17.14 and aws-lc-rs 1.20.0 providers, not only with rssig's algorithms
    (measured 2026-12-15 with a scratch program, not committed), as their
    sources say: ring rounds the modulus up to whole octets before its
    2048-bit minimum (`src/rsa/public_modulus.rs:59-70`); aws-lc-rs checks
    only the bit length against its range (`src/rsa/signature.rs:733`), and
    AWS-LC (aws-lc-sys 0.48.0) only a modulus that is positive, odd and at
    most 16384 bits (`aws-lc/crypto/fipsmodule/rsa/rsa.c:1090-1108`). So the
    test-only crosscheck, which hands webpki rssig's `ALGORITHMS`, sees no
    difference to predict.
  - The rule x509-limbo cites is the CA/Browser Forum's TLS Baseline
    Requirements (version 2.3.2, section 6.1.5): "For RSA key pairs the CA
    SHALL: [...] Ensure that the modulus size, in bits, is evenly divisible
    by 8." It is a duty of a CA issuing TLS server certificates, not a rule
    for the party that verifies, and the Code Signing Baseline Requirements
    (version 3.11.0, section 6.1.5) have no such rule: "If the Key is RSA,
    then the modulus MUST be at least 3072 bits in length" for a code-signing
    key, 4096 for a CA's. rssig enforces neither CA/Browser Forum minimum
    (ALG-002).
  - Microsoft documents no rule on an RSA modulus's bit length for
    Authenticode verification. Context only, as this is the crypto layer:
    [Microsoft Security Advisory 2661254](https://learn.microsoft.com/en-us/security-updates/securityadvisories/2012/2661254)
    (published 2012-08-14, updated 2012-10-09, read 2026-12-15) says
    "every certificate in the chain is inspected to ensure that it has an RSA
    key length of at least 1024 bits" and states no other length rule; the
    SignTool page (Sources above) states none.
- **Unit tests:** `rsa_2052_signer_verifies`, `rsa_2052_root_and_signer_verify`
  (`tests/cli/pe.rs`); `both_keys_are_2052_bits`
  (`engine/src/tests/rsa_key_sizes.rs`: the fixtures' keys are 2052 bits, so a
  regeneration at a multiple of 8 fails instead of letting the cases pass for
  another reason).
- **Note:** The signature of such a key is one modulus long, rounded up to
  whole octets (257 octets for 2052 bits), by
  [ALG-007](#alg-007-an-rsa-signature-is-exactly-as-many-octets-as-its-modulus),
  which is no part of the Decided rule above, holds for every RSA key and pins
  that length with this entry's keys. The cases pin a root's key and a file
  signer's; an intermediate's, a timestamp signer's and an RDP signer's are
  listed in [alg-t001.md](tasks/alg-t001.md) (ALG-T001). The x509-limbo cases
  `webpki::forbidden-rsa-not-divisible-by-8-in-root` and
  `webpki::forbidden-rsa-key-not-divisible-by-8-in-leaf` expect FAILURE for
  the CA/Browser Forum rule above; rssig accepts both by this entry
  ([limbo.md](limbo.md#fail-open), class 2). In the leaf case the 2052-bit key
  signs nothing the harness verifies; a case in which a file a 2052-bit signer
  signed verifies under `--integrity-only` is the pin of such a key signing a
  file. The cases' one fixture, `alg-rsa-2052.exe`, has both a 2052-bit signer
  and a 2052-bit root; rejecting the length at either use fails a case
  (checked by mutating each check in `engine/src/crypto.rs` while writing this
  entry).

### ALG-007: An RSA signature is exactly as many octets as its modulus

An RSA PKCS#1 v1.5 signature verifies only when it is k octets long, k being
the length of the key's modulus in octets, rounded up (256 for a 2048-bit
modulus, 257 for 2052 bits). The same integer in any other length fails: in
fewer octets (a leading zero octet left out, as a signer that strips leading
zeros writes it) and in more (a zero octet put before it). A signature of k
octets verifies whatever its first octet, zero included, when its integer is
below the modulus; one that is not fails by
[ALG-008](#alg-008-an-rsa-signatures-integer-is-below-its-modulus). It holds for every
RSA signature rssig verifies: a signer's over its SignerInfo, a file
signer's or a TSA's, and a key's over a CRL (`verify_spki`), and a key's over
a certificate (`RustCryptoAlgorithm::verify_signature`), whatever the
modulus's length. In a file signer's SignerInfo the failure is
`invalid_signature` at `cms` ("signature error"), as any signature that does
not verify is (CMS-001); in a timestamp token's or countersignature's it is
`invalid_timestamp` at `timestamp`
([TSA-002](tsa.md#tsa-002-the-tsas-signature-must-verify)); what a
certificate's or a CRL's signature that does not verify means is the `PATH-`
and `CRL-` entries'.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - RFC 8017 section 8.2.2 (RSASSA-PKCS1-V1_5-VERIFY) step 1: "Length
    checking: If the length of the signature S is not k octets, output
    "invalid signature" and stop." Section 2 defines `k` as the "length in
    octets of the RSA modulus n", and section 8.2.1 step 2c has the signer
    write the signature "of length k octets" with I2OSP, so a signature
    starts with a zero octet whenever its integer is short.
  - OpenSSL 3a3f1356 follows it: `crypto/rsa/rsa_sign.c:352-355`
    (`ossl_rsa_verify`) fails `RSA_R_WRONG_SIGNATURE_LENGTH` unless the
    signature is `RSA_size(rsa)` octets, shorter or longer.
  - bc-java e03fee0b departs for a shorter signature:
    `core/src/main/java/org/bouncycastle/crypto/engines/RSACoreEngine.java:96-103`
    (`convertInput`) rejects only an input longer than the modulus's octets,
    and `crypto/encodings/PKCS1Encoding.java:391-394` (`decodeBlock`) checks
    the length of the decoded block, not of the signature;
    `crypto/signers/RSADigestSigner.java:187-247` (`verifySignature`) adds no
    check of its own. So Bouncy Castle accepts the 256-octet form of a
    2052-bit key's signature, which rssig rejects; it rejects the 258-octet
    form as rssig does. The references disagree, so the entry is Observed;
    rejecting more than Bouncy Castle follows the RFC and OpenSSL, and was
    decided without asking (AGENTS.md, "Ask the owner first", PR #285 and
    ALG-T013), as rssig already did.
  - rssig has no check of its own: both decoders (`engine/src/crypto.rs`)
    hand the octets to the `rsa` crate, whose `Signature::try_from` keeps
    their length (rsa 0.9.10 `src/pkcs1v15/signature.rs:34-39`) and whose
    verification fails unless that length is the key's size
    (`src/pkcs1v15.rs:212`).
  - Microsoft documents no rule on an RSA signature's length for
    Authenticode verification; the SignTool page (Sources above) states
    none.
- **Unit tests:** `rsa_signature_of_modulus_length_with_a_leading_zero_verifies`,
  `rsa_signature_shorter_than_the_modulus_fails` and
  `rsa_signature_longer_than_the_modulus_fails` (`tests/cli/pe.rs`);
  `a_2052_bit_signature_is_257_octets_and_no_other_length_verifies`
  (`engine/src/tests/rsa_key_sizes.rs`: both decoders, so where a
  certificate's signature is checked too) and
  `alg_007_fixtures_hold_one_signature_in_three_lengths` (the same file: the
  three fixtures differ in the signature's length alone).
- **Note:** The cases sign with ALG-006's 2052-bit signer, under its root
  and CRL, and the fixtures carry an SpcSpOpusInfo signed attribute whose
  programName is chosen so that the signature starts with a zero octet
  ([manifest](../tests/fixtures/manifest.json)): the short form is then the
  same integer, so it fails for its length alone. Making `verify_spki` read
  the signature as an integer in k octets fails both rejecting cases, and
  making it reject a signature that starts with a zero octet fails the
  leading-zero case (both mutations checked while writing this entry). The
  cases pin a file signer's signature; the unit test pins both decoders,
  `verify_spki` and the certificate's check. A certificate's, a CRL's, a
  timestamp signer's and an RDP signer's signature of another length in a
  file are listed in [alg-t001.md](tasks/alg-t001.md) (ALG-T001).

### ALG-008: An RSA signature's integer is below its modulus

An RSA PKCS#1 v1.5 signature of k octets verifies only when its integer,
the octets read as a big-endian unsigned number, is below the key's modulus
n. One that is not fails, even when it has the residue modulo n of a
signature that verifies: s + n, for such a signature s, gives the same
encoded message when raised to the public exponent modulo n, and fails. A
signature that is not k octets long is
[ALG-007](#alg-007-an-rsa-signature-is-exactly-as-many-octets-as-its-modulus)'s.
Like ALG-007, it holds for every RSA signature rssig verifies: a signer's
over its SignerInfo, a file signer's or a TSA's, and a key's over a CRL
(`verify_spki`), and a key's over a certificate
(`RustCryptoAlgorithm::verify_signature`), whatever the modulus's length,
and the failure has ALG-007's codes: `invalid_signature` at `cms`
("signature error") in a file signer's SignerInfo (CMS-001),
`invalid_timestamp` at `timestamp` in a timestamp token's or
countersignature's ([TSA-002](tsa.md#tsa-002-the-tsas-signature-must-verify)),
and what the `PATH-` and `CRL-` entries make of a certificate's or a CRL's
signature that does not verify.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle), PR #310
- **Pins:** acceptance
- **Sources:**
  - RFC 8017 section 5.2.2 (RSAVP1) takes "s signature representative, an
    integer between 0 and n - 1", and its step 1 reads: "If the signature
    representative s is not between 0 and n - 1, output "signature
    representative out of range" and stop." Section 8.2.2 step 2b: "If
    RSAVP1 outputs "signature representative out of range", output "invalid
    signature" and stop."
  - OpenSSL 3a3f1356 follows it: `ossl_rsa_verify` hands the signature to
    `RSA_public_decrypt` (`crypto/rsa/rsa_sign.c:362-363`), whose
    `rsa_ossl_public_decrypt` fails `RSA_R_DATA_TOO_LARGE_FOR_MODULUS` when
    `BN_ucmp(f, rsa->n) >= 0` (`crypto/rsa/rsa_ossl.c:755-758`).
  - bc-java e03fee0b follows it: `RSADigestSigner` verifies through
    `PKCS1Encoding` over `RSABlindedEngine`
    (`core/src/main/java/org/bouncycastle/crypto/signers/RSADigestSigner.java:32`),
    whose `decodeBlock` calls the engine's `processBlock`
    (`crypto/encodings/PKCS1Encoding.java:392`), which reads the input with
    `RSACoreEngine.convertInput` (`crypto/engines/RSABlindedEngine.java:89`);
    that throws `DataLengthException` when the integer is not below the
    modulus (`crypto/engines/RSACoreEngine.java:118-122`), and
    `verifySignature` returns false on it
    (`crypto/signers/RSADigestSigner.java:202-210`).
  - rssig has no check of its own: both decoders (`engine/src/crypto.rs`)
    hand the octets to the `rsa` crate, whose verification fails when the
    integer is not below the modulus, in the condition that also checks
    ALG-007's length (rsa 0.9.10 `src/pkcs1v15.rs:212`).
  - Microsoft documents no rule on an RSA signature's integer for
    Authenticode verification; the SignTool page (Sources above) states
    none.
- **Unit tests:** `rsa_signature_not_below_the_modulus_fails`
  (`tests/cli/pe.rs`); `a_2052_bit_signature_plus_the_modulus_fails_at_both_checks`
  (`engine/src/tests/rsa_key_sizes.rs`: `verify_spki` and the certificate's
  check) and `alg_008_fixture_holds_the_signature_plus_the_modulus` (the
  same file: the fixture differs from the ALG-007 leading-zero fixture in
  its signature's octets alone, and those hold s + n, which fails over the
  signed attributes that s verifies over).
- **Note:** The cases sign with ALG-006's 2052-bit signer, one under its
  root and CRL and one under `--integrity-only` (POLICY-009): under a
  2052-bit modulus, s + n is below 2^2053 and so always fits in the
  modulus's 257 octets, where under a 2048-bit one it fits in 256 only when
  it is below 2^2048. Removing the comparison with the modulus from the
  `rsa` crate's check (leaving the length check) fails both cases and no
  other, the CLI test, the fixture's unit test and the unit test at
  `verify_spki` and at the certificate's check, as each then accepts s + n (checked while writing
  this entry). The cases pin a file signer's signature; a certificate's, a
  CRL's, a timestamp signer's and an RDP signer's signature not below the
  modulus in a file are listed in
  [alg-t001.md](tasks/alg-t001.md) (ALG-T001).

### ALG-009: An RSA modulus has at most 16384 bits and its exponent at most 64

An RSA key is read when its modulus is odd and has at most 16384 bits, and its
public exponent is odd, from 3 to 2^64 - 1 and below the modulus. It holds for
every use of a key. Any other key fails what it is to verify: a signer's
signature is `invalid_signature`, a CA's key certifies nothing and signs no CRL.

An exponent of 1 is refused, where both references read it: the signature is
then the padded digest itself, which anyone can write.

- **Status:** Decided
- **Decided by:** owner, PR #599 (2027-01-01, ALG-T012, in the question dialog: "16384 bits (Recommended)", "Up to 2^64 - 1 (Recommended)" and, to what such keys may cost, "Leave the counts")
- **Pins:** acceptance
- **Sources:**
  - OpenSSL 3a3f1356 reads 16384 bits (`crypto/rsa/rsa_ossl.c:711`), an exponent below the modulus (`:716-719`) and, over a 3072-bit modulus, of at most 64 bits (`:722-727`); below it, a longer one, which rssig refuses.
  - bc-java e03fee0b reads 16384 bits (`RSAKeyParameters.java:71-75`) and any odd exponent (`:37-40`).
  - Microsoft, [BCRYPT_RSAKEY_BLOB](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_rsakey_blob) (updated 2024-02-22, read 2027-01-01): "As of Windows 10 version 1903, public exponents larger than (2^64 - 1) are no longer supported."
- **Unit tests:** `rsa_keys_are_read_up_to_16384_bits_and_an_exponent_of_64`, `an_exponent_not_below_the_modulus_is_no_short_key` (`engine/src/tests/rsa_key_sizes.rs`), `cas_of_16384_bit_rsa_keys_sign_certificates_and_crls` (`engine/src/tests/crl_signer_figures.rs`).
- **Note:** LIMIT-001 and LIMIT-012 count a check under any key as one; [what that costs](verification-budgets.md#what-the-largest-rsa-keys-cost).
