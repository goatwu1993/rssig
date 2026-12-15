# Algorithm decisions

Numbered decisions behind which algorithms rssig accepts. The entry format,
Status values and how cases name an entry are defined in
[Decision indexes](decisions.md). This index answers one question: **Is this
algorithm acceptable here?** The rule for placing a decision is in
[Which index](decisions.md#which-index).

## Scope

Digest and signature algorithms, SHA-1 and its explicit opt-in, key types and sizes.

## Boundaries

- Where an algorithm sits in CMS is `CMS-`; whether a certificate path is valid is `PATH-`.
- Which algorithms are supported is decided here; what an unusable CRL signature means for revocation is CRL-003, and which error a certificate whose signature algorithm is unsupported reports is PATH-021.
- What bytes a format hashes is the format's own index (PE-001 for an image); whether the digest's algorithm is allowed is here, in every format.
- How an algorithm's OID is read from the file (a DER OID of any length, written as it was) is CMS-016 and PATH-033; whether the algorithm it names is supported is here.
- Under `--signatures any`, an `unsupported_algorithm` or `weak_algorithm` failure is one signature's own and is set aside (POLICY-002); this index decides the failure, not what the policy does with it.

## Sources

- [boundaries.md](boundaries.md)
- [cms-security.md](cms-security.md)
- Microsoft, [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) (Microsoft Learn, `ms.date` 2026-10-28, updated 2026-11-20, read 2026-12-15): "The SignTool sign command requires the file digest algorithm option (/fd) and the time stamp digest algorithm option (/td) during signing and time stamping, respectively. [...] We recommend SHA256. SHA384 and stronger validation require Windows 11 or Windows 10 with the November 2022 update."
- Microsoft, [BlockMap](https://learn.microsoft.com/en-us/uwp/schemas/blockmapschema/element-blockmap) (Microsoft Learn, UWP package block map schema, `ms.date` 2017-04-05, read 2026-12-15).
- RFC 3370 section 3.2 (RSA PKCS #1 v1.5 in CMS), RFC 5754 sections 2 and 3.2 (SHA-2 and RSA with SHA-2 in CMS) and RFC 5758 section 3.2 (ECDSA with SHA-2).

The SignTool page states no rule for verifying a SHA-1 file digest, no minimum RSA key size and no list of signature algorithms, so ALG-001, ALG-002, ALG-004 and ALG-005 are Observed: what rssig does, pinned so that a change shows. The BlockMap page lists the hash methods a block map may name, which settles ALG-003. The references the crypto rules owe a comparison with (OpenSSL 3a3f1356 and bc-java e03fee0b, [decisions.md](decisions.md#entry-format)) were not reachable from the session that numbered this index, so no entry cites a line of either; ALG-T011 does the comparison for ALG-001, ALG-002, ALG-004 and ALG-005.

## Order

Entries are numbered from most to least important, in the tiers of [CRL decisions](crl.md#order): fail-open, availability, result diagnostics; within a tier, Decided entries come before Observed ones. A new entry takes the next free number, whatever its tier.

1. **Fail-open:** a broken rule would accept a digest or a key that is too weak: ALG-001, ALG-002.
2. **Availability:** a broken rule would reject a file signed with an algorithm rssig means to support: ALG-003 to ALG-005.
3. **Result diagnostics:** none yet. The code a rejected algorithm reports is part of each rule above, and its `details.oid` is CMS-016's.

## Index

| ID | Decision | Area | Status | Pins |
|---|---|---|---|---|
| [ALG-001](#alg-001-a-sha-1-content-digest-is-rejected-unless---allow-sha1-is-given) | A SHA-1 content digest is rejected unless `--allow-sha1` is given | SHA-1 | Observed | acceptance |
| [ALG-002](#alg-002-an-rsa-key-below-2048-bits-is-weak_algorithm-even-with---allow-sha1) | An RSA key below 2048 bits is `weak_algorithm`, even with `--allow-sha1` | Key size | Observed | acceptance |
| [ALG-003](#alg-003-the-appx-block-map-hash-method-is-sha-256-sha-384-or-sha-512) | The AppX block map hash method is SHA-256, SHA-384 or SHA-512 | Digests | Decided | acceptance |
| [ALG-004](#alg-004-a-digest-is-sha-1-sha-256-sha-384-or-sha-512-and-any-other-is-unsupported) | A digest is SHA-1, SHA-256, SHA-384 or SHA-512, and any other is unsupported | Digests | Observed | acceptance |
| [ALG-005](#alg-005-a-signature-is-rsa-pkcs1-v15-or-ecdsa-with-the-signers-own-digest-and-any-other-is-unsupported) | A signature is RSA PKCS#1 v1.5 or ECDSA with the signer's own digest, and any other is unsupported | Signatures | Observed | acceptance |

## Tier 1: fail-open

### ALG-001: A SHA-1 content digest is rejected unless `--allow-sha1` is given

The digest a signature carries over the signed content is SHA-1 only when
the caller allows it (`--allow-sha1`, library
`VerifyOptions::allow_sha1`). That digest is the image digest of a PE, the
package digest of an MSI, MSP, CAB or NAVX package, the script
digest of a PowerShell, PowerShell XML, VBScript, JScript or WSF script, and,
for RDP signed settings, which have no format digest, the SignerInfo digest of
the canonical settings. Without the opt-in the verification fails
`weak_algorithm` before the digest is compared: at `image_digest`,
`package_digest` or `script_digest` for the first three, at `cms` for RDP.
With it, the file verifies as it does under SHA-256 and the report names
`sha1` (`digest_algorithm`, and `image_digest`, `package_digest` or
`script_digest` `algorithm`). The opt-in permits a digest and nothing else: a key below 2048
bits is still `weak_algorithm` (ALG-002), no certificate or CRL signature
made with SHA-1 becomes supported (PATH-021, CRL-003), and an MSIX/AppX
package digest and block-map hash never take SHA-1, whatever the opt-in
(ALG-003, ALG-004).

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
    when the opt-in is off), `engine/src/cms.rs` (`verify_signer_inner`:
    RDP's `allow_bare` SignerInfo, "SHA-1 RDP CMS requires --allow-sha1"),
    `src/cli/verify.rs` (the flag).
  - References: not compared (Sources above, ALG-T011).
- **Unit tests:** `cab_sha1_denied`, `cab_sha1_allowed` (`tests/cli/cab.rs`),
  `good_sha1`, `sha1_explicit_opt_in` (`tests/cli/msi.rs`), `navx_sha1_denied`,
  `navx_sha1_allowed`, `powershell_sha1_denied`, `powershell_sha1_allowed`,
  `psxml_sha1_denied`, `psxml_sha1_allowed`, `rdp_sha1_denied`,
  `rdp_sha1_allowed`, `wsh_good_sha1_js`, `wsh_good_sha1_js_allowed`,
  `wsh_good_sha1_vbs`, `wsh_good_sha1_vbs_allowed`, `wsh_good_sha1_wsf` and
  `wsh_good_sha1_wsf_allowed` (each format's CLI test);
  `an_authenticode_signature_names_its_signers_digest_algorithm_alone`
  (`tests/cli/cms_audit.rs`) for the PE image digest refused before CMS-018.
- **Note:** The same opt-in gates three more SHA-1 uses. By the code, and
  pinned by no case (ALG-T001): PE page hashes are `weak_algorithm` at
  `page_hashes` (PE-002's note), but a SignerInfo digest outside RDP is the
  generic `invalid_signature` at `cms` ("SHA-1 requires --allow-sha1"; in a
  timestamp token's or countersignature's SignerInfo, `invalid_timestamp` at
  `timestamp`) and a timestamp's messageImprint is `invalid_timestamp` at
  `timestamp` ("SHA-1 timestamp requires --allow-sha1"), neither of which has the code
  `docs/problems.md` gives a SHA-1 digest (`weak_algorithm`, "allow SHA-1 only
  through the explicit `--allow-sha1` opt-in"): ALG-T010 decides their code. A PE image digest is pinned by the
  signature-policy cases of POLICY-001 and by
  `alg-001-refuses-a-sha1-image-digest-before-cms-018-compares-its-signer`,
  which shows the refusal comes before CMS-018 compares the signer. With the
  opt-in, an Authenticode signature over a SHA-1 content digest verifies only
  when its signer digests with SHA-1 too
  ([CMS-018](cms.md#cms-018-an-authenticode-signature-names-one-digest-algorithm-its-signers)),
  so the SignerInfo message's advice to opt in cannot help an Authenticode
  signer over a SHA-256, SHA-384 or SHA-512 content digest (ALG-T010).

### ALG-002: An RSA key below 2048 bits is `weak_algorithm`, even with `--allow-sha1`

A CMS signature made with an RSA key whose modulus is shorter than 2048 bits
fails `weak_algorithm` at `cms` before the signature is checked, with
`details.key_bits` (the key's) and `details.minimum_key_bits` (2048). The
length is the modulus's bit length, not a multiple of 8 (a 2052-bit key is
accepted: ALG-T004). It holds whatever the mode (`--integrity-only` checks no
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
  - References: not compared (Sources above, ALG-T011).
- **Unit tests:** `independent_signtool` (`tests/cli/msi.rs`: asserts
  `details.key_bits` 1024 and `details.minimum_key_bits` 2048).
- **Note:** The case is an unmodified jsign test resource,
  `msi-independent-signtool.msi` ([msi.md](msi.md)), signed with a 1024-bit
  RSA key. The same minimum applies to a certificate's or CRL's signature, which
  `RustCryptoAlgorithm::verify_signature` fails as an invalid signature, and
  the limbo triage ([limbo.md](limbo.md#fail-open)) rests on the case above for
  `webpki::forbidden-weak-rsa-in-leaf`; no ALG case pins the certificate and CRL
  side (ALG-T001, which lists excessive sizes too).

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
  without the opt-in); the case `alg-003-appx-block-algorithm-allow-sha1` is
  the only pin of the run with it.
- **Note:** The fixture `bad-appx-block-algorithm.msix` is a SHA-256 package
  whose block map says `xmlenc#sha1`; the second case adds `--allow-sha1`,
  which changes nothing. A package signed with a SHA-1 package digest is
  refused earlier, before the block map (ALG-004); no case signs one
  (ALG-T001). That the block map's method must also be the algorithm of the
  signed package digest is the package's rule (APPX-T001).

### ALG-004: A digest is SHA-1, SHA-256, SHA-384 or SHA-512, and any other is unsupported

Every digest algorithm of a SignerInfo, the SignedData's digestAlgorithms, a
format's SpcIndirectData and an RFC 3161 messageImprint is read through one
table (a PE page-hash attribute and an AppX block map have their own, ALG-001
and ALG-003): SHA-1 (only with the opt-in, ALG-001), SHA-256,
SHA-384 and SHA-512. A digest outside it, whether an unassigned OID or a
real algorithm such as SHA-224, SHA-3 or MD5, is `unsupported_algorithm` at
`cms`, with `details.oid` (when the octets are a DER OID that writes back to
exactly them) and `details.oid_value_hex`. One exception to SHA-1's opt-in: an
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
  - References: not compared (Sources above, ALG-T011).
- **Unit tests:** `unsupported_digest` (`tests/cli/pe.rs`,
  `tests/cli/msi.rs`).
- **Note:** The cases give a SignerInfo the digest OID
  `2.16.840.1.101.3.4.2.127`, in the NIST hash arc and unassigned; SHA-224,
  SHA-3 and MD5 have no case (ALG-T001). How an OID that is not minimal or
  not decodable is read is CMS-016's, whose `cms-016-*-is-unsupported` cases
  pin that the same code is reported for a short or wide-arc digest OID.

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
  - References: not compared (Sources above, ALG-T011).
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
