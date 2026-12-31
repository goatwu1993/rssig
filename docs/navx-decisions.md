# NAVX format decisions

Numbered decisions that answer one question: **how is a NAVX file parsed and
hashed for signing?** The package hash, the envelope around the content and the
signature, the signed content's SIP identity, and when a file counts as
unsigned. The entry format is defined in [Decision indexes](decisions.md); what
each format key covers is in [Format indexes](decisions.md#format-indexes).

## Boundaries

- A rule that is the same in every format stays in its subject index (`CMS-`,
  `ALG-`, `TSA-`, `TIME-`, `CRL-`, `PATH-`, `POLICY-`); this index links to it.
  The signer's signature is CMS-001, a malformed SignedData or data after it
  CMS-010, nested signatures CMS-013, a SHA-1 digest ALG-001, timestamp controls
  TSA-007, and integrity-only and revocation-disabled runs POLICY-009 and
  POLICY-008.
- Which files are read as NAVX is `CLI-` ([CLI-004](cli.md#cli-004-a-files-format-is-chosen-by-its-magic-then-its-name-then-the-signature-in-its-text)), and what
  `parse` reports about one is `INSPECT-`.
- The content is hashed and never unpacked: a verified signature does not say
  that the extension is valid or can be installed ([navx.md](navx.md)).

## Sources

- [navx.md](navx.md)
- Microsoft,
  [Sign an App Package File for Business Central](https://learn.microsoft.com/en-us/dynamics365/business-central/dev-itpro/developer/devenv-sign-extension)
  (updated 2026-12-01, read 2026-12-25), called "Microsoft's signing page"
  below. It signs and verifies an `.app` file with SignTool and says nothing of
  the header, the signature block, the bytes hashed or the SIP identity. A
  search of learn.microsoft.com on 2026-12-25 found no other page that does.
- jsign 7.6 (cf5d2ce), in `jsign-core/src/main/java/net/jsign/`:
  `navx/NAVXFile.java`, `navx/NAVXHeader.java`, `navx/NAVXSignatureBlock.java`
  and `asn1/authenticode/SpcSipInfo.java`. It signs and verifies NAVX.
- AL-Go, `Actions/Sign/SignNavxApp.ps1` at e3bf58b, called "the AL-Go script"
  below: [pull request 2520](https://github.com/microsoft/AL-Go/pull/2520) to a
  Microsoft repository, open and unreviewed on 2026-12-25, so no word of
  Microsoft's. It signs and does not verify. Its author says there that it gives
  "a byte-identical signature value" to the .NET Sign CLI's, and that NavSip.dll,
  Microsoft's signing component, accepts its files.
- osslsigncode 2.16 (04c9aa7e) and relic 02c54d58 do not read NAVX.

Every entry but NAVX-003 is Observed: Microsoft documents none of the rules.
Files Microsoft's build signed were read for NAVX-003 alone, and none is a
fixture.

## Order

Entries are numbered from most to least important, in the tiers used by
[CRL decisions](crl.md#order). A new entry takes the next free number.

1. **Fail-open:** a broken rule could accept a file with bytes the signature
   does not cover, or a signature made for another kind of file.
2. **Availability:** a broken rule would reject a well-formed signed file.
3. **Result diagnostics:** the error code or stage a consumer matches; both
   outcomes reject.

## Index

| ID | Decision | Status | Pins |
|---|---|---|---|
| [NAVX-001](#navx-001-the-package-hash-covers-the-whole-header-and-content) | The package hash covers the whole header and content | Observed | acceptance |
| [NAVX-002](#navx-002-one-signature-block-fills-the-file-from-the-end-of-the-content) | One signature block fills the file from the end of the content | Observed | acceptance |
| [NAVX-003](#navx-003-the-signed-content-must-be-a-version-1-sip-identity-of-any-uuid) | The signed content must be a version 1 SIP identity, of any UUID | Decided | acceptance |
| [NAVX-004](#navx-004-a-signed-navx-file-verifies-with-a-sha-256-sha-384-or-sha-512-digest) | A signed NAVX file verifies with a SHA-256, SHA-384 or SHA-512 digest | Observed | acceptance |
| [NAVX-005](#navx-005-a-file-that-ends-with-its-content-is-unsigned) | A file that ends with its content is unsigned | Observed | diagnostics |
| [NAVX-006](#navx-006-data-after-the-cms-object-is-reported-before-a-changed-content) | Data after the CMS object is reported before a changed content | Observed | diagnostics |

## Tier 1: fail-open

### NAVX-001: The package hash covers the whole header and content

The hash is computed over the file from its first byte to the end of the
content: the 40 header bytes, those of unknown meaning too, and the content. It
must equal the digest in SpcIndirectDataContent; otherwise the result is
`navx_digest_mismatch` at `package_digest`, with the expected and computed
digests in `details.digest`. Only the signature block is left out, and NAVX-002
fixes every byte of it outside the CMS object.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's signing page does not say which bytes are hashed.
  - jsign `NAVXFile.java:109-114` (`computeDigest`) hashes from 0 to the
    signature's offset, 40 plus the content size (`NAVXFile.java:127-129`), when
    it signs and when it verifies.
  - The AL-Go script (`Get-NavxFileInfo`) hashes the same range.
- **Unit tests:** `tampered_payload_preserves_valid_cms_and_changes_only_package_digest`
  in `engine/src/navx.rs`; `cab_and_navx_borrow_container_signature_and_digest_bytes`
  in `engine/tests/parse_core.rs`.
- **Note:** `parse::Navx::authenticode_chunks` gives a library caller the same
  range. The file jsign signed (NAVX-004) holds it against jsign's own hash.

### NAVX-002: One signature block fills the file from the end of the content

A signed file has:

- a 40-byte header with `NAVX` at 0 and at 36, and the content's size, a
  little-endian u32, at 28, which must lie inside the file;
- directly after the content, `NXSB`, the signature, the little-endian u32
  offset of that `NXSB`, and a closing `NXSB` that ends the file.

The signature is not empty. Anything else is `invalid_navx` at `navx`, so no
byte of the file is outside the hash, the signature and these fixed fields. What
the signature holds is not read here: it is one CMS object with no padding, and
anything else is CMS-010's `malformed_cms`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's signing page describes no layout.
  - jsign writes this layout (`NAVXSignatureBlock.java:69-82`, `write`) and
    requires both header markers (`NAVXHeader.java:45-60`), a size inside the
    file (`NAVXFile.java:104-106`) and the opening `NXSB`
    (`NAVXSignatureBlock.java:58-61`). The AL-Go script writes the same layout
    (`Set-NavxSignature`).
  - **Departure from jsign's reader:** it checks neither the offset nor the
    closing `NXSB`, and hands the offset to its CMS reader with the signature
    (`NAVXSignatureBlock.java:63-66`).
  - Written argument: neither the hash nor the signature covers those eight
    bytes, or any byte after them, so a value other than the one a signer
    writes could change unseen. rssig rejects more than jsign reads and nothing
    it writes.
- **Unit tests:** `each_check_of_the_navx_envelope_rejects_alone` and
  `truncations_and_unbounded_content_sizes_fail_closed` in `engine/src/navx.rs`.

### NAVX-003: The signed content must be a version 1 SIP identity, of any UUID

The SignedData must hold an SpcIndirectDataContent whose data type is
SPC_SIPINFO_OBJID (1.3.6.1.4.1.311.2.1.30), and whose SpcSipInfo has version 1,
a UUID of 16 octets and five reserved integers, all zero. Anything else is
`malformed_cms` at `cms`, before any digest is compared. The UUID is compared
with nothing, so a signature whose digest fits is accepted whatever its UUID
names, another format's included.

- **Status:** Decided
- **Decided by:** owner, PR #452 (2026-12-25, in the Claude conversation,
  NAVX-T003): asked "Should rssig accept any UUID in a signed `.app`/`.navx`
  file except those of MSI and scripts?", the owner answered "any uuid". Before,
  only jsign's 12341234-F804-0000-781D-123412341234 was accepted. Decided
  without asking, as rejecting more: a UUID that is not 16 octets is refused.
- **Pins:** acceptance
- **Sources:**
  - Microsoft states no rule for the signed UUID (read 2026-12-25): a signer
    passes "a GUID structure that identifies the subject type"
    ([SIP_SUBJECTINFO](https://learn.microsoft.com/en-us/windows/win32/api/mssip/ns-mssip-sip_subjectinfo)),
    and Windows chooses the SIP from the file
    ([CryptSIPRetrieveSubjectGuid](https://learn.microsoft.com/en-us/windows/win32/api/mssip/nf-mssip-cryptsipretrievesubjectguid)).
  - Microsoft's own files hold no fixed UUID: 718 read, a different value in
    each, likely the signing process's memory
    ([navx.md](navx.md#the-uuid-in-microsofts-files)).
  - jsign signs with 12341234-F804-0000-781D-123412341234
    (`NAVXFile.java:116-125`); its verifier reads no SIP
    (`SignatureUtils.java:217-231`).
  - Microsoft registers NavSip.dll under 36FFA03E-F824-48E7-8E07-4A2DCB034CC7
    ([nav-docker](https://github.com/microsoft/nav-docker) bf78d97
    `generic/Run/HelperFunctions.ps1:518-548`;
    [dotnet/sign](https://github.com/dotnet/sign) 175a96f
    `scripts/UpdateWintrust.ps1:15-24`), and the AL-Go script signs with it. No
    file with it was read.
  - Written argument for reading the rest: every file read and every signer
    here has that type, version and zero integers. jsign, osslsigncode and
    relic sign an MSI, and jsign a Windows Script Host script, with the same
    type and version, so the UUID alone told those signatures from this
    format's.
- **Unit tests:** `each_field_of_the_navx_sip_identity_is_checked` in
  `engine/src/navx.rs`.

## Tier 2: availability

### NAVX-004: A signed NAVX file verifies with a SHA-256, SHA-384 or SHA-512 digest

A file in the layout of NAVX-002, with a matching package hash in SHA-256,
SHA-384 or SHA-512, verifies, subject to the CMS, path, time and revocation
rules of the other indexes; which digests rssig knows is ALG-004's, and SHA-1
ALG-001's. The result's format is `navx_authenticode`, and each
signature reports the hash in `digests.package`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's signing page signs with `/fd SHA256` and names no other digest.
  - jsign takes the digest algorithm from the signed content when it verifies
    (`verify/FileIntegrityRule.java:37-67`). The AL-Go script signs with these
    three digests.
- **Unit tests:** `explicit_api_returns_serialized_domain_errors` in
  `engine/src/navx.rs`.
- **Note:** one committed file is signed by an independent producer, jsign 7.6;
  the others are synthetic. NAVX-T002 asks for more.

## Tier 3: result diagnostics

### NAVX-005: A file that ends with its content is unsigned

A file whose header passes NAVX-002 and whose content runs exactly to the end of
the file is `unsigned` at `navx`. With any byte after the content, the file has
a signature block, and one that breaks NAVX-002 is `invalid_navx`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Microsoft's signing page does not say how an unsigned file looks.
  - jsign `NAVXSignatureBlock.java:47-52` (`read`) reads no signature when
    nothing follows the content, and fails on any other start than `NXSB`. The
    AL-Go script (`Get-NavxFileInfo`) does the same.
- **Unit tests:** `cab_and_navx_have_typed_structural_errors_without_verification`
  in `engine/tests/parse_core.rs`.

### NAVX-006: Data after the CMS object is reported before a changed content

A byte after the CMS object in the signature block, zero or not, is rejected
(CMS-010). A file with such a byte and a changed content too is `malformed_cms` at `cms`, without `details`, not
`navx_digest_mismatch`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - jsign adds no padding (`NAVXSignatureBlock.java:69-82`), and has no such
    order: its reader ignores what follows the object
    (`NAVXSignatureBlock.java:63-66`).
  - Written choice: the expected digest is read from the CMS object, so the
    object's bounds are settled before the digest is used. CAB-005 orders a
    cabinet's the same way.
- **Unit tests:** `parsed_cab_and_navx_do_not_bypass_integrity_or_trust_checks`
  in `engine/tests/parse.rs`.
