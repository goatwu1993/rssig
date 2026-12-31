# PowerShell format decisions

Numbered decisions that answer one question: **how is a PowerShell file parsed
and hashed for signing?** The script hash, where the signature block may stand
and what its lines look like, the identity the signed content names, which
encodings are read, and when a file counts as unsigned. They hold for both
styles: hash comments (`.ps1`, `.psm1`, `.psd1`) and XML comments (`.ps1xml`),
"PowerShell XML" below. The entry format is defined in
[Decision indexes](decisions.md); what each format key covers is in
[Format indexes](decisions.md#format-indexes).

## Boundaries

- A rule that is the same in every format stays in its subject index (`CMS-`,
  `ALG-`, `TSA-`, `TIME-`, `CRL-`, `PATH-`, `POLICY-`); this index links to it.
  The signer's signature is CMS-001, a malformed SignedData or bytes after it
  CMS-010, nested signatures CMS-013, a SHA-1 digest ALG-001, timestamp controls
  TSA-007, and integrity-only and revocation-disabled runs POLICY-009 and
  POLICY-008.
- Which files are read as PowerShell, and in which style, is `CLI-`
  ([CLI-004](cli.md#cli-004-a-files-format-is-chosen-by-its-magic-then-its-name-then-the-signature-in-its-text)).
- A verified signature says that the text was signed. It does not say that
  PowerShell would run the script or load the XML: [powershell.md](powershell.md)
  and [powershell-xml.md](powershell-xml.md) list what is not checked.

## Sources

- [powershell.md](powershell.md), [powershell-xml.md](powershell-xml.md)
- Microsoft,
  [about_Signing](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_signing)
  (updated 2026-09-21),
  [about_Character_Encoding](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding)
  (updated 2025-09-29),
  [Set-AuthenticodeSignature](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature)
  (updated 2025-03-24) and
  [Hash of the file does not match when running signed PowerShell script](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/signed-powershell-script-fails-hash-mismatch)
  (updated 2026-08-10), called "the hash page" below; and the PowerShell
  [language specification](https://github.com/MicrosoftDocs/PowerShell-Docs/blob/7fc681d1cd5cfb1a3129621e5be5d53fcee80f66/reference/docs-conceptual/lang-spec/chapter-02.md),
  which says that "The creation and use of digital signatures are not covered by
  this specification". All read 2026-12-25. None says which bytes are hashed or
  shows an XML-comment block.
- [PowerShell](https://github.com/PowerShell/PowerShell) (6460b241)
  `engine/parser/tokenizer.cs` and `security/Authenticode.cs` in
  `src/System.Management.Automation/`. It hands the file to Windows, whose script
  SIP is closed source, so it shows no hash.
- Windows-format references ([Sources](decisions.md#sources)): osslsigncode 2.16
  (04c9aa7e) `script.c`; jsign 7.6 (cf5d2ce) `script/SignableScript.java`,
  `script/PowerShellScript.java`, `script/PowerShellXMLScript.java`,
  `SignatureUtils.java` and `verify/FileIntegrityRule.java` in `jsign-core/src/main/java/net/jsign/`; relic 02c54d58
  `lib/authenticode/powershell.go`.

## Order

Entries are numbered from most to least important, in the tiers used by
[CRL decisions](crl.md#order); within a tier, Decided entries come before
Observed ones. A new entry takes the next free number.

1. **Fail-open:** a broken rule could accept text the signature does not cover,
   or a file that can be read in two ways.
2. **Availability:** a broken rule would reject a well-formed signed file.
3. **Result diagnostics:** the error code or stage a consumer matches; both
   outcomes reject.

## Index

| ID | Decision | Status | Pins |
|---|---|---|---|
| [PS-001](#ps-001-the-script-hash-covers-the-decoded-text-before-the-signature-block-as-utf-16le) | The script hash covers the decoded text before the signature block, as UTF-16LE | Decided | acceptance |
| [PS-002](#ps-002-a-file-has-one-signature-block-and-it-ends-the-file) | A file has one signature block, and it ends the file | Observed | acceptance |
| [PS-003](#ps-003-the-signed-content-must-name-the-powershell-sip) | The signed content must name the PowerShell SIP | Observed | acceptance |
| [PS-004](#ps-004-the-blocks-lines-have-one-exact-form) | The block's lines have one exact form | Observed | acceptance |
| [PS-005](#ps-005-text-that-does-not-decode-is-refused) | Text that does not decode is refused | Observed | acceptance |
| [PS-006](#ps-006-powershell-xml-without-a-byte-order-mark-must-be-ascii) | PowerShell XML without a byte order mark must be ASCII | Observed | acceptance |
| [PS-007](#ps-007-a-signed-script-verifies-with-a-sha-256-sha-384-or-sha-512-digest) | A signed script verifies with a SHA-256, SHA-384 or SHA-512 digest | Decided | acceptance |
| [PS-008](#ps-008-utf-8-and-utf-16-text-with-any-line-ends-verifies) | UTF-8 and UTF-16 text with any line ends verifies | Observed | acceptance |
| [PS-009](#ps-009-a-file-without-the-marker-text-is-unsigned) | A file without the marker text is unsigned | Observed | diagnostics |
| [PS-010](#ps-010-a-script-without-a-byte-order-mark-also-verifies-as-windows-1252-text) | A script without a byte order mark also verifies as Windows-1252 text | Decided | acceptance |

## Tier 1: fail-open

### PS-001: The script hash covers the decoded text before the signature block, as UTF-16LE

The script hash is computed over the file's text before its signature block,
encoded as UTF-16LE. A byte order mark is part of that text and is hashed as
U+FEFF, whatever the file's encoding. The CRLF directly before the block's first
line belongs to the block and is left out. Nothing else is changed first: line
ends, spaces and XML count as written. The hash must equal the digest in the
SpcIndirectDataContent; otherwise the result is `script_digest_mismatch` at
`script_digest`, with both digests in `details.digest`.

- **Status:** Decided
- **Decided by:** references agree (osslsigncode, jsign and relic), PR #449
- **Pins:** acceptance
- **Sources:**
  - Microsoft's hash page says only that verification "creates a hash for
    PowerShell script content that doesn't include the signature".
  - jsign `SignableScript.java:249-253` (`computeDigest`) hashes the text
    without the block as UTF-16LE; `PowerShellScript.java:67-70` and
    `PowerShellXMLScript.java:66-69` count the byte order mark in.
  - relic `powershell.go:102-146` (`DigestPowershell`) and osslsigncode
    `script.c:869-890` (`script_digest_convert`) convert UTF-8 to UTF-16LE, its
    mark with it, and hash a UTF-16LE file's own bytes. Both drop the line end
    before the block (`powershell.go:117-125`, `script.c:648-656`).
  - Only jsign reads UTF-16BE (PS-008).
- **Unit tests:** `digest_faults_preserve_signature_math` and
  `xml_digest_faults_preserve_valid_cms_signatures` in
  `engine/src/powershell.rs`;
  `powershell_preserves_stored_bytes_encoding_and_canonical_utf16` and
  `canonical_inputs_pin_bom_line_endings_unicode_offsets_and_rdp_scope_order` in
  `engine/tests/parse_text.rs`.
- **Note:** a file converted between UTF-8 with a byte order mark, UTF-16LE and
  UTF-16BE keeps its script hash, since its text is the same.

### PS-002: A file has one signature block, and it ends the file

The first and the last line of the block each occur once in the file, and the
last ends it. A second block, one of the two lines without the other, either of
them again anywhere in the text, or anything after the block, a comment or a
blank line included, is `invalid_powershell` at `powershell`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's about_Signing: `Set-AuthenticodeSignature` "adds the signature
    to the script file as a comment block at the end of the file". Its language
    specification (section 2.2.1): "A host environment is not required to process
    any text that follows a signature". PowerShell `tokenizer.cs:1133-1144`
    refuses a statement after a line that looks like a block's first: "Executable
    script code found in signature block". None says whether the signature of
    such a file is valid.
  - The references differ. relic (`powershell.go:117-133` and `:183-184`) and
    osslsigncode (`script.c:374-376` and `:837-838`) read the first block and
    neither hash nor report what follows it. jsign hashes it
    (`SignableScript.java:244-253`), so text added after signing fails.
  - Written argument: the script hash ends where the block starts, so text after
    the block would be covered by nothing. rssig does not read PowerShell or
    XML, so it cannot tell a marker line in a string from a real one.
- **Unit tests:** `each_check_of_the_powershell_parser_rejects_alone` in
  `engine/tests/parse_text.rs`.

### PS-003: The signed content must name the PowerShell SIP

The data of the SpcIndirectDataContent has the type SPC_SIPINFO_OBJID
(1.3.6.1.4.1.311.2.1.30) and a value of exactly seven fields: the version 65536,
the identifier 603BCC1F-4B59-4E08-B724-D2C6297EF351, stored as a Windows GUID,
and five integers that are zero. Any other type or value is `malformed_cms` at
`cms`, before the script hash is compared. Both comment styles have this one
identity.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - PowerShell `Authenticode.cs:480` names the identifier: `Guid pwshSIP =
    new("603BCC1F-4B59-4E08-B724-D2C6297EF351")`. Microsoft documents neither the
    version nor the integers.
  - All three references sign with this value: osslsigncode `script.c:181-207`,
    jsign `PowerShellScript.java:93-95` and `PowerShellXMLScript.java:97-99`, relic
    `lib/authenticode/structs.go:154`.
  - None compares it when it verifies: osslsigncode `script.c:279-307` and jsign
    `SignatureUtils.java:217-231` read the digest beside it alone, and relic
    (`powershell.go:227-230`, `structs.go:137-151`) decodes the seven fields and
    looks at no value.
  - Written argument: the identity says what the digest was computed over. A
    signature made for another kind of file is no statement about a script. rssig
    rejects more than the references and nothing they produce.
- **Unit tests:** `each_field_of_the_powershell_sip_identity_is_checked_alone` in
  `engine/src/tests/powershell_fixtures.rs`;
  `malformed_sip_fixtures_are_mathematically_signed` in
  `engine/src/powershell.rs`.
- **Note:** bytes after the CMS object are CMS-010's.

### PS-004: The block's lines have one exact form

Every line of the block is one comment and ends in CRLF, and a CRLF stands before
the first. The comment is `# ` and a value, or in PowerShell XML `<!-- `, a value
and ` -->`. The first value is `SIG # Begin signature block`, the last `SIG # End
signature block`. Between them stands canonical padded base64, at least one line,
each of 4 to 64 characters and a multiple of four, padding on the last alone; it
takes at most 16 MiB, comment marks and line ends included. A PowerShell XML file
with `# SIG #` anywhere is refused too: a file has one style. All are
`invalid_powershell` at `powershell`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's language specification (section 2.2.1) gives the two marker lines
    and "base64 encoded signature blob in multiple single-line-comments", for the
    hash style alone.
  - Departure: its lines may end in CR, LF or CRLF.
  - All three references write this form: osslsigncode `script.c:515-567`, jsign
    `SignableScript.java:216-233`, relic `powershell.go:273-298`.
  - When they read, relic requires CRLF after every line (`:148-156`, `:190`).
    jsign requires it before and after the first marker line and after the last,
    and drops any line end in the payload (`:153-159`, `:196-200`). osslsigncode
    takes LF (`script.c:390-394`). None bounds a line's length.
  - Written argument: the script hash does not cover the block, so a looser form
    would let text there change unseen.
- **Unit tests:** `each_check_of_the_powershell_parser_rejects_alone` in
  `engine/tests/parse_text.rs`;
  `signature_text_bounds_and_base64_canonicalization_are_enforced` in
  `engine/src/powershell.rs`.

### PS-005: Text that does not decode is refused

A file that starts with a UTF-16LE or UTF-16BE byte order mark is UTF-16; any
other is UTF-8, but for a hash-comment script without a mark (PS-010). These are
`invalid_powershell` at `powershell`: bytes that are not valid UTF-8, an odd number of UTF-16 bytes, a lone surrogate, and a NUL
character. UTF-16 with no byte order mark and UTF-32 are refused too: read as
above, their marker lines hold NULs. No byte is replaced or skipped, and the
machine's locale is not read.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's about_Signing: "PowerShell 7.2 and higher supports signed scripts
    for any encoding format". It does not say what a damaged file gives.
  - relic `powershell.go:323-330` (`writeUtf16`) converts through Go runes, and
    jsign `SignableScript.java:109` through a Java `String`: each puts U+FFFD for
    a bad byte. relic and osslsigncode (`script.c:884-888`) hash UTF-16LE bytes
    undecoded.
  - Written argument: with a replacement character, files with different bad
    bytes have one script hash, so a signed file could change and still verify.
    A NUL is no text a script needs, and shows an encoding read wrongly.
- **Unit tests:** `each_check_of_the_powershell_parser_rejects_alone` in
  `engine/tests/parse_text.rs`.
- **Note:** UTF-8 without a byte order mark is PS-008's and PS-010's for a
  hash-comment script and PS-006's for PowerShell XML.

### PS-006: PowerShell XML without a byte order mark must be ASCII

A PowerShell XML file with no byte order mark and any byte outside ASCII is
`invalid_powershell` at `powershell`, whatever encoding its XML declaration names.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's about_Character_Encoding: "Without the BOM, Windows PowerShell
    misinterprets your script as being encoded in the legacy "ANSI" codepage". Its
    hash page has such a script fail on a computer of another locale. Neither
    names PowerShell XML.
  - The references differ. jsign reads it as Windows-1252, "even when encoded in
    UTF-8" (`SignableScript.java:104-107`, `PowerShellXMLScript.java:71-74`); relic
    (`powershell.go:323-330`) and osslsigncode (`script.c:869-883`) read UTF-8.
  - Written choice: the same bytes are two texts with two hashes, and nothing in
    the file says which was signed. rssig does not guess, and ASCII is the same
    text in both.
- **Unit tests:** `each_check_of_the_powershell_parser_rejects_alone` in
  `engine/tests/parse_text.rs`.
- **Note:** one committed file that jsign signed as Windows-1252 is refused by
  this rule.

### PS-010: A script without a byte order mark also verifies as Windows-1252 text

The text of a hash-comment script without a byte order mark has two readings,
UTF-8 and Windows-1252. A signature's digest must equal the script hash (PS-001)
of either; bytes that are not valid UTF-8 have the second alone. The five bytes
the code page leaves undefined are the control characters of their number. No
other code page is tried. When neither matches, `script_digest_mismatch` gives
the hash of the UTF-8 reading if there is one.

- **Status:** Decided
- **Decided by:** owner, PR #557: "Accept by default"
- **Pins:** acceptance
- **Sources:**
  - Microsoft's hash page has a UTF-8 script with "ö, ä, and ü" hashed by "the
    en-US code" where it was signed.
  - Files signed so: `Microsoft.Xrm.Tooling.PackageDeployment.Powershell.psd1` of
    the NuGet package Microsoft.CrmSdk.XrmTooling.PackageDeployment.PowerShell
    4.0.0.179, and `Pester.psm1` of Pester 6.2.0. Both are UTF-8.
  - jsign's `Windows1252Extended.java` gives the five bytes so, after Windows.
  - Departure: the references read UTF-8 alone (PS-008), and refuse these files.
  - Cost: a script signed as UTF-8 can be saved again in Windows-1252 and still
    verify, and a host that reads UTF-8 then sees other text. The marker lines
    are ASCII, so both readings end at the same byte.
- **Unit tests:** `a_script_without_a_byte_order_mark_is_also_windows_1252_text`
  in `engine/tests/parse_text.rs`.
- **Note:** a mark is hashed, so taking it off breaks the signature. PowerShell
  XML keeps to PS-006, and Windows Script Host to WSH-002.

## Tier 2: availability

### PS-007: A signed script verifies with a SHA-256, SHA-384 or SHA-512 digest

A hash-comment script or a PowerShell XML file that meets the entries above
verifies with a script hash in SHA-256, SHA-384 or SHA-512, subject to the CMS,
path, time and revocation rules of the other indexes. The result's format is
`powershell_authenticode` or `powershell_xml_authenticode`, and each signature
reports the hash in `digests.script`.

- **Status:** Decided
- **Decided by:** references agree (osslsigncode, jsign and relic), PR #449
- **Pins:** acceptance
- **Sources:**
  - Microsoft's Set-AuthenticodeSignature: "For PowerShell 7.3, the default is
    SHA256, which is the Windows default hashing algorithm". Its about_Signing
    lists `.ps1`, `.psm1`, `.psd1` and `.ps1xml` among the files whose signature
    PowerShell checks.
  - All three references sign both styles and take the digest algorithm from the
    signed content when they verify: osslsigncode `script.c:279-307`, jsign
    `verify/FileIntegrityRule.java:38-66`, relic `powershell.go:231-246`.
- **Unit tests:** `library_dispatch_and_domain_contract_are_format_specific` and
  `xml_library_dispatch_and_json_use_the_existing_script_contract` in
  `engine/src/powershell.rs`.
- **Note:** the committed files of an independent producer are signed by jsign
  7.6, in both styles; the others are synthetic. None is signed on Windows.

### PS-008: UTF-8 and UTF-16 text with any line ends verifies

A signed file verifies in UTF-8 or UTF-16LE or UTF-16BE with a byte order mark. A
file without one verifies as UTF-8, PowerShell XML only when it is ASCII (PS-006);
a hash-comment script has a second reading (PS-010).
The text before the block may end its lines in CRLF or LF, end without a line
end, or be empty.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's about_Signing: "Before PowerShell 7.2, the script must be saved
    using ASCII or UTF8NoBOM encoding. PowerShell 7.2 and higher supports signed
    scripts for any encoding format". Its hash page says that
    `Set-AuthenticodeSignature` "fails with UnknownError" on UTF-16BE.
  - All three references read UTF-16LE with a mark, and UTF-8 with one or without;
    they differ on PowerShell XML without one (PS-006). Only jsign reads UTF-16BE
    (`SignableScript.java:97-109`); relic (`powershell.go:148-156`) and
    osslsigncode (`script.c:121-147`) know one mark.
  - Written argument: UTF-16BE with a mark decodes to one text only, and its hash
    is that of the same text in UTF-16LE.
- **Unit tests:** `each_check_of_the_powershell_parser_rejects_alone` in
  `engine/tests/parse_text.rs`.

## Tier 3: result diagnostics

### PS-009: A file without the marker text is unsigned

A file that decodes (PS-005, PS-006) is `unsigned` at `powershell` when its text
has no `# SIG #`, or for PowerShell XML no `SIG #`. With that text and no whole
block it is `invalid_powershell` by PS-002 or PS-004, not `unsigned`. So a hash-comment script
that holds only an XML-comment block is `unsigned`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Microsoft's about_Signing: "The comment block begins and ends with `# SIG #`".
    It does not say what PowerShell reports for half a block.
  - The references look for the block's whole first line and call a file without it
    unsigned: relic `powershell.go:176-180`, osslsigncode `script.c:917-930`, jsign
    `SignableScript.java:171-188`, which wants the whole block.
  - Written choice: a file that lost part of its block reads as damaged, as a
    present but malformed signature does in every format
    ([Format indexes](decisions.md#format-indexes)).
- **Unit tests:** `each_check_of_the_powershell_parser_rejects_alone` in
  `engine/tests/parse_text.rs`.
