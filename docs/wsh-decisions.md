# WSH format decisions

Numbered decisions that answer one question: **how is a Windows Script Host
file parsed and hashed for signing?** The hashed text and the position of the
signature, the encodings, the signature block of each comment style, the
layout of a `.wsf`, the signed content's SIP data, encoded scripts, and when a
script counts as unsigned. The entry format is defined in
[Decision indexes](decisions.md); what each format key covers is in
[Format indexes](decisions.md#format-indexes).

## Boundaries

- A rule that is the same in every format stays in its subject index (`CMS-`,
  `ALG-`, `TSA-`, `TIME-`, `CRL-`, `PATH-`, `POLICY-`); this index links to it.
  The signer's signature is CMS-001, a malformed SignedData and bytes after it
  CMS-010, nested signatures CMS-013, a SHA-1 digest ALG-001, timestamp
  controls TSA-007, and integrity-only and revocation-disabled runs POLICY-009
  and POLICY-008.
- Which files are read as a script, and in which style, is `CLI-`
  ([CLI-004](cli.md#cli-004-a-files-format-is-chosen-by-its-magic-then-its-name-then-the-signature-in-its-text)). PowerShell scripts are `PS-`.
- A verified signature says that the stored text was signed. It does not say
  what the script does, that a host would run it, or that a file it includes is
  signed: [wsh.md](wsh.md).

## Sources

- [wsh.md](wsh.md)
- Microsoft, all read 2026-12-25:
  [Digitally Signing Scripts](https://learn.microsoft.com/en-us/previous-versions/tn-archive/ee176795(v=technet.10))
  (dated 2009-10-22), called "the scripting guide" below, which prints a signed
  VBScript's block;
  [Providing a Secure eXPerience](https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/scripting-articles/ms974604(v=msdn.10))
  (dated 2006-06-30), "the WSH 5.6 article";
  [New Code-Signing Features Protect Against Malicious Scripts](https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/scripting-articles/bb985985(v=msdn.10))
  (dated 2008-02-26), "the signing article"; and
  [Signing a Script](https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/scripting-articles/yzdhczk3(v=vs.84))
  (dated 2015-07-17). None says which bytes are hashed.
- jsign 7.6 (cf5d2ce), `SignableScript.java`, `WSHScript.java`, `VBScript.java`,
  `JScript.java` and `WindowsScript.java` in
  `jsign-core/src/main/java/net/jsign/script/`: the one reference that signs
  and reads all three styles.
- osslsigncode 2.16 (04c9aa7e) `script.c` reads a `.js` alone, as a PowerShell
  script with other comment marks. relic (02c54d58)
  `lib/authenticode/powershell.go:54-62` reads none of these files.

## Order

Entries are numbered from most to least important, in the tiers used by
[CRL decisions](crl.md#order); within a tier, Decided entries come before
Observed ones. A new entry takes the next free number.

1. **Fail-open:** a broken rule could accept text the signature does not
   cover, or a script outside the supported profile.
2. **Availability:** a broken rule would reject a well-formed signed script, or
   let its reading run on without a bound.
3. **Result diagnostics:** the error code or stage a consumer matches; both
   outcomes reject.

## Index

| ID | Decision | Status | Pins |
|---|---|---|---|
| [WSH-002](#wsh-002-text-that-does-not-decode-one-way-only-is-refused) | Text that does not decode one way only is refused | Decided | acceptance |
| [WSH-005](#wsh-005-a-signed-wsf-is-a-job-or-a-package-whose-last-job-ends-in-the-signature) | A signed WSF is a job, or a package whose last job ends in the signature | Decided | acceptance |
| [WSH-006](#wsh-006-the-signed-content-names-the-sip-of-the-style) | The signed content names the SIP of the style | Decided | acceptance |
| [WSH-001](#wsh-001-the-script-hash-covers-the-text-and-the-position-of-the-signature) | The script hash covers the text and the position of the signature | Observed | acceptance |
| [WSH-003](#wsh-003-a-script-holds-one-signature-block-in-its-exact-framing) | A script holds one signature block in its exact framing | Observed | acceptance |
| [WSH-004](#wsh-004-a-script-holds-the-signature-marks-of-its-own-style-alone) | A script holds the signature marks of its own style alone | Observed | acceptance |
| [WSH-007](#wsh-007-a-signed-script-verifies-with-a-sha-256-or-sha-384-or-sha-512-digest) | A signed script verifies with a SHA-256 or SHA-384 or SHA-512 digest | Observed | acceptance |
| [WSH-008](#wsh-008-an-encoded-script-verifies-by-its-stored-text) | An encoded script verifies by its stored text | Observed | acceptance |
| [WSH-009](#wsh-009-a-script-verifies-in-each-encoding-its-bytes-name) | A script verifies in each encoding its bytes name | Observed | acceptance |
| [WSH-010](#wsh-010-a-wsf-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused) | A WSF whose namespaces and attributes cost too much to read is refused | Observed | acceptance |
| [WSH-012](#wsh-012-a-wsf-for-which-the-parser-would-reserve-over-288-mib-is-refused) | A WSF for which the parser would reserve over 288 MiB is refused | Observed | acceptance |
| [WSH-011](#wsh-011-a-script-with-no-part-of-a-signature-block-is-unsigned) | A script with no part of a signature block is unsigned | Observed | diagnostics |

## Tier 1: fail-open

### WSH-002: Text that does not decode one way only is refused

A byte order mark names UTF-8, UTF-16LE or UTF-16BE. Without one a `.wsf` is
UTF-8, and a VBScript or JScript is ASCII. In a script whose style is chosen
(WSH-011), these are `invalid_wsh` at `wsh`, signed or not: a byte outside ASCII
in a VBScript or JScript without a mark, invalid UTF-8, an odd number of bytes or
an unpaired surrogate in UTF-16, a NUL, and a file over 64 MiB (over 128 MiB,
the command line's LIMIT-005 decides first). An XML declaration selects no other
encoding.

- **Status:** Decided
- **Decided by:** owner, PR #509: "Keep refusing" text beyond ASCII without a mark
- **Pins:** acceptance
- **Sources:**
  - Microsoft's pages name no encoding.
  - jsign `SignableScript.java:93-109` reads a VBScript or JScript without a mark
    as UTF-8 from its command line, which names no encoding, and as Windows-1252
    when told `UTF-8`, as its Ant task is by default (`JsignTask.java:100`). That
    "mimics the behavior of the Windows MultiByteToWideChar function used by
    signtool to decode .vbs and .js files" (`Windows1252Extended.java`). A `.wsf`
    is UTF-8. It replaces what does not decode.
  - osslsigncode `script.c:771-780` hashes U+FFFD for each byte of a `.js` that
    `utf.c:75-172` cannot decode.
  - Written argument: jsign signs the same bytes as two texts, and nothing in the
    file says which. Were a match of either enough, anyone could strip a UTF-8
    mark, which is not hashed, and a host would read other text. No page of
    Microsoft's confirms what jsign says of signtool.
  - The 64 MiB are rssig's own bound ([parser-bounds.md](parser-bounds.md)).
- **Unit tests:** `each_check_of_the_wsh_parser_rejects_alone` in
  `engine/tests/parse_text.rs`;
  `resource_limits_reject_before_base64_or_xml_allocation` in
  `engine/src/wsh.rs`.

### WSH-005: A signed WSF is a job, or a package whose last job ends in the signature

A signed `.wsf` is XML of at most 100,000 nodes, without a DTD. Unless it opens
with `<?XML`, in any letter case, what stands between a `<script>` tag and the
next `</script>` is not read, so it may hold `<` and `&`; if an end tag spelled
otherwise comes first, that script and any later one are read. The parser
also reads some that XML 1.0 refuses (BUILD-T066).

The root is a `job`, with no `job` inside it, or a `package`, whose every `job`
is its child, all in no namespace. The file has one `signature` element, in no
namespace and without attributes: the last child element of the last job, which
is the block of WSH-003 itself, directly before the file's last `</job>`.
Anything else is `invalid_wsh` at `wsh`, such as a block in CDATA, a comment or
a script.

- **Status:** Decided
- **Decided by:** owner, PR #509: "Accept both as documented"
- **Pins:** acceptance
- **Sources:**
  - Microsoft's
    [`<script>`](https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/windows-scripting/dzfdccyf(v=vs.84))
    (read 2026-12-30): "If XML validation is not enabled, the XML parser ignores
    all lines inside the `<script>` element"; `<?XML?>` enables it. Its example is
    a `<package>` of two jobs.
  - Microsoft conflicts with itself on the place: the WSH 5.6 article has a
    `<signature>` element, the signing article a comment after `</job>`.
  - jsign `WindowsScript.java:87-89` puts the block before the last `</job>`,
    whatever the jobs, and parses no XML.
  - Written argument: a host reads the elements and a hash the text, so rssig
    accepts only a file where both find the same block.
- **Unit tests:** `each_check_of_a_wsf_layout_rejects_alone` in
  `engine/tests/parse_text.rs`;
  `a_dtd_and_a_document_of_over_100_000_nodes_are_refused` in
  `engine/src/parse/xml.rs`.

### WSH-006: The signed content names the SIP of the style

The SignedData holds an SpcIndirectDataContent whose data type is
SPC_SIPINFO_OBJID (1.3.6.1.4.1.311.2.1.30), with seven values: the version 1,
the style's UUID, and five zeros. The UUIDs, as stored, are in
[wsh.md](wsh.md#sip-checks-and-json). Anything else, such as the UUID of another
style, is `malformed_cms` at `cms`, before the hash is compared.

- **Status:** Decided
- **Decided by:** owner, PR #509: "Keep refusing" what osslsigncode signs
- **Pins:** acceptance
- **Sources:**
  - Microsoft's scripting guide prints a signed VBScript. Its block decodes to
    this type, version 1, `4EF02916-9927-B54D-8FE5-ACE10F17EBAB` and five zeros.
  - jsign `VBScript.java:93`, `JScript.java:93` and `WindowsScript.java:93`: the
    same three UUIDs and version.
  - signify (60fa494) `docs/authenticode_files.rst` lists the three GUIDs for
    `wshext.dll`.
  - osslsigncode `script.c:181-206` (`script_spc_sip_info_get`) signs a `.js`
    with PowerShell's UUID and version 65536, which rssig refuses. It finds
    a digest mismatch in a `.js` that jsign signed. No reference compares these
    values when it verifies.
  - Written argument: they say how the digest beside them was made, and
    PowerShell's leaves out the position (WSH-001). osslsigncode signs a `.ps1`
    and a `.js` of one text with the same identifier and digest, so accepting its
    `.js` would let anyone move the signature of the one to the other.
- **Unit tests:** `each_part_of_a_scripts_sip_data_is_checked_alone` in
  `engine/src/wsh.rs`.

### WSH-001: The script hash covers the text and the position of the signature

The script hash is computed over the decoded text without its byte order mark
and its signature block, as UTF-16LE, and then the position of the block: the
number of UTF-16 code units before it, as four little-endian bytes. The CRLF
before the block goes with the block. Nothing is normalized, so line endings,
white space and the text of a `.wsf` after the block all count. It must equal
the digest in SpcIndirectDataContent; otherwise the result is
`script_digest_mismatch` at `script_digest`, with both digests in
`details.digest`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's signing article: "any change to the script text or encrypted
    hash will result in a failure of the hash comparison". It names neither the
    encoding nor the position.
  - jsign `WSHScript.java:72-86` (`computeDigest`): the same bytes.
  - osslsigncode `script.c:869-890` (`script_digest_convert`) hashes a `.js` as
    UTF-16LE without the position, as it does a PowerShell script. A `.js` it
    signs fails WSH-006 first.
  - Written choice: jsign followed for a `.js` too. It signs one as a JScript,
    where osslsigncode names PowerShell's SIP (WSH-006), so its hash is no
    evidence for this one.
- **Unit tests:** `wsh_preserves_text_and_hashes_the_insertion_position` and
  `canonical_inputs_pin_bom_line_endings_unicode_offsets_and_rdp_scope_order` in
  `engine/tests/parse_text.rs`;
  `mutated_text_preserves_cms_and_wrong_sips_preserve_signature_math` and
  `independent_mutations_preserve_valid_cms_signatures` in `engine/src/wsh.rs`.
- **Note:** the independently signed scripts of WSH-007 to WSH-009 hold these bytes
  against jsign's own hash. No file signed on Windows is committed.

### WSH-003: A script holds one signature block in its exact framing

The block is a CRLF, the begin line, one or more payload lines and the end line,
each ended by CRLF:

| Style | Begin | Payload prefix | End |
|---|---|---|---|
| VBScript | `'' SIG '' Begin signature block` | `'' SIG '' ` | `'' SIG '' End signature block` |
| JScript | `// SIG // Begin signature block` | `// SIG // ` | `// SIG // End signature block` |
| WSF | `<signature>` | `** SIG ** ` | `</signature>` |

A payload line holds 4 to 64 characters, a multiple of four, and the lines
together canonical padded base64. With prefixes and line ends they take at most
16 MiB. Begin and end occur once
each. In a VBScript or JScript nothing follows the block. Anything else is
`invalid_wsh` at `wsh`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's scripting guide prints a VBScript block in these markers, with 44
    characters a line, "appended to the end of the file as a set of comments".
  - jsign `SignableScript.java:153-159` finds a block by the same markers and
    CRLFs, wherever it stands, and takes any line length.
  - osslsigncode `script.c:632-672` ends the text of a `.js` at the first begin
    line, and `script.c:352-393` stops reading at the end line.
  - Written argument: rssig rejects more than both, since text after the block,
    or a second block, has two readings.
- **Unit tests:** `each_check_of_the_wsh_parser_rejects_alone` in
  `engine/tests/parse_text.rs`; `truncated_blocks_and_encodings_fail_closed` and
  `resource_limits_reject_before_base64_or_xml_allocation` in
  `engine/src/wsh.rs`.

### WSH-004: A script holds the signature marks of its own style alone

A script is read in one style, which its name or its marks choose ([CLI-004](cli.md#cli-004-a-files-format-is-chosen-by-its-magic-then-its-name-then-the-signature-in-its-text)). It is `invalid_wsh` at `wsh` when its text holds, anywhere,
the payload prefix of another WSH style, its last space left out, `# SIG #` or
`<!-- SIG #`: in a comment, in a string, or as a whole block. So a VBScript that
is signed soundly and named `.js` is refused, not read as unsigned.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's WSH 5.6 article gives each kind of file its own form: "comment
    blocks at the end of .vbs and .js files" and "a <signature> element in wsf
    files". It says nothing of a file with two.
  - jsign takes the style from the file's name
    (`spi/VBScriptSignableProvider.java:37`) and looks for no other
    (`SignableScript.java:181-188`): another style's block is text to it, and
    hashed.
  - Written argument: two tools, or one tool under two names, would find
    different signatures in such a file. rssig refuses what it cannot read one
    way, and a script that only mentions a mark is refused with it.
- **Unit tests:** `each_check_of_the_wsh_parser_rejects_alone` in
  `engine/tests/parse_text.rs`; `mixed_wsh_styles_fail_as_they_did` in
  `engine/src/format.rs`; `library_dispatch_and_serialized_domain_contract` in
  `engine/src/wsh.rs`.

## Tier 2: availability

### WSH-007: A signed script verifies with a SHA-256 or SHA-384 or SHA-512 digest

A VBScript, JScript or WSF that meets the entries above, with a matching script
hash in SHA-256, SHA-384 or SHA-512, verifies, subject to the CMS, path, time
and revocation rules of the other indexes. The result's format is
`vbscript_authenticode`, `jscript_authenticode` or `wsf_authenticode`, and each
signature reports the hash in `digests.script`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's signing article: tools "such as ChkTrust.EXE and SignCode.EXE
    can be used on .VBS, .JS, and .WSF files". It names no digest algorithm; the
    scripting guide's example has MD5, which rssig does not support.
  - jsign `SignableScript.java:256-263` (`createIndirectData`) signs all three
    with the algorithm it is asked for.
  - The algorithms are those of `ALG-`; nothing in a script's framing names one.
- **Unit tests:** `library_dispatch_and_serialized_domain_contract` in
  `engine/src/wsh.rs`.
- **Note:** one independent producer, jsign 7.6, signed a committed script of each
  style, with SHA-256; the others are synthetic.

### WSH-008: An encoded script verifies by its stored text

A `.vbe` is read and hashed as a VBScript and a `.jse` as a JScript, with the
encoded text as the text and the same markers, SIP data and result format.
Nothing is decoded or judged, so a script whose encoding is broken verifies when
its signature does.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's
    [Script Encoder Syntax](https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/scripting-articles/xw61tsx7(v=vs.84)):
    "Recognized file extensions are .js and .vbs, which are changed to .jse and
    .vbe, respectively, after encoding". The WSH 5.6 article: signing covers "all
    file formats supported by WSH, so .vbs, .vbe, .js, .jse and .wsf file types are
    covered". No page says how an encoded script is hashed.
  - jsign `VBScriptSignableProvider.java:37` and `JScriptSignableProvider.java:37`
    sign a `.vbe` as a `.vbs` and a `.jse` as a `.js`.
  - Written argument: the signature covers the bytes a host reads, encoded or
    not. The encoding "only prevents casual viewing"
    ([Script Encoder Overview](https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/scripting-articles/d14c8zsc(v=vs.84))),
    so decoding it would add no check.
- **Unit tests:** `independent_mutations_preserve_valid_cms_signatures` in
  `engine/src/wsh.rs`.
- **Note:** the committed scripts hold synthetic text in the encoder's shape, not
  the output of `screnc.exe`.

### WSH-009: A script verifies in each encoding its bytes name

A script of any style verifies in UTF-8, UTF-16LE or UTF-16BE with a byte order
mark, non-ASCII text included, and a `.wsf` in UTF-8 without one. The mark is
not hashed (WSH-001), and the block is written in the file's encoding.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's pages name no encoding.
  - jsign `SignableScript.java:97-109` takes the same three marks, and
    `WSHScript.java:67-69` (`isByteOrderMarkSigned`) leaves the mark out of the
    hash. Its `isUTF8AutoDetected` ("Tells if Windows automatically detects
    bom-less UTF-8 encoded files of this type") is true for a `.wsf` and false
    for the other two.
  - Written argument: each of these decodes to one text only, which WSH-002 asks.
- **Unit tests:** `each_check_of_the_wsh_parser_rejects_alone` in
  `engine/tests/parse_text.rs`.

### WSH-010: A WSF whose namespaces and attributes cost too much to read is refused

A `.wsf` is read as XML before its signature is. It is refused before that when
reading it would take more XML steps, counted as
[APPX-015](appx-decisions.md#appx-015-xml-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused)
says, than 1,048,576 and 16 for each octet of its text as UTF-8: `invalid_wsh` at `wsh`, under
either signature policy and with integrity only, whatever its signature holds.
A script WSH-005 leaves unread takes none.
One element may have about 1,550 attributes where no namespace is declared, and
about 900 with the prefix `xml`. A script that opens with
`<?XML version="1.0" standalone="yes" ?>`, in capitals, is read.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft states no limit on the pages read ([quoted](parser-bounds.md#why-16-steps-an-octet)).
    [<?XML?> Element](https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/windows-scripting/ha27d40x(v=vs.84))
    (updated 2021-10-22, read on 2026-12-24) gives the opening above and says "This declaration must be the first element in the file".
  - jsign cf5d2ce finds the last `</job>` and parses no XML
    (`jsign-core/src/main/java/net/jsign/script/WindowsScript.java:88`).
    osslsigncode 04c9aa7e (`script.c:24-34`) and relic 02c54d58 read no `.wsf`.
  - Written argument: the figures are APPX-015's, as the parser is the same. The cost is
    the more exposed here, since nobody need sign the file:
    on main at f33acaf one of 1.5 MB, whose signature does not parse, took 11 s.
  - The limit has its own entry by the [Boundaries](limit.md#boundaries) of the LIMIT index,
    which gives a format's XML limits to the format.
- **Unit tests:** those of `engine/src/parse/xml.rs`.

### WSH-012: A WSF for which the parser would reserve over 288 MiB is refused

A `.wsf` that has a signature block and more than 4,194,304 `<` and `=` together, wherever they stand, is refused
before it is read as XML, as
[APPX-017](appx-decisions.md#appx-017-xml-for-which-the-parser-would-reserve-over-288-mib-is-refused)
says of a package's XML: `invalid_wsh` at `wsh`, whatever its signature holds. One
under 4 MiB never is. One without a block is not read as XML (WSH-011).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - The pages and references of WSH-010, which state or set no limit.
  - Written argument: the figure is APPX-017's, as the parser is the same. The abort is the more
    exposed here, since a `.wsf` may have 64 MiB and nobody need sign it: a comment of
    64,000,000 `=` asked for 4.6 GB. At 64 MiB the limit allows
    one of the two characters in 16 octets, and
    [the scripts of over 4 MiB measured](parser-bounds.md#what-the-parser-reserves) have one in 41 at most.
- **Unit tests:** `wsh_012_a_script_of_equals_signs_does_not_abort_a_limited_process` in
  `tests/cli/wsh.rs`, and those of APPX-017.

## Tier 3: result diagnostics

### WSH-011: A script with no part of a signature block is unsigned

A script that decodes (WSH-002) is `unsigned` at `wsh` when its text holds no
mark of another style (WSH-004) and none of its own: no begin or end marker and
no payload prefix, its last space left out. One that holds only a part of a
block is `invalid_wsh`. An unsigned `.wsf` is not read as XML, so `unsigned`
does not say that it is well formed. The library's `verify_wsh` takes no name:
it chooses the style by the payload prefix, and a script with none is `unsigned`
before it is decoded, whatever else it holds.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Microsoft's
    [Signing a Script](https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/scripting-articles/yzdhczk3(v=vs.84)):
    "Signing a script writes a digital signature block of comments in a script".
    It does not say what a host makes of half a block.
  - jsign `SignableScript.java:171-188` reads a script with no whole block as
    unsigned.
  - Written choice: a file that lost a part of its block reads as damaged, as a
    present but malformed signature does in every format
    ([Format indexes](decisions.md#format-indexes)).
- **Unit tests:** `each_check_of_the_wsh_parser_rejects_alone` and
  `text_parser_errors_and_unsupported_scope_details_are_typed` in
  `engine/tests/parse_text.rs`;
  `without_a_name_a_script_with_no_payload_prefix_is_unsigned` in
  `engine/src/wsh.rs`.
