# CAB format decisions

Numbered decisions that answer one question: **how is a CAB file parsed and
hashed for signing?** The cabinet hash and what it leaves out, where the
signature lies, the supported header, reserve and table layout, the signed
content's data type and framing, and when a cabinet counts as unsigned. The
entry format is defined in [Decision indexes](decisions.md); what each format
key covers is in [Format indexes](decisions.md#format-indexes).

## Boundaries

- A rule that is the same in every format stays in its subject index (`CMS-`,
  `ALG-`, `TSA-`, `TIME-`, `CRL-`, `PATH-`, `POLICY-`); this index links to it.
  The signer's signature is CMS-001, a malformed SignedData CMS-010, nested
  signatures CMS-013, a SHA-1 digest ALG-001, timestamp controls TSA-007, and
  integrity-only and revocation-disabled runs POLICY-009 and POLICY-008.
- What `parse` reports about a cabinet is `INSPECT-`; a cabinet inside an MSI
  or MSP is a stream of that file, hashed as `MSI-` says and not parsed.
- Supported layouts are not Windows policy parity: [cab.md](cab.md) lists what
  is rejected. The file entries' ranges are checked, and the compressed data and
  its checksums are hashed but not interpreted.

## Sources

- [cab.md](cab.md)
- Microsoft, [Microsoft Cabinet Format](https://learn.microsoft.com/en-us/previous-versions/bb417343(v=msdn.10))
  (learn.microsoft.com, page dated 2013-11-19, updated 2021-12-02; read
  2026-12-02, 2026-12-08 and 2026-12-24), called "Microsoft's format page"
  below. It describes the container and the space reserved for a signature. It
  says nothing about how a cabinet is hashed for signing or what the reserve
  then holds. [MS-CAB] itself is listed only as an archived PDF on
  [[MS-OXPROTLP]: Archive Documents](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprotlp/5641c1b2-35ed-4542-9058-a07ccab5b0a1).
- Windows-format references ([Sources](decisions.md#sources)): osslsigncode 2.16
  (04c9aa7e) `cab.c`; jsign 7.6 (cf5d2ce) `MSCabinetFile.java`,
  `CFHeader.java`, `CFReserve.java` and `CABSignature.java` in
  `jsign-core/src/main/java/net/jsign/mscab/`; relic 02c54d58
  `lib/cabfile/cabfile.go`, `lib/cabfile/structs.go` and
  `lib/authenticode/cabfile.go`.
- Tiebreaker where those three do not settle CAB-008:
  [libmspack](https://github.com/kyz/libmspack) (37cee20c)
  `libmspack/mspack/cabd.c`.

## Order

Entries are numbered from most to least important, in the tiers used by
[CRL decisions](crl.md#order); within a tier, Decided entries come before
Observed ones. A new entry takes the next free number.

1. **Fail-open:** a broken rule could accept a cabinet with bytes the
   signature does not cover, or a layout outside the supported profile.
2. **Availability:** a broken rule would reject a well-formed signed cabinet.
3. **Result diagnostics:** the error code or stage a consumer matches; both
   outcomes reject.

## Index

| ID | Decision | Status | Pins |
|---|---|---|---|
| [CAB-001](#cab-001-the-cabinet-hash-covers-every-byte-but-the-checksum-field-the-cabinet-index-and-the-signatures-own-header-fields) | The cabinet hash covers every byte but the checksum field, the cabinet index and the signature's own header fields | Decided | acceptance |
| [CAB-002](#cab-002-nothing-follows-the-signature) | Nothing follows the signature | Decided | acceptance |
| [CAB-003](#cab-003-only-a-single-version-13-cabinet-with-the-20-byte-signature-reserve-and-contiguous-tables-is-supported) | Only a single version 1.3 cabinet with the 20-byte signature reserve and contiguous tables is supported | Observed | acceptance |
| [CAB-004](#cab-004-the-signed-content-must-name-the-cab-data-type) | The signed content must name the CAB data type | Observed | acceptance |
| [CAB-005](#cab-005-at-most-seven-zero-bytes-follow-the-cms-object) | At most seven zero bytes follow the CMS object | Observed | acceptance |
| [CAB-006](#cab-006-a-signed-cabinet-verifies-with-a-sha-256-sha-384-or-sha-512-digest) | A signed cabinet verifies with a SHA-256, SHA-384 or SHA-512 digest | Decided | acceptance |
| [CAB-007](#cab-007-a-cabinet-with-no-per-cabinet-reserve-or-an-empty-signature-in-it-is-unsigned) | A cabinet with no per-cabinet reserve, or an empty signature in it, is unsigned | Observed | diagnostics |
| [CAB-008](#cab-008-an-unsigned-cabinets-tables-are-walked-before-it-is-reported-unsigned) | An unsigned cabinet's tables are walked before it is reported unsigned | Observed | diagnostics |

## Tier 1: fail-open

### CAB-001: The cabinet hash covers every byte but the checksum field, the cabinet index and the signature's own header fields

The cabinet hash is computed over, in order: the four bytes `MSCF`; header
bytes 8 to 33 (`cbCabinet` to `setID`); the four bytes at 56 to 59, the end of
the signature reserve, which CAB-003 requires to be zero; and every byte from
the folder table at 60 to `cbCabinet`. It must equal the digest in
SpcIndirectDataContent; otherwise the result is `cab_digest_mismatch` at
`package_digest`, with the expected and computed digests in `details.digest`.
Left out are `reserved1` (4 to 7), `iCabinet` (34 and 35), the reserve sizes
(36 to 39), the reserve's first 16 bytes (40 to 55), which locate the
signature, and the signature. CAB-003 and CAB-002 fix the value of each of
those header bytes, so none can change unseen.

- **Status:** Decided
- **Decided by:** references agree (osslsigncode, jsign and relic), PR #415
- **Pins:** acceptance
- **Sources:**
  - Microsoft's format page documents no hash. Its fields name the bytes left
    out: `reserved1` "Reserved field, set to zero", `iCabinet` "Sequential
    number of this cabinet in a multi-cabinet set".
  - osslsigncode `cab.c:198-291` (`cab_digest_calc`): bytes 0 to 3, 8 to 33 and
    56 to 59, the folder entries, then the rest up to the signature.
  - relic `cabfile.go:111-144` (`Digest`) and `structs.go:76-90` (`sigBlob`,
    "skipped fields: Reserved1, CabNumber"): the same bytes, `SigUnknown3`
    being 56 to 59.
  - jsign `MSCabinetFile.java:134-163` (`computeDigest`),
    `CFHeader.java:242-275` (`headerDigestUpdate`) and `CFReserve.java`
    (`digest`): the same header fields, then `iCabinet` and the length of the
    reserve's first structure where the other two hash bytes 56 to 59. In the
    layout CAB-003 accepts, both are four zero bytes.
- **Unit tests:** `digest_faults_preserve_valid_cms_and_signature_faults_preserve_digest`
  in `engine/src/cab.rs`; `cab_and_navx_borrow_container_signature_and_digest_bytes`
  in `engine/tests/parse_core.rs`; `cab_digest_fixture_only_changes_payload` in
  `tests/cli/cab.rs`.
- **Note:** `parse::Cab::authenticode_chunks` gives a library caller the same
  four ranges. The independently signed cabinet of CAB-006 holds the ranges
  against jsign's own hash.

### CAB-002: Nothing follows the signature

The signature reserve gives the signature's offset and size, and the two
together must end exactly at the end of the file. A byte after them, or a size
that runs past the end of the file, is `invalid_cab` at `cab`: the cabinet hash
ends at the signature, so such bytes would be covered by nothing.

- **Status:** Decided
- **Decided by:** references agree (osslsigncode, jsign and relic), PR #415
- **Pins:** acceptance
- **Sources:**
  - Microsoft's format page does not describe the signature; `cbCabinet` is the
    "Total size of this cabinet file in bytes".
  - osslsigncode `cab.c:667-674` (`cab_ctx_get`) refuses a file whose signature
    offset and size do not add up to its size.
  - jsign `MSCabinetFile.java:118-120` refuses one where `cbCabinet` and the
    signature's length "are inconsistent with the actual size of the file".
  - relic `cabfile.go:152-157` (`Digest`): "trailing garbage after cabinet".
- **Unit tests:** `cab_trailing` in `tests/cli/cab.rs`.
- **Note:** where the signature starts is CAB-003's rule, and what may stand
  inside the signature's own range after its CMS object is CAB-005's. Data after
  a cabinet with no per-cabinet reserve is CAB-008's.

### CAB-003: Only a single version 1.3 cabinet with the 20-byte signature reserve and contiguous tables is supported

A signed cabinet has:

- `MSCF`, version 1.3, zero reserved header fields, no flag but
  RESERVE_PRESENT, `iCabinet` zero, and a `cbCabinet` inside the file;
- a per-cabinet reserve of exactly 20 bytes and no per-folder or per-datablock
  reserve: an empty first structure, a 16-byte second one that holds the
  signature's offset and size, and zero bytes in the rest;
- a signature offset equal to `cbCabinet`;
- at least one folder and one file; the file table directly after the folder
  table; each file with a nonempty terminated name, a folder index inside the
  folder table that is no continuation marker (0xFFFD to 0xFFFF, whatever
  `cFolders` is), and a range inside its folder's uncompressed length;
- each folder's data blocks directly after the previous folder's, the first
  after the file table and the last ending at `cbCabinet`, every block with
  data, complete, and of 1 to 32,768 uncompressed bytes.

Anything else is `invalid_cab` at `cab`, without claiming how Windows would
hash it.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's format page: "Currently, versionMajor = 1 and versionMinor =
    3"; each reserved field is "set to zero"; "flags.cfhdrPREV_CABINET is set if
    this cabinet file is not the first in a set of cabinet files" and "Other bit
    positions in the flags field are reserved"; "In a standard cabinet file the
    first CFFILE entry immediately follows the last CFFOLDER entry"; "In a
    standard cabinet all the CFDATA entries are contiguous and in the same order
    as the CFFOLDER entries that refer them". The continuation values
    "indicate that the folder index is actually zero" or "one less than
    CFHEADER.cFolders". "When this CFDATA entry is continued in the next
    cabinet file, cbUncomp will be zero". Its LZX section says "each CFDATA
    block must represent 32768 uncompressed bytes, with the exception of the
    last CFDATA block in a folder, which may represent less".
  - It sets no minimum for `cFolders` or `cFiles`, and "standard" admits
    cabinets that are not contiguous: refusing those is rssig's own bound.
  - osslsigncode `cab.c:616-688` (`cab_ctx_get`) requires `reserved1` zero, no
    previous cabinet and a reserve of `20, 0, 0` whose structure lengths are 0
    and 16. It accepts a next cabinet, and does not compare the signature
    offset with `cbCabinet`, saying "this size is not valid" beside the extra
    header. `cab.c:266-280` requires the file table directly after the folder
    table.
  - jsign `MSCabinetFile.java:108-121` requires the signature offset to equal
    `cbCabinet`. It reads other reserves too: a nonempty first structure, a
    signature inside the reserve (`MSCabinetFile.java:175-192`), per-folder
    reserves and cabinets of a set.
  - relic `cabfile.go:55-94` (`Digest`) refuses per-folder and per-datablock
    reserves, a signature offset other than `cbCabinet`, and any flag but
    RESERVE_PRESENT.
  - None of the three reads a CFFILE or CFDATA entry.
- **Unit tests:** `malformed_counts_offsets_and_lengths_are_bounded` and
  `every_truncated_prefix_is_rejected` in `engine/src/cab.rs`;
  `each_cab_layout_rule_is_checked_whether_or_not_the_cabinet_is_signed`,
  `cab_continued_folder_index_is_rejected_whatever_the_folder_count` and
  `cab_and_navx_truncations_and_extreme_fields_fail_without_panics` in
  `engine/tests/parse_core.rs`.
- **Note:** rssig rejects more than each reference, because it verifies only a
  layout it can account for whole. Open tasks may change parts of it: CAB-T002
  (jsign's signature beside a per-folder reserve, an owner question), CAB-T004
  (a larger reserve that is all zero, as makecab leaves for a signer, is
  `invalid_cab` here and unsigned to jsign and relic), CAB-T007 (a case for the
  continuation markers) and CAB-T008 (cases for the checks only the unit tests
  hold). One of the walk's rejections once accepted a file: until CAB-T005 a
  continuation marker passed as an index in a cabinet of 0xFFFE or more folders.

### CAB-004: The signed content must name the CAB data type

The SignedData must hold an SpcIndirectDataContent whose data type is
SPC_CAB_DATA_OBJID (1.3.6.1.4.1.311.2.1.25), with at most one value beside it,
which is not read. Another type, such as a PE image's, is `malformed_cms` at
`cms`, before any digest is compared.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's documentation on learn.microsoft.com names no data type for a
    cabinet (searched 2026-12-24).
  - All three references sign with this type: osslsigncode `cab.c:140-155`
    (`cab_obsolete_link_get`) and `osslsigncode.h:186`, jsign
    `MSCabinetFile.java:166-172` (`createIndirectData`), relic
    `lib/authenticode/cabfile.go:103` (`OidSpcCabImageData`).
  - None checks it when it verifies a cabinet: osslsigncode
    `helpers.c:353-398` (`pkcs7_get_content_digest`) and relic
    `lib/authenticode/cabfile.go:57-71` (`VerifyCab`) check only that the
    content is an SpcIndirectDataContent, and jsign `SignatureUtils.java:217-231`
    (`getDigestInfo`), which `verify/FileIntegrityRule.java:38-66` compares, takes
    the digest of any SpcIndirectDataContent and of id-data content too.
  - Written argument: the type says what the digest beside it was computed
    over. A signer who signed another kind of file did not sign a cabinet, so a
    signature naming another type is no statement about this one. rssig rejects
    more than the references and nothing they produce.
- **Unit tests:** `a_cab_signature_of_another_content_type_is_rejected` and
  `a_cab_data_type_has_at_most_one_value_beside_it` in `engine/src/cab.rs`; `cab_wrong_sip` in `tests/cli/cab.rs`.
- **Note:** in the signatures the references make, the value beside the type
  carries no digest: osslsigncode writes an obsolete link, relic and jsign an
  SpcPeImageData. relic's comment says some cabinets carry a page-hash link
  there and that "it's not clear what it's hashing"
  (`lib/authenticode/cabfile.go:94-96`); like relic, rssig checks CAB-001's hash
  of the whole cabinet and leaves the value alone.

### CAB-005: At most seven zero bytes follow the CMS object

The signature's range holds one DER object and then at most seven bytes, all
zero, whether or not they bring it to a multiple of eight. A nonzero byte there, or an eighth
byte, is `malformed_cms` at `cms`. This framing is judged before the CMS is
read and before the cabinet hash is compared, so a cabinet with both faults
reports the framing.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's documentation states no padding rule for a cabinet; its
    [PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-attribute-certificate-table-image-only)
    page pads a PE certificate with zeros to a quadword (PE-004).
  - osslsigncode `cab.c:515-540` (`cab_append_pkcs7`, "pad (with 0's) asn1 blob
    to 8 byte boundary") and relic `cabfile.go:181-192` (`MakePatch`) pad to
    eight bytes and count the padding in the size; jsign
    `MSCabinetFile.java:195-258` (`setSignature`) adds none. So a signer leaves
    zero to seven bytes.
  - relic `lib/pkcs7/marshal.go:29-37` (`Unmarshal`) rejects a nonzero byte after
    the object ("trailing garbage after PKCS#7 structure") and takes any number
    of zeros. osslsigncode `cab.c:335-344` (`cab_pkcs7_extract`) reads the
    object and compares its length with nothing.
  - Written argument: neither the cabinet hash nor the signature covers these
    bytes, so rssig bounds them by what a signer's padding can come to.
- **Unit tests:** `a_cab_signature_takes_seven_zero_bytes_after_its_cms_and_no_eighth`
  and `inspection_applies_each_containers_cms_padding_rule` in
  `engine/tests/inspect.rs`; `cab_framing_failure_precedes_digest_failure` in
  `tests/cli/cab.rs`.
- **Note:** `parse --format cab` applies the same bound.

## Tier 2: availability

### CAB-006: A signed cabinet verifies with a SHA-256, SHA-384 or SHA-512 digest

A cabinet in the layout of CAB-003, with a matching cabinet hash in SHA-256,
SHA-384 or SHA-512, verifies, subject to the CMS, path, time and revocation
rules of the other indexes. The result's format is `cab_authenticode`, and each
signature reports the hash in `digests.package`.

- **Status:** Decided
- **Decided by:** references agree (osslsigncode, jsign and relic), PR #415
- **Pins:** acceptance
- **Sources:**
  - Microsoft's format page has the space for a signature ("Cabarc can reserve
    space in the cabinet for a code signature") and does not say that a signed
    cabinet verifies.
  - All three references write this layout and take the digest algorithm from
    the signed content when they verify: osslsigncode `cab.c:304-327`
    (`cab_verify_digests`), jsign `verify/FileIntegrityRule.java:38-66`, relic
    `lib/authenticode/cabfile.go:72-93`.
- **Unit tests:** `explicit_cab_api_rejects_other_formats_and_returns_domain_errors`
  in `engine/src/cab.rs`; `cab_independent_jsign` in `tests/cli/cab.rs`.
- **Note:** one committed cabinet is signed by an independent producer, jsign
  7.6; the others are synthetic. CAB-T002 asks for more producers.

## Tier 3: result diagnostics

### CAB-007: A cabinet with no per-cabinet reserve, or an empty signature in it, is unsigned

A cabinet is `unsigned` at `cab`, not `invalid_cab`, when it has nowhere to
hold a signature or holds an empty one:

- it has no per-cabinet reserve: the RESERVE_PRESENT flag is clear, or it is
  set with `cbCFHeader` zero, whatever `cbCFFolder` and `cbCFData` say; or
- it has CAB-003's signature reserve with a signature size of zero.

Either way its header and tables must be well formed first (CAB-008 and
CAB-003). A per-cabinet reserve that is present but not the supported 20 bytes
is CAB-003's `invalid_cab`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Microsoft's format page makes such a cabinet well formed and puts the space
    for a signature in the per-cabinet reserve. Under abReserve,
    "If flags.cfhdrRESERVE_PRESENT is set and cbCFHeader is non-zero,
    then this field contains per-cabinet-file application information"; "Values
    for cbCFHeader range from 0 to 60,000". Under FCICreate: "setting
    cbReserveCFHeader to 6144 is commonly used to reserve a 6k space in the
    cabinet file as needed for codesigning. The other reserved sections are not
    commonly used". Its Cabarc guide: "For code signing, 6144 bytes need to be
    reserved".
  - jsign `CFHeader.java:167-172` (`read`) reads a reserve only when
    `cbCFHeader` is above zero, and `CFHeader.java:289-291` (`hasSignature`) is
    false without one, so a cabinet with only a per-folder reserve is unsigned,
    as in rssig. An empty signature is none either
    (`MSCabinetFile.java:175-192`).
  - osslsigncode `cab.c:643-652` refuses any reserve sizes but its own
    ("Additional header size"), and `cab.c:669-674` an empty
    signature, whose offset is the file's size ("Additional data offset").
  - relic `cabfile.go:50-57` refuses a header reserve under 20 bytes or any
    per-folder or per-datablock reserve ("unknown reserved data");
    `lib/authenticode/cabfile.go:50-52` reports an empty signature as not
    signed.
  - Written choice between them: osslsigncode and relic refuse a layout they
    cannot sign, not one Microsoft's page calls malformed, and a cabinet with no
    per-cabinet reserve has nowhere to carry a signature, which is what
    `unsigned` reports ([problems.md](problems.md#unsigned)).
- **Unit tests:** `cab_header_reserve_size_alone_decides_no_signature_reserve`
  and `each_cab_layout_rule_is_checked_whether_or_not_the_cabinet_is_signed`
  in `engine/tests/parse_core.rs`;
  `cab_unsigned_reserve_fixtures_have_their_reserve_sizes` in
  `tests/cli/cab.rs`.
- **Note:** the flag with all three sizes zero is `unsigned` too. Microsoft's
  "set if this cabinet file contains any reserved fields" says when a writer
  sets the flag, not that a reader must reject it, and its size fields "range
  from 0"; jsign's reader accepts it, though its writer clears the flag
  (`CFHeader.java:293-304`). jsign's own test cabinet with a per-folder reserve,
  `mscab/sample3.cab`, was `unsigned` on a manual run and is not committed,
  since it packs Microsoft's MORE.exe; a synthetic cabinet has its reserve
  sizes, and CAB-T006 asks for one makecab built. CAB-T004 asks whether a larger
  reserve that is all zero is `unsigned` too.

### CAB-008: An unsigned cabinet's tables are walked before it is reported unsigned

A cabinet with no per-cabinet reserve is checked before CAB-007 reports it
`unsigned`. Its header passes CAB-003's checks; `cbCabinet` covers the header
(36 bytes, or 40 with the reserve flag, whose four size bytes it must hold);
nothing follows `cbCabinet`; and its folder, file and data tables pass the walk
of CAB-003. The walk starts after the header and counts `cbCFFolder` bytes after
each folder entry and `cbCFData` bytes after each data-block header; what those
reserves contain is not read. A cabinet that fails any of these is
`invalid_cab` at `cab`, and one that fails the walk has the message a signed
cabinet's walk gives. So `unsigned` means a cabinet
that is well formed as far as rssig checks one.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Microsoft's format page lays the tables out the same way whether or not a
    cabinet is signed, sized by the CFHEADER fields: cbCFFolder "Indicates the
    size in bytes of the abReserve field in each CFFOLDER entry", cbCFData the
    same for "each CFDATA entry", both "from 0 to 255". It does not say what a
    verifier does with an unsigned one.
  - None of the three references walks an unsigned cabinet's tables:
    osslsigncode `cab.c:616-688` and `cab.c:935-951` (`cab_check_file`, "No
    signature found") and jsign `CFHeader.java:131-184` read the header alone;
    relic `cabfile.go:32-157` reads the folder entries and the cabinet's length,
    and refuses trailing data.
  - Written choice: rssig departs from all three. Its signed path walks every
    table before it reports an empty signature, so reporting a cabinet with no
    reserve `unsigned` unwalked would make `unsigned` mean two things. A
    present but malformed container is `invalid_cab` whichever reserve it has
    ([Format indexes](decisions.md#format-indexes)). One walk serves both, so
    the two cannot drift apart.
  - **Departure from Microsoft's text on the per-datablock reserve.** Its
    CFDATA field reads "If CFHEADER.flags.cfhdrRESERVE_PRESENT is set and
    cbCFHeader is non-zero, then this field contains per-datablock application
    information", which read literally gives a cabinet with `cbCFHeader` zero no
    per-datablock reserve. rssig reads `cbCFHeader` there as a slip for
    cbCFData, which its CFHEADER text says sizes the field, and as the CFFOLDER
    sentence names cbCFFolder. The three references do not settle it:
    osslsigncode and relic refuse any per-datablock reserve, and jsign never
    reads CFDATA. libmspack breaks the tie: `cabd.c:383-406`
    (`cabd_read_headers`) takes the size from cbCFData whenever the flag is set,
    and `cabd.c:1395-1402` skips that many bytes after each data header. It also
    reads 0xFFFD to 0xFFFF as continuation markers (`cabd.c:576-600`).
  - The text beside cbCFData, "If flags.cfhdrRESERVE_PRESENT is set, then this
    field is not present", contradicts the CFHEADER layout and the cbCFFolder
    text; rssig reads the field as present when the flag is set.
- **Unit tests:** `cab_header_reserve_size_alone_decides_no_signature_reserve`,
  `each_cab_layout_rule_is_checked_whether_or_not_the_cabinet_is_signed`
  and `cab_continued_folder_index_is_rejected_whatever_the_folder_count` in
  `engine/tests/parse_core.rs`;
  `cab_unsigned_table_fixtures_derive_from_their_good_counterpart` in
  `tests/cli/cab.rs`;
  `parse_reports_a_malformed_cab_with_no_per_cabinet_reserve_as_invalid` in
  `tests/cli/parse.rs`.
- **Note:** a writer that followed Microsoft's literal CFDATA sentence, with a
  nonzero cbCFData and no reserve bytes, gets `invalid_cab`, not `unsigned`:
  both reject.
