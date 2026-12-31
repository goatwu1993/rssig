# MSI and MSP format decisions

Numbered decisions that answer one question: **how is an MSI or MSP file parsed
and hashed for signing?** The package hash, the extended hash over the metadata,
the compound files that are read, where the signature streams lie, the signed
content's SIP identity, and when a package counts as unsigned. An MSP has the
rules of an MSI. The entry format is defined in [Decision indexes](decisions.md);
what each format key covers is in [Format indexes](decisions.md#format-indexes).

## Boundaries

- A rule that is the same in every format stays in its subject index (`CMS-`,
  `ALG-`, `TSA-`, `TIME-`, `CRL-`, `PATH-`, `POLICY-`); this index links to it.
  The signer's signature is CMS-001, a malformed SignedData or data after it
  CMS-010, nested signatures CMS-013, a SHA-1 digest ALG-001, timestamp controls
  TSA-007, and integrity-only and revocation-disabled runs POLICY-009 and
  POLICY-008.
- Which files are read as MSI is `CLI-` ([CLI-004](cli.md#cli-004-a-files-format-is-chosen-by-its-magic-then-its-name-then-the-signature-in-its-text)), and what
  `parse` reports about one is `INSPECT-`.
- A verified signature does not say that a package can be installed or a patch
  applied, and the cabinets inside are hashed as streams and not opened
  ([msi.md](msi.md)).

## Sources

- [msi.md](msi.md)
- Microsoft, [[MS-CFB]: Compound File Binary File Format](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cfb/53989ce4-7b05-4f8d-829b-d08d6148375b)
  (learn.microsoft.com, read 2026-12-31), called "MS-CFB" below, by section: it
  describes the container and nothing about signing.
- Microsoft,
  [Digital Signatures and Windows Installer](https://learn.microsoft.com/en-us/windows/win32/msi/digital-signatures-and-windows-installer)
  (updated 2021-01-07, read 2026-12-31) says that packages and patches can be
  signed. Neither it nor another page a search of learn.microsoft.com found
  (2026-12-31) says what is hashed, how the streams are ordered, or what the
  extended digest is. A Microsoft developer's
  [post](https://devblogs.microsoft.com/setup/digital-signatures-in-windows-installer/)
  (2006-08-18) names the stream of the signature.
- Windows-format references ([Sources](decisions.md#sources)): osslsigncode 2.16
  (04c9aa7e) `msi.c`; jsign 7.6 (cf5d2ce), in
  `jsign-core/src/main/java/net/jsign/`: `msi/MSIFile.java` and
  `msi/MSIStreamName.java`; relic 02c54d58, in `lib/`:
  `authenticode/msiverify.go` and `comdoc/`.

## Order

Entries are numbered from most to least important, in the tiers used by
[CRL decisions](crl.md#order); within a tier, Decided entries come before
Observed ones. A new entry takes the next free number.

1. **Fail-open:** a broken rule could accept a package with content the
   signature does not cover, or a signature made for another kind of file.
2. **Availability:** a broken rule would reject a well-formed signed package, or
   let a chosen one take too long to read.
3. **Result diagnostics:** the error code or stage a consumer matches; both
   outcomes reject.

## Index

| ID | Decision | Status | Pins |
|---|---|---|---|
| [MSI-001](#msi-001-the-package-hash-covers-every-streams-content-and-every-storages-class-id) | The package hash covers every stream's content and every storage's class ID | Decided | acceptance |
| [MSI-002](#msi-002-a-name-opens-one-entry) | A name opens one entry | Decided | acceptance |
| [MSI-003](#msi-003-an-extended-digest-must-match-the-metadata) | An extended digest must match the metadata | Decided | acceptance |
| [MSI-004](#msi-004-the-signature-streams-lie-in-the-root-under-their-exact-names) | The signature streams lie in the root, under their exact names | Observed | acceptance |
| [MSI-005](#msi-005-only-a-whole-and-strictly-formed-compound-file-of-version-3-or-4-is-read) | Only a whole and strictly formed compound file of version 3 or 4 is read | Observed | acceptance |
| [MSI-006](#msi-006-the-signed-content-must-have-the-msi-sip-identity) | The signed content must have the MSI SIP identity | Observed | acceptance |
| [MSI-007](#msi-007-a-signed-msi-or-msp-verifies-with-a-legacy-or-an-extended-signature) | A signed MSI or MSP verifies, with a legacy or an extended signature | Decided | acceptance |
| [MSI-008](#msi-008-what-reading-a-container-takes-is-bounded) | What reading a container takes is bounded | Observed | acceptance |
| [MSI-009](#msi-009-only-a-package-without-a-signature-stream-is-unsigned) | Only a package without a signature stream is unsigned | Observed | diagnostics |

## Tier 1: fail-open

### MSI-001: The package hash covers every stream's content and every storage's class ID

The hash takes the entries of the root in the order of their names' UTF-16LE
octets, a name before a longer one it starts: a stream gives its content, a
storage its own entries in the same way and then its 16-octet class ID, and the
root's class ID comes last. The signature is left out (MSI-004), and where the
extended digest goes is MSI-003's. The result must equal the digest in
SpcIndirectDataContent; otherwise the file is `package_digest_mismatch` at
`package_digest`, with both in `details.digest`.

A signature without an extended digest covers no name, length, time or state
bits. None covers the free sectors, the padding or the layout of the container.

- **Status:** Decided
- **Decided by:** references agree (osslsigncode, jsign and relic), PR #547
- **Pins:** acceptance
- **Sources:**
  - Microsoft documents no hash.
  - osslsigncode `msi.c:1454-1464` (`dirent_cmp_hash`) and `msi.c:1554-1671`
    (`msi_hash_dir`).
  - jsign `MSIFile.java:174-227` (`computeDigest`, `updateDigest`) and
    `MSIStreamName.java:84-100` (`compareTo`).
  - relic `msiverify.go:153-181` (`hashMsiDir`) and `msiverify.go:234-255`
    (`sortMsiFiles`).
- **Unit tests:** `each_stream_has_the_octets_cfb_reads` in
  `engine/src/parse/msi.rs`.
- **Note:** `parse::Msi::update_content` gives a library caller the same octets.
  The packages jsign signed (MSI-007) hold the order against its own hash.

### MSI-002: A name opens one entry

A storage that holds two entries of one name, whatever the case of its letters,
is `invalid_msi` at `msi`, and so is a container whose root entry has a sibling.
A reader opens one of the two by its name, so it could read content other than
what a verifier hashed.

- **Status:** Decided
- **Decided by:** Microsoft documents
- **Pins:** acceptance
- **Sources:**
  - MS-CFB 2.6.4: "All sibling objects within a storage object (all immediate
    child objects in one level of the hierarchy) MUST have unique names in the
    Directory Entry Name field, where uniqueness is determined by the sorting
    relationship", which compares names in uppercase; "the root directory does
    not have siblings".
  - **Departure from the references**, which all pass over a root's sibling.
    osslsigncode (`msi.c:1289-1337`, `msi_dirent_new`) and relic
    (`comdoc/dirent.go:73-96`, `ListDir`) hash each of two entries of one name.
    jsign reads through Apache POI 5.5.1, which refuses two names of the same
    octets (`DirectoryProperty.java:270-279`, `addChild`) and takes two that
    differ in case.
- **Unit tests:** `names_cfb_finds_equal_are_refused_and_no_others` in
  `engine/src/tests/msi_fixtures.rs`;
  `a_root_with_a_sibling_on_either_side_is_refused` in
  `engine/src/parse/msi.rs`.

### MSI-003: An extended digest must match the metadata

Where the root holds a `\u0005MsiDigitalSignatureEx` stream, its value must be
the hash, in the signature's digest algorithm, of the metadata: from the root
down in MSI-001's order, each entry's name, a storage's class ID or a stream's
32-bit length, the state bits, and the creation and modification times; of the
root, the class ID and state bits alone. Another value that MSI-008's bound
lets through, an empty one included, is `extended_digest_mismatch` at
`package_digest`, before the package hash is compared, and never makes the
signature a legacy one. The package hash takes the value where the stream's name
sorts in the root, as any other stream's content.

- **Status:** Decided
- **Decided by:** owner, PR #550
- **Pins:** acceptance
- **Sources:**
  - Microsoft documents no such stream.
  - osslsigncode `msi.c:416-508` (`msi_verify_digests`) and `msi.c:1497-1546`
    (`prehash_metadata`, `msi_prehash_dir`), and relic `msiverify.go:110-121`
    and `msiverify.go:184-231` compare the same hash. jsign
    (`MSIFile.java:177-183`) hashes the value and does not compare it with the
    metadata.
  - Its place: osslsigncode since fd90f03 (`msi.c:1554-1671`) and jsign since
    da34339, after 7.6, put it where its name sorts. **Departure from relic**
    (`msiverify.go:127-141`), which puts it first. The two differ when a name
    sorts before it. Microsoft signs such packages in the Windows SDK, ADK and
    WDK, where a cabinet's name does: 15 of 15 hashed on 2026-12-31 match the
    sorted place alone, among them `WinAppDeploy-x86_en-us.msi` (SHA-256
    `3a6b3764051462235d3a51223691965b386033e8ef277379ea42ab7a14f55e17`) of
    the SDK. They are proprietary, so no fixture is one.
- **Unit tests:** `metadata_filetime_preserves_zero_and_subsecond_ticks` and
  `the_extended_digest_is_fed_where_its_name_sorts` in `engine/src/parse/msi.rs`;
  `signtool_fixture_digest_and_sign_padded_serial_are_verified` in
  `engine/src/tests/msi_fixtures.rs`, on a package SignTool signed.

### MSI-004: The signature streams lie in the root, under their exact names

`\u0005DigitalSignature` and `\u0005MsiDigitalSignatureEx` are streams of the
root. An entry of either name in another storage, a storage of that name, and a
name that differs from one in the case of its letters (below the root, of ASCII
letters) or by the encoding of Windows Installer's table names are `invalid_msi`
at `msi`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's developer post names `\u0005DigitalSignature` and says nothing of
    another place or spelling.
  - relic (`comdoc/stream.go:35-38`) and jsign (`MSIFile.java:181`,
    `MSIFile.java:249`) fail on a storage of either name in the root.
  - The references accept an entry in another storage or of another spelling, and
    differ in whether it is hashed. osslsigncode leaves out the
    root's two alone (`msi.c:1597-1632`, `msi_hash_dir`). relic (`msiverify.go:161-163`) leaves out an entry of either
    name in every storage, and jsign (`MSIFile.java:200-204`) a stream whose
    decoded name is one.
  - Written argument: content that one verifier hashes and another leaves out can
    be changed under a signature the second accepts, so rssig takes neither
    reading. No signer here writes such an entry.
- **Unit tests:** `a_name_cfb_takes_for_a_reserved_one_is_refused` in
  `engine/src/parse/msi.rs`.

### MSI-005: Only a whole and strictly formed compound file of version 3 or 4 is read

The container is `invalid_msi` at `msi` when its version is not 3 or 4, its size
is no multiple of the version's sector, the `cfb` crate refuses it in strict
mode, a directory name is empty, `.` or `..`, or a stream, or all together, are
longer than the file. So it is when a stream's sector chain breaks off, which
shows only as the stream is read: for content, after the signed content
(MSI-006) and the extended digest are checked.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - MS-CFB 2.2: the major version "MUST be set to either 0x0003 (version 3) or
    0x0004 (version 4)", with sectors of 512 and 4,096 bytes. MS-CFB 2.6.1, of a
    stream object's class ID, which neither hash covers: "this field MUST be set
    to all zeroes". Strict mode holds a file to both.
  - osslsigncode `msi.c:1032-1176` (`parse_header`, `parse_entry`) checks the
    version, the sector sizes, the name's length and each stream's length, and
    not the file's size. relic `comdoc/reader.go:83-126` (`openFile`) takes a
    sector of 32 bytes to 256 MiB.
  - Written argument: a part of a sector after the last one is in no stream, so
    no hash covers it.
- **Unit tests:** `a_version_or_a_stream_class_id_of_no_strict_file_is_refused`,
  `tables_that_go_round_are_refused_before_cfb_opens_the_file`,
  `a_chain_cfb_refuses_is_refused` and
  `a_name_that_opens_a_storage_above_or_nothing_is_refused_as_it_is_listed` in
  `engine/src/parse/msi.rs`; `truncated_msi_containers_fail_without_panicking` in
  `engine/src/tests/msi_fixtures.rs`.

### MSI-006: The signed content must have the MSI SIP identity

The SignedData must hold an SpcIndirectDataContent whose data type is
SPC_SIPINFO_OBJID (1.3.6.1.4.1.311.2.1.30), and whose SpcSipInfo has version 1
or 2, the UUID 000C10F1-0000-0000-C000-000000000046 and five reserved integers,
all zero. Anything else is `malformed_cms` at `cms`, before any digest is
compared.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's documentation names no SIP identity for an MSI (searched
    2026-12-31).
  - All three references sign with version 1 and this UUID: osslsigncode
    `msi.c:319-345` (`msi_spc_sip_info_get`), jsign `MSIFile.java:230-238`
    (`createIndirectData`), relic `authenticode/structs.go:153` (`msiSipInfo`).
    The package SignTool signed among the fixtures has version 2.
  - None compares it when it verifies: osslsigncode `helpers.c:353-398`
    (`pkcs7_get_content_digest`), jsign `SignatureUtils.java:217-231`
    (`getDigestInfo`), relic `msiverify.go:92-99`.
  - Written argument: the identity says what the digest beside it was computed
    over, and a signature for another kind of file is no statement about this
    one.
- **Unit tests:** `signtool_fixture_digest_and_sign_padded_serial_are_verified`
  in `engine/src/tests/msi_fixtures.rs`.

## Tier 2: availability

### MSI-007: A signed MSI or MSP verifies, with a legacy or an extended signature

A package in a container of MSI-005, version 3 or 4, whose hashes match in
SHA-256, SHA-384 or SHA-512, verifies, with or without an extended digest,
subject to the CMS, path, time and revocation rules of the other indexes. The
result's format is `msi_authenticode`, for an MSP too, and each signature reports
the package hash in `digests.package` and the extended one, where there is one,
in `digests.extended`.

- **Status:** Decided
- **Decided by:** references agree (osslsigncode, jsign and relic), PR #547
- **Pins:** acceptance
- **Sources:**
  - Microsoft, Digital Signatures and Windows Installer: "digital signatures can
    be used with Windows Installer packages, transforms, patches, merge modules,
    and external cabinet files."
  - All three references take the digest algorithm from the signed content and
    accept a package with or without the extended stream: osslsigncode
    `msi.c:416-508` (`msi_verify_digests`), jsign
    `verify/FileIntegrityRule.java:41-56` and `MSIFile.java:174-191`
    (`computeDigest`), relic `msiverify.go:92-121` (`VerifyMSI`).
- **Note:** jsign 7.6 signed one MSI and one MSP of the fixtures that verify, both
  without an extended digest; those with one are synthetic. A package SignTool
  signed has one, and both its hashes match (MSI-003), but its RSA-1024 key is
  refused (ALG-002). MSI-T002 asks for more.

### MSI-008: What reading a container takes is bounded

A container is `invalid_msi` at `msi` past any of these:

- 32 storages one in another, and 100,000 entries;
- names whose hashes collide more than 64 times each on average;
- as many steps along the chains of its streams as the file has octets;
- 64 octets in the extended digest's stream, the longest digest's length.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - MS-CFB sets no such limit.
  - osslsigncode takes 256 storages one in another (`msi.c:57`,
    `DIRENT_MAX_DEPTH`) and as many entries as the file has room for
    (`msi.c:1289-1337`, `msi_dirent_new`). Apache POI 5.5.1, through which
    jsign reads, takes storages 1,000 deep (`PropertyTable.java:230-236`). relic
    states no limit.
  - Written argument: a small file could otherwise be made to take minutes, or
    much memory; [parser-bounds.md](parser-bounds.md#what-reading-a-structure-holds)
    has the costs. No digest is longer than 64 octets.
- **Unit tests:** `entry_budget_is_enforced`,
  `names_that_are_not_chosen_meet_no_more_than_a_map_that_is_full_makes_them` and
  `the_steps_of_shared_chains_are_held_to_the_octets_of_the_file` in
  `engine/src/parse/msi.rs`.

## Tier 3: result diagnostics

### MSI-009: Only a package without a signature stream is unsigned

A container that passes MSI-002, MSI-004, MSI-005 and MSI-008's bounds on
storages, entries and names, and whose root holds no `\u0005DigitalSignature`,
is `unsigned` at `msi`, with or without an extended digest; its streams are not
read, so a broken sector chain of one goes unseen. An empty signature stream is
a signature that is present: it goes to the CMS reader, which finds no CMS
object in it (CMS-010), `malformed_cms` at `cms`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Microsoft's pages do not say how an unsigned package looks.
  - All three references report a package without the stream as not signed:
    osslsigncode `msi.c:2612-2626` (`msi_check_file`), jsign
    `MSIFile.java:247-259` (`getSignatures`), relic `msiverify.go:74-76`.
  - They differ on an empty one: osslsigncode calls it corrupted
    (`msi.c:2627-2632`), jsign hands it to its CMS reader
    (`MSIFile.java:249-253`), relic reports it as not signed.
  - Written choice: a signer that wrote the stream meant to sign, so the file is
    reported as damaged. A cabinet differs (CAB-007), since the space for its
    signature is reserved before it is signed.
