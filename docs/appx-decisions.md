# MSIX/AppX format decisions

Numbered decisions that answer one question: **how is an MSIX/AppX package or
bundle parsed and hashed for signing?** What the signed digests and the block
map cover, how the manifest names its Publisher, how a bundle and its packages
belong together, the ZIP and XML profile, and when a file counts as unsigned.
The entry format is defined in [Decision indexes](decisions.md); what each
format key covers is in [Format indexes](decisions.md#format-indexes).

## Boundaries

- A rule that is the same in every format stays in its subject index (`CMS-`,
  `ALG-`, `TSA-`, `TIME-`, `CRL-`, `PATH-`, `POLICY-`); this index links to it.
  The algorithms of a digest and of a block map are ALG-004 and ALG-003, a
  signer's EKU PATH-007, timestamp controls TSA-007.
- Which signing certificate of a package binds it to its bundle is
  [POLICY-002](policy.md#policy-002-a-bundles-package-binds-to-the-bundle-by-a-signing-certificate-that-verified-on-both-sides),
  since the signature policy selects the signatures that bind; this index
  compares a manifest's Publisher with the signer of the same file.
- How many reports, containers and bytes a verification may take is `LIMIT-`;
  a limit on one part of a package is here.
- Which files are read as MSIX/AppX, and which members a report leaves out, is
  `CLI-` ([CLI-004](cli.md#cli-004-a-files-format-is-chosen-by-its-magic-then-its-name-then-the-signature-in-its-text), [CLI-011](cli.md#cli-011-a-value-that-is-not-there-is-left-out-never-null)).
- A verified package is not thereby installable, nor its CodeIntegrity catalog
  verified: [appx.md](appx.md) lists what is not checked.

## Sources

- [appx.md](appx.md)
- Microsoft, called by the names in bold below, all read 2026-12-25: the block
  map schema's
  [**BlockMap**](https://learn.microsoft.com/en-us/uwp/schemas/blockmapschema/element-blockmap),
  [**File**](https://learn.microsoft.com/en-us/uwp/schemas/blockmapschema/element-file) and
  [**Block**](https://learn.microsoft.com/en-us/uwp/schemas/blockmapschema/element-block)
  (updated 2021-05-14); the bundle schema's
  [**Bundle**](https://learn.microsoft.com/en-us/uwp/schemas/bundlemanifestschema/element-bundle),
  [**Packages**](https://learn.microsoft.com/en-us/uwp/schemas/bundlemanifestschema/element-packages)
  and [**bundle Identity**](https://learn.microsoft.com/en-us/uwp/schemas/bundlemanifestschema/element-identity)
  (updated 2021-05-14) and
  [**Package**](https://learn.microsoft.com/en-us/uwp/schemas/bundlemanifestschema/element-package)
  (updated 2023-03-21); the Windows 8 package schema's
  [**Identity**](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/appxmanifestschema/element-identity)
  (updated 2021-09-20);
  [**How to sign**](https://learn.microsoft.com/en-us/windows/win32/appxpkg/how-to-sign-a-package-using-signtool)
  an app package using SignTool (updated 2025-03-11);
  [**Sign a package**](https://learn.microsoft.com/en-us/windows/msix/package/sign-app-package-using-signtool)
  (updated 2026-04-20);
  [**Troubleshooting**](https://learn.microsoft.com/en-us/windows/win32/appxpkg/troubleshooting)
  packaging (updated 2026-05-09); and the
  [**MSIX overview**](https://learn.microsoft.com/en-us/windows/msix/overview)
  (updated 2026-12-08).
- No Microsoft page was found that describes `AppxSignature.p7x`: its `PKCX`
  header, the digest tags or the SIP identity (searched 2026-12-25).
- osslsigncode (04c9aa7e) `appx.c`, relic (02c54d58) `lib/signappx/` and jsign
  (cf5d2ce) `jsign-core/src/main/java/net/jsign/appx/APPXFile.java`. relic
  verifies a whole package or bundle. osslsigncode verifies the signed digests
  alone, not the block map's hashes, the Publisher or a bundle's packages. jsign
  signs packages and checks none of these rules on a signed one.

## Order

Entries are numbered from most to least important, in the tiers used by
[CRL decisions](crl.md#order); within a tier, Decided entries come before
Observed ones. A new entry takes the next free number.

1. **Fail-open:** a broken rule could accept a package with content the
   signature does not cover, another publisher's name, or a layout outside the
   supported profile.
2. **Availability:** a broken rule would reject a well-formed signed package,
   or let a small file take unbounded work.
3. **Result diagnostics:** the error code or stage a consumer matches; both
   outcomes reject.

## Index

| ID | Decision | Status | Pins |
|---|---|---|---|
| [APPX-001](#appx-001-the-signed-digests-must-match-the-file-as-it-is-without-its-signature) | The signed digests must match the file as it is without its signature | Decided | acceptance |
| [APPX-002](#appx-002-the-block-map-lists-every-payload-part-in-order-and-each-64-kib-block-matches-its-hash) | The block map lists every payload part in order, and each 64 KiB block matches its hash | Decided | acceptance |
| [APPX-003](#appx-003-the-manifests-publisher-is-the-signing-certificates-subject) | The manifest's Publisher is the signing certificate's subject | Decided | acceptance |
| [APPX-004](#appx-004-a-publisher-is-read-by-windows-grammar-not-rfc-4514) | A Publisher is read by Windows' grammar, not RFC 4514 | Decided | acceptance |
| [APPX-005](#appx-005-a-publishers-keys-are-the-keywords-of-its-manifests-schema) | A Publisher's keys are the keywords of its manifest's schema | Decided | acceptance |
| [APPX-006](#appx-006-each-package-of-a-bundle-verifies-on-its-own-and-is-what-the-bundles-manifest-says) | Each package of a bundle verifies on its own and is what the bundle's manifest says | Observed | acceptance |
| [APPX-007](#appx-007-a-bundle-lists-each-package-it-holds-once-where-it-is-and-holds-nothing-else) | A bundle lists each package it holds once, where it is, and holds nothing else | Observed | acceptance |
| [APPX-008](#appx-008-a-package-is-one-plain-zip-whose-records-follow-each-other-and-end-with-the-signature) | A package is one plain ZIP whose records follow each other and end with the signature | Observed | acceptance |
| [APPX-009](#appx-009-the-signature-part-is-pkcx-and-one-authenticode-signature-with-the-files-own-sip-identity) | The signature part is PKCX and one Authenticode signature with the file's own SIP identity | Observed | acceptance |
| [APPX-010](#appx-010-a-packages-own-xml-parts-are-the-ones-windows-names-in-the-schemas-rssig-reads) | A package's own XML parts are the ones Windows names, in the schemas rssig reads | Observed | acceptance |
| [APPX-011](#appx-011-a-bundle-feature-rssig-does-not-verify-is-refused-not-ignored) | A bundle feature rssig does not verify is refused, not ignored | Observed | acceptance |
| [APPX-012](#appx-012-a-package-or-bundle-that-keeps-these-rules-verifies-with-each-of-the-three-digests) | A package or bundle that keeps these rules verifies, with each of the three digests | Decided | acceptance |
| [APPX-013](#appx-013-the-zip-layouts-and-manifests-that-packaging-tools-write-verify) | The ZIP layouts and manifests that packaging tools write verify | Observed | acceptance |
| [APPX-014](#appx-014-a-bundles-signature-parts-expand-to-at-most-4-mib-together) | A bundle's signature parts expand to at most 4 MiB together | Observed | acceptance |
| [APPX-015](#appx-015-xml-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused) | XML whose namespaces and attributes cost too much to read is refused | Observed | acceptance |
| [APPX-017](#appx-017-xml-for-which-the-parser-would-reserve-over-288-mib-is-refused) | XML for which the parser would reserve over 288 MiB is refused | Observed | acceptance |
| [APPX-018](#appx-018-an-entry-of-too-many-deflate-blocks-for-its-size-is-refused) | An entry of too many DEFLATE blocks for its size is refused | Observed | acceptance |
| [APPX-016](#appx-016-a-package-without-appxsignaturep7x-is-unsigned) | A package without AppxSignature.p7x is unsigned | Observed | diagnostics |

## Tier 1: fail-open

### APPX-001: The signed digests must match the file as it is without its signature

The signed digest is `APPX`, then a tag and a digest for each part, in this
order:

- `AXPC`: every byte before the signature's record, which is the last (APPX-008);
- `AXCD`: the central directory and end records, rebuilt without the signature,
  the two disk numbers of a ZIP64 file's last record as zero;
- `AXCT`, `AXBM` and `AXCI`: `[Content_Types].xml`, `AppxBlockMap.xml` and, in
  a file that has one, `AppxMetadata/CodeIntegrity.cat`, each decompressed.

A part that differs, or stands on one side alone, is `appx_digest_mismatch` at
`package_digest`; `details.component` names the first such part the signature
lists, or says `digest_bundle`. Tags in
another order, unknown or repeated, are `malformed_cms` at `cms`. A catalog is
covered as content; its own signature is not verified, and the result says so.

- **Status:** Decided
- **Decided by:** references agree (osslsigncode, relic and jsign), PR #441
- **Pins:** acceptance
- **Sources:**
  - osslsigncode `appx.c:1060-1140` (`appx_extract_hashes`) and `:1144-1200`
    (`appx_compare_hashes`): the same parts; it requires `AXCI` where the
    catalog exists.
  - relic `zipmeta.go:28-65` (`verifyMeta`) and `verify.go:138-162`
    (`verifyFile`): the same, and `sign.go:169-180` writes this order.
  - jsign `APPXFile.java:97-144` (`computeDigest`): the same order.
  - relic and osslsigncode read the tags in any order. rssig rejects more:
    all three write this one.
  - relic `verify.go:185-216` (`verifyCatalog`) also refuses a package without a
    catalog, or whose catalog the package's signer did not sign. osslsigncode
    and jsign ask for neither, nor does rssig, whose result says that it did not
    verify the catalog's signature.
- **Unit tests:** `payload_faults_preserve_signature_math_and_isolate_axpc`,
  `independent_signtool_checks_zip64_components_and_every_payload_block` and
  `independent_bundle_payload_fault_retains_the_original_signature` in
  `engine/src/appx.rs`; `each_field_of_the_appx_signed_content_is_checked` in
  `engine/src/tests/appx_fixtures.rs`.

### APPX-002: The block map lists every payload part in order, and each 64 KiB block matches its hash

The block map's HashMethod is the algorithm of the signed digest. Its files are
the ZIP's parts in their order, but for the signature, `[Content_Types].xml`,
the block map, the catalog and a bundle's packages. Each has the part's exact
name with `\` for `/`, its `Size` and `LfhSize`, and one block for each 65,536
bytes of uncompressed data, the last for what is left. A stored part's blocks
have no `Size`; a compressed part's each have one, which ends where the block
does, and together they leave only the two bytes that end the stream.

A block whose hash differs is `block_hash_mismatch` at `block_map`; any other
difference is `invalid_appx` there, but a HashMethod that ALG-003 refuses.

- **Status:** Decided
- **Decided by:** Microsoft documents, PR #441
- **Pins:** acceptance
- **Sources:**
  - How to sign: "The app package contents must validate against its block map."
  - BlockMap: "the BlockMap's HashMethod attribute must also match the file
    digest hash algorithm".
  - File requires `Name`, `Size` and `LfhSize`, and its blocks "must correspond
    to the order of the data blocks as they appear in the file".
  - Block: "Except for the last block of a file, Block elements represent a
    64-KB (65536 bytes) block of uncompressed data"; "the Size attribute must be
    specified for all blocks of a file stored in compressed form".
  - relic `blockmap.go:69-148` (`verifyBlockMap`) checks order, name, size,
    count and hashes, not `LfhSize` or a block's `Size`.
  - No page says what stands after the last compressed block; rssig allows what
    the independent packages have.
- **Unit tests:** `a_block_map_of_another_algorithm_than_the_signature_is_refused`
  and `signed_invalid_metadata_is_not_a_container_or_setup_failure` in
  `engine/src/appx.rs`.

### APPX-003: The manifest's Publisher is the signing certificate's subject

The Publisher of a package's or a bundle's own manifest names the subject of
the certificate that signed that file: the same RDNs in the same order, the
same attribute types and the same text, with case and white space. Otherwise
the result is `appx_publisher_mismatch` at `appx`, with the Publisher and the
certificate in the details. Every signature that must verify is held to it.

The two are compared as names, not as strings: the Publisher as APPX-004 and
APPX-005 read it, the subject as the text of its UTF8String, PrintableString,
IA5String, NumericString or BMPString. A value of another type, a TeletexString or
UniversalString too, does not match its text; a certificate whose subject holds a
VisibleString is refused before it is compared (PATH-051).
A subject with several attributes in one RDN matches no Publisher.

- **Status:** Decided
- **Decided by:** Microsoft documents, PR #441
- **Pins:** acceptance
- **Sources:**
  - Identity: "If the Publisher attribute doesn't exactly match the subject
    name, the package is invalid."
  - How to sign: "The app manifest publisher name must exactly match the subject
    name of the signing"; the names are "both case and whitespace sensitive".
  - relic `manifest.go:73-76` (`checkManifest`) and `bundle.go:67-70`
    (`verifyBundle`) write the subject as Windows does and compare the strings.
    osslsigncode does not check the Publisher; jsign checks it when it signs.
- **Unit tests:** `publisher_match_of_an_undecoded_signer_attribute_is_unchanged`,
  `signed_invalid_metadata_is_not_a_container_or_setup_failure` and
  `a_wide_arc_attribute_type_is_not_the_common_name_const_oid_prints` in
  `engine/src/appx.rs`.
- **Note:** a value of another type is compared as a tag and
  hexadecimal digits, which a Publisher can spell; APPX-T008 ends that.

### APPX-004: A Publisher is read by Windows' grammar, not RFC 4514

A Publisher is at most 8,192 characters of `KEY=VALUE` pairs, the last RDN
first, separated by exactly a comma and a space. A value has at least one
character and is written in the one way Windows writes it:

- quoted, with `""` for a quote, if it has white space at either end or one of
  `,+="<>#;`; or
- unquoted if it has neither.

Anything else is `invalid_appx` at `appx`: a bare comma, a multi-valued RDN, a
`#` hexadecimal value, a backslash or a line feed anywhere, a carriage return in
quotes or at an end, and quotes that Windows would not write. White space is what Unicode calls so.
[appx.md](appx.md#xml-identity-and-catalogs) has the grammar and every
departure.

- **Status:** Decided
- **Decided by:** owner, PR #159 (2026-12-02, in the Claude conversation,
  APPX-T006): asked "How should rssig read an AppX Publisher with more than one
  RDN?", the owner answered "A": read Windows' Publisher grammar exactly,
  accepting `, ` separators and `"`-quoted values with `""`, and rejecting a
  bare comma, `+`, backslash escapes, `#` hex values, unquoted values with
  `,+="<>#;`, key names outside the schema's keywords (lowercase and
  x509-cert-only names included) and a bare dotted OID. Written choice, each
  rejecting more: a literal backslash, those line breaks, needless quotes, white space
  as Unicode has it, the empty quoted value and the length.
- **Pins:** acceptance
- **Sources:**
  - bundle Identity and Identity: the pattern of a Publisher, "between 1 and
    8192 characters", and the rules for separators and quotes.
  - relic `lib/x509tools/names.go:107-115` and `:163-177` write the same
    separators and quotes, and also quote `'`.
  - jsign `APPXFile.java:169-185` reads RFC 4514 too, so it accepts more.
- **Unit tests:** `windows_form_reads`, `other_forms_fail`, `length_is_bounded`
  and `exhaustive_reads_only_what_windows_writes` in
  `engine/src/parse/appx/publisher.rs`.
- **Note:** whether a literal backslash or newline may be read is APPX-T007.

### APPX-005: A Publisher's keys are the keywords of its manifest's schema

Each key of a Publisher is a keyword of the manifest's schema, with its case, and
stands for one attribute type. A Windows 8 package manifest has `CN`, `L`, `O`,
`OU`, `E`, `C`, `S`, `STREET`, `T`, `G`, `I`, `SN`, `DC` and `SERIALNUMBER`; a
Windows 10 package manifest and a bundle manifest also have `Description`,
`PostalCode`, `POBox`, `Phone`, `X21Address` and `dnQualifier`. An attribute
type that has no keyword there is written `OID.` and its dotted number. Another
key, or `OID.` for a type that has a keyword, is `invalid_appx` at `appx`.

- **Status:** Decided
- **Decided by:** owner, PR #156 (2026-12-02, in the Claude conversation,
  APPX-T005): "rssig reads an AppX/MSIX manifest Publisher DN that uses the
  attribute keywords Windows accepts there, so a validly signed package whose
  publisher uses them verifies instead of failing to parse."
- **Pins:** acceptance
- **Sources:**
  - bundle Identity and Identity: the two lists; "Object identifiers (OIDs) with
    X.500 key names must use the X.500 key name".
  - Microsoft gives no list for Windows 10. The owner's answer reads
    `PostalCode` there, so rssig uses the bundle's list.
  - [appx.md](appx.md#xml-identity-and-catalogs) has each keyword's OID and its
    source.
- **Unit tests:** `every_windows_keyword_maps_to_its_oid`,
  `windows8_list_is_the_package_schemas`, `known_keywords_keep_their_oid`,
  `oid_keys_read_as_spelled`, `oid_keys_never_panic` and
  `exhaustive_admitted_agrees_with_each_schema` in
  `engine/src/parse/appx/publisher.rs`.
- **Note:** an `OID.` key is read into the `const-oid` type, whose limits refuse
  more than the pattern: three arcs or more, the first at most 2, the second at
  most 39, each later one below 2^28, 39 encoded bytes.

### APPX-006: Each package of a bundle verifies on its own and is what the bundle's manifest says

Every package a bundle lists is verified as a package file is, with the same
options, its own signature, digests, block map and Publisher included. A failure
in one fails the bundle with that failure's code. A package without a signature is `unsigned`, though the
bundle's own signature covers its bytes.

A package that verifies must then have the bundle's `Name`, and its entry's
`Version`, `ResourceId`, architecture and kind: an entry of `Type` `resource`
is a package whose manifest has a `ResourcePackage` of `true` or `1`, and no
other. An architecture that either side leaves out is `neutral`. A difference,
or a `ResourcePackage` that is no boolean, is `invalid_appx` at `appx`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Sign a package: "When you sign a bundle (.msixbundle or .appxbundle),
    SignTool recursively signs all packages contained within the bundle."
  - Package: the entry's attributes describe the package; `Architecture` has the
    default `neutral`. No page read says that Windows refuses a difference.
  - relic `bundle.go:95-102` (`verifyBundle`) verifies each package, and compares
    its signing certificate but nothing of its identity.
  - Written argument: the entry is what a consumer chooses a package by, so one
    that describes another package misleads it.
- **Unit tests:** `bundle_faults_retain_valid_outer_signature_and_digest_math` in
  `engine/src/appx.rs`; `a_bundle_entry_defaults_to_neutral_and_rejects_the_rest`
  in `engine/src/parse/appx.rs`.
- **Note:** which certificate must sign the package is POLICY-002. Not every
  failure names the package in its details: APPX-T017.

### APPX-007: A bundle lists each package it holds once, where it is, and holds nothing else

The bundle manifest has one nonempty `Packages`. Each entry names an `.appx` or
`.msix` part of the bundle, no part twice, and gives the `Offset` of its data
and its `Size` as the ZIP records them; the part's CRC is right. Every package
in the bundle is listed, and besides the packages the bundle holds only its
manifest, block map, content types, signature and catalog. Anything else is
`invalid_appx` at `appx`. One package identity may stand under several names.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Packages holds one `Package` or more. Package: `Offset` "Describes the
    offset in bytes into the bundle to the package."
  - relic `bundle.go:71-94` and `:105-109` (`verifyBundle`): the same offset and
    size, no unlisted package and no missing one. It looks at `.appx` names
    alone, and allows other parts.
  - Written argument: a package outside the list is never verified itself, and
    a wrong offset has a consumer read other bytes than those verified.
  - One identity twice: no page or bundle schema read forbids it. Microsoft's
    msix-packaging (25a65f5c) compares file names alone when it reads
    (`AppxBundleManifest.cpp:52-56`). Its packer refuses more, some neutral
    packages and a second `ResourceId` (`BundleValidationHelper.cpp:40-92`,
    `:137-162`): what it writes, not what is valid.
- **Unit tests:** `bundle_faults_retain_valid_outer_signature_and_digest_math` in
  `engine/src/appx.rs`.
- **Note:** two names that differ in case alone are one name twice, and an entry
  spells its part's name with its case. A flat bundle, whose packages stand
  outside it, fails here.

### APPX-008: A package is one plain ZIP whose records follow each other and end with the signature

The file starts with a local record and ends with an end record; neither that nor
a directory entry has a comment. Its records follow each other in the directory's
order without a gap, `AppxSignature.p7x` last, and each has the name, method,
flags, sizes and CRC of its directory entry. Names are
canonical ASCII paths, unique without case, with no `..`, backslash, colon or
percent sign. An entry is stored or DEFLATE, expands to exactly its declared
size and has the right CRC; a file has at most 4,096 entries, of 64 MiB each (a
catalog of 8 MiB, a signature as APPX-014 says) and 256 MiB together, a bundle
and its packages sharing one 256 MiB. Anything else is `invalid_appx` at `appx`, or at `block_map`
where the data of a payload part but the manifest does not expand so.

A ZIP32 file of several disks, encryption, other methods, versions and flags, a
second name in an extra field and symbolic links are `unsupported_appx`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - No Microsoft page read states a ZIP profile.
  - relic `zipmeta.go:33-40` (`verifyMeta`) refuses a record after the
    signature's. osslsigncode `appx.c:2658-2701` (`readZipEOCDR`) wants the end
    record in the last 22 bytes, and `:1877-1890` compares a local record with
    its directory entry.
  - Written argument: two ZIP readers must find the same parts, or one verifies
    what the other does not run. The limits are rssig's own.
- **Unit tests:** `all_truncated_prefixes_and_offset_overflows_are_rejected` and
  `strict_inflation_checks_crc_size_truncation_and_trailing_bytes` in
  `engine/src/parse/appx/zip.rs`;
  `a_bundle_and_its_packages_share_one_expansion_cap` in
  `engine/src/verify/appx.rs`.

### APPX-009: The signature part is PKCX and one Authenticode signature with the file's own SIP identity

`AppxSignature.p7x` is the four bytes `PKCX` and one CMS object with nothing
after it. Another header is `invalid_appx` at `appx`.

The signed SpcIndirectDataContent has the type SPC_SIPINFO_OBJID
(1.3.6.1.4.1.311.2.1.30), version 0x01010000, the UUID
`4BDFC50A-07CE-E24D-B76E-23C839A09FD1` for a package or
`B3585F0F-DEAA-9A4B-A434-95742D92ECEB` for a bundle, and five zero integers.
Another value, or a package's UUID on a bundle, is `malformed_cms` at `cms`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - osslsigncode `appx.c:52-53` and `:386-411` (`appx_spc_sip_info_get`) and
    jsign `APPXFile.java:156-165` (`createIndirectData`) write these values.
    relic `sign.go:32-33` writes the package's UUID on a bundle too, so rssig
    refuses a bundle that relic signs.
  - osslsigncode `appx.c:517-522` and relic `verify.go:86-88` (`readSignature`)
    require `PKCX`. Neither compares the UUID when it verifies.
  - Written argument: the identity says what the digests were computed over, so
    a signature made for a package says nothing about a bundle.
- **Unit tests:** `each_field_of_the_appx_signed_content_is_checked` in
  `engine/src/tests/appx_fixtures.rs`.
- **Note:** the size of the part is APPX-014.

### APPX-010: A package's own XML parts are the ones Windows names, in the schemas rssig reads

A file has `[Content_Types].xml`, `AppxBlockMap.xml` and exactly one of
`AppxManifest.xml` and `AppxMetadata/AppxBundleManifest.xml`. Each is UTF-8 XML
without a DTD, whose root is in a namespace rssig reads: a package manifest's
Windows 8 or Windows 10 one, the 2013 bundle manifest's, the 2010 block map's
and the package format's 2006 one for content types. It has at most 8 MiB and 100,000 nodes.

`[Content_Types].xml` gives every other part a type, once. The manifest, the block
map, the signature, the catalog and a bundle's packages have Windows' own types. The
manifest has one `Identity`, with a well-formed name and version. Its
architecture is one rssig knows, or left out, and then the report has none.
Anything else is `invalid_appx`, at `block_map` for the XML of a block map of at
most 8 MiB and at `appx` for the rest.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Troubleshooting: "The package isn't valid because it's missing a manifest or
    block map".
  - BlockMap and Bundle give their namespaces; relic `blockmap.go:49` and
    `bundle.go:35` read the same two.
  - relic checks no content type; osslsigncode and jsign only add the
    signature's.
  - Written argument: a DTD can declare entities, so the text a reader sees
    depends on the reader. A part of another type or namespace has a meaning
    rssig does not know.
- **Unit tests:** `a_package_identity_reads_the_five_architectures_and_rejects_the_rest` in
  `engine/src/parse/appx.rs`.
- **Note:** what the XML may cost to read is APPX-015. The architecture `x86a64`
  is APPX-T010.

### APPX-011: A bundle feature rssig does not verify is refused, not ignored

A bundle manifest of schema version 1.0 to 5.0 is read with the elements and
attributes that `bundle_identity_inner` and `bundle_metadata` name
(`engine/src/parse/appx.rs`). Refused are:

- a stub package, a compressed package, an optional bundle, an entry without
  `Type`, and any element or attribute they do not name: `invalid_appx` at
  `appx`;
- a signed bundle under a package's name: `unsupported_appx` at `appx`. Under
  another name, or unsigned, it fails as APPX-007 and APPX-006 say.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft documents some of these as valid: Bundle allows `OptionalBundle`,
    and Package `IsStub` and an entry without `Type`, which is then a
    `resource`. rssig refuses them because it does not verify what they refer
    to, or has seen no such bundle.
  - relic `bundle.go:75-77` (`verifyBundle`) refuses a compressed package. It
    reads past elements it does not know.
  - Written argument: a result that ignored an unknown element would say
    "verified" of something it never looked at.
- **Unit tests:** `bundle_faults_retain_valid_outer_signature_and_digest_math` in
  `engine/src/appx.rs`.
- **Note:** whether an entry without `Type` may be read as a resource is
  APPX-T016.

## Tier 2: availability

### APPX-012: A package or bundle that keeps these rules verifies, with each of the three digests

A package or bundle that keeps the other rules of this index verifies, subject to
the rules of the other indexes, POLICY-002 for a bundle among them. It does so with
SHA-256, SHA-384 and SHA-512 alike, the algorithms ALG-003 and ALG-004 leave.
The result's format is `appx_authenticode`, and each signature reports the
digest in `digests.package`.

- **Status:** Decided
- **Decided by:** Microsoft documents, PR #441
- **Pins:** acceptance
- **Sources:**
  - BlockMap lists SHA2-256, SHA2-384 and SHA2-512, and ties the signature's
    algorithm to the block map's.
  - How to sign: "SHA1 isn't valid for signing app packages".
  - osslsigncode `appx.c:1277-1333` and relic `blockmap.go` (`hashAlgs`) read
    the same three.
- **Unit tests:** `independent_signtool_checks_zip64_components_and_every_payload_block`
  in `engine/src/appx.rs`.
- **Note:** independent producers' files are among the fixtures: a package and a
  bundle that jsign signed, and a package that signtool signed (APPX-013).

### APPX-013: The ZIP layouts and manifests that packaging tools write verify

A package or bundle verifies whether its entries are stored or DEFLATE, with
sizes in the local record or in a data descriptor, of 32 or 64 bits, and with a
ZIP or ZIP64 directory. A payload part may be empty or take several blocks.

A bundle may hold several packages of different architectures, resource packages,
and the `Resources` and `Dependencies` that manifests up to schema version 5.0
have.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft names no ZIP layout. Its own tool shows one: a package signed by
    signtool, from jsign's test files, is ZIP64 with DEFLATE and data
    descriptors.
  - Bundle, Packages and Package: several packages, `Type` `resource`, and
    `Resources` and `Dependencies` in an entry.
  - relic `zipmeta.go:28-65` (`verifyMeta`) and osslsigncode `appx.c:908-1000`
    (`appx_write_central_directory`) rebuild both kinds of directory.
- **Unit tests:** `independent_signtool_checks_zip64_components_and_every_payload_block`
  in `engine/src/appx.rs`.
- **Note:** a local record whose own sizes need ZIP64 is refused (APPX-008).

### APPX-014: A bundle's signature parts expand to at most 4 MiB together

The signature part of a package or bundle, `AppxSignature.p7x` with its `PKCX`
header, may be stored compressed and expands to at most 4 MiB. The parts of a
bundle and of all its packages expand to at most 4 MiB together, the bundle's
own counted first and then each package's in manifest order. The package that
takes the sum past that fails the file before it is verified, under either
signature policy and with integrity only: `invalid_appx` at `appx`, message
`bundle packages' total signature size limit`, `details.bundle_package` naming
it. The check comes after that of the 256 MiB a bundle and its packages may
declare uncompressed, whose code and stage it shares, so a package past both
fails that one ([appx.md](appx.md#bundles)).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft: no document was found that limits the size of
    `AppxSignature.p7x` or the number of a bundle's packages (a search of
    learn.microsoft.com on 2026-12-23, not a reading of every page). The sizes
    found are the Store's, of whole files, in
    [App package requirements for MSIX app](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/app-package-requirements)
    (page updated 2026-08-24, read 2026-12-23), "Package format requirements",
    "Package size": ".msixbundle or .appxbundle: 25 GB maximum per bundle" and
    ".msix or .appx packages targeting Windows 10 or Windows 11: 25 GB maximum
    per package".
  - jsign cf5d2ce refuses a signature entry that declares more than 1 MiB
    (`jsign-core/src/main/java/net/jsign/appx/APPXFile.java:210`), one file at
    a time. osslsigncode 04c9aa7e refuses a compressed entry that declares
    more than 1 MiB and at least 100 times its compressed size
    (`appx.c:1929-1930`). relic 02c54d58 expands the entry with no limit
    (`lib/signappx/verify.go:167-183`) and verifies every package of a bundle
    with no count or size (`lib/signappx/bundle.go:95-103`). None bounds the
    signatures of a bundle together.
  - Written argument: the figure is rssig's own, and rejects bundles that no
    reference refuses for this. What a result, verified or failed, holds of
    certificates grows with the signatures as they expand (POLICY-003), not
    with the file, and up to 63 packages each bring a part. With only the 64
    reports of LIMIT-003 to hold it, a bundle of 501 KiB gave 5 GB of JSON and
    one of 925 KiB took over a minute and 7.9 GB of memory, on main at c191409
    (LIMIT-T050, `bundle_report_figures`, whose test at 7a5aca1 builds
    the file of 501 KiB). What one part may hold bounds them
    all instead, as one ZIP's 256 MiB bounds a bundle's packages (APPX-T013),
    so a bundle costs what one package can. It leaves 64 KiB for each of 64
    signatures, or 128 KiB for each of 32 with a timestamp, where a signature
    of this repository's fixtures takes about 3 KB.
- **Unit tests:** `a_bundle_and_its_packages_share_one_signature_cap`,
  `a_package_past_the_signature_cap_is_not_verified` and
  `the_expansion_cap_is_checked_before_the_signature_cap`
  (`engine/src/verify/appx.rs`); `a_signature_part_expands_to_at_most_4_mib`
  (`engine/src/tests/appx_fixtures.rs`: one part's own limit) and
  `a_bundle_is_verified_under_the_4_mib_signature_cap` (there: the cap
  `verify_bundle` passes, where the first three choose their own).
- **Note:** The cases' filler is an unsigned attribute, which counts here and
  is in no report: the bound is of what is expanded, not of what is listed.

### APPX-015: XML whose namespaces and attributes cost too much to read is refused

The content types, the block map, the manifest and the bundle manifest are
refused before they are parsed when their namespaces and attributes would take
the XML parser more than 1,048,576 **XML steps** and 16 for each octet
of the document, [counted from above](parser-bounds.md#the-count). The failure is that of other bad XML in the part,
`invalid_appx` at `appx`, or at `block_map` for the block map, under either
signature policy and with integrity only; a bundle's package is named in
`details.bundle_package`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft states no limit on the pages read ([quoted](parser-bounds.md#why-16-steps-an-octet)).
    [What's different in Windows 10](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/what-s-changed-in-windows-10)
    (updated 2026-05-15) lists 44 namespaces, which all may be in scope.
  - osslsigncode 04c9aa7e parses no XML (`appx.c:1277-1290`), jsign cf5d2ce matches a regular
    expression (`APPXFile.java:199-202`) and relic 02c54d58 parses with no limit
    (`lib/signappx/manifest.go:51-67`).
  - Written argument: the parser's time grows with the square of what a tag or
    a document declares: on main at f33acaf a package of 7 KB took 36 s and 125 MB. The
    figures are rssig's own and refuse what no reference does. 16 reads Microsoft's namespaces however they
    are declared again under their own prefixes, within [a stated time](parser-bounds.md#what-reading-xml-costs); 1,048,576 leave a small document room.
  - A format's XML limits belong to its index ([Boundaries](limit.md#boundaries)), so a `.wsf` has
    [WSH-010](wsh-decisions.md#wsh-010-a-wsf-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused).
- **Unit tests:** those of `engine/src/parse/xml.rs`, and
  `content_types_over_the_limit_are_refused` and
  `a_block_map_over_the_limit_is_refused` (`engine/src/tests/appx_fixtures.rs`).
- **Note:** The count holds for `roxmltree` 0.21.2, which the engine pins
  (BUILD-T066). What the parser reserves before it reads is APPX-017's.

### APPX-017: XML for which the parser would reserve over 288 MiB is refused

The content types, the block map, the manifest and the bundle manifest are
refused before they are parsed when they hold more than 4,194,304 `<` and `=`
together, wherever those stand, a comment included. The failure is APPX-015's, with
a message of its own, and this limit is asked first.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft states no limit on the pages read ([quoted](parser-bounds.md#why-16-steps-an-octet)).
  - osslsigncode 04c9aa7e parses no XML (`appx.c:1277-1290`), jsign cf5d2ce matches a regular
    expression (`APPXFile.java:199-202`) and relic 02c54d58 parses with no limit
    (`lib/signappx/manifest.go:51-67`).
  - Written argument: `roxmltree` 0.21.2 reserves 72 octets for each of the two characters before it
    reads (`parse`, `src/parse.rs`), 604 MB for a part of 8 MiB. Where a process may not have them it
    aborts, with no result for any file of the command. The figure is rssig's own
    ([why](parser-bounds.md#what-the-parser-reserves)): a part of 8 MiB
    passes it only when half its octets are those two.
- **Unit tests:** `a_document_is_read_up_to_its_slots` and
  `what_the_parser_reserves_is_bounded` in `engine/src/parse/xml.rs`.

### APPX-018: An entry of too many DEFLATE blocks for its size is refused

A DEFLATE entry may have 16 blocks and one more for each whole 1,024 octets it
expands to, the last block and those that hold nothing counted. One over that is
refused at the block that passes it, with the failure of any other bad stream in
the entry (APPX-008): `invalid_appx` at `appx`, or at `block_map` for a payload
part but the manifest.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - No Microsoft page read limits the blocks of a stream.
  - osslsigncode 04c9aa7e (`appx.c:2138-2188`), jsign cf5d2ce (`ZipFile.java:95-96`) and relic
    02c54d58 (`lib/signappx/verify.go:167-183`) inflate with no such limit.
  - Written argument: the decoder builds its tables again for each block of codes, 2 to 9 µs, and an empty one
    takes 10 bits, so a bundle of 1 MiB took 10 s and a package of 128 MiB would take minutes. The figure is
    rssig's own, within [a stated time](parser-bounds.md#the-other-formats). Compressors stay far under
    it: libdeflate 01c8a30 ends a block after 5,000 octets at least (`MIN_BLOCK_LENGTH`), zlib
    3a4e515 after 16,383 symbols by default (`lit_bufsize`), and a package's flush comes once each 64 KiB. A flush
    adds an empty block to the one it ends, so a long stream flushed more often than about each 2,048 octets is refused.
- **Unit tests:** `an_entry_is_read_up_to_its_blocks` and
  `an_entry_of_too_many_blocks_is_not_read_to_its_end` in
  `engine/src/parse/appx/zip.rs`.

## Tier 3: result diagnostics

### APPX-016: A package without AppxSignature.p7x is unsigned

A package or bundle whose ZIP is well formed (APPX-008) and has its content
types, block map and manifest (APPX-010) but no `AppxSignature.p7x` is
`unsigned` at `appx`. A part of that name without the `PKCX` header is APPX-009's
`invalid_appx`, and a file that lacks another of those parts as well is
APPX-010's.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - MSIX overview: "All MSIX packages must be signed before installation." So an
    unsigned one is well formed and not installable.
  - relic `verify.go:78-81` (`readSignature`) reports a package without the part
    as not signed.
- **Note:** a package without a signature inside a signed bundle is APPX-006's.
