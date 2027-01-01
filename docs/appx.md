# MSIX/AppX package and bundle verification

`rssig verify app.msix`, `rssig verify app.appx`, and their `.msixbundle`/`.appxbundle`
counterparts verify the embedded `AppxSignature.p7x` signature and package integrity.
Bundles also verify every embedded application or resource package. The library entry point is
`verify_appx`; generic `verify` recognizes ZIP file-record magic before text
signature markers. The CLI also uses MSIX/AppX extensions to classify malformed
input. A filename alone never establishes authenticity. Files are never extracted,
installed, launched, or passed to an external verifier.

## What is verified

The verifier checks all of the following in pure Rust:

1. Consistent, bounded ZIP file records, central directory, data descriptors,
   compression streams, and CRCs.
2. A `PKCX`-prefixed, complete CMS/PKCS#7 Authenticode signature, with no trailing
   DER bytes, using the matching package or bundle SIP identity.
3. All required signed package digest components:
   - `AXPC`: raw ZIP file records before the final signature record.
   - `AXCD`: the central directory and end records reconstructed without the
     signature entry, with corrected offsets, byte counts, and entry counts.
   - `AXCT`: decompressed `[Content_Types].xml`.
   - `AXBM`: decompressed `AppxBlockMap.xml`.
   - `AXCI`: decompressed `AppxMetadata/CodeIntegrity.cat`, when present.
4. Block-map coverage of every non-footprint payload part, including the manifest,
   with exact names, order, sizes, local-header sizes, 64 KiB block counts, hashes,
   and supported DEFLATE block boundaries.
5. Manifest Publisher binding to every selected signing certificate's complete
   subject DN, followed by the shared code-signing trust, timestamp, and local-CRL
   checks when those checks are configured.

The signed DigestInfo carries `APPX` plus component labels and digest bytes,
not a second hash of that bundle. Component order is `AXPC`, `AXCD`, `AXCT`, `AXBM`,
then optional `AXCI`; unknown, duplicate, or reordered labels are rejected.
The SIP uses `SPC_SIPINFO_OBJID` (`1.3.6.1.4.1.311.2.1.30`), version `0x01010000`,
UUID `4BDFC50A-07CE-E24D-B76E-23C839A09FD1` for packages or
`B3585F0F-DEAA-9A4B-A434-95742D92ECEB` for bundles, and five zero reserved integers.
The SIP kind must match the manifest kind.

SHA-256, SHA-384, and SHA-512 package/block-map digests are supported. The block-map
algorithm must match the signed package DigestInfo algorithm. SHA-1 package/block
hashes remain unsupported even with `--allow-sha1`
([ALG-003](alg.md#alg-003-the-appx-block-map-hash-method-is-sha-256-sha-384-or-sha-512),
[ALG-004](alg.md#alg-004-a-digest-is-sha-1-sha-256-sha-384-or-sha-512-and-any-other-is-unsupported)). CMS signing algorithms retain
the shared RustCrypto limits. The package or bundle signer digests with its
DigestInfo's algorithm
([CMS-018](cms.md#cms-018-an-authenticode-signature-names-one-digest-algorithm-its-signers)),
which is never SHA-1 here, so no SHA-1 SignerInfo verifies even with
`--allow-sha1`; the opt-in still reaches a timestamp's SHA-1 digests. Nested signatures and RFC 3161/PKCS#9 timestamps use the existing
engine and fail if any selected verification fails.

## ZIP and compression scope

Supported archives are single-volume, nonempty ZIP32 or bounded ZIP64 packages
with contiguous local records in central-directory order, beginning at byte zero.
The signature must be the final local record. ZIP64 end records/locators and
central ZIP64 size/offset extra fields are supported within the same size limits.
Local size fields must be ordinary 32-bit sizes or zero fields accompanied by
matching streaming descriptors; local headers requiring ZIP64 size sentinels are
outside this initial profile. Streaming descriptors support 32-bit and 64-bit
sizes, with or without descriptor signatures.

Stored and raw-DEFLATE methods are supported. Compressed mapped payload blocks
must produce exactly the declared uncompressed block length from their declared
compressed `Size`. Their sizes must exclude the final two-byte stream terminator,
which must end the stream without producing further payload. This supports the
flush-per-block form used by the independent fixtures. Footprint XML/signature
entries can use ordinary complete raw-DEFLATE streams.

The file-size limits are 256 MiB input, 256 MiB total declared uncompressed data,
64 MiB per entry, 8 MiB per XML/optional catalog footprint, 4 MiB for the package
signature (which a bundle shares with its packages, [Bundles](#bundles)), 4,096 entries, and 100,000 nodes per XML document, whose namespaces and
attributes may take at most 1,048,576 comparisons and 16 for each octet
([APPX-015](appx-decisions.md#appx-015-xml-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused)),
and which may hold at most 4,194,304 `<` and `=` together
([APPX-017](appx-decisions.md#appx-017-xml-for-which-the-parser-would-reserve-over-288-mib-is-refused)). A deflated entry
may have 16 DEFLATE blocks and one for each 1,024 octets it expands to
([APPX-018](appx-decisions.md#appx-018-an-entry-of-too-many-deflate-blocks-for-its-size-is-refused)). Decompression must
consume exactly the compressed bytes and emit exactly the declared byte count;
truncation, expansion beyond bounds, trailing compressed streams, and CRC errors
are rejected.

Entry names are canonical ASCII paths, compared case-insensitively for duplicate
detection. Absolute/traversal paths, empty path components, backslashes in ZIP
names, colons, percent-encoded paths, controls, and trailing-dot/space components
are rejected. Block-map directory separators use backslashes and must map exactly
to the ZIP names. Unicode entry names, alternate Unicode name extra fields,
directory entries, symlinks, encryption, unsupported compression/flags/versions,
archive/entry comments, split archives, gaps/overlaps, and appended data are
outside the supported profile. Unknown extra fields are bounded and preserved as
signed raw metadata; fields do not provide an alternative filename view.

Encrypted packages are not supported.

## Bundles

Supported bundles contain stored (uncompressed) `.appx` or `.msix` package entries
and `AppxMetadata/AppxBundleManifest.xml`. The bundle manifest uses the 2013 bundle
namespace and the core Identity/Packages layout of schema versions 1.0 through 5.0.
It must contain exactly one Identity and one nonempty Packages list. Every listed
package must exist exactly once with the declared ZIP data offset and byte size;
unlisted payload parts and duplicate filenames are rejected. ZIP CRCs are checked
for embedded packages as well as the footprint files.

The outer block map covers the bundle manifest and omits embedded package entries.
Those bytes are authenticated by the outer `AXPC` digest and by each package's own
signature, component digests, and complete block map. Every embedded package must
have a supported signature; unsigned packages fail even when the outer bundle is
signed. A bundle cannot contain another bundle.

Each package's Name must match the bundle Name. Its Version, effective architecture
(defaulting to neutral), ResourceId, and ResourcePackage flag must match its package
entry. Each package binds to the bundle through a signing certificate that
verified on both sides, compared by the SHA-256 of its DER encoding
([POLICY-002](policy.md#policy-002-a-bundles-package-binds-to-the-bundle-by-a-signing-certificate-that-verified-on-both-sides)):
under `--signatures all`, the default, the signing certificate of the
package's primary signature must be that of the bundle's, nested signatures
taking no part; under
`--signatures any`, one verified signature of the package, primary or nested,
must share its signing certificate with one verified signature of the bundle.
A certificate that only appears on a side, or whose signature failed there,
never binds. Otherwise the result is `appx_publisher_mismatch`, whose details
name the signing certificate of each side's primary under `all` and of each
side's first verified signature under `any`. A package, bundle or nested
signature whose SignedData holds more than one SignerInfo is `malformed_cms`
at `cms`, with `details.signer_infos`, as in every Authenticode format
([CMS-017](cms.md#cms-017-an-authenticode-signeddata-holds-one-signerinfo)): fatal under both policies for the package's or
bundle's own SignedData, and for a nested one that nested signature's own
failure, which `--signatures any` sets aside. So is one whose SignedData
version is not 1
([CMS-010](cms.md#cms-010-signeddata-and-signerinfo-must-be-well-formed-with-supported-versions)),
with no `details.signer_infos`; a bundle member's carries the bundle's
`details.bundle_package`. Every selected
package signature and timestamp is verified with the same configured trust
roots, CRLs, time, signature policy and algorithm options as the bundle.
Bundle Version may differ from the per-package versions.

Resources qualifiers and base/2018 TargetDeviceFamily dependency metadata are
authenticated and parsed as bounded XML. Deployment selection, capability policy,
device applicability, and installability are not evaluated. Unknown manifest
elements/attributes, flat or external package references, optional bundles, stub
packages, compressed package entries, and nested bundles are outside this profile.
The ZIP limits above apply to the bundle and to each embedded package, which is
an entry of the bundle and so at most 64 MiB. The bundle and its packages
together also declare at most 256 MiB of uncompressed data: the bundle's own
total, which counts each package at its stored size, plus the total each package
declares. The package that takes the sum past that is refused before it is
verified, as `invalid_appx` at `appx` with `details.bundle_package` naming
it (APPX-T013). The bound is rssig's own: Microsoft documents none, and
relic 02c54d58 verifies each package of a bundle with no count or size
(`lib/signappx/bundle.go:95-103`).

The signature parts of a bundle and of its packages expand to at most 4 MiB
together, what one part may expand to
([APPX-014](appx-decisions.md#appx-014-a-bundles-signature-parts-expand-to-at-most-4-mib-together)).
The package that takes the sum past that is refused before it is verified,
after the check above, as `invalid_appx` at `appx` with
`details.bundle_package`.

## XML, identity, and catalogs

Package XML is decoded as UTF-8 (a UTF-8 BOM is accepted); encoding declarations
do not select another decoder. DTDs are disabled, no external entities/resources
are fetched, and XML namespace identity is checked. Block-map files/blocks and
content-type entries reject unsupported elements/attributes and duplicate entries.
Content types must cover payload/footprint parts, with the expected manifest,
block-map, signature, and optional catalog MIME types.

Manifest root namespaces supported here are the Windows 10 foundation namespace
and the 2010 AppX manifest namespace. Exactly one direct `Identity` is selected.
The report includes Name, Publisher, four-component Version, optional supported
ProcessorArchitecture, and optional ResourceId. Manifest application/capability semantics and installability
are not validated.

Publisher DNs are read by Microsoft's Publisher grammar, with rssig's own
reader (`engine/src/parse/appx/publisher.rs`), and each attribute keyword of
the manifest schema's Identity Publisher pattern is mapped to its OID. The RDNs
are listed last first, as Windows writes them.
The RDN sequence, all attribute OIDs, and decoded string values must match the
signer. Every Publisher value is a string, compared with the signer's value
decoded from any ASN.1 string type rssig recognizes. A multi-valued signer RDN
never matches, since the grammar cannot spell one. A signer value rssig does
not decode as a string is compared as the text `<tag>:<hex>`, the tag in the
`der` crate's `Debug` spelling (`Tag(0x04: OCTET STRING):6162`; a UniversalString, which `der` has no tag for, as `Tag(0x1c: UniversalString)`, PATH-034), not the
report's documented `asn1_tag` (`octet_string`), so a Publisher value written
that way matches it (APPX-T008). This is deliberately strict: alternative DN orderings, case and spacing conventions, and
arbitrary Windows name-comparison policy are not inferred. Code-signing EKU,
configured roots, key usage, certificate times, verified timestamps, and revocation
remain required under the existing verification options. Embedded certificates are
untrusted candidates.

The grammar
([APPX-004](appx-decisions.md#appx-004-a-publisher-is-read-by-windows-grammar-not-rfc-4514)
and [APPX-005](appx-decisions.md#appx-005-a-publishers-keys-are-the-keywords-of-its-manifests-schema)). The owner decided in
APPX-T006 to read Windows' grammar in place of RFC 4514; the refusals beyond
Microsoft's pattern (Unicode white space at an edge, quoting only where
Windows quotes, a backslash in any value, the empty quoted value, a newline,
and a carriage return Windows would quote) were decided without asking, as
the last bullets below say:

- At most 8192 characters, of RDNs `KEY=VALUE` separated by exactly a comma
  and one space (`CN=a, O=b`). A bare comma (`CN=a,O=b`), another separator
  or a multi-valued RDN (`+`) fails as `invalid_appx`.
- A value is unquoted, of at least one character, none of `,` `+` `=` `"`
  `<` `>` `#` `;`, a backslash or a newline, and with no white space at
  either end (any character Unicode calls white space, as Rust's
  `char::is_whitespace` does); or, only where Windows quotes it (that white
  space or one of those characters), `"`-quoted, with `""` for a quote inside it
  (`O="Contoso, Inc."`, `CN="William ""Bill"" Smith"`), of at least one
  character and no backslash or line break (the pattern's `".*"`, where an
  XML Schema `.` matches no line break). There are no backslash escapes and no `#` hex
  values.
- A key is one of the schema's keywords, matched exactly with case, or
  `OID.` and a dotted OID in its canonical spelling that none of the
  schema's keywords names, within the limits of the RustCrypto `const-oid`
  type rssig reads it into: three arcs or more, the first at most 2 and the
  second at most 39, every later arc below 2^28, and an encoding of at most
  39 bytes. This rejects more than the pattern, whose arcs are unbounded: a
  UUID OID under `2.25` fails, and so does a two-arc OID. rssig encodes the
  OID itself, since `const-oid`'s own string parser overflows on an arc past
  32 bits, encodes arcs from 2^28 up that it then panics printing, and
  encodes an arc of 128 as 0. Any other key fails: a lowercase or other name
  (`cn`, `st`, `title`, `postalcode`, `Email`), a bare dotted OID
  (`2.5.4.3`), and `OID.2.5.4.3`.

The keywords and their OIDs. A Windows 8
(`http://schemas.microsoft.com/appx/2010/manifest`) package manifest reads the
left column's keywords and fails on the right column's, so it spells those
attributes `OID.<oid>`; a Windows 10 foundation package manifest and a bundle
manifest read both columns:

| Windows 8 keyword | OID | Bundle schema only | OID |
|---|---|---|---|
| `CN` | 2.5.4.3 | `Description` | 2.5.4.13 |
| `L` | 2.5.4.7 | `PostalCode` | 2.5.4.17 |
| `O` | 2.5.4.10 | `POBox` | 2.5.4.18 |
| `OU` | 2.5.4.11 | `Phone` | 2.5.4.20 |
| `E` | 1.2.840.113549.1.9.1 | `X21Address` | 2.5.4.24 |
| `C` | 2.5.4.6 | `dnQualifier` | 2.5.4.46 |
| `S` | 2.5.4.8 | | |
| `STREET` | 2.5.4.9 | | |
| `T` | 2.5.4.12 | | |
| `G` | 2.5.4.42 | | |
| `I` | 2.5.4.43 | | |
| `SN` | 2.5.4.4 | | |
| `DC` | 0.9.2342.19200300.100.1.25 | | |
| `SERIALNUMBER` | 2.5.4.5 | | |
| `OID.<oid>` | the dotted OID | | |

- The grammar and the keywords are those of the Publisher pattern in
  "Identity (Bundle schema)",
  https://learn.microsoft.com/en-us/uwp/schemas/bundlemanifestschema/element-identity
  (updated 2021-05-14, read 2026-12-02): "A string between 1 and 8192
  characters in length that fits the regular expression of a distinguished
  name : "(CN|L|O|OU|E|C|S|STREET|T|G|I|SN|DC|SERIALNUMBER|Description|PostalCode|POBox|Phone|X21Address|dnQualifier|(OID\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))+))=(([^,+="<>#;])+|".*")(, ((CN|L|O|OU|E|C|S|STREET|T|G|I|SN|DC|SERIALNUMBER|Description|PostalCode|POBox|Phone|X21Address|dnQualifier|(OID\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))+))=(([^,+="<>#;])+|".*")))*".
  Further, semantic validation ensures that the string is compliant with
  CertNameToStr Windows API implementation of X.500 rules."
  "Identity (Windows 8 package schema)",
  https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/appxmanifestschema/element-identity
  (updated 2021-09-20, read 2026-12-02), has the same pattern without the last
  six keywords and gives the rules it is written by: "The **Publisher**
  attribute is validated against the subject name of the signing certificate
  when signed packages are opened. If the **Publisher** attribute doesn't
  exactly match the subject name, the package is invalid." "Object
  identifiers (OIDs) with X.500 key names must use the X.500 key name (for
  example, CN, not 2.5.4.3)." "OIDs without X.500 key names are identified
  with the "OID." prefix (for example, OID.2.5.4.34)." "Multiple relative
  distinguished name (RDN) entries are separated by a comma followed by a
  space (for example, CN=JohnSmith, O=Contoso)." "The RDN value has quotes
  around it only if it contains leading or trailing white space or one of the
  following characters (for example, CN=" JohnSmith", O="C++ Inc."):", a
  list of comma, plus sign, equal sign, inch mark, "Backslash followed by the
  letter n (\n)", less than sign, greater than sign, number sign and
  semicolon. "If the RDN value contains an inch mark, the inch mark must have
  double quotes ("") in addition to being enclosed in quotes (for example,
  CN="William ""Bill"" Smith")." "Multivalued RDN are not allowed (for
  example, CN=JohnSmith + O=Contoso)."
- The pattern's quoted alternative is `".*"`; rssig reads it by the quoting
  rule above, so a quoted value ends at the first `"` that is not doubled.
- The OIDs of `CN`, `L`, `O`, `OU`, `E`, `C`, `S`, `STREET`, `T`, `G`, `I`,
  `SN` and `DC` are the X.500 key table of "CertStrToNameA function
  (wincrypt.h)",
  https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certstrtonamea
  (updated 2024-11-20, read 2026-12-02), for example "S / ST | 2.5.4.8 |
  szOID_STATE_OR_PROVINCE_NAME" and "T / Title | 2.5.4.12 | szOID_TITLE".
  Microsoft gives no OID for the other seven on these pages; each is the X.520
  attribute type of the same name in RFC 4519 (`X21Address` is `x121Address`,
  which "CERT_RDN_ATTR structure (wincrypt.h)",
  https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/ns-wincrypt-cert_rdn_attr,
  updated 2024-02-22, lists as `szOID_X21_ADDRESS`, "Numeric string.
  Telecommunications addressing attribute."). relic 02c54d58
  `lib/x509tools/names.go:79-85` maps `SERIALNUMBER`, `Description`,
  `PostalCode`, `POBox` and `Phone` to the same OIDs. jsign and
  osslsigncode have no keyword table of their own (below), so neither
  settles an OID or the Windows 10 list.
- relic 02c54d58 reads the Publisher the same way in the main: it formats
  the signer's subject in Microsoft's style and compares the string with the
  Publisher exactly (`lib/signappx/manifest.go:73-76`), joining RDNs, last
  first, with `, ` (`lib/x509tools/names.go:107-115`) and quoting a value
  with `""` for a quote (`lib/x509tools/names.go:163-177`). It departs from
  the Windows 8 page in details, and rssig follows Microsoft there, so it
  refuses some spellings relic writes and accepts: relic also quotes a value
  with `'` (`O="O'Reilly Media"`, which rssig refuses as quoted where Windows
  would not quote), treats only an ASCII space at an edge as white space
  (so it writes `CN=a\r` unquoted, which rssig refuses), names userId `UID`
  (`lib/x509tools/names.go:80`), which is not a keyword of the pattern, and
  joins a multi-valued RDN with ` + `; and it writes an empty value as
  `""`, which rssig refuses as empty. jsign
  7.6 (cf5d2ce) `jsign-core/src/main/java/net/jsign/appx/APPXFile.java:169-185`
  reads the Publisher when signing with Bouncy Castle's `X500Name`, after
  rewriting `S=` to `ST=`, the same for every manifest kind; `X500Name` reads
  RFC 4514 and Windows' form alike, so it accepts more than rssig: a bare comma,
  escapes, `+` and lowercase names. rssig departs from jsign because
  Microsoft documents the one grammar, and relic, the other reference that
  checks the Publisher, keeps to its separators and quoting. osslsigncode 04c9aa7e (`appx.c`) does
  not check the Publisher.
- Microsoft documents no pattern for the Windows 10 foundation schema: "Identity",
  https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-identity
  (updated 2026-06-17, read 2026-12-02), names its type only, as
  `ST_Publisher_2010_v2`. rssig reads the bundle schema's list there: the
  owner's answer (APPX-T005) reads `PostalCode`, a bundle-only keyword, in
  the Publisher of relic 02c54d58 `functest/packages/App1_1.0.3.0_x64.appx`,
  a Visual Studio-built Windows 10 package (its manifest declares
  `http://schemas.microsoft.com/developer/appx/2015/build`).
- This departs from the pattern, and rejects more than it, where the
  pattern admits a value Windows does not write or the owner's answer
  rejects. A backslash, which the pattern reads as a character, is refused
  anywhere, so no RFC 4514 escape is ever read (whether a literal backslash
  may be read is APPX-T007). An empty quoted value (`""`) fails, as
  APPX-T005 refuses an empty one. White space at either end of an unquoted
  value, or a newline in one, fails, because Windows quotes it; Microsoft
  does not say which characters are white space, so rssig takes Unicode's,
  the widest reading: a value that ends in a no-break space fails unquoted,
  and reads quoted (`CN="a\u{a0}"`), even if Windows would write it
  unquoted, as relic, which takes only an ASCII space, does. A quoted value that Windows
  would not quote (`CN="a"`) fails, because Windows quotes "only if" it must
  and compares the Publisher "exactly", and relic compares the strings
  exactly; so each name has one spelling. `OID.` for an OID a keyword names
  fails, as the Windows 8 page says.
- A value that holds a newline (LF), or a carriage return (CR) in a value
  Windows quotes (one with white space at an edge or one of the characters
  it quotes, as `a\r` or `a,b\rc`), has no spelling rssig reads: Windows quotes it, and a quoted value may hold no line break.
  rssig takes the Windows 8 page's "Backslash followed by the letter n (\n)"
  to mean the newline character, the C escape it is written as; read
  literally it names a backslash, which rssig refuses in any value, so
  under either reading rssig rejects at least what Windows does. Microsoft's
  pages conflict here: the Windows 8 page says Windows quotes a value with
  "\n", and the pattern's quoted `".*"` admits no line break, while its
  unquoted `[^,+="<>#;]` does. relic 02c54d58 quotes a value with a newline,
  and a value with a CR when one of the characters it quotes or an ASCII
  space at an edge makes it quote the value, and compares it
  (`lib/x509tools/names.go:163-177`); otherwise it writes a CR at an edge
  unquoted. jsign reads any spelling. rssig refuses them all, which
  rejects more than every reference; whether to read them is APPX-T007.

An optional CodeIntegrity catalog is authenticated as package content through
`AXPC`/`AXCI`, but its own catalog signature, membership, and Windows code-integrity
policy are not independently verified. Its report explicitly sets
`signature_verified: false`, and the file's `warnings` then hold
`{"code": "catalog_not_verified"}`. This feature does not implement
catalog membership, automatic catalog discovery, Windows publisher policy,
Microsoft Store acceptance, installation checks, OCSP, or Windows policy parity.

## JSON and errors

A package verified through a catalog (`--catalog`, CAT-005) is judged by the
catalog's signature, not its own: the result has no `appx` and no
`catalog_not_verified`, and `digests` has `file`, on the signatures CAT-008
names. What follows is of a package's own signature.

Success returns `format: "appx_authenticode"`. Every verified signature has
`digests.package`, with the `algorithm` and, as `value`, the component-bundle hex:
the signed digest, which the package was found to have. The signer, its path, the
time, the timestamp, `policy` and `warnings` are those of every format
([output contract](cli.md#output-contract)). `digests` has no `image`, `script`, `extended` or
`page_hashes`, and the result has no `rdp`.

The optional `appx` domain object contains:

- `kind`: `package` or `bundle`.
- `identity`: `name`, `publisher`, `version`, and optional `processor_architecture` (left out when the
  manifest Identity has no `ProcessorArchitecture`, never `null`, APPX-T004) and `resource_id`.
- `block_map`: `algorithm`, `files_verified`, `blocks_verified`,
  `uncompressed_bytes`.
- `components`: ordered entries with `component` and `digest` (algorithm,
  expected/computed hex). All reported digests match on success.
- Optional `code_integrity_catalog`: `sha256` and `signature_verified: false`,
  which the file's warning `catalog_not_verified` says beside it.
- For bundles, `bundle_packages`: entries in manifest order, each with `file_name`,
  `package_type`, `architecture` (the entry's `Architecture`, `neutral` when it has none, so
  always written by a verification; the member is optional so that a missing one reads as `None`,
  and is never `null`, APPX-T004), optional `resource_id`, `version`, `offset`, `size`,
  and `verification`. Each `verification` is that package's own answer: `format`,
  `file_sha256`, `policy`, `signatures`, `warnings` and `appx`, as an accepted
  file's result has them, and never `certificates` or `crls`, which the bundle's
  result lists when asked. Its `appx` has `kind: "package"` and no
  `bundle_packages`. In the library `Verification::bundle_members` gives each
  package's `Verification`, in the same order.

`kind` is required: a report without it does not deserialize, and every
verification writes it ([migration note](library.md#required-appxreportkind)).

Other formats omit `appx` entirely. The JSON remains one document per invocation.

New stable error codes are:

| Code | Stage | Meaning |
| --- | --- | --- |
| `invalid_appx` | `appx` or `block_map` | Malformed ZIP/footprint metadata, missing parts, bad framing, or structural block-map mismatch. |
| `unsupported_appx` | `appx` | Nested bundle or unsupported ZIP/package profile. |
| `appx_digest_mismatch` | `package_digest` | Signed package components differ; `details.component` identifies the differing component where possible, and `details.digest` preserves expected/computed evidence. |
| `block_hash_mismatch` | `block_map` | Payload differs from a signed block hash; details include file, zero-based block index, and digest evidence. |
| `appx_publisher_mismatch` | `appx` | Manifest Publisher differs from the signing certificate subject (`details.publisher`, and `details.certificate`, which names the certificate, [PATH-042](path.md#path-042-an-error-names-a-certificate-by-its-subject-and-sha-256)), or a bundle package does not bind to the bundle: under `--signatures all` its primary's signing certificate is not the bundle's primary's, and under `any` it shares no verified signing certificate with the bundle (`details.file_name`, `bundle_certificate_sha256`, `package_certificate_sha256`). |

Missing embedded signatures return `unsigned` at `appx`. Unsupported algorithms,
CMS/SIP, timestamps, certificates, and revocation retain shared typed errors.

## Fixtures and validation limits

The committed synthetic fixtures are small, inert ZIP containers containing test
text and a synthetic manifest; they are not installable applications. Never install
or execute them. A separate multi-block fixture exercises 64 KiB boundaries.
Deterministic public test-only keys, fixed time `1800000000`, configured test roots,
and local CRLs make ordinary tests independent of OS roots, network, and wall time.
The builder independently constructs ZIP records, block maps, and signature digest
bundles without calling the production hasher. Dedicated invariant tests prove
that payload-tampered packages retain valid original CMS signatures and that
invalid signed block maps/publishers have valid package digests and signature math.

`appx-independent-jsign.msix` is `appx-jsign-input.msix` independently signed by
jsign 7.6 with the public deterministic RSA-2048 test identity exported by the
existing `export_msi_test_identity` helper. Its manifest publisher is the identity's
CN `rssig independent MSI test signer`. The bad counterpart changes one stored
payload byte while preserving its complete original signature.

`appx-independent-signtool.msix` is an unmodified upstream jsign test resource,
`minimal-signed-by-signtool.msix`, from pinned revision
`cf5d2ceaf2ec80cb793f7377749ef811d4be4d34`, under the upstream Apache-2.0 license.
The exact signtool version is not recorded. Manifest creation metadata mentions
MSIX Packaging Tool 1.2023.319.0, which is not a signtool-version claim. Its ZIP64
streaming DEFLATE structure, signed package components, all five payload blocks,
CMS signature, and publisher binding are verified in explicit integrity-only mode.
This is a specific independent-artifact check, not a Windows oracle or general
interoperability/trust-policy validation. Per-artifact provenance and SHA-256 hashes
are committed in the fixture manifest.

Bundle fixtures cover multiple embedded packages, resource packages, ZIP64,
streaming descriptors, SHA-256/384/512, RFC 3161 and PKCS#9 timestamps, manifest
binding, inner signature/digest/timestamp faults, ZIP CRCs, and unlisted payloads.
Invariant tests confirm that targeted inner-package and manifest faults retain
valid outer CMS signatures and package digests.

`appxbundle-independent-jsign.msixbundle` contains the committed
`appx-independent-jsign.msix`, is assembled by the independent test ZIP recipe,
and is signed externally by jsign 7.6 with the same public test identity. Both
outer and inner signatures are verified. This is a synthetic container signed by
an independent signer, not a MakeAppx- or Windows-produced bundle. Its bad pair
changes byte 90 while preserving the complete original outer signature.

Normal tests consume committed artifacts only. To intentionally regenerate the
synthetic corpus and export public test credentials:

```sh
cargo test --locked regenerate_cli_fixtures -- --ignored
cargo test --locked export_msi_test_identity -- --ignored
```

Copy `appx-jsign-input.msix` to `appx-independent-jsign.msix` in a maintenance
directory. The exporter writes `key.pem` and `certificate.pem` under
`std::env::temp_dir()/rssig-msi-test-signing`. Sign with a JRE and jsign 7.6:

```sh
java -jar jsign-7.6.jar --keyfile key.pem --certfile certificate.pem \
  --alg SHA-256 appx-independent-jsign.msix
```

Review/copy the result, derive the payload mutation, and update manifest hashes.
For the independent bundle, copy `appxbundle-jsign-input.msixbundle` to
`appxbundle-independent-jsign.msixbundle` and sign it with the same command and
credentials. Its embedded package is already independently signed. The maintenance
generator consumes that committed package, so run `regenerate_cli_fixtures`
again whenever it is signed afresh; normal tests only read committed files.
External signing tools are never required for normal builds, verification, or
Cargo tests. The new runtime dependencies are pure Rust `flate2` with only the
`rust_backend` (miniz_oxide, which rssig also calls itself to count DEFLATE blocks), `crc32fast`, and `roxmltree`. Resolved-feature review
confirms no zlib/native compression or forbidden crypto backends; webpki retains
only its existing `std`/`alloc` features and RustCrypto adapter.

Read-only implementation references:

- [Microsoft bundle Package schema](https://learn.microsoft.com/en-us/uwp/schemas/bundlemanifestschema/element-package)
- [Microsoft bundle signing](https://learn.microsoft.com/en-us/windows/msix/package/sign-app-package-using-signtool)
- [jsign APPXFile and ZIP records, revision cf5d2ce](https://github.com/ebourg/jsign/tree/cf5d2ceaf2ec80cb793f7377749ef811d4be4d34/jsign-core/src/main/java/net/jsign)
- [relic signappx and ZIP normalization, revision 02c54d5](https://github.com/sassoftware/relic/tree/02c54d584ca9eaa8f648763cd53bc77c4ff3d19c/lib/signappx)
