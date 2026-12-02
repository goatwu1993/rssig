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
hashes remain unsupported even with `--allow-sha1`. CMS signing algorithms retain
the shared RustCrypto limits; a legacy CMS digest still follows the explicit
SHA-1 opt-in. Nested signatures and RFC 3161/PKCS#9 timestamps use the existing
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
signature, 4,096 entries, and 100,000 nodes per XML document. Decompression must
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
([POLICY-002](policy.md#policy-002-under-any-each-primary-verifies-on-its-own-and-only-a-typed-signature-failure-is-set-aside)):
under `--signatures all`, the default, the signing certificate of the
package's first primary signature must be that of the bundle's; under
`--signatures any`, one verified signature of the package, primary or nested,
must share its signing certificate with one verified signature of the bundle.
A certificate that only appears on a side, or whose signature failed there,
never binds. Otherwise the result is `appx_publisher_mismatch`, whose details
name the first verified signing certificate of each side. Every selected
package signature and timestamp is verified with the same configured trust
roots, CRLs, time, signature policy and algorithm options as the bundle.
Bundle Version may differ from the per-package versions.

Resources qualifiers and base/2018 TargetDeviceFamily dependency metadata are
authenticated and parsed as bounded XML. Deployment selection, capability policy,
device applicability, and installability are not evaluated. Unknown manifest
elements/attributes, flat or external package references, optional bundles, stub
packages, compressed package entries, and nested bundles are outside this profile.
The existing ZIP limits apply to both levels: each embedded package is at most
64 MiB, and the entire bundle is at most 256 MiB.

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

Publisher DNs are read with the Rust X.509 parser's RFC 4514 reader, after each
attribute keyword of the manifest schema's Identity Publisher pattern is mapped to
its OID.
RDN sequence, all attribute OIDs, and decoded string values must match the signer,
while recognized ASN.1 string encodings and ordering within an RDN set are
normalized. Unfamiliar values retain their DER-based comparison. This is
deliberately strict: alternative DN orderings, case and spacing conventions, and
arbitrary Windows name-comparison policy are not inferred. Code-signing EKU,
configured roots, key usage, certificate times, verified timestamps, and revocation
remain required under the existing verification options. Embedded certificates are
untrusted candidates.

The keywords and their OIDs (APPX `publisher` rule,
[appx-decisions.md](appx-decisions.md#candidate-rules)). A Windows 8
(`http://schemas.microsoft.com/appx/2010/manifest`) package manifest reads the
left column's keywords and fails on the right column's, even where the RFC 4514
reader knows the name, so it spells those attributes `OID.<oid>`; a Windows 10
foundation package manifest and a bundle manifest read both columns:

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

- The keywords are those of the Publisher pattern in "Identity (Bundle
  schema)", https://learn.microsoft.com/en-us/uwp/schemas/bundlemanifestschema/element-identity
  (updated 2021-05-14, read 2026-12-02): "A string between 1 and 8192
  characters in length that fits the regular expression of a distinguished
  name: "(CN|L|O|OU|E|C|S|STREET|T|G|I|SN|DC|SERIALNUMBER|Description|PostalCode|POBox|Phone|X21Address|dnQualifier|(OID\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))+))=(([^,+="<>#;])+|".*")(, […])*"" (the repeated group elided here).
  "Identity (Windows 8 package schema)",
  https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/appxmanifestschema/element-identity
  (updated 2021-09-20, read 2026-12-02), has the same pattern without the last
  six keywords and says: "The **Publisher** attribute is validated against the
  subject name of the signing certificate when signed packages are opened. If
  the **Publisher** attribute doesn't exactly match the subject name, the
  package is invalid."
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
  `PostalCode`, `POBox` and `Phone` to the same OIDs. jsign 7.6 (cf5d2ce)
  `jsign-core/src/main/java/net/jsign/appx/APPXFile.java:169-185` checks the
  Publisher when signing by reading it with Bouncy Castle's `X500Name` after
  rewriting `S=` to `ST=`, the same for every manifest kind, and has no
  keyword table of its own; osslsigncode 04c9aa7e (`appx.c`) does not read
  the Publisher. Neither settles an OID or the Windows 10 list.
- Keywords are matched exactly, as the schema's pattern spells them. A key that
  is not one of them is read as before: an OID or attribute name the RFC 4514
  reader knows, matched without regard to case (`cn`, `2.5.4.3`, `Email`), or an
  error. The exception is a bundle-only keyword in a Windows 8 manifest, which
  fails even where the RFC 4514 reader knows the name (`PostalCode`). `OID.` takes a dotted OID in its canonical spelling that none of the
  schema's keywords names: the Windows 8 page says "Object identifiers (OIDs)
  with X.500 key names must use the X.500 key name (for example, CN, not
  2.5.4.3)", so `OID.2.5.4.3` fails, while a Windows 8 manifest spells
  telephoneNumber `OID.2.5.4.20`. A keyword's value may be neither empty,
  which the pattern's `+` excludes, nor the RFC 4514 `#` hex form, which its
  `[^,+="<>#;]` excludes. No value, under any key, may end inside an
  escape (`\` alone or with one hex digit): the RFC 4514 reader would drop it,
  so `CN=a\` would match a subject `CN=a` that Windows, which compares the
  Publisher "exactly", would not; under a key that
  is not a keyword (`cn=`, `2.5.4.3=`) a leading `#` is still read as hex DER
  (APPX-T006).
- Microsoft documents no pattern for the Windows 10 foundation schema: "Identity",
  https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-identity
  (updated 2026-06-17, read 2026-12-02), names its type only, as
  `ST_Publisher_2010_v2`. rssig reads the bundle schema's list there: the
  owner's answer (APPX-T005) reads `PostalCode`, a bundle-only keyword, in
  the Publisher of relic 02c54d58 `functest/packages/App1_1.0.3.0_x64.appx`,
  a Visual Studio-built Windows 10 package (its manifest declares
  `http://schemas.microsoft.com/developer/appx/2015/build`).
- This departs from Windows, which the same Windows 8 page describes as
  stricter in spelling and looser in form: Windows separates RDNs with a comma
  followed by a space, quotes values instead of escaping them, forbids
  multi-valued RDNs and requires the key name where one exists. rssig reads
  RFC 4514 separators and escapes, and a bare dotted OID such as `2.5.4.3=`,
  so a Publisher that separates its RDNs with `, ` fails as `invalid_appx`
  (whether to read it is APPX-T006). Of the characters the pattern's
  `[^,+="<>#;]` excludes from an unquoted value, rssig refuses only a leading
  `#` under a keyword, which turns the value into raw DER; `=`, `"`, `<`, `>`, `;` and a later
  `#` are read as value text, compared with the signer's decoded value, so they
  match only a subject that carries them (also part of APPX-T006).

An optional CodeIntegrity catalog is authenticated as package content through
`AXPC`/`AXCI`, but its own catalog signature, membership, and Windows code-integrity
policy are not independently verified. Its report explicitly sets
`signature_verified: false`. This feature does not implement standalone/detached
catalog verification, automatic catalog discovery, Windows publisher policy,
Microsoft Store acceptance, installation checks, OCSP, or Windows policy parity.

## JSON and errors

Success returns `format: "appx_authenticode"`. Every signature includes the existing
`package_digest` with the algorithm and expected/computed component-bundle hex.
Certificate names/RDNs, EKUs, key usage, validity, selected chain, timestamps, and
supplied CRL artifacts retain their existing domain types and trust-mode fields.
Image/script/extended digests and `rdp` are omitted; `page_hashes` is null.

The optional `appx` domain object contains:

- `kind`: `package` or `bundle`.
- `identity`: `name`, `publisher`, `version`, `processor_architecture`, and optional `resource_id`.
- `block_map`: `algorithm`, `files_verified`, `blocks_verified`,
  `uncompressed_bytes`.
- `components`: ordered entries with `component` and `digest` (algorithm,
  expected/computed hex). All reported digests match on success.
- Optional `code_integrity_catalog`: `sha256` and `signature_verified: false`.
- For bundles, `bundle_packages`: entries in manifest order, each with `file_name`,
  `package_type`, `architecture`, optional `resource_id`, `version`, `offset`, `size`,
  and `verification`. Each `verification` is a complete package verification bundle,
  including its own signature/certificate/trust/timestamp and AppX reports. It uses
  `kind: "package"` and omits `bundle_packages`.

When deserializing older single-package reports, a missing `kind` defaults to
`package`. New verification output always includes it.

Other formats omit `appx` entirely. The JSON remains one document per invocation.

New stable error codes are:

| Code | Stage | Meaning |
| --- | --- | --- |
| `invalid_appx` | `appx` or `block_map` | Malformed ZIP/footprint metadata, missing parts, bad framing, or structural block-map mismatch. |
| `unsupported_appx` | `appx` | Nested bundle or unsupported ZIP/package profile. |
| `appx_digest_mismatch` | `package_digest` | Signed package components differ; `details.component` identifies the differing component where possible, and `details.digest` preserves expected/computed evidence. |
| `block_hash_mismatch` | `block_map` | Payload differs from a signed block hash; details include file, zero-based block index, and digest evidence. |
| `appx_publisher_mismatch` | `appx` | Manifest Publisher differs from the signing certificate subject, or a bundle package shares no binding signing certificate with the bundle (`details.file_name`, `bundle_certificate_sha256`, `package_certificate_sha256`). |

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
`rust_backend` (miniz_oxide), `crc32fast`, and `roxmltree`. Resolved-feature review
confirms no zlib/native compression or forbidden crypto backends; webpki retains
only its existing `std`/`alloc` features and RustCrypto adapter.

Read-only implementation references:

- [Microsoft bundle Package schema](https://learn.microsoft.com/en-us/uwp/schemas/bundlemanifestschema/element-package)
- [Microsoft bundle signing](https://learn.microsoft.com/en-us/windows/msix/package/sign-app-package-using-signtool)
- [jsign APPXFile and ZIP records, revision cf5d2ce](https://github.com/ebourg/jsign/tree/cf5d2ceaf2ec80cb793f7377749ef811d4be4d34/jsign-core/src/main/java/net/jsign)
- [relic signappx and ZIP normalization, revision 02c54d5](https://github.com/sassoftware/relic/tree/02c54d584ca9eaa8f648763cd53bc77c4ff3d19c/lib/signappx)
