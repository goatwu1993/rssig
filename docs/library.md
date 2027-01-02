# Parsing and verification

The library is the engine package, `rssig-engine` (`engine/`): parsing,
inspection and verification over caller-supplied bytes, trust store, time and
policy, with injected collaborators. It reads no files, clock or network and
enumerates no OS roots. The application package, `rssig`, adds the CLI and the
default collaborators (`rssig::crl::HttpCrlSource`, `rssig::roots::system_roots`)
and re-exports the engine as `rssig::engine`. See [code
responsibilities](architecture.md).

`rssig_engine::parse::Pe` parses supported signed PE headers and ranges. Its
`signature()` method extracts the one CMS object of the certificate table's
one entry (PE-008) and checks certificate-table framing and padding. It
neither hashes the image nor authenticates its signature.
The existing signed-PE layout restrictions still apply: this is not a general
PE loader or unsigned-image inspection API.

`rssig_engine::parse::Cab` and `rssig_engine::parse::Navx` parse the supported signed container
layouts without decompression or payload interpretation. `as_bytes()` borrows the
original file, and `signature()` borrows the opaque embedded signature: CAB
includes its declared padding; NAVX excludes the NXSB wrapper. Container parsing
does not decode CMS or validate its padding. Those checks still run immediately
before signature verification: CAB permits at most seven zero bytes after the
CMS object, while NAVX permits none. A malformed CMS envelope or a changed payload
can therefore still be inspected as a structurally valid container.

Both expose `authenticode_chunks()`, an array of borrowed slices in digest order.
CAB returns four chunks: magic, header bytes 8..34, four validated zero reserve
bytes at 56..60, and cabinet bytes 60..cbCabinet. Borrowing those zero bytes is
equivalent to hashing the canonical zero cabinet index and empty structure1
length. NAVX returns one chunk containing its entire 40-byte header and payload.
Every chunk borrows the original input; accessing chunks or signatures allocates
nothing. CAB parsing uses temporary allocations for folder/file bounds checks.
The existing [CAB](cab.md) and [NAVX](navx.md) layout restrictions still apply.

```rust
use rssig_engine::parse::Cab;
use sha2::{Digest, Sha256};

fn cabinet_digest(bytes: &[u8]) -> Result<Vec<u8>, rssig_engine::parse::Error> {
    let cab = Cab::parse(bytes)?;
    let mut hash = Sha256::new();
    for chunk in cab.authenticode_chunks() {
        hash.update(chunk);
    }
    Ok(hash.finalize().to_vec()) // A computed digest, not an integrity/trust verdict.
}
```

## MSI/MSP and AppX structural adapters

The optional `msi` and `appx` features enable public structural parsers without
verification, Serde reports, CLI, clocks, roots, or filesystem reads. Both require
`std`: `msi` uses the Rust CFB adapter; `appx` uses the bounded Rust ZIP/DEFLATE
and XML adapters. The `verify` feature enables both. These
features do not change the base `no_std + alloc` parser support.

`parse::Msi` borrows the original CFB bytes and owns the extracted CMS and optional
extended digest streams. `extended_digest()` distinguishes an absent stream from
an empty present stream. `update_metadata()` and `update_content()` stream the
canonical bytes into any RustCrypto `digest::Update` sink, in the existing MSI
name order. Both omit the signature, and `update_metadata()` the extended digest
too; `update_content()` feeds a stored extended digest where its stream's name
sorts. The caller computes the extended digest and compares it with the stored
one. These methods
store no computed digests or verification claims. An error can leave the
caller's sink partially updated; discard it before retrying. MSP uses this same
parser and does not require an original MSI or perform patch applicability checks.

`parse::Appx` borrows immutable ZIP bytes and owns the extracted opaque CMS.
`parts()` exposes borrowed ZIP records, offsets, sizes, compression methods and
compressed bytes. `AppxPart::read(limit)` bounds decoding and checks exact
DEFLATE termination and CRC. CRC checks detect archive corruption; they do not
authenticate the package. `digest_inputs()` returns the canonical AXPC, AXCD,
AXCT, AXBM, and optional AXCI inputs in signed order. AXPC borrows the original
file bytes; the rewritten unsigned directory and decoded parts are owned.
Repeated calls produce the same inputs and never populate reports.

Manifest/content-type and block-map parsing is explicit and deferred.
`identity()`, `content_types()`, `resource_package()` and `bundle_identity()`
decode the supported XML profiles; `bundle_packages()` returns entries with
exact borrowed payload ranges and preserves offset/size, CRC, duplicate, orphan,
and supported-profile checks. None authenticates a signer, binds the Publisher,
or verifies a child package. `BlockMap::parse(&appx.block_map_bytes()?)` decodes
bounded XML; `hash_method()` preserves its URI even if verification does not
support it. File attributes, blocks, hash bytes, and compressed sizes are decoded
on demand in document order. Successful XML parsing alone does not assert that
the map covers the ZIP or that any payload hash matches. Compressed boundary
checks are separately available on `AppxPart` without authenticating block hashes.
DTDs and external entities remain forbidden.

```rust
# #[cfg(all(feature = "appx", feature = "verify"))] {
use rssig_engine::{parse::{Appx, BlockMap}, verify::{verify_parsed_appx, SignaturePolicy, VerifyOptions}};
# let bytes = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures/good.msix"));
let package = Appx::parse(bytes)?;
let xml = package.block_map_bytes()?;
let map = BlockMap::parse(&xml)?;
assert!(!map.files().is_empty()); // Untrusted structure only.
let options = VerifyOptions {
    trust: None, check_revocation: false, allow_sha1: false, now: 1800000000,
    signatures: SignaturePolicy::All, require_critical_tsa_eku: false,
    allow_countersignature_content_type: false,
};
let verification = verify_parsed_appx(&package, &options)?;
assert!(verification.verified().all(|signature| signature.path().is_none()));
# }
# Ok::<(), rssig_engine::VerificationError>(())
```

`verify_parsed_msi(&msi, options)` and
`verify_parsed_appx(&appx, options)` recheck integrity, CMS, timestamps, trust,
and revocation for each call. Byte-oriented verification uses these same
structures. AppX reports and digest components are per-call results; hashing
cannot confer verification state on the parsed package. The signer pipeline
still checks component digests before metadata/block hashes, then CMS, Publisher,
timestamps and configured trust; bundle identity and child signer binding remain
mandatory. Catalog reports retain `signature_verified: false`, and the result
warns of it (`Warning::CatalogNotVerified`).

`rssig_engine::parse::SignedData` parses attached CMS, legacy PKCS#7, and detached CMS
envelopes. It exposes content type, encoded content, digest algorithm OIDs and
parameters, certificate choices, embedded revocation choices, and raw
SignerInfo encodings. It preserves unfamiliar algorithms rather than requiring
that the verifier support them. `parse` leaves content-specific structures, nested signatures, and timestamps opaque.
`SignedData::inspect` explicitly decodes the supported recursive structures.
Signer bodies can be inspected explicitly with `SignerInfo::parse`.
For example, a certificate-only CMS envelope with no signers can be inspected
but cannot pass verification.

`SignerInfo::parse(cms.signer_infos()[index])` returns a borrowed signer view
with original `as_der()` and `version_der()`, `identifier()`/`identifier_der()`,
`digest_algorithm()`, `signature_algorithm()`, signature bytes, and optional
`signed_attributes()`/`unsigned_attributes()`. `SignerIdentifier` supports
issuer/serial (original issuer Name SEQUENCE and serial INTEGER DER) and
subject-key-identifier bytes. The issuer Name is opaque beyond its sequence
framing. Versions and serials must be canonical nonnegative integers; unfamiliar
version numbers are preserved without asserting that verification supports them.
Identity/version compatibility and certificate matching remain verification checks.

`AlgorithmIdentifier::parse` also decodes standalone identifiers. Unknown valid
OIDs, absent parameters, NULL parameters, and unfamiliar parameter DER are
preserved. Each `Attribute` exposes `oid_bytes()`, original DER and borrowed `Content`
values. `Attribute::oid()` optionally decodes the OID through the fixed-size adapter; valid
encodings outside its limits (including OIDs longer than 39 bytes) return `None`
while their original octets remain available. Canonical base-128 OID framing is
validated independently of those adapter limits. An `AlgorithmIdentifier`'s OID
(`oid()`, a `&str`) and `SignedData::content_type()` (a `&str`) are the dotted
arcs of a DER OID of any length, with arcs up to 128 bits; one that is not a DER
OID, such as a padded arc, fails the parse with `MalformedCms`, as does the OID
of an opaque certificate choice (CMS-016; they were `ObjectIdentifier`s read
with const-oid before, which refused a valid OID such as `2a 03`). `Attributes::parse` accepts implicit signed `[0]` and unsigned `[1]` sets,
preserving their original tags and bytes, and the order of the attributes. The
values of one signed attribute must be in DER order (CMS-008);
both sets reject attributes with empty value sets and malformed OIDs, and keep
a repeated OID (verification limits which attributes may repeat, CMS-009). Empty
attribute sets are inspectable, but cannot meet mandatory verification attributes.
Unsigned attribute order and opaque value semantics are not authenticated by
inspection. Values are not recursively decoded or sorted by this API.

`SignedData::content()` returns an optional `Content` view with `tag()`, `as_der()`
and `value()` (tag/length excluded). It retains the CMS OCTET STRING or legacy ANY
wrapper. Detached CMS returns `None`. The same opaque view represents attribute
values, including nested signatures and timestamps; recursive inspection is opt-in through `SignedData::inspect`. The existing `content_der()` and `signer_infos()` APIs retain their
behavior. In particular, envelope parsing can succeed while explicit structured
signer parsing fails. The parse CLI reports bounded recursive metadata, and raw signer DER under `--include der`.

`SignedData::inspect(bytes, &mut InspectionBudget::default())` returns an
`InspectedCms` tree containing the envelope, structured `InspectedSigner` values,
and recognized unsigned-attribute children. `InspectionKind` identifies nested
Authenticode CMS, RFC 3161 tokens (Microsoft and standard CMS attribute OIDs),
and PKCS#9 countersignatures. Every value in a recognized attribute is visited;
multiple timestamps are inspectable even when verification rejects them.
Unknown attributes remain available as opaque values in each `SignerInfo`.

RFC 3161 tokens expose `TstInfo`: original DER, version DER, policy OID (a
dotted string, read as a DER OID: TSA-005), imprint
algorithm/parameters, imprint bytes, serial DER, `parsed_time`, and optional
field DER. Optional fields have ordered, unique envelope tags; accuracy, TSA
names, and extensions retain opaque semantics. Versions, algorithms, and imprint
lengths are not checked against verification rules, and a policy OID only for
being a DER OID with no sub-identifier past 128 bits (otherwise parsing fails
with `MalformedCms`). PKCS#9 children
contain a countersigner and its optional signed `signingTime` assertion.
Missing signingTime is inspectable; malformed or multiple signingTime values
fail. `ParsedTime` exposes original DER, nonnegative Unix seconds, and an optional
exact fractional digit string (including leading zeroes). UTC/GeneralizedTime
must use canonical DER; GeneralizedTime fractions have at most 64 digits and
no trailing zero. TSTInfo requires GeneralizedTime. A signingTime is decoded in
either form, though verification refuses a countersignature whose signingTime is
a GeneralizedTime before 2050 or has a fraction
([TSA-005](tsa.md#tsa-005-tstinfo-must-follow-the-rfc-3161-profile-exactly)).
These assertions are never
verified signing times: no signature, imprint binding, certificate, clock, trust,
or revocation checks run. The verifier shares time decoding while retaining
its own authentication and time checks.

`InspectionBudget` is consumable across siblings, timestamp/countersigner edges,
and repeated top-level calls. Defaults are depth eight (root zero), 64 decoded
objects (CMS, signer, or TSTInfo), 16 MiB cumulative input bytes, and 65,536 DER
preflight nodes. Nested bytes/nodes are charged again when decoded; budgets
never reset between branches. `InspectionLimits` can adjust work limits, but
cannot raise depth above eight. Constructed DER framing also has a hard depth
limit of 96. Unknown constructed values receive bounded framing preflight,
without interpretation. Exhaustion returns `ErrorKind::InspectionLimit`; no
partial tree is returned. The library method `SignedData::parse` retains its
earlier limits and deferred signer decoding; the CLI always uses bounded recursive inspection.

Malformed field counts, tags, integers, OIDs, lengths, or attribute structure
return `ErrorKind::MalformedCms`. The existing DER reader limits each child list
to 16,384 entries, forbids indefinite lengths and high-tag-number encodings, and
checks ranges before slicing. View metadata allocates, while DER, signature,
identifier and content slices borrow the input. Accessors do not allocate.
Verification reuses algorithm framing, signer framing and attribute decoding at
the existing stages; algorithm support, digest binding, signature authentication,
and configured-root trust remain in the verifier.

These types borrow immutable input and have private fields. Parsing does not
consult a clock, read files, load roots, perform cryptography, or fetch URLs.
It does not produce trusted/valid flags. Parse failures use `parse::Error`,
which implements `core::error::Error` and exposes an `ErrorKind` through
`kind()`: `InvalidPe`, `Unsigned` (PE), `InvalidCertificateTable`,
`DuplicateCertificateEntry`, `MalformedCms`,
`InvalidCab`, `UnsignedCab`, `InvalidNavx`, `UnsignedNavx`, or `InspectionLimit`. The format-specific
unsigned kinds preserve the original verification stage when converted.
Its source chain retains diagnostic causes without depending on domain reports.
With `verify` enabled, `VerificationError::from` maps these to the existing
serialized codes/stages/causes. CLI reports always include the recursive `inspection` tree.

`Pe::authenticode_chunks()` returns three borrowed slices in digest order,
excluding the checksum, security directory, and certificate table. Feed the
slices to any incremental hasher. `authenticode_digest(&view, &mut hasher)`
accepts an external `PeTrait` implementation and a RustCrypto `digest::Update`
sink. The verifier calls this function too; both interfaces share byte selection
without copying the image. This interface carries no claimed digest or trust verdict.

The generic function checks field widths/order, header bounds, section ranges,
and the certificate table before writing anything to the sink. Invalid layouts
return `PeOffsetError` with the sink unchanged. Nonempty sections are sorted by
file offset and must be contiguous with each other, without overlapping headers
or certificates. A gap before the first section and an overlay after the last
section are permitted and hashed exactly once, in file order. A present
certificate table must be nonempty, eight-byte aligned in offset and size, and
end at EOF. External views can report no certificate table to hash an unsigned
image; `Pe::parse` still requires an embedded signature. Views must supply offsets
from the actual PE encoding; range validation does not reparse the headers.

This is rssig's existing bounded layout rule, not arbitrary Windows layout
support. In particular, generic hashing no longer applies Google's sum-of-section-
sizes suffix calculation to gapped layouts: that could hash section bytes twice
and disagree with verification. Gaps between nonempty sections are rejected.

`SignedData::signer_infos()` returns a borrowed slice of DER slices, so reading
the signer encodings does not allocate. X.509 certificates and parser metadata
still use allocations; `no_std` does not mean allocation-free.

`rssig_engine::verify::verify_parsed_pe` consumes a parsed PE and explicit
`VerifyOptions`. It reuses the PE layout while performing all the normal image
and page hashes, CMS signature/content binding, timestamp, certificate trust,
and configured CRL checks. Inspecting a CMS envelope does not cache a verified
verdict; verification parses and authenticates the embedded signatures itself.
`verify_parsed_cab` and `verify_parsed_navx` similarly consume `parse::Cab` and
`parse::Navx`, reusing their validated layouts while performing all normal
framing, digest, CMS, timestamp, and configured trust/revocation checks. These
functions are exported from both `rssig_engine::verify` and the engine's crate root. The existing
`verify`, `verify_pe`, `verify_cab`, `verify_navx`, and other format-specific
functions retain their behavior. The CLI uses the same verification engine.

## Script and RDP parsing

`parse::Powershell::parse(bytes)` and `parse_xml(bytes)` decode hash-comment and
XML-comment signature blocks without interpreting script code, XML content, CMS,
or trust. `parse::Wsh::parse(bytes, WshKind)` supports VBScript, JScript, and WSF;
`Wsh::detect(bytes)` identifies comment style from signature markers. Encoded
VBE/JSE text remains opaque; no script decoder or host runs.

These objects borrow exact original input through `as_bytes()` and expose
`encoding(): TextEncoding`, decoded `body()`, and decoded `signature()` CMS bytes.
`TextEncoding` distinguishes UTF-8, UTF-8 BOM, UTF-16LE BOM, UTF-16BE BOM and, for a
hash-comment script that is not valid UTF-8, Windows-1252. The
signature and body allocate; their accessors borrow existing storage. PowerShell
retains U+FEFF in the body and hash input; WSH strips its encoding BOM. Stored
line endings and Unicode code units retain the existing format-specific rules.
`authenticode_bytes()` allocates canonical UTF-16LE input; `update_digest(&mut
impl digest::Update)` streams the same bytes without materializing that buffer.
WSH appends the little-endian `insertion_position()` measured in UTF-16 code
units. WSF removes only the signature block and retains the closing job tag and
trailing text in its body. Neither method asserts that the hash matches a signer.
`Powershell::update_windows_1252_digest` feeds the same for a script's second
reading, and returns whether it has one (PS-010).

`parse::Rdp::parse(bytes)` exposes original `as_bytes()`, `encoding()`, original
line endings in `decoded_text()` (BOM excluded), decoded detached `signature()`,
`signscope()`, `signed_settings()`, `unsigned_settings()`, and borrowed
`canonical_bytes()`. Each parser `RdpSetting` has a name, `RdpValueType`, and
stored value. These parser types require no Serde or verification dependencies;
the verifier projects them into the existing domain types. Canonical input is
UTF-16LE scoped setting lines in scope order, followed by signscope, CRLF, and a
NUL code unit. Unscoped settings never enter that input. Scope membership is an
unauthenticated assertion until verification succeeds; the whole file is never
claimed signed. Unsupported scopes fail with `UnsupportedRdpScope` and expose
the original entry through `Error::rdp_scope_entry()`.

All text parsers use `core + alloc`. PowerShell XML comments require no XML
library. WSF requires the optional `xml` feature for the bounded XML
and signature-placement adapter; without it, valid WSF input fails with
`UnsupportedWsfXml` rather than falling back to comment framing. The XML adapter
also builds without `std` using roxmltree with default features disabled. DTDs
remain disabled and the existing 100,000-node limit applies, beside the limit on what
namespaces and attributes cost to read ([WSH-010](wsh-decisions.md#wsh-010-a-wsf-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused))
and that on what the parser reserves ([WSH-012](wsh-decisions.md#wsh-012-a-wsf-for-which-the-parser-would-reserve-over-288-mib-is-refused)). `verify` enables
`xml` automatically. Base64 decoding now belongs to the parser dependency set;
no dependency versions or cryptographic providers change.

Malformed text/block errors are `InvalidPowershell`, `InvalidWsh`, or `InvalidRdp`;
missing signatures use the corresponding `UnsignedPowershell`, `UnsignedWsh`, or
`UnsignedRdp`. The verifier maps these to its existing codes/stages, preserving
unsupported-scope details, error order, and diagnostics. The existing documented
encoding, marker, signature-size, RDP-setting, and WSF-layout limits still apply.
Verification uses these same parsing and hash-input boundaries. CLI format
selection and JSON schemas are unchanged; `parse` selects no script or RDP format.

## Parse command

```sh
rssig parse application.exe library.dll
rssig parse --format pe application.exe
rssig parse --format cms signature.p7s
rssig parse --format cab setup.cab
rssig parse --format navx extension.navx
rssig parse --include der application.exe
```

The default format is signed PE. `--format cms` selects a standalone DER
CMS/PKCS#7 SignedData envelope, including detached envelopes, and `--format
cab` and `--format navx` the CMS a signed CAB or NAVX embeds ([format
selection](#format-selection)); PEM and other container formats are not
supported by this command. The selected format applies to all files in the
invocation. Signed-PE layout restrictions still apply, so an unsigned PE
returns `unsigned` rather than an empty signature list.

Parsing emits one JSON document on stdout, with `schema_version: 2` (the
constant `verify` shares, `domain::SCHEMA_VERSION`),
`command: "parse"`, `ok`, and ordered per-file `results`. Each successful file
has `file` (and `file_hex` for a path that is not UTF-8, as for `verify`:
[CLI-009](cli.md#cli-009-a-result-names-its-input-as-text-and-also-by-its-bytes-when-they-are-not-utf-8)), `ok: true`,
`format` (`pe`, `cms`, `cab` or `navx`: the `--format` the file was read as),
`verification_performed: false`, and a `signatures` array. A standalone CMS
input contributes one envelope to this array, even if its signer set is empty.
`ok` means the selected structure and reported metadata were decoded; it does
not establish file integrity, signature validity, certificate trust, or freshness.
The rules of what is read and reported, with their reasons, are the
[`INSPECT-` entries](inspect.md#index), and
[`tests/output.schema.json`](../tests/output.schema.json) has every member with
its type.

Each signature envelope contains:

| Field | Meaning |
| --- | --- |
| `version` | The SignedData's version; left out when it is over 64 bits. |
| `version_der`* | Its original DER INTEGER. |
| `content_type` | Content-type OID in dotted notation. |
| `detached` | Whether the SignedData holds no content of its own. |
| `content_der`* | Original encoded inner content; left out for detached CMS. |
| `digest_algorithms` | Ordered entries with `oid` and `parameters_der`* (left out when the algorithm has no parameters). Unknown algorithms are preserved. |
| `certificate_choices` | Ordered entries with the ASN.1 `tag`, the `sha256` of the choice's octets, those octets as `der`*, and `certificate` metadata for X.509 choices; opaque alternatives have no `certificate` member. A choice with the octets of one above it is its `tag` and `sha256` alone. |
| `revocation_choices` | Embedded revocation choices, each with its `tag`, `sha256` and `der`*; neither loaded into the trust store nor validated. |
| `inspection` | Required structural signer/timestamp tree described below. |

A member marked * is there only under `--include der` ([INSPECT-008](inspect.md#inspect-008-a-report-writes-each-part-once-and-its-octets-only-when-asked)).

`inspection` contains `signers` and `tst_info` (left out when the structure is not a TSTInfo).
Each signer has `der`* and ordered `children`. Each child has `kind`
(`nested`, `rfc3161`, or `pkcs9_countersignature`), `value_der`* (not of a countersignature, whose `countersigner` has it as `der`), optional `cms`
(a complete recursive envelope report), optional `countersigner`, and optional
`parsed_time`. An absent value is a missing member, never `null`. Times contain
`der`*, `unix_seconds`, and `fractional_seconds` (a digit string; left out for a
time without a fraction), never `signing_time`.
TSTInfo reports contain `policy`, `imprint_algorithm`, `imprint`,
`serial_number` (the octets of the INTEGER), `parsed_time`, and `optional_fields`,
each with its `tag` and `der`*. All DER and
imprint bytes use lowercase hex. `verification_performed` remains false.
The CLI gives each input file one default budget for its one top-level
signature (a PE certificate table holds one entry, PE-008). A failure of that
budget serializes as `resource_limit_exceeded` at `cms`, with the bound in
`details` ([LIMIT-008](limit.md#limit-008-parse-inspects-nested-cms-within-its-own-budget-of-depth-objects-bytes-and-nodes));
a certificate over a limit of its own is `resource_limit_exceeded` at `cms`, as
in verification ([PATH-041](path.md#path-041-a-certificate-with-a-name-over-1-mib-or-over-16384-fields-is-refused-as-a-limit)). Malformed signer bodies or
recognized children fail the whole file. Library callers can still use
`SignedData::parse` to inspect their opaque enclosing envelopes.
There is no shallow CLI mode or recursion flag.

Certificate metadata is a `CertificateReport`: names (`display`, `common_names`,
`organizations`, `organizational_units`, `countries` and every attribute in
`rdns`), EKUs, key usage, validity, extensions, and a SHA-256 certificate
fingerprint, without `der_hex`, which the choice has as `der`*; an extension's
`value_der_hex`* and the `raw_value_hex`* of a name attribute with a `value` are
there only when asked for. A basicConstraints, keyUsage or extKeyUsage that does not decode,
or is repeated, is not an error: its field is left out and `undecoded_extensions`
names it (PATH-015). Fingerprint calculation is for identification, not signature or
file-integrity verification. The report contains no selected chain, trust
verdict, revocation verdict, or validation time. Verification policy flags such
as `--roots`, `--crl`, `--time`, and `--integrity-only` are rejected by `parse`.

Exit codes are 0 when every file parses, 1 for any per-file read/parse/report
failure, and 2 for invalid arguments, for output that cannot be written, or,
on Linux and macOS, when stdout is closed or not open for writing at start
([CLI-003](cli.md#cli-003-a-run-whose-output-cannot-be-written-exits-2)). Per-file failures use the existing typed
Problem Details contract; all inputs are retained, and the first failure also
supplies the root problem. Usage errors are plain text on stderr; help/version
are plain text on stdout. The public report types are `ParseReport`,
`ParsedCmsReport`, `ParsedAlgorithmReport`, `ParsedCertificateChoice`,
`ParsedRevocationChoice`, `ParsedOptionalField`, `ParseFileSuccess`, and `ParseFileResult` in `rssig_engine::domain`.
In the library, `inspect::{pe, cms, cab, navx}` return an `Inspection`, whose
`signature()` is the parser's `InspectedCms`: it borrows the file, each part with
its octets. `report()` and `report_with_der()` make the report from it.

The CLI/report adapter requires `std`; the underlying parser builds on
`core + alloc` without CLI, native-root, or verification dependencies. See the
[feature boundary and module responsibility map](architecture.md).

## CertificateChoices

[RFC 5652 section 10.2.2](https://www.rfc-editor.org/rfc/rfc5652.html#section-10.2.2)
defines alternatives to ordinary X.509 certificates in a CMS CertificateSet.
Microsoft timestamp tokens can contain a context-specific `[1]` entry.

Ordinary X.509 entries are decoded as certificates and remain untrusted signer
or chain candidates. `CertificateChoice::is_x509()` tells them from the others;
the bytes of a choice are `as_der()`, and `x509::Certificate::from_der` of them
reads the certificate's fields as verification does. Other defined choices (`[0]` through `[3]`) retain their
complete DER. Their outer envelope and constructed-value framing are checked,
with a limit of 32 nesting levels and 16,384 elements per opaque choice.
Their internal semantics and signatures are not verified. Unknown choice tags,
truncated encodings, and malformed envelopes are rejected.

A verified signature and a verified RFC 3161 timestamp give such entries in
the library, as `VerifiedSignature::other_certificate_choices` and
`Timestamp::other_certificate_choices`: a list of
`UnverifiedCertificateChoice`, each with `tag` and `der`, empty when the
SignedData has none. `rssig verify` prints none of them, and
`--include certificates` lists X.509 certificates only. `rssig parse` prints
every choice of a file in `certificate_choices`, an opaque one without a
`certificate` member:

```json
{ "tag": 161, "sha256": "7f64ea26...", "der": "a181f730819da123..." }
```

`tag` includes the ASN.1 class and constructed bits: 160 is `[0]`, 161 is `[1]`,
162 is `[2]`, and 163 is `[3]`. `der`, under `--include der`, is the complete original hex encoding
(abbreviated above). These entries cannot replace a missing X.509 signer or
issuer, become trust anchors, or bypass a failed signature check.

## Certificate and CRL objects (LIB-T037)

`rssig_engine::x509::Certificate` and `rssig_engine::x509::Crl` are a
certificate and a CRL decoded from DER, each with the bytes it was decoded
from. A verification returns them ([the verification result](#the-verification-result)):
a signer, the certificates a SignedData carries, a path, a timestamp's signer
and the CRLs of the trust store. A caller also makes one from DER of its own,
such as the `der` of a certificate choice `rssig parse --include der` reports,
or a CRL it supplied, and takes one an error names from the error
(`VerificationError::certificate` and the accessors beside it).

`from_der` takes one DER object and nothing after it, not PEM. It decodes
through the boundary verification and trust loading decode through, so it
makes an object of exactly the DER they decode
([PATH-033](path.md#path-033-a-certificate-or-crl-is-read-only-when-every-oid-in-it-is-a-der-oid-and-each-is-written-from-its-octets),
PATH-034, PATH-040, PATH-051), and returns `x509::DecodeError` for anything else, a
certificate whose issuer or subject is over 1 MiB or that has more than 16,384
fields included ([PATH-041](path.md#path-041-a-certificate-with-a-name-over-1-mib-or-over-16384-fields-is-refused-as-a-limit)), and one with a stray field after its key ([PATH-049](path.md#path-049-a-certificate-with-a-stray-field-after-its-key-is-refused)); a CRL's issuer has no such
limit. That error has one meaning and nothing to match: `{}` says which object did not
decode, `{:#}` adds the decoder's cause once, and `source()` walks it. The
cause's wording is a diagnostic, not an interface.

An object is a decoding, not a verdict. Nothing in it checks a signature, a
validity period or a revocation status, and a certificate that decodes is as
untrusted as one a file carries.

`from_der` and `inspect::certificate` set no limit on the
length of the whole, and a verification sets none on that of its input but what a format has of its own (LIMIT-005). The memory a decoding takes grows with the DER, and the report
`inspect::certificate` returns holds the DER again as hex, so a program that
decodes DER it does not trust bounds its length first.

| | `Certificate` | `Crl` |
| --- | --- | --- |
| The bytes | `der()`, `to_pem()` (a `CERTIFICATE` block), `sha256()` | `der()`, `to_pem()` (an `X509 CRL` block), `sha256()` |
| Readers | `version()`, `serial_number()`, `subject()`, `issuer()`, `not_before()`, `not_after()`, `public_key_algorithm()`, `signature_algorithm()`, `extensions()` | `issuer()`, `this_update()`, `next_update()`, `signature_algorithm()`, `extensions()` |
| Readers that can fail | `basic_constraints()`, `key_usage()`, `extended_key_usage()` | none |

- `der()` is the input, never the decoding encoded again (PATH-031), and
  `sha256()` is its SHA-256 in lowercase hex, the name every result gives a
  certificate or a CRL. It is computed once, in `from_der`. `to_pem()` writes
  the base64 in lines of 64 characters, a line feed after every line.
  `TrustStore::add_crl` reads a CRL's back to the same bytes, and `add_roots`
  a certificate's where it takes the DER as a root.
- A certificate's reader returns the value its report has for the field, in the
  report's type (`sha256()` lends its text), and builds it when it is called
  (`sha256()` and a CRL's two dates are made once, in `from_der`):
  `subject()` is the `DistinguishedName` of a certificate report's `subject`,
  `serial_number()` its lowercase hex, a date its seconds since the Unix
  epoch. Tests compare each reader with the engine's report of the
  same bytes, a CRL's with its decoding, over the committed `.der` and `.crl`
  fixtures that decode, and a caller in a loop pays for each call.
- The three readers of a decoded extension return
  `Result<Option<_>, UndecodedReason>`: `Ok(None)` when the certificate does
  not carry the extension, and `Err` with `MalformedExtension` or
  `RepeatedExtension` when it is there and does not decode, so the two stay
  different answers
  ([PATH-015](path.md#path-015-a-certificate-report-marks-an-extension-it-cannot-decode)).
  Each instance stays in `extensions()` as DER. Nothing else can fail once
  `from_der` has returned.
- Beside its bytes a `Crl` holds the CRL's header, decoded, and not its
  entries: it says which CRL this is, as `Verification::crls` gives it
  (CRL-065), and has no reader of who is listed. That the trust store held a
  CRL does not say that it was used, and is no property of one.
- Both are `Send` and `Sync`. A clone shares the bytes. Two objects are equal,
  and hash alike, when their DER is: a certificate written two ways (an
  extension's `critical FALSE` written out) decodes to the same fields and is
  two objects. `Debug` prints the SHA-256 alone.

`inspect::certificate(&certificate)` is the `CertificateReport` of an object,
the one `rssig parse` prints for the same bytes, with
`undecoded_extensions` for what the three readers refuse. It verifies nothing.

```rust
# #[cfg(feature = "verify")] {
use rssig_engine::{domain::KeyUsageName, inspect, x509::{Certificate, Crl}};
# let der = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures/root.der"));
# let crl_der = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures/good.crl"));
let certificate = Certificate::from_der(der)?;
assert_eq!(certificate.der(), der);
assert_eq!(certificate.subject().common_names, ["rssig test root"]);
// Absent, and present but not decodable, are different answers.
match certificate.key_usage() {
    Ok(Some(key_usage)) => assert!(key_usage.usages.contains(&KeyUsageName::KeyCertSign)),
    Ok(None) => println!("no keyUsage"),
    Err(reason) => println!("keyUsage does not decode: {reason:?}"),
}
assert_eq!(inspect::certificate(&certificate).sha256, certificate.sha256());
assert!(certificate.to_pem().starts_with("-----BEGIN CERTIFICATE-----\n"));

let crl = Crl::from_der(crl_der)?;
assert_eq!(crl.issuer().display, certificate.subject().display);
assert!(crl.next_update().is_some_and(|next| next > crl.this_update()));
// A CRL is no certificate, and decoding fails closed.
assert!(Certificate::from_der(crl_der).is_err());
# }
# Ok::<(), rssig_engine::x509::DecodeError>(())
```

## Fractional timestamps

Canonical UTC GeneralizedTime values with fractional seconds are supported in
an RFC 3161 token's genTime (a PKCS#9 countersignature whose signingTime has a
fraction is rejected,
[TSA-005](tsa.md#tsa-005-tstinfo-must-follow-the-rfc-3161-profile-exactly)),
including leading fractional zeroes such as `.009Z`. The parser accepts up to
64 fractional digits, preserves them as a string, and rejects empty fractions,
trailing zeroes, comma separators, offsets, and invalid dates/times.

`Timestamp::signing_time` (`timestamp.signing_time` in the JSON) is whole
Unix seconds. `Timestamp::fractional_seconds` (`timestamp.fractional_seconds`)
supplies the exact decimal digits: `1790974170` with `"009"` means
`1790974170.009`. It is `None`, and left out of the JSON, for a timestamp
without a fraction. No floating-point rounding is used.

Validation time is supplied in whole seconds. A timestamp with a nonzero
fraction in that same second is in the future and is rejected. Certificate
paths are checked at the whole second (including notBefore), and during path
building the leaf and intermediates of each candidate path are checked against
the fractional expiry boundary, so another valid issuer is still found.
A timestamp even slightly after notAfter is rejected for both the TSA and the
publisher chain. Configured trust anchors retain the existing validity rules
(PATH-011: an anchor's validity is not checked). For a timestamped signer without lifetime signing, and for a TSA's path,
`CertificatePath::validation_time` (a signature's `time.at` in the JSON) is the timestamp's whole-second part; consult the
timestamp's `fractional_seconds` for its full precision.

A signer with the lifetime-signing EKU is validated at `VerifyOptions.now`
rather than the timestamp: `CertificatePath::lifetime_signing` is `true`, and
`time.from` is `validation_time`. See
[validation time](validation-time.md) for every time boundary.

## Regression evidence

The Microsoft Sysinternals artifact downloaded from
[Sigcheck.zip](https://download.sysinternals.com/files/Sigcheck.zip) on 2026-10-30
contained `sigcheck64.exe` (528,184 bytes, SHA-256
`f3d671b4bab4714746d0034104363d4f6deef591e979e8e37170803e8960487d`).
It exposed two consecutive failures: an attribute CertificateChoice in its TSA
token, followed by fractional GeneralizedTime. After these fixes, its PE/CMS
and timestamp integrity verification succeeds:

```sh
cargo run --locked -- verify target/real-world/sigcheck/sigcheck64.exe \
  --integrity-only --time 1800000000
```

This command assumes the artifact has been downloaded and extracted at that
path. The binary was never executed and is not committed. This manual check
uses no trust anchors or CRLs and does not establish a trusted publisher or
Windows policy equivalence. Downloads may change; use the recorded digest when
reproducing the result.

Offline tests use small synthetic artifacts with deterministic public test keys
and provenance in `tests/fixtures/manifest.json`. Paired failures cover malformed
choices, unsupported tags, missing TSA certificates, changed timestamp
signatures, noncanonical fractions, future fractions, and fractions past
certificate expiry. Public API tests also confirm that parsing a tampered image
or signature succeeds while verification rejects it.

## Feature selection and migration from PR #17

<!-- x-release-please-start-version -->
```toml
# Containers, scripts, RDP and CMS on core + alloc (an allocator is required).
rssig-engine = { version = "0.5.0", default-features = false }

# WSF structural inspection without std: add features = ["xml"].
# MSI/MSP or AppX structural inspection with std, without verification:
# features = ["msi"] or ["appx"], or both.
# All verifiers and reports, with explicit roots and CRLs (the default):
# rssig-engine = { version = "0.5.0" }
# Plus CRL retrieval through a source of your own: features = ["retrieval"].
# The defaults an application can reuse (HTTP CRL source, OS roots, CLI):
# rssig = { version = "0.5.0", default-features = false, features = ["crl-fetch", "system-roots"] }
```
<!-- x-release-please-end -->

The engine's default `verify` feature enables `std`, all supported format
verifiers, inspection and Serde domain types. Explicit
`TrustStore::add_roots`/`add_crl` work with `verify` alone; OS roots come from
the application's `rssig::roots::system_roots()` (feature `system-roots`),
which hands them to `TrustStore::from_system_roots`. `std` alone enables
standard-library support for the parser. The `rssig` package's default `cli` and
`system-roots` features build the complete command-line tool. All
configurations retain RustCrypto verification and configured-root trust.

Two library signatures change from PR #17: parser methods return `parse::Error`
instead of `VerificationError`, and `SignedData::signer_infos()` returns
`&[&[u8]]` instead of `Vec<&[u8]>`. Match parser errors with `error.kind()`;
use `VerificationError::from(error)` when a report is needed. Functions returning
`VerificationError` can continue using `?`. Use `.iter().copied()` for signer
iteration or `.to_vec()` if an owned list is needed. Verification functions,
options, and JSON types retain their existing signatures and semantics.

The parser supports 32-bit and 64-bit targets and is compile-checked on a target
without `std`. Shared cryptographic verification is available without `std` via
`verify-core` (see LIB-T009 below). MSI/MSP and AppX structural parsing still
requires `std` through explicit optional adapters. The `parse` CLI still selects
PE, CMS, CAB, or NAVX; the other container parsers are library APIs.

## Format selection

With `verify` enabled, `format::Format` and `format::detect(bytes, filename)`
expose the verifier's classification rules without filesystem paths or reads.
The optional hint is a filename string. Binary magic wins over filename hints;
recognized text/package extensions win over signature markers. WSH mixed-style
errors remain typed. Bytes that match no format are `ErrorCode::UnsupportedFormat`
at `Stage::Input`, after the shape of a security catalog was looked for, last of all (SignedData whose eContentType is
szOID_CTL and whose trust list's subjectUsage lists szOID_CATALOG_LIST: `Format::Catalog`) ([CLI-005](cli.md#cli-005-input-of-no-supported-format-is-unsupported_format)).
Bytes that start with `MZ` are a PE however broken. Before CAT-T002 unknown
bytes fell back to the PE parser and reported `invalid_pe`.
Detection only selects a parser; it does not validate or authenticate input.

`verify::verify_with_hint(bytes, filename, options)` uses those rules with explicit
verification policy. `verify::verify_as(bytes, format, options)` bypasses detection
and invokes the selected parser, including explicit WSH comment styles through
`Format::Wsh(parse::WshKind)`. Existing format-specific entry points remain available.
A `Verifier` has the same `verify_with_hint` and `verify_as`, and
`Verifier::new(&options).with_catalog(catalog)` runs them through a security catalog the
caller holds: `bytes` is then the file, `format` the file's, and the catalog's signatures decide
([CAT-005](cat-decisions.md#cat-005-with---catalog-the-catalog-alone-decides-about-each-file)).
These selection APIs require `verify-core` (also enabled by `verify`); parser-only consumers use
the existing explicit parser constructors.

The inspection CLI additionally accepts `--format cab` and `--format navx`.
It reports their embedded CMS using the existing unverified inspection contract,
including nested signatures and timestamps. CAB zero padding is checked before
CMS inspection. Container digest checks and trust are not performed. The default
remains PE; CMS still requires explicit selection. `parse` never detects a
format, so a security catalog is `invalid_pe` by default and, with
`--format cms`, reports its szOID_CTL content type (INSPECT-T003). MSI/AppX and text/RDP CLI
inspection remain deferred until their format-specific report contracts are
specified; their structural library APIs remain available.

## Explicit verification policy construction

`VerifyOptions::trusted(&store, unix_seconds)` requires configured-root trust
and applicable local CRLs by default. Missing or unusable revocation evidence
fails closed. An empty store remains an empty store; no constructor substitutes
system roots or switches to integrity-only verification.

`VerifyOptions::trusted_with_revocation(&store, unix_seconds,
RevocationPolicy::Disabled)` explicitly disables revocation while retaining
certificate-chain validation. Use `RevocationPolicy::Required` to require CRLs.
Every result of a verification names this decision in its policy
(`Verification::policy`, `Rejection::policy`): `trust` is `PolicyTrust::Roots`
and `revocation` is `PolicyRevocation::Crl` or `None`, and a result whose
revocation was not checked warns of it. Supplied CRLs are not thereby
individually authenticated.

`VerifyOptions::integrity_only(unix_seconds)` explicitly selects integrity checks
without configured-root or revocation claims. Every constructor requires time
and disables SHA-1 by default. A caller may explicitly set `allow_sha1 = true`
for legacy content signatures; this never enables SHA-1 certificate/CRL chains.
Every constructor also leaves `require_critical_tsa_eku` false: a TSA
certificate then needs an extKeyUsage holding only timeStamping, critical or
not. A caller may set it true to require the extension to be critical as well,
as RFC 3161 does (the critical-TSA-EKU policy); it applies to RFC 3161 tokens
and countersignatures, is ignored without `trust`, and the result's policy
names the requirement in force in `require_critical_tsa_eku` (TSA-003, POLICY-005).
Every constructor also leaves `allow_countersignature_content_type` false: a
legacy countersignature then must omit contentType, as RFC 5652 section 11.4
requires. A caller may set it true to let a legacy Authenticode
countersignature (not an RDP one, not an RFC 3161 token) carry contentType
id-data, as Microsoft's legacy timestamps do; any other value still fails, and
it applies with or without `trust`. The result's policy names the allowance
in force in `allow_countersignature_content_type` (CMS-006, POLICY-006).
Constructors perform no I/O, load no roots, fetch no revocation data, and read no
clock. The CLI remains responsible for root/CRL loading and its documented
current-time default, and constructs the same explicit library policies.

Public fields and these entry points remain source-compatible; the trust-loading
signature changes are listed under [Migration notes](#migration-notes). For legacy
struct literals, `trust: None` means integrity-only regardless of
`check_revocation`; a true flag in that combination is ignored and a result
never claims revocation was checked: its policy's `revocation` is
`PolicyRevocation::None`. Prefer the integrity-only constructor to express
that policy without redundant flags. A configured store with revocation disabled
still validates certificate chains. No implicit `Default` policy is provided.
CLI integrity-only flags continue to conflict with roots, CRLs, and revocation
flags. The existing `--no-revocation --crl` combination still loads supplied
artifacts but does not claim that their revocation evidence was checked.

## Signature policy (POLICY-001)

`VerifyOptions::signatures` selects which of a file's signatures must verify.
Every constructor sets `SignaturePolicy::All`: every primary and nested
signature must verify, and the first failure in file order is the error.
`SignaturePolicy::Any` accepts a primary signature when it, or one of its
nested signatures, verifies completely; each signature is still checked with
every rule (CMS-013), so this never accepts a signature that fails on its own.
A primary envelope that does not parse, has an Authenticode SignedData
version other than 1 (`MalformedCms`, CMS-010) or holds more than one
SignerInfo (`MalformedCms` with `details.signer_infos`, CMS-017; RDP's may
hold several), a container or format error and a limit such as the 65th report (LIMIT-003) fail the file
under both; a nested SignedData with more than one is that nested
signature's own `MalformedCms`, as is a nested one of another version.
Each bundle member applies the policy on its own. A PE certificate table
holds one entry: a second that repeats its revision and type is
`DuplicateCertificateEntry` at `CertificateTable`, under both (PE-008). A
bundle member binds to the
bundle through a signing certificate verified on both sides (POLICY-002),
compared by the SHA-256 of its re-encoded DER (its signer's `sha256` unless it
does not re-encode to itself, PATH-031): the one primary of each side under
`All`, any of the verified signatures of each under `Any`.

```rust
# #[cfg(feature = "verify")] {
use rssig_engine::verify::{SignaturePolicy, VerifyOptions};
# let bytes = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures/policy-bad-primary-good-nested.exe"));
let options = VerifyOptions {
    signatures: SignaturePolicy::Any,
    ..VerifyOptions::integrity_only(1800000000)
};
let verification = rssig_engine::verify(bytes, &options)?;
assert_eq!(verification.policy().signatures, SignaturePolicy::Any);
let signatures = verification.signatures();
assert!(!signatures[0].is_verified()); // the primary failed
assert!(signatures[1].is_verified() && signatures[1].nested_depth() == 1); // the nested one verified
assert_eq!(verification.verified().count(), 1);
# }
# Ok::<(), rssig_engine::VerificationError>(())
```

A `Verification` names the policy in `policy().signatures` and lists every
signature in `signatures()`, in file order (a primary, then its nested
signatures depth first): `nested_depth`, `parent` (the position of the
signature that carries it, `None` for a primary), whether it verified, and the
signature's own error when it failed ([the verification
result](#the-verification-result)). `verified()` gives the verified ones, in
the same order. A `Rejection` whose error is a signature's failure gives the
signatures checked until verification stopped in the same form, and its
policy; under `any` the error is the primary's failure (POLICY-003). A fatal
error comes with no signatures, unless under `any` it follows a primary that
failed alone: then the primary's failure is the file's error and the fatal
error is only the error of the signature it stopped (POLICY-004). A file that a
catalog does not list comes with the catalog's signatures (CAT-008).

## The verification result

Every verify function, and every verify method of `Verifier`, returns
`Result<Verification, Rejection>`: an accepted file is the `Ok` and a
rejected one the `Err`, so a rejected file is never a value that reads as
success. Neither has a public field and neither serializes. A caller reads
them through the methods below, which give objects (`x509::Certificate`,
`x509::Crl`) and no decoded report of a certificate; `inspect::certificate`
builds that report of any object when asked. What `rssig verify` prints is an
answer, made from the result when it is asked for (`Verification::answer`,
`Rejection::answer`): who signed, by subject and SHA-256, and no certificate
or CRL but those asked for.

```rust
# #[cfg(feature = "verify")] {
use rssig_engine::{domain::PolicyTrust, verify::VerifyOptions, Include, TrustStore};
# let bytes = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures/tsa-good.exe"));
# let root = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures/root.der"));
# let crl = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures/good.crl"));
let mut store = TrustStore::default();
store.add_roots(root)?;
store.add_crl(crl)?;
let options = VerifyOptions::trusted(&store, 1800000000);
match rssig_engine::verify(bytes, &options) {
    Ok(verification) => {
        assert_eq!(verification.policy().trust, PolicyTrust::Roots);
        assert!(verification.warnings().is_empty());
        for signature in verification.verified() {
            // Objects: read from each what you want to know.
            assert_eq!(signature.signer().subject().common_names, ["rssig test publisher"]);
            let path = signature.path().expect("trust was required");
            assert_eq!(path.anchor().map(|root| root.der()), Some(&root[..]));
            let timestamp = signature.timestamp().expect("the file is timestamped");
            assert_eq!(path.validation_time(), timestamp.signing_time());
        }
        // What `rssig verify` prints of the file, beside its name.
        let answer = serde_json::to_value(verification.answer(Include::none())).unwrap();
        assert_eq!(answer["signatures"][0]["signer"]["subject"], "CN=rssig test publisher");
    }
    // The error, the signatures checked until verification stopped, and
    // the policy: nothing of a rejected file reads as a verified one.
    Err(rejection) => panic!("{} at {}", rejection.error().code, rejection.error().stage),
}
# }
# Ok::<(), rssig_engine::TrustLoadError>(())
```

### An accepted file: `Verification`

| Method | Gives |
| --- | --- |
| `format()`, `file_sha256()` | The format the file was verified as (`VerifiedFormat`) and the SHA-256 of the file, in lowercase hex. |
| `policy()` | The mode the verification judged in, a `domain::Policy`: `signatures` (`SignaturePolicy`), `trust` (`PolicyTrust::Roots`, or `None` for integrity only), `revocation` (`PolicyRevocation::Crl`, or `None` when it was disabled or no path was required), `validation_time`, `require_critical_tsa_eku` (false when no path was required, POLICY-005) and `allow_countersignature_content_type` (false for an RDP file not verified through a catalog, POLICY-006). |
| `signatures()` | Every signature, primary and nested, in file order (a primary, then its nested signatures depth first), the failed ones included (POLICY-003). Under `SignaturePolicy::Any` some may have failed. |
| `verified()` | The verified signatures, in file order: those a caller may rely on. |
| `warnings()` | What qualifies the file's answer ([warnings](#warnings)); of a bundle, its own alone: each of `bundle_members()` gives its own. |
| `crls()` | Every CRL the trust store held when revocation was checked, used or not, in the store's order, a retrieved one after the supplied (CRL-065). Empty when revocation was not checked, and for an AppX bundle's member, which was verified under its bundle's store. |
| `rdp()` | What an RDP file's signature covers (`RdpCoverage`); `None` for any other format, and for a file verified through a catalog. |
| `appx()` | A package's or a bundle's own report (`AppxReport`). Each entry of its `bundle_packages` holds the answer of that member in `verification`. `None` for any other format, and for a file verified through a catalog. |
| `bundle_members()` | The `Verification` of each member a bundle's verification verified, in the order of `appx().bundle_packages`; empty for any other file. |
| `catalog()` | The security catalog the file was verified through (`ListingCatalog`), when one was given: `signatures()` are then the catalog's (CAT-005). |
| `crl_retrieval()` | What CRL retrieval did (`CrlRetrievalReport`), when the verification was given a CRL source, asked or not. |
| `answer(Include)` | The answer `rssig verify` prints ([the answer](#the-answer)). |

A `Signature` is one signature of the file, verified or failed:
`nested_depth()` (0 for a primary), `parent()` (the position, in the same
list, of the signature whose nested-signature attribute carries it; `None`
for a primary), `is_verified()`, `warnings()` (a failed one has none) and
`result()`, which is `Ok(&VerifiedSignature)` or `Err(&VerificationError)`. A
signer is reached only through that `Ok`: a failed signature has none to read
as good.

A `VerifiedSignature` verified completely under the policy: its content
digest matches the file, its signer signed it, and, unless the policy
required no trust, its path ends at a configured root.

| Method | Gives |
| --- | --- |
| `digest_algorithm()` | The algorithm of the content digest the signature signs, or a security catalog's signer's. |
| `digests()` | The digests of the file the signature signs (`domain::Digests`): `image`, `package`, `script`, `extended`, `page_hashes` and, through a catalog, `file`, each a `Digest` with `algorithm` and `value`, the signed value that the file's content was found to have, and each `None` when the format or the signature has none. |
| `signer()` | The signer's certificate. |
| `certificates()` | Every certificate the signature's SignedData carries, the signer's among them: untrusted path candidates. The signers of one SignedData share the list. |
| `other_certificate_choices()` | The SignedData's certificates of other forms ([CertificateChoices](#certificatechoices), CMS-012), each an `UnverifiedCertificateChoice` with `tag` and `der`: not decoded, not authenticated and not used for trust. |
| `path()` | The signer's `CertificatePath`; `None` when the policy required none (integrity only). |
| `timestamp()` | The verified `Timestamp`; `None` for an untimestamped signature. |
| `time()` | The time the path was judged at and what gave it, a `SignatureTime` with `at` and `from` (`TimeSource::Timestamp` or `ValidationTime`); `None` when no path was required. |
| `warnings()` | What qualifies this signature ([warnings](#warnings)). |

A `CertificatePath` is a path that was accepted:

| Method | Gives |
| --- | --- |
| `certificates()` | The path, the signer or TSA first and the configured root last (PATH-012). |
| `anchor()` | The configured root the path ends at, the last of `certificates()`. |
| `validation_time()`, `time_from()` | The whole second the path was validated at, and what gave it: the signature's timestamp, or the validation time (an untimestamped signature, or a signer with the lifetime-signing EKU; [validation time](validation-time.md)). |
| `lifetime_signing()` | Whether the signer has the lifetime-signing EKU, so that its path was validated at the validation time rather than at the timestamp. |
| `required_eku()` | The purpose the path was judged for, an `OidReport`. |
| `revocation()` | How the revocation of the path's certificates was decided, a `Revocation`: `status` (`RevocationStatus::Good` or `NotChecked`) and `method` (`RevocationMethod::Crl`; `None` when revocation was not checked). |
| `warnings(WarnedPath)` | This path's own warnings, as a signature that has it as that path gives them. |

A `Timestamp` is a verified RFC 3161 token or legacy countersignature:
`kind()` (`TimestampKind`), `signing_time()` in whole seconds since the Unix
epoch, `fractional_seconds()` (the exact digits after the seconds, when the
timestamp states any; [fractional timestamps](#fractional-timestamps)),
`signer()` (the TSA's certificate), `certificates()` (those an RFC 3161 token
carries, built when called; empty for a countersignature, whose certificates
are the signature's own), `other_certificate_choices()` and `path()` (the
TSA's `CertificatePath`; `None` when the policy required none).

### A rejected file: `Rejection`

| Method | Gives |
| --- | --- |
| `error()` | Why the file was rejected: the deciding signature's `VerificationError`, or the file's own (POLICY-003). |
| `signatures()` | Every signature checked before verification stopped, in file order, or those of the bundle member whose failure the error is, the bundle's own when a member does not bind to it, or the catalog's when it does not list the file; empty when the error is another that is no signature's (POLICY-004). A verified signature among them says nothing for the file. |
| `policy()` | The mode the verification judged in. |
| `warnings()` | What the policy left unchecked: `Warning::TrustNotChecked`, `Warning::RevocationNotChecked`, or neither. |
| `catalog()` | The security catalog the file was judged through (`ListingCatalog`), when one was given: `signatures()` are then the catalog's (CAT-005). |
| `into_error()` | The error alone, without the signatures. |
| `answer()` | What `rssig verify` prints of the file ([the answer](#the-answer)). |

A `Rejection` is an error: it implements `Display` (the error's message) and
`core::error::Error`, and `VerificationError` implements `From<Rejection>`,
so a function that returns `VerificationError` applies `?` to a verify call.
No method of a `Rejection` returns a `Verification`.

### Warnings

A warning is a fact about an accepted file or a verified signature that a
reader of `verified` would otherwise not see. `domain::Warning` is an open
vocabulary: a caller keeps a wildcard arm, and a reader of the JSON ignores a
`code` it does not know.

| `Warning` | JSON `code` | Of | Says |
| --- | --- | --- | --- |
| `TrustNotChecked` | `trust_not_checked` | a file | No path to a configured root was required (`policy.trust` is `none`): the signatures say nothing about who signed (POLICY-011). |
| `RevocationNotChecked` | `revocation_not_checked` | a file | Revocation was not checked (`policy.revocation` is `none`; POLICY-008, POLICY-011). |
| `UnsignedSettings` | `unsigned_settings` | an RDP file, not verified through a catalog | The file has settings its signature does not cover, which `rdp.unsigned_settings` lists. |
| `CatalogNotVerified` | `catalog_not_verified` | a package, not verified through a catalog | The package's code-integrity catalog was not verified (`appx.code_integrity_catalog.signature_verified` is false). |
| `NoFileChecked` | `no_file_checked` | a security catalog, not verified through another | No file was checked against the catalog's members: only its own signature was verified (CAT-001). |
| `DecidedWithoutNextUpdate` | `decided_without_next_update` | a signature | A CRL without nextUpdate decided a certificate's status; such a CRL claims no expiry, so it is current however old it is (CRL-002), and the warning names it (CRL-069). With `path` (`WarnedPath::Signer` or `Timestamp`, the path the certificate is on, or relied on it), `certificate_sha256`, `crl_sha256`, and `crl_signer_sha256` when the certificate is on the own path of a CRL signer whose CRL decided a status on `path` (CRL-007). |
| `RevokedAfterSigning` | `revoked_after_signing` | a signature | A CRL lists a certificate that was accepted: a timestamped signer listed after the signing time for a reason that states no compromise (TIME-015, TIME-016), or a TSA listed after its token's time (TIME-017). With `path`, `certificate_sha256`, `crl_sha256`, `revocation_time`, `invalidity_time` when the listing has one, and `reason` (`DatedRevocationReason`). |

A file's warnings come in the order of the first five rows. A signature's are
those of its signer's path and then those of its timestamp's path, and of each
path the `decided_without_next_update` entries before the
`revoked_after_signing` ones, each kind in the order of the path's
certificates, those with a `crl_signer_sha256` last of their kind. A failed signature has none, and a rejected file has the
policy's two only. A listing that did not count and a release by
removeFromCRL (CRL-086), a weak algorithm the policy permitted (ALG-001) and
nested signatures that were not examined are [log records](logging.md) and no
warning (CLI-T022).

### The answer

`Verification::answer(Include)` returns a `domain::Answer` and
`Rejection::answer()` a `domain::RejectedAnswer`. Both are Serde types, built
when asked; `rssig verify` writes each beside `file` and `ok`
(`FileSuccess::new`, `FileFailure::rejected`), and
[cli.md](cli.md#output-contract) describes every member. `Include::none()`
asks for nothing; `.certificates(true)` adds `certificates` and `.crls(true)`
adds `crls`, each object once, by SHA-256 and as PEM, in the order
`Verification::answer` documents and
[cli.md](cli.md#what---include-adds) repeats. A
rejected file's answer holds no certificate or CRL, whatever is asked: it
names them. An answer read back from JSON is an `Answer`, not a
`Verification`, and gives what it prints and no object.

| Member of an answer | In the library |
| --- | --- |
| `format`, `file_sha256`, `policy`, `warnings` | `Verification::format`, `file_sha256`, `policy`, `warnings` |
| `signatures[]`: `verified`, `nested_depth`, `parent`, `error`, `warnings` | `Signature::is_verified`, `nested_depth`, `parent`, `result` (its `Err`), `warnings` |
| `signatures[].digest_algorithm`, `digests` | `VerifiedSignature::digest_algorithm`, `digests` |
| `signatures[].signer` (`sha256`, `subject`) | `VerifiedSignature::signer`: `sha256()` and `subject().display` of the object |
| `signatures[].path` | `VerifiedSignature::path`: `CertificatePath::certificates` |
| `signatures[].time` (`at`, `from`) | `VerifiedSignature::time`; `CertificatePath::validation_time` and `time_from` |
| `signatures[].timestamp`: `kind`, `signing_time`, `fractional_seconds`, `signer`, `path` | `VerifiedSignature::timestamp`: `Timestamp::kind`, `signing_time`, `fractional_seconds`, `signer`, `path` |
| `certificates`, `crls` (asked for) | the objects themselves: `signer`, `certificates`, `path` and `Verification::crls`, each with `der()`, `to_pem()` and `sha256()` |
| `rdp`, `appx`, `catalog`, `crl_retrieval` | `Verification::rdp`, `appx`, `catalog`, `crl_retrieval` |
| `appx.bundle_packages[].verification` | the member's answer; its result is `Verification::bundle_members` |
| a rejected file's `error`, `policy`, `signatures`, `warnings`, `catalog` | `Rejection::error`, `policy`, `signatures`, `warnings`, `catalog` |

What the library gives and an answer does not print:

| Not printed | Where it is |
| --- | --- |
| The decoded fields of a certificate: names by attribute, validity, EKUs, key usage, extensions, DER | The readers of the `x509::Certificate` objects ([below](#certificate-and-crl-objects-lib-t037)), or `inspect::certificate` for the whole `CertificateReport`; `rssig parse` prints that report of each certificate of a file it reads ([INSPECT-003](inspect.md#inspect-003-parse-reads-a-signed-pe-cab-or-navx-or-a-cms-signeddata)), and `--include certificates` the octets as PEM |
| The certificates a SignedData carries that are on no path | `VerifiedSignature::certificates`, `Timestamp::certificates`; `--include certificates` |
| Certificates of other forms | `VerifiedSignature::other_certificate_choices`, `Timestamp::other_certificate_choices`; `rssig parse` prints them in `certificate_choices`, for a file it reads |
| The purpose a path was judged for, and whether the signer has the lifetime-signing EKU | `CertificatePath::required_eku`, `lifetime_signing`; `time.from` is `validation_time` for such a signer |
| The time a timestamp's path was judged at | `Timestamp::path`: `CertificatePath::validation_time` |
| A path's revocation status and method | `CertificatePath::revocation`; `policy.revocation` says it once for the result |
| A CRL's issuer, thisUpdate, nextUpdate, signature algorithm and extensions | The readers of the `x509::Crl` objects `Verification::crls` gives; `--include crls` prints the octets as PEM |
| Everything of a verified signature of a rejected file but `verified`, `nested_depth` and `parent` | `Rejection::signatures`: `Signature::result` |
| A certificate an error names | `VerificationError::certificate`, `affected_certificate`, `certificates_without_crl`, `certificates_with_expired_crl`, `certificates_with_replaceable_crl` |

An accepted file's answer without `Include` does not grow with the size of a
certificate, the number of certificates a signature carries or the CRLs of
the store: outside `rdp`, `appx`, `crl_retrieval`, a signature's
`digests.page_hashes` and the `error` of each failed signature, its compact JSON is at most 1 KiB, and 1 KiB for each
signature, and 8 KiB for each certificate it names (a `signer` and each
element of a `path`, a timestamp's included), which holds a subject of 1,024
octets and the warnings about the certificate. A subject over 1,024 octets of
DER is left out and `subject_length` gives its length (PATH-042).
`check_answer_size` in `tests/spec.rs` holds every accepted result of a case
to that bound.

A `Verification` owns what it gives and can outlive the input, the options
and the trust store. It shares rather than copies: the signers of one
SignedData share its certificates, the paths of one verification a root they
end at, and `crls()` the trust store's own octets, so a result that is kept
keeps the CRLs of the store it was verified with, those a `CrlSource`
retrieved among them, after the store is dropped. A caller that keeps many
results and not these keeps their answers. `Verification`, `Rejection`, their
parts, the objects and the answers are `Send` and `Sync`.

### What the shape follows

The result follows what OpenSSL and Bouncy Castle give a caller: a small
answer, and objects to read detail from. Lines are of OpenSSL 3a3f1356 and
bc-java e03fee0b ([decisions.md](decisions.md#entry-format)); paths of Bouncy
Castle are under `pkix/src/main/java/org/bouncycastle/`, its path builder
under `prov/src/main/java/org/bouncycastle/jce/provider/`.

| Question | Where OpenSSL or Bouncy Castle answers it |
| --- | --- |
| What does verifying return? | OpenSSL `CMS_verify` returns an `int` (include/openssl/cms.h.in:184); Bouncy Castle `SignerInformation.verify` a boolean (cms/SignerInformation.java:647) |
| Who signed? | OpenSSL `CMS_get0_signers` (include/openssl/cms.h.in:190), only signers whose verification result is set (crypto/cms/cms_sd.c:850); Bouncy Castle `getSID` (cms/SignerInformation.java:159) |
| How did each signer do? | OpenSSL with partial verification (include/openssl/cms.h.in:112; crypto/cms/cms_smime.c:356, :561) keeps a result for each signer (crypto/cms/cms_local.h:118-121), which `CMS_SignerInfo_get_verification_result` reads (include/openssl/cms.h.in:311; crypto/cms/cms_sd.c:1061); when the whole call fails it clears them (crypto/cms/cms_smime.c:570-573) |
| What does the message carry? | OpenSSL `CMS_get1_certs`, `CMS_get1_crls` (include/openssl/cms.h.in:284, :289); Bouncy Castle `getCertificates`, `getCRLs` (cms/CMSSignedData.java:387, :397) |
| Which path, error and depth? | OpenSSL `X509_STORE_CTX_get0_chain`, `X509_STORE_CTX_get_error` and `X509_STORE_CTX_get_error_depth` (crypto/x509/x509_vfy.c:2971, :2941, :2951), and the current certificate and CRL (:2961, :2988); Bouncy Castle's builder result holds the path and anchor (PKIXCertPathBuilderSpi.java:216), and its path validator's exception the path and index (PKIXCertPathValidatorSpi.java:332) |
| A certificate's fields? | OpenSSL readers on `X509` (include/openssl/x509.h.in:660-674, :917), printing apart (`X509_print`, :838); Bouncy Castle's certificate holder getters and `getEncoded` (cert/X509CertificateHolder.java:117, :195, :405) |
| A timestamp? | Bouncy Castle `validate` returns nothing or throws; `getSID`, `getCertificates`, `getTimeStampInfo` are apart (tsp/TimeStampToken.java:309, :240, :264, :232) |
| Printing certificates? | OpenSSL commands, on request, as PEM: `-certsout` before verifying (apps/cms.c:1073-1083), `-signer` after (apps/cms.c:1433-1443), `pkcs7 -print_certs` (apps/pkcs7.c:150-200) |

| Part of the design | Basis |
| --- | --- |
| A small answer; detail through accessors on objects | both references |
| A certificate is one object with its DER | both |
| One list of signatures, each with its own result, failed ones beside good ones | OpenSSL, partial verification |
| Certificates printed only on request, as PEM | OpenSSL's commands |
| The logger only narrates | OpenSSL's verify callback, without its power to change the answer |
| Path and anchor on the result | argued: OpenSSL's `CMS_verify` turns the error into text and frees its context (crypto/cms/cms_smime.c:326-339), so its caller gets signers and certificates but not the chain, error or depth unless it sets a verify callback on the store (apps/cms.c:1109 sets one); `X509_verify_cert`'s caller and Bouncy Castle's builder result get the path |
| A JSON document, its members and size | argued: neither reference has one |
| The warnings that qualify a yes | argued: neither reports a revocation status for each certificate, a CRL without nextUpdate, a listing after signing or the policy in force, and OpenSSL checks CRLs only when told to (crypto/x509/x509_vfy.c:1186) |

A small answer that dropped those warnings would be less safe, not more like
OpenSSL. Not copied from OpenSSL's command: a verdict as text on stderr
(apps/cms.c:1395); silence when revocation was not checked; certificates
written over an existing file before anything is verified
(apps/cms.c:1073-1083, :1549-1562); and a path that a caller keeps only by
setting a callback.

## Ownership, reuse, and API stability (LIB-T008)

Input bytes must remain alive and immutable for the lifetime of a parser view.
No parser or verifier retains a reference after its returned view/report is
released. A verification's result owns its data and can outlive the input,
parsed value, options, and trust store ([the verification
result](#the-verification-result) says what it shares). Parsing is not necessarily allocation-free:

| View | Borrowed storage | Owned storage |
| --- | --- | --- |
| PE/CAB/NAVX | Original file, embedded CMS and digest chunks | Validated ranges and temporary bounds metadata |
| CMS/SignerInfo/attributes/recursive inspection | Original DER, signatures, content, attribute values and opaque choices | Index vectors, decoded X.509 certificates, inspection metadata |
| PowerShell/WSH | Original stored file | Decoded body and Base64-decoded CMS; canonical byte helpers allocate, digest sinks stream |
| RDP | Original stored file | Decoded text, settings, decoded CMS and canonical signed input |
| MSI/MSP | Original CFB file | Extracted signature/extended streams, the entries' names and metadata, and where their sectors are |
| AppX | Original ZIP file and compressed part ranges | Extracted CMS, decoded parts/XML, rewritten directory and component inputs |

`verify_parsed_pe`, `verify_parsed_cab`, and `verify_parsed_navx` consume their
parsed values. Reparse the same immutable input for another call. They do not
cache trusted state. `verify_parsed_msi(&package, ...)` and
`verify_parsed_appx(&package, ...)` reuse the parsed adapter. Neither
adapter caches verification results. A failed verification does not prevent
subsequent verification under another explicit policy. Every verification call
checks hashes, CMS, timestamps and the configured trust/revocation policy anew;
reuse does not bypass validation. Caller-supplied digest sinks must still be
discarded after a streaming error as described above. Options borrow the trust
store; ordinary Rust borrowing prevents changing it during verification.

The container dispatcher now borrows PE/CAB/NAVX/AppX signature buffers while
hashing and verification run. CMS adapters move decoded X.509 objects out of the
parser rather than cloning them, and each verified signer borrows its selected
certificate. Candidate order and first-match selection are unchanged; embedded
certificates remain untrusted candidates. Certificate-table framing still runs
before iteration and each CMS envelope is checked immediately before its own
integrity/signature pipeline, preserving existing failure precedence.

Run `cargo test --locked --lib signature_copy_measurements -- --nocapture`
to reproduce the following copy-volume measurement on committed fixtures:

| Fixture | Signature payload bytes copied by dispatcher before | After |
| --- | ---: | ---: |
| `good-pe64.exe` | 1142 | 0 |
| `good.cab` | 1136 | 0 |
| `good.navx` | 1169 | 0 |
| `good.msix` | 1293 | 0 |

The check sums returned signature lengths for the old `to_vec` path and the
owned buffers for the current path, and asserts original pointer identity.
It measures eliminated payload copying, not total heap use or throughput.
Pointer-identity tests also guard certificate transfer and signer borrowing.
MSI and decoded script signatures still copy once in this dispatcher because
its hashing path borrows the container mutably. RFC 3161 still clones parent
certificate candidates into the token's ordered candidate pool. Signed
attributes still require an owned SET-tagged encoding for signature validation;
owned certificate/report projections also allocate.
Removing those costs requires separate interface changes and measurements.

### Error contracts

`parse::Error` implements `core::error::Error`, exposes `kind()` and preserves
causal diagnostics through `source()`. It requires neither Serde, verification,
nor `std`. Match `ErrorKind`, never `Display`, debug formatting, or dependency
error strings. Existing classifications retain their meanings:

- `InvalidPe`, `InvalidMsi`, `InvalidCab`, `InvalidNavx`, `InvalidAppx`,
  `InvalidPowershell`, `InvalidWsh`, `InvalidRdp`: structural/encoding failures
  within the supported parser profile.
- `Unsigned` (PE), `UnsignedMsi`, `UnsignedCab`, `UnsignedNavx`, `UnsignedAppx`,
  `UnsignedPowershell`, `UnsignedWsh`, `UnsignedRdp`: missing signature.
- `InvalidCertificateTable`: PE signature-table framing/padding.
- `DuplicateCertificateEntry`: a PE WIN_CERTIFICATE whose revision and type
  repeat an earlier entry's (PE-008).
- `MalformedCms`: CMS/DER/signer/attribute/time structure.
- `UnsupportedAppx`, `UnsupportedWsfXml`, `UnsupportedRdpScope`: explicit
  unsupported profile, adapter feature, or scope. RDP exposes the offending
  scope through `rdp_scope_entry()`.
- `InspectionLimit`: recursive inspection budget exhaustion.

`ErrorKind` is non-exhaustive; retain a fallback arm for future variants.
Diagnostic prose and causal depth are not stable machine interfaces. `{}` on a
parser error is a summary of its kind (`unsigned PE`, `malformed CMS`); `{:#}`
adds the causes once, and `source()` walks them. A parser error raised under
contexts inside another parser keeps those contexts in the chain, and the outer
error takes its kind and prints its summary, once (`unsigned MSI/MSP: MSI
container: no embedded MSI signature`). The nested error stays in the chain and
shows its first cause in place of its summary, so that cause is no entry of its
own. A parser error that is another error's `source()` gives its kind too, and
keeps its summary: `kind()` is the kind of the first parser error in the chain,
the one whose code and stage a `verify_*` error reports unless a typed layer in
its own chain decides: a `VerificationError`, which no rssig parser builds, or a
certificate over a limit, whose kind is `MalformedCms` and whose code is
`resource_limit_exceeded` (PATH-041). Parser errors are not JSON verification
errors; the verifier maps them at its existing stage boundaries into
`domain::VerificationError` with stable code, stage, details and causes. No JSON
schema fields or verification claims change in LIB-T008.

A verify function's `Err` is a `Rejection`, which holds that
`VerificationError` with the signatures checked until verification stopped
and the policy ([a rejected file](#a-rejected-file-rejection)).
`VerificationError` implements `From<Rejection>` and `From<parse::Error>`, so
a function that returns `VerificationError` applies `?` to both a parser and
a verify call.

Trust loading is `add_roots`, `add_crl`, and `from_system_roots` for the
roots an OS adapter enumerated (the application's `rssig::roots::system_roots`).
They return `TrustLoadError`, whose
non-exhaustive `TrustLoadErrorKind` identifies `Roots`, `Crl`, or `SystemRoots`
and whose `source()` walks the underlying loading failure. `EmptyInput` has no
underlying failure, so its `source()` is `None`. These categories describe
input loading, not certificate validation or revocation status. No filesystem
I/O is added to explicit loaders. Successfully loading a CRL never authenticates
it. Successful DER roots and CRLs are owned by the store; caller buffers can be
dropped. Existing valid entries survive a subsequent invalid DER load.

All loaders use the [TRUST-T001 atomic loading rules](trust-loading.md).
Every explicit DER/PEM load is atomic, rejects empty/malformed input and
unsupported anchor conversion, preserves exact DER, and deduplicates identical
artifacts. Root and CRL PEM bundles are supported. Native enumeration errors,
including partial results, reject the whole load. `TrustLoadError::code()` exposes
`TrustLoadErrorCode::{EmptyInput,InvalidEncoding,LimitExceeded,UnsupportedAnchor,NativeEnumeration}`;
`entry_index()` identifies the one-based failing entry when applicable.
Loading still never authenticates roots or CRLs or implies a verification verdict.

### Migration notes

#### Two listings in a CRL that cannot decide no longer revoke beside a full CRL

A certificate that a delta CRL lists only as removeFromCRL, or an indirect CRL only in
another CA's entry, was `ErrorCode::CertificateRevoked` beside a usable CRL that omits
it. It is now good where the issuer's own key signed that CRL
([CRL-087](crl.md#crl-087-a-delta-crls-removefromcrl-and-another-cas-entry-do-not-count-beside-the-issuers-own-crl)).
Alone, either CRL is `ErrorCode::InvalidCrl` as before. No API changes.

#### A retrieved CRL whose issuer name holds a constructed string is held against its issuer

Such a CRL does not load, and was passed over, so another current CRL of the issuer
could decide good. The status is now `ErrorCode::RevocationUnknown` unless a newer CRL
decides
([CRL-061](crl.md#crl-061-a-retrieved-body-that-does-not-load-leaves-its-issuers-status-unknown-unless-a-newer-crl-decides)).
No API changes.

#### A timestamp's name is searched among any number of names

An RFC 3161 token whose `tsa` name had to be searched in a subjectAltName of more than
16,384 names was `invalid_timestamp`. It now verifies when a name matches, and is a
`tsa_name_mismatch` when none does
([TSA-006](tsa.md#tsa-006-a-tstinfo-tsa-name-must-name-the-tsa-certificate-and-extensions-are-rejected)).
Trusted verification still bounds the certificate itself
([PATH-016](path.md#path-016-a-path-certificate-must-be-der-as-the-path-builder-reads-it)).
A subjectAltName searched that does not decode is `invalid_timestamp` as before, and its
`details`, which were empty, now hold `reason` `malformed_extension`, `extension`,
`certificate_sha256` and `certificate`.

#### RSA keys of up to 16384 bits are read

A signature, certificate or CRL under an RSA key of 4097 to 16384 bits, or with a
public exponent from 2^33 to 2^64 - 1, failed and now verifies
([ALG-009](alg.md#alg-009-an-rsa-modulus-has-at-most-16384-bits-and-its-exponent-at-most-64)).
A CRL so signed can newly revoke. One check under such a key can take 14 ms.

#### A file verifies through the catalog that lists it

`Verifier::with_catalog(bytes)` verifies each file through one security catalog, as
`verify --catalog` does ([CAT-005](cat-decisions.md#cat-005-with---catalog-the-catalog-alone-decides-about-each-file)).
Nothing changes for a caller that does not ask for it. New names: `ErrorCode::FileNotInCatalog`
(`file_not_in_catalog`) and `Stage::Catalog` (`catalog`);
`Digests::file`; `catalog`, a `ListingCatalog`, on `Answer`, `RejectedAnswer` and
`FileFailure`; and `catalog()` of `Verification` and `Rejection`.

#### A CRL scoped by role that names no distribution point is used

A CRL whose issuingDistributionPoint has only onlyContainsUserCerts or
onlyContainsCACerts TRUE was, alone, `invalid_crl` at `revocation` with
`details.reason` `issuing_distribution_point`. It now decides for a certificate of
that role ([CRL-006](crl.md#crl-006-a-role-only-partition-counts-for-its-role)): a file
can verify by it, or fail with what it lists (`certificate_revoked`), and with
retrieval no source is asked for what it covers. As the newest usable CRL it decides
over an older one that lists the certificate. An entry in it that a full CRL may hold
without failing the file no longer fails it: superseded and the like after the
timestamp, reported as the warning `revoked_after_signing`, and removeFromCRL. Beside
it a delta CRL's removeFromCRL and an indirect CRL's entry of another CA do not count,
and another CRL's removeFromCRL at least as new, which released the certificate alone,
now fails the file as `certificate_revoked`
([CRL-086](crl.md#crl-086-a-removefromcrl-listing-releases-the-certificate-only-in-the-one-crl-that-decides),
[CRL-087](crl.md#crl-087-a-delta-crls-removefromcrl-and-another-cas-entry-do-not-count-beside-the-issuers-own-crl)).
On a CA key rollover, such a CRL that names no key can be the one chosen, and the path
is then `certificate_chain_invalid` (`ambiguous_issuer_keys`, CRL-008). For a
certificate of the other role, or whose points for it all carry reasons, the error is
`revocation_unknown`, or that of a CRL on the path that no source can replace. No API changes.

#### An x400Address in a certificate's names is read

A certificate on a path, or its root, with a well-formed x400Address in its subjectAltName,
nameConstraints, authorityKeyIdentifier or cRLDistributionPoints was `certificate_chain_invalid`
(`malformed_extension`). It is now read
([PATH-013](path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path)), so
the file can verify, or fail for another reason, such as what a CRL for that point lists. So are a
TSTInfo `tsa` of that form (`invalid_timestamp`) and a CRL whose authorityKeyIdentifier has one
(`invalid_crl`, `malformed_authority_key_identifier`). `crl_distribution_points` gives
`ErrorCode::CrlFetchDenied` for a point named so, as for any name that is no URI, and no longer
`ErrorCode::InvalidCertificate`. No signature changes.

#### A UniversalString is read in an RDN of several attributes and in an extension

A certificate, CRL or token with one in an RDN of several attributes was refused
(`malformed_cms`, `invalid_timestamp` for a token or a certificate only a token
holds, a configuration error for a root or a supplied CRL), and a
certificate with one in a name of its subjectAltName, nameConstraints,
authorityKeyIdentifier or cRLDistributionPoints failed its path, as a token failed
with one in an ediPartyName of its `tsa` field or an ESSCertID's issuer. All are read
now, as OpenSSL reads them
([PATH-034](path.md#path-034-a-name-with-a-universalstring-is-read-as-ucs-4-text-and-written-as-it-was-read)),
so such a signature can verify, a name constraint so written is applied, and a
CRL so written can decide or revoke. A CRL whose authorityKeyIdentifier has one was
`invalid_crl`. `crl_distribution_points` gives `ErrorCode::CrlFetchDenied` for a point
named so, as for any name that is no URI, and no longer `ErrorCode::InvalidCertificate`.
No signature changes.

#### A CRL with an invalidityDate that is a UTCTime is refused

A CRL with one in any entry was used and is now `ErrorCode::InvalidCrl` with
`details.reason` `unsupported_or_malformed` and `details.failure` `bad_der_time`
([CRL-071](crl.md#crl-071-a-crls-dates-are-read-in-any-year)). A certificate it lists
is no longer revoked by it for good: with retrieval a newer CRL may decide. Nor does
it keep a removeFromCRL listing in another CRL from releasing a certificate
([CRL-086](crl.md#crl-086-a-removefromcrl-listing-releases-the-certificate-only-in-the-one-crl-that-decides)).

#### A configured root that repeats an extension fails the path

A path that ends at a configured root fails when that root, or another root of
the store with its subject and key, carries two extensions with one OID
([PATH-014](path.md#path-014-a-path-certificate-that-repeats-an-extension-fails-the-path);
PATH-T085). It verified before. The failure is
`ErrorCode::CertificateChainInvalid` at `Stage::CertificateChain`, its `details`
those of a root whose extension does not decode, with `reason`
`repeated_extension`. Remove that root from the store, or replace it with one
that carries each extension once. Which roots load does not change. Under
`SignaturePolicy::Any` a signature whose timestamp's path ends at such a root is
set aside before its own path work, so a file that only that work took past the
verification budget can now verify by another signature. A refused file leaves
its report room, and an open CRL source, to a later one.

#### A CRL with a value of 65,535 octets or more is used

A CRL with so long an extension, name or signature was `invalid_crl` at `revocation`.
It is now used as any other
([CRL-076](crl.md#crl-076-a-crl-is-usable-however-long-a-value-in-it-is)), so a file can
verify by it, or fail with what it lists. No API changes.

#### A CRL that lists a serial number over 21 octets is used

It did not load as a supplied CRL (`--crl` ended with exit 2) and was a failed
retrieval as a fetched one. It is now used as any other
([CRL-076](crl.md#crl-076-a-crl-is-usable-however-long-a-value-in-it-is)), so a file can
verify by it, or fail with what it lists. `x509::Crl::from_der` reads it.

#### A v1 CRL and a CRL without extensions are used

A v1 CRL that leaves its version out did not load as a supplied CRL
(`--crl` ended with exit 2) and was a failed retrieval as a fetched one; one that
writes version 0, and a v2 CRL whose crlExtensions are absent or empty, were
`invalid_crl` at `revocation`. Each is now used as any other
([CRL-077](crl.md#crl-077-a-v1-crl-and-one-without-extensions-are-usable)), so a file can
verify by it, or fail with what it lists. A v1 CRL that has extensions is
refused as before. `x509::Crl::from_der` reads a v1 CRL that leaves its version out.

#### A certificate or CRL with a VisibleString in its issuer or subject is refused

It was read, and the value compared as text. It is now refused
([PATH-051](path.md#path-051-a-certificate-or-crl-with-a-visiblestring-in-its-issuer-or-subject-is-refused))
with the codes of a name that is no Unicode text (PATH-040):
`ErrorCode::MalformedCms`, or `InvalidTimestamp` for a certificate only a token
holds; `TrustLoadErrorCode::InvalidEncoding` for a root or CRL; `x509::DecodeError`
from `from_der`. A CRL a source returns does not load (`ErrorCode::InvalidCrl`
among the retrieval failures), and a certificate that another CRL would clear is
then `revocation_unknown`.

#### A name that repeats an attribute is read

A certificate, a CRL or a timestamp token with a name that holds one attribute
twice in an RDN is read and judged
([PATH-048](path.md#path-048-a-certificate-or-crl-with-an-rdn-that-repeats-an-attribute-is-read)).
It was refused as malformed (`ErrorCode::MalformedCms`,
`ErrorCode::InvalidTimestamp`, `DecodeError`, a configuration error of a
`TrustStore`), so a file can now verify, and a CRL a source returns can now
decide. A reported name lists the attribute as often as the name holds it.

#### A certificate or CRL may hold any DER OID, and is no longer an `x509_cert` one

A certificate or CRL with an algorithm, a name attribute's type or an extension
id that is a valid OID of fewer than three or more than 39 octets, with a first
sub-identifier of 120 or more, or with an arc of six octets or more or of five
whose last is 0x10 or more (4294967295), is read and judged
([PATH-033](path.md#path-033-a-certificate-or-crl-is-read-only-when-every-oid-in-it-is-a-der-oid-and-each-is-written-from-its-octets)).
It was refused as malformed (`ErrorCode::MalformedCms`, `DecodeError`, a
configuration error of a `TrustStore`), so a file can now verify, and a
CRL a source returns can now revoke. Each `oid` is the whole dotted form. An
error gives an extension id of more than 64 octets in `details.extension` as an object,
by its length and SHA-256
([LIMIT-013](limit.md#limit-013-an-error-gives-a-long-value-of-the-file-by-its-length-and-sha-256)),
and that of a CRL entry, over 39 octets, by `oid_length` and `oid_sha256` in place of
`oid`: `FailureExtensionReport::oid` is an `Option`.

`x509_cert::Certificate` cannot hold such an OID, so the API no longer has one:

- `parse::CertificateChoice::x509()` is gone. `is_x509()` says whether the
  choice is an X.509 certificate, and `x509::Certificate::from_der` of `as_der()`
  reads it ([CertificateChoices](#certificatechoices)).
- `retrieval::crl_distribution_points` takes an `&x509::Certificate`.

#### An extension's value may hold any DER OID

A certificate whose subjectAltName, extKeyUsage, nameConstraints,
cRLDistributionPoints or authorityKeyIdentifier holds an OID of the kinds above
no longer fails its path (`details.reason` `malformed_extension`), nor a
timestamp whose `tsa` name or signing certificate attribute does
(`ErrorCode::InvalidTimestamp`), and a CRL whose authorityKeyIdentifier does is
used, so a file can now verify, or fail as revoked
([PATH-033](path.md#path-033-a-certificate-or-crl-is-read-only-when-every-oid-in-it-is-a-der-oid-and-each-is-written-from-its-octets)).
`extended_key_usage` lists such a purpose, at any length, and
`undecoded_extensions` no longer names the extension for it. A TSA certificate
with one beside timeStamping fails as `ErrorCode::InvalidEku`, not as a
malformed extension. No API changes.

#### A security catalog verifies by its own signature

A security catalog (`.cat`) was `ErrorCode::UnsupportedFormat` with
`details.recognized_format: "security_catalog"`. `verify` now reads it as
`Format::Catalog` and judges its signature
([CAT-001](cat-decisions.md#cat-001-a-security-catalog-given-as-a-file-verifies-by-its-own-signature-and-warns)): add the variant where you match every
`Format`. An accepted one is `VerifiedFormat::CatalogAuthenticode`
(`catalog_authenticode`), its signatures have no `digests`, and its warnings have
`Warning::NoFileChecked` (`no_file_checked`): it says nothing of any file it lists. To
refuse catalogs as before, refuse that format. One with no signer is `unsigned`
([CAT-004](cat-decisions.md#cat-004-a-catalog-with-no-signer-is-unsigned)), and
one of another profile `malformed_cms`
([CAT-003](cat-decisions.md#cat-003-a-catalogs-trust-list-has-the-fields-of-a-catalog-and-no-others)), both at `cms`.
`details.recognized_format` is no longer written.

#### A certificate with an empty issuer name fails its path

A signer or intermediate whose issuer name holds no attribute fails its path with
`certificate_chain_invalid` at `certificate_chain` and `details.reason`
`empty_issuer_name`
([PATH-050](path.md#path-050-a-path-certificate-with-an-empty-issuer-name-fails-the-path)). It
verified before. A root may still have an empty subject, but issues nothing that
verifies. The search goes on past such an intermediate, and a CRL
whose signer is refused so is not used, so a file can also verify that did not.

#### A CRL body that did not load lets no second path verify a file

With a CRL source, a file fails whose first certificate path, or a CRL signer's,
was passed over only because of a retrieved body that did not load, or that rssig
dropped unread, though a second path has every CRL; so does one whose certificate
a CRL signer lists, where only such a body left that signer uncertified
([CRL-084](crl.md#crl-084-a-body-that-did-not-load-lets-no-other-path-verify-the-file)).
Each verified. The code is that of the failure without the second path, or without
the body: most often `ErrorCode::RevocationUnknown`. The error names no certificate to ask a
source about; `crl_retrieval.failures` has the body.

#### A certificate with a stray field after its key is refused

A certificate whose fields after its subjectPublicKeyInfo are not `[1]`, `[2]` and
`[3]`, each at most once and in this order, no longer decodes
([PATH-049](path.md#path-049-a-certificate-with-a-stray-field-after-its-key-is-refused)).
A file that carries one, used or not, is `malformed_cms` at `cms`, or
`invalid_timestamp` at `timestamp` where a token carries it: it verified where no
path used the certificate, and was `certificate_chain_invalid` where one did.
Under `any`, a nested signature whose own certificates hold one is set aside with
the rest of it, and what is nested in it, unread; where its timestamp token holds
one, the rest of the token is. A root is `TrustLoadErrorCode::InvalidEncoding`,
not `UnsupportedAnchor`, and
`x509::Certificate::from_der`, `parse::SignedData::parse` and the `parse` command
refuse it.

#### A signer's issuer is matched as a name

A SignerInfo that spells its certificate's issuer in another letter case, spacing,
text type or order inside an RDN verifies
([CMS-003](cms.md#cms-003-the-signer-certificate-is-matched-by-issuer-name-and-exact-serial)).
It was `invalid_signature`, or `invalid_timestamp` in a timestamp. A file with two
distinct certificates of the signer's serial whose issuers differ only so is
`ambiguous_signer_certificate`, where one of them was selected.

#### A CRL of an unsupported algorithm that names another key is set aside

A CRL whose signature algorithm rssig cannot verify, and whose
authorityKeyIdentifier names a key identifier the certificate's issuer does not
have, is no longer a failure
([CRL-003](crl.md#crl-003-a-listing-in-a-crl-whose-signature-cannot-be-verified-never-counts)).
It was `ErrorCode::InvalidCrl` with `details.reason`
`unsupported_signature_algorithm`, and no CRL source was asked. Now a source is
asked about the certificate, and the file verifies when its CRL does; without one
the error is `ErrorCode::RevocationUnknown`, or that of another unusable CRL.

#### A PowerShell script signed as Windows-1252 text verifies

A `.ps1`, `.psm1` or `.psd1` without a byte order mark also verifies when its
signature is over its bytes read as Windows-1252
([PS-010](ps-decisions.md#ps-010-a-script-without-a-byte-order-mark-also-verifies-as-windows-1252-text)).
It was `script_digest_mismatch`, or `invalid_powershell` when not valid UTF-8.
An unsigned script that is not valid UTF-8 is `unsigned`, and a changed one
`script_digest_mismatch`. `parse::TextEncoding` gains `Windows1252`: add it where
you match every variant.

#### Four failures have a code that says what failed

No verdict changes (CLI-T002). Match the new code where you matched the old:

| Failure | Was | Is |
|---|---|---|
| an inspection past a bound of LIMIT-008 (`inspect`, `parse`) | `malformed_cms` at `cms` | `resource_limit_exceeded` at `cms`, with `details.resource`, `limit`, `used` and `requested` |
| page hashes of a PE whose headers exceed a page, or whose offset passes 32 bits | `invalid_certificate` at `certificate` | `invalid_pe` at `page_hashes` |
| an internal error no step gave a code | `invalid_certificate` at `certificate` | `internal_error` at `input` |
| a configured or system root over a limit of PATH-041 | `TrustLoadErrorCode::InvalidEncoding` | `TrustLoadErrorCode::LimitExceeded` |

`parse::ErrorKind` is unchanged.

#### More certificate paths are accepted, as OpenSSL's default and Bouncy Castle accept them

A code, RDP or timestamp signer now verifies (PATH-T083) where one of these
held, and a CRL's separate signer for the second and the last:

- the signer is a CA certificate
  ([PATH-003](path.md#path-003-intermediates-must-be-cas-and-a-signer-may-be-one));
- a CA's dNSName constraint starts with a period, which takes the names below the
  domain ([PATH-023](path.md#path-023-an-empty-name-constraint-or-one-with-a-bound-fails-the-path));
- the signer carries nameConstraints
  ([PATH-036](path.md#path-036-a-signers-own-name-constraints-are-ignored));
- a signer or intermediate lacks an authorityKeyIdentifier, or an intermediate or
  a CA signer a subjectKeyIdentifier, unless it is self-issued
  ([PATH-039](path.md#path-039-only-a-self-issued-certificate-must-carry-its-key-identifiers)).

`details.failure` is no longer `ca_used_as_end_entity`, and the value for a signer's
nameConstraints is gone. A path that was refused so, and passed over for a
later one, is now chosen in its turn: what fails it for good, such as a revoked
certificate, ambiguous issuer keys or a work limit, fails a file that the later
path verified. A CRL whose signer's own path was refused so now counts, and can
clear a certificate or revoke it. The test-only `RevocationCrosscheckCounts`
gains `ca_signer`.

#### An error gives a long value of the file by its length and SHA-256

A member of an error's `details` that quotes the file was text of any length. Past the length
[LIMIT-013](limit.md#limit-013-an-error-gives-a-long-value-of-the-file-by-its-length-and-sha-256)
gives, it is now an object, `{"length": 32793, "sha256": "41ca..."}`: `expected` of
`ContentDigestMismatch` and `TimestampImprintMismatch`, `expected` of
`digest`, `expected` and `computed` of `page_hashes`, `tsa_name`, `oid_value_hex` (`oid` is then left out), `hex` of
`signature_algorithm` and `public_key_algorithm`, `scope`, `publisher`, `file`,
`file_name` and `bundle_package`. A page hash list is long in a PE of about 29 pages or
more under SHA-256. A caller that reads one of these as a string must
take the object too. `parse::Error::rdp_scope_entry` still returns the entry whole.

#### A warning names what a CRL signer's status relied on

`Warning::DecidedWithoutNextUpdate` gains `crl_signer_sha256`, an `Option`. It
is set, and written in the JSON, for a certificate on the own path of a CRL
signer whose CRL decided a status on `path`
([CRL-007](crl.md#crl-007-a-crl-may-be-signed-by-any-certified-key-of-the-certificates-issuer)),
of which there was no warning. The certificate of such a warning need not be
among those of `path`. No verdict changes (CRL-T152).

#### `VerificationError.causes` gives a source's text once

An error that displays its source, such as `signature::Error` with its `std`
feature, no longer has that text in its own entry of `causes` as well as in the
next, nor twice in the `message` and `detail` of an error with no typed cause:
`["signature error", "verification error"]` where it was
`["signature error: verification error", "verification error"]`. An entry that
is only its source's text is left out, so `causes` can hold fewer entries. No
verdict, code or stage changes (CLI-T006); match `code`, never `causes`.

#### A CA that lacks keyCertSign is named

`ErrorCode::InvalidKeyUsage` at `Stage::CertificateChain` now has
`details.certificate_sha256`, the CA whose KeyUsage lacks keyCertSign
([PATH-035](path.md#path-035-a-search-left-with-an-unknown-issuer-reports-a-candidate-path-that-lacked-keycertsign)).
`details.certificate` is still the signer, and no verdict, code or message
changes (PATH-T007).

#### A bundle that a package does not bind to lists its own signatures

The result of a bundle refused with the `appx_publisher_mismatch` that has
`details.package_certificate_sha256` now has `signatures`, the bundle's own,
and `Rejection::signatures` gives them, where both had none (POLICY-004). With
`--fetch-crls` they are judged without revocation where the check before the
first request found the mismatch, as `policy.revocation` says (CRL-011). They
count toward the size of a rejected file's result, whose limit is unchanged
(LIMIT-007). No verdict changes.

#### A CRL that spells its issuer another way is an answer by certificate

A CRL a source returns without a URL, whose issuer matches the certificate's
only by [CRL-041](crl.md#crl-041-a-crls-issuer-name-matches-by-openssls-name-comparison)'s
comparison, is now the source's answer by certificate (CRL-034). When it
settles the status, `crl_retrieval.failures` no longer has a `crl_fetch_failed`
entry for each listed point; when it does not, that entry's message says the
point was not used. A failure or a refused body beside it that names no URL
is then listed once, without a `url`, where it was listed for each of those
points; an abort is listed as before. No verdict changes.

#### A signer the path builder cannot read has `details.failure`

The error of a signer certificate the path builder cannot read
([PATH-016](path.md#path-016-a-path-certificate-must-be-der-as-the-path-builder-reads-it)),
`invalid signer certificate: ...`, now has the `details` of any path failure:
`failure`, `structure` for trailing data, `certificate` and `required_eku`.
For a timestamp's signer its code is now `ErrorCode::CertificateChainInvalid`
at `Stage::CertificateChain`, where it was `ErrorCode::InvalidTimestamp` at
`Stage::Timestamp`. What is accepted does not change (PATH-T081).

#### `update_content` feeds the extended digest of an MSI

`parse::Msi::update_content` feeds a stored extended digest itself, where its
stream's name sorts
([MSI-003](msi-decisions.md#msi-003-an-extended-digest-must-match-the-metadata)):
a caller that fed the digest first must stop, or it hashes it twice. A package
whose root holds a name that sorts before `\u0005MsiDigitalSignatureEx` now
verifies when signed in that order, as Microsoft signs, and is
`ErrorCode::PackageDigestMismatch` when signed with the digest first.

#### A parsed MSI is hashed and verified by a shared reference

`parse::Msi::update_metadata`, `parse::Msi::update_content` and
`verify_parsed_msi` take `&Msi` where they took `&mut Msi`: a parsed file no
longer has a read cursor (LIMIT-T084). A caller that passes `&mut msi` still
compiles, and may drop the `mut`. A container whose root entry has a sibling is now
`ErrorCode::InvalidMsi`; no other result changes.

#### A signed RDP file must sign 48 settings, and its signer may be one for RDP signing

- A signed file with a setting of
  [RDP-002](rdp-decisions.md#rdp-002-signscope-names-known-settings-once-each-and-a-nonempty-full-address)'s
  48 that its `signscope` does not name, such as `gatewayhostname`, is now
  `ErrorCode::InvalidRdp` at `Stage::Rdp`. But for the two pre-authentication
  settings, it verified and listed it in `rdp.unsigned_settings`.
- `signscope` may hold eleven more names, which were
  `ErrorCode::UnsupportedRdpScope`. `parse::RdpScope` and
  `domain::RdpSignScope` each have eleven new variants; a `match` on the first,
  which is not `non_exhaustive`, needs them.
- A signer whose only usage of the three is RDP signing
  (`1.3.6.1.4.1.311.54.1.1`) now verifies. One with Remote Desktop
  Authentication (`1.3.6.1.4.1.311.54.1.2`) in its place is now
  `ErrorCode::InvalidEku` at `Stage::Certificate`
  ([RDP-003](rdp-decisions.md#rdp-003-an-rdp-signer-lists-code-signing-server-authentication-or-rdp-signing)).

#### A certificate's dates are signed, and may be before 1970

`not_before` and `not_after` of `domain::CertificateReport`, and the methods of
those names on `x509::Certificate`, were `u64` and are `i64`: a date before 1970
is negative, as are the error details `not_before` and `not_after`. A certificate
or root with one was refused as malformed (`ErrorCode::MalformedCms`,
`DecodeError`) and is now read and judged by it
([PATH-020](path.md#path-020-validity-times-are-read-in-whole-seconds-in-any-year)).

#### A CRL's dates are signed, and may be before 1970

`this_update` and `next_update` of `domain::NamedCrl`, `revocation_time` of
`domain::RevokedCertificateReport`, and `this_update()` and `next_update()` of
`x509::Crl` were `u64` and are `i64`: a date before 1970 is negative. A CRL with
one did not load, or was `ErrorCode::InvalidCrl`, and is now read and judged by it
([CRL-071](crl.md#crl-071-a-crls-dates-are-read-in-any-year)).

#### An RDP `signscope` may name `EnableRdsAadAuth` and `RedirectWebAuthn`

A file whose `signscope` names either was `ErrorCode::UnsupportedRdpScope`. It
now verifies, or has the error of a later check, such as `ErrorCode::InvalidRdp`
for a named setting that is missing or not of type `i`
([RDP-002](rdp-decisions.md#rdp-002-signscope-names-known-settings-once-each-and-a-nonempty-full-address)).
`rdp.signscope` can hold the two names, and `parse::RdpScope` and
`domain::RdpSignScope` each have two new variants; a `match` on the first, which
is not `non_exhaustive`, needs them.

#### An error names a CRL by four fields and gives its certificates as objects

This changes a rejected file's JSON, an error in `signatures` included, and the
library's `VerificationError` (LIMIT-T080, CRL-098, PATH-042, LIMIT-003). No code
or stage changes.

| Was | Is |
| --- | --- |
| `details.crl` and `unusable_crl.details.crl`, a `FailureCrlReport` | a `domain::NamedCrl`: `sha256`, `issuer`, `this_update`, `next_update` |
| `crl.issuer`, a parsed name | the text that was `crl.issuer.display`; `issuer_length` and `issuer_sha256` past 256 octets, as before |
| `crl.signature_algorithm`, `extensions`, `extensions_omitted` | gone: read them from the CRL of that `sha256`, with `x509::Crl::from_der`. The command line gives no octets of a CRL `--fetch-crls` retrieved for a rejected file (CRL-T142) |
| `crl.role`, `CrlRole` | gone: it had one value, `supplied` |
| `details.affected_certificate`, a SHA-256 | `{sha256, subject}`, as `details.certificate` is. The two differ where a CA of the signer's path is the affected one |
| `details.resource` `reports` | `signatures_and_timestamps`: the same count, of 64 |
| `error.details`, a public field | `error.details()`. Only `detail` and `detail_if_some` add to it |
| `error.certificate_der(sha256)` | `error.certificate()`, `affected_certificate()`, and `certificates_without_crl()`, `certificates_with_expired_crl()` and `certificates_with_replaceable_crl()`, each an `x509::Certificate` or a list of them, whose `der()` gives the octets |

`CrlSourceError::details` stays a public field. `--include certificates` lists the
affected certificate of a failed signature too. A result is shorter where an
error names a CRL, and longer by the affected certificate's subject, so one near a
report limit ([LIMIT-007](limit.md#limit-007-a-result-is-kept-only-within-the-report-limits))
can pass it or fail it where it did not.

#### `parse` prints each part once, and `inspect` returns an `Inspection`

A `parse` result no longer repeats the octets of a part at each level, and holds
them only under the new `--include der`
([INSPECT-008](inspect.md#inspect-008-a-report-writes-each-part-once-and-its-octets-only-when-asked),
INSPECT-T007). A file refused only because its report was over a report limit
([LIMIT-007](limit.md#limit-007-a-result-is-kept-only-within-the-report-limits))
is reported where the shorter one fits. `verify` does not change.

`inspect::{pe, cms, cab, navx}` returned a `ParseReport` and return an
`Inspection`: `inspection.report_with_der()` is the nearest to the old report,
and `inspection.signature()` the parsed signature itself.

| Was, in the JSON and `ParsedCmsReport` | Is |
| --- | --- |
| `version_der` | `version`, a number, and `version_der` when asked for |
| no `content_der` for a detached CMS | `detached` |
| `signer_infos_der` | `inspection.signers[].der` |
| `revocation_choices_der`, strings | `revocation_choices`, each `tag`, `sha256` and `der` |
| `digest_algorithms[].der`, also of an `imprint_algorithm` | removed: `oid` and `parameters_der` |
| `certificate_choices[].certificate` of a choice met before | in the choice above with its `sha256`, which every choice now has |
| `certificate.der_hex` | `certificate_choices[].der` |
| a countersignature's `value_der` | its `countersigner.der` |
| `tst_info.der` | removed: the value of the token's `content_der` |
| `tst_info.serial_number_der` | `serial_number`, the octets of the INTEGER |
| `tst_info.optional_fields_der`, strings | `optional_fields`, each `tag` and `der` |

`version_der`, `content_der`, `parameters_der`, `value_der`, every `der`, an extension's
`value_der_hex` and the `raw_value_hex` of a name attribute with a `value` are
there only when asked for. In Rust, `version_der`, `der`, `value_der`,
`CertificateReport::der_hex`, `ExtensionReport::value_der_hex` and
`NameAttribute::raw_value_hex` are `Option<String>`; `inspect::certificate`
still fills the last three.

#### A verification counts its reports alone

A verification keeps one total of its work, the 64 reports of a file
(`details.resource` `signatures_and_timestamps`,
[LIMIT-003](limit.md#limit-003-a-verification-examines-at-most-64-signatures-and-timestamps),
LIMIT-T027). `resource_limit_exceeded` no longer names `cms_objects`,
`cms_bytes`, `certificates`, `report_certificates`, `decoded_bytes`,
`hash_bytes`, `containers`, `path_searches`, `path_work`,
`name_constraint_comparisons`, `policy_steps` or `crypto_operations`, and a file
refused for one of them alone now verifies if its signatures do. Each structure
and each path search keeps its own limits.

- `crl_signature_checks`, the 1,024 checks of CRL signatures in one path search
  ([LIMIT-012](limit.md#limit-012-one-path-search-checks-at-most-1024-crl-signatures)),
  is named where `crypto_operations` refused first. With a CRL source it
  replaces a revocation found before it.
- With a CRL source, a verification that ran out of a removed counter while it
  used other keys' CRLs kept the revocation it had found (CRL-029). It now goes
  on, so another path may verify, as it does without a source.
- A bundle whose packages declare more than 256 MiB with it is `invalid_appx`
  at `appx`, where it was `resource_limit_exceeded` (`decoded_bytes`).
- No counter bounds the length of input: `verify` parses input over 128 MiB
  that names a format, which may refuse it by a limit of its own (LIMIT-005). A caller that reads untrusted input bounds it first, as the command
  does (LIMIT-005).

#### A verification returns a `Verification` or a `Rejection`, and the command prints an answer

This changes the library's result types, the CLI's JSON result and its
`schema_version`, which is 2 for `verify` and for `parse`, where it was 1
(LIMIT-T043). [The verification result](#the-verification-result) and
[cli.md](cli.md#output-contract) describe the result as it is; this note says
what a caller of the library and a reader of the JSON change. No signature is
judged by another rule. A file the command refused only because its result
was over a report limit is accepted where its answer fits
([LIMIT-007](limit.md#limit-007-a-result-is-kept-only-within-the-report-limits)).

**The library.** Every verify function and every verify method of
`Verifier` returned `Result<VerificationBundle, VerificationError>` and returns
`Result<Verification, Rejection>`. The report types `VerificationBundle`,
`SignatureReport`, `SignatureOutcome`, `TrustReport`, `RevocationReport`,
`TimestampReport`, `CrlReport`, `DecidedWithoutNextUpdate` and
`RevokedAfterSigning` are removed; a result has no public field,
and neither result serializes.

| Was | Is |
| --- | --- |
| `Err(error)`: `error.code`, `stage`, `details`, `message` | `Err(rejection)`: `rejection.error().code` and the rest, or `rejection.into_error()` for the `VerificationError`. A function that returns `VerificationError` keeps its `?` on a verify call (`From<Rejection>`) |
| `error.signature_policy`, `error.signature_outcomes` | `rejection.policy().signatures`, `rejection.signatures()` |
| `bundle.format`, `file_sha256`, `rdp`, `appx`, `crl_retrieval` (fields) | `verification.format()`, `file_sha256()`, `rdp()`, `appx()`, `crl_retrieval()` |
| `bundle.signatures` (the verified) and `bundle.signature_outcomes` (all) | one list, `verification.signatures()`, of `Signature`: `result()` is `Ok(&VerifiedSignature)` or `Err(&VerificationError)`, beside `is_verified()`, `nested_depth()` and `parent()`. `verification.verified()` gives the verified ones in order, so `bundle.signatures[0]` is `verification.verified().next()` |
| `bundle.signature_policy`, `validation_time`, `require_critical_tsa_eku`, `allow_countersignature_content_type` | `verification.policy()`: `signatures`, `validation_time` and the two under their names |
| `signature.chain_trusted`, `signature.revocation_checked` | `policy().trust == PolicyTrust::Roots`, `policy().revocation == PolicyRevocation::Crl`, once for the result |
| `signature.subject`, `certificate_sha256`, `certificate` (a `CertificateReport`) | `verified.signer()`, an `x509::Certificate`: `subject()`, `sha256()`, `der()` and its other readers; `inspect::certificate(verified.signer())` builds the `CertificateReport` |
| `signature.embedded_certificates` | `verified.certificates()` |
| `signature.unverified_certificate_choices` | `verified.other_certificate_choices()` |
| `signature.image_digest`, `package_digest`, `script_digest`, `extended_digest`, `page_hashes` (each `expected` and `computed`) | `verified.digests()`: `image`, `package`, `script`, `extended`, `page_hashes`, each a `Digest` with one `value`, as the two were equal for a signature that verified |
| `signature.trust` (`validation_time`, `lifetime_signing`, `required_eku`, `chain`, `revocation`) | `verified.path()`, a `CertificatePath`: `validation_time()`, `time_from()`, `lifetime_signing()`, `required_eku()`, `certificates()` with `anchor()`, `revocation()` |
| `signature.path` (names) | `verified.path()`: `certificates()`, the objects |
| `signature.timestamp` (a number), `signature.timestamp_verification` | `verified.timestamp()`, a `Timestamp`: `signing_time()`, `kind()`, `fractional_seconds()`, `signer()`, `certificates()`, `other_certificate_choices()`, `path()` |
| `trust.revocation.decided_without_next_update`, `revoked_after_signing` | `Warning::DecidedWithoutNextUpdate`, `Warning::RevokedAfterSigning` among `verified.warnings()`, each with the `path` it is about |
| `bundle.crls` (reports with `role`) | `verification.crls()`, `x509::Crl` objects; `role` had one value and is gone |
| `bundle[i]`, `bundle.len()`, `bundle.iter()`, which gave the verified alone | `verification.verified()`, an iterator: `nth(i)`, `count()`. `verification.signatures()` holds the failed ones too |
| `bundle.include_certificates()`, `bundle.include_crls()` | `verification.answer(Include::none().certificates(true).crls(true))` |
| `serde_json::to_value(&bundle)` | `serde_json::to_value(verification.answer(Include::none()))` |
| `serde_json::to_value(&error)` of an `Err` | `to_value(rejection.error())` for the error object, `to_value(rejection.answer())` for what the command prints |
| `serde_json::from_value::<VerificationBundle>(..)` | `from_value::<domain::Answer>(..)`: an answer read back gives what it prints and no object |
| a bundle member's `verification` (a `VerificationBundle`) | `appx.bundle_packages[i].verification` is the member's `Answer`, and `verification.bundle_members()[i]` its `Verification` |

A result holds the DER and the decoding of each certificate it gives once for
each SignedData that carries it, and of a configured root once for the
verification, and builds no `CertificateReport`. `FileSuccess::new` takes an
`Answer`, which its field `answer` (once `verification`) holds, and
`FileFailure::rejected` (beside `FileFailure::new`) a `RejectedAnswer`.

**The JSON of an accepted file.** `file`, `file_hex`, `ok`, `format`,
`file_sha256`, `rdp`, `appx` and `crl_retrieval` are as they were.

| Was (`schema_version` 1) | Is (`schema_version` 2) |
| --- | --- |
| `validation_time`, `signature_policy`, `require_critical_tsa_eku`, `allow_countersignature_content_type` | `policy.validation_time`, `policy.signatures`, `policy.require_critical_tsa_eku`, `policy.allow_countersignature_content_type` |
| `signatures[].chain_trusted` | `policy.trust`: `roots`, or `none` with the file's warning `trust_not_checked` |
| `signatures[].revocation_checked`, `trust.revocation.status` and `method` of a signature and of its timestamp | `policy.revocation`: `crl` (a status of `good`), or `none` (`not_checked`) with the file's warning `revocation_not_checked` |
| `signature_outcomes` (all) and `signatures` (the verified) | `signatures`: every signature in file order, each with `verified`, `nested_depth`, `parent` (absent for a primary) and `warnings`, a failed one with `error`. Its length counts the failed ones too: read `verified` on each |
| `signatures[].subject`, `certificate_sha256` | `signatures[].signer`: `{subject, sha256}`, with `subject_length` in place of a subject over 1,024 octets of DER |
| `image_digest`, `package_digest`, `script_digest`, `extended_digest`, `page_hashes`, each `{algorithm, expected, computed}` | `digests.image`, `.package`, `.script`, `.extended`, `.page_hashes`, each `{algorithm, value}`; `digests` is absent where a signature has none, as an RDP file's |
| `trust.validation_time` | `time.at`, with `time.from` (`timestamp` or `validation_time`); `time` is absent when no path was judged |
| `timestamp` (a number), `timestamp_verification.signing_time` | `timestamp.signing_time` |
| `timestamp_verification.kind`, `fractional_seconds`, `path` | `timestamp.kind`, `timestamp.fractional_seconds`, `timestamp.path` |
| `timestamp_verification.certificate` (`sha256`, `subject.display`) | `timestamp.signer` (`sha256`, `subject`) |
| `trust.revocation.decided_without_next_update[]`, of a signature or of its timestamp | a warning of the signature: `{code: decided_without_next_update, path, certificate_sha256, crl_sha256}`, `path` being `signer` or `timestamp` |
| `trust.revocation.revoked_after_signing[]` | a warning of the signature: `{code: revoked_after_signing, path, certificate_sha256, crl_sha256, revocation_time, invalidity_time, reason}` |
| `rdp.unsigned_settings`, not empty | the same, and the file's warning `unsigned_settings` |
| `appx.code_integrity_catalog.signature_verified: false` | the same, and the file's warning `catalog_not_verified` |
| `crls[]` by SHA-256 and header, with `pem` under `--include crls` | `crls[]`: `{sha256, pem}`, written only under `--include crls` |
| `appx.bundle_packages[].verification` | the member's answer: `format`, `file_sha256`, `policy`, `signatures`, `warnings`, `appx` |
| `signatures[].digest_algorithm`, `nested_depth`, `path`; `certificates[]` under `--include certificates` | the same |

Not printed, and where each is:

| Was | Is |
| --- | --- |
| `signatures[].certificate` and `timestamp_verification.certificate` (a certificate report), `trust.chain` | the readers of `VerifiedSignature::signer`, `Timestamp::signer` and `CertificatePath::certificates`; `rssig parse` prints the report of each certificate of a file it reads, and `--include certificates` the octets |
| `signatures[].embedded_certificates` | `VerifiedSignature::certificates`; `--include certificates` |
| `unverified_certificate_choices` | `VerifiedSignature::other_certificate_choices`, `Timestamp::other_certificate_choices`; `rssig parse` prints them in `certificate_choices`, for a file it reads |
| `trust.required_eku`, `trust.lifetime_signing` | `CertificatePath::required_eku`, `lifetime_signing`; `time.from` is `validation_time` for a signer with the lifetime-signing EKU |
| `timestamp_verification.trust.validation_time` | `Timestamp::path`: `CertificatePath::validation_time` |
| a `crls[]` entry's `issuer`, `this_update`, `next_update`, `signature_algorithm`, `extensions` | the readers of `Verification::crls`; `--include crls` prints the octets |
| a `crls[]` entry's `role` | nowhere: it had one value, `supplied` |

**The JSON of a rejected file.** `file`, `file_hex`, `ok` and `error` are as
they were, and `error` keeps every member but two.

| Was | Is |
| --- | --- |
| `error.signature_policy` | `policy.signatures`, in `policy` beside `error`, which every result of a verification has |
| `error.signature_outcomes`, present when the error is a signature's | `signatures`, beside `error`, present in the same results |
| an outcome that verified: `verified`, `nested_depth`, `parent` | the same three members and no other |
| an outcome that failed: those and `error` | the same, and `warnings`, which is empty |
| nothing | `warnings`: `trust_not_checked` and `revocation_not_checked` where the policy left them unchecked |

A result with no verification behind it (an unreadable file, or one whose
result a host limit replaced) has `error` alone, as it had. `--include` adds
nothing to a rejected file's result.

A reader of the JSON that tested `chain_trusted` and `revocation_checked` on a
signature tests `policy.trust` and `policy.revocation` on the result; one that
counted `signatures` counts the entries whose `verified` is `true`; one that
compared `expected` with `computed` reads `value`; and one that took a
certificate's fields from the result asks for `--include certificates` and
decodes the PEM of the `sha256` it wants, or runs `rssig parse` on a file it reads.

#### An error names a certificate by its subject and SHA-256

This changes the CLI's JSON result, the library's `VerificationError` and one
limit's effect (PATH-042, PATH-026, LIMIT-T053). `details.certificate` and each
element of `details.certificates_without_crl`, `certificates_with_expired_crl` and
`certificates_with_replaceable_crl` was a whole certificate report:

```json
{"sha256": "6e2deff2...", "der_hex": "308202...", "subject": {"display": "CN=SEC-09 intermediate", "rdns": []}, "not_after": 1900000000}
```

(fifteen members, cut here) and is now the certificate's name:

```json
{"sha256": "6e2deff2...", "subject": "CN=SEC-09 intermediate"}
```

`subject` is the text that was `subject.display`. A subject over 1,024 octets of DER
is left out, and `subject_length` gives those octets. In the library this is
`domain::NamedCertificate`. To read any other field, take the certificate from the
error, whose bytes it holds, not from its JSON:

```rust
# #[cfg(feature = "verify")]
fn not_after(error: &rssig_engine::domain::VerificationError) -> Option<i64> {
    Some(error.certificate()?.not_after())
}
```

Each of those four members has an accessor of its name, which gives nothing for an
error read back from JSON.
A user of the CLI finds the certificate in the file by its SHA-256.

Also changed in `details`:

- `appx_publisher_mismatch` names the signer in `certificate`;
  `certificate_subject`, a parsed name, is gone.
- `present_ekus` lists the first 16 purposes, and `present_ekus_omitted` (new)
  counts the others; a purpose over 64 octets is `{length, sha256}`, where it was
  `{oid, hex}`. The message lists the same purposes and ends `and N more`.
- `certificate_expired` for the fraction of a timestamp's second has
  `not_after`, the certificate's.

`VerificationError::detail` and `CrlSourceError::detail` take a
`NamedCertificate`, and no longer a `CertificateReport` or a `DistinguishedName`,
whose conversions to `serde_json::Value` are gone: a source that recorded one
records its `sha256` and `subject.display`, or converts it with
`serde_json::to_value`.

From the CLI, a file that verifies under `--signatures any` beside a failed
signature, and was refused as `resource_limit_exceeded` with `resource`
`report_bytes` or `total_report_bytes` only because that failure's certificates
were reported whole, is now accepted (LIMIT-007). It then counts toward the 32 MiB
of a command's results, so a later file of the same command that fitted can be
refused for `total_report_bytes`. A failure that names its certificates within
64 KiB reports its own code, where it was `resource_limit_exceeded`
(`failure_report_bytes`) with that code in `original_code`. No other verdict changes.

#### A result names each path, and holds PEM when asked

A `SignatureReport` and a `TimestampReport` have `path`, the certificates of
their `trust.chain` as `NamedCertificate`s, signer first and the configured
root last: the type an error names a certificate by
([above](#an-error-names-a-certificate-by-its-subject-and-sha-256)), with
`sha256` and `subject`, the text of the report's `subject.display`, or
`subject_length` for a subject over 1,024 octets of DER. It is empty, and left out of the JSON, where `trust` is `None`. The
subject is an `Arc<str>` that the paths sharing the certificate's report
share: for a certificate a SignedData carries, the paths that take it from
that SignedData, a timestamp's among them, and for a configured root those
of the whole verification (LIMIT-T039).

`VerificationBundle::include_certificates` fills `certificates`, a list of
`IncludedCertificate` (`sha256` and `pem`), and
`VerificationBundle::include_crls` gives each entry of `crls` that has none
its `pem`; the
command line calls them for `--include certificates` and `--include crls`,
and [cli.md](cli.md#what---include-adds) says which
certificates are listed and in what order. Neither runs unless called, and a
result that was not asked has no `certificates` and no `pem`, in memory or in
its JSON. A PEM is text made from the DER the verification held; nothing
decodes one.

So that it can be asked, a result a verification returned holds that DER,
shared and not copied: each entry of `crls` the octets of its CRL, which are
the trust store's own, and each timestamp those of the certificates its
RFC 3161 token carried, which before CLI-T021 were dropped once the token
was verified. A result that is kept therefore keeps, asked or not, the
octets of those certificates, once for each token that carries them, and the
CRLs of the store it was verified with after the store is dropped, those a
`CrlSource` retrieved for it among them.
A caller that keeps many results and not these keeps them as JSON, or read
back from it.

`include_certificates` lists, after the certificates of `signatures`, those
that the error of each entry of `signature_outcomes` names, from the DER the
error holds.

A result read back from JSON holds its reports and nothing else: no CRL's
octets, so `include_crls` adds nothing to it, and no certificate that only a
timestamp token carried or only an error names, so `include_certificates` adds the certificates its
reports give in `der_hex`. An entry that `certificates` already has stays, so
a result written with its certificates keeps them all when it is read back
and asked again; the report of a certificate already listed is not read.
The call fails with `ErrorCode::InternalError`, leaving `certificates` as it
was, when a `der_hex` it reads is not hexadecimal or is not the octets its
report's `sha256` names. Call both on the result a verification returned:
a bundle member's `verification` is a result of its own, and one asked as
well as its bundle holds its certificates as PEM a second time.

The report types are `#[non_exhaustive]`, so the new members change no
caller's code, and nothing is removed or renamed: `trust.chain` stays beside
`path` (CLI-T021). The note
[above](#a-verification-returns-a-verification-or-a-rejection-and-the-command-prints-an-answer)
replaces these types and the two methods.

#### A CRL signer's path at the depth limit is not hidden by another failure

One kind of file that verified now fails
`ErrorCode::CertificateChainInvalid` with `details.failure` `path_depth_limit`:
a CRL that may list a certificate is signed by another key of its issuer, no
path certifies a certificate of that key that was tried, and one path from it
was not followed for its depth. Another path's
failure, such as a revoked or expired certificate, hid the limit (LIMIT-011).
No API changes.

#### An embedded certificate on no path is not blamed

A file for which no path is accepted, and that embeds a certificate the path
builder cannot read, failed `ErrorCode::CertificateChainInvalid` with
that certificate's `details.failure` even where it is on no path. It now fails
with what is wrong with the signer's own paths, such as
`ErrorCode::UntrustedRoot` or `ErrorCode::InvalidKeyUsage` (PATH-044). One
kind of file that verified fails: a CRL that may list a certificate is signed
by another key of its issuer, and the search for that key's own path ends at
the depth limit. The unreadable certificate hid that limit; now it fails
`ErrorCode::CertificateChainInvalid` with `details.failure`
`path_depth_limit`, as the same file without that certificate did (LIMIT-011).
No API changes.

#### Signed attributes are accepted in the order received

A SignerInfo whose signed attributes are not in DER order verifies when its
signature is correct over them as written, in a file's own signature, an RDP
signature and a timestamp (CMS-008, CMS-T017). It failed
`ErrorCode::InvalidSignature` at `Stage::Cms`, or `ErrorCode::InvalidTimestamp`
at `Stage::Timestamp` in a timestamp. `Attributes::parse`, `SignerInfo::parse`
and `SignedData::inspect` return such a list, in the order received, where they
failed `ErrorKind::MalformedCms`, so a caller that relied on a sorted list
sorts it itself. The values of one signed attribute must still be in DER order.
No API changes.

#### A timestamp's SHA-1 digest without the opt-in is `WeakAlgorithm`

With `VerifyOptions::allow_sha1` false (no `--allow-sha1`), a timestamp whose
messageImprint, or whose token's or countersignature's signer digest, is SHA-1
fails `ErrorCode::WeakAlgorithm` at `Stage::Timestamp`, where it was
`ErrorCode::InvalidTimestamp` at that stage (ALG-001, ALG-T010), so a caller
that offers the opt-in for `WeakAlgorithm` now offers it here too. The error is
the file's, or, for a signature `SignaturePolicy::Any` set aside, the one in
that signature's `signature_outcomes` entry, also of a file that verifies. An
Authenticode signer that digests with SHA-1 over another content digest is
`ErrorCode::InvalidSignature` at `Stage::Cms` as before, since CMS-018 rejects
it with the opt-in too; its message no longer names the opt-in. No
verification result changes.

#### A nested signature that `Any` sets aside whole counts toward the 64 of a file

Under `SignaturePolicy::Any` a nested signature that does not parse, or that
holds several SignerInfos (CMS-017), takes one of the 64 reports of a
verification, as every other signature and timestamp examined does (LIMIT-003,
LIMIT-T052). A file that holds such a signature and a PKCS#9 countersignature,
and whose signatures and timestamps are more than 64 together, no longer
verifies where it could. It fails `ErrorCode::ResourceLimitExceeded` at
`Stage::Cms` with `details.resource` `signatures_and_timestamps`; but when its primary failed and
no nested signature had verified before the 65th, the error is the primary's own
failure, as for any refusal (POLICY-004), with that one as the last of its
`signature_outcomes`. No API changes.

#### A bundle's signatures expand to at most 4 MiB together

An MSIX/AppX bundle whose `AppxSignature.p7x` parts, its own and its
packages', expand to more than 4 MiB together fails `invalid_appx` at `appx`,
with `details.bundle_package` naming the package that takes them past it,
where it could verify (APPX-014, LIMIT-T050). One part's own limit stays 4
MiB. No API changes.

#### A signer's `invalid_eku` names the signer and the required usage

This changes the CLI's JSON result and the library's `VerificationError`: every
`ErrorCode::InvalidEku` at `Stage::Certificate` now has `details.certificate`,
which names the signer
([PATH-042](#an-error-names-a-certificate-by-its-subject-and-sha-256)), and `details.required_eku`, a dotted OID, as an
`InvalidEku` at `Stage::CertificateChain` does (PATH-007, PATH-T066). An
MSIX/AppX signer without an extKeyUsage gains both, where its `details` were
empty. An Authenticode signer whose extKeyUsage omits code signing, and an RDP
signer that lists none of RDP-003's three usages
or has no extKeyUsage, gain `required_eku` beside the
`certificate` they had; for that RDP signer it is code signing
(`1.3.6.1.5.5.7.3.3`), the first of the three RDP tries, though any of them
would do. A `chain_carries_eku` failure had both already. Both members are
additions; no verification result changes.

#### A partition CRL's scope is matched as RFC 5280 section 6.3.3 matches it

The listing of a partition now counts when the partition is named by a
directoryName, an issuer-relative name, a dNSName or another name form, by a
URI the certificate lists in a point with reasons or with a cRLIssuer naming
the CRL's issuer, or by the issuer's name or an issuerAltName entry. A
certificate it lists is `certificate_revoked` where it verified beside a full
CRL that does not list it. Matched through a point with neither reasons nor a
cRLIssuer or, when no point matches, by the issuer's name or an issuerAltName
entry, such a partition also decides alone: a certificate that was
`revocation_unknown`, or `invalid_crl` (`distribution_point_scope`) where it
lists no points, now verifies when the partition does not list it (CRL-009,
CRL-010, CRL-021, CRL-T126). For a certificate whose issuerAltName is
malformed or repeated, every named partition's listing counts and none decides
on that name. No API changes.

#### A certificate of more than 16 issuer-relative distribution points is refused for a partitioned CRL

A certificate on the path whose cRLDistributionPoints lists more than 16
points with a nameRelativeToCRLIssuer fails `invalid_crl` at `revocation`
when a CRL of its issuer that has an issuingDistributionPoint asks for the
name of one, as OpenSSL fails it (CRL-081, LIMIT-T018), where it verified if
one matched or a full CRL stood beside. `details.reason` is
`certificate_distribution_points`, which until now meant only that the points
could not be read; `details.relative_points` (how many there are) and
`details.limit` (16) are present in the new case alone. A CRL source is not
asked about such a certificate, unless only a CRL of another certified key of
the issuer asks for the name, where it can be asked first (CRL-080). No API
changes.

#### A CRL that names its distribution point relative to its issuer is used

A CRL whose issuingDistributionPoint has a nameRelativeToCRLIssuer is a usable
CRL (CRL-056, CRL-010, CRL-T132), as in OpenSSL and Bouncy Castle: the name is
expanded under the CRL's issuer and matched with the certificate's distribution
points. Before, such a CRL alone was, for a certificate that lists points,
`invalid_crl` at `revocation` with `details.reason`
`issuing_distribution_point`. Now, for a certificate it covers,
it is evidence of good status, revokes what it lists (`certificate_revoked`) and,
as the newest usable CRL, decides over an older one; for a certificate that
lists other points only, the error is `revocation_unknown`. A certificate that
such a CRL can decide is no longer released by a removeFromCRL listing in
another CRL at least as new (CRL-086), and is then `certificate_revoked`. On a
CA key rollover, such a CRL that names no key in an authorityKeyIdentifier can
be the one chosen, and the path is then `certificate_chain_invalid`
(`ambiguous_issuer_keys`, CRL-008).
`issuing_distribution_point` still names a CRL whose issuingDistributionPoint names no point (and, since CRL-T153, no role), and its message now says so,
or one whose issuingDistributionPoint cannot be read, a malformed relative name
included.
No API changes.

#### A distribution point name in a form x509-cert does not decode is matched

The names of a CRL's issuingDistributionPoint and of a certificate's
issuerAltName are read when they hold a form the decoder does not read, such as
an x400Address or a name with a UniversalString, and compared as OpenSSL compares
them (CRL-010, CRL-085, CRL-T130). Before, a CRL with such a name was read as
covering no certificate: alone it was `invalid_crl` at `revocation`
(`details.reason` `issuing_distribution_point`, or `distribution_point_scope`
for a certificate that lists no points), and beside a full CRL its listing was
ignored. Now it is evidence for a certificate its name matches: of good status
or, for one it lists, `certificate_revoked`; for a certificate that lists other
points only the error is `revocation_unknown`. Beside a full CRL such a CRL can
fail a certificate of more than 16 issuer-relative points, as any partition can.
For a certificate whose issuerAltName holds such a form, a CRL named by one of
its entries is now used, and as the newest usable CRL decides over an older
revocation; one named by none no longer revokes it, unless OpenSSL may find a
match that rssig does not (CRL-082). A malformed
issuingDistributionPoint is still not read. No API changes.

#### A CRL that names a certificate's issuer or point only as OpenSSL compares names revokes

OpenSSL reads a PrintableString that holds `_`, `@` or `&` as text, where rssig
compares its bytes, so `Acme_CA` of that type and of a UTF8String are one name
to OpenSSL and two to rssig; so are a name and the same one with an RDN without
attributes. A CRL whose issuer, or whose distribution point,
is the certificate's only so was ignored beside a CRL that clears the
certificate. Now what it lists counts (`certificate_revoked`); it is still no
evidence of good status, and a partition that such a name of a point with
reasons limits is none either (`revocation_unknown`). A certificate of more
than 16 issuer-relative points whose cRLIssuer is the CRL's issuer only so is
`invalid_crl` (`details.reason` `certificate_distribution_points`). A signer so
rejected is not tried by another path, but for an RDP signer's next extended key
usage. Such a file is verified a second time after it is accepted, with a
count of reports of its own and no CRL source, so a logger sees its messages twice.
No file or signature rejected before is accepted (CRL-082, CRL-T147).
No API changes.

#### A signature's certificate reports are shared

`SignatureReport.embedded_certificates` is an
`Arc<[Arc<CertificateReport>]>`, where it was a `Vec<CertificateReport>`, and
`SignatureReport.unverified_certificate_choices` an
`Arc<[UnverifiedCertificateChoice]>`, where it was a
`Vec<UnverifiedCertificateChoice>` (LIMIT-T037, LIMIT-T049). The signers of an RDP
signature share one certificate set, so every signer's report holds the same
list, where each held a copy. Reading is unchanged (`len`, `iter`, indexing),
each report behind an `Arc` that dereferences to it;
`for certificate in &report.embedded_certificates` becomes
`for certificate in report.embedded_certificates.iter()`, and code that took
the `Vec` calls `to_vec()`, or
`iter().map(|report| (**report).clone()).collect()` for a
`Vec<CertificateReport>`. A list cannot be changed in place (`push`,
`retain`, `sort`, `iter_mut`): change a `to_vec()` copy and assign it back
with `.into()`. The JSON result is the same, each signer listing
every certificate, and reads back as before, though the lists of a
deserialized result are not shared.
`TimestampReport.unverified_certificate_choices` stays a `Vec`: a token's
certificates are its own.

Reports of single certificates are shared too (LIMIT-T039):
`SignatureReport.certificate` and `TimestampReport.certificate` are an
`Arc<CertificateReport>`, where each was a `CertificateReport`;
`TrustReport.chain` is a `Vec<Arc<CertificateReport>>`, where it was a
`Vec<CertificateReport>`; and `SignatureReport.subject` is an `Arc<str>`,
where it was a `String`. The signers of an RDP signature that name one
certificate of its SignedData, and the timestamps and paths that do, hold one
report of it, and for a signature of any format it is the one
`embedded_certificates` lists (LIMIT-T049). The last report of a `trust.chain`,
the configured root's, is the trust store's and not the list's, even when the
SignedData carries that root: the two are equal, not one `Arc`. An RFC 3161 token that carries its
own copy of a certificate has its own report of it.
Reading fields is unchanged (`report.certificate.sha256`,
`trust.chain[0].der_hex`); code that took a report by value clones it
(`(*report.certificate).clone()`), code that took the subject calls
`to_string()`, and one compared with a `&str` is dereferenced
(`&*report.subject == "CN=…"`). To change a report in place, use
`Arc::make_mut`, which copies one that is shared; `Arc::get_mut` and
`Arc::try_unwrap` fail on one, and a result of any format shares some. A
signature's `certificate` is also in its `embedded_certificates`, in an
integrity-only result too, where it was not shared before LIMIT-T049; in a
trusted one it is also `trust.chain[0]`, as a timestamp's is, and paths that end
at one root share its report.

The JSON result repeats what the signers share: each of 64 signers lists
its certificates in full, so it can be hundreds of times the size of the
file. A program that serializes the result of an untrusted RDP file into
memory should bound what it writes, as the command line's
`--max-report-bytes` does.

#### A result lists its CRLs once, by SHA-256 and header

`RevocationReport.crls` is gone, and `VerificationBundle.crls` takes its
place: every CRL the trust store held when revocation was checked, once for
the result, in the store's order (in JSON, `results[].crls` where
`signatures[].trust.revocation.crls` and
`signatures[].timestamp_verification.trust.revocation.crls` were; left out
when revocation was not checked or the store held none). Every report of one
result listed the same CRLs, so nothing a report said is lost by reading the
one list.

`CrlReport` no longer has `der_hex` or `revoked_certificates`: a CRL is
named by its `sha256` in a result's `crls`, and by that,
its issuer and its dates in an error's `details.crl` (and
`unusable_crl.details.crl`)
([CRL-065](crl.md#crl-065-a-result-lists-no-crl-unless-asked-and-then-each-crl-its-trust-store-held-once-by-sha-256-and-pem), [CRL-098](crl.md#crl-098-an-error-names-a-crl-by-its-sha-256-issuer-and-dates),
CRL-T140). A consumer that read a CRL's bytes or entries from a result
matches the CRL it supplied by `sha256` and reads that, or asks an accepted
file's result for the bytes with `--include crls` (CLI-T021). The entries a result
rests on are named where it does: a `certificate_revoked` error has a new
`details.crl_entries` (CRL-099), the first 16 entries of `details.crl` that list the revoked
certificate (`RevokedCertificateReport`, which stays: `serial_number`,
`revocation_time`, `extensions`), where they were read from
`details.crl.revoked_certificates` among every other entry; and
`revoked_after_signing` names its listing's dates and reason as before. The
CRLs `--fetch-crls` retrieved are named by `sha256` here and in
`crl_retrieval.artifacts`, and their bytes are in the result of an accepted
file only when `--include crls` asks for them, as each entry's `pem`
(CLI-T021), and in no rejected file's (CRL-T142).

The result of an AppX bundle's member (`appx.bundle_packages[].verification`)
lists no CRLs: it was verified under the bundle's store, which the bundle's
own `crls` lists.

A file refused as `resource_limit_exceeded` with `resource` `report_bytes`
only because its reports listed a large CRL in full now verifies. A failure
that names a large CRL (`certificate_revoked`, `crl_expired`,
`crl_not_yet_valid`, `invalid_crl_signature`, `invalid_crl`,
`invalid_key_usage` at `revocation`, and a `revocation_unknown` whose
`unusable_crl` names it) reports its own code from the CLI once it fits, where it was
replaced by `resource_limit_exceeded` with `resource`
`failure_report_bytes` and that code in `original_code`: the CRL in full
took the failure past the 64 KiB a failure's report may hold (LIMIT-007),
from 32 KiB of DER at most and from about 13 KiB for a CRL full of entries.

#### An error holds a bounded part of the CRL it names

`details.crl_entries` lists at most 16 entries, and `details.crl` (and
`unusable_crl.details.crl`) is [a name](#an-error-names-a-crl-by-four-fields-and-gives-its-certificates-as-objects),
where it was a `CrlReport`
([CRL-098](crl.md#crl-098-an-error-names-a-crl-by-its-sha-256-issuer-and-dates), [CRL-099](crl.md#crl-099-a-revocation-error-lists-the-first-16-entries-that-list-the-certificate),
LIMIT-T045). Past a bound:

| Part | In full up to | Past it |
|---|---|---|
| `crl_entries` | the first 16 | `details.crl_entries_omitted`, how many more |
| `crl_entries[].extensions` | the first 3 | the entry's `extensions_omitted` |
| the id of one | 39 octets | `oid_length` and `oid_sha256`, no `oid` |
| a value in it | 32 octets | `value_length` and `value_sha256`, no `value_der_hex` |
| `crl.issuer` | 256 octets of DER | `crl.issuer_length` and `crl.issuer_sha256`, no `issuer` |

`RevokedCertificateReport.extensions` holds `FailureExtensionReport`s, whose
`value_der_hex` is an `Option`, and the struct has `extensions_omitted`. What was
cut is in the CRL of that `sha256`, which the caller supplied or its CRL source
returned.

From the CLI, a verified file refused as `resource_limit_exceeded` with
`resource` `report_bytes` only because the error of a signature set aside under
`--signatures any` held a CRL's long listing or large extensions now verifies,
and a failure that the bounds bring within 64 KiB reports its own code, where
it was `resource_limit_exceeded` (`failure_report_bytes`) with that code in
`original_code`. A failure may still be over 64 KiB, and reported so: it holds
the certificates it names (whole until LIMIT-T053,
[above](#an-error-names-a-certificate-by-its-subject-and-sha-256)), and under `any`, when a primary signature and
all its nested ones fail, n in all, the bounded part of a CRL up to n + 1 times.

#### The `signers` budget is gone

The verification budget no longer has a `signers` counter, so
`resource_limit_exceeded` never names it in `details.resource`. No result
ever did: every signer checked is charged a report, and their count (64)
refused before 128 signers could be counted
([LIMIT-003](limit.md#limit-003-a-verification-examines-at-most-64-signatures-and-timestamps),
LIMIT-T021). A consumer matching `signers` can drop it; `signatures_and_timestamps`
is the counter that bounds signers.

#### A name holding a BMPString or UTF8String that is no Unicode text is refused

A certificate whose issuer or subject, a CRL whose issuer, or a TSTInfo `tsa`
directoryName holds a BMPString of odd length or with a surrogate unit, or a
UTF8String that is not UTF-8, was read, and its name compared by its exact
bytes only. It is now refused as OpenSSL refuses it (PATH-040, PATH-T057):
`parse::SignedData::parse` fails with `parse::ErrorKind::MalformedCms` for
such a certificate in the set it parses,
and `parse::SignedData::inspect`, which reads every timestamp token too, for
one anywhere; `inspect::{pe, cms, cab, navx}` fail with
`ErrorCode::MalformedCms` at `Stage::Cms` for such a certificate anywhere, a
timestamp token's included; verification fails with
`ErrorCode::MalformedCms` at `Stage::Cms` for one in the signature's set and
`ErrorCode::InvalidTimestamp` at `Stage::Timestamp` for one held only by a
token or for such a `tsa` name; `TrustStore::add_roots`, `add_crl` and
`from_system_roots` return `TrustLoadErrorCode::InvalidEncoding` for such a
root or CRL (one such root fails a whole system enumeration); and a retrieved
CRL holding one does not load (`ErrorCode::InvalidCrl` among the retrieval
failures). Match the codes, never the messages.

#### An RDP file may have the pre-authentication settings and `SmartRawPrinters`

A file with `require pre-authentication`, `pre-authentication server address` or
`SmartRawPrinters` was `ErrorCode::InvalidRdp` at `Stage::Rdp`. The first two
now read as settings, and in a signed file must be named by its `signscope`, or
the error stays ([RDP-002](rdp-decisions.md#rdp-002-signscope-names-known-settings-once-each-and-a-nonempty-full-address)).
The third, of type `s`, is an unsigned setting whose name a result gives as `smartrawprinters`
([RDP-004](rdp-decisions.md#rdp-004-each-line-is-one-setting-in-canonical-form-and-no-setting-repeats)).

#### A signed `.wsf` may be a package, or have `<` and `&` in a script

A `.wsf` with a `<package>` root, or with text that is no XML in a `<script>`
while the file does not open with `<?XML?>`, was `ErrorCode::InvalidWsh` at `Stage::Wsh`.
Both now verify ([WSH-005](wsh-decisions.md#wsh-005-a-signed-wsf-is-a-job-or-a-package-whose-last-job-ends-in-the-signature)).
One without that opening whose script holds `</script>` before its own end tag, as in CDATA, a comment
or a script inside it, may now be refused: the script ends there.

#### An RDP `signature` value may have spaces in one of two layouts

A value with two spaces after each run of 64 base64 characters, or with one
between runs, was `ErrorCode::InvalidRdp` at `Stage::Rdp`. It now reads as the
value without them ([RDP-011](rdp-decisions.md#rdp-011-the-signature-value-may-have-the-spaces-of-one-of-two-layouts)),
so the file verifies or has the error of a later check, such as
`ErrorCode::InvalidSignature` for a changed setting. A file whose `signscope`
has a name rssig does not know is `ErrorCode::UnsupportedRdpScope` wherever
spaces stand in the value; with one at its end it was `ErrorCode::InvalidRdp`.
`Rdp::decoded_text` keeps the spaces.

#### A misplaced, repeated or contradicting ESS or cmsAlgorithmProtect attribute is refused

A signature verified whose signer has a signingCertificate,
signingCertificateV2, receiptRequest or cmsAlgorithmProtect attribute among its
unsigned attributes, twice or with two values, or a cmsAlgorithmProtect that
names another digest or signature algorithm than the signer's. It is now
`ErrorCode::InvalidSignature` at `Stage::Cms`, or `ErrorCode::InvalidTimestamp`
at `Stage::Timestamp` when the signer is its timestamp's
([CMS-023](cms.md#cms-023-an-ess-or-cmsalgorithmprotect-attribute-is-signed-occurs-once-and-names-the-signers-algorithms)).
A signature that failed for another check keeps that error. With a CRL source,
such a file is refused before the source is asked, where it could have
the error of a CRL that is missing or cannot be used, such as
`ErrorCode::RevocationUnknown`, or `ErrorCode::CertificateRevoked` where another
path only lacked a CRL. Sign such a file again, unless its certificate is revoked.

With `--signatures any`, the command line reports such a signature as a failure
in place of its whole report. A file it refused only for `report_bytes` or
`total_report_bytes` can then pass through another signature. Under either
policy, a later file of the command, refused before only for
`total_report_bytes`, can pass in the room this leaves. A file that newly passes
takes room itself, so a later one that passed can be refused for it.

A CRL source that keeps state from one file to the next, as a reused
`HttpCrlSource` stays closed after a DNS timeout, is not asked for such a file. A later file, refused
before only because that request closed the source
(`ErrorCode::CrlFetchAborted`, or another CRL error with
`details.retrieval_aborted`), can now pass.

#### An RFC 3161 token must name its signer in a signing certificate attribute

A signature verified whose RFC 3161 token's signer has neither a signed
signingCertificate nor a signed signingCertificateV2, or one that is malformed or
whose first ID names another certificate. It is now
`ErrorCode::InvalidTimestamp` at `Stage::Timestamp`, or
`ErrorCode::UnsupportedAlgorithm` where that ID names a digest algorithm rssig
does not have
([TSA-011](tsa.md#tsa-011-an-rfc-3161-tokens-signer-signs-a-signing-certificate-that-names-it-first)).
What the section above says of a refused signature holds for it too: the errors
it replaces, and the room and the open CRL source it leaves. Timestamp such a
file again, with an authority that follows RFC 3161.

#### A second signingTime value is refused in every signer

A signature whose signer holds two values in its signed signingTime attribute
verified and is now `ErrorCode::InvalidSignature` at `Stage::Cms` (CMS-022), and
`ErrorCode::InvalidTimestamp` at `Stage::Timestamp` when the signer is an RFC
3161 token's (CMS-009). A signature refused before for a check that comes later,
such as `AppxPublisherMismatch`, now has this error instead. Under
`SignaturePolicy::Any` an Authenticode signature is set aside before the
timestamp and path work that would follow, so a file that was
`ErrorCode::ResourceLimitExceeded` only for that work now verifies when another
signature passes. RFC 5652 section 11.3 allows one value; sign such a file again.

#### A countersignature's signingTime follows RFC 5652

A PKCS#9 countersignature whose signingTime is a GeneralizedTime of a time
before 2050, or has a fraction, verified, was
`ErrorCode::TimestampInFuture` when it was after the validation time, or
failed a later check, such as its certificate path's, with that check's code.
It is now `ErrorCode::InvalidTimestamp` at `Stage::Timestamp`, with no
`details.reason`
([TSA-005](tsa.md#tsa-005-tstinfo-must-follow-the-rfc-3161-profile-exactly);
TSA-T012). So `TimestampReport.fractional_seconds` is `None` for every
`TimestampKind::Pkcs9Countersignature`. An RFC 3161 token's time, and what
`parse` and `ParsedTime` read, do not change.

#### A configured root whose extension does not decode fails the path

A path that ends at a configured root fails when that root, or another root of
the store with its subject and key, carries a basicConstraints, keyUsage,
extKeyUsage, subjectAltName, nameConstraints, cRLDistributionPoints,
subjectKeyIdentifier or authorityKeyIdentifier that does not decode, even when
the store holds a clean copy of the root too
([PATH-013](path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path);
PATH-T016). Before, only the first three failed, and only in the first copy
loaded (a keyUsage in any copy when revocation is checked), and a
nameConstraints only when the path builder could not read it and no other root
served. The failure is `ErrorCode::CertificateChainInvalid` at
`Stage::CertificateChain`, its `details` `reason` `malformed_extension`,
`extension` the OID, `certificate_sha256` the root, `certificate` the signer
and `required_eku`, with `lifetime_signing` and `signing_time` for a lifetime
signer. A path that fails for another reason first keeps that error, without
that `reason`, such as these: a nameConstraints the path builder cannot read is
the builder's `details` `failure`, such as `bad_der`, when no other root serves;
an extKeyUsage that does not decode, for a signer without an extKeyUsage, is
`ErrorCode::InvalidEku` with `reason` `chain_carries_eku` (PATH-007); and, with
revocation checked, a CRL from a root whose keyUsage does not decode is
`ErrorCode::InvalidKeyUsage` at `Stage::Revocation` (CRL-053). For the first
three the failure had no details, and on a timestamp's chain it
was `ErrorCode::InvalidTimestamp` at `Stage::Timestamp`. Under
`SignaturePolicy::Any` a signature whose timestamp's path passed before and now
fails is set aside before its own path work, so a file that only that work took past the
verification budget (`ErrorCode::ResourceLimitExceeded`) can now verify by
another signature. Remove the damaged
root from the store, or replace it with one that decodes. Which roots load
does not change, nor does integrity-only verification.

#### A CRL signed by another certified key of the certificate's issuer is used

A CRL that the certificate's issuer on the path did not sign, but another
certificate of the issuer's name did, was set aside or forged. It is now used
when it names that certificate in its authorityKeyIdentifier and the
certificate may sign CRLs, chains to the same configured root and is not
revoked, or stands above the issuer on the path
([CRL-007](crl.md#crl-007-a-crl-may-be-signed-by-any-certified-key-of-the-certificates-issuer);
CRL-T092). So a file whose status only such a CRL gives verifies, where it was
`ErrorCode::RevocationUnknown` (or, forged, `InvalidCrlSignature`, or what
another unusable CRL gave), and one that such a CRL lists fails with `ErrorCode::CertificateRevoked`, where it could verify beside
a CRL of the issuer's own key that is no newer; so does one that the issuer's
own CRL lists only for reason `removeFromCRL`, beside any such usable CRL
(CRL-086). Two failures are new, both under existing
codes: `ErrorCode::InvalidCrl` with `details.reason` `crl_signer_revoked`
(CRL-068), and `ErrorCode::ResourceLimitExceeded` with `details.resource`
`crl_signers` when one path search would make a ninth try of such a
certificate (LIMIT-011); no CRL source is asked after it, but under `--signatures any`
about a primary signature that failed before it for want of a CRL. A CRL source is asked about a certificate that
only such a CRL clears as about one without a CRL (CRL-033), and first about
those reported without a CRL of their issuer's own key; the CRL counts
once the source's turn came for the certificate or the source stopped, beside
what it returned. One whose own path search reaches a limit, or finds no
path after rejecting one for its policy tree (`details.reason`
`policy_tree_limit`, PATH-029), fails the signature with
`ErrorCode::CertificateChainInvalid`. No type changes; the test-only `RevocationCrosscheckCounts`
gains `another_key`.

#### A certificate extension with a field repeated or out of order fails the path

A signer, timestamp signer, RDP signer or intermediate whose
cRLDistributionPoints or authorityKeyIdentifier holds a tagged field twice, or
after a higher numbered one, could verify, with or without revocation, read
without that field: a CRL for a distribution point it dropped was not asked.
It now fails with `ErrorCode::CertificateChainInvalid` at
`Stage::CertificateChain`, its `details` `reason` `malformed_extension`,
`extension` `2.5.29.31` or `2.5.29.35` and `certificate_sha256` the
certificate, as any such extension that does not decode
([PATH-013](path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path);
PATH-T071). So does a signer whose nameConstraints repeats its permittedSubtrees, or a
subtree's minimum, with the `extension` `2.5.29.30`. A signature whose first path runs through such
an intermediate can now verify by a later path that is valid on its own, where
that first path failed as `ambiguous_issuer_keys`, at a root whose extension
does not decode or at a work limit. `crl_distribution_points` returns
`ErrorCode::InvalidCertificate` for such a cRLDistributionPoints.
Integrity-only verification builds no path and does not change.

#### An extension with a name that is no Unicode text does not decode

A directoryName, or a name relative to a CRL issuer, holding a BMPString of odd
length or with a surrogate unit, or a UTF8String that is not UTF-8, was compared by its bytes in an extension. The
extension now does not decode (PATH-T069):

- In the subjectAltName, nameConstraints, authorityKeyIdentifier or
  cRLDistributionPoints of a signer, timestamp signer, RDP signer, intermediate
  or configured root, the path fails as
  [above](#a-certificate-extension-with-a-field-repeated-or-out-of-order-fails-the-path)
  ([PATH-013](path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path)).
  A CRL whose separate signer has such a certificate is not used, so a file only
  that CRL revoked can verify by the issuer's own. A timestamp whose `tsa` name
  has to be looked for in such a subjectAltName is `ErrorCode::InvalidTimestamp`,
  under integrity-only verification too.
- In a CRL's issuingDistributionPoint, the CRL clears no certificate, alone
  `ErrorCode::InvalidCrl`, and what it lists does not count, so a certificate
  only it revoked can verify by another CRL (CRL-013), unless it is the issuer's
  own and that one another key's (CRL-079).
- In a certificate's issuerAltName, no CRL covers the certificate by an entry of
  it, and the listing of any CRL with a named issuingDistributionPoint counts, unless
  its role flags exclude the certificate (CRL-010).
- A CRL so left unused neither counts nor blocks, whoever signed it, but for the
  exception above and a listing that keeps an earlier one from being judged by
  the signing time (TIME-015). That holds also where it gave the status of a CRL
  signer or an intermediate, and a source can be asked where it was not. A file
  refused before as `certificate_revoked`, `ambiguous_issuer_keys`,
  `invalid_crl` (for more than 16 issuer-relative points) or for a damaged
  root's `malformed_extension` can so verify by the other CRLs or another path,
  and a revocation in a readable CRL is lost where only an unused CRL cleared
  that CRL's signer.
- Under `--signatures any`, a signature that fails for such a certificate no
  longer reaches a work limit that failed the file, which can verify by another
  signature.
- A signature or file so refused takes less room of the command line's
  `report_bytes` and `total_report_bytes`, and asks no CRL source, so that a
  file refused only for that room, or a later one refused only because its
  request closed a source the caller reuses, can pass.

`crl_distribution_points` returns `ErrorCode::InvalidCertificate` for such a
cRLDistributionPoints.

#### A DNS timeout of one file closes the CRL source of no other

With `--fetch-crls`, a DNS lookup that hung for its whole wait, or the fourth one
cut short, left each later file of the command that needed a CRL
`ErrorCode::CrlFetchAborted`. The command
line now makes an `HttpCrlSource` for each file, so a later file is asked for and
can pass; where DNS keeps hanging, each file waits its own five seconds. A source
your code reuses, or gives to `run_with_crl_source`, is as before (CRL-091).

#### An email name must be within an rfc822Name constraint

A signer, timestamp signer, RDP signer or intermediate with an emailAddress in
its subject, or a SmtpUTF8Mailbox in its subjectAltName, could verify under a
root or intermediate whose rfc822Name name constraint it broke, and one with an
rfc822Name failed under any such constraint, one that permits the address
included. Each is now compared with the constraint: inside it, it can verify,
and outside it, or when either does not read, it fails with
`ErrorCode::CertificateChainInvalid` at `Stage::CertificateChain`, its
`details` `failure` `name_constraint_violation`
([PATH-022](path.md#path-022-dns-ip-email-uri-and-directory-name-constraints-are-processed);
PATH-T073, PATH-T074). The path of a CRL's own signer (CRL-007) follows the same
rule, so a CRL whose signer's email name is inside the constraint is now used. A signature whose first path fails so can now verify by a later
path that is valid on its own, where that first path failed as
`ambiguous_issuer_keys`, at a root whose extension does not decode or at a work
limit. The `CrlSource` is not asked about a certificate only on that path, so an abort,
a CRL that revokes another certificate, a body that does not load or a full
store that only such a request would have caused no longer rejects the file.
A path whose rfc822Name is inside the constraint is now chosen where it was
passed over, so what then rejects the file, such as `ambiguous_issuer_keys`, a
work limit or a CRL its request brings, does so though a later path is valid.
Integrity-only verification builds no path and does not change.

#### A self-issued issuer is exempt, and a directory name is compared with its constraint

An intermediate whose subject is its own issuer, a CA's new key certified by its
old one, counted against the pathLenConstraint above it and had to be within the
name constraints above it, and any directoryName name constraint failed every
certificate under it. Such an intermediate is now exempt from both
([PATH-004](path.md#path-004-path-length-constraints-are-enforced),
[PATH-005](path.md#path-005-dns-name-constraints-apply-at-intermediates-and-anchors)),
and each subject and directoryName is compared with a directoryName constraint
([PATH-022](path.md#path-022-dns-ip-email-uri-and-directory-name-constraints-are-processed);
PATH-T036): inside it, a signer, timestamp signer, RDP signer or CRL signer
(CRL-007) can verify, and outside it, it fails as before with
`ErrorCode::CertificateChainInvalid`, its `details` `failure`
`name_constraint_violation`.

A search tries more paths through self-issued intermediates than it did, so a
file with many of one name that passed can reach a limit
(`signature_check_limit`), and a path so accepted is chosen where it was passed
over, so what then rejects the file, such as `ambiguous_issuer_keys` where the
two keys' CRLs do not name their key, does so though a later path is valid.

#### A URI is compared with a URI constraint

A signer, timestamp signer, RDP signer, CRL signer (CRL-007) or intermediate with a
URI in its subjectAltName failed under any URI name constraint. Its host is now
compared with the constraint
([PATH-022](path.md#path-022-dns-ip-email-uri-and-directory-name-constraints-are-processed);
PATH-T082): inside it, the certificate can verify, and outside it, or when either does not
read, it fails as before with `ErrorCode::CertificateChainInvalid`, its `details`
`failure` `name_constraint_violation`. A path so accepted is chosen where it was
passed over, so what then rejects the file, such as `ambiguous_issuer_keys`, a work
limit or a CRL its request brings, does so though a later path is valid.

#### A package entry of too many DEFLATE blocks for its size is refused

`parse::Appx::parse`, each of its methods that reads a part, and `read` and `check_compressed_blocks`
of `parse::AppxPart` refuse a deflated entry of more than 16 DEFLATE blocks and one for each 1,024
octets it expands to ([APPX-018](appx-decisions.md#appx-018-an-entry-of-too-many-deflate-blocks-for-its-size-is-refused), LIMIT-T088), with
`ErrorKind::InvalidAppx` and the message
`ZIP entry has too many DEFLATE blocks for its size: <name>`. Verification reports `invalid_appx` at
`appx`, or at `block_map` for a payload part but the manifest. No type changes. Before, a bundle of 1 MiB could take
10 s. `check_compressed_blocks` now expands the whole entry first, so it holds that much memory while it does,
and refuses each stream that `read` refuses for its DEFLATE, with the message of `read`: before, one of another
length than declared had a message about the block sizes, and a match that reaches before the first octet passed.

#### XML for which the parser would reserve over 288 MiB is refused

The functions of the next note refuse a document of more than 4,194,304 `<` and `=`
together, wherever they stand, with the same error kinds and codes and the message
`XML has too many < and = characters to read`
([APPX-017](appx-decisions.md#appx-017-xml-for-which-the-parser-would-reserve-over-288-mib-is-refused),
[WSH-012](wsh-decisions.md#wsh-012-a-wsf-for-which-the-parser-would-reserve-over-288-mib-is-refused), LIMIT-T070).
No type changes. Before, such a document could abort a process whose memory is limited, and a `.wsf`
whose signature does not parse was `malformed_cms` where it did not. A `.wsf` without a signature
block is `unsigned` as before, since it is not read as XML. A document under 4 MiB reads as before.

#### XML whose namespaces and attributes cost too much to read is refused

`parse::Wsh::parse` of a `.wsf`, `parse::BlockMap::parse`, and `identity`,
`bundle_identity`, `bundle_packages`, `content_types` and `resource_package` of
`parse::Appx` refuse a document whose namespaces and attributes would take the XML
parser more than 1,048,576 comparisons and 16 for each octet
([APPX-015](appx-decisions.md#appx-015-xml-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused),
[WSH-010](wsh-decisions.md#wsh-010-a-wsf-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused), LIMIT-T058).
The error is of the kind any other bad XML gives there, `ErrorKind::InvalidWsh` or
`ErrorKind::InvalidAppx`, and verification reports `invalid_wsh` at `wsh`, or
`invalid_appx` at `appx`, or at `block_map` for the block map, under `--signatures any` and with
`--integrity-only` too. No type changes. Before, a package of 7 KB could take 36 s.

One element may still have about 870 attributes in a manifest that declares the Windows 10
namespace, about 1,550 in a `.wsf` and about 900 of the prefix `xml` there, and the 44
namespaces Microsoft lists for a manifest may all be in scope.

The engine now asks for `roxmltree` 0.21.2 exactly, since the comparisons are counted for
that version. Cargo cannot use another 0.21 beside it, so a program that needs a later one
cannot depend on the engine until BUILD-T066 moves it.

#### A certificate with a name over 1 MiB or over 16,384 fields is refused

A certificate whose issuer or subject takes more than 1,048,576 octets, or
whose tbsCertificate has more than 16,384 elements, was read wherever a path did
not go through it. It is now refused before it is decoded
([PATH-041](path.md#path-041-a-certificate-with-a-name-over-1-mib-or-over-16384-fields-is-refused-as-a-limit),
LIMIT-T056): verification and `inspect::{pe, cms, cab, navx}` fail with
`ErrorCode::ResourceLimitExceeded` at `Stage::Cms` for one in a signature's set
or in a timestamp token's, with `details.resource` `certificate_name_bytes` or
`certificate_fields` beside `limit`, `used` and `requested`, and under
`SignaturePolicy::Any` the file fails with it. `parse::SignedData::parse` fails
with `parse::ErrorKind::MalformedCms`, as for any certificate that does not
decode, and `x509::Certificate::from_der` with its one `x509::DecodeError`. `TrustStore::add_roots` and `from_system_roots` refused such a root
already, with `TrustLoadErrorCode::UnsupportedAnchor`; the code is now
`TrustLoadErrorCode::LimitExceeded` (CLI-T002). CRLs, and names in extensions, are read as before.

#### A distribution point with neither a name nor a CRL issuer fails the path

A signer, timestamp signer, RDP signer or intermediate whose
cRLDistributionPoints holds a DistributionPoint with no distributionPoint and
no cRLIssuer, or a cRLIssuer that holds no name, verified, with or without
revocation. It now fails with `ErrorCode::CertificateChainInvalid` at
`Stage::CertificateChain`, its `details` `reason` `malformed_extension`,
`extension` `2.5.29.31` and `certificate_sha256` the certificate, as for a
cRLDistributionPoints that does not decode (PATH-038, PATH-T060); RFC 5280
section 4.2.1.13 forbids such a point, and OpenSSL marks the certificate
invalid. The message says `certificate extension 2.5.29.31 has a distribution
point with neither a distributionPoint nor a cRLIssuer name`; match the code
and `details.reason`, never the message. A configured root is not judged by
this rule (PATH-011), though OpenSSL rejects such a root too, and
integrity-only verification builds no path, so neither changes. A certificate with such a point that also fails for another
reason now reports this where PATH-013's order puts it first: a signer before
its usage and key usage, a timestamp signer's EKU, its lifetime, an unknown
critical extension (PATH-006) and any path (so before expiry, revocation and,
when roots are configured, `UntrustedRoot`); an intermediate, judged only on
a path the path builder completed, before every check rssig itself makes of
that path, revocation included (a revoked intermediate with such a point is
reported for the point, not `CertificateRevoked`).

#### `Pe::signatures()` is `Pe::signature()`, returning the one signature

A PE certificate table holds one entry
([PE-008](pe-decisions.md#pe-008-a-certificate-table-holds-one-entry)), so
`parse::Pe::signatures()`, which returned
`Result<Vec<&[u8]>, parse::Error>` with one element, is replaced by
`parse::Pe::signature()`, returning `Result<&[u8], parse::Error>`: the CMS
object of that entry, as `Cab::signature()`, `Navx::signature()` and the
other formats' `signature()` return theirs. It still fails as before (the same
`parse::ErrorKind`, `duplicate_certificate_entry()` index and message), since
the certificate table is still framed when it is called, not by `Pe::parse`.
Replace `pe.signatures()?[0]` or a loop over `pe.signatures()?` with
`pe.signature()?` (PE-T006). No verdict, error code or JSON field changes.

#### A certificatePolicies that names a policy twice fails the path

A signer, timestamp signer, RDP signer or intermediate whose
certificatePolicies names one policy twice, anyPolicy included, verified, the
repeat read as one policy. It now fails with
`ErrorCode::CertificateChainInvalid` at `Stage::CertificateChain`, its
`details` `reason` `malformed_extension`, `extension` `2.5.29.32` and
`certificate_sha256` the certificate, as for a certificatePolicies that does
not decode (PATH-028, PATH-T042); RFC 5280 section 4.2.1.4 forbids the repeat,
and OpenSSL rejects it under its policy check. The message says `certificate
extension 2.5.29.32 names a policy twice`, and an empty policyConstraints,
which already failed, now says `certificate extension 2.5.29.36 is an empty
SEQUENCE` where it said `... does not decode`. Match the code and
`details.reason`, never the message. A configured root is not judged by this
rule (PATH-011). A certificate that names a policy twice and also fails for
another reason now reports this where PATH-013's order puts it first. A signer
is judged before its usage and key usage, a timestamp signer's EKU, its
lifetime, an unknown critical extension (PATH-006) and any path (so before
expiry, revocation and, when roots are configured, `UntrustedRoot`). An
intermediate is judged only on a path the path builder completed, so the
builder's own rejections (an unknown critical extension, expiry, a signature,
basicConstraints, extKeyUsage, name constraints) still come first; it comes
before every check rssig itself makes of that path: PATH-007's extKeyUsage in
the chain of a signer without one (`InvalidEku`), keyCertSign
(`InvalidKeyUsage`), an intermediate issued after the signing time or expired
at a fraction of a second, policies and revocation.

#### A PE certificate table with a second entry is `DuplicateCertificateEntry`

A PE whose certificate table held several revision 2.0 PKCS#7 entries was
verified entry by entry, each a primary signature, and `Pe::signatures()`
returned each entry's payload; it is now `Pe::signature()` (see
[the note](#pesignatures-is-pesignature-returning-the-one-signature)). A
table now holds one entry: a second that repeats the first's revision and
type is `ErrorCode::DuplicateCertificateEntry`
at `Stage::CertificateTable`, with `details.entry` its zero-based index, under
`All` and `Any` with no outcomes, and `Pe::signature()` fails with
`parse::ErrorKind::DuplicateCertificateEntry`, whose
`parse::Error::duplicate_certificate_entry()` gives the same index
([PE-008](pe-decisions.md#pe-008-a-certificate-table-holds-one-entry),
PE-T005). Match both new variants where you match `ErrorCode` or `ErrorKind`.
The `certificate_entries` budget is gone, so `resource_limit_exceeded` never
names it.

#### A timestamp whose TSA is revoked after its token's time for a reason RFC 3161 keeps verifies

A CRL listing of a TSA's own certificate no longer revokes it when TIME-015
would not revoke a timestamped signer listed alike, with the token's time (an
RFC 3161 token's genTime, a PKCS#9 countersignature's signingTime) as the
signing time: every entry for it is dated after that time and gives reasonCode
unspecified, affiliationChanged, superseded or cessationOfOperation (RFC 3161
section 4's reasons; a signer's unspecified listing still revokes), under all
of TIME-015's conditions across CRLs. Such a file, which was `CertificateRevoked`
with the TSA named, verifies ([TIME-017](time.md#time-017-a-tsa-revoked-after-its-tokens-time-for-a-reason-rfc-3161-keeps-stays-valid), TSA-T013). No reason,
a compromise reason, certificateHold or privilegeWithdrawn still revoke the
TSA whatever the date, and any listing of a TSA's intermediate still revokes.
The listing discounted is named in the timestamp's `TimestampReport::trust`
(`RevocationReport::revoked_after_signing`), as the signer's is in
`SignatureReport::trust` (TIME-016). `DatedRevocationReason` gains
`Unspecified` (`unspecified`), which only a TSA's listing carries; the enum
is non-exhaustive, so downstream matches compile unchanged and a `_` arm now
also receives `Unspecified`.

#### An Authenticode signer without an extKeyUsage verifies on a chain free of EKUs

An Authenticode signer (PE, MSI and the other Authenticode formats but
MSIX/AppX, which are unchanged) without an extKeyUsage was always
`ErrorCode::InvalidEku` at
`Stage::Certificate`. It now
verifies when no intermediate on its path and no configured root of its
anchor's key, whatever its name and name constraints, nor of the key of a
certificate on its path, carries an extKeyUsage (Microsoft's Application
Policies extension is not one), as Microsoft's Authenticode
specification states (PATH-007, PATH-T054); its chain's own failure, such as
`UntrustedRoot` or `CertificateRevoked`, is now reported where
`InvalidEku` at `Certificate` was. When an intermediate carries one
that lists code signing, or such a configured root carries one of any
purpose, the error is still
`InvalidEku` at `Certificate` (judged before revocation and rssig's other
path checks, after the builder's own), and its `details` gain `reason` `chain_carries_eku` and
`certificate_sha256`, the SHA-256 of the bytes the certificate that carries one
was decoded from. When an intermediate's extKeyUsage omits code signing, the
path builder's own EKU check rejects the path first, and the error is now
`InvalidEku` at `Stage::CertificateChain` (`details.failure`
`required_eku_not_found`), as for a signer that lists code signing; where both
kinds of path are offered, the first candidate the builder tries decides. An
intermediate whose extKeyUsage lists nothing is `empty_eku_extension` at
`CertificateChain` in any order.
RDP and timestamp signers are unchanged. A caller that relied on every such
signer failing must check the signer's extKeyUsage itself.

#### Log records name codes, stages and statuses as the JSON result writes them

Three `Logger` records wrote an `ErrorCode` or a `RevocationStatus` by its Rust
`Debug` name, where the JSON result writes the snake-case name:
`verification failed (InvalidSignature): …` is now
`verification failed (invalid_signature): …`, a signature set aside under
`any` is logged with `(malformed_cms)` where it was `(MalformedCms)`, and
`revocation status Good` is `revocation status good`. A path rejected for its certificate policies is
logged with the error's `details.reason`, the extension and the subject of
the certificate the error names
(`malformed_extension: extension 2.5.29.32 in "CN=Signer"`) where it wrote
`Malformed { index: 1, extension: CertificatePolicies }`, and a CRL body is
logged `from "<url>"` or `naming no URL` where it wrote `from Some("<url>")`
or `from None`. `ErrorCode`, `Stage` and `RevocationStatus` gain `as_str` and
`Display`, which write the JSON names, and `RevocationStatus` is now `Copy`,
`PartialEq` and `Eq`, as `ErrorCode` and `Stage` are, so
`status == RevocationStatus::Good` compiles.
Messages remain unstable prose ([injected logging](logging.md#limits)):
match `record.stage` and the returned result, never a message. No result,
code or verdict changes (LIB-T026).

#### `rssig::cli::run_process` takes stdout as a `Result`, and the binary exits 2 when stdout is closed at start

`run_process(argv, stdout, stderr)` took the stdout writer; it now takes
`Result<O, UnwritableStdout>`: `Ok(writer)` behaves as before, and
`Err(reason)` runs nothing and returns 2 with `error: cannot write stdout:
<reason>` on stderr (best effort). Pass `Ok(writer)` where you passed the
writer; an `Err` names the writer type it stands in for, as in
`Err::<std::io::Stdout, _>(UnwritableStdout::Closed)`. The binary passes `Err` when, on Linux or macOS, its stdout was closed
(`rssig verify FILE >&-`) or not open for writing (`1</dev/null`) when the
process started; it exited 0 or 1 with the output lost, since Rust's runtime
hides both from a writer (CLI-T019). `UnwritableStdout` is `#[non_exhaustive]`
and implements `Display` and `Error`. Match the exit code, never the stderr
line.

#### An Authenticode signature names one digest algorithm, its signer's

An Authenticode SignedData verified when its digestAlgorithms listed the
signer's digest algorithm among others, and whatever algorithm its
SpcIndirectDataContent digested the file with. In every Authenticode format
(all but RDP) digestAlgorithms must now hold the signer's algorithm alone, and
the content digest must use it too (an unsupported algorithm in either is
still `UnsupportedAlgorithm`, ALG-004), as Microsoft's Authenticode specification
requires for PE and rssig applies to every Authenticode format; otherwise the
signature is `ErrorCode::InvalidSignature` at `Stage::Cms` (CMS-018,
CMS-T009). A signature that breaks the rule, primary
or nested, fails on its own: verification fails under `All`, and under `Any`
the file passes only through another signature that verifies. The reported
`digest_algorithm` of a signature that verifies is unchanged: it is the
content digest's, now always the signer's too. RDP files, timestamp tokens and
countersignatures are not Authenticode signatures and are unchanged.

#### A timestamped signer revoked after its signing time for a reason that states no compromise verifies

A CRL listing of a timestamped signer's own certificate no longer revokes it
when every entry for it is dated after the signing time (its revocationDate,
and its invalidityDate if present) and gives reasonCode affiliationChanged,
superseded or cessationOfOperation, and every other CRL listing it that counts
does too, each such CRL is usable, no entry is dated after its own CRL's
thisUpdate, no CRL of the issuer that cannot be authenticated lists it, and
no current body a source returned that did not load claims its issuer (nor any
such body, current or not, where a CRL of another key decides, CRL-079); such
a file, which was
`CertificateRevoked`, verifies
([TIME-015](time.md#time-015-a-signer-revoked-after-its-timestamp-for-a-reason-that-states-no-compromise-stays-valid),
TIME-T012). No reason, unspecified, a compromise reason, certificateHold or
privilegeWithdrawn still revoke whatever the date, and so does any listing of
an untimestamped signer or an intermediate (a TSA's own certificate is read
alike since TIME-017, above).
`RevocationReport` gains `revoked_after_signing: Vec<RevokedAfterSigning>`,
each a `certificate_sha256`, `crl_sha256`, `revocation_time`, optional
`invalidity_time` and `reason` (`DatedRevocationReason`), naming the listing
discounted (TIME-016). It is
omitted from JSON when empty and defaults to empty when absent, so a report
serialized before it still deserializes. The test-only
`RevocationCrosscheckCounts` gains `revoked_after_signing`.

#### The binary says why it exits 2 after an output write failure, and `rssig::cli::run_process` is the process entry

The `rssig` binary exited 2 with nothing on stderr when its output could not be
written or flushed (`rssig verify FILE > /dev/full`), which read as an argument
error. It now writes `error: cannot write stdout: <error>` to stderr first, and
`error: cannot write stderr: <error>` when stderr is the writer that failed
(best effort: dropped when stderr fails again). A broken pipe (`rssig verify
FILE | head -1`) is a write failure like a full disk and prints its line when
the reader has closed before the write.
The exit code is unchanged. The binary
calls the new `rssig::cli::run_process(argv, stdout, stderr) -> u8`, which is
`run_with_writers` with that mapping, so the mapping is tested in-process
(CLI-T015). `run`, `run_with_writers`, `run_with_host` and
`run_with_crl_source` are unchanged and still return the `io::Error`; an
embedder that wants the binary's behavior calls `run_process`. Match the exit
code, never the stderr line.

#### An Authenticode SignedData of a version other than 1 is `MalformedCms`

An Authenticode SignedData of version 3, or 4 or 5 beside the certificate or
revocation choice RFC 5652 derives them from, verified; in every
Authenticode format (all but RDP), primary or nested, it is now
`ErrorCode::MalformedCms` at `Stage::Cms`, with no `details` of its own (a
bundle member's keeps `details.bundle_package`), found before
the SignerInfo count (CMS-010, CMS-T010), as Microsoft's Authenticode
specification sets version 1. A primary SignedData fails verification under
`All` and `Any` with no outcomes; a nested one is that nested signature's
failure, which `Any` sets aside. RFC 3161 timestamp tokens and RDP files
verify as before, and so does every file signed with version 1.

#### An Authenticode SignedData with more than one SignerInfo is `MalformedCms`

Each SignerInfo of an Authenticode SignedData was a signature of its own, a
primary or a nested signature, and a file verified when each did. In every
Authenticode format (all but RDP) a SignedData now holds one SignerInfo, as
Microsoft's Authenticode specification allows: one with two to 64 (more is
CMS-010's `MalformedCms`, "invalid signer count") is `ErrorCode::MalformedCms`
at `Stage::Cms` with `details.signer_infos`, before any of its SignerInfos is
checked (CMS-017, CMS-T008). A primary SignedData fails verification under
`All` and `Any` with no outcomes; a nested one is that nested signature's
failure, which `Any` sets aside. It replaces the `ErrorCode::InvalidAppx` at
`Stage::Appx` that an MSIX/AppX package or bundle signature with more than one
SignerInfo had (POLICY-T007); match `MalformedCms` and
`details.signer_infos` instead. A bundle member's primary is still compared
with the bundle's. Only SignedData with more than one SignerInfo move; RDP
files and files signed once verify as before.

#### OIDs of a SignedData envelope and a TSTInfo policy are dotted strings

`parse::AlgorithmIdentifier::oid()` and `parse::SignedData::content_type()`
return `&str`, and `parse::TstInfo::policy` is a `String`, the dotted arcs of
the DER OID, where each was an `ObjectIdentifier`. An `ObjectIdentifier` could
not hold a valid OID of fewer than three or more than 39 octets, a first
sub-identifier of 120 or more, or an arc past `u32::MAX`, and read a padded arc
as another OID; the dotted string holds the valid ones exactly (an arc past
128 bits is still `MalformedCms`) and a padded arc is `MalformedCms` (CMS-016,
TSA-005, ALG-T007, TSA-T011, INSPECT-T004). Compare the string, or parse it
yourself. A TSTInfo whose policy is such a valid OID
now verifies where it failed, and one with a padded arc fails where it
verified.

#### A UniversalString name value is read

rssig reads a name that holds a UniversalString as OpenSSL does, and refuses a malformed value or a
primitive private-class tag 28 (PATH-034, PATH-T006).

#### A certificate report holds the bytes the certificate was decoded from

This changes the CLI's JSON result and the library's `CertificateReport`
values: `der_hex`, and `sha256` (and a signature's `certificate_sha256`, which
is the signer's), are the bytes of the embedded certificate as the file holds
it, or of the configured root as given, where they were the decoded
certificate encoded again. They differ only for a certificate that decodes and
does not re-encode to itself (such as one that writes out `critical FALSE` on
an extension). Nothing else changes: a certificate's decoded members and every
verification result are the same, an AppX bundle's binding included, which
still compares the signing certificate's re-encoding (LIB-T018, PATH-031).

#### A path error names a certificate by the bytes it was decoded from

`details.certificate_sha256` of the path errors (PATH-006, PATH-013, PATH-014,
PATH-028, PATH-030) and of CRL-054's `invalid_key_usage` was the certificate
encoded again, and is now the SHA-256 of the bytes it was decoded from, as its
report's `sha256` is. It differs only for a certificate that decodes and does
not re-encode to itself; no verification result changes (PATH-T030).

#### A revocation result names a certificate by the bytes it was decoded from

This changes the CLI's JSON result, the library's reports and errors, and what
a `CrlSource` is asked: the `affected_certificate` of a revocation error, the
`certificate_sha256` of a CRL retrieval failure or
artifact, `decided_without_next_update`'s `certificate_sha256`, the
certificates of `certificates_without_crl`, `certificates_with_expired_crl` and
`certificates_with_replaceable_crl`, and `CrlRequest::certificate` hold or hash
the bytes of the certificate as the file holds it, where they held or hashed
the decoded certificate encoded again. They
differ only for a certificate that decodes and does not re-encode to itself
(such as one that writes out `critical FALSE` on an extension), and now equal
its report in `chain`. Nothing else changes: which CRL applies, how CRLs match
a certificate and every verdict are the same, and so is `CrlRequest::issuer`,
which stays the decoded issuer name encoded (and so may differ from the issuer
bytes inside `CrlRequest::certificate`) (CRL-T109, PATH-031).

#### An RDP `invalid_eku` error never writes `certificate` as `null`

This changes the CLI's JSON result and the error `verify_rdp` returns: an
`invalid_eku` error's `details.certificate` was written `null` for a signer
certificate with no report (RDP-T006), and is now always there: since
LIB-T018 a report cannot fail (LIB-T029). No verification result changes.

#### The `certificate_report_error` detail is removed

`certificate_not_yet_valid` (lifetime signing) no longer has a
`details.certificate_report_error` member, and the fractional-expiry
`certificate_expired` error always carries `details.certificate`: no certificate
can fail to be reported since LIB-T018, so neither form could occur. Stop
matching the member; no verification result changes (TIME-T006, LIB-T029).

#### Absent parse-report values are left out, not `null`

A `parse` report's `Option` fields that the JSON wrote as `null` are now left
out when they have no value: `ParsedCmsReport.content_der` (a detached CMS),
`ParsedAlgorithmReport.parameters_der`, `ParsedCertificateChoice.certificate`
(an opaque alternative), `ParsedCmsInspection.tst_info`,
`ParsedChildInspection.cms`, `countersigner` and `parsed_time`, and
`ParsedTimeReport.fractional_seconds`. Read a missing member as `None`
([reading convention 2](compatibility.md#reading-conventions) already says a
missing member and `null` mean the same). The Rust types do not change, and
`Deserialize` reads both the old and the new output. Nothing `parse` reports
besides these members changes (INSPECT-T002).

#### An absent retrieval failure URL is left out, not `null`

`CrlRetrievalFailure.url`, the point a failure entry is about, is left out of
the JSON when the entry names no point (a failure or rejected body about no
point, or about a URL outside the request, CRL-096), as
`CrlRetrievalArtifact.url` already was; it was written as `null`. Read a
missing member as `None` ([reading convention
2](compatibility.md#reading-conventions) already says a missing member and
`null` mean the same). The Rust type does not change, and `Deserialize` reads
both the old and the new output. No verification result changes (CRL-T029).

#### An absent AppX architecture is left out, not `null`

`AppxIdentity.processor_architecture` and `AppxBundlePackageReport.architecture`,
which the JSON wrote as `null` when they had no value, are now left out. In
practice only the identity's is ever absent: a manifest Identity without a
`ProcessorArchitecture` attribute has none, while a bundle package entry
without an `Architecture` is reported as `neutral`. Read a missing member as
`None` ([reading convention 2](compatibility.md#reading-conventions) already
says a missing member and `null` mean the same). The Rust types do not change,
and `Deserialize` reads both the old and the new output. No verification result
changes (APPX-T004).

#### A read failure without an OS error leaves `os_error` out

This changes the CLI's JSON result only; no `rssig_engine` function reports
`read_failed`. A `read_failed` error's `details.os_error`, which was `null`
when the failure had no OS error, as for an input refused as not a regular
file (such as a directory, a FIFO or a device), is now left out. Read a
missing member as "no OS error" ([reading convention
2](compatibility.md#reading-conventions) already says a missing member and
`null` mean the same). No verification result changes (LIB-T022).

#### Absent signature, timestamp and revocation values are left out, not `null`

A signature, timestamp or revocation report's `Option` fields that the JSON
wrote as `null` are now left out when they have no value:
`SignatureReport.timestamp`, `timestamp_verification`, `page_hashes` and
`trust`, `TimestampReport.trust` and `RevocationReport.method`. A
`timestamp_in_future` error's `details.fractional_seconds` is left out in the
same way when the timestamp has no fraction. Read a missing member as `None`
([reading convention 2](compatibility.md#reading-conventions) already says a
missing member and `null` mean the same). The Rust types do not change, and
`Deserialize` reads both the old and the new output. No verification result
changes (LIB-T013).

#### A CRL without nextUpdate is current, and the report says when one decided

A correctly signed, in-scope CRL without nextUpdate was `invalid_crl` with
`details.reason` `missing_next_update` unless it listed the certificate; it is
now current, supplied or retrieved, so it clears the certificates it covers
and a file that failed only for it verifies (CRL-002, CRL-T098). Being
usable, it also keeps a newer CRL's removeFromCRL listing from releasing the
certificate (CRL-086), so that pair, which verified, is now
`certificate_revoked`; beside it an expired CRL's listing, newer or older,
does not count (CRL-016), so that pair, which was `invalid_crl`, verifies.
The reason
`missing_next_update` is no longer reported. `RevocationReport` gains
`decided_without_next_update: Vec<DecidedWithoutNextUpdate>`, each a
`certificate_sha256` and `crl_sha256`: the certificates of the chain whose
status such a CRL decided, in chain order. It is omitted from JSON when empty
and defaults to empty when absent, so a report serialized before it still
deserializes; a struct literal of `RevocationReport` must set it.

#### `VerificationError::detail` takes a value that converts to JSON

`VerificationError::detail(key, value)` took any `impl Serialize` and
panicked when serializing it failed (a map key `serde_json` cannot write
as a string, such as a tuple or struct, a `Serialize` impl that returns an error, or, before CLI-T003,
a `Path` that is not UTF-8). It now takes `impl Into<serde_json::Value>`, so
the failure cannot reach it (LIB-T023): pass a `Value`, a string (`&str`,
`String`), a bool, an integer of 64 bits or fewer or a float taken by value
(not `u128`, `i128` or a reference such as `&u64`; LIB-T028 later refused a
float, which can convert to `null`), an `Option` or `Vec` of
these (LIB-T028 later refused an `Option`), or one of the domain types `ErrorCode`, `Stage`,
`CertificateReport`, `DigestReport`, `DistinguishedName`,
`CrlRetrievalReport` and `VerificationError`, owned or borrowed. A `&String`
becomes `.as_str()` and an `&Option<String>` `.as_deref()` (an `Option` is then recorded with `detail_if_some`, LIB-T028); any other
`Serialize` value is converted by the caller with `serde_json::to_value`,
whose error the caller handles. The domain types convert to the JSON
`serde_json::to_value` gave them, so no detail's JSON changes. They derive
`Serialize` with string map keys and no number past 64 bits, which
`serde_json` converts without error; should one ever fail, the detail is
`{"serialization_error": "<serde_json's message>"}` rather than a panic.

Why this shape (decided without asking): a `Value` bound makes
the panic impossible by type and puts a conversion failure where the caller
can see it, where recording a failure marker for any `impl Serialize` would
keep a run-time failure path for every caller. The domain types keep the
marker only as a fallback for a failure their derived serialization cannot
produce today.

#### `VerificationError::detail` refuses an `Option`

`detail` took any `impl Into<serde_json::Value>` (LIB-T023), which accepts an
`Option` and writes `null` for `None`, where a result writes no `null`
([compatibility](compatibility.md#serialized-as-null-today)). It now takes
`rssig_engine::detail::DetailValue`, a sealed trait implemented for the types
`impl Into<Value>` accepted except `Option`, `()`, a float and a `Vec` or slice of any of
them: a
`Value`, a string (`&str`, `String`, `Cow<str>`), a bool, an integer of 64
bits or fewer, a `serde_json::Map` or `Number`, a `Vec` or slice of these, and
the domain types, owned or borrowed. Passing an `Option` is a compile error
(`E0277`). Floats are refused because `serde_json` converts NaN and infinity
to `null`; record one as a string or integer, or convert it yourself with
`serde_json::Number::from_f64`, which returns `None` for them. An array
(`[T; N]`) is no longer accepted; pass a `Vec` or slice.
Record a value that may be absent with
the new `detail_if_some(key, Option<impl DetailValue>)`, which leaves the
member out for `None`; use `.detail("k", v)` inside `if let Some(v)`
otherwise. A `Value`, `Map` or `Vec<Value>` is the caller's own JSON, which the type
cannot see into (LIB-T031 below strips its `null`s).
No caller in the repository
passed an `Option`, a float or an array, and no JSON output changes.

Why a sealed trait (decided without asking): it makes
`null` impossible by type for every caller, reached by a case or not, where a
source scan would only find the spelling it looks for.

#### `CrlSourceError::detail` takes a `DetailValue`, which refuses an `Option`

`CrlSourceError::detail(key, value)` took any `impl serde::Serialize`, which
accepts an `Option` and wrote `null` for `None` (and `{"serialization_error":
...}` for a value that did not serialize, LIB-T025); the `null` was copied into
the failure's `details` and on into any `VerificationError` or
`CrlRetrievalReport` built from it. It now takes
`rssig_engine::detail::DetailValue`, the sealed trait of
`VerificationError::detail` above, with the same accepted set: an `Option`,
`()`, a float, an array, a reference such as `&u64` or `&String` (pass an
owned value or `.as_str()`), `u128` and any other `Serialize` type that is not
one of the listed domain types (a struct, a `BTreeMap` with a tuple key) is a
compile error (`E0277`); `.detail("limit", &self.limit)` becomes
`.detail("limit", self.limit)`. Convert such a value
yourself with `serde_json::to_value` and handle its error, or pass a field of
it. Record a value that may be absent with the new
`CrlSourceError::detail_if_some(key, Option<impl DetailValue>)`, which leaves
the member out for `None`. No value that a case reaches changes, so no JSON
output changes. The `serialization_error` marker stays only where a value can
still fail to serialize: the domain types' conversion to a detail
(LIB-T023) and a rejected path's `crl` detail (LIB-T025). A `DetailValue`
whose conversion can fail is one of those domain types, so
`CrlSourceError::detail` can still record the marker for one of them. The
public `details` map of a `CrlSourceError` is still writable directly, as it was
(a `VerificationError`'s is private since LIMIT-T080), and `Value::Null` is still a `Value` (LIB-T031 below drops the `null`s).

Why the same trait (decided without asking): a source then
cannot write `null` by type, as a verifier cannot, and one conversion
failure path is not kept for every source; LIB-T025's reason for keeping a
source's arbitrary `Serialize` values (no panic to remove) lost to a `null`
that reached results unseen. Guards: the `compile_fail` example on
`CrlSourceError::detail`, `an_absent_source_error_detail_is_omitted_never_null` (in
`engine/src/retrieval.rs`) and `crl_source_error_detail_takes_a_detail_value`
(in `engine/tests/library_stability.rs`).

#### `detail` drops a `null` inside a `Value`

`VerificationError::detail` and `CrlSourceError::detail` take a `Value`, a
`serde_json::Map` or a `Vec` or slice of `Value`s as the caller's own JSON,
which the type cannot check, so a `Value::Null`, or a map or array holding one,
reached a result as `null` (LIB-T028 and LIB-T030 refused an `Option`, a float
and `()` by type only). Both now drop every `null` when they record the value:
a value that is `null` leaves `details` unchanged, as `detail_if_some(None)`
does (it does not replace a member already there), and an object member or
array element that is `null` is dropped at any depth, an array's later
elements moving up and a container left empty staying (`[null]` is `[]`,
`{"a": null}` is `{}`); the walk keeps its own stack, so no nesting depth can
overflow the thread's while stripping (cloning, serializing and dropping a
`Value` that deep still recurse, as for any `serde_json::Value`). The engine does the same to a `CrlSourceError`'s public
`details` when it reports the error, so a source that wrote `null` straight
into the map no longer reaches a result with it either. No value that a case
reaches changes, so no JSON output changes. Read a detail's array by key or by
what it holds, not by a position that counted a `null`.

Why strip and not refuse (decided without asking): `detail` is
infallible and returns `Self`, so a refusal at run time would be a panic or a
new error path for a diagnostic; a type refusal would drop `Value`, which a
caller with nested JSON needs. Dropping a `null` is what the
[absent-versus-null convention](compatibility.md#absent-versus-null) already
says for a member. Guards:
`a_value_detail_holding_null_is_stripped_never_written` (in
`engine/tests/library_stability.rs`, both errors),
`stripping_null_from_a_deeply_nested_value_detail_does_not_recurse` (the same
file), `a_source_error_details_null_never_reaches_the_reported_error` and
`a_source_failure_carrying_null_details_leaves_none_in_the_report` (end to
end through retrieval; both in `engine/src/retrieval.rs`).

#### A rejected path's `crl` detail records a serialization failure (and, before LIB-T030, so did `CrlSourceError::detail`)

`CrlSourceError::detail(key, value)` wrote `null` for a value that did not
serialize, and a rejected path's `crl` detail was left out when the CRL's
report did not serialize. Both now record
`{"serialization_error": "<serde_json's message>"}`, as a domain type's detail
does (LIB-T025), so a consumer sees that a detail was lost, not that it was
empty. (`CrlSourceError::detail` no longer takes any `impl Serialize`;
LIB-T030 above, which supersedes the reasoning below for that method.) Nothing changes for a value that serializes.

Why the marker and not LIB-T023's `Into<Value>` bound (superseded for
`CrlSourceError::detail` by LIB-T030; the `crl` detail's marker is kept for
the first paragraph's reason, a consumer sees a lost detail; decided without
asking): the bound there removed a panic by type. This method
never panicked, so the failure only needed to stop being silent, and a source
may then keep passing any serializable value as a detail, with the failure
visible in the report it produces rather than a type error it must work
around.

#### An input path that is not UTF-8 is named by `file_hex`

This changes the CLI's JSON result (CLI-T003) and, for `file_hex`, the library's
result types (LIB-T024). For an input path that is
not UTF-8, which panicked or ended the command with a plain-text error, `file`
and a `read_failed` error's `details.file` are the path with each invalid
sequence replaced by U+FFFD, and a new member `file_hex` beside each holds the
path's exact bytes in lowercase hex; reopen an input from `file_hex` when it
is present. `FileSuccess`, `ParseFileSuccess` and `FileFailure` carry it as
`file_hex: Option<String>` (LIB-T024; left out of the JSON when `None`, never
`null`), so reading a report back keeps it; `with_file_hex(Option<String>)` on each
sets it after `new` (which leaves it `None`). For every
path, a `read_failed` error's `message` and `detail` no longer contain the
path (`reading the input: <error>`), nor does the document's root problem
when a read failure supplies it; read the path from the result's `file`. For a path that is
not UTF-8, `failure_report_bytes`'s `details.limit` is the 64 KiB reserve
plus the bytes the name takes, and `file_hex` counts toward a
report limit like any other member of the result. A result that does not serialize is that file's `internal_error`,
where it was `resource_limit_exceeded`; no domain report does. A file
whose path is not UTF-8 now gets its verdict: one that verifies, which ended
with exit 2 before its result could be written, is `ok: true` with exit 0.
No verdict of a file whose path is UTF-8 changes
([CLI-009](cli.md#cli-009-a-result-names-its-input-as-text-and-also-by-its-bytes-when-they-are-not-utf-8)).

#### Absent certificate and CRL values are left out, not `null`

A certificate or CRL report's `Option` fields that the JSON wrote as `null`
are now left out when they have no value: `NameAttribute.name` and `value`,
`OidReport.name` (every OID report, `trust.required_eku` included),
`CertificateReport.extended_key_usage`, `key_usage` and `basic_constraints`,
`BasicConstraintsReport.path_length` and `CrlReport.next_update`, in `verify`
and `parse` output alike. An error's `details.crl` (and
`unusable_crl.details.crl`) is left out in the same way when no CRL report can
be given. Read a missing member as `None` ([reading convention
2](compatibility.md#reading-conventions) already says a missing member and
`null` mean the same). The Rust types do not change, and `Deserialize` reads
both the old and the new output. No verification result changes (LIB-T012).

#### A read failure's `io_kind` is a documented value

This changes the CLI's JSON result only; no `rssig_engine` function reports
`read_failed`. A `read_failed` error's `details.io_kind` was the Rust `Debug`
text of `std::io::ErrorKind` (`"NotFound"`, `"PermissionDenied"`,
`"Uncategorized"`); it is now one snake-case name of the vocabulary under
[`read_failed`](problems.md#read_failed) (`not_found`, `permission_denied`),
or `other` for a kind outside it. Compare the JSON string exactly against
those names. Each listed name is the kind's `Debug` name in snake case
(`StaleNetworkFileHandle` is `stale_network_file_handle`), and every other
`Debug` name, such as `FilesystemLoop` or `WouldBlock`, is now `other`. No verification result changes (LIB-T020).

#### Error messages are words, and path failures have `details.failure`

The `message` and `detail` of a certificate path or CRL error no longer carry
Rust `Debug` text: `certificate chain validation failed: UnknownIssuer`,
`...CertExpired { time: UnixTime(..), not_after: UnixTime(..) }`,
`...UnsupportedSignatureAlgorithmContext(...)` and `unsupported or malformed
CRL: TrailingData(RevokedCertEntry)` are now sentences (`no issuer chains the
signer certificate to a configured trust anchor`, `a certificate in the path
has expired`, `unsupported signature algorithm 1.2.840.113549.1.1.5`,
`trailing data after a revoked certificate entry`). Match `code`, `stage` and
`details`, never the message. A path failure of code
`certificate_chain_invalid` or `invalid_eku` has `details.failure`, a snake-case
name (PATH-026 lists them), with `details.structure`, `details.present_ekus`,
`details.signature_algorithm` and `details.public_key_algorithm` where the
failure has them; an `invalid_crl` with `details.reason`
`unsupported_or_malformed` has `details.failure` and, for trailing data,
`details.structure` (CRL-057). `details.reason` is unchanged and still names
only what rssig's own check rejected. The `TrustLoadError` cause of a root
that cannot be used reads `a certificate is not valid DER` where it read
`BadDer`. Codes, stages, `details.reason` and what is accepted do not change
(LIB-T021).

#### Digest algorithms and ASN.1 tags are documented values

`SignatureReport.digest_algorithm`, `DigestReport.algorithm` and
`AppxBlockMapReport.algorithm` were `String`s holding Rust `Debug` text
(`"Sha256"`); they are now the `#[non_exhaustive]` enum `DigestAlgorithm`,
which serializes as `sha1`, `sha256`, `sha384` or `sha512` and has `as_str`
and `Display` for the same names. Match the variant, or compare the JSON
string exactly against those lowercase names. `NameAttribute.asn1_tag` stays a `String`, now one of the
snake-case names [ASN.1 tags](compatibility.md#asn1-tags) defines
(`utf8_string`, `printable_string`, `context_specific_0_constructed`) instead
of `der`'s `Debug` text: `Tag(0x0c: UTF8String)` is `utf8_string`,
`Tag(0x12: NumericString)` `numeric_string`, `Tag(0x13: PrintableString)`
`printable_string`, `Tag(0x14: TeletexString)` `teletex_string`,
`Tag(0x16: IA5String)` `ia5_string`, `Tag(0x1a: VisibleString)`
`visible_string`, `Tag(0x1e: BMPString)` `bmp_string` and
`Tag(0xa0: CONTEXT-SPECIFIC [0] (constructed))`
`context_specific_0_constructed`. No verification result changes (LIB-T015).

#### The closed string vocabularies are enums

These report members were `String`s and are now `#[non_exhaustive]` enums
that serialize to the same strings, each with `as_str` and `Display`:
`CommandReport.command` (`CommandName`), `VerificationBundle.format`
(`VerifiedFormat`), `ParseReport.format` (`InspectedFormat`),
`CrlReport.role` (`CrlRole`), `RevocationReport.method`
(`Option<RevocationMethod>`), `TimestampReport.kind` (`TimestampKind`),
`ParsedChildInspection.kind` (`InspectionChildKind`),
`AppxBundlePackageReport.package_type` (`AppxPackageType`),
`AppxComponentReport.component` (`AppxComponent`),
`KeyUsageReport.usages` (`Vec<KeyUsageName>`), `NameAttribute.name`
(`Option<NameAttributeName>`) and `OidReport.name` (`Option<OidName>`).
Match the variant, or compare the JSON string exactly against the values
[Vocabulary values](compatibility.md#vocabulary-values) lists; code that
compared a field to a `&str` calls `as_str()` first. `CommandReport::new`
takes a `CommandName`, and `rssig_engine::parse::AppxDigestInput.tag` and
`BundlePackage.package_type` are now the enums `AppxDigestTag` and
`BundlePackageType` (`AppxDigestTag::as_str` is the four-character tag).
`rdns[][].asn1_tag` and the values in `details` stay strings; the reasons are
under [vocabularies](compatibility.md#vocabularies). The JSON result
does not change (LIB-T016).

The AppX architectures and the RDP signscope followed (LIB-T027):
`AppxIdentity.processor_architecture` and
`AppxBundlePackageReport.architecture` are `Option<AppxArchitecture>`, and
`RdpCoverage.signscope` is `Vec<RdpSignScope>`, both `#[non_exhaustive]` enums
with `as_str` and `Display` that serialize to the strings they replace
(`neutral`, `x86`, `x64`, `arm`, `arm64`; `Full Address`, `Server Port`, and so
on, listed under [Vocabulary values](compatibility.md#vocabulary-values)).
Code that compared a field to a `&str` calls `as_str()` first, and a report
with a value outside the list no longer deserializes. In the parser,
`parse::AppxIdentity.processor_architecture` and `BundlePackage.architecture`
are `parse::AppxArchitecture`, and `Rdp::signscope()` returns `&[parse::RdpScope]`
(`RdpScope::name` is the string it was).

An enum reads only the strings in its table: a report with a value this
version of the library does not list (a later release's new OID name, say)
no longer deserializes, where the `String` accepted it. Reading convention 4
in [compatibility](compatibility.md#reading-conventions) already says a Rust
consumer reads reports of its own version.

#### Certificate policies are processed

rssig processes certificatePolicies, policyMappings, policyConstraints and
inhibitAnyPolicy on every path by RFC 5280 section 6.1, with fixed inputs
(PATH-027, PATH-T039). A path certificate that marks one of them critical no
longer fails with `unknown_critical_extension`. A path whose
requireExplicitPolicy leaves no valid policy, critical or not, now fails
`certificate_chain_invalid` at `certificate_chain` with `details.reason`
`no_valid_policy`; one that maps anyPolicy `any_policy_mapped`; one whose
policy tree would pass its caps `policy_tree_limit` (PATH-029); and one whose
policy extension or qualifier does not decode, or whose policyConstraints is
empty, `malformed_extension` (PATH-028). No API takes policy inputs, and the
policies a path is valid for are not reported.

#### A non-critical TSA EKU verifies by default, and the critical requirement is opt-in

A TSA certificate whose extKeyUsage holds only timeStamping but is not
critical failed `invalid_eku` at `timestamp`; it now verifies unless
`VerifyOptions::require_critical_tsa_eku` (CLI `--require-critical-tsa-eku`)
is set. A TSA extKeyUsage that holds any other usage, or is missing, still
fails, and so does the keyUsage rule. `VerifyOptions` has the new public field
`require_critical_tsa_eku: bool`, so a struct literal must set it (`true`
keeps the earlier behavior); the constructors set `false`.
`VerificationBundle` gains `require_critical_tsa_eku`, on every successful
result. A TSA EKU failure (`invalid_eku` at `timestamp`) now names what it
failed in `details.reason`: `tsa_eku_missing`, `tsa_eku_not_exclusive` or
`tsa_eku_not_critical` (TSA-009); match it rather than the message, which
reads `TSA EKU must contain only timeStamping` or `TSA EKU must be critical
under --require-critical-tsa-eku` where it was `TSA EKU must be critical and
exclusively timeStamping`
([TSA-003](tsa.md#tsa-003-the-tsa-certificate-needs-an-exclusive-timestamping-eku-critical-only-on-request),
TSA-T008).

#### A countersignature's contentType id-data is allowed by an option

A legacy Authenticode countersignature carrying a signed contentType failed
`invalid_timestamp` ("countersignature must omit contentType"), and still does
by default. `VerifyOptions::allow_countersignature_content_type` (CLI
`--allow-countersignature-content-type`) lets one carry id-data; any other value
fails. `VerifyOptions` has the new public field
`allow_countersignature_content_type: bool`, so a struct literal must set it
(`false` keeps the earlier behavior); the constructors set `false`.
`VerificationBundle` gains `allow_countersignature_content_type`, on every
successful result. A countersignature's contentType failure names what it
failed in `details.reason`: `countersignature_content_type_not_allowed` or
`countersignature_content_type_not_id_data`; the message for a value that is
not id-data under the option is now `countersignature contentType must be
id-data`
([CMS-006](cms.md#cms-006-the-signed-contenttype-must-match-the-encapsulated-content),
[CMS-026](cms.md#cms-026-a-countersignatures-contenttype-failure-names-what-it-failed),
[POLICY-006](policy.md#policy-006-a-result-reports-whether-a-countersignature-could-carry-contenttype-id-data),
CMS-T006).

#### Input of no supported format is `unsupported_format`, not a PE

`format::detect` returned `Ok(Format::Pe)` for bytes that matched no format,
so `verify`, `verify_with_hint` and `verify_with_crl_source` reported them as
`invalid_pe` at `pe`. It now returns `Err` with `ErrorCode::UnsupportedFormat`
at `Stage::Input`, which those functions report; a security catalog carries
`details.recognized_format: "security_catalog"`. Bytes that start with `MZ` are still a PE;
bytes without it are not one whatever their name, so an empty or zero-filled
`.exe` is now `unsupported_format`.
A caller that wants the PE parser's diagnosis of any bytes selects it:
`verify_as(bytes, Format::Pe, options)` or `verify_pe`. The free `verify`,
`verify_with_hint` and `verify_with_crl_source` now run the `Verifier` methods,
so every error has the same `causes` either way; this changes only the free
`verify_with_crl_source`, whose retrieval configuration errors and
`crl_fetch_aborted` had none ([CLI-005](cli.md#cli-005-input-of-no-supported-format-is-unsupported_format), CAT-T002).

#### A malformed CAB with no per-cabinet reserve, or a continued-folder file index, is `invalid_cab`

`Cab::parse` returned `ErrorKind::UnsignedCab` ("CAB has no signature
reserve"), and `verify_cab`, `inspect::cab` and `rssig parse` `unsigned`, for
any cabinet with no per-cabinet reserve that passed the header checks, without
reading its folder, file or data tables. Those tables are now walked first, by
the walk a signed cabinet's take, with `cbCFFolder` bytes after each folder
entry and `cbCFData` bytes after each data-block header: an empty cabinet, or
one whose tables or reserve sizes overrun `cbCabinet` or are malformed, returns
`ErrorKind::InvalidCab` and `invalid_cab` at stage `cab` with the walk's
message (for example "empty CAB containers are unsupported"). A file whose
iFolder is 0xFFFD to 0xFFFF (a folder continued across cabinets) is
`InvalidCab` in every cabinet, signed or not, whatever its folder count.
The first were rejections (`unsigned`) and still are. The second moves one
input from accepted to rejected: a signed cabinet with 0xFFFE or more folders
whose file names folder 0xFFFD (or 0xFFFE with 0xFFFF folders) passed the
old `folder < cFolders` check, parsed and could verify; it is now
`InvalidCab` (CAB-T005).

#### A CAB with the reserve flag and no per-cabinet reserve is unsigned

`Cab::parse` returned `ErrorKind::InvalidCab` ("unsupported CAB reserve
layout"), and `verify_cab`, `inspect::cab` and `rssig parse` `invalid_cab`, for
a cabinet whose RESERVE_PRESENT
flag is set with `cbCFHeader` = 0, such as one reserving only per-folder space.
It now returns `ErrorKind::UnsignedCab` and `unsigned` at stage `cab` with
"CAB has no signature reserve", as for a cabinet with no reserve, once its
tables pass the walk ([above](#a-malformed-cab-with-no-per-cabinet-reserve-or-a-continued-folder-file-index-is-invalid_cab), CAB-T005). A
reserve-flagged cabinet whose `cbCabinet` does not cover all four reserve-size
bytes (`cbCabinet` < 40) is still `InvalidCab`, now with "CAB reserve sizes lie outside
cbCabinet", and one with `cbCFHeader` = 0 and data after `cbCabinet` is still
`InvalidCab`, now with "trailing data after unsigned CAB". All were rejections and still are
(CAB-T003).

#### Under `SignaturePolicy::Any` a bundle member binds through any signer verified on both sides

Under `Any`, a bundle member was bound to the bundle by the first verified
signature of each side, so a bundle whose primary failed and whose nested
signature verified rejected, with `appx_publisher_mismatch`, a member that
carried that nested signer's certificate beside another. A member now binds
when one of its verified signatures has the signing certificate
(`certificate_sha256`) of one of the bundle's verified signatures, so such
bundles verify (POLICY-002, POLICY-T003). The error that remains names the
first verified certificate of each side as before, with the message "bundle
package and bundle share no verified signing certificate". Under `All`
nothing changed.

#### Members kept only for historical reports are removed

`ErrorCode::InvalidArguments`, `ErrorCode::InvalidTestSuite` and
`ErrorCode::TestAssertionFailed` (JSON codes `invalid_arguments`,
`invalid_test_suite`, `test_assertion_failed`), `Stage::Arguments` and
`Stage::TestSuite` (stages `arguments`, `test_suite`),
`CommandReport.error`, `CommandReport::failure` and `InformationReport` are
removed; no verification produced them (only a test harness wrote
`invalid_arguments`, now `configuration`), and a report that names one of the
codes or stages in a result's `error` no longer deserializes; a root `error`
member of a command document is an unknown member, which deserialization
ignores like any other. A failed command document is
`CommandReport::new(command, Some(problem), results)`, whose root carries the
problem members and never an `error` member. `ErrorCode::Configuration` and
`Stage::Configuration` stay: the library still reports a compiled-out MSI or
AppX verification feature with both, and an unusable retrieval setup (no
trust, revocation off) with the code at stage `revocation`. `domain::SCHEMA_VERSION` is the
one place the `schema_version` of a report is written. A `match` on `ErrorCode`
or `Stage` drops the removed arms. No verification result changes (LIB-T017).

#### Report structs are `#[non_exhaustive]`

Every public struct in `rssig_engine::domain` (the report structs, from
`ProblemDetails` to `ParsedTstInfo`) is now `#[non_exhaustive]`: a new field is
an additive change. Outside the engine a struct literal of one no longer
compiles, and a pattern needs `..`. Read a report, or build one by
deserializing its JSON. For the per-file and command documents there are
constructors: `FileSuccess::new(file, verification)`,
`ParseFileSuccess::new(file, parse)` and `FileFailure::new(file, error)`
(each sets `ok` itself; `with_file_hex` adds `file_hex`, LIB-T024), and
`CommandReport::new(command, problem, results)` (`ok` is `problem.is_none()`).
Serialized output and verification results are unchanged (LIB-T014).

#### Report enums are `#[non_exhaustive]`

`ErrorCode`, `Stage`, `SignaturePolicy`, `RevocationStatus`, `RdpValueType`
and `AppxKind` in `rssig_engine::domain` are now `#[non_exhaustive]`, as
`UndecodedReason` and `CrlSourceErrorKind` already were: a new code, stage or
other value is an additive change ([compatibility conventions](compatibility.md#vocabularies)).
A `match` on one of them outside the engine needs a wildcard arm, for example
`_ => "unknown"`. Serialized values and verification results are unchanged;
`FileResult` and `ParseFileResult` stay exhaustive (DOC-T006).

#### An unsupported signscope entry is found wherever it sits in the chain

`rdp_scope_entry()` followed a nested parser error, then found an
`UnsupportedScope` only where anyhow's downcast looks: the error anyhow
holds, below contexts or not, or a context value. One that was another
error's `source()`, with no parser error between them, was missed, so a
`verify_*` error reported `unsupported_rdp_scope` without `details.scope`. It
now walks the chain entries the way `kind()` finds a parser error, so that
entry is found and the detail is kept. A context value is not a chain entry,
so it no longer sets `rdp_scope_entry()` (CLI-T014), as it already set neither
`kind()` (CLI-T010) nor the code (CLI-T009). No rssig parser builds either
chain, so no entry a parser returns, and no code, stage, message, detail,
cause or verdict, moved.

#### A parser error takes its kind from a nested one that is a source

A parser error whose chain held another parser error as the `source()` of a
non-context error kept its own `kind()`, while a `verify_*` error built from
it already reported the nested error's code and stage. `kind()` now returns
the nested error's kind there too, as it did below contexts, and
`rdp_scope_entry()` returns that error's entry. A parser error attached as an
anyhow context value, which anyhow's downcast used to find, no longer sets
`kind()` or `rdp_scope_entry()`, as it no longer sets the code (CLI-T009).
No rssig parser built either chain when this changed: no engine error type
holds a parser error as its source, and a repository check keeps every context
text. So no `kind()` a parser returns, and no code, stage, message, detail,
cause or verdict, moved (CLI-T010).

#### Reports name the signature policy and every signature's outcome

`VerifyOptions` has a new public field, `signatures: SignaturePolicy`; a
struct literal must set it (`SignaturePolicy::All` keeps the earlier
behavior), and the constructors set `All`. `VerificationBundle` gains
`signature_policy` and `signature_outcomes`, and `VerificationError` gains the
optional `signature_policy` and `signature_outcomes`, present when the error is
a signature's failure (POLICY-004). Under `all` no verdict, code, stage,
message, detail or cause moved; a failing signature's error now also lists the
outcomes up to it. Under `any`, `signatures` holds only the verified
signatures, so `signatures[0]` may be a nested one: read `nested_depth`, or
`signature_outcomes`, rather than assuming the first entry is the primary
(POLICY-T001).

#### A parser error keeps the contexts above a nested parser error

A parser error whose cause was another parser error under contexts used to drop
those contexts from `{:#}`, `source()` and `VerificationError.causes`: an
unsigned MSI or MSP lost `MSI container`. Now only a nested parser error with
nothing above it is returned as it is; one under contexts stays in the outer
error's chain, so its `causes` are `["MSI container", "no embedded MSI
signature"]` where they were `["no embedded MSI signature"]`, and its `{:#}`
shows the context. `kind()`, codes, stages, messages, details and verdicts are
unchanged (CLI-T007); match `kind()` and `code`, never `causes`.

#### rssig judges an unknown critical extension itself

A signing leaf, intermediate, timestamp signer or RDP signer that marks
critical an extension rssig does not process (anything but basicConstraints,
keyUsage, extKeyUsage, subjectAltName, nameConstraints and
cRLDistributionPoints) is still rejected, now by rssig rather than webpki
(PATH-006, PATH-T022). The error is `certificate_chain_invalid` at
`certificate_chain` with `details.reason` `unknown_critical_extension`,
`details.extension` and `details.certificate_sha256`. These results moved:

- a signer's error gains those details and rssig's message;
- a timestamp signer's is that error, where it was `invalid_timestamp` at
  `timestamp` with webpki's `UnsupportedCriticalExtension` message;
- a signer that also lacks the required EKU or digitalSignature, or a
  timestamp signer that fails TSA-003, is reported for the extension rather
  than with `invalid_eku` or `invalid_key_usage`, as the extension is judged
  before the signer's usage;
- a lifetime signer issued after its signing time is reported for the
  extension rather than with `certificate_not_yet_valid`.

An intermediate webpki rejects itself is reported as before.

#### A typed error attached as an anyhow context no longer decides

A `verify_*` error used to take its code from a `VerificationError` or parser
error that an internal step attached as an anyhow context; it now takes it
only from a typed chain entry, the error itself or another error's source,
and a typed value attached as a context is not seen. rssig attaches none
(a repository check keeps every context text), so no result moved
(CLI-T009).

#### A typed error is recognised in any layer of the chain

A `verify_*` error now takes its code, stage, message and details from the
outermost typed error in its internal chain even when that error is a
`VerificationError` added as a context, or a parser error that is another
error's source; such a parser error keeps the code and stage of its kind and
its `details.scope`, where the default of the step that failed was used
before. A parser error added as a context already kept its code; the contexts
above it, and the error it was added to, now appear in its `causes`. Within a
parser error's own chain, a typed error decides as before, now also a parser
error that is a source there, and the outer parser error's `details.scope` is
then not added; `details.scope` belongs to an unsupported RDP signscope alone.
No input reached these layers when this changed, so no result moved
(CLI-T005); match `code`, never `causes`. Since CLI-T009 a typed error
attached as a context no longer decides (see the note above).

#### `VerificationError.causes` keep an earlier conversion's causes

A `verify_*` error whose typed error already carried causes from an earlier
internal conversion used to report the contexts above that error followed by
its message, replacing the causes the earlier conversion recorded. It now
reports those contexts followed by the earlier causes (CLI-T004), so `causes`
can hold more entries than before, for example
`["CMS signature verification", "signature error"]` where it held
`["CMS signature verification: signature error"]`. Codes, stages, messages,
details and verdicts are unchanged; match `code`, never `causes`.

#### Removed `rssig::cli::command()`

The hidden `rssig::cli::command()`, which returned the Clap definition behind
`rssig::cli::run`, is removed with no replacement; it existed only for the
repository's own specification runner, whose check now runs as a unit test
inside the crate. Drive the CLI through `run`, `run_with_writers` or
`run_with_host`. Results, JSON, exit codes and CLI arguments are unchanged.

#### Required `TrustReport.lifetime_signing`

`TrustReport.lifetime_signing` no longer defaults to `false` when absent, so a
`VerificationBundle` serialized before the field existed no longer
deserializes (``missing field `lifetime_signing` ``). rssig always writes the
field; re-run verification to produce a current report. Output is unchanged.

#### Required `AppxReport.kind`

`AppxReport.kind` no longer defaults to `package` when absent, and `AppxKind`
no longer implements `Default`, so a `VerificationBundle` serialized before
the field existed no longer deserializes (``missing field `kind` ``). rssig
always writes the field; re-run verification to produce a current report.
Output is unchanged.

#### Engine and application packages

The single `rssig` package is now two. Depend on `rssig-engine` for the
library and on `rssig` only for the CLI or its default collaborators. Old to
new paths:

| Before | Now |
|---|---|
| `rssig::{parse, verify, domain, format, log, retrieval}` and the root re-exports (`rssig::TrustStore`, `rssig::verify_pe`, ...) | `rssig_engine::...` (or `rssig::engine::...`) |
| `rssig::retrieval::{HttpCrlSource, MAX_SOURCE_REQUESTS, MAX_SOURCE_URLS, check_public_http_url}` | `rssig::crl::...` |
| `rssig::retrieval::MAX_REQUESTS` (16, used both for a certificate's listed points and the HTTP source's request cap) | `rssig_engine::retrieval::MAX_LISTED_URLS` for the points the strict `crl_distribution_points` accepts (the engine offers a source every listed point, CRL-024); `rssig::crl::MAX_HTTP_REQUESTS`, `MAX_NETWORK_BYTES` and `MAX_POINTS_PER_REQUEST` for the HTTP source's own caps |
| `TrustStore::from_system()`, `from_system_typed()` | `rssig::roots::system_roots()` |
| `TrustStore::add_roots_typed`, `add_crl_typed` | `add_roots`, `add_crl` (removed aliases) |
| none (CLI-internal inspection) | `rssig_engine::inspect::{pe, cms, cab, navx}` |
| feature `rssig/crl-fetch` for `CrlSource` alone | `rssig-engine/retrieval`; `rssig/crl-fetch` adds `HttpCrlSource` |
| `rssig::cli::*` | unchanged (`rssig::cli::command()` was removed later; see [Removed `rssig::cli::command()`](#removed-rssigclicommand)) |

An OS adapter of your own builds its store with
`TrustStore::from_system_roots(ders, errors)`, passing every enumeration error;
any error rejects the whole enumeration. Results, JSON, exit codes and CLI
arguments are unchanged.

#### Earlier changes

Parser, verifier and options entry points retain their public signatures.
`TrustStore::add_roots`, `add_crl` and `from_system` (since replaced by
`rssig::roots::system_roots`; see [Engine and application
packages](#engine-and-application-packages)) now return
`Result<_, TrustLoadError>` instead of `anyhow::Result`, so no public signature
names `anyhow`. Callers using `?` into `anyhow::Error` or `Box<dyn Error>`, or
`.unwrap()`, compile unchanged; callers that named `anyhow::Result` or downcast
the error to `TrustLoadError` now receive it directly and match `kind()` and
`code()` with fallback arms. `VerificationError::from_internal`, which took an
`anyhow::Error`, is no longer public; construct errors with
`VerificationError::new` and `detail`.

`TrustLoadError` and `parse::Error` no longer repeat their causes. Both follow
one formatting contract:

- `{}` (and `to_string()`) is a self-describing summary built from the typed
  classification: `ErrorKind` for `parse::Error` (`unsigned PE`), and kind,
  code and entry position for `TrustLoadError`
  (`invalid CRL encoding in trust input entry 1`).
- `{:#}` is that summary followed by every cause once.
- `source()` walks those same causes, so a reporter that walks sources prints
  each cause once.

Previously `{}` printed the whole chain and `source()` returned that same chain,
so the CLI and any chain-walking reporter printed every cause twice. Use `{:#}`
where the dependency's detail is wanted; `{}` no longer includes it. CLI stderr
for a rejected `--roots`/`--crl` file and for a system-root enumeration failure,
and the `invalid_crl` message for an undecodable fetched CRL, now state each cause
once. JSON `message` and `causes` for parser failures are unchanged, because the
verifier maps the parser's inner causes directly.

`TrustLoadError::source()` is now `None` for `EmptyInput` (empty explicit input or
an error-free empty native store); its summary already states the whole failure.
Previously every `TrustLoadError` returned `Some`, so code that unwraps `source()`
must handle `None`. System-root enumeration lists every native error in one cause
and reports no further `source()`.
TRUST-T001 deliberately tightens silent exclusion/partial-load behavior; correct a
rejected input or explicitly configure a controlled store. No dependency or
native crypto provider is added.
#### CRL sources (`--fetch-crls`; the engine's `retrieval` feature, the application's `crl-fetch`)

`CrlSource` is now asked once per certificate rather than once per URL, and
returns restricted errors. Old to new:

| Before | Now |
|---|---|
| `fn fetch(&mut self, url: &str, max_bytes: usize) -> Result<FetchedCrl, VerificationError>` | `fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError>` |
| one call per listed URL | one call per certificate; `request.distribution_points` lists its URIs |
| `FetchedCrl { bytes, final_url }` | `SourcedCrl::new(bytes).with_url(url).with_final_url(target)` inside `CrlResponse` |
| any `VerificationError` code | `CrlSourceError::new(kind, message)` with `CrlSourceErrorKind::{Denied, Failed, Abort, Unknown}` |
| the engine refused non-HTTP and private URLs | the source decides; `HttpCrlSource` keeps that policy |

A per-URL source migrates by wrapping its old body (`check_public_http_url` is
the application's `rssig::crl::check_public_http_url`, feature `crl-fetch`):

```rust
# #[cfg(feature = "retrieval")]
# mod example {
# use rssig_engine::retrieval::{
#     CrlRequest, CrlResponse, CrlSource, CrlSourceError, CrlSourceErrorKind, SourcedCrl, fetch_each,
# };
# struct PerUrl;
# impl CrlSource for PerUrl {
fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
    Ok(fetch_each(request, |url, max_bytes| {
        // The URIs come from the certificates of the file being verified:
        // screen them before fetching.
        check_public_http_url(url)?;
        let bytes = my_download(url, max_bytes)
            .map_err(|e| CrlSourceError::new(CrlSourceErrorKind::Failed, e.to_string()))?;
        Ok(SourcedCrl::new(bytes))
    }))
}
# }
# // STAND-IN, NOT A SCREEN: it accepts every URL. Use the application's
# // `rssig::crl::check_public_http_url`, which the engine's doc test cannot
# // name; the `rssig` package's doc tests pin its signature to this one.
# fn check_public_http_url(_: &str) -> Result<(), CrlSourceError> { Ok(()) }
# fn my_download(_: &str, _: usize) -> std::io::Result<Vec<u8>> { Ok(Vec::new()) }
# }
```

Return the response `fetch_each` built, or edit it in place (`response.failures.push(..)`).
What it read of the later over-cap bodies of a request (CRL-062) is kept in the
response, so a response rebuilt with `CrlResponse::new()` from its bodies and
failures, or merged into another, leaves that behind, and a revoking CRL that
was such a body is then no evidence (CRL-T120).

A source that holds a body back and reports it as a failure for a limit of its
own (a replay past its allowance, a body over the request's room, a response
past 64 bodies) calls `response.note_unread_body(request, &body)` on the response
it returns: the engine reads the body's CRL envelope for `request.issuer`, and keeps
what it claims, so a body that may be
the issuer's revoking CRL is not no evidence because the source would not return
it (CRL-062, CRL-T118); `response.unread_bytes()` is how many bytes were read so.
`HttpCrlSource` does this for every kept body of the request's points that the
call did not return.

**The source now owns the transport policy.** Before, the engine refused
non-HTTP and private URLs before calling `fetch`. Now a source is passed every
listed URI that passes input hygiene (no control characters, whitespace or
credentials, and it parses as a URL), including `file:` URLs and addresses
such as `http://169.254.169.254/`. A source that fetches by URL must screen
them: `rssig::crl::check_public_http_url` applies the built-in source's
URL policy and returns a `Denied` error to pass on. It checks the URL only;
your HTTP client must also refuse nonpublic DNS answers and re-check redirect
targets, as `HttpCrlSource` does.

**More private-use names are denied (CRL-T018).** `check_public_http_url` and
`HttpCrlSource` now also deny, before resolving, a host ending in the whole
label `intranet`, `private`, `corp`, `home`, `lan` or `localdomain`, as they
already did `local` or `internal` (CRL-037). A custom source that calls
`check_public_http_url` now gets `Denied` for these hosts and no longer fetches
them, even where your DNS resolves them to a public address; supply such a CRL
locally instead.

**Reusing answers is the source's (CRL-T041).** The engine asks about every
certificate that lacks a usable CRL, with every point it lists. Before, it
skipped a certificate with no new point whose issuer name, authority key and
CA role were already asked about, and left out of `distribution_points` a URL
offered for an earlier certificate (recording that URL's earlier failure
itself). Now a source sees each repeat: one that wants to answer it without
new work keeps its own cache for the verification (reset in
`begin_verification`) and returns the same body or failure, as `HttpCrlSource`
does; one without a cache gets one more call per such certificate. A request
may carry no point at all (a certificate that lists none), and a source should
not count such a call against a request cap: `HttpCrlSource` counts a call at the
first point it fetches, and past its cap answers that point with an `abort`.

**Reusing a source.** The engine calls `CrlSource::begin_verification()` once
at the start of each verification that may ask the source. `HttpCrlSource`
uses it to start its allowances (64 source requests, 64 distinct URLs, 16 HTTP requests, 32 MiB,
16 MiB of kept bodies returned again, 30 seconds from its first fetch) and its memory of each
URL's outcome afresh, so one instance can serve many files; the CLI makes one for each file.
The engine counts no requests to a source (CRL-039), so a source of your own
that wants a cap enforces it, and reports the call past it as `abort`. One that
keeps per-verification allowances should do the
same; the default does nothing, and a source that delegates to another must
forward it. A DNS timeout that used the lookup's whole five-second wait closes the built-in
source for good, whatever a later verification does; one cut short by the
verification's deadline spends only that verification (the fourth such lookup
of a source closes it too).

Results: missing evidence is `revocation_unknown` (with each problem in
`crl_retrieval.failures`) or `crl_fetch_aborted` when an aborted source left a
certificate without a CRL unasked or cut its request short (CRL-047);
`crl_fetch_denied` and `crl_fetch_failed` are no longer results.
Since LIMIT-T004 the engine's retrieval limits are no longer results either:
`resource_limit_exceeded` with `details.resource` `retrieval_trust_bytes`
(supplied roots and CRLs over the 32 MiB the store retains),
`crl_response_entries` or `retrieval_crl_artifacts` appears only as an entry
in `crl_retrieval.failures`, and the result is the verifier's with the
evidence held (`revocation_unknown` in `limit-002-65-fetched-crls-are-not-loaded`). Only a
65th report (LIMIT-003), a ninth CRL signer (LIMIT-011) or a CRL signature check
past 1,024 (LIMIT-012) still ends a run with `resource_limit_exceeded`.

Report types (`rssig_engine::domain`), Rust and JSON:

| Before | Now |
|---|---|
| `CrlRetrievalArtifact.url: String`, always in JSON | `Option<String>`, omitted from JSON when absent: a source may answer by certificate or issuer, without a URL, and a URL that names none of the request's points is not recorded, and one naming a point by a withheld spelling is recorded as the point as listed (CRL-055, CRL-096) |
| `CrlRetrievalArtifact.final_url: String`, always in JSON | `Option<String>`, omitted when absent; equals `url` unless the source reported a redirect, and absent when the reported target is withheld (credentials, whitespace or control characters), or when the body names no `url` (CRL-097) or one none of the request's points normalize to (CRL-096); a target that is a withheld spelling of the body's own point is no redirect and is recorded as `url` (CRL-097) |
| `CrlRetrievalArtifact.url` and `final_url` absent for a body that named a point by a spelling failing screening; a `final_url` that respelled the body's own point by a spelling failing screening dropped | `url` is the point as listed, and such a `final_url` is recorded as `url` (no redirect) (CRL-055, CRL-097) |
| `CrlRetrievalFailure.url` absent for a failure or rejected body that named a point by a spelling failing screening (whitespace or control characters), and such a rejected body counted with the entries about no point | The point as listed, and the rejection bounded with the entries about points (`details.about` `points` on the count entry); one after an entry for the point for the same certificate is a repeat and is not listed, except a source's first abort (CRL-055) |
| `fetch_each` kept a `url` its closure set on a body or failure | Each answer is under the point it was fetched for: a body's other `url` becomes its `final_url` when the closure set no `final_url`, the URL passes screening and it does not normalize to the point, and a failure's is replaced (CRL-097) |
| (none) | `CrlRetrievalArtifact.certificate_sha256: Option<String>`: the certificate the CRL was asked for |
| (none) | `details.certificates_with_expired_crl` on `crl_expired`, `crl_not_yet_valid`, `invalid_crl`, `revocation_unknown` and `certificate_revoked`: certificates whose only CRLs have expired; a `CrlSource` is asked about them |
| (none) | `details.certificates_with_replaceable_crl` on `crl_not_yet_valid`, `invalid_crl`, `revocation_unknown` and `certificate_revoked`: certificates whose only CRLs are unusable for another reason a source's CRL could replace; a `CrlSource` is asked about them |
| `CrlRetrievalReport { artifacts }` | adds `failures: Vec<CrlRetrievalFailure>`, omitted from JSON when empty; each names its certificate, URL, code and `source_error` kind |

A consumer that read `artifact.url` as a string handles its absence:
`artifact.url.as_deref().unwrap_or("(by certificate)")`.

These pre-1.0 APIs may evolve in future releases; future breaking changes must
include migration notes. The [compatibility conventions](compatibility.md) say which
changes are additive, how to read report JSON and enums across versions, and
what 1.0 freezes. Do not depend on private adapter layout, exact
allocation counts beyond the documented measurement, enum numeric values, or
human-readable error strings.


## Shared verification without std (LIB-T009)

<!-- x-release-please-start-version -->
Use `rssig-engine = { version = "0.5.0", default-features = false, features = ["verify-core"] }`
for shared verification with `core + alloc`. The engine's `verify` feature (its
default) adds every format and `std`. Add `msi` or `appx` to `verify-core`
independently to enable those host adapters.
<!-- x-release-please-end -->

The core verifies PE, CAB, NAVX, PowerShell hash/XML comments, WSH (including
WSF XML), and RDP. It includes CMS signatures, nested signatures, PE page hashes,
RSA PKCS#1 v1.5, P-256/P-384, SHA-256/384/512, opt-in SHA-1 content digests,
RFC 3161 and PKCS#9 timestamps, configured certificate paths, and local CRLs.
The existing algorithm, format and verification limits remain in force. This is
verification, not parser-only support, and does not claim Windows policy parity.

Call `TrustStore::add_roots`/`add_crl` with DER/PEM bytes and construct
`VerifyOptions::trusted(&store, unix_seconds)`. These APIs never read files,
load platform roots, fetch revocation data, or read a clock. An empty root store
and unknown revocation status still fail closed. Integrity-only verification
remains an explicit policy: the result's policy has `trust` `PolicyTrust::None`,
and the result warns `Warning::TrustNotChecked`.

### Dependency and std inventory

| Area | Core boundary |
| --- | --- |
| Crypto/CMS | RustCrypto hashes, RSA, ECDSA, DER/X.509; owned data uses `alloc`. No RNG or OS entropy is needed for verification. |
| Trust/CRLs | rssig's path builder and CRL reader, and rustls-pki-types with defaults disabled, use `alloc`; webpki is compiled only by the test-only features (CRL-T093). The RustCrypto algorithm adapter remains the only crypto backend. `Duration` and `Cell` come from `core`. A `TrustStore` shares its roots and CRLs through `alloc::sync::Arc`, so that a verification's path searches read each once (LIMIT-T029); that needs a target with atomic pointers, which `thumbv7em-none-eabi` is. |
| Timestamps | Pure DER parsing, digest/signature checks and caller-supplied Unix seconds. No clock or time-zone integration. |
| Reports/errors | Serde and serde_json use `alloc`; strings, vectors, maps and boxes come from `alloc`, and a result's shared certificates and certificate lists from `alloc::sync::Arc` (LIMIT-T037, LIMIT-T039), which the trust store needs already. File/path report wrappers require `std`. Domain codes, stages and JSON fields are unchanged. |
| Dispatch | Bytes and optional UTF-8 filename hints require no filesystem. CLI path-extension handling lives in the application's `src/cli/verify.rs`. Disabled MSI/AppX dispatch returns `configuration` at `configuration`, never a successful integrity report. |
| MSI/AppX | CFB and ZIP/DEFLATE package adapters remain behind `msi`/`appx`, each enabling `std`. |
| Host | CLI filesystem I/O and clocks, path-based command reports, and optional native-root enumeration stay outside the alloc-only feature graph. |

RSA defaults are disabled; only SHA-2 and integer representation support are
selected. ECDSA enables `ecdsa`, `alloc`, and `pkcs8`, without default ECDH/PEM
features. Hash defaults are disabled. PEM root and CRL decoding is rssig's own
reader over alloc-only base64ct (TRUST-009), so no product build compiles
pem-rfc7468 (a [repository check](testing.md#repository-checks) fails if one
does). Fixture builders and tests enable RSA, P-256 and X.509 PEM through
dev-dependencies; they are not part of the core target graph. The resolved lock
file removes unused HKDF. Neither normal nor bare-metal dependency graphs contain
OpenSSL, ring, aws-lc, or native certificate validation.

Pinned RustCrypto DER/SPKI/signature error versions implement `Error` only under
`std`. The internal compatibility boundary keeps their original causal errors
on host builds and their Display messages on alloc-only builds. Public typed
verification errors, stages, details and outer causal context remain available;
dependency-specific nested causes are not promised identical across features.

### Evidence and limits

`cargo clippy --locked -p rssig-engine --lib --no-default-features --features verify-core --target
thumbv7em-none-eabi -- -D warnings` compiles the verifier on a target without
`std`, without host/dev-dependency feature unification. CI runs this alongside
`cargo test --locked -p rssig-engine --no-default-features --features verify-core`, which executes
the shared code on the host using committed inert artifacts, fixed time, explicit
roots and local CRLs. `engine/tests/verification_core.rs` checks supported containers,
both timestamp types, trusted and revoked chains, image/timestamp tampering,
the serialized policy's trust and revocation, and disabled package dispatch. The portable
`policy-007-trusted-pe` case and named CLI test check the same public verification options.
Existing fixture bytes and manifest provenance are reused unchanged.

This is bare-metal compilation plus host execution, not execution on a device.
An embedding application must provide an allocator and panic/runtime integration;
resource use and execution on a constrained device have not been measured.
MSI/AppX verification and native roots are not claimed to work without `std`.

## Shared interfaces and packaging (LIB-T010)

The [architecture reassessment](library-architecture.md) records the shared
interfaces, alternatives and extraction coupling (LIB-T010), and the split into
the `rssig-engine` and `rssig` packages at the host boundary. The
engine keeps its feature-separated parser and verifier in one package; `no_std`
parsing and verification depend on `rssig-engine` alone.

Verification calls, including parsed-container APIs, share one [count of 64
reports](verification-budgets.md#the-count-of-reports) across signers, timestamps and bundle children.
The 65th is a typed failure without a partial success verdict.

The engine's optional `retrieval` feature adds `retrieval::CrlSource`,
distribution-point discovery, and `verify_with_crl_source`; it has no
transport. The application's `crl-fetch` feature adds the default source,
`rssig::crl::HttpCrlSource`. The CLI includes both and opts in through
`--fetch-crls`; existing verify APIs remain offline. See [provider and network
policy](crl-retrieval.md).

`rssig::cli::Host::with_system_roots` replaces the operating system's root
listing for an embedder of the in-process CLI (TRUST-T004). The listing,
`rssig::cli::SystemRootListing`, returns the roots found, as DER, and the errors
met, each as its `Display`. `verify` calls it only when it uses system roots
(neither `--no-system-roots` nor `--integrity-only`) and hands both to
`TrustStore::from_system_roots`, as it does the built-in listing, so an error,
an empty listing or a root that does not load stops the command with exit 2
before any file is verified (TRUST-005); the message is the built-in
listing's ("system root enumeration failed: N native loading errors", "empty
system root store"), whichever listing failed. `Host` is `#[non_exhaustive]`,
so the new field changes no existing caller.

`rssig_engine::log::Logger` is an optional, caller-injected diagnostic sink, supplied
through `verify::Verifier` or `cli::Host`. Nothing is logged without one, and
`VerifyOptions` and the existing entry points are unchanged. See [injected
logging](logging.md).
