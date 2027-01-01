# rssig

Verify Windows PE, MSI/MSP, CAB, NAVX, PowerShell, Windows Script Host, and MSIX/AppX Authenticode signatures and signed RDP
settings on macOS and Linux with a Rust CLI. PE/MSI/CAB/NAVX/PowerShell/WSH/MSIX hashing, CMS signatures, certificate chains, timestamps, and CRLs
use pure Rust. The OS supplies root certificates only. OpenSSL is not required.

This project is **vibe coded** with AI assistance and developed through local
fixtures, a portable JSON specification, and native Rust tests. It is inspired by
[jsign](https://github.com/ebourg/jsign) and
[relic](https://github.com/sassoftware/relic), whose source code, with
[osslsigncode](https://github.com/mtrojnar/osslsigncode)'s, serves as the
reference for how each Windows format is parsed, hashed and signed. OpenSSL and
Bouncy Castle source serve as the reference for CMS, CRL and certificate
behavior.
[rcodesign](https://github.com/indygreg/apple-platform-rs/tree/main/apple-codesign)
also informs the project's design discussions. The library boundary follows
[authenticode-rs](https://github.com/google/authenticode-rs): borrowed PE/CAB/NAVX containers, CMS
inspection, and digest input are usable without host integrations. These projects are not runtime
dependencies, and this attribution does not imply their endorsement or verified
compatibility.

Project terms (policy, rule, decision, spec) are defined in the
[glossary](docs/glossary.md); the reasons behind pinned results are in the
[decision indexes](docs/decisions.md).

## Comparison with other tools

This comparison covers **verification only**, based on source snapshots reviewed
on 2026-10-28. File-digest matching, cryptographic signature validity, certificate
trust, and revocation are separate checks. A tool's `Valid` result does not
necessarily establish a trusted publisher.

| Tool / library | Verification implementation | Scope and differences |
| --- | --- | --- |
| **rssig** | Pure Rust with RustCrypto; OS used only for roots | Windows artifacts on macOS/Linux: PE, MSI/MSP, CAB, NAVX, PowerShell/XML, WSH, RDP, AppX/MSIX packages/bundles, and the signature of a security catalog. Checks CMS, configured-root trust, signer/TSA EKUs, timestamps, and supplied CRLs. JSON reports explicit integrity-only or revocation-disabled modes. Opt-in bounded HTTP CRL retrieval; no AIA retrieval, OCSP, or catalog membership. |
| [authenticode-rs / authenticode-tool](https://github.com/google/authenticode-rs) | Rust `no_std` parsing/hashing library; inspection CLI | PE digest computation, signature parsing, and certificate extraction. No CMS public-key verification, trusted-chain validation, or timestamp/revocation verification workflow. Hosted under Google, but explicitly not an official Google project. |
| [authenticode-parser 0.5.0](https://docs.rs/authenticode-parser/0.5.0/authenticode_parser/) | Rust bindings to Avast's C/OpenSSL engine | PE digest, CMS, nested-signature, and timestamp cryptographic checks. Chains are reconstructed without validating trust; `Valid` does not mean trusted. `parse()` leaves file-digest comparison to the caller; `parse_pe()` includes it. |
| [cross-authenticode](https://github.com/secana/cross-authenticode) | Rust PE library | `verify()` compares the computed PE digest with the embedded digest. It does not verify CMS public-key signatures, certificate trust, timestamps, or revocation. |
| [rsigncode](https://github.com/divvun/rsigncode) | Rust PE tool with CMS verification | Checks PE digests and CMS signatures, including immediate nested signatures. Trust checking is optional and uses a limited certificate-signature walk; timestamp verification has binding/trust gaps. No implemented CRL validation path found. |
| [pe-sign](https://github.com/0xlane/pe-sign) | RustCrypto RSA with a custom chain verifier | PE digest and RSA/CMS checks; bundled or explicit CA certificates and automatic AIA retrieval. Lacks full path checks, timestamp validation in normal verification, and revocation checks. Inspected source uses `std`; CLI invalid statuses do not produce failure exits. |
| [verifysign](https://docs.rs/verifysign/1.0.1/verifysign/) | Native WinTrust on Windows; Apple Security code-signing services on macOS | Native file/process verification, including Windows system catalogs. macOS support verifies Apple code signatures, not Windows Authenticode. No Linux support. Revocation is configurable and disabled by default. |
| [Jsign](https://github.com/ebourg/jsign) | Java / Bouncy Castle | Broad Windows format handlers. **8.0 development** adds file/CMS integrity, PKIX trust, and timestamp verification; this verifier is not a 7.6 feature. Uses different trust-anchor and timestamp rules; inspected verification rules leave revocation disabled. |
| [Relic](https://github.com/sassoftware/relic) | Go cryptography and X.509 | Broad package verification, including PE/MSI/CAB/AppX, PowerShell, catalogs, and detached inputs. Checks CMS, timestamps, and chains; inspected CLI uses any primary-signer EKU and adds no CRL/OCSP checks. Low-level Authenticode APIs leave chain validation to callers. |

See the [detailed comparison](docs/comparison.md) for exact revisions, source
references, behavior differences, and remaining rssig gaps. These are source-level
findings, not a shared-corpus benchmark, security audit, or validation of Windows
policy equivalence.

## Rust parsing and verification APIs

The repository is a Cargo workspace of two packages. `rssig-engine`
(`engine/`) is the engine: pure parsing, inspection and verification logic over
caller-supplied bytes, roots, CRLs, time and policy, with injected
collaborators (a `CrlSource`, a `Logger`). `rssig` (the root) is the
application: the CLI and its defaults, the HTTP CRL source
(`rssig::crl::HttpCrlSource`) and OS root enumeration
(`rssig::roots::system_roots()`). See [code responsibilities](docs/architecture.md).

`rssig_engine::parse` exposes the untrusted structures of every supported format for inspection.
`rssig_engine::verify` performs integrity, timestamp, trust, and revocation checks;
crate-root verification functions are also available.

Use the parser without the standard library or verification dependencies:

<!-- x-release-please-start-version -->
```toml
rssig-engine = { version = "0.4.0", default-features = false }
```
<!-- x-release-please-end -->

This build requires `core + alloc`. The engine's default `verify` feature is the
full verifier with caller-supplied roots and CRLs; it requires `std` but
includes no Clap, network or native-root enumeration. For OS roots, depend on
`rssig` with `default-features = false, features = ["system-roots"]` and call
`rssig::roots::system_roots()`. The `rssig` package's default features build
the complete CLI.

```rust
use rssig_engine::{Verification, VerificationError};
use rssig_engine::parse::{Pe, SignedData};
use rssig_engine::verify::{VerifyOptions, verify_parsed_pe};

fn inspect_and_verify(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
) -> Result<Verification, VerificationError> {
    let pe = Pe::parse(bytes)?;
    let cms = SignedData::parse(pe.signature()?)?;
    // These are unverified metadata, including unfamiliar algorithm OIDs.
    let _content_type = cms.content_type();
    let _certificates = cms.certificate_choices();
    // A rejected file is a `Rejection`; `?` keeps its error.
    let verification = verify_parsed_pe(pe, options)?;
    for signature in verification.verified() {
        // Objects: the signer, its path and its timestamp.
        let _subject = signature.signer().subject().display;
    }
    Ok(verification)
}
```

Construct policies with `VerifyOptions::trusted(&store, unix_seconds)` (revocation
required), `trusted_with_revocation` (explicit revocation selection), or
`integrity_only(unix_seconds)`. Constructors require time, disable SHA-1 by
default, and never load system roots or read the clock.

A verify function returns `Ok(Verification)` for an accepted file and
`Err(Rejection)` for a rejected one; a `Verification` gives every signature
with its signer, path and timestamp as certificate objects, and
`Verification::answer` what `rssig verify` prints of it
([the verification result](docs/library.md#the-verification-result)).
Parser failures use `parse::Error` and its typed `ErrorKind`; a `Rejection`
holds a `VerificationError`. The `From` conversions let `?` bridge all three
while preserving the CLI error codes and diagnostics. `Pe::authenticode_chunks()`
borrows the image bytes in digest order for a caller-supplied hasher.
`SignedData::signer_infos()` borrows the signer encodings without allocating
on access. Parsing and hashing alone do not authenticate a signature.

Public parsers cover signed PE/CAB/NAVX, CMS, PowerShell/XML comments,
WSH scripts, and scoped RDP settings. WSF requires the optional `xml` feature.
MSI/MSP and AppX structural parsers use the optional `msi` and `appx` features,
which require `std` without enabling verification. They expose canonical hash
inputs and reusable parsed-package verification; see the [library notes](docs/library.md).
The CLI can inspect PE, CMS, CAB, and NAVX structures without verifying them:

```sh
rssig parse application.exe
rssig parse --format cms signature.p7s
```

Inspection always includes bounded nested-signature and timestamp metadata.
Parsed time assertions remain unverified; JSON explicitly reports
`verification_performed: false`. Signed PE
is the default; standalone CMS requires `--format cms`. This command does not
accept trust or verification policy flags. The CLI requires `std`; the base parser does not.
See [the module responsibility map](docs/architecture.md) and
[the library boundary and compatibility notes](docs/library.md), including
opaque certificate reporting and fractional timestamp precision.
Embedders can receive verification diagnostics through an [injected
logger](docs/logging.md); the engine and the `rssig` binary log nothing by default.

## Windows file formats

This checklist tracks Windows Authenticode files and related signed settings in
the project's scope; it is not an inventory of every Windows file extension.
Formats marked ✅ are implemented. When a format is added, its row moves to the
supported list with a green check.

### Supported

| Status | Format | Extensions | Coverage |
| --- | --- | --- | --- |
| ✅ | PE images | `.exe`, `.dll`, `.sys`, and other PE32/PE32+ files | Embedded Authenticode signatures, image/page hashes, nested signatures, timestamps, trust, and CRLs. |
| ✅ | Windows Installer package | `.msi` | CFB v3/v4 package signatures and package/extended metadata hashes. See [MSI support](docs/msi.md). |
| ✅ | Windows Installer patch | `.msp` | Embedded signature verification using the MSI SIP, including transform storages and cabinet streams. No original MSI required. See [MSP support](docs/msi.md#msp-patches). |
| ✅ | Dynamics extension | `.navx` | Embedded NAVX Authenticode signatures. See [NAVX support](docs/navx.md). |
| ✅ | Cabinet archive | `.cab` | Standard-reserve single-volume CAB signatures. See [CAB support](docs/cab.md). |
| ✅ | PowerShell scripts and data | `.ps1`, `.psm1`, `.psd1` | Hash-comment Authenticode signatures. See [PowerShell support](docs/powershell.md). |
| ✅ | PowerShell XML | `.ps1xml` | XML-comment Authenticode signatures (not XMLDSig). See [PowerShell XML support](docs/powershell-xml.md). |
| ✅ | Windows Script Host scripts | `.vbs`, `.vbe`, `.js`, `.jse`, `.wsf` | VBScript/JScript comment blocks and WSF signatures; encoded scripts are hashed as stored. See [WSH support and encoding limits](docs/wsh.md). |
| ✅ | Remote Desktop settings | `.rdp` | Detached CMS signatures over the supported scoped settings. See [RDP support](docs/rdp.md). |
| ✅ | Single AppX/MSIX packages | `.appx`, `.msix` | Embedded package signature, package digests, block map, and Publisher binding. See [AppX/MSIX support](docs/appx.md). |
| ✅ | AppX/MSIX bundles | `.appxbundle`, `.msixbundle` | Bundle signature and manifest, plus every embedded application's or resource package's signature, identity, digests, timestamps, trust, and CRLs. See [bundle limits](docs/appx.md#bundles). |
| ✅ | Security catalogs | `.cat` | The catalog's own signature, with a warning that no file was checked against it. See [the catalog decisions](docs/cat-decisions.md). |

### Not implemented

| Format | Extensions | Notes |
| --- | --- | --- |
| Files listed in a catalog | any, with its `.cat` | Verification of a file through the catalog that lists it. |
| Detached Authenticode sidecars | `.sig`, `.p7s` with the signed file | Generic detached signature inputs beyond the RDP-specific verifier. |

`Report.wer` files are Windows Error Reporting metadata, not a separate
Authenticode file format, so they are not on this verification checklist.

```sh
cargo build --release --locked

# System roots and explicit current CRLs for every issuer in the chain.
rssig verify application.exe --crl issuer.crl --crl root-issuer.crl

# Discover and retrieve direct CRLs over bounded public HTTP (opt-in).
rssig verify application.exe --fetch-crls

# Explicit test/private roots, with revocation disabled and reported as such.
rssig verify application.exe --no-system-roots --roots roots.pem --no-revocation

# Mathematical signature and image integrity; certificate trust is not claimed.
rssig verify application.exe --integrity-only

# Accept a dual-signed file when its primary or a nested signature verifies;
# by default every signature must. The JSON names the policy and lists every
# signature, verified or failed.
rssig verify application.exe --crl issuer.crl --signatures any

# Add to the JSON of a file that verifies, as PEM, each certificate of its
# signatures once and each CRL the verification held.
rssig verify application.exe --crl issuer.crl --include certificates --include crls

# Also require a timestamp certificate's EKU to be critical, as RFC 3161 does;
# by default it needs only to hold timeStamping alone.
rssig verify application.exe --crl issuer.crl --require-critical-tsa-eku

# Allow a legacy (pre-RFC 3161) Authenticode timestamp that carries the signed
# contentType id-data, as Microsoft's legacy timestamps do; by default any
# contentType in a countersignature is rejected. A SHA-1 signature also needs
# --allow-sha1.
rssig verify application.exe --crl issuer.crl --allow-countersignature-content-type

# MSI packages use the same trust and revocation policy.
rssig verify installer.msi --no-system-roots --roots roots.pem --crl issuer.crl

# MSP patches are verified independently, without the original MSI.
rssig verify update.msp --no-system-roots --roots roots.pem --crl issuer.crl

# CAB archives use the same trust, timestamp, and revocation policy.
rssig verify archive.cab --no-system-roots --roots roots.pem --crl issuer.crl

# PowerShell scripts/modules/data files share the same trust policy.
rssig verify script.ps1 module.psm1 data.psd1 --no-system-roots --roots roots.pem --crl issuer.crl

# PowerShell XML uses XML-comment signature blocks.
rssig verify types.ps1xml --no-system-roots --roots roots.pem --crl issuer.crl

# RDP signatures cover selected settings; JSON distinguishes unsigned settings.
rssig verify connection.rdp --no-system-roots --roots roots.pem --crl issuer.crl

# Single MSIX/AppX packages include package, block-map, and publisher checks.
rssig verify app.msix --no-system-roots --roots roots.pem --crl issuer.crl

# Bundles also verify every embedded application and resource package.
rssig verify app.msixbundle --no-system-roots --roots roots.pem --crl issuer.crl

# Run native tests and the JSON specification through the CLI library.
cargo test --locked

# Run the same tests with coverage; write Cobertura XML and openable HTML.
make coverage
```

Verification results are JSON on stdout, including per-file verification errors.
The [compatibility conventions](docs/compatibility.md) say how to tell parse-only,
integrity-only, revocation-disabled and trusted results apart, how to read the
JSON across versions, and what 1.0 freezes; before 1.0 nothing is frozen.
Argument and configuration errors are plain text on stderr; help and version
are plain text on stdout. Exit codes are 0 for success, 1 for failed verification,
and 2 for invalid configuration or arguments, or when the output cannot be
written or flushed, or when stdout is closed or not open for writing at start on Linux and macOS (one line on stderr, best effort, says which stream failed and why). `verify` accepts multiple files.
`--time UNIX_SECONDS` fixes the
validation time for reproducible tests; otherwise the current time is used.

The result of a file that verifies is an answer: the policy it was judged
under, every signature with the digests it signs, its signer and certificate
path by subject and SHA-256, its timestamp, and warnings for what qualifies
it, such as trust or revocation that was not checked. It holds no certificate
or CRL unless `--include` asks for them; `rssig parse` prints the decoded fields of
the certificates of a PE, CAB, NAVX or CMS file. The [output contract](docs/cli.md#output-contract) describes
every member. Failed verification reports and nested errors use the RFC 9457 Problem
Details data model: `type`, `title`, and `detail`, with existing error codes,
stages, messages, structured details, and causes retained as extensions. CLI
output omits HTTP `status`; process exit codes keep their existing meaning.
See [the error contract and problem type registry](docs/problems.md). The public
Serde types are in `engine/src/domain.rs`. Example error object:

```json
{
  "type": "https://github.com/goatwu1993/rssig/blob/main/docs/problems.md#image_digest_mismatch",
  "title": "PE image digest mismatch",
  "detail": "PE image digest mismatch (file was modified)",
  "code": "image_digest_mismatch",
  "stage": "image_digest",
  "message": "PE image digest mismatch (file was modified)",
  "details": {"digest": {"algorithm": "sha256", "expected": "...", "computed": "..."}},
  "causes": ["PE image digest mismatch (file was modified)"]
}
```

The fixture suite covers good/bad PE and MSI signatures, image/page digest tampering,
nested signatures, timestamp binding and EKU, expiry, trust roots, and CRLs.
See [the negative fixture coverage](docs/mismatch-fixtures.md) for isolated
CMS, timestamp, certificate, and algorithm mismatch cases.
See [MSI support and fixture provenance](docs/msi.md) for container hashing,
extended metadata, format-specific JSON fields, and limits.
See [docs/testing.md](docs/testing.md) for the TDD workflow and
[tests/cases.json](tests/cases.json) for the portable CLI specification and
[tests/cli](tests/cli) for individually named Rust regressions.
See [CAB support and fixture provenance](docs/cab.md) for supported layouts,
hashing, and CAB JSON fields.
See [PowerShell support and fixture provenance](docs/powershell.md) for encodings,
text hashing, signature-block limits, and script JSON fields.
See [PowerShell XML support](docs/powershell-xml.md) for `.ps1xml` signature blocks
and its BOM-less ASCII / BOM-marked Unicode encoding rules.
See [RDP support and fixture provenance](docs/rdp.md) for signed-setting coverage,
canonicalization, and trust limits.
See [MSIX/AppX support and provenance](docs/appx.md) for ZIP limits, block maps,
manifest publisher binding, and optional embedded catalog reporting.
See [testing and coverage](docs/testing.md) for the testable Clap interface,
Cobertura XML, and HTML reports.
See [fuzzing](docs/fuzzing.md) for the optional cargo-fuzz targets and how to run them.
See [release support](docs/release.md) for the minimum supported Rust version,
tested targets and features, packaged-crate contents and the release checklist.

This is an initial verifier, not a Windows trust-policy replacement. It requires
embedded certificates and either supplied CRLs or explicit `--fetch-crls`;
AIA downloads and OCSP are not implemented. Signers with the lifetime-signing EKU
are validated at the validation time rather than their timestamp; configured root
validity is not evaluated at the signing time, and revocation is, in part, only
for a timestamped signer's own certificate revoked later for a reason that
states no compromise (TIME-015), or a TSA's, for one of the four reasons RFC
3161 section 4 keeps, unspecified included (TIME-017). See
[validation time](docs/validation-time.md) and the
[time decisions](docs/time.md) for the recorded decisions. System
root sets can differ from Windows publisher roots, and the native root loader follows its platform's trust settings. Use explicit
roots for controlled publisher policies. [Root/CRL loading](docs/trust-loading.md)
is atomic: unsupported anchors, malformed bundles and partial native enumeration
reject configuration; exact DER duplicates are deduplicated. Loading a CRL does
not authenticate it. See [docs/boundaries.md](docs/boundaries.md) for supported algorithms
and additional compatibility limits. GitHub Actions runs formatting, Clippy,
and Rust tests on Linux, and the Rust tests on macOS daily (every push to main and
every pull request type-checks the macOS build from Linux). A coverage job publishes Cobertura XML and
openable HTML reports. External signing tools are not required for CI.

CLI input, trust-file, batch, and retained-report growth is bounded. See
[host limits](docs/host-limits.md) for defaults and options to lower them.

Opt-in [CRL retrieval](docs/crl-retrieval.md) discovers distribution points after
signature/trust checks and authenticates fetched evidence in the Rust verifier.
The initial built-in transport supports bounded public HTTP, not HTTPS or LDAP.

## Security

rssig is pre-release, AI-assisted and has had no independent security review;
its tests and coverage are not an audit or certification, and it does not
reproduce Windows trust policy. Report a vulnerability as
[SECURITY.md](SECURITY.md) says, which also lists the supported versions and
what counts. The [security review](docs/security-review.md) records the
evidence that exists, what does not, and where an independent reviewer should
start.

## License

rssig is licensed under the [Apache License, Version 2.0](LICENSE). Third-party
attribution for referenced projects and borrowed test fixtures is in [NOTICE](NOTICE).
