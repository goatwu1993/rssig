# Code responsibilities

rssig is a Cargo workspace of two packages, one per layer. The engine decides;
the application supplies what the engine leaves to its caller.

| Package | Path | Owns | Never does |
| --- | --- | --- | --- |
| `rssig-engine` | `engine/` | Parsing, hashing, CMS, certificate paths, timestamps, revocation, reports and error codes; the policy options (`VerifyOptions`, `RevocationPolicy`) and the collaborator interfaces (`retrieval::CrlSource`, `log::Logger`) | Read files, the clock, the environment or the network; enumerate OS roots; choose a default policy or host limit |
| `rssig` | `./` | The CLI (argv, files, clock, streams, exit codes), host input and report limits, the default policy the CLI builds from its flags, and the default collaborators: `crl::HttpCrlSource` and `roots::system_roots` | Parse, hash or verify anything itself |

The dependency is one-way: `rssig` depends on `rssig-engine`, never the
reverse, so nothing in the engine can reach an application default. The
application re-exports the engine as `rssig::engine` so an embedder of the CLI
can name the types it injects. A library that brings its own roots, CRLs and
clock depends on `rssig-engine` alone.

## Constraints

The reasons are the `ARCH-` entries ([architecture-decisions.md](architecture-decisions.md)).

| Subject | Rule |
|---|---|
| parsing, hashing, CMS, signatures, paths, timestamps, revocation | pure Rust, with RustCrypto primitives behind our adapter. Never OpenSSL (system or vendored), ring, aws-lc, WinVerifyTrust, native validation or a subprocess crypto tool, in either package ([ARCH-002](architecture-decisions.md#arch-002-all-cryptography-is-pure-rust-in-rssigs-process)) |
| path building and CRLs | rssig's own builder (`engine/src/trust/rssig_path/`) and reader (`engine/src/trust/rssig_crl.rs`). rssig alone decides revocation, in the path callback ([ARCH-001](architecture-decisions.md#arch-001-rssig-builds-paths-and-reads-crls-with-its-own-code-and-webpki-only-checks-it-in-tests)) |
| webpki | test-only: the test features run it beside both, and fail on a difference that is not a [predicted difference](glossary.md). No product build compiles it ([ARCH-001](architecture-decisions.md#arch-001-rssig-builds-paths-and-reads-crls-with-its-own-code-and-webpki-only-checks-it-in-tests)) |
| the OS | may supply root certificates only: `rustls-native-certs`, in `src/roots.rs`. The engine gets roots and errors through `TrustStore::from_system_roots`, rejects a partial enumeration and validates each root |
| trust anchors | Trust anchors must come from the configured root store. Embedded certificates are untrusted candidates. A mathematically valid signature alone is not a trusted signature |
| doubt | Fail closed for malformed/unsupported data and unknown revocation status. Any integrity-only or revocation-disabled mode must be explicit and reflected in JSON. An unsupported policy is documented |
| `anyhow` | internal only: a public boundary returns rssig's error types, or `std` and `core` ones |
| CRL fetching | a new request, URL, time or transport limit goes in `HttpCrlSource`, never in `Retrieval` ([crl-retrieval.md](crl-retrieval.md#where-the-engine-ends-and-the-application-begins), CRL-039, CRL-092, [ARCH-003](architecture-decisions.md#arch-003-the-engine-decides-from-what-it-is-given-and-the-application-does-the-io)) |
| a default | goes in the application, with an interface in the engine ([ARCH-003](architecture-decisions.md#arch-003-the-engine-decides-from-what-it-is-given-and-the-application-does-the-io)). One that would accept a legacy feature is an option instead ([ARCH-006](architecture-decisions.md#arch-006-each-feature-only-legacy-signatures-carry-has-an-option-of-its-own-and-no-default-changes-for-one)) |
| a dependency change | review the resolved graph of both packages |

## Engine modules (`engine/src/`)

| Module | Responsibility |
| --- | --- |
| `format` | Public verifier-feature selector and filename-hint detection without filesystem access. Input classification: binary magic, then optional filename hints, then text signature markers, then the shape of a security catalog. Input that matches none is `unsupported_format` at `input`; input that starts with `MZ` is a PE. |
| `parse` | `no_std + alloc` PE/CAB/NAVX/CMS/script/RDP structures, typed parsing errors, and borrowed container digest chunks; no signature verification, trust, clocks, or file I/O. |
| `parse/msi.rs` | Optional `msi`/`std` CFB structure, extracted signature streams, and generic canonical metadata/content input; no digest comparison or reports. |
| `parse/appx.rs` / `parse/appx/zip.rs` | Optional `appx`/`std` ZIP/DEFLATE/XML structures, parts, component inputs, identities, bundle entries and lazy block-map views. |
| `parse/xml.rs` | Optional `xml`, `core + alloc`: the one call of the XML parser, for a package's parts and a `.wsf`, after the limits on what it reserves for them (APPX-017, WSH-012) and what their namespaces and attributes cost it (APPX-015, WSH-010). |
| `parse/signer.rs` | Borrowed untrusted CMS signer, identifier, attribute and content views; shared structural helpers preserve verification check order. |
| `inspect` | Public, unverified inspection reports (`pe`, `cms`, `cab`, `navx`) projected from parser values, preserving raw DER, and `certificate`, the report of a certificate object. Never calls the verifier. |
| `x509` | Public certificate and CRL objects (`Certificate`, `Crl`; LIB-T037): one decoded from DER through `oid`, with those bytes and readers that give a report's own types. A decoding, never a verdict; a verification's result gives its certificates and CRLs as these objects. |
| `pe` / `cab` / `navx` / `powershell` / `wsh` / `rdp` | Verifier-side adapters over the parsers: digests, framing and, for RDP, the detached-content pipeline. |
| `msi` / `appx` | Package integrity checks, digest comparisons and report construction over shared structural parsers. |
| `verify/mod.rs` | Public verification entry points, explicit options, the `Verifier` with its injected logger and catalog, and container construction. |
| `verify/container.rs` | Embedded CMS extraction and each container's padding/framing rules. |
| `verify/integrity.rs` | SIP/content binding, algorithm checks, image/package/script digests, and PE page hashes. Returns digest evidence to the signer pipeline. |
| `verify/authenticode.rs` | Ordered signer pipeline: integrity, CMS authentication, publisher binding, timestamp, configured trust, the signature's result, nested signatures. |
| `verify/listed.rs` | A file verified through a security catalog: its format's rules without its signature, and its digest looked up in the list of each verified signature (CAT-005 to CAT-010). |
| `verify/appx.rs` | Embedded bundle package verification and package identity/signer binding. |
| `verify/timestamp.rs` | RFC 3161/PKCS#9 binding, TSA validation and canonical time decoding. Shared with RDP verification. |
| `verify/budget.rs` | What one verification shares: its count of 64 reports, its logger, the catalog it goes through and what its path searches read once. |
| `cms` / `crypto` | Authenticode/CMS interpretation and signature verification using RustCrypto primitives. |
| `trust` | Configured trust anchors (explicit DER/PEM, or roots an OS adapter hands to `TrustStore::from_system_roots`), rssig's path checks, rssig's per-certificate CRL evaluation (the only revocation check), and `path_error`, which may replace the failure the builder's ranking kept. `trust.rs` holds the store and the search; the path checks are in `trust/path_check.rs` (`PathEvaluator`, `path_error`), the CRL evaluation in `trust/revocation.rs` (`evaluate_crls`), the signers of CRLs that another key than the issuer's on the path signed in `trust/crl_signer.rs`, a loaded CRL and its scope in `trust/loaded_crl.rs`, the points a certificate lists in `trust/listed_points.rs`, the signer's requirements in `trust/signer.rs`, certificate defects in `trust/extensions.rs` and the issuer's key in `trust/issuer_key.rs` (LIB-T036). Path building sits behind a crate-internal seam (`trust/path.rs`): a builder offers each candidate path to rssig's check and returns typed results, with the failure its own ranking kept across candidates. rssig's own builder (`trust/rssig_path/`, PATH-T028, [path builder](path-builder.md)) is the one production uses (PATH-T029), and root loading reads each configured root with it. webpki's (`trust/webpki_path.rs`, PATH-T027) implements the same seam and ranks the same failures alike; it is compiled only for tests and the test-only path differential (`trust/differential.rs`), which runs it beside rssig's on every search and root (the test-only revocation cross-check, `trust/crosscheck.rs`, also rebuilds the accepted path with webpki). CRLs are read by rssig's own CRL reader (`trust/rssig_crl.rs`, CRL-T093, CRL-056), which gives rssig's `CrlReading` (`trust/crl_reading.rs`, CRL-T083) and shares the builder's DER reader; webpki's CRL reading (`trust/webpki_crl.rs`) is compiled only for tests and the test-only CRL differential (`trust/crl_differential.rs`), which runs it beside rssig's on every CRL. rssig's revocation reports (`RevocationFailure`, `trust/error.rs`) are written out. No production module names webpki: it is an optional dependency that only the test-only features (`path-differential`, `crl-differential`, `revocation-crosscheck`) enable, so no product build compiles it; `trust.rs` and `trust/error.rs` name no webpki item outside tests, which an empty `mod webpki {}` shadowing the crate there enforces, and every other file whose tests name it must carry the same shadow (`boundary_tests`). The builder, the CRL reader and the seam name nothing outside `trust/` but the `crate::` paths, the names they take from `trust` by `super::` and the external crates `boundary_tests` lists (LIB-T032); a new one fails that test. The test-only modules reach only the builder and reader items it lists, and an item only they need is declared behind a test-only `cfg`. |
| `retrieval` | Optional (`retrieval` feature): the `CrlSource` interface, distribution-point discovery and the retrieval loop that asks the injected source and verifies again. No transport. |
| `log` | The injected `Logger` interface and its per-verification sink. |
| `result` | What a verification returns, re-exported at the crate root: `Verification` for an accepted file and `Rejection` for a rejected one, each with every signature (`Signature`, `VerifiedSignature`, `CertificatePath`, `Timestamp`) holding certificate objects, and the answers built from them when asked (`Verification::answer` with an `Include`, `Rejection::answer`). Neither result is a Serde type ([library.md](library.md#the-verification-result)). |
| `domain` | Public Serde declarations and stable diagnostics: the answer `rssig verify` prints (`Answer`, `RejectedAnswer`, `Policy`, `Warning`), errors, and the parse, certificate, RDP and AppX reports. |
| `report` | Conversion from decoded certificate/CRL metadata to domain reports, preserving unfamiliar values. |

## Application modules (`src/`)

| Module | Responsibility |
| --- | --- |
| `cli` | Top-level command dispatch, stdout/stderr, exit codes, and `Host`, the collaborators an embedder injects in place of the defaults. |
| `cli/batch.rs` | Shared file reads, ordered results, first-failure Problem Details, and JSON envelopes. |
| `cli/verify.rs` | Verification arguments and the default policy: roots (OS store unless `--no-system-roots`), CRLs, the validation clock, revocation and the default CRL source. |
| `cli/parse.rs` | Inspection arguments and explicit PE/CMS/CAB/NAVX selection, calling `engine::inspect`, with no verification setup. |
| `cli/limits.rs` | Host limits: input, report and trust-file sizes, path counts, and the size of the loaded trust store. |
| `crl` | `HttpCrlSource`, the default `CrlSource`: bounded public HTTP, its URL policy (`check_public_http_url`) and its own request, URL, byte and time limits (CRL-039, CRL-092). |
| `roots` | `system_roots`, the default root source: OS enumeration through `rustls-native-certs`, validated by the engine's `TrustStore::from_system_roots`. The CLI instead calls `native_listing` (feature `cli`; the same enumeration and conversion), or an embedder's listing (`cli::Host::with_system_roots`), and hands it to `from_system_roots` itself. |
| `main.rs` | The binary: `cli::run_process` on the process streams, with stdout from the startup probe (`startup::stdout()`), which is `run_with_writers` with a writer failure turned into exit 2 and a line on stderr (CLI-T015), or, given an `UnwritableStdout` from the probe, exit 2 and a line without running anything (CLI-T019). |
| `startup.rs` | The binary's startup probe: a constructor that, before Rust's runtime replaces a closed descriptor, records whether stdout is closed or not open for writing, so `run_process` exits 2 (CLI-T019). The package's one allowance of `unsafe`. |

Parsing is not an authenticated result. The verifier consumes immutable input and
explicit policy, and embedded certificates remain untrusted chain candidates.
Inspection has separate domain types and never calls the verifier. Both CLI
commands share file/stream handling while keeping verification setup out of the
parse path. The parser builds without `std`, and depends only on `anyhow`, `der`,
`digest`, `base64ct`, and `x509-cert`, all with their default features disabled. The optional `msi` and `appx` adapters
add CFB/DEFLATE/CRC/XML dependencies, independently of verification. The domain layer
converts parser errors to the existing verification/CLI diagnostics.
Format classification does not make an input valid: the selected parser enforces
its structure. Filename hints never override recognized binary magic.

Verification order is part of the observable error contract. For example, each
CMS frame is checked immediately before authenticating that signature; checking
all frames first could allow a later malformed entry to mask an earlier digest
or signature failure. The refactor preserves the existing order and diagnostics.

## Remaining boundaries

PE, CAB, and NAVX parsing lives under `parse`, with optional verification-side
hashing adapters consuming the shared borrowed digest input. PowerShell/XML, WSH, and RDP decoding, block framing, and canonical input also
live under `parse`; the optional `parse/wsf_xml.rs` adapter validates WSF XML.
MSI/MSP and AppX structural parsing lives under `parse` through explicit
`std` adapters. AppX objects hold immutable structural state; hashing returns
component evidence and integrity validation returns reports, without mutating
those objects, as for parsed MSI/MSP objects. RDP verification retains its detached-content pipeline, trust checks, and
coverage-report projection; its parser has no hashes or verification state.
Full verification still requires `std`, including the CFB reader and AppX compression/XML stack. There is no format plugin trait;
the engine is one package, not a crate per format.

## Feature boundary

Engine (`rssig-engine`) features:

| Feature | Responsibility |
| --- | --- |
| No features | Signed containers, CMS, PowerShell/XML comments, VBScript/JScript and RDP parsing; `core + alloc`. |
| `xml` | Bounded WSF XML adapter using roxmltree; `core + alloc`, no verifier dependency. |
| `std` | Standard-library support in parser dependencies only. |
| `msi` | MSI/MSP structural parser and generic canonical hash input; enables `std` and CFB. |
| `appx` | AppX structural ZIP/DEFLATE/XML parser and canonical component input; enables `std` and `xml`. |
| `verify-core` | The shared verifier, inspection reports and domain types on `core + alloc`. |
| `verify` (default) | All supported format verifiers, domain reports, rssig's path builder and CRL reader, RustCrypto, explicit roots/CRLs; enables `msi` and `appx`. |
| `retrieval` | CRL retrieval through an injected `CrlSource`; enables `verify`. No transport. |
| `fuzzing` | Fuzzing only, never in a product build: exports the hidden `fuzz_appx_publisher` for the `parse_appx_publisher` fuzz target, the hidden `fuzz_xml_steps`, the count of what a document costs the XML parser, for `xml_steps`, and, with `verify-core`, the hidden `fuzz_detect_markers` for `detect_markers` and the hidden `fuzz_tsa_name`, TSA-006's tsa name matcher, for `match_tsa_name`, the hidden `fuzz_algorithm_protection`, the reader of a cmsAlgorithmProtect value, for `match_algorithm_protect`, the hidden `fuzz_signing_certificate`, TSA-011's reader of a signing-certificate attribute, for `match_signing_certificate`, the hidden `fuzz_order_names`, the walk that puts a name's attributes in order, for `order_names`, and the hidden `fuzz_written_names`, rssig's own reader of a scope's names, for `written_names`; enables `appx`. |

Application (`rssig`) features; the application always uses the engine's `verify`:

| Feature | Responsibility |
| --- | --- |
| `crl-fetch` | `crl::HttpCrlSource`, the default CRL source; enables the engine's `retrieval`. |
| `system-roots` | `roots::system_roots`, native root enumeration only. |
| `cli` | Clap, filesystem/clock/stream adapters, and the binary; enables `crl-fetch`. |

The application's defaults enable `cli` and `system-roots`. A CLI built without
`system-roots` requires explicit `--no-system-roots` or `--integrity-only`,
unless an embedder supplies a root listing through
`rssig::cli::Host::with_system_roots`; it never silently downgrades trust.
Tests and CI build the engine's parser and shared verifier for
`thumbv7em-none-eabi`, where `std` is unavailable, with `-p rssig-engine` so
the application's feature requests do not unify into it.

The design reference is Google's
[`authenticode-rs` at 2538267](https://github.com/google/authenticode-rs/tree/25382676bbf4594b5bd69c2c55a5d88932aa27b7).
Its borrowed structures and independent digest interface informed this boundary.
rssig retains its own bounded PE layout rules, parser implementation, and full
trust/revocation verifier; the reference is not a build or runtime dependency.

`retrieval` is an optional std module above the shared verifier. It takes
untrusted CRL bytes from the injected `CrlSource`; URL/HTTP transport and
bounded DNS/socket I/O are the application's (`rssig::crl`), outside the engine. The verification passes share the count of reports,
and only the final revocation-checked result is returned. See [CRL retrieval](crl-retrieval.md).

`log` defines the caller-injected `Logger`. The sink travels beside the
verification's count of reports, so the engine has no global logger and writes to
no stream. See [injected logging](logging.md).
