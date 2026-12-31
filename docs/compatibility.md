# Result and schema compatibility

This document holds the compatibility conventions for what rssig writes and what its
specification files contain:

- the JSON documents `verify` and `parse` print, with their Problem Details
  ([problems.md](problems.md));
- the report types in `rssig_engine::domain` that serialize to them;
- the portable specification: `tests/cases.json` with
  `tests/cases.schema.json` and `tests/fixtures/manifest.json`
  ([testing.md](testing.md)), and the schema version of
  `tests/coverage-inventory.json`.

CLI arguments and exit codes are in [cli.md](cli.md) and
[library.md](library.md#parse-command). Each convention below was decided under
DOC-T006 and gives its reason. A convention with a check names the test that fails
when the code or this document stops agreeing with it.

These conventions say how the report contract changes, not what the verifier
accepts or reports for a file, so no decision index asks their question
([Which index](decisions.md#which-index)) and none is a numbered entry. They
were decided without asking under [AGENTS.md, "Ask the owner first"](../AGENTS.md#ask-the-owner-first) and are listed so in PR #148, where the 1.0 gate (DOC-T012) reviews
them. Which members reflect each verification mode is
[POLICY-011](policy.md#policy-011-a-result-reports-whether-paths-and-revocation-were-checked);
the [state table](#verification-states) documents what POLICY-011's cases,
and the entries and claims listed under the table, pin; its
`policy/require_critical_tsa_eku` and
`policy/allow_countersignature_content_type` rows document what
[POLICY-005](policy.md#policy-005-a-result-reports-whether-the-tsa-eku-had-to-be-critical)'s
and [POLICY-006](policy.md#policy-006-a-result-reports-whether-a-countersignature-could-carry-contenttype-id-data)'s
cases pin.

## Today: pre-1.0, nothing is frozen

rssig is 0.x and unpublished.
Any 0.x release may change any member, type, value or file named here, with no
deprecation period and no compatibility layer. A change that is not additive
(see [How rssig changes](#how-rssig-changes)) updates the specification, the
documentation and the [migration notes](library.md#migration-notes) in the
same PR, so each release's changes can be read there. A consumer pins the exact
rssig version it was written against.

The conventions below already govern how rssig changes, and the
[reading conventions](#reading-conventions) are how a consumer should read rssig output
today. From 1.0.0 they become promises.

## What 1.0 freezes

At 1.0.0 the following become stable for the whole 1.x series:

- every member of each document as of 1.0.0, under the `schema_version` it
  has then: its name, JSON type and meaning, and whether it is always present;
- every value of every [vocabulary](#vocabularies) as of 1.0.0, with its
  meaning;
- Problem type URIs and titles, and the `code` each type names;
- the members that tell the [verification states](#verification-states) apart;
- the [absent-versus-null convention](#absent-versus-null) and the
  [raw DER](#raw-der) encoding;
- the distinction between [supplied artifacts and selected evidence](#supplied-artifacts-and-selected-evidence).

Never frozen, at 1.0 or after: prose (`message`, `detail`, `causes`, log
lines, help text), the order of object members, whitespace, and which of
several failures a result reports where no decision entry fixes it.

## Reading conventions

A consumer that follows these conventions keeps working across every additive
change.

1. **Ignore unknown members.** A new member can appear in any object,
   including `details` and the root document.
2. **Absent means no value, and so does `null`.** Read an absent member and a
   member whose value is `null` the same way. rssig is moving every optional
   value to absent ([absent versus null](#absent-versus-null)); under this
   convention that move changes nothing for a reader.
3. **An absent list is an empty list**, unless its documentation gives
   absence another meaning: `signatures` of a rejected file's result is absent
   when its `error` is no signature's, a fatal error or one raised before any
   signature was checked, but not when a package does not bind to its bundle ([POLICY-004](policy.md#policy-004-a-signatures-failure-comes-with-the-signatures-checked-so-far-and-a-fatal-error-with-none)),
   `warnings` of a verified signature in a rejected file's list is absent
   because such an entry says nothing to rely on, and `appx.bundle_packages`
   is absent when the package is not a bundle. The lists omitted when empty
   are named in [absent versus null](#absent-versus-null).
4. **Vocabularies are open.** A string from a [vocabulary](#vocabularies) may
   have a value the consumer does not know. An unknown `code` is a failure of
   unknown kind, never a success: `ok` decides success. An unknown `stage`,
   `reason` or `source_error` is unknown, not the nearest known value, an
   unknown `policy.trust` or `policy.revocation` is a mode the consumer does
   not know, never `roots` or `crl`, and a `warnings` entry with an unknown
   `code` is a qualification the consumer does not understand, not an empty
   list.
   In Rust the report enums are `#[non_exhaustive]`, so a `match` needs a
   wildcard arm; a Rust consumer deserializes only the values of its own
   rssig version, so it reads a newer document as `serde_json::Value`, or
   upgrades.
5. **Decide by `ok` and the state members.** Success is `ok`; what was
   checked is `policy.trust` and `policy.revocation`
   ([verification states](#verification-states)), which the warnings
   `trust_not_checked` and `revocation_not_checked` repeat; of one signature,
   `verified`. The presence of an optional member is not the test: a
   signature's `path` is present exactly when `policy.trust` is `roots`, and
   the state table shows it for that reason, but a reader tests
   `policy.trust`. What else qualifies an answer is in `warnings`
   ([cli.md](cli.md#warnings)).
6. **Never match prose.** Match `code`, `type`, `stage` and documented
   `details` keys ([problems.md](problems.md)).
7. **Order.** Object member order means nothing. List order means what the
   documentation says: `results` in input order, `signatures` in file order,
   `path` from the signer to the anchor, `warnings` in the order
   [cli.md](cli.md#warnings) gives, `crls` in the trust store's order,
   and `certificates` in the order each certificate is first met (CLI rule
   `include`, [cli.md](cli.md#candidate-rules)).

## How rssig changes

**Additive** changes keep `schema_version` and are allowed in any release, at
1.0 and after:

- a new member, optional or always present, in any object, a new `details`
  key included;
- a new value in a vocabulary, a new error code or stage among them;
- an optional member that was written as `null` becoming absent (reading
  convention 2);
- a new decoded member beside a raw DER member ([raw DER](#raw-der)).

A member that may be written as `null` is optional, not always present, for
these conventions and for the 1.0 freeze: it may become absent instead of
`null` at any time.

**Not additive**: removing or renaming a member; changing its JSON type, unit
or meaning; making an always-present member sometimes absent; removing a
vocabulary value or changing what it means; and changing a Problem type URI or
a code's title. Writing `null` where a member used to be absent is one a
reader following reading convention 2 would absorb, but rssig does not make
it: it breaks the [absent-versus-null convention](#absent-versus-null).

A new optional member is written only when it has a value: its Rust field is
`Option<T>` with `#[serde(default, skip_serializing_if = "Option::is_none")]`.
`skip_serializing_if` keeps it out of the output; serde reads a missing
`Option` as `None` with or without `default`, which is kept as house style.

**Rust report types.** rssig constructs the report types; a consumer reads
them. A new public field is an additive change, so a consumer does not build a
report struct with a struct literal or destructure one without `..`; every
public struct in `engine/src/domain.rs` is `#[non_exhaustive]`, so the compiler
enforces this. A consumer reads a report, or builds one by deserializing its
JSON; the application builds the per-file and command documents with
`FileSuccess::new`, `ParseFileSuccess::new`, `FileFailure::new`,
`FileFailure::rejected` and `CommandReport::new`, and names a path that is not
UTF-8 with `with_file_hex`. What a verification returns, a `Verification` or a
`Rejection`, is not a report type: it has no public field and does not
serialize, a caller reads it through its methods, and `Verification::answer`
and `Rejection::answer` build the report types (`Answer`, `RejectedAnswer`)
that the JSON is written from ([library.md](library.md#the-verification-result)). The report enums are `#[non_exhaustive]` already (reading convention
4); the two untagged results, `FileResult` and `ParseFileResult`, are success
or failure and stay exhaustive.

Check: `every_report_vocabulary_enum_is_non_exhaustive_and_listed` in
`tests/repository/compatibility.rs` fails when a unit-only enum in
`engine/src/domain.rs`, or an enum serde tags by a member, as `Warning` is by
`code`, lacks a bare `#[non_exhaustive]` (a `cfg_attr` form is reported too)
or is missing from the [vocabularies](#vocabularies) table, when the table
names an enum that is not there, or when any other enum with data variants is
not `#[serde(untagged)]`, since one tagged by its variants' names as keys
would write a vocabulary of variant names. `every_public_report_struct_is_non_exhaustive` in the same file
fails when any public struct in `engine/src/domain.rs` lacks a bare
`#[non_exhaustive]` (a `cfg_attr` form is reported too); it reads every top-level
public struct, so a new one is caught with no list to update; one in an inline
module or an item macro fails the vocabulary and null checks instead, which
reject items the scan cannot read.

## From one version to the next

What a consumer changes when it moves to a release, by surface. The release's
pull request writes its section from the sources the
[release checklist](release.md#release-checklist) names; the
[migration notes](library.md#migration-notes) describe each library change in full.
The [changelog](../CHANGELOG.md) has the pull requests of each release.

### From 0.2 to 0.3

Released on 2026-12-15. The minimum supported Rust version stays 1.89.

- **JSON result.** A value a report does not have is left out, never `null`
  (certificate, CRL, signature, timestamp, revocation, parse, AppX and error
  details). A certificate report's `der_hex`, `sha256` and every
  `certificate_sha256` are the bytes the file holds. Digest algorithms are
  `sha256`, not `Sha256`; `asn1_tag` and a `read_failed` error's `io_kind` are
  snake-case names. Error `message`s of path and CRL failures are words, not
  Rust `Debug` text: match `code` and the new `details.failure`, never prose.
  The `resource` of the 65th path search is `path_searches` (`path_work` now
  counts issuers tried). The codes
  `invalid_arguments`, `invalid_test_suite` and `test_assertion_failed` and the
  stages `arguments` and `test_suite` are gone. `missing_next_update` and the
  `certificate_report_error` detail are no longer reported. New members:
  `file_hex`, `allow_countersignature_content_type`,
  `trust.revocation.decided_without_next_update`, `details.failure` (with
  `structure`, `present_ekus`, `signature_algorithm` and
  `public_key_algorithm`), the `name_constraint_comparisons` and
  `policy_steps` counters, `details.failure` `repeated_extension` on an
  `invalid_crl`, and the `details.reason` values
  `countersignature_content_type_not_allowed`,
  `countersignature_content_type_not_id_data`, `no_valid_policy`,
  `any_policy_mapped` and `policy_tree_limit`. An OID is written from
  its octets (`details.oid` of an `unsupported_algorithm` is left out for a
  non-minimal arc, a `required_eku_not_found` purpose that is no OID has only
  `hex`), and a `read_failed` message no longer repeats the path. A cabinet
  with no signature reserve that is empty, or whose tables or reserve sizes
  are malformed, is `invalid_cab` where it was `unsigned`, and so is one whose
  file's folder index marks it continued.
- **Verdicts.** Accepted that was rejected: a CRL without nextUpdate (and an
  expired CRL's listing beside a CRL without nextUpdate, which no longer
  revokes), a path with a critical
  certificatePolicies, policyMappings, policyConstraints or inhibitAnyPolicy
  (such as Microsoft Time-Stamp PCA 2010 timestamps), a TSTInfo or SignedData
  OID const-oid refused, a name written as a UniversalString, a certificate its
  issuer signed over the bytes written where they are not the canonical
  encoding, an input path that is not UTF-8, a second candidate path after a
  CRL body that did not load, a later file `--fetch-crls` can now fetch for after
  a DNS timeout cut by the deadline, or a repeated-extension CRL a newer one
  replaces. Rejected that was accepted: a CRL that repeats an extension, or a
  padded OID or TSTInfo policy; a CRL body that does not load, is dropped
  unread by a limit or is reported as a failure, beside a current CRL of its
  issuer (`revocation_unknown`); a `removeFromCRL` listing in a newer CRL
  beside an older CRL without nextUpdate, which no longer releases the
  certificate; a certificate its issuer signed only over the canonical
  encoding; a path whose policies leave no valid policy, map anyPolicy,
  outgrow the policy limits or carry a malformed policy extension; a
  self-issued key-rollover path whose CRLs tie; a signed cabinet of 0xFFFE or
  more folders whose file's folder index marks it continued; an AppX Publisher
  `CN=` where the signer's attribute type is a wide arc that was read as
  commonName; a run whose dropped CRL bodies cost more to read than the work
  budget holds (`resource_limit_exceeded`); a name under the private tag
  0xDC (which can also move a timestamp's `tsa` match).
- **CLI.** One new option, `--allow-countersignature-content-type`; no option
  is removed or renamed. An input path that is not UTF-8 gives a JSON result
  (exit 0 or 1) where it was a panic or exit 2, and a writer that fails to
  flush is an error (exit 2).
- **Library API** (`rssig-engine`): `VerifyOptions` gains
  `allow_countersignature_content_type`; every report struct of `domain` is
  `#[non_exhaustive]` (`FileSuccess`, `ParseFileSuccess`, `FileFailure` and
  `CommandReport` have `new`); the closed vocabularies are enums
  (`DigestAlgorithm`, `CommandName`, `AppxArchitecture`, ...);
  `VerificationError::detail` and `CrlSourceError::detail` take a sealed
  `DetailValue` (`detail_if_some` for an `Option`); `AlgorithmIdentifier::oid()`,
  `SignedData::content_type()` and `TstInfo::policy` are dotted strings;
  `CertificateChoice::x509()` holds a UniversalString under the private tag
  0xDC; `CrlResponse::note_unread_body` is new; the members kept for
  historical reports are removed.
- **`tests/cases.json` and its schema.** One new optional property,
  `crl_response_pad_to`; nothing is removed from the schema. The file grows
  from 1,367 to 1,608 cases, 225 existing cases change their expectations
  (such as `Sha256` to `sha256` and the new messages) and 2 are removed
  (`crl-028-no-next-update-crl-remove-from-crl-listing-alone-is-invalid` and
  `crl-028-no-next-update-crl-revocation-alone-is-invalid`, CRL-T098).

## Schema versions

Four documents carry an integer `schema_version`; each is versioned on its
own.

| Document | `schema_version` today | Guarded by |
| --- | --- | --- |
| `verify` and `parse` output (`CommandReport`) | 2 | `expect_success` and `expect_failure` in `tests/cli/support.rs`, every case's pinned `json` |
| `tests/cases.json` | 1 | `tests/spec.rs` (`const: 1` in `tests/cases.schema.json`) |
| `tests/fixtures/manifest.json` | 1 | `tests/manifest.rs` (`Rule::Schema`) |
| `tests/coverage-inventory.json` | 1 | `tests/cli/coverage_inventory.rs` |

**Convention.** Before 1.0, a 0.x change, additive or not, is listed in the
migration notes and does not bump a `schema_version`, with one exception: a
change that replaces the shape of a document's result as a whole bumps that
document's version. The `verify` and `parse` output, which share one constant
(`domain::SCHEMA_VERSION`), are at 2 for that reason: under 1 a `verify`
result is a report of every certificate and CRL of the file, and under 2 it
is an answer that names them
([migration note](library.md#a-verification-returns-a-verification-or-a-rejection-and-the-command-prints-an-answer)).
From 1.0.0, the version a document has then means its shape as of 1.0.0; an
additive change keeps it, and a change that is not additive bumps that
document's version and ships only in a major release. A 0.x document says the
same number but predates the promise.

Reason: AGENTS.md rules out compatibility machinery before 1.0, and a bump per
0.x change would rewrite every case's pinned `schema_version` for a promise no
consumer has yet; the reading conventions make most changes additive in any
case. A reader written for the other shape of a whole result finds almost no
member where it looks, and the number lets it say so in one test.

## Vocabularies

A vocabulary is a closed set of strings rssig writes for one member. Every
vocabulary is open to additions (reading convention 4). Those typed as Rust
enums, two of which name what only the library gives:

| Rust enum | JSON members |
| --- | --- |
| `ErrorCode` | `code` of every error (a result's, a failed signature's, a `crl_retrieval.failures` entry's), `details.original_code` |
| `Stage` | `stage` of every error, `details.original_stage` |
| `SignaturePolicy` | `policy.signatures` of a result and of a bundle member's answer |
| `PolicyTrust` | `policy.trust` |
| `PolicyRevocation` | `policy.revocation` |
| `Warning` | `code` of every entry of a `warnings` list, a result's and a signature's |
| `WarnedPath` | `path` of a signature's warning |
| `TimeSource` | `time.from` of a signature |
| `UndecodedReason` | `undecoded_extensions[].reason` |
| `RevocationStatus` | no member of the JSON: the `status` of a path's revocation in the library (`CertificatePath::revocation`), and the name a log record writes |
| `CrlSourceErrorKind` | `crl_retrieval.failures[].source_error` |
| `RdpValueType` | `rdp.signed_settings[].value_type`, `rdp.unsigned_settings[].value_type` |
| `AppxKind` | `appx.kind` |
| `DigestAlgorithm` | `digest_algorithm` of a signature; `algorithm` of each member of its `digests` (`image`, `package`, `script`, `extended`, `page_hashes`), of `appx.block_map`, `appx.components[].digest` and an error's `details.digest` and `details.page_hashes` |
| `CommandName` | `command` of the root document |
| `VerifiedFormat` | `format` of a `verify` result |
| `InspectedFormat` | `format` of a `parse` result |
| `RevocationMethod` | no member of the JSON: the `method` of a path's revocation in the library (`CertificatePath::revocation`) |
| `DatedRevocationReason` | `reason` of a signature's `revoked_after_signing` warning |
| `TimestampKind` | `timestamp.kind` of a signature |
| `InspectionChildKind` | `inspection.signers[].children[].kind` |
| `AppxPackageType` | `appx.bundle_packages[].package_type` |
| `AppxComponent` | `appx.components[].component` |
| `AppxArchitecture` | `appx.identity.processor_architecture`, `appx.bundle_packages[].architecture` |
| `RdpSignScope` | `rdp.signscope` |
| `KeyUsageName` | `key_usage.usages` |
| `NameAttributeName` | `rdns[][].name`, absent for an attribute rssig has no short name for |
| `OidName` | the `name` of an `OidReport` (`extended_key_usage.usages[].name`, `signature_algorithm.name` and `public_key_algorithm.name` of a certificate `parse` reports, `signature_algorithm.name` of the CRL an error names; in the library also `CertificatePath::required_eku`), absent for an OID rssig has no name for |

[Values](#vocabulary-values) lists every string each of the enums from `CommandName` on writes.

These members stay plain strings, each with its reason:

- `rdns[][].asn1_tag` is a closed form over an open space: a tag number and
  class, not a fixed list ([ASN.1 tags](#asn1-tags)).
- `details.reason`, `details.resource`, `details.recognized_format`,
  `details.io_kind`, `details.failure`, `details.structure` and
  `details.component` are keys of `details`, a free-form map of each error's
  own facts (`BTreeMap<String, Value>`), so there is no struct field to type;
  each code's values are listed in [problems.md](problems.md).

`AppxArchitecture` is rssig's supported subset of a list Microsoft fixes, and
Microsoft documents no list for `RdpSignScope`; in both a report holds only
what the parser accepts, because it rejects the rest (`architecture_tests` in
`engine/src/parse/appx.rs` pin the AppX rejections):

- `AppxArchitecture`: "Identity (Windows UWP applications)",
  https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-identity
  (updated 2026-06-17, read 2026-12-09), says `ProcessorArchitecture` "is an
  optional string that can have one of the following values: "x86", "x64",
  "arm", "arm64", "x86a64", or "neutral"", a fixed list. "Package (Bundle
  schema, child of Packages)",
  https://learn.microsoft.com/en-us/uwp/schemas/bundlemanifestschema/element-package
  (updated 2023-03-21, read 2026-12-09), gives `Architecture` as `"x86" | "x64"
  | "arm" | "neutral"`, default `neutral`, and lists no `arm64`. rssig reads
  the five values of the enum for both, so a package that names `x86a64` is
  rejected (`invalid_appx`, "unsupported package architecture") and no report
  carries it; accepting it is a separate, ask-first change. The two departures
  from the pages are deliberate: `arm64` is read for a bundle entry because a
  bundle entry must equal its child package's Identity, whose page lists it
  (the bundle page's list has no `arm64`), and `x86a64` is
  refused because rssig has no fixture or reference showing how a bundle or
  signer treats it, so it fails closed.
- `RdpSignScope`: Microsoft documents no list of the names `signscope` may
  hold ("rdpsign",
  https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/rdpsign,
  updated 2026-02-16, read 2026-12-09, does not name them). The set is the
  parser's pinned display-name mapping (`parse::RdpScope`, from the sources of
  [RDP-002](rdp-decisions.md#rdp-002-signscope-names-known-settings-once-each-and-a-nonempty-full-address)); a name outside it is `unsupported_rdp_scope`, so the
  enum lists every name a report can hold, and a name rssig learns to support
  is a new variant.

`details.failure` and `details.structure` of a path or CRL error are snake-case
names, `details.signature_algorithm` and `details.public_key_algorithm` are
`{oid, hex}`, `details.present_ekus` lists the first 16 purposes, each as `{oid, hex}` (`oid` only when its octets are an OID) or, over 64 octets, `{length, sha256}`, with `details.present_ekus_omitted` the number of the others, and no message carries
Rust `Debug` text (LIB-T021; PATH-026 and CRL-057 list the values).

A `DigestAlgorithm` is written as the digest's lowercase OpenSSL name
(its long name in OpenSSL's `crypto/objects/objects.txt`): `sha1`,
`sha256`, `sha384` or `sha512`, the spelling the snake-case `OidReport` names
(`sha256_with_rsa`, `ecdsa_sha256`) already use for the digest part.

### Vocabulary values

Each row is the complete set of strings the enum writes, as of this document;
`engine/src/tests/vocabularies.rs` fails when an enum writes a string that is
not here or this row lists one it does not write.

| Rust enum | Values |
| --- | --- |
| `CommandName` | `verify`, `parse` |
| `VerifiedFormat` | `pe_authenticode`, `msi_authenticode`, `cab_authenticode`, `navx_authenticode`, `powershell_authenticode`, `powershell_xml_authenticode`, `vbscript_authenticode`, `jscript_authenticode`, `wsf_authenticode`, `appx_authenticode`, `rdp_signed_settings` |
| `InspectedFormat` | `pe`, `cms`, `cab`, `navx` |
| `RevocationMethod` | `crl` |
| `DatedRevocationReason` | `unspecified`, `affiliation_changed`, `superseded`, `cessation_of_operation` |
| `TimestampKind` | `rfc3161`, `pkcs9_countersignature` |
| `InspectionChildKind` | `nested`, `rfc3161`, `pkcs9_countersignature` |
| `AppxPackageType` | `application`, `resource` |
| `AppxComponent` | `AXPC`, `AXCD`, `AXCT`, `AXBM`, `AXCI` |
| `AppxArchitecture` | `neutral`, `x86`, `x64`, `arm`, `arm64` |
| `RdpSignScope` | `Full Address`, `Alternate Full Address`, `PCB`, `Use Redirection Server Name`, `Server Port`, `Negotiate Security Layer`, `EnableCredSspSupport`, `DisableConnectionSharing`, `AutoReconnection Enabled`, `GatewayHostname`, `GatewayUsageMethod`, `GatewayProfileUsageMethod`, `GatewayCredentialsSource`, `Support URL`, `PromptCredentialOnce`, `Require pre-authentication`, `Pre-authentication server address`, `Alternate Shell`, `Shell Working Directory`, `RemoteApplicationProgram`, `RemoteApplicationExpandWorkingdir`, `RemoteApplicationMode`, `RemoteApplicationGuid`, `RemoteApplicationName`, `RemoteApplicationIcon`, `RemoteApplicationFile`, `RemoteApplicationFileExtensions`, `RemoteApplicationCmdLine`, `RemoteApplicationExpandCmdLine`, `Prompt For Credentials`, `Authentication Level`, `AudioMode`, `RedirectDrives`, `RedirectPrinters`, `RedirectCOMPorts`, `RedirectSmartCards`, `RedirectPOSDevices`, `RedirectClipboard`, `DevicesToRedirect`, `DrivesToRedirect`, `LoadBalanceInfo`, `RedirectDirectX`, `RDGIsKDCProxy`, `KDCProxyName`, `EventLogUploadAddress`, `EnableRdsAadAuth`, `RedirectWebAuthn`, `RedirectTextProcessing`, `allowed security protocols`, `RemoteDesktopName`, `ArmPath`, `Geo`, `AADTenantId`, `GatewayBrokeringtype`, `DiagnosticServiceUrl`, `ResourceProvider`, `Wvd Endpoint Pool`, `Workspace Id` |
| `KeyUsageName` | `digital_signature`, `content_commitment`, `key_encipherment`, `data_encipherment`, `key_agreement`, `key_cert_sign`, `crl_sign`, `encipher_only`, `decipher_only` |
| `NameAttributeName` | `CN`, `O`, `OU`, `C`, `L`, `ST`, `emailAddress` |
| `OidName` | `server_auth`, `client_auth`, `code_signing`, `time_stamping`, `any_extended_key_usage`, `rsa_encryption`, `sha256_with_rsa`, `sha384_with_rsa`, `sha512_with_rsa`, `ec_public_key`, `ecdsa_sha256`, `ecdsa_sha384` |

### ASN.1 tags

`rdns[][].asn1_tag` is a plain string with a closed form, named from the
value's identifier octet alone (`asn1_tag_name` in `engine/src/report.rs`),
never from a library's `Debug` text:

- a universal tag is its X.680 (02/2021) clause 8.6 Table 1 type name in
  lowercase snake case: `boolean`, `integer`, `bit_string`, `octet_string`,
  `null`, `object_identifier`, `object_descriptor`, `external`, `real`,
  `enumerated`, `embedded_pdv`, `utf8_string`, `relative_oid`, `time`,
  `sequence`, `set`, `numeric_string`, `printable_string`, `teletex_string`,
  `videotex_string`, `ia5_string`, `utc_time`, `generalized_time`,
  `graphic_string`, `visible_string`, `general_string`, `universal_string`,
  `character_string`, `bmp_string`; a number Table 1 reserves (0, 15), and a
  primitive encoding of 16 or 17, is `universal_<n>`, so `sequence` and `set`
  name only the constructed SEQUENCE and SET;
- any other class is `application_<n>`, `context_specific_<n>` or
  `private_<n>`, `<n>` the tag number in decimal;
- a constructed encoding adds `_constructed`, except for `sequence` and `set`,
  which are always constructed.

Distinct tags have distinct names. The list names every universal number of the
low tag number form (0 to 30), the only form `der` 0.7 decodes and so the only
one a report holds (numbers 31 to 36, such as DATE, need the high tag number
form); but a report holds only the tags rssig's decoder
(`der` 0.7) reads in a name: the universal `boolean`, `integer`,
`bit_string`, `octet_string`, `null`, `object_identifier`, `real`,
`enumerated`, `utf8_string`, `sequence`, `set`, `numeric_string`,
`printable_string`, `teletex_string`, `videotex_string`, `ia5_string`,
`utc_time`, `generalized_time`, `visible_string`, `bmp_string` and, in an
issuer or subject, `universal_string` (PATH-034), and the
other three classes in the low tag number form (numbers 0 to 30), except that
a value in an issuer or subject written as a primitive `private_28` is refused
(PATH-034). A certificate or CRL whose name holds any other tag, such as a high
tag number, a primitive `private_28`, a UniversalString of a length that is no
multiple of four or that holds a value that is no Unicode scalar value, or a
UniversalString in an RDN of several attributes (PATH-T050), does not decode,
so no name is written for it. A name
attribute's value is decoded for `utf8_string`, `printable_string`,
`ia5_string`, `visible_string`, `numeric_string` and `bmp_string` when its
content octets are valid UTF-8 (UTF-16 for `bmp_string`), and for
`universal_string` as UCS-4; otherwise, and for
any other tag, `value` is left out (LIB-T012) and `raw_value_hex` holds the
content octets.

## Absent versus null

**Convention.** An optional value that has no value is omitted. rssig does not
write `null` for a new member. A list is written as `[]` when empty, as a
result's `signatures` and `warnings` and a signature's `warnings` are, except
a list documented as omitted when empty (`undecoded_extensions` of a
certificate `parse` reports, `crl_retrieval.failures`, a result's `crls` and
`certificates`, a signature's and a timestamp's `path`) or as absent for a
reason of its own (reading convention 3); a new list may be either, and its
documentation says which.

Reason: format-specific members are absent already (`rdp`, `appx`, each
member of a signature's `digests`), so a PE report does not list every other
format's members as `null`; an addition leaves existing documents unchanged;
an absent member deserializes as Rust `None`; and with
reading convention 2 the remaining `null` members can move to absent one at a time,
each in its own PR, without breaking a reader.

### Serialized as null today

No `Option` field serializes as `null` any more: the last ones moved to absent
in APPX-T004 and CRL-T029. A field that would write `null` is listed here with
the open task that moves it, which changes output and so is its own PR with
cases. `details` values are
`serde_json::Value`, which the check below cannot see; the specification
runner sees the ones a case reaches: it fails any case whose output holds a
`null`, at any depth (`specification_a_planted_null_fails_the_case`,
TEST-T039). `VerificationError::detail` and `CrlSourceError::detail` refuse an `Option` by type, so an
absent value cannot become a `null` there (LIB-T028, LIB-T030,
`an_absent_detail_is_omitted_never_null`, `an_absent_source_error_detail_is_omitted_never_null`, `detail_accepts_exactly_the_non_null_types`
and the `compile_fail` examples on both `detail`s, the guard against a bound
widened to `impl Into<Value>`; `detail_accepts_exactly_the_non_null_types`
probes the accepted set both share), and both strip a `null` inside a `Value`
they are given, as the engine does to a source's public `details` (LIB-T031,
`a_value_detail_holding_null_is_stripped_never_written`,
`a_source_error_details_null_never_reaches_the_reported_error`,
`a_source_failure_carrying_null_details_leaves_none_in_the_report`). A `details` member
that no case reaches is not seen by either check; the [`absent-values`](cli.md) rule names the unit tests that keep the
ones it lists (a `read_failed` error's
`os_error`, a `crl`), and review keeps the rest. No such `null` is
known.

| Field | Task |
| --- | --- |

Check: `every_null_report_field_is_listed_with_an_open_task` in
`tests/repository/compatibility.rs` reads `engine/src/domain.rs` and fails
when an `Option` field of a struct, or of a variant of an enum tagged by a
member, that serde writes as `null` (one
without `skip_serializing_if = "Option::is_none"`, `flatten`, `skip` or
`skip_serializing`) is missing from this table, when the table lists a field
twice, or one that is omitted when absent or does not exist, when a row's task
is not an open task in `TODO.md`, or when `domain.rs` holds an item the scan
cannot read, such as an inline module or an `Option` behind a type alias
(`Domain::unread` there lists them). Only types that derive `Serialize` are
read; a hand-written `Serialize` in any engine source is an item it cannot read. A task that moves its fields deletes their rows.

## Raw DER

Members that carry an encoding (`der`, `der_hex`, `value_der_hex`,
and every member ending in `_der`) hold the
exact original bytes as lowercase hexadecimal, with no prefix, separator or
whitespace, never re-encoded. A `parse` result holds them only under
`--include der` ([INSPECT-008](inspect.md#inspect-008-a-report-writes-each-part-once-and-its-octets-only-when-asked)).
The `der` of a `parse` result's certificate choice, the `der_hex` of the report
the library's `inspect::certificate` builds, and every
`sha256` and `certificate_sha256` that names a certificate, are of the bytes
the certificate was decoded from, not the decoded certificate encoded again
([PATH-031](path.md#path-031-a-certificate-report-holds-the-bytes-the-certificate-was-decoded-from)):
the two differ for a certificate that decodes and does not re-encode to
itself, such as one that writes out `critical FALSE`. So a `signer`, an
element of a `path` and an entry of `certificates` name one certificate by
one `sha256`. The
`details.certificate_sha256` of the path errors and of CRL-054's
`invalid_key_usage` is computed from the same bytes (PATH-T030). The revocation results'
`affected_certificate`, the `certificate_sha256` of a
`decided_without_next_update` and of a `revoked_after_signing` warning, the
certificate lists (`certificates_without_crl`,
`certificates_with_expired_crl`, `certificates_with_replaceable_crl`) and the
CRL retrieval's `certificate_sha256` name it by the same bytes (CRL-T109). A
`verify` result names a certificate and holds no DER of it, an error's too
([PATH-042](path.md#path-042-an-error-names-a-certificate-by-its-subject-and-sha-256));
the bytes are in `certificates` when `--include certificates` asks for them,
as PEM. rssig keeps the DER of a value it does not
understand rather than dropping it (docs/architecture.md, "Constraints"), so a new decoded member beside a DER member is additive and the
DER member stays. DER is evidence of what the file holds, not of what was
verified: `revocation_choices` and every other
member of a `parse` report are unauthenticated. Fingerprints (`sha256`,
`certificate_sha256`, `crl_sha256`, `file_sha256`) are lowercase hex too, and so is a name
attribute's `raw_value_hex`, which is not DER: it holds the value's content
octets only, without tag or length; `asn1_tag` names the tag
([ASN.1 tags](#asn1-tags)).

A `pem` member (in an entry of a result's `certificates` and of its `crls`,
both only under `--include`: CLI rule `include`,
[cli.md](cli.md#candidate-rules)) holds the same original bytes in base64,
64 characters a line between its `BEGIN` and `END` lines, never re-encoded.
The `sha256` beside a `pem` is of those bytes.

## Verification states

Four states, one per column below, are told apart by these members; a fifth,
the AppX catalog's, is orthogonal to them and has its own row. Each column is
the output of one command on a committed fixture, a file that verifies
(`ok: true`); `absent` means the member is left out (never `null`), `present`
means present and not `null`. `verification_performed` is written on every
successful `parse` result only. `policy` is written once on every result a
verification gives, an accepted file's and a rejected file's alike, and names
the mode in `trust` (`roots` or `none`) and `revocation` (`crl` or `none`); no
signature repeats it. A result that holds an `error` alone, for an input that
was not read whole or a result a [host limit](host-limits.md) replaced, has no
`policy`, and its state is the command's mode. One verification uses one mode,
so every verified signature of an accepted file shows the same state: its
`path` and `time` are written exactly when `policy.trust` is `roots`, and its
timestamp's `path` follows them. A file's `warnings` say the same of the mode
in an open vocabulary: `trust_not_checked` when `policy.trust` is `none`, and
`revocation_not_checked` when `policy.revocation` is `none`.
`appx.code_integrity_catalog` is written only on an MSIX/AppX package that
has a catalog. `policy.require_critical_tsa_eku` is `true` only when the
critical-TSA-EKU policy was in force (`--require-critical-tsa-eku` or
`VerifyOptions::require_critical_tsa_eku`) outside integrity-only
verification
([POLICY-005](policy.md#policy-005-a-result-reports-whether-the-tsa-eku-had-to-be-critical)).
`policy.allow_countersignature_content_type` is `true` only when the
allowance for a legacy Authenticode countersignature's contentType id-data
was in force (`--allow-countersignature-content-type` or
`VerifyOptions::allow_countersignature_content_type`), in every mode, and
always `false` for an RDP signature
([POLICY-006](policy.md#policy-006-a-result-reports-whether-a-countersignature-could-carry-contenttype-id-data)).

| Member | parse-only | integrity-only | revocation-disabled | trusted |
| --- | --- | --- | --- | --- |
| `/command` | `"parse"` | `"verify"` | `"verify"` | `"verify"` |
| `/results/0/verification_performed` | `false` | absent | absent | absent |
| `/results/0/policy/require_critical_tsa_eku` | absent | `false` | `false` | `false` |
| `/results/0/policy/allow_countersignature_content_type` | absent | `false` | `false` | `false` |
| `/results/0/policy/trust` | absent | `"none"` | `"roots"` | `"roots"` |
| `/results/0/policy/revocation` | absent | `"none"` | `"none"` | `"crl"` |
| `/results/0/signatures/0/verified` | absent | `true` | `true` | `true` |
| `/results/0/signatures/0/path` | absent | absent | present | present |
| `/results/0/signatures/0/time` | absent | absent | present | present |
| `/results/0/appx/code_integrity_catalog/signature_verified` | absent | `false` | `false` | `false` |

- **parse-only**: `command` is `parse` and each successful result has
  `verification_performed: false`. Nothing was verified: not the file's
  digest, not a signature, not a certificate ([parse command](library.md#parse-command)).
- **integrity-only** (`--integrity-only`, `VerifyOptions::integrity_only`): the
  file's digests and the signatures the [signature policy](policy.md#policy-001-the-signature-policy-selects-which-signatures-must-verify)
  requires verified (under `any` a signature may have failed: read `verified`
  on each entry of `signatures`); no certificate path was built, so the
  publisher is not trusted. `policy.trust` and `policy.revocation` are `none`,
  and the result warns of both.
- **revocation-disabled** (`--no-revocation`, `RevocationPolicy::Disabled`): a
  path to a configured root was validated; revocation was not checked.
  `policy.trust` is `roots`, `policy.revocation` is `none`, and the result
  warns `revocation_not_checked`.
- **trusted**: a path to a configured root was validated and every
  certificate's revocation status was found good from CRLs. `policy.trust`
  is `roots` and `policy.revocation` is `crl`.
- **package-hashed but not independently verified catalog**: an MSIX/AppX
  package's `AppxMetadata/CodeIntegrity.cat` is covered by the package
  signature through its `AXCI` digest (listed in `appx.components`), but its
  own catalog signature is never verified ([appx.md](appx.md)). The result
  writes `appx.code_integrity_catalog` with `signature_verified: false`, and
  the warning `catalog_not_verified`, in every mode, trusted included; it is
  orthogonal to the four states above.

Cases pin most cells, each under its entry or its claim in
`tests/decision-claims.json`:
`inspect-001-tampered-image` pins `verification_performed` (INSPECT-001);
`policy-011-integrity-only-reports-neither`,
`policy-011-no-revocation-reports-the-path-alone` and
`policy-011-trusted-reports-path-and-revocation` pin `policy.trust` and
`policy.revocation`, and
`policy-011-integrity-only-warns-that-neither-was-checked`,
`policy-011-no-revocation-warns-that-revocation-was-not-checked` and
`policy-011-trusted-warns-of-nothing` the warnings beside them, the first
with `path` and `time` absent (POLICY-011);
`cli-path-list-a-signer-and-its-timestamp-name-their-paths` pins `path` of a
signature and of its timestamp in trusted mode and
`cli-path-list-an-integrity-only-result-names-no-path` both absent under
integrity-only (`CLI-` claim `path-list`), on `tsa-good.exe`; `pe-006-pe64`
pins `path` without revocation (PE-006);
`time-005-intermediate-not-after-exact` pins `time` without revocation
(TIME-005) and `path-003-good-basic` in trusted mode (PATH-003); and
`appx-001-catalog` pins `signature_verified: false` and its warning in trusted
mode (APPX-001);
`policy-005-integrity-only-reports-no-critical-tsa-eku-requirement` and
`policy-005-the-default-reports-no-critical-tsa-eku-requirement` pin
`policy.require_critical_tsa_eku` `false` in integrity-only and trusted mode
(POLICY-005), on `tsa-good.exe`.
`policy-006-the-default-reports-no-countersignature-content-type-allowance`
pins `policy.allow_countersignature_content_type` `false` in trusted mode, on
`good-countersignature.exe`, and the `policy-006-the-allowance-is-reported`,
`-reported-for-integrity-only` and `-reported-without-revocation` cases `true`
with the option in trusted, integrity-only and revocation-disabled mode, on
`good-countersignature-content-type-data.exe`, and
`policy-006-the-allowance-is-reported-false-for-rdp` `false` with the option on
`good-rdp-countersignature.rdp` (POLICY-006);
the row's `false` cells in integrity-only and revocation-disabled mode without
the option, and its `absent` cell for `parse`, are pinned only by the check
below.
No case yet pins `policy.require_critical_tsa_eku` absent from `parse` or
`false` without revocation, or the catalog in the other two modes; until
POLICY-T006 adds them, only the check below does, for the reasons in this
document. The fixtures are `good-pe64.exe` for parse-only and
`good-appx-catalog.msix`, with `root.der` and `good.crl`, for the rest. Check:
`the_documented_verification_states_match_the_output` in
`tests/cli/compatibility.rs` runs the four commands and compares every cell of
this table with the output, so a changed member or a changed table fails. It
runs the three `verify` commands on `time-nested-expired-timestamped.exe` too,
a primary signature and a nested one with an RFC 3161 timestamp, and requires
each `signatures/0` row of every signature and the `path` row of every
`timestamp`.

## Supplied artifacts and selected evidence

A **supplied artifact** is evidence offered to the verifier: embedded in the
file, given with `--roots` or `--crl`, or fetched by a `CrlSource`. Listing it
says nothing about whether it was used or valid. **Selected evidence** is what
decided the result. A result never relabels a supplied artifact as selected;
selected evidence gets its own member.

| Selected evidence | Supplied artifacts |
| --- | --- |
| `signatures[].signer`: the signer certificate the SignerInfo names, by subject and SHA-256 | the certificates a signature's SignedData carries, untrusted path candidates: an answer names none of them unless it is the signer or on a path; `certificates` holds them under `--include certificates`, and the library gives them as `VerifiedSignature::certificates` |
| `signatures[].path`: the validated path, signer to anchor, each certificate by subject and SHA-256 | non-X.509 certificate choices: `verify` prints none; the library keeps their DER (`VerifiedSignature::other_certificate_choices`, `Timestamp::other_certificate_choices`) and `parse` prints them in `certificate_choices` |
| `signatures[].timestamp.signer` and `signatures[].timestamp.path` | the certificates an RFC 3161 token carries: in `certificates` under `--include certificates`, and `Timestamp::certificates` in the library |
| `signatures`: each signature's own result, `verified` and, when it failed, its `error` | `crls` of the result, written under `--include crls`: every CRL the trust store held when revocation was checked, once, by SHA-256 and as PEM, used or not ([CRL-065](crl.md#crl-065-a-result-lists-no-crl-unless-asked-and-then-each-crl-its-trust-store-held-once-by-sha-256-and-pem)); `Verification::crls` in the library |
| a signature's `decided_without_next_update` warnings: each certificate of a path, or of the own path of a CRL signer it relied on, whose status a CRL without nextUpdate decided, with that CRL's SHA-256 (CRL-002) | `crl_retrieval.artifacts` and `crl_retrieval.failures`: what a source returned or failed to return |
| a signature's `revoked_after_signing` warnings: the timestamped signer, when a CRL listing dated after the signing time for a reason that states no compromise did not revoke it (on the timestamp's path, the TSA, against its token's time, for those reasons or unspecified, TIME-017), with that CRL's SHA-256, the revocationDate, the invalidityDate when present and the reason (TIME-016) | |
| | every member of a `parse` report |

Only a `decided_without_next_update` warning names a CRL that decided a
certificate's revocation status, and only one without nextUpdate (a
`revoked_after_signing` warning names a CRL whose listing was discounted,
TIME-016); CRL-T002 adds a member for every deciding CRL, and until then the
result's `crls` is the supplied set only.

What `--include` adds is octets, and labels nothing as selected. A `crls`
entry's `pem` is the supplied artifact itself. `certificates` holds, once
each, the certificates of both columns: those the signatures and their
timestamp tokens carry, which are supplied artifacts, those of the paths,
the configured roots among them, and those that the error of a failed
signature names, which the file carries. Which of them decided the result is
what `signer` and `path` say, each naming a certificate by the `sha256` its
entry in `certificates` has.

## Inconsistencies found

The DOC-T006 inventory found these; each is tracked where named.

| Inconsistency | Tracked |
| --- | --- |
| Some `Option` fields serialize as `null` while others are omitted, sometimes in one struct (a signature's image digest omitted and its page hashes `null`, until LIB-T013; a timestamp's `fractional_seconds` omitted, `ParsedTimeReport.fractional_seconds` `null`, until INSPECT-T002; `CrlRetrievalArtifact.url` omitted, `CrlRetrievalFailure.url` `null` until CRL-T029) | Certificate and CRL values fixed in LIB-T012, signature, timestamp and revocation values in LIB-T013, parse-report values in INSPECT-T002, AppX architectures in APPX-T004, a retrieval failure's `url` in CRL-T029; none is left in [Serialized as null today](#serialized-as-null-today) |
| Only `UndecodedReason` and `CrlSourceErrorKind` were `#[non_exhaustive]`; `ErrorCode`, `Stage`, `SignaturePolicy`, `RevocationStatus`, `RdpValueType` and `AppxKind` were not | Fixed in DOC-T006; [migration note](library.md#report-enums-are-non_exhaustive) |
| No report struct was `#[non_exhaustive]`, so a new field broke a consumer's struct literal | Fixed in LIB-T014; [migration note](library.md#report-structs-are-non_exhaustive) |
| `digest_algorithm`, digest `algorithm` and `asn1_tag` were Rust `Debug` text (`Sha256`, `Tag(0x0c: UTF8String)`), unlike the snake-case `signature_algorithm.name` | Fixed in LIB-T015: [`DigestAlgorithm`](#vocabularies) and [ASN.1 tags](#asn1-tags) |
| A `read_failed` error's `details.io_kind` was Rust `Debug` text (`NotFound`) | Fixed in LIB-T020: [`read_failed`](problems.md#read_failed) |
| The messages of path and CRL errors were Rust `Debug` text (`UnknownIssuer`, `CertExpired { .. }`, `TrailingData(RevokedCertEntry)`) | Fixed in LIB-T021: [PATH-026](path.md#path-026-a-path-failure-is-reported-as-the-builders-error), [CRL-057](crl.md#crl-057-a-crl-the-reader-rejects-is-invalid_crl-with-the-readers-reason-and-name) |
| Closed string sets (`role`, `method`, `kind`, `format`, `package_type`, `component`, key usage and OID names, `command`) were `String` in Rust, so their values were not typed | Fixed in LIB-T016: [vocabularies](#vocabularies) |
| Members kept only for historical reports, against "Release status": codes `invalid_arguments`, `invalid_test_suite`, `test_assertion_failed`; stages `arguments`, `test_suite`; `CommandReport.error` and `CommandReport::failure`; the unused `InformationReport` | Fixed in LIB-T017: [migration note](library.md#members-kept-only-for-historical-reports-are-removed) |
| `AppxReport.kind` defaulted to `package` when absent, a reader for reports older than the field | Fixed in APPX-T003: [migration note](library.md#required-appxreportkind) |
| A result's `crls` lists every supplied CRL, used or not; no member names the CRL used, except a `decided_without_next_update` warning for a CRL without nextUpdate (and a `revoked_after_signing` warning for a listing discounted, TIME-016) | CRL-T002 |
| The output `schema_version` was written as a literal in two places (`CommandReport::failure` and `CommandReport::new`) | Fixed in LIB-T017: one constant, `domain::SCHEMA_VERSION`, and `CommandReport::failure` is removed |
| `details.certificate_sha256` of the path errors and of CRL-054's `invalid_key_usage` named a certificate by its re-encoding, which differs from the bytes the file holds for a certificate that does not re-encode to itself | Fixed in PATH-T030 |
| `CrlRetrievalFailure`'s comment cited RFC 7807, which RFC 9457 obsoletes | Fixed in DOC-T006 |
