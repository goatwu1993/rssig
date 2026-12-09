# rssig Problem Details

Every failed file-verification invocation emits one JSON Problem Details document using the
[RFC 9457](https://www.rfc-editor.org/rfc/rfc9457.html) data model. Each library
`VerificationError` serializes as the same kind of object. Successful verification
also emits JSON. Argument/configuration errors use plain text on stderr;
help/version use plain text on stdout. Neither emits a JSON report.

`type` is the primary machine-readable identifier, `title` is fixed per type,
and `detail` explains this occurrence. Type URIs are absolute and stable:
`https://github.com/goatwu1993/rssig/blob/main/docs/problems.md#<code>`.

The CLI omits optional `status` because it has no HTTP response; exit codes
remain 0 (success), 1 (verification/assertion failure), and 2 (arguments or
configuration failure). It omits optional `instance` because it does not assign
occurrence URIs. A file path alone does not identify a unique occurrence.

An HTTP adapter must send `application/problem+json` and, if it includes
`status`, match the actual HTTP response status. The table below documents
recommended HTTP statuses for adapters; those are never CLI exit codes.

## Extensions and multiple failures

Existing `code`, `stage`, `message`, `details`, and `causes` remain error
extensions. `message` preserves the previous API and equals `detail` for
emitted errors. Prefer `type` (or the typed Rust `ErrorCode`) over parsing
prose. `code`, `stage`, `message` and `details` come from the typed error that
decides: the outermost typed error in the chain, the error itself or another
error's source, unless it is a parser error whose own chain holds a typed
error, which then decides in its place
([CLI candidate rule `typed-layer`](cli.md#candidate-rules)).
`details` holds structured evidence such as expected/computed digests; a
value that could not be serialized is `{"serialization_error": "<message>"}`,
never `null` or left out (LIB-T023, LIB-T025), so a `details.crl` "left out
when it cannot be reported" below is one with no report to give, not one whose
report failed to serialize;
`causes` holds causal diagnostics: the message of every context the error
passed through, outermost first, then the causes an earlier conversion gave
the typed error, or its own message when none did (a parser error's own
causes, without its summary). All of these causes are kept when the error is converted again at a public
`verify_*` boundary ([CLI candidate rule `causes`](cli.md#candidate-rules)).
`message` stays the typed error's own, so `causes` may begin with contexts it
does not contain. With no typed error in the chain, `causes` are every message
in the chain and `message` joins them with `: `. An error built directly
rather than converted, such as `read_failed` or a `crl_retrieval.failures`
entry for a denied request or an undecodable body, has no causes. An error
that is one signature's failure also carries `signature_policy` and
`signature_outcomes`, every signature checked with its own outcome
([POLICY-004](policy.md#policy-004-a-signatures-failure-carries-the-outcomes-checked-so-far-and-a-fatal-error-carries-none));
a fatal error, such as a container error or an exhausted limit, carries
neither, except under `any` when it follows a primary that failed with none of
its nested signatures verified: then the error is that primary's failure, and
the fatal error, `resource_limit_exceeded` say, appears only as the outcome of
the signature it stopped. Consumers must ignore unknown extension members and
treat an unknown `code` or `stage` as unknown, never as success; the
[compatibility conventions](compatibility.md#reading-conventions) say how codes, stages and
members are added.

The root document retains `schema_version`, `command`, `ok`, and `results`.
Historical command-level JSON failures contain the full error in `error` and
repeat its Problem Details members at the root. For current `verify` results,
the first failed input supplies the
root problem; `results` retains successful inputs and every per-file error in
input order. Every nested `error` is itself a Problem Details object.

The former product `test --cases` command has been retired. `invalid_test_suite` and
`test_assertion_failed` remain reserved for deserializing historical reports;
the current CLI exposes verification, PE/CMS parsing, help, and version. Tests run through Cargo.

The `parse` command uses the same per-file and root Problem Details structure.
A read or parse failure exits 1; usage errors exit 2. A successful parse reports
unverified metadata and does not establish a trusted publisher. See the
[parse command contract](library.md#parse-command).

## Problem types

| Code / URI fragment | Title | HTTP status | Meaning and corrective action |
| --- | --- | --- | --- |
| <a id="invalid_appx"></a>`invalid_appx` | Invalid MSIX/AppX package | 422 | Supply a bounded single package with consistent ZIP records, footprint XML, and complete block-map coverage. |
| <a id="unsupported_appx"></a>`unsupported_appx` | Unsupported MSIX/AppX package | 422 | Supply a supported package or embedded-package bundle; nested bundles and unsupported ZIP/compression profiles are rejected. See MSIX/AppX limits. |
| <a id="appx_digest_mismatch"></a>`appx_digest_mismatch` | MSIX/AppX package digest mismatch | 422 | Signed package components differ; inspect `details.component` and digest evidence. |
| <a id="block_hash_mismatch"></a>`block_hash_mismatch` | Block-map hash mismatch | 422 | A payload block differs from its signed block-map hash. |
| <a id="appx_publisher_mismatch"></a>`appx_publisher_mismatch` | Package publisher mismatch | 422 | The manifest Publisher differs from the signing certificate subject, or a bundle package shares no binding signing certificate with the bundle ([POLICY-002](policy.md#policy-002-under-any-each-primary-verifies-on-its-own-and-only-a-typed-signature-failure-is-set-aside)): the first primaries' under `--signatures all`, any verified signature's under `any`. |
| <a id="invalid_rdp"></a>`invalid_rdp` | Invalid RDP file | 422 | Supply supported Unicode RDP text, an unambiguous signature scope, and a valid signature frame. |
| <a id="unsupported_rdp_scope"></a>`unsupported_rdp_scope` | Unsupported RDP signature scope | 422 | A scope entry has no supported key/type mapping; inspect `details.scope`. |
| <a id="invalid_wsh"></a>`invalid_wsh` | Invalid Windows Script Host file | 422 | Supply supported text with one correctly framed VBScript/JScript block or single-job WSF signature. See [WSH limits](wsh.md). |
| <a id="invalid_powershell"></a>`invalid_powershell` | Invalid PowerShell script | 422 | Supply supported Unicode text with one complete terminal hash-comment signature block. |
| <a id="script_digest_mismatch"></a>`script_digest_mismatch` | Script digest mismatch | 422 | The computed UTF-16LE script digest differs from its signed digest. Obtain the original signed text, including BOM and line endings, or re-sign it. |
| <a id="invalid_navx"></a>`invalid_navx` | Invalid NAVX container | 422 | Supply a complete NAVX header, payload, and consistent NXSB wrapper; see [NAVX limits](navx.md). |
| <a id="navx_digest_mismatch"></a>`navx_digest_mismatch` | NAVX digest mismatch | 422 | Header or payload differs from its signed digest; obtain the original package or re-sign it. |
| <a id="invalid_cab"></a>`invalid_cab` | Invalid CAB container | 422 | Supply a complete supported single-volume cabinet; see CAB layout limits. |
| <a id="cab_digest_mismatch"></a>`cab_digest_mismatch` | CAB digest mismatch | 422 | The computed cabinet digest differs from its signed digest. Obtain the original signed cabinet or re-sign it. |
| <a id="invalid_pe"></a>`invalid_pe` | Invalid PE image | 422 | Supply a complete supported PE image. |
| <a id="unsupported_format"></a>`unsupported_format` | Unsupported input format | 422 | The input matches no supported format (PE, MSI/MSP, CAB, NAVX, PowerShell, WSH, RDP or MSIX/AppX), so no format parser was selected; the stage is `input`. `details.recognized_format` names a format rssig recognises but does not verify, from its own vocabulary, not the result-level `format`: `security_catalog` for a security catalog, a SignedData of a certificate trust list whose usage is szOID_CATALOG_LIST (CAT-T001). Supply a file of a supported format. A file that starts with `MZ` is read as a PE and is `invalid_pe` when broken ([CLI candidate rule `format-detection`](cli.md#candidate-rules)). |
| <a id="unsigned"></a>`unsigned` | Missing embedded signature | 422 | Supply a file of a supported format (PE, MSI/MSP, CAB, NAVX, PowerShell, WSH, RDP or MSIX/AppX) that carries its signature; what counts as none is each format's `unsigned` rule. |
| <a id="invalid_certificate_table"></a>`invalid_certificate_table` | Invalid certificate table | 422 | Replace the damaged or unsupported certificate table with a valid signed artifact. |
| <a id="resource_limit_exceeded"></a>`resource_limit_exceeded` | Verification resource limit exceeded | 422 | Aggregate verification work exhausted; inspect `details.resource`, `limit`, `used`, and `requested`. No partial verdict is returned. See [verification budgets](verification-budgets.md) and [CLI host limits](host-limits.md). |
| <a id="malformed_cms"></a>`malformed_cms` | Malformed CMS data | 422 | Supply a well-formed supported CMS signature. |
| <a id="unsupported_algorithm"></a>`unsupported_algorithm` | Unsupported algorithm | 422 | Use a supported digest and signature algorithm. |
| <a id="weak_algorithm"></a>`weak_algorithm` | Weak algorithm disallowed | 422 | Re-sign with SHA-256 or stronger; allow SHA-1 only through the explicit `--allow-sha1` opt-in. |
| <a id="image_digest_mismatch"></a>`image_digest_mismatch` | PE image digest mismatch | 422 | The computed PE digest differs from the digest covered by the signature. Obtain the original signed image or re-sign the changed image. |
| <a id="page_hash_mismatch"></a>`page_hash_mismatch` | Page hash mismatch | 422 | The image page hashes differ from the signed values. Obtain the original image or re-sign it. |
| <a id="ambiguous_signer_certificate"></a>`ambiguous_signer_certificate` | Ambiguous signer certificate | 422 | Distinct embedded certificates match the signer issuer and serial. `details.matching_certificates` counts all matching entries, including duplicates. Supply an unambiguous signed artifact. |
| <a id="invalid_signature"></a>`invalid_signature` | Invalid signature | 422 | The cryptographic signature is invalid. Obtain a correctly signed artifact. |
| <a id="content_digest_mismatch"></a>`content_digest_mismatch` | Content digest mismatch | 422 | CMS content differs from its signed digest. Obtain an intact signature. |
| <a id="invalid_timestamp"></a>`invalid_timestamp` | Invalid timestamp | 422 | Supply a valid supported timestamp. When an RFC 3161 token's TSTInfo `tsa` names nothing in the TSA certificate that verified it (TSA-006: a directoryName its subject or a subjectAltName directoryName, by RFC 5280 name comparison; any other GeneralName a subjectAltName entry with the same DER), `details.reason` is `tsa_name_mismatch`, with `details.tsa_name` the GeneralName's DER in hex and `details.certificate` the TSA certificate (TSA-008). A malformed `tsa` field or subjectAltName has no `details.reason`. A countersignature's contentType failure (CMS-006) names `details.reason`: `countersignature_content_type_not_allowed` (a contentType is present and `--allow-countersignature-content-type` is not in force or does not apply, as on an RDP signature) or `countersignature_content_type_not_id_data` (the option is in force and the value is not id-data) (POLICY-006). |
| <a id="timestamp_imprint_mismatch"></a>`timestamp_imprint_mismatch` | Timestamp imprint mismatch | 422 | The timestamp is bound to different signature bytes. Obtain a correctly timestamped signature. |
| <a id="timestamp_in_future"></a>`timestamp_in_future` | Timestamp is in the future | 422 | Check the validation time and timestamp; supply a timestamp no later than validation time. |
| <a id="certificate_expired"></a>`certificate_expired` | Certificate expired | 422 | Supply a certificate valid at the applicable validation time or an acceptable timestamp. |
| <a id="certificate_not_yet_valid"></a>`certificate_not_yet_valid` | Certificate not yet valid | 422 | Check the validation time and certificate validity interval. |
| <a id="untrusted_root"></a>`untrusted_root` | Untrusted root certificate | 422 | Configure an independently trusted root for this certificate chain. |
| <a id="invalid_eku"></a>`invalid_eku` | Invalid extended key usage | 422 | Use a certificate with the required code-signing or timestamping EKU. At `timestamp`, `details.reason` names what the TSA certificate failed (TSA-009): `tsa_eku_missing`, `tsa_eku_not_exclusive`, or `tsa_eku_not_critical` (only under `--require-critical-tsa-eku`). At `certificate_chain`, a path certificate whose extKeyUsage does not list the usage has `details.failure` `required_eku_not_found`, with `details.present_ekus` the purposes it lists as `{oid, hex}` (`oid` only when its octets are an OID), and one whose extKeyUsage lists none has `empty_eku_extension` (PATH-026, LIB-T021). |
| <a id="invalid_key_usage"></a>`invalid_key_usage` | Invalid key usage | 422 | Use certificates with key usage appropriate to their role. At `revocation`, a CRL issuer whose KeyUsage lacks cRLSign signs no usable CRL (CRL-015), with `details.affected_certificate` the certificate the CRL was for and `details.crl` the CRL (left out when it cannot be reported, never `null`, LIB-T012); when the issuer is a configured root and a configured root with its name and key has a KeyUsage that does not decode while none has one that decodes and omits cRLSign, `details.reason` is `malformed_extension`, with `details.extension` `2.5.29.15` and `details.certificate_sha256` that root (CRL-053, CRL-054). |
| <a id="certificate_revoked"></a>`certificate_revoked` | Certificate revoked | 422 | Replace the revoked signing certificate and obtain a new signature. `details.affected_certificate` names the revoked certificate and `details.crl` the CRL that lists it (left out when it cannot be reported, never `null`, LIB-T012). When another candidate path could still verify with a CRL, `details.certificates_without_crl` names its certificates without one, and `details.certificates_with_expired_crl` or `details.certificates_with_replaceable_crl` those whose CRLs a source could replace; `--fetch-crls` asks about them, and `details.retrieval_aborted` is `true` when a source abort cut retrieval short for a certificate the result names (CRL-047). |
| <a id="crl_expired"></a>`crl_expired` | CRL expired | 422 | Supply a fresh, locally available CRL for the applicable issuer. `details.certificates_with_expired_crl` names the certificates whose only CRLs have expired; `--fetch-crls` asks the source about them, and `details.retrieval_aborted` is `true` when a source abort cut retrieval short for a certificate the result names (CRL-047). `details.crl` is the CRL, left out when it cannot be reported (never `null`, LIB-T012). |
| <a id="crl_not_yet_valid"></a>`crl_not_yet_valid` | CRL not yet valid | 422 | Check the validation time and supply a CRL already valid at that time. `details.certificates_with_replaceable_crl` and `details.certificates_with_expired_crl` name the certificates a CRL source is asked about, and `details.retrieval_aborted` is `true` when a source abort cut retrieval short for a certificate the result names (CRL-047). `details.crl` is the CRL, left out when it cannot be reported (never `null`, LIB-T012). |
| <a id="invalid_crl_signature"></a>`invalid_crl_signature` | Invalid CRL signature | 422 | Supply a CRL signed by the correct issuer. `details.crl` is the CRL, left out when it cannot be reported (never `null`, LIB-T012). |
| <a id="crl_fetch_failed"></a>`crl_fetch_failed` | CRL retrieval failed | 422 | A CRL request failed. Reported in `crl_retrieval.failures` and by `CrlSource` implementations, not as a verification result; missing evidence is `revocation_unknown`. |
| <a id="crl_fetch_aborted"></a>`crl_fetch_aborted` | CRL retrieval aborted | 422 | The CRL source stopped retrieval (its budget, such as the built-in source's 64 requests per verification (`details.resource` `crl_requests`) or 16 HTTP requests, its deadline or cancellation) before revocation status was known: the abort left a certificate without a CRL unasked or cut its request short (CRL-047). An abort after every such certificate was asked, none of them in the request it cut short, leaves `revocation_unknown`. Retry later or supply the CRLs locally. |
| <a id="crl_fetch_denied"></a>`crl_fetch_denied` | CRL retrieval denied | 422 | URL, destination, distribution-point shape or HTTP framing is outside the supported retrieval policy. Reported in `crl_retrieval.failures`, not as a verification result. See [CRL retrieval](crl-retrieval.md). |
| <a id="revocation_unknown"></a>`revocation_unknown` | Revocation status unknown | 422 | Supply the required current CRLs for the complete chain. `details.certificates_without_crl` names each certificate without a CRL, `details.unusable_crl` the most specific CRL that could not be used (its `details.crl` left out when that CRL cannot be reported, LIB-T012), `details.certificates_with_expired_crl` and `details.certificates_with_replaceable_crl` the certificates a CRL source is asked to replace a CRL for. After a source aborted, it stands only when every certificate without a CRL was already asked and none was in the request the abort cut short (CRL-047). |
| <a id="invalid_crl"></a>`invalid_crl` | Invalid CRL | 422 | Supply a well-formed supported CRL. `details.certificates_with_replaceable_crl` and `details.certificates_with_expired_crl` name the certificates a CRL source could replace a CRL for, and `details.retrieval_aborted` is `true` when a source abort cut retrieval short for a certificate the result names (CRL-047). When an applicable CRL cannot be used, `details.reason` is one of `malformed_authority_key_identifier`, `unknown_critical_extension` (including a critical cRLNumber, CRL-052), `delta_crl`, `indirect_crl`, `issuing_distribution_point`, `crl_version`, `malformed_extensions`, `revocation_reasons_partitioning`, `revocation_reason`, `invalid_crl_number`, `distribution_point_scope` (a CRL scoped to a named distribution point that a covered certificate does not list), `certificate_distribution_points` (the certificate's own cRLDistributionPoints cannot be read, so a partitioned CRL's point cannot be matched; the CRL itself may be well formed), `unsupported_signature_algorithm` (a CRL signed with an algorithm the engine cannot verify), `ambiguous_issuer_keys` (rssig's accepted-path rule: two issuers of one name with different keys whose chosen CRLs do not each name their issuer's key; reported as `certificate_chain_invalid`, not `invalid_crl`) or `unsupported_or_malformed` (any other rejection by rssig's CRL reader, CRL-057, with, for a defect the reader names (not a CRL without nextUpdate that could not be judged), `details.failure` `bad_der`, `bad_der_time`, `repeated_extension`, `invalid_serial_number`, `signature_algorithm_mismatch` or `trailing_data`, and `details.structure` for the last; its message says the defect in words, never Rust `Debug` text, LIB-T021), and `details.crl` describes the CRL (left out when it cannot be reported, never `null`, LIB-T012). Revoked entries are parsed eagerly, and feature support is reported before freshness. |
| <a id="invalid_certificate"></a>`invalid_certificate` | Invalid certificate | 422 | Supply a well-formed supported certificate. |
| <a id="certificate_chain_invalid"></a>`certificate_chain_invalid` | Invalid certificate chain | 422 | Supply valid intermediate certificates and a configured trust anchor. A failure of the path builder carries `details.failure`, its name in snake case (`bad_der`, `ca_used_as_end_entity`, `name_constraint_violation`, `invalid_signature`, `trailing_data`, `unsupported_signature_algorithm` and the rest PATH-026 lists), with `details.structure` for `trailing_data` and, for `unsupported_signature_algorithm` and `signature_algorithm_key_mismatch`, `details.signature_algorithm` (and `details.public_key_algorithm`) as `{oid, hex}`: the dotted OID of an algorithm identifier that opens with one, and its content octets in hex; its message says the failure in words, never Rust `Debug` text (LIB-T021). `details.reason` is `malformed_extension` when a path certificate carries an extension that does not decode (PATH-013), with `details.extension` its OID and `details.certificate_sha256` the certificate (except an intermediate whose basicConstraints, extKeyUsage or nameConstraints does not decode, or whose subjectAltName or cRLDistributionPoints is not a SEQUENCE, which webpki rejects itself, reported with `details.failure` `bad_der` and no reason; the signer's own failure carries `details.certificate`, whose `undecoded_extensions` marks a basicConstraints, keyUsage or extKeyUsage the report could not decode (PATH-015), but not `required_eku`, as it is judged before any usage), `repeated_extension` when a path certificate carries an extension more than once (PATH-014), with the same details (except an intermediate that repeats an extension webpki keeps, reported with `details.failure` `repeated_extension` and no reason), `unknown_critical_extension` when a path certificate marks critical an extension rssig does not process (PATH-006), with the same details (`required_eku` only for an intermediate) (except an intermediate webpki itself rejects for a critical extension it does not keep, reported with `details.failure` `unsupported_critical_extension` and no reason), `no_valid_policy` when the path's policy constraints leave no valid policy where one is required (PATH-027), `any_policy_mapped` when an issuer's policyMappings maps anyPolicy (PATH-027), with `details.extension` `2.5.29.33` and `details.certificate_sha256` that issuer, `policy_tree_limit` when the path's policy tree would pass 1,000 nodes or take its search's policy steps past 100,000 (PATH-029) (each policy reason with `required_eku`, as every path failure; a certificate policy extension or qualifier that does not decode is `malformed_extension`, PATH-028), or `ambiguous_issuer_keys` (see `invalid_crl`). Where the result would otherwise be `untrusted_root`, an embedded certificate webpki cannot parse (one that repeats its subjectAltName, say), even one on no path, gives this code with the builder's failure in words and in `details.failure` and no `details.reason`; it can replace PATH-008's `invalid_key_usage` too, and how it ranks against other results is open (PATH-T019, PATH-T011). |
| <a id="read_failed"></a>`read_failed` | Input read failed | 404 | Check the input path and file access permissions. `details.file` is the input path as text, and `details.file_hex` its exact bytes when it is not UTF-8 ([CLI candidate rule `input-names`](cli.md#candidate-rules), CLI-T003), and `details.io_kind` names the failure in a vocabulary mapped from Rust's `std::io::ErrorKind`, open to additions like every vocabulary ([reading conventions](compatibility.md#reading-conventions)) (`not_found`, `permission_denied`, `is_a_directory` (never for the input itself: a directory input opens, and is then refused as not a regular file), `not_a_directory` (a path component is a file), `invalid_filename` (a name too long, say), `invalid_input` (an input that opens but is not a regular file, such as a directory, a FIFO or a device, or an operating system EINVAL), `resource_busy`, `timed_out`, `stale_network_file_handle`, `out_of_memory`), or `other` for any kind outside it, such as an I/O error (EIO), a symbolic link loop (ELOOP) or too many open files (EMFILE), whose kinds Rust has not stabilized, or a socket, which does not open (ENXIO on Linux, EOPNOTSUPP on macOS), never Rust `Debug` text ([CLI candidate rule `report-vocabulary`](cli.md#candidate-rules), LIB-T020); `details.os_error` is the raw OS error number, left out when there is none, as for an input refused as not a regular file (LIB-T022). |
| <a id="invalid_arguments"></a>`invalid_arguments` | Invalid arguments | 400 | Retained for historical JSON reports/adapters; the CLI now emits plain usage diagnostics. Consult `--help`. |
| <a id="configuration"></a>`configuration` | Invalid configuration | 400 | Retained for historical JSON reports/adapters; CLI configuration errors are plain text. Correct the roots, CRLs, or verification policy described in the diagnostic. |
| <a id="invalid_test_suite"></a>`invalid_test_suite` | Invalid testcase suite | 400 | Supply an existing, valid testcase suite matching the supported schema. |
| <a id="test_assertion_failed"></a>`test_assertion_failed` | Testcase assertions failed | 422 | Inspect each result and its failures; fix the behavior or incorrect test configuration. |
| <a id="internal_error"></a>`internal_error` | Internal error | 500 | Inspect the diagnostic extensions and report the failure with a reproducing input. The CLI gives it at `input` to a file whose result does not serialize, which no domain report does, with the message `serializing the result: <text>` (the serializer's text cut to 1 KiB); when it replaces a failure, `details.original_code` and `details.original_stage` name the failure it replaced ([CLI candidate rule `input-names`](cli.md#candidate-rules)). |
| <a id="invalid_msi"></a>`invalid_msi` | Invalid MSI container | 422 | Supply a complete, supported CFB container with unambiguous signature streams and valid stream chains. |
| <a id="package_digest_mismatch"></a>`package_digest_mismatch` | MSI package digest mismatch | 422 | The package content/CLSID digest differs from the signed digest. Obtain the original package or re-sign it. |
| <a id="extended_digest_mismatch"></a>`extended_digest_mismatch` | MSI extended digest mismatch | 422 | The extended metadata hash differs from the supplied Ex stream. Obtain the original metadata or re-sign the package. |
