# CLI decisions

**Skeleton.** This index is not numbered yet. It answers one question: **What does the command line accept and report?** Its format and the rule for placing a decision are in [Decision indexes](decisions.md#which-index).

## Output contract

The rules of the output:

- Verification emits exactly one JSON document on stdout, including per-file
  failures. Argument/configuration errors use plain text on stderr (exit 2);
  help/version use plain text on stdout (exit 0). Any command exits 2 when its
  output cannot be written, or, on Linux and macOS, when stdout is closed or
  not open for writing at start (`output-stream` below). Keep logs off stdout.
- The document has `schema_version` (2), `command`, `ok` and `results`, one
  result for each FILES argument in argument order, and, when a file failed,
  the Problem Details members of the first failure
  ([problems.md](problems.md#extensions-and-multiple-failures)). The result
  of a file is an answer: who signed it, under which policy, and what
  qualifies that. It names a certificate by its subject and SHA-256 and holds
  no certificate and no CRL but those `--include` asks for (`include` below),
  so it does not grow with them ([size](#the-size-of-an-answer)). The Serde
  types are in `engine/src/domain.rs` (`Answer`, `RejectedAnswer`, written
  through `FileSuccess` and `FileFailure`); the library's result they are
  built from, which gives the certificates and CRLs as objects, is in
  [library.md](library.md#the-verification-result).
  An error names its CRL by its SHA-256, issuer and dates, bounded whatever the
  CRL holds: at most 16 `crl_entries` with three extensions each, and a count of
  the rest (`crl_entries_omitted`, `extensions_omitted`), and an issuer over 256
  octets, or an entry extension over 32, by its length and SHA-256; under 18 KiB
  of JSON in all
  ([CRL-065](crl.md#crl-065-a-result-lists-no-crl-unless-asked-and-then-each-crl-its-trust-store-held-once-by-sha-256-and-pem)).
  Preserve DER encodings for unfamiliar values. A supplied CRL
  must not be labeled individually verified merely because it was loaded.
- Errors carry a typed stable `code`, verification `stage`, readable `message`,
  structured `details`, and causal diagnostics. Consumers match enum codes,
  never prose. Add declarative spec cases and Rust assertions for serialized domain fields before extending the schema.

[`tests/output.schema.json`](../tests/output.schema.json) states the document
as a JSON schema: every member of a result, those of `rdp`, `appx`,
`crl_retrieval` and an error's `details` included, with its type and whether it is
always written, and most of the rules below on when another is ([how it is held to the code](testing.md#portable-cli-specification)).

### A file that verifies

`signatures` lists every signature of the file, the failed ones too: under
`--signatures any` a file verifies beside a signature that failed, so the
length of the list does not count the verified ones. Read `verified` on each
entry.

```sh
rssig verify --no-system-roots --roots fixtures/root.der --crl fixtures/good.crl --time 1800000000 fixtures/tsa-good.exe
```

```json
{
  "command": "verify",
  "ok": true,
  "results": [
    {
      "file": "fixtures/tsa-good.exe",
      "file_sha256": "5e7a2e56...",
      "format": "pe_authenticode",
      "ok": true,
      "policy": {
        "allow_countersignature_content_type": false,
        "require_critical_tsa_eku": false,
        "revocation": "crl",
        "signatures": "all",
        "trust": "roots",
        "validation_time": 1800000000
      },
      "signatures": [
        {
          "digest_algorithm": "sha256",
          "digests": {
            "image": {
              "algorithm": "sha256",
              "value": "dea5b510..."
            }
          },
          "nested_depth": 0,
          "path": [
            {
              "sha256": "c7c035de...",
              "subject": "CN=rssig test publisher"
            },
            {
              "sha256": "240a0d89...",
              "subject": "CN=rssig test root"
            }
          ],
          "signer": {
            "sha256": "c7c035de...",
            "subject": "CN=rssig test publisher"
          },
          "time": {
            "at": 1800000000,
            "from": "timestamp"
          },
          "timestamp": {
            "kind": "rfc3161",
            "path": [
              {
                "sha256": "1cf96e86...",
                "subject": "CN=rssig test TSA"
              },
              {
                "sha256": "240a0d89...",
                "subject": "CN=rssig test root"
              }
            ],
            "signer": {
              "sha256": "1cf96e86...",
              "subject": "CN=rssig test TSA"
            },
            "signing_time": 1800000000
          },
          "verified": true,
          "warnings": []
        }
      ],
      "warnings": []
    }
  ],
  "schema_version": 2
}
```

Each SHA-256 is 64 hexadecimal digits, cut here. The members of the result:

| Member | Written | Meaning |
| --- | --- | --- |
| `file`, `file_hex` | always; `file_hex` for a path that is not UTF-8 | The input (`input-names` below). |
| `ok` | always | `true`. |
| `format` | always | The format the file was verified as (`VerifiedFormat`, [values](compatibility.md#vocabulary-values)). |
| `file_sha256` | always | SHA-256 of the file. |
| `policy` | always | The mode the verification judged in, once for the result: `signatures` (`all` or `any`, [POLICY-001](policy.md#policy-001-the-signature-policy-selects-which-signatures-must-verify)); `trust` (`roots`: a path to a configured root was required of every signer and TSA; `none`: integrity only, no path was built); `revocation` (`crl`: the revocation of each path's certificates was checked against CRLs; `none`: not checked, with `--no-revocation` or `--integrity-only`); `validation_time`, the time the verification was given, in seconds since the Unix epoch; `require_critical_tsa_eku` ([POLICY-005](policy.md#policy-005-a-result-reports-whether-the-tsa-eku-had-to-be-critical)); `allow_countersignature_content_type` ([POLICY-006](policy.md#policy-006-a-result-reports-whether-a-countersignature-could-carry-contenttype-id-data)). The [verification states](compatibility.md#verification-states) are read from `trust` and `revocation`. |
| `signatures` | always | Every signature, primary and nested, in file order (a primary, then its nested signatures depth first), verified or failed ([POLICY-003](policy.md#policy-003-a-result-names-the-signature-policy-and-every-signatures-outcome)). |
| `warnings` | always, empty or not | What qualifies the file's answer ([warnings](#warnings)). |
| `rdp` | an RDP file | What the signature covers: `signscope`, `signed_settings`, `unsigned_settings`, `full_file_signed`, `canonical_sha256` ([rdp.md](rdp.md)). |
| `appx` | an MSIX/AppX package or bundle | The package's own report ([appx.md](appx.md)). Each entry of `bundle_packages` holds in `verification` the answer of that member: `format`, `file_sha256`, `policy`, `signatures`, `warnings` and `appx`, and never `certificates` or `crls`, which the bundle's result lists. |
| `crl_retrieval` | with `--fetch-crls`, whether a source was asked or not | What retrieval did: `artifacts` and `failures` ([CRL retrieval](crl-retrieval.md)). |
| `certificates`, `crls` | only under `--include`, and only when not empty | Lists of `{sha256, pem}` (`include` below). |

The members of an entry of `signatures`:

| Member | Written | Meaning |
| --- | --- | --- |
| `verified` | always | Whether this signature verified completely under the policy. |
| `nested_depth` | always | 0 for a primary signature, one more for each nesting level. |
| `parent` | a nested signature | The position, in the same list, of the signature whose nested-signature attribute carries this one. |
| `digest_algorithm` | a verified signature | The algorithm of the content digest the signature signs (`report-vocabulary` below). |
| `digests` | a verified signature that signs a digest of the file | `image`, `package`, `script`, `extended` and `page_hashes`, each `{algorithm, value}` and each written only when the format and the signature have it: `value` is the signed digest, which the file's content was found to have. An RDP signature has no `digests`. |
| `signer` | a verified signature | The signer's certificate, `{sha256, subject}` (`path-list` below). |
| `path` | a verified signature, when `policy.trust` is `roots` | The signer's certificate path, the signer first and the configured root last (`path-list` below). |
| `time` | a verified signature, when `policy.trust` is `roots` | The time the path was judged at: `at`, in seconds since the Unix epoch, and `from`, which is `timestamp` (the signature's verified timestamp gave it) or `validation_time` (the signature has no timestamp, or its signer has the lifetime-signing EKU; [validation time](validation-time.md)). |
| `timestamp` | a verified signature that is timestamped | `kind` (`rfc3161` or `pkcs9_countersignature`), `signing_time` in whole seconds, `fractional_seconds` (the exact digits after the seconds, when the timestamp states any), `signer` (the TSA's certificate) and, when `policy.trust` is `roots`, `path` (the TSA's). |
| `error` | a failed signature | Why it failed, an error object ([problems.md](problems.md)). |
| `warnings` | always, empty or not | What qualifies this signature ([warnings](#warnings)); empty for a failed one. |

### A rejected file

```sh
rssig verify --no-system-roots --roots fixtures/root.der --crl fixtures/good.crl --time 1800000000 fixtures/bad-nested-signature.exe
```

```json
{
  "error": {
    "causes": [
      "CMS signature verification",
      "signature error"
    ],
    "code": "invalid_signature",
    "detail": "CMS signature verification: signature error",
    "details": {},
    "message": "CMS signature verification: signature error",
    "stage": "cms",
    "title": "Invalid signature",
    "type": "https://github.com/goatwu1993/rssig/blob/main/docs/problems.md#invalid_signature"
  },
  "file": "fixtures/bad-nested-signature.exe",
  "ok": false,
  "policy": {
    "allow_countersignature_content_type": false,
    "require_critical_tsa_eku": false,
    "revocation": "crl",
    "signatures": "all",
    "trust": "roots",
    "validation_time": 1800000000
  },
  "signatures": [
    {
      "nested_depth": 0,
      "verified": true
    },
    {
      "error": {
        "causes": [
          "CMS signature verification",
          "signature error"
        ],
        "code": "invalid_signature",
        "detail": "CMS signature verification: signature error",
        "details": {},
        "message": "CMS signature verification: signature error",
        "stage": "cms",
        "title": "Invalid signature",
        "type": "https://github.com/goatwu1993/rssig/blob/main/docs/problems.md#invalid_signature"
      },
      "nested_depth": 1,
      "parent": 0,
      "verified": false,
      "warnings": []
    }
  ],
  "warnings": []
}
```

| Member | Written | Meaning |
| --- | --- | --- |
| `file`, `file_hex`, `ok` | always | As above, with `ok` `false`. |
| `error` | always | Why the file was rejected: the deciding signature's error, or the file's own ([POLICY-003](policy.md#policy-003-a-result-names-the-signature-policy-and-every-signatures-outcome)), an error object ([problems.md](problems.md)). |
| `policy` | when a verification rejected the file | As above; `revocation` is `none` too where the check `--fetch-crls` makes of the whole input, without revocation, before its first request found the failure ([CRL-011](crl.md#crl-011-nothing-is-fetched-for-an-input-that-cannot-verify)). |
| `signatures` | when the error is a signature's, or a package's that does not bind to its bundle | The signatures checked until verification stopped, in file order; those of one bundle member where the error's `details.bundle_package` names it, and the bundle's own where a package does not bind to it ([POLICY-004](policy.md#policy-004-a-signatures-failure-comes-with-the-signatures-checked-so-far-and-a-fatal-error-with-none)). A failed entry is as in a file that verifies. A verified entry has `verified`, `nested_depth` and `parent` and nothing else, no `warnings` either: a verified signature of a rejected file says nothing for the file, and the library's `Rejection::signatures` gives the rest. |
| `warnings` | when a verification rejected the file | `trust_not_checked` and `revocation_not_checked` where the policy left them unchecked, and no other. |

A result with no verification behind it has `error` alone beside `file` and
`ok`: an input that could not be read (`read-errors` below) or is over an
input limit (`input_bytes`, `total_input_bytes`), and a result whose error the
command put in the place of a verification's, for a result over a
report limit (`report_bytes`, `total_report_bytes`, `failure_report_bytes`:
[host limits](host-limits.md)) or one it could not write. `--include` adds nothing to a rejected file's
result, which holds no certificate, no CRL and no format-specific member.

### Warnings

A warning is an object with a `code` and what tells it apart. It is no error
object: it has no `type`, `title`, `detail` or `message`. The vocabulary is
open, and a reader ignores a `code` it does not know.

| `code` | Of | Says | Other members |
| --- | --- | --- | --- |
| `trust_not_checked` | a file | No path to a configured root was required (`policy.trust` is `none`): the signatures say nothing about who signed (POLICY-011). | none |
| `revocation_not_checked` | a file | Revocation was not checked (`policy.revocation` is `none`; POLICY-008, POLICY-011). | none |
| `unsigned_settings` | an RDP file | The file has settings its signature does not cover, which `rdp.unsigned_settings` lists. | none |
| `catalog_not_verified` | a package | The package's code-integrity catalog was not verified: `appx.code_integrity_catalog.signature_verified` is `false`. | none |
| `decided_without_next_update` | a signature | A CRL without nextUpdate decided a certificate's revocation status. Such a CRL claims no expiry, so it is current however old it is ([CRL-002](crl.md#crl-002-a-crl-without-nextupdate-is-current)), and the warning names it ([CRL-069](crl.md#crl-069-a-crl-without-nextupdate-that-decides-a-status-is-named-in-a-warning)). | `path` (`signer` or `timestamp`: which path of the signature the certificate is on, or relied on it), `certificate_sha256` (as `path` names the certificate), `crl_sha256`, `crl_signer_sha256` (only when the certificate is on the own path of a CRL signer whose CRL decided a status on `path`, [CRL-007](crl.md#crl-007-a-crl-may-be-signed-by-any-certified-key-of-the-certificates-issuer): that signer's certificate) |
| `revoked_after_signing` | a signature | A CRL lists a certificate that was accepted: a timestamped signer listed after the signing time for a reason that states no compromise ([TIME-015](time.md#time-015-a-signer-revoked-after-its-timestamp-for-a-reason-that-states-no-compromise-stays-valid), [TIME-016](time.md#time-016-an-accepted-result-names-the-newest-listing-time-015-discounted)), or a TSA listed after its token's time ([TIME-017](time.md#time-017-a-tsa-revoked-after-its-tokens-time-for-a-reason-rfc-3161-keeps-stays-valid)). | `path`, `certificate_sha256`, `crl_sha256`, `revocation_time`, `invalidity_time` (when the listing has an invalidityDate), `reason` (`unspecified`, `affiliation_changed`, `superseded` or `cessation_of_operation`) |

The order is fixed. A file's warnings come in the order of the first four
rows. A signature's are those of its signer's path and then those of its
timestamp's path; of each path the `decided_without_next_update` entries come
before the `revoked_after_signing` ones, each kind in the order of the path's
certificates, and the entries with a `crl_signer_sha256` after the others of
their kind, one signer after another. A failed signature's `warnings` is empty, and a rejected file's
holds the policy's two only. A bundle's own do not repeat its members': each
member's answer, in `appx.bundle_packages`, has its own `warnings`.

Four facts that qualify an accepted signature are
[log records](logging.md) and no warning: a certificate that an authenticated
CRL which did not count lists, a certificate released by a removeFromCRL
listing (CRL-016), a SHA-1 content digest that `--allow-sha1` permitted
(ALG-001), and the nested signatures of a failed signature that could not be
examined. Until CLI-T022 prints them, an empty `warnings` does not say that
nothing qualifies an answer.

### What an answer does not print

An answer says who signed and names the certificates; it holds no decoded
certificate and no CRL header. The library gives each as an object
([library.md](library.md#the-answer)), and the command line gives:

| Not in the answer | Where it is |
| --- | --- |
| A certificate's decoded fields (names by attribute, validity, EKUs, key usage, extensions) and its DER | `rssig parse` prints the fields of each certificate of a file it reads ([INSPECT-003](inspect.md#inspect-003-parse-reads-a-signed-pe-cab-or-navx-or-a-cms-signeddata)), and its DER with `--include der`; `--include certificates` adds each certificate of the result as PEM |
| The certificates a signature or a timestamp token carries that are on no path | `--include certificates` |
| Certificates of other forms (CMS-012) | `rssig parse`, in `certificate_choices`, for a file it reads |
| The purpose a path was judged for, whether the signer has the lifetime-signing EKU, the time a timestamp's path was judged at, a path's revocation status and method | the library only (`CertificatePath`); `time.from` and `policy.revocation` say what follows from them |
| A CRL's issuer, thisUpdate, nextUpdate, signature algorithm and extensions | `--include crls` adds each CRL as PEM |

### The size of an answer

The answer of a file that verifies, without `--include`, does not grow with
the certificates and CRLs the file or the trust store holds. Outside `file`,
`file_hex`, `ok`, `rdp`, `appx`, `crl_retrieval`, a signature's
`digests.page_hashes` and the `error` of each failed signature, its compact
JSON is at most 1 KiB, and 1 KiB for each
signature, and 8 KiB for each certificate it names: a `signer` and each
element of a `path`, a timestamp's included. The 8 KiB holds a subject of
1,024 octets of DER as text and the warnings about the certificate, and
together they hold those about the paths of CRL signers; a longer
subject is left out, and `subject_length` gives its length (`path-list`
below). The specification runner holds every accepted result of a case to
this bound (`check_answer_size` in `tests/spec.rs`). `rdp` and `appx` grow
with the file, `page_hashes` by 72 characters for each page of a PE (48 by
SHA-1), `crl_retrieval` with what a source was asked, a failed
signature's `error` with what the error holds, and what `--include` adds with
the certificates and CRLs it lists; the [host limits](host-limits.md) bound
the whole result
([LIMIT-007](limit.md#limit-007-a-result-is-kept-only-within-the-report-limits)).

## Scope

Subcommands, argument and verification-option conflicts, help and version, exit codes, read errors, how a result names its input, batches of inputs, the output stream and its failures, problem-details output, the members of a result and what `--include` adds to them, and what `verify` reports for a file of no supported format.

## Boundaries

- Trust-input errors are `TRUST-`; what `parse` reports is `INSPECT-`.
- Options that relax a rule are named as allowances: `--allow-sha1` (SHA-1 digests, `ALG-`) and `--allow-countersignature-content-type` (a legacy Authenticode countersignature's contentType id-data, [CMS-006](cms.md#cms-006-the-signed-contenttype-must-match-the-encapsulated-content); the result's `policy` names it, [POLICY-006](policy.md#policy-006-a-result-reports-whether-a-countersignature-could-carry-contenttype-id-data)); a stricter-than-Windows option is `--require-critical-tsa-eku`, which `policy` names too ([POLICY-005](policy.md#policy-005-a-result-reports-whether-the-tsa-eku-had-to-be-critical)).

## Sources

- [library.md](library.md)
- [problems.md](problems.md)

## Order

When numbered, entries follow the tiers of [CRL decisions](crl.md#order): fail-open, availability, result diagnostics.

## Candidate rules

Unnumbered. `tests/decision-claims.json` assigns every unindexed case to one of these keys; numbering them is the task for this index in `TODO.md`.

- `arguments`: unknown subcommands, retired commands, usage errors such as a missing FILES argument, and conflicting or missing required verification options (such as no revocation choice) are argument errors (exit 2).
- `help-version`: help and version print plain text on stdout (exit 0).
- `exit-codes`: mixed per-file results give exit 1 with one JSON document.
- `read-errors`: an input file that cannot be read is reported as plain text or per-file `read_failed`.
- `input-names`: a result names its input in `file` as text, each sequence of the path that is not UTF-8 replaced by U+FFFD (`Path::to_string_lossy`), and, only when the path is not UTF-8, in `file_hex` beside it: the path's exact bytes (on Unix, the bytes the OS was given) in lowercase hex, the spelling the reports use for raw bytes. A `read_failed` error's `details.file` and `details.file_hex` do the same. Two distinct paths can share a lossy `file`; `file_hex` tells them apart, and a consumer that reopens an input uses it. A UTF-8 path carries no `file_hex`, so documents for UTF-8 paths are unchanged. `file_hex` is a member of the result and counts toward the host report limits like any other ([host limits](host-limits.md)); `details.used` is the prefix counted when the result is refused, so a refusal before `file_hex` is written leaves it out (LIB-T024 moved `used` and `requested` for such a refusal, which counted `file_hex` after the rest of the result before). A `read_failed` error's `message` and `detail` do not repeat the path (`reading the input: <error>`), so neither does the document's root problem when a read failure supplies it: the failed input is `results[i].file`. And, for a name that is not UTF-8 only, a failure result's 64 KiB diagnostic reserve grows by the bytes the name takes (`file` at its escaped JSON length, where most control bytes take 6 bytes (`\uXXXX`), the short escapes such as `\n` 2, and each invalid sequence, of one or more bytes, one U+FFFD of 3, and `file_hex`, twice for `read_failed`, whose `details` repeat them), with `details.limit` the grown reserve; a UTF-8 name keeps the fixed reserve: without that the longest name (4096 bytes) passed the reserve and lost its read failure to `resource_limit_exceeded` (unit tests `a_read_failed_result_for_the_longest_name_fits_its_budget` and `a_failure_reserve_for_a_name_that_is_not_utf8_holds_its_file_hex` in `src/cli/batch/tests.rs`; `a_report_limit_counts_file_hex_in_used` pins that `file_hex` counts in `report_bytes`' `used`). Before CLI-T003 a path that is not UTF-8 panicked in `read_failed`'s details, or, for a file that was read, ended the command with a plain-text error and exit 2 instead of the one JSON document, after the file had been verified: such a file now gets its verdict, so one that verifies exits 0 where the command exited 2. That exit 2 was the serializer's failure, not a verdict, and CLI-T003 asked for these results in the JSON document. A diagnostics choice, made without asking under AGENTS.md, "Ask the owner first", and Observed until this index is numbered. Case `cli-input-names-a-utf8-name-carries-no-file-hex`; the cases' fixture names are plain ASCII, so names that are not UTF-8 are pinned by tests only: `a_missing_input_whose_name_is_not_utf8_is_one_read_failed_result` (Unix), `an_input_whose_name_is_not_utf8_is_verified_and_named_by_its_bytes` (Linux: APFS on macOS refuses to create such a name) and `a_mixed_batch_reports_every_input_once_in_argument_order` in `tests/cli/input_files.rs`, and `input_names_are_lossy_text_with_exact_hex` in `src/cli/batch/tests.rs`. A result that does not serialize, which no domain report does, is that file's `internal_error` at `input`, not a `resource_limit_exceeded`, with at most 1 KiB of the serializer's text; a failure report that does not serialize is the same, with `original_code` and `original_stage` of the failure it replaced (`a_result_that_does_not_serialize_is_that_files_internal_error`, `a_failure_report_that_does_not_serialize_keeps_the_document`). The domain result types carry the path's bytes as `file_hex` (LIB-T024; test `reading_a_report_back_keeps_file_hex` in `tests/cli/input_files.rs`).
- `batch-inputs`: `verify` and `parse` give every FILES argument one result, in argument order, whatever it is: a repeated path is read, verified and reported each time it is named, and charged to the batch's input budget each time; a directory or a device opens and is `read_failed` (`invalid_input`, with no `os_error`, LIB-T022), and a path through a regular file is `read_failed` (`not_a_directory`). More than 128 inputs or a path over 4096 bytes is an argument error: plain text on stderr, exit 2, nothing read. Cases `cli-batch-inputs-a-repeated-input-is-reported-each-time` and `cli-batch-inputs-a-mixed-batch-is-reported-in-argument-order`; a directory or device is not a flat fixture file, so `inputs_that_are_not_readable_regular_files_are_read_failed_results`, `a_repeated_input_is_read_and_reported_each_time_it_is_named` and `argument_errors_about_inputs_stay_plain_text_with_exit_2` in `tests/cli/input_files.rs` pin those. Observed until this index is numbered.
- `output-stream`: the CLI writes its whole output, the JSON document or the plain text, to one writer and then flushes it; a writer that fails to write or to flush is an `io::Error` returned to the caller (the binary exits 2), never a panic or an exit code that reads as written, and a document may then be cut short. In the CLI's own code, `src/cli.rs` denies clippy's `unwrap_used`, `expect_used`, `panic`, `unreachable` and `indexing_slicing` outside tests, and each `allow` says why it cannot panic. The lints do not cover arithmetic: the budget subtractions in `src/cli/batch.rs` and `src/cli/limits.rs` rest on the invariants their comments state, which `failure_evidence_is_bounded_too`, `a_read_failed_result_for_the_longest_name_fits_its_budget` and the `limits` unit tests exercise. Code the CLI calls is outside them; the engine's `domain.rs`, `report.rs` and `trust/error.rs` deny `unwrap_used`, `expect_used`, `panic` and `unreachable` outside tests, and `VerificationError::detail` takes only values that convert to JSON without failing (LIB-T023). The binary calls `cli::run_process`, which turns a returned writer error into exit 2 and one line on stderr, `error: cannot write stdout: <error>` (`stderr` when that writer failed; the line is best effort: when stderr fails again it is dropped and the exit code stays 2; a broken pipe is a write failure like a full disk), so a redirect to a full disk is not mistaken for an argument error (CLI-T015). A stdout that cannot take a byte when the process starts, closed (`rssig verify FILE >&-`) or open but not for writing (`1</dev/null`; on Linux also an `O_PATH` descriptor or access mode 3), is exit 2 too, with `error: cannot write stdout: it was closed when the process started` (or `it was not open for writing when the process started`), and nothing is run, not even `--help`, nor are the arguments parsed (`run_process` never iterates them): no writer error would report it, since Rust's runtime opens `/dev/null` in place of a closed standard descriptor before `main`, and its `Stdout` counts a write that fails with `EBADF`, as every write to a descriptor not open for writing does, as written, so the binary exited 0 or 1 with the output lost (CLI-T019). The binary finds both on Linux and macOS with a constructor the loader runs before Rust's runtime (`src/startup.rs`, an `.init_array` or `__mod_init_func` entry that reads descriptor 1's status flags with `fcntl`: writable only for `O_WRONLY` and `O_RDWR`) and hands `run_process` an `UnwritableStdout` in place of the writer; elsewhere stdout is taken as writable (CLI-T020). A closed stdout cannot be found after the runtime started: the `/dev/null` the runtime opens is open for reading and writing, like the one Python's `subprocess.DEVNULL` or `daemon(3)` hands a child, which must keep working. A descriptor not open for writing could be found in `main`, as the runtime leaves it alone; the same probe finds it, so there is one place that looks. A binary run set-user-ID or with file capabilities finds a `/dev/null` where stdout was closed, put there before any constructor runs: with glibc it is open for reading only, so the binary reports `it was not open for writing` with the same exit code; with musl (open for reading and writing) and on macOS (the kernel opens it for writing) it is writable, so nothing is found and the output is lost, which no probe in the process can see (CLI-T020). Only `EBADF` from `fcntl` reads as closed; another failure, such as a sandbox refusing the call, leaves stdout taken as writable, as before. A stderr that cannot be written at start is left as it is: the exit code does not depend on it, and the line about a failure is best effort anyway (written, then flushed). This needs `unsafe` (the link section and the call), which the `rssig` package therefore denies rather than forbids, allowed on those two items alone; `src/lib.rs` forbids it, and the repository check `only_the_startup_probe_allows_unsafe` (`tests/repository/unsafe_scope.rs`) keeps it so. These are choices made without asking under AGENTS.md, "Ask the owner first": an exit code that changes from 0 or 1 to 2 rejects more, never accepts more. Tests only, as `main` is not called by tests: `the_process_entry_says_on_stderr_why_it_exits_2_after_a_stdout_write_failure`, `the_process_entry_exits_2_without_panicking_when_stderr_keeps_failing`, `the_process_entry_names_stdout_when_only_its_flush_fails`, `the_process_entry_names_stderr_when_its_first_write_fails_and_the_line_still_gets_through`, `the_process_entry_names_the_stream_for_a_zero_length_write`, `the_process_entry_reports_a_stdout_failure_of_help_and_version`, `the_process_entry_adds_nothing_when_the_output_is_written`, `the_process_entry_exits_2_and_runs_nothing_when_stdout_could_not_be_written_at_start`, `the_process_entry_exits_2_when_stdout_was_unwritable_and_stderr_fails_too`, `the_process_entry_flushes_the_line_it_writes_to_stderr` and `the_binary_calls_nothing_but_the_process_entry` in `tests/cli_interface.rs` (the last keeps `src/main.rs` one call to `run_process`, with no other `cli::` item and no decision of its own, and `src/startup.rs` a probe that decides no exit code); the probe itself, in the binary's own unit tests in `src/startup.rs`: `the_constructor_ran_before_main_and_recorded_stdout` (fails if the constructor is not registered), `the_probe_tells_closed_unwritable_and_writable_descriptors_apart`, `only_the_write_access_modes_are_writable` and `each_recorded_state_reads_as_its_reason`. The release program, which those do not build: CI's `verify` job builds it and requires `rssig --version >&-` to exit 2 (BUILD-T029; `the_verify_job_runs_the_release_program_with_stdout_closed` in `tests/repository/ci.rs` holds the step), so a release build that lost the probe fails there. Tests only, as the specification runner owns its writers: `the_document_is_flushed_and_a_flush_failure_is_returned` and `a_writer_that_fails_part_way_returns_its_error_without_panicking` in `tests/cli/input_files.rs`. Before CLI-T003 the output was never flushed, so a buffered writer's failure was lost. Observed until this index is numbered.
- `causes`: a per-file verification error's `causes` are the messages of every context the error passed through, outermost first, then the causes an earlier conversion gave the typed error, or its own message when none did. Converting the error again at a public `verify_*` boundary keeps those causes instead of reducing them to the message. `message` stays the typed error's own, so `causes` may begin with contexts it does not contain. The contexts above a parser error come first in the same way, then the parser error's own causes; the summary of the parser error that decides, such as `invalid PE`, is not a cause. That holds for a parser error nested in another under contexts, as an unsigned MSI or MSP is under `MSI container`: `parse::Error::new` keeps those contexts in the outer error's chain, so they come first (CLI-T007, cases `cli-causes-keep-the-context-above-an-unsigned-msi` and `cli-causes-keep-the-context-above-an-unsigned-msp`). With no typed error in the chain, `causes` are every message in the chain and `message` joins them with `: `. A message that ends with its own source's text, after `: ` or alone, as a dependency's error that displays its source writes it, is given without that text, or left out when it says nothing else, provided `causes` gives the text below it (CLI-T006, engine tests `a_sources_text_is_given_once_in_causes_and_message` and `a_typed_layers_text_is_cut_only_when_causes_gives_it`). An error built directly rather than converted, such as `read_failed` or a `crl_retrieval.failures` entry for a denied request or an undecodable body, has no causes.
- `typed-layer`: a per-file verification error takes its code, stage, message and details from the outermost typed layer of its error chain, the error itself or another error's source: a `VerificationError` as it is, the refusal of a certificate over a limit as `resource_limit_exceeded` at `cms` with the limit's `details` ([PATH-041](path.md#path-041-a-certificate-with-a-name-over-1-mib-or-over-16384-fields-is-refused-as-a-limit)), a parser error with the code and stage of its kind and, for an unsupported RDP signscope entry, `details.scope` (as [RDP decisions](rdp.md) report it), or, for a WIN_CERTIFICATE that repeats an earlier entry's revision and type, `details.entry`, its zero-based position in the certificate table ([PE-008](pe-decisions.md#pe-008-a-certificate-table-holds-one-entry)), or, for a spent inspection budget, the bound's `resource`, `limit`, `used` and `requested` ([LIMIT-008](limit.md#limit-008-parse-inspects-nested-cms-within-its-own-budget-of-depth-objects-bytes-and-nodes)), from that entry wherever it sits in the parser error's chain, below contexts or as another error's source (CLI-T014). A parser error's kind is the default for its own chain: a typed layer in that chain decides instead. `parse::Error::new` takes the parser error's `kind()` from the same layer, the first parser error in that chain, so `kind()` names the code a conversion reports whenever a parser error decides it. A `VerificationError` and such a refusal have no source, so each ends any chain and never sits above a parser error; one that decides, in a chain with no parser error or inside the nested parser error's own chain, reports its own code, which `kind()` need not name (CLI-T010). The RDP usage search ranks a failed usage by the same lookup, `VerificationError::typed_layer`, so a failure is judged under [CRL-027](crl.md#crl-027-which-error-a-rejected-chain-reports) by the code `from_internal` reports for it (CRL-T061). The code and stage of the step that failed apply only to a chain with no typed layer. A typed value attached as an anyhow context or message is not a chain entry, so this rule does not see it; every one the engine and the CLI attach is text, which the [repository check](testing.md#repository-checks) `no_code_attaches_a_typed_error_as_an_anyhow_context` keeps true. Reporting the more specific code is a diagnostics choice, Observed until this index is numbered. No committed fixture reaches a parser error that is the source of an error other than an anyhow context (the unsigned MSI and MSP cases reach one below a context), so the unit tests `a_parser_error_that_is_another_errors_source_keeps_its_code_and_scope`, `a_typed_layer_inside_a_parser_errors_chain_decides`, `a_parser_errors_kind_names_the_code_it_converts_to`, `an_unsupported_scope_that_is_another_errors_source_keeps_its_scope`, `a_duplicate_entry_that_is_another_errors_source_keeps_its_entry` and `a_certificate_limit_is_a_typed_layer_wherever_it_is` in `engine/src/domain.rs`, and `a_parser_error_that_is_another_errors_source_decides_the_kind`, `an_unsupported_scope_that_is_another_errors_source_keeps_its_entry` and `a_duplicate_entry_that_is_another_errors_source_keeps_its_index` in `engine/src/parse/error.rs`, pin it; `a_usage_failure_is_ranked_by_the_typed_layer_from_internal_reports`, `a_parser_error_with_no_typed_layer_is_ranked_by_its_kind` and `the_usage_search_finds_a_typed_error_only_through_typed_layer` in `engine/src/rdp.rs` pin the usage search's use of it.
- `format-detection`: `verify`, and the library's `verify`, `verify_with_hint` and `verify_with_crl_source`, pick a format by binary magic, then a filename hint, then text signature markers ([format selection](library.md#format-selection)). The markers are tried in the order WSH, PowerShell, PowerShell XML, RDP, so a signed PowerShell script whose comment holds `signscope:s:` is a PowerShell script. A file that starts with a binary magic is read as that format under a script's name, and a signed script under a name that is no hint is found by its markers. Input that matches none is `unsupported_format` at `input`: no parser was chosen, so no parser's error is reported. When the input is a DER ContentInfo holding SignedData whose eContentType is szOID_CTL (1.3.6.1.4.1.311.10.1) and whose certificate trust list's subjectUsage lists szOID_CATALOG_LIST (1.3.6.1.4.1.311.12.1.1), it is named a security catalog in `details.recognized_format` (`security_catalog`) and stays rejected until CAT-T001 verifies catalogs. A trust list of another usage, such as a root-list STL (szOID_ROOT_LIST_SIGNER), is not named. Only the headers up to that usage are read, so a catalog is named whether or not the rest of its trust list or its signature is sound; one with trailing bytes or a BER (indefinite) length is not named, and stays `unsupported_format`. Any other input carries no `details.recognized_format`: plain text, a MOF file, a SignedData of another content type (P7S-T001). Detection has no limit of its own, so input of no supported format is `unsupported_format` whatever its size ([LIMIT-009](limit.md#limit-009-input-of-no-format-is-unsupported-at-any-size-and-detection-has-no-limit)); the CLI's host limit stops such input before detection ([LIMIT-005](limit.md#limit-005-an-input-is-read-up-to-its-byte-limits-before-its-format-is-detected)). A catalog is named only where no format matches, so a filename hint such as `.ps1` still decides. Binary formats are identified by their magic, never by name: a filename hint names only package and text formats, so a file named `.exe`, `.msi` or `.cab` that does not start with that format's magic (empty, cut short, zero-filled) is unnamed `unsupported_format`, where the PE fallback reported `invalid_pe` "missing MZ" for each. A file that starts with `MZ` is a PE however broken and stays `invalid_pe` ([PE-005](pe-decisions.md#pe-005-only-bounded-pe32-and-pe32-headers-with-contiguous-sections-are-supported)), and a parser selected explicitly (`verify_as`, `verify_pe`, `parse --format`) runs as before: `parse` of a catalog is `invalid_pe` by default, and `--format cms` reports its szOID_CTL content type (INSPECT-T003 asks whether `parse` should detect). Before CAT-T002 input of no supported format fell to the PE parser and reported `invalid_pe` "not a PE file (missing MZ)", blaming a format the input never claimed. Both results reject, so this is a diagnostics choice, made without asking under AGENTS.md, "Ask the owner first", and Observed until this index is numbered. It is a `CLI-` rule because it answers what `verify` reports for a file; no format index asks it, since it comes before the choice of a format. Sources: Microsoft, [Catalog Files and Digital Signatures](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/catalog-files) (2024-11-05): "A digitally signed catalog file (*.cat*) can be used as a digital signature for an arbitrary collection of files", and [CryptMsgEncodeAndSignCTL](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptmsgencodeandsignctl) (2018-12-05): it "encodes a CTL and creates a signed message containing the encoded CTL"; neither page gives the OID. osslsigncode 2.16 (04c9aa7e) `osslsigncode.h:195` defines `MS_CTL_OBJID` as 1.3.6.1.4.1.311.10.1 and `cat.c:250-271` (`cat_add_content_type`) tells a CTL from Authenticode content by that content type; relic 02c54d58 `lib/authenticode/structs.go:38-39` defines `OidCertTrustList` as 1.3.6.1.4.1.311.10.1 and `OidCatalogList` as 1.3.6.1.4.1.311.12.1.1, which `catalog.go:58` writes as a catalog's SubjectUsage (osslsigncode names it `MS_CATALOG_LIST`, `osslsigncode.h:498`), and `signers/cat/signer.go:56` rejects a SignedData of another content type as "not a security catalog". None of the three references checks the usage when it reads a file: relic tests the content type only, and osslsigncode and jsign do not test even that before signing. Requiring szOID_CATALOG_LIST is rssig's own rule: a root-list STL such as authroot.stl carries the same content type, and naming it a catalog would send a consumer matching `details.recognized_format` to catalog handling for a file that is not one. Microsoft's pages above do not say which usage makes a CTL a catalog. jsign cf5d2ce `CatalogFile.java:88-97` takes any CMS SignedData as a catalog; rssig does not follow it, since that would name a detached signature a catalog. Unit tests `only_a_ctl_of_catalog_usage_is_named_a_security_catalog` and `a_catalog_is_named_only_where_no_format_matches` in `engine/src/format.rs`; `unsupported_input_is_reported_by_detection_not_by_an_explicit_parser` in `engine/tests/format_selection.rs`.
- `report-vocabulary`: a report writes a digest algorithm as its lowercase OpenSSL name (`sha1`, `sha256`, `sha384`, `sha512`, the `DigestAlgorithm` vocabulary), a name attribute's `asn1_tag` in the snake-case form [ASN.1 tags](compatibility.md#asn1-tags) defines (`utf8_string`, `bmp_string`, `context_specific_0_constructed`), and a `read_failed` error's `details.io_kind` as one name of the vocabulary its [problem type](problems.md#read_failed) lists (`not_found`, `permission_denied`), or `other` for an I/O error kind outside it, never Rust `Debug` text (LIB-T015, LIB-T020), and no error's `message`, `detail` or `causes` carries it either: the path builder's and CRL reader's failures are written in words with `details.failure` (LIB-T021; the specification runner fails a case whose output has `Name(` or `Name { field: ` or the name of a variant of an error enum, `debug_text_in_a_message_is_found_and_prose_is_not`). A diagnostics choice, made without asking under AGENTS.md, "Ask the owner first", and Observed until this index is numbered. Cases `cli-report-vocabulary-*` pin the names; every case that pins a `digest_algorithm` or digest `algorithm` for its own decision uses the same spelling. Unit tests `asn1_tag_names_replace_the_debug_text`, `asn1_tag_names_are_one_to_one_and_snake_case` and `asn1_tag_names_cover_only_the_low_tag_number_form` in `engine/src/report.rs`, `digest_algorithm_serializes_as_its_documented_name` in `engine/tests/library_stability.rs`, and `io_kind_names_cover_the_listed_kinds_and_the_catch_all` and `io_kind_names_are_distinct_snake_case_and_documented` in `src/cli/batch/tests.rs`. The I/O kinds listed are the stable kinds opening, inspecting and reading an input commonly gives on macOS and Linux; `std::io::ErrorKind` is `#[non_exhaustive]` and the kinds of some failures are unstable (`EIO`, `ELOOP`, `EMFILE` and `ENXIO` are `other`), so the catch-all `other` is required; adding a kind to the list moves it from `other` to its own name.
- `absent-values`: an answer, an error, and a certificate, CRL, parse or AppX report leave out a value they do not have instead of writing `null` (LIB-T012, LIB-T013, INSPECT-T002, APPX-T004, CRL-T029, ALG-T006): in an answer, a signature's `parent` (a primary signature), `timestamp` (untimestamped), `digests` (an RDP signature) and each member of `digests` the format or the signature does not have (`page_hashes`: none carried), `path` and `time` (integrity-only), a timestamp's `path` (integrity-only) and `fractional_seconds` (no fraction), a named certificate's `subject` (over 1,024 octets, when `subject_length` stands for it) and `subject_length` (otherwise), a `revoked_after_signing` warning's `invalidity_time` (no invalidityDate), a result's `crls` (not asked for with `--include crls`, revocation not checked, or no CRL held) and `certificates` (not asked for with `--include certificates`, or none to list), a rejected file's `signatures` (the error is no signature's, nor a package's that does not bind to its bundle), `policy` and `warnings` (no verification behind the result), a verified signature's `error`, and what a failed signature and a verified one of a rejected file do not print ([a rejected file](#a-rejected-file)); in a certificate report, which `rssig parse` prints, a name attribute's `name` (no short name for its OID) and `value` (not decoded as text) and an `OidReport`'s `name` (every OID report); in a certificate report, a certificate's `extended_key_usage`, `key_usage` and `basic_constraints` (not carried, or not decoded, PATH-015) and `basic_constraints.path_length`; in the CRL an error names, `next_update`, `issuer`, `issuer_length` and `issuer_sha256`, and in and beside its `crl_entries` what the error leaves out or counts as left out (an extension's `value_der_hex`, `value_length` and `value_sha256`, `extensions_omitted`, `crl_entries_omitted`: CRL-065); an AppX identity's `processor_architecture` (no `ProcessorArchitecture` in the manifest; a bundle package's `architecture` is the same in the type, though a verification always writes it, `neutral` by default, pinned by case `appx-006-entry-without-architecture-is-neutral`), and a `parse` report's `version` (over 64 bits), every member with a part's DER and the `raw_value_hex` of a name attribute with a `value` (not asked for with `--include der`, INSPECT-008), `content_der` (detached CMS), `parameters_der` (an algorithm without parameters), a choice's `certificate` (opaque, or with the octets of one above it) and `der` (with the octets of one above it), `inspection.tst_info` (not a TSTInfo), a child's `cms`, `countersigner`, `parsed_time` and `value_der` (a nested signature has no countersigner or time, a countersignature has no CMS and its `countersigner` has its DER) and a time's `fractional_seconds` (no fraction) and a `crl_retrieval.failures` entry's `url` (an entry about no point, or about a URL outside the request, CRL-055; CRL-T029), following the [absent-versus-null convention](compatibility.md#absent-versus-null). A diagnostics choice, made without asking under AGENTS.md, "Ask the owner first", and Observed until this index is numbered; no verdict depends on it. Cases `cli-absent-values-*` pin the absence with `json_absent` (for a member no answer prints, the home its row in `tests/moved-assertions.tsv` names pins it), as do `time-001-lifetime-untimestamped`, `time-003-nested-expired-timestamped`, `time-006-untimestamped-at-not-before`, `time-006-untimestamped-at-not-after`, `crl-012-this-update-exact` and `crl-012-next-update-one-second-left` (an untimestamped signature's `timestamp`), `cli-path-list-an-integrity-only-result-names-no-path` and the two `cli-path-list-a-subject-*` cases (for a failure's `url`, `crl-026-fetch-reasons-point-denied`, `crl-026-fetch-crl-issuer-point-denied`, `crl-026-fetch-dns-name-point-denied`, `crl-033-fetch-mixed-point-requests-plain-uri`, `crl-046-a-spent-byte-allowance-leaves-the-point-not-tried`, `crl-046-a-byte-short-of-the-allowance-leaves-the-point-to-the-last-body` and `crl-047-url-less-abort-beside-another-failure-marks-the-point-not-tried`, and the cases `cli-absent-values-crl-retrieval-failure-without-url` (a refused body naming no URL, after one that answered by certificate) and `cli-absent-values-crl-retrieval-failure-with-url` (the URL present); for the parse report, `inspect-004-attribute-certificate`, `inspect-005-timestamp-token` and `inspect-005-countersignature`). An error's `details.crl` (and `unusable_crl.details.crl`) is left out when no CRL report can be given (a report that fails to serialize is the `serialization_error` marker instead, LIB-T025: `a_crl_report_that_does_not_serialize_is_recorded_as_a_marker` in `engine/src/trust/revocation/tests.rs`), a `timestamp_in_future` error's `details.fractional_seconds` when the time has no fraction, an `unsupported_algorithm` error's `details.oid` when the algorithm's OID does not decode to a dotted form that re-encodes to the same bytes (a non-minimal arc, or one past 128 bits, has none; ALG-T006, ALG-T007; an OID that re-encodes to the same bytes is written, as `1.2.3` for `2a 03`); `details.oid_value_hex` still gives its bytes, or of a long OID, whose `oid` is absent too, the length and SHA-256 ([LIMIT-013](limit.md#limit-013-an-error-gives-a-long-value-of-the-file-by-its-length-and-sha-256)); the cases `cli-absent-values-unsupported-algorithm-without-a-decoded-oid` and `cli-absent-values-unsupported-algorithm-with-a-non-minimal-oid-arc` and the tests `an_undecodable_digest_algorithm_oid_is_reported_by_its_bytes_alone` and `a_non_minimal_digest_algorithm_oid_arc_has_no_dotted_form` in `tests/cli/pe.rs` pin the absence; the cases `cli-absent-values-unsupported-algorithm-with-an-oid-arc-past-u32` and `cli-absent-values-unsupported-algorithm-with-a-two-octet-oid` pin the present shapes, and the unit tests in `engine/src/crypto.rs` the arcs), and a `read_failed` error's `details.os_error` when there is no OS error (LIB-T022, `inputs_that_are_not_readable_regular_files_are_read_failed_results` in `tests/cli/input_files.rs`: a directory or device is not a flat fixture file), never `null`. Tests `absent_certificate_and_crl_values_are_omitted_and_read_back`, `absent_signature_timestamp_and_revocation_values_are_omitted_and_read_back`, `absent_parse_report_values_are_omitted_and_read_back`, `absent_appx_architectures_are_omitted_and_read_back` and `a_path_included_certificates_and_crl_pem_are_left_out_when_absent_and_read_back` in `engine/tests/library_stability.rs` (each field serialized absent and read back; a value an answer does not print, such as a path's revocation method, is `None` in the library's result), `a_crl_index_with_no_report_leaves_crl_out` in `engine/src/trust/revocation/tests.rs`, `a_failure_naming_no_url_is_serialized_without_the_member_and_read_back` in `engine/src/retrieval.rs` (a failure's `url`, with the old `null` shape read back) and `an_issuer_attribute_without_a_short_name_leaves_name_out` in `tests/cli/crl_applicability.rs`.
- `problem-detail`: every error object a verification reports, a per-file error or a `crl_retrieval.failures` entry, has a `detail` and a `message`, and they are equal ([problems.md](problems.md#extensions-and-multiple-failures)). A step that rewords an error before recording it, as CRL retrieval does for a failure recorded at an engine limit (`not tried`, `not used`, `not loaded`), rewords both through `VerificationError::with_message`, and a last cause with the old message's text with them (a conversion records the message there); code, stage and details stay (CRL-T060, cases `cli-problem-detail-a-body-past-the-retained-crl-cap` and `cli-problem-detail-a-certificate-reached-with-the-retained-crls-full`). An entry of a `warnings` list has a `code` and is no error object: it has no `message` and no `detail` ([warnings](#warnings)). The specification runner checks it for every case: each object with a `code` or a `message`, an entry of a `warnings` list excepted, has a `detail` equal to its `message` (`check_detail_is_message` in `tests/spec.rs`), and a failed command document's root `type`, `title` and `detail` repeat those of its first failed input, and it has no root `error` member (`check_root_problem`, LIB-T017). `with_message` is crate-private to the engine's `retrieval` feature; nothing yet stops other code from assigning `message` alone (CLI-T013). Observed until this index is numbered.
- `include`: `parse --include der` adds the DER of each part to a report (INSPECT-008). `verify --include certificates` and `--include crls` add to the result of a file that verifies, and to no other, the certificates and CRLs it names, as PEM (CLI-T021; the owner chose PEM inside the JSON, 2026-12-23). The option repeats and takes one value each time; a value given twice counts once, and any other value is an argument error (exit 2). Each adds one member, a list of objects with `sha256` (the SHA-256 of the DER) and `pem`, written only when asked for and not empty. With `certificates` the result holds `certificates`: each distinct certificate of the result once, in the order first met. That order is, of each verified entry of `signatures` in turn, the signer, the certificates its SignedData carries, its path with the configured root, its timestamp's signer, that path, and the certificates an RFC 3161 token carries, one that is on no path and that no other member names among them; then, of each failed entry (one that `--signatures any` set aside), the certificates its error names ([PATH-042](path.md#path-042-an-error-names-a-certificate-by-its-subject-and-sha-256)), `details.certificate` first, then `details.affected_certificate` and then each list, which the result gives nowhere else; then the same of each AppX bundle member's answer, which holds no `certificates` of its own. Under `--integrity-only` there are no paths, and the others are listed. The list holds no certificate of another form (CMS-012). With `crls` the result holds `crls`: each CRL the trust store held when revocation was checked, once, in the store's order, a retrieved one after the supplied ones ([CRL-065](crl.md#crl-065-a-result-lists-no-crl-unless-asked-and-then-each-crl-its-trust-store-held-once-by-sha-256-and-pem)); that the store held a CRL does not say that a path used it (CRL-T002). Where revocation was not checked (`--no-revocation`, `--integrity-only`) or the store holds none, the value is accepted and adds nothing, so one command line serves every policy. A `pem` is the DER in base64, 64 characters a line, between `-----BEGIN CERTIFICATE-----` or `-----BEGIN X509 CRL-----` and the matching `END` line, each line ended by a line feed: what `x509::Certificate::to_pem` and `x509::Crl::to_pem` write, and what `--roots` and `--crl` read. The result of a file that verification rejects is the same bytes with and without each value: it names certificates and CRLs and holds no PEM, so the option never changes the code a rejected file reports. What the option adds counts toward the report limits as any member does ([host limits](host-limits.md), LIMIT-007): a result it takes past `--max-report-bytes` is refused as `report_bytes`, and so is every file verified beside CRLs whose PEM alone passes the limit; and as each file's result holds the PEM of every CRL of the store, each counts it toward `--max-total-report-bytes`, and a later file of the command whose result no longer fits is refused as `total_report_bytes` (`each_files_result_holds_the_stores_crls_toward_the_total_limit` in `tests/cli/include.rs`). A diagnostics choice, made without asking under AGENTS.md, "Ask the owner first", and Observed until this index is numbered; no verdict of a verification depends on it. Cases `cli-include-*`. Tests in `tests/cli/include.rs` (each `pem` decodes to the DER its `sha256` names and reads as a certificate or a CRL, a retrieved CRL's too; the order, each certificate once; a rejected file's bytes; the values add nothing else) and `a_path_included_certificates_and_crl_pem_are_left_out_when_absent_and_read_back` in `engine/tests/library_stability.rs` (the library's `Verification::answer` with each `Include`, made of the objects the result holds) and `include_certificates_lists_what_the_error_of_a_failed_entry_names` beside it.
- `path-list`: a verified signature and a verified timestamp each name their signer in `signer` and their certificate path in `path`, a list from the signer to the configured root, each certificate an object with `sha256` and `subject`, as an error names a certificate ([PATH-042](path.md#path-042-an-error-names-a-certificate-by-its-subject-and-sha-256)): the SHA-256 of the certificate's DER, and its subject as one text. The first name of `path` is the `signer` beside it, its last name is the anchor [PATH-012](path.md#path-012-the-reported-anchor-is-the-one-whose-constraints-accepted-the-path) reports, and `path` is left out, with the signature's `time`, where no path was required (`--integrity-only`); the signatures of a bundle member's answer have theirs. A subject whose Name is over 1,024 octets of DER is left out, and `subject_length` gives those octets in its place, as PATH-042 does in an error; one of 1,024 octets is written. The library's result gives each certificate as an object (`CertificatePath::certificates`), with the whole subject and every decoded field, and the paths of one SignedData's signers that share a certificate, and the paths of one verification that end at one root, share its object. A diagnostics choice, made without asking under AGENTS.md, "Ask the owner first", and Observed until this index is numbered. Cases `cli-path-list-*`; a decoded field of a certificate, the `rdns` of a name among them, is asserted by a `parse` case or by the Rust test that `tests/moved-assertions.tsv` names. Tests `a_path_names_the_certificates_of_the_chain_beside_it` in `tests/cli/include.rs` (every signer, timestamp and bundle member of six files, against the objects the library's result gives) and `rdp_signers_hold_one_object_of_a_shared_issuer_and_authority` in `engine/src/tests/rdp_fixtures.rs` (within one SignedData a certificate has one object for every path that names it) and `what_a_result_gains_when_asked_is_seven_fifths_of_what_it_writes` in `engine/src/tests/held_memory.rs` (two paths that end at one root share the root's).
