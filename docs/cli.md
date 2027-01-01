# CLI decisions

Numbered decisions that answer one question: **What does the command line accept and report?** The entry format and the rule for placing a decision are in [Decision indexes](decisions.md#which-index). The [output contract](#output-contract) comes first, as what a consumer reads; the [index](#index) and the entries follow it.

## Output contract

The rules of the output:

- Verification emits exactly one JSON document on stdout, including per-file
  failures. Argument/configuration errors use plain text on stderr (exit 2);
  help/version use plain text on stdout (exit 0). Any command exits 2 when its
  output cannot be written, or, on Linux and macOS, when stdout is closed or
  not open for writing at start ([CLI-003](#cli-003-a-run-whose-output-cannot-be-written-exits-2)). Keep logs off stdout.
- The document has `schema_version` (2), `command`, `ok` and `results`, one
  result for each FILES argument in argument order, and, when a file failed,
  the Problem Details members of the first failure
  ([problems.md](problems.md#extensions-and-multiple-failures)). The result
  of a file is an answer: who signed it, under which policy, and what
  qualifies that. It names a certificate by its subject and SHA-256 and holds
  no certificate and no CRL but those `--include` asks for ([CLI-014](#cli-014---include-adds-certificates-and-crls-as-pem-to-the-result-of-a-file-that-verifies)),
  so it does not grow with them ([size](#the-size-of-an-answer)). The Serde
  types are in `engine/src/domain.rs` (`Answer`, `RejectedAnswer`, written
  through `FileSuccess` and `FileFailure`); the library's result they are
  built from, which gives the certificates and CRLs as objects, is in
  [library.md](library.md#the-verification-result).
  An error names its CRL by its SHA-256, issuer and dates, bounded whatever the
  CRL holds: at most 16 `crl_entries` with three extensions each, and a count of
  the rest (`crl_entries_omitted`, `extensions_omitted`), and an issuer over 256
  octets, or an entry extension over 32 or its id over 39, by its length and SHA-256; under 18 KiB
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
| `file`, `file_hex` | always; `file_hex` for a path that is not UTF-8 | The input ([CLI-009](#cli-009-a-result-names-its-input-as-text-and-also-by-its-bytes-when-they-are-not-utf-8)). |
| `ok` | always | `true`. |
| `format` | always | The format the file was verified as (`VerifiedFormat`, [values](compatibility.md#vocabulary-values)). |
| `file_sha256` | always | SHA-256 of the file. |
| `catalog` | with `--catalog` | `sha256` of the security catalog by whose signatures alone the file was judged ([a file a catalog lists](#a-file-a-catalog-lists)). |
| `policy` | always | The mode the verification judged in, once for the result: `signatures` (`all` or `any`, [POLICY-001](policy.md#policy-001-the-signature-policy-selects-which-signatures-must-verify)); `trust` (`roots`: a path to a configured root was required of every signer and TSA; `none`: integrity only, no path was built); `revocation` (`crl`: the revocation of each path's certificates was checked against CRLs; `none`: not checked, with `--no-revocation` or `--integrity-only`); `validation_time`, the time the verification was given, in seconds since the Unix epoch; `require_critical_tsa_eku` ([POLICY-005](policy.md#policy-005-a-result-reports-whether-the-tsa-eku-had-to-be-critical)); `allow_countersignature_content_type` ([POLICY-006](policy.md#policy-006-a-result-reports-whether-a-countersignature-could-carry-contenttype-id-data)). The [verification states](compatibility.md#verification-states) are read from `trust` and `revocation`. |
| `signatures` | always | Every signature, primary and nested, in file order (a primary, then its nested signatures depth first), verified or failed ([POLICY-003](policy.md#policy-003-a-result-names-the-signature-policy-and-every-signatures-outcome)). |
| `warnings` | always, empty or not | What qualifies the file's answer ([warnings](#warnings)). |
| `rdp` | an RDP file, without `--catalog` | What the signature covers: `signscope`, `signed_settings`, `unsigned_settings`, `full_file_signed`, `canonical_sha256` ([rdp.md](rdp.md)). |
| `appx` | an MSIX/AppX package or bundle, without `--catalog` | The package's own report ([appx.md](appx.md)). Each entry of `bundle_packages` holds in `verification` the answer of that member: `format`, `file_sha256`, `policy`, `signatures`, `warnings` and `appx`, and never `certificates` or `crls`, which the bundle's result lists. |
| `crl_retrieval` | with `--fetch-crls`, whether a source was asked or not | What retrieval did: `artifacts` and `failures` ([CRL retrieval](crl-retrieval.md)). |
| `certificates`, `crls` | only under `--include`, and only when not empty | Lists of `{sha256, pem}` ([CLI-014](#cli-014---include-adds-certificates-and-crls-as-pem-to-the-result-of-a-file-that-verifies)). |

The members of an entry of `signatures`:

| Member | Written | Meaning |
| --- | --- | --- |
| `verified` | always | Whether this signature verified completely under the policy. |
| `nested_depth` | always | 0 for a primary signature, one more for each nesting level. |
| `parent` | a nested signature | The position, in the same list, of the signature whose nested-signature attribute carries this one. |
| `digest_algorithm` | a verified signature | The algorithm of the content digest the signature signs, or a security catalog's signer's ([CLI-012](#cli-012-output-names-a-value-by-its-documented-word-never-by-rusts)). |
| `digests` | a verified signature that signs a digest of the file | `image`, `package`, `script`, `extended` and `page_hashes`, each `{algorithm, value}` and each written only when the format and the signature have it, which the page of each format says of a file's own signature: `value` is the signed digest, which the file's content was found to have. An RDP signature and a security catalog's have no `digests`. With `--catalog`, the digest by which the signature's list has the file: `image` (and `page_hashes`), `package` for a CAB, or `file`, that of the whole file ([CAT-006](cat-decisions.md#cat-006-a-catalog-lists-a-pe-and-a-cab-by-their-authenticode-digest-and-any-other-file-by-all-its-bytes)). |
| `signer` | a verified signature | The signer's certificate, `{sha256, subject}` ([CLI-013](#cli-013-a-signature-and-a-timestamp-name-their-signer-and-each-certificate-of-their-path)). |
| `path` | a verified signature, when `policy.trust` is `roots` | The signer's certificate path, the signer first and the configured root last ([CLI-013](#cli-013-a-signature-and-a-timestamp-name-their-signer-and-each-certificate-of-their-path)). |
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
| `signatures` | when the error is a signature's, a package's that does not bind to its bundle, or that of a file the catalog does not list | The signatures checked until verification stopped, in file order; those of one bundle member where the error's `details.bundle_package` names it, and the bundle's own where a package does not bind to it ([POLICY-004](policy.md#policy-004-a-signatures-failure-comes-with-the-signatures-checked-so-far-and-a-fatal-error-with-none)). A failed entry is as in a file that verifies. A verified entry has `verified`, `nested_depth` and `parent` and nothing else, no `warnings` either: a verified signature of a rejected file says nothing for the file, and the library's `Rejection::signatures` gives the rest. |
| `catalog` | with `--catalog`, when a verification rejected the file | As in a file that verifies: `signatures` are then the catalog's. |
| `warnings` | when a verification rejected the file | `trust_not_checked` and `revocation_not_checked` where the policy left them unchecked, and no other. |

A result with no verification behind it has `error` alone beside `file` and
`ok`: an input that could not be read ([CLI-008](#cli-008-an-input-that-cannot-be-read-is-that-files-read_failed)) or is over an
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
| `unsigned_settings` | an RDP file, not verified through a catalog | The file has settings its signature does not cover, which `rdp.unsigned_settings` lists. | none |
| `catalog_not_verified` | a package, not verified through a catalog | The package's code-integrity catalog was not verified: `appx.code_integrity_catalog.signature_verified` is `false`. | none |
| `no_file_checked` | a security catalog, not verified through another | No file was checked against the catalog's members: only its own signature was verified ([CAT-001](cat-decisions.md#cat-001-a-security-catalog-given-as-a-file-verifies-by-its-own-signature-and-warns)). | none |
| `decided_without_next_update` | a signature | A CRL without nextUpdate decided a certificate's revocation status. Such a CRL claims no expiry, so it is current however old it is ([CRL-002](crl.md#crl-002-a-crl-without-nextupdate-is-current)), and the warning names it ([CRL-069](crl.md#crl-069-a-crl-without-nextupdate-that-decides-a-status-is-named-in-a-warning)). | `path` (`signer` or `timestamp`: which path of the signature the certificate is on, or relied on it), `certificate_sha256` (as `path` names the certificate), `crl_sha256`, `crl_signer_sha256` (only when the certificate is on the own path of a CRL signer whose CRL decided a status on `path`, [CRL-007](crl.md#crl-007-a-crl-may-be-signed-by-any-certified-key-of-the-certificates-issuer): that signer's certificate) |
| `revoked_after_signing` | a signature | A CRL lists a certificate that was accepted: a timestamped signer listed after the signing time for a reason that states no compromise ([TIME-015](time.md#time-015-a-signer-revoked-after-its-timestamp-for-a-reason-that-states-no-compromise-stays-valid), [TIME-016](time.md#time-016-an-accepted-result-names-the-newest-listing-time-015-discounted)), or a TSA listed after its token's time ([TIME-017](time.md#time-017-a-tsa-revoked-after-its-tokens-time-for-a-reason-rfc-3161-keeps-stays-valid)). | `path`, `certificate_sha256`, `crl_sha256`, `revocation_time`, `invalidity_time` (when the listing has an invalidityDate), `reason` (`unspecified`, `affiliation_changed`, `superseded` or `cessation_of_operation`) |

The order is fixed. A file's warnings come in the order of the first five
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
subject is left out, and `subject_length` gives its length ([CLI-013](#cli-013-a-signature-and-a-timestamp-name-their-signer-and-each-certificate-of-their-path)). The specification runner holds every accepted result of a case to
this bound (`check_answer_size` in `tests/spec.rs`). `rdp` and `appx` grow
with the file, `page_hashes` by 72 characters for each page of a PE (48 by
SHA-1), `crl_retrieval` with what a source was asked, a failed
signature's `error` with what the error holds, and what `--include` adds with
the certificates and CRLs it lists; the [host limits](host-limits.md) bound
the whole result
([LIMIT-007](limit.md#limit-007-a-result-is-kept-only-within-the-report-limits)).

### A file a catalog lists

```sh
rssig verify --roots root.pem --crl signer.crl --catalog driver.cat driver.sys
```

`--catalog` names one security catalog, and each of FILES verifies only when that
catalog verifies and lists it
([CAT-005](cat-decisions.md#cat-005-with---catalog-the-catalog-alone-decides-about-each-file)). The
file's own signature, if it has one, is not checked. The `signatures` of the
result are the catalog's, `catalog.sha256` says which catalog, and every other
option judges the catalog's signatures as it would the file's. A file it does not
list is `file_not_in_catalog`, and one of no supported format, such as a driver's
`.inf`, stays `unsupported_format`.

### What `--include` adds

Each value of `--include` adds one member to the result of a file that
verifies ([CLI-014](#cli-014---include-adds-certificates-and-crls-as-pem-to-the-result-of-a-file-that-verifies)). The option repeats, and takes one value each
time.

| Value | Adds | Holds |
| --- | --- | --- |
| `certificates` | `certificates` | Each distinct certificate of the result once, in the order first met. Of each verified entry of `signatures` in turn: the signer, the certificates its SignedData carries, its path with the root, its timestamp's signer, that path, and the certificates its RFC 3161 token carries. Then, of each entry that `--signatures any` set aside, the certificates its error names ([PATH-042](path.md#path-042-an-error-names-a-certificate-by-its-subject-and-sha-256)): `details.certificate`, `details.affected_certificate` or that of its `unusable_crl`, then each list. Then the same of each member of a bundle. No certificate of another form (CMS-012). |
| `crls` | `crls` | Each CRL the trust store held when revocation was checked, once, in the store's order, a retrieved one after the supplied ones ([CRL-065](crl.md#crl-065-a-result-lists-no-crl-unless-asked-and-then-each-crl-its-trust-store-held-once-by-sha-256-and-pem)). That the store held a CRL does not say that a path used it (CRL-T002). |

Where there is nothing to add, as with `crls` where revocation was not
checked, the value is accepted and adds nothing, so one command line serves
every policy. A `pem` is the DER in base64, 64 characters a line, between its
`BEGIN` and `END` lines, each line ended by a line feed.

## Scope

Subcommands, argument and verification-option conflicts, help and version, exit codes, read errors, how a result names its input, batches of inputs, the output stream and its failures, problem-details output, the members of a result and what `--include` adds to them, and what `verify` reports for a file of no supported format.

## Boundaries

- A root or CRL that does not load stops the command too, and that is `TRUST-` (TRUST-005, TRUST-008); what `parse` reports is `INSPECT-`.
- The count of input files and the length of a path are LIMIT-006's, and what a result may take LIMIT-007's; that the command is then refused, or the file failed, is read here (CLI-001, CLI-002).
- What a mode or an option makes of a file is `POLICY-`, `ALG-`, `CMS-` or `TSA-`; which options go together is here (CLI-002).
- How a file is read once its format is chosen is its format's index; how far detection reads is LIMIT-009.
- Options that relax a rule are named as allowances: `--allow-sha1` (SHA-1 digests, `ALG-`) and `--allow-countersignature-content-type` (a legacy Authenticode countersignature's contentType id-data, [CMS-006](cms.md#cms-006-the-signed-contenttype-must-match-the-encapsulated-content); the result's `policy` names it, [POLICY-006](policy.md#policy-006-a-result-reports-whether-a-countersignature-could-carry-contenttype-id-data)); a stricter-than-Windows option is `--require-critical-tsa-eku`, which `policy` names too ([POLICY-005](policy.md#policy-005-a-result-reports-whether-the-tsa-eku-had-to-be-critical)).

## Sources

- [library.md](library.md) and [problems.md](problems.md) describe the members; the entries below are the rules.
- Microsoft documents the options and the exit codes of its own program, [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) (read 2026-12-31): 0 for success, 1 for failure, 2 for completed with warnings. rssig is another program and takes neither its options nor its 2 (CLI-001). It documents no report. OpenSSL and Bouncy Castle return objects or print text of their own. So an entry rests on a written argument where it cites nothing else.

## Order

Entries are numbered from most to least important, in the tiers of [CRL decisions](crl.md#order). The command line judges no signature, so its fail-open is an exit code or a result that reads as a verdict nobody reached. A new entry takes the next free number.

1. **Fail-open:** a broken rule could make a run read as a success it was not.
2. **Availability:** a broken rule would refuse a file that verifies.
3. **Result diagnostics:** what the output tells a consumer beside the verdict.

## Index

| ID | Decision | Status | Pins |
|---|---|---|---|
| [CLI-001](#cli-001-a-run-exits-0-only-when-every-file-it-names-succeeded) | A run exits 0 only when every file it names succeeded | Observed | acceptance |
| [CLI-002](#cli-002-a-command-that-is-wrong-or-leaves-the-policy-open-is-refused-before-any-file-is-verified) | A command that is wrong or leaves the policy open is refused before any file is verified | Observed | acceptance |
| [CLI-003](#cli-003-a-run-whose-output-cannot-be-written-exits-2) | A run whose output cannot be written exits 2 | Observed | acceptance |
| [CLI-004](#cli-004-a-files-format-is-chosen-by-its-magic-then-its-name-then-the-signature-in-its-text) | A file's format is chosen by its magic, then its name, then the signature in its text | Observed | acceptance |
| [CLI-005](#cli-005-input-of-no-supported-format-is-unsupported_format) | Input of no supported format is `unsupported_format` | Observed | diagnostics |
| [CLI-006](#cli-006-the-outermost-typed-layer-of-an-errors-chain-gives-its-code-stage-message-and-details) | The outermost typed layer of an error's chain gives its code, stage, message and details | Observed | diagnostics |
| [CLI-007](#cli-007-an-errors-causes-are-every-context-it-passed-through-outermost-first) | An error's `causes` are every context it passed through, outermost first | Observed | diagnostics |
| [CLI-008](#cli-008-an-input-that-cannot-be-read-is-that-files-read_failed) | An input that cannot be read is that file's `read_failed` | Observed | diagnostics |
| [CLI-009](#cli-009-a-result-names-its-input-as-text-and-also-by-its-bytes-when-they-are-not-utf-8) | A result names its input as text, and also by its bytes when they are not UTF-8 | Observed | diagnostics |
| [CLI-010](#cli-010-every-error-object-has-a-detail-equal-to-its-message) | Every error object has a `detail` equal to its `message` | Observed | diagnostics |
| [CLI-011](#cli-011-a-value-that-is-not-there-is-left-out-never-null) | A value that is not there is left out, never `null` | Observed | diagnostics |
| [CLI-012](#cli-012-output-names-a-value-by-its-documented-word-never-by-rusts) | Output names a value by its documented word, never by Rust's | Observed | diagnostics |
| [CLI-013](#cli-013-a-signature-and-a-timestamp-name-their-signer-and-each-certificate-of-their-path) | A signature and a timestamp name their signer and each certificate of their path | Observed | diagnostics |
| [CLI-014](#cli-014---include-adds-certificates-and-crls-as-pem-to-the-result-of-a-file-that-verifies) | `--include` adds certificates and CRLs, as PEM, to the result of a file that verifies | Observed | diagnostics |
| [CLI-015](#cli-015-help-and-the-version-are-plain-text-on-stdout-with-exit-0) | Help and the version are plain text on stdout, with exit 0 | Observed | diagnostics |

## Tier 1: fail-open

### CLI-001: A run exits 0 only when every file it names succeeded

`verify` and `parse` give each FILES argument one result, in argument order, whatever it is and whatever the others gave. The run exits 0 when every result is `ok`, and 1 when one is not; the document's `ok` says the same. A path named twice is read, judged and reported twice, and charged to the input budget twice. A result that cannot be written as JSON, which no report of rssig's is, becomes that file's `internal_error` at `input`, and the document stays whole.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - **Departure from [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool):** its exit 2 says that it completed with warnings. Here a file with warnings is a success, exit 0, with the warnings in its result, and 2 says that there is no result to read (CLI-002, CLI-003).
  - Written argument: a script reads the exit code alone, so one failed file has to show in it. A result left out, or one given out of order, would be read as another file's.
- **Unit tests:** `a_mixed_batch_reports_every_input_once_in_argument_order` and `a_repeated_input_is_read_and_reported_each_time_it_is_named` in `tests/cli/input_files.rs`; `multiple_inputs_preserve_successes_and_each_problem_in_input_order` in `tests/cli_interface.rs`; `a_failure_report_that_does_not_serialize_keeps_the_document` and `a_result_that_does_not_serialize_is_that_files_internal_error` in `src/cli/batch/tests.rs`, for a result that cannot be written as JSON.
- **Note:** For `parse`, `ok` says that a file was read and nothing more (INSPECT-001).

### CLI-002: A command that is wrong or leaves the policy open is refused before any file is verified

The run exits 2, with plain text on stderr and nothing on stdout, for:

- an unknown subcommand or option, a value an option does not take, no FILES, more or longer paths than LIMIT-006 allows, or more than one `--catalog`;
- options that contradict each other: `--integrity-only` beside an option on roots, CRLs, revocation or the TSA's EKU, or `--no-revocation` beside `--fetch-crls`;
- a `verify` that says nothing of revocation: it needs `--crl`, `--fetch-crls`, `--no-revocation` or `--integrity-only`.

A missing choice of revocation is never guessed, where a missing time or signature policy has its default. `--no-revocation` beside `--crl` is no contradiction here: the CRLs are loaded, revocation is not checked, and the result's `policy` says so (POLICY-008).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written argument: a choice made in silence gives a verdict under another policy than the caller asked for. The checks a caller leaves out weaken the verdict, so leaving out revocation takes an explicit word. A mistake in the command is no finding about a file, so it is not a result.
- **Unit tests:** `a_catalog_is_one_file_within_the_input_limit` in `tests/cli/host_limits.rs`; `a_lowered_mode_refuses_the_options_of_another_mode` in `tests/cli/policy.rs`; `integrity_only_conflicts_with_trust_policy_flags`, `integrity_only_conflicts_with_the_critical_tsa_eku_requirement`, `missing_files_are_plain_usage_errors` and `unknown_subcommands_are_argument_problems` in `tests/cli_interface.rs`; `argument_errors_about_inputs_stay_plain_text_with_exit_2` in `tests/cli/input_files.rs`; `two_values_joined_by_a_comma_are_an_argument_error` in `tests/cli/include.rs`.

### CLI-003: A run whose output cannot be written exits 2

The output is written whole and flushed. A write or a flush that fails is an error to a library caller, and exit 2 from the binary, with `error: cannot write stdout: <error>` on stderr where that can still be written. It is never a panic, nor the exit code of a verdict.

On Linux and macOS the binary also exits 2, and runs nothing, when stdout was closed or not open for writing at start. No writer reports that: Rust's runtime puts `/dev/null` in place of a closed descriptor before `main`, and counts a write that fails with `EBADF` as written. So a constructor in `src/startup.rs` looks before the runtime starts. Where it cannot tell, stdout is taken as writable (CLI-T020). Stderr is not looked at: no exit code depends on it.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written argument: exit 0 or 1 with the document lost, on a full disk for one, reads as a verdict that was reported. A stdout that is `/dev/null` by choice keeps working.
- **Unit tests:** those of `src/startup.rs`; `the_document_is_flushed_and_a_flush_failure_is_returned` and `a_writer_that_fails_part_way_returns_its_error_without_panicking` in `tests/cli/input_files.rs`; `the_process_entry_exits_2_and_runs_nothing_when_stdout_could_not_be_written_at_start`, `the_process_entry_says_on_stderr_why_it_exits_2_after_a_stdout_write_failure`, `the_process_entry_exits_2_without_panicking_when_stderr_keeps_failing`, `the_process_entry_exits_2_when_stdout_was_unwritable_and_stderr_fails_too`, `the_process_entry_names_stdout_when_only_its_flush_fails`, `the_process_entry_names_stderr_when_its_first_write_fails_and_the_line_still_gets_through`, `the_process_entry_names_the_stream_for_a_zero_length_write`, `the_process_entry_reports_a_stdout_failure_of_help_and_version`, `the_process_entry_adds_nothing_when_the_output_is_written`, `the_process_entry_flushes_the_line_it_writes_to_stderr` and `the_binary_calls_nothing_but_the_process_entry` in `tests/cli_interface.rs`; `the_verify_job_runs_the_release_program_with_stdout_closed` in `tests/repository/ci.rs`; `only_the_startup_probe_allows_unsafe` in `tests/repository/unsafe_scope.rs`.
- **Note:** No case pins it, since the specification runner owns the writers. In the command line's own code, clippy denies what could panic (`src/cli.rs`).

## Tier 2: availability

### CLI-004: A file's format is chosen by its magic, then its name, then the signature in its text

`verify`, and the library's functions that take no format, try in this order:

1. the first bytes: MSI, NAVX, CAB, a ZIP as MSIX/AppX, and `MZ` as PE;
2. the ending of the file's name, for MSIX/AppX, a script or an RDP file; a name never makes a file a PE, MSI, CAB or NAVX;
3. a signature marker anywhere in the text: WSH, PowerShell, PowerShell XML, then RDP;
4. the shape of a security catalog (CLI-005), which has no magic.

The first that answers decides, and no other format is tried when its parser refuses the file. So a file with a magic is read as what it is under any name, and a signed script under a name that says nothing is found by its marker.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written argument: a magic is in the bytes that are signed for or parsed, and a name is not, so a name decides only where the bytes do not. A name comes before the markers because one script can quote another's marker: a PowerShell script may hold an RDP setting in a comment. Trying a second parser after the first refused would let a broken file of one format pass as another.
- **Unit tests:** `public_selection_preserves_magic_hints_and_explicit_dispatch` and `library_dispatch_uses_the_msi_family_without_a_filename` in `engine/tests/format_selection.rs`; `a_broken_file_that_starts_with_mz_stays_invalid_pe` in `tests/cli/format_detection.rs`.
- **Note:** `parse` never detects a format (INSPECT-003).

## Tier 3: result diagnostics

### CLI-005: Input of no supported format is `unsupported_format`

Where CLI-004 finds no format, the error is `unsupported_format` at `input`, and no parser's error stands for a format the file never claimed. A security catalog is a DER SignedData whose content is a certificate trust list with the usage szOID_CATALOG_LIST. Only the headers up to that usage are read to choose the format; the list's own reader refuses what else is wrong in it (CAT-003). A trust list of another usage, trailing bytes and a BER length make no catalog.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Microsoft, [Catalog Files and Digital Signatures](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/catalog-files) (2024-11-05), says what a catalog is, and [CryptMsgEncodeAndSignCTL](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptmsgencodeandsignctl) (2018-12-05) how a trust list is signed; neither gives an OID.
  - osslsigncode (`osslsigncode.h:195`, `:498`) and relic (`lib/authenticode/structs.go:38-39`) give the two OIDs. relic knows a catalog by the content type alone (`signers/cat/signer.go:56`); osslsigncode (`cat.c`) and jsign (`CatalogFile.java:88-97`) open any SignedData as one.
  - **Departure from all three:** the usage is required, because a root list such as authroot.stl has the same content type, and is no catalog.
- **Unit tests:** `only_a_ctl_of_catalog_usage_is_a_security_catalog` and `a_catalog_is_detected_only_where_no_other_format_matches` in `engine/src/format.rs`; `unsupported_input_is_reported_by_detection_not_by_an_explicit_parser` in `engine/tests/format_selection.rs`; `a_trust_list_of_another_usage_is_an_unsupported_format` in `tests/cli/format_detection.rs`.

### CLI-006: The outermost typed layer of an error's chain gives its code, stage, message and details

A typed layer is a `VerificationError`, the refusal of a certificate over a limit (PATH-041) or a parser error, as the error itself or as another error's source. The code and stage of the step that failed apply only where the chain has none.

A parser error's code and stage are its kind's. A typed layer inside its own chain decides instead, and `kind()` names the code of the parser error that decides. Three kinds carry evidence, wherever it is in that chain: an unsupported RDP scope its `scope`, a repeated certificate-table entry its `entry` (PE-008), and a spent inspection budget its bound (LIMIT-008).

CRL-027 ranks the failed usages of an RDP signer by the same lookup.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: the layer nearest the fault knows it best, but an outer typed layer was made by code that had judged it. What only a context says is text, so it decides nothing.
- **Unit tests:** `a_parser_error_that_is_another_errors_source_keeps_its_code_and_scope`, `a_typed_layer_inside_a_parser_errors_chain_decides`, `a_parser_errors_kind_names_the_code_it_converts_to`, `every_parser_error_kind_converts_to_its_code_and_stage`, `an_unsupported_scope_that_is_another_errors_source_keeps_its_scope`, `a_duplicate_entry_that_is_another_errors_source_keeps_its_entry` and `a_certificate_limit_is_a_typed_layer_wherever_it_is` in `engine/src/domain.rs`; `a_parser_error_that_is_another_errors_source_decides_the_kind`, `an_unsupported_scope_that_is_another_errors_source_keeps_its_entry` and `a_duplicate_entry_that_is_another_errors_source_keeps_its_index` in `engine/src/parse/error.rs`; `a_usage_failure_is_ranked_by_the_typed_layer_from_internal_reports`, `a_parser_error_with_no_typed_layer_is_ranked_by_its_kind` and `the_usage_search_finds_a_typed_error_only_through_typed_layer` in `engine/src/rdp.rs`; `no_code_attaches_a_typed_error_as_an_anyhow_context` in `tests/repository/typed_text.rs`.
- **Note:** No case pins it: no fixture reaches a parser error that is the source of an error other than a context.

### CLI-007: An error's `causes` are every context it passed through, outermost first

After the contexts come the causes the deciding layer of CLI-006 already had, or its own message when it had none. Converting an error again keeps them all. `message` stays the deciding layer's own, so `causes` may begin with contexts it does not hold.

A parser error's summary, such as `invalid PE`, is not a cause. Where no layer is typed, `causes` are every message of the chain and `message` joins them with `: `. A message that ends with its source's text, after `: ` or alone, is given without that text when `causes` gives it below. An error built directly, such as `read_failed`, has no causes.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: a context says where in the file the fault is, which the typed error does not know, and a consumer that matches `code` loses nothing by reading more. The same text twice tells nobody anything.
- **Unit tests:** `a_sources_text_is_given_once_in_causes_and_message`, `a_typed_layers_text_is_cut_only_when_causes_gives_it` and `the_contexts_above_a_nested_parser_error_come_first_in_its_causes` in `engine/src/domain.rs`; `missing_input` in `tests/cli/pe.rs`, for an error built directly.

### CLI-008: An input that cannot be read is that file's `read_failed`

The error is at `input`, and the other files are still judged (CLI-001). `details` has the path (CLI-009), `io_kind`, one of the names [`read_failed`](problems.md#read_failed) lists or `other`, and `os_error` where the system gave a number. A directory or a device opens and is `read_failed` too. `message` does not repeat the path.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: a missing file is a fact about one input, where a missing root is one about the command (TRUST-008). The standard library's list of kinds is open and part of it unstable, so a kind without a stable name has to be `other`.
- **Unit tests:** `inputs_that_are_not_readable_regular_files_are_read_failed_results` and `an_input_that_cannot_be_opened_for_lack_of_permission_is_read_failed` in `tests/cli/input_files.rs`; `io_kind_names_cover_the_listed_kinds_and_the_catch_all`, `io_kind_names_are_distinct_snake_case_and_documented` and `a_read_failure_reports_os_error_only_when_there_is_one` in `src/cli/batch/tests.rs`.

### CLI-009: A result names its input as text, and also by its bytes when they are not UTF-8

`file` is the path with each sequence that is not UTF-8 replaced by U+FFFD. Only for such a path, `file_hex` beside it has the exact bytes in lowercase hex. The `details` of a `read_failed` name the input the same way.

Two paths can share a `file`, and `file_hex` tells them apart: a consumer that opens the input again uses it. It counts toward the report limits, and a failure's reserve grows by what such a name takes, so that no such name costs a file its own error (LIMIT-007).

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: JSON text holds Unicode only, and a path on Unix is bytes. A refusal of such a path would leave a file that verifies without a verdict.
- **Unit tests:** `a_missing_input_whose_name_is_not_utf8_is_one_read_failed_result`, `an_input_whose_name_is_not_utf8_is_verified_and_named_by_its_bytes`, `an_input_whose_name_is_utf8_carries_no_file_hex`, `reading_a_report_back_keeps_file_hex`, `reading_a_success_back_keeps_file_hex` and `a_utf8_name_reads_back_without_file_hex` in `tests/cli/input_files.rs`; `input_names_are_lossy_text_with_exact_hex`, `a_read_failed_result_for_the_longest_name_fits_its_budget`, `a_failure_reserve_for_a_name_that_is_not_utf8_holds_its_file_hex`, `a_report_limit_counts_file_hex_in_used` and `a_failure_report_that_does_not_serialize_keeps_file_hex` in `src/cli/batch/tests.rs`.
- **Note:** A case's fixture has a plain ASCII name, so cases show only a path that is UTF-8.

### CLI-010: Every error object has a `detail` equal to its `message`

That holds for a file's error, a signature's, and an entry of `crl_retrieval.failures`. A step that rewords an error, as CRL retrieval does at an engine limit, rewords both, and the last cause where that repeated the old text; code, stage and details stay. An entry of `warnings` is no error object and has neither ([warnings](#warnings)). A failed document repeats the `type`, `title` and `detail` of its first failed file at its root, without an `error` there.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457.html), section 3.1, defines `type`, `title` and `detail`; `message` is rssig's own member, older than them.
  - Written argument: two texts that differ would leave a reader to guess which is current.
- **Unit tests:** `check_detail_is_message` and `check_root_problem` in `tests/spec.rs`, which the specification runner applies to the output of every case; `rewording_an_error_keeps_its_detail_and_recorded_cause_in_step` in `engine/src/tests.rs`.
- **Note:** CLI-T013 is to guard an assignment to `message` alone, and CLI-T023 to print one member of the two.

### CLI-011: A value that is not there is left out, never `null`

An answer, an error, and a report of a certificate, a CRL, a package or `parse` have no member for a value they do not have. [`tests/output.schema.json`](../tests/output.schema.json) says of each member whether it is always written; the [output contract](#output-contract) and the [absent-versus-null convention](compatibility.md#absent-versus-null) say what its absence means.

An `unsupported_algorithm` error has no `oid` when the algorithm's OID has no dotted form that encodes to the same octets, has an arc past 128 bits, or is long (LIMIT-013): `oid_value_hex`, or a length and digest, stands for it.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: a reader treats an absent member and a `null` alike, so writing both would be two spellings of one fact. An OID written in a form that encodes to other octets would name another algorithm.
- **Unit tests:** `absent_certificate_and_crl_values_are_omitted_and_read_back`, `absent_signature_timestamp_and_revocation_values_are_omitted_and_read_back`, `absent_parse_report_values_are_omitted_and_read_back`, `absent_appx_architectures_are_omitted_and_read_back` and `a_path_included_certificates_and_crl_pem_are_left_out_when_absent_and_read_back` in `engine/tests/library_stability.rs`; `a_crl_index_with_no_report_leaves_crl_out` and `a_crl_report_that_does_not_serialize_is_recorded_as_a_marker` in `engine/src/trust/revocation/tests.rs`; `a_failure_naming_no_url_is_serialized_without_the_member_and_read_back` in `engine/src/retrieval.rs`; `an_issuer_attribute_without_a_short_name_leaves_name_out` in `tests/cli/crl_applicability.rs`; `an_undecodable_digest_algorithm_oid_is_reported_by_its_bytes_alone` and `a_non_minimal_digest_algorithm_oid_arc_has_no_dotted_form` in `tests/cli/pe.rs`; `every_null_report_field_is_listed_with_an_open_task` in `tests/repository/compatibility.rs`.
- **Note:** The specification runner fails a case whose output holds a `null`.

### CLI-012: Output names a value by its documented word, never by Rust's

A digest algorithm has its lowercase OpenSSL name (`sha256`), and a name attribute's string type the snake-case form of [ASN.1 tags](compatibility.md#asn1-tags) (`utf8_string`). No `message`, `detail` or cause holds the `Debug` text of a Rust value: the failures of the path builder and the CRL reader are put in words, with their name in `details.failure`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: a `Debug` text is a name of the source code. It changes with a rename or a dependency's version, and a consumer that came to match it would break without a change of the contract.
- **Unit tests:** `asn1_tag_names_replace_the_debug_text`, `asn1_tag_names_are_one_to_one_and_snake_case` and `asn1_tag_names_cover_only_the_low_tag_number_form` in `engine/src/report.rs`; `digest_algorithm_serializes_as_its_documented_name` in `engine/tests/library_stability.rs`; `debug_text_in_a_message_is_found_and_prose_is_not` in `tests/spec.rs`, of the check the specification runner applies to every case; `an_msix_signer_subject_keeps_the_string_type_of_each_attribute` in `tests/cli/signer_certificates.rs`.
- **Note:** `io_kind` is CLI-008's.

### CLI-013: A signature and a timestamp name their signer and each certificate of their path

`signer` and every element of `path` are `{sha256, subject}`, as an error names a certificate (PATH-042): the SHA-256 of its DER, and its subject as one text. `path` runs from the signer to the configured root, which is the anchor PATH-012 reports. It is left out, with `time`, where no path was required (POLICY-011). A subject whose Name is over 1,024 octets of DER is left out, and `subject_length` gives its length. A bundle member's answer names its own.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: who signed is the answer's point, and a digest tells two certificates of one name apart. A whole certificate for every place that names it would let the answer grow with the file ([size](#the-size-of-an-answer)); the library has each as an object.
- **Unit tests:** `a_path_names_the_certificates_of_the_chain_beside_it` in `tests/cli/include.rs`; `rdp_signers_hold_one_object_of_a_shared_issuer_and_authority` in `engine/src/tests/rdp_fixtures.rs`; `what_a_result_gains_when_asked_is_seven_fifths_of_what_it_writes` in `engine/src/tests/held_memory.rs`.

### CLI-014: `--include` adds certificates and CRLs, as PEM, to the result of a file that verifies

`--include certificates` adds `certificates` and `--include crls` adds `crls`, lists of `{sha256, pem}`, each value once, in a [fixed order](#what---include-adds). A list with nothing in it is left out. The result of a file that verification rejects is the same bytes with and without the option.

What is added counts toward the report limits, so asking can turn a file's result into `resource_limit_exceeded` (LIMIT-007). It changes no other verdict.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: PEM in a rejected file's result could pass the 64 KiB a failure may take, and would replace the file's own error with the limit's.
  - The owner chose where they go (2026-12-23, in the Claude conversation, LIMIT-T043, PR #373): to "when asked, how should `rssig verify` hand out certificates?", "Inside the JSON (Recommended)". That a rejected file gains nothing, and the order, are the agent's.
  - PEM is what `--roots` and `--crl` read.
- **Unit tests:** `each_included_certificate_is_the_pem_of_the_der_its_sha256_names`, `each_included_crl_is_the_pem_of_the_der_its_sha256_names`, `a_retrieved_crl_is_included_as_pem`, `certificates_lists_each_certificate_once_in_the_order_first_met`, `a_token_certificate_on_no_path_is_included`, `a_bundle_lists_its_members_certificates_in_its_own_result`, `a_rejected_file_is_the_same_bytes_with_and_without_each_option`, `the_options_add_only_certificates_and_pem` and `each_files_result_holds_the_stores_crls_toward_the_total_limit` in `tests/cli/include.rs`; `include_certificates_lists_what_the_error_of_a_failed_entry_names` in `engine/tests/library_stability.rs`.
- **Note:** `parse --include der` is INSPECT-008's, and which CRLs the store held CRL-065's.

### CLI-015: Help and the version are plain text on stdout, with exit 0

They are no result, so they are no JSON, and stderr stays empty. The binary still exits 2 when it cannot write them (CLI-003).

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: they answer a person who asked for them. A usage error is not asked for, and goes to stderr (CLI-002).
- **Unit tests:** `help_is_plain_text_on_stdout` and `version_is_plain_text_on_stdout` in `tests/cli_interface.rs`.
