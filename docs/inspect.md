# Inspection decisions

Numbered decisions that answer one question: **what does `parse` report about a
file?** Which files it reads, what it writes of the signature in them, and how
it says that a file cannot be read. The entry format is defined in [Decision
indexes](decisions.md); each member of the output is described under [Parse
command](library.md#parse-command).

## Boundaries

- What makes a verification succeed or fail is every other index's.
- A rule on one part of the CMS that `parse` and verification read with the same
  parser stays in its subject index: an OID is CMS-016, in an attribute CMS-011
  and in a certificate PATH-033; a certificate over a limit PATH-041; the order of a signed attribute's values CMS-008; a TSTInfo TSA-005;
  an extension that does not decode PATH-015; the bytes a certificate report
  holds PATH-031.
- How a container is read is its format's index (`PE-`, `CAB-`, `NAVX-`).
- How much `parse` inspects before it stops is
  [LIMIT-008](limit.md#limit-008-parse-inspects-nested-cms-within-its-own-budget-of-depth-objects-bytes-and-nodes),
  and the parser's own bounds, on each list it splits and on an opaque
  certificate choice, are the DER/CMS row of [parser-bounds.md](parser-bounds.md).
  The command's limits on an input and a report are LIMIT-005 and LIMIT-007.
- Arguments, exit codes, and that a value a report does not have is left out,
  never `null`, are `CLI-` (CLI-001, CLI-002, [CLI-011](cli.md#cli-011-a-value-that-is-not-there-is-left-out-never-null)).

## Sources

- [library.md](library.md#parse-command)
- Microsoft,
  [CryptQueryObject function](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptqueryobject)
  (read 2026-12-25), called "Microsoft's query page" below: the function that
  "retrieves information about the contents of a cryptography API object", of
  which "an embedded PKCS #7 signed message" is one kind. It says nothing of
  verifying one, and prescribes no report.
- OpenSSL 3a3f1356, `openssl cms -cmsout -print`, which "print[s] out all fields
  of the CMS structure" (`doc/man1/openssl-cms.pod.in:668-672`).
- Bouncy Castle, bc-java e03fee0b, `CMSSignedData` and `SignerInformation`
  (`pkix/src/main/java/org/bouncycastle/cms/`) and `TimeStampToken`
  (`pkix/src/main/java/org/bouncycastle/tsp/`).

Every entry is Observed: Microsoft documents no report, and OpenSSL and Bouncy
Castle read a CMS without verifying it too, but neither settles what rssig's
report holds.

## Order

Entries are numbered from most to least important, in the tiers used by
[CRL decisions](crl.md#order). `parse` accepts no signature, so its fail-open is
a report that says more than was read. A new entry takes the next free number.

1. **Fail-open:** a broken rule could make a report pass for a verification, or
   leave out a part that could not be read.
2. **Availability:** a broken rule would refuse a file that can be read.
3. **Result diagnostics:** what a report of a file that is read, or the error of
   one that is not, tells a consumer.

## Index

| ID | Decision | Status | Pins |
|---|---|---|---|
| [INSPECT-001](#inspect-001-parse-verifies-nothing-and-its-result-says-so) | `parse` verifies nothing, and its result says so | Observed | acceptance |
| [INSPECT-002](#inspect-002-a-part-parse-cannot-read-fails-the-whole-file) | A part `parse` cannot read fails the whole file | Observed | acceptance |
| [INSPECT-003](#inspect-003-parse-reads-a-signed-pe-cab-or-navx-or-a-cms-signeddata) | `parse` reads a signed PE, CAB or NAVX, or a CMS SignedData | Observed | acceptance |
| [INSPECT-004](#inspect-004-a-value-parse-does-not-read-is-reported-as-its-der) | A value `parse` does not read is reported as its DER | Observed | acceptance |
| [INSPECT-005](#inspect-005-nested-signatures-timestamps-and-countersignatures-are-read-under-their-signer) | Nested signatures, timestamps and countersignatures are read under their signer | Observed | diagnostics |
| [INSPECT-006](#inspect-006-each-x509-certificate-is-reported-at-its-place-in-the-signature) | Each X.509 certificate is reported at its place in the signature | Observed | diagnostics |
| [INSPECT-007](#inspect-007-a-file-the-named-format-cannot-read-gets-that-formats-error) | A file the named format cannot read gets that format's error | Observed | diagnostics |
| [INSPECT-008](#inspect-008-a-report-writes-each-part-once-and-its-octets-only-when-asked) | A report writes each part once, and its octets only when asked | Decided | acceptance |

## Tier 1: fail-open

### INSPECT-001: `parse` verifies nothing, and its result says so

`parse` hashes no file, checks no signature, builds no path and reads no root,
CRL or clock. A file whose digest or signature is wrong is reported as a good one
is: exit 0, `ok: true` and `verification_performed: false`. `ok` says that the
file was read, and no member of the report says that anything in it is true.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - `openssl cms -cmsout -print` prints what it decoded and exits 0 without
    verifying it (`apps/cms.c:1454-1470`). Bouncy Castle's `CMSSignedData` reads
    a signature, and only `SignerInformation.verify` checks one.
  - Written argument: a report without a verdict could be taken for a good one,
    so the result states that there is none.
- **Unit tests:** `parse_pe_reports_metadata_without_verifying_tampered_images_or_signatures`
  in `tests/cli/parse.rs`; `recursive_inspection_is_not_signature_or_imprint_verification`
  in `engine/tests/parse_nested.rs`, for a nested signature, a countersignature
  and a timestamp's imprint.

### INSPECT-002: A part `parse` cannot read fails the whole file

The result is its error, without a partial report. `parse` reads:

- the framing of every value: DER, with a tag number under 31, within the bounds
  [above](#boundaries);
- the SignedData, with its TSTInfo when that is its content type, and each
  SignerInfo to its attributes, which hold at least one value each, a signed
  one's in order (CMS-008);
- each X.509 certificate, but what its extensions hold fails nothing (PATH-015);
- what INSPECT-005 finds under a signer: a nested signature, a token, which must
  hold a TSTInfo, and a countersignature with its signed signingTime, at most one
  and of one value.

The error is `malformed_cms` at `cms`, but for a limit passed (PATH-041,
LIMIT-008) and a PE payload that is not a DER object and zero bytes (PE-004).
Data after the CMS object fails other formats too, but for CAB-005's padding.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - OpenSSL decodes the SignedData and its signers as one
    (`crypto/cms/cms_asn1.c:70-77`) and prints nothing when that fails. Bouncy
    Castle decodes a signer when asked (`CMSSignedData.java:331-340`) and throws
    on a malformed one.
  - **Departure from both on unsigned attributes:** OpenSSL keeps their values as
    any DER (`crypto/x509/x_attrib.c`) and prints a bad token; Bouncy Castle
    reads one when asked (`TimeStampToken.java:70-117`). Written argument: a
    report without the damaged part hides it.
  - **Departure from both on framing:** each reads indefinite lengths and tag
    numbers from 31 (`crypto/asn1/asn1_lib.c:88-103`, `:151-153`;
    `ASN1InputStream.java:238-249`). Written argument: CMS-010's
    lengths, and no structure decoded has such a tag.
- **Unit tests:** `a_malformed_child_of_each_kind_fails_the_inspection`,
  `inspection_reads_the_framing_of_a_value_it_does_not_decode`,
  `inspection_refuses_an_undecoded_value_over_the_parsers_bounds`,
  `of_a_signers_attribute_values_only_a_countersigners_signing_time_is_read`,
  `an_attribute_holds_a_value_and_a_signed_ones_are_in_order`,
  `a_signed_data_of_type_tst_info_must_hold_one` and
  `recursive_cms_and_tst_info_reject_all_truncated_prefixes` in
  `engine/tests/parse_nested.rs`; `inspection_applies_each_containers_cms_padding_rule`
  in `engine/tests/inspect.rs`; `parser_enforces_container_and_der_bounds` in
  `engine/tests/parse.rs`; `inspection_rejects_a_countersigner_with_two_signing_times`
  in `engine/src/tests/cms_audit.rs`.

## Tier 2: availability

### INSPECT-003: `parse` reads a signed PE, CAB or NAVX, or a CMS SignedData

`--format` names what the file is read as: `pe`, the default, `cab`, `navx`, or
`cms` for a DER SignedData in a file of its own. The result's `format` repeats
it. A CMS is read whatever its content type, a security catalog's trust list
included, which `verify` does not support, and without its content too, unless
that is a TSTInfo (INSPECT-002). `parse` never detects a format.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's query page takes a file and finds the kind of its content by
    itself, among the kinds the caller allows.
  - Bouncy Castle reads any content type, and content that is no OCTET STRING, as
    a trust list or an Authenticode digest is not (`CMSSignedData.java:254-266`).
    OpenSSL reads any content type too, but only an OCTET STRING
    (`crypto/cms/cms_asn1.c:36-37`), so neither of those two.
  - Whether `parse` should detect the format is the owner's decision
    (INSPECT-T003): it would read files that are refused today.
- **Unit tests:** `each_format_value_is_named_as_the_format_it_reports` in
  `src/cli/parse.rs`; `inspection_reports_each_format_without_verifying` in
  `engine/tests/inspect.rs`.
- **Note:** MSI, MSIX/AppX, script and RDP files have no report yet; a library
  caller reads them with their parsers.

### INSPECT-004: A value `parse` does not read is reported as its DER

Beyond what INSPECT-002 asks of them, these are not judged and fail no file.
Their DER is in the report when asked for (INSPECT-008):

- a digest algorithm rssig does not know has its `oid` and its parameters' DER,
  and any content type its OID, with the content's DER;
- a certificate choice other than an X.509 certificate has its `tag`, `sha256`
  and `der` and no `certificate`, and so has a revocation choice;
- an attribute that INSPECT-005 does not make a child, known to verification or
  not, stays in its signer's DER, whatever its values hold and however often it
  is there, but for a countersigner's signed signingTime; so does a signer's
  issuer, whatever its SEQUENCE holds;
- a TSTInfo's `tsa` and `extensions` are in `optional_fields`, by their tag and
  DER, whatever they hold.

A nonnegative version number and an empty signer set that verification refuses
(CMS-010) are reported too.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - OpenSSL reads any algorithm and keeps the choices `[0]` to `[2]` opaque
    (`crypto/cms/cms_asn1.c:28-29`). Bouncy Castle's `getCertificates` skips a
    choice that is not a certificate (`CMSSignedHelper.java:295-309`).
  - Written argument: a signature rssig cannot verify is one a user most needs to
    look into. The encoding lets another tool read what rssig does not.
- **Unit tests:** `parse_preserves_unknown_algorithms_and_opaque_certificate_choices`
  and `parse_cms_decodes_signer_bodies_and_rejects_malformed_signature_tags` in
  `tests/cli/parse.rs`; `structured_cms_views_preserve_borrowed_unknown_values`
  in `engine/tests/parse_core.rs`;
  `inspection_reports_what_it_does_not_judge_as_the_file_holds_it` and
  `of_a_signers_attribute_values_only_a_countersigners_signing_time_is_read` and
  `an_issuer_and_a_tokens_tsa_and_extensions_are_not_decoded` in
  `engine/tests/parse_nested.rs`.
- **Note:** what an opaque choice must still be is CMS-012 and CMS-016.

## Tier 3: result diagnostics

### INSPECT-005: Nested signatures, timestamps and countersignatures are read under their signer

Every value of these unsigned attributes is a child of its signer under
`inspection`, in the file's order:

- `nested`: a signature in Microsoft's nested-signature attribute, with its own
  report as `cms`;
- `rfc3161`: a timestamp token in Microsoft's attribute or in the one RFC 3161
  names, with its report as `cms` and its time as `parsed_time`;
- `pkcs9_countersignature`: a countersignature, with its signer as
  `countersigner` and, where it has a signed signingTime, that as `parsed_time`.

A countersigner, and a signer of a nested signature or a token, has children
too, to LIMIT-008's bounds. A signed attribute makes none. `parsed_time` is what
the file says, not a time that was verified. Several timestamps are all
reported, though verification rejects them (TSA-004).

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Bouncy Castle reads every value of every countersignature attribute
    (`SignerInformation.java:299-335`) and a token's time
    (`TimeStampToken.java:117`), each when asked. OpenSSL prints the attribute
    as ASN.1.
  - RFC 3161 appendix A names the attribute `id-aa-timeStampToken`.
- **Unit tests:** `parse_reports_children_in_the_files_order_with_their_der` and
  `recursive_parse_reports_unverified_nested_signatures_and_timestamp_times` in
  `tests/cli/parse.rs`; `the_values_of_one_attribute_are_children_in_the_files_order`,
  `a_countersigner_and_a_tokens_signer_have_children_too` and
  `sibling_values_and_repeated_calls_cannot_reset_the_budget` in
  `engine/tests/parse_nested.rs`.

### INSPECT-006: Each X.509 certificate is reported at its place in the signature

`certificate_choices` has the certificates in the order the file holds them,
each decoded, but for one the report has already (INSPECT-008): a certificate that signs nothing or is not valid is reported as any
other. `not_before` and `not_after` are its own dates in Unix seconds, negative before 1970, and no
member says whether it is valid, used or trusted.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL prints every certificate of the structure, and Bouncy Castle's
    `getCertificates` returns them in the file's order
    (`CMSSignedHelper.java:299-311`); neither judges one.
- **Unit tests:** `parse_pe_reports_metadata_without_verifying_tampered_images_or_signatures`
  in `tests/cli/parse.rs`, which compares each choice with the file's.
- **Note:** the cases are also the home of date checks that left `verify` cases
  (`tests/moved-assertions.tsv`).

### INSPECT-007: A file the named format cannot read gets that format's error

A fault of the container is reported by the parser `--format` names, with the
code and stage verification has for it in that format: a file that is not a PE
is `invalid_pe` at `pe` even when it is a security catalog, and a well-formed one
with no signature is `unsigned` at its format's stage, never a report without
signatures. `verify` detects the format first, so a file that is not of the named
one can have another error there, as the catalog's `unsupported_format` (CLI-005).

Within a format one fault has two names: a PE payload that does not start with a
DER object is `invalid_certificate_table` here and `malformed_cms` in
verification (PE-004, which PE-T004 may align).

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - osslsigncode 04c9aa7e `extract-signature` fails on a file without a
    signature (`osslsigncode.c:5281-5288`).
  - Written argument: `parse` and `verify` read a container with one parser, so
    a fault should have one name. An empty list of signatures would be easy to
    take for a signature that was read.
- **Unit tests:** `inspection_rejects_other_formats_and_malformed_cms` and
  `a_pe_payload_that_is_no_der_object_is_a_certificate_table_fault` in
  `engine/tests/inspect.rs`.

### INSPECT-008: A report writes each part once, and its octets only when asked

A report holds what was decoded of each part, and no copy of its octets:

- a certificate choice that the signature holds at several places is whole at the
  first, in the order of the report, and its `tag` and `sha256` after it, and so
  is a revocation choice among those;
- a part's DER, and the octets of a name attribute that `value` gives as text,
  are left out unless `--include der` (in the library,
  `Inspection::report_with_der`) asks for them. That adds members and changes no
  other;
- a digest, a serial number, and the octets of a name attribute that is no text
  are always there. What `parse` does not decode is not, such as an extension's
  value or a signer's issuer, attributes and signature: `--include der` shows it.

With `--include der` a part's DER holds that of the parts inside it, so the
octets of a nested signature come again in each signer around it.

- **Status:** Decided
- **Decided by:** owner, PR #499 (2026-12-29, in the Claude conversation,
  INSPECT-T007): "yes for parse", told that each part would be printed once, raw
  bytes only when asked, and that a file refused only because its output is too
  big (LIMIT-007) would pass.
- **Pins:** acceptance
- **Sources:**
  - Written argument: each level of nesting repeated the octets of all below it,
    so the report of a file of 11,520 octets took 454,715, and a file within
    LIMIT-008 could be refused for the size of its report alone.
  - OpenSSL and Bouncy Castle settle nothing here ([Sources](#sources)).
- **Unit tests:** `a_report_holds_the_der_of_its_parts_only_when_asked` and
  `a_report_writes_a_repeated_choice_whole_once` in `tests/cli/parse.rs`;
  `a_revocation_choice_does_not_stand_for_a_certificate` in
  `engine/tests/parse_nested.rs`; `parse_refuses_a_certificate_over_a_limit` in `tests/cli/certificate_paths.rs`,
  which reads a certificate with a name of 1 MiB.
