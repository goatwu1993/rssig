# RDP signed-settings verification

`rssig verify connection.rdp` verifies the detached CMS signature in an RDP file.
It parses text, reconstructs the scoped settings, verifies the signature, and
validates certificates and local CRLs entirely in Rust. It never opens an RDP
client or connects to the named host. The rules, each with its sources, are
RDP-001 to RDP-011 in [rdp-decisions.md](rdp-decisions.md).

## Coverage and JSON

RDP signs selected settings, not all file bytes. Success returns
`format: "rdp_signed_settings"` with a typed `rdp` coverage object:

```json
{
  "full_file_signed": false,
  "signscope": ["Full Address", "Server Port", "RedirectClipboard"],
  "signed_settings": [
    {"name": "full address", "value_type": "s", "value": "example.invalid"},
    {"name": "server port", "value_type": "i", "value": "3389"},
    {"name": "redirectclipboard", "value_type": "i", "value": "0"}
  ],
  "unsigned_settings": [
    {"name": "desktopwidth", "value_type": "i", "value": "1024"}
  ],
  "canonical_sha256": "<SHA-256 of the reconstructed signed content>"
}
```

`signscope` and `signed_settings` follow signed scope order; `unsigned_settings`
follows input order and excludes signature metadata. Values are strings preserving
the signed lexical representation. Types `s`, `i`, and `b` represent string,
signed 32-bit integer, and hexadecimal binary data. Returned values include all
settings supplied in the file; use test-only identities and nonsecret values in
fixtures. `canonical_sha256` is diagnostic, not an independently signed expected
digest. `file_sha256` covers the original bytes but is also diagnostic.

An unsigned setting can change without invalidating the signature. Its new value
remains in `unsigned_settings`; it is never presented as authenticated. A result
whose `unsigned_settings` is not empty has `{"code": "unsigned_settings"}` in
the file's `warnings`, so that a reader of `ok` alone is told. Even when
all application settings are scoped, `full_file_signed` remains false because
canonicalization and signature metadata exclude parts of the original file.
Signature verification does not decide whether a connection or its settings are
safe or enforce Windows RDP client policy.

Each signer is one entry of `signatures`, with the signer, its path, the time
and the timestamp of every format ([output contract](cli.md#output-contract)).
An RDP signature signs no digest of a file, so its entry has no `digests`.
Other formats omit `rdp` entirely. Integrity-only and revocation-disabled modes
are explicit in the result's `policy` (`trust`, `revocation`) and in the file's
warnings `trust_not_checked` and `revocation_not_checked`, which come before
`unsigned_settings`. `policy.allow_countersignature_content_type` is `false`
for an RDP file whatever the option, as the allowance does not apply to its
signers.

A file verified through a catalog (`--catalog`, CAT-005) is judged by the
catalog's signatures instead: its result has no `rdp` and no warning
`unsigned_settings`, `digests` has `file`, on the signatures CAT-008 names,
and the allowance is the option's.

## Parsing and canonical content

The CLI recognizes `.rdp` case-insensitively, including unsigned and malformed
files. Binary magic takes precedence. Library `verify` recognizes signed RDP
metadata in UTF-8 and UTF-16 bytes; PowerShell signature markers retain precedence
so RDP-looking text inside a signed PowerShell comment does not change formats.
Use `verify_rdp` to require RDP explicitly or to classify unsigned files without
a filename. Ambiguous cross-format input should use an explicit format API.

Supported encodings are strict UTF-8 with or without BOM, and UTF-16LE/BE with BOM.
The file BOM is excluded from the signed settings. Invalid encoding, unpaired
surrogates, NULs, BOM-less UTF-16, UTF-32, and legacy code-page input are rejected.
CRLF and LF files are accepted and canonicalized to CRLF; a final newline is
optional. Empty, padded, malformed, or lone-CR lines are rejected; only a
`signature` line may end in spaces, as below. Property keys
must use canonical lowercase ASCII alphanumeric/space names, but for the three of
[RDP-004](rdp-decisions.md#rdp-004-each-line-is-one-setting-in-canonical-form-and-no-setting-repeats), and lowercase types;
duplicate keys, including case variants and signature metadata, are rejected.
Controls in values and invalid integer/binary values are rejected. Files are
limited to 16 MiB and 4,096 total properties, including metadata.

Exactly one string `signscope` and string `signature` property are required for
signed files. Scope names must match the pinned display-name/key/type mapping in
`parse::RdpScope` (`engine/src/parse/rdp.rs`); unknown names return `unsupported_rdp_scope`, rather than being
omitted from the signature calculation. Every scoped setting must exist once
with the correct type, and scope must include a nonempty `Full Address`. Duplicate
scope names and empty scope are rejected, as is a signed file with one of the 48
settings that must be signed outside its scope (RDP-002). Unknown unscoped property names are
preserved as unsigned settings when their key/type/value syntax is supported.

Canonical content is constructed by concatenating, in `signscope` order, each
original scoped property line followed by CRLF, then the exact
`signscope:s:<comma-separated names>` line followed by CRLF and one NUL character.
This text is encoded as UTF-16LE without BOM. File property order does not replace
scope order. Values are not trimmed or guessed. Any change to signed settings or
scope must pass the cryptographic check; formatting changes can preserve the
canonical content and therefore the signature.

The `signature` value may have spaces between runs of 64 characters, in one of
the two layouts of
[RDP-011](rdp-decisions.md#rdp-011-the-signature-value-may-have-the-spaces-of-one-of-two-layouts).
Without them it is canonical standard base64, which decodes to little-endian DWORDs
`0x00010001`, `1`, and the CMS byte count, followed by exactly that many bytes.
Unknown headers, inconsistent lengths, empty/truncated signatures, trailing
payload, and trailing CMS DER bytes are rejected.

## CMS and trust rules

The RDP entry point requires version-1 detached `id-data` CMS and issuer/serial
SignerInfo identities. It supports signers with authenticated attributes and
legacy direct signatures without them. If signed attributes are present,
contentType, messageDigest, the DER order of each attribute's values (the list
may be in any order, CMS-008), signature parameters, and signed-data digest
membership are checked. Direct signatures verify the canonical settings
bytes themselves. Existing Authenticode and timestamp countersignature entry
points continue requiring authenticated attributes; the new mode is not an
implicit fallback in those paths. Attached Authenticode/CMS content is rejected
as an RDP signature.

Supported RSA PKCS#1 v1.5 and ECDSA algorithms retain the shared engine's limits;
SHA-1 CMS requires `--allow-sha1`. RSA-PSS and SHA-1 certificate/CRL chains remain
unsupported. Up to 64 CMS signers are accepted and all must verify. Nested RDP
signatures are explicitly unsupported: a signer with a nested-signature
attribute among its unsigned attributes is refused, and one among its signed
attributes is not read
([CMS-020](cms.md#cms-020-a-nested-signature-or-timestamp-among-the-signed-attributes-is-not-read)). Optional RFC 3161 and PKCS#9 timestamps
use shared binding/EKU/trust checks; this does not claim that `rdpsign.exe`
produces timestamps or that Windows honors these extensions.

For trusted RDP verification, the signer must explicitly contain at least one of
codeSigning (`1.3.6.1.5.5.7.3.3`), serverAuth (`1.3.6.1.5.5.7.3.1`), or RDP
signing (`1.3.6.1.4.1.311.54.1.1`). The verifier tries applicable
purposes in that order, validates the whole selected path for that purpose, and
keeps it with the path: `CertificatePath::required_eku` gives it in the
library, and the command's result does not print it. It stops after a failure no other purpose can
change: one of the signer alone, or any failure while no embedded certificate
other than the signer that can be on its path carries an extKeyUsage
([the usages of an RDP signer](verification-budgets.md#the-usages-of-an-rdp-signer)); the result is the
one the ranking below gives over every purpose. When no purpose verifies, a revocation under any
purpose is reported, naming once each certificate another purpose reports
without a CRL, with only expired ones, or with only ones a source's CRL could replace
(not yet valid, malformed, an unusable or point-scoped issuingDistributionPoint, an unsupported feature), as for candidate paths; otherwise the first failure is reported, except that a purpose which only lacks a current CRL
(an unknown status, or an expired or replaceable CRL, that names the certificates to ask about; an
empty list names nothing) is reported ahead of another purpose's failure, so that `--fetch-crls` can
ask for the CRL (`crl-027-rdp-eku-retry-ca-missing-crl-is-unknown`). An unrestricted/absent leaf EKU is not accepted
by these rules. With no configured root the result is `untrusted_root` at
`certificate_chain` before the signer's EKU is read, as in every other format,
whether the extKeyUsage is missing, lacks these purposes, repeats or does not
decode, with revocation off (`path-001-rdp-no-eku-empty-store`,
`path-001-rdp-eku-empty-store`, `path-014-bad-rdp-leaf-repeated-eku-empty-store`,
`path-013-bad-rdp-leaf-malformed-eku-empty-store`) or on
(`path-001-rdp-no-eku-empty-store-with-revocation`,
`path-001-rdp-eku-empty-store-with-revocation`,
`path-014-bad-rdp-leaf-repeated-eku-empty-store-with-revocation`,
`path-013-bad-rdp-leaf-malformed-eku-empty-store-with-revocation`).
Digital-signature key usage, configured roots, certificate times,
and current local CRLs retain their existing checks. Embedded certificates remain
untrusted candidates. Root enumeration is the only OS trust integration.

This is rssig's explicit policy, not Windows equivalence. Windows trusted-publisher
thumbprint lists, Group Policy, RDP hostname/TLS validation, execution/connection
policy, AIA fetching, OCSP, and Windows-specific distrust lists are not implemented.
A CMS signingTime attribute alone never substitutes for a verified timestamp or
extends an expired certificate's validity.

## Errors

`invalid_rdp` at stage `rdp` identifies malformed text, framing, missing/duplicate
scoped settings, or a setting that must be signed outside the scope. `unsupported_rdp_scope` at that stage includes `details.scope`.
Unsigned files return `unsigned` at stage `rdp`. Malformed, attached, trailing,
or unsupported nested CMS returns `malformed_cms` at stage `cms`.
In trusted verification with a configured root, a signer that passes its own
checks but lists none of the three purposes, or no extKeyUsage, returns
`invalid_eku` at stage `certificate` with the signer named in
`details.certificate`
([PATH-042](path.md#path-042-an-error-names-a-certificate-by-its-subject-and-sha-256)),
which is never left out. `details.required_eku` is
codeSigning (`1.3.6.1.5.5.7.3.3`), the first purpose RDP tries, though any of
the three would do
([PATH-007](path.md#path-007-an-authenticode-signer-needs-the-code-signing-eku-or-a-chain-free-of-ekus)).
The unit test `a_signer_with_no_accepted_usage_reports_its_certificate` in
`engine/src/rdp.rs` and the cases
`rdp-003-client-auth`, `rdp-003-any-eku-alone` and `rdp-003-no-eku` pin it (RDP-T006).

For direct signatures, changing signed settings or signature bytes returns
`invalid_signature` at stage `cms`: there is no separate signed digest to compare.
With signed attributes, content tampering returns `content_digest_mismatch` and
expected/computed evidence. Certificate, timestamp, algorithm, and revocation
errors retain their existing typed codes and stages.

## Fixtures and provenance

The committed synthetic corpus uses deterministic public test-only keys, fixed
time `1800000000`, explicit roots/CRLs, and reserved `example.invalid` hosts.
Never open any fixture in an RDP client. The builder independently assembles
canonical bytes instead of calling the production RDP parser. Cases cover bare
and attributed CMS, signed/unsigned mutation pairs, framing and text faults,
scope order and identity, supported encodings, SHA-1 opt-in, RSA SHA-256/384/512,
ECDSA SHA-256, both timestamps, trust, EKUs, expiry, and CRLs. Additional unit tests
check bounds, truncated prefixes, signature math, and serialized coverage.

`rdp-independent-nfedera.rdp` was signed by the Apache-2.0
[nfedera/rdpsign reference](https://github.com/nfedera/rdpsign/blob/89cd08646ea5a91988820e319b3c5eef030b0fcf/rdpsign.py),
revision `89cd08646ea5a91988820e319b3c5eef030b0fcf`, with the existing exported public
deterministic RSA-2048 identity named `rssig independent MSI test signer`.
The signer also adds and signs `Alternate Full Address`. This artifact is tested
in integrity-only mode, with one counterpart changing only the first signed host
and another changing only unsigned desktopwidth. Manifest hashes and per-artifact
provenance pin all bytes and outcomes.

`rdp-independent-raweb.rdp` is an unmodified demo file of
[RAWeb](https://github.com/kimmknight/raweb) (MIT, see `NOTICE`), with two spaces
after each run of its `signature`. It names its publisher's demo host and is
tested in integrity-only mode, as its certificate is RAWeb's own.

`rdp-independent-azure-virtual-desktop.rdp` is a file Azure Virtual Desktop
signed, put together from the text and signature in the tests of
[IronRDP](https://github.com/Devolutions/IronRDP) (MIT or Apache-2.0, see
`NOTICE`). It names Microsoft's hosts and is tested in integrity-only mode, with
one counterpart changing only the signed `geo`.

The nfedera tool invokes OpenSSL externally during fixture maintenance only.
No OpenSSL code, tool invocation, or runtime/build dependency is added to rssig.
An independently `rdpsign.exe`-produced redistributable fixture is still missing;
these checks establish only the specified synthetic/reference-tool behavior.

To intentionally recreate fixtures:

```sh
cargo test --locked regenerate_cli_fixtures -- --ignored
cargo test --locked export_msi_test_identity -- --ignored
```

For the independent artifact, obtain the reference tool at the pinned revision,
and create UTF-8 input with these exact lines and CRLF after each:

```text
desktopwidth:i:1024
redirectclipboard:i:0
full address:s:example.invalid
server port:i:3389
```

The existing exporter writes public `key.pem` and `certificate.pem` under
`std::env::temp_dir()/rssig-msi-test-signing`. In a maintenance directory, run:

```sh
python3 rdpsign.py input.rdp output.rdp certificate.pem -k key.pem -e utf-8
```

Review/copy the resulting UTF-16LE artifact, derive the mutation pairs, and update
the manifest. Ordinary Cargo tests consume only committed fixtures; they require
neither the reference tool, Python, OpenSSL, Windows, nor an RDP client.

Other background references:

- [Microsoft rdpsign](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/rdpsign)
- [Microsoft RDS certificate documentation](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remote-desktop-services-certificates)
