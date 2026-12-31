# RDP format decisions

Numbered decisions that answer one question: **how is an RDP file parsed and
hashed for signing?** Which settings the signature covers, what `signscope` may
name, which certificates may sign, the settings text, the framing of the
`signature` value, the CMS profile, and when a file counts as unsigned. The
entry format is defined in [Decision indexes](decisions.md); what each format
key covers is in [Format indexes](decisions.md#format-indexes).

## Boundaries

- A rule that is the same in every format stays in its subject index (`CMS-`,
  `ALG-`, `TSA-`, `TIME-`, `CRL-`, `PATH-`, `POLICY-`); this index links to it.
  The comparison of the signed bytes is CMS-001 (a signer without signed
  attributes) and CMS-005 (one with them), a malformed SignedData CMS-010, a
  SHA-1 digest ALG-001, timestamp controls TSA-007, several signers POLICY-012,
  which failure of several usages is reported CRL-027, and integrity-only and
  revocation-disabled runs POLICY-009 and POLICY-008.
- An RDP file has no digest of its own: RDP-001 defines the bytes, and the CMS
  rules compare them.
- Which files are read as RDP is `CLI-` ([CLI-004](cli.md#cli-004-a-files-format-is-chosen-by-its-magic-then-its-name-then-the-signature-in-its-text)).
- A verified signature says which settings were signed. It does not say that
  the connection is safe or that Windows would open it: [rdp.md](rdp.md) lists
  what is not checked.

## Sources

- [rdp.md](rdp.md)
- Microsoft,
  [rdpsign](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/rdpsign)
  (updated 2026-02-16),
  [Understanding security warnings when opening Remote Desktop (RDP) files](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/understanding-security-warnings)
  (updated 2026-04-14),
  [RDP file security in Group Policy](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/manage-rdp-file-security-settings-with-group-policy)
  (updated 2026-07-14),
  [About Digitally Signing RemoteApp Programs](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/gg674990(v=ws.10))
  (Windows Server 2008 R2, updated 2011-03-02), called "the RemoteApp page"
  below, and
  [Supported DS properties](https://learn.microsoft.com/en-us/azure/virtual-desktop/rdp-properties)
  (updated 2026-11-17), called "the properties page"; all read 2026-12-24. None
  describes `signscope`, the `signature` value, the signed bytes or a timestamp.
- osslsigncode (04c9aa7e), jsign (cf5d2ce) and relic (02c54d58) read no RDP
  file. The reference is [nfedera/rdpsign](https://github.com/nfedera/rdpsign)
  (89cd0864) `rdpsign.py`, called "nfedera" below: an independent signer
  written after what Microsoft's `rdpsign.exe` puts out, as its comments say. It
  verifies nothing, so it shows what one signer writes and not what a verifier
  must refuse. The one verifier read is
  [IronRDP](https://github.com/Devolutions/IronRDP) (b0e9b19e), whose
  `ironrdp-activex/src/rdp_signature.rs` follows `mstscax.dll`.

## Order

Entries are numbered from most to least important, in the tiers used by
[CRL decisions](crl.md#order); within a tier, Decided entries come before
Observed ones. A new entry takes the next free number.

1. **Fail-open:** a broken rule could accept settings the signature does not
   cover, or a signer or signature outside the supported profile.
2. **Availability:** a broken rule would reject a well-formed signed file.
3. **Result diagnostics:** the error code or stage a consumer matches; both
   outcomes reject.

## Index

| ID | Decision | Status | Pins |
|---|---|---|---|
| [RDP-002](#rdp-002-signscope-names-known-settings-once-each-and-a-nonempty-full-address) | signscope names known settings, once each, and a nonempty Full Address | Decided | acceptance |
| [RDP-004](#rdp-004-each-line-is-one-setting-in-canonical-form-and-no-setting-repeats) | Each line is one setting in canonical form, and no setting repeats | Decided | acceptance |
| [RDP-003](#rdp-003-an-rdp-signer-lists-code-signing-server-authentication-or-rdp-signing) | An RDP signer lists code signing, server authentication or RDP signing | Decided | acceptance |
| [RDP-001](#rdp-001-the-signature-covers-the-settings-signscope-names-in-its-order-and-the-signscope-line) | The signature covers the settings signscope names, in its order, and the signscope line | Observed | acceptance |
| [RDP-005](#rdp-005-the-signature-value-is-base64-of-a-fixed-12-byte-header-and-exactly-one-cms-blob) | The signature value is base64 of a fixed 12-byte header and exactly one CMS blob | Observed | acceptance |
| [RDP-006](#rdp-006-the-cms-is-detached-id-data-with-signed-attributes-or-without) | The CMS is detached id-data, with signed attributes or without | Observed | acceptance |
| [RDP-007](#rdp-007-a-nested-signature-in-an-rdp-signature-is-refused) | A nested signature in an RDP signature is refused | Observed | acceptance |
| [RDP-011](#rdp-011-the-signature-value-may-have-the-spaces-of-one-of-two-layouts) | The signature value may have the spaces of one of two layouts | Decided | acceptance |
| [RDP-008](#rdp-008-utf-8-and-utf-16-text-with-either-line-ending-verifies) | UTF-8 and UTF-16 text with either line ending verifies | Observed | acceptance |
| [RDP-009](#rdp-009-a-signed-file-verifies-with-a-sha-256-sha-384-or-sha-512-digest) | A signed file verifies with a SHA-256, SHA-384 or SHA-512 digest | Observed | acceptance |
| [RDP-010](#rdp-010-a-file-with-neither-signature-nor-signscope-is-unsigned) | A file with neither signature nor signscope is unsigned | Observed | diagnostics |

## Tier 1: fail-open

### RDP-002: signscope names known settings, once each, and a nonempty Full Address

`signscope` is a comma-separated list. Each entry is one of the 58 names of
`parse::RdpScope`, written exactly so, and stands for one setting key and type.

- A name outside that list is `unsupported_rdp_scope` at `rdp`, with the name in
  `details.scope`: leaving it out would hide what was signed.
- These are `invalid_rdp` at `rdp`: a `signature` with no `signscope`, an empty
  `signscope`, a repeated name, a named setting that the file lacks or gives
  another type, and a scope without `Full Address` or with an empty one.
- So is a signed file with a setting of 48 of the names that `signscope` does
  not name. `EventLogUploadAddress` and the nine of Azure Virtual Desktop may
  stay unsigned.

- **Status:** Decided
- **Decided by:** owner, PR #507: "Accept if signed" and "Keep s only"; PR #508:
  "Accept both"; PR #513: "Refuse all 48" and "Add 11 names"
- **Pins:** acceptance
- **Sources:**
  - Microsoft publishes no list. Its properties page gives
    `remoteapplicationexpandcmdline` and `remoteapplicationexpandworkingdir`
    type `i`, a departure: rssig requires `s`, as nfedera and RAWeb sign.
  - nfedera `rdpsign.py:29-75`: 45 names. RAWeb (82d30f15)
    `RdpSignableProperties.cs:59-60`: two more.
  - IronRDP `rdp_signature.rs:33-84,297-327`: the 48, refused unsigned. No signed file seen has its last two; their types follow its
    `extended_properties.rs:954,1123`. It also takes any other name, in any
    letter case.
  - IronRDP `ironrdp-testsuite-extra/tests/client/cloud.rs:30-72`: a file Azure
    Virtual Desktop signed, with the nine. Its own client refuses five of them unsigned too
    (`ironrdp-client/src/cloud.rs:1143-1174`): RDP-T015.
  - Written argument: a signature that does not cover the host, or a setting
    that redirects the connection, says nothing about where it goes.
- **Unit tests:** `each_scope_name_stands_for_one_key_and_type` and
  `a_setting_of_ten_scopes_alone_may_stay_unsigned` in
  `engine/src/parse/rdp.rs`; `each_check_of_the_rdp_parser_rejects_alone` and
  `text_parser_errors_and_unsupported_scope_details_are_typed` in
  `engine/tests/parse_text.rs`.

### RDP-004: Each line is one setting in canonical form, and no setting repeats

After decoding (RDP-008), every line is `name:type:value`:

- the name is lowercase ASCII letters, digits and spaces, not padded, and
  occurs once, in any letter case, `signscope` and `signature` included. Three
  other names pass: the two scoped ones with a hyphen, and `SmartRawPrinters` in this
  spelling with type `s`, which a result gives in lowercase;
- the type is `s`, `i` (a 32-bit decimal integer, its sign optional) or `b` (pairs of
  hexadecimal digits); `signscope` and `signature` are `s`;
- the value has no control character.

A blank or padded line (but for RDP-011's spaces), a lone CR, a NUL, text that does not decode, a file over
16 MiB or with more than 4,096 settings is refused too. All are `invalid_rdp` at
`rdp`, signed file or not, and whether or not the setting is in the scope.

- **Status:** Decided
- **Decided by:** owner, PR #507: "Accept if signed" (the hyphen) and "Accept
  this name"
- **Pins:** acceptance
- **Sources:**
  - Microsoft's properties page writes each property as `name:type:value`, for
    example `alternate shell:s:<value>` and `authentication level:i:<value>`. It
    states no rule on case, repeats, encoding or `b`.
    One name has capitals: `SmartRawPrinters:s:<value>`.
  - nfedera `rdpsign.py:91-121` strips each line and would sign every line that
    starts with a scoped key, repeats included.
  - Written argument: a client may take the first or the last of a repeated
    setting, or read a name in any case, so a file that leaves it open could
    connect elsewhere than to the signed host. rssig refuses what it cannot
    read one way.
- **Unit tests:** `each_check_of_the_rdp_parser_rejects_alone` in
  `engine/tests/parse_text.rs`; `truncation_and_parser_budgets_fail_closed` in
  `engine/src/rdp.rs`.

### RDP-003: An RDP signer lists code signing, server authentication or RDP signing

In trusted verification with a configured root, the signer's extKeyUsage must
list at least one of codeSigning (1.3.6.1.5.5.7.3.3), serverAuth
(1.3.6.1.5.5.7.3.1) and RDP signing (1.3.6.1.4.1.311.54.1.1). A signer that
lists none, or has no extKeyUsage, is `invalid_eku` at `certificate`. Remote
Desktop Authentication (1.3.6.1.4.1.311.54.1.2) and anyExtendedKeyUsage do not
count, and beside a usage that does they change nothing. Each usage it
lists is tried in that order, and the whole path must allow the one that
verifies, which the library gives as `CertificatePath::required_eku`.

- **Status:** Decided
- **Decided by:** owner, PR #513: "54.1.1 replaces 54.1.2"
- **Pins:** acceptance
- **Sources:**
  - Microsoft's RemoteApp page: "You can sign .rdp files that are used for
    RemoteApp connections by using a Server Authentication certificate [Secure
    Sockets Layer (SSL) certificate], a Code Signing certificate, or a specially
    defined Remote Desktop Protocol (RDP) Signing certificate." It gives no OID
    and does not say that Windows refuses another certificate.
  - IronRDP `rdp_signature.rs:105` and psign (e53be65e) `src/win/rdp.rs:26-30`,
    both Devolutions', have these three and not 1.3.6.1.4.1.311.54.1.2. No
    Microsoft page read gives the OID: RDP-T011.
  - nfedera checks no usage.
  - anyExtendedKeyUsage: as PATH-007, by RFC 5280 section 4.2.1.12.
  - Written argument: a signer without an extKeyUsage is refused because
    Microsoft's page names kinds of certificate, each made for a purpose.
    PATH-007's exception for a chain free of EKUs is Authenticode's.
- **Unit tests:** `trust_selection_and_serialized_coverage_are_explicit` and
  `a_signer_with_no_accepted_usage_reports_its_certificate` in
  `engine/src/rdp.rs`.
- **Note:** with no configured root the result is `untrusted_root` before any
  usage is read (PATH-001). A failure that no other usage can change ends the
  search (LIMIT-010), and CRL-027 ranks the failures.

### RDP-001: The signature covers the settings signscope names, in its order, and the signscope line

The signed bytes are, for each name in `signscope` and in that order, the
setting's whole line as the file writes it, then the line `signscope:s:` with
its value, each line ending in CRLF, then one NUL; all as UTF-16LE without a
byte order mark, whatever the file's own encoding and line endings. A change to
a signed setting, or to the order of the names, therefore fails the signature:
`invalid_signature` at `cms` for a signer without signed attributes (CMS-001),
`content_digest_mismatch` at `cms` for one with them (CMS-005).

Nothing else is covered. A setting outside `signscope` that RDP-002 lets be
unsigned can change and the file still verifies; the result lists it in `rdp.unsigned_settings`, never in
`rdp.signed_settings`, and `rdp.full_file_signed` is always false.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft documents neither the bytes nor that some settings stay
    unsigned. Its security-warnings page says a signature confirms that "the
    file wasn't tampered with since it was signed", which holds only for the
    settings in `signscope`.
  - nfedera `rdpsign.py:117-130` builds the same bytes: `'\r\n'.join(signlines)`,
    the `signscope` line, `'\x00'`, encoded `UTF-16LE`. IronRDP
    `rdp_signature.rs:316-346` does too, but writes each integer anew, so it
    takes `+1` for a signed `1`. It allows `signscope` 2,047 characters, more
    than RDP-002's names fill.
- **Unit tests:** `canonical_inputs_pin_bom_line_endings_unicode_offsets_and_rdp_scope_order`
  and `rdp_exposes_canonical_bytes_and_explicit_untrusted_setting_coverage` in
  `engine/tests/parse_text.rs`;
  `signed_and_unsigned_mutations_have_distinct_cryptographic_effects` in
  `engine/src/rdp.rs`.
- **Note:** nfedera adds a signed `Alternate Full Address` where a file has
  none, to "prevent hacks via alternate full address" (`:112-115`). rssig refuses an
  unsigned one (RDP-002).

### RDP-005: The signature value is base64 of a fixed 12-byte header and exactly one CMS blob

The `signature` value is canonical padded base64, once RDP-011's spaces are out.
It decodes to three
little-endian 32-bit integers, 0x00010001, 1 and the length of the CMS blob,
which is not zero, and then exactly that many bytes. Anything else, such as
another header or a length that leaves bytes over, is `invalid_rdp` at `rdp`,
before the CMS is read.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft documents no framing.
  - nfedera `rdpsign.py:169-178` writes this header: "The Microsoft rdpsign.exe
    adds a 12 byte header to the signature before it gets base64 encoded", "The
    meaning of the first 8 bytes is still unknown". It writes no spaces.
  - Written argument: no signature covers the header, and rssig does not know
    what another value would mean, so it accepts only the one seen; bytes after
    the blob would be covered by nothing.
- **Unit tests:** `each_check_of_the_rdp_parser_rejects_alone` in
  `engine/tests/parse_text.rs`.
- **Note:** bytes after the SignedData but inside the counted length are
  CMS-010's `malformed_cms`.

### RDP-006: The CMS is detached id-data, with signed attributes or without

The SignedData has the content type id-data and embeds no content: the content
is RDP-001's bytes. One of another type or with embedded content, such as an
Authenticode signature, is `malformed_cms` at `cms`. A signer may have signed
attributes, checked as in every format, or none; it then signs the content
directly.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft documents no CMS profile for RDP.
  - nfedera `rdpsign.py:132-135` signs with `openssl smime -sign -binary` and
    `-noattr`: detached, id-data, no signed attributes. No producer rssig has a
    file of writes signed attributes.
  - RFC 5652 section 5.3 lets signedAttrs be absent only where the content type
    is id-data, which RDP's is (CMS-021 has the other formats).
  - Written argument: embedded content could differ from the file's settings, so
    a signature over it would say nothing about them.
- **Unit tests:** `an_rdp_cms_is_id_data_and_embeds_no_content` and
  `only_an_rdp_signer_may_lack_signed_attributes` in
  `engine/src/tests/rdp_fixtures.rs`.
- **Note:** the SignedData version and the number of signers are CMS-010's.

### RDP-007: A nested signature in an RDP signature is refused

A signer with an SpcNestedSignature (1.3.6.1.4.1.311.2.4.1) among its unsigned
attributes is `malformed_cms` at `cms`, after its own signature verifies. The
nested signature is not verified. One among the signed attributes is not read
(CMS-020).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft documents no nested signature for RDP, and nfedera writes none.
  - Written argument: a nested signature is an Authenticode construct over an
    SpcIndirectDataContent, which an RDP file does not have, so CMS-013 has no
    content to check it against. Accepting the file would report a signature as
    verified beside one that was never checked.
- **Unit tests:** `a_nested_rdp_signature_is_refused_after_its_signer_verifies`
  in `engine/src/tests/rdp_fixtures.rs`.

## Tier 2: availability

### RDP-011: The signature value may have the spaces of one of two layouts

The base64 of `signature` may stand in runs of 64 characters, the last one
shorter or not, with spaces in one of two layouts:

- two spaces after each run, the last included;
- one space between runs, and none at the end.

Any other space is `invalid_rdp` at `rdp`, after RDP-002's checks: a mix of the
two, another length of run, a space before the value. The spaces are taken out
before RDP-005 reads the value, and RDP-001's bytes never hold it, so they
change nothing else.

- **Status:** Decided
- **Decided by:** owner, PR #472 (both layouts, no mixing)
- **Pins:** acceptance
- **Sources:**
  - Microsoft documents no layout, and what its client accepts is not known.
  - Of 26 files with a `signature` in public repositories, read 2026-12-25, 18
    have the first layout; without the spaces all 18 signatures verify, four
    with `--allow-sha1`. Four have the second and name an Azure Bastion gateway;
    rssig still refuses them, two for a CMS in BER and two for no `signscope`.
  - [RAWeb](https://github.com/kimmknight/raweb) (82d30f15)
    `dotnet/RAWeb.Server.Utilities/src/RdpFileSigner.cs:199-213` writes the
    first: "this is what rdpsign.exe does". Its web page drops all white space.
  - Devolutions [psign](https://github.com/Devolutions/psign) (e53be65e)
    `crates/psign-core/src/rdp.rs:186-216` writes no spaces and refuses one
    inside the value.
- **Unit tests:** `each_check_of_the_rdp_parser_rejects_alone` in
  `engine/tests/parse_text.rs`.

### RDP-008: UTF-8 and UTF-16 text with either line ending verifies

A file in UTF-8, with a byte order mark or without, or in UTF-16LE or UTF-16BE
with one, verifies alike. Lines end in CRLF or LF, and the last may end in
neither. Values may hold any text RDP-004 allows, non-ASCII included. RDP-001's
bytes do not depend on any of this, so a signed file that is converted from one
to another still verifies.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's properties page names no encoding.
  - nfedera `rdpsign.py:82` and `:180-188` read UTF-16 unless told otherwise and
    write UTF-16 with a byte order mark and CRLF. It signs UTF-16LE bytes
    whichever encoding it read.
  - Written argument: what is signed is text, not the file's bytes, and each of
    these forms decodes to one text only. UTF-16 without a byte order mark and
    legacy code pages do not, and RDP-004 refuses them.
- **Unit tests:** `each_check_of_the_rdp_parser_rejects_alone` in
  `engine/tests/parse_text.rs`; `truncation_and_parser_budgets_fail_closed` in
  `engine/src/rdp.rs`.

### RDP-009: A signed file verifies with a SHA-256, SHA-384 or SHA-512 digest

A file that meets the entries above verifies with each signature algorithm and
digest that ALG-005 pairs, RSA PKCS#1 v1.5 with SHA-256, SHA-384 or SHA-512
among them, subject to the algorithm, CMS, path, time and revocation rules of
the other indexes. The result's format is `rdp_signed_settings`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft's rdpsign page names SHA-1 and SHA-256 only as the thumbprint that
    selects the certificate, not as the signature's digest.
  - nfedera `rdpsign.py:132-135` leaves the digest to OpenSSL's default, SHA-256
    in the committed file.
  - The algorithms are those of `ALG-`; nothing in RDP's framing names one.
- **Unit tests:** `rdp_independent_nfedera` in `tests/cli/rdp.rs`.
- **Note:** three committed files come from independent producers, nfedera, RAWeb and
  Azure Virtual Desktop; the others are synthetic or changed from one of them. None is known to be signed by `rdpsign.exe`.

## Tier 3: result diagnostics

### RDP-010: A file with neither signature nor signscope is unsigned

A well-formed settings file (RDP-004) with neither property is `unsigned` at
`rdp`. A `signscope` without a `signature` is `invalid_rdp`, not `unsigned`: the
file claims a signature that is not there. A `signature` without a `signscope`
is RDP-002's.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Microsoft's security-warnings page: "When an RDP file is not digitally
    signed, there's no way to verify who created it or whether it was tampered
    with." It does not say what Windows does with half a signature.
  - Written choice: a file that lost its `signature` line reads as damaged, as a
    present but malformed signature does in every format
    ([Format indexes](decisions.md#format-indexes)).
- **Unit tests:** `each_check_of_the_rdp_parser_rejects_alone` in
  `engine/tests/parse_text.rs`.
