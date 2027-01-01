# Security catalog decisions

Numbered decisions that answer one question: **how is a security catalog
(`.cat`) read, and when does a file verify through one?** The entry format is
defined in [Decision indexes](decisions.md).

## Index

First a catalog alone: what its acceptance says, what is signed, what is read, and
what counts as no signature. Then a file verified through one (`--catalog`).

| ID | Decision | Status | Pins |
|---|---|---|---|
| [CAT-001](#cat-001-a-security-catalog-given-as-a-file-verifies-by-its-own-signature-and-warns) | A security catalog given as a file verifies by its own signature, and warns | Decided | acceptance |
| [CAT-002](#cat-002-a-catalogs-signature-covers-its-trust-list-without-the-lists-header) | A catalog's signature covers its trust list, without the list's header | Decided | acceptance |
| [CAT-003](#cat-003-a-catalogs-trust-list-has-the-fields-of-a-catalog-and-no-others) | A catalog's trust list has the fields of a catalog and no others | Observed | acceptance |
| [CAT-004](#cat-004-a-catalog-with-no-signer-is-unsigned) | A catalog with no signer is `unsigned` | Observed | diagnostics |
| [CAT-005](#cat-005-with---catalog-the-catalog-alone-decides-about-each-file) | With `--catalog`, the catalog alone decides about each file | Decided | acceptance |
| [CAT-006](#cat-006-a-catalog-lists-a-pe-and-a-cab-by-their-authenticode-digest-and-any-other-file-by-all-its-bytes) | A catalog lists a PE and a CAB by their Authenticode digest, and any other file by all its bytes | Observed | acceptance |
| [CAT-007](#cat-007-a-listed-file-is-well-formed-and-holds-at-most-one-signature-beside-what-its-digest-covers) | A listed file is well formed, and holds at most one signature beside what its digest covers | Observed | acceptance |
| [CAT-008](#cat-008-only-the-list-of-a-verified-signature-lists-a-file) | Only the list of a verified signature lists a file | Observed | acceptance |
| [CAT-009](#cat-009-a-member-lists-a-file-by-its-digest-alone-and-by-sha-1-only-with---allow-sha1) | A member lists a file by its digest alone, and by SHA-1 only with `--allow-sha1` | Observed | acceptance |
| [CAT-010](#cat-010-a-pe-member-with-page-hashes-lists-an-image-only-when-they-match) | A PE member with page hashes lists an image only when they match | Observed | acceptance |

## Boundaries

- A rule that is the same in every format stays in its subject index (`CMS-`,
  `ALG-`, `TSA-`, `TIME-`, `CRL-`, `PATH-`, `POLICY-`): a catalog is one
  SignedData, and its signer, path, timestamp and revocation are checked as any
  Authenticode signature's.
- The image hash of a PE is PE-001 and PE-002, that of a CAB is `CAB-`.
- That a package's own signature covers the catalog inside it is
  [APPX-001](appx-decisions.md#appx-001-the-signed-digests-must-match-the-file-as-it-is-without-its-signature).

## The owner's answers

Asked and answered in PR #579 on 2027-01-01.

| Question | Answer | Rule | Built by |
|---|---|---|---|
| Does a catalog verify alone? | "Yes, with a warning" | A catalog given as a file verifies by its signature; the result warns that no file was checked against it. | built: [CAT-001](#cat-001-a-security-catalog-given-as-a-file-verifies-by-its-own-signature-and-warns) |
| How does the command line name one? | "One --catalog" | `verify --catalog <CAT> <FILES>...`: every file must be listed in that one catalog. A file that is not fails, also one with a good signature of its own. | built: [CAT-005](#cat-005-with---catalog-the-catalog-alone-decides-about-each-file) |
| Does an unsigned file it lists verify, and what of a signature the file has? | "Yes, catalog alone decides" | A listed file verifies by the catalog's signature. A signature in the file is not checked, so a file whose own signature is broken or revoked verifies. The result says that the signature is the catalog's. | built: [CAT-005](#cat-005-with---catalog-the-catalog-alone-decides-about-each-file) |
| Is the catalog inside an AppX package checked in 0.5.0? | "Later release" | Nothing changes: the result warns `catalog_not_verified`. | CAT-T005 |

The questions said what holds under every answer: a SHA-1 match needs
`--allow-sha1`, and a listed file of a format rssig does not read stays
`unsupported_format`.

## Entries

### CAT-001: A security catalog given as a file verifies by its own signature, and warns

A file that is a security catalog ([CLI-005](cli.md#cli-005-input-of-no-supported-format-is-unsupported_format))
verifies when its signature does, under every rule of an Authenticode signature: one
SignerInfo (CMS-017), one digest algorithm, the signer's (CMS-018), the path, the
timestamp, revocation and `--signatures`. Those entries list the formats that embed a
signature, and a catalog is held to them too. Its format is `catalog_authenticode`. It has
no digest of a file, so none is compared and its signatures have no `digests`; the
file's warnings have `no_file_checked`. That a member is a SHA-1 digest needs no
`--allow-sha1`, as the member decides nothing; a SHA-1 signature does (ALG-001).

- **Status:** Decided
- **Decided by:** owner, PR #579 ("Yes, with a warning")
- **Pins:** acceptance
- **Sources:**
  - Microsoft, [Catalog Files and Digital Signatures](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/catalog-files)
    (updated 2025-03-25), says what a catalog is, and nothing of one verified by itself.
  - osslsigncode (`cat.c:119-125`), relic (`signers/cat/signer.go`) and jsign
    (`verify/SignatureVerifier.java`) verify one so, and compare no file.
  - osslsigncode also warns: it prints that another option verifies a listed file
    (`cat.c:109-110`).
- **Unit tests:** `a_catalog_alone_warns_that_no_file_was_checked`,
  `sha1_members_need_no_allowance_of_their_own`,
  `a_catalog_is_held_to_one_signer_and_one_digest_algorithm`,
  `a_failing_nested_signature_of_a_catalog_follows_the_policy` and
  `a_timestamp_of_a_catalog_is_checked` in `engine/src/tests/catalog.rs`.

### CAT-002: A catalog's signature covers its trust list, without the list's header

The signed octets are the contents of the trust list's SEQUENCE, its tag and length
left out, as of an Authenticode content. A list changed after signing is
`content_digest_mismatch` at `cms`. Each signature, a nested one too, is over the
trust list in its own SignedData, which is read by the same rules (CAT-003); a nested
signature over another content is `malformed_cms` at `cms`.

- **Status:** Decided
- **Decided by:** references agree (osslsigncode, relic)
- **Pins:** acceptance
- **Sources:**
  - No Microsoft page read says which octets are signed.
  - osslsigncode (`cat.c:292-330`, `cat_sign_content`) leaves the header out;
    relic signs with the content builder it has for every Authenticode content
    (`signers/cat/signer.go:59-63`).
  - Microsoft's own `hyperv.cat` (relic `functest/packages/hyperv.cat`) verifies so.
- **Unit tests:** `the_list_of_a_nested_signature_is_read` in `engine/src/tests/catalog.rs`.

### CAT-003: A catalog's trust list has the fields of a catalog and no others

The list is, in order: one usage, szOID_CATALOG_LIST; a list identifier; thisUpdate, a
time that is read and not judged; a member type of version 1 or 2; at least one member;
and, if present, extensions, none critical. A version, a sequence number and a nextUpdate
are refused: no catalog found has one, and an expiry that is not judged must not pass
unseen. A member is a tag and a set of attributes; at most one is an
SpcIndirectDataContent, of SHA-1, SHA-256, SHA-384 or SHA-512 with a digest of that
length. Any other attribute has a value, and is framed only. A list held in an OCTET STRING is refused.
Each fault is `malformed_cms` at `cms`.

No count of members is refused: the list is read in one pass that keeps none.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - No Microsoft page read gives the profile of a catalog's list.
  - osslsigncode (`osslsigncode.h:497-508`) and relic (`lib/authenticode/structs.go:156-173`)
    declare these fields, without a version, sequence number or nextUpdate.
  - **Departure:** both ignore the extensions and a member's digest when they verify a
    catalog alone.
- **Unit tests:** `a_list_outside_the_profile_is_refused`,
  `a_member_digest_outside_the_profile_is_refused`, `another_tag_anywhere_in_the_list_is_refused`,
  `a_list_of_another_usage_is_refused_as_a_catalog`, `a_list_in_an_octet_string_is_refused`
  and `a_list_of_many_members_verifies` in `engine/src/tests/catalog.rs`.

### CAT-004: A catalog with no signer is `unsigned`

A catalog whose SignedData ends in an empty signerInfos is `unsigned` at `cms`: makecat
writes a catalog so, before it is signed. In any other format, and in a nested signature,
a SignedData with no SignerInfo is malformed (CMS-010).

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - osslsigncode `tests/files/unsigned.cat`, by makecat, and jsign
    `jsign-core/src/test/resources/cat/wineyes.cat` are so; osslsigncode says
    "No signature found" (`cat.c:496-500`).
- **Unit tests:** `only_an_empty_signer_infos_is_no_signer` in `engine/src/tests/catalog.rs`.

### CAT-005: With `--catalog`, the catalog alone decides about each file

`verify --catalog <CAT> <FILES>...`, or `Verifier::with_catalog`, verifies each file through that one catalog.
A file verifies when the catalog does, as CAT-001 to CAT-004 and `--signatures` have it, with its path,
timestamp and revocation, and lists the file (CAT-008). A file it does not list is `file_not_in_catalog` at
`catalog`, also one with a good signature of its own. The file's own signature is not checked: a listed file
verifies with a broken or revoked one, or none; only the block that holds it is read, as CAT-007 says. The result names the catalog by its SHA-256 in `catalog`, and
its `signatures` are the catalog's; it has none of the file's own reports (`rdp`, `appx`), nor the warning
`no_file_checked`.

A catalog file that cannot be read, or is over `--max-input-bytes`, ends the command (exit 2), as a root does. One
that does not verify is each file's failure, with the code and stage it has when it is verified alone, and what is
no catalog fails at `cms`.

- **Status:** Decided
- **Decided by:** owner, PR #579 ("One --catalog"; "Yes, catalog alone decides")
- **Pins:** acceptance
- **Sources:**
  - Microsoft, [Catalog Files and Digital Signatures](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/catalog-files):
    a signed catalog "can be used as a digital signature for an arbitrary collection of files".
  - `osslsigncode verify -catalog` (`osslsigncode.c`, `verify_signed_file`) does not read the file's own signature either.
- **Unit tests:** `what_is_no_catalog_lists_nothing_under_any`, `a_refusal_names_the_catalog_and_its_signatures`,
  `a_listed_file_has_neither_the_warning_nor_the_policy_of_its_format` and
  `the_last_verification_keeps_the_catalog` in `engine/src/tests/listed.rs`;
  `a_catalog_is_one_file_within_the_input_limit` in `tests/cli/host_limits.rs`.

### CAT-006: A catalog lists a PE and a CAB by their Authenticode digest, and any other file by all its bytes

A member's digest is compared with:

- a PE: the Authenticode digest (PE-001). With no certificate table it covers the file to its end, and zeros up to a
  multiple of 8 bytes; so the same image with those zeros written is listed too.
- a CAB: the Authenticode digest (CAB-001). With no signature reserve it covers every byte but 4 to 7 (`reserved1`).
- an MSI/MSP, a script, an RDP, NAVX or MSIX/AppX file, and a catalog: the digest of the whole file, which is
  `digests.file` in the result. The digest in such a file's own signature is another one.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - No Microsoft page read says which digest stands for which kind of file.
  - osslsigncode: `digest_calc` of `pe.c`, `cab.c`, `msi.c` and `script.c`. `osslsigncode verify -catalog` refuses an AppX.
  - A catalog Microsoft signed lists the scripts of a PowerShell module so
    ([release.md](release.md#a-file-through-a-catalog-of-microsoft)).
  - Written argument, for the formats no source shows: an equal digest of the whole file means the very bytes the
    signer listed, so it accepts no other file.
- **Unit tests:** `an_image_is_listed_with_and_without_the_zeros_that_align_it` and
  `no_byte_of_a_listed_file_can_change` in `engine/src/tests/listed.rs`.

### CAT-007: A listed file is well formed, and holds at most one signature beside what its digest covers

A file is held to every rule of its format that is no signature's before the catalog is read, an MSI's streams, a
package's manifest and block map, a bundle's packages and a catalog's list too. A fault is the file's own error, but
that of a listed catalog's list or SignedData is at `input`; that the file has no signature is none, and hides no other. The block
that holds a signature is read so too, as its markers, its base64 and an RDP file's scope, but not the CMS in it.
Input of no supported format stays `unsupported_format`, listed or not.

Beside the PE checksum, which may change (PE-001), the Authenticode digest leaves out the PE certificate table and the
CAB signature area. Each may hold one signature and nothing else (PE-003, PE-004, PE-008, CAB-002, CAB-003, CAB-005):
one DER object, whose content is not checked, then zero padding. A payload that is not so is `invalid_certificate_table` at `certificate_table`, or `invalid_cab` at `cab`,
also where the file's own verification names it at `cms`: an error at `cms` is always the catalog's. Without a signature,
the PE's security directory entry and the CAB's `reserved1` are zero.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written argument: bytes outside that object that nothing covers could be changed in a file that
    verifies, as in CVE-2013-3900 (PE-004).
  - **Departure:** osslsigncode reads a CAB's header so, but neither the payload nor a PE's half-zero entry, and no
    package.
- **Unit tests:** `no_byte_of_a_listed_file_can_change`, `a_field_of_no_signature_is_zero_in_a_listed_file`,
  `a_malformed_package_is_refused_though_it_is_listed`, `a_listed_wsf_is_well_formed`, `a_listed_script_has_a_well_formed_signature_block`, `a_listed_catalog_has_a_well_formed_list` and
  `the_format_a_caller_gives_is_the_files` in `engine/src/tests/listed.rs`.

### CAT-008: Only the list of a verified signature lists a file

Each signature of a catalog, a nested one too, has a trust list of its own (CAT-002). A file is listed when the
list of at least one signature that verified has it. Under `all` every signature must verify, and any one list is
enough. Under `any` the list of a signature that failed counts for nothing, so a file that only such a list
holds is `file_not_in_catalog`; that result's `signatures` say which failed. With a CRL source, a certificate that
such a signature lacks a CRL for is asked about. `digests` stands on the signatures whose lists have the file, and
on no other.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - osslsigncode pairs each signature with its own list (`osslsigncode.c`, `verify_content`).
  - Written argument: what a signature that failed says is nobody's word.
- **Unit tests:** `a_nested_signature_lists_a_file_where_the_primary_fails` and
  `a_source_is_asked_about_the_signature_that_may_list_the_file` in `engine/src/tests/listed.rs`.

### CAT-009: A member lists a file by its digest alone, and by SHA-1 only with `--allow-sha1`

What lists a file is the digest in a member's SpcIndirectDataContent, of any algorithm of CAT-003. The tag, the
file name, the member information and the type of the data match nothing (the type says whether page hashes are
read, CAT-010). A file that only a SHA-1 member lists is
`weak_algorithm` at `catalog` without `--allow-sha1`; where a member of another algorithm lists it too, the SHA-1
one takes nothing away. makecat writes a SHA-1 tag with no digest for each file of a version 2 catalog: it is no
match.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft, [MakeCat](https://learn.microsoft.com/en-us/windows/win32/seccrypto/makecat): version 1 is SHA-1.
    The signer chooses the tag there, so it is no digest of the file.
  - osslsigncode (`verify_content`) decides by the indirect data alone.
  - **Departure:** osslsigncode accepts a SHA-1 match. Here it is the one thing that binds the file, as a signed
    SHA-1 content digest is (ALG-001).
- **Unit tests:** `the_tag_of_a_member_decides_nothing` and `a_member_of_each_algorithm_lists_a_file` in
  `engine/src/tests/listed.rs`.

### CAT-010: A PE member with page hashes lists an image only when they match

A member of a PE may hold page hashes beside the digest, as a PE's own signature does. They are read and compared
as PE-002 says: another value is `page_hash_mismatch` at `page_hashes`, SHA-1 ones need `--allow-sha1`, and ones
that cannot be read are `malformed_cms`. Such a member does not list the image; another that has its digest still
can. The result has the ones that matched in `digests.page_hashes`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - MakeCat has a `PageHashes` option, and a catalog it made, osslsigncode `tests/files/unsigned.cat`, holds them in the
    member of `unsigned.exe` as a PE's own signature does.
  - osslsigncode refuses a member whose page hashes do not match (`osslsigncode.c`, `verify_content_member_digest`).
- **Unit tests:** `the_page_hashes_of_a_member_are_checked` and `a_repeated_member_is_quoted_once` in `engine/src/tests/listed.rs`.

## What a member holds

A member is an entry of the trust list: a tag, and a set of attributes. No
Microsoft page read says which hash stands for which kind of file. It was
measured on 2027-01-01 on the files the references carry:

| Catalog | Version | Members |
|---|---|---|
| osslsigncode `tests/files/unsigned.cat`, by makecat | 2 | the `.exe` and the CAB: the Authenticode hash. The `.msi`, `.ps1`, `.psc1`, `.js` and `.mof`: the hash of the whole file |
| the catalog in relic `functest/packages/App1_1.0.3.0_x64.appx` | 2 | its three PE files: the Authenticode hash |
| jsign `jsign-core/src/test/resources/cat/wineyes.cat` | 2 | `wineyes.exe`: the Authenticode hash |
| relic `functest/packages/hyperv.cat`, signed by Microsoft | 1 | SHA-1 alone; the files it lists are not there to compare |

| Part of a member | Object identifier | Use |
|---|---|---|
| SpcIndirectDataContent | 1.3.6.1.4.1.311.2.1.4 | the digest and its algorithm: what decides membership |
| CAT_NAMEVALUE, such as `File` | 1.3.6.1.4.1.311.12.2.1 | a name the signer chose: reported at most, never compared |
| member info, version 1 and 2 | 1.3.6.1.4.1.311.12.2.2 and .3 | decides nothing |
| the tag | none | the digest in version 2, its hexadecimal text in UTF-16LE in the version 1 file read. makecat lets the signer choose it, so it decides nothing |

## Sources

- Microsoft, read 2027-01-01:
  [Catalog Files and Digital Signatures](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/catalog-files)
  (updated 2025-03-25): a signed catalog "can be used as a digital signature for
  an arbitrary collection of files";
  [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)
  (updated 2026-11-20): `/c` "Specifies the catalog file by name", and nothing of
  a catalog verified by itself;
  [MakeCat](https://learn.microsoft.com/en-us/windows/win32/seccrypto/makecat)
  (updated 2025-03-12): version 1 is SHA-1, version 2 SHA-256, and "If no default
  installed SIP is found, the Flat SIP will be used".
- osslsigncode 2.16 (04c9aa7e): `osslsigncode.c`, `verify_content` (membership by
  the indirect data alone) and `verify_signed_file` (with `-catalog` the file's
  own signature is not read); `digest_calc` of `pe.c`, `cab.c`, `msi.c` and
  `script.c`; `cat.c` for a catalog alone.
- relic 02c54d58: `signers/cat/signer.go` verifies a catalog alone;
  `lib/signappx/verify.go`, `verifyCatalog`, refuses a package, not a bundle,
  whose catalog is missing, and either whose catalog is badly signed or of
  another signer; `lib/authenticode/catalog.go`
  writes both versions.
- jsign 7.6 (cf5d2ce): `verify/SignatureVerifier.java` verifies a catalog alone,
  with no digest of a file.
