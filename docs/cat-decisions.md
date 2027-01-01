# Security catalog decisions

Numbered decisions that answer one question: **how is a security catalog
(`.cat`) read, and when does a file verify through one?** The entry format is
defined in [Decision indexes](decisions.md).

A rule that a later task builds is below, without an entry: an entry names the
case or the test that holds it, so the pull request that builds the rule writes
its entry, and takes the rule out of this page.

## Index

What a catalog's acceptance says comes first, then what is signed, what is read,
and what counts as no signature.

| ID | Decision | Status | Pins |
|---|---|---|---|
| [CAT-001](#cat-001-a-security-catalog-given-as-a-file-verifies-by-its-own-signature-and-warns) | A security catalog given as a file verifies by its own signature, and warns | Decided | acceptance |
| [CAT-002](#cat-002-a-catalogs-signature-covers-its-trust-list-without-the-lists-header) | A catalog's signature covers its trust list, without the list's header | Decided | acceptance |
| [CAT-003](#cat-003-a-catalogs-trust-list-has-the-fields-of-a-catalog-and-no-others) | A catalog's trust list has the fields of a catalog and no others | Observed | acceptance |
| [CAT-004](#cat-004-a-catalog-with-no-signer-is-unsigned) | A catalog with no signer is `unsigned` | Observed | diagnostics |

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
| How does the command line name one? | "One --catalog" | `verify --catalog <CAT> <FILES>...`: every file must be listed in that one catalog. A file that is not fails, also one with a good signature of its own. | CAT-T004 |
| Does an unsigned file it lists verify, and what of a signature the file has? | "Yes, catalog alone decides" | A listed file verifies by the catalog's signature. A signature in the file is not checked, so a file whose own signature is broken or revoked verifies. The result says that the signature is the catalog's. | CAT-T004 |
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

What follows for CAT-T004:

- A PE and a CAB are compared by their Authenticode hash, an MSI and a script by
  the hash of the whole file, as osslsigncode does. An MSI or a script is so
  compared by another hash than its own signature holds.
- The Authenticode hash of a PE with no certificate table covers the file with
  zeros added up to a multiple of 8 bytes, which PE-001 does not say:
  `unsigned.exe` has 96,150 bytes, and its member matches only so. osslsigncode
  adds them too.
- The Authenticode hash of a CAB with no signature reserve covers every byte but
  4 to 7 (`reserved1`), which CAB-001 does not say: `unsigned.ex_` matches only
  so, and osslsigncode hashes it so.
- The file must still be well formed by its format's rules. The Authenticode hash
  leaves out the PE certificate table and the CAB signature area, so PE-003,
  PE-004, PE-008, CAB-002, CAB-003 and CAB-005 alone keep bytes that nothing
  covers out of them, and a payload that is no DER object is refused as CMS-015
  says. What is not checked is the SignedData in the file: its
  content, signer, path, timestamp and revocation.
- An RDP, NAVX or MSIX/AppX file, and a catalog given as a file, is compared by
  the hash of the whole file also.
  This is rssig's own choice: no source shows the hash of such a
  member, and osslsigncode
  refuses an AppX with `-catalog`. An equal hash means the very bytes the signer
  listed, so it accepts no other file; a member with another hash is no match.
- The list that decides is that of a signature that verifies, and one such list
  is enough once the catalog itself verifies under `--signatures`. Each nested
  signature has its own, and osslsigncode pairs each with its own list.
- A PE member with page hashes needs each page to match, as PE-002 says.
- A version 2 catalog also has a SHA-1 entry for each file, with a tag and no
  digest. It is no match: the SHA-256 entry beside it is.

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
