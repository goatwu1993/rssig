# Security catalog decisions

Numbered decisions that answer one question: **how is a security catalog
(`.cat`) read, and when does a file verify through one?** The entry format is
defined in [Decision indexes](decisions.md).

There is no entry yet: rssig refuses every catalog
([CLI-005](cli.md#cli-005-input-of-no-supported-format-is-unsupported_format-and-a-security-catalog-is-named)).
An entry names the case or the test that holds it, so the pull request that
builds a rule below writes its entry, and takes the rule out of this page.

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
| Does a catalog verify alone? | "Yes, with a warning" | A catalog given as a file verifies by its signature; the result warns that no file was checked against it. | CAT-T003 |
| How does the command line name one? | "One --catalog" | `verify --catalog <CAT> <FILES>...`: every file must be listed in that one catalog. A file that is not fails, also one with a good signature of its own. | CAT-T004 |
| Does an unsigned file it lists verify, and what of a signature the file has? | "Yes, catalog alone decides" | A listed file verifies by the catalog's signature. A signature in the file is not checked, so a file whose own signature is broken or revoked verifies. The result says that the signature is the catalog's. | CAT-T004 |
| Is the catalog inside an AppX package checked in 0.5.0? | "Later release" | Nothing changes: the result warns `catalog_not_verified`. | CAT-T005 |

The questions said what holds under every answer: a SHA-1 match needs
`--allow-sha1`, and a listed file of a format rssig does not read stays
`unsupported_format`.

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
