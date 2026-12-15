# CMS-T008 fix: Reject an Authenticode SignedData with more than one SignerInfo (owner decision)

Record of **CMS-T008**, finished in PR #280. Asked for by the owner on 2026-12-15 in the Claude
conversation, after the multi-signer research done for POLICY-T007; the owner
put it in 0.4.0 ([build-t027.md](build-t027.md)). CMS-T009 rests on the same
evidence.

## The owner's answer

Asked in the Claude conversation and answered on 2026-12-15, each option the
recommended one:

1. **Formats:** every Authenticode format (PE, MSI/MSP, CAB, PowerShell, WSH,
   NAVX and MSIX/AppX); RDP keeps several signers.
2. **Code and stage:** `malformed_cms` at `cms`, with `details.signer_infos`,
   in every format, replacing PR #269's `invalid_appx` at `appx`.
3. **Nested signatures:** follow the rule; a nested SignedData that breaks it
   is that nested signature's own failure, set aside under `any`.
4. **The 64 cap:** stays the parser's bound, its boundary pinned through RDP;
   `limit-wide-64.exe` and `limit-wide-65.exe` become CMS-017 rejections,
   and new countersigned PE fixtures reach the `reports` budget.

PR #280 carried it out as
[CMS-017](../cms.md#cms-017-an-authenticode-signeddata-holds-one-signerinfo).
The rest of this document is the task as it was asked.

## What rssig did before

[POLICY-002](../policy.md#policy-002-under-any-each-primary-verifies-on-its-own-and-only-a-typed-signature-failure-is-set-aside)
(Decided, acceptance) makes every SignerInfo of an envelope a primary, and
each must verify on its own, through itself or its nested signatures.
A SignedData with two SignerInfos is therefore accepted when both verify,
except an MSIX/AppX signature's primary SignedData, which holds one since
PR #269 (POLICY-T007, `invalid_appx` at `appx`).
[CMS-010](../cms.md#cms-010-signeddata-and-signerinfo-must-be-well-formed-with-supported-versions)
(Decided, acceptance) allows "at least one and at most 64 SignerInfos" in every
format, and names the same MSIX/AppX exception. Several entries build on that
reading:
[POLICY-001](../policy.md#policy-001-the-signature-policy-selects-which-signatures-must-verify)
("For a file with several primaries") and the glossary's **primary signature**.

## The rule to decide

Reject, in every Authenticode format (PE, MSI/MSP, CAB, PowerShell, WSH, NAVX
and MSIX/AppX), a SignedData whose signerInfos holds more than one SignerInfo,
primary or nested.

- **RDP is not Authenticode.** Microsoft documents nothing about its signers, so this rule does not cover it.
- **Ask-first.** The rule rejects more, but it changes the rules of POLICY-002 and CMS-010, Decided entries that pin acceptance, and narrows POLICY-001's. So it is ask-first (AGENTS.md, "Pre-1.0 flow" item 1). Name each entry in the question.
- **RDP keeps several signers.** POLICY-002 ("each signer of an RDP file") and CMS-010 are narrowed, not emptied, of their multi-signer text.
- **Which index.** Choose by [Which index](../decisions.md#which-index): whether the SignedData is acceptable is a `CMS-` question. Audit it against every index first ("Pinned expectations", rule 7).
- **Reasons and code.** Its reason is a Windows-format one (Microsoft's Authenticode specification), not the CMS standard, which allows several signers. Choose the error code as the entry decides.

## Order

- **CMS-T009 follows this task.** Its Microsoft quote ("digestAlgorithms must contain only one digestAlgorithmIdentifier") rests on "Authenticode signatures support only one signer". If the owner answers "no" here, a file may keep several signers with different digests. "Exactly the signer's algorithm" then has no meaning, and CMS-T009 narrows to what CMS-007 already requires (each signer's algorithm is listed). Its other half, that the signed content's digest algorithm matches the signer's, does not rest on this task and is done either way.
- **After POLICY-T007** (PR #269, done). The owner answered it with option D: an MSIX/AppX package or bundle signature's primary SignedData holds one SignerInfo (POLICY-002). This task widens it to a nested SignedData in MSIX/AppX and to the other formats, and places the whole rule, that sentence of POLICY-002 included, in the index "Which index" chooses.
- **What else changes.** When the rule lands, the following describe Authenticode cases that can no longer pass; change them in the same PR:
  - POLICY-002's first paragraph ("What POLICY-001 calls a primary is every SignerInfo of an envelope a format embeds"), and its sentence on the MSIX/AppX primary SignedData (PR #269), which this task widens;
  - POLICY-001's "For a file with several primaries";
  - CMS-010's "at least one and at most 64 SignerInfos", and the MSIX/AppX exception sentences PR #269 added to CMS-010 and CMS-015;
  - POLICY-002's first Sources bullet ("for PE rssig still reads several SignerInfos of one entry … is CMS-T008");
  - in [appx.md](../appx.md), the bundle section's sentences on the package or bundle SignedData and on a nested SignedData ("still each checked on their own (CMS-T008)") and, with the error code this task's entry chooses, the `invalid_appx` rows of its error table and of [problems.md](../problems.md), and the MSIX/AppX parenthesis in [boundaries.md](../boundaries.md);
  - the 64-SignerInfo cap in docs/verification-budgets.md, and its evidence paragraph on the committed 64/65-signer fixtures. Those fixtures, their cases and manifest rows need a new purpose: two signers already fail under the new rule, so the 64-signer case no longer reaches the cap in an Authenticode format. Keep the cap's boundary pinned through RDP, or record why it is no longer needed;
  - the glossary row **primary signature**;
  - case `policy-002-all-checks-each-signerinfo-of-an-msix-nested-signature-on-its-own`, its fixture `policy-appx-nested-two-signers.msix`, and the nested-signature part of the test `an_msix_signed_data_holds_one_signer_info` (`tests/cli/signature_policy.rs`), which pin today's acceptance of a nested MSIX/AppX SignedData with two SignerInfos.

## Evidence

Read on 2026-12-15. Microsoft's documents first (AGENTS.md), then the Windows-format references.

- **How it was read.** Each repository was cloned from GitHub at the commit named and read there, not built or run. The documents were downloaded from the URLs given.
- **What Microsoft documents and what it doesn't.** Microsoft states the one-signer rule only for PE (the Authenticode PE specification), for VBA ([MS-OSHARED]) and for NuGet. It documents nothing on signer count for MSI, CAB, PowerShell, WSH, NAVX or MSIX/AppX. The flat-bundle page asks for the same certificate on each package, not for one signer.
- **Extending the rule.** Applying the rule to the other formats rests on the references: osslsigncode rejects several signers in every format. The entry must say so and why (AGENTS.md).
- **Who disagrees.** jsign checks the first signer and ignores the rest. Microsoft's own MSIX SDK verifies every signer in its OpenSSL build and only signer 0 in its Windows build.

### Microsoft

- **Windows Authenticode Portable Executable Signature Format** (v1.0, March 21, 2008).
  - URL: <https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx>. The PE Format page links it.
  - "Because Authenticode supports only one signer, only one SignerInfo structure is in signerInfos."
  - "For Authenticode signatures, SignerInfos contains one SignerInfo structure."
  - "Because Authenticode signatures support only one signer, digestAlgorithms must contain only one digestAlgorithmIdentifier structure and the structure must match the value set in the SignerInfo structure's digestAlgorithm field. If not, the signature has been tampered with." (CMS-T009)
- **[MS-OSHARED] SignedData Constraints** (VBA project signatures; updated 2025-11-13).
  - URL: <https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-oshared/70846261-7bc1-4c30-94fe-29ebf7f697ff>
  - "The signerInfos field MUST contain a single SignerInfo structure"
- **NuGet NU3009** (Microsoft's NuGet signing; updated 2021-01-25).
  - URL: <https://learn.microsoft.com/en-us/nuget/reference/errors-and-warnings/nu3009>
  - "The package signature file does not contain exactly one primary signature."
  - "NuGet client tried to verify a package signature which contained multiple SignerInfo fields."
- **Flat bundle app packages** (ms.date 2024-11-19).
  - URL: <https://learn.microsoft.com/en-us/windows/msix/package/flat-bundles>
  - "Before a flat bundle can be deployed, each of the app packages (in addition to the app bundle) must be signed with the same certificate."
- **Not documented.** No Microsoft document says what WinVerifyTrust does with a second SignerInfo, or whether `AppxSignature.p7x` may hold more than one.

### Windows-format references

| Implementation (commit) | A SignedData with several SignerInfos |
|---|---|
| osslsigncode 04c9aa7e | rejected: `verify_signature` needs exactly one signer from `PKCS7_get0_signers` (`osslsigncode.c:3242-3246`), in every format |
| jsign cf5d2ce | first SignerInfo only, the rest ignored (`verify/SignatureVerifier.java:95`) |
| relic 02c54d58 | every signature verified (`lib/pkcs7/verify.go:73-89`); chain, timestamp and binding only for the last |

Where the three disagree, others break the tie (AGENTS.md), each named with its commit:

| Implementation (commit) | A SignedData with several SignerInfos |
|---|---|
| NuGet.Client 7a84dac7 (Microsoft) | rejected, NU3009 (`src/NuGet.Core/NuGet.Packaging/Signing/Signatures/PrimarySignature.cs:57-60`) |
| LIEF d04f3068 | rejected, `INVALID_SIGNER` (`src/PE/signature/Signature.cpp:255-269`). It cites the Authenticode documentation: "*SignerInfos contains one SignerInfo structure*" |
| signify 60fa494a | rejected: "SignedData.signerInfos must contain exactly 1 signer" (`signify/authenticode/signed_data.py:80-86`) |
| saferwall/pe 0e24b5cd | rejected (`GetOnlySigner` needs exactly one) |
| MSIX SDK 25a65f5c (Microsoft) | OpenSSL build: every signer verified (`src/msix/PAL/Signature/OpenSSL/SignatureValidator.cpp:465-498`). Windows build: signer index 0 only |
| Wine wintrust 7a89cb87 | every signer verified (`dlls/wintrust/softpub.c:918-933`); no test runs WinVerifyTrust on two SignerInfos |
