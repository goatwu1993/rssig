# Verification-mode decisions

Numbered decisions that answer one question: **which checks does this
verification mode run, and how does a result report the critical-TSA-EKU
policy and the countersignature contentType allowance?** (POLICY-005 and POLICY-006; what they check and allow is TSA-003's and CMS-006's.) The entry format and the rule for placing a decision
are in [Decision indexes](decisions.md#which-index). The index is numbered in
part: the signature policy and how a result reports the critical-TSA-EKU
policy (POLICY-005) and the countersignature contentType allowance
(POLICY-006) have entries, and the verification modes are still
candidate rules (POLICY-T002 in `TODO.md`).

## Scope

Trusted, integrity-only and revocation-disabled modes, and their reflection in
JSON; which of a file's signatures must verify (the signature policy); how a
result reports the critical-TSA-EKU policy, whose check is TSA-003's;
repeatable verification.

## Boundaries

- What each check decides is its own index. How one signature, primary or
  nested, is checked is [CMS-013](cms.md#cms-013-a-nested-signature-is-verified-like-the-primary-one)
  and the indexes it names; this index says which signatures must pass.
- Timestamps are not alternative signatures: how many a signer may carry is
  [TSA-004](tsa.md#tsa-004-a-signer-has-at-most-one-timestamp).
- Whether a SignerInfo may repeat the nested-signature attribute is
  [CMS-009](cms.md#cms-009-single-instance-attributes-occur-at-most-once-in-a-signerinfo),
  under either policy.
- Budgets and the nesting depth are `LIMIT-`.
- What a TSA certificate's EKU must hold, with or without the
  critical-TSA-EKU policy, is
  [TSA-003](tsa.md#tsa-003-the-tsa-certificate-needs-an-exclusive-timestamping-eku-critical-only-on-request);
  this index says how a result reports that policy (POLICY-005).
- Whether a legacy countersignature may carry contentType id-data is
  [CMS-006](cms.md#cms-006-the-signed-contenttype-must-match-the-encapsulated-content);
  this index says how a result reports the allowance (POLICY-006).

## Defaults and legacy options

The owner's rule of thumb for defaults (2026-12-09, in the Claude conversation): **a file signed
today by Windows tooling and Microsoft's current PKI verifies with no option;
a legacy signature needs every option its legacy features require, each named
on the command line, until presets bundle them** (POLICY-T011).

- "Signed today" means what current signing produces: SHA-256 or stronger
  digests, RFC 3161 timestamps, and the certificate chains, policy extensions
  and CRLs Microsoft's current CAs issue, including Microsoft Time-Stamp PCA
  2010, which still timestamps new signatures. What that tooling emits is
  accepted by default when rssig parses and checks it fully (TSA-003's
  non-critical TSA EKU, PATH-027's critical certificatePolicies, CRL-002's
  CRL without nextUpdate).
- A feature only legacy signatures carry is rejected by default and allowed
  by its own option: `--allow-sha1` (SHA-1 digests) and
  `--allow-countersignature-content-type` (a legacy Authenticode
  countersignature's contentType id-data, CMS-006; the result reports it,
  POLICY-006). A new legacy allowance is an option of its own, not a change to
  a default.
- A strictness beyond what Windows enforces is also an option
  (`--require-critical-tsa-eku`, POLICY-005).

## Sources

- [library.md](library.md)
- [POLICY-T001](tasks/policy-t001.md): the owner's decision (PR #72), with
  Microsoft's documentation and the references.

## Order

Entries are numbered from most to least important, in tiers like those of
[CRL decisions](crl.md#order): fail-open, availability, result diagnostics,
the last also covering members of accepted results.
Within a tier, Decided entries come before Observed ones. A new entry takes
the next free number.

1. **Fail-open:** a broken rule could accept a file that the selected policy
   rejects.
2. **Availability:** a broken rule would reject a file the selected policy
   accepts. No entry is in this tier at present.
3. **Result diagnostics:** the error code, stage, outcomes or reported
   policy a consumer matches; the verdict does not depend on them (both
   outcomes reject, or, for a field of an accepted result such as POLICY-005's,
   both accept; likewise POLICY-006's).

## Index

| ID | Decision | Status | Pins |
|---|---|---|---|
| [POLICY-001](#policy-001-the-signature-policy-selects-which-signatures-must-verify) | The signature policy selects which signatures must verify | Decided | acceptance |
| [POLICY-002](#policy-002-under-any-each-primary-verifies-on-its-own-and-only-a-typed-signature-failure-is-set-aside) | Under `any`, each primary verifies on its own, and only a typed signature failure is set aside | Decided | acceptance |
| [POLICY-003](#policy-003-a-result-names-the-signature-policy-and-every-signatures-outcome) | A result names the signature policy and every signature's outcome | Decided | diagnostics |
| [POLICY-004](#policy-004-a-signatures-failure-carries-the-outcomes-checked-so-far-and-a-fatal-error-carries-none) | A signature's failure carries the outcomes checked so far, and a fatal error carries none | Observed | diagnostics |
| [POLICY-005](#policy-005-a-result-reports-whether-the-tsa-eku-had-to-be-critical) | A result reports whether the TSA EKU had to be critical | Observed | diagnostics |
| [POLICY-006](#policy-006-a-result-reports-whether-a-countersignature-could-carry-contenttype-id-data) | A result reports whether a countersignature could carry contentType id-data | Observed | diagnostics |

## Tier 1: fail-open

### POLICY-001: The signature policy selects which signatures must verify

A file's signatures are its primary signatures and the nested signatures
(SpcNestedSignature) in a signature's unsigned attributes, each a SignerInfo,
taken in file order: a primary, then its nested signatures depth first in
attribute order. Each is checked on its own, with the same rules (CMS-013).
The caller selects which must pass, `--signatures all|any` on the CLI and
`VerifyOptions::signatures` (`SignaturePolicy`) in the library:

- `all`, the default: every signature must verify.
- `any`: the file verifies when at least one signature, primary or nested,
  verifies completely. A signature that fails for a reason of its own (a
  malformed nested SignedData, a weak or unsupported algorithm, a digest
  mismatch, an invalid signature or timestamp, an untrusted or revoked path)
  counts as failed, and the others are still checked. For a file with
  several primaries, POLICY-002 applies this to each primary on its own,
  which rejects more.

Under both policies these fail the file and stop verification: a primary
envelope that cannot be framed or parsed (`malformed_cms` at `cms`, where the
nested signatures live), a container or format error, and an exhausted
verification budget (`resource_limit_exceeded`, and the nesting limit). Each member of an
MSIX/AppX bundle applies the policy to its own signatures, and every member
must verify. Timestamps are not alternatives (TSA-004).

- **Status:** Decided
- **Decided by:** owner, PR #72 (POLICY-T001)
- **Pins:** acceptance
- **Sources:**
  - No RFC defines nested Authenticode signatures, and OpenSSL and Bouncy
    Castle verify only the primary SignerInfo
    ([POLICY-T001](tasks/policy-t001.md)).
  - Microsoft,
    [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)
    (page dated 2026-10-28, read 2026-12-01; source
    `desktop-src/SecCrypto/signtool.md` in MicrosoftDocs `win32` at
    bc82a65f), "Verify command options": `/all` "Verifies all signatures in a
    file with multiple signatures"; `/ms` "Uses multiple verification
    semantics. This behavior is the default of a WinVerifyTrust call."
    [WINTRUST_SIGNATURE_SETTINGS structure (wintrust.h)](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_signature_settings)
    (page dated 2018-12-05, read 2026-12-01; source in `sdk-api` at
    656e9656): `dwVerifiedSigIndex` is "The index used for verification. This
    member is set on return from Wintrust." `all` corresponds to `/all`;
    `any` is the closest to the documented default.
    That the default accepts the first passing signature is an inference, not
    a quoted statement; no Windows policy equivalence is claimed.
  - osslsigncode 2.16 `osslsigncode.c:3319-3346` succeeds when any one
    signature is valid ("success if at least one valid signature is found")
    and collects every nested signature at `:3387-3411`; jsign 7.6
    `SignatureUtils.java:91-112` lists them.
  - Written argument for `any`: every signature still passes every check on
    its own, so a file passes only through a signature by a trusted
    code-signing certificate; adding a failing signature cannot make a file
    pass. The default stays `all`, stricter than Windows' default, because
    rssig fails closed unless the caller opts out.
- **Unit tests:** the named tests in `tests/cli/signature_policy.rs`;
  `constructors_require_every_signature_and_any_is_explicit` in
  `engine/tests/verification_policy.rs`.

### POLICY-002: Under `any`, each primary verifies on its own, and only a typed signature failure is set aside

What POLICY-001 calls a primary is every SignerInfo of an envelope a format
embeds: each SignerInfo of each PE certificate-table entry, the one
SignerInfo of an MSIX/AppX signature, and each signer of an RDP file, which
has no nested signatures. An MSIX/AppX signature's primary SignedData holds
one SignerInfo: one with two to 64 (more is CMS-010's `malformed_cms`) fails
the file under both policies as `invalid_appx` at `appx`, with
`details.signer_infos`, before any of its SignerInfos is checked
(POLICY-T007). A nested SignedData's SignerInfos are each a nested
signature, in every format, until CMS-T008. Each primary must verify
through itself or its nested signatures; a later primary is not an
alternative to a failing earlier one. Only a failure with a code that is a
signature's own is set aside: one exhaustive match over `ErrorCode` in
`engine/src/verify/authenticode.rs` (`own_failure`) places every code, and an
error with no typed layer, or a code not placed as a signature's own, fails
the file.

A bundle member is bound to the bundle through a signing certificate that
verified on both sides. Under `all`, the signing certificate of the
member's primary must be that of the bundle's primary, each side's one
primary (POLICY-T007); a nested signature takes no part in it, though it
must verify (POLICY-001). Under `any`,
at least one verified signature of the member, primary or nested, must have
the signing certificate of a verified signature of the bundle, primary or
nested. Certificates are compared by the SHA-256 of the signing certificate's DER
encoding as rssig re-encodes it, which is `certificate_sha256` unless the
certificate does not re-encode to itself (PATH-031); one certificate written
two ways on the two sides binds, which a verification that checks the path
can only meet where each copy verifies over its own bytes (PATH-032): in
practice integrity-only verification. Only signatures in `signatures` take
part: each verified completely on its own side, under the caller's options
(CMS signature, the AppX Publisher binding, timestamp, path and revocation),
so a certificate that only appears on a side, embedded in a SignedData
without signing or carried by a signature that failed there, never binds. Every verified AppX signature's
subject already matches its own package's manifest Publisher, so a shared
certificate also means the member and the bundle name the same Publisher.

- **Status:** Decided
- **Decided by:** owner, PR #143 (POLICY-T003); owner, PR #269
  (POLICY-T007, 2026-12-15: an MSIX/AppX signature's primary SignedData
  holds one SignerInfo)
- **Pins:** acceptance
- **Sources:**
  - Microsoft documents no rule for several certificate-table entries, and
    for PE rssig still reads several SignerInfos of one entry, though
    Microsoft's Authenticode specification allows one (below; whether PE
    and the other formats follow it is CMS-T008). The Windows-format
    references decide the rest, as
    [PE-004](pe-decisions.md#pe-004-every-win_certificate-is-a-revision-20-pkcs7-entry-holding-one-der-object-and-zero-padding)
    records them: osslsigncode `pe.c:609-631` and jsign
    `PEFile.java:360-373` read only the first entry. relic 02c54d58
    `lib/authenticode/peverify.go:91-107` walks every entry and fails the
    file when any one fails `checkSignature` (`:146-158`, which verifies its
    signature); read at that commit from GitHub, as no local clone was
    present. Accepting a file through a later entry or signer when an
    earlier one fails would accept what osslsigncode and jsign never verify
    and relic rejects; requiring each rejects more and agrees with relic.
  - The path builder's own per-search limits (`MaximumPathBuildCallsExceeded`
    and the like, LIMIT-001) end one
    signature's path search and are its
    `certificate_chain_invalid`, set aside like any path failure; a refusal
    by rssig's shared verification budget, which the search also charges
    (LIMIT-001), is not, and POLICY-001 makes it fatal.
    The parser's inspection limit (`InspectionLimit`) is raised only by the
    `parse` command's CMS inspector, which verification never calls.
  - Some signature-specific defects carry a container code and so fail the
    file: an MSIX/AppX signature whose digest algorithm differs from the
    block map's is `invalid_appx` (`engine/src/appx.rs`), fatal under `any`
    too. Placing it as the signature's own failure needs its own code,
    which would move results under `all` (POLICY-T004).
  - Written choice: failing the file on an untyped error or an unplaced code
    keeps `any` fail-closed as codes are added.
  - Microsoft,
    [Sign an app package using SignTool](https://learn.microsoft.com/en-us/windows/msix/package/sign-app-package-using-signtool)
    (ms.date 2018-09-30, updated 2026-04-20, read 2026-12-01): "When you
    sign a bundle (.msixbundle or .appxbundle), SignTool recursively signs
    all packages contained within the bundle." It states no rule binding a
    bundle's packages to its signer; "Flat bundle app packages", below,
    asks for one certificate. Read at their commits, from GitHub for
    PR #143 and from clones made outside the repository for POLICY-T007, as
    no clone is kept in it: relic 02c54d58 `lib/signappx/bundle.go`
    `verifyBundle` verifies each embedded package and rejects it unless
    `bytes.Equal(nestedSig.Signature.Certificate.Raw, sig.Signature.Certificate.Raw)`
    (`:100`), the certificate of each side's one signer, which `all`
    follows. jsign cf5d2ce `APPXFile.java` and osslsigncode 04c9aa7e
    `appx.c` verify no embedded package. relic reads no nested signature, so
    binding under
    `any` through a nested signer departs from it and accepts more: the
    owner chose this (PR #143, 2026-12-01, option B), keeping the primaries
    under `all`.
  - One SignerInfo per MSIX/AppX primary SignedData (owner, PR #269, 2026-12-15,
    option D of POLICY-T007). Microsoft,
    [Windows Authenticode Portable Executable Signature Format](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    (version 1.0, 2008, read 2026-12-15): "Because Authenticode supports
    only one signer, only one SignerInfo structure is in signerInfos", and
    "SignerInfos contains one SignerInfo structure"; an MSIX/AppX signature
    is that Authenticode SignedData over its own SIP content, though the
    document is written for PE. Microsoft,
    [Flat bundle app packages](https://learn.microsoft.com/en-us/windows/msix/package/flat-bundles)
    (ms.date 2024-11-19, read 2026-12-15): "each of the app packages (in
    addition to the app bundle) must be signed with the same certificate."
    osslsigncode 04c9aa7e `osslsigncode.c:3242-3246` fails a signature
    unless `PKCS7_get0_signers` returns exactly one signer. relic 02c54d58
    `lib/pkcs7/verify.go:73-90` checks every SignerInfo's signature but
    keeps the last one's certificate, and validates the chain and timestamp
    and binds for that one alone (`:115-116`: "X509 chains are not
    validated"); jsign cf5d2ce
    `jsign-core/src/main/java/net/jsign/verify/SignatureVerifier.java:95`
    verifies the first SignerInfo and ignores the rest. Following Microsoft
    and osslsigncode rejects more than relic and jsign, and leaves each side
    of a bundle one primary to bind. Microsoft's own MSIX SDK 25a65f5c
    verifies every signer in its OpenSSL build and the first in its Windows
    build, as [cms-t008.md](tasks/cms-t008.md) records; neither rejects a
    second, and rssig follows the specification instead. The answer covers
    the package and bundle signature; a nested SignedData, and the other
    formats, are CMS-T008. Its error is a container code, fatal under `any`
    as the digest-algorithm mismatch above is.
  - Written argument for `any`: a member binds only through a certificate
    whose signature verified completely on both sides, under the same
    options, so no signature that failed on either side, and no
    certificate merely present on both, can bind it. Each such signature
    already passed every check a primary passes under `all`, the
    certificate's subject matching both manifests' Publisher among them.
- **Note:** PR #146 (POLICY-T003) changed the bundle binding under `any`:
  it compared the first verified signature of each side, so a bundle whose
  primary failed (certificate A) and whose nested signature verified (B)
  rejected a member whose A and B both verified as `appx_publisher_mismatch`;
  now B binds. The binding under `all` and the entry's other statements did
  not change; they were Observed until the owner decided this point, and the
  entry is Decided with it (POLICY-T010 asks whether to split them out).
  Which certificates the error's details name is a diagnostic, documented
  in [appx.md](appx.md#bundles), not pinned here. PR #269 (POLICY-T007)
  made an MSIX/AppX package or bundle signature whose primary SignedData
  holds two to 64 SignerInfos `invalid_appx` under both policies (65 or more
  stays CMS-010's `malformed_cms`); before, each SignerInfo was a primary, and under
  `all` only the first of each side was compared with the other side.
- **Unit tests:** `container_and_limit_codes_are_never_a_signatures_own_failure`
  and `an_untyped_error_is_never_set_aside` in
  `engine/src/verify/authenticode.rs`;
  `an_untyped_integrity_error_fails_the_file_under_any` and
  `set_aside_signers_are_charged_to_the_signer_budget` in
  `engine/src/tests/signature_policy.rs`;
  `only_the_parse_command_uses_the_cms_inspector` in `tests/repository.rs`;
  `a_side_with_nothing_to_bind_has_no_binding_signers` in
  `engine/src/verify/appx.rs`;
  `a_bundle_member_binds_through_a_signer_verified_on_both_sides`,
  `an_msix_signed_data_holds_one_signer_info`,
  `only_the_primaries_bind_under_all` and, for
  `signatures` holding only verified signatures,
  `any_lists_every_outcome_and_the_verified_ones_line_up_with_the_reports`
  in `tests/cli/signature_policy.rs`.

## Tier 3: result diagnostics

### POLICY-003: A result names the signature policy and every signature's outcome

A verification result names the policy in `signature_policy` (`all` or
`any`) and lists in `signature_outcomes` one entry per signature, in file
order: its `nested_depth`, the position in the list of the signature whose
attribute carries it (`parent`, absent for a primary), `verified`, and, when
it failed, its own `error`. Verified outcomes are, in order, the entries of
`signatures`; a bundle member's result names its own. Under `all` the file's
error is the first failure in file order, primary first and then its nested
signatures. Under `any`, when a primary and all its nested signatures fail,
the file's error is that primary's own failure, so a later parsing failure
never masks an earlier cryptographic one.

- **Status:** Decided
- **Decided by:** owner, PR #72 (POLICY-T001)
- **Pins:** diagnostics
- **Sources:**
  - Microsoft `WINTRUST_SIGNATURE_SETTINGS`: `dwVerifiedSigIndex` reports the
    signature used; `signature_outcomes` reports every signature instead.
  - [POLICY-T001](tasks/policy-t001.md): the owner's decision on the report.

### POLICY-004: A signature's failure carries the outcomes checked so far, and a fatal error carries none

A file's error that is one signature's failure carries `signature_policy` and
the `signature_outcomes` of every signature checked until verification
stopped: under `all` they end at the failing signature. A fatal error
(POLICY-001, POLICY-002) carries neither, except under `any` when the current
primary has failed and none of its nested signatures has verified yet: then
the file's error is that primary's failure with the outcomes, and the fatal
error is the outcome of the signature it stopped. An error from a bundle
member carries the member's own policy and outcomes; the file's error adds
`details.bundle_package` (or `details.file_name`), which the outcomes, as the
member reported them, do not. Under `--fetch-crls`, an error rewritten as
`crl_fetch_aborted` keeps them, and so does the failure that ends retrieval
before any request (CRL-011), which under `any` is the first signature that
failed in file order.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written choice: under `all` nothing after the first failure is checked,
    so no outcome can be listed for it; a fatal error is no signature's
    failure. Once a nested signature has verified, the primary's failure no
    longer decides the file, so the fatal error is reported.
- **Unit tests:** `a_fatal_error_after_a_failed_primary_reports_the_primary`
  and `a_fatal_error_after_a_verified_primary_is_the_files_error` in
  `engine/src/verify/authenticode.rs`;
  `a_fatal_error_after_a_verified_nested_signature_is_the_files_error` in
  `engine/src/tests/signature_policy.rs`.

### POLICY-005: A result reports whether the TSA EKU had to be critical

Every successful `verify` result carries `require_critical_tsa_eku`: `true` when
TSA-003's critical-TSA-EKU policy was in force (`--require-critical-tsa-eku`), so that any
TSA certificate the verification judged had to carry a critical extKeyUsage,
and `false` otherwise. It is the requirement in force, not a claim that a
timestamp was present: a trusted run with the flag reports `true` for a file
with no timestamp. Integrity-only verification judges no TSA certificate, so
no requirement is in force and it reports `false` even when a library caller
set `VerifyOptions::require_critical_tsa_eku`, as `revocation_checked` stays
`false` there whatever `check_revocation` says. A failure does not carry it;
a TSA EKU failure names what it failed in `details.reason` (TSA-009).

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written choice (TSA-T008), by analogy with AGENTS.md's "Any
    integrity-only or revocation-disabled mode must be explicit and
    reflected in JSON": a consumer reading an accepted result can tell
    whether its timestamp had to meet RFC 3161's critical requirement or
    only rssig's default. It sits beside `signature_policy` (POLICY-003) on
    the result, and reports the requirement in force, not the option given.
- **Unit tests:** `constructors_leave_the_critical_tsa_eku_off_and_the_bundle_reports_it`
  in `engine/tests/verification_policy.rs`; `tsa_strict_good` and
  `tsa_strict_good_counter` in `tests/cli/timestamp_structure.rs`;
  `rdp_reports_the_critical_tsa_eku_requirement` in `tests/cli/rdp.rs`.

### POLICY-006: A result reports whether a countersignature could carry contentType id-data

Every successful `verify` result carries `allow_countersignature_content_type`:
`true` when the option `--allow-countersignature-content-type`
(`VerifyOptions::allow_countersignature_content_type`) was in force, under
which a legacy Authenticode countersignature may carry a signed contentType of
id-data (CMS-006), and `false` otherwise, the default,
under which any contentType in a countersignature fails. Like POLICY-005 it is
the requirement in force, not a claim that a countersignature was present, and
it is reported in integrity-only verification too, since the rule is a CMS one,
not a trust one. An RDP signature's result always reports `false`: the
allowance does not reach RDP countersignatures. A failure does not carry it; a
countersignature's contentType failure names what it failed in `details.reason`
(`invalid_timestamp` at `timestamp`): `countersignature_content_type_not_allowed`
(a contentType is present and the allowance is not in force or does not apply)
or `countersignature_content_type_not_id_data` (the allowance is in force and
the value is not id-data, or is not an OBJECT IDENTIFIER).

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written choice (CMS-T006), after the owner's instruction (2026-12-09, in
    the Claude conversation) to follow TSA-003's option, POLICY-005, for
    naming, plumbing and JSON, and AGENTS.md's "Any integrity-only or
    revocation-disabled mode must be explicit and reflected in JSON". The
    flag is named as an allowance, like `--allow-sha1`, since it relaxes a
    rule; it is the long name of what it allows, as the other options are.
- **Unit tests:** `countersignature_content_type_is_allowed_only_by_the_option`
  in `engine/tests/verification_policy.rs`; `legacy_countersignature_content_type`
  in `tests/cli/cms_audit.rs`.

## Candidate rules

Unnumbered. `tests/decision-claims.json` assigns every unindexed case to one of these keys; numbering them is the task for this index in `TODO.md`.

- `modes`: integrity-only and no-revocation modes are explicit and reflected in JSON, in every format.
- `repeatable`: verifying again, or through another entry point, gives the same result.
