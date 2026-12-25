# Verification-mode decisions

Numbered decisions that answer one question: **which checks does this
verification mode run, does verifying again give the same result, and how
does a result report the critical-TSA-EKU policy and the countersignature
contentType allowance?** (POLICY-005 and POLICY-006; what they check and allow is TSA-003's and CMS-006's.) The entry format and the rule for placing a decision
are in [Decision indexes](decisions.md#which-index).

## Scope

Trusted, integrity-only and revocation-disabled modes, and their reflection in
JSON; which of a file's signatures must verify (the signature policy), and
which bind a bundle's package to the bundle (POLICY-002); how a
result reports the critical-TSA-EKU policy, whose check is TSA-003's;
repeatable verification.

## Boundaries

- What each check decides is its own index: the path `PATH-`, validity and
  signing time `TIME-`, revocation `CRL-`, the timestamp token `TSA-`, the
  SignedData `CMS-`, and a format's digest its format index. How one
  signature, primary or nested, is checked is [CMS-013](cms.md#cms-013-a-nested-signature-is-verified-like-the-primary-one)
  and the indexes it names; this index says which signatures must pass, and
  which of those checks a mode runs (POLICY-007 to POLICY-009).
- Timestamps are not alternative signatures: how many a signer may carry is
  [TSA-004](tsa.md#tsa-004-a-signer-has-at-most-one-timestamp).
- Whether a SignerInfo may repeat the nested-signature attribute is
  [CMS-009](cms.md#cms-009-single-instance-attributes-occur-at-most-once-in-a-signerinfo),
  under either policy.
- Budgets and the nesting depth are `LIMIT-`.
- Whether the command line may leave revocation unchosen, or combine
  `--integrity-only` with a trust input, is `CLI-` (an argument error); how a
  supplied root or CRL is loaded, in every mode that reads one, is `TRUST-`.
- How a batch reports every input it is given, a repeated one each time, is
  `CLI-`; this index says a repeated verification gives the same result
  (POLICY-010).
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
- POLICY-T001: the owner's decision (PR #72). POLICY-001 cites Microsoft's
  documentation and the references.
- The verification modes (POLICY-007 to POLICY-011) are no Windows-format
  rule: they choose which of the checks of CMS, certificate paths and
  revocation run, so their Sources compare OpenSSL 3a3f1356 and bc-java
  e03fee0b, read from clones made outside the repository for POLICY-T002.
  POLICY-007 also cites OpenJDK de43d6c5, not as a reference but for the
  `PKIXParameters` default that Bouncy Castle's validator reads.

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
| [POLICY-007](#policy-007-without-an-option-verification-builds-a-path-to-a-configured-root-and-checks-revocation) | Without an option, verification builds a path to a configured root and checks revocation | Observed | acceptance |
| [POLICY-008](#policy-008-revocation-disabled-verification-still-builds-the-path-and-checks-no-revocation) | Revocation-disabled verification still builds the path, and checks no revocation | Observed | acceptance |
| [POLICY-009](#policy-009-integrity-only-verification-checks-what-needs-no-path-and-builds-none) | Integrity-only verification checks what needs no path, and builds none | Observed | acceptance |
| [POLICY-010](#policy-010-verifying-again-gives-the-same-result) | Verifying again gives the same result | Observed | acceptance |
| [POLICY-011](#policy-011-each-signature-reports-whether-its-path-and-its-revocation-were-checked) | Each signature reports whether its path and its revocation were checked | Observed | diagnostics |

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
  several primaries (several signers of an RDP file), POLICY-002 applies
  this to each primary on its own, which rejects more.

Under both policies these fail the file and stop verification: a primary
envelope that cannot be framed or parsed (`malformed_cms` at `cms`, where the
nested signatures live) or, in an Authenticode format, that has a version
other than 1 (`malformed_cms` at `cms`, CMS-010) or holds more than one
SignerInfo (`malformed_cms` at `cms`, CMS-017), a container or format
error (a PE certificate table with a second entry among them,
`duplicate_certificate_entry` at `certificate_table`, PE-008), and an exhausted
verification budget (`resource_limit_exceeded`, and the nesting limit). Each member of an
MSIX/AppX bundle applies the policy to its own signatures, and every member
must verify. Timestamps are not alternatives (TSA-004).

- **Status:** Decided
- **Decided by:** owner, PR #72 (POLICY-T001); owner, PR #280 (CMS-T008,
  2026-12-15: several primaries come only from PE certificate-table entries
  and RDP signers, and an Authenticode primary SignedData with more than one
  SignerInfo fails the file, CMS-017); owner, PR #292 (CMS-T010, 2026-12-15:
  an Authenticode primary SignedData whose version is not 1 fails the file,
  CMS-010); owner, PR #294 (PE-T005, 2026-12-15: a PE certificate table
  holds one entry, PE-008, so several primaries come only from RDP signers)
- **Pins:** acceptance
- **Sources:**
  - No RFC defines nested Authenticode signatures, and OpenSSL 3a3f1356 and
    Bouncy Castle e03fee0b verify only the primary SignerInfo: neither knows
    the attribute (`crypto/cms/cms_att.c:39-53` lists those OpenSSL checks;
    `cms/SignerInformation.java:293-300` reads only countersignatures).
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

What POLICY-001 calls a primary is the SignerInfo of an envelope a format
embeds: the one SignerInfo of every Authenticode signature, whose
SignedData holds one
([CMS-017](cms.md#cms-017-an-authenticode-signeddata-holds-one-signerinfo)),
a PE file embedding one signature in the one entry of its certificate table
([PE-008](pe-decisions.md#pe-008-a-certificate-table-holds-one-entry)),
and each signer of an RDP file, which is not Authenticode, may have several
and has no nested signatures. Each primary must verify
through itself or its nested signatures; a later primary is not an
alternative to a failing earlier one. Only a failure with a code that is a
signature's own is set aside: one exhaustive match over `ErrorCode` in
`engine/src/verify/authenticode.rs` (`own_failure`) places every code, and an
error with no typed layer, or a code not placed as a signature's own, fails
the file.

A bundle member is bound to the bundle through a signing certificate that
verified on both sides. Under `all`, the signing certificate of the
member's primary must be that of the bundle's primary, each side's one
primary (CMS-017); a nested signature takes no part in it, though it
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
  holds one SignerInfo); owner, PR #280 (CMS-T008, 2026-12-15: every
  Authenticode SignedData holds one, CMS-017's rule, so only PE
  certificate-table entries and RDP signers make several primaries); owner,
  PR #294 (PE-T005, 2026-12-15: a PE certificate table holds one entry,
  PE-008, so only RDP signers make several primaries)
- **Pins:** acceptance
- **Sources:**
  - A PE file's several primaries were its certificate-table entries until
    PR #294: Microsoft's PE Format asks each entry for "a unique wRevision
    value, and a unique wCertificateType value", and
    [PE-008](pe-decisions.md#pe-008-a-certificate-table-holds-one-entry),
    which holds those sources, now rejects a second entry. So several
    primaries come only from an RDP file's signers, the signers of one
    SignedData, which is a CMS question: OpenSSL 3a3f1356 `CMS_verify`
    requires every SignerInfo to verify unless the caller asks for a partial
    result: it finds each one's certificate
    (`crypto/cms/cms_smime.c:396-413`), verifies each one's certificate
    (`:435-446`), its signature over the signed attributes (`:450-475`) and
    its content digest (`:541-552`). Bouncy Castle e03fee0b
    `CMSSignedData.verifySignatures` returns true only "if all verify",
    returning false at the first SignerInformation that does not
    (`pkix/src/main/java/org/bouncycastle/cms/CMSSignedData.java:516-544`).
    Requiring each signer rejects more and agrees with both; accepting a
    file through a later signer when an earlier one fails would accept what
    both reject.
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
  - One SignerInfo per Authenticode SignedData is
    [CMS-017](cms.md#cms-017-an-authenticode-signeddata-holds-one-signerinfo)'s
    rule, which holds its sources: the owner chose it for the MSIX/AppX
    primary SignedData (PR #269, 2026-12-15, option D of POLICY-T007) and
    for every Authenticode SignedData (PR #280, CMS-T008). It leaves each
    side of a bundle one primary to bind. Microsoft,
    [Flat bundle app packages](https://learn.microsoft.com/en-us/windows/msix/package/flat-bundles)
    (ms.date 2024-11-19, read 2026-12-15): "each of the app packages (in
    addition to the app bundle) must be signed with the same certificate."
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
  PR #280 (CMS-T008) moved that rule to CMS-017 for every Authenticode
  SignedData, primary or nested, as `malformed_cms` at `cms`. The cases
  that pinned each SignerInfo of a PE envelope as a primary became
  CMS-017's, and two signers of an RDP file pin that rule here.
  PR #294 (PE-T005) made a PE certificate table with a second entry
  PE-008's `duplicate_certificate_entry`, fatal under both policies; before,
  each entry was a primary that had to verify on its own. Its two cases
  here, one under each policy, were removed with their fixture, and
  PE-008's cases pin two entries that would each verify.
- **Unit tests:** `container_and_limit_codes_are_never_a_signatures_own_failure`
  and `an_untyped_error_is_never_set_aside` in
  `engine/src/verify/authenticode.rs`;
  `an_untyped_integrity_error_fails_the_file_under_any` and
  `set_aside_signers_are_charged_to_the_reports_budget` in
  `engine/src/tests/signature_policy.rs`;
  `only_the_parse_command_uses_the_cms_inspector` in `tests/repository.rs`;
  `a_side_with_nothing_to_bind_has_no_binding_signers` in
  `engine/src/verify/appx.rs`;
  `a_bundle_member_binds_through_a_signer_verified_on_both_sides`,
  `only_the_primaries_bind_under_all` and, for
  `signatures` holding only verified signatures,
  `any_lists_every_outcome_and_the_verified_ones_line_up_with_the_reports`
  in `tests/cli/signature_policy.rs`.

### POLICY-007: Without an option, verification builds a path to a configured root and checks revocation

Trusted verification is the default mode. It checks everything
integrity-only verification checks (POLICY-009) and, for the signer of every
signature it checks and the TSA of every timestamp, builds a certificate path to a root
of the configured store, judged by the rules of `PATH-`, `TIME-` and `TSA-`,
and checks revocation on it from CRLs, by the rules of `CRL-`. Only an option the
caller names skips the path or revocation: `--no-revocation` (POLICY-008) or
`--integrity-only` (POLICY-009). The other options that check less, each
named too, are the signature policy `any` (POLICY-001) and the opt-ins
`--allow-sha1` (ALG-001) and `--allow-countersignature-content-type`
(CMS-006). In the library every constructor of
`VerifyOptions` but `integrity_only` sets `trust`; `trusted` requires
revocation, and `trusted_with_revocation` takes it as a `RevocationPolicy`
the caller names. An empty store is not replaced by the system roots or by
integrity-only verification, so no signature verifies against it. On the
command line, trusted verification's revocation needs `--crl` or
`--fetch-crls`; a command that chooses neither these nor `--no-revocation` or
`--integrity-only` is an argument error (`CLI-`). Which roots the command
line puts in the store is `TRUST-`'s.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - docs/architecture.md, "Constraints": "Trust anchors must come
    from the configured root store", "A mathematically valid signature alone
    is not a trusted signature", and "Fail closed for malformed/unsupported
    data and unknown revocation status. Any integrity-only or
    revocation-disabled mode must be explicit and reflected in JSON."
  - OpenSSL's `CMS_verify` verifies each signer's certificate path unless
    the caller sets `CMS_NO_SIGNER_CERT_VERIFY`
    (crypto/cms/cms_smime.c:416-447; `openssl cms -verify -noverify`,
    apps/cms.c:282 and :512-513), but checks revocation only when the
    caller sets `X509_V_FLAG_CRL_CHECK` or `X509_V_FLAG_OCSP_RESP_CHECK`
    (crypto/x509/x509_vfy.c:1183-1192, `check_revocation` returns success
    without either; `-crl_check` and `-crl_check_all`,
    apps/include/opt.h:56-57): its default checks a path and no revocation. Bouncy Castle splits the two: `SignerInformation.verify`
    builds no path (pkix/src/main/java/org/bouncycastle/cms/SignerInformation.java:647-665),
    and a path is the caller's `CertPathValidator`, whose CRL revocation
    checker runs when the parameters enable it
    (prov/src/main/java/org/bouncycastle/jce/provider/PKIXCertPathValidatorSpi.java:296-304),
    a flag `PKIXExtendedParameters` takes from the Java `PKIXParameters` the
    caller supplies (prov/src/main/java/org/bouncycastle/jcajce/PKIXExtendedParameters.java:74),
    which is true unless the caller clears it (OpenJDK de43d6c5
    `src/java.base/share/classes/java/security/cert/PKIXParameters.java:92`,
    and :331-332: "When a `PKIXParameters` object is created, this flag is
    set to true"). So Bouncy Castle's validator checks CRL revocation by
    default and fails without a CRL ("No valid CRL found.",
    prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:1880-1887,
    in `checkCRLs` at :1754, which `ProvCrlRevocationChecker.java:53`
    calls), as rssig's default does; only
    OpenSSL's default checks no revocation. The references differ, so the
    entry rests on the written argument below.
  - Written argument: each mode that checks less is the caller's explicit
    choice, so a caller who names none gets every check, and a missing
    revocation source is an error rather than a silent downgrade.
- **Unit tests:** `constructors_require_explicit_time_and_keep_trust_and_revocation_enabled`
  and `integrity_only_is_explicit_and_cannot_claim_revocation` in
  `engine/tests/verification_policy.rs`;
  `parsed_cab_and_navx_do_not_bypass_integrity_or_trust_checks` (an empty
  store is `untrusted_root`) in `engine/tests/parse.rs`;
  `core_checks_trust_revocation_and_integrity` in
  `engine/tests/verification_core.rs`.

### POLICY-008: Revocation-disabled verification still builds the path, and checks no revocation

`--no-revocation` (`RevocationPolicy::Disabled`: `trust` set and
`check_revocation` false) runs every check of trusted verification
(POLICY-007) but revocation. The path of the signer and of each TSA to a
configured root is built and judged by every `PATH-` and `TIME-` rule, so an
untrusted root, or a signer expired at the time `TIME-` judges it (an
untimestamped one at the validation time), still fails; no certificate's revocation
is checked. A CRL given with `--crl` is still loaded, and a CRL that fails to
load still fails the command (`TRUST-`), but it decides nothing: a CRL that
revokes the signer leaves it verified. `--fetch-crls` cannot be combined with
it (`CLI-`).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - OpenSSL's default path check is this mode: `X509_verify_cert` checks no
    revocation without `X509_V_FLAG_CRL_CHECK`
    (crypto/x509/x509_vfy.c:1183-1192). Bouncy Castle's is its validator
    with revocation disabled, which then creates no revocation checker
    (prov/src/main/java/org/bouncycastle/jce/provider/PKIXCertPathValidatorSpi.java:296-304);
    in both the rest of the path is judged as with revocation.
  - The references agree on what such a run checks, not on whether a
    verifier offers it or how: that is rssig's choice, so the entry is
    Observed. Written choice: rssig offers the mode only as an option named
    on the command line or in `VerifyOptions` (POLICY-007's argument), and
    reports it (POLICY-011).
- **Unit tests:** `a_crl_supplied_without_revocation_decides_nothing`,
  `a_lowered_mode_refuses_the_options_of_another_mode` and, for an expired
  path that still fails, `integrity_only_judges_no_certificate_time` in
  `tests/cli/policy.rs`;
  `constructors_require_explicit_time_and_keep_trust_and_revocation_enabled`
  in `engine/tests/verification_policy.rs`;
  `every_kind_trusted_verification_accepts_is_accepted_without_revocation`,
  `a_kind_is_pinned_without_revocation_only_by_an_acceptance_reporting_the_mode`
  and `only_trusted_verification_with_revocation_asks_for_a_kind_to_be_pinned`
  in `tests/spec.rs`.
- **Note:** that the mode verifies in every format is pinned: each kind of
  input that a `verify` case accepts in trusted verification with
  revocation (a format as detection gives it, with an MSP patch, an encoded
  WSH script and an MSIX/AppX bundle counted apart from the MSI, plain
  script and package of the same format) is accepted under
  `--no-revocation` by at least one case whose result reports every
  signature it lists, a bundle member's included, with `chain_trusted`
  true and `revocation_checked` false, and, for a bundle, lists its
  members' signatures.

### POLICY-009: Integrity-only verification checks what needs no path, and builds none

`--integrity-only` (`VerifyOptions::integrity_only`, or `trust: None`)
checks, for every signature the signature policy requires (POLICY-001),
what needs no certificate path: the format's structure and digests (an RDP
file's signed settings), the SignedData and its signature (`CMS-`), the
algorithms (`ALG-`), an MSIX/AppX signer's Publisher, and the checks of a
timestamp token that need no path, such as its signature and imprint, its
TSTInfo profile, that a signer has at most one, and its `tsa` name (`TSA-`:
TSA-001, TSA-002, TSA-004, TSA-005 and TSA-006, and TSA-010 for a
countersignature with no signingTime), and that its time is not after the
validation time (TIME-004). An MSIX/AppX package's CodeIntegrity catalog is
covered by the package's digest, but its own signature is verified in no
mode ([verification states](compatibility.md#verification-states)). It builds no path for a signer or a TSA, so no
`PATH-` or `CRL-` rule, and no `TIME-` rule on a certificate's validity,
judges their certificates (PATH-006, PATH-013, PATH-014, PATH-027 and
PATH-038 say so for their own rules, and all but PATH-027 own the cases that
pin it), though
an embedded certificate is still read by PATH-033 and PATH-034; neither the
EKU and KeyUsage of a signer and its CAs (PATH-007, PATH-008, and an RDP
signer's own EKU rule) nor the TSA's EKU and KeyUsage, which TSA-003 judges
on the TSA's path, is checked. The command
line refuses a trust input beside the option (`CLI-`), and the library, given
no store, uses no root or CRL and ignores `check_revocation` and
`require_critical_tsa_eku` (POLICY-005) without a store. The countersignature
contentType allowance applies as in every mode (POLICY-006). A file whose
bytes do not match a signature fails in this mode as in any other.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - OpenSSL makes the same split: with `CMS_NO_SIGNER_CERT_VERIFY`
    (`-noverify`) `CMS_verify` skips the signer's path
    (crypto/cms/cms_smime.c:416-447) and still verifies the signed
    attributes' signature (:453) and the content digest (:540-553). Bouncy
    Castle's `SignerInformation.verify` checks the signature without a path,
    and also, when the verifier carries a certificate and the SignerInfo a
    signingTime attribute, that the certificate is valid at that time
    (pkix/src/main/java/org/bouncycastle/cms/SignerInformation.java:647-665).
    rssig judges no certificate's time in this mode, so it accepts a signer
    that Bouncy Castle's `verify` rejects for its validity: a check of one
    certificate's dates outside a path to a root proves nothing about who
    signed, which this mode does not claim (POLICY-011).
  - Written argument: integrity-only verification reports what the file's
    bytes prove, that they are the bytes its signatures cover, and nothing
    about the signer (docs/architecture.md: "A mathematically valid signature alone is
    not a trusted signature").
- **Unit tests:** `integrity_only_is_explicit_and_cannot_claim_revocation`
  in `engine/tests/verification_policy.rs`;
  `integrity_only_judges_no_certificate_time`,
  `integrity_only_still_checks_the_appx_publisher` and
  `a_lowered_mode_refuses_the_options_of_another_mode` in
  `tests/cli/policy.rs`; `future_timestamp` (TIME-004) in `tests/cli/pe.rs`;
  `tsa_name_mismatch_integrity_only` (TSA-006) in
  `tests/cli/timestamp_structure.rs`;
  `every_check_that_needs_no_path_is_pinned_under_integrity_only`,
  `integrity_only_pinning_needs_a_file_rejected_with_a_code`,
  `no_excluded_entry_rejects_a_file_alike_under_integrity_only` and
  `every_claimed_format_rejection_holds_under_integrity_only` in
  `tests/spec.rs`.
- **Note:** that each entry's check still runs in this mode is pinned, for
  every acceptance entry of a numbered format index (`PE-`, `CAB-`), `CMS-`, `ALG-`,
  `TSA-`, `LIMIT-` and `CLI-` (which has none numbered yet), and for
  TIME-004, PATH-033, PATH-034, PATH-040, PATH-041, POLICY-001, POLICY-002 and
  POLICY-010, by
  at least one integrity-only `verify` case. That is a case that names the
  entry, rejecting a file with an error code (the one the entry's other
  `verify` cases reject that file with, if any do) where the entry rejects
  one and verifying where it only accepts, or one of this entry's cases on
  an input the entry's own `verify` cases judge alike, rejecting it with
  the same code where the entry rejects a file, or verifying it where the
  entry only accepts. The rules this mode does not check, the TSA's EKU and
  KeyUsage (TSA-003) and the EKU and KeyUsage of a signer and its CAs
  (PATH-007, PATH-008), are pinned instead, each entry by at least one of
  this entry's cases verifying an input the entry's own `verify` cases
  reject. One case is held per entry, so an entry holding several checks
  may be pinned in this mode through one of them only.
  Five `LIMIT-` entries judge no file in this mode: LIMIT-001 bounds the
  path search, LIMIT-002 the CRL store, LIMIT-008 `parse` and LIMIT-011 the
  signers of CRLs, none of which this mode runs; LIMIT-006 refuses a 129th file as a command error
  (exit 2), before any file is verified, and bounds a store of roots and
  CRLs this mode takes none of. No diagnostics entry is held,
  since those pin how a failure reads, not that the check runs, and no other
  entry of `PATH-`, `CRL-`, `TIME-`, `TRUST-`, `POLICY-` or `INSPECT-`,
  which judge a path, revocation and CRL retrieval, a certificate's time,
  the trust inputs this mode refuses, the modes themselves, or `parse`. The unnumbered format indexes (`MSI-`,
  `NAVX-`, `PS-`, `WSH-`, `RDP-`, `APPX-`) have candidate rules,
  not entries: every claimed `verify` case of theirs that rejects a file
  still rejects it with the same code in this mode, but those of RDP's
  `eku`, an RDP signer's EKU judged on its path, whose files verify here;
  once an index is numbered, its entries are held as above.
  `every_check_that_needs_no_path_is_pinned_under_integrity_only` in
  `tests/spec.rs` fails when an entry in that scope, or a new one, has no
  such case, or when an index is added that it neither holds nor excludes;
  `integrity_only_pinning_needs_a_file_rejected_with_a_code` shows what it
  counts (only `verify` cases, since `parse` can judge a file otherwise);
  `no_excluded_entry_rejects_a_file_alike_under_integrity_only` runs every
  rejecting `verify` case of another excluded or unreached acceptance entry,
  and of TSA-003, PATH-007 and PATH-008, under `--integrity-only` (again, or
  as written if it already runs so) and fails when one still rejects its
  file with the same code, but for one CRL-011 case, which fetches nothing
  for a file whose nested signature fails CMS-001 in every mode (an excluded
  entry that only accepts cannot be told apart so, since a file verifies in
  this mode whether or not its check needs a path, and is held by being
  listed, as POLICY-010 is); and
  `every_claimed_format_rejection_holds_under_integrity_only` holds the
  unnumbered format indexes' claimed rejections.

### POLICY-010: Verifying again gives the same result

A verification's result (the report a verification returns; a CLI result
also names its input in `file` and `file_hex`) depends only on the file's
bytes, the format it is
verified as (detected from the bytes and the name's extension, or named with
`verify_as`) and the options: the validation time, the mode, the signature
policy, the opt-ins (`--allow-sha1`, `--allow-countersignature-content-type`,
`--require-critical-tsa-eku`), and the configured roots and CRLs. Verifying the same
bytes again as the same format under the same options gives the same result:
later in the same batch, with the same `TrustStore`, after another
verification failed, or from a parsed container (`verify_parsed_*`) instead
of its bytes. The engine keeps no state between verifications, and each has a
budget of its own (LIMIT-003). The host limits of a batch are not a
verification's: a later copy of a file can still be refused before it is
read, by the batch's input allowance (LIMIT-005), or after it is verified, by
its report allowance (LIMIT-007). With `--fetch-crls` a result also depends on
what the CRL source answers, which the `CRL-` entries govern.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written argument: a verdict that depended on what was verified before
    could accept a file only because another came first. Neither reference
    states an equivalent rule.
- **Unit tests:** `repeated_verification_has_identical_serialized_evidence`
  and `a_trusted_batch_gives_a_repeated_input_the_same_result` in
  `tests/cli/policy.rs`; `a_repeated_input_is_read_and_reported_each_time_it_is_named`
  (an integrity-only batch, and the input allowance refusing the second copy)
  in `tests/cli/input_files.rs`;
  `verification_can_repeat_after_success_and_policy_failure` and
  `reusable_package_adapters_recover_after_policy_failure` in
  `engine/tests/library_stability.rs`;
  `parsed_appx_is_reusable_and_byte_verifier_outputs_are_identical` and
  `independent_package_hashing_is_reusable_without_trust_claims` (MSI and
  MSP) in `engine/tests/parse_packages.rs`;
  `parsing_does_not_claim_integrity_and_verification_reuses_the_parsed_pe`
  and `parsed_cab_and_navx_preserve_all_fixture_reports_and_policy` in
  `engine/tests/parse.rs`.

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
- **Unit tests:** those of `engine/src/tests/failure_certificates.rs`: which
  certificates the failures of a file name and whose octets they hold, by reason, for signatures that
  share nothing or everything, a result, many paths, a store of large roots, a
  root the signature holds, a timestamp, a countersignature, a signing time,
  CRL retrieval, RDP signers and their timestamps, a bundle's member and a
  compressed MSIX signature.
- **Note:** A failure names certificates by subject and SHA-256
  ([PATH-042](path.md#path-042-an-error-names-a-certificate-by-its-subject-and-sha-256)), and only those its own
  signature holds, its timestamp token's included: never one that only the
  signature around it holds, nor a configured root the signature does not
  hold, which it names by SHA-256 alone. A root the signature holds is
  named as any other. A failure names one certificate at most twice: as
  `certificate`, and in one of `certificates_without_crl`,
  `certificates_with_expired_crl` and `certificates_with_replaceable_crl`,
  never in two, as a certificate's CRLs are judged alike on every path a
  source could complete. The file's error repeats one failure. The octets of
  each certificate a failure names stay in memory beside it, once for the
  signature however often it is named, and the file's error shares them; they are not in the JSON
  (`VerificationError::certificate_der`). So what the failures of a file hold
  of certificates is at most the octets its signatures hold, however many
  signatures there are, and at most 8 KiB of JSON for each name (measured on
  the contents that write the most, a name of control characters the longest).
  An RDP file has one failure, the first
  (POLICY-002). The octets are those rssig reads: an MSIX/AppX signature may
  be compressed in the file, and is at most 4 MiB expanded, a bundle's and
  its packages' together
  ([APPX-001](appx-decisions.md#appx-001-a-bundles-signature-parts-expand-to-at-most-4-mib-together)). What a failure
  holds of a CRL is
  [CRL-065](crl.md#crl-065-a-result-lists-each-crl-its-trust-store-held-once-by-sha-256-and-header)'s.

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
- **Note:** PR #294 (PE-T005) made a second PE certificate-table entry
  PE-008's fatal `duplicate_certificate_entry`, so a PE file has one primary.
  The case whose failing primary was the first of two entries was removed with
  its fixture; an RDP case whose signature fails (`malformed_cms`, a nested
  signature) still pins a failing primary's outcomes under `any`. The case of
  a fatal error that lists no outcome read a second entry with a nonzero byte
  after its DER object under `any`; it now reads `limit-reports-65.exe` under
  `all`, whose `resource_limit_exceeded` comes after 32 signatures verified,
  so it still pins a fatal error with no outcomes, now one that follows
  checked signatures.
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
  - Written choice (TSA-T008), by analogy with docs/architecture.md's "Any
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
    naming, plumbing and JSON, and docs/architecture.md's "Any integrity-only or
    revocation-disabled mode must be explicit and reflected in JSON". The
    flag is named as an allowance, like `--allow-sha1`, since it relaxes a
    rule; it is the long name of what it allows, as the other options are.
- **Unit tests:** `countersignature_content_type_is_allowed_only_by_the_option`
  in `engine/tests/verification_policy.rs`; `legacy_countersignature_content_type`
  in `tests/cli/cms_audit.rs`.

### POLICY-011: Each signature reports whether its path and its revocation were checked

Every signature of a successful `verify` result, a bundle member's
included, carries `chain_trusted`, `true` exactly when a path to a
configured root was validated for it (trusted and revocation-disabled
verification), and `revocation_checked`, `true` exactly when revocation on
that path was checked as well (trusted verification). `trust` is present exactly when `chain_trusted` is `true`, and
its `revocation.status` is `not_checked` under `--no-revocation`. These
members tell the modes apart, as the
[state table](compatibility.md#verification-states) shows. A library caller
with a `Logger` is also warned, at `configuration`, when integrity-only or
revocation-disabled verification starts.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written choice, after docs/architecture.md's "Any integrity-only or
    revocation-disabled mode must be explicit and reflected in JSON": the
    members are on each signature, though a run has one mode, so a reader
    of one signature needs nothing else. Neither reference has an
    equivalent; each returns a verdict, not a report.
- **Unit tests:** `policy_modes_are_explicit_in_serialized_results`,
  `a_bundle_members_signatures_report_the_mode` and
  `a_crl_supplied_without_revocation_decides_nothing` in
  `tests/cli/policy.rs`; `the_documented_verification_states_match_the_output`
  in `tests/cli/compatibility.rs`; `integrity_only_is_explicit_and_cannot_claim_revocation`
  in `engine/tests/verification_policy.rs`;
  `logger_observes_success_without_changing_the_report` (integrity-only) and
  `logger_reports_weakened_policies` (revocation disabled) in
  `engine/tests/logging.rs`.
