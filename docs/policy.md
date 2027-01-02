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
- The count of reports, the other limits and the nesting depth are `LIMIT-`.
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
on the command line, until presets bundle them** (POLICY-T011;
[ARCH-006](architecture-decisions.md#arch-006-each-feature-only-legacy-signatures-carry-has-an-option-of-its-own-and-no-default-changes-for-one)).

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
  `PKIXParameters` default that Bouncy Castle's validator reads, and
  Microsoft and RFC 3161 for the revocation check of a TSA's chain.

## Order

Entries are numbered from most to least important, in tiers like those of
[CRL decisions](crl.md#order): fail-open, availability, result diagnostics,
the last also covering members of accepted results.
A new entry takes the next free number.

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
| [POLICY-002](#policy-002-a-bundles-package-binds-to-the-bundle-by-a-signing-certificate-that-verified-on-both-sides) | A bundle's package binds to the bundle by a signing certificate that verified on both sides | Decided | acceptance |
| [POLICY-003](#policy-003-a-result-names-the-signature-policy-and-every-signatures-outcome) | A result names the signature policy and every signature's outcome | Decided | diagnostics |
| [POLICY-004](#policy-004-a-signatures-failure-comes-with-the-signatures-checked-so-far-and-a-fatal-error-with-none) | A signature's failure comes with the signatures checked so far, and a fatal error with none | Observed | diagnostics |
| [POLICY-005](#policy-005-a-result-reports-whether-the-tsa-eku-had-to-be-critical) | A result reports whether the TSA EKU had to be critical | Observed | diagnostics |
| [POLICY-006](#policy-006-a-result-reports-whether-a-countersignature-could-carry-contenttype-id-data) | A result reports whether a countersignature could carry contentType id-data | Observed | diagnostics |
| [POLICY-007](#policy-007-without-an-option-verification-builds-a-path-to-a-configured-root-and-checks-revocation) | Without an option, verification builds a path to a configured root and checks revocation | Observed | acceptance |
| [POLICY-008](#policy-008-revocation-disabled-verification-still-builds-the-path-and-checks-no-revocation) | Revocation-disabled verification still builds the path, and checks no revocation | Observed | acceptance |
| [POLICY-009](#policy-009-integrity-only-verification-checks-what-needs-no-path-and-builds-none) | Integrity-only verification checks what needs no path, and builds none | Observed | acceptance |
| [POLICY-010](#policy-010-verifying-again-gives-the-same-result) | Verifying again gives the same result | Observed | acceptance |
| [POLICY-011](#policy-011-a-result-reports-whether-paths-and-revocation-were-checked) | A result reports whether paths and revocation were checked | Observed | diagnostics |
| [POLICY-012](#policy-012-each-primary-signature-verifies-on-its-own) | Each primary signature verifies on its own | Decided | acceptance |
| [POLICY-013](#policy-013-under-any-only-a-typed-failure-with-a-signatures-own-code-is-set-aside) | Under `any`, only a typed failure with a signature's own code is set aside | Observed | acceptance |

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
  several primaries (several signers of an RDP file), POLICY-012 applies
  this to each primary on its own, which rejects more.

Under both policies these fail the file and stop verification: a primary
envelope that cannot be framed or parsed (`malformed_cms` at `cms`, where the
nested signatures live) or, in an Authenticode format, that has a version
other than 1 (`malformed_cms` at `cms`, CMS-010) or holds more than one
SignerInfo (`malformed_cms` at `cms`, CMS-017), a container or format
error (a PE certificate table with a second entry among them,
`duplicate_certificate_entry` at `certificate_table`, PE-008), and a limit
that fails the file (`resource_limit_exceeded`, and the nesting limit). Each member of an
MSIX/AppX bundle applies the policy to its own signatures, and every member
must verify. Timestamps are not alternatives (TSA-004).

**Left unread.** Under `any`, what the refusal of a signature leaves unread,
uncounted or unsearched is set aside with it: the rest of its checks and of its
timestamp, and what is nested in it where it is set aside whole or its unsigned
attributes cannot be read. What is nested in any other refused signature is still
checked, and a fatal failure there fails the file. A failure or a limit that only the
unread part would have met does not fail the file, which passes only as above, and
the room it would have used under a limit stays for other signatures and later files.

A change that, under `any`, accepts more only because it refuses a signature, or
refuses it sooner, is listed in its pull request and not asked first. Still asked: a check dropped or
loosened, a fatal failure made a signature's own, skipping what is nested in a
refused signature that is not set aside whole and whose unsigned attributes can be
read, and a path or CRL by which a signature refused today verifies.

- **Status:** Decided
- **Decided by:** owner, PR #72 (POLICY-T001); owner, PR #280 (CMS-T008,
  2026-12-15: several primaries come only from PE certificate-table entries
  and RDP signers, and an Authenticode primary SignedData with more than one
  SignerInfo fails the file, CMS-017); owner, PR #292 (CMS-T010, 2026-12-15:
  an Authenticode primary SignedData whose version is not 1 fails the file,
  CMS-010); owner, PR #294 (PE-T005, 2026-12-15: a PE certificate table
  holds one entry, PE-008, so several primaries come only from RDP signers);
  owner, PR #601 ("Left unread", 2027-01-01: "yes open the pr for the any rule")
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

### POLICY-002: A bundle's package binds to the bundle by a signing certificate that verified on both sides

Under `all`, the signing certificate of the member's primary must be that of
the bundle's primary, each side's one primary
([CMS-017](cms.md#cms-017-an-authenticode-signeddata-holds-one-signerinfo));
a nested signature takes no part, though it must verify (POLICY-001). Under
`any`, at least one verified signature of the member, primary or nested, must
have the signing certificate of a verified signature of the bundle, primary or
nested.

Certificates are compared by the SHA-256 of their DER as rssig re-encodes it,
which is the signer's `sha256` unless the certificate does not re-encode to
itself (PATH-031): one certificate written two ways binds. Only the verified
signatures of `signatures` take part: each verified completely on its own
side, under the caller's options. A certificate only embedded on a side, or whose signature
failed there, never binds.

- **Status:** Decided
- **Decided by:** owner, PR #143 (POLICY-T003, 2026-12-01, option B: under
  `any`, through any verified signer the two sides share; under `all`, the
  primaries decide); owner, PR #269 (POLICY-T007, 2026-12-15, option D: an
  MSIX/AppX signature's primary SignedData holds one SignerInfo, so the
  binding compares one primary a side); owner, PR #280 (CMS-T008, 2026-12-15:
  every Authenticode SignedData holds one, CMS-017's rule)
- **Pins:** acceptance
- **Sources:**
  - Microsoft,
    [Flat bundle app packages](https://learn.microsoft.com/en-us/windows/msix/package/flat-bundles)
    (ms.date 2024-11-19, read 2026-12-15): "each of the app packages (in
    addition to the app bundle) must be signed with the same certificate."
    [Sign an app package using SignTool](https://learn.microsoft.com/en-us/windows/msix/package/sign-app-package-using-signtool)
    (updated 2026-04-20, read 2026-12-01) states no binding rule.
  - relic 02c54d58 `lib/signappx/bundle.go:100` rejects a package whose one
    signer's certificate is not the bundle's, byte for byte, which `all`
    follows. It reads no nested signature, so `any` accepts more, as the owner
    chose. jsign cf5d2ce `APPXFile.java` and osslsigncode 04c9aa7e `appx.c`
    verify no embedded package.
  - Written argument for `any`: a signature that binds passed every check a
    primary passes under `all`, its certificate's subject matching its own
    manifest's Publisher among them.
- **Unit tests:** `a_side_with_nothing_to_bind_has_no_binding_signers` and
  `one_certificate_written_two_ways_binds_alike` in
  `engine/src/verify/appx.rs`.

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
  - The TSA's chain is checked for revocation as the signer's is, which departs
    from Microsoft, [*Windows Authenticode Portable Executable Signature
    Format*](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    v1.0 (March 21, 2008), "Timestamp Processing": "Revocation
    checking is turned off by default for checking the validity of the
    timestamping certificate." The reason is RFC 3161 section 2.2
    ([rfc3161.txt](rfc/rfc3161.txt)): "since the TSA's certificate may have been
    revoked, the status of the certificate SHOULD be checked". It rejects more;
    what a listing of the TSA's own certificate does is TIME-017's.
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
  `--no-revocation` by at least one case whose result, and each bundle
  member's, reports `policy.trust` `roots` and `policy.revocation` `none`
  and lists a signature, every one it lists verified, and, for a bundle,
  lists its members' signatures.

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
judges their certificates (PATH-006, PATH-013, PATH-014, PATH-027, PATH-038 and
PATH-050 say so for their own rules, and all but PATH-027 own the cases that
pin it), though
an embedded certificate is still read by PATH-033 and PATH-034; neither the
EKU and KeyUsage of a signer and its CAs (PATH-007, PATH-008, and RDP-003
for an RDP signer) nor the TSA's EKU and KeyUsage, which TSA-003 judges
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
  `integrity_only_pinning_needs_a_file_rejected_with_a_code` and
  `no_excluded_entry_rejects_a_file_alike_under_integrity_only` in
  `tests/spec.rs`.
- **Note:** that each entry's check still runs in this mode is pinned, for
  every acceptance entry of a format index (`PE-`, `MSI-`, `CAB-`, `NAVX-`, `PS-`, `WSH-`, `RDP-`, `APPX-`), `CMS-`, `ALG-`,
  `TSA-`, `LIMIT-`, `CLI-` and `CAT-`, and for
  TIME-004, PATH-033, PATH-034, PATH-040, PATH-041, PATH-048, PATH-049, PATH-051, POLICY-001, POLICY-002,
  POLICY-010, POLICY-012 and POLICY-013, by
  at least one integrity-only `verify` case. That is a case that names the
  entry, rejecting a file with an error code (the one the entry's other
  `verify` cases reject that file with, if any do) where the entry rejects
  one and verifying where it only accepts, or one of this entry's cases on
  an input the entry's own `verify` cases judge alike, rejecting it with
  the same code where the entry rejects a file, or verifying it where the
  entry only accepts. The rules this mode does not check, the TSA's EKU and
  KeyUsage (TSA-003) and the EKU and KeyUsage of a signer and its CAs
  (PATH-007, PATH-008, RDP-003), are pinned instead, each entry by at least one of
  this entry's cases verifying an input the entry's own `verify` cases
  reject. One case is held per entry, so an entry holding several checks
  may be pinned in this mode through one of them only.
  Six `LIMIT-` entries judge no file in this mode: LIMIT-001 bounds the
  path search, LIMIT-002 the CRL store, LIMIT-008 `parse`, LIMIT-011 the
  signers of CRLs and LIMIT-012 the CRL signatures of a search, none of which this mode runs; LIMIT-006 refuses a 129th file as a command error
  (exit 2), before any file is verified, and bounds a store of roots and
  CRLs this mode takes none of. Nor do two `CLI-` entries, in any mode: CLI-002
  refuses a command and CLI-003 states what a lost output exits with. No diagnostics entry is held,
  since those pin how a failure reads, not that the check runs, and no other
  entry of `PATH-`, `CRL-`, `TIME-`, `TRUST-`, `POLICY-` or `INSPECT-`,
  which judge a path, revocation and CRL retrieval, a certificate's time,
  the trust inputs this mode refuses, the modes themselves, or `parse`.
  `every_check_that_needs_no_path_is_pinned_under_integrity_only` in
  `tests/spec.rs` fails when an entry in that scope, or a new one, has no
  such case, or when an index is added that it neither holds nor excludes;
  `integrity_only_pinning_needs_a_file_rejected_with_a_code` shows what it
  counts (only `verify` cases, since `parse` can judge a file otherwise); and
  `no_excluded_entry_rejects_a_file_alike_under_integrity_only` runs every
  rejecting `verify` case of another excluded or unreached acceptance entry,
  and of TSA-003, PATH-007, PATH-008 and RDP-003, under `--integrity-only` (again, or
  as written if it already runs so) and fails when one still rejects its
  file with the same code, but for one CRL-011 case, which fetches nothing
  for a file whose nested signature fails CMS-001 in every mode (an excluded
  entry that only accepts cannot be told apart so, since a file verifies in
  this mode whether or not its check needs a path, and is held by being
  listed, as POLICY-010 is).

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
of its bytes. The engine keeps no state between verifications, and each
counts its own reports (LIMIT-003). The host limits of a batch are not a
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

### POLICY-012: Each primary signature verifies on its own

Each primary of a file must verify through itself or, under `any`, one of its
nested signatures; a later primary is not an alternative to a failing earlier
one. A primary is the SignerInfo of an envelope a format embeds: the one
SignerInfo of an Authenticode signature
([CMS-017](cms.md#cms-017-an-authenticode-signeddata-holds-one-signerinfo)),
which a PE file holds in the one entry of its certificate table
([PE-008](pe-decisions.md#pe-008-a-certificate-table-holds-one-entry)), or each
signer of an RDP file, which is not Authenticode, may have several and has no
nested signatures. So only an RDP file has several primaries.

- **Status:** Decided
- **Decided by:** references agree; owner, PR #280 (CMS-T008, 2026-12-15:
  every Authenticode SignedData holds one SignerInfo, RDP excluded); owner,
  PR #294 (PE-T005, 2026-12-15: a PE certificate table holds one entry, so
  only RDP signers make several primaries)
- **Pins:** acceptance
- **Sources:**
  - The signers of one SignedData are a CMS question. OpenSSL 3a3f1356
    `CMS_verify` requires every SignerInfo to verify unless the caller asks
    for a partial result: it finds each one's certificate
    (`crypto/cms/cms_smime.c:396-413`), verifies that certificate
    (`:435-446`), the signature over the signed attributes (`:450-475`) and
    the content digest (`:541-552`).
  - Bouncy Castle e03fee0b `CMSSignedData.verifySignatures` returns false at
    the first SignerInformation that does not verify
    (`pkix/src/main/java/org/bouncycastle/cms/CMSSignedData.java:516-544`).
  - Accepting a file through a later signer when an earlier one fails would
    accept what both reject.

### POLICY-013: Under `any`, only a typed failure with a signature's own code is set aside

Under `any`, a failure is one signature's own, and the others are still
checked, only when it has a typed layer and a code that is a signature's own.
One exhaustive match over `ErrorCode` in `engine/src/verify/authenticode.rs`
(`own_failure`) places every code. An error with no typed layer, or a code not
placed as a signature's own, fails the file.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written choice: failing the file on an untyped error or an unplaced code
    keeps `any` fail-closed as codes are added.
  - The path builder's own per-search limits (`MaximumPathBuildCallsExceeded`
    and the like, LIMIT-001) end one signature's path search and are its
    `certificate_chain_invalid`, set aside like any path failure. The 65th report
    (LIMIT-003), a ninth CRL signer (LIMIT-011), a CRL signature check past
    1,024 (LIMIT-012) and a certificate past its own limits (PATH-041) are
    `resource_limit_exceeded`, which POLICY-001 makes fatal.
  - The parser's inspection limit (`InspectionLimit`) is raised only by the
    `parse` command's CMS inspector, which verification never calls.
  - An MSIX/AppX signature whose digest algorithm differs from the block map's
    is `invalid_appx` (`engine/src/appx.rs`), a container code, and so fails
    the file, though the defect is that signature's own. A code of its own
    would move results under `all` (POLICY-T004).
- **Unit tests:** `container_and_limit_codes_are_never_a_signatures_own_failure`
  and `an_untyped_error_is_never_set_aside` in
  `engine/src/verify/authenticode.rs`;
  `page_hashes_of_headers_over_a_page_fail_the_file_under_any` and
  `set_aside_signers_are_charged_to_the_reports_budget` in
  `engine/src/tests/signature_policy.rs`;
  `only_the_parse_command_uses_the_cms_inspector` in `tests/repository.rs`.

## Tier 3: result diagnostics

### POLICY-003: A result names the signature policy and every signature's outcome

A verification result names the policy in `policy.signatures` (`all` or
`any`) and lists in `signatures` one entry per signature, verified and
failed, in file order: its `nested_depth`, the position in the list of the
signature whose attribute carries it (`parent`, absent for a primary),
`verified`, and, when it failed, its own `error`. Each signature has its own
result in the one list: an accepted file's answer has it, and a rejected
file's has it beside `error` (POLICY-004), where a verified entry is
`verified`, `nested_depth` and `parent` alone. In the library
`Verification::signatures` and `Rejection::signatures` give it, and
`Signature::result` each one's own. A bundle member's result names its own. Under `all` the file's
error is the first failure in file order, primary first and then its nested
signatures. Under `any`, when a primary and all its nested signatures fail,
the file's error is that primary's own failure, so a later parsing failure
never masks an earlier cryptographic one.

- **Status:** Decided
- **Decided by:** owner, PR #72 (POLICY-T001)
- **Pins:** diagnostics
- **Sources:**
  - Microsoft `WINTRUST_SIGNATURE_SETTINGS`: `dwVerifiedSigIndex` reports the
    signature used; `signatures` reports every signature instead.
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
  named as any other. A failure names one certificate at most three times: as
  `certificate`, as `affected_certificate`, and in one of `certificates_without_crl`,
  `certificates_with_expired_crl` and `certificates_with_replaceable_crl`,
  never in two, as a certificate's CRLs are judged alike on every path a
  source could complete. The file's error repeats one failure. The octets of
  each certificate a failure names stay in memory beside it, once for the
  signature however often it is named, and the file's error shares them; they are not in the JSON
  (`VerificationError::certificate` and the accessors beside it). So what the failures of a file hold
  of certificates is at most the octets its signatures hold, however many
  signatures there are, and at most 8 KiB of JSON for each name (measured on
  the contents that write the most, a name of control characters the longest).
  An RDP file has one failure, the first
  (POLICY-012). The octets are those rssig reads: an MSIX/AppX signature may
  be compressed in the file, and is at most 4 MiB expanded, a bundle's and
  its packages' together
  ([APPX-014](appx-decisions.md#appx-014-a-bundles-signature-parts-expand-to-at-most-4-mib-together)). What a failure
  holds of a CRL is
  [CRL-098](crl.md#crl-098-an-error-names-a-crl-by-its-sha-256-issuer-and-dates)'s and [CRL-099](crl.md#crl-099-a-revocation-error-lists-the-first-16-entries-that-list-the-certificate)'s.

### POLICY-004: A signature's failure comes with the signatures checked so far, and a fatal error with none

A rejected file's result whose `error` is one signature's failure has,
beside `error`, the `signatures` checked until verification stopped
(`Rejection::signatures` in the library): under `all` they end at the failing
signature. A fatal error (POLICY-001, POLICY-013) comes with no `signatures`
(the library's list is empty), except under `any` when the current
primary has failed and none of its nested signatures has verified yet: then
the file's error is that primary's failure with the list, and the fatal
error is the `error` of the signature it stopped. Either result names the
signature policy in `policy.signatures`, as every result of a verification
does. An error from a bundle member comes with the member's own signatures;
the file's error adds `details.bundle_package`,
which the errors in the list, as the member reported them, do not. Two
errors are no signature's failure and come with the signatures, all checked by
then: the `appx_publisher_mismatch` of a package that does not bind to its
bundle (POLICY-002) with the bundle's own, where it names the package in
`details.file_name` and has no `details.bundle_package`; and the error at `catalog`
or `page_hashes` of a file that a catalog which verifies does not list
([CAT-008](cat-decisions.md#cat-008-only-the-list-of-a-verified-signature-lists-a-file)) with the catalog's. Under
`--fetch-crls`, an error rewritten as `crl_fetch_aborted` keeps the list, and
so does the failure that ends retrieval before any request (CRL-011), which
under `any` is the first signature that failed in file order, or the
catalog's refusal of the file.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written choice: under `all` nothing after the first failure is checked,
    so no outcome can be listed for it; a fatal error is no signature's
    failure. Once a nested signature has verified, the primary's failure no
    longer decides the file, so the fatal error is reported.
  - Written choice (POLICY-T008): a binding compares the signatures that
    verified, so its failure says which those are. CRL retrieval does not read
    the list of a binding's, as it does a catalog's (CAT-008), so what is asked and accepted is as without it (POLICY-T016).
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
  `engine/src/tests/signature_policy.rs`;
  `a_bundles_signatures_beside_a_binding_mismatch_ask_about_nothing` in
  `engine/src/retrieval.rs`.

### POLICY-005: A result reports whether the TSA EKU had to be critical

A result's `policy` carries `require_critical_tsa_eku`: `true` when
TSA-003's critical-TSA-EKU policy was in force (`--require-critical-tsa-eku`), so that any
TSA certificate the verification judged had to carry a critical extKeyUsage,
and `false` otherwise. It is the requirement in force, not a claim that a
timestamp was present: a trusted run with the flag reports `true` for a file
with no timestamp. Integrity-only verification judges no TSA certificate, so
no requirement is in force and it reports `false` even when a library caller
set `VerifyOptions::require_critical_tsa_eku`, as `policy.revocation` stays
`none` there whatever `check_revocation` says. A rejected file's result has
a `policy` and the member too; a TSA EKU failure names what it failed in
`details.reason` (TSA-009).

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written choice (TSA-T008), by analogy with docs/architecture.md's "Any
    integrity-only or revocation-disabled mode must be explicit and
    reflected in JSON": a consumer reading an accepted result can tell
    whether its timestamp had to meet RFC 3161's critical requirement or
    only rssig's default. It sits beside `signatures` (POLICY-003) in the
    result's `policy`, and reports the requirement in force, not the option given.
- **Unit tests:** `constructors_leave_the_critical_tsa_eku_off_and_the_bundle_reports_it`
  in `engine/tests/verification_policy.rs`; `tsa_strict_good` and
  `tsa_strict_good_counter` in `tests/cli/timestamp_structure.rs`;
  `rdp_reports_the_critical_tsa_eku_requirement` in `tests/cli/rdp.rs`.

### POLICY-006: A result reports whether a countersignature could carry contentType id-data

A result's `policy` carries `allow_countersignature_content_type`:
`true` when the option `--allow-countersignature-content-type`
(`VerifyOptions::allow_countersignature_content_type`) was in force, under
which a legacy Authenticode countersignature may carry a signed contentType of
id-data (CMS-006), and `false` otherwise, the default,
under which any contentType in a countersignature fails. Like POLICY-005 it is
the requirement in force, not a claim that a countersignature was present, and
it is reported in integrity-only verification too, since the rule is a CMS one,
not a trust one. An RDP signature's result always reports `false`: the
allowance does not reach RDP countersignatures. A rejected file's result has
a `policy` and the member too; a countersignature's contentType failure names
what it failed in `details.reason` (CMS-026).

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
  in `tests/cli/cms_audit.rs`;
  `a_rejected_rdp_files_policy_has_no_allowance_whichever_function_judged_it`
  in `engine/src/tests/answer_bounds.rs`.

### POLICY-011: A result reports whether paths and revocation were checked

A result's `policy`, a bundle member's included, carries `trust`, `roots`
exactly when a path to a configured root is validated for each signature
(trusted and revocation-disabled verification) and `none` otherwise, and
`revocation`, `crl` exactly when revocation on that path is checked as well
(trusted verification) and `none` otherwise. Under `none` the file's
`warnings` say so too, `trust_not_checked` and then `revocation_not_checked`,
on an accepted file's result and on a rejected one's. The check of the whole
input before the first CRL request (CRL-011) has no revocation, so a file it
rejects has `revocation` `none` and the warning, though revocation was asked
for. A verified signature of
an accepted file has `path` and `time` exactly when `policy.trust` is `roots`;
in the library `CertificatePath::revocation` gives the path's status,
`not_checked` under `--no-revocation`. These
members tell the modes apart, as the
[state table](compatibility.md#verification-states) shows. A library caller
with a `Logger` is also warned, at `configuration`, when integrity-only or
revocation-disabled verification starts.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written choice, after docs/architecture.md's "Any integrity-only or
    revocation-disabled mode must be explicit and reflected in JSON": a
    verification has one mode, so the members stand once, in the result's
    `policy`, and no signature repeats them; the warnings put what the mode
    left unchecked where a reader looks for what qualifies an answer.
    Neither reference has an equivalent; each returns a verdict, not a
    report.
- **Unit tests:** `policy_modes_are_explicit_in_serialized_results`,
  `a_bundle_members_signatures_report_the_mode` and
  `a_crl_supplied_without_revocation_decides_nothing` in
  `tests/cli/policy.rs`; `the_documented_verification_states_match_the_output`
  in `tests/cli/compatibility.rs`; `integrity_only_is_explicit_and_cannot_claim_revocation`
  in `engine/tests/verification_policy.rs`;
  `logger_observes_success_without_changing_the_report` (integrity-only) and
  `logger_reports_weakened_policies` (revocation disabled) in
  `engine/tests/logging.rs`;
  `crl_retrieval_asks_nothing_while_a_signature_fails_under_either_policy` in
  `engine/src/tests/signature_policy.rs` (the check before a request).
