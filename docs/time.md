# Validation-time decisions

Numbered decisions that answer one question: **at which instant are
certificates checked?** The validation time, a timestamp's signing time,
lifetime signing and the validity boundaries, and how a failure at that
instant ranks against other failures. Whether a timestamp token can be trusted
at all is a [timestamp token decision](tsa.md); see [which
index](decisions.md#which-index). The entry format is defined in [Decision
indexes](decisions.md); the rules are explained in [validation
time](validation-time.md), and the review history is in
PR #43 (TIME-T001) and PR #96 (TIME-T002).

TIME-003 and TIME-004 check a timestamp's time, but against certificate
validity and the validation time, so they belong here rather than to the
token decisions.

## Order

Entries are numbered from most to least important, in the tiers used by
[CRL decisions](crl.md#order); within a tier, Decided entries come before
Observed ones. A new entry takes the next free number.

1. **Fail-open:** a broken rule could accept a certificate outside its
   validity at the time that matters.
2. **Availability:** a broken rule would reject a valid file.
3. **Result diagnostics:** which error code or details are reported; both
   outcomes reject.

## Index

| ID | Decision | Status | Pins |
|---|---|---|---|
| [TIME-001](#time-001-a-lifetime-signing-signer-is-validated-at-the-validation-time) | A lifetime-signing signer is validated at the validation time | Decided | acceptance |
| [TIME-002](#time-002-a-lifetime-signers-chain-must-be-valid-at-the-signing-time) | A lifetime signer's chain must be valid at the signing time | Decided | acceptance |
| [TIME-003](#time-003-a-timestamped-signers-chain-is-validated-at-the-signing-time) | A timestamped signer's chain is validated at the signing time | Decided | acceptance |
| [TIME-004](#time-004-a-timestamp-after-the-validation-time-is-rejected) | A timestamp after the validation time is rejected | Decided | acceptance |
| [TIME-005](#time-005-a-fractional-timestamp-is-compared-exactly-with-validity) | A fractional timestamp is compared exactly with validity | Decided | acceptance |
| [TIME-006](#time-006-an-untimestamped-signer-is-validated-at-the-validation-time-inclusive-at-whole-seconds) | An untimestamped signer is validated at the validation time, inclusive at whole seconds | Decided | acceptance |
| [TIME-007](#time-007-a-lifetime-path-is-still-revocation-checked-at-the-validation-time) | A lifetime path is still revocation-checked at the validation time | Decided | acceptance |
| [TIME-008](#time-008-path-building-skips-an-intermediate-issued-after-the-signing-time) | Path building skips an intermediate issued after the signing time | Decided | acceptance |
| [TIME-009](#time-009-the-signing-time-rejection-ranks-as-a-validity-error) | The signing-time rejection ranks as a validity error | Decided | diagnostics |
| [TIME-010](#time-010-a-revocation-on-the-same-path-is-reported-before-an-intermediates-signing-time-check) | A revocation on the same path is reported before an intermediate's signing-time check | Decided | diagnostics |
| [TIME-011](#time-011-lifetime-signing-validity-outranks-revocation-on-another-path) | Lifetime-signing validity outranks revocation on another path | Decided | diagnostics |
| [TIME-012](#time-012-crl-failures-on-the-tsas-chain-are-reported-before-the-signing-time-check) | CRL failures on the TSA's chain are reported before the signing-time check | Decided | diagnostics |
| [TIME-013](#time-013-validity-failure-details-name-the-failing-certificate-or-the-signer) | Validity failure details name the failing certificate or the signer | Decided | diagnostics |
| [TIME-014](#time-014-the-fractional-expiry-rejection-is-reported-last-on-its-path) | The fractional-expiry rejection is reported last on its path | Observed | diagnostics |
| [TIME-015](#time-015-a-signer-revoked-after-its-timestamp-for-a-reason-that-states-no-compromise-stays-valid) | A signer revoked after its timestamp for a reason that states no compromise stays valid | Decided | acceptance |
| [TIME-016](#time-016-an-accepted-result-names-the-newest-listing-time-015-discounted) | An accepted result names the newest listing TIME-015 discounted | Observed | diagnostics |
| [TIME-017](#time-017-a-tsa-revoked-after-its-tokens-time-for-a-reason-rfc-3161-keeps-stays-valid) | A TSA revoked after its token's time for a reason RFC 3161 keeps stays valid | Decided | acceptance |

## Tier 1: fail-open

### TIME-001: A lifetime-signing signer is validated at the validation time

A signer whose ExtendedKeyUsage contains lifetime signing
(`1.3.6.1.4.1.311.10.3.13`) has its selected path validated at the validation
time, not at the timestamp time, so a valid RFC 3161 or PKCS#9 timestamp does
not extend an expired lifetime signer. Only the leaf's EKU counts. The rule
applies in the shared trust path: primary and nested signatures, every
format, and RDP signers.

- **Status:** Decided
- **Decided by:** Microsoft documents, for an Authenticode signer's own
  certificate; written choice, PR #43 (TIME-T001), for its intermediates and
  for RDP signers
- **Pins:** acceptance
- **Sources:**
  - Microsoft, [*Windows Authenticode Portable Executable Signature
    Format*](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    v1.0 (March 21, 2008), "Timestamp Processing with Lifetime
    Signing Semantics": with the lifetime signer OID beside the code signing
    one, "the signature becomes invalid when the publisher's signing
    certificate expires, even if the signature is timestamped."
  - Microsoft, [WINTRUST_DATA
    structure](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data)
    (2018-12-05): `WTD_LIFETIME_SIGNING_FLAG` asks the same for any signer.
    rssig has no such option.
  - Written argument: both name the signing certificate alone. The timestamp
    does not extend this signer's validity, so its whole path is judged as
    an untimestamped one's is (TIME-006), which rejects more. An RDP signer's
    EKU states the same wish, whatever usage stands beside it.

### TIME-002: A lifetime signer's chain must be valid at the signing time

When a timestamp is present, the lifetime signer's leaf and every
intermediate on the selected path must also have notBefore at or before the
signing time (the inclusive boundary of TIME-006). The result is
`certificate_not_yet_valid` ("lifetime-signing certificate was not valid at
the signing time").

- **Status:** Decided
- **Decided by:** written choice, PR #43 (TIME-T001), which for the signer's
  own certificate is RFC 3161 Appendix B's bound
- **Pins:** acceptance
- **Sources:**
  - Microsoft, [*Windows Authenticode Portable Executable Signature
    Format*](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    v1.0 (March 21, 2008), "Timestamp Processing": a timestamp made
    "During the validity period of the signing certificate" extends the
    signature's lifetime, but not a lifetime signer's. Neither there nor for a
    lifetime signer does it say that one made before that period fails a signer
    valid now, so rssig rejects more than it documents.
  - RFC 3161 Appendix B step 4 ([rfc3161.txt](rfc/rfc3161.txt)), an example of
    use: "The date/time indicated by the TSA MUST be within the validity period
    of the signer's certificate." It does not name the intermediates.
  - Written argument: a timestamp must not claim a signature predates its
    certificate. This is a consistency check on an unsigned attribute, not a
    trust boundary: removing the timestamp leaves an untimestamped signature
    (TIME-001).

### TIME-003: A timestamped signer's chain is validated at the signing time

For a signer without the lifetime EKU, a valid timestamp moves chain
validation to its `signing_time`: an expired signer remains trusted, and a
certificate that was not valid at that time is rejected. The TSA chain is
validated at the signing time too. A timestamp whose signing time is before
the signer's notBefore is `certificate_not_yet_valid`, the same consistency
check as for a lifetime signer (TIME-002).

- **Status:** Decided
- **Decided by:** Microsoft documents, for a signer expired since; written
  choice, PR #43 (TIME-T001), for the notBefore check, the intermediates and
  the TSA chain
- **Pins:** acceptance
- **Sources:**
  - Microsoft, [*Windows Authenticode Portable Executable Signature
    Format*](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    v1.0 (March 21, 2008), "Timestamp Processing": a timestamp made
    "During the validity period of the signing certificate" extends the
    signature's lifetime "indefinitely".
  - The notBefore check is TIME-002's, with its sources and its departure.
  - The intermediates: written argument. The lifetime would otherwise end
    with the first CA to expire. rssig accepts more here than `CERT_CHAIN_TIMESTAMP_TIME` of
    Microsoft's CertGetCertificateChain (TIME-015 cites it), which checks CA
    certificates at the current time, and rejects a CA issued after the signing
    time, which that flag lets pass; no page read says that WinVerifyTrust
    sets it.
  - The TSA chain: the references differ. OpenSSL sets no time for it
    (`ts_verify_cert`, `crypto/ts/ts_rsp_verify.c:196-221`), so by default an
    expired TSA certificate fails. Bouncy Castle checks the TSA certificate,
    and no path, at genTime (`tsp/TimeStampToken.java:412`) or at a
    countersignature's signingTime (`cms/SignerInformation.java:650-662`).
    rssig follows Bouncy Castle's instant for the whole chain, or a timestamp
    would stop extending a signature once its TSA expired.

### TIME-004: A timestamp after the validation time is rejected

A `signing_time` equal to the validation time is accepted; any nonzero
fraction in that second, or a later second, is `timestamp_in_future`. Only an
RFC 3161 token's genTime can have a fraction: a countersignature whose
signingTime has one is `invalid_timestamp`
([TSA-005](tsa.md#tsa-005-tstinfo-must-follow-the-rfc-3161-profile-exactly)).

- **Status:** Decided
- **Decided by:** written argument
- **Pins:** acceptance
- **Sources:**
  - A timestamp from the future cannot be evidence of when the signature
    existed; the validation time is the latest instant rssig can vouch for.
  - rssig rejects more than both references, which never compare the two times:
    OpenSSL's `int_ts_RESP_verify_token` (`crypto/ts/ts_rsp_verify.c:324-380`)
    does not read genTime, and Bouncy Castle's `TimeStampToken.validate`
    (`tsp/TimeStampToken.java:352-441`) compares it with the TSA certificate's
    validity alone.

### TIME-005: A fractional timestamp is compared exactly with validity

A fractional signing time is compared exactly with the inclusive validity of
TIME-006: the leaf and intermediates of the path that verifies must have
notBefore at or before it and notAfter at or after it. So `notAfter` itself is valid and
`notAfter + .5` is `certificate_expired`; `notBefore + .5` is valid and
`notBefore - 1 + .5` is `certificate_not_yet_valid`. Exact decimal digits are
kept; no floating point is used. The comparison runs inside path building,
for the signer's path and the TSA's: an issuer that expires within the
timestamp's whole second is rejected as a candidate and another issuer with
the same subject and key that is valid at the fractional time is used,
wherever each is embedded. The anchor a path ends at is not compared with
the fraction; an embedded certificate used as an intermediate is.

- **Status:** Decided
- **Decided by:** written choice, PR #43 (TIME-T001); checked in path
  building by owner, PR #109 (TIME-T005)
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.1.2.5 (validity is inclusive of notBefore and
    notAfter), applied to RFC 3161 `genTime` fractions.
  - Validity counts while an issuer is chosen. OpenSSL
    `crypto/x509/x509_vfy.c:411-415` (`get0_best_issuer_sk`: "Prefer the
    first match with suitable validity period or latest expiration"), at
    whole seconds only (`ossl_x509_check_cert_time`, `x509_vfy.c:2503-2540`):
    it has no fractional verification time. Bouncy Castle
    `PKIXCertPathBuilderSpi.java:209` validates each candidate path and
    `:253-262` tries the next issuer when it fails; `cert.checkValidity`
    (`RFC3280CertPathUtilities.java:1292`) compares a `Date`, which carries
    milliseconds. Read at the pinned commits; neither library was run.
- **Unit tests:** `fractional_expiry::the_signer_and_every_intermediate_are_compared_with_the_fraction`
  (`engine/src/trust/path_check/tests/fractional_expiry.rs`); a case whose root expires within the timestamp's
  second, and which verifies, pins that the path's anchor is left out.
- **Note:** before PR #109 the comparison ran after path selection, so a
  file whose first embedded issuer expired within the timestamp's second was
  rejected although a valid same-key issuer was embedded, and verified with
  the two in the other order. Which failure is reported when a path fails
  this comparison and something else is TIME-014.

### TIME-006: An untimestamped signer is validated at the validation time, inclusive at whole seconds

A signer without a timestamp has its chain validated at the validation time. A
certificate is valid from notBefore to notAfter, both inclusive at whole
seconds.

- **Status:** Decided
- **Decided by:** written argument
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.1.2.5: notBefore and notAfter are inclusive.

### TIME-007: A lifetime path is still revocation-checked at the validation time

Lifetime signing changes only the validity time. A path through an
intermediate needs that intermediate's CRL (otherwise `revocation_unknown`),
and a revoked leaf is rejected even when another path would verify.
Revocation is judged with the CRLs current at the validation time; for any
certificate but the timestamped signer's own and a TSA's own, a current
listing revokes whatever its revocationDate. The signer's own listing dated
after the signing time is TIME-015, and a TSA's own listing dated after its
token's time is [TIME-017](#time-017-a-tsa-revoked-after-its-tokens-time-for-a-reason-rfc-3161-keeps-stays-valid).

- **Status:** Decided
- **Decided by:** written choice, PR #43; kept as a decision in TIME-T002;
  narrowed by TIME-T012 (owner, 2026-12-15, PR #282) to leave the
  timestamped signer's discounted listings to TIME-015, and by TSA-T013
  (owner, 2026-12-15, PR #282; PR #295) to leave a TSA's own discounted
  listings to TIME-017
- **Pins:** acceptance
- **Sources:**
  - docs/architecture.md, "Constraints": fail closed for unknown revocation status; CRL-001.
  - The references differ on a certificate that has expired since: OpenSSL uses a current CRL for it, as rssig does.
    Bouncy Castle e03fee0b sets aside a CRL whose thisUpdate is not before the certificate's notAfter
    (`pkix/.../PKIXCRLUtil.java:71`), so such a signer has no status there (run, `make references`).

### TIME-015: A signer revoked after its timestamp for a reason that states no compromise stays valid

A CRL listing of a timestamped signer's own certificate does not revoke it
when every entry of that CRL for the certificate is dated after the signing
time and gives a reason that states the key was not compromised:
affiliationChanged (3), superseded (4) or cessationOfOperation (5). An entry
is dated after the signing time when its revocationDate, and its
invalidityDate if it has one, are both later than the signing time, and
neither is later than the thisUpdate of the CRL that lists it (a CRL cannot
attest a revocation it dates after its own issue); an entry at the signing
time revokes. Revocation dates are whole seconds, so a
fractional signing time compares as its whole second. An entry is read only
for its revocationDate, one reasonCode and at most one invalidityDate, none
of them critical; an entry with a repeated one, or with any other critical
extension, revokes, and nothing in a CRL with a critical extension on any
entry is discounted, as CRL-016 releases nothing from such a CRL. The listings are discounted only when every listing of the
certificate that counts (in any current, covering, authenticated CRL, one that
another certified key of the issuer signed included, [CRL-007](crl.md#crl-007-a-crl-may-be-signed-by-any-certified-key-of-the-certificates-issuer),
whatever its age) qualifies and each such CRL is itself usable; then those
CRLs are read as not listing the certificate, and the deciding CRL is chosen
as before (CRL-016, CRL-059) and clears it, unless another key signed it and
CRL-079 keeps it from clearing. Any other listing keeps them all
counting, an older keyCompromise listing or one in a CRL the reader rejects
included, so the certificate is revoked as before TIME-015; so is a listing
rssig cannot read, in a CRL of the issuer's name that cannot be authenticated
under this path's key (forged, of an unsupported algorithm, or signed by
another key or certificate not known to be a certified signer of the issuer,
CRL-007, CRL-018) or in a current body a source returned that did not load
(CRL-061), whatever its age. A CRL of another certified key that is expired or
not yet valid is such a CRL beside a usable one of the issuer's own key, as its
signer is not looked for (CRL-079). A CRL is not such a one when it spells the
issuer's name otherwise (CRL-041) and its authorityKeyIdentifier does not claim
the issuer. An authenticated, current listing it would not discount, in a CRL
whose scope does not cover the certificate or cannot be read, keeps them
counting too. When the
listings are not discounted, the revocation names the newest
listing that revokes, one TIME-015 would have discounted only when no other
listing that counts, of any age at least the deciding CRL's, revokes. Every other
listing revokes whatever its date: no reasonCode, unspecified,
keyCompromise, cACompromise, aACompromise, certificateHold and
privilegeWithdrawn. The rule holds for a
signer with or without the lifetime EKU (with it, the certificate must still
be valid at the validation time, TIME-001), for RFC 3161 and PKCS#9
timestamps, and in the shared trust path, so for nested signatures and RDP
signers too. An untimestamped signer and intermediates, the TSA's included,
are judged as before: any current listing revokes them (TIME-007). A TSA's own
certificate is read by this rule against its token's time, with
unspecified read by date too
([TIME-017](#time-017-a-tsa-revoked-after-its-tokens-time-for-a-reason-rfc-3161-keeps-stays-valid)).

- **Status:** Decided
- **Decided by:** owner, PR #282 (2026-12-15, in the Claude conversation,
  TIME-T012): the reason-aware option. Microsoft documents a wider rule
  (any revocation dated after the timestamp); rssig departs from it where the
  CA does not state that the key was not compromised, and fails closed there.
  The TSA's own certificate follows it by TIME-017 (TSA-T013).
- **Pins:** acceptance
- **Sources:**
  - Microsoft, *Windows Authenticode Portable Executable Signature Format*
    v1.0 (March 21, 2008),
    https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx,
    Introduction: "The timestamp extends the lifetime of the signature when a
    signing certificate expires or is later revoked." Timestamp Processing:
    "timestamping an Authenticode signature extends the lifetime of the
    signature indefinitely, as long as that signature was timestamped, both:
    During the validity period of the signing certificate. Before the
    certificate revocation date, if applicable." Timestamp Processing with
    Lifetime Signing Semantics: "If a publisher revokes a code signing
    certificate that contains the lifetime signer OID [...] WinVerifyTrust
    reports the signature as valid if both of the following conditions are
    met: The signature was timestamped before the revocation date. The
    signing certificate is still within its validity period." The document
    names no reason code.
  - Microsoft, "Time Stamping Authenticode Signatures",
    https://learn.microsoft.com/en-us/windows/win32/seccrypto/time-stamping-authenticode-signatures
    (ms.date 2026-07-16): the countersignature "allows for signatures to be
    verified even after the signing certificate has expired or been revoked."
  - Microsoft, "CertGetCertificateChain function",
    https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certgetcertificatechain
    (ms.date 2024-07-19): with `CERT_CHAIN_TIMESTAMP_TIME`, the time stamp time
    determines "whether the end certificate was time valid. [...] All other
    certification authority (CA) and root certificates in the chain are
    checked by using current time". So the rule covers the signer's own
    certificate only. No Microsoft page read (WINTRUST_DATA,
    CERT_REVOCATION_PARA, CERT_REVOCATION_STATUS, CertVerifyRevocation) makes
    the reason code change the result; all were read on 2026-12-15.
  - RFC 3161 section 1 and Appendix B step 6: "Should the certificate be
    revoked, then the date/time of revocation shall be later than the
    date/time indicated by the TSA." Section 4 item 1, for the TSA's own
    certificate, keeps tokens made before the revocation valid only for
    unspecified, affiliationChanged, superseded and cessationOfOperation.
    RFC 5280 section 5.3.2: the invalidityDate "may be earlier than the
    revocation date", so the earlier of the two is compared.
  - Bouncy Castle `prov/src/main/java/org/bouncycastle/jce/provider/CertPathValidatorUtilities.java:853`
    and `core/src/main/java/org/bouncycastle/asn1/x509/PKIXCRLValidator.java:344-352`
    (`isRevocationEffective`): with the PKIX validity date set to the
    signing time, an entry dated after it does not revoke unless its reason is
    unspecified (or absent or unknown, `jce/provider/CertStatus.java:37-57`),
    keyCompromise, cACompromise or aACompromise. It applies that to every
    certificate on the path and also reads certificateHold and
    privilegeWithdrawn by date; rssig keeps those two revoking and the rule to
    the signer, as Microsoft documents. It ignores invalidityDate.
  - OpenSSL cannot express the rule: `cert_crl` (`crypto/x509/x509_vfy.c:2327-2352`)
    revokes on any entry but removeFromCRL, whatever its revocationDate and
    reasonCode, and with the verification time set to the signing time a CRL
    issued later is `X509_V_ERR_CRL_NOT_YET_VALID` (`:1568-1571`). The
    references differ; the owner chose the reasons Bouncy Castle and RFC 3161
    section 4 both read by date.
  - CA/Browser Forum Code Signing Baseline Requirements v3.11.0, sections
    4.9.1 and 4.9.6: for a key compromise the CA "SHALL set a historic date
    as revocationDate if deemed appropriate", and software "should continue
    to treat objects containing a timestamp dated before the revocation date
    as valid". rssig does not rely on that backdating: a compromise reason,
    or none, revokes whatever the date.
- **Unit tests:** `listed_after_signing_reads_every_reason_and_both_dates`,
  `an_older_listing_of_another_key_counts_for_a_timestamped_signer`
  and `a_listing_after_the_signing_time_clears_and_is_named`
  (`engine/src/trust/revocation/tests.rs`);
  `a_listing_after_the_signing_time_is_discounted_whichever_key_signed_it`
  (`engine/src/trust/crl_signer/tests.rs`); `revoked_after_signing_crls_are_dated_against_their_files`
  (`engine/src/tests/validation_time.rs`), which checks every entry of each
  CRL, those that list the certificate twice included;
  `time_015_and_time_017_read_every_entry_of_a_certificate_listed_twice`
  (`tests/cli/validation_time.rs`): a CRL that lists the signer twice
  (CRL-064) is discounted only when both entries qualify, and one
  keyCompromise entry revokes in either order.
  In `engine/src/trust/crosscheck/tests.rs`, that the cross-check catches a
  discount each condition across CRLs forbids:
  `a_discount_beside_a_listing_that_does_not_qualify_is_caught`,
  `a_discount_beside_a_listing_out_of_scope_that_does_not_qualify_is_caught`,
  `a_discount_of_a_listing_in_an_unusable_crl_is_caught`,
  `a_discount_beside_a_listing_that_cannot_be_authenticated_is_caught`,
  `a_discount_beside_a_listing_that_claims_another_root_of_the_anchor_is_caught`
  and `a_discount_beside_a_refused_body_of_the_issuer_is_caught`, and none
  that they allow: `a_signer_rssig_may_clear_beside_other_listings_is_no_disagreement`,
  `a_signer_no_counting_crl_lists_is_no_disagreement`
  and `a_released_signer_with_a_signing_time_is_no_disagreement`; and that a
  verification hands it the time and refused bodies it reads:
  `a_verification_that_discounts_a_listing_has_it_proved`.
- **Note:** the webpki revocation cross-check revokes on any entry, so such a
  certificate is its predicted difference `RevokedAfterSigning`. The conditions across
  CRLs are asserted there too, from every CRL and refused body of the issuer:
  `confirm_discount` in `engine/src/trust/crosscheck.rs` (TIME-T015).

### TIME-017: A TSA revoked after its token's time for a reason RFC 3161 keeps stays valid

A CRL listing of the TSA's own certificate does not revoke it when
[TIME-015](#time-015-a-signer-revoked-after-its-timestamp-for-a-reason-that-states-no-compromise-stays-valid)
would not revoke a timestamped signer listed alike, with the token's own time
(an RFC 3161 token's genTime, a PKCS#9 countersignature's signingTime) as the
signing time, and with unspecified (0) read by date too: every entry for the
certificate in every current, covering listing that counts is dated after
that time (its revocationDate, and its invalidityDate if it has one, later
than the time and not later than its own CRL's thisUpdate) and gives
unspecified (0), affiliationChanged (3), superseded (4) or
cessationOfOperation (5), the reasons RFC 3161 section 4 item 1 keeps, each
such CRL is usable, and no CRL TIME-015 names (one that cannot be read or
authenticated, a refused body, or one whose scope does not cover the
certificate) lists it otherwise. The reading, its conditions and its
fail-closed cases are TIME-015's, in the same code, so the two cannot drift
apart; only the reasons differ, by whether the certificate is a TSA's. Every
other listing revokes the TSA whatever its date: no reasonCode,
keyCompromise, cACompromise, aACompromise, certificateHold and
privilegeWithdrawn, and a listing at or before the token's time. The TSA's
intermediates are judged as before: any current listing of one revokes the
TSA's chain (TIME-007), so the token is rejected as `certificate_revoked`.
The signature's warning `revoked_after_signing`, with `path` `timestamp`,
names an accepted token's
discounted listing, its `reason` `unspecified` included, as
[TIME-016](#time-016-an-accepted-result-names-the-newest-listing-time-015-discounted)
names the signer's.

The token's time is signed by the very key whose revocation is judged, so a
holder of a compromised key could date a token before the revocation. RFC
3161 section 4 rests the rule on the reasonCode the CA chose: present and one
of the four reasons, earlier tokens stay valid; absent, or keyCompromise,
none does. rssig follows it for the TSA, unspecified included, though RFC
5280 says the reasonCode "SHOULD be absent instead of using the unspecified
(0) reasonCode value", so an unspecified listing states no more about the key
than a missing reasonCode, for which RFC 3161 invalidates every token. That
accepts more than Bouncy Castle, which keeps unspecified revoking, and than
TIME-015, which keeps it revoking for a signer: the owner chose RFC 3161's
reasons for the TSA, whose rule RFC 3161 section 4 states, and kept TIME-015
for the signer, whose rule it does not. It departs from Microsoft, which does
not check the TSA certificate's revocation by default
([POLICY-007](policy.md#policy-007-without-an-option-verification-builds-a-path-to-a-configured-root-and-checks-revocation)), by
rejecting more. The token's time is its genTime (or signingTime) alone: the
TSTInfo accuracy, which bounds how far the token's real time may lie from
genTime (RFC 3161 section 2.4.2), is not read, as TIME-015 does not read it
for the signer and Bouncy Castle's `TimeStampToken.validate` compares
`getGenTime()` alone (`TimeStampToken.java:412`). Whether a discounted
listing must be dated after genTime plus the accuracy, for the signer and the
TSA, is TIME-T016 (owner decision).

- **Status:** Decided
- **Decided by:** owner, PR #282 (2026-12-15, in the Claude conversation,
  TIME-T012's second question: yes, as RFC 3161 section 4 item 1 states, in
  its own task, TSA-T013); the reasons, RFC 3161's four, unspecified
  included: owner, PR #295 (2026-12-15, in the Claude conversation,
  TSA-T013, option B)
- **Pins:** acceptance
- **Sources:**
  - RFC 3161 section 4 item 1 ([rfc3161.txt](rfc/rfc3161.txt)): "When a TSA
    shall not be used anymore, but the TSA private key has not been
    compromised, the authority's certificate SHALL be revoked. When the
    reasonCode extension [...] is present in the CRL entry extensions, it
    SHALL be set either to unspecified (0), affiliationChanged (3),
    superseded (4) or cessationOfOperation (5). In that case, at any future
    time, the tokens signed with the corresponding key will be considered as
    invalid, but tokens generated before the revocation time will remain
    valid. When the reasonCode extension [...] is not present in the CRL
    entry extensions, then all the tokens that have been signed with the
    corresponding key SHALL be considered as invalid." Item 2: for a
    compromised key the reasonCode, if present, "SHALL be set to
    keyCompromise (1). Any token signed by the TSA using that private key
    cannot be trusted anymore." Section 2.2: "since the TSA's certificate
    may have been revoked, the status of the certificate SHOULD be checked".
    The RFC speaks of "the authority's certificate" only, so the TSA's
    intermediates keep revoking.
  - RFC 5280 section 5.3.1 ([rfc5280.txt](rfc/rfc5280.txt)): "the reason
    code CRL entry extension SHOULD be absent instead of using the
    unspecified (0) reasonCode value."
  - Microsoft, *Windows Authenticode Portable Executable Signature Format*
    v1.0 (March 21, 2008),
    https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx
    (read 2026-12-15), Timestamp Processing: "Revocation checking is turned
    off by default for checking the validity of the timestamping
    certificate." rssig checks it, as RFC 3161 section 2.2 asks, and
    rejects more.
  - Bouncy Castle `pkix/src/main/java/org/bouncycastle/tsp/TimeStampToken.java:410-414`:
    `validate` checks the TSA certificate's EKU (`TSPUtil.validateCertificate`)
    and its validity at genTime, and no revocation. Its PKIX validator, run
    with the validity date at genTime, reads an entry by
    `PKIXCRLValidator.isRevocationEffective`
    (`core/src/main/java/org/bouncycastle/asn1/x509/PKIXCRLValidator.java:344-352`,
    called at `prov/src/main/java/org/bouncycastle/jce/provider/CertPathValidatorUtilities.java:853`):
    an entry dated after the date does not revoke unless its reason is
    unspecified (or absent), keyCompromise, cACompromise or aACompromise. So
    it keeps unspecified revoking, where rssig reads it by date for a TSA as
    RFC 3161 does; it also reads certificateHold and privilegeWithdrawn by
    date, and does so for every certificate on the path, where rssig keeps
    them revoking and the rule to the TSA's own certificate, as TIME-015
    does for the signer.
  - OpenSSL cannot express the rule: `ts_verify_cert`
    (`crypto/ts/ts_rsp_verify.c:196-221`) verifies the TSA's chain with the
    store's parameters, never at genTime, and with CRL checking on,
    `cert_crl` (`crypto/x509/x509_vfy.c:2344-2348`) revokes on any entry but
    removeFromCRL, whatever its revocationDate and reasonCode. The references
    differ; the owner chose RFC 3161 section 4's four reasons, three of which
    Bouncy Castle also reads by date.
- **Unit tests:** `listed_after_signing_reads_every_reason_and_both_dates`
  (`engine/src/trust/revocation/tests.rs`) reads unspecified by date for a TSA only;
  `a_listing_after_the_signing_time_clears_and_is_named` (`engine/src/trust/revocation/tests.rs`)
  runs `evaluate_crls` (`engine/src/trust/revocation.rs`) with a TSA's time,
  where an unspecified listing clears and is named, and a signer's, where it
  revokes;
  `revoked_after_signing_crls_are_dated_against_their_files`
  (`engine/src/tests/validation_time.rs`) checks each TIME-017 CRL's entries,
  reasons and dates against the file it is paired with;
  `time_015_and_time_017_read_every_entry_of_a_certificate_listed_twice`
  (`tests/cli/validation_time.rs`): a CRL that lists the TSA twice (CRL-064)
  is discounted only when both entries qualify, and one entry dated before
  genTime revokes in either order;
  `an_unspecified_listing_beside_the_chosen_one_is_discounted_for_a_tsa_only`
  (`engine/src/trust/crosscheck/tests.rs`): the cross-check reads unspecified
  by date for a TSA only.
- **Note:** the code is TIME-015's: the TSA's chain is verified with its
  token's time as the signing time (`SignedAt` in `engine/src/trust/revocation.rs`,
  with `tsa` set for a timeStamping leaf, which alone admits unspecified,
  `DatedRevocationReason::discounted`), so the webpki revocation
  cross-check's predicted difference `RevokedAfterSigning` and its proof of
  TIME-015's conditions across CRLs cover it too.

## Tier 2: availability

### TIME-008: Path building skips an intermediate issued after the signing time

The signing-time check of intermediates runs inside path building, so a
rolled-over intermediate with the same subject and key that was issued after
signing is rejected as a candidate and another valid issuer is used. A
candidate rejected by a path rule instead is PATH-009.

- **Status:** Decided
- **Decided by:** review fix, PR #43 (the first post-selection check rejected
  the case of a lifetime-signing signer whose first embedded intermediate
  is a rollover issued after signing; the file verifies through the second
  intermediate)
- **Pins:** acceptance
- **Sources:**
  - Written argument: a valid embedded issuer must not be lost because
    another candidate was tried first.

## Tier 3: result diagnostics

### TIME-009: The signing-time rejection ranks as a validity error

Within the signer's chain check, the signer's own signing-time check runs
before any path is built, as the path builder checks the signer's validity
before it looks for an issuer. So a lifetime signer issued after the signing
time is reported as not valid at the signing time, never as a failure of its
path: not as an unknown issuer (`untrusted_root`), and not as the signer's
revocation status, unknown or revoked. An unprocessed critical extension of
the signer is still reported first (PATH-006).

Candidate rejection of an intermediate follows the path builder's ranking of
failures (PATH-025, matched against webpki 0.103.16's): the signing-time
rejection ranks above an intermediate lacking keyCertSign and above unknown
issuers. Within one path every intermediate is checked for signing time
before a missing keyCertSign is reported, so the result does not depend on
where each defect sits. All outcomes reject.

- **Status:** Decided
- **Decided by:** review fix, PR #43; the signer's check first, kept as a
  decision in TIME-T002 and stated in TIME-T008, PR #267
- **Pins:** diagnostics
- **Sources:**
  - Written argument: the reported defect must not depend on embedding order.
  - The signer's check: written argument. Within the signer's chain check, a
    failure of the signer alone is reported before any path is built,
    whatever its issuers are, as the
    builder checks the signer's own validity before it looks for an issuer
    (`issuer_independent` in `engine/src/trust/rssig_path/mod.rs`, webpki
    0.103.16 `check_issuer_independent_properties`), so the reported defect
    does not depend on which issuers the file embeds or which CRLs are
    loaded.
- **Note:** the PATH-006 order is pinned by
  `unknown_critical_extension_is_reported_before_a_lifetime_signing_time`
  in `tests/cli/certificate_paths.rs`.

### TIME-010: A revocation on the same path is reported before an intermediate's signing-time check

An intermediate's signing-time check runs in rssig's check of a candidate
path, after the path builder's own checks of it; it is judged before that
path's revocation but applied after it, so a revocation on that path is
reported instead.
Both outcomes reject. The signer's own signing-time check runs before path
building, so it is reported before any revocation (TIME-009).

- **Status:** Decided
- **Decided by:** written choice, kept as a decision in TIME-T002; narrowed to
  intermediates in TIME-T008, PR #267
- **Pins:** diagnostics
- **Sources:**
  - Written argument in [validation time](validation-time.md#lifetime-signing).

### TIME-011: Lifetime-signing validity outranks revocation on another path

Across candidate paths, a CA issued after the lifetime signing time on one
path outranks a revocation on another. It also outranks a wrongly signed CA
on another path, one whose signature does not verify under its issuer's
key: the builder ranks the signing-time rejection as a certificate not yet
valid, above an invalid signature (PATH-025), so the late CA is reported
even when the wrongly signed one is tried first. All outcomes reject.

- **Status:** Decided
- **Decided by:** written choice (the references disagree and neither has
  lifetime signing); kept as a decision in TIME-T002; the wrongly signed CA
  stated in TIME-T008, PR #267
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL builds one chain and checks revocation before validity.
  - Bouncy Castle tries every path and checks validity before revocation per
    certificate.
  - The wrongly signed CA: webpki 0.103.16 ranks `CertNotValidYet` above
    `InvalidSignatureForPublicKey` (`error.rs`, `rank`), and rssig's builder
    keeps those ranks (`rssig_path/error.rs`, PATH-025).

### TIME-012: CRL failures on the TSA's chain are reported before the signing-time check

The TSA chain is verified before the signer's chain, against the same
loaded CRLs, so a CRL failure on it is reported first, with or without the
lifetime EKU: an expired or not-yet-valid CRL, or a certificate on it with no
CRL (`revocation_unknown`). Both outcomes reject.

- **Status:** Decided
- **Decided by:** written choice, kept as a decision in TIME-T002; a missing
  CRL stated in TIME-T008, PR #267
- **Pins:** diagnostics
- **Sources:**
  - Written argument in [validation time](validation-time.md#lifetime-signing).

### TIME-013: Validity failure details name the failing certificate or the signer

`details.certificate` names the certificate that failed the signing-time or
fractional-expiry check, an intermediate when it is the cause, by its subject and
SHA-256 ([PATH-042](path.md#path-042-an-error-names-a-certificate-by-its-subject-and-sha-256)).
On these two errors it is always present: naming a decoded certificate cannot fail,
so neither error has a form without it, and the free-text
`certificate_report_error` detail does not exist (TIME-T006). A signing-time
message and certificate are attached only when the surviving path-builder
error carries that certificate's notBefore at the signing time; otherwise the
generic chain error is reported. An accepted path states both,
`CertificatePath::lifetime_signing` and `CertificatePath::validation_time`;
an answer prints the time as `time.at` with `time.from` (`timestamp` or
`validation_time`), and one whose `time` has no `from` does not deserialize.

On "not valid at the signing time", `validation_time` is the validation time
and `signing_time` the instant the certificate was not valid at;
`not_before` is the named certificate's, and
`lifetime_signing` is `true`.

On the signer's chain, the path builder's own validity errors, a
certificate on a candidate path expired or not yet valid at the time the
builder validates at (reported as webpki 0.103.16 reports them: PATH-026),
name the signer in `details.certificate`, while `not_before` or `not_after`
is the certificate that failed. Their `validation_time` is the builder's
time: the signing time for a timestamped signer without the lifetime EKU
(TIME-003), the validation time otherwise. A lifetime signer's error adds `lifetime_signing`, and
`signing_time` when a timestamp established one. This holds for a lifetime
intermediate issued after a timestamp equal to the validation time: the
builder rejects it first, so it is not named.

The `ambiguous_issuer_keys` rejection of an accepted path
([CRL-008](crl.md#crl-008-a-rollover-path-with-crls-that-name-no-key-is-rejected))
is not a validity error. It names the signer and the required EKU, as every
error a failed path search reports but the signing-time and fractional-expiry
ones does, and for a lifetime signer it adds the same
`lifetime_signing` and `signing_time`. A failure of the signer alone judged
before any path is built carries neither, its extension failure (PATH-013),
say, except the signing-time one (TIME-009). The rejection of an accepted path
for a configured root's extension that does not decode (PATH-013) or is there
twice (PATH-014) carries what
the `ambiguous_issuer_keys` one does. The
fractional-expiry error never concerns a lifetime signer: TIME-004 rejects a
fraction in the validation time's second, so a certificate expired at the
fraction is expired at the validation time, which the builder rejects first.
The fractional-expiry error has no `required_eku` either: the path search gives
it only `certificate`, `not_after` (the named certificate's), `validation_time`
and `fractional_seconds`.

A CRL failure on the TSA's chain (TIME-012) is the TSA's error: it names the
TSA in `details.certificate`, with the timeStamping `required_eku`, and
carries neither `lifetime_signing` nor `signing_time`, whether or not the
signer has the lifetime EKU. A revocation error on a timestamped lifetime
signer's own path carries both (TIME-010).

- **Status:** Decided
- **Decided by:** written choice, kept as a decision in TIME-T002; the field
  `lifetime_signing` of a result made required with the owner's approval in
  PR #96 (TIME-T009), and `time.from`, which states the same of an answer,
  required in its place, decided without asking in LIMIT-T043; the
  signing-time details, the builder's errors and the TSA's CRL errors
  stated in TIME-T008, PR #267; the CRL-008 rejection's lifetime details,
  decided without asking (AGENTS.md, "Ask the owner first") in TIME-T014,
  PR #337, and the configured root's likewise in PATH-T016; the fractional-expiry error's lack of `required_eku`, decided
  without asking (AGENTS.md, "Ask the owner first") in PATH-T053, PR #353
- **Pins:** diagnostics
- **Sources:**
  - Written argument: a change in the path builder's search order must not
    name the wrong certificate.
  - AGENTS.md: no compatibility shims for earlier shapes.
  - The builder's errors: `path_error` (`engine/src/trust/path_check.rs`) adds the
    signer's name to every error but the two it returns early (the
    signing-time and fractional-expiry errors), and an issuer's
    validity is reported by its dates, as webpki's `CertNotValidYet` and
    `CertExpired` carry no certificate.
  - The CRL-008 rejection: written argument. No reference has lifetime
    signing; a consumer that reads `lifetime_signing` from a failed path
    search's errors gets it from this rejection too.
  - The fractional-expiry error: written argument. A path rejected only for
    this comparison has passed every other check of the path search, the
    usage asked for among them (TIME-014), so that usage is not in question
    and the error names no `required_eku`; the certificate, its notAfter, the second and
    the fraction are what failed. `not_after` is a detail since LIMIT-T053, as
    `not_before` is on the signing-time error: until then only the certificate's
    report, which the error no longer holds, gave the date.
- **Note:** also pinned by named tests in `tests/cli/validation_time.rs`
  (`time_signing_time_details_hold_both_times`,
  `time_builder_validity_errors_name_the_leaf`, which covers a signer
  without the lifetime EKU too,
  `time_tsa_chain_crl_errors_carry_no_lifetime_signing`,
  `time_ambiguous_issuer_keys_keeps_the_lifetime_signing_details` and
  `time_leaf_fraction_after_not_after_is_expired` among them; the last pins
  the fractional-expiry error's four details), and the
  required `from` by `core_checks_trust_revocation_and_integrity` in
  `engine/tests/verification_core.rs`. That `certificate` is always present
  is guarded by `a_failure_names_its_certificates_and_builds_no_report`
  (`engine/src/tests/failure_certificates.rs`).

### TIME-014: The fractional-expiry rejection is reported last on its path

On one candidate path the fractional comparison of TIME-005 is judged after
every other path check and applied after revocation, as an intermediate's
signing-time check is (TIME-010). A path that also has an intermediate lacking keyCertSign
is `invalid_key_usage`, wherever each defect sits; a revoked certificate on
it is `certificate_revoked`; a certificate on it with no CRL is
`revocation_unknown` that names nothing, since no CRL completes the path
(CRL-027). A path that fails only this comparison passed everything else, so
its expiry is reported over another candidate's validity failure: an issuer
already expired at the whole second, in either embedded order. CRL-027 still
decides across paths: a revocation on another path is reported over it, and
so is a path that only lacks a CRL. All outcomes reject.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: moving the comparison into path building (TIME-T005)
    is meant to change which issuer is chosen, not which failure is
    reported. Within a path it keeps the order it had after path selection;
    across paths it follows CRL-027, which now applies because the failure
    is known while paths are built.
- **Note:** named tests `time_fraction_expiry_is_reported_after_a_missing_key_cert_sign`,
  `time_fraction_expiry_is_reported_after_revocation_on_the_same_path`,
  `time_a_revoked_issuer_on_another_path_is_reported_over_fraction_expiry`
  and `time_fraction_expiry_is_reported_over_an_issuer_expired_earlier` in
  `tests/cli/validation_time.rs`. Two results differ from before PR #109:
  the missing-CRL result named the certificate, and a revoked issuer on the
  other path was reported as the fractional expiry. Not pinned (TIME-T010):
  an RDP signer with two accepted usages whose other usage fails
  differently, a path that would also be rejected for ambiguous issuer keys
  after selection, and another path that only lacks a CRL.


### TIME-016: An accepted result names the newest listing TIME-015 discounted

When TIME-015 discounts the listings of the signer of the accepted path,
or TIME-017 those of the TSA of an accepted token, the signature's warning
`revoked_after_signing` names one, with its `path` (`signer`, or `timestamp`
for a TSA): the certificate's SHA-256 (`certificate_sha256`), the CRL's
(`crl_sha256`), and the first entry's
`revocation_time` (its revocationDate), `invalidity_time` (its
invalidityDate, left out when it has none) and `reason`
(`affiliation_changed`, `superseded` or `cessation_of_operation`, and for a
TSA `unspecified`). It names
the newest discounted listing at least as new as the deciding CRL, the
smallest encoding of equally new ones (as CRL-059 names a revoking CRL), and
a warning is logged for it. Another discounted listing as new as the deciding
CRL is logged as discounted too; an older one did not decide and is logged as
such ("do not decide"), as an ignored listing is. There is no such
warning when no listing is named.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument (decided without asking in TIME-T012, PR #282, and
    for a TSA in TSA-T013): a
    verdict that rests on a revocation being dated after the timestamp must
    say so, so a user can see the listing and its dates and reason, as
    `decided_without_next_update` names a CRL without nextUpdate (CRL-069).
  - No reference reports it: Bouncy Castle's `CertStatus` keeps no
    revocation it does not count, and OpenSSL has no such rule.
