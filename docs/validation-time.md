# Lifetime signing and time boundaries (TIME-T001)

The verifier never reads the clock. `VerifyOptions.now` (the CLI's `--time`, or
the host clock when `--time` is omitted) is the single whole-second validation
time for one verification. Each kind of certificate or artifact is checked at a
documented time. The numbered decisions behind this page, with their status
and sources, are [Validation-time decisions](time.md) (`TIME-001` to `TIME-017`).

| Subject | Time used | Notes |
| --- | --- | --- |
| Signer chain, timestamped | Timestamp `signing_time` | A valid timestamp lets an expired signer remain trusted. The signature's `time` records the time used: `at` equals `timestamp.signing_time`, and `from` is `timestamp`. |
| Signer chain, untimestamped | Validation time | notBefore and notAfter are inclusive at whole seconds. `time.from` is `validation_time`, and the signature has no `timestamp`. |
| Signer chain, lifetime-signing EKU | Validation time, and notBefore at the signing time | See below. `time.from` is `validation_time` although the signature has a `timestamp`, and `CertificatePath::lifetime_signing` is `true`. |
| TSA chain | Timestamp `signing_time` | The TSA EKU must be exclusively timeStamping, so lifetime signing never applies to it. The result prints no time for this path beside `timestamp.signing_time`; `Timestamp::path` gives its `validation_time`. |
| Timestamp itself | Validation time | `signing_time` equal to the validation time is accepted; any nonzero fraction in that second (only a token's genTime can have one, [TSA-005](tsa.md#tsa-005-tstinfo-must-follow-the-rfc-3161-profile-exactly)), or a later second, is `timestamp_in_future`. |
| Configured trust anchors | Not checked | rssig's path builder treats configured anchors as keys, as webpki does; see [certificate paths](certificate-paths.md). They are not checked at a lifetime signing time either ([PATH-011](path.md#path-011-configured-anchors-are-keys)). |
| CRLs | Validation time | Which CRL decides, its scope, freshness and revocation are [CRL decisions](crl.md). A current CRL listing a certificate rejects it even after a valid timestamp, and a lifetime path is revocation-checked at the validation time ([TIME-007](time.md#time-007-a-lifetime-path-is-still-revocation-checked-at-the-validation-time)), except that a timestamped signer's own listing dated after the signing time for affiliationChanged, superseded or cessationOfOperation does not revoke it ([TIME-015](time.md#time-015-a-signer-revoked-after-its-timestamp-for-a-reason-that-states-no-compromise-stays-valid)), nor does a TSA's own listing dated after its token's time for those reasons or unspecified ([TIME-017](time.md#time-017-a-tsa-revoked-after-its-tokens-time-for-a-reason-rfc-3161-keeps-stays-valid)). |

## Lifetime signing

A signer certificate whose ExtendedKeyUsage contains Microsoft lifetime signing
(`1.3.6.1.4.1.311.10.3.13`) is supported with these semantics:

- The signer's selected path (leaf and intermediates) is validated at the
  validation time, not at the timestamp time. A valid RFC 3161 or PKCS#9
  timestamp therefore does not extend an expired lifetime-signing signer.
  Failures are the usual `certificate_expired` / `certificate_not_yet_valid` at
  `certificate_chain`, with `lifetime_signing: true` added to the path
  builder's validation/notAfter/notBefore details. As for every error of the
  builder's own validity checks, `details.certificate` names the signer, by its subject and SHA-256 (PATH-042), while
  `not_before` or `not_after` is the certificate that failed (TIME-013). A `signing_time` detail is added only
  when a timestamp established one. The `ambiguous_issuer_keys` rejection of
  an accepted path carries both too (TIME-013).
- When a timestamp is present, the leaf and every intermediate in the selected
  path must also have notBefore at or before the signing time. This is stricter
  than validating only at the validation time: rssig does not accept a
  timestamp claiming a signature predates its leaf or intermediate certificate.
  The comparison is inclusive at whole seconds: notBefore equal to the signing
  time is valid, one second later is not. Configured anchors are not checked
  (see the table above and
  [PATH-011](path.md#path-011-configured-anchors-are-keys)). notAfter needs no
  separate signing-time check, because the timestamp cannot follow the
  validation time.
- This is a consistency check on the timestamp's claim, not a trust boundary.
  Timestamps are unsigned attributes: removing one leaves an ordinary
  untimestamped signature, which is validated at the validation time only.
  The same holds for a non-lifetime signer whose timestamp precedes its
  notBefore.
- The leaf is checked before path building, like the path builder's own leaf
  validity check, so it precedes an unknown issuer (`untrusted_root`) and the
  revocation status, unknown or revoked, of the signer path (TIME-009). An
  unprocessed critical extension of the signer is still reported first. The check needs a timestamp, and the TSA chain is
  verified before the signer against the same loaded CRLs, so a CRL failure on
  the TSA's chain (an expired or not-yet-valid CRL, or a certificate without
  one) is reported first, with or without the lifetime EKU (TIME-012). It is
  the TSA's error: it names the TSA and carries no `lifetime_signing` or
  `signing_time` (TIME-013).
  The intermediate check runs inside path building, so a candidate issued
  after signing (for example, a rolled-over CA with the same subject and key)
  is rejected and the path builder continues with other candidates.
- When the leaf fails, or no candidate path is accepted, the result is
  `certificate_not_yet_valid` with message "lifetime-signing certificate was
  not valid at the signing time". Details name the offending `certificate`, its
  `not_before`, the `signing_time` that failed, the `validation_time` (the
  validation time, not the signing time) and `required_eku`. `certificate` is always present: it names the
  certificate by its subject and SHA-256 (PATH-042), and naming a decoded
  certificate cannot fail (TIME-T006).
- Candidate rejection follows the path builder's ranking of failures
  (PATH-025, matched against webpki's): the signing-time
  rejection ranks as a certificate-validity error, above an intermediate
  lacking keyCertSign and unknown issuers. Within one candidate path every
  intermediate is checked for signing time before a missing keyCertSign is
  reported, so the result does not depend on where each defect sits in the
  path. Among equally ranked failures the search keeps the first encountered
  (PATH-025), which rssig's own rules may replace (CRL-027, PATH-035,
  TIME-014). The intermediate check runs after the builder's own checks of a
  candidate path and is applied after its revocation, so a revocation on that
  same path is reported instead (TIME-010). Across paths the rejection
  ranks above a revoked issuer and above a wrongly signed issuer on another
  path (TIME-011); a path that only lacks a CRL still outranks it (CRL-027).
- The signing-time message and offending certificate are attached only when
  the surviving path-builder error carries that certificate's notBefore at
  the signing time. Otherwise the generic `certificate_not_yet_valid` chain
  error is reported with the builder's own `not_before`, so a change in the
  builder's search order cannot name the wrong certificate.
- The timestamp is still fully verified (imprint, TSA signature, TSA chain at
  the signing time, future-time check), and is reported.
- Only the leaf's EKU is consulted. The EKU on an intermediate does not enable
  lifetime semantics. The rule is applied in the shared trust path, so it
  covers primary and nested Authenticode signatures, every format, and RDP
  signers. Fixtures pin PE primary and nested signatures and RDP signers.
- An accepted signature of such a signer has
  `time: {"at": <the validation time>, "from": "validation_time"}`, beside
  its `timestamp` when it has one, whose `signing_time` is the time the
  timestamp states. In the library its path
  (`VerifiedSignature::path`) has `lifetime_signing()` `true`,
  `validation_time()` the validation time and `time_from()`
  `TimeSource::ValidationTime`. `lifetime_signing()` is `false` for every
  other signer's path and for every TSA's (TIME-013). The command does not
  print it: where it changes the time a path is judged at, the signature has
  `time.from` `validation_time` beside a `timestamp`.

Microsoft documents that such a signer's own certificate must not have expired;
where rssig goes further is in [TIME-001](time.md#time-001-a-lifetime-signing-signer-is-validated-at-the-validation-time)
and [TIME-002](time.md#time-002-a-lifetime-signers-chain-must-be-valid-at-the-signing-time).
rssig has no equivalent of the WinVerifyTrust flags that change timestamp or
lifetime-signing treatment.

## Fractional time boundaries

The path builder compares validity at whole seconds (PATH-020, TIME-006). A fractional timestamp is checked at
its whole second, then the leaf and intermediates of a candidate path must
have `notAfter > signing_time`. This second step runs inside path building
(TIME-005), so an issuer that expires within the timestamp's second is passed
over for another issuer with the same subject and key that is still valid,
in either embedded order. The anchor a path ends at is not compared with the
fraction. Consequences pinned by fixtures:

- `signing_time == notAfter` is valid; `notAfter + .5` is `certificate_expired`
  with "fractional timestamp exceeds certificate validity", for both the leaf
  and an intermediate. One whole second later fails in the path builder.
- `notBefore + .5` is valid; `notBefore - 1 + .5` is `certificate_not_yet_valid`.
  This holds for both the leaf and an intermediate.
- Exact decimal digits are preserved in `fractional_seconds`; no floating
  point rounding is used.

## Evidence and maintenance

49 committed deterministic test-only signed fixtures (43 single-signature PE
files, 2 PE files with a nested signature and 4 inert RDP files) and 30 CRLs
(`time-*`) back 107 portable cases and 54 named in-process CLI tests in
`tests/cli/validation_time.rs`. Paired cases isolate:

- the lifetime-signing EKU: the same expired signer and valid RFC 3161 or
  PKCS#9 timestamp, with and without the EKU, as a PE signer, as a nested PE
  signature and as an RDP signer;
- issuer selection among rolled-over intermediates, and signing-time versus
  keyCertSign precedence in both embedded orders and in both positions on one
  path, and versus a wrongly signed issuer tried first;
- a lifetime leaf issued after the timestamp, reported before an issuer left
  out of the file, a missing intermediate CRL and a revoked leaf;
- notAfter and notBefore at, and one second past, the validation time, and the
  leaf and intermediate boundaries described above;
- the fractional notAfter boundary with two same-key issuers in both
  embedded orders, for a PE signer (with and without revocation), an RDP
  signer and the TSA's own chain, and at the configured root's notAfter;
  and which failure is reported when such a path also lacks keyCertSign, has
  a revoked or CRL-less certificate, or the other issuer is revoked or
  already expired;
- the lifetime signing-time boundary: leaf and intermediate notBefore equal to
  the timestamp (accepted) and one second after it (rejected);
- revocation for a lifetime signer issued by an intermediate: good status with
  CRLs from the root and the intermediate, unknown status without the
  intermediate's CRL, a revoked leaf reported before an intermediate's
  signing-time check on the same path, the signing-time rejection outranking a revoked issuer on
  another path, and CRL freshness or a CRL missing on the TSA's chain reported
  first with or without the EKU, as the TSA's error;
- the details of each failure: both times on the signing-time error, and the
  signer named by the path builder's own validity errors, including for a
  lifetime intermediate issued after a timestamp equal to the validation
  time;
- a signer revoked after its timestamp (TIME-015): one root CRL per reason,
  dated one second after the signing time, for an RFC 3161 signer, and the
  superseded one for a PKCS#9, a lifetime, a nested and an RDP signer too
  (with keyCompromise for the nested and no reason for the lifetime signer);
  the same superseded listing at the
  signing time, with an invalidityDate at the signing time (an
  invalidityDate after it stays valid and is reported), for an
  untimestamped signer and for an intermediate, and beside a
  keyCompromise listing of the same age, and dated after its own CRL's
  thisUpdate, each of which revokes; and, for a fractional signing time, a superseded date in its own
  second (revokes) and in the next (stays valid);
- a TSA revoked after its token's time (TIME-017): root CRLs listing the test
  TSA one second after the genTime for unspecified, affiliationChanged,
  superseded and cessationOfOperation (stay valid; superseded also for a
  PKCS#9 countersignature and beside the signer's own superseded listing),
  and for no reason and keyCompromise, superseded at the genTime, and superseded beside
  keyCompromise (each revokes); a TSA issued by an intermediate, listed by
  its intermediate's CRL in the next whole second after its fractional
  genTime (stays valid) and in the genTime's own second (revokes), and that intermediate
  listed by the root's (revokes). A native test checks that each CRL lists the entry its
  name says and that its files have the signing time and serials it is
  dated against.

Whole-second and fractional boundary cases through an intermediate disable
revocation explicitly; they predate the intermediate CRL fixtures. A native
test checks every fixture's image digest (PE) or canonical settings signature
(RDP), signer/TSA/certificate signatures, leaf and intermediate validity
windows, issuer links, EKU, intermediate keyCertSign, the RFC 3161 or PKCS#9
time and the timestamp's binding to the signer's signature. Another checks
each CRL's issuer, signature and revoked serials. Other formats (MSI, CAB,
scripts, AppX) share the same trust call but have no lifetime-signing fixture.

Before the production change, the lifetime-signing fixtures were accepted at
the timestamp time (`lifetime-expired`, `lifetime-counter-expired`, and
`lifetime-valid` one second past notAfter). Every non-lifetime boundary case
already matched and is pinned as a regression guard. Review follow-up: the
first post-selection signing-time check rejected `lifetime-intermediate-rollover`
although a valid issuer was embedded, and an untimestamped lifetime failure
reported the validation time as `signing_time`; both cases now pin the fix.
A second review moved candidate rejection to the validity rank and out of
unbudgeted report construction; the keyCertSign precedence fixtures already
produced the documented result before that change and guard it. A later review
found that within one path the first defect encountered won:
`lifetime-chain-ca-usage-late` returned `invalid_key_usage` while its swapped
counterpart returned `certificate_not_yet_valid`. Both now report the late
intermediate. The RDP, nested and revocation cases were added afterwards and
passed on first run; they pin behavior rather than reproduce a failure. The
signing-time boundary pairs were added after a review showed that changing the
comparison to `>=` passed the suite; both that mutation and `> at + 1` now
fail `tests/cli/validation_time.rs`. The TIME-T008 cases pin behavior that
already held, so the late-leaf and wrongly signed cases were checked against
a mutation instead: moving the
leaf's check after path building turns the late-leaf cases into
`revocation_unknown`, `certificate_revoked` and `untrusted_root`, and ranking
the late issuer below an invalid signature turns the wrongly signed case into
`certificate_chain_invalid`.

Maintenance: `cargo test --locked regenerate_time_fixtures -- --ignored`
(also run by `regenerate_cli_fixtures`). Ordinary tests consume committed bytes.
