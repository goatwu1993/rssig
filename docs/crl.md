# CRL decisions

Numbered decisions behind rssig's CRL and revocation behavior. The entry
format, Status values and how cases name an entry are defined in
[Decision indexes](decisions.md).

## Order

Entries are numbered from most to least important, by what breaks if the rule
is wrong, in four tiers; within a tier, Decided entries come before Observed
ones. The Area column gives the subject.

1. **Fail-open and privacy:** a broken rule could accept a revoked or
   unproven certificate, or send requests for an input that cannot verify.
2. **Availability:** a broken rule would reject a valid file or change what
   fetching can complete.
3. **Result diagnostics:** the error code, stage or details a consumer
   matches; both outcomes reject.
4. **Retrieval diagnostics:** which requests a source receives and how
   retrieval is reported.

A new entry takes the [next free number](decisions.md#ids), whatever its tier; the order above
holds for the entries numbered when it was set.

## Index

| ID | Decision | Area | Status | Pins |
|---|---|---|---|---|
| [CRL-001](#crl-001-a-crl-that-does-not-apply-is-excluded) | A CRL that does not apply is excluded | Scope | Decided | acceptance |
| [CRL-002](#crl-002-a-crl-without-nextupdate-is-current) | A CRL without nextUpdate is current | Choosing CRLs | Decided | acceptance |
| [CRL-003](#crl-003-a-listing-in-a-crl-whose-signature-cannot-be-verified-never-counts) | A listing in a CRL whose signature cannot be verified never counts | Choosing CRLs | Decided | acceptance |
| [CRL-005](#crl-005-a-listing-in-a-current-crl-with-a-malformed-aki-counts-beside-a-usable-crl) | A listing in a current CRL with a malformed AKI counts beside a usable CRL | Choosing CRLs | Decided | acceptance |
| [CRL-006](#crl-006-a-role-only-partition-counts-for-its-role) | A role-only partition counts for its role | Scope | Decided | acceptance |
| [CRL-007](#crl-007-a-crl-may-be-signed-by-any-certified-key-of-the-certificates-issuer) | A CRL may be signed by any certified key of the certificate's issuer | Issuer keys | Decided | acceptance |
| [CRL-008](#crl-008-a-rollover-path-with-crls-that-name-no-key-is-rejected) | A rollover path with CRLs that name no key is rejected | Issuer keys | Decided | acceptance |
| [CRL-009](#crl-009-a-point-scoped-crl-for-a-certificate-that-lists-no-points-is-rejected-unless-it-names-the-issuer) | A point-scoped CRL for a certificate that lists no points is rejected unless it names the issuer | Scope | Decided | acceptance |
| [CRL-010](#crl-010-a-partitions-scope-matches-every-name-rfc-5280-matches) | A partition's scope matches every name RFC 5280 matches | Scope | Decided | acceptance |
| [CRL-011](#crl-011-nothing-is-fetched-for-an-input-that-cannot-verify) | Nothing is fetched for an input that cannot verify | Retrieval | Decided | acceptance |
| [CRL-012](#crl-012-the-best-usable-crl-decides) | The best usable CRL decides | Choosing CRLs | Decided | acceptance |
| [CRL-013](#crl-013-a-revocation-in-a-crl-that-does-not-cover-the-certificate-does-not-count) | A revocation in a CRL that does not cover the certificate does not count | Scope | Decided | acceptance |
| [CRL-014](#crl-014-a-full-crl-is-in-scope-for-any-certificate) | A full CRL is in scope for any certificate | Scope | Decided | acceptance |
| [CRL-015](#crl-015-a-crl-issuer-whose-keyusage-lacks-crlsign-signs-no-usable-crl-a-configured-root-included) | A CRL issuer whose KeyUsage lacks cRLSign signs no usable CRL, a configured root included | Issuer keys | Decided | acceptance |
| [CRL-016](#crl-016-a-listing-counts-only-from-a-current-crl-and-the-newest-decides) | A listing counts only from a current CRL, and the newest decides | Choosing CRLs | Decided | acceptance |
| [CRL-017](#crl-017-a-path-that-verifies-with-its-crls-is-accepted-whatever-another-path-does) | A path that verifies with its CRLs is accepted whatever another path does | Paths and usages | Decided | acceptance |
| [CRL-018](#crl-018-a-crl-with-a-bad-signature-is-not-refreshed) | A CRL with a bad signature is not refreshed | Retrieval | Decided | acceptance |
| [CRL-019](#crl-019-an-expired-supplied-crl-is-refreshed) | An expired supplied CRL is refreshed | Retrieval | Decided | acceptance |
| [CRL-020](#crl-020-a-supplied-crl-the-references-would-look-past-is-refreshed) | A supplied CRL the references would look past is refreshed | Retrieval | Decided | acceptance |
| [CRL-021](#crl-021-a-point-scoped-crl-for-a-certificate-that-lists-no-points-is-replaced-by-certificate) | A point-scoped CRL for a certificate that lists no points is replaced by certificate | Retrieval | Decided | acceptance |
| [CRL-022](#crl-022-a-source-completes-another-path-beside-a-revoked-one) | A source completes another path beside a revoked one | Paths and usages | Decided | acceptance |
| [CRL-023](#crl-023-the-source-decides-transport-the-core-screens-hygiene-only) | The source decides transport; the core screens hygiene only | Retrieval | Decided | acceptance |
| [CRL-024](#crl-024-one-certificates-distribution-points-never-end-the-run) | One certificate's distribution points never end the run | Retrieval | Decided | acceptance |
| [CRL-026](#crl-026-missing-evidence-is-revocation_unknown-a-source-has-four-outcome-kinds) | Missing evidence is `revocation_unknown`; a source has four outcome kinds | Retrieval | Decided | diagnostics |
| [CRL-027](#crl-027-which-error-a-rejected-chain-reports) | Which error a rejected chain reports | Paths and usages | Decided | diagnostics |
| [CRL-029](#crl-029-a-definite-result-keeps-its-code-with---fetch-crls) | A definite result keeps its code with `--fetch-crls` | Retrieval | Decided | diagnostics |
| [CRL-030](#crl-030-a-partition-for-another-point-is-no-evidence) | A partition for another point is no evidence | Scope | Decided | diagnostics |
| [CRL-031](#crl-031-a-revocation-names-another-paths-refreshable-certificates) | A revocation names another path's refreshable certificates | Paths and usages | Decided | diagnostics |
| [CRL-032](#crl-032-a-path-a-source-could-complete-is-reported-over-a-stuck-path) | A path a source could complete is reported over a stuck path | Paths and usages | Decided | diagnostics |
| [CRL-033](#crl-033-retrieval-asks-per-certificate-only-about-what-lacks-a-crl) | Retrieval asks per certificate, only about what lacks a CRL | Retrieval | Decided | acceptance |
| [CRL-034](#crl-034-a-source-answering-by-certificate-leaves-no-per-point-failures) | A source answering by certificate leaves no per-point failures | Retrieval | Decided | diagnostics |
| [CRL-036](#crl-036-without-an-answer-an-expired-or-replaceable-crls-error-stands) | Without an answer, an expired or replaceable CRL's error stands | Retrieval | Decided | diagnostics |
| [CRL-037](#crl-037-the-built-in-source-refuses-what-it-does-not-fetch) | The built-in source refuses what it does not fetch | Retrieval | Decided | diagnostics |
| [CRL-038](#crl-038-a-uri-that-is-not-an-absolute-url-is-never-offered-to-a-source) | A URI that is not an absolute URL is never offered to a source | Retrieval | Decided | diagnostics |
| [CRL-039](#crl-039-fetch-limits-bound-one-verification) | Fetch limits bound one verification | Retrieval | Decided | diagnostics |
| [CRL-040](#crl-040-a-crl-naming-a-same-key-roots-identifier-is-forged-not-set-aside) | A CRL naming a same-key root's identifier is forged, not set aside | Issuer keys | Observed | diagnostics |
| [CRL-041](#crl-041-a-crls-issuer-name-matches-by-openssls-name-comparison) | A CRL's issuer name matches by OpenSSL's name comparison | Issuer keys | Decided | acceptance |
| [CRL-042](#crl-042-an-issuer-without-a-usable-key-identifier-cannot-disprove-another-keys-crl) | An issuer without a usable key identifier cannot disprove another key's CRL | Issuer keys | Decided | diagnostics |
| [CRL-043](#crl-043-a-crl-naming-another-certificate-by-issuer-and-serial-is-set-aside-when-its-signature-fails) | A CRL naming another certificate by issuer and serial is set aside when its signature fails | Issuer keys | Decided | diagnostics |
| [CRL-044](#crl-044-a-crl-that-verifies-is-used-whatever-its-authoritykeyidentifier-names-by-issuer-and-serial) | A CRL that verifies is used whatever its authorityKeyIdentifier names by issuer and serial | Issuer keys | Decided | acceptance |
| [CRL-045](#crl-045-a-retrieved-crl-over-the-size-cap-is-never-evidence) | A retrieved CRL over the size cap is never evidence | Retrieval | Observed | acceptance |
| [CRL-046](#crl-046-a-retrieved-crl-over-the-size-cap-is-reported-with-the-cap-it-hit) | A retrieved CRL over the size cap is reported with the cap it hit | Retrieval | Observed | diagnostics |
| [CRL-047](#crl-047-an-aborted-source-stops-retrieval-and-is-reported-as-crl_fetch_aborted) | An aborted source stops retrieval and is reported as `crl_fetch_aborted` | Retrieval | Decided | diagnostics |
| [CRL-048](#crl-048-a-crl-from-a-source-is-evidence-only-when-verification-authenticates-it) | A CRL from a source is evidence only when verification authenticates it | Retrieval | Decided | acceptance |
| [CRL-049](#crl-049-retrieval-failures-are-reported-in-a-fixed-order) | Retrieval failures are reported in a fixed order | Retrieval | Observed | diagnostics |
| [CRL-050](#crl-050-each-request-carries-every-point-the-certificate-lists-whatever-was-asked-before) | Each request carries every point the certificate lists, whatever was asked before | Retrieval | Observed | acceptance |
| [CRL-051](#crl-051-each-certificate-records-what-its-own-request-yielded-reuse-is-the-sources) | Each certificate records what its own request yielded; reuse is the source's | Retrieval | Observed | diagnostics |
| [CRL-052](#crl-052-a-crl-that-marks-its-crlnumber-critical-is-unusable) | A CRL that marks its cRLNumber critical is unusable | Choosing CRLs | Decided | acceptance |
| [CRL-053](#crl-053-a-root-key-signs-usable-crls-only-when-every-configured-root-for-it-permits-crlsign) | A root key signs usable CRLs only when every configured root for it permits cRLSign | Issuer keys | Observed | acceptance |
| [CRL-054](#crl-054-a-root-keyusage-that-does-not-decode-is-named-as-malformed) | A root KeyUsage that does not decode is named as malformed | Issuer keys | Observed | diagnostics |
| [CRL-055](#crl-055-a-retrieval-entry-records-only-a-points-url-a-withheld-spelling-as-listed-and-no-redirect-target-for-a-body-naming-no-url) | A retrieval entry records only a point's URL, a withheld spelling as listed, and no redirect target for a body naming no URL | Retrieval | Observed | diagnostics |
| [CRL-056](#crl-056-a-crl-is-usable-only-if-rssigs-crl-reader-admits-it) | A CRL is usable only if rssig's CRL reader admits it | Choosing CRLs | Observed | acceptance |
| [CRL-057](#crl-057-a-crl-the-reader-rejects-is-invalid_crl-with-the-readers-reason-and-name) | A CRL the reader rejects is `invalid_crl` with the reader's reason and name | Choosing CRLs | Observed | diagnostics |
| [CRL-058](#crl-058-among-equally-new-usable-crls-one-that-does-not-name-the-issuers-key-decides) | Among equally new usable CRLs, one that does not name the issuer's key decides | Choosing CRLs | Observed | acceptance |
| [CRL-059](#crl-059-among-equally-new-usable-crls-that-agree-on-the-issuers-key-the-one-without-nextupdate-then-the-smallest-decides) | Among equally new usable CRLs that agree on the issuer's key, the one without nextUpdate, then the smallest, decides | Choosing CRLs | Observed | diagnostics |
| [CRL-060](#crl-060-a-crl-that-repeats-an-extension-is-unusable) | A CRL that repeats an extension is unusable | Choosing CRLs | Decided | acceptance |
| [CRL-061](#crl-061-a-retrieved-body-that-does-not-load-leaves-its-issuers-status-unknown-unless-a-newer-crl-decides) | A retrieved body that does not load leaves its issuer's status unknown unless a newer CRL decides | Retrieval | Decided | acceptance |
| [CRL-062](#crl-062-a-retrieved-body-rssig-drops-unread-leaves-its-issuers-status-unknown-as-one-that-does-not-load-does) | A retrieved body rssig drops unread leaves its issuer's status unknown, as one that does not load does | Retrieval | Observed | acceptance |
| [CRL-063](#crl-063-a-crl-whose-extensions-leave-out-crlnumber-is-usable) | A CRL whose extensions leave out cRLNumber is usable | Choosing CRLs | Decided | acceptance |
| [CRL-064](#crl-064-a-crl-that-lists-one-serial-number-more-than-once-is-usable) | A CRL that lists one serial number more than once is usable | Choosing CRLs | Decided | acceptance |
| [CRL-065](#crl-065-a-result-lists-no-crl-unless-asked-and-then-each-crl-its-trust-store-held-once-by-sha-256-and-pem) | A result lists no CRL unless asked, and then each CRL its trust store held once, by SHA-256 and PEM | Reporting | Observed | diagnostics |
| [CRL-066](#crl-066-a-full-crl-covers-every-revocation-reason-whatever-reasons-the-certificates-points-carry) | A full CRL covers every revocation reason, whatever reasons the certificate's points carry | Scope | Observed | acceptance |
| [CRL-067](#crl-067-a-partition-whose-fields-are-out-of-order-or-repeated-is-unusable) | A partition whose fields are out of order or repeated is unusable | Choosing CRLs | Decided | acceptance |
| [CRL-068](#crl-068-a-crl-whose-signer-is-revoked-is-reported-as-such) | A CRL whose signer is revoked is reported as such | Issuer keys | Observed | diagnostics |
| [CRL-069](#crl-069-a-crl-without-nextupdate-that-decides-a-status-is-named-in-a-warning) | A CRL without nextUpdate that decides a status is named in a warning | Reporting | Observed | diagnostics |
| [CRL-070](#crl-070-points-left-once-a-requests-byte-allowance-is-spent-are-recorded-as-not-tried) | Points left once a request's byte allowance is spent are recorded as not tried | Retrieval | Observed | diagnostics |
| [CRL-071](#crl-071-a-crls-dates-are-read-in-any-year) | A CRL's dates are read in any year | Choosing CRLs | Decided | acceptance |
| [CRL-072](#crl-072-a-crl-whose-entry-marks-a-reasoncode-or-invaliditydate-critical-is-usable) | A CRL whose entry marks a reasonCode or invalidityDate critical is usable | Choosing CRLs | Observed | acceptance |
| [CRL-073](#crl-073-a-crl-with-a-nextupdate-is-current-from-its-thisupdate-until-its-nextupdate) | A CRL with a nextUpdate is current from its thisUpdate until its nextUpdate | Choosing CRLs | Observed | acceptance |
| [CRL-074](#crl-074-a-partition-that-excludes-a-certificates-role-never-clears-it) | A partition that excludes a certificate's role never clears it | Scope | Decided | acceptance |
| [CRL-075](#crl-075-a-critical-false-written-out-on-a-crl-extension-is-read) | A `critical FALSE` written out on a CRL extension is read | Choosing CRLs | Decided | acceptance |
| [CRL-076](#crl-076-a-crl-is-usable-however-long-a-value-in-it-is) | A CRL is usable however long a value in it is | Choosing CRLs | Decided | acceptance |
| [CRL-077](#crl-077-a-v1-crl-and-one-without-extensions-are-usable) | A v1 CRL and one without extensions are usable | Choosing CRLs | Decided | acceptance |
| [CRL-078](#crl-078-a-crl-signer-off-the-path-is-certified-by-crls-the-keys-of-its-own-path-signed) | A CRL signer off the path is certified by CRLs the keys of its own path signed | Issuer keys | Decided | acceptance |
| [CRL-079](#crl-079-a-crl-of-another-key-clears-nothing-that-a-crl-of-the-issuers-own-key-may-revoke) | A CRL of another key clears nothing that a CRL of the issuer's own key may revoke | Issuer keys | Decided | acceptance |
| [CRL-080](#crl-080-a-source-is-asked-for-the-issuers-own-crl-before-another-keys-clears) | A source is asked for the issuer's own CRL before another key's clears | Retrieval | Decided | acceptance |
| [CRL-081](#crl-081-more-than-16-issuer-relative-points-fail-a-certificates-revocation-check) | More than 16 issuer-relative points fail a certificate's revocation check | Scope | Decided | acceptance |
| [CRL-082](#crl-082-a-crl-that-names-the-issuer-or-point-only-as-openssl-compares-names-can-revoke-and-never-clears) | A CRL that names the issuer or point only as OpenSSL compares names can revoke and never clears | Scope | Decided | acceptance |
| [CRL-083](#crl-083-what-a-body-claims-is-read-through-encodings-the-loader-refuses) | What a body claims is read through encodings the loader refuses | Retrieval | Decided | acceptance |
| [CRL-084](#crl-084-a-body-that-did-not-load-lets-no-other-path-verify-the-file) | A body that did not load lets no other path verify the file | Retrieval | Decided | acceptance |

## Tier 1: fail-open and privacy

Acceptance pins whose breakage could accept a revoked or unproven certificate, or send requests for an input that cannot verify.

### CRL-001: A CRL that does not apply is excluded

A CRL that does not apply to the chain is excluded whatever its fault. When no supplied CRL applies, the result is `revocation_unknown`, returned before path building; unknown status is never good. Among CRLs that do apply, CRL-012 decides which one counts.

- **Status:** Decided
- **Decided by:** written argument (fail closed), PR #44, #45, #46
- **Pins:** acceptance
- **Sources:**
  - docs/architecture.md, "Constraints": fail closed.
- **Note:** A case (TRUST-T004) supplies only another issuer's CRL (`path-issuer.crl`): none applies and good-pe64.exe is `revocation_unknown`; it is the control of TRUST-006's case whose CRL bundle holds the good CRL, with a space after its `-----END` marker, and then `path-issuer.crl`, and which verifies good-pe64.exe.

### CRL-002: A CRL without nextUpdate is current

A chain issuer's correctly signed, in-scope CRL that lacks nextUpdate claims no expiry, so from its thisUpdate on it is current at any validation time, as OpenSSL, BoringSSL and Bouncy Castle treat it, whether it is supplied (`--crl`) or retrieved. It is judged as a CRL whose nextUpdate is still to come: it clears a certificate it covers and does not list, its listing revokes alone and beside an older CRL, a removeFromCRL listing in it releases when it alone decides, beside it a newer CRL's removeFromCRL listing counts and revokes and an expired CRL's listing, newer or older, does not count, as beside any usable CRL (CRL-016), and as the newest usable CRL it decides over an older one, so it clears an older CRL's listing. Before its thisUpdate it is `crl_not_yet_valid`, as any CRL is. Its other defects decide exactly as they would with nextUpdate present (CRL-020), and a missing nextUpdate alone never makes it replaceable: with no other defect it is usable, so the status of a certificate it decides is known and no source is asked about it, however old the CRL is (CRL-033; one that another key of the issuer signed is another matter, CRL-080). The result then names it (CRL-069). A rejection names its CRL in `details.crl`, whose `next_update` is then left out.

- **Status:** Decided
- **Decided by:** owner, PR #187 (2026-12-09, in the Claude conversation): follow the references. It replaces the earlier rule, a written argument stricter than the references (without a listing such a CRL was `invalid_crl`, `missing_next_update`, since RFC 5280 section 5.1.2.5 requires nextUpdate), and what the owner had kept of it in PR #143 (2026-12-01, CRL-T021: a newer CRL without nextUpdate did not clear a listing in an older usable CRL). That a source is not asked to replace such a CRL: owner, PR #64; owner, PR #143 (2026-12-01, CRL-T023), delegated to the references where OpenSSL and Bouncy Castle agree; kept by PR #187, since which the CRL is used and not reported.
- **Pins:** acceptance
- **Sources:**
  - OpenSSL 3a3f1356 crypto/x509/x509_vfy.c:1555-1587 (ossl_x509_check_crl_time): nextUpdate is compared only when present (:1574), so a CRL without it is never expired, scores valid and is used, its entries revoke, and no store lookup follows.
  - Bouncy Castle e03fee0b prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:42-45: a CRL is kept when "nextUpdate == null || nextUpdate.after(validityDate)", and its entries are read; pkix/src/main/java/org/bouncycastle/pkix/jcajce/PKIXCRLUtil.java:66-67 (findCRLs) does the same, so nothing is fetched for it. Where prov fetches before it looks at any CRL (CRL-019), it does so with nextUpdate or without.
  - BoringSSL crypto/x509/x509_vfy.cc:414 (check_crl_time): the nextUpdate comparison runs only if the field is present, so such a CRL scores valid and no store lookup follows either.
  - RFC 5280 section 5.1.2.5: "Conforming CRL issuers MUST include the nextUpdate field in all CRLs. ... The behavior of clients processing CRLs that omit nextUpdate is not specified by this profile." The requirement is the issuer's; using such a CRL departs from no client rule, and rssig follows the references where the profile is silent.
- **Note:** The arguments the owner weighed (CRL-T098). rssig reads no CRL embedded in a signature, only supplied and retrieved ones. Retrieval is plain HTTP, so an on-path attacker could replay an old CA-signed CRL without nextUpdate under any option: a CRL that never expires cannot be shown stale, which is the risk this rule accepts. Restricting the rule to retrieved CRLs (option A) was rejected for that reason, and because it made the same file verify online but not offline. A CA publishes CRLs of this shape: Microsoft's `MicTimStaPCA_2010-07-01.crl` (crl.microsoft.com; v2, CRL number 178, thisUpdate 2025-05-29, no nextUpdate) covers the Time-Stamp PCA 2010 timestamp certificates, and under the earlier rule it alone stopped files timestamped under them from verifying with revocation on. The reader still judges such a CRL on a stand-in copy (CRL-056); one it cannot judge stays an `invalid_crl` a source may replace (CRL-057). The fixture `crl-root-no-next-update-aki.crl` is a synthetic CRL of the same shape.
- **Unit tests:** `a_crl_without_next_update_revokes_only_when_usable`, `a_crl_without_next_update_is_judged_by_its_other_defects`, `only_a_usable_covering_crl_clears_a_listing_without_next_update`, `a_crl_without_next_update_for_another_point_is_set_aside_if_admitted`, `a_crl_that_does_not_reencode_to_its_bytes_is_not_judged` in `engine/src/trust/revocation/tests.rs`.

### CRL-003: A listing in a CRL whose signature cannot be verified never counts

A CRL with a bad or unsupported signature is `invalid_crl` (`unsupported_signature_algorithm`) or `invalid_crl_signature`, and its entries are never read. It is set aside beside a usable CRL (CRL-012; beside one that another key of the issuer signed, CRL-079 says what a listing in it does).

One with an unsupported algorithm whose authorityKeyIdentifier names a key identifier the issuer is known not to have (as CRL-042 tells it) is set aside with no usable CRL beside it too, as one that fails its signature is: it is no failure, and the certificate is one without a CRL, which a source is asked about. What it lists still counts as unread: no other key's CRL clears the certificate beside it (CRL-079), and TIME-015 discounts nothing.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle) that the entries are never read; that such a CRL is set aside is CRL-012's; owner, PR #143 (2026-12-01, in the Claude conversation, delegated to the references where OpenSSL and Bouncy Castle agree): one of an unsupported algorithm that names another key is set aside
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2257-2323 (check_crl) fails the CRL at its signature (:2318-2321) before cert_crl (:2326-2352) reads entries.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:566-587 (processCRLG, called at :1647) throws before processCRLJ (:1703) reads entries.
  - A CRL that names another key: OpenSSL crypto/x509/x509_vfy.c:1843-1848 (get_crl_score) drops it before its signature is read, and Bouncy Castle, same file, :1716-1719 (checkCRL) goes on to the next after any failure.
- **Unit tests:** `a_crl_that_cannot_be_verified_is_set_aside_only_where_it_names_another_key` and `a_listing_that_cannot_be_verified_keeps_time_015_from_discounting` in `engine/src/trust/revocation/tests.rs`.

### CRL-005: A listing in a current CRL with a malformed AKI counts beside a usable CRL

A correctly signed CRL of the issuer that lists the certificate revokes even if its authorityKeyIdentifier is malformed, when it is at least as new as the usable CRL beside it. Alone it is `invalid_crl`. A malformed identifier does not make the issuer's statement less authentic.

An identifier whose fields are out of order or repeated is malformed only where a field stands after `[2]`, the last. Elsewhere (`[1][0][2]`, `[1][0]`, `[0][0]`, `[1][1][2]`) the decoder drops the field, and the CRL is used as any other: alone it clears and revokes. So is one whose authorityCertIssuer holds an x400Address that PATH-013 reads.

- **Status:** Decided
- **Decided by:** owner, PR #60 (the references disagree; closest to OpenSSL; fails closed); a CRL with a dropped field by the owner, PR #402 (2026-12-24, in the Claude conversation, "Keep using it (Recommended)": the signature already proves the CA made the list); one with an x400Address by the owner, PR #597 (2027-01-01, PATH-T012, in the Claude conversation, "Read it too (Recommended)": "ACCEPTS MORE: such a CRL, correctly signed by the issuer, can clear a certificate.")
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x_crl.c:265-269 (crl_cb): a malformed AKI, one with any field out of order or repeated included (crypto/asn1/tasn_dec.c:440-453, :469-471), leaves crl->akid NULL and sets EXFLAG_INVALID, which crypto/x509/x509_vfy.c never reads for a CRL; crypto/x509/v3_purp.c:1353 (X509_check_akid) treats a NULL akid as a match, so get_crl_sk (x509_vfy.c:1603-1633) can select the CRL and cert_crl (x509_vfy.c:2344) reports the listing: revoked if that CRL has the later lastUpdate, or an equal one and comes first; otherwise good.
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/RFC3280CertPathUtilities.java:255-280 (processCRLF, used by X509RevocationChecker): the CRL's AKI is not read; revoked or good by CRL iteration order.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:379-393 (processCRLF): AuthorityKeyIdentifier.getInstance throws an uncaught IllegalArgumentException, or the result is good if the well-formed CRL is iterated first; never revoked.
  - BoringSSL crypto/x509/x_crl.cc:157-161 (crl_cb): returns 0, so the CRL fails to parse and is never used; never revoked.

### CRL-006: A role-only partition counts for its role

An issuingDistributionPoint that names no point, with onlyContainsUserCerts or onlyContainsCACerts TRUE, scopes its CRL by role alone. For a certificate of that role the CRL decides, and supersedes an older one, as a full CRL does, with what TIME-015, TIME-017 and CRL-016 let pass. A certificate of the other role is without a CRL (`revocation_unknown`); both flags TRUE cover none. Where the certificate has points for the CRL and each carries reasons, or is one of too many relative ones, its listing counts but it does not decide (CRL-081). Without a TRUE flag it is unusable (CRL-056).

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle) that its listing counts; owner, PR #595 (2027-01-01, CRL-T153, in the Claude conversation, "Use the CRL (Recommended)"): it decides alone, and may supersede an older full CRL; owner, PR #595 (2027-01-01, CRL-T153, in the Claude conversation, "Same as a full CRL (Recommended)"): what TIME-015, TIME-017 and CRL-016 let pass in or beside a full CRL passes in or beside this one
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2152-2160 and :2197-2199 (crl_crldp_check): role flags are checked first, and an issuingDistributionPoint with no distpoint is in scope for a certificate of that role.
  - Bouncy Castle core PKIXCRLValidator.java:72-75 (checkDistributionPointName): names are compared only when the IDP has one; :200-229 (checkOnlyContains): the onlyContains flags then admit or reject by role.
  - RFC 5280 section 5.2.5: "If the distributionPoint field is absent, the CRL MUST contain entries for all revoked unexpired certificates issued by the CRL issuer, if any, within the scope of the CRL."
  - Points with reasons: OpenSSL (x509_vfy.c:2184-2188) leaves the status open; Bouncy Castle uses the CRL under an assumed point without reasons (CRL-066). Written argument: they differ, so rssig rejects, unless a further point has none (CRL-010).
  - webpki refuses such a CRL (src/crl/types.rs:559-564, `UnsupportedCrlIssuingDistributionPoint`): a [predicted difference](testing.md#crl-differential).
- **Unit tests:** `a_role_without_a_point_is_read` in `engine/src/trust/rssig_crl/tests.rs`; `a_role_without_a_point_is_a_predicted_difference` in `engine/src/trust/crl_differential/tests.rs` and `engine/src/trust/crosscheck/tests.rs`; `crl_a_revocation_in_a_role_partition_without_a_point_counts` in `tests/cli/crl_applicability.rs`.

### CRL-007: A CRL may be signed by any certified key of the certificate's issuer

A certificate's CRL is looked for under its issuer's key first. A CRL that key
did not sign is used too when its authorityKeyIdentifier names, by key
identifier or else by issuer and serial number, not the issuer's certificate but
another whose key did. That one has the issuer's name (CRL-041), a KeyUsage, if
any, that permits cRLSign, and either:

- stands above the issuer on the path, the root included, and is judged as the
  path is; or
- is embedded, and certified by a path of its own to the same root (CRL-078).

No signer counts that has the certificate's own key, or has it above it on its
path. A CRL that names no certificate is read under the issuer's key alone. Any
certificate of that name certified under the root qualifies, another CA's too.
CRL-079 weighs such a CRL against the issuer's own; CRL-080 says when a source
is asked first. Where the chosen CRLs do not tell two issuers of one name apart
(CRL-008), another key's is not used.

- **Status:** Decided
- **Decided by:** owner, PR #375 (2026-12-23, CRL-T092, in the Claude
  conversation, "Any certified signer": "Any same-named certificate that chains
  to the same root and is not revoked. Accepts most, and rejects more. Close to
  Bouncy Castle's default (no same-root check seen there); OpenSSL only with a
  flag that is off. Pro: should fix all 8 (not prototyped). Con: a second chain
  search and revocation check; a mistake could let another CA hide a
  revocation."; the 8 are valid PKITS tests; it was not the recommended option,
  which took only a CA certificate higher on the same path); for the rollover
  path whose keys each sign a CRL, references agree (OpenSSL, BoringSSL, Bouncy
  Castle; OpenSSL run as a maintenance step), CRL-T004; that a CRL naming no
  certificate is read under the issuer's key alone was decided under the owner's
  answer, since a forged CRL would else start a search over the file's
  certificates
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 6.3.3 (f): the signer's own path, to the same anchor, and
    cRLSign; section 6.1: key rollover.
  - OpenSSL `crypto/x509/x509_vfy.c:1863-1909` (`crl_akid_check`) takes only a
    signer above on the path, unless a flag is set: rssig accepts more.
  - Bouncy Castle `RFC3280CertPathUtilities.java:354-520` (`processCRLF`) tries
    every certificate of the name, also for a CRL that names none: rssig rejects
    more.
  - [PKITS](pkits.md) needs it, as in 4.5.1.
- **Unit tests:** `a_crl_signer_on_the_path_is_judged_as_the_path_is`,
  `a_crl_signer_has_the_issuers_name`,
  `a_crl_signer_may_have_another_kind_of_key_than_the_issuer`,
  `a_key_higher_on_the_path_signs_only_as_the_issuer`,
  `a_key_higher_on_the_path_needs_crl_sign`,
  `no_crl_signer_speaks_of_a_certificate_with_the_roots_key`,
  `a_crl_signers_path_apart_from_the_certificates_key_is_found_in_any_order`,
  `a_certificates_own_key_is_known_in_either_form_of_its_point`,
  `a_key_is_compared_by_value`,
  `one_crl_for_two_issuers_of_one_name_must_name_its_key`,
  `a_path_ambiguous_by_a_crl_of_another_key_leaves_the_next_one_to_be_tried`,
  `a_status_of_the_issuers_own_crl_stays_on_a_path_another_keys_crl_shares`,
  `the_configured_roots_key_signs_only_for_its_name`,
  `a_crl_signer_signs_for_an_issuer_that_may_not`,
  `one_crl_of_a_key_written_two_ways_is_not_ambiguous`,
  `a_relative_partition_of_another_key_is_read_as_the_issuers_own`,
  `a_crl_signer_under_another_root_of_the_roots_name_signs_nothing`,
  `a_crl_of_another_key_is_used_beside_a_root_without_a_key_identifier`,
  `a_crl_signer_under_a_root_that_does_not_decode_or_repeats_changes_nothing`
  and `a_crl_signers_role_decides_which_partition_clears_it` in
  `engine/src/trust/crl_signer/tests.rs`;
  `only_a_crl_that_names_another_certificate_is_offered_to_another_key` in
  `engine/src/trust/revocation/tests.rs`.
### CRL-008: A rollover path with CRLs that name no key is rejected

With same-name CRLs that carry no authorityKeyIdentifier, the path is `certificate_chain_invalid` (`ambiguous_issuer_keys`) in either order. Two issuers on the path have one name when the certificates' issuer names match as CRL-041 matches a CRL to an issuer, since a CRL matched by name to the other issuer is what the rule guards against; that is every pair of names the path builder links (PATH-037, the same comparison), so neither a certificate nor a CRL escapes the rule by spelling an issuer in another ASCII case, ASCII white space or string type (a case of a self-issued rollover whose signer spells its issuer in another letter case, and one of a rollover whose two issuers' names differ in letter case, are rejected; with key-identified CRLs both verify under CRL-007).

- **Status:** Decided
- **Decided by:** owner, PR #60 (the references differ; BoringSSL is the tiebreaker and rejects, failing closed); owner, PR #143 (CRL-T035, 2026-12-01: compare the issuers' names canonically, as OpenSSL does and CRL-041 already does), carried out in PR #277 with CRL-041's comparison, which PATH-037 made necessary: before it the path builder linked only byte-equal names, so comparing bytes sufficed for a signer's issuer field; owner, 2026-12-15 (CRL-T127, "1 A", PR #293): CRL-041's comparison folds ASCII only, as OpenSSL's does.
- **Pins:** acceptance
- **Unit tests:** `crl_008_compares_issuer_names_as_crl_041_matches_them` in `engine/src/trust/path_check/tests/path_policies.rs`.
- **Note:** CRL-041's comparison is OpenSSL's `X509_NAME_cmp`, which OpenSSL uses both to match CRLs and to compare the issuers' names, so the two answers of CRL-T035 (OpenSSL's, CRL-041's) are one. Two issuers whose names differ only in a non-ASCII letter's case (`Zoë CA`, `ZOË CA`) are two names: neither's CRL matches the other's certificate, so each is decided by its own CRL, as in OpenSSL and Bouncy Castle. From PR #277 until CRL-T127 CRL-041 folded Unicode case, so such issuers were one name here and the path was rejected; the owner's CRL-T127 answer accepted that change (`crl_008_compares_issuer_names_as_crl_041_matches_them`, and a case of a rollover whose issuers differ in a non-ASCII space, which has two issuers and verifies).
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:1801-1861 (get_crl_score), :1614-1626 (get_crl_sk keeps one best CRL for a name) and :2318-2321 (check_crl has no fallback after a signature failure); crypto/x509/v3_purp.c:1353-1354 (a CRL without an authorityKeyIdentifier matches any key). Run with OpenSSL 3a3f1356 and 3.0.13, `openssl verify -crl_check_all -attime 1800000000`: 'CRL signature failure' at depth 0 or 1 depending on CRL order. Rejects.
  - BoringSSL crypto/x509/x509_vfy.cc:491-517, :666-694 and :753-761: the same logic. Rejects.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:1716-1719 (checkCRL skips a CRL that does not verify and tries the next). Accepts.
  - webpki 0.103.16: check_crls takes the first authoritative CRL by issuer name and IDP only, then verifies it under the certificate's issuer key. Rejects.
  - The references differ; the owner chose the tiebreaker (PR #60): the third reference, BoringSSL, rejects, and rejecting fails closed.

### CRL-009: A point-scoped CRL for a certificate that lists no points is rejected unless it names the issuer

A CRL that names a distribution point (including a CA-only one) is `invalid_crl` (`distribution_point_scope`) for a certificate that lists no cRLDistributionPoints; it is not set aside. With a full CRL of the issuer present, the full CRL is used (one that another key of the issuer signed clears no certificate that this one lists, CRL-079). The exception is the point RFC 5280 assumes for a CRL that no point of the certificate lists: a partition whose role flags admit the certificate and whose fullName holds the certificate's issuer (compared as CRL-041 compares names) or an entry of its issuerAltName, or whose name relative to its issuer (CRL-010) expands to such an entry, covers the certificate and decides like a full CRL. For a certificate that lists points, the same partition's scope is CRL-010's.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle) for a partition of another point or role; PR #48, confirmed in PR #60, where setting it aside was declined; owner, PR #281 (2026-12-15, CRL-T126, answer "3 B": OpenSSL's rule, so a partition named after the issuer or an issuerAltName entry decides, whether or not the certificate lists points); owner, PR #375 (2026-12-23, CRL-T132, "Use the list (Recommended)"): a partition that names its point relative to its issuer is used, so the answer "3 B" holds for it too
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 6.3.3, last paragraph: "repeat the process above with any available CRLs not specified in a distribution point but issued by the certificate issuer. For the processing of such a CRL, assume a DP with both the reasons and the cRLIssuer fields omitted and a distribution point name of the certificate issuer. That is, the sequence of names in fullName is generated from the certificate issuer field as well as the certificate issuerAltName extension."
  - OpenSSL crypto/x509/x_crl.c:358-361 sets IDP_ONLYCA; OpenSSL crypto/x509/x509_vfy.c:2157-2160 (crl_crldp_check) returns 0 for an end entity, and :2295 (check_crl) fails with X509_V_ERR_DIFFERENT_CRL_SCOPE.
  - OpenSSL 3a3f1356 crypto/x509/x509_vfy.c:2190-2199 (crl_crldp_check) with :2107-2143 (`idp_check_issuer`): a CRL of the certificate's issuer whose issuingDistributionPoint names the issuer's name or an issuerAltName entry is in scope, for any certificate. Measured with OpenSSL 3a3f1356 built for the comparison (`openssl verify -crl_check_all`): `good-path-basic.exe` with `crl-issuer-idp-issuer-name.crl` alone verifies; OpenSSL 3.0.13, before `idp_check_issuer`, reports "different CRL scope".
  - Bouncy Castle core PKIXCRLValidator.java:151-158 (checkDistributionPointName): the CRL is rejected with a distribution point name mismatch; RFC3280CertPathUtilities.java:1716-1729 reports the last such exception when no CRL is valid.
  - Bouncy Castle e03fee0b prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:1837-1860: once the certificate's points leave the status undetermined (always, for a certificate that lists none), the CRLs are tried with an assumed point named `directoryName` of the issuer, which such a partition matches.
- **Note:** a departure, the owner's answer in CRL-T126: an issuerAltName-named partition decides as in OpenSSL, where Bouncy Castle's assumed point names the issuer only (accepts more than Bouncy Castle).

### CRL-010: A partition's scope matches every name RFC 5280 matches

A named partition's listing counts when one of its names matches one of a point
of the certificate, or is the certificate's issuer or in its issuerAltName
(CRL-009). A point with a cRLIssuer matches only when a directoryName in it is
the CRL's issuer; one with neither name nor cRLIssuer always.

Such a partition decides only by a point with a name and neither reasons nor a
cRLIssuer, or, when no point matches, by the issuer or issuerAltName.

URIs compare byte for byte, directoryNames by CRL-041, others by their DER. A
nameRelativeToCRLIssuer is expanded first, as one RDN: a partition's under the
CRL's issuer, a point's under its cRLIssuer's first directoryName or else the
certificate's issuer (at most 16, CRL-081). CRL-082 has names only OpenSSL finds
equal.

Beside points, or an issuerAltName, that cannot be read, repeat or hold a name of
no Unicode text, every named partition's listing counts; none decides by such an
issuerAltName, or at all beside such points.

- **Status:** Decided
- **Decided by:** owner, PR #375 (2026-12-23, CRL-T130, in the Claude
  conversation, "Read the names (Recommended)": "Compare such names as OpenSSL
  does. Accepts more: such a list alone can clear a certificate. Also rejects
  more: its revocations count."): a name x509-cert does not decode is read and
  compared; owner, PR #409 (2026-12-24, CRL-T130, in the Claude conversation,
  "Match as OpenSSL (Recommended)": "Accepts more: (1) a CRL scoped to one of
  those names can clear the certificate alone and, if newest, overrides an older
  revocation, even in a full CRL; (2) a revocation in a CRL scoped elsewhere
  stops counting beside a CRL that clears. Either can turn a certificate
  reported revoked today into a verified one."): so are those of an
  issuerAltName; owner, PR #490 (2026-12-25, PATH-T069, in the Claude
  conversation, "Ignore the extension (Recommended)", with "same rule as a
  malformed UniversalString there"): no name of an issuerAltName is matched when
  a directoryName in it is no Unicode text; owner, PR #490 (2026-12-25,
  PATH-T069, in the Claude conversation, "Accept them (Recommended)"): so a
  partition that only such an entry matched no longer keeps a file from
  verifying (setups 1, 3 and 4 that CRL-013 quotes), nor one elsewhere ("Accept
  whole effect (Recommended)", quoted there); owner, PR #375 (2026-12-23,
  CRL-T132, in the Claude conversation, "Use the list (Recommended)": "Accepts
  more: a matching list alone can clear a certificate. OpenSSL and Bouncy Castle
  do this by default."): a partition that names its point relative to its issuer
  is used; owner, PR #281 (2026-12-15, CRL-T126, answers "1 A" and "2 A": match
  as RFC 5280 and both references do, and let a match by any name form decide);
  earlier, references agree (OpenSSL `crl_crldp_check`, Bouncy Castle
  processCRLB2), refined after review of PR #60, and owner, PR #143 (2026-12-01,
  CRL-T019, delegated to the references where they agree): a URI matches byte
  for byte; owner, 2026-12-15 (CRL-T127, "2 A", in the Claude conversation, PR
  #293): a directoryName scope matches by CRL-041's ASCII-only comparison, so a
  partition named in another non-ASCII spelling is out of scope
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 sections 6.3.3 (b)(2)(i) and 4.2.1.13.
  - OpenSSL `crypto/x509/x509_vfy.c:2024-2200`, `v3_genn.c:99-164` stops at the
    first matching point; rssig, as the RFC, decides by a later one without
    reasons: accepts more. It ignores such an issuerAltName: rssig rejects more.
  - Bouncy Castle `RFC3280CertPathUtilities.java:1830-1859` tries a partition
    named after the issuer only once the points leave the status open; rssig, as
    OpenSSL, accepts more. For a cRLIssuer `PKIXCRLValidator.java:240-264` asks
    for indirectCRL; rssig, as OpenSSL, counts the listing, but never decides.
- **Unit tests:** `a_listing_counts_only_on_a_positive_scope_match`,
  `a_listing_counts_on_every_name_rfc_5280_matches`,
  `a_partition_decides_on_a_plain_point_or_the_issuer_name`,
  `a_relative_partition_counts_beside_other_crls_as_any_usable_crl_does`,
  `a_relative_name_that_does_not_decode_decides_nothing`,
  `a_matched_point_keeps_the_issuer_name_from_deciding`,
  `an_issuer_alt_name_x509_cert_does_not_decode_is_matched_and_a_malformed_one_fails_closed`,
  `a_partition_naming_the_issuer_in_a_private_tag_does_not_cover`,
  `a_name_that_could_not_be_encoded_matches_nothing` and
  `unreadable_certificate_points_never_discard_a_partition` in
  `engine/src/trust/revocation/tests.rs`;
  `names_that_differ_in_der_alone_do_not_match`,
  `a_name_x509_cert_does_not_decode_is_read_as_openssl_compares_it` and
  `a_value_both_read_has_the_names_the_decoder_gives` in
  `engine/src/trust/written_names/tests.rs`.
### CRL-011: Nothing is fetched for an input that cannot verify

Before the first request the whole input is verified once without revocation, so an untrusted chain, an invalid nested signature, later signer or bundle member is the result and no source is asked.

- **Status:** Decided
- **Decided by:** OpenSSL followed for an untrusted chain; written argument (privacy) for the rest of the input; owner, PR #143 (2026-12-01, in the Claude conversation, POLICY-T005, option A), for `--signatures any`: no source is asked while a signature `any` would set aside fails
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:266-284 (verify_chain): build_chain, which requires a trust anchor, runs before check_revocation (:276), so no CRL is looked up for a chain that does not reach a trusted root.
  - Verifying the whole input (nested signatures, later signers, bundle members) before any request has no reference equivalent; it is a written privacy argument in docs/crl-retrieval.md: an input that cannot verify must not cause network requests.
- **Note:** under `--signatures any` the rule is unchanged: a signature that `any` would set aside still stops the run before any request, and its failure is the result (`crl_retrieval_asks_nothing_while_a_signature_fails_under_either_policy` in `engine/src/tests/signature_policy.rs`). The owner kept this in PR #143 (2026-12-01, POLICY-T005: no request).
- **Note:** a path that ends at a configured root with an extension that does not decode or is there twice can be passed over in this verification, as PATH-013 says; with no other path its failure is the result and nothing is asked.

## Tier 2: availability

Acceptance pins whose breakage would reject a valid file or change what fetching can complete.

### CRL-012: The best usable CRL decides

An unusable CRL of the issuer is set aside when another CRL of that issuer is usable (beside one that another key of the issuer signed, CRL-079 says what a listing in it does); alone, it keeps its own exact error. Revocation is evaluated per certificate on each candidate path.

- **Status:** Decided
- **Decided by:** owner, PR #60 (one-time exception to the pinned-expectation rule: the earlier failures beside `good.crl` became verifications); Bouncy Castle followed where OpenSSL differs (Sources)
- **Pins:** acceptance
- **Sources:**
  - OpenSSL differs and rejects more: crypto/x509/x509_vfy.c:1592-1651 (get_crl_sk) keeps one CRL, the best by time, scope, critical extensions and whose key it names (:41-49, get_crl_score :1801-1861), of equals the newest and on equal dates the first (:1614-1626). Neither the signature nor the issuer's cRLSign is scored, and check_crl (:2292, :2318-2321) fails the CRL kept without trying another. Run with OpenSSL 3a3f1356 and 3.0.13: `forged.crl` before `good.crl`, of one date, is "CRL signature failure", and after it OK.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:1586-1731 (checkCRL): a CRL that fails a check is skipped (:1716-1719) and the next is tried; its error is thrown only when no CRL was valid (:1729).
  - RFC 5280 section 6.3.3 goes through each CRL while the status is not settled, which also lets a CRL that fails be passed over.

### CRL-013: A revocation in a CRL that does not cover the certificate does not count

A partition for another point or role, or a CRL whose issuingDistributionPoint is malformed, is never read for the certificate's entries (beside a CRL that another key of the issuer signed, CRL-079 says what a listing in one whose scope is malformed does). One that x509-cert decodes is read, unless a directoryName or a nameRelativeToCRLIssuer in it is no Unicode text (PATH-040). One it does not decode is read too when OpenSSL reads it (CRL-010), unless it has one of these: octets after the extension's value, a tag or a length that is not DER, a BOOLEAN, INTEGER, ENUMERATED, BIT STRING, NULL or OBJECT IDENTIFIER whose contents are not DER, a UTCTime under 13 octets or a GeneralizedTime under 15, or a string that is no Unicode text (PATH-040), each at any depth of an x400Address, an otherName's value or an attribute's too; such a value that is an EXTERNAL, EMBEDDED PDV or CHARACTER STRING with more than five constructed elements in one another in it, which OpenSSL refuses; a field repeated or out of order (CRL-067), an onlySomeReasons of more than 16 bits, an rfc822Name, dNSName or URI with an octet over 0x7F, a PrintableString outside its character set in an ediPartyName, an x400Address of no field, or an RDN of no attribute. A Name over 1 MiB, which OpenSSL refuses, is unread there too. Nothing else about the contents is checked, as OpenSSL checks nothing else: a SET in any order, a time of another form, a REAL or a string with a character its type does not have is read, and so are the point's own fields with unused bits set or a FALSE written out. One malformed name leaves the whole point unread.

- **Status:** Decided
- **Decided by:** owner, PR #60 (chose to follow the libraries; the earlier cases that pinned a revocation from a CRL that does not cover the certificate now verify); owner, PR #375 (2026-12-23, CRL-T130, in the Claude conversation, "Read the names (Recommended)": "Compare such names as OpenSSL does. Accepts more: such a list alone can clear a certificate. Also rejects more: its revocations count."): a scope is unread only when it is malformed; owner, PR #490 (2026-12-25, PATH-T069, in the Claude conversation, "Treat as malformed (Recommended)": "ACCEPTS MORE: a certificate this CRL lists as revoked verifies when a clean CRL signed by the issuer's own key covers it. Rejects more: this CRL no longer clears anything."): so is a scope with a directoryName that is no Unicode text; owner, PR #490 (2026-12-25, PATH-T069, in the Claude conversation, "Accept them (Recommended)": "ACCEPTS MORE when the ignored CRL was all that blocked the file: (1) the issuer's newer CRL un-revokes the certificate; (2) over 16 relative distribution points (CRL scope only); (3) CA key rollover, newest CRL names no key; (4) another issuer key revoked it, then issued a newer clean CRL."): such a CRL that does not list the certificate blocks no file either; owner, PR #490 (2026-12-25, PATH-T069, in the Claude conversation, "Accept whole effect (Recommended)": "ACCEPTS MORE: such a CRL neither counts nor blocks, whoever signed it or the clean CRL, also for CRL signers, intermediates and fetched CRLs. Worst case: a CRL signer revokes a file, but the CRL vouching for that signer is unused, so the file verifies beside the issuer's older clean CRL."): nor does it anywhere else, for a scope, a CRL signer's certificate (PATH-013) or an issuerAltName (CRL-010) with such a name
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2146-2198 (crl_crldp_check) and :1847-1853 (get_crl_score): a CRL whose issuingDistributionPoint does not match the certificate gets no CRL_SCORE_SCOPE and is not selected over a CRL that covers it.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:1678 (processCRLB2) with core PKIXCRLValidator.java:151-158 (checkDistributionPointName): a distribution point mismatch rejects the CRL before processCRLJ (:1703) reads entries.
  - An issuingDistributionPoint that does not decode: OpenSSL 3a3f1356 crypto/x509/x_crl.c:252-257 (crl_cb) does not load the CRL, and Bouncy Castle e03fee0b RFC3280CertPathUtilities.java:112-119 (processCRLB2) throws "Issuing distribution point extension could not be decoded.", so checkCRL (:1716-1719) skips the CRL; neither reads its entries.
- **Note:** a directoryName that is no Unicode text: OpenSSL 3a3f1356 does not load a CRL with one in a fullName (x_crl.c:252-257, through `x509_name_canon`, x_name.c:195-197); nor with a BMPString of odd length in a nameRelativeToCRLIssuer (crypto/asn1/tasn_dec.c:953-956); with another such name there it loads the CRL (`setup_idp`, x_crl.c:259-260) and matches it with no point that has a name, but with one that has only a cRLIssuer naming the CRL's issuer (`idp_check_dp`, x509_vfy.c:2032-2033), so there OpenSSL counts a listing that rssig does not: rssig accepts more. Bouncy Castle skips a CRL only for a BMPString of odd length (ASN1BMPString.java:101-105), so rssig accepts more than Bouncy Castle where such a CRL lists the certificate, and rejects more where it would clear it. x509-cert looks into neither an otherName's value nor an attribute's, so what is not DER in one leaves the point unread only beside a name x509-cert does not decode, and so does an RDN of no attribute. Of the forms OpenSSL reads and this rule calls malformed, the listing of a CRL that has one does not count where OpenSSL's may: the encoding breaks its own type, and RFC 5280 section 5.1 has a CRL in DER.
- **Unit tests:** `a_malformed_name_leaves_the_value_unread`, `a_malformed_point_is_not_read`, `a_well_formed_name_is_read_beside_one_x509_cert_does_not_decode` in `engine/src/trust/written_names/tests.rs`; `a_relative_name_that_does_not_decode_decides_nothing` in `engine/src/trust/revocation/tests.rs`; `an_extension_with_a_name_that_is_no_unicode_text_is_not_read` in `engine/src/tests/set_order.rs`; `a_partition_of_a_name_that_is_no_unicode_text_keeps_no_file_from_verifying` and `a_crl_left_unused_for_a_name_neither_counts_nor_blocks` in `engine/src/trust/crl_signer/tests.rs`; `a_partition_left_unused_for_a_name_keeps_no_source_from_being_asked` in `engine/src/tests/crl_signer_retrieval.rs`.

### CRL-014: A full CRL is in scope for any certificate

A CRL without an issuingDistributionPoint covers every certificate of its issuer, whatever points the certificate lists.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle) on the scope; where the certificate's point limits the reasons OpenSSL differs, and rssig follows RFC 5280 section 6.3.3 and Bouncy Castle (CRL-066)
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2146-2200 (crl_crldp_check): a CRL without an issuingDistributionPoint is in scope for any certificate, but for no more reasons than the first matching point has (:2186), so one that limits them leaves the status open.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:105-181 (processCRLB2): distribution point names are compared only when the CRL has an issuingDistributionPoint; :1837-1860 (checkCRLs) reads it again under an assumed point without reasons, as the last paragraph of RFC 5280 section 6.3.3 does.
- **Note:** this is about scope; for which revocation reasons such a CRL counts, where a point carries reasons and OpenSSL differs, is CRL-066.

### CRL-015: A CRL issuer whose KeyUsage lacks cRLSign signs no usable CRL, a configured root included

A CRL issuer whose KeyUsage extension is present and lacks cRLSign signs no usable CRL, supplied or fetched: its CRL is `invalid_key_usage` at `revocation`. Whether a source is then asked is CRL-018's. This holds for an intermediate and for a configured root alike. An issuer with no KeyUsage extension issues usable CRLs. Several configured roots for one anchor, and a root KeyUsage that does not decode, are CRL-053.

- **Status:** Decided
- **Decided by:** owner, PR #135 (decision of 2026-12-01, option "2 B"). OpenSSL, BoringSSL and Bouncy Castle agree. The owner declined option C, to reject a CRL from an issuer with no KeyUsage too. It was put to the owner as Bouncy Castle's rule, which it is only with a property set to false (Sources).
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.2.1.3: a CRL issuer's KeyUsage, when present, must include cRLSign; it has no trust-anchor exemption.
  - OpenSSL crypto/x509/x509_vfy.c:2292 (check_crl): a CRL issuer, a root included, whose keyUsage lacks cRLSign is X509_V_ERR_KEYUSAGE_NO_CRL_SIGN. `openssl verify -crl_check_all` (3a3f1356 and 3.0.13) rejects `good-path-basic.exe`'s chain with `crl-root-no-crl-sign.der` as the root ("key usage does not include CRL signing" at depth 1) and accepts it with `crl-root-no-key-usage.der`.
  - BoringSSL 289645a4 crypto/x509/x509_vfy.cc:724-731 (check_crl): the same check.
  - Context only (not a reference library under docs/decisions.md, "Sources"): Go go1.23.4 src/crypto/x509/x509.go:2463 (RevocationList.CheckSignatureFrom) rejects `KeyUsage != 0 && KeyUsage&KeyUsageCRLSign == 0`, the same rule.
  - Bouncy Castle e03fee0b prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:522-543 (processCRLF): rejects a keyUsage without cRLSign, and accepts a missing one unless `org.bouncycastle.x509.allow_ca_without_crl_sign` is set to false: `isOverrideSet(name, true)` (core/src/main/java/org/bouncycastle/util/Properties.java:748-766) is true when it is unset, and docs/specifications.md:120 says so. The pkix copy is the same (pkix/src/main/java/org/bouncycastle/pkix/jcajce/RFC3280CertPathUtilities.java:371-376).
  - webpki 0.103.16 src/crl/mod.rs:160 checks cRLSign for an intermediate issuer but src/verify_cert.rs:159 passes `issuer_key_usage = None` for a trust anchor ("TODO(XXX): Consider whether to track TrustAnchor KU"), so rssig reads the root's KeyUsage from the configured root certificate it keeps.
- **Note:** Before PR #135 a configured root whose KeyUsage lacked cRLSign still issued usable CRLs (PR #48), on the argument that an anchor is a key (PATH-011) and webpki does not track anchor KeyUsage. That exemption followed webpki's omission, not a rule: RFC 5280 has none, and OpenSSL and BoringSSL (and Go) reject such a CRL. The root's KeyUsage is now read for this one CRL rule; what an anchor's extensions say is still no path rule (PATH-011), only whether they decode (PATH-013) and stand once (PATH-014).

### CRL-016: A listing counts only from a current CRL, and the newest decides

A revocation in an expired CRL beside a fresh CRL that omits the serial does not count, unless another key of the issuer signed the fresh one, which then does not clear the certificate (CRL-079); alone, the expired CRL is `crl_expired`. Among usable CRLs the newest lastUpdate decides (a CRL of the issuer's key on the path before one of another key, CRL-079), so a listing in an older, still-valid CRL does not count beside a newer one, and alone it revokes. Without a usable CRL a listing is no definite revocation: its CRL's defect is reported, and with retrieval a source's newer usable CRL may decide (CRL-020, CRL-052). A usable CRL whose every entry for the serial has reasonCode removeFromCRL (8), and none of whose entries carries a critical extension, releases the certificate (see the glossary), whose revocation status is then good, when it alone decides: no other CRL of the issuer, whichever of its keys signed it (CRL-007), is usable for the certificate, and no other CRL's listing counts beside it (a current, covering listing at least as new, CRL-005). Beside another usable CRL no newer than it, or one of any age that another key signed where the issuer's key on the path signed this one (CRL-079), listing the certificate or not, the removeFromCRL listing still counts and revokes, as any authenticated listing does (PR #60); any other newer usable CRL decides on its own, as above. An entry for another serial releases nothing, and a second entry for the serial that revokes counts. A critical extension on any entry of the CRL, the reasonCode itself or another serial's invalidityDate, keeps the listing revoking: OpenSSL 3a3f1356 crypto/x509/x_crl.c:198-201 flags a CRL with any critical entry extension but certificateIssuer (which no usable CRL has, below), and cert_crl (x509_vfy.c:2337-2339) then fails it before reading entries; Bouncy Castle checks only the matched entry, and rssig fails closed. Such a CRL is usable all the same (CRL-072). When the release does not apply, the error names the newest counting listing that revokes, else the newest counting listing (for a timestamped signer or a TSA ([TIME-017](time.md#time-017-a-tsa-revoked-after-its-tokens-time-for-a-reason-rfc-3161-keeps-stays-valid)), one TIME-015 would have discounted is named only when no other listing that counts revokes: [TIME-015](time.md#time-015-a-signer-revoked-after-its-timestamp-for-a-reason-that-states-no-compromise-stays-valid)). A CRL without nextUpdate is current, so it is usable like any other here if rssig's reader admits it (CRL-056) and CRL-052 does not reject it (CRL-002): its listing counts, a newer one clears an older listing, and a released listing in it releases. On a timestamped file the timestamp authority's chain is checked first; a CRL that lists only the signer clears it, so the signer's listing is what is reported.

Two listings say nothing against the certificate, and do not count where the deciding CRL is signed by the issuer's own key and does not list it: one in a delta CRL whose every entry for the serial has reasonCode removeFromCRL, and one in an indirect CRL (indirectCRL TRUE) whose every entry for the serial is another CA's. An entry is of the CA its certificateIssuer names, else of the one the last entry before it with a certificateIssuer names, else of the CRL's issuer (RFC 5280 section 5.3.3); it is another CA's when those names hold no directoryName that is the CRL's issuer by CRL-041 or as OpenSSL compares names. In a CRL that is both, each entry may be either. The CRL must have no other defect but that its issuingDistributionPoint may name no point: a critical entry extension other than certificateIssuer, a certificateIssuer without indirectCRL TRUE, one on any entry that does not read or holds no directoryName, or anything else CRL-005, CRL-052 or CRL-056 finds, or a value as long as CRL-076 names, keeps the listing counting. So does a deciding CRL that lists the certificate itself (one that would release it, or whose listing TIME-015 would discount) or that another key signed (CRL-079). Such a CRL is still unusable: alone it is `invalid_crl` (`delta_crl`, `indirect_crl`). No usable CRL has an entry with a certificateIssuer, as the reader rejects each as indirect (CRL-056), so the entries of a usable CRL are all its issuer's.

- **Status:** Decided
- **Decided by:** owner (delegated the call), PR #60. OpenSSL and Bouncy Castle agree that an expired CRL's listing does not count; that the newest decides among equally scored CRLs is OpenSSL's and BoringSSL's rule, Bouncy Castle depending on its set's order, so BoringSSL breaks the tie; among usable CRLs rssig takes the newest as the deciding CRL, and a listing counts from any authenticated, current, covering CRL at least as new (PR #60). The removeFromCRL release: owner, PR #143 / PR #150 (2026-12-01, in the Claude conversation: release a certificate listed as removeFromCRL in the only CRL, CRL-T078; keep rejecting removeFromCRL beside a usable CRL, CRL-T022). Beside another usable CRL rssig can depart from both references and reject more: each reads one CRL, OpenSSL the best-scored (get_crl_score: a CRL with a critical entry extension scores lower), the newest among equals and the first on a tie (get_crl_sk :1611-1626), and Bouncy Castle the first valid complete one in its set's order (checkCRL :1619 stops once a full CRL covers all reasons). Beside a CRL that does not list the certificate, with no critical entry extension in either, both would release; beside one that does, the result depends on score and age (OpenSSL) or order (Bouncy Castle). The owner kept the PR #60 rule. For a CRL without nextUpdate: references agree that its listing counts beside an older CRL, after a review of PR #60 found that the earlier rule, which never took such a CRL as current, failed open; owner, PR #64: references checked at the owner's request, for its listing alone and beside a newer CRL; owner, PR #130 (2026-12-01): a listing in a CRL that CRL-052 rejects is no definite revocation; owner, PR #187 (2026-12-09, CRL-002): such a CRL is current, so a newer one clears, a released listing releases, and on a timestamped file the signer's listing is reported.
  The delta CRL's removeFromCRL and the other CA's entry: owner, 2026-12-01 (CRL-T006, PR #143: delegated to the references where OpenSSL and Bouncy Castle agree), CRL-T076. Decided without asking, each on the side that rejects more: the listing still counts beside a deciding CRL that lists the certificate or that another key signed, as the owner's answer is about a certificate a full CRL leaves good; a certificateIssuer in a CRL that does not say it is indirect, which OpenSSL refuses to load and Bouncy Castle ignores when it is not critical; and any other critical entry extension, as for a release.
- **Pins:** acceptance
- **Sources:**
  - A delta CRL's entry: OpenSSL 3a3f1356 crypto/x509/x509_vfy.c:1817 (get_crl_score) never takes a delta CRL as the full one, and :1510-1511 (check_cert_crl) skips the full CRL when the delta says removeFromCRL. Bouncy Castle e03fee0b reads a delta CRL only beside a complete one (prov/src/main/java/org/bouncycastle/jcajce/PKIXCRLStoreSelector.java:214) and clears a removeFromCRL status in step k (RFC3280CertPathUtilities.java:1706-1708).
  - Another CA's entry: OpenSSL x509_vfy.c:1821 sets an indirect CRL aside unless extended CRL support is asked for, and then x_crl.c:495-517 (crl_revoked_issuer_match) and :550 (def_crl_lookup) pass over an entry whose certificateIssuer, its own or the last before it, has no directoryName equal to the certificate's issuer; x_crl.c:142-155 (crl_set_issuers) refuses a certificateIssuer without indirectCRL TRUE. Bouncy Castle CertPathValidatorUtilities.java:803-810 (getCertStatus) looks an indirect CRL's entry up by issuer and serial.
  - OpenSSL crypto/x509/x509_vfy.c:1603-1633 (get_crl_sk): one best CRL is selected, the newer lastUpdate winning a tie; :2344 (cert_crl) reads entries from that CRL only. BoringSSL crypto/x509/x509_vfy.cc:666-694 (get_crl_sk) makes the same newest-CRL choice (:675-687).
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/RFC3280CertPathUtilities.java:708 walks its CRL set in no fixed order and stops at the first listing or once all reasons are covered, so it may revoke from the older CRL.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:42-49 (findCRLs): CRLs whose nextUpdate is not after the validation date are dropped before any entry is read.
  - OpenSSL 3a3f1356 crypto/x509/x509_vfy.c:2345-2346 (cert_crl): "if (rev->reason == CRL_REASON_REMOVE_FROM_CRL) return 2;", and check_cert_crl (:1510-1514) fails only on a 0 return, so the certificate is not revoked.
  - Bouncy Castle e03fee0b prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:1706-1708 (checkCRL, step k): "if (certStatus.isRevoked() && certStatus.getReason() == CRLReason.removeFromCRL) { certStatus.setUnrevoked(); }"; its pkix RFC3280CertPathUtilities.java:794-797 does the same.
  - RFC 5280 section 6.3.3 (k): "If (cert_status is removeFromCRL), then set cert_status to UNREVOKED."
  - RFC 5280 section 5.3.1: "The removeFromCRL (8) reasonCode value may only appear in delta CRLs". rssig uses no delta CRL (CRL-T079), so the CRL that releases is always a complete CRL carrying the code where RFC 5280 does not allow it. rssig departs from section 5.3.1 as both references do: neither checks that the CRL is a delta before releasing (OpenSSL's cert_crl runs on the full CRL at check_cert_crl :1512; Bouncy Castle's step k follows processCRLJ on the complete CRL at :1703), and the owner chose to follow them. Rejecting such a CRL as malformed was not chosen.
  - BoringSSL (crypto/x509/x509_vfy.cc:768-790, cert_crl) and webpki 0.103.16 revoke on any entry; OpenSSL and Bouncy Castle, which agree, are followed.
  - Two entries for the serial (a CRL may list it twice, CRL-064): the release needs every entry to carry removeFromCRL, and a second entry that revokes counts. OpenSSL and Bouncy Castle read one entry: OpenSSL 3a3f1356 crypto/x509/x_crl.c:521-559 (def_crl_lookup) the first of the serial after `qsort` (crypto/stack/stack.c:527-534), whose order among equal serials C does not define, and Bouncy Castle e03fee0b X509CRLImpl.java:327-344 (getRevokedCertificate) the first in the CRL's order, so both release when the removeFromCRL entry comes first and revoke when it comes second (OpenSSL 3a3f1356 and 3.0.13 on glibc 2.39: `crl-root-signer-listed-twice-remove-from-crl-first.crl` OK, `-last.crl` revoked, `crl-root-signer-listed-twice-remove-from-crl.crl`, both entries removeFromCRL, OK). rssig departs from both and rejects more: decided without asking (AGENTS.md, "Ask the owner first", CRL-T091, PR #311), because the entries' order is not part of what the CRL states, so a CRL that lists the certificate as revoked in any entry is not read as releasing it. Before CRL-T091 this rule was in force and its sources said the references agreed on it; neither the rule nor any verdict changed.
- **Unit tests:** `a_remove_from_crl_listing_releases_only_when_its_crl_alone_decides`, `a_listing_that_revokes_nothing_of_the_issuer_does_not_count_beside_a_full_crl` and `a_named_issuer_is_read_once_for_a_serial` in `engine/src/trust/revocation/tests.rs`.

### CRL-017: A path that verifies with its CRLs is accepted whatever another path does

A candidate path that passes every check, with its CRLs, is accepted whatever another candidate path does or lacks, but for what is judged once the search has ended (CRL-008, CRL-082, CRL-084, LIMIT-011, PATH-013, PATH-014). For an RDP signer each usage is a candidate path: when one usage fails its path (`invalid_eku`) and another lacks only a CRL, supplying or fetching that CRL verifies the file.

- **Status:** Decided
- **Decided by:** Bouncy Castle followed (OpenSSL builds one chain and has no equivalent); for RDP usages, written argument (no reference has multi-EKU acceptance; `docs/rdp.md`)
- **Pins:** acceptance
- **Sources:**
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCertPathBuilderSpi.java:135-270 (build): every candidate issuer is tried and a path that validates is returned; a failed candidate only sets certPathException (:268).
  - OpenSSL crypto/x509/x509_vfy.c:3925 (build_chain) builds one chain and :1444-1537 (check_cert_crl) checks that chain only; it has no second path to fall back on, so Bouncy Castle is followed.
  - No reference library has an equivalent: accepting an RDP signer under any one of several EKUs is an rssig RDP rule (docs/rdp.md). Written argument: the signer is acceptable under serverAuth and only lacks a CRL, so the missing CRL, which a source can supply, is the result rather than the other EKU's path failure.
  - On main, retrieval ran after a preliminary pass without revocation, which succeeded through serverAuth, so the CRL was fetched and the file verified; the fetch case restores that.
- **Note:** two checks judge only the path a search accepts, after its revocation where that is checked, and their failure ends that search though another path would pass: a configured root with an extension that does not decode (PATH-013) or is there twice (PATH-014) and issuers whose CRLs cannot be told apart (CRL-008). A path that only a retrieved body that did not load turned down ends it too (CRL-084). An RDP signer's next usage is a search of its own, and the check before the first request can go on past such a root (PATH-013).

### CRL-018: A CRL with a bad signature is not refreshed

A supplied CRL with a bad signature (no key that may sign it, CRL-007, did) is `invalid_crl_signature` and nothing is requested, even if the source holds a good CRL, unless a CRL of another certified key beside it makes the certificate wait for the source (CRL-080). Likewise, with the same exception, an issuer without cRLSign (CRL-015) is not asked about: a fetched CRL has the same issuer.

- **Status:** Decided
- **Decided by:** owner, PR #64: BoringSSL decides (OpenSSL and BoringSSL report without a second lookup; Bouncy Castle fetches); owner, 2026-12-15 (CRL-T127, "5 A", in the Claude conversation, PR #293): a CRL is forged here only when it claims the issuer by CRL-041's ASCII-only comparison, so one whose authorityCertIssuer names the issuer's certificate only beyond ASCII is set aside and the source is asked (a case supplying such a CRL fetches and verifies), as OpenSSL ignores such a CRL
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2206-2254 (get_crl_delta) consults lookup_crls (:2228) when the best supplied CRL scores below CRL_SCORE_VALID (:45-46: no unhandled critical extension, time and scope; get_crl_score :1801-1861); the signature is not scored and its failure is reported at :2318-2321 without another lookup.
  - BoringSSL crypto/x509/x509_vfy.cc:697-717 (get_crl) looks CRLs up in the store on the same condition.
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/X509RevocationChecker.java:797-863 turns any checkCRL failure but a revocation into 'no valid CRL found', and :468-492 then fetches from the certificate's distribution points when fetching is enabled.

### CRL-019: An expired supplied CRL is refreshed

With a source, an expired supplied CRL is refreshed from the certificate's points and the fetched CRL decides.

- **Status:** Decided
- **Decided by:** owner (delegated the call), PR #60; Bouncy Castle followed (OpenSSL does not fetch)
- **Pins:** acceptance
- **Sources:**
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:42-49 drops CRLs past nextUpdate. When fetching is enabled, and the caller named no store for a point, prov fetches from the certificate's distribution points before it looks at a CRL (RFC3280CertPathUtilities.java:1779, CertPathValidatorUtilities.java:571-631), and pkix after it found none valid (X509RevocationChecker.java:468-492); either way a fetched CRL decides in place of the expired one.
  - OpenSSL crypto/x509/x509_vfy.c:2206-2254 (get_crl_delta): CRLs come from ctx->crls and the store lookup only; the verifier does not fetch.

### CRL-020: A supplied CRL the references would look past is refreshed

A not-yet-valid CRL, an unusable issuingDistributionPoint, an unknown critical extension, a delta, indirect or reasons-partitioned CRL, or a malformed CRL is replaceable: a source is asked, and a fetched CRL that passes the same checks decides. A malformed CRL does not stop the search for another, alone or beside an expired one. A CRL without nextUpdate that has another defect is no different: its other defects decide exactly as they would with nextUpdate present, so a replaceable defect is replaced by a source's CRL (a missing nextUpdate is no defect, to the references and to rssig, CRL-002).

- **Status:** Decided
- **Decided by:** owner, PR #64: follow OpenSSL and Bouncy Castle where they agree, BoringSSL where they differ; replaces the Observed rule that only an expired CRL is refreshed; for a CRL that does not decode the three references agree; one whose authorityKeyIdentifier alone is malformed OpenSSL uses as it is (CRL-005)
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2206-2254 (get_crl_delta) consults lookup_crls (:2228) when the best supplied CRL scores below CRL_SCORE_VALID (:45-46: no unhandled critical extension, time and scope; get_crl_score :1801-1861); the signature is not scored and its failure is reported at :2318-2321 without another lookup.
  - BoringSSL crypto/x509/x509_vfy.cc:697-717 (get_crl) looks CRLs up in the store on the same condition.
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/X509RevocationChecker.java:797-863 turns any checkCRL failure but a revocation into 'no valid CRL found', and :468-492 then fetches from the certificate's distribution points when fetching is enabled.
  - BoringSSL crypto/x509/x_crl.cc:121-161 (ASN1_OP_D2I_POST): a CRL with an unsupported version, or a malformed issuingDistributionPoint or authorityKeyIdentifier, fails to decode and never joins the CRLs consulted, so the store is looked up as if it were absent.
  - OpenSSL crypto/x509/x509_vfy.c:2219-2234 (get_crl_delta): a CRL without the scope score is not valid, so lookup_crls consults the store, which here answers by certificate.
  - OpenSSL crypto/x509/x509_vfy.c:1574 (ossl_x509_check_crl_time) and BoringSSL crypto/x509/x509_vfy.cc:414 check nextUpdate only when present, so a missing nextUpdate is no defect to them and the scope miss decides, as for the same CRL with nextUpdate.
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/X509RevocationChecker.java:797-863 turns the scope failure into 'no valid CRL found' and :468-492 then fetches.
  - OpenSSL crypto/x509/x_crl.c:252-257 (crl_cb) does not load a CRL whose issuingDistributionPoint does not decode; one it marks IDP_INVALID scores 0 (crypto/x509/x509_vfy.c:1810-1811), and the store lookup still runs when no CRL scores valid (:2219-2234).

### CRL-021: A point-scoped CRL for a certificate that lists no points is replaced by certificate

The certificate is asked about by certificate and issuer, and a full CRL from the source decides. A source that answers only by URL has nothing to fetch, so `invalid_crl` stands (CRL-009). A partition named after the issuer or an issuerAltName entry is no such CRL: it covers the certificate and decides, and nothing is asked (CRL-009), unless another key of the issuer signed it (CRL-080).

- **Status:** Decided
- **Decided by:** owner, PR #64; owner, PR #281 (2026-12-15, CRL-T126, answer "3 B")
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x_crl.c:358-361 sets IDP_ONLYCA; crypto/x509/x509_vfy.c:2157-2160 (crl_crldp_check) returns 0 for an end entity, and :2295 (check_crl) fails with X509_V_ERR_DIFFERENT_CRL_SCOPE.
  - Bouncy Castle core PKIXCRLValidator.java:151-158 (checkDistributionPointName): the CRL is rejected with a distribution point name mismatch; RFC3280CertPathUtilities.java:1716-1729 reports the last such exception when no CRL is valid.
  - OpenSSL crypto/x509/x509_vfy.c:2219-2234 (get_crl_delta): a CRL without the scope score is not valid, so lookup_crls consults the store, which here answers by certificate.
  - BoringSSL crypto/x509/x509_vfy.cc:697-717 (get_crl): a CRL scored below valid, here without the scope score, is followed by a store lookup by issuer name.

### CRL-022: A source completes another path beside a revoked one

With `--fetch-crls`, the path named under CRL-031 is refreshed and the file verifies through it.

- **Status:** Decided
- **Decided by:** Bouncy Castle followed, under the owner's delegated call to refresh CRLs, PR #60 and PR #64
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2206-2254 (get_crl_delta) consults lookup_crls (:2228) when the best supplied CRL scores below CRL_SCORE_VALID (:45-46: no unhandled critical extension, time and scope; get_crl_score :1801-1861); the signature is not scored and its failure is reported at :2318-2321 without another lookup.
  - BoringSSL crypto/x509/x509_vfy.cc:697-717 (get_crl) looks CRLs up in the store on the same condition.
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/X509RevocationChecker.java:797-863 turns any checkCRL failure but a revocation into 'no valid CRL found', and :468-492 then fetches from the certificate's distribution points when fetching is enabled.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCertPathBuilderSpi.java:135-270 (build): every candidate path is tried and one that validates is accepted, whatever another path's revocation.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:42-45 drops a CRL past nextUpdate, and with CRL distribution point fetching enabled (CertPathValidatorUtilities.java:571) a fresh CRL is fetched from the certificate's points.
  - OpenSSL builds one chain (crypto/x509/x509_vfy.c:3925 build_chain) and does not fetch, so it has no equivalent; the owner's delegated call to refresh expired CRLs follows Bouncy Castle (CRL-019, one of whose cases refreshes an expired supplied CRL from the source and verifies).

### CRL-023: The source decides transport; the core screens hygiene only

The verification core passes every listed URI to an injected source after hygiene screening; the source decides what to fetch.

- **Status:** Decided
- **Decided by:** owner, PR #60 (none of the references screens addresses in its verification core)
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2228: the verifier only calls lookup_crls; apps/lib/apps.c:2816-2839 (get_dp_url) and :2870-2903 (crls_http_cb): the scheme rule (http only) lives in the application callback.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/CrlCache.java:136-141 and :185-188: the fetch helper applies an optional scheme allow-list (unrestricted by default) and opens the URL.
  - BoringSSL crypto/x509/x509_vfy.cc:697-717 (get_crl): never fetches.

### CRL-024: One certificate's distribution points never end the run

An over-long URI is skipped; every other listed URI is offered to the source, however many, and the source decides how many it tries. The report keeps at most 16 failure entries about points and 16 about none per certificate (a source's first abort is always kept; a source's failure is about points, even one naming no URL, and so is a body rejected on load under a URL outside the request, since CRL-T049, though its URL is not recorded, CRL-055) and counts the rest in one `resource_limit_exceeded` entry each (`details.resource` `crl_failure_entries`, `details.omitted`). The engine's own retrieval limits do not end the run either: a certificate reached with the retained-byte cap full is not asked and its points are recorded as not tried (CRL-039), and a response past the entry bound or a body past the retained-CRL cap is recorded and not used (LIMIT-T004); only a limit of the verification itself ends it (LIMIT-003, LIMIT-011, LIMIT-012). A source's request and URL totals are the source's (CRL-039).

- **Status:** Decided
- **Decided by:** Bouncy Castle followed (OpenSSL's application fetch tries one URI; neither has such a limit); the offered-point cap was removed by CRL-T040 (PR #92), owner approval to be recorded there; a full retained-byte store leaves a certificate unasked instead of ending the run since CRL-T041; owner, PR #95 (approved); since LIMIT-T004 the supplied bytes checked up front, the response entries and the retained CRL count are recorded and the run goes on with the evidence gathered; it can accept an input the run used to end on (a library store over the byte cap; a body refused for the CRL count beside an older CRL that loaded); owner, PR #100 (approved 2026-11-27)
- **Pins:** acceptance
- **Sources:**
  - Bouncy Castle pkix X509RevocationChecker.java:623-666 (downloadCRLs) tries every URI of every point and ignores a failure; prov CertPathValidatorUtilities.java:588-631 tries each point's URIs until one loads, and fails only when no point gave a CRL. Neither limits how many.
  - OpenSSL's verifier fetches nothing (CRL-019). Its application callback, apps/lib/apps.c:2846-2863 (load_crl_crldp), takes the first `http` URI (:2816-2839, get_dp_url) and tries no other.
- **Unit tests:** `a_certificate_over_the_url_limits_is_skipped_point_by_point`, `the_report_bounds_failure_entries_per_certificate_not_the_points_offered`, `bodies_rejected_under_a_foreign_url_are_bounded_with_the_points_entries` (`engine/src/retrieval.rs`).

## Tier 3: result diagnostics

Diagnostics pins on the error code, stage or details a consumer matches; both outcomes reject.

### CRL-026: Missing evidence is `revocation_unknown`; a source has four outcome kinds

However a CRL could not be obtained, the code is `revocation_unknown`, with the cause (denied, failed, abort, unknown) in `crl_retrieval.failures`, unless an aborted source left a certificate without a CRL unasked or cut its request short (CRL-047). When no supplied CRL applies at all, CRL-001 returns it before path building.

- **Status:** Decided
- **Decided by:** owner, PR #60 design (the single code matches the references; the four kinds have no equivalent); owner, PR #84 (approved): an abort is excepted, as CRL-047 decides
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:1489 and :1527 (check_cert_crl): however a CRL could not be obtained, the result is the single X509_V_ERR_UNABLE_TO_GET_CRL.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/CertPathValidatorUtilities.java:1340: a single "No CRLs found for issuer" error, with lookup diagnostics appended to its message.
  - The four source kinds (denied, failed, abort, unknown) have no reference equivalent; they are the owner's design in PR #60, described in docs/crl-retrieval.md.

### CRL-027: Which error a rejected chain reports

A revocation is definite evidence and is reported over another path's failure that ranks below it (PATH-025); only a path that passes every other check and lacks CRLs can be completed, so its gap is named. With `--fetch-crls`, an unknown status that names nothing is followed by a check without revocation, which reports the path's own failure. Both results reject. A validity failure on another path ranks above a revocation and is reported instead, a lifetime-signing one too (TIME-011), but not a fractional expiry (TIME-014). For an RDP signer each usage is a candidate path: a revoked usage is reported over another usage's failure, whatever its rank, and names the certificates another usage only lacks a CRL for; when one usage fails its path (`invalid_eku`) and another only lacks a CRL, the missing CRL (`revocation_unknown`) is the result, because a source can supply it. LIMIT-010 (the stop of an RDP usage retry) may end the search before every usage is tried; the result is still the one this ranking gives over every usage.

- **Status:** Decided
- **Decided by:** written argument (`docs/crl-retrieval.md`); the `--fetch-crls` part changed at the owner's request in review of PR #60; for RDP usages, written argument (no reference has multi-EKU acceptance; `docs/rdp.md`); the reference to LIMIT's early stop added without asking in LIMIT-T007 (PR #119): it changes no result, only the work done (`docs/verification-budgets.md`); narrowed to the ranking without asking in CRL-T125 (PR #511): it said a revocation outranks every failure but TIME-011's
- **Pins:** diagnostics
- **Sources:**
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCertPathBuilderSpi.java:135-270 (build): every candidate issuer is tried and a path that validates is returned; a failed candidate only sets certPathException (:268).
  - OpenSSL crypto/x509/x509_vfy.c:3925 (build_chain) builds one chain and :1444-1537 (check_cert_crl) checks that chain only; it has no second path to fall back on, so Bouncy Castle is followed.
  - Written argument for a validity failure: PATH-025 keeps webpki's ranks, and both results reject. Reporting the revocation instead would, for an RDP signer, name every usage's gaps, so a source would be asked about more certificates and could complete a file rejected now.
  - No reference reports which of several rejected paths decides; the order is the written argument in docs/crl-retrieval.md (only a path that passes every other check and lacks CRLs can be completed).
  - No reference library has an equivalent: accepting an RDP signer under any one of several EKUs is an rssig RDP rule (docs/rdp.md). Written argument: the signer is acceptable under serverAuth and only lacks a CRL, so the missing CRL, which a source can supply, is the result rather than the other EKU's path failure.
  - Written argument, as for candidate paths (a case whose signer's issuer is also cross-certified by another root: the path through the issuer's certificate from the PATH-T001 root, which that root's CRL revokes, beside the cross path, which fails key usage, reports `certificate_revoked`): a revocation is definite evidence and is reported over another usage's path failure (here invalid_eku for codeSigning). Both reject.
- **Unit tests:** `a_revoked_usage_is_reported_and_names_another_usages_gaps` (`engine/src/rdp.rs`).

### CRL-029: A definite result keeps its code with `--fetch-crls`

A definite revocation or CRL failure is the result, as without fetching, and the rest of the input is not checked, unless there is a certificate to ask the source about, whose CRL could verify the file: one the failure names (CRL-027, CRL-031, CRL-036), or one that waits for the source once the CRLs of other keys are read (CRL-080), of another signature under `--signatures any` or whose issuer's own CRL failed (CRL-018). It stays where verifying again for other keys' CRLs alone passes the 64 reports (LIMIT-003). A limit met in asking about a certificate, or in the verification after it, can replace it, as can LIMIT-011's. An unknown status is the exception (CRL-027).

- **Status:** Decided
- **Decided by:** written argument
- **Pins:** diagnostics
- **Sources:**
  - Without --fetch-crls, a chain whose paths all fail the path checks reports revocation first, by CRL-027's ranking (a case where an unusable CRL on one path stands beside a path failing key usage reports that CRL's `invalid_crl`); with --fetch-crls a definite CRL failure or revocation keeps that code. Only an unknown status, which is no evidence, is replaced by the path failure with fetching (a case whose path fails key usage reports `invalid_key_usage` with `--fetch-crls` and asks the source nothing).
  - Only an unknown status that names nothing is followed by a check without revocation: it is no evidence, while these are.
  - Diagnostics only: both results reject.
- **Unit tests:** `a_revocation_keeps_its_code_where_other_keys_crls_pass_the_count_of_reports` and `a_limit_is_the_result_where_no_revocation_keeps_its_code` (`engine/src/tests/crl_signer_retrieval.rs`).

### CRL-030: A partition for another point is no evidence

The certificate is without a CRL, so the status is `revocation_unknown` and retrieval fetches its own point.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle)
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2146-2198 (crl_crldp_check) and :1847-1853 (get_crl_score): a CRL whose issuingDistributionPoint does not match the certificate gets no CRL_SCORE_SCOPE and is not selected over a CRL that covers it.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:1678 (processCRLB2) with core PKIXCRLValidator.java:151-158 (checkDistributionPointName): a distribution point mismatch rejects the CRL before processCRLJ (:1703) reads entries.

### CRL-031: A revocation names another path's refreshable certificates

A revocation on one candidate path names, in `details.certificates_with_expired_crl` or `details.certificates_with_replaceable_crl`, the certificates (each by its subject and SHA-256, [PATH-042](path.md#path-042-an-error-names-a-certificate-by-its-subject-and-sha-256)) of another viable path whose only CRLs a source could refresh. Paths with a CRL no refresh can fix are not named.

- **Status:** Decided
- **Decided by:** Bouncy Castle followed, under the owner's delegated call to refresh CRLs, PR #60 and PR #64
- **Pins:** diagnostics
- **Sources:**
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCertPathBuilderSpi.java:135-270 (build): every candidate path is tried and one that validates is accepted, whatever another path's revocation.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:42-45 drops a CRL past nextUpdate, and with CRL distribution point fetching enabled (CertPathValidatorUtilities.java:571) a fresh CRL is fetched from the certificate's points.
  - OpenSSL builds one chain (crypto/x509/x509_vfy.c:3925 build_chain) and does not fetch, so it has no equivalent; the owner's delegated call to refresh expired CRLs follows Bouncy Castle (CRL-019, one of whose cases refreshes an expired supplied CRL from the source and verifies).
  - OpenSSL crypto/x509/x509_vfy.c:2206-2254 (get_crl_delta) consults lookup_crls (:2228) when the best supplied CRL scores below CRL_SCORE_VALID (:45-46: no unhandled critical extension, time and scope; get_crl_score :1801-1861); the signature is not scored and its failure is reported at :2318-2321 without another lookup.
  - BoringSSL crypto/x509/x509_vfy.cc:697-717 (get_crl) looks CRLs up in the store on the same condition.
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/X509RevocationChecker.java:797-863 turns any checkCRL failure but a revocation into 'no valid CRL found', and :468-492 then fetches from the certificate's distribution points when fetching is enabled.
- **Unit tests:** `a_revocation_names_only_paths_a_source_could_complete` (`engine/src/trust/revocation/tests.rs`).

### CRL-032: A path a source could complete is reported over a stuck path

When no path is revoked, a viable path that only lacks, or has expired or replaceable, CRLs is reported ahead of a path whose CRL no refresh can fix; when every path is stuck, the status is `revocation_unknown` if a certificate on one has no CRL at all, with the most specific failure as `unusable_crl`, and otherwise that failure decides and nothing is asked. Such a certificate with a role-only CRL that does not decide for it (CRL-006) does not count there. That unknown status names the certificates of the stuck paths that have no CRL, or only expired or replaceable ones, so with `--fetch-crls` the source is asked about those alone (CRL-018). Acceptance with `--fetch-crls` follows from CRL-022.

- **Status:** Decided
- **Decided by:** written argument; that an unknown status names the certificates of stuck paths, without asking in CRL-T020 (PR #529): it was so before; owner, PR #595 (2027-01-01, CRL-T153, in the Claude conversation, "No, keep refusing"): beside a CRL no refresh can fix, a certificate with only a role-only CRL that is not for it is not asked about
- **Pins:** diagnostics
- **Sources:**
  - Written argument: the CRLs a source is asked for complete such a path, so its certificates are named first.
  - Written argument, where every path is stuck: an answer is read for the whole file. It can revoke the signer of another signature that `--signatures any` would accept, replace the bad CRL too, or complete another usage of an RDP signer.
  - A role-only CRL, and a forged one on the path: OpenSSL (crypto/x509/x509_vfy.c:2227-2228, :2318-2321) seeks another for the first and fails at the second; Bouncy Castle (X509RevocationChecker.java:468-506) downloads for both.
- **Unit tests:** `a_path_a_source_could_complete_is_reported_over_a_stuck_paths_failure` and `a_revocation_then_a_missing_crl_then_the_most_specific_failure_decides` (`engine/src/trust/revocation/tests.rs`); `an_answer_about_a_stuck_paths_certificate_revokes_another_signature`, `an_answer_about_a_stuck_paths_certificate_can_replace_the_bad_crl` and `an_answer_about_a_stuck_usages_certificate_completes_another_usage` (`engine/src/tests/crl_signer_retrieval.rs`).

## Tier 4: retrieval diagnostics

Diagnostics pins on which requests a source receives and how retrieval is reported.

### CRL-033: Retrieval asks per certificate, only about what lacks a CRL

Which requests are made. Each certificate the verifier reports without a usable CRL is asked about once in a verification, and no other certificate is. One that only a CRL of another key of its issuer clears counts as one without (CRL-080); under `--signatures any`, where the failure reported is another signature's, it is asked about too, once that failure names none that was not. The engine reuses no earlier answer: a certificate whose issuer name, authority key and CA role, or whose points, another certificate's request already carried is still asked (what the request carries is CRL-050's). So is one whose issuer's partition, named after the issuer (CRL-009), an answer in the same round brought; after a new full CRL that names no URL, verification runs first and may leave it covered. Answering a repeat without new work is the source's, as any reuse is the lookup callback's in OpenSSL; the built-in source's is CRL-051's.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle); the engine's issuer skip (a certificate with no new point, whose issuer, authority key and role were already asked about, was not asked) was removed by CRL-T041, leaving any reuse to the source (the built-in one reuses per-URL outcomes only, CRL-051); owner, PR #95 (approved); owner, PR #505 (2026-12-30, CRL-T133, in the Claude conversation, "Keep asking (Recommended)"): a partition named after the issuer does not end the round
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2206-2254 (get_crl_delta; lookup_crls at :2228) called from :1444-1537 (check_cert_crl): CRLs are looked up for the certificate being checked, by its issuer name, and only when the context holds none for it. The verifier keeps no record of earlier lookups: it calls the lookup for each certificate. Any reuse is the store's (CRLs a lookup method such as `by_dir` loaded stay in the `X509_STORE` the application owns) or the lookup callback's.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:1754-1880 (checkCRLs): CRLs are looked up per certificate, per distribution point.
- **Unit tests:** `a_source_is_asked_about_each_certificate_at_most_once_in_a_verification` and `every_certificate_is_asked_whatever_its_issuer_role_or_authority_key` in `engine/src/retrieval.rs`; `a_partition_named_after_the_issuer_leaves_its_other_certificates_to_ask_about` and `a_full_crl_of_the_compared_name_leaves_the_issuers_other_certificates_to_ask_about` in `engine/src/tests/crl_signer_retrieval.rs`.
- **Note:** The new full CRL that ends the round names the issuer byte for byte. One that matches by CRL-041's comparison alone, though an answer by certificate (CRL-034), does not end it: that would skip a certificate asked about today, whose answer may revoke. Asking about more certificates brings no unauthenticated evidence (CRL-048), but can change a result either way: the newest CRL of the issuer decides for each of its certificates (CRL-016). A source without a cache gets one more call per certificate of an issuer already asked about, bounded by the certificates of the paths the 64 reports admit (LIMIT-003); the built-in source does not count a call that fetches nothing (CRL-039).

### CRL-034: A source answering by certificate leaves no per-point failures

Only a body that names no URL and loads as a CRL of the certificate's issuer, by CRL-041's comparison, counts as an answer by certificate; whether it is evidence is CRL-048's. When the certificate's status is settled after that answer, no per-point failure is recorded; when it is not, the listed points the source left unused are recorded as not used, so no listed point disappears from the report.

- **Status:** Decided
- **Decided by:** owner (delegated the call), PR #60; written argument for unused points; owner, PR #84 (approved): whether an answer is evidence moved to CRL-048
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL crypto/x509/x509_lu.c:978-990 (X509_STORE_CTX_get1_crls): CRLs are looked up by issuer name, with no per-distribution-point outcome.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/CertPathValidatorUtilities.java:1100-1124 (getCompleteCRLs): the selector matches the issuer only.
  - OpenSSL crypto/x509/x509_lu.c:978-990 (X509_STORE_CTX_get1_crls) and Bouncy Castle CertPathValidatorUtilities.java:1100-1124 (getCompleteCRLs): CRLs are looked up by issuer, with no per-distribution-point outcome, so an answer by certificate leaves no per-point failure when it settles the status.
  - Written argument for the other case: when that answer does not settle the status, the report must still account for every listed point (docs/crl-retrieval.md: no listed point disappears from the report), so the points the source did not use are recorded as not used.
- **Unit tests:** `crl_fetch_by_certificate_an_answer_of_the_compared_name_is_the_issuers` in `tests/cli/crl_fetch.rs`.
- **Note:** Until CRL-T034 the issuer had to be named byte for byte, so a point whose certificate a CRL of another spelling had settled was reported as one the source returned nothing for.

### CRL-036: Without an answer, an expired or replaceable CRL's error stands

Without an answer from the source, the CRL's own error stands. An expired CRL stays `crl_expired`. For a replaceable CRL (CRL-020, including a malformed one) the error stands and the certificate is named in `certificates_with_replaceable_crl`, by its subject and SHA-256 ([PATH-042](path.md#path-042-an-error-names-a-certificate-by-its-subject-and-sha-256)). Either error is marked `retrieval_aborted` after an abort, under the condition CRL-047 decides.

- **Status:** Decided
- **Decided by:** owner (delegated the call), PR #60 for an expired CRL; owner, PR #64 for a replaceable one; owner, PR #84 (approved): the mark's condition is CRL-047's
- **Pins:** diagnostics
- **Sources:**
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:42-49 drops CRLs past nextUpdate. When fetching is enabled, and the caller named no store for a point, prov fetches from the certificate's distribution points before it looks at a CRL (RFC3280CertPathUtilities.java:1779, CertPathValidatorUtilities.java:571-631), and pkix after it found none valid (X509RevocationChecker.java:468-492); either way a fetched CRL decides in place of the expired one.
  - OpenSSL crypto/x509/x509_vfy.c:2206-2254 (get_crl_delta): CRLs come from ctx->crls and the store lookup only; the verifier does not fetch.
  - A replaceable CRL is CRL-020's: the same references decide what is replaceable.

### CRL-037: The built-in source refuses what it does not fetch

The built-in `HttpCrlSource` is stricter than the references (public addresses, `http` only, at most three redirects each checked again, size and time bounds) and reports a refused URL as denied; `rssig::crl::check_public_http_url` gives a custom source the same check. Before resolving, it refuses a single-label host and a host ending in a special-use label (`localhost`, `local`, `home.arpa`, `invalid`, `test`, `example`, `onion`, `alt`) or a privately used one (`intranet`, `internal`, `private`, `corp`, `home`, `lan`, `localdomain`), matched as whole labels; every other name is resolved and refused unless every address in the answer is public.

- **Status:** Decided
- **Decided by:** owner, PR #60
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2228: the verifier only calls lookup_crls; apps/lib/apps.c:2816-2839 (get_dp_url) and :2870-2903 (crls_http_cb): the scheme rule (http only) lives in the application callback.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/CrlCache.java:136-141 and :185-188: the fetch helper applies an optional scheme allow-list (unrestricted by default) and opens the URL.
  - BoringSSL crypto/x509/x509_vfy.cc:697-717 (get_crl): never fetches.
  - RFC 6761 sections 6.2 to 6.5 (`localhost`, `invalid`, `test`, `example`), RFC 6762 section 3 (`local`), RFC 7686 (`onion`), RFC 8375 (`home.arpa`) and RFC 9476 (`alt`) reserve their names. RFC 6762 Appendix G reserves nothing: it reports `intranet`, `internal`, `private`, `corp`, `home` and `lan` as top-level names seen in private use and recommends against them; ICANN's Board reserved `internal` for private use (resolution 2024.07.29.06). None of these lists `localdomain`, which hosts use for local names (`localhost.localdomain`). Refusing these names is this entry's choice, not a reservation. None of the references refuses a name.
- **Note:** PR #111 (CRL-T018) added `intranet`, `private`, `corp`, `home`, `lan` and `localdomain` without asking the owner, as a departure from the references that rejects more (AGENTS.md, "Ask the owner first"), for the owner's 1.0 review. It can turn a verified result into `revocation_unknown`: a distribution point such as `http://crl.corp/ca.crl` that split-horizon DNS resolves to a public address was fetched before and is refused now. Supplying that CRL locally still verifies.

### CRL-038: A URI that is not an absolute URL is never offered to a source

It is recorded as `crl_fetch_denied` with its own message and no `url`.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle)
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL `apps/lib/apps.c:2816-2839`: `get_dp_url` returns only `http://`.
  - Bouncy Castle `CrlCache.java:98` fails on a relative URI, which has no scheme, before it opens a connection.
- **Unit tests:** `a_uri_that_is_not_an_absolute_url_is_withheld_with_its_own_reason` (`engine/src/retrieval.rs`).

### CRL-039: Fetch limits bound one verification

The engine renews a source's allowances for each verification (`CrlSource::begin_verification`). The command line makes a built-in source for each file, so nothing one file does to its source reaches the next. A caller of the library may reuse one: a DNS timeout closes it for good when the lookup had its whole five-second wait; one cut short by the verification's remaining deadline spends only that verification (CRL-T015). The lookup runs in a worker the OS resolver may keep for as long as it likes, so the source counts the lookups it abandoned and closes at the fourth, which keeps at most four unfinished resolver threads. The rule reads a count and the wait the lookup was given, never whether an abandoned worker has finished, so results do not depend on thread timing, and the source stays `Sync`. A source that serves one file leaves at most one lookup behind, so a command leaves at most one for each of its 128 files.

The engine keeps no total of requests to a source, and none of the distinct URIs it passes on: how often a source may be asked, and for how many URLs, in one verification is the source's decision, as the fetch limits are the application's in OpenSSL and the fetch helper's in Bouncy Castle. The built-in `HttpCrlSource` caps its requests at 64 per verification (`MAX_SOURCE_REQUESTS`, a call counted at the first point it fetches, even one its policy then refuses; a call with no point, or whose points are all answered from the verification's memory, is not counted) and its distinct URLs at 64 (`MAX_SOURCE_URLS`), and answers the first point it would fetch past either with an `Abort` carrying `details.resource` (`crl_requests` or `crl_source_urls`) with `limit`, `used` and `requested`; it fetches at most 16 points of a certificate per request (`MAX_POINTS_PER_REQUEST`), counting only points it does not answer from the verification's memory, and reports the others as `Denied` with `details.resource` `crl_request_points` and `requested` the request's distinct points it reached and would have fetched (not answered from memory), spending neither allowance; it returns at most 64 bodies in one response, the engine's `MAX_RESPONSE_ENTRIES`, and reports the points past them as `Denied` with `details.resource` `crl_response_entries`, so answers from memory cannot make the engine refuse the response; a custom source owns its own counts. The code is the kind's, `crl_fetch_aborted`, not `resource_limit_exceeded`: a source error takes its code from its kind. A cap now ends retrieval as CRL-047 describes (`revocation_unknown` or `crl_fetch_aborted`, never an acceptance), where the engine's `resource_limit_exceeded` once ended the run with no verdict.

The engine still enforces what bounds its own work and what no source can be trusted to bound, because the points and CRLs are the input's, not the source's: each body (8 MiB) and the bytes its store retains (32 MiB of roots and CRLs held after exact-DER deduplication, so a body that does not load, or repeats a CRL already held, adds nothing to it (a body that does not load keeps only what it claims, CRL-061); before CRL-T041 the bytes of every body were counted; a certificate reached with none of it left is not asked, and its points are recorded as not tried with `retrieval_trust_bytes`, where the run used to end; supplied roots and CRLs over it leave every certificate unasked the same way, where the run used to end before the first verification), CRL bodies in one response (64), bodies and failures together (64 beside one per point offered), and the CRLs retained (64). None of these ends the run; a response past either entry bound is not used and each point it was offered is recorded with `crl_response_entries`, and a body past the retained CRLs is not loaded and is recorded with `retrieval_crl_artifacts`; once the store holds 64 CRLs, a certificate is not asked and its points are recorded as not tried with that resource (LIMIT-002). Requests to a source are bounded only indirectly: each certificate is asked about at most once, and only a certificate on a path that was built is asked about, so the 64 reports bound them (LIMIT-003). The engine sets no time limit, so a source that fetches over a network must set its own.

- **Status:** Decided
- **Decided by:** references agree (neither OpenSSL nor Bouncy Castle lets one validation exhaust the next); owner, PR #91 (CRL-T039: the engine stops counting source requests); since CRL-T041 a call that fetches nothing is not counted, the request-cap abort answers the first point a call would fetch instead of failing the whole call, kept bodies are returned again up to `MAX_REPLAY_BYTES`, the retained-byte cap counts what the store holds, and a full store leaves a certificate unasked instead of ending the run; owner, PR #95 (approved); since LIMIT-T004 supplied evidence over the byte cap, a response past the entry bound and a body past the retained CRLs are recorded and the run goes on; this can accept an input the run used to end on; owner, PR #100 (approved 2026-11-27); since CRL-T015 a DNS timeout the verification's deadline cut short spends that verification only and the source closes at the fourth abandoned lookup, which lets a later file in a batch fetch where it was `crl_fetch_aborted`: owner, PR #247 (approved 2026-12-10, in the Claude conversation: option A, limited to the default `HttpCrlSource`; the engine is unchanged); owner, PR #482 (2026-12-25, in the Claude conversation: "Allow, CMS-023 only"): a file CMS-023 refuses is refused before its CRL is asked for, so it closes no source, and a later file can pass; owner, PR #490 (2026-12-30, in the Claude conversation: "allow it for PATH-T069 too"): the same of a file PATH-013 refuses for a name that is no Unicode text (`a_file_refused_before_its_revocation_leaves_the_source_open_for_a_later_file` in `engine/src/tests/crl_signer_retrieval.rs`); owner, PR #502 (2026-12-30, in the Claude conversation: "Allow it for TSA-011"): the same of a file whose token TSA-011 refuses; owner, PR #510 (2026-12-30, in the Claude conversation: "Keep it (Recommended)"): the same of a file PATH-023 or PATH-039 refuses (the test named for PATH-013); owner, PR #593 (2027-01-01, in the Claude conversation: "Fail the path (Recommended)"): the same of a file PATH-014 refuses for a configured root; a source for each file, which lets a file pass that was `crl_fetch_aborted` after a DNS timeout of an earlier one: owner, PR #490 (2026-12-30, in the Claude conversation: "just use seperate instance")
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL has no limit for one validation: `apps/lib/apps.c:2870-2903` (`crls_http_cb`) downloads for each certificate and accumulates nothing. It bounds the body of each fetch at 32 MiB (`include/openssl/http.h:44`, `crypto/x509/x_all.c:254`), and `load_crl` (`apps/lib/apps.c:482`) sets no time limit. `crypto/x509/x509_vfy.c:2228`: the verifier only calls `lookup_crls`; limits live in the application callback.
  - Bouncy Castle `CrlCache.java:41` and `:187-188`: a connect and a read timeout of 15 seconds for each connection; `:43-46`: a process-wide cache. Its limits are in the fetch helper, not the path validator.
- **Unit tests:** `a_dns_timeout_of_one_file_closes_no_source_for_the_next` in `src/cli.rs`; `a_new_verification_restores_a_sources_allowances_but_not_a_closed_source`, `a_dns_timeout_cut_by_the_deadline_spends_that_verification_not_the_source`, `a_dns_timeout_after_a_full_wait_closes_the_source_for_good`, `a_wait_of_exactly_the_io_timeout_closes_the_source`, `deadline_cut_dns_timeouts_are_counted_and_the_last_allowed_one_closes_the_source`, `the_source_can_be_shared_between_threads` and `the_built_in_source_aborts_after_its_request_cap_until_a_new_verification` in `src/crl.rs`; `a_source_with_no_cap_is_not_stopped_by_the_engine_on_request_or_url_count` and `re_offered_points_are_not_stopped_by_the_engine_on_request_count` in `engine/src/retrieval.rs`; `the_built_in_source_aborts_past_its_distinct_url_cap_until_a_new_verification` and `a_call_with_nothing_new_to_fetch_is_not_charged_and_repeats_the_earlier_answer` in `src/crl.rs`; `the_retained_bytes_count_what_the_store_holds` in `engine/src/retrieval.rs`.
- **Note:** The DNS close (CRL-T015, the agent's call under AGENTS.md, "Ask the owner first": a diagnostics rule, and no verdict of a case moves) separates a lookup that used its whole wait from one the deadline cut. A close for the whole run on any timeout (CRL-T001) meant a slow last fetch of one file left every later file `crl_fetch_aborted` without a request, though only that file's 30 seconds were spent. Reopening once an abandoned worker had finished was tried in PR #60 and reverted: the result then depended on thread timing, and holding the worker's receiver made `HttpCrlSource` not `Sync`. The count of four is the agent's choice (Observed): one worker is the least a run can leave, and each further one is a thread rssig spawned that the OS resolver may keep for as long as it likes. A lookup abandoned after its whole five-second wait is not retried, since a resolver that did not answer in five seconds is likely to be slow for the next one too. OpenSSL's `apps/lib/apps.c` and Bouncy Castle's `CrlCache` have no such state: each fetch is bounded alone (above).
- **Note:** Before CRL-T039 the engine stopped the run at 64 requests (`crl_requests`) or 64 distinct URIs (`crl_source_urls`) with `resource_limit_exceeded` for any source. No case pinned that result.

### CRL-040: A CRL naming a same-key root's identifier is forged, not set aside

Two configured roots with one key and name may carry different subjectKeyIdentifiers. A CRL signed by another key that names any of them is `invalid_crl_signature`; one naming an identifier no configured root carries is another issuer's and is set aside, unless another certified key of the issuer has that identifier and signed it (CRL-007). Without such a key both reject; the libraries have no equivalent for two same-key anchors.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:1863-1909 (crl_akid_check) compares a CRL's key identifier with the certificates of its one chain, so with the one root that chain holds. Run with OpenSSL 3a3f1356 and 3.0.13: `crl-root-forged-other-ski.crl` under `root.der`, which has another identifier, is "unable to get certificate CRL".
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:370-416 (processCRLF) narrows the candidate signers by name and key identifier, always adds the path's own issuer, and checkCRL (:1716-1719) skips a CRL that none of them verifies. It has no error for a forged CRL apart from one of another key.
  - Written choice: a CRL that names a configured root's identifier claims that root's key, so a signature that key did not make is forged, whichever of the roots the path ends at.

### CRL-041: A CRL's issuer name matches by OpenSSL's name comparison

A CRL is a candidate for a certificate when their issuer names match as
OpenSSL's `X509_NAME_cmp` compares them, as on a path (PATH-037): the same RDNs
in order, an RDN's attributes in any order, and values equal after folding ASCII
case and compressing ASCII white space, whether PrintableString, UTF8String,
BMPString, UniversalString (PATH-034), TeletexString (read as Latin-1),
VisibleString (but PATH-051) or IA5String. Other types, and malformed values,
compare by exact bytes. A name that is no Unicode text refuses its CRL
(PATH-040).

A CRL matched beyond its exact bytes that no key CRL-007 admits signed, or that
cannot be verified, is set aside as another CA's unless its
authorityKeyIdentifier claims the issuer, which CRL-042 and CRL-043 judge. A
name only OpenSSL finds equal is CRL-082's.

- **Status:** Decided
- **Decided by:** owner, PR #79 and #82; owner, 2026-12-10 (PATH-T006, "1 A", PR
  #249): a UniversalString is read as UCS-4 text and compared as OpenSSL
  compares it, PATH-034; owner, 2026-12-15 (CRL-T127, "1 A", in the Claude
  conversation, PR #293): fold ASCII only, as OpenSSL and Bouncy Castle do,
  departing from RFC 4518's Unicode folding; owner, 2026-12-15 (CRL-T127, "3 A",
  PR #293): a name holding a BMPString or UTF8String value that is no Unicode
  text matches only a name of its own bytes, as on a path (PATH-037), replaced
  by owner, PR #319 (2026-12-16, PATH-T057, "1 A"): such a name refuses its CRL
  or certificate (PATH-040)
- **Pins:** acceptance
- **Sources:**
  - OpenSSL `crypto/x509/x509_vfy.c:1829`, `x509_cmp.c:293-326`,
    `x_name.c:316-480`. It reads a malformed PrintableString or IA5String as
    Latin-1; rssig rejects more.
  - Bouncy Castle `RFC3280CertPathUtilities.java:196-238` and
    `IETFUtils.java:564-601` fold ASCII case too, but of white space only
    U+0020; its lookup, the JDK's `X509CRLSelector`, reads only UTF8String and
    PrintableString as text: rssig accepts more.
  - RFC 5280 section 7.1, through RFC 4518 sections 2.2 and 2.3, folds all
    Unicode case and spaces. rssig departs, as both references do: a revoking
    CRL named `ZOË CA` does not revoke for `Zoë CA`.
- **Unit tests:** `names_match_as_openssl_compares_them`,
  `names_fold_ascii_only` and
  `a_name_with_a_value_that_is_no_unicode_text_does_not_decode_and_matches_only_its_bytes`
  in `engine/src/trust/names.rs`.
### CRL-042: An issuer without a usable key identifier cannot disprove another key's CRL

A CRL whose issuer is spelled as the certificate's issuer, that the issuer's key did not sign and that no other certified key of the issuer that it names signed (CRL-007), is set aside as another issuer's only when its authorityKeyIdentifier names a key identifier and the issuer's certificate carries a parseable subjectKeyIdentifier that differs, or names another certificate (CRL-043); one spelled differently is CRL-041's. An issuer with no subjectKeyIdentifier, or a configured root whose subjectKeyIdentifier does not parse, cannot disprove the match: the CRL is forged (`invalid_crl_signature`), unless the key it names is another certified one that signed it (CRL-007). A self-issued intermediate without one, but for a copy of the root at the top of the path, fails the path before any CRL is judged (PATH-039), as any whose subjectKeyIdentifier does not parse does (PATH-013). Both outcomes reject.

- **Status:** Decided
- **Decided by:** owner, PR #79; owner, PR #375 (2026-12-23, CRL-T092, "Any certified signer"): a CRL that another certified key signed is that key's, whatever the issuer's certificate can disprove; narrowed to configured roots with PATH-013, PR #97, and, for a missing subjectKeyIdentifier, to self-issued intermediates with PATH-039, PR #539
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL `crypto/x509/v3_purp.c:1356-1358` (`X509_check_akid` compares key identifiers only when the issuer has one, so the check passes) and `crypto/x509/x509_vfy.c:2318-2321` (a signature that then fails is `CRL_SIGNATURE_FAILURE`); BoringSSL `v3_purp.cc:458-463`, `x509_vfy.cc:491-517` and `:753-761`. Both agree with rssig.
  - Bouncy Castle `RFC3280CertPathUtilities.java:379-391` narrows candidate certificates by subjectKeyIdentifier and (`:1716-1719`) skips a CRL that fails to verify, then tries the next: it differs.
  - A subjectKeyIdentifier that does not parse: OpenSSL (`v3_purp.c:771-773`) and BoringSSL (`v3_purp.cc:374-378`) mark the certificate invalid, which fails the path. So does rssig for a path certificate (PATH-013). A configured root's fails the path too, but only once the path's revocation, where it is checked, has passed, so here it reads as having none; with `--fetch-crls` the check before the first request, which has no revocation, can report it first (PATH-013, CRL-011).
- **Unit tests:** `only_a_differing_key_identifier_sets_a_failed_crl_aside` in `engine/src/trust/revocation/tests.rs`.
- **Note:** The owner kept rssig's rule, which OpenSSL and BoringSSL share: a CRL that cannot be shown to be another key's and fails its signature is forged, the fail-closed reading. Bouncy Castle's skip-and-try-the-next is looser: it tries other certificates for a CRL that names none, which rssig does not (CRL-007).

### CRL-043: A CRL naming another certificate by issuer and serial is set aside when its signature fails

An authorityKeyIdentifier with authorityCertIssuer and authorityCertSerialNumber names the CRL signer's certificate. A CRL whose signature fails under the path's issuer key and whose authorityKeyIdentifier names no key identifier but another certificate (an issuer name, compared as in CRL-041, together with a serial that are not those of the issuer's certificate or of any configured root with the same key, name and constraints) is another certificate's CRL and is set aside, as one naming another key identifier is, unless that certificate is a certified signer of the issuer whose key signed it (CRL-007). RFC 5280 requires the two fields together, so an extension with only one names no certificate and is not judged; nor is one whose authorityCertIssuer holds no directoryName (only a URI or DNS name, say), which rssig cannot compare with a certificate's issuer. Such a CRL stays forged. A CRL that verifies under the path's issuer key is CRL-044's. The issuer name compares as CRL-041 compares names, as OpenSSL's `X509_check_akid` compares it (`crypto/x509/v3_purp.c:1381`; a mismatch drops the CRL, `crypto/x509/x509_vfy.c:1846-1848`), so an authorityCertIssuer that names the issuer's certificate only beyond ASCII (a non-ASCII space or a non-ASCII letter's case) names another certificate: such a CRL is set aside, not forged (a case pins that, supplied alone, it leaves revocation unknown), and with `--fetch-crls` a source may then be asked (CRL-018's case of the same CRL fetches and verifies). Before CRL-T127 the comparison folded Unicode, so such a CRL was forged (`invalid_crl_signature`).

- **Status:** Decided
- **Decided by:** owner, PR #79; owner, 2026-12-15 (CRL-T127, "5 A", in the Claude conversation, PR #293): the authorityCertIssuer compares by CRL-041's ASCII-only comparison
- **Pins:** diagnostics
- **Sources:**
  - RFC 5280 sections 4.2.1.1 and 5.2.1 ([rfc/rfc5280.txt](rfc/rfc5280.txt)): the extension "provides a means of identifying the public key corresponding to the private key used to sign a CRL", "based on either the key identifier ... or the issuer name and serial number", and "Conforming CRL issuers MUST use the key identifier method". It identifies a key, and one key can be certified more than once, so another serial alone does not show another key.
  - OpenSSL `crypto/x509/v3_purp.c:1359-1383` compares the serial and the issuer name and returns `AKID_ISSUER_SERIAL_MISMATCH`, which excludes the CRL before its signature is read (`crypto/x509/x509_vfy.c:1846-1848`); BoringSSL `v3_purp.cc:464-484`, `x509_vfy.cc:652-656`. They exclude a CRL that would verify; rssig does not.
  - Bouncy Castle `RFC3280CertPathUtilities.java:379-391` reads only the key identifier.
- **Note:** Before this entry a CRL that failed under the issuer's key and named another serial or issuer was forged, and the result was `invalid_crl_signature`; now it is set aside and the certificate's status is unknown unless another CRL decides. Both reject. The owner kept the signature as the authority rather than follow OpenSSL and BoringSSL, which would drop a CRL that verifies; and kept no diagnostic for a CRL set aside this way, as none is left for one naming another key identifier.

### CRL-044: A CRL that verifies is used whatever its authorityKeyIdentifier names by issuer and serial

A CRL whose signature verifies under the path's issuer key is authenticated by that signature, and is used even when its authorityKeyIdentifier names another certificate by issuer and serial. OpenSSL and BoringSSL exclude such a CRL before reading its signature, which would reject a valid file.

- **Status:** Decided
- **Decided by:** owner, PR #79
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 sections 4.2.1.1 and 5.2.1 ([rfc/rfc5280.txt](rfc/rfc5280.txt)): the extension identifies the public key that signed the CRL, by key identifier or by the issuer name and serial of a certificate for it; one key can be certified more than once, so another certificate named is not another key.
  - OpenSSL `crypto/x509/v3_purp.c:1359-1383` and `crypto/x509/x509_vfy.c:1846-1848`, BoringSSL `v3_purp.cc:464-484` and `x509_vfy.cc:652-656`: excluded on a mismatch; Bouncy Castle `RFC3280CertPathUtilities.java:379-391` reads only the key identifier and uses it.
- **Unit tests:** `an_extension_with_a_name_that_is_no_unicode_text_is_not_read` in `engine/src/tests/set_order.rs` (what reads this extension of a CRL); `a_crl_whose_key_identifier_has_a_name_that_is_no_unicode_text_is_used` in `engine/src/trust/crl_signer/tests.rs`.
- **Note:** The owner chose the signature as the authority over OpenSSL and BoringSSL's exclusion. An authorityCertIssuer that is no Unicode text, which fails a certificate's path (PATH-013), does not make a CRL unusable: OpenSSL 3a3f1356 marks such a CRL (`x_crl.c:265-269`) and does not read the mark (PATH-T069).

### CRL-045: A retrieved CRL over the size cap is never evidence

A body a source returns that is over 8 MiB, or that takes the response past the request's allowance, is not decoded or loaded. It is no evidence and no answer by certificate (CRL-034), so the result rests on the other evidence (CRL-026 when there is none); how it is recorded for the points it left is CRL-046's and CRL-049's. It does not count against the bodies after it, so a good body that follows in the same response still answers. It is no evidence of a status, but not nothing: when it is a CRL envelope claiming the certificate's issuer, the issuer's status is left unknown beside another current CRL of it, as for a body that does not load (CRL-062). How it is reported is CRL-046.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - OpenSSL caps a downloaded CRL at 32 MiB: `include/openssl/http.h:44` (`OSSL_HTTP_DEFAULT_MAX_CRL_LEN`), applied at `crypto/x509/x_all.c:254`, and a longer response fails at `crypto/http/http_client.c:538-546` (`HTTP_R_MAX_RESP_LEN_EXCEEDED`), so no CRL is obtained.
  - Bouncy Castle `CrlCache.java:182-197` sets connect and read timeouts and parses the whole stream (`generateCRLs`), with no size limit.
  - The references differ. rssig's number, observed and not yet decided: a fetched CRL may be as large as a supplied one, 8 MiB ([host-limits.md](host-limits.md), "Each root/CRL source file"), and the 32 MiB a verification may take in all is [crl-retrieval.md](crl-retrieval.md)'s limits table. Either way an over-cap body is never evidence, which fails closed.
- **Unit tests:** `an_oversized_body_does_not_count_against_the_bodies_after_it` and `fetch_each_tries_the_next_point_after_an_over_allowance_body` in `engine/src/retrieval.rs`.
- **Note:** A source fetching by URL (`fetch_each`) is held to both caps by its unit test, since a case cannot give the built-in source a real response. An over-cap body that is a CRL of the certificate's issuer could have revoked the certificate, so CRL-062 keeps what its envelope claims, as CRL-061 does for a body that does not load.

### CRL-046: A retrieved CRL over the size cap is reported with the cap it hit

A body skipped under CRL-045 is reported in `crl_retrieval.failures` as `resource_limit_exceeded`, with `resource` `crl_response_bytes`, the cap it hit (`limit`), its own size (`requested`) and `used`: 0 for the 8 MiB a body may have, and the bytes the response had already taken for the request's allowance.

A body naming its point answers that point, so no second failure is recorded for it. When the body names no URL and is the last such body the response refused, its entry is recorded for each listed point left, with the point's URL; an earlier one is recorded as it is. So is the last one where something else accounts for the points: a failure naming no URL (CRL-026), an abort (CRL-047), another body answering by certificate (CRL-034) or a spent allowance (CRL-070). The over-cap body itself, never loaded, is no answer by certificate.

A source built on `fetch_each` passes on only the first over-cap body of a request; it reports each later one itself as a `failed` source error with the same `resource`, `limit` and `requested`, which the report records as `crl_fetch_failed`. The built-in source is one, though it never returns an over-cap body. What the envelope of a later body claims is kept without it, as for the first (CRL-062).

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - [crl-retrieval.md](crl-retrieval.md): the limits table, and no listed point disappears from the report (CRL-034's written argument).

### CRL-047: An aborted source stops retrieval and is reported as `crl_fetch_aborted`

A source that reports `abort` (its budget spent, a deadline passed, or cancelled), as a failure or for the whole request, is asked nothing more in this verification. In the request it cut short, a point the abort itself answers carries it (`source_error` `abort`). An abort naming no URL marks every other point left as not tried (`points_not_tried_after_an_abort_stay_in_the_report`, `points_left_after_an_abort_among_url_less_failures_are_not_tried`); one naming a point leaves the others to the response's other failures (`an_abort_naming_one_point_does_not_relabel_the_others`), and only those still unanswered are not tried; a certificate after it is never asked, so its points are not recorded (`abort_stops_every_further_request`). When that left a certificate still without a CRL unasked, or cut its request short, the result is `crl_fetch_aborted` instead of `revocation_unknown`, with the verifier's message kept in the `revocation_unknown` detail and the same `crl_retrieval.failures`. An abort after every such certificate was asked, none of them in the request it cut short, leaves CRL-026's `revocation_unknown`. A definite result keeps its code (CRL-029), and is marked `retrieval_aborted` (CRL-036) only when the abort cut retrieval short in the same way for a certificate the result names.

- **Status:** Decided
- **Decided by:** owner (delegated the call), PR #84
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:1489 and :1527 (check_cert_crl) and Bouncy Castle CertPathValidatorUtilities.java:1340 report a single error however a CRL could not be obtained (CRL-026); neither has a source that can give up, so this departs from both.
  - Written argument: an aborted source left evidence unasked, so a caller may retry, where `revocation_unknown` says the evidence was sought and is missing. Both reject, so the difference is diagnostics only. [crl-retrieval.md](crl-retrieval.md) describes the result.
- **Unit tests:** `the_first_of_two_aborts_without_a_url_answers_the_points`, `the_result_tells_an_aborted_source_from_missing_evidence`, `abort_stops_every_further_request` and `points_not_tried_after_an_abort_stay_in_the_report` in `engine/src/retrieval.rs`; the abort rows of the named test `crl_fetch_by_certificate_failures_are_serialized_for_the_listed_point` in `tests/cli/crl_fetch.rs`; the named test `crl_fetch_an_abort_beside_a_revoking_crl_leaves_the_result_unmarked` in `tests/cli/crl_fetch.rs`.

### CRL-048: A CRL from a source is evidence only when verification authenticates it

A source is never trusted: where a CRL came from adds nothing to it. Whatever a source returns, by URL or by certificate, is judged exactly as a supplied CRL is, by the entries that decide a supplied CRL (CRL-001 and CRL-003 among them), and earns no standing from being returned. This entry pins only that point; the rules it defers to keep their own entries.

- **Status:** Decided
- **Decided by:** owner (delegated the call), PR #84; references agree
- **Pins:** acceptance
- **Sources:**
  - OpenSSL `crypto/x509/x509_vfy.c` `check_crl` verifies every CRL that `get_crl` or `lookup_crls` returned before `cert_crl` reads its entries; Bouncy Castle `RFC3280CertPathUtilities` processCRLG verifies every CRL its stores returned before processCRLJ. Neither trusts where a CRL came from.
  - [crl-retrieval.md](crl-retrieval.md): "A source never returns a trust verdict."
- **Unit tests:** the named test `crl_fetch_by_certificate_a_body_that_is_not_a_crl_is_recorded_for_the_point_it_left` in `tests/cli/crl_fetch.rs`. A source's CRLs join the supplied ones before verification, so no branch trusts them apart and no unit test isolates one.
- **Note:** This entry overlaps CRL-001 and CRL-003 by design, as the owner decided in PR #84: it pins that a source adds no standing, and they keep deciding what a CRL must satisfy.
- **Note:** Whether a returned body counts as the source's answer by certificate (CRL-034) gives it no standing: it decides what is asked and reported next, and so which CRLs there are to decide (CRL-033).

### CRL-049: Retrieval failures are reported in a fixed order

`crl_retrieval.failures` lists the points that yielded no evidence grouped by the certificate they were asked for, in request order. Within a request: points refused before asking, the source's own failures in response order, bodies rejected on load, then the points it did not answer (after an abort, the points not tried). The first failure naming no URL is held while a listed point is still unanswered, since it may answer those points: it comes after the bodies rejected on load, recorded for each point left or, when it answers none, as it is. So is the last body naming no URL that is refused on load (over the byte allowance, not a CRL, or past the retained-CRL cap), held while a listed point is unanswered, no failure naming no URL is held and the source has not aborted (beside either it answers no point and keeps its place): it comes after the other bodies rejected on load and is recorded for each point left that no failure naming no URL, abort, answer by certificate or spent allowance accounts for (CRL-026, CRL-047, CRL-034, CRL-070), or, when it answers none, as it is, without a URL; an earlier such body is recorded as it is when the next one is held. A CRL of another issuer that loaded from a body naming no URL is no answer by certificate (CRL-034), so it does not keep the refusal from answering the points; its artifact shows it loaded. A whole-request error naming a listed point is recorded for every other point, in listed order, then for that one; naming no listed point (one outside the request among them, CRL-055), for every point in listed order, or once, without a URL, when the request lists none. Inside a response, a failure or body naming a URL outside the request keeps its place in response order; which URL it records and which points it answers is CRL-055's. Last, for a failed retrieval, come the points a source answering by certificate left unused, in the order those certificates were asked about.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: the references report one error and keep no list of failed points, so they have no order to follow. The report follows what happened, so a reader can replay retrieval from it without sorting: a certificate's points in the order it was asked about; within a request, what was refused before asking, then what the source said in the order it said it, then what loading its bodies showed, then what was left. A failure naming no URL is the one exception because its meaning is not known when it arrives: whether it answers the points left depends on the bodies, so it is placed where that is known. A refused body naming no URL is the other: it is no evidence (CRL-045) and no answer by certificate (CRL-034), but it is what the source returned for the certificate, so it is what each point it left yielded, and a "returned nothing" beside it would say the source gave nothing (CRL-T054; before it the body was recorded once without a URL and each point it left as `crl_fetch_failed`). The last one is held, not the first as for failures, so the bodies naming no URL keep response order among themselves; a body moves only while it is held, past bodies rejected under a URL after it, since holding it is what lets it answer the points left; whether it does (an answer by certificate or a spent allowance may decide them instead) is known only once every body is loaded, so it is held until then. A whole-request error names one point at most; the others come first, in listed order, so the point it names is last and its own entry ends the request. The same order is documented on `CrlRetrievalReport::failures` (`engine/src/domain.rs`).
- **Unit tests:** `a_whole_request_error_records_the_point_it_names_last`, `a_whole_request_error_naming_a_foreign_url_is_not_attributed_to_the_certificate`, `a_failure_or_body_naming_a_foreign_url_in_a_response_is_recorded_without_it` and `an_abort_naming_a_foreign_url_leaves_the_points_not_tried` (the order of entries naming a URL outside the request; CRL-055 lists them for what they record), `the_first_failure_without_a_url_comes_after_the_bodies_rejected_on_load`, `a_failure_without_a_url_is_recorded_as_it_is_when_every_point_was_named`, `a_refused_body_without_a_url_is_recorded_for_each_point_it_left`, `the_last_refused_body_without_a_url_answers_after_the_other_rejected_bodies`, `a_held_refusal_moves_only_while_it_is_held`, `a_refused_body_beside_a_held_failure_without_a_url_keeps_its_place`, `refused_bodies_after_an_abort_in_the_response_keep_their_place`, `a_refused_body_without_a_url_beside_an_answer_by_certificate_is_recorded_as_it_is`, `a_refused_body_without_a_url_beside_an_abort_leaves_the_points_not_tried`, `a_held_refusal_that_answers_no_point_comes_after_the_other_rejected_bodies` and `a_refused_body_without_a_url_is_recorded_as_it_is_when_no_point_is_left` in `engine/src/retrieval.rs`; the named tests `crl_fetch_by_certificate_a_body_that_is_not_a_crl_is_recorded_for_the_point_it_left`, `crl_fetch_by_certificate_a_body_over_the_size_cap_is_recorded_for_the_point_it_left` and `crl_fetch_by_certificate_a_body_past_the_retained_crl_cap_is_recorded_for_the_point_it_left` in `tests/cli/crl_fetch.rs`.

### CRL-050: Each request carries every point the certificate lists, whatever was asked before

Within CRL-033's choice of certificates, the request for a certificate carries every point it lists (each once, compared after normalization; however many, CRL-024), including a point another certificate's request carried, whether the source used it, left it unused (CRL-034) or failed it, and whatever issuer, authority key or role was asked about before. CRLs are per issuer, so another issuer's answer is not this certificate's, and fetching can still complete its path.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2206-2254 (get_crl_delta; lookup_crls at :2228), called from :1444-1537 (check_cert_crl): CRLs are looked up for each certificate being checked, by its issuer name.
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/X509RevocationChecker.java:486-487 and :596-669 (downloadCRLs): each certificate's own listed points are read and their CRLs selected by that certificate's issuer, so a point two certificates list is consulted for each.
  - Written argument: the engine judges evidence; remembering what a point yielded is a cache of fetches, which is the source's by OpenSSL's boundary (CRL-033). Leaving a point out because another certificate's request carried it would leave this certificate `revocation_unknown` whenever the source could still answer it.
- **Unit tests:** `every_certificate_of_one_issuer_is_offered_to_the_source_with_its_points`, `points_unused_by_an_answer_by_certificate_are_offered_again` and `uris_are_deduplicated_per_certificate_and_screened_for_hygiene` in `engine/src/retrieval.rs`.
- **Note:** Before CRL-T041 a point a source had used (by a body or a failure) was not offered again, and a certificate with no point left whose issuer, authority key and role were already asked about was not asked; this entry then pinned only that a certificate of an issuer not yet asked about was asked.

### CRL-051: Each certificate records what its own request yielded; reuse is the source's

A point's outcome is recorded under each certificate from what the source answered in that certificate's own request; the engine replays no earlier outcome. A source that answers a repeated point from its own memory reports it again, and it is recorded again, so each certificate's report accounts for every point it lists. A point a source answering by certificate left unused is reported as not used for the certificate it was left for (CRL-034). The built-in `HttpCrlSource` keeps each URL's outcome (compared after normalization) for one verification, except an abort: a repeat returns the same body or failure without an HTTP request or a distinct-URL slot, and a call carrying nothing new is not counted (CRL-039). A repeated body is listed as an artifact for each certificate it was returned for, and decoded and hashed each time: the engine remembers no body (beyond the issuer and times a body that did not load claims, CRL-061), so what a repeat costs is the source's to bound. The store holds its CRL once, so it adds nothing to the retained bytes (CRL-039). The built-in source returns at most 16 MiB of kept bodies again per verification (`MAX_REPLAY_BYTES`) and reports a point past that as `Denied` with `details.resource` `crl_replay_bytes`, which with its 32 MiB of network bytes keeps the bodies the engine processes within 48 MiB; sharing bodies is CRL-T046. A kept body it refuses a later request (past the allowance, over that request's room or the 65th of a response) (or at a point the call never reaches) is read in its memory for what it claims for that request's issuer (CRL-062), outside those 48 MiB. A replay counts against its request's byte allowance like any body (the built-in source refuses one over the room left as a fetch would, without copying it), so near the 32 MiB cap one can be refused as `crl_response_bytes` though the store holds it (`a_replayed_body_counts_against_the_requests_allowance`): the allowance is one rule for the engine and every source. The source keeps no abort; a size failure under a request's allowance smaller than the per-body cap (`crl_response_bytes`) is kept with that allowance, so a request with no more room gets it again, reporting its own room, and one with more fetches again. Where the failures sit in the report is CRL-049's.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/CrlCache.java:43-44, :53-61 and :110: the CRLs fetched from a point are cached by URI, in the fetch helper rather than the path validator, and served to a later certificate listing it, without fetching again. A fetch that fails throws before :110 and is not cached, so Bouncy Castle tries the point again for the next certificate; the built-in source does not.
  - OpenSSL crypto/x509/x509_lu.c:978-990 (X509_STORE_CTX_get1_crls): CRLs are looked up by issuer name with no per-point outcome, so OpenSSL has nothing to compare with the per-point report. Reuse is the store's and its lookup method's, never the verifier's; the command-line tool's download callback (apps/lib/apps.c:2870-2903, crls_http_cb, as CRL-037 cites) fetches for the current certificate on each call and keeps nothing, so it fetches a point two certificates list twice. The built-in source departs from that, as Bouncy Castle's cache does.
  - Written argument: each fetch costs the built-in source a request, which only the source bounds (CRL-039), and a point that just failed is fetched again only to fail the same way within one verification; the outcome is the point's, whichever certificate listed it, so it is returned for each. Not retrying can only turn a good result into `revocation_unknown` (fail closed), never the reverse; a custom source decides its own reuse.
- **Unit tests:** `a_point_one_certificates_answer_left_unused_is_reported_as_not_used`, `a_failure_under_an_unhygienic_spelling_is_recorded_for_each_certificate_under_the_point` and `the_retained_bytes_count_what_the_store_holds` in `engine/src/retrieval.rs`; `a_call_with_nothing_new_to_fetch_is_not_charged_and_repeats_the_earlier_answer` in `src/crl.rs`.
- **Note:** Before CRL-T041 the engine kept each point's outcome (`Retrieval::asked`), left a used point out of later requests and recorded its failure again itself.

### CRL-052: A CRL that marks its cRLNumber critical is unusable

A CRL whose cRLNumber extension (2.5.29.20) is marked critical is unusable, as one carrying an unknown critical extension is, though its number is well formed: each rule that asks whether a CRL is usable treats it so, including whether it is set aside (CRL-012), replaced by a source (CRL-020) or clears an older listing (CRL-016). Its scope is still trusted: as a partition for another point it is set aside (CRL-030), so its critical cRLNumber is never what is reported for a certificate whose distribution point it does not cover. OpenSSL likewise scores such a partition below the certificate's own CRL even when that one is expired: the partition lacks CRL_SCORE_NOCRITICAL (0x100) and CRL_SCORE_SCOPE (0x080), which the certificate's own CRL has and which outweigh every other score bit (crypto/x509/x509_vfy.c:41-46, :1836-1857 get_crl_score, :1606-1625 get_crl_sk), so it reports the certificate's own CRL. Alone and in scope for the certificate, it is `invalid_crl` with `details.reason` `unknown_critical_extension`, whether or not it has nextUpdate, unless a defect checked before it is reported first: anything rssig's CRL reader rejects (CRL-056; a delta CRL is `delta_crl`), and, as for such a CRL, a signature that fails or cannot be verified (CRL-003), an issuer without cRLSign (CRL-015), a malformed authorityKeyIdentifier, or a point-scoped CRL for a certificate that lists no points (CRL-009). Alone, a listing in it is therefore no definite revocation: it is that replaceable `invalid_crl`, and with retrieval the issuer's newer usable CRL that leaves the certificate out decides, as it would beside any older listing (CRL-016); without such a CRL the result still rejects. Beside a usable CRL its current, covering listing still counts, as any authenticated listing does whatever else is wrong with its CRL (decided in PR #60, as CRL-005 states for a malformed authorityKeyIdentifier). The reason is `unknown_critical_extension`, not `invalid_crl_number`: the defect is the critical flag, which both references report as an unhandled critical extension, while `invalid_crl_number` stays the reader's rejection of a number that is malformed or longer than 20 octets (CRL-057).

- **Status:** Decided
- **Decided by:** owner, PR #130 (answered 2026-12-01: keep the CRL replaceable, so a source's newer usable CRL may clear its listing); references agree (OpenSSL, Bouncy Castle; OpenSSL 3.0.13 run as a maintenance step)
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 5.2.3: "CRL issuers conforming to this profile MUST include this extension in all CRLs and MUST mark this extension as non-critical."
  - OpenSSL crypto/x509/x_crl.c:295-310 (crl_cb): of the critical CRL extensions only issuingDistributionPoint, authorityKeyIdentifier and deltaCRLIndicator are handled; any other, cRLNumber included, sets EXFLAG_CRITICAL. crypto/x509/x509_vfy.c:1836-1837 (get_crl_score) then withholds CRL_SCORE_NOCRITICAL, so the CRL scores below CRL_SCORE_VALID (:45-46, :1647) and the store is looked up (:2228); cert_crl (:2337-2339) fails it with X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION before reading its entries.
  - OpenSSL 3a3f1356 and 3.0.13, `openssl verify -crl_check_all -attime 1800000000` of the test publisher certificate under `root.der`: with `crl-root-critical-crl-number.crl` alone, "error 36 at 0 depth lookup: unhandled critical CRL extension"; beside `good.crl`, OK.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/CertPathValidatorUtilities.java:1458-1487 (checkCRLCriticalExtensions) and prov/src/main/java/org/bouncycastle/jcajce/provider/asymmetric/x509/X509CRLImpl.java:82-107 (hasUnsupportedCriticalExtension): only issuingDistributionPoint and deltaCRLIndicator may be critical. RFC3280CertPathUtilities.java:1625-1626 (checkCRL) throws "CRL contains unsupported critical extensions." and the next CRL is tried (:1718).
  - webpki 0.103.16 src/crl/types.rs:271-293 (remember_extension) reads the cRLNumber whatever its critical flag, as rssig's CRL reader, matched against it, does (CRL-056), so the reader alone admits the CRL; the rule is rssig's own check, after the reader's.
- **Unit tests:** `a_crl_marking_its_crl_number_critical_is_unusable` in `engine/src/trust/revocation/tests.rs`.
- **Note:** Found by the x509-limbo case `crl::crlnumber-critical`. Before CRL-T063 rssig used such a CRL as usable: alone it verified, a newer one that did not list the certificate cleared an older listing, and one that listed the certificate revoked it definitely, so no source was asked. That last change is the only one that can accept what was rejected (with `--fetch-crls`, when a source returns a newer usable CRL), which the owner approved. A critical authorityKeyIdentifier on a CRL is still accepted, as OpenSSL and webpki do and Bouncy Castle does not (CRL-056, Sources). A critical reasonCode or invalidityDate of an entry is CRL-072's.

### CRL-053: A root key signs usable CRLs only when every configured root for it permits cRLSign

Several configured roots may carry one name and key with different KeyUsage, and different name constraints or spellings of the name, which make them separate anchors to rssig's path builder (PATH-012) but leave one key and one CRL issuer (names compare as CRL-041 compares a CRL's issuer, so ASCII case, ASCII white space and string type do not make another issuer, and a non-ASCII letter's case or a non-ASCII space does: such a root restricts nothing, and a file verifies with such a root, one without cRLSign, configured beside the path's root; owner, 2026-12-15, CRL-T127 "2 A", PR #293, as OpenSSL and Bouncy Castle compare the names). That answer decided only how the roots' names compare; the rest of the rule has no owner decision, so the entry stays Observed. A CRL signed by that key, for a certificate the root issued or for one below it (CRL-007), is usable under CRL-015 only when every one of those roots permits cRLSign (has no KeyUsage, or one that includes cRLSign), whichever order they were configured in and whichever of them the path ends at: one whose KeyUsage omits cRLSign forbids it, beside any other. A key is its SubjectPublicKeyInfo as encoded; one key encoded two ways is PATH-T065. A root whose KeyUsage does not decode cannot show cRLSign, so it forbids them too. The CRL is then `invalid_key_usage` at `revocation`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written argument (PR #135, decided without asking under CRL-015): every configured root for the anchor is a trusted statement about the same key, and one that withholds cRLSign is a restriction the owner's CRL-015 says to honour; letting another root override it would loosen that Decided rule, and taking the first root would make the result depend on load order. Requiring all of them fails closed (docs/architecture.md, "Constraints"), and it means a root reported for the path (PATH-012) always permits the CRL that was used. Name constraints restrict names, not the key, and another spelling of the name names the same CRL issuer, so neither splits the roots here. Whether any or every matching root should count for a configured root's other defects was the owner's question in PATH-T016: every one counts (PR #143, PR #375; PATH-013).
  - OpenSSL has no equivalent: crypto/x509/x509_vfy.c:2292 (check_crl) reads the KeyUsage of the one root certificate its chain holds, chosen during path building; it never compares several. A KeyUsage it cannot parse sets EXFLAG_INVALID and not EXFLAG_KUSAGE (crypto/x509/v3_purp.c:710-711), so check_crl's own test passes, but the invalid certificate fails as a path certificate (PATH-013). rssig fails the path for such a root too, but judges it after revocation, so with revocation on it fails the CRL first, unless, with `--fetch-crls`, the check before the first request, which has no revocation, reports the root (PATH-013, CRL-011).
  - Bouncy Castle e03fee0b RFC3280CertPathUtilities.java:417-490 (processCRLF) collects every candidate CRL-signing certificate for the issuer and :516-543 uses the CRL if it verifies under the key of any candidate that permits cRLSign, which accepts more than this entry; by default a candidate with no KeyUsage permits it (CRL-015). rssig rejects more than Bouncy Castle here, by the argument above.
- **Unit tests:** `a_root_whose_key_usage_does_not_decode_issues_no_usable_crl` and `a_root_restricts_crl_sign_by_its_subject_not_its_issuer` in `engine/src/tests/certificate_paths.rs`.
- **Note:** With revocation off, and in the check `--fetch-crls` makes before the first request, a path to a root whose keyUsage does not decode fails by PATH-013. How the failure names such a root is CRL-054.

### CRL-054: A root KeyUsage that does not decode is named as malformed

When an anchor may not sign CRLs because a configured root's KeyUsage does not decode (CRL-053) and no root for it has a KeyUsage that decodes and omits cRLSign, the `invalid_key_usage` failure carries `details.reason` `malformed_extension`, `details.extension` `2.5.29.15` and `details.certificate_sha256` the first such root in load order, as PATH-013 names a path certificate's extension that does not decode, so it is not read as a KeyUsage that omits cRLSign. When one does, that omission is the failure and no reason is given.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument (PR #135, decided without asking): the reason, extension and certificate are PATH-013's names for an extension that does not decode, so a consumer that already matches them needs nothing new. A well-formed KeyUsage that omits cRLSign is CRL-015's plain failure and is the more definite statement about the key, so it wins.
  - OpenSSL and Bouncy Castle have no equivalent: neither reports why a CRL issuer's KeyUsage could not be read.
- **Unit tests:** `a_root_whose_key_usage_does_not_decode_issues_no_usable_crl` in `engine/src/tests/certificate_paths.rs`; `a_root_whose_key_usage_does_not_decode_is_named_by_the_bytes_it_was_given_in` in `tests/cli/crl_applicability.rs` (PATH-031, PATH-T030).

### CRL-055: A retrieval entry records only a point's URL, a withheld spelling as listed, and no redirect target for a body naming no URL

Which `url` and `final_url` a retrieval failure or artifact records when it names a URL outside the request, names a point by a withheld spelling, or a body names none; a returned redirect target that fails screening is withheld, which, apart from the `fetch_each` rule below, no entry pins yet (CRL-T073). A failure or body naming a URL that normalizes to one of the request's points but fails screening (a leading or trailing space or C0 control character, U+0000 to U+001F, or a tab, line feed or carriage return anywhere, all of which the WHATWG URL parser drops; in the path, query or fragment, a space or other C0 control inside, DEL, a C1 control or other whitespace, such as a no-break space, is percent-encoded instead, so a spelling with it is outside the request unless a point is listed with that encoding, which it then names as a withheld spelling; in the host such a character makes the URL fail to parse, which also puts it outside the request) names that point: it answers it as the source's own spelling would, and its entry, and a body's artifact, are recorded under the point as listed, never under the spelling given (a spelling that passes screening is recorded as given); a body's rejection is an entry about points (CRL-024), and, like any entry under a point, one after another entry for that point for the same certificate is a repeat and is not listed again, as for any spelling of the point (the report keeps one failure entry per certificate and URL, except a source's first abort, which is always listed; the body's artifact is still listed). A redirect target the source reports that is a withheld spelling of the body's own point is no redirect: `final_url` is recorded as `url` is. A withheld target naming another listed point is withheld like any target that fails screening (CRL-T073, CRL-T075), and a clean respelling of the body's own point is kept as given (CRL-T082). This holds inside a response, for a whole-request error and for the abort of a response past the entry bound. Inside a response, a failure or body naming a URL outside the request (one no point it carries normalizes to, credentials included) is recorded without that URL (a body without its redirect target too) and answers no point: the points left keep their own entries, and a failure naming one is not taken as naming no URL, so it is never the held failure naming no URL (CRL-049). Each is recorded, a repeat of one such URL too (the report no longer shows the URL, so dropping a repeat would hide it; CRL-024 bounds and counts them), and an abort under one names no point, so it leaves the points not tried, as one naming no URL does (CRL-047). Such a body is no answer by certificate (CRL-034). A whole-request error naming a URL outside the request names no listed point, so it stands for the whole request, recorded as CRL-049 says. `fetch_each` records each answer under the point it fetched for, as listed, whatever `url` its closure set: another one on a body becomes its `final_url` when the closure set no `final_url`, the URL passes screening and it does not normalize to the point (otherwise it is dropped), and one on a failure is replaced. A body naming no URL is recorded without a redirect target the source reported for it, whatever URL that names, one of the request's points too, and that URL never becomes the body's own. Where each entry sits in `crl_retrieval.failures` is CRL-049's; which URLs are screened out before a source sees them is CRL-038's.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: the references report one error and keep no per-point report, so they record no URL to attribute. A URL outside the request is not a point the certificate lists, so it is never recorded under it (CRL-T049; before it a response's entry kept the foreign URL, and a second entry under the same URL was deduplicated away). A failure naming one says nothing about a listed point, so it is not credited to one; a whole-request error naming one differs because it is the request's only outcome, so it must stand for the points. A body naming one still named a URL, so, like any body naming a URL, it is no answer by certificate (how its entry is bounded is CRL-024's). `fetch_each` records each answer under the point it fetched for, so a source built on it never names one. A redirect target, or a mirror the source chose, is where a URL the source named led, so a body naming no URL has none to record; a mirror a source looking up by certificate or issuer used is any URL, outside the request as often as not, and the report records only URLs about the request's points (CRL-T058; before it any target fit to record was kept, so an artifact could carry a URL outside the request though the body answered no point). For such a body, a target that is one of the request's points is withheld too: kept, it would show a body naming no URL as that point's answer beside the point's own entry (returned nothing, or not used by a source answering by certificate), and taken as the body's URL it would make the body that point's answer and no answer by certificate, which changes what answers the points, not only the report.
  - Written argument (CRL-T057): a spelling that normalizes to a listed point answers that point, as the engine matches a source's URL to the listed point it equals once both are normalized as URLs (docs/crl-retrieval.md; the case of a failure naming the point by a clean spelling pins it), so it is that point's outcome and its entry belongs to the point. The spelling as given carries whitespace or control characters, which hygiene screening keeps out of what is passed on and reported (CRL-023), while the point as listed passed that screening before the source saw it, so recording the listed spelling shows the point without repeating what screening withheld. Before CRL-T057 such an entry was recorded without a URL: the point, answered, got no entry of its own, and a rejected body was counted among the engine's entries about no point, though a body under a URL outside the request is about points. A spelling with credentials is no spelling of a listed point (a listed point with credentials is never offered), so it stays outside the request. What is recorded changes; which points are answered, and so every verification result, does not.
- **Unit tests:** `a_whole_request_error_naming_a_foreign_url_is_not_attributed_to_the_certificate`, `a_failure_or_body_naming_a_foreign_url_in_a_response_is_recorded_without_it`, `a_body_naming_no_url_is_recorded_without_its_redirect_target`, `an_abort_naming_a_foreign_url_leaves_the_points_not_tried`, `a_credentialed_spelling_of_a_point_is_outside_the_request`, `a_failure_naming_a_point_by_a_withheld_spelling_is_recorded_under_the_point_as_listed`, `a_rejected_body_naming_a_point_by_a_withheld_spelling_is_recorded_under_the_point_as_listed`, `an_entry_naming_a_point_by_a_withheld_spelling_after_the_points_own_entry_is_a_repeat`, `a_spelling_the_url_parser_percent_encodes_names_only_a_point_listed_encoded`, `a_failure_under_an_unhygienic_spelling_is_recorded_for_each_certificate_under_the_point`, `a_rejected_body_under_an_unhygienic_spelling_keeps_its_point`, `every_failure_and_rejected_body_under_one_foreign_url_is_recorded`, `an_abort_naming_a_foreign_url_in_a_response_past_the_entry_bound_is_recorded_without_it` and `fetch_each_records_every_answer_under_the_point_it_was_fetched_for` in `engine/src/retrieval.rs`; the named tests `crl_fetch_by_certificate_a_body_is_recorded_without_its_redirect_target`, `crl_fetch_by_certificate_a_body_naming_the_point_by_a_withheld_spelling_is_recorded_under_it` and `crl_fetch_by_certificate_a_failure_naming_the_point_by_a_withheld_spelling_is_recorded_under_it` in `tests/cli/crl_fetch.rs`.
- **Note:** two cases, a failure and a body naming the point by a withheld spelling, each recorded under the point as listed, pin the withheld spelling (`specification_a_point_named_by_a_withheld_spelling_fails_screening` in `tests/spec.rs` keeps their spellings screened out), and the case of a failure naming the point by a clean spelling pins that one kept as the source gave it (`specification_a_point_named_by_a_clean_spelling_is_spelled_otherwise` keeps it another spelling of the point); no case pins the rest yet: a scripted answer cannot name a URL outside the request (CRL-T059) or report a redirect target (CRL-T064). No unit test yet guards the two conditions of the `fetch_each` rule, a spelling of the point and a URL unfit to record (CRL-T074).

### CRL-056: A CRL is usable only if rssig's CRL reader admits it

Apart from rssig's own CRL rules (its signature, issuer, scope, time and entries, and CRL-052), a CRL is usable only if rssig's CRL reader (`engine/src/trust/rssig_crl.rs`) admits it; a CRL without nextUpdate is read as a byte-identical re-encoding with a stand-in nextUpdate, and one that does not re-encode to its own bytes (a date before 1970 compared by its stand-in, CRL-071), or whose stand-in copy does not encode (der 0.7 encodes at most 2^28 - 1 octets; no verification reaches this, CRL-057), is not judged and is unusable (CRL-057). The reader admits exactly the CRLs webpki 0.103.16's `BorrowedCertRevocationList::from_der` and `to_owned` admit, every entry read, its departures from RFC 5280 included, except a CRL or entry that repeats an extension (CRL-060), an issuingDistributionPoint whose fields are out of order or repeated (CRL-067) and an invalidityDate that is a UTCTime (CRL-071), which it rejects, and an issuingDistributionPoint that names its point relative to the CRL's issuer, one that names none and scopes the CRL by role (CRL-006), a date before 1970 (CRL-071), a value of 65,535 octets or more (CRL-076), and a v1 CRL and one without extensions (CRL-077), which it admits: the DER webpki reads (one-octet tags, shortest lengths of at most four octets), version v2, or v1 with no extensions (CRL-077), the signature AlgorithmIdentifier equal inside and outside, thisUpdate and nextUpdate read as a certificate's times are, a cRLNumber, if present (CRL-063), that is a nonnegative INTEGER of at most 20 octets, no deltaCRLIndicator, one issuingDistributionPoint at most, which must name a point, by a fullName or by a nameRelativeToCRLIssuer that holds something, or have a role flag that is TRUE (CRL-006), and set neither onlySomeReasons, indirectCRL nor onlyContainsAttributeCerts (only its first SEQUENCE read), and no other critical extension, authorityKeyIdentifier and cRLNumber excepted; in each entry an INTEGER serial, a revocationDate, a reasonCode RFC 5280 defines and an invalidityDate at most once each, no certificateIssuer and no other critical extension.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - webpki 0.103.16 src/crl/types.rs:327-453 (`BorrowedCertRevocationList::from_der`), :249-269 (`to_owned`, every entry read), :271-313 (CRL extensions), :473-567 (`IssuingDistributionPoint::from_der`), :730-829 (entries and their extensions), :874-906 (reasonCode: one ENUMERATED octet, the values); src/der.rs (lengths and limits, `nonnegative_integer`, `bit_string_flags`), src/x509.rs (`Extension::from_der`, `set_extension_once`, `remember_extension`), src/time.rs (`UnixTime::from_der`), src/signed_data.rs:119-137 (`SignedData::from_der`). rssig's reader was matched against it (CRL-T093): a test-only differential reads every CRL a test, the x509-limbo run and the NIST PKITS run read with both and panics on any difference but the predicted differences (CRL-T094, CRL-057; CRL-006; CRL-060; CRL-067; CRL-071; CRL-076; CRL-077; a point named relative to the issuer), and the `compare_crls` fuzz target does the same on raw octets.
  - A point named relative to the CRL's issuer: webpki refuses it (src/crl/types.rs, `IssuingDistributionPoint::from_der`, `UnsupportedCrlIssuingDistributionPoint`); RFC 5280 allows it: section 5.2.5 gives the field the syntax of the one in cRLDistributionPoints, and section 4.2.1.13 says of that one "it contains either a SEQUENCE of general names or a single value, nameRelativeToCRLIssuer", and OpenSSL 3a3f1356 (crypto/x509/x_crl.c:382, `setup_idp`) and Bouncy Castle e03fee0b (PKIXCRLValidator.java:87-104) expand it and use the CRL. The owner chose to use it (PR #375, 2026-12-23, CRL-T132, in the Claude conversation, "Use the list (Recommended)"), recorded as decided in CRL-010, which says how it is matched.
  - The other rules beside OpenSSL 3a3f1356 (`crypto/x509/`) and Bouncy Castle e03fee0b (`X509CRLImpl.java`, `TBSCertList.java`, `PKIXCRLValidator.java`, and `CertPathValidatorUtilities.java` of `pkix/src/main/java/org/bouncycastle/pkix/jcajce/`), read, and run on a CRL for each (2027-01-01, CRL-T096), OpenSSL with and without `X509_V_FLAG_EXTENDED_CRL_SUPPORT`:
    - Both refuse, as rssig does (a fault in an entry, Bouncy Castle only up to the certificate's own, X509CRLImpl.java:327-344): a signature with unused bits (OpenSSL crypto/asn1/a_verify.c:115; ASN1BitString.java:384-389); two AlgorithmIdentifiers that differ (x_crl.c:472; X509CRLImpl.java:231); a field left over in the tbsCertList (TBSCertList.java:221) or an entry (:53); a thisUpdate or nextUpdate that names no day of the calendar; a serial that is no INTEGER, is empty or is not in its shortest form; an unknown critical CRL extension (x_crl.c:295-310, x509_vfy.c:2337; X509CRLImpl.java:82-110); a deltaCRLIndicator, critical or not, in a CRL used alone (x509_vfy.c:1817; PKIXCRLStoreSelector.java:194-217); onlyContainsAttributeCerts (x509_vfy.c:2152; PKIXCRLValidator.java:225); an issuingDistributionPoint field of an unknown tag (IssuingDistributionPoint.java:187), or a distributionPoint that holds no name.
    - One refuses, and rssig with it. OpenSSL: an invalidityDate that is a UTCTime (CRL-071); an issuingDistributionPoint without any field (x_crl.c:389); an unknown critical extension in any entry (x_crl.c:198-201), which Bouncy Castle refuses in the certificate's own entry alone (CertPathValidatorUtilities.java:416); a certificateIssuer in a CRL that is not indirect (x_crl.c:142), which Bouncy Castle ignores unless it is critical in that entry.
    - Both use the CRL, and rssig refuses it: a v1 CRL with extensions (CRL-077); a version above v2, a cRLNumber that is negative or longer than 20 octets, and a reasonCode RFC 5280 does not define (neither has such a rule; CRL-T168); onlySomeReasons, which OpenSSL takes only with that flag and Bouncy Castle only if it names a reason (x509_vfy.c:1820-1827; PKIXCRLValidator.java:361-376; CRL-T169); and indirectCRL, which OpenSSL takes only with that flag (x509_vfy.c:1821) and the owner keeps unusable alone (PR #143, CRL-T006).
    - Malformed DER, which rssig refuses in every field its reader or decoder reads (AGENTS.md, "Never"), each reference refuses in some fields and reads past in others, so neither is followed: a length that is not the shortest, a BOOLEAN other than 00 or ff, octets after a value, a value of another type, a date in another form or of no calendar day. OpenSSL decodes BER and marks some of these `EXFLAG_INVALID`, which its verification of a CRL never reads; Bouncy Castle reads BER, decodes an entry or an extension's value only when it needs it, and verifies the signature over its own encoding of the tbsCertList and crlExtensions (X509CRLImpl.java:277, TBSCertList.java:293-322).
    - One refuses what rssig uses: Bouncy Castle a critical authorityKeyIdentifier (X509CRLImpl.java:82-110), which OpenSSL handles (x_crl.c:303-306): rssig uses the CRL, since RFC 5280 section 5.2 bars one only for "a critical extension that the application cannot process", and rssig reads this one, critical or not, and refuses it where malformed (CRL-005); that "Conforming CAs MUST mark this extension as non-critical" (section 4.2.1.1, whose syntax section 5.2.1 takes) binds the issuer. Bouncy Castle also refuses, for the same signature check, a `critical FALSE` written out on a CRL extension, not on an entry's, which rssig reads (CRL-075); OpenSSL a critical reasonCode or invalidityDate in any entry, which Bouncy Castle refuses too in the certificate's own (CertPathValidatorUtilities.java:416; CRL-072).
    - The reader admits, and no certificate that passes can use: an empty issuer name, which could only speak for a certificate whose issuer name is empty too (PATH-050), and which Bouncy Castle alone refuses to read (TBSCertList.java:194).
    - The reader admits, and the scope rules then refuse, as both or one of them do: a distributionPoint of two names (both), octets after the issuingDistributionPoint (Bouncy Castle; OpenSSL reads past them), a fullName that holds no name (both), and onlyContainsUserCerts beside onlyContainsCACerts (x_crl.c:367; PKIXCRLValidator.java:212-221).
    - Both admit, as rssig does: thisUpdate or nextUpdate as a GeneralizedTime before 2050, an empty list of entries or of entry extensions, a serial of any sign and length (CRL-076), an unmarked issuingDistributionPoint, and a DEFAULT FALSE written out in one or as an entry extension's `critical`.
  - RFC 5280 sections 5.1, 5.2 and 5.3: the profile the reader's rules come from, where webpki follows it; its departures are in the comparison above.
  - Before CRL-T093 webpki's own parse decided this in production (CRL-T083, `webpki_crl.rs`); the reader changed no result.
- **Unit tests:** `each_rule_reads_as_webpki_reads_it`, `webpki_refuses_a_point_relative_to_the_issuer`, `each_reading_is_reachable`, `a_crl_without_next_update_that_does_not_reencode_is_not_judged`, `a_stand_in_that_does_not_encode_is_not_judged` and `a_crl_too_large_for_its_stand_in_is_not_judged_for_that` in `engine/src/trust/rssig_crl/tests.rs`; `a_critical_authority_key_identifier_is_judged_as_one_that_is_not` in `engine/src/trust/revocation/tests.rs`; `a_point_relative_to_the_issuer_is_a_predicted_difference`, `a_relative_point_rssig_refuses_panics`, `a_planted_reading_of_a_crl_with_a_relative_point_panics`, `a_planted_admission_of_a_relative_point_panics`, `a_planted_admission_of_a_crl_that_names_no_point_panics`, `an_unpredicted_reading_by_webpki_is_caught_where_a_crl_is_compared` in `engine/src/trust/crl_differential/tests.rs`.
- **Note:** a nameRelativeToCRLIssuer that holds nothing (`a1 00`) names no RDN, which X.501 requires to hold an attribute, so rssig rejects it as an issuingDistributionPoint that names no point, stricter than OpenSSL, whose expansion of it is the issuer's own name. A CRL without cRLNumber (CRL-063), and one that lists a serial more than once (CRL-064), is admitted as the references admit it. The departures that may still change each have the task Sources names; a delta CRL has CRL-T079.

### CRL-057: A CRL the reader rejects is `invalid_crl` with the reader's reason and name

A CRL rssig's CRL reader rejects (CRL-056), where that rejection is what is reported, is `invalid_crl` at `revocation` with `details.reason` naming the defect (`unknown_critical_extension`, `delta_crl`, `indirect_crl`, `issuing_distribution_point`, `crl_version`, `malformed_extensions`, `revocation_reasons_partitioning`, `revocation_reason`, `invalid_crl_number`, or `unsupported_or_malformed` for any other) and the message `unsupported or malformed CRL: <defect in words>` (such as `the CRL is a delta CRL`, `the CRL's extensions are malformed` or `trailing data after a revoked certificate entry`), never Rust `Debug` text. A defect the reader names under `unsupported_or_malformed` (not a CRL without nextUpdate that could not be judged, which has only its message) also has `details.failure`: `bad_der`, `bad_der_time`, `repeated_extension`, `invalid_serial_number`, `signature_algorithm_mismatch` or `trailing_data`, the last with `details.structure` naming what the trailing octets follow (`crl`, `crl_extension`, `issuing_distribution_point`, `reason_code`, `revoked_certificate_entry`, `entry_extension`, `bit_string`, `bool` or `time`). A CRL the reader rejects is reported so even when its nextUpdate has passed. The reader reports the first defect in webpki's order: the CRL's own fields, then its issuingDistributionPoint (its field order, CRL-067, after its other rules), then octets after the CRL, then each entry in turn; a repeated extension (CRL-060) is reported where the second occurrence is read, so it comes before the defects that webpki reports later (such as an issuingDistributionPoint it rejects or a defect of a later entry), and as `repeated_extension` whichever extension it is. A CRL without nextUpdate that is not judged (CRL-056) is `invalid_crl` with `details.reason` `unsupported_or_malformed` and a message for its cause: `CRL without nextUpdate does not re-encode to its own bytes, so it cannot be judged`, or, when it re-encodes but its copy with a stand-in nextUpdate does not encode, `CRL without nextUpdate cannot be judged: its copy with a stand-in nextUpdate does not encode as DER` (CRL-T094; before it, both causes had the first message, false for the second). Only a CRL within 16 octets of the 2^28 - 1 octets der 0.7 encodes (14 for a UTCTime thisUpdate; 3 more for a CRL without its version, CRL-077) has such a copy, so only a library caller's store can hold one; it fails closed.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - webpki 0.103.16 src/error.rs (`Error`, `DerTypeId`): the defects; src/crl/types.rs:327-453 and :249-269: the order. The reasons are those `main` reported before CRL-T083 (`crl_rejection_reason`).
  - Written choice (LIB-T021): until it the message was webpki's error printed with `Debug` (`unsupported or malformed CRL: UnsupportedDeltaCrl`, `TrailingData(RevokedCertEntry)`), kept by CRL-T093 so that change moved no diagnostic. The words are rssig's, `details.failure` and `details.structure` are new, and `details.reason` and the code do not change; the CRL differential compares the two readers' defects as typed values, and `webpki_crl.rs` maps webpki's errors to them.
  - Written choice (CRL-T094): the two causes of a CRL going unjudged are told apart in the message only; the reason stays `unsupported_or_malformed`, as for any malformed CRL, and the verdict (unusable, replaceable) is the same. webpki has no stand-in copy to read, so the CRL differential treats the second as a predicted difference (`crl_differential::PredictedDifference`) and predicts webpki's report of the CRL's own octets. No case can commit a CRL of 256 MiB; a unit test reaches it from a real CRL.
- **Unit tests:** `each_defect_keeps_its_reason_and_says_it_in_words` and `every_trailing_data_structure_is_described` in `engine/src/trust/crl_reading.rs`, `each_fault_is_named_as_webpki_names_it` and `each_rule_reads_as_webpki_reads_it` in `engine/src/trust/rssig_crl/tests.rs`, `each_webpki_error_keeps_its_reason_and_says_it_in_words` in `engine/src/trust/webpki_crl/tests.rs`, `each_unjudged_cause_has_its_own_message` in `engine/src/trust/crl_reading.rs`, `a_crl_whose_stand_in_does_not_encode_is_reported_as_such` and `a_crl_that_does_not_reencode_to_its_bytes_is_not_judged` in `engine/src/trust/revocation/tests.rs`.

### CRL-058: Among equally new usable CRLs, one that does not name the issuer's key decides

Usable CRLs of one issuer with the same thisUpdate are equally new, and which of them decides must not depend on the order they were loaded in (`--crl` arguments, or what a source returned). Among them, a CRL whose authorityKeyIdentifier does not name the issuer's key (it names none, or names a key this issuer cannot match) decides before one that does. On a self-issued rollover path this means that when any equally new usable CRL of either key names no key, the deciding CRL for that key does not name it and the path is `certificate_chain_invalid` (`ambiguous_issuer_keys`, CRL-008) in every order of the CRLs; it is accepted only when every equally new usable CRL of each key names that key, as in CRL-007's rollover cases with CRLs, where each key has one CRL and it names the key. A CRL that another key signed is told apart alike by whether it names, by key identifier, the key that signed it; where such a CRL decides on an ambiguous path, the status is instead what it is with no usable CRL (CRL-007). CRL-007 does not cover a key with an equally new CRL that does not name it; CRL-058 decides that case on the fail-closed side CRL-008 chose. Before, the first loaded decided, so the same CRLs verified in one order and were rejected in the other. The rule never accepts what any order rejected before; it rejects in both what one order accepted.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - OpenSSL 3a3f1356 crypto/x509/x509_vfy.c:1801-1861 (get_crl_score), :1863-1919 (crl_akid_check, matching_crl_issuer_and_akid): a CRL that names the issuer's key and one that names none both get CRL_SCORE_AKID (X509_check_akid passes without an authorityKeyIdentifier), so they score alike; :1592-1650 (get_crl_sk, tie at :1614-1626): of equal score the newer lastUpdate wins and on equal lastUpdate the first in the list is kept. The list is ctx->crls in the order given and, only when none of them scores at least CRL_SCORE_VALID, the store's CRLs for the issuer name (x509_vfy.c:2220-2234, get_crl_delta; x509_lu.c:978-1010, X509_STORE_CTX_get1_crls); the store is sorted by x509_object_cmp (x509_lu.c:163-183), which compares CRLs by issuer name alone (x509_cmp.c:85-88, X509_CRL_cmp), so CRLs of one issuer sort as equals and their order is not defined by their content. OpenSSL has no content rule for the tie. Read, not run: for the cases that pin this entry, every CRL of one key verifies under it, and the CRL that names no key and the one that names the key score alike, so in both orders of those cases OpenSSL takes the first of each tie and accepts; with the unidentified CRL loaded before the root's identified one it picks a CRL that fails its signature check and rejects, as CRL-008 records.
  - Bouncy Castle e03fee0b prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:22-46 (findCRLs gathers CRLs in a `HashSet`) and RFC3280CertPathUtilities.java:1617-1623 (checkCRL iterates it until a CRL covers every reason): the first in the set's iteration order decides. That order follows the hash of each CRL's encoding, so it is arbitrary and not a preference the library states; it accepts the cases that pin this entry, since a CRL that fails its signature check is skipped (:1716-1721, as CRL-008 records).
  - Written argument: neither reference chooses by content, so rssig must choose, and chooses the fail-closed side CRL-008 chose for CRLs that name no key (PR #60, BoringSSL as the tiebreaker): a rollover path is accepted only when no equally new usable CRL leaves the key unidentified, so a CRL that does not name the key can never be hidden behind one that does by loading it second.
- **Unit tests:** `the_tie_prefers_no_key_then_no_next_update_before_the_smaller_bytes` in `engine/src/trust/revocation/tests.rs`; two pairs of cases, each loading the CRLs in both orders, of a self-issued rollover where a CRL that names no key ties with one that names it, all four cases rejected as ambiguous (`certificate_chain_invalid`, `ambiguous_issuer_keys`): the second pair where the CRL that names no key (`path-rollover-padded.crl`) is the larger encoding, so a byte order alone fails them.
- **Note:** decided without asking (AGENTS.md, "Ask the owner first", CRL-T101, a departure from references that reject less): the rule makes rssig reject in the order where it used to accept, and never the reverse, so no acceptance is loosened. For the pinned cases OpenSSL and Bouncy Castle accept in both orders (Sources), so rssig is stricter than both there, on CRL-008's fail-closed grounds, extended here: with a CRL that names no key beside the identified one, which CRL decides was the loader's choice, and an unidentified CRL must not be hidden behind an identified one. Choosing the CRL that names the key (OpenSSL's `CRL_SCORE_AKID` scoring would allow it) would have accepted in both orders; that loosens CRL-008's reading of "ambiguous" and was not taken without the owner. CRL-059 orders what CRL-058 leaves tied.

### CRL-059: Among equally new usable CRLs that agree on the issuer's key, the one without nextUpdate, then the smallest, decides

When equally new usable CRLs (CRL-058) are alike in whether they name the issuer's key, the one without nextUpdate decides, and among those that remain the one whose DER encoding is the smallest byte string. This CRL is the one the warning `decided_without_next_update` names, in `crl_sha256` (CRL-069). Of equally new current, covering listings, the CRL a revocation error's `details.crl` names, and the one named when none of them revokes (every one a removeFromCRL listing beside another usable CRL), is the one with the smallest encoding alone, whatever its nextUpdate: listings are compared among CRLs that need not be usable, and the nextUpdate preference serves only the `decided_without_next_update` warning. A listing in the deciding CRL's own place is therefore named in every order of the CRLs. The error a certificate with no usable CRL reports (`details.crl` of `crl_expired`, `invalid_crl` and the like) names, of the CRLs whose failures rank equally (the rank that decides which failure is reported), the one with the smallest encoding alone, in every order of the CRLs (CRL-T102); the failure reported is that CRL's own, so when equally ranked CRLs fail for different reasons (`details.reason`, message and the failure's other details) those are the named CRL's, whatever the order. A higher ranked failure still decides before a smaller CRL.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL 3a3f1356 crypto/x509/x509_vfy.c:1614-1626 and Bouncy Castle e03fee0b RFC3280CertPathUtilities.java:1617-1623: as CRL-058, a tie is settled by list or set order, which is not a content rule; neither reference reports which CRL decided.
  - Written argument: a CRL without nextUpdate is preferred because the warning exists to show where a result relied on a CRL that never expires (CRL-002); when an expiring CRL decides equally well, naming the one that never expires reports the reliance rather than hiding it. The byte order is arbitrary but total, so any two CRLs differ and the report never depends on load order. Which one is named does not change the status: the CRLs are equally new, and the revocation listings of all of them are counted in either case (CRL-016).
- **Unit tests:** `equally_new_crls_are_chosen_by_content_not_by_order`, `the_tie_prefers_no_key_then_no_next_update_before_the_smaller_bytes` and `equally_new_remove_from_crl_listings_name_the_smallest`, `the_error_of_a_certificate_with_no_usable_crl_names_the_smallest` in `engine/src/trust/revocation/tests.rs`, `two_crls_are_compared_once_for_every_path_and_search` and `the_order_kept_of_two_crls_is_that_of_their_bytes` in `engine/src/trust/loaded_crl/tests/crl_scopes_read_once.rs`; cases, each in both orders, in which tied CRLs report the one without nextUpdate, once where it is the larger encoding (`crl-root-no-next-update-padded.crl` is larger than `good.crl`, so a byte order alone fails it), and one pair of cases for each rank of unusable CRL, in which the CRL with the smaller encoding is loaded first in one order and second in the other and is the one named: expired (`expired.crl`), not yet valid (`bad-crl-not-yet-valid.crl`), unusable (`crl-root-malformed-aki.crl`, its reason beside another reason of the rank), an unsupported signature (`crl-root-unsupported-signature-algorithm.crl`), an issuer without cRLSign (`path-root.crl`) and forged (`forged.crl`). `every_failure_rank_has_a_case_naming_the_smallest_crl_in_both_orders` in `engine/src/trust/revocation/tests.rs` fails when a rank constant is added, removed or moved without its pair (CRL-T107), and `crl_059_each_named_crl_of_a_rank_is_the_smaller_of_a_real_tie` in `tests/cli/crl_applicability.rs` when a case's pair, its named CRL or its tie stops holding (a fixture stops being the smaller one, or fails differently from its partner). The ranks share one code path (`fail` in `engine/src/trust/revocation.rs`); the certificate-points failure of `UNUSABLE` and the other failures of `REPLACEABLE` have no pair of their own, as the rank is what the path compares.
### CRL-060: A CRL that repeats an extension is unusable

A CRL whose `crlExtensions` list has two extensions with the same extnID, or one of whose entries has two entry extensions with the same extnID, is unusable, whatever the extension, its value and its critical flag: rssig's CRL reader (CRL-056) rejects it at the second occurrence, in the order it reads, as `invalid_crl` at `revocation` with `details.reason` `unsupported_or_malformed` and `details.failure` `repeated_extension` (CRL-057). The extnIDs are compared as the octets of their encoding, which compares them as OIDs: a CRL with an extnID in a non-shortest form, such as `55 1d 80 14` for 2.5.29.20, is refused when it is decoded, before the reader judges it (PATH-033), and a DER OID has one encoding. Here the reader rejects more than webpki 0.103.16 does, as it does for CRL-067 alone besides: webpki refuses a repeated issuingDistributionPoint, reasonCode or invalidityDate (CRL-056) and reads past a repeated cRLNumber, authorityKeyIdentifier or extension it does not know (rssig used the first authorityKeyIdentifier). Such a CRL is judged as any CRL the reader rejects (CRL-057): alone it is `invalid_crl`, which a source's CRL can replace (CRL-020), so a certificate such a CRL lists is no longer definitely revoked: with `--fetch-crls` a source's newer usable CRL that omits it decides and the file verifies, which it did not before; beside a usable CRL at least as old, its listing still counts (PR #60), as for any rejected CRL. A repeated authorityKeyIdentifier is still read, first occurrence only, to attribute the CRL before the reader's rejection is reported (CRL-T106).

- **Status:** Decided
- **Decided by:** owner, PR #210
- **Pins:** acceptance
- **Sources:**
  - Owner's answer (2026-12-09, in the Claude conversation, on PR #210): a CRL that repeats an extension is unusable like CRL-052's, and a newer valid CA-signed CRL decides, including the consequence above that something definitely revoked before can now verify.
  - RFC 5280 section 4.2: "A certificate MUST NOT include more than one instance of a particular extension." Sections 5.1.2.7 and 5.3 give a CRL and its entries the same `Extensions` type (Appendix A.1, `SEQUENCE SIZE (1..MAX) OF Extension`) and do not restate the rule, so applying it to CRLs follows the references below.
  - OpenSSL 3a3f1356 crypto/x509/x_crl.c:252-262 (`crl_cb`, issuingDistributionPoint), :271-276 (cRLNumber) and :277-282 (deltaCRLIndicator): `X509_CRL_get_ext_d2i` returns NULL with `crit` -2 for a repeated extension (crypto/x509/v3_lib.c:228-232, `X509V3_get_d2i`), so the CRL fails to decode; :265-269 (authorityKeyIdentifier) sets `EXFLAG_INVALID`, and in an entry :129-131 (certificateIssuer) and :165-167 (reasonCode) do, which crypto/x509/x509_vfy.c never reads for a CRL (CRL-005). OpenSSL looks up no other extension, so a repeat of one it does not know goes unnoticed.
  - Bouncy Castle bc-java e03fee0b core/src/main/java/org/bouncycastle/asn1/x509/Extensions.java:121-145 (`parse`, :132-140): a second extension with the same extnID throws "repeated extension found", for any extension, unless the system property `org.bouncycastle.x509.ignore_repeated_extensions` is set; `TBSCertList.java:218` reads the CRL's extensions through it when the CRL is decoded and `:85-92` an entry's when they are first asked for.
  - webpki 0.103.16 src/crl/types.rs:271-313 (`remember_extension`): cRLNumber is read and dropped, authorityKeyIdentifier is not read, and an unknown non-critical extension is ignored, each as often as it occurs; only issuingDistributionPoint goes through `set_extension_once` (src/x509.rs:49-62).
  - Written choice (the agent's): the references that look at a repeat reject or mark invalid every one they examine, so rssig fails closed on any, including one OpenSSL would not notice, as Bouncy Castle does and as rssig does for a path certificate (PATH-014); an issuer that repeats an extension has made a CRL that a verifier cannot read one way. The check sits in the reader, with the other rejections, so the CRL differential (CRL-056) sees it as a typed predicted difference (`crl_differential::PredictedDifference::RepeatedExtension`) and the cross-check, which is handed only CRLs the reader admits, never meets such a CRL. A repeated field of the issuingDistributionPoint's own SEQUENCE is not an extension repeat: CRL-067.
- **Unit tests:** `a_repeated_extension_is_rejected_in_a_crl_and_in_an_entry`, `webpki_admits_what_the_repeat_rule_rejects`, `a_repeat_is_found_among_many_extensions` and `a_crl_with_two_encodings_of_one_extension_id_is_refused_before_the_reader` in `engine/src/trust/rssig_crl/tests.rs`; `a_repeat_webpki_admits_is_a_predicted_difference`, `a_repeat_in_an_entry_or_of_an_unknown_extension_is_predicted`, `a_planted_unpredicted_reading_of_a_repeat_panics`, `a_planted_wrong_prediction_of_a_repeat_panics` and `a_planted_other_reading_of_a_repeat_panics` in `engine/src/trust/crl_differential/tests.rs`; `crl_060_a_crl_that_repeats_an_extension_is_unusable` in `tests/cli/crl_applicability.rs`; `crl_060_a_source_replaces_a_crl_that_repeats_an_extension_and_lists_the_signer` in `tests/cli/crl_fetch.rs`.

### CRL-061: A retrieved body that does not load leaves its issuer's status unknown unless a newer CRL decides

A retrieved body is one of three things to the verdict:

1. **Loaded:** a CRL as any other.
2. **No evidence:** a source's own failure, and a body that is no CRL envelope
   (CRL-083) or claims another issuer, by CRL-041, than the certificate asked
   about (but PATH-051). It has no effect.
3. **Unusable issuer evidence:** a body that claims that issuer and does not
   load, or that the retained-CRL cap dropped (LIMIT-002). Each certificate of
   the issuer that a usable CRL would clear is `revocation_unknown` (or, beside
   another key's CRL, an unusable CRL's failure), unless that CRL has a later
   thisUpdate and the issuer's key on the path signed it.

Such a body counts only while current; a time that does not read counts, as
newest. Beside another key's CRL it counts whatever its dates (CRL-079). It
changes no revocation or other failure, lets no other path verify the file
(CRL-084), and goes when its CRL loads from another body. At most 64 are kept
for an issuer, and 64 more that claim it only joined (CRL-083); past that, one
that always counts stands for the rest. Nothing is asked again (CRL-033).

- **Status:** Decided
- **Decided by:** owner, 2026-12-10 (Claude conversation, relayed by the parent
  session; PR #244): the three classes and their effects, the retained-CRL cap
  as unusable issuer evidence, "unless a usable CRL of that issuer that is newer
  decides, and if its thisUpdate cannot be read nothing overrides it", and that
  the silent skip of a body that may be the issuer's revoking CRL is
  unacceptable: fail closed; owner, 2026-12-15 (CRL-T127, "4 A", in the Claude
  conversation, PR #293): which issuer a body claims follows CRL-041's
  ASCII-only comparison
- **Pins:** acceptance
- **Sources:**
  - Written argument: the body may be the issuer's revoking CRL. It is not
    authenticated, so it only makes a status unknown.
  - Both references let another CRL decide, and rssig rejects more: OpenSSL
    `crypto/x509/x509_vfy.c:1592-1610` scores only CRLs that decoded; Bouncy
    Castle `CertPathValidatorUtilities.java:586-630` drops the failure beside
    another CRL.
- **Unit tests:**
  `a_refused_crl_makes_a_good_status_unknown_unless_a_newer_crl_decides`,
  `a_refused_crl_counts_only_while_it_is_current_and_for_its_issuer`,
  `a_refused_crl_never_overrides_a_revocation`,
  `refused_bodies_are_bounded_per_issuer_and_then_always_count` and
  `a_marker_stands_for_each_of_its_blocks_until_all_have_loaded` in
  `engine/src/trust/revocation/tests.rs`;
  `every_spelling_of_the_issuer_is_kept_as_one_issuer` in
  `engine/src/retrieval.rs`;
  `an_envelope_with_unreadable_times_counts_as_newest` in
  `engine/src/trust/loading.rs`.
### CRL-062: A retrieved body rssig drops unread leaves its issuer's status unknown, as one that does not load does

CRL-061 and CRL-084 hold too for a body rssig drops by a limit of its own:

- one over 8 MiB or past the request's byte allowance (CRL-045);
- every body of a response with more than 64, or with more bodies and failures
  than 64 plus one a point offered;
- a later over-cap body of a `fetch_each` source, which reads its envelope as it
  passes and keeps the claims in the response, those of held CRLs only counted,
  not the body (CRL-046). A source that rebuilds the response loses them
  (CRL-T120);
- a body `HttpCrlSource` keeps and does not return to a later request, refused
  by a limit or at a point the call never reaches (CRL-039, CRL-051): it is read
  for that request's issuer. Any source can do so with
  `CrlResponse::note_unread_body`.

Only the envelope is read (CRL-083), whole, so a body whose fetch was cut short
claims nothing (CRL-T121). Nothing is loaded, and the failure entries are
unchanged (CRL-046, CRL-049). Reading stops once the claims always count.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written choice: such a body may be the issuer's revoking CRL as much as one
    that does not load. It rejects more.
  - OpenSSL `crypto/http/http_client.c:538-546` fails a response over its cap,
    and another CRL decides: rssig rejects more. Bouncy Castle
    `CrlCache.java:182-192` has no cap and uses the CRL. Neither bounds a
    response's entries.
- **Unit tests:**
  `a_kept_body_answered_with_a_failure_still_leaves_its_issuers_status_unknown`
  and `a_kept_body_of_another_issuer_answered_with_a_failure_is_no_evidence` in
  `src/crl.rs`; `a_body_a_source_holds_back_is_noted_for_the_issuer_it_claims`,
  `a_response_past_the_entry_bound_notes_its_bodies_for_the_issuer_they_claim`,
  `what_fetch_each_keeps_of_later_over_cap_bodies_is_bounded`,
  `a_later_over_cap_body_of_a_crl_the_store_holds_is_no_marker`,
  `a_later_over_cap_body_in_a_response_past_the_entry_bound_is_noted` and
  `a_body_of_many_claims_is_noted_as_the_one_marker_that_always_counts` in
  `engine/src/retrieval.rs`.
### CRL-063: A CRL whose extensions leave out cRLNumber is usable

A CRL whose crlExtensions hold no cRLNumber (2.5.29.20) is judged as any other CRL: the missing number is no defect. A correctly signed, current CRL without it that covers the certificate is usable, so it is evidence of good status for a certificate it leaves out, its listing alone revokes definitely rather than as a replaceable `invalid_crl` (CRL-020), and as the newest usable CRL it decides and clears an older CRL's listing (CRL-016). rssig never uses a cRLNumber's value: it checks only that one present is well formed (CRL-057, `invalid_crl_number`), not critical (CRL-052) and not repeated (CRL-060); it orders CRLs by thisUpdate, not by number (CRL-016, CRL-058, CRL-059); and it rejects every delta CRL (`delta_crl`, CRL-T079), the one thing RFC 5280's validation matches by number; delta-CRL support (CRL-T079) must decide what a delta does over a base without one, which OpenSSL's check_delta_base refuses (crypto/x509/x509_vfy.c:1692) and Bouncy Castle's getDeltaCRLs allows (CertPathValidatorUtilities.java:991, :999). The rule is about the cRLNumber alone: CRL-077 has the CRL without any extension.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle; OpenSSL 3.0.13 run as a maintenance step), PR #305; webpki 0.103.16 agrees
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 5.2.3: "CRL issuers conforming to this profile MUST include this extension in all CRLs and MUST mark this extension as non-critical." The requirement is the issuer's. Section 6.3.3, the CRL processing a relying party performs, never reads the number; section 5.2.4 (c) and (d) use it only to match a delta CRL to a complete CRL, which rssig does not do. As for a missing nextUpdate (CRL-002), using such a CRL departs from no client rule, and rssig follows the references where the profile is silent.
  - OpenSSL 3a3f1356 crypto/x509/x_crl.c:271-276 (crl_cb): a cRLNumber is decoded only if present (`X509_CRL_get_ext_d2i` with `i` -1 when absent leaves `crl_number` NULL and no error), and :284-285 marks a CRL invalid for lacking one only when it is a delta CRL. In verification crypto/x509/x509_vfy.c reads `crl_number` only in check_delta_base (:1686-1711), for a delta CRL's base (X509_CRL_diff, :2811, builds a delta CRL and verifies nothing), so a complete CRL without it is scored, chosen and read as any other (get_crl_score, get_crl_sk, cert_crl).
  - OpenSSL 3a3f1356 and 3.0.13, `openssl verify -crl_check_all -attime 1800000000` of the test publisher certificate (from `good-countersignature.exe`) under `root.der`: with `crl-root-no-crl-number.crl`, OK; with `crl-root-no-crl-number-revoked.crl`, "error 23 at 0 depth lookup: certificate revoked"; with `revoked.crl` and `crl-root-no-crl-number-newer.crl` in one `-CRLfile`, OK.
  - Bouncy Castle bc-java e03fee0b prov/src/main/java/org/bouncycastle/jce/provider/CertPathValidatorUtilities.java:1098-1129 (getCompleteCRLs) selects a complete CRL with no bound on its number, and :946-1060 (getDeltaCRLs) reads the complete CRL's cRLNumber only to select delta CRLs, leaving the bounds open when it is absent (:964-976, :991, :999); RFC3280CertPathUtilities.java:1586-1731 (checkCRL) never reads it.
  - webpki 0.103.16 src/crl/types.rs:271-313 (`remember_extension`): a cRLNumber is read when present and nothing requires it, as rssig's CRL reader, matched against it, reads it (CRL-056).
  - x509-limbo `crl::crlnumber-missing` expects such a CRL to be rejected ([triage](limbo.md#fail-open), class 2). rssig follows the references instead (decided without asking, CRL-T090, which keeps every verdict as it was): rejecting it would make rssig stricter than both references and webpki over a field whose value it never uses, and, as CRL-052 and CRL-060 do for their CRLs, would turn a definite revocation by such a CRL into a replaceable `invalid_crl`.
- **Unit tests:** `crl_063_a_crl_without_crl_number_is_usable` in `tests/cli/crl_applicability.rs`; the row `no cRLNumber, an authorityKeyIdentifier alone (CRL-063)` of `each_rule_reads_as_webpki_reads_it` in `engine/src/trust/rssig_crl/tests.rs`.

### CRL-064: A CRL that lists one serial number more than once is usable

A CRL whose revokedCertificates hold more than one entry for one serial number is judged as any other CRL: the repetition is no defect. A correctly signed, current CRL that covers the certificate and lists another serial twice is evidence of good status for a certificate it leaves out, and one that lists the certificate more than once is judged on its listing as any usable CRL is, so alone it revokes definitely, rather than as a replaceable `invalid_crl` (CRL-020), unless CRL-016 releases it or TIME-015 or TIME-017 keeps it valid. What the entries for one serial mean together is those entries' rule, not this one: each reads every entry for the serial, whatever their order (CRL-016 releases only when every entry carries removeFromCRL, TIME-015 and TIME-017 keep a certificate valid only when every entry qualifies), so entries that differ in reason or revocationDate are read on the side that revokes and reordering them changes nothing. An entry that names a certificate issuer (certificateIssuer, an indirect CRL's) is not read this way: rssig's CRL reader rejects any CRL that holds one (`indirect_crl`, CRL-056, CRL-057), so a serial repeated under two certificate issuers is never evidence of good status; how such a CRL's entries count beside a usable CRL is CRL-016's.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle; OpenSSL 3.0.13 run as a maintenance step), PR #311; webpki 0.103.16 agrees. The rule is the CRL's usability alone; reading every entry where entries differ is CRL-016's and TIME-015's, recorded there.
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 5.1.2.6: "Otherwise, revoked certificates are listed by their serial numbers. Certificates revoked by the CA are uniquely identified by the certificate serial number." The sentence says what identifies a revoked certificate, and no requirement of the profile forbids listing it twice; section 6.3.3 (j), the processing a relying party performs, asks only whether "an entry is found that matches the certificate issuer and serial number". The CA/Browser Forum's TLS Baseline Requirements 2.3.2 (section 7.2.2, "revokedCertificates Component") set no such rule either.
  - OpenSSL 3a3f1356 crypto/x509/x_crl.c:46-63 (crl_inf_cb) and :411-416 (X509_REVOKED_cmp) only order the entries by serial, and :521-559 (def_crl_lookup) sorts them, finds the first entry of the serial (crypto/stack/stack.c:430-433, OPENSSL_sk_find with OSSL_BSEARCH_FIRST_VALUE_ON_MATCH) and returns the first whose issuer matches, 2 for removeFromCRL; crypto/x509/x509_vfy.c:2327-2352 (cert_crl) reads that entry alone. Nothing rejects a repeated serial. Which of two entries comes first is left to `qsort` (stack.c:527-534), whose order among equal serials C does not define.
  - OpenSSL 3a3f1356 and 3.0.13 (glibc 2.39), `openssl verify -crl_check_all -attime 1800000000` of the test publisher certificate (from `good-countersignature.exe`) under `root.der`: with `crl-root-other-serial-listed-twice.crl`, OK; with `crl-root-signer-listed-twice.crl` and with `crl-root-signer-listed-twice-remove-from-crl-last.crl`, "error 23 at 0 depth lookup: certificate revoked"; with `crl-root-signer-listed-twice-remove-from-crl-first.crl`, OK, the removeFromCRL entry read first. On x509-limbo's `crl::structure::crl-duplicate-revoked-serial` (`-crl_check` and `-crl_check_all`, `-attime 1704067200`), OK.
  - Bouncy Castle bc-java e03fee0b prov/src/main/java/org/bouncycastle/jcajce/provider/asymmetric/x509/X509CRLImpl.java:327-344 (getRevokedCertificate) returns the first entry of the serial in the CRL's order, and prov/src/main/java/org/bouncycastle/jce/provider/CertPathValidatorUtilities.java:785-858 (getCertStatus, called by RFC3280CertPathUtilities.java:702-707, processCRLJ) reads that entry alone (an entry dated before the validation time takes effect whatever its reason, core/src/main/java/org/bouncycastle/asn1/x509/PKIXCRLValidator.java:344-352), and RFC3280CertPathUtilities.java:1706-1708 (checkCRL, step k) releases it when its reason is removeFromCRL; core/src/main/java/org/bouncycastle/asn1/x509/TBSCertList.java:278-286 enumerates the entries with no check for a repeat. Read, not run: it clears the signer with `crl-root-other-serial-listed-twice.crl`, releases it with `crl-root-signer-listed-twice-remove-from-crl-first.crl` and revokes it with the other two, as OpenSSL 3.0.13 did.
  - webpki 0.103.16 src/crl/types.rs:249-269 (`to_owned`) collects the entries into a map by serial, the last entry of a serial kept, and :315-324 (`find_serial`, borrowed) returns the first; src/crl/mod.rs:162-167 revokes on any entry, so a repeat changes nothing for it, and rssig's CRL reader, matched against it, admits the repeat as it does (CRL-056).
  - Where entries for one serial differ, the references read one entry, chosen by an order that is not the CRL's statement (Bouncy Castle's the CRL's own order, OpenSSL's its sort's), so the same CRL releases or revokes by the order its CA wrote the entries in; rssig reads every entry, so it revokes whether the removeFromCRL entry comes first or last; CRL-016 records this as its departure from both for the removeFromCRL release, which both give when that entry comes first. TIME-015's and TIME-017's every-entry reading has no reference equivalent: neither reference discounts a listing by its date and reason.
  - x509-limbo `crl::structure::crl-duplicate-revoked-serial` (corpus b12423782a88abead01141fa6582254e3eb49e74) expects such a CRL, listing another serial twice, to be rejected and cites a CA/Browser Forum issue ([triage](limbo.md#fail-open), class 2). rssig follows the references instead (decided without asking, CRL-T091, which keeps every verdict as it was): rejecting it would make every certificate of the issuer unverifiable for a repetition that states nothing new, and, as CRL-052 and CRL-060 do for their CRLs, would turn a definite revocation by such a CRL into a replaceable `invalid_crl`.
- **Unit tests:** `crl_064_a_crl_that_lists_a_serial_twice_is_usable_and_reads_every_entry` in `tests/cli/crl_applicability.rs`; the row `one serial listed twice (CRL-064)` of `each_rule_reads_as_webpki_reads_it` in `engine/src/trust/rssig_crl/tests.rs`; `a_remove_from_crl_listing_releases_only_when_its_crl_alone_decides` and `listed_after_signing_reads_every_reason_and_both_dates` in `engine/src/trust/revocation/tests.rs`, which read two entries for one serial; `time_015_and_time_017_read_every_entry_of_a_certificate_listed_twice` in `tests/cli/validation_time.rs`, for TIME-015's and TIME-017's reading.

### CRL-065: A result lists no CRL unless asked, and then each CRL its trust store held once, by SHA-256 and PEM

A result lists no CRL unless asked. Under `--include crls` (`Include::crls` in the library, for `Verification::answer`) a verified file's result lists the CRLs its trust store held in `crls`, once for the result and in the store's order, the supplied ones and then any retrieved: each as `{sha256, pem}`, the SHA-256 of its DER and that DER as PEM ([CLI-014](cli.md#cli-014---include-adds-certificates-and-crls-as-pem-to-the-result-of-a-file-that-verifies); CLI-T021). A listing holds nothing decoded of the CRL, neither a header field nor an entry. In the library `Verification::crls` gives the same CRLs, in the same order, as objects (`x509::Crl`), asked for or not: each gives its SHA-256, DER, issuer, thisUpdate, nextUpdate when it has one, signature algorithm and extensions. A signature and its timestamp hold no list of their own: the warnings `decided_without_next_update` and `revoked_after_signing` name a CRL by that SHA-256 (`crl_sha256`). `crls` is left out, and `Verification::crls` is empty, when revocation was not checked or the store held no CRL; a rejected file's result has no `crls`. An AppX bundle's member is verified under the bundle's store, and its own result (`appx.bundle_packages[].verification`) lists none: the bundle's result does. An error that reports a CRL (`details.crl`, alone or inside `unusable_crl`) names it by four things, the SHA-256 of its DER, its issuer as text, thisUpdate, and nextUpdate when it has one, and holds nothing else of it: an issuer whose Name is over 256 octets of DER is left out, with `issuer_length` and `issuer_sha256` (of the Name's octets in the CRL) in its place. The entries a result rests on are named where it does: `certificate_revoked` holds, in `details.crl_entries`, the first 16 entries of that CRL that list the revoked certificate, in the CRL's order (a CRL may list a serial more than once, CRL-064), and `details.crl_entries_omitted` counts the others. Each has its `serial_number`, `revocation_time` and first three `extensions`, an id over 39 octets by `oid_length` and `oid_sha256`, a value over 32 by `value_length` and `value_sha256`, and an `extensions_omitted` for the others. A count, a length or a digest is left out when nothing was cut, so of a CRL over no bound an error gives what the readers of its object give. An error never holds a CRL's octets, and neither a listing nor an object is ever cut: the `sha256` an error's CRL (`domain::NamedCrl` in the library) shares with them links them; `revoked_after_signing` names the discounted listing's dates and reason (TIME-016).

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: the store is one for a verification, so every report listed the same CRLs, and a listing in full (the DER in hex and every entry) made a result grow with signatures times configuration: one listing of a CRL of 1.1 MiB with 30,000 entries is 5.5 MB of compact JSON, so beside it a file of two signatures failed `report_bytes` (LIMIT-007), and beside a CRL over about 1.7 MiB every file did. A caller that supplied a CRL holds its bytes and can match them by SHA-256, so an answer needs none of a CRL unless it is asked.
  - No reference has a result to list CRLs in: OpenSSL 3a3f1356 and bc-java e03fee0b return objects, and the CRLs a verification read stay the caller's (`X509_STORE`, `PKIXParameters`).
  - The owner allowed the change to what is reported and accepted (2026-12-16, in the Claude conversation, CRL-T140): "some existing limitation/crl decision flip is acceptable if that make things easier for the future".
  - The bounds on an error are rssig's own. Neither OpenSSL nor Bouncy Castle lists a CRL's entries in an error, so they are not a source for the figures. Written argument: under `--signatures any` a verification keeps an error for each signature it sets aside, so an error that grows with the CRL grows the result with signatures times the CRL. A CRL of 3.6 MB that lists the signer 100,000 times made one listing of 12.9 MB of JSON. 16 entries is what CRL-024 keeps of one certificate's failures; three extensions are those RFC 5280 (sections 5.3.1 and 5.3.2) and RFC 3280 (section 5.3.2) define for an entry of a CRL rssig reads (reasonCode, invalidityDate, holdInstructionCode), each at most 32 octets; 256 octets hold the name of a usual CA. A CRL's algorithm and extensions are read from the CRL itself, which the caller supplied or its source returned; the command line does not yet give a rejected file's retrieved CRL (CRL-T142). Together an error holds under 18 KiB of a CRL, less than a third of the 64 KiB the command line lets a failure's report take (LIMIT-007), because a file's error is also listed as its signature's `error` in `signatures` (POLICY-003): the failure of one signature holds that part twice, which fits. It is no bound on the whole failure: a certificate it names takes up to 8 KiB (a subject of 1,024 octets of DER, PATH-042) and a list may name many, and under `any` a file whose primary signature and all its nested ones fail, n in all, holds the part up to n + 1 times, so such a failure may still be over 64 KiB and be reported as `failure_report_bytes`, a rejection either way (a case pins a failure over it, and one a failure of two signatures that passed the 64 KiB while an error reported its certificates whole, LIMIT-T053). At the most `what_a_failure_holds_of_a_crl_is_bounded` builds, an entry is 992 bytes (three extensions of 286), the issuer 961 and the rest of the CRL's name 141, 17,038 bytes for 16 entries and one name (the JSON around the parts among them). Fixed bounds on each part, not one allowance for all, so what is cut of one part does not depend on another.
  - A listing and an object hold the CRL whole because each is made once for a result, so it is linear in the store, and is where a reader finds what an error cut; an error that fails the file comes without them, and the caller matches the CRL it supplied by `sha256`.
  - The owner chose (2026-12-23, in the Claude conversation, LIMIT-T043) that `verify` prints "No certificates or CRLs unless asked", and how they are handed out when asked: "Inside the JSON (Recommended)", "`--include certificates` adds each certificate once, as PEM text, to the same JSON (`--include crls` for CRLs)". So the answer does not grow with the CRLs of the store, and a CRL's header is read from its object.
  - The owner allowed two moves of the command line's results (2026-12-22, in the Claude conversation's question dialog): to "bounding what one revocation error lists (first 16 CRL entries plus a count of the rest; a large extension or issuer name by its length and SHA-256) means the command line would accept some files it refuses today only because that error's JSON is too large (over 8 MiB under --signatures any), and a failure over 64 KiB would report its own code instead of resource_limit_exceeded. May it?", "Yes, bound it (Recommended)". The second holds for a failure that the bounds bring within 64 KiB.
- **Unit tests:** `crl_065_every_format_lists_the_crls_once_by_digest_and_header` (`tests/cli/crl_applicability.rs`: each format, a bundle, no list unless asked, the library's objects with their headers, and no list without revocation), `every_entry_point_lists_the_stores_crls_once` (`engine/tests/trust_loading.rs`: `Verification::crls` of the library's entry points, a parsed container and RDP among them, and a CRL loaded twice given once), `every_crl_that_loads_is_reported_by_its_digest` (`engine/src/report.rs`: no CRL a store holds fails to be given as an object), `time_015_and_time_017_read_every_entry_of_a_certificate_listed_twice` (`tests/cli/validation_time.rs`: a revocation names both entries of a certificate listed twice), `a_revocation_by_a_large_crl_is_reported_small` (`engine/src/tests.rs`: a revocation by a CRL over 64 KiB is an error under 8 KiB), `what_a_failure_holds_of_a_crl_is_bounded` (`engine/src/trust/loaded_crl/tests/crls_read_whole_once.rs`: the largest an error can hold of a CRL, directly and in `unusable_crl`, is under 18 KiB), `a_failure_cuts_a_long_extension_id_of_an_entry` and `a_failure_cuts_a_crl_one_past_each_bound` (`engine/src/trust/loaded_crl/tests/crls_read_whole_once.rs`: each part on its bound and one past it, among other certificates' entries), `a_large_issuer_is_named_by_its_octets_in_the_crl`, `a_failures_large_crl_values_are_hashed_once_for_all_searches` and `a_failure_names_a_small_crl_as_a_result_lists_it` (`engine/src/trust/loaded_crl/tests/crls_read_whole_once.rs`: of every committed CRL over no bound a failure gives what the readers of its object give), `each_included_crl_is_the_pem_of_the_der_its_sha256_names` and `a_retrieved_crl_is_included_as_pem` (`tests/cli/include.rs`: a listing's `pem` is the CRL the store held, supplied or retrieved, and is there only under `--include crls`), `a_failure_reports_a_crl_alike_in_a_first_and_a_later_search` and `a_loaded_crl_reports_what_its_bytes_decode_to` (`engine/src/trust/loaded_crl/tests/crls_read_whole_once.rs`: what a failure reports of a CRL, and the object made of one, do not depend on which search of a verification makes them).
- **Note:** This changes which results fit the report limits (LIMIT-007), so a file refused for `report_bytes` beside a large CRL now verifies; the rule itself is what a result reports. A failure that names a CRL no longer grows with the CRL: it holds a bounded part of the CRL's header and, for a revocation, of the entries that list the certificate. Until LIMIT-T045 it held the header's extensions and issuer and those entries whole: 300 entries for the signer, or one 60 KB extension, took it past the 64 KiB. With the CRL in full, its hex alone twice its DER, a failure naming a CRL of 32 KiB passed the 64 KiB a failure's report may hold, and one naming a CRL full of entries, about five times its DER in JSON, did from about 13 KiB; the CLI reported it as `resource_limit_exceeded` with `resource` `failure_report_bytes` and the failure's own code in `original_code`. A failure that only the CRL's DER and entries took past the reserve now reports its own code: `certificate_revoked`, `crl_expired`, `crl_not_yet_valid`, `invalid_crl_signature`, `invalid_crl`, `invalid_key_usage` at `revocation`, and a `revocation_unknown` whose `unusable_crl` names the CRL. Both reject; a case pins a revocation by a CRL of 701 entries, 16 KB. A retrieved CRL is named by its SHA-256 in `crl_retrieval.artifacts`. Its bytes are in `crls`, as `pem`, when the result of a file that verifies is asked for them with `--include crls` (CLI-T021), and in no result of a rejected file: CRL-T142 tracks giving those to a caller. Naming the CRLs a path used is CRL-T002's.

### CRL-066: A full CRL covers every revocation reason, whatever reasons the certificate's points carry

A CRL without an issuingDistributionPoint (a full CRL) covers a certificate for every revocation reason: the reasons on the certificate's cRLDistributionPoints do not narrow it. A current, authenticated full CRL that does not list the certificate therefore clears it, `good` and not `revocation_unknown`, even when every point carries reasons that leave some out. CRL-014 puts a full CRL in scope whatever points the certificate lists; this entry says for which reasons it then counts. A partition matched only through a point with reasons covers no more than those and never decides alone, though its listing counts (CRL-010).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 5: "A full and complete CRL lists all unexpired certificates issued by a CA that have been revoked for any reason."
  - RFC 5280 section 6.3.3 (d)(3) gives a CRL without onlySomeReasons, read for a point with reasons, only the point's reasons; the section's last paragraph (quoted in CRL-009) then reads the issuer's CRLs "not specified in a distribution point" under an assumed point without reasons. rssig counts a full CRL among them wherever it was published, since it names no point itself.
  - Bouncy Castle e03fee0b prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java: `checkCRLs` reads each point (:1815), where `processCRLD` (:243-256, core PKIXCRLValidator.java:361-376 `intersectReasons`) takes the point's reasons for a full CRL; while some are left out it reads the CRLs again with an assumed point named after the issuer and without reasons (:1837-1860), which covers all; only reasons still left out are "Certificate status could not be determined" (:1892). pkix/src/main/java/org/bouncycastle/pkix/jcajce/X509RevocationChecker.java does the same (:798-868). Measured with the released 1.87, not the pinned commit, on generated certificates shaped as this entry's case and the Note's: both accept each unlisted one and revoke the listed one.
  - OpenSSL 3a3f1356 crypto/x509: a CRL without an issuingDistributionPoint starts with every reason (x_crl.c:240), but `crl_crldp_check` keeps only those of the first point it takes (x509_vfy.c:2186); `check_cert_crl` asks for CRLs until every reason is covered (:1464), the same CRL adds none (`get_crl_score` :1853), so the next request finds no CRL and the result is X509_V_ERR_UNABLE_TO_GET_CRL (:1489). Measured with this commit and with 3.0.13 (`openssl verify -crl_check_all`, with and without `-extended_crl`): this entry's signer is "unable to get certificate CRL".
- **Note:** a departure from OpenSSL, accepting more: with the full CRL alone, OpenSSL leaves the status open whenever the first point it takes carries some reasons only, even when a later point adds the rest or carries none, and accepts when that point carries no reasons or all of them (measured on generated certificates of each shape). rssig follows Bouncy Castle: the full CRL lists revocations for every reason, so what the point leaves out is not missing from the evidence. A certificate the full CRL lists is revoked by all three.
- **Unit tests:** `crl_full_crl_covers_every_distribution_point_form` in `tests/cli/crl_applicability.rs`.

### CRL-067: A partition whose fields are out of order or repeated is unusable

A CRL whose issuingDistributionPoint holds a field twice, or a field after one of a higher tag number, is unusable: rssig's CRL reader (CRL-056) rejects it as `invalid_crl` at `revocation` with `details.reason` `malformed_extensions`, after the reader's other rules for the extension, so a CRL another of them rejects keeps that reason (a repeated distributionPoint or onlySomeReasons is one). Such a CRL is judged as any CRL the reader rejects (CRL-057): alone it is `invalid_crl`, which a source's CRL can replace (CRL-020), and a listing in it still counts, beside a usable CRL at least as old, where its scope as x509-cert reads it covers the certificate (where x509-cert does not decode it, or a name in it, in a repeated field too, is no Unicode text, the point is malformed and no listing counts, CRL-013). The scope check of CRL-009 comes before the reader's rejection is reported, so a certificate that lists no point may be refused as `distribution_point_scope` instead. Where its point could not be read for a certificate that lists points, the report names `malformed_extensions` rather than `issuing_distribution_point`; and a partition set aside until now as one for another point or role is no longer set aside. What rested on such a CRL deciding goes with it, so some inputs a usable CRL rejected verify: with `--fetch-crls`, a source's newer usable CRL decides where such a CRL alone listed the signer; a removeFromCRL listing releases (CRL-016) where such a CRL, no newer, was the other usable one; and `ambiguous_issuer_keys` (CRL-008), judged on the CRLs that decide a found path, no longer arises from one. Only the extension's own fields are meant, not those inside a GeneralName.

- **Status:** Decided
- **Decided by:** owner, PR #365 (2026-12-23, in the Claude conversation, "why? if not authenticode need it, follow openssl and bc"); references agree
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 5.2.5 gives IssuingDistributionPoint as a SEQUENCE of fields [0] to [5]; a CRL is DER (section 5.1), where each field of a SEQUENCE stands once, in the order of its definition (X.690).
  - OpenSSL 3a3f1356 crypto/x509/v3_crld.c:349-356 (the template) with crypto/asn1/tasn_dec.c:440-453 and :469-471: the template's last field is not optional while octets remain, so a field out of order or repeated fails there, or is left after it as data the template does not read, so the extension does not decode, and crypto/x509/x_crl.c:252-257 (`crl_cb`) then fails the CRL's decoding. OpenSSL 3.0.13 marks such a CRL invalid, which its path check does not read, and accepts (measured with `openssl verify -crl_check`).
  - Bouncy Castle e03fee0b core/src/main/java/org/bouncycastle/asn1/x509/IssuingDistributionPoint.java:156-163: "tag [n] repeated or out of order".
  - Nothing in Authenticode asks for such a CRL: how a CRL is read is never decided by Microsoft's documentation (docs/decisions.md, "Sources").
- **Note:** `der`, which reads the fields a certificate is matched with (CRL-010), discards a field that stands after a higher numbered one, so before this rule a partition with onlyContainsUserCerts before its distributionPoint was read as naming no point and decided a certificate that lists none, whatever its point named (CRL-009; found by the cross-check's proof, CRL-T136). The reader admits no such CRL now, so no usable CRL is read short. The CRL differential (CRL-056) sees the rejection as a predicted difference (`crl_differential::PredictedDifference::MisorderedPointField`).
- **Unit tests:** `each_rule_reads_as_webpki_reads_it` in `engine/src/trust/rssig_crl/tests.rs`; `a_misordered_point_field_is_a_predicted_difference` in `engine/src/trust/crl_differential/tests.rs`; `crl_067_a_partition_whose_fields_are_out_of_order_or_repeated_is_unusable` in `tests/cli/crl_applicability.rs`.

### CRL-068: A CRL whose signer is revoked is reported as such

A CRL that another key of the certificate's issuer signed, whose certificate does not stand above the issuer on the path, is not used when that certificate, or one above it, is revoked and no path of its own that counts is good (CRL-007). Where nothing ranked above it decides, the certificate's failure is then `invalid_crl` at `revocation` with `details.reason` `crl_signer_revoked`, and not `revocation_unknown`, which would read as if no CRL had been supplied. It ranks with the failures a source's CRL can replace, so with `--fetch-crls` a source is asked as before (CRL-020). It never stands in for what the CRL gets without a signer: one that is forged (CRL-042) stays `invalid_crl_signature`, and one for other certificates stays set aside (CRL-013). A signer refused for any other reason (no path to the same root, expired, no status) leaves the CRL set aside and the status unknown: nothing shows that it was ever the issuer's. A signer whose search reached a limit, or that has no good path and one rejected for its policy tree (PATH-029), is LIMIT-011's.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - NIST PKITS 4.4.21: the end entity's path fails because the certificate of the CRL-signing key is revoked.
  - OpenSSL 3a3f1356 crypto/x509/x509_vfy.c:1927-1956 (`check_crl_path`) and :2298-2299 (`check_crl`): with extended CRL support the signer's own failure, `X509_V_ERR_CERT_REVOKED`, reaches the callback, and the CRL's is `X509_V_ERR_CRL_PATH_VALIDATION_ERROR`.
  - Written argument: a revoked signer is a definite finding of the CRLs supplied, and telling the user that a status is unknown sends them looking for a CRL they gave.
- **Unit tests:** `a_revoked_signer_is_reported_beside_what_the_crl_gets_without_one` in `engine/src/trust/revocation/tests.rs`; `a_crl_signer_revoked_on_one_path_and_unknown_on_another_is_reported_revoked` and `a_revoked_signers_crl_for_other_certificates_is_not_reported` in `engine/src/trust/crl_signer/tests.rs`.

### CRL-069: A CRL without nextUpdate that decides a status is named in a warning

When a CRL without nextUpdate decides a certificate's status on the selected chain, a warning of the signature, `decided_without_next_update`, names the certificate and the CRL by SHA-256 (`certificate_sha256`, `crl_sha256`) and the path they are on (`path`: `signer` or `timestamp`), in chain order. There is no such warning when no such CRL decided. After them come those of the own path of each CRL signer that decided a status (CRL-007), with the signer (`crl_signer_sha256`). Among usable CRLs as new as each other CRL-058 and CRL-059 pick the one named, whatever the order of the `--crl` arguments.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: such a CRL is current however old it is (CRL-002), so a consumer must be able to see where a result relied on a CRL that never expires.
- **Unit tests:** `the_report_names_each_certificate_a_crl_without_next_update_decided` in `engine/src/trust/revocation/tests.rs`.

### CRL-070: Points left once a request's byte allowance is spent are recorded as not tried

When the bodies a response had accepted, whether or not they load as CRLs, spent the request's whole byte allowance, each listed point it left unanswered is recorded in `crl_retrieval.failures` as `resource_limit_exceeded`, with `resource` `crl_response_bytes` and `limit` and `used` both the allowance. It has no `requested`, which only a refused body's entry has (CRL-046). A refused body naming no URL is then recorded as it is, without a point's URL.

A response a byte short of the allowance has not spent it: the point carries the last refused body that names no URL (CRL-049), or CRL-026's `crl_fetch_failed` where there is none. A failure naming no URL (CRL-026), an abort (CRL-047) or an answer by certificate (CRL-034) accounts for the points before a spent allowance does.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: a source that works URL by URL has no room left to ask for the next point (`fetch_each` stops there), so "returned nothing" would blame the source for a limit of rssig's. No listed point disappears from the report (CRL-034's written argument). The references keep no list of failed points.
- **Unit tests:** `points_left_when_the_byte_allowance_is_spent_are_not_tried` in `engine/src/retrieval.rs` (several points left).

### CRL-071: A CRL's dates are read in any year

A CRL's thisUpdate, nextUpdate, revocationDate and invalidityDate are read in the
forms and years of [PATH-020](path.md#path-020-validity-times-are-read-in-whole-seconds-in-any-year),
before 1970 too, but for an invalidityDate that is a UTCTime: in any entry it makes
the CRL unusable, and without a usable CRL a listing in it is no definite
revocation (CRL-016). Else the CRL is judged by the date it has: one issued before 1970
is current until its nextUpdate, and one whose nextUpdate is before 1970 has
expired. A result gives such a date as a negative number. A listing with a date
before 1970 revokes as any other, and TIME-015 and TIME-017 never discount it:
no signature is that old. The times of a body that does not load (CRL-061) are
still not read before 1970, so it counts as newest and can only withhold a status.

- **Status:** Decided
- **Decided by:** owner, PR #375 (2026-12-23, Claude conversation, "Read the
  date": "Revocation-list dates use the same reader."); the UTCTime
  invalidityDate, owner, PR #589 (2027-01-01, Claude conversation, CRL-T167,
  "Refuse the CRL", told that with `--fetch-crls`, or beside a removeFromCRL
  listing, it accepts more)
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 sections 5.1.2.4 to 5.1.2.6: UTCTime through 2049, and
    GeneralizedTime, with no earliest year.
  - OpenSSL 3a3f1356 `crypto/x509/x509_vfy.c:1555-1589`
    (`ossl_x509_check_crl_time`) compares both dates whatever their year.
  - Bouncy Castle e03fee0b
    `prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:42-47`
    compares them as `Date`, which holds earlier years.
  - webpki 0.103.16 `src/time.rs` (`UnixTime::from_der`) refuses them: a
    [predicted difference](testing.md#crl-differential).
  - RFC 5280 section 5.3.2: "InvalidityDate ::=  GeneralizedTime". OpenSSL
    `crypto/x509/x_crl.c:189-195` refuses a CRL with any other; Bouncy Castle
    and webpki use it, the second a predicted difference too.
- **Unit tests:** `a_crls_date_before_1970_is_read_to_its_second`,
  `a_crl_is_current_between_its_dates` (`engine/src/early_time/tests.rs`),
  `a_crls_dates_are_read_only_here` (`engine/src/tests/certificate_oids.rs`),
  `a_utctime_invalidity_date_is_a_predicted_difference`
  (`engine/src/trust/crl_differential/tests.rs`),
  `listed_after_signing_reads_every_reason_and_both_dates`
  (`engine/src/trust/revocation/tests.rs`),
  `refused_crls_read_the_envelope_of_a_body_that_does_not_load`
  (`engine/src/trust/loading.rs`).

### CRL-072: A CRL whose entry marks a reasonCode or invalidityDate critical is usable

A CRL is usable though a reasonCode or an invalidityDate of any of its entries is
marked critical. It clears a certificate it does not list, and its listing revokes
as any usable CRL's does, so no source is asked for a newer one. The mark never
helps the certificate: nothing in such a CRL is released (CRL-016) or discounted
(TIME-015, TIME-017). Any other critical entry extension makes the CRL unusable
(CRL-056).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 5.3: "If a CRL contains a critical CRL entry extension that
    the application cannot process, then the application MUST NOT use that CRL".
    rssig processes both. Sections 5.3.1 and 5.3.2 call them non-critical, and
    say nothing of a CRL that marks them otherwise.
  - webpki 0.103.16 `src/crl/types.rs:730-829` reads both, critical or not.
  - OpenSSL 3a3f1356 `crypto/x509/x_crl.c:198-201` refuses the CRL for every
    certificate; Bouncy Castle e03fee0b
    `pkix/src/main/java/org/bouncycastle/pkix/jcajce/CertPathValidatorUtilities.java:416`
    only for the one whose entry has the mark.
  - On the certificate's own entry both thus refuse the CRL, and a newer one from a
    source could clear the certificate. rssig departs and rejects more: the mark
    takes nothing from the CA's statement that the certificate is revoked.

### CRL-073: A CRL with a nextUpdate is current from its thisUpdate until its nextUpdate

At the second of its thisUpdate a CRL is current; at the second of its nextUpdate
it no longer is. Before the first it is `crl_not_yet_valid`, from the second on
`crl_expired`, and unusable either way (CRL-012). One without nextUpdate is
CRL-002's.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - The references disagree at each end, and rssig takes the stricter:

    | Validation time | OpenSSL | Bouncy Castle | rssig |
    |---|---|---|---|
    | before thisUpdate | refuses | uses | refuses |
    | at nextUpdate | uses | refuses | refuses |

  - OpenSSL 3a3f1356 `crypto/x509/x509_vfy.c:1555-1587`
    (`ossl_x509_check_crl_time`) refuses a time below lastUpdate or above
    nextUpdate.
  - Bouncy Castle e03fee0b
    `prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:42-47`
    keeps a CRL whose nextUpdate is after the validation time, and compares
    thisUpdate with the certificate's notAfter alone.
  - webpki 0.103.16 `src/crl/types.rs:155` has a CRL expired at its nextUpdate.
  - RFC 5280 section 5.1.2.4: thisUpdate "indicates the issue date of this CRL",
    so before it there is no such CRL. Section 5.1.2.5: the next CRL "will not be
    issued any later than the indicated date", so at nextUpdate a newer one is
    out. Section 6.3.3 (a)(1) replaces a cached CRL only after its
    nextUpdate, where rssig rejects one second more, but takes a new CRL only
    when "the current time is before the next update value", as rssig does.

### CRL-074: A partition that excludes a certificate's role never clears it

A partition that names a point and has onlyContainsCACerts does not cover an end
entity, nor one with onlyContainsUserCerts a CA certificate, though it names the
certificate's own point. A certificate that lists points and has no other CRL is
then without one, as with a partition for another point (CRL-030):
`revocation_unknown`. One that lists no points is CRL-009's, and a partition that
names no point CRL-006's.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle)
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 6.3.3 (b)(2)(ii) and (iii): the two flags are checked against
    the certificate's basic constraints.
  - OpenSSL 3a3f1356 `crypto/x509/x509_vfy.c:2152-2161` (`crl_crldp_check`) gives
    such a CRL no scope before it looks at a point, and `:2295` (`check_crl`) fails
    it alone with X509_V_ERR_DIFFERENT_CRL_SCOPE.
  - Bouncy Castle e03fee0b
    `core/src/main/java/org/bouncycastle/asn1/x509/PKIXCRLValidator.java:209-222`
    (`checkOnlyContains`) refuses it after the name matched.

### CRL-075: A `critical FALSE` written out on a CRL extension is read

A CRL stays usable when one of its extensions has `critical FALSE` written out,
which DER leaves out as the default: it means what an absent flag does. It clears a
certificate it does not list, and its listing revokes with no source asked. A CRL
without nextUpdate is still not judged with one, as it does not re-encode to its own
bytes (CRL-056). A certificate's extension is read alike (PATH-018).

- **Status:** Decided
- **Decided by:** owner, PR #589 (2027-01-01, Claude conversation, CRL-T167, "Keep
  using it (Recommended)")
- **Pins:** acceptance
- **Sources:**
  - ITU-T X.690 section 11.5: a DER encoding omits a component equal to its default.
  - OpenSSL 3a3f1356 uses the CRL. Bouncy Castle e03fee0b refuses it, as it checks
    the signature over its own encoding of the tbsCertList
    (`prov/src/main/java/org/bouncycastle/jcajce/provider/asymmetric/x509/X509CRLImpl.java:277`);
    it reads one on an entry's extension. rssig checks the octets that were signed.
- **Unit tests:** `each_rule_reads_as_webpki_reads_it`
  (`engine/src/trust/rssig_crl/tests.rs`),
  `a_crl_that_does_not_reencode_to_its_bytes_is_not_judged`
  (`engine/src/trust/revocation/tests.rs`).

### CRL-076: A CRL is usable however long a value in it is

rssig's CRL reader has no bound of its own on a value in a CRL (its issuer, an
extension, a listed serial number, a name of its issuingDistributionPoint) but the
2^32 - 2 octets a CRL itself may have. The decoding before it refuses a value
of 2^28 octets; what bounds the whole CRL holds
([LIMIT-006](limit.md#limit-006-a-command-names-at-most-128-files-and-loads-a-bounded-store),
[CRL-045](#crl-045-a-retrieved-crl-over-the-size-cap-is-never-evidence)). Such a CRL
clears, revokes and supersedes as any other, and every other rule of CRL-056
holds, the 20 octets of a cRLNumber among them. A delta or an indirect CRL,
unusable anyway, with a value of 65,535 octets or more beside its tbsCertList and
list of entries keeps what it lists counting where CRL-016 would discount it
(CRL-T171). A certificate keeps its own bound
([PATH-016](path.md#path-016-a-path-certificate-must-be-der-as-the-path-builder-reads-it)),
and a serial number of at most 21 octets.

- **Status:** Decided
- **Decided by:** owner, PR #590 (2027-01-01, Claude conversation, "Use the CRL
  (Recommended)"); for a listed serial number, PR #607 (2027-01-02, CRL-T172,
  "Use the CRL (Recommended)")
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 bounds only a cRLNumber (section 5.2.3) and, for a CA, a serial
    number (4.1.2.2: 20 octets).
  - OpenSSL 3a3f1356 `crypto/asn1/tasn_dec.c` bounds a value by what holds it,
    but for a name, of at most 1 MiB (`crypto/x509/x_name.c:24`, `:163`): rssig
    departs, by the argument below, but for a directoryName it reads itself (CRL-013).
  - Bouncy Castle e03fee0b
    `core/src/main/java/org/bouncycastle/asn1/StreamUtil.java:47-96`
    (`findLimit`) bounds it by the input's length.
  - webpki 0.103.16 `src/der.rs` (`TWO_BYTE_DER_SIZE`) refuses 65,535 octets in
    any value but the CRL, its tbsCertList and its list of entries: a
    [predicted difference](testing.md#crl-differential).
  - Written argument: a CRL is decoded before it is read; the bound saved nothing.
- **Unit tests:** `a_crl_may_list_a_serial_number_of_any_length`
  (`engine/src/x509_model/tests.rs`), `a_value_of_a_crl_may_be_of_any_length`
  and `the_entries_of_a_delta_or_indirect_crl_are_read_if_nothing_else_is_wrong`
  (`engine/src/trust/rssig_crl/tests.rs`),
  `a_listing_that_revokes_nothing_of_the_issuer_does_not_count_beside_a_full_crl`
  (`engine/src/trust/revocation/tests.rs`).

### CRL-077: A v1 CRL and one without extensions are usable

A v2 CRL may leave crlExtensions out or list none in them, and a v1 CRL may leave
its version out or write 0. Such a CRL clears, revokes and supersedes as any other,
and every other rule of CRL-056 holds. A v1 CRL with crlExtensions, or with an entry
that has crlEntryExtensions, even ones that list nothing, stays refused: without its
version it does not load; with 0 it is `invalid_crl`, `crl_version`.

- **Status:** Decided
- **Decided by:** owner, PR #598 (2027-01-01, Claude conversation, "Use them all
  (Recommended)")
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 5: applications "are REQUIRED to process both version 1 and
    version 2 complete CRLs". Section 5.1 says of both extension fields "if
    present, version MUST be v2", which the refusal follows. Its syntax has neither
    the empty list nor the written 0: the owner chose to read both, as the
    references do.
  - OpenSSL 3a3f1356 `crypto/x509/x_crl.c:66`, `:72` decodes both fields as
    optional, whatever the version; 3.0.13, run on each form, uses it. rssig
    departs for a v1 CRL with extensions.
  - Bouncy Castle e03fee0b
    `core/src/main/java/org/bouncycastle/asn1/x509/TBSCertList.java:181-219` and
    `Extensions.java:121-145` read each form, and a v1 CRL's extensions without
    refusing a critical one (`X509CRLImpl.java:82-110`), where rssig departs.
  - webpki 0.103.16 `src/crl/types.rs:327-453` refuses each: a
    [predicted difference](testing.md#crl-differential).
- **Unit tests:** `each_rule_reads_as_webpki_reads_it` and
  `a_v1_crl_without_next_update_is_judged`
  (`engine/src/trust/rssig_crl/tests.rs`),
  `a_crl_without_next_update_revokes_only_when_usable`
  (`engine/src/trust/revocation/tests.rs`),
  `a_v1_crl_decodes_without_its_version` (`engine/src/universal_string.rs`).

### CRL-078: A CRL signer off the path is certified by CRLs the keys of its own path signed

An embedded certificate signs CRLs for the issuer (CRL-007) when a path of its
own, to the configured root the certificate's path ends at, passes every check
of a signer's path but extKeyUsage and a CA signer's subjectKeyIdentifier
(PATH-039). It is judged at the validation time, as the CRL is.

Every certificate on that path is good by CRLs that the path's keys signed. No
signer is searched for within the search, so one whose status needs another
signer signs nothing. A signer's own CRL says nothing of the signer, unless the
signer's issuer on that path has the same key.

Nor is a certificate of that path good beside a current CRL of a supported
signature algorithm that:

- is used under no key of the path;
- names an embedded certificate that has the issuer's name, may sign CRLs, is
  not the issuer and has another key than the certificate the CRL is read for,
  whose key is not the configured root's;
- lists it and is at least as new as the CRL that decides, or, listing it or
  not, stands beside one that only releases it (CRL-016).

Whether the named certificate signed that CRL does not matter.

- **Status:** Decided
- **Decided by:** owner, PR #375 (2026-12-23, CRL-T092, "Any certified signer",
  quoted in CRL-007); the validation time and rssig's fixed policy inputs
  decided under that answer
- **Pins:** acceptance
- **Sources:**
  - OpenSSL `crypto/x509/x509_vfy.c:1927-1973` (`check_crl_path`,
    `check_crl_chain`): a path of its own, "Don't allow recursive CRL path
    validation", the same anchor. It checks no policy there; rssig does, as
    Bouncy Castle, and rejects more.
  - Bouncy Castle `RFC3280CertPathUtilities.java:354-520`: its own path, with
    revocation.
- **Unit tests:** `a_crl_signer_is_judged_at_the_validation_time`,
  `a_crl_signer_is_judged_by_its_own_paths_policies`,
  `a_crl_signers_own_extensions_are_judged`,
  `a_crl_signer_need_not_be_what_a_files_signer_is`,
  `a_crl_signer_whose_path_has_ambiguous_issuer_keys_signs_nothing`,
  `a_crl_signer_that_another_signers_crl_lists_signs_nothing`,
  `a_crl_signers_own_crl_says_nothing_of_the_signer`,
  `another_signers_listing_counts_beside_the_crl_that_clears_the_signer`, and
  `a_crl_signer_is_certified_beside_a_revoked_certificate_of_its_key` in
  `engine/src/trust/crl_signer/tests.rs`;
  `a_crl_signers_search_makes_every_check_but_those_of_a_files_signer` in
  `engine/src/trust/rssig_path/tests.rs`.

### CRL-079: A CRL of another key clears nothing that a CRL of the issuer's own key may revoke

Another certified key's CRL (CRL-007) is read as the issuer's own, but:

- A usable CRL of the issuer's own key decides over it, whatever their dates.
  Beside one it can only keep the certificate from clearing: by a current
  listing at least as new; by an older one, or one not current, where TIME-015
  says it stops a discount; and, listing it or not, by being current where the
  deciding CRL only releases (CRL-016).
- Where it decides, a current, covering listing under the issuer's own key
  revokes however old. The certificate does not clear beside any other listing
  of that key, either, except in a CRL the reader admits that names a point,
  where the certificate lists points and is of another role, or of another
  point, where each name of the CRL's point and of the certificate's issuer,
  issuerAltName and points is one OpenSSL compares alike (CRL-082). Nor does it
  beside a listing in a CRL of an unsupported algorithm, or beside an unloaded
  body of the issuer's name, current or not (CRL-061).
- Nor, there, does it beside a current CRL whose signer's path, one through the
  certificate's own key included, only lacks a status, where that CRL lists it
  and is at least as new as the deciding one, or where that one only releases.

- **Status:** Decided
- **Decided by:** owner, PR #375 (2026-12-23, CRL-T092, "Any certified signer",
  quoted in CRL-007); the order of the CRLs decided under that answer
- **Pins:** acceptance
- **Sources:**
  - Written argument: no signer may hide a revocation.
  - OpenSSL `crypto/x509/x509_vfy.c:1863-1909` scores the issuer's own highest.
- **Unit tests:**
  `a_listing_of_the_issuers_own_that_does_not_count_is_not_cleared_by_another_key`,
  `the_newest_crl_of_two_other_keys_decides`,
  `a_listing_by_a_signer_without_a_status_is_not_cleared_by_another_key`,
  `an_older_listings_signer_is_looked_for_only_beside_one_that_counts`,
  `a_signer_without_a_status_is_in_doubt_beside_an_expired_certificate_of_its_key`
  and `a_listing_by_a_signer_under_the_certificates_own_key_is_no_doubt` in
  `engine/src/trust/crl_signer/tests.rs`;
  `another_keys_crl_never_outranks_the_issuers_own`,
  `a_discounted_listing_of_another_key_leaves_the_issuers_own_crl_deciding`,
  `a_listing_under_the_issuers_own_key_counts_whatever_its_age`,
  `an_older_listing_of_another_key_counts_for_a_timestamped_signer`,
  `a_crl_of_another_key_keeps_the_issuers_own_from_releasing`,
  `a_crl_of_another_key_supersedes_no_refused_body` and
  `of_another_keys_equally_new_crls_one_without_a_key_identifier_decides` in
  `engine/src/trust/revocation/tests.rs`;
  `a_body_of_the_issuers_own_that_does_not_load_keeps_another_key_from_clearing`
  in `engine/src/tests/crl_signer_retrieval.rs`.

### CRL-080: A source is asked for the issuer's own CRL before another key's clears

With `--fetch-crls`, the input is verified first with no other key's CRL
(CRL-007) read for a certificate of the file's own paths that has no usable CRL
of its issuer's own: the source may hold one that lists it. Those CRLs are read,
for every certificate, once a failure names none left to ask about or the source
stopped (CRL-047). Unless it stopped, such a CRL still clears no certificate
before the source was asked about it (CRL-033).

What else such a CRL says counts at once: a listing, a name it asks for
(CRL-081) or a limit its signers reach (LIMIT-011) can refuse the file before
the source is asked about a later signature.

Nothing is asked about:

- a file that verifies without it, by another path or, under `--signatures any`,
  another signature;
- a file with a signature that fails without revocation, whose failure is the
  result (CRL-011), under `any` too, though the CRL would verify another one;
- a certificate that waits when a limit ends the run (LIMIT-011);
- a certificate on a CRL signer's own path, which does not wait (CRL-T150).

- **Status:** Decided
- **Decided by:** written argument, PR #375 (CRL-T092), under the owner's answer
  quoted in CRL-007
- **Pins:** acceptance
- **Sources:**
  - Written argument: a CRL of the issuer's own outranks another key's
    (CRL-079), so clearing before it was asked for could accept a revoked
    certificate.
- **Unit tests:** `a_crl_signers_own_path_waits_for_no_source` in
  `engine/src/trust/crl_signer/tests.rs`;
  `a_source_is_asked_for_the_issuers_own_crl_before_another_keys_clears` in
  `engine/src/tests/certificate_paths.rs`;
  `every_signer_another_keys_crl_clears_is_asked_about`,
  `under_any_a_signer_another_keys_crl_clears_is_asked_about_when_none_verifies`,
  `under_any_a_waiting_signature_is_reported_without_a_status_beside_one_that_verifies`,
  `a_signer_below_a_revoked_issuer_is_not_asked_about`,
  `a_signature_that_fails_without_revocation_leaves_nothing_to_ask`,
  `a_body_that_does_not_load_keeps_no_other_signer_from_being_asked_about`,
  `a_signer_of_too_many_relative_points_waits_for_no_source`,
  `another_keys_partition_keeps_no_source_from_being_asked`,
  `a_limit_leaves_nothing_to_ask` and
  `a_crl_of_the_roots_key_counts_after_the_source` in
  `engine/src/tests/crl_signer_retrieval.rs`.

### CRL-081: More than 16 issuer-relative points fail a certificate's revocation check

Of a certificate that lists more than 16 points with a nameRelativeToCRLIssuer,
none is expanded. Its revocation check fails when matching (CRL-010) asks for
the name of one: for a CRL of its issuer that has an issuingDistributionPoint
whose role flags admit the certificate, when, of the points in order that are
for the CRL, a relative one comes before any that matches. It is `invalid_crl`
with `details.reason` `certificate_distribution_points`,
`details.relative_points` and `details.limit` 16.

The CRL may be expired or not yet valid, and a usable full CRL beside it does
not help. No source is asked, but as CRL-080 says for another key's CRL.
Reported instead are only a revocation another CRL gives and, where no usable
CRL cleared the certificate, a failure ranked higher (an issuer without cRLSign,
a forged CRL).

After a match with a point that does not decide, a relative one of such a
certificate does not either. A full CRL alone asks for no name.

- **Status:** Decided
- **Decided by:** owner, PR #345 (2026-12-22, LIMIT-T018, in the Claude
  conversation's question dialog, "OpenSSL's cap of 16 (Recommended)"): more
  than 16 issuer-relative points fail the certificate's revocation check, as in
  OpenSSL
- **Pins:** acceptance
- **Sources:**
  - OpenSSL `crypto/x509/x509_vfy.c:34-38` (`MAX_DP_NAMES`), `:1407-1441`,
    `:2146-2200`. It asks before it checks a signature, so a forged partition
    fails there and not here. rssig also asks for CRLs OpenSSL drops earlier,
    such as a delta CRL, and rejects more; not for one whose point CRL-013 calls
    malformed and OpenSSL reads, and accepts more.
  - Bouncy Castle `PKIXCRLValidator.java:118-137`: no cap.
- **Unit tests:**
  `a_name_of_too_many_relative_points_is_asked_for_as_openssl_asks`,
  `one_of_too_many_relative_points_never_decides`,
  `too_many_relative_points_fail_a_certificate_beside_other_crls`,
  `a_partition_openssl_does_not_match_still_asks_for_a_name` and
  `a_partition_whose_point_is_malformed_asks_for_no_name` in
  `engine/src/trust/listed_points/tests.rs`;
  `crl_a_partition_is_not_matched_with_more_than_sixteen_relative_points` in
  `tests/cli/crl_applicability.rs`.

### CRL-082: A CRL that names the issuer or point only as OpenSSL compares names can revoke and never clears

OpenSSL finds names equal that rssig does not: a PrintableString `Acme_CA` and a
UTF8String of that text, an RDN without attributes more, other unused bits in a
BIT STRING, a relative name of several attributes. A CRL decides only where both
comparisons agree. By OpenSSL's alone, its current, covering, verified listing
revokes when at least as new as the deciding CRL, and is not discounted
(TIME-015). Its own defects fail nothing, but it may ask for too many points
(CRL-081). Where another key's decides, CRL-079 counts the issuer's own.

A signer (CRL-007) named only so adds its listings alone; any embedded signer's
path must hold by both comparisons. An issuerAltName x509-cert does not decode
lets a partition's listing count where any name compared is one OpenSSL may
match and rssig not. Where one of the scope, the issuer or the points is, no
entry of it decides, nor an undecoded scope.

A file accepted where such a name, a joined claim (CRL-084) or LIMIT-011's depth
limit was met is verified once more, with the same CRLs and no source, and both
must accept: each accepted path is judged again with those names equal too, and
its failure ends that search. Within the first verification it could end a
signature early and let another clear the file.

- **Status:** Decided
- **Decided by:** owner, 2026-12-24 (CRL-T147, in the Claude conversation,
  recorded in PR #429, "Fail closed, all four (Recommended)": "Where only
  OpenSSL's reading makes the names equal, a revocation counts, and where rssig
  cannot decide it says "revocation unknown". Accepts nothing new. Rejects more,
  only for such broken names."): the names only OpenSSL finds equal, of a scope
  and of a CRL's issuer
- **Pins:** acceptance
- **Sources:**
  - OpenSSL `crypto/asn1/a_strex.c:311-331`, `crypto/x509/x_name.c:184-194`,
    `v3_crld.c:535-558`. It reads the first loaded of two: rssig rejects more.
  - Bouncy Castle `PKIXCRLValidator.java:144`, `:173` compares scopes by
    encoding.
- **Unit tests:** `names_are_equal_where_openssl_finds_them_equal`,
  `a_partition_named_as_openssl_alone_compares_counts_and_does_not_decide`,
  `a_point_is_named_alike_however_either_side_writes_it`,
  `a_path_only_openssls_reading_fails_does_not_let_another_verify`,
  `issuers_of_one_name_are_told_apart_by_the_crls_each_reading_chooses`,
  `the_last_verification_waits_for_what_the_first_did`,
  `a_listing_released_is_warned_of_once_by_each_verification`,
  `a_crl_whose_issuer_openssl_alone_finds_equal_only_counts_its_listing`,
  `another_key_of_an_issuer_openssl_alone_finds_equal_signs_as_the_issuer`,
  `a_key_above_an_issuer_openssl_alone_finds_equal_signs_as_the_issuer`,
  `a_signer_openssls_reading_alone_rejects_fails_the_file`,
  `a_certificate_named_by_an_issuer_openssl_alone_finds_equal_is_the_one` and
  `a_limit_met_in_the_last_judgement_ends_the_verification` in
  `engine/src/trust/loaded_crl/tests/names_openssl_alone_finds_equal.rs`;
  `what_openssls_reading_alone_leaves_unknown_asks_no_source`,
  `an_rdp_usage_after_openssls_reading_failed_one_asks_no_source`,
  `a_signature_after_openssls_reading_failed_one_asks_no_source`,
  `a_crl_of_another_key_that_openssls_reading_needs_waits_for_no_source`,
  `a_tsa_openssls_reading_alone_rejects_hides_no_limit`,
  `a_limit_after_the_source_gave_up_is_the_result`,
  `a_signature_left_waiting_does_not_verify_in_the_last_verification`,
  `an_abort_is_told_of_what_the_last_verification_finds_missing`,
  `the_last_verification_has_the_crls_the_source_gave` and
  `every_entry_point_judges_an_accepted_file_last` in
  `engine/src/tests/crl_signer_retrieval.rs`;
  `a_name_openssl_compares_more_loosely_does_not_set_a_partition_aside` in
  `engine/src/trust/revocation/tests.rs`;
  `crl_that_only_openssl_matches_by_name_revokes_and_never_decides` in
  `tests/cli/crl_applicability.rs`.

### CRL-083: What a body claims is read through encodings the loader refuses

A body that does not load (CRL-061) is read for its envelope: a SEQUENCE of
tbsCertList, signatureAlgorithm and signature, whose tbsCertList has an issuer
Name and then a time. Nothing is loaded, verified or accepted through this
reader.

- Every `X509 CRL` PEM block is read, whatever its line widths, blank lines,
  headers or unused base64 bits; a body without one, or that starts with a
  SEQUENCE tag, is read as DER.
- Lengths may be indefinite or not minimal. The issuer is claimed as written and
  with minimal lengths.
- A constructed string in the issuer is claimed joined too, but judged only as
  CRL-084 says.

A block whose CRL is held claims nothing. An issuer Name over 8 KiB, of more
than 256 elements or nested past 16 levels is claimed only as written, and a
string segment of tag 0 or a high tag number is not joined; an envelope nested
past 16 indefinite levels, or with over 16,384 elements directly in it or its
tbsCertList, is not read. Such a body can still leave a revoked certificate
good.

- **Status:** Decided
- **Decided by:** written choice, PR #568 and before (CRL-T113, CRL-T114,
  CRL-T122): reading more bodies as the issuer's only rejects more; owner, PR
  #568 (2027-01-01, CRL-T122, quoted in CRL-084): a constructed string in the
  issuer
- **Pins:** acceptance
- **Sources:**
  - Lengths: OpenSSL `crypto/asn1/asn1_lib.c:72-181`, Bouncy Castle
    `ASN1InputStream.java:224-294`, `:484-528` read them.
  - Base64: OpenSSL `crypto/evp/encode.c:416-483`, Bouncy Castle
    `Base64Encoder.java:361-418` ignore unused bits.
  - Strings: OpenSSL `crypto/asn1/tasn_dec.c:1083-1141` joins segments of any
    tag; Bouncy Castle (`ASN1InputStream.java:183-221`) refuses all but BIT and
    OCTET STRING. Unused bits follow X.690 section 8.6.4, as Bouncy Castle does.
- **Unit tests:** `a_crl_with_an_unused_base64_bit_set_is_read_but_not_loaded`,
  `every_setting_of_the_unused_base64_bits_reads_alike`,
  `an_unpadded_last_quantum_is_decoded_as_it_is`,
  `the_envelope_reader_stays_strict_about_the_rest_of_the_base64`,
  `refused_crls_read_the_envelope_of_a_body_that_does_not_load`,
  `a_refused_body_is_read_per_pem_block`,
  `a_der_body_is_read_through_its_framing_unless_it_is_held`,
  `lengths_that_are_not_der_are_read_wherever_the_envelope_has_one`,
  `the_envelope_reader_keeps_what_the_strict_reader_read`,
  `what_the_strict_reader_read_is_read_as_it_was`,
  `a_copy_of_a_held_crl_with_other_lengths_is_held`,
  `a_lenient_block_claims_its_issuer_as_written_too`,
  `the_fixture_crls_with_lengths_that_are_not_der_are_read` and
  `a_constructed_string_in_the_issuer_is_claimed_joined_too` in
  `engine/src/trust/loading.rs`;
  `a_der_element_is_read_as_the_strict_reader_reads_it`,
  `lengths_the_loader_refuses_are_read_as_openssl_and_bouncy_castle_read_them`,
  `what_is_no_element_is_not_read`, `minimal_lengths_are_told_from_the_rest`,
  `canonical_is_bounded_by_size_and_by_elements`,
  `a_constructed_string_is_joined_as_the_references_read_it`,
  `joining_is_bounded_as_canonical_is` and `nesting_and_children_are_bounded` in
  `engine/src/trust/loading/lenient_framing.rs`.

### CRL-084: A body that did not load lets no other path verify the file

A body that leaves a status unknown (CRL-061, CRL-062) turns a path down in the
search like any evidence. But a file accepted beside one is verified once more,
after the verification CRL-082 adds:

- Each path before the accepted one that was turned down for revocation alone is
  judged again without the bodies, as are its CRL signers' own paths (CRL-078).
  Where one then passes, the signature fails with what that path failed for.
- The accepted path is judged so too, and must pass: a body on a CRL signer's
  path must not hide that signer's listing.

It is done only there: earlier, a failure could have a source asked about the
next signature, which could then verify, or spare the file a limit. No
certificate of such a path is named under `certificates_without_crl`, and no
source is asked about it.

A body that claims the issuer only with a constructed string joined (CRL-083)
does not count in the search, only in the verification CRL-082 adds, where a
status it leaves unknown fails the file.

- **Status:** Decided
- **Decided by:** owner, 2027-01-01 (CRL-T122, in the Claude conversation, PR
  #568), "ok if crl is not der just unknown" to judging a CRL with a constructed
  string in its issuer as a final check that accepts nothing new, and "Yes, new
  task (Recommended)" to letting none of the other bodies make another path
  verify the file either (CRL-T166), which ends the accept-more consequence for
  candidate paths approved on 2026-12-10
- **Pins:** acceptance
- **Sources:**
  - Written argument: without the body the search would have ended at the
    earlier path, which CRL-008, PATH-013 or PATH-014 may reject.
  - rssig departs from CRL-017 here and ends as OpenSSL, which builds one chain
    (`crypto/x509/x509_vfy.c:266-276`). Bouncy Castle
    (`PKIXCertPathBuilderSpi.java:254-276`) tries the next path, so rssig
    rejects more.
- **Unit tests:** `a_body_that_did_not_load_does_not_let_another_path_verify`,
  `a_body_on_a_crl_signers_path_does_not_let_another_path_verify`,
  `a_body_does_not_hide_a_crl_signers_listing` and
  `a_body_does_not_let_a_crl_signers_other_path_verify` in
  `engine/src/trust/loaded_crl/tests/names_openssl_alone_finds_equal.rs`;
  `a_path_a_body_turned_down_has_no_source_asked_about_the_next_signature`,
  `a_timestamp_judged_without_a_body_spares_no_limit`,
  `a_limit_met_for_a_body_that_did_not_load_still_refuses_the_file` and
  `a_body_that_did_not_load_has_no_source_asked_about_the_next_signature` in
  `engine/src/tests/crl_signer_retrieval.rs`;
  `a_joined_claim_counts_in_the_last_verification_alone` in
  `engine/src/trust/revocation/tests.rs`.
