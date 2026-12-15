# CRL decisions

Numbered decisions behind rssig's CRL and revocation behavior. The entry
format, Status values and how cases name an entry are defined in
[Decision indexes](decisions.md). The history and review discussion is in
[CRL-T001](tasks/crl-t001.md) and
[CRL-T011](tasks/crl-t011.md).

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

A new entry takes the next free number, whatever its tier; the order above
holds for the entries numbered when it was set.

## Index

| ID | Decision | Area | Status | Pins |
|---|---|---|---|---|
| [CRL-001](#crl-001-a-crl-that-does-not-apply-is-excluded) | A CRL that does not apply is excluded | Scope | Decided | acceptance |
| [CRL-002](#crl-002-a-crl-without-nextupdate-is-current) | A CRL without nextUpdate is current | Choosing CRLs | Decided | acceptance |
| [CRL-003](#crl-003-a-listing-in-a-crl-whose-signature-cannot-be-verified-never-counts) | A listing in a CRL whose signature cannot be verified never counts | Choosing CRLs | Decided | acceptance |
| [CRL-004](#crl-004-a-crl-without-nextupdate-counts-for-a-listing-beside-an-older-crl) | A CRL without nextUpdate counts for a listing beside an older CRL | Choosing CRLs | Decided | acceptance |
| [CRL-005](#crl-005-a-listing-in-a-current-crl-with-a-malformed-aki-counts-beside-a-usable-crl) | A listing in a current CRL with a malformed AKI counts beside a usable CRL | Choosing CRLs | Decided | acceptance |
| [CRL-006](#crl-006-a-role-only-partition-counts-for-its-role) | A role-only partition counts for its role | Scope | Decided | acceptance |
| [CRL-007](#crl-007-on-a-key-rollover-path-each-certificate-uses-its-own-keys-crl) | On a key-rollover path each certificate uses its own key's CRL | Issuer keys | Decided | acceptance |
| [CRL-008](#crl-008-a-rollover-path-with-crls-that-name-no-key-is-rejected) | A rollover path with CRLs that name no key is rejected | Issuer keys | Decided | acceptance |
| [CRL-009](#crl-009-a-point-scoped-crl-for-a-certificate-that-lists-no-points-is-rejected) | A point-scoped CRL for a certificate that lists no points is rejected | Scope | Decided | acceptance |
| [CRL-010](#crl-010-a-listings-scope-needs-a-positive-match) | A listing's scope needs a positive match | Scope | Decided | acceptance |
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
| [CRL-025](#crl-025-a-role-only-partition-alone-is-unsupported) | A role-only partition alone is unsupported | Scope | Observed | acceptance |
| [CRL-026](#crl-026-missing-evidence-is-revocation_unknown-a-source-has-four-outcome-kinds) | Missing evidence is `revocation_unknown`; a source has four outcome kinds | Retrieval | Decided | diagnostics |
| [CRL-027](#crl-027-which-error-a-rejected-chain-reports) | Which error a rejected chain reports | Paths and usages | Decided | diagnostics |
| [CRL-028](#crl-028-a-crl-without-nextupdate-alone-revokes-unless-a-newer-crl-clears-it) | A CRL without nextUpdate alone revokes, unless a newer CRL clears it | Choosing CRLs | Decided | acceptance |
| [CRL-029](#crl-029-a-definite-result-keeps-its-code-with---fetch-crls) | A definite result keeps its code with `--fetch-crls` | Retrieval | Decided | diagnostics |
| [CRL-030](#crl-030-a-partition-for-another-point-is-no-evidence) | A partition for another point is no evidence | Scope | Decided | diagnostics |
| [CRL-031](#crl-031-a-revocation-names-another-paths-refreshable-certificates) | A revocation names another path's refreshable certificates | Paths and usages | Decided | diagnostics |
| [CRL-032](#crl-032-a-path-a-source-could-complete-is-reported-over-a-stuck-path) | A path a source could complete is reported over a stuck path | Paths and usages | Decided | diagnostics |
| [CRL-033](#crl-033-retrieval-asks-per-certificate-only-about-what-lacks-a-crl) | Retrieval asks per certificate, only about what lacks a CRL | Retrieval | Decided | diagnostics |
| [CRL-034](#crl-034-a-source-answering-by-certificate-leaves-no-per-point-failures) | A source answering by certificate leaves no per-point failures | Retrieval | Decided | diagnostics |
| [CRL-035](#crl-035-a-missing-nextupdate-never-makes-a-crl-replaceable) | A missing nextUpdate never makes a CRL replaceable | Retrieval | Decided | acceptance |
| [CRL-036](#crl-036-without-an-answer-an-expired-or-replaceable-crls-error-stands) | Without an answer, an expired or replaceable CRL's error stands | Retrieval | Decided | diagnostics |
| [CRL-037](#crl-037-the-built-in-source-refuses-what-it-does-not-fetch) | The built-in source refuses what it does not fetch | Retrieval | Decided | diagnostics |
| [CRL-038](#crl-038-a-uri-that-is-not-an-absolute-url-is-never-offered-to-a-source) | A URI that is not an absolute URL is never offered to a source | Retrieval | Decided | diagnostics |
| [CRL-039](#crl-039-fetch-limits-bound-one-verification) | Fetch limits bound one verification | Retrieval | Decided | diagnostics |
| [CRL-040](#crl-040-a-crl-naming-a-same-key-roots-identifier-is-forged-not-set-aside) | A CRL naming a same-key root's identifier is forged, not set aside | Issuer keys | Observed | diagnostics |
| [CRL-041](#crl-041-a-crls-issuer-name-matches-by-rfc-5280-name-comparison) | A CRL's issuer name matches by RFC 5280 name comparison | Issuer keys | Decided | acceptance |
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

## Tier 1: fail-open and privacy

Acceptance pins whose breakage could accept a revoked or unproven certificate, or send requests for an input that cannot verify.

### CRL-001: A CRL that does not apply is excluded

A CRL that does not apply to the chain is excluded whatever its fault. When no supplied CRL applies, the result is `revocation_unknown`, returned before path building; unknown status is never good. Among CRLs that do apply, CRL-012 decides which one counts.

- **Status:** Decided
- **Decided by:** written argument (fail closed), PR #44, #45, #46
- **Pins:** acceptance
- **Sources:**
  - AGENTS.md, "Fail closed".
- **Note:** no case names this entry yet.

### CRL-002: A CRL without nextUpdate is current

A chain issuer's correctly signed, in-scope CRL that lacks nextUpdate claims no expiry, so from its thisUpdate on it is current at any validation time, as OpenSSL, BoringSSL and Bouncy Castle treat it, whether it is supplied (`--crl`) or retrieved. It is judged as a CRL whose nextUpdate is still to come: it clears a certificate it covers and does not list, its listing revokes beside an older CRL (CRL-004) and alone (CRL-028), a removeFromCRL listing in it releases when it alone decides, beside it a newer CRL's removeFromCRL listing counts and revokes and an expired CRL's listing, newer or older, does not count, as beside any usable CRL (CRL-016), and as the newest usable CRL it decides over an older one, so it clears an older CRL's listing. Before its thisUpdate it is `crl_not_yet_valid`, as any CRL is. Its other defects decide exactly as they would with nextUpdate present (CRL-020), and a missing nextUpdate alone never makes it replaceable (CRL-035). When such a CRL decides a certificate's status on the selected chain, `trust.revocation.decided_without_next_update` names the certificate and the CRL by SHA-256, in chain order, so a consumer can see where the result relied on a CRL that never expires; the member is left out when no such CRL decided. A rejection names its CRL in `details.crl`, whose `next_update` is then left out.

- **Status:** Decided
- **Decided by:** owner, PR #187 (2026-12-09, in the Claude conversation): follow the references. It replaces the earlier rule, a written argument stricter than the references (without a listing such a CRL was `invalid_crl`, `missing_next_update`, since RFC 5280 section 5.1.2.5 requires nextUpdate), and what the owner had kept of it in PR #143 (2026-12-01, CRL-T021: a newer CRL without nextUpdate did not clear a listing in an older usable CRL). The `decided_without_next_update` member is the agent's (AGENTS.md "Pre-1.0 flow" item 2, CRL-T098). Among usable CRLs as new as each other CRL-058 and CRL-059 pick the one the member names, whatever the order of the `--crl` arguments (CRL-T101).
- **Pins:** acceptance
- **Sources:**
  - OpenSSL 3a3f1356 crypto/x509/x509_vfy.c:1555-1587 (ossl_x509_check_crl_time): nextUpdate is compared only when present, so a CRL without it is never expired and is used.
  - Bouncy Castle e03fee0b prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:42-45: a CRL is kept when "nextUpdate == null || nextUpdate.after(validityDate)".
  - BoringSSL crypto/x509/x509_vfy.cc:414 (check_crl_time): the nextUpdate comparison runs only if the field is present.
  - RFC 5280 section 5.1.2.5: "Conforming CRL issuers MUST include the nextUpdate field in all CRLs. ... The behavior of clients processing CRLs that omit nextUpdate is not specified by this profile." The requirement is the issuer's; using such a CRL departs from no client rule, and rssig follows the references where the profile is silent.
- **Note:** The arguments the owner weighed (CRL-T098). rssig reads no CRL embedded in a signature, only supplied and retrieved ones. Retrieval is plain HTTP, so an on-path attacker could replay an old CA-signed CRL without nextUpdate under any option: a CRL that never expires cannot be shown stale, which is the risk this rule accepts. Restricting the rule to retrieved CRLs (option A) was rejected for that reason, and because it made the same file verify online but not offline. A CA publishes CRLs of this shape: Microsoft's `MicTimStaPCA_2010-07-01.crl` (crl.microsoft.com; v2, CRL number 178, thisUpdate 2025-05-29, no nextUpdate) covers the Time-Stamp PCA 2010 timestamp certificates, and under the earlier rule it alone stopped files timestamped under them from verifying with revocation on. The reader still judges such a CRL on a stand-in copy (CRL-056); one it cannot judge stays an `invalid_crl` a source may replace (CRL-057). The fixture `crl-root-no-next-update-aki.crl` is a synthetic CRL of the same shape.

### CRL-003: A listing in a CRL whose signature cannot be verified never counts

A CRL with a bad or unsupported signature is `invalid_crl` (`unsupported_signature_algorithm`) or `invalid_crl_signature`, and its entries are never read. It is set aside beside a usable CRL (CRL-012).

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle)
- **Pins:** acceptance
- **Sources:**
  - OpenSSL `crypto/x509/x509_vfy.c` `check_crl` fails the CRL before `cert_crl` reads entries.
  - Bouncy Castle `RFC3280CertPathUtilities` processCRLG skips it before processCRLJ reads entries.

### CRL-004: A CRL without nextUpdate counts for a listing beside an older CRL

A correctly signed, in-scope CRL without nextUpdate claims no expiry, so it is current (CRL-002): its listing revokes beside an older usable CRL, as any current listing at least as new as the deciding CRL does (CRL-016).

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, BoringSSL, Bouncy Castle); corrected after review of PR #60, where the earlier rule failed open; since PR #187 (CRL-T098) such a CRL also clears (CRL-002), so this is CRL-016's rule for a CRL that is current (CRL-T099 merges it)
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:1555-1587 (ossl_x509_check_crl_time): a CRL without nextUpdate is never expired, so a current CRL whose entries are read.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:42-45: a CRL with a null nextUpdate is kept ("nextUpdate == null || nextUpdate.after(validityDate)") and its entries are read.
  - BoringSSL crypto/x509/x509_vfy.cc:414: the nextUpdate comparison runs only if the field is present.
  - All three agree; the earlier rule in this task, that a CRL without nextUpdate is never current, followed none of them and failed open for a listed certificate.

### CRL-005: A listing in a current CRL with a malformed AKI counts beside a usable CRL

A correctly signed CRL of the issuer that lists the certificate revokes even if its authorityKeyIdentifier is malformed, when it is at least as new as the usable CRL beside it. Alone it is `invalid_crl`. A malformed identifier does not make the issuer's statement less authentic.

- **Status:** Decided
- **Decided by:** owner, PR #60 (the references disagree; closest to OpenSSL; fails closed)
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x_crl.c:265-269 (crl_cb): a malformed AKI leaves crl->akid NULL and sets EXFLAG_INVALID, which crypto/x509/x509_vfy.c never reads for a CRL; crypto/x509/v3_purp.c:1353 (X509_check_akid) treats a NULL akid as a match, so get_crl_sk (x509_vfy.c:1603-1633) can select the CRL and cert_crl (x509_vfy.c:2344) reports the listing: revoked if that CRL has the later lastUpdate, or an equal one and comes first; otherwise good.
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/RFC3280CertPathUtilities.java:255-280 (processCRLF, used by X509RevocationChecker): the CRL's AKI is not read; revoked or good by CRL iteration order.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:379-393 (processCRLF): AuthorityKeyIdentifier.getInstance throws an uncaught IllegalArgumentException, or the result is good if the well-formed CRL is iterated first; never revoked.
  - BoringSSL crypto/x509/x_crl.cc:157-161 (crl_cb): returns 0, so the CRL fails to parse and is never used; never revoked.

### CRL-006: A role-only partition counts for its role

An issuingDistributionPoint with only onlyContainsUserCerts or onlyContainsCACerts that admits the certificate is in scope, so its listing revokes beside a full CRL.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle)
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2154-2157 and :2195-2197 (crl_crldp_check): role flags are checked first, and an issuingDistributionPoint with no distpoint is in scope for a certificate of that role.
  - Bouncy Castle core PKIXCRLValidator.java:151-158, 218-220 (processCRLB2): names are compared only when the IDP has one; the onlyContains flags then admit or reject by role.

### CRL-007: On a key-rollover path each certificate uses its own key's CRL

A self-issued rollover path (two issuers of one name, different keys) verifies without revocation. With CRLs whose authorityKeyIdentifier names their key, each certificate gets its own key's CRL in either order, and a revoked rollover certificate is rejected.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, BoringSSL, Bouncy Castle; OpenSSL 3.0.13 run as a maintenance step), CRL-T004
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 6.1: self-issued certificates (same subject and issuer name, different keys) are valid on a path and support key rollover.
  - OpenSSL crypto/x509/x509_vfy.c:755 and :802 (self-issued intermediates are accepted). Run with OpenSSL 3.0.13, `openssl verify -attime 1800000000` without CRL checks: OK.
  - OpenSSL crypto/x509/x509_vfy.c:1869-1889 (get_crl_score, crl_akid_check) and crypto/x509/v3_purp.c:1353 (X509_check_akid): a CRL whose authorityKeyIdentifier names the issuer's key outscores a same-name CRL that names another key, so each certificate gets its own key's CRL. Run with OpenSSL 3.0.13, `openssl verify -crl_check_all -attime 1800000000`, either CRL order: OK.
  - BoringSSL crypto/x509/x509_vfy.cc:490-515 (crl_akid_check) and :665-693 (get_crl_sk): the same scoring.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:379-390 (processCRLF selects the signing key by the CRL's authority key identifier) and :1716-1721 (checkCRL skips a CRL that does not verify and continues).
  - webpki 0.103.16: check_crls takes the first authoritative CRL by issuer name and IDP only, so it cannot confirm two issuers of one name; rssig's own per-key evaluation decides for such a path.
  - RFC 5280 section 6.3.3: a certificate listed on a current CRL of its issuer is revoked.
  - OpenSSL crypto/x509/x509_vfy.c (check_cert_crl, cert_crl) and Bouncy Castle RFC3280CertPathUtilities.checkCRL: every certificate on the path is checked against its own issuer key's CRL, the rollover certificate included.

### CRL-008: A rollover path with CRLs that name no key is rejected

With same-name CRLs that carry no authorityKeyIdentifier, the path is `certificate_chain_invalid` (`ambiguous_issuer_keys`) in either order.

- **Status:** Decided
- **Decided by:** owner, PR #60 (the references differ; BoringSSL is the tiebreaker and rejects, failing closed)
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:1869-1881 (get_crl_score), :1614-1627 (get_crl_sk keeps one best CRL for a name) and :2318-2320 (check_crl has no fallback after a signature failure); crypto/x509/v3_purp.c:1353-1354 (a CRL without an authorityKeyIdentifier matches any key). Run with OpenSSL 3.0.13, `openssl verify -crl_check_all -attime 1800000000`: 'CRL signature failure' at depth 0 or 1 depending on CRL order. Rejects.
  - BoringSSL crypto/x509/x509_vfy.cc:490-515, :665-693 and :755-760: the same logic. Rejects.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:1716-1721 (checkCRL skips a CRL that does not verify and tries the next). Accepts.
  - webpki 0.103.16: check_crls takes the first authoritative CRL by issuer name and IDP only, then verifies it under the certificate's issuer key. Rejects.
  - The references differ; the owner chose the tiebreaker (PR #60): the third reference, BoringSSL, rejects, and rejecting fails closed.

### CRL-009: A point-scoped CRL for a certificate that lists no points is rejected

A CRL that names a distribution point (including a CA-only one) is `invalid_crl` (`distribution_point_scope`) for a certificate that lists no cRLDistributionPoints; it is not set aside. With a full CRL of the issuer present, the full CRL is used.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle); PR #48, confirmed in PR #60, where setting it aside was declined
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x_crl.c:358-361 sets IDP_ONLYCA; OpenSSL crypto/x509/x509_vfy.c:2154-2157 (crl_crldp_check) returns 0 for an end entity, and :2295 (check_crl) fails with X509_V_ERR_DIFFERENT_CRL_SCOPE.
  - Bouncy Castle core PKIXCRLValidator.java:151-158 (checkDistributionPointName): the CRL is rejected with a distribution point name mismatch; RFC3280CertPathUtilities.java:1716-1729 reports the last such exception when no CRL is valid.

### CRL-010: A listing's scope needs a positive match

A named partition's listing counts only on a positive match with a fullName URI the certificate lists; an issuer-relative or non-URI name is no match. A certificate whose own cRLDistributionPoints cannot be read fails closed: the partition is not set aside and its listing counts.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL `crl_crldp_check`, Bouncy Castle processCRLB2); refined after review of PR #60; owner, PR #143 (2026-12-01, CRL-T019, delegated to the references where they agree), kept: a match is the same URI byte for byte
- **Pins:** acceptance
- **Sources:**
  - OpenSSL `crl_crldp_check`; Bouncy Castle processCRLB2.
  - Byte-for-byte URI comparison: OpenSSL 3a3f1356 `crypto/x509/x509_vfy.c:2073-2079` and `crypto/x509/v3_genn.c:136-137`, bc-java e03fee0b `PKIXCRLValidator.java:144` (measured with OpenSSL 3.0.13).
- **Note:** no spec case: since PATH-013 (PR #97) a path certificate whose cRLDistributionPoints does not decode fails the path before revocation is checked, so this rule, and the `certificate_distribution_points` reason, stay as a guard the unit tests pin.
- **Unit tests:** `a_listing_counts_only_on_a_positive_scope_match`, `unreadable_certificate_points_never_discard_a_partition` in `engine/src/trust.rs`.

### CRL-011: Nothing is fetched for an input that cannot verify

Before the first request the whole input is verified once without revocation, so an untrusted chain, an invalid nested signature, later signer or bundle member is the result and no source is asked.

- **Status:** Decided
- **Decided by:** OpenSSL followed for an untrusted chain; written argument (privacy) for the rest of the input; owner, PR #143 (2026-12-01, in the Claude conversation, POLICY-T005, option A), for `--signatures any`: no source is asked while a signature `any` would set aside fails
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:266-284 (verify_chain): build_chain, which requires a trust anchor, runs before check_revocation (:276), so no CRL is looked up for a chain that does not reach a trusted root.
  - Verifying the whole input (nested signatures, later signers, bundle members) before any request has no reference equivalent; it is a written privacy argument in docs/crl-retrieval.md: an input that cannot verify must not cause network requests.
- **Note:** under `--signatures any` the rule is unchanged: a signature that `any` would set aside still stops the run before any request, and its failure is the result (`crl_retrieval_asks_nothing_while_a_signature_fails_under_either_policy` in `engine/src/tests/signature_policy.rs`). The owner kept this in PR #143 (2026-12-01, POLICY-T005: no request).

## Tier 2: availability

Acceptance pins whose breakage would reject a valid file or change what fetching can complete.

### CRL-012: The best usable CRL decides

An unusable CRL of the issuer is set aside when another CRL of that issuer is usable; alone, it keeps its own exact error. Revocation is evaluated per certificate on each candidate path.

- **Status:** Decided
- **Decided by:** owner, PR #60 (one-time exception to the pinned-expectation rule: the earlier failures beside `good.crl` became verifications)
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:1592-1633 (get_crl_sk) and :1801-1861 (get_crl_score): CRLs of the issuer are scored (CRL_SCORE_TIME, CRL_SCORE_SCOPE, CRL_SCORE_NOCRITICAL) and the best one is used; :2257-2320 (check_crl) reports the best CRL's own defect when no better one exists.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:1586-1721 (checkCRL): a CRL that fails a check is skipped (lastException, :1718) and the next is tried; its error is thrown only when no CRL was valid (:1721).
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:1716-1718 (checkCRL): a CRL that fails a check is skipped (lastException) and the next CRL is tried.
  - OpenSSL crypto/x509/x509_vfy.c:1603-1633 (get_crl_sk): candidate CRLs are scored and the best is used.

### CRL-013: A revocation in a CRL that does not cover the certificate does not count

A partition for another point or role, or a CRL whose issuingDistributionPoint does not decode, is never read for the certificate's entries.

- **Status:** Decided
- **Decided by:** owner, PR #60 (chose to follow the libraries; the earlier `-revoked` cases now verify)
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2146-2198 (crl_crldp_check) and :1847-1853 (get_crl_score): a CRL whose issuingDistributionPoint does not match the certificate gets no CRL_SCORE_SCOPE and is not selected over a CRL that covers it.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:1678 (processCRLB2) with core PKIXCRLValidator.java:151-158 (checkDistributionPointName): a distribution point mismatch rejects the CRL before processCRLJ (:1703) reads entries.

### CRL-014: A full CRL is in scope for any certificate

A CRL without an issuingDistributionPoint covers every certificate of its issuer, whatever points the certificate lists.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle)
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2146-2200 (crl_crldp_check): a CRL without an issuingDistributionPoint is in scope for any certificate, whatever points the certificate lists.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:105-195 (processCRLB2): distribution point names are compared only when the CRL has an issuingDistributionPoint.

### CRL-015: A CRL issuer whose KeyUsage lacks cRLSign signs no usable CRL, a configured root included

A CRL issuer whose KeyUsage extension is present and lacks cRLSign signs no usable CRL, supplied or fetched: its CRL is `invalid_key_usage` at `revocation`. Whether a source is then asked is CRL-018's. This holds for an intermediate and for a configured root alike. An issuer with no KeyUsage extension issues usable CRLs. Several configured roots for one anchor, and a root KeyUsage that does not decode, are CRL-053.

- **Status:** Decided
- **Decided by:** owner, PR #135 (decision of 2026-12-01, option "2 B"). OpenSSL and BoringSSL agree. Bouncy Castle is stricter: it also rejects a CRL from an issuer with no KeyUsage, and the owner declined that rule (option C), following OpenSSL.
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.2.1.3: a CRL issuer's KeyUsage, when present, must include cRLSign; it has no trust-anchor exemption.
  - OpenSSL crypto/x509/x509_vfy.c:2292 (check_crl): a CRL issuer, a root included, whose keyUsage lacks cRLSign is X509_V_ERR_KEYUSAGE_NO_CRL_SIGN. `openssl verify -crl_check_all` (the 3.0.13 build in the development container, whose check_crl has the same cRLSign test at crypto/x509/x509_vfy.c:1558-1561) rejects `good-path-basic.exe`'s chain with `crl-root-no-crl-sign.der` as the root ("key usage does not include CRL signing" at depth 1) and accepts it with `crl-root-no-key-usage.der`.
  - BoringSSL 289645a4 crypto/x509/x509_vfy.cc:724-731 (check_crl): the same check.
  - Context only (not a reference library under AGENTS.md): Go go1.23.4 src/crypto/x509/x509.go:2463 (RevocationList.CheckSignatureFrom) rejects `KeyUsage != 0 && KeyUsage&KeyUsageCRLSign == 0`, the same rule.
  - Bouncy Castle e03fee0b prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:516-541 (processCRLF): rejects a keyUsage without cRLSign, and also a missing keyUsage unless `org.bouncycastle.x509.allow_ca_without_crl_sign` is set; that stricter rule is the declined option C.
  - webpki 0.103.16 src/crl/mod.rs:160 checks cRLSign for an intermediate issuer but src/verify_cert.rs:159 passes `issuer_key_usage = None` for a trust anchor ("TODO(XXX): Consider whether to track TrustAnchor KU"), so rssig reads the root's KeyUsage from the configured root certificate it keeps.
- **Note:** Before PR #135 a configured root whose KeyUsage lacked cRLSign still issued usable CRLs (PR #48), on the argument that an anchor is a key (PATH-011) and webpki does not track anchor KeyUsage. That exemption followed webpki's omission, not a rule: RFC 5280 has none, and OpenSSL and BoringSSL (and Go) reject such a CRL. The root's KeyUsage is now read for this one CRL rule; PATH-011 still judges no anchor extension as a path rule.

### CRL-016: A listing counts only from a current CRL, and the newest decides

A revocation in an expired CRL beside a fresh CRL that omits the serial does not count; alone, the expired CRL is `crl_expired`. Among usable CRLs the newest lastUpdate decides, so a listing in an older, still-valid CRL does not count beside a newer one, and alone it revokes. A usable CRL whose every entry for the serial has reasonCode removeFromCRL (8), and none of whose entries carries a critical extension, releases the certificate (see the glossary), whose revocation status is then good, when it alone decides: no other CRL of the issuer is usable for the certificate, and no other CRL's listing counts beside it (a current, covering listing at least as new, CRL-004 and CRL-005). Beside another usable CRL no newer than it, listing the certificate or not, the removeFromCRL listing still counts and revokes, as any authenticated listing does (PR #60); a newer usable CRL decides on its own, as above. An entry for another serial releases nothing, and a second entry for the serial that revokes counts. A critical extension on any entry of the CRL, the reasonCode itself or another serial's invalidityDate, keeps the listing revoking: OpenSSL 3a3f1356 crypto/x509/x_crl.c:198-201 flags a CRL with any critical entry extension but certificateIssuer (which it matches per entry, and rssig does not: CRL-T076), and cert_crl (x509_vfy.c:2337-2339) then fails it before reading entries; Bouncy Castle checks only the matched entry, and rssig fails closed. Whether such a CRL is usable at all is CRL-T067. When the release does not apply, the error names the newest counting listing that revokes, else the newest counting listing. A CRL without nextUpdate is usable like any other here (CRL-002).

- **Status:** Decided
- **Decided by:** owner (delegated the call), PR #60. OpenSSL and Bouncy Castle agree that an expired CRL's listing does not count; that the newest decides among equally scored CRLs is OpenSSL's and BoringSSL's rule, Bouncy Castle depending on its set's order (CRL-028); among usable CRLs rssig takes the newest as the deciding CRL, and a listing counts from any authenticated, current, covering CRL at least as new (PR #60). The removeFromCRL release: owner, PR #143 / PR #150 (2026-12-01, in the Claude conversation: release a certificate listed as removeFromCRL in the only CRL, CRL-T078; keep rejecting removeFromCRL beside a usable CRL, CRL-T022). Beside another usable CRL rssig can depart from both references and reject more: each reads one CRL, OpenSSL the best-scored (get_crl_score: a CRL with a critical entry extension scores lower), the newest among equals and the first on a tie (get_crl_sk :1611-1626), and Bouncy Castle the first valid complete one in its set's order (checkCRL :1619 stops once a full CRL covers all reasons). Beside a CRL that does not list the certificate, with no critical entry extension in either, both would release; beside one that does, the result depends on score and age (OpenSSL) or order (Bouncy Castle). The owner kept the PR #60 rule.
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:1603-1633 (get_crl_sk): one best CRL is selected, the newer lastUpdate winning a tie; :2344 (cert_crl) reads entries from that CRL only.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:42-49 (findCRLs): CRLs whose nextUpdate is not after the validation date are dropped before any entry is read.
  - OpenSSL 3a3f1356 crypto/x509/x509_vfy.c:2345-2346 (cert_crl): "if (rev->reason == CRL_REASON_REMOVE_FROM_CRL) return 2;", and check_cert_crl (:1510-1514) fails only on a 0 return, so the certificate is not revoked.
  - Bouncy Castle e03fee0b prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:1706-1708 (checkCRL, step k): "if (certStatus.isRevoked() && certStatus.getReason() == CRLReason.removeFromCRL) { certStatus.setUnrevoked(); }".
  - RFC 5280 section 6.3.3 (k): "If (cert_status is removeFromCRL), then set cert_status to UNREVOKED."
  - RFC 5280 section 5.3.1: "The removeFromCRL (8) reasonCode value may only appear in delta CRLs". rssig uses no delta CRL (CRL-T079), so the CRL that releases is always a complete CRL carrying the code where RFC 5280 does not allow it. rssig departs from section 5.3.1 as both references do: neither checks that the CRL is a delta before releasing (OpenSSL's cert_crl runs on the full CRL at check_cert_crl :1512; Bouncy Castle's step k follows processCRLJ on the complete CRL at :1703), and the owner chose to follow them. Rejecting such a CRL as malformed was not chosen.
  - BoringSSL and webpki 0.103.16 revoke on any entry; OpenSSL and Bouncy Castle, which agree, are followed.
- **Unit tests:** `a_remove_from_crl_listing_releases_only_when_its_crl_alone_decides` in `engine/src/trust.rs`.

### CRL-017: A path that verifies with its CRLs is accepted whatever another path does

A candidate path that passes every check, with its CRLs, is accepted whatever another candidate path does or lacks. For an RDP signer each usage is a candidate path: when one usage fails its path (`invalid_eku`) and another lacks only a CRL, supplying or fetching that CRL verifies the file.

- **Status:** Decided
- **Decided by:** Bouncy Castle followed (OpenSSL builds one chain and has no equivalent); for RDP usages, written argument (no reference has multi-EKU acceptance; `docs/rdp.md`)
- **Pins:** acceptance
- **Sources:**
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCertPathBuilderSpi.java:135-270 (build): every candidate issuer is tried and a path that validates is returned; a failed candidate only sets certPathException (:268).
  - OpenSSL crypto/x509/x509_vfy.c:3925 (build_chain) builds one chain and :1444-1537 (check_cert_crl) checks that chain only; it has no second path to fall back on, so Bouncy Castle is followed.
  - No reference library has an equivalent: accepting an RDP signer under any one of several EKUs is an rssig RDP rule (docs/rdp.md). Written argument: the signer is acceptable under serverAuth and only lacks a CRL, so the missing CRL, which a source can supply, is the result rather than the other EKU's path failure.
  - On main, retrieval ran after a preliminary pass without revocation, which succeeded through serverAuth, so the CRL was fetched and the file verified; the fetch case restores that.

### CRL-018: A CRL with a bad signature is not refreshed

A supplied CRL with a bad signature is `invalid_crl_signature` and nothing is requested, even if the source holds a good CRL. Likewise an issuer without cRLSign (CRL-015) is not asked about: a fetched CRL has the same issuer.

- **Status:** Decided
- **Decided by:** owner, PR #64: BoringSSL decides (OpenSSL and BoringSSL report without a second lookup; Bouncy Castle fetches)
- **Pins:** acceptance
- **Sources:**
  - OpenSSL 3.3 crypto/x509/x509_vfy.c:1564-1590 (get_crl_delta) consults lookup_crls when the best supplied CRL scores below CRL_SCORE_VALID (:33-42: no unhandled critical extension, time and scope; get_crl_score :1283-1340); the signature is not scored and its failure is reported at :1664 without another lookup.
  - BoringSSL crypto/x509/x509_vfy.cc:697-708 (get_crl) looks CRLs up in the store on the same condition.
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/X509RevocationChecker.java:797-863 turns any checkCRL failure but a revocation into 'no valid CRL found', and :468-487 then fetches from the certificate's distribution points when fetching is enabled.

### CRL-019: An expired supplied CRL is refreshed

With a source, an expired supplied CRL is refreshed from the certificate's points and the fetched CRL decides.

- **Status:** Decided
- **Decided by:** owner (delegated the call), PR #60; Bouncy Castle followed (OpenSSL does not fetch)
- **Pins:** acceptance
- **Sources:**
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:42-49 drops CRLs past nextUpdate; CertPathValidatorUtilities.java:571-630 and pkix X509RevocationChecker.java:477-492 then fetch from the certificate's distribution points when fetching is enabled.
  - OpenSSL crypto/x509/x509_vfy.c:2223-2231 (get_crl_delta): CRLs come from ctx->crls and the store lookup only; the verifier does not fetch.

### CRL-020: A supplied CRL the references would look past is refreshed

A not-yet-valid CRL, an unusable issuingDistributionPoint, an unknown critical extension, a delta, indirect or reasons-partitioned CRL, or a malformed CRL is replaceable: a source is asked, and a fetched CRL that passes the same checks decides. A malformed CRL does not stop the search for another, alone or beside an expired one. A CRL without nextUpdate that has another defect is no different: its other defects decide exactly as they would with nextUpdate present, so a replaceable defect is replaced by a source's CRL (a missing nextUpdate is no defect, to the references and to rssig, CRL-002).

- **Status:** Decided
- **Decided by:** owner, PR #64: follow OpenSSL and Bouncy Castle where they agree, BoringSSL where they differ; replaces the Observed rule that only an expired CRL is refreshed; for a malformed CRL the three references agree
- **Pins:** acceptance
- **Sources:**
  - OpenSSL 3.3 crypto/x509/x509_vfy.c:1564-1590 (get_crl_delta) consults lookup_crls when the best supplied CRL scores below CRL_SCORE_VALID (:33-42: no unhandled critical extension, time and scope; get_crl_score :1283-1340); the signature is not scored and its failure is reported at :1664 without another lookup.
  - BoringSSL crypto/x509/x509_vfy.cc:697-708 (get_crl) looks CRLs up in the store on the same condition.
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/X509RevocationChecker.java:797-863 turns any checkCRL failure but a revocation into 'no valid CRL found', and :468-487 then fetches from the certificate's distribution points when fetching is enabled.
  - BoringSSL crypto/x509/x_crl.cc:122-160 (ASN1_OP_D2I_POST): a CRL with an unsupported version, or a malformed issuingDistributionPoint or authorityKeyIdentifier, fails to decode and never joins the CRLs consulted, so the store is looked up as if it were absent.
  - OpenSSL 3.3 crypto/x509/x509_vfy.c:1576-1588 (get_crl_delta): a CRL without the scope score is not valid, so lookup_crls consults the store, which here answers by certificate.
  - OpenSSL 3.3 crypto/x509/x509_vfy.c:1112 (check_crl_time) and BoringSSL crypto/x509/x509_vfy.cc:414 check nextUpdate only when present, so a missing nextUpdate is no defect to them and the scope miss decides, as for the same CRL with nextUpdate.
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/X509RevocationChecker.java:797-863 turns the scope failure into 'no valid CRL found' and :468-487 then fetches.
  - OpenSSL 3.3 crypto/x509/x_crl.c:196-220 marks such a CRL EXFLAG_INVALID, which crypto/x509/x509_vfy.c never tests for a CRL; an invalid issuingDistributionPoint scores 0 (:1292) and the store lookup still runs when no CRL scores valid (:1576-1588).

### CRL-021: A point-scoped CRL for a certificate that lists no points is replaced by certificate

The certificate is asked about by certificate and issuer, and a full CRL from the source decides. A source that answers only by URL has nothing to fetch, so `invalid_crl` stands (CRL-009).

- **Status:** Decided
- **Decided by:** owner, PR #64
- **Pins:** acceptance
- **Sources:**
  - OpenSSL 3.3 crypto/x509/x_crl.c:358-361 sets IDP_ONLYCA; OpenSSL crypto/x509/x509_vfy.c:2154-2157 (crl_crldp_check) returns 0 for an end entity, and :2295 (check_crl) fails with X509_V_ERR_DIFFERENT_CRL_SCOPE.
  - Bouncy Castle core PKIXCRLValidator.java:151-158 (checkDistributionPointName): the CRL is rejected with a distribution point name mismatch; RFC3280CertPathUtilities.java:1716-1729 reports the last such exception when no CRL is valid.
  - OpenSSL 3.3 crypto/x509/x509_vfy.c:1576-1588 (get_crl_delta): a CRL without the scope score is not valid, so lookup_crls consults the store, which here answers by certificate.
  - BoringSSL crypto/x509/x509_vfy.cc:697-708 (get_crl): a CRL scored below valid, here without the scope score, is followed by a store lookup by issuer name.

### CRL-022: A source completes another path beside a revoked one

With `--fetch-crls`, the path named under CRL-031 is refreshed and the file verifies through it.

- **Status:** Decided
- **Decided by:** Bouncy Castle followed, under the owner's delegated call to refresh CRLs, PR #60 and PR #64
- **Pins:** acceptance
- **Sources:**
  - OpenSSL 3.3 crypto/x509/x509_vfy.c:1564-1590 (get_crl_delta) consults lookup_crls when the best supplied CRL scores below CRL_SCORE_VALID (:33-42: no unhandled critical extension, time and scope; get_crl_score :1283-1340); the signature is not scored and its failure is reported at :1664 without another lookup.
  - BoringSSL crypto/x509/x509_vfy.cc:697-708 (get_crl) looks CRLs up in the store on the same condition.
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/X509RevocationChecker.java:797-863 turns any checkCRL failure but a revocation into 'no valid CRL found', and :468-487 then fetches from the certificate's distribution points when fetching is enabled.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCertPathBuilderSpi.java:135-270 (build): every candidate path is tried and one that validates is accepted, whatever another path's revocation.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:42-45 drops a CRL past nextUpdate, and with CRL distribution point fetching enabled (CertPathValidatorUtilities.java:571) a fresh CRL is fetched from the certificate's points.
  - OpenSSL builds one chain (crypto/x509/x509_vfy.c:3925 build_chain) and does not fetch, so it has no equivalent; the owner's delegated call to refresh expired CRLs follows Bouncy Castle (crl-019-stale-local-refreshed-by-provider).

### CRL-023: The source decides transport; the core screens hygiene only

The verification core passes every listed URI to an injected source after hygiene screening; the source decides what to fetch.

- **Status:** Decided
- **Decided by:** owner, PR #60 (none of the references screens addresses in its verification core)
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2228: the verifier only calls lookup_crls; apps/lib/apps.c:2833 and :2905-2907 (get_dp_url, crls_http_cb): the scheme rule (http only) lives in the application callback.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/CrlCache.java:136-141 and :185-188: the fetch helper applies an optional scheme allow-list (unrestricted by default) and opens the URL.
  - BoringSSL crypto/x509/x509_vfy.cc:697-704 (get_crl): never fetches.

### CRL-024: One certificate's distribution points never end the run

An over-long URI is skipped; every other listed URI is offered to the source, however many, and the source decides how many it tries. The report keeps at most 16 failure entries about points and 16 about none per certificate (a source's first abort is always kept; a source's failure is about points, even one naming no URL, and so is a body rejected on load under a URL outside the request, since CRL-T049, though its URL is not recorded, CRL-055) and counts the rest in one `resource_limit_exceeded` entry each (`details.resource` `crl_failure_entries`, `details.omitted`). The engine's own retrieval limits do not end the run either: a certificate reached with the retained-byte cap full is not asked and its points are recorded as not tried (CRL-039), and a response past the entry bound or a body past the retained-CRL cap is recorded and not used (LIMIT-T004); only the LIMIT-T002 work budget ends it. A source's request and URL totals are the source's (CRL-039).

- **Status:** Decided
- **Decided by:** references agree (neither OpenSSL nor Bouncy Castle has such a limit; both skip a failing point); the offered-point cap was removed by CRL-T040 (PR #92), owner approval to be recorded there; a full retained-byte store leaves a certificate unasked instead of ending the run since CRL-T041; owner, PR #95 (approved); since LIMIT-T004 the supplied bytes checked up front, the response entries and the retained CRL count are recorded and the run goes on with the evidence gathered; it can accept an input the run used to end on (a library store over the byte cap; a body refused for the CRL count beside an older CRL that loaded); owner, PR #100 (approved 2026-11-27)
- **Pins:** acceptance
- **Sources:**
  - OpenSSL and Bouncy Castle have no per-certificate point limit and skip a point that fails.
- **Unit tests:** `a_certificate_over_the_url_limits_is_skipped_point_by_point`, `the_report_bounds_failure_entries_per_certificate_not_the_points_offered`, `bodies_rejected_under_a_foreign_url_are_bounded_with_the_points_entries`.

### CRL-025: A role-only partition alone is unsupported

Alone, a role-only partition is `invalid_crl`, because rssig's CRL reader, as webpki 0.103.16 before it, does not admit that form ([CRL-056](#crl-056-a-crl-is-usable-only-if-rssigs-crl-reader-admits-it)).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance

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

A revocation is definite evidence and is reported over another path's failure; only a path that passes every other check and lacks CRLs can be completed, so its gap is named. With `--fetch-crls`, an unknown status that names nothing is followed by a check without revocation, which reports the path's own failure. Both results reject. A lifetime-signing validity failure on another path is the exception: it outranks a revocation (TIME-011). For an RDP signer each usage is a candidate path: a revoked usage is reported over another usage's failure and names the certificates another usage only lacks a CRL for; when one usage fails its path (`invalid_eku`) and another only lacks a CRL, the missing CRL (`revocation_unknown`) is the result, because a source can supply it. The LIMIT `budgets` rule may end the search before every usage is tried; the result is still the one this ranking gives over every usage.

- **Status:** Decided
- **Decided by:** written argument (`docs/crl-retrieval.md`); the `--fetch-crls` part changed at the owner's request in review of PR #60; for RDP usages, written argument (no reference has multi-EKU acceptance; `docs/rdp.md`); the reference to LIMIT's early stop added without asking in LIMIT-T007 (PR #119): it changes no result, only the work done (`docs/verification-budgets.md`)
- **Pins:** diagnostics
- **Sources:**
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCertPathBuilderSpi.java:135-270 (build): every candidate issuer is tried and a path that validates is returned; a failed candidate only sets certPathException (:268).
  - OpenSSL crypto/x509/x509_vfy.c:3925 (build_chain) builds one chain and :1444-1537 (check_cert_crl) checks that chain only; it has no second path to fall back on, so Bouncy Castle is followed.
  - No reference reports which of several rejected paths decides; the order is the written argument in docs/crl-retrieval.md (only a path that passes every other check and lacks CRLs can be completed).
  - No reference library has an equivalent: accepting an RDP signer under any one of several EKUs is an rssig RDP rule (docs/rdp.md). Written argument: the signer is acceptable under serverAuth and only lacks a CRL, so the missing CRL, which a source can supply, is the result rather than the other EKU's path failure.
  - Written argument, as for candidate paths (crl-027-cross-revoked-path-beside-path-failing-key-usage-is-revoked): a revocation is definite evidence and is reported over another usage's path failure (here invalid_eku for codeSigning). Both reject.
- **Unit tests:** `a_revoked_usage_is_reported_and_names_another_usages_gaps`.

### CRL-028: A CRL without nextUpdate alone revokes, unless a newer CRL clears it

Alone, such a listing is `certificate_revoked` if the CRL is usable: it is current (CRL-002), rssig's CRL reader admits it (judged on a byte-identical re-encoding with a stand-in nextUpdate, CRL-056) and CRL-052 does not reject it. A newer usable CRL that leaves the certificate out decides and clears the listing, a newer one without nextUpdate too; an older one does not. A listing that releases as CRL-016 defines (every entry removeFromCRL, no critical entry extension in the CRL) releases the certificate when its CRL alone decides; any other listing revokes. With another defect the CRL is not usable, so its listing is no definite revocation, as for the same CRL with nextUpdate: the defect is reported, and with retrieval a source's newer usable CRL may decide (CRL-052). Clearing and releasing accept, so the entry pins acceptance (since PR #187; before, both outcomes rejected and only the code was pinned). On a timestamped file the timestamp authority's chain is checked first; the same CRL, which does not list it, clears it, so the signer's listing is reported there too.

- **Status:** Decided
- **Decided by:** owner, PR #64: references checked at the owner's request; BoringSSL breaks the tie on clearing; OpenSSL and Bouncy Castle agree on removeFromCRL; the CRL-052 condition added with the owner's answer in PR #130 (2026-12-01): a listing in a CRL CRL-052 rejects is no definite revocation, so with retrieval a source's newer usable CRL may clear it; OpenSSL's cert_crl fails such a CRL as an unhandled critical extension before reading its entries (OpenSSL 3a3f1356 crypto/x509/x509_vfy.c:2337-2339); owner, PR #187 (2026-12-09, CRL-002): such a CRL is current, so a newer one clears, a released listing releases, and on a timestamped file the signer's listing is reported (before it, each was `invalid_crl`, `missing_next_update`)
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:1555-1587 (ossl_x509_check_crl_time): a CRL without nextUpdate is never expired, so a current CRL whose entries are read.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:42-45: a CRL with a null nextUpdate is kept ("nextUpdate == null || nextUpdate.after(validityDate)") and its entries are read.
  - BoringSSL crypto/x509/x509_vfy.cc:414: the nextUpdate comparison runs only if the field is present.
  - All three agree; the earlier rule in this task, that a CRL without nextUpdate is never current, followed none of them and failed open for a listed certificate.
  - OpenSSL 3.3 crypto/x509/x509_vfy.c:1112 (check_crl_time): nextUpdate is checked only when present, so the CRL is current and its entry revokes (X509_V_ERR_CERT_REVOKED).
  - BoringSSL crypto/x509/x509_vfy.cc:414 (check_crl_time): the same; the CRL is used and the listed certificate is revoked.
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/PKIXCRLUtil.java findCRLs keeps a CRL whose nextUpdate is null, so its entry revokes.
  - OpenSSL 3.3 crypto/x509/x509_vfy.c:1134-1186 (get_crl_sk): among equally scored CRLs only the newest lastUpdate is kept (:1150-1164), so an older CRL's listing is not read once a newer valid CRL leaves the certificate out.
  - BoringSSL crypto/x509/x509_vfy.cc:666-691 (get_crl_sk): the same newest-CRL choice (:675-685).
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/RFC3280CertPathUtilities.java:708 walks its CRL set in no fixed order and stops at the first listing or once all reasons are covered, so it may revoke from the older CRL: it differs from OpenSSL, and BoringSSL decides (newest CRL decides).
  - removeFromCRL releases the entry in OpenSSL 3.3 crypto/x509/x509_vfy.c:1686-1689 (cert_crl) and Bouncy Castle RFC3280CertPathUtilities.java:794 (step k); BoringSSL crypto/x509/x509_vfy.cc:768-790 (cert_crl) revokes on any entry, so OpenSSL and Bouncy Castle, which agree, are followed.
- **Unit tests:** `a_crl_without_next_update_revokes_only_when_usable`, `a_crl_without_next_update_is_judged_by_its_other_defects`, `only_a_usable_covering_crl_clears_a_listing_without_next_update`, `a_crl_without_next_update_for_another_point_is_set_aside_if_admitted`, `a_crl_that_does_not_reencode_to_its_bytes_is_not_judged`, `a_crl_marking_its_crl_number_critical_is_unusable`.

### CRL-029: A definite result keeps its code with `--fetch-crls`

A definite revocation or CRL failure is the result, as without fetching, and is not followed by a check of the rest of the input. Both results reject. An unknown status is the exception, described in CRL-027.

- **Status:** Decided
- **Decided by:** written argument
- **Pins:** diagnostics
- **Sources:**
  - Without --fetch-crls, a chain whose paths all fail the path checks reports revocation first, as on main (crl-027-cross-unusable-crl-decides-beside-path-failing-key-usage); with --fetch-crls a definite CRL failure or revocation keeps that code. Only an unknown status, which is no evidence, is replaced by the path failure with fetching (crl-027-fetch-path-failing-key-usage-asks-nothing).
  - Only an unknown status that names nothing is followed by a check without revocation (crl-027-fetch-path-failing-key-usage-asks-nothing): it is no evidence, while these are.
  - Diagnostics only: both results reject.

### CRL-030: A partition for another point is no evidence

The certificate is without a CRL, so the status is `revocation_unknown` and retrieval fetches its own point.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle)
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2146-2198 (crl_crldp_check) and :1847-1853 (get_crl_score): a CRL whose issuingDistributionPoint does not match the certificate gets no CRL_SCORE_SCOPE and is not selected over a CRL that covers it.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:1678 (processCRLB2) with core PKIXCRLValidator.java:151-158 (checkDistributionPointName): a distribution point mismatch rejects the CRL before processCRLJ (:1703) reads entries.

### CRL-031: A revocation names another path's refreshable certificates

A revocation on one candidate path names, in `details.certificates_with_expired_crl` or `details.certificates_with_replaceable_crl`, the certificates of another viable path whose only CRLs a source could refresh. Paths with a CRL no refresh can fix are not named.

- **Status:** Decided
- **Decided by:** Bouncy Castle followed, under the owner's delegated call to refresh CRLs, PR #60 and PR #64
- **Pins:** diagnostics
- **Sources:**
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCertPathBuilderSpi.java:135-270 (build): every candidate path is tried and one that validates is accepted, whatever another path's revocation.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:42-45 drops a CRL past nextUpdate, and with CRL distribution point fetching enabled (CertPathValidatorUtilities.java:571) a fresh CRL is fetched from the certificate's points.
  - OpenSSL builds one chain (crypto/x509/x509_vfy.c:3925 build_chain) and does not fetch, so it has no equivalent; the owner's delegated call to refresh expired CRLs follows Bouncy Castle (crl-019-stale-local-refreshed-by-provider).
  - OpenSSL 3.3 crypto/x509/x509_vfy.c:1564-1590 (get_crl_delta) consults lookup_crls when the best supplied CRL scores below CRL_SCORE_VALID (:33-42: no unhandled critical extension, time and scope; get_crl_score :1283-1340); the signature is not scored and its failure is reported at :1664 without another lookup.
  - BoringSSL crypto/x509/x509_vfy.cc:697-708 (get_crl) looks CRLs up in the store on the same condition.
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/X509RevocationChecker.java:797-863 turns any checkCRL failure but a revocation into 'no valid CRL found', and :468-487 then fetches from the certificate's distribution points when fetching is enabled.
- **Unit test:** `a_revocation_names_only_paths_a_source_could_complete`.

### CRL-032: A path a source could complete is reported over a stuck path

When no path is revoked, a viable path that only lacks, or has expired or replaceable, CRLs is reported ahead of a path whose CRL no refresh can fix; when every path is stuck, the most specific failure decides. Acceptance with `--fetch-crls` follows from CRL-022.

- **Status:** Decided
- **Decided by:** written argument (`docs/crl-retrieval.md`)
- **Pins:** diagnostics
- **Sources:**
  - Written argument in `docs/crl-retrieval.md`.
- **Unit test:** `a_path_a_source_could_complete_is_reported_over_a_stuck_paths_failure`.

## Tier 4: retrieval diagnostics

Diagnostics pins on which requests a source receives and how retrieval is reported.

### CRL-033: Retrieval asks per certificate, only about what lacks a CRL

Which requests are made. Each certificate the verifier reports without a usable CRL is asked about once in a verification, and no other certificate is. The engine reuses no earlier answer: a certificate whose issuer name, authority key and CA role, or whose points, another certificate's request already carried is still asked (what the request carries is CRL-050's). Answering a repeat without new work is the source's, as any reuse is the lookup callback's in OpenSSL; the built-in source's is CRL-051's.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle); the engine's issuer skip (a certificate with no new point, whose issuer, authority key and role were already asked about, was not asked) was removed by CRL-T041, leaving any reuse to the source (the built-in one reuses per-URL outcomes only, CRL-051); owner, PR #95 (approved)
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2206-2254 (get_crl_delta; lookup_crls at :2228) called from :1444-1537 (check_cert_crl): CRLs are looked up for the certificate being checked, by its issuer name, and only when the context holds none for it. The verifier keeps no record of earlier lookups: it calls the lookup for each certificate. Any reuse is the store's (CRLs a lookup method such as `by_dir` loaded stay in the `X509_STORE` the application owns) or the lookup callback's.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:1754-1880 (checkCRLs): CRLs are looked up per certificate, per distribution point.
- **Unit tests:** `a_source_is_asked_about_each_certificate_at_most_once_in_a_verification` and `every_certificate_is_asked_whatever_its_issuer_role_or_authority_key` in `engine/src/retrieval.rs`.
- **Note:** Asking about more certificates cannot weaken a result: a CRL a source returns counts only when verification authenticates it (CRL-048). A source without a cache gets one more call per certificate of an issuer already asked about, bounded by the certificates the verification budget allows; the built-in source does not count a call that fetches nothing (CRL-039).

### CRL-034: A source answering by certificate leaves no per-point failures

Only a body that loads as a CRL of the certificate's issuer counts as an answer by certificate; whether it is evidence is CRL-048's. When that answer settles the status, no per-point failure is recorded; when it does not, the listed points the source left unused are recorded as not used, so no listed point disappears from the report.

- **Status:** Decided
- **Decided by:** owner (delegated the call), PR #60; written argument for unused points; owner, PR #84 (approved): whether an answer is evidence moved to CRL-048
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL crypto/x509/x509_lu.c:978-990 (X509_STORE_CTX_get1_crls): CRLs are looked up by issuer name, with no per-distribution-point outcome.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/CertPathValidatorUtilities.java:1100-1124 (getCompleteCRLs): the selector matches the issuer only.
  - OpenSSL crypto/x509/x509_lu.c:978-990 (X509_STORE_CTX_get1_crls) and Bouncy Castle CertPathValidatorUtilities.java:1100-1124 (getCompleteCRLs): CRLs are looked up by issuer, with no per-distribution-point outcome, so an answer by certificate leaves no per-point failure when it settles the status.
  - Written argument for the other case: when that answer does not settle the status, the report must still account for every listed point (docs/crl-retrieval.md: no listed point disappears from the report), so the points the source did not use are recorded as not used.

### CRL-035: A missing nextUpdate never makes a CRL replaceable

A CRL without nextUpdate and with no other defect is usable (CRL-002): it decides the certificate's status, which is then known, so the certificate is not asked about (CRL-033) and no request follows, however old the CRL is. Its case verifies, so the entry pins acceptance (since PR #187). With another defect, that defect is reported and decides whether the CRL is replaceable (CRL-020).

- **Status:** Decided
- **Decided by:** owner, PR #64; owner, PR #143 (2026-12-01, CRL-T023, delegated to the references where OpenSSL and Bouncy Castle agree), kept: such a CRL is not offered to a source, as OpenSSL, BoringSSL and Bouncy Castle use it and do not look again; owner, PR #187 (2026-12-09, CRL-002): it is now used, not reported as `invalid_crl` (`missing_next_update`), and still not offered
- **Pins:** acceptance
- **Sources:**
  - OpenSSL 3.3 crypto/x509/x509_vfy.c:1112 (check_crl_time) and BoringSSL crypto/x509/x509_vfy.cc:414 (check_crl_time) check nextUpdate only when present, so a CRL without it is time-valid, scores valid and no store lookup follows.
  - Bouncy Castle pkix/src/main/java/org/bouncycastle/pkix/jcajce/PKIXCRLUtil.java findCRLs keeps a CRL whose nextUpdate is null, so it is used and nothing is fetched for it.
  - What else makes a CRL replaceable is CRL-020's sources.

### CRL-036: Without an answer, an expired or replaceable CRL's error stands

Without an answer from the source, the CRL's own error stands. An expired CRL stays `crl_expired`. For a replaceable CRL (CRL-020, including a malformed one) the error stands and the certificate is named in `certificates_with_replaceable_crl`. Either error is marked `retrieval_aborted` after an abort, under the condition CRL-047 decides.

- **Status:** Decided
- **Decided by:** owner (delegated the call), PR #60 for an expired CRL; owner, PR #64 for a replaceable one; owner, PR #84 (approved): the mark's condition is CRL-047's
- **Pins:** diagnostics
- **Sources:**
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:42-49 drops CRLs past nextUpdate; CertPathValidatorUtilities.java:571-630 and pkix X509RevocationChecker.java:477-492 then fetch from the certificate's distribution points when fetching is enabled.
  - OpenSSL crypto/x509/x509_vfy.c:2223-2231 (get_crl_delta): CRLs come from ctx->crls and the store lookup only; the verifier does not fetch.
  - A replaceable CRL is CRL-020's: the same references decide what is replaceable.

### CRL-037: The built-in source refuses what it does not fetch

The built-in `HttpCrlSource` is stricter than the references (public addresses, `http` only, at most three redirects each checked again, size and time bounds) and reports a refused URL as denied; `rssig::crl::check_public_http_url` gives a custom source the same check. Before resolving, it refuses a single-label host and a host ending in a special-use label (`localhost`, `local`, `home.arpa`, `invalid`, `test`, `example`, `onion`, `alt`) or a privately used one (`intranet`, `internal`, `private`, `corp`, `home`, `lan`, `localdomain`), matched as whole labels; every other name is resolved and refused unless every address in the answer is public.

- **Status:** Decided
- **Decided by:** owner, PR #60
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2228: the verifier only calls lookup_crls; apps/lib/apps.c:2833 and :2905-2907 (get_dp_url, crls_http_cb): the scheme rule (http only) lives in the application callback.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/CrlCache.java:136-141 and :185-188: the fetch helper applies an optional scheme allow-list (unrestricted by default) and opens the URL.
  - BoringSSL crypto/x509/x509_vfy.cc:697-704 (get_crl): never fetches.
  - RFC 6761 section 6 (`localhost`, `invalid`, `test`, `example`), RFC 6762 section 3 (`local`), RFC 7686 (`onion`), RFC 8375 (`home.arpa`) and RFC 9476 (`alt`) reserve their names. RFC 6762 Appendix G reserves nothing: it reports `intranet`, `internal`, `private`, `corp`, `home` and `lan` as top-level names seen in private use and recommends against them; ICANN reserved `internal` for private use in 2024, and none of the others is delegated in the public root. `localdomain` is not listed anywhere; hosts use it for local names (`localhost.localdomain`) and the root does not delegate it. Refusing these names is this entry's choice, not a reservation. None of the references refuses a name.
- **Note:** PR #111 (CRL-T018) added `intranet`, `private`, `corp`, `home`, `lan` and `localdomain` without asking the owner, as a departure from the references that rejects more (AGENTS.md, Pre-1.0 flow item 2), for the owner's 1.0 review. It can turn a verified result into `revocation_unknown`: a distribution point such as `http://crl.corp/ca.crl` that split-horizon DNS resolves to a public address was fetched before and is refused now. Supplying that CRL locally still verifies.

### CRL-038: A URI that is not an absolute URL is never offered to a source

It is recorded as `crl_fetch_denied` with its own message and no `url`.

- **Status:** Decided
- **Decided by:** references agree (OpenSSL, Bouncy Castle)
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL `apps/lib/apps.c:2833`: `get_dp_url` returns only `http://`.
  - Bouncy Castle `CrlCache.java:185`: `toURL()` fails on a relative URI.
- **Unit test:** `a_uri_that_is_not_an_absolute_url_is_withheld_with_its_own_reason`.

### CRL-039: Fetch limits bound one verification

The engine renews a source's allowances for each verification (`CrlSource::begin_verification`). A DNS timeout closes the built-in source for the invocation when the lookup had its whole five-second wait; one cut short by the verification's remaining deadline spends only that verification (CRL-T015). The lookup runs in a worker the OS resolver may keep for as long as it likes, so the source counts the lookups it abandoned and closes at the fourth, which keeps at most four unfinished resolver threads. The rule reads a count and the wait the lookup was given, never whether an abandoned worker has finished, so a batch's results do not depend on thread timing, and the source stays `Sync`.

The engine keeps no total of requests to a source, and none of the distinct URIs it passes on: how often a source may be asked, and for how many URLs, in one verification is the source's decision, as the fetch limits are the application's in OpenSSL and the fetch helper's in Bouncy Castle. The built-in `HttpCrlSource` caps its requests at 64 per verification (`MAX_SOURCE_REQUESTS`, a call counted at the first point it fetches, even one its policy then refuses; a call with no point, or whose points are all answered from the verification's memory, is not counted) and its distinct URLs at 64 (`MAX_SOURCE_URLS`), and answers the first point it would fetch past either with an `Abort` carrying `details.resource` (`crl_requests` or `crl_source_urls`) with `limit`, `used` and `requested`; it fetches at most 16 points of a certificate per request (`MAX_POINTS_PER_REQUEST`), counting only points it does not answer from the verification's memory, and reports the others as `Denied` with `details.resource` `crl_request_points` and `requested` the request's distinct points it reached and would have fetched (not answered from memory), spending neither allowance; it returns at most 64 bodies in one response, the engine's `MAX_RESPONSE_ENTRIES`, and reports the points past them as `Denied` with `details.resource` `crl_response_entries`, so answers from memory cannot make the engine refuse the response; a custom source owns its own counts. The code is the kind's, `crl_fetch_aborted`, not `resource_limit_exceeded`: a source error takes its code from its kind. A cap now ends retrieval as CRL-047 describes (`revocation_unknown` or `crl_fetch_aborted`, never an acceptance), where the engine's `resource_limit_exceeded` once ended the run with no verdict.

The engine still enforces what bounds its own work and what no source can be trusted to bound, because the points and CRLs are the input's, not the source's: each body (8 MiB) and the bytes its store retains (32 MiB of roots and CRLs held after exact-DER deduplication, so a body that does not load, or repeats a CRL already held, adds nothing to it (a body that does not load keeps only what it claims, CRL-061); before CRL-T041 the bytes of every body were counted; a certificate reached with none of it left is not asked, and its points are recorded as not tried with `retrieval_trust_bytes`, where the run used to end; supplied roots and CRLs over it leave every certificate unasked the same way, where the run used to end before the first verification), CRL bodies in one response (64), bodies and failures together (64 beside one per point offered), the CRLs retained (64), and the LIMIT-T002 work budget. Only the work budget ends the run; a response past either entry bound is not used and each point it was offered is recorded with `crl_response_entries`, and a body past the retained CRLs is not loaded and is recorded with `retrieval_crl_artifacts`; once the store holds 64 CRLs, a certificate is not asked and its points are recorded as not tried with that resource (LIMIT-T004). Requests to a source are bounded only indirectly: each certificate is asked about at most once, and the budget bounds the certificates (256 decoded, 4,096 report slots). The engine sets no time limit, so a source that fetches over a network must set its own.

- **Status:** Decided
- **Decided by:** references agree (neither OpenSSL nor Bouncy Castle lets one validation exhaust the next); owner, the pull request of CRL-T039 (the engine stops counting source requests); since CRL-T041 a call that fetches nothing is not counted, the request-cap abort answers the first point a call would fetch instead of failing the whole call, kept bodies are returned again up to `MAX_REPLAY_BYTES`, the retained-byte cap counts what the store holds, and a full store leaves a certificate unasked instead of ending the run; owner, PR #95 (approved); since LIMIT-T004 supplied evidence over the byte cap, a response past the entry bound and a body past the retained CRLs are recorded and the run goes on; this can accept an input the run used to end on; owner, PR #100 (approved 2026-11-27); since CRL-T015 a DNS timeout the verification's deadline cut short spends that verification only and the source closes at the fourth abandoned lookup, which lets a later file in a batch fetch where it was `crl_fetch_aborted`: owner, PR #247 (approved 2026-12-10, in the Claude conversation: option A, limited to the default `HttpCrlSource`; the engine is unchanged)
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL `apps/lib/apps.c:2866-2867`, `apps/verify.c:220-232`: per-fetch limits, nothing accumulated. `crypto/x509/x509_vfy.c:2228`: the verifier only calls `lookup_crls`; limits live in the application callback.
  - Bouncy Castle `CrlCache.java:41-46`: per-connection timeouts, process-wide cache; its limits are in the fetch helper, not the path validator.
- **Unit tests:** `a_new_verification_restores_a_sources_allowances_but_not_a_closed_source`, `a_dns_timeout_cut_by_the_deadline_spends_that_verification_not_the_source`, `a_dns_timeout_after_a_full_wait_closes_the_source_for_the_run`, `a_wait_of_exactly_the_io_timeout_closes_the_source`, `deadline_cut_dns_timeouts_are_counted_and_the_last_allowed_one_closes_the_source`, `the_source_can_be_shared_between_threads` and `the_built_in_source_aborts_after_its_request_cap_until_a_new_verification` in `src/crl.rs`; `a_source_with_no_cap_is_not_stopped_by_the_engine_on_request_or_url_count` and `re_offered_points_are_not_stopped_by_the_engine_on_request_count` in `engine/src/retrieval.rs`; `the_built_in_source_aborts_past_its_distinct_url_cap_until_a_new_verification` and `a_call_with_nothing_new_to_fetch_is_not_charged_and_repeats_the_earlier_answer` in `src/crl.rs`; `the_retained_bytes_count_what_the_store_holds_and_every_body_is_work` in `engine/src/retrieval.rs`.
- **Note:** The DNS close (CRL-T015, the agent's call under AGENTS.md "Pre-1.0 flow" item 2: a diagnostics rule, and no verdict of a case moves) separates a lookup that used its whole wait from one the deadline cut. A close for the whole run on any timeout (CRL-T001) meant a slow last fetch of one file left every later file `crl_fetch_aborted` without a request, though only that file's 30 seconds were spent. Reopening once an abandoned worker had finished was tried in PR #60 and reverted: the result then depended on thread timing, and holding the worker's receiver made `HttpCrlSource` not `Sync`. The count of four is the agent's choice (Observed): one worker is the least a run can leave, and each further one is a thread rssig spawned that the OS resolver may keep for as long as it likes. A lookup abandoned after its whole five-second wait is not retried, since a resolver that did not answer in five seconds is likely to be slow for the next one too. OpenSSL's `apps/lib/apps.c` and Bouncy Castle's `CrlCache` have no such state: each fetch is bounded alone (above).
- **Note:** Before CRL-T039 the engine stopped the run at 64 requests (`crl_requests`) or 64 distinct URIs (`crl_source_urls`) with `resource_limit_exceeded` for any source. No case pinned that result.

### CRL-040: A CRL naming a same-key root's identifier is forged, not set aside

Two configured roots with one key and name may carry different subjectKeyIdentifiers. A CRL signed by another key that names any of them is `invalid_crl_signature`; one naming an identifier no configured root carries is another issuer's and is set aside. Both reject; the libraries have no equivalent for two same-key anchors.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics

### CRL-041: A CRL's issuer name matches by RFC 5280 name comparison

A CRL is a candidate for a certificate when its issuer name matches the certificate's issuer name as RFC 5280 section 7.1 compares names: the same attribute types in the same RDNs and order, and string values equal after lower-casing (each character's Unicode lowercase mapping, not the full RFC 3454 case folding, so `ß` and `ss` differ) and white-space compression, whether encoded as PrintableString, UTF8String, BMPString (UTF-16BE), UniversalString (UCS-4, PATH-034: an RDN with one compares with ASCII-only folding of both sides, as OpenSSL does), TeletexString (read as Latin-1), VisibleString or IA5String. A CRL whose issuer spells the name in another of these string types, case or spacing is matched, and is authenticated like any other by its signature under the path's issuer key. Any other string type, and a malformed value (a BMPString of odd length or with a surrogate unit, a VisibleString with a byte outside 0x20 to 0x7e, a PrintableString outside its character set), compares by exact bytes. rssig applies none of RFC 4518's Unicode normalization (NFKC), map-to-nothing or prohibited-character steps, so it is stricter than the RFC there: such a CRL is not matched and the certificate's status is unknown.

- **Status:** Decided
- **Decided by:** owner, PR #79 and #82; owner, 2026-12-10 (PATH-T006, "1 A"): a UniversalString is read as UCS-4 text and compared as OpenSSL compares it, PATH-034
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 7.1 ([rfc/rfc5280.txt](rfc/rfc5280.txt)): "Conforming implementations MUST use the LDAP StringPrep profile (including insignificant space handling), as specified in [RFC4518], as the basis for comparison of distinguished name attributes encoded in either PrintableString or UTF8String."
  - RFC 5280 section 7.1: "Conforming implementations MUST support UTF8String and PrintableString." and "Implementations may encounter certificates and CRLs with names encoded using TeletexString, BMPString, or UniversalString, but support for these is OPTIONAL." RFC 4518 section 2.1 ([rfc/rfc4518.txt](rfc/rfc4518.txt)): "UniversalString, UTF8String, and bmpString [X.680] values need not be transcoded as they are Unicode-based strings" and "As there is no standard for mapping TeletexString values to Unicode, the mapping is left a local matter."
  - String types, OpenSSL 3.3 (7f736187): `crypto/x509/x_name.c:386-391` canonicalizes UTF8, BMP, Universal, Printable, T61, IA5 and Visible strings; `crypto/asn1/a_strex.c:299-319` reads a T61String as one byte per character and a BMPString as two, and `crypto/asn1/a_mbstr.c:215-240` (`traverse_string`) takes a one-byte string's bytes as code points, which is Latin-1. Bouncy Castle (bb81bfa7) `IETFUtils.java:472-476` and `564-601` compare the text `getString` returns, which is Latin-1 for `ASN1T61String.java:95-98` and UTF-16 units for `ASN1BMPString.java:100-113`, rejecting an odd length. Both references agree on BMPString, TeletexString and VisibleString as text, which rssig follows, except for a surrogate unit in a BMPString: OpenSSL (`a_utf8.c:114-115`, `UTF8_putc`) rejects it, so its canonical form fails, while Bouncy Castle keeps the UTF-16 units and would match a valid pair to the same text in a UTF8String; X.680's BMPString has no surrogates, so rssig takes OpenSSL's reading and compares such a value by exact bytes, though the JSON report (`engine/src/report.rs`) still shows a valid pair as text; RFC 4518 leaves the TeletexString mapping local, and a real T.61 string is not always Latin-1.
  - Not followed: neither reference applies NFKC, map-to-nothing or the prohibited-character check (OpenSSL `x_name.c:414-460` copies every non-ASCII byte as it is; Bouncy Castle `canonicalize` only lower-cases and strips spaces). rssig leaves them out too: they need Unicode tables, a new dependency of the verifier core (`icu_normalizer` is in the tree only through `url` for `--fetch-crls`), and a name they would have matched stays unmatched, which fails closed. NumericString compares by exact bytes: OpenSSL copies it as it is, where Bouncy Castle reads it as text, so the references disagree and rssig takes the stricter reading. UniversalString is read as UCS-4 text, as OpenSSL does and Bouncy Castle (which compares the hex of its encoding) does not; the owner chose OpenSSL's reading, PATH-034 records the references and the refusals (a length that is no multiple of four, a value that is no Unicode scalar value).
  - OpenSSL 3.3 (7f736187) `crypto/x509/x509_cmp.c:253-285` (`X509_NAME_cmp` compares the canonical encoding) and `crypto/x509/x_name.c:300-308` (UTF-8, lower case, white space collapsed); BoringSSL (289645a4) `crypto/x509/x509_cmp.cc:117-143` and `x_name.cc:45-100`; Bouncy Castle (bb81bfa7) `X500Name.java:265-290` (`equals`, then the style's `areEqual`). All three match names canonically, but OpenSSL (`x_name.c:414-460`) and BoringSSL lower-case and collapse spaces only for ASCII and copy any other byte as it is, while RFC 5280 and Bouncy Castle fold Unicode text. rssig follows the RFC, so a name that differs only in the case of a non-ASCII letter (`Zoë` and `ZOË`) matches in rssig and Bouncy Castle but not in OpenSSL or BoringSSL.
- **Unit tests:** `names_match_as_rfc_5280_compares_them`, `a_prepared_name_compares_alike_every_time` and `a_universal_string_name_matches_a_utf8_string_name_of_the_same_text` in `engine/src/trust/names.rs`.
- **Note:** A name is read literally, so UTF-8 bytes in a TeletexString (a common CA mistake) read as Latin-1 text that matches nothing, and a supplementary character cannot be written in a BMPString (UCS-2 has none, and a surrogate unit is malformed): such a CRL is not matched, which fails closed. A TeletexString read as Latin-1 departs from real T.61, which differs from Latin-1 in a few code points and writes accents as combining escapes, so a Teletex issuer can match a name its CA did not mean; the references do the same, RFC 4518 leaves the mapping local, and the match only selects a candidate CRL, which its signature then authenticates. Before this entry rssig compared exact DER, so such a CRL was ignored and the certificate was `revocation_unknown`; rssig's path builder still requires a certificate's issuer to equal its issuer's subject byte for byte when it builds the path, as webpki 0.103.16 does (PATH-T040). CRL-008's rule for issuers of one name with different keys compares the names of the issuers on the path as the builder built it (exact bytes, re-encoded, which differ from the builder's only for a SET OF out of DER order: PATH-T048), not the CRLs' issuer fields, so a CRL cannot escape that rule by spelling its issuer differently (`crl-008-self-issued-rollover-with-a-differently-encoded-crl-is-rejected`); two issuers whose names differ only in case are two to it, as to the builder, where OpenSSL would treat them as one. Retrieval also uses exact bytes: a fetched CRL counts as an issuer's answer only when its issuer is the certificate's issuer byte for byte, since one equal only under this comparison may be another CA's, which verification sets aside. CRL-T035 tracks the first and CRL-T034 the second. A CRL whose issuer equals the certificate's only under this comparison, whose authorityKeyIdentifier does not claim the issuer (by its key identifier or by its certificate's issuer and serial), and that fails under the issuer's key or cannot be verified, is another CA's and is set aside, as one naming another key is, not forged or unsupported; one that claims the issuer, including by a key identifier the issuer cannot disprove (CRL-042), is judged like an exactly named CRL (`crl-041-forged-crl-naming-the-issuers-key-stays-forged`). A set-aside one neither names a forged CRL in the result nor stops retrieval (CRL-018), as before this entry, when it was ignored (`crl-041-forged-crl-matching-only-by-comparison-is-set-aside`).

### CRL-042: An issuer without a usable key identifier cannot disprove another key's CRL

A CRL whose issuer is spelled as the certificate's issuer and that is signed by another key is set aside as another issuer's only when its authorityKeyIdentifier names a key identifier and the issuer's certificate carries a parseable subjectKeyIdentifier that differs, or names another certificate (CRL-043); one spelled differently is CRL-041's. An issuer certificate with no subjectKeyIdentifier, or a configured root whose subjectKeyIdentifier does not parse (in a path certificate it fails the path, PATH-013), cannot disprove the match: the CRL is forged (`invalid_crl_signature`). Both outcomes reject.

- **Status:** Decided
- **Decided by:** owner, PR #79; narrowed to configured roots with PATH-013, PR #97
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL 3.3 (7f736187) `crypto/x509/v3_purp.c:1007` (`X509_check_akid` compares key identifiers only when the issuer has one, so the check passes) and `crypto/x509/x509_vfy.c:1676` (a signature that then fails is `CRL_SIGNATURE_FAILURE`); BoringSSL (289645a4) `v3_purp.cc:453-460`, `x509_vfy.cc:491-499`. Both agree with rssig.
  - Bouncy Castle (bb81bfa7) `RFC3280CertPathUtilities.java:382-391` narrows candidate certificates by subjectKeyIdentifier and skips a CRL that fails to verify, then tries the next: it differs.
  - A subjectKeyIdentifier that does not parse: OpenSSL (`v3_purp.c:550-552`) and BoringSSL (`v3_purp.cc:371-375`) mark the certificate invalid, which fails the path. So does rssig for a path certificate (PATH-013), so only a configured root, which is a key (PATH-011), reads as having none here.
- **Unit tests:** `only_a_differing_key_identifier_sets_a_failed_crl_aside` in `engine/src/trust.rs`.
- **Note:** The owner kept rssig's rule, which OpenSSL and BoringSSL share: a CRL that cannot be shown to be another key's and fails its signature is forged, the fail-closed reading. Bouncy Castle's skip-and-try-the-next is looser.

### CRL-043: A CRL naming another certificate by issuer and serial is set aside when its signature fails

An authorityKeyIdentifier with authorityCertIssuer and authorityCertSerialNumber names the CRL signer's certificate. A CRL whose signature fails under the path's issuer key and whose authorityKeyIdentifier names no key identifier but another certificate (an issuer name, compared as in CRL-041, together with a serial that are not those of the issuer's certificate or of any configured root with the same key, name and constraints) is another certificate's CRL and is set aside, as one naming another key identifier is. RFC 5280 requires the two fields together, so an extension with only one names no certificate and is not judged; nor is one whose authorityCertIssuer holds no directoryName (only a URI or DNS name, say), which rssig cannot compare with a certificate's issuer. Such a CRL stays forged. A CRL that verifies is CRL-044's.

- **Status:** Decided
- **Decided by:** owner, PR #79
- **Pins:** diagnostics
- **Sources:**
  - RFC 5280 sections 4.2.1.1 and 5.2.1 ([rfc/rfc5280.txt](rfc/rfc5280.txt)): the extension "provides a means of identifying the public key corresponding to the private key used to sign a CRL", "based on either the key identifier ... or the issuer name and serial number", and "Conforming CRL issuers MUST use the key identifier method". It identifies a key, and one key can be certified more than once, so another serial alone does not show another key.
  - OpenSSL 3.3 (7f736187) `v3_purp.c:1009-1032` compares the serial and the issuer name and returns `AKID_ISSUER_SERIAL_MISMATCH`, which excludes the CRL before its signature is read (`x509_vfy.c:1322-1326`); BoringSSL (289645a4) `v3_purp.cc:464-482`, `x509_vfy.cc:653-656`. They exclude a CRL that would verify; rssig does not.
  - Bouncy Castle (bb81bfa7) `RFC3280CertPathUtilities.java:382-386` reads only the key identifier.
- **Note:** Before this entry a CRL that failed under the issuer's key and named another serial or issuer was forged, and the result was `invalid_crl_signature`; now it is set aside and the certificate's status is unknown unless another CRL decides. Both reject. The owner kept the signature as the authority rather than follow OpenSSL and BoringSSL, which would drop a CRL that verifies; and kept no diagnostic for a CRL set aside this way, as none is left for one naming another key identifier.

### CRL-044: A CRL that verifies is used whatever its authorityKeyIdentifier names by issuer and serial

A CRL whose signature verifies under the path's issuer key is authenticated by that signature, and is used even when its authorityKeyIdentifier names another certificate by issuer and serial. OpenSSL and BoringSSL exclude such a CRL before reading its signature, which would reject a valid file.

- **Status:** Decided
- **Decided by:** owner, PR #79
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 sections 4.2.1.1 and 5.2.1 ([rfc/rfc5280.txt](rfc/rfc5280.txt)): the extension identifies the public key that signed the CRL, by key identifier or by the issuer name and serial of a certificate for it; one key can be certified more than once, so another certificate named is not another key.
  - OpenSSL 3.3 (7f736187) `v3_purp.c:1009-1032` and `x509_vfy.c:1322-1326`, BoringSSL (289645a4) `v3_purp.cc:464-482` and `x509_vfy.cc:653-656`: excluded on a mismatch; Bouncy Castle (bb81bfa7) `RFC3280CertPathUtilities.java:382-386` reads only the key identifier and uses it.
- **Note:** The owner chose the signature as the authority over OpenSSL and BoringSSL's exclusion.

### CRL-045: A retrieved CRL over the size cap is never evidence

A body a source returns that is over 8 MiB, or that takes the response past the request's allowance, is not decoded or loaded. It is no evidence and no answer by certificate (CRL-034), so the result rests on the other evidence (CRL-026 when there is none); how it is recorded for the points it left is CRL-046's and CRL-049's. It does not count against the bodies after it, so a good body that follows in the same response still answers. It is no evidence of a status, but not nothing: when it is a CRL envelope claiming the certificate's issuer, the issuer's status is left unknown beside another current CRL of it, as for a body that does not load (CRL-062). How it is reported is CRL-046.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - OpenSSL 3.3 (7f736187) caps a downloaded CRL at 32 MiB: `include/openssl/http.h:39` (`OSSL_HTTP_DEFAULT_MAX_CRL_LEN`), applied at `crypto/x509/x_all.c:102`, and a longer response fails at `crypto/http/http_client.c:507-512` (`HTTP_R_MAX_RESP_LEN_EXCEEDED`), so no CRL is obtained.
  - Bouncy Castle (bb81bfa7) `CrlCache.java:185-192` sets connect and read timeouts and parses the whole stream (`generateCRLs`), with no size limit.
  - The references differ. rssig's number, observed and not yet decided: a fetched CRL may be as large as a supplied one, 8 MiB ([host-limits.md](host-limits.md), "Each root/CRL source file"), and the 32 MiB a verification may take in all is [crl-retrieval.md](crl-retrieval.md)'s limits table. Either way an over-cap body is never evidence, which fails closed.
- **Unit tests:** `an_oversized_body_does_not_count_against_the_bodies_after_it` and `fetch_each_tries_the_next_point_after_an_over_allowance_body` in `engine/src/retrieval.rs`.
- **Note:** A source fetching by URL (`fetch_each`) is held to both caps by its unit test, since a case cannot give the built-in source a real response. An over-cap body that is a CRL of the certificate's issuer could have revoked the certificate, so CRL-062 keeps what its envelope claims, as CRL-061 does for a body that does not load.

### CRL-046: A retrieved CRL over the size cap is reported with the cap it hit

A body skipped under CRL-045 is reported in `crl_retrieval.failures` as `resource_limit_exceeded`, with `resource` `crl_response_bytes`, the cap it hit (`limit`), its own size (`requested`) and `used`: 0 for the 8 MiB a body may have, and the bytes the response had already taken for the request's allowance. When the body names no URL (offered by certificate or issuer) and is the last such body the response refused, that entry is recorded for the listed point it was meant to answer (an earlier one is recorded as it is), with the point's URL, instead of once without a URL beside a `crl_fetch_failed` "returned nothing" for the point (CRL-049, since CRL-T054), unless the bodies the response had accepted in all, before or after it, spent the request's whole allowance, when the point is recorded as not tried for that reason (`resource_limit_exceeded`, `points_left_when_the_byte_allowance_is_spent_are_not_tried` in `engine/src/retrieval.rs`) and the body as it is. The rest of the response can change that, by the entries that decide it: a failure naming no URL answers the point (CRL-026), an abort leaves it not tried (CRL-047), and another body answering by certificate leaves it unused (CRL-034), and the body is then recorded as it is; the over-cap body itself, never loaded, is no answer by certificate. The same holds without an over-cap body: when the bodies a response had accepted spent the request's whole allowance, each point it left unanswered is recorded as not tried; short of it, the point carries the last body naming no URL that was refused (over the allowance, it differs from a point not tried by `requested`, which only a refused body's entry has), and with none is CRL-026's `crl_fetch_failed` (`crl-046-a-spent-byte-allowance-leaves-the-point-not-tried` and `crl-046-a-byte-short-of-the-allowance-leaves-the-point-to-the-last-body`, whose four bodies are not CRLs, so one byte short the point carries the fourth body's `invalid_crl`, on an input listing one point; several points left, `points_left_when_the_byte_allowance_is_spent_are_not_tried` in `engine/src/retrieval.rs`). A body naming its point answers that point, so no second failure is recorded for it (`an_oversized_body_naming_its_point_is_its_only_failure` in `engine/src/retrieval.rs`). A source built on `fetch_each` (the built-in one is, though it never returns an over-cap body) passes on only the first over-cap body of a request; it reports each later one itself as a `failed` source error with the same `resource`, `limit` and `requested`, which the report records as `crl_fetch_failed` (`fetch_each_tries_the_next_point_after_an_over_allowance_body` in `engine/src/retrieval.rs`). What the envelope of a later body claims is kept without it, as for the first (CRL-062).

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - [crl-retrieval.md](crl-retrieval.md): the limits table, and no listed point disappears from the report (CRL-034's written argument).
- **Unit tests:** `an_over_allowance_body_reports_the_cap_it_hit`, `an_oversized_body_naming_its_point_is_its_only_failure`, `points_left_when_the_byte_allowance_is_spent_are_not_tried`, `the_last_refused_body_without_a_url_answers_after_the_other_rejected_bodies` and `a_held_refusal_moves_only_while_it_is_held` in `engine/src/retrieval.rs`; the named test `crl_fetch_by_certificate_a_body_over_the_size_cap_is_recorded_for_the_point_it_left` in `tests/cli/crl_fetch.rs`.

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
- **Note:** Whether a returned body counts as the source's answer by certificate (CRL-034) only decides what is asked and reported next. Removing that rule changes no verification result (checked by changing the engine: every case and named test still passed, and only CRL-034's unit test `only_a_real_crl_without_a_url_answers_by_certificate` failed), because the entries this one defers to decide acceptance.

### CRL-049: Retrieval failures are reported in a fixed order

`crl_retrieval.failures` lists the points that yielded no evidence grouped by the certificate they were asked for, in request order. Within a request: points refused before asking, the source's own failures in response order, bodies rejected on load, then the points it did not answer (after an abort, the points not tried). The first failure naming no URL is held while a listed point is still unanswered, since it may answer those points: it comes after the bodies rejected on load, recorded for each point left or, when it answers none, as it is. So is the last body naming no URL that is refused on load (over the byte allowance, not a CRL, or past the retained-CRL cap), held while a listed point is unanswered, no failure naming no URL is held and the source has not aborted (beside either it answers no point and keeps its place): it comes after the other bodies rejected on load and is recorded for each point left that no failure naming no URL, abort, answer by certificate or spent allowance accounts for (CRL-046, CRL-047, CRL-034), or, when it answers none, as it is, without a URL; an earlier such body is recorded as it is when the next one is held. A CRL of another issuer that loaded from a body naming no URL is no answer by certificate (CRL-034), so it does not keep the refusal from answering the points; its artifact shows it loaded. When the work budget ends the run while a refusal is held, the request is cut short and the refusal is recorded as it is. A whole-request error naming a listed point is recorded for every other point, in listed order, then for that one; naming no listed point (one outside the request among them, CRL-055), for every point in listed order, or once, without a URL, when the request lists none. Inside a response, a failure or body naming a URL outside the request keeps its place in response order; which URL it records and which points it answers is CRL-055's. Last, for a failed retrieval, come the points a source answering by certificate left unused, in the order those certificates were asked about.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: the references report one error and keep no list of failed points, so they have no order to follow. The report follows what happened, so a reader can replay retrieval from it without sorting: a certificate's points in the order it was asked about; within a request, what was refused before asking, then what the source said in the order it said it, then what loading its bodies showed, then what was left. A failure naming no URL is the one exception because its meaning is not known when it arrives: whether it answers the points left depends on the bodies, so it is placed where that is known. A refused body naming no URL is the other: it is no evidence (CRL-045) and no answer by certificate (CRL-034), but it is what the source returned for the certificate, so it is what each point it left yielded, and a "returned nothing" beside it would say the source gave nothing (CRL-T054; before it the body was recorded once without a URL and each point it left as `crl_fetch_failed`). The last one is held, not the first as for failures, so the bodies naming no URL keep response order among themselves; a body moves only while it is held, past bodies rejected under a URL after it, since holding it is what lets it answer the points left; whether it does (an answer by certificate or a spent allowance may decide them instead) is known only once every body is loaded, so it is held until then. A whole-request error names one point at most; the others come first, in listed order, so the point it names is last and its own entry ends the request. The same order is documented on `CrlRetrievalReport::failures` (`engine/src/domain.rs`).
- **Unit tests:** `a_whole_request_error_records_the_point_it_names_last`, `a_whole_request_error_naming_a_foreign_url_is_not_attributed_to_the_certificate`, `a_failure_or_body_naming_a_foreign_url_in_a_response_is_recorded_without_it` and `an_abort_naming_a_foreign_url_leaves_the_points_not_tried` (the order of entries naming a URL outside the request; CRL-055 lists them for what they record), `the_first_failure_without_a_url_comes_after_the_bodies_rejected_on_load`, `a_failure_without_a_url_is_recorded_as_it_is_when_every_point_was_named`, `a_refused_body_without_a_url_is_recorded_for_each_point_it_left`, `the_last_refused_body_without_a_url_answers_after_the_other_rejected_bodies`, `a_held_refusal_moves_only_while_it_is_held`, `a_refused_body_beside_a_held_failure_without_a_url_keeps_its_place`, `refused_bodies_after_an_abort_in_the_response_keep_their_place`, `a_refused_body_without_a_url_beside_an_answer_by_certificate_is_recorded_as_it_is`, `a_refused_body_without_a_url_beside_an_abort_leaves_the_points_not_tried`, `a_held_refusal_that_answers_no_point_comes_after_the_other_rejected_bodies`, `a_held_refusal_is_recorded_when_the_work_budget_ends_the_run` and `a_refused_body_without_a_url_is_recorded_as_it_is_when_no_point_is_left` in `engine/src/retrieval.rs`; the named tests `crl_fetch_by_certificate_a_body_that_is_not_a_crl_is_recorded_for_the_point_it_left`, `crl_fetch_by_certificate_a_body_over_the_size_cap_is_recorded_for_the_point_it_left` and `crl_fetch_by_certificate_a_body_past_the_retained_crl_cap_is_recorded_for_the_point_it_left` in `tests/cli/crl_fetch.rs`.

### CRL-050: Each request carries every point the certificate lists, whatever was asked before

Within CRL-033's choice of certificates, the request for a certificate carries every point it lists (each once, compared after normalization; however many, CRL-024), including a point another certificate's request carried, whether the source used it, left it unused (CRL-034) or failed it, and whatever issuer, authority key or role was asked about before. CRLs are per issuer, so another issuer's answer is not this certificate's, and fetching can still complete its path.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - OpenSSL crypto/x509/x509_vfy.c:2206-2254 (get_crl_delta; lookup_crls at :2228), called from :1444-1537 (check_cert_crl): CRLs are looked up for each certificate being checked, by its issuer name.
  - Bouncy Castle (bb81bfa7) pkix/src/main/java/org/bouncycastle/pkix/jcajce/X509RevocationChecker.java:486-487 and :596-669 (downloadCRLs): each certificate's own listed points are read and their CRLs selected by that certificate's issuer, so a point two certificates list is consulted for each.
  - Written argument: the engine judges evidence; remembering what a point yielded is a cache of fetches, which is the source's by OpenSSL's boundary (CRL-033). Leaving a point out because another certificate's request carried it would leave this certificate `revocation_unknown` whenever the source could still answer it.
- **Unit tests:** `every_certificate_of_one_issuer_is_offered_to_the_source_with_its_points`, `points_unused_by_an_answer_by_certificate_are_offered_again` and `uris_are_deduplicated_per_certificate_and_screened_for_hygiene` in `engine/src/retrieval.rs`.
- **Note:** Before CRL-T041 a point a source had used (by a body or a failure) was not offered again, and a certificate with no point left whose issuer, authority key and role were already asked about was not asked; this entry then pinned only that a certificate of an issuer not yet asked about was asked.

### CRL-051: Each certificate records what its own request yielded; reuse is the source's

A point's outcome is recorded under each certificate from what the source answered in that certificate's own request; the engine replays no earlier outcome. A source that answers a repeated point from its own memory reports it again, and it is recorded again, so each certificate's report accounts for every point it lists. A point a source answering by certificate left unused is reported as not used for the certificate it was left for (CRL-034). The built-in `HttpCrlSource` keeps each URL's outcome (compared after normalization) for one verification, except an abort: a repeat returns the same body or failure without an HTTP request or a distinct-URL slot, and a call carrying nothing new is not counted (CRL-039). A repeated body is listed as an artifact for each certificate it was returned for, and decoded, hashed and charged to the work budget each time: the engine remembers no body (beyond the issuer and times a body that did not load claims, CRL-061), so what a repeat costs is the source's to bound. The store holds its CRL once, so it adds nothing to the retained bytes (CRL-039). The built-in source returns at most 16 MiB of kept bodies again per verification (`MAX_REPLAY_BYTES`) and reports a point past that as `Denied` with `details.resource` `crl_replay_bytes`, which with its 32 MiB of network bytes keeps the bodies the engine processes within 48 MiB, inside the decode budget (512 MiB, a body charged eight times); sharing bodies is CRL-T046. A replay counts against its request's byte allowance like any body (the built-in source refuses one over the room left as a fetch would, without copying it), so near the 32 MiB cap one can be refused as `crl_response_bytes` though the store holds it (`a_replayed_body_counts_against_the_requests_allowance`): the allowance is one rule for the engine and every source. The source keeps no abort; a size failure under a request's allowance smaller than the per-body cap (`crl_response_bytes`) is kept with that allowance, so a request with no more room gets it again, reporting its own room, and one with more fetches again. Where the failures sit in the report is CRL-049's.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Bouncy Castle (bb81bfa7) pkix/src/main/java/org/bouncycastle/pkix/jcajce/CrlCache.java:43-44, :53-61 and :110: the CRLs fetched from a point are cached by URI, in the fetch helper rather than the path validator, and served to a later certificate listing it, without fetching again. A fetch that fails throws before :110 and is not cached, so Bouncy Castle tries the point again for the next certificate; the built-in source does not.
  - OpenSSL crypto/x509/x509_lu.c:978-990 (X509_STORE_CTX_get1_crls): CRLs are looked up by issuer name with no per-point outcome, so OpenSSL has nothing to compare with the per-point report. Reuse is the store's and its lookup method's, never the verifier's; the command-line tool's download callback (apps/lib/apps.c:2905-2907, crls_http_cb, as CRL-037 cites) fetches for the current certificate on each call and keeps nothing, so it fetches a point two certificates list twice. The built-in source departs from that, as Bouncy Castle's cache does.
  - Written argument: each fetch costs the built-in source a request, which only the source bounds (CRL-039), and a point that just failed is fetched again only to fail the same way within one verification; the outcome is the point's, whichever certificate listed it, so it is returned for each. Not retrying can only turn a good result into `revocation_unknown` (fail closed), never the reverse; a custom source decides its own reuse.
- **Unit tests:** `a_point_one_certificates_answer_left_unused_is_reported_as_not_used`, `a_failure_under_an_unhygienic_spelling_is_recorded_for_each_certificate_under_the_point` and `the_retained_bytes_count_what_the_store_holds_and_every_body_is_work` in `engine/src/retrieval.rs`; `a_call_with_nothing_new_to_fetch_is_not_charged_and_repeats_the_earlier_answer` in `src/crl.rs`.
- **Note:** Before CRL-T041 the engine kept each point's outcome (`Retrieval::asked`), left a used point out of later requests and recorded its failure again itself.

### CRL-052: A CRL that marks its cRLNumber critical is unusable

A CRL whose cRLNumber extension (2.5.29.20) is marked critical is unusable, as one carrying an unknown critical extension is, though its number is well formed: each rule that asks whether a CRL is usable treats it so, including whether it is set aside (CRL-012), replaced by a source (CRL-020) or clears an older listing (CRL-016, CRL-028). Its scope is still trusted: as a partition for another point it is set aside (CRL-030), so its critical cRLNumber is never what is reported for a certificate whose distribution point it does not cover. OpenSSL likewise scores such a partition below the certificate's own CRL even when that one is expired: the partition lacks CRL_SCORE_NOCRITICAL (0x100) and CRL_SCORE_SCOPE (0x080), which the certificate's own CRL has and which outweigh every other score bit (crypto/x509/x509_vfy.c:41-46, :1836-1857 get_crl_score, :1606-1625 get_crl_sk), so it reports the certificate's own CRL. Alone and in scope for the certificate, it is `invalid_crl` with `details.reason` `unknown_critical_extension`, whether or not it has nextUpdate, unless a defect checked before it is reported first: anything rssig's CRL reader rejects (CRL-056; a delta CRL is `delta_crl`), and, as for such a CRL, a signature that fails or cannot be verified (CRL-003), an issuer without cRLSign (CRL-015), a malformed authorityKeyIdentifier, or a point-scoped CRL for a certificate that lists no points (CRL-009). Alone, a listing in it is therefore no definite revocation: it is that replaceable `invalid_crl`, and with retrieval the issuer's newer usable CRL that leaves the certificate out decides, as it would beside any older listing (CRL-016); without such a CRL the result still rejects. Beside a usable CRL its current, covering listing still counts, as any authenticated listing does whatever else is wrong with its CRL (decided in PR #60, as CRL-005 states for a malformed authorityKeyIdentifier). The reason is `unknown_critical_extension`, not `invalid_crl_number`: the defect is the critical flag, which both references report as an unhandled critical extension, while `invalid_crl_number` stays the reader's rejection of a number that is malformed or longer than 20 octets (CRL-057).

- **Status:** Decided
- **Decided by:** owner, PR #130 (answered 2026-12-01: keep the CRL replaceable, so a source's newer usable CRL may clear its listing); references agree (OpenSSL, Bouncy Castle; OpenSSL 3.0.13 run as a maintenance step)
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 5.2.3: "CRL issuers conforming to this profile MUST include this extension in all CRLs and MUST mark this extension as non-critical."
  - OpenSSL crypto/x509/x_crl.c:295-310 (crl_cb): of the critical CRL extensions only issuingDistributionPoint, authorityKeyIdentifier and deltaCRLIndicator are handled; any other, cRLNumber included, sets EXFLAG_CRITICAL. crypto/x509/x509_vfy.c:1836-1837 (get_crl_score) then withholds CRL_SCORE_NOCRITICAL, so the CRL scores below CRL_SCORE_VALID (:45-46, :1647) and the store is looked up (:2228); cert_crl (:2337-2339) fails it with X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION before reading its entries.
  - OpenSSL 3.0.13, `openssl verify -crl_check_all -attime 1800000000` of the test publisher certificate under `root.der`: with `crl-root-critical-crl-number.crl` alone, "error 36 at 0 depth lookup: unhandled critical CRL extension"; beside `good.crl`, OK.
  - Bouncy Castle prov/src/main/java/org/bouncycastle/jce/provider/CertPathValidatorUtilities.java:1458-1487 (checkCRLCriticalExtensions) and prov/src/main/java/org/bouncycastle/jcajce/provider/asymmetric/x509/X509CRLImpl.java:82-107 (hasUnsupportedCriticalExtension): only issuingDistributionPoint and deltaCRLIndicator may be critical. RFC3280CertPathUtilities.java:1625-1626 (checkCRL) throws "CRL contains unsupported critical extensions." and the next CRL is tried (:1718).
  - webpki 0.103.16 src/crl/types.rs:271-293 (remember_extension) reads the cRLNumber whatever its critical flag, as rssig's CRL reader, matched against it, does (CRL-056), so the reader alone admits the CRL; the rule is rssig's own check, after the reader's.
- **Unit tests:** `a_crl_marking_its_crl_number_critical_is_unusable` in `engine/src/trust.rs`.
- **Note:** Found by the x509-limbo case `crl::crlnumber-critical`. Before CRL-T063 rssig used such a CRL as usable: alone it verified, a newer one that did not list the certificate cleared an older listing, and one that listed the certificate revoked it definitely, so no source was asked. That last change is the only one that can accept what was rejected (with `--fetch-crls`, when a source returns a newer usable CRL), which the owner approved. A critical authorityKeyIdentifier on a CRL is still accepted, as OpenSSL and webpki do and Bouncy Castle does not (CRL-T066). CRL entry extensions are not covered: a critical reasonCode or invalidityDate on an entry is still accepted, as webpki does (CRL-T067).

### CRL-053: A root key signs usable CRLs only when every configured root for it permits cRLSign

Several configured roots may carry one name and key with different KeyUsage, and different name constraints or spellings of the name, which make them separate anchors to rssig's path builder (PATH-012) but leave one key and one CRL issuer (names compare as CRL-041 compares a CRL's issuer). A CRL signed by that key is usable under CRL-015 only when every one of those roots permits cRLSign (has no KeyUsage, or one that includes cRLSign), whichever order they were configured in and whichever of them the path ends at: one whose KeyUsage omits cRLSign forbids it, beside any other. A root whose KeyUsage does not decode cannot show cRLSign, so it forbids them too. The CRL is then `invalid_key_usage` at `revocation`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written argument (PR #135, decided without asking under CRL-015): every configured root for the anchor is a trusted statement about the same key, and one that withholds cRLSign is a restriction the owner's CRL-015 says to honour; letting another root override it would loosen that Decided rule, and taking the first root would make the result depend on load order. Requiring all of them fails closed (AGENTS.md, "Fail closed"), and it means a root reported for the path (PATH-012) always permits the CRL that was used. Name constraints restrict names, not the key, and another spelling of the name names the same CRL issuer, so neither splits the roots here. Whether any or every matching root should count for a configured root's other defects is the owner's question in PATH-T016; this entry rejects the most until it is answered.
  - OpenSSL has no equivalent: crypto/x509/x509_vfy.c:2292 (check_crl) reads the KeyUsage of the one root certificate its chain holds, chosen during path building; it never compares several. A KeyUsage it cannot parse sets EXFLAG_INVALID and not EXFLAG_KUSAGE (crypto/x509/v3_purp.c:710-711), so check_crl's own test passes, but the invalid certificate fails as a path certificate (PATH-013, Note); rssig does not judge a root's extensions as path rules (PATH-011, PATH-T016), so it fails the CRL instead.
  - Bouncy Castle e03fee0b RFC3280CertPathUtilities.java:417-490 (processCRLF) collects every candidate CRL-signing certificate for the issuer and :516-541 uses the CRL if it verifies under the key of any candidate that permits cRLSign, which accepts more than this entry; by default it also rejects a candidate with no KeyUsage (the option C the owner declined in CRL-015). rssig rejects more than Bouncy Castle here, by the argument above.
- **Unit tests:** `a_root_whose_key_usage_does_not_decode_issues_no_usable_crl` in `engine/src/tests/certificate_paths.rs`.
- **Note:** A path to a root whose keyUsage does not decode still fails as PATH-T016 keeps it when revocation is off. How the failure names such a root is CRL-054.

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

Which `url` and `final_url` a retrieval failure or artifact records when it names a URL outside the request, names a point by a withheld spelling, or a body names none; a returned redirect target that fails screening is withheld, which, apart from the `fetch_each` rule below, no entry pins yet (CRL-T073). A failure or body naming a URL that normalizes to one of the request's points but fails screening (a leading or trailing space or C0 control character, U+0000 to U+001F, or a tab, line feed or carriage return anywhere, all of which the WHATWG URL parser drops; in the path, query or fragment, a space or other C0 control inside, DEL, a C1 control or other whitespace, such as a no-break space, is percent-encoded instead, so a spelling with it is outside the request unless a point is listed with that encoding, which it then names as a withheld spelling; in the host such a character makes the URL fail to parse, which also puts it outside the request) names that point: it answers it as the source's own spelling would, and its entry, and a body's artifact, are recorded under the point as listed, never under the spelling given; a body's rejection is an entry about points (CRL-024), and, like any entry under a point, one after another entry for that point for the same certificate is a repeat and is not listed again, as for any spelling of the point (the report keeps one failure entry per certificate and URL, except a source's first abort, which is always listed; the body's artifact is still listed). A redirect target the source reports that is a withheld spelling of the body's own point is no redirect: `final_url` is recorded as `url` is. A withheld target naming another listed point is withheld like any target that fails screening (CRL-T073, CRL-T075), and a clean respelling of the body's own point is kept as given (CRL-T082). This holds inside a response, for a whole-request error and for the abort of a response past the entry bound. Inside a response, a failure or body naming a URL outside the request (one no point it carries normalizes to, credentials included) is recorded without that URL (a body without its redirect target too) and answers no point: the points left keep their own entries, and a failure naming one is not taken as naming no URL, so it is never the held failure naming no URL (CRL-049). Each is recorded, a repeat of one such URL too (the report no longer shows the URL, so dropping a repeat would hide it; CRL-024 bounds and counts them), and an abort under one names no point, so it leaves the points not tried, as one naming no URL does (CRL-047). Such a body is no answer by certificate (CRL-034). A whole-request error naming a URL outside the request names no listed point, so it stands for the whole request, recorded as CRL-049 says. `fetch_each` records each answer under the point it fetched for, as listed, whatever `url` its closure set: another one on a body becomes its `final_url` when the closure set no `final_url`, the URL passes screening and it does not normalize to the point (otherwise it is dropped), and one on a failure is replaced. A body naming no URL is recorded without a redirect target the source reported for it, whatever URL that names, one of the request's points too, and that URL never becomes the body's own. Where each entry sits in `crl_retrieval.failures` is CRL-049's; which URLs are screened out before a source sees them is CRL-038's.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: the references report one error and keep no per-point report, so they record no URL to attribute. A URL outside the request is not a point the certificate lists, so it is never recorded under it (CRL-T049; before it a response's entry kept the foreign URL, and a second entry under the same URL was deduplicated away). A failure naming one says nothing about a listed point, so it is not credited to one; a whole-request error naming one differs because it is the request's only outcome, so it must stand for the points. A body naming one still named a URL, so, like any body naming a URL, it is no answer by certificate (how its entry is bounded is CRL-024's). `fetch_each` records each answer under the point it fetched for, so a source built on it never names one. A redirect target, or a mirror the source chose, is where a URL the source named led, so a body naming no URL has none to record; a mirror a source looking up by certificate or issuer used is any URL, outside the request as often as not, and the report records only URLs about the request's points (CRL-T058; before it any target fit to record was kept, so an artifact could carry a URL outside the request though the body answered no point). For such a body, a target that is one of the request's points is withheld too: kept, it would show a body naming no URL as that point's answer beside the point's own entry (returned nothing, or not used by a source answering by certificate), and taken as the body's URL it would make the body that point's answer and no answer by certificate, which changes what answers the points, not only the report.
  - Written argument (CRL-T057): a spelling that normalizes to a listed point answers that point, as the engine matches a source's URL to the listed point it equals once both are normalized as URLs (docs/crl-retrieval.md; the case `crl-026-a-failure-naming-the-point-by-its-normalized-url-is-recorded-for-it`, which CRL-T080 moves under this entry, pins it for a clean spelling), so it is that point's outcome and its entry belongs to the point. The spelling as given carries whitespace or control characters, which hygiene screening keeps out of what is passed on and reported (CRL-023), while the point as listed passed that screening before the source saw it, so recording the listed spelling shows the point without repeating what screening withheld. Before CRL-T057 such an entry was recorded without a URL: the point, answered, got no entry of its own, and a rejected body was counted among the engine's entries about no point, though a body under a URL outside the request is about points. A spelling with credentials is no spelling of a listed point (a listed point with credentials is never offered), so it stays outside the request. What is recorded changes; which points are answered, and so every verification result, does not.
- **Unit tests:** `a_whole_request_error_naming_a_foreign_url_is_not_attributed_to_the_certificate`, `a_failure_or_body_naming_a_foreign_url_in_a_response_is_recorded_without_it`, `a_body_naming_no_url_is_recorded_without_its_redirect_target`, `an_abort_naming_a_foreign_url_leaves_the_points_not_tried`, `a_credentialed_spelling_of_a_point_is_outside_the_request`, `a_failure_naming_a_point_by_a_withheld_spelling_is_recorded_under_the_point_as_listed`, `a_rejected_body_naming_a_point_by_a_withheld_spelling_is_recorded_under_the_point_as_listed`, `an_entry_naming_a_point_by_a_withheld_spelling_after_the_points_own_entry_is_a_repeat`, `a_spelling_the_url_parser_percent_encodes_names_only_a_point_listed_encoded`, `a_failure_under_an_unhygienic_spelling_is_recorded_for_each_certificate_under_the_point`, `a_rejected_body_under_an_unhygienic_spelling_keeps_its_point`, `every_failure_and_rejected_body_under_one_foreign_url_is_recorded`, `an_abort_naming_a_foreign_url_in_a_response_past_the_entry_bound_is_recorded_without_it` and `fetch_each_records_every_answer_under_the_point_it_was_fetched_for` in `engine/src/retrieval.rs`; the named tests `crl_fetch_by_certificate_a_body_is_recorded_without_its_redirect_target`, `crl_fetch_by_certificate_a_body_naming_the_point_by_a_withheld_spelling_is_recorded_under_it` and `crl_fetch_by_certificate_a_failure_naming_the_point_by_a_withheld_spelling_is_recorded_under_it` in `tests/cli/crl_fetch.rs`.
- **Note:** the cases `crl-055-a-failure-naming-the-point-by-a-withheld-spelling-is-recorded-under-it-as-listed` and `crl-055-a-body-naming-the-point-by-a-withheld-spelling-is-recorded-under-it-as-listed` pin the withheld spelling (`specification_a_point_named_by_a_withheld_spelling_fails_screening` in `tests/spec.rs` keeps their spellings screened out), and `crl-026-a-failure-naming-the-point-by-its-normalized-url-is-recorded-for-it`, which names CRL-026 until CRL-T080 moves it here, pins a clean spelling kept as the source gave it; no case pins the rest yet: a scripted answer cannot name a URL outside the request (CRL-T059) or report a redirect target (CRL-T064). No unit test yet guards the two conditions of the `fetch_each` rule, a spelling of the point and a URL unfit to record (CRL-T074).

### CRL-056: A CRL is usable only if rssig's CRL reader admits it

Apart from rssig's own CRL rules (its signature, issuer, scope, time and entries, and CRL-052), a CRL is usable only if rssig's CRL reader (`engine/src/trust/rssig_crl.rs`) admits it; a CRL without nextUpdate is read as a byte-identical re-encoding with a stand-in nextUpdate, and one that does not re-encode to its own bytes, or whose stand-in copy does not encode (der 0.7 encodes at most 2^28 - 1 octets; no verification reaches this, CRL-057), is not judged and is unusable (CRL-057). The reader admits exactly the CRLs webpki 0.103.16's `BorrowedCertRevocationList::from_der` and `to_owned` admit, every entry read, its departures from RFC 5280 included, except a CRL or entry that repeats an extension (CRL-060) (a role-only partition, an issuingDistributionPoint naming no point, is CRL-025's; CRL-T095 merges the two): the DER webpki reads (one-octet tags, shortest lengths of at most four octets, values under 65,535 octets except the CRL, its tbsCertList and its list of entries, which may be up to 2^32 - 2), version v2 only, the signature AlgorithmIdentifier equal inside and outside, thisUpdate and nextUpdate read as a certificate's times are, crlExtensions present with at least one extension; a cRLNumber that is a nonnegative INTEGER of at most 20 octets, no deltaCRLIndicator, one issuingDistributionPoint at most, which must name a fullName point and set neither onlySomeReasons, indirectCRL nor onlyContainsAttributeCerts (only its first SEQUENCE read), and no other critical extension, authorityKeyIdentifier and cRLNumber excepted; in each entry an INTEGER serial, a revocationDate, a reasonCode RFC 5280 defines and an invalidityDate at most once each, no certificateIssuer and no other critical extension.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - webpki 0.103.16 src/crl/types.rs:327-453 (`BorrowedCertRevocationList::from_der`), :249-269 (`to_owned`, every entry read), :271-313 (CRL extensions), :473-567 (`IssuingDistributionPoint::from_der`), :730-829 (entries and their extensions), :874-906 (reasonCode: one ENUMERATED octet, the values); src/der.rs (lengths and limits, `nonnegative_integer`, `bit_string_flags`), src/x509.rs (`Extension::from_der`, `set_extension_once`, `remember_extension`), src/time.rs (`UnixTime::from_der`), src/signed_data.rs:119-137 (`SignedData::from_der`). rssig's reader was matched against it (CRL-T093): a test-only differential reads every CRL a test, the x509-limbo run and the NIST PKITS run read with both and panics on any difference but the predicted differences (CRL-T094, CRL-057; CRL-060), and the `compare_crls` fuzz target does the same on raw octets.
  - RFC 5280 sections 5.1, 5.2 and 5.3: the profile the reader's rules come from, where webpki follows it; its departures are listed in the Note.
  - Before CRL-T093 webpki's own parse decided this in production (CRL-T083, `webpki_crl.rs`); the reader changed no result.
- **Unit tests:** `each_rule_reads_as_webpki_reads_it`, `the_crl_and_its_entries_may_be_large_and_nothing_else_may`, `each_reading_is_reachable`, `a_crl_without_next_update_that_does_not_reencode_is_not_judged`, `a_stand_in_that_does_not_encode_is_not_judged` and `a_crl_too_large_for_its_stand_in_is_not_judged_for_that` in `engine/src/trust/rssig_crl/tests.rs`.
- **Note:** OpenSSL and Bouncy Castle have not been compared rule by rule (CRL-T096); the departures known from RFC 5280 or the references each have a task: a CRL without cRLNumber is admitted (CRL-T090), a repeated field of the issuingDistributionPoint's own SEQUENCE is admitted (CRL-T104), a critical authorityKeyIdentifier (CRL-T066) or critical reasonCode or invalidityDate (CRL-T067) is admitted, a delta CRL is rejected (CRL-T079), and a serial listed twice is admitted (CRL-T091).

### CRL-057: A CRL the reader rejects is `invalid_crl` with the reader's reason and name

A CRL rssig's CRL reader rejects (CRL-056), where that rejection is what is reported, is `invalid_crl` at `revocation` with `details.reason` naming the defect (`unknown_critical_extension`, `delta_crl`, `indirect_crl`, `issuing_distribution_point`, `crl_version`, `malformed_extensions`, `revocation_reasons_partitioning`, `revocation_reason`, `invalid_crl_number`, or `unsupported_or_malformed` for any other) and the message `unsupported or malformed CRL: <defect in words>` (such as `the CRL is a delta CRL`, `the CRL is not version 2` or `trailing data after a revoked certificate entry`), never Rust `Debug` text. A defect the reader names under `unsupported_or_malformed` (not a CRL without nextUpdate that could not be judged, which has only its message) also has `details.failure`: `bad_der`, `bad_der_time`, `repeated_extension`, `invalid_serial_number`, `signature_algorithm_mismatch` or `trailing_data`, the last with `details.structure` naming what the trailing octets follow (`crl`, `crl_extension`, `issuing_distribution_point`, `reason_code`, `revoked_certificate_entry`, `entry_extension`, `bit_string`, `bool` or `time`). The reader reports the first defect in webpki's order: the CRL's own fields, then its issuingDistributionPoint, then octets after the CRL, then each entry in turn; a repeated extension (CRL-060) is reported where the second occurrence is read, so it comes before the defects that webpki reports later (such as an issuingDistributionPoint it rejects or a defect of a later entry), and as `repeated_extension` whichever extension it is. A CRL without nextUpdate that is not judged (CRL-056) is `invalid_crl` with `details.reason` `unsupported_or_malformed` and a message for its cause: `CRL without nextUpdate does not re-encode to its own bytes, so it cannot be judged`, or, when it re-encodes but its copy with a stand-in nextUpdate does not encode, `CRL without nextUpdate cannot be judged: its copy with a stand-in nextUpdate does not encode as DER, which the verification's size limits should prevent` (CRL-T094; before it, both causes had the first message, false for the second). No verification reaches the second: only a CRL within 16 octets of the 2^28 - 1 octets der 0.7 encodes (14 for a UTCTime thisUpdate) has such a copy, and the verification budget (a loaded CRL is charged eight times its length against 512 MiB of decoded bytes before any CRL is read) and the 8 MiB retrieval cap refuse it first; it fails closed all the same.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - webpki 0.103.16 src/error.rs (`Error`, `DerTypeId`): the defects; src/crl/types.rs:327-453 and :249-269: the order. The reasons are those `main` reported before CRL-T083 (`crl_rejection_reason`).
  - Written choice (LIB-T021): until it the message was webpki's error printed with `Debug` (`unsupported or malformed CRL: UnsupportedDeltaCrl`, `TrailingData(RevokedCertEntry)`), kept by CRL-T093 so that change moved no diagnostic. The words are rssig's, `details.failure` and `details.structure` are new, and `details.reason` and the code do not change; the CRL differential compares the two readers' defects as typed values, and `webpki_crl.rs` maps webpki's errors to them.
  - Written choice (CRL-T094): the two causes of a CRL going unjudged are told apart in the message only; the reason stays `unsupported_or_malformed`, as for any malformed CRL, and the verdict (unusable, replaceable) is the same. webpki has no stand-in copy to read, so the CRL differential treats the second as a predicted difference (`crl_differential::PredictedDifference`) and predicts webpki's report of the CRL's own octets. No verification reaches it (`stand_in_overflow_is_out_of_reach` fails if one does), so no `tests/cases.json` case can, and the message says the case should not happen rather than describe a CRL a user could hand rssig; a unit test reaches it from a real CRL.
- **Unit tests:** `each_defect_keeps_its_reason_and_says_it_in_words` and `every_trailing_data_structure_is_described` in `engine/src/trust/crl_reading.rs`, `each_fault_is_named_as_webpki_names_it` and `each_rule_reads_as_webpki_reads_it` in `engine/src/trust/rssig_crl/tests.rs`, `each_webpki_error_keeps_its_reason_and_says_it_in_words` in `engine/src/trust/webpki_crl/tests.rs`, `each_unjudged_cause_has_its_own_message` in `engine/src/trust/crl_reading.rs`, `a_crl_whose_stand_in_does_not_encode_is_reported_as_such`, `stand_in_overflow_is_out_of_reach` and `a_crl_that_does_not_reencode_to_its_bytes_is_not_judged` in `engine/src/trust.rs`.

### CRL-058: Among equally new usable CRLs, one that does not name the issuer's key decides

Usable CRLs of one issuer with the same thisUpdate are equally new, and which of them decides must not depend on the order they were loaded in (`--crl` arguments, or what a source returned). Among them, a CRL whose authorityKeyIdentifier does not name the issuer's key (it names none, or names a key this issuer cannot match) decides before one that does. On a self-issued rollover path this means that when any equally new usable CRL of either key names no key, the deciding CRL for that key does not name it and the path is `certificate_chain_invalid` (`ambiguous_issuer_keys`, CRL-008) in every order of the CRLs; it is accepted only when every equally new usable CRL of each key names that key, as in CRL-007's cases with CRLs, where each key has one CRL and it names the key. CRL-007 does not cover a key with an equally new CRL that does not name it; CRL-058 decides that case on the fail-closed side CRL-008 chose. Before, the first loaded decided, so the same CRLs verified in one order and were rejected in the other. The rule never accepts what any order rejected before; it rejects in both what one order accepted.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - OpenSSL 3a3f1356 crypto/x509/x509_vfy.c:1801-1861 (get_crl_score), :1863-1919 (crl_akid_check, matching_crl_issuer_and_akid): a CRL that names the issuer's key and one that names none both get CRL_SCORE_AKID (X509_check_akid passes without an authorityKeyIdentifier), so they score alike; :1592-1650 (get_crl_sk, tie at :1614-1626): of equal score the newer lastUpdate wins and on equal lastUpdate the first in the list is kept. The list is ctx->crls in the order given and, only when none of them scores at least CRL_SCORE_VALID, the store's CRLs for the issuer name (x509_vfy.c:2220-2234, get_crl_delta; x509_lu.c:978-1010, X509_STORE_CTX_get1_crls); the store is sorted by x509_object_cmp (x509_lu.c:163-183), which compares CRLs by issuer name alone (x509_cmp.c:85-88, X509_CRL_cmp), so CRLs of one issuer sort as equals and their order is not defined by their content. OpenSSL has no content rule for the tie. Read, not run: for the cases that pin this entry, every CRL of one key verifies under it, and the CRL that names no key and the one that names the key score alike, so in both orders of those cases OpenSSL takes the first of each tie and accepts; with the unidentified CRL loaded before the root's identified one it picks a CRL that fails its signature check and rejects, as CRL-008 records.
  - Bouncy Castle e03fee0b prov/src/main/java/org/bouncycastle/jce/provider/PKIXCRLUtil.java:22-46 (findCRLs gathers CRLs in a `HashSet`) and RFC3280CertPathUtilities.java:1617-1623 (checkCRL iterates it until a CRL covers every reason): the first in the set's iteration order decides. That order follows the hash of each CRL's encoding, so it is arbitrary and not a preference the library states; it accepts the cases that pin this entry, since a CRL that fails its signature check is skipped (:1716-1721, as CRL-008 records).
  - Written argument: neither reference chooses by content, so rssig must choose, and chooses the fail-closed side CRL-008 chose for CRLs that name no key (PR #60, BoringSSL as the tiebreaker): a rollover path is accepted only when no equally new usable CRL leaves the key unidentified, so a CRL that does not name the key can never be hidden behind one that does by loading it second.
- **Unit tests:** `the_tie_prefers_no_key_then_no_next_update_before_the_smaller_bytes` in `engine/src/trust.rs`; cases `crl-058-rollover-with-an-unidentified-crl-tied-with-an-identified-one-is-rejected` and `crl-058-the-unidentified-crl-decides-though-it-is-the-larger-encoding`, each with a `-reversed` twin, the second where the CRL that names no key (`path-rollover-padded.crl`) is the larger encoding, so a byte order alone fails them.
- **Note:** decided without asking (AGENTS.md "Pre-1.0 flow" item 2, CRL-T101, a departure from references that reject less): the rule makes rssig reject in the order where it used to accept, and never the reverse, so no acceptance is loosened. For the pinned cases OpenSSL and Bouncy Castle accept in both orders (Sources), so rssig is stricter than both there, on CRL-008's fail-closed grounds, extended here: with a CRL that names no key beside the identified one, which CRL decides was the loader's choice, and an unidentified CRL must not be hidden behind an identified one. Choosing the CRL that names the key (OpenSSL's `CRL_SCORE_AKID` scoring would allow it) would have accepted in both orders; that loosens CRL-008's reading of "ambiguous" and was not taken without the owner. CRL-059 orders what CRL-058 leaves tied.

### CRL-059: Among equally new usable CRLs that agree on the issuer's key, the one without nextUpdate, then the smallest, decides

When equally new usable CRLs (CRL-058) are alike in whether they name the issuer's key, the one without nextUpdate decides, and among those that remain the one whose DER encoding is the smallest byte string. This CRL is the one `trust.revocation.decided_without_next_update` names (CRL-002). Of equally new current, covering listings, the CRL a revocation error's `details.crl` names, and the one named when none of them revokes (every one a removeFromCRL listing beside another usable CRL), is the one with the smallest encoding alone, whatever its nextUpdate: listings are compared among CRLs that need not be usable, and the nextUpdate preference serves only the `decided_without_next_update` report. A listing in the deciding CRL's own place is therefore named in every order of the CRLs. The error a certificate with no usable CRL reports (`details.crl` of `crl_expired`, `invalid_crl` and the like) names, of the CRLs whose failures rank equally (the rank that decides which failure is reported), the one with the smallest encoding alone, in every order of the CRLs (CRL-T102); the failure reported is that CRL's own, so when equally ranked CRLs fail for different reasons (`details.reason`, message and the failure's other details) those are the named CRL's, whatever the order. A higher ranked failure still decides before a smaller CRL.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL 3a3f1356 crypto/x509/x509_vfy.c:1614-1626 and Bouncy Castle e03fee0b RFC3280CertPathUtilities.java:1617-1623: as CRL-058, a tie is settled by list or set order, which is not a content rule; neither reference reports which CRL decided.
  - Written argument: a CRL without nextUpdate is preferred because the member exists to show where a result relied on a CRL that never expires (CRL-002); when an expiring CRL decides equally well, naming the one that never expires reports the reliance rather than hiding it. The byte order is arbitrary but total, so any two CRLs differ and the report never depends on load order. Which one is named does not change the status: the CRLs are equally new, and the revocation listings of all of them are counted in either case (CRL-016).
- **Unit tests:** `equally_new_crls_are_chosen_by_content_not_by_order`, `the_tie_prefers_no_key_then_no_next_update_before_the_smaller_bytes` and `equally_new_remove_from_crl_listings_name_the_smallest` and `the_error_of_a_certificate_with_no_usable_crl_names_the_smallest` in `engine/src/trust.rs`; cases `crl-059-tied-crls-report-the-one-without-next-update` and `crl-059-the-crl-without-next-update-is-named-though-it-is-the-larger-encoding` (`crl-root-no-next-update-padded.crl` is larger than `good.crl`, so a byte order alone fails it), and one pair of cases for each rank of unusable CRL, each with a `-reversed` twin, in which the CRL with the smaller encoding is loaded first in one order and second in the other: `crl-059-expired-crls-name-the-smallest` (`expired.crl`), `crl-059-not-yet-valid-crls-name-the-smallest` (`bad-crl-not-yet-valid.crl`), `crl-059-unusable-crls-of-one-rank-name-the-smallest-with-its-reason` (`crl-root-malformed-aki.crl`, its reason beside another reason of the rank), `crl-059-unsupported-signature-crls-name-the-smallest` (`crl-root-unsupported-signature-algorithm.crl`), `crl-059-crls-of-an-issuer-without-crl-sign-name-the-smallest` (`path-root.crl`) and `crl-059-forged-crls-name-the-smallest` (`forged.crl`). `every_failure_rank_has_a_case_naming_the_smallest_crl_in_both_orders` in `engine/src/trust.rs` fails when a rank constant is added, removed or moved without its pair (CRL-T107), and `crl_059_each_named_crl_of_a_rank_is_the_smaller_of_a_real_tie` in `tests/cli/crl_applicability.rs` when a case's pair, its named CRL or its tie stops holding (a fixture stops being the smaller one, or fails differently from its partner). The ranks share one code path (`fail` in `engine/src/trust.rs`); the certificate-points failure of `UNUSABLE` and the other failures of `REPLACEABLE` have no pair of their own, as the rank is what the path compares.
### CRL-060: A CRL that repeats an extension is unusable

A CRL whose `crlExtensions` list has two extensions with the same extnID, or one of whose entries has two entry extensions with the same extnID, is unusable, whatever the extension, its value and its critical flag: rssig's CRL reader (CRL-056) rejects it at the second occurrence, in the order it reads, as `invalid_crl` at `revocation` with `details.reason` `unsupported_or_malformed` and `details.failure` `repeated_extension` (CRL-057). The extnIDs are compared as the octets of their encoding, so an OID written in a non-shortest form is another id to the reader (CRL-T105). This is the one rule in which the reader rejects more than webpki 0.103.16 does: webpki refuses a repeated issuingDistributionPoint, reasonCode or invalidityDate (CRL-056) and reads past a repeated cRLNumber, authorityKeyIdentifier or extension it does not know (rssig used the first authorityKeyIdentifier). Such a CRL is judged as any CRL the reader rejects (CRL-057): alone it is `invalid_crl`, which a source's CRL can replace (CRL-020), so a certificate such a CRL lists is no longer definitely revoked: with `--fetch-crls` a source's newer usable CRL that omits it decides and the file verifies, which it did not before; beside a usable CRL at least as old, its listing still counts (PR #60), as for any rejected CRL. A repeated authorityKeyIdentifier is still read, first occurrence only, to attribute the CRL before the reader's rejection is reported (CRL-T106).

- **Status:** Decided
- **Decided by:** owner, PR #210
- **Pins:** acceptance
- **Sources:**
  - Owner's answer (2026-12-09, in the Claude conversation, on PR #210): a CRL that repeats an extension is unusable like CRL-052's, and a newer valid CA-signed CRL decides, including the consequence above that something definitely revoked before can now verify.
  - RFC 5280 section 4.2: "A certificate MUST NOT include more than one instance of a particular extension." Sections 5.1.2.7 and 5.3 give a CRL and its entries the same `Extensions` type (Appendix A.1, `SEQUENCE SIZE (1..MAX) OF Extension`) and do not restate the rule, so applying it to CRLs follows the references below.
  - OpenSSL 3a3f1356 crypto/x509/x_crl.c:252-262 (`crl_cb`, issuingDistributionPoint), :271-276 (cRLNumber) and :277-282 (deltaCRLIndicator): `X509_CRL_get_ext_d2i` returns NULL with `crit` -2 for a repeated extension (crypto/x509/v3_lib.c:228-232, `X509V3_get_d2i`), so the CRL fails to decode; :265-269 (authorityKeyIdentifier) sets `EXFLAG_INVALID`, and in an entry :129-131 (certificateIssuer) and :165-167 (reasonCode) do, which crypto/x509/x509_vfy.c never reads for a CRL (CRL-005). OpenSSL looks up no other extension, so a repeat of one it does not know goes unnoticed.
  - Bouncy Castle bc-java e03fee0b core/src/main/java/org/bouncycastle/asn1/x509/Extensions.java:121-145 (`parse`, :132-140): a second extension with the same extnID throws "repeated extension found", for any extension, unless the system property `org.bouncycastle.x509.ignore_repeated_extensions` is set; `TBSCertList.java:218` reads the CRL's extensions through it when the CRL is decoded and `:85-92` an entry's when they are first asked for.
  - webpki 0.103.16 src/crl/types.rs:271-313 (`remember_extension`): cRLNumber is read and dropped, authorityKeyIdentifier is not read, and an unknown non-critical extension is ignored, each as often as it occurs; only issuingDistributionPoint goes through `set_extension_once` (src/x509.rs:49-62).
  - Written choice (the agent's, under Pre-1.0 item 2): the references that look at a repeat reject or mark invalid every one they examine, so rssig fails closed on any, including one OpenSSL would not notice, as Bouncy Castle does and as rssig does for a path certificate (PATH-014); an issuer that repeats an extension has made a CRL that a verifier cannot read one way. The check sits in the reader, with the other rejections, so the CRL differential (CRL-056) sees it as a typed predicted difference (`crl_differential::PredictedDifference::RepeatedExtension`) and the cross-check, which is handed only CRLs the reader admits, never meets such a CRL. A repeated field of the issuingDistributionPoint's own SEQUENCE is not an extension repeat and is admitted as webpki admits it (CRL-T104).
- **Unit tests:** `a_repeated_extension_is_rejected_in_a_crl_and_in_an_entry`, `webpki_admits_what_the_repeat_rule_rejects` and `a_repeat_is_found_among_many_extensions` in `engine/src/trust/rssig_crl/tests.rs`; `a_repeat_webpki_admits_is_a_predicted_difference`, `a_repeat_in_an_entry_or_of_an_unknown_extension_is_predicted`, `a_planted_unpredicted_reading_of_a_repeat_panics`, `a_planted_wrong_prediction_of_a_repeat_panics` and `a_planted_other_reading_of_a_repeat_panics` in `engine/src/trust/crl_differential/tests.rs`; `crl_060_a_crl_that_repeats_an_extension_is_unusable` in `tests/cli/crl_applicability.rs`; `crl_060_a_source_replaces_a_crl_that_repeats_an_extension_and_lists_the_signer` in `tests/cli/crl_fetch.rs`.

### CRL-061: A retrieved body that does not load leaves its issuer's status unknown unless a newer CRL decides

Every retrieved body is one of three things to the verdict (a body rssig drops unread is class 3's by CRL-062); the detailed codes stay in `crl_retrieval.failures` (CRL-049, CRL-057) and only the class acts. A body that is not loaded is classed once, where it fails to load or the cap drops it (`Evidence` in `engine/src/retrieval.rs`, which reads the envelope to tell classes 2 and 3 apart):

1. **Loaded:** a CRL added to the store, evaluated as any CRL is.
2. **No evidence:** a source's own failure (timeout, refusal, HTTP error, every `source_error` kind: it reaches the engine as a failure, never as a body), and a body that is no CRL envelope (an HTML page, a truncated file, a certificate) or claims another issuer than the certificate asked about. No effect: other usable CRLs decide, and with none the status is unknown as before (CRL-026).
3. **Unusable issuer evidence:** a body that is not loaded though it may be a CRL of the certificate's issuer: it does not load (`invalid_crl`, "decoding retrieved CRL": a padded OID, PATH-033, a valid DER OID const-oid refuses, any other refusal of the loader), or rssig's own retained-CRL cap dropped it (LIMIT-T004, `retrieval_crl_artifacts`). When it holds a CRL envelope that claims the issuer of the certificate the request was about, the verification treats it as a CRL of that issuer whose listing cannot be read: for each certificate of that issuer whose deciding usable CRL is not **newer** than it, the status is unknown (`revocation_unknown`, the certificate named under `certificates_without_crl`, as with no CRL), where a usable CRL of the issuer alone decided it good before.

A CRL envelope is a SEQUENCE of tbsCertList, signatureAlgorithm and signature whose tbsCertList has, after an optional version and the signature AlgorithmIdentifier, an issuer Name and then a time (a v1 certificate, whose validity is a SEQUENCE there, is none). It is read without decoding the CRL (nothing is verified, and only its times are decoded), so a body the loader refuses for its OIDs or its framing is read all the same: every `X509 CRL` PEM block wherever it stands (after other text, after a block that does not decode or another label, whatever the width of its lines, which the loader wants to be 64, their endings, RFC 1421 header lines and bits of the last base64 character that no octet uses, which OpenSSL and Bouncy Castle ignore and the loader refuses: CRL-T114), and, when the body has none or starts with the DER SEQUENCE tag (a DER CRL may hold the header's bytes or be followed by PEM), the body as one DER block with its leading white space and trailing octets ignored. A block whose exact DER the store already holds is not read again, and a marker kept for a block goes when that very CRL loads from another body (a marker holds the SHA-256 of each block it stands for, up to 64, and goes when all have loaded), so a CRL that decided keeps its decision whichever body came first. Its lengths are read as OpenSSL and Bouncy Castle read them, not as DER (CRL-T113): in the short or the long form with leading zero octets or a long form for a short value, or indefinite on a constructed element and ended by `00 00`, on the outer SEQUENCE, the tbsCertList, each of its fields (revokedCertificates and the extensions included) and every element of the issuer Name, at most 16 levels of indefinite elements deep and at most 16,384 elements in the outer SEQUENCE and the tbsCertList (the bound of the strict reader of the envelope), a constructed signature BIT STRING being read as the references read it. The issuer Name is claimed as written and, when re-writing its lengths in minimal DER (down to 16 levels, for a Name of at most 8 KiB and 256 elements, so that the work a body costs is bounded by a constant per block; for a block the strict reader reads, a Name that is DER already is not re-written) gives other bytes, also so, by every block, since a Name with inner lengths that are not DER's does not compare as the certificate's does; past that depth or size, or where a constructed value is no run of elements, only as written (a certificate whose issuer is a Name over 8 KiB or of more than 256 elements, which no CA issues, is not claimed by a CRL written with other lengths than DER's). That reader is a private module of the loading code (`engine/src/trust/loading/lenient_framing.rs`) that only the envelope reader calls, never the loader, so no CRL is loaded, verified or counted as a CRL through it; it reads only what the strict reader cannot: a block the strict reader reads is read, held and named by its exact bytes as before, so nothing it read changes, and a block only the lenient reader reads is held and named by its own length in the minimal definite form with the rest as written, so a copy of a loaded CRL whose outer length alone is not DER's is that CRL, and any other is named by what it is (a DER copy of a CRL whose tbsCertList is not DER as written is another signed CRL, since OpenSSL verifies the signature over those bytes). Only a block whose issuer is claimed is copied or hashed, and the work for any other is a few walks of its elements and the re-writing of its issuer Name (for a block the strict reader reads, only when the Name is not DER) and, for a block only the lenient reader reads, of its two times, a constant per block. The claimed issuer is compared with the certificate's as CRL-041 compares names (byte for byte when it does not decode).

A deciding CRL with a later thisUpdate supersedes the body; one with an equal thisUpdate does not, as a listing in a CRL at least as new as the deciding one counts (CRL-016); a thisUpdate that does not read counts as newest, so nothing overrides it. Only a body that could count is held against the issuer: its thisUpdate is not after the validation time and its nextUpdate, when it has one, is after it, as for a loaded CRL's listing (CRL-016); a time that does not read counts. A revocation by another CRL stays a revocation (CRL-027), a certificate with no usable CRL keeps its own failure, and no body counts for a certificate of another issuer. The bodies are kept under the certificate's issuer as the request has it, whatever spelling they use, and at most 64 are kept for one issuer (`MAX_REFUSED_PER_ISSUER`); the rest become one that always counts, so the work and the memory are bounded and the status stays unknown.

The rule is about retrieved bodies only. A supplied CRL that does not load is a configuration error (exit 2) and never reaches the verification. The body is not authenticated (its signature is not read, for it cannot be decoded): it can only make a status unknown, never good, so a source that returns one can withhold a status exactly as it can by returning nothing. Nothing is asked again: the certificate was already asked about (CRL-033), and the result names it. Because the status of a certificate on one candidate path can become unknown, the builder goes on to another candidate path that verifies, so a file whose first accepted path main rejected after the search (`ambiguous_issuer_keys`, judged on the accepted path only) can be accepted by a second path where a refused body made the first one unknown. That is a consequence of CRL-017 (a path that verifies with its CRLs is accepted whatever another path does), as a revocation on the first path already has; the owner approved it as an accept-more change (2026-12-10).

Outcomes that can no longer turn a revoked certificate into a good one: a body that fails to load beside a good CRL of the issuer that is not newer, when it holds a CRL envelope that shows the issuer and a time; and a body the retained-CRL cap dropped. A body rssig drops unread (over the size caps, or in a response past the entry bound) is CRL-062's, which treats it the same way. Outcomes that still can: a CRL whose issuer Name holds a constructed string, which OpenSSL reads and which compares here byte for byte (CRL-T122); one whose issuer Name, written with lengths other than DER's, is over 8 KiB, of more than 256 elements or nested past 16 levels, which is claimed as written only; or one with indefinite elements nested past 16 levels (a limit of this reader that no CRL needs, pinned by `nesting_and_children_are_bounded`, not shown to be one a verifier reads); a source's failure (a CRL never received, as OpenSSL and Bouncy Castle never see it); and a body whose envelope shows no issuer or no time.

- **Status:** Decided
- **Decided by:** owner, 2026-12-10 (Claude conversation, relayed by the parent session; PR #244): the three classes and their effects, the retained-CRL cap as unusable issuer evidence, "unless a usable CRL of that issuer that is newer decides, and if its thisUpdate cannot be read nothing overrides it", and the accept-more consequence for candidate paths above, kept.
- **Pins:** acceptance
- **Sources:**
  - Candidate paths, the owner's answer above: Bouncy Castle e03fee0b prov/src/main/java/org/bouncycastle/jce/provider/PKIXCertPathBuilderSpi.java:254-276 (`build`): when a path fails validation, revocation included, the error is caught and the next issuer is tried. webpki 0.103.16 src/verify_cert.rs:168-177 checks revocation inside the path loop, and src/error.rs:363 (`is_fatal`) does not list an unknown revocation status, so the next candidate is tried. OpenSSL 3a3f1356 crypto/x509/x509_vfy.c:266-276 (`verify_chain`) builds one chain and checks revocation only on it, with no retry; BoringSSL follows it. OpenSSL is the single-chain outlier, and rssig follows the other two, as CRL-017 does.
  - Owner's answer above: the silent skip of a body that may be the issuer's revoking CRL is unacceptable; fail closed.
  - Written choice (the agent's, under Pre-1.0 item 2, where the owner's answer leaves it open): the criterion is the claimed issuer name, read from the envelope; the currency test and the bound per issuer; the framing the envelope is read through, including base64 whose unused bits are set (CRL-T114, which reads more bodies as a CRL of the issuer, so it only rejects more). The alternative criterion, any body fetched for that issuer's distribution point, was not taken: a body naming another issuer would block a status it cannot decide, and a source that answers by certificate sends bodies with no URL. A body is read as a CRL of the issuer, whose listing counts beside a usable CRL that is not newer (PR #60, CRL-005, CRL-060): rejecting is the safe side. Here the listing cannot be read, so the result is unknown, not revoked.
  - OpenSSL 3a3f1356 crypto/x509/x509_vfy.c:1592-1610 (`get_crl_sk`) scores only the `X509_CRL` objects in `ctx->crls`, and :2206-2234 (`get_crl_delta`) those the store looks up: a CRL that fails to decode is never one of them, and a CRL the process never received is not either, so another CRL of the issuer decides. OpenSSL fails open here, and rssig did the same until this entry.
  - Lengths (CRL-T113), the agent's choice under Pre-1.0 item 2, which rejects more: OpenSSL 3a3f1356 crypto/asn1/asn1_lib.c:72-133 (`ASN1_get_object`) and :142-181 (`asn1_get_length`) read the indefinite length `0x80` of a constructed element and a long-form length after skipping its leading zero octets (a value that fits a `long`), and reject an indefinite primitive; crypto/asn1/tasn_dec.c:360-500 (`asn1_item_embed_d2i`, the SEQUENCE case) reads a SEQUENCE of indefinite length to its end-of-contents octets, field by field, and `asn1_check_tlen` (:1183-1270) hands it the length; :1162-1174 (`asn1_check_eoc`) is the end. `d2i_X509_CRL` therefore reads a CRL with such lengths at each level, and its tbsCertList signature is over the encoding as written (:496, `ossl_asn1_enc_save`). Bouncy Castle e03fee0b core/src/main/java/org/bouncycastle/asn1/ASN1InputStream.java:484-528 (`readLength`: `0x80` is indefinite, a long form accumulates its octets with no minimality check, 31 bits at most), :224-294 (`readObject`, `buildIndefiniteLengthObject`: an indefinite SEQUENCE, SET, BIT STRING, OCTET STRING or tagged element) and prov/src/main/java/org/bouncycastle/jcajce/provider/asymmetric/x509/CertificateFactory.java:137-142 (`readDERCRL`) read it as well, and X509CRLImpl.java:277 and :407 verify and return the tbsCertList re-encoded in DER, so a CRL signed over the DER form verifies. OpenSSL 3.0.13 (the `openssl` binary of the build container, a check of the fixtures and no dependency) reads each fixture and verifies its signature. The lenient reader is wider than Bouncy Castle (31 bits, `0xff` refused) where OpenSSL is also wide (any count of leading zero octets, a length that fits a `long`); a length past the body is no element. A constructed signature BIT STRING is read as both references read it (Bouncy Castle `buildConstructedBitString`, ASN1InputStream.java; OpenSSL `asn1_collect`), and a constructed time as OpenSSL reads it (tasn_dec.c:246-282, :808-830) is read as a time that does not read, so it counts as the newest. The alternative of one DER-lenient loader was not taken: it would accept CRLs rssig rejects today (CRL-T113 only rejects more).
  - Bouncy Castle e03fee0b prov/src/main/java/org/bouncycastle/jce/provider/CrlCache.java:182-192 (`getCrls`: `generateCRLs` throws `CRLException` for a body that does not decode) and CertPathValidatorUtilities.java:586-630 (`getAdditionalStoresFromCRLDistributionPoint`): the failure is recorded under the URI and thrown only when no store was found at all (:628), so beside another CRL it is dropped, and with none it fails. Bouncy Castle fails open here as well. Neither separates a CRL that does not decode from one never received; rssig does, because the body shows an issuer's CRL that exists. rssig is stricter than both, so it rejects what they accept, never the reverse.
  - OpenSSL 3a3f1356 crypto/evp/encode.c:416-483 (`evp_decodeblock_int`, which `EVP_DecodeUpdate` and `EVP_DecodeFinal` call for the padded last quantum; crypto/pem/pem_lib.c:990-994, `PEM_read_bio_ex`, calls both) builds each quantum from the six bits of each character and writes the octets its padding leaves (`l >> 16`, `l >> 8`, `l`), never testing the bits no octet uses, so `QR==` reads as `QQ==` does. The AVX2 path (crypto/evp/dec_b64_avx2.c:454-457) flags `=` and leaves the padded quantum to this function. Bouncy Castle e03fee0b core/src/main/java/org/bouncycastle/util/encoders/Base64Encoder.java:361-418 (`decodeLastBlock`, reached from `CertificateFactory.generateCRLs` through prov/src/main/java/org/bouncycastle/jcajce/provider/asymmetric/x509/PEMUtil.java:171, `readPEMObject`, and from util/io/pem/PemReader.java:110) writes `(b1 << 2) | (b2 >> 4)` and `(b2 << 4) | (b3 >> 2)` as bytes with no check of the dropped bits. Both read a CRL the loader (base64ct, which refuses them) does not, so the envelope reader clears those bits in the last character before it decodes and is otherwise as strict as base64ct (the alphabet, the padding, the length). The decoded octets are read for the envelope only, never loaded.
- **Unit tests:** `a_crl_with_an_unused_base64_bit_set_is_read_but_not_loaded`, `every_setting_of_the_unused_base64_bits_reads_alike`, `an_unpadded_last_quantum_is_decoded_as_it_is`, `the_envelope_reader_stays_strict_about_the_rest_of_the_base64`, `refused_crls_read_the_envelope_of_a_body_that_does_not_load`, `a_refused_body_is_read_per_pem_block`, `a_der_body_is_read_through_its_framing_unless_it_is_held` and `an_envelope_with_unreadable_times_counts_as_newest`, `lengths_that_are_not_der_are_read_wherever_the_envelope_has_one`, `the_envelope_reader_keeps_what_the_strict_reader_read`, `what_the_strict_reader_read_is_read_as_it_was`, `a_copy_of_a_held_crl_with_other_lengths_is_held`, `a_lenient_block_claims_its_issuer_as_written_too`, `only_a_claimed_body_is_copied` and `the_fixture_crls_with_lengths_that_are_not_der_are_read` in `engine/src/trust/loading.rs`, and `a_der_element_is_read_as_the_strict_reader_reads_it`, `lengths_the_loader_refuses_are_read_as_openssl_and_bouncy_castle_read_them`, `what_is_no_element_is_not_read`, `minimal_lengths_are_told_from_the_rest`, `canonical_is_bounded_by_size_and_by_elements` and `nesting_and_children_are_bounded` in `engine/src/trust/loading/lenient_framing.rs`; `a_refused_crl_makes_a_good_status_unknown_unless_a_newer_crl_decides`, `a_refused_crl_counts_only_while_it_is_current_and_for_its_issuer`, `a_refused_crl_never_overrides_a_revocation` and `refused_bodies_are_bounded_per_issuer_and_then_always_count` in `engine/src/trust.rs`; `a_body_that_does_not_load_is_noted_for_the_issuer_it_claims`, `a_body_claiming_another_issuer_is_not_noted` and `a_body_the_retained_crl_cap_drops_is_noted_for_its_issuer`, `every_spelling_of_the_issuer_is_kept_as_one_issuer` and `a_marker_goes_when_the_same_crl_loads_from_another_body` in `engine/src/retrieval.rs` and `a_marker_stands_for_each_of_its_blocks_until_all_have_loaded` in `engine/src/trust.rs`.

### CRL-062: A retrieved body rssig drops unread leaves its issuer's status unknown, as one that does not load does

CRL-061 keeps what a retrieved body claims when the loader refuses it or the retained-CRL cap drops it. rssig drops two more kinds of retrieved body without reading them, by its own limits, and either may be the issuer's revoking CRL: a body over 8 MiB or past the request's byte allowance (CRL-045), and every body of a response with more than 64 bodies, or more bodies and failures than 64 plus one per point offered (`MAX_RESPONSE_ENTRIES`). Only a custom `CrlSource` returns either: the built-in `HttpCrlSource` reports a body over what it may read as a failure and never returns it. A source built on `fetch_each` that returns more than one over-cap body for a request reaches the engine with the first body and the later ones as failures without their bytes (CRL-046), so that a response cannot pile them up; `fetch_each` reads the envelope of each later body as it passes and keeps what it claims (below). Each is treated as CRL-061 treats a body that does not load: when its CRL envelope claims the issuer of the certificate the request was about, the issuer's status is unknown (`revocation_unknown`) for each certificate whose deciding usable CRL is not newer than it, and the same currency test, per-issuer bound and marker rules apply. A body that is no CRL envelope or claims another issuer is no evidence, as before. The failure entries and what they record are unchanged (CRL-046, CRL-049), except that a run the work budget ends keeps the entries recorded until then.

The body is still never decoded or loaded, and is no artifact. Its envelope is read once and the read is charged to the work budget (LIMIT-T002) first, as bytes decoded and hashed, so a source cannot make rssig read without limit what it will not load: a body the budget cannot afford to read ends the run with `resource_limit_exceeded`, never passes as no evidence. The envelope read walks the outer SEQUENCE and the first level of the tbsCertList only (CRL-061), so its time stays within the body's length, which the charge bounds, and its memory is one block at a time, at most about 1.75 times the length of the body when the body is a single PEM block (the base64 text and what it decodes to): a block is decoded, read and dropped, its issuer is compared before anything of it is hashed or kept, and the read stops once the issuer's markers have become the one that always counts. A response past the entry bound is no longer free: LIMIT-T004's "the run goes on" holds while the budget lasts, and 65 bodies of 8 MiB (520 MiB) end the run with `resource_limit_exceeded`.

`fetch_each` keeps the first over-cap body of a request whole for the engine, which reads it as above, and reads each later one itself, against the request's issuer, as the body passes: only the markers it makes are kept, bounded as the store bounds those of a body the engine reads (CRL-061: one per thisUpdate and nextUpdate, at most `MAX_REFUSED_PER_ISSUER` and then the one that always counts, after which no further body is read), but counting every CRL it reads, a held one too, since `fetch_each` does not know what the store holds, so it can reach the one that always counts sooner, which only rejects more, and the number of bytes read. The engine charges those bytes as it does a body it reads itself (decoded once, hashed twice) when it takes the response, after it has recorded the response's failures and before it keeps these markers, so a read the budget cannot afford ends the run (`resource_limit_exceeded`) and never passes as no evidence. The budget bounds what the run goes on with, not the reading itself, which `fetch_each` does before the charge: it is bounded by the length of the bodies the source returned, which the source had to produce, and stops once the markers always count. The markers are then taken like those of a body the engine read, with the CRLs the store holds left out (a marker whose every block the store holds goes, as one goes when its CRL loads), and hashing those CRLs is charged as well. A source that is not built on `fetch_each` returns every body to the engine, which reads them all. What `fetch_each` read stays in the response it returns, so a source that rebuilds the response from its bodies and failures instead of returning or editing it loses the claims, and with them the gap this closes (CRL-T120).

A marker made by such a body makes the status of a certificate on one candidate path unknown as any marker does, so the builder goes on to another path that verifies (CRL-017), and a file whose first accepted path main rejected as `ambiguous_issuer_keys` can be accepted by a second one: the consequence the owner approved for CRL-061's bodies on 2026-12-10, now reachable by these two kinds of body as well, which only a custom `CrlSource` returns. Owner-approved accept-more (2026-12-10, in the Claude conversation: "yes A", that the CRL-061 approval of this consequence covers markers from bodies dropped unread; and, relayed by the parent session for CRL-T116 the same day, that it covers every marker, whatever the kind of body, so the markers `fetch_each` keeps of its later over-cap bodies are covered too). No case reaches it.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written choice (the agent's, under Pre-1.0 item 2; it rejects more, with the one accept-more consequence above, and the owner approved CRL-061's design, which this extends to the two other drops by rssig's own limits): a body that the loader refuses or the cap drops, and one the size caps or the entry bound drop, are the same to the verdict, since each is a body that may have revoked the certificate and that rssig did not read; leaving the second kind as no evidence let another current CRL of the issuer that lists nothing decide good, which is the gap CRL-061 closed for the first. CRL-061's Written choice (the criterion, the currency test, the bound per issuer, the framing the envelope is read through) applies unchanged.
  - Written choice (the agent's, under Pre-1.0 item 2; CRL-T116, which rejects more): the later over-cap bodies of a `fetch_each` source are read like the first, since each is a body that may have revoked the certificate and that rssig did not read; they leave no marker today only because `fetch_each` drops their bytes to bound the memory of a response. The evidence is kept instead of the body: `fetch_each` reads each body's envelope against the request's issuer (`CrlRequest::issuer`, the name the engine compares) and keeps the markers it makes, bounded as the store bounds them, rather than a prefix of the body, which would miss a PEM block after other text or a second block, which the reader of the first body finds wherever they stand. The read is charged by the engine when it takes the response, not by `fetch_each`, which has no budget, so the reading itself is bounded by the body (see above) and the run by the budget. The alternatives were to pass every later body on (memory a response cannot bound) and to keep a bounded prefix (a bypass by padding in front).
  - Audit of the indexes (AGENTS.md, "Pinned expectations" 7): CRL-045 and CRL-046 say an over-cap body is no evidence and how it is reported, and keep both; CRL-061 sets the rule for a body that does not load and keeps its owner's decision; CRL-039 and LIMIT-T004 bound the sizes and entries and keep their bounds; CRL-026 and CRL-034 say how missing evidence and answers by certificate are reported, and a dropped body is still no answer by certificate. No entry asks whether a dropped body leaves a status unknown, so this is the first to say so, in `CRL-`, the index of how a missing CRL is fetched and what it decides. The same audit for CRL-T116: CRL-046 says how a later over-cap body is reported and keeps it, CRL-039 and CRL-045 keep their limits (`HttpCrlSource`'s fetch limits are unchanged), and CRL-055 is about the URLs of what is reported, which the failure entries keep; the markers of those bodies are CRL-062's own.
  - OpenSSL 3.3 (7f736187) crypto/http/http_client.c:507-512 (`HTTP_R_MAX_RESP_LEN_EXCEEDED`, as CRL-045 cites it) fails a response over its length cap, so no CRL is obtained, and crypto/x509/x509_vfy.c:1592-1610 (`get_crl_sk`) scores only the CRLs in the store, so another CRL of the issuer decides; Bouncy Castle e03fee0b CrlCache.java:182-192 sets no size limit, so a CRL over rssig's cap is parsed and used there. Neither has an entry bound. rssig is stricter than OpenSSL, which fails open here as for CRL-061, and treats a body over its own cap as a CRL it could not read, never as one it never received, which only the body's envelope can tell it.
- **Unit tests:** `an_envelope_is_handed_over_as_it_is_read_and_only_if_its_issuer_is_claimed` in `engine/src/trust/loading.rs`; `a_body_of_many_claims_is_noted_as_the_one_marker_that_always_counts` in `engine/src/retrieval.rs`; `refused_bodies_are_bounded_per_issuer_and_then_always_count` in `engine/src/trust.rs`; `a_body_over_the_size_caps_is_noted_for_its_issuer`, `a_response_past_the_entry_bound_notes_its_bodies_for_the_issuer_they_claim`, `reading_a_body_dropped_unread_is_charged_to_the_work_budget`, `fetch_each_keeps_what_a_later_over_cap_body_claims_and_not_the_body`, `what_fetch_each_keeps_of_later_over_cap_bodies_is_bounded`, `a_later_over_cap_body_a_fetch_each_source_returns_is_noted_for_its_issuer`, `a_later_over_cap_body_of_a_crl_the_store_holds_is_no_marker`, `reading_a_later_over_cap_body_is_charged_to_the_work_budget`, `a_run_the_budget_ends_on_a_later_over_cap_body_keeps_what_was_held`, `a_run_the_budget_ends_on_a_later_over_cap_body_keeps_a_held_failure` and `a_later_over_cap_body_in_a_response_past_the_entry_bound_is_noted` in `engine/src/retrieval.rs`; `crl_062_a_later_over_cap_body_of_a_fetch_each_source_leaves_the_status_unknown` in `tests/cli/crl_fetch.rs`; `specification_the_crl_062_later_over_cap_cases_rest_on_the_engines_caps` and `specification_the_crl_062_allowance_case_rests_on_the_engines_caps` and `specification_the_crl_062_entry_bound_cases_rest_on_the_engines_bound` in `tests/spec.rs`.
- **Note:** A response past the entry bound drops the issuer's good CRL with its other bodies, so a case needs that good CRL from another request. `crl-chain-shared-crl-dp.exe` has one: the signer's request is given a scripted answer of 65 bodies, and the request for its issuer's certificate, which another issuer (the root) signed, is given the root's CRL and a good CRL of the signer's issuer (whatever a source returns is judged as a supplied CRL is, for whichever certificate asked, CRL-048). The `crl-062-a-response-past-the-entry-bound-` cases pin the marker: in the first, the signer's 65 bodies are 64 of another issuer and, in the middle, the issuer's loadable revoking CRL, so the status is unknown only if the drop notes each body (it fails as `certificate_revoked` without the bound, as good when nothing or only the first or last body is noted; each was checked by changing the engine); the older and another-issuer cases are controls that a dropped body is not noted more than it should be, and pass without the bound too. A response with bodies and failures past 64 plus the points is reached by no case. A case cannot send a CLI-built source past the bound, which never returns more than 64 bodies (guarded by `a_response_carries_no_more_bodies_than_the_engine_accepts` in `src/crl.rs`); the cases script the answer into the runner's source instead. The unit test `a_response_past_the_entry_bound_notes_its_bodies_for_the_issuer_they_claim` pins the second form, and CRL-061's `a_refused_crl_makes_a_good_status_unknown_unless_a_newer_crl_decides` pins what a marker does.

## Candidate rules

Unnumbered. `tests/decision-claims.json` assigns these cases here until they name an entry.

- `attach`: cases that pin an existing CRL entry but do not name it yet: the remaining CRL-T001 audit cases and every format's revocation, CRL-freshness and forged-CRL cases.
