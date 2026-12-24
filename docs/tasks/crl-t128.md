# CRL-T128 docs: Correct the CRL- entries' sources and departures the decision audit found

Task detail for **CRL-T128** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. The owner asked for an audit of every decision entry on
2026-12-15 in the Claude conversation and put this task in 0.4.0
([build-t027.md](build-t027.md)).

## How the audit was done

Five read-only auditors checked each entry against its stated authority, under
[the rules for sources](../decisions.md#sources): Microsoft's documents first for a Windows-format
rule; the RFCs, OpenSSL 3a3f1356 and Bouncy Castle bc-java e03fee0b for a
crypto rule, never osslsigncode, jsign or relic. Each entry was checked for
(1) a rule that contradicts its authority, (2) sources that do not say what
the entry claims, (3) the wrong authority, (4) a "Decided by" that its
sources do not support, and (5) a departure from the references that the
entry does not record. The auditors' instructions (called "the brief"
below) graded each finding: **high**, an acceptance rule that contradicts
its authority or accepts what the authority rejects; **medium**, wrong or
unsupported sources on an acceptance pin, or a status mismatch; **low**,
citation drift or a problem on a diagnostics pin. Microsoft documents were
read as text extracts of the downloaded pages, named below by file (for
example `authpe.txt`, the Authenticode PE specification). Nothing was built
or run. The coordinating session
re-read every high finding at the pinned source; the others are the
auditors' readings, with file and line at the pinned commits.

## What this task does

Correct each entry's Sources, "Decided by" and Notes as the findings below
say, and record each departure in the entry that makes it. It changes no
verdict and no rule. Two auditors split the index; the second's findings are
numbered on from the first's (F10 to F18). Two findings are behaviour
changes tracked on their own and only cross-referenced here: F1 is CRL-T126
(with F5, whose issuer-named partition it covers) and F10 is CRL-T127. F12
overlaps CRL-T096; finish both here if CRL-T096 is still open, and name it in
the commit body. F4 changes CRL-014's "Decided by" from "references agree" to
a choice; the PR tells the owner.

F3 and F11 change the premise of an owner answer: CRL-015's rejected option
was described as Bouncy Castle's rule, but Bouncy Castle by default accepts a
CRL issuer without KeyUsage. Correct the record, keep the rule, and tell the
owner in the PR description so the answer can be revisited.

Before writing a correction, read the cited lines again at the pinned commit:
a finding here is a reading, not a pinned result. A finding judged wrong on
reading is closed in the PR description with the reason. Each item under
"Could not check" ends as a citation checked and written, a citation
removed with the claim it supported, or a new task; none stays a note.

## CRL-001 to CRL-031

Authority: RFC 5280 (sections 5, 6.3), OpenSSL 3a3f1356, bc-java e03fee0b.
Sources were read at the pinned commits (`git show <commit>:<path>`); RFC 5280
was read from https://www.rfc-editor.org/rfc/rfc5280.txt on 2026-12-15.
Line numbers are at the pinned commits unless marked otherwise. No osslsigncode, jsign or relic
citation appears in CRL-001 to CRL-031 (check 3: clean).

### Findings

#### F1. CRL-010: the scope match is narrower than RFC 5280 and both references, though the entry says "references agree"

- **Status:** Decided. **Pins:** acceptance. **Checks:** 1, 4, 5.
- **Severity: high.** The rule accepts a case that OpenSSL rejects every time, and the
  claimed basis ("references agree", and the owner's PR #143 handing the call to
  the references where they agree) does not cover it.
- **What is wrong.** The rule says "an issuer-relative or non-URI name is no
  match". The code (`engine/src/trust/listed_points.rs` `listing_in_scope` and `authority_for`)
  also drops every certificate distribution point that carries `reasons` or
  `cRLIssuer` (`.filter(|p| p.reasons.is_none() && p.crl_issuer.is_none())`).
  RFC 5280 and both references match all of these:
  - RFC 5280 section 6.3.3 (b)(2)(i): "verify that one of the names in the IDP matches one of the names in the DP". This covers every GeneralName form, and (d)(3) handles a DP that has reasons. It does not exclude such a DP.
  - OpenSSL 3a3f1356 `crypto/x509/x509_vfy.c`:
    - Relative names are expanded by `crldp_full_name`/`get_crldp_full_names` (:1407-1441, :1988-) and compared with `X509_NAME_cmp` in `idp_check_dp` (:2034-2052).
    - Two fullNames are compared with `GENERAL_NAME_cmp` for any type (:2068-2075), so directoryName and the other forms match too.
    - A DP with reasons matches, and its reasons are intersected (:2186 `*preasons &= dp->dp_reasons`).
    - New at this commit: a CRL whose IDP names the issuer's DN or issuerAltName is in scope even when no DP matches (:2190-2199, `idp_check_issuer` :2107-2143).
  - bc-java e03fee0b `core/.../asn1/x509/PKIXCRLValidator.java`:
    - Relative names on both sides are expanded (:89-102, :115-138), and any GeneralName matches through `names.contains` (:140-149).
    - `prov/.../RFC3280CertPathUtilities.java` checkCRLs:1837-1860 and `pkix/.../X509RevocationChecker.java`:820-836 also add the RFC fallback: a DP whose name is the issuer's DN.
- **Effect.** A partition P names its point by a directoryName, a relative name,
  or a URI that the certificate lists in a DP with `reasons`. P lists the
  certificate and is newer than a full CRL F that does not.
  - OpenSSL: P and F score the same (both get CRL_SCORE_SCOPE). `get_crl_sk` keeps the newer one (:1611-1626), so `cert_crl` reads P and the certificate is revoked (:2344-2348).
  - Bouncy Castle: the result depends on iteration order (checkCRL :1619).
  - rssig: P does not "cover", so its listing never counts (`evaluate_crls` in `trust/revocation.rs`). F is usable and decides (CRL-012), so the file verifies.
  - The entry's own record (`docs/tasks/crl-t001.md`:817 at commit `019386d`) shows the rule came from webpki's URI-only model, not from either reference.
- **Minor drift.** "x509_vfy.c:2073-2079" should be :2068-2075. "Measured with OpenSSL 3.0.13" is not the pinned commit.
- **Suggested fix.** Either:
  - (a) match names as RFC 5280 6.3.3 (b)(2)(i) and both references do (relative, directoryName and other forms, DPs with reasons, and the issuer-name fallback); or
  - (b) treat a partition whose name rssig cannot compare as "scope unknown", so its listing counts. That fails closed, as the rule already does for unreadable certificate points.

  In both cases, correct "Decided by" and Sources.
- **Ask-first:** yes. It changes the rule of a Decided acceptance entry, and (a)
  can also let such a partition clear a certificate (it accepts more).

#### F2. CRL-012 (and CRL-003's second sentence): OpenSSL does not set aside an unusable CRL that scores best; the Sources say it does

- **Status:** Decided (both). **Pins:** acceptance. **Checks:** 2, 4, 5.
- **Severity: medium.** Wrong or unsupported sources on an acceptance pin, and a
  departure from OpenSSL that is not recorded.
- **What is wrong.** CRL-012 cites OpenSSL `get_crl_sk`/`get_crl_score` as "the best one is used; check_crl reports the best CRL's own defect when no better one exists". CRL-003 says "references agree" and that a bad-signature CRL "is set aside beside a usable CRL". In OpenSSL 3a3f1356, however, three defects are not part of the score:
  - the signature;
  - the issuer's cRLSign;
  - a CRL-056 reader rejection such as an unsupported algorithm.

  `CRL_SCORE_VALID` is NOCRITICAL|TIME|SCOPE (:45-46). `get_crl_sk` keeps the newer of two CRLs that score the same (:1611-1626). `check_crl` then fails that CRL with no fallback (:2318-2321 `X509_V_ERR_CRL_SIGNATURE_FAILURE`). So a newer CRL with a bad signature beside an older usable CRL is rejected by OpenSSL. rssig and Bouncy Castle (checkCRL :1716-1718 skips it) accept. RFC 5280 6.3.3 loops "for each corresponding CRL ... while ... cert_status is UNREVOKED", which supports skipping it.
- **Inconsistency.** CRL-008 relies on this very behaviour: ":2318-2320 (check_crl has no fallback after a signature failure) ... Rejects".
- **Other.** CRL-012 lists two pairs of duplicate bullets (BC :1716-1718 within :1586-1721; OpenSSL :1603-1633 within :1592-1633). CRL-003's Sources give no line numbers.
- **Suggested fix.** In CRL-012, record that OpenSSL rejects when the unusable CRL is the best-scored (newest among equals), and that the owner's PR #60 call follows Bouncy Castle and RFC 5280 6.3.3. In CRL-003, limit "references agree" to "entries are never read", and point the "set aside" part to CRL-012.
- **Ask-first:** no. The record changes and the rule does not (item 2).

#### F3. CRL-015: Bouncy Castle at e03fee0b is not stricter; by default it allows an issuer with no KeyUsage

- **Status:** Decided. **Pins:** acceptance. **Checks:** 2, 4.
- **Severity: medium.** Wrong source on an acceptance pin, and "Decided by" records a reference disagreement that does not exist.
- **What is wrong.** The entry says Bouncy Castle "also rejects a missing keyUsage unless `org.bouncycastle.x509.allow_ca_without_crl_sign` is set", and calls that stricter rule "option C".
  - At e03fee0b, `prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java`:522-527 has `if (keyUsage == null) { if (Properties.isOverrideSet("org.bouncycastle.x509.allow_ca_without_crl_sign", true)) checkKeys.add(...)`.
  - `core/src/main/java/org/bouncycastle/util/Properties.java`:748-760, `isOverrideSet(String, boolean defIsTrue)`, returns `defIsTrue` when the property is unset.
  - So by default Bouncy Castle accepts a CRL from an issuer with no KeyUsage. The pkix checker has the same code (`pkix/.../RFC3280CertPathUtilities.java`:371-376).
  - The default `true` dates from commit b7e559b60 (2024-05-01, "added CRLsign check"). OpenSSL, Bouncy Castle by default, and BoringSSL all agree with the rule.
- **Suggested fix.** Correct the Bouncy Castle bullet and "Decided by": the references agree. Bouncy Castle rejects a CRL from an issuer with no KeyUsage only when the property is set to false.
- **Ask-first:** no. The rule is unchanged.

#### F4. CRL-014: OpenSSL does not treat a full CRL as enough when the certificate's DP limits reasons

- **Status:** Decided. **Pins:** acceptance. **Checks:** 4, 5.
- **Severity: medium.** Status mismatch: the entry says "references agree", but they differ in this case.
- **What is wrong.** Take a certificate whose matching DP carries `reasons` (a subset).
  - OpenSSL 3a3f1356: `crl_crldp_check` gives a full CRL only that subset (:2186). The next pass finds no CRL with new reasons, because `get_crl_score` returns 0 when `(crl_reasons & ~tmp_reasons) == 0` (:1852-1854). `check_cert_crl` then ends with `X509_V_ERR_UNABLE_TO_GET_CRL` (:1521-1528). Rejected.
  - Bouncy Castle: the fallback DP has no reasons, so the same full CRL covers all reasons (prov `RFC3280CertPathUtilities.java`:1837-1860; pkix `X509RevocationChecker.java`:820-836). Accepted.
  - RFC 5280 6.3.3, final paragraph: "repeat the process above with any available CRLs not specified in a distribution point but issued by the certificate issuer ... assume a DP with both the reasons and the cRLIssuer fields omitted".
  - rssig accepts, as Bouncy Castle does.
- **Suggested fix.** Record that OpenSSL differs, and that the rule follows RFC 5280 6.3.3 and Bouncy Castle. Cite the lines above. The current Sources cite "RFC3280CertPathUtilities.java:105-195 (processCRLB2)", but processCRLB2 is :105-181.
- **Ask-first:** the rule is unchanged. Because the recorded basis of a Decided acceptance entry changes from "references agree" to a choice, tell the owner, or ask if treating it as a re-decision.

#### F5. CRL-009 (also CRL-021): rejects an issuer-named partition that RFC 5280 and both references put in scope; the departure is not recorded

- **Status:** Decided. **Pins:** acceptance. **Checks:** 1, 4, 5.
- **Severity: medium.** Status mismatch. It fails closed: rssig rejects more.
- **What is wrong.** For a certificate with no cRLDistributionPoints, rssig makes every CRL whose IDP has a distributionPoint `invalid_crl` (`distribution_point_scope`). `CrlScope::of` (`trust/loaded_crl.rs`) records in `names_point` only that the IDP has a [0] field, whatever name it holds. RFC 5280 6.3.3, final paragraph, assumes "a distribution point name of the certificate issuer ... generated from the certificate issuer field as well as the certificate issuerAltName extension". Both references follow it:
  - OpenSSL 3a3f1356 `crl_crldp_check` :2190-2199 with `idp_check_issuer` :2107-2143: an IDP naming the issuer's DN or an issuerAltName entry is in scope.
  - Bouncy Castle: the fallback DP is directoryName(issuer) (prov :1855-1856; pkix X509RevocationChecker :831-832), so such an IDP passes `checkDistributionPointName`.

  For a URI that is not in issuerAltName, and for CA-only partitions, the references do agree with rssig.
- **Suggested fix.** Narrow "references agree" to those cases. Record the issuer-name case as a departure that rejects more, with its reason (rssig matches URIs only, F1).
- **Ask-first:** no for recording it (item 2). Following the references would accept more, so that would be ask-first.

#### F6. CRL-024: "both skip a point that fails" is untrue for OpenSSL, and no source is cited

- **Status:** Decided. **Pins:** acceptance. **Checks:** 2, 4.
- **Severity: medium.** Unsupported source on an acceptance pin.
- **What is wrong.** OpenSSL's verifier never fetches (see CRL-019). Its application callback tries only the first DP that holds an http URI:
  - `apps/lib/apps.c` `load_crl_crldp` :2846-2863 returns that DP's `load_crl` result, NULL included, and tries no later DP.
  - `get_dp_url` :2816-2839 returns the first http URI only.

  Bouncy Castle tries each DP's URIs until one loads (`prov/.../CertPathValidatorUtilities.java`:588-622). The only source the entry gives is "OpenSSL and Bouncy Castle have no per-certificate point limit and skip a point that fails", with no file or line.
- **Suggested fix.** Cite those lines and change "Decided by" to "Bouncy Castle followed (OpenSSL's application fetch tries one URI)". Keep the owner approvals that are already recorded.
- **Ask-first:** no.

#### F7. CRL-025: no Sources, and the rule rejects more than both references

- **Status:** Observed. **Pins:** acceptance. **Check:** 5.
- **Severity: low.** It fails closed, and the entry is Observed.
- **What is wrong.** Alone, a role-only partition is `invalid_crl` in rssig. Both references use such a CRL alone for a certificate of its role:
  - OpenSSL `crl_crldp_check`: `idp_check_dp` returns 1 when the IDP has no distpoint (:2032-2033), and the role checks are at :2152-2160.
  - Bouncy Castle: `checkDistributionPointName` returns when the IDP has no name (`PKIXCRLValidator.java`:72-75), and `checkOnlyContains` admits the role (:209-222).

  The entry gives a reason (rssig's reader), but it does not say that the references accept such a CRL.
- **Suggested fix.** Add those Sources and a line saying that rssig rejects more than the references, and why.
- **Ask-first:** no.

#### F8. Citations that drift from the pinned commits (several entries)

- **Severity: low.** None of these changes a rule.
  - **CRL-018, 020, 021, 022, 028, 031:** these cite "OpenSSL 3.3" with no patch release or commit. The lines fit a late 3.3.x (at 3.3.7, :1292 is the IDP_INVALID check and :1664 is X509_CRL_verify) but not 3.3.0 (there :1292 is the issuer-name mismatch return and the signature check is :1658-1660). At 3a3f1356:
    - `get_crl_delta` is :2206-2254, `get_crl_sk` :1592-1650, the signature check :2318-2321 and `CRL_SCORE_VALID` :45-46.
    - `x_crl.c` :252-257 now fails to decode a malformed IDP. CRL-020's "x_crl.c:196-220 marks such a CRL EXFLAG_INVALID" is a 3.3 description, though it still supports the rule.

    Repoint these to 3a3f1356.
  - **CRL-007 and CRL-008:** they cite ":1869-1889" and ":1869-1881" as get_crl_score. At 3a3f1356 those lines are in `crl_akid_check` (:1863-1909); `get_crl_score` is :1801-1861.
  - **CRL-006:** "PKIXCRLValidator.java:151-158 ... names are compared only when the IDP has one". :151-158 is the mismatch throw; the "only when the IDP has one" test is :72-75.
  - **CRL-019:** "PKIXCRLUtil drops ...; CertPathValidatorUtilities.java:571-630 ... then fetch". In prov the fetch runs at the start of checkCRLs (:1779, then :571) whenever CRLDP fetching is enabled, not after an expired CRL is dropped. The effect is the same.
  - **CRL-007, 008, 010 and 015** give `openssl verify` runs on OpenSSL 3.0.13 as evidence, not the pinned 3a3f1356. Re-run them at 3a3f1356, or name them as context only.

#### F9. BoringSSL tiebreakers have no commit (CRL-008, 018, 020, 028)

- **Severity: low.** Citation, Decided entries.
- **What is wrong.** Where OpenSSL and Bouncy Castle differ, these entries rest the owner's choice on BoringSSL `main` "(commit not captured)". The choice is written down, so the brief's rule is met. The evidence cannot be checked, though, and docs/decisions.md, "Sources", requires a tiebreaker to name its commit. CRL-015 already pins BoringSSL 289645a4.
- **Suggested fix.** Pin a commit and recheck the cited lines.
- **Ask-first:** no.

### Checked, no finding

CRL-001, CRL-002, CRL-004, CRL-005, CRL-006 (apart from F8), CRL-007 (apart from F8), CRL-008 (apart from F8 and F9), CRL-011, CRL-013 (sources correct; the scope it relies on is F1's), CRL-016, CRL-017, CRL-018 (apart from F8 and F9), CRL-019 (apart from F8), CRL-020 (apart from F8 and F9), CRL-021 (apart from F5), CRL-022, CRL-023, CRL-026, CRL-027, CRL-028 (apart from F8 and F9), CRL-029, CRL-030 (scope as in F1), CRL-031.

Spot-checks that held, for example:

- OpenSSL 3a3f1356:
  - `ossl_x509_check_crl_time` :1555-1587 (nextUpdate is compared only when present);
  - `cert_crl` :2337-2348 (critical extension check, then removeFromCRL returns 2);
  - `x_crl.c` :198-201 (critical entry extensions except certificateIssuer) and :265-269 (malformed AKI sets EXFLAG_INVALID, which `x509_vfy.c` never tests);
  - `X509_check_akid` with a NULL akid is a match (`v3_purp.c` :1353-1354);
  - `check_crl` cRLSign :2292 and scope :2295;
  - `verify_chain` :271-276 (build_chain before check_revocation);
  - UNABLE_TO_GET_CRL :1489 and :1527;
  - `GENERAL_NAME_cmp` URI byte comparison (`v3_genn.c` :136-137);
  - `apps.c` :2833 and :2905-2907.
- bc-java e03fee0b:
  - PKIXCRLUtil :42-45 (prov and pkix);
  - checkCRL :1586-1721, step k :1706-1708;
  - processCRLF selects the signer by AKI :379-391;
  - X509RevocationChecker :468-487 and :797-863;
  - PKIXCertPathBuilderSpi certPathException :268;
  - CrlCache :136-141 and :185-188;
  - CertPathValidatorUtilities :1340;
  - pkix RFC3280CertPathUtilities :708 and :794.
- RFC 5280 5.1.2.5 (the nextUpdate quote) and 6.3.3 (k).

### Could not check

- **BoringSSL citations** in CRL-002, 004, 007, 008, 018, 020, 021, 022, 028 and 031: BoringSSL `main` has no commit and there is no local clone. CRL-015's 289645a4 was not checked either: no local clone.
- **webpki 0.103.16 citations** in CRL-007, 008, 015 and 025: there is no local source, and webpki is not a reference under the brief.
- **OpenSSL 3.0.13 and Go runs or citations** in CRL-007, 008, 010 and 015: the brief does not allow running anything, and these are not pinned references.
- **Owner approvals** ("owner, PR #N", "in the Claude conversation") in CRL-002, 005, 008, 010, 011, 012, 013, 015, 016, 018, 019, 020, 021, 024, 026 and 028: they are recorded outside the repository and the references, so they could not be verified.

## CRL-032 to CRL-062

Pinned sources: OpenSSL 3a3f1356, bc-java e03fee0b. Where an entry cites OpenSSL 3.3 (7f736187) or bc-java bb81bfa7, the cited lines were read at that commit and the behaviour was then checked again at the pinned commit. Nothing was built or run.

### Findings

#### F10. CRL-041: the Unicode case fold is credited to Bouncy Castle, but the cited Bouncy Castle code folds ASCII only
- **Status / Pins:** Decided / acceptance
- **Checks:** 2 (wrong sources), 5 (departure not recorded: accepts more than both references)
- **Severity:** medium. RFC 5280 section 7.1 (through RFC 4518 section 2.2) does support case folding, so the rule does not contradict the RFC. But both references fold ASCII only, and rssig departs from them in the direction that accepts more. The entry records this as agreement with Bouncy Castle. An auditor who reads the brief's "where OpenSSL and BC agree, follow them" strictly could rate this high.
- **What is wrong:** The Sources and the rule text say: "RFC 5280 and Bouncy Castle fold Unicode text. rssig follows the RFC, so a name that differs only in the case of a non-ASCII letter (`Zoë` and `ZOË`) matches in rssig and Bouncy Castle but not in OpenSSL or BoringSSL." The Bouncy Castle code the entry cites does not do this:
  - `IETFUtils.canonicalize` (core/src/main/java/org/bouncycastle/asn1/x500/style/IETFUtils.java:564-601 at both bb81bfa7 and e03fee0b; the entry cites these lines) lower-cases with `Strings.toLowerCase(s)` (:576).
  - `Strings.toLowerCase` (core/src/main/java/org/bouncycastle/util/Strings.java:241-262, the same at both commits) maps only `'A'..'Z'`: `if ('A' <= ch && 'Z' >= ch) { ... chars[i] = (char)(ch - 'A' + 'a'); }`. So `X500Name.equals` -> `style.areEqual` -> `canonicalize` folds ASCII only, as OpenSSL does (x_name.c:453-471 at 3a3f1356).
  - Bouncy Castle's status check compares names this way. CertPathValidatorUtilities.java:812-815 (e03fee0b, `getCertStatus`) has `else if (!PrincipalUtils.getEncodedIssuerPrincipal(cert).equals(PrincipalUtils.getIssuerPrincipal(crl))) { return; // not for our issuer, ignore }`. `PrincipalUtils` returns `X500Name` (PrincipalUtils.java:27-68). A CRL whose issuer differs only in a non-ASCII letter's case therefore has its entries ignored.
  - Candidate CRLs are selected through the JDK's `java.security.cert.X509CRLSelector` (CertPathValidatorUtilities.java:23 import, :1102-1121, :770 `addIssuerName`). That class is not Bouncy Castle code, and the entry does not cite it.
- **Secondary (low):** At e03fee0b, `AbstractX500NameStyle.areEqual` (core/src/main/java/org/bouncycastle/asn1/x500/style/AbstractX500NameStyle.java:140-200) treats two names as equal "when they carry the same multiset of RDNs", in any order. rssig requires "the same RDNs and order", as OpenSSL does. That rejects more than Bouncy Castle, and the entry does not record it.
- **Secondary (low, drift):** The OpenSSL lines are cited at 7f736187 (3.3.7+), not 3a3f1356. At the pinned commit the behaviour is the same: `X509_NAME_cmp` is at x509_cmp.c:293 and `ASN1_MASK_CANON` and `asn1_string_canon` are at x_name.c:398-471.
- **Fix:**
  1. Correct Sources and the Note: both references fold ASCII only, and rssig's Unicode lower-casing rests on RFC 5280 section 7.1 alone. That is a departure that accepts more: a CRL matched only by the Unicode fold, which verifies and does not list the certificate, makes the status good where both references leave no usable CRL.
  2. Record the RDN-order difference.
  3. Re-cite at the pinned commits.
  4. The owner's Decided choice (PR #79/#82) rested on the claimed Bouncy Castle agreement, so re-confirm it with the owner.
- **Ask-first?** Correcting the record alone is not ask-first. Any change to the rule, including narrowing it to ASCII folding, changes a Decided acceptance entry, so it is ask-first (AGENTS.md, "Ask the owner first").
- **Done in CRL-T127 (PR #293):** the owner answered "1 A" (2026-12-15): CRL-041 folds ASCII only, as both references do; fixes 1 to 4 are in its entry, which also records that the JDK's `X509CRLSelector` folds Unicode for selection and Bouncy Castle then sets such a CRL aside (`processCRLB1`). Nothing of F10 is left for this task.

#### F11. CRL-053 (and CRL-015, outside this scope): Bouncy Castle's default is described the wrong way round
- **Status / Pins:** Observed / acceptance
- **Checks:** 2 (wrong sources), and 4 for CRL-015
- **Severity:** medium (a wrong source on an acceptance pin)
- **What is wrong:** CRL-053 says that Bouncy Castle "by default ... also rejects a candidate with no KeyUsage (the option C the owner declined in CRL-015)". At e03fee0b, prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:524 reads `if (Properties.isOverrideSet("org.bouncycastle.x509.allow_ca_without_crl_sign", true))`. `Properties.isOverrideSet(name, defIsTrue)` (core/src/main/java/org/bouncycastle/util/Properties.java:748-766) returns `defIsTrue` when the property is unset. bc-java docs/specifications.md:120 says: "org.bouncycastle.x509.allow_ca_without_crl_sign - default true: a CRL issuer certificate without a key usage extension may sign CRLs." The pkix copy (pkix/.../RFC3280CertPathUtilities.java:373) is the same. By default, Bouncy Castle accepts a CRL issuer with no KeyUsage, as OpenSSL does.
- **Cross-scope (for the CRL-001 to CRL-031 auditor):** CRL-015 (Decided, acceptance) has the same error in "Decided by" ("Bouncy Castle is stricter: it also rejects a CRL from an issuer with no KeyUsage, and the owner declined that rule (option C)") and in its Sources ("unless `...allow_ca_without_crl_sign` is set"). The references actually agree on this point, so CRL-015 could read "references agree". Option C was presented to the owner as Bouncy Castle's rule, but it is Bouncy Castle's rule only with the property set to false.
- **Fix:** In CRL-053 and CRL-015, say that Bouncy Castle by default lets an issuer without KeyUsage sign CRLs, and rejects one only when the property is set to false. Keep the rules.
- **Ask-first?** No. The rules do not change. Correcting CRL-015's "Decided by" changes no rule, but the owner should be told the premise of option C was misstated.

#### F12. CRL-056: the reader's acceptance rests on webpki, and two known departures that reject more are left out of the list
- **Status / Pins:** Observed / acceptance
- **Checks:** 3 (the authority is webpki rather than OpenSSL and Bouncy Castle), 5
- **Severity:** low. The gap is tracked as CRL-T096 ("Compare CRL-056's reading rules with OpenSSL and Bouncy Castle"), and the omitted departure rejects more.
- **What is wrong:** The Note lists the known departures, each with a task. It leaves out two: the reader rejects a v1 CRL and a CRL without crlExtensions (webpki 0.103.16 src/crl/types.rs:359 `UnsupportedCrlVersion` and :420 `MalformedExtensions`). OpenSSL accepts both: crypto/x509/x_crl.c:66 at 3a3f1356 has `ASN1_OPT(X509_CRL_INFO, version, ASN1_INTEGER)`, and nothing in x509_vfy.c checks the version. Bouncy Castle accepts both too: TBSCertList.java at e03fee0b has `version = null;  // version is optional`. RFC 5280 section 5.1.2.1 requires v2 only when extensions are present.
- **Fix:** Add this departure to the Note's list, under CRL-T096 or a new task.
- **Ask-first?** No. It rejects more.

#### F13. CRL-062: an Observed entry carries owner approvals of an accept-more consequence, and one citation has the wrong commit label
- **Status / Pins:** Observed / acceptance
- **Checks:** 4 (status mismatch), 2 (drift)
- **Severity:** low
- **What is wrong:**
  1. The body records owner answers ("A: yes, covered", 2026-12-10, and "Keep", 2026-12-15) approving an accept-more consequence. But "Decided by" is "—" and the Status is Observed. docs/decisions.md, "Pinned expectations", asks for a Decided reason before acceptance is loosened. The reason exists (CRL-017 and CRL-061 are Decided, and the owner approved), but the fields do not show it.
  2. The Sources cite "OpenSSL 3.3 (7f736187) ... crypto/x509/x509_vfy.c:1592-1610 (`get_crl_sk`)". Those are the numbers at 3a3f1356. At 7f736187, `get_crl_sk` is at :1134. The http_client.c:507-512 line is correct at 7f736187; at 3a3f1356 it is :541.
- **Fix:** Name the owner approvals in "Decided by", or point to CRL-061 as the Decided reason. Fix the commit label.
- **Ask-first?** No.

#### F14. CRL-042: a cited line is off
- **Status / Pins:** Decided / diagnostics
- **Check:** 2
- **Severity:** low
- **What is wrong:** "`crypto/x509/x509_vfy.c:1676` (a signature that then fails is `CRL_SIGNATURE_FAILURE`)" at 7f736187. Line 1676 is a comment inside `cert_crl` about critical extensions. `X509_V_ERR_CRL_SIGNATURE_FAILURE` is at :1664 at 7f736187 and at :2318-2320 at 3a3f1356. `X509_check_akid` (cited at 3.3 v3_purp.c:1007) is at v3_purp.c:1351-1385 at 3a3f1356, with the same behaviour.
- **Fix:** Re-cite at 3a3f1356.
- **Ask-first?** No.

#### F15. CRL-039: the OpenSSL sources do not show the "per-fetch limits" they are cited for, and the entry pins diagnostics though it changes acceptance
- **Status / Pins:** Decided / diagnostics
- **Checks:** 2, 4
- **Severity:** low (diagnostics pin, retrieval)
- **What is wrong:**
  - The OpenSSL source is "`apps/lib/apps.c:2866-2867`, `apps/verify.c:220-232`: per-fetch limits, nothing accumulated". At 3a3f1356, apps.c:2866-2867 is the comment above `crls_http_cb` ("not usable for real world as it always downloads and doesn't cache anything"), and verify.c:220-232 only calls `store_setup_crl_download`. The one fetch, `load_crl` (apps.c:482), calls `X509_CRL_load_http(uri, NULL, NULL, 0 /* timeout */)`, which sets no time limit. The only per-fetch limit is the 32 MiB response cap (include/openssl/http.h:44, `OSSL_HTTP_DEFAULT_MAX_CRL_LEN`). So "nothing accumulated" is supported and "per-fetch limits" only for size.
  - "Decided by" records two changes that move verdicts: LIMIT-T004 ("this can accept an input the run used to end on") and CRL-T015 ("lets a later file in a batch fetch where it was `crl_fetch_aborted`"). Yet the entry pins only diagnostics. docs/decisions.md says "A rule with both sides is two entries."
- **Fix:** Re-cite to http.h:44 and apps.c:482, and say OpenSSL sets no fetch time limit. Consider splitting out the acceptance side.
- **Ask-first?** No.

#### F16. CRL-040: no Sources field
- **Status / Pins:** Observed / diagnostics
- **Check:** 2
- **Severity:** low
- **What is wrong:** The entry has no **Sources** item, so its claim that "the libraries have no equivalent for two same-key anchors" has no citation. OpenSSL checks one chain's root (x509_vfy.c:2266-2283 at 3a3f1356). Bouncy Castle processCRLF collects every candidate (RFC3280CertPathUtilities.java:417-490 at e03fee0b), which is an equivalent of sorts.
- **Fix:** Add Sources: OpenSSL as above, and Bouncy Castle's candidate set with its key-identifier narrowing (:370-391).
- **Ask-first?** No.

#### F17. CRL-032: "written argument" points at a description
- **Status / Pins:** Decided / diagnostics
- **Check:** 2
- **Severity:** low
- **What is wrong:** "Decided by" and Sources cite a "Written argument in `docs/crl-retrieval.md`". That file lists CRL-032 in a table (line 25) and describes the ordering (lines 116-120: "A path that passes every check but lacks CRLs is reported ahead of another path's error that the path builder ranks higher (PATH-025)"), but it gives no reason. It also says nothing about "when every path is stuck, the most specific failure decides".
- **Fix:** Write the argument in the entry.
- **Ask-first?** No.

#### F18. Citation drift to commits other than the pinned ones (CRL-043, CRL-044, CRL-045)
- **Severity:** low
- **CRL-043 and CRL-044 (Decided; CRL-044 pins acceptance):** They cite OpenSSL 7f736187 (`v3_purp.c:1009-1032`, `x509_vfy.c:1322-1326`) and bc-java bb81bfa7 (`RFC3280CertPathUtilities.java:382-386`). At the pinned commits the behaviour is unchanged:
  - OpenSSL 3a3f1356: `X509_check_akid` at v3_purp.c:1351-1385 returns `X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH` on a serial or issuer mismatch, and `get_crl_score` drops the CRL at x509_vfy.c:1845-1847 (`if ((crl_score & CRL_SCORE_AKID) == 0) return 0;`).
  - bc-java e03fee0b: RFC3280CertPathUtilities.java:379-391 reads only the keyIdentifier.
- **CRL-045 (Observed, acceptance):** It cites OpenSSL 7f736187 (http.h:39, http_client.c:507-512). At 3a3f1356 these are http.h:44 and http_client.c:541.
- **Fix:** Re-cite at 3a3f1356 and e03fee0b.
- **Ask-first?** No.

### Checked, no finding

CRL-033, CRL-034, CRL-035, CRL-036, CRL-037, CRL-038, CRL-043 (apart from the F18 drift), CRL-044 (apart from the F18 drift), CRL-045 (apart from the F18 drift), CRL-046, CRL-047, CRL-048, CRL-049, CRL-050, CRL-051, CRL-052, CRL-054, CRL-055, CRL-057, CRL-058, CRL-059, CRL-060, CRL-061.

What was spot-checked in these:
- **CRL-052:** x_crl.c:292-310, x509_vfy.c:40-50, :1836, :1647 and :2337-2339 at 3a3f1356; Bouncy Castle CertPathValidatorUtilities.java:1458-1487, X509CRLImpl.java:82-107 and RFC3280CertPathUtilities.java:1617-1626 and :1712-1716; RFC 5280 section 5.2.3.
- **CRL-060:** x_crl.c:252-282 and :129-133 / :165-169; v3_lib.c:228-232; x509_vfy.c reads no `EXFLAG_INVALID` of a CRL; Bouncy Castle Extensions.java:121-155 (the strict path throws) and TBSCertList.java:85-92 and :215.
- **CRL-061:** PKIXCertPathBuilderSpi.java:254-276; x509_vfy.c:266-276, :1592-1650 and :2206-2234; asn1_lib.c:72 and :142-181; tasn_dec.c:496, :1083, :1162 and :1183; encode.c:416; pem_lib.c:990-994; ASN1InputStream.java:484; CertificateFactory.java:137-142; X509CRLImpl.java:277 and :407; Base64Encoder.java:361; PEMUtil.java:171; CrlCache.java:182-192; CertPathValidatorUtilities.java:586-630.
- **CRL-058:** x509_vfy.c:1592-1650 and :1801-1919; x509_lu.c:163-183 and :978; x509_cmp.c:85-88; prov PKIXCRLUtil.java:19-55.
- **CRL-035:** check_crl_time at 3.3 :1112 and at 3a3f1356 :1574; pkix PKIXCRLUtil.java:66-67.
- **CRL-033, CRL-036, CRL-047, CRL-050:** get_crl_delta and check_cert_crl at 3a3f1356; checkCRLs at :1754; X509RevocationChecker.java:468-492 and :596.
- **CRL-037, CRL-038, CRL-051:** apps.c:447, :2816-2833 and :2870-2907; CrlCache.java:41-61 and :105-145.

The CRL-058 and CRL-061 departures, and those of CRL-043, CRL-044 and CRL-053, are recorded with their reasons.

### Could not check

- **BoringSSL** (CRL-035, CRL-037, CRL-041, CRL-042, CRL-043, CRL-044): its line citations could not be checked, because no BoringSSL clone is available locally. BoringSSL is not a pinned authority in any case.
- **CRL-041:** checked in CRL-T127 (PR #293): the JDK's `X509CRLSelector` does select such a CRL (OpenJDK 25 GA `AVA.toRFC2253CanonicalString`), and Bouncy Castle's `processCRLB1` then sets it aside; CRL-041's Sources cite both.
- **CRL-052, CRL-015, CRL-061:** the OpenSSL 3.0.13 command-line results they report. These came from runs, and this audit runs nothing.
- **CRL-056 and CRL-057:** a rule-by-rule comparison of the reader with OpenSSL and Bouncy Castle. That is CRL-T096's work; only the version and extensions rules were checked (F12).
- **CRL-037:** the RFC 6761, 6762, 7686, 8375 and 9476 and ICANN statements were not fetched. This is a retrieval entry, and the statements were judged only as stated.
