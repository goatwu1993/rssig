# TIME-T013 docs: Correct the TIME- and TSA- entries' sources and departures the decision audit found

Task detail for **TIME-T013** in [TODO.md](../../TODO.md), which keeps the ID,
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
verdict and no rule. Two findings are behaviour changes tracked on their own
and only cross-referenced here: F1 is TIME-T012 and F5 is TSA-T012. F11 is
TSA-T010; finish it here if TSA-T010 is still open, and name it in the
commit body. F12 (the TSA chain's revocation check) is recorded here too,
in the entry of the index that asks the question
([Which index](../decisions.md#which-index)), with RFC 3161 as its reason.

Before writing a correction, read the cited lines again at the pinned commit:
a finding here is a reading, not a pinned result. A finding judged wrong on
reading is closed in the PR description with the reason. Each item under
"Could not check" ends as a citation checked and written, a citation
removed with the claim it supported, or a new task; none stays a note.

## Scope and sources

Audited `main` at ff5f790 (read-only). TIME-T008 was in progress; this audit is of main as it was.
Reference sources were read at the pinned commits (OpenSSL 3a3f1356, bc-java e03fee0b) with
`git show <commit>:<path>`; nothing was built or run. Microsoft documents were the local
extracts:

- *Windows Authenticode Portable Executable Signature Format* v1.0, March 21, 2008
  (`authpe.txt`, from https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx).
- "Time Stamping Authenticode Signatures",
  https://learn.microsoft.com/en-us/windows/win32/seccrypto/time-stamping-authenticode-signatures
  (ms.date 2026-07-16; `tsauth.txt`).
- "WINTRUST_DATA structure",
  https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data
  (ms.date 2018-12-05; `wtd.txt`).
- App Control event IDs,
  https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-id-explanations
  (ms.date 2026-11-12; `acevents.txt`).
- RFCs: the repository copies `docs/rfc/rfc3161.txt` and `docs/rfc/rfc5652.txt`.

## Findings

### F1. TIME-007 (and TIME-003, for signers without the lifetime EKU): a certificate revoked after the timestamp is rejected, against what Microsoft and RFC 3161 document. Nothing records the departure.

- **Status / Pins:** TIME-007 Decided / acceptance; TIME-003 Decided / acceptance.
- **Checks:** 1 (authority conflict), 5 (unrecorded departure).
- **What is wrong:** rssig checks revocation at the validation time and ignores the
  revocationDate relative to the signing time. TIME-007 says only "Historical
  (signing-time) revocation status is not modeled". Its sources are docs/architecture.md, "Fail closed", and
  CRL-001, and its Decided by is "written choice". For a signer without the lifetime EKU, no
  entry states the rule at all. TIME-003 moves only *validity* to the signing time. The
  behavior appears only in `docs/validation-time.md` (CRLs row) and `docs/boundaries.md:207-208`
  ("an entry on a current CRL rejects it even if its revocation date is after the signing
  time"). Microsoft and RFC 3161 both document the opposite. None of the indexes cites them or
  records the departure.
- **Evidence:**
  - authpe.txt, "Timestamp Processing": "By default, timestamping an Authenticode signature
    extends the lifetime of the signature indefinitely, as long as that signature was
    timestamped, both: During the validity period of the signing certificate. Before the
    certificate revocation date, if applicable."
  - authpe.txt, "Timestamp Processing with Lifetime Signing Semantics": "If a publisher revokes a
    code signing certificate that contains the lifetime signer OID [...] WinVerifyTrust reports
    the signature as valid if both of the following conditions are met: The signature was
    timestamped before the revocation date. The signing certificate is still within its validity
    period."
  - authpe.txt, Introduction: "The timestamp extends the lifetime of the signature when a
    signing certificate expires or is later revoked." tsauth.txt: the countersignature "allows
    for signatures to be verified even after the signing certificate has expired or been
    revoked."
  - RFC 3161 Appendix B (rfc3161.txt:1152-1157): "The revocation information about that
    certificate, at the date/time of the Time-Stamping operation, MUST be retrieved. Should the
    certificate be revoked, then the date/time of revocation shall be later than the date/time
    indicated by the TSA." Also section 1 (rfc3161.txt:73-77) and Appendix A (:1074-1077).
  - The two references differ on the revocation date. Bouncy Castle compares it with the
    validation date: `CertPathValidatorUtilities.java:850-857` calls
    `PKIXCRLValidator.isRevocationEffective` (`core/.../asn1/x509/PKIXCRLValidator.java:344-352`),
    which treats a revocation as not yet effective before validDate, unless the reason is
    unspecified or a compromise. OpenSSL ignores revocationDate (`x509_vfy.c` `cert_crl`).
- **Finished:** TIME-T012 (PR #282) asked the owner, who chose the reason-aware rule on
  2026-12-15: TIME-015 accepts a signer revoked after the timestamp for affiliationChanged,
  superseded or cessationOfOperation, and records the departure from Microsoft for every other
  reason. TIME-007 now points to it.
- **Severity:** high under the brief's definition: an acceptance rule contradicts its documented
  authority. The direction is fail-closed (rssig rejects files Windows and RFC 3161 accept), so
  this is not a fail-open risk.
- **Suggested fix:**
  - (a) Record the departure where the rule lives. Add an entry, or extend TIME-007, that owns
    "revocation is judged at the validation time whatever the revocationDate" for every
    timestamped signer. It should quote authpe and RFC 3161 Appendix B, state the departure and
    why (for example: no reasonCode or invalidityDate model, and no trusted signing-time
    revocation evidence), and note where OpenSSL and Bouncy Castle differ. This is a
    documentation change and not ask-first.
  - (b) Adopting the documented semantics makes rssig accept more, so it is **ask-first**
    (item 1) and changes a Decided acceptance rule.

### F2. TIME-003: the TSA chain is validated at the signing time, but the references differ and the entry records no choice. Microsoft's statement of the rule is not cited.

- **Status / Pins:** Decided / acceptance.
- **Checks:** 4 (status mismatch), 5 (unrecorded departure), 3 (Microsoft documents it but the
  entry rests on a written argument).
- **What is wrong:**
  - (i) "The TSA chain is validated at the signing time too." OpenSSL validates the TSA path at
    the store's verification time, which defaults to now: `ts_verify_cert`
    (`crypto/ts/ts_rsp_verify.c:196-226`) calls `X509_verify_cert` and never sets a time, and
    `TS_RESP_verify_signature` calls it at `:159`. Bouncy Castle checks only the TSA certificate,
    not a path, at genTime: `TimeStampToken.java:412` `certHolder.isValidOn(tstInfo.getGenTime())`.
    For a countersignature, `SignerInformation.java:650-660` checks the verifier certificate at
    signingTime. The references differ, and rssig accepts an expired TSA certificate that
    OpenSSL rejects. The entry cites only RFC 3161 sections 1 and 2, so it does not write down
    the choice.
  - (ii) "Decided by: written argument (Authenticode timestamp semantics)": Microsoft documents
    the signer half. authpe "Timestamp Processing" (quoted in F1) and tsauth.txt ("Time stamping
    allows Authenticode signatures to be verifiable even after the certificates used for
    signature have expired") both state it.
  - (iii) The notBefore check is called a "written choice". RFC 3161 Appendix B step 4 states
    it: "The date/time indicated by the TSA MUST be within the validity period of the signer's
    certificate". authpe ("During the validity period of the signing certificate") states it too.
- **Severity:** medium (status mismatch and unsupported sources on an acceptance pin).
- **Suggested fix:** Cite authpe, tsauth and RFC 3161 Appendix B. Change Decided by to
  "Microsoft documents" for the signer half. For the TSA chain, record the OpenSSL-versus-Bouncy
  Castle difference and rssig's choice. Not ask-first: the rule is unchanged.

### F3. TIME-001: lifetime-signing semantics are documented by Microsoft, but the entry calls them a written choice and disclaims Windows

- **Status / Pins:** Decided / acceptance.
- **Checks:** 1 (a POLICY-002-style miss), 3, 4.
- **What is wrong:** Decided by is "written choice, PR #43". The sources are an unattributed
  "purpose of the lifetime-signing EKU" and a written argument with "no Windows equivalence is
  claimed". `docs/validation-time.md` repeats "These conservative rules do not claim Windows
  equivalence". Microsoft documents the OID and the rule.
- **Evidence:**
  - authpe.txt, "Timestamp Processing with Lifetime Signing Semantics": "If the publisher's
    signing certificate contains the lifetime signer OID in addition to the PKIX code signing
    OID, the signature becomes invalid when the publisher's signing certificate expires, even if
    the signature is timestamped. [...] szOID_KP_LIFETIME_SIGNING 1.3.6.1.4.1.311.10.3.13".
  - wtd.txt (WINTRUST_DATA, WTD_LIFETIME_SIGNING_FLAG): "Setting this flag limits the valid
    lifetime of the signature to the lifetime of the signing certificate."
  - acevents.txt: "Presence of the Lifetime Signing EKU is the only case where App Control
    blocks files due to an expired signature."
- **Where rssig goes beyond Microsoft, also unrecorded:**
  - rssig applies the rule with or without the code-signing EKU, including to RDP signers.
  - rssig validates every intermediate at the validation time. Microsoft names only "the
    publisher's signing certificate".
- **Severity:** medium (status mismatch on an acceptance pin; the rule itself agrees with
  Microsoft for the leaf).
- **Suggested fix:**
  - Cite authpe and WINTRUST_DATA, and set Decided by to "Microsoft documents" for the leaf.
  - State the intermediate and non-Authenticode extensions as written choices.
  - Drop the "no Windows equivalence" wording here and in validation-time.md, or narrow it to
    the WinVerifyTrust flags.
  - Not ask-first.

### F4. TSA-003: the KeyUsage part departs from OpenSSL, and the entry claims the references accept what the policy accepts

- **Status / Pins:** Decided / acceptance.
- **Checks:** 2 (inaccurate source claim), 4, 5.
- **What is wrong:** The rule says "a present KeyUsage must include digitalSignature" and cites
  only RFC 5280 4.2.1.3. The code does exactly that: `lacks_digital_signature` and
  `check_digital_signature` in `engine/src/trust/signer.rs` reject only when digitalSignature is
  missing. OpenSSL's TSA purpose check
  (`crypto/x509/v3_purp.c:1139-1147`, in `check_purpose_timestamp_sign`, the same function the
  entry cites at `:1149-1157`) requires a present KeyUsage to hold only digitalSignature and/or
  nonRepudiation, with at least one of them. So:
  - OpenSSL rejects a TSA KeyUsage of digitalSignature plus keyEncipherment (or any other extra
    bit). rssig accepts it.
  - OpenSSL accepts nonRepudiation alone. rssig rejects it.
  - Bouncy Castle checks no KeyUsage (`TSPUtil.validateCertificate`, `TSPUtil.java:166-192`).

  The sentence "Both reject what the default accepts, and both accept what the policy accepts"
  is therefore false for OpenSSL: under `--require-critical-tsa-eku`, rssig accepts the
  digitalSignature-plus-keyEncipherment certificate that OpenSSL rejects. The references differ
  on KeyUsage, and the entry does not write down its choice.
- **Severity:** medium. rssig accepts something one reference rejects, the other accepts it, and
  the entry records no choice. The entry's own source claim is wrong.
- **Suggested fix:** Record the KeyUsage choice and correct the "both accept what the policy
  accepts" sentence; that is not ask-first. Aligning with OpenSSL would reject the extra bits
  (decide and tell). It would also accept nonRepudiation-only KeyUsage, which is **ask-first**.

### F5. TSA-005: a PKCS#9 signingTime is read with the genTime profile, which accepts GeneralizedTime with fractions in any year. RFC 5652 11.3 forbids both, and the departure is not recorded.

- **Status / Pins:** Decided / acceptance.
- **Checks:** 1, 5.
- **What is wrong:** The entry says "GeneralizedTime with strict calendar, UTC and exact
  fractional digits (PKCS#9 signingTime also allows canonical UTCTime)". The countersignature's
  signingTime goes through the same `ParsedTime` (`verify_timestamp` and `parse_time` in
  `engine/src/verify/timestamp.rs`, `ParsedTime::from_node` in
  `engine/src/parse/nested.rs`). A signingTime written as GeneralizedTime for
  a 1950-2049 date, and one with fractional seconds, therefore verify. The fraction then feeds
  the TIME-005 comparison. The
  `time-004-countersignature-fraction-*` cases (TIME-T018, renamed
  `tsa-005-bad-countersignature-fraction-*` by TSA-T012) pin a fraction;
  `tsa-005-bad-countersignature-signing-time-not-time` pins a non-Time value.
- **Evidence:** RFC 5652 section 11.3 (rfc5652.txt:2306-2308, 2324-2325): "Dates between 1 January
  1950 and 31 December 2049 (inclusive) MUST be encoded as UTCTime." and "GeneralizedTime values
  MUST NOT include fractional seconds."
- **What the references do:** both accept these encodings. OpenSSL never decodes the value: its
  attribute table limits only counts (`crypto/cms/cms_att.c:46`, `:213-243`). Bouncy Castle reads
  it with `Time.getInstance`, which takes any UTCTime or GeneralizedTime
  (`SignerInformation.java:715-731`; `ASN1GeneralizedTime` keeps fractions). So rssig follows
  the references over the RFC, but the entry neither says so nor says why.
- **Severity:** medium (an unrecorded departure that accepts more than the RFC, on an
  acceptance pin; the references back it).
- **Suggested fix:** State the choice in TSA-005, with RFC 5652 11.3 and the reference lines,
  and add a case for each encoding. Keeping the acceptance is not ask-first. Rejecting both
  forms, as the RFC requires, changes the rule of TSA-005, a Decided entry that pins
  acceptance, so it is ask-first (TSA-T012).
- **Finished:** TSA-T012 (PR #393). The owner chose to enforce the RFC on
  2026-12-23, and TSA-005 rejects both forms and cites both references.

### F6. TSA-003: Microsoft's TSA EKU statement is not cited, and requiring the EKU to be exclusive for PKCS#9 countersignatures rests on RFC 3161 alone

- **Status / Pins:** Decided / acceptance.
- **Checks:** 1, 3, 5.
- **What is wrong:** The entry applies RFC 3161 section 2.3 ("only one instance [...]
  id-timeStamping") to countersignatures too. RFC 3161 does not govern PKCS#9
  countersignatures. Authenticode's profile is Microsoft's, and authpe.txt "Timestamp Processing"
  says only: "The TSA certificate that is used to sign the timestamp contains the following EKU:
  szOID_PKIX_KP_TIMESTAMP_SIGNING 1.3.6.1.5.5.7.3.8". The entry correctly says Microsoft
  documents nothing on the critical bit. It omits what Microsoft does document, and it does not
  record that exclusivity is stricter than "contains" for the countersignature profile.
- **Severity:** low (a fail-closed departure and a missing citation).
- **Suggested fix:** Quote authpe beside RFC 3161, and record exclusivity as rssig's extension of
  RFC 3161 to countersignatures. Not ask-first. Relaxing exclusivity for countersignatures would
  be ask-first.

### F7. TSA-004: RFC 5652 explicitly allows several countersignature values and attributes; the entry does not record that it departs

- **Status / Pins:** Decided / acceptance.
- **Check:** 5.
- **Evidence:** RFC 5652 11.4 (rfc5652.txt:2386-2392): "A countersignature attribute can have
  multiple attribute values." and "The UnsignedAttributes in a signerInfo may include multiple
  instances of the countersignature attribute." tsauth.txt: "In principle, a sequence of such
  countersignatures may be present." authpe.txt describes "a PKCS #9 v1 countersignature", in
  the singular. The entry's written argument (any selection rule lets an attacker pick the time)
  is a reason, but the entry does not say the RFC allows what it rejects.
- **Severity:** low (fail-closed).
- **Suggested fix:** Add the RFC 5652 11.4 and Microsoft quotes to Sources, and say the rule
  rejects what RFC 5652 permits, and why. Not ask-first.

### F8. TIME-004: rejects a future timestamp, which neither reference checks; the entry implies there is no reference equivalent

- **Status / Pins:** Decided / acceptance. Decided by: "written argument".
- **Check:** 5.
- **Evidence:** OpenSSL `int_ts_RESP_verify_token` (`crypto/ts/ts_rsp_verify.c:324-380`) never
  compares genTime with the verification time. Bouncy Castle `TimeStampToken.validate`
  (`TimeStampToken.java:352-441`) checks only that the TSA certificate is valid at genTime.
- **Severity:** low (a fail-closed, unrecorded departure).
- **Suggested fix:** Say that both references accept a token dated after the verification time,
  and why rssig does not. Not ask-first.

### F9. TIME-002: the notBefore-at-signing-time check is called a written choice, but RFC 3161 and Microsoft state it

- **Status / Pins:** Decided / acceptance.
- **Checks:** 3, 4.
- **Evidence:** RFC 3161 Appendix B step 4: "The date/time indicated by the TSA MUST be within the
  validity period of the signer's certificate". authpe: timestamped "During the validity period
  of the signing certificate". The extension to intermediates is rssig's.
- **Severity:** low.
- **Suggested fix:** Cite both, and keep "written choice" only for the intermediate part. Not
  ask-first.

### F10. TSA-001: the binding is documented by Microsoft and RFC 3161 Appendix A, but the entry cites "the Authenticode convention" and RFC 3161 2.4.2

- **Status / Pins:** Decided / acceptance. Decided by: "written argument".
- **Checks:** 2, 3.
- **Evidence:**
  - authpe.txt, "Authenticode Timestamp": the countersignature "signs [...] the hash value of the
    SignerInfo structure's encryptedDigest field", and Message Digest "is set to the hash value
    of the SignerInfo structure's encryptedDigest value".
  - tsauth.txt: "The object that is signed in the countersignature is the original signature
    (that is, the EncryptedDigest of the original SignerInfo)."
  - RFC 3161 Appendix A (rfc3161.txt:1096-1098): "The value of messageImprint field within
    TimeStampToken shall be a hash of the value of signature field within SignerInfo". Section
    2.4.2 defines messageImprint generically, not this binding.
- **Severity:** low (citation; the rule agrees with every source).
- **Suggested fix:** Cite authpe, tsauth and RFC 3161 Appendix A. Decided by could become
  "Microsoft documents" for the countersignature and the RFC for the token. Not ask-first.

### F11. TSA-010: OpenSSL and Bouncy Castle lines are from other releases (already tracked as TSA-T010)

- **Status / Pins:** Observed / acceptance.
- **Check:** 2.
- **What is wrong:** The entry cites OpenSSL 3.3.2 and bcpkix 1.84. TSA-T010 already tracks
  this, so it is not new. For that task, the lines at the pinned commits are:
  - OpenSSL 3a3f1356: `crypto/cms/cms_att.c:46` (signingTime without `CMS_ATTR_F_REQUIRED_COND`),
    `:213-243` (`cms_check_attribute`) and `:254-272` (`ossl_cms_si_check_attributes`), called
    from `CMS_SignerInfo_verify` at `crypto/cms/cms_sd.c:1320`.
  - bc-java e03fee0b: `pkix/src/main/java/org/bouncycastle/cms/SignerInformation.java:650-660`
    ("has to be validated if present"), `:715-731` (`getSigningTime`) and `:277`
    (`getCounterSignatures`).

  The Microsoft quote matches authpe.txt.
- **Severity:** low (tracked).
- **Suggested fix:** Finish TSA-T010 with the lines above.

### F12. No entry records that rssig revocation-checks the TSA chain, which Windows does not by default

- **Revocation checking of the TSA chain.** authpe.txt says "Revocation checking is turned off by
  default for checking the validity of the timestamping certificate." rssig revocation-checks
  the TSA chain against the store-wide CRLs (TIME-012 and CRL-028 mention it). RFC 3161 section
  2.2 says the TSA certificate status "SHOULD be checked", so the crypto authority supports it.
  It departs from the Windows default, and no TIME or TSA entry records the departure. It is
  fail-closed. This task records it, in the entry of the index that asks the question
  ([Which index](../decisions.md#which-index)), with RFC 3161 as its reason.
  TIME-017 (TSA-T013, PR #295) already records the departure for the TSA's own
  certificate; what is left is the record for the TSA's chain as a whole.

## Checked, no finding

- **TIME-005:** citations verified.
  - OpenSSL `x509_vfy.c:411-415` (comment; `get0_best_issuer_sk` at :425, validity preference
    at :442).
  - OpenSSL `ossl_x509_check_cert_time` at `:2503-2540`.
  - Bouncy Castle `PKIXCertPathBuilderSpi.java:209` and `:253-262`.
  - Bouncy Castle `RFC3280CertPathUtilities.java:1292`.
  - The difference between OpenSSL's whole seconds and Bouncy Castle's milliseconds is recorded.
- **TIME-006:** RFC 5280 4.1.2.5. OpenSSL `x509_vfy.c:2517-2536` and Bouncy Castle
  `checkValidity` are both inclusive at both bounds, so they agree with the rule. "Written
  argument" could read "references agree", which is cosmetic.
- **TIME-008, TIME-009, TIME-010, TIME-012, TIME-013, TIME-014:** written choices or diagnostics
  with no reference claim to contradict (see the out-of-scope note for TIME-012's premise).
- **TIME-011:** both claims verified. OpenSSL `verify_chain` checks revocation (`x509_vfy.c:276`)
  before `internal_verify` validity (`:284`, `:2649`). Bouncy Castle `processCertA` checks
  validity (`RFC3280CertPathUtilities.java:1292`) before the revocation checker (`:1306-1311`).
  The entry gives no line numbers, which is minor.
- **TSA-002.**
- **TSA-006:** citations verified at 3a3f1356:
  - `ts_rsp_verify.c:341-343`, `:364-368`, `:369-373`, `:567-591` and `:594-602`.
  - `include/openssl/ts.h:391-404`.
  - `crypto/x509/v3_genn.c:115-153`.

  Bouncy Castle `TimeStampTokenInfo.java:96-99` and `TimeStampToken.java:352-441` were also
  verified. Decided by "owner".
- **TSA-007.**
- **TSA-008:** verified:
  - OpenSSL `v3_purp.c:807-809` and `:896-899`.
  - OpenSSL `x509_vfy.c:4054-4058` and `:4256-4260`.
  - OpenSSL `ts_rsp_verify.c:112-159`.
- **TSA-009:** `v3_purp.c:1149-1157` and `TSPUtil.java:181-191` verified.
- **TSA-003's own citations are accurate** (F4 and F6 are about what the entry omits or
  misstates):
  - OpenSSL `v3_purp.c:1149-1151` and `:1153-1157`, and `ts_rsp_verify.c:211`.
  - Bouncy Castle `TSPUtil.java:181-184` and `:188-191`, and `TimeStampToken.java:410`.
- **TSA-005's OID citations are accurate:**
  - OpenSSL `ts_asn1.c:88`, and `a_object.c:246`, `:259` and `:289`.
  - Bouncy Castle `TSTInfo.java:62`, `ASN1ObjectIdentifier.java:34`, `:306` and `:353`, and
    `ASN1RelativeOID.java:364-383`.

## Could not check

- **What Windows actually does, beyond its documents.** This covers whether WinVerifyTrust accepts
  a TSA EKU that is not exclusive (F6), several timestamps (F7), a GeneralizedTime or fractional
  signingTime (F5), and the time at which it validates the TSA chain (F2). No Windows host was
  available, and the audit is read-only. The findings rest on the documents only, and this
  task ends this item by making each entry claim only what the documents say, never what
  Windows does.
- **webpki 0.103.16 and BoringSSL claims inside these entries (for example TIME-009's
  ranking).** These sources were not part of the pinned set for this audit and were not
  opened.
