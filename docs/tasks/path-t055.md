# PATH-T055 docs: Correct the PATH- entries' sources and departures the decision audit found

Task detail for **PATH-T055** in [TODO.md](../../TODO.md), which keeps the ID,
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
verdict and no rule. F1 is a behaviour question tracked on its own as
PATH-T054 and only cross-referenced here; the PATH-007 parts of F2 are
recorded here, including the choice for a signer that lists serverAuth
beside codeSigning (OpenSSL rejects it, Bouncy Castle accepts it). Where a
finding shows that following a reference would change a verdict (F3, F5,
F6), record the choice; open a task only if the change is wanted, and that
task is ask-first when it changes the rule of a Decided entry that pins
acceptance.

Before writing a correction, read the cited lines again at the pinned commit:
a finding here is a reading, not a pinned result. A finding judged wrong on
reading is closed in the PR description with the reason. Each item under
"Could not check" ends as a citation checked and written, a citation
removed with the claim it supported, or a new task; none stays a note.

## Scope and sources

References read at the pinned commits: OpenSSL 3a3f1356 and bc-java e03fee0b
(local clones), webpki 0.103.16 and x509-cert 0.2.5 (cargo registry), the
Authenticode PE specification (`authpe.txt`), RFC 5280 (docs/rfc/rfc5280.txt).
Nothing was built or run.

## Findings

### F1. PATH-007: Microsoft documents the code-signing EKU rule, and the pinned case contradicts it

- **Settled by PATH-T054** (PR #290): the owner chose Microsoft's rule, with
  the configured root counted as part of the chain; PATH-007 now cites it and
  the case is `path-007-good-leaf-no-eku`. The reading below is the audit's,
  of the entry before that PR.
- **Status / Pins:** Decided / acceptance
- **Checks:** 1 (authority conflict), 4 (status mismatch)
- **Severity:** high under the brief's definition (an acceptance rule contradicting its
  authority). The contradiction is fail-closed: rssig rejects more than Microsoft, it does not accept more.
- **What is wrong:** The entry says "Decided by: written choice" and "Written argument:
  an Authenticode signer must be a code-signing certificate; no Windows equivalence is
  claimed". It never cites the Microsoft rule. The Authenticode PE specification states one
  (Windows Authenticode Portable Executable Signature Format, version 1.0, March 21, 2008,
  https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx,
  section "Certificate Processing"; `authpe.txt`:334-335):
  > "The signing certificate must contain either the extended key usage (EKU) value for
  > code signing, or the entire certificate chain must contain no EKUs. The following is
  > the EKU value for code signing: szOID_PKIX_KP_CODE_SIGNING 1.3.6.1.5.5.7.3.3"

  Case `path-007-bad-leaf-no-eku` (and the MSI twin `path-007-msi-*`, which uses the same
  generator) uses a chain with no EKU anywhere. The generator's
  `certificate` function (`engine/src/tests/certificate_paths.rs`) gives an EKU only to the leaf (`if !ca`),
  and the `leaf-no-eku` label removes it (in `generate`). Under Microsoft's documented rule that
  chain is acceptable. rssig pins `invalid_eku` at `certificate`.
- **The crypto references:** OpenSSL 3a3f1356 has an equivalent purpose that the entry also
  does not cite: `X509_PURPOSE_CODE_SIGN`, `crypto/x509/v3_purp.c:71-73`, checked by
  `check_purpose_code_sign` at `:1161-1212`. Like rssig, it requires the leaf EKU
  explicitly (`:1204-1207`). Bouncy Castle leaves EKU to the caller. So the references
  disagree with Microsoft, and the entry has to record its choice.
- **Fix:** Cite the Microsoft rule and record the departure and why (no Windows equivalence
  is claimed; OpenSSL's codesign purpose agrees). Then the case pins a recorded departure.
  Recording it is decide-and-tell. Accepting a chain with no EKU anywhere would accept more,
  so that is ask-first (AGENTS.md, "Ask the owner first").

### F2. PATH-007: references exist and differ, but the entry says there is no equivalent

- **Status / Pins:** Decided / acceptance
- **Checks:** 4, 5
- **Severity:** medium
- **What is wrong:** "Written choice" means there is no reference equivalent
  (docs/decisions.md, "Entry format"). OpenSSL 3a3f1356 `check_purpose_code_sign`
  (`v3_purp.c:1161-1212`) is an equivalent, and it differs from PATH-007 in both
  directions:
  - **Intermediates:** For a non-leaf, OpenSSL checks only `check_ca` ("If non_leaf is true
    we must check if this is a valid CA certificate", `:1166-1171`). It never reads an
    intermediate's EKU. Bouncy Castle reads none either. rssig rejects an intermediate
    whose EKU lacks codeSigning (`path-007-bad-ca-eku`, `invalid_eku` at
    `certificate_chain`). That rejects more than both references, and only webpki is
    cited as support.
  - **Leaf:** OpenSSL also rejects a leaf EKU that lists anyExtendedKeyUsage or serverAuth
    beside codeSigning (`:1208-1209`). PATH-T035 already tracks anyEKU. serverAuth beside
    codeSigning is tracked nowhere.
- **Fix:** Cite OpenSSL's codesign purpose and Bouncy Castle (no check). Record the
  intermediate-EKU rule as a departure that rejects more (decide-and-tell). Record in
  PATH-007 the choice for a signer that lists serverAuth beside codeSigning; open a task only
  if it is to be rejected. No case pins such a leaf, but PATH-007 is Decided and pins
  acceptance, so a rule that rejects it is ask-first.

### F3. PATH-008: OpenSSL's codesign purpose rejects what the leaf rule accepts; entry claims no equivalent

- **Status / Pins:** Decided / acceptance
- **Checks:** 4, 5
- **Severity:** medium
- **What is wrong:** The entry cites only RFC 5280 section 4.2.1.3 and calls itself a
  "written argument". OpenSSL 3a3f1356 `check_purpose_code_sign` requires the leaf
  keyUsage to be:
  - present (`v3_purp.c:1186-1187`);
  - with digitalSignature (`:1188-1189`);
  - without keyCertSign or cRLSign (`:1190-1191`);
  - critical ("Key Usage MUST be critical", `:1193-1201`).

  rssig accepts a leaf with no keyUsage (`path-008-good-leaf-no-ku`) and a noncritical one.
  Bouncy Castle does not check a leaf's keyUsage. So the references differ and the entry
  records no choice. A leaf asserting keyCertSign is tracked by PATH-T034. The intermediate
  rule (keyCertSign when keyUsage is present) agrees with both references:
  - OpenSSL: `check_ca` with `ku_reject`, `v3_purp.c:928-932`;
  - Bouncy Castle: `prepareNextCertN`, `RFC3280CertPathUtilities.java:2023-2042`.
- **Fix:** Cite both references. Record that rssig follows Bouncy Castle for the leaf
  (absent keyUsage, criticality not required) and agrees with both for intermediates.
  Recording is decide-and-tell. Requiring keyUsage would reject more, which is the agent's
  call, but the entry is Decided and pins acceptance, so changing its rule is ask-first
  (AGENTS.md, "Ask the owner first").

### F4. PATH-003: "a CA cannot sign" rejects more than both references and the RFC step it cites

- **Status / Pins:** Decided / acceptance
- **Checks:** 2, 5
- **Severity:** medium
- **What is wrong:** The entry cites RFC 5280 sections 4.2.1.9 and 6.1.4 (k) for all three
  parts. Section 6.1.4 is "Preparation for Certificate i+1", which applies only to
  certificates 1 to n-1. Step (k) reads: "If certificate i is a version 3 certificate,
  verify that the basicConstraints extension is present and that cA is set to TRUE"
  (rfc5280.txt:4692-4695, 4827-4829). It says nothing of the end certificate, and section
  4.2.1.9 does not forbid an end entity with cA=TRUE.
  - **OpenSSL 3a3f1356:** It accepts a CA leaf. `check_extensions` starts with
    `must_be_ca = -1`, "we accept both CA and non-CA certificates"
    (`crypto/x509/x509_vfy.c:616-626`, `:648-652`). Its codesign purpose does not test
    `EXFLAG_CA` on the leaf (`v3_purp.c:1170-1211`).
  - **Bouncy Castle:** It runs `prepareNextCertK` only for i < n
    (`PKIXCertPathValidatorSpi.java`, 6.1.4 loop). Its wrap-up has no basicConstraints
    check.

  Case `path-003-bad-leaf-ca` (webpki's `CaUsedAsEndEntity`) pins a rule that rejects more
  than both references. The departure is not recorded.
- **Fix:** Cite the references and record the departure and its reason (webpki's rule kept,
  fail-closed). Decide-and-tell. Not ask-first unless the leaf rule is dropped (that accepts
  more).

### F5. PATH-011: OpenSSL judges the trust anchor; the entry records only webpki and RFC 5280

- **Status / Pins:** Decided / acceptance
- **Checks:** 4, 5
- **Severity:** medium
- **What is wrong:** The entry is a "written choice" citing RFC 5280 section 6.1.1 (d) and
  webpki. The references differ, and the entry does not record that.
  - **Bouncy Castle e03fee0b** agrees with rssig. It treats the anchor as name and key, and
    only checks that its TBSCertificate decodes (`PKIXCertPathValidatorSpi.java:137-142`,
    `checkCertificate` at `:498-523`, working name and key at `:236-247`).
  - **OpenSSL 3a3f1356** checks the anchor certificate in several places:
    - Validity: `internal_verify` runs `ossl_x509_check_cert_time` on every certificate,
      "In addition to RFC 5280 requirements do also for trust anchor cert"
      (`x509_vfy.c:2645-2648`).
    - Extensions: `check_extensions` loops over the whole chain, anchor included
      (`:636-784`). It fails a duplicate extension (`:640-641`), an unhandled critical
      extension (`:642-644`), and, with `must_be_ca = 1`, an anchor for which
      `X509_check_ca` is 0 (`:653-659`). That covers cA=FALSE, and a keyUsage without
      keyCertSign (`check_ca`, `v3_purp.c:928-932`).

  So rssig accepts paths to an expired root, a cA=FALSE root, or a root whose keyUsage lacks
  keyCertSign. OpenSSL rejects them. PATH-013's sources say OpenSSL marks a root like any
  certificate, but PATH-011, the entry that owns the rule, does not.
- **Fix:** Add both references and record that rssig follows Bouncy Castle and RFC 5280
  section 6.1.1 (d) against OpenSSL. Recording is decide-and-tell. Rejecting such roots
  changes PATH-011's rule, a Decided entry that pins acceptance, so it is ask-first.

### F6. PATH-009 (and PATH-002): OpenSSL does not try a second candidate; the entries record no choice

- **Status / Pins:** Decided / acceptance
- **Checks:** 4, 5
- **Severity:** medium
- **What is wrong:** PATH-009 pins `path-009-good-ca-ku-first` and `-last`: a candidate
  without keyCertSign does not stop the search, in either order. Its only source is a
  written argument. OpenSSL 3a3f1356 finds untrusted issuers with
  `get0_best_issuer_sk(ctx, 0, ...)` (`x509_vfy.c:4176`). With `check_signing_allowed`
  = 0 it does not look at keyUsage. It returns the first candidate that `check_issued`
  accepts (names, AKID, key type: `ossl_x509_likely_issued`, `v3_purp.c:1287-1325`) and
  whose validity is acceptable (`x509_vfy.c:425-450`). `verify_chain` then fails that one
  chain in `check_extensions` with `X509_V_ERR_INVALID_CA` and builds no other
  (`x509_vfy.c:266-303`). So OpenSSL rejects the "bad candidate first" order. Bouncy Castle
  tries every issuer (`PKIXCertPathBuilderSpi.java:252-262`) and accepts both.

  PATH-032 already records this OpenSSL behaviour and the owner's choice to follow it for
  copies of one certificate. PATH-009 itself does not say that it follows Bouncy Castle
  against OpenSSL for distinct candidates. PATH-002's "in either order" for a same-name,
  wrong-key issuer has the same unrecorded difference. In OpenSSL it holds only when an
  authorityKeyIdentifier tells the candidates apart. I did not check the fixtures' AKIDs.
- **Fix:** Cite both references in PATH-009 and PATH-002, and state that they follow Bouncy
  Castle and depart from OpenSSL. Decide-and-tell (recording only). Narrowing to OpenSSL's
  behaviour would reject more and change a Decided rule, so it needs the owner.

### F7. PATH-014: the "not followed" claim about OpenSSL is false at the pinned commit

- **Status / Pins:** Observed / acceptance
- **Checks:** 2
- **Severity:** medium (wrong sources on an acceptance pin)
- **What is wrong:** The entry cites OpenSSL 3.3 (7f736187) and says: "Not followed: OpenSSL
  and BoringSSL look for a repeat only of the extensions they cache, so a certificate that
  repeats another extension (authorityInfoAccess, an unfamiliar OID) verifies there. rssig
  rejects it, as RFC 5280 and Bouncy Castle do".

  At OpenSSL 3a3f1356, `scan_ext_flags` (`crypto/x509/v3_purp.c:461-545`, "A certificate
  MUST NOT include more than one instance of an extension.") sets `EXFLAG_DUPLICATE` for
  any repeated extension. It uses a bitset for known NIDs and a SipHash table for unknown
  OIDs (`:483-488`, `:536-539`). It is called from `ossl_x509v3_cache_extensions` (`:831`).
  `check_extensions` fails every chain certificate so flagged: "RFC 5280, 4.2: a given
  extension MUST NOT appear more than once", `X509_V_ERR_DUPLICATE_EXTENSION`
  (`crypto/x509/x509_vfy.c:639-641`). So OpenSSL at the pinned commit agrees with rssig for
  every extension. Bouncy Castle e03fee0b still rejects a repeat in strict parsing
  (`core/src/main/java/org/bouncycastle/asn1/x509/Extensions.java:131-138`, `reportProblem`
  throws when `errors == null`, `:147-155`). The cited Bouncy Castle commit is bb81bfa7,
  not e03fee0b, though the content holds.
- **Fix:** Re-cite at 3a3f1356 and e03fee0b and drop the "Not followed" item. The entry
  could become Decided by "references agree" (decide-and-tell). Not ask-first.

### F8. PATH-005: anchor name constraints follow OpenSSL against Bouncy Castle, not recorded

- **Status / Pins:** Decided / acceptance
- **Checks:** 4, 5
- **Severity:** low (rejects more; the RFC lets the anchor carry constraints)
- **What is wrong:** "A configured anchor's name constraints are applied too" is a written
  argument.
  - **OpenSSL 3a3f1356** applies the anchor certificate's nameConstraints ("Trust anchor not
    strictly speaking needed but if it includes constraints it is to be assumed it expects
    them to be obeyed", `x509_vfy.c:874-881`).
  - **Bouncy Castle e03fee0b** applies only constraints the caller passes in the
    `TrustAnchor` (`trust.getNameConstraints()`, `RFC3280CertPathUtilities.java:1435-1445`).
    It does not apply the anchor certificate's extension.

  The other parts agree with OpenSSL's default. It checks a leaf CN against DNS constraints
  only with `X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT` (`x509_vfy.c:886-899`).
- **Fix:** Cite both references and record the choice. Decide-and-tell.

### F9. PATH-013: Decided entry cites non-pinned commits

- **Status / Pins:** Decided / acceptance
- **Checks:** 2
- **Severity:** low (citation drift; the content holds at the pinned commits)
- **What is wrong:** The entry cites OpenSSL 3.3 (7f736187), Bouncy Castle bb81bfa7 and
  BoringSSL 289645a4, not 3a3f1356 and e03fee0b. At 3a3f1356 the cited functions have
  moved:
  - `ossl_x509v3_cache_extensions` is at `v3_purp.c:580-850` (eight `EXFLAG_INVALID`
    checks at `:630-662`, `:665-693`, `:695-712`, `:765-767`, `:809-828`);
  - `ossl_x509_likely_issued` is at `v3_purp.c:1287-1325`;
  - `X509_check_ca` is at `v3_purp.c:975-981`;
  - `X509_V_ERR_INVALID_CA` is at `x509_vfy.c:648-663`.

  The claimed behaviour still holds. The Bouncy Castle lines (`:1015-1022`, `:1505-1512`,
  `:1765-1773`) match e03fee0b. One addition at 3a3f1356 is not in the "not followed" list:
  OpenSSL also marks a negative or over-255 pathLenConstraint invalid (`:641-658`). rssig
  agrees, because x509-cert 0.2.5 decodes `path_len_constraint` as `Option<u8>`.
- **Fix:** Re-cite at the pinned commits. Decide-and-tell.

### F10. PATH-023 and PATH-029: rejections stricter than one or both references, not recorded

- **Status / Pins:** Observed / acceptance
- **Checks:** 5
- **Severity:** low (Observed, rejects more)
- **PATH-023:** rssig refuses any written minimum or maximum, even an explicit minimum 0.
  OpenSSL 3a3f1356 rejects them (`X509_V_ERR_SUBTREE_MINMAX`) only when a name of the
  subtree's type is compared, and it accepts minimum 0 (`nc_minmax_valid`,
  `crypto/x509/v3_ncons.c:484-500`, called at `:527-529` and `:551-553`). Bouncy Castle
  parses the fields (`GeneralSubtree.java:62-89`) and never checks them in validation.
  For the minimum and maximum, only RFC 5280 and webpki are cited (PATH-T033
  cites OpenSSL and Bouncy Castle for the entry's other rules).
- **PATH-029:** It cites OpenSSL's 1,000-node cap. Bouncy Castle e03fee0b also caps the
  tree, at 8,192 live nodes after each certificate
  (`CertPathValidatorUtilities.checkPolicyTreeSize`, `:440-454`, called from
  `RFC3280CertPathUtilities.java:1238`). The entry does not say the references differ or
  why OpenSSL's tighter count was chosen.
- **Fix:** Add the missing references and the choice. Decide-and-tell.

### F11. "Written argument" on entries the references settle

- **Status / Pins:** Decided / acceptance (PATH-001, PATH-004, and the intermediate halves
  of PATH-003 and PATH-008)
- **Checks:** 4
- **Severity:** low
- **What is wrong:** docs/decisions.md defines "written argument" as having no reference
  equivalent. OpenSSL and Bouncy Castle both have equivalents, and they agree with rssig:
  - an intermediate must be a CA: OpenSSL `x509_vfy.c:653-659`, Bouncy Castle
    `prepareNextCertK` `:1941-1968`;
  - pathLenConstraint: OpenSSL `x509_vfy.c:752-755`, Bouncy Castle `prepareNextCertM`
    `:1993`;
  - keyCertSign: see F3;
  - a trust anchor is required: OpenSSL `check_trust`, Bouncy Castle `findTrustAnchor`.

  "Decided by" should read "references agree", with the sources cited. PATH-016 (the
  65,534-octet bound) and PATH-024 (six intermediates; OpenSSL's default profile allows
  depth 100, `x509_vpm.c:946`, and Bouncy Castle has no bound) have a similar omission.
  Their written argument does not say that both references accept more.
- **Fix:** Relabel and cite. Decide-and-tell (changing a label is not a rule change).

## Checked, no finding

PATH-006 (OpenSSL `v3_purp.c:311-348`, `:549-552`, `x509_vfy.c:642-644`, `:748-749`;
Bouncy Castle `PKIXCertPathValidatorSpi.java:400-415`, `:461-478`,
`RFC3280CertPathUtilities.java:2044`, `:2212`, and webpki `cert.rs:290`, `x509.rs:26-31`
all verified), PATH-010, PATH-012, PATH-015, PATH-017 (both references compare the two
AlgorithmIdentifiers strictly: `x_algor.c:111-120`, `X509SignatureUtil.java:48-64`),
PATH-018, PATH-019, PATH-020, PATH-021, PATH-022 (departures tracked in PATH-T036),
PATH-025 (webpki ranks verified), PATH-026, PATH-027 (Bouncy Castle `:865`, `:920`,
`:937`, `:1072`, `:2246`; OpenSSL `pcy_map.c:36-38`, `pcy_cache.c:48-61`,
`x509_vfy.c:266-303`), PATH-028 (`v3_cpols.c:64-85`, `pcy_cache.c:72`, `:115-117`,
`:128-139`, `:172`, `pcy_tree.c:154`), PATH-030, PATH-031, PATH-032 (`x_all.c:133-142`,
`a_verify.c:188`, `tasn_enc.c:151`, `tasn_utl.c:189-203`, `x_x509.c:18-29`,
`x509_vfy.c:424-460`, `:4175-4190`; Bouncy Castle `X509CertificateImpl.java:618-636`,
`TBSCertificate.java:361-376`, `PKIXCertPathBuilderSpi.java:244-262`), PATH-033
(`a_object.c:246`, `:289`; `ASN1RelativeOID.java:364-383`), PATH-034 (`x_name.c:195`,
`:398-418`, `asn1.h.in:498`, `tasn_dec.c:268-271`, `:957-959`, `a_mbstr.c:128-130`,
`:363`; `ASN1UniversalString.java:88-103`, `IETFUtils.java:564-601`).

## Could not check

- **BoringSSL (289645a4) citations in PATH-013 and PATH-014:** there is no local copy.
- **The OpenSSL 3.3 (7f736187) and Bouncy Castle bb81bfa7 line numbers in PATH-013 and
  PATH-014:** I read the pinned commits instead (F7, F9).
- **The "measured with OpenSSL 3.0.13" claims in PATH-032:** I did not run them, because
  the brief forbids running tools.
- **webpki 0.103.17 behaviour named in PATH-006:** only 0.103.16 is available locally.
- **PATH-002 fixtures:** I did not check whether their AKIDs would let OpenSSL tell the
  same-name candidates apart (F6).
- **The Microsoft CERT_TRUST_STATUS quote in PATH-027:** I did not re-fetch it.
- **OpenSSL's trusted-first handling for PATH-010's cross-signed cases:** I did not trace
  it in full.
