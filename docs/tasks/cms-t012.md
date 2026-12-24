# CMS-T012 docs: Correct the PE-, POLICY-, CMS- and LIMIT- entries' sources and departures the decision audit found

Task detail for **CMS-T012** in [TODO.md](../../TODO.md), which keeps the ID,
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

Correct each entry's Sources, "Decided by" and Notes as the findings below say,
and record each departure in the entry that makes it. It changes no verdict and
no rule. Four findings are behaviour changes tracked on their own and only
cross-referenced here: F1 was carried out by CMS-T010 (CMS-010, PR #292), F2
was carried out by CMS-T009 (CMS-018, PR #291), F3 was carried out by PE-T005
(PE-008, PR #294, which also corrected POLICY-002's and PE-004's Sources) and
F4 was carried out by CMS-T011 (CMS-019, PR #302). F5 and F6 are settled by
CMS-T013, F7 by CMS-T017 and F8 by CMS-T015, each answered by the owner on
2026-12-23 ([cms-t013.md](cms-t013.md), CMS-008,
[cms-t015.md](cms-t015.md)): each corrects the Sources of the entries it
changes, and this task leaves those findings to them. F8 stays here if CMS-T015
has not merged first: record CMS-003's departure as it stands then. Record
F16's two departures (SpcSpOpusInfo not required; more than one unsigned
attribute accepted) in an entry, or open a task to change them.

Before writing a correction, read the cited lines again at the pinned commit:
a finding here is a reading, not a pinned result. A finding judged wrong on
reading is closed in the PR description with the reason. Each item under
"Could not check" ends as a citation checked and written, a citation
removed with the claim it supported, or a new task; none stays a note.

## Scope and sources

Scope: every entry of docs/pe-decisions.md, docs/policy.md, docs/cms.md and
docs/limit.md, at `main` ff5f790 on 2026-12-15.
Sources read at the pinned commits (OpenSSL 3a3f1356, bc-java e03fee0b,
osslsigncode 04c9aa7e, jsign cf5d2ce, relic 02c54d58, webpki 0.103.16 from the
cargo registry) and the Microsoft extracts (authpe.txt is
the Authenticode PE specification v1.0, 2008-03-21; pe.txt is PE Format,
updated 2026-09-10). Fetched: MS12-024 and RFC 6211.

Already known and not re-reported: POLICY-002/CMS-010 against the one-SignerInfo
rule (CMS-T008); CMS-007 against "only one digestAlgorithmIdentifier" (CMS-T009).

## Findings

### F1. CMS-010 accepts SignedData version 3, 4 or 5 in Authenticode envelopes; Microsoft says it must be 1

- **Finished:** by CMS-T010 in PR #292, on the owner's answer of
  2026-12-15: version 1 in every Authenticode format, primary and nested
  (CMS-010).
- **Entry:** CMS-010. Status: Decided. Pins: acceptance.
- **Checks:** 1 (authority conflict), 3 (only RFC 5652 cited for a Windows-format profile rule), 5 (unrecorded departure).
- **What is wrong:** the rule accepts "SignedData version 1, or 3, 4 or 5 as the
  envelope indicates" in every format. Which version an Authenticode SignedData
  carries is part of Authenticode's profile of the SignedData, a Windows-format
  rule, and Microsoft documents it as 1. The entry cites only RFC 5652 and
  RFC 2315. It never mentions Microsoft's rule or says that it departs from it.
  It says only that rssig "does not enforce RFC 5652's version-selection
  algorithm on a version 1 envelope", which is the reverse case.
- **Evidence:**
  - Microsoft, Authenticode PE v1.0, "Authenticode Profile of PKCS #7 SignedData", SignedData: "version — This field must be set to 1." (authpe.txt:117-119).
  - jsign cf5d2ce `jsign-core/src/main/java/net/jsign/asn1/authenticode/AuthenticodeSignedData.java:32-35` says Windows rejects anything else: "SignedData structure with the version set to 1 as expected by Authenticode. If the version is set to 3 as required by RFC 2630 (and later revisions) when the content type is not id-data, the signature is not recognized." Line 53 has `new ASN1Integer(1)); // version, must be 1`.
  - rssig `SignedData::parse` (`engine/src/cms.rs`) accepts `[1]` or the computed `cms_version` (3, 4 or 5) for every attached envelope, the Authenticode SpcIndirectDataContent ones included.
  - No committed Authenticode fixture uses v3: all 778 SpcIndirectDataContent envelopes in tests/fixtures are v1. The only exception is `bad-cms-signeddata-version.exe` (v9, rejected). So no case pins the acceptance, but the code allows it.
- **Severity:** high. It accepts what the authority says must not be.
- **Fix:** require version 1 for SpcIndirectDataContent envelopes, in PE on
  Microsoft's text and in the other Authenticode formats on the references
  (osslsigncode and jsign generate v1). RFC 3161 tokens keep 3 (or legacy 1),
  and detached RDP keeps 1. Add a v3 PE fixture paired with
  good-cms-structure.exe and cite Microsoft in CMS-010.
- **Ask-first:** yes. It changes the rule of a Decided acceptance entry, although it only rejects more. It fits the CMS-T008 question.

### F2. The SpcIndirectDataContent digest algorithm need not equal the SignerInfo's; Microsoft says it must

Done: PR #291 (CMS-T009) added
[CMS-018](../cms.md#cms-018-an-authenticode-signature-names-one-digest-algorithm-its-signers),
which rejects it in every Authenticode format. The finding below is as the
audit wrote it.

- **Entries:** PE-001 (Decided, acceptance), with CMS-007 (Decided, acceptance) beside it.
- **Check:** 5 (unrecorded departure; a Windows-format rule Microsoft documents).
- **What is wrong:** the image digest is computed with the algorithm in
  SpcIndirectDataContent's DigestInfo. The SignerInfo's messageDigest and
  signature use the SignerInfo's digestAlgorithm. Nothing requires the two to
  be equal, so a PE whose DigestInfo says SHA-384 and whose SignerInfo says
  SHA-256 verifies. No entry states or records this. CMS-T009 covers only
  digestAlgorithms against the SignerInfo, not the DigestInfo, the third member
  of Microsoft's rule.
- **Evidence:**
  - Microsoft, Authenticode PE v1.0, DigestInfo: "digestAlgorithm — This field specifies the digest algorithm that is used to hash the file. The value must match the digestAlgorithm value specified in SignerInfo and the parent PKCS #7 digestAlgorithms fields." (authpe.txt:212-213).
  - Microsoft, SignerInfo: "The digestAlgorithm value in the parent SignedData structure must match the digestAlgorithm value assigned in signerInfo." (authpe.txt:157).
  - rssig `indirect_digest` (`engine/src/cms.rs`) returns the DigestInfo algorithm, which `verify` in `engine/src/verify/integrity.rs` uses for the file digest. `verify_signer_inner` in `engine/src/cms.rs` uses the SignerInfo algorithm for messageDigest. No comparison exists: `grep` finds none in `engine/src/verify/`. The reported `digest_algorithm` (`verify_signer` in `verify/authenticode.rs`) is the DigestInfo one.
  - osslsigncode 04c9aa7e `osslsigncode.c:3126-3170` (`verify_content_member_digest`) does not compare them either. Microsoft is the authority here, though.
- **Severity:** high, by the brief's definition: it accepts what Microsoft says must match. The practical risk is small, since both digests must be acceptable algorithms.
- **Fix:** a new entry, beside CMS-007 and CMS-T009, that rejects a DigestInfo
  algorithm different from the SignerInfo's, with a paired fixture, in PE on
  Microsoft's text and in the other formats with a recorded reason.
- **Ask-first:** no if it is a new entry (it rejects more: "decide and tell"); yes if it is written into CMS-007's or PE-001's rule.

### F3. POLICY-002 says Microsoft documents no rule for several certificate-table entries; PE Format requires unique revision and type

- **Finished:** by PE-T005 in PR #294, on the owner's answer of 2026-12-15:
  one certificate-table entry in every PE, "unique" read per (wRevision,
  wCertificateType) pair, and its own code `duplicate_certificate_entry`
  (PE-008). The same PR corrected POLICY-002's and PE-004's Sources.
- **Entries:** POLICY-002 (Decided, acceptance); PE-004 (Observed, acceptance).
- **Checks:** 1 and 2.
- **What is wrong:**
  - POLICY-002's Sources open with "Microsoft documents no rule for several certificate-table entries or SignerInfos". The SignerInfo half is the known miss; the certificate-table half is a second one.
  - The PE Format page lets an entry carry any type only "as long as the entry has ... a unique wRevision value, and a unique wCertificateType value". Read as written, that rules out two revision-2.0 PKCS#7 entries.
  - The Authenticode PE document also speaks of one entry: "The Authenticode signature is in a WIN_CERTIFICATE structure".
  - PE-004 quotes only "can contain any certificate type" and drops the condition.
  - rssig verifies up to 64 revision-2.0 PKCS#7 entries, each SignerInfo as its own primary.
- **Evidence:**
  - PE Format, "The Attribute Certificate Table (Image Only)": "Attribute certificate table entries can contain any certificate type, as long as the entry has the correct dwLength value, a unique wRevision value, and a unique wCertificateType value." (pe.txt:1870).
  - Authenticode PE, "Extracting and Verifying PKCS #7" (authpe.txt:305).
  - osslsigncode `pe.c:609-631` and jsign `PEFile.java:360-375` read only the first entry. relic `peverify.go:91-107` verifies every entry.
- **Severity:** high if the text is read as written (the rule then accepts what Microsoft excludes). "Unique" could also be read as "a defined value", so say so when asking.
- **Fix:** put the multi-entry question into CMS-T008's owner question, or a sibling task, and correct POLICY-002's and PE-004's Sources either way.
- **Ask-first:** yes for any change to POLICY-002's rule. Correcting the Sources alone is decide-and-tell.

### F4. CMS-009 lets contentType, messageDigest and signingTime be unsigned, and countersignature be signed; RFC 5652, OpenSSL and Bouncy Castle reject both

- **Finished:** by CMS-T011 in PR #302, as the new entry CMS-019 beside
  CMS-009, decided without asking (it only rejects more, and CMS-009's rule
  is unchanged). The finding's "OpenSSL ... reject" holds
  for OpenSSL's CMS verifier only where it runs: it cannot decode an
  Authenticode SignedData (its PKCS#7 API, which can, checks no placement),
  its RFC 3161 verifier uses PKCS#7, and `CMS_verify` skips the check for a
  SignerInfo without signed attributes. Bouncy Castle rejects in every
  case. So the entry is Observed.
- **Entry:** CMS-009 (Decided, acceptance); the attribute rules have no other entry.
- **Checks:** 1 and 5.
- **What is wrong:** rssig checks only repeats (`attributes` in `engine/src/cms.rs`):
  contentType, messageDigest and signingTime in the signed set, and the nested
  signature in the unsigned set. So two cases pass the CMS layer:
  - a contentType, messageDigest or signingTime attribute among the unsigned attributes;
  - a countersignature (1.2.840.113549.1.9.6) among the signed attributes.

  RFC 5652 forbids both, and both references reject both. No entry records the
  departure.
- **Evidence:**
  - RFC 5652 sections 11.1, 11.2 and 11.3 say each attribute "MUST be a signed attribute or an authenticated attribute; it MUST NOT be an unsigned attribute" (docs/rfc/rfc5652.txt:2201-2202, 2247-2248, 2277-2278).
  - RFC 5652 section 11.4: "The countersignature attribute MUST be an unsigned attribute; it MUST NOT be a signed attribute" (:2359).
  - OpenSSL `crypto/cms/cms_att.c:224` (`(flags & type) == 0`) checks each listed attribute against the set it sits in (`:264-267`). `crypto/cms/cms_sd.c:1320` runs that check in `CMS_SignerInfo_verify`.
  - Bouncy Castle `cms/SignerInformation.java:681-685` throws "The ... attribute MUST NOT be an unsigned attribute"; `doVerify` (`:466,472`) reaches it for contentType and messageDigest, and `verify` (`:650`) for signingTime. `:615-619` throws "A countersignature attribute MUST NOT be a signed attribute".
- **Severity:** high, by the brief's definition: it accepts what the RFC and both references reject. Nothing rssig reads is affected, since these attributes are ignored where they are misplaced.
- **Fix:** reject in the CMS layer, with a paired fixture each, as a new entry beside CMS-009.
- **Ask-first:** no as a new entry that rejects more. Yes if it is written into CMS-009's Decided rule.

### F5. CMS-009's Sources misstate which attributes the references limit, and its owner decision rests on that

- **Entry:** CMS-009 (Decided, acceptance).
- **Checks:** 2 and 4.
- **What is wrong:**
  - The Sources say "OpenSSL and Bouncy Castle restrict only the listed attributes, so a repeated unknown OID is accepted".
  - "Decided by" says "narrowed to the attributes the references limit".
  - Both are wrong. OpenSSL also limits three ESS attributes, and Bouncy Castle also limits cmsAlgorithmProtect.
  - rssig accepts a repeat of any of the four, so the references differ, and the entry records no choice.
- **Evidence:**
  - OpenSSL `crypto/cms/cms_att.c:49-51` gives signingCertificate, signingCertificateV2 and receiptRequest `CMS_ATTR_F_ONLY_ONE | CMS_ATTR_F_ONE_ATTR_VALUE`, enforced at `:226-230`.
  - Bouncy Castle `cms/SignerInformation.java:588-589` reads cmsAlgorithmProtect through `getSingleValuedSignedAttribute` (`:678-712`, which rejects several instances or values).
  - Bouncy Castle `tsp/TimeStampToken.java:132,152` takes the first signingCertificate or signingCertificateV2 (`AttributeTable.get`) without rejecting a second.
- **Severity:** medium (wrong sources and status on a Decided acceptance pin).
- **Fix:** correct the Sources and record the choice for each of the four.
  Recording that rssig follows Bouncy Castle on the ESS attributes and OpenSSL
  on cmsAlgorithmProtect is decide-and-tell.
- **Ask-first:** keeping the current behaviour and recording it is not ask-first. Rejecting repeats changes CMS-009's Decided rule ("A repeat of any other OID ... passes"), so that is ask-first, though it rejects more.

### F6. CMS-011 treats cmsAlgorithmProtect as opaque; Bouncy Castle verifies it

- **Entry:** CMS-011 (Decided, acceptance).
- **Checks:** 4 and 5.
- **What is wrong:**
  - The rule says an unknown attribute's value "does not affect verification", and the Sources say both references "keep an unknown attribute's value as opaque ASN.1".
  - rssig counts RFC 6211's cmsAlgorithmProtect as unknown.
  - Bouncy Castle checks it against the SignerInfo's digestAlgorithm and signatureAlgorithm and rejects a mismatch. OpenSSL has no support for it.
  - The references therefore differ, and the entry records no choice.
- **Evidence:**
  - Bouncy Castle `cms/SignerInformation.java:585-605` (`verifyAlgorithmProtectionAttribute`, "CMS Algorithm Protection check failed for digestAlgorithm/signatureAlgorithm"), called from `doVerify` at `:469`.
  - At OpenSSL 3a3f1356 the OID is only registered (`crypto/objects/objects.txt:375`); nothing in crypto/cms reads it.
  - RFC 6211 section 3.1 (https://www.rfc-editor.org/rfc/rfc6211.txt, lines 369-380 of that text): "If a CMS validator supports this attribute ... If the fields are not the same (modulo encoding), then signature validation MUST fail."
- **Severity:** medium.
- **Fix:** record the choice in CMS-011, decide and tell. Adopting Bouncy Castle's check rejects more but changes CMS-011's Decided rule, so that is ask-first.

### F7. CMS-008 says "written choice" and cites no reference, but OpenSSL and Bouncy Castle differ on signed-attribute order

- **Finished:** by CMS-T017 in PR #389, on the owner's answer of 2026-12-23: the list is accepted in the order received, as OpenSSL does; the order of one attribute's values stays checked.
- **Entry:** CMS-008 (Decided, acceptance).
- **Checks:** 4 and 5.
- **What is wrong:**
  - "Written choice" means no reference has an equivalent, but both do, and they differ.
  - OpenSSL verifies the signed-attribute SET in the order received, so it accepts a correctly signed set in non-DER order. It does re-sort each attribute's value SET, so it rejects a non-canonical value order.
  - Bouncy Castle re-encodes the whole set as DER, sorting it, so it rejects both.
  - rssig rejects both: it follows Bouncy Castle and rejects more than OpenSSL on attribute order, without saying so.
- **Evidence:**
  - OpenSSL `crypto/cms/cms_asn1.c:405-412`: "When verifying attributes we need to use the received order. So we use SEQUENCE OF and tag it to SET OF"; used at `crypto/cms/cms_sd.c:1374-1375`.
  - OpenSSL value SETs: `crypto/x509/x_attrib.c:33` (`ASN1_SET_OF`), sorted on encode by `crypto/asn1/tasn_enc.c:279-283,417-470`.
  - Bouncy Castle `cms/SignerInformation.java:346-351` (`getEncoded(ASN1Encoding.DER)`) and `asn1/ASN1Set.java:368-385` (`toDERObject` sorts).
- **Severity:** medium (status mismatch on a Decided acceptance pin).
- **Fix:** record the comparison and set "Decided by" to "Bouncy Castle followed" with the OpenSSL departure written down, or keep "written choice" and state the difference. Decide and tell.

### F8. CMS-003 matches the signer's issuer by exact bytes; both references compare names canonically

- **Entry:** CMS-003 (Decided, acceptance).
- **Checks:** 4 and 5 (a stricter departure that is not recorded).
- **What is wrong:**
  - rssig compares the sid issuer with each certificate's re-encoded issuer DER byte for byte (`verify_signer_inner` in `engine/src/cms.rs`, `universal_string::name_der`).
  - OpenSSL and Bouncy Castle both match canonically: case-folded and string-type-normalized in OpenSSL, through the X500Name style in Bouncy Castle.
  - So a sid whose issuer is written differently from the certificate's (UTF8String against PrintableString, or other case) finds the signer in both references and fails in rssig.
  - The Sources' "References agree" covers only the no-match failure. The same exact comparison decides what CMS-004 counts as matching.
- **Evidence:**
  - OpenSSL `crypto/cms/cms_lib.c:711-718` (`ossl_cms_ias_cert_cmp` calls `X509_NAME_cmp`) and `crypto/x509/x509_cmp.c:293-323` (compares `canon_enc`).
  - Bouncy Castle `cert/selector/X509CertificateHolderSelector.java:124-125` and `asn1/x500/X500Name.java:265-290` (`style.areEqual`).
- **Severity:** medium (an incomplete source on a Decided acceptance pin; it fails closed).
- **Fix:** record the departure and its reason in CMS-003. Decide and tell.

### F9. CMS-013 cites the Authenticode PE document for SpcNestedSignature, which it does not contain

- **Entry:** CMS-013 (Decided, acceptance).
- **Check:** 2.
- **What is wrong:**
  - Sources: "Microsoft Authenticode PE format (SpcNestedSignature, OID 1.3.6.1.4.1.311.2.4.1)".
  - The v1.0 document mentions neither nested signatures nor that OID: not in authpe.txt, and not in the docx's `word/document.xml`.
  - It says the opposite: "In Authenticode, this set contains only one Attribute object, which contains an Authenticode timestamp" (authpe.txt:173).
  - Microsoft documents nesting in SignerSignEx2 and SignerSignEx3 ("allowing multiple nested signatures", the SIG_APPEND flag: signersignex2.txt:21,62) and in SignTool `/as`.
- **Severity:** medium (wrong source on a Decided acceptance pin).
- **Also:** docs/limit.md says twice, in its "Sources" section and in LIMIT-004's Sources, that the repository cites the Authenticode PE format for this attribute, and the first says the format names it; correct both with the citation.
- **Fix:** cite SignerSignEx2/3 and SignTool instead, and record in CMS-013, or in CMS-009 for unsigned attributes, that accepting a nested-signature attribute, an RFC 3161 timestamp attribute or unknown unsigned attributes departs from the 2008 "only one Attribute object" text, and why. Decide and tell.

### F10. LIMIT-001 says neither OpenSSL nor Bouncy Castle bounds such counts, but OpenSSL bounds name-constraint and policy-tree work

- **Entry:** LIMIT-001 (Observed, acceptance).
- **Check:** 2.
- **What is wrong:** the entry says the per-search values "are webpki's own, not a rule of OpenSSL or Bouncy Castle, neither of which bounds chain building by such counts". OpenSSL does bound by count:
  - name-constraint work, per certificate: names times subtrees may not exceed `NAME_CHECK_MAX` (2^20), else `X509_V_ERR_UNSPECIFIED`;
  - the policy tree, at 1,000 nodes.
- **Evidence:**
  - OpenSSL `crypto/x509/v3_ncons.c:252,296-297`.
  - OpenSSL `crypto/x509/pcy_tree.c:25,181` and `crypto/x509/pcy_node.c:67`.
  - The webpki values the entry cites are correct (`verify_cert.rs:340-355`).
- **Severity:** medium (a wrong source statement on an acceptance pin; the values themselves rest correctly on webpki).
- **Fix:** correct the sentence and name OpenSSL's bounds as different in kind (per certificate, not per search). Decide and tell.

### F11. CMS-001, CMS-005 and CMS-012 say "written argument" or "written choice" where their Sources show the references agree

- **Entries:** CMS-001, CMS-005, CMS-012. Status: Decided. Pins: acceptance.
- **Check:** 4.
- **What is wrong:** docs/decisions.md reserves "written argument / written choice" for rules with no reference equivalent. Each of these entries' own Sources shows the references agree:
  - CMS-001 and CMS-005 say "References agree".
  - CMS-012 says "OpenSSL followed", and Bouncy Castle also takes signers only from X.509 choices (`CMSSignedData.getCertificates`).
- **Severity:** low.
- **Fix:** relabel "Decided by" as "references agree". Decide and tell.

### F12. CMS-002 compares no reference and cites no RFC for its RSA half

- **Entry:** CMS-002 (Decided, acceptance).
- **Checks:** 2 and 4.
- **What is wrong:**
  - The Sources give only RFC 5758 section 3.2, which covers ECDSA. The RSA "absent or NULL parameters" rule cites nothing; RFC 4055 section 5 and RFC 3370 section 3.2 cover it.
  - "Written choice" is claimed with no OpenSSL or Bouncy Castle comparison, though both have equivalent code (for example Bouncy Castle `CMSSignedHelper.checkDigestAlgorithm`, `SignerInformation.java:362`).
  - I did not establish whether the references differ.
- **Severity:** low.
- **Fix:** add the RSA RFC and the reference comparison. Decide and tell.

### F13. CMS-016 credits CMS-006 with the SpcIndirectDataContent content-type rule; no entry states it

- **Entry:** CMS-016 (Decided, acceptance).
- **Check:** 2.
- **What is wrong:**
  - CMS-016 says a content type that is not SpcIndirectDataContent is `malformed_cms` ("not an Authenticode signature", CMS-006). CMS-006 has no such rule: it only compares the signed contentType attribute with eContentType.
  - Microsoft's rule, "contentType must be set to SPC_INDIRECT_DATA_OBJID (1.3.6.1.4.1.311.2.1.4)" (authpe.txt:124), is cited by no entry. The code enforces it in `image_digest` (`engine/src/cms.rs`).
- **Severity:** low (citation drift).
- **Fix:** add or point to an entry that states the content-type rule with Microsoft's quote. Decide and tell.

### F14. CMS-009 cites Bouncy Castle lines for rejecting an empty countersignature attribute that do not reject it

- **Entry:** CMS-009 (Decided, acceptance).
- **Check:** 2.
- **What is wrong:** the entry says Bouncy Castle `cms/SignerInformation.java:305-312` "rejects an empty one". Those lines are in `getCounterSignatures` and do nothing: `if (values.size() < 1) { // TODO Throw an appropriate exception? }` (`:310-314`). The rejection is in `verifyCounterSignatureAttribute`, `:624-631` ("A countersignature attribute MUST contain at least one AttributeValue").
- **Severity:** low.
- **Fix:** correct the line range.

### F15. PE-004 does not record that Microsoft contradicts itself on dwLength

- **Entry:** PE-004 (Observed, acceptance).
- **Check:** 1 (a Microsoft self-conflict, unrecorded).
- **What is wrong:**
  - The Authenticode PE document: "dwLength is set to the length of bCertificate" (authpe.txt:315).
  - PE Format: "dwLength = offsetof(WIN_CERTIFICATE, bCertificate) + (size of ...bCertificate)" (pe.txt:1902).
  - PE-004 (length at least 8, header included) follows PE Format and the references (osslsigncode `pe.c:624` `len - 8`; relic `peverify.go:97` `wLen - 8`) but does not say Microsoft conflicts, as the entry format asks.
- **Severity:** low.
- **Fix:** add the conflict and that the references settle it.

### F16. Authenticode profile requirements accepted without record: SpcSpOpusInfo and "only one" unsigned attribute

- **Entries:** CMS-005, CMS-009 and CMS-011 (all Decided, acceptance). No entry owns these points.
- **Check:** 5.
- **What is wrong:**
  - Microsoft: "The follow signed attribute is always present in an Authenticode signature: SPC_SP_OPUS_INFO_OBJID" (authpe.txt:164-165). rssig does not require it.
  - Microsoft says unauthenticatedAttributes "contains only one Attribute object" (authpe.txt:173). rssig accepts several. That is right in practice for nested signatures and RFC 3161 timestamps, but no entry records it, as docs/decisions.md, "Sources", asks for any rule that departs from what Microsoft documents.
- **Severity:** low (descriptive "always present" text; nothing bound by the signature changes).
- **Fix:** record both departures, for example in a CMS entry for the Authenticode profile. Decide and tell.

## Checked, no finding

PE-001 (exclusions, section order and trailer: Microsoft and the three references
check out; only F2 touches it), PE-002, PE-003, PE-005, PE-006, PE-007,
POLICY-001, POLICY-003, POLICY-004, POLICY-005, POLICY-006, CMS-004, CMS-006,
CMS-007 (beyond the known CMS-T009; F2 sits beside it), CMS-014, CMS-015.

Spot-checked and correct, among others:
- osslsigncode `pe.c:523-600,575-589,609-631,775-829,1005-1308`, `osslsigncode.c:3319-3346,3387-3411`;
- jsign `PEFile.java:186-188,327-330,360-373,397-434`, `DataDirectory.java:47-49,57-69`, `CertificateTableEntry.java:63-65`, `SignatureUtils.java:91-112`;
- relic `pedigest.go:48-109,121-193,236-242,252-281,294-348`, `peverify.go:49-50,86-107,139-141,146-158`, `marshal.go:31-35`, `signappx/bundle.go:100`;
- OpenSSL `cms_sd.c:890-935,1303-1393,1395-1474`, `cms_smime.c:391-394,408-413,540-546`, `cms_lib.c:442-467`, `pk7_doit.c:1083-1090`, `a_object.c:246-292`, `cms_asn1.c:23-29`;
- Bouncy Castle `SignerInformation.java:85-97,357-508,515-576`, `CMSSignedData.java:45-53,387-390`, `CMSSignedDataParser.java:177-205,352-373`, `ASN1RelativeOID.java:364-383`, `ASN1ObjectIdentifier.java:34,364-368`;
- MS12-024 FAQ quote (PE-003), Advisory 2915720 and MS13-098 quotes (PE-004), PE Format Appendix A "is not hashed" (PE-001), SignTool, SignerSignEx2 and WINTRUST_SIGNATURE_SETTINGS quotes (PE-002, POLICY-001, POLICY-003), MSIX SignTool quote (POLICY-002);
- webpki `Budget::default` and rssig's `MAX_*` constants (LIMIT-001).

## Could not check

- **PE-002, signify v0.9.3 (60fa494) and AuthHashCalc (69ffce7) citations:** no local clone, and not fetched. The owner decision does not rest on them alone.
- **CMS-006, "Windows accepts such timestamps" (WebView2 `System.Numerics.Vectors.dll`):** the binary is not committed, and Windows cannot be run here.
- **CMS-007, BoringSSL `crypto/pkcs7/pkcs7.cc:73` (289645a4):** no local clone. It is a side remark, not the deciding source.
- **CMS-002, whether OpenSSL and Bouncy Castle accept a mismatched or parameterized signature algorithm:** not established; see F12.
