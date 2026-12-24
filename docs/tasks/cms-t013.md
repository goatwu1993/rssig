# CMS-T013 fix: Reject a misplaced or repeated ESS or cmsAlgorithmProtect attribute, and one that names other algorithms

Task detail for **CMS-T013** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found in PR #302 (CMS-T011).

## Owner decision

2026-12-23, in the Claude conversation: "Also repeats and algorithms". It was
not the recommended option (which rejected a misplaced attribute only). Its
text: "Rejects more still: also a repeated one, or a cmsAlgorithmProtect
naming other algorithms than the signature. Pro: the RFCs ban repeats and tell
a supporting verifier to compare. Con: new parsing; changes CMS-011 and
CMS-009; still not checked: which certificate signingCertificate names."

So, for signingCertificate, signingCertificateV2, receiptRequest and
cmsAlgorithmProtect, a signature fails when

1. one of them is among the unsigned attributes;
2. one of them is repeated;
3. a cmsAlgorithmProtect names another digest or signature algorithm than the
   SignerInfo.

The answer approves changing the rules of CMS-011 and CMS-009 (both Decided).
CMS-019 (Observed), which leaves the placement of these four open, changes
too. It settles F5 and F6 of [cms-t012.md](cms-t012.md): correct those
entries' Sources in the same change.

## Today

rssig reads none of the four, so they are unknown attributes (CMS-011): each
passes in the unsigned set, repeated, or naming other algorithms.
`check_placement` (`engine/src/cms.rs`) places RFC 5652's four only.

## What the sources say

- RFC 2634 section 1.3.4 (receiptRequest, signingCertificate), RFC 5035
  (signingCertificateV2) and RFC 6211 section 2 (cmsAlgorithmProtect) say each
  is a signed attribute and not an unsigned one; RFC 6211 section 3.1 says a
  validator that supports the attribute MUST fail one whose fields differ. The
  repository holds no copy of these: a research subagent read them, so quote
  them from the source in the entries.
- OpenSSL 3a3f1356 holds the first three to the signed set, one attribute and
  one value (`crypto/cms/cms_att.c:49-51`). It does not read
  cmsAlgorithmProtect.
- Bouncy Castle e03fee0b holds cmsAlgorithmProtect to the same and compares
  both algorithms (`cms/SignerInformation.java:585-605`). It does not limit
  the first three.

So the rule is stricter than each reference alone. A prototype of all three
parts moved no verdict on the 141 Microsoft files of the first run of [the test
on real files](tsa-t012.md#the-test-on-real-files), nor on its third-party
ones, and none of the spec cases. The owner did not have that result: CMS-T013
was answered at about 09:33 UTC on 2026-12-23, and the prototype was written at
about 09:40.

## Settle in the task

- When two spellings of an algorithm are the same: Bouncy Castle compares with
  `CMSUtils.isEquivalent`; check what it does with absent and NULL parameters.
- One attribute with several values: both references ask for one value.
- The "Signed attribute sets" row of [cms-security.md](../cms-security.md)
  gains the new rules.
- TSA-T014 reads signingCertificate and signingCertificateV2 of a token's
  signer: one reader for both tasks.

## Where to judge

By reading where the counts are charged; no code exists yet. Under
`--signatures any`, a rule that rejects sooner spares work
([the budget effect](limit-t027.md#the-budget-effect)).

- CMS-019 judges placement inside each signer's verification
  (`check_placement`, `engine/src/cms.rs`). For a signature's own signer,
  `verify_signer` (`engine/src/verify/authenticode.rs`) runs it before it
  calls `verify_timestamp`, so a rule judged there spares the timestamp's work
  and its report.
- So judge after the timestamp and the certificate path, so that nothing new
  is accepted, or ask the owner for this rule.
- LIMIT-T027 alone does not end the effect there: the count of 64 reports
  stays.
- A token's signer and a countersignature are judged by the same
  `check_placement`, inside `token.verify` or `verify_countersigner` in
  `verify_timestamp`. The timestamp's report is counted by then, but a rule
  there spares both certificate paths. Until LIMIT-T027 merges, judge their
  attributes after both paths, or ask the owner for this rule.
