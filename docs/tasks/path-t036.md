# PATH-T036 fix: Exempt a self-issued certificate from pathLenConstraint and name constraints, and process directoryName constraints

Task detail for **PATH-T036** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

## Owner decision

Asked on 2026-12-23, in the Claude conversation, in two parts:

- **Part 1**, a certificate a CA issues to itself (same name, new key) when it
  renews its key: "Exempt from both (Recommended)", that is, from the path
  length and from name constraints: "Accepts more: valid key-renewal chains.
  Also rejects more: a file stuffed with junk same-name CAs that passes today
  can hit the 100-signature limit (one good test file does). Pro: RFC 5280,
  OpenSSL, Bouncy Castle and rssig's own policy checks all exempt. Con: some
  such chains still fail on CRLs until CRL-T092." This approves changing the
  rules of PATH-004 and PATH-005 (Decided, acceptance).
- **Part 2**, which name constraints to process: "Names, emails, URIs
  (Recommended)". The option said: "Accepts more: signers inside a
  subject-name, email or URI limit. Closest to OpenSSL and Bouncy Castle,
  which check all three; RFC 5280 says names MUST and the others SHOULD be
  supported. Con: the most new security-critical matching; the URI part was
  not sized by the research." It changes PATH-022 (Observed).

Part 2 is split. This task takes directoryName, PATH-T074 took rfc822Name
and PATH-T082 takes URI ([path-t082.md](path-t082.md)): each form has its own matching rules,
which are security-critical and reviewed better apart, each in
a pull request.

## Today

- A self-issued issuer counts against pathLenConstraint (`Search::extend` in
  `engine/src/trust/rssig_path/mod.rs`), and name constraints apply to it
  (`check_path` in `engine/src/trust/rssig_path/names.rs`).
- Any directoryName constraint, permitted or excluded, fails every
  certificate under it: the subject is always checked as a directoryName, and
  its value is never compared (`check_certificates` and `conforms`).

## What the sources say

- RFC 5280 section 6.1.4 (l) does not count a self-issued certificate against
  the path length, and section 6.1.3 (b) and (c) check a self-issued
  certificate's names only when it is the last of the path.
- OpenSSL 3a3f1356 does both: `crypto/x509/x509_vfy.c:756-757` and
  `:803-804`. So does Bouncy Castle e03fee0b:
  `RFC3280CertPathUtilities.java:985` and `:1981`. rssig's certificate policy
  processing already exempts one.
- RFC 5280 section 4.2.1.10: applications "MUST be able to process name
  constraints that are imposed on the directoryName name form". OpenSSL
  (`crypto/x509/v3_ncons.c:609-627`) and Bouncy Castle
  (`PKIXNameConstraintValidator.java`) do. They may differ on a constraint
  with an empty name; compare them there first.

## The work

- Compare a directoryName as rssig compares other names (PATH-037, CRL-041),
  unless the references say otherwise here.
- **Where.** `Search::extend` and `check_basic_constraints`
  (`engine/src/trust/rssig_path/mod.rs`) for the count; `check_path`,
  `check_certificates` and `conforms` (`engine/src/trust/rssig_path/names.rs`)
  for the constraints.
- Correct the comments that say PATH-T036 decides, or name it as open: on
  `check_basic_constraints`, at the top of `names.rs`, in its `check_path` and
  `check_certificates`, and in `engine/src/trust/rssig_path/tests.rs`.
- [certificate-paths.md](../certificate-paths.md) says "Directory-name
  constraints are rejected": it changes with the rule.
- `good-intermediate-behind-repeated-decoys.exe` (PATH-T049) relies on its
  self-issued decoys counting against the real intermediate's pathLen 0 to
  stay under the signature-check limit. Re-derive it and
  `good-intermediate-behind-nine-decoys.exe` (LIMIT-001).
- webpki keeps its rules, so each is a new predicted difference of the path
  differential.
- Move the rows this fixes: x509-limbo `pathlen::self-issued-certs-pathlen`,
  `rfc5280::nc::permitted-self-issued` and `rfc5280::nc::permitted-dn-match`
  ([limbo triage](../limbo.md#fail-closed)), and PKITS 4.6.15, 4.6.17 and
  4.13.19 ([PKITS triage](../pkits.md#fail-closed)). 4.6.15 and 4.6.17 may
  still fail for want of a CRL until CRL-T092.
- **PKITS rows that agree today.** PKITS has an application that cannot process
  a form reject a name under a constraint of it, so the directoryName rows of
  4.13 agree only for that
  ([what the agreement is worth](../pkits.md#triage-of-2026-12-08)). Derive their expected
  result again once the form is processed.
- Since PATH-T073 an email name fails a constraint it breaks, so
  a processed directoryName constraint beside one uncovers no broken email
  constraint. The exemption reverses the self-issued intermediate that
  `an_intermediates_email_name_must_be_within_the_subtree`
  (`engine/src/trust/rssig_path/tests.rs`) pins as rejected.
- **What states today's behaviour and carries no task ID.** The 4.6.16
  paragraph of [pkits.md](../pkits.md#triage-of-2026-12-08) ("both builders
  count" a self-issued CA against pathLenConstraint) and TEST-T036's example
  of it (its entry in TODO.md and [test-t036.md](test-t036.md)) stop holding
  with the exemption: correct both. The flag `directory-name-constraints` in
  `CAPABILITIES` (`pkits/src/main.rs`) is `false` and chooses the expected
  result of the 4.13 rows: set it when the form is processed, and correct
  "What PKITS expects of rssig" in pkits.md.
