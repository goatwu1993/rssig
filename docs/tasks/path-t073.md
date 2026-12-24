# PATH-T073 fix: Check a subject's emailAddress and a SmtpUTF8Mailbox against an rfc822Name constraint

Record of **PATH-T073**, finished in PR #390 (PATH-022). Found by the
research for PATH-T036 and opened with the owner's answers of 2026-12-23. The
rule only rejects more and changes an Observed entry (PATH-022), so it is the
agent's call (AGENTS.md, "Pre-1.0 flow", item 2); its effects on other paths,
which can accept a file, were the owner's (`ask_first` below).

## Task scope

```yaml
outcome: >-
  A certificate on the path whose subject holds an emailAddress, or whose
  subjectAltName holds a SmtpUTF8Mailbox, fails under any rfc822Name name
  constraint, as one whose subjectAltName holds an rfc822Name does, where
  rssig compared neither and accepted a signer that broke its CA's constraint.
changelog: >-
  A certificate with an emailAddress in its subject, or a SmtpUTF8Mailbox in
  its subjectAltName, is rejected under an rfc822Name name constraint, which
  was not compared with either
changes:
  - "`engine/src/trust/rssig_path/names.rs`: `check_certificates` and `conforms` fail the two names under an rfc822Name constraint, under `Reading::Rssig` only; `general_name` keeps an otherName's value; the test-only functions the prediction asks"
  - "`engine/src/trust/rssig_path/cert.rs`, `Cert`: whether the subject holds an emailAddress, read once for each copy of a certificate a search holds and only when a constraint is applied to it"
  - "`engine/src/trust/rssig_path/mod.rs`, `constraint_rules`: the new rule"
  - "`engine/src/oid.rs`: `is_oid_content` (new), split out of `exact_oid`, whose result does not change, and its line in `engine/src/trust/tests/boundary_tests.rs` and `docs/tasks/lib-t032.md`"
  - "`engine/src/trust/differential.rs`: the predicted difference `EmailNameConstraint` (new)"
  - "`engine/src/trust/rssig_path/tests.rs`, `engine/src/trust/differential/tests.rs`: the unit tests `done_when` names and the `forge` helpers they use, and the prediction text `an_unpredicted_difference_beside_a_predicted_one_panics` expects"
  - "`engine/src/tests/certificate_paths.rs`: the generator of the nine fixtures and the check of what each changes"
  - "`tests/cases.json`, `tests/fixtures/manifest.json`, `tests/cli/certificate_paths.rs`, `tests/cli/crl_fetch.rs`: the cases, the fixtures and the named tests"
  - "PATH-022 in `docs/path.md`: the rule, its sources, unit tests, the owner's answers and the departure that ends"
  - "the comments that list the rules webpki lacks: the head of `names.rs`, `mod.rs` and `differential.rs`, and `Reading::Webpki` in `cert.rs`"
  - "`docs/boundaries.md`, `docs/path-builder.md`, `docs/certificate-paths.md`, `docs/testing.md`, `docs/glossary.md`: the same rule and the predicted difference"
  - "`pkits/src/main.rs`, `limbo/src/main.rs` and `docs/pkits.md`: the predicted difference in the reports' row and in what PKITS shows of it"
  - "`docs/tasks/path-t074.md`: what that task takes over from this rule; `docs/tasks/path-t036.md`: that this task is done, and the test its exemption reverses"
  - "`docs/library.md`: the migration note"
  - "`CHANGELOG.md`, the entries in `TODO.md` (PATH-T056's list of predicted differences among them) and this document, made a record"
must_not_change:
  - "any reject to an accept, but for the effects on other paths and signatures the owner allowed (`ask_first`): an rfc822Name under an rfc822Name constraint, and any otherName, a SmtpUTF8Mailbox included, under an otherName constraint, still fail, inside the subtree or not"
  - "a path with no rfc822Name constraint on it: under constraints of other forms alone its result is as before"
  - "a path under an rfc822Name constraint whose certificates hold no email name, no subject that does not read (an attribute type that is no DER OID included) and no otherName whose type is none, passes as before"
  - "an emailAddress inside a directoryName of the subjectAltName is compared with no rfc822Name constraint: RFC 5280 names the subject's only"
  - "the comparisons a path is charged up to its first failure (`compare_names`): the new rule charges none of its own"
  - "webpki's result under the path differential, which is still predicted exactly"
  - "the bytes of every committed fixture"
entries_read: [CRL-008, CRL-017, CRL-047, CRL-048, CRL-061, LIMIT-002, PATH-005, PATH-009, PATH-013, PATH-023, PATH-025, PATH-026, PATH-029, PATH-033, PATH-036, PATH-037, PATH-039]
entries_changed: [PATH-022]
cases:
  - "added, accepted: `path-022-good-email-subject`, `path-022-good-email-subject-beside-dns-name`, `path-022-good-smtp-utf8-mailbox`, `path-022-good-no-email-under-email-constraint`, `path-022-good-rollover-beside-a-root-with-an-email-constraint`, `path-022-good-second-root-beside-an-undecodable-root-with-an-email-constraint`, `path-022-good-second-root-beside-a-constrained-root-with-a-malformed-ski`"
  - "added, rejected: `path-022-bad-email-subject-not-permitted`, `path-022-bad-email-subject-excluded`, `path-022-bad-email-subject-beside-dns-name-excluded`, `path-022-bad-smtp-utf8-mailbox-not-permitted`, `path-022-bad-smtp-utf8-mailbox-excluded`, and, as before the change, `crl-008-rollover-of-a-signer-with-an-email-name-is-rejected`, `crl-048-a-fetched-crl-lists-a-certificate-it-was-not-asked-for`"
  - "fixtures added: `good-path-email-subject.exe`, `good-path-email-subject-dns-name.exe`, `good-path-smtp-utf8-mailbox.exe`, `good-path-rollover-email-subject.exe`, `path-root-email-permitted.der`, `path-root-email-excluded.der`, `path-root-email-excluded-eku-not-oids.der`, `path-root-email-excluded-undecodable-ski.der`, `path-rollover-akid-revoked-signer.crl`"
done_when:
  - "`bad_path_email_name_under_an_email_constraint` (new) fails without the change, as each path is accepted, and passes with it"
  - "`good_path_email_name_without_an_email_constraint` (new) passes with and without the change"
  - "`an_email_name_fails_under_any_email_constraint` (new) covers the signer, an intermediate and a self-issued one, a permitted and an excluded subtree, inside it and not, an emailAddress in a multi-valued RDN or of another string type, and an otherName whose type does not read, which fails"
  - "`a_subject_that_does_not_read_counts_as_an_email_name` (new) covers a subject that does not read as far as each attribute's type and an attribute type that is no DER OID"
  - "`a_path_failed_for_an_email_name_does_not_stop_the_search` (new) shows the search effect the owner kept, which no case shows: it needs a search near a limit"
  - "`good_path_beside_one_that_breaks_an_email_constraint` (new) and `crl_fetch_asks_nothing_for_a_path_that_breaks_an_email_constraint` (new) fail without the change, as each file is rejected, and pass with it; no case shows the download effects, as a case's answer that is not asked for fails the case"
  - "`make pkits`, which CI does not run, agrees with `pkits/triaged.txt`"
  - "`an_email_name_constraint_webpki_does_not_apply_is_compared_with_the_prediction` (new) fails without the predicted difference"
  - "the verdict report lists the five rejected cases as accept to reject, and the rollover and the two second-root cases, which the owner allowed, as the only reject to accept"
  - "the tests of what changed pass, and CI's checks of the head are green"
ask_first: "answered 2026-12-24: \"Keep simple rule (Recommended)\", to whether the search may try the next path with the limits it has left once a path fails this rule, though a search that ran into a limit may then accept a later candidate; recorded in PATH-022. Answered 2026-12-24: \"Allow it (Recommended)\", to whether a file may also verify by another valid path when the path picked before broke an email constraint and rejected the whole file for another reason (`ambiguous_issuer_keys`, a root whose usage extension does not decode, a CRL download that times out or uses up the allowance); recorded there too. Answered 2026-12-24: \"Allow it (Recommended)\", to whether the file may verify through another path or signature that passes every check, whatever a CRL download for the failed path would have brought or used up; recorded there too. Answered 2026-12-24: \"Yes, all eight (Recommended)\", to whether the answer about a root whose extension does not decode covers all eight extensions PATH-013 has judged in a root since PATH-T016 (PR #392); recorded there too"
depends_on: []
touches: [PATH-T016, PATH-T036, PATH-T056, PATH-T071, PATH-T074]
review: "opus: product code under `engine/src`, cases, fixtures and an acceptance entry change"
risk: "high: product code, cases, fixtures and an acceptance entry"
milestone: 0.4.0
checked_against: 751f223 2026-12-24
```

## Decided

- **Beside a subjectAltName too.** RFC 5280 requires the subject's emailAddress
  to be checked when there is no subjectAltName and does not say what holds
  beside one. OpenSSL (`crypto/x509/v3_ncons.c:300-330`) and Bouncy Castle
  (`RFC3280CertPathUtilities.java:1024-1038`) check every emailAddress of the
  subject either way, and so does rssig. RFC 9598 section 6 compares "the
  subject distinguished name and both forms of subject alternative names".
  Both references skip a self-issued certificate that is not the last of the
  path; rssig does not until PATH-T036.
- **A SmtpUTF8Mailbox is an email name.** RFC 9598 section 6, which updates
  RFC 5280 section 4.2.1.10, extends "rfc822Name name constraints to
  SmtpUTF8Mailbox subjectAltNames". OpenSSL does so (`nc_match`,
  `v3_ncons.c:503-516`). Bouncy Castle compares it as an otherName only
  (`PKIXNameConstraintValidator.java`, `checkPermitted` and `checkExcluded`),
  so it accepts one an rfc822Name constraint excludes; the RFC decides.
- **What does not read fails.** A subject that does not read as far as each
  attribute's type, one with an attribute whose type is no DER OID, and an
  otherName whose type-id is none cannot be told from an email name, so each
  fails an rfc822Name constraint. An emailAddress of any string type counts:
  its value is not compared until PATH-T074.
- **The failure is reported where every name constraint's is**, before the key
  identifiers and rssig's check, so a signer that also lacks an identifier or
  is revoked is now reported as `name_constraint_violation`.
- **An address inside the permitted subtree fails too**, until PATH-T074. No
  case pins it, as that task changes it; the unit test does.

## Before: rssig accepted what it should reject

`check_certificates` (`engine/src/trust/rssig_path/names.rs`) checked each
subjectAltName name and then the subject as a directoryName. It never read an
emailAddress in the subject, so these passed an rfc822Name constraint they
broke:

- a signer with `emailAddress=eve@evil.example` in its subject and no
  subjectAltName, under a CA permitted `example.com` only or excluding
  `evil.example`;
- a signer whose subjectAltName holds a SmtpUTF8Mailbox (an otherName) in an
  excluded domain: `conforms` compared names of the same tag only.

An rfc822Name in the subjectAltName did fail, inside the subtree or not. The
research ran inputs of both kinds through the builder. webpki has the same gap,
so the path differential said nothing.

The review of PR #375 confirmed the emailAddress half on the command line, and
the session that opened this task ran it again, without revocation. The input
is `good-appx-publisher-keywords.msix`, whose signer has
`emailAddress=publisher@example.invalid` and no subjectAltName, and its root is
`root.der` patched with one rfc822Name constraint (its signature not renewed).

| Constraint of the root | rssig | OpenSSL 3.0.13, the same leaf |
| --- | --- | --- |
| none (control) | exit 0 | accepts |
| excludes `example.invalid` | **exit 0** | error 48, excluded subtree violation |
| permits `other.example` only | **exit 0** | error 47, permitted subtree violation |

## What the sources say

- RFC 5280 section 4.2.1.10: when a constraint is on the rfc822Name form and
  the certificate has no subjectAltName, "the rfc822Name constraint MUST be
  applied to the attribute of type emailAddress in the subject distinguished
  name".
- OpenSSL 3a3f1356 checks every emailAddress of the subject as an email name
  (`crypto/x509/v3_ncons.c:311-330`) and treats a SmtpUTF8Mailbox as one
  (`:509-516`, citing RFC 8398 section 6).
- Bouncy Castle e03fee0b checks the subject's emailAddress
  (`RFC3280CertPathUtilities.java:1024-1038`), and compares a SmtpUTF8Mailbox
  as an otherName.
- After a name-constraint failure, Bouncy Castle drops the path and tries the
  next issuer with what is left of one limit the search shares
  (`PKIXCertPathBuilderSpi.java:207-214`, `:254-269`; the limit, `:101` and
  `:142`). OpenSSL builds one chain and tries no other
  (`crypto/x509/x509_vfy.c:271`, `:288`).
- RFC 5280 section 6.1.3 ends the processing of a path there: "If any of
  steps (a), (b), (c), or (f) fails, the procedure terminates". RFC 4158
  section 3.5.8 (informational) lets a builder eliminate such a certificate:
  "A valid path cannot be built if name constraints are violated."
