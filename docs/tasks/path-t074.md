# PATH-T074 fix: Process rfc822Name and URI name constraints

Task detail for **PATH-T074** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Split from PATH-T036, whose document holds the owner's
answer in full ([path-t036.md](path-t036.md#owner-decision)): "Names, emails,
URIs (Recommended)", 2026-12-23. It accepts more, as answered, and changes
PATH-022 (Observed).

- **Today** an rfc822Name or URI in a subjectAltName fails under any
  constraint of its form, inside the subtree or not (`conforms` in
  `engine/src/trust/rssig_path/names.rs`).
- **RFC 5280 section 4.2.1.10** gives each form its syntax and says
  applications SHOULD be able to process both.
- **OpenSSL 3a3f1356** matches an email name at
  `crypto/x509/v3_ncons.c:664-777` and a URI from `:779` on; **Bouncy Castle e03fee0b** in
  `PKIXNameConstraintValidator.java`. Compare the two case by case first.
- **The URI part was not sized** by the research: size it before writing the
  task scope, and split it again if it is a pull request of its own.
- **Rows**: the five `rfc5280::nc::nc-permits-email-*` cases of the
  [limbo triage](../limbo.md#fail-closed).
- **PKITS rows that agree today.** PKITS has an application that cannot process
  a form reject a name under a constraint of it, so the rfc822Name and URI rows of
  4.13 agree only for that
  ([what the agreement is worth](../pkits.md#triage-of-2026-12-08)). Derive their expected
  result again once the form is processed.
- [certificate-paths.md](../certificate-paths.md) says "URI constraints are
  rejected when a URI SAN is present", and that other unsupported forms are
  rejected: it changes with the rule.
- The subject's emailAddress and a SmtpUTF8Mailbox count as email names
  since PATH-T073, and fail every rfc822Name constraint until this task
  compares them. OpenSSL refuses an emailAddress that is not an IA5String
  (`crypto/x509/v3_ncons.c:323-324`), and RFC 9598 section 6, before it
  compares a SmtpUTF8Mailbox, converts U-labels to A-labels (section 5's
  setup), lowercases both sides and strips the Local-part and "@". The path
  differential's `EmailNameConstraint` then covers an rfc822Name too.
- The flags `rfc822-name-constraints` and `uri-name-constraints` in
  `CAPABILITIES` (`pkits/src/main.rs`) are `false` and choose the expected
  result of the 4.13 rows: set each when its form is processed, and correct
  "What PKITS expects of rssig" in [pkits.md](../pkits.md).
