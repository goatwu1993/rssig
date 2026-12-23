# PATH-T052 fix: Read a certificate or configured root that carries issuerUniqueID or subjectUniqueID, and ignore the field

Task detail for **PATH-T052** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Split from PATH-T034 for the 0.4.0 milestone
([build-t027.md](build-t027.md)).

- **Owner decision**, 2026-12-23, in the Claude conversation: "Read and ignore
  (Recommended)": "Accepts more than today: certificates and roots with these
  fields. Pro: RFC 5280 says applications should parse them and need not
  process them; OpenSSL and Bouncy Castle do that; a few lines of code. Con:
  one more expected difference from webpki in the tests, roots included." It
  changes PATH-017 and TRUST-003 (both Observed).
- **Today** the builder refuses both fields (`trailing_data` after the
  certificate's extensions), as webpki does, and it reads each configured root
  too, so an OS store that holds one with such a field does not load. NIST
  PKITS 4.3.6, a valid path, fails ([PKITS triage](../pkits.md#fail-closed)).
- **Sources.** RFC 5280 section 4.1.2.8 allows the fields in a version 2 or 3
  certificate only. OpenSSL 3a3f1356 reads them as optional BIT STRINGs
  (`crypto/x509/x_x509.c:26-27`). Bouncy Castle reads them too, by the
  research; check it, and what each makes of a field out of order, repeated or
  badly encoded.
- **Where.** `Cert::read_with` in `engine/src/trust/rssig_path/cert.rs`. The
  change is a predicted difference, one that touches configured roots, and
  adds PATH-T052 to the lists of later departures in the comments on
  `cert::Reading` and at the top of `engine/src/trust/differential.rs`.
- **What pins today's refusal of such a root.**
  [TRUST-003](../trust.md#trust-003-a-root-the-path-builder-cannot-read-as-an-anchor-is-refused-when-it-is-loaded)
  (Observed, pins acceptance) refuses it at load: its rule and its Note name
  a unique identifier and `root-unique-id.der`. Change both, and with them the
  case `trust-003-root-unique-id-roots` (exit 2 today; the root loads after),
  the tests that list `root-unique-id.der`
  (`roots_the_builder_cannot_read_are_refused_at_load` in
  `tests/cli/trust_loading.rs`, and `engine/tests/trust_loading.rs`), and the
  second example of PATH-T067's entry in TODO.md, which quotes that root's
  refusal.
