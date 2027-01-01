# Architecture decisions

Numbered decisions that answer one question: **why is rssig built this way?**
They hold no verdict: what a file must meet to verify is another index's. The
entry format is defined in [Decision indexes](decisions.md);
[architecture.md](architecture.md) says what each package and module does.

An entry here pins `architecture`: a unit or repository test holds it and no
case does. The first three say what may decide a verdict, and with whose code;
the rest say how that code is kept to one way of doing a thing.

## Decisions another record holds

| Decision | Where |
|---|---|
| a certificate's signature is verified over the bytes the file holds | [PATH-032](path.md#path-032-a-certificates-signature-is-verified-over-the-tbscertificate-bytes-the-file-holds) |
| nothing noticed ends as a note, and the other decisions on how rssig is worked on | [the harness's history](harness-history.md#versions), version 2 for this one |

## Entries

### ARCH-001: rssig builds paths and reads CRLs with its own code, and webpki only checks it in tests

rssig's own path builder (`engine/src/trust/rssig_path/`) finds the path and its
own reader (`engine/src/trust/rssig_crl.rs`) reads each CRL; revocation is
decided in the builder's path callback and nowhere else. webpki runs beside
both in test builds, and a difference that is not a
[predicted difference](glossary.md) fails the test. No product build compiles
it. What the two accept is `PATH-` and `CRL-`.

- **Status:** Decided
- **Decided by:** owner, PR #178 (2026-12-08, in the Claude conversation: the
  rule's text in AGENTS.md); owner, PR #188 (2026-12-09: a predicted difference
  does not fail the test); carried out in PR #169 (PATH-T029) and PR #174
  (CRL-T093)
- **Pins:** architecture
- **Sources:**
  - Written argument: rules webpki does not have, such as certificate policies
    by RFC 5280 (PATH-027), need a builder rssig can change.
    A second, independent implementation is worth more as a check on ours than
    as a part of it, so it stays in the tests.
- **Unit tests:** `production_builds_paths_with_rssigs_builder`,
  `no_production_module_names_webpki` and `webpki_is_a_test_only_dependency` in
  `engine/src/trust/tests/boundary_tests.rs`.

### ARCH-002: All cryptography is pure Rust in rssig's process

Parsing, hashing, signatures, paths, timestamps and revocation are Rust code,
with RustCrypto for the primitives. Neither package uses OpenSSL, ring, aws-lc
or another foreign crypto library, the operating system's validation
(WinVerifyTrust, Security.framework) or a crypto tool run as a subprocess, in a
product build or in a test. The operating system may supply root certificates
(TRUST-005) and nothing else.

- **Status:** Decided
- **Decided by:** written choice, PR #2; AGENTS.md, "Never", has held it since,
  and that file is the owner's to change
- **Pins:** architecture
- **Sources:**
  - Written argument: a verdict must be the same on macOS and Linux, and
    explained by rssig's own rules. A system library or tool brings its own
    policy, version and errors, and a C library brings memory-unsafe parsing of
    untrusted input.
- **Unit tests:** `no_build_of_the_workspace_compiles_foreign_crypto` and
  `the_application_starts_no_subprocess` in `tests/repository/architecture.rs`;
  `the_engine_reaches_nothing_outside_its_input` in
  `engine/src/trust/tests/boundary_tests.rs`.
- **Note:** The tests do not see everything the rule forbids: the harnesses
  outside the workspace (`fuzz/`, `limbo/`, `pkits/`, and `references/`, which
  runs OpenSSL and Bouncy Castle), a program that a test
  starts, a crypto crate missing from the test's list, and native validation
  that a dependency of a dependency uses.

### ARCH-003: The engine decides from what it is given, and the application does the I/O

`rssig-engine` reads no file, clock, environment or network, takes no root, time
or CRL source its caller did not give, and sets no host limit. The application, `rssig`, supplies bytes, roots, the time, the policy
and the CRL source, and verifies nothing itself. A new limit on a request, a
URL, a time or the transport of CRL fetching therefore goes in the
application's `HttpCrlSource`; which limits the engine keeps is CRL-039's.

- **Status:** Decided
- **Decided by:** owner, PR #91 (fetch limits belong to the source, CRL-T039);
  the two packages are a written choice, PR #94
- **Pins:** architecture
- **Sources:**
  - Written argument: a verdict that depends only on its arguments can be
    repeated, tested without a network and embedded where there is none. Two
    packages let the compiler hold the direction: the engine cannot name the
    application.
  - OpenSSL draws the same line: its verifier calls `lookup_crls`
    (`crypto/x509/x509_vfy.c:2228`) and the application downloads
    (`apps/lib/apps.c:2870-2903`).
  - [library-architecture.md](library-architecture.md): the interfaces between
    the two, and why the parser is no third package.
- **Unit tests:** `the_engine_reaches_nothing_outside_its_input` in
  `engine/src/trust/tests/boundary_tests.rs`;
  `a_source_with_no_cap_is_not_stopped_by_the_engine_on_request_or_url_count` in
  `engine/src/retrieval.rs`.

### ARCH-004: One reader turns an OID's octets into its dotted form

Code that writes a file's OID in dotted form calls `exact_oid`
(`engine/src/oid.rs`), or writes one of a certificate or CRL that the decoders
of that file admitted with it. Code that only compares an OID may compare its
octets. A certificate or CRL holds its OIDs by their octets too
(`engine/src/x509_model.rs`, PATH-033). Where const-oid is called directly
instead, the test lists the place with its reason. Some extensions' values are read through x509-cert's
structures, which hold an OID as const-oid read it, and are judged where they
are used (PATH-033). What a malformed OID does to a file is the entry's
where it stands: CMS-011, CMS-016, TSA-005, PATH-033 and PATH-026.

- **Status:** Decided
- **Decided by:** owner, PR #229 (2026-12-09, in the Claude conversation: read a
  timestamp policy with `exact_oid`); owner, PR #234 and owner, PR #238
  (2026-12-10: the same reading for the CMS envelope, and for certificates and
  CRLs)
- **Pins:** architecture
- **Sources:**
  - Written argument: const-oid 0.9.6 prints some OIDs as others and refuses
    some valid ones (PATH-033 lists them). Each place that called it had the
    fault separately and was repaired separately (ALG-T007, TSA-T011,
    INSPECT-T004), as was one that read an OID as webpki does (PATH-T044), so
    one reader is what keeps the next from having it.
- **Unit tests:** `const_oid_decodes_an_oid_only_where_listed` and
  `each_named_read_of_an_oid_by_const_oid_is_counted` in
  `engine/src/trust/tests/boundary_tests.rs`;
  `a_certificate_or_crl_is_decoded_only_through_the_oid_check` in
  `engine/src/tests/certificate_oids.rs`.

### ARCH-005: The type of an error's detail refuses an absent value

That output leaves out an absent value and never writes `null` is CLI-011's.
This entry is how the code keeps it for `details`, whose members no struct
declares: `VerificationError::detail` and `CrlSourceError::detail` take a
`DetailValue`, which no `Option` is, so passing one does not compile.
`detail_if_some` takes an `Option` and leaves the member out. A `null` inside a
JSON value given to either is stripped, and so is one that a source writes into
its error's public `details` itself.

- **Status:** Decided
- **Decided by:** written choice, PR #226 (LIB-T028); PR #231 (LIB-T030) for a
  source's error; PR #276 (LIB-T031) for a `null` inside a value
- **Pins:** architecture
- **Sources:**
  - Written argument: a check of the output sees only the details a case
    reaches, and `null`s were found that none did (ALG-T006). A type is checked
    at every call.
- **Unit tests:** `detail_accepts_exactly_the_non_null_types`,
  `an_absent_detail_is_omitted_never_null` and
  `a_value_detail_holding_null_is_stripped_never_written` in
  `engine/tests/library_stability.rs`;
  `an_absent_source_error_detail_is_omitted_never_null` and
  `a_source_error_details_null_never_reaches_the_reported_error` in
  `engine/src/retrieval.rs`.

### ARCH-006: Each feature only legacy signatures carry has an option of its own, and no default changes for one

A new allowance for a feature that only legacy signatures carry is an option the
caller names, never a changed default, until presets bundle them (POLICY-T011).
What counts as signed today, and which options exist, is in
[Defaults and legacy options](policy.md#defaults-and-legacy-options); what each
option allows is its own entry's (ALG-001, CMS-006).

- **Status:** Decided
- **Decided by:** owner, PR #191 (2026-12-09, in the Claude conversation: the
  rule of thumb for defaults)
- **Pins:** architecture
- **Sources:**
  - Written argument: a default that took legacy signatures would weaken every
    caller for the few who hold such files, and one option for all of them would
    allow more than the file at hand needs.
- **Unit tests:** `countersignature_content_type_is_allowed_only_by_the_option`
  in `engine/tests/verification_policy.rs`; `good_sha1` and
  `sha1_explicit_opt_in` in `tests/cli/msi.rs`.
