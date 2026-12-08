# PATH-T029 refactor: Switch path building to rssig's builder and keep webpki as a dev-only cross-check

Task detail for **PATH-T029** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From the PR #144 review (PATH-T027).

After PATH-T027, webpki is still used outside the path seam
(`engine/src/trust/webpki_path.rs`). Each of these moves behind the builder,
is replaced by rssig's own rule, or goes, before webpki can be an optional
dependency that only the test-only features enable:

- **CRL glue**: done in CRL-T083. `engine/src/trust.rs` names no webpki
  item outside tests, which an empty `mod webpki {}` shadowing the crate
  there enforces (its test, `boundary_tests`, keeps the shadow and forbids
  a crate-root path around it). Outside the test-only revocation
  cross-check, webpki reads CRLs only in `engine/src/trust/webpki_crl.rs`, which turns its verdict into rssig's
  `CrlReading` and `CrlDefect` (`engine/src/trust/crl_reading.rs`), and
  rssig's revocation failures (`RevocationFailure`) take webpki's reports
  in `error.rs`.
- **Root loading** (`engine/src/trust/loading.rs`) accepts a configured root
  only if webpki reads it as an anchor (`anchor_from_trusted_cert`).
- **Error mapping** (`engine/src/trust/error.rs`, `webpki_error`) gives
  webpki's errors their codes and messages, for paths and CRLs both, and
  `RevocationFailure::report` the revocation reports through it.
- **CRL reading** (`engine/src/trust/webpki_crl.rs`): webpki's CRL parse
  decides which CRLs are usable apart from rssig's own rules (CRL-052 and the
  rest), so it is still production code: an rssig reader of the same
  `CrlReading` replaces it before webpki can be optional (CRL-T093; what
  that reader has to match is in `crl_reading.rs`).
- **RDP's usage search** (`usage_steers_the_path` in `engine/src/rdp.rs`,
  LIMIT-T007) argues from webpki 0.103.16's usage rule
  (`KeyUsage::required_if_present`) and from an anchor keeping no extension
  (`anchors_hold_no_usage`); it is argued again for rssig's builder.

## What PATH-T028 established

PATH-T028 built rssig's own builder (`engine/src/trust/rssig_path/`, rules
in [path-builder.md](../path-builder.md)) and the test-only path
differential (`engine/src/trust/differential.rs`,
[testing](../testing.md#path-differential)), which runs it beside webpki on
every search.

**Preconditions for the switch:**

- the differential is clean: on `cargo test --locked` (unit, integration,
  CLI and the `tests/cases.json` runner), on every fuzz target (the
  `compare_paths` target on raw chains included, in CI's fuzz job), and on
  x509-limbo (`make limbo`, the `x509-limbo` workflow), with no allowlist;
- NIST PKITS has run through both builders (PATH-T038, `make pkits`,
  [PKITS harness](../pkits.md)). Done on 2026-12-03: over the 249 rows of the
  suite, on the files as given and through the trust step with and without
  the tests' CRLs, the differential compared 285 accepted and 451 rejected
  searches and found no difference. The run stays a precondition: `make
  pkits` is clean, with no builder difference, on the commit that switches.

**The switch changes no result.** `type Builder` in `engine/src/trust.rs`
becomes `rssig_path::Rssig`; every report already equals `webpki_error`'s
for the same failure. The differential then runs webpki as the second
builder. Since the differential is library code behind the test-only
`path-differential` feature, and the detached `fuzz/` and `limbo/` crates use
the engine as an ordinary dependency, webpki becomes an optional dependency
that the test-only features (`path-differential`, `revocation-crosscheck`)
enable, not a dev-dependency.

**Its limits become the caller's.** The builder's work limits are webpki's,
as constants (`MAX_SIGNATURE_CHECKS`, `MAX_PATH_BUILD_CALLS`,
`MAX_NAME_CONSTRAINT_COMPARISONS`, `MAX_INTERMEDIATES`). Once it is the
builder production uses, they are charged to the caller's budget instead
(LIMIT-T002's `Budget`), with LIMIT-T013 pinning what one search may offer
rssig's check.

**The departures come after it**, each its own task and PR: PATH-T031
(critical certificatePolicies), PATH-T032, PATH-T033 (name-constraint
subtrees), PATH-T034, PATH-T035, PATH-T036 (self-issued certificates,
directoryName and rfc822Name constraints) and PATH-T037. Each names its spot
in the builder in `TODO.md`.

**What PKITS found** ([triage](../pkits.md#triage-of-2026-12-08)). Both
builders give the same wrong answers, so none blocks the switch, and each is
decided after it: no path is accepted that PKITS rejects for an
application without policy processing (whether rssig gains it is
PATH-T039); five valid paths refused because an issuer is found by its exact name only (PATH-T040);
one refused for a validity that begins before 1970 (PATH-T041); one for its
unique identifiers (PATH-T034); and two for a self-issued intermediate
(PATH-T036). A name under a directoryName, rfc822Name or URI constraint is
rejected, which PKITS requires of an application that cannot process the
form. The rest of
PKITS's disagreements are rssig's own rules (a CA cannot sign, PATH-003) and
its CRL profile (CRL-T092 and the CRL entries). The delta-CRL rows 4.15.2
to 4.15.10, for which PKITS gives no result without delta CRLs, are judged
against the harness's own reading and counted apart from PKITS's totals; they
say nothing about either builder.

**Entries to add.** Once the builder is rssig's, the entries cite rssig's
rule. These rules of the builder have no entry yet
([path-builder.md](../path-builder.md#rule-inventory)); this task adds them:

- the DER rules: one-octet tags, shortest lengths of at most four octets,
  values under 65,535 octets;
- a certificate's three fields, version 3 only, any INTEGER serial, equal
  inner and outer signature algorithms, nothing but extensions after the key;
- an extension's encoding (an explicit FALSE read as absent);
- webpki's distrusted keys (`CertDistrusted`);
- the time encodings (UTCTime 1950 to 2049, GeneralizedTime, no fraction or
  offset, nothing before 1970);
- the signature-algorithm failures (unsupported, unsupported for the key);
- iPAddress constraints, and directoryName, URI and other forms of
  constraint, which are not processed;
- a subtree with a minimum or maximum;
- the work limits (100 signatures, 200,000 path-build calls, 250,000
  name-constraint comparisons, six intermediates);
- the ranking of failures, the ranking of rssig's rejections, and the
  reports, including the OID arcs as webpki prints them.
