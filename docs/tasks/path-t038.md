# PATH-T038 test: Run NIST PKITS through rssig's path builder and webpki

Record of **PATH-T038**, finished in PR #166. From PATH-T028, which built rssig's own path builder and
the path differential ([path builder](../path-builder.md),
[testing](../testing.md#path-differential)).

The owner's plan of 2026-12-01 ([path-t026.md](path-t026.md#owner-question))
names x509-limbo and NIST PKITS as gates for the switch (PATH-T029).
x509-limbo already runs through both builders (`make limbo`). This task does
the same for the NIST Public Key Interoperability Test Suite.

- **Harness.** Run each PKITS path through both builders on raw DER, as the
  `compare_paths` fuzz target does (`harness::compare_paths`), and fail on
  any difference. Record each case's verdict beside PKITS's expected one,
  as the limbo report does.
- **Edition.** First check that the edition's keys and signatures are ones
  rssig's algorithms read: RSA of 2048 bits or more, and no SHA-1. A path
  that fails only at its signature tests nothing behind it.
- **What applies.** rssig builds no policy tree, so only the sections that
  ask for no policy processing apply:
  - 4.1 signature verification;
  - 4.2 validity periods;
  - 4.3 name chaining;
  - 4.5 self-issued certificates;
  - 4.6 basic constraints;
  - 4.7 key usage;
  - 4.13 name constraints;
  - 4.16 private certificate extensions;
  - 4.4, 4.14 and 4.15 (CRLs), through rssig's check;
  - 4.8 (certificate policies), only for its cases without a critical
    policy extension. A critical one fails under PATH-006 until PATH-T031.
- **What does not apply.** Sections 4.9 to 4.12 (explicit policy, policy
  mappings, inhibit policy mapping, inhibitAnyPolicy) cannot apply.

## What was done

The harness is [`pkits/`](../../pkits/) and `make pkits`; what it asks, how
it judges and the triage of 2026-12-08 are in
[NIST PKITS harness](../pkits.md).

- **Edition.** The 2011 test data (`PKITS_data.zip` 1.0.1) is RSA 2048 with
  SHA-256, apart from the DSA tests of 4.1.4 to 4.1.6.
- **Both builders, on raw DER and through the trust step:** no difference on
  any of the 249 rows (285 accepted and 451 rejected searches compared, none
  skipped).
- **Against PKITS,** judged by the result PKITS gives an application with
  rssig's capabilities (NIST's own rules, from the PDF: no policy processing,
  delta CRLs, directoryName, rfc822Name or URI name constraints, or
  distribution point and CRL forms beyond a URI-named point of a complete
  CRL): of the 242 rows judged, 201 agree for the reason PKITS names (104 of
  them only because rssig lacks a capability), none is fail-open, 25 fail
  closed and 16 are rejected for another reason. The 7 items of 4.8 that set
  initial-explicit-policy are recorded as not judged, and still ran through
  both builders. A critical policy extension does fail
  under PATH-006, as this task expected: 52 of the 53 rows of 4.9 to 4.12
  are rejected for it (the other for its end entity, a CA), and an
  acceptance there fails the run.
- **New tasks:** PATH-T039, PATH-T040, PATH-T041 and CRL-T092; from review,
  TEST-T036 and TEST-T037.
- **Corrected in review.** A first triage judged every row by PKITS's result
  for an application with every capability, and so counted four fail-open
  rows of 4.8 that PKITS's text allows for rssig, and fail-closed rows of
  4.13 and 4.14 that it requires.
