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
it judges and the triage of 2026-12-03 are in
[NIST PKITS harness](../pkits.md).

- **Edition.** The 2011 test data (`PKITS_data.zip` 1.0.1) is RSA 2048 with
  SHA-256, apart from the DSA tests of 4.1.4 to 4.1.6.
- **Both builders, on raw DER and through the trust step:** no difference on
  any of the 249 rows (285 accepted and 451 rejected searches compared, none
  skipped).
- **Against PKITS,** of the 176 rows judged: 92 agree for the reason PKITS
  names, 4 are fail-open (PATH-T039), 49 fail-closed and 31 rejected for
  another reason. Sections 4.9 to 4.12 (53 rows) and the 20 items of 4.8 that
  set a policy input are recorded as not judged, and still ran through both
  builders. A critical policy extension does fail under PATH-006, as this
  task expected: all 53 rows of 4.9 to 4.12 are rejected for it.
- **New tasks:** PATH-T039, PATH-T040, PATH-T041 and CRL-T092.
