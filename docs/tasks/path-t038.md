# PATH-T038 test: Run NIST PKITS through rssig's path builder and webpki

Task detail for **PATH-T038** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From PATH-T028, which built rssig's own path builder and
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
