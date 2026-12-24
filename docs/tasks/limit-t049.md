# LIMIT-T049 fix: Keep a verification's decoded certificates, CRLs and reports in fewer octets

Record of **LIMIT-T049**, finished in PR #351.

## Task scope

```yaml
outcome: >-
  What a verification keeps for the certificates it decodes, the CRLs it loads
  and the reports of the signatures that verify is at most 40 times the octets
  of a file of 1 MB or more, its store's CRLs and its roots, and 45 times those
  of CRLs of 1 MB or more, but for a CRL whose issuingDistributionPoint lists
  so many names that they fill it (LIMIT-T054), where it is up to 107 times today, so that
  the counters LIMIT-T027 removes are not what holds it down.
changelog: >-
  In the library, `SignatureReport.embedded_certificates` is an
  `Arc<[Arc<CertificateReport>]>`, where it was an `Arc<[CertificateReport]>`:
  the list holds the reports that `certificate` and `trust.chain` hold, where
  it held second ones; the last of `trust.chain`, the configured root's, stays
  a report of its own even when the file carries that root. So `certificate`
  is shared in an integrity-only result too, and `Arc::get_mut` and
  `Arc::try_unwrap` on it now fail there: use `Arc::make_mut`. A verification
  also keeps what it decodes in fewer octets. The JSON result is unchanged
  ([migration note](docs/library.md#a-signatures-certificate-reports-are-shared);
  LIMIT-T049).
changes:
  - "`engine/src/universal_string.rs`, `decode_certificate` and `decode_crl`: what x509-cert decoded gives back the room its lists grew by, element by element, which leaves the decoded value equal"
  - "`engine/src/report.rs`, `DistinguishedName::parse`: each list built with the room it needs"
  - "`engine/src/domain.rs`, `SignatureReport.embedded_certificates`: `Arc<[Arc<CertificateReport>]>`"
  - "`engine/src/verify/authenticode.rs`, `verify_signature` and `verify_signer`: a signature's list made last, from its certificates' shared reports (the configured root's stays the store's), each decoded certificate dropped as its report is taken, before the nested signatures are read"
  - "`engine/src/rdp.rs`, `verify_budget`: the same after the last signer"
  - "`engine/src/tests/held_memory.rs` (new): the whole-file inputs, 2,050 certificates in 128 MiB among them, `held_memory_figures`, and the tests that pin what one certificate, one CRL and one report hold"
  - "`engine/src/tests.rs`, its module; `engine/src/trust.rs`: test helpers shared with it, and how long the test build compared a search with webpki's; `engine/src/tests/generated_fixtures.rs`, whose list of file writes names it; `engine/src/report.rs`, a test-only count of the certificates held decoded"
  - "`docs/library.md`, \"A signature's certificate reports are shared\", whose \"`embedded_certificates` holds separate ones\" becomes false; `CHANGELOG.md`"
  - "`docs/tasks/limit-t027.md`, its memory paragraph and a step after 4j; `docs/verification-budgets.md`; `TODO.md`, this entry, LIMIT-T027's \"Waits for\", and the entries LIMIT-T053 and LIMIT-T054, which `milestones/0.4.0.txt` lists"
already_done:
  - "a prepared name as one run of octets, and one report of a certificate for its signer, timestamp and path (LIMIT-T018, LIMIT-T039)"
must_not_change:
  - "any verdict, code, detail, JSON, log line or charge, and that no report is built before the charge that guards it (`rdp_certificate_reports_are_built_after_their_charges`)"
  - "the order of `embedded_certificates`, the file's, and what the reports of a signature share: `rdp_signers_hold_one_copy_of_what_their_signed_data_gives_them_all` (LIMIT-T037), `rdp_signers_naming_one_certificate_hold_one_report_of_it` and `rdp_signers_hold_one_report_of_a_shared_issuer_and_authority` (LIMIT-T039)"
  - "`DistinguishedName`, `NameAttribute`, `CertificateReport` and `CrlReport`, whose fields are public"
  - "what a failure holds: `VerificationError.details` and the reports in it"
  - "the counters of `engine/src/verify/budget.rs`"
entries_read: [LIMIT-003, LIMIT-007, CMS-010, CMS-017, CRL-065, PATH-016, PATH-024, PATH-031, PATH-034]
entries_changed: []
cases: []
done_when:
  - "`held_memory_figures`, with no counter but the 64 reports, prints at most 40 times for each row of (a), (b) and (c) whose file is of 1 MB or more, at most 45 times for each row of (d) but those of empty URIs (LIMIT-T054), at most 1,372 MB for each of them but the row of 2,050 certificates, at most 5,120 MB for that one, and at most 30 s for each and 60 s for that one, the test build's comparison with webpki included. MB and KB are 2^20 and 2^10 octets, as the test prints them"
  - "a test that is not ignored fails when a decoded certificate, a decoded CRL or a report holds a list with more room than it needs, and pins what each holds as a multiple of its octets; it fails without the change. No case can show it: no result changes"
  - "a test finds each committed certificate's and CRL's decoded form equal to x509-cert's own, and fails for a form that drops or reorders an element"
  - "a test finds each certificate of a signature reported once, by address, but for a configured root the file carries, whose report in `trust.chain` is the store's, equal and not the same"
  - "a test finds a file of four signatures holding no more decoded certificates at once than a file of one"
  - "a test finds a signature's certificates never held all decoded and all reported together, for a PE and an RDP file, and fails when they are dropped only after the whole list is made"
  - "`cargo test --locked` passes, and `make verdict-report` prints no moved case"
ask_first: none
depends_on: [LIMIT-T048]
touches: [LIMIT-T027, LIMIT-T043, LIMIT-T050, LIMIT-T051, LIMIT-T053, LIMIT-T054]
review: "opus: code changes under `engine/src` on the way to every verdict, and a public type"
milestone: "0.4.0"
checked_against: 5957a3d 2026-12-23
open_points:
  - "A failure that `SignaturePolicy::Any` sets aside keeps `VerificationError.details`, whole certificate reports as JSON values: (e) below, 746 MB for a file of 7,130 KB, 107 times, which verifies under today's counters. It is outside `outcome` and the bound, and LIMIT-T053, which this PR opens, takes it."
  - "A file of 128 MiB of certificates no signature uses, which today's `cms_bytes` and `certificates` refuse, may hold 5,120 MB at the bound. Question to the owner in LIMIT-T027, not a bound that task inherits from here: with only the 64 reports, a file of 127 MiB with 2,050 unused certificates holds 3.8 GB for 43 to 55 s, only the command line's limit of 128 MiB on its input caps it, and the library has none; may that stay, or does a count or a size stay with the reports?"
  - "Reading a CRL's issuingDistributionPoint holds about 100 times the CRL, which today's counters accept. This task does not touch that code; LIMIT-T054, which this PR opens, takes it."
```

## What a verification held before

Measured on 2026-12-23 at 1f307f6 with `held_memory_figures`: release test
build, each input made by one process and verified by another. "Holds" is that
process's peak while it verified, counted from when the store was loaded, less
what it held empty, so the file and the store are in it; "times" is that over
their octets. MB and KB are 2^20 and 2^10 octets. The time includes the test
build's comparison with webpki, which is timed apart, up to 11.3 s of (a) and
2.9 s of the others; the machine was shared. A certificate is as long as the
path builder reads (64 KB) unless said. "CN" is names of `CN=a`, 12 octets an
RDN, the costliest shape found. "No counter" keeps the 64 reports.

| Input | File, CRLs | Today's counters | No counter |
|---|---|---|---|
| (a) RDP, 64 signers with a certificate each under one long issuer name, three searches each, 62 CRLs of it | 10,925 KB, 3,934 KB | refused, `decoded_bytes` | 817 MB, 56.3 times, 9.7 s |
| (a) and 50 certificates no signer uses, near the 16 MiB an RDP file may be | 15,165 KB, 3,934 KB | refused, `decoded_bytes` | 1,032 MB, 55.4 times, 23.4 s |
| (b) PE, 64 signatures (63 nested), each with a path of its own of 6 CAs, all long: CN | 28,517 KB | refused, `hash_bytes` | 2,963 MB, 106.4 times, 15.1 s |
| (b) 36 such signatures (252 certificates) | 16,041 KB | refused, `hash_bytes` | 1,679 MB, 107.2 times, 8.3 s |
| (b) 64, names of one RDN of 40 attributes | 28,139 KB | refused, `hash_bytes` | 1,610 MB, 58.6 times, 17.2 s |
| (c) PE, one signature and 250 certificates it does not use: CN | 15,903 KB | verifies, 1,367 MB, 88.0 times | the same, 5.7 s |
| (c) names of one RDN of 40 attributes | 15,692 KB | verifies, 703 MB, 45.9 times | the same, 5.6 s |
| (c) 7,200 extensions a certificate | 15,903 KB | verifies, 342 MB, 22.1 times | the same, 2.0 s |
| (c) 12,960 purposes a certificate | 15,907 KB | verifies, 311 MB, 20.1 times | the same, 1.4 s |
| (c) 21 certificates of 1 MB: CN | 20,516 KB | **verifies, 1,761 MB, 87.9 times** | the same, 6.4 s |
| (c) 2,050 certificates, all the command line reads | 130,397 KB | refused, `cms_bytes` | 11,182 MB, 87.8 times, 48.8 s |
| (d) 62 CRLs of the signer's issuer, a name of 64 KB: CN | 254 KB, 3,934 KB | verifies, 358 MB, 87.7 times | the same, 1.7 s |
| (d) 62 CRLs of other issuers, 64 KB each: CN | 1 KB, 3,934 KB | verifies, 216 MB, 56.2 times | the same, 1.2 s |
| (d) 3 CRLs of an 8 MB issuer name each, of RDNs with a NULL | 1 KB, 23,438 KB | verifies, 1,372 MB, 60.0 times | the same, 8.1 s |
| (d) 3 CRLs of 8 MB of extensions | 1 KB, 23,438 KB | verifies, 479 MB, 20.9 times | the same, 1.5 s |
| (d) 3 CRLs of 8 MB of entries with a reasonCode | 1 KB, 23,345 KB | verifies, 412 MB, 18.1 times | the same, 1.0 s |
| (d) 3 CRLs of 8 MB of entries | 1 KB, 23,345 KB | verifies, 276 MB, 12.1 times | the same, 0.9 s |
| (d) 3 CRLs of one 8 MB extension | 1 KB, 23,438 KB | verifies, 148 MB, 6.5 times | the same, 0.3 s |
| (e) PE, a short signature that verifies and 16 of (b) nested in it that fail for want of a CRL, under `SignaturePolicy::Any` | 7,130 KB | verifies, 746 MB, 107.2 times | the same, 5.4 s |

So the costliest file found that main accepts held 1,761 MB for 20 MB of
certificates: 31 MB of them `decoded_bytes` refuses, and more than 256
`certificates`. (e) is not bounded by this task (`open_points`).

A heap profile of the first row of (c) when its report is made, 1,542 MB live:

| Held | MB |
|---|---|
| the lists of `NameAttribute` in the reports: each RDN's list has room for four, 416 octets, and holds one, 104 | 883 |
| the lists of attributes in the decoded names (x509-cert's `SetOfVec`): room for four, 288 octets, and one of 72 | 451 |
| the reports' texts and outer lists | 128 |
| the decoded values, a box each | 59 |
| the rest | 32 |

In (b) each certificate had two reports, one in `embedded_certificates` and one
that the signature and its path share, and they were nearly all of it.

## What changed

Chosen, by these figures:

- **Lists with the room they need**, in a report and in what x509-cert decodes.
  Rust's `Vec` starts at room for four, and most RDNs hold one attribute. This
  alone takes the first row of the heap profile to a quarter and the second to
  under a third, and changes no type.
- **One report of each certificate.** `embedded_certificates` holds the report
  the signature and its path already share (LIMIT-T039), where it held a second.
  It changes a public type and not the JSON; without it (b) cannot come under
  50 times, as each report is about 29 times its certificate. The configured
  root a path ends at is the exception: its report is the store's, made when a
  path first ends there and shared by every signature under that root, so it
  stays one whether or not a file carries that certificate.
- **The decoded certificates dropped as the list is made**, each with its
  report made and once nothing is judged by them, so that they and the reports
  are not held together, nor a primary signature's while its 63 nested ones are
  read. Dropped only after the whole list, those of a PE of 250 unused
  certificates would take it to 660 MB, 42.5 times (the judge of PR #351), and
  those of an RDP file of 112 to 261 MB, 27.3 times, for 181 MB. The RDP file
  stays under the bound either way, as its text holds a certificate in a third
  more octets, but not for less memory.

Rejected:

- **A CRL kept without its `TbsCertList`**: with exact lists its issuer is about
  11 times its octets, of the 43 a CRL's report and forms take together; the
  report is the rest. The entries are needed, and cost 5 times theirs.
- **A report built only when it is read**: the fields of `SignatureReport` and
  `CertificateReport` are public and plain data, so a caller has them all the
  moment it has the result, with no call that could build one.
- **A more compact `DistinguishedName`** (names of types and tags not held as
  text for each attribute): it would save a fifth of a report, for a public
  type that every caller reads.

## The bound

Stated on 2026-12-23 before the change was written or measured, from the sizes
of the types; restated the same day, still before, when "holds" came to count
the file and the store, and the time the whole of it: 136 octets for a decoded
RDN of 12 and 320 for its report, 38 times, of which the decoded part is gone
when the last report is made.

With no counter but the 64 reports:

(2026-12-24, LIMIT-T053: the exception for a set-aside failure, (e), is gone; that task's
[bound](../verification-budgets.md#what-a-verification-whose-signatures-fail-holds) holds it. LIMIT-T061 holds another, a certificate's
GeneralNames while they are decoded.)

- **a file of 1 MB or more, (a) to (c), whatever fills its X.509 certificates:
  at most 40 times the octets of the file, its store's CRLs and its roots.**
  (One filling found since passes it: the correction of 2026-12-23 under
  [What a verification holds now](#what-a-verification-holds-now), LIMIT-T056.)
  Restated on 2026-12-23 (LIMIT-T056), here and for the CRLs below: with only the 64 reports
  left, what a verification whose signatures verify holds for its signatures, certificates
  and CRLs is at most 40 times the octets of the file and its roots, 50 times those of its
  store's CRLs, and 24 MiB, a package's signature counted as it expands, for a file of any size,
  but for (e) (LIMIT-T053) and the CRLs of empty URIs (LIMIT-T054). What reading the file's own
  structure holds is not in this bound; it is each format's own
  ([parser-bounds.md](../parser-bounds.md#what-reading-a-structure-holds),
  [the bound](limit-t056.md#the-bound)). A
  smaller one may take more, 50 times for one signature of seven long
  certificates, 21 MB: an empty run already holds 4 MB. An MSIX/AppX
  signature counts as it expands (LIMIT-T050). The floor was added after the
  change was measured, when the judge of PR #351 found smaller files over the
  figure. Forty is under half of the 88 times
  main spends on the costliest file it accepts, and less than twice the 25
  times that ordinary signatures take, on which the owner kept the 64 reports
  ([limit-t027.md](limit-t027.md#what-the-removal-costs)). The report itself is
  29 times, and cannot be less while the result lists every certificate as it
  does;
- **a store's CRLs of 1 MB or more, (d), used or not: at most 45 times their
  octets**, as a CRL a search judges is kept decoded beside its report, but for
  one filled by the names of its issuingDistributionPoint, which takes about
  100 times its octets to read, whatever its size (100 times for one of 1 MB,
  97 for one of 8 MB; LIMIT-T054);
- **at most 1,372 MB for every input of the table above**, (b) of 64 signatures among them,
  where the costliest main accepts takes 1,761; and **at most 5,120 MB for the
  128 MiB file** of 2,050 unused certificates;
- **at most 30 s for each input and 60 s for the 128 MiB file**, webpki's
  comparison included, on a machine of four cores shared with other jobs (load
  4 to 10). The time grows with the file: 0.35 to 0.43 s for each MB of (c),
  for 250 certificates as for 2,050. These are measurements to compare with, not
  a guarantee: no test pins time.
  Corrected on 2026-12-23 (LIMIT-T056): the 30 s no longer holds. The row (a) of 64 signers
  and 50 other certificates took 31.0 to 36.7 s on main at 95b3174, more than half of it
  webpki's comparison ([the runs](limit-t056.md#with-the-cap)); LIMIT-T057 is to restate
  the figure or find what slowed the row.

(e), and the CRLs of empty URIs, have no bound here.

## What a verification holds now

`held_memory_figures` on 2026-12-23, by the same command, after the change; no
counter but the 64 reports. Other jobs shared the machine's four cores (load 4 to
10), so the times are upper figures; none is a claim that the change made
anything faster. A row without a figure before was added to the test after it.

| Input | Before | After | Bound |
|---|---|---|---|
| (a) 64 RDP signers | 817 MB, 56.3 times, 9.7 s | 297 MB, 20.5 times, 13.5 s | 40 times, met |
| (a) and 50 other certificates | 1,032 MB, 55.4 times, 23.4 s | 370 MB, 19.9 times, 22.7 s | met |
| (a) one RDP signer and 112 other certificates, 9,751 KB, NULL | not measured | 181 MB, 19.0 times, 3.4 s | met |
| (a) 64 RDP signers whose certificates each name 16,200 distinct URIs in a distribution point, all read and kept until the last signer, 5,440 KB | not measured | 60 MB, 11.4 times, 0.8 s | met |
| (b) 64 signatures, NULL | 2,692 MB, 96.7 times, 16.6 s | 617 MB, 22.2 times, 12.8 s | met |
| (b) 64 signatures, CN | 2,963 MB, 106.4 times, 15.1 s | 809 MB, 29.1 times, 11.3 s | met |
| (b) 36 signatures, CN | 1,679 MB, 107.2 times, 8.3 s | 459 MB, 29.3 times, 8.4 s | met |
| (b) 64, RDNs of 40 attributes | 1,610 MB, 58.6 times, 17.2 s | 688 MB, 25.0 times, 13.0 s | met |
| (b) 3 signatures, CN, 1,337 KB | not measured | 46 MB, 35.7 times, 0.6 s | met |
| (b) one signature, CN, 446 KB | not measured | 21 MB, 49.6 times, 0.3 s | none under 1 MB |
| (c) 250 unused, NULL | 1,281 MB, 82.6 times | 352 MB, 22.7 times | met |
| (c) 250 unused, CN of an empty text | 1,303 MB, 83.9 times | 372 MB, 24.0 times | met |
| (c) 250 unused, CN | 1,367 MB, 88.0 times, 5.7 s | 470 MB, 30.3 times, 6.3 s | met |
| (c) RDNs of 40 attributes | 703 MB, 45.9 times | 395 MB, 25.8 times | met |
| (c) extensions | 342 MB, 22.1 times | 202 MB, 13.0 times | met |
| (c) purposes | 311 MB, 20.1 times | 279 MB, 18.0 times | met |
| (c) 21 of 1 MB, CN | 1,761 MB, 87.9 times, 6.4 s | 618 MB, 30.9 times, 7.4 s | met |
| (c) 250 unused, each of 16,200 such URIs, 15,910 KB | not measured | 92 MB, 5.9 times, 0.1 s | met |
| (c) 2,050 unused, CN | 11,182 MB, 87.8 times, 48.8 s | 3,824 MB, 30.0 times, 53.7 and 55.0 s | 40 times, 5,120 MB and 60 s, met |
| (d) 62 CRLs of the signer's issuer | 358 MB, 87.7 times | 173 MB, 42.5 times | 45 times, met |
| (d) 62 CRLs of other issuers, CN | 216 MB, 56.2 times | 112 MB, 29.2 times | met |
| (d) 3 CRLs of an 8 MB issuer name, NULL | 1,372 MB, 60.0 times, 8.1 s | 550 MB, 24.1 times, 10.3 s | met |
| (d) 3 CRLs of an 8 MB issuer name, CN | not measured | 742 MB, 32.4 times, 8.4 s | met |
| (d) extensions | 479 MB, 20.9 times | 479 MB, 20.9 times | met |
| (d) entries with a reasonCode | 412 MB, 18.1 times | 380 MB, 16.7 times | met |
| (d) entries | 276 MB, 12.1 times | 276 MB, 12.1 times | met |
| (d) one extension | 148 MB, 6.5 times | 148 MB, 6.5 times | met |
| (d) one CRL of 8 MB whose issuingDistributionPoint lists 4,000,000 empty URIs | not measured | 742 MB, 97.2 times, 1.5 s | none here (LIMIT-T054) |
| (d) 3 such CRLs | not measured | 803 MB, 35.1 times, 3.6 s | none here (LIMIT-T054) |
| (e) 16 failures set aside | 746 MB, 107.2 times | 729 MB, 104.8 times | none here (LIMIT-T053) |

"NULL" is names of RDNs of 11 octets whose value is a NULL.

The costliest input found that today's counters accept is a short file beside
three CRLs of 8 MB whose issuingDistributionPoint lists empty URIs, at 803 MB;
the costliest file is (e), at 729 MB, and of those whose signatures all verify
(c) of 1 MB certificates, at 618 MB.
Corrected on 2026-12-23 (LIMIT-T052): the bound of 40 times above does not hold for every
filling, and a costlier file that today's counters accept was found. One certificate of 32 MB
whose issuer's name is RDNs of a CN of one letter, unused in a signature that verifies, holds
1,358 MB, 42.4 times the file (`LongName` in a `VerifyingPe`,
[the figures](limit-t052.md#the-figures); the judge of PR #371, who found it, counted a peak
of 1,389 MB, 43.4 times).
Corrected again on 2026-12-23 (LIMIT-T056): a certificate with a name over 1 MiB, that one among them, is now
refused, and the costliest filling found, RDNs of two attributes, takes 62 CRLs of the signer's issuer to 184 MB,
47.9 times their octets, over the 45 above. The bound that holds, its rows and the costliest file it accepts are in
[limit-t056.md](limit-t056.md#the-bound).
