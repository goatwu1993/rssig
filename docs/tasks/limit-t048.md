# LIMIT-T048 fix: Prepare a path certificate's names once for a verification

Record of **LIMIT-T048**, finished in PR #346.

## Task scope

```yaml
outcome: >-
  What a path search or rssig's check of an offered path asks of a
  certificate, a root's or a CRL's name is prepared once for a verification,
  and no search compares each CRL with each candidate.
changelog: none
changes:
  - "`engine/src/trust/listed_points.rs`, `CertificateScope`: a certificate's names, digests, key and issuer comparisons kept with it"
  - "`engine/src/trust/cache.rs`, `TrustCache`: the path builder's names and refused bodies' issuers kept; each root's subject and CRL's issuer as a digest"
  - "`engine/src/trust/rssig_path/mod.rs`, `Names`: shared by a verification's searches"
  - "`engine/src/trust/names.rs`, `CanonicalName::digest`"
  - "`engine/src/trust/loading.rs`, `RefusedCrls`"
  - "`engine/src/trust.rs`, `applicable_crls`, `builder_candidates`, `embedded_certificate`, `evaluate_crls`, `policy_cert`, `reports` (a report is taken from the held certificate, not decoded again) and the tests under `certificate_points_read_once`"
  - "`engine/src/rdp.rs`, `usage_steers_the_path`"
  - "`engine/src/report.rs`: comments only"
  - "`engine/src/trust/path.rs` and `engine/src/trust/differential.rs`: the callers and the test-only comparison follow"
  - "`engine/src/tests/certificate_paths.rs`, `a_root_restricts_crl_sign_by_its_subject_not_its_issuer`, and `engine/src/trust/rssig_path/tests.rs`: tests"
  - "`docs/crl.md`: the new test in one entry's Unit tests"
  - "`docs/verification-budgets.md`, `docs/tasks/limit-t027.md`, `docs/tasks/limit-t018.md`: what is kept, the step, a figure put in the past"
  - "`TODO.md`: LIMIT-T048 and LIMIT-T042 go, LIMIT-T049 is retitled, LIMIT-T027 waits for LIMIT-T047 and LIMIT-T049"
already_done:
  - "a prepared name as one run of octets (LIMIT-T018), which finishes LIMIT-T042 with this"
must_not_change:
  - "any verdict, code, detail, JSON, log line or charge"
  - "which of two copies that re-encode alike is a candidate (PATH-009, PATH-031, PATH-032)"
  - "which names match (PATH-037, PATH-040, CRL-041)"
entries_read: [CRL-010, CRL-018, CRL-041, CRL-053, CRL-061, PATH-009, PATH-029, PATH-031, PATH-032, PATH-037, PATH-040, LIMIT-003]
entries_changed: [CRL-053]
cases: []
done_when:
  - "`path_name_figures` meets each bound under \"The bound\""
  - "the counting tests named below fail on the code before the change"
  - "`cargo test --locked` passes"
ask_first: none
depends_on: [LIMIT-T018]
touches: [LIMIT-T027, LIMIT-T042, LIMIT-T049]
review: "opus: it decides which names are one and which CRLs are judged"
milestone: "0.4.0"
checked_against: 202a4ba 2026-12-23
open_points:
  - "times of a product build, without the comparison with webpki, were not measured"
```

Each path a search offered, and each CRL judged on it, read again what depends
on a certificate alone. Only the counters LIMIT-T027 removes hold the repeats,
so this went before it.

## The bound

Stated on 2026-12-22, before the change was made or measured. For the costliest
signers rssig accepts, with no counter: 64 searches of 49 paths each, beside 62
CRLs of the issuer with a named point, a full one and the root's, under the
longest issuer name a certificate has room for, with distribution points and
without, with the CRLs' issuer written as the certificate writes it and
otherwise:

- **at most 30 s**, in the release test build, whose path differential runs
  webpki beside each search. The owner was told that the worst file after
  LIMIT-T027 takes about half a minute; main today spends 8 s on these before
  `crypto_operations` refuses them, after 7 searches, and 72 s without counters;
- **at most 512 MB** at the peak, what main spends on them today (506 MB).

Added on 2026-12-22, after 500 candidates of two long names each (2,800 RDNs, 31 MB
in all) were found to take 181 s for 64 searches, and before their part of the
change was written or measured; decided without asking:

- those 64 searches, with no counter: **at most 30 s**, the path differential's
  own time not counted, as it prepares every name again itself, and **at most
  1,250 MB** at the peak (1,158 MB before);
- what one certificate keeps stays within LIMIT-T018's bound, 8 times its
  octets, all this task adds to it included, but for the path builder's names,
  which were left out until review round 1 and are counted since.

Added on 2026-12-22, after the independent judge's first judgement of the
change (PR #346) and before `applicable_crls` and `builder_candidates` were
changed for it or measured, as the figures left these inputs out; decided
without asking. With no counter:

- **the 500 candidates beside 62 CRLs** of other names as long, all of which
  differ at their end alone: 64 searches in at most 30 s and at most 1,250 MB,
  as beside short CRLs, and at most 1.5 times what they take there;
- **the longest issuer name beside 62 bodies that did not load** and claim
  names that differ from it at their end alone: at most 30 s and 512 MB;
- **400 roots** of such names, which no path ends at: at most 30 s for 64
  searches, the differential's own time not counted, and no more memory than
  before;
- **192 searches of 12 MB of candidates**, the most an RDP file of 16 MiB
  holds for the three searches of each of its 64 signers: at most 30 s, the
  differential's own time not counted;
- **64 and 192 signers**, each under an issuer name of its own as long as
  fits, beside 60 CRLs: at most 10 s and 30 s, the differential's own time not
  counted. What they hold is LIMIT-T049's.

A signer of as many octets under a short name takes about 12 s of the same
searches (its hashes and signature checks), which this task does not change.

## What was read again

"Searches" is 64 for a file today (`path_searches`) and what the file holds
after LIMIT-T027; a search offers at most 100 paths, as each takes a signature
check.

| What | Where | Asked | Now |
|---|---|---|---|
| A certificate's subject and issuer encoded and prepared, to tell a self-issued one (`same_name`) | `policy_cert` | for each certificate of each path | once, `CertificateScope::self_issued` |
| Its bytes copied and hashed | `evaluate_crls` | likewise | once, `sha256`; the evidence shares the certificate |
| A CRL's issuer compared with its issuer, by their prepared forms when spelled otherwise | `evaluate_crls` | for each of those and each CRL | once for each pair, `issuer_names` |
| The issuer name a refused CRL body claims, prepared | `evaluate_crls` | for each of those and each body (64 for an issuer) | once for each name, `RefusedCrls` |
| Its key, key identifier and issuer name as the issuer of another | `IssuerKey::of`, `anchor_key` | for each issuer and root of each path | once, `identity` and `issuer` |
| Its subject encoded and prepared, for the CRLs that may apply | `applicable_crls` | for each candidate of each search | once, `subject_digest` |
| It encoded whole, to tell copies apart | `builder_candidates` | likewise | once, `reencoded`, of which the digest is kept |
| Its subject compared with each CRL's issuer, for the CRLs that may apply | `crl_may_apply` | for each candidate and root of each search, and each CRL | never: each CRL's issuer is looked up once a search by its digest |
| Its bytes copied for the builder | `builder_candidates` | for each candidate of each search | never |
| It compared whole with a path's certificate, to find that one | `embedded_certificate` | for each candidate and certificate of each path | for the accepted path of a search alone; an offered one's is found by where its bytes are |
| Its names prepared, to link paths | `rssig_path::Names` | for each candidate and root of each search | once for each distinct name, `TrustCache` |
| Its names encoded and prepared, to tell whether a usage steers the path | `usage_steers_the_path` (RDP) | for each certificate of each signer (64) | once, `subject` and `issuer` |

What is still read for each search:

- **Each candidate**, by the path builder (`Issuers`, LIMIT-T036): linear in
  the candidates' octets, and each name is looked up by its octets among those
  seen. A PE's or a script's signature has certificates of its own, so all its
  searches read each octet of the file at most twice (the signer's search and
  its timestamp's). An RDP file's signers share theirs: 12 MB of certificates
  at most, as the file is at most 16 MiB of base64, read by up to 192
  searches. That takes 12 s for the costliest candidates found (below), within
  half a minute, so it is no task.
- **The digest of each candidate's and root's subject**, collected in a set to
  look each CRL's issuer up in: 32 octets each, whatever the CRLs.
- **The accepted path's certificates**, at most six, compared with the
  candidates until each is found.

What is still read for each signer, before any search: the issuer and the
serial number of each certificate beside it, encoded again to find the
signer's own (`verify_signer_inner`, CMS-004). That is linear in those
certificates' issuers. A PE's or a script's signature has certificates of its
own, read so at most twice (for its signer and a countersignature); an RDP
file's signers and their countersignatures share theirs, and each is charged a
report first, so there are at most 64 such readings: over 12 MB of
certificates they take 9 to 10 s of a whole file's 11 to 12 s (release build,
shared machine, 2026-12-23), so it is no task.

What is still read
for each path is the extensions its rules look for (keyUsage, extKeyUsage, the
policy extensions) and the validity, of at most six CAs and the signer, by at
most 100 paths; the policy tree has its own limit (PATH-029). A failing search
builds its error's reports once.

`same_name` was outside what LIMIT-T036 reads once (`Read`, `Mark` and
`Names`) because that is the path builder's, of the octets it is handed, and
ended with each search; rssig's own check of an offered path is another
reading, of the decoded certificate. What that check asks is therefore kept
with the certificate (`CertificateScope`, as LIMIT-T018 keeps its points),
which every path and search shares. The builder has no decoded certificate, so
its names are kept by their octets for the verification, beside what it keeps
of the roots (`TrustCache`). OpenSSL keeps the first kind with the certificate
too (`EXFLAG_SI`, `crypto/x509/v3_purp.c:781`, with what
`ossl_x509v3_cache_extensions` reads once, `:580-622`).

Nothing is charged otherwise, and no verdict, code, detail or log line
changes. A certificate's issuer and subject that do not encode are kept as
names of no bytes, and `self_issued` as `false` for them: each caller fails
closed on such a name, as before
(`a_name_that_does_not_encode_fails_every_caller_closed` for `evaluate_crls`,
`CertificateName::of` and `anchor_key`, and
`the_names_that_may_steer_a_path_are_prepared_once_for_every_signer` for RDP).
No certificate that decodes has one, as its encoding is no longer than what was
read. A failure of `subject_digest`, `identity` or `reencoded` is not kept: it
is met again and fails alike.

### What is kept

- **For one certificate**, at most 8 times its octets, all of the above and
  the path builder's names in `TrustCache` included
  (`no_certificate_keeps_more_than_eight_times_its_octets`). The most found is
  6.3 times (404,804 of 64,398 octets, a point of every name of three octets or
  fewer, which LIMIT-T018 found too); two long TeletexString names take 6.0,
  half of it in `TrustCache`. Its decoded form and its report are not in this:
  they are LIMIT-T049's.
- **For the names in `TrustCache`**, which certificates that share a name share,
  at most 3 times the octets of the distinct names: their octets, and the
  prepared form, which is twice as long for a TeletexString and shorter than
  the name for the short attributes of the figures
  (`the_names_kept_for_every_search_take_three_times_their_octets`). Each
  distinct name that refused bodies claim takes at most 4 times its octets.
- **For a certificate and a CRL judged for it**, 56 octets by their types
  (`CertificateScope::PER_CRL`, which the test holds to 64): 24 for whether
  the CRL is its issuer's, for every CRL the search loaded, and LIMIT-T018's
  32 for one with an issuingDistributionPoint. The maps add about as much
  again, by estimate. For 192 signers and 62 CRLs, 11,904 pairs, that is
  0.7 MB by the types and about 1.4 MB with the maps; for the command line's 64
  CRLs (LIMIT-002), 3.6 KB and about 7 KB a certificate.

## Its figures

`cargo test --release --locked -p rssig-engine --lib path_name_figures -- --ignored --nocapture`
builds the inputs and prints them; "after" is one run on a shared machine on
2026-12-23. Each figure is of a process of its own and its peak is that
process's whole, the input included: 113 MB as built and loaded for the long
names, and 920 MB for the 500 candidates, which is not the harness's but
rssig's own decoded certificates (`DecodedCertificate`), about 30 times their
31 MB. A product build holds them too; that is LIMIT-T049's. In brackets, the
part of the time that was the test-only comparison with webpki
(`differential::SPENT`), which a product build has not.

64 searches of 49 paths beside 62 CRLs with a named point, a full one and the
root's. "Before" is the same inputs on the code before this change (a34f270),
run on 2026-12-22:

| Signer | Counters | Before | After |
|---|---|---|---|
| under a short issuer name | none | 7.0 s (2.9), 13 MB | 5.5 s (2.7), 11 MB |
| with the longest certificatePolicies | none | 7.4 s (3.0), 13 MB | 5.8 s (2.7), 11 MB |
| under the longest issuer name (5,880 RDNs, 64 KB) | none | 37.0 s (3.9), 270 MB | 10.0 s (4.4), 252 MB |
| the same with 16 relative points | none | 38.1 s (3.9), 269 MB | 9.7 s (4.3), 251 MB |
| the CRLs' issuer spelled otherwise | none | 38.9 s (4.1), 269 MB | 9.0 s (4.0), 251 MB |
| the same with points | none | 38.3 s (4.1), 270 MB | 8.9 s (3.9), 252 MB |
| CRLs another key signed, naming the issuer's certificate | none | 39.6 s (4.1), 270 MB | 8.9 s (4.0), 251 MB |
| the five under the long name | today's, refused in search 7 | 4.1 to 4.9 s, 269 MB | 2.0 to 2.7 s, 252 MB |

Many certificates, CRLs, roots and bodies, whose names differ at their end
alone, so that a comparison reads them whole. "First form" is this change as
the judge first judged it (71f8022):

| Input | Counters | First form | After |
|---|---|---|---|
| 64 searches among 500 candidates of two names of 2,800 RDNs (31 MB) that no path goes through | none | 240.0 s (234.4), 1,063 MB | 78.9 s (75.2), 990 MB |
| | today's, refused in search 3 | 15.3 s (10.8), 1,064 MB | 5.0 s (2.4), 990 MB |
| the same beside 62 CRLs of other such names | none | 209.3 s (201.2), 1,078 MB | 81.6 s (77.6), 992 MB |
| | today's, refused in search 3 | 13.3 s (10.0), 1,078 MB | 5.1 s (2.4), 992 MB |
| 64 searches of 49 paths under the longest issuer name, beside 62 bodies that did not load | none | 19.2 s (5.0), 141 MB | 17.4 s (4.4), 135 MB |
| | today's, refused in search 11 | 3.7 s (0.8), 142 MB | 3.1 s (0.6), 135 MB |
| 64 searches beside 400 roots of two such names (25 MB) | none | 43.5 s (40.3), 821 MB | 39.2 s (34.0), 790 MB |
| | today's, refused in search 3 | 5.8 s (2.9), 821 MB | 3.2 s (0.9), 790 MB |
| 192 searches among 12 MB of candidates of one long name each | none | not run | 87.4 s (84.6), 390 MB |
| 192 searches among 12 MB of candidates of 7,200 extensions each | none | not run | 83.1 s (70.8), 114 MB |
| one search for each of 64 signers under issuers of their own, beside 60 CRLs | none | 14.8 s (10.1), 842 MB | 12.8 s (9.0), 820 MB |
| | today's, refused in search 9 | 3.8 s (1.7), 469 MB | 2.7 s (1.1), 445 MB |
| the same for 192 signers | none | 121.2 s (106.2), 1,800 MB | 103.4 s (88.8), 1,758 MB |
| | today's, refused in search 5 | 5.6 s (3.3), 972 MB | 4.2 s (1.7), 925 MB |

The comparison with webpki prepares every name again in each search, and at
first compared each pair of them; it now takes a third of the time or so. Before
this change rssig's own part of the 64 searches among 500 candidates was
101.9 s (names that differed at their start, on 2026-12-22); it is 3.8 s now,
and 4.0 s beside the CRLs, 1.1 times as much. A whole file of 500 certificates is
refused before any search today, by `certificates` (256).

Every bound is met:

| Bound | Worst found |
|---|---|
| the costliest signers, 30 s and 512 MB | 10.0 s, 252 MB |
| the 500 candidates, 30 s of rssig's own and 1,250 MB | 4.0 s, 992 MB |
| those beside CRLs, 1.5 times as beside none | 1.1 times |
| bodies that did not load, 30 s and 512 MB | 17.4 s, 135 MB |
| 400 roots, 30 s of rssig's own, no more memory than before | 5.3 s, 790 MB |
| 192 searches of 12 MB, 30 s of rssig's own | 12.3 s |
| 64 and 192 signers, 10 s and 30 s of rssig's own | 3.9 s and 14.6 s |

More bodies of other names than the 62 cannot count against a signer: a source's
body is noted only for the issuer a certificate was asked about, in that
certificate's spelling (CRL-061), so the names compared are the path's own.

The figures the first bounds quote as "before" were of earlier runs, on a busier
machine and, for the memory, before LIMIT-T018 wrote a prepared name as one run
of octets. The names of an RDP file's
certificates that may steer a path are counted, not timed
(`the_names_that_may_steer_a_path_are_prepared_once_for_every_signer`).

LIMIT-T042 asked for a search's prepared names in fewer octets than 13.9 times
their own: its input is these 500 candidates, 427 MB of prepared names then.
LIMIT-T018 made a prepared name one run of octets, 7 for each RDN of 11 here,
and with it all that the searches add to the input is 70 MB, the comparison
with webpki included. Nothing is left of it.
