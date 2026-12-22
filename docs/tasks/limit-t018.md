# LIMIT-T018 fix: Bound the distribution point name matching of a CRL's scope

Record of **LIMIT-T018**, finished in PR #345.

Since CRL-T126, `listing_in_scope` and `authority_for` (`engine/src/trust.rs`)
expand every nameRelativeToCRLIssuer point of a certificate, copying the
issuer's name, and build a fresh `CanonicalName` for each comparison, for
every CRL of the issuer with a named issuingDistributionPoint: twice per CRL,
per certificate and per candidate path. Nothing caps the number of points or
charges the work to the verification budget, and each pair of names is
prepared again rather than once per value, as CRL-T033 set out for issuer
names. OpenSSL 3a3f1356 caps relative points at `MAX_DP_NAMES` (16,
`get_crldp_full_names`, x509_vfy.c:1407-1441) for this heap growth.

Found by the round 5 review of PR #281 (CRL-T126).

Owner decision (PR #342, 2026-12-22, in the Claude conversation's question
dialog, "OpenSSL's cap of 16 (Recommended)"): a certificate's points are read
once for a verification, which changes no verdict, and OpenSSL's cap is
taken: OpenSSL fails a certificate of more than 16 nameRelativeToCRLIssuer
points (`MAX_DP_NAMES`, `crypto/x509/x509_vfy.c:38` and `:1421-1425`,
`X509_V_ERR_UNSPECIFIED`) where it expands them, which is when a CRL with an
issuingDistributionPoint is judged for the certificate and a point with a
relative name is reached (`crl_crldp_check`, `:2171-2178`); beside CRLs
without one it never counts them. rssig fails such a certificate's
revocation check closed there; CRL-010 says exactly where, and its Note where
rssig's rule departs from OpenSSL's. Nothing is charged to a budget. It went
before LIMIT-T027 (step 4i of [limit-t027.md](limit-t027.md)), which lets the
cost repeat about eleven times as often.

Since LIMIT-T046 the CRL's side is read once for a verification: its point's
names and its issuer are kept with the CRL, and a certificate's name is looked
up among them. What is left grows with the certificate, which the path
builder's reader holds to 65,534 octets: each judgement decodes its
cRLDistributionPoints twice and prepares each point's names up to three times,
for each CRL of the issuer with a named point.

## What it cost

Measured on 2026-12-22 (release test build, path searches driven directly with
one budget between them, not a whole file; the machine was busy, so times are
rough). No counter charges this work. `crypto_operations` (1,024) limits how
often it repeats, as it charges each path's certificate signatures and each
search's CRLs:

- A signer of 2,000 URI points (52 KB), 20 paths a search: beside one CRL of
  414 bytes `crypto_operations` refused in the 24th search, after 3.4 s;
  beside ten, in the 20th, after 15 s. With the counters out of reach 64
  searches took 7.3 s and 55 s.
- The most found for URI points: 2,450 points, 49 paths a search and 63 such
  CRLs took 90 s until `crypto_operations` refused in the 7th search. With the
  counters out of reach 16 searches took 269 s, so 64 would take about 18
  minutes and 192 (an RDP file) about 54 (extrapolated).
- 2,500 issuer-relative points under an issuer name of 2,500 RDNs (28 KB), a
  certificate of 65,327 octets: one search of one path beside ten CRLs took
  208 s under the default counters, and none refused. One CRL took 15 s, on
  main before LIMIT-T046 too. At 15 s a judgement, the 18,522 that the default
  counters let through before refusing (49 paths, 63 CRLs) would take about
  three days, 64 searches without counters about 34 and 192 about 103
  (extrapolated).

## The bound

Stated before the change was measured: 64 searches with no counter, each of 49
paths beside 62 CRLs of the issuer with a named point, a full one and the
root's, cost for the costliest signer rssig accepts at most 5 s more than for
a signer of as many octets without a point, and at most 50 MB more memory; and
a signer of more relative points than are matched costs no more than that.

Added on 2026-12-22, after the independent judge's first judgement of the
change (PR #345) and before its remedy was written or measured, as the figures
left out the points on many certificates; decided without asking:

- **What one certificate keeps** (its `CertificateScope`): at most 8 times its
  own octets, and one entry of at most 64 octets for each CRL judged for it.
  `no_certificate_keeps_more_than_eight_times_its_octets` pins it.
- **Points on many certificates**, 16 relative ones under the longest issuer
  on each, beside the same certificates without points: at most 8 times the
  octets of the certificates that carry them more memory (16 MB for 30 CA
  certificates, 34 MB for 64 signers) and at most 3 s more time, for one search
  of the 30 and for the 64 signers' searches, beside 1 CRL and beside 62, with
  the counters of today and with none.

## What was done

- What the scope rules read of a certificate (its cRLDistributionPoints with
  their names prepared and sorted, its issuerAltName, its issuer name, and
  what fails a path for its extensions) is read once and kept with the
  certificate (`CertificateScope`, `engine/src/trust/listed_points.rs`),
  which every path and search of its signature shares. What a CRL says of it
  is kept there too, so a verification matches each pair of a certificate and
  a CRL once.
- More than 16 issuer-relative points are not expanded, and the certificate's
  revocation check fails as in OpenSSL (CRL-010).
- An issuer-relative point is kept as the RDN it adds and no copy of the
  issuer's name, which is held once: a name is prepared RDN by RDN, so the
  expanded name's prepared form is the issuer's followed by the RDN's, and the
  two are compared as one string with a CRL's names. OpenSSL makes the 16
  copies and frees them after each check of a certificate
  (`crypto/x509/x509_vfy.c:1407-1441`, `:1534`). The names of a kind stand in
  one run of octets, not in a box each, and a prepared name is one run of
  octets too, where it took two lists for each attribute (LIMIT-T042).

What repeats is bounded by the file: a certificate that two of its
SignedDatas hold is read once for each.

### What is kept

All of it is held until the verification ends. For one certificate of about 64 KB,
by `no_certificate_keeps_more_than_eight_times_its_octets`:

| Certificate | Octets | Kept | Times |
|---|---|---|---|
| 16 relative points under the longest issuer | 65,310 | 108,326 (about 2.5 MB with 16 copies) | 1.7 |
| the most points of one short URI | 65,575 | 136,413 | 2.1 |
| one point of the most URIs | 65,575 | 239,599 | 3.7 |
| an issuer name that prepares to twice its octets | 64,646 | 194,512 | 3.0 |
| 16 relative points, each under a cRLIssuer that does | 64,334 | 319,368 | 5.0 |
| one point of 16,000 names whose value is two octets | 64,389 | 320,591 | 5.0 |
| points of every name of three octets or fewer, the most found (by the judge of the change) | 64,398 | 404,343 | 6.3 |

A whole verification keeps at most:

- 8 times the octets of the certificates it judges, each of which the file
  holds: 101 MB for 192 signers of 64 KB (12.6 MB of certificates), and
  79 MB by the most found, 6.3 times.
- One entry for each certificate and CRL with an issuingDistributionPoint
  judged for it, which was of 32 octets when this finished, some 70 with what
  the map adds: 0.8 MB for 192 signers and 62 CRLs. (LIMIT-T048 added a second
  for every CRL judged; [its record](limit-t048.md) has the sum.) The command
  line's store holds at most 64 CRLs (LIMIT-002), so 4.5 KB a certificate
  there; a library
  caller's store has no such cap (200 loaded in the judge's run), and the
  entries grow with the CRLs it supplies.

## Its figures

`cargo test --release --locked -p rssig-engine --lib certificate_point_figures -- --ignored --nocapture`
builds the inputs and prints them, one run on a busy machine on 2026-12-22.
"Without" is the same certificates with as many octets that are no point.
Each figure is of a process of its own, and its peak is that process's whole
(`VmHWM`): the input as built and loaded, which the command prints beside it,
the searches, and the test-only path differential, so a product run takes
less.

Points on many certificates, 16 relative ones under the longest issuer
(5,880 RDNs, 64 KB) on each. "With, 16 copies" is the same command's inputs
run on the first form of this change, in PR #345, which the judge failed:

| Certificates | CRLs with a point | Counters | Without | With | With, 16 copies |
|---|---|---|---|---|---|
| 30 CAs, 1 search | 1 | today's | 88 MB, 0.6 s | 88 MB, 0.5 s | 222 MB, 2.3 s |
| | | none | 88 MB, 1.0 s | 88 MB, 0.7 s | 222 MB, 3.3 s |
| | 62 | today's | 231 MB, 1.5 s | 231 MB, 2.0 s | 561 MB, 5.6 s |
| | | none | 231 MB, 1.7 s | 231 MB, 2.5 s | 561 MB, 4.5 s |
| 64 signers | 1 | today's | 357 MB, 2.4 s | 357 MB, 2.2 s | 636 MB, 7.9 s |
| | | none | 357 MB, 3.1 s | 357 MB, 2.5 s | 635 MB, 8.8 s |
| | 62 | today's, refused in search 16 | 338 MB, 2.4 s | 337 MB, 2.0 s | 604 MB, 4.0 s |
| | | none | 501 MB, 4.7 s | 501 MB, 4.9 s | 974 MB, 11.7 s |
| 192 signers | 62 | none | 1,176 MB, 9.6 s | 1,177 MB, 10.1 s | 2,185 MB, 32.7 s |

One signer, 64 searches without counters; today's refuse in the 7th search
(the 24th and 20th for the first two rows):

| Signer | Paths, CRLs with a point | Counters | Before LIMIT-T018 | Without | With |
|---|---|---|---|---|---|
| 2,000 URI points, 52 KB | 20, 1 | today's | 4.6 s | 1.0 s, 11 MB | 1.2 s, 11 MB |
| | | none | 11.9 s | 2.6 s, 10 MB | 3.0 s, 11 MB |
| | 20, 10 | today's | 17.5 s | 0.8 s, 11 MB | 0.8 s, 11 MB |
| | | none | 62 s | 2.9 s, 11 MB | 2.7 s, 11 MB |
| 2,450 URI points, 64 KB | 49, 62 | today's | 119 s | 1.1 s, 13 MB | 1.0 s, 13 MB |
| | | none | about 18 min | 6.8 s, 13 MB | 7.9 s, 13 MB |
| relative points filling 65,534 octets, under an issuer of 2,500 RDNs (28 KB) | 49, 62 | today's | about 3 days | 2.5 s, 124 MB | 2.4 s, 124 MB |
| | | none | about 34 days | 27.4 s, 125 MB | 30.0 s, 124 MB, refused by the cap |
| the most points of one short URI | 49, 62 | today's | not run | 1.0 s, 13 MB | 0.8 s, 14 MB |
| | | none | not run | 11.6 s, 14 MB | 10.6 s, 14 MB |
| one point of the most URIs | 49, 62 | today's | not run | 1.3 s, 13 MB | 1.3 s, 13 MB |
| | | none | not run | 10.9 s, 13 MB | 11.1 s, 13 MB |
| 16 relative points under the longest issuer | 49, 62 | today's | not run | 6.4 s, 273 MB | 7.0 s, 273 MB |
| | | none | not run | 56.1 s, 273 MB | 53.3 s, 274 MB |

"Without" and "With" are of one run. "Before" is another run, of these inputs on
the code before this change, on a busier machine than that of "What it cost",
so its times are longer; where it says "about" it was not run, and the figure
is the extrapolation of "What it cost", for 63 CRLs where these have 62. The points add at most 2.6 s and 1 MB
for one signer (64 searches without counters; at most 0.7 s with today's) and
at most 0.8 s and 1 MB on many certificates, so both bounds are met.

What the same certificates cost without points is not of this task. The time,
up to 56 s for a long issuer name, was LIMIT-T048's ([limit-t048.md](limit-t048.md)). The memory is of names
kept decoded, by a heap profile of these inputs: about 2.4 MB for each
CRL of a 64 KB issuer name, and 3.5 MB for the report of each certificate of
one; it is LIMIT-T049's.
