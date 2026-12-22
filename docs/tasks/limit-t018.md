# LIMIT-T018 fix: Bound the distribution point name matching of a CRL's scope

Task detail for **LIMIT-T018** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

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
revocation check closed there; LIMIT-T018's own PR says exactly where, and
states any case in which rssig refuses and OpenSSL does not. Nothing is
charged to a budget. Tests that build a
certificate of many points, relative and not, beside many named CRLs pin both.
It goes before LIMIT-T027 (step 4i of [limit-t027.md](limit-t027.md)), which
lets the cost repeat about eleven times as often.

Since LIMIT-T046 the CRL's side is read once for a verification: its point's
names and its issuer are kept with the CRL, and a certificate's name is looked
up among them. What is left grows with the certificate, which the path
builder's reader holds to 65,534 octets: each judgement decodes its
cRLDistributionPoints twice and prepares each point's names up to three times,
for each CRL of the issuer with a named point.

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
