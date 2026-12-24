# CRL-T147 fix: Fail closed where OpenSSL finds a name of a CRL equal and rssig keeps it apart

Task detail for **CRL-T147** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found in CRL-T130.

## Today

rssig compares names much as OpenSSL does (`engine/src/trust/names.rs`): string
type, ASCII case and extra spaces do not matter, which
[CRL-041](../crl.md#crl-041-a-crls-issuer-name-matches-by-openssls-name-comparison)
pins. The gap is broken text, for example a PrintableString holding `_`, `@` or
`&`, which that type forbids: rssig compares it byte for byte, and OpenSSL reads
it as text. The note of
[CRL-010](../crl.md#crl-010-a-partitions-scope-matches-every-name-rfc-5280-matches)
adds two rare forms: a relative name with several attributes, and some otherName
values. Two byte-identical names always match.

CRL-T130 fails closed only for names x509-cert does not decode (`names_issuer`,
`authority_for` and `PointName::plain`). CRL-041 calls its stricter comparison
one that rejects more, which is wrong for each way below.

## The four ways

"A" is `Acme_CA` as a PrintableString, "B" the same text as a UTF8String. rssig
was run for ways 1-3 by a scratch unit probe of its scope decision, and OpenSSL
by a build of the pinned commit 3a3f1356.

| Way | Setup | rssig | OpenSSL |
| --- | --- | --- | --- |
| 1 | The certificate's point is A. Partition B lists it as revoked. A clean full CRL is present. | run: ignores the revocation, valid | run: revoked if the partition is newer or loaded first; valid if the full CRL is loaded first |
| 2 | Point A covers only some reasons. The partition names B and the issuer or an issuerAltName entry. | run: the partition decides, valid | run: cannot determine |
| 3 | 17 relative points with cRLIssuer A and one plain URI point, which the partition names; the CRL issuer is B. | run: decides, valid, or is set aside, its listing ignored, where it names another URI | run: error, too many names |
| 4 | The revoking full CRL's issuer is A, the certificate's is B. A clean CRL is present. | code read, not run: skips it (`engine/src/trust/revocation.rs`, the issuer comparison before a CRL is used), valid | run: revoked if the revoking CRL is loaded first; valid if the clean one is |

On main `4229f894` only way 2 is pinned, by three "decides" rows of
`a_name_openssl_compares_more_loosely_does_not_set_a_partition_aside`, and no
case in `tests/cases.json` shows any of the four.

## The references

- **OpenSSL 3a3f1356:** `crypto/x509/x_name.c:398-480` (the canonical form),
  `crypto/x509/x509_vfy.c:2024-2078` (`idp_check_dp`), `:2080-2098`
  (`crldp_check_crlissuer`) and `:2146-2200` (`crl_crldp_check`).
- **Bouncy Castle e03fee0b, read, not run,** differs by place. For partition
  names, `names.contains` (`PKIXCRLValidator.java:144`, `:173`) ends in an
  encoding comparison (`ASN1Object.java:72`, `ASN1TaggedObject.java:262`), so A
  and B do not match: it sides with rssig in way 1, probably in way 2, and has
  no limit of 16 (way 3). For the CRL issuer, `X500Name.equals` ignores string
  type, so A equals B, as in OpenSSL (way 4).
- **RFC 5280 7.1** requires LDAP StringPrep comparison (case and spaces) for
  PrintableString and UTF8String. It does not say how to compare a
  PrintableString with a forbidden character.

No root of the 120 in the CA bundle of the research's machine has such a
PrintableString. Real CRLs were not sampled.

## Owner decision

2026-12-24, in the Claude conversation:

> CRL-T147: a CA name has broken text and two spellings. OpenSSL says the names are equal, rssig says different. What shall rssig do?

The owner chose "Fail closed, all four (Recommended)":

> Where only OpenSSL's reading makes the names equal, a revocation counts, and where rssig cannot decide it says "revocation unknown". Accepts nothing new. Rejects more, only for such broken names. Changes Decided entries CRL-010 and CRL-041; about 3 to 4 new cases. Easy to undo.

Not taken: "Fail closed, three ways" (way 4 as a new task); "Follow OpenSSL
everywhere" (accepts more: chains, clean CRLs, timestamp names); "Keep as
today".

The answer lets this task change CRL-010 and CRL-041, both Decided, to that
extent and no further: nothing rssig rejects today is accepted.

## The work

- Where only the loose comparison matches, a listing counts
  (`certificate_revoked`) and a partition does not decide
  (`revocation_unknown`). This needs a second, looser comparison.
- Reusing today's `plain` check alone would be simpler, but it would also refuse
  good files whose two names are byte-identical and merely contain `_`.
  Byte-identical names must keep matching.
- Change CRL-010, and CRL-041: its rule, for way 4, and its sentence that the
  comparison rejects more than OpenSSL.
- The three "decides" rows of the test named above flip.
- A case for each of the four ways. Run way 4 end to end: rssig's side of it was
  only read.
- Add to `a_name_openssl_compares_more_loosely_does_not_set_a_partition_aside` a
  name whose first RDN alone is such a one: no test fails when only the last RDN
  says whether a name is plain (`Prepared::of`).

## Not verified

To be settled by this task: rssig end to end on a signed file; Bouncy Castle by
running it; the exact number of cases the change moves (the research expects
that no committed case does).
