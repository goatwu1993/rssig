# CRL-T132 fix: Use a partition whose issuingDistributionPoint names its point relative to the issuer (owner decision)

Task detail for **CRL-T132** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

rssig's reader rejects such a CRL, as webpki does (CRL-056), so since CRL-T126
matches every other name form, PKITS 4.14.5 and 4.14.7 fail closed and 4.14.6
and 4.14.8 are rejected for another reason
(`invalid_crl:issuing_distribution_point`), where OpenSSL 3a3f1356 and Bouncy
Castle expand the name (`crldp_full_name`, `checkDistributionPointName` :99)
and use the CRL. Admitting it lets such a partition decide (accepts more), so
it is ask-first. Found in CRL-T126.
