# LIMIT-T018 fix: Bound the distribution point name matching of a CRL's scope

Task detail for **LIMIT-T018** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

Since CRL-T126, `listing_in_scope` and `authority_for` (`engine/src/trust.rs`)
expand every nameRelativeToCRLIssuer point of a certificate, copying the
issuer's name, and build a fresh `ComparableName` for each comparison, for
every CRL of the issuer with a named issuingDistributionPoint: twice per CRL,
per certificate and per candidate path. Nothing caps the number of points or
charges the work to the verification budget, and each pair of names is
prepared again rather than once per value, as CRL-T033 set out for issuer
names. OpenSSL 3a3f1356 caps relative points at `MAX_DP_NAMES` (16,
`get_crldp_full_names`, x509_vfy.c:1407-1441) for this heap growth.

Compute each certificate's point names and the CRL's issuer name once per
evaluation, and cap or charge the expansion (a certificate over the cap fails
closed, as OpenSSL's `X509_V_ERR_UNSPECIFIED`). A test with a certificate
holding many relative points and many named CRLs pins the bound. Found by the
round 5 review of PR #281 (CRL-T126).
