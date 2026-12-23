# CRL-T132 fix: Use a partition whose issuingDistributionPoint names its point relative to the issuer

Task detail for **CRL-T132** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

rssig's reader rejects such a CRL, as webpki does (CRL-056), so since CRL-T126
matches every other name form, PKITS 4.14.5 and 4.14.7 fail closed and 4.14.6
and 4.14.8 are rejected for another reason
(`invalid_crl:issuing_distribution_point`), where OpenSSL 3a3f1356 and Bouncy
Castle expand the name (`crldp_full_name`, `checkDistributionPointName` :99)
and use the CRL. Admitting it lets such a partition decide. Found in CRL-T126.

- **Owner decision**, 2026-12-23, in the Claude conversation: "Use the list
  (Recommended)": "Accepts more: a matching list alone can clear a certificate.
  OpenSSL and Bouncy Castle do this by default. Pro: 4 NIST tests become right;
  small change; the list must still be validly signed. Con: 2 existing test
  cases change; one more recorded difference from the webpki comparison." It
  changes CRL-056 (Observed) and what CRL-010's note (Decided) says of such a
  partition.
- **Where.** `issuing_distribution_point` in `engine/src/trust/rssig_crl.rs`
  refuses the name; the matcher (`point_names` in `engine/src/trust/loaded_crl.rs`)
  expands it already. The revocation cross-check's `scope_name_holds`
  (`engine/src/trust/crosscheck.rs`) takes only a fullName scope, and the
  comment in `confirm` there relies on CRL-056 admitting only that: a signer
  without points under a partition named relative to the issuer would stop the
  cross-check, so both change with this task. CRL-T130 changes the same
  proof's input. [boundaries.md](../boundaries.md) lists "or one without a
  fullName point" among what no CRL may carry: that goes too.
- **The two cases**, by the research's prototype:
  `crl-dp-relative-idp-unsupported` verifies, and
  `crl-036-fetch-unusable-scope-supplied-crl-stands-without-answer` changes
  its error.
- Take it before CRL-T130, which changes the same reading of the scope.
- **What else pins today's rejection**, none of it under this ID: the test
  `crl_scoped_by_an_issuer_relative_name_is_rejected`
  (`tests/cli/crl_applicability.rs`) and a row of
  `crl_fetch_follows_the_verification_result` (`tests/cli/crl_fetch.rs`)
  expect the error and flip; two comments in `pkits/src/main.rs` say the
  reader rejects a CRL whose point is named relative to the issuer: correct
  them.
