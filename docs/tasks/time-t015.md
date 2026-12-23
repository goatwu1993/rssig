# TIME-T015 test: Cross-check TIME-015's conditions across CRLs in the revocation cross-check

Task detail for **TIME-T015** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found in review round 6 of PR #282 (TIME-T012).

The revocation cross-check's `RevokedAfterSigning` prediction
(`engine/src/trust/crosscheck.rs`) reads the chosen CRL alone. TIME-015
discounts a timestamped signer's listing only when, across every CRL of its
issuer, every current, covering listing qualifies and its CRL is usable, no
authenticated current listing in a CRL whose scope does not cover the
certificate or cannot be read would not be discounted, no CRL of the issuer's
name that cannot be authenticated under the path's key (another of its keys
included) lists it, and no current refused body (CRL-061)
claims the issuer. A regression in any of those conditions still agrees with
webpki on the chosen CRL, so the cross-check passes; only the unit tests in
`engine/src/trust/revocation/tests.rs` (`a_listing_after_the_signing_time_clears_and_is_named`)
and the spec cases catch it.

Assert those conditions in `crosscheck::confirm` from the CRL data, as the
ambiguous-issuer-keys rule is asserted, with a unit test that fails when each
condition is dropped.
