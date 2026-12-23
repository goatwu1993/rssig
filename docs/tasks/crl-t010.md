# CRL-T010 refactor: Pass uncovered certificates to retrieval as typed data

Task detail for **CRL-T010** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

From the PR #60 review. `--fetch-crls` learns which certificates lack a
usable CRL by reading `certificates_without_crl` back out of the error's JSON
`details` and hex-decoding each `der_hex`. If that schema changes and the
list no longer deserializes, retrieval treats the result as final and
quietly asks nothing (the same holds for `certificates_with_expired_crl`
and `certificates_with_replaceable_crl`),
so `--fetch-crls` stops fetching with no error. Carry the uncovered certificates' DER
beside the error inside the crate, keep the JSON field for consumers, and
pin the request sequence with a test.
The original certificate bytes travel through that channel since CRL-T109:
`CrlRequest.certificate`, `certificates_without_crl` and the retrieval
`certificate_sha256` are, or hash, the bytes the certificate was decoded from, so a
portable `crl_certificate_responses` implementation hashing the original bytes
agrees. `CrlRequest.issuer` stays the decoded name encoded (der sorts a SET OF
while decoding, as it does for a CRL's issuer), pinned by
`the_issuer_a_source_is_asked_about_is_the_decoded_name_encoded`.
Also open: the three gap keys (`certificates_without_crl`,
`certificates_with_expired_crl`, `certificates_with_replaceable_crl`) are
partly string literals in `engine/src/trust.rs` and its modules, `engine/src/retrieval.rs` and
`engine/src/rdp.rs`, and `choose_usage_failure` sizes its merge from the RDP-only
`KEYS`. Define them once with a shared list as part of the typed channel,
so that a fourth key cannot be missed in one place.
