# CRL-T010 refactor: Pass uncovered certificates to retrieval as typed data

Record of **CRL-T010**, finished in PR #384, which is LIMIT-T055's
([limit-t055.md](limit-t055.md)).

## Task scope

```yaml
outcome: >-
  Retrieval asks about the certificates a failed result carries as typed
  values, and reads none back out of the error's JSON.
changelog: none
changes:
  - "what LIMIT-T055's scope lists; of it, this task asked for the certificates' DER beside the error, one list of the three gap keys (`engine/src/asked.rs`) and a test of the order of the requests"
must_not_change:
  - "what LIMIT-T055's scope lists"
entries_read: []
entries_changed: []
cases: []
done_when:
  - "`certificates_are_asked_about_in_the_order_of_their_lists` in `engine/src/tests/failure_certificates.rs` passes, and so do the tests LIMIT-T055's scope names"
ask_first: none
depends_on: []
touches: [LIMIT-T053]
review: "opus: it is LIMIT-T055's change"
risk: "high: it changes product code under `engine/src`"
milestone: none
checked_against: 015d32c 2026-12-23
```

## As it was opened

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
