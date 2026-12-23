# PATH-T071 fix: Find what a certificate extension read with a field out of order changes

Record of **PATH-T071**, finished in PR #380.

## Task scope

```yaml
outcome: >-
  A signer or intermediate whose cRLDistributionPoints or
  authorityKeyIdentifier holds a tagged field twice, or after a higher
  numbered one, fails the path as an extension that does not decode
  (PATH-013), as OpenSSL 3a3f1356 marks such a certificate invalid. Before,
  x509-cert dropped such a field where a higher numbered one could still
  follow, so a signer revoked by the partition its dropped point names could
  verify. A file whose first path runs through such an intermediate and failed
  only after that path was chosen, or at a work limit, can now verify by a
  later valid path. No verdict on a nameConstraints changes: a signer's with
  its permittedSubtrees, or a subtree's minimum, repeated is reported with
  `details.reason` `malformed_extension` instead of `details.failure`
  `end_entity_name_constraints`.
changelog: "Reject a certificate whose cRLDistributionPoints or authorityKeyIdentifier has a field repeated or out of order; rssig could miss a revocation in a CRL for a distribution point it did not read. When such a certificate is an intermediate on the first path, a later valid path can now verify. A signer whose nameConstraints repeats its permittedSubtrees reports `malformed_extension` too. `crl_distribution_points` fails for such a cRLDistributionPoints."
changes:
  - "`engine/src/set_order.rs`: `certificate_extension_value` (new): `extension_value`, then strictly ascending tag numbers of the fields of each DistributionPoint, of the AuthorityKeyIdentifier, of the NameConstraints, and of minimum and maximum after the base of each GeneralSubtree; never of the members of a GeneralNames. `extension` calls it. The module doc and the docs of `extension_value` and `extension` say so"
  - "`engine/src/trust/extensions.rs`, `malformed_extension`: the three extensions are read through it; `subject_alt_name_decodes` stays as it is"
  - "the callers of `extension` read a misordered cRLDistributionPoints as one that does not decode: `ListedPoints::of` in `engine/src/trust/listed_points.rs` (reached on no path, as the certificate is refused first), `engine/src/trust/crosscheck.rs` (tests only), and `listed_points` in `engine/src/retrieval.rs`, so the public `crl_distribution_points` fails with `InvalidCertificate`; the issuerAltName they also read is unchanged"
  - "`engine/src/trust/loaded_crl/tests/fresh_crl_scope.rs`: reads a certificate's points by the same rule, as `every_committed_signer_is_judged_as_a_fresh_reading_judges_it` reads the new signers"
  - "`engine/src/tests/certificate_oids.rs`, `decodes_type` and `a_name_or_its_extension_is_decoded_only_in_order`: the source scan knows the new function"
  - "`engine/src/tests/set_order.rs`: a test of each type's fields in and out of order, which also pins that an ediPartyName so written does not decode"
  - "`engine/src/trust/rssig_path/tests.rs`: a test that a nameConstraints whose lists are repeated or out of order fails the path, an intermediate's and a root's; it passes without the change too"
  - "`engine/src/trust/extensions/tests.rs`: the misordered values, a signer's nameConstraints among them; `engine/src/retrieval.rs`: a test of `crl_distribution_points`"
  - "`engine/src/tests/certificate_paths.rs`, run by `regenerate_path_fixtures`: five new signed PEs, with their `tests/fixtures/manifest.json` entries; the CRLs and roots the cases use exist, and only their entries' `cases` lists grow"
  - "`tests/cases.json` and `tests/cli/certificate_paths.rs`: the cases and their named test"
  - "`docs/path.md`, PATH-013: the rule, its sources and the owner's answer"
  - "`docs/boundaries.md`, the paragraph on an extension that does not decode; `docs/certificate-paths.md`, the rows of malformed extensions and candidates; `docs/library.md`, a migration note"
  - "`CHANGELOG.md`, under Unreleased; `TODO.md`: this entry leaves, CRL-T145 and CMS-T018 come with their next numbers; `milestones/0.4.0.txt`: the lines of those two come, this task's stays"
must_not_change:
  - "how a CRL's authorityKeyIdentifier and issuingDistributionPoint are read (`extension_value`; CRL-067, CRL-T145)"
  - "a GeneralNames whose names are in any tag order, and a GeneralSubtree with a minimum and a maximum in order, decode as today"
  - "no value of a subjectAltName or issuerAltName reads differently: x509-cert already refuses an ediPartyName out of order"
  - "integrity-only verification and what a report holds (PATH-013, PATH-015)"
  - "a configured root is not judged by PATH-013 (PATH-011)"
  - "a point with neither a name nor a cRLIssuer (PATH-038) keeps its code, reason and message; one that only read so because its misordered name was dropped keeps code and reason, and its message says the extension does not decode"
  - "the verdict of every existing case"
entries_read: [PATH-005, PATH-009, PATH-011, PATH-013, PATH-014, PATH-015, PATH-023, PATH-036, PATH-038, PATH-039, CRL-008, CRL-010, CRL-067]
entries_changed: [PATH-013]
cases: [path-013-bad-leaf-crldp-name-repeated, path-013-bad-leaf-crldp-name-repeated-after-reasons, path-013-bad-leaf-aki-key-after-issuer, path-013-bad-ca-aki-key-repeated, path-013-good-rollover-beside-a-misordered-cross-certificate, path-013-good-second-root-beside-a-misordered-cross-certificate, path-013-good-integrity-only-leaf-crldp-name-repeated]
done_when:
  - "`path-013-bad-leaf-crldp-name-repeated` (one point of `[0]` A, `[0]` B) and `path-013-bad-leaf-crldp-name-repeated-after-reasons` (`[0]` A, `[1]`, `[0]` B), whose signer the partition of B lists beside a full CRL that does not, verify without the change and are `malformed_extension` with it"
  - "`path-013-bad-leaf-aki-key-after-issuer` (`[1]`, `[0]`, `[2]`) and `path-013-bad-ca-aki-key-repeated` (`[0]`, `[0]`) verify without the change and are `malformed_extension` with it"
  - "`path-013-good-rollover-beside-a-misordered-cross-certificate`, whose cross-certificate repeats the keyIdentifier of its authorityKeyIdentifier, is `ambiguous_issuer_keys` without the change and verifies with it"
  - "`path-013-good-second-root-beside-a-misordered-cross-certificate`, whose first root has an extKeyUsage that does not decode, is `certificate_chain_invalid` without the change and verifies with it"
  - "`path-013-good-integrity-only-leaf-crldp-name-repeated` verifies with and without the change"
  - "`a_certificate_extension_is_read_only_with_its_fields_once_and_in_order`, `an_extension_whose_fields_do_not_ascend_is_malformed` and `discovery_rejects_a_point_with_a_repeated_name` fail without the change; `a_general_names_is_read_in_any_order_and_never_with_misordered_fields` passes with and without it and guards what is not judged; `a_name_constraints_list_stands_once_and_in_order` fails against a reader that ignores what follows the lists"
  - "the tests of what changed pass, and CI's checks of the head are green"
ask_first: "answered 2026-12-23: how should rssig treat a certificate whose cRLDistributionPoints or authorityKeyIdentifier has a field written twice or out of order? The words chosen: Refuse it (Recommended). That option said it accepts more in rare files: if the first path uses such an intermediate and fails today only after it was chosen (`ambiguous_issuer_keys`, or a root whose extension does not decode) or at a work limit, a later valid path verifies"
depends_on: []
touches: [PATH-T012, PATH-T016, PATH-T021, PATH-T055, CRL-T130, CRL-T145, LIMIT-T043, LIMIT-T054]
review: "opus: code under engine/src, fixtures, cases and an acceptance entry change"
risk: "high: product code, cases, fixtures and an acceptance entry"
milestone: "0.4.0"
checked_against: 1635b68 2026-12-23
already_done:
  - "nameConstraints: rssig's own reader already fails a path whose lists are repeated or out of order (`bad_der`, measured for an intermediate and a root), so the entry's suspicion does not hold"
```
