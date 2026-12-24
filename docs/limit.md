# Limit decisions

Numbered decisions behind when rssig stops work. The entry format, Status values and how cases name an entry are defined in [Decision indexes](decisions.md). This index answers one question: **When does rssig stop work?** The rule for placing a decision is in [Which index](decisions.md#which-index). LIMIT-001 was numbered first, with LIMIT-T015, and keeps its number; LIMIT-002 to LIMIT-010 number the rest (LIMIT-T005).

## Scope

Aggregate verification budgets, nesting depth, host input and report size, batch counts, the number of CRLs, and the work rssig does not do or does not charge (a path search past its limits, an RDP usage retry that cannot change the failure, a format detection).

## Boundaries

- Retrieval limits (URIs per certificate, the built-in source's bounds, the size cap of a retrieved CRL: CRL-045, CRL-046) stay `CRL-`; the count of loaded CRLs, supplied and fetched together, is here (LIMIT-002, LIMIT-006). What a CRL that the count dropped does to a verdict is CRL-061's.
- The depth of a certificate path (PATH-024) and the size of one policy tree (PATH-029) are `PATH-` rules; how much path-search work a verification may do is LIMIT-001.
- The size of one certificate's names and the count of its fields are [PATH-041](path.md#path-041-a-certificate-with-a-name-over-1-mib-or-over-16384-fields-is-refused-as-a-limit)'s, though the code is `resource_limit_exceeded`: like PATH-024 and PATH-029 they bound the shape of one object, not the work of a verification, and they are part of how any certificate is read (PATH-033, PATH-034, PATH-040).
- Which failure of a signature fails the file, and which `--signatures any` sets aside, is `POLICY-` (POLICY-001, POLICY-002); this index says only which limits are fatal and why.
- A format's own structural caps (MSI storage depth and entries, ZIP entries, XML nodes, script and RDP encodings) belong to the format's index and [parser-bounds.md](parser-bounds.md); what `parse` reports is `INSPECT-`, but when `parse` stops inspecting a nested signature is LIMIT-008.
- The argument error for too many input paths or a path over 4,096 bytes (LIMIT-006) and the bytes that name a non-UTF-8 input in a failure's reserve (LIMIT-007) are also stated by the unnumbered CLI- candidate rules `batch-inputs` and `input-names` ([cli.md](cli.md)): the figures are `LIMIT-`, LIMIT-006 owns that the command stops with a configuration error (exit 2, nothing on stdout) and LIMIT-007 the reserve; the wording of the `error:` line and the shape of `file_hex` are `CLI-`.
- A bad value of a limit option (`--max-input-bytes 0`) is `CLI-`; the bounds the options lower are LIMIT-005 and LIMIT-007 (those of LIMIT-006 are fixed).
- A root or CRL file that is malformed or cannot be read is `TRUST-` (TRUST-008); one that is too large or too many is LIMIT-006.

## Sources

- [verification-budgets.md](verification-budgets.md) (LIMIT-T002) and [host-limits.md](host-limits.md) (LIMIT-T003) describe the budget and the host limits; the entries below are their numbered rules.
- The Microsoft documents this repository cites state no work or size bound for a verifier (the Authenticode PE format names the nested-signature attribute and gives no depth for it: CMS-013's source), so every entry here is a written argument or an observation of rssig's own bounds; all are Observed except LIMIT-002, which records the owner's approval that CRL-039 holds. Where a reference has a comparable bound, the entry cites it.
- OpenSSL 3a3f1356 (`crypto/asn1/tasn_dec.c`, `crypto/asn1/a_d2i_fp.c`, `crypto/x509/x509_vpm.c`, `crypto/x509/x509_vfy.c`, `crypto/cms/cms_sd.c`) and bc-java e03fee0b (`core/src/main/java/org/bouncycastle/asn1/StreamUtil.java`, `ASN1InputStream.java`, `prov/.../jce/provider/CrlCache.java`), read at those commits for this index; line numbers below are for them. Neither has a verification budget: each bounds one structure (ASN.1 nesting, one object's length, the verify depth) and no total.
- osslsigncode 04c9aa7e, jsign cf5d2ce and relic 02c54d58, read for LIMIT-004: none walks nested signatures past the first level, so none bounds their depth.

## Order

Entries are numbered from most to least important, in the tiers of [CRL decisions](crl.md#order): fail-open, availability, result diagnostics; within a tier, Decided entries come before Observed ones. LIMIT-001 predates the order: it keeps its number and is listed first of its tier, though the fail-open entries take the numbers after it. A new entry takes the next free number, whatever its tier.

1. **Fail-open:** a broken rule would verify a file with a signature unchecked, or drop revocation evidence without a failure: LIMIT-002 to LIMIT-004.
2. **Availability:** a broken rule would refuse a file or input that is valid, or let work run on without a bound: LIMIT-001 and LIMIT-005 to LIMIT-008.
3. **Result diagnostics:** a broken rule would change the error a consumer matches or which failure is reported, and both outcomes reject: LIMIT-009 and LIMIT-010. The code, stage and `details` of a refusal are otherwise part of each rule above (`resource_limit_exceeded` at `cms` or `input`, `malformed_cms` for nesting).

## Index

| ID | Decision | Area | Status | Pins |
|---|---|---|---|---|
| [LIMIT-002](#limit-002-the-engines-store-retains-at-most-64-crls-and-a-body-past-that-is-not-loaded) | The engine's store retains at most 64 CRLs, and a body past that is not loaded | CRL count | Decided | acceptance |
| [LIMIT-003](#limit-003-one-budget-bounds-a-verifications-work-and-a-refused-charge-fails-the-verification) | One budget bounds a verification's work, and a refused charge fails the verification | Budget | Observed | acceptance |
| [LIMIT-004](#limit-004-a-nested-signature-is-verified-to-depth-eight-and-a-deeper-one-is-malformed) | A nested signature is verified to depth eight, and a deeper one is malformed | Nesting | Observed | acceptance |
| [LIMIT-001](#limit-001-a-path-search-stops-at-its-own-limits-or-when-the-verification-budget-refuses-its-work) | A path search stops at its own limits or when the verification budget refuses its work | Path search | Observed | acceptance |
| [LIMIT-005](#limit-005-an-input-is-read-up-to-its-byte-limits-before-its-format-is-detected) | An input is read up to its byte limits, before its format is detected | Host input | Observed | acceptance |
| [LIMIT-006](#limit-006-a-command-names-at-most-128-files-and-loads-a-bounded-store) | A command names at most 128 files and loads a bounded store | Host input | Observed | acceptance |
| [LIMIT-007](#limit-007-a-result-is-kept-only-within-the-report-limits) | A result is kept only within the report limits | Host report | Observed | acceptance |
| [LIMIT-008](#limit-008-parse-inspects-nested-cms-within-its-own-budget-of-depth-objects-bytes-and-nodes) | `parse` inspects nested CMS within its own budget of depth, objects, bytes and nodes | Parse | Observed | acceptance |
| [LIMIT-009](#limit-009-format-detection-is-not-charged-to-the-budget-and-input-of-no-format-is-unsupported-at-any-size) | Format detection is not charged to the budget, and input of no format is unsupported at any size | Detection | Observed | diagnostics |
| [LIMIT-010](#limit-010-an-rdp-signers-usages-are-tried-only-while-another-usage-could-change-its-failure) | An RDP signer's usages are tried only while another usage could change its failure | Path search | Observed | diagnostics |

## Tier 1: fail-open

### LIMIT-002: The engine's store retains at most 64 CRLs, and a body past that is not loaded

The engine never takes the CRLs of a verification's store, supplied and fetched together after exact-DER deduplication, past 64 (`MAX_RETAINED_CRLS`) by a fetched body, and the CLI never supplies more than 64 (LIMIT-006), so a CLI store holds at most 64. A library caller may supply more: that store is verified as supplied, is never truncated, and is then in the state of one at the cap. A fetched body that would take the store past 64 is not loaded: the CRLs it added are dropped again, it is recorded in `crl_retrieval.failures` as `resource_limit_exceeded` with `resource` `retrieval_crl_artifacts`, `limit` 64, `used` the CRLs held and `requested` the distinct CRLs it would have added, and the verification goes on with the evidence it holds (cases pin that a body of 64 fetched CRLs loads, one of 65 is refused whole, and one of 64 beside a supplied CRL is refused because that CRL leaves room for 63). A certificate reached when the store already holds 64 or more is not asked: the source gets no request for it, and each of its points is recorded `not tried` with the same resource (a case whose store already holds 64 CRLs asks the source nothing). What the dropped body does to the verdict is CRL-061's: when it may be the issuer's CRL, the status of that issuer's certificates is unknown (`revocation_unknown`) unless a newer usable CRL decides.

- **Status:** Decided
- **Decided by:** owner, PR #100 (approved 2026-11-27), as [CRL-039](crl.md#crl-039-fetch-limits-bound-one-verification) records it: a body past the retained CRLs is recorded and the run goes on, which can accept an input the run used to end on
- **Pins:** acceptance
- **Sources:**
  - CRL-039 (Decided) states the same cap in its paragraph on the engine's own limits; this entry is the numbered rule for the count and its cases, and CRL-039 keeps the retrieval limits (requests, URLs, response entries, bytes).
  - Written argument: a fetched body is the source's and the number a source can add is not bounded by the certificates in the file, so the store is bounded where bodies join it; refusing the whole body, not loading part of it, keeps one body one outcome (the same whole-or-nothing as TRUST-001, for a retrieved body). The cap equals the CLI's for supplied CRLs (LIMIT-006) so that the store a CLI run builds never exceeds it.
  - OpenSSL 3a3f1356 keeps no cap on CRLs: `get_crl_sk` scores every CRL it is given (`crypto/x509/x509_vfy.c:1603`). bc-java e03fee0b `CrlCache.java:182` to `192` (`getCrls`) generates every CRL of a body, with no count. rssig refuses a 65th that both would use, and fails closed on what that costs (CRL-061).
- **Unit tests:** `a_certificate_reached_with_the_retained_crls_full_is_not_asked`, `a_body_past_the_retained_crl_cap_is_recorded_with_its_reworded_message` and `a_body_the_retained_crl_cap_drops_is_noted_for_its_issuer` (`engine/src/retrieval.rs`), `a_store_holding_64_crls_asks_the_source_nothing` (`tests/cli/crl_fetch.rs`), `the_cli_never_supplies_more_than_the_engine_retains` (`src/cli/limits.rs`: the CLI's cap does not pass the engine's).
- **Note:** The cap is on CRLs; the bytes the store retains have their own cap (`retrieval_trust_bytes`, 32 MiB), pinned by a unit test only (LIMIT-T008 asks for a case). A library store over either cap is documented in CRL-024's place by LIMIT-T010.

### LIMIT-003: One budget bounds a verification's work, and a refused charge fails the verification

A verification has one budget (`Budget`, `engine/src/verify/budget.rs`), shared by every signer, nested signature, timestamp, countersigner and bundle child in it and never reset for a sibling or a child. Its counters are charged before the work they count (a signature set aside before its SignerInfo is checked, whole or for its integrity, takes its one of `reports` once it has failed, before its outcome is kept) and never refunded: `cms_objects` 64, `cms_bytes` 64 MiB, `certificates` 256, `reports` 64, `report_certificates` 4,096, `decoded_bytes` 512 MiB, `hash_bytes` 1 GiB, `containers` 64 and `crypto_operations` 1,024; the four path counters (`path_searches`, `path_work`, `name_constraint_comparisons`, `policy_steps`) are LIMIT-001's. Each counts work, not measured memory; [verification budgets](verification-budgets.md) says what each charge is. There is no counter of signers: `reports` counts the signatures and timestamps examined, whatever is kept of each. A signature takes one, whether it verifies or fails on its own and is set aside under `any` (POLICY-001), and so does a timestamp whose signature is checked. A nested signature that `any` sets aside whole, one that does not parse or one of several SignerInfos (CMS-017), takes one too, and no slot of `report_certificates`. A nested signature that fails so under `all`, and a primary that does under either policy, is the file's error and takes none. The `signers` allowance of 128 that rssig kept until LIMIT-T021 could never refuse while `reports` allows 64. A charge that would pass its allowance is refused, and the verification fails `resource_limit_exceeded` at stage `cms` with `details` `resource` (the counter), `limit`, `used` and `requested`, those of the first refused charge: later ones cannot change them, whichever callback meets the refusal. A result that fails so holds no partial signature or bundle report. The failure is fatal, as any budget refusal is: `--signatures any` does not set it aside (POLICY-001, one of whose cases keeps a resource limit fatal under `--signatures any`), and integrity-only mode has no bypass (a case pins that the 65th report is refused under `--integrity-only` too). An allowance is exactly reachable: 64 reports verify (32 signatures, each with a countersignature, since an Authenticode SignedData holds one SignerInfo, CMS-017), and the 65th report, the 33rd signature's own, is refused whole, with `reports` (cases pin both). So are the other counters a small file reaches (`certificates`, `cms_objects`, `containers` and `report_certificates`), each at its real allowance; the Note says how. A PE certificate table holds one entry (PE-008), so no budget counts entries. The CLI gives each input its own budget.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written argument: a verification's work is set by the file, so a bound on each structure alone does not bound a file that repeats a structure many times. A refusal that dropped a signer, a report or a certificate and went on would verify a file with something unchecked, so a refusal fails the file, as a failed signature does under `all`; the 63-signers-plus-two fixture (`limit-wide-65.exe`, removed by PR #294 when a second certificate-table entry became PE-008's rejection) returned success with 65 reports before the bound (`docs/verification-budgets.md`). The allowances themselves are rssig's choice: sizes a real signature stays far inside, none taken from a reference.
  - OpenSSL 3a3f1356 bounds each structure and keeps no total: ASN.1 constructed nesting 30 (`crypto/asn1/tasn_dec.c:27`, checked at `:221`), a default verify depth of 100 (`crypto/x509/x509_vpm.c:946`), a file read at most `INT_MAX` bytes (`crypto/asn1/a_d2i_fp.c:263`, `311`), and no bound on signers or certificates in the CMS code (the only `MAX` names in `crypto/cms/cms_sd.c` are name and digest buffer sizes). bc-java e03fee0b bounds one ASN.1 object by the input's length or a property (`StreamUtil.java:13` to `27`, `47` onward) and nesting at 64 (`StreamUtil.java:36` to `39`); its CMS parser has one count, on digest algorithms, set by a property that defaults to 0 (`CMSSignedDataParser.java:185`, `205`), and no total or bound on signers or certificates in `CMSSignedDataParser.java` or `CMSSignedData.java`. rssig refuses a file whose certificates, CMS objects or reports pass an allowance, which both read.
  - Written argument for counting a nested signature set aside whole (LIMIT-T052): each leaves an outcome of its own, and one attribute holds up to 16,384 of them, so with `reports` as the only counter (LIMIT-T027) a package of 67 KB would verify with 1,048,513 outcomes, 350 MB of JSON (`set_aside_figures` without the charge, 2026-12-23). It rejects more: a file with a PKCS#9 countersignature, which takes one of `reports` and no CMS object, and such a nested signature, whose signatures and timestamps are more than 64 together. No reference counts nested signatures: osslsigncode 04c9aa7e (`osslsigncode.c`, `signature_list_create`) reads every value and passes over one that does not parse, jsign cf5d2ce (`SignatureUtils.java`, `getSignatures`) reads every value and fails the file on one that does not parse, and relic 02c54d58 reads none. A counter of its own was not chosen: it would be one more figure of rssig's own, and would let a file hold 63 of these beside 64 others.
- **Unit tests:** `each_allowance_is_checked_before_work`, `counters_reject_overflow_and_preserve_consumed_units`, `callback_preserves_first_failed_charge_details`, `nested_and_timestamp_objects_share_allowances`, `bundle_children_do_not_get_fresh_budgets`, `chain_crypto_exhaustion_keeps_typed_error` and `the_allowances_are_those_of_limit_003` (`engine/src/verify/budget.rs`: the values above); `the_65th_report_is_refused`, `the_257th_certificate_choice_is_refused`, `the_65th_cms_object_is_refused`, `the_65th_container_is_refused` and `report_certificate_slots_past_4096_are_refused` (`tests/cli/budgets.rs`); `cms_objects_and_certificates_fixtures_verify_below_their_budget` (`engine/src/tests.rs`), `the_containers_fixture_verifies_below_its_budget` (`engine/src/tests/appx_fixtures.rs`: also a bundle of 63 members, which spends exactly 64 containers and verifies under the default budget) and `the_report_certificates_fixtures_mark_the_allowance` (`engine/src/tests/rdp_fixtures.rs`: the 31-certificate file spends exactly 4,096), which show that each refused fixture verifies once the budget allows it, so that only the budget refuses it; `every_signer_is_charged_a_report` (`engine/src/verify/budget.rs`: a primary, a nested signer, an RFC 3161 token's signer, a PKCS#9 countersigner and an RDP signer each spend one report, which is why no counter of signers is needed), `set_aside_signers_are_charged_to_the_reports_budget`, `signatures_set_aside_whole_are_charged_to_the_reports_budget` and `a_refusal_of_a_signature_set_aside_whole_does_not_mask_a_failed_primary` (`engine/src/tests/signature_policy.rs`: so does a signature `any` sets aside, whole or not), `under_all_a_nested_signature_that_fails_whole_is_charged_nothing` and `a_primary_that_fails_whole_is_charged_nothing` (the same file: under `all` such a signature, and a primary under either policy, is charged nothing), `the_65th_is_refused_when_it_is_a_signature_set_aside_whole` (`tests/cli/budgets.rs`), and `a_bundle_and_its_packages_share_the_count_of_signatures_set_aside_whole`, `signatures_set_aside_whole_without_a_countersignature_meet_cms_objects_first` and `a_signature_set_aside_whole_has_an_outcome_of_bounded_size` (`engine/src/tests/set_aside_figures.rs`).
- **Note:** The cases pin `reports`, `certificates`, `cms_objects`, `containers` and `report_certificates` at their real allowances. Those of nested signatures set aside whole have a countersigned primary, two of `reports` and one CMS object: 62 beside it verify and the 63rd is refused by `reports`. Without a countersignature `cms_objects` refuses such a file first. The cases refuse the 257th CertificateChoice, charged as its SignedData is framed and before any choice is decoded, after 256 verify (the publisher's certificate, the test root and opaque OtherCertificateFormat choices, CMS-012); the 65th CMS object, the 33rd signature's own SignedData when each signature carries an RFC 3161 token, after 32 such signatures verify; the 65th container, a bundle's 64th member, before it is parsed; and a report past 4,096 certificate slots, where 64 RDP signers over a SignedData of 31 certificates spend exactly 4,096 and verify, and with 32 the 63rd signer's report (33 slots) finds 4,092 spent (each signer reserves the certificates and one more for its report, and the certificates and each configured root, one in the cases, for its path search). `cms_bytes`, `decoded_bytes` and `hash_bytes` need a file of tens of megabytes to reach at theirs, which the repository should not commit; unit tests with a zero allowance (`each_allowance_is_checked_before_work` and the tests beside it) pin their refusal. `containers` takes a bundle of 64 signed members, the 204 KB `limit-containers-65.msixbundle`: a member is counted only after the ones before it verify, so a file that reaches it holds 63 verified signed members, and members smaller than this generator's (2.9 KB each) would only shrink it somewhat. The `report_certificates` cases count the one configured root in each path search, so LIMIT-T025 may move their `used`; that counter is also met at its real 4,096 by a store of 4,096 roots (`a_command_loads_4096_roots_and_refuses_the_4097th`, `tests/cli/host_limits.rs`). `crypto_operations` (1,024) is LIMIT-T017's, and work outside the budget is LIMIT-T012's (every configured root's KeyUsage and a CRL-054 root hash, which grow with roots times signatures) and LIMIT-T013's (the rejections and revocation outcomes a search keeps uncharged), and a refusal of `path_searches` through the CLI is LIMIT-001's.

### LIMIT-004: A nested signature is verified to depth eight, and a deeper one is malformed

Each signer's nested Authenticode signatures (SpcNestedSignature: CMS-013) are verified in turn, to depth eight, the outer signature being depth zero, so a file may hold nine signatures one inside another (depths zero to eight). A SignedData at depth nine, the tenth signature, is refused before anything of it is decoded or charged to the budget: `malformed_cms` at `cms`, message `too many nested signatures`, `details` `resource` `nesting`, `limit` 8, `used` 8 and `requested` 1. A deeper signature is therefore never skipped and never verified, and the file fails. The failure is fatal under every signature policy (POLICY-001, one of whose cases keeps it fatal under `--signatures any`), as a budget refusal is (LIMIT-003), although it keeps the code `malformed_cms`. The bound is one for every format that carries nested signatures: an MSI whose signature holds ten signatures (depths zero to nine), each inside the last, fails the same way (a case pins it as `malformed_cms`).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written argument: nested signatures are the signature's own unauthenticated attribute, so their depth is the file's to choose, and a verifier that walks them needs a bound; a bound that skipped a deeper signature would let a bad signature go unchecked, so the file fails instead. Eight is rssig's choice (`Budget::depth`), the same bound `parse` inspects to (LIMIT-008).
  - Microsoft: the repository cites the Authenticode PE format for the attribute only (CMS-013's source), and no Microsoft document it cites states a depth for nested signatures. osslsigncode 04c9aa7e `osslsigncode.c:3380` to `3411` and jsign cf5d2ce `SignatureUtils.java:91` to `112` read the nested signatures of the primary signer into one list, without reading a nested signature's own attribute; relic 02c54d58 reads no SpcNestedSignature (a search of its Go sources for the OID `1.3.6.1.4.1.311.2.4.1` and for `SpcNested` or `NestedSignature` finds nothing; its only nested reading is AppX bundle children, `lib/signappx/bundle.go:95` to `103`). None bounds depth, because none goes below the first level, so rssig verifies the signatures at depths two to eight that none of the three reads, and refuses a signature at depth nine that they would ignore. OpenSSL and Bouncy Castle have no nested-signature reading at all (CMS-013); their ASN.1 nesting limits (30 and 64, LIMIT-003) count DER levels, not signatures.
- **Unit tests:** `depth_is_checked_before_decoding_malformed_child` (`engine/src/verify/budget.rs`), `rejects_deep_malformed_child_before_decoding` (`tests/cli/budgets.rs`), `bad_nested_depth` (`tests/cli/msi.rs`), and `all_is_the_default_and_names_itself` (`tests/cli/signature_policy.rs`: the fatal nesting error names no signature policy).
- **Note:** `limit-depth-9-malformed.exe` is a valid signature at each level with a malformed child at depth nine, so that the limit and not a parse failure is what rejects it; `limit-depth-8.exe` is the same file without the child at depth nine. The MSI fixture builds the ten levels from a synthetic signer, as the MSI cases do.

## Tier 2: availability

### LIMIT-001: A path search stops at its own limits or when the verification budget refuses its work

One path search stops at the first of:

- 100 signature checks, 200,000 issuers tried (path-build calls) and 250,000
  name-constraint subtrees read, its own limits (`MAX_SIGNATURE_CHECKS`,
  `MAX_PATH_BUILD_CALLS`, `MAX_NAME_CONSTRAINT_COMPARISONS` in
  `engine/src/trust/rssig_path/mod.rs`). The failure is
  `certificate_chain_invalid` at `certificate_chain`, reported as PATH-026
  reports it, ranked below every other failure
  (PATH-025) but deciding whenever it stops the search. It is one signature's
  own failure, which `--signatures any` sets aside (POLICY-002).
- A refusal by the verification's budget of one unit of work the search
  charges as it does it (`Budget` in `engine/src/verify/budget.rs`):
  `path_work`, one per issuer tried, `name_constraint_comparisons`, one per
  subtree read, and `policy_steps`, the steps the policy trees take, charged
  before they are taken (PATH-029). The search ends once the candidate being checked returns (rssig's check
  still finishes that candidate), and the
  verification fails `resource_limit_exceeded` with `details.resource` naming
  the counter, as for any budget (LIMIT-003; POLICY-001: fatal, not set aside), even if
  the search would have found a path or ended in another failure. With the
  engine's fixed budget this cannot happen for these three counters: each
  allowance is 64 searches' worth of the search's own limit, so the own limit
  always stops a search first (`the_allowances_are_the_searches_worth_of_each_own_limit`).
  The stop is what a smaller budget, as the tests give, would meet. Which of
  the two stops a search is decided by order: a unit is charged to the budget
  only after the search's own limit has passed it, so a search that hits its
  own limit charges nothing for the unit it stops at. rssig's check meeting a refusal from an earlier search does not by itself
  end this one (`a_search_stops_when_rssigs_check_runs_the_budget_out`); the
  verification fails after the search that met it.

A search is itself counted, in `path_searches`, 64 per verification, an RDP
usage retry included, before anything else of it is judged (the 65th is
`resource_limit_exceeded`, `path_searches`). It is the one refusal of `path_searches`, `path_work`,
`name_constraint_comparisons` and `policy_steps` that a CLI input reaches:
an RDP signature of 33 signers whose CA admits serverAuth only makes two searches per signer,
so the 33rd signer's first search is the 65th (a case of 32 such signers succeeds with
exactly 64, one of 33 is refused; `the_65th_path_search_is_refused_path_searches`
in `tests/cli/budgets.rs`). Nothing is reserved up front: an
unused allowance stays in the budget. The signature checks of a search are
charged to `crypto_operations` per attempt by the algorithm adapter, as
those of CMS are, and its CRL signatures once for each pair of CRL and
issuer key it judges, though a verification checks each pair once
(LIMIT-T038); none has a counter of its own.

The verification's allowances are 64 searches' worth of each own limit (12,800,000
issuers, 16,000,000 subtrees, 6,400,000 policy steps), so 64 searches that
each stay within their own limits never exhaust them: the budget bounds a
verification whatever its number of signers, and a search's own limits are what bound one
signer's. The depth bound, which rejects a candidate and stops nothing, is
PATH-024; the policy tree's node cap (1,000), a bound on one tree's size and
not on work, stays PATH-029's.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - webpki 0.103.16 `verify_cert.rs`, `Budget::default` (`signatures` 100,
    `build_chain_calls` 200,000, `name_constraint_comparisons` 250,000): the
    per-search values rssig's builder was matched against, and the path
    differential's second search stops at them too, so a result they decide
    is the same in both. They are webpki's own, not a rule of OpenSSL or
    Bouncy Castle, neither of which bounds chain building by such counts.
  - Written argument for the verification's counters: a limit per search
    alone bounds one search, not a verification that makes many; the
    verification's `Budget` is the one place the library bounds those, so the
    builder charges it as it works and the whole-search reservation
    (`SEARCH_WORK`, 200,000 per search, 64 searches) that stood for it is
    gone. The allowances equal what the reservation allowed (64 searches'
    worth), the search count is bounded as before, and the stop in the middle
    of a search is new: nothing a search finds is accepted that was refused,
    since a refusal only ever ends a search earlier and fails the
    verification. `make verdict-report` of the PR that made the change moved
    no case.
- **Unit tests:** `a_search_stops_after_its_path_build_calls`,
  `a_search_stops_after_its_signature_checks`,
  `a_search_stops_after_its_name_constraint_comparisons`,
  `a_search_charges_the_path_build_calls_it_makes`,
  `a_search_stops_when_the_budget_refuses_a_path_build_call`,
  `a_hostile_chain_stops_within_the_budget`,
  `a_search_charges_the_name_constraint_comparisons_it_reads`,
  `a_search_stops_when_the_budget_refuses_a_name_constraint_comparison`,
  `a_search_stops_when_rssigs_check_runs_the_budget_out`
  (`engine/src/trust/rssig_path/tests.rs`),
  `the_meter_is_charged_only_for_steps_the_cap_admits`
  (`engine/src/trust/policy/tests.rs`),
  `policy_steps_are_charged_to_the_budget` and
  `the_allowances_are_the_searches_worth_of_each_own_limit` (`engine/src/trust/path_check/tests/path_policies.rs`),
  `path_work_refusal_keeps_typed_error`, `path_searches_are_shared`
  (`engine/src/verify/budget.rs`),
  `rdp_stops_after_a_path_failure_no_other_eku_can_change`,
  `rdp_eku_retry_propagates_later_budget_exhaustion` (`engine/src/rdp.rs`).

### LIMIT-005: An input is read up to its byte limits, before its format is detected

`verify` and `parse` read each input file up to 128 MiB, and the files of one command up to 512 MiB together, whichever format they are (`--max-input-bytes` and `--max-total-input-bytes` lower the two; a value of 0 or above its ceiling is a configuration error, CLI-). Past either limit the read stops and the file's result is a failure: `resource_limit_exceeded` at `input` with `details` `resource` `input_bytes` or `total_input_bytes`, `limit`, `used` and `requested` (exit 1, no partial signature report); the file's own bytes are never handed to a parser. The check is made when the file is read, before format detection, so a file of no supported format over the limit is `input_bytes` as well (a case pins it), and the other files of the command get their own results, in order (in a case of two equal files, the second is `total_input_bytes` when the allowance holds one). A read stops at the remaining allowance; one probe byte tells a file that ends there from one that goes on, and a file whose read fails costs the whole reservation of that attempt. File length metadata decides nothing, only what is read. The 128 MiB ceiling is the engine's container reservation (four times the length against the 512 MiB `decoded_bytes`), so the reservation never refuses CLI input; input at the ceiling leaves no `decoded_bytes` for the charges after it, which can then be `resource_limit_exceeded` (LIMIT-009).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written argument: a host reads untrusted bytes, so it bounds what it reads before it decides what the bytes are; the ceiling is the engine's own reservation so that the two limits cannot disagree on a file one of them would take. The two defaults are rssig's choice.
  - OpenSSL 3a3f1356 reads any file whole up to `INT_MAX` bytes (`crypto/asn1/a_d2i_fp.c:263`, `311`, `ASN1_R_TOO_LONG`); bc-java e03fee0b caps one ASN.1 object by the length of its input or a property (`StreamUtil.java:47` onward). Neither bounds a command's total. rssig refuses a file over 128 MiB, which neither refuses before it is as long as one object can be.
- **Unit tests:** `input_and_report_limits_return_ordered_json_failures`, `batch_limits_keep_every_result_in_order` and `invalid_limits_are_plain_configuration_errors` (`tests/cli/host_limits.rs`), `stream_limits_handle_growth_short_reads_and_exact_eof` and `the_byte_limits_default_to_their_ceilings` (`src/cli/limits.rs`: the 128 MiB and 512 MiB figures and their ceilings), `over_the_input_limit_the_host_limit_decides_before_detection` (`tests/cli/format_detection.rs`).
- **Note:** The cases lower the limit on a small file (`good-pe64.exe`, 2,176 bytes, or `not-pe.bin` for input of no format), as no case may commit 128 MiB; one case pins the same bound for `parse`.

### LIMIT-006: A command names at most 128 files and loads a bounded store

A command takes at most 128 input paths, none over 4,096 bytes, and the check is made before any file is read (a case of 129 paths is refused). The roots and CRLs it loads are bounded before any input is verified: at most 64 root and CRL files together (a case pins that 64 load; 65 are refused before any is read, as one whose first root file does not exist shows), each path at most 4,096 bytes, each file at most 8 MiB and all together at most 32 MiB of reads, the roots' and then the CRLs' from one budget, and a loaded store (the operating system's roots included) of at most 4,096 roots, 64 CRLs and 32 MiB of DER, counted after the system-root listing and after each file; 64 supplied CRLs load and a 65th does not, as cases pin. A command over any of these stops: a plain `error:` line on stderr, exit 2 and nothing on stdout, as a root or CRL that does not load does (TRUST-008), because it is a configuration error and not a finding about a file.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written argument: the paths and the store are the caller's configuration, so a bound that refuses them is a configuration error before verification starts, not a per-file result a consumer could read as a verdict on a file. 64 CRLs is the engine's retained cap (LIMIT-002), so a CLI store never exceeds what the engine retains; the other figures are rssig's choice.
  - OpenSSL 3a3f1356 puts no cap on the objects of an `X509_STORE` (`crypto/x509/x509_lu.c:373`, `387`, `550`: each `sk_X509_OBJECT_push` just grows the stack), and bc-java e03fee0b builds a `TrustAnchor` set the caller sizes (`X509RevocationChecker.java:148`). rssig refuses a store those would take.
- **Unit tests:** `batch_count_is_checked_before_reads`, `root_and_crl_file_counts_and_paths_are_checked_before_reads`, `sparse_oversized_root_is_a_configuration_failure` and `the_loaded_trust_store_is_bounded_before_verification` (`tests/cli/host_limits.rs`), `argument_errors_about_inputs_stay_plain_text_with_exit_2` (`tests/cli/input_files.rs`: the 4,096-byte input path), `the_loaded_store_bounds_are_inclusive`, `trust_reads_share_the_allowance` and `the_cli_never_supplies_more_than_the_engine_retains` (`src/cli/limits.rs`), `repeats_still_spend_the_bytes_read` (`tests/cli/trust_loading.rs`), `a_command_loads_4096_roots_and_refuses_the_4097th`, `a_store_over_32_mib_of_der_is_refused` and `root_and_crl_files_share_the_read_budget` (`tests/cli/host_limits.rs`).
- **Note:** Cases pin 129 files, 64 supplied CRLs and a 65th, and 64 root and CRL files and a 65th (the five above). The rest are named tests only, each for its reason. A root path of 4,097 bytes (`root_and_crl_file_counts_and_paths_are_checked_before_reads`) and one of exactly 4,096 as accepted (`a_read_failed_result_for_the_longest_name_fits_its_budget`, `src/cli/batch/tests.rs`: `validate_paths`, the one check of every path): the runner joins a case's path argument to the suite directory, so the CLI gets an absolute path whose length depends on the checkout, and a case cannot state a path of an exact length. An 8 MiB + 1 root file (`sparse_oversized_root_is_a_configuration_failure`), the 32 MiB of reads (`repeats_still_spend_the_bytes_read`: four 8 MiB root files load, a fifth finds no budget) and their sharing by the root and CRL files (`root_and_crl_files_share_the_read_budget`: three 8 MiB root files and an 8 MiB CRL file load, a CRL file after four 8 MiB root files finds none left): a case cannot commit an 8 MiB file, and reaching 32 MiB within the 64 files a command may name takes a committed file of at least 512 KiB, read 64 times, more than twice the 204 KB `limit-containers-65.msixbundle`, which LIMIT-003's `containers` case cannot do without. The 4,096 roots (`a_command_loads_4096_roots_and_refuses_the_4097th`: from a root file, from the system-root listing and from a root file after it) and the 32 MiB of DER (`a_store_over_32_mib_of_der_is_refused`: after the listing, after a root file and after a CRL file): a case cannot inject a listing, which the test does through `rssig::cli::Host::with_system_roots`, and 4,097 distinct roots would be a fixture of about 2 MB; the DER bound is exceeded only with a listing, as a file's DER is at most the bytes read for it, which share the same 32 MiB. The bounds' values and inclusiveness are `the_loaded_store_bounds_are_inclusive`'s. A store of 4,096 roots loads but then fails every signed file, as each path search charges LIMIT-003's `report_certificates` with every root; the test pins that until LIMIT-T025 decides it.

### LIMIT-007: A result is kept only within the report limits

A successful file result is kept only if its compact JSON is at most 8 MiB, and the successful results of one command only if together they are at most 32 MiB (`--max-report-bytes` and `--max-total-report-bytes` lower them). A result that does not fit is replaced by a failure for that file, `resource_limit_exceeded` at `input` with `resource` `report_bytes` or `total_report_bytes`, `limit`, `used` (the bytes counted before the write that would pass it, earlier results included for the batch limit) and `requested` (that write): exit 1, no partial verdict (a case pins it); the earlier results are kept and the later files given their own (in a case of three, the second fails `total_report_bytes` and the third, which fits beside the first, is kept, as a refused report spends none of the allowance). A failure result has a reserve of its own, 64 KiB of compact JSON plus the bytes that name a non-UTF-8 path, so an exhausted success allowance never hides a failure; failure evidence over it is replaced by `resource_limit_exceeded` with `resource` `failure_report_bytes`, which keeps `original_code` and `original_stage` (in a case, a `tsa_name_mismatch` whose name, in hex, is over 64 KiB). The command still writes exactly one JSON document.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written argument: a verification's report grows with the file (every signature, certificate and CRL it names), and a caller that cannot hold it needs a refusal in place of a document it cannot read; counting the serialized bytes as they are written, without building the document, keeps the check itself bounded. A refused success is a failure, not a truncated success: a partial report would read as a shorter verdict. The figures are rssig's choice.
  - No reference has a report to bound: OpenSSL and bc-java return objects and print nothing the caller must keep.
- **Unit tests:** `input_and_report_limits_return_ordered_json_failures` and `total_report_limit_preserves_prior_success` (`tests/cli/host_limits.rs`), `report_count_rejects_without_allocating_encoded_output` and `the_byte_limits_default_to_their_ceilings` (`src/cli/limits.rs`: the 8 MiB and 32 MiB figures), `the_failure_reserve_is_64_kib` (`src/cli/batch/tests.rs`), `failure_evidence_is_bounded_too`, `a_report_limit_counts_file_hex_in_used` and `a_failure_reserve_for_a_name_that_is_not_utf8_holds_its_file_hex` (`src/cli/batch/tests.rs`: `failure_report_bytes` with its `original_code`).
- **Note:** The cases pin `report_bytes`, `total_report_bytes` and `failure_report_bytes` with lowered limits or a 36 KB file, as no case may commit a report of 8 MiB; the unit tests above pin the defaults, the 64 KiB reserve, `used` and `requested`, and the allowance for a name that is not UTF-8, which a case cannot name portably. What a result writes decides what fits, so a change of the JSON moves these verdicts: since LIMIT-T053 an error names a certificate in place of reporting it whole (PATH-042), so a file that verifies under `--signatures any` beside a set-aside failure, and was refused for that report's size alone, is kept (a case pins it). It then spends `total_report_bytes`, so a later file of the same command that fitted can be refused for it. The owner allowed what is newly accepted with the redesign of the result (2026-12-23, [LIMIT-T043](tasks/limit-t043.md)).

### LIMIT-008: `parse` inspects nested CMS within its own budget of depth, objects, bytes and nodes

`parse` reads a CMS structure, with its nested signatures, timestamp tokens and countersigners, within an inspection budget that is shared by all of them and by siblings, charged before each is read and never reset: depth eight (the outer envelope is depth zero, and a caller cannot raise the bound), 64 objects, 16 MiB of cumulative input bytes and 65,536 DER nodes, and an object of no more than 97 levels of DER, the root and 96 below it. Past any of them the inspection stops and the result is a failure, `malformed_cms` at `cms` with the message `CMS inspection work/depth limit exceeded`. Each bound is inclusive: an envelope at depth eight is read and one at depth nine refused, 64 objects are read and a 65th refused, a total charge of 16 MiB is read and one byte more refused, 65,536 DER nodes are scanned and a 65,537th refused, and an object 97 levels deep is read and one 98 deep refused. `parse` verifies nothing (`verification_performed` is false), so this stop decides what is reported, never what is trusted.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Written argument: the same nesting bound as verification (LIMIT-004) so that a file `parse` reads is one verification would not refuse for depth, and the other figures bound what an inspection may do with attacker-sized input; a library caller sets the objects, bytes and nodes (`InspectionLimits`; the defaults are rssig's, and a caller that raises them lifts the bound) and may lower the depth but not raise it; the 97 DER levels are fixed. The figures are rssig's choice.
  - OpenSSL 3a3f1356 and bc-java e03fee0b have no inspection mode and bound DER nesting only (LIMIT-003).
- **Unit tests:** `nested_inspection_enforces_depth_bytes_and_nodes`, `depth_eight_is_supported_and_caller_cannot_raise_the_hard_depth_limit` and the budget-reuse tests of `engine/tests/parse_nested.rs` (lowered limits), `the_bytes_allowance_is_cumulative_and_inclusive` (a lowered allowance met exactly by the lengths of several objects), `parse_reads_16_mib_of_charged_bytes_and_refuses_one_more` (the default 16 MiB through `inspect::cms`, the CLI's entry, on files built in memory), `the_objects_fixtures_hold_64_and_65_objects`, `the_node_fixtures_scan_65536_and_65537_der_nodes` and `the_level_fixtures_are_97_and_98_der_levels_deep` (`engine/tests/parse_nested.rs`: each fixture sits at its bound or one past it, and a refusal is the inspection limit's, not a parse failure), `the_inspection_defaults_are_those_of_limit_008` (the defaults above) and `one_object_holds_the_root_and_96_levels_of_der` (`engine/src/parse/nested.rs`).
- **Note:** Cases pin the depth, the 64 objects, the 65,536 nodes and the 97 DER levels, each at its bound and one past it. A node is counted once by every object that holds it, so the node fixtures put their filler in the depth-eight signer, which the 18 objects that hold it count, and reach 65,536 from a file of 8 KB. The 16 MiB of bytes has no case, only the unit tests above (its value by the defaults test, its summing and inclusive bound at a lowered allowance, and the default through `parse`'s entry on files the test builds in memory): each object is charged its own length, and a byte lies inside at most 18 objects (an envelope and its signer, or an envelope and its TSTInfo, at each depth from zero to eight; a countersigner is one object, a depth below its signer), so reaching 16 MiB takes a file of at least 16 MiB divided by 18, about 910 KiB, more than four times the 204 KB `limit-containers-65.msixbundle`, which the repository should not commit (as for LIMIT-006's 32 MiB of reads). Nor could a case show the bound read: the CLI's report of such a file passes its 8 MiB report limit (LIMIT-007) first, as one charged 4 MiB already does, and fails `resource_limit_exceeded` at `input`. The cases run `parse --format cms`; that `parse` of a PE inspects within the same budget is LIMIT-T026's.

## Tier 3: result diagnostics

### LIMIT-009: Format detection is not charged to the budget, and input of no format is unsupported at any size

Format detection (`format::detect`, and the library's `verify`, `verify_with_hint` and `verify_with_crl_source` before they choose a parser, and the WSH style detection of `verify_wsh`) runs before anything is charged to the budget and is not charged itself. It reads binary magic and the filename hint, then makes one pass over the input for every text marker (WSH, PowerShell, PowerShell XML and RDP) in UTF-8, UTF-16LE and UTF-16BE together, so each start position reads a bounded number of bytes (`MAX_READS_PER_START`, 74) and the scan is linear in the input; a marker is found at any offset. So input of no supported format is `unsupported_format` at `input` whatever its size, a detection failure (`invalid_wsh` at `wsh` for mixed WSH signature styles) is reported as such, and only input detection names a format reaches the container reservation (four times its length against `decoded_bytes`): library input past 128 MiB that names a format is `resource_limit_exceeded` (`decoded_bytes`). The CLI's host limit, equal to the reservation, decides first (LIMIT-005, whose case of input of no format over the limit is `input_bytes`).

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: detection is one linear pass, less work than the four-fold `decoded_bytes` reservation and the digest that verification of any recognised input charges next, and charging it would make large input of no supported format `resource_limit_exceeded` instead of `unsupported_format`, which names the real fault. A position bound would turn a marker's `invalid_*` results into `unsupported_format` (a PowerShell or WSH marker anywhere makes detection choose that parser, which rejects the file with its own error), so the scan is not bounded by position. Measurements are in [verification budgets](verification-budgets.md#format-detection).
  - No reference has a verification budget to charge a detection to or exempt it from, so there is nothing to compare.
- **Unit tests:** `detection_decides_before_the_container_reservation` (`engine/tests/format_selection.rs`), `every_marker_together_and_the_bound_on_reads` and `the_bound_on_reads_per_start_is_74`, `markers_are_found_whatever_the_byte_order_mark` and `split_and_overlapping_markers` (`engine/src/parse/markers.rs`), `over_the_input_limit_the_host_limit_decides_before_detection` (`tests/cli/format_detection.rs`).
- **Note:** No case pins this: the CLI's per-file ceiling is the reservation, so a file past the reservation never reaches detection through the CLI; only the library does. LIMIT-005's case of input of no format over the limit pins the host limit's order before detection.

### LIMIT-010: An RDP signer's usages are tried only while another usage could change its failure

A trusted RDP signature is verified for each purpose its signer lists, codeSigning, serverAuth and Remote Desktop Authentication in that order ([RDP](rdp.md)), each a whole path search that is charged to `path_searches` (LIMIT-001). The retry stops after a failure that no other purpose can change: a failure of the signer alone, found before any path is built (a KeyUsage without digitalSignature, `invalid_key_usage` at `certificate`; a lifetime signer issued after its signing time, `certificate_not_yet_valid`), and any failure while no embedded certificate other than the signer that can be on its path carries an extKeyUsage, since then every purpose builds the same paths. Every purpose not tried would fail as the first did, so the ranking over the purposes tried (CRL-027) returns the failure it would have returned over all of them; stopping reports at worst the first purpose's failure and never accepts more. Otherwise, when an embedded CA that can be on the path carries an extKeyUsage, every purpose is tried. A budget refusal in a retry propagates at once with its original details.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument (LIMIT-T007): each retry is a whole path search, and 64 searches are all a verification has, so a file whose first purpose fails for a reason no other can change must not spend a search it cannot use, or report `resource_limit_exceeded` (`path_searches`) when one search is left instead of the failure the file has. The rule rests on rssig's path builder judging the requested purpose in one place only, a certificate on a candidate path that carries an extKeyUsage; a change that reads the purpose elsewhere fails the tests below.
  - No reference tries several purposes (CRL-027's source: "no reference has multi-EKU acceptance"; OpenSSL verifies for the one purpose in its `X509_VERIFY_PARAM`, `crypto/x509/x509_vpm.c:935` onward), so the retry and its stop are rssig's own.
- **Unit tests:** `rdp_stops_after_a_path_failure_no_other_eku_can_change`, `rdp_stops_after_a_signer_failure_no_other_eku_can_change`, `without_a_steering_certificate_every_usage_has_the_same_result`, `only_a_certificate_that_can_be_on_the_path_steers_it` and `rdp_eku_retry_propagates_later_budget_exhaustion` (`engine/src/rdp.rs`), and the checks `usage_is_read_once` (`engine/src/trust/rssig_path/tests.rs`) and `anchors_hold_no_usage` (`engine/src/trust/rssig_path/mod.rs`), which `only_a_certificate_that_can_be_on_the_path_steers_it` calls.
- **Note:** Only the engine unit tests pin the stop; a case needs an RDP file that reaches it with one search left (LIMIT-T011). The budget's 65th search through the CLI is LIMIT-001's (its cases of RDP signatures of 32 and 33 signers).
