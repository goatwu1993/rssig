# LIMIT-T055 refactor: Carry the certificates a failure asks about as typed values, not in `details`

Record of **LIMIT-T055**, finished in PR #384. It is the step
"before 5" of the redesigned result
([limit-t043.md](limit-t043.md#order-of-work)): step 5 (LIMIT-T053) makes an
error name a certificate by subject and SHA-256, and before this task the engine
read the whole report back out of the error to know what to ask a CRL source.

## Task scope

```yaml
outcome: >-
  An error that names certificates a CRL could settle carries them as typed
  values beside `details`, and no product code in the engine reads a value out
  of `details`, which a source scan guards.
changelog: none
changes:
  - "`engine/src/asked.rs` (new): `Gap` (without a CRL, expired, replaceable) with its key in `details`, the one list of the three keys; `AskedCertificate` (new), a certificate's SHA-256 and its shared DER"
  - "`engine/src/lib.rs`: declares the module"
  - "`engine/src/domain.rs`: `Carried`, a crate-private struct of the three lists and the lifetime-signing flag, not serialized; `VerificationError` gets one crate-private member of it, `carried`, and the two methods that are the only writers of the three lists and of `details.lifetime_signing`, each writing the member and the JSON together; `VerificationError::new` and the struct literal in the file's own tests name the member"
  - "`engine/src/report.rs`, `DecodedCertificate`: holds its DER as `Arc<[u8]>`, so that an error shares it"
  - "`engine/src/trust/revocation.rs`: `CertificateEvidence` holds the index of the CRL its outcome names and the place of the listing; `CRL_INDEX`, `CRL_LISTED_AT`, `WITH_REPLACEABLE_CRL`, `report_crls` and `report_crls_with` go; `reports`, `without_crl`, `with_expired_crl` and `with_replaceable_crl` return decoded certificates; `unknown_status`, `revocation_failure` and `completable_path` take the CRLs and return an error that is complete"
  - "`engine/src/trust/path_check.rs`, `path_error`, and `engine/src/trust.rs`: the calls and the re-export follow"
  - "`engine/src/trust/signer.rs`, `lifetime_details` and `not_valid_at_signing`: set the flag through its writer"
  - "`engine/src/trust/listed_points.rs`, `CertificateScope::sha256`: readable in the crate, so that an entry and the RDP merge take the SHA-256 kept there"
  - "`engine/src/verify/integrity.rs`, `Failure`, and `engine/src/verify/authenticode.rs`: a kept failure boxes its error, which with its flag had reached the 128 octets at which Clippy refuses an error"
  - "`engine/src/rdp.rs`: `signer_alone`, `choose_usage_failure` and `completable_by_crl` read `carried`; `verify_trust` passes its `leaf` and `certificates` to `choose_usage_failure`, which takes the certificates it merges from them; `KEYS` goes"
  - "`engine/src/retrieval.rs`: `uncovered` reads `carried` and no `reason`, and `decode_report` goes; the rewrite as `crl_fetch_aborted` in `retrieve_capped`, the one place outside the writers that extends the `details` of a failure with another's, takes `carried` too; `listed_points`, `skip`, `record_about` and `omitted_at` pass and keep the count of omitted entries as a number; of the comment on the `Uncovered::Final` arm of `retrieve_capped`, the half on a path the builder rejected and rssig accepted goes, and the half on no path passing the path checks stays (CRL-T084)"
  - "the tests under `engine/src` that write one of the three lists, `crl_index`, `crl_listed_at`, `lifetime_signing` or `omitted` into `details` by hand: they build the typed value, and keep what they assert but for what \"The tests that change\" lists"
  - "the new tests that `done_when` names, in `engine/src/retrieval.rs`, `engine/src/rdp.rs`, `engine/src/tests/failure_certificates.rs` and `engine/src/trust/tests/boundary_tests.rs` (the scan)"
  - "`engine/src/trust.rs`, the re-export of a test's CRL builder: in every feature set, for a new test"
  - "`docs/crl-retrieval.md`, step 1 of the procedure: the sentence on an unknown status that carries `details.reason` `ambiguous_issuer_keys` goes; that rejection names no certificate, so no source is asked"
  - "`docs/testing.md`: the paragraph on `details.reason` `ambiguous_issuer_keys` and retrieval, whose test is replaced, and a row for the scan"
  - "`docs/tasks/limit-t043.md`: its list of what reads `details` says this task removed them, in words where it names what the code no longer holds, as this document then does; step 5's open points say that making `details` private is step 5's"
  - "`docs/tasks/crl-t010.md`: its header becomes a record, as this task finishes CRL-T010"
  - "`TODO.md`: the entries of LIMIT-T055, CRL-T010 and CRL-T084 go; CRL-T146 is opened for the application's `HttpCrlSource`, which classifies failures by values it reads out of `details` (`src/crl.rs`); TEST-T060 is opened for what the new scan cannot find; `milestones/0.4.0.txt`: its line, `if-ready`, as no verdict rests on it"
  - "`milestones/0.4.0.txt`: CRL-T146's line, `if-ready`, as no other task of the milestone needs it"
already_done:
  - "the certificates' own bytes, not a re-encoding, reach retrieval (CRL-T109), which CRL-T010 also names"
must_not_change:
  - "any verdict, exit code, error code, stage, message or cause"
  - "any JSON a result carries: each key and value of `details`, the empty `certificates_without_crl` of an unknown status included, the order of each list, and the bounds of CRL-065 and CRL-024 on what a failure lists"
  - "which certificates a CRL source is asked about, in which order and how often, and what each request holds"
  - "any log record"
  - "any charge to the budget, the two octets charged to `decoded_bytes` for each octet of a certificate asked about included"
  - "any public name, signature or public field of either package, and what a `VerificationError` serializes to or is read from"
  - "what an error holds in memory, but for this: at most the octets of each certificate it names, once, shared by its clones, its outcome and the decoded certificate while that is held, and a small fixed amount for each entry and each error (today its `details` hold twice those octets as `der_hex` in every clone, and still do)"
  - "how many certificate reports a verification builds (`REPORTS_BUILT`), but that it may build fewer: where no path passes the other path checks, the reports made for lists that name nothing are no longer made"
entries_read: [CRL-008, CRL-011, CRL-024, CRL-027, CRL-031, CRL-036, CRL-047, CRL-059, CRL-061, CRL-065, LIMIT-002, LIMIT-003, PATH-031, POLICY-003, POLICY-004, TIME-013]
entries_changed: []
cases: []
done_when:
  - "`grep -rnw details engine/src --include=*.rs --exclude=domain.rs` is listed again, and with the field `details` of `VerificationError`, `CrlSourceError` and `CrlRetrievalFailure` renamed in a scratch copy the compiler names no reader in product code, in each feature set `make lint` checks"
  - "the scan `product_code_reads_nothing_out_of_details` (new) passes, and fails on each reader main has, put back; its own samples hold each spelling \"The guard\" lists, a split read beside a listed split write, and a listed write turned into a read"
  - "written before the code they cover changes, passing on main, and failing on the mutation \"The readers today\" names: `a_certificate_asked_about_is_charged_twice_its_octets` (new), `an_aborted_run_reports_the_points_an_earlier_answer_left_unused` (new), `certificates_are_asked_about_in_the_order_of_their_lists` (new)"
  - "`issuers_that_cannot_be_told_apart_ask_nothing` (new) passes on main and fails there on a mutation of two halves: the rejection also names the signer in `certificates_without_crl`, and `reason` is not read. On main the read of `reason` hides the first half; after the change the first half alone fails the test"
  - "`a_merged_list_holds_the_whole_report_of_each_certificate` (new) in `engine/src/rdp.rs`, written first and passing on main: `verify_trust` with one usage revoked and another that lacks CRLs for two certificates gives a list whose entries equal `CertificateReport::parse` of those certificates, whole and in order, with two reports built in all; it fails when the merge drops a certificate, as a lookup that misses would, and when it decodes one again"
  - "`a_requests_marker_counts_every_unusable_name` (new) in `engine/src/retrieval.rs`: through a request, the marker of CRL-024 counts each name past the bound, as the first entry past it, added to a marker that is there, and kept when a refused body is added to the marker it made; it fails when any of the three counts the entry once"
  - "`what_a_failure_asks_about_is_what_its_details_list` (new): for the failures of `engine/src/tests/failure_certificates.rs`, outcomes and bundle members included, the lists of `carried` hold the SHA-256 values of the lists in `details`, in order"
  - "`a_revoked_usage_is_reported_and_names_another_usages_gaps`: what every error the RDP search chooses asks about is what its `details` list, in order (`asked_as_listed` (new) in `engine/src/asked.rs`, which the failures of `engine/src/tests/failure_certificates.rs` share)"
  - "`a_revocation_reports_the_crl_of_the_certificate_it_revokes` (new) and `a_failed_search_says_its_signer_signs_for_its_lifetime` (new), in `engine/src/trust/revocation/tests.rs`"
  - "`what_a_failure_asks_about_is_kept_by_a_conversion_and_not_written` (new): `carried` survives a clone, `from_internal` under each shape of `shapes` in `engine/src/rdp.rs` and the rewrite as `crl_fetch_aborted` (`what_a_failure_asks_about_is_kept_when_retrieval_is_aborted`, which needs the `retrieval` feature), is absent from the JSON, and an error read back from JSON asks about nothing"
  - "`a_failure_shares_the_octets_of_what_it_asks_about` (new): the DER an error, its outcome and their clones hold is the decoded certificate's own allocation (`Arc::ptr_eq`), and once every decoded certificate is dropped the file's error and its outcome still share one; no case can show it"
  - "the comparison of \"How no change of output is shown\" finds no difference; the description holds the exact patch, the commands and the digests of the compared files"
  - "the tests of what changed pass, and CI's checks of the head are green, its verdict report listing no change"
ask_first: none
depends_on: []
touches: [LIB-T037, LIMIT-T027, LIMIT-T043, LIMIT-T053, CRL-T007, CRL-T010, CRL-T016, CRL-T017, CRL-T020, CRL-T032, CRL-T070, CRL-T084, CRL-T092, CRL-T108, CRL-T123, CRL-T128, RDP-T007, TIME-T010, TEST-T060]
review: "opus: what a CRL source is asked, and how an RDP failure is ranked, move to a new carrier in `engine/src`"
risk: "high: it changes product code under `engine/src`"
milestone: 0.4.0
checked_against: 015d32c 2026-12-23
open_points:
  - "whether each error's typed list should go when the error is only an outcome that `any` set aside, which nothing asks about: kept here, as LIMIT-T053 gives every error its certificates; it costs the certificates' own octets once (\"The carrier\")"
```

## The readers today

Read at `47ae8cc`. "Mutation" is what a scratch copy changed, and
what failed of the engine's unit tests `retrieval::`, `rdp`,
`failure_certificates`, `signature_policy` and `revocation::`, the case runner,
and the CLI tests `crl_`, `fetch` and `rdp`, on 2026-12-23.

| Reader | Reads | Decides | Covered by |
| --- | --- | --- | --- |
| `uncovered` (`engine/src/retrieval.rs`) | the three lists, as `Vec<CertificateReport>` | what a source is asked, whether retrieval goes on, whether an abort is reported (`cut_short`) and which unused points are recorded | `a_certificate_named_twice_is_one_target`, `a_confirmation_disagreement_is_final_for_retrieval`, `tests/cli/crl_fetch.rs` and 145 cases with scripted CRL answers. Mutation "a certificate without a CRL last": the case `crl-020-fetch-completes-missing-and-not-yet-valid-crl` and `crl_unknown_status_names_a_missing_and_a_replaceable_crl` fail. "Replaceable before expired": **nothing fails** |
| the same | `reason`, for `ambiguous_issuer_keys` | nothing any more: that error (`TrustStore::verify`) is `certificate_chain_invalid` and names no certificate, so the answer is final without it | mutation "never read": nothing fails, on main or after, as docs/testing.md says of the branch; `done_when` gives the new test a mutation of its own |
| `uncovered` at the end of `retrieve_capped`, after an abort | the lists `crl_fetch_aborted` copied | which unused points are recorded | mutation "none after an abort": **nothing fails** |
| the loop of `retrieve_capped`, and `decode_report` | `der_hex` and `sha256` of each report | the certificate a source is asked about; `decoded_bytes` is charged the length of the hex | the certificate: `crl_fetch_names_and_asks_about_a_certificate_by_the_bytes_it_was_given_in`. The charge, dropped or halved: **nothing fails** |
| `record_about`, in two places | `omitted` | the count in the entry for what is not listed (CRL-024) | `omitted_counts_carry_over_and_a_source_never_sets_one`, which fails on "every entry counts one" |
| `signer_alone` (`engine/src/rdp.rs`) | `lifetime_signing` | whether the usage search stops (LIMIT-T007) | `only_the_signers_own_failures_are_the_signer_alone`, `rdp_stops_after_a_signer_failure_no_other_eku_can_change` |
| `choose_usage_failure` | the three lists, and `sha256` of each entry | what a revocation names of another usage's gaps | `a_revoked_usage_is_reported_and_names_another_usages_gaps`, which fails on "merged in reverse" and, with two others, on "nothing merged"; no case fails on either |
| `completable_by_crl` | whether one of the lists has an entry | which usage's failure is reported | `only_a_named_missing_crl_ranks_a_usage_failure_as_completable` |
| `completable_path` (`engine/src/trust/revocation.rs`) | whether two of the lists are there | whether a path a CRL could complete replaces another path's error (CRL-027) | `a_path_needing_only_a_fresh_crl_is_completable`, which fails with two others on "the two lists not asked for"; no case fails |
| `revocation_failure` | none: it removes two lists written just before | that an error of a path no CRL can complete names nothing | `only_paths_that_pass_other_checks_decide_an_unknown_status` |
| `report_crls_with` | the index of a CRL and the place of a listing, in the error and in the error nested in `unusable_crl` | which CRL and entries the error reports (CRL-065) | `crl_indices_become_reports_only_in_the_returned_error`, `a_crl_index_with_no_report_leaves_crl_out`, `a_crl_report_that_does_not_serialize_is_recorded_as_a_marker` |

Not readers, and left alone:

- `predicted_report` (`engine/src/trust/differential.rs`) reads a serialized
  error. `engine/src/trust.rs` declares the module under
  `#[cfg(feature = "path-differential")]`, which `engine/Cargo.toml` calls
  "Testing only, never for a product build". `webpki_path.rs` is compiled only
  for tests and with that feature too.
- `CrlSourceError::into_error`, `push_failure` and the rewrite as
  `crl_fetch_aborted` copy the map whole.
- The application. `src/cli/` reads `code`, `stage` and `problem`, which are
  members, and only writes `original_code` and `original_stage`. `src/crl.rs`
  does read `details` (`cacheable`, `seen_size`, `source_error_kind`,
  `classify` and three more places): `source_spent` and `io_error`, which the
  same file writes, and `resource`, `limit`, `used` and `requested`, which the
  engine's public `retrieval::limit` writes for it. Step 5 changes none of
  them. The entry says "in the engine", so this task leaves them, and CRL-T146
  tracks them.

## The carrier

As built, but for the methods, which the sketch leaves out: `ask_about` and
`of_a_lifetime_signer` write, `asked`, `asks` and `is_of_a_lifetime_signer` read.

```text
// engine/src/asked.rs
/// Why a CRL source is asked about a certificate, in the order asked.
pub(crate) enum Gap { WithoutCrl, Expired, Replaceable }  // ALL, key()

/// A certificate as the file holds it (PATH-031).
pub(crate) struct AskedCertificate { sha256: Arc<str>, der: Arc<[u8]> }

// engine/src/domain.rs
/// What an error carries for the engine and does not write (LIMIT-T055).
pub(crate) struct Carried {
    asked: [Vec<AskedCertificate>; Gap::ALL.len()],
    lifetime_signing: bool,
}

pub struct VerificationError {
    // the members of today, then
    #[serde(skip)] pub(crate) carried: Option<Arc<Carried>>,
}
```

- **One source of truth.** One method, given the decoded certificates of each
  `Gap`, sets the lists of `carried` and writes those of `details` from the same
  certificates; one other sets the flag and writes `lifetime_signing`. The
  names of the three keys stand only in `Gap::key`, which the scan checks. `certificates_without_crl` is
  written empty for `revocation_unknown` and left out elsewhere, as today.
- **A member of `VerificationError`.** An error passes through `anyhow`,
  `from_internal`, the walk's outcomes, a bundle member's conversion and RDP's
  search, each of which clones the whole value or takes the typed layer out of
  a chain. A member follows it through all of them with no code; only the
  rewrite as `crl_fetch_aborted` builds a new error from an old one, and has to
  take it. A new error that replaces one (`failure_report_bytes`, an untyped
  error) asks about nothing, which is right: nothing asks after it.
- **One member, not one for each fact.** The rewrite as `crl_fetch_aborted`
  copies one thing and cannot forget the other, and LIMIT-T053 adds its
  certificates and CRL to `Carried` without touching the public struct, its
  literals or the compatibility scan. It costs an allocation for the error of a
  lifetime signer, and `Arc::make_mut` where a fact is added. The struct stands
  in `domain.rs` because the scans of `tests/repository/compatibility.rs` read
  every member of a serialized struct, one that is skipped too, and refuse a
  type that file does not declare; one there without `Serialize` is declared
  and not read. A scratch build with it passed those scans (2026-12-23). The
  name is not "typed": **typed layer** is a term of the
  [glossary](../glossary.md) for something else.
- **Crate-private.** No reader is outside the engine. The type is
  `#[non_exhaustive]`, so no caller builds it or matches it whole, and the
  accessor (`certificates()` by role) is step 5's. The error's derived
  `Debug` shows `carried`, each list as its count; no code prints an error so.
- **Not serialized.** An error read back from JSON holds no `carried`, as the
  design says of its objects. `VerificationError` has no `PartialEq` today and
  gets none.
- **DER, not the decoded certificate.** `anyhow` requires an error to be `Send`
  and `Sync`, and `DecodedCertificate` is an `Rc` with cells. `Arc<[u8]>` is
  both, and retrieval decodes the DER again today. The entry
  shares the allocation of `DecodedCertificate` ("LIB-T037", below).
- **Memory.** `DecodedCertificate` keeps its DER as `Arc<[u8]>`, so an error
  holds a pointer to octets that are there already while the signature's
  certificates are decoded. Once they are dropped, an error keeps the octets of
  the certificates it names, once, shared by its clones and its outcome.
  `must_not_change` states that bound and
  `a_failure_shares_the_octets_of_what_it_asks_about` (new) holds it. It is
  more than today, so this task claims neither a lower figure nor "no more than
  today". [Measured figures](../testing.md#measured-figures) asks for no figure
  here: no bound is removed or loosened, and none of a failure is stated today
  ([limit-t049.md](limit-t049.md#the-bound), its row (e)). The task that PR #371
  opens for a certificate whose name is millions of RDNs is not touched: there
  the certificate is an unused one, which no error names.
- **An RDP merge** joins the lists of several usages' failures and must write
  their reports. `verify_trust` still has the signer and the embedded
  certificates then, and each certificate on a candidate path is a clone of one
  of them (`path_certificates` and `embedded_certificate` in
  `engine/src/trust/path_check.rs`), with its report made. So
  `choose_usage_failure` finds each asked certificate among them by SHA-256
  and gives the decoded ones to the one writer: nothing is decoded again, no
  report is built again, and nothing can fail.
- **The size of the error.** 112 octets become 120 on a 64-bit
  target (a compile-time assertion in a scratch build), under the 128 at which Clippy warns of a large error.

**The CRL of a failure.** The index of a CRL and the place of a listing never
leave `revocation.rs`, so they need no member of the error.
`CertificateEvidence` holds them beside the outcome they belong to (an outcome
names one CRL), and the functions that build the error returned take the loaded
CRLs and write `crl`, `crl_entries` and the nested error's `crl` then. The
report is still made once, for the error returned: `path_error` reports what
`completable_path` gives whenever it gives something. Placeholders in an
error, and an index that is no number, can no longer be written.

**The count of omitted entries.** `listed_points` returns its last entry with
the number of names it stands for; `record_about` takes that number, one for
every other entry; `omitted_at` keeps the total beside the entry's place and
writes it out. A source's `omitted` detail stays no count, now because no code
looks at it.

Not chosen:

- **An error type of the engine's own, converted at the public boundary.** The
  walk's outcomes hold `VerificationError`s and are part of the result, so the
  internal type would need a mirror of `SignatureOutcome` and
  `VerificationBundle`, which steps 4 and 5 replace.
- **`Arc<CertificateReport>`.** It keeps a report,
  about 29 times its certificate
  ([limit-t049.md](limit-t049.md#the-bound)), after the decoded certificate is
  gone, and step 5 builds no reports.
- **The JSON written only when the error is serialized**, from the typed
  member. It would leave one copy, but `details` is a public field, and a
  library caller would no longer find the lists in it.
- **The SHA-256 alone**, looked up in the file again: the file would have to be
  parsed again for each retrieval round.

**LIB-T037** (PR #385, step 1 of the redesign, held by another session) adds a
public `x509::Certificate` (new), whose shared holder is an `Arc` of the whole
object: its DER, its SHA-256 and the decoded certificate. LIMIT-T053 replaces
this task's entry, a SHA-256 and a shared DER, by that object once step 4 has
made it what a path holds; until then the entry shares the allocation of
`DecodedCertificate`. Nothing here depends on that pull request. It leaves
`DecodedCertificate`, `Held` and `engine/src/domain.rs` as they are, so of what
both change only the file `engine/src/report.rs` is common, in different places.

## The tests that change

Two assertions go, because the typed value cannot hold what they feed:

- "Entries without a SHA-256 are all kept" in
  `a_revoked_usage_is_reported_and_names_another_usages_gaps`: every asked
  certificate has one;
- the index that is no number, and the one past `usize`, in
  `a_crl_index_with_no_report_leaves_crl_out`: the index is a `usize`. The
  index past the end stays.

The tests of the CRL index go through `revocation_failure`, or `reported` where
a report must fail to serialize or no path is at hand; the unusable CRL inside
an error is made by the same call, so that test checks the marker once.
`crl_indices_become_reports_only_in_the_returned_error` is now
`a_named_crl_is_reported_in_the_returned_error`.

`a_confirmation_disagreement_is_final_for_retrieval` keeps its cases of an
empty list and of none, as
`a_failure_that_names_no_certificate_is_final_for_retrieval`; its `reason` becomes
`issuers_that_cannot_be_told_apart_ask_nothing` (new), which verifies
the file of `crl-008-self-issued-rollover-with-both-crls-is-rejected` with a source
that fails the test when it is asked.

## The guard

Rust reaches a field only by its name, so a scan for the word finds every
direct read, however its type was inferred. That is what the text scan of LIMIT-T051
(`a_name_or_its_extension_is_decoded_only_in_order`) cannot do for a type. `product_code_reads_nothing_out_of_details` (new) therefore
does not look for reads. It counts, in each file of `engine/src`, each form in
which product code uses the word `details`, and fails when a form or its count
is not the listed one, more or fewer. A form is the word with what stands
directly before and after it, blanks and line breaks taken out, and the call
that follows: `.details.insert(`, `.details.clone(`, `.details,`, `details:`.
A line would not do as the key: rustfmt puts a long chain's `.details` on a line
of its own, so in `engine/src/rdp.rs` today a write and a read are the same
line. Each listed form has its reason: a declaration, a write, a copy of the
whole map, or a local or method of that name. Product code is what
`production_text` in `engine/src/trust/tests/boundary_tests.rs` leaves, with the
strings kept, so that `["details"]` on a serialized error counts;
`differential.rs` and `webpki_path.rs` are left out, and the scan checks that
`trust.rs` declares both for tests and test-only features alone. The same test
checks that each of the three key strings stands once in product code, in
`Gap::key`.

It catches `.details.get(..)`, `.details[..]`, `contains_key`, `remove` with
its result used, a call split over lines, a borrow or copy of the map given to
another name, a pattern (`VerificationError { details, .. }`), and
`value["details"]`.

It does not catch, and its comment says so: a read that never writes the word,
which needs the whole error serialized and walked by position or its `Debug`
text parsed; a name put together by a macro (the engine has no macro that
does); and what a listed use does with what it gets, a callee with a copy of
the map or a listed `insert` or `remove` whose result is used. TEST-T060 tracks
the three. The application is outside it.

**A type in its place.** Rust has no visibility that a caller has and the crate
does not, so while `details` is public nothing in the type system keeps the
engine from reading it. The ways round that cost more than they give here:

- a newtype with no reader but serialization takes `details` from library
  callers too;
- a newtype with named readers and Clippy's list of disallowed methods is resolved by
  type, but it changes the public type, and every test that indexes `details`
  would need an exception;
- `details` private to `engine/src/domain.rs`, with an accessor, makes the
  compiler hold the rule that only the writers write it. It is no stronger
  against a read, as the crate can call a public accessor too, and it changes
  the public API and every test that reads the field. It belongs to LIMIT-T053,
  where the error's public shape changes anyway, and stands under step 5 in
  [limit-t043.md](limit-t043.md#open-points).

The compiler is used once instead, as the first line of `done_when` says.

## How no change of output is shown

The case runner compares only the members a case asserts, and CI's verdict
report only exit codes, codes and stages. The runner already writes each
case's whole `stdout`, `stderr` and exit code to the file `RSSIG_SPEC_REPORT`
names, runs each case a second time with a logger, and answers the 145
retrieval cases from fixtures. So the check is, once, on main and on the head:

1. In a scratch copy of each, apply the same patch to `tests/spec.rs`:
   `CaseResult` gets a member `seen`, null in the literals that build one by
   hand. It holds the messages of `records` in order, `requests`, and one entry
   for each call of the scripted source's `crls`, in order: the SHA-256 of the
   request's `certificate` and of its `issuer`, its `distribution_points` and
   its `max_bytes`. The runner's own `asked` would not do: it is a set, filled
   only for a certificate with an entry in `crl_certificate_responses`.
2. In each, once as it stands and once with `RSSIG_VERDICT_RUN=1` and
   `RSSIG_SPEC_EXTRA_ARGS="--signatures any"`, where a case whose expectation
   the option moves fails the run and the file is still written:
   `RSSIG_SPEC_REPORT=<file> cargo test --locked --test spec cli_conforms_to_committed_json_specification -- --exact`.
3. Compare the two files of each pass with `cmp`, after replacing each copy's
   own path by one word, and check that each file is whole: its
   `total` is the number of cases in `tests/cases.json`, and no case failed as `panicked:` or `not run:` (a case that panicked
   alike on both sides would compare equal).

Tried on 2026-12-23 on this branch's code, which is main's: two plain runs gave
the same file, 108 MB for 2,110 cases, all of them run, with 15,752 log messages
and 186 calls of the source in 129 cases; the pass with the option wrote its
file too. Each run took about two minutes. The whole check is two builds and four
such runs. The description holds the exact patch, the commands and the digests
of the compared files, so a reviewer can run it again.

It does not cover:

- a log record's level and stage;
- a budget charge, which
  `a_certificate_asked_about_is_charged_twice_its_octets` (new) pins;
- what no case reaches. "The readers today" shows three such readers: the lists
  after an abort, a merge of RDP usages, and a path a CRL could complete with an
  expired or replaceable CRL. The unit tests named there and in `done_when`
  hold those.

## What was observed

On 2026-12-23, against main at `015d32c`, but for the comparison, which was made
again after the rebase over PR #371.

**The tests written first** passed on main's code and failed on these
mutations of it: the charge dropped or halved
(`a_certificate_asked_about_is_charged_twice_its_octets`), no lists after an
abort (`an_aborted_run_reports_the_points_an_earlier_answer_left_unused`), a
replaceable CRL's certificate before an expired one's
(`certificates_are_asked_about_in_the_order_of_their_lists`), a merge that keeps
one certificate (`a_merged_list_holds_the_whole_report_of_each_certificate`),
and the rejection of issuers that cannot be told apart naming the signer with
its `reason` not read (`issuers_that_cannot_be_told_apart_ask_nothing`). With the
`reason` read the last passed, as the scope says; on the new code it fails when
the rejection names the signer and nothing else changes.

**The tests round 1 of the review asked for** failed on the new code when a
request handed on one entry for its many unusable names, when the marker added
one for them (`a_requests_marker_counts_every_unusable_name`), and when the RDP
merge decoded a certificate again, which built four reports for two
(`a_merged_list_holds_the_whole_report_of_each_certificate`). Round 2 asked for
one more input of the first test, a body refused after the names: it fails when
the count kept for a marker the names made is one.

**Round 3** found two more links that main kept inside the JSON its tests check.
`a_revoked_usage_is_reported_and_names_another_usages_gaps` now fails when the
merge leaves `carried` as it was, and when `ask_about` keeps a list that is there
or adds to it; `a_revocation_reports_the_crl_of_the_certificate_it_revokes` fails
when the CRL is taken from another certificate of the path. Three mutations no
result can show fail a test too: any `carried` taken for a lifetime signer's
(`only_the_signers_own_failures_are_the_signer_alone`), `lifetime_details` writing
the JSON alone (`a_failed_search_says_its_signer_signs_for_its_lifetime`), and the
merge not looking at the signer
(`a_merged_list_holds_the_whole_report_of_each_certificate`). `completable_path`
without its last filter fails none: the paths it would reject are left out before
it, and without both a test fails.

**The scan** failed with each of main's readers put back, one at a time, and
with a list's name spelled a second time.

**The field renamed.** With `details` renamed in the three structs,
`cargo check` of the engine's library named only the fourteen writes and whole
copies the scan lists, and with the path differential also the one write in
`webpki_path.rs`: in each reduced feature set of `make lint`, with each of its
test-only features, with all features, and with all features in a release build.

**The comparison**, of main at `e9c6021` with this change rebased on it, found no
difference: `cmp` was silent for both passes. Each file says `total` 2,114, the
cases of that main, with no case that panicked or did not run, and holds
186 calls of the source. SHA-256 of the files, each copy's own path replaced
by `TREE`, the same for main and for this change:

- as the cases stand:
  `ce95fb84c63291c794a31764f49036cb8f8e625ce01088bb0e5624fea007c65c`
- with `--signatures any`:
  `a9c674e7a35c5a6339f2650c4e5b63efb8994dcff741eb368591caeed34aa0fb`
