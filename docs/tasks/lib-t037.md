# LIB-T037 feat: Give a library caller certificate and CRL objects that hold their DER and answer questions about them

Record of **LIB-T037**, finished in PR #385. It is step 1 of the redesigned
verification result, whose design is
[limit-t043.md](limit-t043.md#the-library): public objects with `from_der` and
readers, and `inspect::certificate`. It only adds: no verification returns the
objects until step 4 (LIMIT-T043), and nothing a result or `rssig parse`
writes changes. [library.md](../library.md#certificate-and-crl-objects-lib-t037)
describes the objects, and limit-t043.md's
[open points](limit-t043.md#open-points) say how this step settled its three.

## Task scope

```yaml
outcome: >-
  A library caller can decode a certificate or a CRL from DER into an object,
  `x509::Certificate` (new) or `x509::Crl` (new), that keeps those bytes,
  compares by them and gives through readers each field a report has of it;
  `inspect::certificate` (new) gives the `CertificateReport` of one. Before,
  a caller had those fields only in a verification's or `rssig parse`'s
  report, or as x509-cert's type from a parsed CMS.
changelog: >-
  Added: the library has certificate and CRL objects, `x509::Certificate` and
  `x509::Crl`: `from_der` decodes one as verification does and fails on DER
  that does not decode, the object holds its DER (`der`, `to_pem`, `sha256`)
  and readers give its fields; `inspect::certificate` gives a certificate's
  report. Nothing a result writes changes (LIB-T037).
changes:
  - "`engine/src/x509.rs` (new), public module `x509` (new) with `verify-core`, declared in `engine/src/lib.rs`: `Certificate` (new), `Crl` (new) and `DecodeError` (new). It denies `unwrap`, `expect`, `panic!` and `unreachable!` outside tests, as `engine/src/report.rs` does"
  - "`Certificate`: `from_der`, `der`, `to_pem`, `sha256` (lowercase hex, computed in `from_der`: `alloc` has no `OnceLock` and the object is `Sync`), and one reader for each field of `CertificateReport` but `der_hex` and `undecoded_extensions`: `version`, `serial_number`, `subject`, `issuer`, `not_before`, `not_after`, `public_key_algorithm`, `signature_algorithm`, `extensions`, and `basic_constraints`, `key_usage`, `extended_key_usage`, which alone can fail: `Ok(None)` absent, `Err(UndecodedReason)` present and not decodable (PATH-015)"
  - "`Crl`: `from_der`, `der`, `to_pem`, `sha256`, and one reader for each field of `CrlReport` but `role`, which is no property of a CRL: `issuer`, `this_update`, `next_update`, `signature_algorithm`, `extensions`. It has no reader of its entries"
  - "A reader returns the report's own type for the field (`DistinguishedName`, `OidReport`, `ExtensionReport`, `BasicConstraintsReport`, `KeyUsageReport`, `EkuReport`, a `String` of hex, seconds as `u64`; `sha256` lends a `&str`), built when called (`sha256` and a CRL's two dates once, in `from_der`), and tests compare each reader with the engine's report of the same bytes; the design's sketch, which binds no step, had new value types"
  - "Both objects: `Clone` (shares the bytes), `PartialEq`, `Eq` and `Hash` by DER, `Send`, `Sync`, and a `Debug` that prints the SHA-256 alone; no `Serialize`. A `Certificate` holds its DER and the decoded certificate, as `DecodedCertificate` does; a `Crl` its DER and its decoded header, without its entries"
  - "`DecodeError`: what `from_der` returns for DER that does not decode. `{}` says which kind of object did not decode, `{:#}` adds the decoder's cause once, `source()` walks it; it has no public field and no kind to match"
  - "`engine/src/inspect.rs`: `certificate` (new), the `CertificateReport` of a `Certificate`"
  - "`engine/src/report.rs`: `decoded` gives absent, decoded or the reason; the readers of basicConstraints, keyUsage and extKeyUsage that `CertificateReport::new` holds inline become functions it and the object share, and `extensions` is visible to the crate"
  - "`engine/tests/x509.rs` (new) and `engine/src/x509/tests.rs` (new): the tests named under `done_when`, and in the second every committed `.der` and `.crl` fixture beside the engine's own decoding and report of it; the first includes `engine/tests/common/crosscheck.rs` as every test crate does"
  - "`fuzz/fuzz_targets/decode_x509.rs` (new), `fuzz/Cargo.toml`, `fuzz/targets.txt`, `docs/fuzzing.md`: the fuzz target `decode_x509` (new) of the two `from_der`, every reader, `to_pem` and `inspect::certificate`"
  - "`docs/library.md`: a section on the objects, which says that they are decoded under no budget, with an example that runs as a doc test; `docs/architecture.md`: the module's row and `inspect`'s; `docs/glossary.md`: 'certificate object' and 'CRL object'"
  - "`docs/tasks/limit-t043.md`: step 1's three open points say how they were settled; the sentences that the settlement contradicts are corrected, in 'Today', 'The library', 'Risks', the type sketch and step 5's open point on decoding on access; step 4's open points gain what this step leaves it: whether the object keeps the decoded certificate when it replaces `DecodedCertificate`, that what the trust checks have read of a certificate (`CertificateScope`) must be `Sync` if it moves into the object, and that the source scan `a_certificate_or_crl_is_decoded_only_through_the_oid_check` refuses the spelling of the object's constructor in product code"
  - "`docs/path.md`, PATH-006's sources: the citation of webpki's `x509.rs` by line names webpki on its own line, since `no_document_cites_a_line_of_rssigs_own_source` now takes that path for the engine's new file; no rule changes"
  - "`CHANGELOG.md`: the line under 'Unreleased'; `TODO.md`: the entry goes, and INSPECT-T006 no longer waits for it, which the order table of `docs/tasks/limit-t043.md` says too; this document becomes the record"
must_not_change:
  - "any verdict, and any JSON a verification, an error or `rssig parse` writes: `CertificateReport` and `CrlReport` of every certificate and CRL serialize as on main, the order and reasons of `undecoded_extensions` included (PATH-015)"
  - "every public name and signature the engine and the application have on main: the task only adds"
  - "what decodes: `from_der` reads through `oid::certificate_from_der` and `oid::crl_from_der` and no other decoder, so it accepts DER exactly when verification and trust loading decode it (PATH-033, PATH-034, PATH-040), and never more; `engine/src/tests/certificate_oids.rs` and its source scans stay as they are"
  - "an object is a decoding, not a verdict: nothing in it says a certificate is trusted, valid at a time or unrevoked"
  - "no panic on any input: the fuzz target runs every reader on whatever decodes"
  - "no type of x509-cert, `der` or `anyhow` in a public signature this task adds; no new dependency, and `Cargo.lock` unchanged"
  - "the rule of any decision entry: PATH-006 changes by one word of a citation"
  - "`DecodedCertificate`, what it shares and what verification holds of a certificate (LIMIT-T039, LIMIT-T049): the objects are separate types until step 4"
  - "the budget's charges and every limit: `from_der` runs the decode trust loading runs on the same bytes, under no budget, as trust loading does"
entries_read: [PATH-015, PATH-031, PATH-033, PATH-034, PATH-040, CRL-065, TRUST-009]
entries_changed: [PATH-006]
cases: []
done_when:
  - "`cargo test --locked -p rssig-engine --test x509` passes its tests: `a_certificate_object_reads_as_the_report_a_verification_gives` (new): the report of each certificate in a verified file's result is, by its `der_hex`, the same JSON as `inspect::certificate` of the object, and each reader gives that report's field"
  - "`a_crl_object_reads_as_a_result_lists_it` (new): each reader of a `Crl` gives the field of the store's CRL in a result's `crls`"
  - "`from_der_accepts_what_trust_loading_decodes` (new): over every committed `.der` fixture `Certificate::from_der` fails exactly where `TrustStore::add_roots` reports `InvalidEncoding`, and over every `.crl` fixture that is DER `Crl::from_der` fails exactly where `TrustStore::add_crl` does"
  - "`from_der_fails_closed` (new): empty input, each truncation of a good file, a trailing octet, PEM text, a CRL given as a certificate and the reverse, and `bad-root-extension-oid-padded.der` and `crl-root-extension-oid-padded.crl`; the error's `{:#}` holds its cause once"
  - "`objects_compare_and_hash_by_their_der` (new): `root.der` and `root-explicit-false.der` give the same report fields but for the bytes and are unequal; a clone is equal, hashes alike and its `der()` is at the same address"
  - "`pem_is_what_trust_loading_reads_back` (new): `to_pem` is the label, the base64 in lines of 64 and a final newline, and a store that holds the DER takes the PEM as a repeat"
  - "`the_objects_are_send_and_sync` (new), which stops compiling otherwise"
  - "`cargo test --locked -p rssig-engine --lib x509` passes `each_decoded_extension_is_absent_decoded_or_the_reason` (new): for each of basicConstraints, keyUsage and extKeyUsage, a certificate built without it reads `Ok(None)`, with it its value, with a value that does not decode `MalformedExtension`, with two instances `RepeatedExtension`, an extKeyUsage purpose that is no DER OID `MalformedExtension`, and `inspect::certificate` lists the same in `undecoded_extensions`"
  - "the same command passes `an_object_reports_as_the_decoded_certificate_does` (new): over every committed `.der` fixture `from_der` succeeds exactly where the engine's own decoding does, and the object's report is the one the engine makes of the decoded certificate"
  - "`a_crl_object_holds_the_header_the_engine_decodes` (new): over every committed `.crl` fixture `Crl::from_der` succeeds exactly where the engine's CRL report reads the bytes, and each reader gives that report's member"
  - "`a_reader_gives_the_outer_signature_algorithm` (new): a certificate and a CRL built to name one signature algorithm in the signed part and another outside it read as the outer one, as their reports do; no committed fixture names two, so the comparisons over the fixtures cannot show it"
  - "`cargo test --locked` passes with `tests/cases.json` and `tests/fixtures/` unchanged, and `make verdict-report` shows no move"
  - "`make lint` passes, the reduced feature sets and `fuzz/check.sh` included, and Clippy checks the new fuzz target"
  - "`git diff origin/main...HEAD -- Cargo.lock fuzz/Cargo.lock` is empty"
  - "CI's checks of the head are green"
ask_first: none
depends_on: []
touches: [LIMIT-T043, INSPECT-T006, CLI-T021, LIMIT-T053, LIMIT-T055, LIMIT-T052, TEST-T057, ALG-T009, PATH-T050]
review: "opus: product code under `engine/src` changes"
risk: "high: product code under `engine/src` and the detached `fuzz/` crate change"
milestone: 0.4.0
checked_against: 015d32c 2026-12-23
open_points: []
```
