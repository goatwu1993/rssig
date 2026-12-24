# LIMIT-T056 fix: Hold a certificate whose name is millions of RDNs within the bound of a file that verifies

Record of **LIMIT-T056**, finished in PR #386.

## Task scope

```yaml
outcome: >-
  An X.509 certificate whose issuer or subject takes more than 1,048,576
  octets, its tag and length included, does not decode, as OpenSSL reads none,
  and neither does one whose names rssig cannot locate, so that with only the
  64 reports left what a verification whose signatures verify holds for its
  signatures, certificates and CRLs is at most 40 times the octets of the file
  and its roots, 50 times those of its store's CRLs, and 24 MiB, a package's
  signature counted as it expands, whatever fills its certificates' names, but
  for LIMIT-T053's and LIMIT-T054's exceptions. What reading the file's own
  structure holds is not in this bound; it is each format's own
  (docs/parser-bounds.md). A CRL and a name that is only compared have no cap.
changelog: >-
  A signature that carries a certificate, used or not, with an issuer or
  subject name of more than 1 MiB, as OpenSSL refuses, or with more than 16,384
  fields in its tbsCertificate, is refused: `resource_limit_exceeded` at `cms`,
  in a timestamp token too, with the limit named in `details.resource`. It
  fails the file under `--signatures any` too, as every such refusal does. The
  `parse` command reports the same (LIMIT-T056).
changes:
  - "`engine/src/parse/error.rs`: `CertificateLimit`, crate-private, beside the entries of `UnsupportedScope` and `DuplicateEntry`, needs only `core` and says the resource, `limit`, `used` and `requested`; `CertificateError`: that, or what `der` says of a certificate. `engine/src/der.rs`: the 16,384 as a constant, `MAX_CHILDREN`"
  - "`engine/src/universal_string.rs`, `decode_certificate`, and `engine/src/oid.rs`, `certificate_from_der`: before anything is decoded, over 16,384 fields in the tbsCertificate, then a name over 1,048,576 octets, is that error. Names not located for another reason leave the error to `x509-cert`, whose text stays, and a certificate it decodes all the same is refused with the limit error of the fields. Both return a crate-private error that is either `der`'s or the limit, in place of `der`'s alone, so every caller gets it: `certificate_choice`, `DecodedCertificate::decode`, the roots, and LIB-T037's `from_der`. `readable` is not changed for `Kind::Crl`, `Kind::Name` and `Kind::GeneralName`; the module documentation says why"
  - "`engine/src/parse/cms.rs`, `certificate_choice`: keeps that error an entry of the chain under \"invalid embedded certificate\", as `DecodeError` is; the other callers convert it with `anyhow::Error::new`, not `compat_error`, which without `std` keeps only the text"
  - "`engine/src/domain.rs`, `VerificationError::typed_chain`: such an entry is a typed layer, which converts to `resource_limit_exceeded` at `cms` with its four details, as a `VerificationError` in the chain decides today, below a `parse::Error` too"
  - "`engine/src/x509.rs`, `Certificate::from_der` and `DecodeError::new`: the limit is the cause of the one `DecodeError`, its type kept in every set of features; no public item changes. Its tests are in `engine/src/x509/tests.rs`"
  - "`docs/path.md`, PATH-041 (new entry, Observed, acceptance) and its row in the index: both limits, the fields found first; the code and details below, in `parse` too, and why the code is not `malformed_cms` (Under `any`, below); narrower than OpenSSL, which caps every `X509_NAME` (a CRL's issuer, an issuerAndSerialNumber and a directoryName in an extension included), and why; PATH-034 and PATH-040: a sentence each and the new unit test, their rules as they are, but that a certificate of more than 16,384 fields is refused for them first; `docs/verification-budgets.md`: a sentence that these two values of `details.resource` are limits of one certificate and no counters; `docs/problems.md`, the code's row; `docs/boundaries.md` and `docs/parser-bounds.md`: the bounds"
  - "`docs/library.md`: a migration note beside PATH-040's, for verification and `inspect` (`ErrorCode::ResourceLimitExceeded` at `Stage::Cms`, a timestamp token's certificate included), for `parse::SignedData::parse`, whose `kind()` stays `MalformedCms` as the parser has no budget, and that `TrustStore::add_roots` may name another code for a root it refused already; `CHANGELOG.md`: the line"
  - "`docs/cli.md`, `docs/library.md` and `docs/glossary.md`, the typed layers: the limit is a third, and a `parse::Error` above it keeps the kind `MalformedCms`; `docs/library.md`, the inspection budget: its `malformed_cms` is that budget's only; `docs/trust-loading.md`, `InvalidEncoding`: a root over a limit; `docs/limit.md`, Boundaries: what is PATH-041's and why"
  - "`tests/cases.json`, `tests/fixtures/manifest.json` and the fixtures under `cases`; `engine/src/tests/certificate_limits.rs`, their generator and most unit tests, and `engine/src/tests.rs`, which lists it; the named tests in `tests/cli/certificate_paths.rs`; `tests/spec.rs`, `PATH_FREE_ENTRIES`, and `docs/policy.md`, POLICY-009's Note: PATH-041 needs no path"
  - "`engine/src/tests/set_order.rs`: reads the kind of `der`'s error out of the new type"
  - "`engine/src/tests/held_memory.rs`: `Pairs`, `long_signer`, `long_signers`, `long_names_in_a_package`, `long_names_in_an_msi`, `long_countersigner_in_an_msi`, `expanding`, `manifest_of`, `small_attributes`, `namespaces`, `namespaces_in_a_wsf`, `attributes`, `deep_streams`, the rows (f) to (i), what each row must end as with only `reports` left, and the bound, with a package's structure for a package, asserted for each row that verifies and names no task of its own; `engine/src/tests/msi_fixtures.rs`, `deep`, and `engine/src/tests/wsh_fixtures.rs`, `wsf_signed_by`, for them, the `Pairs` rows of (b), (c) and (d), and `RSSIG_FIGURE_ONLY`, written before the fix; with it, the rows (f) of one longer name print a refusal. `Pairs` has a pin of its own, 19, and every other shape keeps 18"
  - "`engine/src/tests/generated_fixtures.rs`, `only_write_files_writes_fixtures`: the three files more that `held_memory` hands to the process it measures"
  - "`engine/src/trust/rssig_path/tests.rs`, `forge::tlv`: writes a length of 16 MiB or more, which it cut to three octets"
  - "`engine/src/tests/set_aside_figures.rs`: `Kind::LongNames` in place of `LongName`, as many certificates of two names of 1 MiB as fill 2, 32 and 48 MB, since one longer name no longer decodes; `engine/src/tests/bundle_report_figures.rs`: its certificate given a subject"
  - "`docs/tasks/limit-t049.md`, a dated correction under The bound and under What a verification holds now: the new form of the bound, the 50 for CRLs, the rows here, and that its 30 s no longer holds (LIMIT-T057); `docs/tasks/limit-t043.md`, step 5: a publisher mismatch, an input for LIMIT-T053; `docs/tasks/limit-t052.md`, a dated note on `LongName`"
  - "`docs/verification-budgets.md`, the paragraph that states the 40 and the 45 times: the bound, without the exception for a long name"
  - "`docs/tasks/limit-t027.md`, What the removal costs: the measured row for its question to the owner (127 MiB: 4,155 MB, 46 to 62 s, in place of 3.8 GB), no exception, and row 4o: rejects more; `docs/tasks/limit-t043.md`, The limits work: LIMIT-T027 no longer waits for this"
  - "`TODO.md`: this entry removed, LIMIT-T027's \"Waits for\"; LIMIT-T057 opened, `required` in `milestones/0.4.0.txt`, as a bound a record states does not hold on main and what slowed the row is not known, and LIMIT-T027 judges its own times beside these rows; LIMIT-T058, which LIMIT-T027 waits for, LIMIT-T059 and LIMIT-T060 opened, `required` there, each with its document: what is known and not known of what a file's structure costs"
  - "`docs/parser-bounds.md`, What reading a structure holds: the list, which the bound leaves to it"
must_not_change:
  - "nothing refused today is accepted, a file under `any` whose nested signature holds such a certificate included: the change only adds refusals"
  - "a CRL loads, matches and revokes as today whatever the length of its issuer's name, and two names compare as today whatever their length (CRL-041, PATH-037, TSA-006, CRL-010, CRL-061)"
  - "a certificate with names of at most 1,048,576 octets and a tbsCertificate of at most 16,384 fields decodes, reports and compares as today, and which failure is named first for it stays (PATH-033, PATH-034, PATH-040)"
  - "the JSON of a result that verifies, the public types (`DistinguishedName`, `NameAttribute`, `CertificateReport`) and the counters of `engine/src/verify/budget.rs`"
  - "a CertificateChoice that is not X.509 stays opaque (CMS-012), whatever names it holds"
  - "a name inside an extension, a directoryName, has no cap: an unused certificate holds 7 times its octets for one"
  - "POLICY-001, POLICY-002, `own_failure` and `Walk::record`: neither entry nor either function is edited"
  - "the code and text of every other certificate that does not decode"
entries_read: [PATH-011, PATH-016, PATH-017, PATH-031, PATH-033, PATH-034, PATH-037, PATH-040, CMS-003, CMS-010, CMS-012, CRL-010, CRL-016, CRL-041, CRL-061, CRL-062, TRUST-003, TRUST-008, LIMIT-003, LIMIT-004, LIMIT-007, LIMIT-008, POLICY-001, POLICY-002, POLICY-004, TSA-006, APPX-001]
entries_changed: [PATH-034, PATH-040, PATH-041]
cases:
  - "every new case names PATH-041. The fixtures are MSIX packages of about 4 KB, as a signature part is compressed (APPX-001 lets it expand to 4 MiB); the long value is one `title` attribute (2.5.4.12), whose good result is 6,299,199 octets of JSON, under the 8 MiB of LIMIT-007"
  - "a signature carries, unused, a certificate whose issuer's name is 1,048,576 octets, and verifies"
  - "the same with 1,048,577: `resource_limit_exceeded` at `cms`, `details` `resource` `certificate_name_bytes`, `limit` 1048576, `used` 0, `requested` 1048577, trusted and integrity-only; it verifies on main"
  - "a signature carries, unused, a certificate with 16,385 empty `80 00` fields before its extensions: `resource_limit_exceeded` at `cms`, `resource` `certificate_fields`, `limit` 16384, `used` 16384, `requested` 1; it verifies on main. The filler is 32,770 octets that deflate to about 54, so the package is 2,832 octets"
  - "an RFC 3161 token carries the certificate of 1,048,577: the same code, stage and details as in a signature, not `invalid_timestamp`; it verifies on main"
  - "under `--signatures any`, a primary that verifies holds a nested signature that carries it: `resource_limit_exceeded`, the file fails; it verifies on main"
  - "the same with an issuer of 1,048,577 octets that is a UTF8String of `0xff` octets: the same refusal and details, as the length is asked first; it verifies on main, where PATH-040's `malformed_cms` is set aside"
  - "no committed fixture holds a name near the cap or a tbsCertificate of many fields, so no existing case is expected to move"
done_when:
  - "the five refused cases and their named tests fail without the change (each file verifies) and pass with it; the good case passes with both"
  - "a unit test in `engine/src/universal_string.rs` holds the cap at its edge, 1,048,576 decoding and 1,048,577 not, for a certificate's issuer and for its subject, and that a CRL's issuer, a bare Name and a directoryName GeneralName of 1,048,577 octets decode; its first part fails without the change"
  - "a unit test there gives a certificate 16,385 empty `80 00` fields before its extensions and finds it refused with a name of 4 MB, with a short one, with each name PATH-040 refuses (a UTF8String that is not UTF-8, a BMPString of odd length, one with a surrogate), with PATH-034's placeholder tag and with a UniversalString; all but the last decode without the change. Each reports the limit, not PATH-040's or PATH-034's error"
  - "`every_certificate_x509_cert_decodes_has_its_names_located`, the guard for \"only the count gets there today\": over each committed certificate and each change of one octet of a small one, whenever `x509-cert` decodes it alone and it has at most 16,384 fields, its names are located. It fails when another way to a certificate whose names are not located appears, which until then is refused as the limit is"
  - "three tests pass before and after the change, and fail if CRLs or compared names are capped: a supplied CRL that revokes, whose issuingDistributionPoint is the certificate's point padded by 1,100,000 spaces, beside a good CRL, is `certificate_revoked`; a retrieved CRL that revokes, whose issuer is so padded, beside a good one in either order, the same; and a retrieved body of two CRLs, one of another issuer with such a name and one that revokes the signer's CA, which a supplied CRL calls good, the same"
  - "a unit test under `any`, whose primary verifies: a nested signature that carries a name over the cap and holds signatures to depth nine is refused, as today, and so is the file when either certificate, that one or one of 16,385 fields, is in a nested signature's set, in its RFC 3161 token, or in a set its countersignature uses. It fails if the code becomes one that `own_failure` sets aside"
  - "a test of the conversion: the limit in a chain, under a context, under a `parse::Error` and from `DecodedCertificate::decode`, is `resource_limit_exceeded` with its four details; and the feature sets of docs/testing.md build, `verify-core` without `std` and the parser alone among them"
  - "`a_certificate_object_has_names_of_at_most_a_mebibyte` and `a_certificate_object_has_at_most_16384_fields`: `x509::Certificate::from_der` makes an object at each limit and refuses one past it with the limit as the cause, and a `Crl` of an issuer past it is made"
  - "a named Rust test under `tests/cli/` writes a CMS file to a temporary directory from a committed one, with the issuer of its certificate made 1,048,577 octets, and runs `parse` on it: `resource_limit_exceeded` with the same details, where one of 1,048,576 octets is read and its report is over LIMIT-007's 8 MiB (`parse` reads no MSIX, checks no signature, and a committed file would be 1 MiB)"
  - "a test finds a configured root and a system root over either limit `InvalidEncoding`, and one at it `UnsupportedAnchor`; both are refused without the change too"
  - "a unit test finds a name over the cap that PATH-040 or PATH-034 also refuses, in a nested signature, refused as a limit under both policies, and one at the cap set aside under `any`; it fails if the length is asked after the decode"
  - "`held_memory_figures`, by the command under The figures, with only `reports` left: each row (a), (b), (c), (d), (f) and (g) that verifies, but those of empty URIs, is within the memory bound of The bound, a package with its structure's, which the test asserts, and each row (b), (c) and (f) within its time each row (d) within 30 s, and each row (a) no longer than main takes, by runs of both in turn where it is near LIMIT-T049's 30 s: the medians within the spread of the runs of one side; the rows (f) of one name longer than 1 MiB are refused, `ResourceLimitExceeded`, `certificate_name_bytes`, holding at most 24 MiB more than the file"
  - "`set_aside_figures`, by LIMIT-T052's command, keeps LIMIT-T052's relation 3 (16 MiB and 40 times the largest nested signature)"
  - "`make verdict-report` lists no change but the new refused cases"
  - "the tests of what changed pass, and CI's checks of the head are green"
ask_first: none
depends_on: []
touches: [LIMIT-T027, LIMIT-T035, LIMIT-T043, LIMIT-T049, LIMIT-T052, LIMIT-T053, LIMIT-T054, LIMIT-T055, LIMIT-T057, LIMIT-T058, LIMIT-T059, LIMIT-T060, LIB-T037, PATH-T050, PATH-T052, PATH-T069, PATH-T070, CMS-T018]
review: "opus: it changes what the engine decodes, on the way to every verdict"
risk: "high: it changes product code, cases, fixtures and entries that pin acceptance"
milestone: "0.4.0"
checked_against: 1635b68 2026-12-23
open_points:
  - "after LIMIT-T043 no held result keeps a report, so the 40 times will be more than is needed; the cap still bounds what decoding one certificate takes, and each call of LIB-T037's `subject` and `issuer`"
  - "an MSI's verification copies the signature once more, which the rows (f) hold for one long certificate and for a signer and a countersigner; of larger MSI files no row is printed: by arithmetic one more time the octets, within the 40"
```

## What was found

The record of LIMIT-T049 stated, under [The bound](limit-t049.md#the-bound),
that a file of 1 MB or more takes at most 40 times its octets, "whatever fills
its X.509 certificates". One filling passes it. A certificate whose issuer's
name is millions of RDNs, each one attribute with a value of one letter (12
octets: `31 0a 30 08 06 03 55 04 03 0c 01 61`), carried unused in a signature
that verifies:

| File | Budget | Peak, less what an empty process holds | Times the file | Processor time |
|---|---|---|---|---|
| 32 MB, 2,795,869 RDNs | today's, and only `reports` | 1,358 MB | 42.4 | 15 s |
| 48 MB | only `reports` (today's refuses it, `decoded_bytes`) | 2,036 MB | 42.4 | 23 s |

They are the `LongName` rows of a `VerifyingPe` in `set_aside_figures`
([limit-t052.md](limit-t052.md#the-figures) has the command, the machine and
the rows; release build, 2026-12-23), which verify integrity only. With a trust
store, today's budget refuses the 32 MB for `decoded_bytes` and accepts 20 MB
([The figures](#the-figures)). The independent judge of PR #371, who
found the filling, counted the whole peak of a run of its own: 1,389 MB for
32 MB, 43.4 times. The same certificate in a nested signature that `any` sets
aside whole holds 31.0 times its octets, within LIMIT-T052's bound.

The same judge's other rows, each a verifying file of 2,097,162 RDNs, whole
process, as told to this task and not printed again here:

| Filling | Peak | Times the file |
|---|---|---|
| a CN with an empty value | 782 MB | about 36 |
| a CN of one letter | 1,027 MB | 42.8 |
| an OU of one letter | 1,027 MB | 42.8 |
| a CN of one control character | 1,031 MB | about 43 |

## The cause

Counted on 2026-12-23 with an allocator, in a scratch copy of the tree, that
adds up what glibc sets aside for each allocation (its size rounded up to 16
octets with 8 of its own, 32 at least). It explains the figures; no bound rests
on it, and it is not committed. Octets for each RDN, at the peak, of a file of
4 MB with one such issuer name:

| Held at the peak | NULL value (11 octets) | Empty CN (11) | CN of one letter (12) | Share of the last |
|---|---|---|---|---|
| the file | 11 | 11 | 12 | 2 % |
| the certificate's own copy of its DER; the envelope borrows the file's | 11 | 11 | 12 | 2 % |
| decoded: the name's list of RDNs | 24 | 24 | 24 | 5 % |
| decoded: the RDN's list of one attribute | 80 | 80 | 80 | 15 % |
| decoded: the value | 0 | 0 | 32 | 6 % |
| report: `der_hex` | 22 | 22 | 24 | 5 % |
| report: `display` | 14 | 4 | 5 | 1 % |
| report: `common_names` (a list entry, and the text again) | 0 | 24 | 56 | 11 % |
| report: the list of RDNs | 24 | 24 | 24 | 5 % |
| report: the RDN's list of one `NameAttribute` | 112 | 112 | 112 | 21 % |
| report: `oid` | 32 | 32 | 32 | 6 % |
| report: `asn1_tag` | 32 | 32 | 32 | 6 % |
| report: `value` | 0 | 0 | 32 | 6 % |
| report: `raw_value_hex` | 0 | 0 | 32 | 6 % |
| room `common_names` grew by, not yet given back | 0 | 11 | 13 | 2 % |
| **All** | **362, 32.9 times** | **387, 35.1 times** | **522, 43.5 times** | |

- **The value's one octet makes four allocations** (the decoded value, `value`,
  `raw_value_hex` and the copy in `common_names`), 32 octets each: 128 octets of
  memory for one of the file. An empty text allocates nothing, and a NULL is no
  text, so it has no `common_names` entry either. The type matters only where
  the report lists its texts apart: CN, O, OU and C cost the same, and any other
  type about 5 times less.
- **The decoded form and the report are held together**, 136 and 349 octets.
  `a_certificate_is_not_held_decoded_beside_its_report` holds that they are not
  for *many* certificates, each dropped decoded as its report is made. A report
  is made from the decoded certificate, so of one certificate, the largest, both
  are held. When one certificate fills the file, that is all of it: what is held
  at the end is 30.1 times, and the peak 43.5. LIMIT-T049's rows had
  certificates of at most 1 MB, which is why they saw 31 times.
- The decode alone peaks at 374 octets, 31 times, as `x509-cert` grows each
  RDN's list to room for four: what LIMIT-T052's `LongName` set aside whole
  holds. It is over before the report is made and does not set this peak. Nor
  does the copy that puts attributes in order (LIMIT-T051), or `display`'s list
  of texts (61 octets), both freed before.
- A process counts a little less than the allocator (42.5 for 43.5 times), as
  the last row of the table is never written to.

## The costliest filling

By the same allocator, files of 4 MB, the peak in times the file. A certificate
unused, but where said:

| Varied | Found |
|---|---|
| the length of a CN's UTF8String | 0: 35.1; **1: 43.5**; 2: 40.8; 3: 38.5; 8: 28.9; 12: 25.0; 32: 18.1 |
| the string type, one letter | UTF8String, PrintableString and IA5String 43.5; **NumericString and VisibleString 44.5** (`display` writes the value in hex); BMPString 41.7; TeletexString 35.1; UniversalString 37.4 |
| no string: OCTET STRING, private and context-specific tags, one octet | 36.0 to 37.6 |
| the type of the attribute | CN, O, OU and C the same; L 37.7; serialNumber 38.6 |
| the octet: a control character, a space, `+` | 43.6 to 43.7 |
| attributes in an RDN, one letter each, all distinct (a repeat does not decode) | 1: 43.5; **2: 45.4**; 3 to 1,240: 43.8 to 44.9; out of DER order, within 1 of the same |
| **both: two OUs of one letter in VisibleStrings, 22 octets** | **46.5** |
| an RDN of no attribute, two octets | 28.5 |
| where: issuer, or issuer and subject | the same, within 1 |
| where: a directoryName in subjectAltName, issuerAltName, nameConstraints, cRLDistributionPoints or authorityKeyIdentifier of an unused certificate | 7.0: a report holds such a value in hex and does not decode it |
| where: the signer's own subject, integrity only | 43.5 to 45.7, as unused; its report is made while it is needed decoded |
| where: a certificate on a path | at most 65,534 octets (PATH-016), so one is never most of a file of 1 MB |
| where: four certificates of 1 MB | 33.6 to 36.1 |

Two attributes cost more than one as they share the two octets of the SET, and
more than three as the shared octets are then too few to matter. Allocations
that fall in larger holes move a figure by up to 1. A CRL's issuer name was not
searched here: the rows (d) of [The figures](#the-figures) hold it filled with
`Cns` and `Pairs`, and what else fills a CRL is LIMIT-T054's.

So the filling LIMIT-T052's judge found was not the worst. The worst is
`Pairs` in `engine/src/tests/held_memory.rs`.

## The figures

Printed on 2026-12-23 on main at e9c6021 with the rows (f) added, before any
fix, by

`(ulimit -v 9000000; RSSIG_FIGURE_ONLY="(f)" cargo test --release --locked -p rssig-engine --lib held_memory_figures -- --ignored --nocapture)`

on the shared machine of four cores and 16 GB at a load average of 1 to 3, one
row at a time (the rows of 20 MB in a second run). Each file is built by one process and verified by another, and
"holds" is that one's peak while it verified, less what it held empty, so the
file is in it (LIMIT-T049's method). Time is elapsed, webpki's comparison
included (under 3 ms). MB is 2^20 octets. Without the variable the command
prints every row of LIMIT-T049 too.

With only `reports` left:

| Input | CN of one letter (`Cns`) | Two OUs of one letter (`Pairs`) | Today's budget |
|---|---|---|---|
| one unused certificate of 20 MB | 851 MB, 42.6 times, 7.7 s | 914 MB, 45.7 times, 8.0 s | verifies, the same |
| of 32 MB | 1,360 MB, 42.5 times, 15.5 s | 1,461 MB, 45.7 times, 16.2 s | `decoded_bytes` |
| of 48 MB | 2,055 MB, 42.8 times, 24.2 s | 2,190 MB, 45.6 times, 27.2 s | `decoded_bytes` |
| of 127 MB | 5,391 MB, 42.4 times, 58.7 s | **5,787 MB, 45.6 times, 61.7 s** | `cms_bytes` |
| the signer's own subject of 32 MB, integrity only | 1,374 MB, 42.9 times, 10.6 s | 1,510 MB, 47.2 times, 10.6 s | verifies, the same: **the costliest found that main accepts** |

And what a cap of 1 MiB on a certificate's names would still accept, the first
run and, for `Pairs`, a second at a load average of 3 to 4:

| Input | `Cns` | `Pairs` | The bound | Today's budget |
|---|---|---|---|---|
| the signer's own subject of 1 MB, integrity only | 46 MB | 50 MB, 0.3 s | 64 MB | verifies |
| one unused certificate of two such names, 2 MB | 88 MB, 0.9 s | 95 MB, 0.9 to 1.3 s | 104 MB | verifies |
| two, 4 MB | 148 MB, 1.5 s | 160 MB, 1.6 to 2.5 s | 184 MB | verifies |
| 16, 32 MB | 992 MB, 12.3 s | 1,075 MB, 14.6 and 19.0 s | 1,304 MB | `decoded_bytes` |
| 63, 126 MB | 3,824 MB, 59.0 s | 4,147 MB, 48.4 and 60.0 s | 5,064 MB | `cms_bytes` |
| (c) 2,050 unused of 64 KB, 127 MB | 3,824 MB, 54 s (LIMIT-T049) | **4,155 MB, 32.6 times, 46.0 s** | 5,115 MB | `cms_bytes` |
| (c) 250 unused of 64 KB, 16 MB | 470 MB (LIMIT-T049) | 511 MB, 32.9 times, 5.4 s | 645 MB | verifies |
| (b) 64 signatures with chains of 7, 28 MB | 809 MB (LIMIT-T049) | 878 MB, 31.6 times, 10.8 s | 1,137 MB | `hash_bytes` |
| 16 signatures, each of a signer of its own subject of 1 MB, integrity only | not run | 563 MB, 35.2 times, 4.8 s | 664 MB | `hash_bytes` |
| an MSIX package of 11 KB, three unused certificates of an issuer of 1 MB, 3,073 KB expanded | not run | 114 MB, 38.1 times what it expands to, 0.9 s | 144 MB | verifies |

The stores' CRLs, which no cap touches, by the same command with
`RSSIG_FIGURE_ONLY="(d)"`; the bound counts 50 times their octets:

| CRLs, beside a short file but for the first two rows | Holds | The bound | Time |
|---|---|---|---|
| 62 of the signer's issuer, `Cns`, 3,934 KB, and a file of 254 KB | 173 MB | 226 MB | 1.6 s |
| **the same, `Pairs`** | **184 MB, 47.9 times the CRLs' own octets** | 226 MB | 1.8 s |
| 62 of other issuers, `Pairs`, 3,934 KB | 122 MB, 31.9 times | 216 MB | 1.4 s |
| one of an issuer's name of 8 MB, `Pairs` | 329 MB, 43.2 times | 405 MB | 2.9 s |
| three of them, `Pairs`, 23,438 KB | 796 MB, 34.8 times | 1,168 MB | 8.7 s |
| three of 8 MB of names of NULLs, of `Cns`, of entries, of entries with a reasonCode, of extensions, of one extension | 551, 742, 276, 368, 480 and 149 MB | 1,164 MB or more | 0.1 to 8.4 s |
| one, and three, whose issuingDistributionPoint lists empty URIs | 742 and 803 MB | none (LIMIT-T054) | 1.1 and 3.2 s |

The scope check ran these again on 2026-12-23, each within the bound (its figures, by
the same command, with only `reports` left):

| Row, `Pairs` | Holds | The bound |
|---|---|---|
| (c) 2,050 unused, 127 MB | 4,155 MB, 47.7 s | 5,115 MB, 128 s |
| (f) one unused certificate of two names of 1 MB | 95 MB | 104 MB |
| (d) 62 CRLs of the signer's issuer | 184 MB | 226 MB |
| (f) the MSIX package, 3,073 KB expanded | 114 MB | 144 MB |
| (f) 16 signers of a subject of 1 MB | 563 MB | 664 MB |

## The choice

**Chosen: refuse a certificate with a name over 1 MiB, as OpenSSL does, and state
the bound as 40 times and 24 MiB.** What passes the 40 is one certificate held
decoded beside its report, 12 to 14 times its octets. A cap on its names makes
that at most about 28 MB, whatever the file's size, and the rest of a file is
held once, at 33 times. The check is made before the name is decoded; it bounds
the signer's own certificate too, and what decoding a certificate takes (31
times) where nothing is reported.

- OpenSSL 3a3f1356 cuts what it reads of a name to `X509_NAME_MAX`, 1024 * 1024
  octets with the tag and length (`crypto/x509/x_name.c:24` and `:163-164`, "much larger than
  anything we should ever see in practice"), so a longer one does not decode,
  nor the certificate, CRL or SignedData that holds it. OpenSSL 3.0.13's command
  read a certificate whose issuer's name was 1,048,576 octets and refused one of
  1,048,577.
- Bouncy Castle e03fee0b has no such cap: `X500Name` makes an array of every RDN
  (`core/src/main/java/org/bouncycastle/asn1/x500/X500Name.java`, the
  constructor from an `ASN1Sequence`), and `StreamUtil.findLimit` bounds an
  element by its input's length, or by the heap or a property the caller sets.
- So it is a limit OpenSSL also has, the aim of
  [limit-t027.md](limit-t027.md). The references differ, and rssig rejects
  more than Bouncy Castle and than today: the agent's call (AGENTS.md, "Pre-1.0
  flow", item 2), an Observed entry, told to the owner at the merge.

**Not chosen: hold less, and keep 40 times.** Making an unused certificate's
report from a decoded form that is taken apart as it is read would save up to
its 136 octets of 522, by arithmetic 32 times for `Cns` and 35 for `Pairs`, with
no change of a type or the JSON. It does not reach the signer's own certificate,
which other checks still need decoded: 47.2 times stays. Reaching it needs a
report that holds less: `oid` and `asn1_tag` as shared text save 64 octets (38
times for `Cns`, 41 for `Pairs`, still over), and `common_names` and its like
56 more, each a change of a public type. LIMIT-T043 ends the held report altogether
([limit-t043.md](limit-t043.md#the-library)): a signature then holds
certificates, whose names are built when read (LIB-T037's `subject` and
`issuer`), so that work would be thrown away, where the cap stays of use.

**Not chosen: restate the bound alone.** It would be 50 times, by the 47.2
found: 6,350 MB for a file of 127 MB, measured at 5,788, against 4,155 with the
cap. Safe only if the owner accepts that figure in LIMIT-T027, for names no
reference that caps them would read.

**What would change the choice**: a real certificate with a name over 1 MiB,
or LIMIT-T043 landing first, when the bound itself would be stated anew.

**For the owner's question of LIMIT-T027**: at the command line's 128 MiB the
costliest file found that the cap still accepts, and whose signatures verify, is
one of 127 MB of 2,050 unused certificates of `Pairs`: 4,155 MB, 46 to 62 s, and
4,147 MB and 48 to 62 s for 63 certificates of two names of 1 MiB. Without the
cap it is 5,788 MB and 61 s. That question now says 3.8 GB for 43 to 55 s. Names
inside extensions stay uncapped, at 7 times. This task asks nothing itself.

## Where the cap does not apply, and why

OpenSSL caps every name it reads. rssig does so only for the issuer and subject of a
certificate, for two reasons: only those are held decoded and reported, and
elsewhere a name that does not decode makes rssig go on without it. CRL-041 folds
white space, so a name of over 1 MiB can be a short one padded, and it names the
same issuer or point. Run on 2026-12-23 in a scratch copy of main at e9c6021 with
the cap as each column says, with a trust store and revocation checked. Each file
verifies without the CRL that revokes:

| Input | Today, and with the cap on certificates | Cap on certificates and CRLs | Cap on every name (the scope check's run) |
|---|---|---|---|
| A: a supplied CRL that revokes the signer, its issuingDistributionPoint the certificate's point padded by 1,100,000 spaces, beside a good one | `certificate_revoked` | `certificate_revoked` | **verifies** |
| B: a retrieved CRL that revokes it, whose issuer is so padded, before or after a good one | `certificate_revoked` | `revocation_unknown` | **verifies** |
| D: a retrieved body of two CRLs, one of an unrelated issuer with such a name, one that revokes the signer's CA, which a supplied CRL calls good | `certificate_revoked` | **verifies** | not run |

D is why a CRL has no cap either: a body loads whole or not at all, and what it
claims is kept only for the issuer it was asked about (CRL-061), so the refused
name of one CRL loses the other. A CRL needs no cap: its issuer's name is within the
bound for CRLs at 8 MB.

Each place that decodes a name or a certificate, and what a refusal does there:

- **A certificate of a signature's set** (`certificate_choice`): fails that signature,
  so no candidate issuer or signer is dropped from a search that goes on, and no other
  path or signer is found for want of it. Under `any` a failed signature may be set aside,
  which this one must not be: see below.
- **A certificate of a timestamp token's set**: fails the token, and with it the
  signature. A signature is never judged as if it had no timestamp.
- **A configured or system root** (`validate`, `engine/src/trust/loading.rs`): one over
  65,534 octets is refused already (PATH-011, PATH-016, TRUST-003), a configuration error, and
  one such system root already fails the store (TRUST-008). Only the code and text of the error can change.
- **A CRL**, supplied (`add_crl`), retrieved, or read again for its issuer
  (`crl_issuers`, `crl_issuer`, `LoadedCrl::load`): not capped. Were it, a supplied
  one would be a configuration error, and a retrieved one D.
- **A name that is compared** (`CanonicalName`: a path's issuers, a CRL's issuer, points
  and authorityCertIssuer, a refused body's claimed issuer): not capped, as "does not decode"
  there means "matches only its own bytes": A and B.
- **A TSTInfo `tsa` name** (`general_name`, `engine/src/verify/timestamp.rs`): not
  capped. It is decoded to be judged and dropped: 17.8 times its octets for 32 MB
  of `Pairs`, measured by itself, and never reported.
- **A certificate object of the library** (`x509::Certificate::from_der`, LIB-T037, which merged while this was
  written): refused as everywhere, through the same decoder, with its one `DecodeError`. The rebase over LIB-T037 met this
  change in that one function. `inspect::certificate` takes the object, so it decodes nothing again.
- **The names of an issuerAndSerialNumber** are compared by their bytes (CMS-003), and a
  long one matches only a certificate that is refused.

**Under `any` the refusal fails the file, by its code.** Set aside as a malformed nested
signature is, it would accept a file that is refused today. Run in the same copy: a primary that
verifies holds a nested signature that carries a name of 3 MB, and below that one others to
depth nine. Today that is refused, "too many nested signatures". With the refusal set aside
whole, what is nested in it is never read, and the file verifies.

POLICY-001 (Decided) says "a malformed nested SignedData" is a signature's own failure, "and the
others are still checked", and names as what fails the file "an exhausted verification budget
(`resource_limit_exceeded`, and the nesting limit)". POLICY-002 (Decided) says that one exhaustive
match over `ErrorCode` (`own_failure`) places every code, and it places `malformed_cms` as a
signature's own. A `malformed_cms` that failed the file would be a second placement outside that
match and an addition to a Decided rule. `resource_limit_exceeded` fails it already, with no change to
either entry or to the walk, and is what this is: a limit.

The scope check ran both codes, for a certificate of 3 MB and one of 16,385 extra
fields, in files that all verify today:

| Where the certificate is, under `any` | `malformed_cms`, set aside | `resource_limit_exceeded` |
|---|---|---|
| the primary's set | refused | refused |
| the primary's RFC 3161 token | refused, `invalid_timestamp` | refused |
| a nested signature's set | **verifies** | refused |
| a nested signature's token | **verifies** | refused |
| a nested set that a countersignature uses | **verifies** | refused |
| an MSIX package, a bundle member, an RDP file | not run | refused |

`parse` reports the same code. LIMIT-008's inspection limit is `malformed_cms` there, but the
error converts in one place for both commands, and a second code for `parse` would need
an exception that a verification reading through `parse::SignedData::parse` could meet and set aside.

The details follow the counters' (`engine/src/verify/budget.rs`), and each certificate starts
from none:

| `resource` | `limit` | `used` | `requested` |
|---|---|---|---|
| `certificate_name_bytes` | 1048576, octets of one name | 0 | the octets of the name, tag and length included |
| `certificate_fields` | 16384, elements of a tbsCertificate | those read before the refusal: 16384, or fewer where the names are not located for another reason | 1 |

## A certificate of very many fields

`readable` reads a tbsCertificate's fields into a list of at most 16,384
(`Node::children`) and, when there are more, goes on without looking at its names.
`x509-cert` skips any number of context-specific fields numbered below the one it
looks for, so a certificate with 16,385 fields `80 00` before its extensions
decodes. Run on 2026-12-23, unused in a PE verified for integrity:

| Certificate | 0 or 1 such field | 16,385, today | 16,385, names found without a count | 16,385 refused |
|---|---|---|---|---|
| an ordinary name | verifies | verifies | verifies | refused |
| a UTF8String that is not UTF-8, a BMPString of odd length or with a surrogate (PATH-040) | refused | **verifies** | refused | refused |
| the placeholder tag 0xDC (PATH-034) | refused | **verifies** | refused | refused |
| a UniversalString (PATH-034) | verifies | refused | **verifies** | refused |
| a name of 4 MB, with the cap | refused | (no cap today) | refused | refused |

So PATH-040's refusal and PATH-034's of the placeholder can be passed by today, and
the cap could be. Finding the names without a count closes that and
accepts one certificate that is refused today, the one of a UniversalString. The bound on
the count is therefore kept and made a refusal: the right-hand column accepts nothing new. It is
a limit like the cap, `resource` `certificate_fields`, and is found first: a certificate of that many fields
whose name PATH-040 refuses reports the limit. No CRL
can be so filled: the only context-specific field of its tbsCertList is `[0]`, below which nothing is skipped.

A certificate with fewer such fields still decodes, as today. Both references refuse any:
OpenSSL 3a3f1356 reads the fields of its template in order, and as the last, the
extensions, is not optional while octets remain, a field with another tag fails
(`crypto/x509/x_x509.c`, `X509_CINF`; `crypto/asn1/tasn_dec.c`, the SEQUENCE case of
`asn1_item_embed_d2i`); Bouncy Castle e03fee0b throws for a tag that does not rise,
0 among them, or that is unknown (`asn1/x509/TBSCertificate.java`, `parse`). rssig's path builder refuses it on
a path. That it is accepted unused, or integrity only (the run above accepted one with a single such field, unused in a file verified for integrity only), is
CMS-T018's, opened by PATH-T071: it is to refuse any such field, where this task refuses only their
count, so that nothing is decoded whose names were not looked at. With CMS-T018 in, a certificate that would pass
the count is refused for its first stray field already; the count then stays as the guard of the walk.

## What is refused that verifies today

- A signature that carries, unused, a certificate with a name over the cap or of more
  than 16,384 fields, and an integrity-only one whose signer's or TSA's it is. A
  certificate that does not decode already fails the signature that carries it, used or
  not (PATH-033, PATH-034, PATH-040); a trusted path already refuses one over 65,534
  octets (PATH-016).
- A file under `any` with such a certificate in any signature it reads, though another
  signature verifies.
- Among those of many fields, the certificates PATH-040 and PATH-034 already say are
  refused.

**No Decided entry is contradicted.** CMS-012 is of choices that are not X.509.
PATH-033, PATH-034 and PATH-040 each refuse a name or certificate for another
reason and promise none is read at any length; PATH-037 compares names that
decoded. PATH-031 is of what a report holds. POLICY-001 has a limit fail the file.

## The bound

Stated on 2026-12-23 before the fix was written. For a verification whose signatures
verify, of a file of any size, with only the 64 reports left:

- **Memory: what a verification holds for its signatures, certificates and CRLs is at most
  40 times the octets of the file and its roots, 50 times those of its store's CRLs, and
  24 MiB, a package's signature counted as it expands** (LIMIT-T050), but for LIMIT-T053's and
  LIMIT-T054's exceptions. The 40 is LIMIT-T049's and is over the 33 to 35 times
  a file of many certificates takes; the 24 MiB are for one certificate of two names of 1 MiB
  held in both forms and for a process's own few MB. It replaces the floor of 1 MB
  of LIMIT-T049's bound, under which a file could take more. So those of a file of
  the 128 MiB the command line reads take at most 5,144 MiB, but for a package's, where LIMIT-T049 said 5,120.
- **What reading the file's own structure holds is not in this bound; it is each format's own**
  ([parser-bounds.md](../parser-bounds.md#what-reading-a-structure-holds)). What is known of it:
  - A package holds its largest other entry as it expands, at most 64 MiB, as each is read whole
    and dropped (`block_map`, `engine/src/appx.rs`), and its XML parts (content types, manifest and
    block map) at up to 40 times as they expand: the rows (g). A bundle reads one package at a time, so that
    sum over its members is far over what is held.
  - XML that declares many namespaces can hold more than that, in a package and in a WSF, and takes
    time by the square of their number; many attributes in one element take such time too, but
    hold no more ([LIMIT-T058](limit-t058.md)).
  - An MSI holds its directory by the depth of its storages, up to about 88 times its octets
    and 1 GB ([LIMIT-T059](limit-t059.md)).
  - CAB, NAVX, RDP, PE and scripts are not measured
    ([LIMIT-T060](limit-t060.md)).
- **This is the one rule for CRLs**, in place of LIMIT-T049's 45 times: 50 times theirs, whether
  a search judges them or not.
- **The exceptions:** what a failure set aside holds (LIMIT-T053) and a CRL
  filled by the names of its issuingDistributionPoint (LIMIT-T054).
  On 2026-12-24 LIMIT-T053 took the first away: what verifications whose signatures fail
  hold is in [its bound](../verification-budgets.md#what-a-verification-whose-signatures-fail-holds). A certificate's GeneralNames, while
  they are decoded, are another (LIMIT-T061).
- **Time: decoding and reporting take at most 1 s, and 1 s for each MiB of the file,**
  on a shared machine: the rows (b), (c) and (f). Reading the structure is not in it, as above. It is a measurement to compare with, not a
  guarantee. The rows (d), of CRLs, keep LIMIT-T049's 30 s. The rows (a), whose
  64 signers make three searches each, take no longer than main does: the medians
  of runs in turn within the spread of the runs of one side. What path searches take has no bound by the file's
  octets, and none here: a package of 6 KB spends 15 to 21 s on them with only `reports` left, and
  one of 250 KB 48 to 63 s (LIMIT-T027, LIMIT-T030).

**What was changed after figures were known**, each decided by the agent:

- The form with 24 MiB was written down after the allocator's counts (36.1 times for four
  certificates of 1 MB) and before a row of (f) had run.
- The time was first 0.6 s for each MiB, then 1 s: today's rows came to 0.6, with no room on a
  busy machine. The fixed second and the limit to decoding and reporting were added after
  the scope check, which saw 0.41 to 0.46 s for each MiB of large files, 0.94 of one of 99 KB,
  and path searches that no such rate holds.
- The 50 times for CRLs replaced 45 after the scope check filled the 62 CRLs with `Pairs`:
  47.9 times their octets, a filling LIMIT-T049 had not tried. It is what main accepts
  and holds today; nothing about CRLs changes.
- MSIX/AppX counted as expanded was LIMIT-T049's qualification, left out here at first.
- The pin of `what_is_decoded_and_reported_holds_no_room_to_spare` is 19 times for the
  report of `Pairs`, which holds 18.6, and stays 18 for every other shape.
- The rows (d) had no time stated at first, and keep the 30 s they had.
- The rows (a) kept LIMIT-T049's 30 s until one passed it with this change in. They are now held to what main takes: the
  30 s is LIMIT-T049's figure, main passes it on this machine too ([With the cap](#with-the-cap)), and more than half of
  that time is a comparison no product build runs. LIMIT-T057 takes the figure itself.
- **The bound counted only the signature part of a package as it expands, for a file of any size, and that was false.**
  The independent judge of PR #386 measured verifying packages past it: one of 79 KB beside
  a payload of 60 MiB, 63 MB of 27 allowed, and one of 300 KB with two XML parts of 8 MiB, 41 MB of 36. The XML parts
  and the largest other entry were then added, before the rows (g) were printed. LIMIT-T049's floor of
  1 MB had hidden small packages. Memory is no worse than on main.
- The term for XML, as first restated, had no exception. It was found false for a package whose XML declares many
  namespaces before any row was committed against it, so LIMIT-T058 was named beside the other two.
- **The bound then stopped claiming what a file's own structure costs.** The second judgement of PR #386 measured an MSI of
  1.3 MB with 10,000 streams in deep storages, 108 MB of 73 allowed, and a WSF of 1,557 KB of many namespaces, 126 MB of 84,
  each of which verifies. So a bound on everything a verification of any format holds had been found false three times, and
  most formats were never measured. The claim is narrowed to what LIMIT-T049 and this task measured, signatures,
  certificates and CRLs; the terms of a package moved to what is known of its structure. Nothing is accepted or refused by it.
- The cap covered CRLs and every name at first; the scope check showed that this fails open.

The cap does not change what a file it accepts takes, so the second and third tables of
[The figures](#the-figures) were also what was expected with it.

## With the cap

Printed on 2026-12-23 with the change in, on 1635b68, by the same commands, at a
load average of 1 to 2.5, with only `reports` left; "today" is the budget as it is.

| Rows | Holds | The bound | Time | |
|---|---|---|---|---|
| (f) one unused certificate, or the signer's own subject, of 20 to 127 MB, `Cns` and `Pairs` | refused, `certificate_name_bytes`, in under 1 ms, at most 1 MB above the file | 24 MB above the file | | met |
| (f) the signer's own subject of 1 MB | 45 and 49 MB | 64 MB | 0.4 s | met |
| (f) one unused of two names of 1 MB, in a PE | 88 and 94 MB | 104 MB | 0.9 s | met |
| (f) the same in an MSI, whose signature is copied out of the file; **the tightest among certificate fillings, with the next** | 94 and **101 MB** | 105 MB | 1.1 s | met, 4 MB of room |
| (f) an integrity-only MSI of a signer and a PKCS#9 countersigner, each of a subject of 1 MB | 94 and **101 MB** | 105 MB | 1.0 s | met, 4 MB of room |
| (f) two of them | 149 and 160 MB | 184 MB | 1.5 s | met |
| (f) 16 of them, 32 MB | 992 and 1,075 MB | 1,304 MB | 16.9 and 17.8 s of 33 | met |
| (f) 63 of them, 126 MB | 3,824 and 4,147 MB | 5,064 MB | 53.7 and 61.9 s of 127 | met |
| (f) 16 signers of a subject of 1 MB | 503 and 562 MB | 664 MB | 5.2 s | met |
| (f) an MSIX package, 3,073 KB expanded | 106 and 113 MB | 144 MB | 1.0 s | met |
| (c) 2,050 unused, 127 MB | 3,824 and **4,155 MB** | 5,116 MB | 49.2 and 61.5 s of 128 | met |
| (c) 250 unused, every filling | at most 511 MB (`Pairs`) | 645 MB | at most 8.3 s of 16 | met |
| (b) 64 chains, every filling | at most 878 MB (`Pairs`) | 1,137 MB | at most 17.1 s of 29 | met |
| (b) one and three chains, 446 KB and 1,337 KB | 21 and 46 MB | 41 and 76 MB | 0.7 s | met |
| (a) RDP files, but for the next row | at most 297 MB | 643 MB | at most 9.9 s of 30 | met |
| (a) 64 signers and 50 other certificates | 371 MB | 808 MB | median 34.1 s, main's 35.9 | met: no longer than main, below |
| (d) 62 CRLs of the signer's issuer | 173 and 183 MB | 226 MB | 2.6 s of 30 | met |
| (d) one CRL of an issuer's name of 8 MB, `Pairs` | 328 MB | 405 MB | 4.6 s | met |
| (d) three CRLs of 8 MB, but those of empty URIs | at most 796 MB | 1,164 MB | at most 13.9 s | met |

The two rows of an MSI were added on 2026-12-23 after the independent judge of PR #386 measured both
(100 and 101 MB) and found that the PE was not the tightest among certificate fillings; printed at a load average of 1 to 1.4.

The rows (g), (h) and (i) are of a file's own structure, which the bound leaves out. They were added on 2026-12-23 and 24, on
267ee17 with the change in, at a load average of about 1. A row that names no task is held to the bound with, for a
package, its largest other entry and 40 times its XML parts as they expand; one that names a task only prints. With only `reports` left:

| Rows, integrity only | File | Holds | Asserted | Time | Today's budget |
|---|---|---|---|---|---|
| (g) a package beside a payload of 60 MB | 79 KB | 64 MB | 89 MB | 0.1 s | verifies, 63 MB |
| (g) a package of two XML parts of 8 MB, whose elements hold one or two attributes | 300 KB | 41 MB, 2.6 times | 658 MB | 0.1 s | verifies, the same |
| (g) a package's manifest of 97,000 elements of 16 empty attributes, 7,967 KB, **the most found but for namespaces** | 32 KB | 124 MB, 15.9 times | 335 MB | 0.2 s | verifies, the same |
| (g) a bundle of 4 of the first | 321 KB | 64 MB | 106 MB | 0.4 s | `decoded_bytes` |
| (g) a bundle of 15 of the second | 4,508 KB | 182 MB | 9,547 MB | 2.0 s | `decoded_bytes` |
| (h) a package's manifest of 300 namespaces | 6 KB | 68 MB | 84 MB | 11 s | verifies, the same |
| (h) of 600 | 7 KB | 125 MB | prints (LIMIT-T058) | 36 s | verifies, the same |
| (h) a WSF of 300 | 1,552 KB | 69 MB | prints (LIMIT-T058) | 11 s | verifies, the same |
| (h) a package's manifest of one element of 160,000 attributes | 333 KB | 28 MB | 82 MB | 40 to 42 s | verifies, the same |
| (i) an MSI of 10,000 empty streams at depth 0 | 1,262 KB | 12 MB | 73 MB | 0.1 s | verifies, the same |
| (i) at depth 62 | 1,270 KB | 108 MB, 88 times | prints (LIMIT-T059) | 1.1 s | verifies, the same |

XML of small elements holds more for its octets than the second row shows: the review of PR #386 found about 14 times (a debug
build) for the third, and its second judgement up to 18.7 times for one package's XML, each within the 40. For a bundle the sum
over its members says almost nothing, as one package is read at a time.

The whole test, every row of (a) to (i), passed at the same load. With only `reports` left a row must verify, but for the rows (f)
of one longer name and the WSF without a signature, whose refusals are named, and no row may end on a signal. `bundle_report_figures`,
whose peak includes building the file, prints 71 MB for the bundle of 4 and 216 MB for the bundle of 15.

**The row (a) of 64 signers and 50 certificates** passed LIMIT-T049's 30 s in three of its first five runs with
the change (34.5, 37.1, 26.9, 32.7 and 27.4 s). So release builds of main at 95b3174 and of this change were run in turn
on one input, each run a process of its own, on 2026-12-23 at a load average of 1:

| Run | Main: load | elapsed | webpki's part | processor | The change: load | elapsed | webpki's part | processor |
|---|---|---|---|---|---|---|---|---|
| 1 | 0.96 | 36.4 s | 20.5 s | 36.9 s | 0.98 | 33.1 s | 18.8 s | 33.6 s |
| 2 | 0.99 | 31.0 s | 17.3 s | 31.3 s | 0.99 | 30.9 s | 17.5 s | 31.2 s |
| 3 | 1.00 | 34.7 s | 19.1 s | 35.0 s | 1.00 | 36.8 s | 20.8 s | 37.5 s |
| 4 | 1.00 | 36.7 s | 20.6 s | 37.2 s | 1.06 | 34.1 s | 19.4 s | 34.5 s |
| 5 | 1.03 | 35.9 s | 20.2 s | 36.3 s | 1.02 | 36.9 s | 21.0 s | 37.3 s |
| Median | | **35.9 s** | 20.2 s | 36.3 s | | **34.1 s** | 19.4 s | 34.5 s |

Two runs of one side differ by up to 5.6 s (main) and 6.0 s (the change); the medians by 1.9 s, the change's the lower.
So this change does not move the row. Main is over 30 s in every one of these runs, and more than half of each is the test
build's comparison with webpki, which no product build makes. LIMIT-T057 is to restate the figure or find what slowed the row.

LIMIT-T052's rows of a signature set aside whole, by its command; the certificates of
`LongNames` have two names of 1 MiB each. Relation 3 allows 16 MiB and 40 times the largest
nested signature, and 0.4 s for each MiB:

| Nested signature set aside | Above what was held before | Allowed | Time |
|---|---|---|---|
| `LongNames`, one certificate, 2 MB, in a PE and a failing PE | 62 and 63 MB, 31 times | 96 MB | 0.2 s |
| 16, 32 MB | 434 MB, 13.6 times | 1,296 MB | 3.2 s |
| 24, 48 MB | 631 MB, 13.1 times | 1,936 MB | 4.9 s |
| the smallest certificates, in a package | 35 MB | 60 MB | 0.2 s |
| an OID of 4 MB | 54 MB | 176 MB | 0.4 s |

Today's budget refuses the files of 16 and 24 such certificates set aside (`cms_bytes`), and
accepts 16 unused in a signature that verifies, integrity only: 990 MB, where without the cap one
certificate of 32 MB held 1,510 MB.
