# LIMIT-T051 fix: Decode a SET OF without time quadratic in its members

Record of **LIMIT-T051**, finished in PR #356.

## Task scope

```yaml
outcome: >-
  A SET OF whose members are not in DER order costs a verification, a `parse`
  or a loaded root or CRL about what the same members in order cost, wherever
  rssig decodes one.
changelog: none
changes:
  - "`engine/src/set_order.rs` (new): `put_in_order`, which writes in one copy, made only when needed, the attributes of each RDN out of DER order in order, in n log n, for a certificate, a CRL, a Name, a GeneralName and the values of six extensions; `extension_value`, the one decoder of those six (subjectAltName, issuerAltName, nameConstraints, cRLDistributionPoints, issuingDistributionPoint, authorityKeyIdentifier), and `extension`, the same for a certificate's extension as x509-cert's `get` reads it (a repeat fails); `check`, the property the fuzz target and a unit test assert. It compiles without `verify-core`, as `decode_certificate` does"
  - "`engine/src/universal_string.rs`, `readable`: after its refusal walk of the file's octets, puts the names in order in the copy it re-tags; `readable` and `Kind` are seen by the tests"
  - "`engine/src/trust.rs`, `IssuingPoint::of`, `LoadedCrl::load` (the authorityKeyIdentifier), `malformed_extension` and `subject_alt_name_decodes`: decode through `extension_value`"
  - "`engine/src/trust/listed_points.rs`, `CertificateScope::alternatives` and `ListedPoints::of`, and `engine/src/retrieval.rs`, `listed_points`: decode through `extension`"
  - "`engine/src/trust/crosscheck.rs`: its issuingDistributionPoints, cRLDistributionPoints and issuerAltName likewise, as the source scan covers it and debug tests run it"
  - "`engine/src/lib.rs`: the module, and the fuzzing-only `fuzz_order_names`; `engine/Cargo.toml` and `docs/architecture.md`: the `fuzzing` feature's exports"
  - "`fuzz/fuzz_targets/order_names.rs` (new), `fuzz/Cargo.toml`, `fuzz/targets.txt` and `docs/fuzzing.md`: the target"
  - "`engine/src/tests/set_order.rs` (new): the figures and the unit tests under `done_when`"
  - "`engine/src/tests.rs`: the test module; `engine/src/tests/failure_certificates.rs`, `compressed_msix`: seen by it"
  - "`engine/src/tests/certificate_oids.rs`: the source scan `a_name_or_its_extension_is_decoded_only_in_order`"
  - "`engine/src/trust/rssig_crl/tests.rs`: the test that the CRL reader is given the file's octets"
  - "`docs/verification-budgets.md`: one sentence, that the attributes of an RDN are put in order before `der` sorts them"
  - "`tests/repository/foreign-names.txt`: `der_sort` goes with the entry that named it"
  - "`TODO.md`: LIMIT-T051 goes, PATH-T072, CMS-T016 and TEST-T057 are opened, each with its line in `milestones/0.4.0.txt`"
already_done: []
must_not_change:
  - "any verdict, code, message (the octet a DER error names included), detail, JSON, log line or charge"
  - "a certificate, CRL or name whose RDN is not in DER order is read as before, and one whose RDN repeats an attribute is refused as before"
  - "the octets a signature, a hash, a digest or a report is made of: those of the file, never the ordered copy (PATH-031, PATH-032, CRL-065)"
  - "the octets of an extension as a report or a re-encoding writes them, and of a SET inside a value that is no RDN (an attribute's value, an otherName), which are compared as written"
  - "which names match (PATH-037, CRL-041, TSA-006)"
  - "the check in `engine/src/trust/rssig_crl.rs`, `read`: a CRL without nextUpdate is judged only if it encodes to exactly the file's octets (CRL-056). Given the ordered copy, one whose issuer is out of order would pass, which accepts more"
  - "which value a refused name is refused for, and its octet: the first the file holds (PATH-034, PATH-040)"
entries_read: [PATH-013, PATH-031, PATH-032, PATH-034, PATH-037, PATH-040, CRL-010, CRL-041, CRL-056, CRL-065, CMS-003, TSA-006, LIMIT-003, LIMIT-005, LIMIT-006]
entries_changed: []
cases: []
done_when:
  - "`set_order_figures` meets each bound under \"The bound\": in order at most 1.5 times today's time, or 100 ms more; out of order at most 2 times today's time in order, or 100 ms more; at most 1 s for each row of at most 116,400 members and 35 s for any; and at most today's peak in order with one copy of the encoding that holds the name, 16 octets for each member and 2 MB"
  - "`x509_cert_is_handed_every_rdn_in_order` fails without the change: for each of the four kinds and the six extensions, with an RDN of 16,500 members, of one length and of many, reversed and shuffled, what is handed to x509-cert has each RDN in DER order. No case can show it, as only the time differs"
  - "`an_rdn_is_put_in_order_whatever_follows_it` fails without the change: the same with a later field that does not decode, octets after the end, more than 16,384 elements, and context-specific fields `der` passes over or refuses only once it has read them"
  - "`what_is_put_in_order_decodes_as_what_was_written`: in every order of their members, attributes that differ in each way `der` orders by, one repeated, one that does not decode and a value that holds a SET, and every committed certificate and CRL of at most 8 KiB, give x509-cert the same value or the same error, its position included, and each RDN it is given is in the order of its attributes' octets, and a Name it is given is what `der` writes of it, which hold the sort key: `der` would sort any other order again, in quadratic time, and give the same value; a UniversalString beside an RDN out of order is read; the first value refused is the file's first; a repeated attribute is refused"
  - "`a_name_in_order_is_not_copied`: an encoding with every RDN in order is handed on borrowed"
  - "`a_name_or_its_extension_is_decoded_only_in_order`, the source scan, fails when production code calls x509-cert's decoder of a name or of one of the six extensions outside the two modules, by the type's name or as a type argument, on any line and nested in another type's; a type `rustc` infers, an alias and a set built from members (`SetOfVec::try_from`, `insert`) escape it (TEST-T057)"
  - "`a_crl_without_next_update_whose_issuer_is_out_of_order_is_not_judged` fails when the CRL reader is given the ordered copy"
  - "the fuzz target `order_names` is listed, and `fuzz/check.sh` passes"
  - "`make verdict-report` moves no case"
  - "`cargo test --locked` passes"
ask_first: none
depends_on: []
touches: [LIMIT-T027, LIMIT-T050, LIMIT-T054]
review: "opus: it changes the octets every certificate, CRL and name is decoded from"
milestone: "0.4.0"
checked_against: 04bddc2 2026-12-23
open_points:
  - "LIMIT-T054 rewrites `IssuingPoint::of`, which decodes through `extension_value` now"
  - "the figures are of a release test build, with the comparison with webpki's path builder and without the revocation cross-check, on a machine other jobs shared; a product build was not measured"
  - "what the widest inputs took out of order before the change is computed from the narrower ones, not run"
  - "the widest inputs are what the counters LIMIT-T027 removes let through; the change is near linear, so a wider one costs in proportion"
```

## The cause

`der` 0.7.10 sorts the members of a SET OF by insertion as it decodes them
(`der_sort`, `src/asn1/set_of.rs`), and encodes the headers of two members for
each comparison. x509-cert's `RelativeDistinguishedName` is such a set.
Confirmed on 2026-12-23 on the octets of one RDN of 48,000 attributes in
reverse, 432 KB (the first three rows below):

- decoded as a Name, 65.4 s, and 19 ms for the same in order;
- decoded with the SET's tag changed to a SEQUENCE's, so that `der` reads the
  same members and sorts nothing, 8 ms;
- those decoded members handed to `SetOfVec::try_from`, which only sorts,
  67.2 s.

der 0.8.0 sorts the same way (`der_sort`, read in its published source), so an
upgrade is no fix.

## Where rssig decodes a SET OF

Every SET OF that `der` decodes for rssig is an RDN. x509-cert has two more, the
values of an `Attribute` and a request's attributes, and rssig decodes
neither. The attributes of a SignerInfo, their values, the digest algorithms, the
certificates and the signers of a SignedData are read by rssig's own reader
(`engine/src/der.rs`, `engine/src/parse/cms.rs`, `engine/src/parse/signer.rs`),
which sorts nothing; so do the path builder and the CRL reader, which read
names as octets.

| Name | Decoded by | Reached from | Bounded before it is decoded by |
|---|---|---|---|
| A certificate's issuer and subject | `decode_certificate` | each certificate of a SignedData, its timestamps' and nested signatures' included, used by a path or not, in every format, trusted, integrity only and `parse`; each root loaded; a bundle's signer again (`binding_digest`) | the file: 16 MiB (RDP), a signature of 4 MiB once expanded (MSIX/AppX), 16 MiB of base64 (scripts), else what `decoded_bytes` lets through, 25 MB of trusted verification and 41 MB of integrity only (64 MiB, `cms_bytes`, for a file then refused); 8 MiB for a root's file |
| The same, prepared to be compared | `name_from_der` (`CanonicalName`) | each name of a path's certificates and of its candidates, a CRL's issuer, a timestamp's `tsa` | 65,535 octets for a certificate the path builder reads; the others as above |
| A CRL's issuer | `decode_crl`, `name_from_der` | each CRL loaded, given or fetched, and the issuer a fetched body that did not load claims | 8 MiB |
| A timestamp's `tsa` | `decode_general_name`, `name_from_der` | an RFC 3161 token, integrity only too | as a certificate of the file |
| subjectAltName | `malformed_extension`, `subject_alt_name_decodes` | a path's certificate; a TSA's, integrity only too | 65,535 octets; as a certificate of the file |
| issuerAltName | `CertificateScope::alternatives` | a path's certificate beside a CRL with an issuingDistributionPoint | 65,535 octets |
| nameConstraints, authorityKeyIdentifier | `malformed_extension` | a path's certificate | 65,535 octets |
| cRLDistributionPoints: a point's full name, its relative name, its cRLIssuer | `malformed_extension`, `ListedPoints::of`, `listed_points` in `engine/src/retrieval.rs` | a path's certificate, twice beside a CRL with an issuingDistributionPoint, once more to fetch | 65,535 octets |
| A CRL's issuingDistributionPoint, both forms, and authorityKeyIdentifier | `IssuingPoint::of`, `LoadedCrl::load` | a CRL that may apply to a path | 8 MiB |

No counter holds the sort: `decoded_bytes` is charged by octets. A file that is
refused spends it too: `der` sorts an RDN before it reads what follows, so a
certificate that does not decode after its issuer costs as much (a row
below). Of the format's bounds, an MSIX/AppX signature's is on the expanded
octets, so a file of 1.1 MB holds 465,000 members.

Nothing that encodes sorts: `der` writes a set as it holds it, and rssig builds a
set from members only for an MSIX/AppX manifest's Publisher, one attribute to
each RDN (`publisher_name`). rssig's own sorts of an RDN's attributes, to
compare names (`sorted_keys`, `canonical` in `engine/src/appx.rs`), are the
standard library's, n log n.

## What the references do

Read at OpenSSL 3a3f1356 and Bouncy Castle e03fee0b (a sparse checkout with
`core`, `pkix` and `prov`; every file cited is there).

- **Neither sorts as it decodes, and both read a set in any order.** OpenSSL
  pushes each member as it comes (`crypto/asn1/tasn_dec.c:662-692`). Bouncy
  Castle keeps the members in the order read (`ASN1InputStream.java:215-216`: a set
  read is a `DLSet`, whose constructors, `DLSet.java:70-96`, do not sort).
- **Both sort to compare names, in n log n.** OpenSSL encodes each member once
  and calls `qsort` (`crypto/asn1/tasn_enc.c:432-453`), for every name it
  decodes (`x509_name_canon`, `crypto/x509/x_name.c:316-401`). Bouncy Castle did
  sort by insertion and stopped for this reason: `ASN1Set.java:473-506` encodes
  each member once and calls `Arrays.sort`, and its comment says that a large
  SET in descending order "took seconds to minutes of CPU to re-encode"
  (fc6d1191d8, 2026-07-29).
- **OpenSSL bounds a name** to 1 MiB (`X509_NAME_MAX`, `x_name.c:24`, `:163`:
  a longer one does not decode). Bouncy Castle has no bound on a name or on a
  set's members. Within OpenSSL's bound the sort by insertion takes over six minutes
  (116,400 members), so the bound cannot be the fix. OpenSSL 3.0.13
  (`openssl x509 -noout -serial`) reads a certificate of a name of that
  length, 87,300 longer attributes reversed, in 0.16 s: background, from scratch files, that no bound here rests on.
- **Both keep a repeated attribute**, which `der`, and so rssig, refuses
  (`SetDuplicate`). OpenSSL 3.0.13 reads such a certificate. Reading one would
  accept more, so it is no part of this task (PATH-T072 records it).

## The fix

rssig puts the members of each RDN in order itself before `der` reads them, as
Bouncy Castle came to. `der`'s sort then finds nothing to move and compares each
member with the one before it. Only the copy handed to the decoder is changed:

- **It is the same value.** `der` compares two attributes by their tag, their
  length and then their type and value, each likewise, which is the order of
  their encodings' octets, as it reads only minimal lengths. So the order rssig
  gives is the one `der` would, and what is decoded is equal.
- **It is the same error.** An RDN is put in order only when x509-cert decodes
  each of its members; otherwise it stays as written and `der` fails at the
  member it failed at, before it sorts. The lengths do not move, so no later
  position does. A repeated attribute stays repeated.
- **What follows does not matter, nor what stands between.** `der` sorts an RDN
  before it reads what comes next, so the walk takes one element after another
  and stops only where one is not whole, unlike `names`, which gives up on a
  certificate whose later field is malformed. It has no count limit, unlike
  `Node::children` (16,384), as `der` has none. `der` passes over any
  context-specific field of a lower number than the one it wants, as often as
  there is one (`ContextSpecific::decode_with`), and reads a field not marked
  constructed before it refuses it, so an authorityKeyIdentifier written `[0] [0]
  [1]` decodes: the walk knows a field by its number, wherever it stands.
- **What is refused is refused for the same value.** The walk that refuses a
  value that is no Unicode text, or the placeholder, reads the file's octets
  before anything is put in order.
- **The octets of the file stay the ones used.** `DecodedCertificate` keeps the
  octets it was given (`Held`), which the path builder verifies (PATH-032), the
  reports and hashes write (PATH-031) and the budget charges. A CRL's signature is
  verified over `signed` and its digest taken of `bytes`, both cut from the file
  (`LoadedCrl::load`), and the CRL reader reads those too, and compares them with the
  CRL encoded again (CRL-056). An extension's value in
  the decoded certificate is the file's: the ordered copy of it lives only while
  it is decoded. Where rssig uses an encoding made again from the decoded value
  (`name_der`, `certificate_der`: CMS-003's lookup, PATH-032's copies) it is sorted
  already today, by `der`, and stays the same octets.

Weighed and not taken:

- **rssig's own decoding of names:** it would replace x509-cert's `Name` in the
  reports, the comparisons and the public `CertificateChoice::x509()`, and every
  refusal of `der`'s would have to be copied. More change for the same result.
- **A cap on a name's octets or an RDN's members:** OpenSSL's, 1 MiB, leaves
  minutes; one low enough to stop the sort (7,200 members already take
  1.3 s for each decoding) is no reference's, and would refuse files that verify
  today. With the sort gone, a wide name costs what a long one does.

It accepts and rejects what rssig does today; no case moves.

## The bound

Stated on 2026-12-23, before the fix was written or measured, and restated the
same day, still before it, after the scope check: the inputs first measured had
members of 12 octets, where 9 decode, and the first bound compared only with
what the change itself takes in order. The memory bound's wording was
corrected after the figures were known, at the independent judge's word: the
copy is of the whole certificate, CRL or extension value, not of the name
alone. In the measured rows the two differ by a few hundred octets, or by the
other name where one certificate holds two (about 216 KB in the rows of a
PE's issuer and subject), so no figure's verdict rests on it. All of it is of `set_order_figures`,
whose rows are the worst input found of each kind, with their members reversed
(the worst for a sort by insertion) and shuffled (as a sort may find a reversed
run at once). Times are of the processor, as other jobs share the machine.
"Today" is the code before the change, measured on the same machine with the
same test. The two rows that call `der` alone show the cause and are outside
the bound.

- **In order, at most 1.5 times today's time, or 100 ms more where that is
  larger.** Nearly every name is in order, and pays for the check of it: one
  more reading of octets `der` then decodes into many times as many.
- **Out of order, at most 2 times today's time for the same row in order, or
  100 ms more where that is larger.** Those octets in order are accepted today,
  so an order that costs no more than that again gives an attacker nothing. The
  100 ms are the noise of a shared machine on rows of a few milliseconds.
- **At most 1 s for each row of at most 116,400 members**, a name of OpenSSL's
  longest, and **at most 35 s for any row**, about the half a minute the owner was
  told the worst file takes after LIMIT-T027.
- **Memory: at most today's peak for the same row in order, and one copy of the
  whole certificate, CRL or extension value that holds the name, and 16 octets
  for each member**, with 2 MB of noise: the copy and one list of the members,
  neither of which grows by doubling. For
  the widest inputs that is about 465 MB for the RDP file, 911 MB for the PE of
  25 MB, 1,429 MB for the one of 41 MB verified for integrity only, 227 and 315 MB for
  the CRL by its issuer and by its issuingDistributionPoint, and 157 MB for the
  MSIX. What is held decoded is LIMIT-T049's.

## The figures

`cargo test --release --locked -p rssig-engine --lib set_order_figures -- --ignored --nocapture`
builds the inputs and prints them; each row is a process of its own, and its peak
that process's whole. On 2026-12-23, on four cores shared with other jobs (load
average 4 to 8); a time is that of the processor, told in steps of about 4 ms. In
order each is the median of four runs, today's and the change's in turn; out of
order, of one. An attribute is 9 octets, the fewest that decode: a type of three
octets and an empty value. "Today" is the same test with the two calls that put
an RDN in order taken out (in `readable` and `extension_value`), or before they were
written. "Octets" are the file's, or the CRL's, root's or name's where the row is
of that.
A peak is in MiB, written MB; the sizes of files in the text are decimal. The
row of mixed lengths (attributes of 9 to 69 octets) was added at the independent
judge's word and measured after LIMIT-T049 merged, three runs of each order after
the change; the others were measured before it, and the independent judge's
peaks after that merge are the same to within 1 MB.

| Input | Members | Octets | In order, today | after | Reversed, today | after | Shuffled, today | after | Peak, today | after |
|---|---|---|---|---|---|---|---|---|---|---|
| a Name alone | 48,000 | 432,010 | 19 ms | 16 ms | 65.4 s | 20 ms | 31.9 s | 24 ms | 12 MB | 13 MB |
| its members as a SEQUENCE OF (outside the bound) | 48,000 | 432,005 | 8 ms | 6 ms | 8 ms | 8 ms | 12 ms | 4 ms | 12 MB | 12 MB |
| those, `SetOfVec::try_from` (outside the bound) | 48,000 | 432,005 | 8 ms | 6 ms | 67.2 s | 72.9 s | 35.3 s | 29.7 s | 15 MB | 15 MB |
| a Name of OpenSSL's 1 MiB | 116,400 | 1,047,610 | 40 ms | 38 ms | 382.5 s | 52 ms | 181.9 s | 60 ms | 19 MB | 20 MB |
| RDP, a spare certificate's issuer | 24,000 | 290,142 | 68 ms | 71 ms | 17.0 s | 72 ms | 7.28 s | 83 ms | 16 MB | 17 MB |
| RDP, a spare certificate's issuer | 48,000 | 578,142 | 137 ms | 137 ms | 58.1 s | 150 ms | 28.8 s | 220 ms | 24 MB | 24 MB |
| PE, a spare certificate's issuer | 24,000 | 218,584 | 63 ms | 71 ms | 14.2 s | 109 ms | 7.23 s | 82 ms | 16 MB | 17 MB |
| PE, the same, whose next field does not decode | 24,000 | 218,552 | 8 ms | 8 ms | 14.4 s | 9 ms | 7.12 s | 14 ms | 12 MB | 12 MB |
| PE, its issuer and subject | 24,000 | 434,560 | 130 ms | 139 ms | 30.1 s | 216 ms | 14.1 s | 139 ms | 24 MB | 24 MB |
| PE, its issuer and subject, integrity only | 24,000 | 434,560 | 122 ms | 124 ms | 29.1 s | 147 ms | 14.5 s | 156 ms | 23 MB | 24 MB |
| PE, a spare issuer, `parse` | 21,000 | 191,584 | 55 ms | 56 ms | 11.7 s | 88 ms | 5.78 s | 88 ms | 15 MB | 15 MB |
| PE, the issuer its path goes through | 7,200 | 196,560 | 86 ms | 90 ms | 5.28 s | 89 ms | 2.62 s | 93 ms | 17 MB | 18 MB |
| PE, a spare issuer, mixed lengths | 16,000 | 626,520 | 68 ms | 80 ms | 4.01 s | 84 ms | 2.03 s | 72 ms | 20 MB | 20 MB |
| a configured root's subject | 24,000 | 216,345 | 13 ms | 11 ms | 14.6 s | 16 ms | 7.53 s | 15 ms | 11 MB | 11 MB |
| a CRL's issuer | 24,000 | 216,171 | 39 ms | 41 ms | 31.9 s | 40 ms | 15.1 s | 46 ms | 14 MB | 14 MB |
| a CRL's issuing point | 24,000 | 216,239 | 28 ms | 28 ms | 14.7 s | 30 ms | 8.54 s | 28 ms | 16 MB | 17 MB |
| a CRL's issuing point, relative | 24,000 | 216,226 | 27 ms | 29 ms | 15.9 s | 29 ms | 7.86 s | 31 ms | 16 MB | 17 MB |
| a CRL's authority key's issuer | 24,000 | 216,237 | 28 ms | 31 ms | 16.0 s | 28 ms | 7.43 s | 32 ms | 16 MB | 17 MB |
| a signer's subjectAltName | 7,200 | 67,016 | 4 ms | 7 ms | 1.26 s | 4 ms | 628 ms | 12 ms | 10 MB | 11 MB |
| a signer's issuerAltName | 7,200 | 67,016 | 12 ms | 8 ms | 1.26 s | 11 ms | 658 ms | 13 ms | 12 MB | 12 MB |
| a signer's nameConstraints | 7,200 | 67,024 | 4 ms | 6 ms | 1.33 s | 4 ms | 643 ms | 4 ms | 11 MB | 11 MB |
| a signer's distribution point | 7,200 | 67,024 | 14 ms | 14 ms | 2.79 s | 16 ms | 1.38 s | 16 ms | 12 MB | 12 MB |
| a signer's distribution point, its cRLIssuer | 7,200 | 67,040 | 14 ms | 14 ms | 2.70 s | 15 ms | 1.39 s | 12 ms | 12 MB | 12 MB |
| a signer's distribution point, relative | 7,200 | 67,016 | 12 ms | 12 ms | 2.64 s | 12 ms | 1.30 s | 12 ms | 12 MB | 12 MB |
| a signer's authority key's issuer | 7,200 | 66,992 | 4 ms | 6 ms | 1.30 s | 8 ms | 627 ms | 8 ms | 11 MB | 11 MB |
| a token's tsa, in its signer's names | 7,200 | 133,016 | 14 ms | 15 ms | 5.09 s | 16 ms | 2.69 s | 16 ms | 11 MB | 11 MB |
| a token's tsa, in its signer's names, integrity only | 24,000 | 435,432 | 32 ms | 32 ms | 43.4 s | 44 ms | 21.8 s | 44 ms | 15 MB | 15 MB |
| MSIX, a spare certificate's issuer | 24,000 | 59,785 | 68 ms | 68 ms | 14.7 s | 72 ms | 7.70 s | 76 ms | 17 MB | 17 MB |
| RDP, the widest spare issuer | 1,386,000 | 16,634,142 | 4.63 s | 4.46 s | not run | 4.15 s | not run | 6.03 s | 428 MB | 429 MB |
| PE, the widest spare issuer | 2,800,000 | 25,202,592 | 8.04 s | 8.43 s | not run | 8.58 s | not run | 10.4 s | 840 MB | 840 MB |
| PE, the widest spare issuer, integrity only | 4,530,000 | 40,772,592 | 12.7 s | 12.6 s | not run | 16.0 s | not run | 16.1 s | 1,314 MB | 1,314 MB |
| a CRL's widest issuer | 930,000 | 8,370,172 | 1.47 s | 1.52 s | not run | 1.77 s | not run | 2.04 s | 202 MB | 202 MB |
| a CRL's widest issuing point | 930,000 | 8,370,241 | 990 ms | 1.09 s | not run | 1.19 s | not run | 1.39 s | 290 MB | 290 MB |
| MSIX, the widest spare issuer | 465,000 | 1,105,975 | 1.29 s | 1.34 s | not run | 1.43 s | not run | 1.55 s | 144 MB | 145 MB |

The root's subject row is refused as an unsupported anchor once decoded; the
nameConstraints and CRL rows load or decode and then fail verification; the
certificate whose next field does not decode is refused; the first four rows and
`parse` decode; every other row verifies.

Every bound is met:

| Bound | Worst found |
|---|---|
| in order, 1.5 times today's or 100 ms more | 1.1 times where today's is over 100 ms; 12 ms more under it |
| out of order, 2 times today's in order or 100 ms more | 1.41 times for the widest inputs, 86 ms more for the others |
| 1 s for a row of at most 116,400 members | 220 ms |
| 35 s for any row | 16.1 s |
| today's peak, one copy of the encoding, 16 octets for each member and 2 MB | 1,314 of 1,424 MB; the widest inputs' peak did not move by more than 1 MB, as the copy is gone before the reports are built |

Out of order, today's widest inputs are computed from the rows of 24,000
members, by the square of the count: about 16 hours for the RDP file, 54
hours for the PE, 143 for the one of integrity only, 6 to 13 hours for a CRL and 92 minutes for the MSIX of 1.1 MB.
The coordinating session reports a second measurement, not made here: an MSIX of
569 KB with 12 spare certificates, each with one RDN of 20,000 attributes in
reverse, verified in 210 s.
