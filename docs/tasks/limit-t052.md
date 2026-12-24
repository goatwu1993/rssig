# LIMIT-T052 fix: Charge a report for each nested signature set aside whole

Record of **LIMIT-T052**, finished in PR #371.

## Task scope

```yaml
outcome: >-
  Under `--signatures any`, each nested signature set aside whole (one that
  does not parse, or one of several SignerInfos) takes one of the 64
  `reports`, as every other signature examined does, so that a verification
  sets aside at most 63 of them once LIMIT-T027 leaves only `reports`; before, only
  `cms_objects` bounded them, which LIMIT-T027 removes.
changelog: >-
  Under `--signatures any`, a nested signature that does not parse or that
  holds several SignerInfos now counts toward the 64 signatures and timestamps
  of a file, as every other signature does. A file that verified, with one or
  more such signatures and a PKCS#9 countersignature, and whose signatures and
  timestamps are more than 64 together, is now refused:
  `resource_limit_exceeded` with `details.resource` `reports`, or its primary's
  own failure when the primary failed and no nested signature had verified
  before the 65th.
changes:
  - "`engine/src/verify/authenticode.rs`, `verify_signature`: the two arms that record a failure before any charge (`SignedData::parse` or its framing fails; more than one SignerInfo) go through one new function, which charges one report when `any` will set the failure aside (nested, typed, `own_failure`), fails the walk with the refusal if there is one, as the arm of a failed integrity check does, and else records the failure as today. It charges `reports` alone, no `report_certificates`: the outcome lists no certificate"
  - "`engine/src/verify/budget.rs`: the comment of `Budget::report`: a signature examined takes one, whatever is kept of it, and those set aside whole are charged for no certificate"
  - "`engine/src/tests/set_aside_figures.rs` (new): the ignored test that builds the inputs and prints the figures below, `a_signature_set_aside_whole_has_an_outcome_of_bounded_size` and `signatures_set_aside_whole_without_a_countersignature_meet_cms_objects_first`"
  - "`engine/src/tests.rs`: the line that names the module, and `timestamped_with`, the builder of timestamped signatures given more nested values; `engine/src/tests/bundle_report_figures.rs` and `engine/src/tests/signature_policy.rs`: helpers made visible to it; `bundle_report_figures` also counts its peak from the start of the verification, as LIMIT-T027 measures with it again, and `engine/src/tests/generated_fixtures.rs`, `only_write_files_writes_fixtures`, lists that write to `/proc` and the file `set_aside_figures` hands to the process that verifies it"
  - "`engine/tests/logging.rs`, `a_malformed_nested_signature_set_aside_under_any_is_logged`: also a nested SignedData of two SignerInfos"
  - "`engine/src/tests/signature_policy.rs`: `set_aside_multi_signer_envelopes_are_bounded_by_cms_objects` becomes `signatures_set_aside_whole_are_charged_to_the_reports_budget`, beside three more tests of the charge under `done_when`; the bundle's is in `engine/src/tests/set_aside_figures.rs`"
  - "`tests/cases.json`, `tests/fixtures/manifest.json` and four new fixtures, written by the generator in `engine/src/tests.rs`: the cases below; `tests/cli/budgets.rs`: their named test"
  - "`docs/limit.md`, LIMIT-003: the rule, which says these are charged no report, and which then counts signatures and timestamps examined, not what is built of them; its Sources, the reason: it rejects more, osslsigncode, jsign and relic have no count of nested signatures to follow, and a counter of its own would be one more figure of rssig's and would let a file hold 63 of these beside 64 others; its tests and its Note; `docs/cms.md`, CMS-017: the name of its unit test; `docs/verification-budgets.md`, the `reports` row, the paragraph on reservations (the same exception to \"consumed before work\") and the paragraph on the fixtures at the allowance (the two new files of 64); `docs/glossary.md`: what set aside whole means"
  - "`docs/tasks/limit-t049.md`: a dated correction of the costliest file it names and of its 40 times; `docs/verification-budgets.md` and `docs/tasks/limit-t027.md`, where they state the ratio: the exception"
  - "`TODO.md`, `milestones/0.4.0.txt` and `docs/tasks/limit-t056.md` (new): LIMIT-T056, opened here for that ratio, which LIMIT-T027 then waits for, as `docs/tasks/limit-t027.md` and `docs/tasks/limit-t043.md` say too"
  - "`docs/library.md`: a migration note; `CHANGELOG.md`: the line"
  - "`docs/tasks/limit-t027.md`, row 4n: done, and under What the removal costs, what the certificates of signatures set aside whole cost once `certificates` and `cms_bytes` go, and how the figures count their peaks; `TODO.md`: this entry removed, and LIMIT-T027 no longer waits for it; `docs/tasks/limit-t043.md`, \"The limits work\": the same"
must_not_change:
  - "nothing refused today is accepted: the charge only adds a refusal"
  - "a file without a PKCS#9 countersignature, or without a nested signature set aside whole, has the verdict, the error and the JSON it has today, the counter a refusal names included: its `cms_objects` run out no later than its reports"
  - "what an outcome or an error carries, and the order of outcomes (POLICY-003, POLICY-004)"
  - "under `all`, a nested signature that does not parse or holds several SignerInfos is the file's error and is charged nothing, as today; a primary that does not parse or holds several SignerInfos fails the file under both policies, uncharged"
  - "which failures `any` sets aside (POLICY-001, POLICY-002, CMS-010, CMS-017)"
  - "the allowances of the budget, and what is charged to the other counters"
  - "an RDP result: an RDP signature has no nested signature"
entries_read: [POLICY-001, POLICY-002, POLICY-003, POLICY-004, CMS-009, CMS-010, CMS-017, LIMIT-003, LIMIT-004, LIMIT-007, APPX-001, TSA-004]
entries_changed: [LIMIT-003, CMS-017]
cases:
  - "`limit-003-any-62-unparsable-nested-signatures-beside-a-countersigned-one-verify`, new, on `limit-set-aside-unparsable-62.exe`, verifies: a PE signature with a PKCS#9 countersignature (two of the 64) and 62 nested signatures of two octets"
  - "`limit-003-any-63-unparsable-nested-signatures-beside-a-countersigned-one-are-refused`, new, on `limit-set-aside-unparsable-63.exe`: `resource_limit_exceeded`, `reports`, `used` 64; it verifies today"
  - "`limit-003-any-62-two-signer-nested-signatures-beside-a-countersigned-one-verify` and `limit-003-any-63-two-signer-nested-signatures-beside-a-countersigned-one-are-refused`, new, on `limit-set-aside-two-signers-62.exe` and `limit-set-aside-two-signers-63.exe`: the same pair with nested SignedData of two empty SignerInfos (CMS-017), 37 octets each, so each file is a few KiB, far under the 128 KiB of a fuzz seed"
  - "no existing case moves: seven fixtures hold a nested signature that `any` sets aside whole, each holds one, and each takes two or three of the 64 with the charge"
done_when:
  - "the two refused cases and their named test fail without the change (the file verifies) and pass with it; the two that verify pass with both"
  - "a unit test holds that, with `cms_objects` out of reach, each of the two kinds takes one report: two of either beside a primary verify with three and are refused `reports` with two. It fails without the change. No case can show it while `cms_objects` refuses first"
  - "two unit tests, `cms_objects` out of reach, fail without the change: a bundle and its packages share the count, and a refusal after a failed primary is reported as POLICY-004 says, the primary's failure with the refusal as the last outcome"
  - "a unit test passes before and after the change: under `all`, with one report in all, a nested signature of either kind is still the file's `malformed_cms`"
  - "`a_primary_that_fails_whole_is_charged_nothing` passes before and after the change, and fails if the new function charges a primary: with no report at all, a primary that does not parse or holds several SignerInfos fails the file with its own error under both policies"
  - "`signatures_set_aside_whole_without_a_countersignature_meet_cms_objects_first`, at the default budget, passes before and after the change: for both kinds, without a timestamp 63 verify and 64 are refused, with an RFC 3161 token on the primary 62 and 63, each refusal by `cms_objects`, `used` 64. LIMIT-T027 changes the counter it names"
  - "`a_signature_set_aside_whole_has_an_outcome_of_bounded_size` passes before and after the change: one outcome is at most 1 KiB of JSON and 8 octets for each octet of its nested signature, for each kind measured but those of certificates (`LongName` included), which no outcome holds, and for each failure found by setting each octet of a good nested signature to each of 18 values; with `--nocapture` it prints the longest, 675 octets"
  - "`set_aside_figures`, run with the command below in a release build with only `reports` left: each row of more than 63 nested signatures is refused, `reports`, or fails with its primary's failure, and it and each row of 63 of a kind of at most 165 octets takes at most 0.5 s of processor time, 16 MiB above what the process held before the verification, the file included, and 64 KiB of JSON"
  - "its rows of few signatures of many octets set aside whole (`LongAlgorithm`, `Certificates` and `DenseCertificates` in a PE and in a package, and `LongName` in a PE only, as a package's signatures expand to 4 MiB at most, APPX-001, and cost less), whether the file verifies or fails, take at most 0.4 s of processor time for each MiB of the nested signatures as they expand, 16 MiB and 40 times the octets of the largest nested signature above what the process held before, and 64 KiB and 8 octets of JSON for each octet of the nested signatures. The rows of `LongName` in a signature that verifies (`VerifyingPe`) set nothing aside: they are for comparison, and this task does not bound them"
  - "`a_malformed_nested_signature_set_aside_under_any_is_logged` passes before and after the change, for both kinds, and fails if the new function writes no record"
  - "`make verdict-report` lists no change but, if at all, the new refused cases"
  - "the tests of what changed pass, and CI's checks of the head are green"
ask_first: none
depends_on: []
touches: [LIMIT-T025, LIMIT-T027, LIMIT-T031, LIMIT-T043, LIMIT-T053, LIMIT-T056]
review: "opus: it changes what the verifier charges and refuses"
risk: "high: it changes product code, cases and fixtures"
milestone: "0.4.0"
checked_against: 17bd1df 2026-12-23
open_points:
  - "the redesign of the JSON result and the report types under LIMIT-T043 changes what an outcome holds, so the 1 KiB and 8 octets are of today's outcome; the count does not depend on it"
  - "that no small nested signature has a longer outcome than 675 octets rests on the search `a_signature_set_aside_whole_has_an_outcome_of_bounded_size` makes, not on a proof; the 1 KiB leaves half as much again"
```

"Today", here and below, is main at 17bd1df, before this task's change.

## What is charged today

A signature that `any` sets aside is charged a report when its SignerInfo was
reached: `verify_signer` charges it before anything else, and `verify_signature`
charges a failed integrity check (a digest mismatch, a weak or unsupported
content digest). The two failures found before that are charged none, and each
leaves an outcome of its own:

| Failure of a nested signature under `any` | `cms_objects` | `reports` |
|---|---|---|
| the envelope is not framed or does not parse, a version other than 1, no SignerInfo and an unknown digest algorithm among them | 1 | **none** |
| two to 64 SignerInfos (CMS-017) | 1 | **none** |
| the integrity check, typed | 1 | 1 |
| anything in `verify_signer`: signature, timestamp, path, revocation | 1, and 1 for an RFC 3161 token | 1, and 1 for a timestamp whose signature is checked |
| untyped, a container's code, an exhausted counter, depth nine | fatal | fatal |

A primary with either of the first two failures fails the file under both
policies. An RFC 3161 token takes a CMS object and a report; a PKCS#9
countersignature takes a report and no CMS object.

So today a verification, a bundle's packages included, sets aside at most 63
whole: `cms_objects` is 64 and one is a signature that carries them. With only
`reports` left nothing counts them. A signature holds one nested-signature
attribute (CMS-009) of at most 16,384 values (`Node::children`), and each of the
64 signatures that `reports` allows, at any depth to eight or in any package of
a bundle, may hold as many: 64 x 16,384, less the 63 that are nested
themselves, is 1,048,513 in one file.

## The figures

Printed on 2026-12-23 with this task's test, without the charge (the call of `Budget::report` in
`failed_whole` taken out for the run; everything else is main at 0965a48), by

`(ulimit -v 9000000; cargo test --release --locked -p rssig-engine --features retrieval --lib set_aside_figures -- --ignored --nocapture)`

`RSSIG_FIGURE_ONLY=<text>` before `cargo` prints only the rows whose input
contains the text, such as `RSSIG_FIGURE_ONLY="TwoSigners, file: Pe"`. Each row
is a process of its own, one at a time, on a shared machine of four cores and
16 GB at a load average of about 1. MB and KB are MiB and KiB; time is
processor time, which was within 0.7 s of the elapsed time in every row, and runs
differed by up to 40 in 100. The peak is of the whole process, counted
from the start of the verification
(`/proc/self/clear_refs`), with what it held then, the file included, in
brackets. The file is built by another process and read from the temporary
directory, so what building it freed is not there for the verification to use
again unseen: in one process that hid up to 10 MB of these rows and hundreds of
a file of 32 MB. Policy `any`, integrity-only, since none of these signatures reaches a
path. Only `reports` left means every other counter out of reach (`budget`,
`engine/src/tests/bundle_report_figures.rs`).

PE and MSIX/AppX, packages and bundles, were measured. The other formats need no
row: every container goes through `verify_container_budget` to `verify_signature`,
neither of the two arms reads the container, and what differs before them is at
most one copy of the signature, which an MSI and a script make to read it
(`Container::signature`, `engine/src/verify/container.rs`). An RDP signature has no
nested signature.

The kinds: **empty**, an empty SEQUENCE, two octets; **algorithm**, a SignedData
of an unknown digest algorithm, 40; **certificate**, a SignedData whose one
certificate does not decode, 39; **two signers**, a SignedData of two empty
SignerInfos, 37, the fewest octets found for CMS-017's failure; **64 signers**, 165.

**With only `reports` left.** Today's budget refuses every file of this table at
its 65th CMS object, but the 165 MB one, which it refuses for `decoded_bytes`,
in at most 0.01 s.

| File | Kind | Size | Set aside | Time | Peak | JSON |
|---|---|---|---|---|---|---|
| PE, one signature | empty | 34 KB | 16,384 | 0.01 s | 19 MB (9) | 5.4 MB |
| the same | certificate | 626 KB | 16,384 | 0.06 s | 23 MB (10) | 8.6 MB |
| the same | two signers | 594 KB | 16,384 | 0.03 s | 32 MB (9) | 7.0 MB |
| PE, 64 signatures | empty | 2.1 MB | 1,048,513 | 1.2 s | 620 MB (11) | 350 MB |
| the same | algorithm | 40 MB | 1,048,513 | 3.5 s | 1,378 MB (49) | 383 MB |
| the same | certificate | 39 MB | 1,048,513 | 3.4 s | 871 MB (48) | **558 MB** |
| the same | two signers | 37 MB | 1,048,513 | 2.8 s | 1,423 MB (46) | 453 MB |
| the same | 64 signers | 165 MB | 1,048,513 | 5.3 s | 1,552 MB (174) | 454 MB |
| PE, 64 signatures that all fail | empty | 2.1 MB | 1,048,513 | 3.8 s | 1,147 MB (11) | 350 MB |
| the same | algorithm | 40 MB | 1,048,513 | 6.9 s | 2,625 MB (49) | 383 MB |
| the same | certificate | 39 MB | 1,048,513 | 6.1 s | 1,638 MB (48) | 558 MB |
| the same | two signers | 37 MB | 1,048,513 | 6.0 s | **2,718 MB** (46) | 453 MB |
| the same | 64 signers | 165 MB | 1,048,513 | **9.9 s** | 2,846 MB (174) | 454 MB |
| one MSIX package, 64 signatures | empty | **67 KB** | 1,048,513 | 1.7 s | 620 MB (9) | 350 MB |
| one MSIX package, 7 signatures | algorithm | 21 KB | 101,648 | 0.4 s | 143 MB (9) | 37 MB |
| the same | certificate | 21 KB | 104,252 | 0.4 s | 95 MB (9) | 55 MB |
| the same | two signers | 21 KB | 109,894 | 0.3 s | 158 MB (9) | 47 MB |
| a bundle of 63 packages | empty | 184 KB | 1,032,192 | 1.3 s | 609 MB (9) | 340 MB |
| the same | certificate | 198 KB | 104,202 | 0.3 s | 93 MB (9) | 56 MB |
| the same | two signers | 198 KB | 109,872 | 0.3 s | 155 MB (9) | 48 MB |

A file that fails holds its outcomes twice while its error is made, hence the
greater peak. The 4 MiB of APPX-001 holds a package or a bundle to about 110,000
of the larger kinds, but not the two-octet one. The command line refuses a
result over 8 MiB (LIMIT-007); the library has no such guard.

**63 set aside, the most today**, in a PE or a package of 2.3 to 12 KB, are the
same with either budget: under 2 ms, 10 to 11 MB (9) and at most 0.042 MB of JSON.

**What one costs for its octets**, with only `reports` left. The charge does not change
these rows; those of `LongName` were printed last, with it. Today's budget gives the same for those of an OID and of a name of 32 MB. It
refuses the others that verify, for `certificates`, `cms_bytes` or, the verifying one of
48 MB, `decoded_bytes`.

| Input | Size | Time | Peak | JSON |
|---|---|---|---|---|
| a package, one nested signature whose digest algorithm is an OID of 4 MB | 8 KB | 0.5 s | 62 MB (9) | 24 MB |
| a PE of the same, whose signatures both fail | 4.0 MB | 0.3 s | 62 MB (13) | 24 MB |
| a package, three nested signatures of two signers and 16,000 of the smallest certificates each | 15 KB | 0.2 s | 44 MB (9) | 0.01 MB |
| a PE of 63 of the same | 69 MB | 4.2 s | 110 MB (78) | 0.03 MB |
| the same, whose signatures all fail | 69 MB | 4.6 s | 110 MB (78) | 0.03 MB |
| a package, four nested signatures of two signers and 85 certificates of 12 KB with the slowest names found (`Dense`, [limit-t050.md](limit-t050.md#the-figures)) | 80 KB | 0.4 s | 25 MB (9) | 0.01 MB |
| a PE of 63 of the same | 62 MB | 5.8 s | 83 MB (71) | 0.03 MB |
| the same, whose signatures all fail | 62 MB | 4.2 s | 83 MB (71) | 0.03 MB |
| `LongName`: a PE, one nested signature of two signers and one certificate whose issuer's name is 2,795,869 RDNs of 12 octets, a CN of one letter each | 32 MB | 4.2 s | **1,034 MB** (42) | 0.01 MB |
| the same, whose signatures both fail | 32 MB | 4.0 s | 1,034 MB (42) | 0.001 MB |
| the same certificate, unused, in a signature that verifies; nothing is set aside | 32 MB | 15 s | 1,367 MB (42) | 328 MB |
| `LongName` of 4,194,314 RDNs, just more than a list that doubles has room for | 48 MB | 6.2 s | **1,546 MB** (58) | 0.01 MB |
| the same, whose signatures both fail | 48 MB | 6.2 s | 1,546 MB (58) | 0.001 MB |
| the same certificate, unused, in a signature that verifies | 48 MB | 23 s | 2,045 MB (58) | 492 MB |

The rows of a signature that verifies are for comparison: they hold no nested signature,
and what they cost is not this task's to bound. They pass the 40 times a file's octets that
LIMIT-T049's record states: 1,367 MB, 9 of them held before the file was read, is 42.4 times 32 MB
(the judge's run gave 1,389 MB, 43.4 times counted whole).
Since LIMIT-T056 (2026-12-23) a certificate with a name over 1 MiB is refused, and with it every file of the six rows of
`LongName` above. The kind is now `LongNames`: certificates of two names of 1 MiB each, the longest read, of the same RDNs; its
rows, which keep relation 3 below, are in [limit-t056.md](limit-t056.md#with-the-cap).

An unknown algorithm is written dotted, at most four octets for each, and in
hex, two: 6.0 for each octet, measured. That is below the 20 a certificate
takes (POLICY-003). The certificates of a signature set aside whole are decoded
and dropped before the next is read, so a verification holds those of one at a time
beyond the file, and no outcome holds them. What it adds follows the largest single one:
31.0 times its octets for `LongName` of either size, the most found in a PE (992 MB for 32 MB,
1,488 MB for 48 MB), and 28 times for the smallest certificates there. A package also holds its
signature part as it expands: 35 MB with the smallest certificates, 32 times the 1.1 MB of the
largest signature, of which the part of 3.3 MB is about three.

## The bound

Stated before the fix, for a verification with only `reports` left:

1. **A verification sets aside no more signatures whole than are left of the
   64**: they, the other signatures examined and the timestamps whose signatures
   are checked are at most 64 together, over a bundle and its packages. As a
   signature must hold them, at most 63 are set aside whole. The 65th ends the
   verification, `resource_limit_exceeded`, `reports`.
2. **One outcome is at most 1 KiB of JSON and 8 octets for each octet of its
   nested signature.** Measured: 454 for two signers, 558 for the certificate
   above and 675 for the longest found by changing one octet of a good nested
   signature (`a_signature_set_aside_whole_has_an_outcome_of_bounded_size`), all
   without the octets' part; and 6.0 for each octet.
3. **Reading a signature set aside whole takes at most 0.4 s for each MiB of it, and adds at
   most 16 MiB and 40 times the octets of the largest one.** By this task's own rows the
   worst found take about 0.13 s for each MB and 31.0 times (`LongName`). What a signature
   that verifies costs is LIMIT-T049's and LIMIT-T056's, and this relation does not rest on it.
   The same octets cost no less there, by the rows above: 41.4 times added and three to four
   times as long for `LongName`. Neither is
   the charge's to lower: what the octets of a file cost is LIMIT-T027's, which
   names it under [What the removal costs](limit-t027.md#what-the-removal-costs).

So all of them together are at most 63 KiB of JSON and eight times the octets of
the signatures, whatever a denser input holds: 32 MB of the second in a package or
a bundle, whose signatures expand to 4 MiB together. Of memory, 1,048,577 outcomes
of the costliest kind took 2,718 - 46 MB, 2.6 KB each with the file failing, so 64
take about 0.2 MB. The absolute figures are under `done_when`.

**What changed after the first figures were known.** The scope check of 2026-12-23
found the peaks counted with what building the file took, and the rows of
certificates without a bound of time and memory in a PE. The peaks were counted
again, relation 3 and its line of `done_when` were added, from the figures of
LIMIT-T049 and LIMIT-T050 it names, and the memory above the file was lowered from 64 to
16 MiB, as reading one attribute of 16,384 values takes about 2 MB by arithmetic;
the checker's run with the charge in a copy of the tree had shown 4 at most.
Relation 3 was written down after the `DenseCertificates` rows had run, with 0.09 to
0.107 s for each MiB already seen: in the checker's slowest run, 6.23 s for the PE of 62 MB
whose signatures all fail and 0.42 s for the package's 3.9 MB. Its figures are not drawn
from those rows but from what LIMIT-T049 and LIMIT-T050 measured of signatures that verify.
After the fix, the independent judge of PR #371 found that the rows of certificates, all of
nested signatures of about 1 MB, understated the memory of a file of one large one, and that
building the file in the verifying process could hide some. `LongName` and the same
certificate in a signature that verifies were added at the judge's word, each file is
now built by another process, and every table was printed again. The judge's second
judgement found a costlier filling of `LongName`, CNs of one letter in place of NULL
attributes: the kind holds them now, and its rows were printed again. It found
too that the comparison rows pass LIMIT-T049's 40 times, on which relation 3 had leaned, so
relation 3 was reworded to stand on this task's rows, and LIMIT-T056 was opened. No figure of a
bound moved. The `done_when` line of those rows was limited in words to signatures set
aside, as it was meant, and their rows are within it.

**With the charge**, printed on 2026-12-23 by the same command, at a load average of 1
to 2, with only `reports` left:

| Rows | Result | Time | Peak above what was held | JSON |
|---|---|---|---|---|
| more than 63, whose primary verifies: every such row of the first table, and those of 64 signers in a package and a bundle | refused, `reports` | at most 0.02 s | at most 3 MB in a PE, 8 MB in a package, whose signature part is expanded to 4 MB | under 0.001 MB |
| more than 63, all failing | fails with its primary's failure, 65 outcomes, the last the refusal | at most 0.01 s | at most 3 MB | at most 0.034 MB |
| 63 of a kind of at most 165 octets | as before | at most 0.01 s | at most 2 MB | at most 0.042 MB |
| an OID of 4 MB, in a package and in a failing PE | as before | 0.36 s for each, 0.09 s for each MB | 53 MB and 49 MB, 13 times the signature | 24 MB, 6.0 octets for each |
| the smallest certificates, in a package, a PE and a failing PE | as before | 0.1 s, 4.4 s and 3.7 s, at most 0.07 s for each MB | 35 MB in the package, its expanded signature part included, 30 and 31 MB in the PEs | at most 0.034 MB |
| the dense certificates, the same | as before | 0.40 s, 5.2 s and 5.9 s, at most 0.10 s for each MB | 12 to 16 MB | at most 0.034 MB |
| `LongName` of 32 and 48 MB, in a PE and a failing PE | as before | 4.0 to 6.2 s, about 0.13 s for each MB | 992 MB and 1,488 MB, 31.0 times the signature | at most 0.008 MB |

So relation 1 is met (no row sets aside more than 63 whole, and the refusal ends the file),
relation 2 is met (`a_signature_set_aside_whole_has_an_outcome_of_bounded_size`, and
the JSON above) and relation 3 is met, at about a third of its 0.4 s for each MB and at 1,488 of the 1,936 MB it
allows the largest. The two lines of `done_when` are met with it: 0.02 of 0.5 s, 8 of 16 MB and
43 of 64 KB.

## What a charge refuses that verifies today

Let S be the signatures whose SignerInfo is reached, R the RFC 3161 tokens and C the
PKCS#9 countersignatures whose signatures are checked, and W the signatures set
aside whole. Today a file needs S + R + W at most 64 (`cms_objects`; a token that
fails before its signature is checked counts there too) and S + R + C at most 64
(`reports`). The charge makes the second S + R + C + W.

- **C = 0: nothing.** S + R + W is what `cms_objects` already holds to 64, and it is
  charged first, so the error is today's too.
- **W = 0: nothing.**
- **C and W both at least 1: refused when S + R + C + W is more than 64.** The error is
  `reports`, but the primary's own when it failed and no nested signature had verified
  before the 65th (POLICY-004), though a later one would have. Each
  verifies today under `any` with a signature that verifies, and is refused with
  the charge: one countersigned signature with 63 set aside whole (65), and 32
  countersigned signatures, which are 64 reports alone, with one (65) or with 32
  (96). One with 62 and 31 with two (64 each) still verify. This was run for both
  kinds with the charge in a copy of the tree.

**A file that fails today, with C and W at least 1 and more than 64 in all, may
fail with another error.** When its primary and every nested signature before the
65th failed, the error is still the primary's, and its outcomes end at the refusal.
When one verified before it and the file fails later, for a bundle's package or a
nesting past eight, say, the refusal is the file's error instead. When `cms_objects`
refuses it today, `reports` may refuse it first. No case pins any of these: no
committed fixture holds both a countersignature and a signature set aside whole.

A file it newly refuses holds at least 33 signatures, as each has one timestamp at
most (TSA-004). No case moves: of the committed fixtures, seven hold a signature `any` sets aside whole, one each
(`cms-010-nested-signeddata-v3.exe` and `.msix`, `cms-017-nested-two-signers.exe`,
`policy-appx-nested-two-signers.msix`, `policy-good-primary-malformed-nested.exe`,
`policy-bad-primary-malformed-nested.exe` and
`policy-appxbundle-child-both-bad.msixbundle`), and with the charge they take two
reports, or three for the bundle. `make verdict-report` of that copy, as written
and with `--signatures any` added to every case, moved none.

The charge cannot accept more: it is made only where a failure is about to be set
aside, a refusal is fatal, and one that is not refused changes nothing that is
read later but the reports left, which only shrink.

After LIMIT-T027 the charge refuses what `cms_objects` refuses now: a 65th
signature of these kinds, with `reports` for the counter's name.

## What was not chosen

- **Nothing.** Not safe: a package of 67 KB gives 350 MB of JSON and holds
  620 MB, and a PE of 37 MB holds 2.7 GB.
- **A count of its own for signatures set aside whole.** With an allowance of 63 it
  would refuse nothing that verifies today and accept nothing now, but once
  LIMIT-T027 is in, it would let a file hold 63 of these beside 64 reports. It would
  be one more figure of rssig's own, and no reference has one. In the code read,
  osslsigncode 04c9aa7e (`osslsigncode.c`, `signature_list_create`) reads every value of the
  attribute with no count and passes over one that does not parse, unlisted; jsign
  cf5d2ce (`SignatureUtils.java`, `getSignatures`) reads every value with no count and
  fails the file on one that does not parse; relic 02c54d58 reads no nested
  signature. OpenSSL and Bouncy Castle count neither (LIMIT-003's sources), and a search
  of learn.microsoft.com on 2026-12-23, not a reading of every page, found no figure. The
  owner kept one count, 64 reports (2026-12-22, LIMIT-T027).
- **Waiting for LIMIT-T031**, which reads nested signatures on the primary only and
  fails a file with one inside a nested signature. It does not bound the count: one
  attribute still holds 16,384, so a PE would hold 8.6 MB of JSON, but a bundle, each
  of whose packages has a primary, still 340 MB. It comes after LIMIT-T027. The
  charge stands with it unchanged: both arms are of nested signatures at any depth.
- **Passing over such a signature as osslsigncode does, or failing the file as jsign
  does.** Either changes what `any` sets aside or lists, which the owner decided
  (POLICY-001, POLICY-003, CMS-017).
- **Charging its certificates to `report_certificates` too.** The outcome lists none,
  so it would refuse more files for nothing, by a counter LIMIT-T027 removes.
