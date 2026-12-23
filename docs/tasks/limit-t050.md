# LIMIT-T050 fix: Decide what bounds the certificate reports of an MSIX/AppX file whose signatures are compressed

Record of **LIMIT-T050**, finished in PR #355.

## Task scope

```yaml
outcome: >-
  The signature parts of a bundle and of its packages expand to at most
  4 MiB together, one part's own limit, so that what a bundle's result, a
  verifying one's or a failing one's, holds of certificates and costs is
  bounded once LIMIT-T027 leaves only `reports`; before, each of up to 63
  members could bring 4 MiB of its own.
changelog: >-
  An MSIX/AppX bundle whose signatures (`AppxSignature.p7x`), its own and its
  packages', expand to more than 4 MiB together is now refused:
  `invalid_appx` at `appx`, with `details.bundle_package`.
changes:
  - "`engine/src/verify/appx.rs`, `verify_bundle_within`: beside the sum of
    what the ZIPs declare, a sum of the expanded signature parts, the
    bundle's first; a package is checked against the 256 MiB first and the
    4 MiB second, both after it is parsed and before it is verified. The new
    error's message is `bundle packages' total signature size limit`, as
    code and stage are the same for both. `verify_bundle` passes both caps;
    unit tests"
  - "`engine/src/parse/appx.rs`: the 4 MiB of `Appx::parse_inner` becomes
    `MAX_SIGNATURE_PART`, which both limits use, and
    `Appx::signature_part_len` gives what the part expands to"
  - "`engine/src/tests/bundle_report_figures.rs` (new): the ignored test that
    builds the inputs and prints the figures below"
  - "`engine/src/tests.rs`: the line that names the module"
  - "`engine/src/tests/appx_fixtures.rs` and
    `engine/src/tests/failure_certificates.rs`: helpers made visible to it,
    and in the first the two new fixtures and two tests, of one part's own
    limit and of the cap `verify_bundle` passes"
  - "`tests/cases.json`, `tests/fixtures/manifest.json` and the two fixtures:
    the cases below"
  - "`tests/cli/appx_bundle.rs`: a named test of each fixture"
  - "`docs/appx-decisions.md`: APPX-001, the index's first entry, and the
    words that called the index a skeleton, there and in `docs/decisions.md`"
  - "`docs/appx.md`, `docs/boundaries.md`, `docs/parser-bounds.md` (the
    ZIP/AppX row) and `docs/verification-budgets.md`: the shared 4 MiB, beside
    the shared 256 MiB"
  - "`docs/policy.md`, POLICY-003's Note: a bundle's signatures together"
  - "`docs/library.md`: a migration note"
  - "`docs/tasks/limit-t027.md`, row 4k: done, and that it rejects more; and
    what 64 searches take, which it had at half of what is measured here"
  - "`CHANGELOG.md`: the line; `TODO.md`: this entry removed, APPX-T001's
    wording, and LIMIT-T052, opened here for nested signatures set aside
    whole, which LIMIT-T027 then waits for, and what the figures below add to
    LIMIT-T027 and LIMIT-T053; `milestones/0.4.0.txt`: that task's line"
must_not_change:
  - "any existing case, and any verdict or JSON of a file that is not a
    bundle, or of a bundle whose signature parts expand to at most 4 MiB
    together"
  - "the 4 MiB limit of one signature part, and the 256 MiB total and its
    error, which a package past both limits still fails with"
  - "the budget's counters, their allowances and the order they are charged
    in"
  - "POLICY-003's rule: only its Note is changed"
entries_read: [POLICY-001, POLICY-002, POLICY-003, LIMIT-003, LIMIT-007]
entries_changed: [APPX-001, POLICY-003]
cases:
  - "`appx-001-bundle-signatures-4-mib` and its `-integrity-only` twin, new,
    verify: a bundle whose signature parts expand to exactly 4 MiB together,
    filled in the bundle's own part by an unsigned attribute that no report
    lists"
  - "`appx-001-bundle-signatures-over-4-mib` and its `-integrity-only` twin,
    new, refused: the same with one octet more; and the same two under
    `--signatures any`, `appx-001-any-bundle-signatures-over-4-mib` and its
    `-integrity-only` twin"
done_when:
  - "the refused cases and their named test fail without the change (the
    bundle verifies) and pass with it; the other new cases pass with both"
  - "unit tests hold that the bundle's own part is counted, that the cap is
    inclusive, that the package that passes it is named, that a package past
    both limits fails the 256 MiB one, and that a refused package is not
    verified, shown by the package's own bad signature and not by a counter
    LIMIT-T027 removes, under either signature policy; and that one part of
    exactly 4 MiB is read and one of an octet more is not"
  - "no existing expectation moves: `make verdict-report` lists only the new
    refused cases"
  - "`bundle_report_figures`, run with the command below in a release build:
    with only `reports` left every bundle and package it verifies or fails
    takes at most 10 s of processor time, a peak of at most 3 GiB (3,072 MiB)
    and at most 320 MiB of JSON to decode and report its signatures'
    certificates, but
    for two inputs excepted by name, `Reversed`, whose time LIMIT-T051
    bounds, and `Unparsable`, which LIMIT-T052 bounds; the path searches of
    `ConstraintSearches` and `SignatureSearches` are not in this and are
    LIMIT-T027's and LIMIT-T030's; and each bundle whose signatures expand to
    more than 4 MiB is refused as `invalid_appx`"
  - "`cargo test --locked`, `cargo fmt --check` and Clippy pass"
ask_first: none
depends_on: []
touches: [LIMIT-T027, LIMIT-T031, LIMIT-T042, LIMIT-T048, LIMIT-T049, LIMIT-T051, LIMIT-T052, LIMIT-T053]
review: "opus: a new limit in the verifier, which rejects more"
milestone: "0.4.0"
checked_against: c60f674 2026-12-23
open_points:
  - "Nested signatures of several SignerInfos, which `any` sets aside
    without a report as it does those that do not parse, were read in the
    code and not measured; LIMIT-T052, which this PR opens, covers both."
```

## The figures

Printed on 2026-12-23 with this task's test on main at c191409, which has
LIMIT-T048 and LIMIT-T049, by

`(ulimit -v 9000000; cargo test --release --locked -p rssig-engine --features retrieval --lib bundle_report_figures -- --ignored --nocapture)`

`RSSIG_FIGURE_ONLY=<text>` before `cargo` prints only the rows whose
`<members> <what the signature holds> <octets> today=<bool>` contains the text,
such as `RSSIG_FIGURE_ONLY="None Chains(Dense)"` or
`RSSIG_FIGURE_ONLY="Some(63) Trusted"`. The figures "before" are the same
test's on a copy of this tree whose `verify_bundle` passes no cap on the
signature parts.

Each row is a process of its own, one at a time, on a shared machine of four
cores and 16 GB whose load average was 3.6 to 7.5 from other work, so times are
rough. MB and KB are MiB and KiB. The peak is of the whole process, which
built the file (9 to 118 MB before the verification began). JSON is counted
as it is written and never held. Policy `any`, with revocation, but
integrity-only for "one certificate" and without revocation for "a large
signer on a trusted path". "Today" is the budget of today, and "only
`reports`" the same with every other counter out of reach. Every signature
part is stored compressed.

What fills the certificates: **control**, names of control characters, which
take the most JSON; **attributes**, names of many one-character attributes, an
RDN each of 12 octets; **dense**, names of RDNs of many one-octet CN, O, OU and
C values, 10 octets an attribute, which take the most time; **purposes**, an
extKeyUsage of thousands of three-octet OIDs, 5 octets each, which take the
most memory. The test also prints plain padding, which is below the others.

The `Chains` rows were printed again, with the purposes, at a load of 2.6 to
2.9, and give elapsed and processor time (the process's user and system time
over the verification), each the larger of the two budgets' in that run. The
test prints both for every row; the other rows give elapsed time, and on that
run no row's processor time, counted in hundredths of a second, was above its
elapsed time by more than two of them.

**One package**, whose signature part expands to at most 4 MB. The fix does
not reach it. Today's budget and only `reports` give the same but for noise,
except where a row says otherwise; each figure is the larger of the two.

| Input | File | Signature expanded | Time, peak, JSON | Against the bound |
|---|---|---|---|---|
| verifies, unused certificates, control | 36 KB | 4.0 MB | 0.3 s, 51 MB, 79 MB | pass |
| the same, attributes | 40 KB | 4.0 MB | 2.2 s, 115 MB, 39 MB | pass |
| the same, dense | 63 KB | 4.0 MB | 1.5 s, 139 MB, 46 MB | pass |
| verifies, 48,000 of the smallest certificates in three signatures (today's budget refuses it, `certificates`) | 16 KB | 3.3 MB | 0.5 s, 73 MB, 29 MB | pass |
| verifies, one certificate of 2 MB, control | 7 KB | 4.0 MB | 0.1 s, 45 MB, 80 MB | pass |
| the same, attributes | 11 KB | 4.0 MB | 0.9 s, 113 MB (all of it from building the file), 39 MB | pass |
| fails, two signatures without a CRL, control | 35 KB | 3.9 MB | 0.4 s, 144 MB, **135 MB** | pass |
| the same, attributes | 38 KB | 3.9 MB | 5.6 s, 1,157 MB, 67 MB | pass |
| `Chains`: fails, one signature without a CRL that lists 85 certificates, attributes | 38 KB | 4.0 MB | 4.2 s (processor 4.2 s), 1,358 MB, 78 MB | pass |
| the same, dense | 62 KB | 4.0 MB | **5.4 s** (processor **5.4 s**), 1,726 MB, 92 MB | pass |
| the same, purposes, 9,879 a CA certificate | 42 KB | 4.0 MB | 4.5 s (processor 4.4 s), **2,410 MB**, 61 MB | pass |
| dense, nested beside a signature that verifies | 63 KB | 4.0 MB | 3.7 s (processor 3.7 s), 1,045 MB, 46 MB | pass |
| purposes, nested beside a signature that verifies | 42 KB | 4.0 MB | 2.4 s (processor 2.4 s), 1,289 MB, 30 MB | pass |
| verifies, the certificates of purposes unused | 42 KB | 4.0 MB | 0.3 s (processor 0.3 s), 82 MB, 30 MB | pass |
| `Reversed`: verifies, 77 unused certificates, each with one RDN of 3,157 attributes in reverse order | 30 KB | 2.3 MB | **24 s**, 76 MB, 27 MB | excepted: LIMIT-T051 |

**A bundle whose signatures expand to more than 4 MB together.** `reports`
allows 63 members of one report or 31 of two, and the 256 MB total 62 of whole
4 MB parts. With the fix each fails `invalid_appx` with either budget; its
cost is that of the first member, verified before the second takes the sum
past the limit, or of parsing it.

| Input | File | Expanded | Before, today's budget | Before, only `reports` | With the fix |
|---|---|---|---|---|---|
| 63 members, unused certificates, control | 2.3 MB | 250 MB | refused, `certificates`, 0.6 s, 128 MB | verifies, 12 s, 2,274 MB, JSON **4,985 MB** | refused, 0.3 s, 57 MB |
| the same, attributes | 2.5 MB | 250 MB | refused, `certificates`, 4.9 s, 323 MB | verifies, **89 s**, **6,346 MB**, JSON 2,455 MB | refused, 2.2 s, 122 MB |
| 8 members, the same, attributes | 324 KB | 32 MB | refused, `certificates`, 4.0 s, 321 MB | verifies, 10 s, 819 MB, JSON 312 MB | refused, 2.3 s, 120 MB |
| 62 members, one certificate each, control | 501 KB | 252 MB | refused, `decoded_bytes`, 1.0 s, 195 MB | verifies, 7.3 s, 1,165 MB, JSON **5,034 MB** | refused, 0.2 s, 49 MB |
| the same, attributes | 756 KB | 252 MB | refused, `decoded_bytes`, 7.6 s, 586 MB | verifies, 55 s, 3,345 MB, JSON 2,476 MB | refused, 1.3 s, 138 MB |
| 8 members, one certificate each, control | 71 KB | 36 MB | **verifies**, 1.3 s, 196 MB, JSON 719 MB | the same | refused, 0.1 s, 49 MB |
| the same, attributes | 107 KB | 36 MB | **verifies**, 9.1 s, 580 MB, JSON 354 MB | the same | refused, 0.9 s, 136 MB |
| 31 members, each with a nested signature set aside, control | 853 KB | 89 MB | refused, `decoded_bytes`, 1.3 s, 182 MB | verifies, 7.9 s, 904 MB, JSON 1,778 MB | refused, 0.4 s, 99 MB |
| the same, attributes | 925 KB | 89 MB | refused, `decoded_bytes`, 9.8 s, 1,335 MB | verifies, **72 s**, **7,894 MB**, JSON 876 MB | refused, 3.2 s, 606 MB |

**A bundle whose signatures expand to at most 4 MB together**, with only
`reports`. The fix lets each through unchanged, and the figure is the one with
it. Each verifies but the first two.

| Input | File | Expanded | Time, peak, JSON | Against the bound |
|---|---|---|---|---|
| 1 member, `Chains`, dense: fails | 64 KB | 4.0 MB | **6.4 s** (processor **6.3 s**), 1,728 MB, 92 MB | pass |
| the same, purposes | 44 KB | 4.0 MB | 5.1 s (processor 5.1 s), **2,411 MB**, 60 MB | pass |
| 63 members, unused certificates, control (today's budget refuses it, `certificates`) | 210 KB | 3.6 MB | 0.3 s, 43 MB, 66 MB | pass |
| the same, attributes | 213 KB | 3.6 MB | 1.2 s, 95 MB, 34 MB | pass |
| 62 members, one certificate each, control | 174 KB | 3.8 MB | 0.2 s, 28 MB, 74 MB | pass |
| the same, attributes | 178 KB | 3.8 MB | 0.7 s, 59 MB, 37 MB | pass |
| 63 members, a large signer on a trusted path, control | 192 KB | 3.7 MB | 0.3 s, 33 MB, 122 MB | pass |
| the same, attributes | 195 KB | 3.7 MB | 1.4 s, 73 MB, 61 MB | pass |
| the same, dense | 255 KB | 3.7 MB | 1.8 s, 88 MB, 71 MB | pass |
| 31 members, each with a nested signature set aside, control | 111 KB | 2.9 MB | 0.2 s, 40 MB, 57 MB | pass |
| the same, attributes | 114 KB | 2.9 MB | 1.8 s, 260 MB, 28 MB | pass |
| 4 members, each with a payload of 60 MB (240 MB declared; today's budget refuses it, `decoded_bytes`) | 321 KB | 0.0 MB | 0.4 s, 71 MB, 0.1 MB | pass |
| 15 members, each with a manifest and content types of about 8 MB and 99,000 elements (about 240 MB declared; refused today, the same) | 4.4 MB | 0.0 MB | 2.1 s, 230 MB, 0.2 MB | pass |
| `Unparsable`: 63 members, each with 16,383 nested signatures of two octets | 173 KB | 2.0 MB | 1.2 s, 611 MB, **340 MB** | excepted: LIMIT-T052 |

**What 64 path searches take**, with only `reports`. These rows are outside
this task's bound: the time is that of the searches, each spending limits
LIMIT-001 gives one search, and not of what is reported. Any Authenticode
format can hold the same. LIMIT-T027 removes what refuses them today, and
LIMIT-T030 has one search's limits.

| Input | File | Expanded | Today's budget | Only `reports` |
|---|---|---|---|---|
| `ConstraintSearches`: verifies, 60 nested signatures set aside, each after 33 paths that compare 85 dNSNames of 250 octets with 85 excluded subtrees | 250 KB | 3.3 MB | refused, `certificates`, 5.5 s | **52 s**, 60 MB (48 to 63 s in other runs, the last at a load of 8) |
| `SignatureSearches`: verifies, 63 nested signatures set aside, each after 100 signature checks under a P-384 root | 6 KB | 0.4 MB | refused, `crypto_operations`, 2.3 s | **16 s**, 12 MB (15 to 17 s in other runs; 21 s in the judge's) |

**A result that verifies holds more than its file suggests too.** The package
of 63 KB in the third row holds 139 MB, about 35 times the octets its
signature expands to; before LIMIT-T049, at ac9517d, the row above it held
343 MB, about 86 times, where it now holds 115. LIMIT-T049 does not make a
bundle safe: 63 members of such signatures took 6,346 MB before the fix, with
LIMIT-T049 in. A failure holds far more, about 600 times (`Chains`, purposes):
certificate reports as JSON values, held by the file's error, by the outcome
and by its copy, which LIMIT-T049 does not lower and LIMIT-T053 takes.

**`Reversed`** is LIMIT-T051's: a SET OF out of DER order takes time quadratic
in its members to decode, whatever bounds the octets. The scope check of this
task measured worse than the row above under today's budget, at ac9517d: a
package of 569 KB whose part expands to 3.9 MB, with 12 unused certificates of
one RDN of 20,000 attributes each, verifies in 210 s with a peak of 122 MB. The
test does not build that one.

**`Unparsable`** is not about certificates. A nested signature that does not
parse, or that holds more than one SignerInfo, is set aside under `any` with an
outcome of its own and is charged to no report: only `cms_objects`, which
refuses this file today and LIMIT-T027 removes, bounds either kind. The code is
every Authenticode format's, so a PE can hold the same, and both kinds are
LIMIT-T052's, which this PR opens, not this task's.

## The bound

What this task gives, whatever certificates a denser input holds, is that a
bundle costs what one package of the same expanded octets can (2,411 MB against
2,410, and 1,728 against 1,726); the absolute figures below are a ceiling for
the shapes found, and one package's own cost is LIMIT-T053's for a failure and
LIMIT-T049's for a result.

With only `reports` left, no package or bundle rssig verifies or fails may
take, to decode and report its signatures' certificates, more than 10 s of
processor time, 3 GiB of memory or 320 MiB of JSON. The path searches are not in this: 64 reports are
64 searches, each spending LIMIT-001's own limits, which took 48 to 63 s (60
signatures of 250-octet names against many subtrees, 250 KB) and 15 to 21 s (P-384
signature checks, 6 KB), in any Authenticode format, and are LIMIT-T027's and
LIMIT-T030's. Two inputs are excepted by name, since another task bounds each:
`Reversed` (LIMIT-T051), whose time grows with the square of an RDN's
attributes, and `Unparsable` (LIMIT-T052).

**What changed after the figures were known.** The bound was stated before the
fix as 10 s, 1.5 GiB and 320 MiB "for its signatures' certificates". The
independent judge of 2026-12-23 found three inputs past it: `Chains`, dense, in
memory, and the two of path searches in time. After that judgement the memory
figure was raised from 1.5 to 2 GiB, and the sentence on path searches was
added. The judge's second pass found a fourth input, `Chains` whose
certificates hold extKeyUsage purposes of five octets each: 2,412 MB. The
memory figure was then raised from 2 to 3 GiB, and the time restated in
processor time, since the same row, `Chains` of dense names, took 5 to 7 s of
it and 5 to 17 s elapsed, by the machine's load. Decided without asking
(AGENTS.md, "Pre-1.0 flow", item 2).

What each figure rests on:

- **3 GiB is above what one failing package costs today**, under today's
  counters: 2,410 MB for one of 42 KB, which this fix does not reach. A bundle
  costs no more than a package (2,411 against 2,410), which is what this task
  has to give. That memory is of the failure's `details`, certificate reports as JSON
  values, which a PE holding the same certificates pays for too; LIMIT-T049
  does not lower it (1,157 MB with it for the attributes row, as before) and
  LIMIT-T053 takes it. So 3 GiB is the ceiling until LIMIT-T053, and no claim
  that one package's cost is right.
- **10 s of processor time** is drawn from measurement: the costliest input
  measured here, `Chains` of dense names, took 5.3 to 6.8 s of it, in these
  runs and the judge's. Elapsed time follows the machine's load: the same row
  took 5.3 to 10.4 s, and up to 16.6 s beside three busy processes. Main
  accepts a bundle of 107 KB that takes 7.3 to 9.1 s elapsed under today's
  budget, and the fix refuses that bundle.
- **320 MiB of JSON is arithmetic**, not measurement. A failure repeats a
  certificate at most four times, twice in the outcome and twice in the file's
  error (POLICY-003), at 20 bytes of JSON an octet at most, and all of them
  together are at most 4 MiB. A result that verifies lists a certificate at
  most three times, so at most 240 MiB: a signer's as `certificate`, embedded
  and in `trust.chain`, and none is both a signer's and a TSA's, since a TSA's
  must have an extKeyUsage of timeStamping alone (TSA-003). What else either
  repeats is small: a manifest's Publisher is at most 8,192 characters. The
  most measured is 135 MB.

They follow from one rule, APPX-001: **the signature parts of a bundle and of
its packages expand to at most 4 MiB together**, what one part may expand to
alone. A bundle then costs no more than one package, whatever its members, as
LIMIT-003's one budget and the shared 256 MiB (APPX-T013) already have it.

It leaves real bundles room. The 64 reports allow a bundle and 31 packages
that all have timestamps, so 128 KiB a signature, or 63 packages without, so
64 KiB. The largest total among the repository's other bundle fixtures is
84 KB, for 65 signatures; a timestamped signature in them takes about 3 KB.

What it rejects that verified before: a bundle whose signature parts expand to
more than 4 MiB together and that the counters let through, such as the
8 members above. No case that existed is one.

What the references do, and why rssig departs from them, is in
[APPX-001](../appx-decisions.md#appx-001-a-bundles-signature-parts-expand-to-at-most-4-mib-together).

## What was not chosen

- **Nothing.** Not safe: a file of 0.5 MB gives 5 GB of JSON, and one of
  0.9 MB takes 72 s and 7.9 GB.
- **One part's limit lowered to 1 MiB**, the figure jsign has. The shared
  bound already stops the multiplication by members, and alone the lower one
  would leave 63 members of 1 MiB, sixteen times the shared bound. Beside it,
  it would refuse more single packages without lowering what an octet costs,
  which is LIMIT-T049's for a result and LIMIT-T053's for a failure, and which
  a PE would still pay, and would not bound a
  SET OF out of order, which is LIMIT-T051's.
- **osslsigncode's ratio** (past 1 MiB, at least 100 times the compressed
  size): 63 members of just under 1 MiB pass it, and members that compress
  less well pass at any size.
- **A limit on what is reported**: a count of report octets is the kind of
  running total LIMIT-T027 removes.
