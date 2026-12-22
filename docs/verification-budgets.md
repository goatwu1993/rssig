# What bounds a verification (LIMIT-T002, LIMIT-T027)

The numbered rules, with their cases and sources, are the [`LIMIT-` index](limit.md) (LIMIT-001, LIMIT-003, LIMIT-004, LIMIT-008, LIMIT-009 and LIMIT-010 for this page); this page describes how they fit together. [limit-t027.md](tasks/limit-t027.md) compares each limit with OpenSSL's and Bouncy Castle's, and records the total of work that LIMIT-T027 removed.

A verification has no total of work, as no reference has one. A file is
bounded by its size, which is the caller's to choose (the command line reads at
most 128 MiB, [host limits](host-limits.md)), by one count, and by the limits
of each structure in it:

| What | Limit | Past it | Entry |
| --- | --- | --- | --- |
| Reports of a file: a signature's and a timestamp's each one | 64 | the file fails `resource_limit_exceeded` at `cms` (`resource` `reports`) | [LIMIT-003](limit.md#limit-003-a-file-takes-at-most-64-reports-and-a-65th-fails-the-verification) |
| Depth of a nested signature (the outer signature has depth zero) | 8 | the file fails `malformed_cms` at `cms` (`resource` `nesting`) | LIMIT-004 |
| One path search: signature checks, issuers tried, name-constraint subtrees read | 100, 200,000, 250,000 | that signature fails `certificate_chain_invalid` | [LIMIT-001](limit.md#limit-001-a-path-search-stops-at-its-own-limits-and-no-limit-counts-a-verifications-searches) |
| Intermediates of a path | 6 | that candidate path is rejected | PATH-024 |
| Nodes of a policy tree, policy steps of one search | 1,000, 100,000 | that candidate path is rejected | PATH-029 |
| SignerInfos of a SignedData | 64, and one in an Authenticode signature | `malformed_cms` at `cms` | CMS-010, CMS-017 |
| Timestamps of a signer | 1 | that signature fails `invalid_timestamp` | TSA-004 |

There is no bypass in integrity-only mode, and each CLI input is counted on its
own.

The count of reports is kept in the verification's context (`Budget`,
`engine/src/verify/budget.rs`), which one verification passes to everything it
checks: every CMS signer, nested signature, RFC 3161 token, PKCS#9
countersigner, RDP signer and AppX bundle package. It also holds the caller's
logger and what the verification has read of its trust store, so that each root
and each CRL is read once however many path searches there are (LIMIT-T029). A
container is digested once for each digest algorithm its signatures name, as an
RDP signature's settings are for its signers (LIMIT-T028). A report is counted
before its signature is checked and before its path is searched. Past the limit
the failure carries `details` `resource`, `limit`, `used` and `requested`, and no partial
signature or bundle report; the CLI still emits exactly one JSON document and
processes its other inputs.

A signature is at most two reports, since an Authenticode SignedData holds one
SignerInfo (CMS-017) and a signer one timestamp (TSA-004): `limit-reports-64.exe`
holds 32 signatures, a primary and 31 nested ones, each with a PKCS#9
countersignature, and verifies; `limit-reports-65.exe` holds 33, and the
33rd's own report is refused. `limit-cms-objects-64.exe` and
`limit-cms-objects-65.exe` are the same with RFC 3161 tokens.
`limit-containers-65.msixbundle` lists 64 signed packages: the bundle's own
signature is the first report, so the 64th package's is refused. Each refused
fixture verifies once the count allows it
(`countersigned_signatures_verify_below_the_report_limit`,
`rfc3161_signatures_verify_below_the_report_limit_and_certificate_choices_at_any_count`,
`a_bundle_of_64_signed_packages_verifies_below_the_report_limit`). The parser's 64
SignerInfos are reached through RDP, which keeps several signers:
`limit-rdp-signers-64.rdp` verifies and `limit-rdp-signers-65.rdp` is
`malformed_cms` (`wide_signer_sets_meet_the_one_signer_rule_first`).

A signature takes one path search and its timestamp another; an RDP signer
takes one for each purpose it is tried under, at most three. So the 64 reports
bound a verification's searches, at 64, or 192 for an RDP signature, and with
each search's own limits their work. `limit-rdp-searches-33.rdp` holds 33 signers of two
searches each and verifies (`path_searches_are_not_counted`). What the reports
do not bound by themselves is what each of them holds and reads: the
certificates that the reports of an RDP signature's signers each list
(LIMIT-T037), and the CRL signatures that one path search checks (LIMIT-T038).

The caps of one structure of a format are the parser's: the children of a DER
element, the recursion of an opaque certificate choice, MSI storage depth 64 and
100,000 entries, with aggregate stream lengths bounded by the input, ZIP 4,096
entries with 64 MiB per entry and 256 MiB together (a bundle and its packages share one 256 MiB
total, [appx.md](appx.md#bundles)), and AppX XML of 8 MiB and 100,000 nodes.
Script and RDP encoding, signature, setting and XML limits are documented in
their format guides; see also the [structural audit](parser-bounds.md). CMS
inspection by `parse` has a shared `InspectionBudget` of its own (LIMIT-008); it does
not establish verification. CRL retrieval has limits of its own, reported at
stage `revocation` ([CRL retrieval](crl-retrieval.md)).

## The usages of an RDP signer

An RDP usage is retried only when another usage could change its failure
(LIMIT-T007), since each retry is a whole search. Two failures cannot
change:

- **A failure of the signer alone**, found before any path is built: a KeyUsage
  without digitalSignature, or a lifetime signer issued after its signing time.
  Neither reads the usage, which for RDP is never timeStamping and is always in
  the signer's own list. The failure returned must be that one too
  (`invalid_key_usage` at `certificate`, or lifetime signing's
  `certificate_not_yet_valid`), so a usage-dependent check placed ahead of them
  keeps the search going. (A signer extension that does not decode is rejected
  before any usage is tried, by PATH-013.)
- **Any failure when no embedded certificate other than the signer that can be
  on its path carries an extKeyUsage.** rssig's path builder judges the
  requested usage in one place only, a certificate on a candidate path that
  carries one (`check_usage`; `usage_is_read_once` fails if it is read
  anywhere else), the signer lists every usage tried, and a configured anchor
  keeps no extension but its name constraints (`anchors_hold_no_usage`). An embedded certificate can be on a
  path only when its subject is the signer's issuer or another such
  certificate's; a timestamp authority's certificate beside the signer's
  usually is not, and counts only if its subject is on that chain. With none of those carrying an extKeyUsage, every usage builds the same
  candidate paths, and rssig's path callback never reads the usage, so each
  fails the same way and names only another `required_eku`
  (`without_a_steering_certificate_every_usage_has_the_same_result`,
  `only_a_certificate_that_can_be_on_the_path_steers_it`, which also fails when
  the builder reads the usage elsewhere or the path checks' fields change). Which certificates
  can be on a path is found at most once, after the first failure the signer
  alone does not explain and only while another usage is left to try, in time
  linear in the embedded certificates.

In both, every usage not tried would fail as the first did, so the CRL-027
ranking over the usages tried returns the same failure: the first, with its own
CRL gaps. Otherwise (an embedded CA that can be on the path carries an
extKeyUsage, which may admit one usage and not another) every usage is still
tried. Stopping never accepts more: at worst it reports the first usage's
failure. `rdp_stops_after_a_path_failure_no_other_eku_can_change` and
`rdp_stops_after_a_signer_failure_no_other_eku_can_change` count the one search
made, and `rdp_tries_the_next_usage_when_a_ca_admits_only_that_one` the two of a
signer whose CA admits serverAuth only.

CLI file/root/CRL reads, batch/report buffering, and nonregular/changing inputs
are covered by [LIMIT-T003 host limits](host-limits.md). Library callers own their
input and returned report memory. None of this is a wall-clock deadline,
fuzzing audit, Windows policy equivalence, or independent interoperability proof.

## Format detection

Format detection (`format::detect`, and `verify`, `verify_with_hint` and
`verify_with_crl_source` before they choose a parser) runs before anything
else of a verification, and no limit counts it (LIMIT-T014); so does the WSH
style detection of `verify_wsh`, the same scan. It reads binary magic and the
filename hint, then makes one pass over the input for every text signature
marker (the WSH, PowerShell, PowerShell XML and RDP markers) in UTF-8,
UTF-16LE and UTF-16BE together, and only when none is found reads a security
catalog's DER headers. A
comparison starts only where a marker's first character is found in some
encoding, so each start position reads a bounded number of bytes
(`MAX_READS_PER_START` in `engine/src/parse/markers.rs`, 74) and the scan is
linear in the input. In practice it costs far less: a non-zero byte that
starts no comparison is read once, a zero byte twice (it and the byte after
it, for UTF-16BE), and the worst average measured is about seven and a
half reads per byte, on runs of UTF-16 `s`, the first character of both RDP
markers, where each unit starts six comparisons (UTF-8 and UTF-16LE at the `s`,
UTF-16BE at the zero byte, for each marker; the unit test asserts at most
eight), and the pass stops once
every marker is found. Before LIMIT-T014 it made one pass per marker and
encoding, 21 over input that matched none (at most 18 when a WSH marker matched):
128 MiB of random bytes took 36.5 s in a debug build and 4.2 s in a release
build on the measuring host, and takes 2.2 s and 0.16 s now.

The scan is not bounded by position, and its results are unchanged: each
marker is still found anywhere in the input, at any byte offset, in any of the
three encodings and whatever the byte order mark says. The formats' rules
would not support a position bound that keeps every result: a PowerShell or
WSH signature block must end the file, but a marker anywhere else still makes
detection choose that parser, which then rejects the file with the format's
own error ([PowerShell](powershell.md) counts markers inside script text
toward the single block; [WSH](wsh.md) rejects marker-like text in the body),
and RDP's `signscope` and `signature` properties may be on any line ([RDP](rdp.md): file property order is free). A bound
would turn those `invalid_*` results into `unsupported_format`. A limit on the
scan would make large input of no supported format `resource_limit_exceeded`
rather than `unsupported_format`. One linear pass is less work than the digest
that verification of any recognised input takes next, so it has none.

The engine has no limit on an input's bytes: input of any size is
`unsupported_format` when it matches no format, detection's own error when
detection fails (`invalid_wsh` at `wsh` for mixed WSH signature styles), and
judged by its format's parser when detection names one. The CLI's per-file
input ceiling is 128 MiB, and its host limit decides first
([host limits](host-limits.md)).
