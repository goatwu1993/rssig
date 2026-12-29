# Aggregate verification budgets (LIMIT-T002)

The numbered rules, with their cases and sources, are the [`LIMIT-` index](limit.md) (LIMIT-003, LIMIT-004, LIMIT-008, LIMIT-009 and LIMIT-010 for this page, LIMIT-001, LIMIT-011 and LIMIT-012 for the path search); this page describes the budget.

Every public verification call creates one consumable budget. All CMS signers,
nested signatures, RFC 3161 tokens, PKCS#9 countersigners, RDP signers, and embedded AppX bundle children share it. Parsed-container entry
points use the same limits. Each CLI input receives its own budget. Limits are
fixed engine limits; there is no implicit bypass in integrity-only mode.

| Resource (`details.resource`) | Allowance per verification |
| --- | --- |
| `cms_objects` | 64 SignedData envelopes, including RFC 3161 tokens |
| `cms_bytes` | 64 MiB of submitted CMS DER and countersigner DER, including repeated/nested bytes |
| `certificates` | 256 CertificateChoices decoded across envelopes, including inherited timestamp candidate copies |
| `reports` | 64 signatures and timestamps examined across the complete bundle tree; each signature is one, whether it verifies or `any` sets it aside for its own failure, a nested one that does not parse or holds several SignerInfos included, and each timestamp whose signature is checked is one, so no counter of signers is kept (LIMIT-003) |
| `report_certificates` | 4,096 certificate metadata/candidate slots reserved across reports and chain invocations |
| `decoded_bytes` | 512 MiB of conservatively reserved decoding/copy work |
| `hash_bytes` | 1 GiB of conservatively reserved digest input work |
| `containers` | 64 containers, including the outer bundle and all verified children |
| `path_searches` | 64 path searches, counted when each begins (an RDP usage retry is another search, and so is the search for the path of a CRL's signer, LIMIT-011) |
| `path_work` | 12,800,000 issuers tried by the path builder, one per path-build call, charged as each is made (64 searches' worth of its 200,000-call limit) |
| `name_constraint_comparisons` | 16,000,000 name-constraint subtrees read, charged as each is read (64 searches' worth of 250,000) |
| `policy_steps` | 6,400,000 certificate-policy tree steps, charged before they are taken (64 searches' worth of 100,000, PATH-029) |
| `crypto_operations` | 1,024 CMS, timestamp and certificate signature primitive attempts, and each (CRL, issuer key) pair a path search judges |
| `nesting` | Nested Authenticode depth eight (outer signature has depth zero) |

These are work allowances, not measured peak heap usage or promises that every
combination below each individual limit succeeds. Reservations are deliberately
conservative, consumed before work, and never refunded; a signature set aside before its SignerInfo is
checked, whole or for its integrity, is counted in `reports` once it has failed, before its outcome is kept. Four times each container's
stored bytes reserves text decoding and adapter copies. ZIP metadata is checked
before decompression; four times every entry's expanded size is reserved before
package parsing and again before each CMS integrity pass. Certificate metadata
reserves eight times DER length before repeated decoding/report construction;
opaque certificate metadata copies are charged separately. Candidate CA decoding
in rssig's path check also consumes the shared byte allowance before parsing. Container integrity
passes reserve four times stored input length, plus four times expanded ZIP entry
lengths. The reservation is made for each signature, though a container is digested once
for each digest algorithm its signatures name, as an RDP signature's settings are for its signers (LIMIT-T028), whose reports also hold one list of its certificates (LIMIT-T037) and one report of each certificate of the SignedData that they, their timestamps and their paths name (LIMIT-T039), the one that list holds (LIMIT-T049), between them, though each is charged for its own. CMS content and SignerInfo bytes are additionally charged for each signer;
The path builder's algorithm adapter charges actual signed message bytes before each primitive.
Certificate/root/CRL metadata hashing reserves the same eightfold DER allowance.
Every path search makes that reservation for the loaded roots and CRLs, though a verification's searches
read each root and each CRL once between them, however many they are (LIMIT-T029).
Likewise every path search charges one `crypto_operations` for each (CRL, issuer key) pair it judges,
though a verification checks each pair's signature once between its searches, and digests a CRL's
tbsCertList once for its signature's digest algorithm, a check under another key verifying over that digest (LIMIT-T038).
It also sorts a CRL's entries by serial number once, when a certificate is first looked up in it, and
each lookup then finds that serial's entries alone (LIMIT-T041), which the revocation rules read once
for the verification, however often a CRL lists the serial (LIMIT-T044).
A CRL its searches' results name is hashed once for them all, and reported without decoding it again (LIMIT-T044).
What its extensions say of the certificates it covers is read once too, with the names of its issuingDistributionPoint and
authorityKeyIdentifier sorted, so that a certificate's name is looked up among them, not compared with each; and two
CRLs that only their bytes order are compared once (LIMIT-T046).
No counter holds the order of a name's attributes: rssig puts those of each RDN in DER order before `der` reads them,
in n log n, as `der` sorts a SET OF by insertion, in time quadratic in its members (LIMIT-T051).
What a failed search's error holds of a CRL is bounded by no counter but by
[CRL-065](crl.md#crl-065-a-result-lists-each-crl-its-trust-store-held-once-by-sha-256-and-header)'s
figures, whatever the CRL holds: 16 entries, eight extensions of the CRL and three of an entry, and values
and an issuer in full only up to 256 octets (32 in an entry), under 32 KiB of JSON in all (LIMIT-T045). A verification makes that part, the digests of
the values not in full included, once for a CRL and once for each serial number whose entries a failure names.
What the failures of a file hold of certificates is bounded by the signatures' own octets, each certificate's once for its signature, and
at most 8 KiB of JSON for each time one is named, a CA's purposes at most 16 ([the bound](#what-a-verification-whose-signatures-fail-holds),
[POLICY-003](policy.md#policy-003-a-result-names-the-signature-policy-and-every-signatures-outcome)).
A certificate's own cRLDistributionPoints and issuerAltName are read once with the certificate, and each CRL with an
issuingDistributionPoint is matched with it once, however many paths and searches judge the two. It keeps the answer in 4 octets, for the
first 1,024 CRLs of its issuer in the store alone, as one search checks no more (LIMIT-012): 4 KB at most, whatever the store holds, and
nothing of any other CRL (LIMIT-T078, `a_certificate_keeps_at_most_1024_answers`). No more than 16 points named relative
to the CRL issuer are matched, each kept as what it adds to the issuer's name (LIMIT-T018, [CRL-010](crl.md#crl-010-a-partitions-scope-matches-every-name-rfc-5280-matches)).
What a path's check asks of a certificate is read once with it too: its names encoded and prepared, whether it is self-issued,
its hash, its key as an issuer's, and two digests of its issuer's name, which are compared with those a CRL keeps of its own (LIMIT-T078). The names the path searches compare are each prepared
once for them all, and so is the issuer each body that did not load claims. Whether a CRL may apply to a search is looked up
by a digest of its issuer's name among those of the search's certificates and roots, each made once (LIMIT-T048).
A search reads the key of each embedded certificate that may sign CRLs once and compares each CRL with it once; a path then passes
over those of a certificate's own key together, which no try or count of signature checks bounds (LIMIT-T072). Each CRL keeps the first it names, nine
of a key and 18 in all, 4 octets each: whichever key is the own one, nine others are among them, and the ninth try is refused (LIMIT-011, LIMIT-T077). The bound on time: with 15,000 of them and
60 CRLs, 50 paths and four RDP signers verify in at most 2.06 s, what LIMIT-012's costliest search takes
(`certificates_of_the_signers_own_key_are_passed_over_together` prints the time, and asserts the memory below, with 1,000 CRLs too).
A path search and those for its CRL signers' paths, nine at most, read the certificates of the signature once between them (LIMIT-T074),
and hold what they read until the search is judged. The bound: beside 16,370 certificates in 124 MiB, eight CRL signers add at most
2.06 s, what LIMIT-012's costliest search takes (`certificates_beside_eight_crl_signers_are_read_once` prints the figure).
What is decoded and reported is kept in lists with the room they need, and the certificates of a signature are dropped
decoded once it is judged, before those nested in it are read.
[What a verification holds and takes](#what-a-verification-holds-and-takes) states the bound.
A `path` is within the bound: it holds a digest for each certificate of a path, and one text of the subject of each certificate of a
SignedData, and of each configured root, whatever number of that SignedData's paths, or for a root of the verification's, name it. So that it can be asked for them, a result also keeps, asked or not, the octets of the certificates each
RFC 3161 token carried, once for each token, and those of its store's CRLs, which are the store's own and outlive it with the result
([library.md](library.md#a-result-names-each-path-and-holds-pem-when-asked)). A result asked for its certificates or its CRLs whole
(`VerificationBundle::include_certificates` and `include_crls`, the command's `--include`) holds their PEM beside what the bound counts:
at most seven fifths of the octets of each distinct certificate and of each CRL, and 64 octets for each; while a certificate read from
its report is written, its own octets once more; and a digest, an entry and the markers for each.
`what_a_result_gains_when_asked_is_seven_fifths_of_what_it_writes` pins the room of each PEM and that `unhex`, which reads a report's
octets, takes exactly their room, and `a_pem_block_is_written_in_exactly_its_room` that a PEM's text has exactly its room; that the
writer makes no other text of it, and a call no other copy, is the code's, and no test's yet (LIMIT-T063). So with both it
holds, more than the bound, at most 3 times the octets of the file and its roots, a package's signature counted as it expands as the
bound counts it, 2 times those of the store's CRLs, and 1 KiB for each certificate and CRL listed
(CLI-T021, PR #401, whose description has the judged figures; the rows (j) of `held_memory_figures` print a process's peak with both, so a row shows the options only where they raise that peak).
Each result that is asked counts for itself: a bundle member's `verification` is a result too, and a caller that asks it and then the bundle holds the member's certificates as PEM in both.
Time has no bound of its own for these: a `path` is made from what a path's check has read, and the two methods read each octet a result holds of its certificates and CRLs a fixed number of times, one that tokens carry being hashed once for each copy carried and written once.
Two values of `details.resource` are no counter of this budget but limits of one certificate, each from none:
`certificate_name_bytes`, 1,048,576 octets of its issuer or subject, and `certificate_fields`, 16,384 elements of its tbsCertificate
([PATH-041](path.md#path-041-a-certificate-with-a-name-over-1-mib-or-over-16384-fields-is-refused-as-a-limit)). They stay when a counter goes.
A result lists the store's CRLs once, by digest and header (CRL-065); decoding for
that one listing each that no search judged is within the reservation every path search of the verification made for the loaded CRLs,
so it is charged nothing more.
The final file SHA-256 is charged too. This bounds repeated work without treating
these reservations as an exact allocation or instruction counter.

rssig's path builder (PATH-T029) has limits of its own for one search: 100
signature checks, 200,000 path-build calls, 250,000 name-constraint
comparisons and six subordinate CAs, the values of webpki 0.103.16 it was
matched against ([LIMIT-001](limit.md#limit-001-a-path-search-stops-at-its-own-limits-or-when-the-verification-budget-refuses-its-work),
and PATH-024), and the policy trees of one search share 100,000 steps
(PATH-029). Since LIMIT-T015 the work is also charged to the verification's
budget as it is done, and nothing is reserved up front: a search counts itself
in `path_searches` (64 per verification, RDP EKU retries included, as the 64
whole-search reservations of `path_work` were), then charges `path_work` one
per issuer it tries, `name_constraint_comparisons` one per subtree it reads and
`policy_steps` for each batch of steps before they are taken. The allowances
are 64 searches' worth of each own limit, so searches that stay within
their own limits never exhaust them; a refusal ends the search (after the candidate being checked, LIMIT-001) and the
verification fails `resource_limit_exceeded` for that resource, even if the
search would have found a path (LIMIT-001). A per-request RustCrypto
adapter charges each actual certificate signature attempt against the same
crypto counter as CMS, which is where a search's signature checks are charged; rssig's check charges it once
for each (CRL, issuer key) pair a search judges, whether that search checks the signature or meets the outcome
an earlier search of the verification found (LIMIT-T038). An exhausted adapter records that fact and returns the
typed budget error after the builder returns, even if the builder translates
it into an ordinary signature/path failure or finds another path. Each counter retains the
first rejected charge’s original usage and requested amount, so later callbacks
cannot alter the structured exhaustion evidence.

One path search makes at most 8 tries of embedded certificates as the signers
of CRLs that the path's issuers did not sign (one can take more than one try,
[LIMIT-011](limit.md#limit-011-one-path-search-tries-at-most-eight-signers-of-other-keys-crls)),
and refuses the ninth with `resource_limit_exceeded` (`crl_signers`); the search for each one's path is
charged as any other
([LIMIT-011](limit.md#limit-011-one-path-search-tries-at-most-eight-signers-of-other-keys-crls)).
It asks about at most 1,024 (CRL, issuer key) pairs, those of its CRL signers' searches included, a count of its own
beside `crypto_operations`, which refuses first
([LIMIT-012](limit.md#limit-012-one-path-search-checks-at-most-1024-crl-signatures)).

Existing local structural caps remain in force: DER children are bounded, CMS
has at most 64 SignerInfos per envelope (an Authenticode one holds one,
[CMS-017](cms.md#cms-017-an-authenticode-signeddata-holds-one-signerinfo), so
only an RDP signature reaches the cap), opaque certificate DER recursion is
bounded, MSI storage depth is 64 with 100,000 entries and aggregate stream lengths
bounded by input, ZIP has 4,096 entries with 64 MiB per entry and 256 MiB total
(a bundle and its packages share one 256 MiB total, and their signature parts
4 MiB, [appx.md](appx.md#bundles)),
and AppX XML has 8 MiB and 100,000-node limits, and one on what its namespaces
and attributes cost to read
([APPX-015](appx-decisions.md#appx-015-xml-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused)) and one on
what the parser reserves for it ([APPX-017](appx-decisions.md#appx-017-xml-for-which-the-parser-would-reserve-over-288-mib-is-refused)), which a WSF has too. Script/RDP encoding, signature,
setting and XML limits are documented in their format guides. CMS inspection
has its own shared `InspectionBudget`; it does not establish verification.
See also the [structural audit](parser-bounds.md).

New exhaustion failures use `resource_limit_exceeded` at stage `cms`, with
a string `resource` and integer `limit`, `used`, and `requested` details.
Depth exhaustion retains the existing `malformed_cms` code/message and now carries
the same details. An exhausted input returns a failure, without partial signature
or bundle reports. The CLI still emits exactly one JSON document and processes
other inputs independently. Certificate-table framing/collection is bounded
before CMS verification; within a CMS object nested children are visited only
after their parent signer verifies. Malformed deep children are never decoded
past the depth limit.

Evidence includes committed 64/65-report and 64/65-RDP-signer fixtures,
depth-eight/depth-nine malformed-child fixtures, and a fixture that each of
`certificates`, `cms_objects`, `containers` and `report_certificates` refuses
at its real allowance (LIMIT-003, LIMIT-T021): `limit-certificates-256.exe`
verifies and `limit-certificates-257.exe` is refused (`certificates`, used
256), its SignedData holding the publisher's certificate and the test root
and then OtherCertificateFormat choices; `limit-cms-objects-64.exe` holds 32
signatures, each with an RFC 3161 token, and verifies, and in
`limit-cms-objects-65.exe`, with 33, the 33rd signature's own SignedData is
the 65th CMS object; `limit-containers-65.msixbundle` lists 64
signed members, and the 64th is refused before it is parsed; and
`limit-rdp-report-certificates-31.rdp`, 64 RDP signers over 31 certificates,
spends exactly 4,096 certificate slots and verifies, where
`limit-rdp-report-certificates-32.rdp` is refused at the 63rd signer's
report (`used` 4,092, `requested` 33). Each refused fixture verifies once the
budget allows it (`cms_objects_and_certificates_fixtures_verify_below_their_budget`,
`the_containers_fixture_verifies_below_its_budget`,
`the_report_certificates_fixtures_mark_the_allowance`). A signature is at most two reports, its own and its timestamp's, since an Authenticode
SignedData holds one SignerInfo (CMS-017): `limit-reports-64.exe` holds 32
signatures, a primary and 31 nested ones, each with a PKCS#9
countersignature, 64 reports and, trusted, 64 path searches, and verifies;
`limit-reports-65.exe` holds 33 in its one certificate-table entry (PE-008),
and the 33rd's own report, charged before its path search, is refused as
`reports` (`the_65th_report_is_refused`). `limit-set-aside-unparsable-62.exe` and
`limit-set-aside-two-signers-62.exe`, a countersigned signature and 62 nested ones that `any` sets aside
whole, are 64 and verify under it; with a 63rd each is refused as `reports`
(`the_65th_is_refused_when_it_is_a_signature_set_aside_whole`). The parser's 64
SignerInfos are reached through RDP, which keeps several signers:
`limit-rdp-signers-64.rdp` verifies and `limit-rdp-signers-65.rdp` is
`malformed_cms` (`wide_signer_sets_meet_the_one_signer_rule_first`). PE files
pinned them before: `limit-wide-64.exe` (64 SignerInfos in one SignedData)
now fails CMS-017 at its SignedData, and `limit-wide-65.exe` (63 SignerInfos
in a first certificate-table entry, then a second entry with two) was removed
by PR #294, since a second entry is now PE-008's
`duplicate_certificate_entry`. Before the aggregate budget (LIMIT-T002), that
removed 63-signers-plus-two file was observed returning success with 65
reports. Named CLI tests assert successful boundaries, typed serialized failures
and absence of partial reports. Focused unit tests exercise overflow, each work
counter, inherited timestamp/nested/RDP budgets, bundle sharing, and crypto/path
exhaustion. An RDP fixture whose CA admits serverAuth only covers a failed first
EKU followed by budget exhaustion on a retry: exhaustion propagates immediately
with its original typed resource details
(`rdp_eku_retry_propagates_later_budget_exhaustion`). Ordinary EKU failures are
ranked as [CRL-027](crl.md#crl-027-which-error-a-rejected-chain-reports) pins: a
revocation first, with the other usages' CRL gaps merged into it, then a
failure a CRL could complete, then the first. Existing failure expectations
remain unchanged.

The 65th path search is reached through the CLI by that retry: `limit-rdp-searches-32.rdp`
repeats the retry fixture's one signer 32 times, two searches each, and verifies;
`limit-rdp-searches-33.rdp` repeats it 33 times and fails `resource_limit_exceeded`
(`path_searches`, `used` 64) at the 33rd signer's first search, with every signer
valid (`the_65th_path_search_is_refused_path_searches`).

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
  linear in the embedded certificates; the names it re-encodes are charged to
  `decoded_bytes`.

In both, every usage not tried would fail as the first did, so the CRL-027
ranking over the usages tried returns the same failure: the first, with its own
CRL gaps. Otherwise (an embedded CA that can be on the path carries an
extKeyUsage, which may admit one usage and not another) every usage is still
tried. Stopping never accepts more: at worst it reports the first usage's
failure. The budget effect is pinned by
`rdp_stops_after_a_path_failure_no_other_eku_can_change` (one search, and
the same `untrusted_root` with a single search left) and
`rdp_stops_after_a_signer_failure_no_other_eku_can_change`; before LIMIT-T007 a
file whose first usage failed this way, verified with a single search left,
reported `resource_limit_exceeded` (`path_searches`) for the retry instead.

CLI file/root/CRL reads, batch/report buffering, and nonregular/changing inputs
are covered by [LIMIT-T003 host limits](host-limits.md). Library callers own their
input and returned report memory. This is not a wall-clock deadline,
fuzzing audit, Windows policy equivalence, or independent interoperability proof.

## What a verification holds and takes

With no counter above but the 64 `reports`, as LIMIT-T027 is to leave them, and
for a file of any size (LIMIT-T049, LIMIT-T050, LIMIT-T056):

- **Memory.** What a verification holds for its signatures, certificates and
  CRLs, when they fail too
  ([below](#what-a-verification-whose-signatures-fail-holds)), is at most 40 times the octets of the file
  and its roots, 50 times those of its store's CRLs, and 24 MiB, a package's
  signature counted as it expands. The 40 is over the 33 to 35 times a file of
  many certificates takes, the 50 over the 47.9 times of 62 CRLs of the signer's
  issuer, and the 24 MiB are for one certificate of two names of 1 MiB
  ([PATH-041](path.md#path-041-a-certificate-with-a-name-over-1-mib-or-over-16384-fields-is-refused-as-a-limit)),
  held decoded beside its report, and a process's own few MB.
- **A certificate's extensions.** A signer's subjectAltName, nameConstraints,
  cRLDistributionPoints, authorityKeyIdentifier and policyMappings are judged
  before the path builder refuses it for its length (PATH-016), and a TSA's
  subjectAltName in integrity-only verification too (TSA-006). Each is judged
  one element at a time and never held as a list, which took up to 53 times its
  octets (LIMIT-T061). OpenSSL and Bouncy Castle decode each whole and have no
  limit for its length, but OpenSSL reads no more than 1 MiB of any one name, one
  inside a GeneralName included (`x509_name_ex_d2i`, `crypto/x509/x_name.c:24` and
  `:163-164`, and `crypto/x509/v3_genn.c:39`, at 3a3f1356), as PATH-041 says of an issuer and a
  subject. What a file whose certificate they fill holds is at
  most 15 times the octets of the file and its roots, and 24 MiB, however it
  ends, but for two kinds held to the 40 times: a certificate filled by one
  RDN, whose attributes are held together, and one filled by very many
  extensions, whose list `x509-cert` holds. Of the directoryNames TSA-006 compares
  with a token's `tsa` field only digests are held, and they are read once for
  every token that asks the same certificate, as an RDP file's can (LIMIT-T068).
- **Not in it:** a CRL whose issuingDistributionPoint lists so many names that
  they fill it (LIMIT-T054), and what reading the file's own structure holds, which is each format's own
  ([parser-bounds.md](parser-bounds.md#what-reading-a-structure-holds)).
- **Time.** Decoding and reporting take at most 1 s, and 1 s for each MiB of the
  file, or 30 s beside a store's CRLs, on a shared machine of four cores: a
  measurement to compare with, which no test pins. Path searches have no bound
  by the file's octets (LIMIT-T027, LIMIT-T030). RDP files of up to 64 signers
  were to take 30 s, webpki's comparison included, and one no longer does
  (LIMIT-T057): 64 signers and 50 other certificates took 22.7 s when LIMIT-T049
  stated it, and since then a median of 35.9 s on main at 95b3174, 20.2 s of it
  webpki's, and of 34.1 s, 19.4 s of it webpki's, with PATH-041 (five runs each,
  in turn).

`held_memory_figures` (`engine/src/tests/held_memory.rs`) prints every row and
asserts the memory of each the bound covers. A row near the bound of each kind,
its names filled as `Pairs`, the costliest filling of a certificate's name found
(the search is in `docs/tasks/limit-t056.md` at commit `019386d`), on
2026-12-23:

| Row | Holds | Bound | Time |
| --- | --- | --- | --- |
| (b) 64 signatures with chains of seven, 28 MB | 878 MB | 1,137 MB | at most 17.1 s of 29 |
| (c) 2,050 unused certificates of 64 KB, 127 MB | 4,155 MB | 5,116 MB | 46.0 to 61.5 s of 128 |
| (d) 62 CRLs of the signer's issuer, 3.8 MB | 183 MB | 226 MB | 2.6 s of 30 |
| (f) an MSI of one unused certificate of two names of 1 MB | 101 MB | 105 MB | 1.1 s of 3 |

The rows (l) (`engine/src/tests/held_memory/names.rs`) are of a certificate's
extensions, each with today's counters and with `reports` alone, and each says how its
file ends. Each row prints its figure with

```sh
(ulimit -v 9000000; RSSIG_FIGURE_ONLY="(l)" cargo test --release --locked -p rssig-engine --lib held_memory_figures -- --ignored --nocapture)
```

The most they hold, `reports` alone, on 2026-12-24, and of a TSA on 2026-12-29:

| Row | Holds | Times the file | Held to |
| --- | --- | --- | --- |
| (l) one RDN, in an MSI, 126 MB | 2,073 MB | 16.3 | 40 |
| (l) one RDN, in a PE, 23 MB | 334 MB | 14.6 | 40 |
| (l) a TSA of one RDN that is compared, in an MSI, 126 MB; the file fails | 2,074 MB | 16.3 | 40 |
| (l) a TSA of the shortest directoryNames that differ, in an MSI, 126 MB; verifies | 1,545 MB | 12.2 | 15 |
| (l) empty names, in an MSI that verifies for integrity only, 126 MB | 1,145 MB | 9.0 | 15 |
| (l) a TSA of a long name before the one that matches, in a PE, 127 MB | 892 MB | 7.0 | 15 |

The rows `(l) 32 RDP tokens` are of the most tokens `reports` leaves a file, each asking one TSA certificate of 12 MB for a name of its
own. Held to 17 s, the time above for their 16 MiB, each takes 1.1 to 1.2 s, where a long name took 30 s before LIMIT-T068, short names 26 s
and dNSNames 17 s (medians of nine on 2026-12-29, and of three on 2026-12-25).

## The slowest files

What the slowest files known take once only the 64 `reports` are left (LIMIT-T027). The bounds were stated on 2026-12-29, before any
row was run, but for the 408 MiB of (f), written after a first run that was refused. Those of (a), (b) and (c) were stated again that day,
before the rows below were run, after a judge found names slower to compare than 63-octet labels of `x`: 2.0 µs a subtree, not 1.4. That of (g), a file
the judge found, was stated then too. Each file verifies. Memory is held to [the bound above](#what-a-verification-holds-and-takes), and (f) to 408 MiB, which each row
asserts. Time is printed and compared by hand; the searches of these rows alone are not compared with webpki's, which would take over
an hour (the files in small are, `the_slowest_files_spend_what_their_rows_say`).

| Row | Time | Bound | Holds | Reason of the bound |
| --- | --- | --- | --- | --- |
| (a) 64 signatures, each path search spending nine searches' limits (LIMIT-011), 41 MB | 404 s | 580 s | 375 MB of 1,983 | 64 times 1,924 signature checks at 1.2 ms, 2,250,000 subtrees at 2.0 µs and 32 ms, and 0.4 s a signature to decode; and a quarter again |
| (a) the same with 64 CRLs in all, 41 MB | 333 s | 480 s | 224 MB of 1,622 | the same, of 900 signature checks |
| (b) 64 RDP signers, 192 such searches: two usages fail once all is spent, 7 MB | 1,246 s | 1,680 s | 494 MB of 1,384 | the searches of (a) 192 times, and a quarter again |
| (b) the same with 64 CRLs in all, 6 MB | 1,001 s | 1,380 s | 43 MB of 263 | the same, of 900 signature checks |
| (c) one search of 247,450 subtrees of dNSName; of rfc822Name | 0.43 s; 0.38 s | 0.62 s | 7 MB of 36 | 2.0 µs a subtree, on which (a) and (b) rest, and a quarter again |
| (d) 64 RDP signers beside 15,000 certificates that 60 CRLs name; and where the first two usages fail | 6.6 s; 18.4 s | 33 s; 99 s | 79 MB of 281 | LIMIT-T072 allows four signers 2.06 s |
| (e) 192 searches beside 12 MB of 9-octet extensions, as much as an RDP file holds | 8.1 s | 45 s | 172 MB of 659 | 9 s to read them, 10 s for CMS-004, 12 s to decode, and half again |
| (f) a bundle that declares close to 256 MiB, and a source that answers one CRL a round: four passes | 96 s | 750 s | 100 MB of 408 | four passes of 137 s, at 0.4 s a MiB read, and over a third again; its 16 signatures spend 16 reports a pass, so 64 allow four |
| (g) a `.wsf` of 63 MiB and one signature, whose XML is at the limit of [WSH-010](wsh-decisions.md#wsh-010-a-wsf-whose-namespaces-and-attributes-cost-too-much-to-read-is-refused), and a source that answers each request with one CRL, all but the last two expired: 64 passes | 619 s | 1,620 s | 264 MB of 2,542 | 64 readings of 25.2 s, at 0.4 s a MiB and 10 ms |

Release build, four cores, load about 1, 2026-12-29: one run of (a), (b), (f), (g) and the second of (d), medians of three of the others
(`slowest_files_figures`, `engine/src/tests/held_memory/slowest.rs`):

```sh
(ulimit -v 9000000; RSSIG_FIGURE_ONLY="(a) 64 signatures" cargo test --release --locked -p rssig-engine --features retrieval --lib slowest_files_figures -- --ignored --nocapture)
```

- The names of (a), (b) and (c) are 251 octets of letters, digits, `_`, `-` and `.` at random from fixed seeds, no two alike in one search.
- One signature of (a) takes 6.3 s, and with 64 CRLs in all 5.5 s, medians of three in turn. The first row of (a) takes a store of 32,582 CRLs and that of (b) one of
  97,606, which only a library caller has. Most of the time needs no such store: with the 64 CRLs the command line loads,
  the signers share their issuers, and each search still makes its 900 signature checks of certificates and reads all its subtrees.
- (g) is verified from its bytes again for each answer: once before the first request, once without revocation, and once for each of 62 answers. Each
  pass spends one of the 64 `reports`, the first bound on passes that such a file meets. The command line does not reach it this way, as `HttpCrlSource` answers by
  URL; the judge measured 99.6 s there for nine nested signatures in such a `.wsf`, 63 reports. LIMIT-T081 is to read the file once.
- The path of each signature ends at a configured root, so whoever makes such a file has a CA certificate under one.
- Each search makes 900 signature checks of certificates, 1,023 of CRLs (121 at most with 64 CRLs in all), reads at least 248,430 subtrees and makes 198,666 path-build calls in each of
  the nine. It spends no policy steps: by arithmetic 7 ms in each of the nine, 0.06 s a search.

## What a verification whose signatures fail holds

Each failure that `--signatures any` sets aside keeps its error, and the file's own error repeats one, so an
error that grew with a certificate would hold it many times over. An error therefore names a certificate and reports none
([PATH-042](path.md#path-042-an-error-names-a-certificate-by-its-subject-and-sha-256)). The bound:

1. **At its peak**, a verification in which signatures fail holds no more than one whose signatures verify may
   ([the bound](#what-a-verification-holds-and-takes)): 40 times the octets of the file and its roots, 50 times those of its store's CRLs, and
   24 MiB, a package's signature counted as it expands. It is stated for what the rows below vary, each alone: how many signatures
   fail, up to 63 side by side and eight each nested in the one before, set aside or the file's own; how many certificates a failure
   names, up to 85, and their length, up to 21 MiB; what fills them; certificates a failing signature carries and its failure does not
   name, ten of two names of 1 MiB; PE, MSI, MSIX, a bundle and RDP; and nine kinds of failure.
2. **Once it returns**, its failures hold of certificates, purposes and CRLs the DER of each certificate they name, once for the
   signature that carries it, and in `details`, for each failure and once more for the file's error, at most 8 KiB of JSON for each entry that
   names a certificate, 32 KiB of a CRL (CRL-065) and 16 KiB of purposes (PATH-026), and those purposes again in the message, its copy in `detail` and the cause.
   With the at most 101 entries of one path search (PATH-042) a failure takes 856 KiB of JSON, and the 64 that `reports` allows with the file's error, which repeats one, 54.3 MiB,
   by arithmetic; an RDP file's one failure, which may merge the lists of three searches, 2.4 MiB, twice. These are sizes of `details` written as
   JSON, not of memory: what the values take in memory can be more, and the first sentence covers it.
   `what_a_failure_writes_does_not_grow_with_its_certificates` checks the parts.

The rows (e) and (k) of `held_memory_figures` (`engine/src/tests/held_memory/failures.rs`) assert the first, each with today's counters and with
`reports` alone, and how each file ends, so that one refused early does not pass:

```sh
(ulimit -v 9000000; RSSIG_FIGURE_ONLY="(k)" cargo test --release --locked -p rssig-engine --lib held_memory_figures -- --ignored --nocapture)
```

A row that needs more memory than the process may take or the system has fails and says so. An ordinary test,
`the_files_whose_signatures_fail_end_as_their_rows_say`, checks how the same files end with short certificates.

What each row holds, the more of set aside and the file's own where it has both, in MB of 2^20 octets, on 2026-12-24. The last column is that command, with `RSSIG_FIGURE_ONLY` one row's name at a time, on the product code of commit `6c537c3`, before
LIMIT-T053, with `held_memory.rs`, `held_memory/failures.rs` and `bundle_report_figures.rs` of `engine/src/tests/` as LIMIT-T053's commit has them,
and with what they use of its `failure_certificates.rs` in that commit's: `Party` and its fields, `signed`, `stamped` and `token` made
`pub(super)`, and `root_crl` split out of `store_with_crl_from`. There a row over the bound prints its figure and then fails, which ends the run.

| Row | Now | While errors held reports |
| --- | --- | --- |
| (k) a signer that lacks codeSigning beside 10 unused of two names of 1 MB | 295 | 295 |
| (k) a signer of 21 MB that lacks codeSigning, set aside | 235 | 6,418 |
| (k) an RDP signer of 10 MB without a usage RDP takes | 146 | 4,583 |
| (k) an MSI signer of 10 MB that lacks codeSigning | 140 | 4,596 |
| (k) a TSA certificate of 10 MB with purposes beside timeStamping | 114 | 4,549 |
| (k) a PE's failure that lists 85 certificates | 78 | 1,787 |
| (k) a messageDigest of 10 MB | 54 | 72 |
| (k) a publisher mismatch over a subject of 1 MB | 38 | 295 |
| (e) 16 failures of 7 certificates without a CRL | 30 | 1,390 |
| (k) a package's failure that lists 85 certificates of purposes | 21 | 1,883 |
| (k) a bundle's package's failure that lists 85 certificates of purposes | 20 | 2,403 |
| (k) 8 failures of 7 certificates without a CRL, each nested in the one before | 20 | 726 |
| (k) 63 signers of 60 KB of purposes whose keyUsage does not decode | 12 | 1,108 |
| (k) 63 revocations that each name as much of a CRL as an error may | 11 | 17 |
| (k) 63 failures, each of a CA of 12,000 purposes | 10 | 1,212 |

The 21 MB signer as the file's own failure holds 234 MB now and has no figure from before: on a machine of 15 GB the process
aborted at `ulimit -v` 11,500,000 and at 13,000,000 KB, so it takes over 12 GB of address space.

The rows (l) (`engine/src/tests/held_memory/names.rs`) hold files whose signatures fail to it too, for certificates filled by the names, points, subtrees
or mappings of an extension, up to 127 MiB.
The bound leaves out: other text of the file an error quotes,
such as a messageDigest, once the verification returns ([LIMIT-T062](tasks/limit-t062.md)); signatures set aside whole (LIMIT-T052); what `--fetch-crls` adds to an error; a CRL
filled by empty names (LIMIT-T054); a file's own structure; the JSON text a caller writes; and time. No row varies a timestamp's imprint or expiry
failure, a countersignature's, CAB, NAVX and script files, or two of the above at their most together.

## Format detection

Format detection (`format::detect`, and `verify`, `verify_with_hint` and
`verify_with_crl_source` before they choose a parser) runs before anything is
charged to the budget and is not charged itself (LIMIT-T014); so is the WSH
style detection of `verify_wsh`, the same scan, whose failure likewise
decides before the container reservation. It reads binary magic and the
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
toward the single block; [WSH](wsh.md) rejects a second begin or end marker anywhere),
and RDP's `signscope` and `signature` properties may be on any line ([RDP](rdp.md): file property order is free). A bound
would turn those `invalid_*` results into `unsupported_format`. Charging the
scan instead would need detection to take the budget, and would make large
input of no supported format `resource_limit_exceeded` rather than
`unsupported_format`. One linear pass is less work than the four-fold
`decoded_bytes` reservation and the digest that verification of any
recognised input charges next, so it is left uncharged.

Library input past the container reservation (128 MiB, four times its length
against `decoded_bytes`) is therefore `unsupported_format` when it matches no
format, detection's own error when detection fails (`invalid_wsh` at `wsh`
for mixed WSH signature styles), and `resource_limit_exceeded`
(`decoded_bytes`) when detection names a format. The CLI's per-file input ceiling is the same 128 MiB, so its host limit
decides first ([host limits](host-limits.md)).
