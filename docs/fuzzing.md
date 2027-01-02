# Fuzzing

Coverage-guided fuzz targets live in the detached `fuzz/` crate. They target
the engine package (`rssig-engine`), with its fuzzing-only `fuzzing` feature
for the one internal parser that has no public entry point (the AppX
Publisher grammar), for the oracle of format detection's marker scan, and
for TSA-006's matcher of a TSTInfo `tsa` name, which verification reaches
only after a token's signature verifies, for CMS-023's reader of a
cmsAlgorithmProtect value and TSA-011's of a signing-certificate attribute, each
reached only after a signature over it verifies, and
the application package (`rssig`)
only for the default CRL source's URL policy (`check_url`). They need a
nightly toolchain and [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz), so
they are optional: `cargo test --locked` and the stable build never compile or
run them, and `make lint` type-checks them on stable and runs none. `fuzz/` has
its own `[workspace]` and lockfile; `make lint` fails when `fuzz/Cargo.lock`
drifts from the root lock.

A change that adds a parser or a public parse or verify entry point adds its
target too: the source file, its `[[bin]]` and a line of `fuzz/targets.txt`. A
target that already reaches it will do. `fuzz/entry-points.txt` says
of each public function the check finds what fuzzes it, or why nothing does
(`every_entry_point_given_untrusted_input_has_a_fuzz_target_or_a_reason`). A
parser the check does not find, such as one that is not `pub` or is given a parsed
value, has no line there: its pull request names the target.

## Property

Every target asserts the same thing: **any byte string returns a value or a
typed error.** With the test-only `path-differential` feature, which the
`fuzz/` crate enables, every path search a target makes with rssig's own
path builder, and every root it loads, also runs webpki beside it and panics
on any difference (PATH-T028, PATH-T029,
[path differential](testing.md#path-differential)); with the test-only
`crl-differential` feature, which it also enables, every CRL rssig's own CRL
reader reads is read by webpki too (CRL-T093,
[CRL differential](testing.md#crl-differential)); so a difference is a
finding too. A panic, an arithmetic or slice-bounds abort, a hang beyond the
per-input timeout, or memory growth beyond the limit is a bug. The targets do
not otherwise assert verdicts; accepting a forged signature is not something a
fuzzer can detect without an oracle. The path and CRL differentials are that
oracle for path building and CRL reading only, and only against webpki.
`detect_markers` has one too: the per-marker scans format detection used
before LIMIT-T014, kept as a test-only oracle, against which the single-pass
scan must agree on every input. `match_tsa_name` asserts what TSA-006
states of its matcher: the same input gives the same result; a GeneralName
is never a `tsa_name_mismatch` against a certificate whose subject (for a
directoryName) or only subjectAltName entry is that name; and matching is
symmetric, a directoryName against a subject and any other GeneralName
against a one-entry subjectAltName giving the same verdict with the two
names swapped, whenever both ways are a match or a mismatch.
`match_algorithm_protect` asserts that the value RFC 6211 makes of two
algorithms names them (CMS-023), and `match_signing_certificate` that the value
RFC 5035 makes of a certificate names it (TSA-011). `order_names`
has as its oracles the decoder each value goes to and x509-cert's: a
name put in order for it must read as the name written does, and be in order (LIMIT-T051). So has `written_names`: a
value that the extension's decoder and rssig's own reader of a scope's names both read must
give the same names (CRL-T130).

`compare_paths` can give both builders, under the `fuzzing` feature, the same
signature algorithms accepting any signature (`crypto::ANY_SIGNATURE`): a
mutated certificate would otherwise fail at its signature, and the checks
behind it (name constraints, ranking, the search limits) would go unreached.
The signature and key algorithm identifiers and the SubjectPublicKeyInfo's
structure are still judged; the key itself is not read. The real algorithms
are the default.

## Targets

| Target | Entry points | Seeds (by fixture extension) |
| --- | --- | --- |
| `parse_cms` | `SignedData::parse`/`inspect`, `SignerInfo`, `Attributes`, `AlgorithmIdentifier`, `TstInfo`, `ParsedTime` | `der`, `crl` |
| `parse_pe` | `Pe::parse`, `signature`, `authenticode_digest`, then CMS on the one blob | `exe` |
| `parse_cab_navx` | `Cab::parse`, `Navx::parse` and their digest ranges | `cab`, `navx` |
| `inspect` | The engine's `inspect::pe`, `cms`, `cab` and `navx`, and both reports of what they read | `exe`, `der`, `cab`, `navx` |
| `parse_msi` | `Msi::parse`, metadata and content digest streaming | `msi`, `msp` |
| `parse_appx` | `Appx::parse`, ZIP parts, content types, identities (the manifest Publisher grammar included), `BlockMap` | `msix`, `appx`, bundles |
| `parse_appx_publisher` | The manifest Publisher grammar on raw text, through the engine's fuzzing-only `fuzz_appx_publisher`; asserts every schema's reading agrees with the comparison's and that nothing read holds a backslash or passes 8192 characters | none |
| `parse_text` | `Powershell::parse`/`parse_xml`, `Wsh::parse` for each kind, `Rdp::parse` | script and `rdp` fixtures |
| `verify_binary` | `verify_as` for PE, MSI, AppX, CAB and NAVX | all binary container fixtures |
| `detect_markers` | Format detection's single-pass text-marker scan, through the engine's fuzzing-only `fuzz_detect_markers`; asserts it finds the markers the per-marker scans it replaced found, and that `format::detect` without a filename classifies as they did (LIMIT-T014); then `format::detect` with the input as its own filename | script, `rdp` and `cat` fixtures, and `stl` and `mof` fixtures of no supported format |
| `verify_text` | `verify_as` for each text format and for a security catalog, plus `verify` detection, including input of no supported format | script, `rdp` and `cat` fixtures, and `stl` and `mof` fixtures of no supported format |
| `verify_trusted` | `verify` against the committed test root and CRLs, with revocation required and disabled, each then with `allow_sha1`, then with both `allow_sha1` and the critical-TSA-EKU policy (`require_critical_tsa_eku`), then with the countersignature contentType allowance too (`allow_countersignature_content_type`, CMS-006), and the answer of each result, its certificates and CRLs included | container, script, `rdp` and `cat` fixtures |
| `verify_catalog` | `Verifier::with_catalog`: the input as the file, detected and as each text format, through the committed `listing.cat`, then as the catalog, for a fixed listed cabinet; each with `allow_sha1` off and on, under both signature policies. Asserts that an accepted file is named with its catalog, that a catalog which lists a file is accepted when it is given alone (CAT-005), and that `any` accepts whatever `all` accepts; builds the answer of each result too | container, script, `rdp` and `cat` fixtures |
| `verify_logged` | `Verifier::verify` with an injected logger that formats every record, compared with `verify`, under both signature policies; `any` must accept whatever `all` accepts (POLICY-001); builds the answer of each result too | container, script, `rdp` and `cat` fixtures, and `stl` and `mof` fixtures of no supported format |
| `trust_loading` | `TrustStore::add_roots`/`add_crl`/`from_system_roots`, then `verify_pe` of one fixed valid image | `der`, `crl`, `pem` |
| `verify_chain` | The test-only `harness::verify_chain` (feature `chain-harness`, TEST-T028): a run of DER objects as a signer and candidate intermediates, beside a fixed CA, against the committed test roots (`root.der`, `path-root.der`) and their CRLs, for each usage, with revocation required and disabled; then `harness::verify_chain_without_signer_usage` (PATH-T038), the same trust step without the signer's usage requirement; then `harness::verify_chain_without_signer_usage_with_policy_inputs` (PATH-T039), that step with policy inputs other than rssig's, with revocation required and disabled: bits 0 to 2 of the input's last octet set initial-explicit-policy, initial-policy-mapping-inhibit and initial-any-policy-inhibit, bit 3 an initial policy set (`path-chain-leaf-no-eku.der` asks for an explicit policy, and the path the step otherwise accepts fails, `the_chain_seed_reaches_the_policy_inputs`). The target only calls `run` in `engine/tests/common/verify_chain_input.rs`, which holds the time, store, CA, input split and calls, and which `engine/tests/chain_harness.rs` includes to check the seeds through it | `der` (`path-leaf.der` reaches an accepted code-signing path; `path-chain-leaf-no-eku.der`, a signer without an extKeyUsage then its issuer, one accepted without the signer's usage and, since PATH-T054, for codeSigning through PATH-007's EKU-free rule, TEST-T037) |
| `compare_paths` | The test-only `harness::compare_paths_input` (features `chain-harness` and `path-differential`, PATH-T028): rssig's own path builder and webpki on raw chains, as given, panicking on any difference ([path differential](testing.md#path-differential)). The input is split into DER objects by outer length, at most 24 (the rest is one more object, whole): each SEQUENCE is a certificate, the first the signer; a `[0]` holds a root; the last OCTET STRING holds control octets (bit 0 of the first: accept any signature; bits 1 and 2: the usage; the rest: the verdicts rssig's check gives the candidates offered); anything else is ignored. The committed path CAs and test roots are appended, so a seed of one committed certificate can reach a path | `der` (every committed certificate, the `path-*.der` ones included, among them the `path-policy-*.der` certificates with policy extensions, critical ones included, which exercise the differential's predicted difference, PATH-027, and `path-chain-leaf-no-eku.der`, which holds a signer then its issuer) |
| `match_tsa_name` | TSA-006's matcher of a TSTInfo `tsa` name (`check_tsa_name`), through the engine's fuzzing-only `fuzz_tsa_name` (TSA-T005), with the properties above: the input is a run of DER objects, the `tsa` field, the TSA certificate's subject, then up to eight subjectAltName `extnValue` OCTET STRINGs, each passing its contents as the value whatever they hold, and any other object passing as the value as it is (the rest is one more, whole), on a fixed certificate otherwise. The target only calls `run` in `engine/tests/common/tsa_name_input.rs`, which `engine/src/tests/tsa_name_seeds.rs` includes to check the seeds through it | `tsaname` (`fuzz-tsa-name-*.tsaname`: `fuzz-tsa-name-fixture-<n>-<fixture>.tsaname` for each distinct call of the matcher that verifying a committed fixture makes, recorded at the call and named after the first fixture by name to make it (`<n>` counts that fixture's seeds), then `fuzz-tsa-name-edge-*` seeds of a directoryName, dNSName, rfc822Name and otherName, of an empty and an oversized subjectAltName, and of an empty `tsa` field) |
| `match_algorithm_protect` | CMS-023's reader of a cmsAlgorithmProtect value, through the engine's fuzzing-only `fuzz_algorithm_protection`, with the property above: the input is a digest and a signature AlgorithmIdentifier, then the value | none |
| `match_signing_certificate` | TSA-011's reader of a signingCertificate or signingCertificateV2 value, through the engine's fuzzing-only `fuzz_signing_certificate`, with the property above: the input is a Name, the subject and issuer of a certificate, then the value, taken as each | none |
| `order_names` | The walk that puts the attributes of each RDN in DER order before they are decoded (`engine/src/set_order.rs`, LIMIT-T051), through the engine's fuzzing-only `fuzz_order_names`: the input, up to 8 KiB, taken for each kind of encoding that holds a name (a certificate, a CRL, a Name, a GeneralName, the value of each extension that holds names), and the value of each extension of the certificate or CRL it decodes as. Asserts the decoder of each reads it the same put in order as it was written, one value or one error at one octet, and that each RDN it is given is in the order of its attributes' octets, as `der` would otherwise sort it again in quadratic time. Asserts too that each value, taken for a certificate's subjectAltName, nameConstraints, cRLDistributionPoints, authorityKeyIdentifier and policyMappings, and the input taken for a GeneralName, is judged one element at a time as it is decoded whole, one answer and, but for a policyMappings, one error at one octet, and but for a GeneralName whose RDN repeats an attribute, which an extension's type alone refuses (PATH-048), the value with each UniversalString under its stand-in tag where it holds one (PATH-034; a GeneralName that does is not compared); a policyMappings against a reader for tests alone, a loop of its own that keeps every mapping (`check_judged`, LIMIT-T061). And that a Name the engine or x509-cert reads whole is one that is compared (PATH-033). And that the value of each extension that holds names, and of an extKeyUsage, is read where x509-cert reads it and written alike, and where x509-cert alone fails, fails there for an OID. And that an issuingDistributionPoint and an authorityKeyIdentifier read one name at a time have the fields and names, or the error, of one decoded whole (LIMIT-T054), an authorityKeyIdentifier that holds a UniversalString aside. And that the engine's certificate, CRL and Name (`engine/src/x509_model.rs`) read what x509-cert's do, but for an OID that is no DER OID (PATH-033) and an RDN that repeats an attribute (PATH-048) | `der`, `crl` |
| `written_names` | rssig's own reader of the names of an issuingDistributionPoint and an issuerAltName, which it asks where the extension does not decode, holds an OID const-oid refuses, or a name is no Unicode text (`engine/src/trust/written_names.rs`, CRL-T130), and of a CRL entry's certificateIssuer (CRL-087), through the engine's fuzzing-only `fuzz_written_names`: the input taken as each, and each such extension of the certificate or CRL, its entries included, it decodes as. Asserts that wherever both read the value, the names, the attributes of a relative name and the other fields are the decoder's | `der`, `crl` |
| `decode_x509` | The certificate and CRL objects (`x509::Certificate::from_der`, `x509::Crl::from_der`, LIB-T037), every reader, `to_pem` and `inspect::certificate`. Trust loading is the oracle for what decodes: for input that is not PEM, a certificate object is made exactly when `TrustStore::add_roots` loads the bytes or refuses them as `UnsupportedAnchor`, and a CRL object exactly when `add_crl` loads them. Asserts too that an object keeps the bytes it was given, that each reader of a certificate gives what the object's report holds for the field, every member of it, an undecoded extension being its reader's error with the report's reason and in the report's order, and that the PEM an object writes loads as its DER does. The readers of a CRL's header are called and what they give is compared with nothing: no report of a CRL holds them, and the unit test `a_crl_object_holds_the_header_the_engine_decodes` compares them with the engine's decoding over the committed `.crl` fixtures that decode | `der`, `crl` |
| `verify_retrieval` | `verify_with_crl_source` through in-memory sources (one with `fetch_each`): an input starting `MZ` is the signed artifact, any other the source's answer to every request for a fixed artifact whose signer and issuer list a distribution point, once as it is and once repeated past `MAX_RESPONSE_ENTRIES` (a response whose bodies are never loaded), and, for one input in sixteen (those whose octets sum to a multiple of sixteen), as the over-cap bodies of a certificate listing three points that a `fetch_each` source returns (the later ones are read as they pass, CRL-062); reaches retrieval ordering, the DER issuer walker, the envelope reader of a body that does not load or that is dropped unread (CRL-061, CRL-062, PEM blocks included), failure recording and the engine's limits | `exe`, `crl`, `der`, `pem` |
| `xml_steps` | The count of what a document's namespaces and attributes cost the XML parser (APPX-015, WSH-010), on raw text, through the engine's fuzzing-only `fuzz_xml_steps`: asserts that under any limit it is the whole count or more than the limit, and that for text that is read it is at least what the parser compared | `wsf` (two of attributes with the prefix `xml`), and `xml` (`fuzz-xml-steps-*.xml`: attributes of three prefixes for one namespace name, a tag that repeats `xmlns`, prefixes declared again on nested elements, a tag of declarations a count may stop in before a costly one, names of octets on both sides of a further step, prefixes declared again, the likes of the prefix `xml`, and names and white space the parser refuses) |
| `check_url` | `rssig::crl::check_public_http_url` on arbitrary text; an accepted URL must be plain `http` with no NUL character (TEST-T045 asks for the rest of what the product check refuses) | none |
| `compare_crls` | The test-only `fuzz_compare_crls` (feature `crl-differential`, CRL-T093): rssig's own CRL reader and webpki's on raw octets, as given, and, when they decode as a CRL without nextUpdate, as rssig judges it (its stand-in copy), panicking on any difference in the reading or its report but the predicted differences (CRL-T094, CRL-060, CRL-067, CRL-056, CRL-071, CRL-076, CRL-006, CRL-077; [CRL differential](testing.md#crl-differential)) | `crl` (every committed CRL) |
| `policy_tree` | The test-only `harness::process_policies` (feature `chain-harness`, PATH-T039): rssig's RFC 5280 section 6.1 policy processing (PATH-027) on a path given as its certificates' policy extensions, with each of the four policy inputs. The first octet sets the inputs and which of the first four certificates are self-issued; the rest is split into DER objects, the k-th extension k % 4 (certificatePolicies, policyMappings, policyConstraints, inhibitAnyPolicy) of certificate k / 4, a NULL leaving it out. Asserts the tree never holds more than its 1,000 nodes, and that a path whose steps pass 100,000, a whole search's allowance, fails (PATH-029, CVE-2023-0464) | none |

`verify_binary` and `verify_text` use `VerifyOptions::integrity_only`.
`verify_binary` repeats every format, including CAB and NAVX, with `allow_sha1`
to reach the legacy digest branch.

`verify_trusted` and `trust_loading` cover configured-root trust from both
sides. `verify_trusted` fixes the store (`root.der`, `good.crl`,
`good-intermediate.crl`) and mutates the artifact and its embedded, untrusted
certificates, reaching path building, EKU and time checks, and CRL
applicability. `trust_loading` fixes one valid image (`good-pe64.exe`) and
mutates the roots or CRLs it is verified against.

All four use a fixed validation time and perform no clock, system-root,
network, or filesystem access, so runs are reproducible. `verify_retrieval`
drives the engine's retrieval through an in-memory source, so its `.crl` seeds (the CRL-T113 and CRL-T122 fixtures among them) reach the lenient reader of the CRL envelope (`engine/src/trust/loading/lenient_framing.rs`); the application's
HTTP transport (`rssig::crl::HttpCrlSource`) is **not** fuzzed beyond its URL
check (`check_url`).

`fuzz/targets.txt` is the single list of targets and their seed extensions.
The seeding script, the Makefile, and CI all read it.

## Running

```sh
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --version 0.13.2 --locked

make fuzz                         # seed, then 30 seconds per target after it has loaded its corpus
make fuzz FUZZ_SECONDS=3600       # longer local run
make fuzz FUZZ_TARGETS=parse_pe   # one target
make fuzz FUZZ_JOBS=4             # four targets at a time, each up to a core and 2 GiB
make fuzz-cmin                    # shrink local corpora to inputs that add coverage
cargo +nightly fuzz run parse_pe -- -max_len=131072 -timeout=10
```

`make fuzz` invokes cargo through `rustup run nightly`, so it works when a
Homebrew `cargo` is first on `PATH`, and passes the host `--target` explicitly:
a prebuilt (musl) cargo-fuzz binary otherwise selects a musl target that the
address sanitizer cannot use. Add `--target <host triple>` when calling
`cargo fuzz` directly with such a binary. Every target runs even after one
fails; the failures are listed at the end. Each line of output starts with its
target's name, so `grep '^parse_pe: '` reads one target of a saved log
(`every_target_runs_and_each_that_failed_is_named`). `make fuzz-cmin` takes
`FUZZ_JOBS` too.

`FUZZ_SECONDS` count from the end of the loading, when libFuzzer prints `INITED`.
Its own `-max_total_time` counts the loading too: until BUILD-T080 three targets
ended every six-hourly run read (53036764082, 52938490317, 52836391271) before they
tried a new input, `verify_trusted`, `verify_logged` and `verify_retrieval`, whose
loading took 208 to 275, 87 to 106 and 168 to 203 seconds of a run of 60. So
`fuzz/each-target.sh` ends a target with libFuzzer's `-stop_file`, gives it `-reload=0`
(else it runs the seeds just copied a second time in those seconds), and a target that
tried no input but those of its corpus fails
(`a_target_has_its_seconds_after_it_has_loaded_its_corpus`). Nothing but the job's
timeout bounds the loading.

`make fuzz-seed` (or `fuzz/seed-corpus.sh`) copies committed fixtures into
`fuzz/corpus/<target>/`. The corpus, `fuzz/artifacts/`, and `fuzz/target/` are
git-ignored; fixtures remain the single committed source of seeds. Seeding only
copies files: it never executes, opens, or installs a fixture.

`fuzz/seed-exclude.txt` lists fixtures the script keeps out of every corpus: one
fixture file name per line, then the reason. A fixture belongs there when one
input, in a target that runs alone, exceeds the 10 second per-input timeout under the fuzz build's sanitizers
though its work is bounded (BUILD-T025), or when it is longer than the 128 KiB
maximum input, which libFuzzer would cut short
(`every_seed_fixture_over_the_fuzz_input_limit_is_excluded` fails when such a
fixture is not listed). `limit-containers-65.msixbundle` (204 KB) and
`bad-wsh-markup.wsf` (4 MiB) are listed for their size. `good-intermediate-behind-repeated-decoys.exe` is listed for the
timeout (PATH-T049): it drives the path search through about 78,000 of its 262,144
path-build calls (LIMIT-001; `engine/src/tests/path_limit_certificates.rs` counts 77,659 for one copy of each decoy), a fraction of a second in a release build, and timed out
`verify_trusted` in CI. `good-intermediate-behind-crossing-decoys.exe` (212,023
calls) and `bad-intermediate-behind-more-crossing-decoys.exe` (all 262,144) are
listed for the same. Each fixture stays in the spec suite. Before it seeds,
the script also deletes from every existing `fuzz/corpus/<target>/` each file
whose bytes equal a listed fixture, whatever its name, because CI restores a
cached corpus (`.github/workflows/fuzz.yml`, "Restore the accumulated corpus")
that can hold minimized inputs named by hash. `make fuzz` seeds before it
fuzzes, and `make fuzz-cmin` runs `fuzz/seed-corpus.sh purge` (the deleting
alone) first. The script fails when
`seed-exclude.txt` is missing.
`tests/repository/fuzz_seed_exclude.rs` fails when a listed fixture does not
exist or has no reason, or when a seed fixture over the maximum input is not
listed.

Default limits are a 128 KiB maximum input, a 10 second per-input timeout
(`FUZZ_TIMEOUT`; 20 in the [fuzz job](#continuous-integration)), and
a 2 GiB memory limit. Every committed seed is within the 128 KiB input limit:
a fixture over it is listed in `fuzz/seed-exclude.txt`, as libFuzzer would cut
it short.

## Continuous integration

`.github/workflows/fuzz.yml` runs `make fuzz` in one job, four targets at a
time (`FUZZ_JOBS`), so all targets share one build:

| Trigger | Per target | Corpus cache |
| --- | --- | --- |
| Schedule on `main` every six hours, at 02:13, 08:13, 14:13 and 20:13 UTC | 60 seconds | Restored, minimized, saved |
| Weekly schedule on `main`, Mondays 03:17 UTC | 900 seconds, or the most a manual run may ask for if less | Restored, minimized, saved |
| Manual dispatch | `seconds` input, at most 16,200 divided by the rounds of four targets (`the_rounds_of_targets_share_270_minutes`): 270 minutes of fuzzing, leaving 75 of the 345-minute job for the build, the loading of each corpus, the cache and minimization | Restored, minimized, saved |

Four at a time are not four times the work on GitHub's machine. In run 53044165671
(2026-12-31) a target made about half the runs a second it made alone in run
52997869833 (the median of 26 targets is 53%), and loading a corpus, where that took over five
seconds in the earlier run, took 1.6 to 2.1 times as long. Against run 53012014275, on a faster machine, it is 38%, and 2.4 to
3.1 times. libFuzzer's limit on an input is of the clock, so the job allows 20
seconds, about the work of 10 in a target that runs alone on the slower machine
(`an_input_has_twice_the_time_where_four_targets_share_the_machine`). With 10,
`verify_trusted` timed out in that run on the seed `limit-rdp-signers-64.rdp`, whose
work is bounded: 3.5 seconds on an idle machine, 26 ms in `rssig verify`.

The six-hourly and weekly durations shrink to that most when they would exceed
it, so adding targets never fails those runs; a larger manual `seconds` input is refused.

A push to `main` starts no fuzz run (owner, 2026-12-23, BUILD-T043), and neither
does a pull request (owner, 2026-12-23, BUILD-T048). So no check of a pull
request finds a crash that only fuzzing finds. The next run on `main` after the
merge is the first that can: one is due every six hours, GitHub starts scheduled
runs of this workflow hours late (the five weekly ones of 2026-11-23 to
2026-12-21 by 7 to 16 hours, the first six-hourly one by 4), and it may
drop one: from 2026-12-23 20:13 to 2026-12-25 09:00, when seven six-hourly ones
came due, five started, at 00:14, 08:45 and 19:56 on the 24th and at 00:08 and
08:56 on the 25th; GitHub does not say for which time each was. The run
that shows the crash covers every merge since the last.

A session starts the workflow by hand for no pull request and no push, and never
without need (owner, 2026-12-23, BUILD-T043, for a push; "fuzz only on main, not
on pr" and "make sure a agent do not run it unnecessary"). BUILD-T048 reads one need from that so far,
the run the [release checklist](release.md#release-checklist) asks for; a task
that needs another run on `main` names it in its scope. To fuzz a change before
its merge, run the target it touches locally
(`make fuzz FUZZ_TARGETS=<target>`, under [Running](#running)).

No run is cancelled while it runs, as it saves the corpus only at its end: a
newer one of the same schedule, or a newer manual one of the same branch, waits.
GitHub lets
[one run wait](https://docs.github.com/en/actions/concepts/workflows-and-actions/concurrency)
in such a group, and a newer one replaces it. So a six-hourly run is lost when
two more arrive while one still runs: when one lasts about two periods, which the
job's timeout of under six hours rules out, or when GitHub starts late ones close
together. The run that replaced it fuzzes the same `main` or a newer one. The two
schedules wait apart, so a six-hourly run never replaces a waiting weekly one.

The cached corpus accumulates inputs across runs, so each run starts from what
earlier runs discovered instead of from the fixtures alone. Before a run saves the
corpus it adds to its own the newest corpus another run of its branch saved
while it fuzzed, since the next run restores only the newest save; one saved
while it minimizes is missed. GitHub
[searches a branch's own saves first](https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching)
and those of `main` only when it finds none, so a manual run on another branch
restores the corpus of `main` until that branch has a save of its own, and then
that one alone; `main` never reads it. Crashing inputs are
uploaded as a workflow artifact, `fuzz-artifacts-<attempt>`, kept 14 days.

A run in which a target fails is red and still shrinks and saves the corpus,
unless it is cancelled (owner, 2026-12-24, "Shrink and save (Recommended)",
BUILD-T047, PR #406). It first deletes each input that failed (each
file of `fuzz/artifacts/<target>/` but a `slow-unit-` one, which failed nothing)
from that target's corpus, by its bytes, since the shrink alone keeps an input
that leaks and can keep one over it by little more than half the timeout (it kept a planted one
of each, 2026-12-24, cargo-fuzz 0.13.2). It then shrinks the
corpus and saves it as a passing run does. The shrink drops every other input
that crashes, runs out of memory or is seen to hang in it, unless that target's
merge fails (BUILD-T056), so a bug that many inputs reach can take most of that
target's corpus, or all of it, out of the save the next run restores.

The inputs the targets stopped on are uploaded before any of this. The shrink adds
those it drops for failing, and all of them are uploaded before the save, as
`fuzz-artifacts-<attempt>-shrink`. When an upload fails, nothing is saved. A green
run can have that artifact too: a `crash-`, `timeout-` or `oom-` file in it is a
finding all the same, and a `slow-unit-` file failed nothing. An empty `crash-`
file there (`crash-da39a3ee5e6b4b0d3255bfef95601890afd80709`) can be a leak: it is
seen only when the shrink of a target ends, so the file does not hold the input,
which can still be in the corpus, and the log of "Minimize the corpus" has the report.

So a later run starts without the dropped inputs, but for the committed seeds, and
can pass while the bug is still there: **a green run after a red one does not show
that the finding is fixed.**

When the shrink fails, as it does when a target no longer builds (the others are
still shrunk) or after 60 minutes, the run is red and nothing is saved, whether or not a target failed.

The six-hourly runs are a regression smoke
test; the weekly run is the one expected to find new behavior. The nightly
toolchain is not pinned, so a toolchain regression can fail this workflow
independently of a change.

`make lint`, and CI's stable Lint job, run `make fuzz-lint`:
`fuzz/check.sh`, then rustfmt and Clippy on the fuzz crate. Clippy type-checks
every target, so an `rssig-engine` or `rssig` API change that breaks one fails a
pull request's Lint without nightly. No check of a pull request builds the
targets as `cargo fuzz` does, on nightly with the sanitizer and linked, so a
break that only that build shows appears in a run on `main`. No build-only check
is added (owner, 2026-12-24, "No, drop it (Recommended)";
BUILD-T049, PR #402): no such break was seen in 580 finished runs
since 2026-12-01 (503 on pull requests, 77 on main), and the one build break at
any date, among finished runs, is run 44273409751 of 2026-11-18; cancelled runs
were not read.

### A scheduled run to handle

A failed scheduled run blocks nothing and shows on no pull request, and GitHub
notifies one user, the last to change a `cron` line of the workflow. So
`make status` lists each scheduled run that may hold a finding
(`the_status_script_lists_each_scheduled_fuzz_run_until_it_is_handled` has which)
until `fuzz/handled-runs.txt` says it is handled; no later green run takes it
off. A run started by hand is not listed: whoever starts it reads it.

A session whose `gh` cannot read the runs gives them as `STATUS_FUZZ`
(the head of `scripts/status.sh`).

1. Open a draft pull request `docs: handle fuzz run <run ID>`. If an open one
   names the run, stop, or go on with it when its session has stopped.
2. Read every attempt that `fuzz/handled-runs.txt` does not count yet, not the
   last alone, whatever the run ended in:

   ```sh
   gh api "repos/<owner>/<name>/actions/runs/<run ID>/attempts/<n>/jobs" --jq '.jobs[].id'
   log="$(mktemp)"
   gh api "repos/<owner>/<name>/actions/jobs/<job ID>/logs" > "$log"
   grep -E 'Test unit written to .*/(crash|leak|timeout|oom)-' "$log"
   ```

   libFuzzer prints that line for each input it stops on or drops in the shrink,
   so the log decides, and no artifact is needed for it.

   | The attempt | Is |
   |---|---|
   | the search prints a line | a finding, in a cancelled or green run too |
   | it failed, and the search prints nothing | what the failed step's log says: a target that does not build is a finding, a broken toolchain or runner is none |
   | else, as a run cancelled with no such line, or `slow-unit-` files alone | no finding |
   | its log cannot be read, though its job ran a step | not handled yet |

3. Each finding has an open task, which follows
   [Handling a finding](#handling-a-finding): the one that has it already, or a
   new one this pull request opens, `required` in the open milestone if there is
   one. The task's document says where the input is: the artifact and the day it
   expires, or the log, which prints the input of a target that stopped under
   "Output of `std::fmt::Debug`". An input whose SHA-1, in its file's name, is a
   committed fixture's may be fixed on `main` already. A finding that no longer fails on
   `main`, where an ordinary test covers it, needs no task and no new fixture.
4. The pull request writes the run's one line in `fuzz/handled-runs.txt`, or
   changes the one it has: its ID, the number of the last attempt read, and the
   task, the fix, or why there is no finding.

Do it soon. The artifacts are kept 14 days: with them goes an input the shrink
dropped, and `make status` no longer lists its green run. A failed run stays listed among the newest 100 failed
ones, any other among the newest 100 scheduled ones, some weeks.

## Maintenance

`fuzz/check.sh` needs no fuzzing toolchain and fails when:

- `fuzz/targets.txt`, `fuzz/fuzz_targets/*.rs`, and the `[[bin]]` entries in
  `fuzz/Cargo.toml` name different targets; or
- a package shared with the root `Cargo.lock` has no version in common with
  it, meaning fuzzing would exercise dependencies that do not ship.

After changing the root `Cargo.lock`, resynchronize the fuzz lockfile:

```sh
cp Cargo.lock fuzz/Cargo.lock
cargo metadata --manifest-path fuzz/Cargo.toml --format-version 1 >/dev/null
```

Cargo keeps the copied versions and only adds the fuzz-only packages.

The `verify_chain` target only calls `run` in
`engine/tests/common/verify_chain_input.rs`, which holds its time, store,
CA, input split and harness calls, and which `engine/tests/chain_harness.rs`
includes too: its seed tests check through `run` that `path-leaf.der` and
`path-chain-leaf-no-eku.der` reach accepted paths, and
`the_verify_chain_target_runs_the_shared_file_and_nothing_else` fails if the
target's code (comments aside) is anything but that call. `make lint`
type-checks the target with Clippy, so the shared file must type-check there too.

The `match_tsa_name` target likewise only calls `run` in
`engine/tests/common/tsa_name_input.rs`, which the engine's unit tests in
`engine/src/tests/tsa_name_seeds.rs` include:
`every_seed_reaches_the_matcher_as_its_fixture_does` checks that each seed
reaches the matcher, and that one taken from a fixture gets the verdict the
fixture's own verification got; `the_tsa_006_fixtures_are_seeds` that
every TSA-006 fixture that reaches the matcher gives one, and that
`tsa-extensions.exe`, whose token has extensions and no `tsa` field, gives
none; and
`the_match_tsa_name_target_runs_the_shared_file_and_nothing_else` that the
target is that call. The seeds are committed fixtures built by the
`tsa_name_seeds::write` generator, last in `CLI_GENERATORS`, which verifies
every other fixture. So the seeds change whenever the calls the fixtures
make of the matcher do: when a fixture is added or changed, or a verifier
change makes one start or stop reaching the matcher, which
`committed_fixtures_match_their_generators` reports. Then run
`cargo test --locked regenerate_tsa_name_seeds -- --ignored` and update the
manifest.

When adding a parser or public entry point, add a target (source file,
`[[bin]]`, and a `targets.txt` line) in the same change. Every few months, run
`cargo +nightly fuzz coverage <target>` and check that the parser and verifier
modules a target is meant to reach are actually covered; a passing run only
shows that nothing crashed.

## Handling a finding

1. Reproduce: `cargo +nightly fuzz run <target> fuzz/artifacts/<target>/<file>`.
   The time it prints may cover two executions, the second to look for a leak; to
   time a slow input, add `-- -detect_leaks=0`.
2. Minimize: `cargo +nightly fuzz tmin <target> <file>`.
3. In the order of [AGENTS.md](../AGENTS.md), "Code": commit the minimized
   input under `tests/fixtures/` with manifest provenance, add a case to
   `tests/cases.json` and a named Rust test, observe the failure, then fix.
4. Never commit a crashing input only to the fuzz corpus; ordinary tests must
   cover the regression without the fuzzing toolchain.
5. Never weaken a target to pass.

## Recorded runs

| Date | Duration | Result |
| --- | --- | --- |
| 2026-11-18 | 7 minutes per target (the first eight targets), 4 cores, Linux x86-64, about 9.9 million executions in total | No panics, timeouts, or memory-limit failures in any target. |
| 2026-11-18 | 6 minutes each for `verify_trusted`, `trust_loading`, and the revised `verify_binary`, same host, about 0.8 million executions in total | No panics, timeouts, or memory-limit failures. |
| 2026-12-08 | 12 minutes of `match_tsa_name` (TSA-T005), 4 cores, Linux x86-64, about 2.0 million executions from its first 13 seeds (before the `edge-empty-field` seed, and with subjectAltName values unframed); coverage grew from 2,319 to 3,646 edges and the corpus to 1,294 inputs | No panics, timeouts, or memory-limit failures in the engine or its properties. An earlier run found a panic in the target's own harness on an empty `tsa` field, fixed before merge (`an_empty_tsa_field_is_malformed_in_the_target`). |
| 2026-12-09 | 5 minutes of `match_tsa_name` after its subjectAltName values were framed as `extnValue` OCTET STRINGs, same host, about 0.25 million executions from its 14 seeds; coverage grew from 2,386 to 3,371 edges | No panics, timeouts, or memory-limit failures. |
| 2026-12-31 | Run 53044165671: 300 seconds per target, all 27, four at a time, GitHub's machine, 45 minutes in all | `verify_trusted` timed out while it loaded its corpus and was not fuzzed: the machine's load, no defect of the engine (BUILD-T079). No panics or memory-limit failures. |
| 2026-12-31 | Run 53053380181: the same with 20 seconds an input, 43 minutes in all | No panics, timeouts, or memory-limit failures. `verify_trusted` only loaded its corpus, in 372 seconds, and tried no new input (fixed by BUILD-T080). |

Short runs find shallow bugs only. An absence of findings here is not evidence
that deeper states are safe.
