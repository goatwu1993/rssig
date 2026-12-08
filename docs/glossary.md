# Glossary

The words below have one meaning each across the code, the docs, `TODO.md` and
`AGENTS.md`. Use them this way; when a new term is needed, add it here in the
same change.

## Behavior

| Term | Meaning | Not to be confused with |
|---|---|---|
| **policy** | A behavior the caller **selects**: `VerifyOptions` and its `RevocationPolicy`, integrity-only mode, `--no-revocation`, the `--allow-sha1` opt-in, the `--require-critical-tsa-eku` opt-in, the **signature policy**, a `CrlSource`'s own URL policy. The `POLICY-` index records the verification modes, the signature policy and how a result reports the critical-TSA-EKU policy (POLICY-005); the SHA-1 opt-in is `ALG-`, the critical-TSA-EKU opt-in (the critical-TSA-EKU policy) is `TSA-` (TSA-003) and a source's URL policy is `CRL-`. | Fixed behavior, which is a rule. |
| **signature policy** | Which of a file's signatures must verify: `all` (the default) or `any`, `--signatures` on the CLI and `VerifyOptions::signatures` (`SignaturePolicy`) in the library ([POLICY-001](policy.md#policy-001-the-signature-policy-selects-which-signatures-must-verify)). | A **verification mode**, which selects the checks each signature gets. |
| **primary signature** / **nested signature** | A primary signature is a SignerInfo of the envelope a format embeds (each signer of each PE certificate-table entry), which must verify through itself or, under `any`, one of its nested signatures, apart from every other primary; a nested signature is a SignerInfo in a SignedData carried by another signature's SpcNestedSignature unsigned attribute. Each is one **signature**, checked on its own ([CMS-013](cms.md#cms-013-a-nested-signature-is-verified-like-the-primary-one)). | A timestamp or countersignature, which vouches for a signature's time and is not an alternative signature. |
| **set aside** | What `--signatures any` does with a signature's own failure (a code `own_failure` places as the signature's, with a typed layer): records it as that signature's outcome and goes on checking the others ([POLICY-002](policy.md#policy-002-under-any-each-primary-verifies-on-its-own-and-only-a-typed-signature-failure-is-set-aside)). | A **fatal error**, which no policy sets aside. |
| **fatal error** | A failure that fails the file and stops verification under both signature policies: a primary envelope that cannot be parsed, a container or format error, an exhausted budget or the nesting limit, or an error with no code of its own ([POLICY-001](policy.md#policy-001-the-signature-policy-selects-which-signatures-must-verify), [POLICY-004](policy.md#policy-004-a-signatures-failure-carries-the-outcomes-checked-so-far-and-a-fatal-error-carries-none)). | A signature's own failure, which `any` sets aside. |
| **bundle binding** | How an MSIX/AppX bundle member is tied to its bundle's signer: through a signing certificate, compared by `certificate_sha256`, whose signature verified on both sides; the first primaries' under `all`, any verified signature's under `any` ([POLICY-002](policy.md#policy-002-under-any-each-primary-verifies-on-its-own-and-only-a-typed-signature-failure-is-set-aside)). Otherwise `appx_publisher_mismatch`. | The AppX Publisher binding, which ties a manifest's Publisher to its own signing certificate's subject. |
| **signature outcome** | One signature's own result in a report, `signature_outcomes`: verified, or failed with its own error ([POLICY-003](policy.md#policy-003-a-result-names-the-signature-policy-and-every-signatures-outcome)). | The file's result, which the signature policy derives from the outcomes. |
| **rule** | Fixed verifier behavior that no option turns off, stated in prose ("the best usable CRL decides"). A decision entry states one rule, or what one policy does. | A policy, which is selectable. |
| **engine** | The `rssig-engine` package (`engine/`): parsing, inspection, verification and CRL retrieval (`Retrieval` in `engine/src/retrieval.rs`). It judges evidence over what its caller supplies and bounds what it records and accepts back. It reads no files, clock or network, enumerates no OS roots, and makes no fetch policy ([where the engine ends](crl-retrieval.md#where-the-engine-ends-and-the-application-begins)). | The **application**, or a `CrlSource`. |
| **application** | The `rssig` package (repository root): the CLI and the defaults the engine leaves to its caller, namely `HttpCrlSource` (`src/crl.rs`), OS roots (`src/roots.rs`), host limits and the default policy the CLI builds from its flags. | The engine. |
| **collaborator** | Something the engine's caller injects for the engine to call, behind an interface the engine defines: a `CrlSource` for CRLs, a `Logger` for diagnostics. A collaborator supplies or observes; it never decides a verification result. The application's `HttpCrlSource` is its default CRL collaborator, and `rssig::cli::Host` carries the ones an embedder of the CLI injects. | A **policy**, which the caller selects as data (`VerifyOptions`). |
| **source** | A `CrlSource`: what the engine asks for CRLs. It decides what to fetch, from where, and how often and how much (requests, URLs, time, bytes on the wire); the application's `HttpCrlSource` is the default one. | The engine, or the CLI that builds one. |
| **fetch policy** | The source's decisions on what to fetch and how much: schemes, destinations, redirects, and the totals of requests, URLs, time and wire bytes (CRL-023, CRL-039). A new one goes in `HttpCrlSource`, not `Retrieval`. | A **policy**, which the caller selects; a source's URL policy is one kind of fetch policy. |
| **check** | The code or verification step that enforces a rule ("path checks", "signature checks"). | |
| **profile** | The supported subset of an external format or standard, for example the [timestamp profile](timestamp-profile.md) of RFC 3161. | |
| **verification mode** | One of the selectable policies above: trusted, integrity-only or revocation disabled. | |
| **path builder** | What finds certificate paths from a signer through the untrusted candidates to a configured root, behind the crate-internal seam in `engine/src/trust/path.rs` (`PathBuilder`, PATH-T027). rssig's own (`trust/rssig_path/`, PATH-T028, [path builder](path-builder.md)) is the one production uses (PATH-T029); webpki's (`trust/webpki_path.rs`) runs only in test builds, in the **path differential**. It applies its own checks to each candidate path and ranks the failures across candidates. | rssig's **path checks**, which the builder offers each candidate to. |
| **CRL reader** | What decides whether a CRL is usable apart from rssig's own CRL rules (its version, extensions, issuingDistributionPoint form and entries), returning rssig's `CrlReading` (`engine/src/trust/crl_reading.rs`, CRL-T083). rssig's own (`trust/rssig_crl.rs`, CRL-T093, CRL-056) is the one production uses; webpki's (`trust/webpki_crl.rs`) runs only in test builds, in the **CRL differential**. | rssig's CRL evaluation, which judges a CRL's signature, issuer, scope, time and listings and alone decides revocation. |
| **candidate path** | One path a path builder offers rssig's path checks: the signer's issuers up to an anchor, and the configured roots that anchor stands for (`CandidatePath`). rssig's checks accept it or reject it with a typed `PathRejection`. | The accepted path, the candidate the checks passed, where the search stops. |
| **decisive failure** | The failure a path builder's ranking keeps across every candidate of a search that found no path (`Decisive`): one of rssig's rejections, a search limit, an unknown issuer, or one of its own. `path_error` reports it unless one of rssig's rules replaces it. | |
| **path differential** | The test-only check (feature `path-differential`, PATH-T028, reversed by PATH-T029) that runs webpki beside rssig's own path builder on every search and every root loaded, replays to webpki the verdicts rssig's path checks gave rssig's builder's candidates, and panics on any difference ([testing](testing.md#path-differential)). | The revocation cross-check (CRL-T011), which re-runs webpki's revocation check on an accepted path. |
| **CRL differential** | The test-only check (feature `crl-differential`, CRL-T093) that reads every CRL rssig's CRL reader reads with webpki's too and panics on any difference in the reading or its report ([testing](testing.md#crl-differential)). | The path differential, which compares path searches. |
| **fail closed** / **fail open** | How a rule treats missing, malformed or unsupported evidence: failing closed rejects there; failing open would accept there. rssig fails closed ([AGENTS.md](../AGENTS.md#architecture-and-constraints)). An explicit integrity-only or no-revocation mode is a policy the caller selects, not failing open. | |
| **vulnerability** | A defect [SECURITY.md](../SECURITY.md#what-counts-as-a-vulnerability) asks to be reported privately: above all accepting what rssig's own rules reject, then unbounded work or a crash on hostile input, a network request an input can provoke beyond the built-in source's [fetch policy](crl-retrieval.md), or a rejection of a valid file outside a documented boundary that lets an attacker make a valid signature look invalid in a way a user would act on (another such rejection is an ordinary bug). | A disagreement with Windows policy alone, which rssig does not claim to match. |
| **independent review** | A review of rssig's code, decision entries or specification by a person or organization outside the project and its AI-assisted reviews; none has been done ([security review](security-review.md)). | The `/review-loop` rounds, passing tests, fuzzing or coverage, which are not an audit. |

External policies keep their own names: Windows trust and code-integrity
policy, Group Policy, PowerShell execution policy, the RFC 3161 TSA policy OID,
X.509 `certificatePolicies`, and other tools' policies.

## Decisions

| Term | Meaning |
|---|---|
| **decision** (entry) | A numbered statement of one rule, or of what one policy does, with its reason, `PREFIX-NNN` ([format](decisions.md#entry-format)). |
| **decision index** | The file holding one prefix's entries, such as [crl.md](crl.md); listed in [decision indexes](decisions.md). |
| **skeleton index** | An index with candidate rules but no numbered entries yet. |
| **Status** | `Decided` (argued right; changes only with the owner's approval), or `Observed` (current behavior, kept visible). |
| **Decided by** | Who or what settled a Decided entry: the owner, Microsoft's documentation (Windows formats), the references, or a written argument. |
| **reference** (implementation) | A read-only implementation cited as evidence: OpenSSL and Bouncy Castle for the underlying crypto; osslsigncode, jsign and relic for Windows formats where Microsoft documents nothing or contradicts itself ([AGENTS.md](../AGENTS.md)). |
| **tiebreaker** | Another implementation, named with its commit in the entry that uses it, that settles a Windows-format point on which osslsigncode, jsign and relic disagree. |
| **Pins** | Whether an entry pins **acceptance** (verifies or rejects) or **diagnostics** (which code, stage, detail or request, or which member an accepted result reports). |
| **candidate rule** | An unnumbered rule in an index's "Candidate rules" section, waiting to become an entry. |
| **claim** | The assignment of a case without a decision to one index and candidate rule, in `tests/decision-claims.json`. |
| **reindex** | An owner-approved change that moves, merges or renumbers entries and renames their cases; its PR description lists the old-to-new mapping ([IDs](decisions.md#ids)). |
| **owner question** | A question only the repository owner can settle, asked and answered in the Claude conversation ([AGENTS.md](../AGENTS.md#pre-10-flow) says when; the `owner-question` skill says how). |

## Specification and tests

| Term | Meaning |
|---|---|
| **spec** (specification) | `tests/cases.json`, its schema, the fixtures and `tests/fixtures/manifest.json`: what any implementation of the CLI must do. |
| **case** | One entry in `tests/cases.json`: a command, its inputs and the expected result. |
| **fixture** | A committed input file under `tests/fixtures/`, with provenance in the manifest. |
| **injected answer** | What a case's injected CRL source returns for one certificate it is asked about (`crl_certificate_responses`): a fixture file name, or a scripted answer. Not an *answer by certificate* (CRL-034), which is a body that loads as a CRL of the certificate's issuer; an injected answer may hold none. |
| **scripted answer** | An injected answer written out in a case: the response's bodies and failures, or the error the source fails the whole request with ([testing.md](testing.md)). |
| **named test** | A Rust test under `tests/cli/` that checks one fixture in-process. |
| **case verdict** | What a case came to in a specification run: its exit code, the document's `ok`, and each result's `ok`, error `code` and `stage` ([testing.md](testing.md#verdict-report)). |
| **verdict report** | The list `make verdict-report` prints of every case whose case verdict a change moves against its merge-base, reject-to-accept first, per input (TEST-T031, [testing.md](testing.md#verdict-report)). |
| **review ledger** | The list, under "Review ledger" in a PR's description, of every review finding already judged, with its judgement (fixed, tracked or invalid), round and the head commit each round reviewed; given to each review round so a judged finding is not raised again ([review-loop](../.claude/skills/review-loop/SKILL.md)). |
| **repository check** | A test in `tests/repository.rs` of a committed file no product code reads, such as a project skill, or of a source convention the compiler cannot check, such as text-only anyhow contexts ([testing.md](testing.md#repository-checks)). |
| **project skill** | A Claude Code skill committed under `.claude/skills/<name>/SKILL.md`, such as `review-loop`; its frontmatter is checked by a repository check. |
| **pinned result** | A case's expected result; every one needs a decision ([AGENTS.md](../AGENTS.md#pinned-expectations)). |
| **capability** (PKITS) | Something NIST PKITS lets an application process or not, with a result for each: policy processing, delta CRLs, a name-constraint form, a distribution point or CRL form. The PKITS harness judges each test by the result for rssig's capabilities (`CAPABILITIES` in `pkits/src/main.rs`, [PKITS harness](pkits.md#what-pkits-expects-of-rssig)). | A **policy**, which the caller selects; X.509 certificate policies. |
| **judged** / **not judged** (PKITS) | Whether the PKITS harness compares a test's verdict with its expected result for rssig (PKITS's, or the harness's own reading): a test that sets an input rssig does not take, or applies only with a capability rssig lacks, is not judged, though it still runs under the path differential ([PKITS harness](pkits.md#how-a-test-is-judged)). | A **case verdict**, which the verdict report compares between two trees. |
| **harness's own reading** (PKITS) | The expected result the PKITS harness gives a test for which PKITS gives no result for rssig and no requirement PKITS tests settles one (4.15.2 to 4.15.10, "only relevant to those applications that can process the deltaCRLIndicator extension"), marked `~` in `pkits/expected.tsv`: judged and triaged as a regression expectation, but counted apart from PKITS's results ([PKITS harness](pkits.md#how-a-test-is-judged)). The results of 4.9 to 4.12 are not one: RFC 5280 section 4.2 settles them, and PKITS 4.16.2 tests that requirement. | PKITS's result, which NIST's suite gives. |

## Retrieval

| Term | Meaning | Not to be confused with |
|---|---|---|
| **point** | One URL a certificate lists in its `cRLDistributionPoints` extension, where its CRL may be fetched; offered to a `CrlSource` in a request ([crl-retrieval.md](crl-retrieval.md)). | A CRL's issuingDistributionPoint scope, which names the point a CRL covers (CRL-030). |
| **replay** | A body or failure a source returns again for a point it answered earlier in the same verification, from its own memory rather than new work ([CRL-051](crl.md#crl-051-each-certificate-records-what-its-own-request-yielded-reuse-is-the-sources)). The engine remembers no body: it decodes, hashes and charges a replayed one like any other; the built-in source replays at most 16 MiB per verification (`MAX_REPLAY_BYTES`). "Answered from memory" says the same of the point. | A second fetch of the same URL, which is new work. |
| **screening** | The engine's input hygiene on URLs (`hygienic_url`): one with control characters, whitespace or credentials, or that does not parse as an absolute URL, is withheld, never passed on, logged or reported ([CRL-023](crl.md#crl-023-the-source-decides-transport-the-core-screens-hygiene-only), [CRL-038](crl.md#crl-038-a-uri-that-is-not-an-absolute-url-is-never-offered-to-a-source)). | A source's transport policy, which decides what it may fetch (CRL-023). |
| **withheld spelling** | A URL a source names that normalizes to a point (the WHATWG URL serialization) but fails screening, such as the point with a trailing tab. It names that point, and the report records it as the point as listed, never as given ([CRL-055](crl.md#crl-055-a-retrieval-entry-records-only-a-points-url-a-withheld-spelling-as-listed-and-no-redirect-target-for-a-body-naming-no-url)). | A URL outside the request, which normalizes to no point and is not recorded (CRL-055). |
| **unused point** | A point a source answering by certificate left alone, naming no URL for it. It is reported as not used for the certificate it was left for, and a later certificate listing it carries it, as it carries every point ([CRL-050](crl.md#crl-050-each-request-carries-every-point-the-certificate-lists-whatever-was-asked-before)). | A point no certificate lists. |

## Work

| Term | Meaning |
|---|---|
| **task** | A unit of work with an ID `<SCOPE>-T<NNN>` such as `CRL-T012` ([task IDs](../TODO.md#task-ids)); the `T` keeps it apart from a decision entry such as `CRL-012`. One task is the scope of one PR. An open task is an entry in `TODO.md`; a finished one is removed from it, and its record is the PR that finished it and that PR's squash commit, which names its ID. |
| **task document** | Detail for a task under `docs/tasks/`, named `<scope>-t<nnn>.md`. Once the task is finished the document stays as its record, with a header that says so ("Record of"). |
| **next task number** | The number a scope's next task takes, from the "Next task numbers" table in `TODO.md` ([next task numbers](../TODO.md#next-task-numbers)); it counts past every number in use, so a number is not reused. Each row also names the last task taken, so two PRs that take the same number conflict in git. |
| **changelog** | `CHANGELOG.md`: the changes users of the CLI and the library can see, under "Unreleased" until a release names its version. Internal work is in git history. |
| **MSRV** | The minimum supported Rust version: the lowest stable toolchain both packages build and test on, measured and declared as `rust-version` ([release](release.md#supported-toolchain)). |
| **tested at runtime** / **compiled only** / **untested** | A target's support level: CI runs its tests there; CI only compiles or type-checks for it; CI does neither ([release](release.md#targets)). |
| **release artifact** | What a release ships: a packaged crate or a release binary archive with its checksum. Not the GitHub source archive of a tag, which is the repository ([release](release.md#packaged-crates)). |

## Time and trust

| Term | Meaning |
|---|---|
| **validation time** | The single instant one verification judges at (`--time`, or the host clock); see [validation time](validation-time.md). |
| **signing time** | The time a timestamp attests. |
| **lifetime signing** | The EKU that keeps a signer from being extended by a timestamp. |
| **configured root** (anchor) | A trust anchor from `--roots` or the system store; embedded certificates are only candidates. |
| **undecoded extension** | A basicConstraints, keyUsage or extKeyUsage that a certificate report could not decode (malformed or repeated), listed in the report's `undecoded_extensions` with its field null. A report fact; it fails nothing by itself; a malformed or repeated extension of a path certificate is what fails the path (PATH-013, PATH-014, PATH-015), and a configured root's keyUsage that does not decode permits no CRL signing (CRL-053). |
| **processed extension** | One of the fixed set of certificate extensions rssig lists in `PROCESSED_EXTENSIONS`, chosen because rssig's path checks or its path builder act on each when they validate a path (whether or not a given verification does: a cRLDistributionPoints under `--no-revocation`, a subjectAltName with no name constraints above it). An extension a newer webpki comes to read is not added by that. It is one a path certificate (a signing leaf, an intermediate, a timestamp signer or an RDP signer) may mark critical: basicConstraints, keyUsage, extKeyUsage, subjectAltName, nameConstraints and cRLDistributionPoints ([PATH-006](path.md#path-006-unknown-critical-extensions-are-rejected)). Any other critical one fails the path, including one rssig decodes for another purpose (subjectKeyIdentifier and authorityKeyIdentifier, to match CRLs). |
| **supplied CRL** / **fetched CRL** | A CRL given locally with `--crl`, or one a `CrlSource` returned. |
| **release** (of a listing) | A CRL listing whose entries for the certificate all carry reasonCode removeFromCRL (8), in a CRL with no critical entry extension, does not revoke it: RFC 5280 section 6.3.3 (k) "UNREVOKED". rssig releases only where that usable CRL alone decides, and the certificate's revocation status is then good ([CRL-016](crl.md#crl-016-a-listing-counts-only-from-a-current-crl-and-the-newest-decides)), or, when no CRL is usable, in a CRL lacking only nextUpdate, where another such CRL's revoking listing at least as new still revokes (CRL-028). Not a software release (release artifact, [release.md](release.md)). |

## Results and compatibility

| Term | Meaning | Not to be confused with |
|---|---|---|
| **verification state** | What a result shows was established: parse-only, integrity-only, revocation-disabled or trusted, told apart by `command`, `verification_performed`, `chain_trusted`, `revocation_checked` and `trust.revocation.status`; and, for an MSIX/AppX catalog, package-hashed but not independently verified (`signature_verified: false`) ([states](compatibility.md#verification-states)). | A **verification mode**, the policy the caller selects; the state is what the report says. |
| **supplied artifact** | Evidence offered to the verifier (embedded certificates, `--roots`, `--crl`, CRLs a source returned), listed whether or not it was used ([compatibility.md](compatibility.md#supplied-artifacts-and-selected-evidence)). | **Selected evidence**: what decided the result, such as the validated `trust.chain`. |
| **selected evidence** | What decided a result: the signer certificate, the validated `trust.chain`, the timestamp signer and its chain, each signature's outcome ([compatibility.md](compatibility.md#supplied-artifacts-and-selected-evidence)). A report gives it its own member, never a label on a supplied artifact. | A **supplied artifact**, which was only offered. |
| **reading convention** | One of the [reading conventions](compatibility.md#reading-conventions): how a consumer reads rssig JSON so that every additive change keeps working (ignore unknown members, absent equals `null`, open vocabularies, decide by `ok` and the state members). | |
| **vocabulary** | The closed set of strings rssig writes for one member, such as `code`, `stage` or `details.reason`; open to new values, which a consumer reads as unknown ([vocabularies](compatibility.md#vocabularies)). | |
| **additive change** | A change to a report or specification document that a consumer following the [reading conventions](compatibility.md#reading-conventions) absorbs: a new member, a new vocabulary value, `null` becoming absent. It never changes `schema_version`. | A change that is not additive, which bumps `schema_version` from 1.0. |
| **absent** (member) | Omitted from the JSON object. Read as [reading conventions 2 and 3](compatibility.md#reading-conventions) say: no value, as `null`, or an empty list, unless a member's documentation gives its absence a meaning. The convention for an optional value that has none, and for every new member; the fields that still write `null` are listed, each with the task that moves it ([absent versus null](compatibility.md#absent-versus-null)). | |
| **compatibility convention** | How rssig's report contract changes and how a consumer reads it across versions, in [compatibility.md](compatibility.md): additive changes, `schema_version`, absent versus null, raw DER. | A **rule**, which is verifier behavior; a convention governs the shape of what is reported. |

## Errors

| Term | Meaning | Not to be confused with |
|---|---|---|
| **typed layer** | A `VerificationError`, or a parser error (`parse::Error`), that is an entry of an internal error chain: the error itself or another error's source, never a value attached as an anyhow context. The outermost one gives a per-file error its code, stage, message and details, unless it is a parser error whose own chain holds a typed layer, which then decides in its place and, when it is a parser error, gives the outer one its `kind()` ([CLI candidate rule `typed-layer`](cli.md#candidate-rules)). | A **cause**, which is only text. |
| **cause** | One entry of an error's `causes`: the message of a context or chain entry the error passed through ([CLI candidate rule `causes`](cli.md#candidate-rules)). Consumers match `code`, never causes. | The typed layer that decides the code. |
