# Decision indexes

A spec case pins what the verifier does, not proof that it is right. Every
pinned result is backed by a numbered **decision entry** that says why it is
right. Terms are defined in the [glossary](glossary.md). This page defines
the format of every decision index.

| Prefix | Index | Subject |
|---|---|---|
| `CRL-` | [crl.md](crl.md) | CRL selection, scope, issuer keys, candidate paths and CRL retrieval |
| `TIME-` | [time.md](time.md) | Validation time: at which instant certificates are checked |
| `PATH-` | [path.md](path.md) | Certificate-path rules: anchors, issuer identity, constraints, EKU and KeyUsage, path building |
| `TSA-` | [tsa.md](tsa.md) | Timestamp tokens: whether an RFC 3161 token or countersignature can be trusted at all |
| `CMS-` | [cms.md](cms.md) | CMS SignedData structure, signer identification and signature, nested signatures |
| `ALG-` | [alg.md](alg.md) | Algorithm acceptance, SHA-1 opt-in, the octets a signature algorithm defines for its value |
| `TRUST-` | [trust.md](trust.md) | Loading roots and CRLs |
| `LIMIT-` | [limit.md](limit.md) | The count of reports, limits of a path search, nesting depth, host input limits |
| `POLICY-` | [policy.md](policy.md) | Verification modes: trusted, integrity-only, no revocation; the signature policy; the binding of a bundle's package to the bundle's signer; repeated verification; how a result reports the critical-TSA-EKU policy and the countersignature contentType allowance |
| `CLI-` | [cli.md](cli.md) | Command-line arguments, help, exit codes, the choice of a format, read errors, how the output names and leaves out values |
| `INSPECT-` | [inspect.md](inspect.md) | What `parse` reports |
| `PE-` | [pe-decisions.md](pe-decisions.md) | PE parsing and hashing |
| `MSI-` | [msi-decisions.md](msi-decisions.md) | MSI and MSP parsing and hashing |
| `CAB-` | [cab-decisions.md](cab-decisions.md) | CAB parsing and hashing |
| `NAVX-` | [navx-decisions.md](navx-decisions.md) | NAVX parsing and hashing |
| `PS-` | [ps-decisions.md](ps-decisions.md) | PowerShell and PowerShell XML scripts |
| `WSH-` | [wsh-decisions.md](wsh-decisions.md) | Windows Script Host scripts |
| `RDP-` | [rdp-decisions.md](rdp-decisions.md) | RDP signed settings |
| `APPX-` | [appx-decisions.md](appx-decisions.md) | MSIX/AppX packages and bundles |
| `CAT-` | [cat-decisions.md](cat-decisions.md) | Security catalogs, and the files that verify through one |
| `ARCH-` | [architecture-decisions.md](architecture-decisions.md) | Why rssig is built and run as it is |

A new subject gets its own prefix and index file directly under `docs/`, and
a row here. Format indexes are named `<format>-decisions.md`, and the `ARCH-`
index `architecture-decisions.md`, because a document already has the plain
name.

## Sources

| Question | Evidence, in this order |
|---|---|
| how a Windows format is parsed, hashed and embeds its signature | Microsoft: format specifications, learn.microsoft.com, security bulletins; quoted, with title, URL and date |
| the same, where Microsoft has nothing or conflicts | osslsigncode, jsign and relic together; another implementation, with its commit, breaks a tie |
| CMS, signatures, timestamps, certificates, paths, CRLs, revocation | OpenSSL and Bouncy Castle; never osslsigncode, jsign or relic, even where they wrap one |

- Commit no copy of a document whose licence forbids it.
- A rule that departs from what Microsoft documents says so and why.
- A reference is read and cited, and never linked, built or run by rssig or its
  ordinary tests. `make references` runs two of them, apart
  ([testing](testing.md#reference-harness)).

## Pinned expectations

1. A case pins what the verifier does, not that it is right: "the code did
   this" is no reason. The entry it names is.
2. An acceptance pin is never loosened without a Decided reason. A question of
   wording blocks no correct fix.
3. A review finding that contradicts a pinned case on `main` and may be right:
   ask the owner, and name the case. A case the same branch added is no reason
   to decline a fix.
4. Before adding or changing an entry, check it against every index: it
   neither duplicates, contradicts nor overlaps another, and it sits in the
   index that asks its question.
5. An entry in the wrong index, or in conflict with another, is a task, fixed
   in a [reindex](#ids).

## Which index

Each index answers one question; an entry goes where its question is asked.
The usual error codes are a hint, not the rule.

| Question | Index | Typical codes |
|---|---|---|
| Which CRL decides, does it apply, is a certificate revoked, and how is a missing CRL fetched? | `CRL-` | `invalid_crl`, `certificate_revoked`, `revocation_unknown`, `crl_expired` |
| At which instant are certificates checked: validation time, signing time, lifetime signing, validity boundaries? | `TIME-` | `certificate_expired`, `certificate_not_yet_valid`, `timestamp_in_future` |
| Can this timestamp token be trusted at all: binding, TSA signature and EKU, multiplicity, TSTInfo profile? | `TSA-` | `invalid_timestamp`, `timestamp_imprint_mismatch`, `invalid_eku` at `timestamp` |
| Is this certificate path acceptable: anchors, issuer identity, constraints, EKU and KeyUsage, path building? | `PATH-` | `untrusted_root`, `certificate_chain_invalid`, `invalid_eku`, `invalid_key_usage` |
| Is the CMS SignedData and its signer binding acceptable? | `CMS-` | `malformed_cms`, `invalid_signature`, `ambiguous_signer_certificate`, `content_digest_mismatch` at `cms` |
| Is this algorithm acceptable here, and are a signature value's octets what the algorithm defines? | `ALG-` | `unsupported_algorithm`, `weak_algorithm`; a signature of the wrong length, or whose integer is not below the modulus, fails with the code of the check that verifies it |
| What becomes a configured root or CRL? | `TRUST-` | configuration errors (exit 2) for trust inputs |
| When does rssig stop work? | `LIMIT-` | `resource_limit_exceeded` |
| Which checks does this verification mode run, does verifying again give the same result, and how does a result report the critical-TSA-EKU policy and the countersignature contentType allowance? | `POLICY-` | results of integrity-only and no-revocation runs; a repeated verification; which signatures must verify (`--signatures`), and which bind a bundle's package to the bundle (POLICY-002; `appx_publisher_mismatch`); `require_critical_tsa_eku` (what that policy checks is TSA-003's), `allow_countersignature_content_type` (what it allows is CMS-006's) |
| What does the command line accept and report? | `CLI-` | exit codes, `read_failed`, argument errors |
| What does `parse` report about a file? | `INSPECT-` | `parse` output |
| How is a file of this format parsed and hashed for signing? | `PE-`, `MSI-`, `CAB-`, `NAVX-`, `PS-`, `WSH-`, `RDP-`, `APPX-` | the format's `invalid_*`, digest-mismatch and `unsigned` codes |
| How is a security catalog read, and when does a file verify through one? | `CAT-` | `malformed_cms`, `content_digest_mismatch` and `unsigned` at `cms`, for a catalog; `file_not_in_catalog` and `weak_algorithm` at `catalog` |
| Why is rssig built or run this way? | `ARCH-` | none: it decides no result |

A rule that touches two questions goes where its decision is made: the
precedence between a lifetime-signing failure and a revocation is set by the
lifetime-signing rules, so it is a `TIME-` entry (TIME-011); whether a root
or an intermediate may sign CRLs without cRLSign is a CRL-issuer rule, so it
is a `CRL-` entry (CRL-015), separate from the general anchor rule PATH-011. A rule
that is the same in every format stays in its subject index, and the format
index links to it: every format's SHA-1, integrity-only, nested-signature,
revocation and expired-with-timestamp cases name `ALG-`, `POLICY-`, `CMS-`,
`CRL-` and `TIME-` entries. Limits on CRL retrieval (URIs per certificate, the
built-in source's size, time and request bounds) stay `CRL-`; engine limits
are `LIMIT-`, including the count of loaded CRLs (at most 64, supplied and
fetched together). How a loaded root is
used is `PATH-`; how it is loaded is `TRUST-`.

### Format indexes

The format indexes share the keys below but not rules: each format numbers
its own `hash`, `structure`, `unsigned`, `support` and (where it has one)
`sip` entries, and there is no cross-format index for them. The keys repeat
because every format answers the same questions, but the answers differ:
what is hashed, what is malformed and what counts as no signature are the
format's own, and no two formats pin the same code and stage for a digest
mismatch or a malformed container. Only the parts named below are shared,
and those belong to the listed index, which the format entry links to.

| Key | The format entry states | Shared part, owned elsewhere |
|---|---|---|
| `hash` | which bytes are hashed, and the format's mismatch code and stage | RDP has no format digest: its entry defines the signed settings, and the comparison is CMS-001 (direct) and CMS-005 (attributed) |
| `structure` | what is malformed or unsupported in the container, and its `invalid_*` code | a malformed SignedData is `CMS-`, an unsupported algorithm `ALG-`, an exceeded limit `LIMIT-` |
| `unsigned` | what counts as no signature (a missing table, stream, reserve, block or setting); a present but malformed one is `structure` | the `unsigned` code itself, defined in [problems.md](problems.md#unsigned) |
| `support` | the layouts and producers that verify | timestamps are TSA-007; SHA-1 is `ALG-`; modes are `POLICY-` |
| `sip` | the format's SIP identity and framing | the `malformed_cms` code |

## Entry format

An entry is a level-three heading `### PREFIX-NNN: Title`, a short statement
of the rule, and these fields as list items:

- **Status:** exactly one of
  - `Decided`: argued right. One that pins acceptance changes only with the
    repository owner's approval, recorded in the PR and in "Decided by"; one
    that pins diagnostics is the agent's call, and so is one that pins
    architecture, but for what its "Decided by" says the owner decided or
    AGENTS.md holds.
  - `Observed`: current behavior, pinned so that a change is visible; may
    change when a better result is argued. A new entry is Observed unless
    Microsoft or the references settle it.
- **Decided by:** who or what settled it, with the PR where it applies:
  `owner, PR #N` (the owner decided or delegated the call),
  `Microsoft documents` (a Windows-format rule Microsoft's documentation
  states),
  `references agree` (OpenSSL and Bouncy Castle, and BoringSSL where named;
  for a Windows-format entry Microsoft leaves open or contradicts itself on,
  the osslsigncode, jsign and relic it names),
  `<library> followed` (one reference, the other having no equivalent),
  `written argument` or `written choice` (no reference equivalent),
  `review fix, PR #N` (a choice a review of that PR made), or `—` for an
  Observed entry. A field starts with one of these, and each owner's answer
  it names (`owner, …` or `owner (…`) has its `PR #N` before the next such answer
  or the next `;` outside brackets (`tests/spec.rs`).
- **Pins:** `architecture` in an `ARCH-` entry (how rssig is built; it moves no
  result), and in any other exactly one of `acceptance` (verifies or rejects:
  security) or `diagnostics` (which code, stage, detail or request, or which
  member an accepted result reports). A rule with both
  sides is two entries. An acceptance pin is never loosened without a Decided
  entry.
- **Sources:** reference locations, RFC sections or the written argument.
  Unless stated, line numbers are for OpenSSL 3a3f1356, bc-java e03fee0b,
  BoringSSL 289645a4 and webpki 0.103.16 ([where to get
  them](#reference-sources)). A Windows-format entry cites Microsoft's documentation
  first and, where Microsoft documents nothing or conflicts with itself,
  osslsigncode 2.16 (04c9aa7e), jsign 7.6 (cf5d2ce) and relic 02c54d58; where
  those disagree, it may name another implementation as a tiebreaker, with its
  commit, in its own Sources ([Sources](#sources)).
- **Unit tests** and **Note**, where an entry has them. In "Unit tests", which
  is the label however many tests it names, each `snake_case` code span outside
  parentheses is a test: a `fn` or `mod` in one of the `.rs` files the field
  names, and a field that names a file names one, unless it takes them all as
  "those of" the file (`tests/repository/names.rs`).

An entry does not list its cases. `no_entry_names_a_case` in `tests/spec.rs`
fails when an entry names a case by its ID, or a family of cases by a start of
their IDs of the form `pe-001-…` (`pe-001-*`) or, in backticks, by an end of
them (`-revoked`, `*-revoked`). A code span shaped as a case ID
(`pe-001-gone`, with a first part some case ID has) counts even when no case
has that ID any more. It does not count a case ID without a hyphen
or a start without a decision number (`crl-fetch-*`,
`crl-*-revoked`), which it cannot tell apart from other words, nor the ID of a
removed case written outside backticks, or a family of removed cases
(`pe-001-gone-*`). A fixture glob with a decision number (`cms-010-*.exe`)
counts as a family, so an entry names such a fixture in full; so does a
command-line option in backticks alone that a case ID ends with
(`-untrusted`), so an entry writes it with its command (`openssl verify
-untrusted`).

### Length and shape

An entry says what rssig does; it need not list everything it leaves out. It
still says where its rule departs from Microsoft's documentation, OpenSSL or
Bouncy Castle.

An entry holds its rule, who decided it, its reason with the source, and its
tests, in at most 250 words, "Decided by" and "Unit tests" not counted: a
trial trim of PATH-013, among the longest, put its rule, decider and reasons
in 249. A word is what white space separates, so a list's marks and the
labels of the counted fields count. It has Sources, and "Unit tests" that
name a test's file where no case names it.
`every_entry_keeps_to_its_shape` in `tests/spec.rs` checks this. The entries
that do not have the shape yet are on that file's three lists, which only
shrink: the pull request that brings one to the shape takes it off. One
exception: a pull request opened before PR #423 added the check may add the
entries it brought past the limit when it rebases, so that reviewed text is
not cut for the merge; it opens a trim task for an index that has none. An
entry ends at the next entry or at a level-two heading outside a code block;
the check fails on any other line in it that starts with `#`.

Cut first the history of the rule and of its review, then what a named case or
test shows. Never cut the rule or an owner's answer.

A source goes only with the statement it supports. One that stays is a pointer:
the file and line, or the section, and a few words of what it shows. Its
quotation, its walk through the code and its measured runs go, but for
Microsoft's words ([Sources](#sources)) and the result of a run that is the
only evidence for a statement that stays.

An entry a trim finds wrong on `main` is corrected in it; where the code is
what is wrong, that is a task. A Decided one that pins acceptance waits for the
owner's answer, as a task if the trim merges first.

A pull request that cuts an entry down:

- where cases name the entry, leaves in its "Unit tests" only a test of an
  effect on acceptance that no case shows, and names the entry in a comment of
  each other test;
- keeps each owner's answer, and a sentence for what the rule newly accepts
  that no test shows;
- before it cuts a claim about what rssig does, finds the case or the test
  that shows it, adds one, or opens a task for it;
- keeps the meaning of a Decided rule that pins acceptance: the reviewer
  compares the old rule with the new in the diff.

### Disputed results

For a disputed revocation, path or CRL result, Sources compare OpenSSL
(`crypto/x509/x509_vfy.c`, `openssl verify -crl_check_all`) and Bouncy
Castle (`RFC3280CertPathUtilities`, `X509RevocationChecker`): where they
agree, follow them; where they differ or have no equivalent, write down
the choice. Run such comparisons as a separate maintenance step, never
inside `cargo test` or the product.

## Reference sources

OpenSSL, Bouncy Castle, BoringSSL, osslsigncode, jsign and relic are read
from Git clones at the repository root, which `.gitignore` ignores and the
workspace excludes. They are read, never linked into rssig;
`make references` builds the first two outside their clones. Fetch
the ones an entry needs, from the repository root:

| Directory | Repository | Commit checked out |
|---|---|---|
| `openssl/` | <https://github.com/openssl/openssl> | 3a3f1356 |
| `bc-java/` | <https://github.com/bcgit/bc-java> | e03fee0b |
| `boringssl/` | <https://github.com/google/boringssl> | 289645a4 |
| `osslsigncode/` | <https://github.com/mtrojnar/osslsigncode> | 04c9aa7e |
| `jsign/` | <https://github.com/ebourg/jsign> | cf5d2ce |
| `relic/` | <https://github.com/sassoftware/relic> | 02c54d58 |

```sh
git clone --filter=blob:none --no-checkout https://github.com/openssl/openssl openssl
git -C openssl sparse-checkout set --no-cone '/*' '!CLAUDE.md' '!AGENTS.md' '!.claude/'
git -C openssl checkout -q 3a3f1356
# A file at another commit an entry names, without moving the checkout:
git -C openssl show <commit>:crypto/x509/v3_purp.c
```

The other rows go the same way, with their directory, repository and commit.
The second command keeps a repository's own agent instructions out of the
checkout (`bc-java` ships a `CLAUDE.md` and `.claude/` skills), so that an
agent reading a source there does not load them.
A clone has the commits of every branch, but the filter leaves a file's
content on the server until it is first read, so clone without it where later
reading must work offline. webpki is a test-only dependency: `cargo fetch`
puts it in Cargo's registry, as
`~/.cargo/registry/src/*/rustls-webpki-0.103.16/`.

## Cases

An `ARCH-` entry has no case: the unit or repository test its "Unit tests" name
holds it (`every_entry_keeps_to_its_shape`), and a case that names one is
refused (`specification_checks_case_decisions`).

A case in `tests/cases.json` names the entry it pins with
`"decision": "PREFIX-NNN"`, and its ID starts with the lowercase prefix and
number (`crl-001-…`); a case without one is refused
(`a_case_without_a_decision_is_refused`). The case's Status and Pins are its
entry's. To list an entry's cases:

```sh
jq -r '.cases[] | select(.decision == "CRL-001") | .id' tests/cases.json
```

`tests/spec.rs` reads every entry in `docs/*.md`, checks its fields and that
IDs are unique, and checks that every case's `decision` names an entry and that
its ID starts with that entry's lowercase prefix, its number and a hyphen
(`crl-001-`, not `crl-0010-` or `parse-crl-001-`; TEST-T044).

A case that runs a command other than `verify` on the fixture of a `verify`
case of the same entry puts the command after the number, as in
`cms-016-parse-content-type-oid-short` beside `cms-016-content-type-oid-short`.
The rule keeps the decision first and admits no command prefix before it:
decided without asking (TEST-T044), because a `parse-` prefix would make a
case's ID start with something other than its entry, so a listing by ID would
no longer group an entry's cases, and 8 of the 19 cases that had one would
have collided with the `verify` case of the same name once the prefix was
dropped.

## IDs

An ID is a prefix and a three-digit number. Each index orders its entries by
importance when it is first numbered and says how; a later entry takes the
next free number, one past the highest an entry of the index has ever had. A changed rule keeps its ID while git history keeps the
earlier text. An ID is not renumbered except in a reindex, which
is the agent's call unless it changes the rule of a Decided entry that pins
acceptance: a PR whose title and description say so, which moves
misplaced entries to the right index, renumbers an index whose order would
not hold otherwise, updates every case ID, decision and reference in the same change,
and lists its old-to-new mapping in the commit message, under `Renamed:`. There are no
tombstones: a rule that is dropped or merged leaves its index in a reindex, its
cases move to the entry that now states their rule, and the repository keeps
no record of retired IDs. The number it leaves stays unused and no other entry
is renumbered for it: the order holds without it, and an open pull request
naming a renumbered entry would name another rule, with no conflict to show it.
Older PRs, reviews and commit messages cite IDs as they were then; the PR that
changed them, and git history, map them.

## Task documents

A task document under `docs/tasks/` links to the entries its work adds or
changes instead of restating them.
