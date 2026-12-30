# x509-limbo harness

[x509-limbo](https://github.com/C2SP/x509-limbo) is a public corpus of
X.509 path-validation cases, each with an expected result. The harness in
[`limbo/`](../limbo/) (TEST-T028) runs every case through rssig's path
validation and through plain webpki, and reports where each disagrees with
limbo. It runs on demand and in the `x509-limbo` CI workflow, never in
`cargo test --locked`, and the corpus is never committed. Five things fail a
run: a panic, a case the harness cannot read, any disagreement between the
run and the triage below (`limbo/triaged.txt`), a run that accepted a
case without comparing an accepted search in the
[path differential](testing.md#path-differential), and a run with cases
carrying CRLs that compared no CRL reading in the
[CRL differential](testing.md#crl-differential) (CRL-T093; on 2026-12-08,
21 admitted and 2 rejected readings over the 22 cases with CRLs, no
difference). The harness builds the
engine with the test-only `path-differential` feature: on every case webpki
runs beside rssig's own path builder (PATH-T028, [path builder](path-builder.md)),
the one rssig uses since PATH-T029, on every search and every root loaded, and
panics on any difference, which is an rssig panic and fails the
run. The report counts the searches the two builders were compared on; the
run of 2026-12-08, with rssig's builder authoritative (PATH-T029), compared
3,820 accepted and 5,454 rejected searches and 9,812 roots as loaded, with no
difference, the same search counts as on 2026-12-03. A triaged case is not a
failure: the gate holds the triage in place, it does not make rssig agree
with limbo. How to run it is in [testing](testing.md#x509-limbo-harness).

## What rssig is asked

A limbo case has no signed file, so the harness calls the engine's test-only
`harness::verify_chain` (feature `chain-harness`, in
[`engine/src/harness.rs`](../engine/src/harness.rs)): the trust step every
format runs on a signer after its signature verifies (`TrustStore::verify`),
with nothing around it. For each case:

| Input | rssig | webpki baseline |
| --- | --- | --- |
| `trusted_certs` | Each loaded with `TrustStore::add_roots`; a root that does not load rejects the case (`trust_load:<code>`). A configured root is a key (PATH-011). | Each that `anchor_from_trusted_cert` takes is an anchor; none is a rejection, as in limbo's own rustls harness. |
| `untrusted_intermediates` | Untrusted candidates, in any order, as a signature's embedded certificates are. | The same. |
| `peer_certificate` | The signer: PATH-013, PATH-014 and PATH-006 checks, the required EKU listed explicitly (serverAuth and clientAuth take no signer without one; PATH-007 accepts one only for code signing, on a chain free of EKUs), digitalSignature when KeyUsage is present (PATH-008), then the path. | `EndEntityCert::verify_for_usage`. |
| Usage (`validation_kind`) | serverAuth for `SERVER`, one of the usages RDP accepts; clientAuth for `CLIENT`, which no format asks for. rssig's path checks read no usage, so this changes only the signer's EKU and the path builder's EKU check of the path (`check_usage`, PATH-007). Code signing would reject every leaf that lists TLS usages, and would accept a leaf without an EKU on a chain where nothing carries one (PATH-007). | `KeyUsage::server_auth()` or `client_auth()`. |
| `validation_time` | The validation time in whole seconds (a fraction is dropped); a case without one is judged at 2026-11-17T00:00:00Z, the day of the pinned corpus commit. No signing time or timestamp, so no lifetime-signing rule applies. | The same time. |
| `crls` | Each loaded with `TrustStore::add_crl`; revocation is checked exactly when the case has a CRL. Without one rssig is asked with revocation off: with it on, every case would be `revocation_unknown`. | With CRLs: the whole chain, unknown status denied, CRL expiry enforced, as limbo's rustls harness asks. |
| `expected_peer_name(s)` | Not asked: rssig matches no peer name. | `verify_is_valid_for_subject_name` for each DNS or IP name; an RFC 822 name is not checked. |
| `max_chain_depth` | Not asked: rssig takes no depth from the caller (its builder rejects a seventh intermediate, PATH-024). Recorded in `results.jsonl`. | Not asked: webpki's API has none. |
| Signature algorithms | rssig's RustCrypto adapter: RSA PKCS#1 v1.5 with SHA-256, -384 and -512, ECDSA P-256 and P-384. | The same adapter (`harness::algorithms`), not ring or aws-lc, so the baseline differs from rssig in path rules only, and from limbo's published rustls results wherever those come from aws-lc (an RSA key over 4096 bits, for example, which aws-lc-rs reads up to 8192 bits and rssig's adapter does not: ALG-T012; a 2052-bit key is not one, ALG-006). |

Nothing else is asked: no signature, CMS, timestamp, file format, OS root
store, CRL retrieval or caller-set budget.

## How a case is judged

- **Name-only:** limbo expects FAILURE, webpki accepts the path and rejects
  the peer name. rssig matches no peer name, so it is not judged; it still
  counts in webpki's agreement. Outside `bettertls` each such case is
  triaged all the same ([below](#name-only-outside-bettertls)), since limbo
  may reject it for more than the name.
- **Fail-open:** limbo expects FAILURE and rssig accepts, excluding a
  name-only case and one on which webpki panicked (not judged: whether it is
  name-only is unknown).
- **Fail-closed:** limbo expects SUCCESS and rssig rejects, with its error code.
- **Differ:** rssig's verdict differs from webpki's path verdict (without the
  name check).
- A panic on either side is recorded with its message and makes the run
  exit 1. A case the harness cannot read (an unknown `expected_result`,
  `validation_kind` or time format, a PEM it cannot decode) also makes it
  exit 1: it has no verdict on either side, is listed with its reason, and
  is never counted as a rejection. So does a panic in the harness itself,
  recorded as an unread case with its message. Only a panic also reaches
  stderr, as Rust's own panic report with where it happened.

## Triage of 2026-12-02

Corpus: C2SP/x509-limbo `b12423782a88abead01141fa6582254e3eb49e74`
(main of 2026-11-17), `limbo.json` SHA-256
`56799cefd65fc9e0bdb9cb0f97fce6734533b45df3de4fc17fdc7b7b79654fca`, 9,807
cases. rssig at main `1b5f9a7` with this harness.

| | Cases |
| --- | ---: |
| limbo expects SUCCESS / FAILURE | 935 / 8,872 |
| Name-only, not judged for rssig | 2,843 (14 outside `bettertls`, triaged below) |
| Judged for rssig | 6,964 |
| rssig correct accept / correct reject | 921 / 5,973 |
| rssig fail-open | 56 |
| rssig fail-closed | 14 |
| Panics (rssig, webpki) | 0, 0 |
| Not read by the harness | 0 |
| Not judged: rssig accepts, limbo FAILURE, webpki panicked | 0 |
| webpki (path and name) agrees with limbo | 9,733 |
| rssig and webpki's path verdict differ | 17, each one rssig rejects and webpki accepts |

| Group | Cases | rssig judged | rssig agrees | Fail-open | Fail-closed | Name-only | Other not judged | webpki agrees |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| bettertls | 9,572 | 6,743 | 6,743 | 0 | 0 | 2,829 | 0 | 9,572 |
| crl | 22 | 22 | 20 | 2 | 0 | 0 | 0 | 17 |
| cve | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 3 |
| invalid | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 1 |
| online | 14 | 14 | 14 | 0 | 0 | 0 | 0 | 14 |
| pathlen | 13 | 13 | 9 | 2 | 2 | 0 | 0 | 9 |
| pathological | 11 | 10 | 10 | 0 | 0 | 1 | 0 | 11 |
| rfc5280 | 109 | 108 | 75 | 24 | 9 | 1 | 0 | 76 |
| rfc9881 | 6 | 6 | 3 | 0 | 3 | 0 | 0 | 3 |
| webpki | 56 | 44 | 16 | 28 | 0 | 12 | 0 | 27 |

The one-off run of 2026-11-29, at the same corpus revision, had 58
fail-open candidates (webpki 28, rfc5280 24, crl 4, pathlen 2) and 14
fail-closed.

### Fail-open

Classes: **1** fixed since the last run; **2** deliberate, a decision entry
allows it; **3** not applicable to code signing, with what makes that true;
**4** inherited from webpki, which accepts it too, still a candidate bug with
a task; **5** an rssig bug, which webpki rejects. No case is in class 5:
webpki accepts every case rssig accepts.

| Case | Class | Reason |
| --- | --- | --- |
| `crl::crlnumber-critical` | 1 | Fixed as CRL-052 (CRL-T063): such a CRL is unusable (`invalid_crl`). |
| `crl::issuer-missing-crlsign` | 1 | Fixed since: an issuer whose KeyUsage lacks cRLSign signs no usable CRL (CRL-015), now `invalid_key_usage`. |
| `rfc5280::aki::critical-aki` | 2 | PATH-011: a configured root is a key; what its extensions say is no path rule, only whether they decode (PATH-013). The critical AKI is the root's. |
| `rfc5280::aki::cross-signed-root-missing-aki` | 2 | PATH-011: the root missing its AKI is the configured anchor. |
| `rfc5280::nc::permitted-dns-match-noncritical` | 2 | PATH-011: a root's name constraints are applied (PATH-005), not its criticality; the leaf is inside them. |
| `rfc5280::ski::critical-ski` | 2 | PATH-011: the critical SKI is the root's. |
| `rfc5280::ski::root-missing-ski` | 2 | PATH-011. |
| `rfc5280::validity::expired-root` | 2 | PATH-011: a root's expiry is not checked (`path-011-good-root-expired`). |
| `rfc5280::ca-empty-subject` | 2 | PATH-011: the CA with an empty subject is the root, the only CA on the path. |
| `rfc5280::unknown-critical-extension-root` | 2 | PATH-011, and PATH-006 covers the signer and intermediates only. |
| `rfc5280::root-missing-basic-constraints` | 2 | PATH-011: a root's BasicConstraints is not checked. |
| `rfc5280::root-non-critical-basic-constraints` | 2 | PATH-011. |
| `rfc5280::root-inconsistent-ca-extensions` | 2 | PATH-011: a root's KeyUsage is no path rule (it is read only for CRL-015). |
| `webpki::aki::root-with-aki-missing-keyidentifier` | 2 | PATH-011 (a CABF TLS rule for roots). |
| `webpki::aki::root-with-aki-authoritycertissuer` | 2 | PATH-011. |
| `webpki::aki::root-with-aki-authoritycertserialnumber` | 2 | PATH-011. |
| `webpki::aki::root-with-aki-all-fields` | 2 | PATH-011. |
| `webpki::aki::root-with-aki-ski-mismatch` | 2 | PATH-011. |
| `webpki::eku::root-has-eku` | 2 | PATH-011: a root's EKU is not checked. |
| `rfc5280::pc::ica-noncritical-pc` | 2 | PATH-027: rssig processes a policyConstraints critical or not (`path-027-bad-require-explicit`), and does not fail a CA for leaving it noncritical; RFC 5280 section 4.2.1.11 makes marking it critical the CA's duty, and OpenSSL and Bouncy Castle process it either way. |
| `webpki::malformed-aia` | 2 | PATH-006: AIA is not processed, and not among the extensions PATH-013 decodes; noncritical, it is ignored. |
| `webpki::forbidden-rsa-not-divisible-by-8-in-root` | 2 | [ALG-006](alg.md#alg-006-an-rsa-key-is-accepted-whether-or-not-its-modulus-length-is-a-multiple-of-8): a 2052-bit RSA key is accepted; RFC 8017, OpenSSL and Bouncy Castle set no multiple-of-8 rule, and limbo's is the CA/Browser Forum's TLS issuance rule (section 6.1.5), which the code-signing requirements do not have. webpki accepts it with its own ring and aws-lc-rs providers too. The root's key signs the leaf: `alg-006-rsa-2052-root-and-signer`. |
| `webpki::forbidden-rsa-key-not-divisible-by-8-in-leaf` | 2 | ALG-006, as above. The leaf's key signs nothing here; a 2052-bit signer signing a file is `alg-006-rsa-2052-signer-integrity-only`. |
| `crl::crlnumber-missing` | 2 | [CRL-063](crl.md#crl-063-a-crl-whose-extensions-leave-out-crlnumber-is-usable): a CRL without cRLNumber is usable, as OpenSSL, Bouncy Castle and webpki use it; RFC 5280 section 5.2.3 puts the requirement on the CRL issuer, and rssig never uses the number's value (CRL-T090). |
| `crl::structure::crl-duplicate-revoked-serial` | 2 | [CRL-064](crl.md#crl-064-a-crl-that-lists-one-serial-number-more-than-once-is-usable): a CRL that lists another serial twice is usable and clears the leaf, as OpenSSL (3.0.13 run on the case), Bouncy Castle and webpki use it; RFC 5280 forbids no repeat, and where entries for one serial differ rssig reads every one and revokes if any revokes (CRL-T091). |
| `pathlen::max-chain-depth-0-exhausted` | 3 | `max_chain_depth` is a limit the caller gives the API under test, not a property of the chain: neither rssig (`VerifyOptions`, `harness::verify_chain`) nor webpki takes one, and the chain satisfies its own pathLenConstraint (PATH-004; webpki accepts it). What makes it true: `verification_policy_takes_no_peer_name_and_no_depth` (`engine/tests/chain_harness.rs`) names every field of `VerifyOptions` and stops compiling when one is added, and `limbo/src/main.rs` passes `verify_chain` every parameter it has, so a new one stops `make lint` compiling the harness. |
| `pathlen::max-chain-depth-1-exhausted` | 3 | As above. |
| `webpki::cn::ipv4-hex-mismatch` | 3 | A CABF TLS Baseline Requirements rule (7.1.4.3: the CN must copy a SAN entry), there for hostname matching; rssig matches no peer name and a publisher CN is not a DNS identity (PATH-005). What makes it true: neither `VerifyOptions` nor `harness::verify_chain` takes a peer name, guarded as for the depth above. |
| `webpki::cn::ipv4-leading-zeros-mismatch` | 3 | As above. |
| `webpki::cn::ipv6-uppercase-mismatch` | 3 | As above. |
| `webpki::cn::ipv6-uncompressed-mismatch` | 3 | As above. |
| `webpki::cn::ipv6-non-rfc5952-mismatch` | 3 | As above. |
| `webpki::cn::punycode-not-in-san` | 3 | As above. |
| `webpki::cn::utf8-vs-punycode-mismatch` | 3 | As above. |
| `webpki::cn::not-in-san` | 3 | As above. |
| `webpki::cn::case-mismatch` | 3 | As above. |
| `webpki::san::public-suffix-multi-label-wildcard-san` | 3 | A wildcard's reach matters only to hostname matching, which rssig never does (the guard above); webpki's name check has no public-suffix list either. |
| `webpki::san::public-suffix-private-namespace-wildcard-san` | 3 | As above. |
| `webpki::san::san-critical-with-nonempty-subject` | 3 | A CABF TLS rule; RFC 5280 section 4.2.1.6 says only that a CA SHOULD mark it noncritical then. |
| `webpki::eku::ee-critical-eku` | 3 | A CABF TLS rule (7.1.2.7.6); RFC 5280 section 4.2.1.12 lets the issuer choose, RFC 3161 requires it critical in a timestamping certificate (which rssig's critical-TSA-EKU policy, `--require-critical-tsa-eku`, enforces: `tsa-003-strict-eku-noncritical`), and `path-007-good-ca-good-eku` accepts a code-signing leaf (`path-leaf.der`) with a critical EKU. |
| `webpki::forbidden-weak-rsa-in-leaf` | 3 | The signer's own key is used only for its signature, which the harness does not verify; there an RSA key under 2048 bits is `weak_algorithm` (`alg-002-msi-independent-signtool`, ALG-002). |
| `webpki::forbidden-p192-leaf` | 3 | As above: rssig verifies a signature only with RSA, P-256 or P-384, so a P-192 signer fails. No case pins that for a signer's key: ALG-T005. |
| `webpki::forbidden-dsa-leaf` | 3 | As above, for DSA: ALG-T005. |
| `rfc5280::aki::leaf-missing-aki` | 1 | Fixed as [PATH-039](path.md#path-039-a-path-certificate-must-carry-the-key-identifiers-rfc-5280-requires-of-it) (PATH-T032): a signer that has no authorityKeyIdentifier fails (`missing_authority_key_identifier`). |
| `rfc5280::aki::intermediate-missing-aki` | 1 | Fixed as [PATH-039](path.md#path-039-a-path-certificate-must-carry-the-key-identifiers-rfc-5280-requires-of-it) (PATH-T032), as above, for an intermediate. |
| `rfc5280::ski::intermediate-missing-ski` | 1 | Fixed as [PATH-039](path.md#path-039-a-path-certificate-must-carry-the-key-identifiers-rfc-5280-requires-of-it) (PATH-T032): an intermediate without a subjectKeyIdentifier fails (`missing_subject_key_identifier`). |
| `rfc5280::nc::permitted-empty-sequence-excluded-nonempty` | 1 | Fixed as [PATH-023](path.md#path-023-a-name-constraint-outside-rfc-5280s-syntax-fails-the-path) (PATH-T033): an empty subtree list fails the path (`empty_name_constraints`). |
| `rfc5280::nc::permitted-nonempty-excluded-empty-sequence` | 1 | Fixed as [PATH-023](path.md#path-023-a-name-constraint-outside-rfc-5280s-syntax-fails-the-path) (PATH-T033), as above. |
| `rfc5280::nc::invalid-dnsname-leading-period` | 1 | Fixed as [PATH-023](path.md#path-023-a-name-constraint-outside-rfc-5280s-syntax-fails-the-path) (PATH-T033): a dNSName constraint with a leading period is malformed where a dNSName is compared with it (`malformed_name_constraint`). |
| `rfc5280::nc::not-allowed-in-ee-noncritical` | 1 | Fixed as [PATH-036](path.md#path-036-a-signer-that-carries-name-constraints-fails-the-path) (PATH-T033): a signer that carries nameConstraints fails (`end_entity_name_constraints`). |
| `rfc5280::nc::not-allowed-in-ee-critical` | 1 | Fixed as [PATH-036](path.md#path-036-a-signer-that-carries-name-constraints-fails-the-path) (PATH-T033), as above. |
| `webpki::nc::intermediate-permitted-excluded-subtrees-both-null` | 1 | Fixed as [PATH-023](path.md#path-023-a-name-constraint-outside-rfc-5280s-syntax-fails-the-path) (PATH-T033): a nameConstraints with neither subtree list fails the path (`empty_name_constraints`). |
| `webpki::nc::intermediate-permitted-excluded-subtrees-both-empty-sequences` | 1 | Fixed as [PATH-023](path.md#path-023-a-name-constraint-outside-rfc-5280s-syntax-fails-the-path) (PATH-T033), as the empty lists above. |
| `rfc5280::serial::zero` | 2 | [PATH-017](path.md#path-017-a-path-certificate-is-a-version-3-certificate-of-three-fields): a serial number is any INTEGER; RFC 5280 section 4.1.2.2 has users handle a zero one gracefully, and neither OpenSSL nor Bouncy Castle refuses it. |
| `rfc5280::san::noncritical-with-empty-subject` | 2 | [PATH-047](path.md#path-047-a-subjectaltnames-criticality-is-not-judged-nor-its-dnsname-text-without-a-constraint): marking it critical is the CA's duty towards verifiers that do not read it; OpenSSL removed its check as a mistake. |
| `rfc5280::san::underscore-dns` | 2 | [PATH-047](path.md#path-047-a-subjectaltnames-criticality-is-not-judged-nor-its-dnsname-text-without-a-constraint): the text of a dNSName fails no path without a dNSName constraint; OpenSSL and Bouncy Castle accept it. |
| `rfc5280::leaf-ku-keycertsign` | 2 | [PATH-046](path.md#path-046-a-signer-that-asserts-keycertsign-and-is-not-a-ca-verifies): the signer issues nothing, and OpenSSL's default and Bouncy Castle accept it. |
| `webpki::eku::ee-anyeku` | 4 | PATH-T035. |

The class-1 cases are correct rejects now: two since the 2026-11-29 run,
seven of this run's list since PATH-T033, which decided its name
constraint rows (PATH-023, PATH-036), and three since PATH-T032, which
decided its key-identifier rows (PATH-039). The other 46 of this run's 56
remain: 27 in class 2, 18 in class 3 and 1 in class 4; eight in class 2
were class 4 until a task decided them: `rfc5280::serial::zero` as PATH-017,
`rfc5280::leaf-ku-keycertsign` as PATH-046,
`rfc5280::san::noncritical-with-empty-subject` and
`rfc5280::san::underscore-dns` as PATH-047 (PATH-T034), `crl::crlnumber-missing`
as CRL-063 (CRL-T090), `crl::structure::crl-duplicate-revoked-serial` as
CRL-064 (CRL-T091), and `webpki::forbidden-rsa-not-divisible-by-8-in-root`
and `webpki::forbidden-rsa-key-not-divisible-by-8-in-leaf` as ALG-006
(ALG-T004).

The class-4 case is not judged a security-relevant fail-open for code
signing: it is a certificate that breaks an issuance rule while its
signatures, path and revocation listing are otherwise sound. No CRL case is
left in class 4.

### Name-only outside bettertls

A case rssig accepts, limbo rejects, and webpki rejects only for the peer
name is not judged, and in `bettertls`, a generated matrix of name
constraints against a peer name, that needs no triage (2,829 cases). In any
other group such a case may also break a certificate rule, so each is
triaged here and listed in `limbo/triaged.txt`: class **n** is name-only
and nothing else; classes 2 to 4 are as above.

| Case | Class | Reason |
| --- | --- | --- |
| `pathological::nc-dos-3` | 2 | PATH-005: a subject name is not a DNS identity, so the root's 2,048 name constraints are never compared with the leaf's 2,048 subject attributes and the quadratic work limbo guards against does not happen (limbo calls the chain "technically valid"). webpki accepts the path and rejects only the peer name. |
| `rfc5280::san::ip-in-dns` | 2 | [PATH-047](path.md#path-047-a-subjectaltnames-criticality-is-not-judged-nor-its-dnsname-text-without-a-constraint), as `rfc5280::san::underscore-dns` above: an IP address written as a dNSName. webpki accepts the path. |
| `webpki::san::no-san` | 3 | A CABF TLS rule (a subscriber certificate must have a subjectAltName); a code-signing certificate needs none, and `path-007-good-ca-good-eku` accepts a leaf (`path-leaf.der`) without one. |
| `webpki::san::public-suffix-wildcard-san` | 3 | A wildcard's reach matters only to hostname matching, as for `webpki::san::public-suffix-multi-label-wildcard-san` above. |
| `webpki::san::san-wildcard-only` | 3 | As above: a wildcard dNSName, a CABF issuance rule for hostnames. |
| `webpki::san::san-wildcard-only-tld` | 3 | As above. |
| `webpki::san::mismatch-domain-san` | n | The certificate is sound and the expected peer name does not match its subjectAltName: hostname matching, which rssig does not do. |
| `webpki::san::mismatch-subdomain-san` | n | As above. |
| `webpki::san::mismatch-subdomain-apex-san` | n | As above. |
| `webpki::san::mismatch-apex-subdomain-san` | n | As above. |
| `webpki::san::wildcard-embedded-leftmost-san` | n | As above. |
| `webpki::san::wildcard-not-in-leftmost-san` | n | As above. |
| `webpki::san::wildcard-match-across-labels-san` | n | As above. |
| `webpki::san::wildcard-embedded-ulabel-san` | n | As above. |

### Fail-closed

| Case | rssig | Reason |
| --- | --- | --- |
| `pathlen::validation-ignores-pathlen-in-leaf` | `invalid_key_usage` | Deliberate: the leaf is a CA certificate whose KeyUsage lacks digitalSignature (PATH-003, PATH-008). webpki rejects it too. |
| `rfc5280::ca-as-leaf` | `invalid_key_usage` | Deliberate: a CA certificate cannot sign (PATH-003, PATH-008). |
| `rfc5280::eku::ee-without-eku` | `invalid_eku` | Deliberate: for serverAuth the signer must list the usage (RDP's rule; PATH-007 accepts a signer without an EKU only for code signing, on a chain free of EKUs). webpki accepts it. |
| `rfc9881::ml-dsa-44` | `certificate_chain_invalid` | Deliberate: ML-DSA is not a supported algorithm ([boundaries](boundaries.md)). |
| `rfc9881::ml-dsa-65` | `certificate_chain_invalid` | As above. |
| `rfc9881::ml-dsa-87` | `certificate_chain_invalid` | As above. |
| `pathlen::self-issued-certs-pathlen` | `certificate_chain_invalid` | Inherited from webpki, which counts a self-issued intermediate against pathLenConstraint; RFC 5280 section 6.1.4 (l) does not. PATH-T036. |
| `rfc5280::nc::permitted-self-issued` | `certificate_chain_invalid` | Inherited from webpki, which applies name constraints to a self-issued intermediate; RFC 5280 section 6.1.3 (b) does not. PATH-T036. |
| `rfc5280::nc::permitted-dn-match` | `certificate_chain_invalid` | Inherited from webpki 0.103.16, which rejects every name under a directoryName constraint rather than process it (`subject_name/mod.rs`), as RFC 5280 section 4.2.1.10 allows. PATH-T036. |

PATH-T074 fixed the five `rfc5280::nc::nc-permits-email-*` rows of the triage run
(PATH-022).

### rssig and webpki differ

In the run of 2026-12-15 (PATH-T032), 27, where the triage run above had
17. All are cases rssig rejects and webpki's path check accepts, and limbo
expects FAILURE for 26 of them: the CRL rules rssig adds
(`crl::temporal::this-update-in-future`, `crl::crlnumber-critical`,
`crl::issuer-missing-crlsign`), a serial number over 20 octets
(`rfc5280::serial::too-long`), a SAN that does not decode
(`webpki::san::unicode-emoji-san`, PATH-013), ten `bettertls::nameconstraints`
cases whose name webpki then rejects, `webpki::eku::ee-without-eku`, the seven
name-constraint rows fixed as PATH-023 and PATH-036 (PATH-T033), and the three
key-identifier rows fixed as PATH-039 (PATH-T032). The 27th is
`rfc5280::eku::ee-without-eku`, in the fail-closed list. Since PATH-T074 five
more differ the other way, `rfc5280::nc::nc-permits-email-*` (PATH-022): rssig
accepts them, as limbo expects, and webpki rejects them.
