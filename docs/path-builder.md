# rssig's path builder

rssig's own certificate path builder (PATH-T028) is
`engine/src/trust/rssig_path/`: a `PathBuilder` behind the path seam
(`engine/src/trust/path.rs`). Since PATH-T029 it builds every production
path, and root loading reads each configured root with it. webpki 0.103.16
(`webpki_path.rs`), compiled only in test builds, runs beside it on every
search and every root loaded, and any difference fails (the
[path differential](testing.md#path-differential)).

The differential shows the builder is webpki's twin. Whether the two are
right is asked of two independent corpora, each run through both builders:
[x509-limbo](limbo.md) and [NIST PKITS](pkits.md) (PATH-T038). Neither run
found a difference between the builders. PKITS found where both depart from
RFC 5280: issuers found by exact names only (PATH-037 now finds them by
OpenSSL's name comparison), no time before 1970 (PATH-020 now reads it), and the departures already listed here (a self-issued CA counted against a path length, which PATH-004 now
exempts, any directoryName constraint failing the path, which PATH-022 now compares, and the unique identifiers, which PATH-045 now reads). It found no path accepted that it rejects: with rssig's policy
processing (PATH-027), the
results PKITS gives such an application are rssig's.

The builder is rssig's own code. It is organised around RFC 5280 section 6.1
and rssig's rules, and matches webpki 0.103.16 exactly, including where
webpki departs from RFC 5280: the switch changed no result. Some rules depart
from webpki on purpose, each a [predicted difference](glossary.md) of the
path differential and a variant of its `PredictedDifference`. Two read a
certificate otherwise: a unique identifier is read and ignored (PATH-045),
where webpki refuses it (`TrailingData`), and a critical policy extension is let through
(PATH-027), for rssig's check to process, where webpki rejects it
(`UnsupportedCriticalExtension`); each is a `Reading` of a certificate
(`cert.rs`), told apart by `PredictedDifference::of`. The others are
name-constraint rules of the search that webpki does not have (PATH-022,
PATH-023, PATH-036): an empty subtree list or none, a dNSName constraint with
a leading period, a signer's constraints and an rfc822Name constraint over an
email name, taken under `Reading::Rssig`
only (`names.rs`) and told apart by `PredictedDifference::of_constraints`
for the signer, each candidate and each root. A directoryName constraint, which
webpki does not process, a URI constraint over a URI, which it does not either
(PATH-022, `rssig_path::directory_and_uri_constraints`), and the
exemption of a self-issued issuer from the path length and name constraints
(PATH-004, PATH-005, `rssig_path::self_issued_rules`) are three more, told apart by
`PredictedDifference::of_search`. A validity with a date before
1970, which webpki fails, is one more (PATH-020). PATH-039's key-identifier
rule is one more of the search (`key_identifiers` in `mod.rs`): a signer or
candidate that has no authorityKeyIdentifier, or an empty one, and a candidate with no subjectKeyIdentifier, taken under
`Reading::Rssig` only and told apart by
`PredictedDifference::of_key_identifiers`. Two more are how the search finds
an issuer: names are compared as OpenSSL compares them (PATH-037), and a
candidate that does not read counts only where it is named (PATH-044). The
last is a limit: a search tries 262,144 issuers, where webpki tries 200,000
(LIMIT-001), told by the calls rssig's search made
(`PredictedDifference::of_build_calls`). The
test-only `Prediction`
builder reads and searches with each undone, and the path differential
compares webpki with it wherever a search meets one.
webpki's source was consulted for its
behaviour; the code was not adapted from it. The list of distrusted keys is
webpki's data, copied (NOTICE).

## How a search runs

1. The signer and every configured root are read (`cert.rs`). A signer that
   does not read fails the search, and a root that does not read fails every
   verification with that store. The candidates are read once, when a step
   of the search first finds no root to end at (LIMIT-T036), or a step of a
   search for the path of one of its CRL signers does: those searches and it
   share the reading (`Candidates`, LIMIT-T074). One that does
   not read is rejected at each step that seeks an issuer of its subject's
   name (PATH-044), where it stands among the candidates, its failure ranked,
   and the search goes on. A step looks its roots and
   candidates up by name, and a candidate's checks that need no issuer are
   made once for each place it may take on a path, so a step works only on
   the issuers it tries, which the search counts.
2. From the signer, depth-first: a distrusted key, then the checks that need
   no issuer (validity, basicConstraints and the path length, extKeyUsage,
   and for the signer that it carries no nameConstraints, PATH-036), then
   each configured root whose name is the certificate's issuer, in
   configuration order, then each candidate issuer, in the order given.
3. When a root issues the top of the path, the root's key is checked against
   the distrusted list, the path's signatures are checked top down, then its
   name constraints, then its key identifiers (PATH-039), and the path is
   offered to rssig's
   check (`PathEvaluator::check` in `trust/path_check.rs`), which decides revocation and
   rssig's other rules. The first path the check passes is accepted.
4. Every failure is ranked; the search keeps the first failure of the
   highest rank (PATH-025), and reports it as webpki reported the error it
   stands for (PATH-026).

The path of a CRL's signer (CRL-007) is searched for in the same way
(`search_crl_signer`), to the one root the file's own path ends at, with no
extKeyUsage asked of any certificate and without the three rules that hold for
a file's signer alone: that it is no CA (PATH-003), carries no nameConstraints
(PATH-036) and lists the usage. webpki has no such search, so the path
differential does not run beside it; unit tests pin each check.

## Rule inventory

Each rule the builder implements, the decision entry that owns it (PATH-T029
added PATH-016 to PATH-026 for the rules that had none), and the webpki
0.103.16 source it was matched against.
Every rule but PATH-032's, whose tests are named in its entry (it is a rule
of what `TrustStore::verify` hands the builder), has a good and a bad unit test in
`engine/src/trust/rssig_path/tests.rs`.

### Reading a certificate

| Rule | Entry | Matched against webpki 0.103.16 |
| --- | --- | --- |
| A tag is one octet (no high-tag-number form); a length is short or long form in one to four octets, shortest form, never indefinite; a defect is `BadDer`, or `TrailingData` naming the structure read with it | [PATH-016](path.md#path-016-a-path-certificate-must-be-der-as-the-path-builder-reads-it) | `der.rs`, `read_tag_and_get_value_limited` |
| No value is 65,535 octets or longer: a certificate's content holds at most 65,534 octets | [PATH-016](path.md#path-016-a-path-certificate-must-be-der-as-the-path-builder-reads-it) | `der.rs`, `TWO_BYTE_DER_SIZE` |
| A certificate is SEQUENCE { tbsCertificate SEQUENCE, signatureAlgorithm SEQUENCE, signature BIT STRING with no unused bits }, with nothing after it | [PATH-017](path.md#path-017-a-path-certificate-is-a-version-3-certificate-of-three-fields) | `cert.rs`, `Cert::from_input`; `signed_data.rs`, `SignedData::from_der`; `der.rs`, `bit_string_with_no_unused_bits` |
| A certificate's signature is verified over its tbsCertificate bytes as given, never over a re-encoding | [PATH-032](path.md#path-032-a-certificates-signature-is-verified-over-the-tbscertificate-bytes-the-file-holds) | `signed_data.rs`, `SignedData::from_der` (`data` is the TBSCertificate's whole encoding as read) |
| Only version 3 is read (`UnsupportedCertVersion`) | [PATH-017](path.md#path-017-a-path-certificate-is-a-version-3-certificate-of-three-fields) | `cert.rs`, `version3` |
| The serial number is any INTEGER | [PATH-017](path.md#path-017-a-path-certificate-is-a-version-3-certificate-of-three-fields) | `cert.rs`, `lenient_certificate_serial_number` |
| The TBSCertificate's signature algorithm equals the outer one, octet for octet | [PATH-017](path.md#path-017-a-path-certificate-is-a-version-3-certificate-of-three-fields) | `cert.rs`, `Cert::from_input` (`SignatureAlgorithmMismatch`) |
| issuer, validity, subject and subjectPublicKeyInfo are each a SEQUENCE; only unique identifiers, read and ignored, and `[3]` extensions may follow | [PATH-017](path.md#path-017-a-path-certificate-is-a-version-3-certificate-of-three-fields), [PATH-045](path.md#path-045-a-unique-identifier-in-a-certificate-or-root-is-read-and-ignored) | `cert.rs`, `Cert::from_input` (which refuses a unique identifier: a predicted difference) |
| Each extension is SEQUENCE { OID, BOOLEAN DEFAULT FALSE (0x00 or 0xff), OCTET STRING }; an empty list is read | [PATH-018](path.md#path-018-an-extension-is-read-with-an-explicit-false-as-not-critical) | `x509.rs`, `Extension::from_der`; `der.rs`, `bool::from_der`, `nested_of_mut` |
| keyUsage, subjectAltName, basicConstraints, nameConstraints, cRLDistributionPoints and extKeyUsage are read; each may occur once (`ExtensionValueInvalid`) | [PATH-014](path.md#path-014-a-path-certificate-that-repeats-an-extension-fails-the-path) | `x509.rs`, `set_extension_once`; `cert.rs`, `remember_cert_extension` |
| Each of those but keyUsage holds one SEQUENCE and nothing more | [PATH-013](path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path) | `cert.rs`, `remember_cert_extension` |
| A critical extension it does not read fails a signer or a candidate issuer, but a policy extension (2.5.29.32, 33, 36, 54), which rssig's check processes | [PATH-006](path.md#path-006-unknown-critical-extensions-are-rejected), [PATH-027](path.md#path-027-certificate-policies-are-processed-by-rfc-5280-section-61-with-fixed-inputs) | `x509.rs`, `remember_extension`, `Extension::unsupported` (which rejects a critical policy extension: the path differential's predicted difference) |
| A configured root is read with its unread critical extensions ignored, for its name, key and name constraints only; one that is not version 3 is read as version 1, for its name and key, and any failure then is `BadDer` | [PATH-011](path.md#path-011-configured-anchors-are-keys) | `trust_anchor.rs`, `anchor_from_trusted_cert`, `extract_trust_anchor_from_v1_cert_der` |
| A key on webpki's distrusted list fails the certificate or root that holds it (`CertDistrusted`) | [PATH-019](path.md#path-019-a-distrusted-key-fails-the-path) | `verify_cert.rs`, `DISTRUSTED_SPKIS`, `build_chain_inner` |

### Each certificate

| Rule | Entry | Matched against webpki 0.103.16 |
| --- | --- | --- |
| Valid at the time: notBefore <= time <= notAfter, whole seconds, both ends included; notBefore after notAfter is `InvalidCertValidity` | [TIME-006](time.md#time-006-an-untimestamped-signer-is-validated-at-the-validation-time-inclusive-at-whole-seconds) | `verify_cert.rs`, `check_validity` |
| A time is UTCTime `YYMMDDHHMMSSZ` (1950 to 2049) or GeneralizedTime `YYYYMMDDHHMMSSZ` of any year, no fraction or offset | [PATH-020](path.md#path-020-validity-times-are-read-in-whole-seconds-in-any-year) | `time.rs`, `UnixTime::from_der` (which refuses a year before 1970: a predicted difference) |
| The signer is not a CA; an issuer has basicConstraints with cA | [PATH-003](path.md#path-003-intermediates-must-be-cas-and-a-ca-cannot-sign) | `verify_cert.rs`, `check_basic_constraints` |
| An issuer's pathLenConstraint bounds the issuers below it, self-issued ones not counted | [PATH-004](path.md#path-004-path-length-constraints-are-enforced) | `verify_cert.rs`, `check_basic_constraints`, `build_chain_inner` (`sub_ca_count`), which counts a self-issued issuer (`PredictedDifference::SelfIssuedIssuer`) |
| A certificate with extKeyUsage must list the usage (absent, any usage passes); an empty one fails | [PATH-007](path.md#path-007-an-authenticode-signer-needs-the-code-signing-eku-or-a-chain-free-of-ekus) (the signer's own is judged before any search; an Authenticode signer without one (but MSIX/AppX's, PATH-T063) needs a path where no other certificate, every root of the anchor's key, or of a key on the path, included, carries one (Application Policies is not one): rssig's path check, `check_eku_free`, which webpki has no equivalent of) | `verify_cert.rs`, `check_eku`, `KeyUsage::required_if_present` |

### The search

| Rule | Entry | Matched against webpki 0.103.16 |
| --- | --- | --- |
| A root or candidate is an issuer when its subject is the certificate's issuer as OpenSSL compares names (ASCII case and white space, string type, SET OF order); webpki compares octet for octet, a predicted difference (`IssuerNameSpelling`) | [PATH-002](path.md#path-002-an-issuer-is-identified-by-its-key-not-its-name), [PATH-037](path.md#path-037-an-issuer-is-found-by-its-name-as-openssl-compares-names) | `verify_cert.rs`, `build_chain_inner` (`public_values_eq`) |
| A candidate that does not read counts only where its subject is the issuer sought; webpki counts it at every step, a predicted difference (`UnreadCandidate`) | [PATH-044](path.md#path-044-a-certificate-the-path-builder-cannot-read-is-blamed-only-as-a-named-issuer) | `verify_cert.rs`, `build_chain_inner` |
| Roots first, in configuration order, then candidates, in the order given, depth-first | [PATH-009](path.md#path-009-a-rejected-candidate-issuer-does-not-stop-path-building), [PATH-010](path.md#path-010-cross-signed-paths-lead-to-the-configured-root) | `verify_cert.rs`, `build_chain_inner` |
| A candidate with the name (compared as PATH-037 compares names) and key of a certificate already on the path is not followed | [PATH-001](path.md#path-001-trust-comes-only-from-a-configured-root), [PATH-037](path.md#path-037-an-issuer-is-found-by-its-name-as-openssl-compares-names) | `verify_cert.rs`, `build_chain_inner` |
| Signatures are checked when a root completes the path, from the root down; the first algorithm whose identifier is the certificate's and whose key algorithm is the issuer key's decides | [PATH-002](path.md#path-002-an-issuer-is-identified-by-its-key-not-its-name), [PATH-043](path.md#path-043-an-invalid-certificate-signature-under-the-right-issuer-fails-the-path) | `verify_cert.rs`, `check_signed_chain`; `signed_data.rs`, `verify_signed_data` |
| An algorithm no supported one has is `UnsupportedSignatureAlgorithmContext`; one for another key type `UnsupportedSignatureAlgorithmForPublicKeyContext` (the last tried); a key that does not read fails as it reads | [PATH-021](path.md#path-021-an-unsupported-signature-algorithm-names-the-algorithm-or-the-key) | `signed_data.rs`, `verify_signed_data`, `verify_signature` |
| Each path is offered to rssig's check; a rejection rejects that path only | [PATH-009](path.md#path-009-a-rejected-candidate-issuer-does-not-stop-path-building) | `verify_cert.rs`, `build_chain_inner` (`verify_path`) |
| The accepted anchor stands for every configured root with its name, key and name constraints (`anchor_roots` in `rssig_path/mod.rs`) | [PATH-012](path.md#path-012-the-reported-anchor-is-the-one-whose-constraints-accepted-the-path) | (the seam's webpki adapter, test-only: `same_anchor` in `webpki_path.rs`) |

### Name constraints

| Rule | Entry | Matched against webpki 0.103.16 |
| --- | --- | --- |
| A root's constraints apply to every certificate on the path; an issuer's to those below it; a self-issued intermediate is exempt from those above it | [PATH-005](path.md#path-005-dns-name-constraints-apply-at-intermediates-and-anchors) | `verify_cert.rs`, `check_signed_chain_name_constraints`, which exempts none (`PredictedDifference::SelfIssuedIssuer`) |
| Each subjectAltName name, then the subject as a directoryName, is checked against the permitted then the excluded subtrees; octets after the subtrees fail only once every name passes | [PATH-005](path.md#path-005-dns-name-constraints-apply-at-intermediates-and-anchors) | `subject_name/mod.rs`, `check_name_constraints`, `check_presented_id_conforms_to_constraints` |
| A dNSName is within a constraint that is a suffix on a label boundary; an empty constraint matches all; a wildcard name matches an excluded subtree by its first label; a malformed name or constraint fails | [PATH-005](path.md#path-005-dns-name-constraints-apply-at-intermediates-and-anchors) | `dns_name.rs`, `presented_id_matches_reference_id`, `is_valid_dns_id` |
| An iPAddress is within an address-and-prefix-mask subtree of its family; a mask that is not a prefix fails | [PATH-022](path.md#path-022-dns-ip-email-uri-and-directory-name-constraints-are-processed) | `ip_address.rs`, `presented_id_matches_constraint` |
| A URI is within a URI constraint of its host or a domain above it; one with no host that reads fails, as does a constraint | [PATH-022](path.md#path-022-dns-ip-email-uri-and-directory-name-constraints-are-processed) | none: webpki fails every URI under one (`PredictedDifference::UriNameConstraint`) |
| A name of another form fails a constraint of the same form | [PATH-022](path.md#path-022-dns-ip-email-uri-and-directory-name-constraints-are-processed) | `subject_name/mod.rs`, `check_presented_id_conforms_to_constraints` |
| A directoryName, or a subject, is within a directoryName constraint whose RDNs are its leading ones as PATH-037 compares names; an empty constraint permits none and excludes all; one that does not decode fails | [PATH-022](path.md#path-022-dns-ip-email-uri-and-directory-name-constraints-are-processed) | none: webpki fails every name under one (`PredictedDifference::DirectoryNameConstraint`) |
| An rfc822Name, a SmtpUTF8Mailbox and an emailAddress in the subject, beside a subjectAltName or not, are within an rfc822Name constraint of their mailbox, their host or a domain above it; one that does not read fails, as does a constraint. A subject's are compared, each counted as a name, only where a subtree is an rfc822Name | [PATH-022](path.md#path-022-dns-ip-email-uri-and-directory-name-constraints-are-processed) | none: webpki fails every rfc822Name under one, and compares neither of the others (`PredictedDifference::EmailNameConstraint`) |
| A subtree with a minimum or maximum fails (`TrailingData(GeneralName)`) | [PATH-023](path.md#path-023-a-name-constraint-outside-rfc-5280s-syntax-fails-the-path) | `subject_name/mod.rs`, `general_subtree` |
| A nameConstraints with neither subtree list, or a list with no subtree, fails before any name is compared (`EmptyNameConstraints`) | [PATH-023](path.md#path-023-a-name-constraint-outside-rfc-5280s-syntax-fails-the-path) | none: webpki reads it as no constraint (`PredictedDifference::EmptyNameConstraints`) |
| A dNSName constraint with a leading period is malformed where a dNSName is compared with it (`MalformedNameConstraint`) | [PATH-023](path.md#path-023-a-name-constraint-outside-rfc-5280s-syntax-fails-the-path) | none: webpki reads it as any name below it (`PredictedDifference::LeadingPeriodDnsConstraint`) |
| A signer that carries nameConstraints fails after its issuer-independent checks, before any issuer is tried (`EndEntityNameConstraints`) | [PATH-036](path.md#path-036-a-signer-that-carries-name-constraints-fails-the-path) | none: webpki ignores a signer's constraints (`PredictedDifference::SignerNameConstraints`) |
| On a path that reaches a configured root, after its signatures and name constraints and before rssig's check, each certificate from the top down: one that has no authorityKeyIdentifier, or an empty one, fails (`MissingAuthorityKeyIdentifier`); then an issuer with no subjectKeyIdentifier (`MissingSubjectKeyIdentifier`). A certificate at the top with the root's name and key is not judged. Only their presence is read, the first of each, beside the remembered extensions | [PATH-039](path.md#path-039-a-path-certificate-must-carry-the-key-identifiers-rfc-5280-requires-of-it) | none: webpki reads neither extension (`PredictedDifference::MissingAuthorityKeyIdentifier`, `MissingSubjectKeyIdentifier`) |

### Limits

Named constants in `engine/src/trust/rssig_path/mod.rs`, with the values
the builder was matched against; `MAX_PATH_BUILD_CALLS` is Bouncy Castle's
instead. The three that end a search are
[LIMIT-001](limit.md#limit-001-a-path-search-stops-at-its-own-limits);
the depth is PATH-024. They are each one search's own ceiling. The path
differential's second search stops at them too, but for the path-build calls,
of which webpki allows 200,000: a predicted difference (`PathBuildCalls`). What one search offers rssig's check is LIMIT-T013.

| Limit | Value | Effect | Matched against webpki 0.103.16 |
| --- | --- | --- | --- |
| `MAX_SIGNATURE_CHECKS` | 100 | ends the search | `verify_cert.rs`, `Budget::default` (`signatures`) |
| `MAX_PATH_BUILD_CALLS` | 262,144 | ends the search | `verify_cert.rs`, `Budget::default` (`build_chain_calls`), 200,000 there (`WEBPKI_PATH_BUILD_CALLS`) |
| `MAX_NAME_CONSTRAINT_COMPARISONS` | 250,000 | ends the search | `verify_cert.rs`, `Budget::default` (`name_constraint_comparisons`) |
| `MAX_INTERMEDIATES` | 6 | rejects the candidate (rank 61), PATH-024 | `verify_cert.rs`, `MAX_SUB_CA_COUNT` |

Each is `Decisive::SearchLimit` when it decides.

### Ranking and reports

| Rule | Entry | Matched against webpki 0.103.16 |
| --- | --- | --- |
| Every failure has webpki's rank, but rssig's own four, which webpki has no error for (`EndEntityNameConstraints`, `MissingAuthorityKeyIdentifier` and `MissingSubjectKeyIdentifier` 210, `EmptyNameConstraints` 50); the search keeps the first failure of the highest rank, starting from `UnknownIssuer` | [PATH-025](path.md#path-025-a-search-reports-its-most-specific-failure) | `error.rs`, `rank`, `most_specific`; `verify_cert.rs`, `loop_while_non_fatal_error` |
| A rejection by rssig's check ranks as the failure it stands for (`ranked` and `failure` in `rssig_path/mod.rs`); one ranked as the final failure is the decisive rejection | [PATH-025](path.md#path-025-a-search-reports-its-most-specific-failure) | (the seam's webpki adapter, test-only: `ranked` and `failure` in `webpki_path.rs`) |
| A failure is reported with the code, stage, details and message `webpki_error` gives the webpki error it stands for, but rssig's own four, which webpki has no error for (`empty_name_constraints`, `end_entity_name_constraints`, `missing_authority_key_identifier`, `missing_subject_key_identifier`) | [PATH-026](path.md#path-026-a-path-failure-is-reported-as-the-builders-error) | `trust/webpki_path.rs`, `webpki_error`; `error.rs`, `Error`'s `Debug` |
| A report names an OID's arcs as webpki prints them (each continuation octet shifts eight bits) | [PATH-026](path.md#path-026-a-path-failure-is-reported-as-the-builders-error) | `verify_cert.rs`, `OidDecoder` |
