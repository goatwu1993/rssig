# Certificate-path decisions

Numbered decisions behind rssig's certificate-path rules. The entry format is
defined in [Decision indexes](decisions.md); the explanation of the profile and its limits is in
[certificate paths](certificate-paths.md), and the history in
PR #40 (PATH-T001). rssig builds every path with its own path builder
(PATH-T029), matched against webpki 0.103.16, which still runs beside it in
every test build; which entry owns each of its rules is in
[path builder](path-builder.md). Path rules for CRL issuers are CRL
entries ([CRL decisions](crl.md)); time rules are [time decisions](time.md).

## Order

Entries are numbered from most to least important, in the tiers used by
[CRL decisions](crl.md#order); within a tier, Decided entries come before
Observed ones. A new entry takes the next free number.

1. **Fail-open:** a broken rule could accept a path that should not be
   trusted.
2. **Availability:** a broken rule would reject a valid path or report the
   wrong chain for one.
3. **Result diagnostics:** which chain or anchor is reported.

## Index

| ID | Decision | Status | Pins |
|---|---|---|---|
| [PATH-001](#path-001-trust-comes-only-from-a-configured-root) | Trust comes only from a configured root | Decided | acceptance |
| [PATH-002](#path-002-an-issuer-is-identified-by-its-key-not-its-name) | An issuer is identified by its key, not its name | Decided | acceptance |
| [PATH-003](#path-003-intermediates-must-be-cas-and-a-signer-may-be-one) | Intermediates must be CAs, and a signer may be one | Decided | acceptance |
| [PATH-004](#path-004-path-length-constraints-are-enforced) | Path length constraints are enforced | Decided | acceptance |
| [PATH-005](#path-005-dns-name-constraints-apply-at-intermediates-and-anchors) | DNS name constraints apply at intermediates and anchors | Decided | acceptance |
| [PATH-006](#path-006-unknown-critical-extensions-are-rejected) | Unknown critical extensions are rejected | Decided | acceptance |
| [PATH-007](#path-007-an-authenticode-signer-needs-the-code-signing-eku-or-a-chain-free-of-ekus) | An Authenticode signer needs the code-signing EKU, or a chain free of EKUs | Decided | acceptance |
| [PATH-008](#path-008-a-present-keyusage-must-allow-the-certificates-role) | A present KeyUsage must allow the certificate's role | Decided | acceptance |
| [PATH-009](#path-009-a-rejected-candidate-issuer-does-not-stop-path-building) | A rejected candidate issuer does not stop path building | Decided | acceptance |
| [PATH-010](#path-010-cross-signed-paths-lead-to-the-configured-root) | Cross-signed paths lead to the configured root | Decided | acceptance |
| [PATH-011](#path-011-configured-anchors-are-keys) | Configured anchors are keys | Decided | acceptance |
| [PATH-012](#path-012-the-reported-anchor-is-the-one-whose-constraints-accepted-the-path) | The reported anchor is the one whose constraints accepted the path | Decided | diagnostics |
| [PATH-013](#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path) | A path certificate whose extension does not decode fails the path | Decided | acceptance |
| [PATH-014](#path-014-a-path-certificate-that-repeats-an-extension-fails-the-path) | A path certificate that repeats an extension fails the path | Decided | acceptance |
| [PATH-015](#path-015-a-certificate-report-marks-an-extension-it-cannot-decode) | A certificate report marks an extension it cannot decode | Observed | diagnostics |
| [PATH-016](#path-016-a-path-certificate-must-be-der-as-the-path-builder-reads-it) | A path certificate must be DER as the path builder reads it | Observed | acceptance |
| [PATH-017](#path-017-a-path-certificate-is-a-version-3-certificate-of-three-fields) | A path certificate is a version 3 certificate of three fields | Observed | acceptance |
| [PATH-018](#path-018-an-extension-is-read-with-an-explicit-false-as-not-critical) | An extension is read with an explicit FALSE as not critical | Observed | acceptance |
| [PATH-019](#path-019-a-distrusted-key-fails-the-path) | A distrusted key fails the path | Observed | acceptance |
| [PATH-020](#path-020-validity-times-are-read-in-whole-seconds-in-any-year) | Validity times are read in whole seconds, in any year | Decided | acceptance |
| [PATH-021](#path-021-an-unsupported-signature-algorithm-names-the-algorithm-or-the-key) | An unsupported signature algorithm names the algorithm or the key | Observed | diagnostics |
| [PATH-022](#path-022-dns-ip-email-uri-and-directory-name-constraints-are-processed) | DNS, IP, email, URI and directory name constraints are processed | Decided | acceptance |
| [PATH-023](#path-023-an-empty-name-constraint-or-one-with-a-bound-fails-the-path) | An empty name constraint, or one with a bound, fails the path | Decided | acceptance |
| [PATH-024](#path-024-a-path-holds-at-most-six-intermediates) | A path holds at most six intermediates | Observed | acceptance |
| [PATH-025](#path-025-a-search-reports-its-most-specific-failure) | A search reports its most specific failure | Observed | diagnostics |
| [PATH-026](#path-026-a-path-failure-is-reported-as-the-builders-error) | A path failure is reported as the builder's error | Observed | diagnostics |
| [PATH-027](#path-027-certificate-policies-are-processed-by-rfc-5280-section-61-with-fixed-inputs) | Certificate policies are processed by RFC 5280 section 6.1 with fixed inputs | Decided | acceptance |
| [PATH-028](#path-028-a-policy-extension-that-does-not-decode-fails-the-path) | A policy extension that does not decode fails the path | Observed | acceptance |
| [PATH-029](#path-029-a-policy-tree-holds-at-most-1000-nodes-and-one-searchs-trees-take-at-most-100000-steps) | A policy tree holds at most 1000 nodes, and one search's trees take at most 100000 steps | Observed | acceptance |
| [PATH-030](#path-030-a-path-rejected-for-its-policies-names-the-rule) | A path rejected for its policies names the rule | Observed | diagnostics |
| [PATH-031](#path-031-a-certificate-report-holds-the-bytes-the-certificate-was-decoded-from) | A certificate report holds the bytes the certificate was decoded from | Observed | diagnostics |
| [PATH-032](#path-032-a-certificates-signature-is-verified-over-the-tbscertificate-bytes-the-file-holds) | A certificate's signature is verified over the tbsCertificate bytes the file holds | Decided | acceptance |
| [PATH-033](#path-033-a-certificate-or-crl-is-read-only-when-every-oid-in-it-is-a-der-oid-and-each-is-written-from-its-octets) | A certificate or CRL is read only when every OID in it is a DER OID, and each is written from its octets | Decided | acceptance |
| [PATH-034](#path-034-a-name-with-a-universalstring-is-read-as-ucs-4-text-and-written-as-it-was-read) | A name with a UniversalString is read as UCS-4 text and written as it was read | Decided | acceptance |
| [PATH-035](#path-035-a-search-left-with-an-unknown-issuer-reports-a-candidate-path-that-lacked-keycertsign) | A search left with an unknown issuer reports a candidate path that lacked keyCertSign | Observed | diagnostics |
| [PATH-036](#path-036-a-signers-own-name-constraints-are-ignored) | A signer's own name constraints are ignored | Decided | acceptance |
| [PATH-037](#path-037-an-issuer-is-found-by-its-name-as-openssl-compares-names) | An issuer is found by its name as OpenSSL compares names | Decided | acceptance |
| [PATH-038](#path-038-a-distribution-point-with-neither-a-name-nor-a-crl-issuer-fails-the-path) | A distribution point with neither a name nor a CRL issuer fails the path | Observed | acceptance |
| [PATH-039](#path-039-only-a-self-issued-certificate-must-carry-its-key-identifiers) | Only a self-issued certificate must carry its key identifiers | Decided | acceptance |
| [PATH-040](#path-040-a-name-holding-a-bmpstring-or-utf8string-that-is-no-unicode-text-refuses-what-holds-it) | A name holding a BMPString or UTF8String that is no Unicode text refuses what holds it | Decided | acceptance |
| [PATH-041](#path-041-a-certificate-with-a-name-over-1-mib-or-over-16384-fields-is-refused-as-a-limit) | A certificate with a name over 1 MiB or over 16,384 fields is refused as a limit | Observed | acceptance |
| [PATH-042](#path-042-an-error-names-a-certificate-by-its-subject-and-sha-256) | An error names a certificate by its subject and SHA-256 | Observed | diagnostics |
| [PATH-043](#path-043-an-invalid-certificate-signature-under-the-right-issuer-fails-the-path) | An invalid certificate signature under the right issuer fails the path | Decided | acceptance |
| [PATH-044](#path-044-a-certificate-the-path-builder-cannot-read-is-blamed-only-as-a-named-issuer) | A certificate the path builder cannot read is blamed only as a named issuer | Observed | diagnostics |
| [PATH-045](#path-045-a-unique-identifier-in-a-certificate-or-root-is-read-and-ignored) | A unique identifier in a certificate or root is read and ignored | Decided | acceptance |
| [PATH-046](#path-046-a-signer-that-asserts-keycertsign-and-is-not-a-ca-verifies) | A signer that asserts keyCertSign and is not a CA verifies | Decided | acceptance |
| [PATH-047](#path-047-a-subjectaltnames-criticality-is-not-judged-nor-its-dnsname-text-without-a-constraint) | A subjectAltName's criticality is not judged, nor its dNSName text without a constraint | Decided | acceptance |
| [PATH-048](#path-048-a-certificate-or-crl-with-an-rdn-that-repeats-an-attribute-is-read) | A certificate or CRL with an RDN that repeats an attribute is read | Decided | acceptance |
| [PATH-049](#path-049-a-certificate-with-a-stray-field-after-its-key-is-refused) | A certificate with a stray field after its key is refused | Decided | acceptance |
| [PATH-050](#path-050-a-path-certificate-with-an-empty-issuer-name-fails-the-path) | A path certificate with an empty issuer name fails the path | Decided | acceptance |
| [PATH-051](#path-051-a-certificate-or-crl-with-a-visiblestring-in-its-issuer-or-subject-is-refused) | A certificate or CRL with a VisibleString in its issuer or subject is refused | Decided | acceptance |

## Tier 1: fail-open

### PATH-001: Trust comes only from a configured root

An embedded root or cross-signature does not establish trust, and a
cryptographically valid cycle (A→B→A) terminates with `untrusted_root` in
either order.

- **Status:** Decided
- **Decided by:** references agree; docs/architecture.md, "Constraints", keeps it: trust anchors come only from the configured root store
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 6.1: a path starts at a trust anchor the relying party
    chose; embedded certificates are untrusted candidates.
  - OpenSSL trusts a chain only for a certificate of its store
    (`crypto/x509/x509_vfy.c:1070-1150`, `check_trust`). Bouncy Castle wants
    one of the caller's anchors to have signed the top certificate
    (`PKIXCertPathValidatorSpi.java:126-135`;
    `CertPathValidatorUtilities.java:175-240`, `findTrustAnchor`).

### PATH-002: An issuer is identified by its key, not its name

A matching issuer DN alone does not establish issuer identity: with only a
wrong-key issuer of the same name the path is `certificate_chain_invalid`,
and with both, the signature-valid issuer is chosen in either order.

- **Status:** Decided
- **Decided by:** references agree, that an issuer is the one whose key verifies the
  signature; written choice, that the search goes on past one whose key does not
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 6.1.3 (a)(1): each certificate's signature is verified
    with the working public key.
  - OpenSSL fails a certificate its issuer's key does not verify
    (`crypto/x509/x509_vfy.c:2636-2643`), and so does Bouncy Castle
    (`RFC3280CertPathUtilities.java:1262-1275`, `processCertA`).
  - Either order is Bouncy Castle's rule, which tries each issuer of the name
    (`PKIXCertPathBuilderSpi.java:253-263`). OpenSSL takes one candidate, as
    PATH-009 says, and here passes over the wrong key only when the
    authorityKeyIdentifier (any of its fields), key type or validity time tells the
    two apart (`v3_purp.c:1319-1324`, `x509_vfy.c:442-452`). The key identifier does in this entry's
    fixtures, and OpenSSL 3.0.13 accepts both orders. rssig does
    not compare the identifiers when it picks an issuer (PATH-039), so it accepts
    what OpenSSL rejects: a wrong key first that none of these tells apart.

### PATH-003: Intermediates must be CAs, and a signer may be one

An intermediate needs BasicConstraints with cA=true (a missing extension or
cA=false is `certificate_chain_invalid`). A signer may carry it with cA=true,
with cA=false or not at all: a CA certificate signs when its own KeyUsage
(PATH-008) and extKeyUsage (PATH-007) allow it. So a CA with neither extension,
on a chain that lists no usage, may sign, and so may a trusted self-signed root.
Its own pathLenConstraint and nameConstraints (PATH-036) limit nothing, since it
issues nothing on the path.

A CRL for CAs only covers such a signer, and one for users only does not: the
role is the certificate's cA, not its place on the path (CRL-010).

- **Status:** Decided
- **Decided by:** references agree, for an intermediate; owner, PR #539 (2026-12-31, in the Claude conversation, PATH-T083:
  "Accept it (Recommended)"), for the signer
- **Pins:** acceptance
- **Sources:**
  - An intermediate: RFC 5280 sections 4.2.1.9 and 6.1.4 (k); OpenSSL
    (`crypto/x509/x509_vfy.c:657-663`); Bouncy Castle
    (`RFC3280CertPathUtilities.java:1941-1968`, `prepareNextCertK`).
  - The signer: OpenSSL accepts "both CA and non-CA certificates" there
    (`x509_vfy.c:617-626`; 3.0.13 accepts this entry's CA signer), and Bouncy
    Castle runs `prepareNextCertK` for issuers only
    (`PKIXCertPathValidatorSpi.java:354-389`). webpki refuses one
    (`CaUsedAsEndEntity`; the predicted difference `CaSigner`), as rssig did
    before PATH-T083.
  - OpenSSL's timestamp check refuses a TSA certificate with keyCertSign, and
    rssig accepts it, as PATH-046 does; the owner was told so.
  - The role: by the certificate's cA in OpenSSL (`x509_vfy.c:2155-2158`) and
    Bouncy Castle (`RFC3280CertPathUtilities.java:87-95`). By its place, a CRL for
    users would clear a CA that the CRL for CAs revokes.
- **Unit tests:** `a_signer_may_be_a_ca_and_an_issuer_is_one` in
  `engine/src/trust/rssig_path/tests.rs`;
  `a_files_signers_role_decides_which_partition_speaks_of_it` and
  `a_file_signer_that_is_a_ca_is_not_cleared_by_its_own_crl` in
  `engine/src/trust/crl_signer/tests.rs`;
  `a_wrong_acceptance_of_a_signer_that_is_a_ca_is_caught` in
  `engine/src/trust/crosscheck/tests.rs`.

### PATH-004: Path length constraints are enforced

pathLenConstraint 0 allows an issuing CA directly above the leaf; an upper CA
with one subordinate CA needs at least 1. A self-issued issuer, whose subject is
its issuer as PATH-037 compares names, does not count: a CA's new key,
certified by its old one. It still takes one of PATH-024's places.

- **Status:** Decided
- **Decided by:** references agree, PR #40 (PATH-T001); the self-issued issuer:
  owner, PR #375 (2026-12-23, "Exempt from both (Recommended)": "Accepts more:
  valid key-renewal chains. Also rejects more: a file stuffed with junk
  same-name CAs that passes today can hit the 100-signature limit")
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 sections 4.2.1.9 and 6.1.4 (l), (m).
  - OpenSSL (`crypto/x509/x509_vfy.c:752-757`) and Bouncy Castle
    (`RFC3280CertPathUtilities.java:1970-2021`, `prepareNextCertL` and
    `prepareNextCertM`) enforce the constraint.
  - OpenSSL 3a3f1356 (`crypto/x509/x509_vfy.c:756-757`) and Bouncy Castle
    e03fee0b (`RFC3280CertPathUtilities.java`, `prepareNextCertL`) exempt one
    too. webpki 0.103.16 counts it (`PredictedDifference::SelfIssuedIssuer`).
- **Unit tests:** `a_self_issued_issuer_does_not_count_against_the_path_length`
  (`engine/src/trust/rssig_path/tests.rs`).

### PATH-005: DNS name constraints apply at intermediates and anchors

A DNS SAN within a permitted subtree is accepted; one outside it, or within
an excluded subtree, is `certificate_chain_invalid`. A configured anchor's
name constraints are applied too. A publisher CN is not a DNS identity.

A self-issued intermediate (PATH-004) is exempt from the constraints above it,
whatever their form (PATH-022), and its own apply below it. A self-issued signer,
or CRL signer, is not exempt.

- **Status:** Decided
- **Decided by:** references agree, for an intermediate's constraints, PR #40
  (PATH-T001); written choice, for an anchor's; the self-issued
  intermediate: owner, PR #375 (2026-12-23, "Exempt from both (Recommended)",
  quoted in PATH-004)
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 sections 4.2.1.10 and 6.1.3 (b), (c).
  - An anchor's: the references differ. OpenSSL applies them, as "it is to be
    assumed it expects them to be obeyed" (`crypto/x509/x509_vfy.c:874-884`).
    Bouncy Castle applies only those the caller gives beside the anchor, not its
    certificate's (`RFC3280CertPathUtilities.java:1435-1445`). rssig follows
    OpenSSL, which rejects more: a root's owner wrote them to be kept.
  - A CN: OpenSSL compares it with a DNS constraint only when the caller asks
    (`x509_vfy.c:886-900`), Bouncy Castle never
    (`RFC3280CertPathUtilities.java:1003-1037`).
  - OpenSSL 3a3f1356 (`crypto/x509/x509_vfy.c:803-804`) and Bouncy Castle
    e03fee0b (`RFC3280CertPathUtilities.java`, `processCertBC`) exempt one but
    the last certificate too; on a CRL signer's path Bouncy Castle exempts the
    last as well, where rssig follows OpenSSL. webpki 0.103.16 exempts none
    (`PredictedDifference::SelfIssuedIssuer`).
  - rssig's path builder, `rssig_path/names.rs`, for the supported name forms
    (PATH-022), matched against webpki 0.103.16 `subject_name/mod.rs`; see
    [certificate paths](certificate-paths.md#applicable-profile-and-boundaries).

### PATH-006: Unknown critical extensions are rejected

An unfamiliar extension is ignored when noncritical, preserving the
certificate DER. A signing leaf or an intermediate that marks critical an
extension rssig does not process fails the path. The processed extensions are
a fixed set rssig chooses (`PROCESSED_EXTENSIONS`), each because rssig's
check or its path builder enforces it on a path; one a newer webpki comes to
read, such as the SCT list, is not added by that:

- basicConstraints (2.5.29.19): the path builder enforces cA and
  pathLenConstraint (PATH-003, PATH-004);
- keyUsage (2.5.29.15): rssig requires digitalSignature in the signer and
  keyCertSign in an intermediate (PATH-008), and a TSA's usage (TSA-003);
- extKeyUsage (2.5.29.37): rssig requires the signer's usage, and the path
  builder requires an intermediate's to permit it (PATH-007, TSA-003);
- subjectAltName (2.5.29.17) and nameConstraints (2.5.29.30): the path
  builder checks each name against the constraints above it (PATH-005);
- cRLDistributionPoints (2.5.29.31): rssig decides which CRLs cover a
  certificate by the points it lists ([CRL decisions](crl.md)). It is
  processed whether or not this verification checks revocation: with
  `--no-revocation` the caller chose not to use it, as OpenSSL counts it
  supported, and Bouncy Castle in the end certificate, whatever their
  revocation flags;
- certificatePolicies (2.5.29.32), policyMappings (2.5.29.33),
  policyConstraints (2.5.29.36) and inhibitAnyPolicy (2.5.29.54): rssig's
  check processes them in a policy tree on every path (PATH-027), so one
  marked critical no longer fails the path here (since PATH-T039).

The set is judged per extension, not per certificate role: a signer may mark
nameConstraints critical, though RFC 5280 section 4.2.1.10 reserves it for a
CA and nothing applies a signer's own constraints, as webpki, OpenSSL
(`X509_supported_extension`) and Bouncy Castle (`wrapupCertF`) accept it in
the end certificate (PATH-036).

Every other extension is unfamiliar here, including those rssig decodes for
another purpose: subjectKeyIdentifier and authorityKeyIdentifier, read to
match a CRL to its issuer, and whose presence is PATH-039's rule, but whose
criticality is not processed, so a critical one is unfamiliar (RFC 5280
sections 4.2.1.1 and 4.2.1.2 require them noncritical); and the signedCertificateTimestampList (1.3.6.1.4.1.11129.2.4.2, RFC 6962), as rssig
checks no SCT.

rssig enforces the rule itself, where PATH-013 and PATH-014 are judged
(`certificate_defect` in `engine/src/trust/extensions.rs`), so a path builder that comes
to keep another extension does not loosen it:

- The signer is on every path, so it fails before any path is built (after the
  check for a configured root): `certificate_chain_invalid` at
  `certificate_chain`, with `details.reason` `unknown_critical_extension` (the
  reason CRL-012 gives a CRL's), `details.extension` its OID,
  `details.certificate_sha256` the signer and `details.certificate` its
  name (PATH-042). A repeat (PATH-014), then a value that does not decode (PATH-013),
  is reported first. As in PATH-013, the signer's own failure is judged before
  any usage, so it is reported over `invalid_eku` and `invalid_key_usage` at
  `certificate`, and the error has no `required_eku`, `lifetime_signing` or
  `signing_time` detail (cases of a signer with a critical unfamiliar
  extension and no extKeyUsage, and of one whose keyUsage lacks
  digitalSignature, report the extension), and over a lifetime signer issued
  after its signing time, which `TrustStore::verify` checks after
  `check_signer` (a case of such a signer reports the extension). OpenSSL's
  `check_extensions` likewise rejects an unhandled critical extension
  (`x509_vfy.c:642-644`) before it checks the certificate's purpose
  (`:748-749`).
- An intermediate rejects each candidate path through it in the path
  callback, and is named with the same `reason`, `extension` and
  `certificate_sha256` under the conditions PATH-013 gives for an
  intermediate; as in every error a failed path search reports but the
  signing-time and fractional-expiry ones (TIME-013), `details.certificate`
  names the signer and `required_eku` (with `lifetime_signing` and
  `signing_time` where they apply) is present. rssig's path builder itself
  rejects, while it builds the path, an intermediate with a critical
  extension outside the ten above, as webpki 0.103.16 does: that failure
  is `certificate_chain_invalid` at `certificate_chain` with the builder's
  message (a certificate has a critical extension that is not processed),
  `details.failure` `unsupported_critical_extension` and no
  `details.reason`. So the
  callback names no such intermediate; it would under a builder that kept an
  extension rssig does not process, as webpki 0.103.17 keeps the SCT list.
  The case of an intermediate with a critical SCT list therefore pins only
  the code and stage.
- The rule holds for a timestamp signer, in an RFC 3161 token or a
  countersignature, with the same code, stage and details (a case of each),
  judged before TSA-003's usage checks (a case whose TSA certificate also
  has no extKeyUsage reports the extension), and for an RDP
  signer, which is checked for a configured root first (cases pin the
  extension with the signer's root configured, and `untrusted_root` with an
  empty store, with revocation off and on).
- Integrity-only verification builds no path, so the rule does not apply
  there, as for PATH-013: a signer or timestamp signer with a critical SCT
  list verifies (cases of a signer, an RFC 3161 token's TSA certificate and
  a countersignature's with one).
- A configured root is a key (PATH-011) and is not judged by this rule.

- **Status:** Decided
- **Decided by:** written argument, PR #40 (PATH-T001); enforced by rssig
  since PATH-T022; the four policy extensions moved to the processed set by
  owner, PR #175 (PATH-T039, option C)
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.2: "A certificate-using system MUST reject the
    certificate if it encounters a critical extension it does not recognize
    or a critical extension that contains information that it cannot
    process."
  - OpenSSL 3a3f1356 `crypto/x509/v3_purp.c:311-348`
    (`X509_supported_extension`, "a list of the NIDs of supported extensions:
    that is those which are used by the verify process"): Netscape
    certificate type, keyUsage, subjectAltName, basicConstraints,
    certificatePolicies, cRLDistributionPoints, extKeyUsage, the two RFC 3779
    extensions, OCSP no-check, policyConstraints, proxyCertInfo,
    nameConstraints, policyMappings and inhibitAnyPolicy.
    `v3_purp.c:549-553` marks a certificate with any other critical extension
    `EXFLAG_CRITICAL`, and `crypto/x509/x509_vfy.c:642-644`
    (`check_extensions`) fails each chain certificate so marked with
    `X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION`. It agrees with rssig on the ten
    and on subjectKeyIdentifier, authorityKeyIdentifier and the SCT list,
    which it rejects critical.
  - Bouncy Castle e03fee0b
    `prov/src/main/java/org/bouncycastle/jce/provider/PKIXCertPathValidatorSpi.java:400-415`
    removes from an intermediate's critical extensions those "handled by the
    algorithm" (keyUsage, the four policy extensions, issuingDistributionPoint,
    deltaCRLIndicator, basicConstraints, subjectAltName, nameConstraints), and
    `:461-478` the same and cRLDistributionPoints and extKeyUsage from the
    end certificate's; `RFC3280CertPathUtilities.java:2044-2075`
    (`prepareNextCertO`) and `:2212-2244` (`wrapupCertF`) reject one left over
    that no `PKIXCertPathChecker` claims. It agrees with rssig on the ten for
    the signer, and rejects subjectKeyIdentifier, authorityKeyIdentifier and
    the SCT list critical in either.
  - Followed since PATH-T039: OpenSSL and Bouncy Castle process the policy
    extensions, so they accept them critical; rssig now processes them
    (PATH-027) and accepts them too. webpki 0.103.16 still rejects them
    critical, a predicted difference of the path differential
    ([testing](testing.md#path-differential)). Not followed: OpenSSL also
    counts the Netscape certificate type, the RFC 3779 extensions, OCSP
    no-check and proxyCertInfo supported; rssig processes none of them.
  - Not followed: Bouncy Castle rejects a critical extKeyUsage or
    cRLDistributionPoints in an intermediate unless the caller's path checker
    claims it. rssig processes both there (PATH-007, and the CRL scope of
    every certificate on the path), as OpenSSL counts them supported and
    webpki 0.103.16 keeps them; rejecting them would reject paths that verify
    today.
  - webpki 0.103.16 `src/cert.rs:290-333` (`remember_cert_extension`) keeps
    the six and hands every other extension to `Extension::unsupported`
    (webpki `src/x509.rs:26-31`), an error when it is critical. 0.103.17 also keeps
    the SCT list, which rssig does not process, and accepts it critical: the
    reason rssig no longer leaves this rule to webpki.
- **Unit tests:** `only_the_extensions_rssig_or_webpki_process_may_be_critical`
  (`engine/src/trust/extensions/tests.rs`) pins the processed set, and that each member but
  the four policy extensions is one the resolved webpki accepts critical, so
  rssig accepts no critical extension webpki rejects but those it processes
  in a policy tree. `an_intermediate_with_an_unknown_critical_extension_is_named`
  pins how an intermediate the path callback rejects is reported, which no
  fixture reaches with webpki 0.103.16.
- **Note:** Before PATH-T022 webpki enforced the rule. The signer's failure
  was `certificate_chain_invalid` at `certificate_chain` with webpki's message
  (`invalid signer certificate: UnsupportedCriticalExtension`, webpki's
  name for the failure, as it was written then) and no details, and a timestamp signer's was `invalid_timestamp` at `timestamp`
  with the same message, and a signer that also failed a usage check was
  reported for that usage (`invalid_eku`, say); the intermediate's is
  unchanged. Left to webpki
  0.103.17, a critical SCT list in the signer, an intermediate or a timestamp
  signer would have verified (measured in PATH-T022 with the cases above).
  Before PATH-T039 a critical policy extension failed the path like any
  other here (Microsoft Time-Stamp PCA 2010's certificatePolicies, PATH-T031).

### PATH-007: An Authenticode signer needs the code-signing EKU, or a chain free of EKUs

For every Authenticode format (PE, MSI and the others that share its
verifier) but MSIX/AppX, which keeps rejecting a signer without an
extKeyUsage until the owner decides (PATH-T063):

- A signing leaf that carries an extKeyUsage must list code signing
  (`invalid_eku` at `certificate`). anyExtendedKeyUsage does not stand for it,
  and neither it nor serverAuth beside it changes anything.
- A signing leaf without an extKeyUsage is accepted only on a path where no
  other certificate carries one: no intermediate, and no configured root of
  the anchor's key, whatever its name and name constraints, with revocation on
  or off. A root's extKeyUsage restricts its key, so a certificate on the path
  whose key is such a root's, a cross-certificate of that key issued by
  another root, carries one too. Reading every root of the key, and the key
  through a cross-certificate, is the owner's answer (PATH-T054's Question 3,
  A, 2026-12-15): roots of one key vouch for a path with that one key, so a
  usage restriction any of them states restricts what the key vouches for;
  roots are read by key alone, not by name as well (as CRL-053 groups roots
  for a CRL issuer, whose identity is its name), which can only reject more.
  The same files reach revocation when the root carries none (a case of a
  signer without an extKeyUsage under a revoked issuer is
  `certificate_revoked`, the contrast to this entry's case of the same file
  and CRLs under a root with an extKeyUsage, which is `invalid_eku`). A path
  where an intermediate or such a root carries one is rejected, and the search
  goes on (PATH-009). A key is its SubjectPublicKeyInfo as encoded, as CRL-053
  and rssig's builder (`anchor_roots`) compare keys; one key encoded two ways
  is PATH-T065. When no path is accepted and that rejection is the one the
  builder ranks highest (as a certificate without the usage, PATH-025), the
  failure is `invalid_eku` at `certificate`, with `details.reason`
  `chain_carries_eku` and `details.certificate_sha256` the certificate that
  carries one. The rule is judged right after the intermediates' extension
  and issuer name checks (PATH-013, PATH-014, PATH-006, PATH-050) and
  before rssig's other path checks and revocation, as the builder's own check of an intermediate's extKeyUsage
  is, so a path it rejects reports no keyCertSign, policy, lifetime or
  revocation failure. An intermediate whose extKeyUsage omits code signing is
  rejected first by that builder check (`invalid_eku` at `certificate_chain`,
  below). Which of the two is reported when both kinds of path are offered is
  PATH-025's ranking, a diagnostics rule: this entry pins only that each is
  rejected.
- Microsoft's Application Policies extension (1.3.6.1.4.1.311.21.10) is not
  an extKeyUsage and is not read: a signer, intermediate or root that carries
  it and no extKeyUsage carries none. Microsoft's sentence names only EKUs,
  and rssig reads it literally (owner, PATH-T054's Question 2, B,
  2026-12-15). How Windows treats the extension here is not observed:
  PATH-T064. An extKeyUsage of any
  purpose on a configured root carries one, whatever it holds; a root whose
  extKeyUsage is no SEQUENCE is refused when loaded (TRUST-003).
- An intermediate's extKeyUsage, when present, must permit code signing
  (`invalid_eku` at `certificate_chain`); an intermediate without one is
  unrestricted.

RDP signers follow RDP's own EKU rule
([RDP-003](rdp-decisions.md#rdp-003-an-rdp-signer-lists-code-signing-server-authentication-or-rdp-signing)),
which rejects a signer without an extKeyUsage; TSA certificates follow TSA-003.

Every `invalid_eku` at `certificate` carries the two details a path's
`invalid_eku` carries: `details.certificate`, which names the signer (PATH-042), and
`details.required_eku`, the usage asked for, as a dotted OID. This holds for
a signer that omits the usage, for an MSIX/AppX signer without an
extKeyUsage, for a `chain_carries_eku` failure, and for an RDP signer that
lists none of RDP's three usages or has no extKeyUsage, so a consumer reads
one shape whichever check failed. No usage was tried for such an RDP signer,
so `required_eku` is code signing, the first RDP tries, though any of the
three would do, as the message says: it stays one OID, not a list, so that
the member has one type in every error.

- **Status:** Decided
- **Decided by:** owner, PR #290 (PATH-T054, answered 2026-12-15: Question
  1, A, follow Microsoft's documented rule, with the configured root counted
  as part of the chain; Question 2, B, Application Policies is not an EKU;
  Question 3, A, every configured root of the anchor's key counts). Before it, written choice, PR #40 (PATH-T001), which rejected
  every signer without an extKeyUsage. The two details every `certificate`
  stage failure carries are diagnostics and not the owner's answer: written
  argument, PATH-T066.
- **Pins:** acceptance
- **Sources:**
  - Microsoft, *Windows Authenticode Portable Executable Signature Format*,
    version 1.0, March 21, 2008, section "Certificate Processing",
    https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx
    (read 2026-12-15): "The signing certificate must contain either the
    extended key usage (EKU) value for code signing, or the entire
    certificate chain must contain no EKUs." The sentence does not say
    whether the root is in "the chain"; the same section builds the chain
    "to a trusted root certificate" and says, of the Untrusted Certificates
    store, "none of the certificates in the chain, including the root
    certificate", and on that wording rssig counts the configured root
    (owner's answer). What Windows does with a root's extKeyUsage was not
    observed (PATH-T037).
  - Microsoft, *Create a certificate for package signing* (MSIX),
    https://learn.microsoft.com/en-us/windows/msix/package/create-certificate-package-signing
    (updated 2025-06-10, read 2026-12-15): "For a self-signing certificate,
    this parameter should include the extension string
    "2.5.29.37={text}1.3.6.1.5.5.7.3.3", which indicates that the
    certificate is to be used for code signing." It is guidance for making a
    self-signed certificate, not a verification rule, and no MSIX page rssig
    found states one; whether MSIX/AppX takes the Authenticode rule above
    accepts more and was not asked, so it is PATH-T063 (owner decision), and
    an MSIX/AppX signer without an extKeyUsage is rejected as before.
  - Application Policies: no Microsoft page on the extension was found
    (learn.microsoft.com's certificate application policy page returned 404
    on 2026-12-15), and osslsigncode, jsign and relic do not read it; the
    owner chose the literal reading (Question 2, B).
  - Why the Windows-format references are cited: the rule is the
    Authenticode format's (Microsoft's "Certificate Processing" for an
    Authenticode signer), not certificate-path processing, which leaves
    extKeyUsage to the application (RFC 5280 section 4.2.1.12); so
    Microsoft, then osslsigncode, jsign and relic, are its authority
    (docs/decisions.md, "Sources"), and OpenSSL and Bouncy Castle are context below.
  - osslsigncode 2.16 (04c9aa7e) accepts a signer without an extKeyUsage and
    reads no intermediate's or root's: it verifies the chain under
    `X509_PURPOSE_ANY` (`osslsigncode.c:1981`), then the signer's
    extKeyUsage "if present" (`osslsigncode.c:2553-2557`). relic 02c54d58
    checks no extKeyUsage at all (`cmdline/verify/verify.go:137`,
    `x509.ExtKeyUsageAny`; `lib/pkcs7/verify.go:169-183`). jsign 7.6
    (cf5d2ce) requires the signer to list code signing and reads no
    intermediate's or root's (`CertificateVerifier.java:140-152`). rssig
    follows Microsoft: it departs from jsign, which rejects more, and is
    stricter than osslsigncode and relic, which never read the chain's.
  - rssig's path builder (`check_usage`) requires the usage of every
    certificate on the path that carries an extKeyUsage, as webpki 0.103.16
    `KeyUsage::required_if_present`, which it was matched against, does. The
    rule for a signer without one is rssig's path check
    (`PathEvaluator::check_eku_free`); webpki has no equivalent.
  - anyExtendedKeyUsage: Microsoft's sentence asks only that the signer contain
    the code-signing value. RFC 5280 section 4.2.1.12 has a CA list
    anyExtendedKeyUsage "in addition to the particular key purposes required by
    the applications", and lets an application refuse it without them, so a CA
    that lists it alone is refused as a signer is.
    osslsigncode (`osslsigncode.c:2553-2557`) and jsign
    (`CertificateVerifier.java:140-152`) look for code signing alone. OpenSSL's
    code-signing purpose, which a caller must choose, refuses the two together
    (`v3_purp.c:1208-1209`), after the CA/Browser Forum's rules for issuing
    code-signing certificates.
  - serverAuth beside code signing: the same line of OpenSSL refuses it, and
    Bouncy Castle leaves it to the caller. rssig accepts it, on the same
    grounds: Microsoft's sentence asks for the code-signing value and excludes
    no other, and RFC 5280 section 4.2.1.12 asks only that "the intended purpose
    is present". The CA/Browser Forum's rule binds the CA that issues.
  - An intermediate's extKeyUsage that omits code signing: rssig rejects more
    than every source here but webpki. Microsoft's sentence does not speak of it beside a
    signer that lists code signing; jsign, osslsigncode and relic read none (above);
    OpenSSL's code-signing purpose asks of an issuer only that it is a CA
    (`v3_purp.c:1166-1171`), and Bouncy Castle reads none, though it refuses a critical one
    (PATH-006). rssig keeps webpki's
    rule: a CA certificate restricted to other purposes "MUST only be used for one of
    the purposes indicated" (RFC 5280 section 4.2.1.12), so it does not vouch
    for a code signer.
  - Context only, not an authority for this format rule: OpenSSL 3a3f1356's
    code-signing purpose rejects a leaf without an extKeyUsage
    (`crypto/x509/v3_purp.c:1203-1207`, `check_purpose_code_sign`); Bouncy
    Castle leaves extKeyUsage to the caller.
- **Unit tests:** `a_code_signer_may_list_server_authentication_too`
  (`engine/src/trust/tests/signer_key_usage.rs`).
- **Note:** before PATH-T054 a signer without an extKeyUsage failed before
  any path was built (`invalid_eku` at `certificate`, "signer certificate
  lacks required EKU"), whatever its chain carried.

### PATH-008: A present KeyUsage must allow the certificate's role

A present leaf KeyUsage needs digitalSignature and a present intermediate
KeyUsage needs keyCertSign (`invalid_key_usage`); an absent KeyUsage is
unrestricted. rssig checks both itself, in its path check: its path builder,
like the TLS-oriented webpki it was matched against, does not.

- **Status:** Decided
- **Decided by:** references agree, for an intermediate; written choice, PR #40
  (PATH-T001), for the signer
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.2.1.3.
  - An intermediate: OpenSSL (`crypto/x509/v3_purp.c:928-932`, `check_ca`) and
    Bouncy Castle (`RFC3280CertPathUtilities.java:2023-2042`,
    `prepareNextCertN`).
  - The signer: the references differ. Bouncy Castle reads no KeyUsage there.
    OpenSSL's code-signing purpose, which a caller must choose, wants one that is
    present, critical, with digitalSignature and with neither keyCertSign nor
    cRLSign (`v3_purp.c:1185-1201`), after the CA/Browser Forum's rules for
    issuing. rssig asks for digitalSignature in one that is present, since the
    RFC has that bit asserted for a key that verifies signatures on data. With
    Bouncy Castle it accepts one that is absent, not critical (the RFC's "SHOULD")
    or has the other bits too (PATH-046).
- **Unit tests:** `a_key_usage_that_is_not_critical_or_has_crl_sign_too_is_accepted`
  (`engine/src/trust/tests/signer_key_usage.rs`).

### PATH-013: A path certificate whose extension does not decode fails the path

An extension that rssig or its path builder decodes (basicConstraints, keyUsage,
extKeyUsage, subjectAltName, nameConstraints, cRLDistributionPoints,
subjectKeyIdentifier or authorityKeyIdentifier) whose value does not decode as
that extension, critical or not, fails the path when it is in the signing leaf
or an intermediate. A value decodes as DER of the extension's ASN.1 type,
string contents included, so an IA5String (a dNSName, rfc822Name or URI) with
a byte above 0x7F does not decode, nor does a directoryName, or a name relative
to a CRL's issuer, holding a BMPString or UTF8String that is no Unicode text
(PATH-040).

- An x400Address decodes when it is not empty and is DER at every depth, as
  CRL-010 reads one in a CRL. rssig checks this itself, as `x509-cert` 0.2 has
  no such choice. A constraint of that form fails a path only where a name of
  it is below (PATH-022).
- A tagged field that stands twice, or after a higher numbered one, is no DER
  of its SEQUENCE, so the value does not decode: the fields of a
  DistributionPoint, of an AuthorityKeyIdentifier and of a NameConstraints,
  and the minimum and maximum of a GeneralSubtree. The names of a GeneralNames
  stand in any order. rssig checks this itself, as `der` 0.7 skips such a
  field wherever a field of a still higher number could follow: a point's
  second name was dropped, and a signer revoked in the CRL for that name
  verified.
- Refusing a CRL signer's certificate accepts more: its CRL is not used, so a
  file that only it revokes verifies beside a clean CRL
  (`a_crl_signer_with_a_name_that_is_no_unicode_text_signs_nothing`), as does
  one its being usable kept from verifying
  (`a_crl_left_unused_for_a_name_neither_counts_nor_blocks`).
- Refusing an intermediate can accept more, as refusing any
  candidate can: a file whose first path runs through one and failed only
  after that path was chosen (`ambiguous_issuer_keys`, CRL-008, or a root
  whose extension does not decode, below) or at a work limit now goes on
  to a later path, and verifies when that one is valid on its own (a case of
  a key rollover and one of a second root).
- The signer is on every path, so it fails before any path is built (after
  the check for a configured root): `certificate_chain_invalid` at
  `certificate_chain`, with `details.reason` `malformed_extension`,
  `details.extension` its OID and `details.certificate_sha256` the signer.
- An intermediate rejects each candidate path through it, and path building
  goes on (PATH-009). rssig rejects the path in its path check, which its
  path builder calls only for a path it has linked by signature to a
  configured root, so the error names the intermediate (with the same
  `reason`, `extension` and `certificate_sha256`) only when it is what kept
  such a path from being accepted, and no other candidate path failed for a
  reason the builder ranks higher (it reports the most specific failure,
  PATH-025); a path that reaches no root stays `untrusted_root`. The
  rejection is logged at debug level either way.
  The builder itself rejects, before the check, an intermediate whose
  basicConstraints, extKeyUsage or nameConstraints does not decode, and one
  whose subjectAltName or cRLDistributionPoints is not a SEQUENCE at all (it
  keeps those two only as a SEQUENCE), as webpki 0.103.16 does: that failure
  is `certificate_chain_invalid` at `certificate_chain` with the builder's
  message (a certificate is not valid DER), `details.failure` `bad_der` and
  no `details.reason`.
- A path through such an intermediate is rejected before its revocation and
  other path checks are judged, as OpenSSL's `verify_chain` runs
  `check_extensions` before `check_revocation` (`x509_vfy.c`): a revoked
  malformed intermediate is reported as the malformed extension.
- Whether the signer or an intermediate is malformed, `details.certificate`
  names the signer (PATH-042).
  The signer's own failure is judged before any usage, so it has no
  `required_eku`, `lifetime_signing` or `signing_time` detail.
- When one candidate lacks keyCertSign and another is rejected for a
  malformed extension, the malformed extension is reported: the path builder
  ranks the check's rejection above the unknown issuer a missing keyCertSign
  is reported through (PATH-025). How a missing keyCertSign is reported
  when the search is left with an unknown issuer is PATH-035's.
- The rule holds for a timestamp signer's chain too, with the same code and
  stage, and with `details.certificate_sha256` and `details.certificate`
  naming the TSA certificate (cases of an RFC 3161 token's TSA certificate
  whose subjectKeyIdentifier, basicConstraints, keyUsage or extKeyUsage does
  not decode). For the two extensions TSA-003 reads, keyUsage and extKeyUsage,
  the rule is judged before TSA-003, since an RFC 3161 token's and a
  countersignature's TSA certificate both go through `TrustStore::verify`,
  which checks the signer's extensions before its usage
  (`engine/src/trust.rs`): a TSA extKeyUsage that does not decode is
  `malformed_extension`, not `invalid_eku` at `timestamp`, in either form (a
  case of each), and an RFC 3161 token's TSA keyUsage that does not decode is
  not `invalid_key_usage` (the keyUsage case above). No case pins a
  countersignature's basicConstraints or keyUsage (PATH-T021). It holds for an
  RDP signer too, which is checked for a configured root first (cases of a
  signer whose extKeyUsage does not decode pin the extension with its root
  configured, and `untrusted_root` with an empty store, with revocation off
  and on).
- A certificate that also repeats an extension is reported for the repeat
  (PATH-014).
- Integrity-only verification builds no path, so the rule does not apply
  there, as OpenSSL checks no extension without path verification: a signer
  whose basicConstraints, keyUsage, extKeyUsage or subjectKeyIdentifier does
  not decode verifies, and so does a signature that embeds such a
  certificate or whose timestamp signer is one (cases of RFC 3161 tokens
  whose TSA subjectKeyIdentifier, basicConstraints, keyUsage or extKeyUsage
  does not decode, and one of a countersignature whose TSA extKeyUsage does
  not decode).
- The rule judges a path, not a report. Every certificate a signature
  carries is given, with or without a path
  (`VerifiedSignature::certificates`; `rssig parse` prints a report of each
  for the files it reads),
  and its report decodes basicConstraints,
  keyUsage and extKeyUsage. One it cannot decode never fails the signature:
  the report marks it (PATH-015). So a signature whose path goes around a
  candidate with a malformed basicConstraints verifies and gives that
  candidate.
- A configured root is a key (PATH-011), but one that cannot be read is not
  trusted as one: a path fails when the configured root it ends at, or any
  other configured root of that root's subject and key, carries one of the
  eight extensions and it does not decode, critical or not, even beside a
  clean copy, in any order (cases of each extension alone, and with a clean
  copy first and last).
  - Subjects compare as CRL-053 compares those of an anchor's roots, and keys
    as encoded (one key encoded two ways is PATH-T065), whatever the roots'
    name constraints. A damaged root of another subject or key fails nothing
    (a case), nor does one whose key only an intermediate has
    (`a_damaged_root_counts_for_the_paths_of_its_subject_and_key_only`).
  - An extKeyUsage with a purpose that is no DER OID counts as one that does
    not decode, as a report has it (PATH-033; a case), though a path
    certificate with one passes: a path to such a root failed before too.
  - Only decoding is judged: not a point that names no CRL (PATH-038), a
    policy extension (PATH-028) or an unknown critical extension (PATH-006).
    A repeat is PATH-014's, and of one root is reported first.
  - It is judged on the path the search accepted, after its revocation, when
    that is checked, and `ambiguous_issuer_keys` (CRL-008), and is final: the search does not go on
    to another path, which could accept a file that failed before (CRL-017
    names this exception; cases of a
    file with a valid path to another root, and one of a file whose
    `ambiguous_issuer_keys` comes first). So a CRL
    from a root whose keyUsage does not decode is still `invalid_key_usage`
    at `revocation` (CRL-053), and a CRL judged under a root whose
    subjectKeyIdentifier does not decode keeps CRL-042's failure. PATH-007's
    `chain_carries_eku` comes before it too, and so does the path builder's
    own failure, such as `bad_der` (a case), for a nameConstraints it cannot
    read itself, when no other root serves. An RDP signer's next usage is a search of its own
    (`a_root_that_does_not_decode_leaves_the_next_usage_to_be_tried`).
  - With `--fetch-crls` the verification without revocation made before the
    first request (CRL-011) judges the root too, and a file with no other
    path asks nothing (a case, and one whose two paths both end at such a
    root, where the first path's is named, and one whose other path the path
    builder refuses); a file whose only path fails another check keeps that
    failure (a case). Its search goes on past a path that ends at
    such a root, since that path may be revoked and a source complete another
    (CRL-017, CRL-022, CRL-027; a case of each result); the verification with
    revocation still decides the file, and the root's failure is final there
    (a case, and the test below). One path ends the run there, as before
    PATH-T016 (a case): the first such path, when the report of the root it
    ends at has an extension that does not decode (PATH-015). Going on past it
    accepts more, so that is the owner's to decide (PATH-T076;
    `a_source_is_asked_past_every_damaged_root_unless_the_first_was_judged_before`).
  - The failure is `certificate_chain_invalid` at `certificate_chain`, a
    timestamp's chain included (a case), with `details.reason`
    `malformed_extension`, `details.certificate_sha256` the first such root in
    configuration order and `details.extension` the OID of the first such
    extension in it;
    `details.certificate` names the signer, and `required_eku`,
    `lifetime_signing` and `signing_time` are there as for a failed path
    search (TIME-013).
  - A signature whose timestamp's path ends at such a root is set aside, as
    any that fails on its own is, before its own certificate-path work (the
    owner's answer of 2026-12-24, below).

- **Status:** Decided
- **Decided by:** owner, PR #97 (PATH-T002); the report and integrity-only
  rule by the owner's answer of 2026-11-27, "follow OpenSSL", applied in
  PR #108 (PATH-T010); a field repeated or out of order by the owner, PR #380
  (2026-12-23, PATH-T071, in the Claude conversation's question dialog,
  "Refuse it (Recommended)"); an x400Address read, in a configured root too, by
  the owner, PR #597 (2027-01-01, PATH-T012, in the Claude conversation's
  question dialog, "Read it everywhere (Recommended)", which named what it
  accepts more: a partition that names such a point can clear a certificate,
  and a CRL signer with such a name signs); a name that is no Unicode text by the owner,
  PR #490 (2026-12-25, PATH-T069, in the Claude conversation's question dialog,
  "Refuse it (Recommended)", which named what it accepts more, the two bullets
  on a CRL signer and an intermediate; the whole effect of an unused CRL by the
  answer of the same day that CRL-013 quotes, "Accept whole effect
  (Recommended)"; and that under `any` a signature so refused, by its signer's
  or its timestamp's certificate, no longer reaches a work limit that failed
  the file, 2026-12-29, "Allow it (Recommended)",
  `under_any_a_path_refused_before_its_revocation_reaches_no_work_limit` in
  `engine/src/tests/crl_signer_retrieval.rs`; and that a refused
  signature or file leaves its room for results and an open CRL source to
  another signature or file, 2026-12-30, "allow it for PATH-T069 too"
  (LIMIT-007, CRL-039)); a configured root's extension by the owner: the
  first three, and that a clean copy does not serve, PR #143 (2026-12-01), and
  all eight, PR #375 (2026-12-23, "Reject all eight (Recommended)"), carried
  out in PATH-T016; that a signature whose timestamp's path ends at such a
  root is set aside before its own path work, which can accept a file main
  refused, PR #392 (2026-12-24, "Allow it now (Recommended)"), as for CMS-019
  and TSA-005
- **Pins:** acceptance
- **Sources:**
  - OpenSSL 3a3f1356 decodes a certificate's extensions only when it
    validates a path (`crypto/x509/v3_purp.c`,
    `ossl_x509v3_cache_extensions`, reached from `x509_vfy.c` and
    `X509_check_purpose`, `:95`), not when it parses one (`crypto/x509/x_x509.c`),
    and with chain verification off (`CMS_NO_SIGNER_CERT_VERIFY` in
    `crypto/cms/cms_smime.c:419`) it checks none: the reason a report and an
    integrity-only verification do not fail on one.
  - OpenSSL 3a3f1356 `crypto/x509/v3_purp.c:580-850`
    (`ossl_x509v3_cache_extensions` marks the certificate `EXFLAG_INVALID`
    when basicConstraints (663), keyUsage (711), extKeyUsage (755),
    subjectKeyIdentifier (773), authorityKeyIdentifier (777), subjectAltName
    (809), nameConstraints (812) or cRLDistributionPoints (819) is present
    and does not decode), `v3_purp.c:1287-1299` (`ossl_x509_likely_issued` fails
    when either certificate is invalid, so neither the leaf nor a CA can be
    linked to an issuer) and `crypto/x509/x509_vfy.c:647-664`
    (`X509_check_ca`, `v3_purp.c:975-982`, is 0 for an invalid CA:
    `X509_V_ERR_INVALID_CA`). It also marks a pathLenConstraint that is negative
    or over 255 (`v3_purp.c:649-657`), and rssig agrees: `x509-cert` reads it as
    a `u8`.
    BoringSSL (289645a4) `crypto/x509/v3_purp.cc:255-419` does the same for
    the same eight (307, 323, 371, 377, 382, 396, 401, 404) and
    `v3_purp.cc:429-438` (`X509_check_issued`). Both agree with rssig on
    which extensions are judged; their decoders are more lenient in what
    decodes (below).
  - Bouncy Castle e03fee0b rejects basicConstraints and keyUsage when it
    builds the certificate
    (`jcajce/provider/asymmetric/x509/X509CertificateObject.java:311-358`),
    subjectAltName and nameConstraints in path validation
    (`RFC3280CertPathUtilities.java:1014-1023`, `:1501-1514`) and
    cRLDistributionPoints when it checks revocation (`:1766-1774`). Its
    validator does not read extKeyUsage (left to the caller),
    subjectKeyIdentifier or authorityKeyIdentifier: it differs for those
    three, where rssig takes OpenSSL's and BoringSSL's stricter reading.
  - A field repeated or out of order: OpenSSL 3a3f1356 reads each SEQUENCE
    by its template (`crypto/x509/v3_crld.c:336-340`, `v3_akeya.c:17-21`,
    `v3_ncons.c:77-88`), whose fields come once each and in order. The last
    is not optional while octets remain, so one of another tag there fails
    (`crypto/asn1/tasn_dec.c:440-453`), as do octets left after it
    (`:469-471`), and the certificate is `EXFLAG_INVALID`
    (`v3_purp.c:775-819`). Bouncy Castle
    e03fee0b's `DistributionPoint.java:63`, `AuthorityKeyIdentifier.java:80`
    and `NameConstraints.java:42` throw "repeated or out of order", but its
    path validation reads no certificate's authorityKeyIdentifier, and
    cRLDistributionPoints only when it checks revocation. rssig's path
    builder read a nameConstraints so written as malformed before this rule,
    in an intermediate and in a root.
  - A name that is no Unicode text: OpenSSL 3a3f1356 decodes no such name
    (`crypto/x509/x_name.c:195-197`), so the certificate is `EXFLAG_INVALID`
    (`v3_purp.c:775-777`, `:807-812`, `:817-819`). For one relative to a CRL's
    issuer it is so only for a BMPString of odd length
    (`crypto/asn1/tasn_dec.c:953-956`); for the others matching the point fails instead, with
    `X509_V_ERR_UNSPECIFIED` (`x509_vfy.c:2174-2177`), so only with revocation;
    rssig fails the path either way, as for any value that does not decode.
    Bouncy Castle e03fee0b refuses only a BMPString of odd length
    (`ASN1BMPString.java:101-105`), and in the extensions it reads (above).
  - rssig's path builder (`rssig_path/cert.rs`, `remember`) does what webpki
    0.103.16, which it was matched against, does: `cert.rs`
    (`remember_cert_extension`) requires a
    SEQUENCE for each extension it keeps except keyUsage and decodes
    basicConstraints and extKeyUsage on every certificate and nameConstraints
    on a CA (`verify_cert.rs`, `check_issuer_independent_properties`); it
    does not decode subjectKeyIdentifier or authorityKeyIdentifier, nor
    subjectAltName or cRLDistributionPoints past their outer SEQUENCE
    without name constraints or its own revocation check, which rssig does
    not use.
  - A configured root: OpenSSL 3a3f1356 marks a root like any certificate
    (`crypto/x509/v3_purp.c:663`, `:711`, `:755`, `:773`, `:777`, `:809`,
    `:812`, `:819`), and one so marked is no issuer of the certificate below
    it (`:1297-1299`; `crypto/x509/x509_vfy.c:505-516`), so a clean copy
    serves beside it (OpenSSL 3.0.13, run on such roots). Bouncy Castle
    e03fee0b decodes a root's basicConstraints and keyUsage when it builds the
    certificate (`jcajce/provider/asymmetric/x509/X509CertificateObject.java:43`,
    `:311-358`) and no other of the eight. rssig rejects more than either, by the owner's answers. Where
    it is judged, after the search and not in it, is the agent's call: the
    search never goes on to a path that accepts a file refused before.
  - An x400Address: OpenSSL 3a3f1356 reads any SEQUENCE and does not look into
    it (`crypto/x509/v3_genn.c:36-37`), as BoringSSL 289645a4 does
    (`crypto/x509/v3_genn.cc:50`), and finds a name of the form under a
    constraint of the form unsupported (`v3_ncons.c:598-599`). Bouncy Castle
    e03fee0b reads a SEQUENCE too (`GeneralName.java:199-201`), but fails every
    path under such a constraint (`PKIXNameConstraintValidator.java`, the
    `default` of `intersectPermittedSubtree` and `addExcludedSubtree`), where
    rssig follows OpenSSL.
  - Not followed: OpenSSL decodes an IA5String without checking its
    characters (`crypto/asn1/tasn_dec.c:930-977`, `asn1_ex_c2i` copies the
    bytes), so it accepts a subjectAltName or cRLDistributionPoints name
    holding a byte above 0x7F. rssig's decoder (`der` 0.7, `Ia5StringRef`)
    rejects it: X.680 defines IA5String as the 7-bit IA5 set, so the value is
    malformed, and rssig takes the fail-closed reading.
  - Not followed: rssig decodes each value with `x509-cert` 0.2, or as it
    does but for an OID (PATH-033), as strict DER, as RFC 5280 section 4.1 requires of a certificate; OpenSSL's d2i
    also accepts some BER (a BOOLEAN TRUE other than 0xFF, a non-minimal
    INTEGER). And `x509-cert`'s DirectoryString has no BMPString, so an
    ediPartyName in a subjectAltName,
    authorityKeyIdentifier or cRLDistributionPoints that uses one does not
    decode, where OpenSSL accepts it; nor does an authorityKeyIdentifier whose
    authorityCertSerialNumber is longer than `x509-cert`'s 20-octet serial
    bound allows. Such a certificate
    fails the path in rssig and not in OpenSSL; the non-ASCII IA5String case
    and the unit test
    `only_the_extensions_rssig_or_webpki_decode_are_judged` pin this class.
  - Not followed: OpenSSL also marks a malformed proxyCertInfo, Netscape
    certificate type or RFC 3779 extension invalid, and an empty keyUsage.
    rssig decodes none of them, so they are unfamiliar extensions (PATH-006);
    a keyUsage without bits decodes and is judged by PATH-008.
- **Unit tests:** `only_the_extensions_rssig_or_webpki_decode_are_judged` and
  `an_extension_whose_fields_do_not_ascend_is_malformed` and
  `an_x400_address_is_read_in_each_extension_that_holds_names` in
  `engine/src/trust/extensions/tests.rs`;
  `a_certificate_extension_is_read_only_with_its_fields_once_and_in_order` and
  `a_general_names_is_read_in_any_order_and_never_with_misordered_fields` in
  `engine/src/tests/set_order.rs`;
  `an_extension_with_a_name_that_is_no_unicode_text_is_not_read` there;
  `a_crl_signer_with_a_name_that_is_no_unicode_text_signs_nothing` and
  `a_crl_left_unused_for_a_name_neither_counts_nor_blocks` in
  `engine/src/trust/crl_signer/tests.rs`;
  `a_name_constraints_list_stands_once_and_in_order` in
  `engine/src/trust/rssig_path/tests.rs`. For a configured root:
  `only_the_eight_extensions_that_do_not_decode_count_for_a_root` in
  `engine/src/trust/extensions/tests.rs`;
  `a_path_to_a_root_with_an_extension_that_does_not_decode_fails`,
  `a_damaged_root_counts_for_the_paths_of_its_subject_and_key_only`,
  `a_root_that_does_not_decode_is_reported_with_the_lifetime_details` and
  `a_root_that_does_not_decode_or_repeats_fails_a_timestamp_an_rdp_signer_and_any` in
  `engine/src/tests/certificate_paths.rs`;
  `a_damaged_tsa_root_sets_a_signature_aside_before_its_path` in
  `engine/src/tests/cms_audit.rs` (what the answer of 2026-12-24 allows);
  `many_searches_read_the_copies_of_a_root_once_and_no_other_root` and
  `a_damaged_copy_is_found_for_each_root_it_stands_beside` in
  `engine/src/trust/cache/tests.rs`.
- **Note:** Before this entry a malformed basicConstraints, keyUsage or
  extKeyUsage already failed the path from either certificate, and a
  nameConstraints from an intermediate, with a message from the decoder and no
  `details.reason`; the others, and nameConstraints in the leaf, read as
  absent and the path stood. Before PATH-T016 a configured root failed the
  path only for its basicConstraints, keyUsage or extKeyUsage, only when it
  was the first root its anchor stands for, and without details, as
  `invalid_timestamp` at `timestamp` on a timestamp's chain; a nameConstraints
  the path builder reads failed as it does now.

### PATH-027: Certificate policies are processed by RFC 5280 section 6.1 with fixed inputs

rssig processes certificatePolicies, policyMappings, policyConstraints and
inhibitAnyPolicy on every candidate path, critical or not, by RFC 5280
section 6.1: the valid_policy_tree, explicit_policy, policy_mapping and
inhibit_anyPolicy of sections 6.1.2 (a) and (d) to (f), 6.1.3 (d) to (f),
6.1.4 (a), (b) and (h) to (j), and 6.1.5 (a), (b) and (g). The inputs are
fixed: user-initial-policy-set {anyPolicy}, and initial-explicit-policy,
initial-policy-mapping-inhibit and initial-any-policy-inhibit all false.
Nothing public takes other inputs (no CLI flag, no `VerifyOptions` field);
only the test-only chain harness does, for NIST PKITS.

- The path is the signer and its issuers, the certificate the anchor issued
  first; the configured root is the trust anchor, none of whose extensions is
  processed (PATH-011). A certificate is self-issued when its subject and
  issuer are the same name as the path builder compares names (PATH-037).
- A path whose explicit_policy is 0 while its valid_policy_tree is NULL
  fails (sections 6.1.3 (f) and 6.1.5): `certificate_chain_invalid` at
  `certificate_chain` with `details.reason` `no_valid_policy` (PATH-030).
  With rssig's inputs only a requireExplicitPolicy in the path can require a
  policy: one of 0 in an issuer requires the next certificate to keep a
  valid policy, and one of 0 in the signer its own (6.1.5 (b)). A path
  without one needs no policy, whatever else its policies say.
- A policyMappings in an issuer that maps from or to anyPolicy fails the
  path (section 6.1.4 (a)), whatever the tree: `any_policy_mapped`. The
  signer's own policyMappings and inhibitAnyPolicy are not processed:
  section 6.1.4 prepares certificates 1 to n-1 only, and Bouncy Castle
  (`prepareNextCertA`, called for i < n) does the same. OpenSSL 3a3f1356
  builds every non-anchor certificate's policy cache, the end entity's
  included, and fails a chain whose end entity, with certificatePolicies,
  maps anyPolicy (`pcy_map.c:36-38`); rssig follows the RFC and Bouncy
  Castle, a choice made without asking, so a signer that maps anyPolicy is
  not rejected for it.
- A certificatePolicies that names a policy twice is PATH-028's, which
  PATH-T042 decided outside PATH-T039's owner decision (PATH-028's Note).
- It is judged in rssig's check, on every path the builder offers it, after
  the other path checks of that path and its revocation, but before the
  fractional signing-time expiry (TIME-005), so that a path rejected for that
  expiry passed every other check, as TIME-014 reports it; OpenSSL's
  `verify_chain` runs `check_policy` after its other checks
  (`x509_vfy.c:271-301`). A revoked path is reported as revoked, and a path
  rejected for its policies is not one a CRL could complete. It ranks as PATH-025 lists, and the search goes
  on (PATH-009).
- A critical policy extension no longer fails the path under PATH-006. The
  rule holds for every chain `TrustStore::verify` builds: a signer's, a
  timestamp signer's (a case of a TSA issued by an intermediate shaped like
  Microsoft Time-Stamp PCA 2010, with a critical certificatePolicies naming a
  CPS, verifies) and an RDP signer's. Integrity-only verification builds no
  path and processes no policy.

- **Status:** Decided
- **Decided by:** owner, PR #175 (PATH-T039, option C; asked and answered
  in the Claude conversation on 2026-12-08, recorded in PR #173)
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 6.1, the algorithm and its inputs (section 6.1.1 (c)
    to (f)); section 4.2.1.4: "Applications with specific policy
    requirements are expected to have a list of those policies that they
    will accept"; section 4.2.1.11: "If the requireExplicitPolicy field is
    present, the value of requireExplicitPolicy indicates the number of
    additional certificates that may appear in the path before an explicit
    policy is required for the entire path."
  - Bouncy Castle e03fee0b
    `prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java`:
    `processCertD` (`:1072`, section 6.1.3 (d)), `processCertE` (`:937`),
    `processCertF` (`:920-935`, "No valid policy tree found when one
    expected."), `prepareNextCertA` (`:865-918`, "IssuerDomainPolicy is
    anyPolicy"), `wrapupCertG` (`:2246`, "Explicit policy requested but none
    available."). Bouncy Castle always builds the tree and takes all four
    extensions as handled when critical (`PKIXCertPathValidatorSpi.java:400-415`).
  - OpenSSL 3a3f1356 `crypto/x509/pcy_tree.c` (`X509_policy_check`,
    `:658-720`; `tree_init`, `tree_link_nodes`, `tree_link_any`,
    `tree_prune`, `tree_calculate_user_set`), run when
    `X509_V_FLAG_POLICY_CHECK` is set (`x509_vfy.c:300-301`), which no
    default verify profile sets; with it set, OpenSSL and Bouncy Castle agree
    with this entry on NIST PKITS 4.8 to 4.12 ([PKITS](pkits.md)).
  - Microsoft, "CERT_TRUST_STATUS structure (wincrypt.h)",
    https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/ns-wincrypt-cert_trust_status
    (2018): "CERT_TRUST_INVALID_POLICY_CONSTRAINTS ... The certificate or one
    of the certificates in the certificate chain has a policy constraints
    extension, and one of the issued certificates has a disallowed policy
    mapping extension or does not have a required issuance policies
    extension."
  - NIST PKITS 1.0.1 section 4.8, for 4.8.4 and the like: "If the
    application can not process the policyConstraints extension, then the
    path should validate successfully"; rssig now processes it, and rejects
    them.
- **Unit tests:** `engine/src/trust/policy/tests.rs`, one test for each
  step: `a_policy_matches_its_expected_node_or_any_policy`,
  `any_policy_brings_every_expected_policy_without_a_child`,
  `inhibit_any_policy_counts_certificates_that_are_not_self_issued`,
  `require_explicit_policy_counts_down_to_the_certificate_that_needs_a_policy`,
  `a_mapping_sets_what_the_next_certificate_must_assert`,
  `an_inhibited_mapping_deletes_the_mapped_policy`,
  `any_policy_may_not_be_mapped`, `the_initial_policy_set_meets_the_tree`,
  `the_intersection_deletes_a_subtree_with_its_node`,
  `pruning_renumbers_the_parents_of_the_nodes_left`.
- **Note:** Before PATH-T039 rssig built no policy tree: a noncritical
  policy extension was ignored, so a path whose requireExplicitPolicy left
  no valid policy verified (a case of such a path, and PKITS 4.8.4, 4.8.5,
  4.8.9 and 4.8.12, now fail), and a critical one failed the path under
  PATH-006 (a case of an intermediate with critical policies, which now
  verifies, and every path of PKITS 4.9 to 4.12).

### PATH-032: A certificate's signature is verified over the tbsCertificate bytes the file holds

rssig verifies the signature of each certificate on a path, the signer's and
each intermediate's, under its issuer's key over the tbsCertificate bytes
exactly as the file holds them, never over the certificate decoded and encoded
again. A certificate that decodes and does not re-encode to itself, such as
one that writes out a DEFAULT value DER leaves out (an extension's
`critical FALSE`, X.690 section 11.5), therefore verifies only if its issuer
signed the bytes written. If its issuer signed only the canonical encoding,
which the file does not hold, the path through it fails:
`certificate_chain_invalid` at `certificate_chain`, `details.failure`
`invalid_signature`. A certificate written that way whose issuer signed the
bytes written verifies. A configured root is a key and its own signature is
never checked (PATH-011), so the bytes it is configured with do not matter
here. One embedded certificate the file holds twice, written two ways, with
one signature (the copies re-encode alike), is one candidate, the first in the
file, verified over its own bytes and reported (PATH-031): the later copy is
not tried, so a copy its issuer signed that follows a copy it did not fails
the path, as in OpenSSL. A copy with another signature is another certificate
and a candidate of its own (PATH-009). Byte-identical copies are one candidate
too, as they re-encode alike, so the builder does less work for a file that
repeats a certificate: a search that stopped at a limit (path-build calls)
on the repeated copies can now reach the issuer behind them and accept.
`of_copies_that_re_encode_alike_only_the_first_is_a_candidate` pins that a
repeated copy is one candidate, and
`repeated_copies_of_a_decoy_issuer_do_not_spend_the_path_build_limit` (and
a case of its file, `good-intermediate-behind-repeated-decoys.exe`) that a
file whose search would stop at the limit with every copy a candidate (twelve
decoy issuers held twice, ahead of the real one) verifies.

Before this entry the builder read each embedded certificate re-encoded
(PATH-016), so the rule was the opposite way round: a certificate whose
issuer signed the canonical bytes verified though the file held others
(`openssl verify` rejects it), and one whose issuer signed the bytes written
failed (`openssl verify` accepts it).

- **Status:** Decided
- **Decided by:** owner, PR #232 (PATH-T045; asked and answered in the Claude
  conversation, 2026-12-09): verify every certificate signature over the
  tbsCertificate bytes exactly as the file holds them, as OpenSSL does.
  Rejecting a certificate whose issuer signed only its canonical re-encoding
  rejects more; accepting one whose issuer signed the bytes given accepts
  more, and both are the owner's. And, 2026-12-10 (same conversation), for an
  intermediate the file holds twice as copies that re-encode alike: follow
  OpenSSL, only the first copy in the file is a candidate (this narrows
  PATH-009, whose own entry records it).
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.1.1.3: "The signatureValue field contains a digital
    signature computed upon the ASN.1 DER encoded tbsCertificate." A
    certificate that writes a DEFAULT is not DER, so the text does not say
    which bytes are meant for one; the two references below, and the owner's
    decision, take those the certificate was given.
  - OpenSSL 3a3f1356: `crypto/x509/x_all.c:133-142` (`ossl_x509_verify_ex`
    verifies `X509_CINF`), `crypto/asn1/a_verify.c:188` (`ASN1_item_i2d` of
    the data), `crypto/asn1/tasn_enc.c:151` and `crypto/asn1/tasn_utl.c:189-203`
    (`ossl_asn1_enc_restore` copies the encoding saved at parse time unless
    the structure was modified), `crypto/x509/x_x509.c:18-29`
    (`ASN1_SEQUENCE_enc(X509_CINF, enc, 0)` saves it): the signature is
    checked over the encoding the certificate was parsed from. Measured with
    OpenSSL 3.0.13: `openssl verify` accepts `good-explicit-false-signer.exe`,
    `good-explicit-false-intermediate.exe` and the both-written
    `good-intermediate-explicit-false.exe`, and
    rejects the `bad-explicit-false-*` ones (`ASN1_item_verify_ctx` fails).
  - Bouncy Castle e03fee0b (read, not run): `X509CertificateImpl.java:618-636`
    (`checkSignature` encodes `c.getTBSCertificate()` as DER) and
    `TBSCertificate.java:361-376` (`toASN1Primitive` returns the parsed
    sequence, `seq`, unless `org.bouncycastle.x509.allow_non-der_tbscert` is
    set false), whose elements keep an explicit FALSE that `Extension` would
    drop: for a DEFAULT written out the signature is checked over the bytes
    parsed, as OpenSSL does. Bouncy Castle encodes the parsed elements as DER,
    which sorts a SET OF, so it differs from OpenSSL for a multi-valued RDN
    written out of order.
  - Two copies of one issuer that re-encode alike: OpenSSL takes the first
    certificate matching by name and does not try the other when its
    signature fails (`openssl verify`, 3.0.13, fails on the file with the
    canonical copy first,
    `bad-explicit-false-intermediate-twice-canonical-first.exe`, and accepts
    it with the written copy first,
    `good-explicit-false-intermediate-twice-written-first.exe`; read at
    3a3f1356: `crypto/x509/x509_vfy.c:424-460`, `get0_best_issuer_sk`, takes
    the first untrusted certificate that `check_issued` (names, key identifier
    and key type, `ossl_x509_likely_issued` in `v3_purp.c:1287-1325`; not the
    signature) and the validity time accept, and
    `x509_vfy.c:4175-4190` (`build_chain`) takes that certificate and
    removes it from the untrusted certificates; `verify_chain`
    (`x509_vfy.c:266-303`) builds that one chain and checks its signatures
    with `internal_verify` (line 284), and returns the error when one fails,
    building no other chain, so a later copy is never tried). The owner decided on 2026-12-10
    (Claude conversation) that rssig follows OpenSSL here, so the first copy
    is the candidate. Bouncy Castle e03fee0b (read,
    not run) tries every issuer it finds in turn and keeps the first that
    builds (`PKIXCertPathBuilderSpi.java:244-262`), so it accepts both
    orders, as main did not (it handed the builder both copies re-encoded,
    as the same bytes, and failed both): the owner's choice departs from
    Bouncy Castle and narrows PATH-009's reach (a rejected candidate does
    not stop the search) across copies of one certificate.
  - webpki 0.103.16 reads the bytes it is given as the signed data
    (`signed_data.rs`, `SignedData::from_der`), so the differential needs no
    predicted difference.
- **Unit tests:** `the_re_encoding_of_an_embedded_certificate_is_not_the_one_the_builder_read`,
  `of_copies_that_re_encode_alike_only_the_first_is_a_candidate`
  (`engine/src/trust/path_check/tests/reported_from_input_bytes.rs`),
  `a_certificate_signature_is_verified_over_the_bytes_the_file_holds` and
  `an_intermediate_held_twice_is_one_candidate_the_first_copy` and
  `a_signer_held_twice_reports_the_smaller_encoding_whichever_comes_first` and
  `repeated_copies_of_a_decoy_issuer_do_not_spend_the_path_build_limit`
  (`tests/cli/certificate_paths.rs`),
  `repeated_decoy_issuers_spend_the_limit_only_when_each_copy_is_a_candidate`
  and `the_repeated_decoy_fixture_spends_the_limit_when_each_copy_is_a_candidate`
  (`engine/src/trust/rssig_path/tests.rs`: the same search, on forged
  certificates and on the fixture's own, stops at the limit with every copy a
  candidate), and
  `a_name_whose_set_is_not_in_der_order_decodes_and_re_encodes_sorted`
  (`engine/src/tests/noncanonical_certificates.rs`).
- **Note:** Fixtures: `good-explicit-false-signer.exe`,
  `good-explicit-false-intermediate.exe` and `good-intermediate-explicit-false.exe`
  (written, then signed again by the issuer over the bytes written: verify)
  and `bad-explicit-false-signer.exe` and `bad-explicit-false-intermediate.exe`
  (written, signed over the canonical bytes: fail), and
  `good-explicit-false-intermediate-twice-written-first.exe` and
  `bad-explicit-false-intermediate-twice-canonical-first.exe` (the
  intermediate held twice, canonical and written, with one signature over the
  bytes written: the first copy decides),
  `good-explicit-false-signer-twice.exe` and
  `good-explicit-false-signer-twice-reversed.exe` (the signer held twice,
  canonical and written, with the signature over the canonical bytes: CMS-004
  reports the smaller, canonical copy, the one the builder verifies), built by
  `noncanonical_certificates::write`; and
  `good-intermediate-behind-repeated-decoys.exe` (twelve decoy issuers held
  twice each, ahead of the real intermediate), built by
  `path_limit_certificates::write`. The signer is the first
  certificate of a CMS signer's selection (CMS-004), which for two copies of
  it written two ways is the smaller encoding whichever comes first
  (PATH-031), so a signer whose issuer signed only the larger copy fails
  though the file holds a copy that would verify; PATH-T047 tracks it.
  A name whose SET OF is written out of DER order (which x509-cert decodes
  and encodes sorted) matches the same name sorted, as the builder compares
  names (PATH-037).

### PATH-043: An invalid certificate signature under the right issuer fails the path

The signature of each certificate on a path, the signer's and each
intermediate's, must verify under the public key of the certificate or
configured root above it. This entry is the case where that issuer is the
right one and the signature is not one its key made over the certificate: each
path through the certificate fails (`certificate_chain_invalid`), though every
other certificate and the CMS signature verify. The search still tries other
candidates (PATH-009). An issuer of the right name and the wrong key is
PATH-002's, a signature over other bytes than the file holds PATH-032's, and a
configured root's own signature is not checked (PATH-011).

- **Status:** Decided
- **Decided by:** references agree
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 6.1.3 (a)(1): each certificate's signature is verified
    with the working public key.
  - OpenSSL 3a3f1356: `crypto/x509/x509_vfy.c:2594-2645` (`internal_verify`)
    verifies each certificate under the key of the one above it, and one that
    fails is `X509_V_ERR_CERT_SIGNATURE_FAILURE`.
  - Bouncy Castle e03fee0b (read, not run):
    `CertPathValidatorUtilities.java:219-231` (`findTrustAnchor`) verifies the
    top certificate under the trust anchor's key, and
    `RFC3280CertPathUtilities.java:1263-1276` (`processCertA`) each one below.

### PATH-014: A path certificate that repeats an extension fails the path

A signing leaf or an intermediate that carries two extensions with the same
OID fails the path, whatever the extension (one rssig decodes or an
unfamiliar one), critical or not, and whether or not the two values are
equal. It is judged where PATH-013 is, and reported the same way:

- The signer fails before any path is built (after the check for a
  configured root): `certificate_chain_invalid` at `certificate_chain`, with
  `details.reason` `repeated_extension`, `details.extension` the repeated OID
  and `details.certificate_sha256` the signer, and `details.certificate` its
  name (PATH-042).
- An intermediate rejects each candidate path through it in the path
  callback, and path building goes on (PATH-009); it is named, with the same
  details, under the conditions PATH-013 gives for an intermediate. rssig's
  path builder itself rejects, before the check, an intermediate that repeats
  an extension it keeps (basicConstraints, keyUsage, extKeyUsage,
  subjectAltName, nameConstraints or cRLDistributionPoints), as webpki
  0.103.16 does: that failure is `certificate_chain_invalid` at
  `certificate_chain` with the builder's message (a certificate carries one
  of its extensions twice), `details.failure` `repeated_extension` and no
  `details.reason`. Such a candidate is
  passed over when a path through another one is accepted (PATH-009); where
  it is reported when none is, is PATH-044's.
- The rule holds for a timestamp signer and an RDP signer too, with the same
  code, stage, `details.reason` and `details.extension`; an RDP signer is
  checked for a configured root first too (cases of a signer that repeats
  its extKeyUsage pin the extension with its root configured, and
  `untrusted_root` with an empty store, with revocation off and on).
- A certificate with both defects is reported for the repeat: the first
  extension whose OID an earlier one carries, also when the value that does
  not decode sits before it.
- Integrity-only verification builds no path, so the rule does not apply
  there: a signer that repeats an extension verifies, as does a signature
  that embeds such a certificate.
  The owner's answer for PATH-013 (2026-11-27, applied in PR #108) covers
  the repeat: before it, one that repeated its basicConstraints, keyUsage or
  extKeyUsage failed with `invalid_certificate`, as its report could not be
  built. The report now marks the repeat (PATH-015).
- A configured root that repeats an extension fails the paths PATH-013 fails
  for one that does not decode, its copies and the check before the first
  request included, and is named the same way, with `details.reason`
  `repeated_extension`: the first root in configuration order with either
  defect. One that repeats an extension the path builder keeps
  does not load (TRUST-003).

- **Status:** Decided
- **Decided by:** references agree (OpenSSL and Bouncy Castle), for a signer and an
  intermediate; owner, PR #108, for integrity-only verification; owner, PR #593
  (2027-01-01, PATH-T085, in the Claude conversation's question dialog, "Fail
  the path (Recommended)"), for a configured root, told what it accepts more:
  under `any` a signature whose timestamp's path ends at such a root is set
  aside before its own path work, so a work or report limit may no longer fail
  the file, and a refused file leaves its report room, or a reused CRL source,
  to a later one
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.2: "A certificate MUST NOT include more than one
    instance of a particular extension."
  - Bouncy Castle e03fee0b
    `core/src/main/java/org/bouncycastle/asn1/x509/Extensions.java:132-155`
    refuses to build the extensions of any certificate that repeats an OID
    ("repeated extension found"), unless the property
    `org.bouncycastle.x509.ignore_repeated_extensions` is set. rssig agrees
    with it for every extension.
  - OpenSSL 3a3f1356 marks a certificate that repeats any extension, a familiar
    one or not (`crypto/x509/v3_purp.c:461-541`, `scan_ext_flags`), and fails
    each chain certificate so marked: "RFC 5280, 4.2: a given extension MUST NOT
    appear more than once" (`crypto/x509/x509_vfy.c:639-641`,
    `X509_V_ERR_DUPLICATE_EXTENSION`). It agrees with rssig for every extension.
  - A configured root that repeats one: both refuse it, OpenSSL as it does the rest
    of the chain and Bouncy Castle as it reads any certificate. rssig rejects more:
    a clean root fails beside such a copy, which OpenSSL judges only when its
    chain holds it, for PATH-013's reason.
  - Not followed: BoringSSL (289645a4) looks for a repeat only of an extension
    it reads, such as the eight PATH-013 names (`crypto/x509/v3_lib.cc:227-245`,
    `v3_purp.cc:255-420`) and the policy extensions (`policy.cc:184-190`,
    `:306-311`, `:475-480`, `:496-501`). A certificate that repeats one it does
    not read (authorityInfoAccess, an unfamiliar OID) verifies there. A relying
    party that read either instance could disagree with one that read the other,
    and no CA has a reason to issue such a certificate.
  - rssig's path builder (`rssig_path/cert.rs`, `remember`) rejects a repeat
    of an extension it keeps with `ExtensionValueInvalid`, and ignores a
    repeat of any other, as webpki 0.103.16 `x509.rs` (`set_extension_once`)
    does.
- **Unit tests:** for a configured root:
  `a_root_has_a_repeat_before_an_extension_that_does_not_decode` in
  `engine/src/trust/extensions/tests.rs`, and
  `a_root_that_does_not_decode_or_repeats_fails_a_timestamp_an_rdp_signer_and_any`
  and `a_source_is_asked_past_every_damaged_root_unless_the_first_was_judged_before`
  in `engine/src/tests/certificate_paths.rs`.
- **Note:** Before this entry a repeated subjectKeyIdentifier,
  authorityKeyIdentifier or unfamiliar extension passed (the first instance
  was read), and a repeat of an extension webpki keeps already failed the
  path with its message. Found in PR #97 (PATH-T013).

### PATH-016: A path certificate must be DER as the path builder reads it

rssig's path builder reads every certificate it judges (the signer, each
candidate issuer and each configured root) under these encoding rules, and
any break of one fails that certificate: a tag is one octet (no
high-tag-number form); a length is in short form or in long form of one to
four octets, in the shortest form, never indefinite; and no value is 65,535
octets or longer, so a certificate's content (its SEQUENCE's value) holds
at most 65,534 octets. The failure
is `certificate_chain_invalid` at `certificate_chain` (`details.failure`
`bad_der`, or `trailing_data` with `details.structure` naming the structure
whose tag or length did not read); a
signer, a timestamp's too, fails before any path is built, a candidate rejects the paths through
it (PATH-009), and a configured root is refused when it is loaded
(PATH-011, TRUST-003).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.1: a certificate is DER; ITU-T X.690 section 10.1:
    the definite form, in the minimum number of octets.
  - rssig's path builder, `rssig_path/reader.rs` (`Reader`, `SIZE_LIMIT`),
    matched against webpki 0.103.16 `der.rs`
    (`read_tag_and_get_value_limited`, `TWO_BYTE_DER_SIZE`).
  - Written argument: the size bound is not RFC 5280's; it is the one the
    builder was matched against, and no certificate rssig has met is near
    it. Whether to raise it is not decided here. Neither reference has it, so both
    accept a larger certificate: OpenSSL takes any length that fits a `long`
    (`crypto/asn1/asn1_lib.c:142-181`), Bouncy Castle one of 31 bits
    (`ASN1InputStream.java:484-528`). Both readers also take a length that is
    indefinite or not the shortest, which rssig refuses as no DER.
- **Unit tests:** `a_length_that_is_not_shortest_or_too_long_is_refused`,
  `a_value_of_the_size_limit_or_more_is_refused`,
  `octets_after_the_certificate_are_refused`,
  `a_signer_that_does_not_read_is_a_typed_path_failure`
  (`engine/src/trust/rssig_path/tests.rs`);
  `a_signer_too_long_to_read_is_a_path_failure_of_a_timestamp_too`
  (`engine/src/tests/held_memory/names.rs`).
- **Note:** x509-cert refuses most of what is not DER first (and, by PATH-033, a
  padded OID), and the builder
  reads a certificate as the file holds it, an embedded one and a configured
  root alike (PATH-032): an extension's `critical FALSE`, which x509-cert
  accepts, is read as not critical (PATH-018), and the bytes verified are
  those written.

### PATH-017: A path certificate is a version 3 certificate of three fields

A certificate the path builder reads is SEQUENCE { tbsCertificate SEQUENCE,
signatureAlgorithm SEQUENCE, signature BIT STRING with no unused bits } and
nothing after it. The tbsCertificate must carry `[0]` version 3
(`UnsupportedCertVersion` otherwise); its serial number may be any INTEGER;
its signature algorithm must equal the outer one octet for octet
(`SignatureAlgorithmMismatch`); issuer, validity, subject and
subjectPublicKeyInfo are each a SEQUENCE; and nothing but unique identifiers
(PATH-045) and then `[3]` extensions may follow the key. A certificate with any
other field there, or one of these out of order or twice, does not decode
(PATH-049). Each failure of a certificate that decodes is
`certificate_chain_invalid` at `certificate_chain`. A configured root with no version field (version 1) is read
for its name and key alone (PATH-011); one with any other version field is
refused when it is loaded (TRUST-003).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 sections 4.1.1.2 (the two signature fields "MUST contain the
    same algorithm identifier") and 4.1.2.1 to 4.1.2.9.
  - rssig's path builder, `rssig_path/cert.rs` (`Cert::read_with`,
    `version_3`, `signed_data`), matched against webpki 0.103.16 `cert.rs`
    (`Cert::from_input`, `version3`, `lenient_certificate_serial_number`) and
    `signed_data.rs` (`SignedData::from_der`).
  - RFC 5280 section 4.1.2.2 requires a positive serial of the CA, and has
    users "gracefully handle" one that is negative or zero. OpenSSL 3a3f1356
    (`crypto/x509/x509_vfy.c`) and Bouncy Castle e03fee0b
    (`TBSCertificate.java:154`) refuse neither on a path.
- **Unit tests:** `the_signed_data_is_three_fields`, `only_version_3_is_read`,
  `the_serial_is_any_integer`, `the_two_signature_algorithms_must_be_equal`,
  `each_tbs_field_must_be_a_sequence`,
  `nothing_but_extensions_may_follow_the_key`
  (`engine/src/trust/rssig_path/tests.rs`).

### PATH-045: A unique identifier in a certificate or root is read and ignored

A version 3 path certificate or configured root may carry, after its key, an
issuerUniqueID `[1]` and then a subjectUniqueID `[2]`, each at most once. Each
must be a DER BIT STRING, and neither is used: no issuer is chosen or refused by
one. A malformed or misplaced one, or one in a root with no version field, is
refused: by x509-cert where that does not decode the certificate
(`malformed_cms` at `cms`, `invalid_timestamp` at `timestamp` in a token's own
set, `InvalidEncoding` in a root), else as PATH-017's other failures are, a
root by TRUST-003.

- **Status:** Decided
- **Decided by:** owner, PR #375 (2026-12-23, Claude conversation, PATH-T052,
  "Read and ignore (Recommended)": "Accepts more than today: certificates and
  roots with these fields.")
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.1.2.8: only in version 2 or 3; applications "SHOULD be
    capable of parsing certificates that include unique identifiers, but there
    are no processing requirements".
  - OpenSSL (`crypto/x509/x_x509.c:26-27`) and Bouncy Castle
    (`TBSCertificate.java:179-203`) read each once, in this order.
  - Departures, each rejecting more. Both read what DER forbids: a set unused
    bit (`crypto/asn1/a_bitstr.c:104`; `ASN1BitString.java:519-522`) and a
    constructed field (`crypto/asn1/tasn_dec.c:810-826`;
    `ASN1BitString.java:26-29`). OpenSSL also reads unused bits of no octet
    (`a_bitstr.c:88`), and the fields in a certificate with no version field.
    Both read them in a version 2 one, which PATH-017 refuses.
- **Unit tests:** `unique_identifiers_are_optional_bit_strings_in_order` and
  `a_signature_covers_the_unique_identifiers`
  (`engine/src/trust/rssig_path/tests.rs`),
  `a_unique_identifier_is_refused_where_it_is_first_read`
  (`engine/tests/trust_loading.rs`).
- **Note:** webpki 0.103.16 refuses both fields: the path differential's
  predicted difference `UniqueIdentifier`.

### PATH-046: A signer that asserts keyCertSign and is not a CA verifies

A signer whose KeyUsage has digitalSignature and keyCertSign, and whose
basicConstraints is absent or has cA FALSE, is judged as if keyCertSign were not
there. It issues nothing: an issuer must be a CA (PATH-003).

- **Status:** Decided
- **Decided by:** owner, PR #514 (2026-12-30, in the Claude conversation, asked
  whether refusing it may let another signature or a later file verify: "do what
  openssl and bc do( previous decision can be wrong")
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.2.1.3 has the CA assert cA with it.
  - OpenSSL 3a3f1356 accepts it when no purpose is asked for. Its CMS and
    PKCS#7 verifiers ask for S/MIME signing (`crypto/cms/cms_smime.c:322`,
    `crypto/pkcs7/pk7_smime.c:313`), which of a KeyUsage wants only
    digitalSignature or nonRepudiation (`crypto/x509/v3_purp.c:1071-1079`) but
    refuses a code signer's extKeyUsage (`:1049`). The code-signing purpose
    (`:1190-1191`) and the strict check (`x509_vfy.c:694-697`), each for a
    caller to choose, refuse it.
  - Bouncy Castle e03fee0b reads keyCertSign only in an issuer
    (`RFC3280CertPathUtilities.java:2023-2042`).
  - For a timestamp's signer the two differ: OpenSSL's timestamp verifier always
    asks for the timestamping purpose (`crypto/ts/ts_rsp_verify.c:211`), which
    refuses it (`v3_purp.c:1145-1147`), and Bouncy Castle does not. rssig accepts
    it ([TSA-003](tsa.md#tsa-003-the-tsa-certificate-needs-an-exclusive-timestamping-eku-critical-only-on-request)).

### PATH-047: A subjectAltName's criticality is not judged, nor its dNSName text without a constraint

A signer verifies with a noncritical subjectAltName beside an empty subject. A
signer or intermediate verifies with a dNSName that has an underscore or is an
IP address.
A dNSName is read only where a dNSName constraint is compared with it: there an
underscore is a letter, and a name whose last label is all digits, as an IPv4
address's is, fails the path.

- **Status:** Decided
- **Decided by:** references agree
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.2.1.6 has the CA mark the extension critical beside an
    empty subject, write a dNSName in the "preferred name syntax" and an IP
    address as an iPAddress. Section 6.1 checks none of it.
  - OpenSSL 3a3f1356 checks none, strict or not (`crypto/x509/x509_vfy.c:677-745`):
    it dropped its strict check of the criticality as "a mistake", a duty of the
    CA towards verifiers that do not read the extension (commit d145b767ef).
    Bouncy Castle e03fee0b reads a subjectAltName only for name constraints
    (`RFC3280CertPathUtilities.java:1017`).
  - rssig reads the extension, and matches no peer name that a dNSName could
    mislead.
  - A last label of all digits fails under a constraint as in webpki 0.103.16
    (`subject_name/dns_name.rs`, `is_valid_dns_id`). OpenSSL and Bouncy Castle
    only compare the text, so under an excluded name alone they accept it.
- **Unit tests:** `a_dns_name_with_an_underscore_or_an_address_is_read_under_a_constraint`
  in `engine/src/trust/rssig_path/tests.rs`.

### PATH-048: A certificate or CRL with an RDN that repeats an attribute is read

A certificate whose issuer or subject, or a CRL whose issuer, holds an RDN with
the same attribute twice, its type and its value the same octet for octet, is
read, and every member is kept. So is a token's TSTInfo `tsa` name (TSA-006) and
an issuer of its signing certificate attribute (TSA-011). A name that holds the
attribute once is another name (PATH-037, CRL-041). In a name of a certificate's
extension a repeat does not decode (PATH-013).

- **Status:** Decided
- **Decided by:** owner, PR #594 (2027-01-01, PATH-T087, in the Claude
  conversation, "Read certificate, CRL, token names (Recommended)")
- **Pins:** acceptance
- **Sources:**
  - Both references keep every member: OpenSSL 3a3f1356 pushes each one it reads
    (`crypto/asn1/tasn_dec.c:662-692`) and compares them all
    (`crypto/x509/x_name.c:316-401`); Bouncy Castle e03fee0b makes the set of
    all it reads (`ASN1InputStream.java:215-216`, `DLSet.java:70-96`) and compares
    RDNs of one size member by member (`IETFUtils.java:646-670`).
  - RFC 5280 section 4.1.2.4 asks of an RDN only `SET SIZE (1..MAX)`. X.501 and
    X.690 were not read.
  - Until then `der` 0.7.10 decided, whose SET OF refuses two equal members
    (`src/asn1/set_of.rs`, `ErrorKind::SetDuplicate`), as it does in an extension.
- **Unit tests:** `what_is_put_in_order_decodes_as_what_was_written` in
  `engine/src/tests/set_order.rs`;
  `a_tsa_name_that_repeats_an_attribute_matches_such_a_subject` in
  `engine/src/tests/timestamp_structure.rs`;
  `an_issuer_that_repeats_an_attribute_names_such_a_certificate` in
  `engine/src/tests/signing_certificates.rs`.

### PATH-049: A certificate with a stray field after its key is refused

After subjectPublicKeyInfo a tbsCertificate may hold only issuerUniqueID `[1]`,
subjectUniqueID `[2]` and extensions `[3]`, each at most once and in this order.
A certificate with any other field there, or with one of these repeated or out of
order, is refused as it is decoded, whether a path uses it or not, in every
mode and in `parse`: `malformed_cms` at `cms`, `invalid_timestamp` at `timestamp` in a token's
own set, `InvalidEncoding` in a configured or system root. One over a limit of
PATH-041 is refused as that. Under `any` a nested signature whose own set holds
one is set aside with what is nested in it unread (POLICY-001), so a file verifies
through another signature though a limit is passed in it, after that certificate,
or below it. Where its token holds one, the rest of the token is unread alike, and
what is nested in the signature is read.

- **Status:** Decided
- **Decided by:** owner, PR #572 (2027-01-01, CMS-T018, in the Claude
  conversation, "Refuse at decoding (Recommended)": "ACCEPTS MORE than today, only
  under `any` and only with another fully valid signature: file-wide failures in
  or below the refused signature go unseen.")
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.1: the TBSCertificate's fields, a SEQUENCE.
  - OpenSSL 3a3f1356 (`crypto/x509/x_x509.c`, `X509_CINF`) and Bouncy Castle
    e03fee0b (`TBSCertificate.java:179-203`) refuse such a certificate.
  - `der` 0.7.10, which x509-cert decodes with, skips each context-specific
    field of a lower number than the one it looks for
    (`src/asn1/context_specific.rs`, `decode_with`), so rssig looks for one itself.
- **Unit tests:** `a_certificates_fields_after_its_key_are_each_once_and_in_order`
  in `engine/src/universal_string.rs`;
  `an_unused_certificate_with_a_stray_field_is_refused_wherever_it_is` and
  `any_sets_aside_a_nested_signature_with_a_stray_field_unread` in
  `engine/src/tests/certificate_limits.rs`;
  `a_unique_identifier_is_refused_where_it_is_first_read` in
  `engine/tests/trust_loading.rs`.

### PATH-050: A path certificate with an empty issuer name fails the path

A signer, a timestamp's and an RDP file's too, an intermediate or a certificate
on a CRL signer's path (CRL-007) whose issuer name holds no attribute (no RDN, or
none but empty ones) fails the path: `certificate_chain_invalid` at
`certificate_chain`, with `details.reason` `empty_issuer_name` and
`details.certificate_sha256`. It is judged where PATH-014 is, after the
extensions: a signer before any path is built, an intermediate on each candidate
path, and the search goes on (PATH-009). Integrity-only verification and `parse`
do not judge it, and a configured root is a key (PATH-011), though one without a
subject issues nothing that verifies.

What a refused path leaves to another path, signature or file is as PATH-023
lists it. A CRL whose signer is refused is not used, so what only it lists as
revoked verifies beside the issuer's own CRL that clears it.

- **Status:** Decided
- **Decided by:** owner, PR #584 (2027-01-01, PATH-T084, in the Claude
  conversation, "Refuse at once": "ACCEPTS MORE: same refusals, made during the
  path search as for a repeated extension (PATH-014). The search goes on, so a
  file rejected today can pass by another path or signature, as you allowed for
  PATH-023 and PATH-039. One more corner: if a CRL's signer is refused, its CRL is
  ignored, so a revocation only it lists can be missed beside a clean CRL.")
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.1.2.4: "The issuer field MUST contain a non-empty
    distinguished name (DN)."
  - Bouncy Castle e03fee0b does not read such a certificate
    (`TBSCertificate.java:157-168`), a root neither, unless a property is set.
  - OpenSSL 3a3f1356 accepts it, and refuses it only under
    `X509_V_FLAG_X509_STRICT` (`crypto/x509/x509_vfy.c:698-700`), where it counts
    attributes, as rssig does.
- **Unit tests:** `an_issuer_name_without_an_attribute_is_a_defect` in
  `engine/src/trust/extensions/tests.rs`;
  `a_crl_signer_without_an_issuer_name_signs_nothing` in
  `engine/src/trust/crl_signer/tests.rs`;
  `an_rdp_signer_without_an_issuer_name_is_refused`,
  `under_any_a_path_refused_before_its_revocation_reaches_no_work_limit`,
  `a_path_refused_before_its_revocation_leaves_the_limits_to_the_next_path` and
  `a_file_refused_before_its_revocation_leaves_the_source_open_for_a_later_file`
  in `engine/src/tests/crl_signer_retrieval.rs`.

### PATH-051: A certificate or CRL with a VisibleString in its issuer or subject is refused

A certificate whose issuer or subject, or a CRL whose issuer, holds a VisibleString
is refused as it is decoded, and with it what PATH-040 lists. A name read only to
be compared (CMS-003, a `tsa`, one in an extension) is not: PATH-T089.

A fetched CRL so refused leaves every certificate's status unknown, whichever
issuer it names and whatever its dates: read, it could revoke any, keep an entry
from being released (CRL-016) or a listing from being discounted (TIME-015), so
CRL-061's narrower rule would accept what was rejected.

Under `--signatures any` a signature so refused, by its own certificates when it is
nested or by its timestamp's, is set aside (POLICY-001). What the refusal leaves
unread, uncounted or unsearched no longer fails the file, which passes by a good
signature, and leaves its room under a limit to another signature or a later file.

- **Status:** Decided
- **Decided by:** owner, PR #592 (2027-01-01, CRL-T163, in the Claude
  conversation), "Refuse the file, as OpenSSL", and after RFC 5280 was quoted,
  "keep refusing it, as OpenSSL does"; the same day, "Set it aside (Recommended)"
  for `--signatures any`, "Allow these too (Recommended)" for what is nested inside
  the refused signature and the limit of 64 reports, and for all of it "One rule:
  skipped work (Recommended)"
- **Pins:** acceptance
- **Sources:**
  - OpenSSL 3a3f1356 reads a name's value as `ASN1_PRINTABLE`, a set without
    VisibleString (`crypto/asn1/tasn_typ.c:59`, `include/openssl/asn1.h.in:498`).
  - RFC 5280 section 4.1.2.4: DirectoryString has no such choice; what a
    verifier does with one is not said.
  - Bouncy Castle reads one as text, but finds no CRL so named for a UTF8String
    issuer (CRL-041).
- **Unit tests:** `a_visible_string_refuses_a_certificate_or_crl_and_no_bare_name`
  in `engine/src/universal_string.rs`;
  `a_body_refused_for_a_visible_string_counts_for_every_issuer` in
  `engine/src/retrieval.rs`;
  `page_hashes_of_headers_over_a_page_fail_the_file_under_any` and
  `a_token_refused_for_a_visible_string_is_not_counted_under_any` in
  `engine/src/tests/signature_policy.rs`.

### PATH-018: An extension is read with an explicit FALSE as not critical

Each extension the path builder reads is SEQUENCE { extnID OBJECT
IDENTIFIER, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }, in that
order and nothing more, and an empty extension list is read. The critical
flag is read whether it is absent or encoded, and an encoded FALSE is read
as not critical, though DER leaves a default value out; a BOOLEAN other than
0x00 or 0xff fails. Any break fails the certificate as PATH-016 does.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.1 (`Extension`); ITU-T X.690 section 11.5: a DER
    encoding omits a component equal to its default, and section 11.1: TRUE
    is 0xff.
  - rssig's path builder, `rssig_path/cert.rs` (`remember`, `extensions`)
    and `reader.rs` (`optional_boolean`), matched against webpki 0.103.16
    `x509.rs` (`Extension::from_der`) and `der.rs` (`bool::from_der`,
    `nested_of_mut`).
  - Written argument: an explicit FALSE says what the absent flag says, so
    reading it as not critical accepts nothing an RFC-conforming reader
    would refuse to process.
- **Unit tests:** `each_extension_is_an_oid_a_boolean_and_an_octet_string`
  (`engine/src/trust/rssig_path/tests.rs`).

### PATH-019: A distrusted key fails the path

A certificate on the path, or a configured root, whose subjectPublicKeyInfo
is on the path builder's distrusted list fails that path
(`certificate_chain_invalid` at `certificate_chain`, `CertDistrusted`). The
list is the eight Entrust TLS and code-signing CA keys that Chrome and
Mozilla distrusted in 2024, as webpki 0.103.16 ships them.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - rssig's path builder, `rssig_path/distrusted.rs` (`DISTRUSTED`) and
    `mod.rs` (`extend`, `try_anchor`): the data of webpki 0.103.16
    `src/data/distrusted/*.spki.der` (`verify_cert.rs`, `DISTRUSTED_SPKIS`),
    ISC licence (NOTICE).
  - Written argument: a distrust that browsers and webpki apply to these
    keys is kept, so the switch to rssig's builder accepts no path webpki
    refused. Whether rssig keeps a distrusted list of its own, and how it is
    updated, is not decided here; OpenSSL and Bouncy Castle have none.
- **Unit tests:** `a_distrusted_key_fails_wherever_it_is`
  (`engine/src/trust/rssig_path/tests.rs`).

### PATH-022: DNS, IP, email, URI and directory name constraints are processed

A name constraint (PATH-005) on the path constrains dNSName, iPAddress, email,
URI and directory names. An iPAddress is within an address-and-mask subtree of its own
family (IPv4 or IPv6); a mask that is not a prefix fails the path
(`InvalidNetworkMaskConstraint`).

An rfc822Name constraint applies to each rfc822Name and SmtpUTF8Mailbox of the
subjectAltName and each emailAddress of the subject, with a subjectAltName or
without one. `host` holds the mailboxes at that host, `.domain` those at any
host below it, and `local@host` one mailbox; hosts compare without regard to
ASCII case, A-labels as written. A local part in another ASCII case is not
permitted by `local@host` and is excluded by it, and so is every
SmtpUTF8Mailbox at that host. These fail under any rfc822Name constraint: a
subject or an otherName that cannot be read far enough to tell; a name that is
not a `Dot-string` local part, one "@" and a DNS host in 255 octets; a
SmtpUTF8Mailbox with an ASCII local part or a byte order mark; and an
emailAddress that is no IA5String. A constraint in none of the three forms fails
each email name compared with it.

A directoryName constraint applies to the subject and to each directoryName of the
subjectAltName. A name is within it when the constraint's RDNs are its leading
ones, compared as PATH-037 compares names. A constraint of no RDN permits no
name and excludes every one; an empty subject is not permitted by any; an
excluded name is also one only OpenSSL finds equal, such as a PrintableString
with an underscore; and a name or constraint that does not decode fails the
path.

A URI constraint applies to each URI of the subjectAltName, by its host: `host`
holds that host, `.domain` those below it, as for an email name. These fail
under any URI constraint: a URI that is not a scheme, "//", an optional
userinfo in RFC 3986's characters, a DNS host of two labels or more and an
optional port up to 65535, in 512 octets, and then the end or a "/", "?" or "#"
(what follows is not read); and a constraint that is neither form, or a host of
one label.

The other forms are not processed: a name of one fails a constraint of the same
form. Each failure is `certificate_chain_invalid` at `certificate_chain`.

- **Status:** Decided
- **Decided by:** owner, PR #375 (2026-12-23, "Names, emails, URIs
  (Recommended)": "Accepts more: signers inside a subject-name, email or URI
  limit"); owner, PR #390 (below)
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.2.1.10 gives the three forms of an rfc822Name
    constraint, and has an application "either process the constraint or
    reject the certificate"; section 7.5: the local part is "an exact match",
    the host "a case-insensitive ASCII comparison".
  - RFC 9598 section 6 applies it to "the subject distinguished name and both
    forms of subject alternative names", and deprecates `local@host`. A
    U-label host fails: rssig does not convert one. Its figure 1 (2) permits a
    SmtpUTF8Mailbox at `xn--pss25c.example.com` under that constraint, which
    rssig follows against OpenSSL (`nc_email_eai`): that turns the constraint
    alone into a U-label, so it neither permits nor excludes that mailbox.
  - OpenSSL 3a3f1356 (`crypto/x509/v3_ncons.c:300-331`, `:508-516`,
    `:664-777`) and Bouncy Castle e03fee0b
    (`core/.../PKIXNameConstraintValidator.java`, `isEmailConstrained`) match
    the three forms so for an rfc822Name. OpenSSL compares a local part exactly,
    Bouncy Castle without regard to case, and the name fails where either fails
    it; Bouncy Castle refuses a second "@" and compares no
    SmtpUTF8Mailbox with one, where rssig follows RFC 9598. Neither refuses a
    quoted local part, which can spell an excluded mailbox otherwise.
  - For a directoryName, RFC 5280 section 7.1: DN1 is within DN2 when they match
    with DN1's trailing RDNs ignored. OpenSSL (`nc_dn`,
    `crypto/x509/v3_ncons.c:609-627`) does so; Bouncy Castle
    (`withinDNSubtree`) also matches from a later RDN, and takes no name to be
    within an empty constraint, where OpenSSL takes each. The name fails where
    either fails it, but for that later RDN, a serialNumber that only begins with
    the constraint's (Bouncy Castle's rule for GSMA SGP.22), and where the two
    compare single values otherwise (CRL-041), such as by white space, string
    type or the order of an RDN's attributes. RFC 5280 section 4.2.1.10 and
    OpenSSL do not apply a constraint to an empty subject; Bouncy Castle does,
    and a signer with no subject name is inside no such limit.
  - webpki 0.103.16 `subject_name/mod.rs` and `ip_address.rs`, matched but for
    email names, directoryNames and URIs: it fails every rfc822Name and compares no
    other email name (`PredictedDifference::EmailNameConstraint`), and fails
    every directoryName (`DirectoryNameConstraint`) and every URI
    (`UriNameConstraint`).
  - For a URI, RFC 5280 section 4.2.1.10: "the constraint applies to the host
    part of the name", a constraint "MUST be specified as a fully qualified
    domain name", and a URI without such a host, or with an IP address, "MUST"
    be rejected. OpenSSL (`nc_uri`, `crypto/x509/v3_ncons.c:779`, with
    `OSSL_parse_url`) and Bouncy Castle (`isURIConstrained`,
    `extractHostFromURL`) match the two forms so. They differ, or one refuses
    the URI, at a second "@", a host's trailing period, an IPv6 address, no
    scheme or "//", and an empty or bad port; the name then fails. Both compare
    an IPv4 address, a host of one label or of other characters, a userinfo of
    other characters and a longer authority, which rssig fails.
- **Unit tests:** `an_ip_address_must_be_within_the_subtree`,
  `a_directory_name_must_begin_with_the_subtrees`,
  `a_roots_directory_constraint_applies_to_every_subject_below_it`,
  `other_forms_are_not_processed`,
  `a_uri_must_be_within_the_subtree`,
  `every_uri_must_be_within_a_uri_subtree`,
  `an_email_name_must_be_within_the_subtree`,
  `every_email_name_must_be_within_an_email_subtree`,
  `an_unreadable_email_name_fails_under_any_email_constraint`,
  `an_intermediates_email_name_must_be_within_the_subtree`,
  `a_subjects_email_names_are_counted_as_other_names_are`,
  `a_subject_that_does_not_read_counts_as_an_email_name` and
  `a_path_failed_for_an_email_name_does_not_stop_the_search`
  (`engine/src/trust/rssig_path/tests.rs`);
  `an_email_name_constraint_webpki_does_not_apply_is_compared_with_the_prediction`
  and `a_uri_constraint_over_a_uri_is_compared_with_the_prediction`
  (`engine/src/trust/differential/tests.rs`);
  `a_signer_within_an_email_or_uri_constraint_is_still_judged` and
  `a_name_outside_its_constraint_is_not_predicted`
  (`engine/src/trust/crosscheck/tests.rs`);
  `bad_path_email_name_under_an_email_constraint`,
  `good_path_email_name_within_an_email_constraint`,
  `good_path_email_name_without_an_email_constraint`,
  `good_path_uri_name_within_a_uri_constraint` and
  `bad_path_uri_name_outside_a_uri_constraint`
  (`tests/cli/certificate_paths.rs`); and
  `the_email_name_cases_rest_on_one_added_name_or_constraint` and
  `the_uri_name_cases_rest_on_one_added_name_or_constraint`
  (`engine/src/tests/certificate_paths.rs`), which pin what each fixture
  changes.
- **Owner decision (2026-12-24, PR #390, "Keep simple rule
  (Recommended)"):** a path that fails for an email name does not stop the
  search: it spends no later comparison and nothing of what rssig's check
  counts, and the next candidate is tried (PATH-009). So a search that
  before PATH-T073 ran into a limit on such a path (the name comparisons, or
  the policy steps of PATH-029) may now accept a later candidate whose path
  is valid on its own. The owner kept that, as for PATH-023 and PATH-039,
  rather than fail the path only after rssig's check
  (`a_path_failed_for_an_email_name_does_not_stop_the_search`). Bouncy Castle
  e03fee0b searches on in the same way, with what is left of its one limit
  (`prov/.../PKIXCertPathBuilderSpi.java:207-214`, `:254-269`); OpenSSL
  3a3f1356 tries no other chain (`crypto/x509/x509_vfy.c:271`, `:288`).
- **Owner decision (2026-12-24, PR #390, "Allow it (Recommended)", twice, and
  "Yes, all eight (Recommended)"):** a path that fails for an email name fails
  before rssig's check, so what that check, or a CRL asked for the path, would
  have done to the file no longer happens, and the file may verify by another
  path or signature that is valid on its own. Before PATH-T073 such a file was
  rejected in these ways:
  - no other path was tried after the chosen one was refused:
    `ambiguous_issuer_keys` (CRL-008), or a root with one of PATH-013's eight
    extensions that does not decode, three of them until PATH-T016; for the root,
    the other path must end at one of another name or key, which PATH-013
    judges in turn
    (`good_path_beside_one_that_breaks_an_email_constraint` in
    `tests/cli/certificate_paths.rs`);
  - with `--fetch-crls`, when the other path needed a CRL too, what the first
    path's request brought or used up counted against it: the source aborted
    (CRL-047), or the CRL was newer and listed the signer, did not load
    (CRL-061) or filled the store (LIMIT-002)
    (`crl_fetch_asks_nothing_for_a_path_refused_before_its_revocation` in
    `tests/cli/crl_fetch.rs`).

  So a newer CRL that only such a path's request would have brought is not
  seen, though it is genuine; each certificate of the accepted path below its
  root still needs a current CRL of its own. The owner allowed this rather
  than judge email names after every other check: every other name constraint
  fails a path at the same point, and the CA certificate that opens the first
  path is not signed content, so damaging it had the same effect. Bouncy
  Castle e03fee0b also drops a failed path and tries the next
  (`PKIXCertPathBuilderSpi.java:254-269`); OpenSSL 3a3f1356 builds one chain
  and checks its revocation before its names (`x509_vfy.c:271-288`).

### PATH-023: An empty name constraint, or one with a bound, fails the path

A nameConstraints on a path, a configured root's (PATH-005) or an
intermediate's, fails every path it is on in these two forms, each
`certificate_chain_invalid` at `certificate_chain`:

- a GeneralSubtree that carries a minimum or a maximum: `details.failure`
  `trailing_data`, `details.structure` `general_name`;
- a nameConstraints with neither permittedSubtrees nor excludedSubtrees, or
  with either present and holding no subtree: `details.failure`
  `empty_name_constraints`, judged before any name is compared with it, so
  whatever names the path holds.

A dNSName subtree whose base starts with a period is read, as both references
read it: `.example.com` takes every name below `example.com` and not
`example.com` itself. A wildcard name is within it when its own suffix is, so an
excluded `.www.example.com` does not exclude `*.example.com`. A lone period
is no domain, and fails as any malformed dNSName constraint does. Constraints
that hold no dNSName subtree limit no dNSName.

A rejected intermediate rejects the paths through it only (PATH-009), and a
root such constraints fail is still loaded: only the paths that end at it
fail.

- **Status:** Decided
- **Decided by:** owner, PR #539 (2026-12-31, in the Claude conversation, PATH-T083:
  "DNS constraints 缺席：Accept，不額外限制 DNS。 Leading dot：Accept，正確實作
  subtree matching。 Empty GeneralSubtrees：Reject。 minimum 非零或 maximum
  存在：Reject。 整個 NameConstraints 為空：Reject。")
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.2.1.10: "Within this profile, the minimum and
    maximum fields are not used with any name forms, thus, the minimum MUST
    be zero, and maximum MUST be absent." A minimum of zero is DER's default
    and so absent; the builder refuses any value written. "Conforming CAs
    MUST NOT issue certificates where name constraints is an empty sequence.
    That is, either the permittedSubtrees field or the excludedSubtrees MUST
    be present." Its ASN.1 gives each list one subtree or more:
    `GeneralSubtrees ::= SEQUENCE SIZE (1..MAX) OF GeneralSubtree`. A
    leading period is the form of a URI or rfc822Name constraint ("When the
    constraint begins with a period, it MAY be expanded with one or more
    labels"), not of a dNSName one: "DNS name restrictions are expressed as
    host.example.com. Any DNS name that can be constructed by simply adding
    zero or more labels to the left-hand side of the name satisfies the name
    constraint."
  - Bouncy Castle e03fee0b refuses a list with no subtree when it reads the
    extension (`core/src/main/java/org/bouncycastle/asn1/x509/NameConstraints.java:78-84`,
    `createArray`: "sequence may not be empty"), which fails the path
    ("Name constraints extension could not be decoded",
    `prov/.../RFC3280CertPathUtilities.java:1489-1515`, `prepareNextCertG`,
    for an intermediate; the constraints given to a `TrustAnchor` alike,
    `:1435-1456`, which `prepareNameConstraintsFromTrustAnchor` takes from
    `trust.getNameConstraints()` only, `PKIXCertPathValidatorSpi.java:186`;
    it reads a root certificate's own nameConstraints only when the root is
    also in the CertPath as a v3 certificate, `:354-372`, which its own path
    builder produces only for a path the root's key does not sign, one that
    fails anyway, so on every path it would otherwise accept it does not
    read them). It reads a nameConstraints with
    neither list as no constraint (`NameConstraints.java:33-57`), and a
    dNSName constraint with a leading period as the names below it
    (`core/.../PKIXNameConstraintValidator.java:1169-1175`, `withinDomain`;
    `:1279-1286`: "a constraint may legitimately begin with a dot, which is
    how this implementation spells 'subdomains only'").
  - OpenSSL 3a3f1356 reads either list as an optional SEQUENCE OF
    (`crypto/x509/v3_ncons.c:84-87`), so an empty one is an empty stack,
    which `nc_match` (`:503-563`) reads as no constraint, and reads a
    nameConstraints with neither list alike; `nc_dns` (`:629-655`) reads a
    leading period as the names below it.
  - The references differ on an empty list, and agree in accepting a
    nameConstraints with neither list, as webpki 0.103.16 does. rssig refuses
    both: x509-limbo reads an empty permitted list as permitting nothing, where
    OpenSSL and webpki read it as no constraint, and failing the path takes no
    reading, as docs/architecture.md asks for malformed data. No constraint is
    judged when a root is loaded: a store with one refused root refuses every
    root (`TrustStore::from_system_roots`), which would make rssig unusable with
    an OS store that held one.
  - A minimum or a maximum: OpenSSL fails one other than a minimum of zero, and
    only when a name of the subtree's form is compared with it
    (`crypto/x509/v3_ncons.c:485-501`, `nc_minmax_valid`, called at `:528` and
    `:552`). Bouncy Castle reads both fields (`GeneralSubtree.java:57-93`) and its
    path validation never looks at them. rssig rejects more than either, a minimum of zero written
    out included, which the owner's answer does not name: DER leaves a default
    out, so it is malformed. It is judged as webpki judges it.
  - rssig's path builder, `rssig_path/names.rs` (`check_certificates`,
    `dns_matches`), matched against webpki 0.103.16 `subject_name/mod.rs`
    (`general_subtree`) for the minimum and maximum. webpki reads an empty list,
    or none, as no constraint (`PredictedDifference::EmptyNameConstraints`), and
    takes a wildcard's first label for the label after the period, so it
    excludes `*.example.com` by `.www.example.com`
    (`PredictedDifference::LeadingPeriodDnsConstraint`).
  - x509-limbo: `rfc5280::nc::permitted-empty-sequence-excluded-nonempty`,
    `rfc5280::nc::permitted-nonempty-excluded-empty-sequence`,
    `webpki::nc::intermediate-permitted-excluded-subtrees-both-null` and
    `webpki::nc::intermediate-permitted-excluded-subtrees-both-empty-sequences`
    expect each to fail, as they do; it also expects
    `rfc5280::nc::invalid-dnsname-leading-period` to
    ([limbo triage](limbo.md#fail-open)).
- **Unit tests:** `other_forms_are_not_processed`
  (a minimum, a maximum, and an empty permitted or excluded list),
  `an_empty_subtree_list_or_none_fails_the_path`,
  `a_path_failed_for_forbidden_constraints_does_not_stop_the_search` (the
  owner question of PR #275),
  `a_dns_name_must_be_within_the_permitted_and_outside_the_excluded` (a
  leading period) and `rssigs_own_failures_are_reported_in_words` in
  `engine/src/trust/rssig_path/tests.rs`;
  `a_name_constraint_rule_webpki_lacks_is_compared_with_the_prediction` in
  `engine/src/trust/differential/tests.rs`;
  `bad_path_root_empty_name_constraints`, `good_path_root_leading_period` and
  `bad_path_ca_empty_subtrees` in `tests/cli/certificate_paths.rs`; and
  `the_name_constraint_cases_rest_on_one_added_extension` in
  `engine/src/tests/certificate_paths.rs`, which pins what each fixture
  changes.
- **Note:** before PATH-T033 an empty or absent subtree list was read as no
  constraint; from then until PATH-T083 a leading period was malformed.
- **Owner decision (2026-12-15, PR #275, "1 A"):** a path these rules fail
  does not stop the search: it fails before its subtrees cost their
  comparisons, and the next candidate is tried (PATH-009). So a search that
  before PATH-T033 stopped at the name-comparison limit on such a path
  (`MaximumNameConstraintComparisonsExceeded`) may now accept a later
  candidate whose path is valid on its own. The owner kept that rather than
  make the failure end the search or charge the comparisons the old reading
  spent (`a_path_failed_for_forbidden_constraints_does_not_stop_the_search`).
- **Owner decision (2026-12-30, PR #510, "Keep it (Recommended)", four
  times):** a path refused by this rule, or by PATH-039's, is never chosen, and
  no CRL is asked for it, so what the file would have failed for on that path
  is not met. The owner kept each effect, as for PATH-022 and PATH-013, and
  then (2026-12-31, "Keep all of it (Recommended)") these and "anything else
  that follows only from dropping the path early":
  - another path, valid on its own, verifies the file, where the refused path,
    had it been chosen, would have failed it for good: `ambiguous_issuer_keys`
    (CRL-008), or a root whose extension does not decode (PATH-013);
  - so it does where a certificate of the refused path is revoked, or of unknown
    status, only as OpenSSL compares names (CRL-010, CRL-041), or where its CRLs
    meet LIMIT-011 or LIMIT-012
    (`a_path_only_openssls_reading_fails_does_not_let_another_verify` in
    `engine/src/trust/loaded_crl/tests/names_openssl_alone_finds_equal.rs`,
    `a_path_refused_before_its_revocation_leaves_the_limits_to_the_next_path` in
    `engine/src/tests/crl_signer_retrieval.rs`). Bouncy Castle e03fee0b tries
    the next path after any failure, a revocation included
    (`prov/.../PKIXCertPathBuilderSpi.java:254-269`); OpenSSL 3a3f1356 builds one
    chain, from the first candidate that fits (`crypto/x509/x509_vfy.c:425`,
    `get0_best_issuer_sk`), and refuses no empty nameConstraints by default, so
    with a refused path of that kind it rejects a file whose revoked certificate comes first and accepts it in the
    other order (run: OpenSSL 3.0.13, Bouncy Castle 1.87);
  - the next path has the policy steps the refused one would have spent
    (PATH-029; `a_refused_path_leaves_the_policy_steps_to_the_next_path` in
    `engine/src/trust/crl_signer/tests.rs`);
  - with `--fetch-crls`, another path verifies the file too where the refused
    path's request would have failed it. A newer CRL that only that request would bring is not seen
    (`crl_fetch_asks_nothing_for_a_path_refused_before_its_revocation` in
    `tests/cli/crl_fetch.rs`);
  - the work such a signature or file skips reaches no limit and closes no CRL
    source, so another signature under `--signatures any`, or a later file, can
    verify (`under_any_a_path_refused_before_its_revocation_reaches_no_work_limit`
    and `a_file_refused_before_its_revocation_leaves_the_source_open_for_a_later_file`
    in `engine/src/tests/crl_signer_retrieval.rs`; LIMIT-007, CRL-039).

  Since PATH-T083 a path with a leading period, or with a certificate PATH-039 no
  longer refuses, is not refused: it is chosen in its turn, and what fails it for
  good fails the file, where a later path verified it before.

### PATH-028: A policy extension that does not decode fails the path

A certificatePolicies, policyMappings, policyConstraints or inhibitAnyPolicy
in the signer or an intermediate whose value does not decode as DER of its
type, or is DER of its type but breaks one of the two rules of RFC 5280
below that rssig holds it to (a policyConstraints that is empty; a
certificatePolicies that names a policy twice), fails the path, critical or
not, judged and reported as PATH-013 judges the extensions it lists: the
signer before any path is built, an intermediate in rssig's check, with
`details.reason` `malformed_extension`, `details.extension` its OID and
`details.certificate_sha256` the certificate. A repeated one is PATH-014's.

- A certificatePolicies is a SEQUENCE of one or more PolicyInformation, each
  an OID and, optionally, a SEQUENCE of one or more PolicyQualifierInfo,
  each an OID and exactly one qualifier (an empty list of qualifiers is read,
  as OpenSSL reads it, though RFC 5280 sizes it 1..MAX). The qualifier is
  decoded as RFC 5280 section 4.2.1.4 defines it: a CPS pointer (id-qt-cps)
  an IA5String; a user notice (id-qt-unotice) a UserNotice, whose noticeRef
  is a DisplayText and a SEQUENCE OF INTEGER and whose explicitText is a
  DisplayText (an IA5String, VisibleString, BMPString or UTF8String); any
  other qualifier one element of any class and type, read as OpenSSL reads an
  ANY (`asn1_ex_c2i`): its tag in either form (a high-tag-number tag in its
  shortest form, of at most 31 bits), its length definite in at most four
  octets, a BOOLEAN one octet, a NULL empty, an INTEGER or ENUMERATED in its
  shortest form, an OBJECT IDENTIFIER valid, a BIT STRING at least its
  unused-bits octet and that at most 7, a UniversalString and a BMPString in
  whole characters, a UTCTime at least 13 and a GeneralizedTime at least 15
  octets (`crypto/asn1/tasn_dec.c:858-975`), a SEQUENCE, SET, EXTERNAL,
  EMBEDDED PDV or CHARACTER STRING constructed (the last three of
  well-formed elements nested at most five deep, as `asn1_collect` reads
  them), every other universal type primitive, and no end-of-contents
  marker. That last is DER's rule, and
  stricter than OpenSSL, which reads a constructed string by collecting its
  parts: a choice made without asking. A string is judged by its type
  as OpenSSL judges it (`asn1_ex_c2i`): a BMPString must hold whole
  two-octet characters, and its characters are not checked against the type,
  unlike PATH-013's strings, so a qualifier text a CA wrote with an octet its
  type does not allow still reads; its length is not checked against 200.
- A policyMappings is a SEQUENCE of one or more pairs of OIDs; a
  policyConstraints a SEQUENCE of an optional `[0]` and an optional `[1]`
  SkipCerts, in that order, not both absent (RFC 5280 section 4.2.1.11:
  "Conforming CAs MUST NOT issue certificates where policy constraints is an
  empty sequence"; OpenSSL marks one invalid, `pcy_cache.c:115-117`; Bouncy
  Castle reads it as no constraint, a departure from it that rejects more,
  which a case of an intermediate with an empty one pins); an inhibitAnyPolicy
  a SkipCerts. A SkipCerts is a nonnegative INTEGER in its shortest form; one
  beyond 2^64 - 1 counts as that.
- An OID has at least one subidentifier, each in its shortest base-128
  form; a string or INTEGER is DER, as PATH-013 requires.
- A certificatePolicies that names one policy in two PolicyInformation, with
  the same qualifiers, other ones or none, fails as one that does not decode,
  and so does one that names anyPolicy twice (RFC 5280 section 4.2.1.4: "A
  certificate policy OID MUST NOT appear more than once in a certificate
  policies extension"). Two OIDs are the same policy when their content octets
  are equal, which, each subidentifier being in its shortest form, is when
  they are the same OID. It is judged in the signer and in each intermediate,
  whatever the rest of the path, as the next bullet but one says; OpenSSL
  marks every certificate below the anchor, the end entity included, but reads
  the marks only until its policy check has already failed (Sources)
  (cases of an intermediate that repeats a policy or anyPolicy, of a signer
  that repeats a policy, and of a TSA's intermediate that repeats one in a
  critical extension fail; an intermediate and a signer that each name two
  policies, each once, verify).
  Bouncy Castle reads the repeat and processes each copy, so this departs from
  it and rejects more, a choice made without asking (PATH-T042), for the
  reasons the empty policyConstraints above departs from it: RFC 5280 forbids
  the extension, OpenSSL with its policy check, which is what rssig's
  always-on processing is, fails it, and a CA that writes it has written an
  extension no conforming CA issues.
- The message says which: `certificate extension 2.5.29.32 names a policy
  twice`, `certificate extension 2.5.29.36 is an empty SEQUENCE`, and
  `certificate extension <oid> does not decode` otherwise; the reason is
  `malformed_extension` for each, as OpenSSL reports each with
  `X509_V_ERR_INVALID_POLICY_EXTENSION` when its policy check reaches the
  certificate.
- It is judged on every certificate of the path, even after the tree is
  NULL, and each of the four extensions on every certificate, as PATH-013
  judges the extensions it lists: more than either reference, a choice made
  without asking. OpenSSL decodes a certificate's policyMappings
  and inhibitAnyPolicy only when it has certificatePolicies
  (`pcy_cache.c:128-139` returns before them), and Bouncy Castle decodes the
  signer's policyMappings and inhibitAnyPolicy never (`prepareNextCertA`,
  `prepareNextCertJ`, for i < n). A policy extension that does not decode is
  one rssig cannot process, so it fails wherever it is.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - The owner's answer to PATH-T039 (PR #173): "Policy qualifiers are
    decoded: a PolicyInformation or qualifier that does not decode fails the
    path." This entry is the decoding rssig chose for it.
  - Bouncy Castle e03fee0b `RFC3280CertPathUtilities.java:824-846` ("Policy
    information could not be decoded.", "Policy qualifier info set could not
    be decoded.") and `CertPathValidatorUtilities.java:363-394`
    (`getQualifierSet`, a qualifier read as a PolicyQualifierInfo,
    SEQUENCE { OID, ANY }, without decoding its value).
  - OpenSSL 3a3f1356 `crypto/x509/v3_cpols.c:64-85`: a CPS pointer is an
    IA5STRING and a user notice a USERNOTICE, its text a DISPLAYTEXT and its
    notice numbers a SEQUENCE OF INTEGER; any other qualifier ANY. A
    certificate whose policy extensions do not decode is marked
    `EXFLAG_INVALID_POLICY` (`pcy_cache.c:72`, `:172`), which fails it under
    the policy check (`pcy_tree.c:154`). rssig follows OpenSSL's types, which
    read a qualifier's value as Bouncy Castle does not.
  - RFC 5280 section 4.2.1.4: "A certificate policy OID MUST NOT appear more
    than once in a certificate policies extension."
  - The repeat: OpenSSL 3a3f1356 `crypto/x509/pcy_cache.c:48-59` ("Duplicate
    policy OIDs are illegal: reject if matches found.") ends the cache of a
    certificate whose certificatePolicies names a policy, or anyPolicy, a
    second time with `ret = -1`, which marks it `EXFLAG_INVALID_POLICY`
    (`:71-72`). `tree_init` builds the cache of every certificate below the
    anchor, the end entity's included (`pcy_tree.c:125-134`), then reads the
    marks from the top down and returns `X509_PCY_TREE_INVALID` for a marked
    one (`:154-155`), but leaves that loop once explicit_policy is 0 and the
    tree is empty (`:147-149`), when the path fails anyway with
    `X509_V_ERR_NO_EXPLICIT_POLICY`, so a repeat below that point is not what
    it reports; otherwise `check_policy` reports the marked certificate as
    `X509_V_ERR_INVALID_POLICY_EXTENSION` (`x509_vfy.c:2386-2396`), the error
    it gives a policy extension that does not decode. Bouncy Castle e03fee0b
    `RFC3280CertPathUtilities.java:1106-1136` (`processCertD`) reads each
    PolicyInformation in turn and adds its OID to a `HashSet` (`:1107`,
    `:1114`), which merges a repeat; each copy of a policy other than
    anyPolicy is processed in the tree again (`processCertD1i`, `:1129`), and
    anyPolicy only once, later. Nothing checks for a repeat, so it accepts the
    path.
- **Unit tests:** `a_policy_extension_that_does_not_decode_fails_the_path`
  (`engine/src/trust/policy/tests.rs`, the message's words included),
  `a_malformed_policy_extension_is_rejected_as_its_certificates_defect` and
  `a_malformed_policy_failure_is_worded_by_the_extension_it_names`
  (`engine/src/trust/path_check/tests/path_policies.rs`: the tree's failure always names its certificate,
  and its message names the rule of the extension it names), and
  `a_certificate_policies_that_names_a_policy_twice_fails_the_path`,
  `a_policy_extension_that_does_not_decode_names_its_certificate` (the
  messages, the empty policyConstraints one included) and
  `a_tsa_intermediate_with_critical_certificate_policies_verifies`
  (`tests/cli/certificate_paths.rs`).
- **Note:** the empty policyConstraints, and a noncritical policy extension
  that does not decode, verified before PATH-T039 (ignored as noncritical); a
  critical one failed under PATH-006. A certificatePolicies that names a
  policy twice was read as naming it once before PATH-T042, and verified:
  PATH-027 recorded that reading and left the rule to PATH-T042, outside
  PATH-T039's owner decision, as PATH-T042's task said ("Rejecting it rejects
  more, so it is the agent's call, outside PATH-T039's owner decision").
  PATH-T042 decided it, rejecting more, without asking (AGENTS.md, "Ask the owner first"); it narrows PATH-027 without changing the section 6.1
  processing PATH-027 pins.

### PATH-029: A policy tree holds at most 1000 nodes, and one search's trees take at most 100000 steps

A path whose policy tree would hold more than 1,000 nodes, counted as they
are created (the root included, pruned nodes not taken back), fails:
`certificate_chain_invalid` at `certificate_chain`, `details.reason`
`policy_tree_limit` (PATH-030). So does a path whose tree would take the
steps of its search past 100,000: the trees of every candidate path one
search checks share that count, so once it is spent (reached exactly, or
passed by the tree that ran out) every later candidate of the search whose
policy processing takes a step fails too, however small its tree; one that
takes none, whose top certificate asserts no policy, costs no policy work
and is not failed by the count, though the other policy rules judge it as
on a fresh one. Each is a rejection of that
path, ranked as every policy rejection (PATH-025): the search goes on, and
the builder's signature-check limit bounds how many paths are judged, while
the shared count bounds the policy work they cost together. The search for a
CRL signer's own path that finds none after such a rejection fails the
verification (LIMIT-011).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - OpenSSL 3a3f1356 `crypto/x509/pcy_tree.c:17-26`
    (`OPENSSL_POLICY_TREE_NODES_MAX`, 1000: "Defining this to be zero means
    unlimited policy tree growth which opens the door on CVE-2023-0464"),
    `:180-181`, and `pcy_node.c:66-68`, checked before each node is added.
    CVE-2023-0464: a chain whose policy tree grows exponentially took
    OpenSSL unbounded time and memory; OpenSSL 3.1.1 and 3.0.9 fixed it with
    this cap.
  - Bouncy Castle caps the tree against the same attack at 8,192 nodes by default,
    counted as they stand after each certificate
    (`CertPathValidatorUtilities.java:440-455`, `checkPolicyTreeSize`), so it
    accepts some trees rssig rejects. rssig takes OpenSSL's cap: it is checked
    before a node is added, so the tree never outgrows it, not even inside one
    certificate, and a real path's tree is far below either.
  - Written argument for the steps: the node cap does not bound the work of
    comparing a certificate's many policies with a wide level, or of
    copying a mapping's many policies; 100,000 is far beyond any real path
    and keeps the work of one path small. Counted per tree, it would not
    bound a search: one that offers a hundred candidates, each with a tree
    just under the cap, would take a hundred times the work (review of PR #175). A real path's tree takes a few steps, so sharing the
    count rejects no real path. `MAX_POLICY_NODES` and
    `MAX_POLICY_VISITS` (`engine/src/trust/policy.rs`) are path-builder
    limits like the others. The node cap bounds one tree's size,
    not work, and stays a limit of the path alone, but on a CRL signer's own
    path (LIMIT-011).
- **Unit tests:** `the_tree_is_bounded` and
  `the_trees_of_one_search_share_the_step_cap`
  (`engine/src/trust/policy/tests.rs`),
  `the_paths_of_one_search_share_the_policy_step_cap` (`engine/src/trust/path_check/tests/path_policies.rs`).

### PATH-036: A signer's own name constraints are ignored

A signer's nameConstraints extension, critical or not and whatever subtrees it
holds, constrains nothing, a CA signer's (PATH-003) included. One that does not
decode fails as any extension that does not decode (PATH-013). An issuer's
constraints are applied (PATH-005).

- **Status:** Decided
- **Decided by:** owner, PR #539 (2026-12-31, in the Claude conversation, PATH-T083: "Ignore
  them (Recommended)")
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.2.1.10: "The name constraints extension, which MUST
    be used only in a CA certificate, indicates a name space within which
    all subject names in subsequent certificates in a certification path
    MUST be located." A signer has no subsequent certificate.
  - OpenSSL 3a3f1356 applies a certificate's constraints to the
    certificates below it only (`crypto/x509/x509_vfy.c:876-884`, `j > i`),
    and its strict checks (`check_extensions`, `:677-745`) do not look for one in
    a certificate that is not a CA. Bouncy Castle e03fee0b prepares name
    constraints for the certificates above the leaf only
    (`prov/.../PKIXCertPathValidatorSpi.java:354-372`, `prepareNextCertG`
    when `i != n`) and counts the leaf's as processed among its critical
    extensions (`:476`). webpki 0.103.16 ignores it too.
  - x509-limbo: `rfc5280::nc::not-allowed-in-ee-noncritical` and
    `rfc5280::nc::not-allowed-in-ee-critical` expect it to fail
    ([limbo triage](limbo.md#fail-open)).
- **Unit tests:** `a_signers_own_name_constraints_constrain_nothing` in
  `engine/src/trust/rssig_path/tests.rs`;
  `good_path_signer_name_constraints` in `tests/cli/certificate_paths.rs`.
- **Note:** from PATH-T033 until PATH-T083 such a signer was refused.

### PATH-038: A distribution point with neither a name nor a CRL issuer fails the path

A cRLDistributionPoints in the signer or an intermediate that decodes
(PATH-013) but holds a DistributionPoint with no distributionPoint and no
cRLIssuer, or with no distributionPoint and a cRLIssuer that holds no name,
fails the path, critical or not, judged and reported as PATH-013 judges an
extension that does not decode: the signer before any path is built, an
intermediate in rssig's check, `certificate_chain_invalid` at
`certificate_chain` with `details.reason` `malformed_extension`,
`details.extension` `2.5.29.31` and `details.certificate_sha256` the
certificate, and the message `certificate extension 2.5.29.31 has a
distribution point with neither a distributionPoint nor a cRLIssuer name`
(cases of a signer and of an intermediate with an empty point, and with a
point whose cRLIssuer is empty). A point with a cRLIssuer alone verifies, in
a signer and in an intermediate (a case of each).

- It holds whether or not revocation is checked (a case of a signer with an
  empty point fails it under `--no-revocation`), as OpenSSL marks the
  certificate invalid whatever its CRL checking, and with revocation on the
  path fails before its revocation is judged, as PATH-013's does: a signer or
  an intermediate that a CRL lists as revoked is reported for this rule (a
  case of each; the same CRL revokes the signer whose point holds a cRLIssuer
  alone, which a third case pins as `certificate_revoked`). So the scope rule
  CRL-010 gives such a point (it matches, counting the listing, and never
  decides) is reached on no path.
- Its place among an extension's defects is PATH-013's: a repeat
  (PATH-014) is reported first, then the first extension, in the
  certificate's order, that does not decode or breaks this rule or
  PATH-028's, then an unknown critical extension (PATH-006).
- Integrity-only verification builds no path, so the rule does not apply
  there, as for PATH-013 (a case pins that a signer with an empty point
  verifies under `--integrity-only`). A configured root is a key (PATH-011)
  and is not judged by this rule: such a cRLDistributionPoints decodes, which
  is all PATH-013 asks of a root's (PATH-011's case of a root whose distribution point names
  no CRL verifies), where OpenSSL rejects such a root too, as it judges a
  root's extensions for PATH-013 (`ossl_x509_likely_issued` fails on it,
  `v3_purp.c:1297-1299`, so it links nothing to it): that acceptance is
  PATH-011's rule, which this entry leaves as it is.
- An empty fullName or an empty reasons is not judged by this rule: the
  point has a distributionPoint, which is all OpenSSL asks.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.2.1.13: "While each of these fields is optional, a
    DistributionPoint MUST NOT consist of only the reasons field; either
    distributionPoint or cRLIssuer MUST be present." Section 4.2.1.6 sizes
    GeneralNames, the type of cRLIssuer, `SIZE (1..MAX)`.
  - OpenSSL 3a3f1356 `crypto/x509/v3_purp.c:361-366` (`setup_dp`): a point
    whose `distpoint` is NULL and whose `CRLissuer` holds no name
    (`sk_GENERAL_NAME_num(dp->CRLissuer) <= 0`) raises
    `X509_R_INVALID_DISTPOINT`; `setup_crldp` (`:380-392`) fails on the first
    such point and `ossl_x509v3_cache_extensions` (`:817-819`) marks the
    certificate `EXFLAG_INVALID`. An invalid certificate fails
    `ossl_x509_likely_issued` (`:1297-1299`), so it is linked to no issuer,
    and `X509_check_ca` (`:975-982`), so it is no CA: the signer and an
    intermediate fail as for PATH-013's extensions.
  - Bouncy Castle e03fee0b sets such a point aside and accepts the
    certificate with a full CRL of its issuer, or with revocation off. For a
    point with neither field, `getCRLIssuersFromDistributionPoint`
    (`prov/src/main/java/org/bouncycastle/jce/provider/CertPathValidatorUtilities.java:704-714`,
    reached from `getCompleteCRLs`, `:1109`) throws ("CRL issuer is omitted
    from distribution point but no distributionPoint field present.")
    before any CRL is read; for a cRLIssuer that holds no name, every CRL
    fails `checkCRLIssuer` ("CRL issuer of CRL does not match CRL issuer of
    distribution point.",
    `core/src/main/java/org/bouncycastle/asn1/x509/PKIXCRLValidator.java:240-270`,
    from `processCRLB1`, `RFC3280CertPathUtilities.java:226`). Either way
    `checkCRLs` records the failure for that
    point (`RFC3280CertPathUtilities.java:1815-1826`) and, the status still
    open, checks the issuer's CRLs under the point it assumes, the issuer's
    own name (`:1838-1860`).
  - Written argument, a departure from Bouncy Castle that rejects more,
    taken without asking (AGENTS.md, "Ask the owner first"; PATH-T060) and
    left to the 1.0 gate (DOC-T012): RFC 5280 forbids the point, OpenSSL
    rejects the certificate, and a point that names no CRL has no meaning
    a verifier could give it; rssig fails closed on it wherever it is, as
    PATH-013 fails an extension that does not decode.
- **Unit tests:** `only_the_extensions_rssig_or_webpki_decode_are_judged`
  and `a_repeat_of_any_extension_is_found_and_reported_first` (the order) in
  `engine/src/trust/extensions/tests.rs`; `bad_path_distribution_point_without_a_name`
  in `tests/cli/certificate_paths.rs`.
- **Note:** before PATH-T060 the certificate verified, and CRL-010 counted
  every named partition's listing for it (a point without a name matched)
  without letting any decide.

### PATH-039: Only a self-issued certificate must carry its key identifiers

A self-issued signer or intermediate, one whose subject is its issuer's name as
names are compared (PATH-037), or as OpenSSL alone finds two names equal
(PATH-037, "Where rssig departs from OpenSSL"), fails the path when it carries no
authorityKeyIdentifier (2.5.29.35), or one that names nothing
(an empty SEQUENCE): `certificate_chain_invalid` at `certificate_chain`,
`details.failure` `missing_authority_key_identifier`. A self-issued intermediate,
or file signer that is a CA (PATH-003), that carries no subjectKeyIdentifier (2.5.29.14) fails the same way, with
`missing_subject_key_identifier`. Any other certificate needs neither. The rule
holds for the path of a code, timestamp or RDP signer, and of a CRL's signer
(CRL-007), whose CRL can then clear a certificate; a CRL's signer itself needs
the first alone.

Both are judged on a complete path, one
that ends at a configured root: a chain that reaches no configured root stays
`untrusted_root`.
On that path rssig judges them after its signatures, validity and name
constraints, so an expired certificate, a bad signature or a
name outside the constraints is reported as such, and before
rssig's check: on a path that also lacks an identifier, the rule is reported
in place of any rejection by that check, revocation included. The file
is rejected either way. A
certificate at the top of the path with the root's name and key (its
SubjectPublicKeyInfo bytes, as the builder groups anchors; PATH-T065), a copy of
the root (or a re-issue with other extensions), stands for the root and is
not judged: it issues nothing the root's key does not, and judging it would
only replace the failure of the path that ends at the root itself with this
rule's. Its validity and basicConstraints are still judged as an
issuer's, and rssig's check judges it as any intermediate, as it judges any
embedded copy of a root that a path uses. A configured root is a key
and needs neither (PATH-011); so a self-signed signer trusted as a root,
the root at the top of its own path, needs neither. Only presence
is judged: an authorityKeyIdentifier that names only an issuer and serial
counts, one of those two without the other included; none of its fields is
compared with the issuer; and a self-issued certificate is not taken as
self-signed for what its identifiers say. A critical one fails as an extension rssig does not process
(PATH-006), and a signer's malformed or repeated one as such (PATH-013,
PATH-014, judged before the path); an intermediate whose identifier does not
decode or repeats, or a certificate whose first authorityKeyIdentifier is
empty, may be reported under this rule instead, since rssig's check judges
an intermediate's extensions after it, and fails either way.

- **Status:** Decided
- **Decided by:** owner, PR #539 (2026-12-31, in the Claude conversation, PATH-T083: "All
  but self-issued (Recommended)", an option that said "Also applies to timestamp
  and RDP signers, and to a CRL signer's chain, whose CRL can then clear a
  certificate.")
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.2.1.1: "The keyIdentifier field of the
    authorityKeyIdentifier extension MUST be included in all certificates
    generated by conforming CAs to facilitate certification path
    construction. There is one exception; where a CA distributes its public
    key in the form of a "self-signed" certificate, the authority key
    identifier MAY be omitted." Section 4.2.1.2: "this extension MUST appear
    in all conforming CA certificates, that is, all certificates including
    the basic constraints extension (Section 4.2.1.9) where the value of cA
    is TRUE." Both are duties of the issuing CA; path validation (section
    6.1) uses neither.
  - OpenSSL 3a3f1356 enforces both only under `X509_V_FLAG_X509_STRICT`
    (`crypto/x509/x509_vfy.c:677-678`), which no default parameter set has
    (`crypto/x509/x509_vpm.c:935-990`; `openssl verify -x509_strict` sets it,
    `apps/lib/opt.c:823-824`): a certificate that is not the chain's last
    (the trust anchor) and not self-signed needs an authorityKeyIdentifier
    (`X509_V_ERR_MISSING_AUTHORITY_KEY_IDENTIFIER`), and one with none of its
    three fields fails (`X509_V_ERR_EMPTY_AUTHORITY_KEY_IDENTIFIER`,
    `:715-727`); every CA certificate on the chain needs a
    subjectKeyIdentifier (`:739-741`). The strict check runs after the chain
    is built: `verify_chain` calls `build_chain`, then `check_extensions`
    (`:266-272`).
    OpenSSL takes a self-issued certificate without an authorityKeyIdentifier
    as self-signed (`EXFLAG_SS`, `crypto/x509/v3_purp.c:779-803`) when its
    signature algorithm suits its own key (`check_sig_alg_match`,
    `:796`), without checking the signature; it then looks for no issuer of
    it (`x509_vfy.c:4176`), and a chain that ends at one that is not a
    trust anchor fails as `X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT` or
    `SELF_SIGNED_CERT_IN_CHAIN` (`:4245-4249`), strict or not. Measured
    with `openssl verify -attime 1800000000`, with and without
    `-x509_strict` (OpenSSL 3.0.13, whose logic is the same):
    the signer of `bad-path-leaf-self-issued-no-aki.exe`, under
    `path-issuer.der` and `path-root.der`, fails as a self-signed
    certificate, where `path-leaf.der` verifies. So OpenSSL accepts no
    self-issued certificate without an authorityKeyIdentifier below its
    root, unless its algorithm does not suit its key, and then only in
    its default mode. Its self-signed test is wider than this rule: it
    also takes as self-signed a self-issued certificate that has an
    authorityKeyIdentifier but no subjectKeyIdentifier, or one whose
    keyIdentifier is its own subjectKeyIdentifier or absent, where no issuer
    or serial it names is another certificate's (`v3_purp.c:793-796`),
    and refuses it below its root as well; rssig accepts those (the last
    source below). Bouncy Castle e03fee0b checks
    neither: its path validation
    (`prov/.../PKIXCertPathValidatorSpi.java:307-487`) never reads them; it
    reads an authorityKeyIdentifier only in CRL processing, to narrow the
    search for a CRL's issuer and to compare a delta CRL's with its complete
    CRL's (`RFC3280CertPathUtilities.java:373-390`, `:667-688`). webpki 0.103.16 reads
    neither extension. So the references differ: OpenSSL's strict mode
    rejects, its default and Bouncy Castle accept, but for a self-issued
    certificate, which OpenSSL refuses in either mode and Bouncy Castle and
    webpki accept.
  - rssig follows OpenSSL's default: without an identifier a self-issued
    certificate cannot be told from a self-signed one by its own contents, and
    OpenSSL takes it for one but in the cases above. So a CA that re-keys under its own name must write
    both identifiers.
  - Written choice: what an authorityKeyIdentifier says fails no path, where
    OpenSSL 3a3f1356 refuses three kinds of certificate that Bouncy Castle and
    webpki, which read neither extension on a path, accept:
    - one whose authorityCertSerialNumber is not the serial of its issuer's
      certificate, or whose authorityCertIssuer is not the name that issued
      that certificate (`X509_check_akid`, `v3_purp.c:1351-1385`). RFC 4158 section 3.5.12
      ranks candidates by those two as by the key identifier, and says "KIDs
      are not required to match during certification path validation and cannot
      be used to eliminate certificates". A CA certificate that is re-issued
      changes its serial and keeps its key, which is what the signature proves;
    - under `-x509_strict` alone, one with an authorityCertIssuer and no
      serial, or the reverse (`x509_vfy.c:728-738`; OpenSSL 3.0.13 has no such
      check). RFC 5280 appendix A.2 has the two both present or both absent, a
      duty of the issuing CA; rssig compares neither. A refusal would not only reject: under
      `--signatures any` a refused timestamp spares the signer's own path
      search, and a refused signature's report is shorter (LIMIT-007), so a
      file that a limit refuses can verify on another signature;
    - a self-issued one that it takes as self-signed (above). The key above it
      on the path signed it, not its own, which rssig checks and OpenSSL's
      test does not. RFC 5280 asks no subjectKeyIdentifier of a signer that is no CA: section
      4.2.1.2 says SHOULD of an end entity.
  - rssig's path builder, `rssig_path/mod.rs` (`key_identifiers`, called
    from `Search::path_key_identifiers` in `try_anchor`), reading the
    identifiers' presence in `rssig_path/cert.rs` (`KeyIdentifiers`). The
    path differential predicts webpki there
    (`PredictedDifference::MissingAuthorityKeyIdentifier`,
    `MissingSubjectKeyIdentifier`, through `rssig_path::key_identifier_rules`).
  - x509-limbo: `rfc5280::aki::leaf-missing-aki`,
    `rfc5280::aki::intermediate-missing-aki` and
    `rfc5280::ski::intermediate-missing-ski` expect a certificate that is not
    self-issued to fail ([limbo triage](limbo.md#fail-open)).
- **Owner decision (2026-12-16, PR #298, "1 A"):** a path that fails this
  rule is never offered to rssig's check, so it spends none of what the
  check counts, the search's shared policy-step count (PATH-029) among
  them, and the next candidate is tried (PATH-009). So a search whose
  earlier paths, before PATH-T032, reached the check and spent that count
  (a later path then failing `policy_tree_limit`) may now accept a later
  candidate whose path is valid on its own. The owner kept that, as for
  PATH-023's comparisons, rather than judge this rule after rssig's check
  (`a_path_failed_for_its_key_identifiers_reaches_no_check`).
- **Owner decision (2026-12-30, PR #510, "Keep it (Recommended)", four
  times, then "Keep all of it (Recommended)", 2026-12-31):** what else a path
  refused by this rule lets verify stays, as PATH-023 lists it.
- **Owner decision (2026-12-16, PR #324, "1 A"):** the identifiers stay
  uncompared when an issuer is chosen. rssig takes any certificate of the
  issuer's name as a candidate, as Bouncy Castle e03fee0b does on purpose
  (`prov/src/main/java/org/bouncycastle/jce/provider/CertPathValidatorUtilities.java:1271`,
  citing RFC 4158 section 3.5.12), and does not refuse one whose
  subjectKeyIdentifier differs from the certificate's authorityKeyIdentifier,
  as OpenSSL 3a3f1356 does (`crypto/x509/v3_purp.c:1287`, `X509_check_akid`
  at `:1319`), nor try the matching candidates first. The owner chose this
  over both, keeping today's paths and their order.
- **Unit tests:** `a_self_issued_certificate_needs_its_key_identifiers`,
  `the_key_identifiers_are_judged_on_a_complete_path`,
  `a_path_failed_for_its_key_identifiers_reaches_no_check` and
  `rssigs_own_failures_are_reported_in_words` in
  `engine/src/trust/rssig_path/tests.rs`;
  `a_key_identifier_rule_webpki_lacks_is_compared_with_the_prediction` in
  `engine/src/trust/differential/tests.rs`;
  `a_crl_signer_needs_an_authority_key_identifier_only_when_self_issued` in
  `engine/src/trust/crl_signer/tests.rs`;
  `good_path_missing_key_identifiers`,
  `bad_path_self_issued_signer_without_authority_key_identifier`,
  `good_own_signer_without_key_identifiers`,
  `good_authority_key_identifier_that_openssl_refuses` and
  `good_tsa_and_rdp_signers_without_authority_key_identifier` (a timestamp's
  TSA chain and an RDP signer's) in `tests/cli/certificate_paths.rs`;
  `the_key_identifier_cases_rest_on_one_changed_extension` in
  `engine/src/tests/certificate_paths.rs` (each case's fixture is one
  certificate of `good-path-basic.exe` with one identifier changed, and the
  self-issued signer's subject set to its issuer's name),
  `the_tsa_certificate_without_an_authority_key_identifier_differs_only_by_it`
  in `engine/src/tests/timestamp_structure.rs` and
  `the_rdp_signer_without_an_authority_key_identifier_differs_only_by_it` in
  `engine/src/tests/rdp_fixtures.rs` (the TSA and RDP fixtures likewise).
- **Note:** before PATH-T032 neither identifier was required; from then until
  PATH-T083 every signer and intermediate needed them.

### PATH-040: A name holding a BMPString or UTF8String that is no Unicode text refuses what holds it

A certificate whose issuer or subject, a CRL whose issuer, or a TSTInfo `tsa`
directoryName holds an attribute value that is no Unicode text is refused as
it is decoded, as OpenSSL refuses to read such a name: a BMPString of odd
length, a BMPString holding a surrogate unit (U+D800 to U+DFFF, no character
of UCS-2), or a UTF8String whose bytes are not UTF-8. The check runs in the
one walk over a certificate's or CRL's names that reads a UniversalString
(PATH-034, `engine/src/universal_string.rs`), in every RDN, one attribute or
several, so:

- an embedded certificate of the signature's SignedData holding one is
  `malformed_cms` at `cms` (`invalid embedded certificate: malformed ASN.1
  DER value for BMPString`, or `invalid utf-8 sequence ...`), in trusted and
  integrity-only verification and in `parse` (the CLI command and the
  library's parse) alike, whether or not the certificate is on a path, as
  OpenSSL refuses the whole SignedData;
- a certificate held only in a timestamp token's own set refuses that token
  when it is verified, `invalid_timestamp` at `timestamp` with the same
  detail, trusted and integrity-only, and the file in `parse`, which reads
  every token's certificates (`malformed_cms` at `cms`);
- a configured root, a system root (which rejects the whole enumeration,
  TRUST-008) or a supplied CRL holding one is a configuration error (exit 2),
  and a retrieved CRL body holding one does not load (CRL-061);
- a TSTInfo `tsa` directoryName holding one does not decode as a GeneralName,
  so the token is `invalid_timestamp` at `timestamp` without a mismatch
  reason (TSA-006, TSA-008).

So such a name never reaches a comparison of a certificate's or CRL's names
(PATH-037, CRL-041, TSA-006). A directoryName, or a name relative to a
CRL issuer, in an extension that holds one
leaves the extension undecoded: a certificate's fails its path (PATH-013), a
CRL's issuingDistributionPoint is not read (CRL-013), and no name of an
issuerAltName is matched (CRL-010). A name read only to be compared (in a CRL's
authorityKeyIdentifier, CRL-044, or the issuer a refused CRL body claims)
matches only a name of its own bytes, as any name that does not decode.

Before this entry rssig read such a value as malformed and compared its name
by its exact bytes only (PATH-037, CRL-041 and TSA-006, and the owner's
"3 A" for CRL-T127), so a path, CRL or `tsa` name whose names were byte for
byte the same verified where OpenSSL refuses to read the file.

- **Status:** Decided
- **Decided by:** owner, PR #319 (2026-12-16, Claude conversation, PATH-T057,
  "1 A"): refuse such a name as it is decoded, as OpenSSL does and as PATH-034
  refuses a malformed UniversalString, replacing CRL-T127's "3 A" (such a name
  matches only its own bytes); owner, PR #490 (2026-12-25, PATH-T069, in the
  Claude conversation), for a directoryName in an extension: the answers are in
  PATH-013, CRL-013 and CRL-010.
- **Pins:** acceptance
- **Sources:**
  - OpenSSL 3a3f1356 decodes each name value and makes the name's canonical
    encoding as it reads the name (`crypto/x509/x_name.c:195-197`, the decode
    fails when `x509_name_canon` does), converting each value of
    `ASN1_MASK_CANON` to UTF-8 (`x_name.c:403-418`, `asn1_string_canon`,
    through `ASN1_STRING_to_UTF8` and `ASN1_mbstring_copy`), which refuses a
    BMPString of odd length (`crypto/asn1/a_mbstr.c:81-84`,
    `ASN1_R_INVALID_BMPSTRING_LENGTH`), a UTF8String that is not UTF-8
    (`:99-103`, `in_utf8` at `:292-301` refusing a value that
    `is_unicode_valid` refuses), and a BMPString unit that is a surrogate
    (`:128-131`, `type_str` at `:363-364`, which leaves no UTF-8 output type
    for it). A certificate, a CRL, a PKCS#7 SignedData and a TSTInfo holding
    such a name therefore do not decode.
  - Bouncy Castle e03fee0b refuses a BMPString of odd length as it parses
    it (`core/src/main/java/org/bouncycastle/asn1/ASN1BMPString.java:102-105`,
    and `:208-213` as it reads one from a stream: "malformed BMPString
    encoding encountered"), reads a surrogate unit as a
    UTF-16 unit (`:107-112`), and parses a UTF8String that is not UTF-8,
    refusing it only when it is read as text (`ASN1UTF8String.java:87-90`,
    `util/Strings.java:52-61`), so `X500Name.equals` matches such a name only
    to the same DER, each SET sorted (`asn1/x500/X500Name.java:279-291`). The
    references differ; the owner chose OpenSSL's refusal, which rejects more
    than Bouncy Castle for a surrogate unit and a UTF8String that is not
    UTF-8.
  - Microsoft, context only: "CertCompareCertificateName function
    (wincrypt.h)",
    https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certcomparecertificatename
    (updated 2024-02-22): the function "compares two certificate
    CERT_NAME_BLOB structures to determine whether they are identical", that
    is by their encoding. rssig does not claim Windows policy equivalence.
  - RFC 4518 section 2.1 ([rfc/rfc4518.txt](rfc/rfc4518.txt)): UTF8String and
    BMPString "values need not be transcoded as they are Unicode-based
    strings"; X.680 defines BMPString as UCS-2, which has no surrogates.
- **Unit tests:** `a_name_value_that_is_no_unicode_text_is_refused` in
  `engine/src/universal_string.rs`;
  `a_name_with_a_value_that_is_no_unicode_text_does_not_decode_and_matches_only_its_bytes`
  in `engine/src/trust/names.rs`;
  `a_body_naming_an_issuer_that_is_no_unicode_text_claims_no_issuer` and
  `a_body_whose_issuer_is_no_unicode_text_does_not_load` in
  `engine/src/retrieval.rs`;
  `every_certificate_name_compares_alike_as_written_and_re_encoded` in
  `engine/src/tests/issuer_names.rs`; the named test
  `a_name_that_is_no_unicode_text_refuses_what_holds_it`
  (`tests/cli/certificate_paths.rs`); such a name is refused in a certificate of
  any number of fields, where one of over 16,384 was read with it until
  PATH-041 refused it for them: `a_certificate_of_many_fields_hides_no_name`
  (`engine/src/tests/certificate_limits.rs`).

### PATH-041: A certificate with a name over 1 MiB or over 16,384 fields is refused as a limit

An X.509 certificate is not decoded when its tbsCertificate has more than
16,384 elements, or when its issuer or its subject takes more than 1,048,576
octets, tag and length included (`certificate_from_der`, `engine/src/oid.rs`,
which decodes every certificate in the engine). The refusal is
`resource_limit_exceeded` at `cms`, whether the certificate is used or not and
whether the signature's own set or its timestamp token's holds it, in trusted
and integrity-only verification and in `parse`. Its `details` are as those of
the 65th report (LIMIT-003):

| `resource` | `limit` | `used` | `requested` |
|---|---|---|---|
| `certificate_fields` | 16384 elements | those read: 16384 | 1 |
| `certificate_name_bytes` | 1048576 octets of one name | 0 | the name's octets |

Both are asked before anything is decoded, the fields first, then the length of
the names, and both before what the names hold: a certificate over either limit
that PATH-034 or PATH-040 would refuse too reports the limit. Their refusal is
`malformed_cms`, which `any` sets aside where a limit fails the file (below).

A certificate that `x509-cert` decodes and whose two names rssig cannot walk to the last value is
refused as `certificate_fields` too, with the elements it has as `used`; none is
known. The library's `parse::SignedData::parse` fails with
`parse::ErrorKind::MalformedCms`, as no parser
kind is a certificate's limit, and
`x509::Certificate::from_der` with its one `x509::DecodeError`, whose cause is the
limit; `x509::Crl::from_der` has none.

It fails the file under every signature policy, as the 65th report does
(POLICY-001, POLICY-013). `malformed_cms` would not: a malformed nested
SignedData is that signature's own failure, "and the others are still checked"
(POLICY-001), so under `any` a file would verify through another signature with
what is nested in the refused one never read, a nesting past eight, which
fails the file, included (LIMIT-004).

Only a certificate has these limits, and a name in an extension that rssig reads
itself where `x509-cert` does not (`written_names.rs`, CRL-010) the 1 MiB. A CRL's
issuer, a TSTInfo `tsa` name and any other in an
extension have none, where OpenSSL caps every name; an issuerAndSerialNumber's
over it matches no certificate (CMS-003). What the cap is for, the memory of a name
held decoded and reported, a certificate's names take; and a CRL that did not
load, or a compared name that did not decode, would be gone on without. A
CRL's issuer or distribution point padded with white space is the same name
(CRL-041), so a CRL that revokes would stop revoking: run with the cap on every
name, two files that such a CRL revokes verified (2026-12-23, LIMIT-T056).

A configured or system root over either limit was refused before this entry too:
the path builder reads none over 65,534 octets (PATH-011, PATH-016) and none with
other fields after its key (PATH-017), which PATH-049 now refuses at the decode. It now does not decode
(`TrustLoadErrorCode::LimitExceeded`).

The entry is here and not in the `LIMIT-` index, though its code is
`resource_limit_exceeded`: it says how any certificate is read, on a path or not,
as PATH-033, PATH-034 and PATH-040 do, and bounds the shape of one object, as
PATH-024 and PATH-029 do, not the work of a verification
([limit.md](limit.md#boundaries)).

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - OpenSSL 3a3f1356 `crypto/x509/x_name.c:24` (`X509_NAME_MAX`, 1024 * 1024:
    "much larger than anything we should ever see in practice") and `:163-164`
    (the decoder reads no more of a name than that, header included), so
    a longer one does not decode, nor the certificate or SignedData that holds
    it. OpenSSL 3.0.13 (the `openssl` binary of the build container, a check and
    no dependency) read a certificate whose issuer was 1,048,576 octets and
    refused one of 1,048,577.
  - Bouncy Castle e03fee0b has no cap on a name: `X500Name.java` (the constructor
    from an `ASN1Sequence`) holds every RDN, and `StreamUtil.java:47`
    (`findLimit`) bounds an element by its input, the heap or a property the
    caller sets. The references differ; rssig takes OpenSSL's figure, which
    rejects more (LIMIT-T056, the agent's call, AGENTS.md, "Ask the owner first").
  - The fields: 16,384 is the parser's bound on an element's children
    (`Node::children`, `engine/src/der.rs`). Neither reference has a count, as
    neither reads a field RFC 5280 section 4.1 does not name: OpenSSL
    `crypto/x509/x_x509.c` (`X509_CINF`) and Bouncy Castle `TBSCertificate.java`
    (`parse`) refuse the first. `x509-cert` skips such a field, so before this
    entry a certificate of more than 16,384 was decoded without its names being looked
    at, and those PATH-040 refuses, and PATH-034's placeholder, passed. This
    entry refuses the count, PATH-049 any such field of a certificate within it.
  - Written argument for the code: above; a second place that makes a
    `malformed_cms` fatal under `any` would be outside POLICY-013's one match over
    `ErrorCode`.
- **Unit tests:** `a_certificates_names_are_read_up_to_a_mebibyte` and
  `every_certificate_x509_cert_decodes_has_its_names_located` in
  `engine/src/universal_string.rs`;
  `a_certificate_over_a_limit_fails_the_file_wherever_it_is`,
  `a_certificate_over_a_limit_does_not_hide_a_deeper_refusal`,
  `a_name_over_the_cap_is_refused_for_its_length_whatever_it_holds`,
  `a_certificate_of_many_fields_hides_no_name`,
  `a_root_over_a_limit_does_not_decode`,
  `a_crl_whose_point_is_named_past_the_cap_still_revokes`,
  `a_retrieved_crl_whose_issuer_is_named_past_the_cap_still_revokes` and
  `a_crl_named_past_the_cap_does_not_lose_the_one_beside_it` in
  `engine/src/tests/certificate_limits.rs`;
  `a_certificate_limit_is_a_typed_layer_wherever_it_is` in
  `engine/src/domain.rs`;
  `a_certificate_object_has_names_of_at_most_a_mebibyte` and
  `a_certificate_object_has_at_most_16384_fields` in
  `engine/src/x509/tests.rs`;
  `a_certificate_over_a_limit_is_refused_wherever_a_file_holds_it` and
  `parse_refuses_a_certificate_over_a_limit` in
  `tests/cli/certificate_paths.rs`.
- **Note:** The 1 MiB holds what one certificate takes, decoded and reported, to
  a fixed amount whatever the file's size
  ([the bound](verification-budgets.md#what-a-verification-holds-and-takes)). The cases' long name is one title
  (2.5.4.12) and their packages are a few KB, as an MSIX signature is compressed.

## Tier 2: availability

### PATH-009: A rejected candidate issuer does not stop path building

An otherwise valid CA missing keyCertSign does not prevent selection of an
acceptable alternative with the same subject and key, in either order.

- **Status:** Decided
- **Decided by:** written choice, PR #40 (PATH-T001); narrowed by the
  owner on 2026-12-10 (Claude conversation, PR #232, PATH-032): the rule does
  not reach across copies of one certificate that re-encode alike, of which
  only the first in the file is a candidate, as OpenSSL does.
- **Pins:** acceptance
- **Sources:**
  - Written argument: a valid embedded issuer must not be lost because
    another candidate was tried first (as TIME-008 for signing time).
  - The references differ. Bouncy Castle tries each issuer of the name until a
    path validates (`PKIXCertPathBuilderSpi.java:253-263`), so it accepts both
    orders. OpenSSL takes the first untrusted certificate whose name,
    key type and validity time fit and that the authorityKeyIdentifier matches, without its KeyUsage
    (`crypto/x509/x509_vfy.c:417-456`, `get0_best_issuer_sk`, called at `:4176`),
    and builds no other chain when that one fails (`:266-303`). Of this entry's
    fixtures, OpenSSL 3.0.13 rejects the one with the unfit CA first. rssig
    follows Bouncy Castle and accepts more: the path it accepts is valid on its
    own, and the order of the certificates in a file is nobody's statement.

### PATH-010: Cross-signed paths lead to the configured root

Among cross-signatures, the one leading to the configured root is chosen,
including when another appears first; changing the configured root changes
the selected chain. Adding an anchored variant to a cycle yields the direct
trusted path in either order. The first acceptable path is reported; no
shortest, newest or strongest preference is promised.

- **Status:** Decided
- **Decided by:** written choice, PR #40 (PATH-T001)
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 6.1 (any path to a chosen trust anchor is acceptable).
  - The references differ, as PATH-009 says: Bouncy Castle goes on to the next
    issuer. OpenSSL looks in its store first at each step (trusted first, its
    default: `crypto/x509/x509_vfy.c:3946-3957`, `:4022-4045`), then takes one
    embedded issuer. So the root it is given changes the chain, but the first
    candidate decides it: OpenSSL 3.0.13 rejects this entry's fixture with the other
    cross-signature first, which ends at no root it has, and the one with the cycle
    first, whose longer chain breaks a path length. It accepts the reverse orders. rssig follows Bouncy Castle and accepts more, for
    PATH-009's reason.

### PATH-011: Configured anchors are keys

Only subject, public key and name constraints are taken from a configured
root. Its expiry, self-signature, BasicConstraints, path length, KeyUsage and
EKU are not checked as path rules, at the validation time or at a lifetime
signing time, so a lifetime path through a root re-issued after the signing
time is accepted. That holds for what a root's extensions say, not for
whether they can be read: a path fails when a configured root of its anchor's
subject and key carries one of the eight extensions PATH-013 names and it
does not decode, or any extension twice (PATH-014). One path rule reads whether a root carries an extKeyUsage
at all: an Authenticode signer without one (but an MSIX/AppX signer,
PATH-T063) is accepted only when no configured root of the anchor's key, nor
of the key of a certificate on the path, carries one (PATH-007). One CRL rule reads its KeyUsage: a root whose KeyUsage is
present and lacks cRLSign, or does not decode, signs no usable CRL, nor does
any root for the same anchor (CRL-015, CRL-053).

- **Status:** Decided
- **Decided by:** written choice, PR #40 (PATH-T001), and kept as a decision for
  lifetime signing in the PR #43 review (TIME-T002). Since PR #135 a root's
  KeyUsage is read for one CRL rule, CRL-015 (a root whose KeyUsage lacks
  cRLSign signs no usable CRL; CRL-053 for several roots or one that does not
  decode); it is not a path rule. Since PR #290 whether a root carries an
  extKeyUsage is read for PATH-007's rule for a signer without one (owner, PR #290,
  PATH-T054); what it lists is not read (PATH-T037). That an extension that
  does not decode fails the path: owner, PR #143 (2026-12-01) and PR #375
  (2026-12-23), PATH-T016; that one it repeats does: owner, PR #593, PATH-T085
- **Pins:** acceptance
- **Sources:**
  - rssig's path builder (`Anchor::read` in `rssig_path/cert.rs`, which root
    loading also applies, so a root it cannot read is refused when loaded, TRUST-003): an
    anchor is subject, key and name constraints, as webpki 0.103.16
    `anchor_from_trusted_cert`, which it was matched against, reads one.
  - RFC 5280 section 6.1.1 (d): trust anchor information is a name and key,
    optionally with constraints. Failing a path for a root's extension that
    does not decode, or that it repeats, departs from it and rejects more (PATH-013, PATH-014).
  - The references differ. Bouncy Castle takes a root's name and key
    (`PKIXCertPathValidatorSpi.java:236-248`) and asks of its certificate only
    that it decodes (`:137-142`, `:498-532`). OpenSSL judges the root as it does
    the chain below it: its validity ("In addition to RFC 5280 requirements",
    `crypto/x509/x509_vfy.c:2647-2650`), an unknown critical
    extension (`:642-644`), cA FALSE or a KeyUsage without keyCertSign
    (`:647-664`; `v3_purp.c:928-932`) and its path length (`:752-754`). OpenSSL
    3.0.13 rejects this entry's expired root, and the one whose basicConstraints and
    KeyUsage forbid issuing. rssig follows Bouncy Castle and RFC 5280, which
    accepts more: configuring a root is the user's statement that its key is
    trusted, and the root's own certificate cannot vouch for or against itself.
- **Note:** the cases pin the rule at the validation time only; no case pins
  a root re-issued after a lifetime signing time (PATH-T008). A case pins
  that a root whose cRLDistributionPoints holds a point that names no CRL
  anchors a path (PATH-T060), though OpenSSL rejects it, as PATH-038 says.

### PATH-020: Validity times are read in whole seconds, in any year

A certificate's notBefore and notAfter are a UTCTime `YYMMDDHHMMSSZ`, read
as the years 1950 to 2049, or a GeneralizedTime `YYYYMMDDHHMMSSZ`, with no
fraction and no offset, and a valid calendar date, of the years 0 to 9999. A
result gives one before 1970 as a negative number. Any other form fails the
certificate: x509-cert does not decode it, or the path builder does not read it
(`certificate_chain_invalid` at `certificate_chain`, `BadDerTime`). So does
notBefore after notAfter (`InvalidCertValidity`). How the time read is compared
is TIME-006's. A CRL's dates are [CRL-071](crl.md#crl-071-a-crls-dates-are-read-in-any-year)'s.

- **Status:** Decided
- **Decided by:** owner, PR #375 (2026-12-23, Claude conversation, "Read the
  date": "Accepts more than today: files whose certificate starts before 1970.")
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 4.1.2.5: UTCTime through 2049, GeneralizedTime from
    2050, both in Zulu time with seconds and no fraction.
  - rssig's path builder, `rssig_path/mod.rs` (`read_time`,
    `check_validity`), matched against webpki 0.103.16 `time.rs`
    (`UnixTime::from_der`) and `verify_cert.rs` (`check_validity`), but for
    the years before 1970, which webpki refuses: the path differential's
    predicted difference `EarlyValidity`.
  - NIST PKITS 4.2.3: a valid path whose end entity begins in 1950.
- **Unit tests:** `times_read_as_utc_or_generalized_time`,
  `validity_includes_both_ends`, `a_time_of_any_year_is_read_to_its_second`,
  `a_validity_that_ends_before_1970_has_expired`
  (`engine/src/trust/rssig_path/tests.rs`),
  `a_date_before_1970_is_read_to_its_second`,
  `a_stand_in_is_not_the_date_it_stands_in_with`
  (`engine/src/early_time/tests.rs`), `a_validity_is_read_only_here`
  (`engine/src/tests/certificate_oids.rs`).

### PATH-024: A path holds at most six intermediates

A candidate issuer that would be a seventh certificate between the signer
and the configured root is rejected (`MaximumPathDepthExceeded`), and the
search goes on with the others. It is a rejection like any other: it ends
no search ([LIMIT-001](limit.md#limit-001-a-path-search-stops-at-its-own-limits) lists the limits that do),
and is reported only when no candidate failed for a reason ranked higher
(PATH-025), as `certificate_chain_invalid` at `certificate_chain`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - rssig's path builder, `rssig_path/mod.rs` (`MAX_INTERMEDIATES`,
    `try_issuer`), matched against webpki 0.103.16 `verify_cert.rs`
    (`MAX_SUB_CA_COUNT`).
  - Written argument: RFC 5280 sets no depth; a bound keeps the search's
    work small, and six is the one the builder was matched against.
  - The references differ. OpenSSL's default depth is 100
    (`crypto/x509/x509_vpm.c:944-946`), so rssig rejects paths it accepts. Bouncy
    Castle's validator has no bound, but its path builder stops by default at
    five intermediates that are not self-issued
    (`PKIXExtendedBuilderParameters.java:26`,
    `PKIXCertPathBuilderSpi.java:163-169`), which a caller can raise. rssig
    accepts a sixth, and counts a self-issued one (PATH-004).
- **Unit tests:** `at_most_six_issuers_stand_between_the_signer_and_the_root`
  (`engine/src/trust/rssig_path/tests.rs`).

## Tier 3: result diagnostics

### PATH-012: The reported anchor is the one whose constraints accepted the path

When configured roots share a subject and key, the one reported is the one
whose name constraints accepted the path: `path` names it last ([CLI-013](cli.md#cli-013-a-signature-and-a-timestamp-name-their-signer-and-each-certificate-of-their-path); CLI-T021), and in the library
`CertificatePath::anchor` gives it, the last of
`CertificatePath::certificates`.

- **Status:** Decided
- **Decided by:** review fix, PR #40 (the first run reported a root whose
  constraints had rejected the leaf)
- **Pins:** diagnostics
- **Sources:**
  - Written argument: the report must name the anchor the path builder
    actually used (webpki's, until PATH-T029).

### PATH-015: A certificate report marks an extension it cannot decode

A certificate report (a `parse` certificate choice, and what
`inspect::certificate` builds of a certificate a result gives: the signer,
each certificate a signature carries, each certificate of a path) decodes
basicConstraints, keyUsage and extKeyUsage. For one that is
present and does not decode, or is repeated, the report is still built:

- its field (`basic_constraints`, `key_usage`, `extended_key_usage`) is
  left out, as for an absent extension (written `null` before LIB-T012);
- `undecoded_extensions` lists `{"oid", "reason"}` for it, basicConstraints
  first, then keyUsage, then extKeyUsage. The reason is
  `malformed_extension` or `repeated_extension`, the names of
  `details.reason` in PATH-013 and PATH-014; a repeat is reported as one
  whether or not an instance is also malformed, and neither instance is
  decoded;
- every instance stays in `extensions` as DER;
- `undecoded_extensions` is left out when it is empty.

The field names only those three extensions, because they are the ones the
report decodes: it says what the report could not show and is no verdict on
the certificate. A repeat or a malformed value of another extension shows
only in `extensions`. The readers of an `x509::Certificate`
(`basic_constraints`, `key_usage`, `extended_key_usage`) tell the two apart
as the report does: `Ok(None)` for an absent extension, and the reason as
the `Err` for one that does not decode or is repeated. Whether the
certificate may be on a path is PATH-013's
and PATH-014's. A verification's result and an error name a certificate and
report none (PATH-042): for a
signer that fails for such an extension, `details.reason` and `details.extension`
say which one and why.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - The owner's answer for PATH-013 (2026-11-27): a report must not fail on
    an extension that does not decode, and marks it. The field's name, shape
    and order are the agent's choice in PR #108 (PATH-T010).
  - Written argument: a missing field alone would read as an absent extension,
    and a consumer that trusts a missing `key_usage` to mean "unrestricted" must
    be able to tell the two apart without decoding `extensions` itself.

### PATH-021: An unsupported signature algorithm names the algorithm or the key

When a certificate's signature cannot be verified for its algorithm, the
failure says why: no supported algorithm has the certificate's signature
algorithm identifier (`UnsupportedSignatureAlgorithmContext`, naming it and
every supported one), or each that has it is for another key type than the
issuer's (`UnsupportedSignatureAlgorithmForPublicKeyContext`, naming the
last one tried and the key's algorithm). Of the algorithms with the
certificate's identifier, the first whose key type is the issuer key's
decides. Both are `certificate_chain_invalid` at `certificate_chain`; which
algorithms are supported is ALG-'s.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - rssig's path builder, `rssig_path/mod.rs` (`verify_signature`), matched
    against webpki 0.103.16 `signed_data.rs` (`verify_signed_data`,
    `verify_signature`).
- **Unit tests:** `an_algorithm_is_supported_or_not_and_for_the_key_or_not`,
  `an_issuer_key_that_does_not_read_fails_its_signature`
  (`engine/src/trust/rssig_path/tests.rs`).

### PATH-025: A search reports its most specific failure

Every failure of the path builder has a rank, and a search keeps the first
failure of the highest rank across every candidate (one that does not read
only where it is named, PATH-044), starting from `UnknownIssuer`. First is in the order the search tries them (configured
roots in configuration order, then embedded candidates in the order given,
depth-first; [path builder](path-builder.md#how-a-search-runs), step 2), so
of two failures of one rank the search keeps the one tried first whatever
either holds, such as two issuers of one name and key that are both expired.
The kept failure is the [decisive failure](glossary.md), which `path_error`
reports unless one of rssig's rules replaces it, and none does when a
search limit decides, but for one in the verification before the first
request (CRL-011): there a path passed over for its root (PATH-013, PATH-014) ranks as
an unknown issuer, and its failure is reported whatever the search kept, a
search limit included. The others are: a kept revocation or unknown status by the revocation
failure chosen across paths (CRL-027, CRL-031, CRL-032); otherwise a kept
failure by a path a CRL could still complete (CRL-027), and then, unless
the kept failure is a CA issued after the lifetime signing time (TIME-009),
by a fractional expiry, or by a revocation on another path over that expiry
(TIME-014); and a kept unknown issuer by a missing keyCertSign
(PATH-035). The
ranks, from highest: a validity failure (290); a distrusted key,
revocation and unknown revocation status (270); a signature (260); unequal
signature algorithms (250); an empty, then a non-matching, extKeyUsage (245,
240); a name constraint (230); a path length (220); an end
entity as issuer (210), and, rssig's own and not webpki's, a missing key
identifier (210, PATH-039); a path rejected for its policies
(200); notBefore after notAfter (190); a non-prefix mask (180); an
unsupported algorithm for the key, then at all (150, 140); an unsupported
critical extension or version (130); the depth (61); a malformed DNS name,
then name constraint (60, 50), and, rssig's own, a nameConstraints with an
empty subtree list or none (50, PATH-023); trailing data (40); a repeated
extension (30); a bad time (20); bad DER (10); and the search limits and an
unknown issuer (0). A rejection by rssig's check ranks as the failure it
stands for: `Unreadable` as bad DER, an intermediate's extensions (PATH-013,
PATH-014, PATH-006) and empty issuer name (PATH-050) as trailing data,
revocation and unknown revocation status as themselves, and a missing keyCertSign (PATH-008) or an anchor that
stands for no root as an unknown issuer (which PATH-035 reports as the
missing keyCertSign once any path lacked it), and the signing-time and
fractional-expiry rejections as validity failures, and a path rejected for
its policies (PATH-027, PATH-029) as its own failure, ranked 200, between an
end entity used as a CA and an invalid validity: a constraint of the path,
like a name constraint or a path length, which a malformed or unsupported
certificate elsewhere should not hide. A path rejected under PATH-007's rule
for a signer without an extKeyUsage (the chain carries one) ranks as a
non-matching extKeyUsage, 240, so of it and the builder's own non-matching
extKeyUsage on another candidate the one tried first decides (for webpki,
the sentinel `RequiredEkuNotFound` it never raises), so the same certificates
embedded in another order report the other (`invalid_eku` at `certificate`,
`chain_carries_eku`, or at `certificate_chain`, `required_eku_not_found`);
an intermediate whose extKeyUsage lists nothing (`empty_eku_extension`, 245)
outranks both in any order. A rejection ranked as
the final failure is the decisive rejection that rssig's own reporting
reads. That the
signing-time rejection ranks as a validity failure is TIME-009's rule, and
that a CA it rejects on one path outranks a revoked or wrongly signed
issuer on another is TIME-011's, and that a fractional expiry is reported
over the builder's own validity failure tried before it is TIME-014's; this
entry lists them only.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - rssig's path builder, `rssig_path/error.rs` (`PathError::rank`,
    `most_specific`) and `mod.rs` (`ranked`, `failure`), matched against
    webpki 0.103.16 `error.rs` (`rank`, `most_specific`) and `verify_cert.rs`
    (`loop_while_non_fatal_error`), and against `ranked` in
    `webpki_path.rs`, rssig's ranking of its rejections for webpki before
    PATH-T029; a policy rejection is ranked for webpki as `IssuerNotCrlSigner`
    (`POLICY_REJECTED`), which webpki ranks 200 and raises only while
    verifying a CRL, so it names that rejection alone.
  - Written argument: one search can fail many ways; the most specific
    reason is the useful one, and the first of equal rank keeps the report
    independent of later candidates.
- **Unit tests:** `a_candidate_that_does_not_read_ranks_above_an_unknown_issuer`,
  `each_failure_is_reported_as_webpki_reports_its_error` (the ranks, value
  for value); `a_search_limit_is_never_replaced_by_a_completable_path` in
  `engine/src/trust/revocation/tests.rs`; `equally_ranked_expired_issuers_report_the_first` in
  `tests/cli/certificate_paths.rs` (the first of equal rank, in both
  embedded orders: fixtures `bad-path-ca-expired-earlier-first.exe` and
  `bad-path-ca-expired-later-first.exe`);
  `rssigs_own_failures_are_reported_in_words` in
  `engine/src/trust/rssig_path/tests.rs` (the ranks of rssig's own three
  failures); `a_root_passed_over_is_reported_over_a_search_limit` in
  `engine/src/tests/certificate_paths.rs`.

### PATH-026: A path failure is reported as the builder's error

A failure of the path builder that rssig's own reporting does not replace
is reported with the builder's failure in words in the message, `certificate
chain validation failed: <failure>` (such as `a certificate in the path has
expired`, `an issuing certificate is not a CA certificate` or `unsupported
signature algorithm 1.2.840.113549.1.1.5`), never Rust `Debug` text, and this
code and stage: a validity failure `certificate_expired` or
`certificate_not_yet_valid` at `certificate_chain`, with
`details.validation_time` and `details.not_after` or `details.not_before`; an
unknown issuer `untrusted_root`; a revocation `certificate_revoked`, and an
unknown status `revocation_unknown`, at `revocation`; an extKeyUsage that does
not list the usage, or is empty, `invalid_eku`; and every other
`certificate_chain_invalid` at `certificate_chain`. A failure of the last two
codes carries `details.failure`, its name in snake case (the builder's
failures, one each: `bad_der`, `bad_der_time`,
`cert_distrusted`, `empty_eku_extension`, `empty_name_constraints`
(PATH-023), `end_entity_used_as_ca`,
`repeated_extension`, `invalid_cert_validity`,
`invalid_network_mask_constraint`, `invalid_signature`, `malformed_dns_name`,
`malformed_name_constraint`, `missing_authority_key_identifier` and
`missing_subject_key_identifier` (PATH-039), `name_constraint_comparison_limit`,
`path_build_limit`, `path_depth_limit`, `signature_check_limit`,
`name_constraint_violation`, `path_length_constraint_violated`,
`required_eku_not_found`, `signature_algorithm_mismatch`, `trailing_data`,
`unsupported_cert_version`, `unsupported_critical_extension`,
`unsupported_signature_algorithm`, `signature_algorithm_key_mismatch`), and
these details where the failure has them: `structure` for `trailing_data`
(`bit_string`, `bool`, `certificate`, `certificate_extensions`,
`tbs_certificate`, `extension`, `general_name`, `signed_data`,
`subject_public_key_info` or `time`); `present_ekus` for
`required_eku_not_found`, each purpose the certificate lists as `{oid, hex}`
(the dotted `oid` when its octets are an OID, and always the octets as `hex`;
a purpose whose octets are none (no octets, an arc left open at the end, a
padding 0x80 octet, or an arc past 128 bits) has no `oid`, and the message says `(not an OID)`), the required
purpose being `details.required_eku`'s. It lists the first 16 purposes, in the certificate's order, with
`present_ekus_omitted` the number of the others, left out when there are none, and the message lists the same 16
and ends `and N more`; a purpose over 64 octets is `{length, sha256}`, of its octets, in place of `oid` and
`hex`, and `a purpose of N octets` in the message; `signature_algorithm` (and `public_key_algorithm`
for `signature_algorithm_key_mismatch`), each `{oid, hex}` with the dotted
`oid` of an AlgorithmIdentifier that opens with one and always its content
octets as `hex` (long ones as [LIMIT-013](limit.md#limit-013-an-error-gives-a-long-value-of-the-file-by-its-length-and-sha-256)
says). `details.reason` is not used: it names what rssig's own check
rejected (PATH-006, PATH-013). An OID is written as its value (its arcs, seven
bits to an octet), up to arcs of 128 bits. An intermediate's extensions
(PATH-025's trailing-data rejection) are reported as an unknown issuer when
rssig's reporting has nothing more specific. A signer the builder cannot read
has this report too, its message `invalid signer certificate: <failure in
words>`, and a root it cannot read is refused when loaded (PATH-011, TRUST-003), with the same words as its cause.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - rssig's path builder, `rssig_path/error.rs` (`PathError::report`, `text`,
    `failure`), matched against `webpki_error`
    (`engine/src/trust/webpki_path.rs`), which writes the same words from
    webpki 0.103.16's errors alone, but for a listed purpose, whose `hex`
    its error cannot give and whose `oid` it gives as its decoder reads the
    octets (below) (`error.rs`; `verify_cert.rs`,
    `OidDecoder`, whose arcs it undoes: webpki shifts an arc eight bits per
    octet, not seven, and holds eight octets' arcs, so a purpose its decoder
    reads is an `oid` read to 56 bits, with a dropped open arc and a padded
    one). rssig's own three failures, `empty_name_constraints` (PATH-023),
    `missing_authority_key_identifier` and `missing_subject_key_identifier`
    (PATH-039), have no webpki error to match:
    their words, code, stage and details are pinned by
    `rssigs_own_failures_are_reported_in_words`.
  - Written choice (LIMIT-T053): an extKeyUsage may list tens of thousands of
    purposes and an OID may be as long as its certificate, and under
    `--signatures any` a result keeps such an error for each signature it sets
    aside. 16 is what CRL-065 lists of a CRL's entries, and 64 octets hold any
    registered purpose; both are rssig's own. The verdict reads every purpose. webpki's
    report is cut alike (`webpki_path.rs`), and a purpose over 64 octets, whose
    octets its error does not hold, is taken from it and not compared
    (`a_long_purpose_is_taken_from_webpkis_report_and_its_neighbours_are_not`).
  - Written choice (PATH-T044): webpki's decoder drops an arc left open at
    the end, ignores a leading 0x80 octet and keeps an arc's low 56 bits, so
    reading a purpose as it does showed octets that are no OID (`2b 06 01 05
    05 07 03 03 81`) as a valid one, the very purpose the message said was
    missing. rssig reports a purpose's `oid` only when its octets are one
    (an arc of up to 128 bits, exactly), always with the octets as `hex`, as
    an AlgorithmIdentifier is (ALG-T006); an absent `oid` is left out, never
    `null`. webpki's error holds only the arcs it decoded, so the path
    differential predicts its report from rssig's
    (`PredictedDifference::MalformedExtKeyUsagePurpose`): each purpose
    written as webpki's decoder reads its octets (`purpose_oid`), with no
    `hex`, and the message to match; any other difference still panics.
  - Written choice (LIB-T021): before it the message was webpki's error
    printed with `Debug` (`CertExpired { time: UnixTime(..), .. }`,
    `UnsupportedSignatureAlgorithmContext(..)`, with the OID arcs as webpki
    prints them), which a user read as an internal type. The words, the
    `failure` names and the OIDs as values are rssig's; `details.failure` is
    a new key because `details.reason` already names rssig's own check
    rejections (PATH-006, PATH-013), which the builder's failures are not.
    Codes and stages are unchanged. The supported algorithms webpki's
    `UnsupportedSignatureAlgorithmContext` lists are not reported: both
    builders are given the same list.
- **Unit tests:** `each_report_says_the_failure_in_words`,
  `rssigs_own_failures_are_reported_in_words` (the two failures webpki has
  no error for),
  `an_algorithm_is_reported_by_its_oid_and_octets`,
  `each_failure_is_reported_as_webpki_reports_its_error`,
  `the_oid_of_a_report_is_the_value_webpki_decoded`,
  `an_arc_past_eight_octets_reads_as_webpki_holds_it`,
  `a_purpose_that_is_no_oid_is_reported_by_its_octets` in
  `engine/src/trust/rssig_path/tests.rs`; `a_builder_that_reports_another_reason_differs`,
  `a_malformed_purpose_is_predicted_as_webpki_decodes_it`,
  `an_oid_that_is_not_the_exact_reading_of_its_octets_is_not_predicted`,
  `a_report_whose_message_does_not_list_its_purposes_is_not_predicted`
  in `engine/src/trust/differential/tests.rs`; `bad_path_ca_eku_open_arc` in
  `tests/cli/certificate_paths.rs` and the case of its fixture
  (`bad-path-ca-eku-open-arc.exe`, the narrow change of
  `good-path-ca-good-eku.exe`).

### PATH-030: A path rejected for its policies names the rule

A search whose decisive failure (PATH-025) is a path rejected for its
policies (PATH-027, PATH-029) is reported as `certificate_chain_invalid` at
`certificate_chain` with `details.reason`:

- `no_valid_policy`, message `certificate policies: the path's policy
  constraints leave no valid policy where one is required`;
- `any_policy_mapped`, message `certificate policies: a policyMappings maps
  anyPolicy`, with `details.extension` `2.5.29.33` and
  `details.certificate_sha256` the certificate that carries the mapping;
- `policy_tree_limit`, message `certificate policies: the policy tree exceeds
  1000 nodes or its search's 100000 steps`; also for a CRL signer's own path,
  whatever the signer's search found (LIMIT-011).

As in every error a failed path search reports but the signing-time and
fractional-expiry ones (TIME-013), `details.certificate` names the signer
and `required_eku` (with `lifetime_signing` and `signing_time` where they apply)
is present. The rejection is logged at debug level.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written argument: a typed `details.reason`, as PATH-013 and PATH-006
    give, so a consumer can tell the policy rules apart without reading the
    message; the certificate is named where one extension decides.

### PATH-031: A certificate report holds the bytes the certificate was decoded from

A certificate object's DER (`x509::Certificate::der`), a certificate
report's `der_hex` (`inspect::certificate`), the `der` of a `parse`
result's certificate choice, the `pem` of
`--include certificates`, and the `sha256` computed from them, are the
bytes the certificate was decoded from: the embedded certificate as the file
holds it (the signer, a certificate a signature carries, a path's
intermediate, a `parse`
certificate choice) or the configured
root's file as given (a path's root). They are never the decoded certificate
encoded again (`cert.to_der()`). The two differ only for a certificate that
decodes and does not re-encode to itself, such as one that writes out a
DEFAULT value DER leaves out (an extension's `critical FALSE`, X.690 section
11.5): its object and its report show the encoding the input has and the fingerprint of
those bytes, the one a tool that hashes the certificate taken from the file
computes. The decoded fields do not depend on it. Where the file holds one
certificate twice, written two ways (they decode and re-encode alike), the
signer is the smaller encoding, whichever comes first (CMS-004), and an
intermediate is the first copy in the file: the builder reads the copies that
re-encode alike as one candidate, as the file holds it (PATH-032).

This holds of every certificate that was decoded from the input, and so
of every name an error or a result gives it. The `certificate_sha256` of
PATH-006, PATH-007, PATH-013, PATH-014, PATH-028, PATH-030, PATH-035 and PATH-050's
errors and of CRL-054's `invalid_key_usage` (a path certificate, the signer or
a configured root) is the SHA-256 of those bytes (PATH-T030), so it is
the `sha256` an error names that certificate by (`details.certificate`,
PATH-042), the one `path` names it by in a verification that passes, and that of
the certificate's bytes as the file holds them, which
`VerificationError::certificate` gives. The evidence of a certificate's
CRLs holds the bytes it was decoded from (CRL-T109), so the
`sha256` of a revocation error's `affected_certificate`, the `certificate_sha256` of a
CRL retrieval failure or artifact and of the warnings `decided_without_next_update`
and `revoked_after_signing`, and the `certificates_without_crl`,
`certificates_with_expired_crl` and `certificates_with_replaceable_crl` lists
are the `path`'s (a warning with a `crl_signer_sha256` names by the same bytes a
certificate that need not be on it, CRL-069), and a `CrlSource` is asked about those bytes
(`CrlRequest::certificate`). Which CRL applies, and every revocation verdict,
are decided on the decoded certificate and do not depend on its encoding. One
thing still reads a certificate by its re-encoding, which equals the input for
every certificate that round-trips:

- an AppX bundle member binds to its bundle by the signing certificate's
  re-encoding (POLICY-002), so one certificate written two ways on the two
  sides still binds (in practice in integrity-only verification: PATH-032
  verifies each copy over its own bytes).

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - [Raw DER](compatibility.md#raw-der): a member that carries an encoding
    holds the exact original bytes, never re-encoded.
  - Written argument: a fingerprint a consumer cannot match against the
    certificate in the file, or a DER it cannot find in it, names no input.
    x509-cert's decoder accepts an explicit `critical FALSE` and its encoder
    drops it, so the report could not show what the file holds without
    keeping the input bytes.
- **Note:** The fixtures chain-verify because their issuers signed the bytes
  the file holds (PATH-032).
- **Unit tests:** `a_certificate_report_holds_the_bytes_the_certificate_was_decoded_from`
  and `a_signer_held_twice_reports_the_smaller_encoding_whichever_comes_first`
  (`tests/cli/certificate_paths.rs`), `one_certificate_written_two_ways_binds_alike`
  (`engine/src/verify/appx.rs`),
  `the_order_of_two_encodings_of_the_signer_does_not_change_the_reported_one`
  (`engine/src/tests/noncanonical_certificates.rs`) and
  `of_copies_that_re_encode_alike_only_the_first_is_a_candidate` and
  `an_intermediate_is_found_by_the_bytes_the_builder_read_and_reported_from_them`
  (`engine/src/trust/path_check/tests/reported_from_input_bytes.rs`); for revocation results (CRL-T109)
  `revocation_evidence_holds_the_bytes_the_certificate_was_decoded_from`
  (`engine/src/trust/path_check/tests/reported_from_input_bytes.rs`) and
  `crl_fetch_names_and_asks_about_a_certificate_by_the_bytes_it_was_given_in`
  (`tests/cli/crl_fetch.rs`), and `the_issuer_a_source_is_asked_about_is_the_decoded_name_encoded`
  (`engine/src/retrieval.rs`: the issuer name a source is asked about stays the
  decoded name encoded); for the path errors (PATH-T030)
  `an_extension_defect_names_the_certificate_by_the_bytes_it_was_given_in`
  (`tests/cli/certificate_paths.rs`) and, for CRL-054,
  `a_root_whose_key_usage_does_not_decode_is_named_by_the_bytes_it_was_given_in`
  (`tests/cli/crl_applicability.rs`).

### PATH-033: A certificate or CRL is read only when every OID in it is a DER OID, and each is written from its octets

A certificate or CRL that rssig decodes (an embedded certificate, a
configured root, a supplied or fetched CRL, the certificate of a `parse` choice,
or one a caller gives `x509::Certificate::from_der` or `x509::Crl::from_der`)
is read only when each OID that
its decoder (`engine/src/x509_model.rs`) reads in it is a DER OID (X.690 8.19): the octets are not empty, the
last ends an arc and no arc starts with a padding 0x80 octet (`exact_oid`,
`engine/src/oid.rs`). Those are the OIDs of its AlgorithmIdentifiers (the
tbsCertificate's or tbsCertList's `signature`, a subjectPublicKeyInfo's
algorithm and the outer `signatureAlgorithm`), of the attribute types of its
issuer and subject names, and of its extension ids, a CRL entry's too. The
OIDs inside a parameter, a name value or an extension's value are not read
here: each is judged where it is used (ALG-T007, PATH-T044, PATH-013,
PATH-028).

An OID in an extension's value, a TSTInfo `tsa` name or an ESSCertID's issuer
(an extKeyUsage purpose, a name's attribute type, an otherName's type-id or a
registeredID) is read at any length there too
(`engine/src/x509_model/extensions.rs`), and refused where a certificate's own
is, but for a padded one that const-oid holds: it stays read, and is no other
OID, since refusing a CRL's key identifier or its signer's extension for it
could hide a revocation. An issuerAltName and a CRL's issuingDistributionPoint with an OID const-oid refuses
are read by CRL-010's own reader instead. Of these a report prints an
extKeyUsage purpose, which the report
checks itself: a purpose that is no DER OID (`2b 06 01 05 05 07 03 80 08`,
timeStamping with a padded arc) makes the extension one the report cannot
decode (PATH-015, `malformed_extension`, no `extended_key_usage`), and the path
is judged by the purposes' octets as before; a configured root with such an
extension fails the path that ends at it (PATH-013).

x509-cert, whose fields and decoders the engine otherwise uses, holds an OID as
const-oid 0.9.6 does, which fails three ways:

- It keeps a padded arc (`2a 80 01`) and prints it as the OID without the
  padding, 1.2.1.
- It keeps a valid arc of 2^32 or more that fits five octets and prints it cut
  to 32 bits (`2a 90 80 80 80 00`, 1.2.4294967296, as 1.2.0).
- It refuses the whole certificate or CRL for a valid DER OID of fewer than
  three or more than 39 content octets, a first sub-identifier of 120 or more
  (`88 37 01`, 2.999.1), an arc of six or more octets and an arc of five octets
  whose last is 0x10 or more (4294967295, `8f ff ff ff 7f`).

So the engine holds these OIDs by their octets, at any length (`x509_model::Oid`).
An OID that is no DER OID, or that has an arc of 2^128 or more, which no report
can write, is refused: an embedded certificate is `malformed_cms` at `cms`
(`invalid embedded certificate: malformed OID at DER byte N`; `parse` the same), a configured
root or CRL is a configuration error, exit 2 (`invalid root encoding` or
`invalid CRL encoding in trust input entry N: malformed OID at DER byte N`). Every other one is
read, and is only the OID its octets write (`oid::dotted`): in each `oid` and
name of a report or an object, and wherever one is compared (a lookup of an
extension, an algorithm, an AppX Publisher's attribute). An OID const-oid
printed as commonName (2.5.4.4294967299) is not commonName, and a padded
keyUsage is no second keyUsage, which answers PATH-T015.

Reading such an OID gives it no meaning. A critical extension with one is an
unknown critical extension (PATH-006), a repeated one a repeat (PATH-014,
CRL-060), and a key or signature of such an algorithm verifies nothing.

- **Status:** Decided
- **Decided by:** references agree on the padded arc (OpenSSL and Bouncy Castle
  below); owner, 2026-12-10 (Claude conversation, relayed by the parent session,
  ALG-T008, PR #238): read any valid DER OID in a certificate or CRL exactly (any length,
  arcs of 2^32 and more up to the 128-bit reader limit, a first sub-identifier of
  120 or more), as OpenSSL and Bouncy Castle do and as for the TSTInfo policy
  (TSA-005) and the CMS envelope (CMS-016); refuse only a non-minimal encoding.
  The ones x509-cert refuses were a move from reject to accept (ALG-T009);
  owner, PR #580 (2027-01-01, in the Claude conversation, "Merge, then ALG-T018
  (Recommended)"): the same in a certificate's extensions, a CRL's key
  identifier, a purpose and a timestamp's names, from reject to accept too.
- **Pins:** acceptance
- **Sources:**
  - X.690 8.19.2: the first octet of a subidentifier is never 0x80;
    RFC 5280 section 4.1: a certificate is DER.
  - Both references refuse a padded arc in any OID of a certificate or CRL, as
    they do everywhere (TSA-005 records the checks): OpenSSL
    `ossl_c2i_ASN1_OBJECT` (`crypto/asn1/a_object.c:246`, a subidentifier that
    starts with 0x80 at `:289`) and Bouncy Castle
    `ASN1RelativeOID.isValidContents` (`ASN1RelativeOID.java:364-383`). Both
    read an arc of 2^32 or more exactly, as rssig does here.
  - Written argument: one boundary, `oid::certificate_from_der` and
    `oid::crl_from_der`, so that no certificate or CRL is decoded without the
    check; a source scan pins that nothing else decodes one. Its types, and
    those of an extension's names, purposes and key identifier, differ
    from x509-cert's in the OID, and its own in an RDN that repeats an attribute
    (PATH-048), so that no other reading moves.
- **Note:** A name with a padded OID in an extension is compared as any other. The path
  differential and the CRL differential see only what the boundary admits (a
  root is checked by it before webpki reads it). A retrieved CRL body refused
  for its OID is not loaded, and leaves the status of the issuer it claims
  unknown unless a newer usable CRL that the issuer's key on the path signed
  decides (CRL-061).
- **Unit tests:**
  `a_certificate_oid_is_read_exactly_or_refused_at_every_position`,
  `a_crl_oid_is_read_exactly_or_refused_at_every_position`,
  `an_oid_in_an_extensions_value_is_read_exactly_at_every_position`,
  `a_scope_or_an_issuer_alternative_name_with_such_an_oid_is_read_as_written_alone`,
  `a_repeat_of_an_oid_const_oid_refuses_is_read` (an attribute; an
  extension in `a_repeat_of_any_extension_is_found_and_reported_first`,
  `engine/src/trust/extensions/tests.rs`),
  `every_fixture_certificate_and_crl_that_decodes_is_read_except_the_padded_ones`,
  `a_certificate_or_crl_is_decoded_only_through_the_oid_check`
  (`engine/src/tests/certificate_oids.rs`), `good_path_ca_eku_padded_purpose`,
  `good_path_ca_extension_oid_wide_arc` and `good_path_leaf_name_oid_wide_arc`
  (`tests/cli/certificate_paths.rs`),
  `a_wide_arc_attribute_type_is_not_the_common_name_const_oid_prints`
  (`engine/src/appx.rs`),
  `a_name_of_an_extension_with_a_padded_oid_is_compared_by_its_prepared_form`
  (`engine/src/trust/names.rs`),
  `a_point_named_with_a_padded_oid_in_another_case_is_the_same_point`
  (`engine/src/trust/revocation/tests.rs`), and `the_model_reads_what_x509_cert_reads`
  (`engine/src/x509_model/tests.rs`).

### PATH-034: A name with a UniversalString is read as UCS-4 text and written as it was read

A certificate's issuer or subject, a CRL's issuer, a TSTInfo `tsa` name, an
ESSCertID's issuer and the names of an extension may write an attribute value as a UniversalString, in an
RDN of any number of attributes, and an ediPartyName its text (tag 0x1C, X.680 clause 41: UCS-4, four octets a character, big endian). RFC
5280 section 7.1 makes support for it optional; rssig supports it as OpenSSL
does, in one boundary (`engine/src/universal_string.rs`):

- It decodes: x509-cert (`der` 0.7) has no tag for it, so before each decode
  the one identifier octet of such a value is re-tagged, in place, as a
  primitive PRIVATE 28 (0xDC), which `der` holds as any value of that class.
  Lengths and contents do not move. Every route that writes a name or a whole
  certificate or CRL back to bytes (`name_der`, `certificate_der`, `crl_der`)
  puts the 0x1C back, so the bytes rssig compares, hashes and reports are the
  bytes the file holds; a source scan
  (`a_name_is_decoded_and_encoded_only_through_the_universal_string_boundary`)
  pins that no other production code decodes a name with x509-cert, or writes
  an `issuer`, a `subject`, a CRL or a certificate back with it, in the
  spellings the code has. The names of the four extensions below are never
  written back: whether the value decodes is asked of such a copy (`judged_copy`,
  `engine/src/set_order.rs`), and what a name matches, excludes or points to is
  read from the file's octets.
- It reads as text where rssig compares names as text: a CRL's issuer against
  a certificate's (CRL-041) and a TSTInfo `tsa` directoryName against the TSA
  certificate's subject (TSA-006) take the UCS-4 text, and an RDN that holds one
  compares with the other name's RDN as OpenSSL's `asn1_string_canon` makes
  names comparable (`x_name.c:403-480`): the text of both sides, whatever their
  string type CRL-041 reads as text (a value it compares by its exact bytes, such
  as a PrintableString outside its character set, still does, where OpenSSL
  reads it as Latin-1: `a_malformed_narrow_string_facing_a_universal_string_compares_by_its_bytes`),
  folded for ASCII case and ASCII white space only, which the
  owner's answer named. So a UniversalString matches a UTF8String of the same
  text, and not one that differs in the case of a non-ASCII letter or in a
  non-ASCII space, whichever side holds the UniversalString. Every other RDN
  folds the same way since CRL-T127 (owner, 2026-12-15, PR #293), so the
  comparison is the same whatever string types two names hold, and
  transitive; before it CRL-041 folded Unicode in every other RDN. A name as
  a report or a reader of an object gives it (`DistinguishedName`)
  names the attribute
  `asn1_tag: universal_string`, writes its text as `value` and the content
  octets as `raw_value_hex` (in a `parse` report only when asked, INSPECT-008), and the name's `display` writes the value under
  its own tag (`2.5.4.3=#1c...`).
- It refuses what OpenSSL refuses: a value whose length is no multiple of four
  (`ASN1_R_UNIVERSALSTRING_IS_WRONG_LENGTH`), or that holds a surrogate or a
  value above U+10FFFF, which is no Unicode scalar value (OpenSSL's
  canonicalisation of the name fails and with it the decode). Such a value is
  left under 0x1C and x509-cert refuses the whole certificate or CRL as it did
  for every UniversalString before: an embedded certificate is `malformed_cms`
  at `cms` (`invalid embedded certificate: unknown/unsupported ASN.1 DER tag:
  0x1c at DER byte N`), a configured root or supplied CRL a configuration
  error, exit 2.
- It refuses a name value written under PRIVATE 28 itself (0xDC), the tag a
  UniversalString is read under, so that tag never means two things:
  `unknown/unsupported ASN.1 DER tag: 0xdc`. rssig read such a value before as
  an unfamiliar string; this rejects more than before, as OpenSSL rejects a
  name value of any class but universal (`ASN1_R_MSTRING_NOT_UNIVERSAL`,
  `crypto/asn1/tasn_dec.c:268-271`). The agent's call, decided without asking
  (AGENTS.md, "Ask the owner first", 2026-12-10), so it may change without the
  owner; the owner's decision is the rest of this entry.
- In an RDN of several attributes the placeholder tag can move the value past
  another of its type, as `der` sorts them, so the attributes are put in order
  again once its own tag is back, and a report lists them in that order
  (`a_universal_string_in_a_multi_valued_rdn_is_read_and_written_back`).
- A name that holds a value under 0xDC does not decode as a name, so where
  rssig compares names (CRL-041, TSA-006; an authorityKeyIdentifier's
  authorityCertIssuer too) it compares by its own bytes only
  (`a_name_with_a_placeholder_tag_value_compares_by_its_bytes`), where its
  other attributes compared as text before: two TSTInfo names that differ in
  such an attribute's text, which matched, no longer do (OpenSSL refuses such a
  name value outright). A TSTInfo
  `tsa` directoryName is only judged well formed and compared from its own
  bytes, so a value under 0xDC there does not refuse it, as before
  (`a_general_name_with_the_placeholder_tag_still_decodes`).

In an extension (subjectAltName, nameConstraints, authorityKeyIdentifier or
cRLDistributionPoints) a UniversalString that is no Unicode text, or that
stands beside a name value under 0xDC, leaves the value undecoded (PATH-013).
The names of a CRL's issuingDistributionPoint and a certificate's issuerAltName
are read by CRL-010's reader, and those of a CRL entry's certificateIssuer by
CRL-016's.

What it leaves as it was: the AppX Publisher check does not read a UniversalString
subject as text: it is keyed by its tag and bytes, as any value that check has
no text for (APPX-T008 decides what that key becomes).

- **Status:** Decided
- **Decided by:** owner, 2026-12-10 (Claude conversation, relayed by the
  parent session, PATH-T006, "1 A": read the UniversalString name and compare
  it as OpenSSL 3a3f1356 does, PR #249); an RDN of several attributes and the
  names of extensions, owner, 2027-01-01 (Claude conversation, PATH-T050, PR
  #596, "Shared RDNs and extensions"); a CRL point named relative to its CRL's
  issuer, and an ediPartyName of a `tsa` field or an ESSCertID's issuer, owner,
  the same day (PATH-T050, PR #596, "Read all three"); the PRIVATE 28 refusal is the agent's,
  told with the PR.
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 7.1 ([rfc/rfc5280.txt](rfc/rfc5280.txt)): "Implementations
    may encounter certificates and CRLs with names encoded using
    TeletexString, BMPString, or UniversalString, but support for these is
    OPTIONAL." RFC 4518 section 2.1 ([rfc/rfc4518.txt](rfc/rfc4518.txt)):
    UniversalString values "need not be transcoded as they are Unicode-based
    strings". X.680 clause 41 (UniversalString, four octets a character).
  - OpenSSL 3a3f1356 reads it as text: `crypto/x509/x_name.c:26-60` decodes
    each value as `ASN1_PRINTABLE`, whose set holds `B_ASN1_UNIVERSALSTRING`
    (`include/openssl/asn1.h.in:498`); `crypto/asn1/tasn_dec.c:957-959` refuses
    a length that is not a multiple of four; `x_name.c:398-401`
    (`ASN1_MASK_CANON`) and `x_name.c:403-418` (`asn1_string_canon`) convert
    the value to UTF-8 (`ASN1_STRING_to_UTF8`, `crypto/asn1/a_strex.c:630-653`,
    through `ASN1_mbstring_copy`), where `crypto/asn1/a_mbstr.c:128-130` and `:328-368`
    (`ASN1_mbstring_ncopy` runs `type_str`, whose `is_unicode_valid` check at
    `:363` refuses a value that is not a Unicode scalar value with
    `ASN1_R_ILLEGAL_CHARACTERS`), and `x_name.c:195` fails the decode when the
    conversion does.
  - Bouncy Castle e03fee0b decodes it and never as text:
    `ASN1UniversalString.getString` (`ASN1UniversalString.java:88-103`) returns
    `#1C` and the hex of the encoding, which `IETFUtils.canonicalize`
    (`IETFUtils.java:564-601`) lower-cases, so two names match only when their
    values are byte for byte equal, and never a UTF8String of the same text; it
    has no length check. The references differ; the owner chose OpenSSL's.
  - Written argument: one boundary, so that a UniversalString is read in every
    place a name is, and the bytes that leave it are the bytes that came in;
    the placeholder changes one octet, so no offset, length or signature moves.
- **Unit tests:** `a_ucs4_value_reads_as_text`,
  `a_name_with_a_universal_string_decodes_and_encodes_as_it_was_written`,
  `a_malformed_universal_string_is_left_for_x509_cert_to_refuse`,
  `a_universal_string_in_a_multi_valued_rdn_is_read_and_written_back`,
  `a_name_of_many_rdns_is_walked_to_its_last_value`,
  `the_placeholder_tag_in_a_name_is_refused` and
  `an_extension_name_with_a_universal_string_is_judged_to_decode`
  (`engine/src/universal_string.rs`),
  `a_universal_string_in_the_subject_alt_name_is_searched`
  (`engine/src/tests/timestamp_structure.rs`),
  `what_is_kept_of_a_certificates_points_answers_as_a_fresh_reading_does`,
  `a_relative_name_of_a_universal_string_is_matched_by_its_text`
  (`engine/src/trust/listed_points/tests.rs`),
  `a_certificate_or_crl_with_a_universal_string_is_written_back_as_it_was_read`
  (`engine/src/tests/universal_names.rs`),
  `a_universal_string_subject_is_keyed_by_its_own_tag_not_the_placeholder`
  (`engine/src/appx.rs`), `a_universal_string_name_is_reported_under_its_own_tag`
  (`tests/cli/certificate_paths.rs`),
  `parsing_a_universal_string_name_keeps_it_as_the_file_has_it`
  (`engine/tests/parse.rs`),
  `a_universal_string_name_matches_a_utf8_string_name_of_the_same_text`,
  `a_malformed_narrow_string_facing_a_universal_string_compares_by_its_bytes`
  (`engine/src/trust/names.rs`), and
  `a_name_is_decoded_and_encoded_only_through_the_universal_string_boundary`
  (`engine/src/tests/certificate_oids.rs`);
  the placeholder is refused in a certificate of any number of fields, which
  one of over 16,384 passed until PATH-041 refused it for them:
  `a_certificate_of_many_fields_hides_no_name`
  (`engine/src/tests/certificate_limits.rs`).
- **Note:** A chain written with UniversalStrings is found under a root
  that spells the names another way (UTF8String, say) by the path's name
  comparison (PATH-037), as OpenSSL chains them (PATH-037's case of such a
  chain verifies).

### PATH-035: A search left with an unknown issuer reports a candidate path that lacked keyCertSign

When rssig's check rejected any candidate path of a search because a CA
certificate on it lacks keyCertSign (PATH-008), and the failure the search
kept (PATH-025) is an unknown issuer, the search is reported as
`invalid_key_usage` at `certificate_chain` with the message `intermediate
certificate KeyUsage lacks keyCertSign`, whichever path the unknown issuer
stands for: the rejected path itself, since a missing keyCertSign ranks as
an unknown issuer, or an issuer the search followed to no configured root,
tried before or after that path. Whether a path lacked keyCertSign is asked
of every candidate path rssig's check rejected, wherever it stands among
them, not of the one whose failure was kept. The report is of the first such
path: `details.certificate_sha256` names its CA that lacks keyCertSign, the
nearest to the signer, beside the signer in `details.certificate`, and there
is no `details.failure`. The rule replaces only an unknown
issuer: a failure the path builder ranks above one, on any path, is reported
instead (PATH-025), and so is a search limit, which ranks with it, and,
before the first request, the failure of a path passed over for its root
(PATH-013). Both outcomes reject; that a CA without keyCertSign rejects the path is PATH-008.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - rssig's `path_error` (`engine/src/trust/path_check.rs`, `lacks_cert_sign`), which
    reads `SearchFailure::rejections` (every path rssig's check rejected, in
    the order tried) and `Decisive::UnknownIssuer`
    (`engine/src/trust/path.rs`); the missing keyCertSign ranks as an
    unknown issuer in rssig's path builder (`ranked` in
    `rssig_path/mod.rs`) as in the test-only webpki adapter it was matched
    against (`ranked` in `webpki_path.rs`), so either builder leaves the
    search with `Decisive::UnknownIssuer`.
  - Kept as a decision in the PR #43 reviews and recorded in TIME-T002
    (PR #96), where the rule had been rssig's since PATH-T001 (PR #40).
  - Written argument: both outcomes reject; a missing keyCertSign is a
    defect the search found on a path that reached a configured root, which
    says more than an unknown issuer on a path that reached none. Were the
    first tried of the two to decide, the code would depend on the order the
    certificates are embedded in.
- **Unit tests:** `a_missing_key_cert_sign_on_any_rejected_path_replaces_an_unknown_issuer`
  in `engine/src/trust/revocation/tests.rs` (`path_error`: the rejection before or after
  another, the CA named of two such paths, the report's details, and the
  builder's report when no rejection lacked keyCertSign, the search kept
  another failure or a search limit decided);
  `the_ca_nearest_the_signer_without_key_cert_sign_is_named` in
  `engine/src/trust/path_check/tests/missing_key_cert_sign.rs`;
  `webpki_errors_read_back_as_the_seam_failure` in
  `engine/src/trust/webpki_path.rs` and
  `every_candidate_is_offered_in_order_until_one_passes` in
  `engine/src/trust/rssig_path/tests.rs` (the rejection leaves
  `Decisive::UnknownIssuer`);
  `path_without_key_cert_sign_beside_an_unknown_issuer_is_invalid_key_usage`
  in `tests/cli/certificate_paths.rs` (fixture
  `crl-path-cross-no-cert-sign.exe` with only the other root configured, the
  narrow change of `good-path-cross-first.exe`, which verifies there, and
  `bad-path-cross-no-cert-sign-last.exe`, its certificates in the other
  order).

### PATH-042: An error names a certificate by its subject and SHA-256

An error's `details` names a certificate as `{"sha256", "subject"}` and holds
nothing else of it: in `details.certificate`, in a revocation error's
`details.affected_certificate`, and in each element of
`certificates_without_crl`, `certificates_with_expired_crl` and
`certificates_with_replaceable_crl`. `sha256` is of the bytes the certificate was
decoded from (PATH-031), and `subject` is the text a certificate report gives as
`subject.display` (PATH-033). A subject whose Name is over 1,024 octets of DER is
left out, and `subject_length` gives those octets in its place, as CRL-065 does
with a CRL's `issuer`; a subject of 1,024 octets is written. The text is never
cut in the middle: a part of a name can read as another name. `sha256`
is always there, and tells two certificates of one subject apart.

`certificate` is the signer whose path failed, or the one certificate of it the
failure is about, and `affected_certificate` the one on the path that is
revoked or whose CRL failed: the signer again, or a CA of its path.

A certificate's other fields are not the error's: `rssig parse` prints them for
the files it reads, and a library caller takes the `x509::Certificate` from
`VerificationError::certificate`, `affected_certificate` or the accessor of a list's
name; `affected_certificate` gives that of an `unusable_crl` too. An error read back
from JSON holds none. The failure of one path search lists at most 100
certificates beside those two, as each listed one had its signature checked
and a search makes at most 100 signature checks (LIMIT-001); an RDP file's may merge the
lists of three searches. A date the error is about is a
detail of its own (`not_before`, `not_after`, TIME-013).

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL 3a3f1356 gives a caller the certificate itself, not a copy of its
    fields (`X509_STORE_CTX_get_current_cert`, crypto/x509/x509_vfy.c:2961), and
    its commands name it by its subject (apps/lib/s_cb.c:53-67,
    apps/verify.c:333-338).
  - Bouncy Castle e03fee0b throws an exception that holds the path and the index of
    the certificate in it
    (prov/src/main/java/org/bouncycastle/jce/provider/PKIXCertPathValidatorSpi.java:332).
  - Written argument: under `--signatures any` a result keeps an error for each
    signature it sets aside, and a certificate's whole report as JSON values took
    up to 139 times the certificate's octets
    ([the bound](verification-budgets.md#what-a-verification-whose-signatures-fail-holds)). The 1,024 octets are
    rssig's own, as neither reference cuts a subject: RFC 5280's upper bounds on
    the usual attributes are 64 to 128 characters.
- **Unit tests:** `a_failure_names_its_certificates_and_builds_no_report` and
  `what_a_failure_writes_does_not_grow_with_its_certificates` and
  `a_revocation_failure_gives_the_affected_certificate_beside_the_signer`
  (`engine/src/tests/failure_certificates.rs`).
- **Note:** a result names a certificate by this rule too, the cut
  included: a verified signature's `signer`, its timestamp's `signer`, and
  each element of a `path`, whose cases pin the cut on each side ([CLI-013](cli.md#cli-013-a-signature-and-a-timestamp-name-their-signer-and-each-certificate-of-their-path)). It holds none whole unless
  asked: `--include certificates` writes them as `pem`, the certificates
  named by the error of a signature that `--signatures any` set aside among
  them (CLI-014), and in the library
  the result's objects give them (`VerifiedSignature::signer`,
  `CertificatePath::certificates`).

### PATH-037: An issuer is found by its name as OpenSSL compares names

rssig's path builder takes a configured root or a candidate as the issuer of
a certificate when its subject and the certificate's issuer are the same name
as OpenSSL's `X509_NAME_cmp` compares names, not only when they are the same
bytes: the same RDNs in the same order, an RDN's attributes as a multiset (so a
SET OF written out of DER order matches the same name sorted: PATH-T048), the
same attribute types, and each value of a string type rssig reads as text
(CRL-041's list: PrintableString, UTF8String, BMPString, UniversalString,
TeletexString as Latin-1, IA5String) compared as that text
with leading and trailing ASCII white space removed, inner runs of it written
as one space, and ASCII letters lower-cased; any other byte is compared as it
is, so `Zoë` and `ZOË` are two names. Any other value, and a malformed one
(a PrintableString or IA5String outside its character set),
compares by its exact bytes. A name holding a VisibleString refuses its
certificate before any comparison (PATH-051), and so does one holding a BMPString or UTF8String that is
no Unicode text (an odd length, a surrogate unit, bytes that are not UTF-8),
which OpenSSL refuses to read (PATH-040), so every name the builder compares decodes.
The same comparison decides, on the path:

- the loop check: a candidate with the same key and the same name, so
  compared, as a certificate already on the path is not tried;
- whether a name is within a directoryName constraint (PATH-022);
- whether a certificate is self-issued, for the path length and name
  constraints (PATH-004, PATH-005) and for policy processing (RFC 5280
  section 6.1.4 (h) to (j); PATH-027), as OpenSSL decides `EXFLAG_SI`, on the
  names re-encoded, which gives the verdict the file's names give: every name
  of a certificate that decodes is compared by its prepared form (its values
  as text where CRL-041 reads text, by their exact bytes otherwise), never by
  its whole bytes, whatever order its SET OF is written in (PATH-040;
  `every_certificate_name_compares_alike_as_written_and_re_encoded` in
  `engine/src/tests/issuer_names.rs` fails if that stops holding);
- which embedded certificates can steer an RDP signer's path
  (`usage_steers_the_path`, LIMIT-T007), which must find every certificate
  the builder could take.

A name found this way is still only a candidate: its signature must verify
under the found key (PATH-002), so a name alone never makes a certificate an
issuer. A certificate object, and a report of one, keep every name as the
file writes it (PATH-031).

Before this entry the builder required the same bytes, as webpki 0.103.16
does, so a valid path whose names differ only in case, white space or string
type, or in the order of a SET OF, was `untrusted_root`. NIST PKITS 4.3.3,
4.3.4 (white space), 4.3.5, 4.3.11 (case) and 4.3.10 (PrintableString to
UTF8String) are now accepted, as PKITS expects
([PKITS triage](pkits.md)).

- **Status:** Decided
- **Decided by:** owner, PR #277 (2026-12-15, Claude conversation,
  PATH-T040 and PATH-T048, option B): find an issuer by OpenSSL's name comparison, ASCII
  case and ASCII white space folded only, everywhere on the path; owner,
  2026-12-15 (CRL-T127, "1 A", PR #293): CRL-041 and TSA-006 compare names
  the same way, with the same code (`CanonicalName`); owner, PR #319
  (2026-12-16, PATH-T057, "1 A"): a name holding a value that is no Unicode
  text refuses its certificate (PATH-040) rather than matching only its own
  bytes. The
  question named the places the path compares names (roots, intermediates,
  the loop check and the self-issued test of policy processing), and the
  answer applies OpenSSL's rule to each. The RDP check following the same
  comparison is the agent's (AGENTS.md, "Ask the owner first"), needed so that
  it finds every certificate the builder could take.
- **Pins:** acceptance
- **Sources:**
  - RFC 5280 section 6.1.3 (a)(4) ([rfc/rfc5280.txt](rfc/rfc5280.txt)): "The
    certificate issuer name is the working_issuer_name", and section 7.1:
    "Conforming implementations MUST use the LDAP StringPrep profile
    (including insignificant space handling), as specified in [RFC4518], as
    the basis for comparison of distinguished name attributes encoded in
    either PrintableString or UTF8String." rssig applies less than RFC 4518
    (no Unicode case folding or normalization), as OpenSSL and Bouncy Castle
    do, so it is stricter than the RFC there.
  - OpenSSL 3a3f1356: `crypto/x509/x509_vfy.c:424-460`
    (`get0_best_issuer_sk`) and `:505-507` (`check_issued`) take an issuer by
    `ossl_x509_likely_issued`, which compares the names with `X509_NAME_cmp`
    (`crypto/x509/v3_purp.c:1291-1294`); `crypto/x509/x509_cmp.c:293-326`
    compares their canonical encodings octet for octet; `crypto/x509/x_name.c:316-401`
    (`x509_name_canon`) makes it, each value of `ASN1_MASK_CANON` converted to
    UTF-8 and folded by `asn1_string_canon` (`x_name.c:403-480`: leading and
    trailing `ossl_isspace` removed, inner runs written as one space, ASCII
    lower-cased, any byte with its high bit set copied as it is), and each SET
    OF sorted as DER sorts it (`crypto/asn1/tasn_enc.c:405-460`, `qsort` at
    `:453`). `v3_purp.c:780` sets `EXFLAG_SI` by the same comparison.
  - Bouncy Castle e03fee0b:
    `RFC3280CertPathUtilities.java:1317-1321` chains names with
    `X500Name.equals`, which compares the DER, each SET sorted
    (`X500Name.java:265-290`, `ASN1Set.java:396-426`), then the style's
    `areEqual`, which lower-cases US-ASCII letters only
    (`core/src/main/java/org/bouncycastle/util/Strings.java:241-262`,
    `toLowerCase`) and collapses runs of U+0020 only, not of tab to carriage
    return as OpenSSL and rssig do (`IETFUtils.java:564-601`, `:620-640`,
    `:672-697`), and matches the RDNs in reverse order or as a
    multiset (`AbstractX500NameStyle.java:150-200`); its builder finds
    candidates with the JDK's `X509CertSelector`
    (`prov/.../CertPathValidatorUtilities.java:1253-1263`), which keeps the
    RDNs' order and compares as text only UTF8String and PrintableString
    values, so in a run (`make references`) its builder finds no issuer
    whose RDNs are in another order, nor one named by a UniversalString
    where the certificate names it by a UTF8String. On case the two references agree, and rssig follows them. Given a path,
    Bouncy Castle's validator accepts more than rssig in three ways: it
    matches RDNs in another order; it reads as text, unchecked, four kinds of value rssig compares by their exact bytes as
    malformed or refuses (a PrintableString outside its set,
    `ASN1PrintableString.java:122`, `:230-232`; a VisibleString outside its
    range, which rssig refuses whatever it holds (PATH-051), `ASN1VisibleString.java:95-98`, `:142-145`; a non-ASCII IA5String,
    `ASN1IA5String.java:103-106`, `:171-174`; a BMPString with a surrogate
    unit, `ASN1BMPString.java:94-131`, which refuses only an odd length at
    `:102-105`), so such a value matches the same text in any type but
    UniversalString, in another ASCII case or spacing (a UTF8String that is
    not UTF-8 it refuses to read as text, `ASN1UTF8String.java:87-90`,
    `util/Strings.java:52-61`, and so matches a name holding one only to a
    name of the same DER, each SET sorted, `X500Name.java:279`, `:284-291`,
    where rssig refuses it, PATH-040); and it reads every
    string type but UniversalString as text (`IETFUtils.java:472-485`,
    `valueToString`), so a NumericString, GeneralString, GraphicString or
    VideotexString matches a PrintableString of the same text, or one that
    differs in ASCII case or spacing, where OpenSSL and rssig compare those
    types by their exact bytes.
  - Where rssig departs from OpenSSL. A PrintableString or IA5String
    outside its character set compares by its exact bytes, where OpenSSL reads
    it as Latin-1 and folds it as text: rssig rejects more (on a path; what a
    CRL so named lists counts all the same, CRL-041, and a certificate so
    named is self-issued under PATH-039). A
    BMPString of odd length or with a surrogate unit, or a UTF8String that is
    not UTF-8, refuses its certificate as OpenSSL refuses it (PATH-040);
    until PATH-T057 rssig compared such a name by its exact bytes and so
    accepted a path OpenSSL refuses to read where the names were byte for
    byte the same. An empty
    RDN (`SET {}`, which RFC 5280's `SIZE (1..MAX)` forbids) is dropped from
    OpenSSL's canonical form (`crypto/x509/x_name.c:316-372`), so to OpenSSL a
    name holding one is the name without it; to rssig it is an RDN, so such a
    name matches only a name with the same empty RDNs: rssig rejects more, on a
    path as above. An RDN that repeats an attribute keeps each, as OpenSSL's does: PATH-048.
- **Unit tests:** `names_that_do_not_encode_are_not_the_same`,
  `a_certificate_whose_names_differ_only_in_ascii_case_is_self_issued` and
  `crl_008_compares_issuer_names_as_crl_041_matches_them`
  (`engine/src/trust/path_check/tests/path_policies.rs`),
  `a_loop_is_the_same_key_and_the_same_name_as_names_are_compared` and
  `a_search_prepares_each_distinct_name_once`
  (`engine/src/trust/rssig_path/tests.rs`),
  `each_issuer_name_fixture_spells_the_names_it_says`
  (`engine/src/tests/issuer_names.rs`), `names_fold_ascii_only` and
  `a_canonical_key_is_equal_exactly_when_names_match`
  (`engine/src/trust/names.rs`),
  `a_certificate_whose_subject_matches_by_openssls_comparison_steers_the_path`
  (`engine/src/rdp.rs`), `the_set_order_fixture_writes_one_name_two_ways`
  (`engine/src/tests/issuer_names.rs`); the named tests
  `an_issuer_spelled_otherwise_is_found_by_openssls_name_comparison` and
  `an_issuer_name_openssl_does_not_compare_equal_is_not_found`
  (`tests/cli/certificate_paths.rs`).
- **Note:** A candidate is chosen by its name alone: its key identifier is
  not read for it (owner, 2026-12-16, recorded in PATH-039). The path differential's webpki compares names by their bytes:
  a search that holds two names the same under this comparison and not in
  bytes is compared with rssig's builder reading names by their bytes
  (`PredictedDifference::IssuerNameSpelling`), and the revocation
  cross-check predicts what webpki ends in for each certificate from the
  first one whose issuer is spelled otherwise up
  (`crosscheck::PredictedDifference::IssuerNameSpelling`). CRL-041 matches a CRL's
  issuer by this comparison too (CRL-T127; before it CRL-041 folded Unicode
  case, so a CRL could match a certificate's issuer field that no path
  builder comparison would link). CRL-008 compares the certificates' issuer
  names on the path as CRL-041 does, which takes every pair this comparison
  links as one name (CRL-T035, done with this entry: a signer's issuer field
  may now differ in bytes from its issuer's subject). The CRL prefilter keeps
  a CRL whose issuer matches a root's or certificate's subject: the
  comparison is an equivalence, so a CRL matching a certificate's issuer
  field matches the subject of the issuer the path links it to (PR #277 kept
  the issuer fields too while CRL-041's comparison was not transitive;
  CRL-T127 dropped them).
  A search prepares (decodes) each distinct name once, however many
  path-build calls compare it (`a_search_prepares_each_distinct_name_once`),
  so the comparison adds work linear in the names, not in the calls.

### PATH-044: A certificate the path builder cannot read is blamed only as a named issuer

An embedded certificate the path builder cannot read (one that repeats its
subjectAltName, say) is a failure of the search only where its subject is the
issuer sought, by PATH-037's comparison: the signer's, or that of an issuer
on the path being built. There it ranks by PATH-025, at its place among the
candidates, though no path through it reaches a configured root. Anywhere
else it changes no result, so it does not hide that a CRL signer's search
ended at the depth limit, which fails the verification (LIMIT-011). Its subject is found by the tags of the fields
before it, so one of another version, with unequal signature algorithms or
longer than the builder reads (PATH-016) is blamed too; one whose subject
cannot be found so is not.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - OpenSSL compares the candidate's subject before it reads its extensions
    (`crypto/x509/v3_purp.c:1291-1299`, `ossl_x509_likely_issued`); Bouncy
    Castle selects issuers by subject (`CertPathValidatorUtilities.java`,
    `findIssuerCerts`). webpki 0.103.16 reads each candidate first
    (`verify_cert.rs:120-124`), so it blames one on no path: the path
    differential's predicted difference `UnreadCandidate`.
  - Written argument: a certificate on no path is not why none was found, and
    blaming it hid `untrusted_root` and PATH-035's missing keyCertSign. A
    named one may be the reason, and the builder reports its other failures of
    a named issuer, such as an expired one, without a root above it; it cannot
    follow what it cannot read. PATH-013's check judges only paths that reach
    a root.
- **Unit tests:** `a_candidate_that_does_not_read_is_blamed_only_where_it_is_named`,
  `a_candidate_that_does_not_read_counts_where_it_stands` in
  `engine/src/trust/rssig_path/tests.rs`;
  `an_unread_certificate_on_no_path_does_not_hide_a_crl_signers_depth_limit` in
  `engine/src/trust/crl_signer/tests.rs`;
  `a_candidate_that_does_not_read_is_compared_with_the_prediction` in
  `engine/src/trust/differential/tests.rs`.
