# Changelog

Changes users of the `rssig` CLI and the `rssig-engine` library can see: what
is accepted or rejected, the CLI, the JSON result and its error codes, the
library API, and the supported toolchain. Internal work (tests, refactors,
task bookkeeping) is in git history: every squash commit names its PR, and
its task ID when it has one (`git log --grep CRL-T078`).

rssig is pre-release (0.x, unpublished); any contract may change between
versions ([AGENTS.md](AGENTS.md#release-status),
[compatibility](docs/compatibility.md)). A PR that changes something users can
see adds a line under "Unreleased" in the same commit (AGENTS.md, "Task
tracking"); a release renames that section to its version.

## Unreleased

- An error names a certificate by its subject and SHA-256, `{"sha256", "subject"}`,
  in `details.certificate`, `certificates_without_crl`,
  `certificates_with_expired_crl` and `certificates_with_replaceable_crl`, where each
  was the certificate's whole report; a subject over 1,024 octets of DER is left out,
  with `subject_length` in its place. An `appx_publisher_mismatch` names the signer
  in `details.certificate`, in place of `certificate_subject`.
  `details.present_ekus` and the message list a CA's first 16 purposes, with
  `present_ekus_omitted` for the rest, and a purpose over 64 octets by length and
  SHA-256. A certificate expired at a timestamp's fraction of a second has
  `details.not_after`. In the library `VerificationError::certificate_der` gives
  the certificate's bytes, `NamedCertificate` is the new type, and `detail` of
  `VerificationError` and `CrlSourceError` no longer takes a `CertificateReport`
  or a `DistinguishedName`, whose conversions to a JSON value are gone. A file refused
  only because such reports made its result too large (`report_bytes`,
  `total_report_bytes`) is now accepted under `--signatures any`, and then counts toward
  the 32 MiB of a command's results, so a later file of the same command can be
  refused for `total_report_bytes`; a failure over 64 KiB for them alone reports
  its own code
  ([PATH-042](docs/path.md#path-042-an-error-names-a-certificate-by-its-subject-and-sha-256),
  [migration note](docs/library.md#an-error-names-a-certificate-by-its-subject-and-sha-256);
  LIMIT-T053).
- A CRL whose issuingDistributionPoint holds a name rssig could not decode, such
  as an x400Address or a directoryName with a UniversalString, is now matched by
  its names, as OpenSSL matches it, and so are the names of such an
  issuerAltName: such a CRL alone can clear a certificate its name matches, and
  its revocations count. Before, its revocations were ignored beside a full CRL,
  and alone it was `invalid_crl`. A partition that matches no name of such an
  issuerAltName no longer revokes, unless OpenSSL may find a match that rssig
  does not ([CRL-010](docs/crl.md#crl-010-a-partitions-scope-matches-every-name-rfc-5280-matches),
  [migration note](docs/library.md#a-distribution-point-name-in-a-form-x509-cert-does-not-decode-is-matched);
  CRL-T130).
- A CRL whose issuingDistributionPoint names its point relative to the CRL
  issuer is now used, as OpenSSL and Bouncy Castle use it: such a CRL alone can
  clear a certificate its name matches, or revoke it, and as the newest usable
  CRL it decides over an older one that revokes the certificate. Before, it was
  `invalid_crl` with `details.reason` `issuing_distribution_point` for a
  certificate that lists distribution points; for one that lists other points
  only it is now `revocation_unknown`. A certificate that such a CRL can decide
  is no longer released by a removeFromCRL listing in another CRL at least as
  new, and on a CA key rollover such a CRL that names no key can cause
  `ambiguous_issuer_keys`
  ([CRL-010](docs/crl.md#crl-010-a-partitions-scope-matches-every-name-rfc-5280-matches),
  [migration note](docs/library.md#a-crl-that-names-its-distribution-point-relative-to-its-issuer-is-used);
  CRL-T132).
- A signature or timestamp whose signed attributes are not in DER order is now
  accepted when it is correct over them as written, as OpenSSL accepts it:
  before, it was `invalid_signature` at `cms`, or `invalid_timestamp` at
  `timestamp`, in every mode. `parse` now reads such a file, where it was
  `malformed_cms`. The values inside one signed attribute must still be in DER
  order
  ([CMS-008](docs/cms.md#cms-008-signed-attributes-are-verified-exactly-as-encoded-in-the-order-received);
  CMS-T017).
- A PKCS#9 countersignature (the legacy timestamp) whose signingTime writes a
  time before 2050 with a four-digit year, or writes a fraction, is now
  `invalid_timestamp` at `timestamp`, as RFC 5652 forbids both; it could
  verify before. An RFC 3161 token may still have a fraction. Such a signature
  is set aside before its certificate-path work, so under `--signatures any` a
  verification budget only that work would exhaust no longer fails a file that
  another signature passes, which it did (owner, PR #393)
  ([migration note](docs/library.md#a-countersignatures-signingtime-follows-rfc-5652);
  TSA-005, TSA-T012).
- A file whose path ends at a configured root is now refused when that root, or
  another configured root of its subject and key, has a basicConstraints,
  keyUsage, extKeyUsage, subjectAltName, nameConstraints,
  cRLDistributionPoints, subjectKeyIdentifier or authorityKeyIdentifier that
  does not decode, even beside a clean copy: `certificate_chain_invalid` with
  `details.reason` `malformed_extension` and `details.certificate_sha256` the
  root. A path that fails for another reason first keeps its error: a
  nameConstraints the path builder cannot read is the builder's
  `details.failure`, such as `bad_der`, when no other root serves, and a CRL
  from a root whose keyUsage does not decode `invalid_key_usage`. Before, only
  the first three failed the path, and only in the first copy (a keyUsage in
  any copy when revocation is checked), and a nameConstraints only when the path
  builder could not read it and no other root served; the failure for the first
  three had no details, and was `invalid_timestamp` on a timestamp's chain.
  A signature whose timestamp's path ends at such a root is set aside before
  its own certificate-path work, so under `--signatures any` a verification
  budget only that work would exhaust no longer fails a file that another
  signature passes, which it did where the timestamp's path passed before
  (owner, PR #392)
  ([migration note](docs/library.md#a-configured-root-whose-extension-does-not-decode-fails-the-path);
  PATH-013, PATH-T016).
- A certificate whose cRLDistributionPoints or authorityKeyIdentifier has a
  field repeated or out of order now fails the path:
  `certificate_chain_invalid` with `details.reason` `malformed_extension`.
  Before, rssig could miss a revocation in a CRL for a distribution point it
  did not read. When such a certificate is an intermediate on the first path,
  a later valid path can now verify where the first one failed, as
  `ambiguous_issuer_keys` for one. A signer whose nameConstraints repeats its
  permittedSubtrees, refused before too, reports `malformed_extension` as well.
  In the library, `crl_distribution_points` fails for such a
  cRLDistributionPoints
  ([migration note](docs/library.md#a-certificate-extension-with-a-field-repeated-or-out-of-order-fails-the-path);
  PATH-013, PATH-T071).
- A signature that carries a certificate, used or not, with an issuer or
  subject name of more than 1 MiB, as OpenSSL refuses, or with more than 16,384
  fields in its tbsCertificate, is refused: `resource_limit_exceeded` at `cms`,
  in a timestamp token too, with the limit named in `details.resource`
  (`certificate_name_bytes`, `certificate_fields`). It fails the file under
  `--signatures any` too, as every such refusal does. The `parse` command
  reports the same
  ([PATH-041](docs/path.md#path-041-a-certificate-with-a-name-over-1-mib-or-over-16384-fields-is-refused-as-a-limit),
  [migration note](docs/library.md#a-certificate-with-a-name-over-1-mib-or-over-16384-fields-is-refused);
  LIMIT-T056).
- A certificate on the path with an emailAddress in its subject, or with a
  SmtpUTF8Mailbox in its subjectAltName, is now rejected under a root or
  intermediate with an rfc822Name name constraint, as one with an rfc822Name
  is: `certificate_chain_invalid` at `certificate_chain`, with
  `details.failure` `name_constraint_violation`. Before, rssig compared
  neither with the constraint and accepted a signer that broke it. An address
  the constraint permits is rejected too, until rssig processes the form.
  When a path is rejected so, another valid path can now verify a file that
  failed as `ambiguous_issuer_keys`, at a root whose extension does not decode
  or at a work limit, and `--fetch-crls` asks for no CRL that only the rejected
  path needs, so a revocation or failure that only that request would have
  shown is not reported
  ([PATH-022](docs/path.md#path-022-only-dns-and-ip-name-constraints-are-processed),
  [migration note](docs/library.md#an-email-name-under-an-rfc822name-constraint-fails-the-path);
  PATH-T073).
- A timestamp's SHA-1 digest without `--allow-sha1` (an RFC 3161 token's
  messageImprint, or the digest of a token's or countersignature's signer) is
  now `weak_algorithm` at `timestamp`, where it was `invalid_timestamp`. An
  Authenticode signer that digests with SHA-1 over another content digest is
  still `invalid_signature` at `cms`, and its message no longer advises
  `--allow-sha1`, which cannot help it. No result changes between accepted and
  rejected
  ([ALG-001](docs/alg.md#alg-001-a-sha-1-content-digest-is-rejected-unless---allow-sha1-is-given);
  ALG-T010).
- The library has certificate and CRL objects, `rssig_engine::x509::Certificate`
  and `rssig_engine::x509::Crl`: `from_der` decodes one as verification does
  and fails on DER that does not decode, the object holds its DER (`der`,
  `to_pem`, `sha256`) and readers give its fields; `inspect::certificate`
  gives a certificate's report. Nothing a result writes changes
  ([library](docs/library.md#certificate-and-crl-objects-lib-t037); LIB-T037).
- Under `--signatures any`, a nested signature that does not parse or that
  holds several SignerInfos now counts toward the 64 signatures and timestamps
  of a file, as every other signature does. A file that verified, with one or
  more such signatures and a PKCS#9 countersignature, and whose signatures and
  timestamps are more than 64 together, is now refused:
  `resource_limit_exceeded` with `details.resource` `reports`, or its primary's
  own failure when the primary failed and no nested signature had verified
  before the 65th
  ([LIMIT-003](docs/limit.md#limit-003-one-budget-bounds-a-verifications-work-and-a-refused-charge-fails-the-verification);
  LIMIT-T052).
- An MSIX/AppX bundle whose signatures (`AppxSignature.p7x`), its own and its
  packages', expand to more than 4 MiB together is now refused: `invalid_appx`
  at `appx`, with `details.bundle_package` naming the package that passes the
  limit. It could verify before. One signature was and is limited to 4 MiB
  ([APPX-001](docs/appx-decisions.md#appx-001-a-bundles-signature-parts-expand-to-at-most-4-mib-together);
  LIMIT-T050).
- In the library, `SignatureReport.embedded_certificates` is an
  `Arc<[Arc<CertificateReport>]>`, where it was an `Arc<[CertificateReport]>`:
  the list holds the reports that `certificate` and `trust.chain` hold, where
  it held second ones; the last of `trust.chain`, the configured root's, stays
  a report of its own even when the file carries that root. So `certificate`
  is shared in an integrity-only result too, and `Arc::get_mut` and
  `Arc::try_unwrap` on it now fail there: use `Arc::make_mut`. A verification
  also keeps what it decodes in fewer octets. The JSON result is unchanged
  ([migration note](docs/library.md#a-signatures-certificate-reports-are-shared);
  LIMIT-T049).
- A CRL whose issuingDistributionPoint has a field out of DER order, or twice,
  is now unusable: `invalid_crl` at `revocation` with `details.reason`
  `malformed_extensions`. Before, rssig could accept a certificate under a
  partition that names another distribution point. As with any unusable CRL, a
  `--fetch-crls` source may replace one that lists the signer, and a
  removeFromCRL listing in another CRL now releases beside it, and on a CA key
  rollover it no longer causes `ambiguous_issuer_keys`.
- A certificate that lists more than 16 distribution points named relative to
  the CRL issuer (nameRelativeToCRLIssuer) now fails its revocation check when
  a CRL of its issuer with an issuingDistributionPoint is to be matched with
  them, as in OpenSSL: `invalid_crl` at `revocation` with `details.reason`
  `certificate_distribution_points`, and in the new `details.relative_points`
  and `details.limit` how many it lists and the 16. It verified before when
  one of them matched, or beside a usable full CRL; with a full CRL alone, or
  without revocation, it still verifies. A certificate of thousands of
  distribution points no longer makes a verification take minutes
  ([migration note](docs/library.md#a-certificate-of-more-than-16-issuer-relative-distribution-points-is-refused-for-a-partitioned-crl);
  [CRL-010](docs/crl.md#crl-010-a-partitions-scope-matches-every-name-rfc-5280-matches);
  LIMIT-T018).
- Every `invalid_eku` at `certificate` now has `details.certificate`,
  which names the signer (PATH-042), and `details.required_eku`, as a path's `invalid_eku` does:
  an MSIX/AppX signer without an extKeyUsage had neither, and an Authenticode
  signer that omits the usage, or an RDP signer with none of its usages, had
  no `required_eku`. For that RDP signer `required_eku` is code signing, the
  first of the three usages RDP tries (PATH-007, PATH-T066). No result changes
  between accepted and rejected.
- The `certificate_chain_invalid` (`ambiguous_issuer_keys`) error of a signer
  with the lifetime-signing EKU now carries `details.lifetime_signing`, and
  `details.signing_time` when a timestamp established one, as the errors of
  its failed path search do
  ([TIME-013](docs/time.md#time-013-validity-failure-details-name-the-failing-certificate-or-the-signer);
  TIME-T014).
- An error that names a CRL no longer grows with it: a `certificate_revoked`
  error lists the first 16 entries for the certificate in
  `details.crl_entries` and counts the rest in the new
  `details.crl_entries_omitted`; `details.crl` (and
  `unusable_crl.details.crl`) lists the CRL's first eight extensions and an
  entry its first three, with a new `extensions_omitted`; and an issuer name or
  CRL extension over 256 octets, or an entry's extension over 32, is given by
  its length and SHA-256 (`issuer_length`, `issuer_sha256`, `value_length`,
  `value_sha256`). A smaller CRL is reported as before, and so is every CRL in
  a result's `crls`. In the library, `details.crl` reads as the new
  `FailureCrlReport`, and `RevokedCertificateReport.extensions` holds the new
  `FailureExtensionReport`. From the CLI, a file that verifies under
  `--signatures any` is no longer refused as `resource_limit_exceeded`
  (`report_bytes`) for the size of such an error, and a failure that this
  brings within 64 KiB reports its own code, not `resource_limit_exceeded`
  (`failure_report_bytes`); one that holds several signatures' failures, or
  large certificates, may still be over it
  ([CRL-065](docs/crl.md#crl-065-a-result-lists-each-crl-its-trust-store-held-once-by-sha-256-and-header),
  [migration note](docs/library.md#an-error-holds-a-bounded-part-of-the-crl-it-names);
  LIMIT-T045).
- In the library, the signers, timestamps and paths that name one certificate
  of a signature's SignedData share one report of it, where each held a copy,
  and paths that end at one root share the root's:
  `SignatureReport.certificate` and `TimestampReport.certificate` are now
  `Arc<CertificateReport>`, `TrustReport.chain` is a
  `Vec<Arc<CertificateReport>>`, and `SignatureReport.subject` is an
  `Arc<str>`. The JSON result is unchanged
  ([migration note](docs/library.md#a-signatures-certificate-reports-are-shared);
  LIMIT-T039).
- In the library, `SignatureReport.embedded_certificates` and
  `SignatureReport.unverified_certificate_choices` are now `Arc<[…]>` slices,
  where they were `Vec`s: the signers of an RDP signature share one list,
  where each held a copy. The JSON result is unchanged
  ([migration note](docs/library.md#a-signatures-certificate-reports-are-shared);
  LIMIT-T037).
- A `verify` result lists the CRLs its trust store held once, in a new
  `crls` member of the result, and no longer in every signature's and
  timestamp's `trust.revocation.crls`; and a CRL is reported by its `sha256`
  and header (`issuer`, `this_update`, `next_update`, `signature_algorithm`,
  `extensions`, `role`), without `der_hex` and `revoked_certificates`, there
  and in an error's `details.crl`; a `certificate_revoked` error names the
  entries that list the certificate in a new `details.crl_entries`. In the
  library, `RevocationReport.crls` moved to `VerificationBundle.crls` and
  `CrlReport` lost those two fields. A result no longer grows with
  signatures times CRL size, so a file that failed
  `resource_limit_exceeded` (`report_bytes`) beside a large CRL now verifies:
  one of 64 reports beside a CRL of 35 KB did. A failure that names a
  large CRL (from about 13 KiB for one full of entries, 32 KiB at most), a
  revocation or a `revocation_unknown` naming an unusable CRL among them,
  now reports its own code from the CLI once it fits 64 KiB, where it was
  `resource_limit_exceeded` (`failure_report_bytes`) with that code in
  `original_code`
  ([CRL-065](docs/crl.md#crl-065-a-result-lists-each-crl-its-trust-store-held-once-by-sha-256-and-header),
  [migration note](docs/library.md#a-result-lists-its-crls-once-by-sha-256-and-header);
  CRL-T140).
- A PEM root or CRL file whose `-----BEGIN` marker does not start its line
  (spaces, tabs, a form feed or a bare CR before it, or a block begun on the
  previous block's `-----END` line) is now refused with `invalid root
  encoding` or `invalid CRL encoding` at that block, where it loaded;
  OpenSSL loads no such block, and Bouncy Castle only one after a bare CR
  (TRUST-006, TRUST-T005).
- A PEM root or CRL block whose Base64 lines are of another width than 64
  (76, 40, one line, or lines that differ), or that has spaces or tabs after
  its `-----BEGIN` marker or anywhere on a Base64 line, now loads as the DER
  it encodes, where it was refused with `invalid root encoding` or
  `invalid CRL encoding`, as OpenSSL and Bouncy Castle both read it; so does
  one line of spaces and tabs before a body of 64-column lines. Still
  refused: a second line before the body, after such a line a line other
  than the last that is not 64 bytes wide with its spaces or a last line
  wider than 64, a BEGIN line of 254 bytes or more or a line starting
  with as many bytes of whitespace (OpenSSL reads lines in 254-byte
  pieces), an empty line inside the body, a form feed or vertical tab and
  an indented `-----END` marker. A CR within a line counts as a space. These,
  which loaded, are now refused, as OpenSSL refuses them: a file whose lines
  end in a bare CR alone, a CR, an empty line or a line of a lone CR before
  the `-----END` marker, and a `-----BEGIN` line ended by a bare CR with
  Base64 after it (TRUST-009, TRUST-T005). A fetched CRL body is read by the same rule.
- The verification budget no longer has a `signers` counter, so
  `details.resource` `signers` is gone from the documented values of
  `resource_limit_exceeded`. No result ever carried it: every signer checked
  is charged a report, and `reports` (64) refuses before 128 signers
  ([LIMIT-003](docs/limit.md#limit-003-one-budget-bounds-a-verifications-work-and-a-refused-charge-fails-the-verification);
  LIMIT-T021).
- The one-line descriptions of `parse` in `rssig --help` and `rssig parse
  --help` now name CAB and NAVX beside PE and CMS. They named PE or CMS only,
  though `--format` already offered `cab` and `navx` (INSPECT-T005).
- A certificate whose issuer or subject, a CRL whose issuer, or a TSTInfo
  `tsa` directoryName holds a BMPString of odd length or with a surrogate
  unit, or a UTF8String that is not UTF-8, is now refused as OpenSSL refuses
  it: an embedded certificate of the signature is `malformed_cms` at `cms`
  (in integrity-only verification and in `parse`, CLI and library, too), one
  held only by a timestamp token makes the token `invalid_timestamp` (and the
  file `malformed_cms` in `parse`); a root or CRL file is a configuration error (exit
  2), and one such root in the operating system's store fails every
  verification that uses the system roots (exit 2), as any root rssig cannot
  read does; a retrieved CRL does not load; and a `tsa` name makes the token
  `invalid_timestamp`.
  Before, such a name matched only a name of the same bytes, so a file whose
  names were byte for byte the same verified (PATH-040).
- A signer, timestamp signer or RDP signer, or an intermediate on its path,
  that carries no authorityKeyIdentifier, or one that names nothing, now fails as `certificate_chain_invalid` at
  `certificate_chain` with `details.failure`
  `missing_authority_key_identifier`; an intermediate without a
  subjectKeyIdentifier fails the same way with
  `missing_subject_key_identifier`. Both verified before. RFC 5280 requires
  both of a conforming CA, and OpenSSL's `-x509_strict` rejects both; a
  configured root, or a copy of it at the top of the path, needs neither
  ([PATH-039](docs/path.md#path-039-a-path-certificate-must-carry-the-key-identifiers-rfc-5280-requires-of-it);
  PATH-T032).
- A signer or intermediate whose cRLDistributionPoints holds a point with
  neither a distributionPoint nor a cRLIssuer, or with a cRLIssuer that holds
  no name, which RFC 5280 section 4.2.1.13 forbids, now fails the path:
  `certificate_chain_invalid` at `certificate_chain` with `details.reason`
  `malformed_extension` and `details.extension` `2.5.29.31`, and the message
  `certificate extension 2.5.29.31 has a distribution point with neither a
  distributionPoint nor a cRLIssuer name`, as OpenSSL marks such a
  certificate invalid. It verified before, with or without revocation; a
  certificate that also fails for another reason now reports this where
  PATH-013's order puts it, before revocation among others (see the
  migration note)
  ([PATH-038](docs/path.md#path-038-a-distribution-point-with-neither-a-name-nor-a-crl-issuer-fails-the-path);
  PATH-T060).
- `parse::Pe::signatures()`, which returned a list of one, is
  `parse::Pe::signature()`, returning the certificate table's one CMS object
  (PE-008) as the other formats' `signature()` do; its errors are unchanged
  (see the
  [migration note](docs/library.md#pesignatures-is-pesignature-returning-the-one-signature);
  PE-T006).
  Nothing `verify` or `parse` reports changes.
- A signer or intermediate whose certificatePolicies names a policy twice,
  anyPolicy included, which RFC 5280 section 4.2.1.4 forbids, now fails the
  path: `certificate_chain_invalid` at `certificate_chain` with
  `details.reason` `malformed_extension` and `details.extension` `2.5.29.32`,
  and the message `certificate extension 2.5.29.32 names a policy twice`, as
  OpenSSL fails it under its policy check. It verified before, the repeat read
  as one policy; a certificate that also fails for another reason now reports
  this first where PATH-013's order puts it first (for a signer, before its
  usage, an unknown critical extension, expiry, revocation and, with roots
  configured, an untrusted root; for an intermediate on a path the builder
  completed, before every check rssig itself makes of that path, among them
  PATH-007's chain extKeyUsage, keyCertSign, policies and revocation; see the
  migration note). An empty policyConstraints, which already failed, now says
  `certificate extension 2.5.29.36 is an empty SEQUENCE` where it said
  `... does not decode`
  ([PATH-028](docs/path.md#path-028-a-policy-extension-that-does-not-decode-fails-the-path);
  PATH-T042).
- A CRL's issuer (CRL-041), two path issuers' names (CRL-008), a partition
  CRL's directoryName scope (CRL-010), configured roots of one key (CRL-053)
  and a TSTInfo `tsa` directoryName (TSA-006) now compare as OpenSSL's
  `X509_NAME_cmp` does, as a path's issuer is found (PATH-037): ASCII case and
  ASCII white space fold, a non-ASCII letter's case and a non-ASCII space
  (U+00A0, U+3000) do not, as in OpenSSL and Bouncy Castle (which also keeps
  a tab or line break apart from a space, where OpenSSL and rssig fold it). A CRL that named
  its issuer `ZOË CA` for a certificate issued by `Zoë CA` decided the
  certificate's status; it is now another issuer's CRL, so without another CRL
  the status is `revocation_unknown`, and a revoking one no longer revokes.
  Such a `tsa` name is now `invalid_timestamp` (`tsa_name_mismatch`); two path
  issuers named so are two names to CRL-008; a partition named so is out of
  scope; a same-key root named so no longer restricts the key's CRLs; with
  `--fetch-crls`, a body that does not load and names the issuer so is another
  issuer's and no longer makes the status unknown (CRL-061, CRL-062); a CRL
  whose authorityKeyIdentifier names the issuer's certificate under such a
  spelling claims no issuer, so when its signature fails it is set aside
  (`revocation_unknown`) rather than forged (`invalid_crl_signature`), and
  with `--fetch-crls` the source is asked (CRL-018). A name
  holding a malformed UTF8String or BMPString value is now refused (PATH-040,
  above). The case
  `crl-041-a-crl-matching-the-certificates-issuer-is-chosen-whatever-its-issuers-subject`
  is now
  `crl-041-a-revoking-crl-naming-the-issuer-in-another-non-ascii-case-is-another-issuers`
  and verifies
  ([CRL-041](docs/crl.md#crl-041-a-crls-issuer-name-matches-by-openssls-name-comparison);
  CRL-T127, PATH-T051).
- A PE file whose certificate table holds a second WIN_CERTIFICATE that
  repeats the first's revision and type is now rejected as
  `duplicate_certificate_entry` at `certificate_table`, with
  `details.entry`, by `verify` under `--signatures all` and `any` and by
  `parse`: a PE carries one
  signature entry, as PE Format asks for "a unique wRevision value, and a
  unique wCertificateType value"
  ([PE-008](docs/pe-decisions.md#pe-008-a-certificate-table-holds-one-entry);
  PE-T005). Such a file, an EFI image that sbsign signed twice among them,
  was verified before when every entry verified, and `parse` listed each
  entry's signature. The library adds
  `ErrorCode::DuplicateCertificateEntry`,
  `parse::ErrorKind::DuplicateCertificateEntry` and
  `parse::Error::duplicate_certificate_entry()`, and the
  `certificate_entries` verification budget is gone.
- `rssig::cli::Host` gains `system_roots` and `Host::with_system_roots`, with
  the type `rssig::cli::SystemRootListing`: an embedder of the in-process CLI can
  replace the operating system's root listing (the roots found, as DER, and
  the errors met), as it replaces the CRL source. It is called only when
  `verify` uses system roots, and the CLI checks it as it checks the built-in
  listing: an error, an empty listing or a root that does not load stops the
  command with exit 2 (TRUST-005). Nothing else changes (TRUST-T004).
- A timestamp whose TSA certificate a CRL lists with a revocationDate (and
  invalidityDate, if present) after the token's genTime (a PKCS#9
  countersignature's signingTime) and reasonCode unspecified,
  affiliationChanged, superseded or cessationOfOperation, under the same
  conditions across CRLs as a timestamped signer's listing, now verifies,
  where it was `certificate_revoked`, as RFC 3161 section 4 keeps tokens made
  before a TSA's revocation valid. No reason, a compromise reason,
  certificateHold and privilegeWithdrawn still revoke the TSA whatever the
  date, and so does any listing of a TSA's intermediate; a timestamped
  signer listed as unspecified is still revoked (TIME-015). The timestamp's
  trust report names the listing discounted in
  `timestamp_verification.trust.revocation.revoked_after_signing`, whose
  `reason` may now be `unspecified` (TIME-017, TSA-T013;
  [migration note](docs/library.md#a-timestamp-whose-tsa-is-revoked-after-its-tokens-time-for-a-reason-rfc-3161-keeps-verifies)).
- A contentType, messageDigest or signingTime attribute among a SignerInfo's
  unsigned attributes, or a countersignature attribute among its signed
  ones, is now rejected, as RFC 5652 sections 11.1 to 11.4 require; such a
  misplaced attribute was ignored and the signature verified
  ([CMS-019](docs/cms.md#cms-019-an-attribute-sits-only-in-the-set-rfc-5652-allows-it);
  CMS-T011). It is `invalid_signature` at `cms` in a primary, nested or RDP
  signature and `invalid_timestamp` at `timestamp` in an RFC 3161 token's
  signer or a legacy countersignature. Under `--signatures any` a nested
  signature that verifies beside such a primary, or the primary beside
  such a nested signature, can still pass the file (POLICY-001); each RDP
  signer must still verify (POLICY-002). Such a signature is set aside
  before its remaining timestamp and certificate-chain work, so under `any`
  a verification budget only that work would exhaust no longer fails a
  file that another signature passes, which it did (owner, PR #302).
- An Authenticode SignedData has version 1, in every format but RDP, primary
  or nested: one of version 3, 4 or 5, the versions RFC 5652 derives for
  SpcIndirectDataContent and the certificate and revocation choices beside
  it, is now `malformed_cms` at `cms` where version 3 (and 4 or 5 beside the
  matching choice) verified, as Microsoft's Authenticode specification sets
  ([CMS-010](docs/cms.md#cms-010-signeddata-and-signerinfo-must-be-well-formed-with-supported-versions);
  CMS-T010). A primary of another version fails the file under
  `--signatures all` and `any`; a nested one fails under `all` and is set
  aside under `any`. RFC 3161 timestamp tokens keep version 1 or the derived
  version, and RDP keeps version 1.
- `Logger` records name an error code, a revocation status and a
  certificate-policy failure as the JSON result writes them
  (`verification failed (invalid_signature): …`, `revocation status good`,
  `certificate policies: no_valid_policy`), not by Rust `Debug` text
  (`InvalidSignature`, `Good`, `NoValidPolicy`), and a CRL body's URL as
  `from "<url>"` or `naming no URL`, not `Some("<url>")` or `None`.
  `ErrorCode`, `Stage` and `RevocationStatus` gain `as_str` and `Display` for
  their JSON names, and `RevocationStatus` is now `Copy`, `PartialEq` and
  `Eq`. Results do not change (LIB-T026).
- The `rssig` binary exits 2 with `error: cannot write stdout: it was closed
  when the process started` when it starts with stdout closed
  (`rssig verify FILE >&-`), and with `... it was not open for writing when the
  process started` for `1</dev/null`, on Linux and macOS, and runs nothing;
  it exited 0 or 1 with the output lost. `rssig::cli::run_process` now takes
  `Result<stdout, UnwritableStdout>` in place of the stdout writer (CLI-T019).
- An Authenticode signature names one digest algorithm, its signer's, in
  every format but RDP: a SignedData whose digestAlgorithms lists another
  supported algorithm beside the signer's, or the signer's twice, or whose
  signed content (SpcIndirectDataContent) digests the file with another
  supported algorithm than the signer's, is now `invalid_signature` at `cms`
  (an unsupported algorithm is still `unsupported_algorithm`, ALG-004)
  ([CMS-018](docs/cms.md#cms-018-an-authenticode-signature-names-one-digest-algorithm-its-signers);
  CMS-T009). Microsoft's Authenticode specification requires it for PE;
  rssig applies it to every Authenticode format, as CMS-018 records. Before,
  only the signer's algorithm had to be listed (CMS-007). A signature that
  breaks the rule, primary or nested, fails on its own: the file fails under
  `--signatures all`, and under `any` it passes only through another
  signature that verifies.
- A timestamped signer whose CRL lists it with a revocationDate (and
  invalidityDate, if present) after the signing time and reasonCode
  affiliationChanged, superseded or cessationOfOperation, every other
  current, covering CRL listing it doing so too, each such CRL usable, no
  entry dated after its own CRL's thisUpdate, no CRL of its issuer that
  cannot be authenticated listing it, and no current CRL body that did not
  load claiming its issuer, now verifies, where it was
  `certificate_revoked`, as Microsoft's Authenticode specification
  documents for a certificate revoked after the timestamp. Any other reason,
  or none, still revokes whatever the date, and so does a listing of an
  untimestamped signer or an intermediate. The trust report
  names the listing discounted in `trust.revocation.revoked_after_signing`
  (TIME-015, TIME-016, TIME-T012;
  [migration note](docs/library.md#a-timestamped-signer-revoked-after-its-signing-time-for-a-reason-that-states-no-compromise-verifies)).
- A certificate path's issuer is found by its name as OpenSSL's
  `X509_NAME_cmp` compares names, not only by the same bytes: names that
  differ in ASCII case, ASCII white space, string type (PrintableString,
  UTF8String and the other text types) or the order of a multi-valued RDN now
  chain, so such paths verify where they were `untrusted_root`; a non-ASCII
  letter in another case is still another name. The same comparison decides
  whether a certificate is self-issued for policy processing
  ([PATH-037](docs/path.md#path-037-an-issuer-is-found-by-its-name-as-openssl-compares-names);
  PATH-T040, PATH-T048). The case
  `path-034-chain-with-universal-string-names-is-not-chained-to-a-root-spelled-otherwise`
  is now `path-037-chain-with-universal-string-names-chains-to-a-root-spelled-otherwise`
  and verifies. The test-only `RevocationCrosscheckCounts` gains
  `issuer_name_spelling`.
- CRL-008 (a self-issued rollover whose CRLs name no key) takes two issuers'
  names as one whenever CRL-041 matches them, not only when their bytes are
  equal, so such a path is `certificate_chain_invalid`
  (`ambiguous_issuer_keys`) however its issuers' names are spelled
  ([CRL-008](docs/crl.md#crl-008-a-rollover-path-with-crls-that-name-no-key-is-rejected);
  CRL-T035).
- An Authenticode signer (PE, MSI and the other Authenticode formats but
  MSIX/AppX) without
  an extKeyUsage now verifies when no intermediate on its path and no
  configured root of its anchor's key (whatever its name and name
  constraints), nor of the key of a certificate on its path, carries one, as
  Microsoft's
  Authenticode specification states (PATH-007, PATH-T054). It was
  `invalid_eku` at `certificate` whatever its chain; its chain's own failure
  now decides (`untrusted_root`, `certificate_expired`, `certificate_revoked`
  and the others). When an intermediate
  carries one that lists code signing, or such a configured root carries one
  of any purpose, the error is still `invalid_eku` at `certificate` (judged before revocation and
  rssig's other path checks, after the builder's own), now with `details.reason` `chain_carries_eku`
  and `details.certificate_sha256`; when an intermediate's extKeyUsage omits
  code signing or lists nothing, it is now `invalid_eku` at
  `certificate_chain`, as for a signer that lists code signing. Microsoft's
  Application Policies extension is not read as an EKU, and MSIX/AppX
  packages are unchanged. A
  signer that carries an extKeyUsage must still list code signing; RDP and
  timestamp signers are unchanged.
- The `rssig` binary says why it exits 2 when its output cannot be written or
  flushed (`rssig verify FILE > /dev/full`, or into a pipe whose reader closed):
  `error: cannot write stdout: <error>` on stderr, where it printed nothing. The exit code is unchanged. The new
  `rssig::cli::run_process` is the entry point the binary calls (CLI-T015).
- An Authenticode SignedData holds one SignerInfo, in every format but RDP:
  one with two to 64 is now `malformed_cms` at `cms` with
  `details.signer_infos` (CMS-017, CMS-T008), as Microsoft's Authenticode
  specification allows one signer. A primary SignedData that holds more fails
  the file under `--signatures all` and `any`, before any of its SignerInfos
  is checked; a nested one fails under `all` and is set aside under `any`.
  Each SignerInfo was a signature of its own before, and a file verified when
  each did. This replaces PR #269's `invalid_appx` at `appx` for an MSIX/AppX
  package or bundle signature (POLICY-T007), whose bundle member is still
  bound to its bundle by each side's one primary. RDP keeps several signers,
  and files signed once are unchanged.
- rssig's path builder rejects name constraints RFC 5280 does not allow,
  which it accepted before (PATH-T033): a root's or intermediate's
  nameConstraints with neither subtree list, or with one that holds no
  subtree (`empty_name_constraints`), and a dNSName constraint with a leading
  period where a dNSName is compared with it (`malformed_name_constraint`),
  fail the path ([PATH-023](docs/path.md#path-023-a-name-constraint-outside-rfc-5280s-syntax-fails-the-path)),
  and a signer that carries nameConstraints fails
  (`end_entity_name_constraints`,
  [PATH-036](docs/path.md#path-036-a-signer-that-carries-name-constraints-fails-the-path)),
  each `certificate_chain_invalid` at `certificate_chain`. Two new
  `details.failure` values: `empty_name_constraints` and
  `end_entity_name_constraints`.
- A partition CRL's scope is matched as RFC 5280 section 6.3.3 matches it
  (CRL-T126): a partition named by a directoryName, an issuer-relative name,
  a dNSName or another name form, by a URI the certificate lists in a point
  with reasons or with a cRLIssuer naming the CRL's issuer, or by the
  issuer's name or an issuerAltName entry, now has its listing counted, so a
  certificate it lists is `certificate_revoked` where it verified beside a
  full CRL that does not list it. Such a partition matched through a point
  without reasons or cRLIssuer, or by the issuer's name or an issuerAltName
  entry when no point of the certificate matches it, also decides alone: a
  certificate that was `revocation_unknown`, or `invalid_crl`
  (`distribution_point_scope`) for a certificate that lists no points, now
  verifies when the partition does not list it (CRL-009, CRL-010, CRL-021).
  For a certificate whose issuerAltName is malformed or repeated, every named
  partition's listing counts and none decides on its issuerAltName.
- `tests/cases.json` drops the five remaining cases that repeated another
  case's input, command and expectation, and their twins keep every verdict:
  `wsh-independent-jsign-vbs-parser`, `rdp-bad-independent-setting-parser`,
  `msi-extended-parser`, `msi-empty-extended-parser` and
  `appxbundle-identity-parser` (TEST-T047).
- `AppxReport.kind` is required: a report without the field no longer
  deserializes, and `AppxKind` no longer implements `Default` (APPX-T003;
  [migration note](docs/library.md#required-appxreportkind)). Output is
  unchanged.
- The `CAB-` index is numbered: CAB-001 to CAB-008 state what the cabinet hash covers, that
  nothing follows the signature, the supported layout, the signed content's data type, the zero
  padding after the CMS object, the digests that verify, and when a cabinet is `unsigned` rather
  than `invalid_cab`. The 38 cases it claimed are renamed `cab-<nnn>-…` and name their entry
  (`cab-trusted` becomes `cab-006-trusted` and `cab-wrong-sip` becomes `cab-004-pe-data-type`),
  and four new `cab-…-integrity-only` cases pin that CAB-002 to CAB-005 hold under
  `--integrity-only`; no verdict moves (CAB-T001).
- The `POLICY-` index is numbered: POLICY-007 to POLICY-011 state that verification is trusted
  unless an option lowers it, that `--no-revocation` still builds the path and checks no revocation,
  that `--integrity-only` checks, for the signatures the signature policy requires, what needs no
  path and builds none, that verifying again gives the same result, and that each signature
  reports its mode in `chain_trusted` and `revocation_checked`. The 20 cases it claimed are renamed `policy-<nnn>-…` and
  name their entry (`integrity-only` becomes `policy-009-pe-integrity-only`, `policy-trusted`
  becomes `policy-011-trusted-reports-path-and-revocation` and `policy-core-trusted-pe` becomes
  `policy-007-trusted-pe`), and eight new `policy-008-…` and `policy-009-…` cases pin what
  `--no-revocation` and `--integrity-only` still check and no longer check; no verdict moves (POLICY-T002).
- The `LIMIT-` index is numbered: LIMIT-002 to LIMIT-010 state the 64-CRL store, the verification
  budget and its refusal, the depth of eight for nested signatures, the host's input,
  file-count, store and report limits, `parse`'s inspection budget, the uncharged format
  detection and the RDP usage retry's stop. The 20 cases it claimed are renamed `limit-<nnn>-…`
  and name their entry (`msi-bad-nested-depth` becomes `limit-004-msi-nested-depth-is-malformed`
  and `parse-recursive-depth8` and `-9` become `limit-008-…`); no verdict moves (LIMIT-T005).
- The `TRUST-` index is numbered: TRUST-001 to TRUST-008 state the whole-or-nothing load of a
  roots or CRL input, the PEM and DER encodings it reads, the anchor check on a root, the
  refusal of an empty input and of a partial system-root enumeration, the multi-block PEM
  and duplicate rules, and the load failure's report. The 20 cases it claimed are renamed
  `trust-<nnn>-…` and name their entry (the `cli-malformed-*` and `cli-missing-*` cases
  become `trust-008-…`); no verdict moves (TRUST-T002).
- The `ALG-` index is numbered: ALG-001 to ALG-005 state the SHA-1 opt-in, the
  RSA key-size minimum, the AppX block-map hash methods and the supported digest and
  signature algorithms. The 26 cases it claimed are renamed `alg-<nnn>-…` and name
  their entry, and one case is added (`alg-003-appx-block-algorithm-allow-sha1`); no
  verdict moves (ALG-T002).
- Cases of `tests/cases.json` that run `parse` and name a decision are renamed
  `<prefix>-<nnn>-parse-…` from `parse-<prefix>-<nnn>-…` (19 cases, CMS-016,
  TSA-005 and PATH-033; TEST-T044); no verdict moves. A case ID now starts with
  its decision's lowercase prefix and number, checked by `tests/spec.rs`.
- `tests/cases.json` drops five cases that repeated another case's input,
  command and expectation, and their twins keep every verdict:
  `powershell-independent-jsign-parser`,
  `powershell-independent-tampered-parser`, `rdp-independent-nfedera-parser`,
  `psxml-independent-ascii-parser` and `appx-publisher-parser` (TEST-T014).

## 0.3.0 — 2026-12-15

The second tagged release (BUILD-T026): like 0.2.0, a GitHub tag with source
only, no binaries (BUILD-T009 decides) and no crates.io publish. Entries since 0.2.0,
by task. The minimum supported Rust version is unchanged, 1.89, measured again
on 2026-12-15 ([release support](docs/release.md)).
Install with `cargo install --locked --git https://github.com/goatwu1993/rssig --tag v0.3.0 rssig`.

### Migrating from 0.2

Until 1.0 a consumer pins the exact version it was written against
([compatibility](docs/compatibility.md#how-rssig-changes)). Each item below is
described in full in the entries that follow, and each library change in
[Migration notes](docs/library.md#migration-notes).

- **JSON result.** A value a report does not have is left out, never `null`
  (certificate, CRL, signature, timestamp, revocation, parse, AppX and error
  details). A certificate report's `der_hex`, `sha256` and every
  `certificate_sha256` are the bytes the file holds. Digest algorithms are
  `sha256`, not `Sha256`; `asn1_tag` and a `read_failed` error's `io_kind` are
  snake-case names. Error `message`s of path and CRL failures are words, not
  Rust `Debug` text: match `code` and the new `details.failure`, never prose.
  The `resource` of the 65th path search is `path_searches` (`path_work` now
  counts issuers tried). The codes
  `invalid_arguments`, `invalid_test_suite` and `test_assertion_failed` and the
  stages `arguments` and `test_suite` are gone. `missing_next_update` and the
  `certificate_report_error` detail are no longer reported. New members:
  `file_hex`, `allow_countersignature_content_type`,
  `trust.revocation.decided_without_next_update`, `details.failure` (with
  `structure`, `present_ekus`, `signature_algorithm` and
  `public_key_algorithm`), the `name_constraint_comparisons` and
  `policy_steps` counters, `details.failure` `repeated_extension` on an
  `invalid_crl`, and the `details.reason` values
  `countersignature_content_type_not_allowed`, `no_valid_policy`,
  `any_policy_mapped` and `policy_tree_limit`. An OID is written from
  its octets (`details.oid` of an `unsupported_algorithm` is left out for a
  non-minimal arc, a `required_eku_not_found` purpose that is no OID has only
  `hex`), and a `read_failed` message no longer repeats the path.
- **Verdicts.** Accepted that was rejected: a CRL without nextUpdate (and an
  expired CRL's listing beside a CRL without nextUpdate, which no longer
  revokes), a path with a critical
  certificatePolicies, policyMappings, policyConstraints or inhibitAnyPolicy
  (such as Microsoft Time-Stamp PCA 2010 timestamps), a TSTInfo or SignedData
  OID const-oid refused, a name written as a UniversalString, a certificate its
  issuer signed over the bytes written where they are not the canonical
  encoding, an input path that is not UTF-8, a second candidate path after a
  CRL body that did not load, a later file `--fetch-crls` can now fetch for after
  a DNS timeout cut by the deadline, or a repeated-extension CRL a newer one
  replaces. Rejected that was accepted: a CRL that repeats an extension, or a
  padded OID or TSTInfo policy; a CRL body that does not load, is dropped
  unread by a limit or is reported as a failure, beside a current CRL of its
  issuer (`revocation_unknown`); a `removeFromCRL` listing in a newer CRL
  beside an older CRL without nextUpdate, which no longer releases the
  certificate; a certificate its issuer signed only over the canonical
  encoding; a path whose policies leave no valid policy, map anyPolicy,
  outgrow the policy limits or carry a malformed policy extension; a
  self-issued key-rollover path whose CRLs tie; a cabinet whose tables are
  malformed or whose folder index is continued; a name under the private tag
  0xDC (which can also move a timestamp's `tsa` match).
- **CLI.** One new option, `--allow-countersignature-content-type`; no option
  is removed or renamed. An input path that is not UTF-8 gives a JSON result
  (exit 0 or 1) where it was a panic or exit 2, and a writer that fails to
  flush is an error (exit 2).
- **Library API** (`rssig-engine`): `VerifyOptions` gains
  `allow_countersignature_content_type`; every report struct of `domain` is
  `#[non_exhaustive]` (`FileSuccess`, `ParseFileSuccess`, `FileFailure` and
  `CommandReport` have `new`); the closed vocabularies are enums
  (`DigestAlgorithm`, `CommandName`, `AppxArchitecture`, ...);
  `VerificationError::detail` and `CrlSourceError::detail` take a sealed
  `DetailValue` (`detail_if_some` for an `Option`); `AlgorithmIdentifier::oid()`,
  `SignedData::content_type()` and `TstInfo::policy` are dotted strings;
  `CertificateChoice::x509()` holds a UniversalString under the private tag
  0xDC; `CrlResponse::note_unread_body` is new; the members kept for
  historical reports are removed.
- **`tests/cases.json` and its schema.** One new optional property,
  `crl_response_pad_to`; nothing is removed from the schema. The file grows
  from 1,367 to 1,608 cases, 225 existing cases change their expectations
  (such as `Sha256` to `sha256` and the new messages) and 2 are removed
  (`crl-028-no-next-update-crl-remove-from-crl-listing-alone-is-invalid` and
  `crl-028-no-next-update-crl-revocation-alone-is-invalid`, CRL-T098).

### Added

- `CrlResponse::note_unread_body` (library): a source that holds a body back
  and reports it as a failure for a limit of its own tells the engine what the
  body claims for the request's issuer, as `fetch_each` does for a later
  over-cap body; the engine charges the read to the work budget, and
  `CrlResponse::unread_bytes` reports the bytes read (CRL-062, CRL-T118).
- A certificate or CRL whose issuer or subject writes a name value as a
  UniversalString (UCS-4) is read, as OpenSSL reads it, where it did not decode
  before: a report names the attribute `universal_string` and writes its text,
  a CRL's issuer and a timestamp's `tsa` name match as text, and a malformed
  value (a length that is no multiple of four, a surrogate or a value above
  U+10FFFF) still refuses the certificate or CRL (PATH-T006, PATH-034).

- `rssig_engine::domain::SCHEMA_VERSION`, the one place the `schema_version`
  of a report is written (LIB-T017).
- `trust.revocation.decided_without_next_update` (library:
  `RevocationReport::decided_without_next_update`, `DecidedWithoutNextUpdate`)
  lists each certificate of the chain whose revocation status a CRL without
  nextUpdate decided, as `certificate_sha256` and `crl_sha256`; it is left out
  when no such CRL decided (CRL-T098).
- New option `--allow-countersignature-content-type` (library
  `VerifyOptions::allow_countersignature_content_type`) lets a legacy (PKCS#9)
  Authenticode countersignature carry a signed contentType of id-data, as
  Microsoft's legacy timestamps do; it verifies instead of failing
  `invalid_timestamp`. The default is unchanged: any contentType in a
  countersignature fails ("countersignature must omit contentType"), now with
  `details.reason` `countersignature_content_type_not_allowed`. With the
  option any other value still fails (`countersignature_content_type_not_id_data`),
  and an RDP signature's countersignature or an RFC 3161 token is not
  affected. Every successful result reports the allowance in force in
  `allow_countersignature_content_type` (`false` for an RDP signature) (CMS-006, POLICY-006, CMS-T006).

### Changed

- The built-in CRL source (`HttpCrlSource`, used by `--fetch-crls`) no longer
  closes for the rest of the run when a DNS timeout was caused by a short
  remaining deadline: that file's verification is spent and the next file
  fetches again. A lookup that used its whole five-second wait, or the fourth
  lookup the deadline cut in a run, still closes it (every later file needing a
  CRL is `crl_fetch_aborted` without a request). The rule reads counts and the wait the lookup was given, not the
  state of an abandoned lookup's thread, so results do not depend on thread
  timing (CRL-039, CRL-T015).
- A name value of a certificate's issuer or subject or of a CRL's issuer that
  is written as a primitive PRIVATE-class tag number 28 (0xDC), which rssig
  read as an unfamiliar string before, is now refused, as OpenSSL refuses a
  name value of a class other than universal. A name that holds a value under
  that tag is compared as a whole by its bytes, where its other attributes
  compared as text before, which can move a timestamp token's `tsa` name match.
  A UniversalString in an RDN of several attributes is still refused, as before
  (PATH-034, PATH-T050).
- Library: `parse::CertificateChoice::x509()` holds a UniversalString name
  value under the private tag 0xDC (the file's octets, UCS-4); the choice's
  bytes are `as_der()` (PATH-034, `docs/library.md`).
- The `certificate_report_error` detail of `certificate_not_yet_valid`
  (lifetime signing) is removed, and the fractional-expiry `certificate_expired`
  always carries `details.certificate`: no certificate can fail to be reported
  since LIB-T018, so neither form could occur (TIME-T006, LIB-T029).
- `VerificationError::detail` takes a `rssig_engine::detail::DetailValue`
  (sealed) instead of any `impl Into<serde_json::Value>`, so an `Option`, a
  `Vec` or slice of `Option`s or `()` is a compile error rather than a `null` detail (floats are refused too: NaN
  and infinity convert to `null`, and an array `[T; N]` is no longer accepted);
  a detail that may be absent goes through the new
  `VerificationError::detail_if_some`, which leaves the member out (LIB-T028;
  migration note in docs/library.md). No JSON output changes.
- `CrlSourceError::detail` takes the same `DetailValue` instead of any
  `impl Serialize`, so an `Option` (which wrote `null`) is a compile error,
  and so are the types that serialized to ordinary JSON but are outside the
  `DetailValue` set (a float, a reference such as `&u64`, `u128`, any other
  `Serialize` struct): pass an owned value or convert it yourself. A type
  outside the set can no longer be passed to reach the `serialization_error`
  marker; the domain types in the set keep it. A detail that may be
  absent goes through the new `CrlSourceError::detail_if_some` (LIB-T030; migration note in
  docs/library.md). No JSON output changes.
- `VerificationError::detail` and `CrlSourceError::detail` drop a `null` inside
  a `Value`, `Map` or `Vec<Value>` they are given (a `null` value leaves the
  member out; an object member or array element that is `null` is dropped at any
  depth, an array's later elements moving up; a container left empty stays), and
  the engine drops one a source wrote into a `CrlSourceError`'s public `details`
  when it reports the error, so neither `detail` call nor a source's `details`
  carries `null` into a result (LIB-T031; migration note in docs/library.md). No
  JSON output a case reaches changes.
- A certificate's signature is verified over the tbsCertificate bytes the file
  holds, as OpenSSL does, not over the certificate decoded and encoded again.
  A signer or intermediate that writes out a DEFAULT DER leaves out (an
  extension's `critical FALSE`) now verifies when its issuer signed the bytes
  written, and fails `certificate_chain_invalid` (`invalid_signature`) when its
  issuer signed only the canonical encoding, which it verified before. An
  intermediate the file holds twice with one signature (canonical and
  written) is one candidate, the first in the file, as in OpenSSL; so are
  byte-identical copies of a certificate (PATH-032, PATH-009, PATH-T045).
- Removed the report members kept only for historical reports (library
  `ErrorCode::InvalidArguments`, `InvalidTestSuite`, `TestAssertionFailed`,
  `Stage::Arguments`, `TestSuite`, `CommandReport.error`,
  `CommandReport::failure`, `InformationReport`): the codes
  `invalid_arguments`, `invalid_test_suite`, `test_assertion_failed` and the
  stages `arguments`, `test_suite` are no longer written, and a report that
  names one in a result's `error` no longer deserializes. No verification
  result changes (LIB-T017).
- Every public struct in `rssig_engine::domain` is `#[non_exhaustive]`, so a
  new field is an additive change: a struct literal outside the engine no
  longer compiles. `FileSuccess::new`, `ParseFileSuccess::new`,
  `FileFailure::new` and `CommandReport::new` build the per-file and command
  documents; the JSON result does not change
  ([migration](docs/library.md#report-structs-are-non_exhaustive), LIB-T014).
- Library: `FileSuccess`, `ParseFileSuccess` and `FileFailure` gain
  `file_hex: Option<String>`, the CLI's `file_hex` for an input path that is
  not UTF-8, so a report read back keeps it; `with_file_hex` sets it after
  `new`. The CLI's JSON is unchanged except
  `details.used` and `details.requested` of a report-limit refusal for an
  input path that is not UTF-8, when the refusal falls at or before the
  result's `file_hex` (LIB-T024).
- The AppX architectures and the RDP signscope are `#[non_exhaustive]` enums
  instead of `String`s (LIB-T027): `rssig_engine::domain::AppxArchitecture`
  (`AppxIdentity::processor_architecture`,
  `AppxBundlePackageReport::architecture`) and `RdpSignScope`
  (`RdpCoverage::signscope`), with `as_str` and `Display`. They serialize to the
  strings they replace, so the JSON result does not change;
  [compatibility](docs/compatibility.md#vocabulary-values) lists every value.
  The parser's `parse::AppxIdentity::processor_architecture`,
  `BundlePackage::architecture` and `Rdp::signscope()` are the new plain enums
  `parse::AppxArchitecture` and `parse::RdpScope`.
- The closed string vocabularies of the library's report types are
  `#[non_exhaustive]` enums instead of `String`s (LIB-T016):
  `rssig_engine::domain::{CommandName, VerifiedFormat, InspectedFormat,
  CrlRole, RevocationMethod, TimestampKind, InspectionChildKind,
  AppxPackageType, AppxComponent, KeyUsageName, NameAttributeName, OidName}`.
  They serialize to the strings they replace, so the JSON result does not
  change, and [compatibility](docs/compatibility.md#vocabulary-values) lists
  every value. A consumer that compared a field to a string calls `as_str()`,
  and a report with a value outside an enum's list no longer deserializes.
  `CommandReport::new` takes a `CommandName`. The AppX parser's
  `parse::AppxDigestInput.tag` and `parse::BundlePackage.package_type` are the
  new plain enums `parse::AppxDigestTag` and `parse::BundlePackageType`.
- A verification's path searches are charged to its budget as they work
  instead of reserving a whole search each (LIMIT-T015, LIMIT-001):
  `details.resource` of a `resource_limit_exceeded` is now `path_searches`
  (64 searches per verification) where it was `path_work` for the 65th
  search. `path_work` now counts issuers tried, and `name_constraint_comparisons`
  and `policy_steps` are new counters; with the engine's fixed budget they
  cannot be exhausted (each allowance is 64 searches' worth of a per-search
  limit), so no file the limits did not already reject changes its result.
- Error messages of the certificate path and CRL checks are written in words,
  not as Rust `Debug` text (LIB-T021). Codes and stages do not change.
  `certificate chain validation failed: UnsupportedSignatureAlgorithmContext(...)`
  becomes `certificate chain validation failed: unsupported signature
  algorithm 1.2.840.113549.1.1.5`; `CertExpired { time: UnixTime(..), .. }`
  becomes `a certificate in the path has expired` (`details.validation_time`
  and `details.not_after` are as before); `UnknownIssuer` becomes `no issuer
  chains the signer certificate to a configured trust anchor`;
  `unsupported or malformed CRL: UnsupportedDeltaCrl` becomes `unsupported or
  malformed CRL: the CRL is a delta CRL`. New details name the failure for
  each `certificate_chain_invalid` and `invalid_eku` path failure:
  `details.failure` in snake case (`bad_der`, `end_entity_used_as_ca`,
  `unsupported_signature_algorithm`, `required_eku_not_found`, ...), with
  `details.structure` for `trailing_data`, `details.present_ekus` (each
  purpose `{oid, hex}`, PATH-T044) for `required_eku_not_found`, and `details.signature_algorithm` and
  `details.public_key_algorithm` (`{oid, hex}`) for an unsupported or
  mismatched algorithm; an `unsupported_or_malformed` CRL has
  `details.failure` and `details.structure` too. An OID in a message is its
  value, where webpki's `Debug` text printed an arc of two octets or more
  shifted (`2.177.131075`). A signer or root the builder cannot read says why
  in words (`invalid signer certificate: a certificate is not valid DER`),
  with the code and stage its caller gives it, as before.
  What is accepted or rejected is unchanged (PATH-026, CRL-057).
- An RDP `invalid_eku` error never writes `details.certificate` as `null`
  (RDP-T006); since LIB-T018 the signer's report always exists, so the member
  is always present (LIB-T029). What is accepted or rejected is unchanged.
- A CRL without nextUpdate now counts as current, supplied or retrieved, as
  OpenSSL, BoringSSL and Bouncy Castle treat it (CRL-002, CRL-T098). A
  correctly signed, in-scope one that does not list a certificate clears it,
  where it was `invalid_crl` with `details.reason` `missing_next_update`: such
  a file now verifies. A newer one clears an older CRL's listing, and alone a
  removeFromCRL listing in it releases the certificate (CRL-016). It is still
  `crl_not_yet_valid` before its thisUpdate, and a source is still not asked
  to replace it. The reason `missing_next_update` is no longer reported. Being
  usable, it also stops a newer CRL's removeFromCRL listing from releasing a
  certificate (CRL-016): that pair, which verified, is now
  `certificate_revoked`. Beside it, an expired CRL's listing does not count,
  newer or older, as beside any current CRL (CRL-016), so such a pair now
  verifies.
- Which of several usable CRLs of one issuer with the same thisUpdate decides
  no longer depends on the order they are given (`--crl`, or what a source
  returns), where the first loaded decided (CRL-058, CRL-059, CRL-T101). On a
  self-issued key-rollover path, a key's CRLs that tie, one naming the key in
  its authorityKeyIdentifier and one naming none, now reject the path in both
  orders (`certificate_chain_invalid`, `ambiguous_issuer_keys`), where it
  verified when the identified CRL came first. `decided_without_next_update`
  names the tied CRL without nextUpdate, and `details.crl` of
  `certificate_revoked` the smallest of equally new listings, in every order.
- The error of a certificate with no usable CRL names the same CRL whatever
  the order they are given (`--crl`, or what a source returns): of equally
  ranked unusable CRLs, `details.crl` of `crl_expired`, `invalid_crl` and the
  like is the one with the smallest encoding, where the first loaded was named
  (CRL-059, CRL-T102), with that CRL's own message and `details.reason`.
  The code, stage and verdict do not change.
- A CRL, or one of its entries, that repeats an extension is now rejected:
  `invalid_crl` at `revocation` with `details.reason`
  `unsupported_or_malformed` and `details.failure` `repeated_extension`, for
  any extension, as Bouncy Castle refuses it and OpenSSL fails or marks
  invalid most. rssig used such a CRL, reading its first authorityKeyIdentifier and
  ignoring a repeat of an extension it does not know; it is
  now unusable, like one that marks its cRLNumber critical (CRL-052): alone it
  is `invalid_crl`, and a certificate such a CRL listed is no longer
  definitely revoked, so with `--fetch-crls` a source's newer usable CRL that
  omits it decides and the file now verifies; beside a usable CRL its listing
  still revokes (owner's answer, 2026-12-09; CRL-060, CRL-T068). A repeated
  issuingDistributionPoint, reasonCode or invalidityDate was rejected
  before, and is unchanged.
- `VerificationError::detail` takes `impl Into<serde_json::Value>` instead
  of any `impl Serialize`, so it can no longer panic on a value that does not
  serialize (LIB-T023). Pass a `Value`, a string, bool, an integer of 64
  bits or fewer or a float by value, an `Option` or `Vec` of these, or a domain type: `ErrorCode`, `Stage`,
  `CertificateReport`, `DigestReport`, `DistinguishedName`,
  `CrlRetrievalReport` and `VerificationError` now implement
  `From<T>` and `From<&T>` for `serde_json::Value`. Convert any other value
  with `serde_json::to_value` first (migration note in docs/library.md). No
  JSON output changes.
- A cabinet with no per-cabinet reserve is walked like a signed one before it
  is reported `unsigned`: an empty one, one whose folder, file or data tables
  are malformed or overrun the cabinet, or one whose per-folder or
  per-datablock reserve sizes do not fit, is now `invalid_cab` at `cab`. A
  file whose folder index marks a folder continued across cabinets (0xFFFD to
  0xFFFF) is `invalid_cab` whatever the folder count, so a signed cabinet with
  0xFFFE or more folders and such a file, which parsed and could verify
  before, is now rejected (CAB-T005).
- An AppX report leaves out an architecture it does not have instead of
  writing `null` (APPX-T004): `appx.identity.processor_architecture` for a
  manifest Identity without a `ProcessorArchitecture`, and a bundle package's
  `architecture` (which a verification always writes: a bundle entry without
  an `Architecture` is `neutral`). What is accepted or rejected is unchanged.
- A `read_failed` error leaves out `details.os_error` when there is no OS
  error, as for an input refused as not a regular file (such as a directory,
  a FIFO or a device), instead of writing `null` (LIB-T022). What is
  accepted or rejected is unchanged.
- A `crl_retrieval.failures` entry leaves out `url` when it names no point
  (a failure or rejected body about no point, or about a URL outside the
  request) instead of writing `null`, as an artifact's `url` already is
  (CRL-T029). What is accepted or rejected is unchanged.
- An `unsupported_algorithm` error leaves out `details.oid` when the
  algorithm's OID does not decode to a dotted form (for example one whose
  last byte still has its continuation bit set), instead of writing `null`;
  `details.oid_value_hex` always gives its bytes (ALG-T006). What is
  accepted or rejected is unchanged.
- An `unsupported_algorithm` error's `details.oid` is written only when the
  dotted form encodes back to exactly the bytes in `details.oid_value_hex`.
  A non-minimal arc (`2a 80 01`, which was reported as `1.2.1`) now has no
  `oid`, and an OID the earlier decoder refused or misread (`2a 03`, an arc
  past `u32::MAX`) is reported as written (ALG-T007). What is accepted or
  rejected is unchanged.
- A `parse` report leaves out a value it does not have instead of writing
  `null` (INSPECT-T002): a CMS's `content_der` (detached), an algorithm's
  `parameters_der`, a certificate choice's `certificate` (an opaque
  alternative), `inspection.tst_info`, a child's `cms`, `countersigner` and
  `parsed_time`, and a time's `fractional_seconds`. What is accepted or
  rejected is unchanged.
- A signature, timestamp or revocation report leaves out a value it does not
  have instead of writing `null` (LIB-T013): a signature's `timestamp`,
  `timestamp_verification`, `page_hashes` and `trust`,
  `timestamp_verification.trust`, and `trust.revocation.method` (of a
  signature and of its timestamp). A `timestamp_in_future` error's
  `details.fractional_seconds` is likewise left out for a time without a
  fraction. What is accepted or rejected is unchanged.
- A certificate or CRL report leaves out a value it does not have instead of
  writing `null` (LIB-T012), in `verify` and `parse` output: a name
  attribute's `name` and `value`, every OID report's `name` (such as
  `extended_key_usage.usages[].name`, `signature_algorithm.name` and
  `trust.required_eku.name`), a certificate's `extended_key_usage`,
  `key_usage` and `basic_constraints`, `basic_constraints.path_length`, and a
  CRL's `next_update`. An error's `details.crl` and `unusable_crl.details.crl` are
  likewise left out when no CRL report can be given. What is accepted or rejected is unchanged.
- Digest algorithms and ASN.1 tags in the JSON result are documented values,
  not Rust `Debug` text (LIB-T015). `digest_algorithm` and every digest
  report's `algorithm` (also `appx.block_map.algorithm`,
  `details.digest.algorithm` and `details.page_hashes.algorithm`) change `Sha1`, `Sha256`, `Sha384`, `Sha512` to
  `sha1`, `sha256`, `sha384`, `sha512`, typed in the library as the new
  `rssig_engine::domain::DigestAlgorithm` instead of `String`. A name
  attribute's `asn1_tag` changes from `der`'s `Debug` text to the snake-case
  names of [ASN.1 tags](docs/compatibility.md#asn1-tags), for example
  `Tag(0x0c: UTF8String)` to `utf8_string`, `Tag(0x13: PrintableString)` to
  `printable_string`, `Tag(0x16: IA5String)` to `ia5_string`,
  `Tag(0x12: NumericString)` to `numeric_string`,
  `Tag(0x1e: BMPString)` to `bmp_string`, `Tag(0x14: TeletexString)` to
  `teletex_string`, `Tag(0x1a: VisibleString)` to `visible_string`, and
  `Tag(0xa0: CONTEXT-SPECIFIC [0] (constructed))` to
  `context_specific_0_constructed`. What is accepted or rejected is unchanged.
- A `read_failed` error's `details.io_kind` is a documented snake-case name,
  not Rust `Debug` text (LIB-T020): `NotFound` to `not_found`,
  `PermissionDenied` to `permission_denied`, `IsADirectory` to
  `is_a_directory`, `NotADirectory` to `not_a_directory`, `InvalidFilename` to
  `invalid_filename`, `InvalidInput` to `invalid_input`, `ResourceBusy` to
  `resource_busy`, `TimedOut` to `timed_out`, `StaleNetworkFileHandle` to
  `stale_network_file_handle` and `OutOfMemory` to `out_of_memory`; every
  other kind, such as `Uncategorized` for an `EIO`, `FilesystemLoop`,
  `WouldBlock` or `Other`, is now `other`. The vocabulary is listed under
  [`read_failed`](docs/problems.md#read_failed). What is accepted or rejected
  is unchanged.
- Certificate paths are built by rssig's own builder, in every verifying
  build (the `no_std` `verify-core` included), where 0.2.0 used webpki: it
  reads each configured root with its anchor reading, accepting and refusing
  the same roots with the same `TrustLoadError`, and path errors come from its
  own reports. The switch moved no verdict; the other entries that did say so
  (PATH-T028, PATH-T029, [path builder](docs/path-builder.md)).
- No product build compiles webpki: rssig reads CRLs with its own reader, which
  admits and rejects exactly what webpki 0.103.16 did, with the same reports,
  and webpki is an optional dependency of `rssig-engine` that only test-only
  features enable (CRL-T093).
- Certificate policies are processed by RFC 5280 section 6.1 on every
  certificate path, with anyPolicy as the initial policy set and no explicit
  policy, policy-mapping inhibition or anyPolicy inhibition required
  ([PATH-027](docs/path.md#path-027-certificate-policies-are-processed-by-rfc-5280-section-61-with-fixed-inputs)).
  rssig now accepts a path whose certificates mark certificatePolicies,
  policyMappings, policyConstraints or inhibitAnyPolicy critical (such as a
  timestamp chain through Microsoft Time-Stamp PCA 2010), and rejects, with
  `certificate_chain_invalid` at `certificate_chain`, a path whose policy
  constraints leave no valid policy where one is required
  (`details.reason` `no_valid_policy`, critical or not), that maps anyPolicy
  (`any_policy_mapped`), whose policy tree would exceed 1,000 nodes or
  take its search past 100,000 policy steps (`policy_tree_limit`), or whose policy extension or
  qualifier does not decode, or whose policyConstraints is empty
  (`malformed_extension`; PATH-028, PATH-029, PATH-030).

### Fixed

- Format detection scans its input once for every text marker instead of once
  per marker and encoding: 128 MiB of random bytes took 36.5 s in a debug
  build and 4.2 s in release before `unsupported_format`, and now take 2.2 s
  and 0.16 s. What is detected does not change. Detection is still not
  charged to the budget: library input over 128 MiB is `unsupported_format`
  when it matches no format and `resource_limit_exceeded` when detection names
  one, and through the CLI the per-file input limit decides first (LIMIT-T014).
- An RDP signature's usage search judges a failure by the typed error
  `VerificationError::from_internal` reports, the outermost one, as the rest of
  the engine does. No verdict moves; a revocation failure below a parser error
  keeps the causes `from_internal` gives it, without the parser's summary as an
  extra cause (CRL-027, CRL-T061).
- A CRL body a source returns that does not load (a padded OID, a valid OID
  const-oid refuses, any other refusal that leaves a DER CRL envelope) that claims the
  issuer of the certificate asked about now leaves that issuer's status
  unknown (`revocation_unknown`) unless a usable CRL of the issuer with a later
  thisUpdate decides; before, it was skipped and another current CRL that
  listed nothing decided good, which could hide the revocation it held
  (CRL-061, CRL-T111). So does a CRL body dropped by the retained-CRL cap of
  64. A rejection: a file that verified beside such a body now ends
  `revocation_unknown`.
  The builder then tries another candidate path, as it does after a
  revocation (CRL-017), so a file whose first accepted path main rejected as
  `ambiguous_issuer_keys` can now verify by a second one; the owner approved this
  accept-more consequence (2026-12-10).
- A CRL body a source returns whose base64 has bits set in its last character
  that no octet uses (`QR==` for `QQ==`) leaves its issuer's status unknown
  too, as any body CRL-061 reads; before, it was skipped when a current CRL of
  the issuer decided good, though OpenSSL and Bouncy Castle ignore those bits
  and read the CRL it holds. The loader still refuses the CRL (`invalid_crl`).
  A rejection: a file that verified beside such a body now ends
  `revocation_unknown` (CRL-061, CRL-T114).
- The same holds for a body a source returns that rssig drops unread by its own
  limits: one over 8 MiB or past the request's byte allowance (32 MiB less
  what the store already holds), or any body of a response with more than 64
  bodies, or with more bodies and failures than 64 plus one per point offered
  (only a custom `CrlSource` returns either). One that is a CRL envelope claiming the issuer of the certificate
  asked about now leaves that issuer's status unknown (`revocation_unknown`)
  unless a usable CRL of the issuer with a later thisUpdate decides; before,
  another current CRL that listed nothing decided good. Reading its envelope is
  charged to the work budget, so a body the budget cannot afford to read ends
  the run with `resource_limit_exceeded` (a response past the 64 bodies no
  longer costs nothing). A rejection, with the candidate-path consequence of
  the CRL-061 entry (CRL-T111) above: a file whose first accepted path main rejected as
  `ambiguous_issuer_keys` can verify by a second one; the owner approved this
  accept-more consequence for these bodies too (2026-12-10) (CRL-062, CRL-T112).
- A custom `CrlSource` built on `fetch_each` that returns a second or later body
  over 8 MiB (or past the request's allowance) in one response no longer leaves
  it no evidence: `fetch_each` still reports it as a failure without its bytes,
  but reads its CRL envelope as it passes, and one claiming the issuer of the
  certificate asked about leaves that issuer's status unknown, as the first
  such body does; before, another current CRL of the issuer that listed nothing
  decided good, though the body was read. The engine charges the bytes read to
  the work budget as for the first. A rejection, with the candidate-path
  consequence of the entry above, which the owner approved for markers from
  bodies dropped unread (CRL-062, CRL-T116). `HttpCrlSource`, which never
  returns such a body, is unchanged.
- The CRL envelope that leaves a status unknown (CRL-061) is now read through
  the lengths OpenSSL and Bouncy Castle read though DER forbids them: a
  non-minimal length, or an indefinite one ended by `00 00`, on the outer
  SEQUENCE, the tbsCertList, its fields or the issuer Name. A revoking CRL
  written so, returned beside another current CRL of its issuer, used to be
  skipped and now leaves the status `revocation_unknown` unless a newer CRL of
  the issuer decides, as a revoking CRL the loader refuses for another reason
  does. A rejection: a file that
  verified beside such a body now ends `revocation_unknown`. The CRL is
  still not loaded. With the candidate-path consequence of the CRL-061 entry
  above, a file whose first accepted path main rejected as
  `ambiguous_issuer_keys` can verify by a second one (CRL-T113).
- `HttpCrlSource` no longer lets a body it fetched leave no evidence when it
  answers a repeat of its URL with a failure: a kept body over the later
  request's room (`crl_response_bytes`), past its 16 MiB replay allowance
  (`crl_replay_bytes`) or the 65th of a response (`crl_response_entries`) is
  still read for what it claims for that request's issuer, and one claiming it
  leaves the issuer's status unknown. Before, a body that did not load and
  claimed the issuer of the second certificate that listed its URL was read
  only for the first certificate's issuer, so another current CRL of the second
  issuer that listed nothing decided good; the same for a kept body at a point
  the call never reached after an abort or once the request's bytes were spent.
  The failures and CRL-039's limits are
  unchanged, but the engine charges the read to the work budget, so a run that
  replays many large bodies can now end with `resource_limit_exceeded` where it
  used to finish. A rejection, with the candidate-path consequence of the
  CRL-061 entry (CRL-T111) above, which the owner approved for these markers,
  which the CLI's own source reaches (2026-12-15; CRL-062, CRL-T118).
- Every OID of a certificate or CRL is written from its octets, and a padded
  one is refused (PATH-033, ALG-T008, and PATH-T015, which it answers). The
  decoder (x509-cert, const-oid) printed a padded arc (`55 04 80 03` as
  commonName, `55 1d 80 0f` as keyUsage) as another OID and cut a valid arc of
  2^32 or more to 32 bits, in a name attribute's type, an extension id (a CRL's
  and a CRL entry's too) or an AlgorithmIdentifier, so a report named an OID
  that was not in the file and an extension could pass for another. A
  certificate or CRL with a padded OID is now refused: an embedded certificate
  is `malformed_cms` at `cms` where the file verified (`parse` too), a
  configured root or CRL is exit 2 (`invalid root encoding` or `invalid CRL
  encoding ...: malformed OID`). A valid arc of 2^32 or more is accepted, as
  before, and read exactly: every `oid` a certificate or CRL report prints,
  every attribute's short name and every comparison of an extension id is made
  from the octets (the report named `55 04 90 80 80 80 03` commonName and listed
  its value among `common_names`). A purpose of an extKeyUsage written with a
  padded arc is no longer reported as another OID: the report lists the
  extension in `undecoded_extensions` as `malformed_extension`. A valid OID
  const-oid refuses (fewer than three or more than 39 octets, a first
  sub-identifier of 120 or more, an arc of five octets whose last is 0x10 or
  more or of six or more) still fails the certificate or CRL, as before; the
  owner has decided to read them (ALG-T009). Two changes follow for inputs that
  carry such an OID: an AppX package whose signing certificate has a name
  attribute of type `55 04 90 80 80 80 03` (2.5.4.4294967299, which const-oid
  printed as commonName) no longer matches a Publisher `CN=...`
  (`appx_publisher_mismatch`), and a CRL a source returns whose only fault is a
  padded OID is now refused (`invalid_crl` in `crl_retrieval`) where it loaded
  and revoked; what a refused body does to its issuer's status is CRL-061.
- A TSTInfo policy is read as the DER OID it is (TSA-005, TSA-T011), with
  `exact_oid` instead of const-oid. `06 03 2a 80 01`, a padded arc const-oid
  read as 1.2.1, is now `invalid_timestamp` at `timestamp` where it verified.
  A valid policy const-oid refused now verifies where the token failed: one
  of fewer than three octets (`06 02 2a 03`, 1.2.3), one of more than 39, one
  with an arc past `u32::MAX` and one whose first sub-identifier is 120 or more
  (`06 03 88 37 01`, 2.999.1); an arc past 128 bits is still rejected. The
  library's `TstInfo::policy` is the dotted `String` (an `ObjectIdentifier`
  before), and `parse` and `SignedData::inspect` read the policy the same way:
  a non-DER policy is now `malformed_cms` for the file, and a report's
  `inspection.tst_info.policy` is the exact dotted form (const-oid had cut some
  five-octet arcs to 32 bits).
- Every OID of a SignedData envelope is read as the DER OID it is (CMS-016,
  INSPECT-T004), with `exact_oid` instead of const-oid: a digestAlgorithms
  entry, a TSTInfo's messageImprint algorithm, the encapsulated content type
  and the OIDs inside an opaque CertificateChoice, and (`parse` only) a
  SignerInfo's algorithms; `verify` still reads those by their octets
  (ALG-T007).
  `parse` now reports a valid OID const-oid refused (`2a 03` as 1.2.3, one of
  more than 39 octets, a first sub-identifier of 120 or more such as 2.999.1,
  an arc past `u32::MAX` as written, not cut to 32 bits)
  in `content_type`, `digest_algorithms[].oid` and
  `tst_info.imprint_algorithm.oid` where the file failed `malformed_cms`, and a
  padded arc (`2a 80 01`, which printed as 1.2.1) is now `malformed_cms`.
  `verify`: a digestAlgorithms entry that is a valid OID no digest names is
  `unsupported_algorithm` with its `details.oid` (it was `malformed_cms` for
  `2a 03`), a TSTInfo imprint algorithm `2a 03` is `unsupported_algorithm` and
  `2a 80 01` is `invalid_timestamp` (the reverse before), a padded OID in a
  digestAlgorithms entry or an opaque CertificateChoice is `malformed_cms`
  (the choice verified), and a valid OID inside an opaque CertificateChoice no
  longer fails the file. In the library `AlgorithmIdentifier::oid()` and
  `SignedData::content_type()` return `&str`, the dotted arcs (an
  `ObjectIdentifier` before).
- A purpose in a `required_eku_not_found` failure whose octets are no OID (an
  arc left open at the end, a leading 0x80 octet) is no longer shown as a
  different, valid-looking OID, possibly the very purpose the message says is
  missing: it has no `oid`, only its octets as `hex`, and the message says
  `(not an OID)`; an arc past 56 bits is exact (PATH-T044).
- A certificate report's `der_hex`, and its `sha256` and the signature's
  `certificate_sha256`, are now the bytes the certificate was decoded from
  (the embedded certificate as the file holds it, the configured root as
  given), not the decoded certificate encoded again. They differ for a
  certificate that decodes and does not re-encode to itself, such as one that
  writes out `critical FALSE` on an extension, which was reported with other
  bytes and the fingerprint of those (LIB-T018, PATH-031).
- A revocation result names a certificate by the bytes it was decoded from, as
  its report in `chain` does: the `affected_certificate` of a revocation error,
  the `certificate_sha256` of a CRL retrieval failure or artifact and of
  `decided_without_next_update`, the certificates of
  `certificates_without_crl`, `certificates_with_expired_crl` and
  `certificates_with_replaceable_crl`, and the certificate a `CrlSource` is
  asked about (`CrlRequest::certificate`) were the certificate encoded again.
  The JSON changes only for a certificate that decodes and does not re-encode
  to itself, such as one that writes out `critical FALSE` on an extension;
  `details.certificate_sha256` of the path errors and of CRL-054's
  `invalid_key_usage` follows below (CRL-T109, PATH-T030).
- `details.certificate_sha256` of the path errors (PATH-006, PATH-013,
  PATH-014, PATH-028, PATH-030) and of CRL-054's `invalid_key_usage` is now the SHA-256
  of the bytes the certificate was decoded from, the `sha256` of its report
  where one is given, not of the certificate encoded again. It changes only for a
  certificate that decodes and does not re-encode to itself, such as one that
  writes out `critical FALSE` on an extension; the error was left without it
  for one that does not encode at all, and now always has it (PATH-T030).
- A rejected path's `crl` detail whose CRL report does not serialize is now
  reported as `{"serialization_error": "<message>"}` instead of being left
  out (LIB-T025); a CRL source's detail of a type outside the `DetailValue` set
  is a compile error (LIB-T030, above). Neither happens for a value
  rssig itself records today.
- An input path that is not UTF-8 no longer panics or ends the command with
  a plain-text error (CLI-T003). Its result is in the one JSON document like
  any other: `file`, and a `read_failed` error's `details.file`, give the path
  with each sequence that is not UTF-8 replaced by U+FFFD, and a new member
  `file_hex`, beside each, gives the path's exact bytes in lowercase hex; a
  UTF-8 path carries no `file_hex`, and `file_hex` counts toward a report
  limit like any other member of the result. A `read_failed` error's `message` and `detail` no
  longer repeat the path (`reading the input: <error>`), which stays in
  `file` and `details.file` (the root problem, when a read failure supplies
  it, no longer names the input), and for a path that is not UTF-8 a failure result's
  64 KiB diagnostic reserve grows by the bytes that name it (`details.limit`
  reports the grown reserve). A result that does not serialize is that
  file's `internal_error` instead of a misreported `resource_limit_exceeded`.
  The CLI now flushes its output, and a writer that fails to flush is an
  error returned to the caller (exit 2 from the binary) where it was
  ignored. A file with such a path is now verified and reported like any
  other: one whose signature verifies, which ended with exit 2 before its
  result could be written, now gives `ok: true` and exit 0. No verdict of a
  file whose path is UTF-8 changes.

### Known to fail

A run over real signed files on 2026-12-15 (Microsoft.Web.WebView2
1.0.4370.26 against the Microsoft Root Certificate Authority 2001, 2010 and 2011
roots with `--fetch-crls`; none committed) verified 49 of the 50 signed
`.dll` and `.exe` files, and both `.winmd` files, with no option, where 0.2.0
verified 22 of the 50 on the same inputs. The one that does not, and the open
limits of 0.2.0 that remain:

- `tools/wv2winrt/System.Numerics.Vectors.dll` is signed with SHA-1:
  `weak_algorithm` without `--allow-sha1`, and with that and
  `--allow-countersignature-content-type` it is still `certificate_chain_invalid`,
  because its certificate chain carries SHA-1 signatures, which rssig does not
  support ([algorithms](docs/alg.md); POLICY-T011 designs presets for such
  files).
- Security catalogs (`.cat`) and other unsupported formats are
  `unsupported_format` (CAT-T001).
- A cabinet whose header reserve is not a signature header, such as an empty
  6,144-byte reserve, is `invalid_cab` (CAB-T004); multi-disk cabinets are
  unsupported.
- RSA keys under 2048 bits and SHA-1 digests are rejected by design (SHA-1
  needs `--allow-sha1`).

## 0.2.0 — 2026-12-03

The first tagged release: a GitHub tag with source only, no binaries and no
crates.io publish (BUILD-T007). Entries since the baseline below, by PR.
Install with `cargo install --locked --git https://github.com/goatwu1993/rssig --tag v0.2.0 rssig`.

### Added

- `--require-critical-tsa-eku` and `VerifyOptions::require_critical_tsa_eku`:
  the critical-TSA-EKU policy, RFC 3161's requirement that a TSA
  certificate's extKeyUsage be critical; every successful `verify` result reports it
  in `require_critical_tsa_eku`, and a TSA EKU failure names what it failed
  in `details.reason`: `tsa_eku_missing`, `tsa_eku_not_exclusive` or
  `tsa_eku_not_critical` ([TSA-003](docs/tsa.md), [POLICY-005](docs/policy.md),
  TSA-T008, #158).
- `--signatures all|any` and `VerifyOptions::signatures`: `all` (the default)
  requires every signature, `any` accepts a file when one signature, primary or
  nested, verifies completely; every result lists `signature_policy` and each
  signature's outcome ([POLICY-001](docs/policy.md), #134). Under `any`, an
  MSIX/AppX bundle member binds to the bundle through any signer verified on
  both sides (#146).
- Opt-in, bounded HTTP CRL retrieval (`--fetch-crls`) through an injectable
  per-certificate `CrlSource`, with the request, URL, byte and time limits in
  the source (#36, #60, #91, #92, #95). The built-in source refuses
  private-use and special-use names and nonpublic addresses before resolving
  (#111, #133).
- An injectable diagnostic `Logger` (#57).
- `no_std + alloc` parsing and a shared verification core; parsers for CAB,
  NAVX, scripts and RDP; structured CMS signer, nested-signature and timestamp
  inspection; explicit verification policy constructors; typed trust loading
  errors (#23, #24, #26, #27, #29, #30, #31, #32).
- The workspace is split into the `rssig-engine` library and the `rssig`
  application (#94).

### Changed

- A TSA certificate whose extKeyUsage holds only timeStamping verifies
  whether or not the extension is critical, unless
  `--require-critical-tsa-eku` or `VerifyOptions::require_critical_tsa_eku`
  (Added) is set; one with any other usage, or with no extKeyUsage, still
  fails `invalid_eku` at `timestamp` ([TSA-003](docs/tsa.md), TSA-T008, #158).
- A file that matches no supported format is `unsupported_format` at `input`,
  not `invalid_pe` at `pe`; a security catalog is named in
  `details.recognized_format: security_catalog`, and a file that starts with `MZ` stays
  `invalid_pe`. `format::detect` returns that error instead of `Format::Pe`.
  `verify_with_crl_source` reports every error with the `causes` the CLI
  reports, as `Verifier` does: before, a retrieval configuration error or
  `crl_fetch_aborted` it raised itself had none (CAT-T002, #157).
- An MSIX/AppX manifest Publisher is read by Microsoft's Identity Publisher
  grammar instead of RFC 4514. It fails as `invalid_appx` when its RDNs are
  joined by a bare comma (`CN=a,O=b`), when it has a multi-valued RDN (`+`),
  a backslash (RFC 4514 escapes included), a `#` hex value, an unquoted value
  with `+`, `=`, `"`, `<`, `>`, `#`, `;`, a newline or white space at an edge, a
  quoted value that is empty, holds a line break or needs no quotes
  (`CN="a"`), or more than 8192 characters, and when a key is not a keyword of its schema
  (`cn`, `st`, `title`, `postalcode`, `Email`, a bare dotted OID such as
  `2.5.4.3`). Several of these read before: a bare comma, a multi-valued
  RDN, RFC 4514 escapes, an unquoted value with `=`, `"`, `<`, `>`, `;`, a
  later `#` or white space at an edge (read as text), a needlessly quoted
  value (read with its quotes) and keys such as `cn` or `2.5.4.3`
  (APPX-T006, #159).
- An MSIX/AppX manifest Publisher fails as `invalid_appx` when a keyword's
  value is empty or in the `#` hex form (`CN=#0c…`), when a value ends inside
  an escape (`CN=a\`, which read as `CN=a`), and when a Windows 8
  (2010) package manifest names `Description`, `PostalCode` or `dnQualifier`
  by keyword instead of `OID.<oid>` (APPX-T005, #156).
- Revocation is checked per certificate on each candidate path, and the best
  CRL of an issuer decides: a stale, delta, indirect, unsupported or
  out-of-scope CRL is set aside beside a usable one (#60, #64, #65).
- A CRL issuer's name matches a certificate's by RFC 5280 comparison, across
  the common string types (#79, #82).
- A CRL that marks its cRLNumber critical is unusable (#130).
- A CAB with the reserve flag set and `cbCFHeader` = 0, whatever its
  per-folder and per-datablock reserve sizes, is reported `unsigned`, not
  `invalid_cab`; reserve sizes past `cbCabinet` are reported as such (#155).
- A certificate listed with reason removeFromCRL in the only usable CRL is
  released, not revoked (CRL-016, #150).
- An RFC 3161 timestamp whose TSTInfo carries the optional `tsa` name is
  accepted when that name is the TSA certificate's subject (by RFC 5280 name
  comparison) or one of its subjectAltName entries, as in every Microsoft
  RFC 3161 timestamp, and rejected otherwise with `details.reason`
  `tsa_name_mismatch`; a malformed `tsa` field, or a subjectAltName that has
  to be searched and does not decode, is rejected without that reason. Before,
  any `tsa` name was rejected at once, so a broken token carrying one now
  reports its own failure (`timestamp_imprint_mismatch`,
  `timestamp_in_future`, `content_digest_mismatch` at `cms`) instead of
  `invalid_timestamp`. TSTInfo extensions are still rejected (TSA-006,
  TSA-008, #153).
- A configured root whose KeyUsage is present without cRLSign no longer issues
  usable CRLs; a root with no KeyUsage still does (CRL-015, #135).
- A signing leaf or intermediate fails the path when an extension rssig or
  webpki decodes does not decode (PATH-013, #97), when it repeats any
  extension (PATH-014, #102), or when it marks critical an extension rssig does
  not process (PATH-006, #124). A certificate report marks a basicConstraints,
  keyUsage or extKeyUsage it cannot decode instead of failing (#108).
- An RDP signer is reported `untrusted_root` before its EKU is read when no
  root is configured (#113).
- Fractional timestamp expiry is checked during path building (#109).
- Repeated signed attributes that RFC 5652 does not limit are accepted (#73);
  ambiguous signer certificates are rejected (#38).
- Error `causes` keep every context an earlier conversion reported, and a
  parser error's code, kind and `details.scope` come from the chain entry that
  decides them (#117, #120, #129, #138, #140).
- Retrieval diagnostics: engine limits are recorded and the verifier's result
  kept (#100); a response naming a URL outside the request, a refused body and
  a redirect target are each recorded under the right point (#112, #121, #128,
  #141); a limit failure's `detail` matches its `message` (#132).
- `TrustReport.lifetime_signing` is required: a report without the field no
  longer deserializes (#96).
- When an RDP signer fails every usage and a revocation is the source of
  another error, the merged failure keeps the outer error's messages in its
  `causes` (#89).
- The hidden public `cli::command()` is removed (#115). `anyhow` no longer
  appears in the public API (#61).

### Fixed

- `--fetch-crls` sends HTTP/1.1 requests instead of HTTP/1.0, so a CRL server
  that refuses HTTP/1.0 with `426 Upgrade Required` (www.microsoft.com does)
  now serves its CRL: Microsoft-signed files that ended `revocation_unknown`
  can verify (CRL-T086, #154). Chunked and encoded 200 and redirect responses,
  and interim 1xx responses, stay refused; another refused status, in a head
  that parses within the header limits, is reported as `crl_fetch_failed`
  with its `http_status` whatever its framing.
- An MSIX/AppX manifest Publisher whose `OID.` key has an arc of 2^28 or
  more (`OID.2.25.4294967295=…`) fails as `invalid_appx` instead of
  crashing rssig, and an `OID.` arc such as 128 or 16384 is read as spelled
  instead of as another OID (2.5.4.128 was read as 2.5.4.0) (APPX-T006,
  #159).
- An MSIX/AppX manifest Publisher written as Windows writes it verifies: RDNs
  separated by a comma and a space (`CN=a, O=b`), and values in quotes with
  `""` for a quote (`O="Contoso, Inc."`). Both failed to verify before: as
  `invalid_appx`, or, for a single-RDN Publisher whose quoted value holds
  no comma or `+`, as `appx_publisher_mismatch`, since the quotes were read
  as part of the value. The comparison with the signer's subject is unchanged (APPX-T006,
  #159).
- An MSIX/AppX manifest Publisher may name its attributes by the keywords of
  its schema's Identity Publisher pattern; `S`, `T`, `E`, `G`, `I` and
  `OID.<oid>`, and in a Windows 10 package or bundle `POBox`, `Phone` and
  `X21Address`, failed as `invalid_appx` before. The comparison with the
  signer's subject is unchanged (APPX-T005, #156).
- PE hashing covers the gaps between sections and excludes the certificate
  table, and digest layouts are validated (#21, #22).
- Aggregate verification budgets and CLI input and report memory are bounded
  (#34, #35).
- CMS structure and signature binding, timestamp structure and multiplicity,
  lifetime signing, anchor reporting and root and CRL loading diagnostics are
  hardened (#37, #40, #41, #42, #43); non-applicable, unscoped-partition and
  wrong-authority CRLs are excluded (#44, #45, #46, #48, #55).
- The RDP usage search stops after a failure no other EKU can change (#119).

### Known to fail

A run over real signed files on 2026-12-03 (Microsoft.Web.WebView2
1.0.4370.26 against the Microsoft roots with `--fetch-crls`, and the jsign,
osslsigncode and relic samples; none committed) verified 22 of 50 signed
WebView2 files and found these open limits, each with its task:

- Files whose timestamp chains through Microsoft Time-Stamp PCA 2010 (Microsoft
  timestamps of about 2010 to 2021) fail `certificate_chain_invalid`: that CA
  marks certificatePolicies critical, which webpki rejects (PATH-T031, to be
  accepted in rssig's own path builder).
- A legacy (pre-RFC 3161) Authenticode countersignature that carries a
  contentType attribute fails `invalid_timestamp` (CMS-T006).
- Security catalogs (`.cat`) and other unsupported formats are
  `unsupported_format` (CAT-T001).
- A cabinet whose header reserve is not a signature header, such as an empty
  6,144-byte reserve, is `invalid_cab` (CAB-T004); multi-disk cabinets are
  unsupported.
- RSA keys under 2048 bits and SHA-1 digests are rejected by design (SHA-1
  needs `--allow-sha1`).

### Build and support

- Minimum supported Rust version 1.89, checked against every locked
  dependency; packaged crates ship only their sources and licence files
  ([release support](docs/release.md), #147).
- Apache-2.0 licence and NOTICE (#50, #51).

### Security and assurance

- [SECURITY.md](SECURITY.md) and an assurance statement with review priorities
  ([security review](docs/security-review.md), #145). The code and its reviews
  are AI-assisted and have not been independently audited.
- JSON result and schema compatibility conventions
  ([compatibility](docs/compatibility.md), #148).

## Baseline

What rssig did before this changelog began (version 0.1.0, never released):

- Pure Rust verification for PE, MSI/MSP, CAB, NAVX, PowerShell/XML, WSH,
  signed RDP settings, and AppX/MSIX packages and embedded bundles, within the
  limits in [README.md](README.md) and the format documents.
- Image, package, script and content binding; RustCrypto signatures; nested
  Authenticode signatures; RFC 3161 and PKCS#9 timestamps; configured-root
  paths; supplied local CRLs; explicit reduced-verification reports.
- Serializable verification and inspection types: parsed certificate CN, RDNs,
  EKUs, KeyUsage and validity, selected chains, timestamp signer, CRL
  artifacts, opaque DER preservation, and typed Problem Details errors with
  causes.
- PE and CMS parser and verification separation, an inspection CLI, and
  `no_std + alloc` PE and CMS parsing with typed parser errors, borrowed
  signer and digest input, and separate verifier, CLI and native-root
  features (#17, #18). Full verification still requires `std`
  ([library notes](docs/library.md)).
- Diagnostics for unsupported algorithms; canonical fractional timestamps and
  opaque CertificateChoices are covered.
- Committed good and bad fixtures with provenance and SHA-256 manifest checks,
  in-process CLI tests, and the portable specification in `tests/cases.json`.
