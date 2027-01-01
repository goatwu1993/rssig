# Certificate paths (PATH-T001)

rssig builds paths with its own path builder (`engine/src/trust/rssig_path/`,
PATH-T029, [path builder](path-builder.md)) and its RustCrypto signature
adapter. The builder matches the locked `rustls-webpki` 0.103.16, which
built paths until PATH-T029 and still runs beside it in every test build;
where this page says webpki, the builder does the same. The operating system supplies roots only. This profile is
shared by Authenticode, timestamp and RDP verification; the PATH-T001 fixtures
exercise it through signed PE files with code-signing certificates. It is not
Windows trust-policy equivalence or a complete RFC 5280 policy implementation.
The numbered decisions behind this page, with their status and sources, are
[Certificate-path decisions](path.md) (`PATH-001` to `PATH-013`).

## Existing coverage and added evidence

Before PATH-T001, `path-007-bad-signer-eku`, `path-008-bad-signer-key-usage`, `tsa-003-wrong-tsa-eku`,
`path-007-intermediate-without-eku` and `path-008-ca-key-usage` covered wrong leaf EKU/KeyUsage,
TSA EKU, unrestricted intermediate EKU and missing intermediate keyCertSign.
`crl-012-intermediate-current-crls`, certificate validity and certificate-signature cases
provided basic trusted-chain evidence. They did not isolate the path rules
below or select among competing issuers/anchors.

The 38 PATH-T001 cases in [`tests/cases.json`](../tests/cases.json) have individually
named tests in [`tests/cli/certificate_paths.rs`](../tests/cli/certificate_paths.rs). Every
invocation pins time to `1800000000`, disables system roots, supplies explicit
roots and local, correctly signed CRLs, and leaves revocation checking enabled.
Success assertions pin the entire ordered chain by certificate SHA-256; Rust
assertions also compare the exact DER with committed certificate witnesses.
Failures assert typed `code` and `stage`; diagnostic fragments further establish
which rule was exercised, but are not stable consumer identifiers.

| Rule | Focused evidence | Expected behavior |
| --- | --- | --- |
| BasicConstraints | `path-003-good-basic`, `path-003-bad-ca-false`, `path-003-bad-ca-missing-bc`, `path-003-good-leaf-ca`, `path-003-good-leaf-no-bc` | Intermediates need cA=true. A CA may sign. A leaf may omit BasicConstraints. |
| Path length | `path-003-good-basic`, `path-004-good-pathlen`, `path-004-bad-pathlen`, `path-004-good-self-issued-under-pathlen` | pathLen=0 allows an issuing CA directly above the leaf; an upper CA with one subordinate CA needs pathLen at least 1. Only the upper CA's limit changes in the rejection pair. A self-issued CA does not count. |
| DNS name constraints | `path-005-good-name-good`, `path-005-bad-name-outside`, `path-005-bad-name-excluded`, `path-005-good-self-issued-under-its-excluded-name`, `path-005-bad-self-issued-signer-under-its-excluded-name` | Permit a SAN within the allowed subtree; reject an outside SAN or one in an excluded subtree. The permitted subtree and excluded subtree coexist. A self-issued CA is exempt, a self-issued signer is not (a directoryName constraint). |
| Unknown extensions | `path-006-good-leaf-noncritical`, `path-006-good-ca-noncritical`, `path-006-bad-leaf-critical`, `path-006-bad-ca-critical`, `path-006-bad-leaf-critical-sct`, `path-006-bad-leaf-critical-no-eku-reports-the-extension`, `path-006-bad-leaf-critical-no-ds-reports-the-extension`, `path-006-bad-lifetime-signer-issued-after-signing-reports-the-extension` (judged before the signer's usage and signing time), `path-006-bad-ca-critical-sct`, `path-006-bad-tsa-critical-sct`, `path-006-bad-tsa-counter-critical-sct`, `path-006-bad-tsa-critical-sct-eku-missing-reports-the-extension` (judged before TSA-003), `path-006-bad-rdp-leaf-critical-sct`, `path-006-bad-rdp-leaf-critical-sct-empty-store`, `path-006-bad-rdp-leaf-critical-sct-empty-store-with-revocation` (`untrusted_root` first with no configured root, with revocation off or on), `path-006-good-integrity-only-leaf-critical-sct`, `path-006-good-integrity-only-tsa-critical-sct`, `path-006-good-integrity-only-tsa-counter-critical-sct` (integrity-only builds no path; a critical SCT list, which webpki 0.103.17 keeps and rssig does not process) | Ignore an unfamiliar noncritical extension, preserving certificate DER; reject a leaf, intermediate, timestamp signer or RDP signer that marks critical an extension rssig does not process, with `details.reason` `unknown_critical_extension` ([PATH-006](path.md#path-006-unknown-critical-extensions-are-rejected)); rssig judges it, and webpki 0.103.16 rejects such an intermediate itself first. |
| Malformed extensions | `path-013-bad-leaf-malformed-*`, `path-013-bad-ca-malformed-*` (basicConstraints, keyUsage, extKeyUsage, subjectAltName, nameConstraints, cRLDistributionPoints, subjectKeyIdentifier, authorityKeyIdentifier), `path-013-bad-leaf-crldp-name-repeated`, `path-013-bad-leaf-crldp-name-repeated-after-reasons`, `path-013-bad-leaf-aki-key-after-issuer`, `path-013-bad-ca-aki-key-repeated` (a tagged field twice or out of order), `path-013-bad-leaf-san-non-ascii`, `path-013-bad-leaf-san-name-not-utf8`, `path-013-bad-leaf-aki-name-bmp-odd-length`, `path-013-bad-leaf-crldp-name-bmp-surrogate` (a directoryName that is no Unicode text), `path-013-bad-rdp-leaf-malformed-eku`, `path-013-bad-rdp-leaf-malformed-eku-empty-store`, `path-013-bad-rdp-leaf-malformed-eku-empty-store-with-revocation` (`untrusted_root` first with no configured root, with revocation off or on), `path-013-bad-tsa-malformed-{ski,bc,ku,eku}`, `path-013-bad-tsa-counter-malformed-eku` (judged before TSA-003), `path-013-bad-ca-san-not-a-sequence`, `path-013-good-integrity-only-leaf-crldp-name-repeated`, `path-013-good-integrity-only-leaf-san-name-not-utf8`, `path-013-good-integrity-only-leaf-malformed-{ski,bc,ku,eku}`, `path-013-good-integrity-only-ca-malformed-{bc,ku,eku}`, `path-013-good-integrity-only-rdp-leaf-malformed-eku`, `path-013-good-integrity-only-tsa-malformed-{ski,bc,ku,eku}`, `path-013-good-integrity-only-tsa-counter-malformed-eku` (integrity-only builds no path), `path-015-good-parse-leaf-malformed-bc` (the report marks the extension, PATH-015) | Reject a leaf, intermediate, timestamp signer or RDP signer whose extension rssig or webpki decodes does not decode, including an IA5String with a byte above 0x7F, a directoryName that is no Unicode text and a tagged field twice or out of order, with `details.reason` `malformed_extension` ([PATH-013](path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path)). |
| x400Address | `path-013-good-{leaf-san,leaf-aki,ca-constraint,root-san}-x400-address`, `path-022-bad-x400-address-under-its-constraint` | Read in each extension that holds names, of a path certificate or a root; one under a name constraint of its form fails the path. |
| Malformed configured roots | `path-013-bad-root-malformed-{bc,ku,eku,san,nc,crldp,ski,aki,nc-other-name,eku-padded-purpose}`, each also `-beside-a-clean-copy` and `-before-a-clean-copy`, `path-013-bad-root-{san,nc}-name-not-utf8-beside-a-clean-copy`, `path-013-bad-root-malformed-aki-with-revocation`, `path-013-bad-root-malformed-aki-beside-a-clean-copy-with-revocation`, `path-013-bad-root-malformed-aki-for-a-signer-without-an-eku`, `path-013-bad-root-malformed-{bc,ski}-with-a-path-to-another-root`, `path-013-bad-root-malformed-aki-and-ambiguous-issuer-keys`, `path-013-bad-tsa-root-malformed-ski`, `path-013-good-damaged-root-of-another-key`, `path-013-good-fetch-completes-a-path-beside-a-revoked-one-to-a-damaged-root`, `path-013-good-fetch-beside-a-revoked-path-to-a-root-with-a-copy-with-malformed-bc`, `path-013-bad-fetch-keeps-the-revocation-of-a-path-to-a-damaged-root`, `path-013-bad-fetch-completes-the-path-to-a-damaged-root`, `path-013-bad-fetch-reports-a-ca-without-key-cert-sign-under-a-damaged-root`, `path-013-bad-fetch-names-the-damaged-root-of-the-first-of-two-paths`, `path-013-bad-fetch-reports-the-damaged-root-beside-a-path-the-builder-refuses`, `path-013-bad-fetch-asks-nothing-for-a-path-to-a-damaged-root`, `path-013-bad-fetch-beside-a-revoked-path-to-a-root-with-malformed-bc` | Reject a path that ends at a configured root when that root, or another configured root of its subject and key, has one of the eight extensions and it does not decode, an extKeyUsage with a purpose that is no DER OID included (PATH-033), even when the file has a valid path to another root; `ambiguous_issuer_keys` comes first; a damaged root of another key fails nothing; with `--fetch-crls`, a source can still complete another path beside a revoked one to a damaged root ([PATH-013](path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path)). |
| Malformed candidates | `path-013-good-ca-malformed-first`, `path-013-bad-ca-malformed-first-under-another-root`, `path-013-bad-ca-malformed-ski-under-another-root`, `path-013-bad-ca-malformed-ski-revoked-reports-the-extension`, `path-013-bad-ca-ku-and-malformed-reports-the-extension`, `path-013-bad-unrelated-malformed-issuer-is-not-blamed`, `path-013-good-ca-malformed-bc-first`, `path-013-good-rollover-beside-a-misordered-cross-certificate`, `path-013-good-second-root-beside-a-misordered-cross-certificate` | Pass over a malformed candidate for a valid issuer (PATH-009); name it only when a path through it reached a configured root, never for a wrong root or an unrelated chain; a certificate whose basicConstraints, keyUsage or extKeyUsage the report cannot decode is reported with `undecoded_extensions`, on or off the path, and fails nothing by itself. |
| Repeated extensions | `path-014-bad-leaf-repeated-ski`, `path-014-bad-leaf-repeated-eku`, `path-014-bad-leaf-repeated-unfamiliar`, `path-014-bad-ca-repeated-ski`, `path-014-bad-ca-repeated-bc`, `path-014-good-ca-repeated-first`, `path-014-bad-ca-repeated-first-under-another-root`, `path-014-good-integrity-only-leaf-repeated-ski`, `path-014-good-integrity-only-leaf-repeated-eku`, `path-014-good-integrity-only-ca-repeated-bc` (integrity-only builds no path), `path-014-bad-tsa-repeated-ski`, `path-014-bad-rdp-leaf-repeated-eku`, `path-014-bad-rdp-leaf-repeated-eku-empty-store`, `path-014-bad-rdp-leaf-repeated-eku-empty-store-with-revocation` (`untrusted_root` first with no configured root, with revocation off or on), `path-014-bad-leaf-repeated-and-malformed-reports-the-repeat`, `path-014-bad-ca-repeated-and-malformed-reports-the-repeat`, `path-014-bad-ca-repeated-san`, `path-014-good-ca-repeated-san-first`, `path-014-bad-root-repeated-unfamiliar`, `path-014-bad-root-repeated-ski`, also `-beside-a-clean-copy`, `-before-a-clean-copy`, `-with-a-path-to-another-root` and `-fetch-asks-nothing`, `path-014-good-root-of-another-key-repeats-ski`, `path-014-good-fetch-completes-a-path-beside-a-revoked-one-to-a-root-that-repeats-ski` | Reject a leaf, intermediate, timestamp signer or RDP signer that carries two extensions with one OID, whatever the extension, with `details.reason` `repeated_extension`, before a value that does not decode ([PATH-014](path.md#path-014-a-path-certificate-that-repeats-an-extension-fails-the-path)); webpki rejects a repeat of an extension it keeps in an intermediate itself. Pass over a repeating candidate for a valid issuer (PATH-009). A configured root that repeats one fails its paths as a malformed one does. |
| Empty issuer names | `path-050-bad-leaf-without-an-issuer-name`, `path-050-good-integrity-only-leaf-without-an-issuer-name`, `path-050-bad-ca-without-an-issuer-name`, `path-050-good-ca-without-an-issuer-name-first` | Fail a path whose signer or intermediate has an issuer name without an attribute, passing over such an intermediate for a valid one; integrity-only builds no path ([PATH-050](path.md#path-050-a-path-certificate-with-an-empty-issuer-name-fails-the-path)). |
| Embedded candidate the builder cannot read | `path-044-bad-ca-repeated-san-first-under-another-root`, `path-044-bad-unrelated-repeated-issuer-is-not-blamed`, `path-044-bad-unrelated-issuer` (its control), `path-044-bad-ca-ku-beside-unrelated-repeated-issuer` | Report the reading failure (here a repeated subjectAltName) of a candidate the signer names as its issuer; one on no path leaves `untrusted_root`, or the missing keyCertSign of another path ([PATH-044](path.md#path-044-a-certificate-the-path-builder-cannot-read-is-blamed-only-as-a-named-issuer)). |
| EKU/KeyUsage | `path-007-good-ca-good-eku`, `path-007-bad-ca-eku`, `path-007-good-leaf-code-signing-and-any-eku`, `path-007-bad-leaf-any-eku-alone`, `path-007-good-leaf-no-eku`, `path-007-bad-leaf-no-eku-under-ca-eku`, `path-007-bad-leaf-no-eku-under-root-eku`, `path-007-good-leaf-no-eku-eku-issuer-first`, `path-007-msi-good-leaf-no-eku`, `path-007-msi-bad-leaf-no-eku-under-ca-eku`, `path-007-appx-bad-signer-no-eku`, `path-007-cab-good-leaf-no-eku`, `path-007-cab-bad-leaf-no-eku-under-ca-eku`, `path-007-msp-good-leaf-no-eku`, `path-007-msp-bad-leaf-no-eku-under-ca-eku`, `path-007-navx-good-leaf-no-eku`, `path-007-navx-bad-leaf-no-eku-under-ca-eku`, `path-007-powershell-good-leaf-no-eku`, `path-007-powershell-bad-leaf-no-eku-under-ca-eku`, `path-007-psxml-good-leaf-no-eku`, `path-007-psxml-bad-leaf-no-eku-under-ca-eku`, `path-007-wsh-good-leaf-no-eku`, `path-007-wsh-bad-leaf-no-eku-under-ca-eku`, `path-007-bad-leaf-no-eku-under-root-and-root-eku`, `path-007-bad-leaf-no-eku-under-root-eku-and-root`, `path-007-bad-leaf-no-eku-revoked-issuer-under-root-eku`, `crl-016-revoked-issuer-of-a-signer-without-eku`, `path-007-bad-leaf-no-eku-under-ca-server-eku`, `path-025-leaf-no-eku-under-ca-server-eku-then-ca-eku-reports-the-builders-eku`, `path-025-leaf-no-eku-under-ca-eku-then-ca-server-eku-reports-chain-carries-eku`, `path-007-bad-leaf-no-eku-under-ca-eku-without-cert-sign`, `path-007-good-leaf-no-eku-under-ca-app-policies`, `path-025-leaf-no-eku-empty-eku-outranks-chain-carries-eku`, `path-007-bad-leaf-no-eku-under-root-server-eku`, `path-007-bad-leaf-no-eku-under-root-eku-not-oids`, `path-007-good-leaf-no-eku-under-root-app-policies`, `path-007-bad-leaf-no-eku-under-root-eku-without-revocation`, `path-007-bad-leaf-no-eku-under-constrained-root-and-root-eku-without-revocation`, `path-007-good-leaf-app-policies-no-eku`, `path-007-bad-leaf-no-eku-under-root-eku-and-constrained-root`, `path-007-bad-leaf-no-eku-under-constrained-root-and-root-eku`, `path-007-bad-leaf-no-eku-under-root-and-other-name-root-eku`, `path-007-bad-leaf-no-eku-under-other-name-root-eku-and-root`, `path-007-good-leaf-no-eku-under-constrained-root`, `path-007-bad-leaf-no-eku-cross-root-under-other-root-and-root-eku`, `path-007-bad-leaf-no-eku-cross-root-under-root-eku-and-other-root`, `path-007-good-leaf-no-eku-cross-root-under-other-root`, `path-007-good-leaf-no-eku-cross-root-under-other-root-and-root`, `trust-003-root-whose-eku-is-no-sequence-is-refused-when-loaded`, `path-008-bad-ca-ku`, `path-008-good-leaf-no-ku`, `path-008-good-ca-no-ku` | A leaf EKU must list code signing, for which anyExtendedKeyUsage does not stand; a leaf without an EKU is accepted only when no intermediate and no configured root of the anchor's key, or of a key on the path, carries one (PATH-007; Application Policies is not one), but in MSIX/AppX (PATH-T063); a present CA EKU must permit it. A present leaf KU needs digitalSignature, a present CA KU needs keyCertSign. Absent KU is unrestricted. The bad CA KU retains cRLSign so a CRL-usage failure cannot mask the target rule. |
| Callback rejection and retry | `path-009-good-ca-ku-first`, `path-009-good-ca-ku-last` | An otherwise valid CA missing keyCertSign cannot prevent selection of an acceptable alternative with the same subject/key. |
| Same subject, different keys | `path-002-bad-wrong-key`, `path-002-good-wrong-key-first`, `path-002-good-wrong-key-last` | A matching issuer DN alone does not establish issuer identity. Reject when only the wrong key is available; choose the signature-valid issuer in either order. |
| Cross-signing | `path-001-bad-cross-untrusted`, `path-010-good-cross-first`, `path-010-good-cross-last`, `path-010-good-cross-other-root` | An embedded root does not establish trust. Choose the cross-signature leading to the configured root, including when the other cross-signature appears first; changing the configured root changes the selected chain. |
| Cycles | `path-001-bad-cycle`, `path-001-bad-cycle-reversed`, `path-010-good-cycle-escape`, `path-010-good-cycle-escape-reversed` | The cryptographically valid A→B→A cycle terminates with untrusted_root in either order. Adding an anchored variant of A yields the direct trusted path in either order. |
| Anchor profile | `path-011-good-root-expired`, `path-011-good-root-profile`, `crl-015-root-without-crl-sign-is-not-a-crl-issuer`, `crl-015-root-without-key-usage-issues-crls`, `crl-053-same-anchor-root-without-crl-sign-forbids-crls`, `crl-053-same-anchor-root-without-crl-sign-forbids-crls-in-either-order` | Configured anchors retain the treatment described below, separate from intermediate rules. One CRL rule reads an anchor's KeyUsage (CRL-015): a root whose KeyUsage is present and lacks cRLSign issues no usable CRL (`invalid_key_usage` at `revocation`), as an intermediate CRL issuer without cRLSign does; a root with no KeyUsage issues usable CRLs, unless another root for the same anchor forbids them (CRL-053). The root-profile anchor carries cRLSign so that only its path profile is tested. |
| Anchor constraints and reporting | `path-005-good-root-name`, `path-005-bad-root-name`, `path-012-good-root-selection` | Apply anchor name constraints, and report the anchor whose constraints actually accepted the path when subject/key are identical. |
| Name constraints RFC 5280 forbids | `path-023-bad-root-empty-permitted`, `path-023-bad-root-empty-excluded`, `path-023-bad-root-no-subtrees`, `path-023-good-root-leading-period`, `path-023-bad-ca-empty-subtrees`, `path-023-good-rollover-beside-a-cross-certificate-with-empty-constraints`, `path-023-good-second-root-beside-a-cross-certificate-with-empty-constraints`, `path-023-good-rollover-beside-a-root-with-empty-constraints`, `path-036-good-signer-name-constraints` | Reject a path under a root or intermediate whose nameConstraints has an empty subtree list or none (`empty_name_constraints`), though its constraints would otherwise permit the signer ([PATH-023](path.md#path-023-an-empty-name-constraint-or-one-with-a-bound-fails-the-path)); accept a name below a dNSName constraint with a leading period, and a signer that carries nameConstraints ([PATH-036](path.md#path-036-a-signers-own-name-constraints-are-ignored)). Each is the narrow change of a good case: the root or certificate with one nameConstraints added. A path refused so gives way to another CA certificate's path that is valid on its own. |
| Email names under an rfc822Name constraint | `path-022-good-email-name-permitted`, `path-022-good-email-name-not-excluded`, `path-022-bad-email-name-not-permitted`, `path-022-bad-email-name-excluded`, `path-022-good-email-subject-permitted`, `path-022-good-smtp-utf8-mailbox-permitted`, `path-022-good-email-subject`, `path-022-bad-email-subject-not-permitted`, `path-022-bad-email-subject-excluded`, `path-022-good-email-subject-beside-dns-name`, `path-022-bad-email-subject-beside-dns-name-excluded`, `path-022-good-smtp-utf8-mailbox`, `path-022-bad-smtp-utf8-mailbox-not-permitted`, `path-022-bad-smtp-utf8-mailbox-excluded`, `path-022-good-no-email-under-email-constraint`, `path-022-good-rollover-beside-a-root-with-an-email-constraint`, `path-022-good-second-root-beside-an-undecodable-root-with-an-email-constraint`, `path-022-good-second-root-beside-a-constrained-root-with-a-malformed-ski` | Reject a signer with an rfc822Name or a SmtpUTF8Mailbox in its subjectAltName, or an emailAddress in its subject, beside a subjectAltName or not, under a root that permits another host's rfc822Names or excludes theirs (`name_constraint_violation`, [PATH-022](path.md#path-022-dns-ip-email-uri-and-directory-name-constraints-are-processed)); accept the same signers under a root that permits their host or excludes another, or one without such a constraint, and a signer with no email name under one. A path that fails so gives way to another CA certificate's path that is valid on its own. |
| URI under a URI constraint | `path-022-good-uri-name-permitted`, `path-022-bad-uri-name-not-permitted`, `path-022-good-uri-name-not-excluded`, `path-022-bad-uri-name-excluded` | Accept a signer whose URI has a host below the domain a root permits, or none it excludes; reject it otherwise (`name_constraint_violation`, [PATH-022](path.md#path-022-dns-ip-email-uri-and-directory-name-constraints-are-processed)). |
| Subject and directoryName under a directoryName constraint | `path-022-good-directory-name-permitted`, `path-022-bad-directory-name-not-permitted`, `path-022-good-directory-name-not-excluded`, `path-022-bad-directory-name-excluded`, `path-022-good-san-directory-name`, `path-022-bad-san-directory-name-excluded` | Accept a signer whose names begin with the RDNs a root permits, or with none it excludes; reject it otherwise (`name_constraint_violation`, [PATH-022](path.md#path-022-dns-ip-email-uri-and-directory-name-constraints-are-processed)). |
| Key identifiers RFC 5280 requires | `path-039-good-leaf-no-aki`, `path-039-good-leaf-empty-aki`, `path-039-good-ca-no-aki`, `path-039-good-ca-no-ski`, `path-039-bad-leaf-self-issued-no-aki`, `path-039-good-tsa-no-aki`, `path-039-good-rdp-no-aki`, `path-039-good-own-signer-no-key-identifiers`, `path-039-good-ca-aki-other-issuer`, `path-039-good-leaf-aki-{issuer-no-serial,serial-no-issuer}`, `path-039-good-leaf-self-issued-{aki-own-key,aki-own-serial,no-ski}`, `path-039-good-rollover-beside-a-cross-certificate-without-ski`, `path-039-good-second-root-beside-a-cross-certificate-without-ski` | Reject a path whose self-issued signer has no authorityKeyIdentifier (`missing_authority_key_identifier`); accept a signer or intermediate without its identifiers that is not self-issued, a self-signed signer with neither, trusted as its own root, an authorityKeyIdentifier whatever it says of the issuer, and a self-issued signer without a subjectKeyIdentifier ([PATH-039](path.md#path-039-only-a-self-issued-certificate-must-carry-its-key-identifiers)). Each case without an identifier is the narrow change of a good fixture: of `good-path-basic.exe`, one certificate with one identifier removed or emptied, and for the self-issued signer its subject set to its issuer's name; the TSA and RDP cases are `tsa-good.exe`'s TSA certificate and `good-rdp-server-auth.rdp`'s signer without its authorityKeyIdentifier. `path-039-good-own-signer-no-key-identifiers` is a self-signed signer with neither identifier, generated on its own and trusted as its own root; the others are narrow changes of `good-path-basic.exe` too, but the last two: a path refused so gives way to another CA certificate's path that is valid on its own. |
| Rules for the issuing CA alone | `path-017-good-leaf-serial-zero`, `path-046-good-leaf-cert-sign`, `path-046-good-tsa-cert-sign`, `path-047-good-leaf-san-no-subject`, `path-047-good-leaf-san-underscore`, `path-047-good-leaf-san-ip-as-dns` | Accept a serial number of zero ([PATH-017](path.md#path-017-a-path-certificate-is-a-version-3-certificate-of-three-fields)), keyCertSign in a signer that is no CA ([PATH-046](path.md#path-046-a-signer-that-asserts-keycertsign-and-is-not-a-ca-verifies)), and a noncritical subjectAltName beside an empty subject or a dNSName that is no host name ([PATH-047](path.md#path-047-a-subjectaltnames-criticality-is-not-judged-nor-its-dnsname-text-without-a-constraint)). |

BasicConstraints, path-length, name-constraint, key-identifier, critical-extension and wrong-key
failures use `certificate_chain_invalid` at `certificate_chain`. Missing anchored
paths and cycles use `untrusted_root` at `certificate_chain`. Intermediate EKU
and KU failures use `invalid_eku` and `invalid_key_usage` at `certificate_chain`.
A leaf EKU without code signing uses `invalid_eku` at `certificate`; a leaf
without an EKU (Application Policies is not one)
verifies, but in MSIX/AppX (PATH-T063), on a chain where no intermediate and no
configured root of the anchor's key carries one, and otherwise fails with `invalid_eku` at `certificate`
(`details.reason` `chain_carries_eku`), or at `certificate_chain` when the
builder's own EKU check of an intermediate whose EKU omits code signing is the
failure kept (PATH-007, PATH-T054). PATH-T001 needed no new error codes or
domain schema fields. A failure reports no successful selected chain.

The synthetic corpus uses public deterministic P-256 keys, signed inert PE
containers, and a fixed time. The fixture signature-math test independently
checks image/CMS integrity and every embedded certificate signature, including
both edges of the cycle. Thus a bad signature, malformed container, stale CRL or
unavailable issuer key cannot substitute for the intended rule failure.
Certificate witnesses can supply missing issuer keys to this *test-only math
check*; they are never implicitly loaded as production trust anchors.

Provenance, hashes and case links are in the
[fixture manifest](../tests/fixtures/manifest.json). Builders live in
[`engine/src/tests/certificate_paths.rs`](../engine/src/tests/certificate_paths.rs) and run only through
explicit ignored maintenance tests. Normal tests read committed artifacts.
These are rule regression fixtures, not new independent-producer or Windows
interoperability evidence.

## Applicable profile and boundaries

- rssig requires the leaf's requested EKU explicitly, but for an
  Authenticode leaf without an extKeyUsage (Application Policies is not one), which
  it accepts only when no intermediate and no configured root of the
  anchor's key carries one (PATH-007, Microsoft's Authenticode rule;
  RDP, TSA and, until PATH-T063, MSIX/AppX signers must list theirs). The path builder
  (`check_usage`, as webpki's `KeyUsage::required_if_present`) propagates
  that usage through intermediates;
  absent CA EKU is unrestricted. rssig separately checks digitalSignature on
  the leaf and keyCertSign on the selected intermediate path, because webpki's
  TLS-oriented checks do not supply those CMS requirements. Timestamp EKU also
  has rssig's exclusive timeStamping check, and its critical check under
  `--require-critical-tsa-eku` (TSA-003).
- The path builder checks non-anchor validity, certificate signatures, BasicConstraints,
  path length and applicable name constraints. rssig's check processes
  certificate policies (certificatePolicies, policyMappings,
  policyConstraints, inhibitAnyPolicy) by RFC 5280 section 6.1 with fixed
  inputs (PATH-027); Windows trust lists are not supported. rssig itself
  rejects a path certificate that marks critical any extension outside the
  ten it processes (PATH-006), whichever extensions the builder keeps; the
  builder also rejects such an intermediate first, while it builds the path,
  as webpki 0.103.16 does. The builder lets a critical policy extension
  through, which webpki does not: the path differential predicts webpki's
  result there instead of requiring agreement.
- DNS constraints operate on DNS SANs; a publisher CN is not interpreted as a
  DNS identity, and rssig does not perform TLS hostname verification. The new
  fixtures isolate DNS constraints at intermediates and anchors. The builder
  also processes IP, rfc822Name, URI and directoryName constraints (PATH-022) and
  exempts a self-issued intermediate (PATH-004, PATH-005); IP pairs and wildcard/name
  encoding combinations are not established by this corpus. Other name forms are rejected
  when the corresponding constrained form occurs.
  GeneralSubtree minimum and
  maximum fields must be absent, each subtree list must hold a subtree and
  one of them must be present (PATH-023).
  These limits come from the builder's `rssig_path/names.rs`, matched
  against webpki's `subject_name/mod.rs` but for an empty list or none, which webpki
  accepts and rssig decided against, a wildcard under a leading period (PATH-023), email names, URIs and directoryNames (PATH-022) and self-issued issuers (PATH-004,
  PATH-005), not a claim of
  complete name-constraint support.
- Only configured roots become anchors. The builder's anchor reading
  (`Anchor::read`, as webpki's `anchor_from_trusted_cert`) extracts
  subject, public key and name constraints from a certificate already trusted
  by configuration. Anchor expiry, self-signature, BasicConstraints (including
  path length), KU and EKU are **not** checked as path-certificate rules.
  The expired-root and combined CA=false/pathLen=0/restrictive-KU/EKU root cases
  pin this distinction. Name constraints **are** applied. The anchor conversion
  also ignores unfamiliar critical extensions, and rssig does not judge a
  configured root's (PATH-006, PATH-011). One of the eight extensions PATH-013
  names that does not decode, in the root or in another configured root of its
  subject and key, does fail the path, as does any extension such a root
  repeats (PATH-014). [Root loading](trust-loading.md)
  rejects unsupported anchor extraction atomically instead of silently excluding
  anchors; extraction still does not enforce additional root checks.
- Paths are tried against configured anchors and supplied untrusted candidate
  certificates. The first acceptable path is reported; no universal shortest,
  newest, or strongest path preference is promised. The order-pair tests have
  one acceptable chain. The builder prevents repeating a subject/SPKI pair
  within a path and bounds search work (PATH-024, and LIMIT-001). See
  [what has a limit of its own](verification-budgets.md#what-has-a-limit-of-its-own).
- Revocation remains required across the selected non-anchor chain, with local
  evidence in these tests. Supplied CRLs are not individually labeled verified
  merely because loaded. CRL applicability and selection are
  [CRL decisions](crl.md); reporting which CRLs were used remains
  CRL-T002. AIA fetching remains unimplemented; future fetched
  intermediates must enter as untrusted candidates under the same rules.

## Regression and validation

The first focused run passed 37 cases and failed `good_path_root_selection`:
verification succeeded, but the path the result named ended at the configured root whose DNS
constraints had rejected the leaf. The reporting lookup compared subject and
SPKI only. Adding name-constraint equality makes it identify an anchor with the
same complete trust inputs as webpki's selected anchor. Validation decisions and
existing expected failures are unchanged.

Validation on macOS: the full `cargo test --locked` suite (778 portable cases),
`cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`,
verify-core feature tests, CLI tests without native roots, and verify-core
Clippy for `thumbv7em-none-eabi`. Explicit PATH-T001 regeneration reproduces the
committed artifact hashes. Dependencies are unchanged. Linux execution remains
in CI; no Windows oracle was run.
