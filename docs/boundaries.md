# Current boundaries

What rssig verifies today and what it does not. Format details and limits are
in each format's document under `docs/`. A change to what is supported changes
this page too. Passing fixtures are never described as Windows policy parity.

rssig builds with Rust 1.89 or later and is tested at runtime on x86_64 Linux
and Apple-silicon macOS only; other targets are compiled only or untested, and
nothing is published yet ([release support](release.md)).

Embedded PE32/PE32+, MSI/MSP CFB v3/v4, and standard-reserve single-volume CAB signatures, SHA-256/384/512, RSA PKCS#1 v1.5 (an odd modulus of 2048 to 16384 bits, an odd public exponent from 3 to 2^64 - 1 and below the modulus: [ALG-009](alg.md#alg-009-an-rsa-modulus-has-at-most-16384-bits-and-its-exponent-at-most-64); a modulus length that is a multiple of 8 or not: [ALG-006](alg.md#alg-006-an-rsa-key-is-accepted-whether-or-not-its-modulus-length-is-a-multiple-of-8); a signature exactly as many octets as the modulus: [ALG-007](alg.md#alg-007-an-rsa-signature-is-exactly-as-many-octets-as-its-modulus); a signature whose integer is below the modulus: [ALG-008](alg.md#alg-008-an-rsa-signatures-integer-is-below-its-modulus)),
ECDSA P-256/SHA-256 and P-384/SHA-384, nested signatures, page hashes, RFC 3161,
and PKCS#9 countersignatures are supported; a countersignature must omit
contentType (RFC 5652 section 11.4) unless `--allow-countersignature-content-type`
lets an Authenticode (not RDP) one carry id-data, as Microsoft's legacy
timestamps do
([CMS-006](cms.md#cms-006-the-signed-contenttype-must-match-the-encapsulated-content)).
An RFC 3161 token's optional tsa name must name its TSA certificate, and
TSTInfo extensions are rejected
([TSA-006](tsa.md#tsa-006-a-tstinfo-tsa-name-must-name-the-tsa-certificate-and-extensions-are-rejected)).
SHA-1 image/CMS/timestamp digests
require `--allow-sha1` ([ALG-001](alg.md#alg-001-a-sha-1-content-digest-is-rejected-unless---allow-sha1-is-given)); SHA-1 certificate/CRL chains are not supported,
and a signer's RSA key below 2048 bits is `weak_algorithm` with or without it
([ALG-002](alg.md#alg-002-an-rsa-key-below-2048-bits-is-weak_algorithm-even-with---allow-sha1)).
An Authenticode signer must list the code-signing EKU, or carry no
extKeyUsage on a chain where no intermediate and no configured root of the
anchor's key, or of a key on the path, carries one (Microsoft's Application
Policies extension is not one), as Microsoft's
Authenticode specification states; an MSIX/AppX signer must list it (PATH-T063)
([PATH-007](path.md#path-007-an-authenticode-signer-needs-the-code-signing-eku-or-a-chain-free-of-ekus));
an RDP signer must list one of the usages RDP accepts. anyExtendedKeyUsage
stands for none of them, and beside one changes nothing.
A TSA certificate needs an EKU holding only timeStamping; by default it need
not be critical, a departure from RFC 3161 section 2.3 that matches TSA
certificates Microsoft issued, and the `--require-critical-tsa-eku` policy
restores the RFC's requirement
([TSA-003](tsa.md#tsa-003-the-tsa-certificate-needs-an-exclusive-timestamping-eku-critical-only-on-request)).
An Authenticode SignedData, in every format but RDP, holds one SignerInfo,
primary or nested; one with more is `malformed_cms` at `cms`
([CMS-017](cms.md#cms-017-an-authenticode-signeddata-holds-one-signerinfo)).
Its digestAlgorithms names that SignerInfo's digest algorithm alone, and its
signed content digests the file with the same algorithm; another supported
algorithm in either is `invalid_signature` at `cms`
([CMS-018](cms.md#cms-018-an-authenticode-signature-names-one-digest-algorithm-its-signers)).
It also has version 1, as Microsoft's Authenticode profile sets, not the 3,
4 or 5 RFC 5652 derives from its content and its certificate and revocation
choices; another version is `malformed_cms`
at `cms`, and only an RFC 3161 token's SignedData keeps the derived version
([CMS-010](cms.md#cms-010-signeddata-and-signerinfo-must-be-well-formed-with-supported-versions)).
In every SignerInfo rssig verifies, a contentType, messageDigest or
signingTime attribute among the unsigned attributes, or a countersignature
among the signed ones, is rejected, as RFC 5652 section 11 requires
([CMS-019](cms.md#cms-019-an-attribute-sits-only-in-the-set-rfc-5652-allows-it),
which rejects more than OpenSSL), and so is a signingTime with a second value
([CMS-022](cms.md#cms-022-a-signingtime-attribute-holds-one-value), which
rejects more than OpenSSL). There too a signingCertificate,
signingCertificateV2, receiptRequest or cmsAlgorithmProtect attribute is
rejected among the unsigned attributes, repeated or with a second value, and so
is a cmsAlgorithmProtect that names other algorithms than the SignerInfo's
([CMS-023](cms.md#cms-023-an-ess-or-cmsalgorithmprotect-attribute-is-signed-occurs-once-and-names-the-signers-algorithms),
which rejects more than OpenSSL and Bouncy Castle). An RFC 3161 token's signer
must have one of the first two, whose first ID names the TSA certificate
([TSA-011](tsa.md#tsa-011-an-rfc-3161-tokens-signer-signs-a-signing-certificate-that-names-it-first)). A PKCS#9 countersignature's signingTime is a
UTCTime before 2050 and a GeneralizedTime without a fraction from 2050 on, as
RFC 5652 section 11.3 requires
([TSA-005](tsa.md#tsa-005-tstinfo-must-follow-the-rfc-3161-profile-exactly),
which rejects more than OpenSSL and Bouncy Castle). A nested signature or an RFC 3161
timestamp is read only among the unsigned attributes: one among the signed
ones is neither verified nor refused
([CMS-020](cms.md#cms-020-a-nested-signature-or-timestamp-among-the-signed-attributes-is-not-read)).
By default every signature, primary and nested, must verify;
`--signatures any` (`SignaturePolicy::Any`) accepts a file when one of them
verifies completely, each primary signer (of each bundle member, of an RDP
file) on its own, while a primary envelope that cannot be parsed or, in an Authenticode format, has a version other than 1 or holds more than one SignerInfo, a container error
and a limit such as the 65th report ([LIMIT-003](limit.md#limit-003-a-verification-examines-at-most-64-signatures-and-timestamps)) still fail it
([POLICY-001](policy.md#policy-001-the-signature-policy-selects-which-signatures-must-verify)).
A bundle member binds to the bundle through the signing certificates of
the one primary of each side under `all`, and under `any` through any signing certificate
that verified on both sides
([POLICY-002](policy.md#policy-002-a-bundles-package-binds-to-the-bundle-by-a-signing-certificate-that-verified-on-both-sides)).
A result names the policy in `policy.signatures` and lists every checked
signature in `signatures`, verified or failed
([POLICY-003](policy.md#policy-003-a-result-names-the-signature-policy-and-every-signatures-outcome)).
There is no mode that verifies one chosen signature (SignTool `/ds`), and
`any` is not claimed to match Windows' default. With `--fetch-crls`, every
signature must still pass integrity and trust before a source is asked, under
`any` too (CRL-011, kept by the owner in PR #143, POLICY-T005).
MSI package/extended metadata hashes and limits are documented in `docs/msi.md`.
MSP patches use the same MSI SIP, `verify_msi` entry point, error codes, and
`msi_authenticode` JSON format. Verification needs no original MSI; patch
applicability, database semantics, and Windows patch authorization are not checked.
CAB layouts and limits are documented in `docs/cab.md`. A cabinet with no
per-cabinet reserve is `unsigned` only once its folder, file and data tables
pass the walk a signed cabinet's do, with its per-folder and per-datablock
reserve sizes; otherwise it is `invalid_cab`.
PowerShell hash-comment signatures for `.ps1`, `.psm1`, and `.psd1`, in strict
UTF-8, BOM-less Windows-1252 and BOM-marked UTF-16LE/BE, are supported; see `docs/powershell.md` for limits.
PowerShell XML-comment `.ps1xml` signatures support BOM-less ASCII and BOM-marked
UTF-8/UTF-16LE/BE; see `docs/powershell-xml.md`. They use the same SIP identity and
shared verification engine as hash-comment scripts, not XMLDSig.
Windows Script Host `.vbs`/`.vbe`/`.js`/`.jse` and `.wsf` (a job or a package of jobs) signatures are supported;
see `docs/wsh.md` for strict encoding/block limits and opaque encoded-text handling.
RDP detached CMS over selected settings is supported; `rdp` JSON reports signed and
unsigned settings explicitly, and a result with unsigned settings warns of them
(`unsigned_settings`); a file verified through a catalog has neither (CAT-005). See `docs/rdp.md` for canonicalization and trust limits.
MSIX/AppX package and bundle embedded signatures, package components, block maps,
Publisher binding, and embedded package verification are supported; see `docs/appx.md`
for ZIP/compression and bundle limits (a bundle's signatures and its packages' expand
to at most 4 MiB together, APPX-014). The XML of a signed package, or a signed `.wsf`, whose namespaces
and attributes cost too much to read is refused (APPX-015, WSH-010), as is one of over
4,194,304 `<` and `=` together (APPX-017, WSH-012), and a package entry of too many DEFLATE blocks for its size (APPX-018). A manifest Publisher is read by Microsoft's
Identity Publisher grammar only (`, ` separators, `"`-quoted values, schema keywords),
not RFC 4514. A Publisher value may not hold a backslash or a newline (LF), nor
a carriage return if Windows would quote the value (APPX-T007). Flat/external, stub, and nested bundles are
unsupported. Embedded CodeIntegrity catalogs are package-hashed but not independently
signature-verified; JSON must report this explicitly, and does: the catalog's
`signature_verified` is `false` and the result warns `catalog_not_verified`. A package verified through a catalog has neither (CAT-005).
`verify` detects formats; `verify_pe`, `verify_msi`, `verify_cab`, `verify_navx`, `verify_powershell`, `verify_powershell_xml`, `verify_rdp`, `verify_appx`, and `verify_wsh` select formats explicitly (WSH detects its comment style).

CRLs are supplied as local PEM/DER files, checked for signature, authority,
freshness, and revocation across the chain. Which CRLs are usable apart from those
checks is decided by rssig's own CRL reader, which admits exactly the CRLs
webpki 0.103.16 does, but for the rules below, its departures from RFC 5280
included: v2, or v1 without extensions; no delta CRL, indirect CRL, reason-partitioned or
attribute-certificate issuingDistributionPoint, or one that names neither
a point nor a role; a reasonCode RFC 5280 defines; and no unprocessed critical extension
([CRL-056](crl.md#crl-056-a-crl-is-usable-only-if-rssigs-crl-reader-admits-it)).
A partition's scope is matched as RFC 5280 section 6.3.3 matches it: by any
name form, an issuer-relative name expanded, a point with reasons or with a
cRLIssuer naming the CRL's issuer, and the issuer's name or an issuerAltName
entry for any certificate
([CRL-010](crl.md#crl-010-a-partitions-scope-matches-every-name-rfc-5280-matches),
[CRL-009](crl.md#crl-009-a-point-scoped-crl-for-a-certificate-that-lists-no-points-is-rejected-unless-it-names-the-issuer));
a partition matched only through a point with reasons or a cRLIssuer counts
its listing but never decides alone, and for a certificate whose
issuerAltName is malformed or repeated every named partition's listing counts
and none decides on that name. An x400Address is matched in each of
them (PATH-013). A UniversalString is matched in a CRL's issuingDistributionPoint
and in an issuerAltName; in a certificate's cRLDistributionPoints it fails the
path (PATH-013, PATH-T050). A malformed issuingDistributionPoint is
not read, and what its CRL lists does not count
([CRL-013](crl.md#crl-013-a-revocation-in-a-crl-that-does-not-cover-the-certificate-does-not-count)).
These rules are rssig's own: a CRL, or an entry, that repeats an extension is
unusable
([CRL-060](crl.md#crl-060-a-crl-that-repeats-an-extension-is-unusable)), and so
is a CRL whose issuingDistributionPoint has a field out of order or repeated
([CRL-067](crl.md#crl-067-a-partition-whose-fields-are-out-of-order-or-repeated-is-unusable));
and a partition that names its point relative to its issuer, which webpki
refuses, is used (CRL-056, CRL-010), as is one that names no point and is scoped
by role ([CRL-006](crl.md#crl-006-a-role-only-partition-counts-for-its-role)), and
a CRL with a date before 1970
([CRL-071](crl.md#crl-071-a-crls-dates-are-read-in-any-year)), a value of 65,535
octets or more
([CRL-076](crl.md#crl-076-a-crl-is-usable-however-long-a-value-in-it-is)), version
1 or no extensions ([CRL-077](crl.md#crl-077-a-v1-crl-and-one-without-extensions-are-usable)).
No product build compiles webpki (CRL-T093). A CRL's issuer matches a
certificate's, and a TSTInfo `tsa` directoryName the TSA certificate's, by
OpenSSL's name comparison, the one the path builder uses (PATH-037): string
type (UTF8String, PrintableString, BMPString, UniversalString read as UCS-4,
TeletexString read as Latin-1, VisibleString, IA5String), ASCII case and ASCII
white space
([CRL-041](crl.md#crl-041-a-crls-issuer-name-matches-by-openssls-name-comparison),
TSA-006). A TeletexString is read as Latin-1, which is not always what T.61
means. Any other string type (NumericString, say) compares by exact bytes, and
a non-ASCII letter's case, a non-ASCII space, Unicode normalization and the
other RFC 4518 steps are not applied on purpose, as OpenSSL and Bouncy Castle
apply none of them, so rssig matches fewer names than RFC 5280 section 7.1
requires: a CRL whose issuer differs from the certificate's only that way is
not matched, and the status is `revocation_unknown` unless another CRL
decides it (CRL-T127). A PrintableString or IA5String outside its
character set compares by exact bytes too, where OpenSSL reads it as
Latin-1 text, the unused bits of a BIT STRING count, where OpenSSL clears
them, and an RDN without attributes counts, where OpenSSL drops it: a CRL that names the certificate's issuer or point only so
decides nothing, and what it lists counts (CRL-010, CRL-041). A UniversalString in a certificate's or CRL's issuer or subject, or in a TSTInfo `tsa` directoryName, is read (PATH-034), unless its RDN holds several attributes; in an extension's name, or in such an RDN, it does not decode (PATH-T050), but where a partition's scope is matched (CRL-010) or a CRL entry's certificateIssuer is read (CRL-016). A BMPString of odd length or holding a surrogate unit, or a UTF8String that is not UTF-8, in a certificate's or CRL's issuer or subject or a TSTInfo `tsa` directoryName refuses the certificate, CRL or token as OpenSSL does ([PATH-040](path.md#path-040-a-name-holding-a-bmpstring-or-utf8string-that-is-no-unicode-text-refuses-what-holds-it)); in a directoryName, or a name relative to a CRL's issuer, of a certificate's subjectAltName, nameConstraints, cRLDistributionPoints or authorityKeyIdentifier it fails the path ([PATH-013](path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path)) and it makes an issuingDistributionPoint or issuerAltName malformed (CRL-013, CRL-010); a CRL's authorityKeyIdentifier with one is still read (CRL-044). A VisibleString in a certificate's or CRL's issuer or subject refuses it, as OpenSSL does ([PATH-051](path.md#path-051-a-certificate-or-crl-with-a-visiblestring-in-its-issuer-or-subject-is-refused)). A certificate whose issuer or subject is over 1 MiB, or whose tbsCertificate has more than 16,384 elements, is refused as a limit, used or not ([PATH-041](path.md#path-041-a-certificate-with-a-name-over-1-mib-or-over-16384-fields-is-refused-as-a-limit)); OpenSSL caps every name so, where rssig reads a CRL's issuer and a name in an extension of any length, but for a directoryName in an issuingDistributionPoint or issuerAltName whose value x509-cert does not decode (CRL-013). Fewer elements that RFC 5280 does not name, after the key, are skipped unless the certificate is on a path, which refuses it (CMS-T018).
A CRL may mark critical only issuingDistributionPoint and
authorityKeyIdentifier among its own extensions: any other critical CRL
extension, including a cRLNumber that rssig's CRL reader would admit, makes it unusable
([CRL-052](crl.md#crl-052-a-crl-that-marks-its-crlnumber-critical-is-unusable));
Bouncy Castle also rejects a critical authorityKeyIdentifier (CRL-056). A
CRL entry may mark reasonCode and invalidityDate critical, which OpenSSL
rejects
([CRL-072](crl.md#crl-072-a-crl-whose-entry-marks-a-reasoncode-or-invaliditydate-critical-is-usable)). An invalidityDate that is a UTCTime makes the CRL
unusable ([CRL-071](crl.md#crl-071-a-crls-dates-are-read-in-any-year)). A listing whose every entry for the certificate has reasonCode
removeFromCRL makes the certificate's revocation status good only in a usable
CRL that alone decides and has no critical entry extension, although RFC 5280
section 5.3.1 allows that reason only in a delta CRL. Beside another usable CRL
no newer than it, the listing still revokes, where OpenSSL and Bouncy Castle,
which read one CRL, would release it beside a CRL that does not list the
certificate, with no critical entry extension in either
([CRL-016](crl.md#crl-016-a-listing-counts-only-from-a-current-crl-and-the-newest-decides)).
A CRL without nextUpdate claims no expiry, so it is current and usable like
one whose nextUpdate is still to come, supplied or retrieved, as OpenSSL,
BoringSSL and Bouncy Castle use it, though RFC 5280 section 5.1.2.5 requires
the field: it clears, revokes and releases alike, and a source is not asked
to replace it, however old it is, unless another key of the issuer signed it
(CRL-007)
([CRL-002](crl.md#crl-002-a-crl-without-nextupdate-is-current)). Retrieval is
plain HTTP, so an old CRL of this shape replayed by an on-path attacker is
current too; a signature's `decided_without_next_update` warning names each
certificate whose status such a CRL decided, those of a CRL signer's own path
included, and the CRL (CRL-069).
A CRL that has other extensions but no cRLNumber is usable like one with it,
as OpenSSL, Bouncy Castle and webpki use it, though RFC 5280 section 5.2.3
requires its issuer to include the extension: rssig never uses the number's
value, and it rejects every delta CRL, the one thing the number matches
([CRL-063](crl.md#crl-063-a-crl-whose-extensions-leave-out-crlnumber-is-usable)). A CRL with no
extensions at all, a v1 CRL included, is usable too
([CRL-077](crl.md#crl-077-a-v1-crl-and-one-without-extensions-are-usable)).
A CRL that lists one serial number more than once is usable, as OpenSSL,
Bouncy Castle and webpki use it; every entry for the certificate's serial is
read, so entries that differ revoke unless every one releases (CRL-016) or,
for a timestamped signer or a TSA, every one is discounted (TIME-015,
TIME-017), where OpenSSL and Bouncy Castle read one entry
([CRL-064](crl.md#crl-064-a-crl-that-lists-one-serial-number-more-than-once-is-usable)).
A leaf or intermediate whose basicConstraints, keyUsage, extKeyUsage,
subjectAltName, nameConstraints, cRLDistributionPoints, subjectKeyIdentifier or
authorityKeyIdentifier does not decode, a tagged field that stands twice or
out of order included, fails the path
([PATH-013](path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path));
other extensions are not decoded, so a malformed one is unfamiliar (PATH-006).
A leaf or intermediate whose cRLDistributionPoints holds a point with
neither a distributionPoint nor a cRLIssuer that names something, which RFC
5280 forbids and OpenSSL rejects, also fails the path
([PATH-038](path.md#path-038-a-distribution-point-with-neither-a-name-nor-a-crl-issuer-fails-the-path)).
A leaf or intermediate whose issuer name is empty fails the path, as Bouncy Castle
refuses it and OpenSSL's default does not
([PATH-050](path.md#path-050-a-path-certificate-with-an-empty-issuer-name-fails-the-path)).
A certificate whose cRLDistributionPoints lists more than 16 points with a
nameRelativeToCRLIssuer fails its revocation check when a CRL of its issuer
with an issuingDistributionPoint asks for the name of one, as in OpenSSL; a
full CRL alone still clears it
([CRL-010](crl.md#crl-010-a-partitions-scope-matches-every-name-rfc-5280-matches)).
Paths are built by rssig's own path builder (PATH-T029), which matches
webpki 0.103.16, its departures from RFC 5280 included, except where rssig
decided otherwise on purpose (the predicted differences: PATH-003, PATH-004, PATH-005, PATH-020, PATH-022, PATH-023,
PATH-027, PATH-037, PATH-039, PATH-044, PATH-045, LIMIT-001); its rules, and the entries that own
them, are in [path builder](path-builder.md). A root's or intermediate's nameConstraints
with neither subtree list, or a list with no subtree, fails every path it
is on
([PATH-023](path.md#path-023-an-empty-name-constraint-or-one-with-a-bound-fails-the-path)).
OpenSSL and webpki accept both; Bouncy Castle refuses an empty subtree
list in an intermediate, and in a root's constraints only when a caller
gives them to its `TrustAnchor` or puts the root in the path, and accepts
the other. A signer may be a CA
([PATH-003](path.md#path-003-intermediates-must-be-cas-and-a-signer-may-be-one)),
and its own nameConstraints limit nothing
([PATH-036](path.md#path-036-a-signers-own-name-constraints-are-ignored)).
A self-issued signer or intermediate that has no authorityKeyIdentifier, or an
empty one, and a self-issued intermediate or CA signer with no subjectKeyIdentifier, fail the
path: OpenSSL takes most of these for self-signed certificates and refuses them, where
Bouncy Castle and webpki accept them. What an
authorityKeyIdentifier says of the issuer fails no path in rssig, Bouncy Castle
or webpki, where OpenSSL refuses one that names another certificate and more
self-issued certificates, and its strict check an issuer without a serial number
or the reverse. A configured root needs neither
([PATH-039](path.md#path-039-only-a-self-issued-certificate-must-carry-its-key-identifiers)).
A signer that asserts keyCertSign and is no CA
([PATH-046](path.md#path-046-a-signer-that-asserts-keycertsign-and-is-not-a-ca-verifies)),
a serial number of zero ([PATH-017](path.md#path-017-a-path-certificate-is-a-version-3-certificate-of-three-fields)),
a noncritical subjectAltName beside an empty subject and a dNSName with an
underscore or an IP address
([PATH-047](path.md#path-047-a-subjectaltnames-criticality-is-not-judged-nor-its-dnsname-text-without-a-constraint))
fail no path where no dNSName constraint applies, as in OpenSSL's default and
Bouncy Castle. For a timestamp's signer, OpenSSL's timestamp verifier refuses
keyCertSign; rssig and Bouncy Castle do not.
A leaf, intermediate, timestamp signer or RDP signer that marks critical an
extension rssig does not process fails the path; rssig processes only
basicConstraints, keyUsage, extKeyUsage, subjectAltName, nameConstraints,
cRLDistributionPoints and the four policy extensions, so a critical
subjectKeyIdentifier, authorityKeyIdentifier or SCT list fails it
([PATH-006](path.md#path-006-unknown-critical-extensions-are-rejected)).
rssig checks this itself; it does not rely on which extensions its path
builder keeps.
rssig processes certificate policies by RFC 5280 section 6.1 on every path,
critical or not, with fixed inputs: anyPolicy as the initial policy set and
no explicit policy, policy-mapping inhibition or anyPolicy inhibition
required; nothing takes other inputs
([PATH-027](path.md#path-027-certificate-policies-are-processed-by-rfc-5280-section-61-with-fixed-inputs)).
A path whose requireExplicitPolicy leaves no valid policy, or that maps
anyPolicy, fails; so does one whose policy extension or qualifier does not
decode (PATH-028), or whose policy tree would exceed 1,000 nodes or take
its search past 100,000 steps, which every candidate path of one search
shares (PATH-029). A certificatePolicies that names a policy twice fails the
path as one that does not decode (PATH-028). The policies a path validates
for are not reported.
A path's issuer is found by its subject name as OpenSSL compares names:
ASCII case and ASCII white space folded, string types compared as text, a SET
OF in any order; a non-ASCII letter in another case is another name, where RFC
5280 section 7.1 would fold it
([PATH-037](path.md#path-037-an-issuer-is-found-by-its-name-as-openssl-compares-names)). A certificate or CRL is not read when an OID in its
algorithms, names or extension ids is no DER OID (a padded arc) or has an arc of
2^128 or more
([PATH-033](path.md#path-033-a-certificate-or-crl-is-read-only-when-every-oid-in-it-is-a-der-oid-and-each-is-written-from-its-octets)),
nor when an RDN of its
issuer or subject repeats an attribute
([PATH-048](path.md#path-048-a-certificate-or-crl-with-an-rdn-that-repeats-an-attribute-is-refused)), nor a certificate with a stray field after its key
([PATH-049](path.md#path-049-a-certificate-with-a-stray-field-after-its-key-is-refused)). An email name is rejected under any
rfc822Name name constraint, and a URI under any URI one, when either does not read,
such as an address with a quoted local part, a URI whose host is an IP address or has
one label, or a U-label host
([PATH-022](path.md#path-022-dns-ip-email-uri-and-directory-name-constraints-are-processed)). A CRL
signed by another certified key of the certificate's issuer, such as a
separate CRL-signing certificate, is used when it names that key's
certificate, which the file must embed unless it stands on the path
([CRL-007](crl.md#crl-007-a-crl-may-be-signed-by-any-certified-key-of-the-certificates-issuer)); `--fetch-crls`
does not ask for the CRLs that certificate's own path lacks (CRL-T150). The
[NIST PKITS run](pkits.md) shows each.
A leaf, intermediate, timestamp signer or RDP signer that carries any
extension more than once fails the path too
([PATH-014](path.md#path-014-a-path-certificate-that-repeats-an-extension-fails-the-path)).
An embedded certificate rssig's path builder cannot read, such as one that
repeats its subjectAltName, is reported only where a certificate on the path
names it as its issuer ([PATH-044](path.md#path-044-a-certificate-the-path-builder-cannot-read-is-blamed-only-as-a-named-issuer));
which of it and a failure of rssig's check of the same rank is reported is
open (PATH-T011).
What a configured root's extensions say is not judged as a path rule
(PATH-011), but a path that ends at a root fails when that root, or another
configured root of its name and key, has one of the eight extensions above
and it does not decode, or carries any extension twice (PATH-014), even beside a clean copy ([PATH-013](path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path)); its
KeyUsage, when present, must include cRLSign for the CRLs it signs to be
usable, as an intermediate's must (CRL-015); among configured roots with
the same key and name (compared as a CRL's issuer is, whatever their name
constraints), every one must permit cRLSign (CRL-053).
These rules judge a path only: integrity-only verification and `parse` build
none, and a certificate report marks a basicConstraints, keyUsage or
extKeyUsage it cannot decode in `undecoded_extensions` instead of failing.

Opt-in bounded HTTP CRL fetching is available through `--fetch-crls` and an injected
`CrlSource`; see `docs/crl-retrieval.md`. The built-in source sends one
HTTP/1.1 `GET` per connection with `Connection: close` and reads an identity,
EOF-terminated body. A chunked or content-encoded 200 or redirect is refused
(CRL-T087); any other status, an interim 1xx included, fails as itself with its
`http_status` when its head parses within the header limits. The engine keeps no total of requests to
a source (CRL-039): the built-in source caps its own at 64 requests and 64 distinct URLs per
verification, keeps each URL's outcome for the verification and answers a repeat
from it without counting, up to 16 MiB of bodies returned again (CRL-051; a kept body it does not return to a later request, refused or at a point the call never reaches, is read in memory for what it claims for that request's issuer, CRL-062), and fetches at most 16 points of a certificate
per request, counting only points it has not answered before, denying the rest. The engine asks every
certificate that lacks a CRL, or that only a CRL of another key of its issuer
clears (CRL-007), with every point it lists, and reuses no answer
(CRL-033). A custom source owns its counts. The engine offers a source
every listed URI and keeps 16 failure entries per certificate in its report
(CRL-024). The engine's own retrieval limits are recorded and the run goes on
(LIMIT-002, CRL-039): once the store retains 32 MiB of roots and CRLs, or 64 CRLs,
supplied ones included, no further certificate is asked, so `--fetch-crls`
with 64 supplied CRLs fetches nothing. AIA fetching, HTTPS and LDAP retrieval, OCSP,
a system's catalog store, delta/indirect CRLs, RSA-PSS, arbitrary PE section layouts,
Windows-specific trust lists, and Windows policy parity are not implemented.
A security catalog given as a file is verified by its own signature, and a warning says that no file was checked against it
([CAT-001](cat-decisions.md#cat-001-a-security-catalog-given-as-a-file-verifies-by-its-own-signature-and-warns)). With
`--catalog`, each file is verified through the one catalog named, which must list it ([CAT-005](cat-decisions.md#cat-005-with---catalog-the-catalog-alone-decides-about-each-file)); no catalog is
looked for. Input of no supported format
(a MOF file, plain text) is `unsupported_format`
([CLI-005](cli.md#cli-005-input-of-no-supported-format-is-unsupported_format)).
A PE certificate table may hold one WIN_CERTIFICATE, a revision 2.0 PKCS#7
entry: a second that repeats its revision and type is
`duplicate_certificate_entry`
([PE-008](pe-decisions.md#pe-008-a-certificate-table-holds-one-entry)), in EFI
images too, though jsign and EDK2 read several entries there and sbsign writes
them; for now a legacy revision 1.0 entry or another certificate type is
rejected, although Microsoft's PE Format page allows any type and legacy
revision 1.0, pending PE-T004.
Nonzero data after the signature inside an entry is rejected, as Windows does
only with the opt-in `EnableCertPaddingCheck`
([PE-004](pe-decisions.md#pe-004-every-win_certificate-is-a-revision-20-pkcs7-entry-holding-one-der-object-and-zero-padding),
PE-T004).
Revocation of a timestamped signer follows the signing time only in part: a
current CRL's entry dated after the signing time does not revoke the signer's
own certificate when its reasonCode is affiliationChanged, superseded or
cessationOfOperation, every other current, covering listing of it qualifies
too, each such CRL is usable, no entry is dated after its own CRL's
thisUpdate, no CRL of its issuer that cannot be authenticated lists it, and no
current CRL body that did not load claims its issuer (nor any such body, current
or not, where a CRL of another key decides, CRL-007);
the signature's `revoked_after_signing` warning then names it
([TIME-015](time.md#time-015-a-signer-revoked-after-its-timestamp-for-a-reason-that-states-no-compromise-stays-valid)).
Any other reason, or none, revokes whatever the date, though Microsoft's
Authenticode specification documents a signature timestamped before any
revocation date as valid. A TSA's own certificate is read by the same rule
against its token's time, with unspecified (0) read by date too, as RFC 3161
section 4 keeps it, so a token keeps verifying after its TSA is revoked later
for one of those four reasons, and
a `revoked_after_signing` warning whose `path` is `timestamp` names the
listing ([TIME-017](time.md#time-017-a-tsa-revoked-after-its-tokens-time-for-a-reason-rfc-3161-keeps-stays-valid));
Windows does not check the TSA certificate's revocation by default. An
intermediate's entry, on the signer's or the TSA's chain, revokes whatever its
date and reason.
Signers with the lifetime-signing EKU are validated at the validation time, not
the timestamp; see `docs/validation-time.md`.

The verifier is the `rssig-engine` package and reads no files, clock, network or
OS root store; the `rssig` application supplies those defaults (the CLI, OS
roots, `HttpCrlSource`). See `docs/architecture.md`.

Diagnostic logging is opt-in through an injected `rssig_engine::log::Logger` (`verify::Verifier`,
`rssig::cli::Host`); see `docs/logging.md`. There is no global logger, the binary injects none,
and a logger must never change a result or write to stdout/stderr.

A result names each certificate by its subject and SHA-256 and holds no
decoded certificate and no CRL; four facts that qualify an accepted signature
are log records and no warning (CLI-T022; [cli.md](cli.md#warnings)).
`verify --include certificates` and `--include crls` add PEM to the result
of a file that verifies, inside the JSON; rssig writes no certificate or CRL
file. The result of a rejected file holds no PEM, so the CRLs retrieved for
it are named and not given (CRL-T142), and neither are the certificates its
error names; `certificates` leaves out a certificate of
another form (CMS-012), and what the options add
counts toward the report limits ([host limits](host-limits.md)). See the
[output contract](cli.md#output-contract) and the
rules [CLI-013](cli.md#cli-013-a-signature-and-a-timestamp-name-their-signer-and-each-certificate-of-their-path) and
[CLI-014](cli.md#cli-014---include-adds-certificates-and-crls-as-pem-to-the-result-of-a-file-that-verifies).

NAVX embedded signatures use the shared verification engine; see `docs/navx.md` for envelope, SIP, hashing, and interoperability limits.

None of this has had an independent security review, and passing fixtures are
not Windows policy parity. What evidence exists, what does not, and where a
reviewer should start are in the [security review](security-review.md);
reporting a vulnerability and the supported versions are in
[SECURITY.md](../SECURITY.md).
