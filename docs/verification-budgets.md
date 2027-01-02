# What a verification counts and holds

A verification counts its reports, 64 for a file, and keeps no other total of
its work. Each structure it reads and each path search it makes has limits of
its own. The numbered rules, with their cases and sources, are the
[`LIMIT-` index](limit.md); this page explains them.

## The count of reports

Every public verification call has one count of 64 reports
([LIMIT-003](limit.md#limit-003-a-verification-examines-at-most-64-signatures-and-timestamps)).
Each of these takes one:

- a signature, nested or not, whether it verifies or `--signatures any` sets it
  aside;
- each signer of an RDP signature;
- a timestamp whose signature is checked: an RFC 3161 token or a PKCS#9
  countersignature.

The members of a bundle and the passes of CRL retrieval share the count. The
CLI gives each input its own. An accepted file that is verified once more,
because a CRL has a name only OpenSSL finds equal
([CRL-082](crl.md#crl-082-a-crl-that-names-the-issuer-or-point-only-as-openssl-compares-names-can-revoke-and-never-clears))
or a CRL signer's search met the depth limit (LIMIT-011), and once more for a
retrieved body that did not load (CRL-084), is counted again from none each time. The count is taken before the signer is verified,
but for a signature set aside whole or for its container's integrity, which
takes its one once it has failed and before its outcome is kept.

The 65th report fails the file: `resource_limit_exceeded` at `cms`, with
`details.resource` `signatures_and_timestamps`, `limit` 64, `used` and `requested`. A
definite failure found before it stays instead (CRL-029, POLICY-004). It is a
fatal error, whose result lists no signature but where
[POLICY-004](policy.md#policy-004-a-signatures-failure-comes-with-the-signatures-checked-so-far-and-a-fatal-error-with-none)
lists a failed primary's, and no bundle member's result. No signature policy sets the
failure aside, and integrity-only verification has no bypass.

A signature that a rule rejects before its timestamp is checked takes one
report and not two, and nothing below a signature set aside whole, or one whose
unsigned attributes cannot be read, is counted. So under `--signatures any` a
rule that rejects a signature sooner can leave room for another signature,
which then verifies: the **budget effect**. A rule that spares a path search
does the same when that search would have met a limit that fails the file
(LIMIT-011, LIMIT-012). The owner allowed it one rule
at a time (CMS-019, CMS-022, TSA-005, PATH-013, PATH-014, PATH-023, PATH-039, PATH-050), then for
every rule (POLICY-001, "Left unread"): a new rule that meets it is listed in its pull
request, not asked first.

## What has a limit of its own

- **Nesting.** A nested signature is verified to depth eight, and a deeper one
  is `malformed_cms`, whatever the policy
  ([LIMIT-004](limit.md#limit-004-a-nested-signature-is-verified-to-depth-eight-and-a-deeper-one-is-malformed)).
- **One path search.** 100 signature checks, 262,144 issuers tried and 250,000
  name-constraint subtrees read
  ([LIMIT-001](limit.md#limit-001-a-path-search-stops-at-its-own-limits)), six
  intermediates (PATH-024) and 100,000 policy steps (PATH-029); eight tries of
  the signers of other keys' CRLs
  ([LIMIT-011](limit.md#limit-011-one-path-search-tries-at-most-eight-signers-of-other-keys-crls)),
  each with a search of its own; and 1,024 CRL signature checks, those searches'
  included
  ([LIMIT-012](limit.md#limit-012-one-path-search-checks-at-most-1024-crl-signatures)).
  A signer or a timestamp makes one search, and an RDP signer one for each
  usage it lists that is tried ([below](#the-usages-of-an-rdp-signer)).
- **One certificate.** 1,048,576 octets of its issuer or subject
  (`certificate_name_bytes`) and 16,384 elements of its tbsCertificate
  (`certificate_fields`,
  [PATH-041](path.md#path-041-a-certificate-with-a-name-over-1-mib-or-over-16384-fields-is-refused-as-a-limit)).
- **One format.** DER children, SignerInfos, opaque certificates, MSI, ZIP, XML,
  script and RDP limits are in the [structural audit](parser-bounds.md) and the
  format guides. A bundle and its packages share one 256 MiB of expanded
  entries, and their signature parts 4 MiB ([appx.md](appx.md#bundles)).
- **`parse`** has a shared `InspectionBudget`, and verifies nothing (LIMIT-008).
- **The command** bounds what it reads and writes
  ([host limits](host-limits.md)). A library caller owns its input and the
  result's memory.

None of these is a wall-clock deadline or a claim about Windows policy.

## What is done once

A verification keeps what several signatures ask of the same thing. An accepted
file that is verified once more (CRL-082, CRL-084: twice more for both) is read, digested and checked again
whole, as nothing below is kept for it:

- A container, and an RDP file's settings, are digested once for each digest
  algorithm its signatures name (LIMIT-T028). Each pass of CRL retrieval does so
  again (LIMIT-T082).
- The signers of one SignedData share one list of its certificates and one
  object of each (LIMIT-T037, LIMIT-T039, LIMIT-T049), and the issuer each
  certificate is found by (CMS-003).
- The searches read each root and each CRL once between them (LIMIT-T029), and
  each name, extension and key of a certificate once (LIMIT-T048, LIMIT-T078).
  A path search and those for its CRL signers read the file's certificates once
  between them, and hold what they read until the search is judged (LIMIT-T074).
- The signature of a CRL is checked once under each key, over one digest of its
  tbsCertList for each algorithm (LIMIT-T038). LIMIT-012 counts the pair in each
  search that asks.
- The entries of a CRL are sorted by serial number once (LIMIT-T041), and the
  names of its issuingDistributionPoint and authorityKeyIdentifier once
  (LIMIT-T046). A CRL that results name is hashed once for them all (LIMIT-T044).
- A certificate keeps, in 4 octets each, whether the points of the first 1,024
  CRLs of its issuer cover it: 4 KB at most
  (`a_certificate_keeps_at_most_1024_answers`).
- A CRL keeps the first certificates it names that may have signed it, nine of a
  key and 18 in all, for each comparison of names asked of it (CRL-041):
  whichever key is the certificate's own, nine others are
  among them, and the ninth try is refused (LIMIT-011, LIMIT-T077).
- The attributes of an RDN are put in DER order in n log n before `der`, which
  sorts them by insertion, reads them (LIMIT-T051).

Two figures print what this saves. With 15,000 certificates of the signer's own
key and 60 CRLs that name them, four RDP signers verify in at most 2.06 s, what
LIMIT-012's costliest search takes with P-384 keys
(`certificates_of_the_signers_own_key_are_passed_over_together`). Beside 16,370
certificates in 124 MiB, eight CRL signers add at most as much
(`certificates_beside_eight_crl_signers_are_read_once`).

## What the largest RSA keys cost

A check under an RSA key of 16,384 bits takes about 14 times one under a P-384
key, and counts as one
([ALG-009](alg.md#alg-009-an-rsa-modulus-has-at-most-16384-bits-and-its-exponent-at-most-64)).
Bound: a path search, with those for its CRL signers, takes at most 40 s
whatever the store, and at most 16 MB more than with P-384 keys. A release
build on 4 cores, one run on 2027-01-01
(`the_costliest_rsa_keys_in_a_path_search`):

| The file's store | Signature checks | P-384 | RSA, 16,384 bits |
|---|---|---|---|
| 64 CRLs, the command line's most: the costliest found | 1,698 | 2.0 s, 13.8 MB | 22.2 s, 16.3 MB |
| 513 CRLs: every check LIMIT-011 and LIMIT-012 leave | 1,926 | 2.3 s, 16.6 MB | 25.0 s, 21.3 MB |

The checks of certificates cost so much only where a trusted root has such a
key, or certified a CA that has: a path's signatures are checked from the root
down, to the first that fails. A CRL signer's key is tried on a CRL before it is
certified, and costs so much only on a CRL, supplied or fetched, whose signature
is as long as that key. The owner left the counts as they are, told of 14.2 s for a file of
64 CRLs and an estimated 15 minutes for 64 such signatures, before the first row
was found (PR #599).

## The usages of an RDP signer

Each usage an RDP signer lists is a path search of its own, and the next is
tried only while it could change the failure
([LIMIT-010](limit.md#limit-010-an-rdp-signers-usages-are-tried-only-while-another-usage-could-change-its-failure)).
Two failures cannot change:

- **A failure of the signer alone**, found before any path is built: a KeyUsage
  without digitalSignature (`invalid_key_usage`), or a lifetime signer issued
  after its signing time (`certificate_not_yet_valid`). Neither reads the usage.
  The failure returned must be that one, so a check of the usage placed ahead of
  them keeps the search going.
- **Any failure when no embedded certificate other than the signer that can be
  on its path carries an extKeyUsage.** The path builder judges the requested
  usage in one place only, a certificate on a candidate path that carries one
  (`usage_is_read_once`), the signer lists every usage tried, and an anchor
  keeps no usage (`anchors_hold_no_usage`). So every usage builds the same paths
  and fails the same way, but for the `required_eku` it names
  (`without_a_steering_certificate_every_usage_has_the_same_result`). An
  embedded certificate can be on a path only when its subject is the signer's
  issuer or another such certificate's
  (`only_a_certificate_that_can_be_on_the_path_steers_it`). Which can is found
  at most once, after the first failure, in time linear in the certificates.

Otherwise every usage is tried, and
[CRL-027](crl.md#crl-027-which-error-a-rejected-chain-reports) ranks the
failures. Stopping never accepts more: at worst it reports the first usage's
failure.

## What the references bound

rssig's count of reports is its own: neither OpenSSL nor Bouncy Castle has a
total for a verification.

Read on 2026-12-16 at OpenSSL 3a3f1356 and bc-java e03fee0b; webpki is
0.103.16. "None" means the code loops over the structure without a count.

| What | OpenSSL | Bouncy Castle |
|---|---|---|
| A total for one verification | none: each `d2i` call, each `X509_verify_cert` and each signer starts afresh | none: the node count below is per `engineBuild` |
| DER nesting | 30 recursive calls of the template decoder for one `d2i` call (`crypto/asn1/tasn_dec.c:27`, checked at `:221`); a value decoded later (an extension, an attribute of type ANY) starts at 0 again (`:143`) | 64 constructed levels of one object (`core/src/main/java/org/bouncycastle/asn1/StreamUtil.java:36` to `39`, spent at `ASN1InputStream.java:114`); property `org.bouncycastle.asn1.max_cons_depth`. A value held in an OCTET STRING is decoded afresh, as an extension's is (`core/src/main/java/org/bouncycastle/asn1/x509/Extension.java:392`); an attribute's value is part of the object |
| Size of one object | `INT_MAX` octets read from a BIO (`crypto/asn1/a_d2i_fp.c:263`, `:311`) | the length of the input, or property `org.bouncycastle.asn1.max_limit`, or the JVM's memory (`StreamUtil.java:47` to `96`) |
| Elements of a SET OF or SEQUENCE OF | none (`tasn_dec.c:663`) | none |
| Signers, certificates and CRLs of a SignedData | none (`crypto/cms/cms_smime.c:396`) | none (`pkix/src/main/java/org/bouncycastle/cms/CMSSignedData.java:338`) |
| Digests of the content | one digest BIO for each entry of the SignedData's digestAlgorithms (`crypto/cms/cms_sd.c:1406`) | one per algorithm, kept for every signer of one SignedData (`pkix/src/main/java/org/bouncycastle/cms/ContentDigestCache.java:10` to `11`: "signers sharing an algorithm digest the content once"); property `org.bouncycastle.cms.max_digest_algorithms`, default unlimited |
| Countersignatures | not verified (`crypto/cms/cms_att.c:47` checks placement only) | not verified by `verify`: placement and count are checked (`pkix/src/main/java/org/bouncycastle/cms/SignerInformation.java:612`, "We don't recursively validate the countersignature value", `:633`) and the countersigners are handed to the caller (`:277`) |
| Signers of a timestamp token | exactly one (`crypto/ts/ts_rsp_verify.c:135`) | exactly one (`pkix/src/main/java/org/bouncycastle/tsp/TimeStampToken.java:101`) |
| How a path is searched | greedy: one issuer is chosen at each step, with one kind of retry, a shorter chain through the trust store (`crypto/x509/x509_vfy.c:3925` `build_chain`, `S_DOALTERNATE` at `:3945`), at most once for each untrusted certificate and only without `X509_V_FLAG_TRUSTED_FIRST`, which the default parameters set (`x509_vpm.c:945`); signatures are checked once, on the one chain built (`:2640`) | depth first with backtracking over every certificate of the issuer's name (`prov/src/main/java/org/bouncycastle/jce/provider/PKIXCertPathBuilderSpi.java:135` `build`) |
| Work of one path search | the depth times the certificates offered; no count | 262,144 nodes visited (`PKIXCertPathBuilderSpi.java:101`, checked at `:142`); property `org.bouncycastle.x509.max_cert_path_build_nodes` |
| Path length | 100 intermediate CAs (`crypto/x509/x509_vpm.c:946`; `build_chain` allows `depth + 1`, `x509_vfy.c:4001`) | 5 non-self-issued intermediates (`prov/src/main/java/org/bouncycastle/jcajce/PKIXExtendedBuilderParameters.java:26`, checked at `PKIXCertPathBuilderSpi.java:163`) |
| Name constraints | names times subtrees at most 2^20 for one certificate against one constraining CA (`crypto/x509/v3_ncons.c:252`, checked at `:291` to `296`) | none in validation |
| Policy tree | 1,000 nodes (`crypto/x509/pcy_tree.c:25`, checked at `pcy_node.c:67`) | 8,192 nodes (`prov/src/main/java/org/bouncycastle/jce/provider/CertPathValidatorUtilities.java:443`); property `org.bouncycastle.x509.max_policy_nodes` |
| CRLs considered, entries of a CRL | none (`x509_vfy.c:1603`); a CRL is decoded once and its entries sorted once (`crypto/x509/x_crl.c:535`) | none |
| Relative distribution points of a certificate | 16 (`x509_vfy.c:38`, checked at `:1422`) | none |
| CRL issuer off the path | one nested path validation, never a second level (`x509_vfy.c:1932`) | a new path build per candidate signer, each with its own node count |
| Fetching a CRL | 32 MiB a CRL (`include/openssl/http.h:44`, chosen at `crypto/x509/x_all.c:254`), 50 redirections (`crypto/http/http_client.c:34`), 256 header lines, 4 KiB a line (`http.h:42`, `:45`) | 15 s to connect and 15 s a read (`prov/src/main/java/org/bouncycastle/jce/provider/CrlCache.java:41`, `:187`); no size or count |
| Key sizes | RSA modulus 16,384 bits (`include/openssl/rsa.h:39`) | in [the ALG index](alg.md)'s Sources; rssig's is ALG-009's |

webpki 0.103.16, which rssig's path builder was matched against, bounds one
search by 100 signature checks, 200,000 path-build calls and 250,000
name-constraint comparisons (`src/verify_cert.rs:347`, `:351`, `:355`) and six
intermediates (`:860`). rssig keeps these but for the path-build calls, of which
it allows Bouncy Castle's 262,144 (LIMIT-001). webpki's comments give their origin: Go's fix of
CVE-2018-16875, mozilla::pkix and Go's default.

Microsoft documents no bound on the work or the size of a verification. Its
pages, read on 2026-12-16:

- [WINTRUST_SIGNATURE_SETTINGS](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_signature_settings)
  (updated 2024-02-22) describes a flat index and a count: "Contains the index
  of the signature to be validated if the dwFlags member is set to
  WSS_VERIFY_SPECIFIC" and "Contains the number of secondary signatures found
  if the dwFlags member is set to WSS_GET_SECONDARY_SIG_COUNT". It states no
  maximum and no nesting.
- [CertGetCertificateChain](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certgetcertificatechain)
  (updated 2024-08-14) gives the only figures: "each revocation URL is
  assigned a maximum default timeout of 15 seconds" and, with
  `CERT_CHAIN_REVOCATION_ACCUMULATIVE_TIMEOUT`, "the maximum cumulative
  timeout is set, by default, to 20 seconds".
- [CERT_CHAIN_ENGINE_CONFIG](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/ns-wincrypt-cert_chain_engine_config)
  (updated 2024-02-22) names `MaximumCachedCertificates` and
  `CycleDetectionModulus` with "the default limit", which it does not state.
- [CERT_REVOCATION_CHAIN_PARA](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/ns-wincrypt-cert_revocation_chain_para)
  (updated 2024-02-22): `cbMaxUrlRetrievalByteCount`, "A value of 0 specifies
  no limit."
- A Microsoft Q&A answer of 2026-11-19, by a moderator who is Microsoft
  external staff, to
  ["Resource-bound guarantees for Windows CNG/Authenticode verification"](https://learn.microsoft.com/en-us/answers/questions/6075891/resource-bound-guarantees-for-windows-cng-authenti):
  "I went through the public Microsoft documentation for these APIs but wasn't
  able to find the guarantees you're looking for", among them "documented
  upper bounds on resource usage".

osslsigncode 04c9aa7e reads the nested signatures of the primary signer into
one list and does not read a nested signature's own attribute
(`osslsigncode.c:3384` to `3414`); jsign cf5d2ce does the same
(`jsign-core/src/main/java/net/jsign/SignatureUtils.java:91` to `112`).
Neither counts them. relic 02c54d58 reads no nested signature: its Go sources
hold neither the attribute's OID nor a reader of it, and the one nested
reading is a bundle's members, each verified with no count
(`lib/signappx/bundle.go:95` to `103`).

## What a verification holds and takes

For a file of any size (LIMIT-T049, LIMIT-T050, LIMIT-T056):

- **Memory.** What a verification holds for its signatures, certificates and
  CRLs, when they fail too
  ([below](#what-a-verification-whose-signatures-fail-holds)), is at most 40 times the octets of the file
  and its roots, 50 times those of its store's CRLs, and 24 MiB, a package's
  signature counted as it expands. The three were set while a result held a
  report of each certificate, before LIMIT-T043: the 40 over the 33 to 35 times a
  file of many certificates took, the 50 over the 47.9 times of 62 CRLs of the
  signer's issuer, and the 24 MiB for one certificate of two names of 1 MiB
  ([PATH-041](path.md#path-041-a-certificate-with-a-name-over-1-mib-or-over-16384-fields-is-refused-as-a-limit)),
  held decoded beside its octets, and a process's own few MB. The rows below hold
  less now ([LIMIT-T086](tasks/limit-t086.md)).
- **A certificate's extensions.** A signer's subjectAltName, nameConstraints,
  cRLDistributionPoints, authorityKeyIdentifier and policyMappings are judged
  before the path builder refuses it for its length (PATH-016), and a TSA's
  subjectAltName in integrity-only verification too (TSA-006). Each is judged
  one element at a time and never held as a list, which took up to 53 times its
  octets (LIMIT-T061). An extKeyUsage is decoded as a list, one copy at a time.
  OpenSSL and Bouncy Castle decode each whole and have no
  limit for its length, but OpenSSL reads no more than 1 MiB of any one name, one
  inside a GeneralName included (`x509_name_ex_d2i`, `crypto/x509/x_name.c:24` and
  `:163-164`, and `crypto/x509/v3_genn.c:39`, at 3a3f1356), as PATH-041 says of an issuer and a
  subject. What a file whose certificate they fill holds is at
  most 15 times the octets of the file and its roots, and 24 MiB, however it
  ends, but for two kinds held to the 40 times: a certificate filled by one
  RDN, whose attributes are held together, and one filled by very many
  extensions, whose list is held whole. Of the directoryNames TSA-006 compares
  with a token's `tsa` field only digests are held, and they are read once for
  every token that asks the same certificate, as an RDP file's can (LIMIT-T068).
- **What a result holds.** For each certificate it gives (a signer, those a
  SignedData carries, a path's, a timestamp's), its octets and its decoding once
  for each SignedData that carries it, and a configured root's once for the
  verification. It holds no report of a certificate, which
  `inspect::certificate` builds when asked. What the trust checks read of a
  signature's certificates beside is dropped once the signature is judged.
  It keeps the octets and the decoding of the certificates each RFC 3161 token carried, once for
  each token, without their digests, which `Timestamp::certificates` makes when
  called, and the octets of its store's CRLs, which are the store's own. It gives
  those CRLs once, each an object (CRL-065). What an error
  holds of a CRL is under 18 KiB of JSON, whatever the CRL holds.
- **What an answer holds.** The bound covers the result (a `Verification` or a
  `Rejection`) and the answer made of it (`Verification::answer` with
  `Include::none`, `Rejection::answer`). An answer names a certificate by its
  SHA-256 and its subject, a subject over PATH-042's cut by its length, and holds
  no certificate and no CRL: as compact JSON, outside `rdp`, `appx`,
  `crl_retrieval`, a signature's `digests.page_hashes` and each failed
  signature's `error`, it takes at most 1 KiB, 1 KiB for each signature and 8 KiB
  for each certificate it names (`check_answer_size` in `tests/spec.rs` holds
  every accepted case to it, [testing.md](testing.md#portable-cli-specification)).
- **An answer asked for PEM** (`Include::certificates` and `Include::crls`, the
  command's `--include`) holds, more than the bound, at most
  3 times the octets of the file and its roots, 2 times those of the store's
  CRLs, and 1 KiB for each certificate and CRL listed: seven fifths of the
  octets of each and 64 octets, and a digest, an entry and the markers for each
  (`what_a_result_gains_when_asked_is_seven_fifths_of_what_it_writes`,
  `a_pem_block_is_written_in_exactly_its_room`; that no other copy is made has no
  test yet, LIMIT-T063). A bundle member's result
  (`Verification::bundle_members`) gives an answer too, so a
  caller that asks it and then the bundle's holds the member's PEM in both. The
  rows (j) of `held_memory_figures` print the peak with both.
- **A CRL's issuingDistributionPoint and authorityKeyIdentifier.** Their names
  are decoded one at a time too, and kept in one run of octets, as a CRL may be
  filled by them (`a_crl_holds_one_decoded_name_at_a_time`): decoded whole, a
  point of 4,000,000 empty URIs took 109 times the CRL's octets, and an
  authorityKeyIdentifier of one long directoryName 64.
- **Not in it:** what reading the file's own structure holds, which is each format's own
  ([parser-bounds.md](parser-bounds.md#what-reading-a-structure-holds)).
- **Time.** Decoding and reporting take at most 1 s, and 1 s for each MiB of the
  file, or 30 s beside a store's CRLs, on a shared machine of four cores: a
  measurement to compare with, which no test pins. Path searches have no bound
  by the file's octets, only their own limits (LIMIT-001). The five rows (a), RDP
  files of up to 64 signers, take at most 10 s each in a product build
  ([below](#what-the-rows-a-take)).

`held_memory_figures` (`engine/src/tests/held_memory.rs`) prints every row and
asserts the memory of each the bound covers, with a twentieth of it as margin:
the peak of a row near its bound varies by about 2 % between runs. A row's peak holds the
result as the library gives it, and the answer made of it, without its
certificates and CRLs but in the rows (j), which ask for both. The row of each of
these kinds that holds the most of its bound, the most of four runs on
2026-12-31, and of (b), (c) and (f) of one run on 2027-01-01, with the OIDs of
one octet ALG-T009 reads (names filled as `ShortPairs` in (b) and (c), as
`ShortRdns` in (f); the search for the costliest filling of longer OIDs is in
`docs/tasks/limit-t056.md` at commit `019386d`):

| Row | Holds | Bound | Time |
| --- | --- | --- | --- |
| (b) 64 signatures with chains of seven, 28 MB | 422 MB | 1,137 MB | 6.2 s of 29 |
| (c) 2,050 unused certificates of 64 KB, 127 MB | 1,981 MB | 5,117 MB | 18.5 s of 128 |
| (d) a CRL of 7.6 MB filled by one directoryName of its issuingDistributionPoint, its first RDN out of order | 286 MB | 405 MB | 1.2 s of 30 |
| (f) an MSI of one unused certificate of two names of 1 MB | 71 MB | 105 MB | 0.2 s of 3 |

In one run on 2026-12-31, an MSI and a script of 180 unused certificates held at
most 43 % of the bound, and a CRL's issuer of other fillings (empty names, RDNs of
40 attributes, one out of order) at most 63 %.

The rows (l) (`engine/src/tests/held_memory/names.rs`) are of a certificate's
extensions, and each says how its file ends. Each row prints its figure with

```sh
(ulimit -v 9000000; RSSIG_FIGURE_ONLY="(l)" cargo test --release --locked -p rssig-engine --lib held_memory_figures -- --ignored --nocapture)
```

The most they hold, on 2026-12-24, and of a TSA on 2026-12-29; those with OIDs of
one octet, which ALG-T018 reads, on 2027-01-01:

| Row | Holds | Times the file | Held to |
| --- | --- | --- | --- |
| (l) one RDN, in an MSI, 126 MB | 2,073 MB | 16.3 | 40 |
| (l) one RDN, in a PE, 23 MB | 334 MB | 14.6 | 40 |
| (l) a TSA of one RDN that is compared, in an MSI, 126 MB; the file fails | 2,074 MB | 16.3 | 40 |
| (l) the same, of types of one octet | 2,205 MB | 17.4 | 40 |
| (l) a `tsa` field of one RDN that repeats an attribute of a type of one octet, in an MSI, 126 MB; the file fails | 2,400 MB | 18.9 | 40 |
| (l) one RDN of types of one octet, in an MSI, 126 MB | 1,996 MB | 15.7 | 40 |
| (l) purposes of one octet, in an MSI, 126 MB | 1,646 MB | 13.0 | 15 |
| (l) a TSA of directoryNames that differ, of 14 octets, in an MSI, 126 MB; verifies | 926 MB | 7.3 | 15 |
| (l) empty names, in an MSI that verifies for integrity only, 126 MB | 1,145 MB | 9.0 | 15 |
| (l) a TSA of a long name before the one that matches, in a PE, 127 MB | 892 MB | 7.0 | 15 |

The rows `(l) 32 RDP tokens` are of the most tokens the count of 64 leaves a file, each asking one TSA certificate of 12 MB for a name of its
own. Held to 17 s, the time above for their 16 MiB, each takes 1.1 to 1.2 s, where a long name took 30 s before LIMIT-T068, short names 26 s
and dNSNames 17 s (medians of nine on 2026-12-29, and of three on 2026-12-25).

### What the rows (a) take

A test build also searches each path with webpki, which `held_memory_figures` prints as a part of its time and a product build does not do. So the
bound of these rows is of the product command, on the input the test writes (LIMIT-T057):

```sh
rows="$(mktemp -d)"
RSSIG_FIGURE_ONLY="(a)" RSSIG_FIGURE_KEEP="$rows" cargo test --release --locked -p rssig-engine --lib held_memory_figures -- --ignored
cargo build --release --locked
for row in "$rows"/*/; do
  crls=(); for crl in "$row"*.crl; do crls+=(--crl "$crl"); done
  echo "$row"
  time target/release/rssig verify --no-system-roots --roots "${row}0.root" "${crls[@]}" --time 1800000000 "${row}file" > /dev/null
done
```

The median of five runs on 2026-12-31, on four cores:

| Row | Time |
| --- | --- |
| (a) and 50 other certificates (64 signers) | 6.9 s |
| (a) 64 RDP signers | 5.2 s |
| (a) 1 RDP signer and 112 other certificates | 1.2 s |
| (a) 64 RDP signers of 16,200 distribution point names | 0.5 s |

The same with OIDs of one octet in the names (ALG-T009) took 3.2 s on 2027-01-01,
where the first took 3.0 s on the same, faster machine.

The first took 21.8 s in the test build of LIMIT-T049 (`c1914091`, one run on the same machine), 11.1 s of it webpki's, and takes 23.8 s now (the median of three),
16.7 s of it webpki's: what slowed is the comparison, and rssig's own part fell from 10.7 s to 7.0 s.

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
   names a certificate, 18 KiB of a CRL (CRL-065) and 16 KiB of purposes (PATH-026), and those purposes again in the message, its copy in `detail` and the cause.
   With the at most 102 entries of one path search (PATH-042) a failure takes 850 KiB of JSON, and the 64 that LIMIT-003 allows with the file's error, which repeats one, 54.0 MiB,
   by arithmetic; an RDP file's one failure, which may merge the lists of three searches, 2.4 MiB, twice. These are sizes of `details` written as
   JSON, not of memory: what the values take in memory can be more, and the first sentence covers it.
   `what_a_failure_writes_does_not_grow_with_its_certificates` checks the parts. Any other value of the file takes at most 2 KiB of hex or
   1 KiB of text in `details`, or its length and SHA-256 ([LIMIT-013](limit.md#limit-013-an-error-gives-a-long-value-of-the-file-by-its-length-and-sha-256)).

The rows (e) and (k) of `held_memory_figures` (`engine/src/tests/held_memory/failures.rs`) assert the first,
and how each file ends, so that one refused early does not pass:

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
The bound leaves out: signatures set aside whole (LIMIT-T052); what `--fetch-crls` adds to an error;
a file's own structure; the JSON text a caller writes; and time. No row varies a timestamp's imprint or expiry
failure, a countersignature's, CAB, NAVX and script files, or two of the above at their most together.

## Format detection

Format detection (`format::detect`, and `verify`, `verify_with_hint` and
`verify_with_crl_source` before they choose a parser) and the WSH style
detection of `verify_wsh` read binary magic and the filename hint, then make one
pass over the input for every text signature marker (WSH, PowerShell, PowerShell
XML and RDP) in UTF-8, UTF-16LE and UTF-16BE together. Only when none is found
do they read a security catalog's DER headers. A comparison starts only where a
marker's first character is found in some encoding, so each start position reads
a bounded number of bytes (`MAX_READS_PER_START` in
`engine/src/parse/markers.rs`, 74) and the scan is linear in the input. The
worst average measured is about seven and a half reads a byte, on runs of UTF-16
`s`, the first character of both RDP markers (the unit test asserts at most
eight). 128 MiB of random bytes took 0.16 s in a release build on the measuring
host, where one pass for each marker and encoding took 4.2 s (LIMIT-T014).

The scan is not bounded by position: each marker is found at any byte offset,
in any of the three encodings, whatever the byte order mark says. A bound would
turn an `invalid_*` result into `unsupported_format`. A PowerShell or WSH
signature block must end the file, but a marker anywhere else still makes
detection choose that parser, which rejects the file with the format's own error
([PowerShell](powershell.md) counts markers inside script text toward the single
block; [WSH](wsh.md) rejects a second begin or end marker anywhere), and RDP's
`signscope` and `signature` properties may be on any line ([RDP](rdp.md)).

A library's input has no limit of size but what a format sets for itself
(LIMIT-005): it is `unsupported_format` when it
matches no format, detection's own error when detection fails (`invalid_wsh` at
`wsh` for mixed WSH signature styles), and is parsed when detection names a
format. The CLI reads at most 128 MiB of a file, before detection
([host limits](host-limits.md)).
