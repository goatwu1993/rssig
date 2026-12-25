# LIMIT-T027 fix: Remove the per-verification budget, which no reference has

Task detail for **LIMIT-T027** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

This document is the research and the design for the whole redesign of
rssig's limits. LIMIT-T027 itself is one step of it, the removal of the
budget; the other steps are the tasks named in [Order of work](#order-of-work).

## Why

The owner, on 2026-12-16, in the Claude conversation:

- "i start to find buget/limit is something rssig invented and have no reference and hard to implement"
- "i kind of want to redesign the budget/limit to be more intiutive. does msdocs specify how the limit is done?"
- "should this porject move limit towards openssl/bc or webpki make things easier"
- "yes add the redesign. i want something can mimic/easy to reimplement ( to avoid some task said there is nothing same in reference project i always need to redesign"
- "i mean i should not have to redesign. ideally the limit related can all found similar at openssl and bc"
- "i need you to carefully research openssl and bouncycastle then redesign the current limit/budget implementation to be similar to theirs. some existing limitation/crl decision flip is acceptable if that make things easier for the future"
- "i think there is now a total budget that make some tasks really awkward"
- "ok go" (to steps 1 to 5 of [Order of work](#order-of-work): the fixes, then the removal)
- "ok keep backtrack for now." (the path search stays a backtracking one)
- "middle option seems nice in same pr?" (to keeping the search and using a candidate issuer's key identifier in choosing it, which OpenSSL does: PATH-T068, which put the ways of doing so to the owner)
- "1 A" (of [Choosing an issuer](#choosing-an-issuer-path-t068): the key identifier is not read)
- The recommended option, chosen in the question dialog, for one path search (C), for the path length (five, counted as today) and for nested signatures (B)
- "i did not mean nk budget. i mean total budget should be replaced by something like bouncy castle path search budget( per path?" (2026-12-22: the total goes, a budget for each path search stays)
- "ok do step 6 after step 5" (2026-12-22)
- On 2026-12-22, in the question dialog, to the two costs the implementation of LIMIT-T027 found that only its counters held down (an RDP signature's signers each copying its certificates, and a CRL's signature checked again by every search): "Fix both first (Recommended)" (LIMIT-T037 and LIMIT-T038, each its own PR before LIMIT-T027)
- On 2026-12-22, with [the measured cost](#what-the-removal-costs) before them, in the question dialog: "Keep a signature count (Recommended)" for what bounds a whole file once the total is gone (the option read "64 signatures reported per file, as today": today's `reports`), and "Fix first, then step 5 (Recommended)" for the search that read every candidate at every step (LIMIT-T036)

So the aim: a limit rssig keeps is one OpenSSL or Bouncy Castle also has, at
the commits [docs/decisions.md](../decisions.md#entry-format) pins, so that a
reimplementation copies it and no later task has to invent a bound. Where no
reference can have one (the command line, a Windows format), the document
says so.

## What the references bound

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
| Key sizes | RSA modulus 16,384 bits (`include/openssl/rsa.h:39`) | in [the ALG index](../alg.md)'s Sources; ALG-T012 decides rssig's |

webpki 0.103.16, which rssig's path builder was matched against, bounds one
search by 100 signature checks, 200,000 path-build calls and 250,000
name-constraint comparisons (`src/verify_cert.rs:347`, `:351`, `:355`) and six
intermediates (`:860`). Its comments give their origin: Go's fix of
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

## Every limit rssig has

"Own" means rssig chose the figure and no reference has the limit.

### The verification budget (LIMIT-003, LIMIT-001)

One budget for one verification, charged before work and never refunded
(`engine/src/verify/budget.rs`).

| Counter | Allowance | OpenSSL | Bouncy Castle |
|---|---|---|---|
| `cms_objects` | 64 | none | none |
| `cms_bytes` | 64 MiB | none | none |
| `certificates` | 256 | none | none |
| `reports` | 64 | none (no report) | none |
| `report_certificates` | 4,096 | none | none |
| `decoded_bytes` | 512 MiB | none | none |
| `hash_bytes` | 1 GiB | none | none |
| `containers` | 64 | none | none |
| `crypto_operations` | 1,024 | none | none |
| `path_searches` | 64 | none | none |
| `path_work` | 12,800,000 | none | none |
| `name_constraint_comparisons` | 16,000,000 | none | none |
| `policy_steps` | 6,400,000 | none | none |

### One structure

osslsigncode and jsign read nested signatures one level deep, and relic
none.

| Limit | Value | Entry | OpenSSL | Bouncy Castle |
|---|---|---|---|---|
| Nested signature depth | 8 | LIMIT-004 | no nested reading | no nested reading |
| One path search: signature checks | 100 | LIMIT-001 | at most the chain's length, as signatures are checked once, on the chain built (`:2640`) | none |
| One path search: issuers tried | 200,000 | LIMIT-001 | the depth times the certificates offered | 262,144 nodes |
| One path search: name-constraint subtrees read | 250,000 | LIMIT-001 | 2^20 for each pair of certificates | none |
| Path length | 6 intermediates | PATH-024 | 100 | 5 |
| Policy tree nodes | 1,000 | PATH-029 | 1,000 | 8,192 |
| Policy steps of one search | 100,000 | PATH-029 | none | none |
| SignerInfos of one SignedData | 64 (`engine/src/parse/cms.rs`) | CMS-010 | none | none |
| An opaque certificate choice | 33 levels, 16,384 elements (`validate_opaque`) | CMS-012 | 30 calls | 64 levels |
| Children of one DER element | 16,384 (`engine/src/der.rs`) | [library](../library.md) | none | none |
| Timestamps of a signer | 1 | TSA-004 | a rule of what a timestamp is, not a bound on work: it stays TSA-004's | the same |
| `parse`: depth, objects, bytes, nodes, DER levels | 8, 64, 16 MiB, 65,536, 97 | LIMIT-008 | no inspection mode | no inspection mode |
| A certificate the path builder reads | 65,534 octets (`rssig_path/reader.rs`, webpki's) | PATH-016 | `INT_MAX` | the input's length |
| Relative distribution points of a certificate | 16 (LIMIT-T018) | CRL-010 | 16 | none |
| An EXTERNAL, EMBEDDED PDV or CHARACTER STRING in a policy qualifier | 5 levels (`COLLECT_DEPTH`, `engine/src/trust/policy.rs`) | PATH-028 | 5 (`ASN1_MAX_STRING_NEST`, `crypto/asn1/tasn_dec.c:1080`) | none |
| A CRL the reader reads | 2^32 − 2 octets the CRL, its tbsCertList and its entries; 65,534 octets any other value (`rssig_crl.rs`, webpki's) | CRL-056 | `INT_MAX` | the input's length |

### CRL retrieval (LIMIT-002, CRL-039, CRL-045, CRL-046)

| Limit | Value | Where | OpenSSL | Bouncy Castle |
|---|---|---|---|---|
| CRLs a store retains | 64 | engine, LIMIT-002 | none | none |
| Bytes of roots and CRLs a store retains | 32 MiB | engine | none | none |
| One CRL body | 8 MiB | engine | 32 MiB | none |
| Listed distribution points of a certificate | 16 | engine | none (16 relative ones) | none |
| Entries of one response | 64 | engine | none | none |
| Requests, distinct URLs | 64, 64 | `HttpCrlSource` | none | none |
| Points fetched for one certificate | 16 | `HttpCrlSource` | none | every point |
| HTTP requests, redirects included | 16 | `HttpCrlSource` | 50 redirections a fetch | the JDK's |
| Bytes from the network, bytes answered again | 32 MiB, 16 MiB | `HttpCrlSource` | 32 MiB a CRL | none |
| Deadline, one read, header | 30 s, 5 s, 16 KiB | `HttpCrlSource` | caller's timeout; 256 lines of 4 KiB | 15 s to connect, 15 s a read |
| One distribution point URL | 2,048 octets | engine | none | none |
| Failures reported for one certificate | 16 of each kind | engine (a report's size) | no report | no report |
| Refused bodies kept for an issuer, blocks of a marker | 64, 64 | engine, CRL-061 | none | none |
| A refused body read for its issuer | 16 levels, 16,384 children, a Name of 8 KiB and 256 elements (`lenient_framing.rs`) | engine, CRL-061 | none | none |
| Lookups abandoned at a deadline | 4 | `HttpCrlSource` | none | none |

### The command line (LIMIT-005, LIMIT-006, LIMIT-007)

| Limit | Value | Reference |
|---|---|---|
| Input bytes a file, a command | 128 MiB, 512 MiB | OpenSSL reads `INT_MAX`; Bouncy Castle the input's length |
| Input paths, bytes of a path | 128, 4,096 | none |
| Root and CRL files; bytes each, together | 64; 8 MiB, 32 MiB | none |
| Loaded roots, CRLs, DER | 4,096, 64, 32 MiB | none (`crypto/x509/x509_lu.c:373`) |
| Report bytes a file, a command; a failure | 8 MiB, 32 MiB; 64 KiB | no reference writes a report |
| Text of a report that does not serialize | 1,024 octets | none |

### Formats

A format's structural caps are its own index's and
[parser-bounds.md](../parser-bounds.md)'s: an RDP file of 16 MiB and 4,096
settings, a PowerShell or WSH signature block of 16 MiB, a WSH file of
64 MiB, an AppX publisher of 8,192 characters, a ZIP of 4,096
entries, 64 MiB an entry and 256 MiB together, AppX XML of 8 MiB and 100,000
nodes, an MSI of depth 64 and 100,000 entries. OpenSSL and Bouncy Castle read
none of these formats. The publisher's 8,192 characters are Microsoft's
([AppX](../appx.md), the bundle schema's Identity). Whether Microsoft's
documentation, and then osslsigncode, jsign and relic, state or apply the
others was not read for this document: LIMIT-T034.

## What the budget costs today

Measured on 2026-12-16 with the release binary of `main` at 6b3f20e, the
cases' root, `--time 1800000000` and fixtures from `tests/fixtures`. The
CRLs and roots added were made for the measurement and belong to no chain in
the file.

| File | Configuration | Result |
|---|---|---|
| `limit-reports-64.exe` (32 signatures, each timestamped) | `good.crl` | verifies, 0.2 s |
| the same | `good.crl` and one unrelated CRL of 1.1 MiB | `resource_limit_exceeded`, `decoded_bytes`, after 4.9 s |
| the same | 1,000 more roots, no revocation | `resource_limit_exceeded`, `report_certificates` (the roots case is LIMIT-T025's) |
| `good-rfc3161.exe` (one signature, timestamped) | 4,000 more roots | `resource_limit_exceeded`, `report_certificates`, at its second search |
| `good-pe64.exe` (one signature) | `good.crl` and the unrelated CRL of 1.1 MiB | verifies; the result is 5.5 MB of compact JSON |
| `good-nested.exe` (two signatures) | the same | `resource_limit_exceeded`, `report_bytes` (LIMIT-007) |
| `good-pe64.exe` (one signature) | `good.crl` and one unrelated CRL of 7.4 MiB | `resource_limit_exceeded`, `report_bytes` (LIMIT-007), after 0.6 s |

The budget charges the configuration to the file. Each path search reserves
eight times the bytes of every configured root and CRL from `decoded_bytes`
and `hash_bytes` (`charge_loaded`, `engine/src/trust.rs`), and a slot of
`report_certificates` for every root, so the number of signatures a file may
hold falls as the store grows. Neither reference has this failure: a store's
size is the caller's.

The last three rows are not the budget's. Every signature's report, and
every timestamp's, lists every configured CRL with its DER in hex and every
entry it holds (`TrustStore::revocation_report`,
[compatibility](../compatibility.md)). One listing of the CRL of 1.1 MiB,
which holds 30,000 entries, is 5.5 MB of compact JSON, so a result grows
with signatures times configuration, and a single listing of a CRL over
4 MiB, whose hex alone is over 8 MiB, passes the 8 MiB a result may hold
(LIMIT-007) whatever the file; one as full of entries as this passes it
from about 1.7 MiB. CRL-T140 took both (CRL-065): a CRL is listed once for a result, and by its
digest and header, not in full; the rows show what it found.

The budget also makes work for itself: LIMIT-T012, LIMIT-T022 and PATH-T059
each ask for a charge that is missing, LIMIT-T017 asks for a case of a counter
and LIMIT-T025 for a decision on how roots are charged. None has a reference
to follow, because no reference has a total.

## What the budget hides

Removing the counters alone would leave work that only the budget bounds
today. The first grows with the square of the file, the second with the
file times the configuration, the third by up to a thousand times the
file, the fourth with a search's calls times its candidates, the fifth
with an RDP signature's signers times its certificates, and the sixth with
a verification's searches times its store's CRLs. Each needs its cause
fixed, as the references avoid it, before the budget goes:

1. **The file is hashed again for every signature** (fixed by LIMIT-T028,
   which keeps each digest by algorithm; what follows is the state it found).
   `integrity::verify`
   (`engine/src/verify/integrity.rs`) digests the whole container for each
   SignedData, the primary and each nested one, and `rdp::verify_budget` the
   canonical settings for each signer; an AppX package is expanded and
   validated again each time. A file of size S with S / 1 KiB nested
   signatures is hashed S / 1 KiB times. OpenSSL and Bouncy Castle read no
   nested signatures, so neither has this case. osslsigncode 04c9aa7e reads
   a primary's nested signatures and digests the file again for each, as
   rssig did (`osslsigncode.c:3363-3420` lists them, `:3336` calls
   `verify_digests` for each, and `pe.c:241-254` computes the digest each
   time). The nearest model for keeping a digest is Bouncy Castle, which
   digests a SignedData's content once per algorithm for all its signers
   (`ContentDigestCache`). rssig reads four digest algorithms. LIMIT-T028
   covers the digest, the page hashes and an AppX package's validation. It
   leaves the budget's own charges for a package (`Budget::appx` and
   `appx_hash`, which read the ZIP's central directory again for each
   signature): they go with the budget, in LIMIT-T027.
2. **The configuration is read again for every path search** (fixed by
   LIMIT-T029, which keeps what a verification reads of its store, and by
   CRL-T140; what follows is the state they found). Each search
   built the anchors from every root, decoded every root when revocation is
   on, read every CRL's issuer and decoded those that apply
   (`TrustStore::verify_with_policy`, `applicable_crls`), and its report
   decoded and listed every CRL in full, until CRL-T140. OpenSSL decodes a certificate or a CRL once,
   when it joins the `X509_STORE`, and sorts a CRL's entries once. LIMIT-T029
   and CRL-T140.
3. **A bundle's members each expand on their own.** A ZIP expands to at most
   256 MiB, but a bundle's members are ZIPs of their own, stored in the
   bundle, and nothing but `containers` and `decoded_bytes` bounds their
   sum: DEFLATE expands at most about 1,032 times, so the members of a
   128 MiB bundle may expand to far more than 256 MiB together. APPX-T013
   (done: the bundle and its packages together declare at most 256 MiB,
   checked before each package is verified).

4. **A path search did work at every step that none of its limits counts**
   (fixed by LIMIT-T036; found by the measurement below and by the review of
   its fix, not by the research). Each path-build call parsed every
   certificate the SignedData carries to find those its head's issuer names,
   compared the head's issuer with every configured root, looked at every
   candidate of that name whose key was already on the path, and read the
   head's validity, basicConstraints and extKeyUsage again. The search's
   200,000 calls bound the issuers tried, not that work: one search took 6 s
   with 49 candidates and 25 s with 256, and only the budget's `certificates`
   (256 for a file) held it down. LIMIT-T036 reads the candidates once per
   search, looks issuers and roots up by name and key, and makes a
   candidate's own checks once for each place it may take on a path, so a
   call works only on issuers it tries, each of which the search counts.
5. **Each signer of an RDP signature held a copy of its SignedData's
   certificates** (fixed by LIMIT-T037 and LIMIT-T039; found by the
   implementation of LIMIT-T027, with the counters gone). The signers, 64 at most (CMS-010),
   share one SignedData, and each one's report listed every certificate it
   carries, a copy each: with the counters out of reach, 64 signers over
   2,048 certificates, a file of 1.2 MB, held 413 MB, and over 16,384
   certificates 3.3 GB. Only the budget's counts of certificates and of
   bytes held that down. LIMIT-T037 has the signers share one list (21 MB
   and 131 MB). Each signer's report also held its own report of its
   certificate and copy of its subject, of its path, and of its timestamp
   authority's certificate and path, though all may name one certificate
   and one authority; the count of 64 reports that stays does not stop
   that. LIMIT-T039 has every signer, timestamp and path that names a
   certificate of the SignedData share one report of it, and every path that
   ends at a root one report of the root. With the counters out of reach
   (release build, peak resident memory), 64 signers naming one certificate
   of 8 MB, a file of 10.7 MB, held 2,022 MB and now 100 MB, and so did 64
   countersignatures or RFC 3161 tokens naming one TSA certificate of 8 MB
   that the SignedData carries; 64 trusted signers with one certificate of
   60 KB held 34 MB and now 4 MB; and 64 countersigned ones over one path of
   six intermediates of 60 KB, a file of 0.7 MB, 247 MB and now 10 MB. The
   JSON result still lists each signer's certificates in full: the first
   file's is 4.1 GB, which the command line's `--max-report-bytes` refuses as
   it counts it, without holding it.
6. **Every path search checked the store's CRLs again** (the signatures
   fixed by LIMIT-T038, the entries by LIMIT-T041 and LIMIT-T044; found by the
   implementation of LIMIT-T027, with the counters gone). rssig's
   check verifies each CRL of an issuer's name under each issuer key a
   search's paths hold, and each check hashed the CRL; the outcome was kept
   for one search. 64 searches over 64 CRLs of 15,000
   entries (23 MB) and seven issuer keys made 28,672 checks and as many
   digests, 93.7 s. Only `crypto_operations` and each search's reservation
   of the store's bytes held that down. LIMIT-T038 keeps the outcome and the
   CRL's digest for the verification: 448 checks, 64 digests, 10.5 s. Of
   those, 5.8 s was every search reading every entry of each CRL for each
   certificate of each path it offered. LIMIT-T041 sorts a CRL's entries by
   serial once for the verification, as OpenSSL does, and a lookup reads only
   its serial's: measured again on one machine, the fastest of six runs each,
   6.1 s before, 4.2 s after and 3.3 s with CRLs that list nothing, and
   45 MB less memory, as the index replaces a copy of every serial. Each
   search still hashed or decoded whole a CRL its result named, and each lookup
   read every entry of a serial listed many times, until LIMIT-T044: a
   verification keeps the CRL's SHA-256, reports a CRL from its loaded form and
   keeps what the rules read of a serial's entries, which no signing time
   changes. Measured for 64 searches: over a CRL of 14.4 MB without nextUpdate,
   4.9 s before and 0.7 s after (0.5 s with nextUpdate, both times); failing
   for an expired one of that size, 16.4 s and 0.6 s; over one of 21.6 MB that
   lists the timestamped signer 600,000 times, 12.9 s and 1.0 s. An
   error then listed every entry of a revoked serial, and held the CRL's
   extensions (77 MB of JSON and a peak of about 2 GB of memory for that CRL),
   until LIMIT-T045 bounded both (CRL-065). Each judgement of a CRL also read its extensions, decoded its
   issuingDistributionPoint and compared each of its names with the
   certificate's, compared each name of its authorityKeyIdentifier with the
   issuer's certificates, and ordered two equally ranked CRLs by their bytes,
   until LIMIT-T046: a verification keeps what the extensions say, the names
   sorted, and the order of two CRLs once compared. Measured for 64
   succeeding searches beside a CRL that is one point: of 100,000 URIs (2 MB),
   3.2 s before and 0.1 s after, and 70 s and 1.9 s with 20 paths a search; of
   100,000 directoryNames with 20 paths, 520 s and 2.2 s; of 1,500,000 URIs
   (30 MB), 62 s and 0.7 s. Over two CRLs of 14.4 MB that differ at the end,
   20 paths a search: failing, 4.9 s and 2.3 s, and succeeding, 5.4 s and
   2.8 s. A certificate's own points were still read at each judgement,
   until LIMIT-T018 kept them with the certificate and what each CRL says of
   it, and capped its issuer-relative points at OpenSSL's 16 (its inputs and
   bounds: `certificate_point_figures`). Each path also encoded and prepared its
   certificates' names again and hashed them, and each search prepared the
   names of all its candidates again, until LIMIT-T048 kept both for the
   verification: 64 searches of 49 paths under the longest issuer name, 33 s
   before and 6 s after, and of 500 candidates of long names, 102 s and 4 s,
   both without the test build's own comparison with webpki
   (`path_name_figures`). Two readings of an RDP file's certificates, 12 MB at
   most in 16 MiB of base64, are still repeated, and LIMIT-T048 judged both
   safe to leave, as each is linear in the file and made for at most 64 signers:
   each search reads its candidates (12 s of rssig's own for 192 searches), and
   each signer encodes every certificate's issuer and serial number to find its
   own (CMS-004; 9 to 10 s of a whole file's 11 to 12 s, release build, shared
   machine, 2026-12-23, by no committed test).
   One search checks at most 1,024 CRL signatures, a count of its own
   (LIMIT-012).

With those fixed, a verification's work is linear in the file's size for a
given configuration, and each signature's part of it is bounded by the path
search's own limits, as OpenSSL's is by its depth and Bouncy Castle's by its
node count.

## What the removal costs

Linear is not small. Today five counters bound a whole verification:
`path_searches` (64), `path_work` (12,800,000 issuers tried),
`name_constraint_comparisons` (16,000,000), `policy_steps` (6,400,000) and
`crypto_operations` (1,024 signature checks of every kind). Without them the
number of path searches is bounded only by the file's size: an Authenticode
SignedData holds one signer (CMS-017) and a signer one timestamp (TSA-004),
but nothing counts the nested signatures on the primary. Each search may
still spend its own limits: 100 signature checks, 200,000 issuers tried,
250,000 name-constraint subtrees and 100,000 policy steps. An RDP signature
stays at 64 signers (CMS-010).

Measured on 2026-12-22 with a product build (no differential beside the
search) on a shared 2.8 GHz VM, one core a run: the "before" columns at
d92841e (the head of PR #328), the "after" column at d92841e with the change
of LIMIT-T036 (PR #329) applied. Other work ran on the machine, and the same
run varied by up to a factor of two. Each file is a PE of signatures, each
with a countersignature (two searches); but for the three files of ordinary
signatures, each signature is built to spend one of a search's limits.
"Roomy" is the budget with every counter out of reach. The files and the
runner were scratch and are not kept.

| File | Today's budget, before LIMIT-T036 | Roomy, before LIMIT-T036 | After LIMIT-T036 |
|---|---|---|---|
| 1 signature spending the 200,000 calls of each search, 49 certificates (9 KB) | verifies, 12.6 s | 8.4 to 14.2 s | 0.03 to 0.06 s |
| the same with 256 certificates (39 KB) | verifies, 51 s | not run | 0.03 s |
| 5 such signatures (40 KB) | verifies, 58 s; 100 s with 121 roots | not run | today's budget: verifies, 0.2 to 0.3 s, with 121 roots too |
| 32 such signatures (251 KB) | refused at the sixth (`certificates`), 60 s | 399 s | roomy: 1 to 2 s; today's budget: refused, 0.2 s |
| 256 such signatures (2 MB) | refused | not run | roomy: 13 s |
| 256 signatures spending the 100 signature checks, P-256 (6 MB) | refused (`certificates`), 0.2 s | 20 s | roomy: 21 s |
| the same, P-384 (7 MB) | refused (`certificates`), 0.5 s | 70 s | not run |
| 256 signatures spending the 250,000 name-constraint subtrees, short names (4 MB) | refused (`reports`), 1.5 s | 11 s | roomy: 13 s |
| the same over 85 names of 250 octets, 33 paths (20 MB) | refused (`crypto_operations`), 3 to 5 s | 213 s | roomy: 230 s |
| 256 signatures spending the 100,000 policy steps (2 MB) | refused (`reports`), 0.3 s | 2.3 s | roomy: 3.4 s |
| 1,024 ordinary signatures (1.7 MB) | refused (`reports`), 0.1 s | 2.0 s, 46 MB | roomy: 2.7 s, 46 MB |
| 16,001 ordinary signatures (27 MB) | not run | 35 s, 662 MB | not run |
| 80,200 ordinary signatures (134 MB) | not run | 171 s, 3.3 GB | not run |

The row of long names was run before LIMIT-T036 was whole.

What the figures show:

- **The budget did not hold a file to seconds.** A file of 40 KB took 58 s,
  and 100 s with the system's roots, because nothing counted the work of
  item 4 of [What the budget hides](#what-the-budget-hides). With LIMIT-T036 the files the budget
  admits here take a third of a second, and those it refuses are refused
  within five.
- **Without a total, time grows with the signatures in the file.** After
  LIMIT-T036 a signature built to spend a limit costs, by the limit it
  spends: 0.01 s (policy steps), 0.05 s (path-build calls, or short names
  against many subtrees), 0.08 s (P-256 signature checks), 0.3 s (P-384
  signature checks, measured before LIMIT-T036) and 0.9 s (long names
  against many subtrees). Such a signature takes 8 KB to 78 KB of the file,
  so a file of the costliest kinds takes about 10 s for each MiB, and one at
  the command line's 128 MiB ceiling 20 to 25 minutes. Extrapolated from the
  256-signature runs; no file built to spend a limit was run near the
  ceiling.
- **Without a total, memory grows with the signatures too.** Every
  signature's report is kept until the result is written, with each
  certificate it carries, so the 1,024 to 80,200 ordinary signatures took
  about 25 times the file's size, 41 to 45 KB a signature.

OpenSSL and Bouncy Castle have the same shape (a chain, or a path build,
for each signer, and no count of signers): their callers hand them one
signature, and a caller that reads nested signatures (osslsigncode) counts
none. So the owner chose, on the figures of the first two columns
(2026-12-22), to keep one count as rssig's own where no reference has one:
**64 reports for a file**, today's `reports`, of which a signature takes
one and its timestamp another. What that leaves, on these figures:

- **Time.** A report is one search, but for an RDP signer, whose search is
  made again for each of up to three usages (`USAGES`, `engine/src/rdp.rs`),
  so 64 reports are at most 64 searches, or 192 for an RDP signature of 64
  signers. At up to about 0.9 s a search (long names against many subtrees;
  the other kinds less) that is about a minute: a package of 60 such
  signatures takes 52 s, and 63 s on a busier machine, without CRL signers of
  their own ([what they add](#order-of-work)) (`ConstraintSearches`
  of `bundle_report_figures`, 2026-12-23). An RDP
  signature built the same way would take about three minutes, which was not
  run. That is about what the budget admitted before LIMIT-T036 (58 to
  100 s) and far above what it admits with LIMIT-T036 in, which is under
  five seconds here: of the files in the table, the budget refused those of
  path-build calls, of signature checks and of long names by another
  counter (`certificates`, `crypto_operations`) before 64 reports, and
  `path_searches` held an RDP signature to 64 searches.
- **Memory.** 64 reports, each with every certificate its SignedData
  carries (an RDP signature's signers share one list, LIMIT-T037). The
  counts of certificates and of bytes go, so what a report
  holds is bounded by the file's size, not by a count. What a path search
  keeps while it runs grows with its candidates: each as read; the
  purposes of each extKeyUsage that lacks the search's usage, in the octets
  the certificate spends on them (LIMIT-T036); and the prepared form of each
  distinct name, which was the largest: 13.9 times the candidates' octets
  for names of thousands of short RDNs, until LIMIT-T018 wrote it as one run
  of octets, no longer than the name for these (LIMIT-T042). LIMIT-T048 keeps
  it, and the octets of each name, to the verification's end: at most three
  times the octets of the distinct names. What a verification keeps to its end
  grows with its certificates and CRLs, decoded and reported: since LIMIT-T049 and
  LIMIT-T056, what one holds for its signatures, certificates and CRLs is
  at most 40 times the octets of the file and its roots, 50 times those of
  its store's CRLs, and 24 MiB, a package's signature counted as it expands ([the bound](../verification-budgets.md#what-a-verification-holds-and-takes)), where it held 107
  and 88 times. That is 878 MB for 64
  signatures with six CAs each (28 MB), and 4,155 MB for 46 to 62 s (46.0 s at a load average of about
  3.5, 61.5 s at 1 to 2.5, and 47.7 s in LIMIT-T056's scope check) for a file of
  127 MiB of 2,050 certificates of 64 KB no signature uses, filled with the costliest names
  found (`Pairs`), which today `cms_bytes`,
  `certificates`, `decoded_bytes` and `hash_bytes` each refuse. With only the 64
  reports left, the command line's limit of 128 MiB on its input is all that
  caps that file, and the library has none: whether it may stay so is a
  question for the owner, which this task puts. One CRL is not in that bound,
  one whose issuingDistributionPoint lists so many names that they fill it:
  reading it takes about 100 times its octets, today too (LIMIT-T054). What reading the file's own structure holds is not in it either; it is each
  format's own ([parser-bounds.md](../parser-bounds.md#what-reading-a-structure-holds)). A name inside a
  certificate's extension has no limit of length, as its issuer and subject have, but
  a file filled with such names holds about 9 times its octets at 127 MiB (an MSI that verifies for integrity only, 1,145 MB; a PE of 48 MiB about 7 times), and one filled with one
  RDN about 16 times (an MSI of 127 MiB, 2,073 MB), unless TSA-006 compares the name: a directoryName of a TSA's subjectAltName is decoded whole to be compared with a token's
  `tsa` field, whether it matches or not. An MSI of 127 MiB with one of an RDN of two attributes out of order and then RDNs of one-letter CNs holds 4,669 MB, 36.8 times the file, once `cms_bytes`, which holds such a token to 32 MiB,
  goes: the most memory found, within the bound's 5,104 MB. A PE of 127 MiB whose next name matches, so that it verifies, holds 4,448 MB, 35.0 times, and so does one that fails for its name;
  one whose long name is itself the match verifies and holds about 19 times, 21 in an MSI (the rows (l) of `held_memory_figures`, release build, 2026-12-24). LIMIT-T068 is to bound what such a
  name holds ([its two ways](limit-t068.md#two-ways)): the question to the owner names it, and this task does not wait for it.
  What signatures that fail hold is in it since LIMIT-T053
  ([its bound](../verification-budgets.md#what-a-verification-whose-signatures-fail-holds)).
- **Signatures `any` sets aside whole.** The certificates of one that holds
  several SignerInfos are decoded, though none is reported, and with
  `certificates` and `cms_bytes` gone only the file's size bounds them. They are
  dropped before the next signature is read, so what a verification adds to the file
  follows the largest single nested signature: 13.6 times its octets for 32 MB of certificates of two names of
  1 MiB, the longest read, and at most 31 times for one certificate, 62 MB for the largest such
  (`LongNames` of `set_aside_figures`, LIMIT-T056); a package also holds its expanded
  signature part, 35 MB in all, 32 times, for one of 1.1 MB. They take about 0.13 s for each
  MB. The same certificates in a signature that verifies take more of both, and are within the
  bound above. A signature set aside so adds nothing to the question of the file of
  127 MiB above.
- **How the peaks are counted.** `bundle_report_figures` and `set_aside_figures` count the
  peak from the start of the verification, so they give what it adds to the file it holds;
  the peaks LIMIT-T050 measured (7.9 GB in APPX-014) include
  building the file, 9 to 118 MB.
  `bundle_report_figures` still builds it in the process that verifies it, so what building
  freed can hide some of what the verification takes; `set_aside_figures` does not.
  Since TEST-T062 only `Payload` and `Xml`, which `decoded_bytes` refuses today, keep LIMIT-T050's 3 GiB, 10 s and 320 MiB of JSON:
  this task states their bound.

LIMIT-T030 then changes what one search may spend.

## The design

1. **No total of work.** Twelve of the budget's thirteen counters go. One
   stays, as a count of a structure and rssig's own, since no reference
   reads a file of many signatures: 64 reports for a file, a signature's
   and a timestamp's each one (`reports`; the owner, 2026-12-22, on
   [the measured cost](#what-the-removal-costs)). Past it the file is still
   `resource_limit_exceeded`. Otherwise a file is bounded by its size (the
   caller's, or LIMIT-005 for the command line) and by the limits of each
   structure below.
2. **One path search** keeps limits of its own. There are two ways to build
   a path. OpenSSL chooses one issuer at each step and checks the chain it
   built once, so its work needs no count and it can miss a path that
   exists. Bouncy Castle, webpki and rssig search, going back to the next
   candidate when one fails, and such a search needs a count. A cap on one
   structure (a policy tree, a pair of certificates) moves to either kind of
   builder; a bound on a whole search moves only between searches. So the
   policy tree's node cap, which PATH-029 follows, is OpenSSL's, and the
   search's reference is Bouncy Castle (nodes visited). OpenSSL has no bound
   on a search, since it makes none: its figures for one chain may sit
   beside a search's count but cannot take its place. The owner keeps the
   search ("ok keep backtrack for now", 2026-12-16) and, for its figures,
   chose Bouncy Castle's 262,144 nodes in place of the 200,000 issuers, the
   other limits staying (LIMIT-T030).
3. **Nested signatures** are read where osslsigncode and jsign read them: on
   the primary signature. Microsoft's flat index of "secondary signatures"
   fits that reading but does not state it. LIMIT-T031.
4. **`parse`** is bounded as verification is. LIMIT-T032.
5. **CRL retrieval** keeps limits a source needs. The retained count and
   bytes are the store's size, which neither reference caps. CRL-T141
   decides which stay and whether a reference's figure (OpenSSL's 32 MiB a
   CRL, Bouncy Castle's 15 s a read) can be taken:
   [the recommendation](#the-command-line-limit-t033-and-retrieval-crl-t141)
   says what each would need.
6. **The command line's limits** have no reference. They are caps on what the
   command reads and writes, not a count that work is charged to.
   LIMIT-T033 puts to the owner which stay.
7. **Figures of one structure that are no reference's** (the path length,
   for which the owner chose five, 64 SignerInfos, 16,384 children of an element, an opaque certificate
   choice, a path certificate's and a CRL's values of 65,534 octets, a CRL of
   2^32 − 2) are LIMIT-T035's: each of the rest is put to the owner and
   either takes a reference's figure or stays as a stated departure.

## Order of work

Each step is one task and one PR, with each verdict it
moves in `verdict_moves`. A step after 5 waits only for the tasks its entry names.

| Step | Task | Moves verdicts |
|---|---|---|
| 1 | LIMIT-T028: hash a file once per digest algorithm (done) | no |
| 2 | CRL-T140: list each CRL the store holds, a retrieved one included, once per result, by digest and header (done, CRL-065) | accepts more: a file refused by `report_bytes` before verifies |
| 3 | LIMIT-T029: read the roots and CRLs once per verification (done) | no |
| 4 | APPX-T013: count a bundle's members against the bundle's expansion cap (done) | rejects more, once the budget is gone: until then `decoded_bytes` refuses such a bundle first |
| 4a | LIMIT-T036: read each candidate once per path search, and work at a step only on the issuers it tries (done) | no |
| 4b | LIMIT-T037: hold an RDP signature's certificate lists once for all its signers (done) | no |
| 4c | LIMIT-T039: share one report of a signer's certificate among an RDP signature's signers (done) | no |
| 4d | LIMIT-T038: check a CRL's signature under an issuer key once per verification (done) | no |
| 4e | LIMIT-T041: find a certificate's serial in a CRL without reading every entry for each offered path (done) | no |
| 4f | LIMIT-T044: read a CRL whole once per verification, not again for each path search's result (done) | no |
| 4g | LIMIT-T045: bound the CRL entries and extensions one failure's details hold (done) | accepts more: a file `report_bytes` refused for such an error verifies |
| 4h | LIMIT-T046: read a CRL's issuingDistributionPoint once per verification, and compare two CRLs' bytes once (done) | no |
| 4i | LIMIT-T018: read a certificate's distribution points once per verification, and match no more than 16 issuer-relative ones (done; the owner chose OpenSSL's cap on 2026-12-22) | rejects more: a certificate of more than 16 nameRelativeToCRLIssuer points fails its revocation check where a CRL with an issuingDistributionPoint is judged for it |
| 4j | LIMIT-T048: prepare a path certificate's names once for a verification (done) | no |
| 4k | LIMIT-T050: bound what is reported of an MSIX/AppX file's compressed signatures, a bundle's together (done) | rejects more: a bundle whose signature parts, its packages' included, expand to more than 4 MiB together (APPX-014) |
| 4l | LIMIT-T049: keep what a verification decodes and reports in lists with the room they need, and one report of each certificate (done) | no |
| 4m | LIMIT-T053: keep what a set-aside failure holds of its certificates in fewer octets (done, before step 4 of the redesigned result) | accepts more: a file that verifies under `--signatures any` and was refused only because a set-aside failure's certificates made its result too large (LIMIT-007; approved with the redesign, [limit-t043.md](limit-t043.md#rssig-accepts-more-in-one-way)). A later file of the same command can then be refused for `total_report_bytes` |
| 4n | LIMIT-T052: charge a report for each nested signature set aside whole, one that does not parse or holds several SignerInfos (done) | rejects more: a file with such a signature and a PKCS#9 countersignature, whose signatures and timestamps are more than 64 together |
| 4o | LIMIT-T056: refuse a certificate whose issuer or subject is over 1 MiB, or of more than 16,384 fields, so that no file's signatures, certificates and CRLs hold more than the bound (done) | rejects more: a file whose signature or timestamp token carries such a certificate (PATH-041) |
| 4p | LIMIT-T058: bound what the namespaces and attributes of a package's or WSF's XML cost to read (done). LIMIT-T027 does not wait for LIMIT-T059 (an MSI's directory) or LIMIT-T060 (the formats not measured): a file has one directory, and no counter holds its cost down today | rejects more (APPX-015, WSH-010) |
| 4q | LIMIT-T061: judge a certificate's extensions without holding a list of their names, points, subtrees or mappings (done). Before step 5, as a signer certificate is judged before the path builder refuses one over its size, and only the budget's counters of octets bound how large it can be | no |
| 4r | TEST-T062: fit the rows of the figure tests to the 1 MiB a certificate's name may take (done). No figure this document measured for itself came from a row that PATH-041 or APPX-014 refuses | no |
| 5 | LIMIT-T027: remove the budget's counters of work, keeping the count of 64 reports (decided) | accepts more |
| 6 | LIMIT-T030: one path search's limits (decided: 262,144 nodes, the rest kept) | accepts more |
| 7 | LIMIT-T031: nested signatures one level deep (decided) | rejects more |
| 8 | LIMIT-T032: `parse` bounded as verification is (owner decision) | either way |
| 9 | CRL-T141: retrieval limits (owner decision) | either way |
| 10 | LIMIT-T033: the command line's limits (owner decision) | either way |
| 11 | LIMIT-T035: figures of one structure that are no reference's (owner decision; the path length is decided: five) | either way |
| 12 | LIMIT-T034: format caps against Microsoft's documentation, then osslsigncode, jsign and relic | no |

**A condition of step 5, before `decoded_bytes` goes** (LIMIT-T058): what the
XML of a bundle's members may cost together is bounded, or judged acceptable. LIMIT-T058
bounds one reading of one document, not their sum. A bundle and its members may declare
256 MiB, all of it XML, and a member's manifest is read twice: about 205 s by the bound,
59 to 80 s by the costliest text measured ([the figures](../parser-bounds.md#what-reading-xml-costs)).
POLICY-T004 could make it five readings, 512 s; APPX-T015 makes it one, 102 s.

Steps 1 to 4f come first because the budget is the only bound on what they
fix, and LIMIT-T072 and LIMIT-T074 do too. What step 5 still costs after them is in
[What the removal costs](#what-the-removal-costs).

**What LIMIT-012 leaves to step 5.** Its count of 1,024 shows once `crypto_operations` goes, so step 5:

- pins 64 CRLs under 17 keys as refused by `crl_signature_checks` (`sixty_four_crls_under_17_keys_are_refused`), and writes that value's migration note in `docs/library.md`, as `crl_signers` has;
- says there that with a CRL source the refusal replaces a revocation found before it, which a `Budget` counter's does not (`the_count_of_crl_signature_checks_is_the_result_over_a_revocation`);
- keeps each CRL signer's search its own limits (LIMIT-011), so one path search can cost nine searches' limits. By arithmetic that is 5.8 s: 1,924 signature checks at 1.2 ms, 2,250,000 subtrees at 1.4 µs (a file spending these: 3.6 to 6.1 s, scratch), 25 ms of path-build calls and 7 ms of policy steps a search, plus 0.4 s a signature. 64 searches take about 400 s, and an RDP signature's 192 about 1,100 s;
- states the bound, measures both files, and shows the owner the measured times before it merges: an item of `owner_answers`, `not answered` until then;
- lists among its verdict moves, with a test each, files only `crypto_operations` refuses, under `all` and `any`: a PE signature and an RDP signer whose 8 CRL signers' searches make 100 checks each, with CRLs enough to pass 1,024 checks.

A step that accepts more is asked first (AGENTS.md, "Ask the owner first"). The
owner's answer of 2026-12-16, "some existing limitation/crl decision flip is
acceptable if that make things easier for the future", covers steps 2 and 5
and is quoted in their entries; step 5 put its measured cost to the owner
on 2026-12-22, who kept the count of 64 reports. Steps 8, 9, 10 and 11 have options to choose
between and are put to the owner when taken. The owner answered steps 6
and 7 and the path length of step 11 on 2026-12-16, and kept today's
behavior for the key identifier of PATH-T068, which is no step.

## What LIMIT-T027 changes

LIMIT-003 and LIMIT-001 pin acceptance and are Observed. Removing the budget
accepts files refused today, so it is asked first (AGENTS.md, "Ask the owner first"; the owner answered on 2026-12-16 ("some existing limitation/crl
decision flip is acceptable", "ok go")).

- LIMIT-003's rule keeps one count, 64 reports, and loses the rest. Of its
  ten cases at an allowance, the files of 64 reports, 64 CMS objects, 256
  certificate choices and 4,096 report slots still verify, and the 65th
  report is still refused, also in integrity-only mode. A file one past
  another allowance (the 65th CMS object, the 257th certificate choice, the
  report past 4,096 slots) verifies unless it also holds a 65th report. The
  bundle of 64 members holds 65, its own and one a member, so it stays
  refused, as `reports` (`the_containers_fixture_verifies_below_its_budget`).
- LIMIT-001 keeps one search's own limits and loses the verification's
  counters; a signature of 33 RDP signers, two searches each, verifies.
- LIMIT-010 keeps its rule, since stopping saves a search, and loses the
  argument that a search is one of 64.
- LIMIT-005 no longer ties the 128 MiB ceiling to a reservation, and
  LIMIT-009 has no budget to exempt detection from.
- LIMIT-006's store of 4,096 roots verifies signed files (LIMIT-T025).
- `resource_limit_exceeded` stays for the 65th report (stage `cms`), for the
  command line (stage `input`) and for retrieval (stage `revocation`).
- POLICY-001 and POLICY-004 each have a case on the file of 65 reports (a
  resource limit stays fatal under `--signatures any`; a fatal error lists
  no outcome). Both stay, since the 65th report is still refused; the
  [glossary](../glossary.md)'s "fatal error" names an exhausted budget and
  is reworded to the count.
- LIMIT-001's Sources say neither reference bounds chain building by
  counts; Bouncy Castle counts nodes, and the entry says so.
- APPX-T013's bound becomes reachable: a bundle whose packages take the
  declared total past 256 MiB fails `invalid_appx` at `appx`, where
  `decoded_bytes` refused it first. The test
  `a_bundle_expands_to_at_most_256_mib_with_its_packages`
  (`engine/src/verify/appx.rs`) loses its assertion on the default budget,
  and [appx.md](../appx.md#bundles) the sentence that no case pins the bound
  for that reason. A case can pin it then, on a small fixture: the check
  reads only a package's directory, so a signed bundle whose package declares
  its size without holding it reaches it (a reviewer of PR #328 built one of
  about 6 KB with the fixture generator).
  `a_bundle_and_its_packages_share_one_expansion_cap` shows that the refused
  package was not verified by the budget's `containers` and `cms_objects`
  counts alone, so it needs other evidence of that before the counters go.
- The budget sentences of CMS-019, TSA-005 and PATH-013 (PR #392) are
  corrected here ([the budget effect](#the-budget-effect)). What TSA-005's and
  PATH-013's rules spare goes with the counters; CMS-019's can still spare a
  timestamp's report.

## The budget effect

Under `--signatures any`, a rule that rejects a signature sooner can spare
work that a budget counter (LIMIT-003) would have refused, so that a file
which fails without the rule with `resource_limit_exceeded` verifies on
another signature.

The owner has allowed this effect one rule at a time:

- CMS-019, 2026-12-16 (PR #302): "1 A", keep the effect and record it.
- TSA-005, 2026-12-24 (PR #393): "Allow it for this rule (Recommended)",
  chosen over allowing it for every rule that only rejects more
  ([TSA-005](../tsa.md#tsa-005-tstinfo-must-follow-the-rfc-3161-profile-exactly)).
- PATH-T016, 2026-12-24 (PR #392's description): "Allow it now
  (Recommended)", for that rule only. The replies before it, "citation please"
  and "another worker is removing the total limit. consider that and
  coordinate with it", chose nothing.

There is no standing permission. A task that meets the effect, before this one
merges or after it, either asks the owner for its own rule, with the
owner-question skill (AGENTS.md, "Ask the owner first"), or judges its rule
after the work the rule would spare, so that nothing new is accepted.

After this task, one count is left: the 64 reports. It can still be spared, by
a rule judged before a timestamp's report is counted. A signature's own report
is counted whatever rejects it: `verify_signer` counts it before its own
checks, and a signature that `any` sets aside earlier (a SignedData that does
not parse or holds several SignerInfos, or whose content check fails) is
counted where it is set aside (`failed_whole` and `verify_signature`,
`engine/src/verify/authenticode.rs`). A timestamp's is counted later, after
the signature's own signature check: in `verify_timestamp`
(`engine/src/verify/timestamp.rs`), for an RFC 3161 token and for a
countersignature, before that signer is verified.

It can also be spared below a nested signature: `failed_whole` reads nothing
nested in one set aside whole, and `unread_nested` returns none when the
unsigned attributes cannot be read. So a new rule in `SignedData::parse`, or
one that makes those attributes unreadable, spares every report below that
signature, and the nesting limit too (run for depth nine, set aside whole, on
2026-12-23, LIMIT-T056).
LIMIT-T031 ends this for the count, since nothing below a nested signature is
counted then. It does not end it for nesting: a signature that option B would
fail the file for stays unseen below such a signature (LIMIT-T031's entry).

This is about the budget's counters. This task does not remove CRL retrieval's
own allowances (LIMIT-002, CRL-039). Whether an early rejection can spare one
of those is CRL-T141's to check.

## Choices

LIMIT-T032, LIMIT-T033, LIMIT-T035's figures other than the path length and
CRL-T141 are the owner's still:
the session that takes each puts it with the `owner-question` skill, and
what is written here is its starting point. LIMIT-T031 rejects more and
accepts nothing new, so it was the agent's to decide (AGENTS.md, "Ask the owner first"); the owner confirmed its recommended option.

Answered by the owner on 2026-12-16, in the Claude conversation: one path
search, C; choosing an issuer, A; nested signatures, B; the path length,
five counted as today. Each section below says so.

### One path search (LIMIT-T030)

Decided: C (owner, 2026-12-16).

The owner keeps the backtracking search (2026-12-16), so building one chain
as OpenSSL does is not among the options.

| Option | For | Against |
|---|---|---|
| A. Keep webpki's three counts | no change; the test-only comparison with webpki stays exact | webpki is not one of the two references; the figures are Go's and mozilla::pkix's |
| B. Bouncy Castle's node count (262,144) in place of the 200,000 issuers, OpenSSL's 2^20 for each pair of certificates in place of the 250,000 subtrees, and no count of signature checks | every figure is a reference's | OpenSSL's bound is on one pair of certificates and does not bound a search: over the candidate paths of one it allows at least a hundred paths times some twenty pairs times 2^20, thousands of times today's 250,000, and more without the 100 signature checks that bound the paths today; without the 100 signature checks one search may verify far more signatures; the comparison with webpki must predict webpki's own stops |
| C. Bouncy Castle's node count in place of the 200,000 issuers; the 100 signature checks and the 250,000 subtrees stay as the search's own | the count of the same kind takes a reference's figure, and the two bounds a backtracking search needs stay | two figures with no reference in OpenSSL or Bouncy Castle |

Recommended: C. Bouncy Castle validates every candidate path in full, so its
node count alone lets one search run far more signature checks, and OpenSSL
bounds name constraints for one pair of certificates, which bounds no
search.
PATH-029's 100,000 policy steps of one search stay for the same reason: they
bound what the tree's node cap does not, a certificate with many policies
against a wide level and a search that offers many candidate paths
(`MAX_POLICY_VISITS`, `engine/src/trust/policy.rs`). Neither reference has
them, and LIMIT-T030 records them as a departure.

### Choosing an issuer (PATH-T068)

Decided: A (owner, 2026-12-16, "1 A"), against the recommendation below;
PATH-039 records it.

The owner asked whether moving to OpenSSL's one chain would be too
aggressive, and liked a middle option: keep the search and use a candidate
issuer's key identifier in choosing it, which OpenSSL does. Part of what
OpenSSL does is how rssig searches already: at each step the configured
roots are tried before the file's certificates. The key identifier is not.
rssig takes any certificate of the issuer's name as a candidate; PATH-039
requires the identifiers to be present on a complete path and compares
none. PATH-T068, open since PATH-T032, already asks what an
authorityKeyIdentifier must say of its issuer
([path-t068.md](path-t068.md)); this is the key identifier's part of its
first question, and the owner's interest makes that part the owner's. The references disagree:

- OpenSSL takes an issuer only if `X509_check_akid` passes
  (`ossl_x509_likely_issued`, `crypto/x509/v3_purp.c:1287`, called at
  `:1319`): the certificate's authorityKeyIdentifier key identifier equals
  the issuer's subjectKeyIdentifier where both are present, and its issuer
  and serial fields match, before any signature is checked.
- Bouncy Castle matches by name alone, on purpose: its code that read the
  authorityKeyIdentifier is commented out with "RFC 4158: 3.5.12: explicitly
  disallows this - subject key identifier may be calculated differently"
  (`prov/src/main/java/org/bouncycastle/jce/provider/CertPathValidatorUtilities.java:1271`).

| Option | For | Against |
|---|---|---|
| A. Leave it: name alone, as Bouncy Castle | no change; the reference that searches as rssig does | a file with several CA certificates of one name builds on each |
| B. Take a candidate only if its identifier matches, as OpenSSL | a certificate of the right name and another key is skipped at once | rejects more: a path whose certificate names another identifier than its issuer carries verifies today when the signature does, and would fail; departs from Bouncy Castle; at a search's limits it moves verdicts both ways, as C does |
| C. Try the candidates whose identifier matches first, and the others after | every path rssig can build today can still be built; the likely issuer is tried first | departs from OpenSSL, which refuses a candidate that does not match; the order of work differs from webpki's, which the test-only comparison must predict; where several paths verify, another may be the one accepted and reported; at a search's limits it moves verdicts both ways |

Recommended: C. Away from a search's limits it accepts what rssig accepts
today. At them the order decides: a file refused today because decoys of
another key spent the 100 signature checks may verify, and a file that
verifies today through a certificate tried early may be refused when decoys
that copy the identifier are tried before it. So it moves verdicts both
ways there and is asked. None of the three bounds a hostile file, so a
search's limits stay and [what the removal costs](#what-the-removal-costs)
does not change. The rest of PATH-T068 (the serial and issuer fields of its
first question, unpaired fields, a self-issued certificate taken as
self-signed) stays the agent's only where it can only refuse: on a
complete path that rssig's check has accepted. Applied earlier, while a
candidate is chosen, as OpenSSL applies them, or where PATH-039 judges
presence, before rssig's check, a refusal spares work that the candidates
of one search share (signature checks, policy steps), so a file refused
today at a search's limits may verify: that moves verdicts as B does and is
asked first.

### Nested signatures (LIMIT-T031)

Decided: B (owner, 2026-12-16).

| Option | For | Against |
|---|---|---|
| A. Keep depth eight | no change | a figure with no reference |
| B. Read the primary's nested signatures only; one inside a nested signature fails the file | where osslsigncode and jsign read; no figure to choose | files nested two to eight deep, which verify today, fail |
| C. As B, ignoring a deeper one | as the references do | a signature in the file is not checked |

Recommended: B. osslsigncode and jsign, the two tools read for this document
that write nested signatures, write them on the primary only, and a file
fails rather than passes with a signature unread. B moves LIMIT-004's three
cases (the file nested eight deep fails; the two refused for depth are
refused sooner, with another limit in `details`), POLICY-001's case that
keeps the nesting limit fatal under `--signatures any`, and the
[glossary](../glossary.md)'s "fatal error", which names the nesting limit.

### The command line (LIMIT-T033) and retrieval (CRL-T141)

The command line's caps have no reference. The question is which to keep as
the application's own (the bytes read and the report written) and which to
drop (the counts of files, roots and CRLs, once nothing is charged per
root). Recommended: keep the caps on bytes read and on the report written,
as the application's stated own. A count of roots or of CRLs does a second
job and goes only when that job is done another way. All three loaders drop
repeats with a linear search (`add_roots`, `from_system_roots` and
`add_crl`, `engine/src/trust/loading.rs`), so loading grows with the square
of what is loaded. The counts are checked after each root or CRL file, so
they keep what `add_roots` and `add_crl` search to about one file's worth;
without them a store grows to all 32 MiB of files. Neither bounds the
system listing, which is loaded before the check (LIMIT-T023). So each
count goes only once its loader drops repeats with a set, and the count of
CRLs only if CRL-T141 also drops the 64 a store retains, which the command
line's count must not pass
(`the_cli_never_supplies_more_than_the_engine_retains`).

LIMIT-002, the 64 retained CRLs, is Decided; neither reference caps a
store, and CRL-T141 asks whether the count stays once a store's size no
longer multiplies a verification's work. Recommended: drop the retained
count once LIMIT-T029 and CRL-T140 have merged: LIMIT-012 bounds the CRL
signatures of one path search whatever the store holds. Without the count only the 32 MiB retrieval may add
would bound what it adds, about 200,000 CRLs of the smallest kind (167
octets among the fixtures). Keep the 32 MiB a store
retains, as rssig's own, since a fetched body is a source's and not the
caller's configuration and that cap is the engine's one bound on the memory
retrieval adds; and keep a source's own request and time limits. Bouncy Castle's 15 s is for one read, where rssig
has 5 s; Windows' 15 s is for one URL and 20 s for all of them, where rssig
has 30 s for a verification: none is a figure to copy as it stands.
OpenSSL's 32 MiB for one fetched CRL fits only if the bytes a store retains
and the bytes a source reads, both 32 MiB today, and the command line's
8 MiB for a supplied file rise with it, and only once a result no longer
holds a CRL in full (CRL-T140; LIMIT-007 keeps a result to 8 MiB);
otherwise 8 MiB stays, as rssig's own.

CRL-T141 also checks whether, under `--signatures any`, a rule that rejects a
signature before its path search can spare one of retrieval's allowances, so
that another signature passes where it failed.

### `parse` (LIMIT-T032) and the figures of one structure (LIMIT-T035)

`parse` verifies nothing, so its bounds decide only what is reported. Its
depth counts every CMS object, a timestamp token and a countersigner as well
as a nested signature, where LIMIT-004's counts nested signatures only.
Recommended for LIMIT-T032: the depth that reads what verification reads
(LIMIT-T031's nesting and, below it, a timestamp token and its
countersigner), and no count of objects, bytes or nodes, since with the
depth bounded an inspection of a file read whole is linear in it. Bouncy
Castle bounds the whole object it decodes at 64 constructed levels, counted
from its top; `parse`'s 97 levels count from each CMS object and include the
leaf, so the task states Bouncy Castle's bound in those units before it
takes it.

Recommended for LIMIT-T035: an opaque certificate choice takes what is left
of Bouncy Castle's 64 constructed levels where it sits (four below the top
of a SignedData, fewer inside a nested signature), stated in rssig's units,
in place of 33 levels of its own. For the path length (decided so by the
owner on 2026-12-16), Bouncy Castle's
figure of five in place of webpki's six, counted as rssig counts today,
every intermediate: it is the figure of the reference that searches as
rssig does, and so counted it rejects more (a path of six intermediates,
which verifies today, fails), where OpenSSL's 100 would accept more. Bouncy
Castle itself counts only the intermediates that are not self-issued
(`countIntermediates`); taking its count with its figure would also accept
paths that PATH-024 refuses today, those of seven or more intermediates of
which enough are self-issued, so that part accepts more; the owner did not
take it (2026-12-16). The 64 SignerInfos, the 16,384 children and an opaque choice's
16,384 elements have no figure in either reference: each stays as a stated departure unless a case shows a
real file refused, since raising one accepts more. For the sizes the
references' figure is OpenSSL's `INT_MAX` octets for one object (Bouncy
Castle's is the input's length): it is above the 65,534 octets of a value,
so taking it accepts more, and below a CRL's 2^32 − 2, so taking it there
rejects more; both stay webpki's unless the owner takes OpenSSL's.

## Effect on other tasks

| Task | Effect |
|---|---|
| LIMIT-T012, LIMIT-T022 | moot once nothing is charged; what remained of them, reading a root once, LIMIT-T029 did |
| LIMIT-T017 | moot: `crypto_operations` goes |
| LIMIT-T025 | settled: roots spend no slot |
| PATH-T059 | moot: nothing to charge name preparation to |
| LIMIT-T013 | may change: LIMIT-T030 decides what bounds one search and so what it keeps |
| LIMIT-T018 | done before it: relative points capped at OpenSSL's 16 in place of charging them |
| LIMIT-T011 | changes: no file reaches the stop "with one search left"; the case pins the search count another way |
| LIMIT-T026 | changes with LIMIT-T032 |
| LIMIT-T006, LIMIT-T008, LIMIT-T010 | may change with CRL-T141 |
| LIMIT-T023 | stays: it bounds the system listing, which today's counts do not. LIMIT-T033 keeps the counts of roots and CRLs until `add_roots` and `add_crl` drop repeats with a set as well, which LIMIT-T023's entry now asks for; the count of CRLs also waits for CRL-T141 |
| CRL-T002 | CRL-T140 changes the listing of the supplied set it builds on |
| PATH-T068 | its question of the key identifier is answered: not read (owner, 2026-12-16); the rest of the task is unchanged |
| APPX-T012 | changes: its fixture, the bundle of 64 members under one identity, is refused today by `containers`, and by `reports` once this task removes the other counters, unless APPX-T012 rejects the repeated identity first |
| ALG-T012 | unaffected: key sizes are not a budget; OpenSSL's figure is in the table above |
