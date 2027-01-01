# Timestamp token decisions

Numbered decisions that answer one question: **can this timestamp token be
trusted at all?** What an RFC 3161 token or PKCS#9 countersignature must
contain, bind and be signed by. Which instant certificates are then checked at
is a [validation-time decision](time.md); see
[which index](decisions.md#which-index). The entry format is defined in
[Decision indexes](decisions.md); the profile and its limits are explained in
[timestamp profile](timestamp-profile.md), and the history is in PR #42
(TSA-T001).

## Order

Entries are numbered from most to least important, in the tiers used by
[CRL decisions](crl.md#order); within a tier, Decided entries come before
Observed ones. A new entry takes the next free number.

1. **Fail-open:** a broken rule could let a timestamp vouch for a signature
   it does not cover, or accept a token outside the supported profile.
2. **Availability:** a broken rule would reject a valid timestamp.
3. **Result diagnostics:** the error code, stage or details a consumer
   matches; both outcomes reject.

## Index

| ID | Decision | Status | Pins |
|---|---|---|---|
| [TSA-001](#tsa-001-a-timestamp-must-bind-the-parents-exact-signature) | A timestamp must bind the parent's exact signature | Decided | acceptance |
| [TSA-002](#tsa-002-the-tsas-signature-must-verify) | The TSA's signature must verify | Decided | acceptance |
| [TSA-003](#tsa-003-the-tsa-certificate-needs-an-exclusive-timestamping-eku-critical-only-on-request) | The TSA certificate needs an exclusive timeStamping EKU, critical only on request | Decided | acceptance |
| [TSA-004](#tsa-004-a-signer-has-at-most-one-timestamp) | A signer has at most one timestamp | Decided | acceptance |
| [TSA-005](#tsa-005-tstinfo-must-follow-the-rfc-3161-profile-exactly) | TSTInfo must follow the RFC 3161 profile exactly | Decided | acceptance |
| [TSA-006](#tsa-006-a-tstinfo-tsa-name-must-name-the-tsa-certificate-and-extensions-are-rejected) | A TSTInfo tsa name must name the TSA certificate, and extensions are rejected | Decided | acceptance |
| [TSA-007](#tsa-007-a-well-formed-timestamp-within-the-profile-verifies) | A well-formed timestamp within the profile verifies | Decided | acceptance |
| [TSA-008](#tsa-008-a-tsa-name-mismatch-reports-the-name-and-the-certificate-after-the-token-verifies) | A tsa name mismatch reports the name and the certificate, after the token verifies | Observed | diagnostics |
| [TSA-009](#tsa-009-a-tsa-eku-failure-names-what-it-failed-exclusivity-first) | A TSA EKU failure names what it failed, exclusivity first | Observed | diagnostics |
| [TSA-010](#tsa-010-a-pkcs9-countersignature-needs-a-signingtime) | A PKCS#9 countersignature needs a signingTime | Observed | acceptance |
| [TSA-011](#tsa-011-an-rfc-3161-tokens-signer-signs-a-signing-certificate-that-names-it-first) | An RFC 3161 token's signer signs a signing certificate that names it first | Decided | acceptance |

## Tier 1: fail-open

### TSA-001: A timestamp must bind the parent's exact signature

An RFC 3161 token's messageImprint must be the digest of the parent signer's
exact signature bytes (`timestamp_imprint_mismatch` at `timestamp`), and a
PKCS#9 countersignature's message digest must match them
(`content_digest_mismatch` at `cms`). The binding is checked independently of
the image or content hashes, in every format.

- **Status:** Decided
- **Decided by:** Microsoft documents, for a countersignature; RFC 3161
  Appendix A, for a token; PR #42 (TSA-T001)
- **Pins:** acceptance
- **Sources:**
  - Microsoft, [*Windows Authenticode Portable Executable Signature
    Format*](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    v1.0 (March 21, 2008), "Authenticode Timestamp": the
    countersignature's Message Digest "is set to the hash value of the
    SignerInfo structure's encryptedDigest value."
  - Microsoft, [Time Stamping Authenticode
    Signatures](https://learn.microsoft.com/en-us/windows/win32/seccrypto/time-stamping-authenticode-signatures)
    (2026-07-16): "The object that is signed in the countersignature is the
    original signature (that is, the EncryptedDigest of the original
    SignerInfo)."
  - RFC 3161 Appendix A ([rfc3161.txt](rfc/rfc3161.txt)): "The value of
    messageImprint field within TimeStampToken shall be a hash of the value of
    signature field within SignerInfo".
  - RFC 5652 section 11.4: a countersignature's message-digest covers the
    signature value of the signerInfo it countersigns.

### TSA-002: The TSA's signature must verify

A token or countersignature whose TSA signature does not verify is
`invalid_timestamp` at `timestamp`. The signer's own signature is CMS-001.

- **Status:** Decided
- **Decided by:** written argument, PR #17 (the first TSA-signature case);
  extended to CertificateChoices tokens with their fixtures
- **Pins:** acceptance
- **Sources:**
  - RFC 5652 section 5.6 (signature verification) and RFC 3161 section 2.4.2.

### TSA-003: The TSA certificate needs an exclusive timeStamping EKU, critical only on request

In trusted verification the TSA certificate's ExtendedKeyUsage must be present
and contain only timeStamping (`invalid_eku` at `timestamp`), critical or not,
and a present KeyUsage must include digitalSignature (`invalid_key_usage`).
Under `--require-critical-tsa-eku` (`VerifyOptions::require_critical_tsa_eku`)
the ExtendedKeyUsage must also be critical, as RFC 3161 requires (the
critical-TSA-EKU policy). What a failure names is
[TSA-009](#tsa-009-a-tsa-eku-failure-names-what-it-failed-exclusivity-first).
This applies to RFC 3161 tokens and countersignatures alike; integrity-only
mode omits it explicitly, and the CLI refuses the flag beside
`--integrity-only`. An extKeyUsage that does not decode is PATH-013's, judged
first for an RFC 3161 token and a countersignature alike
([PATH-013](path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path)),
and so is a critical extension rssig does not process
([PATH-006](path.md#path-006-unknown-critical-extensions-are-rejected), whose
case of a TSA certificate with a critical SCT list and no extKeyUsage
reports the extension). A result reports whether the policy was in force
([POLICY-005](policy.md#policy-005-a-result-reports-whether-the-tsa-eku-had-to-be-critical)).

The default departs from RFC 3161 and from both references, which reject a
non-critical timeStamping EKU; the critical-TSA-EKU policy matches them. Until TSA-T008
rssig required the critical bit by default too.

- **Status:** Decided
- **Decided by:** written argument (RFC 3161), PR #42 (TSA-T001); the
  criticality requirement made opt-in, owner, PR #158 (TSA-T008, answered
  2026-12-02)
- **Pins:** acceptance
- **Sources:**
  - RFC 3161 section 2.3 ([rfc3161.txt](rfc/rfc3161.txt)): "The
    corresponding certificate MUST contain only one instance of the extended
    key usage field extension [...] with KeyPurposeID having value:
    id-kp-timeStamping. This extension MUST be critical." The default keeps
    the first sentence and departs from the second; the policy keeps
    both.
  - OpenSSL `crypto/x509/v3_purp.c:1149-1151` requires the extended key
    usage to be timeStamping alone and `:1153-1157` rejects it when it is not
    critical (`check_purpose_timestamp_sign`), applied to a TSA through
    `X509_PURPOSE_TIMESTAMP_SIGN` at `crypto/ts/ts_rsp_verify.c:211`. Bouncy
    Castle `pkix/src/main/java/org/bouncycastle/tsp/TSPUtil.java:181-184`
    rejects a non-critical ExtendedKeyUsage ("must have an ExtendedKeyUsage
    extension marked as critical") and `:188-191` one not solely
    timeStamping, called from `TimeStampToken.java:410`
    (`TimeStampToken.validate`). Both reject a non-critical one, which the
    default accepts, and both accept the ExtendedKeyUsage the policy accepts.
  - Microsoft, [*Windows Authenticode Portable Executable Signature
    Format*](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
    v1.0 (March 21, 2008), "Timestamp Processing": the TSA certificate
    "contains the following EKU: szOID_PKIX_KP_TIMESTAMP_SIGNING". That it
    contains no other is RFC 3161's rule for a token's signer. Holding a
    countersignature's to it too is rssig's choice, which rejects more: a key
    that may sign something else is no better evidence of time in the older form.
  - Microsoft documents no rule on the critical bit of a TSA certificate's
    EKU. Its own timestamp service issued TSA certificates whose EKU holds
    only timeStamping and is not critical: "Microsoft Time-Stamp Service", OU
    "Thales TSS ESN:897A-E356-1701", valid 2019-12-19 to 2021-03-17, issued by
    "Microsoft Time-Stamp PCA 2010". Windows accepts files timestamped with
    them (the owner, 2026-12-02). In Microsoft.Web.WebView2 1.0.4370.26, 27
    of the 34 signed files under `tools/wv2winrt/` carry timestamps from ten
    such certificates; before TSA-T008 each failed `invalid_eku` here. They
    now pass this entry. Their issuer's critical certificatePolicies, which
    failed them under PATH-006 until PATH-T031, has been processed since
    PATH-T039 (PATH-027).
  - Written argument for the default: the critical bit tells a verifier that
    does not process ExtendedKeyUsage to reject the certificate rather than
    ignore the restriction (RFC 5280 section 4.2). rssig processes it and
    still requires timeStamping alone, so a non-critical EKU restricts the
    key exactly as a critical one does here; rejecting it would reject
    timestamps Windows accepts and gain nothing for rssig's own decision.
  - KeyUsage: written choice, as the references differ and RFC 3161 has no rule.
    OpenSSL (`crypto/x509/v3_purp.c:1145-1147`) wants digitalSignature,
    nonRepudiation or both, and no other bit; Bouncy Castle's
    `TSPUtil.validateCertificate` (`TSPUtil.java:166-192`) reads no KeyUsage.
    RFC 5280 section 4.2.1.3 gives both bits for signatures on data, and
    section 4.2.1.12 lists for timeStamping "Key usage bits that may be
    consistent: digitalSignature and/or nonRepudiation". rssig asks
    what it asks of every signer (PATH-008), digitalSignature. So it accepts
    another bit beside it, which OpenSSL refuses as not consistent: that bit takes nothing from
    digitalSignature, and the ExtendedKeyUsage already keeps the key to
    timestamps. It refuses nonRepudiation alone, which the RFC lists and both accept: the
    stricter choice, kept the same for every signer.
- **Unit tests:** `a_key_usage_of_non_repudiation_alone_is_refused`
  (`engine/src/trust/tests/signer_key_usage.rs`).

### TSA-004: A signer has at most one timestamp

Multiple attribute values, two attributes with the same timestamp or
countersignature OID, an RFC 3161 token beside a countersignature in either
order, and the two RFC 3161 attribute aliases together are
`invalid_timestamp`. There is no selection rule. The CMS layer lets repeated
unsigned timestamp attributes through
([CMS-009](cms.md#cms-009-single-instance-attributes-occur-at-most-once-in-a-signerinfo));
this rule rejects them. The timestamps are counted before any is verified, so
a second one is never masked by the first one's own failure (an invalid EKU,
for example).

- **Status:** Decided
- **Decided by:** written choice, PR #42 (TSA-T001): failing closed instead of
  choosing a timestamp; repeated attributes of one timestamp OID, owner
  (delegated), PR #73 (CMS-T003)
- **Pins:** acceptance
- **Sources:**
  - Written argument: with more than one candidate time, any selection rule
    lets an attacker who can add an unsigned attribute pick the time used.
  - So rssig rejects what RFC 5652 section 11.4
    ([rfc5652.txt](rfc/rfc5652.txt)) permits: "A countersignature attribute can
    have multiple attribute values", and the unsigned attributes "may include
    multiple instances of the countersignature attribute." It does not say which
    time then counts.
- **Note:** the attributes counted are those among the unsigned ones. An
  RFC 3161 one among the signed ones is not read
  ([CMS-020](cms.md#cms-020-a-nested-signature-or-timestamp-among-the-signed-attributes-is-not-read)),
  and a countersignature there is rejected
  ([CMS-019](cms.md#cms-019-an-attribute-sits-only-in-the-set-rfc-5652-allows-it)).

### TSA-005: TSTInfo must follow the RFC 3161 profile exactly

Verification requires version 1, a policy that is a DER OID, canonical
nonnegative serial and nonce, GeneralizedTime with strict calendar, UTC and exact
fractional digits, optional fields in RFC order without duplicates or unknown
tags, accuracy millis and micros from 1 through 999 in order, and ordering
omitted or DER TRUE. Anything else is `invalid_timestamp` at `timestamp`.

A policy is a DER OID when its content octets are not empty, the last octet
ends an arc (no continuation bit) and no arc starts with a padding 0x80 octet
(X.690 8.19.2). It is read with `exact_oid` (`engine/src/oid.rs`; PATH-T044,
ALG-T007: the reader an extKeyUsage purpose and an `unsupported_algorithm` OID
use), whatever its length and however few its octets, and however large its
arcs up to 128 bits (for the first sub-identifier, which carries two arcs, the
whole of it: 80 more than the second arc when the first is 2). So `06 02 2a 03`
(1.2.3), an OID of 41 octets, one with an arc past `u32::MAX` and one whose
first sub-identifier takes two octets (`06 03 88 37 01`, 2.999.1) verify, and `06 03 2a 80 01` (the padded arc
const-oid read as 1.2.1) is `invalid_timestamp`, as is an arc past 128 bits,
which no report could write exactly (OpenSSL and Bouncy Castle accept it).
Inspection reads the policy the same way, as `parse` and
`SignedData::inspect` share the TSTInfo parser: `inspection.tst_info.policy` is
the dotted form, and a policy that is not such an OID fails the file as
`malformed_cms` at `cms`.

A PKCS#9 countersignature has no TSTInfo: its time is its signingTime, which
is read in the form RFC 5652 section 11.3 gives the year, a canonical UTCTime
before 2050 and a canonical GeneralizedTime without a fraction from 2050 on. A
GeneralizedTime of an earlier time, or with a fraction, is
`invalid_timestamp` at `timestamp`, whatever the validation time: the form is
judged before the time is compared with it
([TIME-004](time.md#time-004-a-timestamp-after-the-validation-time-is-rejected)).
A time before 1970 is not read in either form. The signature is set aside, as
any that fails on its own is, before the TSA's and its own certificate-path
work (the owner's second answer, below). Two things are outside this rule:

- the signingTime of any other signer (a publisher's, a nested signature's, an
  RFC 3161 token's) attests nothing to rssig, which never reads its value, so
  its form changes no verdict;
- `parse` decodes a countersignature's signingTime in either form, with its
  fraction, as it decodes other fields verification refuses.

The messageImprint's hashAlgorithm OID is read by
[CMS-016](cms.md#cms-016-every-oid-of-the-envelope-is-a-der-oid-read-as-it-was-written),
which owns the rule: a padded one (`06 03 2a 80 01`) is `invalid_timestamp` at
`timestamp`, and a valid one that names no digest (`2a 03`) is
`unsupported_algorithm` at `cms` with `details.oid` `1.2.3`.

- **Status:** Decided
- **Decided by:** written argument, PR #42 (TSA-T001); before it, such tokens
  were accepted. The policy rule: owner, PR #229 (TSA-T011), in the Claude
  conversation on 2026-12-09: read any policy that is a valid DER OID, `2a 03`
  included, with `exact_oid`, and reject a non-minimal one; the classes of OID
  this accepts that were rejected are those below. Before it the policy was
  read with const-oid, which accepted `2a 80 01` as 1.2.1 and refused every
  valid OID of fewer than three content octets (`2a 03`), of more than 39, with
  a first sub-identifier of 120 or more (2.40 and up, `88 37` for 2.999), and
  some with an arc past `u32::MAX` (it truncated others to a different arc).
  The form of a countersignature's signingTime: owner, PR #393 (TSA-T012), in
  the Claude conversation on 2026-12-23 ("Enforce the RFC (Recommended)");
  before it, a GeneralizedTime of any year, with or without a fraction,
  verified. That such a signature is set aside before its certificate-path
  work, which can accept a file main refused: owner, PR #393, on 2026-12-24
  ("Allow it for this rule (Recommended)"), as for CMS-019 (PR #302).
- **Pins:** acceptance
- **Sources:**
  - RFC 3161 section 2.4.2 (TSTInfo fields and accuracy bounds).
  - X.690 DER rules for canonical encodings; X.690 8.19.2 for the OID
    subidentifier encoding.
  - OpenSSL reads `policy_id` as an `ASN1_OBJECT` (`crypto/ts/ts_asn1.c:88`),
    and `ossl_c2i_ASN1_OBJECT` (`crypto/asn1/a_object.c:246`) rejects an OID
    with no content octets, a last octet with its continuation bit set
    (`:259`) or a subidentifier that starts with 0x80 (`:289`); it sets no
    limit on length or arcs. Bouncy Castle reads it with
    `ASN1ObjectIdentifier.getInstance` (`util/src/main/java/org/bouncycastle/asn1/tsp/TSTInfo.java:62`),
    whose `createPrimitive` (`core/src/main/java/org/bouncycastle/asn1/ASN1ObjectIdentifier.java:353`)
    throws unless `ASN1RelativeOID.isValidContents` (`ASN1RelativeOID.java:364-383`:
    non-empty, no subidentifier starting with 0x80, last octet ends an arc)
    holds, unless the property `org.bouncycastle.asn1.allow_wrong_oid_enc` is
    set, and limits the contents to 4096 octets (`ASN1ObjectIdentifier.java:34`, `:306`). The two agree
    with the rule here on what is a DER OID. The departures: rssig rejects an
    arc past 128 bits, which both accept, and accepts the OID of more than
    4096 octets that Bouncy Castle rejects.
  - RFC 5652 section 11.3 ([rfc5652.txt](rfc/rfc5652.txt)), of signingTime:
    "Dates between 1 January 1950 and 31 December 2049 (inclusive) MUST be
    encoded as UTCTime", and "GeneralizedTime values MUST NOT include
    fractional seconds."
  - Microsoft,
    [Constants for CryptEncodeObject and CryptDecodeObject](https://learn.microsoft.com/en-us/windows/win32/seccrypto/constants-for-cryptencodeobject-and-cryptdecodeobject)
    (updated 2024-02-15, read 2026-12-23), of `szOID_RSA_signingTime`: "For
    X509_ASN_ENCODING, UTC time encoded precise to seconds and using a
    two-digit year."
  - **rssig rejects more than both references here.** OpenSSL checks only the
    set, the instances and the values of a signingTime
    (`crypto/cms/cms_att.c:46`, `:213-243`) and never decodes it. Bouncy
    Castle reads it with `Time.getInstance`, which takes a UTCTime or a
    GeneralizedTime of any year (`cms/SignerInformation.java:715-731`). The
    encodings refused are ones the RFC forbids, and no real signed file read
    for this has one. Read on 2026-12-23, none committed: 245 signed PE files
    of Microsoft's packages on nuget.org and 26 of third-party ones. All 47
    PKCS#9 countersignatures of the 245, stamped 2009 to 2018, are UTCTime,
    and the rule moved no verdict (files and modes: `docs/tasks/tsa-t012.md`
    at commit `019386d`).
- **Unit tests:** `tst_info_policy_is_read_as_a_der_oid` in
  `engine/tests/parse_nested.rs` (the policy octets read, a padded or open arc,
  empty octets, a long-form length and another tag rejected, and the 128-bit
  boundary, a policy of 4097 octets read),
  `a_countersignature_time_has_the_form_rfc_5652_gives_its_year` in
  `engine/src/verify/timestamp.rs`,
  `a_forbidden_signing_time_sets_a_signature_aside_before_its_paths` in
  `engine/src/tests/cms_audit.rs`, and `the_first_subidentifier_as_a_whole_must_fit_128_bits` in
  `engine/src/oid.rs`.

### TSA-006: A TSTInfo tsa name must name the TSA certificate, and extensions are rejected

The optional `tsa` field must name the certificate whose signature verified
the token, not any other certificate the token or signature carries. TSTInfo
`extensions`, even noncritical ones, stay `invalid_timestamp` instead of being
ignored. Inspection keeps both fields' framed DER without authenticating or
interpreting it.

A directoryName matches that certificate's subject, or a directoryName in its
subjectAltName, by OpenSSL's name comparison (the comparison
[CRL-041](crl.md#crl-041-a-crls-issuer-name-matches-by-openssls-name-comparison)
defines for a CRL's issuer), not by encoded bytes: the field is the TSA's own
claim about itself, inside the content the TSA signed, so it authorizes
nothing, and RFC 3161 asks only that it "correspond to" a subject name, which
OpenSSL decides by the same comparison (`X509_NAME_cmp`); byte equality
would reject names OpenSSL accepts and gain nothing. ASCII case and ASCII
white space are folded and a non-ASCII letter's case and a non-ASCII space
(U+00A0, U+3000 and the like) are not, as in OpenSSL, so a name that differs
from the subject only there is a mismatch
(a case of a name that differs in a non-ASCII space is `invalid_timestamp`
with reason `tsa_name_mismatch`; CRL-T127).

Any other GeneralName matches a subjectAltName entry whose DER is the same (a
dNSName in another case does not match), as OpenSSL's `GENERAL_NAME_cmp`
compares them. The `tsa` field must decode as a GeneralName, and each
subjectAltName searched as GeneralNames: the decoder
[PATH-013](path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path)
applies to a path certificate's subjectAltName (one function,
`trust::subject_alt_name_decodes`), so integrity-only verification does not
accept a subjectAltName that trusted verification rejects. Every
subjectAltName is searched, and each decodes whole before any of its entries
compares, so a malformed entry after the matching one still fails. Both read a
UniversalString (UCS-4, [PATH-034](path.md#path-034-a-name-with-a-universalstring-is-read-as-ucs-4-text-and-written-as-it-was-read)),
so a directoryName matches one written as a UTF8String of the same text, and the
`tsa` field refuses a directoryName holding a BMPString or UTF8String value that is no Unicode
text, as OpenSSL refuses the TSTInfo and as the subjectAltName decoder does
([PATH-040](path.md#path-040-a-name-holding-a-bmpstring-or-utf8string-that-is-no-unicode-text-refuses-what-holds-it)). This
decoding is stricter than OpenSSL's in ways that only reject more, among them:
an x400Address must be DER at every depth; a dNSName, rfc822Name or URI must be
IA5; an ediPartyName's DirectoryString has no BMPString; an
OID (an otherName's type-id, a registeredID) has no arc of 2^128 or more
(PATH-033); and, in the subjectAltName alone, an RDN cannot repeat an attribute
(PATH-048). The unit tests pin these; the list is not exhaustive.

A name that matches nothing is `invalid_timestamp` at `timestamp`, reported as
[TSA-008](#tsa-008-a-tsa-name-mismatch-reports-the-name-and-the-certificate-after-the-token-verifies)
states. A field that is not exactly one GeneralName or whose GeneralName does
not decode as above, and a subjectAltName that has to be searched (the subject
did not match) and does not decode so, are `invalid_timestamp` too, even when
a later subjectAltName would match. The name is matched against the
certificate the token's own verification selected, before the TSA's path is
built, so integrity-only mode checks it too.

- **Status:** Decided
- **Decided by:** written choice, PR #42 (TSA-T001), which rejected both
  fields; the `tsa` rule, owner, PR #153 (2026-12-02, in the Claude
  conversation, TSA-T004, option B); owner, 2026-12-10 (Claude conversation,
  relayed by the parent session, PATH-T006, "1 A", PR #249): the `tsa` directoryName
  and the subject may write a name value as a UniversalString, which compares
  as text (PATH-034, CRL-041); owner, 2026-12-15 (Claude conversation,
  CRL-T127, "1 A", PR #293): the directoryName comparison folds ASCII only,
  as OpenSSL's does, where it folded Unicode case and white space before;
  owner, PR #319 (2026-12-16, Claude conversation, PATH-T057, "1 A"): a
  directoryName holding a value that is no Unicode text refuses the token
  (PATH-040), where it matched only a name of its own bytes; owner, PR #490
  (2026-12-25, Claude conversation, PATH-T069, "Refuse it (Recommended)"): so
  does a subjectAltName searched that has one, as PATH-013 refuses it;
  owner, PR #597 (2027-01-01, Claude conversation, PATH-T012, "Read it
  everywhere (Recommended)"): an x400Address is read in both; owner,
  PR #594 (2027-01-01, Claude conversation, PATH-T087, "Read certificate, CRL,
  token names (Recommended)"): an RDN of the `tsa` name may repeat an attribute;
  owner, PR #580 (2027-01-01, in the Claude conversation, "Merge, then ALG-T018
  (Recommended)"): a name's OID may be any DER OID (PATH-033), where one that
  const-oid refuses failed the token;
  owner, PR #606 (2027-01-02, Claude conversation, TSA-T006, "Read any number
  (Recommended)"): a subjectAltName is searched however many names it has, as
  OpenSSL does, where more than 16,384 failed the token; owner,
  PR #596 (2027-01-01, Claude conversation, PATH-T050, "Shared RDNs and
  extensions"): a subjectAltName searched may write a UniversalString too, and
  ("Read all three") a `tsa` field that is an ediPartyName
- **Pins:** acceptance
- **Sources:**
  - RFC 3161 section 2.4.2 ([rfc/rfc3161.txt](rfc/rfc3161.txt), lines
    575-578): "The purpose of the tsa field is to give a hint in identifying
    the name of the TSA. If present, it MUST correspond to one of the subject
    names included in the certificate that is to be used to verify the
    token."
  - OpenSSL `crypto/ts/ts_rsp_verify.c:364-368` (`int_ts_RESP_verify_token`
    under `TS_VFY_SIGNER`, which `TS_VFY_ALL_IMPRINT` and `TS_VFY_ALL_DATA`
    include, `include/openssl/ts.h:391-404`) fails a token whose `tsa` does
    not match the signer with `TS_R_TSA_NAME_MISMATCH`, after the signature
    verifies (`:341-343`); `ts_check_signer_name` (`:567-591`) accepts a
    directoryName equal to the signer's subject by `X509_NAME_cmp`, otherwise
    looks for the GeneralName in every subjectAltName extension through
    `ts_find_name` (`:594-602`) and `GENERAL_NAME_cmp`
    (`crypto/x509/v3_genn.c:115-153`: `X509_NAME_cmp` for a directoryName,
    `ASN1_STRING_cmp`, exact bytes, for an rfc822Name, dNSName or URI;
    `ts_check_signer_name` calls `X509_name_cmp`, `:574`, which
    `include/openssl/x509.h.in:312` defines as `X509_NAME_cmp`). rssig
    follows it, with CRL-041's name comparison, OpenSSL's, for a
    directoryName. (`TS_VFY_TSA_NAME`, `:369-373`, is a different check: the
    signer against a name the caller expects.)
  - Bouncy Castle has no equivalent: `TimeStampTokenInfo.getTsa`
    (`pkix/src/main/java/org/bouncycastle/tsp/TimeStampTokenInfo.java:96-99`)
    returns the field, and `TimeStampToken.validate`
    (`pkix/src/main/java/org/bouncycastle/tsp/TimeStampToken.java:352-441`)
    checks the imprint algorithm, the ESS certID, the certificate and the
    signature, never the `tsa` name.
  - Extensions, written argument: no extension rules are implemented, so
    accepting them would vouch for content rssig has not evaluated.
- **Unit tests:** `tests::timestamp_structure::tsa_name` in
  `engine/src/tests/timestamp_structure.rs` (a directoryName in another
  string type or in the subjectAltName, a dNSName in another case or as
  another kind of name, an x400Address, a malformed one, a non-IA5 dNSName and a directoryName
  that is no Unicode text rejected as PATH-013 rejects them,
  a field that is not one GeneralName, a malformed otherName, ediPartyName or
  registeredID before or after the matching entry, the stricter-than-OpenSSL
  decoding, every subjectAltName searched, one that does not decode, and
  `the_kept_names_answer_as_reading_each_does`).
- **Note:** Before PR #153 any `tsa` field was rejected, and every
  Microsoft RFC 3161 timestamp carries one (a directoryName equal to the TSA
  certificate's subject), so no file with a Microsoft RFC 3161 timestamp
  verified. PKCS#9 countersignatures carry no TSTInfo and are unaffected.

### TSA-010: A PKCS#9 countersignature needs a signingTime

A legacy (PKCS#9) countersignature's signed attributes must carry a signingTime.
One without it is `invalid_timestamp` at `timestamp` ("countersignature lacks
signingTime"), with or without `--allow-countersignature-content-type`: the
option lets contentType id-data past
[CMS-006](cms.md#cms-006-the-signed-contenttype-must-match-the-encapsulated-content),
and a SignerInfo of that shape without the time still fails here. That the
value is a Time, in the form RFC 5652 gives its year, is
[TSA-005](#tsa-005-tstinfo-must-follow-the-rfc-3161-profile-exactly)'s; a second
attribute or a second value is
[CMS-009](cms.md#cms-009-single-instance-attributes-occur-at-most-once-in-a-signerinfo)'s,
and one among the unsigned attributes
[CMS-019](cms.md#cms-019-an-attribute-sits-only-in-the-set-rfc-5652-allows-it)'s,
each reported the same way for a timestamp signer. The time is what the timestamp
attests: the TSA certificate's path is validated at it
([TIME-003](time.md#time-003-a-timestamped-signers-chain-is-validated-at-the-signing-time))
and a time after the validation time is rejected
([TIME-004](time.md#time-004-a-timestamp-after-the-validation-time-is-rejected)),
so rssig never substitutes the validation time for a missing one. An RFC 3161
token carries its time in TSTInfo genTime (TSA-005) and needs no signingTime.

- **Status:** Observed
- **Decided by:** —
- **Pins:** acceptance
- **Sources:**
  - Microsoft, *Windows Authenticode Portable Executable Signature Format*,
    version 1.0, March 21, 2008
    ([Authenticode PE](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx),
    read 2026-12-09), "Authenticode Timestamp": the countersignature "signs
    both the hash value of the SignerInfo structure's encryptedDigest field and
    the Coordinated Universal Time (UTC) time at which the timestamp was
    generated", and its authenticatedAttributes include "Signing Time
    (1.2.840.113549.1.9.5) is set to the UTC time of timestamp generation
    time." The document lists the attribute among the attributes the TSA sets;
    it states no rejection rule for its absence, which is why the entry is
    Observed.
  - RFC 5652 section 11.3 ([rfc5652.txt](rfc/rfc5652.txt)): signingTime is "the
    time at which the signer (purportedly) performed the signing process", a
    signed attribute, `SigningTime ::= Time`; sections 11.1 to 11.3 allow one
    value and one instance (CMS-009).
  - **The references have no such rule, and rssig departs from them.** OpenSSL
    never verifies a PKCS#9 countersignature, and for any SignerInfo it does
    not require signingTime: the attribute table CMS-009 cites lists it without
    `CMS_ATTR_F_REQUIRED_COND`, so `cms_check_attribute`, run by
    `CMS_SignerInfo_verify`, fails a missing one nowhere, and limits it to one
    instance with one value. Bouncy Castle treats it the same:
    `SignerInformation.verify` checks the verifier's certificate at the signing
    time only "if present", `getSigningTime` returns null for none and throws
    for several values, an unsigned one or a value that is not a Time, and
    `getCounterSignatures` reads a countersignature as an ordinary
    SignerInformation. For both a missing signingTime is acceptable because a
    signed message has no need of one; a timestamp has no other time, which is
    why rssig requires it. OpenSSL: `crypto/cms/cms_att.c:46`, `:213-243` and
    `:254-273`, called at `crypto/cms/cms_sd.c:1320`. Bouncy Castle:
    `cms/SignerInformation.java:650-662`, `:678-732` and `:277`.
- **Note:** The rule is already enforced at `engine/src/verify/timestamp.rs`
  (`countersignature lacks signingTime`); the entry and its cases pin it. The
  difference from the references is a rejection of what they accept, so
  loosening it is an acceptance change.

### TSA-011: An RFC 3161 token's signer signs a signing certificate that names it first

The signed attributes of an RFC 3161 token's signer hold a signingCertificate or
a signingCertificateV2, and the first ID of each one present names the
certificate that signed: by the digest of its DER and, where the ID has them, by
its serial number and an issuer of one directoryName, compared as TSA-006
compares names. A later ID may name any certificate or none, but must decode, as
the policies after the IDs must, with no x400Address as issuer. Anything else is
`invalid_timestamp` at `timestamp`, or `unsupported_algorithm` where the first ID's
digest algorithm is not one of ALG-004's. SHA-1 needs no `--allow-sha1` here.

It is judged with CMS-023, after both certificate paths, and has its effects on
other results. A PKCS#9 countersignature is not held to it.

- **Status:** Decided
- **Decided by:** owner, PR #375 (2026-12-23, in the Claude conversation:
  "Require and match (Recommended)") and PR #502
  (2026-12-30, in the Claude conversation, "Allow it for TSA-011", for a file
  that passes by size or by an open CRL source); an x400Address by the owner,
  PR #597 (2027-01-01, in the Claude conversation, PATH-T012, "Keep refusing it
  there"); an ediPartyName with a UniversalString (PATH-034) by the owner, PR #596
  (2027-01-01, in the Claude conversation, PATH-T050, "Read all three")
- **Pins:** acceptance
- **Sources:**
  - RFC 3161 section 2.4.2 requires the attribute; RFC 5816 allows the second;
    RFC 5035 sections 3 to 6 give their form and that of the issuer.
  - OpenSSL (`crypto/ts/ts_rsp_verify.c:161`, `crypto/ess/ess_lib.c:237-363`)
    checks both where both are present, and every ID. Bouncy Castle
    (`tsp/TimeStampToken.java:127-172`) matches the first ID alone, of
    signingCertificate where both are present. Both decode an x400Address;
    OpenSSL finds no certificate by one (`ess_lib.c:252-254`). So rssig is
    stricter than Bouncy Castle and, on later IDs, looser than OpenSSL: each of
    117 tokens in Microsoft's packages had a second ID that names no certificate
    of the token (2026-12-23).
  - SHA-1 only identifies the certificate here: the token's signature covers it.
- **Unit tests:** those of `engine/src/tests/signing_certificates.rs`;
  `a_guarded_attribute_spares_none_of_a_signatures_work`,
  `a_guarded_attribute_hides_no_other_error` and
  `a_guarded_attribute_leaves_the_crl_source_open_for_a_later_file` in
  `engine/src/tests/cms_audit.rs`.

## Tier 2: availability

### TSA-007: A well-formed timestamp within the profile verifies

Trusted RFC 3161 tokens and countersignatures verify, including tokens with
every optional field the profile allows. Whether a token with a `tsa` name
verifies is TSA-006's, both ways. Unknown policy OIDs are accepted as
identifiers; no policy allowlist is applied.

- **Status:** Decided
- **Decided by:** written argument, PR #42 (TSA-T001)
- **Pins:** acceptance
- **Sources:**
  - RFC 3161 section 2.4.2; TSA policy documents are out of scope (see
    [timestamp profile](timestamp-profile.md)).

## Tier 3: result diagnostics

### TSA-008: A tsa name mismatch reports the name and the certificate, after the token verifies

A `tsa` name that names nothing in the TSA certificate
([TSA-006](#tsa-006-a-tstinfo-tsa-name-must-name-the-tsa-certificate-and-extensions-are-rejected))
is `invalid_timestamp` at `timestamp` with `details.reason`
`tsa_name_mismatch`, `details.tsa_name` the GeneralName's DER in hex (a long one as
[LIMIT-013](limit.md#limit-013-an-error-gives-a-long-value-of-the-file-by-its-length-and-sha-256) says) and
`details.certificate` the TSA certificate, by its subject and SHA-256
([PATH-042](path.md#path-042-an-error-names-a-certificate-by-its-subject-and-sha-256)).
A malformed `tsa` field is `invalid_timestamp` without `details.reason`. A
subjectAltName that had to be searched and does not decode is
`invalid_timestamp` at `timestamp` with the details
[PATH-013](path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path)
gives (`reason` `malformed_extension`, `extension`, `certificate_sha256`) and
`details.certificate`. OpenSSL rejects such a
token too, but differently by chain: it marks a certificate whose
subjectAltName does not decode invalid (`EXFLAG_INVALID`,
`crypto/x509/v3_purp.c:807-809` and `:896-899`), which can fail the TSA's path
in `ts_verify_cert` before the name is checked (for a TSA certificate a trust
anchor issues directly, `X509_V_ERR_UNSPECIFIED`,
`crypto/x509/x509_vfy.c:4054-4058` and `:4256-4260`); where the path does not
fail, `X509_get_ext_d2i` returns nothing, the search ends unmatched and it
reports `TS_R_TSA_NAME_MISMATCH`. The name is matched only after the token's own
verification (its content digest and TSA signature) has selected the
certificate, so a token that fails that verification reports its own failure
(`content_digest_mismatch` at `cms` for a broken digest) and never a name
mismatch. Within a signature, it is matched before that signature's paths
are built, the TSA's or the signer's, so a mismatch is reported even when one
of them would fail too (an untrusted root, say); a failure of an earlier
signature, such as a primary signature's path before a nested signature's
timestamp, is still reported first. OpenSSL orders it otherwise: `TS_RESP_verify_signature`
builds and validates the TSA's path (`ts_verify_cert`, `:159`) before the name
check; both outcomes reject.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Current behavior, chosen in PR #153 (TSA-T004). OpenSSL checks the name
    after `TS_RESP_verify_signature` (`crypto/ts/ts_rsp_verify.c:341-343`,
    which verifies the signature and the TSA's path, `:112-159`, then
    `:364-368`) and reports `TS_R_TSA_NAME_MISMATCH`; the codes, details and
    the order against the path are rssig's own.

### TSA-009: A TSA EKU failure names what it failed, exclusivity first

A TSA certificate that fails
[TSA-003](#tsa-003-the-tsa-certificate-needs-an-exclusive-timestamping-eku-critical-only-on-request)'s
extKeyUsage requirements is `invalid_eku` at `timestamp` with `details.reason`
naming what it failed: `tsa_eku_missing` (no extKeyUsage; the error has no
`details.certificate`), `tsa_eku_not_exclusive` (a usage besides
timeStamping, timeStamping absent included) or `tsa_eku_not_critical` (only under
`--require-critical-tsa-eku`), the last two with `details.certificate`, which names
the TSA certificate ([PATH-042](path.md#path-042-an-error-names-a-certificate-by-its-subject-and-sha-256)).
Exclusivity is judged before criticality, so an
extKeyUsage that is neither exclusive nor critical reports
`tsa_eku_not_exclusive` with or without the policy. The message says the same in prose:
`TSA certificate needs timeStamping EKU`, `TSA EKU must contain only
timeStamping`, `TSA EKU must be critical under --require-critical-tsa-eku`.

- **Status:** Observed
- **Decided by:** —
- **Pins:** diagnostics
- **Sources:**
  - Written choice (TSA-T008): with the critical-TSA-EKU policy, one code no
    longer says which requirement failed, and consumers match codes and
    documented details, never prose. Exclusivity first because it fails with
    or without the policy, so the reason does not depend on it. OpenSSL reports one purpose failure for
    either (`v3_purp.c:1149-1157`); Bouncy Castle checks criticality first
    (`TSPUtil.java:181-191`), with distinct messages only.
