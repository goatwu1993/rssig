# CMS-T017 fix: Accept signed attributes in the order received

Task detail for **CMS-T017** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found by
[the test on real files](tsa-t012.md#the-test-on-real-files).

## Owner decision

2026-12-23, in the Claude conversation: "Accept, like OpenSSL (Recommended)".
Its text: "Accepts more: the signed list in any order, in file signatures and
timestamps, when the signature is correct over the bytes as written. Values
inside one attribute must still be sorted. Pro: the 4 real files stop failing
on this; no one can reorder a signed list without breaking the signature. Con:
accepts what the RFC forbids and Bouncy Castle refuses; changes decided
CMS-008 (this answer approves it) and one library test; no test case changes."

It approves changing CMS-008 (Decided, acceptance) for the order of the
attributes in the list. The order of the values inside one attribute stays
checked. It holds for a file's own signature and a timestamp's signer alike.

## The four files

All are .NET assemblies for the legacy (EdgeHTML) WebView, signed by the .NET
Foundation, with an RFC 3161 token from "DigiCert SHA2 Timestamp Responder"
whose signer writes its signed attributes out of DER order. Each fails today,
in every mode, integrity-only included, as `invalid_timestamp` at `timestamp`
("noncanonical signed attribute order"). Each is the signed file under
`lib/net462/` of its nuget.org package:

| Package and version | Stamped | Package SHA-256 |
| --- | --- | --- |
| Microsoft.Toolkit.Win32.UI.Controls 3.0.0 | 2018-05-30 | `4e0f23479c2c6bd70ef168cefcc05698c0c616dc5344e59b7c52d1540dbb0906` |
| Microsoft.Toolkit.Win32.UI.Controls 4.0.3 | 2018-10-31 | `bcdabfbc562c666fc605f7d89ae446f51bc8e89d52771bded224253b6d6ba78d` |
| Microsoft.Toolkit.Wpf.UI.Controls.WebView 5.0.0 | 2018-10-31 | `0b8b306f95f08cb35bb7b241ebf9f08d9ff9afca1e8aa7ca88c9bf6cea1d7201` |
| Microsoft.Toolkit.Forms.UI.Controls.WebView 5.0.0 | 2018-10-31 | `c8e9824b188a3142a54965bd2dc94deadfaa3ec0cda686147be52b567172b791` |

With the list-order check taken out they pass integrity-only. With trust they
then fail `untrusted_root`, as the run had no DigiCert root.

**Not tested:** neither OpenSSL nor Bouncy Castle was run on these files (what
they do is read from their source), nor was Windows, nor rssig with the
DigiCert root that could let them pass a trusted verification.

## What the sources say

- RFC 5652 section 5.3: "SignedAttributes MUST be DER encoded, even if the
  rest of the structure is BER encoded." DER sorts a SET OF, so the files
  break the RFC. Section 5.4: the digest is that "of the complete DER encoding
  of the SignedAttrs value".
- OpenSSL 3a3f1356 verifies the list in the order received.
  `crypto/cms/cms_asn1.c:405-412`: "When verifying attributes we need to use
  the received order. So we use SEQUENCE OF and tag it to SET OF", used at
  `crypto/cms/cms_sd.c:1374-1375`. Its PKCS#7 verifier, the one that checks
  RFC 3161 tokens (`crypto/ts/ts_rsp_verify.c:169`), has the same
  (`crypto/pkcs7/pk7_asn1.c:250-257`, `crypto/pkcs7/pk7_doit.c:1141-1142`).
  Each attribute's own values are a SET OF it sorts again
  (`crypto/x509/x_attrib.c:33`), so an unsorted value set fails there.
- Bouncy Castle e03fee0b encodes the whole set as DER, sorted, before it
  digests it (`cms/SignerInformation.java:346-351`,
  `asn1/ASN1Set.java:368-385`), so such a signature does not verify.

This is F7 of [cms-t012.md](cms-t012.md), settled here: CMS-008's "Decided by"
and Sources are corrected in the same change.

## The work

- A fixture and case first (AGENTS.md, "Required TDD workflow"): a synthetic
  file whose signed list is out of order and correctly signed as written, with
  its sorted counterpart, for a file signature and for an RFC 3161 token, and
  a list reordered after signing, which must fail. The four files may not be
  committed: they are not ours to distribute.
- `Attributes::from_node` (`engine/src/parse/signer.rs`): drop the check of
  the list's order, keep the check of each value set.
- No case or fixture pins the list's order today; the cases of CMS-008 pin the
  order of values. What states it: an assertion in
  `engine/tests/parse_core.rs` (`Attributes::parse` refuses a signed set out
  of order), the doc comment on `Attributes`, "Signed attribute order must be
  canonical" in [library.md](../library.md), CMS-008's title and rule, and in
  [cms-security.md](../cms-security.md) the two table rows that link CMS-008
  and "canonical ordering is enforced on the signed attribute data", and
  "DER ordering" under "CMS and trust rules" in [rdp.md](../rdp.md) (an RDP
  signer's list is read by the same code; its value sets stay checked).
- Run what was not run, on the four files, by package and version: OpenSSL and
  Bouncy Castle at the commits above, and rssig with the DigiCert root the
  files need, for a trusted verification. Windows stays untested.
- CHANGELOG.md: a user sees more files accepted.
