# TSA-T012 fix: Reject a PKCS#9 signingTime with a four-digit year before 2050 or with a fraction

Task detail for **TSA-T012** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found by the decision audit
([time-t013.md](time-t013.md), F5). The [test on real files](#the-test-on-real-files)
below is also the evidence of TSA-T014, CMS-T017 and CMS-T013.

## Owner decision

2026-12-23, in the Claude conversation: "Enforce the RFC (Recommended)". Its
text: "Rejects more: a four-digit year before 2050, and any fraction. Pro:
Microsoft's API docs give this time a two-digit year; no real file changed in
either run. Con: stricter than OpenSSL and Bouncy Castle; changes decided
TSA-005 and two tests of decided TIME-004; 83 passing test cases fail, most
only until their files are rebuilt."

It approves changing TSA-005 (Decided, acceptance) and the two cases of
TIME-004 (Decided) whose countersignature has a fraction:
`time-004-countersignature-fraction-in-the-validation-second-is-future` and
`time-004-countersignature-fraction-in-a-past-second-is-accepted`, with the
tests that assert them in `tests/cli/validation_time.rs`
(`time_countersignature_fraction_in_the_validation_second_is_future` is one).

## What the sources say

- RFC 5652 section 11.3: "Dates between 1 January 1950 and 31 December 2049
  (inclusive) MUST be encoded as UTCTime", and "GeneralizedTime values MUST NOT
  include fractional seconds."
- Microsoft, "Constants for CryptEncodeObject and CryptDecodeObject"
  (https://learn.microsoft.com/en-us/windows/win32/seccrypto/constants-for-cryptencodeobject-and-cryptdecodeobject,
  updated 2024-02-15, read 2026-12-23), of `szOID_RSA_signingTime`: "For
  X509_ASN_ENCODING, UTC time encoded precise to seconds and using a two-digit
  year."
- OpenSSL never decodes the value and Bouncy Castle accepts both forms (F5),
  so rssig becomes stricter than both.

## The work

- The rule is for a PKCS#9 signingTime, a legacy countersignature's time
  (`engine/src/verify/timestamp.rs`). An RFC 3161 token's genTime keeps its
  own profile, where a fraction is allowed.
- Decide what the signingTime attribute of any other signer does: TSA-005
  speaks of the timestamp only.
- Dates before 1950 or from 2050 on stay GeneralizedTime, without a fraction.
- Two texts outside the entries state today's rule and change with it: "PKCS#9
  signingTime also permits canonical UTCTime" in
  [timestamp-profile.md](../timestamp-profile.md), and "Fractional
  timestamps" in [library.md](../library.md), which then holds for a token's
  genTime only.
- No passing case has a countersignature that writes its time as UTCTime, the
  only form the real files use (a research subagent's reading). Regenerating
  the fixtures that write GeneralizedTime gives one.

## The test on real files

Run on 2026-12-23 on signed PE files from public nuget.org packages. No package
or file of one is committed: each is named by its public ID and version. The
files were read, never executed. The verdicts are rssig's, main beside main
with a prototype of the rules.

**When, beside the questions.** The first askings came before the test:
TSA-T012 and CMS-T013 were first asked at 08:56 UTC and TSA-T014 at 09:26. At
about 09:33 the owner answered CMS-T013, and on the two timestamp questions
asked back whether real files had been tested ("did you download legacy
webview.dll and test"). The first run started then, its prototypes written at
about 09:40. TSA-T012 and TSA-T014 were asked again with the results of both
runs, beside the question on the attribute order that the test had raised
(CMS-T017), and all three were answered at 11:26. So the owner answered
CMS-T013 without this result; the first run then showed no change on its 141
files.

**What was compared**, one build each: *time*, this task's rule; *note*,
TSA-T014's rule (the first ID of the signed signingCertificate or V2 must name
the signer), as Bouncy Castle reads it and as .NET does; *every ID*, the same
with every ID naming a certificate of the token, as OpenSSL reads it;
*attributes*, CMS-T013's three rules.

**How**: trusted verification with the Microsoft roots of 2001, 2010 and 2011,
and seven Microsoft CRLs. The first run also had DigiCert Trusted Root G4,
SSL.com RSA and GlobalSign R6, and `--time 1798018500`; the second had `--time`
the day of the run, whose value was not kept. The same with
`--signatures any`, and without revocation with the two legacy options
`--allow-sha1` and `--allow-countersignature-content-type`; and
`--integrity-only` with those two. The first run also ran without revocation
alone; the second also ran the two legacy options with revocation.

### First run: main `a6aaa1f`, 14 Microsoft packages

141 distinct signed files (one is in two packages), and 26 third-party ones
from two versions of Newtonsoft.Json and two PDFTron packages. The 141 were run
again on main `3c65bab`, with the same results.

| Package | Version | Files | Package SHA-256 |
| --- | --- | --- | --- |
| EntityFramework | 5.0.0 | 5 | `57457c1672e5fb9b1fd6d3f4a45099b0df358d18ff1cca867ef6b520a90910f2` |
| Microsoft.AspNet.Mvc | 4.0.20710 | 1 | `8bff708f2535e336d34aefdeb03160e2450e07bddcfca989551af9db30edd3ad` |
| Microsoft.Bcl.Async | 1.0.168 | 5 | `9dd1b0f39145fbf52a4b5608e73993b35b9f0888c1e8813d974cb596d8845bf9` |
| Microsoft.CodeAnalysis.Common | 2.10.0 | 14 | `52290c156fdd71288a7ec52a9e7da1be0b8b24dee0c357b4d56a56987107c9d0` |
| Microsoft.Data.SqlClient | 2.0.0 | 24 | `fa7c6d397b4032231b55a43f1f359d7c8640e8b31f8d1f2d84399b7d6dc05648` |
| Microsoft.Extensions.Logging | 8.0.0 | 6 | `31e8746745fb2b23841b897445605cb871e285c00172f0b27d45e06ac990f75a` |
| Microsoft.IdentityModel.Tokens | 6.8.0 | 3 | `349b08bd6270ad5ad09dd8470e95dfede4b51abffedae6bd9e45b98af590c856` |
| Microsoft.Net.Http | 2.0.20710 | 2 | `5a86662dd0105c4eeeecf0aeb132578031621a940220a0a189fcc6866fa097c6` |
| Microsoft.SqlServer.Compact | 4.0.8876.1 | 15 | `e0b0426bd0380812a6b2df3203cdce22f84dc7824a2a531b0cad83a1fee40b69` |
| Microsoft.Web.Infrastructure | 1.0.0 | 1 | `94d5011a05bd4c22cf4bdbbd871650de632c1adf0ccd210e9d7b3bd67f1c98b0` |
| Microsoft.Web.WebView2 | 1.0.4370.26 | 48 | `1c0dacac84b70109b3fd42f90c53a0ba942abc3a87590d7a4e0ccd86e4a06cf4` |
| System.Memory | 4.5.0 | 4 | `60ecf5a424784693f5cb062826c8179d5973b16b42dae60a4094e0d0d9c55ed1` |
| System.Numerics.Vectors | 4.5.0 | 7 | `a9d49320581fda1b4f4be6212c68c01a22cdf228026099c20a8eabefcf90f9cf` |
| System.ValueTuple | 4.5.0 | 7 | `9e21fa9767d4e76bc0cee065c1d40cc34384a114bfec4d70e6c981168a926802` |

| Mode | main passes, of 141 | *time*, *note*, *attributes* | *every ID* |
| --- | --- | --- | --- |
| trusted | 94 (the other 47 are `weak_algorithm`) | no change | 94 newly fail |
| trusted, `--signatures any` | 117 | no change | 117 newly fail |
| integrity-only | 141 | no change | 117 newly fail |

On the 26 third-party files no prototype moved a verdict. *Every ID* fails
every Microsoft token, because its second ID names no certificate of the token;
with the token's attribute certificates counted too, 69 files still change.
OpenSSL 3.0.13 refuses the same 117 tokens (`openssl cms -verify -cades`, "ess
cert id not found").

On rssig's own spec cases, *time* turned 83 from accepted to rejected, *note*
87 and *attributes* none.

### Second run: main `3c65bab`, older WebView2 and the legacy WebView

105 distinct signed files, one build with *time* and *note* (as Bouncy Castle
reads it) together. A file in several packages is counted at one of them; one
file, `System.Numerics.Vectors.dll`, was in the first run too.

| Package | Version | Files | Package SHA-256 |
| --- | --- | --- | --- |
| Microsoft.Web.WebView2 | 0.8.149 | 2 | `0b14341b5bb34fc2d329d2d18ec6060168bfabf4f181ec9f8c08055f656745e0` |
| Microsoft.Web.WebView2 | 0.8.355 | 2 | `cfbca936e13c8204d076dd6134ff1701339f48bdf831acbce99daaa3b5f7fc5d` |
| Microsoft.Web.WebView2 | 0.9.430 | 3 | `e9824a077a25fb5cedbc419b6eb6c9564526554862eb92011b593a1b21ede9ef` |
| Microsoft.Web.WebView2 | 1.0.622.22 | 3 | `2e6133eaf3a2564426ddab7a1d6f8c85fb0b517134ae01368493e0b697e241c8` |
| Microsoft.Web.WebView2 | 1.0.864.35 | 8 | `542b271732b9d5435c33180eb4d5ea65fcb10aaf39f4d4be5953abe8d4bd1046` |
| Microsoft.Web.WebView2 | 1.0.1293.44 | 45 | `a7bbce9d724f26523a98abb40bbd6fdad74b8894bf5234f20b5ab090ccb2e6e9` |
| Microsoft.Web.WebView2 | 1.0.1901.177 | 17 | `464360d5eedcae0e95b0a3fe13c74b496bc9b542980ff8ecebd9ff7ea37ca39e` |
| Microsoft.Web.WebView2 | 1.0.2592.51 | 17 | `805c79e05184fab18c9fe7b8ba820c598399b97adc1fbf5b0ea490efad91d5b8` |
| Microsoft.Toolkit.Win32.UI.Controls | 3.0.0 | 1 | `4e0f23479c2c6bd70ef168cefcc05698c0c616dc5344e59b7c52d1540dbb0906` |
| Microsoft.Toolkit.Win32.UI.Controls | 4.0.3 | 1 | `bcdabfbc562c666fc605f7d89ae446f51bc8e89d52771bded224253b6d6ba78d` |
| Microsoft.Toolkit.Wpf.UI.Controls.WebView | 5.0.0 | 1 | `0b8b306f95f08cb35bb7b241ebf9f08d9ff9afca1e8aa7ca88c9bf6cea1d7201` |
| Microsoft.Toolkit.Forms.UI.Controls.WebView | 5.0.0 | 1 | `c8e9824b188a3142a54965bd2dc94deadfaa3ec0cda686147be52b567172b791` |
| Microsoft.Toolkit.Wpf.UI.Controls.WebView | 6.1.2 | 2 | `f6f2df74179f30448d5c3a42309af9dd8c9796b707b04c4e3cf272db35e6342d` |
| Microsoft.Toolkit.Forms.UI.Controls.WebView | 6.1.2 | 2 | `5c0bcae6c9577997ab853f62b9f700e2fedc97b11844d6be06bd84b4aa9d5a00` |

| Files | trusted, on main | integrity-only, on main | with the rules |
| --- | --- | --- | --- |
| 97 of WebView2 | 96 pass, 1 `weak_algorithm` | 97 pass | no change |
| 8 of the legacy WebView | 4 `invalid_timestamp`, 4 `untrusted_root` | 4 `invalid_timestamp`, 4 pass | no change |

The `invalid_timestamp` four are CMS-T017's
([cms-t017.md](cms-t017.md#the-four-files)). With the order of the signed list
not checked, all eight pass integrity-only and, with trust, stop at the
DigiCert root that was not supplied; the rules still change nothing.

### The timestamps

Of the Microsoft packages' files, by the issuer of the timestamp's certificate
(a file with two signatures can be in two rows):

| Kind | Issuer | Certificates | Files, by run | Stamped |
| --- | --- | --- | --- | --- |
| RFC 3161 | Microsoft Time-Stamp PCA 2010 | 100 | 117 and 97 | 2014, 2017 to 2024, 2026 |
| RFC 3161 | DigiCert SHA2 Assured ID Timestamping CA | 2 | 0 and 8 | 2018, 2020 |
| countersignature | Microsoft Time-Stamp PCA | 17 | 31 in all | 2012, 2014, 2017, 2018 |
| countersignature | Microsoft Timestamping PCA | 3 | 16 in all | 2009, 2011, 2012 |

- All 47 countersignatures, of 2009 to 2018, write their time as UTCTime. With
  trust, and SHA-1 allowed, they fail today anyway: 31 because rssig does not
  support the SHA-1 signature of a certificate on their path, 16 because their
  root was not supplied. So only integrity-only could have shown a change.
- Every RFC 3161 token carries the note, signed, and its first ID names the
  signer.

### What was not tested

- Windows itself, and Windows' own EdgeHTML `webview.dll`.
- The rejections on real files: no file broke either rule, so only synthetic
  inputs can reach them.
- *Every ID* on the second run.
- OpenSSL and Bouncy Castle on the four files of CMS-T017.
