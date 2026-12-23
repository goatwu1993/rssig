# TSA-T012 fix: Reject a PKCS#9 signingTime with a four-digit year before 2050 or with a fraction

Record of **TSA-T012**, finished in PR #393. Found by the decision audit
([time-t013.md](time-t013.md), F5). The [test on real files](#the-test-on-real-files)
below is also the evidence of TSA-T014, CMS-T017 and CMS-T013.

## Task scope

```yaml
outcome: >-
  A PKCS#9 countersignature whose signingTime is a GeneralizedTime of a time
  before 2050, or has a fraction, is `invalid_timestamp` at `timestamp`,
  whatever the validation time. Before, the form was not judged: the file could
  verify, be `timestamp_in_future`, or fail a later check with that check's
  code. The signature is set aside before its certificate-path work, so under
  `--signatures any` a budget only that work would exhaust no longer fails a
  file another signature passes.
changelog: >-
  A PKCS#9 countersignature (the legacy timestamp) whose signingTime writes a
  time before 2050 with a four-digit year, or writes a fraction, is now
  `invalid_timestamp` at `timestamp`, as RFC 5652 forbids both; and under
  `--signatures any` a budget only its certificate-path work would exhaust no
  longer fails a file another signature passes.
changes:
  - "`engine/src/verify/timestamp.rs`: the countersignature branch of `verify_timestamp` reads its time with a new function that applies RFC 5652 section 11.3 after `ParsedTime` and before the comparison with the validation time; the error has a message and no new `details` member; the report has no fraction; `parse_time` and its unit test give way to a test of the boundary, and the genTime encodings that test held move to `engine/tests/parse_nested.rs`"
  - "`docs/tsa.md`: TSA-005 states the rule, the owner's answers, the sources and what is left unread or inspectable, under its present title, which many links name; TSA-010 says the value's form is TSA-005's"
  - "`docs/time.md`: TIME-004 says a fraction is a token's alone"
  - "`docs/timestamp-profile.md`: both sentences on PKCS#9 signingTime"
  - "`docs/boundaries.md`: the rule beside CMS-019's; `docs/policy.md`, POLICY-009: TSA-005 beside TSA-010 for a signingTime"
  - "`docs/library.md`: `Fractional timestamps`, the inspection paragraph on `ParsedTime`, and a migration note"
  - "`docs/validation-time.md`: the row `Timestamp itself`"
  - "`docs/tasks/time-t013.md`, F5: marked finished"
  - "`engine/src/tests.rs`: a helper that writes a time as UTCTime, used by every builder that wrote a valid signingTime as a GeneralizedTime (but for a fraction in `engine/src/tests/validation_time.rs`) there and in `engine/src/tests/cms_audit.rs`, `engine/src/tests/validation_time.rs`, `engine/src/tests/timestamp_structure.rs`, `engine/src/tests/rdp_fixtures.rs`, `engine/src/tests/sha1_digests.rs`, `engine/src/tests/held_memory.rs`, `engine/src/tests/certificate_limits.rs` and `engine/src/tests/failure_certificates.rs`"
  - "`tests/fixtures/manifest.json` and the fixtures that hold a signingTime made by those builders: regenerated; the time's encoding changes, the lengths, sizes and digests that follow from it, and the signatures over those; the manifest also gains the new fixtures' rows, the new and renamed case IDs and the new result of `time-counter-timestamp-fraction.exe`"
  - "`tests/cases.json`: what `cases` lists"
  - "`engine/src/tests/cms_audit.rs`: the new fixtures `cases` needs, and a test of the work a rejected signature is spared under `--signatures any`"
  - "`tests/cli/cms_audit.rs` and `tests/cli/validation_time.rs`: the named tests; `tests/coverage-inventory.json`: the cases that represent the rule"
  - "`CHANGELOG.md`: the line above; `TODO.md`: this entry leaves, and CMS-T020 comes with its next number; `milestones/0.4.0.txt`: CMS-T020's line"
  - "`docs/tasks/tsa-t012.md`: becomes the record, with the owner's second answer"
already_done:
  - "a time before 1970, in either form, is not read and is `invalid_timestamp`; reading one is outside this task"
  - "a signingTime that is no Time, is repeated, has two values or is missing fails (TSA-005, CMS-009, TSA-010)"
must_not_change:
  - "an RFC 3161 token's genTime: a GeneralizedTime with or without a fraction, in any year, is read as before (TSA-005, TIME-004, TIME-005)"
  - "a countersignature that writes its time as UTCTime, or a time from 2050 on as a GeneralizedTime without a fraction: still accepted"
  - "the signingTime of any other signer (a publisher's, a nested signature's, an RFC 3161 token's): its value is not read, and its form changes no verdict"
  - "what `parse` and `ParsedTime` read and report: inspection still shows a countersignature's time in either form"
  - "under `--signatures any`, that a verification budget exhausted by work done before the time is read, or by another signature's, fails the file"
  - "the verdict of any existing case but the two of TIME-004 the owner named, once the fixtures are regenerated"
entries_read: [TSA-004, TSA-010, TIME-004, TIME-005, CMS-009, CMS-011, CMS-019, POLICY-001, POLICY-002, LIMIT-003]
entries_changed: [TSA-005, TSA-010, TIME-004, POLICY-009]
cases:
  - "renamed, now `invalid_timestamp`, and both kept: one in the second where a token's fraction is future, one in the next: `time-004-countersignature-fraction-in-the-validation-second-is-future` to `tsa-005-bad-countersignature-fraction-in-the-validation-second`, `time-004-countersignature-fraction-in-a-past-second-is-accepted` to `tsa-005-bad-countersignature-fraction-in-a-past-second`"
  - "added, rejected: `tsa-005-bad-countersignature-signing-time-generalizedtime` (trusted), `tsa-005-bad-countersignature-signing-time-2049-generalizedtime`, `tsa-005-bad-countersignature-signing-time-2050-fraction` (integrity-only)"
  - "added, rejected, as the form is judged before the time is compared with the validation time: `tsa-005-bad-countersignature-fraction-after-the-validation-time`"
  - "added, accepted: `tsa-005-good-countersignature-signing-time-2049-utctime`, `tsa-005-good-countersignature-signing-time-2050-generalizedtime` (integrity-only), `tsa-005-good-publisher-signing-time-generalizedtime-fraction`, `tsa-005-good-token-signer-signing-time-generalizedtime-fraction`"
  - "added, what `parse` reads: `tsa-005-parse-countersignature-signing-time-generalizedtime`, `tsa-005-parse-countersignature-signing-time-2050-fraction`"
  - "added, as no other case has a countersignature after the validation time: `time-004-countersignature-one-second-after-the-validation-time-is-future`"
  - "fixtures added: `bad-countersignature-signing-time-generalizedtime.exe`, `bad-countersignature-signing-time-2049-generalizedtime.exe`, `bad-countersignature-signing-time-2050-fraction.exe`, `good-countersignature-signing-time-2049-utctime.exe`, `good-countersignature-signing-time-2050-generalizedtime.exe`, `good-cms-signing-time-generalizedtime-fraction.exe`, `good-rfc3161-token-signing-time-generalizedtime-fraction.exe`"
done_when:
  - "each rejected case above failed on main's product code (the two at a validation time in the fraction's second or before it as `timestamp_in_future`, the others by verifying) and is `invalid_timestamp` with the change"
  - "`a_forbidden_signing_time_sets_a_signature_aside_before_its_paths` pins what the second answer allows: under `any` a budget only the paths would exhaust does not fail the file, and it fails when the form is judged after the TSA's path"
  - "removing either half of the new check (the year or the fraction) fails a case, and so does removing the future check of the countersignature branch or making it before the form's"
  - "no committed fixture but the three `bad-` ones `cases` adds and `time-counter-timestamp-fraction.exe` holds a countersignature with a GeneralizedTime before 2050 or a fraction"
  - "the verdict report's moves are the cases above and no REJECT-TO-ACCEPT line"
  - "the tests of what changed pass, and CI's checks of the head are green"
ask_first: >-
  answered 2026-12-24: whether, under `--signatures any`, a signature this
  rule rejects may be set aside before its certificate-path work, so that a
  budget only that work would exhaust no longer fails a file another signature
  passes; "Allow it for this rule (Recommended)". The rule itself was answered
  2026-12-23, "Enforce the RFC (Recommended)" (PR #375). Both are quoted below
# tasks that must merge first: one line, with nothing after the list
depends_on: []
touches: [TSA-T014, TSA-T003, TSA-T010, TSA-T016, CMS-T017, TIME-T013, TIME-T019, LIMIT-T027, POLICY-T014]
review: "opus: product code, cases, fixtures and Decided acceptance entries change"
risk: "high: product code, cases, fixtures and acceptance entries change"
milestone: "0.4.0"
checked_against: f33acaf 2026-12-24
open_points: []
```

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
test that asserts them in `tests/cli/validation_time.rs`
(`time_countersignature_with_a_fraction_is_invalid` since).

2026-12-24, in the Claude conversation, on the one thing the rule accepts that
main refused: under `--signatures any`, a signature it rejects is set aside
before its TSA's and its own certificate-path work, so another signature can
pass a file whose work budget that work would have exhausted. "Allow it for
this rule (Recommended)", over allowing it for every rule that only rejects
more, and over judging the form after the paths. It is the effect allowed for
CMS-019 (PR #302), and it ends for these paths when LIMIT-T027 removes the work
counters.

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

## What the work had to settle

- The rule is for a PKCS#9 signingTime, a legacy countersignature's time
  (`engine/src/verify/timestamp.rs`). An RFC 3161 token's genTime keeps its
  own profile, where a fraction is allowed.
- Decide what the signingTime attribute of any other signer does: TSA-005
  speaks of the timestamp only.
- Dates from 2050 on stay GeneralizedTime, without a fraction. rssig reads no
  time before 1970, in either form.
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
