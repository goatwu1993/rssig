# CMS-T017 fix: Accept signed attributes in the order received

Record of **CMS-T017**, finished in PR #389. Found by
[the test on real files](tsa-t012.md#the-test-on-real-files).

## Task scope

```yaml
outcome: >-
  A signed attribute list in any order is accepted when the signature is
  correct over it as written, in file signatures, RDP signatures and
  timestamps, where a list out of DER order was refused in every mode, and
  `parse` and the library's parsers, which check no signature, read one; the
  values inside one signed attribute must still be in DER order.
changelog: >-
  A signature or timestamp whose signed attributes are not in DER order is now
  accepted when it is correct over them as written, and `parse` reads one
changes:
  - "`engine/src/parse/signer.rs`, `Attributes::from_node`: the check of the list's order goes, the check of each value set stays; the doc comment on `Attributes`"
  - "`engine/src/tests/cms_audit.rs`: the generator of the eight fixtures and its test, the test of a list out of order with a repeated or misplaced attribute, and the test of values reordered after signing; the token and countersignature builders take the function that makes the SignerInfo; `engine/src/tests.rs`: the generator's line"
  - "`engine/tests/parse_core.rs`, `structured_signer_bounds_and_attribute_rules_are_explicit`: a list out of order is read in that order, a value set out of order is refused"
  - "`tests/cli/cms_audit.rs`, `signed_attributes_are_accepted_in_the_order_received` (a new test)"
  - "`tests/cases.json`, `tests/fixtures/manifest.json`, `tests/coverage-inventory.json`: the cases and fixtures below"
  - "CMS-008 in `docs/cms.md`: its title, rule, Decided by and Sources; the words on attribute order in CMS-010 and CMS-015, whose rules stay; `docs/cms-security.md`: the two rows that link it and the sentence on ordering"
  - "`docs/library.md`: what `Attributes::parse` accepts, and a migration note; `docs/rdp.md`: DER ordering"
  - "`docs/tasks/tsa-t012.md`: OpenSSL and Bouncy Castle have now been run on the four files; `docs/tasks/cms-t012.md`: F7 is finished, and so says the entry of CMS-T012 in `TODO.md`"
  - "`CHANGELOG.md`, the entry in `TODO.md` and this document"
must_not_change:
  - "a list put in another order after signing is refused for any signer: a publisher, an RDP signer, a token and a countersignature"
  - "a signed attribute whose values are out of DER order is refused, in any list"
  - "the signature is checked over the bytes received: nothing is sorted or re-encoded"
  - "which signed attributes may repeat (CMS-009) and which set an attribute may sit in (CMS-019), whatever the order"
  - "the verdict of every case that is on main"
  - "the bytes of every fixture that is on main (`committed_fixtures_match_their_generators`)"
entries_read: [CMS-001, CMS-005, CMS-006, CMS-009, CMS-011, CMS-019, CMS-020, TSA-001]
entries_changed: [CMS-008, CMS-010, CMS-015]
cases:
  - "added, accepted: `cms-008-good-attribute-order` and its `-integrity-only`, `cms-008-good-rfc3161-token-attribute-order` and its `-integrity-only`, `cms-008-good-countersignature-attribute-order`, `cms-008-good-rdp-attribute-order`, `cms-008-parse-attribute-order`"
  - "added, rejected before and after: `cms-008-bad-attribute-order-changed-after-signing` and its `-integrity-only`, `cms-008-bad-rfc3161-token-attribute-order-changed-after-signing`, `cms-008-bad-countersignature-attribute-order-changed-after-signing`, `cms-008-bad-rdp-attribute-order-changed-after-signing`"
  - "fixtures added: `good-cms-attribute-order.exe`, `bad-cms-attribute-order-changed.exe`, `good-rfc3161-token-attribute-order.exe`, `bad-rfc3161-token-attribute-order-changed.exe`, `good-countersignature-attribute-order.exe`, `bad-countersignature-attribute-order-changed.exe`, `good-rdp-attribute-order.rdp`, `bad-rdp-attribute-order-changed.rdp`"
done_when:
  - "`signed_attributes_are_accepted_in_the_order_received` fails without the change (`noncanonical signed attribute order`) and passes with it"
  - "`attribute_order_fixtures_differ_only_by_the_order_of_the_list`: each fixture's builder makes the committed sorted file when the list is left alone"
  - "`structured_signer_bounds_and_attribute_rules_are_explicit` fails without the change, and when the check of the values goes too"
  - "`a_list_out_of_order_hides_no_repeated_or_misplaced_attribute` (a new test): CMS-009 and CMS-019 refuse such an attribute in a list out of order"
  - "`values_put_out_of_order_after_signing_are_refused` (a new test): rssig refuses what both references accept"
  - "`make verdict-report` lists the seven accepted cases alone as moved, each covered by the owner's answer: an RDP signature is a file's own, and `parse` reads what the changed library test does"
  - "the four files, by package and version, are verified by OpenSSL and refused by Bouncy Castle at the commits below, and rssig verifies them with `--integrity-only` and with `--no-revocation` and the two DigiCert roots they need"
  - "the tests of what changed pass, and CI's checks of the head are green"
ask_first: "answered 2026-12-23: accept a signed list that is out of DER order? \"Accept, like OpenSSL (Recommended)\" (recorded by PR #375)"
depends_on: []
touches: [CMS-T012, CMS-T013, CMS-T014, TEST-T016, TSA-T012, TSA-T014]
review: "opus: engine/src, cases, fixtures and a Decided acceptance entry change"
risk: "high: product code, cases, fixtures and an acceptance entry change"
milestone: "0.4.0"
checked_against: b1c1653 2026-12-23
```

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
whose signer writes its signed attributes out of DER order. Before this task
each failed in every mode, integrity-only included, as `invalid_timestamp` at `timestamp`
("noncanonical signed attribute order"). Each is the signed file under
`lib/net462/` of its nuget.org package:

| Package and version | Stamped | Package SHA-256 |
| --- | --- | --- |
| Microsoft.Toolkit.Win32.UI.Controls 3.0.0 | 2018-05-30 | `4e0f23479c2c6bd70ef168cefcc05698c0c616dc5344e59b7c52d1540dbb0906` |
| Microsoft.Toolkit.Win32.UI.Controls 4.0.3 | 2018-10-31 | `bcdabfbc562c666fc605f7d89ae446f51bc8e89d52771bded224253b6d6ba78d` |
| Microsoft.Toolkit.Wpf.UI.Controls.WebView 5.0.0 | 2018-10-31 | `0b8b306f95f08cb35bb7b241ebf9f08d9ff9afca1e8aa7ca88c9bf6cea1d7201` |
| Microsoft.Toolkit.Forms.UI.Controls.WebView 5.0.0 | 2018-10-31 | `c8e9824b188a3142a54965bd2dc94deadfaa3ec0cda686147be52b567172b791` |

Run on 2026-12-23 on the four files, whose signer's own list is sorted and
whose token's list is not, its value sets sorted:

- OpenSSL 3a3f1356 verifies each token: `openssl ts -verify -token_in` with
  the digest of the signature value and DigiCert Assured ID Root CA.
- Bouncy Castle e03fee0b refuses each token: `SignerInformation.verify` with
  the token's own signer certificate returns false.
- rssig refused each as `invalid_timestamp`. It now verifies each with
  `--integrity-only`, and with `--no-revocation` and the two roots the files
  need: DigiCert Assured ID Root CA (the tokens, and the publisher of
  Win32.UI.Controls 3.0.0) and DigiCert High Assurance EV Root CA (the
  publisher of the other three), both from the PyPI package certifi 2022.12.7.

The fixtures as a control, through the same two builds: `openssl smime -verify
-noverify` (the publisher's signature; OpenSSL 3.0.13 refuses even a good
file so), `openssl cms -verify -noverify` (the token) and
`SignerInformation.verify`:

| Signed attributes | OpenSSL | Bouncy Castle | rssig |
| --- | --- | --- | --- |
| list out of order, signed so (publisher, token) | verifies | refuses | verifies |
| list put out of order after signing (publisher, token) | refuses | verifies | refuses |
| values of one attribute out of order, signed so (`bad-cms-value-order.exe`) | refuses | refuses | refuses |
| values of one attribute put out of order after signing (`good-cms-structure.exe`, its two values swapped) | verifies | verifies | refuses |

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

This is F7 of [cms-t012.md](cms-t012.md), settled here.
