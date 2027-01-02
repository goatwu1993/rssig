# Opt-in CRL discovery and retrieval (CRL-T030)

The CLI can discover CRLs after authenticating the input's signatures and
configured-root paths:

```sh
rssig verify application.exe --fetch-crls
rssig verify application.exe --fetch-crls --no-system-roots --roots roots.pem
```

`--fetch-crls` is explicit and conflicts with `--integrity-only` and
`--no-revocation`. Existing verification entry points and ordinary CLI invocations
remain offline. Local `--crl` files can be combined with retrieval. Retrieval
never decides whether a CRL applies; verification does. No CRL applicability
rule is restated for retrieval.

This page describes the flow. Each rule it applies is decided, with its
sources and cases, in [crl.md](crl.md): the entries are the rules, and this
page links to them instead of restating them.

| Part of the flow | Entries |
|---|---|
| Nothing is asked for an input that cannot verify | [CRL-011](crl.md#crl-011-nothing-is-fetched-for-an-input-that-cannot-verify) |
| Missing evidence, and the four source outcomes | [CRL-026](crl.md#crl-026-missing-evidence-is-revocation_unknown-a-source-has-four-outcome-kinds), [CRL-047](crl.md#crl-047-an-aborted-source-stops-retrieval-and-is-reported-as-crl_fetch_aborted) |
| Which error a rejected chain or path reports | [CRL-027](crl.md#crl-027-which-error-a-rejected-chain-reports), [CRL-029](crl.md#crl-029-a-definite-result-keeps-its-code-with---fetch-crls), [CRL-031](crl.md#crl-031-a-revocation-names-another-paths-refreshable-certificates), [CRL-032](crl.md#crl-032-a-path-a-source-could-complete-is-reported-over-a-stuck-path) |
| Which CRLs are refreshed or asked about | [CRL-002](crl.md#crl-002-a-crl-without-nextupdate-is-current), [CRL-018](crl.md#crl-018-a-crl-with-a-bad-signature-is-not-refreshed), [CRL-019](crl.md#crl-019-an-expired-supplied-crl-is-refreshed), [CRL-020](crl.md#crl-020-a-supplied-crl-the-references-would-look-past-is-refreshed), [CRL-036](crl.md#crl-036-without-an-answer-an-expired-or-replaceable-crls-error-stands) |
| What a source is asked, and what its answer means | [CRL-030](crl.md#crl-030-a-partition-for-another-point-is-no-evidence), [CRL-033](crl.md#crl-033-retrieval-asks-per-certificate-only-about-what-lacks-a-crl), [CRL-034](crl.md#crl-034-a-source-answering-by-certificate-leaves-no-per-point-failures), [CRL-048](crl.md#crl-048-a-crl-from-a-source-is-evidence-only-when-verification-authenticates-it), [CRL-050](crl.md#crl-050-each-request-carries-every-point-the-certificate-lists-whatever-was-asked-before), [CRL-051](crl.md#crl-051-each-certificate-records-what-its-own-request-yielded-reuse-is-the-sources) |
| The built-in source and its limits | [CRL-037](crl.md#crl-037-the-built-in-source-refuses-what-it-does-not-fetch), [CRL-038](crl.md#crl-038-a-uri-that-is-not-an-absolute-url-is-never-offered-to-a-source), [CRL-039](crl.md#crl-039-fetch-limits-bound-one-verification), [CRL-045](crl.md#crl-045-a-retrieved-crl-over-the-size-cap-is-never-evidence), [CRL-046](crl.md#crl-046-a-retrieved-crl-over-the-size-cap-is-reported-with-the-cap-it-hit), [CRL-070](crl.md#crl-070-points-left-once-a-requests-byte-allowance-is-spent-are-recorded-as-not-tried), [CRL-091](crl.md#crl-091-a-dns-timeout-closes-the-built-in-source-after-its-whole-wait-or-at-the-fourth-lookup-left-behind), [CRL-092](crl.md#crl-092-the-built-in-source-caps-its-requests-urls-points-and-bodies), [CRL-093](crl.md#crl-093-the-engine-bounds-a-response-and-what-its-store-retains), [CRL-095](crl.md#crl-095-the-built-in-source-answers-a-repeated-url-from-its-memory) |
| Order of `crl_retrieval.failures` | [CRL-049](crl.md#crl-049-retrieval-failures-are-reported-in-a-fixed-order), [CRL-094](crl.md#crl-094-a-failure-or-refused-body-naming-no-url-answers-the-points-the-response-left) |
| What a failure or artifact naming a URL outside the request records, which spelling of a point it records (a withheld one as listed), a body naming none, and the `final_url` of a body built by `fetch_each` | [CRL-055](crl.md#crl-055-a-retrieval-entry-records-only-a-points-url-a-withheld-spelling-as-listed-and-no-redirect-target-for-a-body-naming-no-url), [CRL-096](crl.md#crl-096-a-url-outside-the-request-is-not-recorded-and-answers-no-point), [CRL-097](crl.md#crl-097-a-redirect-target-is-recorded-only-for-a-body-that-names-a-point) |

1. Verify with revocation required, against the supplied CRLs. The path is
   always built first, so integrity and trust failures end the run before
   any request (`crl-011-fetch-untrusted-chain-requests-nothing`). That
   verification stops at the first signer without a CRL, so before the
   first request the whole input (every signature, nested signature,
   timestamp and bundle member, under `--signatures any` too) is verified
   once without revocation; a failure there is the result and nothing is
   asked
   (`crl-011-fetch-invalid-nested-signature-requests-nothing`). That check
   can go on past a path that ends at a damaged configured root
   ([PATH-013](path.md#path-013-a-path-certificate-whose-extension-does-not-decode-fails-the-path)).
   A good result,
   or any failure but `revocation_unknown`, is final, with the exceptions
   below (a revocation naming another path's gap, an expired or replaceable
   CRL, and under `--signatures any` a signature whose certificate waits for
   the source under CRL-080, or one of a catalog that may be the one to list the
   file ([CAT-008](cat-decisions.md#cat-008-only-the-list-of-a-verified-signature-lists-a-file))): a forged or revoking local CRL is reported as it is without
   `--fetch-crls`, unless another CRL of the same issuer is usable (the best
   CRL decides). A certificate that only a CRL of another key of its issuer
   clears is asked about as one without a CRL, and that CRL counts once the
   source's turn came for it or the source stopped
   ([CRL-080](crl.md#crl-080-a-source-is-asked-for-the-issuers-own-crl-before-another-keys-clears),
   `crl-007-bad-fetched-own-listing-beside-a-crl-of-another-key`). An unknown status names, in
   `details.certificates_without_crl`, every certificate on a tried path that
   has no CRL at all, each by its subject and SHA-256 (PATH-042; `unusable_crl` adds the most specific CRL
   that exists but could not be used). A revocation on one candidate path
   decides over a failure that ranks below it, so not over a validity failure
   on another ([CRL-027](crl.md#crl-027-which-error-a-rejected-chain-reports),
   `crl-027-cross-expired-path-beside-revoked-path-is-expired`). When another tried path passes every other path check and has
   certificates with no CRL at all, the revocation also names them in
   `details.certificates_without_crl`
   (`crl-027-cross-revoked-path-beside-path-without-crl-names-it`), and those
   whose only CRLs have expired in `details.certificates_with_expired_crl`
   (`crl-031-cross-revoked-path-beside-path-with-expired-crl-names-it`): those
   are asked about, the other path verifies if one is found
   (`crl-017-fetch-completes-the-path-without-a-crl-beside-a-revoked-path`,
   `crl-022-fetch-refreshes-the-path-with-an-expired-crl-beside-a-revoked-path`),
   and otherwise the revocation stands
   (`crl-027-fetch-revocation-stands-when-the-other-path-stays-without-crl`). A
   path that would fail another check, such as a missing keyCertSign, is
   neither named nor considered for an unknown status
   (`crl-027-cross-revoked-path-beside-path-failing-key-usage-is-revoked`,
   `crl-027-cross-unusable-crl-decides-beside-path-failing-key-usage`), and its
   revocation does not hide such a path's own CRL failure. When no path
   passes the other path checks, revocation is still reported first, by the
   same ranking, with an empty `certificates_without_crl`: no CRL could make such
   a path verify, so retrieval asks nothing. With `--fetch-crls` the whole
   input is then checked without revocation and that failure, such as
   `invalid_key_usage`, is the result
   (`crl-027-fetch-path-failing-key-usage-asks-nothing`). The same
   empty list marks a certificate the verifier could not name. When a source
   answers by certificate and its answer does not settle that certificate's
   status, the listed points it left unused are recorded as not used
   (`crl-034-fetch-by-certificate-unusable-answer-records-unused-points`). A
   certificate whose only CRLs have expired is offered to the source too, as
   Bouncy Castle drops expired CRLs and fetches from the certificate's
   points: `crl_expired` names it in `details.certificates_with_expired_crl`
   (an unknown status lists such certificates under the same key), a
   fresh CRL verifies (`crl-019-stale-local-refreshed-by-provider`), and without
   one `crl_expired` stands (`crl-019-stale-local-asks-provider`). So is one
   whose only CRLs are unusable for another reason that a source's CRL could
   replace: not yet valid, with an issuingDistributionPoint that cannot be
   used, or using an unsupported feature (an unknown critical extension, a
   delta, indirect or reasons-partitioned CRL). A CRL known to cover another
   point is not a failure: it is set aside and its certificate is listed as
   one without a CRL, as before. OpenSSL and BoringSSL look the issuer's CRLs up
   again for these, and Bouncy Castle fetches. The error that stands
   (`crl_not_yet_valid`, `invalid_crl`, an unknown status or another path's
   revocation) names it in `details.certificates_with_replaceable_crl`; a usable
   fetched CRL verifies
   (`crl-020-not-yet-valid-local-refreshed-by-provider`,
   `crl-020-unknown-critical-extension-local-refreshed-by-provider`,
   `crl-020-fetch-unusable-scope-supplied-crl-refreshed`), and without one the
   error stands (`crl-036-not-yet-valid-local-asks-provider`,
   `crl-036-fetch-unusable-scope-supplied-crl-stands-without-answer`). A
   certificate with a CRL that cannot be replaced is not offered, unless a CRL
   of another certified key of its issuer beside it would clear it (CRL-080): a bad
   signature (`crl-018-forged-local-asks-nothing`; OpenSSL and BoringSSL report
   it without another lookup), an unsupported signature algorithm where the CRL does
   not name another key (CRL-003), an issuer
   that may not sign CRLs (its KeyUsage lacks cRLSign, a configured root
   included, CRL-015; for a root, any configured root with its name and key
   that omits cRLSign or whose KeyUsage does not decode, CRL-053). A CRL
   without nextUpdate and with no other defect is usable (CRL-002), so its
   certificate's status is known and it is not asked about, unless another key
   of the issuer signed it (CRL-080)
   (`crl-002-no-next-update-local-asks-nothing`; the references use such a
   CRL and do not look again); a source's CRL without nextUpdate decides as a
   supplied one would
   (`crl-002-fetch-no-next-update-crl-clears-the-certificate`). A CRL without
   nextUpdate that has another, replaceable defect is offered for that
   defect, as it would be with nextUpdate present
   (`crl-020-no-next-update-point-scope-crl-is-replaceable`,
   `crl-020-fetch-no-next-update-point-scope-crl-replaced-by-certificate`). A malformed CRL is replaceable,
   alone or beside an expired one: BoringSSL drops it when decoding and
   OpenSSL still consults its store
   (`crl-020-malformed-aki-local-refreshed-by-provider`,
   `crl-020-malformed-aki-beside-expired-local-refreshed-by-provider`). The reasons are
   the sources of CRL-002, CRL-018, CRL-020 and CRL-021
   ([CRL decisions](crl.md)). A path that passes every check but lacks CRLs is reported
   ahead of another path's error that the path builder ranks higher (PATH-025), such as an
   expired cross certificate
   (`crl-027-cross-expired-path-beside-path-without-crl-names-the-gap`,
   `crl-017-fetch-completes-the-path-beside-an-expired-path`).
2. Ask the source about exactly those certificates, once each, as OpenSSL's
   `get_crl` and Bouncy Castle look up CRLs for the certificate being
   checked; a certificate that a usable supplied CRL of its issuer's own key
   covers is never asked about
   (`crl-033-fetch-covered-signer-is-not-asked`,
   `crl-033-fetch-asks-only-the-uncovered-certificate`). A source that answers
   with a CRL naming no URL looked it up by certificate or issuer: the
   points it did not use are not recorded as failures
   (`crl-034-fetch-by-certificate-answer-requests-no-listed-point`). Only a
   body that loads as a CRL of the certificate's issuer, by CRL-041's
   comparison, counts as such an
   answer, as OpenSSL and Bouncy Castle look CRLs up by issuer name. Each
   request carries every point the certificate lists, whatever an earlier
   request carried or yielded (CRL-050): the engine reuses no earlier answer,
   and a source that wants to answer a repeat without new work keeps its own
   cache (CRL-051), as it counts its own requests and distinct URIs (CRL-039). When
   the answer adds a full CRL (no issuingDistributionPoint) that names the issuer
   byte for byte, verification
   runs again before anything else is asked: its name and syntax do not
   establish authority or freshness, so only verification can tell which of
   the issuer's certificates it covers. A partition named after the issuer does
   not stop the round (CRL-033). A body naming a URL, one outside the
   request or a spelling of a point that fails screening included, is not an
   answer by certificate.
   A certificate whose issuer was already asked about is still asked: the
   engine keeps no record of issuers, and a source that stores CRLs by issuer
   answers the repeat itself (CRL-033). A list that is present but empty (a certificate the
   verifier could not name) asks nothing.
3. Verify again with what was added, or with a CRL of another key that now
   counts (CRL-080), and repeat steps 2 and 3 while a certificate not yet
   asked about is still reported without one. For a certificate without a
   usable CRL of its issuer's own key, CRLs of other keys are set aside until
   a failure names none left to ask about or the source stopped; from then on
   they are read for every certificate.
4. If evidence is still missing, the result is the verifier's own:
   `revocation_unknown`, a revocation, or the failure of a CRL a source
   could have replaced (`crl_expired`, `crl_not_yet_valid`, `invalid_crl`),
   or that of a file its catalog does not list.
   When the source aborted and that cut retrieval short (a certificate
   still named was never asked about, or was being asked about), an unknown
   status is `crl_fetch_aborted` (the verifier's message under
   `revocation_unknown`), and another of these keeps its code
   with `retrieval_aborted: true`
   (`crl-036-stale-local-source-abort-is-marked`,
   `crl-036-not-yet-valid-local-source-abort-is-marked`,
   `crl-036-unknown-critical-extension-local-source-abort-is-marked`). An abort
   that left nothing unasked changes nothing.

Three outcomes, and nothing in between:

- **The 65th report ends the run** (LIMIT-003) with `resource_limit_exceeded`,
  but where a definite result found before it stays (CRL-029).
- **The engine's retrieval limits are recorded and the run goes on** with
  the evidence gathered, so the verifier's result stands (LIMIT-T004):
  once the store holds the 32 MiB of roots and CRLs it may retain (supplied
  ones included), a further certificate is not asked and its points are
  recorded as not tried (`retrieval_trust_bytes`); a response with more than
  64 CRL bodies, or more bodies and failures together than 64 plus one per
  point offered (`MAX_RESPONSE_ENTRIES`), is not used: none of its bodies is
  loaded (each one that claims the certificate's issuer is kept as such, as a
  body over the size caps is, CRL-062) and none of its failures is listed,
  even when only the failures overflow, and each point it was offered is
  recorded with
  `crl_response_entries` (the first `Abort` in it is still recorded and
  stops retrieval); a body that would take the retained CRLs, supplied and
  fetched, past 64 is not loaded and is recorded with
  `retrieval_crl_artifacts`, and once the store holds 64 a further
  certificate is not asked and its points are recorded as not tried with
  that resource. Each entry is `resource_limit_exceeded` with
  `details.resource`, `limit`, `used` and `requested`.
- **Every other error about one listed point is no evidence from that point**:
  a URI over 2,048 bytes (`crl_url_bytes`); as OpenSSL and Bouncy Castle never
  fail a chain over one certificate's points, every other listed URI goes to
  the source, however many, and the report keeps 16 entries about points and 16
  about none per certificate (a source's first abort is always kept), counting
  the rest in one `resource_limit_exceeded` entry each (`crl_failure_entries`,
  `details.omitted`); it is not discovered (reasons,
  cRLIssuer, a relative or non-URI name), the
  certificate's cRLDistributionPoints is malformed (webpki skips it offline),
  the URI has control characters, whitespace or credentials, or is not an
  absolute URL so that it cannot be screened (reported with its own message;
  OpenSSL's `get_dp_url` takes only `http://` URIs, `apps/lib/apps.c:2833`,
  and Bouncy Castle fails on a relative one, `CrlCache.java:98`) (never passed to the source,
  logged or recorded; input hygiene, not transport policy; any valid scheme
  is passed; a source's own `url` detail is dropped, and a source must not
  put a URL in its message or other details), the response
  is not a CRL or is larger than allowed (not loaded, and a CRL envelope claiming the certificate's issuer still leaves its status unknown, CRL-062), or the source reports
  `denied`, `failed` or `unknown` (see below).
- **The source reporting `abort` stops retrieval**: nothing further is
  requested, and the run verifies with what it already has.

A source reports a request that produced no CRL as one of four kinds, and the
engine treats them so:

| Kind | Meaning, chosen by the source | Recorded as | Effect |
|---|---|---|---|
| `denied` | Its policy refuses this URL | `crl_fetch_denied` | Go on with other URLs |
| `failed` | The request was made and did not work | `crl_fetch_failed` | Go on |
| `unknown` | Anything it cannot classify | `crl_fetch_failed` | Go on |
| `abort` | It can do no more work (budget spent, deadline, cancelled) | `crl_fetch_aborted` | Request nothing more |

The kind is kept in each failure entry as `source_error`. The built-in
`HttpCrlSource` reports a blocked URL as `denied`, an ordinary request failure
as `failed`, and its spent request or byte budget, its deadline or a DNS
timeout as `abort`.

No evidence never accepts anything: the next verification still requires
evidence for every selected certificate. Each such point is listed in
`crl_retrieval.failures` with the certificate's SHA-256, the URL when there is
one (the `url` member is left out otherwise, never `null`, as an artifact's is), and the error's code, stage, message, details and causes. A URL is
offered for each certificate that lists it, and what the source answered for
that certificate is recorded under it (CRL-051, CRL-095): the built-in source fetches
it once per verification and returns the same body or failure for each. An unsupported point is skipped on its own, so a plain URI
beside it is still requested (`crl-033-fetch-mixed-point-requests-plain-uri`). A
response identical to a CRL already loaded adds nothing and does not trigger
another verification, unless a CRL of another key now counts (CRL-080). A body that does not load, or that the retained-CRL cap
drops, is not skipped silently when it is a CRL envelope claiming the issuer of
the certificate asked about:
it might be the CRL that revokes it, so the issuer's status is unknown, even
beside another current CRL of the issuer that lists nothing, unless a usable
CRL that the issuer's key on the path signed and that is newer decides ([CRL-061](crl.md#crl-061-a-retrieved-body-that-does-not-load-leaves-its-issuers-status-unknown-unless-a-newer-crl-decides)).
So is a body rssig drops unread, over the size caps or in a response past the
entry bound ([CRL-062](crl.md#crl-062-a-retrieved-body-rssig-drops-unread-leaves-its-issuers-status-unknown-as-one-that-does-not-load-does)):
the body is scanned for its CRL envelopes, and only what an envelope claims for that issuer is kept (a later over-cap body of a `fetch_each` source is scanned as it passes, and a kept body `HttpCrlSource` refuses a later request is scanned from its memory, `CrlResponse::note_unread_body`).

When evidence stays missing the result is the verifier's own
`revocation_unknown` (with `details.unusable_crl` naming the most specific CRL
that exists but could not be used, if any), as without `--fetch-crls`, unless an aborted source left a certificate
without a CRL unasked or cut its request short ([CRL-047](crl.md#crl-047-an-aborted-source-stops-retrieval-and-is-reported-as-crl_fetch_aborted)):
then it is `crl_fetch_aborted` (with the verifier's message in
`details.revocation_unknown`), so that "the source gave up" is distinct from
"no CRL was available". A good result is still returned if the CRLs gathered
before the abort are enough. `crl_fetch_denied` and `crl_fetch_failed` appear
only inside `crl_retrieval.failures`, never as the result.

Certificates that all lack a CRL are asked about in path order, in one round
(`crl-033-fetch-asks-each-certificate-without-crl`). A response that is not a
CRL, or a failed request, is no evidence while another listed point of the
same certificate supplies it
(`crl-033-fetch-bad-response-is-no-evidence-beside-another-point`). Supplied CRLs
stay loaded beside the fetched ones.

Success is only ever the result of a pass with revocation required. A run
verifies once when the supplied CRLs settle it and none of another key was
set aside (CRL-080). A run that reaches a request
also verifies once without revocation before the first request (the
whole-input integrity and trust check), and once more for each retrieval round
that adds a CRL or lets one of another key count (CRL-080), once where those
of other keys that were set aside are read, and once at the end where the
source stopped while one waits: at most 4 plus the number of rounds in all. All passes share
the count of 64 reports (LIMIT-003), so retrieval mode can reach it earlier than
offline mode.
It does not exhaustively fetch evidence for alternative paths if the final path
search would prefer a different path. Missing embedded intermediates still fail;
AIA issuer fetching is a separate follow-up.

Distribution points follow the [RFC 5280 CRLDistributionPoints structure](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13).
This initial profile accepts full URI names for direct, complete CRLs. Relative
names, reason partitions, indirect CRL issuers and non-URI names are not
discovered: each such point yields no evidence and is listed in
`crl_retrieval.failures`, while other plain URI points of the same certificate
are still requested. Successfully retrieving an
artifact never implies that its signature or revocation status is valid.

## Provider boundary

The engine's optional `retrieval` feature enables `rssig_engine::retrieval`; it
has no transport. The application's `crl-fetch` feature adds the default
source, `rssig::crl::HttpCrlSource`, and `cli` includes it. The parser and
`verify-core` remain usable without network dependencies or std.

- `crl_distribution_points(&x509::Certificate)` decodes URI discovery metadata and
  fails at the first unsupported point; retrieval itself skips such points one
  by one.
- `CrlSource` is the single interface through which the engine obtains CRLs,
  asked once per certificate that lacks a usable CRL, or that only a CRL of another key of its issuer clears (CRL-033): `crls(&CrlRequest)` receives the certificate
  (DER, as the input holds it, PATH-031), its issuer name (DER, the decoded name encoded as a CRL's issuer is read, so it is the key for a store of CRLs by issuer and may differ from the issuer bytes inside `certificate`, like
  OpenSSL's `lookup_crls`), its supported listed URIs in order (a hint:
  each once, deduplicated after normalization, including URIs offered for
  another certificate earlier in the verification) and a byte budget for the
  whole response. Reusing an earlier answer is the source's. It returns a
  `CrlResponse` of zero or more `SourcedCrl` bodies (bytes, and optionally the
  URL and redirect target they came from) plus per-URL `failures`, or a
  `CrlSourceError` for the whole request. A body or failure naming a URL
  answers the listed point it equals once both are normalized as URLs (the
  WHATWG serialization of the `url` crate), so a source may report the
  normalized form; the report keeps the source's spelling when it passes
  screening, and otherwise records the point as listed (CRL-055). Every error carries one of the four
  kinds above (`CrlSourceErrorKind`), a message, an optional URL and optional
  details. A source never returns a trust verdict.
- The engine applies no transport rule: every listed URI, of any scheme, is
  passed to the source, which alone decides where it may look and how (HTTP,
  HTTPS, LDAP, a proxy, a cache, a directory of CRLs by issuer), and refuses
  the rest as `denied`. A source that fetches by URL must screen them, since they
  come from the certificates of the file being verified and can name
  `file:` URLs or internal addresses: `rssig::crl::check_public_http_url`
  applies the built-in source's URL policy. A custom source therefore owns its own destination
  safety. Implementations must bound their own I/O, allocation, latency and
  number of requests per verification (the engine keeps no total of requests,
  CRL-039, CRL-092; `HttpCrlSource` stops at 64, and a source reports its own spent
  allowance as `abort`); the engine independently checks every size.
- `fetch_each(&request, |url, max_bytes| ...)` builds a response for a source
  that works URL by URL: it asks for each listed URI in order, with the bytes
  still allowed, and stops at the first `abort`. `HttpCrlSource` uses it. A body
  over what was allowed is passed on whole only the first time in a request;
  each later one is reported as a failure without its bytes, after its CRL
  envelopes are read for what they claim for the request's issuer, which the
  engine keeps ([CRL-062](crl.md#crl-062-a-retrieved-body-rssig-drops-unread-leaves-its-issuers-status-unknown-as-one-that-does-not-load-does)).
- `CrlResponse::note_unread_body(&request, &body)` does the same for a body a
  source holds and reports as a failure for a limit of its own, whatever the
  limit: it reads the envelope of `body` for the request's issuer and keeps
  what it claims, bounded as `fetch_each`'s is.
  `HttpCrlSource` uses it for a kept body it will not return to a later request
  (over that request's room, past the replay allowance, or past the 64 bodies of
  a response; CRL-T118).
- `CrlRequest`, `CrlResponse`, `SourcedCrl`, `CrlSourceError` and
  `CrlSourceErrorKind` are `#[non_exhaustive]`, so fields and kinds can be
  added without breaking sources; build them with their constructors
  (`CrlRequest::new` lets a wrapping source delegate to another).
- `verify_with_crl_source(bytes, filename, options, source)` performs the complete
  flow above. It requires configured trust and required revocation. It clones
  the supplied store; fetched certificates never become roots, and the caller's
  store is not modified.
- `cli::run_with_crl_source(argv, stdout, stderr, source)` injects a source into the
  in-process CLI. The provider is called only with `--fetch-crls`.

## Where the engine ends and the application begins

rssig follows OpenSSL's boundary. Its verifier only asks for CRLs by certificate
(`get_crl`, `lookup_crls`, `x509_vfy.c:2228`) and judges what comes back; the
application, which in OpenSSL is a callback (`apps/lib/apps.c:2870-2908`,
`apps/verify.c:220-221`) and in Bouncy Castle the fetch helper (`CrlCache.java`),
decides what to fetch, from where and how much. Here the boundary is also a
package boundary: the engine is `rssig-engine` (`engine/src/retrieval.rs` and
the verifier), and the application is the `rssig` package and the `CrlSource`
it injects: `HttpCrlSource` (`src/crl.rs`) in the CLI, or one the library user
writes
([CRL-023](crl.md#crl-023-the-source-decides-transport-the-core-screens-hygiene-only),
[CRL-039](crl.md#crl-039-fetch-limits-bound-one-verification)).

| Decision | Owner |
| --- | --- |
| Which certificates lack a CRL, what to ask about, in what order, and asking each certificate once (CRL-033) | Engine |
| Reusing an earlier answer for a repeated point or issuer (CRL-051) | `CrlSource` |
| Whether a returned CRL is evidence: authentication, scope, freshness, issuer matching (CRL-048) | Engine |
| Failing closed: no evidence is `revocation_unknown`, never an acceptance | Engine |
| What a source's `Abort` means: ask nothing further, report `crl_fetch_aborted` (CRL-047) | Engine |
| The report: every listed point accounted for, in a fixed order (CRL-049), with only URLs about the request's points (CRL-055, CRL-096) | Engine |
| Hygiene screening of listed URIs before a source sees them (CRL-038) | Engine |
| Sizes of what a source returns: 8 MiB a body, 32 MiB combined, 64 entries a response, retained CRLs (CRL-045, CRL-093) | Engine; a source is not trusted to bound them |
| Which URLs to try, which schemes, destinations, redirects, DNS, TLS, proxies, caches (CRL-023, CRL-037) | Source |
| How many requests and distinct URLs per verification, time, bytes on the wire (CRL-039, CRL-092) | Source |
| Renewing those allowances for each file or call: `begin_verification` | Source, called by the engine |
| Which flags build which source, `--fetch-crls`, one source for each file | Application (`rssig::cli`) |

A rule belongs in the engine when it judges evidence or protects what the
engine itself records and returns, and in the source when it is fetch policy: a
limit on how much to fetch, how often or for how long. A source reports a limit
it reaches as `abort` with `details.resource`, and the engine reacts to the
kind, never to the number. A new retrieval limit therefore goes in
`HttpCrlSource` and in the rustdoc a custom source reads, not in `Retrieval`.
The engine keeps no rule OpenSSL lacks for reusing an earlier answer: every
certificate that lacks a CRL is asked, and reuse is the source's (CRL-033,
CRL-051).

## Built-in HTTP policy

`HttpCrlSource` is the built-in `CrlSource`, used by the CLI. The policy below
is its own, not the engine's. It uses Rust URL/HTTP parsing with std sockets. It performs no native
cryptography and uses no subprocesses, system proxy settings, cookies or TLS.
HTTPS, LDAP, FTP and file URLs are unsupported. HTTPS support needs a separately
reviewed pure-Rust TLS backend; no TLS downgrade is attempted.

| Boundary | Limit/policy |
| --- | --- |
| Scheme and port | HTTP, port 80 only |
| URL | At most 2,048 bytes; no credentials, fragments, whitespace (anywhere, including around the URL), control characters or backslashes |
| Destinations | Reject single-label names; names ending in the labels `localhost`, `local`, `home.arpa`, `invalid`, `test`, `example`, `onion` or `alt`, or in the privately used labels `intranet`, `internal`, `private`, `corp`, `home`, `lan` or `localdomain` (whole labels); nonpublic/reserved literal addresses; and an entire DNS answer containing nonpublic addresses. A denied host is reported as not public |
| DNS | At most 16 answers; selected checked address is pinned directly to the TCP connection |
| Redirects | At most three per artifact; resolve, revalidate and pin every new destination |
| Requests | At most 64 requests to the source and 64 distinct URLs per verification (`MAX_SOURCE_REQUESTS`, a call counted at the first point it fetches; past the cap that point is answered with the abort, `crl_requests`; `MAX_SOURCE_URLS`, `crl_source_urls`; each an `Abort` source error), and 16 HTTP hops per verification (redirects included; `MAX_HTTP_REQUESTS`, `crl_http_requests`) within 32 MiB read from the network (`MAX_NETWORK_BYTES`, `crl_network_bytes`), and 16 MiB of kept bodies returned again for later certificates (`MAX_REPLAY_BYTES`, `crl_replay_bytes`, a `Denied` source error); all are the built-in source's own constants in `rssig::crl`, not the engine's |
| Response entries | At most 64 CRL bodies, and bodies and failures together at most 64 plus one for each point the request offered, in one source response (`crl_response_entries`, `MAX_RESPONSE_ENTRIES`) |
| Response | At most 8 MiB per artifact; do not allocate from Content-Length |
| Loaded CRLs | At most 64 supplied and fetched artifacts combined |
| Combined trust evidence | At most 32 MiB of roots and CRLs the verification's store holds (supplied and retrieved, after exact-DER deduplication); a body that does not load, or repeats a CRL already held, adds nothing to the CRLs (a body that does not load, that the retained-CRL cap drops, or that rssig drops unread, and claims the issuer of the certificate asked about is also kept as what it claims, CRL-061, CRL-062), and each request's bodies are bounded by what is left |
| Wire bytes | At most 32 MiB of response headers and bodies per verification for the built-in HTTP source |
| Request | `GET <path>[?query] HTTP/1.1` with only `Host`, `Accept: application/pkix-crl, application/octet-stream` and `Connection: close`; one request per connection. HTTP/1.1 since CRL-T086, by the owner's decision of 2026-12-02 ("yes http 1.1"): www.microsoft.com answers an HTTP/1.0 request `426 Upgrade Required`, so before it no CRL served from www.microsoft.com (`/pkiops/crl/...`) could be fetched, and a Microsoft-signed file whose CRLs are served there ended `revocation_unknown` under `--fetch-crls` (Microsoft's other CRL hosts were not checked). To this request it answers `HTTP/1.1 200 OK` with `content-length`, `content-type: application/octet-stream` and `connection: close`, no chunked or content encoding, and closes the connection (checked 2026-12-02 on `/pkiops/crl/Microsoft%20Time-Stamp%20PCA%202010(1).crl`). The version asked for changes no response rule below: an HTTP/1.0 or HTTP/1.1 status line is read the same way (`bounded_response_framing_requires_exact_supported_body` runs each response under both). The request bytes are pinned by `the_request_is_http_1_1_with_host_accept_and_connection_close`, and `a_server_that_refuses_http_1_0_with_426_still_serves_the_crl` runs the whole fetch against a local server that answers HTTP/1.0 with 426. A status other than 200 or a redirect, in a head that parses within the header limits, is reported as itself (`details.http_status`) whatever its framing, since its body is never read (`a_refused_status_is_reported_as_itself_whatever_its_framing`) |
| HTTP headers | At most 16 KiB and 64 fields. A response is refused in this order: a head that is cut short or whose read fails (`crl_fetch_failed`; a read past the wire-byte budget or the deadline fails as those limits do), over 16 KiB (`resource_limit_exceeded`, `details.resource` `crl_http_headers`), or that does not parse, malformed or over 64 fields (`crl_fetch_failed`), with no `http_status` (`a_refused_status_is_reported_as_itself_whatever_its_framing`); then a status other than 200 or a redirect, including an interim 1xx, fails as itself (`details.http_status`) and nothing else in its head is judged (`an_interim_1xx_response_is_still_the_status_that_fails`; reading past a 1xx, as RFC 9110 section 15.2 asks of an HTTP/1.1 client, is CRL-T087); then, on a 200 or a redirect, chunked or encoded framing; then a duplicate or invalid Content-Length or Location (a 200 too, though it uses no Location: kept from before CRL-T086, fail closed); then a redirect without Location |
| HTTP bodies | HTTP 200 only; identity, EOF-terminated body; Content-Length, if present, must match exactly |
| Unsupported framing | Chunked transfer and content encodings fail closed on a 200 or a redirect, under HTTP/1.1 too (CRL-T087 asks whether to decode chunked bodies and follow such redirects) |
| Time | 30 seconds per verification, starting with its first fetch (restarted by `begin_verification`); after them, or after a DNS timeout (a lookup that used its whole five-second wait closes the source; one cut short by the deadline spends only that verification, until a reused source has abandoned four lookups, the last of which closes it), the source reports `abort`: no further request is made, and the result is `crl_fetch_aborted` when that left a certificate unasked or cut its request short ([CRL-047](crl.md#crl-047-an-aborted-source-stops-retrieval-and-is-reported-as-crl_fetch_aborted)); each DNS/connect/read/write wait is capped at five seconds and the remaining lifetime |

The engine offers a source every listed point (CRL-024), and the built-in source fetches at most 16 per request (`MAX_POINTS_PER_REQUEST`), counting only points it does not answer from the verification's memory: the others are `Denied` with `details.resource` `crl_request_points`, cost no HTTP request and no distinct-URL slot, so one certificate cannot spend the allowances the others need.

PEM responses can contain multiple CRLs. After each body is loaded, the
combined retained count is checked after exact-DER deduplication and before
final verification. A body past it is not loaded: its CRLs are dropped again
and it is recorded in `crl_retrieval.failures` as `resource_limit_exceeded`,
resource `retrieval_crl_artifacts` (a body naming no URL may instead be
recorded for the listed points it left, with their URLs, as CRL-094 says);
`used` counts previously retained CRLs and
`requested` counts distinct CRLs the body would have added. Its artifact keeps
its download provenance, and the verifier's result with the evidence held
stands (LIMIT-002; `limit-002-65-fetched-crls-are-not-loaded`, `limit-002-64-fetched-beside-a-supplied-crl-are-not-loaded`). Once the
store holds 64 CRLs, supplied ones included, a further certificate is not
asked (`limit-002-a-store-of-64-crls-asks-nothing`).

The built-in source's HTTP limits bound one verification, not a batch or a
reused instance: the CLI makes a source for each file, and the engine calls
`CrlSource::begin_verification` first, so in the CLI the 16 requests, 32 MiB and 30 seconds start again for each file and
what earlier files fetched never costs a later file its CRL. OpenSSL
(`apps/lib/apps.c` `crls_http_cb`: size, timeout and redirect count per fetch)
and Bouncy Castle (`CrlCache`: timeouts per connection, no request or byte
counters) likewise charge nothing from one validation to the next, and the
owner chose this over a batch-wide bound. A batch is therefore bounded by its
file count (a slow CRL host can cost each file up to 30 seconds), so a batch
over untrusted files should be split or run under the caller's own timeout.
In an instance a caller of the library reuses, two states persist. After a DNS
timeout in which the lookup had its whole five-second wait the source stays
closed (see below), and each later verification that needs a CRL is reported
`crl_fetch_aborted` without a request. A lookup the verification's remaining deadline cut short
spends that verification only, and the next is served; the source counts
such lookups and closes at the fourth. Both rules read counts and the wait
given, never whether an abandoned lookup has finished, so they do not
depend on thread timing (they do depend on how much of the 30 seconds the
earlier fetches left, as the deadline always has), and they keep at most four unfinished resolver threads.
There is no persistent HTTP or disk cache. The built-in source keeps each URL's
outcome for one verification (CRL-095), so a point several certificates list
is fetched once; final validation checks all
freshness against the caller's validation time. Other invocations fetch again.
HTTP cache headers cannot override signed CRL validity.

The OS resolver has no cancellable std API. DNS runs in a worker with a bounded
wait; a timeout after the whole wait permanently closes the source to further
requests, and one cut short by the deadline ends only that verification (the
fourth abandoned lookup of a source closes it too). At most four
unfinished resolver workers can remain for a source, and one for each file of a
command. A worker cannot open a socket
or fetch a CRL itself. This bounds the CLI wait but does not cancel the platform
resolver's internal work. IP restrictions describe the built-in address policy,
not a replacement for an application's network routing/firewall policy.

## Results and evidence

An accepted file's result of a retrieval-mode verification includes optional `crl_retrieval.artifacts`:
the `certificate_sha256` the source was asked about, the `url` it names, if
any, the `final_url` (`url` unless a redirect changed it), the response
`sha256`, and `bytes`. A `url` is recorded only when it normalizes to one of
the request's points: as the source spelled it when that spelling passes
screening, and otherwise as the point is listed, never as given (a source
built on `fetch_each` reports each body under the point as listed, and
another URL its closure named, such as a mirror, as its `final_url` when the
closure set no `final_url`, the URL passes screening and it does not
normalize to the point, CRL-097). A failure the source names by a spelling of a
point that fails screening is recorded under the point as listed too. A `final_url`
is absent when the body names no `url` or one outside the request, and when
the target the source reported is not fit to record; a target that is a
withheld spelling of the body's own point is no redirect and is recorded as
`url`. An artifact
without a `url` is a body naming no URL (an answer by certificate when it
loaded a CRL of the issuer, CRL-034) or one naming a URL outside the request
(CRL-096); neither carries a `final_url`. A failure's `url` is left out in the
same cases (an entry about no point, or about a URL outside the request), and
is never written as `null` (CRL-T029).
The list can be empty when supplied artifacts cover every selected issuer.
These are retrieval provenance fields, not individual CRL verification verdicts.
A retrieved CRL that loaded is one of the result's CRLs, after the supplied
ones (`Verification::crls`; the result's `crls`, written with
`--include crls`), where nothing tells it from a supplied one; full chain
revocation remains required. Response hashes cover the original response
bytes, including PEM if supplied, while a `crls` entry's `sha256` is of the
CRL's DER.

Points that yielded no evidence are listed in `crl_retrieval.failures` (omitted
when empty), on success and in failure `details.crl_retrieval`; a successful
result can therefore show that some requests failed or were denied without
that evidence being needed. Missing evidence is `revocation_unknown`, unless an aborted source left a certificate without a CRL unasked or cut its request short, which is `crl_fetch_aborted` ([CRL-047](crl.md#crl-047-an-aborted-source-stops-retrieval-and-is-reported-as-crl_fetch_aborted)).
The engine's retrieval limits are failure entries with `resource_limit_exceeded`; only a 65th report, a ninth CRL signer (LIMIT-011) or a CRL signature check past 1,024 (LIMIT-012) ends the run with that code. Successfully downloaded artifacts remain visible in
failure `details.crl_retrieval`.
Malformed, stale, forged or revoked evidence retains existing verifier error
codes. CLI failures remain ordered entries in one JSON document, without partial
success reports. Host input and retained-output limits still apply.

Committed fixtures have deterministic test-only keys and reserved URLs. Portable
`crl_responses` case mappings and the injected CLI API supply local response
fixtures, keeping Cargo tests offline. Tests authenticate good/revoked/forged/
expired artifacts, check that the engine passes every listed URI to the
source and that the built-in source refuses private destinations and other
schemes before any network access, require
signature/trust checks before retrieval, exercise timestamp/bundle/intermediate
paths, and check HTTP framing, response/header bounds and deadline policy using
in-memory inputs. No fixture is executed, installed, or used to contact a live
CRL endpoint. This does not establish Windows policy equivalence or broad online
interoperability.
