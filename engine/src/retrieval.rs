//! Opt-in CRL discovery and retrieval through an injected [`CrlSource`]. No
//! fetched artifact is a trust anchor. The engine has no transport: the
//! application supplies the source (the `rssig` package's `HttpCrlSource` is
//! the default one).
pub use crate::domain::CrlSourceErrorKind;
use crate::{
    TrustStore,
    asked::AskedCertificate,
    domain::*,
    result::{Rejection, Signature, Verification},
    verify::{VerifyOptions, budget::Budget, verify_inner_budget},
};
use std::collections::{BTreeMap, BTreeSet};
use x509_cert::{
    Certificate,
    ext::pkix::{
        CrlDistributionPoints,
        name::{DistributionPointName, GeneralName},
    },
};

/// The most bytes of one CRL body the engine accepts from a source.
pub const MAX_CRL_BYTES: usize = 8 * 1024 * 1024;
/// The most bytes of roots and CRLs, supplied and fetched together, that one
/// verification retains: what its store holds, so a body that does not load,
/// or repeats a CRL already held, adds nothing. A source's own wire-byte
/// total is its own.
pub const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;
/// The listed distribution points of one certificate that the strict
/// [`crl_distribution_points`] accepts. The engine offers a source every point
/// (CRL-024); a source decides how many it tries. Not a request total: the
/// engine keeps none (CRL-039).
pub const MAX_LISTED_URLS: usize = 16;
/// Failure entries the report keeps for one certificate, for the entries about
/// a point and for those about none each; further ones are
/// counted in one entry (`details.omitted`), CRL-024. A bound on the report,
/// not on what is offered to a source.
const MAX_FAILURES_PER_CERTIFICATE: usize = 16;
/// The most CRLs, supplied and fetched together, one verification's store
/// retains after exact-DER deduplication. A body that would take it past this
/// is not loaded.
pub const MAX_RETAINED_CRLS: usize = 64;
/// Points the log line for one request names; it always gives the count.
const LOGGED_POINTS: usize = 16;
/// CRL bodies and failures one [`CrlResponse`] may carry together, besides one
/// for each point the request offered.
pub const MAX_RESPONSE_ENTRIES: usize = 64;

/// The single interface through which the engine obtains CRLs, asked once per
/// certificate that lacks a usable CRL, or that only a CRL of another key of
/// its issuer clears (CRL-007) (unless the CRL bytes or the CRLs the
/// verification retains are at or over their cap, when it is not asked), with
/// every point it lists, like
/// OpenSSL's `get_crl` (by certificate) or `lookup_crls` (by issuer name).
/// The engine reuses no earlier answer: a source that wants to answer a
/// repeated point or issuer without new work keeps its own cache, as an
/// OpenSSL lookup callback does (CRL-033). A source returns untrusted bytes, never a trust or revocation
/// verdict: the engine authenticates every CRL and applies no transport rule
/// of its own. Where CRLs come from, and how (HTTP, HTTPS, LDAP, a proxy, a
/// cache, a local directory keyed by issuer), is the source's decision;
/// the `rssig` application's `HttpCrlSource` is the default one, and
/// [`fetch_each`] adapts any per-URL fetch. A source must bound its own I/O and allocation by
/// [`CrlRequest::max_bytes`], its own number of requests per verification
/// (the engine keeps no total, CRL-039; see the application's
/// `MAX_SOURCE_REQUESTS` for the default source's) and finish in finite time; the engine still checks
/// every size.
///
/// A source reports what produced no CRL with a [`CrlSourceError`] of one of
/// four kinds ([`CrlSourceErrorKind`]): per URL inside a [`CrlResponse`], or
/// for the whole request as `Err`. `Denied`, `Failed` and `Unknown` mean only
/// that nothing came from there: the engine records it and goes on. `Abort`,
/// anywhere, means the source can do no more work; the engine asks nothing
/// further and verifies with what it has. See `docs/crl-retrieval.md`.
pub trait CrlSource {
    /// Called once at the start of each verification that may ask this
    /// source, before any request. A source that keeps allowances for one
    /// verification (requests, bytes, a deadline) starts them afresh here, so
    /// that reusing it across files or calls never charges one to the next.
    /// `HttpCrlSource` does; the default does nothing. A source that
    /// delegates to another (a cache in front of `HttpCrlSource`, say) must
    /// forward this call, or the inner source's allowances are never renewed.
    fn begin_verification(&mut self) {}
    fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError>;
}

/// What the engine needs CRLs for: one selected certificate.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct CrlRequest<'a> {
    /// The certificate, DER, as the input holds it: the bytes it was decoded
    /// from, so their SHA-256 is the `sha256` of the certificate's report
    /// even for a certificate that does not re-encode to itself (PATH-031,
    /// CRL-T109).
    pub certificate: &'a [u8],
    /// Its issuer Name, DER: the decoded name encoded, as a CRL's issuer is
    /// read, so it is the key a store of CRLs by issuer looks up. For a name
    /// whose SET OF is out of DER order it is the sorted form, which is not
    /// the issuer's bytes inside `certificate` (CRL-T109).
    pub issuer: &'a [u8],
    /// Its supported cRLDistributionPoints URIs, in listed order, each once
    /// (compared after normalization), including those offered for another
    /// certificate earlier in this verification. A hint: a source may use
    /// them, ignore them, answer a repeat from its own cache, or find CRLs
    /// elsewhere.
    pub distribution_points: &'a [String],
    /// The most bytes the whole response may have.
    pub max_bytes: usize,
}
impl<'a> CrlRequest<'a> {
    /// For sources that delegate to another source.
    pub fn new(
        certificate: &'a [u8],
        issuer: &'a [u8],
        distribution_points: &'a [String],
        max_bytes: usize,
    ) -> Self {
        Self {
            certificate,
            issuer,
            distribution_points,
            max_bytes,
        }
    }
}

/// CRLs a source found for a request, and what produced nothing.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct CrlResponse {
    pub crls: Vec<SourcedCrl>,
    /// Per-URL problems; the engine records each. An `Abort` here stops
    /// retrieval like an `Err` of that kind.
    pub failures: Vec<CrlSourceError>,
    /// What `fetch_each` read of the over-cap bodies it dropped after the
    /// first, and what a source had read with [`Self::note_unread_body`]
    /// (CRL-062).
    pub(crate) unread: UnreadClaims,
}

/// What `fetch_each` read of the over-cap bodies it dropped after the first
/// of a request, and what a source had read of a body it holds back
/// ([`CrlResponse::note_unread_body`]) (CRL-062): the claims of their CRL envelopes for the request's
/// issuer, and how many bytes were read to find them, which the engine
/// charges to the work budget. A body is reported as a failure without its
/// bytes (CRL-046), so a response cannot pile them up; its envelope is read as
/// it passes, one block at a time, and only the claims are kept: at most
/// `MAX_REFUSED_PER_ISSUER` markers and the one that always counts, as the
/// store keeps those of a body the engine read itself.
#[derive(Clone, Debug, Default)]
pub(crate) struct UnreadClaims {
    pub(crate) markers: Vec<crate::trust::RefusedCrl>,
    /// The bytes of the bodies read.
    pub(crate) read: usize,
    /// The issuer's markers are the one that always counts: nothing more
    /// can change them, so no further body is read.
    saturated: bool,
}
impl UnreadClaims {
    /// Read `body` for what its CRL envelopes claim for `issuer`.
    fn read_body(&mut self, body: &[u8], issuer: &[u8]) {
        if self.saturated {
            return;
        }
        self.read = self.read.saturating_add(body.len());
        // Nothing is held here: what the store holds is left out when the
        // engine takes the markers (`TrustStore::note_unread_markers`).
        self.saturated = !crate::trust::note_body_in(&mut self.markers, &|_| false, body, issuer);
    }
}
impl CrlResponse {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_crl(mut self, crl: SourcedCrl) -> Self {
        self.crls.push(crl);
        self
    }
    pub fn with_failure(mut self, failure: CrlSourceError) -> Self {
        self.failures.push(failure);
        self
    }
    /// Tells the engine what a body the source holds and does not return
    /// claims, for a source that reports it as a failure instead, because
    /// returning it would break a limit of the source's own (a replay past
    /// its allowance, a body over the request's room, a response past
    /// [`MAX_RESPONSE_ENTRIES`]): the body
    /// may be a CRL of the request's issuer that revokes the certificate, and
    /// a failure alone leaves it no evidence (CRL-062). The envelope of
    /// `body` is read now, against [`CrlRequest::issuer`], and what it claims
    /// is kept with the response, as [`fetch_each`] keeps what it reads of the
    /// later over-cap bodies; the engine charges the bytes read to the work
    /// budget when it takes the response, and a run it cannot afford ends
    /// with `resource_limit_exceeded`. The failure for the body is the
    /// source's to report, as before. A body that is no CRL envelope or claims
    /// another issuer leaves nothing; once the issuer's markers always count,
    /// no more body is read. The reading is bounded by the length of `body`.
    ///
    /// The envelope is read as the body is, whole: a body cut short (a prefix
    /// of a CRL) has no complete outer SEQUENCE and leaves nothing.
    ///
    /// What is kept stays in the response, which a source returns as it is
    /// built or edits in place (CRL-T120 tracks combining two).
    pub fn note_unread_body(&mut self, request: &CrlRequest<'_>, body: &[u8]) {
        self.unread.read_body(body, request.issuer);
    }
    /// The bytes read so far for [`fetch_each`]'s later over-cap bodies and
    /// [`Self::note_unread_body`], which the engine charges to the work budget
    /// when it takes the response. A source that bounds its own reading, or
    /// tests that it reads each body once, can look at it.
    pub fn unread_bytes(&self) -> usize {
        self.unread.read
    }
}

/// One response body: DER or PEM, possibly several CRLs.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SourcedCrl {
    pub bytes: Vec<u8>,
    /// Where it was obtained, if from a URL: one of the request's points,
    /// in any spelling that normalizes to it. Provenance only. A spelling
    /// that fails screening is recorded as the point as listed. A URL none of
    /// the request's points normalize to is not recorded, nor is `final_url`
    /// then: the body is reported without them, answers no point and is no
    /// answer by certificate (CRL-055).
    pub url: Option<String>,
    /// Where it actually came from, when a redirect (or a source's own
    /// choice, such as a mirror) changed `url`. A withheld spelling of the
    /// body's own point is no redirect: it is recorded as `url` is. Another
    /// target that fails screening is not recorded, even one naming another
    /// listed point. Not recorded for a body
    /// naming no `url`, whatever it names, a mirror the source chose for a
    /// body it looked up by certificate or issuer too (CRL-055).
    pub final_url: Option<String>,
}
impl SourcedCrl {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            url: None,
            final_url: None,
        }
    }
    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }
    pub fn with_final_url(mut self, final_url: impl Into<String>) -> Self {
        self.final_url = Some(final_url.into());
        self
    }
}

/// Why something a [`CrlSource`] tried produced no CRL: one of the
/// restricted [`CrlSourceErrorKind`]s, a message, the URL when there is one,
/// and optional details, all reported in the failure entry.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct CrlSourceError {
    pub kind: CrlSourceErrorKind,
    pub message: String,
    /// The request's point it is about, if any, in any spelling that
    /// normalizes to it; one that fails screening is recorded as the point as
    /// listed. A URL none of the request's points normalize to is not
    /// recorded: the failure is reported as it is, without it, and answers
    /// no point (CRL-055).
    pub url: Option<String>,
    /// Optional structured context, reported with the failure.
    pub details: std::collections::BTreeMap<String, serde_json::Value>,
}
impl CrlSourceError {
    pub fn new(kind: CrlSourceErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            url: None,
            details: Default::default(),
        }
    }
    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }
    /// Add a detail, replacing any value under `key` unless the value is
    /// `null`, which is never recorded. The value is a [`DetailValue`](crate::detail::DetailValue),
    /// as for `VerificationError::detail`: an `Option`, `()` or a float is a
    /// compile error, not a `null` written at run time. A value that may be
    /// absent goes through [`detail_if_some`](Self::detail_if_some)
    /// (LIB-T030). A `null` in a `Value` is dropped, as for
    /// `VerificationError::detail` (LIB-T031): see there for what that leaves.
    ///
    /// ```compile_fail,E0277
    /// use rssig_engine::retrieval::{CrlSourceError, CrlSourceErrorKind};
    /// CrlSourceError::new(CrlSourceErrorKind::Failed, "x").detail("absent", None::<&str>);
    /// ```
    pub fn detail(
        mut self,
        key: impl Into<String>,
        value: impl crate::detail::DetailValue,
    ) -> Self {
        crate::detail::record(&mut self.details, key.into(), value.into());
        self
    }
    /// Record `value` under `key` when it is present and leave `details`
    /// unchanged when it is `None`, so an absent value is never written as
    /// JSON `null` (LIB-T030).
    pub fn detail_if_some(
        self,
        key: impl Into<String>,
        value: Option<impl crate::detail::DetailValue>,
    ) -> Self {
        match value {
            Some(value) => self.detail(key, value),
            None => self,
        }
    }
    /// The verification error this failure is reported as. `details.url` is
    /// the engine's to set, from [`Self::with_url`] and only when that URL
    /// passes its screening, so a `url` detail of the source's is dropped.
    /// The message and the other details are reported as given, less any
    /// `null` (LIB-T031): a source must not put a URL in them.
    fn into_error(self) -> VerificationError {
        let mut error = error(self.kind.code(), self.message);
        // A source may have written `null` into the public map directly; it
        // is dropped here, so none reaches a result (LIB-T031).
        for (key, value) in self.details {
            crate::detail::record(&mut error.details, key, value);
        }
        error.details.remove("url");
        error
    }
}

/// Builds a [`CrlResponse`] for a source that works URL by URL: calls `fetch`
/// for each of the request's distribution points in order, with the bytes
/// still allowed (at most [`MAX_CRL_BYTES`] each), and stops at the first
/// `Abort` or once the request's byte allowance is spent; the points left are
/// not answered, and the engine records them as not tried. Each answer
/// becomes a [`SourcedCrl`] or a failure under the point it was fetched
/// for, as listed, so no answer's `url` is outside the request (CRL-055):
/// another `url` that `fetch` set on a body becomes its `final_url` when
/// `fetch` set no `final_url`, the URL passes screening and it does not
/// normalize to the point (otherwise it is dropped), and one on a failure
/// is replaced. It tries every point the request carries: the engine offers
/// every URI a certificate lists (CRL-024), so a source built on it bounds
/// its own count of points per request, as the application's
/// `HttpCrlSource` does.
///
/// A body over what was allowed is passed on whole only the first time in a
/// request, for the engine to reject and report; each later one is reported
/// as a failure without its bytes, so a response cannot pile them up. Its CRL
/// envelope is read first, against [`CrlRequest::issuer`], and what it claims
/// is kept with the response for the engine, which charges the read to the
/// work budget: a body that may be the issuer's revoking CRL is not skipped
/// as no evidence because of where it stood in the response (CRL-062).
///
/// What is read is kept in the response, which a source returns as it is built
/// or edits in place: one it rebuilds (`CrlResponse::new()` with the bodies
/// and failures of this one) leaves the claims behind (CRL-T120). A body the
/// source holds and answers with a failure itself is noted with
/// [`CrlResponse::note_unread_body`].
pub fn fetch_each(
    request: &CrlRequest<'_>,
    mut fetch: impl FnMut(&str, usize) -> Result<SourcedCrl, CrlSourceError>,
) -> CrlResponse {
    let mut response = CrlResponse::new();
    let mut remaining = request.max_bytes;
    let mut oversized = false;
    for url in request.distribution_points {
        // The allowance is spent: the rest are not tried, and the engine
        // records them as such.
        if remaining == 0 {
            break;
        }
        let allowed = remaining.min(MAX_CRL_BYTES);
        match fetch(url, allowed) {
            // A body over what was allowed is passed on for the engine to
            // reject and report, but does not spend the allowance: the next
            // point is still tried.
            // Only the first such body is kept; later ones are reported
            // without their bytes, so a response cannot pile them up. What
            // their envelopes claim for the request's issuer is kept.
            Ok(crl) if crl.bytes.len() > allowed => {
                if oversized {
                    // It may be the issuer's revoking CRL, which the engine
                    // would have read had the body been kept: what its
                    // envelope claims is kept instead (CRL-062).
                    response.unread.read_body(&crl.bytes, request.issuer);
                    response.failures.push(
                        CrlSourceError::new(
                            CrlSourceErrorKind::Failed,
                            "the response is larger than allowed",
                        )
                        .with_url(url.clone())
                        .detail("resource", "crl_response_bytes")
                        .detail("limit", allowed)
                        .detail("requested", crl.bytes.len()),
                    );
                } else {
                    oversized = true;
                    response.crls.push(fetched_from(crl, url));
                }
            }
            Ok(crl) => {
                remaining = remaining.saturating_sub(crl.bytes.len());
                response.crls.push(fetched_from(crl, url));
            }
            Err(mut e) => {
                e.url = Some(url.clone());
                let abort = e.kind == CrlSourceErrorKind::Abort;
                response.failures.push(e);
                if abort {
                    break;
                }
            }
        }
    }
    response
}

/// `crl` as fetched for `point`: under that point, with another URL the
/// fetch named for it, when fit to record, kept as where it came from when
/// it set none.
fn fetched_from(mut crl: SourcedCrl, point: &str) -> SourcedCrl {
    if let Some(other) = crl.url.replace(point.to_owned())
        && crl.final_url.is_none()
        && url_key(&other) != url_key(point)
        && hygienic_url(&other)
    {
        crl.final_url = Some(other);
    }
    crl
}

/// A fixed-size key for a certificate and a point, so that remembering one
/// costs sixteen bytes: the first half of the SHA-256 of both, with a
/// separator no URL or hash contains. A collision would take about 2^64
/// work, and would only make the report omit one entry; it never changes
/// what is accepted.
fn point_hash(certificate: &str, key: &str) -> [u8; 16] {
    let digest = crate::crypto::Hash::Sha256.digest(format!("{certificate}\n{key}").as_bytes());
    let mut out = [0; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// A dedup key for a URI: its parsed, normalized form when it parses.
fn url_key(raw: &str) -> String {
    url::Url::parse(raw).map_or_else(|_| raw.to_owned(), |u| u.to_string())
}

/// Where a body came from, in a log record: its URL quoted Debug-escaped,
/// as a record quotes the input's text, or that it named none; never an
/// `Option`'s `Debug` text (LIB-T026).
struct BodyUrl<'a>(Option<&'a str>);
impl core::fmt::Display for BodyUrl<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some(url) => write!(f, "from {url:?}"),
            None => f.write_str("naming no URL"),
        }
    }
}

/// The URL an entry records for a `url` a source named, and whether that URL
/// is outside the request, against the request's `points` (each
/// [`url_key`] with its spelling as listed). A URL none of them normalize to
/// is one the source did not get from this certificate: not recorded. A
/// spelling of a point that fails screening is recorded as the point as
/// listed, never as given (CRL-055). Any other URL is kept as the source
/// spelled it.
fn recorded_url(url: Option<String>, points: &BTreeMap<String, String>) -> (Option<String>, bool) {
    let Some(url) = url else {
        return (None, false);
    };
    match points.get(&url_key(&url)) {
        None => (None, true),
        Some(listed) if !hygienic_url(&url) => (Some(listed.clone()), false),
        Some(_) => (Some(url), false),
    }
}

/// Whether a URI is fit to pass to a source and record: no control
/// characters or whitespace, and no user name or password. This is input
/// hygiene, not transport policy.
fn hygienic_url(raw: &str) -> bool {
    !raw.chars().any(|c| c.is_control() || c.is_whitespace())
        // A URL that does not parse cannot be screened for credentials, so it
        // is withheld too: never passed on, logged or reported.
        && url::Url::parse(raw).is_ok_and(|u| u.username().is_empty() && u.password().is_none())
}

fn error(code: ErrorCode, message: impl Into<String>) -> VerificationError {
    VerificationError::new(code, Stage::Revocation, message)
}
/// The error every CRL retrieval limit reports, the engine's and a source's
/// own (such as `HttpCrlSource`'s request and URL caps): `resource_limit_exceeded`
/// at `revocation`, with `details.resource`, `limit`, `used` and `requested`.
/// A source reports one it reaches as an `Abort` carrying these details.
pub fn limit(resource: &str, cap: usize, used: usize, requested: usize) -> VerificationError {
    error(
        ErrorCode::ResourceLimitExceeded,
        "CRL retrieval budget exhausted",
    )
    .detail("resource", resource)
    .detail("limit", cap)
    .detail("used", used)
    .detail("requested", requested)
}

/// Decode direct, complete CRL distribution-point URIs. Relative names, reason
/// partitions, and indirect CRL issuers are unsupported and fail closed.
pub fn crl_distribution_points(cert: &Certificate) -> Result<Vec<String>, VerificationError> {
    listed_points(cert, true)?
        .into_iter()
        .map(|point| point.map_err(|unusable| *unusable.error))
        .collect()
}

/// Names of a certificate's cRLDistributionPoints that give no URI.
struct Unusable {
    error: Box<VerificationError>,
    /// How many names `error` stands for: more than one only in the entry
    /// for those past the bound.
    names: u64,
}

/// Each listed name of `cert`'s cRLDistributionPoints: a URI, or
/// `crl_fetch_denied` for a point with reasons, a cRLIssuer, a relative name or
/// a non-URI name. A malformed extension is an error for the whole
/// certificate. With `strict`, the first unsupported point and the URL count
/// and length limits are errors too, as [`crl_distribution_points`] has always
/// reported them. Otherwise, as OpenSSL and Bouncy Castle never fail a chain
/// over one certificate's points, an over-long URI is one skipped point and
/// every listed URI is returned, however many (CRL-024): the source decides
/// how many it tries, and the report bounds its own entries.
fn listed_points(
    cert: &Certificate,
    strict: bool,
) -> Result<Vec<Result<String, Unusable>>, VerificationError> {
    let value = crate::set_order::extension::<CrlDistributionPoints>(&cert.tbs_certificate)
        .map_err(|e| error(ErrorCode::InvalidCertificate, e.to_string()))?;
    let Some((_, points)) = value else {
        return Ok(Vec::new());
    };
    let mut listed = Vec::new();
    // Diagnostics kept for one certificate are bounded like its URIs: past
    // the bound they are counted, and one entry reports how many were left
    // out, so many unusable names cannot grow the report.
    let mut diagnostics = 0usize;
    let mut omitted = 0u64;
    let mut note = |listed: &mut Vec<_>, e: VerificationError| {
        if diagnostics < MAX_FAILURES_PER_CERTIFICATE {
            diagnostics += 1;
            listed.push(Err(Unusable {
                error: Box::new(e),
                names: 1,
            }));
        } else {
            omitted += 1;
        }
    };
    let mut urls = 0;
    for point in points.0 {
        if point.reasons.is_some() || point.crl_issuer.is_some() {
            let e = error(
                ErrorCode::CrlFetchDenied,
                "partitioned or indirect CRL distribution points are unsupported",
            );
            if strict {
                return Err(e);
            }
            note(&mut listed, e);
            continue;
        }
        let Some(DistributionPointName::FullName(names)) = point.distribution_point else {
            let e = error(
                ErrorCode::CrlFetchDenied,
                "CRL distribution point requires a full URI name",
            );
            if strict {
                return Err(e);
            }
            note(&mut listed, e);
            continue;
        };
        for name in names {
            let GeneralName::UniformResourceIdentifier(uri) = name else {
                let e = error(
                    ErrorCode::CrlFetchDenied,
                    "non-URI CRL distribution point is unsupported",
                );
                if strict {
                    return Err(e);
                }
                note(&mut listed, e);
                continue;
            };
            if strict && urls >= MAX_LISTED_URLS {
                return Err(limit("crl_urls", MAX_LISTED_URLS, urls, 1));
            }
            if uri.as_str().len() > 2048 {
                let e = limit("crl_url_bytes", 2048, 0, uri.as_str().len());
                if strict {
                    return Err(e);
                }
                note(&mut listed, e);
                continue;
            }
            urls += 1;
            listed.push(Ok(uri.as_str().into()));
        }
    }
    // Counted here; the report bounds its own entries again.
    if omitted > 0 {
        let error = error(
            ErrorCode::CrlFetchDenied,
            "further unusable CRL distribution point names are not listed",
        )
        .detail("omitted", omitted);
        listed.push(Err(Unusable {
            error: Box::new(error),
            names: omitted,
        }));
    }
    Ok(listed)
}

/// Verify with required revocation against the supplied CRLs; while the
/// result names certificates without a usable CRL, or ones that only a CRL of
/// another key of their issuer clears (CRL-007) (`revocation_unknown`, a
/// revocation naming another path's gap, or the failure of a CRL a source
/// could replace: `crl_expired`, `crl_not_yet_valid`, `invalid_crl`), ask
/// the source about exactly those certificates (under `--signatures any`, also
/// ones another signature waits for under CRL-007), and verify again. A good
/// result or any other failure is final. When the source aborts before one of
/// the named certificates was asked about, or while one was being asked about
/// (CRL-047), an unknown status becomes `crl_fetch_aborted` and the
/// other results keep their code with `details.retrieval_aborted`. Whether a CRL applies is
/// decided only by verification. See `docs/crl-retrieval.md`. The passes share
/// one LIMIT-T002 work budget. The input store is never modified.
pub fn verify_with_crl_source(
    bytes: &[u8],
    filename: Option<&str>,
    options: &VerifyOptions<'_>,
    source: &mut dyn CrlSource,
) -> Result<Verification, Rejection> {
    // The same as `Verifier::verify_with_crl_source` with no logger, so every
    // error, one raised before verification (configuration or detection) or
    // after it (such as `crl_fetch_aborted`), reports the same `causes` either
    // way (CAT-T002).
    crate::verify::Verifier::new(options).verify_with_crl_source(bytes, filename, source)
}

impl crate::verify::Verifier<'_> {
    /// [`verify_with_crl_source`] with this verifier's logger, which also
    /// receives each CRL request and response size.
    pub fn verify_with_crl_source(
        &self,
        bytes: &[u8],
        filename: Option<&str>,
        source: &mut dyn CrlSource,
    ) -> Result<Verification, Rejection> {
        let (options, logger) = self.parts();
        let budget = Budget::with_logger(logger);
        let format = crate::format::detect(bytes, filename);
        let rdp = matches!(format, Ok(crate::format::Format::Rdp));
        crate::verify::logged(&budget, options, rdp, || {
            Ok(retrieve(bytes, format, options, source, &budget)?)
        })
    }
}

/// Retrieval state for one verification: the store that grows with fetched
/// CRLs and the provenance report.
struct Retrieval<'b, 'l> {
    store: TrustStore,
    report: CrlRetrievalReport,
    /// The retained-byte cap, [`MAX_TOTAL_BYTES`] outside tests.
    max_total: usize,
    /// A source just answered by certificate with a new full CRL of the
    /// issuer: verification runs again before any further request, since
    /// only it can tell which certificates that CRL covers.
    reverify: bool,
    /// The source reported `Abort`: nothing further is asked.
    aborted: bool,
    /// The certificate whose request the source aborted.
    aborted_for: Option<String>,
    /// Per certificate, in request order, the listed points its source left
    /// unused when it answered by certificate: recorded only for a
    /// certificate the failed result still names (its status unsettled).
    unused_points: Vec<(String, Vec<String>)>,
    /// Per certificate and normalized URL, what the report already has an
    /// entry for (listed or counted as omitted). Report bookkeeping only: it
    /// keeps no outcome, and entries of one certificate are not contiguous
    /// (the unused points of an earlier certificate are recorded last).
    recorded: BTreeSet<[u8; 16]>,
    /// Per certificate, the failure entries kept, up to
    /// `MAX_FAILURES_PER_CERTIFICATE`.
    kept: BTreeMap<(String, bool), usize>,
    /// Per certificate and kind, where its entry counting the omitted ones is,
    /// and their count, which that entry's `omitted` detail gives.
    omitted_at: BTreeMap<(String, bool), (usize, u64)>,
    /// Certificates whose source abort the report already lists past the bound.
    abort_kept: BTreeSet<String>,
    budget: &'b Budget<'l>,
}

fn crl_internal(e: anyhow::Error) -> VerificationError {
    VerificationError::from_internal(e, ErrorCode::InvalidCrl, Stage::Revocation)
}

impl<'b, 'l> Retrieval<'b, 'l> {
    fn new(base: &TrustStore, budget: &'b Budget<'l>) -> Self {
        Self {
            store: base.clone(),
            report: CrlRetrievalReport::default(),
            max_total: MAX_TOTAL_BYTES,
            reverify: false,
            aborted: false,
            aborted_for: None,
            unused_points: Vec::new(),
            recorded: BTreeSet::new(),
            kept: BTreeMap::new(),
            omitted_at: BTreeMap::new(),
            abort_kept: BTreeSet::new(),
            budget,
        }
    }

    /// Apply a body's [`Evidence`] class to the store, keeping what each CRL
    /// envelope in the body claims for the issuer of the certificate asked
    /// about, unless that CRL is already held. A body rssig dropped unread
    /// (`Unread`) was neither decoded nor charged, so reading its envelope is
    /// charged to the work budget first, once, as its bytes decoded and twice
    /// its bytes hashed (a body is read as DER and as PEM blocks, each hashed
    /// at most once): a source cannot make rssig read without limit what it
    /// will not load, and a body it cannot afford to read ends the run
    /// (LIMIT-T002), never passes as no evidence.
    fn settle(
        &mut self,
        class: Evidence,
        bytes: &[u8],
        issuer: &[u8],
    ) -> Result<(), VerificationError> {
        if class == Evidence::Unread {
            self.budget
                .decoded_bytes
                .charge(bytes.len())
                .map_err(crl_internal)?;
            self.budget
                .hash_bytes
                .charge(bytes.len().saturating_mul(2))
                .map_err(crl_internal)?;
        }
        self.store.note_refused_body(bytes, issuer);
        Ok(())
    }

    /// Keep what `fetch_each` read of the over-cap bodies it reported as
    /// failures without their bytes, and what a source noted of a body it held
    /// back (CRL-062), as [`Self::settle`] keeps what
    /// the engine reads itself of a body it drops unread. The read happened
    /// as the bodies passed, so it is charged here, before anything is kept:
    /// as bytes decoded and twice as bytes hashed, and a read the budget
    /// cannot afford ends the run (LIMIT-T002), never passes as no evidence.
    /// The CRLs the store holds are hashed to leave out what it already has,
    /// which is charged as well.
    fn settle_unread(&mut self, unread: UnreadClaims) -> Result<(), VerificationError> {
        if unread.read == 0 {
            return Ok(());
        }
        self.budget
            .decoded_bytes
            .charge(unread.read)
            .map_err(crl_internal)?;
        self.budget
            .hash_bytes
            .charge(unread.read.saturating_mul(2))
            .map_err(crl_internal)?;
        if !unread.markers.is_empty() {
            self.budget
                .hash_bytes
                .charge(self.store.crl_encoded_len())
                .map_err(crl_internal)?;
            self.store.note_unread_markers(&unread.markers);
        }
        Ok(())
    }

    /// Record something that yielded no evidence. This never accepts
    /// anything: the next verification still requires evidence for every
    /// certificate. Only the LIMIT-T002 work budget ends the run; the
    /// engine's retrieval limits are recorded here and the run goes on.
    fn skip(
        &mut self,
        certificate: &str,
        url: Option<&str>,
        e: VerificationError,
        kind: Option<CrlSourceErrorKind>,
    ) {
        self.skip_about(certificate, url, e, kind, false, 1);
    }

    /// [`Self::skip`] for an entry that is about a point even without a URL
    /// (`body`): a body the source returned under a URL outside the request
    /// is the source's answer about a point, not one of the engine's entries
    /// about no point (CRL-024). `names` is how many entries it stands for,
    /// as [`Self::record_about`] takes it.
    fn skip_about(
        &mut self,
        certificate: &str,
        url: Option<&str>,
        e: VerificationError,
        kind: Option<CrlSourceErrorKind>,
        body: bool,
        names: u64,
    ) {
        let url = url.filter(|u| hygienic_url(u));
        let e = e.detail_if_some("url", url);
        // Logged while the report would still list it: past the bound a
        // certificate's entries are counted, not each logged.
        let about_points = url.is_some() || kind.is_some() || body;
        let listed = self
            .kept
            .get(&(certificate.to_owned(), about_points))
            .copied()
            .unwrap_or(0);
        if listed < MAX_FAILURES_PER_CERTIFICATE {
            self.budget.log.info(
                Stage::Revocation,
                format_args!("CRL evidence missing: {:?}", e.message),
            );
        }
        self.record_about(certificate, url, &e, kind, about_points, names);
    }

    /// One failure entry per certificate and URL, except a source's first
    /// abort, which is also listed where its URL already has an entry. A
    /// failure without a URL is reached once per certificate (certificates
    /// are deduplicated), so each is listed. The report keeps at most
    /// `MAX_FAILURES_PER_CERTIFICATE` entries of each kind (about points, or
    /// about none) per certificate, and one entry per kind counts the rest.
    fn record(
        &mut self,
        certificate: &str,
        url: Option<&str>,
        e: &VerificationError,
        source_error: Option<CrlSourceErrorKind>,
    ) {
        self.record_about(certificate, url, e, source_error, false, 1);
    }

    /// [`Self::record`] for an entry about a point even without a URL, or one
    /// that stands for several `names` ([`Unusable`]): past the bound it counts
    /// for each. A source's `omitted` detail is no count.
    fn record_about(
        &mut self,
        certificate: &str,
        url: Option<&str>,
        e: &VerificationError,
        source_error: Option<CrlSourceErrorKind>,
        about_points: bool,
        names: u64,
    ) {
        // A source's first abort is always kept, even where its point already
        // has an entry: it is what ended retrieval.
        let first_abort = source_error == Some(CrlSourceErrorKind::Abort)
            && !self.abort_kept.contains(certificate);
        // One entry per certificate and URL: a repeat of a point, listed or
        // withheld by the bound below, is not counted twice.
        if let Some(url) = url
            && !self.recorded.insert(point_hash(certificate, &url_key(url)))
            && !first_abort
        {
            return;
        }
        // Entries about a point and entries about none (unusable names,
        // screening, whole-request failures) are bounded apart, so one kind
        // cannot hide the other.
        // A source's failure is a point's, even one for the whole request; so
        // is a body under a URL outside the request.
        let about_points = about_points || url.is_some() || source_error.is_some();
        let bucket = (certificate.to_owned(), about_points);
        let kept = self.kept.entry(bucket.clone()).or_default();
        if *kept < MAX_FAILURES_PER_CERTIFICATE || first_abort {
            if *kept < MAX_FAILURES_PER_CERTIFICATE {
                *kept += 1;
            }
            if first_abort {
                self.abort_kept.insert(certificate.to_owned());
            }
            self.push_failure(certificate, url, e, source_error);
            return;
        }
        // Past the bound: one entry per bucket counts the rest.
        if let Some((at, omitted)) = self.omitted_at.get_mut(&bucket) {
            *omitted = omitted.saturating_add(names);
            let last = &mut self.report.failures[*at];
            last.details.insert("omitted".into(), (*omitted).into());
            return;
        }
        let marker = error(
            ErrorCode::ResourceLimitExceeded,
            "further CRL retrieval failures for this certificate are not listed",
        )
        .detail("resource", "crl_failure_entries")
        .detail("limit", MAX_FAILURES_PER_CERTIFICATE)
        .detail("omitted", names)
        .detail("about", if about_points { "points" } else { "no point" });
        self.omitted_at
            .insert(bucket, (self.report.failures.len(), names));
        self.push_failure(certificate, None, &marker, None);
    }

    fn push_failure(
        &mut self,
        certificate: &str,
        url: Option<&str>,
        e: &VerificationError,
        source_error: Option<CrlSourceErrorKind>,
    ) {
        self.report.failures.push(CrlRetrievalFailure {
            problem: e.problem.clone(),
            certificate_sha256: certificate.into(),
            url: url.map(Into::into),
            code: e.code,
            stage: e.stage,
            message: e.message.clone(),
            details: e.details.clone(),
            causes: e.causes.clone(),
            source_error,
        });
    }

    fn source_failure(&mut self, certificate: &str, e: CrlSourceError) {
        let kind = e.kind;
        let url = e.url.clone();
        self.skip(certificate, url.as_deref(), e.into_error(), Some(kind));
        if kind == CrlSourceErrorKind::Abort && !self.aborted {
            self.aborted = true;
            self.aborted_for = Some(certificate.into());
            self.budget.log.info(
                Stage::Revocation,
                format_args!("CRL source aborted retrieval"),
            );
        }
    }

    /// Records, for each certificate the final result still names (its
    /// source's answer by certificate did not settle its status), the listed
    /// points that answer left unused, as not used. A certificate whose
    /// status was settled leaves no per-point failure.
    fn report_unused_points(&mut self, named: &[String]) {
        let held = core::mem::take(&mut self.unused_points);
        for (certificate, points) in held {
            if !named.contains(&certificate) {
                continue;
            }
            for point in points {
                let e = error(
                    ErrorCode::CrlFetchFailed,
                    "not used: the CRL source answered for the certificate \
                     without using this point, and its answer did not settle the status",
                );
                self.record(&certificate, Some(&point), &e, None);
            }
        }
    }

    /// Ask the source for CRLs for one certificate. Its listed URIs are read
    /// here, never fetched: unsupported points and malformed URIs are
    /// recorded, and the rest go to the source as a hint, each once, whether
    /// or not another certificate listed it (reusing an earlier answer is the
    /// source's, CRL-033). Returns whether a new CRL was added. The engine's
    /// retrieval limits are recorded and the run goes on (LIMIT-T004): a
    /// certificate reached with the retained-byte cap full is not asked, a
    /// response past the entry bound is not used, and a body past the
    /// retained-CRL cap is not loaded. Only the work budget ends the run.
    fn request(
        &mut self,
        sha256: &str,
        der: &[u8],
        cert: &Certificate,
        source: &mut dyn CrlSource,
    ) -> Result<bool, VerificationError> {
        if self.aborted {
            return Ok(false);
        }
        let listed = match listed_points(cert, false) {
            Ok(listed) => listed,
            // A malformed extension: no point of it is offered, so it is no
            // evidence here, not a rejection; offline, rssig's evaluation
            // fails closed on it (CRL-010: the partition is not set aside and
            // its listing counts).
            Err(e) => {
                self.skip(sha256, None, e, None);
                Vec::new()
            }
        };
        let mut points = Vec::new();
        // Each point offered, by its normalized form, with its spelling as
        // listed.
        let mut offered = BTreeMap::new();
        for listed in listed {
            let raw = match listed {
                Ok(raw) => raw,
                Err(unusable) => {
                    let Unusable { error, names } = unusable;
                    self.skip_about(sha256, None, *error, None, false, names);
                    continue;
                }
            };
            if !hygienic_url(&raw) {
                // The URI itself is never recorded; the message says which
                // screening withheld it.
                let clean = !raw.chars().any(|c| c.is_control() || c.is_whitespace());
                let e = error(
                    ErrorCode::CrlFetchDenied,
                    if clean && url::Url::parse(&raw).is_err() {
                        "distribution point URI is not an absolute URL"
                    } else {
                        "distribution point URI has control characters, whitespace or credentials"
                    },
                );
                self.skip(sha256, None, e, None);
                continue;
            }
            // The engine keeps no total of the URIs it passes on: that is
            // the source's (CRL-039). Listed twice by this certificate:
            // offered once.
            if let std::collections::btree_map::Entry::Vacant(slot) = offered.entry(url_key(&raw)) {
                slot.insert(raw.clone());
                points.push(raw);
            }
        }
        // The issuer name is the key for a source that stores CRLs by
        // issuer; a certificate without a readable one is not asked about,
        // and each of its listed points is recorded with that reason. It is
        // the decoded name encoded, as a CRL's issuer is read, never the
        // bytes the certificate was given in (CRL-T109 names the certificate
        // by those): a name whose SET OF is out of DER order is the sorted
        // one on both sides, so a body without a URL is matched to it
        // (`load`). No committed input reaches the failure branch: a decoded
        // name re-encodes (docs/testing.md).
        let issuer = match crate::universal_string::name_der(&cert.tbs_certificate.issuer) {
            Ok(encoded) => encoded,
            Err(_) => {
                let e = error(
                    ErrorCode::InvalidCertificate,
                    "certificate issuer name cannot be read for a CRL request",
                );
                // Reported for this certificate only: no source was
                // given the points.
                if points.is_empty() {
                    self.record(sha256, None, &e, None);
                }
                for point in &points {
                    self.record(sha256, Some(point), &e, None);
                }
                return Ok(false);
            }
        };
        let issuer = issuer.as_slice();
        // Every certificate that lacks a CRL is asked about, even one whose
        // issuer or points another certificate's request already carried:
        // reusing that answer is the source's (CRL-033). The engine keeps no
        // total of requests: that is the source's to bound (CRL-039). Each
        // certificate is asked about at most once.
        // The retained bytes are what the store holds: a body that did not
        // load, or only repeated a CRL already held, retains nothing. A
        // request's bodies are bounded by what is left, so the store stays
        // within the cap (a CRL's DER is never longer than its body).
        // With no room left, nothing a source returns could be kept: the
        // certificate is not asked, and each of its points is recorded as
        // not tried for that reason. Nothing was received, so the run goes on
        // and the verifier's result stands (now that every certificate is
        // asked, ending the run here would replace a definite result). So
        // do supplied roots and CRLs already over the cap (LIMIT-T004).
        // The same holds when the store already retains as many CRLs as it
        // may: no new CRL could be kept (LIMIT-T004).
        let used = self.store.encoded_len();
        let max_bytes = self.max_total.saturating_sub(used);
        let held = self.store.crl_count();
        let full = if max_bytes == 0 {
            Some(
                limit("retrieval_trust_bytes", self.max_total, used, 1).with_message(
                    "not tried: the CRL bytes this verification retains are at or over their cap",
                ),
            )
        } else if held >= MAX_RETAINED_CRLS {
            Some(
                limit("retrieval_crl_artifacts", MAX_RETAINED_CRLS, held, 1).with_message(
                    "not tried: the CRLs this verification retains are at or over their cap",
                ),
            )
        } else {
            None
        };
        if let Some(e) = full {
            if points.is_empty() {
                self.skip(sha256, None, e.clone(), None);
            }
            for point in &points {
                self.skip(sha256, Some(point), e.clone(), None);
            }
            return Ok(false);
        }
        let request = CrlRequest::new(der, issuer, &points, max_bytes);
        self.budget.log.info(
            Stage::Revocation,
            format_args!(
                "asking the CRL source for certificate {sha256}, {} listed points, first {:?}",
                points.len(),
                &points[..points.len().min(LOGGED_POINTS)]
            ),
        );
        let mut response = match source.crls(&request) {
            Ok(response) => response,
            Err(e) => {
                // The whole request failed: every point it carried yielded
                // nothing for this certificate.
                // The URL the source named keeps its own entry; every other
                // point of the request is recorded with the same error.
                // A URL that is none of this request's points is not this
                // certificate's: it is dropped, and the error stands for the
                // whole request (CRL-055).
                let mut e = e;
                e.url = recorded_url(e.url.take(), &offered).0;
                let named = e.url.as_deref().map(url_key);
                for point in points.iter().filter(|p| named != Some(url_key(p))) {
                    self.source_failure(sha256, e.clone().with_url(point.clone()));
                }
                if points.is_empty() || named.is_some() {
                    self.source_failure(sha256, e);
                }
                return Ok(false);
            }
        };
        // Every body and failure becomes a report entry: the engine bounds
        // how many one response may carry.
        // Bodies are loaded, so their count is fixed; a source may answer each
        // point it was offered (the input's, so as many as the certificate
        // lists) with a failure, and no more than the bound beside.
        // A response past the bound is not used: none of its bodies is
        // loaded and none of its entries listed, each point it was offered
        // is recorded with the limit, and the run goes on with the evidence
        // it has (LIMIT-T004). An `Abort` in it still means the source can
        // do no more, so the first one is recorded and stops retrieval.
        // What `fetch_each` read of the later over-cap bodies it reported as
        // failures, and what the source noted of a body it held back: settled
        // once the response's own entries are recorded.
        let unread = core::mem::take(&mut response.unread);
        let allowed = MAX_RESPONSE_ENTRIES.saturating_add(points.len());
        let entries = response.crls.len().saturating_add(response.failures.len());
        let over = if response.crls.len() > MAX_RESPONSE_ENTRIES {
            Some(limit(
                "crl_response_entries",
                MAX_RESPONSE_ENTRIES,
                0,
                response.crls.len(),
            ))
        } else if entries > allowed {
            Some(limit("crl_response_entries", allowed, 0, entries))
        } else {
            None
        };
        if let Some(e) = over {
            let e = e.with_message(
                "not used: the CRL source's response carried more entries than allowed",
            );
            if points.is_empty() {
                self.skip(sha256, None, e.clone(), None);
            }
            for point in &points {
                self.skip(sha256, Some(point), e.clone(), None);
            }
            if let Some(mut abort) = response
                .failures
                .into_iter()
                .find(|f| f.kind == CrlSourceErrorKind::Abort)
            {
                abort.url = recorded_url(abort.url.take(), &offered).0;
                self.source_failure(sha256, abort);
            }
            // None of its bodies is loaded, and each may be a CRL of the
            // certificate's issuer that revokes it: what it claims is kept
            // as for a body that does not load (CRL-062).
            for crl in &response.crls {
                self.settle(Evidence::Unread, &crl.bytes, issuer)?;
            }
            self.settle_unread(unread)?;
            return Ok(false);
        }
        // A failure naming a URL that is none of this request's points says
        // nothing about this certificate's points: it is recorded as it is,
        // without that URL, and answers none of them (CRL-055). Unlike a
        // whole-request error, it is not the request's only outcome, so the
        // points left keep their own entries. Every one is recorded, a repeat
        // of one URL too: the report no longer shows the URL, so dropping a
        // repeat would hide it, and the per-certificate bound counts them.
        // Each failure is paired with whether its URL was outside.
        let failures: Vec<(CrlSourceError, bool)> = response
            .failures
            .into_iter()
            .map(|mut failure| {
                let (url, outside) = recorded_url(failure.url.take(), &offered);
                failure.url = url;
                (failure, outside)
            })
            .collect();
        // A point is answered by a CRL or failure naming it, compared as
        // URLs (a source may report the normalized form).
        let answered: BTreeSet<String> = response
            .crls
            .iter()
            .map(|c| &c.url)
            .chain(failures.iter().map(|(f, _)| &f.url))
            .filter_map(|url| url.as_deref().map(url_key))
            .collect();
        let unanswered: Vec<String> = points
            .iter()
            .filter(|point| !answered.contains(&url_key(point)))
            .cloned()
            .collect();
        // A failure without a URL is about the whole request, as an `Err`
        // is: it answers every point no CRL or failure named, so each is
        // recorded with it and none as "returned nothing".
        // The first such failure answers the points; every other one is
        // still recorded as it is, and an `Abort` among them stops retrieval.
        // An abort about the whole request (no URL): the points left were
        // not tried, whatever other URL-less failure came with it.
        // An abort under a URL outside the request names no point either: the
        // points left were not tried (CRL-055).
        let whole_abort = failures
            .iter()
            .any(|(f, _)| f.url.is_none() && f.kind == CrlSourceErrorKind::Abort);
        let mut whole_request = None;
        for (failure, outside) in failures {
            if failure.url.is_none()
                && !outside
                && !unanswered.is_empty()
                && whole_request.is_none()
            {
                whole_request = Some(failure);
            } else {
                self.source_failure(sha256, failure);
            }
        }
        // The bodies are loaded first: what they turn out to be decides how
        // the points the source did not answer are recorded.
        let mut loaded = self.load_all(
            sha256,
            issuer,
            response.crls,
            max_bytes,
            &offered,
            // With a failure naming no URL held, a refused body answers no
            // point: that failure, or what sets it aside, decides them. After
            // an abort the points left were not tried, so it answers none.
            !unanswered.is_empty() && whole_request.is_none() && !self.aborted,
        )?;
        // The later over-cap bodies `fetch_each` read are noted after the
        // bodies loaded, so a CRL that loaded is not held against the issuer.
        // A run the work budget ends records what it holds first, as
        // `load_all` does.
        if let Err(e) = self.settle_unread(unread) {
            if let Some(held) = loaded.refused.take() {
                self.skip(sha256, None, held, None);
            }
            if let Some(failure) = whole_request {
                self.source_failure(sha256, failure);
            }
            return Err(e);
        }
        let returned = loaded.accepted_bytes;
        // Whether the held failure naming no URL answers the points. Beside
        // an answer by certificate, it is recorded as it is: the points were
        // not used, so it is not about them. So is one beside a URL-less
        // abort in this response: the points left were not tried, as
        // recorded below. An answer by certificate counts only without an
        // abort (see `by_certificate` below), so with one it does not change
        // this.
        let whole_answers = whole_request.as_ref().is_some_and(|failure| {
            let aborted_elsewhere = whole_abort && failure.kind != CrlSourceErrorKind::Abort;
            !(loaded.by_certificate && !self.aborted && failure.kind != CrlSourceErrorKind::Abort
                || aborted_elsewhere)
        });
        // A refused body naming no URL answers the points left only where
        // nothing else would: a failure naming no URL, an abort, an answer by
        // certificate or a spent allowance decides them first. Otherwise it is
        // recorded as it is, after the other bodies rejected on load (CRL-049).
        // Nothing is held beside a held failure naming no URL (see `hold`);
        // were one held, it is still recorded, as it is.
        debug_assert!(whole_request.is_none() || loaded.refused.is_none());
        let refused = match loaded.refused.take() {
            Some(e)
                if whole_answers
                    || self.aborted
                    || loaded.by_certificate
                    || returned >= max_bytes =>
            {
                self.skip(sha256, None, e, None);
                None
            }
            refused => refused,
        };
        if let Some(failure) = whole_request {
            if !whole_answers {
                self.source_failure(sha256, failure);
            } else {
                for point in &unanswered {
                    self.source_failure(sha256, failure.clone().with_url(point.clone()));
                }
                return Ok(loaded.added);
            }
        }
        // A point the source neither answered nor reported is recorded, so
        // that no listed point disappears from the report; after an abort, or
        // once the accepted bodies used the request's whole byte allowance,
        // the points never tried are recorded as such.
        // A source that answered with a CRL naming no URL looked the CRL up
        // by certificate or issuer, as OpenSSL's `lookup_crls` does: the
        // points it did not use are not failures. Only a body that
        // loaded as a CRL of this certificate's issuer counts as such an
        // answer, as OpenSSL and Bouncy Castle look CRLs up by issuer name.
        let by_certificate = !self.aborted && loaded.by_certificate;
        if by_certificate {
            // A new full CRL may cover the issuer's other certificates, but
            // its name and syntax do not establish authority or freshness:
            // verification decides, before anything else is asked.
            self.reverify = loaded.full_added;
            // No source used these points; they are reported as not used
            // if the status stays unsettled.
            if !unanswered.is_empty() {
                self.unused_points.retain(|(held, _)| held != sha256);
                self.unused_points
                    .push((sha256.to_owned(), unanswered.clone()));
            }
        }
        for point in unanswered.iter().filter(|_| !by_certificate) {
            let e = if self.aborted {
                error(
                    ErrorCode::CrlFetchAborted,
                    "not tried: the CRL source aborted retrieval",
                )
            } else if returned >= max_bytes {
                error(
                    ErrorCode::ResourceLimitExceeded,
                    "not tried: the byte allowance for this request is spent",
                )
                .detail("resource", "crl_response_bytes")
                .detail("limit", max_bytes)
                .detail("used", returned)
            } else if let Some(refused) = &refused {
                // The body the source returned for the certificate was
                // refused: that is what this point yielded, not nothing.
                refused.clone()
            } else {
                error(
                    ErrorCode::CrlFetchFailed,
                    "the CRL source returned nothing for this point",
                )
            };
            self.skip(sha256, Some(point), e, None);
        }
        Ok(loaded.added)
    }

    /// Load every returned body. With `hold`, the last body naming no URL
    /// that is refused is held in [`Loaded::refused`] instead of recorded.
    fn load_all(
        &mut self,
        sha256: &str,
        issuer: &[u8],
        crls: Vec<SourcedCrl>,
        max_bytes: usize,
        points: &BTreeMap<String, String>,
        hold: bool,
    ) -> Result<Loaded, VerificationError> {
        let mut loaded = Loaded::default();
        for crl in crls {
            let result = self.load(
                sha256,
                issuer,
                crl,
                points,
                &mut loaded.accepted_bytes,
                max_bytes,
                hold,
                &mut loaded.refused,
            );
            // The work budget ends the run with what was recorded: a held
            // refusal is recorded as it is first, so it stays in the report.
            let (by_certificate, added) = match result {
                Ok(outcome) => outcome,
                Err(e) => {
                    if let Some(held) = loaded.refused.take() {
                        self.skip(sha256, None, held, None);
                    }
                    return Err(e);
                }
            };
            loaded.added |= added;
            loaded.by_certificate |= by_certificate.is_some();
            loaded.full_added |= by_certificate == Some(true);
        }
        Ok(loaded)
    }

    /// Check, account for and load one returned body. A body over its size
    /// caps, or that is not a CRL, is no evidence and is not loaded. Returns
    /// whether it is an answer by certificate (it names no URL and loaded a
    /// CRL, DER or PEM, of `issuer`), and whether it added a CRL not already
    /// loaded. The body is decoded only after its size is checked and
    /// charged. With `hold`, a refused body naming no URL is put in `held`,
    /// not recorded: the caller decides whether it answers the points left.
    /// The refusal it replaces, if any, is recorded then, as it is.
    #[allow(clippy::too_many_arguments)]
    fn load(
        &mut self,
        sha256: &str,
        issuer: &[u8],
        mut crl: SourcedCrl,
        points: &BTreeMap<String, String>,
        total: &mut usize,
        max_bytes: usize,
        hold: bool,
        held: &mut Option<VerificationError>,
    ) -> Result<(Option<bool>, bool), VerificationError> {
        // Whether the source named a URL at all is decided before the URL is
        // screened: one outside the request is still not an answer by
        // certificate.
        let without_url = crl.url.is_none();
        // A body naming a URL that is none of this request's points is
        // recorded without it, and without its redirect target: the source
        // did not get it from this certificate's point (CRL-055). Rejected
        // on load, it is still about a point (CRL-024). One naming a point
        // by a withheld spelling is recorded under the point as
        // listed, so every URL recorded here passed screening (CRL-055).
        let (url, outside) = recorded_url(crl.url.take(), points);
        if outside {
            crl.final_url = None;
        }
        // A redirect target is where a named URL led. A body naming none was
        // fetched for no point, so a target it reports, outside the request
        // or one of its points, is no provenance of it and is not recorded
        // (CRL-055); it is never taken as the body's URL either, which would
        // make it that point's answer.
        if without_url {
            crl.final_url = None;
        }
        // A target that is a withheld spelling of the body's own point is
        // no redirect: it is recorded as `url` is (CRL-055). Any other
        // target the source reported but that is not fit to record is
        // withheld, never replaced by the requested URL.
        let final_url = match crl.final_url {
            Some(target) if hygienic_url(&target) => Some(target),
            Some(target) => url.clone().filter(|url| url_key(url) == url_key(&target)),
            None => url.clone(),
        };
        let len = crl.bytes.len();
        // A refusal is recorded under the URL the body named, or held when it
        // named none and the caller holds one; the refusal it replaces is
        // recorded then, as it is, so those naming no URL keep their order
        // among themselves. A held one can move past bodies rejected under
        // a URL after it: holding it is what lets it answer the points.
        let mut refuse = |this: &mut Self, e: VerificationError| {
            if !(hold && without_url) {
                this.skip_about(sha256, url.as_deref(), e, None, outside, 1);
            } else if let Some(earlier) = held.replace(e) {
                this.skip(sha256, None, earlier, None);
            }
        };
        self.budget.log.debug(
            Stage::Revocation,
            format_args!(
                "CRL source returned {len} bytes {}; not yet authenticated",
                BodyUrl(url.as_deref())
            ),
        );
        // A body over its caps is not counted against the bodies after it.
        // The allowance bounds the response whatever it holds: a replay of a
        // body already held counts like any other, so the rule is one for
        // the engine and every source (a replay adds nothing to the store,
        // but a source cannot tell the engine's room from its own).
        if let Some(e) = body_over_allowance(len, *total, max_bytes) {
            // Recorded first: a body the work budget cannot afford to read
            // ends the run with its refusal in the report.
            refuse(self, e);
            // Never decoded, but it may be the issuer's revoking CRL, so what
            // its envelope claims is kept as for a body that does not load
            // (CRL-062).
            self.settle(Evidence::Unread, &crl.bytes, issuer)?;
            return Ok((None, false));
        }
        *total += len;
        // Every body is hashed for the report and decoded, and charged for
        // both before it is reported, a repeat of an earlier one too: the
        // engine remembers no body, and whether to send one again is the
        // source's choice (CRL-051).
        for _ in 0..8 {
            self.budget
                .decoded_bytes
                .charge(len)
                .map_err(crl_internal)?;
        }
        self.budget.hash_bytes.charge(len).map_err(crl_internal)?;
        self.report.artifacts.push(CrlRetrievalArtifact {
            certificate_sha256: Some(sha256.into()),
            final_url,
            url: url.clone(),
            sha256: hex(&crate::crypto::Hash::Sha256.digest(&crl.bytes)),
            bytes: len,
        });
        // Before loading: whether this body brings a full CRL of the issuer
        // that is not already loaded (one PEM may hold several CRLs).
        let of_issuer: Vec<bool> = if without_url {
            crate::trust::crl_issuers(&crl.bytes)
                .into_iter()
                // Exact bytes: a body whose issuer equals the certificate's
                // only under CRL-041 may be another CA's, which verification
                // sets aside, so it does not count as this issuer's answer.
                .filter(|(name, _, _)| name == issuer)
                .map(|(_, full, der)| full && !self.store.has_crl(&der))
                .collect()
        } else {
            Vec::new()
        };
        let prior = self.store.crl_count();
        if let Err(e) = self.store.add_crl(&crl.bytes) {
            let e = error(
                ErrorCode::InvalidCrl,
                format!("decoding retrieved CRL: {e:#}"),
            );
            self.settle(Evidence::UnusableIssuer, &crl.bytes, issuer)?;
            refuse(self, e);
            return Ok((None, false));
        }
        // A PEM response may contain multiple distinct CRLs. Bound the
        // retained store after deduplication, before verification.
        // A body that would take it past the cap is not loaded: the CRLs it
        // added are dropped again, it is recorded with the limit, and the
        // run goes on with the evidence it has (LIMIT-T004).
        let loaded = self.store.crl_count();
        if loaded > MAX_RETAINED_CRLS {
            self.store.truncate_crls(prior);
            let e = limit(
                "retrieval_crl_artifacts",
                MAX_RETAINED_CRLS,
                prior,
                loaded - prior,
            )
            .with_message("not loaded: the body would take the retained CRLs past their cap");
            // rssig's own limit dropped it: it may be the issuer's revoking
            // CRL, so it is not silently skipped either (CRL-061).
            self.settle(Evidence::UnusableIssuer, &crl.bytes, issuer)?;
            refuse(self, e);
            return Ok((None, false));
        }
        // An answer by certificate, and whether it brought a new full CRL,
        // which serves every certificate of that issuer and role.
        let answer = (!of_issuer.is_empty()).then(|| of_issuer.contains(&true));
        // What an earlier body said of a CRL that has loaded now is read.
        self.store.forget_loaded(prior);
        // A body identical to a loaded CRL adds nothing to verify.
        Ok((answer, loaded > prior))
    }
}

pub(crate) fn retrieve(
    bytes: &[u8],
    format: Result<crate::format::Format, VerificationError>,
    options: &VerifyOptions<'_>,
    source: &mut dyn CrlSource,
    budget: &Budget,
) -> Result<Verification, VerificationError> {
    retrieve_capped(bytes, format, options, source, budget, MAX_TOTAL_BYTES)
}

/// [`retrieve`] with the retained-byte cap given, so that a test can reach it
/// without 32 MiB of evidence.
fn retrieve_capped(
    bytes: &[u8],
    format: Result<crate::format::Format, VerificationError>,
    options: &VerifyOptions<'_>,
    source: &mut dyn CrlSource,
    budget: &Budget,
    max_total: usize,
) -> Result<Verification, VerificationError> {
    let base = options.trust.ok_or_else(|| {
        error(
            ErrorCode::Configuration,
            "CRL retrieval requires configured trust",
        )
    })?;
    if !options.check_revocation {
        return Err(error(
            ErrorCode::Configuration,
            "CRL retrieval requires revocation checking",
        ));
    }
    let format = format?;
    source.begin_verification();
    let mut state = Retrieval::new(base, budget);
    state.max_total = max_total;
    let result = (|| {
        // Supplied roots and CRLs over the retained-byte cap are not an end
        // of the run: they leave no room, so every certificate the verifier
        // names is recorded as not tried (`Retrieval::request`), and the
        // verifier's result with the supplied evidence stands (LIMIT-T004).
        // The verifier decides first, with the supplied CRLs: a good result
        // is final, and so is any failure with no certificate to ask
        // about. An unknown status names the certificates that lacked a
        // usable CRL; a revocation on one candidate path may name those of
        // another path that could still verify with a CRL; and the failure
        // of a CRL a source could replace (expired, not yet valid, or
        // another replaceable `invalid_crl`) names its certificates. Those
        // are asked about, and the result stands if nothing usable is found.
        // A CRL of another key of a certificate's issuer is set aside until
        // that would leave a failure for the result, unless one of the
        // issuer's own is usable: the source may hold one of those. Then the
        // input is verified with it, and a certificate that only it clears is
        // still named as one without a CRL until it was asked about (CRL-007).
        // Where no source may be asked about it any more, that CRL counts.
        let verify = |store: &TrustStore| {
            budget.trust.verifies_again();
            verify_with(bytes, options, store, format, budget)
        };
        // Verified again for the CRLs of other keys alone, a definite failure
        // stays where the work budget has no room for it (CRL-029): `None`.
        // LIMIT-011's limit, of one path search, is the result all the same.
        let with_other_keys = |failure: &VerificationError, store: &TrustStore| {
            let again = verify(store);
            let definite = failure.code != ErrorCode::RevocationUnknown;
            let ran_out = |again: &VerificationError| {
                again.code == ErrorCode::ResourceLimitExceeded && budget.ran_out()
            };
            (!definite || !again.as_ref().is_err_and(ran_out)).then_some(again)
        };
        budget.trust.own_crls_first();
        let mut result = verify(&state.store);
        let mut asked = BTreeSet::new();
        let mut authenticated = false;
        while let Err(failure) = &result {
            if state.aborted {
                if limited(failure) || !budget.trust.every_crl_counts() {
                    break;
                }
                let Some(again) = with_other_keys(failure, &state.store) else {
                    break;
                };
                result = again;
                continue;
            }
            // Ask about exactly the certificates the verifier reports without
            // a usable CRL, as OpenSSL and Bouncy Castle look up CRLs for the
            // certificate being checked. The report carries each certificate,
            // whichever candidate path it was on, and `uncovered` alone reads
            // it (a revocation can name another path's gap, and the failure of
            // a CRL a source could replace its certificates), so a new code
            // cannot be handled here and not there. A result that names none
            // is final, but for `waiting`: asking about every selected
            // certificate would ask about covered ones.
            let mut named = match uncovered(failure) {
                Uncovered::Listed(named) => named.into_iter().cloned().collect(),
                Uncovered::Final => Vec::new(),
            };
            // A certificate already asked about is neither decoded nor
            // charged again.
            named.retain(|c| !asked.contains(c.sha256()));
            if named.is_empty() {
                named = waiting(failure, budget);
                named.retain(|c| !asked.contains(c.sha256()));
            }
            if named.is_empty() && !limited(failure) && budget.trust.other_keys_count() {
                let Some(again) = with_other_keys(failure, &state.store) else {
                    break;
                };
                result = again;
                continue;
            }
            if named.is_empty() {
                // An unknown status that names nothing arises when no
                // path passes the path checks: no CRL can help and the status is
                // no evidence, so the input is checked without revocation and
                // that failure is the result. A definite CRL failure or
                // revocation keeps its code, as without `--fetch-crls`, but
                // where another key's CRL waited for the source (CRL-007). (Where
                // the ones it names were asked about, the input was checked.)
                if failure.code == ErrorCode::RevocationUnknown && !authenticated {
                    authenticate(bytes, options, &state.store, format, budget)?;
                }
                break;
            }
            let mut targets = Vec::new();
            for certificate in &named {
                let der = certificate.der();
                // Two octets for each: what its hex took in the
                // report it was once decoded from.
                budget
                    .decoded_bytes
                    .charge(der.len().saturating_mul(2))
                    .map_err(|e| {
                        VerificationError::from_internal(
                            e,
                            ErrorCode::InvalidCertificate,
                            Stage::Certificate,
                        )
                    })?;
                let decoded = crate::oid::certificate_from_der(der)
                    .map_err(|e| error(ErrorCode::InvalidCertificate, e.to_string()))?;
                targets.push((certificate.sha256().to_owned(), der.clone(), decoded));
            }
            // Verification with required revocation stops at the first
            // signer without a CRL: later signers, nested signatures and
            // bundle members are not yet checked. Before the first
            // request, the whole input must pass integrity and trust
            // checks, so that no source is asked about a file that
            // fails them and that failure is the result.
            if !authenticated {
                authenticate(bytes, options, &state.store, format, budget)?;
                authenticated = true;
            }
            let mut added = false;
            for (sha256, der, cert) in &targets {
                asked.insert(sha256.clone());
                // A CRL of another key that waited for this counts now.
                added |= budget.trust.waits(sha256);
                budget.trust.asked_about(sha256);
                added |= state.request(sha256, der, cert, source)?;
                if state.aborted || core::mem::take(&mut state.reverify) {
                    break;
                }
            }
            // With nothing new the result stands.
            if added {
                result = verify(&state.store);
            }
        }
        // Evidence is still missing because the source stopped: say so, so
        // that "the source gave up" is distinct from "no CRL was available".
        // Only when the abort cut retrieval short: a certificate still
        // without a CRL was never asked about, or was being asked about.
        let cut_short = |e: &VerificationError| {
            state.aborted
                && match uncovered(e) {
                    Uncovered::Listed(named) => named.iter().any(|certificate| {
                        !asked.contains(certificate.sha256())
                            || state.aborted_for.as_deref() == Some(certificate.sha256())
                    }),
                    Uncovered::Final => false,
                }
        };
        match result {
            // A revocation is definite evidence and keeps its code; that
            // another path might have verified is marked.
            Err(e) if e.code != ErrorCode::RevocationUnknown && cut_short(&e) => {
                Err(e.detail("retrieval_aborted", true))
            }
            Err(e) if e.code == ErrorCode::RevocationUnknown && cut_short(&e) => {
                let mut aborted = error(
                    ErrorCode::CrlFetchAborted,
                    "the CRL source stopped retrieval before revocation status was known",
                );
                // Keep the verifier's structured details, such as the
                // certificates still without a CRL, its result, and the
                // signature outcomes it reported (POLICY-004), and what the
                // engine reads of them.
                aborted.details.extend(e.details);
                aborted.carried = e.carried;
                aborted.signatures = e.signatures;
                Err(aborted.detail("revocation_unknown", e.message))
            }
            result => result,
        }
    })();
    // A certificate the failed result still names, or under `--signatures any`
    // another signature's failure in it, whose source answered by
    // certificate, reports the points that answer left unused. A run ended
    // by the work budget or a failed check reports what was recorded until
    // then: that error is the result, but where a definite one stays (CRL-029).
    if let Err(failure) = &result {
        let signatures = failure.signatures.iter().flatten();
        let others = signatures.filter_map(|signature| signature.result().err());
        let named: Vec<String> = core::iter::once(failure)
            .chain(others)
            .flat_map(VerificationError::asked)
            .flat_map(|(_, certificates)| certificates)
            .map(|c| c.sha256().to_owned())
            .collect();
        state.report_unused_points(&named);
    }
    match result {
        Ok(mut verified) => {
            verified.crl_retrieval = Some(state.report);
            Ok(verified)
        }
        Err(e) => Err(e.detail("crl_retrieval", state.report)),
    }
}

/// The limit a body of `len` bytes exceeds, reported with the cap it hit:
/// the per-CRL size, or the request's allowance with the bytes already taken
/// from earlier bodies of the same response.
fn body_over_allowance(len: usize, total: usize, max_bytes: usize) -> Option<VerificationError> {
    if len > MAX_CRL_BYTES {
        Some(limit("crl_response_bytes", MAX_CRL_BYTES, 0, len))
    } else if total.saturating_add(len) > max_bytes {
        Some(limit("crl_response_bytes", max_bytes, total, len))
    } else {
        None
    }
}

/// What a retrieved body that is not loaded is to the verdict (CRL-061),
/// decided once where it fails to load or rssig's own limit drops it. The
/// detailed code stays in `crl_retrieval.failures`; only this class acts. A
/// body that loads is evaluated as any CRL is, and a source's own failure
/// never reaches the engine as a body, so neither has a class here. Both
/// classes may be a CRL of the certificate's issuer: `settle` reads the CRL
/// envelope of the body, and one claiming that issuer leaves the certificates
/// it could cover unknown unless a usable CRL that the issuer's key on the
/// path signed and that is newer decides; a body that is no CRL envelope, or claims another issuer, is no
/// evidence and has no effect (other usable CRLs decide, and with none the
/// status is unknown as before).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Evidence {
    /// A body that was decoded and charged but not loaded: it failed to load,
    /// or the retained-CRL cap dropped it.
    UnusableIssuer,
    /// A body rssig dropped unread, because it is over the size caps
    /// (CRL-045) or came in a response past the entry bound (LIMIT-T004). It
    /// was not decoded or charged, so `settle` charges the read of its
    /// envelope.
    Unread,
}

/// What one response's bodies turned out to be.
#[derive(Default)]
struct Loaded {
    /// A CRL not already loaded was added.
    added: bool,
    /// The bytes of the bodies accepted within the size caps.
    accepted_bytes: usize,
    /// A body naming no URL loaded as a CRL of the certificate's issuer: the
    /// source answered by certificate or issuer.
    by_certificate: bool,
    /// Such a body brought a full CRL (no issuingDistributionPoint, not a
    /// delta) that was not already loaded: it serves every certificate of
    /// that issuer and role, so verification runs again first.
    full_added: bool,
    /// The last body naming no URL that was refused (over the byte
    /// allowance, not a CRL, or past the retained-CRL cap), held while a
    /// listed point is unanswered: it may be the answer to those points.
    /// It comes after the other bodies rejected on load (CRL-049).
    refused: Option<VerificationError>,
}

/// What a failed result tells retrieval to ask about.
enum Uncovered<'e> {
    /// The certificates the verifier names without a usable CRL, each once.
    Listed(Vec<&'e AskedCertificate>),
    /// No source can help, or nothing is named: the result is final, but for
    /// what [`waiting`] finds.
    Final,
}

/// The certificates `failure` asks about: those without a CRL, then those
/// whose only CRLs have expired or are unusable for another reason a source's
/// CRL could replace, which can be refreshed. Any other result is definite
/// evidence: only the certificates it names (and those [`waiting`] adds) are
/// worth asking about, never
/// every selected one, which would ask about covered ones.
fn uncovered(failure: &VerificationError) -> Uncovered<'_> {
    let mut named: Vec<&AskedCertificate> = Vec::new();
    // Once each: a certificate can lack a CRL on one path and have only an
    // expired or unusable one on another.
    for certificate in failure.asked().flat_map(|(_, certificates)| certificates) {
        if !named.iter().any(|c| c.sha256() == certificate.sha256()) {
            named.push(certificate);
        }
    }
    if named.is_empty() {
        Uncovered::Final
    } else {
        Uncovered::Listed(named)
    }
}

/// Whether `failure`, or that of a signature it lists, is a limit's, which
/// ends the run (LIMIT-011): nothing more is asked but what a primary before
/// it names itself.
fn limited(failure: &VerificationError) -> bool {
    let limit = |error: &VerificationError| error.code == ErrorCode::ResourceLimitExceeded;
    let mut signatures = failure.signatures.iter().flatten();
    limit(failure) || signatures.any(|signature| signature.result().err().is_some_and(limit))
}

/// The certificates to ask about that `failure` does not name itself: under
/// `--signatures any` it is one signature's, and the failure of another names
/// those that wait for the source before a CRL of another key of their issuer
/// clears them (CRL-007).
fn waiting(failure: &VerificationError, budget: &Budget) -> Vec<AskedCertificate> {
    let mut waiting: Vec<AskedCertificate> = Vec::new();
    if limited(failure) {
        return waiting;
    }
    let signatures = failure.signatures.iter().flatten();
    for error in signatures.filter_map(|signature| signature.result().err()) {
        for certificate in error.asked().flat_map(|(_, certificates)| certificates) {
            let sha256 = certificate.sha256();
            if budget.trust.waits(sha256) && !waiting.iter().any(|c| c.sha256() == sha256) {
                waiting.push(certificate.clone());
            }
        }
    }
    waiting
}

/// Verify the whole input without revocation: every signature, nested
/// signature, timestamp and bundle member must pass integrity and trust
/// checks before a CRL source is asked about any of it (CRL-011). Under
/// `--signatures any` a failure the policy sets aside still stops the run:
/// the first failed outcome, in file order, is the result (the owner kept
/// this in PR #143, POLICY-T005). The failure says it is of this check, so
/// that the rejection's policy does not claim revocation (POLICY-011).
fn authenticate(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
    store: &TrustStore,
    format: crate::format::Format,
    budget: &Budget,
) -> Result<(), VerificationError> {
    budget.log.debug(
        Stage::Revocation,
        format_args!(
            "CRL retrieval: verifying without revocation (integrity and trust of the whole input)"
        ),
    );
    let options = VerifyOptions {
        trust: Some(store),
        check_revocation: false,
        ..*options
    };
    let verification = budget
        .trust
        .before_requests(|| verify_inner_budget(bytes, &options, format, budget))
        .map_err(|e| {
            VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
        });
    let failed = match verification {
        Ok(verification) => first_set_aside(verification),
        Err(error) => Some(error),
    };
    match failed {
        Some(error) => Err(error.before_requests()),
        None => Ok(()),
    }
}

/// The first signature `any` set aside in `verification` or, after its own
/// signatures, in a bundle member's, as the error CRL-011 makes the result:
/// that signature's failure with the policy and the outcomes of the report
/// it came from, and a member's name as a bundle member's error carries it.
fn first_set_aside(mut verification: Verification) -> Option<VerificationError> {
    let failed = |signatures: &mut Vec<Signature>| {
        let failure = signatures.iter().find_map(|s| s.result().err().cloned());
        failure.map(|mut error| {
            error.signatures = Some(core::mem::take(signatures));
            error
        })
    };
    if let Some(error) = failed(&mut verification.signatures) {
        return Some(error);
    }
    let packages = verification.appx.as_ref()?.bundle_packages.as_ref()?;
    let members = verification.members.iter_mut().zip(packages);
    members.into_iter().find_map(|(member, package)| {
        failed(&mut member.signatures)
            .map(|e| e.detail("bundle_package", package.file_name.as_str()))
    })
}

fn verify_with(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
    store: &TrustStore,
    format: crate::format::Format,
    budget: &Budget,
) -> Result<Verification, VerificationError> {
    budget.log.debug(
        Stage::Revocation,
        format_args!(
            "CRL retrieval: verifying with required revocation and {} loaded CRL(s)",
            store.crl_count()
        ),
    );
    let options = VerifyOptions {
        trust: Some(store),
        ..*options
    };
    verify_inner_budget(bytes, &options, format, budget).map_err(|e| {
        VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TrustStore, verify::RevocationPolicy};
    use ::der::Decode;

    /// LIB-T026: a body's URL is quoted in a record, or said to be absent;
    /// never an `Option`'s `Debug` text (`Some("..")`, `None`).
    #[test]
    fn a_record_names_a_body_by_its_quoted_url_or_says_it_named_none() {
        assert_eq!(
            BodyUrl(Some("http://a/\"b\".crl")).to_string(),
            r#"from "http://a/\"b\".crl""#
        );
        assert_eq!(BodyUrl(None).to_string(), "naming no URL");
    }
    struct Never;
    impl CrlSource for Never {
        fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            Ok(fetch_each(request, |_url, _max_bytes| {
                panic!("unexpected provider call")
            }))
        }
    }
    fn store() -> TrustStore {
        let mut store = TrustStore::default();
        store
            .add_roots(include_bytes!("../../tests/fixtures/root.der"))
            .unwrap();
        store
    }
    /// LIB-T030: a source error's detail is a `DetailValue`. The
    /// `compile_fail` doctest on `detail` is what pins the refusal of an
    /// `Option`; `crl_source_error_detail_takes_a_detail_value` pins that the
    /// bound asks no more than `DetailValue`, and
    /// `detail_accepts_exactly_the_non_null_types` the accepted set. So an absent value is left out with
    /// `detail_if_some` and reaches neither the failure's `details` nor the error it becomes.
    #[test]
    fn an_absent_source_error_detail_is_omitted_never_null() {
        let error = CrlSourceError::new(CrlSourceErrorKind::Failed, "x")
            .detail("good", 7u64)
            .detail_if_some("present", Some("a"))
            .detail_if_some("absent", None::<&str>)
            .detail_if_some("none", None::<ErrorCode>);
        assert_eq!(error.details.get("good"), Some(&serde_json::json!(7)));
        assert_eq!(error.details.get("present"), Some(&serde_json::json!("a")));
        assert!(!error.details.contains_key("absent"));
        assert!(!error.details.contains_key("none"));
        let error = error.into_error();
        assert!(!error.details.contains_key("absent"));
        assert!(!serde_json::to_string(&error).unwrap().contains("null"));
    }
    /// LIB-T031: a source can write `null` straight into the public `details`
    /// map, which `detail` cannot see; the error the engine reports from it
    /// carries none, so a source's `null` never reaches a result.
    #[test]
    fn a_source_error_details_null_never_reaches_the_reported_error() {
        let mut error = CrlSourceError::new(CrlSourceErrorKind::Failed, "x").detail("kept", 1u64);
        error.details.insert("top".into(), serde_json::Value::Null);
        error.details.insert(
            "nested".into(),
            serde_json::json!({"a": null, "b": [null, 2]}),
        );
        let error = error.into_error();
        assert_eq!(error.details["kept"], serde_json::json!(1));
        assert!(!error.details.contains_key("top"));
        assert_eq!(error.details["nested"], serde_json::json!({"b": [2]}));
        assert!(!serde_json::to_string(&error).unwrap().contains("null"));
    }
    /// LIB-T031, end to end: a source that plants `null` in a failure's
    /// `details`, by `detail` and straight into the public map, leaves none in
    /// the retrieval report the engine builds from it (the failure entries and
    /// their serialized form).
    #[test]
    fn a_source_failure_carrying_null_details_leaves_none_in_the_report() {
        struct PlantsNull;
        impl CrlSource for PlantsNull {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                let mut error = CrlSourceError::new(CrlSourceErrorKind::Failed, "down")
                    .detail("viadetail", serde_json::json!({"a": null, "b": 1}));
                error
                    .details
                    .insert("direct".into(), serde_json::Value::Null);
                error.details.insert(
                    "directnested".into(),
                    serde_json::json!([null, {"c": null}]),
                );
                Err(error)
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(
            &mut state,
            "a",
            &signer_with_points("a", 2),
            &mut PlantsNull,
        )
        .unwrap();
        assert!(!state.report.failures.is_empty());
        for failure in &state.report.failures {
            assert_eq!(failure.details["viadetail"], serde_json::json!({"b": 1}));
            assert!(!failure.details.contains_key("direct"));
            assert_eq!(failure.details["directnested"], serde_json::json!([{}]));
        }
        assert!(
            !serde_json::to_string(&state.report)
                .unwrap()
                .contains("null")
        );
    }
    #[test]
    fn retrieval_cannot_bypass_integrity_trust_or_explicit_revocation() {
        let store = store();
        let options = VerifyOptions::trusted(&store, 1800000000);
        for (bytes, code) in [
            (
                include_bytes!("../../tests/fixtures/bad-crl-discovery-image.exe").as_slice(),
                ErrorCode::ImageDigestMismatch,
            ),
            (
                include_bytes!("../../tests/fixtures/good-pe64.exe").as_slice(),
                ErrorCode::RevocationUnknown,
            ),
        ] {
            assert_eq!(
                verify_with_crl_source(bytes, None, &options, &mut Never)
                    .unwrap_err()
                    .error()
                    .code,
                code
            );
        }
        // Transport policy is the source's (the application's
        // `HttpCrlSource` tests that it refuses a private destination).
        let bytes = include_bytes!("../../tests/fixtures/good-crl-discovery.exe");
        let empty = TrustStore::default();
        assert_eq!(
            verify_with_crl_source(
                bytes,
                None,
                &VerifyOptions::trusted(&empty, 1800000000),
                &mut Never
            )
            .unwrap_err()
            .error()
            .code,
            ErrorCode::UntrustedRoot
        );
        assert_eq!(
            verify_with_crl_source(
                bytes,
                None,
                &VerifyOptions::integrity_only(1800000000),
                &mut Never
            )
            .unwrap_err()
            .error()
            .code,
            ErrorCode::Configuration
        );
        let options =
            VerifyOptions::trusted_with_revocation(&store, 1800000000, RevocationPolicy::Disabled);
        assert_eq!(
            verify_with_crl_source(bytes, None, &options, &mut Never)
                .unwrap_err()
                .error()
                .code,
            ErrorCode::Configuration
        );
    }
    /// An error raised before verification, a configuration or a detection
    /// error, is the same from the free function as from `Verifier`, which
    /// the CLI uses: the same code, details and `causes` (CAT-T002).
    #[test]
    fn errors_before_verification_match_the_verifiers() {
        let store = store();
        let trusted = VerifyOptions::trusted(&store, 1800000000);
        let integrity = VerifyOptions::integrity_only(1800000000);
        let catalog = include_bytes!("../../tests/fixtures/unsupported-format-catalog.cat");
        let good = include_bytes!("../../tests/fixtures/good-crl-discovery.exe");
        for (bytes, options, code) in [
            (&catalog[..], &trusted, ErrorCode::UnsupportedFormat),
            (&good[..], &integrity, ErrorCode::Configuration),
        ] {
            let plain = verify_with_crl_source(bytes, None, options, &mut Never).unwrap_err();
            let verifier = crate::verify::Verifier::new(options)
                .verify_with_crl_source(bytes, None, &mut Never)
                .unwrap_err();
            let error = plain.error();
            assert_eq!(error.code, code);
            assert_eq!(error.causes, vec![error.message.clone()]);
            assert_eq!(
                serde_json::to_value(plain.answer()).unwrap(),
                serde_json::to_value(verifier.answer()).unwrap()
            );
        }
    }
    #[test]
    fn provider_overflow_is_rejected_without_loading_or_trusting_the_artifact() {
        struct Huge;
        impl CrlSource for Huge {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(fetch_each(request, |_url, cap| {
                    Ok(SourcedCrl::new(vec![0; cap + 1]))
                }))
            }
        }
        let store = store();
        let result = verify_with_crl_source(
            include_bytes!("../../tests/fixtures/good-crl-discovery.exe"),
            None,
            &VerifyOptions::trusted(&store, 1800000000),
            &mut Huge,
        )
        .unwrap_err()
        .into_error();
        // An over-cap response is no evidence: not loaded, not reported as an
        // artifact, and the status stays unknown with the reason recorded.
        assert_eq!(result.code, ErrorCode::RevocationUnknown);
        let report = &result.details["crl_retrieval"];
        assert_eq!(report["artifacts"], serde_json::json!([]));
        let failure = &report["failures"][0];
        assert_eq!(failure["code"], "resource_limit_exceeded");
        assert_eq!(failure["details"]["resource"], "crl_response_bytes");
        assert_eq!(failure["details"]["requested"], MAX_CRL_BYTES + 1);
    }
    /// The good-crl-discovery signer with `count` distinct listed URIs.
    fn signer_with_points(tag: &str, count: usize) -> Certificate {
        let uris: Vec<_> = (0..count)
            .map(|i| format!("http://crl.example.invalid/{tag}-{i}.crl"))
            .collect();
        signer_with_uris(&uris)
    }
    /// The good-crl-discovery signer listing exactly `uris`, one per point.
    fn signer_with_uris(uris: &[String]) -> Certificate {
        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            match body.len() {
                n @ 0..128 => out.push(n as u8),
                n @ 128..256 => out.extend([0x81, n as u8]),
                n @ 256..65536 => out.extend([0x82, (n >> 8) as u8, n as u8]),
                n => out.extend([0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]),
            }
            out.extend_from_slice(body);
            out
        }
        let pe = crate::parse::Pe::parse(include_bytes!(
            "../../tests/fixtures/good-crl-discovery.exe"
        ))
        .unwrap();
        let sd = crate::parse::SignedData::parse(pe.signature().unwrap()).unwrap();
        let mut cert = sd.certificate_choices()[0].x509().unwrap().clone();
        let mut points = Vec::new();
        for uri in uris {
            points.extend(tlv(
                0x30,
                &tlv(0xa0, &tlv(0xa0, &tlv(0x86, uri.as_bytes()))),
            ));
        }
        cert.tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|e| e.extn_id.to_string() == "2.5.29.31")
            .unwrap()
            .extn_value = ::der::asn1::OctetString::new(tlv(0x30, &points)).unwrap();
        cert
    }
    /// Ask the source about `cert` through the engine's per-certificate path.
    fn ask(
        state: &mut Retrieval<'_, '_>,
        sha256: &str,
        cert: &Certificate,
        source: &mut dyn CrlSource,
    ) -> Result<bool, VerificationError> {
        use ::der::Encode;
        let der = cert.to_der().unwrap();
        state.request(sha256, &der, cert, source)
    }
    /// A DER TLV with a one- or two-octet length.
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match body.len() {
            n if n < 0x80 => out.push(n as u8),
            n => out.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend(body);
        out
    }

    /// CRL-T109 asks about a certificate by the bytes it was given in, but the
    /// issuer name a source is asked about stays the decoded name encoded:
    /// that is how every CRL's issuer is read (`trust::crl_issuers`) and what
    /// `load` compares an answer without a URL with, so a name whose SET OF is
    /// out of DER order is the sorted one on both sides. The test pins the
    /// request; `load` compares with that same name.
    #[test]
    fn the_issuer_a_source_is_asked_about_is_the_decoded_name_encoded() {
        // path-leaf.der with its issuer rewritten to a name whose one RDN
        // lists organizationName before commonName: not DER order.
        let leaf = include_bytes!("../../tests/fixtures/path-leaf.der");
        let attribute = |oid: u8, value: &[u8]| {
            tlv(
                0x30,
                &[tlv(0x06, &[0x55, 0x04, oid]), tlv(0x0c, value)].concat(),
            )
        };
        let out_of_order = tlv(
            0x30,
            &tlv(
                0x31,
                &[attribute(0x0a, b"a"), attribute(0x03, b"b")].concat(),
            ),
        );
        let outer = crate::der::one(leaf, 0x30).unwrap().children().unwrap();
        let mut tbs: Vec<Vec<u8>> = crate::der::one(outer[0].full, 0x30)
            .unwrap()
            .children()
            .unwrap()
            .iter()
            .map(|n| n.full.to_vec())
            .collect();
        tbs[3] = out_of_order.clone();
        let raw = tlv(
            0x30,
            &[
                tlv(0x30, &tbs.concat()),
                outer[1].full.to_vec(),
                outer[2].full.to_vec(),
            ]
            .concat(),
        );
        let cert = Certificate::from_der(&raw).unwrap();
        let sorted = ::der::Encode::to_der(&cert.tbs_certificate.issuer).unwrap();
        // The premises: the file's issuer is as written, and the decoded name
        // encodes sorted, so it is another byte string.
        assert_eq!(crate::der::tbs_issuer(&raw, 0xa0, 2).unwrap(), out_of_order);
        assert_ne!(sorted, out_of_order);

        struct Issuers(Vec<Vec<u8>>);
        impl CrlSource for Issuers {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                self.0.push(request.issuer.to_vec());
                Ok(CrlResponse::default())
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Issuers(Vec::new());
        state.request("a", &raw, &cert, &mut source).unwrap();
        assert_eq!(source.0, [sorted]);
    }
    /// Records what the source was asked, and answers every listed URI with
    /// the next kind in turn.
    struct Kinds {
        kinds: Vec<CrlSourceErrorKind>,
        calls: usize,
        urls: Vec<String>,
        issuers: Vec<Vec<u8>>,
    }
    impl Kinds {
        fn new(kinds: Vec<CrlSourceErrorKind>) -> Self {
            Self {
                kinds,
                calls: 0,
                urls: Vec::new(),
                issuers: Vec::new(),
            }
        }
    }
    impl CrlSource for Kinds {
        fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            self.calls += 1;
            self.issuers.push(request.issuer.to_vec());
            Ok(fetch_each(request, |url, _| {
                self.urls.push(url.into());
                let kind = self.kinds[(self.urls.len() - 1) % self.kinds.len()];
                Err(CrlSourceError::new(kind, "no CRL").detail("hint", "test"))
            }))
        }
    }
    #[test]
    fn a_source_with_no_cap_is_not_stopped_by_the_engine_on_request_or_url_count() {
        use CrlSourceErrorKind::*;
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Kinds::new(vec![Failed]);
        // One URI, many issuers: many requests, one distinct URI. The engine
        // keeps no total of requests (CRL-039); only the source may.
        let shared = |i: usize| {
            use core::str::FromStr;
            let mut cert = signer_with_points("shared", 1);
            cert.tbs_certificate.issuer =
                x509_cert::name::Name::from_str(&format!("CN=issuer {i}")).unwrap();
            cert
        };
        let requests = 192;
        for i in 0..requests {
            assert!(!ask(&mut state, &format!("c{i}"), &shared(i), &mut source).unwrap());
        }
        assert_eq!(source.calls, requests);
        // Nor does it cap the distinct URIs it passes on: that is the
        // source's too. 12 certificates of 16 points each are 192 URIs.
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Kinds::new(vec![Failed]);
        for i in 0..12 {
            ask(
                &mut state,
                &format!("u{i}"),
                &signer_with_points(&format!("u{i}"), 16),
                &mut source,
            )
            .unwrap();
        }
        assert_eq!(source.urls.len(), 192);
    }
    #[test]
    fn every_certificate_of_one_issuer_is_offered_to_the_source_with_its_points() {
        use CrlSourceErrorKind::*;
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Kinds::new(vec![Failed]);
        // Many certificates of one issuer listing one URL: each is asked
        // about with the point (CRL-033); reusing the first answer is the
        // source's, which this one does not do.
        for i in 0..=64 {
            assert!(
                !ask(
                    &mut state,
                    &format!("c{i}"),
                    &signer_with_points("shared", 1),
                    &mut source
                )
                .unwrap()
            );
        }
        assert_eq!(source.calls, 65);
        assert_eq!(source.urls.len(), 65);
        // Each certificate reports the shared point's failure.
        for i in 0..=64 {
            let certificate = format!("c{i}");
            assert!(
                state
                    .report
                    .failures
                    .iter()
                    .any(|f| f.certificate_sha256 == certificate && f.url.is_some()),
                "{certificate}"
            );
        }
    }
    #[test]
    fn a_failure_under_an_unhygienic_spelling_is_recorded_for_each_certificate_under_the_point() {
        // The source names the point with a trailing space: the URL is not
        // recorded as given, but the source's failure is, under the point as
        // listed, for every certificate it was offered for (CRL-055).
        struct Spaced;
        impl CrlSource for Spaced {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                let mut response = CrlResponse::new();
                for point in request.distribution_points {
                    response = response.with_failure(
                        CrlSourceError::new(CrlSourceErrorKind::Failed, "down")
                            .with_url(format!("{point} ")),
                    );
                }
                Ok(response)
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let cert = signer_with_points("a", 1);
        ask(&mut state, "a", &cert, &mut Spaced).unwrap();
        ask(&mut state, "b", &cert, &mut Spaced).unwrap();
        assert!(
            state
                .report
                .failures
                .iter()
                .any(|f| f.certificate_sha256 == "b"
                    && f.message == "down"
                    && f.url == point("a", 0)),
            "{:?}",
            state.report.failures
        );
    }
    #[test]
    fn every_certificate_is_asked_whatever_its_issuer_role_or_authority_key() {
        // The engine keeps no issuer key: a CA and an end entity of one
        // issuer, a certificate whose authorityKeyIdentifier cannot be read,
        // and a second certificate of an issuer already asked about are all
        // asked, even with no point to pass on (CRL-033).
        use ::der::{Decode, Encode};
        use x509_cert::ext::{Extension, pkix::BasicConstraints};
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Kinds::new(vec![CrlSourceErrorKind::Failed]);
        let leaf = signer_with_uris(&[]);
        let mut ca = leaf.clone();
        let constraints = BasicConstraints {
            ca: true,
            path_len_constraint: None,
        };
        let extension = Extension {
            extn_id: ::der::oid::ObjectIdentifier::new_unwrap("2.5.29.19"),
            critical: true,
            extn_value: ::der::asn1::OctetString::new(constraints.to_der().unwrap()).unwrap(),
        };
        let extensions = ca.tbs_certificate.extensions.get_or_insert_with(Vec::new);
        extensions.retain(|e| e.extn_id != extension.extn_id);
        extensions.push(extension);
        let _ = Certificate::from_der(&ca.to_der().unwrap()).unwrap();
        let mut broken = leaf.clone();
        let extensions = broken.tbs_certificate.extensions.as_mut().unwrap();
        let aki = extensions
            .iter_mut()
            .find(|e| e.extn_id.to_string() == "2.5.29.35")
            .expect("the signer has an authorityKeyIdentifier");
        aki.extn_value = ::der::asn1::OctetString::new(vec![0x04, 0x00]).unwrap();
        ask(&mut state, "leaf", &leaf, &mut source).unwrap();
        ask(&mut state, "ca", &ca, &mut source).unwrap();
        ask(&mut state, "leaf2", &leaf, &mut source).unwrap();
        ask(&mut state, "broken", &broken, &mut source).unwrap();
        ask(&mut state, "broken2", &broken, &mut source).unwrap();
        assert_eq!(source.calls, 5);
        assert!(source.urls.is_empty());
    }
    #[test]
    fn a_failure_without_a_url_in_a_response_answers_every_point() {
        struct DeniesAll;
        impl CrlSource for DeniesAll {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new()
                    .with_failure(CrlSourceError::new(CrlSourceErrorKind::Denied, "policy")))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "a", &signer_with_points("a", 2), &mut DeniesAll).unwrap();
        // One entry per point, each the source's own denial: no
        // contradictory "returned nothing".
        let entries: Vec<_> = state
            .report
            .failures
            .iter()
            .map(|f| (f.url.is_some(), f.code))
            .collect();
        assert_eq!(
            entries,
            [
                (true, ErrorCode::CrlFetchDenied),
                (true, ErrorCode::CrlFetchDenied)
            ]
        );
    }
    #[test]
    fn a_failure_without_a_url_is_recorded_as_it_is_when_every_point_was_named() {
        // With no point left unanswered, a failure naming no URL answers
        // none: it is recorded once, as it is.
        // Not held, it keeps its place in response order, before a body
        // rejected on load (CRL-049).
        struct NamesThenDenies;
        impl CrlSource for NamesThenDenies {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new()
                    .with_failure(
                        CrlSourceError::new(CrlSourceErrorKind::Failed, "down")
                            .with_url(request.distribution_points[0].clone()),
                    )
                    .with_failure(CrlSourceError::new(CrlSourceErrorKind::Denied, "policy"))
                    .with_crl(SourcedCrl::new(
                        include_bytes!("../../tests/fixtures/root.der").to_vec(),
                    )))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(
            &mut state,
            "a",
            &signer_with_points("a", 1),
            &mut NamesThenDenies,
        )
        .unwrap();
        let entries: Vec<_> = state
            .report
            .failures
            .iter()
            .map(|f| (f.url.is_some(), f.code))
            .collect();
        assert_eq!(
            entries,
            [
                (true, ErrorCode::CrlFetchFailed),
                (false, ErrorCode::CrlFetchDenied),
                (false, ErrorCode::InvalidCrl)
            ]
        );
    }
    #[test]
    fn the_first_failure_without_a_url_comes_after_the_bodies_rejected_on_load() {
        // `CrlRetrievalReport::failures`: the held failure answers the point
        // after the body that is no CRL is recorded, though it came first.
        struct DeniesThenNotACrl;
        impl CrlSource for DeniesThenNotACrl {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new()
                    .with_failure(CrlSourceError::new(CrlSourceErrorKind::Denied, "policy"))
                    .with_crl(SourcedCrl::new(
                        include_bytes!("../../tests/fixtures/root.der").to_vec(),
                    )))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(
            &mut state,
            "a",
            &signer_with_points("a", 1),
            &mut DeniesThenNotACrl,
        )
        .unwrap();
        let entries: Vec<_> = state
            .report
            .failures
            .iter()
            .map(|f| (f.url.is_some(), f.code))
            .collect();
        assert_eq!(
            entries,
            [
                (false, ErrorCode::InvalidCrl),
                (true, ErrorCode::CrlFetchDenied)
            ]
        );
    }
    /// A response of `bodies` and `failures`, the same for every request.
    struct Scripted(Vec<SourcedCrl>, Vec<CrlSourceError>);
    impl CrlSource for Scripted {
        fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            let response = self
                .0
                .iter()
                .cloned()
                .fold(CrlResponse::new(), CrlResponse::with_crl);
            Ok(self
                .1
                .iter()
                .cloned()
                .fold(response, CrlResponse::with_failure))
        }
    }
    fn not_a_crl() -> SourcedCrl {
        SourcedCrl::new(include_bytes!("../../tests/fixtures/root.der").to_vec())
    }
    /// Each failure entry as its URL and code, in report order.
    fn entries(state: &Retrieval<'_, '_>) -> Vec<(Option<String>, ErrorCode)> {
        state
            .report
            .failures
            .iter()
            .map(|f| (f.url.clone(), f.code))
            .collect()
    }
    fn point(tag: &str, i: usize) -> Option<String> {
        Some(format!("http://crl.example.invalid/{tag}-{i}.crl"))
    }
    /// A body that is a CRL envelope and nothing else, so no loader reads it:
    /// a SEQUENCE of tbsCertList (signature algorithm, `issuer`, thisUpdate),
    /// signatureAlgorithm and signature.
    fn envelope_claiming(issuer: &[u8], this_update: &str) -> SourcedCrl {
        let algorithm = tlv(0x30, &tlv(0x06, &[0x2a, 0x03, 0x04]));
        let tbs = [
            algorithm.clone(),
            issuer.to_vec(),
            tlv(0x17, this_update.as_bytes()),
        ]
        .concat();
        SourcedCrl::new(tlv(
            0x30,
            &[tlv(0x30, &tbs), algorithm, tlv(0x03, &[0])].concat(),
        ))
    }
    #[test]
    fn a_body_that_does_not_load_is_noted_for_the_issuer_it_claims() {
        // CRL-061: a body the loader refuses that claims the issuer of the
        // certificate asked about is kept, with its thisUpdate, so that the
        // verification does not call the status good without it; the
        // refusal is still recorded.
        use ::der::Encode;
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let cert = signer_with_points("a", 1);
        let issuer = cert.tbs_certificate.issuer.to_der().unwrap();
        let mut source = Scripted(
            vec![envelope_claiming(&issuer, "270115075820Z")],
            Vec::new(),
        );
        ask(&mut state, "a", &cert, &mut source).unwrap();
        assert_eq!(entries(&state), [(point("a", 0), ErrorCode::InvalidCrl)]);
        assert_eq!(state.store.crl_count(), 0);
        let [refused] = state.store.refused() else {
            panic!("one body noted");
        };
        assert_eq!(refused.issuer, issuer);
        assert_eq!(refused.this_update, Some(1_799_999_900));
        assert_eq!(refused.next_update, None);
        // The same body again is noted once.
        let mut source = Scripted(
            vec![envelope_claiming(&issuer, "270115075820Z")],
            Vec::new(),
        );
        ask(&mut state, "b", &cert, &mut source).unwrap();
        assert_eq!(state.store.refused().len(), 1);
    }
    #[test]
    fn a_body_whose_issuer_is_no_unicode_text_does_not_load() {
        // CRL-061, PATH-040 (PATH-T057): a fetched CRL whose issuer holds a
        // BMPString with a surrogate unit is refused as OpenSSL refuses it,
        // as a supplied one is: no CRL loads, and the body is an invalid CRL.
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let cert = signer_with_points("a", 1);
        let crl = include_bytes!("../../tests/fixtures/crl-name-bmp-surrogate.crl");
        let mut source = Scripted(vec![SourcedCrl::new(crl.to_vec())], Vec::new());
        ask(&mut state, "a", &cert, &mut source).unwrap();
        assert_eq!(entries(&state), [(point("a", 0), ErrorCode::InvalidCrl)]);
        assert_eq!(state.store.crl_count(), 0);
        assert!(crate::oid::crl_from_der(crl).is_err());
    }
    #[test]
    fn every_spelling_of_the_issuer_is_kept_as_one_issuer() {
        // CRL-061: names that match as CRL-041 compares them are the
        // certificate's issuer, kept once under the request's own spelling, so
        // spellings an attacker can make without limit do not make more.
        use ::der::Encode;
        use core::str::FromStr;
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let cert = signer_with_points("a", 1);
        let issuer = cert.tbs_certificate.issuer.to_der().unwrap();
        let bodies: Vec<SourcedCrl> = (0..60)
            .map(|i| {
                let name = format!(
                    "CN={}",
                    "RSSIG TEST ROOT".replace(' ', &" ".repeat(1 + i % 3))
                );
                let name = x509_cert::name::Name::from_str(&name)
                    .unwrap()
                    .to_der()
                    .unwrap();
                envelope_claiming(&name, "270115075820Z")
            })
            .collect();
        let mut source = Scripted(bodies, Vec::new());
        ask(&mut state, "a", &cert, &mut source).unwrap();
        let [refused] = state.store.refused() else {
            panic!(
                "one marker for one issuer, got {}",
                state.store.refused().len()
            );
        };
        assert_eq!(refused.issuer, issuer);
    }
    #[test]
    fn a_body_naming_the_issuer_beyond_ascii_claims_another_issuer() {
        // CRL-061, CRL-062 (CRL-T127, owner "4 A"): a body that does not
        // load claims the certificate's issuer only when its name matches as
        // CRL-041 compares names, OpenSSL's ASCII-only fold, so one whose
        // issuer differs only in a non-ASCII space (U+00A0), which CRL-041
        // folded before, is another issuer's and is not held against it, as a
        // loaded CRL so named would not be; one in another ASCII case is.
        use ::der::Encode;
        use core::str::FromStr;
        let cert = signer_with_points("a", 1);
        for (name, claims) in [
            ("CN=RSSIG TEST ROOT", true),
            ("CN=rssig test\u{a0}root", false),
            ("CN=rssig test root\u{a0}", false),
        ] {
            let store = store();
            let budget = Budget::default();
            let mut state = Retrieval::new(&store, &budget);
            let named = x509_cert::name::Name::from_str(name)
                .unwrap()
                .to_der()
                .unwrap();
            let mut source = Scripted(vec![envelope_claiming(&named, "270115075820Z")], Vec::new());
            ask(&mut state, "a", &cert, &mut source).unwrap();
            assert_eq!(state.store.refused().len(), usize::from(claims), "{name}");
        }
    }
    #[test]
    fn a_body_naming_an_issuer_that_is_no_unicode_text_claims_no_issuer() {
        // CRL-061, PATH-040 (PATH-T057): a request names a certificate's
        // issuer, which decodes, so it never holds a value that is no Unicode
        // text (such a certificate is refused); a refused body whose claimed
        // issuer holds one (a BMPString of odd length) does not decode and
        // matches only its own bytes, so it does not claim the request's
        // issuer, whose BMPString is whole. Before PATH-040 such a name
        // decoded and compared by its whole bytes only; what this pins is
        // that it no longer decodes (PATH-040) and still claims nothing.
        let attribute =
            |oid: &[u8], tag: u8, value: &[u8]| tlv(0x30, &[tlv(6, oid), tlv(tag, value)].concat());
        let name = |common_name: Vec<u8>| {
            let other = attribute(&[0x55, 4, 10], 0x0c, b"b");
            tlv(0x30, &[tlv(0x31, &other), tlv(0x31, &common_name)].concat())
        };
        let issuer = name(attribute(&[0x55, 4, 3], 0x1e, &[0, b'A']));
        let malformed = name(attribute(&[0x55, 4, 3], 0x1e, &[0, b'A', 0]));
        assert!(crate::universal_string::name_from_der(&malformed).is_err());
        for (named, claims) in [(&issuer, 1), (&malformed, 0)] {
            let mut markers = Vec::new();
            let body = envelope_claiming(named, "270115075820Z");
            crate::trust::note_body_in(&mut markers, &|_| false, &body.bytes, &issuer);
            assert_eq!(markers.len(), claims, "{named:02x?}");
        }
    }
    #[test]
    fn a_marker_holds_the_issuer_as_it_was_asked_about_not_as_the_body_wrote_it() {
        // CRL-061: each judgement of a certificate prepares a marker's issuer
        // again, so it is the request's octets, a certificate's, however long
        // the refused body spells the same name (LIMIT-T046).
        let name = |common_name: &str| {
            let attribute = [tlv(6, &[0x55, 4, 3]), tlv(0x0c, common_name.as_bytes())].concat();
            tlv(0x30, &tlv(0x31, &tlv(0x30, &attribute)))
        };
        let issuer = name("a b");
        let spelled = name(&format!("A{}B", " ".repeat(80)));
        let mut markers = Vec::new();
        let body = envelope_claiming(&spelled, "270115075820Z");
        crate::trust::note_body_in(&mut markers, &|_| false, &body.bytes, &issuer);
        assert_eq!(markers.len(), 1);
        assert_eq!(markers[0].issuer, issuer);
    }
    #[test]
    fn a_marker_goes_when_the_same_crl_loads_from_another_body() {
        // CRL-061: a CRL that arrives framed so that the loader refuses it is
        // noted; when the same CRL then loads from another body what it said
        // is read, so the marker goes, and what decides does not depend on
        // which body came first.
        use ::der::Encode;
        let good = include_bytes!("../../tests/fixtures/good.crl");
        // An empty line after the first Base64 line (TRUST-009).
        let wrapped = {
            let pem =
                ::der::pem::encode_string("X509 CRL", ::der::pem::LineEnding::LF, good).unwrap();
            let second = pem.find('\n').unwrap() + 1 + 65;
            [&pem[..second], "\n", &pem[second..]].concat()
        };
        let cert = signer_with_points("a", 1);
        let issuer = cert.tbs_certificate.issuer.to_der().unwrap();
        for wrapped_first in [true, false] {
            let store = store();
            let budget = Budget::default();
            let mut state = Retrieval::new(&store, &budget);
            let (wrapped, der) = (
                SourcedCrl::new(wrapped.clone().into_bytes()),
                SourcedCrl::new(good.to_vec()),
            );
            let bodies = if wrapped_first {
                vec![wrapped, der]
            } else {
                vec![der, wrapped]
            };
            let mut source = Scripted(bodies, Vec::new());
            ask(&mut state, "a", &cert, &mut source).unwrap();
            assert_eq!(state.store.crl_count(), 1);
            assert!(state.store.refused().is_empty(), "{wrapped_first}");
        }
        // Without that CRL loaded, the wrapped one is noted for its issuer.
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(vec![SourcedCrl::new(wrapped.into_bytes())], Vec::new());
        ask(&mut state, "a", &cert, &mut source).unwrap();
        assert_eq!(state.store.refused().len(), 1);
        assert_eq!(state.store.refused()[0].issuer, issuer);
    }
    #[test]
    fn a_body_claiming_another_issuer_is_not_noted() {
        // CRL-061: a body that claims another issuer's name is another
        // issuer's, and a body that is no CRL envelope says nothing: both are
        // skipped, as before.
        use ::der::Encode;
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let cert = signer_with_points("a", 1);
        let other = tlv(
            0x30,
            &tlv(
                0x31,
                &tlv(
                    0x30,
                    &[tlv(0x06, &[0x55, 4, 3]), tlv(0x0c, b"another")].concat(),
                ),
            ),
        );
        assert_ne!(other, cert.tbs_certificate.issuer.to_der().unwrap());
        let mut source = Scripted(
            vec![
                envelope_claiming(&other, "270115075820Z"),
                not_a_crl(),
                SourcedCrl::new(b"<html>404 not found</html>".to_vec()),
            ],
            Vec::new(),
        );
        ask(&mut state, "a", &cert, &mut source).unwrap();
        assert!(state.store.refused().is_empty());
    }
    #[test]
    fn a_body_the_retained_crl_cap_drops_is_noted_for_its_issuer() {
        // CRL-061: rssig's own cap drops 65 CRLs of the certificate's issuer,
        // any of which may have revoked it, so the issuer's status is not left
        // to another CRL as if the body never came. They are one marker: the
        // CRLs share a thisUpdate.
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            vec![SourcedCrl::new(
                include_bytes!("../../tests/fixtures/limit-fetch-65-crls.pem").to_vec(),
            )],
            Vec::new(),
        );
        ask(&mut state, "a", &signer_with_points("a", 1), &mut source).unwrap();
        assert_eq!(state.store.crl_count(), 0);
        let [refused] = state.store.refused() else {
            panic!("one marker");
        };
        assert_eq!(refused.this_update, Some(1_799_999_900));
    }
    /// An envelope claiming `issuer`, followed by zeros up to `len` bytes.
    fn padded_envelope(issuer: &[u8], len: usize) -> SourcedCrl {
        let mut body = envelope_claiming(issuer, "270115075820Z").bytes;
        assert!(body.len() <= len);
        body.resize(len, 0);
        SourcedCrl::new(body)
    }
    #[test]
    fn a_body_over_the_size_caps_is_noted_for_its_issuer() {
        // CRL-062: a body rssig drops unread, over the per-body
        // cap or past the request's allowance, may be the issuer's revoking
        // CRL, so what its envelope claims is kept as for a body that does not
        // load; the refusal is still recorded, and the body is never decoded
        // (no artifact).
        use ::der::Encode;
        let cert = signer_with_points("a", 1);
        let issuer = cert.tbs_certificate.issuer.to_der().unwrap();
        let store = store();
        // Over the per-body cap.
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            vec![padded_envelope(&issuer, MAX_CRL_BYTES + 1)],
            Vec::new(),
        );
        ask(&mut state, "a", &cert, &mut source).unwrap();
        assert_eq!(
            entries(&state),
            [(point("a", 0), ErrorCode::ResourceLimitExceeded)]
        );
        assert!(state.report.artifacts.is_empty());
        let [refused] = state.store.refused() else {
            panic!("one marker for the over-cap body");
        };
        assert_eq!(refused.issuer, issuer);
        assert_eq!(refused.this_update, Some(1_799_999_900));
        // Within the per-body cap, past the request's allowance.
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let first = not_a_crl();
        state.max_total = store.encoded_len() + first.bytes.len() + 10;
        let mut source = Scripted(vec![first, padded_envelope(&issuer, 4096)], Vec::new());
        ask(&mut state, "a", &cert, &mut source).unwrap();
        assert_eq!(state.report.artifacts.len(), 1, "only the first is taken");
        assert_eq!(state.store.refused().len(), 1);
        assert_eq!(state.store.refused()[0].issuer, issuer);
        // Another issuer's body, and a body that is no envelope, are skipped
        // as before.
        let other = tlv(
            0x30,
            &tlv(
                0x31,
                &tlv(
                    0x30,
                    &[tlv(0x06, &[0x55, 4, 3]), tlv(0x0c, b"another")].concat(),
                ),
            ),
        );
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            vec![
                padded_envelope(&other, MAX_CRL_BYTES + 1),
                SourcedCrl::new(vec![0; MAX_CRL_BYTES + 1]),
            ],
            Vec::new(),
        );
        ask(&mut state, "a", &cert, &mut source).unwrap();
        assert!(state.store.refused().is_empty());
    }
    #[test]
    fn a_response_past_the_entry_bound_notes_its_bodies_for_the_issuer_they_claim() {
        // CRL-062: a response with more bodies than the bound, or
        // with more entries than bodies and the points offered allow, is not
        // used; the bodies in it that claim the certificate's issuer may be
        // its revoking CRL, so they are kept as a body that does not load is.
        // Their count is the source's, so they are one marker per issuer past
        // the bound (`refused_bodies_are_bounded_per_issuer_and_then_always_count`).
        use ::der::Encode;
        let cert = signer_with_points("a", 1);
        let issuer = cert.tbs_certificate.issuer.to_der().unwrap();
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let bodies: Vec<SourcedCrl> = (0..=MAX_RESPONSE_ENTRIES)
            .map(|i| envelope_claiming(&issuer, &format!("2701150758{:02}Z", i % 60)))
            .collect();
        let mut source = Scripted(bodies, Vec::new());
        assert!(!ask(&mut state, "a", &cert, &mut source).unwrap());
        assert_eq!(
            entries(&state),
            [(point("a", 0), ErrorCode::ResourceLimitExceeded)]
        );
        assert!(state.report.artifacts.is_empty());
        assert_eq!(state.store.crl_count(), 0);
        assert!(!state.store.refused().is_empty());
        assert!(state.store.refused().iter().all(|r| r.issuer == issuer));
        // Few bodies, but entries (bodies and failures) past what the points
        // offered allow.
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let failures = (0..=MAX_RESPONSE_ENTRIES)
            .map(|_| CrlSourceError::new(CrlSourceErrorKind::Failed, "no"))
            .collect();
        let mut source = Scripted(vec![envelope_claiming(&issuer, "270115075820Z")], failures);
        assert!(!ask(&mut state, "a", &cert, &mut source).unwrap());
        assert_eq!(state.store.refused().len(), 1);
        // Bodies that claim another issuer, or none, keep it as it was.
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            (0..=MAX_RESPONSE_ENTRIES).map(|_| not_a_crl()).collect(),
            Vec::new(),
        );
        assert!(!ask(&mut state, "a", &cert, &mut source).unwrap());
        assert!(state.store.refused().is_empty());
    }
    #[test]
    fn a_body_of_many_claims_is_noted_as_the_one_marker_that_always_counts() {
        // CRL-062: a body that claims the issuer in more distinct ways than a
        // marker can stand for ends as the one marker that always counts,
        // whatever it holds after that, so reading it keeps no more than the
        // bound.
        use ::der::Encode;
        let cert = signer_with_points("a", 1);
        let issuer = cert.tbs_certificate.issuer.to_der().unwrap();
        let body: String = (0..3 * crate::trust::MAX_REFUSED_PER_ISSUER)
            .map(|i| {
                // Each its own thisUpdate: minutes and seconds of one hour.
                let time = format!("27011507{:02}{:02}Z", i / 60, i % 60);
                let der = envelope_claiming(&issuer, &time).bytes;
                let base64 = <base64ct::Base64 as base64ct::Encoding>::encode_string(&der);
                format!("-----BEGIN X509 CRL-----\n{base64}\n-----END X509 CRL-----\n")
            })
            .collect();
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(vec![SourcedCrl::new(body.into_bytes())], Vec::new());
        ask(&mut state, "a", &cert, &mut source).unwrap();
        let [refused] = state.store.refused() else {
            panic!("one marker, got {}", state.store.refused().len());
        };
        assert_eq!(refused.this_update, None);
        assert_eq!(refused.next_update, None);
        assert_eq!(refused.issuer, issuer);
    }
    #[test]
    fn reading_a_body_dropped_unread_is_charged_to_the_work_budget() {
        // CRL-062: the envelope read of a body rssig dropped
        // unread is bounded by the work budget as the decoding of a body it
        // loads is, so a source cannot make rssig read without limit what it
        // would not load: a body it cannot afford to read ends the run, as one
        // it cannot afford to decode does, and is never skipped as no
        // evidence. A body is charged once, whatever it holds.
        use ::der::Encode;
        let cert = signer_with_points("a", 1);
        let issuer = cert.tbs_certificate.issuer.to_der().unwrap();
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            vec![padded_envelope(&issuer, MAX_CRL_BYTES + 1)],
            Vec::new(),
        );
        ask(&mut state, "a", &cert, &mut source).unwrap();
        assert_eq!(budget.decoded_bytes.used(), MAX_CRL_BYTES + 1);
        assert_eq!(budget.hash_bytes.used(), 2 * (MAX_CRL_BYTES + 1));
        // One byte short of the room the read needs: the run ends.
        let budget = Budget::default();
        let left = MAX_CRL_BYTES;
        budget
            .decoded_bytes
            .charge(budget.decoded_bytes.limit() - left)
            .unwrap();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            vec![SourcedCrl::new(vec![0; MAX_CRL_BYTES + 1])],
            Vec::new(),
        );
        let e = ask(&mut state, "a", &cert, &mut source).unwrap_err();
        assert_eq!(e.code, ErrorCode::ResourceLimitExceeded);
        // The refusal of the body was recorded before the run ended.
        assert_eq!(
            state.report.failures.len(),
            1,
            "{:?}",
            state.report.failures
        );
        assert_eq!(
            state.report.failures[0].details["resource"],
            "crl_response_bytes"
        );
        // The same for the bodies of a response past the entry bound.
        let budget = Budget::default();
        budget
            .decoded_bytes
            .charge(budget.decoded_bytes.limit() - 10)
            .unwrap();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            (0..=MAX_RESPONSE_ENTRIES).map(|_| not_a_crl()).collect(),
            Vec::new(),
        );
        let e = ask(&mut state, "a", &cert, &mut source).unwrap_err();
        assert_eq!(e.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(
            state.report.failures.len(),
            1,
            "{:?}",
            state.report.failures
        );
        assert_eq!(
            state.report.failures[0].details["resource"],
            "crl_response_entries"
        );
    }
    #[test]
    fn a_refused_body_without_a_url_is_recorded_for_each_point_it_left() {
        // CRL-T054: the body the source returned for the certificate is what
        // each point yielded, so it is recorded for each, and none is
        // "returned nothing".
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(vec![not_a_crl()], Vec::new());
        ask(&mut state, "a", &signer_with_points("a", 2), &mut source).unwrap();
        assert_eq!(
            entries(&state),
            [
                (point("a", 0), ErrorCode::InvalidCrl),
                (point("a", 1), ErrorCode::InvalidCrl)
            ]
        );
        assert!(
            state.report.failures[0]
                .message
                .starts_with("decoding retrieved CRL")
        );
    }
    #[test]
    fn the_last_refused_body_without_a_url_answers_after_the_other_rejected_bodies() {
        // Two refused bodies naming no URL, then one rejected under a point:
        // the first is recorded as it is, in its place, the one naming the
        // point answers it, and the last refusal answers the point left,
        // after the bodies rejected on load (CRL-049).
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            vec![
                not_a_crl(),
                SourcedCrl::new(vec![0; MAX_CRL_BYTES + 1]),
                not_a_crl().with_url(point("a", 0).unwrap()),
            ],
            Vec::new(),
        );
        ask(&mut state, "a", &signer_with_points("a", 2), &mut source).unwrap();
        assert_eq!(
            entries(&state),
            [
                (None, ErrorCode::InvalidCrl),
                (point("a", 0), ErrorCode::InvalidCrl),
                (point("a", 1), ErrorCode::ResourceLimitExceeded)
            ]
        );
        assert_eq!(
            state.report.failures[2].details["resource"],
            "crl_response_bytes"
        );
    }
    #[test]
    fn a_refused_body_without_a_url_beside_an_answer_by_certificate_is_recorded_as_it_is() {
        // The issuer's CRL answers by certificate: the points were not used,
        // so the refused body is not about them (CRL-034).
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            vec![
                not_a_crl(),
                SourcedCrl::new(include_bytes!("../../tests/fixtures/good.crl").to_vec()),
            ],
            Vec::new(),
        );
        ask(&mut state, "a", &signer_with_points("a", 2), &mut source).unwrap();
        assert_eq!(entries(&state), [(None, ErrorCode::InvalidCrl)]);
        assert!(state.unused_points.iter().any(|(held, _)| held == "a"));
    }
    #[test]
    fn a_refused_body_without_a_url_beside_an_abort_leaves_the_points_not_tried() {
        // An abort naming one point: the other point was not tried, and the
        // refused body is recorded as it is (CRL-047).
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            vec![not_a_crl()],
            vec![
                CrlSourceError::new(CrlSourceErrorKind::Abort, "deadline")
                    .with_url(point("a", 0).unwrap()),
            ],
        );
        ask(&mut state, "a", &signer_with_points("a", 2), &mut source).unwrap();
        assert_eq!(
            entries(&state),
            [
                (point("a", 0), ErrorCode::CrlFetchAborted),
                (None, ErrorCode::InvalidCrl),
                (point("a", 1), ErrorCode::CrlFetchAborted)
            ]
        );
        assert!(state.report.failures[2].message.starts_with("not tried"));
    }
    #[test]
    fn a_held_refusal_that_answers_no_point_comes_after_the_other_rejected_bodies() {
        // Beside an answer by certificate the held body answers no point, so
        // it is recorded as it is, after the body rejected under a point
        // that followed it (CRL-049).
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            vec![
                not_a_crl(),
                not_a_crl().with_url(point("a", 0).unwrap()),
                SourcedCrl::new(include_bytes!("../../tests/fixtures/good.crl").to_vec()),
            ],
            Vec::new(),
        );
        ask(&mut state, "a", &signer_with_points("a", 2), &mut source).unwrap();
        assert_eq!(
            entries(&state),
            [
                (point("a", 0), ErrorCode::InvalidCrl),
                (None, ErrorCode::InvalidCrl)
            ]
        );
    }
    #[test]
    fn a_refused_body_beside_a_held_failure_without_a_url_keeps_its_place() {
        // The failure naming no URL answers the point left, so the refused
        // body is not held: it stays before the body rejected under a point.
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            vec![not_a_crl(), not_a_crl().with_url(point("a", 0).unwrap())],
            vec![CrlSourceError::new(
                CrlSourceErrorKind::Failed,
                "mirror down",
            )],
        );
        ask(&mut state, "a", &signer_with_points("a", 2), &mut source).unwrap();
        assert_eq!(
            entries(&state),
            [
                (None, ErrorCode::InvalidCrl),
                (point("a", 0), ErrorCode::InvalidCrl),
                (point("a", 1), ErrorCode::CrlFetchFailed)
            ]
        );
    }
    #[test]
    fn refused_bodies_after_an_abort_in_the_response_keep_their_place() {
        // An abort naming one point leaves the others not tried, so no
        // refused body is held: each keeps its place in response order.
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            vec![not_a_crl(), not_a_crl().with_url(point("a", 0).unwrap())],
            vec![
                CrlSourceError::new(CrlSourceErrorKind::Abort, "deadline")
                    .with_url(point("a", 2).unwrap()),
            ],
        );
        ask(&mut state, "a", &signer_with_points("a", 3), &mut source).unwrap();
        assert_eq!(
            entries(&state),
            [
                (point("a", 2), ErrorCode::CrlFetchAborted),
                (None, ErrorCode::InvalidCrl),
                (point("a", 0), ErrorCode::InvalidCrl),
                (point("a", 1), ErrorCode::CrlFetchAborted)
            ]
        );
    }
    #[test]
    fn a_held_refusal_moves_only_while_it_is_held() {
        // A, held, is recorded as it is when C replaces it: after B, which
        // was rejected under a point while A was held, and before C, which
        // answers the point left (CRL-049).
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            vec![
                not_a_crl(),
                not_a_crl().with_url(point("a", 0).unwrap()),
                SourcedCrl::new(vec![0; MAX_CRL_BYTES + 1]),
            ],
            Vec::new(),
        );
        ask(&mut state, "a", &signer_with_points("a", 2), &mut source).unwrap();
        assert_eq!(
            entries(&state),
            [
                (point("a", 0), ErrorCode::InvalidCrl),
                (None, ErrorCode::InvalidCrl),
                (point("a", 1), ErrorCode::ResourceLimitExceeded)
            ]
        );
    }
    #[test]
    fn a_held_refusal_is_recorded_when_the_work_budget_ends_the_run() {
        // LIMIT-T002: the budget runs out on the body after the refused one;
        // the run ends with what was recorded, the held refusal included.
        let refused = include_bytes!("../../tests/fixtures/root.der").len();
        let store = store();
        let budget = Budget::default();
        // Leave room for the refused body's eight decode charges and no more.
        let spent = budget.decoded_bytes.limit() - (8 * refused + 1);
        budget.decoded_bytes.charge(spent).unwrap();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(vec![not_a_crl(), SourcedCrl::new(vec![0; 64])], Vec::new());
        let e = ask(&mut state, "a", &signer_with_points("a", 1), &mut source).unwrap_err();
        assert_eq!(e.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(entries(&state), [(None, ErrorCode::InvalidCrl)]);
    }
    #[test]
    fn a_refused_body_without_a_url_is_recorded_as_it_is_when_no_point_is_left() {
        // Nothing to answer: a certificate listing no point, or one whose
        // every point the response named. The body is recorded in its place.
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(vec![not_a_crl()], Vec::new());
        ask(&mut state, "a", &signer_with_points("a", 0), &mut source).unwrap();
        assert_eq!(entries(&state), [(None, ErrorCode::InvalidCrl)]);
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            vec![not_a_crl(), not_a_crl().with_url(point("b", 0).unwrap())],
            Vec::new(),
        );
        ask(&mut state, "b", &signer_with_points("b", 1), &mut source).unwrap();
        assert_eq!(
            entries(&state),
            [
                (None, ErrorCode::InvalidCrl),
                (point("b", 0), ErrorCode::InvalidCrl)
            ]
        );
    }
    #[test]
    fn the_first_of_two_aborts_without_a_url_answers_the_points() {
        // Another URL-less abort stops the first answering the points only
        // when the first is no abort itself.
        struct AbortsTwice;
        impl CrlSource for AbortsTwice {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new()
                    .with_failure(CrlSourceError::new(CrlSourceErrorKind::Abort, "first"))
                    .with_failure(CrlSourceError::new(CrlSourceErrorKind::Abort, "second")))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(
            &mut state,
            "a",
            &signer_with_points("a", 2),
            &mut AbortsTwice,
        )
        .unwrap();
        let entries: Vec<_> = state
            .report
            .failures
            .iter()
            .map(|f| (f.url.is_some(), f.code, f.source_error))
            .collect();
        let abort = (ErrorCode::CrlFetchAborted, Some(CrlSourceErrorKind::Abort));
        assert_eq!(
            entries,
            [
                (false, abort.0, abort.1),
                (true, abort.0, abort.1),
                (true, abort.0, abort.1)
            ]
        );
    }
    #[test]
    fn a_whole_request_error_records_the_point_it_names_last() {
        // CRL-049: the points it does not name, in listed order, then the
        // one it names, even when that one is listed first.
        struct FailsNamingFirst;
        impl CrlSource for FailsNamingFirst {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Err(CrlSourceError::new(CrlSourceErrorKind::Failed, "down")
                    .with_url(request.distribution_points[0].clone()))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(
            &mut state,
            "a",
            &signer_with_points("a", 3),
            &mut FailsNamingFirst,
        )
        .unwrap();
        let urls: Vec<_> = state
            .report
            .failures
            .iter()
            .map(|f| f.url.as_deref().unwrap())
            .collect();
        assert_eq!(
            urls,
            [
                "http://crl.example.invalid/a-1.crl",
                "http://crl.example.invalid/a-2.crl",
                "http://crl.example.invalid/a-0.crl"
            ]
        );
        // A request with no points records the error once, as it is. (One
        // naming a URL outside the request is recorded for each point in
        // listed order: `a_whole_request_error_naming_a_foreign_url_is_not_attributed_to_the_certificate`.)
        // A URL outside the request is dropped first, so the entry has none.
        struct Fails;
        impl CrlSource for Fails {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Err(CrlSourceError::new(CrlSourceErrorKind::Failed, "down")
                    .with_url("http://crl.example.invalid/foreign.crl"))
            }
        }
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "b", &signer_with_uris(&[]), &mut Fails).unwrap();
        let entries: Vec<_> = state
            .report
            .failures
            .iter()
            .map(|f| (f.url.clone(), f.code))
            .collect();
        assert_eq!(entries, [(None, ErrorCode::CrlFetchFailed)]);
    }
    #[test]
    fn every_failure_without_a_url_counts_and_an_abort_among_them_stops() {
        struct FailsThenAborts;
        impl CrlSource for FailsThenAborts {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new()
                    .with_failure(CrlSourceError::new(CrlSourceErrorKind::Failed, "down"))
                    .with_failure(CrlSourceError::new(CrlSourceErrorKind::Abort, "deadline")))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(
            &mut state,
            "a",
            &signer_with_points("a", 2),
            &mut FailsThenAborts,
        )
        .unwrap();
        assert!(state.aborted);
        assert!(
            state
                .report
                .failures
                .iter()
                .any(|f| f.source_error == Some(CrlSourceErrorKind::Abort))
        );
    }
    #[test]
    fn a_withheld_redirect_target_is_not_replaced_by_the_requested_url() {
        struct Redirected;
        impl CrlSource for Redirected {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new().with_crl(
                    SourcedCrl::new(include_bytes!("../../tests/fixtures/good.crl").to_vec())
                        .with_url(request.distribution_points[0].clone())
                        .with_final_url("http://user:pw@crl.example.invalid/b.crl"),
                ))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(
            &mut state,
            "a",
            &signer_with_points("a", 1),
            &mut Redirected,
        )
        .unwrap();
        let artifact = &state.report.artifacts[0];
        assert!(artifact.url.is_some());
        assert_eq!(artifact.final_url, None);
    }
    #[test]
    fn a_body_naming_no_url_is_recorded_without_its_redirect_target() {
        // CRL-055: a redirect target is where a named URL led. A body naming
        // none was asked for no point, so a target it reports, whether
        // outside the request or one of its points, is not recorded.
        struct Source;
        impl CrlSource for Source {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new()
                    .with_crl(
                        SourcedCrl::new(include_bytes!("../../tests/fixtures/good.crl").to_vec())
                            .with_final_url("http://other.example.invalid/x.crl"),
                    )
                    .with_crl(
                        SourcedCrl::new(b"not a crl".to_vec())
                            .with_final_url(request.distribution_points[0].clone()),
                    ))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "a", &signer_with_points("a", 1), &mut Source).unwrap();
        let artifacts: Vec<_> = state
            .report
            .artifacts
            .iter()
            .map(|a| (a.url.as_deref(), a.final_url.as_deref()))
            .collect();
        assert_eq!(artifacts, [(None, None), (None, None)]);
        let failures: Vec<_> = state
            .report
            .failures
            .iter()
            .map(|f| (f.url.as_deref(), f.code))
            .collect();
        // The first body answers by certificate, so no point is left; the
        // second, whose target is the point, stays a body naming no URL: its
        // refusal is recorded as it is, never under the point.
        assert_eq!(failures, [(None, ErrorCode::InvalidCrl)]);
    }
    #[test]
    fn a_failure_naming_no_url_is_serialized_without_the_member_and_read_back() {
        // CRL-T029: an absent `url` is a missing member, never `null`, as for
        // an artifact. `Value` indexing yields `Null` for a missing member, so
        // the checks ask `get`, which tells the two apart.
        struct NoUrl;
        impl CrlSource for NoUrl {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                // The first body answers by certificate, so no point is left
                // for the second, a refused body naming no URL.
                Ok(CrlResponse::new()
                    .with_crl(SourcedCrl::new(
                        include_bytes!("../../tests/fixtures/good.crl").to_vec(),
                    ))
                    .with_crl(SourcedCrl::new(b"not a crl".to_vec())))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        // A body naming no URL is recorded without one; a failure of a listed
        // point carries its URL.
        ask(&mut state, "a", &signer_with_points("a", 1), &mut NoUrl).unwrap();
        let mut failed = Kinds::new(vec![CrlSourceErrorKind::Failed]);
        ask(&mut state, "b", &signer_with_points("b", 1), &mut failed).unwrap();
        let by_certificate = |certificate: &str| {
            state
                .report
                .failures
                .iter()
                .find(|f| f.certificate_sha256 == certificate)
                .unwrap()
        };
        assert_eq!(by_certificate("a").url, None);
        assert!(by_certificate("b").url.is_some());

        let json = serde_json::to_value(&state.report).unwrap();
        let failures = json["failures"].as_array().unwrap();
        let member = |certificate: &str| {
            failures
                .iter()
                .find(|f| f["certificate_sha256"] == certificate)
                .unwrap()
                .as_object()
                .unwrap()
        };
        assert!(!member("a").contains_key("url"), "{:?}", member("a"));
        assert!(member("b").get("url").is_some_and(|url| url.is_string()));

        // The output reads back unchanged, and the old shape, with `url`
        // written as `null`, reads as the same report.
        let back: CrlRetrievalReport = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(serde_json::to_value(&back).unwrap(), json);
        let mut old = json.clone();
        for failure in old["failures"].as_array_mut().unwrap() {
            let failure = failure.as_object_mut().unwrap();
            if !failure.contains_key("url") {
                failure.insert("url".into(), serde_json::Value::Null);
            }
        }
        let from_old: CrlRetrievalReport = serde_json::from_value(old).unwrap();
        assert_eq!(serde_json::to_value(&from_old).unwrap(), json);
    }
    #[test]
    fn points_not_tried_after_an_abort_stay_in_the_report() {
        use CrlSourceErrorKind::*;
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        // The first point aborts; fetch_each tries no other.
        let mut source = Kinds::new(vec![Abort]);
        ask(&mut state, "a", &signer_with_points("a", 3), &mut source).unwrap();
        assert_eq!(source.urls.len(), 1);
        let urls: Vec<_> = state
            .report
            .failures
            .iter()
            .filter(|f| f.certificate_sha256 == "a")
            .filter_map(|f| f.url.clone())
            .collect();
        assert_eq!(urls.len(), 3, "{:?}", state.report.failures);
        assert!(
            state
                .report
                .failures
                .iter()
                .all(|f| f.code == ErrorCode::CrlFetchAborted)
        );
    }
    #[test]
    fn a_certificate_over_the_url_limits_is_skipped_point_by_point() {
        // As OpenSSL and Bouncy Castle: one certificate's points never end
        // the run. An over-long URI is skipped and recorded; every other
        // listed point reaches the source, however many (CRL-024).
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Kinds::new(vec![CrlSourceErrorKind::Failed]);
        let long = format!("http://crl.example.invalid/{}.crl", "x".repeat(2100));
        let mut uris: Vec<String> = (0..17)
            .map(|i| format!("http://crl.example.invalid/many-{i}.crl"))
            .collect();
        uris.insert(0, long);
        ask(&mut state, "a", &signer_with_uris(&uris), &mut source).unwrap();
        assert_eq!(source.urls.len(), 17);
        assert!(source.urls.len() > MAX_LISTED_URLS);
        let resources: Vec<_> = state
            .report
            .failures
            .iter()
            .filter_map(|f| f.details.get("resource").and_then(|r| r.as_str()))
            .collect();
        // The 17 points past the report bound are counted in one entry.
        assert_eq!(resources, ["crl_url_bytes", "crl_failure_entries"]);
        // The strict public discovery still reports the limit as an error.
        assert!(crl_distribution_points(&signer_with_uris(&uris)).is_err());
    }
    #[test]
    fn the_report_bounds_failure_entries_per_certificate_not_the_points_offered() {
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Kinds::new(vec![CrlSourceErrorKind::Failed]);
        let uris: Vec<String> = (0..60)
            .map(|i| format!("http://crl.example.invalid/p-{i}.crl"))
            .collect();
        ask(&mut state, "a", &signer_with_uris(&uris), &mut source).unwrap();
        assert_eq!(source.urls.len(), 60);
        let failures = &state.report.failures;
        assert_eq!(failures.len(), MAX_FAILURES_PER_CERTIFICATE + 1);
        let last = failures.last().unwrap();
        assert_eq!(last.url, None);
        assert_eq!(last.details["omitted"], 60 - MAX_FAILURES_PER_CERTIFICATE);
    }
    #[test]
    fn a_certificate_listing_more_points_than_a_response_may_carry_does_not_end_the_run() {
        // CRL-024: 70 points are 70 failure entries from a source that
        // answers each; the response bound allows one entry per point offered.
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Kinds::new(vec![CrlSourceErrorKind::Failed]);
        let uris: Vec<String> = (0..70)
            .map(|i| format!("http://crl.example.invalid/q-{i}.crl"))
            .collect();
        ask(&mut state, "a", &signer_with_uris(&uris), &mut source).unwrap();
        assert_eq!(source.urls.len(), 70);
        assert_eq!(
            state.report.failures.len(),
            MAX_FAILURES_PER_CERTIFICATE + 1
        );
    }
    #[test]
    fn omitted_counts_carry_over_and_a_source_never_sets_one() {
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let e = error(ErrorCode::CrlFetchFailed, "x");
        for i in 0..MAX_FAILURES_PER_CERTIFICATE {
            state.record("a", Some(&format!("http://h.invalid/{i}")), &e, None);
        }
        // Entries about no point are bounded apart: this one is kept, and
        // the engine's own count past that bound is carried.
        for _ in 0..MAX_FAILURES_PER_CERTIFICATE {
            state.record("a", None, &e, None);
        }
        let many = error(ErrorCode::CrlFetchDenied, "names").detail("omitted", 200);
        state.record_about("a", None, &many, None, false, 200);
        // A source's failure for the whole request is not hidden by them.
        let failed = Some(CrlSourceErrorKind::Failed);
        state.record_about("c", None, &many, None, false, 200);
        for _ in 0..MAX_FAILURES_PER_CERTIFICATE {
            state.record("c", None, &e, None);
        }
        state.record("c", None, &e, failed);
        assert!(
            state
                .report
                .failures
                .iter()
                .any(|f| f.certificate_sha256 == "c" && f.source_error == failed)
        );
        // Two points past the bound, one recorded twice; a source's detail is
        // not a count, and a huge one cannot overflow.
        let lying = error(ErrorCode::CrlFetchFailed, "x").detail("omitted", u64::MAX);
        let kind = Some(CrlSourceErrorKind::Failed);
        state.record("a", Some("http://h.invalid/x"), &lying, kind);
        state.record("a", Some("http://h.invalid/x"), &lying, kind);
        state.record("a", Some("http://h.invalid/y"), &lying, kind);
        let counts: Vec<_> = state
            .report
            .failures
            .iter()
            .filter(|f| f.certificate_sha256 == "a")
            .filter_map(|f| f.details.get("omitted").and_then(|n| n.as_u64()))
            .collect();
        assert_eq!(counts, [200, 2]);
        // A source's abort past the bound stays listed, once.
        let abort = CrlSourceErrorKind::Abort;
        state.record("a", Some("http://h.invalid/z"), &e, Some(abort));
        state.record("a", Some("http://h.invalid/w"), &e, Some(abort));
        let aborts = state
            .report
            .failures
            .iter()
            .filter(|f| f.source_error == Some(abort))
            .count();
        assert_eq!(aborts, 1);
        // An abort for a point that already has an entry is still listed.
        let mut state = Retrieval::new(&store, &budget);
        let u = "http://h.invalid/u";
        state.record("b", Some(u), &e, Some(CrlSourceErrorKind::Failed));
        state.record("b", Some(u), &e, Some(abort));
        assert!(
            state
                .report
                .failures
                .iter()
                .any(|f| f.source_error == Some(abort))
        );
    }
    #[test]
    fn points_left_when_the_byte_allowance_is_spent_are_not_tried() {
        // The first body fills the request's whole allowance: the other
        // points are never fetched, and say so, not "failed".
        struct Fills(usize);
        impl CrlSource for Fills {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(fetch_each(request, |_, max_bytes| {
                    self.0 += 1;
                    Ok(SourcedCrl::new(vec![0; max_bytes]))
                }))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Fills(0);
        let request_points = signer_with_points("a", 3);
        // A request allowance equal to one CRL's cap.
        let der = ::der::Encode::to_der(&request_points).unwrap();
        let points: Vec<String> = (0..3)
            .map(|i| format!("http://crl.example.invalid/a-{i}.crl"))
            .collect();
        let issuer = crate::der::tbs_issuer(&der, 0xa0, 2).unwrap().to_vec();
        let response = source
            .crls(&CrlRequest::new(&der, &issuer, &points, 10))
            .unwrap();
        assert_eq!(source.0, 1);
        // fetch_each reports no failure for the points it never tried.
        assert!(response.failures.is_empty());
        // Through the engine, with a 10-byte allowance left for the request:
        // those points are recorded as not tried.
        state.max_total = state.store.encoded_len() + 10;
        ask(&mut state, "a", &request_points, &mut Fills(0)).unwrap();
        let not_tried = state
            .report
            .failures
            .iter()
            .filter(|f| f.message.starts_with("not tried"))
            .count();
        assert_eq!(not_tried, 2, "{:?}", state.report.failures);
    }
    #[test]
    fn the_retained_bytes_count_what_the_store_holds_and_every_body_is_work() {
        // A source that answers a shared point from its own memory returns
        // the same body for each certificate (CRL-051). The engine remembers
        // no body: each one is decoded, hashed and charged to the work
        // budget, and gets an artifact. The store holds the CRL once, so
        // repeats leave the retained bytes, and every later request's
        // allowance, unchanged.
        struct Cached;
        impl CrlSource for Cached {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(fetch_each(request, |url, _| {
                    Ok(
                        SourcedCrl::new(include_bytes!("../../tests/fixtures/good.crl").to_vec())
                            .with_url(url),
                    )
                }))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let len = include_bytes!("../../tests/fixtures/good.crl").len();
        let cert = signer_with_points("shared", 1);
        assert!(ask(&mut state, "a", &cert, &mut Cached).unwrap());
        let retained = state.store.encoded_len();
        assert!(retained > store.encoded_len());
        let (decoded, hashed) = (budget.decoded_bytes.used(), budget.hash_bytes.used());
        for i in 0..64 {
            assert!(!ask(&mut state, &format!("c{i}"), &cert, &mut Cached).unwrap());
        }
        assert_eq!(state.store.encoded_len(), retained);
        assert_eq!(budget.decoded_bytes.used() - decoded, 64 * 8 * len);
        assert_eq!(budget.hash_bytes.used() - hashed, 64 * len);
        assert_eq!(state.report.artifacts.len(), 65);
        assert!(
            state.report.failures.is_empty(),
            "{:?}",
            state.report.failures
        );
        // A body that does not load retains nothing, and is decoded, charged
        // and rejected for each certificate it is returned for.
        struct NotACrl;
        impl CrlSource for NotACrl {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(fetch_each(request, |url, _| {
                    Ok(SourcedCrl::new(b"not a CRL".to_vec()).with_url(url))
                }))
            }
        }
        let mut state = Retrieval::new(&store, &budget);
        let before = budget.decoded_bytes.used();
        ask(&mut state, "a", &cert, &mut NotACrl).unwrap();
        ask(&mut state, "b", &cert, &mut NotACrl).unwrap();
        assert_eq!(state.store.encoded_len(), store.encoded_len());
        assert_eq!(
            budget.decoded_bytes.used() - before,
            2 * 8 * b"not a CRL".len()
        );
        let rejected: Vec<_> = state
            .report
            .failures
            .iter()
            .filter(|f| f.code == ErrorCode::InvalidCrl)
            .map(|f| f.certificate_sha256.as_str())
            .collect();
        assert_eq!(rejected, ["a", "b"]);
    }
    #[test]
    fn a_replayed_body_counts_against_the_requests_allowance() {
        // The allowance is the room the response may have, replay or not (one
        // rule for the engine and every source): near the cap, a replay of a
        // CRL the store already holds is refused like a new one, and the
        // report says so. This pins the rule: a partial exemption fails it.
        struct Cached;
        impl CrlSource for Cached {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(fetch_each(request, |url, _| {
                    Ok(
                        SourcedCrl::new(include_bytes!("../../tests/fixtures/good.crl").to_vec())
                            .with_url(url),
                    )
                }))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let cert = signer_with_points("shared", 1);
        ask(&mut state, "a", &cert, &mut Cached).unwrap();
        state.max_total = state.store.encoded_len() + 1;
        ask(&mut state, "b", &cert, &mut Cached).unwrap();
        assert_eq!(state.report.artifacts.len(), 1);
        assert_eq!(state.report.failures.len(), 1);
        assert_eq!(state.report.failures[0].certificate_sha256, "b");
        assert_eq!(
            state.report.failures[0].details["resource"],
            "crl_response_bytes"
        );
        // With room, the replay is accepted and reports its artifact.
        state.max_total = MAX_TOTAL_BYTES;
        ask(&mut state, "c", &cert, &mut Cached).unwrap();
        assert_eq!(state.report.artifacts.len(), 2);
    }
    #[test]
    fn a_certificate_with_no_room_left_is_not_asked_and_the_run_goes_on() {
        // The retained-byte cap is the engine's own limit (CRL-039): once the
        // store holds all of it, a certificate is not asked and each of its
        // points is recorded as not tried (`retrieval_trust_bytes`). Nothing
        // was received, so the run goes on and the verifier's result stands.
        struct Never;
        impl CrlSource for Never {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                panic!("no source is asked with no room left")
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        state.max_total = state.store.encoded_len();
        assert!(!ask(&mut state, "a", &signer_with_points("a", 2), &mut Never).unwrap());
        assert!(!ask(&mut state, "b", &signer_with_uris(&[]), &mut Never).unwrap());
        let entries: Vec<_> = state
            .report
            .failures
            .iter()
            .map(|f| (f.certificate_sha256.as_str(), f.url.is_some()))
            .collect();
        assert_eq!(entries, [("a", true), ("a", true), ("b", false)]);
        assert!(
            state
                .report
                .failures
                .iter()
                .all(|f| f.details["resource"] == "retrieval_trust_bytes")
        );
    }
    /// LIMIT-009: with a source, detection reads the input in the one pass
    /// that it takes without.
    #[test]
    fn a_source_adds_no_pass_of_detection() {
        struct Never;
        impl CrlSource for Never {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                panic!("no source is asked about input of no format")
            }
        }
        let store = store();
        let options = VerifyOptions::trusted(&store, 1800000000);
        let bytes = [b's'; 4096];
        use crate::parse::markers::work::count;
        let (alone, once) = count(|| crate::verify::verify(&bytes, &options));
        assert_eq!(
            alone.unwrap_err().error().code,
            ErrorCode::UnsupportedFormat
        );
        assert!(once >= bytes.len());
        let (sourced, reads) = count(|| verify_with_crl_source(&bytes, None, &options, &mut Never));
        assert_eq!(
            sourced.unwrap_err().error().code,
            ErrorCode::UnsupportedFormat
        );
        assert_eq!(reads, once);
    }
    #[test]
    fn supplied_evidence_over_the_retained_byte_cap_asks_nothing_and_the_result_stands() {
        // LIMIT-T004: roots and CRLs supplied past the retained-byte cap
        // leave no room for a fetched CRL. The run is not ended up front:
        // the verifier decides with what was supplied, and each certificate
        // it names is recorded as not tried (`retrieval_trust_bytes`).
        struct Never;
        impl CrlSource for Never {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                panic!("no source is asked with no room left")
            }
        }
        let store = store();
        let options = VerifyOptions::trusted(&store, 1800000000);
        let cap = store.encoded_len() - 1;
        let file = include_bytes!("../../tests/fixtures/good-crl-discovery.exe");
        let e = retrieve_capped(
            file,
            crate::format::detect(file, None),
            &options,
            &mut Never,
            &Budget::default(),
            cap,
        )
        .unwrap_err();
        assert_eq!(e.code, ErrorCode::RevocationUnknown, "{e:?}");
        let failures = e.details["crl_retrieval"]["failures"].as_array().unwrap();
        assert!(!failures.is_empty());
        for failure in failures {
            assert_eq!(failure["code"], "resource_limit_exceeded");
            assert_eq!(failure["details"]["resource"], "retrieval_trust_bytes");
            assert_eq!(failure["details"]["limit"], cap);
            assert_eq!(failure["details"]["used"], store.encoded_len());
            // The reworded message is the detail too (CRL-T060).
            assert_eq!(
                failure["message"],
                "not tried: the CRL bytes this verification retains are at or over their cap"
            );
            assert_eq!(failure["detail"], failure["message"]);
        }
    }
    #[test]
    fn a_certificate_reached_with_the_retained_crls_full_is_not_asked() {
        // Like the byte cap: with the store holding as many CRLs as it may
        // retain, no new CRL could be kept, so the certificate is not asked
        // and each point is recorded as not tried (`retrieval_crl_artifacts`).
        struct Never;
        impl CrlSource for Never {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                panic!("no source is asked with the retained CRLs full")
            }
        }
        // A library store may hold more than the cap; it is not asked either.
        for (pem, held) in [
            (
                include_bytes!("../../tests/fixtures/limit-fetch-64-crls.pem").as_slice(),
                MAX_RETAINED_CRLS,
            ),
            (
                include_bytes!("../../tests/fixtures/limit-fetch-65-crls.pem").as_slice(),
                MAX_RETAINED_CRLS + 1,
            ),
        ] {
            let mut store = store();
            store.add_crl(pem).unwrap();
            assert_eq!(store.crl_count(), held);
            let budget = Budget::default();
            let mut state = Retrieval::new(&store, &budget);
            assert!(!ask(&mut state, "a", &signer_with_points("a", 2), &mut Never).unwrap());
            assert!(!ask(&mut state, "b", &signer_with_uris(&[]), &mut Never).unwrap());
            let entries: Vec<_> = state
                .report
                .failures
                .iter()
                .map(|f| (f.certificate_sha256.as_str(), f.url.is_some()))
                .collect();
            assert_eq!(entries, [("a", true), ("a", true), ("b", false)]);
            for failure in &state.report.failures {
                assert_eq!(failure.details["resource"], "retrieval_crl_artifacts");
                assert_eq!(failure.details["limit"], MAX_RETAINED_CRLS);
                assert_eq!(failure.details["used"], held);
                // The reworded message is the detail too (CRL-T060).
                assert_eq!(
                    failure.message,
                    "not tried: the CRLs this verification retains are at or over their cap"
                );
                assert_eq!(failure.problem.detail, failure.message);
            }
        }
    }
    #[test]
    fn a_body_past_the_retained_crl_cap_is_recorded_with_its_reworded_message() {
        // A body that would take the store past the retained-CRL cap is not
        // loaded and is recorded with the limit; the reworded message is the
        // detail too (CRL-T060).
        struct Bundle;
        impl CrlSource for Bundle {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(fetch_each(request, |_url, _max_bytes| {
                    Ok(SourcedCrl::new(
                        include_bytes!("../../tests/fixtures/limit-fetch-65-crls.pem").to_vec(),
                    ))
                }))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        assert!(!ask(&mut state, "a", &signer_with_points("a", 1), &mut Bundle).unwrap());
        let [failure] = state.report.failures.as_slice() else {
            panic!("{:?}", state.report.failures)
        };
        assert_eq!(failure.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(failure.details["resource"], "retrieval_crl_artifacts");
        assert_eq!(failure.details["requested"], MAX_RETAINED_CRLS + 1);
        assert_eq!(
            failure.message,
            "not loaded: the body would take the retained CRLs past their cap"
        );
        assert_eq!(failure.problem.detail, failure.message);
    }
    #[test]
    fn an_abort_in_a_response_past_the_entry_bound_still_stops_retrieval() {
        // The response is not used, but `Abort` anywhere means the source
        // can do no more: it is recorded and nothing further is asked.
        struct Floods;
        impl CrlSource for Floods {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                let mut response = CrlResponse::new()
                    .with_failure(CrlSourceError::new(CrlSourceErrorKind::Abort, "done"));
                for _ in 0..=MAX_RESPONSE_ENTRIES {
                    response = response.with_crl(SourcedCrl::new(Vec::new()));
                }
                Ok(response)
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        assert!(!ask(&mut state, "a", &signer_with_points("a", 1), &mut Floods).unwrap());
        assert!(state.aborted);
        assert!(state.report.artifacts.is_empty());
        let seen: Vec<_> = state
            .report
            .failures
            .iter()
            .map(|f| (f.code, f.source_error))
            .collect();
        assert_eq!(
            seen,
            [
                (ErrorCode::ResourceLimitExceeded, None),
                (ErrorCode::CrlFetchAborted, Some(CrlSourceErrorKind::Abort)),
            ]
        );
    }
    #[test]
    fn a_certificates_report_entries_are_deduplicated_when_they_interleave() {
        // The unused points of an earlier certificate are recorded after a
        // later certificate's entries: its repeats are still one entry.
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let e = error(ErrorCode::CrlFetchFailed, "down");
        let (p, q) = (
            "http://crl.example.invalid/p",
            "http://crl.example.invalid/q",
        );
        state.record("a", Some(p), &e, None);
        state.record("b", Some(q), &e, None);
        state.record("a", Some(p), &e, None);
        state.record("b", Some(q), &e, None);
        assert_eq!(state.report.failures.len(), 2);
    }
    #[test]
    fn fetch_each_tries_the_next_point_after_an_over_allowance_body() {
        let points: Vec<String> = (0..2)
            .map(|i| format!("http://crl.example.invalid/a-{i}.crl"))
            .collect();
        let mut calls = 0;
        let response = fetch_each(&CrlRequest::new(b"", b"", &points, 10), |_, max_bytes| {
            calls += 1;
            // The first answer ignores its allowance; the second fits.
            let len = if calls == 1 { max_bytes + 1 } else { 4 };
            Ok(SourcedCrl::new(vec![0; len]))
        });
        // Both points are tried: the oversized body is left for the engine
        // to reject, and the second still has the whole allowance.
        assert_eq!(calls, 2);
        assert_eq!(response.crls.len(), 2);
        assert!(response.failures.is_empty());
        assert_eq!(response.crls[1].bytes.len(), 4);
        // Only the first oversized body is kept: later ones are reported
        // without their bytes.
        let points: Vec<String> = (0..3)
            .map(|i| format!("http://crl.example.invalid/b-{i}.crl"))
            .collect();
        let response = fetch_each(&CrlRequest::new(b"", b"", &points, 10), |_, max_bytes| {
            Ok(SourcedCrl::new(vec![0; max_bytes + 1]))
        });
        assert_eq!(response.crls.len(), 1);
        assert_eq!(response.failures.len(), 2);
        assert_eq!(response.failures[0].details["requested"], 11);
    }
    /// A source built on `fetch_each` that answers the request's points, in
    /// order, with these bodies.
    struct PerPoint(Vec<SourcedCrl>);
    impl CrlSource for PerPoint {
        fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            let mut next = self.0.iter();
            Ok(fetch_each(request, |_, _| {
                Ok(next.next().expect("a body for each point").clone())
            }))
        }
    }
    /// The bodies of `padded_envelope(issuer, len)`, each with its own
    /// thisUpdate (a second apart from 07:00:00), so that no two are one marker.
    fn envelopes_over_time(issuer: &[u8], len: usize, count: usize) -> Vec<SourcedCrl> {
        (0..count)
            .map(|i| {
                let this_update =
                    format!("2701150{}{:02}{:02}Z", 7 + i / 3600, i / 60 % 60, i % 60);
                let mut body = envelope_claiming(issuer, &this_update).bytes;
                body.resize(len, 0);
                SourcedCrl::new(body)
            })
            .collect()
    }
    #[test]
    fn fetch_each_keeps_what_a_later_over_cap_body_claims_and_not_the_body() {
        // CRL-062: a body over the cap after the first is still reported as a
        // failure without its bytes (CRL-046), so a response cannot pile
        // them up, but the envelope is read as the body passes and what it
        // claims for the request's issuer is kept, with the bytes read, so the
        // engine can charge them.
        use ::der::Encode;
        let cert = signer_with_points("a", 3);
        let issuer = cert.tbs_certificate.issuer.to_der().unwrap();
        let points: Vec<String> = (0..3)
            .map(|i| format!("http://crl.example.invalid/c-{i}.crl"))
            .collect();
        let mut bodies = envelopes_over_time(&issuer, 4096, 3).into_iter();
        let response = fetch_each(&CrlRequest::new(b"", &issuer, &points, 10), |_, _| {
            Ok(bodies.next().unwrap())
        });
        // The first over-cap body is the engine's to read; the others are
        // failures with no bytes.
        assert_eq!(response.crls.len(), 1);
        assert_eq!(response.failures.len(), 2);
        // What the later two claim is kept, one marker per thisUpdate, and
        // the bytes read are those of the two bodies.
        let claims = &response.unread;
        assert_eq!(claims.read, 2 * 4096);
        assert_eq!(claims.markers.len(), 2);
        assert!(claims.markers.iter().all(|marker| marker.issuer == issuer));
        let times: Vec<_> = claims.markers.iter().map(|m| m.this_update).collect();
        assert_eq!(times, [Some(1_799_996_401), Some(1_799_996_402)]);
    }
    #[test]
    fn what_fetch_each_keeps_of_later_over_cap_bodies_is_bounded() {
        // CRL-062: however many over-cap bodies a source returns, what is
        // kept is bounded as the markers of one issuer are (CRL-061): past
        // `MAX_REFUSED_PER_ISSUER` they are the one marker that always counts,
        // after which nothing more is read.
        use ::der::Encode;
        let cert = signer_with_points("a", 1);
        let issuer = cert.tbs_certificate.issuer.to_der().unwrap();
        let count = crate::trust::MAX_REFUSED_PER_ISSUER + 20;
        let points: Vec<String> = (0..count + 1)
            .map(|i| format!("http://crl.example.invalid/d-{i}.crl"))
            .collect();
        let mut bodies = envelopes_over_time(&issuer, 4096, count + 1).into_iter();
        let response = fetch_each(&CrlRequest::new(b"", &issuer, &points, 10), |_, _| {
            Ok(bodies.next().unwrap())
        });
        // The first is the engine's; the 64 after it are 64 markers, the next
        // makes one that always counts, and the rest are not read.
        assert_eq!(response.failures.len(), count);
        let claims = &response.unread;
        assert_eq!(
            claims.read,
            (crate::trust::MAX_REFUSED_PER_ISSUER + 1) * 4096
        );
        let [always] = claims.markers.as_slice() else {
            panic!("one marker, got {}", claims.markers.len());
        };
        assert_eq!((always.this_update, always.next_update), (None, None));
        assert!(always.blocks.is_none());
    }
    #[test]
    fn a_later_over_cap_body_a_fetch_each_source_returns_is_noted_for_its_issuer() {
        // CRL-062: the revoking CRL of the issuer is the second over-cap body
        // of a response, which `fetch_each` reports as a failure without its
        // bytes. The engine still keeps what it claims.
        use ::der::Encode;
        let cert = signer_with_points("a", 3);
        let issuer = cert.tbs_certificate.issuer.to_der().unwrap();
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = PerPoint(vec![
            SourcedCrl::new(vec![0; MAX_CRL_BYTES + 1]),
            padded_envelope(&issuer, MAX_CRL_BYTES + 1),
            not_a_crl(),
        ]);
        ask(&mut state, "a", &cert, &mut source).unwrap();
        let [refused] = state.store.refused() else {
            panic!("one marker for the later over-cap body");
        };
        assert_eq!(refused.issuer, issuer);
        assert_eq!(refused.this_update, Some(1_799_999_900));
        // Both over-cap bodies are still failures, and neither is an artifact.
        assert_eq!(state.report.artifacts.len(), 1);
        assert_eq!(
            state
                .report
                .failures
                .iter()
                .filter(|f| f.details.get("resource") == Some(&"crl_response_bytes".into()))
                .count(),
            2,
            "{:?}",
            state.report.failures
        );
        // Another issuer's body, or no envelope, in the same place is skipped.
        let other = tlv(
            0x30,
            &tlv(
                0x31,
                &tlv(
                    0x30,
                    &[tlv(0x06, &[0x55, 4, 3]), tlv(0x0c, b"another")].concat(),
                ),
            ),
        );
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = PerPoint(vec![
            SourcedCrl::new(vec![0; MAX_CRL_BYTES + 1]),
            padded_envelope(&other, MAX_CRL_BYTES + 1),
            SourcedCrl::new(vec![0; MAX_CRL_BYTES + 1]),
        ]);
        ask(&mut state, "a", &cert, &mut source).unwrap();
        assert!(state.store.refused().is_empty());
    }
    #[test]
    fn a_later_over_cap_body_of_a_crl_the_store_holds_is_no_marker() {
        // CRL-061, CRL-062: a CRL that decides keeps its decision whichever
        // body came first, as for a body read by the engine: the marker of a
        // CRL already held, or that loads from another body of the response,
        // goes.
        use ::der::Encode;
        let good = include_bytes!("../../tests/fixtures/good.crl");
        let cert = signer_with_points("a", 3);
        assert_eq!(
            cert.tbs_certificate.issuer.to_der().unwrap(),
            crate::trust::crl_issuers(good)[0].0
        );
        let padded = |len: usize| {
            let mut body = good.to_vec();
            body.resize(len, 0);
            SourcedCrl::new(body)
        };
        // Held before the request.
        let mut held = store();
        held.add_crl(good).unwrap();
        let budget = Budget::default();
        let mut state = Retrieval::new(&held, &budget);
        let mut source = PerPoint(vec![
            SourcedCrl::new(vec![0; MAX_CRL_BYTES + 1]),
            padded(MAX_CRL_BYTES + 1),
            not_a_crl(),
        ]);
        ask(&mut state, "a", &cert, &mut source).unwrap();
        assert!(state.store.refused().is_empty());
        // Both over-cap bodies were read (hashed twice each) and the CRL held
        // was hashed to leave it out, which is charged, besides the body
        // that was loaded.
        assert_eq!(
            budget.hash_bytes.used(),
            4 * (MAX_CRL_BYTES + 1) + good.len() + not_a_crl().bytes.len()
        );
        // Loaded by a body of the same response.
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = PerPoint(vec![
            SourcedCrl::new(vec![0; MAX_CRL_BYTES + 1]),
            padded(MAX_CRL_BYTES + 1),
            SourcedCrl::new(good.to_vec()),
        ]);
        ask(&mut state, "a", &cert, &mut source).unwrap();
        assert_eq!(state.store.crl_count(), 1);
        assert!(state.store.refused().is_empty());
        // Not held, it is a marker.
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = PerPoint(vec![
            SourcedCrl::new(vec![0; MAX_CRL_BYTES + 1]),
            padded(MAX_CRL_BYTES + 1),
            not_a_crl(),
        ]);
        ask(&mut state, "a", &cert, &mut source).unwrap();
        assert_eq!(state.store.refused().len(), 1);
    }
    #[test]
    fn reading_a_later_over_cap_body_is_charged_to_the_work_budget() {
        // CRL-062: what `fetch_each` read of the later over-cap bodies is
        // charged as the read of the first is, bytes decoded once and hashed
        // twice, and a run that cannot afford it ends.
        use ::der::Encode;
        let cert = signer_with_points("a", 2);
        let issuer = cert.tbs_certificate.issuer.to_der().unwrap();
        let store = store();
        let over = MAX_CRL_BYTES + 1;
        let bodies = || {
            PerPoint(vec![
                SourcedCrl::new(vec![0; over]),
                padded_envelope(&issuer, over),
            ])
        };
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "a", &cert, &mut bodies()).unwrap();
        assert_eq!(budget.decoded_bytes.used(), 2 * over);
        assert_eq!(budget.hash_bytes.used(), 4 * over);
        // Room for the first only.
        let budget = Budget::default();
        budget
            .decoded_bytes
            .charge(budget.decoded_bytes.limit() - over)
            .unwrap();
        let mut state = Retrieval::new(&store, &budget);
        let e = ask(&mut state, "a", &cert, &mut bodies()).unwrap_err();
        assert_eq!(e.code, ErrorCode::ResourceLimitExceeded);
        // The first body's own read was afforded, so it is the later body's
        // that ended the run.
        assert_eq!(budget.decoded_bytes.used(), budget.decoded_bytes.limit());
        // The failures of both bodies were recorded before the run ended.
        assert_eq!(
            state.report.failures.len(),
            2,
            "{:?}",
            state.report.failures
        );
    }
    /// A source that holds `body` and reports it as a failure, noting what it
    /// claims with `CrlResponse::note_unread_body`.
    struct HoldsBack(Vec<u8>);
    impl CrlSource for HoldsBack {
        fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            let mut response = CrlResponse::new().with_failure(
                CrlSourceError::new(CrlSourceErrorKind::Denied, "not returned again")
                    .with_url(request.distribution_points[0].clone())
                    .detail("resource", "crl_replay_bytes"),
            );
            response.note_unread_body(request, &self.0);
            Ok(response)
        }
    }
    #[test]
    fn a_body_a_source_holds_back_is_noted_for_the_issuer_it_claims() {
        // CRL-062, CRL-T118: a source that reports a body it holds as a failure
        // tells the engine what it claims, and the engine keeps it as it does
        // for a body it dropped itself: a body of the request's issuer is a
        // marker, one of another issuer or no envelope is not, and the failure
        // is recorded as before.
        use ::der::Encode;
        let cert = signer_with_points("a", 1);
        let issuer = cert.tbs_certificate.issuer.to_der().unwrap();
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let body = padded_envelope(&issuer, 4096).bytes;
        ask(&mut state, "a", &cert, &mut HoldsBack(body.clone())).unwrap();
        let [refused] = state.store.refused() else {
            panic!("one marker for the body held back");
        };
        assert_eq!(refused.issuer, issuer);
        assert_eq!(refused.this_update, Some(1_799_999_900));
        assert_eq!(
            state.report.failures.len(),
            1,
            "{:?}",
            state.report.failures
        );
        assert!(state.report.artifacts.is_empty());
        // Decoded once and hashed twice, as a body the engine reads itself.
        assert_eq!(budget.decoded_bytes.used(), body.len());
        assert_eq!(budget.hash_bytes.used(), 2 * body.len());
        // The bytes read are what the response reports, before the engine
        // takes it.
        let request = CrlRequest::new(b"", &issuer, &[], 0);
        let mut response = CrlResponse::new();
        response.note_unread_body(&request, &body);
        assert_eq!(response.unread_bytes(), body.len());
        // A body cut short leaves no marker: the outer SEQUENCE runs past it.
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let cut = padded_envelope(&issuer, 4096).bytes;
        let cut = cut[..cut.iter().rposition(|b| *b != 0).unwrap()].to_vec();
        ask(&mut state, "a", &cert, &mut HoldsBack(cut)).unwrap();
        assert!(state.store.refused().is_empty());
        // Another issuer's body and one that is no envelope are no evidence.
        let other = tlv(
            0x30,
            &tlv(
                0x31,
                &tlv(
                    0x30,
                    &[tlv(0x06, &[0x55, 4, 3]), tlv(0x0c, b"another")].concat(),
                ),
            ),
        );
        for body in [padded_envelope(&other, 4096).bytes, vec![0; 4096]] {
            let budget = Budget::default();
            let mut state = Retrieval::new(&store, &budget);
            ask(&mut state, "a", &cert, &mut HoldsBack(body)).unwrap();
            assert!(state.store.refused().is_empty());
        }
    }
    #[test]
    fn what_a_source_holds_back_is_charged_and_a_run_that_cannot_afford_it_ends() {
        // CRL-062: reading a body the source did not return is charged to the
        // work budget as the engine's own reads are, and never passes as no
        // evidence when the budget cannot afford it.
        use ::der::Encode;
        let cert = signer_with_points("a", 1);
        let issuer = cert.tbs_certificate.issuer.to_der().unwrap();
        let store = store();
        let body = padded_envelope(&issuer, 4096).bytes;
        let budget = Budget::default();
        budget
            .decoded_bytes
            .charge(budget.decoded_bytes.limit() - body.len() + 1)
            .unwrap();
        let mut state = Retrieval::new(&store, &budget);
        let e = ask(&mut state, "a", &cert, &mut HoldsBack(body)).unwrap_err();
        assert_eq!(e.code, ErrorCode::ResourceLimitExceeded);
    }
    #[test]
    fn a_run_the_budget_ends_on_a_later_over_cap_body_keeps_what_was_held() {
        // The body naming no URL that the response refused and held for the
        // point it left is recorded as the run ends on the charge for the
        // later over-cap body, as `load_all` does for its own.
        use ::der::Encode;
        struct Source(Vec<u8>);
        impl CrlSource for Source {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                let over = MAX_CRL_BYTES + 1;
                let mut bodies = [vec![0; over], padded_envelope(&self.0, over).bytes].into_iter();
                // The last of the three points is left unanswered, so a
                // refused body naming no URL answers it and is held.
                let first_two = CrlRequest::new(
                    request.certificate,
                    request.issuer,
                    &request.distribution_points[..2],
                    request.max_bytes,
                );
                Ok(fetch_each(&first_two, |_, _| {
                    Ok(SourcedCrl::new(bodies.next().unwrap()))
                })
                .with_crl(not_a_crl()))
            }
        }
        let cert = signer_with_points("a", 3);
        let issuer = cert.tbs_certificate.issuer.to_der().unwrap();
        let store = store();
        let over = MAX_CRL_BYTES + 1;
        let budget = Budget::default();
        // Room for the first body's read and the loading of the last, not the
        // later body's read.
        let room = over + 8 * not_a_crl().bytes.len();
        budget
            .decoded_bytes
            .charge(budget.decoded_bytes.limit() - room)
            .unwrap();
        let mut state = Retrieval::new(&store, &budget);
        let e = ask(&mut state, "a", &cert, &mut Source(issuer)).unwrap_err();
        assert_eq!(e.code, ErrorCode::ResourceLimitExceeded);
        let codes: Vec<_> = state.report.failures.iter().map(|f| f.code).collect();
        assert!(codes.contains(&ErrorCode::InvalidCrl), "{codes:?}");
    }
    #[test]
    fn a_run_the_budget_ends_on_a_later_over_cap_body_keeps_a_held_failure() {
        // The same for a failure naming no URL, which answers the point the
        // response left and is held until the response is settled.
        use ::der::Encode;
        struct Source(Vec<u8>);
        impl CrlSource for Source {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                let over = MAX_CRL_BYTES + 1;
                let mut bodies = [vec![0; over], padded_envelope(&self.0, over).bytes].into_iter();
                let first_two = CrlRequest::new(
                    request.certificate,
                    request.issuer,
                    &request.distribution_points[..2],
                    request.max_bytes,
                );
                Ok(fetch_each(&first_two, |_, _| {
                    Ok(SourcedCrl::new(bodies.next().unwrap()))
                })
                .with_failure(CrlSourceError::new(
                    CrlSourceErrorKind::Failed,
                    "the whole request failed",
                )))
            }
        }
        let cert = signer_with_points("a", 3);
        let issuer = cert.tbs_certificate.issuer.to_der().unwrap();
        let store = store();
        let budget = Budget::default();
        // Room for the first body's read, not the later body's.
        budget
            .decoded_bytes
            .charge(budget.decoded_bytes.limit() - (MAX_CRL_BYTES + 1))
            .unwrap();
        let mut state = Retrieval::new(&store, &budget);
        let e = ask(&mut state, "a", &cert, &mut Source(issuer)).unwrap_err();
        assert_eq!(e.code, ErrorCode::ResourceLimitExceeded);
        assert!(
            state
                .report
                .failures
                .iter()
                .any(|f| f.message == "the whole request failed"),
            "{:?}",
            state.report.failures
        );
    }
    #[test]
    fn a_later_over_cap_body_in_a_response_past_the_entry_bound_is_noted() {
        // CRL-062: a source built on `fetch_each` for a certificate that lists
        // many points can return more bodies than the engine accepts; none is
        // loaded, and what the later over-cap body claims is still kept.
        use ::der::Encode;
        let cert = signer_with_points("a", MAX_RESPONSE_ENTRIES + 3);
        let issuer = cert.tbs_certificate.issuer.to_der().unwrap();
        let mut bodies = vec![
            SourcedCrl::new(vec![0; MAX_CRL_BYTES + 1]),
            padded_envelope(&issuer, MAX_CRL_BYTES + 1),
        ];
        bodies.extend((0..MAX_RESPONSE_ENTRIES + 1).map(|_| not_a_crl()));
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "a", &cert, &mut PerPoint(bodies)).unwrap();
        assert!(
            state.report.artifacts.is_empty(),
            "the response is not used"
        );
        let [refused] = state.store.refused() else {
            panic!("one marker for the later over-cap body");
        };
        assert_eq!(refused.issuer, issuer);
        assert_eq!(refused.this_update, Some(1_799_999_900));
    }
    #[test]
    fn points_unused_by_an_answer_by_certificate_are_offered_again() {
        // Certificate A is answered by its issuer's CRL, naming no URL; B, of
        // another issuer, lists the same points and still carries them.
        struct Source(Vec<usize>);
        impl CrlSource for Source {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                self.0.push(request.distribution_points.len());
                Ok(match self.0.len() {
                    1 => CrlResponse::new().with_crl(SourcedCrl::new(
                        include_bytes!("../../tests/fixtures/good.crl").to_vec(),
                    )),
                    _ => fetch_each(request, |_, _| {
                        Err(CrlSourceError::new(CrlSourceErrorKind::Failed, "down"))
                    }),
                })
            }
        }
        use core::str::FromStr;
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Source(Vec::new());
        let a = signer_with_points("shared", 2);
        let mut b = a.clone();
        b.tbs_certificate.issuer = x509_cert::name::Name::from_str("CN=another issuer").unwrap();
        ask(&mut state, "a", &a, &mut source).unwrap();
        ask(&mut state, "b", &b, &mut source).unwrap();
        assert_eq!(source.0, [2, 2]);
    }
    #[test]
    fn a_source_is_asked_about_each_certificate_at_most_once_in_a_verification() {
        // The engine keeps no total of requests (CRL-039); what bounds them
        // is that each certificate is asked about once, however many rounds
        // verification runs.
        struct Source(Vec<Vec<u8>>);
        impl CrlSource for Source {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                self.0.push(request.certificate.to_vec());
                Ok(CrlResponse::new().with_crl(SourcedCrl::new(
                    include_bytes!("../../tests/fixtures/good.crl").to_vec(),
                )))
            }
        }
        let trust = store();
        let options = VerifyOptions::trusted(&trust, 1_800_000_000);
        let mut source = Source(Vec::new());
        let _ = crate::verify::Verifier::new(&options).verify_with_crl_source(
            include_bytes!("../../tests/fixtures/good-crl-discovery.exe"),
            Some("a.exe"),
            &mut source,
        );
        let mut distinct = source.0.clone();
        distinct.sort();
        distinct.dedup();
        assert!(!source.0.is_empty());
        assert_eq!(source.0.len(), distinct.len());
    }
    /// A verification that retrieved a CRL gives what retrieval did, the
    /// object its answer prints, and holds the CRL among those of its store.
    #[test]
    fn a_verification_through_a_source_gives_what_retrieval_did() {
        struct Source;
        impl CrlSource for Source {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new().with_crl(SourcedCrl::new(
                    include_bytes!("../../tests/fixtures/good.crl").to_vec(),
                )))
            }
        }
        let trust = store();
        let options = VerifyOptions::trusted(&trust, 1_800_000_000);
        let input = include_bytes!("../../tests/fixtures/good-crl-discovery.exe");
        let verified = verify_with_crl_source(input, None, &options, &mut Source).unwrap();
        let report = verified.crl_retrieval().expect("what retrieval did");
        assert!(!report.artifacts.is_empty());
        let answer = verified.answer(crate::Include::none());
        assert_eq!(
            serde_json::to_value(report).unwrap(),
            serde_json::to_value(answer.crl_retrieval).unwrap()
        );
        let held = verified.crls().iter().map(|crl| crl.sha256());
        let held: Vec<_> = held.collect();
        for artifact in &report.artifacts {
            assert!(held.contains(&artifact.sha256.as_str()), "{report:?}");
        }
    }
    #[test]
    fn a_source_is_told_when_a_verification_begins() {
        struct Source {
            begun: usize,
            asked: usize,
        }
        impl CrlSource for Source {
            fn begin_verification(&mut self) {
                self.begun += 1;
            }
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                self.asked += 1;
                Ok(CrlResponse::new())
            }
        }
        let trust = store();
        let options = VerifyOptions::trusted(&trust, 1_800_000_000);
        let mut source = Source { begun: 0, asked: 0 };
        let input = include_bytes!("../../tests/fixtures/good-crl-discovery.exe");
        for round in 1..=2 {
            let _ = crate::verify::Verifier::new(&options).verify_with_crl_source(
                input,
                Some("a.exe"),
                &mut source,
            );
            assert_eq!(source.begun, round);
        }
    }
    #[test]
    fn points_left_after_an_abort_among_url_less_failures_are_not_tried() {
        struct Source;
        impl CrlSource for Source {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new()
                    .with_failure(CrlSourceError::new(CrlSourceErrorKind::Denied, "no"))
                    .with_failure(CrlSourceError::new(CrlSourceErrorKind::Abort, "stop")))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "a", &signer_with_points("p", 2), &mut Source).unwrap();
        assert!(state.aborted);
        let points: Vec<_> = state
            .report
            .failures
            .iter()
            .filter(|f| f.url.is_some())
            .map(|f| f.code)
            .collect();
        assert_eq!(
            points,
            [ErrorCode::CrlFetchAborted, ErrorCode::CrlFetchAborted]
        );
    }
    #[test]
    fn an_abort_naming_one_point_does_not_relabel_the_others() {
        struct Source;
        impl CrlSource for Source {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new()
                    .with_failure(CrlSourceError::new(CrlSourceErrorKind::Denied, "policy"))
                    .with_failure(
                        CrlSourceError::new(CrlSourceErrorKind::Abort, "stop")
                            .with_url(request.distribution_points[0].clone()),
                    ))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "a", &signer_with_points("p", 2), &mut Source).unwrap();
        let second = state
            .report
            .failures
            .iter()
            .find(|f| f.url.as_deref() == Some("http://crl.example.invalid/p-1.crl"))
            .unwrap();
        assert_eq!(second.code, ErrorCode::CrlFetchDenied);
        // The same with a body answering by certificate beside them: the
        // result does not depend on that body.
        struct WithBody;
        impl CrlSource for WithBody {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new()
                    .with_crl(SourcedCrl::new(
                        include_bytes!("../../tests/fixtures/good.crl").to_vec(),
                    ))
                    .with_failure(CrlSourceError::new(CrlSourceErrorKind::Denied, "policy"))
                    .with_failure(
                        CrlSourceError::new(CrlSourceErrorKind::Abort, "stop")
                            .with_url(request.distribution_points[0].clone()),
                    ))
            }
        }
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "a", &signer_with_points("p", 2), &mut WithBody).unwrap();
        let second = state
            .report
            .failures
            .iter()
            .find(|f| f.url.as_deref() == Some("http://crl.example.invalid/p-1.crl"))
            .unwrap();
        assert_eq!(second.code, ErrorCode::CrlFetchDenied);
    }
    #[test]
    fn a_certificate_named_twice_is_one_target() {
        let cert = crate::report::DecodedCertificate::decode(include_bytes!(
            "../../tests/fixtures/path-issuer.der"
        ))
        .unwrap();
        let mut error = error(ErrorCode::RevocationUnknown, "x");
        error.ask_about([vec![cert.clone()], vec![cert], vec![]]);
        let Uncovered::Listed(reports) = uncovered(&error) else {
            panic!("listed");
        };
        assert_eq!(reports.len(), 1);
    }
    #[test]
    fn a_point_one_certificates_answer_left_unused_is_reported_as_not_used() {
        // Certificate A is answered by its issuer's CRL without a URL and
        // leaves its point unused; certificate B, of another issuer, lists
        // the same point, which is then requested and fails. A's entry is its
        // own request's: the engine keeps no outcome of a point across
        // certificates.
        struct Source(usize);
        impl CrlSource for Source {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                self.0 += 1;
                Ok(match self.0 {
                    1 => CrlResponse::new().with_crl(SourcedCrl::new(
                        include_bytes!("../../tests/fixtures/good.crl").to_vec(),
                    )),
                    _ => fetch_each(request, |_, _| {
                        Err(CrlSourceError::new(CrlSourceErrorKind::Failed, "down"))
                    }),
                })
            }
        }
        use core::str::FromStr;
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let a = signer_with_points("shared", 1);
        let mut b = a.clone();
        b.tbs_certificate.issuer = x509_cert::name::Name::from_str("CN=another issuer").unwrap();
        ask(&mut state, "a", &a, &mut Source(0)).unwrap();
        assert!(state.unused_points.iter().any(|(held, _)| held == "a"));
        let mut source = Source(1);
        ask(&mut state, "b", &b, &mut source).unwrap();
        state.report_unused_points(&["a".to_string()]);
        let a_entries: Vec<_> = state
            .report
            .failures
            .iter()
            .filter(|f| f.certificate_sha256 == "a")
            .map(|f| (f.url.clone().unwrap(), f.message.starts_with("not used")))
            .collect();
        assert_eq!(
            a_entries,
            [("http://crl.example.invalid/shared-0.crl".to_string(), true)]
        );
        // B's own request reports the source's failure.
        assert!(
            state
                .report
                .failures
                .iter()
                .any(|f| f.certificate_sha256 == "b" && f.message == "down")
        );
        // Never requested: reported as such, for a named certificate only.
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "a", &a, &mut Source(0)).unwrap();
        state.report_unused_points(&["a".to_string()]);
        assert_eq!(state.report.failures.len(), 1);
        assert!(state.report.failures[0].message.starts_with("not used"));
        // A certificate whose status was settled (not named) leaves none.
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "a", &a, &mut Source(0)).unwrap();
        state.report_unused_points(&["other".to_string()]);
        assert!(state.report.failures.is_empty());
    }
    #[test]
    fn a_source_that_aborts_a_whole_request_over_its_own_cap_stops_retrieval() {
        // What the built-in source reports past its request cap (CRL-039):
        // the engine records it as an abort, with the source's details.
        struct Spent;
        impl CrlSource for Spent {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Err(CrlSourceError::new(CrlSourceErrorKind::Abort, "spent")
                    .detail("resource", "crl_requests"))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let cert = signer_with_points("spent", 1);
        assert!(!ask(&mut state, "c", &cert, &mut Spent).unwrap());
        assert!(state.aborted);
        let failure = &state.report.failures[0];
        assert_eq!(failure.code, ErrorCode::CrlFetchAborted);
        assert_eq!(failure.details["resource"], "crl_requests");
    }
    #[test]
    fn re_offered_points_are_not_stopped_by_the_engine_on_request_count() {
        struct Source(usize);
        impl CrlSource for Source {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                self.0 += 1;
                Ok(CrlResponse::new().with_crl(SourcedCrl::new(
                    include_bytes!("../../tests/fixtures/good.crl").to_vec(),
                )))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Source(0);
        let cert = signer_with_points("shared", 2);
        let offers = 128;
        for index in 0..offers {
            ask(&mut state, &format!("c{index}"), &cert, &mut source).unwrap();
        }
        // The points were offered every time and cost no URI allowance; how
        // often a source may be asked is the source's to decide (CRL-039).
        assert_eq!(source.0, offers);
    }
    #[test]
    fn a_source_answering_by_certificate_never_exhausts_the_uri_limit() {
        // Five certificates, each listing the same 16 points, all answered
        // by the issuer's CRL without a URL: every request carries all 16
        // points (CRL-050), and nothing ends the run.
        struct Source(Vec<usize>);
        impl CrlSource for Source {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                self.0.push(request.distribution_points.len());
                Ok(CrlResponse::new().with_crl(SourcedCrl::new(
                    include_bytes!("../../tests/fixtures/good.crl").to_vec(),
                )))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let cert = signer_with_points("shared", 16);
        let mut source = Source(Vec::new());
        for index in 0..5 {
            ask(&mut state, &format!("c{index}"), &cert, &mut source).unwrap();
        }
        assert_eq!(source.0, [16; 5]);
    }
    #[test]
    fn a_whole_request_error_naming_a_foreign_url_is_not_attributed_to_the_certificate() {
        struct Source;
        impl CrlSource for Source {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Err(CrlSourceError::new(CrlSourceErrorKind::Failed, "down")
                    .with_url("http://other.example.invalid/x.crl"))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let cert = signer_with_points("own", 2);
        ask(&mut state, "a", &cert, &mut Source).unwrap();
        let urls: Vec<_> = state
            .report
            .failures
            .iter()
            .map(|f| f.url.clone().unwrap_or_default())
            .collect();
        assert_eq!(
            urls,
            [
                "http://crl.example.invalid/own-0.crl",
                "http://crl.example.invalid/own-1.crl"
            ]
        );
    }
    #[test]
    fn a_failure_or_body_naming_a_foreign_url_in_a_response_is_recorded_without_it() {
        // CRL-055: a URL outside the request is not this certificate's. Its
        // failure and bodies are recorded without it, and answer no point.
        const FOREIGN: &str = "http://other.example.invalid/x.crl";
        struct Source;
        impl CrlSource for Source {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new()
                    .with_failure(
                        CrlSourceError::new(CrlSourceErrorKind::Failed, "down").with_url(FOREIGN),
                    )
                    .with_crl(
                        SourcedCrl::new(include_bytes!("../../tests/fixtures/good.crl").to_vec())
                            .with_url(FOREIGN)
                            .with_final_url("http://other.example.invalid/y.crl"),
                    )
                    .with_crl(
                        SourcedCrl::new(b"not a crl".to_vec())
                            .with_url("http://other.example.invalid/z.crl"),
                    ))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let cert = signer_with_points("own", 1);
        ask(&mut state, "a", &cert, &mut Source).unwrap();
        let failures: Vec<_> = state
            .report
            .failures
            .iter()
            .map(|f| (f.url.as_deref(), f.code, f.source_error))
            .collect();
        assert_eq!(
            failures,
            [
                (
                    None,
                    ErrorCode::CrlFetchFailed,
                    Some(CrlSourceErrorKind::Failed)
                ),
                (None, ErrorCode::InvalidCrl, None),
                (
                    Some("http://crl.example.invalid/own-0.crl"),
                    ErrorCode::CrlFetchFailed,
                    None
                ),
            ]
        );
        assert_eq!(
            state.report.failures[2].message,
            "the CRL source returned nothing for this point"
        );
        let artifacts: Vec<_> = state
            .report
            .artifacts
            .iter()
            .map(|a| (a.url.as_deref(), a.final_url.as_deref()))
            .collect();
        assert_eq!(artifacts, [(None, None), (None, None)]);
    }
    #[test]
    fn an_abort_naming_a_foreign_url_leaves_the_points_not_tried() {
        // CRL-055: recorded as it is without the URL, it answers no point but
        // still stops retrieval, so the URL-less failure beside it is recorded
        // as it is and the point left is not tried.
        struct Source;
        impl CrlSource for Source {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new()
                    .with_failure(
                        CrlSourceError::new(CrlSourceErrorKind::Abort, "done")
                            .with_url("http://other.example.invalid/x.crl"),
                    )
                    .with_failure(CrlSourceError::new(CrlSourceErrorKind::Failed, "down")))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "a", &signer_with_points("own", 1), &mut Source).unwrap();
        assert!(state.aborted);
        let seen: Vec<_> = state
            .report
            .failures
            .iter()
            .map(|f| (f.url.as_deref(), f.message.as_str()))
            .collect();
        assert_eq!(
            seen,
            [
                (None, "done"),
                (None, "down"),
                (
                    Some("http://crl.example.invalid/own-0.crl"),
                    "not tried: the CRL source aborted retrieval"
                ),
            ]
        );
    }
    #[test]
    fn an_abort_naming_a_foreign_url_in_a_response_past_the_entry_bound_is_recorded_without_it() {
        struct Floods;
        impl CrlSource for Floods {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                let mut response = CrlResponse::new().with_failure(
                    CrlSourceError::new(CrlSourceErrorKind::Abort, "done")
                        .with_url("http://other.example.invalid/x.crl"),
                );
                for _ in 0..=MAX_RESPONSE_ENTRIES {
                    response = response.with_crl(SourcedCrl::new(Vec::new()));
                }
                Ok(response)
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "a", &signer_with_points("own", 1), &mut Floods).unwrap();
        let abort = state.report.failures.last().unwrap();
        assert_eq!(abort.source_error, Some(CrlSourceErrorKind::Abort));
        assert_eq!(abort.url, None);
    }
    #[test]
    fn bodies_rejected_under_a_foreign_url_are_bounded_with_the_points_entries() {
        // CRL-024: a source's bodies under URLs outside the request are about
        // points, though their URLs are not recorded: they never fill the
        // bound kept for the engine's entries about no point.
        struct Source;
        impl CrlSource for Source {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                let mut response = CrlResponse::new();
                for i in 0..MAX_FAILURES_PER_CERTIFICATE + 2 {
                    response = response.with_crl(
                        SourcedCrl::new(b"not a crl".to_vec())
                            .with_url(format!("http://other.example.invalid/{i}.crl")),
                    );
                }
                Ok(response)
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "a", &signer_with_points("own", 1), &mut Source).unwrap();
        assert_eq!(state.kept.get(&("a".to_owned(), false)), None);
        let marker = state
            .report
            .failures
            .iter()
            .find(|f| f.details.contains_key("omitted"))
            .unwrap();
        assert_eq!(marker.details["about"], "points");
    }
    #[test]
    fn fetch_each_records_every_answer_under_the_point_it_was_fetched_for() {
        let points: Vec<String> = (0..2)
            .map(|i| format!("http://crl.example.invalid/p-{i}.crl"))
            .collect();
        let mut calls = 0;
        let response = fetch_each(&CrlRequest::new(b"", b"", &points, 100), |_, _| {
            calls += 1;
            if calls == 1 {
                Ok(SourcedCrl::new(vec![0; 4]).with_url("http://mirror.example.invalid/p.crl"))
            } else {
                Err(CrlSourceError::new(CrlSourceErrorKind::Failed, "down")
                    .with_url("http://mirror.example.invalid/q.crl"))
            }
        });
        assert_eq!(response.crls[0].url.as_deref(), Some(points[0].as_str()));
        assert_eq!(
            response.crls[0].final_url.as_deref(),
            Some("http://mirror.example.invalid/p.crl")
        );
        assert_eq!(
            response.failures[0].url.as_deref(),
            Some(points[1].as_str())
        );
        // A body's own target is kept, and a third URL is not.
        let response = fetch_each(&CrlRequest::new(b"", b"", &points[..1], 100), |_, _| {
            Ok(SourcedCrl::new(vec![0; 4])
                .with_url("http://mirror.example.invalid/p.crl")
                .with_final_url("http://cdn.example.invalid/p.crl"))
        });
        assert_eq!(response.crls[0].url.as_deref(), Some(points[0].as_str()));
        assert_eq!(
            response.crls[0].final_url.as_deref(),
            Some("http://cdn.example.invalid/p.crl")
        );
    }
    #[test]
    fn a_credentialed_spelling_of_a_point_is_outside_the_request() {
        // The request never carried it: a listed point with credentials is
        // withheld before asking, and adding them names another URL.
        struct Source;
        impl CrlSource for Source {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new().with_crl(
                    SourcedCrl::new(include_bytes!("../../tests/fixtures/good.crl").to_vec())
                        .with_url("http://u:p@crl.example.invalid/own-0.crl")
                        .with_final_url("http://cdn.example.invalid/own-0.crl"),
                ))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "a", &signer_with_points("own", 1), &mut Source).unwrap();
        let artifact = &state.report.artifacts[0];
        assert_eq!(
            (artifact.url.as_deref(), artifact.final_url.as_deref()),
            (None, None)
        );
        assert_eq!(
            state.report.failures[0].message,
            "the CRL source returned nothing for this point"
        );
    }
    #[test]
    fn a_failure_naming_a_point_by_a_withheld_spelling_is_recorded_under_the_point_as_listed() {
        // CRL-055 (CRL-T057): a withheld spelling (one that fails
        // screening but normalizes to a listed point) names that point. Its failure is the point's
        // entry, under the point as listed, never the spelling given: in a
        // response, as a whole-request error, and as the abort of a response
        // past the entry bound.
        let cert = signer_with_points("own", 2);
        let [own0, own1] = [point("own", 0).unwrap(), point("own", 1).unwrap()];
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            Vec::new(),
            vec![
                CrlSourceError::new(CrlSourceErrorKind::Failed, "down")
                    .with_url(format!("{own0}\t")),
            ],
        );
        ask(&mut state, "a", &cert, &mut source).unwrap();
        let seen: Vec<_> = state
            .report
            .failures
            .iter()
            .map(|f| (f.url.as_deref(), f.message.as_str(), f.source_error))
            .collect();
        assert_eq!(
            seen,
            [
                (
                    Some(own0.as_str()),
                    "down",
                    Some(CrlSourceErrorKind::Failed)
                ),
                (
                    Some(own1.as_str()),
                    "the CRL source returned nothing for this point",
                    None
                ),
            ]
        );
        struct Whole(String);
        impl CrlSource for Whole {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Err(CrlSourceError::new(CrlSourceErrorKind::Failed, "down")
                    .with_url(self.0.clone()))
            }
        }
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "a", &cert, &mut Whole(format!(" {own1}"))).unwrap();
        assert_eq!(
            entries(&state),
            [
                (Some(own0.clone()), ErrorCode::CrlFetchFailed),
                (Some(own1.clone()), ErrorCode::CrlFetchFailed),
            ]
        );
        struct Floods(String);
        impl CrlSource for Floods {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                let mut response = CrlResponse::new().with_failure(
                    CrlSourceError::new(CrlSourceErrorKind::Abort, "done").with_url(self.0.clone()),
                );
                for _ in 0..=MAX_RESPONSE_ENTRIES {
                    response = response.with_crl(SourcedCrl::new(Vec::new()));
                }
                Ok(response)
            }
        }
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "a", &cert, &mut Floods(format!("{own0}\n"))).unwrap();
        let abort = state.report.failures.last().unwrap();
        assert_eq!(abort.source_error, Some(CrlSourceErrorKind::Abort));
        assert_eq!(abort.url.as_deref(), Some(own0.as_str()));
    }
    #[test]
    fn a_rejected_body_naming_a_point_by_a_withheld_spelling_is_recorded_under_the_point_as_listed()
    {
        // CRL-055 (CRL-T057): the body answers the point its spelling
        // normalizes to, so its rejection is that point's entry, under the
        // point as listed and bounded with the entries about points; a body
        // that loads is recorded under it too.
        let cert = signer_with_points("own", 2);
        let [own0, own1] = [point("own", 0).unwrap(), point("own", 1).unwrap()];
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            vec![
                not_a_crl().with_url(format!("{own0}\t")),
                SourcedCrl::new(include_bytes!("../../tests/fixtures/good.crl").to_vec())
                    .with_url(format!("{own1} ")),
            ],
            Vec::new(),
        );
        ask(&mut state, "a", &cert, &mut source).unwrap();
        assert_eq!(
            entries(&state),
            [(Some(own0.clone()), ErrorCode::InvalidCrl)]
        );
        assert_eq!(state.kept.get(&("a".to_owned(), true)), Some(&1));
        assert_eq!(state.kept.get(&("a".to_owned(), false)), None);
        let artifacts: Vec<_> = state
            .report
            .artifacts
            .iter()
            .map(|a| (a.url.as_deref(), a.final_url.as_deref()))
            .collect();
        assert_eq!(
            artifacts,
            [
                (Some(own0.as_str()), Some(own0.as_str())),
                (Some(own1.as_str()), Some(own1.as_str())),
            ]
        );
        // A target that only echoes the body's own point by a withheld
        // spelling is no redirect: it is recorded as the point as listed. A
        // target failing screening that names anything else is withheld.
        for (target, recorded) in [
            (format!("{own0}\t"), Some(own0.as_str())),
            (format!(" {own0}"), Some(own0.as_str())),
            (format!("{own1}\t"), None),
        ] {
            let mut state = Retrieval::new(&store, &budget);
            let mut source = Scripted(
                vec![
                    SourcedCrl::new(include_bytes!("../../tests/fixtures/good.crl").to_vec())
                        .with_url(format!("{own0}\t"))
                        .with_final_url(target),
                ],
                Vec::new(),
            );
            ask(&mut state, "a", &cert, &mut source).unwrap();
            let artifact = &state.report.artifacts[0];
            assert_eq!(
                (artifact.url.as_deref(), artifact.final_url.as_deref()),
                (Some(own0.as_str()), recorded)
            );
        }
        // A withheld spelling of the body's own point as its target is no
        // redirect: `final_url` is recorded as `url` is. A clean target is
        // kept as given (whether a clean respelling of the point is a
        // redirect is CRL-T082's).
        let upper = own0.replace("crl.example.invalid", "CRL.EXAMPLE.INVALID");
        for (body_url, target, recorded) in [
            (
                upper.clone(),
                format!("{own0}\t"),
                (upper.as_str(), upper.as_str()),
            ),
            (
                format!("{own0}\t"),
                upper.clone(),
                (own0.as_str(), upper.as_str()),
            ),
            (own0.clone(), upper.clone(), (own0.as_str(), upper.as_str())),
        ] {
            let mut state = Retrieval::new(&store, &budget);
            let mut source = Scripted(
                vec![
                    SourcedCrl::new(include_bytes!("../../tests/fixtures/good.crl").to_vec())
                        .with_url(body_url)
                        .with_final_url(target),
                ],
                Vec::new(),
            );
            ask(&mut state, "a", &cert, &mut source).unwrap();
            let artifact = &state.report.artifacts[0];
            assert_eq!(
                (artifact.url.as_deref(), artifact.final_url.as_deref()),
                (Some(recorded.0), Some(recorded.1))
            );
        }
    }
    #[test]
    fn an_entry_naming_a_point_by_a_withheld_spelling_after_the_points_own_entry_is_a_repeat() {
        // Recorded under the point as listed, it is one more entry for that
        // point, as any spelling of it would be: not listed again, while the
        // body's artifact still is (CRL-055).
        let cert = signer_with_points("own", 1);
        let own0 = point("own", 0).unwrap();
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            vec![not_a_crl().with_url(format!("{own0} "))],
            vec![
                CrlSourceError::new(CrlSourceErrorKind::Denied, "no").with_url(own0.clone()),
                CrlSourceError::new(CrlSourceErrorKind::Failed, "down")
                    .with_url(format!("{own0}\t")),
            ],
        );
        ask(&mut state, "a", &cert, &mut source).unwrap();
        assert_eq!(
            entries(&state),
            [(Some(own0.clone()), ErrorCode::CrlFetchDenied)]
        );
        assert_eq!(state.report.artifacts.len(), 1);
        assert_eq!(
            state.report.artifacts[0].url.as_deref(),
            Some(own0.as_str())
        );
    }
    #[test]
    fn a_spelling_the_url_parser_percent_encodes_names_only_a_point_listed_encoded() {
        // A trailing no-break space, DEL or C1 control is not dropped by the
        // URL parser but percent-encoded: that spelling normalizes to no
        // point listed without the encoding, so it names a URL outside the
        // request (CRL-055).
        let own0 = point("own", 0).unwrap();
        let store = store();
        let budget = Budget::default();
        for spelling in ['\u{a0}', '\u{7f}', '\u{85}'].map(|c| format!("{own0}{c}")) {
            let mut state = Retrieval::new(&store, &budget);
            let mut source = Scripted(
                Vec::new(),
                vec![CrlSourceError::new(CrlSourceErrorKind::Failed, "down").with_url(spelling)],
            );
            ask(&mut state, "a", &signer_with_points("own", 1), &mut source).unwrap();
            assert_eq!(
                entries(&state),
                [
                    (None, ErrorCode::CrlFetchFailed),
                    (Some(own0.clone()), ErrorCode::CrlFetchFailed),
                ]
            );
            assert_eq!(
                state.report.failures[1].message,
                "the CRL source returned nothing for this point"
            );
        }
        // A point listed with that encoding is named by it: the spelling
        // fails screening, so it is recorded as the point as listed.
        let listed = "http://crl.example.invalid/a%20b.crl".to_owned();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Scripted(
            Vec::new(),
            vec![
                CrlSourceError::new(CrlSourceErrorKind::Failed, "down")
                    .with_url("http://crl.example.invalid/a b.crl"),
            ],
        );
        ask(
            &mut state,
            "a",
            &signer_with_uris(std::slice::from_ref(&listed)),
            &mut source,
        )
        .unwrap();
        assert_eq!(entries(&state), [(Some(listed), ErrorCode::CrlFetchFailed)]);
    }
    #[test]
    fn every_failure_and_rejected_body_under_one_foreign_url_is_recorded() {
        // Without the URL the report cannot show a repeat as one, so none is
        // dropped: each is an entry about points, counted past the bound.
        struct Source(usize);
        impl CrlSource for Source {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                const FOREIGN: &str = "http://other.example.invalid/x.crl";
                let mut response = CrlResponse::new()
                    .with_crl(SourcedCrl::new(b"not a crl".to_vec()).with_url(FOREIGN));
                for message in ["policy", "timeout"].iter().cycle().take(self.0) {
                    response = response.with_failure(
                        CrlSourceError::new(CrlSourceErrorKind::Failed, *message).with_url(FOREIGN),
                    );
                }
                Ok(response)
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(
            &mut state,
            "a",
            &signer_with_points("own", 1),
            &mut Source(2),
        )
        .unwrap();
        let seen: Vec<_> = state
            .report
            .failures
            .iter()
            .map(|f| (f.url.as_deref(), f.code))
            .collect();
        assert_eq!(
            seen,
            [
                (None, ErrorCode::CrlFetchFailed),
                (None, ErrorCode::CrlFetchFailed),
                (None, ErrorCode::InvalidCrl),
                (
                    Some("http://crl.example.invalid/own-0.crl"),
                    ErrorCode::CrlFetchFailed
                ),
            ]
        );
        assert_eq!(state.report.failures[1].message, "timeout");
        // Past the bound they are counted, not dropped.
        let mut state = Retrieval::new(&store, &budget);
        let count = MAX_FAILURES_PER_CERTIFICATE + 3;
        ask(
            &mut state,
            "a",
            &signer_with_points("own", 1),
            &mut Source(count),
        )
        .unwrap();
        let marker = state
            .report
            .failures
            .iter()
            .find(|f| f.details.contains_key("omitted"))
            .unwrap();
        // The failures past the bound, the body and the point itself.
        assert_eq!(marker.details["omitted"], 5);
        assert_eq!(marker.details["about"], "points");
    }
    #[test]
    fn a_duplicate_full_crl_by_certificate_beside_a_new_url_body_does_not_ask_for_verification() {
        struct Source(usize);
        impl CrlSource for Source {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                self.0 += 1;
                let mut response = CrlResponse::new().with_crl(SourcedCrl::new(
                    include_bytes!("../../tests/fixtures/good.crl").to_vec(),
                ));
                if self.0 == 2 {
                    response = response.with_crl(
                        SourcedCrl::new(
                            include_bytes!("../../tests/fixtures/crl-root-idp-named-point.crl")
                                .to_vec(),
                        )
                        .with_url(request.distribution_points[0].clone()),
                    );
                }
                Ok(response)
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Source(0);
        // The full CRL is new for the first certificate.
        ask(
            &mut state,
            "c0",
            &signer_with_points("first", 2),
            &mut source,
        )
        .unwrap();
        assert!(state.reverify);
        state.reverify = false;
        // For the second it is a duplicate, beside a new body from a URL.
        ask(
            &mut state,
            "c1",
            &signer_with_points("second", 2),
            &mut source,
        )
        .unwrap();
        assert!(!state.reverify);
    }
    #[test]
    fn a_new_full_crl_by_certificate_asks_for_verification_first() {
        // Whether a full CRL returned by certificate covers the issuer's
        // other certificates is for verification to decide: retrieval
        // verifies again before asking about anything else.
        struct Source(&'static [u8]);
        impl CrlSource for Source {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new().with_crl(SourcedCrl::new(self.0.to_vec())))
            }
        }
        let store = store();
        let budget = Budget::default();
        let cert = signer_with_points("shared", 2);
        let mut state = Retrieval::new(&store, &budget);
        let mut full = Source(include_bytes!("../../tests/fixtures/good.crl"));
        ask(&mut state, "c0", &cert, &mut full).unwrap();
        assert!(state.reverify);
        // The same body again adds nothing: no reason to verify again.
        state.reverify = false;
        ask(&mut state, "c1", &cert, &mut full).unwrap();
        assert!(!state.reverify);
        // A partition answers only the certificate it was returned for.
        let mut state = Retrieval::new(&store, &budget);
        let mut partition = Source(include_bytes!(
            "../../tests/fixtures/crl-root-idp-named-point.crl"
        ));
        ask(&mut state, "p0", &cert, &mut partition).unwrap();
        assert!(!state.reverify);
        // One PEM body holding the loaded full CRL and a new partition: the
        // full CRL is not new, so no reason to verify again.
        let pem = |der: &[u8]| {
            ::der::pem::encode_string("X509 CRL", ::der::pem::LineEnding::LF, der).unwrap()
        };
        let both = pem(include_bytes!("../../tests/fixtures/good.crl"))
            + &pem(include_bytes!(
                "../../tests/fixtures/crl-root-idp-named-point.crl"
            ));
        let mut state = Retrieval::new(&store, &budget);
        let mut full = Source(include_bytes!("../../tests/fixtures/good.crl"));
        ask(&mut state, "b0", &cert, &mut full).unwrap();
        state.reverify = false;
        let both: &'static [u8] = Box::leak(both.into_bytes().into_boxed_slice());
        ask(
            &mut state,
            "b1",
            &signer_with_points("other", 2),
            &mut Source(both),
        )
        .unwrap();
        assert!(!state.reverify);
        // A delta CRL is not a full CRL: rssig's CRL reader rejects it (CRL-056).
        let mut state = Retrieval::new(&store, &budget);
        let mut delta = Source(include_bytes!("../../tests/fixtures/crl-root-delta.crl"));
        ask(&mut state, "d0", &cert, &mut delta).unwrap();
        assert!(!state.reverify);
        // A body naming a URL outside the request (credentials included) is
        // not an answer by certificate: its certificate's points are still
        // recorded.
        struct Credentialed;
        impl CrlSource for Credentialed {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new().with_crl(
                    SourcedCrl::new(include_bytes!("../../tests/fixtures/good.crl").to_vec())
                        .with_url("http://user:pw@crl.example.invalid/other.crl"),
                ))
            }
        }
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "u0", &cert, &mut Credentialed).unwrap();
        assert!(!state.reverify);
        assert_eq!(
            state
                .report
                .failures
                .iter()
                .filter(|f| f.url.is_some())
                .count(),
            2,
            "{:?}",
            state.report.failures
        );
    }
    #[test]
    fn a_url_that_cannot_be_screened_is_withheld() {
        assert!(hygienic_url("http://crl.example.invalid/a.crl"));
        assert!(hygienic_url("ldap://crl.example.invalid/cn=a"));
        // Credentials, even where the URL does not parse (an invalid port).
        assert!(!hygienic_url("http://user:pw@crl.example.invalid/a.crl"));
        assert!(!hygienic_url(
            "http://user:pw@crl.example.invalid:port/a.crl"
        ));
        assert!(!hygienic_url("not a url"));
    }
    /// The good-crl-discovery signer listing one point of `count` dNSName
    /// names, none of which is a URI, and then a point for each of `uris`.
    fn signer_with_names(count: usize, uris: &[&str]) -> Certificate {
        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            match body.len() {
                n @ 0..128 => out.push(n as u8),
                n @ 128..256 => out.extend([0x81, n as u8]),
                n => out.extend([0x82, (n >> 8) as u8, n as u8]),
            }
            out.extend_from_slice(body);
            out
        }
        let point = |names: &[u8]| tlv(0x30, &tlv(0xa0, &tlv(0xa0, names)));
        let mut points = point(&tlv(0x82, b"crl.invalid").repeat(count));
        for uri in uris {
            points.extend(point(&tlv(0x86, uri.as_bytes())));
        }
        let mut cert = signer_with_points("d", 1);
        cert.tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|e| e.extn_id.to_string() == "2.5.29.31")
            .unwrap()
            .extn_value = ::der::asn1::OctetString::new(tlv(0x30, &points)).unwrap();
        cert
    }
    #[test]
    fn diagnostics_for_unusable_names_are_bounded_per_certificate() {
        // 200 dNSName names in one point: none is a URI. The report keeps a
        // bounded number of entries and one that counts the rest.
        let cert = signer_with_names(200, &[]);
        let listed = listed_points(&cert, false).unwrap();
        assert_eq!(listed.len(), MAX_FAILURES_PER_CERTIFICATE + 1);
        let last = listed.last().unwrap().as_ref().unwrap_err();
        let past = 200 - MAX_FAILURES_PER_CERTIFICATE;
        assert_eq!(last.error.details["omitted"], past);
        assert_eq!(last.names, past as u64);
        // The strict public discovery still fails at the first such name.
        assert!(crl_distribution_points(&cert).is_err());
    }
    /// CRL-024: the count of the names past the bound goes from the
    /// certificate's points to the report, which counts each of them in its
    /// own marker: as the first entry past the report's bound, added to a
    /// marker that other entries (URIs that are no URL) made before it, and
    /// kept when a later entry (a body that is no CRL and names no URL) is
    /// added to the marker the names made.
    #[test]
    fn a_requests_marker_counts_every_unusable_name() {
        struct Bodies(usize);
        impl CrlSource for Bodies {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                let body = || SourcedCrl::new(b"not a CRL".to_vec());
                Ok((0..self.0).fold(CrlResponse::new(), |response, _| response.with_crl(body())))
            }
        }
        for (uris, bodies, omitted) in [(0, 0, 184), (5, 0, 189), (0, 1, 185)] {
            let cert = signer_with_names(200, &vec!["not a url"; uris]);
            let store = store();
            let budget = Budget::default();
            let mut state = Retrieval::new(&store, &budget);
            ask(&mut state, "a", &cert, &mut Bodies(bodies)).unwrap();
            let markers: Vec<_> = state
                .report
                .failures
                .iter()
                .filter(|f| f.details.get("resource") == Some(&"crl_failure_entries".into()))
                .map(|f| serde_json::to_value(&f.details).unwrap())
                .collect();
            let marker = serde_json::json!({
                "about": "no point",
                "limit": MAX_FAILURES_PER_CERTIFICATE,
                "omitted": omitted,
                "resource": "crl_failure_entries",
            });
            assert_eq!(markers, [marker], "{uris} URIs, {bodies} bodies");
        }
    }
    #[test]
    fn a_rejected_body_under_an_unhygienic_spelling_keeps_its_point() {
        // The body for the point is not a CRL and its URL has a trailing
        // space: the rejection is recorded, under the point as listed, for
        // each certificate the point was offered for (CRL-055).
        struct Spaced;
        impl CrlSource for Spaced {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                let mut response = CrlResponse::new();
                for point in request.distribution_points {
                    response = response.with_crl(
                        SourcedCrl::new(b"not a CRL".to_vec()).with_url(format!("{point} ")),
                    );
                }
                Ok(response)
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let cert = signer_with_points("a", 1);
        let mut other = cert.clone();
        other.tbs_certificate.serial_number = x509_cert::serial_number::SerialNumber::from(78u32);
        ask(&mut state, "a", &cert, &mut Spaced).unwrap();
        ask(&mut state, "b", &other, &mut Spaced).unwrap();
        assert!(
            state
                .report
                .failures
                .iter()
                .any(|f| f.certificate_sha256 == "b"
                    && f.code == ErrorCode::InvalidCrl
                    && f.url == point("a", 0)),
            "{:?}",
            state.report.failures
        );
    }
    #[test]
    fn a_failure_beside_an_answer_by_certificate_is_not_about_the_points() {
        // The issuer's full CRL, naming no URL, plus a failure naming none:
        // the points were not used, so they are not failures now (they are
        // held to be reported as not used if the status stays unsettled),
        // and verification runs before anything else is asked.
        struct Source;
        impl CrlSource for Source {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new()
                    .with_crl(SourcedCrl::new(
                        include_bytes!("../../tests/fixtures/good.crl").to_vec(),
                    ))
                    .with_failure(CrlSourceError::new(
                        CrlSourceErrorKind::Failed,
                        "mirror down",
                    )))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "a", &signer_with_points("a", 2), &mut Source).unwrap();
        assert!(state.reverify);
        assert_eq!(
            state.report.failures.len(),
            1,
            "{:?}",
            state.report.failures
        );
        assert!(state.report.failures[0].url.is_none());
        assert!(state.unused_points.iter().any(|(held, _)| held == "a"));
    }
    #[test]
    fn the_request_carries_the_certificate_issuer_and_every_listed_uri() {
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let uris = [
            "https://crl.example.invalid/a.crl".to_string(),
            "ldap://crl.example.invalid/cn=a".to_string(),
            "http://127.0.0.1/a.crl".to_string(),
        ];
        let cert = signer_with_uris(&uris);
        let mut source = Kinds::new(vec![CrlSourceErrorKind::Denied]);
        ask(&mut state, "s", &cert, &mut source).unwrap();
        // No transport rule in the engine: every listed URI, of any scheme,
        // reaches the source, which alone decides what it may request.
        assert_eq!(source.urls, uris);
        use ::der::Encode;
        assert_eq!(
            source.issuers,
            [cert.tbs_certificate.issuer.to_der().unwrap()]
        );
        // One request for the certificate, not one per URI.
        assert_eq!(source.calls, 1);
    }
    #[test]
    fn a_uri_that_is_not_an_absolute_url_is_withheld_with_its_own_reason() {
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Kinds::new(vec![CrlSourceErrorKind::Failed]);
        let uris = ["crl.example.invalid/ca.crl".to_string()];
        ask(&mut state, "a", &signer_with_uris(&uris), &mut source).unwrap();
        // As in OpenSSL (http:// prefix only) and Bouncy Castle (toURL fails
        // on a relative URI), it is never offered to a source.
        assert!(source.urls.is_empty());
        let failure = &state.report.failures[0];
        assert_eq!(failure.code, ErrorCode::CrlFetchDenied);
        assert!(failure.url.is_none());
        assert!(failure.problem.detail.contains("not an absolute URL"));
    }
    #[test]
    fn a_sources_own_url_detail_is_not_reported() {
        let error = CrlSourceError::new(CrlSourceErrorKind::Failed, "failed")
            .with_url("http://user:secret@crl.example.invalid/a.crl")
            .detail("url", "http://user:secret@crl.example.invalid/a.crl")
            .detail("status", 500)
            .into_error();
        assert!(!error.details.contains_key("url"));
        assert_eq!(error.details["status"], 500);
    }
    #[test]
    fn uris_are_deduplicated_per_certificate_and_screened_for_hygiene() {
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Kinds::new(vec![CrlSourceErrorKind::Failed]);
        let spellings = [
            "HTTP://CRL.Example.invalid/a.crl".to_string(),
            "http://crl.example.invalid:80/a.crl".to_string(),
            "http://user:secret@crl.example.invalid/b.crl".to_string(),
            "http://crl.example.invalid/c\u{7}.crl".to_string(),
        ];
        ask(&mut state, "a", &signer_with_uris(&spellings), &mut source).unwrap();
        // Two spellings of one URL are asked once; credentials and control
        // characters never reach the source or the report.
        assert_eq!(source.urls, ["HTTP://CRL.Example.invalid/a.crl"]);
        // A second certificate listing the same URL offers it again: reusing
        // the earlier answer is the source's (CRL-033). Its own failure is
        // recorded for it.
        ask(
            &mut state,
            "b",
            &signer_with_uris(&["http://crl.example.invalid/a.crl".into()]),
            &mut source,
        )
        .unwrap();
        assert_eq!(source.urls.len(), 2);
        let entries: Vec<_> = state
            .report
            .failures
            .iter()
            .map(|f| (f.certificate_sha256.as_str(), f.url.is_some(), f.code))
            .collect();
        assert_eq!(
            entries,
            [
                ("a", false, ErrorCode::CrlFetchDenied),
                ("a", false, ErrorCode::CrlFetchDenied),
                ("a", true, ErrorCode::CrlFetchFailed),
                ("b", true, ErrorCode::CrlFetchFailed),
            ]
        );
        assert!(
            serde_json::to_string(&state.report)
                .unwrap()
                .find("secret")
                .is_none()
        );
    }
    #[test]
    fn an_oversized_body_does_not_count_against_the_bodies_after_it() {
        struct Two;
        impl CrlSource for Two {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new()
                    .with_crl(SourcedCrl::new(vec![0; MAX_CRL_BYTES + 1]))
                    .with_crl(SourcedCrl::new(
                        include_bytes!("../../tests/fixtures/good.crl").to_vec(),
                    )))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        assert!(ask(&mut state, "a", &signer_with_points("a", 1), &mut Two).unwrap());
        // Only the oversized body is rejected; the listed point it passed
        // over is reported separately.
        let resources: Vec<_> = state
            .report
            .failures
            .iter()
            .filter_map(|f| f.details.get("resource"))
            .collect();
        assert_eq!(resources, ["crl_response_bytes"]);
    }
    #[test]
    fn an_oversized_body_naming_its_point_is_its_only_failure() {
        // CRL-046: a body naming the point answers it, so the point is not
        // also recorded as one the source left unanswered. Two rules keep
        // this: the body answers the point, and a point is recorded once.
        struct Named;
        impl CrlSource for Named {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new().with_crl(
                    SourcedCrl::new(vec![0; MAX_CRL_BYTES + 1])
                        .with_url(request.distribution_points[0].clone()),
                ))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        assert!(!ask(&mut state, "a", &signer_with_points("a", 1), &mut Named).unwrap());
        let seen: Vec<_> = state
            .report
            .failures
            .iter()
            .map(|f| (f.code, f.details.get("resource").cloned()))
            .collect();
        assert_eq!(
            seen,
            [(
                ErrorCode::ResourceLimitExceeded,
                Some("crl_response_bytes".into())
            )]
        );
    }
    #[test]
    fn no_listed_point_disappears_from_the_report() {
        // A source that ignores the points, and one whose whole-request
        // error names only one of them: every point is still recorded.
        struct Ignores;
        impl CrlSource for Ignores {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new())
            }
        }
        struct NamesOne;
        impl CrlSource for NamesOne {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Err(CrlSourceError::new(CrlSourceErrorKind::Failed, "down")
                    .with_url(request.distribution_points[0].clone()))
            }
        }
        let store = store();
        let budget = Budget::default();
        for source in [&mut Ignores as &mut dyn CrlSource, &mut NamesOne] {
            let mut state = Retrieval::new(&store, &budget);
            ask(&mut state, "a", &signer_with_points("a", 2), source).unwrap();
            let urls: Vec<_> = state
                .report
                .failures
                .iter()
                .filter_map(|f| f.url.clone())
                .collect();
            assert_eq!(urls.len(), 2, "{urls:?}");
        }
    }
    #[test]
    fn a_point_answered_under_its_normalized_url_is_answered() {
        struct Normalizes;
        impl CrlSource for Normalizes {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                let mut response = CrlResponse::new();
                for point in request.distribution_points {
                    let url = point.replace("crl.example.invalid", "CRL.Example.Invalid");
                    response = response.with_failure(
                        CrlSourceError::new(CrlSourceErrorKind::Failed, "down").with_url(url),
                    );
                }
                Ok(response)
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(
            &mut state,
            "a",
            &signer_with_points("a", 2),
            &mut Normalizes,
        )
        .unwrap();
        // One entry per point: the source's own, not also "returned nothing".
        assert_eq!(
            state.report.failures.len(),
            2,
            "{:?}",
            state.report.failures
        );
        assert!(state.report.failures.iter().all(|f| f.message == "down"));
    }
    #[test]
    fn only_a_real_crl_without_a_url_answers_by_certificate() {
        struct ByIssuer(Vec<usize>);
        impl CrlSource for ByIssuer {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                self.0.push(request.distribution_points.len());
                Ok(CrlResponse::new().with_crl(SourcedCrl::new(b"not a CRL".to_vec())))
            }
        }
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = ByIssuer(Vec::new());
        let cert = signer_with_points("a", 2);
        ask(&mut state, "a", &cert, &mut source).unwrap();
        ask(&mut state, "b", &cert, &mut source).unwrap();
        // The body is not a CRL, so it is no answer by certificate: both
        // certificates report the two points it passed over, and the second
        // certificate of the same issuer is asked with both points too.
        assert_eq!(source.0, [2, 2]);
        for certificate in ["a", "b"] {
            let urls = state
                .report
                .failures
                .iter()
                .filter(|f| f.certificate_sha256 == certificate && f.url.is_some())
                .count();
            assert_eq!(urls, 2, "{certificate}: {:?}", state.report.failures);
        }
        // A real CRL naming no URL is such an answer: no point is a failure.
        struct Answers;
        impl CrlSource for Answers {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new().with_crl(SourcedCrl::new(
                    include_bytes!("../../tests/fixtures/good.crl").to_vec(),
                )))
            }
        }
        let mut state = Retrieval::new(&store, &budget);
        ask(&mut state, "c", &signer_with_points("c", 2), &mut Answers).unwrap();
        // The same CRL as PEM is such an answer too.
        struct Pem;
        impl CrlSource for Pem {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                // CertificateList has no PEM label of its own: wrap the DER.
                let pem = ::der::pem::encode_string(
                    "X509 CRL",
                    ::der::pem::LineEnding::LF,
                    include_bytes!("../../tests/fixtures/good.crl"),
                )
                .unwrap();
                Ok(CrlResponse::new().with_crl(SourcedCrl::new(pem.into_bytes())))
            }
        }
        let mut pem = Retrieval::new(&store, &budget);
        ask(&mut pem, "p", &signer_with_points("p", 2), &mut Pem).unwrap();
        assert!(pem.report.failures.is_empty(), "{:?}", pem.report.failures);
        // A CRL of another issuer is no answer for this certificate: its
        // points are still recorded.
        struct Unrelated;
        impl CrlSource for Unrelated {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Ok(CrlResponse::new().with_crl(SourcedCrl::new(
                    include_bytes!("../../tests/fixtures/path-root.crl").to_vec(),
                )))
            }
        }
        let mut other = Retrieval::new(&store, &budget);
        ask(&mut other, "d", &signer_with_points("d", 2), &mut Unrelated).unwrap();
        assert_eq!(
            other.report.failures.len(),
            2,
            "{:?}",
            other.report.failures
        );
        assert!(
            state.report.failures.is_empty(),
            "{:?}",
            state.report.failures
        );
    }
    #[test]
    fn a_response_with_too_many_entries_is_not_used_and_the_run_goes_on() {
        // Each body and failure becomes a report entry: the engine bounds how
        // many one response may carry, whatever the source does. A response
        // past the bound is not used: nothing in it is loaded or listed,
        // each point it was offered is recorded with the limit, and the run
        // goes on with the evidence it has (LIMIT-T004).
        struct Floods(usize, usize);
        impl CrlSource for Floods {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                let mut response = CrlResponse::new();
                for _ in 0..self.0 {
                    response = response.with_crl(SourcedCrl::new(Vec::new()));
                }
                for _ in 0..self.1 {
                    response = response
                        .with_failure(CrlSourceError::new(CrlSourceErrorKind::Failed, "down"));
                }
                Ok(response)
            }
        }
        let store = store();
        for (bodies, failures, bound) in [
            // Bodies are bound at 64; bodies and failures together at 64
            // plus the two points this request offered.
            (MAX_RESPONSE_ENTRIES + 1, 0, MAX_RESPONSE_ENTRIES),
            (0, MAX_RESPONSE_ENTRIES + 3, MAX_RESPONSE_ENTRIES + 2),
            (MAX_RESPONSE_ENTRIES, 3, MAX_RESPONSE_ENTRIES + 2),
        ] {
            let budget = Budget::default();
            let mut state = Retrieval::new(&store, &budget);
            let cert = signer_with_points("a", 2);
            let added = ask(&mut state, "a", &cert, &mut Floods(bodies, failures)).unwrap();
            assert!(!added);
            assert!(!state.aborted);
            assert!(state.report.artifacts.is_empty());
            assert_eq!(
                state.report.failures.len(),
                2,
                "{:?}",
                state.report.failures
            );
            for failure in &state.report.failures {
                assert_eq!(failure.code, ErrorCode::ResourceLimitExceeded);
                assert!(failure.url.is_some());
                assert_eq!(failure.details["resource"], "crl_response_entries");
                assert_eq!(failure.details["limit"], bound);
                // The reworded message is the detail too (CRL-T060).
                assert_eq!(
                    failure.message,
                    "not used: the CRL source's response carried more entries than allowed"
                );
                assert_eq!(failure.problem.detail, failure.message);
            }
        }
        // At the limit, every entry is taken.
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        ask(
            &mut state,
            "a",
            &signer_with_points("a", 1),
            &mut Floods(MAX_RESPONSE_ENTRIES, 1),
        )
        .unwrap();
        assert_eq!(state.report.artifacts.len(), MAX_RESPONSE_ENTRIES);
    }
    /// CRL-007: under `any` every certificate that waits for the source in a
    /// signature that failed is asked about, once however many signatures name
    /// it, and none that does not wait.
    #[test]
    fn each_certificate_that_waits_is_asked_about_once() {
        let certificate = |der: &[u8]| crate::report::DecodedCertificate::decode(der).unwrap();
        let first = certificate(include_bytes!("../../tests/fixtures/path-root.der"));
        let second = certificate(include_bytes!("../../tests/fixtures/path-other-root.der"));
        let settled = certificate(include_bytes!("../../tests/fixtures/crl-signer-root.der"));
        let failure = |named: Vec<crate::report::DecodedCertificate>| {
            let mut error = VerificationError::new(
                ErrorCode::RevocationUnknown,
                Stage::Revocation,
                "no usable CRL",
            );
            error.ask_about([named, vec![], vec![]]);
            error
        };
        let mut file = failure(vec![]);
        file.signatures = Some(vec![
            Signature::failed(0, None, failure(vec![first.clone(), settled])),
            Signature::failed(1, Some(0), failure(vec![first.clone(), second.clone()])),
        ]);
        let budget = Budget::default();
        budget.trust.own_crls_first();
        assert!(budget.trust.awaits_own_crl(&first));
        assert!(budget.trust.awaits_own_crl(&second));
        let asked: Vec<_> = waiting(&file, &budget)
            .iter()
            .map(|certificate| certificate.sha256().to_owned())
            .collect();
        let sha256 = |certificate: &crate::report::DecodedCertificate| {
            crate::domain::hex(&crate::crypto::Hash::Sha256.digest(certificate.der()))
        };
        assert_eq!(asked, [sha256(&first), sha256(&second)]);
    }

    /// CRL-007: a file of one signature is verified once more for a CRL of
    /// another key, and only where the source did not send the issuer's own,
    /// which takes no more searches than without the other.
    #[test]
    fn a_crl_of_another_key_costs_one_verification_more_at_most() {
        struct Answers(Option<&'static [u8]>);
        impl CrlSource for Answers {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                let crls = self.0.map(|crl| SourcedCrl::new(crl.to_vec()));
                Ok(crls
                    .into_iter()
                    .fold(CrlResponse::new(), CrlResponse::with_crl))
            }
        }
        let file = include_bytes!("../../tests/fixtures/good-crl-signers.exe");
        let own = include_bytes!("../../tests/fixtures/crl-signer-issuer-older.crl");
        let another = include_bytes!("../../tests/fixtures/crl-signer-separate.crl");
        let mut alone = TrustStore::default();
        let root = include_bytes!("../../tests/fixtures/crl-signer-root.der");
        alone.add_roots(root).unwrap();
        let root_crl = include_bytes!("../../tests/fixtures/crl-signer-root.crl");
        alone.add_crl(root_crl).unwrap();
        let mut beside = alone.clone();
        beside.add_crl(another).unwrap();
        for (store, answer, searches) in [
            (&beside, None, 4),
            (&beside, Some(&own[..]), 3),
            (&alone, Some(&own[..]), 3),
            (&alone, Some(&another[..]), 5),
        ] {
            let options = VerifyOptions::trusted(store, 1_800_000_000);
            let budget = Budget::default();
            retrieve(
                file,
                crate::format::detect(file, None),
                &options,
                &mut Answers(answer),
                &budget,
            )
            .unwrap();
            // Verifications of one path search each: with the CRLs held,
            // without revocation, and with what the source sent, if anything.
            // One more also searches for the signer of the other key's CRL.
            assert_eq!(budget.path_searches.used(), searches);
        }
    }

    /// A certificate asked about costs twice its octets of `decoded_bytes`,
    /// once, beside what the verifications charge (LIMIT-002). No result
    /// shows it.
    #[test]
    fn a_certificate_asked_about_is_charged_twice_its_octets() {
        struct Nothing(Vec<usize>);
        impl CrlSource for Nothing {
            fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                self.0.push(request.certificate.len());
                Ok(CrlResponse::new())
            }
        }
        let file = include_bytes!("../../tests/fixtures/good-crl-discovery.exe");
        let store = store();
        let options = VerifyOptions::trusted(&store, 1_800_000_000);
        let budget = Budget::default();
        let mut source = Nothing(Vec::new());
        retrieve(
            file,
            crate::format::detect(file, None),
            &options,
            &mut source,
            &budget,
        )
        .unwrap_err();
        assert!(!source.0.is_empty());
        // The verifications of that run: with revocation, then without.
        let alone = Budget::default();
        let format = crate::format::detect(file, None).unwrap();
        verify_with(file, &options, &store, format, &alone).unwrap_err();
        authenticate(file, &options, &store, format, &alone).unwrap();
        assert_eq!(
            budget.decoded_bytes.used() - alone.decoded_bytes.used(),
            2 * source.0.iter().sum::<usize>()
        );
    }
    /// After an abort the points an earlier certificate's answer left unused
    /// are reported when the result still names that certificate, though the
    /// result is `crl_fetch_aborted` by then. The signer is answered with a
    /// CRL of its issuer for CA certificates alone, which does not settle its
    /// status, and the source stops at the issuer.
    #[test]
    fn an_aborted_run_reports_the_points_an_earlier_answer_left_unused() {
        struct Source(usize);
        impl CrlSource for Source {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                self.0 += 1;
                match self.0 {
                    1 => Ok(CrlResponse::new().with_crl(SourcedCrl::new(
                        include_bytes!("../../tests/fixtures/crl-issuer-idp-match-ca.crl").to_vec(),
                    ))),
                    _ => Err(CrlSourceError::new(CrlSourceErrorKind::Abort, "stopped")),
                }
            }
        }
        let mut store = TrustStore::default();
        store
            .add_roots(include_bytes!("../../tests/fixtures/path-root.der"))
            .unwrap();
        let options = VerifyOptions::trusted(&store, 1_800_000_000);
        let mut source = Source(0);
        let error = verify_with_crl_source(
            include_bytes!("../../tests/fixtures/crl-chain-crl-dp.exe"),
            None,
            &options,
            &mut source,
        )
        .unwrap_err()
        .into_error();
        assert_eq!(source.0, 2);
        assert_eq!(error.code, ErrorCode::CrlFetchAborted, "{error:?}");
        let signer = &error.details["certificates_without_crl"][0]["sha256"];
        let unused: Vec<_> = error.details["crl_retrieval"]["failures"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|failure| failure["certificate_sha256"] == *signer)
            .map(|failure| {
                let message = failure["message"].as_str().unwrap();
                (failure["url"].as_str(), message.starts_with("not used"))
            })
            .collect();
        assert_eq!(unused, [(Some("http://crl.invalid/sec10-a.crl"), true)]);
    }
    /// CRL-008: the rejection of a path whose two issuers of one name cannot
    /// be told apart names no certificate to ask about, so no source is asked.
    #[test]
    fn issuers_that_cannot_be_told_apart_ask_nothing() {
        struct Never;
        impl CrlSource for Never {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                panic!("a source is asked about issuers that cannot be told apart")
            }
        }
        let mut store = TrustStore::default();
        store
            .add_roots(include_bytes!("../../tests/fixtures/path-root.der"))
            .unwrap();
        for crl in [
            include_bytes!("../../tests/fixtures/path-root.crl").as_slice(),
            include_bytes!("../../tests/fixtures/path-rollover.crl").as_slice(),
        ] {
            store.add_crl(crl).unwrap();
        }
        let error = verify_with_crl_source(
            include_bytes!("../../tests/fixtures/good-path-self-issued-rollover.exe"),
            None,
            &VerifyOptions::trusted(&store, 1_800_000_000),
            &mut Never,
        )
        .unwrap_err()
        .into_error();
        assert_eq!(error.code, ErrorCode::CertificateChainInvalid, "{error:?}");
        assert_eq!(error.details["reason"], "ambiguous_issuer_keys");
    }
    #[test]
    fn a_failure_that_names_no_certificate_is_final_for_retrieval() {
        // The verifier's own list, empty: no path passes the path checks. And
        // one that says nothing of any list.
        for (code, listed) in [
            (ErrorCode::RevocationUnknown, true),
            (ErrorCode::CertificateRevoked, false),
        ] {
            let mut failure = error(code, "x");
            assert!(matches!(uncovered(&failure), Uncovered::Final));
            failure.ask_about(Default::default());
            let empty = failure.details.get("certificates_without_crl");
            assert_eq!(empty, listed.then(|| serde_json::json!([])).as_ref());
            assert!(matches!(uncovered(&failure), Uncovered::Final));
        }
    }
    #[test]
    fn an_over_allowance_body_reports_the_cap_it_hit() {
        let numbers = |e: VerificationError| {
            (
                e.details["limit"].as_u64().unwrap(),
                e.details["used"].as_u64().unwrap(),
                e.details["requested"].as_u64().unwrap(),
            )
        };
        let mib = 1024 * 1024;
        // A second 5 MiB body beside a first one, with an 8 MiB allowance.
        let e = body_over_allowance(5 * mib, 5 * mib, 8 * mib).unwrap();
        assert_eq!(numbers(e), (8 * mib as u64, 5 * mib as u64, 5 * mib as u64));
        // A body over the per-CRL size.
        let e = body_over_allowance(MAX_CRL_BYTES + 1, 0, MAX_TOTAL_BYTES).unwrap();
        assert_eq!(
            numbers(e),
            (MAX_CRL_BYTES as u64, 0, MAX_CRL_BYTES as u64 + 1)
        );
        assert!(body_over_allowance(3 * mib, 5 * mib, 8 * mib).is_none());
    }
    #[test]
    fn denied_failed_and_unknown_are_recorded_and_retrieval_goes_on() {
        use CrlSourceErrorKind::*;
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Kinds::new(vec![Denied, Failed, Unknown]);
        assert!(!ask(&mut state, "k", &signer_with_points("k", 3), &mut source).unwrap());
        assert_eq!(source.urls.len(), 3);
        assert!(!state.aborted);
        let seen: Vec<_> = state
            .report
            .failures
            .iter()
            .map(|f| (f.code, f.source_error, f.details["hint"].clone()))
            .collect();
        assert_eq!(
            seen,
            [
                (ErrorCode::CrlFetchDenied, Some(Denied), "test".into()),
                (ErrorCode::CrlFetchFailed, Some(Failed), "test".into()),
                (ErrorCode::CrlFetchFailed, Some(Unknown), "test".into()),
            ]
        );
    }
    #[test]
    fn abort_stops_every_further_request() {
        use CrlSourceErrorKind::*;
        let store = store();
        let budget = Budget::default();
        let mut state = Retrieval::new(&store, &budget);
        let mut source = Kinds::new(vec![Failed, Abort]);
        assert!(!ask(&mut state, "a", &signer_with_points("a", 4), &mut source).unwrap());
        assert!(!ask(&mut state, "b", &signer_with_points("b", 4), &mut source).unwrap());
        assert_eq!(source.urls.len(), 2, "nothing is fetched after Abort");
        assert_eq!(source.calls, 1, "nothing is asked after Abort");
        assert!(state.aborted);
        // a's four points: the failed one, the aborting one, and the two
        // never tried, recorded as such.
        assert_eq!(state.report.failures.len(), 4);
        assert!(
            state.report.failures[1..]
                .iter()
                .all(|f| f.code == ErrorCode::CrlFetchAborted)
        );
        assert_eq!(state.report.failures[1].source_error, Some(Abort));
        assert_eq!(state.report.failures[2].source_error, None);
    }
    #[test]
    fn the_result_tells_an_aborted_source_from_missing_evidence() {
        use CrlSourceErrorKind::*;
        let store = store();
        let options = VerifyOptions::trusted(&store, 1800000000);
        let input = include_bytes!("../../tests/fixtures/good-crl-discovery.exe");
        for (kind, code) in [
            (Denied, ErrorCode::RevocationUnknown),
            (Failed, ErrorCode::RevocationUnknown),
            (Unknown, ErrorCode::RevocationUnknown),
            (Abort, ErrorCode::CrlFetchAborted),
        ] {
            let error = verify_with_crl_source(input, None, &options, &mut Kinds::new(vec![kind]))
                .unwrap_err()
                .into_error();
            assert_eq!(error.code, code, "{kind:?}");
            let failure = &error.details["crl_retrieval"]["failures"][0];
            assert_eq!(failure["source_error"], serde_json::to_value(kind).unwrap());
            assert_eq!(failure["url"], "http://crl.example.invalid/test.crl");
        }
    }
    #[test]
    fn discovery_preserves_uri_and_rejects_malformed_extensions() {
        let pe = crate::parse::Pe::parse(include_bytes!(
            "../../tests/fixtures/good-crl-discovery.exe"
        ))
        .unwrap();
        let sd = crate::parse::SignedData::parse(pe.signature().unwrap()).unwrap();
        let mut cert = sd.certificate_choices()[0].x509().unwrap().clone();
        assert_eq!(
            crl_distribution_points(&cert).unwrap(),
            ["http://crl.example.invalid/test.crl"]
        );
        let ext = cert
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|e| e.extn_id.to_string() == "2.5.29.31")
            .unwrap();
        ext.extn_value = ::der::asn1::OctetString::new([0x30, 0x7f]).unwrap();
        // The public API stops at the first unsupported point, before limits.
        let pe = crate::parse::Pe::parse(include_bytes!(
            "../../tests/fixtures/crl-leaf-crl-dp-mixed.exe"
        ))
        .unwrap();
        let sd = crate::parse::SignedData::parse(pe.signature().unwrap()).unwrap();
        let mixed = sd
            .certificate_choices()
            .iter()
            .map(|c| c.x509().unwrap())
            .find(|c| c.tbs_certificate.serial_number.as_bytes() == [127])
            .unwrap();
        assert_eq!(
            crl_distribution_points(mixed).unwrap_err().code,
            ErrorCode::CrlFetchDenied
        );
        assert_eq!(
            listed_points(mixed, false)
                .unwrap()
                .iter()
                .filter(|p| p.is_ok())
                .count(),
            1
        );
        assert_eq!(
            crl_distribution_points(&cert).unwrap_err().code,
            ErrorCode::InvalidCertificate
        );
    }
    /// PATH-013 (PATH-T071): a point whose name is written twice lists no
    /// point; the second is not dropped.
    #[test]
    fn discovery_rejects_a_point_with_a_repeated_name() {
        let point = |name: u8| [0xa0, 0x05, 0xa0, 0x03, 0x86, 0x01, name];
        let mut cert = signer_with_points("a", 1);
        let mut listed = |points: &[&[u8]]| {
            let ext = cert.tbs_certificate.extensions.iter_mut().flatten();
            let ext = ext
                .into_iter()
                .find(|e| e.extn_id.to_string() == "2.5.29.31");
            let names = points.concat();
            let length = names.len() as u8;
            let value = [&[0x30, length + 2, 0x30, length][..], &names].concat();
            ext.unwrap().extn_value = ::der::asn1::OctetString::new(value).unwrap();
            crl_distribution_points(&cert)
        };
        assert_eq!(listed(&[&point(b'a')]).unwrap(), ["a"]);
        let twice = listed(&[&point(b'a'), &point(b'b')]);
        assert_eq!(twice.unwrap_err().code, ErrorCode::InvalidCertificate);
    }
}
