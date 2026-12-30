//! The default CRL source: bounded public HTTP. The engine has no transport
//! and applies no transport policy; this source owns what to fetch, how often
//! and how much (CRL-039, `docs/crl-retrieval.md`).
use rssig_engine::{
    domain::{CrlSourceErrorKind, ErrorCode, Stage, VerificationError},
    retrieval::{
        CrlRequest, CrlResponse, CrlSource, CrlSourceError, MAX_CRL_BYTES, MAX_RESPONSE_ENTRIES,
        SourcedCrl, fetch_each, limit,
    },
};
use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::mpsc,
    time::{Duration, Instant},
};
use url::{Host, Url};
#[cfg(test)]
std::thread_local! {
    /// Tests only: every DNS lookup of this thread is a resolver that never
    /// answers, for a source the command line makes itself.
    pub(crate) static DNS_HANGS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
/// What a source closed by a DNS timeout reports, on every path.
const CLOSED_AFTER_DNS_TIMEOUT: &str = "CRL source is closed after a DNS timeout";
const DEADLINE_EXCEEDED: &str = "CRL retrieval deadline exceeded";
const DEADLINE: Duration = Duration::from_secs(30);
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Lookups the source abandons in its life, cut short by a verification's
/// deadline, before it closes (CRL-039). Each is a worker thread the OS
/// resolver may keep for as long as it likes, so the count bounds them.
const MAX_ABANDONED_RESOLVERS: usize = 4;
const HEADER_LIMIT: usize = 16 * 1024;
/// Requests to this source per verification: calls to [`CrlSource::crls`]
/// (one per certificate) that fetch a point, counted at the first point
/// fetched, even one the policy then refuses. A call with no point, or whose
/// points are all answered from this verification's memory, is not counted.
/// Once the cap is reached, the first point a call would fetch is answered
/// with an `Abort` with `details.resource` `crl_requests`, which ends
/// retrieval; points answered from memory before it still are. The engine
/// keeps no such total (CRL-039): this source does.
pub const MAX_SOURCE_REQUESTS: usize = 64;
/// Distinct URLs (compared after normalization) per verification that this
/// source is asked to fetch. A URL answered earlier in the verification is
/// answered again without a slot. The engine keeps no such total (CRL-039):
/// this source does, and reports the first one past it as an `Abort` with
/// `details.resource` `crl_source_urls`.
pub const MAX_SOURCE_URLS: usize = 64;
/// Points of one certificate that this source fetches per request: the first
/// ones it reaches that are not answered from this verification's memory
/// (those are answered again, up to the 64 bodies a response may hold,
/// `MAX_RESPONSE_ENTRIES`; the points past those are denied with
/// `crl_response_entries`). The others are
/// reported as `Denied` with `details.resource` `crl_request_points` and
/// `requested` the call's distinct points it reached and would fetch, spend no
/// request and no distinct-URL slot, and so
/// cannot end the verification for the certificates after it (CRL-024: the
/// engine offers every point, and a source decides how many it tries).
pub const MAX_POINTS_PER_REQUEST: usize = 16;
/// Bytes of kept bodies this source returns again per verification (a body
/// answered from memory for a later certificate listing its point, CRL-051).
/// The engine decodes and hashes every body it receives, a repeat
/// too, so with the network bytes ([`MAX_NETWORK_BYTES`]) the CRL bodies it
/// processes per verification stay within 48 MiB. One past this is reported as `Denied` with
/// `details.resource` `crl_replay_bytes` (not tried), the CRL itself having
/// been delivered when it was fetched; the source tells the engine what such a
/// body claims for the request's issuer (`CrlResponse::note_unread_body`), read
/// outside the 48 MiB (CRL-062).
pub const MAX_REPLAY_BYTES: usize = 16 * 1024 * 1024;
/// HTTP requests per verification, redirects included. This source's own
/// fetch policy (CRL-039), reported past it as an `Abort` with
/// `details.resource` `crl_http_requests`.
pub const MAX_HTTP_REQUESTS: usize = 16;
/// Bytes read from the network per verification, headers included. This
/// source's own fetch policy (CRL-039), reported past it as an `Abort` with
/// `details.resource` `crl_network_bytes`. The engine bounds what it retains
/// separately.
pub const MAX_NETWORK_BYTES: usize = 32 * 1024 * 1024;

fn error(code: ErrorCode, message: impl Into<String>) -> VerificationError {
    VerificationError::new(code, Stage::Revocation, message)
}
/// Whether a URL's outcome is kept for the verification whatever a later
/// request's allowance: not an abort, and not a size failure under an
/// allowance smaller than the fixed per-body cap (`crl_response_bytes` with a
/// `limit` below [`MAX_CRL_BYTES`]), which `too_big` keeps with its allowance.
/// A body over the fixed cap itself is kept: it fails every time.
fn cacheable(outcome: &Result<SourcedCrl, CrlSourceError>) -> bool {
    match outcome {
        Ok(_) => true,
        Err(e) => {
            e.kind != CrlSourceErrorKind::Abort
                && !(e.details.get("resource") == Some(&"crl_response_bytes".into())
                    && e.details
                        .get("limit")
                        .and_then(|l| l.as_u64())
                        .is_none_or(|l| l < MAX_CRL_BYTES as u64))
        }
    }
}
/// The size a kept size failure saw: at least what was read plus what was
/// refused, so a request with no more room than that fails the same way.
fn seen_size(e: &CrlSourceError) -> usize {
    let seen = |field: &str| e.details.get(field).and_then(|v| v.as_u64()).unwrap_or(0);
    seen("used").saturating_add(seen("requested")) as usize
}
/// The key a URL's outcome is kept under in one verification: its parsed,
/// normalized form, as the engine compares points, for a URL the policy
/// allows; its own text for one the policy refuses.
fn url_key(raw: &str) -> String {
    // A spelling parsing would shorten or clean (whitespace, control
    // characters, backslashes, or over the length the policy allows) keeps
    // its own text: normalized, it could share a URL the policy allows. Any
    // other spelling, allowed or refused (its scheme, host or port), keeps
    // what makes it refused when normalized, so it is normalized, as the
    // engine compares points.
    if refused_before_parsing(raw) {
        return raw.to_owned();
    }
    Url::parse(raw).map_or_else(|_| raw.to_owned(), |u| u.to_string())
}
/// What `checked_url` refuses before parsing, because parsing would change
/// the string: over 2,048 bytes, whitespace (as the engine's own screening,
/// any Unicode whitespace; `Url::parse` would trim it), control characters
/// or backslashes. `url_key` keys such a spelling by its own text.
fn refused_before_parsing(raw: &str) -> bool {
    raw.len() > 2048
        || raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
}
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(a == 0
                || a == 10
                || a == 127
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192
                    && (b == 168 || (b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99)))
                || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                || (a == 203 && b == 0 && c == 113))
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && (s[1] < 0x200 || s[1] == 0xdb8))
                && s[0] != 0x2002
                && !(s[0] == 0x3fff && s[1] < 0x1000)
        }
    }
}
fn checked_url(raw: &str) -> Result<Url, VerificationError> {
    let denied = || {
        error(
            ErrorCode::CrlFetchDenied,
            "CRL URL must be public HTTP on port 80 without credentials or fragments",
        )
    };
    let not_public = || {
        error(
            ErrorCode::CrlFetchDenied,
            "CRL URL host is not public: a private, reserved or special-use name or address",
        )
    };
    // The string as given must be the URL that is checked.
    if refused_before_parsing(raw) {
        return Err(error(
            ErrorCode::CrlFetchDenied,
            "CRL URL is over 2,048 bytes or has whitespace, control characters or backslashes",
        ));
    }
    let url = Url::parse(raw)
        .map_err(|_| error(ErrorCode::CrlFetchDenied, "CRL URL is not an absolute URL"))?;
    if url.scheme() != "http"
        || url.port_or_known_default() != Some(80)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(denied());
    }
    match url.host().ok_or_else(denied)? {
        Host::Ipv4(ip) if !public_ip(IpAddr::V4(ip)) => return Err(not_public()),
        Host::Ipv6(ip) if !public_ip(IpAddr::V6(ip)) => return Err(not_public()),
        Host::Domain(name)
            if !name.trim_end_matches('.').contains('.')
                // Special-use names (RFC 6761, 6762, 7686, 8375, 9476); then
                // the top-level names RFC 6762 Appendix G reports in private
                // use (ICANN reserved `internal` in 2024) and the conventional
                // `localdomain`, none of which the public root delegates.
                || [
                    "localhost", "local", "internal", "home.arpa", "invalid", "test", "example",
                    "onion", "alt", "intranet", "private", "corp", "home", "lan", "localdomain",
                ]
                    .iter()
                    .any(|reserved| {
                        // Whole labels: `foo.local` is reserved, `foolocal` is not.
                        let name = name.trim_end_matches('.');
                        name == *reserved
                            || name
                                .strip_suffix(reserved)
                                .is_some_and(|rest| rest.ends_with('.'))
                    }) =>
        {
            return Err(not_public());
        }
        _ => {}
    }
    Ok(url)
}

/// One call to [`CrlSource::crls`].
#[derive(Default)]
struct Call {
    /// Whether it is counted in `source_requests`: at its first point fetched.
    counted: bool,
    /// The points it fetched, at most [`MAX_POINTS_PER_REQUEST`].
    fetched: usize,
    /// The distinct points it reached and would fetch (not answered from
    /// memory), reported as `requested`.
    reaching: std::collections::BTreeSet<String>,
    /// The bodies it returned, at most [`MAX_RESPONSE_ENTRIES`].
    bodies: usize,
}

/// Bounded public HTTP transport. HTTPS/LDAP, proxies, cookies, compressed and
/// chunked responses are unsupported. DNS results are checked and pinned to the
/// connection; every redirect is revalidated. No persistent cache is used:
/// each URL's outcome is kept for one verification only, so a point that
/// several certificates list is fetched once and its body or failure is
/// returned for each (the engine reuses no answer itself, CRL-033).
#[derive(Default)]
pub struct HttpCrlSource {
    /// Calls to [`CrlSource::crls`] in this verification that carried a point
    /// not yet answered, bounded by [`MAX_SOURCE_REQUESTS`]; `requests`
    /// counts HTTP requests.
    source_requests: usize,
    /// The current call to [`CrlSource::crls`].
    call: Call,
    /// The distinct URLs (normalized) asked for in this verification,
    /// bounded by [`MAX_SOURCE_URLS`].
    urls: std::collections::BTreeSet<String>,
    /// What each URL (normalized) yielded in this verification: its body,
    /// or the failure it reported. An abort is not kept: after one, the
    /// engine asks nothing more.
    answered: std::collections::BTreeMap<String, Result<SourcedCrl, CrlSourceError>>,
    /// Per URL (normalized), a size failure under a request allowance below
    /// [`MAX_CRL_BYTES`], with that allowance: a request with no more room
    /// gets the same failure, one with more fetches again.
    too_big: std::collections::BTreeMap<String, (usize, CrlSourceError)>,
    /// Bytes of kept bodies returned again in this verification, bounded by
    /// [`MAX_REPLAY_BYTES`].
    replayed: usize,
    requests: usize,
    bytes: usize,
    started: Option<Instant>,
    /// Closed by a DNS timeout for good; kept by `renew`.
    poisoned: bool,
    /// Lookups this source abandoned to the deadline, bounded by
    /// [`MAX_ABANDONED_RESOLVERS`]; kept by `renew`. A count, not the
    /// workers' state, so the source's behavior never depends on whether an
    /// abandoned worker has finished.
    abandoned_resolvers: usize,
    /// This verification's deadline ran out in a lookup it cut short; not
    /// kept by `renew`.
    deadline_spent: bool,
    /// Tests only: the address every name resolves to, so a test can drive
    /// the whole fetch against a local server the address policy refuses.
    #[cfg(test)]
    resolve_to: Option<SocketAddr>,
    /// Tests only: every DNS lookup is a resolver that never answers, so a
    /// test reaches the timeout without a thread or a wait.
    #[cfg(test)]
    dns_hangs: bool,
    /// Tests only: the worker thread cannot be spawned.
    #[cfg(test)]
    spawn_fails: bool,
    /// Tests only: the instant the clock reads, so a test sets how much of
    /// the deadline has passed without waiting for it.
    #[cfg(test)]
    now: Option<Instant>,
}
impl HttpCrlSource {
    pub fn new() -> Self {
        Self::default()
    }
    /// Start a new verification's allowances: requests, bytes and lifetime
    /// are bounded per verification, as in OpenSSL and Bouncy Castle, where
    /// nothing one validation fetched is charged to the next. The engine
    /// calls this through [`CrlSource::begin_verification`]. A DNS timeout
    /// the full wait ran out of still closes the source for good, and so
    /// does the last of [`MAX_ABANDONED_RESOLVERS`] lookups the deadline
    /// cut, so that only a bounded number of unfinished resolver workers can
    /// exist.
    fn renew(&mut self) {
        *self = Self {
            poisoned: self.poisoned,
            abandoned_resolvers: self.abandoned_resolvers,
            #[cfg(test)]
            resolve_to: self.resolve_to,
            #[cfg(test)]
            dns_hangs: self.dns_hangs,
            #[cfg(test)]
            spawn_fails: self.spawn_fails,
            #[cfg(test)]
            now: self.now,
            ..Self::default()
        };
    }
    /// The time since this verification's first fetch.
    fn elapsed(&self) -> Duration {
        let started = self.started.expect("fetch started");
        #[cfg(test)]
        if let Some(now) = self.now {
            return now.saturating_duration_since(started);
        }
        started.elapsed()
    }
    fn remaining(&self) -> Result<Duration, VerificationError> {
        // Both mean this source can do no more work, and say so.
        if self.poisoned {
            return Err(error(ErrorCode::CrlFetchFailed, CLOSED_AFTER_DNS_TIMEOUT)
                .detail("source_spent", true));
        }
        if self.deadline_spent {
            return Err(
                error(ErrorCode::CrlFetchFailed, DEADLINE_EXCEEDED).detail("source_spent", true)
            );
        }
        DEADLINE
            .checked_sub(self.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| {
                error(ErrorCode::CrlFetchFailed, DEADLINE_EXCEEDED).detail("source_spent", true)
            })
    }
    fn resolve(&mut self, url: &Url) -> Result<SocketAddr, VerificationError> {
        #[cfg(test)]
        if let Some(address) = self.resolve_to {
            return Ok(address);
        }
        let host = url
            .host_str()
            .expect("validated URL")
            .trim_matches(['[', ']'])
            .to_string();
        let remaining = self.remaining()?.min(IO_TIMEOUT);
        let addresses = match self.lookup(host, remaining) {
            Lookup::Done(value) => value.map_err(|e| {
                error(
                    ErrorCode::CrlFetchFailed,
                    format!("CRL DNS lookup failed: {e}"),
                )
            })?,
            Lookup::NotStarted(e) => return Err(error(ErrorCode::CrlFetchFailed, e.to_string())),
            Lookup::TimedOut => return Err(self.dns_timed_out(remaining)),
        };
        if addresses.is_empty()
            || addresses.len() > 16
            || addresses.iter().any(|a| !public_ip(a.ip()))
        {
            return Err(error(
                ErrorCode::CrlFetchDenied,
                "CRL DNS results are empty, excessive, or contain a nonpublic address",
            ));
        }
        Ok(addresses[0])
    }
    /// The failure of a lookup abandoned after `waited`, the wait it was
    /// allowed (a worker that ends without an answer counts as abandoned too,
    /// which fails closed). The request
    /// is itself the abort either way. A wait of the whole [`IO_TIMEOUT`]
    /// shows the host's resolver is slow in itself: the source closes for
    /// good. A shorter wait was cut by the verification's remaining
    /// deadline, which that verification then has spent: the source goes on
    /// in the next one, until [`MAX_ABANDONED_RESOLVERS`] workers are left
    /// behind.
    fn dns_timed_out(&mut self, waited: Duration) -> VerificationError {
        self.abandoned_resolvers += 1;
        if waited >= IO_TIMEOUT || self.abandoned_resolvers >= MAX_ABANDONED_RESOLVERS {
            self.poisoned = true;
        } else {
            self.deadline_spent = true;
        }
        dns_timeout()
    }
    /// One OS lookup of `host`, waited for at most `wait`.
    fn lookup(&self, host: String, wait: Duration) -> Lookup {
        #[cfg(test)]
        if self.spawn_fails {
            return Lookup::NotStarted(std::io::Error::other("no thread"));
        }
        #[cfg(test)]
        if self.dns_hangs || DNS_HANGS.get() {
            return Lookup::TimedOut;
        }
        let (tx, rx) = mpsc::sync_channel(1);
        // OS DNS has no cancellable std API: a lookup that outlives its wait
        // is abandoned, still running in its worker.
        let spawned = std::thread::Builder::new()
            .name("rssig-crl-dns".into())
            .spawn(move || {
                let addresses = (host.as_str(), 80)
                    .to_socket_addrs()
                    .map(|v| v.take(17).collect::<Vec<_>>());
                let _ = tx.send(addresses);
            });
        match spawned {
            Err(e) => Lookup::NotStarted(e),
            Ok(_) => rx.recv_timeout(wait).map_or(Lookup::TimedOut, Lookup::Done),
        }
    }
    fn read(
        &mut self,
        stream: &mut TcpStream,
        bytes: &mut [u8],
    ) -> Result<usize, VerificationError> {
        // The budget is exactly spent: one probe, within the time left, tells
        // a body that ends here from one that goes past the cap; the byte
        // limit keeps its precedence over the deadline.
        if self.bytes >= MAX_NETWORK_BYTES {
            let spent = || limit("crl_network_bytes", MAX_NETWORK_BYTES, self.bytes, 1);
            let left = self.remaining().map_err(|_| spent())?;
            stream
                .set_read_timeout(Some(left.min(IO_TIMEOUT)))
                .map_err(io_error)?;
            let mut probe = [0u8; 1];
            return match stream.read(&mut probe).map_err(io_error)? {
                0 => Ok(0),
                _ => Err(spent()),
            };
        }
        stream
            .set_read_timeout(Some(self.remaining()?.min(IO_TIMEOUT)))
            .map_err(io_error)?;
        let cap = bytes.len().min(MAX_NETWORK_BYTES - self.bytes);
        let n = stream.read(&mut bytes[..cap]).map_err(io_error)?;
        self.bytes += n;
        Ok(n)
    }
}
/// What waiting for an OS lookup came to.
enum Lookup {
    Done(std::io::Result<Vec<SocketAddr>>),
    /// The worker could not be spawned: no lookup ran.
    NotStarted(std::io::Error),
    /// The wait ran out; the lookup is left running in its worker.
    TimedOut,
}
fn io_error(e: std::io::Error) -> VerificationError {
    // The marker only classifies (a wait cut by the deadline) and is not
    // reported.
    error(
        ErrorCode::CrlFetchFailed,
        format!("CRL HTTP I/O failed: {e}"),
    )
    .detail("io_error", true)
}

/// What a response head says, refused in [`receive`]'s order: what the
/// status decides first, so a status this source neither reads nor follows
/// is reported as itself whatever else its head holds.
struct Headers {
    status: u16,
    /// The Content-Length, or why it is refused (repeated or not a number).
    length: Result<Option<usize>, &'static str>,
    /// The Location, or why it is refused (repeated or not UTF-8).
    location: Result<Option<String>, &'static str>,
    /// A Transfer-Encoding or Content-Encoding is present.
    encoded: bool,
}
fn headers(bytes: &[u8]) -> Result<Headers, VerificationError> {
    let mut storage = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut storage);
    if !matches!(response.parse(bytes), Ok(httparse::Status::Complete(n)) if n == bytes.len()) {
        return Err(error(
            ErrorCode::CrlFetchFailed,
            "invalid CRL HTTP response headers",
        ));
    }
    let mut length = Ok(None);
    let mut location = Ok(None);
    let mut encoded = false;
    for header in response.headers {
        if header.name.eq_ignore_ascii_case("transfer-encoding")
            || header.name.eq_ignore_ascii_case("content-encoding")
        {
            encoded = true;
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            length = length.and_then(|seen: Option<usize>| {
                let text =
                    std::str::from_utf8(header.value).map_err(|_| "invalid Content-Length")?;
                if seen.is_some() || text.is_empty() || !text.bytes().all(|c| c.is_ascii_digit()) {
                    return Err("duplicate or invalid Content-Length");
                }
                text.parse().map(Some).map_err(|_| "invalid Content-Length")
            });
        }
        if header.name.eq_ignore_ascii_case("location") {
            location = location.and_then(|seen: Option<String>| {
                if seen.is_some() {
                    return Err("duplicate redirect location");
                }
                std::str::from_utf8(header.value)
                    .map(|v| Some(v.to_string()))
                    .map_err(|_| "invalid redirect location")
            });
        }
    }
    Ok(Headers {
        status: response.code.expect("complete response"),
        length,
        location,
        encoded,
    })
}
/// The built-in source's URL policy, for a source of its own that fetches
/// distribution points: `Ok` for a public HTTP URL on port 80 without
/// credentials or fragments and at most 2,048 bytes, `Denied` for anything
/// else (another scheme such as `file:` or `https:`, a literal private,
/// loopback or link-local address, a single-label name, or a name ending in
/// a special-use or private-use label such as `local`, `test`, `corp` or
/// `lan`; CRL-037 in `docs/crl.md` lists them).
///
/// The engine passes a source every listed URI that passes input hygiene
/// and applies no transport policy itself, so a source that fetches by URL
/// must screen them. This checks the URL only: the built-in source also
/// rejects DNS answers that contain nonpublic addresses and re-checks each
/// redirect target, which a source must do in its own client.
pub fn check_public_http_url(url: &str) -> Result<(), CrlSourceError> {
    checked_url(url).map(|_| ()).map_err(|e| {
        CrlSourceError::new(CrlSourceErrorKind::Denied, e.message).with_url(url.to_owned())
    })
}

/// The request whose DNS lookup timed out is itself the abort, not only the
/// requests after it (the source closes for good only in the cases of
/// [`HttpCrlSource::dns_timed_out`]).
fn dns_timeout() -> VerificationError {
    error(ErrorCode::CrlFetchFailed, "CRL DNS deadline exceeded").detail("source_spent", true)
}

/// The kind of a failed request. `Abort` only when this request ran out of
/// the source's own requests, bytes or time: a request that failed for its
/// own reason keeps that reason, even if it was the last the source could
/// make (the next one then aborts, before any work, in `fetch_one_keyed`).
fn source_error_kind(e: &VerificationError) -> CrlSourceErrorKind {
    let ran_out = matches!(
        e.details().get("resource").and_then(|r| r.as_str()),
        Some("crl_http_requests" | "crl_network_bytes")
    ) || e.details().get("source_spent") == Some(&serde_json::Value::Bool(true));
    match e.code {
        _ if ran_out => CrlSourceErrorKind::Abort,
        ErrorCode::CrlFetchDenied => CrlSourceErrorKind::Denied,
        ErrorCode::CrlFetchFailed | ErrorCode::ResourceLimitExceeded => CrlSourceErrorKind::Failed,
        _ => CrlSourceErrorKind::Unknown,
    }
}

impl CrlSource for HttpCrlSource {
    fn begin_verification(&mut self) {
        self.renew();
    }

    /// Requests the certificate's listed distribution points in order (see
    /// [`fetch_each`]). Reports a URL its policy refuses as `Denied`, a
    /// request that did not work as `Failed`, and its own spent request or
    /// byte budget, deadline or DNS timeout as `Abort`: after those this
    /// source can do no more work. Past [`MAX_SOURCE_REQUESTS`], the first
    /// point a call would fetch is the same: an `Abort` with
    /// `details.resource` `crl_requests`. A call counts as one source request when it fetches a
    /// point, even one the policy then refuses before any network work (a
    /// private address); a call whose points were all answered earlier in
    /// the verification counts none, and its answers are the same body or
    /// failure, except a kept body the request has no room for
    /// (`crl_response_bytes`), past the replay allowance (`crl_replay_bytes`)
    /// or past the 64 bodies of one response (`crl_response_entries`).
    /// Separately, a URL refused before any network work costs no
    /// HTTP request; one refused after it (a nonpublic DNS answer, a redirect
    /// to a refused URL, an encoded response) does.
    fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
        // What each point costs is decided as it is reached (`fetch_keyed`
        // and `answer`):
        // a point answered from this verification's memory costs nothing,
        // and only a point that would be fetched counts toward the 16 of this
        // call and, at the first, the request cap. `requested` in a
        // `crl_request_points` failure counts the distinct points of the call
        // with no outcome kept before it. Each point's key is computed once.
        let keys: std::collections::BTreeMap<&str, String> = request
            .distribution_points
            .iter()
            .map(|url| (url.as_str(), url_key(url)))
            .collect();
        self.call = Call::default();
        // Once any allowance of this source is spent, the first point that
        // would be fetched aborts and `fetch_each` stops there, so the points
        // answered from memory are answered first: their known outcome, not
        // "not tried", is what the report shows. In listed order otherwise.
        let reordered;
        let request = if self.spent() {
            let room = request.max_bytes.min(MAX_CRL_BYTES);
            let (known, fresh): (Vec<String>, Vec<String>) = request
                .distribution_points
                .iter()
                .cloned()
                .partition(|url| {
                    let key = &keys[url.as_str()];
                    self.answered.contains_key(key)
                        || self
                            .too_big
                            .get(key)
                            .is_some_and(|(under, e)| room <= *under || room < seen_size(e))
                });
            reordered = known.into_iter().chain(fresh).collect::<Vec<_>>();
            &CrlRequest::new(
                request.certificate,
                request.issuer,
                &reordered,
                request.max_bytes,
            )
        } else {
            request
        };
        let mut response = fetch_each(request, |url, max_bytes| {
            let key = keys.get(url).cloned().unwrap_or_else(|| url_key(url));
            self.fetch_keyed(url, key, max_bytes)
        });
        // A kept body this call did not return (answered with a failure for a
        // limit of this source's, or at a point `fetch_each` never reached after
        // an abort or a spent allowance) is still a body this source read, and
        // may be a CRL of the request's issuer that revokes the certificate: the
        // engine is told what it claims for that issuer, as it reads the body it
        // is handed (CRL-062). Each is read once, from memory.
        let returned: std::collections::BTreeSet<String> = response
            .crls
            .iter()
            .filter_map(|crl| crl.url.as_deref().map(url_key))
            .collect();
        for key in keys.values().collect::<std::collections::BTreeSet<_>>() {
            if !returned.contains(key)
                && let Some(Ok(crl)) = self.answered.get(key)
            {
                response.note_unread_body(request, &crl.bytes);
            }
        }
        // Known only once every point it reaches was reached (`fetch_each`
        // stops at an abort or a spent allowance).
        let requested = self.call.reaching.len();
        for failure in &mut response.failures {
            if failure.details.get("resource") == Some(&"crl_request_points".into()) {
                failure.details.insert("requested".into(), requested.into());
            }
        }
        Ok(response)
    }
}

impl HttpCrlSource {
    /// Whether a point this source would fetch now aborts: an allowance is
    /// spent (requests, distinct URLs, HTTP requests, network bytes or time)
    /// or a DNS timeout closed it.
    fn spent(&self) -> bool {
        self.poisoned
            || self.source_requests >= MAX_SOURCE_REQUESTS
            || self.urls.len() >= MAX_SOURCE_URLS
            || self.requests >= MAX_HTTP_REQUESTS
            || self.bytes >= MAX_NETWORK_BYTES
            || self.started.is_some() && self.remaining().is_err()
    }
    /// [`Self::fetch_keyed`] for a URL whose key is not computed yet.
    #[cfg(test)]
    fn fetch_cached(&mut self, url: &str, max_bytes: usize) -> Result<SourcedCrl, CrlSourceError> {
        self.fetch_keyed(url, url_key(url), max_bytes)
    }
    /// [`Self::fetch_one_keyed`] with this verification's memory of each URL's
    /// outcome, by `key` ([`url_key`]): a repeat returns the same body or
    /// failure, under the spelling it was offered. Not kept: an abort (the
    /// engine asks nothing more after it); a failure about the byte allowance
    /// a request had is kept with that allowance, so a request with more room
    /// than that and than the size seen fetches again, and any other gets the
    /// same failure. A response holds at most `MAX_RESPONSE_ENTRIES` bodies.
    fn fetch_keyed(
        &mut self,
        url: &str,
        key: String,
        max_bytes: usize,
    ) -> Result<SourcedCrl, CrlSourceError> {
        // A response carries no more bodies than the engine accepts
        // (`MAX_RESPONSE_ENTRIES`), however many points are answered from
        // memory: the rest are not tried, so the engine keeps the response.
        // A point whose kept outcome is a failure adds no body. Checked in
        // the order `answer` follows, so the two agree. A point with no kept
        // outcome is one the call would fetch, counted in `requested` even
        // when the body cap stops it.
        let room = max_bytes.min(MAX_CRL_BYTES);
        let kept_failure = match self.answered.get(&key) {
            Some(Ok(crl)) => {
                crl.bytes.len() > room
                    || self.replayed.saturating_add(crl.bytes.len()) > MAX_REPLAY_BYTES
            }
            Some(Err(_)) => true,
            None => self
                .too_big
                .get(&key)
                .is_some_and(|(under, e)| room <= *under || room < seen_size(e)),
        };
        if !kept_failure && !self.answered.contains_key(&key) {
            self.call.reaching.insert(key.clone());
        }
        if self.call.bodies >= MAX_RESPONSE_ENTRIES && !kept_failure {
            return Err(CrlSourceError::new(
                CrlSourceErrorKind::Denied,
                "not tried: the response already holds the most CRL bodies the engine accepts",
            )
            .with_url(url.to_owned())
            .detail("resource", "crl_response_entries")
            .detail("limit", MAX_RESPONSE_ENTRIES));
        }
        let outcome = self.answer(url, key, max_bytes);
        if outcome.is_ok() {
            self.call.bodies += 1;
        }
        outcome
    }
    fn answer(
        &mut self,
        url: &str,
        key: String,
        max_bytes: usize,
    ) -> Result<SourcedCrl, CrlSourceError> {
        if let Some(known) = self.answered.get(&key) {
            // A body over this request's room is refused as a fresh fetch
            // refuses it, without copying it: a replay counts against the
            // allowance like any body (CRL-051).
            let cap = max_bytes.min(MAX_CRL_BYTES);
            if let Ok(crl) = known
                && crl.bytes.len() > cap
            {
                let len = crl.bytes.len();
                return Err(self
                    .classify(limit("crl_response_bytes", cap, 0, len))
                    .with_url(url.to_owned()));
            }
            if let Ok(crl) = known {
                let len = crl.bytes.len();
                if self.replayed.saturating_add(len) > MAX_REPLAY_BYTES {
                    return Err(CrlSourceError::new(
                        CrlSourceErrorKind::Denied,
                        "not tried: the built-in source returns at most 16 MiB of kept \
                         CRL bodies again per verification",
                    )
                    .with_url(url.to_owned())
                    .detail("resource", "crl_replay_bytes")
                    .detail("limit", MAX_REPLAY_BYTES)
                    .detail("used", self.replayed)
                    .detail("requested", len));
                }
                self.replayed += len;
            }
            return match known.clone() {
                Ok(mut crl) => {
                    crl.url = Some(url.to_owned());
                    Ok(crl)
                }
                // A kept size failure reports this request's room, as one
                // kept with its allowance does.
                Err(e) if e.details.get("resource") == Some(&"crl_response_bytes".into()) => {
                    let rebuilt = limit("crl_response_bytes", cap, 0, seen_size(&e));
                    let mut e = CrlSourceError::new(e.kind, rebuilt.message.clone())
                        .with_url(url.to_owned());
                    e.details = rebuilt.details().clone();
                    Err(e)
                }
                Err(e) => Err(e.with_url(url.to_owned())),
            };
        }
        let allowance = max_bytes.min(MAX_CRL_BYTES);
        if let Some((failed_under, e)) = self.too_big.get(&key)
            && (allowance <= *failed_under || allowance < seen_size(e))
        {
            // As this request's room, not the earlier one's.
            let size = seen_size(e);
            let kind = e.kind;
            let rebuilt = limit("crl_response_bytes", allowance, 0, size);
            let mut e = CrlSourceError::new(kind, rebuilt.message.clone()).with_url(url.to_owned());
            e.details = rebuilt.details().clone();
            return Err(e);
        }
        // Only a point that is fetched costs anything: one of the 16 of this
        // call, and at the first, one of the source's requests.
        self.call.reaching.insert(key.clone());
        if self.call.fetched >= MAX_POINTS_PER_REQUEST {
            return Err(CrlSourceError::new(
                CrlSourceErrorKind::Denied,
                "not tried: the built-in source fetches at most 16 points per request \
                 that it has not answered earlier in the verification",
            )
            .with_url(url.to_owned())
            .detail("resource", "crl_request_points")
            .detail("limit", MAX_POINTS_PER_REQUEST)
            .detail("requested", self.call.reaching.len()));
        }
        if !self.call.counted {
            if self.source_requests >= MAX_SOURCE_REQUESTS {
                let e = limit("crl_requests", MAX_SOURCE_REQUESTS, self.source_requests, 1);
                let mut source_error =
                    CrlSourceError::new(CrlSourceErrorKind::Abort, e.message.clone()).with_url(url);
                source_error.details = e.details().clone();
                return Err(source_error);
            }
            self.call.counted = true;
            self.source_requests += 1;
        }
        self.call.fetched += 1;
        let outcome = self.fetch_one_keyed(url, &key, max_bytes);
        if cacheable(&outcome) {
            // A kept outcome replaces an earlier size failure for the URL.
            self.too_big.remove(&key);
            self.answered.insert(key, outcome.clone());
        } else if let Err(e) = &outcome
            && e.kind != CrlSourceErrorKind::Abort
        {
            self.too_big.insert(key, (allowance, e.clone()));
        }
        outcome
    }
    #[cfg(test)]
    fn fetch_one(&mut self, raw: &str, max_bytes: usize) -> Result<SourcedCrl, CrlSourceError> {
        self.fetch_one_keyed(raw, &url_key(raw), max_bytes)
    }
    fn fetch_one_keyed(
        &mut self,
        raw: &str,
        key: &str,
        max_bytes: usize,
    ) -> Result<SourcedCrl, CrlSourceError> {
        // A source closed by a DNS timeout does no work at all, whatever the
        // URL: no request is spent and nothing is called denied.
        if self.poisoned {
            return Err(CrlSourceError::new(
                CrlSourceErrorKind::Abort,
                CLOSED_AFTER_DNS_TIMEOUT,
            ));
        }
        // A URL beyond the distinct-URL cap does no work: the source can do
        // no more, like a spent request cap. One already seen costs nothing.
        if !self.urls.contains(key) {
            if self.urls.len() >= MAX_SOURCE_URLS {
                let e = limit("crl_source_urls", MAX_SOURCE_URLS, self.urls.len(), 1);
                let mut source_error =
                    CrlSourceError::new(CrlSourceErrorKind::Abort, e.message.clone());
                source_error.details = e.details().clone();
                return Err(source_error);
            }
            self.urls.insert(key.to_owned());
        }
        // Whether the source was already spent before this request: then
        // nothing this request reports is about its own URL.
        let spent_before = self.requests >= MAX_HTTP_REQUESTS
            || self.bytes >= MAX_NETWORK_BYTES
            || self.started.is_some() && self.remaining().is_err();
        // A source already spent does no work for this request: no request,
        // DNS lookup or connection.
        if spent_before {
            let e = if self.requests >= MAX_HTTP_REQUESTS {
                limit("crl_http_requests", MAX_HTTP_REQUESTS, self.requests, 1)
            } else if self.bytes >= MAX_NETWORK_BYTES {
                limit("crl_network_bytes", MAX_NETWORK_BYTES, self.bytes, 1)
            } else {
                self.remaining()
                    .err()
                    .unwrap_or_else(|| error(ErrorCode::CrlFetchFailed, "CRL source is spent"))
            };
            let mut source_error =
                CrlSourceError::new(CrlSourceErrorKind::Abort, e.message.clone());
            source_error.details = e.details().clone();
            source_error.details.remove("source_spent");
            return Err(source_error);
        }
        self.fetch_http(raw, max_bytes)
            .map_err(|e| self.classify(e))
    }
    /// The source error a failed request is reported as. An I/O failure
    /// once the deadline has run out is the deadline (each wait is cut to
    /// the time left), so the source is spent: `Abort`.
    fn classify(&self, e: VerificationError) -> CrlSourceError {
        let deadline_passed = self.started.is_some() && self.remaining().is_err();
        let io = e.details().get("io_error") == Some(&serde_json::Value::Bool(true));
        let kind = if deadline_passed && io {
            CrlSourceErrorKind::Abort
        } else {
            source_error_kind(&e)
        };
        let mut source_error = CrlSourceError::new(kind, e.message.clone());
        source_error.details = e.details().clone();
        // The markers only classify; the kind says the same.
        source_error.details.remove("source_spent");
        source_error.details.remove("io_error");
        source_error
    }
    fn fetch_http(&mut self, raw: &str, max_bytes: usize) -> Result<SourcedCrl, VerificationError> {
        // Refused before any work, so this refusal costs no request; later
        // refusals (DNS answer, redirect, response) come after one is spent.
        let mut url = checked_url(raw)?;
        let requested = url.clone();
        self.started.get_or_insert_with(Instant::now);
        let cap = max_bytes.min(MAX_CRL_BYTES);
        if cap == 0 {
            return Err(limit("crl_response_bytes", cap, 0, 1));
        }
        for redirects in 0..=3 {
            if self.requests >= MAX_HTTP_REQUESTS {
                return Err(limit(
                    "crl_http_requests",
                    MAX_HTTP_REQUESTS,
                    self.requests,
                    1,
                ));
            }
            self.requests += 1;
            let address = self.resolve(&url)?;
            let mut stream =
                TcpStream::connect_timeout(&address, self.remaining()?.min(IO_TIMEOUT))
                    .map_err(io_error)?;
            stream
                .set_write_timeout(Some(self.remaining()?.min(IO_TIMEOUT)))
                .map_err(io_error)?;
            let body = match self.exchange(&mut stream, &url, cap)? {
                Response::Body(body) => body,
                Response::Redirect(location) => {
                    if redirects == 3 {
                        return Err(limit("crl_redirects", 3, 3, 1));
                    }
                    let next = url
                        .join(&location)
                        .map_err(|_| error(ErrorCode::CrlFetchDenied, "invalid redirect URL"))?;
                    url = checked_url(next.as_str())?;
                    continue;
                }
            };
            let crl = SourcedCrl::new(body).with_url(raw);
            // Only a redirect changes where the bytes came from.
            return Ok(if url == requested {
                crl
            } else {
                crl.with_final_url(url.to_string())
            });
        }
        unreachable!("redirect bound returns an error")
    }
}

impl HttpCrlSource {
    /// Send the request for `url` on a connected stream and read its
    /// response, within this verification's allowances.
    fn exchange(
        &mut self,
        stream: &mut TcpStream,
        url: &Url,
        cap: usize,
    ) -> Result<Response, VerificationError> {
        stream
            .write_all(request(url).as_bytes())
            .map_err(io_error)?;
        receive(cap, |bytes| self.read(stream, bytes))
    }
}

/// The request for a checked URL. HTTP/1.1, because a CDN may refuse
/// HTTP/1.0 with `426 Upgrade Required` (www.microsoft.com does, CRL-T086);
/// `Connection: close` keeps the body EOF-terminated, and the response
/// framing this source refuses (chunked, content encodings) stays refused
/// whatever version answers.
fn request(url: &Url) -> String {
    let target = format!(
        "{}{}",
        url.path(),
        url.query().map(|q| format!("?{q}")).unwrap_or_default()
    );
    format!(
        "GET {target} HTTP/1.1\r\nHost: {}\r\nAccept: application/pkix-crl, application/octet-stream\r\nConnection: close\r\n\r\n",
        url.host_str().expect("validated host")
    )
}

enum Response {
    Redirect(String),
    Body(Vec<u8>),
}
fn receive(
    cap: usize,
    mut read: impl FnMut(&mut [u8]) -> Result<usize, VerificationError>,
) -> Result<Response, VerificationError> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= HEADER_LIMIT {
            return Err(limit("crl_http_headers", HEADER_LIMIT, head.len(), 1));
        }
        let mut byte = [0];
        if read(&mut byte)? == 0 {
            return Err(error(
                ErrorCode::CrlFetchFailed,
                "truncated CRL HTTP headers",
            ));
        }
        head.push(byte[0]);
    }
    let headers = headers(&head)?;
    // A status this source neither reads nor follows is the failure,
    // whatever else its head holds: an HTTP/1.1 server may chunk or encode
    // an error body (CRL-T086).
    let redirect = [301, 302, 303, 307, 308].contains(&headers.status);
    if headers.status != 200 && !redirect {
        return Err(error(
            ErrorCode::CrlFetchFailed,
            "CRL HTTP response was not successful",
        )
        .detail("http_status", headers.status));
    }
    // Refused for a redirect too, though its body is never read: following
    // one is accepting it, and the owner kept this framing refused
    // (CRL-T086; CRL-T087 asks again). It comes before the other refusals,
    // whatever the header order.
    if headers.encoded {
        return Err(error(
            ErrorCode::CrlFetchDenied,
            "encoded or chunked CRL HTTP responses are unsupported",
        ));
    }
    let failed = |message| error(ErrorCode::CrlFetchFailed, message);
    let length = headers.length.map_err(failed)?;
    let location = headers.location.map_err(failed)?;
    if redirect {
        return Ok(Response::Redirect(
            location.ok_or_else(|| failed("redirect lacks Location"))?,
        ));
    }
    if length.is_some_and(|n| n > cap) {
        return Err(limit("crl_response_bytes", cap, 0, length.unwrap()));
    }
    let mut body = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let remaining = cap - body.len();
        let n = read(&mut buffer[..remaining.min(8191) + 1])?;
        if n == 0 {
            break;
        }
        if n > remaining {
            return Err(limit("crl_response_bytes", cap, body.len(), n));
        }
        body.extend_from_slice(&buffer[..n]);
    }
    if length.is_some_and(|n| n != body.len()) {
        return Err(error(
            ErrorCode::CrlFetchFailed,
            "CRL HTTP body length differs from Content-Length",
        ));
    }
    Ok(Response::Body(body))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn response(bytes: &[u8], cap: usize) -> Result<Response, VerificationError> {
        let mut reader = std::io::Cursor::new(bytes);
        receive(cap, |buf| reader.read(buf).map_err(io_error))
    }
    #[test]
    fn a_refused_url_is_denied_before_any_dns_or_request() {
        // The portable CRL-037 cases run this source offline because it
        // refuses their points before resolving (CRL-T055). Resolving needs
        // the deadline clock (`remaining`), so a clock that never started
        // means no resolver ran.
        for url in [
            "http://crl/test.crl",
            "http://crl.localhost/test.crl",
            "http://crl.local./test.crl",
            "http://crl.corp/test.crl",
            "http://127.0.0.1/test.crl",
            "http://10.0.0.1/test.crl",
            "http://[::1]/test.crl",
            "http://crl.onion/test.crl",
            "http://crl.lan/test.crl",
            "http://crl.localdomain/test.crl",
            "http://169.254.169.254/test.crl",
            "http://[fd00::1]/test.crl",
            "http://crl.example.com:8080/test.crl",
            "http://crl.example.com/test.crl#a",
        ] {
            // The policy first, so a URL it stopped refusing fails here and
            // is never sent.
            assert!(checked_url(url).is_err(), "{url}");
            let mut source = HttpCrlSource::new();
            let denied = source.fetch_one(url, 1024).unwrap_err();
            assert_eq!(denied.kind, CrlSourceErrorKind::Denied, "{url}");
            assert!(source.started.is_none(), "{url}");
            assert_eq!(source.requests, 0, "{url}");
        }
    }
    #[test]
    fn denies_nonpublic_ambiguous_or_unsupported_destinations() {
        for url in [
            "http://127.0.0.1/x",
            "http://2130706433/x",
            "http://0x7f000001/x",
            "http://10.0.0.1/",
            "http://169.254.169.254/",
            "http://[::1]/",
            "http://[::ffff:8.8.8.8]/",
            "http://[2002:0808:0808::]/",
            "http://192.0.2.1/",
            "http://198.18.0.1/",
            "http://224.0.0.1/",
            "https://example.com/",
            "file:///etc/passwd",
            "http://user@example.com/",
            "http://example.com:8080/",
            "http://example.com/#x",
            "http://localhost./",
            "http://foo.local/",
            "http://local/",
            // RFC 6761 special-use names never resolve publicly.
            "http://crl.invalid/x.crl",
            "http://crl.example.invalid/x.crl",
            "http://ca.test/x.crl",
            "http://crl.example/x.crl",
            "http://crl.foo.onion/x.crl",
            "http://crl.ca.alt/x.crl",
            "http://a.com/x\u{3000}.crl",
            // Surrounding spaces: the URL as given is not clean.
            " http://example.com/x.crl",
            "http://example.com/x.crl ",
            // A trailing dot is the same name: still one label.
            "http://intranet./x.crl",
            "http://printer./",
            "http://a.b.internal./",
            "http://x.home.arpa/",
            // Private-use suffixes (RFC 6762 Appendix G) and `localdomain`.
            "http://crl.corp/x.crl",
            "http://ca.example.lan/x.crl",
            "http://pki.home./x.crl",
            "http://crl.intranet/x.crl",
            "http://crl.private/x.crl",
            "http://ca.localdomain/x.crl",
            "http://localhost.localdomain/",
            "http://example.com/\r\nx",
        ] {
            assert!(checked_url(url).is_err(), "{url}");
        }
        // Each reason has its own message.
        let message = |url: &str| checked_url(url).unwrap_err().message;
        assert!(message("http://ca.test/x.crl").contains("not public"));
        for url in [
            "http://crl.corp/x.crl",
            "http://ca.example.lan/x.crl",
            "http://pki.home./x.crl",
            "http://crl.intranet/x.crl",
            "http://crl.private/x.crl",
            "http://ca.localdomain/x.crl",
        ] {
            assert!(message(url).contains("not public"), "{url}");
        }
        assert!(message("http://10.0.0.1/x.crl").contains("not public"));
        assert!(message(" http://example.com/x").contains("whitespace"));
        assert!(message("https://example.com/x").contains("port 80"));
        assert!(message("crl.example.com/x.crl").contains("absolute"));
        for url in [
            "http://example.com/test.crl",
            "http://8.8.8.8/x",
            "http://[2001:4860:4860::8888]/x",
            // A reserved name is matched as a whole label, not a suffix.
            "http://crl.foolocal/x",
            "http://pki.theinternal/x",
            "http://crl.notlocalhost/x",
            "http://crl.mycorp/x",
            "http://pki.plan/x",
            "http://crl.corp.example.com/x",
        ] {
            assert!(checked_url(url).is_ok(), "{url}");
        }
    }
    #[test]
    fn bounded_response_framing_requires_exact_supported_body() {
        // The same framing rules hold whichever version answers: an HTTP/1.1
        // response (what this source asks for, CRL-T086) still needs an
        // identity, EOF-terminated body.
        for version in ["HTTP/1.0", "HTTP/1.1"] {
            for head in [
                "200 OK\r\nContent-Length: 3\r\n\r\nabc",
                "200 OK\r\n\r\nabc",
            ] {
                let bytes = format!("{version} {head}");
                let bytes = bytes.as_bytes();
                assert!(
                    matches!(response(bytes, 3).unwrap(), Response::Body(b) if b == b"abc"),
                    "{version} {head}"
                );
                assert_eq!(
                    response(bytes, 2).err().unwrap().code,
                    ErrorCode::ResourceLimitExceeded
                );
            }
            for (head, code) in [
                (
                    "200 OK\r\nContent-Length: 4\r\n\r\nabc",
                    ErrorCode::CrlFetchFailed,
                ),
                (
                    "200 OK\r\nContent-Length: 2\r\n\r\nabc",
                    ErrorCode::CrlFetchFailed,
                ),
                (
                    "200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc",
                    ErrorCode::CrlFetchFailed,
                ),
                (
                    "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
                    ErrorCode::CrlFetchDenied,
                ),
                (
                    "200 OK\r\nContent-Encoding: gzip\r\n\r\nabc",
                    ErrorCode::CrlFetchDenied,
                ),
                ("404 Missing\r\n\r\nabc", ErrorCode::CrlFetchFailed),
                ("426 Upgrade Required\r\n\r\n", ErrorCode::CrlFetchFailed),
                ("200 OK\r\n", ErrorCode::CrlFetchFailed),
            ] {
                let bytes = format!("{version} {head}");
                let refused = response(bytes.as_bytes(), 10).err();
                assert_eq!(refused.map(|e| e.code), Some(code), "{version} {head}");
            }
        }
    }
    #[test]
    fn a_refused_status_is_reported_as_itself_whatever_its_framing() {
        // An HTTP/1.1 server may chunk or encode an error body this source
        // never reads: the status is the failure (CRL-T086).
        for version in ["HTTP/1.0", "HTTP/1.1"] {
            for (head, status) in [
                (
                    "404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                    404,
                ),
                (
                    "503 Service Unavailable\r\nContent-Encoding: gzip\r\n\r\n",
                    503,
                ),
                // Its other framing is not read either.
                (
                    "503 Service Unavailable\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
                    503,
                ),
                ("404 Not Found\r\nContent-Length: x\r\n\r\n", 404),
                ("404 Not Found\r\nLocation: /a\r\nLocation: /b\r\n\r\n", 404),
            ] {
                let bytes = format!("{version} {head}");
                let failed = response(bytes.as_bytes(), 10).err().unwrap();
                assert_eq!(failed.code, ErrorCode::CrlFetchFailed, "{bytes}");
                assert_eq!(failed.details()["http_status"], status, "{bytes}");
            }
            // A head that is cut short, over the limits or does not parse
            // fails before its status is judged: no `http_status`.
            let fields = "X-A: b\r\n".repeat(65);
            let big = format!("X-A: {}\r\n", "b".repeat(HEADER_LIMIT));
            for (head, code) in [
                ("404 Not Found\r\n", ErrorCode::CrlFetchFailed),
                (
                    &*format!("404 Not Found\r\n{fields}\r\n"),
                    ErrorCode::CrlFetchFailed,
                ),
                (
                    &*format!("404 Not Found\r\n{big}\r\n"),
                    ErrorCode::ResourceLimitExceeded,
                ),
                (
                    "404 Not Found\r\nX-A : b\r\n\r\n",
                    ErrorCode::CrlFetchFailed,
                ),
            ] {
                let bytes = format!("{version} {head}");
                let failed = response(bytes.as_bytes(), 10).err().unwrap();
                assert_eq!(failed.code, code, "{version} {head:?}");
                assert!(
                    !failed.details().contains_key("http_status"),
                    "{version} {head:?}"
                );
            }
            // 64 fields still parse, so the status is judged.
            let at_cap = format!("{version} 404 Not Found\r\n{}\r\n", "X-A: b\r\n".repeat(64));
            let failed = response(at_cap.as_bytes(), 10).err().unwrap();
            assert_eq!(failed.details()["http_status"], 404);
            // A redirect with that framing is still refused, not followed:
            // following it would accept a response refused before CRL-T086
            // (CRL-T087 asks the owner).
            for coding in ["Transfer-Encoding: chunked", "Content-Encoding: gzip"] {
                let bytes = format!(
                    "{version} 301 Moved Permanently\r\nLocation: http://a.com/x\r\n{coding}\r\n\r\n"
                );
                let refused = response(bytes.as_bytes(), 10).err().unwrap();
                assert_eq!(refused.code, ErrorCode::CrlFetchDenied, "{bytes}");
            }
            // On a 200 or a redirect, the framing refusal comes before any
            // Content-Length or Location failure, whatever the header order,
            // as the first refusal of a response this source would use.
            for head in [
                "200 OK\r\nContent-Length: x\r\nTransfer-Encoding: chunked\r\n\r\n",
                "200 OK\r\nLocation: /a\r\nLocation: /b\r\nContent-Encoding: gzip\r\n\r\n",
                "302 Found\r\nTransfer-Encoding: chunked\r\n\r\n",
                "302 Found\r\nContent-Length: 1\r\nContent-Length: 1\r\nLocation: /a\r\nContent-Encoding: gzip\r\n\r\n",
            ] {
                let bytes = format!("{version} {head}");
                let refused = response(bytes.as_bytes(), 10).err().unwrap();
                assert_eq!(refused.code, ErrorCode::CrlFetchDenied, "{bytes}");
            }
            // Without that framing, they fail as before.
            for (head, message) in [
                (
                    "200 OK\r\nContent-Length: x\r\n\r\n",
                    "duplicate or invalid Content-Length",
                ),
                (
                    "200 OK\r\nLocation: /a\r\nLocation: /b\r\n\r\n",
                    "duplicate redirect location",
                ),
                (
                    "302 Found\r\nContent-Length: 1\r\nContent-Length: 1\r\nLocation: /a\r\n\r\n",
                    "duplicate or invalid Content-Length",
                ),
                ("302 Found\r\n\r\n", "redirect lacks Location"),
            ] {
                let bytes = format!("{version} {head}");
                let failed = response(bytes.as_bytes(), 10).err().unwrap();
                assert_eq!(failed.code, ErrorCode::CrlFetchFailed, "{bytes}");
                assert_eq!(failed.message, message, "{bytes}");
            }
        }
    }
    #[test]
    fn the_request_is_http_1_1_with_host_accept_and_connection_close() {
        // Exact bytes: an HTTP/1.1 request line, then Host, Accept and
        // Connection: close, nothing else (CRL-T086).
        let url = Url::parse("http://crl.example.com/pki/ca%20name(1).crl?a=b").unwrap();
        assert_eq!(
            request(&url),
            "GET /pki/ca%20name(1).crl?a=b HTTP/1.1\r\n\
             Host: crl.example.com\r\n\
             Accept: application/pkix-crl, application/octet-stream\r\n\
             Connection: close\r\n\
             \r\n"
        );
    }
    #[test]
    fn a_server_that_refuses_http_1_0_with_426_still_serves_the_crl() {
        // A local stand-in for a CDN such as www.microsoft.com, which answers
        // an HTTP/1.0 request `426 Upgrade Required` and an HTTP/1.1 one with
        // the CRL, Content-Length framed (CRL-T086). The whole fetch runs,
        // URL policy, request, response and byte accounting, with only the
        // DNS answer replaced: the address policy refuses loopback.
        use std::io::{BufRead, BufReader};
        let crl = include_bytes!("../tests/fixtures/bad-crl-not-yet-valid.crl");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(stream);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                if reader.read_line(&mut head).unwrap() == 0 {
                    break;
                }
            }
            let mut stream = reader.into_inner();
            if head.starts_with("GET /ca.crl HTTP/1.1\r\n") {
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                    crl.len()
                )
                .unwrap();
                stream.write_all(crl).unwrap();
            } else {
                stream
                    .write_all(b"HTTP/1.1 426 Upgrade Required\r\nUpgrade: HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
                    .unwrap();
            }
            head
        });
        let url = "http://crl.example.com/ca.crl";
        let mut source = HttpCrlSource {
            resolve_to: Some(address),
            ..HttpCrlSource::new()
        };
        // As the engine starts a verification: the seam must survive it, or
        // the fetch would resolve the name for real.
        CrlSource::begin_verification(&mut source);
        assert_eq!(source.resolve_to, Some(address));
        // Checked before joining: a fetch that never connects fails here
        // instead of leaving the server waiting to accept.
        match source.fetch_one(url, MAX_CRL_BYTES) {
            Ok(fetched) => {
                assert_eq!(fetched.bytes, crl);
                assert_eq!(fetched.url.as_deref(), Some(url));
                assert_eq!(fetched.final_url, None);
            }
            Err(e) => panic!("{}: {:?}", e.message, e.details),
        }
        assert_eq!(source.requests, 1);
        let head = server.join().unwrap();
        assert_eq!(head, request(&Url::parse(url).unwrap()));
    }
    #[test]
    fn an_interim_1xx_response_is_still_the_status_that_fails() {
        // An HTTP/1.1 server may send 1xx responses before the final one
        // (RFC 9110 section 15.2); none comes to an HTTP/1.0 request. Reading
        // past them would accept a response refused today, so it waits for
        // the owner (CRL-T087): until then the first head's status decides.
        for (bytes, status) in [
            (
                b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"
                    .as_slice(),
                103,
            ),
            (
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\nabc",
                100,
            ),
            (b"HTTP/1.1 101 Switching Protocols\r\n\r\nabc", 101),
        ] {
            let failed = response(bytes, 10).err().unwrap();
            assert_eq!(failed.code, ErrorCode::CrlFetchFailed);
            assert_eq!(failed.details()["http_status"], status);
        }
    }
    #[test]
    fn redirects_are_exposed_for_revalidation_and_headers_are_bounded() {
        let Response::Redirect(location) = response(
            b"HTTP/1.0 302 Found\r\nLocation: http://127.0.0.1/x\r\n\r\n",
            10,
        )
        .unwrap() else {
            panic!("expected redirect")
        };
        assert_eq!(
            checked_url(&location).unwrap_err().code,
            ErrorCode::CrlFetchDenied
        );
        let huge = format!("HTTP/1.0 200 OK\r\nX-Test: {}", "a".repeat(HEADER_LIMIT));
        assert_eq!(
            response(huge.as_bytes(), 10).err().unwrap().details()["resource"],
            "crl_http_headers"
        );
    }
    #[test]
    fn the_public_url_policy_is_available_to_other_sources() {
        assert!(check_public_http_url("http://crl.example.com/a.crl").is_ok());
        for url in [
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
            "https://crl.example.com/a.crl",
            "http://localhost/a.crl",
            "http://10.0.0.1/a.crl",
            // Private-use names are refused before resolving (CRL-037).
            "http://crl.corp/a.crl",
            "http://ca.localdomain/a.crl",
        ] {
            let denied = check_public_http_url(url).unwrap_err();
            assert_eq!(denied.kind, CrlSourceErrorKind::Denied, "{url}");
            assert_eq!(denied.url.as_deref(), Some(url));
        }
    }
    #[test]
    fn the_last_request_keeps_its_own_failure() {
        // The 16th request returns 404: the source is now spent, but that
        // URL failed for its own reason. Only the next request aborts.
        let not_found = error(ErrorCode::CrlFetchFailed, "HTTP 404");
        assert_eq!(source_error_kind(&not_found), CrlSourceErrorKind::Failed);
        let refused = error(ErrorCode::CrlFetchDenied, "redirect refused");
        assert_eq!(source_error_kind(&refused), CrlSourceErrorKind::Denied);
        // Ran out during the request: abort.
        let deadline = HttpCrlSource {
            started: Some(Instant::now() - DEADLINE),
            ..HttpCrlSource::new()
        }
        .remaining()
        .unwrap_err();
        assert_eq!(source_error_kind(&deadline), CrlSourceErrorKind::Abort);
        // The request whose DNS lookup times out is itself the abort.
        assert_eq!(source_error_kind(&dns_timeout()), CrlSourceErrorKind::Abort);
        let budget = limit("crl_http_requests", MAX_HTTP_REQUESTS, MAX_HTTP_REQUESTS, 1);
        assert_eq!(source_error_kind(&budget), CrlSourceErrorKind::Abort);
        // An I/O error once the deadline has run out is the deadline: the
        // wait was cut to the time left.
        let mut source = HttpCrlSource {
            started: Some(Instant::now() - DEADLINE),
            ..HttpCrlSource::new()
        };
        let timed_out = io_error(std::io::Error::from(std::io::ErrorKind::TimedOut));
        assert_eq!(source.classify(timed_out).kind, CrlSourceErrorKind::Abort);
        // A request that completed and failed for its own reason (an HTTP
        // status) keeps that reason, even past the deadline.
        source.started = Some(Instant::now() - DEADLINE);
        let status = error(ErrorCode::CrlFetchFailed, "CRL HTTP status 404");
        assert_eq!(source.classify(status).kind, CrlSourceErrorKind::Failed);
        // The I/O marker is not part of the reported failure.
        let timed_out = io_error(std::io::Error::from(std::io::ErrorKind::TimedOut));
        assert!(!source.classify(timed_out).details.contains_key("io_error"));
        // With time left, an I/O failure is the request's own.
        source.started = Some(Instant::now());
        let timed_out = io_error(std::io::Error::from(std::io::ErrorKind::TimedOut));
        assert_eq!(source.classify(timed_out).kind, CrlSourceErrorKind::Failed);
    }
    #[test]
    fn the_built_in_source_aborts_after_its_request_cap_until_a_new_verification() {
        let mut source = HttpCrlSource::new();
        // URLs the policy refuses before any network work: no HTTP request
        // is spent, but every call carrying a new point counts as a source
        // request.
        let point = |i: usize| vec![format!("http://127.0.0.1/{i}.crl")];
        for i in 0..MAX_SOURCE_REQUESTS {
            let points = point(i);
            assert!(
                source
                    .crls(&CrlRequest::new(&[], &[], &points, 1024))
                    .is_ok()
            );
        }
        // The cap is reached when a point would be fetched: that point is
        // answered with the abort, so retrieval stops there.
        let points = point(MAX_SOURCE_REQUESTS);
        let request = CrlRequest::new(&[], &[], &points, 1024);
        let abort = |source: &mut HttpCrlSource| {
            let response = source.crls(&request).unwrap();
            assert_eq!(response.failures.len(), 1);
            response.failures[0].clone()
        };
        let e = abort(&mut source);
        assert_eq!(e.kind, CrlSourceErrorKind::Abort);
        assert_eq!(e.url.as_deref(), Some(points[0].as_str()));
        assert_eq!(e.details["resource"], "crl_requests");
        assert_eq!(e.details["limit"], MAX_SOURCE_REQUESTS);
        assert_eq!(e.details["used"], MAX_SOURCE_REQUESTS);
        assert_eq!(e.details["requested"], 1);
        // Still spent for every later request of the verification.
        assert_eq!(abort(&mut source).kind, CrlSourceErrorKind::Abort);
        // A point with a known outcome listed after a new one is still
        // answered with it, before the abort.
        let mixed = vec![points[0].clone(), point(0)[0].clone()];
        let response = source
            .crls(&CrlRequest::new(&[], &[], &mixed, 1024))
            .unwrap();
        let kinds: Vec<_> = response.failures.iter().map(|f| f.kind).collect();
        assert_eq!(
            kinds,
            [CrlSourceErrorKind::Denied, CrlSourceErrorKind::Abort]
        );
        // So it is once a DNS timeout closed the source.
        let mut closed = HttpCrlSource {
            poisoned: true,
            ..HttpCrlSource::new()
        };
        closed.answered.insert(
            url_key(&point(0)[0]),
            Err(CrlSourceError::new(CrlSourceErrorKind::Denied, "kept")),
        );
        let response = closed
            .crls(&CrlRequest::new(&[], &[], &mixed, 1024))
            .unwrap();
        let kinds: Vec<_> = response.failures.iter().map(|f| f.kind).collect();
        assert_eq!(
            kinds,
            [CrlSourceErrorKind::Denied, CrlSourceErrorKind::Abort]
        );
        // A point answered before is still answered, at no cost.
        let known = point(0);
        let response = source
            .crls(&CrlRequest::new(&[], &[], &known, 1024))
            .unwrap();
        assert_eq!(response.failures[0].kind, CrlSourceErrorKind::Denied);
        // The cap is per verification, as every allowance of this source.
        CrlSource::begin_verification(&mut source);
        let response = source.crls(&request).unwrap();
        assert_eq!(response.failures[0].kind, CrlSourceErrorKind::Denied);
    }
    #[test]
    fn a_call_with_nothing_new_to_fetch_is_not_charged_and_repeats_the_earlier_answer() {
        // CRL-T041: the engine asks about every certificate with every point,
        // so a call with no point, or with only points answered earlier in
        // the verification, does no network work and costs no request.
        let mut source = HttpCrlSource::new();
        let points = vec!["http://127.0.0.1/x.crl".to_string()];
        let first = source
            .crls(&CrlRequest::new(&[], &[], &points, 1024))
            .unwrap();
        assert_eq!(source.source_requests, 1);
        assert_eq!(first.failures.len(), 1);
        assert_eq!(first.failures[0].kind, CrlSourceErrorKind::Denied);
        // Many more certificates listing the same point, or listing none:
        // the cap is never reached. (A refused URL is kept under its own
        // spelling; normalization of an allowed one is tested with
        // `a_cached_body_is_returned_under_the_spelling_offered_and_a_duplicate_goes_with_its_first`.)
        let spelled = points.clone();
        for _ in 0..=MAX_SOURCE_REQUESTS {
            let again = source
                .crls(&CrlRequest::new(&[], &[], &spelled, 1024))
                .unwrap();
            assert_eq!(again.failures.len(), 1);
            assert_eq!(again.failures[0].kind, CrlSourceErrorKind::Denied);
            assert_eq!(again.failures[0].message, first.failures[0].message);
            // Reported under the spelling this request offered.
            assert_eq!(again.failures[0].url.as_deref(), Some(spelled[0].as_str()));
            let none = source.crls(&CrlRequest::new(&[], &[], &[], 1024)).unwrap();
            assert!(none.crls.is_empty() && none.failures.is_empty());
        }
        assert_eq!(source.source_requests, 1);
        assert_eq!(source.urls.len(), 1);
        assert_eq!(source.requests, 0);
        // A known point beside a new one: the call is charged once, and the
        // known one does not count toward the per-request limit.
        let mut mixed = vec!["http://127.0.0.1/x.crl".to_string()];
        mixed.extend((0..MAX_POINTS_PER_REQUEST).map(|i| format!("http://127.0.0.1/m-{i}.crl")));
        let response = source
            .crls(&CrlRequest::new(&[], &[], &mixed, 1024))
            .unwrap();
        assert_eq!(source.source_requests, 2);
        assert!(
            response
                .failures
                .iter()
                .all(|f| f.details.get("resource") != Some(&"crl_request_points".into()))
        );
        // A new verification forgets every answer.
        CrlSource::begin_verification(&mut source);
        assert!(source.answered.is_empty());
    }
    #[test]
    fn a_failure_about_the_request_allowance_is_not_kept_for_a_later_request() {
        // A point that failed for lack of allowance (`crl_response_bytes`) may
        // fit a later request with more, so it is fetched again; a failure of
        // its own (a refused URL) is kept. No network: an allowance of 0
        // fails before any request.
        let mut source = HttpCrlSource::new();
        let e = source
            .fetch_cached("http://crl.example.com/x.crl", 0)
            .unwrap_err();
        assert_eq!(e.details["resource"], "crl_response_bytes");
        assert!(source.answered.is_empty());
        assert_eq!(source.requests, 0);
        let denied = source
            .fetch_cached("http://127.0.0.1/x.crl", 1024)
            .unwrap_err();
        assert_eq!(denied.kind, CrlSourceErrorKind::Denied);
        assert_eq!(source.answered.len(), 1);
        // Over the fixed per-body cap it fails every time, so it is kept;
        // under a smaller allowance it is not.
        let size = |cap: usize| {
            let e = limit("crl_response_bytes", cap, 0, cap + 1);
            let mut error = CrlSourceError::new(CrlSourceErrorKind::Failed, e.message.clone());
            error.details = e.details().clone();
            Err(error)
        };
        assert!(cacheable(&size(MAX_CRL_BYTES)));
        assert!(!cacheable(&size(MAX_CRL_BYTES - 1)));
        assert!(!cacheable(&size(0)));
        // The allowance failure is kept with its allowance: a request with
        // no more room gets it again without a request.
        let mut source = HttpCrlSource::new();
        let url = "http://crl.example.com/y.crl";
        let first = source.fetch_cached(url, 0).unwrap_err();
        assert_eq!(source.too_big.len(), 1);
        let again = source.fetch_cached(url, 0).unwrap_err();
        assert_eq!(again.details, first.details);
        assert_eq!(source.requests, 0);
    }
    #[test]
    fn points_left_after_an_abort_are_left_for_the_engine_to_record_as_not_tried() {
        let mut source = HttpCrlSource {
            poisoned: true,
            ..HttpCrlSource::new()
        };
        let points: Vec<String> = (0..MAX_POINTS_PER_REQUEST + 4)
            .map(|i| format!("http://crl.example.com/p-{i}.crl"))
            .collect();
        let response = source
            .crls(&CrlRequest::new(&[], &[], &points, 1024))
            .unwrap();
        assert_eq!(response.failures.len(), 1);
        assert_eq!(response.failures[0].kind, CrlSourceErrorKind::Abort);
    }
    #[test]
    fn a_cached_body_is_returned_under_the_spelling_offered_and_a_duplicate_goes_with_its_first() {
        let mut source = HttpCrlSource::new();
        let url = "http://crl.example.com/x.crl";
        source
            .answered
            .insert(url_key(url), Ok(SourcedCrl::new(vec![0; 10]).with_url(url)));
        let spelled = "HTTP://CRL.Example.com/x.crl";
        let again = source.fetch_cached(spelled, 10).unwrap();
        assert_eq!(again.bytes.len(), 10);
        assert_eq!(again.url.as_deref(), Some(spelled));
        // Offered twice in one call, a URL counts once toward the point limit.
        let points = vec![url.to_string(); MAX_POINTS_PER_REQUEST + 1];
        let response = source
            .crls(&CrlRequest::new(&[], &[], &points, 1024))
            .unwrap();
        assert!(
            response
                .failures
                .iter()
                .all(|f| f.details.get("resource") != Some(&"crl_request_points".into()))
        );
        // A repeat of a point left by the limit is left with it, not fetched.
        let mut source = HttpCrlSource::new();
        let mut points: Vec<String> = (0..=MAX_POINTS_PER_REQUEST)
            .map(|i| format!("http://127.0.0.1/p-{i}.crl"))
            .collect();
        points.push(points[MAX_POINTS_PER_REQUEST].clone());
        let response = source
            .crls(&CrlRequest::new(&[], &[], &points, 1024))
            .unwrap();
        let left: Vec<_> = response
            .failures
            .iter()
            .filter(|f| f.details.get("resource") == Some(&"crl_request_points".into()))
            .collect();
        assert_eq!(left.len(), 2);
        assert_eq!(source.urls.len(), MAX_POINTS_PER_REQUEST);
    }
    #[test]
    fn replays_are_bounded_per_verification() {
        let mut source = HttpCrlSource::new();
        let url = "http://crl.example.com/big.crl";
        source
            .answered
            .insert(url_key(url), Ok(SourcedCrl::new(vec![0; 8]).with_url(url)));
        source.replayed = MAX_REPLAY_BYTES - 8;
        assert!(source.fetch_cached(url, 1024).is_ok());
        let e = source.fetch_cached(url, 1024).unwrap_err();
        assert_eq!(e.kind, CrlSourceErrorKind::Denied);
        assert_eq!(e.details["resource"], "crl_replay_bytes");
        // Past the body cap too, the replay allowance is the reason given.
        source.call.bodies = MAX_RESPONSE_ENTRIES;
        let e = source.fetch_cached(url, 1024).unwrap_err();
        assert_eq!(e.details["resource"], "crl_replay_bytes");
        source.call = Call::default();
        // A new verification starts the allowance afresh.
        CrlSource::begin_verification(&mut source);
        assert_eq!(source.replayed, 0);
        // A size failure kept at the full per-body cap reports the room of
        // the request it answers.
        let e = limit("crl_response_bytes", MAX_CRL_BYTES, 0, MAX_CRL_BYTES + 1);
        let mut error = CrlSourceError::new(CrlSourceErrorKind::Failed, e.message.clone());
        error.details = e.details().clone();
        source.answered.insert(url_key(url), Err(error));
        let again = source.fetch_cached(url, 1024).unwrap_err();
        assert_eq!(again.details["limit"], 1024);
        assert_eq!(again.details["requested"], MAX_CRL_BYTES + 1);
    }
    #[test]
    fn a_kept_body_replaces_an_earlier_size_failure_for_the_body_cap() {
        // A URL that once failed for its size and later answered with a body:
        // the body cap treats it as a body, as `answer` returns one.
        let mut source = HttpCrlSource::new();
        let url = "http://crl.example.com/w.crl";
        let e = limit("crl_response_bytes", 100, 0, 150);
        let mut error = CrlSourceError::new(CrlSourceErrorKind::Failed, e.message.clone());
        error.details = e.details().clone();
        source.too_big.insert(url_key(url), (100, error));
        source
            .answered
            .insert(url_key(url), Ok(SourcedCrl::new(vec![0; 50]).with_url(url)));
        source.call.bodies = MAX_RESPONSE_ENTRIES;
        let e = source.fetch_cached(url, 80).unwrap_err();
        assert_eq!(e.details["resource"], "crl_response_entries");
        // A cached body over the room is a failure, reported as its size.
        let e = source.fetch_cached(url, 40).unwrap_err();
        assert_eq!(e.details["resource"], "crl_response_bytes");
    }
    #[test]
    fn a_response_carries_no_more_bodies_than_the_engine_accepts() {
        // Replayed points are outside the 16-point limit, so the source
        // bounds the bodies of one response itself: the engine refuses a
        // response with more than MAX_RESPONSE_ENTRIES of them.
        let mut source = HttpCrlSource::new();
        let points: Vec<String> = (0..MAX_RESPONSE_ENTRIES + 6)
            .map(|i| format!("http://crl.example.com/{i}.crl"))
            .collect();
        for url in &points {
            source
                .answered
                .insert(url_key(url), Ok(SourcedCrl::new(vec![0; 1]).with_url(url)));
        }
        let response = source
            .crls(&CrlRequest::new(&[], &[], &points, 1024))
            .unwrap();
        assert_eq!(response.crls.len(), MAX_RESPONSE_ENTRIES);
        assert_eq!(response.failures.len(), 6);
        // Points the call would fetch are counted in `requested` even when
        // the body cap stops them (none here: all were answered).
        assert!(source.call.reaching.is_empty());
        assert!(
            response
                .failures
                .iter()
                .all(|f| f.details["resource"] == "crl_response_entries")
        );
        // A point whose kept outcome is a failure still reports it.
        let refused = "http://127.0.0.1/x.crl".to_string();
        source.call = Call::default();
        source.fetch_cached(&refused, 1024).unwrap_err();
        let mut more = points[..MAX_RESPONSE_ENTRIES].to_vec();
        more.push(refused);
        let response = source
            .crls(&CrlRequest::new(&[], &[], &more, 1024))
            .unwrap();
        assert_eq!(response.failures.len(), 1);
        assert_eq!(response.failures[0].kind, CrlSourceErrorKind::Denied);
        assert_ne!(
            response.failures[0].details.get("resource"),
            Some(&"crl_response_entries".into())
        );
    }
    #[test]
    fn a_cached_body_over_a_later_requests_room_is_refused_as_a_fetch_is() {
        let mut source = HttpCrlSource::new();
        let url = "http://crl.example.com/x.crl";
        source
            .answered
            .insert(url_key(url), Ok(SourcedCrl::new(vec![0; 10]).with_url(url)));
        let e = source.fetch_cached(url, 5).unwrap_err();
        assert_eq!(e.kind, CrlSourceErrorKind::Failed);
        assert_eq!(e.details["resource"], "crl_response_bytes");
        assert_eq!(e.details["limit"], 5);
        assert_eq!(e.url.as_deref(), Some(url));
        assert!(source.fetch_cached(url, 10).is_ok());
    }
    #[test]
    fn every_spelling_refused_before_parsing_keeps_its_own_key() {
        // `url_key` and `checked_url` share `refused_before_parsing`: every
        // spelling it refuses is refused by the policy and keyed by its text.
        for raw in [
            format!("http://crl.example.com/{}", "a".repeat(2048)),
            " http://crl.example.com/x.crl".to_string(),
            "http://crl.example.com/x\u{7}.crl".to_string(),
            "http://crl.example.com\\x.crl".to_string(),
        ] {
            assert!(refused_before_parsing(&raw), "{raw:?}");
            assert!(checked_url(&raw).is_err(), "{raw:?}");
            assert_eq!(url_key(&raw), raw);
        }
    }
    #[test]
    fn a_refused_spelling_does_not_share_a_clean_urls_cache_entry() {
        assert_ne!(
            url_key(" http://crl.example.com/x.crl"),
            url_key("http://crl.example.com/x.crl")
        );
        assert_ne!(
            url_key("http://crl.example.com/x\t.crl"),
            url_key("http://crl.example.com/x.crl")
        );
        assert_eq!(
            url_key("HTTP://CRL.Example.com:80/x.crl"),
            url_key("http://crl.example.com/x.crl")
        );
        // Over 2,048 bytes, refused, though it normalizes to the short URL.
        let long = format!("http://crl.example.com/{}x.crl", "a/../".repeat(500));
        assert!(long.len() > 2048);
        assert_eq!(
            Url::parse(&long).unwrap().as_str(),
            "http://crl.example.com/x.crl"
        );
        assert_ne!(url_key(&long), url_key("http://crl.example.com/x.crl"));
        // A spelling refused for its host is normalized, as the engine
        // compares points: two spellings of one refused URL share an entry.
        assert_eq!(
            url_key("HTTP://127.0.0.1:80/x.crl"),
            url_key("http://127.0.0.1/x.crl")
        );
    }
    #[test]
    fn a_kept_allowance_failure_reports_the_room_of_the_request_it_answers() {
        let mut source = HttpCrlSource::new();
        let url = "http://crl.example.com/z.crl";
        let e = limit("crl_response_bytes", 4, 0, 7);
        let mut error = CrlSourceError::new(CrlSourceErrorKind::Failed, e.message.clone());
        error.details = e.details().clone();
        source.too_big.insert(url_key(url), (4, error));
        // More room than before, but less than the size seen: no fetch.
        let more = source.fetch_cached(url, 6).unwrap_err();
        assert_eq!(more.details["limit"], 6);
        assert_eq!(source.requests, 0);
        let again = source.fetch_cached(url, 2).unwrap_err();
        assert_eq!(again.details["limit"], 2);
        assert_eq!(again.details["used"], 0);
        assert_eq!(again.details["requested"], 7);
        assert_eq!(source.requests, 0);
        // A call whose point is answered from memory fetches nothing, so it
        // is not counted, even when the whole request's room is larger than
        // the failure's: an earlier body took what was left of it.
        let points = vec![url.to_string()];
        let response = source.crls(&CrlRequest::new(&[], &[], &points, 2)).unwrap();
        assert_eq!(response.failures.len(), 1);
        assert_eq!(source.source_requests, 0);
        let cached = "http://crl.example.com/c.crl";
        source.answered.insert(
            url_key(cached),
            Ok(SourcedCrl::new(vec![0; 7]).with_url(cached)),
        );
        let points = vec![cached.to_string(), url.to_string()];
        let response = source.crls(&CrlRequest::new(&[], &[], &points, 8)).unwrap();
        assert_eq!(response.crls.len(), 1);
        assert_eq!(response.failures.len(), 1);
        assert_eq!(source.source_requests, 0);
        // Past the cap the same call is not refused: nothing is fetched.
        source.source_requests = MAX_SOURCE_REQUESTS;
        let response = source.crls(&CrlRequest::new(&[], &[], &points, 8)).unwrap();
        assert_eq!(response.crls.len(), 1);
        assert_eq!(response.failures.len(), 1);
        assert_ne!(response.failures[0].kind, CrlSourceErrorKind::Abort);
    }
    #[test]
    fn the_built_in_source_aborts_past_its_distinct_url_cap_until_a_new_verification() {
        let mut source = HttpCrlSource::new();
        // URLs the policy refuses before any network work: none costs an
        // HTTP request, but each distinct one counts toward the cap.
        let url = |i: usize| format!("http://127.0.0.1/{i}.crl");
        for i in 0..MAX_SOURCE_URLS {
            let e = source.fetch_one(&url(i), 1024).expect_err("refused");
            assert_eq!(e.kind, CrlSourceErrorKind::Denied, "{i}");
        }
        // A URL already seen costs nothing more.
        assert_eq!(
            source.fetch_one(&url(0), 1024).unwrap_err().kind,
            CrlSourceErrorKind::Denied
        );
        let e = source.fetch_one(&url(MAX_SOURCE_URLS), 1024).unwrap_err();
        assert_eq!(e.kind, CrlSourceErrorKind::Abort);
        assert_eq!(e.details["resource"], "crl_source_urls");
        assert_eq!(e.details["limit"], MAX_SOURCE_URLS);
        assert_eq!(e.details["used"], MAX_SOURCE_URLS);
        assert_eq!(e.details["requested"], 1);
        CrlSource::begin_verification(&mut source);
        assert_eq!(
            source
                .fetch_one(&url(MAX_SOURCE_URLS), 1024)
                .unwrap_err()
                .kind,
            CrlSourceErrorKind::Denied
        );
    }
    #[test]
    fn a_source_closed_by_a_dns_timeout_aborts_every_request_even_after_a_new_verification() {
        let mut source = HttpCrlSource {
            poisoned: true,
            ..HttpCrlSource::new()
        };
        CrlSource::begin_verification(&mut source);
        // A URL the policy would refuse, and one it would allow: both abort
        // before any work, so no request is spent and none is called denied.
        for url in ["http://127.0.0.1/x.crl", "http://example.com/x.crl"] {
            let e = source.fetch_one(url, 10).expect_err("a closed source");
            assert_eq!(e.kind, CrlSourceErrorKind::Abort, "{url}");
        }
        assert_eq!(source.requests, 0);
        // Through the whole-request interface, an abort is terminal: the first
        // URL reports it, the rest are left for the engine to record as not
        // tried, and still no request is spent.
        let points = vec![
            "http://127.0.0.1/a.crl".to_string(),
            "http://example.com/b.crl".to_string(),
            "http://example.org/c.crl".to_string(),
        ];
        let request = CrlRequest::new(&[], &[], &points, 1024);
        let response = source.crls(&request).unwrap();
        assert!(response.crls.is_empty());
        assert_eq!(response.failures.len(), 1);
        assert_eq!(response.failures[0].kind, CrlSourceErrorKind::Abort);
        assert_eq!(response.failures[0].message, CLOSED_AFTER_DNS_TIMEOUT);
        assert_eq!(source.requests, 0);
    }
    #[test]
    fn points_past_the_per_request_limit_are_denied_without_spending_the_allowances() {
        // CRL-024: a certificate listing 20 points tries 16; the other 4 are
        // denied and cost no request and no distinct-URL slot, so the
        // verification goes on. Every point is refused by policy here, so
        // no network is used.
        let mut source = HttpCrlSource::default();
        let points: Vec<String> = (0..20)
            .map(|i| format!("http://127.0.0.1/p-{i}.crl"))
            .collect();
        let request = CrlRequest::new(&[], &[], &points, 1024);
        let response = source.crls(&request).unwrap();
        assert_eq!(response.failures.len(), 20);
        assert!(
            response
                .failures
                .iter()
                .all(|f| f.kind == CrlSourceErrorKind::Denied)
        );
        let skipped: Vec<_> = response
            .failures
            .iter()
            .filter(|f| f.details.get("resource") == Some(&"crl_request_points".into()))
            .filter_map(|f| f.url.as_deref())
            .collect();
        assert_eq!(skipped, &points[MAX_POINTS_PER_REQUEST..]);
        assert_eq!(source.urls.len(), MAX_POINTS_PER_REQUEST);
        assert_eq!(source.requests, 0);
        // `requested` counts the points that were not answered earlier: with
        // 4 of 24 answered, 20 fresh points were requested, not 24.
        let mut more = points.clone();
        more.extend((0..4).map(|i| format!("http://127.0.0.1/q-{i}.crl")));
        let known: Vec<String> = more[..4].to_vec();
        let mut source = HttpCrlSource::default();
        source
            .crls(&CrlRequest::new(&[], &[], &known, 1024))
            .unwrap();
        let response = source
            .crls(&CrlRequest::new(&[], &[], &more, 1024))
            .unwrap();
        let limited: Vec<_> = response
            .failures
            .iter()
            .filter(|f| f.details.get("resource") == Some(&"crl_request_points".into()))
            .collect();
        assert_eq!(limited.len(), more.len() - 4 - MAX_POINTS_PER_REQUEST);
        assert!(limited.iter().all(|f| f.details["requested"] == 20));
        // The next certificate is still asked.
        let next = CrlRequest::new(&[], &[], &points[..1], 1024);
        let response = source.crls(&next).unwrap();
        assert_eq!(response.failures[0].kind, CrlSourceErrorKind::Denied);
    }
    #[test]
    fn a_new_verification_restores_a_sources_allowances_but_not_a_closed_source() {
        let mut source = HttpCrlSource {
            source_requests: MAX_SOURCE_REQUESTS,
            urls: Default::default(),
            answered: Default::default(),
            replayed: 0,
            call: Call::default(),
            too_big: Default::default(),
            requests: MAX_HTTP_REQUESTS,
            bytes: MAX_NETWORK_BYTES,
            started: Some(Instant::now() - DEADLINE),
            poisoned: false,
            abandoned_resolvers: 0,
            deadline_spent: false,
            resolve_to: None,
            dns_hangs: false,
            spawn_fails: false,
            now: None,
        };
        // The engine does this at the start of each verification.
        CrlSource::begin_verification(&mut source);
        assert_eq!((source.requests, source.bytes), (0, 0));
        assert_eq!(source.source_requests, 0);
        assert!(source.started.is_none());
        // A source closed by a DNS timeout stays closed.
        source.poisoned = true;
        CrlSource::begin_verification(&mut source);
        assert!(source.poisoned);
    }
    /// A source whose DNS lookups never answer, with a clock set `elapsed`
    /// into the verification, so no test waits for a thread or the time.
    fn hanging_dns(elapsed: Duration) -> HttpCrlSource {
        let start = Instant::now();
        HttpCrlSource {
            started: Some(start),
            now: Some(start + elapsed),
            dns_hangs: true,
            ..HttpCrlSource::new()
        }
    }
    /// What fetching one URL reports, on a source whose clock is `elapsed`
    /// into a new verification.
    fn fetch_in_new_verification(source: &mut HttpCrlSource, elapsed: Duration) -> CrlSourceError {
        CrlSource::begin_verification(source);
        let start = Instant::now();
        source.started = Some(start);
        source.now = Some(start + elapsed);
        source
            .fetch_one("http://example.com/x.crl", 10)
            .expect_err("DNS never answers")
    }
    #[test]
    fn a_dns_timeout_cut_by_the_deadline_spends_that_verification_not_the_source() {
        // Two seconds are left of the 30: the wait is cut to them, not to
        // the five a lookup is otherwise allowed.
        let mut source = hanging_dns(DEADLINE - Duration::from_secs(2));
        let e = source
            .fetch_one("http://example.com/x.crl", 10)
            .unwrap_err();
        assert_eq!(e.kind, CrlSourceErrorKind::Abort);
        assert_eq!(e.message, "CRL DNS deadline exceeded");
        assert!(!source.poisoned);
        // Its verification is spent: it does no more work.
        assert!(source.remaining().is_err());
        // The next verification is not: it reaches its lookup again.
        let e = fetch_in_new_verification(&mut source, Duration::ZERO);
        assert_eq!(e.message, "CRL DNS deadline exceeded");
        assert_ne!(e.message, CLOSED_AFTER_DNS_TIMEOUT);
    }
    #[test]
    fn a_dns_timeout_after_a_full_wait_closes_the_source_for_good() {
        // The lookup was given the whole five seconds and used them: the
        // host's resolver is slow in itself, and the source stops asking it.
        let mut source = hanging_dns(Duration::from_secs(1));
        let e = source
            .fetch_one("http://example.com/x.crl", 10)
            .unwrap_err();
        assert_eq!(e.kind, CrlSourceErrorKind::Abort);
        assert_eq!(e.message, "CRL DNS deadline exceeded");
        assert!(source.poisoned);
        let e = fetch_in_new_verification(&mut source, Duration::ZERO);
        assert_eq!(e.kind, CrlSourceErrorKind::Abort);
        assert_eq!(e.message, CLOSED_AFTER_DNS_TIMEOUT);
    }
    #[test]
    fn a_wait_of_exactly_the_io_timeout_closes_the_source() {
        // The deadline left exactly the five seconds a lookup is allowed:
        // the lookup had its whole wait, so the deadline did not cut it.
        let mut source = hanging_dns(DEADLINE - IO_TIMEOUT);
        source
            .fetch_one("http://example.com/x.crl", 10)
            .unwrap_err();
        assert!(source.poisoned);
    }
    #[test]
    fn deadline_cut_dns_timeouts_are_counted_and_the_last_allowed_one_closes_the_source() {
        let cut = DEADLINE - Duration::from_secs(2);
        let mut source = HttpCrlSource {
            dns_hangs: true,
            ..HttpCrlSource::new()
        };
        for abandoned in 1..MAX_ABANDONED_RESOLVERS {
            let e = fetch_in_new_verification(&mut source, cut);
            assert_eq!(e.message, "CRL DNS deadline exceeded");
            assert_eq!(source.abandoned_resolvers, abandoned);
            assert!(!source.poisoned, "{abandoned} abandoned");
        }
        // The count is the source's: a verification does not renew it.
        CrlSource::begin_verification(&mut source);
        assert_eq!(source.abandoned_resolvers, MAX_ABANDONED_RESOLVERS - 1);
        // The last abandoned lookup the source allows closes it.
        let e = fetch_in_new_verification(&mut source, cut);
        assert_eq!(e.message, "CRL DNS deadline exceeded");
        assert!(source.poisoned);
        let e = fetch_in_new_verification(&mut source, Duration::ZERO);
        assert_eq!(e.message, CLOSED_AFTER_DNS_TIMEOUT);
        assert_eq!(source.abandoned_resolvers, MAX_ABANDONED_RESOLVERS);
    }
    #[test]
    fn a_lookup_that_could_not_start_is_an_ordinary_failure_not_an_abandoned_one() {
        let mut source = HttpCrlSource {
            spawn_fails: true,
            ..HttpCrlSource::new()
        };
        let e = source
            .fetch_one("http://example.com/x.crl", 10)
            .unwrap_err();
        // The bare spawn error: no lookup ran, so none "failed" or timed out.
        assert_eq!(e.kind, CrlSourceErrorKind::Failed);
        assert_eq!(e.message, "no thread");
        assert_eq!(source.abandoned_resolvers, 0);
        assert!(!source.poisoned && !source.deadline_spent);
    }
    #[test]
    fn the_source_can_be_shared_between_threads() {
        // A source that is not `Sync` cannot sit behind a shared reference
        // or a lock-free handle; reopening it must not cost that.
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<HttpCrlSource>();
    }
    #[test]
    fn a_body_ending_exactly_at_the_byte_cap_still_reads_its_end() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let writer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"abcd").unwrap();
        });
        let mut stream = TcpStream::connect(address).unwrap();
        writer.join().unwrap();
        let mut source = HttpCrlSource {
            bytes: MAX_NETWORK_BYTES - 4,
            started: Some(Instant::now()),
            ..HttpCrlSource::new()
        };
        let mut buffer = [0u8; 16];
        let mut read = 0;
        while read < 4 {
            read += source.read(&mut stream, &mut buffer[read..]).unwrap();
        }
        assert_eq!(&buffer[..4], b"abcd");
        // The budget is exactly spent; the end of the body is still seen.
        assert_eq!(source.read(&mut stream, &mut buffer).unwrap(), 0);
    }
    #[test]
    fn deadlines_request_budgets_and_dns_poison_are_terminal_without_network() {
        let mut source = HttpCrlSource {
            requests: MAX_HTTP_REQUESTS,
            ..HttpCrlSource::new()
        };
        // A spent request budget, the deadline and a DNS timeout all mean
        // this source can do no more work: Abort.
        let kind = |source: &mut HttpCrlSource| {
            source
                .fetch_one("http://example.com/x", 10)
                .expect_err("no network is reached")
                .kind
        };
        assert_eq!(kind(&mut source), CrlSourceErrorKind::Abort);
        let mut source = HttpCrlSource {
            started: Some(Instant::now() - DEADLINE),
            ..HttpCrlSource::new()
        };
        assert_eq!(
            source.remaining().unwrap_err().code,
            ErrorCode::CrlFetchFailed
        );
        assert_eq!(kind(&mut source), CrlSourceErrorKind::Abort);
        let mut source = HttpCrlSource {
            poisoned: true,
            ..HttpCrlSource::new()
        };
        assert!(source.remaining().is_err());
        assert_eq!(kind(&mut source), CrlSourceErrorKind::Abort);
        // A spent byte budget aborts before any work: no request is spent,
        // and nothing is resolved or connected.
        let mut source = HttpCrlSource {
            bytes: MAX_NETWORK_BYTES,
            ..HttpCrlSource::new()
        };
        assert_eq!(kind(&mut source), CrlSourceErrorKind::Abort);
        assert_eq!(source.requests, 0);
        assert!(source.started.is_none());
        // The classifying marker is not part of the reported failure.
        let mut source = HttpCrlSource {
            started: Some(Instant::now() - DEADLINE),
            ..HttpCrlSource::new()
        };
        let reported = source
            .fetch_one("http://example.com/x", 10)
            .expect_err("deadline");
        assert!(!reported.details.contains_key("source_spent"));
        // A URL the policy refuses is Denied, before any work.
        let mut source = HttpCrlSource::new();
        assert_eq!(
            source
                .fetch_one("http://127.0.0.1/x", 10)
                .expect_err("denied")
                .kind,
            CrlSourceErrorKind::Denied
        );
        // ... unless the source has no requests left: a refusal then still
        // leaves it unable to do more work.
        let mut source = HttpCrlSource {
            requests: MAX_HTTP_REQUESTS,
            ..HttpCrlSource::new()
        };
        assert_eq!(
            source
                .fetch_one("http://127.0.0.1/x", 10)
                .expect_err("denied")
                .kind,
            CrlSourceErrorKind::Abort
        );
    }

    /// The shared-point chain of CRL-050: the signer's request comes first
    /// (its issuer is the PATH-T001 issuer) and then its issuer's
    /// certificate's (issued by the root), and both list [`SHARED_POINT`]. A
    /// body the signer's request fetched is answered again to the second
    /// request, which a source built on `fetch_each` answers from memory as
    /// this one does.
    const SHARED_POINT: &str = "http://crl.invalid/sec10-a.crl";
    #[derive(Clone, Copy, Debug)]
    enum Replay {
        /// Within every limit: the body is returned again whole.
        Returned,
        /// Over the second request's room (`crl_response_bytes`).
        OverTheRoom,
        /// Past the replay allowance (`crl_replay_bytes`).
        PastTheAllowance,
        /// The 65th body of the response (`crl_response_entries`).
        PastTheEntries,
        /// A point the call never reaches: an earlier one aborts the source
        /// (`crl_source_urls`), so `fetch_each` stops before it.
        AfterAnAbort,
        /// A point the call never reaches: an earlier body fills the request's
        /// bytes, so `fetch_each` stops before it.
        AfterTheBytesAreSpent,
    }
    struct Shared {
        inner: HttpCrlSource,
        replay: Replay,
        body: Vec<u8>,
        calls: usize,
    }
    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/tests/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }
    impl CrlSource for Shared {
        fn begin_verification(&mut self) {
            self.inner.begin_verification();
        }
        fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            self.calls += 1;
            let key = url_key(SHARED_POINT);
            // The body claims the issuer of the second request, not the first's:
            // the test rests on the engine asking for the signer first.
            if self.calls == 1 {
                let issuer = request.issuer;
                assert!(!self.body.windows(issuer.len()).any(|w| w == issuer));
                // As if this request had fetched the body; the issuer it claims
                // is the second request's, so for this one it is no evidence.
                self.inner.answered.insert(
                    key,
                    Ok(SourcedCrl::new(self.body.clone()).with_url(SHARED_POINT)),
                );
                let mut response = self.inner.crls(request)?;
                response
                    .crls
                    .push(SourcedCrl::new(fixture("path-issuer.crl")));
                return Ok(response);
            }
            assert_eq!(self.calls, 2, "the chain has two certificates to ask about");
            let good = fixture("path-root.crl");
            // What each mode must reach: whether the body is returned, and the
            // limit named by the failure under its point.
            let (mut response, returns, failed) = match self.replay {
                Replay::AfterTheBytesAreSpent => {
                    let first = "http://crl.invalid/first.crl";
                    self.inner.answered.insert(
                        url_key(first),
                        Ok(SourcedCrl::new(good.clone()).with_url(first)),
                    );
                    let points = [first.to_owned(), SHARED_POINT.to_owned()];
                    let request =
                        CrlRequest::new(request.certificate, request.issuer, &points, good.len());
                    let response = self.inner.crls(&request)?;
                    assert_eq!(response.crls.len(), 1);
                    (response, false, None)
                }
                Replay::Returned => (self.inner.crls(request)?, true, None),
                Replay::OverTheRoom => {
                    let room = self.body.len() - 1;
                    let request = CrlRequest::new(
                        request.certificate,
                        request.issuer,
                        request.distribution_points,
                        room,
                    );
                    (
                        self.inner.crls(&request)?,
                        false,
                        Some("crl_response_bytes"),
                    )
                }
                Replay::PastTheAllowance => {
                    self.inner.replayed = MAX_REPLAY_BYTES;
                    (self.inner.crls(request)?, false, Some("crl_replay_bytes"))
                }
                Replay::PastTheEntries => {
                    // The good CRL and 63 more bodies the source holds come
                    // first, so that the shared point is the 65th body.
                    let others: Vec<String> = (0..MAX_RESPONSE_ENTRIES)
                        .map(|i| format!("http://crl.invalid/other-{i}.crl"))
                        .collect();
                    for (i, url) in others.iter().enumerate() {
                        let bytes = if i == 0 { good.clone() } else { vec![0] };
                        self.inner
                            .answered
                            .insert(url_key(url), Ok(SourcedCrl::new(bytes).with_url(url)));
                    }
                    let points: Vec<String> = others
                        .into_iter()
                        .chain([SHARED_POINT.to_owned()])
                        .collect();
                    let request = CrlRequest::new(
                        request.certificate,
                        request.issuer,
                        &points,
                        request.max_bytes,
                    );
                    let response = self.inner.crls(&request)?;
                    assert_eq!(response.crls.len(), MAX_RESPONSE_ENTRIES);
                    (response, false, Some("crl_response_entries"))
                }
                Replay::AfterAnAbort => {
                    // One slot is left, so the first point is fetched (and refused
                    // by the policy) and the second aborts the source before the
                    // shared point, which `fetch_each` then never reaches.
                    self.inner
                        .urls
                        .extend((1..MAX_SOURCE_URLS).map(|i| format!("filled-{i}")));
                    let points = [
                        "http://crl.invalid/first.crl".to_owned(),
                        "http://crl.invalid/second.crl".to_owned(),
                        SHARED_POINT.to_owned(),
                    ];
                    let request = CrlRequest::new(
                        request.certificate,
                        request.issuer,
                        &points,
                        request.max_bytes,
                    );
                    let response = self.inner.crls(&request)?;
                    let abort = response
                        .failures
                        .iter()
                        .find(|f| f.kind == CrlSourceErrorKind::Abort);
                    assert_eq!(abort.unwrap().details["resource"], "crl_source_urls");
                    (response, false, None)
                }
            };
            // The case rests on the limit each mode reaches: the body is not
            // returned, and the failure under its point names that limit.
            let returned = response
                .crls
                .iter()
                .any(|crl| crl.url.as_deref() == Some(SHARED_POINT));
            let failure = response
                .failures
                .iter()
                .find(|f| f.url.as_deref() == Some(SHARED_POINT))
                .map(|f| f.details["resource"].clone());
            assert_eq!(
                (returned, failure),
                (returns, failed.map(Into::into)),
                "{:?}",
                self.replay
            );
            // Each body that is not returned is read once, and one that is
            // returned is not read again (the engine reads it itself).
            let read = if returns { 0 } else { self.body.len() };
            assert_eq!(response.unread_bytes(), read, "{:?}", self.replay);
            if !matches!(
                self.replay,
                Replay::PastTheEntries | Replay::AfterTheBytesAreSpent
            ) {
                response.crls.push(SourcedCrl::new(good));
            }
            Ok(response)
        }
    }
    /// Verifies the shared-point chain with `body` as what the point serves
    /// and `replay` as how the second request is answered.
    fn verify_shared(replay: Replay, body: &str) -> Result<(), VerificationError> {
        use rssig_engine::{TrustStore, VerifyOptions, retrieval::verify_with_crl_source};
        let mut store = TrustStore::default();
        store.add_roots(&fixture("path-root.der")).unwrap();
        let mut source = Shared {
            inner: HttpCrlSource::new(),
            replay,
            body: fixture(body),
            calls: 0,
        };
        let outcome = verify_with_crl_source(
            &fixture("crl-chain-shared-crl-dp.exe"),
            None,
            &VerifyOptions::trusted(&store, 1800000000),
            &mut source,
        );
        assert_eq!(source.calls, 2);
        outcome
            .map(|_| ())
            .map_err(rssig_engine::Rejection::into_error)
    }
    /// A body rssig could not load that claims the issuer of the certificate
    /// asked about may be that issuer's revoking CRL (CRL-061), and a kept body
    /// the source answers a later request with a failure for, instead of
    /// returning it, is that body whichever limit it reaches (CRL-062,
    /// CRL-T118): the source keeps what it claims for the request's issuer.
    #[test]
    fn a_kept_body_answered_with_a_failure_still_leaves_its_issuers_status_unknown() {
        const CLAIMS_THE_ROOT: &str = "crl-path-root-revoked-issuer-extension-oid-padded.crl";
        for replay in [
            Replay::Returned,
            Replay::OverTheRoom,
            Replay::PastTheAllowance,
            Replay::PastTheEntries,
            Replay::AfterAnAbort,
            Replay::AfterTheBytesAreSpent,
        ] {
            let code = verify_shared(replay, CLAIMS_THE_ROOT).err().map(|e| e.code);
            // An aborted source is reported as such where the status is unknown.
            let unknown = match replay {
                Replay::AfterAnAbort => ErrorCode::CrlFetchAborted,
                _ => ErrorCode::RevocationUnknown,
            };
            assert_eq!(code, Some(unknown), "{replay:?}");
        }
    }
    /// The same bodies of another issuer are no evidence however the replay
    /// is answered: only what a body claims for the request's issuer counts.
    #[test]
    fn a_kept_body_of_another_issuer_answered_with_a_failure_is_no_evidence() {
        for replay in [
            Replay::Returned,
            Replay::OverTheRoom,
            Replay::PastTheAllowance,
            Replay::PastTheEntries,
            Replay::AfterAnAbort,
            Replay::AfterTheBytesAreSpent,
        ] {
            verify_shared(replay, "crl-issuer-extension-oid-padded-other-issuer.crl")
                .unwrap_or_else(|e| panic!("{replay:?}: {e:?}"));
        }
    }
    #[test]
    fn the_engine_asks_and_this_source_refuses_a_private_destination() {
        // Transport policy is the source's: the engine asks, and this source
        // refuses a private destination before any network access.
        use rssig_engine::{TrustStore, VerifyOptions, retrieval::verify_with_crl_source};
        let mut store = TrustStore::default();
        store
            .add_roots(include_bytes!("../tests/fixtures/root.der"))
            .unwrap();
        let error = verify_with_crl_source(
            include_bytes!("../tests/fixtures/bad-crl-private-url.exe"),
            None,
            &VerifyOptions::trusted(&store, 1800000000),
            &mut HttpCrlSource::new(),
        )
        .unwrap_err()
        .into_error();
        assert_eq!(error.code, ErrorCode::RevocationUnknown);
        let failure = &error.details()["crl_retrieval"]["failures"][0];
        assert_eq!(failure["code"], "crl_fetch_denied");
        assert_eq!(failure["source_error"], "denied");
    }
}
