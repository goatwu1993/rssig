//! Atomic trust input loading. Decoding and anchor extraction are not verification.
//!
//! A root is accepted when rssig's path builder reads it as an anchor
//! (`rssig_path::read_anchor`, PATH-011); this module names no webpki item.
use super::listed_points::Reading;
use super::{
    CanonicalName, TrustLoadError, TrustLoadErrorCode as Code, TrustLoadErrorKind as Kind,
    TrustStore,
};
use crate::early_time::is_after;
use crate::parse::CertificateError;
use alloc::{collections::BTreeMap, format, rc::Rc, sync::Arc, vec, vec::Vec};
use anyhow::ensure;
use rustls_pki_types::CertificateDer;

impl TrustStore {
    /// Atomically load DER or a nonempty CERTIFICATE PEM bundle.
    /// Reject every undecodable/unsupported anchor; deduplicate exact DER bytes.
    /// Anchor extraction does not authenticate certificates or check root certificate fields.
    pub fn add_roots(&mut self, bytes: &[u8]) -> Result<(), TrustLoadError> {
        let pending = decode_input(bytes, Kind::Roots)?;
        for bytes in pending {
            let root = CertificateDer::from(bytes);
            if !self.roots.contains(&root) {
                Arc::make_mut(&mut self.roots).push(root);
            }
        }
        Ok(())
    }

    /// Atomically load DER or a nonempty X509 CRL PEM bundle, deduplicating exact DER.
    /// Loading checks syntax only, never signature, applicability or freshness.
    pub fn add_crl(&mut self, bytes: &[u8]) -> Result<(), TrustLoadError> {
        let pending = decode_input(bytes, Kind::Crl)?;
        for crl in pending {
            if !self.crls.iter().any(|held| **held == *crl) {
                self.crls.push(crl.into());
            }
        }
        Ok(())
    }

    /// Build a store from an operating-system root enumeration, as the `rssig`
    /// application lists it (`roots::system_roots`, and the CLI, which also
    /// takes an embedder's replacement listing): the roots it returned and
    /// the errors it reported. Any error rejects the whole enumeration, partial
    /// results included, as `NativeEnumeration`. The cause lists each error's
    /// `Display` once and how many returned roots were discarded; the engine
    /// walks no `source()` chain, so an adapter passes errors whose `Display`
    /// states what it wants reported (rustls-native-certs' errors include
    /// their cause). Otherwise each root is validated as an anchor and
    /// reported by its one-based position in the OS store, and exact
    /// duplicates are kept once. No roots is an error: an empty or unusable
    /// system store never silently becomes integrity-only. The engine never
    /// enumerates roots itself.
    pub fn from_system_roots<I, R, E>(roots: I, errors: Vec<E>) -> Result<Self, TrustLoadError>
    where
        I: IntoIterator<Item = R>,
        R: AsRef<[u8]>,
        E: core::fmt::Display,
    {
        if !errors.is_empty() {
            use alloc::string::ToString;
            return Err(TrustLoadError::new(
                Kind::SystemRoots,
                Code::NativeEnumeration,
                None,
                Some(anyhow::Error::new(EnumerationErrors {
                    errors: errors.iter().map(ToString::to_string).collect(),
                    discarded: roots.into_iter().count(),
                })),
            ));
        }
        let mut store = Self::default();
        let mut seen = 0;
        for (index, root) in roots.into_iter().enumerate() {
            seen += 1;
            let root = root.as_ref();
            validate(root, Kind::SystemRoots, index + 1)?;
            let root = CertificateDer::from(root.to_vec());
            if !store.roots.contains(&root) {
                Arc::make_mut(&mut store.roots).push(root);
            }
        }
        if seen == 0 {
            return Err(TrustLoadError::new(
                Kind::SystemRoots,
                Code::EmptyInput,
                None,
                None,
            ));
        }
        Ok(store)
    }
}

/// The errors of a rejected OS root enumeration, each as its `Display`.
#[derive(Debug)]
struct EnumerationErrors {
    errors: Vec<alloc::string::String>,
    discarded: usize,
}

/// Lists every error once. It reports no `source()`: an adapter error may
/// already state its cause in `Display` (rustls-native-certs does, and returns
/// it from `source()` too), and walking the chain would print it twice.
impl core::fmt::Display for EnumerationErrors {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{} native loading errors; {} returned certificates discarded",
            self.errors.len(),
            self.discarded
        )?;
        for error in &self.errors {
            write!(f, "; {error}")?;
        }
        Ok(())
    }
}

impl core::error::Error for EnumerationErrors {}

/// The issuer name (DER) of each CRL in a DER or PEM input that loads,
/// whether it is a full CRL (no issuingDistributionPoint and not a delta CRL,
/// deltaCRLIndicator, which rssig's CRL reader rejects), and its DER.
#[cfg(feature = "retrieval")]
pub(crate) fn crl_issuers(bytes: &[u8]) -> Vec<(Vec<u8>, bool, Vec<u8>)> {
    decode_input(bytes, Kind::Crl)
        .unwrap_or_default()
        .iter()
        .filter_map(|der| crate::oid::crl_from_der(der).ok().map(|list| (der, list)))
        .filter_map(|(der, list)| {
            let full = !list.tbs_cert_list.crl_extensions.iter().flatten().any(|e| {
                matches!(
                    crate::oid::dotted(&e.extn_id).as_str(),
                    "2.5.29.28" | "2.5.29.27"
                )
            });
            crate::universal_string::name_der(&list.tbs_cert_list.issuer)
                .ok()
                .map(|issuer| (issuer, full, der.clone()))
        })
        .collect()
}

/// What a retrieved body that did not load says of itself, read from its
/// CRL envelope without decoding anything inside it (CRL-061): the issuer
/// name it claims, and its thisUpdate and nextUpdate when they
/// read. It is unauthenticated, so it is never evidence of a status; it only
/// keeps a status from being called good where a CRL of the issuer might have
/// said otherwise (CRL-061, CRL-007).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RefusedCrl {
    /// The issuer Name as the body wrote it, with its lengths in DER's minimal
    /// form, or with its constructed strings joined too (a block gives each
    /// that differs). Empty, which no Name is, for every issuer
    /// (`TrustStore::note_a_body_of_any_issuer`).
    pub(crate) issuer: Vec<u8>,
    /// Seconds since the epoch; `None` when it does not read, as none before
    /// 1970 does here (CRL-071): a body that did not load is given no date that
    /// would keep it from counting.
    pub(crate) this_update: Option<u64>,
    /// `None` when the body has none or it does not read.
    pub(crate) next_update: Option<u64>,
    /// The SHA-256 of each block this marker stands for (its exact bytes, or for a
    /// block only the lenient reader reads its own length in minimal form with
    /// the rest as written, `outer_canonical`), so
    /// that the marker goes when the store has loaded every one of them (what
    /// each said is then read, not guessed). `None` when it is never cleared:
    /// it stands for more than `MAX_BLOCKS_PER_MARKER`, or for the many a
    /// collapse made of one issuer's markers.
    pub(crate) blocks: Option<Vec<Vec<u8>>>,
    /// Whether the issuer is claimed only with its constructed strings joined,
    /// so that the body counts in the verification made last alone
    /// ([`Reading::OpenSsl`], CRL-T122) and nothing is accepted for it.
    pub(crate) joined: bool,
}

impl RefusedCrl {
    /// Whether a listing in this body could count against a certificate of
    /// its issuer whose deciding CRL, of the issuer's own key, has `decided` as
    /// thisUpdate at `now`, as a listing in a loaded CRL would (CRL-016): the body is current, and no
    /// older than the deciding CRL. A time that does not read counts.
    pub(crate) fn could_count(&self, decided: i64, now: u64) -> bool {
        self.this_update
            .is_none_or(|t| t <= now && !is_after(decided, t))
            && self.next_update.is_none_or(|n| n > now)
    }
}

/// The issuer names refused bodies claim, each prepared once for a
/// verification however many paths ask (`TrustCache`, LIMIT-T048). A store
/// keeps the names as octets, as threads share it.
pub(super) type ClaimedNames = core::cell::RefCell<BTreeMap<Vec<u8>, Rc<CanonicalName>>>;

/// The bodies a store refused, as one verification reads them.
#[derive(Clone, Copy)]
pub(super) struct RefusedCrls<'a> {
    pub(super) bodies: &'a [RefusedCrl],
    pub(super) names: &'a ClaimedNames,
}

impl RefusedCrls<'_> {
    /// Whether a listing in a body that claims `issuer`, as CRL-041 compares
    /// names, could count beside a deciding CRL of the issuer's own key of `decided`
    /// ([`RefusedCrl::could_count`]).
    pub(super) fn could_count(
        &self,
        issuer: &CanonicalName,
        decided: i64,
        now: u64,
        reading: Reading,
    ) -> bool {
        let mut bodies = self.read_by(reading);
        bodies.any(|body| body.could_count(decided, now) && self.claims(body, issuer))
    }

    /// Whether any body claims `issuer`, current or not: each counts beside a
    /// deciding CRL of another key (CRL-007).
    pub(super) fn any_claims(&self, issuer: &CanonicalName, reading: Reading) -> bool {
        self.read_by(reading).any(|body| self.claims(body, issuer))
    }

    /// Whether a body claims `issuer` by [`Reading::OpenSsl`] alone.
    pub(super) fn claims_otherwise(&self, issuer: &CanonicalName) -> bool {
        let mut joined = self.bodies.iter().filter(|body| body.joined);
        joined.any(|body| self.claims(body, issuer))
    }

    fn read_by(&self, reading: Reading) -> impl Iterator<Item = &RefusedCrl> {
        let joined_too = reading == Reading::OpenSsl;
        self.bodies
            .iter()
            .filter(move |body| joined_too || !body.joined)
    }

    fn claims(&self, body: &RefusedCrl, issuer: &CanonicalName) -> bool {
        body.issuer.is_empty()
            || body.issuer == issuer.der()
            || self.name(&body.issuer).matches(issuer)
    }

    fn name(&self, der: &[u8]) -> Rc<CanonicalName> {
        if let Some(name) = self.names.borrow().get(der) {
            return Rc::clone(name);
        }
        let name = Rc::new(CanonicalName::new(der.to_vec()));
        self.names.borrow_mut().insert(der.to_vec(), name.clone());
        name
    }
}

/// The CRL envelope of each block of `bytes` that `held` does not already
/// have (its exact DER, or for a block only the lenient reader reads with its
/// own length in minimal form) and whose issuer name `claims` accepts, whether or not
/// the block would load: a SEQUENCE of tbsCertList, signatureAlgorithm and
/// signature whose tbsCertList has, after an optional version and the
/// signature AlgorithmIdentifier, an issuer Name. The loader is strict about
/// framing (DER exact, PEM only blocks labelled `X509 CRL`), and a body it
/// refused for that is still a body that may hold the CRL that revokes: so
/// every `X509 CRL` PEM block is read wherever it stands (after other text,
/// after a block that does not decode), a body that has none, or that starts
/// with the DER SEQUENCE tag, is also read as one DER block with its
/// surrounding white space and trailing octets ignored, and a block that is
/// no envelope is left out. A block `held` already has was read, so it says
/// nothing more (CRL-061).
///
/// Each envelope is handed to `sink` as it is read, and the read stops when
/// `sink` answers `false`: nothing is collected, so what a body costs in
/// memory is one block whatever its size, which matters for a body rssig
/// reads without having loaded it (CRL-062). A block is hashed only when its
/// issuer is claimed, and at most once.
#[cfg(feature = "retrieval")]
pub(crate) fn refused_crls_each(
    bytes: &[u8],
    held: &dyn Fn(&[u8]) -> bool,
    claims: &dyn Fn(&[u8]) -> bool,
    sink: &mut dyn FnMut(RefusedCrl) -> bool,
) {
    let mut decoded_any = false;
    for block in pem_blocks(bytes, <[u8]>::starts_with) {
        if let Some(decoded) = lenient_pem(block) {
            decoded_any = true;
            for read in envelope(&decoded, held, claims) {
                if !sink(read) {
                    return;
                }
            }
        }
    }
    // A body that starts like DER is read as one too, whatever text it holds:
    // the header's bytes can stand inside a name or an extension value.
    let der = bytes.trim_ascii_start();
    if der.first() == Some(&0x30) || !decoded_any {
        for read in envelope(der, held, claims) {
            if !sink(read) {
                return;
            }
        }
    }
}

/// Each `X509 CRL` PEM block of `bytes`, header to footer, in order. A block
/// starts at the header nearest its footer, so an earlier header with no
/// footer of its own does not hide the block that follows it. `starts` is
/// [`marker_offsets`]'s.
#[cfg(feature = "retrieval")]
fn pem_blocks<'a>(
    bytes: &'a [u8],
    starts: impl Fn(&[u8], &[u8]) -> bool + 'a,
) -> impl Iterator<Item = &'a [u8]> {
    const HEADER: &[u8] = b"-----BEGIN X509 CRL-----";
    const FOOTER: &[u8] = b"-----END X509 CRL-----";
    let mut rest = bytes;
    core::iter::from_fn(move || {
        let first = marker_offsets(rest, HEADER, &starts).next()?;
        let footer = marker_offsets(&rest[first..], FOOTER, &starts).next()?;
        let end = first + footer + FOOTER.len();
        let nearest = marker_offsets(&rest[first..end], HEADER, &starts).next_back();
        let start = nearest.map_or(first, |at| first + at);
        let block = &rest[start..end];
        rest = &rest[end..];
        Some(block)
    })
}

/// The offsets at which `marker`, which is not empty, stands whole in `bytes`,
/// searched from either end. `starts` says whether it starts its first
/// argument, and is asked only where the marker's first octet stands: asking
/// at every offset is a call an octet, which the fuzz build's instrumentation
/// turns into seconds for a body of megabytes (BUILD-T032).
#[cfg(feature = "retrieval")]
fn marker_offsets<'a>(
    bytes: &'a [u8],
    marker: &'a [u8],
    starts: impl Fn(&[u8], &[u8]) -> bool + 'a,
) -> impl DoubleEndedIterator<Item = usize> + 'a {
    let first = marker[0];
    (0..bytes.len()).filter(move |&at| bytes[at] == first && starts(&bytes[at..], marker))
}

/// [`refused_crls_each`] collected, for a test that reads one body whole.
#[cfg(all(test, feature = "retrieval"))]
pub(crate) fn refused_crls(bytes: &[u8], held: &dyn Fn(&[u8]) -> bool) -> Vec<RefusedCrl> {
    let mut read = Vec::new();
    refused_crls_each(bytes, held, &|_| true, &mut |one| {
        read.push(one);
        true
    });
    read
}

/// The octets of one `X509 CRL` PEM block (header to footer) whatever its
/// lines: the loader refuses an empty line inside a body, a form feed and
/// RFC 1421 header lines (TRUST-009), and a CRL so framed is one a verifier
/// may read, so its envelope is read all the same. So is one whose
/// base64 has bits set that no octet uses, which OpenSSL's and Bouncy
/// Castle's decoders ignore and the loader refuses (CRL-061).
#[cfg(feature = "retrieval")]
fn lenient_pem(block: &[u8]) -> Option<Vec<u8>> {
    use base64ct::{Base64, Encoding};
    let text = core::str::from_utf8(block).ok()?;
    let body = text
        .strip_prefix("-----BEGIN X509 CRL-----")?
        .strip_suffix("-----END X509 CRL-----")?;
    let base64: String = body
        .split(['\r', '\n'])
        .filter(|line| !line.contains(':'))
        .flat_map(|line| line.chars().filter(|c| !c.is_ascii_whitespace()))
        .collect();
    Base64::decode_vec(core::str::from_utf8(&clear_unused_bits(base64)).ok()?).ok()
}

/// `base64` with the bits of its last character that no octet uses cleared:
/// the two before one `=` and the four before `==`. base64ct refuses a last
/// quantum with one of them set; OpenSSL (`evp_decodeblock_int`) and Bouncy
/// Castle (`Base64Encoder.decodeLastBlock`) decode the octets and drop them
/// (CRL-061). Nothing else is made lenient: a text that is not base64ct's
/// padded alphabet still fails to decode, and the result is read for its
/// envelope only, never loaded.
#[cfg(feature = "retrieval")]
fn clear_unused_bits(base64: String) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = base64.into_bytes();
    let padding = bytes.iter().rev().take_while(|c| **c == b'=').count();
    let unused = match padding {
        1 => 0b11,
        2 => 0b1111,
        _ => 0,
    };
    if unused != 0
        && let Some(last) = (bytes.len() - padding).checked_sub(1)
        && let Some(value) = ALPHABET.iter().position(|c| *c == bytes[last])
    {
        bytes[last] = ALPHABET[value & !unused];
    }
    bytes
}

/// The framing reader of [`envelope`], and of nothing else (CRL-T113).
#[cfg(feature = "retrieval")]
mod lenient_framing;

/// [`refused_crls_each`] for one block, with the markers it gives (at most
/// three). A block the strict DER reader reads is read as it always was, the exact
/// bytes as the key of `held` and of the marker, so that nothing it reads or
/// holds changes; the issuer it claims is also given with its lengths in DER's
/// minimal form when that differs, and with each constructed string joined into
/// the primitive one when it holds any (CRL-T122), because a Name written so
/// does not compare as the certificate's does. A block it cannot read,
/// which has lengths the loader refuses and OpenSSL and Bouncy Castle read (a
/// non-minimal length or an indefinite one, read by [`lenient_framing`]), is
/// read by the lenient reader and claims its issuer in the same spellings; it is
/// held and named with its own length in minimal form and the rest as written,
/// so that a copy of a loaded CRL whose outer length alone is not DER's is that
/// CRL, and any other is named by what it is. Only a claimed block is hashed or
/// copied (a Name over 8 KiB or 256 elements is claimed as written, never
/// re-written), and the work for any other is a few
/// walks of its elements (CRL-062).
#[cfg(feature = "retrieval")]
fn envelope(
    der: &[u8],
    held: &dyn Fn(&[u8]) -> bool,
    claims: &dyn Fn(&[u8]) -> bool,
) -> Vec<RefusedCrl> {
    // The markers of a block: one for each of the issuers it claims, all of
    // them naming the block `name` (hashed once, and only when one is
    // claimed).
    let markers = |issuers: Vec<(Vec<u8>, bool)>, this_update, next_update, name: &[u8]| {
        let issuers: Vec<_> = issuers
            .into_iter()
            .filter(|(issuer, _)| claims(issuer))
            .collect();
        if issuers.is_empty() {
            return Vec::new();
        }
        let blocks = Some(vec![crate::crypto::Hash::Sha256.digest(name)]);
        issuers
            .into_iter()
            .map(|(issuer, joined)| RefusedCrl {
                issuer,
                this_update,
                next_update,
                blocks: blocks.clone(),
                joined,
            })
            .collect()
    };
    match read_strict(der, held) {
        Some(Strict::Held) => Vec::new(),
        Some(Strict::Read(read)) => {
            let mut issuers = vec![(read.issuer.to_vec(), false)];
            issuers.extend(rewritten_name(read.issuer).map(|name| (name, false)));
            issuers.extend(joined_name(read.issuer).map(|name| (name, true)));
            markers(issuers, read.this_update, read.next_update, read.exact)
        }
        None => {
            let Some(lenient) = lenient_envelope(der) else {
                return Vec::new();
            };
            if held(lenient.outer.full) {
                return Vec::new();
            }
            let mut issuers = vec![(lenient.read.issuer.clone(), false)];
            issuers.extend(lenient.read.written_issuer().map(|name| (name, false)));
            issuers.extend(joined_name(&lenient.read.written).map(|name| (name, true)));
            if !issuers.iter().any(|(issuer, _)| claims(issuer)) {
                return Vec::new();
            }
            // The block with its own length in DER's minimal form and the
            // rest as written: the CRL the store holds when the block is a
            // copy of one and only the outer length differs (a loaded CRL is
            // DER), and a block no loaded CRL equals otherwise, which is then
            // named by what it is. Only a claimed block is copied, once.
            let Some(name) = lenient_framing::outer_canonical(&lenient.outer) else {
                return Vec::new();
            };
            if held(&name) {
                return Vec::new();
            }
            markers(
                issuers,
                lenient.read.this_update,
                lenient.read.next_update,
                &name,
            )
        }
    }
}

/// The issuer Name with its lengths in DER's minimal form, when that is
/// other bytes than it was written in (and it can be re-written): the Name
/// alone is re-written, never the CRL around it.
#[cfg(feature = "retrieval")]
fn rewritten_name(issuer: &[u8]) -> Option<Vec<u8>> {
    let mut input = issuer;
    let name = lenient_framing::take(&mut input)?;
    // A Name that is DER already is not re-written: one walk, no copy.
    if name.is_minimal() {
        return None;
    }
    lenient_framing::canonical(&name).filter(|rewritten| rewritten != issuer)
}

/// The issuer Name with each constructed string joined and its lengths in DER's
/// minimal form, when it holds such a string (and can be re-written).
#[cfg(feature = "retrieval")]
fn joined_name(mut issuer: &[u8]) -> Option<Vec<u8>> {
    lenient_framing::joined(&lenient_framing::take(&mut issuer)?)
}

/// What the strict DER reader makes of one block.
#[cfg(feature = "retrieval")]
enum Strict<'a> {
    /// The store holds this very CRL.
    Held,
    /// A CRL envelope, as written.
    Read(StrictRead<'a>),
}

#[cfg(feature = "retrieval")]
struct StrictRead<'a> {
    issuer: &'a [u8],
    this_update: Option<u64>,
    next_update: Option<u64>,
    /// The exact bytes of the CRL.
    exact: &'a [u8],
}

/// `None` when the strict reader finds no envelope.
#[cfg(feature = "retrieval")]
fn read_strict<'a>(der: &'a [u8], held: &dyn Fn(&[u8]) -> bool) -> Option<Strict<'a>> {
    use crate::der::take;
    let mut input = der;
    let list = take(&mut input).ok()?;
    if held(list.full) {
        return Some(Strict::Held);
    }
    let exact = list.full;
    let list = list.expect(0x30).ok()?.children().ok()?;
    let [tbs, algorithm, signature] = list.as_slice() else {
        return None;
    };
    algorithm.expect(0x30).ok()?;
    signature.expect(0x03).ok()?;
    let tbs = tbs.expect(0x30).ok()?.children().ok()?;
    let mut fields = tbs.iter().peekable();
    // The optional version, then the signature and the issuer.
    fields.next_if(|f| f.tag == 0x02);
    fields.next()?.expect(0x30).ok()?;
    let issuer = fields.next()?.expect(0x30).ok()?.full;
    let time = |node: &crate::der::Node<'_>| {
        let time = <x509_cert::time::Time as ::der::Decode>::from_der(node.full).ok()?;
        Some(time.to_unix_duration().as_secs())
    };
    // A time, even one whose content does not read, is what follows the
    // issuer in a CRL; anything else is no CRL (a v1 certificate's validity
    // is a SEQUENCE there).
    let node = fields.next_if(|f| matches!(f.tag, 0x17 | 0x18))?;
    let this_update = time(node);
    let next_update = fields
        .next_if(|f| matches!(f.tag, 0x17 | 0x18))
        .and_then(time);
    Some(Strict::Read(StrictRead {
        issuer,
        this_update,
        next_update,
        exact,
    }))
}

/// What the lenient reader makes of one block.
#[cfg(feature = "retrieval")]
struct Lenient<'a> {
    outer: lenient_framing::Frame<'a>,
    read: LenientRead,
}

/// What a block claims, read through the lenient reader.
#[cfg(feature = "retrieval")]
struct LenientRead {
    /// The issuer with its lengths in DER's minimal form (as written where
    /// that cannot be done).
    issuer: Vec<u8>,
    /// The issuer as written.
    written: Vec<u8>,
    this_update: Option<u64>,
    next_update: Option<u64>,
}

#[cfg(feature = "retrieval")]
impl LenientRead {
    /// The issuer as written, when it differs from the minimal one.
    fn written_issuer(&self) -> Option<Vec<u8>> {
        (self.issuer != self.written).then(|| self.written.clone())
    }
}

/// The envelope of one block through the lenient reader.
#[cfg(feature = "retrieval")]
fn lenient_envelope(der: &[u8]) -> Option<Lenient<'_>> {
    use lenient_framing::{MAX_CHILDREN, canonical, take};
    let mut input = der;
    let outer = take(&mut input)?;
    let list = outer.expect(0x30)?.children(MAX_CHILDREN)?;
    let [tbs, algorithm, signature] = list.as_slice() else {
        return None;
    };
    algorithm.expect(0x30)?;
    // A BIT STRING, or its constructed form, which both references read.
    matches!(signature.tag, 0x03 | 0x23).then_some(())?;
    let tbs = tbs.expect(0x30)?.children(MAX_CHILDREN)?;
    let mut fields = tbs.iter().peekable();
    // The optional version, then the signature and the issuer.
    fields.next_if(|f| f.tag == 0x02);
    fields.next()?.expect(0x30)?;
    // A Name that cannot be re-written (nested past the bound, or a
    // constructed value that is no run of elements) is kept as written.
    let written = fields.next()?.expect(0x30)?;
    let issuer = canonical(&written).unwrap_or_else(|| written.full.to_vec());
    let time = |node: &lenient_framing::Frame<'_>| {
        // A constructed time (0x37, 0x38) never reads as one here.
        matches!(node.tag, 0x17 | 0x18).then_some(())?;
        let time = <x509_cert::time::Time as ::der::Decode>::from_der(&canonical(node)?).ok()?;
        Some(time.to_unix_duration().as_secs())
    };
    // A time, even one whose content does not read, is what follows the
    // issuer in a CRL; anything else is no CRL (a v1 certificate's validity
    // is a SEQUENCE there). OpenSSL also reads a constructed time, which does
    // not read here and so counts as the newest.
    let node = fields.next_if(|f| matches!(f.tag, 0x17 | 0x18 | 0x37 | 0x38))?;
    let this_update = time(node);
    let next_update = fields
        .next_if(|f| matches!(f.tag, 0x17 | 0x18 | 0x37 | 0x38))
        .and_then(time);
    Some(Lenient {
        outer,
        read: LenientRead {
            issuer,
            written: written.full.to_vec(),
            this_update,
            next_update,
        },
    })
}

fn validate(bytes: &[u8], kind: Kind, index: usize) -> Result<(), TrustLoadError> {
    let mut of_a_visible_string = false;
    let parsed = match kind {
        Kind::Crl => crate::oid::crl_from_der(bytes).map(|_| ()).map_err(|e| {
            of_a_visible_string = e.kind() == crate::universal_string::NAME_WITH_A_VISIBLE_STRING;
            (Code::InvalidEncoding, crate::compat_error(e))
        }),
        _ => crate::oid::certificate_from_der(bytes)
            .map(|_| ())
            .map_err(|e| match e {
                CertificateError::Limit(_) => (Code::LimitExceeded, e.into()),
                CertificateError::Der(_) => (Code::InvalidEncoding, e.into()),
            }),
    };
    parsed.map_err(|(code, e)| {
        let mut error = TrustLoadError::new(kind, code, Some(index), Some(e));
        error.of_a_visible_string = of_a_visible_string;
        error
    })?;
    if kind != Kind::Crl {
        // The anchor rssig's path builder reads (PATH-011): a root it cannot
        // read is refused here, so no verification with the store fails on
        // it later.
        let anchor = super::rssig_path::read_anchor(bytes);
        // Test builds only: webpki must read the root alike.
        #[cfg(feature = "path-differential")]
        super::differential::compare_root::<super::webpki_path::Webpki, _>(bytes, &anchor);
        anchor.map_err(|e| {
            TrustLoadError::new(
                kind,
                Code::UnsupportedAnchor,
                Some(index),
                Some(anyhow::anyhow!("{}", e.text())),
            )
        })?;
    }
    Ok(())
}

fn decode_input(bytes: &[u8], kind: Kind) -> Result<Vec<Vec<u8>>, TrustLoadError> {
    let input = bytes.trim_ascii_end();
    let mut at = input.len() - input.trim_ascii_start().len();
    if at == input.len() {
        return Err(TrustLoadError::new(kind, Code::EmptyInput, None, None));
    }
    if !input[at..].starts_with(b"-----BEGIN") {
        // DER must be exact; only PEM permits surrounding ASCII whitespace.
        validate(bytes, kind, 1)?;
        return Ok(vec![bytes.to_vec()]);
    }
    let label = if kind == Kind::Crl {
        "X509 CRL"
    } else {
        "CERTIFICATE"
    };
    let header = format!("-----BEGIN {label}-----");
    let footer = format!("-----END {label}-----");
    let mut pending = Vec::new();
    while at < input.len() {
        let index = pending.len() + 1;
        let decoded = (|| -> anyhow::Result<_> {
            let rest = &input[at..];
            ensure!(
                rest.starts_with(header.as_bytes()),
                "expected {label} PEM label; unexpected data"
            );
            // A marker starts its line (TRUST-006): whitespace before it on
            // that line, or an END marker, is not a block boundary. A line
            // ends at LF (CRLF included); a bare CR ends none (TRUST-009).
            ensure!(
                at == 0 || input[at - 1] == b'\n',
                "{label} PEM BEGIN marker does not start its line"
            );
            // The END marker is looked for after the BEGIN marker, never in
            // the dashes that close it (TRUST-002).
            let end = rest[header.len()..]
                .windows(footer.len())
                .position(|w| w == footer.as_bytes())
                .ok_or_else(|| anyhow::anyhow!("unterminated {label} PEM block"))?
                + header.len()
                + footer.len();
            let decoded = pem_body(&rest[..end], &header, &footer)
                .map_err(|e| anyhow::anyhow!("invalid {label} PEM: {e}"))?;
            Ok((decoded, end))
        })()
        .map_err(|e| TrustLoadError::new(kind, Code::InvalidEncoding, Some(index), Some(e)))?;
        let (decoded, end) = decoded;
        let after = &input[at + end..];
        at = input.len() - after.trim_ascii_start().len();
        validate(&decoded, kind, index)?;
        pending.push(decoded);
    }
    Ok(pending)
}

/// OpenSSL reads a line in pieces of this many bytes (`BIO_gets` with its
/// 255-byte buffer), and a piece of only spaces and tabs that starts a line
/// is a blank line to it (TRUST-009).
const OPENSSL_PIECE: usize = 254;

/// The DER of one PEM block, `block` from the first byte of its BEGIN marker
/// to the last of its END marker, which does not overlap it (TRUST-009):
/// what OpenSSL and bc-java both read, and no more. A line ends at LF, and
/// within a line a CR is whitespace as a space and a tab are (`blank`), so
/// CRLF, CR CR LF and a CR inside a line read alike; a CR before the END
/// marker, on its line, does not. The BEGIN marker's line holds nothing more
/// but whitespace, and is shorter than OpenSSL's piece. One line of
/// whitespace alone, or empty, may stand before the first Base64 line; with
/// it, as OpenSSL reads such a body, every line but the last is 64 bytes
/// wide and the last at most 64, counting whitespace before and among the
/// characters but not after them. Without it, the
/// Base64 lines are of any width, with whitespace anywhere among their
/// characters. No line starts with a run of whitespace as long as
/// OpenSSL's piece, no line after the first Base64 line is empty or blank,
/// and the END marker starts its line. Anything else refuses the block: a
/// second line before the body, a form feed or vertical tab, any other
/// character. The Base64 is decoded as base64ct's padded, canonical
/// alphabet, so a misplaced `=` and bits that no octet uses refuse it too.
fn pem_body(block: &[u8], header: &str, footer: &str) -> anyhow::Result<Vec<u8>> {
    use base64ct::{Base64, Encoding};
    let blank = |b: &u8| matches!(b, b' ' | b'\t' | b'\r');
    let all_blank = |line: &[u8]| line.iter().all(blank);
    let inner = &block[header.len()..block.len() - footer.len()];
    let raw: Vec<&[u8]> = inner.split(|&b| b == b'\n').collect();
    // `raw` has the rest of the BEGIN marker's line first and what stands
    // before the END marker on its line last, which must be empty: OpenSSL
    // finds the END marker only at the start of a line.
    let Some((before_end, ended)) = raw.split_last() else {
        unreachable!("split yields one segment at least");
    };
    let Some((after_begin, body)) = ended.split_first() else {
        anyhow::bail!("the BEGIN and END markers share a line");
    };
    ensure!(
        before_end.is_empty(),
        "the END marker does not start its line"
    );
    ensure!(
        header.len() + after_begin.len() < OPENSSL_PIECE,
        "a BEGIN marker line of {} bytes",
        header.len() + after_begin.len()
    );
    ensure!(all_blank(after_begin), "text after the BEGIN marker");
    for line in body {
        ensure!(
            line.iter().take_while(|b| blank(b)).count() < OPENSSL_PIECE,
            "a line that starts with {OPENSSL_PIECE} bytes of whitespace or more"
        );
    }
    let (spaced, body) = match body.split_first() {
        Some((first, rest)) if all_blank(first) => (true, rest),
        _ => (false, body),
    };
    let mut base64 = Vec::new();
    for (index, line) in body.iter().enumerate() {
        ensure!(!all_blank(line), "an empty line inside the body");
        let line = if spaced {
            let text = &line[..line.len() - line.iter().rev().take_while(|b| blank(b)).count()];
            let last = index + 1 == body.len();
            ensure!(
                text.len() == 64 || (last && text.len() < 64),
                "a line {} bytes wide after a blank line",
                text.len()
            );
            text
        } else {
            line
        };
        base64.extend(line.iter().copied().filter(|b| !blank(b)));
    }
    let base64 = core::str::from_utf8(&base64)?;
    Base64::decode_vec(base64).map_err(|e| anyhow::anyhow!("{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &[u8] = include_bytes!("../../../tests/fixtures/root.der");
    const CRL: &[u8] = include_bytes!("../../../tests/fixtures/good.crl");

    /// CRL-061: the envelope of a body that does not load.
    #[cfg(feature = "retrieval")]
    mod refused {
        use super::super::*;
        use ::der::{Decode, Encode, pem::LineEnding};

        const PADDED: &[u8] =
            include_bytes!("../../../tests/fixtures/crl-issuer-extension-oid-padded-revoked.crl");
        const OLDER: &[u8] =
            include_bytes!("../../../tests/fixtures/crl-issuer-extension-oid-padded-older.crl");
        const GOOD: &[u8] = include_bytes!("../../../tests/fixtures/path-issuer.crl");

        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            assert!(body.len() < 128);
            [&[tag, body.len() as u8][..], body].concat()
        }

        #[test]
        fn a_pem_marker_is_compared_only_where_its_first_octet_stands() {
            // BUILD-T032: finding the blocks of a body costs a comparison only
            // at a marker's first octet. The count is exact, so that no one of
            // the three searches can go back to every offset, or leave
            // `starts`, unseen.
            const BLOCK: &str = "-----BEGIN X509 CRL-----x-----END X509 CRL-----";
            let asked = core::cell::Cell::new(0);
            let starts = |tail: &[u8], marker: &[u8]| {
                assert_eq!(tail.first(), marker.first());
                asked.set(asked.get() + 1);
                tail.starts_with(marker)
            };
            let zeros = [0; 4096];
            assert_eq!(pem_blocks(&zeros, starts).count(), 0);
            assert_eq!(asked.get(), 0);
            let body = [&zeros[..], BLOCK.as_bytes(), &zeros].concat();
            let blocks: Vec<&[u8]> = pem_blocks(&body, starts).collect();
            assert_eq!(blocks, [BLOCK.as_bytes()]);
            // The header at its first hyphen; the footer at the header's ten
            // and its own first; the nearest header, backwards, at all twenty.
            assert_eq!(asked.get(), 1 + 11 + 20);
        }

        #[test]
        fn an_envelope_is_handed_over_as_it_is_read_and_only_if_its_issuer_is_claimed() {
            // CRL-062: a body rssig reads without having loaded it costs one
            // block of memory whatever its size, and is read no further than
            // the sink wants; a block whose issuer is not claimed is not kept.
            let block = |der: &[u8]| {
                let base64 = <base64ct::Base64 as base64ct::Encoding>::encode_string(der);
                format!("-----BEGIN X509 CRL-----\n{base64}\n-----END X509 CRL-----\n")
            };
            let body = [block(PADDED), block(OLDER), block(PADDED)].concat();
            let mut seen = 0;
            refused_crls_each(body.as_bytes(), &|_| false, &|_| true, &mut |_| {
                seen += 1;
                seen < 2
            });
            assert_eq!(seen, 2, "stops when the sink says so");
            let mut seen = 0;
            refused_crls_each(body.as_bytes(), &|_| false, &|_| false, &mut |_| {
                seen += 1;
                true
            });
            assert_eq!(seen, 0, "an issuer not claimed is not read further");
            let mut seen = 0;
            refused_crls_each(body.as_bytes(), &|_| false, &|_| true, &mut |_| {
                seen += 1;
                true
            });
            assert_eq!(seen, 3);
        }

        #[test]
        fn refused_crls_read_the_envelope_of_a_body_that_does_not_load() {
            let good = crate::x509_model::CertificateList::from_der(GOOD).unwrap();
            assert!(crate::oid::crl_from_der(PADDED).is_err());
            let seconds = |time: x509_cert::time::Time| time.to_unix_duration().as_secs();
            let read = refused_crls(PADDED, &|_| false);
            assert_eq!(
                read,
                [RefusedCrl {
                    issuer: good.tbs_cert_list.issuer.to_der().unwrap(),
                    this_update: Some(seconds(good.tbs_cert_list.this_update)),
                    next_update: good.tbs_cert_list.next_update.map(seconds),
                    blocks: Some(vec![crate::crypto::Hash::Sha256.digest(PADDED)]),
                    joined: false,
                }]
            );
            // CRL-071: a date before 1970 is not read here, so it blocks as the
            // newest and as one that has not expired.
            // In DER and in lengths that are not (the lenient reader) alike.
            let mut early = PADDED.to_vec();
            let list = &good.tbs_cert_list;
            for time in [Some(list.this_update), list.next_update] {
                let written = time.unwrap().to_der().unwrap();
                let at = early
                    .windows(written.len())
                    .position(|at| at == written)
                    .unwrap();
                early[at + 2..at + 6].copy_from_slice(match written[0] {
                    0x17 => b"5001",
                    _ => b"1950",
                });
            }
            let body = crate::der::take(&mut &early[..]).unwrap().body;
            let indefinite = [&[0x30, 0x80], body, &[0, 0]].concat();
            for early in [early, indefinite] {
                let [read] = refused_crls(&early, &|_| false).try_into().unwrap();
                assert_eq!((read.this_update, read.next_update), (None, None));
                assert!(read.could_count(i64::MAX - 1, 5));
            }
            // A CRL that loads has an envelope too: the caller asks only after
            // the loader refused the body.
            assert_eq!(refused_crls(GOOD, &|_| false).len(), 1);
            // Octets after a DER body do not hide it; a body that is no CRL
            // envelope says nothing.
            assert_eq!(
                refused_crls(&[PADDED, &[0][..]].concat(), &|_| false).len(),
                1
            );
            for body in [
                b"<html>not found</html>".as_slice(),
                b"",
                &PADDED[..PADDED.len() - 1],
                &tlv(0x30, &[]),
                // A tbsCertList with no issuer.
                &tlv(
                    0x30,
                    &[tlv(0x30, &tlv(0x30, &[])), tlv(0x30, &[]), tlv(0x03, &[0])].concat(),
                ),
            ] {
                assert!(refused_crls(body, &|_| false).is_empty(), "{body:02x?}");
            }
        }

        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        const UNUSED_BITS: &[u8] =
            include_bytes!("../../../tests/fixtures/crl-issuer-revoked-trailing-bits.pem");

        /// `base64` as PEM at 64 columns.
        fn pem_of(base64: &str) -> String {
            let lines: Vec<&str> = base64
                .as_bytes()
                .chunks(64)
                .map(|line| core::str::from_utf8(line).unwrap())
                .collect();
            format!(
                "-----BEGIN X509 CRL-----\n{}\n-----END X509 CRL-----\n",
                lines.join("\n")
            )
        }

        /// CRL-061: the base64 of a CRL whose last quantum is padded, and
        /// the bits of its last character that no octet uses.
        fn padded_base64(der: &[u8]) -> (Vec<u8>, usize, usize) {
            let base64 = <base64ct::Base64 as base64ct::Encoding>::encode_string(der).into_bytes();
            let padding = base64.iter().rev().take_while(|c| **c == b'=').count();
            let unused = match padding {
                1 => 0b11,
                2 => 0b1111,
                _ => 0,
            };
            let last = base64.len() - padding - 1;
            (base64, last, unused)
        }

        /// CRL-061: the committed fixture is refused by the loader for the
        /// bit it sets alone (cleared, the same text loads), and its envelope
        /// is read.
        #[test]
        fn a_crl_with_an_unused_base64_bit_set_is_read_but_not_loaded() {
            let pem = core::str::from_utf8(UNUSED_BITS).unwrap();
            let loads = |text: &str| crate::trust::TrustStore::default().add_crl(text.as_bytes());
            assert!(loads(pem).is_err());
            // The last character before the padding, with the bit cleared.
            let clear = pem.replace("W6mR=", "W6mQ=");
            assert_ne!(clear, pem);
            assert!(loads(&clear).is_ok());
            let read = refused_crls(UNUSED_BITS, &|_| false);
            assert_eq!(read.len(), 1);
            let clean = refused_crls(clear.as_bytes(), &|_| false);
            assert_eq!(read, clean, "the bit changes nothing that is read");
            assert_eq!(
                read[0].issuer,
                crate::x509_model::CertificateList::from_der(GOOD)
                    .unwrap()
                    .tbs_cert_list
                    .issuer
                    .to_der()
                    .unwrap()
            );
        }

        /// CRL-061: every setting of the unused bits, after one `=` and
        /// after two, reads the same envelope; with no padding there are none.
        #[test]
        fn every_setting_of_the_unused_base64_bits_reads_alike() {
            let want = refused_crls(PADDED, &|_| false);
            assert_eq!(want.len(), 1);
            // PADDED is 218 octets; the octets after a DER body do not hide it,
            // and give the last quantum one `=`, none and two.
            for (extra, padded) in [(0usize, true), (1, false), (2, true)] {
                let der = [PADDED, &[0u8; 2][..extra]].concat();
                let (base64, last, unused) = padded_base64(&der);
                assert_eq!(unused != 0, padded, "{extra} octets after the DER");
                let value = ALPHABET.iter().position(|c| *c == base64[last]).unwrap();
                assert_eq!(value & unused, 0, "the bits are clear as encoded");
                for bits in (0..=unused).filter(|bits| bits & !unused == 0) {
                    let mut text = base64.clone();
                    text[last] = ALPHABET[value | bits];
                    let body = pem_of(core::str::from_utf8(&text).unwrap());
                    assert_eq!(
                        refused_crls(body.as_bytes(), &|_| false),
                        want,
                        "{extra} octets after the DER, bits {bits:#b}"
                    );
                }
            }
        }

        /// CRL-061: a last quantum with no padding has no unused bits, so it is
        /// decoded as it is: the marker stands for the exact octets the base64
        /// writes (a regression that cleared bits there would change the last
        /// octet of the signature and so the marker's hash).
        #[test]
        fn an_unpadded_last_quantum_is_decoded_as_it_is() {
            use base64ct::{Base64, Encoding};
            let many = include_bytes!("../../../tests/fixtures/crl-issuer-65-crls.pem");
            let text = core::str::from_utf8(many).unwrap();
            let mut checked = 0;
            for block in text.split_inclusive("-----END X509 CRL-----\n") {
                let base64: String = block.lines().filter(|l| !l.starts_with("-----")).collect();
                let last = ALPHABET
                    .iter()
                    .position(|c| *c == *base64.as_bytes().last().unwrap());
                // Only a block with no padding whose last character has low bits.
                let Some(last) = last.filter(|v| v & 0b11 != 0) else {
                    continue;
                };
                let der = Base64::decode_vec(&base64).unwrap();
                let read = refused_crls(block.as_bytes(), &|_| false);
                assert_eq!(read.len(), 1);
                assert_eq!(
                    read[0].blocks,
                    Some(vec![crate::crypto::Hash::Sha256.digest(&der)]),
                    "last character {last}"
                );
                checked += 1;
            }
            assert!(checked > 0, "the fixture holds no such block");
        }

        /// CRL-061: nothing else in the base64 is read more leniently.
        #[test]
        fn the_envelope_reader_stays_strict_about_the_rest_of_the_base64() {
            let (base64, last, _) = padded_base64(PADDED);
            let base64 = String::from_utf8(base64).unwrap();
            assert!(base64.ends_with('='), "{base64}");
            assert!(!refused_crls(pem_of(&base64).as_bytes(), &|_| false).is_empty());
            // A character outside the alphabet, padding cut off, padding in
            // the middle, and padding where the length does not call for it.
            for broken in [
                format!("!{}", &base64[1..]),
                format!("{}-{}", &base64[..last], &base64[last + 1..]),
                base64.trim_end_matches('=').to_owned(),
                format!("{}={}", &base64[..8], &base64[8..]),
                format!("{base64}="),
                format!("{base64}A"),
            ] {
                assert!(
                    refused_crls(pem_of(&broken).as_bytes(), &|_| false).is_empty(),
                    "{broken}"
                );
            }
        }

        #[test]
        fn a_footer_in_the_header_is_no_block_and_does_not_panic() {
            // TRUST-002: an END marker overlapping the dashes that close the
            // BEGIN marker, with up to five dashes between them; a CRL source
            // can send it, and `crl_issuers` reads every fetched body.
            for dashes in 0..=5 {
                let body = format!(
                    "-----BEGIN X509 CRL-{}----END X509 CRL-----\n",
                    "-".repeat(dashes)
                );
                assert!(crl_issuers(body.as_bytes()).is_empty(), "{body}");
                assert!(
                    refused_crls(body.as_bytes(), &|_| false).is_empty(),
                    "{body}"
                );
                let error = crate::trust::TrustStore::default()
                    .add_crl(body.as_bytes())
                    .unwrap_err();
                assert_eq!(
                    (error.code(), error.entry_index()),
                    (crate::trust::TrustLoadErrorCode::InvalidEncoding, Some(1)),
                    "{body}"
                );
            }
        }

        #[test]
        fn a_refused_body_is_read_per_pem_block() {
            let pem =
                |der: &[u8]| ::der::pem::encode_string("X509 CRL", LineEnding::LF, der).unwrap();
            let body = [pem(PADDED), pem(OLDER), pem(GOOD)].concat();
            let read = refused_crls(body.as_bytes(), &|_| false);
            assert_eq!(read.len(), 3);
            assert!(read[1].this_update < read[0].this_update);
            // A header with no footer of its own does not hide the block after it.
            let stray = format!("-----BEGIN X509 CRL-----\nnot a block\n{}", pem(PADDED));
            assert_eq!(refused_crls(stray.as_bytes(), &|_| false).len(), 1);
            // The loader reads Base64 lines of any width and CRLF endings,
            // and refuses bare-CR endings, an empty line inside a body and
            // RFC 1421 header lines (TRUST-009); a CRL it would load is read
            // all the same in each framing, and it is the framing alone that
            // the loader refuses.
            let base64 = ::der::pem::encode_string("X509 CRL", LineEnding::LF, GOOD)
                .unwrap()
                .lines()
                .filter(|line| !line.starts_with("-----"))
                .collect::<String>();
            assert!(crate::trust::TrustStore::default().add_crl(GOOD).is_ok());
            let wrap = |width: usize, ending: &str, header: &str| {
                let wrapped = base64
                    .as_bytes()
                    .chunks(width)
                    .map(|line| core::str::from_utf8(line).unwrap())
                    .collect::<Vec<_>>()
                    .join(ending);
                format!(
                    "-----BEGIN X509 CRL-----{ending}{header}{wrapped}{ending}-----END X509 CRL-----{ending}"
                )
            };
            // Each with whether the loader refuses it: the line endings
            // alone it reads, so those are read here as it reads them.
            for (body, refused) in [
                (wrap(76, "\n", ""), false),
                (wrap(40, "\n", ""), false),
                (wrap(base64.len(), "\n", ""), false),
                (wrap(64, "\r\n", ""), false),
                (wrap(64, "\r", ""), true),
                (wrap(64, "\n\n", ""), true),
                (wrap(64, "\r\n\r\n", ""), true),
                (wrap(64, "\n", "Proc-Type: 4,ENCRYPTED\n\n"), true),
                (wrap(64, "\r", "Comment: a CRL\r\r"), true),
            ] {
                let loads = crate::trust::TrustStore::default()
                    .add_crl(body.as_bytes())
                    .is_ok();
                assert_eq!(loads, !refused, "{body:?}");
                assert_eq!(
                    refused_crls(body.as_bytes(), &|_| false).len(),
                    1,
                    "{body:?}"
                );
            }
            // A DER CRL that holds a PEM header's bytes, or is followed by a
            // complete PEM block (of anything), is still read as DER.
            let mut der_with_header = PADDED.to_vec();
            der_with_header.extend_from_slice(b"-----BEGIN X509 CRL-----");
            assert_eq!(refused_crls(&der_with_header, &|_| false).len(), 1);
            let mut der_then_pem = PADDED.to_vec();
            der_then_pem
                .extend_from_slice(b"-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n");
            assert_eq!(refused_crls(&der_then_pem, &|_| false).len(), 1);
            // A block that does not decode is left out, and what follows it is
            // still read, as is a CRL after other text or another PEM label.
            let broken = format!(
                "{}-----BEGIN X509 CRL-----\n!\n-----END X509 CRL-----\n{}",
                pem(PADDED),
                pem(OLDER)
            );
            assert_eq!(refused_crls(broken.as_bytes(), &|_| false).len(), 2);
            let certificate = ::der::pem::encode_string(
                "CERTIFICATE",
                LineEnding::LF,
                include_bytes!("../../../tests/fixtures/root.der"),
            )
            .unwrap();
            for body in [
                format!("Subject: a CRL\n\n{}", pem(PADDED)),
                format!("{certificate}{}", pem(PADDED)),
            ] {
                assert!(
                    crate::trust::TrustStore::default()
                        .add_crl(body.as_bytes())
                        .is_err()
                );
                assert_eq!(refused_crls(body.as_bytes(), &|_| false).len(), 1, "{body}");
            }
        }

        /// The loader wants DER exact; a body it refused for its framing is
        /// still read, unless the CRL is one the store holds.
        #[test]
        fn a_der_body_is_read_through_its_framing_unless_it_is_held() {
            for body in [
                [b" \n".as_slice(), PADDED].concat(),
                [PADDED, b"\n".as_slice()].concat(),
            ] {
                assert_eq!(refused_crls(&body, &|_| false).len(), 1);
                assert!(refused_crls(&body, &|der| der == PADDED).is_empty());
            }
            // A DER body whose last octet is white space in ASCII is not cut.
            let name = tlv(0x30, &tlv(0x31, &tlv(0x30, b"\x06\x03\x55\x04\x03")));
            let alg = tlv(0x30, &tlv(0x06, &[0x2a, 0x03, 0x04]));
            let tbs = [alg.clone(), name.clone(), tlv(0x17, b"270115075820Z")].concat();
            let ends_in_space = tlv(
                0x30,
                &[tlv(0x30, &tbs), alg, tlv(0x03, &[0, 0x20])].concat(),
            );
            assert_eq!(refused_crls(&ends_in_space, &|_| false).len(), 1);
            // One block of a bundle held, the other not.
            let pem =
                |der: &[u8]| ::der::pem::encode_string("X509 CRL", LineEnding::LF, der).unwrap();
            let body = [pem(PADDED), pem(OLDER)].concat();
            let read = refused_crls(body.as_bytes(), &|der| der == PADDED);
            assert_eq!(read.len(), 1);
            assert_eq!(read[0], refused_crls(OLDER, &|_| false)[0]);
        }

        #[test]
        fn an_envelope_with_unreadable_times_counts_as_newest() {
            let name = tlv(0x30, &tlv(0x31, &tlv(0x30, b"\x06\x03\x55\x04\x03")));
            let alg = tlv(0x30, &tlv(0x06, &[0x2a, 0x03, 0x04]));
            let wrap = |tbs: &[u8]| {
                tlv(
                    0x30,
                    &[tlv(0x30, tbs), alg.clone(), tlv(0x03, &[0])].concat(),
                )
            };
            // A thisUpdate that is a time whose content does not read; with no
            // time after the issuer (or another type, as a v1 certificate's
            // validity SEQUENCE) the block is no CRL envelope at all.
            for tbs in [
                [alg.clone(), name.clone(), tlv(0x05, &[])].concat(),
                [alg.clone(), name.clone(), tlv(0x30, &[])].concat(),
                [alg.clone(), name.clone()].concat(),
            ] {
                assert!(refused_crls(&wrap(&tbs), &|_| false).is_empty());
            }
            for (tbs, next) in [
                (
                    [alg.clone(), name.clone(), tlv(0x17, b"not a time!")].concat(),
                    None,
                ),
                (
                    [
                        alg.clone(),
                        name.clone(),
                        tlv(0x17, b"not a time!"),
                        tlv(0x17, b"270115075820Z"),
                    ]
                    .concat(),
                    Some(1_799_999_900),
                ),
            ] {
                let [ref read] = refused_crls(&wrap(&tbs), &|_| false)[..] else {
                    panic!("one envelope");
                };
                assert_eq!((read.this_update, read.next_update), (None, next));
                assert_eq!(read.issuer, name);
                assert!(read.could_count(i64::MAX - 1, 5));
            }
        }

        /// How a test writes the length of one element (CRL-T113).
        #[derive(Clone, Copy)]
        enum Style {
            /// Definite, in the long form with four octets.
            Padded,
            /// Indefinite when the element is constructed, else padded.
            Indefinite,
        }

        fn styled(tag: u8, body: &[u8], style: Option<Style>) -> Vec<u8> {
            match style {
                None if body.len() < 128 => [&[tag, body.len() as u8][..], body].concat(),
                None if body.len() < 256 => [&[tag, 0x81, body.len() as u8][..], body].concat(),
                None => {
                    let len = (body.len() as u32).to_be_bytes();
                    let first = len.iter().position(|b| *b != 0).unwrap();
                    [&[tag, 0x80 | (4 - first) as u8][..], &len[first..], body].concat()
                }
                Some(Style::Indefinite) if tag & 0x20 != 0 => {
                    [&[tag, 0x80][..], body, &[0, 0]].concat()
                }
                Some(_) => {
                    let len = u32::try_from(body.len()).unwrap().to_be_bytes();
                    [&[tag, 0x84][..], &len, body].concat()
                }
            }
        }

        /// `der` with the elements `style` names written in that style, the
        /// others in DER. The names are those of the envelope.
        fn rebuilt(der: &[u8], style: &dyn Fn(&str) -> Option<Style>) -> Vec<u8> {
            use crate::der::one;
            const FIELDS: [&str; 7] = [
                "version",
                "signature",
                "issuer",
                "this_update",
                "next_update",
                "revoked",
                "extensions",
            ];
            let outer = one(der, 0x30).unwrap().children().unwrap();
            let fields = outer[0].children().unwrap();
            assert_eq!(fields.len(), FIELDS.len());
            let tbs = fields
                .iter()
                .zip(FIELDS)
                .flat_map(|(node, name)| styled(node.tag, node.body, style(name)))
                .collect::<Vec<_>>();
            styled(
                0x30,
                &[
                    styled(0x30, &tbs, style("tbs")),
                    outer[1].full.to_vec(),
                    outer[2].full.to_vec(),
                ]
                .concat(),
                style("outer"),
            )
        }

        /// The content of `node` with every element in it written in `style`.
        fn all_styled_body(node: &crate::der::Node<'_>, style: Style) -> Vec<u8> {
            node.children()
                .unwrap()
                .iter()
                .flat_map(|child| all_styled(child, style))
                .collect()
        }

        /// Every element of `node` written in `style`, as far down as it goes.
        fn all_styled(node: &crate::der::Node<'_>, style: Style) -> Vec<u8> {
            let body = if node.tag & 0x20 == 0 {
                node.body.to_vec()
            } else {
                node.children()
                    .unwrap()
                    .iter()
                    .flat_map(|child| all_styled(child, style))
                    .collect()
            };
            styled(node.tag, &body, Some(style))
        }

        /// CRL-T113: the loader refuses a length that is not DER's, and
        /// OpenSSL and Bouncy Castle read it, so the envelope is read through
        /// it, at each element it stands in, whichever the style.
        #[test]
        fn lengths_that_are_not_der_are_read_wherever_the_envelope_has_one() {
            let expected = refused_crls(PADDED, &|_| false);
            let [ref want] = expected[..] else {
                panic!("one envelope");
            };
            assert_eq!(rebuilt(PADDED, &|_| None), PADDED);
            // The loader refuses each, and each is the same envelope.
            for style in [Style::Padded, Style::Indefinite] {
                for named in [
                    "outer",
                    "tbs",
                    "version",
                    "signature",
                    "issuer",
                    "this_update",
                    "next_update",
                    "revoked",
                    "extensions",
                ] {
                    let der = rebuilt(PADDED, &|name| (name == named).then_some(style));
                    assert!(
                        crate::trust::TrustStore::default().add_crl(&der).is_err(),
                        "{named}"
                    );
                    let read = refused_crls(&der, &|_| false);
                    // One envelope, and the issuer as written beside it when
                    // it is the issuer that is not DER.
                    assert_eq!(read.len(), if named == "issuer" { 2 } else { 1 }, "{named}");
                    let got = &read[0];
                    assert_eq!(
                        (&got.issuer, got.this_update, got.next_update),
                        (&want.issuer, want.this_update, want.next_update),
                        "{named}"
                    );
                    // The block is named by its own length in minimal form and
                    // the rest as written: the DER the store would hold if it
                    // loaded it when only the outer length is not DER's.
                    let name: &[u8] = if named == "outer" { PADDED } else { &der };
                    assert_eq!(
                        got.blocks,
                        Some(vec![crate::crypto::Hash::Sha256.digest(name)]),
                        "{named}"
                    );
                }
                // All the envelope at once, then every element of the CRL.
                let all = rebuilt(PADDED, &|_| Some(style));
                assert_eq!(refused_crls(&all, &|_| false)[0].issuer, want.issuer);
                let whole = all_styled(&crate::der::one(PADDED, 0x30).unwrap(), style);
                let read = refused_crls(&whole, &|_| false);
                assert_eq!(read.len(), 2);
                assert_eq!(read[0].issuer, want.issuer);
                assert_eq!(read[0].this_update, want.this_update);
            }
            // The framing of a block that does not read is no envelope: an
            // indefinite SEQUENCE with no end, or one with an element cut
            // short, and a length past the body.
            let indefinite = rebuilt(PADDED, &|name| {
                (name == "outer").then_some(Style::Indefinite)
            });
            assert_eq!(refused_crls(&indefinite, &|_| false).len(), 1);
            assert!(refused_crls(&indefinite[..indefinite.len() - 2], &|_| false).is_empty());
            assert!(refused_crls(&indefinite[..indefinite.len() - 3], &|_| false).is_empty());
            // A time whose own length is padded still reads.
            let padded_time = rebuilt(PADDED, &|name| {
                (name == "this_update").then_some(Style::Padded)
            });
            assert_eq!(
                refused_crls(&padded_time, &|_| false)[0].this_update,
                want.this_update
            );
            assert!(want.this_update.is_some());
            // A copy of a CRL the store holds (as DER) is not read again.
            assert!(refused_crls(&indefinite, &|der| der == PADDED).is_empty());
        }

        /// CRL-T113: what the review of the first push found the reader to get
        /// wrong, each pinned against a body main read.
        #[test]
        fn the_envelope_reader_keeps_what_the_strict_reader_read() {
            let want = refused_crls(PADDED, &|_| false);
            let fields = |extra: usize| {
                let outer = crate::der::one(PADDED, 0x30).unwrap().children().unwrap();
                let tbs = outer[0].children().unwrap();
                let body = [
                    tbs.iter().flat_map(|n| n.full.to_vec()).collect::<Vec<_>>(),
                    [5, 0].repeat(extra),
                ]
                .concat();
                (outer, body)
            };
            // A tbsCertList with more than 16 elements read before.
            let (outer, body) = fields(12);
            let many = styled(
                0x30,
                &[
                    styled(0x30, &body, None),
                    outer[1].full.to_vec(),
                    outer[2].full.to_vec(),
                ]
                .concat(),
                None,
            );
            assert_eq!(refused_crls(&many, &|_| false).len(), 1);
            // An issuer that cannot be re-written is kept as written: an
            // element nested past the bound, and a constructed value that is
            // no run of elements.
            let (outer, _) = fields(0);
            let tbs = outer[0].children().unwrap();
            for value in [
                (0..20).fold(vec![5, 0], |inner, _| styled(0x30, &inner, None)),
                vec![0xa0, 2, 0xff, 0xff],
            ] {
                let attribute = styled(0x30, &[vec![6, 3, 0x55, 4, 3], value].concat(), None);
                let issuer = styled(0x30, &styled(0x31, &attribute, None), None);
                let body = [
                    tbs[..2]
                        .iter()
                        .flat_map(|n| n.full.to_vec())
                        .collect::<Vec<_>>(),
                    issuer.clone(),
                    tbs[3..].iter().flat_map(|n| n.full.to_vec()).collect(),
                ]
                .concat();
                let der = styled(
                    0x30,
                    &[
                        styled(0x30, &body, None),
                        outer[1].full.to_vec(),
                        outer[2].full.to_vec(),
                    ]
                    .concat(),
                    None,
                );
                let read = refused_crls(&der, &|_| false);
                assert_eq!(read.len(), 1);
                assert_eq!(read[0].issuer, issuer);
            }
            // A constructed signature BIT STRING, which both references read.
            let signature = crate::der::one(PADDED, 0x30).unwrap().children().unwrap()[2];
            let constructed = styled(0x23, signature.full, None);
            let outer = crate::der::one(PADDED, 0x30).unwrap().children().unwrap();
            let der = styled(
                0x30,
                &[outer[0].full, outer[1].full, &constructed].concat(),
                None,
            );
            let read = refused_crls(&der, &|_| false);
            assert_eq!(read.len(), 1);
            assert_eq!(read[0].issuer, want[0].issuer);
            assert_eq!(read[0].this_update, want[0].this_update);
            // A constructed time is read as a time that does not read, which
            // counts as the newest.
            let (outer, _) = fields(0);
            let tbs = outer[0].children().unwrap();
            let body = [
                tbs[..3]
                    .iter()
                    .flat_map(|n| n.full.to_vec())
                    .collect::<Vec<_>>(),
                styled(0x37, tbs[3].full, None),
                tbs[4..].iter().flat_map(|n| n.full.to_vec()).collect(),
            ]
            .concat();
            let der = styled(
                0x30,
                &[
                    styled(0x30, &body, None),
                    outer[1].full.to_vec(),
                    outer[2].full.to_vec(),
                ]
                .concat(),
                None,
            );
            let read = refused_crls(&der, &|_| false);
            assert_eq!(
                (read[0].this_update, read[0].next_update),
                (None, want[0].next_update)
            );
        }

        /// A CRL from `parts` (tbsCertList fields, signatureAlgorithm, signature)
        /// in DER.
        fn crl_of(fields: &[Vec<u8>], algorithm: &[u8], signature: &[u8]) -> Vec<u8> {
            styled(
                0x30,
                &[
                    styled(0x30, &fields.concat(), None),
                    algorithm.to_vec(),
                    signature.to_vec(),
                ]
                .concat(),
                None,
            )
        }

        /// CRL-T113: a block the strict reader reads is read as it was, and
        /// held as it was, whatever the lenient reader makes of what is inside
        /// it: the exact bytes are its key, and an issuer written with inner
        /// lengths that are not DER's is claimed as written and, beside it,
        /// re-written.
        #[test]
        fn what_the_strict_reader_read_is_read_as_it_was() {
            let outer = crate::der::one(GOOD, 0x30).unwrap().children().unwrap();
            let fields: Vec<Vec<u8>> = outer[0]
                .children()
                .unwrap()
                .iter()
                .map(|n| n.full.to_vec())
                .collect();
            let want = refused_crls(GOOD, &|_| false);
            assert_eq!(want.len(), 1);
            // An issuer whose attribute value has an inner length that is not
            // DER's: an opaque SEQUENCE value the loader accepts in a Name.
            let issuer = vec![
                0x30, 0x10, 0x31, 0x0e, 0x30, 0x0c, 6, 3, 0x55, 4, 10, 0x30, 5, 4, 0x81, 2, 0x41,
                0x42,
            ];
            let at = fields.iter().position(|f| f == &want[0].issuer).unwrap();
            let mut with_issuer = fields.clone();
            with_issuer[at] = issuer.clone();
            let der = crl_of(&with_issuer, outer[1].full, outer[2].full);
            let read = refused_crls(&der, &|_| false);
            assert_eq!(read.len(), 2);
            assert_eq!(read[0].issuer, issuer);
            assert_eq!(
                read[1].issuer,
                [
                    0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 6, 3, 0x55, 4, 10, 0x30, 4, 4, 2, 0x41,
                    0x42
                ]
            );
            assert_eq!(read[0].blocks, read[1].blocks);
            assert_eq!(
                read[0].blocks,
                Some(vec![crate::crypto::Hash::Sha256.digest(&der)])
            );
            // A length that is not DER's below the first level of the
            // tbsCertList is read as before, though the DER it re-writes to is
            // a CRL the store holds: its marker stands, as it did.
            let last = fields.len() - 1;
            assert_eq!(crate::der::one(&fields[last], 0xa0).unwrap().tag, 0xa0);
            let extensions = crate::der::one(&fields[last], 0xa0)
                .unwrap()
                .children()
                .unwrap();
            let mut padded = fields.clone();
            padded[last] = styled(
                0xa0,
                &styled(0x30, extensions[0].body, Some(Style::Padded)),
                None,
            );
            let der = crl_of(&padded, outer[1].full, outer[2].full);
            assert!(crate::trust::TrustStore::default().add_crl(&der).is_err());
            let read = refused_crls(&der, &|d| d == GOOD);
            assert_eq!(read.len(), 1);
            assert_eq!(read[0].issuer, want[0].issuer);
            assert_eq!(read[0].this_update, want[0].this_update);
            // A CRL the store holds whose opaque inner content has a length
            // that is not DER's is held by its exact bytes.
            let params = [outer[1].body, &[0x30, 5, 4, 0x81, 2, 0x41, 0x42]].concat();
            let der = crl_of(&fields, &styled(0x30, &params, None), outer[2].full);
            assert!(crate::trust::TrustStore::default().add_crl(&der).is_ok());
            assert!(refused_crls(&der, &|d| d == der).is_empty());
        }

        /// CRL-T113: a copy of a CRL the store holds whose outer lengths alone
        /// are not DER's is that CRL: it is not read again and no marker
        /// stands for it (a loaded CRL is held as DER). One whose tbsCertList
        /// is not DER as written is another signed CRL (OpenSSL verifies over
        /// the bytes as written), named by what it is.
        #[test]
        fn a_copy_of_a_held_crl_with_other_lengths_is_held() {
            let held = |der: &[u8]| der == GOOD;
            assert!(refused_crls(GOOD, &held).is_empty());
            let outer = crate::der::one(GOOD, 0x30).unwrap();
            for style in [Style::Padded, Style::Indefinite] {
                let copy = styled(0x30, outer.body, Some(style));
                assert_ne!(copy, GOOD);
                assert!(refused_crls(&copy, &held).is_empty(), "held copy");
                // Another CRL written so is not held.
                assert_eq!(refused_crls(&copy, &|_| false).len(), 1);
                // Its tbsCertList written so too is not that CRL, and is named by
                // what it is: its own length in minimal form, the rest as written.
                let copy = all_styled(&outer, style);
                let read = refused_crls(&copy, &held);
                assert_eq!(read.len(), 2, "not held, its issuer written both ways");
                let name = styled(0x30, &all_styled_body(&outer, style), None);
                assert_ne!(name, copy);
                assert_eq!(
                    read[0].blocks,
                    Some(vec![crate::crypto::Hash::Sha256.digest(&name)])
                );
            }
        }

        /// CRL-T113: a block only the lenient reader reads claims its issuer
        /// as written beside the one with minimal lengths, as the strict
        /// reader's blocks do.
        #[test]
        fn a_lenient_block_claims_its_issuer_as_written_too() {
            let outer = crate::der::one(GOOD, 0x30).unwrap().children().unwrap();
            let fields: Vec<Vec<u8>> = outer[0]
                .children()
                .unwrap()
                .iter()
                .map(|n| n.full.to_vec())
                .collect();
            let issuer = vec![
                0x30, 0x10, 0x31, 0x0e, 0x30, 0x0c, 6, 3, 0x55, 4, 10, 0x30, 5, 4, 0x81, 2, 0x41,
                0x42,
            ];
            let mut fields = fields;
            let at = 2 - usize::from(fields[0][0] != 0x02);
            fields[at] = issuer.clone();
            let der = crl_of(&fields, outer[1].full, outer[2].full);
            let der = styled(
                0x30,
                crate::der::one(&der, 0x30).unwrap().body,
                Some(Style::Padded),
            );
            assert!(crate::trust::TrustStore::default().add_crl(&der).is_err());
            let read = refused_crls(&der, &|_| false);
            assert_eq!(read.len(), 2);
            assert_eq!(
                read[0].issuer,
                [
                    0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 6, 3, 0x55, 4, 10, 0x30, 4, 4, 2, 0x41,
                    0x42
                ]
            );
            assert_eq!(read[1].issuer, issuer);
            assert_eq!(read[0].blocks, read[1].blocks);
        }

        /// CRL-T122: the fixtures whose issuer holds a constructed string, one
        /// the strict reader reads and one only the lenient reader does, claim
        /// the issuer the string's segments make beside the ones they claimed.
        #[test]
        fn a_constructed_string_in_the_issuer_is_claimed_joined_too() {
            let want = refused_crls(
                include_bytes!("../../../tests/fixtures/crl-issuer-revoked-body-blank.pem"),
                &|_| false,
            );
            let definite: &[u8] =
                include_bytes!("../../../tests/fixtures/crl-issuer-revoked-issuer-constructed.crl");
            let indefinite: &[u8] = include_bytes!(
                "../../../tests/fixtures/crl-issuer-revoked-issuer-constructed-indefinite.crl"
            );
            assert!(crate::der::take(&mut &definite[..]).is_ok());
            // The issuers claimed before: as written and, of the second, with
            // its lengths in minimal form.
            let kept = |crl: &[u8]| {
                let mut input = crl;
                let tbs = lenient_framing::take(&mut input)
                    .unwrap()
                    .children(3)
                    .unwrap()[0];
                let issuer = tbs.children(9).unwrap()[2];
                (
                    issuer.full.to_vec(),
                    lenient_framing::canonical(&issuer).unwrap(),
                )
            };
            let (written, minimal) = kept(definite);
            assert_eq!(written, minimal);
            let (indefinite_written, indefinite_minimal) = kept(indefinite);
            assert_eq!(indefinite_minimal, minimal);
            for (crl, before) in [
                (definite, vec![written]),
                (indefinite, vec![indefinite_minimal, indefinite_written]),
            ] {
                assert!(crate::trust::TrustStore::default().add_crl(crl).is_err());
                let read = refused_crls(crl, &|_| false);
                let issuers: Vec<_> = read.iter().map(|one| one.issuer.clone()).collect();
                assert_eq!(issuers, [before, vec![want[0].issuer.clone()]].concat());
                let joined: Vec<_> = read.iter().filter(|one| one.joined).collect();
                assert_eq!(joined, [read.last().unwrap()]);
                for one in &read {
                    assert_eq!(one.this_update, want[0].this_update);
                    assert_eq!(one.next_update, want[0].next_update);
                    assert_eq!(
                        one.blocks,
                        Some(vec![crate::crypto::Hash::Sha256.digest(crl)])
                    );
                }
            }
        }

        /// CRL-T113: a body nobody claims costs no re-encoding of the CRL, and a
        /// claimed one that only the lenient reader reads costs one copy of it (CRL-083).
        #[test]
        fn only_a_claimed_body_is_copied() {
            use lenient_framing::{CANONICAL_BYTES, COPIED_BYTES};
            let work = |der: &[u8], claimed: bool| {
                let before = (
                    CANONICAL_BYTES.with(core::cell::Cell::get),
                    COPIED_BYTES.with(core::cell::Cell::get),
                );
                let mut read = Vec::new();
                refused_crls_each(der, &|_| false, &|_| claimed, &mut |one| {
                    read.push(one);
                    true
                });
                (
                    read.len(),
                    CANONICAL_BYTES.with(core::cell::Cell::get) - before.0,
                    COPIED_BYTES.with(core::cell::Cell::get) - before.1,
                )
            };
            // A DER body, as the strict reader reads it, with an issuer that
            // is DER: nothing is re-written, claimed or not, and nothing is
            // copied.
            let (_, canonical, copied) = work(PADDED, false);
            assert_eq!((canonical, copied), (0, 0));
            // A body only the lenient reader reads, nobody's: its issuer and
            // its two times are re-written (the lenient reader does not ask
            // whether they are DER), and nothing is copied.
            let body = crate::der::one(PADDED, 0x30).unwrap().body;
            let padded = styled(0x30, body, Some(Style::Padded));
            let (markers, canonical, copied) = work(&padded, false);
            assert!(0 < canonical && canonical < 128, "{canonical}");
            assert_eq!((markers, copied), (0, 0));
            // Claimed, it is copied once, its own length re-written.
            let (markers, canonical, copied) = work(&padded, true);
            assert!(canonical < 128, "{canonical}");
            assert_eq!((markers, copied), (1, body.len()));
            // A constructed time is not re-encoded, whatever it holds.
            let outer = crate::der::one(PADDED, 0x30).unwrap().children().unwrap();
            let mut fields: Vec<Vec<u8>> = outer[0]
                .children()
                .unwrap()
                .iter()
                .map(|n| n.full.to_vec())
                .collect();
            fields[3] = styled(0x37, &[5, 0].repeat(200), None);
            let der = crl_of(&fields, outer[1].full, outer[2].full);
            let (markers, canonical, _) = work(
                &styled(
                    0x30,
                    crate::der::one(&der, 0x30).unwrap().body,
                    Some(Style::Padded),
                ),
                true,
            );
            assert_eq!(markers, 1);
            assert!(canonical < 128, "{canonical}");
            // An issuer Name over the bound is claimed as written and never
            // re-written, whatever it holds: no work at all but its walk.
            let outer = crate::der::one(PADDED, 0x30).unwrap().children().unwrap();
            let fields: Vec<Vec<u8>> = outer[0]
                .children()
                .unwrap()
                .iter()
                .map(|n| n.full.to_vec())
                .collect();
            let at = fields
                .iter()
                .position(|f| f[0] == 0x30 && f[2] == 0x31)
                .unwrap();
            let value = (0..10).fold([5, 0].repeat(50_000), |inner, _| styled(0x30, &inner, None));
            let attribute = styled(0x30, &[vec![6, 3, 0x55, 4, 10], value].concat(), None);
            let huge = styled(0x30, &styled(0x31, &attribute, None), None);
            assert!(huge.len() > lenient_framing::MAX_CANONICAL);
            let mut fields = fields;
            fields[at] = huge.clone();
            let der = crl_of(&fields, outer[1].full, outer[2].full);
            let (markers, canonical, copied) = work(&der, true);
            assert_eq!((markers, canonical, copied), (1, 0, 0));
            let read = refused_crls(&der, &|_| false);
            assert_eq!(read[0].issuer, huge);
        }

        /// CRL-T113: the fixtures a source can return, which the loader
        /// refuses and OpenSSL 3.0.13 reads and verifies.
        #[test]
        fn the_fixture_crls_with_lengths_that_are_not_der_are_read() {
            let want = refused_crls(
                include_bytes!("../../../tests/fixtures/crl-issuer-revoked-body-blank.pem"),
                &|_| false,
            );
            assert_eq!(want.len(), 1);
            // Each with the markers it gives: the issuer Name that is
            // indefinite is claimed as written, too.
            for (fixture, markers) in [
                (
                    &include_bytes!(
                        "../../../tests/fixtures/crl-issuer-revoked-outer-length-padded.crl"
                    )[..],
                    1,
                ),
                (
                    include_bytes!("../../../tests/fixtures/crl-issuer-revoked-indefinite.crl"),
                    1,
                ),
                (
                    include_bytes!(
                        "../../../tests/fixtures/crl-issuer-revoked-issuer-indefinite.crl"
                    ),
                    2,
                ),
            ] {
                assert!(
                    crate::trust::TrustStore::default()
                        .add_crl(fixture)
                        .is_err()
                );
                let read = refused_crls(fixture, &|_| false);
                assert_eq!(read.len(), markers);
                assert_eq!(read[0].issuer, want[0].issuer);
                assert_eq!(read[0].this_update, want[0].this_update);
                assert_eq!(read[0].next_update, want[0].next_update);
            }
        }
    }

    #[test]
    fn exact_duplicates_are_idempotent_but_distinct_anchors_remain() {
        let mut store = TrustStore::default();
        for _ in 0..2 {
            store.add_roots(ROOT).unwrap();
            store
                .add_roots(include_bytes!(
                    "../../../tests/fixtures/root-bundle-duplicate.pem"
                ))
                .unwrap();
            store.add_crl(CRL).unwrap();
            store
                .add_crl(include_bytes!(
                    "../../../tests/fixtures/crl-bundle-duplicate.pem"
                ))
                .unwrap();
        }
        assert_eq!(store.roots.len(), 1);
        assert_eq!(store.crls.len(), 1);
        assert_eq!(store.roots[0].as_ref(), ROOT);
        assert_eq!(*store.crls[0], *CRL);
        // Same subject/key with different name constraints must never be deduplicated.
        store
            .add_roots(include_bytes!(
                "../../../tests/fixtures/path-roots-alternative.pem"
            ))
            .unwrap();
        assert_eq!(store.roots.len(), 3);
    }

    #[test]
    fn pem_bounds_and_der_trailing_data_are_rejected_without_mutation() {
        let mut store = TrustStore::default();
        store.add_roots(ROOT).unwrap();
        store.add_crl(CRL).unwrap();
        for bytes in [
            b"-----BEGIN".as_slice(),
            b"-----BEGIN CERTIFICATE-----",
            b"-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----",
            b"-----BEGIN X509 CRL-----\n!\n-----END X509 CRL-----",
        ] {
            assert_eq!(
                store.add_roots(bytes).unwrap_err().code(),
                Code::InvalidEncoding
            );
            assert_eq!(
                store.add_crl(bytes).unwrap_err().code(),
                Code::InvalidEncoding
            );
        }
        for extra in [b"!".as_slice(), b"\n", b"\0", ROOT] {
            let bytes = [ROOT, extra].concat();
            assert_eq!(
                store.add_roots(&bytes).unwrap_err().code(),
                Code::InvalidEncoding
            );
            let bytes = [CRL, extra].concat();
            assert_eq!(
                store.add_crl(&bytes).unwrap_err().code(),
                Code::InvalidEncoding
            );
        }
        assert_eq!(store.roots.len(), 1);
        assert_eq!(store.crls.len(), 1);
    }

    /// PATH-T029: every root loaded, through either entry point, accepted or
    /// refused, is read by webpki too and compared (`compare_root`), and the
    /// refusal is rssig's builder's own reading, reported as before.
    #[test]
    #[cfg(feature = "std")]
    fn every_root_loaded_is_compared_with_webpki() {
        use crate::trust::differential::thread_counts;
        let unsupported = include_bytes!("../../../tests/fixtures/root-unsupported.der");
        let before = thread_counts().roots;
        let mut store = TrustStore::default();
        store.add_roots(ROOT).unwrap();
        let refused = store.add_roots(unsupported).unwrap_err();
        assert_eq!(refused.code(), Code::UnsupportedAnchor);
        assert_eq!(
            format!("{refused:#}"),
            format!(
                "unsupported trust anchor in trust input entry 1: {}",
                super::super::rssig_path::read_anchor(unsupported)
                    .unwrap_err()
                    .text()
            )
        );
        assert_eq!(thread_counts().roots, before + 2);
        store
            .add_roots(include_bytes!(
                "../../../tests/fixtures/root-bundle-duplicate.pem"
            ))
            .unwrap();
        assert_eq!(thread_counts().roots, before + 4);
        let _ = system_roots(&[ROOT, unsupported]);
        assert_eq!(thread_counts().roots, before + 6);
        // A CRL is not a root.
        store.add_crl(CRL).unwrap();
        assert_eq!(thread_counts().roots, before + 6);
    }

    /// No enumeration errors, with a concrete error type.
    #[cfg(feature = "std")]
    fn system_roots(roots: &[&[u8]]) -> Result<TrustStore, TrustLoadError> {
        TrustStore::from_system_roots(roots.to_vec(), Vec::<std::io::Error>::new())
    }

    #[test]
    #[cfg(feature = "std")]
    fn system_roots_empty_unsupported_malformed_and_duplicate_results() {
        let empty = system_roots(&[]).err().unwrap();
        assert_eq!(empty.kind(), Kind::SystemRoots);
        assert_eq!(empty.code(), Code::EmptyInput);
        assert_eq!(empty.entry_index(), None);
        for (bad, code) in [
            (
                include_bytes!("../../../tests/fixtures/root-unsupported.der").as_slice(),
                Code::UnsupportedAnchor,
            ),
            (b"\x30\x00".as_slice(), Code::InvalidEncoding),
        ] {
            let error = system_roots(&[ROOT, bad]).err().unwrap();
            assert_eq!(error.kind(), Kind::SystemRoots);
            assert_eq!(error.code(), code);
            assert_eq!(error.entry_index(), Some(2));
            // OS-store positions are not user trust input.
            assert!(
                format!("{error}").ends_with(" in system root store entry 2"),
                "{error}"
            );
        }
        let store = system_roots(&[ROOT, ROOT]).unwrap();
        assert_eq!(store.roots.len(), 1);
        assert_eq!(store.roots[0].as_ref(), ROOT);
        assert!(store.crls.is_empty());
    }

    /// Each error is listed by its `Display` alone: a `source()` it also
    /// returns is not walked, so a cause its `Display` states is not repeated
    /// and one it leaves out is the adapter's to render.
    #[test]
    #[cfg(feature = "std")]
    fn an_enumeration_error_is_listed_by_its_display_once() {
        #[derive(Debug)]
        struct Adapter(&'static str, std::io::Error);
        impl core::fmt::Display for Adapter {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(self.0)
            }
        }
        impl std::error::Error for Adapter {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.1)
            }
        }
        for display in [
            "reading roots: permission denied at 'store'",
            "cannot open keychain",
        ] {
            let errors = vec![Adapter(display, std::io::Error::other("permission denied"))];
            let error = TrustStore::from_system_roots(Vec::<Vec<u8>>::new(), errors)
                .err()
                .unwrap();
            let text = format!("{error:#}");
            assert_eq!(
                text,
                format!(
                    "system root enumeration failed: 1 native loading errors; 0 returned certificates discarded; {display}"
                )
            );
            crate::assert_causes_once(&error, &text);
        }
    }

    #[test]
    #[cfg(feature = "std")]
    fn a_partial_system_enumeration_is_rejected_whole() {
        for roots in [&[ROOT][..], &[][..]] {
            let errors = vec![
                std::io::Error::other("native fault 0"),
                std::io::Error::other("native fault 1"),
            ];
            let error = TrustStore::from_system_roots(roots.to_vec(), errors)
                .err()
                .unwrap();
            assert_eq!(error.kind(), Kind::SystemRoots);
            assert_eq!(error.code(), Code::NativeEnumeration);
            assert_eq!(error.entry_index(), None);
            assert_eq!(format!("{error}"), "system root enumeration failed");
            let text = format!("{error:#}");
            assert_eq!(
                text,
                format!(
                    "system root enumeration failed: 2 native loading errors; {} returned certificates discarded; native fault 0; native fault 1",
                    roots.len()
                )
            );
            crate::assert_causes_once(&error, &text);
        }
    }
}
