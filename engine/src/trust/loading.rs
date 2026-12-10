//! Atomic trust input loading. Decoding and anchor extraction are not verification.
//!
//! A root is accepted when rssig's path builder reads it as an anchor
//! (`rssig_path::read_anchor`, PATH-011); this module names no webpki item.
use super::{TrustLoadError, TrustLoadErrorCode as Code, TrustLoadErrorKind as Kind, TrustStore};
use alloc::{format, vec, vec::Vec};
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
                self.roots.push(root);
            }
        }
        Ok(())
    }

    /// Atomically load DER or a nonempty X509 CRL PEM bundle, deduplicating exact DER.
    /// Loading checks syntax only, never signature, applicability or freshness.
    pub fn add_crl(&mut self, bytes: &[u8]) -> Result<(), TrustLoadError> {
        let pending = decode_input(bytes, Kind::Crl)?;
        for crl in pending {
            if !self.crls.contains(&crl) {
                self.crls.push(crl);
            }
        }
        Ok(())
    }

    /// Build a store from an operating-system root enumeration (the `rssig`
    /// application's `roots::system_roots`): the roots it returned and the
    /// errors it reported. Any error rejects the whole enumeration, partial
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
                store.roots.push(root);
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
/// name it claims, as written, and its thisUpdate and nextUpdate when they
/// read. It is unauthenticated, so it is never evidence of a status; it only
/// keeps a status from being called good while a newer CRL of the issuer might
/// have said otherwise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RefusedCrl {
    /// The issuer Name as the body wrote it.
    pub(crate) issuer: Vec<u8>,
    /// Seconds since the epoch; `None` when it does not read.
    pub(crate) this_update: Option<u64>,
    /// `None` when the body has none or it does not read.
    pub(crate) next_update: Option<u64>,
    /// The SHA-256 of the exact DER of each block this marker stands for, so
    /// that the marker goes when the store has loaded every one of them (what
    /// each said is then read, not guessed). `None` when it is never cleared:
    /// it stands for more than `MAX_BLOCKS_PER_MARKER`, or for the many a
    /// collapse made of one issuer's markers.
    pub(crate) blocks: Option<Vec<Vec<u8>>>,
}

impl RefusedCrl {
    /// Whether a listing in this body could count against a certificate of
    /// its issuer whose deciding CRL has `decided` as thisUpdate at `now`, as
    /// a listing in a loaded CRL would (CRL-016): the body is current, and no
    /// older than the deciding CRL. A time that does not read counts.
    pub(crate) fn could_count(&self, decided: u64, now: u64) -> bool {
        self.this_update.is_none_or(|t| t <= now && t >= decided)
            && self.next_update.is_none_or(|n| n > now)
    }
}

/// The CRL envelope of each block of `bytes` that `held` does not already
/// have (its exact DER) and whose issuer name `claims` accepts, whether or not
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
    const HEADER: &[u8] = b"-----BEGIN X509 CRL-----";
    const FOOTER: &[u8] = b"-----END X509 CRL-----";
    let find = |from: &[u8], needle: &[u8]| from.windows(needle.len()).position(|w| w == needle);
    let mut decoded_any = false;
    if find(bytes, HEADER).is_some() {
        let mut rest = bytes;
        while let Some(first) = find(rest, HEADER) {
            let Some(footer) = find(&rest[first..], FOOTER) else {
                break;
            };
            let end = first + footer + FOOTER.len();
            // The header nearest the footer: an earlier one with no footer of
            // its own does not hide the block that follows it.
            let start = (first..end - HEADER.len() + 1)
                .rev()
                .find(|at| rest[*at..].starts_with(HEADER))
                .unwrap_or(first);
            if let Some(decoded) = lenient_pem(&rest[start..end]) {
                decoded_any = true;
                if let Some(read) = envelope(&decoded, held, claims)
                    && !sink(read)
                {
                    return;
                }
            }
            rest = &rest[end..];
        }
    }
    // A body that starts like DER is read as one too, whatever text it holds:
    // the header's bytes can stand inside a name or an extension value.
    let der = bytes.trim_ascii_start();
    if (der.first() == Some(&0x30) || !decoded_any)
        && let Some(read) = envelope(der, held, claims)
    {
        sink(read);
    }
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

/// The octets of one `X509 CRL` PEM block (header to footer) whatever the
/// width of its lines: the loader reads exactly 64 (RFC 7468), and a CRL
/// wrapped at 76 (MIME), on one line or with RFC 1421 header lines is one a
/// verifier may read, so its envelope is read all the same. So is one whose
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

/// [`refused_crls_each`] for one DER block.
#[cfg(feature = "retrieval")]
fn envelope(
    der: &[u8],
    held: &dyn Fn(&[u8]) -> bool,
    claims: &dyn Fn(&[u8]) -> bool,
) -> Option<RefusedCrl> {
    use crate::der::take;
    let mut input = der;
    let list = take(&mut input).ok()?;
    if held(list.full) {
        return None;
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
    if !claims(issuer) {
        return None;
    }
    let issuer = issuer.to_vec();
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
    Some(RefusedCrl {
        issuer,
        this_update,
        next_update,
        blocks: Some(vec![crate::crypto::Hash::Sha256.digest(exact)]),
    })
}

fn validate(bytes: &[u8], kind: Kind, index: usize) -> Result<(), TrustLoadError> {
    let parsed = match kind {
        Kind::Crl => crate::oid::crl_from_der(bytes).map(|_| ()),
        _ => crate::oid::certificate_from_der(bytes).map(|_| ()),
    };
    parsed.map_err(|e| {
        TrustLoadError::new(
            kind,
            Code::InvalidEncoding,
            Some(index),
            Some(crate::compat_error(e)),
        )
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
    let mut rest = bytes.trim_ascii();
    if rest.is_empty() {
        return Err(TrustLoadError::new(kind, Code::EmptyInput, None, None));
    }
    if !rest.starts_with(b"-----BEGIN") {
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
    while !rest.is_empty() {
        let index = pending.len() + 1;
        let decoded = (|| -> anyhow::Result<_> {
            ensure!(
                rest.starts_with(header.as_bytes()),
                "expected {label} PEM label; unexpected data"
            );
            let end = rest
                .windows(footer.len())
                .position(|w| w == footer.as_bytes())
                .ok_or_else(|| anyhow::anyhow!("unterminated {label} PEM block"))?
                + footer.len();
            let (_, decoded) = der::pem::decode_vec(&rest[..end])
                .map_err(|e| anyhow::anyhow!("invalid {label} PEM: {e}"))?;
            rest = rest[end..].trim_ascii_start();
            Ok(decoded)
        })()
        .map_err(|e| TrustLoadError::new(kind, Code::InvalidEncoding, Some(index), Some(e)))?;
        validate(&decoded, kind, index)?;
        pending.push(decoded);
    }
    Ok(pending)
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
            let good = x509_cert::crl::CertificateList::from_der(GOOD).unwrap();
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
                }]
            );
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

        /// `base64` as PEM at the loader's 64 columns.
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
                x509_cert::crl::CertificateList::from_der(GOOD)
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
            // The loader reads PEM lines of exactly 64 characters; a CRL it would
            // load wrapped at 64 but not at 76 (MIME), on one line, with CRLF or
            // bare CR endings, or with RFC 1421 header lines, is read all the
            // same, and it is the framing alone that the loader refuses.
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
                (wrap(76, "\n", ""), true),
                (wrap(40, "\n", ""), true),
                (wrap(base64.len(), "\n", ""), true),
                (wrap(64, "\r\n", ""), false),
                (wrap(64, "\r", ""), false),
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
                assert!(read.could_count(u64::MAX - 1, 5));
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
        assert_eq!(store.crls[0], CRL);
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
