//! Reading an OID's content octets: the dotted form, and only when the octets
//! are a DER OID (X.690 8.19). Pure and `alloc`-only, so the parser and the
//! verifier read an OID one way: a TSTInfo policy (TSA-005, TSA-T011), an
//! `unsupported_algorithm` OID (ALG-T007) and an extKeyUsage purpose
//! (PATH-T044). It also decodes a certificate or CRL only when every OID in it is
//! a DER OID (PATH-033, ALG-T008).
use alloc::string::String;
use core::fmt::Write as _;

use crate::parse::CertificateError;
use crate::x509_model::Certificate;
#[cfg(feature = "verify-core")]
use crate::x509_model::CertificateList;

/// An OID's content octets as a dotted string, read as webpki's decoder reads
/// them (`verify_cert.rs`, `OidDecoder`), but for the value of an arc: the
/// arcs that complete, and an arc is the value its octets carry, 7 bits each.
/// An octet run that ends inside an arc loses that arc, and a leading 0x80
/// octet pads. `None` when no arc completes (empty or truncated octets) or an
/// arc passes 128 bits: the octets are not an OID, and a report that has them
/// carries them as `hex`.
pub(crate) fn dotted_oid(content: &[u8]) -> Option<String> {
    read_oid(content, u128::MAX)
}

/// An extKeyUsage purpose as webpki's error names it: [`dotted_oid`]'s reading
/// with each arc kept to the 56 bits its decoder holds (eight octets of seven
/// bits: its `usize` drops the rest), an arc left open at the end dropped and a
/// leading 0x80 octet padding. Not what a report says (that is [`exact_oid`]):
/// the path differential predicts webpki's report with it (PATH-T044,
/// `webpki_error`).
#[cfg(all(feature = "verify-core", any(test, feature = "path-differential")))]
pub(crate) fn purpose_oid(content: &[u8]) -> Option<String> {
    read_oid(content, (1 << 56) - 1)
}

/// Writes the dotted form as the octets are read, into one string and with no
/// allocation per arc: the policy of a token that nothing has authenticated yet
/// may be as long as the input allows (TSA-T011), and the output is at most
/// four bytes for each octet.
fn read_oid(content: &[u8], mask: u128) -> Option<String> {
    let mut out = String::new();
    let mut arc: u128 = 0;
    for &octet in content {
        arc = if mask == u128::MAX {
            arc.checked_mul(128)?
                .checked_add(u128::from(octet & 0x7f))?
        } else {
            ((arc << 7) | u128::from(octet & 0x7f)) & mask
        };
        if octet & 0x80 != 0 {
            continue;
        }
        if out.is_empty() {
            // The first sub-identifier carries two arcs: the first is 0, 1 or
            // 2, and only 2 takes the rest (X.690, 8.19.4). So it is the whole
            // sub-identifier that must fit 128 bits, which for a first arc of
            // 2 is the second arc plus 80.
            let first = (arc / 40).min(2);
            let _ = write!(out, "{first}.{}", arc - first * 40);
        } else {
            let _ = write!(out, ".{arc}");
        }
        arc = 0;
    }
    (!out.is_empty()).then_some(out)
}

/// An OID's content octets as a dotted string when they are an OID: an arc
/// completes at the last octet and none is padded with a leading 0x80
/// (`dotted_oid` reads as webpki's decoder does, for an extKeyUsage's
/// purposes, and so reads some octets as an OID that are none). `None` as
/// [`dotted_oid`] is, so also for a sub-identifier past 128 bits, which is an
/// OID that no report could write exactly.
pub(crate) fn exact_oid(content: &[u8]) -> Option<String> {
    if !is_oid_content(content) {
        return None;
    }
    dotted_oid(content)
}

/// Whether content octets are a DER OID's (X.690 8.19): an arc completes at
/// the last octet and none is padded with a leading 0x80. A sub-identifier
/// past 128 bits, which [`exact_oid`] cannot write, is one here.
pub(crate) fn is_oid_content(content: &[u8]) -> bool {
    let padded = content
        .iter()
        .enumerate()
        .any(|(i, &octet)| octet == 0x80 && (i == 0 || content[i - 1] & 0x80 == 0));
    content.last().is_some_and(|last| last & 0x80 == 0) && !padded
}

/// Whether [`exact_oid`] writes `content`, without writing it: a DER OID each
/// of whose sub-identifiers is under 2^128, so 18 octets long, or 19 with no
/// more than two bits in the first.
pub(crate) fn is_exact(content: &[u8]) -> bool {
    is_oid_content(content)
        && content
            .split_inclusive(|octet| octet & 0x80 == 0)
            .all(|arc| arc.len() < 19 || (arc.len() == 19 && arc[0] & 0x7f < 4))
}

/// The dotted form of `oid`, written from its octets. Every OID of a
/// certificate or CRL that decoded is one [`exact_oid`] writes.
#[cfg(feature = "verify-core")]
pub(crate) fn dotted(oid: &impl AsRef<[u8]>) -> String {
    exact_oid(oid.as_ref()).unwrap_or_default()
}

/// A certificate decoded from `der`, refused as `malformed OID` when an OID of
/// an AlgorithmIdentifier, a name attribute or an extension id is not a DER OID
/// ([`is_exact`], which its decoder asks): every OID a report prints and a
/// decision reads is then the one its octets write, whatever its length
/// (PATH-033, ALG-T008, ALG-T009). The only way
/// to decode a certificate in the engine (`universal_string`'s decoder, which
/// it calls, is not to be called elsewhere); a source scan pins both.
///
/// One over a limit of PATH-041 is refused as that, not as malformed.
pub(crate) fn certificate_from_der(der: &[u8]) -> Result<Certificate, CertificateError> {
    crate::universal_string::decode_certificate(der)
}

/// A CRL decoded from `der`, as [`certificate_from_der`] decodes a
/// certificate: the OIDs of its AlgorithmIdentifiers, its issuer, its
/// extension ids and those of each entry's.
#[cfg(feature = "verify-core")]
pub(crate) fn crl_from_der(der: &[u8]) -> Result<CertificateList, ::der::Error> {
    crate::universal_string::decode_crl(der)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, vec, vec::Vec};

    /// Around the longest arc it writes, 19 octets of 128 bits, and the shapes
    /// that are no OID, at the front, in the middle and at the end.
    #[test]
    fn is_exact_says_what_exact_oid_writes() {
        let mut arcs: Vec<Vec<u8>> = vec![vec![], vec![0x01], vec![0x80, 0x01], vec![0x81]];
        for length in [2, 5, 6, 18, 19, 20] {
            for first in [0x80, 0x81, 0x83, 0x84, 0xff] {
                let mut arc = vec![0xff; length];
                arc[0] = first;
                arc[length - 1] = 0x7f;
                arcs.push(arc);
            }
        }
        let mut exact = 0;
        for first in &arcs {
            for second in &arcs {
                for third in &arcs {
                    let content = [&first[..], second, third].concat();
                    let writes = exact_oid(&content).is_some();
                    assert_eq!(is_exact(&content), writes, "{content:02x?}");
                    exact += usize::from(writes);
                }
            }
        }
        assert!(exact > 1_000, "{exact}");
    }

    /// The reading before TSA-T011's review made it stream: every arc in a
    /// vector, then joined.
    fn collected(content: &[u8], mask: u128) -> Option<String> {
        let mut arcs: Vec<u128> = Vec::new();
        let mut arc: u128 = 0;
        for &octet in content {
            arc = if mask == u128::MAX {
                arc.checked_mul(128)?
                    .checked_add(u128::from(octet & 0x7f))?
            } else {
                ((arc << 7) | u128::from(octet & 0x7f)) & mask
            };
            if octet & 0x80 != 0 {
                continue;
            }
            if arcs.is_empty() {
                let first = (arc / 40).min(2);
                arcs.push(first);
                arcs.push(arc - first * 40);
            } else {
                arcs.push(arc);
            }
            arc = 0;
        }
        if arcs.is_empty() {
            return None;
        }
        Some(
            arcs.iter()
                .map(|arc| format!("{arc}"))
                .collect::<Vec<_>>()
                .join("."),
        )
    }

    /// Streaming the dotted form changes no reading: both agree on many
    /// pseudo-random octet runs, of the short arcs, the continued and the
    /// padded ones that real OIDs and mistakes are made of, under each mask.
    #[test]
    fn the_streamed_reading_equals_the_collected_one() {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let length = (next() % 24) as usize;
            let content: Vec<u8> = (0..length)
                .map(|_| match next() % 4 {
                    0 => 0x80,
                    1 => 0x80 | (next() % 0x80) as u8,
                    _ => (next() % 0x80) as u8,
                })
                .collect();
            for mask in [u128::MAX, (1 << 56) - 1] {
                assert_eq!(
                    read_oid(&content, mask),
                    collected(&content, mask),
                    "{content:02x?} under {mask:x}"
                );
            }
        }
    }

    /// An OID of a long run of one-octet arcs is written at most four bytes
    /// per octet, with no per-arc state beyond the output (TSA-T011): CMS-016
    /// sets no limit on an OID's length.
    #[test]
    fn a_long_oid_is_written_in_a_bounded_string() {
        let mut content = vec![0x2a];
        content.extend(core::iter::repeat_n(0x7f, 1 << 20));
        let dotted = exact_oid(&content).unwrap();
        assert!(dotted.starts_with("1.2.127.127"));
        assert_eq!(dotted.len(), "1.2".len() + (1 << 20) * ".127".len());
    }

    /// A first sub-identifier of 80 or more is `2.` and the rest, so the
    /// whole sub-identifier must fit 128 bits: 2^128 - 1 is read (second arc
    /// 2^128 - 81), 2^128 is not (TSA-005, CMS-016).
    #[test]
    fn the_first_subidentifier_as_a_whole_must_fit_128_bits() {
        let mut widest = vec![0x83];
        widest.extend([0xff; 17]);
        widest.push(0x7f);
        assert_eq!(
            exact_oid(&widest).as_deref(),
            Some("2.340282366920938463463374607431768211375")
        );
        let mut past = vec![0x84];
        past.extend([0x80; 17]);
        past.push(0);
        assert_eq!(exact_oid(&past), None);
    }
}
