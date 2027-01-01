//! What an error writes of a value it takes from the file (LIMIT-013): the
//! value itself up to a length, and a longer one by its length and SHA-256.
//! Under `--signatures any` a result keeps an error for each signature it sets
//! aside, so an error that grew with the file would grow it that many times.
use alloc::{borrow::Cow, format};

/// Octets of a value written in full, but for a digest and an OID: what an
/// error writes of a certificate's subject (PATH-042).
pub(crate) const WRITTEN: usize = 1024;

/// Text of the file in a message: itself, or its length and SHA-256. A build of
/// the parser alone has no SHA-256, and gives the length.
pub(crate) fn in_words(text: &str) -> Cow<'_, str> {
    if text.len() <= WRITTEN {
        return text.into();
    }
    #[cfg(feature = "verify-core")]
    let sha256 = format!(" of SHA-256 {}", members::sha256(text.as_bytes()));
    #[cfg(not(feature = "verify-core"))]
    let sha256 = "";
    format!("({} octets{sha256})", text.len()).into()
}

#[cfg(feature = "verify-core")]
pub(crate) use members::*;

/// The same in an error's `details`.
#[cfg(feature = "verify-core")]
mod members {
    use super::WRITTEN;
    use crate::{
        crypto::Hash,
        domain::{DigestAlgorithm, hex},
        x509_model::Oid,
    };
    use alloc::{format, string::String};
    use serde_json::{Value, json};

    /// Octets of a digest or an OID written in full: the longest digest,
    /// SHA-512's, and any registered OID (PATH-026).
    pub(crate) const SHORT: usize = 64;

    pub(super) fn sha256(octets: &[u8]) -> String {
        hex(&Hash::Sha256.digest(octets))
    }

    /// A value by its length and SHA-256 alone.
    pub(crate) fn measured(octets: &[u8]) -> Value {
        json!({"length": octets.len(), "sha256": sha256(octets)})
    }

    /// The OID of an extension, dotted when its octets are at most [`SHORT`].
    pub(crate) fn oid(oid: &Oid) -> Value {
        if oid.as_bytes().len() > SHORT {
            measured(oid.as_bytes())
        } else {
            crate::oid::dotted(oid).into()
        }
    }

    /// [`oid`] in a message.
    pub(crate) fn oid_in_words(oid: &Oid) -> String {
        let octets = oid.as_bytes();
        if octets.len() > SHORT {
            format!("({} octets of SHA-256 {})", octets.len(), sha256(octets))
        } else {
            crate::oid::dotted(oid)
        }
    }

    /// `octets` as hex when they are at most `most`.
    pub(crate) fn octets(octets: &[u8], most: usize) -> Value {
        if octets.len() > most {
            measured(octets)
        } else {
            hex(octets).into()
        }
    }

    /// Text of the file, measured in its UTF-8 octets.
    pub(crate) fn text(text: &str) -> Value {
        if text.len() > WRITTEN {
            measured(text.as_bytes())
        } else {
            text.into()
        }
    }

    /// A `DigestReport` of a mismatch, each side in full when it is at most `most` octets.
    pub(crate) fn digests(
        algorithm: DigestAlgorithm,
        expected: &[u8],
        computed: &[u8],
        most: usize,
    ) -> Value {
        json!({
            "algorithm": algorithm,
            "expected": octets(expected, most),
            "computed": octets(computed, most),
        })
    }
}

#[cfg(all(test, feature = "verify-core"))]
mod tests {
    use super::*;
    use serde_json::json;

    /// Each value is written in full at its length and measured one octet past it.
    #[test]
    fn a_value_is_written_up_to_its_length() {
        // The SHA-256 of 65 zeros and of 1,025 letters x, by `sha256sum`.
        let zeros = "98ce42deef51d40269d542f5314bef2c7468d401ad5d85168bfab4c0108f75f7";
        let letters = "c6d8e9905300876046729949cc95c2385221270d389176f7234fe7ac00c4e430";
        assert_eq!(octets(&[0; 64], SHORT), "00".repeat(64));
        assert_eq!(
            octets(&[0; 65], SHORT),
            json!({"length": 65, "sha256": zeros})
        );
        let (at, over) = ("x".repeat(1024), "x".repeat(1025));
        assert_eq!(text(&at), at);
        assert_eq!(text(&over), json!({"length": 1025, "sha256": letters}));
        assert_eq!(in_words(&at), at);
        assert_eq!(
            in_words(&over),
            format!("(1025 octets of SHA-256 {letters})")
        );
        assert_eq!(
            digests(
                crate::domain::DigestAlgorithm::Sha256,
                &[0; 65],
                &[0; 65],
                SHORT
            ),
            json!({
                "algorithm": "sha256",
                "expected": {"length": 65, "sha256": zeros},
                "computed": {"length": 65, "sha256": zeros},
            })
        );
    }

    /// Text is measured in octets, not characters.
    #[test]
    fn text_is_measured_in_octets() {
        assert_eq!(text(&"\u{e9}".repeat(513))["length"], 1026);
        assert!(text(&"\u{e9}".repeat(512)).is_string());
    }
}
