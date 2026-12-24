//! Verification hashing adapter for the public CAB parser.
use crate::crypto::Hash;
pub(crate) use crate::parse::Cab;
pub(crate) use crate::parse::cab::MAGIC;
use alloc::vec::Vec;

impl Cab<'_> {
    pub(crate) fn digest(&self, hash: Hash) -> Vec<u8> {
        let mut digest = hash.hasher();
        for chunk in self.authenticode_chunks() {
            digest.update(chunk);
        }
        digest.finalize().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{ErrorCode, Stage};
    use alloc::string::ToString;
    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(
            std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
                .join("tests/fixtures")
                .join(name),
        )
        .unwrap()
    }
    #[test]
    fn every_truncated_prefix_is_rejected() {
        let b = fixture("good.cab");
        for end in 0..b.len() {
            assert!(Cab::parse(&b[..end]).is_err(), "accepted prefix {end}");
        }
    }
    #[test]
    fn malformed_counts_offsets_and_lengths_are_bounded() {
        let good = fixture("good.cab");
        for at in [8, 16, 44, 48, 60, 68, 72] {
            let mut b = good.clone();
            b[at..at + 4].fill(255);
            assert!(Cab::parse(&b).is_err(), "accepted u32 at {at}");
        }
        for at in [26, 28, 34, 36, 64, 76, 90, 92] {
            let mut b = good.clone();
            b[at..at + 2].fill(255);
            assert!(Cab::parse(&b).is_err(), "accepted u16 at {at}");
        }
        let mut b = good.clone();
        b[84..98].fill(255);
        assert!(Cab::parse(&b).is_err());
        // Every byte of the reserved header fields, the version, iCabinet and
        // the reserve's sizes, structure lengths and trailing fields (CAB-003).
        let fixed = [4..8, 12..16, 20..26, 34..44, 52..60];
        for at in fixed.into_iter().flatten() {
            let mut b = good.clone();
            b[at] ^= 1;
            assert!(
                Cab::parse(&b).is_err(),
                "accepted reserved/version byte {at}"
            );
        }
    }
    #[test]
    fn digest_faults_preserve_valid_cms_and_signature_faults_preserve_digest() {
        for (good, bad) in [
            ("good.cab", "bad-cab-digest.cab"),
            (
                "cab-independent-jsign.cab",
                "bad-cab-independent-digest.cab",
            ),
        ] {
            let good_bytes = fixture(good);
            let bad_bytes = fixture(bad);
            let good = Cab::parse(&good_bytes).unwrap();
            let bad = Cab::parse(&bad_bytes).unwrap();
            assert_eq!(good.signature(), bad.signature());
            let mut rest = bad.signature();
            let cms = crate::der::take(&mut rest).unwrap();
            let sd = crate::cms::SignedData::parse(cms.full).unwrap();
            sd.verify(sd.signers[0], false).unwrap();
            let (hash, expected) = sd.cab_digest().unwrap();
            assert_eq!(good.digest(hash), expected);
            assert_ne!(bad.digest(hash), expected);
        }
        let b = fixture("bad-cab-cms-signature.cab");
        let cab = Cab::parse(&b).unwrap();
        let mut rest = cab.signature();
        let cms = crate::der::take(&mut rest).unwrap();
        let sd = crate::cms::SignedData::parse(cms.full).unwrap();
        let (hash, expected) = sd.cab_digest().unwrap();
        assert_eq!(cab.digest(hash), expected);
        assert!(sd.verify(sd.signers[0], false).is_err());
    }
    /// CAB-004: the content must be an SpcIndirectDataContent by its type, not
    /// only by its shape.
    #[test]
    fn a_cab_signature_of_another_content_type_is_rejected() {
        let b = fixture("good.cab");
        let mut rest = Cab::parse(&b).unwrap().signature();
        let cms = crate::der::take(&mut rest).unwrap();
        let mut signed = crate::cms::SignedData::parse(cms.full).unwrap();
        assert!(signed.cab_digest().is_ok());
        // id-data (RFC 5652), 1.2.840.113549.1.7.1, and the CAB data type.
        for other in [
            &[42, 134, 72, 134, 247, 13, 1, 7, 1][..],
            &[43, 6, 1, 4, 1, 130, 55, 2, 1, 25],
        ] {
            signed.content_type = other;
            assert_eq!(
                signed.cab_digest().unwrap_err().to_string(),
                "not a CAB Authenticode signature"
            );
        }
    }
    /// CAB-004: the data type is there, and stands alone or with one value,
    /// never with two.
    #[test]
    fn a_cab_data_type_has_at_most_one_value_beside_it() {
        let tlv = |tag: u8, body: &[u8]| {
            let mut out = alloc::vec![tag, u8::try_from(body.len()).unwrap()];
            assert!(body.len() < 128);
            out.extend_from_slice(body);
            out
        };
        let b = fixture("good.cab");
        let mut rest = Cab::parse(&b).unwrap().signature();
        let cms = crate::der::take(&mut rest).unwrap();
        let signed = crate::cms::SignedData::parse(cms.full).unwrap();
        let digest = signed.cab_digest().unwrap();
        let content = signed.content.children().unwrap();
        let data_type = content[0].children().unwrap()[0].full;
        for (data_type, values, accepted) in [
            (&[][..], 0, false),
            (data_type, 0, true),
            (data_type, 1, true),
            (data_type, 2, false),
        ] {
            let mut data = data_type.to_vec();
            data.extend([5, 0].repeat(values));
            let mut indirect = tlv(0x30, &data);
            indirect.extend_from_slice(content[1].full);
            let indirect = tlv(0x30, &indirect);
            let mut signed = crate::cms::SignedData::parse(cms.full).unwrap();
            signed.content = crate::der::take(&mut indirect.as_slice()).unwrap();
            let read = signed.cab_digest();
            assert_eq!(read.is_ok(), accepted, "{values} values");
            if accepted {
                assert_eq!(read.unwrap(), digest);
            }
        }
    }
    #[test]
    fn explicit_cab_api_rejects_other_formats_and_returns_domain_errors() {
        let options = crate::VerifyOptions {
            trust: None,
            check_revocation: false,
            allow_sha1: false,
            require_critical_tsa_eku: false,
            allow_countersignature_content_type: false,
            now: 1_800_000_000,
            signatures: crate::domain::SignaturePolicy::All,
        };
        let b = fixture("good.cab");
        let result = crate::verify_cab(&b, &options).unwrap();
        assert_eq!(result.format.as_str(), "cab_authenticode");
        let error = crate::verify_cab(b"MZ", &options).unwrap_err().into_error();
        assert_eq!(error.code, ErrorCode::InvalidCab);
        assert_eq!(error.stage, Stage::Cab);
        let json = serde_json::to_value(error).unwrap();
        assert_eq!(json["code"], "invalid_cab");
        assert_eq!(json["stage"], "cab");
    }
}
