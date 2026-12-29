//! Verification hashing adapter for the public NAVX parser.
use crate::crypto::Hash;
pub(crate) use crate::parse::Navx;
pub(crate) use crate::parse::navx::MAGIC;
use alloc::vec::Vec;

impl Navx<'_> {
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
    fn truncations_and_unbounded_content_sizes_fail_closed() {
        let good = fixture("good.navx");
        for end in 0..good.len() {
            assert!(Navx::parse(&good[..end]).is_err(), "accepted prefix {end}");
        }
        let mut b = good;
        b[28..32].fill(255);
        assert!(Navx::parse(&b).is_err());
    }
    /// NAVX-002: `good.navx` with one fault in its envelope fails at that
    /// check, told by its message, so no other check stands in for it.
    #[test]
    fn each_check_of_the_navx_envelope_rejects_alone() {
        let good = fixture("good.navx");
        let end = Navx::parse(&good).unwrap().authenticode_chunks()[0].len();
        let last = good.len() - 1;
        let flipped = |at: usize| {
            let mut bytes = good.clone();
            bytes[at] ^= 1;
            bytes
        };
        // Four more octets than the file has after its header.
        let mut oversized = good.clone();
        let size = u32::try_from(good.len() - 40 + 4).unwrap();
        oversized[28..32].copy_from_slice(&size.to_le_bytes());
        // Both markers and the offset, with no signature between them.
        let mut empty = good[..end + 4].to_vec();
        empty.extend_from_slice(&good[last - 7..]);
        for (fault, bytes, message) in [
            ("short header", good[..39].to_vec(), "truncated NAVX header"),
            ("first marker", flipped(0), "invalid NAVX header markers"),
            ("second marker", flipped(36), "invalid NAVX header markers"),
            ("size", oversized, "NAVX content extends beyond file"),
            ("no signature", empty, "truncated NAVX signature block"),
            (
                "opening marker",
                flipped(end),
                "invalid NAVX signature block markers",
            ),
            (
                "closing marker",
                flipped(last),
                "invalid NAVX signature block markers",
            ),
            (
                "offset",
                flipped(last - 7),
                "NAVX signature block offset mismatch",
            ),
        ] {
            let error = Navx::parse(&bytes).unwrap_err();
            assert_eq!(
                error.kind(),
                crate::parse::ErrorKind::InvalidNavx,
                "{fault}"
            );
            assert_eq!(error.inner.to_string(), message, "{fault}");
        }
    }
    /// NAVX-003: each part of the signed content's identity is read, and
    /// the UUID only for its length.
    #[test]
    fn each_field_of_the_navx_sip_identity_is_checked() {
        let tlv = |tag: u8, body: &[u8]| {
            assert!(body.len() < 128);
            let mut out = alloc::vec![tag, u8::try_from(body.len()).unwrap()];
            out.extend_from_slice(body);
            out
        };
        let good = fixture("good.navx");
        let cms = Navx::parse(&good).unwrap().signature();
        let signed = crate::cms::SignedData::parse(cms).unwrap();
        let digest = signed.navx_digest().unwrap();
        let content = signed.content.children().unwrap();
        // 1.3.6.1.4.1.311.2.1.30, and the CAB data type beside it.
        const SIP: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 2, 1, 30];
        const CAB: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 2, 1, 25];
        const UUID: &[u8] = &[
            0x12, 0x34, 0x12, 0x34, 0xf8, 0x04, 0, 0, 0x78, 0x1d, 0x12, 0x34, 0x12, 0x34, 0x12,
            0x34,
        ];
        // 36FFA03E-F824-48E7-8E07-4A2DCB034CC7, as a GUID is stored.
        const NAVSIP: &[u8] = &[
            0x3e, 0xa0, 0xff, 0x36, 0x24, 0xf8, 0xe7, 0x48, 0x8e, 0x07, 0x4a, 0x2d, 0xcb, 0x03,
            0x4c, 0xc7,
        ];
        // The UUID rssig asks of an MSI package.
        const MSI: &[u8] = &[
            0xf1, 0x10, 0x0c, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
        ];
        let reserved = |at: usize| {
            let mut fields = [0; 5];
            fields[at] = 1;
            fields
        };
        let mut rows = alloc::vec![
            (SIP, 1, UUID, [0; 5].to_vec(), None),
            (CAB, 1, UUID, [0; 5].to_vec(), Some("invalid NAVX SIP type")),
            (
                SIP,
                2,
                UUID,
                [0; 5].to_vec(),
                Some("unsupported NAVX SIP version"),
            ),
            (SIP, 1, NAVSIP, [0; 5].to_vec(), None),
            (SIP, 1, MSI, [0; 5].to_vec(), None),
            (SIP, 1, &[0; 16], [0; 5].to_vec(), None),
            (
                SIP,
                1,
                &UUID[..15],
                [0; 5].to_vec(),
                Some("invalid NAVX SIP UUID"),
            ),
            (
                SIP,
                1,
                &[0; 17],
                [0; 5].to_vec(),
                Some("invalid NAVX SIP UUID"),
            ),
            (SIP, 1, &[], [0; 5].to_vec(), Some("invalid NAVX SIP UUID")),
            (
                SIP,
                1,
                UUID,
                [0; 4].to_vec(),
                Some("expected 7 DER fields, got 6"),
            ),
            (
                SIP,
                1,
                UUID,
                [0; 6].to_vec(),
                Some("expected 7 DER fields, got 8"),
            ),
        ];
        rows.extend((0..5).map(|at| {
            let fields = reserved(at).to_vec();
            (
                SIP,
                1,
                UUID,
                fields,
                Some("invalid NAVX SIP reserved field"),
            )
        }));
        for (data_type, version, uuid, reserved, refused) in rows {
            let mut sip = tlv(2, &[version]);
            sip.extend(tlv(4, uuid));
            for field in &reserved {
                sip.extend(tlv(2, &[*field]));
            }
            let mut data = tlv(6, data_type);
            data.extend(tlv(0x30, &sip));
            let mut indirect = tlv(0x30, &data);
            indirect.extend_from_slice(content[1].full);
            let indirect = tlv(0x30, &indirect);
            let mut signed = crate::cms::SignedData::parse(cms).unwrap();
            signed.content = crate::der::take(&mut indirect.as_slice()).unwrap();
            match refused {
                None => assert_eq!(signed.navx_digest().unwrap(), digest),
                Some(message) => {
                    assert_eq!(signed.navx_digest().unwrap_err().to_string(), message);
                }
            }
        }
        // id-data (RFC 5652), 1.2.840.113549.1.7.1.
        let mut signed = crate::cms::SignedData::parse(cms).unwrap();
        signed.content_type = &[42, 134, 72, 134, 247, 13, 1, 7, 1];
        assert_eq!(
            signed.navx_digest().unwrap_err().to_string(),
            "not a NAVX Authenticode signature"
        );
    }
    #[test]
    fn tampered_payload_preserves_valid_cms_and_changes_only_package_digest() {
        for (good, bad) in [
            ("good.navx", "bad-navx-digest.navx"),
            (
                "navx-independent-jsign.navx",
                "bad-navx-independent-digest.navx",
            ),
        ] {
            let good = fixture(good);
            let bad = fixture(bad);
            let a = Navx::parse(&good).unwrap();
            let b = Navx::parse(&bad).unwrap();
            assert_eq!(a.signature(), b.signature());
            let sd = crate::cms::SignedData::parse(b.signature()).unwrap();
            sd.verify(sd.signers[0], false).unwrap();
            let (hash, expected) = sd.navx_digest().unwrap();
            assert_eq!(a.digest(hash), expected);
            assert_ne!(b.digest(hash), expected);
        }
    }
    #[test]
    fn signature_fault_preserves_valid_package_digest() {
        let bytes = fixture("bad-navx-cms-signature.navx");
        let navx = Navx::parse(&bytes).unwrap();
        let sd = crate::cms::SignedData::parse(navx.signature()).unwrap();
        let (hash, expected) = sd.navx_digest().unwrap();
        assert_eq!(navx.digest(hash), expected);
        assert!(sd.verify(sd.signers[0], false).is_err());
    }
    #[test]
    fn explicit_api_returns_serialized_domain_errors() {
        let options = crate::VerifyOptions {
            trust: None,
            check_revocation: false,
            allow_sha1: false,
            require_critical_tsa_eku: false,
            allow_countersignature_content_type: false,
            now: 1_800_000_000,
            signatures: crate::domain::SignaturePolicy::All,
        };
        assert_eq!(
            crate::verify_navx(&fixture("good.navx"), &options)
                .unwrap()
                .format
                .as_str(),
            "navx_authenticode"
        );
        let error = crate::verify_navx(b"MZ", &options)
            .unwrap_err()
            .into_error();
        assert_eq!(error.code, ErrorCode::InvalidNavx);
        assert_eq!(error.stage, Stage::Navx);
        let json = serde_json::to_value(error).unwrap();
        assert_eq!(json["code"], "invalid_navx");
        assert_eq!(json["stage"], "navx");
    }
}
