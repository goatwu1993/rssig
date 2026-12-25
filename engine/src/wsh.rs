use crate::crypto::Hash;
#[cfg(test)]
use crate::domain::{ErrorCode, Stage};
pub(crate) use crate::parse::wsh::{Kind, Wsh};
use alloc::vec::Vec;
#[cfg(test)]
use alloc::{format, vec};
#[cfg(test)]
use std::path::Path;
#[cfg(test)]
pub(crate) fn extension(path: &Path) -> Option<Kind> {
    match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
        "vbs" | "vbe" => Some(Kind::VbScript),
        "js" | "jse" => Some(Kind::JScript),
        "wsf" => Some(Kind::Wsf),
        _ => None,
    }
}
pub(crate) fn detect(bytes: &[u8]) -> anyhow::Result<Kind> {
    Wsh::detect(bytes).map_err(|e| crate::VerificationError::from(e).into())
}
/// [`detect`] from a marker scan already made.
pub(crate) fn kind_of(found: crate::parse::markers::Found) -> anyhow::Result<Kind> {
    crate::parse::wsh::kind_of(found).map_err(|e| crate::VerificationError::from(e).into())
}
impl Wsh<'_> {
    pub(crate) fn digest(&self, hash: Hash) -> Vec<u8> {
        let mut digest = hash.hasher();
        self.update_digest(&mut crate::crypto::DigestSink(digest.as_mut()));
        digest.finalize().to_vec()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(
            Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
                .join("tests/fixtures")
                .join(name),
        )
        .unwrap()
    }
    #[test]
    fn truncated_blocks_and_encodings_fail_closed() {
        for (kind, name) in [
            (Kind::VbScript, "good-wsh.vbs"),
            (Kind::JScript, "good-wsh.js"),
            (Kind::Wsf, "good-wsh.wsf"),
            (Kind::VbScript, "good-wsh-utf16le.vbs"),
            (Kind::JScript, "good-wsh-utf16be.js"),
        ] {
            let bytes = fixture(name);
            let complete = Wsh::parse(&bytes, kind).unwrap();
            for end in 0..bytes.len() {
                // WSF may omit trailing root whitespace, but it must change the signed digest.
                if let Ok(short) = Wsh::parse(&bytes[..end], kind) {
                    assert_eq!(kind, Kind::Wsf);
                    assert_ne!(short.digest(Hash::Sha256), complete.digest(Hash::Sha256));
                }
            }
        }
        assert_eq!(extension(Path::new("file.VBE")), Some(Kind::VbScript));
        assert_eq!(extension(Path::new("file.JSE")), Some(Kind::JScript));
        assert_eq!(extension(Path::new("file.WSF")), Some(Kind::Wsf));
        assert_eq!(extension(Path::new("file.txt")), None);
    }
    #[test]
    fn mutated_text_preserves_cms_and_wrong_sips_preserve_signature_math() {
        for (kind, ext) in [
            (Kind::VbScript, "vbs"),
            (Kind::JScript, "js"),
            (Kind::Wsf, "wsf"),
        ] {
            let good_bytes = fixture(&format!("good-wsh.{ext}"));
            let good = Wsh::parse(&good_bytes, kind).unwrap();
            let bad_bytes = fixture(&format!("bad-wsh-digest.{ext}"));
            let bad = Wsh::parse(&bad_bytes, kind).unwrap();
            assert_eq!(good.signature(), bad.signature());
            assert_ne!(good.digest(Hash::Sha256), bad.digest(Hash::Sha256));
            for fault in [
                "sip-type",
                "sip-version",
                "sip-uuid",
                "sip-cross",
                "sip-reserved",
                "offset",
                "no-offset",
            ] {
                let artifact_bytes = fixture(&format!("bad-wsh-{fault}.{ext}"));
                let artifact = Wsh::parse(&artifact_bytes, kind).unwrap();
                let cms = crate::cms::SignedData::parse(artifact.signature()).unwrap();
                for signer in &cms.signers {
                    cms.verify(*signer, false).unwrap();
                }
                if fault.starts_with("sip-") {
                    assert!(cms.wsh_digest(kind).is_err());
                } else {
                    let (hash, expected) = cms.wsh_digest(kind).unwrap();
                    assert_ne!(artifact.digest(hash), expected);
                }
            }
        }
    }
    /// WSH-006: every part of the signed content's type and SIP data is checked
    /// by itself: the content type, the data type, the version, the UUID of the
    /// script's own style, and each of the five reserved numbers.
    #[test]
    fn each_part_of_a_scripts_sip_data_is_checked_alone() {
        let tlv = |tag: u8, body: &[u8]| {
            assert!(body.len() < 128);
            let mut out = vec![tag, u8::try_from(body.len()).unwrap()];
            out.extend_from_slice(body);
            out
        };
        const SIP: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 2, 1, 30];
        let kinds = [
            (Kind::VbScript, "good-wsh.vbs"),
            (Kind::JScript, "good-wsh.js"),
            (Kind::Wsf, "good-wsh.wsf"),
        ];
        for (kind, name) in kinds {
            let bytes = fixture(name);
            let script = Wsh::parse(&bytes, kind).unwrap();
            let mut signed = crate::cms::SignedData::parse(script.signature()).unwrap();
            let good = signed.wsh_digest(kind).unwrap();
            for (other, _) in kinds {
                assert_eq!(signed.wsh_digest(other).is_ok(), other == kind);
            }
            let digest = signed.content.children().unwrap()[1].full;
            // The data type and the numbers around the UUID, the version first.
            let content = |data_type: &[u8], uuid: &[u8], numbers: &[u8]| {
                let mut sip = tlv(2, &numbers[..1]);
                sip.extend(tlv(4, uuid));
                for &number in &numbers[1..] {
                    sip.extend(tlv(2, &[number]));
                }
                let data = [tlv(6, data_type), tlv(0x30, &sip)].concat();
                tlv(0x30, &[&tlv(0x30, &data), digest].concat())
            };
            let uuid = kind.uuid();
            let mut rows = vec![
                (content(SIP, &uuid, &[1, 0, 0, 0, 0, 0]), None),
                (
                    content(&SIP[..9], &uuid, &[1, 0, 0, 0, 0, 0]),
                    Some("invalid WSH SIP type"),
                ),
                (
                    content(SIP, &uuid[..15], &[1, 0, 0, 0, 0, 0]),
                    Some("invalid WSH SIP UUID"),
                ),
                (
                    content(SIP, &uuid, &[2, 0, 0, 0, 0, 0]),
                    Some("unsupported WSH SIP version"),
                ),
            ];
            for field in 1..6 {
                let mut numbers = [1, 0, 0, 0, 0, 0];
                numbers[field] = 1;
                rows.push((
                    content(SIP, &uuid, &numbers),
                    Some("invalid WSH SIP reserved field"),
                ));
            }
            // A number too few and one too many.
            for numbers in [&[1, 0, 0, 0, 0][..], &[1, 0, 0, 0, 0, 0, 0]] {
                rows.push((content(SIP, &uuid, numbers), Some("")));
            }
            for (bytes, expected) in &rows {
                let mut rest = bytes.as_slice();
                signed.content = crate::der::take(&mut rest).unwrap();
                match (signed.wsh_digest(kind), expected) {
                    (Ok(digest), None) => assert_eq!(digest, good),
                    (Err(error), Some(message)) => {
                        assert!(error.to_string().contains(message), "{error}");
                    }
                    (result, _) => panic!("{expected:?}: {result:?}"),
                }
            }
            // id-data (RFC 5652), 1.2.840.113549.1.7.1, and the SIP data type.
            for other in [&[42, 134, 72, 134, 247, 13, 1, 7, 1][..], SIP] {
                let mut signed = crate::cms::SignedData::parse(script.signature()).unwrap();
                signed.content_type = other;
                assert_eq!(
                    signed.wsh_digest(kind).unwrap_err().to_string(),
                    "not a WSH Authenticode signature"
                );
            }
        }
    }
    #[test]
    fn independent_mutations_preserve_valid_cms_signatures() {
        for (kind, ext) in [
            (Kind::VbScript, "vbs"),
            (Kind::VbScript, "vbe"),
            (Kind::JScript, "js"),
            (Kind::JScript, "jse"),
            (Kind::Wsf, "wsf"),
        ] {
            let good_bytes = fixture(&format!("wsh-independent-jsign.{ext}"));
            let good = Wsh::parse(&good_bytes, kind).unwrap();
            let bad_bytes = fixture(&format!("bad-wsh-independent-digest.{ext}"));
            let bad = Wsh::parse(&bad_bytes, kind).unwrap();
            assert_eq!(good.signature(), bad.signature());
            let cms = crate::cms::SignedData::parse(bad.signature()).unwrap();
            for signer in &cms.signers {
                cms.verify(*signer, false).unwrap();
            }
            let (hash, expected) = cms.wsh_digest(kind).unwrap();
            assert_eq!(good.digest(hash), expected);
            assert_ne!(bad.digest(hash), expected);
        }
    }
    #[test]
    fn resource_limits_reject_before_base64_or_xml_allocation() {
        let too_large = vec![b' '; 64 * 1024 * 1024 + 1];
        assert!(
            format!(
                "{:#}",
                Wsh::parse(&too_large, Kind::VbScript).err().unwrap()
            )
            .contains("64 MiB")
        );
        drop(too_large);
        let (begin, end, prefix) = Kind::JScript.markers();
        let mut block = format!("\r\n{begin}\r\n{prefix}");
        block.push_str(&"A".repeat(16 * 1024 * 1024));
        block.push_str(&format!("\r\n{end}\r\n"));
        assert!(
            format!(
                "{:#}",
                Wsh::parse(block.as_bytes(), Kind::JScript).err().unwrap()
            )
            .contains("oversized")
        );
    }
    #[test]
    fn library_dispatch_and_serialized_domain_contract() {
        let options = crate::VerifyOptions {
            trust: None,
            check_revocation: false,
            allow_sha1: false,
            require_critical_tsa_eku: false,
            allow_countersignature_content_type: false,
            now: 1_800_000_000,
            signatures: crate::domain::SignaturePolicy::All,
        };
        for (name, format) in [
            ("good-wsh.vbs", "vbscript_authenticode"),
            ("good-wsh.jse", "jscript_authenticode"),
            ("good-wsh.wsf", "wsf_authenticode"),
        ] {
            let bytes = fixture(name);
            for report in [
                crate::verify(&bytes, &options).unwrap(),
                crate::verify_wsh(&bytes, &options).unwrap(),
            ] {
                assert_eq!(report.format.as_str(), format);
                let value = serde_json::to_value(report.answer(crate::Include::none())).unwrap();
                assert!(value.pointer("/signatures/0/digests/script").is_some());
                assert!(value.pointer("/signatures/0/digests/image").is_none());
                let roundtrip: crate::domain::Answer =
                    serde_json::from_value(value.clone()).unwrap();
                assert_eq!(serde_json::to_value(roundtrip).unwrap(), value);
            }
        }
        let error = crate::verify_wsh(&fixture("bad-wsh-mixed.vbs"), &options)
            .unwrap_err()
            .into_error();
        assert_eq!(error.code, ErrorCode::InvalidWsh);
        assert_eq!(error.stage, Stage::Wsh);
        let value = serde_json::to_value(error).unwrap();
        assert_eq!(value["code"], "invalid_wsh");
        assert_eq!(value["stage"], "wsh");
        let unsigned = crate::verify_wsh(&fixture("unsigned-wsh.vbs"), &options)
            .unwrap_err()
            .into_error();
        assert_eq!(unsigned.code, ErrorCode::Unsigned);
        assert_eq!(unsigned.stage, Stage::Wsh);
    }
    /// WSH-011: `verify_wsh` takes no name, so a script without a payload
    /// prefix is unsigned to it, where a name's style reports what is wrong.
    #[test]
    fn without_a_name_a_script_with_no_payload_prefix_is_unsigned() {
        let options = crate::VerifyOptions {
            trust: None,
            check_revocation: false,
            allow_sha1: false,
            require_critical_tsa_eku: false,
            allow_countersignature_content_type: false,
            now: 1_800_000_000,
            signatures: crate::domain::SignaturePolicy::All,
        };
        for (text, name) in [
            ("<job>\r\n<signature>\r\n</signature>\r\n</job>", "a.wsf"),
            ("<job>\r\n<signature>\r\n</job>", "a.wsf"),
            ("x\0y", "a.vbs"),
            ("\u{e9}", "a.js"),
        ] {
            let unnamed = crate::verify_wsh(text.as_bytes(), &options).unwrap_err();
            assert_eq!(unnamed.error().code, ErrorCode::Unsigned, "{text:?}");
            assert_eq!(unnamed.error().stage, Stage::Wsh);
            let named =
                crate::verify::verify_with_hint(text.as_bytes(), Some(name), &options).unwrap_err();
            assert_eq!(named.error().code, ErrorCode::InvalidWsh, "{text:?}");
            assert_eq!(named.error().stage, Stage::Wsh);
        }
    }
}
