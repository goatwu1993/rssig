//! Input classification shared by the CLI and byte-oriented verification API.
//! Binary magic outranks filename hints; text hints outrank signature markers.
//! Input that matches no supported format is `unsupported_format` at `input`,
//! naming a format it recognises but does not verify (CLI `format-detection`).
use crate::{
    der,
    domain::{ErrorCode, Stage, VerificationError, VerifiedFormat},
    parse::markers,
    wsh::{self, Kind},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Pe,
    Msi,
    Cab,
    Navx,
    Powershell,
    PowershellXml,
    Wsh(Kind),
    Appx,
    Rdp,
}

impl Format {
    pub(crate) fn report_format(self) -> VerifiedFormat {
        match self {
            Self::Pe => VerifiedFormat::PeAuthenticode,
            Self::Msi => VerifiedFormat::MsiAuthenticode,
            Self::Cab => VerifiedFormat::CabAuthenticode,
            Self::Navx => VerifiedFormat::NavxAuthenticode,
            Self::Powershell => VerifiedFormat::PowershellAuthenticode,
            Self::PowershellXml => VerifiedFormat::PowershellXmlAuthenticode,
            Self::Wsh(Kind::VbScript) => VerifiedFormat::VbscriptAuthenticode,
            Self::Wsh(Kind::JScript) => VerifiedFormat::JscriptAuthenticode,
            Self::Wsh(Kind::Wsf) => VerifiedFormat::WsfAuthenticode,
            Self::Appx => VerifiedFormat::AppxAuthenticode,
            Self::Rdp => VerifiedFormat::RdpSignedSettings,
        }
    }
}

fn binary(bytes: &[u8]) -> Option<Format> {
    if bytes.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        Some(Format::Msi)
    } else if bytes.starts_with(crate::navx::MAGIC) {
        Some(Format::Navx)
    } else if bytes.starts_with(crate::cab::MAGIC) {
        Some(Format::Cab)
    } else if bytes.starts_with(b"PK\x03\x04") {
        Some(Format::Appx)
    } else if bytes.starts_with(b"MZ") {
        Some(Format::Pe)
    } else {
        None
    }
}

/// szOID_CTL (1.3.6.1.4.1.311.10.1): the eContentType of a certificate trust
/// list, which a security catalog is and a root-list STL also is.
const CTL: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 10, 1];
/// szOID_CATALOG_LIST (1.3.6.1.4.1.311.12.1.1): the CTL subjectUsage that makes
/// a trust list a security catalog.
const CATALOG_LIST: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 12, 1, 1];

/// A security catalog: a DER ContentInfo holding SignedData whose
/// eContentType is szOID_CTL and whose CTL subjectUsage lists
/// szOID_CATALOG_LIST. Only the headers up to that usage are read; the rest of
/// the trust list and the signature are neither parsed nor checked.
fn is_catalog(bytes: &[u8]) -> bool {
    let lists_catalog_usage = || -> anyhow::Result<bool> {
        let outer = der::fields(der::one(bytes, 0x30)?, 2)?;
        if !der::oid(outer[0], crate::parse::cms::SIGNED_DATA) {
            return Ok(false);
        }
        let mut signed_data = der::one(outer[1].expect(0xa0)?.body, 0x30)?.body;
        der::take(&mut signed_data)?.expect(2)?;
        der::take(&mut signed_data)?.expect(0x31)?;
        let mut content_info = der::take(&mut signed_data)?.expect(0x30)?.body;
        if !der::oid(der::take(&mut content_info)?, CTL) {
            return Ok(false);
        }
        // The CTL, held directly (legacy PKCS#7) or in an OCTET STRING (CMS).
        let mut explicit = der::one(content_info, 0xa0)?.body;
        let mut content = der::take(&mut explicit)?;
        anyhow::ensure!(explicit.is_empty(), "trailing DER data");
        if content.tag == 4 {
            content = der::one(content.body, 0x30)?;
        }
        let mut ctl = content.expect(0x30)?.body;
        let mut usage = der::take(&mut ctl)?;
        if usage.tag == 2 {
            usage = der::take(&mut ctl)?;
        }
        Ok(usage
            .expect(0x30)?
            .children()?
            .into_iter()
            .any(|oid| der::oid(oid, CATALOG_LIST)))
    };
    lists_catalog_usage().unwrap_or(false)
}

/// The error for input of no supported format, naming a recognised one.
fn unsupported(bytes: &[u8]) -> VerificationError {
    if is_catalog(bytes) {
        VerificationError::new(
            ErrorCode::UnsupportedFormat,
            Stage::Input,
            "unsupported format: a security catalog (SignedData of a certificate trust list); \
             catalog verification is not implemented",
        )
        .detail("recognized_format", "security_catalog")
    } else {
        VerificationError::new(
            ErrorCode::UnsupportedFormat,
            Stage::Input,
            "unsupported format: the input matches no supported format (PE, MSI/MSP, CAB, \
             NAVX, PowerShell, WSH, RDP or MSIX/AppX)",
        )
    }
}

#[cfg(test)]
pub(crate) fn is_binary(bytes: &[u8]) -> bool {
    binary(bytes).is_some()
}

/// Classify bytes using binary magic, then an optional filename's extension,
/// then text signature markers. Input that matches none is `unsupported_format`
/// at `input`, with `details.recognized_format` naming a security catalog (CLI candidate
/// rule `format-detection`); a file that starts with `MZ` is a PE, however
/// broken. Supply a filename, not a filesystem path. Detection does not
/// validate the input.
pub fn detect(bytes: &[u8], filename: Option<&str>) -> Result<Format, VerificationError> {
    if let Some(format) = binary(bytes) {
        return Ok(format);
    }
    if let Some(extension) = filename
        .and_then(|name| name.rsplit_once('.'))
        .filter(|(stem, _)| !stem.is_empty())
        .map(|(_, ext)| ext.to_ascii_lowercase())
    {
        let hint = match extension.as_str() {
            "appx" | "msix" | "appxbundle" | "msixbundle" => Some(Format::Appx),
            "ps1xml" => Some(Format::PowershellXml),
            "rdp" => Some(Format::Rdp),
            "ps1" | "psm1" | "psd1" => Some(Format::Powershell),
            "vbs" | "vbe" => Some(Format::Wsh(Kind::VbScript)),
            "js" | "jse" => Some(Format::Wsh(Kind::JScript)),
            "wsf" => Some(Format::Wsh(Kind::Wsf)),
            _ => None,
        };
        if let Some(format) = hint {
            return Ok(format);
        }
    }
    // One pass for every marker in every encoding (LIMIT-T014).
    let found = markers::scan(bytes);
    if found.any(&[markers::VBSCRIPT, markers::JSCRIPT, markers::WSF]) {
        wsh::kind_of(found)
            .map(Format::Wsh)
            .map_err(|e| VerificationError::from_internal(e, ErrorCode::InvalidWsh, Stage::Wsh))
    } else if found.has(markers::POWERSHELL) {
        Ok(Format::Powershell)
    } else if found.has(markers::POWERSHELL_XML) {
        Ok(Format::PowershellXml)
    } else if found.any(&[markers::RDP_SIGNSCOPE, markers::RDP_SIGNATURE]) {
        Ok(Format::Rdp)
    } else {
        Err(unsupported(bytes))
    }
}

/// The text-marker step of detection as it was before LIMIT-T014: one scan
/// of the whole input per marker and encoding (the old `contains`, verbatim)
/// in the old order of formats. Kept as the oracle the single-pass scan is
/// compared with, in unit tests over every fixture and in the
/// `detect_markers` fuzz target; never used to classify.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) mod oracle {
    use super::*;
    use alloc::vec::Vec;

    fn contains(bytes: &[u8], marker: &str) -> bool {
        let le: Vec<_> = marker.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let be: Vec<_> = marker.encode_utf16().flat_map(u16::to_be_bytes).collect();
        [marker.as_bytes(), &le, &be]
            .iter()
            .any(|needle| bytes.windows(needle.len()).any(|w| w == *needle))
    }
    const KINDS: [Kind; 3] = [Kind::VbScript, Kind::JScript, Kind::Wsf];

    /// Whether each of [`markers::MARKERS`] occurs, as the old scans asked.
    pub(crate) fn found(bytes: &[u8]) -> [bool; 7] {
        [
            "'' SIG ''",
            "// SIG //",
            "** SIG **",
            "# SIG #",
            "<!-- SIG #",
            "signscope:s:",
            "signature:s:",
        ]
        .map(|marker| contains(bytes, marker))
    }

    /// The old text-marker classification: the WSH style (or the error for
    /// mixed styles), then PowerShell, PowerShell XML and RDP, else `None`.
    pub(crate) fn classify(bytes: &[u8]) -> Option<Result<Format, VerificationError>> {
        let wsh: Vec<_> = KINDS
            .into_iter()
            .filter(|k| contains(bytes, k.markers().2.trim_end()))
            .collect();
        if !wsh.is_empty() {
            Some(if wsh.len() == 1 {
                Ok(Format::Wsh(wsh[0]))
            } else {
                Err(VerificationError::new(
                    ErrorCode::InvalidWsh,
                    Stage::Wsh,
                    "mixed WSH signature styles",
                ))
            })
        } else if contains(bytes, "# SIG #") {
            Some(Ok(Format::Powershell))
        } else if contains(bytes, "<!-- SIG #") {
            Some(Ok(Format::PowershellXml))
        } else if ["signscope:s:", "signature:s:"]
            .iter()
            .any(|m| contains(bytes, m))
        {
            Some(Ok(Format::Rdp))
        } else {
            None
        }
    }

    /// Panic unless the single-pass scan finds what the old scans found and
    /// detection without a filename classifies text as they did.
    pub(crate) fn check(bytes: &[u8]) {
        let found = markers::scan(bytes);
        let expected = found_of(bytes);
        assert_eq!(found, expected, "marker scan differs from the old scans");
        if binary(bytes).is_some() {
            return;
        }
        let detected = detect(bytes, None);
        match (classify(bytes), &detected) {
            (None, Err(error)) => assert_eq!(error.code, ErrorCode::UnsupportedFormat),
            (Some(Ok(old)), Ok(new)) => assert_eq!(old, *new),
            (Some(Err(old)), Err(new)) => {
                assert_eq!((old.code, old.stage), (new.code, new.stage));
                assert_eq!(old.message, new.message);
            }
            (old, new) => panic!("detection changed: {old:?} became {new:?}"),
        }
    }

    fn found_of(bytes: &[u8]) -> markers::Found {
        let mut found = markers::Found::default();
        for (index, hit) in self::found(bytes).into_iter().enumerate() {
            if hit {
                found.set(index);
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{vec, vec::Vec};

    #[test]
    fn binary_magic_outranks_every_text_and_package_filename_hint() {
        for (bytes, expected) in [
            (b"MZ".as_slice(), Format::Pe),
            (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", Format::Msi),
            (crate::cab::MAGIC, Format::Cab),
            (crate::navx::MAGIC, Format::Navx),
            (b"PK\x03\x04".as_slice(), Format::Appx),
        ] {
            for name in ["x.ps1", "x.ps1xml", "x.vbs", "x.rdp", "x.msix", "x.exe"] {
                assert_eq!(detect(bytes, Some(name)).unwrap(), expected);
            }
        }
    }

    #[test]
    fn text_hints_outrank_markers_and_unknown_bytes_are_unsupported() {
        let ps = include_bytes!("../../tests/fixtures/good-powershell.ps1");
        assert_eq!(detect(ps, None).unwrap(), Format::Powershell);
        assert_eq!(detect(ps, Some("x.RDP")).unwrap(), Format::Rdp);
        assert_eq!(detect(ps, Some("x.PS1XML")).unwrap(), Format::PowershellXml);
        assert_eq!(
            detect(ps, Some("x.VBS")).unwrap(),
            Format::Wsh(Kind::VbScript)
        );
        assert_eq!(detect(ps, Some("x.MSIX")).unwrap(), Format::Appx);
        for name in [None, Some("x.bin"), Some("x.cat"), Some("x.exe")] {
            let error = detect(b"unknown", name).unwrap_err();
            assert_eq!(error.code, ErrorCode::UnsupportedFormat);
            assert_eq!(error.stage, Stage::Input);
            assert!(error.details().is_empty());
        }
    }

    fn named(bytes: &[u8]) -> Option<serde_json::Value> {
        let error = detect(bytes, None).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedFormat);
        error.details().get("recognized_format").cloned()
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        assert!(body.len() < 128);
        [&[tag, body.len() as u8][..], body].concat()
    }

    /// A CTL whose subjectUsage lists `usage`, with or without a version.
    fn ctl(usage: &[u8], version: bool) -> Vec<u8> {
        let mut fields = if version { tlv(2, &[0]) } else { Vec::new() };
        fields.extend(tlv(0x30, &tlv(6, usage)));
        fields.extend(tlv(0x17, b"270115080000Z"));
        tlv(0x30, &fields)
    }

    /// A ContentInfo holding SignedData whose eContentType is `content_type`.
    fn signed_data(content_type: &[u8], trailing: &[u8]) -> Vec<u8> {
        signed_data_of(content_type, ctl(CATALOG_LIST, false), trailing)
    }

    /// The same, with `content` as the encapsulated content.
    fn signed_data_of(content_type: &[u8], content: Vec<u8>, trailing: &[u8]) -> Vec<u8> {
        let content_info = tlv(0x30, &[tlv(6, content_type), tlv(0xa0, &content)].concat());
        let signed = tlv(
            0x30,
            &[tlv(2, &[1]), tlv(0x31, &[]), content_info, tlv(0x31, &[])].concat(),
        );
        let outer = tlv(
            0x30,
            &[tlv(6, crate::parse::cms::SIGNED_DATA), tlv(0xa0, &signed)].concat(),
        );
        [outer, trailing.to_vec()].concat()
    }

    #[test]
    fn only_a_ctl_of_catalog_usage_is_named_a_security_catalog() {
        let catalog = signed_data(CTL, &[]);
        assert_eq!(named(&catalog), Some("security_catalog".into()));
        // Another eContentType, such as SpcIndirectDataContent, is not named.
        assert_eq!(named(&signed_data(crate::cms::INDIRECT, &[])), None);
        // Neither is a catalog with trailing bytes or cut short.
        assert_eq!(named(&signed_data(CTL, &[0])), None);
        assert_eq!(named(&catalog[..catalog.len() - 1]), None);
        // A BER indefinite length is not DER, so the catalog is not named.
        let mut ber = catalog.clone();
        ber[1] = 0x80;
        ber.extend([0, 0]);
        assert_eq!(named(&ber), None);
        // The CTL may carry a version, or sit in an OCTET STRING (CMS).
        assert_eq!(
            named(&signed_data_of(CTL, ctl(CATALOG_LIST, true), &[])),
            Some("security_catalog".into())
        );
        assert_eq!(
            named(&signed_data_of(CTL, tlv(4, &ctl(CATALOG_LIST, false)), &[])),
            Some("security_catalog".into())
        );
        // A CTL of another usage, such as a root list (szOID_ROOT_LIST_SIGNER
        // in authroot.stl), is a trust list but not a catalog.
        let root_list = [43, 6, 1, 4, 1, 130, 55, 10, 3, 9];
        assert_eq!(
            named(&signed_data_of(CTL, ctl(&root_list, false), &[])),
            None
        );
        // A ContentInfo of another type is not SignedData.
        let mut data = catalog.clone();
        data[12] ^= 1;
        assert_eq!(named(&data), None);
    }

    /// Bytes no binary magic claims: zeros, xorshift noise, and runs of
    /// every marker with its last character changed, in each encoding.
    fn unmatched_inputs(len: usize) -> Vec<Vec<u8>> {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let noise = (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .map(|b| if b == b'M' { b'm' } else { b })
            .collect();
        let mut inputs = vec![vec![0; len], noise];
        for marker in crate::parse::markers::MARKERS {
            let mut near = marker.to_vec();
            *near.last_mut().unwrap() ^= 0x20;
            for unit in [
                near.clone(),
                near.iter().flat_map(|&c| [c, 0]).collect(),
                near.iter().flat_map(|&c| [0, c]).collect(),
            ] {
                inputs.push(unit.iter().copied().cycle().take(len).collect());
            }
        }
        // Runs of a first character both RDP markers share, in each
        // encoding: a UTF-16 unit starts six comparisons, a UTF-8 `s` two.
        for unit in [&b"s"[..], b"s\0", b"\0s", b"ss\0\0"] {
            inputs.push(unit.iter().copied().cycle().take(len).collect());
        }
        inputs
    }

    /// LIMIT-T014: detection reads each byte of unmatched input a bounded
    /// number of times, one pass for every marker and encoding together,
    /// where it read it once per marker and encoding (21 passes).
    #[test]
    fn detection_reads_unmatched_input_in_one_bounded_pass() {
        let len = 64 * 1024;
        for bytes in unmatched_inputs(len) {
            let (result, reads) = crate::parse::markers::work::count(|| detect(&bytes, None));
            assert_eq!(result.unwrap_err().code, ErrorCode::UnsupportedFormat);
            let most = crate::parse::markers::work::most_per_start();
            assert!(most <= crate::parse::markers::MAX_READS_PER_START, "{most}");
            // Runs of UTF-16 `s`, the first character of both RDP markers,
            // read each byte about 7.5 times, and runs of near misses up to
            // 5.2; the old scans read every byte of unmatched input at least
            // 21 times.
            assert!(
                reads <= 8 * len,
                "{reads} reads of {len} bytes: {:?}",
                &bytes[..24]
            );
        }
    }

    /// The single-pass scan finds what the old per-marker scans found, and
    /// detection classifies as they did, on every fixture, on each fixture
    /// cut at either end, and on the unmatched inputs above.
    #[test]
    fn detection_matches_the_old_scans_on_every_fixture() {
        let dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures"));
        let mut count = 0;
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if !path.is_file() {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            oracle::check(&bytes);
            // Past any binary magic or a BOM's first byte, and cut short.
            oracle::check(&bytes[1.min(bytes.len())..]);
            oracle::check(&bytes[3.min(bytes.len())..]);
            oracle::check(&bytes[..bytes.len().saturating_sub(1)]);
            count += 1;
        }
        assert!(count > 100, "{count} fixtures");
        for bytes in unmatched_inputs(4096) {
            oracle::check(&bytes);
        }
    }

    /// The oracle sees the mixed-style WSH error detection reports.
    #[test]
    fn mixed_wsh_styles_fail_as_they_did() {
        let bytes = b"'' SIG '' x\n// SIG // y\n";
        oracle::check(bytes);
        let error = detect(bytes, None).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidWsh);
    }

    /// A catalog is named only where detection finds no format: binary magic
    /// and a filename hint still decide, so this changes no other result.
    #[test]
    fn a_catalog_is_named_only_where_no_format_matches() {
        let catalog = signed_data(CTL, &[]);
        assert_eq!(detect(&catalog, Some("x.ps1")).unwrap(), Format::Powershell);
        assert_eq!(
            detect(&catalog, Some("x.cat")).unwrap_err().details()["recognized_format"],
            "security_catalog"
        );
    }
}
