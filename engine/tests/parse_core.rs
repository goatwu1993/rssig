//! Runs against the same parser with or without the verification/CLI features.
#[path = "common/crosscheck.rs"]
mod crosscheck;
use rssig_engine::parse::{ErrorKind, Pe, PeTrait, SignedData};

const GOOD: &[u8] = include_bytes!("../../tests/fixtures/good-pe64.exe");

/// PE-008: `Pe::signature()` reports a second entry repeating the first's
/// revision and type as its own kind, with the entry's index, before any
/// entry's payload is read; a second entry whose table framing fails is
/// PE-004's framing error.
#[test]
fn a_repeated_entry_is_its_own_parser_error() {
    for (bytes, kind, entry) in [
        (
            include_bytes!("../../tests/fixtures/pe-008-two-good-entries.exe").as_slice(),
            ErrorKind::DuplicateCertificateEntry,
            Some(1),
        ),
        (
            include_bytes!("../../tests/fixtures/pe-008-65-entries.exe").as_slice(),
            ErrorKind::DuplicateCertificateEntry,
            Some(1),
        ),
        (
            include_bytes!("../../tests/fixtures/pe-008-trailing-then-good-entries.exe").as_slice(),
            ErrorKind::DuplicateCertificateEntry,
            Some(1),
        ),
        (
            include_bytes!("../../tests/fixtures/pe-008-good-then-trailing-entries.exe").as_slice(),
            ErrorKind::DuplicateCertificateEntry,
            Some(1),
        ),
        (
            include_bytes!("../../tests/fixtures/pe-008-good-then-overlong-entries.exe").as_slice(),
            ErrorKind::InvalidCertificateTable,
            None,
        ),
    ] {
        let error = Pe::parse(bytes).unwrap().signature().unwrap_err();
        assert_eq!(error.kind(), kind);
        assert_eq!(error.duplicate_certificate_entry(), entry);
    }
}

/// PE-004 refuses a second entry of another revision or type while the
/// table walk frames it, so every admitted entry is revision 2.0 PKCS#7 and
/// a table stops at its second entry. LIMIT-003 dropped the entry budget on
/// that premise, and `Pe::certificate` (PE-T006) returns one payload on it,
/// refusing a second entry of another pair. Every revision and type the PE
/// Format and UEFI document is tried, so if PE-T004 admits or skips any of
/// them this fails, and that change must bring back an entry bound and say which
/// payload is the signature (docs/tasks/pe-t004.md).
#[test]
fn a_second_entry_of_another_revision_or_type_is_refused_in_the_walk() {
    let two = include_bytes!("../../tests/fixtures/pe-008-two-good-entries.exe");
    let pe = Pe::parse(two).unwrap();
    let first = pe.signature().unwrap_err();
    assert_eq!(first.kind(), ErrorKind::DuplicateCertificateEntry);
    // The second WIN_CERTIFICATE starts after the first, padded to 8 bytes.
    let start = two.len() - (two.len() - 1024) / 2;
    assert_eq!(two[start + 4..start + 8], [0, 2, 2, 0]);
    // PE Format: wRevision WIN_CERT_REVISION_1_0 and _2_0; wCertificateType
    // X509, PKCS_SIGNED_DATA, RESERVED_1 and TS_STACK_SIGNED. UEFI adds
    // WIN_CERT_TYPE_EFI_PKCS115 (0x0EF0) and WIN_CERT_TYPE_EFI_GUID (0x0EF1).
    let revisions: [u16; 2] = [0x0100, 0x0200];
    let types: [u16; 6] = [1, 2, 3, 4, 0x0ef0, 0x0ef1];
    let pairs = revisions
        .into_iter()
        .flat_map(|revision| types.map(|kind| (revision, kind)))
        .filter(|pair| *pair != (0x0200, 2));
    for pair in pairs {
        let mut bytes = two.to_vec();
        bytes[start + 4..start + 6].copy_from_slice(&pair.0.to_le_bytes());
        bytes[start + 6..start + 8].copy_from_slice(&pair.1.to_le_bytes());
        let error = Pe::parse(&bytes).unwrap().signature().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidCertificateTable, "{pair:?}");
        assert_eq!(error.duplicate_certificate_entry(), None, "{pair:?}");
        // PE-004's walk refuses the pair itself, not the second-entry check
        // after it, which reports the same kind.
        let chain = format!("{error:#}");
        assert!(
            chain.ends_with("unsupported WIN_CERTIFICATE revision/type"),
            "{pair:?}: {chain}"
        );
    }
}

/// PE-008 stops a table at its second entry: the walk returns before it
/// frames a third, so `pe-008-65-entries.exe` with its third entry's length
/// run past the table is still the repeat at entry 1. A walk that framed
/// every entry first would report that framing error instead. LIMIT-003
/// dropped the entry budget on this premise.
#[test]
fn the_walk_stops_at_the_second_entry() {
    let table = include_bytes!("../../tests/fixtures/pe-008-65-entries.exe");
    // 65 entries of one length, from offset 1024, each padded to 8 bytes.
    let stride = (table.len() - 1024) / 65;
    let third = 1024 + 2 * stride;
    assert_eq!(table[third + 4..third + 8], [0, 2, 2, 0]);
    let mut bytes = table.to_vec();
    bytes[third..third + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    let error = Pe::parse(&bytes).unwrap().signature().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::DuplicateCertificateEntry);
    assert_eq!(error.duplicate_certificate_entry(), Some(1));
}

#[test]
fn parser_errors_are_independent_of_verification() {
    for (bytes, kind) in [
        (
            include_bytes!("../../tests/fixtures/bad-truncated.exe").as_slice(),
            ErrorKind::InvalidPe,
        ),
        (
            include_bytes!("../../tests/fixtures/bad-pe-header-offset.exe").as_slice(),
            ErrorKind::InvalidPe,
        ),
        (
            include_bytes!("../../tests/fixtures/unsigned.exe").as_slice(),
            ErrorKind::Unsigned,
        ),
    ] {
        let error = Pe::parse(bytes).unwrap_err();
        assert_eq!(error.kind(), kind);
        let _: &dyn core::error::Error = &error;
        assert!(!error.to_string().is_empty());
        // `{}` names the kind; `{:#}` appends the causes (contract unit-tested per kind).
        let chain = format!("{error:#}");
        assert!(chain.starts_with(&format!("{error}: ")), "{chain}");
    }
    let pe = Pe::parse(include_bytes!(
        "../../tests/fixtures/bad-certificate-payload.exe"
    ))
    .unwrap();
    assert_eq!(
        pe.signature().unwrap_err().kind(),
        ErrorKind::InvalidCertificateTable
    );
    assert_eq!(
        SignedData::parse(include_bytes!(
            "../../tests/fixtures/parse-truncated-cms.der"
        ))
        .unwrap_err()
        .kind(),
        ErrorKind::MalformedCms,
    );
}

#[test]
fn borrowed_pe_chunks_preserve_the_authenticode_digest() {
    use sha2::{Digest, Sha256};
    for (bytes, expected) in [
        (
            GOOD,
            "dea5b51087a941e1757bc435b116fc1a7dfc9c8343bf4cb27b7fc9431a9dd30f",
        ),
        (
            include_bytes!("../../tests/fixtures/bad-image-digest.exe").as_slice(),
            "821ba3d28e9ea20b53901de76a090d109e9dced8426ca75f2f844543b59cd243",
        ),
    ] {
        let pe = Pe::parse(bytes).unwrap();
        let mut hash = Sha256::new();
        for chunk in pe.authenticode_chunks() {
            assert!(chunk.as_ptr() >= bytes.as_ptr());
            assert!(chunk.as_ptr_range().end <= bytes.as_ptr_range().end);
            hash.update(chunk);
        }
        assert_eq!(format!("{:x}", hash.finalize()), expected);
    }
}

#[test]
fn cms_inspection_borrows_signer_encodings_without_allocating_on_access() {
    let pe = Pe::parse(GOOD).unwrap();
    let bytes = pe.signature().unwrap();
    let cms = SignedData::parse(bytes).unwrap();
    let signers: &[&[u8]] = cms.signer_infos();
    assert_eq!(signers.len(), 1);
    assert_eq!(signers.as_ptr(), cms.signer_infos().as_ptr());
    assert!(signers[0].as_ptr() >= bytes.as_ptr());
    assert!(signers[0].as_ptr_range().end <= bytes.as_ptr_range().end);
    assert_eq!(cms.certificate_choices().len(), 2);
    assert_eq!(cms.content_type().to_string(), "1.3.6.1.4.1.311.2.1.4");
}

#[test]
fn generic_pe_trait_digest_matches_existing_authenticode_chunks() {
    use sha2::{Digest, Sha256};
    let pe = Pe::parse(GOOD).unwrap();
    let mut generic = Sha256::new();
    rssig_engine::parse::authenticode_digest(&pe, &mut generic).unwrap();
    let mut chunks = Sha256::new();
    for chunk in pe.authenticode_chunks() {
        chunks.update(chunk);
    }
    assert_eq!(generic.finalize(), chunks.finalize());
    assert_eq!(pe.offsets().unwrap().after_header, 512);
    assert_eq!(pe.num_sections(), 1);
    assert_eq!(pe.section_data_range(1).unwrap(), 512..1024);
    assert_eq!(pe.certificate_table_range().unwrap(), Some(1024..2176));
}

#[test]
fn generic_pe_trait_hashes_gaps_and_overlay_but_excludes_certificate_table() {
    use sha2::{Digest, Sha256};
    struct ExternalPe<'a>(&'a [u8]);
    impl rssig_engine::parse::PeTrait for ExternalPe<'_> {
        fn data(&self) -> &[u8] {
            self.0
        }
        fn num_sections(&self) -> usize {
            1
        }
        fn section_data_range(
            &self,
            index: usize,
        ) -> Result<std::ops::Range<usize>, rssig_engine::parse::PeOffsetError> {
            if index == 1 {
                Ok(28..30)
            } else {
                Err(rssig_engine::parse::PeOffsetError)
            }
        }
        fn certificate_table_range(
            &self,
        ) -> Result<Option<std::ops::Range<usize>>, rssig_engine::parse::PeOffsetError> {
            Ok(Some(32..40))
        }
        fn offsets(
            &self,
        ) -> Result<rssig_engine::parse::PeOffsets, rssig_engine::parse::PeOffsetError> {
            Ok(rssig_engine::parse::PeOffsets {
                check_sum: 4,
                after_check_sum: 8,
                security_data_dir: 12,
                after_security_data_dir: 20,
                after_header: 24,
            })
        }
    }
    let bytes: Vec<u8> = (0..40).collect();
    let mut actual = Sha256::new();
    rssig_engine::parse::authenticode_digest(&ExternalPe(&bytes), &mut actual).unwrap();
    let mut expected = Sha256::new();
    for range in [0..4, 8..12, 20..32] {
        expected.update(&bytes[range]);
    }
    assert_eq!(actual.finalize(), expected.finalize());
}

#[test]
fn generic_pe_digest_matches_committed_gap_overlay_fixture() {
    use sha2::{Digest, Sha256};
    let pe = Pe::parse(include_bytes!(
        "../../tests/fixtures/bad-pe-gap-overlay-digest.exe"
    ))
    .unwrap();
    let mut hash = Sha256::new();
    rssig_engine::parse::authenticode_digest(&pe, &mut hash).unwrap();
    assert_eq!(
        format!("{:x}", hash.finalize()),
        "52dcc6b7526e7ebf531f9493ebba135f41eba0639a9cad7c7518fb6e2f5fc21d"
    );
}

#[derive(Clone)]
struct ExternalLayout {
    count: Option<usize>,
    offsets: rssig_engine::parse::PeOffsets,
    sections: Vec<std::ops::Range<usize>>,
    certificate: Option<std::ops::Range<usize>>,
}

impl Default for ExternalLayout {
    fn default() -> Self {
        Self {
            count: None,
            offsets: rssig_engine::parse::PeOffsets {
                check_sum: 4,
                after_check_sum: 8,
                security_data_dir: 12,
                after_security_data_dir: 20,
                after_header: 24,
            },
            sections: vec![24..28, 28..32],
            certificate: Some(32..40),
        }
    }
}

impl PeTrait for ExternalLayout {
    fn data(&self) -> &[u8] {
        b"0123456789012345678901234567890123456789"
    }
    fn offsets(
        &self,
    ) -> Result<rssig_engine::parse::PeOffsets, rssig_engine::parse::PeOffsetError> {
        Ok(self.offsets.clone())
    }
    fn num_sections(&self) -> usize {
        self.count.unwrap_or(self.sections.len())
    }
    fn section_data_range(
        &self,
        index: usize,
    ) -> Result<std::ops::Range<usize>, rssig_engine::parse::PeOffsetError> {
        self.sections
            .get(
                index
                    .checked_sub(1)
                    .ok_or(rssig_engine::parse::PeOffsetError)?,
            )
            .cloned()
            .ok_or(rssig_engine::parse::PeOffsetError)
    }
    fn certificate_table_range(
        &self,
    ) -> Result<Option<std::ops::Range<usize>>, rssig_engine::parse::PeOffsetError> {
        Ok(self.certificate.clone())
    }
}

#[derive(Default)]
struct RecordingSink(Vec<u8>);
impl digest::Update for RecordingSink {
    fn update(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }
}

#[test]
#[allow(clippy::single_range_in_vec_init)] // Each element is a section range, not its bytes.
fn generic_pe_rejects_invalid_layout_without_updating_sink() {
    let base = ExternalLayout::default();
    let mut invalid = Vec::new();
    for certificate in [
        40..48,
        24..32,
        16..40,
        32..32,
        33..40,
        32..39,
        std::ops::Range { start: 40, end: 32 },
        usize::MAX - 7..usize::MAX,
    ] {
        invalid.push(ExternalLayout {
            certificate: Some(certificate),
            ..base.clone()
        });
    }
    for sections in [
        vec![20..24],
        vec![24..29, 28..32],
        vec![24..26, 28..32],
        vec![24..40],
        vec![24..41],
        vec![std::ops::Range { start: 28, end: 24 }],
    ] {
        invalid.push(ExternalLayout {
            sections,
            ..base.clone()
        });
    }
    for count in [3, u16::MAX as usize + 1, usize::MAX] {
        invalid.push(ExternalLayout {
            count: Some(count),
            ..base.clone()
        });
    }
    for field in 0..7 {
        let mut view = base.clone();
        match field {
            0 => view.offsets.after_check_sum = 7,
            1 => view.offsets.after_security_data_dir = 19,
            2 => {
                view.offsets.security_data_dir = 6;
                view.offsets.after_security_data_dir = 14;
            }
            3 => view.offsets.after_header = 19,
            4 => view.offsets.after_header = 41,
            5 => view.offsets.check_sum = usize::MAX,
            _ => view.offsets.security_data_dir = usize::MAX,
        }
        invalid.push(view);
    }
    for (i, view) in invalid.iter().enumerate() {
        let mut sink = RecordingSink(b"prefix".to_vec());
        assert_eq!(
            rssig_engine::parse::authenticode_digest(view, &mut sink),
            Err(rssig_engine::parse::PeOffsetError),
            "layout {i}"
        );
        assert_eq!(sink.0, b"prefix", "layout {i} partially updated sink");
    }
}

#[test]
fn generic_pe_supports_unsigned_and_reordered_sections() {
    for certificate in [Some(32..40), None] {
        let end = certificate.as_ref().map_or(40, |r| r.start);
        let view = ExternalLayout {
            sections: vec![28..32, 24..28, 0..0],
            certificate,
            ..ExternalLayout::default()
        };
        let mut sink = RecordingSink::default();
        rssig_engine::parse::authenticode_digest(&view, &mut sink).unwrap();
        let bytes = view.data();
        assert_eq!(
            sink.0,
            [&bytes[..4], &bytes[8..12], &bytes[20..end]].concat()
        );
    }
}

#[test]
fn generic_pe_hashes_sectionless_images() {
    for certificate in [Some(32..40), None] {
        let end = certificate.as_ref().map_or(40, |r| r.start);
        let view = ExternalLayout {
            sections: Vec::new(),
            certificate,
            ..ExternalLayout::default()
        };
        let mut sink = RecordingSink::default();
        rssig_engine::parse::authenticode_digest(&view, &mut sink).unwrap();
        let bytes = view.data();
        assert_eq!(
            sink.0,
            [&bytes[..4], &bytes[8..12], &bytes[20..end]].concat()
        );
    }
}

#[test]
fn cab_and_navx_borrow_container_signature_and_digest_bytes() {
    use rssig_engine::parse::{Cab, Navx};
    use sha2::{Digest, Sha256};
    fn borrowed(input: &[u8], slice: &[u8]) {
        assert!(slice.as_ptr() >= input.as_ptr());
        assert!(slice.as_ptr_range().end <= input.as_ptr_range().end);
    }
    for bytes in [
        include_bytes!("../../tests/fixtures/good.cab").as_slice(),
        include_bytes!("../../tests/fixtures/cab-independent-jsign.cab").as_slice(),
        include_bytes!("../../tests/fixtures/bad-cab-digest.cab").as_slice(),
        include_bytes!("../../tests/fixtures/bad-cab-framing-and-digest.cab").as_slice(),
    ] {
        let cab = Cab::parse(bytes).unwrap();
        let end = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        assert_eq!(cab.as_bytes().as_ptr(), bytes.as_ptr());
        assert_eq!(cab.signature(), &bytes[end..]);
        borrowed(bytes, cab.signature());
        let mut digest = Sha256::new();
        for chunk in cab.authenticode_chunks() {
            borrowed(bytes, chunk);
            digest.update(chunk);
        }
        // Independent recipe, including the synthetic four zero bytes.
        let expected = [&bytes[..4], &bytes[8..34], &[0; 4], &bytes[60..end]].concat();
        assert_eq!(digest.finalize(), Sha256::digest(expected));
    }
    for bytes in [
        include_bytes!("../../tests/fixtures/good.navx").as_slice(),
        include_bytes!("../../tests/fixtures/navx-independent-jsign.navx").as_slice(),
        include_bytes!("../../tests/fixtures/bad-navx-digest.navx").as_slice(),
        include_bytes!("../../tests/fixtures/bad-navx-framing-and-digest.navx").as_slice(),
    ] {
        let navx = Navx::parse(bytes).unwrap();
        let end = 40 + u32::from_le_bytes(bytes[28..32].try_into().unwrap()) as usize;
        assert_eq!(navx.as_bytes().as_ptr(), bytes.as_ptr());
        assert_eq!(navx.signature(), &bytes[end + 4..bytes.len() - 8]);
        borrowed(bytes, navx.signature());
        let [chunk] = navx.authenticode_chunks();
        borrowed(bytes, chunk);
        assert_eq!(chunk, &bytes[..end]);
    }
}

#[test]
fn cab_and_navx_have_typed_structural_errors_without_verification() {
    use rssig_engine::parse::{Cab, Navx};
    for (error, kind) in [
        (
            Cab::parse(include_bytes!("../../tests/fixtures/bad-cab-offset.cab")).unwrap_err(),
            ErrorKind::InvalidCab,
        ),
        (
            Cab::parse(include_bytes!("../../tests/fixtures/unsigned.cab")).unwrap_err(),
            ErrorKind::UnsignedCab,
        ),
        (
            Cab::parse(include_bytes!(
                "../../tests/fixtures/unsigned-cab-no-reserve.cab"
            ))
            .unwrap_err(),
            ErrorKind::UnsignedCab,
        ),
        (
            Navx::parse(include_bytes!("../../tests/fixtures/bad-navx-offset.navx")).unwrap_err(),
            ErrorKind::InvalidNavx,
        ),
        (
            Navx::parse(include_bytes!("../../tests/fixtures/unsigned.navx")).unwrap_err(),
            ErrorKind::UnsignedNavx,
        ),
    ] {
        assert_eq!(error.kind(), kind);
        let error: &dyn core::error::Error = &error;
        assert!(error.source().is_some());
        assert!(!error.to_string().is_empty());
    }
    // CMS interpretation remains separate from bounded container extraction.
    assert!(
        Cab::parse(include_bytes!(
            "../../tests/fixtures/bad-cab-malformed-cms.cab"
        ))
        .is_ok()
    );
    assert!(
        Navx::parse(include_bytes!(
            "../../tests/fixtures/bad-navx-malformed-cms.navx"
        ))
        .is_ok()
    );
}

#[test]
fn cab_and_navx_truncations_and_extreme_fields_fail_without_panics() {
    use rssig_engine::parse::{Cab, Navx};
    let cab = include_bytes!("../../tests/fixtures/good.cab");
    let navx = include_bytes!("../../tests/fixtures/good.navx");
    for end in 0..cab.len() {
        assert!(Cab::parse(&cab[..end]).is_err(), "CAB prefix {end}");
    }
    for end in 0..navx.len() {
        assert!(Navx::parse(&navx[..end]).is_err(), "NAVX prefix {end}");
    }
    for at in [8, 16, 44, 48, 60, 68, 72] {
        let mut bytes = cab.to_vec();
        bytes[at..at + 4].fill(255);
        assert_eq!(
            Cab::parse(&bytes).unwrap_err().kind(),
            ErrorKind::InvalidCab
        );
    }
    for at in [26, 28, 34, 36, 64, 76, 90, 92] {
        let mut bytes = cab.to_vec();
        bytes[at..at + 2].fill(255);
        assert_eq!(
            Cab::parse(&bytes).unwrap_err().kind(),
            ErrorKind::InvalidCab
        );
    }
    let mut bytes = navx.to_vec();
    bytes[28..32].fill(255);
    assert_eq!(
        Navx::parse(&bytes).unwrap_err().kind(),
        ErrorKind::InvalidNavx
    );
}

/// Only a zero per-cabinet reserve size (cbCFHeader in Microsoft Cabinet
/// Format, the u16 at offset 36) makes a reserve-flagged cabinet unsigned;
/// the reserve sizes must lie inside cbCabinet, and a nonzero size in either
/// byte is still parsed as a header reserve (docs/cab-decisions.md,
/// CAB-007).
#[test]
fn cab_header_reserve_size_alone_decides_no_signature_reserve() {
    use rssig_engine::parse::Cab;
    let folder = include_bytes!("../../tests/fixtures/unsigned-cab-folder-reserve.cab");
    assert_eq!(&folder[36..40], &[0, 0, 4, 0]);
    assert_eq!(
        Cab::parse(folder).unwrap_err().kind(),
        ErrorKind::UnsignedCab
    );
    // A per-datablock reserve alone is no signature reserve either: the
    // zero-sizes fixture with cbCFData = 4 and four reserve bytes inserted
    // after its one CFDATA header (offset 66 + 8), cbCabinet moved to match.
    let zero = include_bytes!("../../tests/fixtures/unsigned-cab-zero-reserve-sizes.cab");
    assert_eq!(
        (&zero[36..40], &zero[40..44]),
        (&[0u8; 4][..], &66u32.to_le_bytes()[..])
    );
    let mut bytes = zero.to_vec();
    bytes[39] = 4;
    bytes.splice(74..74, [0; 4]);
    bytes[8..12].copy_from_slice(&82u32.to_le_bytes());
    assert_eq!(&bytes[78..], b"test");
    assert_eq!(
        Cab::parse(&bytes).unwrap_err().kind(),
        ErrorKind::UnsignedCab
    );
    // cbCFFolder and cbCFData do not make a signature reserve, but they size
    // the tables walked before `unsigned` is reported: a per-folder reserve
    // that cannot fit is a malformed cabinet (docs/cab-decisions.md,
    // CAB-008).
    let mut bytes = folder.to_vec();
    bytes[38..40].copy_from_slice(&[255, 255]);
    let error = Cab::parse(&bytes).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidCab);
    assert_eq!(
        core::error::Error::source(&error).unwrap().to_string(),
        "invalid CAB folder table or file offset"
    );
    // A nonzero high byte of cbCFHeader is a header reserve, not none.
    let mut bytes = folder.to_vec();
    bytes[37] = 1;
    assert_eq!(
        Cab::parse(&bytes).unwrap_err().kind(),
        ErrorKind::InvalidCab
    );
    // The reserve sizes must lie inside cbCabinet, whether the file ends there
    // or goes on past it.
    for (end, len) in [
        (36u32, 36),
        (37, 37),
        (38, 38),
        (39, 39),
        (36, folder.len()),
        (38, folder.len()),
        (39, folder.len()),
    ] {
        let mut bytes = folder[..len].to_vec();
        bytes[8..12].copy_from_slice(&end.to_le_bytes());
        let error = Cab::parse(&bytes).unwrap_err();
        assert_eq!(
            error.kind(),
            ErrorKind::InvalidCab,
            "cbCabinet {end}, {len} bytes"
        );
        assert_eq!(
            core::error::Error::source(&error).unwrap().to_string(),
            "CAB reserve sizes lie outside cbCabinet"
        );
    }
    // At 40 they lie inside, and the tables are what is missing.
    let mut bytes = folder[..40].to_vec();
    bytes[8..12].copy_from_slice(&40u32.to_le_bytes());
    assert_eq!(
        core::error::Error::source(&Cab::parse(&bytes).unwrap_err())
            .unwrap()
            .to_string(),
        "invalid CAB folder table or file offset"
    );
    // The same holds for the signed layout: its reserve sizes are read only
    // inside cbCabinet.
    let mut good = include_bytes!("../../tests/fixtures/good.cab").to_vec();
    good[8..12].copy_from_slice(&38u32.to_le_bytes());
    assert_eq!(
        core::error::Error::source(&Cab::parse(&good).unwrap_err())
            .unwrap()
            .to_string(),
        "CAB reserve sizes lie outside cbCabinet"
    );
}

/// Each rule of the supported CAB layout is broken alone, and the message
/// says the check meant is the one that rejects it: in a signed cabinet, in
/// one whose signature is empty and in one with no per-cabinet reserve
/// (docs/cab-decisions.md, CAB-003, CAB-007 and CAB-008).
#[test]
fn each_cab_layout_rule_is_checked_whether_or_not_the_cabinet_is_signed() {
    use rssig_engine::parse::Cab;
    let entry = |fields: &[&[u8]]| fields.concat();
    for (header, signature) in [(60usize, 8usize), (60, 0), (36, 0)] {
        // Two folders, the first of two data blocks and three bytes, the
        // second of one block and one byte, and a file in each.
        let files = header + 2 * 8;
        let data = files + 2 * 18;
        let second = data + 2 * 9;
        let end = second + 9;
        let u32s = |value: usize| (value as u32).to_le_bytes();
        let mut good = vec![0u8; header];
        good[..4].copy_from_slice(b"MSCF");
        good[8..12].copy_from_slice(&u32s(end));
        good[16..20].copy_from_slice(&u32s(files));
        good[24..30].copy_from_slice(&[3, 1, 2, 0, 2, 0]);
        if header == 60 {
            good[30] = 4;
            good[36..44].copy_from_slice(&[20, 0, 0, 0, 0, 0, 16, 0]);
            good[44..48].copy_from_slice(&u32s(end));
            good[48..52].copy_from_slice(&u32s(signature));
        }
        good.extend(entry(&[&u32s(data), &[2, 0, 0, 0]]));
        good.extend(entry(&[&u32s(second), &[1, 0, 0, 0]]));
        good.extend(entry(&[&u32s(2), &u32s(1), &[0; 8], b"a\0"]));
        good.extend(entry(&[&u32s(1), &u32s(0), &[1], &[0; 7], b"b\0"]));
        good.extend([0, 0, 0, 0, 1, 0, 2, 0, 7]);
        good.extend([0, 0, 0, 0, 1, 0, 1, 0, 7]);
        good.extend([0, 0, 0, 0, 1, 0, 1, 0, 7]);
        assert_eq!(good.len(), end);
        // Zeros, which would end a file name read past `cbCabinet`.
        good.extend(vec![0; signature]);

        let accepted = |bytes: &[u8]| match Cab::parse(bytes) {
            Ok(_) => signature > 0,
            Err(error) => signature == 0 && error.kind() == ErrorKind::UnsignedCab,
        };
        let with = |at: usize, new: &[u8]| {
            let mut bytes = good.clone();
            bytes[at..at + new.len()].copy_from_slice(new);
            bytes
        };
        // The first `at` bytes alone, which `cbCabinet` ends and the signature,
        // if any, follows.
        let cut = |at: usize| {
            let mut bytes = good[..at].to_vec();
            bytes[8..12].copy_from_slice(&u32s(at));
            if header == 60 {
                bytes[44..48].copy_from_slice(&u32s(at));
            }
            bytes.extend(vec![0; signature]);
            bytes
        };
        assert!(accepted(&good));
        // The most a data block may hold: 32,768 bytes.
        assert!(accepted(&with(second + 6, &[0, 0x80])));

        // One folder more than the cabinet has room for, and the file table
        // where that many would end.
        let folders = (end - header) / 8 + 1;
        let mut many_folders = with(16, &u32s(header + folders * 8));
        many_folders[26] = folders as u8;
        let trailing = if header == 60 {
            "CAB signature size mismatch or trailing data"
        } else {
            "trailing data after unsigned CAB"
        };

        let mut broken = vec![
            ("truncated or invalid CAB header", with(3, b"E")),
            ("CAB size is outside the file", with(8, &u32s(35))),
            (trailing, [&good[..], &[0]].concat()),
            ("invalid CAB folder table or file offset", many_folders),
            // The second file entry has its 16 bytes and no name.
            ("truncated CAB file entry", cut(files + 18 + 16)),
            // The last data header is a byte short.
            ("truncated CAB data header", cut(second + 7)),
            // The whole header, or the whole entry but for its name's end, and
            // nothing after it: the next check rejects it, not this one.
            ("CAB data block exceeds cabinet bounds", cut(second + 8)),
            ("unterminated CAB file name", cut(files + 18 + 17)),
            ("truncated CAB file entry", cut(files)),
            ("truncated or invalid CAB header", good[..35].to_vec()),
            ("empty CAB containers are unsupported", with(26, &[0])),
            ("empty CAB containers are unsupported", with(28, &[0])),
            (
                "invalid CAB folder table or file offset",
                with(16, &u32s(files + 1)),
            ),
            (
                "invalid CAB folder table or file offset",
                with(16, &u32s(files - 1)),
            ),
            (
                "noncontiguous or invalid CAB folder data offset",
                with(header, &u32s(data - 1)),
            ),
            (
                "noncontiguous or invalid CAB folder data offset",
                with(header + 8, &u32s(second - 1)),
            ),
            (
                "invalid or split CAB file folder index",
                with(files + 18 + 8, &[2]),
            ),
            ("empty CAB file name", with(files + 16, &[0])),
            (
                "unterminated CAB file name",
                with(files + 18 + 16, &vec![1; end - (files + 18 + 16)]),
            ),
            (
                "noncontiguous or invalid CAB folder data offset",
                with(header, &u32s(data + 1)),
            ),
            (
                "noncontiguous or invalid CAB folder data offset",
                with(header + 8, &u32s(second + 1)),
            ),
            ("truncated CAB data header", with(header + 12, &[2])),
            ("unaccounted data inside CAB", with(header + 12, &[0])),
            ("invalid or split CAB data block", with(data + 6, &[0])),
            (
                "invalid or split CAB data block",
                with(data + 6, &[1, 0x80]),
            ),
            (
                "CAB data block exceeds cabinet bounds",
                with(second + 4, &[0]),
            ),
            (
                "CAB data block exceeds cabinet bounds",
                with(second + 4, &[2]),
            ),
            // One byte more than its own folder holds, by length and by
            // offset, the first within what the other folder holds.
            ("CAB file exceeds folder bounds", with(files + 18, &[2])),
            ("CAB file exceeds folder bounds", with(files + 4, &[2])),
        ];
        if header == 60 && signature == 0 {
            // The reserve is a byte short, and then whole with no tables.
            broken.push(("unsupported CAB reserve layout", cut(59)));
            broken.push(("invalid CAB folder table or file offset", cut(60)));
        }
        // Every flag but RESERVE_PRESENT, bit 2.
        for bit in (0..16).filter(|bit| *bit != 2) {
            let flags = u16::from(good[30]) | 1 << bit;
            broken.push((
                "multipart or unsupported CAB flags",
                with(30, &flags.to_le_bytes()),
            ));
        }
        for (message, bytes) in broken {
            let error = Cab::parse(&bytes).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidCab, "{message}");
            assert_eq!(
                core::error::Error::source(&error).unwrap().to_string(),
                message,
                "header {header}, signature {signature}"
            );
        }
    }
}

#[test]
fn structured_cms_views_preserve_borrowed_unknown_values() {
    use rssig_engine::parse::{SignerIdentifier, SignerInfo};
    let bytes = include_bytes!("../../tests/fixtures/parse-signer-views.der");
    let cms = SignedData::parse(bytes).unwrap();
    let content = cms.content().unwrap();
    assert_eq!(content.tag(), 4);
    assert_eq!(content.value(), b"hello");
    assert_eq!(content.as_der(), cms.content_der().unwrap());
    for (i, raw) in cms.signer_infos().iter().enumerate() {
        let signer = SignerInfo::parse(raw).unwrap();
        assert_eq!(signer.as_der().as_ptr(), raw.as_ptr());
        assert_eq!(
            signer.digest_algorithm().oid().to_string(),
            "2.16.840.1.101.3.4.2.1"
        );
        assert_eq!(signer.signature_algorithm().oid().to_string(), "1.2.3.5");
        assert_eq!(
            signer.signature_algorithm().parameters_der(),
            Some(b"\x30\x00".as_slice())
        );
        assert_eq!(signer.signature(), b"sig");
        match signer.identifier() {
            SignerIdentifier::IssuerAndSerialNumber {
                issuer_der,
                serial_number_der,
            } => {
                assert_eq!(i, 0);
                assert_eq!(issuer_der, b"\x30\x00");
                assert_eq!(serial_number_der, b"\x02\x01\x01");
            }
            SignerIdentifier::SubjectKeyIdentifier(value) => {
                assert_eq!(i, 1);
                assert_eq!(value, b"key-id");
            }
        }
        let signed = signer.signed_attributes().unwrap();
        assert_eq!(signed.attributes()[0].oid().unwrap().to_string(), "1.2.3.4");
        assert_eq!(signed.attributes()[0].values()[0].value(), b"opaque");
        let unsigned = signer.unsigned_attributes().unwrap();
        assert_eq!(unsigned.attributes()[0].values().len(), 2);
        for attr in signed.attributes().iter().chain(unsigned.attributes()) {
            for value in attr.values() {
                assert!(value.as_der().as_ptr() >= bytes.as_ptr());
                assert!(value.as_der().as_ptr_range().end <= bytes.as_ptr_range().end);
            }
        }
    }
    let bad = SignedData::parse(include_bytes!(
        "../../tests/fixtures/parse-signer-bad-signature-tag.der"
    ))
    .unwrap();
    assert_eq!(
        SignerInfo::parse(bad.signer_infos()[0]).unwrap_err().kind(),
        ErrorKind::MalformedCms
    );
}

/// CMS-008 and CMS-009 as the parser reads a list, and CMS-015: its defects
/// of an attribute are `MalformedCms`, where verification reports
/// `invalid_signature`.
#[test]
fn structured_signer_bounds_and_attribute_rules_are_explicit() {
    use rssig_engine::parse::{AlgorithmIdentifier, Attributes, SignerInfo};
    let cms = SignedData::parse(include_bytes!(
        "../../tests/fixtures/parse-signer-views.der"
    ))
    .unwrap();
    let raw = cms.signer_infos()[0];
    for end in 0..raw.len() {
        assert!(SignerInfo::parse(&raw[..end]).is_err(), "prefix {end}");
    }
    let signer = SignerInfo::parse(raw).unwrap();
    let attr = signer.signed_attributes().unwrap().attributes()[0].as_der();
    let wrap = |tag: u8, body: &[u8]| {
        let mut v = vec![tag, body.len() as u8];
        v.extend(body);
        v
    };
    let malformed = |list: &[u8]| {
        assert_eq!(
            Attributes::parse(list).unwrap_err().kind(),
            ErrorKind::MalformedCms,
            "{list:02x?}"
        );
    };
    let duplicate = wrap(0xa0, &[attr, attr].concat());
    // The parser keeps a repeated OID; the verifier limits which may repeat (CMS-009).
    assert_eq!(Attributes::parse(&duplicate).unwrap().attributes().len(), 2);
    let mut empty_value = attr.to_vec();
    empty_value.truncate(7);
    empty_value[1] = 7;
    empty_value.extend([0x31, 0]);
    malformed(&wrap(0xa0, &empty_value));
    // An attribute whose OID has a padded arc.
    malformed(&wrap(
        0xa0,
        &wrap(
            0x30,
            &[&[6, 3, 42, 0x80, 1][..], &wrap(0x31, &[5, 0])].concat(),
        ),
    ));
    let mut other = attr.to_vec();
    other[6] = 8;
    // The list is kept in the order received (CMS-008), signed or not.
    for tag in [0xa0, 0xa1] {
        let unsorted = wrap(tag, &[&other[..], attr].concat());
        let list = Attributes::parse(&unsorted).unwrap();
        let read: Vec<_> = list.attributes().iter().map(|a| a.as_der()).collect();
        assert_eq!(read, [&other[..], attr], "{tag:#x}");
    }
    // The values of one signed attribute stay in DER order, wherever it is in the list.
    let values = |values: &[u8]| {
        let body = [&[6, 2, 42, 3][..], &wrap(0x31, values)].concat();
        wrap(0x30, &body)
    };
    let (sorted, unsorted) = (values(&[2, 1, 1, 2, 1, 2]), values(&[2, 1, 2, 2, 1, 1]));
    assert!(sorted < other, "the list below is out of order");
    assert!(Attributes::parse(&wrap(0xa0, &[&other[..], &sorted].concat())).is_ok());
    malformed(&wrap(0xa0, &[&other[..], &unsorted].concat()));
    assert!(Attributes::parse(&wrap(0xa1, &[&other[..], &unsorted].concat())).is_ok());
    assert!(Attributes::parse(&wrap(0x31, attr)).is_err());
    assert!(AlgorithmIdentifier::parse(b"\x30\x00").is_err());
    assert!(AlgorithmIdentifier::parse(b"\x30\x03\x06\x01\x80").is_err());
    assert!(AlgorithmIdentifier::parse(b"\x30\x07\x06\x03\x2a\x03\x05\x30\x00").is_ok());
}

#[test]
fn structured_signers_inspect_existing_authenticode_without_authentication() {
    use rssig_engine::parse::SignerInfo;
    for bytes in [
        GOOD,
        include_bytes!("../../tests/fixtures/bad-cms-signature.exe").as_slice(),
        include_bytes!("../../tests/fixtures/unsupported-digest-algorithm.exe").as_slice(),
        include_bytes!("../../tests/fixtures/good-rfc3161.exe").as_slice(),
        include_bytes!("../../tests/fixtures/good-nested.exe").as_slice(),
    ] {
        let pe = Pe::parse(bytes).unwrap();
        let cms = SignedData::parse(pe.signature().unwrap()).unwrap();
        for raw in cms.signer_infos() {
            let signer = SignerInfo::parse(raw).unwrap();
            assert!(!signer.signature().is_empty());
            assert_eq!(signer.version_der(), b"\x02\x01\x01");
        }
    }
}

#[test]
fn signer_identity_versions_and_optional_attributes_are_structural_only() {
    use rssig_engine::parse::SignerInfo;
    let cms = SignedData::parse(include_bytes!(
        "../../tests/fixtures/parse-signer-views.der"
    ))
    .unwrap();
    let signer = SignerInfo::parse(cms.signer_infos()[0]).unwrap();
    let make = |version: &[u8], sid: &[u8]| {
        let body = [
            version,
            sid,
            signer.digest_algorithm().as_der(),
            signer.signature_algorithm().as_der(),
            b"\x04\x03sig",
        ]
        .concat();
        let mut bytes = vec![0x30, body.len() as u8];
        bytes.extend(body);
        bytes
    };
    let bare = make(b"\x02\x01\x01", signer.identifier_der());
    let parsed = SignerInfo::parse(&bare).unwrap();
    assert!(parsed.signed_attributes().is_none());
    assert!(parsed.unsigned_attributes().is_none());
    assert!(SignerInfo::parse(&make(b"\x02\x01\xff", signer.identifier_der())).is_err());
    assert!(SignerInfo::parse(&make(b"\x05\x00", signer.identifier_der())).is_err());
    assert!(SignerInfo::parse(&make(b"\x02\x01\x01", b"\x81\x01x")).is_err());
    let future_version = make(b"\x02\x01\x7f", signer.identifier_der());
    assert_eq!(
        SignerInfo::parse(&future_version).unwrap().version_der(),
        b"\x02\x01\x7f"
    );
}

#[test]
fn attribute_oid_views_preserve_valid_encodings_beyond_adapter_limits() {
    use rssig_engine::parse::{Attributes, SignerInfo};
    let bytes = include_bytes!("../../tests/fixtures/good-long-attribute-oid.exe");
    let pe = Pe::parse(bytes).unwrap();
    let cms = SignedData::parse(pe.signature().unwrap()).unwrap();
    let signer = SignerInfo::parse(cms.signer_infos()[0]).unwrap();
    let attr = &signer.unsigned_attributes().unwrap().attributes()[0];
    assert!(attr.oid().is_none());
    assert_eq!(attr.oid_bytes().len(), 41);
    assert_eq!(attr.oid_bytes()[0], 42);
    assert!(attr.oid_bytes()[1..].iter().all(|b| *b == 1));
    // The fixed-size adapter also rejects valid short OIDs such as 1.2.
    let short = Attributes::parse(b"\xa1\x09\x30\x07\x06\x01\x2a\x31\x02\x05\x00").unwrap();
    assert_eq!(short.attributes()[0].oid_bytes(), &[42]);
    let bad = include_bytes!("../../tests/fixtures/bad-long-attribute-oid.exe");
    let pe = Pe::parse(bad).unwrap();
    let cms = SignedData::parse(pe.signature().unwrap()).unwrap();
    assert_eq!(
        SignerInfo::parse(cms.signer_infos()[0]).unwrap_err().kind(),
        ErrorKind::MalformedCms
    );
}

/// A CFFILE's iFolder of 0xFFFD, 0xFFFE or 0xFFFF (Microsoft Cabinet Format,
/// ifoldCONTINUED_FROM_PREV, _TO_NEXT, _PREV_AND_NEXT) names a folder
/// continued across cabinets, not a folder index, even in a cabinet with
/// 0xFFFE or more folders, unsigned or carrying the 20-byte signature reserve
/// (docs/cab-decisions.md, CAB-003).
#[test]
fn cab_continued_folder_index_is_rejected_whatever_the_folder_count() {
    use rssig_engine::parse::Cab;
    let cabinet = |signed: bool, folders: usize, index: u16| {
        let tables = if signed { 60 } else { 36 };
        let files_at = tables + folders * 8;
        let end = files_at + 18;
        let mut b = vec![0u8; end];
        b[..4].copy_from_slice(b"MSCF");
        b[8..12].copy_from_slice(&(end as u32).to_le_bytes());
        b[16..20].copy_from_slice(&(files_at as u32).to_le_bytes());
        b[24..26].copy_from_slice(&[3, 1]);
        b[26..28].copy_from_slice(&(folders as u16).to_le_bytes());
        b[28..30].copy_from_slice(&1u16.to_le_bytes());
        if signed {
            // The supported signature reserve, with eight opaque signature
            // bytes after cbCabinet.
            b[30..32].copy_from_slice(&4u16.to_le_bytes());
            b[36..40].copy_from_slice(&[20, 0, 0, 0]);
            b[40..44].copy_from_slice(&[0, 0, 16, 0]);
            b[44..48].copy_from_slice(&(end as u32).to_le_bytes());
            b[48..52].copy_from_slice(&8u32.to_le_bytes());
        }
        for folder in 0..folders {
            // No data blocks: each folder's data starts after the file table.
            b[tables + folder * 8..][..4].copy_from_slice(&(end as u32).to_le_bytes());
        }
        b[files_at + 8..][..2].copy_from_slice(&index.to_le_bytes());
        b[files_at + 16] = b'x';
        if signed {
            b.extend([0x30; 8]);
        }
        b
    };
    assert_eq!(
        Cab::parse(&cabinet(false, 0xFFFE, 0xFFFC))
            .unwrap_err()
            .kind(),
        ErrorKind::UnsignedCab
    );
    assert!(Cab::parse(&cabinet(true, 0xFFFE, 0xFFFC)).is_ok());
    // 0xFFFE folders is the fewest that let a marker below cFolders through
    // the old `iFolder < cFolders` check.
    for (signed, folders, index) in [false, true]
        .into_iter()
        .flat_map(|signed| [0xFFFE, 0xFFFF].map(|folders| (signed, folders)))
        .flat_map(|(signed, folders)| {
            [0xFFFD, 0xFFFE, 0xFFFF].map(|index| (signed, folders, index))
        })
    {
        let error = Cab::parse(&cabinet(signed, folders, index)).unwrap_err();
        assert_eq!(
            error.kind(),
            ErrorKind::InvalidCab,
            "signed {signed}, cFolders {folders:#x}, iFolder {index:#x}"
        );
        assert_eq!(
            core::error::Error::source(&error).unwrap().to_string(),
            "invalid or split CAB file folder index"
        );
    }
}
