//! Inert MSP-shaped CFB fixtures; not installable Windows Installer patches.
//! The explicit digest recipe is independent of the production CFB walker.
use super::*;
use std::io::{Cursor, Read, Write};

const SIG: &str = "\u{5}DigitalSignature";
const EX: &str = "\u{5}MsiDigitalSignatureEx";
const PATCH: &str = "000c1086-0000-0000-c000-000000000046";
const TRANSFORM: &str = "000c1082-0000-0000-c000-000000000046";
const SUMMARY: &[u8] = b"Synthetic patch summary; no product installation is possible.";
const UPDATE: &[u8] = b"Synthetic database transform";
const PATCHING: &[u8] = b"Synthetic patching transform";

fn clsid(kind: u8) -> [u8; 16] {
    [
        kind, 0x10, 0x0c, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
    ]
}
fn stream_metadata(out: &mut Vec<u8>, name: &str, size: usize) {
    out.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
    out.extend(u32::try_from(size).unwrap().to_le_bytes());
    out.extend([0; 20]); // state bits and stream timestamps
}
fn recipe(cab: &[u8], extended: bool) -> (Vec<u8>, Vec<u8>) {
    let mut metadata = clsid(0x86).to_vec();
    metadata.extend([0; 4]);
    stream_metadata(&mut metadata, "\u{5}SummaryInformation", SUMMARY.len());
    stream_metadata(&mut metadata, "PatchCab", cab.len());
    let mut payload = [SUMMARY, cab].concat();
    for (name, data) in [("TransformA", UPDATE), ("TransformB", PATCHING)] {
        metadata.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
        metadata.extend(clsid(0x82));
        metadata.extend([0; 4]);
        metadata.extend(116444736000000000u64.to_le_bytes());
        metadata.extend(116444736000000000u64.to_le_bytes());
        stream_metadata(&mut metadata, "Data", data.len());
        payload.extend(data);
        payload.extend(clsid(0x82));
    }
    payload.extend(clsid(0x86));
    let prehash = crypto::Hash::Sha256.digest(&metadata);
    // No name in the root sorts before EX.
    let mut input = if extended { prehash.clone() } else { vec![] };
    input.extend(payload);
    (crypto::Hash::Sha256.digest(&input), prehash)
}
fn container(cab: &[u8], version: cfb::Version) -> Vec<u8> {
    let mut cf = cfb::CompoundFile::create_with_version(version, Cursor::new(vec![])).unwrap();
    cf.set_storage_clsid("/", PATCH.parse().unwrap()).unwrap();
    cf.create_stream("\u{5}SummaryInformation")
        .unwrap()
        .write_all(SUMMARY)
        .unwrap();
    cf.create_stream("PatchCab")
        .unwrap()
        .write_all(cab)
        .unwrap();
    for (name, data) in [("TransformA", UPDATE), ("TransformB", PATCHING)] {
        cf.create_storage(name).unwrap();
        cf.set_storage_clsid(name, TRANSFORM.parse().unwrap())
            .unwrap();
        cf.create_stream(format!("{name}/Data"))
            .unwrap()
            .write_all(data)
            .unwrap();
    }
    let paths: Vec<_> = cf.walk().map(|e| e.path().to_owned()).collect();
    for path in paths {
        cf.set_created_time(&path, std::time::UNIX_EPOCH).unwrap();
        cf.set_modified_time(&path, std::time::UNIX_EPOCH).unwrap();
    }
    cf.into_inner().into_inner()
}
fn edit(bytes: &[u8], change: impl FnOnce(&mut cfb::CompoundFile<Cursor<Vec<u8>>>)) -> Vec<u8> {
    let mut cf = cfb::CompoundFile::open(Cursor::new(bytes.to_vec())).unwrap();
    change(&mut cf);
    cf.into_inner().into_inner()
}
/// The MSP around `cab` signed by the SignedData `cms` builds over its
/// SHA-256 content, with the extended digest.
pub(super) fn signed_by(cab: &[u8], cms: &dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let (digest, prehash) = recipe(cab, true);
    let signature = cms(&msi_fixtures::content(&digest, crypto::Hash::Sha256));
    edit(&container(cab, cfb::Version::V3), |cf| {
        cf.create_stream(SIG)
            .unwrap()
            .write_all(&signature)
            .unwrap();
        cf.create_stream(EX).unwrap().write_all(&prehash).unwrap();
    })
}
pub(super) fn write(out: &mut Generated) {
    let cab = out.read("unsigned.cab");
    let unsigned = container(&cab, cfb::Version::V3);
    out.put("msp-unsigned.msp", &unsigned);
    // CMS-017: a SignedData with two SignerInfos that would each verify.
    out.put(
        "cms-017-two-signers.msp",
        signed_by(&cab, &signature_policy::two_signers),
    );
    for (name, extended, version) in [
        ("msp-good.msp", true, cfb::Version::V3),
        ("msp-good-legacy.msp", false, cfb::Version::V3),
        ("msp-good-v4.msp", true, cfb::Version::V4),
    ] {
        let (digest, prehash) = recipe(&cab, extended);
        let content = msi_fixtures::content(&digest, crypto::Hash::Sha256);
        let si = signer_info(
            identity(),
            der::one(&content, 0x30).unwrap().body,
            Some(cms::INDIRECT),
            vec![],
            vec![],
        );
        let cms = signed_data(identity(), content, cms::INDIRECT, si);
        out.put(
            name,
            edit(&container(&cab, version), |cf| {
                cf.create_stream(SIG).unwrap().write_all(&cms).unwrap();
                if extended {
                    cf.create_stream(EX).unwrap().write_all(&prehash).unwrap();
                }
            }),
        );
    }
    let good = out.read("msp-good.msp");
    let legacy = out.read("msp-good-legacy.msp");
    for (name, base, path) in [
        ("msp-bad-transform.msp", &good, "TransformA/Data"),
        ("msp-bad-cab.msp", &good, "PatchCab"),
    ] {
        out.put(
            name,
            edit(base, |cf| {
                let mut bytes = vec![];
                cf.open_stream(path)
                    .unwrap()
                    .read_to_end(&mut bytes)
                    .unwrap();
                bytes[0] ^= 1;
                cf.open_stream(path).unwrap().write_all(&bytes).unwrap();
            }),
        );
    }
    out.put(
        "msp-bad-clsid.msp",
        edit(&legacy, |cf| {
            cf.set_storage_clsid("/", "000c1084-0000-0000-c000-000000000046".parse().unwrap())
                .unwrap();
        }),
    );
    out.put(
        "msp-bad-metadata.msp",
        edit(&good, |cf| {
            cf.set_state_bits("TransformA", 1).unwrap();
        }),
    );
    out.put(
        "msp-bad-cms.msp",
        edit(&good, |cf| {
            let mut bytes = vec![];
            cf.open_stream(SIG)
                .unwrap()
                .read_to_end(&mut bytes)
                .unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            cf.open_stream(SIG).unwrap().write_all(&bytes).unwrap();
        }),
    );
    let (digest, _) = recipe(&cab, true);
    let content = msi_fixtures::content(&digest, crypto::Hash::Sha256);
    for (name, source) in [
        ("msp-good-rfc3161.msp", "good-rfc3161.exe"),
        ("msp-good-nested.msp", "good-nested.exe"),
    ] {
        let bytes = out.read(source);
        let pe = pe::Pe::parse(&bytes).unwrap();
        let cms = msi_fixtures::convert_cms(pe.certificate().unwrap(), &content);
        out.put(
            name,
            edit(&good, |cf| {
                cf.create_stream(SIG).unwrap().write_all(&cms).unwrap();
            }),
        );
    }
}

#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_msp_fixtures() {
    regenerate("msp_fixtures::write");
}

/// Explicit maintenance, after signing a copy of msp-unsigned.msp with Jsign.
#[test]
#[ignore = "creates the isolated mutation of the independently signed MSP fixture"]
fn regenerate_msp_jsign_mutation() {
    regenerate("msp_fixtures::write_jsign_mutation");
}

/// The isolated mutation of the independently signed MSP fixture.
pub(super) fn write_jsign_mutation(out: &mut Generated) {
    let bytes = out.committed("msp-independent-jsign.msp");
    let changed = edit(&bytes, |cf| {
        let mut stream = cf.open_stream("TransformA/Data").unwrap();
        stream.write_all(b"X").unwrap();
    });
    out.put("msp-independent-jsign-tampered.msp", changed);
}

#[test]
fn committed_msp_mutations_preserve_valid_cms_signatures() {
    let dir = generated_fixtures::fixtures_dir();
    for (good, bad) in [
        ("msp-good.msp", "msp-bad-transform.msp"),
        ("msp-good.msp", "msp-bad-cab.msp"),
        ("msp-good.msp", "msp-bad-metadata.msp"),
        ("msp-good-legacy.msp", "msp-bad-clsid.msp"),
        (
            "msp-independent-jsign.msp",
            "msp-independent-jsign-tampered.msp",
        ),
    ] {
        let original = std::fs::read(dir.join(good)).unwrap();
        let changed = std::fs::read(dir.join(bad)).unwrap();
        assert_eq!(original.len(), changed.len(), "{bad}");
        assert_eq!(
            original
                .iter()
                .zip(&changed)
                .filter(|(a, b)| a != b)
                .count(),
            1,
            "{bad}: isolate a single-byte mutation"
        );
        let original = crate::msi::Msi::parse(&original).unwrap();
        let changed = crate::msi::Msi::parse(&changed).unwrap();
        assert_eq!(original.signature(), changed.signature(), "{bad}");
        let sd = cms::SignedData::parse(changed.signature()).unwrap();
        for signer in &sd.signers {
            sd.verify(*signer, false).unwrap();
        }
    }
}

#[test]
fn committed_msp_has_patch_and_transform_class_ids() {
    let bytes = std::fs::read(generated_fixtures::fixtures_dir().join("msp-good.msp")).unwrap();
    let cf = cfb::CompoundFile::open_strict(Cursor::new(bytes)).unwrap();
    assert_eq!(cf.root_entry().clsid().to_string(), PATCH);
    for name in ["TransformA", "TransformB"] {
        assert_eq!(cf.entry(name).unwrap().clsid().to_string(), TRANSFORM);
        assert!(cf.is_stream(format!("{name}/Data")));
    }
    assert!(cf.is_stream("PatchCab"));
}
