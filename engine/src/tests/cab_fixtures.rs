//! Test-only CAB recipe. Hash input is assembled independently of production.
use super::*;

pub(super) fn base() -> Vec<u8> {
    let mut b = vec![0; 98];
    b[..4].copy_from_slice(b"MSCF");
    b[8..12].copy_from_slice(&98u32.to_le_bytes());
    b[16..20].copy_from_slice(&68u32.to_le_bytes());
    b[24..26].copy_from_slice(&[3, 1]);
    b[26..28].copy_from_slice(&1u16.to_le_bytes());
    b[28..30].copy_from_slice(&1u16.to_le_bytes());
    b[30..32].copy_from_slice(&4u16.to_le_bytes());
    b[36..40].copy_from_slice(&[20, 0, 0, 0]);
    b[40..44].copy_from_slice(&[0, 0, 16, 0]);
    b[44..48].copy_from_slice(&98u32.to_le_bytes());
    b[60..64].copy_from_slice(&86u32.to_le_bytes());
    b[64..66].copy_from_slice(&1u16.to_le_bytes());
    b[68..72].copy_from_slice(&4u32.to_le_bytes());
    b[84..86].copy_from_slice(b"x\0");
    b[90..94].copy_from_slice(&[4, 0, 4, 0]);
    b[94..98].copy_from_slice(b"test");
    b
}
fn content(hash: crypto::Hash) -> Vec<u8> {
    content_of(&base(), hash)
}
fn content_of(b: &[u8], hash: crypto::Hash) -> Vec<u8> {
    let input = [&b[..4], &b[8..34], &[0; 4], &b[60..]].concat();
    let algorithm = match hash {
        crypto::Hash::Sha1 => seq(&[oid(&[43, 14, 3, 2, 26]), vec![5, 0]]),
        _ => {
            let suffix = match hash {
                crypto::Hash::Sha256 => 1,
                crypto::Hash::Sha384 => 2,
                crypto::Hash::Sha512 => 3,
                _ => unreachable!(),
            };
            seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, suffix]), vec![5, 0]])
        }
    };
    seq(&[
        seq(&[oid(&[43, 6, 1, 4, 1, 130, 55, 2, 1, 25]), seq(&[])]),
        seq(&[algorithm, tlv(4, &hash.digest(&input))]),
    ])
}
fn attach(signature: &[u8]) -> Vec<u8> {
    attach_to(base(), signature)
}
fn attach_to(mut b: Vec<u8>, signature: &[u8]) -> Vec<u8> {
    let (end, len) = (b.len(), signature.len());
    let len = (len + 7) & !7;
    b[48..52].copy_from_slice(&(len as u32).to_le_bytes());
    b.extend(signature);
    b.resize(end + len, 0);
    b
}
/// The unsigned cabinet `cabinet`, laid out as [`base`] is, signed by the
/// SignedData `cms` builds over its SHA-256 content.
#[cfg(feature = "path-differential")]
pub(super) fn signed_of(cabinet: Vec<u8>, cms: &dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let signature = cms(&content_of(&cabinet, crypto::Hash::Sha256));
    attach_to(cabinet, &signature)
}
/// The CAB signed by the SignedData `cms` builds over its SHA-256 content.
pub(super) fn signed_by(cms: &dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    attach(&cms(&content(crypto::Hash::Sha256)))
}
pub(super) fn write(out: &mut Generated) {
    let data = content(crypto::Hash::Sha256);
    // CMS-017: a SignedData with two SignerInfos that would each verify.
    out.put(
        "cms-017-two-signers.cab",
        signed_by(&signature_policy::two_signers),
    );
    let signer = signer_info(
        identity(),
        der::one(&data, 0x30).unwrap().body,
        Some(cms::INDIRECT),
        vec![],
        vec![],
    );
    let good = attach(&signed_data(
        identity(),
        data.clone(),
        cms::INDIRECT,
        signer,
    ));
    out.put("good.cab", &good);
    let mut framing_and_digest = good.clone();
    framing_and_digest[96] ^= 1;
    *framing_and_digest.last_mut().unwrap() = 1;
    out.put("bad-cab-framing-and-digest.cab", &framing_and_digest);
    for (name, at) in [
        ("bad-cab-digest.cab", 96),
        (
            "bad-cab-cms-signature.cab",
            good.iter().rposition(|b| *b != 0).unwrap(),
        ),
    ] {
        let mut b = good.clone();
        b[at] ^= 1;
        out.put(name, &b);
    }
    for (name, hash) in [
        ("good-cab-sha384.cab", crypto::Hash::Sha384),
        ("good-cab-sha512.cab", crypto::Hash::Sha512),
        ("legacy-cab-sha1.cab", crypto::Hash::Sha1),
    ] {
        // CMS-018: the signer digests with the content's algorithm.
        out.put(name, attach(&signed_with(hash, content(hash))));
    }
    for (name, source) in [
        ("good-cab-nested.cab", "good-nested.exe"),
        ("good-cab-rfc3161.cab", "good-rfc3161.exe"),
        ("good-cab-countersignature.cab", "good-countersignature.exe"),
        ("bad-cab-timestamp-imprint.cab", "bad-timestamp-imprint.exe"),
    ] {
        let pe = out.read(source);
        let pe = pe::Pe::parse(&pe).unwrap();
        out.put(
            name,
            attach(&msi_fixtures::convert_cms(pe.certificate().unwrap(), &data)),
        );
    }
    for (name, at, value) in [
        ("bad-cab-flags.cab", 30, 5),
        ("bad-cab-reserve.cab", 36, 19),
        ("bad-cab-offset.cab", 44, 97),
        ("bad-cab-folder-offset.cab", 60, 0),
    ] {
        let mut b = good.clone();
        b[at] = value;
        out.put(name, &b);
    }
    let mut b = good.clone();
    b.push(0);
    out.put("bad-cab-trailing.cab", &b);
    out.put("bad-cab-truncated.cab", &good[..50]);
    let mut b = base();
    b[48..52].fill(0);
    out.put("unsigned.cab", &b);
    let mut no_reserve = base();
    no_reserve.drain(36..60);
    no_reserve[8..12].copy_from_slice(&74u32.to_le_bytes());
    no_reserve[16..20].copy_from_slice(&44u32.to_le_bytes());
    no_reserve[30..32].fill(0);
    no_reserve[36..40].copy_from_slice(&62u32.to_le_bytes());
    out.put("unsigned-cab-no-reserve.cab", &no_reserve);
    // Reserve sizes (Microsoft Cabinet Format, CFHEADER) cbCFHeader = 0 and
    // cbCFFolder = 4: a per-folder reserve but no per-cabinet reserve to hold
    // a signature.
    let mut folder_reserve = no_reserve.clone();
    folder_reserve.splice(36..36, [0, 0, 4, 0]);
    folder_reserve.splice(48..48, [0; 4]);
    folder_reserve[8..12].copy_from_slice(&82u32.to_le_bytes());
    folder_reserve[16..20].copy_from_slice(&52u32.to_le_bytes());
    folder_reserve[30..32].copy_from_slice(&4u16.to_le_bytes());
    folder_reserve[40..44].copy_from_slice(&70u32.to_le_bytes());
    out.put("unsigned-cab-folder-reserve.cab", &folder_reserve);
    // The reserve flag with every reserve size zero.
    let mut zero_sizes = no_reserve.clone();
    zero_sizes.splice(36..36, [0; 4]);
    zero_sizes[8..12].copy_from_slice(&78u32.to_le_bytes());
    zero_sizes[16..20].copy_from_slice(&48u32.to_le_bytes());
    zero_sizes[30..32].copy_from_slice(&4u16.to_le_bytes());
    zero_sizes[40..44].copy_from_slice(&66u32.to_le_bytes());
    out.put("unsigned-cab-zero-reserve-sizes.cab", &zero_sizes);
    unsigned_tables(out, &no_reserve);
    let mut outside = folder_reserve[..38].to_vec();
    outside[8..12].copy_from_slice(&38u32.to_le_bytes());
    out.put("bad-cab-reserve-sizes-outside.cab", &outside);
    folder_reserve.push(0);
    out.put("bad-cab-folder-reserve-trailing.cab", &folder_reserve);
    no_reserve.push(0);
    out.put("bad-cab-no-reserve-trailing.cab", &no_reserve);
    let mut b = good.clone();
    b[98..].fill(0);
    out.put("bad-cab-malformed-cms.cab", &b);
    let pe = out.read("good-pe64.exe");
    let pe = pe::Pe::parse(&pe).unwrap();
    out.put("bad-cab-sip.cab", attach(pe.certificate().unwrap()));
}

/// Unsigned cabinets whose folder, file and data tables are walked before
/// they are reported `unsigned` (docs/cab-decisions.md, CAB-008). Each
/// bad one changes its good counterpart only at the named field, except the
/// empty one (the header alone) and the unaccounted one (a byte appended
/// inside cbCabinet).
///
/// `unsigned-cab-no-reserve.cab` (74 bytes) lays out the 36-byte CFHEADER,
/// one CFFOLDER at 36, one CFFILE at 44 (name `x`) and one CFDATA at 62
/// holding the four bytes `test`.
fn unsigned_tables(out: &mut Generated, no_reserve: &[u8]) {
    let mutate = |name: &str, base: &[u8], at: usize, value: &[u8]| {
        let mut b = base.to_vec();
        b[at..at + value.len()].copy_from_slice(value);
        (name.to_owned(), b)
    };
    let mut bad = vec![
        // cFolders = 5: the folder table runs past cbCabinet.
        mutate("bad-cab-unsigned-folder-table.cab", no_reserve, 26, &[5, 0]),
        // cFiles = 2: the second CFFILE runs past cbCabinet.
        mutate("bad-cab-unsigned-file-table.cab", no_reserve, 28, &[2, 0]),
        // cCFData = 2: the second CFDATA header runs past cbCabinet.
        mutate("bad-cab-unsigned-data-table.cab", no_reserve, 40, &[2, 0]),
        // cbData = 5: the data block runs past cbCabinet.
        mutate("bad-cab-unsigned-data-block.cab", no_reserve, 66, &[5, 0]),
        // cFiles = 0.
        mutate("bad-cab-unsigned-no-files.cab", no_reserve, 28, &[0, 0]),
        // coffFiles = 45, one past the end of the folder table.
        mutate("bad-cab-unsigned-file-offset.cab", no_reserve, 16, &[45]),
        // coffCabStart = 63, one past the end of the file table.
        mutate("bad-cab-unsigned-data-offset.cab", no_reserve, 36, &[63]),
        // cbUncomp = 0: a block continued in another cabinet.
        mutate("bad-cab-unsigned-split-block.cab", no_reserve, 68, &[0, 0]),
        // iFolder = 1, but there is one folder.
        mutate("bad-cab-unsigned-file-folder.cab", no_reserve, 52, &[1, 0]),
        // cbFile = 5, past the folder's four uncompressed bytes.
        mutate("bad-cab-unsigned-file-bounds.cab", no_reserve, 44, &[5]),
        // szName empty.
        mutate("bad-cab-unsigned-file-name.cab", no_reserve, 60, &[0]),
    ];
    // An empty cabinet: the CFHEADER alone, no folders and no files.
    let mut empty = no_reserve[..36].to_vec();
    empty[8..12].copy_from_slice(&36u32.to_le_bytes());
    empty[16..20].copy_from_slice(&36u32.to_le_bytes());
    empty[26..30].fill(0);
    bad.push(("bad-cab-unsigned-empty.cab".to_owned(), empty));
    // One zero byte appended inside cbCabinet, after the last data block.
    let mut unaccounted = no_reserve.to_vec();
    unaccounted.push(0);
    unaccounted[8..12].copy_from_slice(&75u32.to_le_bytes());
    bad.push(("bad-cab-unsigned-unaccounted.cab".to_owned(), unaccounted));

    // The reserve sizes of jsign's mscab/sample3.ddf (makecab with
    // ReservePerFolderSize=128 and CompressionType=MSZIP): cbCFHeader = 0,
    // cbCFFolder = 128, a 128-byte zero per-folder reserve after the
    // CFFOLDER, and one MSZIP block ("CK" and a stored deflate block of the
    // four bytes `test`). makecab itself is not run here (CAB-T006).
    let mut folder = no_reserve[..36].to_vec();
    folder[30..32].copy_from_slice(&4u16.to_le_bytes());
    folder.extend([0, 0, 128, 0]);
    folder.extend(194u32.to_le_bytes()); // coffCabStart
    folder.extend(1u16.to_le_bytes()); // cCFData
    folder.extend(1u16.to_le_bytes()); // typeCompress: MSZIP
    folder.extend([0; 128]);
    let files = folder.len() as u32;
    folder[16..20].copy_from_slice(&files.to_le_bytes());
    folder.extend(&no_reserve[44..62]); // the CFFILE for `x`
    let mszip = [b'C', b'K', 1, 4, 0, 0xfb, 0xff, b't', b'e', b's', b't'];
    folder.extend([0; 4]); // csum: not supplied
    folder.extend((mszip.len() as u16).to_le_bytes());
    folder.extend(4u16.to_le_bytes());
    folder.extend(mszip);
    let end = folder.len() as u32;
    folder[8..12].copy_from_slice(&end.to_le_bytes());
    out.put("unsigned-cab-folder-reserve-128.cab", &folder);
    // cbCFFolder = 255: the folder table with its reserves runs past
    // cbCabinet.
    bad.push(mutate(
        "bad-cab-unsigned-folder-reserve-overrun.cab",
        &folder,
        38,
        &[255],
    ));

    // A per-datablock reserve: cbCFData = 4 and four zero bytes after each
    // CFDATA header.
    let mut data = no_reserve.to_vec();
    data.splice(66 + 4..66 + 4, [0; 4]);
    data.splice(36..36, [0, 0, 0, 4]);
    data[8..12].copy_from_slice(&82u32.to_le_bytes());
    data[16..20].copy_from_slice(&48u32.to_le_bytes());
    data[30..32].copy_from_slice(&4u16.to_le_bytes());
    data[40..44].copy_from_slice(&66u32.to_le_bytes());
    out.put("unsigned-cab-data-reserve.cab", &data);
    // cbCFData = 255: the data header with its reserve runs past cbCabinet.
    bad.push(mutate(
        "bad-cab-unsigned-data-reserve-overrun.cab",
        &data,
        39,
        &[255],
    ));
    for (name, bytes) in bad {
        out.put(&name, &bytes);
    }
}

#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_cab_fixtures() {
    regenerate("cab_fixtures::write");
}
