//! Fixture-only MSI recipes, independent of the production package hasher.
use super::*;
use std::io::{Cursor, Read, Write};

const SIG: &str = "\u{5}DigitalSignature";
const EX: &str = "\u{5}MsiDigitalSignatureEx";
const ROOT: [u8; 16] = [
    0x84, 0x10, 0x0c, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
];
const CHILD: [u8; 16] = [
    0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0,
];
const PORTED: &[&str] = &[
    "good-pe64",
    "good-nested",
    "good-rfc3161",
    "good-countersignature",
    "good-intermediate",
    "bad-cms-signature",
    "bad-cms-content-digest",
    "bad-cms-content-type",
    "bad-signer-issuer",
    "bad-signer-serial",
    "bad-cms-digest-set",
    "bad-signature-digest-algorithm",
    "bad-signature-key-algorithm",
    "bad-signer-public-key",
    "bad-countersignature-digest",
    "bad-timestamp-signature",
    "bad-countersignature-signature",
    "bad-nested-signature",
    "bad-certificate-not-yet-valid",
    "bad-certificate-expired",
    "bad-signer-eku",
    "bad-signer-key-usage",
    "bad-certificate-signature",
    "bad-intermediate-signature",
    "bad-timestamp-imprint",
    "bad-timestamp-eku",
    "bad-future-timestamp",
    "bad-ca-key-usage",
    "unsupported-digest-algorithm",
    "unsupported-signature-algorithm",
];

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}
fn payloads() -> Vec<(&'static str, Vec<u8>)> {
    // Explicit UTF-16LE byte order, deliberately different from CFB tree order.
    vec![
        ("Ā", b"unicode".to_vec()),
        ("\u{4840}\u{380a}", b"encoded table".to_vec()),
        ("A", b"prefix".to_vec()),
        ("AB", b"longer prefix".to_vec()),
        ("Data", vec![0xab; 6000]),
        ("Nested/Empty", vec![]),
        ("Nested/X", vec![0x78; 130]),
    ]
}
/// Where a recipe puts the extended digest in the package hash.
#[derive(PartialEq)]
enum Extended {
    Sorted,
    /// As relic does, and no package Microsoft signed.
    First,
    Absent,
}
pub(super) fn recipe(extended: bool, hash: crypto::Hash) -> (Vec<u8>, Vec<u8>) {
    let place = if extended {
        Extended::Sorted
    } else {
        Extended::Absent
    };
    placed(&place, hash)
}
fn placed(extended: &Extended, hash: crypto::Hash) -> (Vec<u8>, Vec<u8>) {
    let mut metadata = ROOT.to_vec();
    metadata.extend(0u32.to_le_bytes());
    // What the hash takes before the place where EX sorts, and after it: only
    // the first payload's name has octets below its 05 00.
    let mut before = Vec::new();
    let mut content = Vec::new();
    let mut entered_nested = false;
    for (path, data) in payloads() {
        let nested = path.starts_with("Nested/");
        if nested && !entered_nested {
            metadata.extend(utf16("Nested"));
            metadata.extend(CHILD);
            metadata.extend([0; 4]);
            metadata.extend(116444736000000000u64.to_le_bytes());
            metadata.extend(116444736000000000u64.to_le_bytes());
            entered_nested = true;
        }
        metadata.extend(utf16(path.rsplit('/').next().unwrap()));
        metadata.extend((data.len() as u32).to_le_bytes());
        metadata.extend([0; 4]);
        metadata.extend([0; 16]);
        if path == "Ā" {
            before = data;
        } else {
            content.extend(data);
        }
    }
    content.extend(CHILD);
    content.extend(ROOT);
    let prehash = hash.digest(&metadata);
    let digest = hash.digest(&match extended {
        Extended::Sorted => [&before[..], &prehash, &content].concat(),
        Extended::First => [&prehash[..], &before, &content].concat(),
        Extended::Absent => [before, content].concat(),
    });
    (digest, prehash)
}
pub(super) fn content(digest: &[u8], hash: crypto::Hash) -> Vec<u8> {
    let suffix = match hash {
        crypto::Hash::Sha1 => 0,
        crypto::Hash::Sha256 => 1,
        crypto::Hash::Sha384 => 2,
        crypto::Hash::Sha512 => 3,
    };
    let algorithm = if suffix == 0 {
        seq(&[oid(&[43, 14, 3, 2, 26]), vec![5, 0]])
    } else {
        seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, suffix]), vec![5, 0]])
    };
    seq(&[
        seq(&[
            oid(&[43, 6, 1, 4, 1, 130, 55, 2, 1, 30]),
            seq(&[
                vec![2, 1, 1],
                tlv(
                    4,
                    &[
                        0xf1, 0x10, 0x0c, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
                    ],
                ),
                vec![2, 1, 0],
                vec![2, 1, 0],
                vec![2, 1, 0],
                vec![2, 1, 0],
                vec![2, 1, 0],
            ]),
        ]),
        seq(&[algorithm, tlv(4, digest)]),
    ])
}
fn fields(bytes: &[u8]) -> Vec<Vec<u8>> {
    der::one(bytes, 0x30)
        .unwrap()
        .children()
        .unwrap()
        .iter()
        .map(|n| n.full.to_vec())
        .collect()
}
fn rewrite_attrs(si: &[u8], old: &[u8], new: &[u8], package: &[u8]) -> Vec<u8> {
    let mut si = fields(si);
    let old_sig = der::one(&si[5], 4).unwrap().body.to_vec();
    let mut old_attrs = si[3].clone();
    old_attrs[0] = 0x31;
    let sid = fields(&si[1]);
    let key = if sid[1] == SerialNumber::from(3u32).to_der().unwrap() {
        tsa_identity().key
    } else {
        identity().key.clone()
    };
    let expected: Signature = key.sign(&old_attrs);
    let corrupt = old_sig != expected.to_der().as_bytes();
    let mut attrs = der::one(&si[3], 0xa0)
        .unwrap()
        .children()
        .unwrap()
        .iter()
        .map(|n| n.full.to_vec())
        .collect::<Vec<_>>();
    for attribute in &mut attrs {
        let parts = fields(attribute);
        if der::one(&parts[0], 6).unwrap().body == [42, 134, 72, 134, 247, 13, 1, 9, 4] {
            let digest = der::one(der::one(&parts[1], 0x31).unwrap().body, 4)
                .unwrap()
                .body;
            if digest == crypto::Hash::Sha256.digest(old) {
                *attribute = attr(
                    &[42, 134, 72, 134, 247, 13, 1, 9, 4],
                    tlv(4, &crypto::Hash::Sha256.digest(new)),
                );
            }
        }
    }
    attrs.sort();
    si[3] = tlv(0xa0, &attrs.concat());
    let mut to_sign = si[3].clone();
    to_sign[0] = 0x31;
    let sig: Signature = key.sign(&to_sign);
    let mut signature = sig.to_der().as_bytes().to_vec();
    if corrupt {
        *signature.last_mut().unwrap() ^= 1;
    }
    si[5] = tlv(4, &signature);
    if si.len() == 7 {
        let unsigned = der::one(&si[6], 0xa1).unwrap().children().unwrap();
        let mut updated = vec![];
        for attribute in unsigned {
            let parts = fields(attribute.full);
            let id = der::one(&parts[0], 6).unwrap().body;
            let values = der::one(&parts[1], 0x31).unwrap().children().unwrap();
            let changed = if id == cms::NESTED {
                convert_cms(values[0].full, package)
            } else if id == cms::COUNTERSIGN {
                rewrite_attrs(values[0].full, &old_sig, &signature, package)
            } else if id == cms::RFC3161 {
                let mut token = fields(values[0].full);
                let mut sd = fields(der::one(&token[1], 0xa0).unwrap().body);
                let mut ci = fields(&sd[2]);
                let old_info = der::one(der::one(&ci[1], 0xa0).unwrap().body, 4)
                    .unwrap()
                    .body
                    .to_vec();
                let mut info = fields(&old_info);
                let mut imprint = fields(&info[2]);
                if der::one(&imprint[1], 4).unwrap().body == crypto::Hash::Sha256.digest(&old_sig) {
                    imprint[1] = tlv(4, &crypto::Hash::Sha256.digest(&signature));
                }
                info[2] = seq(&imprint);
                let new_info = seq(&info);
                let i = sd.len() - 1;
                sd[i] = tlv(
                    0x31,
                    &rewrite_attrs(
                        der::one(&sd[i], 0x31).unwrap().body,
                        &old_info,
                        &new_info,
                        package,
                    ),
                );
                ci[1] = tlv(0xa0, &tlv(4, &new_info));
                sd[2] = seq(&ci);
                token[1] = tlv(0xa0, &seq(&sd));
                seq(&token)
            } else {
                values[0].full.to_vec()
            };
            updated.push(attr(id, changed));
        }
        si[6] = tlv(0xa1, &updated.concat());
    }

    seq(&si)
}
pub(super) fn convert_cms(bytes: &[u8], package: &[u8]) -> Vec<u8> {
    let mut outer = fields(bytes);
    let mut sd = fields(der::one(&outer[1], 0xa0).unwrap().body);
    let mut ci = fields(&sd[2]);
    let old = der::one(der::one(&ci[1], 0xa0).unwrap().body, 0x30)
        .unwrap()
        .body
        .to_vec();
    let new = der::one(package, 0x30).unwrap().body;
    let i = sd.len() - 1;
    sd[i] = tlv(
        0x31,
        &rewrite_attrs(der::one(&sd[i], 0x31).unwrap().body, &old, new, package),
    );
    ci[1] = tlv(0xa0, package);
    sd[2] = seq(&ci);
    outer[1] = tlv(0xa0, &seq(&sd));
    seq(&outer)
}
pub(super) fn container(
    signature: Option<&[u8]>,
    extended: Option<&[u8]>,
    version: cfb::Version,
) -> Vec<u8> {
    let mut cf = cfb::CompoundFile::create_with_version(version, Cursor::new(vec![])).unwrap();
    cf.set_storage_clsid("/", "000c1084-0000-0000-c000-000000000046".parse().unwrap())
        .unwrap();
    cf.create_storage("Nested").unwrap();
    cf.set_storage_clsid(
        "Nested",
        "11223344-5566-7788-99aa-bbccddeeff00".parse().unwrap(),
    )
    .unwrap();
    for (path, data) in payloads() {
        cf.create_stream(path).unwrap().write_all(&data).unwrap();
    }
    if let Some(sig) = signature {
        cf.create_stream(SIG).unwrap().write_all(sig).unwrap();
    }
    if let Some(ex) = extended {
        cf.create_stream(EX).unwrap().write_all(ex).unwrap();
    }
    let paths: Vec<_> = cf.walk().map(|e| e.path().to_owned()).collect();
    for path in paths {
        cf.set_created_time(&path, std::time::UNIX_EPOCH).unwrap();
        cf.set_modified_time(&path, std::time::UNIX_EPOCH).unwrap();
    }
    cf.into_inner().into_inner()
}
fn edit(bytes: &[u8], f: impl FnOnce(&mut cfb::CompoundFile<Cursor<Vec<u8>>>)) -> Vec<u8> {
    let mut cf = cfb::CompoundFile::open(Cursor::new(bytes.to_vec())).unwrap();
    let original: std::collections::HashMap<_, _> = cf
        .walk()
        .map(|e| (e.path().to_owned(), e.is_storage()))
        .collect();
    f(&mut cf);
    let added: Vec<_> = cf
        .walk()
        .filter(|e| original.get(e.path()) != Some(&e.is_storage()))
        .map(|e| e.path().to_owned())
        .collect();
    for path in added {
        cf.set_created_time(&path, std::time::UNIX_EPOCH).unwrap();
        cf.set_modified_time(&path, std::time::UNIX_EPOCH).unwrap();
    }
    cf.into_inner().into_inner()
}
fn patch_directory(bytes: &[u8], name: &str, offset: usize, data: &[u8]) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    let mut needle = utf16(name);
    needle.extend([0, 0]);
    let at = bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap();
    bytes[at + offset..at + offset + data.len()].copy_from_slice(data);
    bytes
}

/// The MSI signed by the SignedData `cms` builds over its SHA-256 content,
/// with the extended (MsiDigitalSignatureEx) digest.
pub(super) fn signed_by(cms: &dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let (digest, prehash) = recipe(true, crypto::Hash::Sha256);
    let signature = cms(&content(&digest, crypto::Hash::Sha256));
    container(Some(&signature), Some(&prehash), cfb::Version::V3)
}
/// An MSI of `depth` empty storages, one in another, signed without the
/// extended digest: its content is each storage's zero CLSID, then the root's.
fn storages(depth: usize) -> Vec<u8> {
    let digest = crypto::Hash::Sha256.digest(&[vec![0; 16 * depth], ROOT.to_vec()].concat());
    let signature = legacy_signature(&digest);
    legacy_container(|cf| {
        cf.create_storage_all(vec!["N"; depth].join("/")).unwrap();
        cf.create_stream(SIG)
            .unwrap()
            .write_all(&signature)
            .unwrap();
    })
}
/// The SignedData over an MSI's SHA-256 content `digest`.
fn legacy_signature(digest: &[u8]) -> Vec<u8> {
    let content = content(digest, crypto::Hash::Sha256);
    let body = der::one(&content, 0x30).unwrap().body;
    let si = signer_info(identity(), body, Some(cms::INDIRECT), vec![], vec![]);
    signed_data(identity(), content.clone(), cms::INDIRECT, si)
}
/// A CFB v3 container of the root CLSID `ROOT` and what `fill` puts in it.
fn legacy_container(fill: impl FnOnce(&mut cfb::CompoundFile<Cursor<Vec<u8>>>)) -> Vec<u8> {
    let empty = cfb::CompoundFile::create_with_version(cfb::Version::V3, Cursor::new(vec![]));
    edit(&empty.unwrap().into_inner().into_inner(), |cf| {
        cf.set_storage_clsid("/", "000c1084-0000-0000-c000-000000000046".parse().unwrap())
            .unwrap();
        fill(cf);
    })
}
/// The root holds a stream `A`, and has a sibling of the same name, which `cfb` opens
/// by the path and does not list. The content signed is the sibling's.
fn root_sibling() -> Vec<u8> {
    let digest = crypto::Hash::Sha256.digest(&[&[b'x'; 64][..], &ROOT].concat());
    let signature = legacy_signature(&digest);
    let mut bytes = legacy_container(|cf| {
        let octets = [[b'x'; 64], [b'y'; 64]].concat();
        for (name, data) in [("A", &octets), (SIG, &signature)] {
            cf.create_stream(name).unwrap().write_all(data).unwrap();
        }
    });
    // The root, `A` and the signature are the first three entries of a sector of four.
    let (root, listed) = (entry_at(&bytes, "Root Entry"), entry_at(&bytes, "A"));
    let sibling = root + 3 * 128;
    bytes.copy_within(listed..listed + 128, sibling);
    bytes[sibling + 67] = 1;
    bytes[sibling + 68..sibling + 80].fill(0xff);
    bytes[root + 68..root + 72].copy_from_slice(&3_u32.to_le_bytes());
    // Each is of 64 octets: the sibling of the first mini sector, `A` of the second.
    let second = u32_at(&bytes, listed + 116) + 1;
    bytes[listed + 116..listed + 120].copy_from_slice(&second.to_le_bytes());
    for at in [listed, sibling] {
        bytes[at + 120..at + 124].copy_from_slice(&64_u32.to_le_bytes());
    }
    bytes
}
/// So many empty streams whose hashes start a search in one place of the 8 that the map
/// `cfb` fills has for them.
fn one_place(count: usize) -> Vec<u8> {
    let signature = legacy_signature(&crypto::Hash::Sha256.digest(&ROOT));
    let names = (0..)
        .map(|n| format!("S{n}"))
        .filter(|name| (crate::parse::msi::name_hash(0, name) / 16).is_multiple_of(8));
    legacy_container(|cf| {
        for name in names.take(count) {
            cf.create_stream(name).unwrap();
        }
        cf.create_stream(SIG)
            .unwrap()
            .write_all(&signature)
            .unwrap();
    })
}
/// A root storage that lists a stream `first` and, in another branch of its tree, one
/// named `second`, a name `cfb` finds equal: opened by its path, either is the
/// second, so the content signed here has the second's octets twice, and none of
/// the first's. Strict mode compares a name with its parent's in the tree alone.
fn repeated_name(first: &str, second: &str) -> Vec<u8> {
    let read = b"read twice".as_slice();
    let digest = crypto::Hash::Sha256.digest(&[b"ab", read, read, &ROOT].concat());
    let signature = legacy_signature(&digest);
    let mut bytes = legacy_container(|cf| {
        for (name, data) in [
            ("A", b"a".as_slice()),
            ("B", b"b"),
            ("X", b"in no hash"),
            ("Y", read),
        ] {
            cf.create_stream(name).unwrap().write_all(data).unwrap();
        }
        cf.create_stream(SIG)
            .unwrap()
            .write_all(&signature)
            .unwrap();
    });
    // The entries are numbered as made: the root is 0. Left, right, child:
    // `A` holds the second on its right, below `B`, and `B` the `X` on its.
    const NONE: u32 = u32::MAX;
    for (name, links) in [
        ("Root Entry", [NONE, NONE, 2]),
        ("A", [NONE, 4, NONE]),
        ("B", [1, 3, NONE]),
        ("X", [NONE, 5, NONE]),
        ("Y", [NONE; 3]),
        (SIG, [NONE; 3]),
    ] {
        bytes = patch_directory(&bytes, name, 67, &[1]);
        bytes = patch_directory(&bytes, name, 68, &links.map(u32::to_le_bytes).concat());
    }
    for (made, name) in [("X", first), ("Y", second)] {
        let mut field = utf16(name);
        let length = u8::try_from(field.len()).unwrap() + 2;
        field.resize(64, 0);
        field.push(length);
        bytes = patch_directory(&bytes, made, 0, &field);
    }
    bytes
}
/// A stream whose sectors `share_chain` makes the MiniFAT.
const TABLE: &str = "T";
/// What `TABLE` holds: a mark and its number in each sector, which `take_table` finds it by.
fn table(sectors: usize) -> Vec<u8> {
    let sector = |n: usize| [&b"MiniFAT to be"[..], &[0; 491], &n.to_le_bytes()].concat();
    (0..sectors).flat_map(sector).collect()
}
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}
/// Where the directory entry of the ASCII name `name` is.
fn entry_at(bytes: &[u8], name: &str) -> usize {
    let mut field = utf16(name);
    field.resize(64, 0);
    (512..bytes.len())
        .step_by(128)
        .find(|&at| bytes[at..at + 64] == field)
        .unwrap()
}
/// Makes `TABLE` empty and gives where its sectors are, which stay allocated.
fn take_table(bytes: &mut [u8]) -> Vec<usize> {
    let mut sectors: Vec<usize> = (512..bytes.len())
        .step_by(512)
        .filter(|&at| bytes[at..].starts_with(b"MiniFAT to be"))
        .collect();
    sectors.sort_by_key(|&at| u32_at(bytes, at + 504));
    let at = entry_at(bytes, TABLE);
    bytes[at + 116..at + 120].copy_from_slice(&0xffff_fffe_u32.to_le_bytes());
    bytes[at + 120..at + 128].fill(0);
    sectors
}
/// Lengthens the chain of the mini sector `from`, the last of its own, by one entry for each
/// item of `order`, a permutation of the numbers below its length. The MiniFAT moves to `table`.
fn share_chain(bytes: &mut [u8], table: &[usize], from: u32, order: &[u32]) {
    assert_eq!(u32_at(bytes, 64), 1, "a MiniFAT of one sector");
    let old = 512 * (u32_at(bytes, 60) as usize + 1);
    let mut minifat: Vec<u32> = (0..128).map(|n| u32_at(bytes, old + 4 * n)).collect();
    while minifat.last() == Some(&u32::MAX) {
        minifat.pop();
    }
    let used = u32::try_from(minifat.len()).unwrap();
    minifat.resize(minifat.len() + order.len(), 0);
    let mut last = from;
    for next in order.iter().map(|n| used + n) {
        minifat[last as usize] = next;
        last = next;
    }
    minifat[last as usize] = 0xffff_fffe;
    // Strict mode wants the mini stream as long as the MiniFAT says, but not its chain.
    let root = entry_at(bytes, "Root Entry");
    let length = 64 * u64::try_from(minifat.len()).unwrap();
    bytes[root + 120..root + 128].copy_from_slice(&length.to_le_bytes());
    assert!(minifat.len() <= 128 * table.len());
    minifat.resize(128 * table.len(), u32::MAX);
    for (&at, entries) in table.iter().zip(minifat.chunks(128)) {
        let entries: Vec<u8> = entries.iter().flat_map(|n| n.to_le_bytes()).collect();
        bytes[at..at + 512].copy_from_slice(&entries);
    }
    let first = u32::try_from(table[0] / 512 - 1).unwrap();
    bytes[60..64].copy_from_slice(&first.to_le_bytes());
    bytes[64..68].copy_from_slice(&u32::try_from(table.len()).unwrap().to_le_bytes());
}
/// The longest chain `shared_chain` may have for rssig to read the file.
const CHAIN: u32 = 918;
/// A signed MSI of ten streams of one octet, the same in the file, whose chain goes on for `more`
/// mini sectors none of them needs.
fn shared_chain(more: u32) -> Vec<u8> {
    const STREAMS: usize = 10;
    let digest = crypto::Hash::Sha256.digest(&[&[b'x'; STREAMS][..], &ROOT].concat());
    let signature = legacy_signature(&digest);
    let mut bytes = legacy_container(|cf| {
        for n in 0..STREAMS {
            let mut stream = cf.create_stream(format!("S{n}")).unwrap();
            if n == 0 {
                stream.write_all(b"x").unwrap();
            }
        }
        for (name, data) in [(TABLE, &table(8)), (SIG, &signature)] {
            cf.create_stream(name).unwrap().write_all(data).unwrap();
        }
    });
    let first = entry_at(&bytes, "S0");
    let stream: [u8; 12] = bytes[first + 116..first + 128].try_into().unwrap();
    for n in 1..STREAMS {
        bytes = patch_directory(&bytes, &format!("S{n}"), 116, &stream);
    }
    let table = take_table(&mut bytes);
    let from = u32_at(&stream, 0);
    share_chain(&mut bytes, &table, from, &(0..more).collect::<Vec<_>>());
    bytes
}
/// What refuses the file of `repeated_name`, if anything does.
fn repeated_name_error(first: &str, second: &str) -> Option<String> {
    let bytes = repeated_name(first, second);
    let error = crate::parse::Msi::parse(&bytes).err()?;
    Some(format!("{:#}", anyhow::Error::from(error)))
}
/// U+1DF95 is `S` to `cfb`, where the standard library's uppercase starts with it:
/// rssig's own comparison must find it so too.
#[test]
fn names_cfb_finds_equal_are_refused_and_no_others() {
    let mut pairs = vec![("x", "X"), ("S", "\u{17f}"), ("\u{e9}S", "\u{c9}s")];
    if '\u{1df95}'.to_uppercase().next() == Some('S') {
        pairs.push(("\u{1df95}S", "S\u{1df95}"));
    }
    for (first, second) in pairs {
        for (first, second) in [(first, second), (second, first)] {
            let error = repeated_name_error(first, second).expect(first);
            assert!(error.contains("not the one its path opens"), "{error}");
        }
    }
    for (first, second) in [("\u{fb05}", "\u{fb06}"), ("\u{390}", "\u{1fd3}")] {
        assert_eq!(repeated_name_error(first, second), None);
    }
}
/// What the deepest storage of `deep` holds.
#[cfg(feature = "path-differential")]
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Entries {
    Streams,
    /// Of one octet, which is the same one in the file for all.
    Octets,
    /// The same, over a chain that goes on for so many mini sectors, in the
    /// order of the MiniFAT or in none a processor foresees.
    Chained {
        more: u32,
        shuffled: bool,
    },
    /// Of 4,096 octets, over one chain of so many sectors, from its first and
    /// second in turn, so that no two in a row have one chain.
    Sectors(usize),
    /// With the extended digest, which reads each name and time too.
    Storages,
    /// Streams whose names' hashes put so many in each of the first places of the map
    /// `cfb` fills, all with the tag it compares, so that a search passes over them all.
    Colliding(usize),
    /// Streams of which so many start a search in one place, after the others have filled
    /// the places it goes on to, all with one tag.
    Passing(usize),
}
/// How the names of a storage's entries stand in its tree.
#[cfg(feature = "path-differential")]
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Siblings {
    Shallow,
    /// Each the left sibling of the next, all black: what `cfb` lists from the
    /// last down before it gives the first.
    LeftSpine,
}
/// Where the directory entries `deep` names are, those of its storages included.
#[cfg(feature = "path-differential")]
fn deep_names(bytes: &[u8]) -> Vec<usize> {
    let tail = utf16(&"\u{4e00}".repeat(26));
    (512..bytes.len())
        .step_by(128)
        .filter(|&at| bytes[at + 10..at + 62] == tail[..] && bytes[at + 1] == 0x4e)
        .collect()
}
/// Makes the entries of `deep` one left spine. No hash covers the tree's shape.
#[cfg(feature = "path-differential")]
fn left_spine(bytes: &mut [u8], count: usize, depth: usize) {
    let digit = |entry: &[u8], at: usize| usize::from(entry[2 * at]);
    let at = deep_names(bytes);
    // The writer numbers entries as they are made: the root, the storages above, the entries,
    // whose names alone start with a digit.
    let mut entries = vec![(0, 0); count];
    for &at in at.iter().filter(|&&at| bytes[at] >= b'0') {
        let entry = &bytes[at..at + 128];
        let place = (0..5).fold(0, |n, i| 10 * n + digit(entry, i) - 0x30);
        let number = (0..5).rev().fold(0, |n, i| 10 * n + digit(entry, i) - 0x30);
        entries[number] = (place, at);
    }
    let mut spine: Vec<_> = entries.iter().enumerate().collect();
    spine.sort_by_key(|(_, (place, _))| *place);
    let id = |number: usize| u32::try_from(1 + depth + number).unwrap().to_le_bytes();
    let mut below = [0xff; 4];
    for (number, (_, at)) in spine {
        bytes[at + 67] = 1;
        bytes[at + 68..at + 72].copy_from_slice(&below);
        bytes[at + 72..at + 76].fill(0xff);
        below = id(number);
    }
    // The storage that holds them is the one whose child is one of them.
    let storage = *at
        .iter()
        .find(|&&at| {
            let child = u32::from_le_bytes(bytes[at + 76..at + 80].try_into().unwrap());
            child != u32::MAX && child as usize > depth
        })
        .unwrap();
    bytes[storage + 76..storage + 80].copy_from_slice(&below);
}
/// Names of 31 characters for `Entries::Colliding`, in the storage of number `holder`.
#[cfg(feature = "path-differential")]
fn colliding(count: usize, each: usize, holder: u32) -> Vec<String> {
    use std::hash::Hasher;
    let places = (count * 8).div_ceil(7).next_power_of_two() / 16;
    let mut held = vec![0; count.div_ceil(each)];
    let mut names = Vec::with_capacity(count);
    let start = "\u{4e00}".repeat(26);
    // The hash of a key up to the name's last five characters, which alone vary.
    let mut started = crate::parse::msi::Fnv::default();
    started.write(&holder.to_ne_bytes());
    started.write(&31_usize.to_ne_bytes());
    started.write(start.as_bytes());
    for n in 0_u32.. {
        if names.len() == count {
            break;
        }
        let mut hasher = started;
        let digits = [0, 6, 12, 18, 24].map(|at| char::from_u32(0x4e00 + (n >> at & 63)).unwrap());
        for digit in digits {
            hasher.write(digit.encode_utf8(&mut [0; 4]).as_bytes());
        }
        hasher.write(&[0xff]);
        let hash = hasher.finish();
        let place = hash as usize / 16 % places;
        if hash >> 57 == 0x55 && held.get(place).is_some_and(|&held| held < each) {
            held[place] += 1;
            let name = start.clone() + &String::from_iter(digits);
            assert_eq!(crate::parse::msi::name_hash(holder, &name), hash);
            names.push(name);
        }
    }
    names
}
/// Names of 31 characters for `Entries::Passing`, in the storage of number `holder`. `cfb`
/// fills its map from the last name to the first, so those of the one place come first.
#[cfg(feature = "path-differential")]
fn passing(count: usize, first: usize, holder: u32) -> Vec<String> {
    use std::hash::Hasher;
    let places = (count * 8).div_ceil(7).next_power_of_two() / 16;
    let digit = |n: u32, at: u32| char::from_u32(0x4e00 + (n >> (6 * at) & 63)).unwrap();
    let fed = |mut hasher: crate::parse::msi::Fnv, text: &str| {
        hasher.write(text.as_bytes());
        hasher
    };
    let ended = |hasher, last: char| {
        let mut hasher = fed(hasher, last.encode_utf8(&mut [0; 4]));
        hasher.write(&[0xff]);
        let hash = hasher.finish();
        // A search may start between two places, and would find the gap there.
        let place = hash
            .is_multiple_of(16)
            .then_some(hash as usize / 16 % places);
        (place, hash >> 57 == 0x55)
    };
    // The room each place has: the first, and those a search from it goes on to.
    let mut room = vec![0; places];
    for step in 1..=(count - first).div_ceil(16) {
        room[step * (step + 1) / 2 % places] = 16;
    }
    let mut names = Vec::with_capacity(count);
    for (letter, wanted) in [('\u{4e00}', first), ('\u{4e01}', count)] {
        // What differs comes late, so that a comparison reads most of a name.
        let mut start = "\u{4e00}".repeat(24);
        start.push(letter);
        let mut started = crate::parse::msi::Fnv::default();
        started.write(&holder.to_ne_bytes());
        started.write(&31_usize.to_ne_bytes());
        let started = fed(started, &start);
        // The low bits of a hash come of the low bits before alone: for each, the last
        // characters that end in the first place.
        let mut ends: std::collections::HashMap<u64, Vec<char>> = Default::default();
        for n in 0_u32.. {
            if names.len() >= wanted {
                break;
            }
            let middle: String = (0..5).map(|at| digit(n, at)).collect();
            let hasher = fed(started, &middle);
            let lasts = || (0..64).map(|n| digit(n, 0));
            if letter == '\u{4e00}' {
                let low = hasher.finish() % (16 * places as u64);
                let ends = ends.entry(low).or_insert_with(|| {
                    lasts()
                        .filter(|&last| ended(hasher, last).0 == Some(0))
                        .collect()
                });
                for &last in ends.iter().filter(|&&last| ended(hasher, last).1) {
                    names.push(format!("{start}{middle}{last}"));
                }
            } else {
                for last in lasts() {
                    let (place, tagged) = ended(hasher, last);
                    if let Some(place) = place.filter(|&at| tagged && room[at] > 0) {
                        room[place] -= 1;
                        names.push(format!("{start}{middle}{last}"));
                    }
                }
            }
        }
        names.truncate(wanted);
    }
    names
}
/// An MSI of `count` empty `entries` below `depth` storages, one in another,
/// signed by what `cms` makes of its SHA-256 content. Every name is of 31
/// characters of three octets in UTF-8. The digest is rssig's own: a file to
/// measure, not evidence of the hash.
#[cfg(feature = "path-differential")]
pub(super) fn deep(
    entries: Entries,
    count: usize,
    depth: usize,
    siblings: Siblings,
    cms: &dyn Fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let mut cf =
        cfb::CompoundFile::create_with_version(cfb::Version::V3, Cursor::new(vec![])).unwrap();
    let mut storage = String::new();
    for _ in 0..depth {
        storage.push('/');
        storage.push_str(&"\u{4e00}".repeat(31));
        cf.create_storage(&storage).unwrap();
    }
    let chosen = match entries {
        Entries::Colliding(each) => colliding(count, each, depth as u32),
        Entries::Passing(first) => passing(count, first, depth as u32),
        _ => vec![],
    };
    for n in 0..count {
        // Five digits of characters of three octets, the last varying first
        // so that the tree of names, which the writer does not balance, stays shallow.
        let digits: String = format!("{n:05}")
            .bytes()
            .rev()
            .map(|digit| char::from_u32(0x4e00 + u32::from(digit)).unwrap())
            .collect();
        let name = match chosen.get(n) {
            Some(name) => name.clone(),
            None => digits + &"\u{4e00}".repeat(26),
        };
        let path = format!("{storage}/{name}");
        match entries {
            Entries::Storages => cf.create_storage(path).unwrap(),
            _ => {
                let mut stream = cf.create_stream(path).unwrap();
                match entries {
                    Entries::Octets | Entries::Chained { .. } if n == 0 => {
                        stream.write_all(&[1]).unwrap()
                    }
                    Entries::Sectors(sectors) if n == 0 => {
                        stream.write_all(&vec![0; 512 * sectors]).unwrap()
                    }
                    _ => {}
                }
            }
        }
    }
    if let Entries::Chained { more, .. } = entries {
        // Room for what the MiniFAT holds already, too, and no stream of the mini stream.
        let table = table((more as usize).div_ceil(128).max(7) + 1);
        cf.create_stream(TABLE).unwrap().write_all(&table).unwrap();
    }
    let sign = |mut cf: cfb::CompoundFile<Cursor<Vec<u8>>>, signature: &[u8], prehash: &[u8]| {
        if !prehash.is_empty() {
            cf.create_stream(EX).unwrap().write_all(prehash).unwrap();
        }
        cf.create_stream(SIG).unwrap().write_all(signature).unwrap();
        cf.into_inner().into_inner()
    };
    let mut unsigned = cf.into_inner().into_inner();
    let mut start = 0;
    if !matches!(
        entries,
        Entries::Streams | Entries::Storages | Entries::Colliding(_) | Entries::Passing(_)
    ) {
        // The first sector and the length of the one written.
        let at = deep_names(&unsigned);
        let length = |at: usize| u32_at(&unsigned, at + 120);
        let first = *at.iter().find(|&&at| length(at) > 0).unwrap();
        start = u32_at(&unsigned, first + 116);
        let sectors = matches!(entries, Entries::Sectors(_));
        let length = if sectors { 4096_u64 } else { 1 };
        let streams = at.into_iter().filter(|&at| unsigned[at + 66] == 2);
        for (n, at) in streams.collect::<Vec<_>>().into_iter().enumerate() {
            let start = start + u32::from(sectors && n % 2 == 1);
            unsigned[at + 116..at + 120].copy_from_slice(&start.to_le_bytes());
            unsigned[at + 120..at + 128].copy_from_slice(&length.to_le_bytes());
        }
    }
    let chained = match entries {
        Entries::Chained { more, shuffled } => {
            let mut order: Vec<u32> = (0..more).collect();
            let mut state = 1_u64;
            for n in (1..order.len()).rev().filter(|_| shuffled) {
                state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
                order.swap(n, usize::try_from(state >> 33).unwrap() % (n + 1));
            }
            Some((take_table(&mut unsigned), order))
        }
        _ => None,
    };
    let open = || cfb::CompoundFile::open(Cursor::new(unsigned.clone())).unwrap();
    let mut prehash = Vec::new();
    let mut hashed = Vec::new();
    if let Entries::Sectors(_) | Entries::Colliding(_) | Entries::Passing(_) = entries {
        // rssig may refuse the file: the zeros of each stream, and the CLSIDs.
        let each = if let Entries::Sectors(_) = entries {
            4096
        } else {
            0
        };
        hashed.resize(each * count + 16 * (depth + 1), 0);
    } else {
        let draft = sign(open(), &[0x30, 0], &[]);
        let draft = crate::parse::Msi::parse(&draft).unwrap();
        if entries == Entries::Storages {
            let mut metadata = Vec::new();
            draft.update_metadata(&mut Hashed(&mut metadata)).unwrap();
            prehash = crypto::Hash::Sha256.digest(&metadata);
        }
        let draft = sign(open(), &[0x30, 0], &prehash);
        let draft = crate::parse::Msi::parse(&draft).unwrap();
        draft.update_content(&mut Hashed(&mut hashed)).unwrap();
    }
    let digest = crypto::Hash::Sha256.digest(&hashed);
    let signature = cms(&content(&digest, crypto::Hash::Sha256));
    let mut signed = sign(open(), &signature, &prehash);
    if let Some((table, order)) = &chained {
        share_chain(&mut signed, table, start, order);
    }
    if siblings == Siblings::LeftSpine {
        left_spine(&mut signed, count, depth);
    }
    signed
}
/// Keeps what a hasher is fed.
#[cfg(feature = "path-differential")]
struct Hashed<'a>(&'a mut Vec<u8>);
#[cfg(feature = "path-differential")]
impl digest::Update for Hashed<'_> {
    fn update(&mut self, data: &[u8]) {
        self.0.extend_from_slice(data);
    }
}
pub(super) fn write(out: &mut Generated) {
    let (digest, prehash) = recipe(true, crypto::Hash::Sha256);
    let package = content(&digest, crypto::Hash::Sha256);
    // Port each committed PE CMS/trust fault while preserving its specific fault.
    for name in PORTED {
        let pe_bytes = out.read(&format!("{name}.exe"));
        let pe = pe::Pe::parse(&pe_bytes).unwrap();
        let sig = convert_cms(pe.certificate().unwrap(), &package);
        out.put(
            format!("msi-{name}.msi"),
            container(Some(&sig), Some(&prehash), cfb::Version::V3),
        );
    }
    // CMS-017: a SignedData with two SignerInfos that would each verify.
    out.put(
        "cms-017-two-signers.msi",
        signed_by(&signature_policy::two_signers),
    );
    // MSI-003: signed with the extended digest before a stream that sorts first.
    let (first, _) = placed(&Extended::First, crypto::Hash::Sha256);
    out.put(
        "msi-bad-extended-digest-first.msi",
        container(
            Some(&legacy_signature(&first)),
            Some(&prehash),
            cfb::Version::V3,
        ),
    );
    let good = out.read("msi-good-pe64.msi");
    out.put(
        "msi-bad-stream-content.msi",
        edit(&good, |cf| {
            cf.create_stream("Data")
                .unwrap()
                .write_all(&vec![0xac; 6000])
                .unwrap();
        }),
    );
    out.put(
        "msi-bad-extended-digest.msi",
        edit(&good, |cf| {
            cf.create_stream(EX).unwrap().write_all(&[0; 32]).unwrap();
        }),
    );
    out.put(
        "msi-bad-extended-size.msi",
        edit(&good, |cf| {
            cf.create_stream(EX).unwrap().write_all(&[0; 31]).unwrap();
        }),
    );
    out.put(
        "msi-bad-metadata-flags.msi",
        edit(&good, |cf| {
            cf.set_state_bits("A", 1).unwrap();
        }),
    );
    out.put(
        "msi-bad-metadata-time.msi",
        edit(&good, |cf| {
            cf.set_modified_time("Nested", std::time::UNIX_EPOCH + Duration::from_secs(1))
                .unwrap();
        }),
    );
    out.put(
        "msi-bad-metadata-name.msi",
        patch_directory(&good, "AB", 0, &utf16("AC")),
    );
    out.put(
        "msi-bad-stream-size.msi",
        patch_directory(&good, "Data", 120, &5999u64.to_le_bytes()),
    );
    out.put(
        "msi-bad-storage-clsid.msi",
        edit(&good, |cf| {
            cf.set_storage_clsid(
                "Nested",
                "00000000-0000-0000-0000-000000000000".parse().unwrap(),
            )
            .unwrap();
        }),
    );
    let noex = content(&recipe(false, crypto::Hash::Sha256).0, crypto::Hash::Sha256);
    let sig = signer_info(
        identity(),
        der::one(&noex, 0x30).unwrap().body,
        Some(cms::INDIRECT),
        vec![],
        vec![],
    );
    let cms = signed_data(identity(), noex, cms::INDIRECT, sig);
    let legacy = container(Some(&cms), None, cfb::Version::V3);
    out.put("msi-good-legacy.msi", &legacy);
    out.put(
        "msi-bad-legacy-stream.msi",
        edit(&legacy, |cf| {
            cf.create_stream("A").unwrap().write_all(b"tamper").unwrap();
        }),
    );
    out.put(
        "msi-bad-legacy-clsid.msi",
        edit(&legacy, |cf| {
            cf.set_storage_clsid("/", "00000000-0000-0000-0000-000000000000".parse().unwrap())
                .unwrap();
        }),
    );
    let sig = cfb::CompoundFile::open(Cursor::new(good.clone()))
        .unwrap()
        .open_stream(SIG)
        .unwrap()
        .bytes()
        .collect::<std::io::Result<Vec<_>>>()
        .unwrap();
    out.put(
        "msi-good-v4.msi",
        container(Some(&sig), Some(&prehash), cfb::Version::V4),
    );
    out.put("msi-unsigned.msi", container(None, None, cfb::Version::V3));
    out.put(
        "msi-bad-empty-signature.msi",
        container(Some(&[]), None, cfb::Version::V3),
    );
    out.put(
        "msi-bad-malformed-cms.msi",
        container(Some(&[0x30, 0]), None, cfb::Version::V3),
    );
    let mut payload = sig.clone();
    payload.push(1);
    out.put(
        "msi-bad-cms-trailer.msi",
        container(Some(&payload), Some(&prehash), cfb::Version::V3),
    );
    out.put(
        "msi-bad-signature-storage.msi",
        edit(&good, |cf| {
            cf.remove_stream(SIG).unwrap();
            cf.create_storage(SIG).unwrap();
        }),
    );
    out.put(
        "msi-bad-extended-storage.msi",
        edit(&good, |cf| {
            cf.remove_stream(EX).unwrap();
            cf.create_storage(EX).unwrap();
        }),
    );
    out.put("msi-bad-truncated.msi", &good[..300]);
    let mut bad = good.clone();
    bad[30..32].copy_from_slice(&8u16.to_le_bytes());
    out.put("msi-bad-sector-size.msi", &bad);
    out.put(
        "msi-bad-directory-cycle.msi",
        patch_directory(&good, "Root Entry", 76, &0u32.to_le_bytes()),
    );
    out.put(
        "msi-bad-stream-chain.msi",
        patch_directory(&good, "Data", 116, &0xfffffff0u32.to_le_bytes()),
    );
    out.put(
        "msi-bad-stream-overflow.msi",
        patch_directory(&good, "Data", 120, &u64::MAX.to_le_bytes()),
    );
    out.put(
        "msi-bad-name-length.msi",
        patch_directory(&good, "Data", 64, &65u16.to_le_bytes()),
    );
    let wrong = image_content(&base_pe(true), true, None);
    let si = signer_info(
        identity(),
        der::one(&wrong, 0x30).unwrap().body,
        Some(cms::INDIRECT),
        vec![],
        vec![],
    );
    out.put(
        "msi-bad-sip-type.msi",
        container(
            Some(&signed_data(identity(), wrong, cms::INDIRECT, si)),
            Some(&prehash),
            cfb::Version::V3,
        ),
    );
    out.put(
        "msi-bad-empty-extended.msi",
        edit(&good, |cf| {
            cf.create_stream(EX).unwrap();
        }),
    );
    out.put(
        "msi-bad-nested-signature-stream.msi",
        edit(&good, |cf| {
            cf.create_stream(format!("Nested/{SIG}"))
                .unwrap()
                .write_all(b"reserved")
                .unwrap();
        }),
    );
    out.put(
        "msi-bad-signature-name-case.msi",
        patch_directory(&good, SIG, 2, &utf16("d")),
    );
    for (name, field, value) in [
        ("uuid", 1, tlv(4, &[0; 16])),
        ("version", 0, vec![2, 1, 3]),
        ("reserved", 2, vec![2, 1, 1]),
    ] {
        let mut body = fields(&package);
        let mut data = fields(&body[0]);
        let mut sip = fields(&data[1]);
        sip[field] = value;
        data[1] = seq(&sip);
        body[0] = seq(&data);
        let content = seq(&body);
        let si = signer_info(
            identity(),
            der::one(&content, 0x30).unwrap().body,
            Some(cms::INDIRECT),
            vec![],
            vec![],
        );
        out.put(
            format!("msi-bad-sip-{name}.msi"),
            container(
                Some(&signed_data(identity(), content, cms::INDIRECT, si)),
                Some(&prehash),
                cfb::Version::V3,
            ),
        );
    }
    let mut trailing = good.clone();
    trailing.push(1);
    out.put("msi-bad-trailing-data.msi", &trailing);
    out.put(
        "msi-bad-oversized-extended.msi",
        edit(&good, |cf| {
            cf.create_stream(EX).unwrap().write_all(&[0; 65]).unwrap();
        }),
    );
    out.put("msi-bad-storage-depth.msi", storages(33));
    out.put("msi-good-storage-depth.msi", storages(32));
    out.put("msi-good-shared-chain.msi", shared_chain(CHAIN));
    out.put("msi-bad-shared-chain.msi", shared_chain(CHAIN + 1));
    out.put("msi-bad-root-sibling.msi", root_sibling());
    out.put("msi-good-colliding-names.msi", one_place(64));
    out.put("msi-bad-colliding-names.msi", one_place(65));
    out.put("msi-bad-repeated-name.msi", repeated_name("X", "X"));
    out.put("msi-bad-repeated-name-case.msi", repeated_name("X", "x"));
    out.put(
        "msi-bad-total-stream-size.msi",
        patch_directory(&good, "A", 120, &9000u64.to_le_bytes()),
    );
    let alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
    let mut alias = String::from("\u{5}");
    let chars: Vec<_> = "DigitalSignature".chars().collect();
    for pair in chars.chunks(2) {
        let a = alphabet.find(pair[0]).unwrap() as u32;
        alias.push(
            char::from_u32(if pair.len() == 2 {
                0x3800 + a + 64 * alphabet.find(pair[1]).unwrap() as u32
            } else {
                0x4800 + a
            })
            .unwrap(),
        );
    }
    out.put(
        "msi-bad-encoded-signature.msi",
        edit(&good, |cf| {
            cf.create_stream(alias)
                .unwrap()
                .write_all(b"reserved")
                .unwrap();
        }),
    );
    let basic = signer_info(
        identity(),
        der::one(&package, 0x30).unwrap().body,
        Some(cms::INDIRECT),
        vec![],
        vec![],
    );
    let mut oversized = fields(&signed_data(
        identity(),
        package.clone(),
        cms::INDIRECT,
        basic.clone(),
    ));
    let mut sd = fields(der::one(&oversized[1], 0xa0).unwrap().body);
    let i = sd.len() - 1;
    for (name, count) in [("empty-signer-set", 0), ("signer-count", 65)] {
        sd[i] = tlv(0x31, &basic.repeat(count));
        oversized[1] = tlv(0xa0, &seq(&sd));
        out.put(
            format!("msi-bad-{name}.msi"),
            container(Some(&seq(&oversized)), Some(&prehash), cfb::Version::V3),
        );
    }
    let mut nested = signed_data(identity(), package.clone(), cms::INDIRECT, basic);
    for _ in 0..9 {
        let si = signer_info(
            identity(),
            der::one(&package, 0x30).unwrap().body,
            Some(cms::INDIRECT),
            vec![],
            vec![attr(cms::NESTED, nested)],
        );
        nested = signed_data(identity(), package.clone(), cms::INDIRECT, si);
    }
    out.put(
        "msi-bad-nested-depth.msi",
        container(Some(&nested), Some(&prehash), cfb::Version::V3),
    );
    for (name, hash) in [
        ("sha384", crypto::Hash::Sha384),
        ("sha512", crypto::Hash::Sha512),
        ("sha1", crypto::Hash::Sha1),
    ] {
        let (digest, ex) = recipe(true, hash);
        // CMS-018: the signer digests with the content's algorithm.
        out.put(
            format!("msi-good-{name}.msi"),
            container(
                Some(&signed_with(hash, content(&digest, hash))),
                Some(&ex),
                cfb::Version::V3,
            ),
        );
    }
}

#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_msi_fixtures() {
    regenerate("msi_fixtures::write");
}

/// Optional interoperability maintenance helper. These public test constants
/// are never used outside fixtures; no private key is committed.
#[test]
#[ignore = "exports public test-only identity for an external fixture signer"]
fn export_msi_test_identity() {
    use ::der::EncodePem;
    use rand::SeedableRng;
    use rsa::pkcs1v15::{Signature as RsaSignature, SigningKey as RsaSigner};
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    use signature::Keypair;
    let mut rng = rand::rngs::StdRng::seed_from_u64(42);
    let private = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let key = RsaSigner::<sha2::Sha256>::new(private.clone());
    let certificate = CertificateBuilder::new(
        Profile::Root,
        SerialNumber::from(55u32),
        Validity {
            not_before: tm(NOW - 10000),
            not_after: tm(NOW + 10000),
        },
        Name::from_str("CN=rssig independent MSI test signer").unwrap(),
        SubjectPublicKeyInfoOwned::from_key(key.verifying_key()).unwrap(),
        &key,
    )
    .unwrap()
    .build::<RsaSignature>()
    .unwrap();
    let directory = std::env::temp_dir().join("rssig-msi-test-signing");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(
        directory.join("key.pem"),
        private.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    std::fs::write(
        directory.join("certificate.pem"),
        certificate.to_pem(LineEnding::LF).unwrap(),
    )
    .unwrap();
}

fn committed(name: &str) -> Vec<u8> {
    std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap()
}

#[test]
fn committed_msi_cms_and_trust_faults_have_valid_package_digests() {
    for source in PORTED {
        let name = format!("msi-{source}.msi");
        let bytes = committed(&name);
        let msi = crate::msi::Msi::parse(&bytes).unwrap();
        let sd = cms::SignedData::parse(msi.signature()).unwrap();
        let (hash, expected) = sd.package_digest().unwrap();
        let expected = expected.to_vec();
        assert_eq!(
            crate::msi::digests(&msi, hash).unwrap().0,
            expected,
            "{name}: package checks must pass before the intended CMS/trust fault"
        );
    }
}

#[test]
fn committed_msi_attribute_faults_preserve_signature_math() {
    for name in [
        "bad-cms-content-digest",
        "bad-cms-content-type",
        "bad-signer-issuer",
        "bad-signer-serial",
        "bad-cms-digest-set",
    ] {
        let bytes = committed(&format!("msi-{name}.msi"));
        let msi = crate::msi::Msi::parse(&bytes).unwrap();
        let sd = cms::SignedData::parse(msi.signature()).unwrap();
        let si = sd.signers[0].children().unwrap();
        let mut attrs = si[3].full.to_vec();
        attrs[0] = 0x31;
        crypto::verify_spki(
            &sd.certs[0]
                .tbs_certificate
                .subject_public_key_info
                .to_der()
                .unwrap(),
            cms::algorithm(si[2]).unwrap(),
            si[4].children().unwrap()[0].body,
            &attrs,
            si[5].body,
        )
        .unwrap();
        assert!(sd.verify(sd.signers[0], false).is_err());
    }
}

#[test]
fn msi_library_dispatch_and_digest_reports_are_format_specific() {
    for name in [
        "msi-good-pe64.msi",
        "msi-good-legacy.msi",
        "msi-good-v4.msi",
        "msi-independent-jsign.msi",
    ] {
        let bytes = committed(name);
        let options = opts(None, false);
        let result = verify(&bytes, &options).unwrap();
        assert_eq!(result.format.as_str(), "msi_authenticode");
        assert_eq!(result.verified().count(), 1);
        let digests = result.signatures[0].result().unwrap().digests();
        assert!(digests.image.is_none());
        assert!(digests.page_hashes.is_none());
        // A verified signature gives the one value the signed and the
        // computed digest share.
        let digest = digests.package.as_ref().unwrap();
        assert!(!digest.value.is_empty());
        assert!(verify_msi(&bytes, &options).is_ok());
        assert!(verify_pe(&bytes, &options).is_err());
    }
    let pe = committed("good-pe64.exe");
    let options = opts(None, false);
    let result = verify(&pe, &options).unwrap();
    let digests = result.signatures[0].result().unwrap().digests();
    assert!(digests.image.is_some());
    assert!(digests.package.is_none());
    assert!(verify_msi(&pe, &options).is_err());
}

#[test]
fn signtool_fixture_digest_and_sign_padded_serial_are_verified() {
    let bytes = committed("msi-independent-signtool.msi");
    let msi = crate::msi::Msi::parse(&bytes).unwrap();
    let sd = cms::SignedData::parse(msi.signature()).unwrap();
    let (hash, expected) = sd.package_digest().unwrap();
    let expected = expected.to_vec();
    assert_eq!(
        domain::hex(&expected),
        "f38258e497510ffaa00a55c46751fdafbdea13fb"
    );
    let error = sd.verify(sd.signers[0], true).err().unwrap();
    let error = domain::VerificationError::from_internal(
        error,
        domain::ErrorCode::InternalError,
        domain::Stage::Cms,
    );
    assert_eq!(error.code, domain::ErrorCode::WeakAlgorithm);
    assert_eq!(error.details()["key_bits"], 1024);
    assert_eq!(crate::msi::digests(&msi, hash).unwrap().0, expected);
}

#[test]
fn truncated_msi_containers_fail_without_panicking() {
    let bytes = committed("msi-good-pe64.msi");
    for n in [0, 7, 8, 31, 32, 511, 512, 513, bytes.len() - 1] {
        let result = std::panic::catch_unwind(|| verify_msi(&bytes[..n], &opts(None, false)));
        assert!(result.is_ok(), "panic at {n}");
        assert!(result.unwrap().is_err(), "accepted truncation at {n}");
    }
}
