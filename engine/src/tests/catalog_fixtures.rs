//! Security catalogs (`CAT-`), made in memory, and the inputs of no supported
//! format beside them: a trust list with a root-list usage, and a MOF-shaped
//! text file.
use super::*;
use crate::parse::catalog::{CATALOG_LIST, CTL};

/// The parts of a CertificateTrustList, each encoded, in the order of the
/// list, so that a test changes one.
pub(super) struct List {
    pub usage: Vec<u8>,
    pub identifier: Vec<u8>,
    pub this_update: Vec<u8>,
    pub algorithm: Vec<u8>,
    /// The entries; `None` leaves the field out.
    pub members: Option<Vec<Vec<u8>>>,
    /// What follows the members.
    pub rest: Vec<u8>,
}
impl List {
    /// A catalog of `version` with `members`.
    pub fn new(version: u8, members: Vec<Vec<u8>>) -> Self {
        Self {
            usage: seq(&[oid(CATALOG_LIST)]),
            identifier: tlv(4, b"rssig test catalog"),
            this_update: tlv(0x17, b"270115080000Z"),
            algorithm: seq(&[
                oid(&[43, 6, 1, 4, 1, 130, 55, 12, 1, version + 1]),
                vec![5, 0],
            ]),
            members: Some(members),
            rest: vec![],
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        seq(&[
            self.usage.clone(),
            self.identifier.clone(),
            self.this_update.clone(),
            self.algorithm.clone(),
            self.members.as_ref().map_or(vec![], |members| seq(members)),
            self.rest.clone(),
        ])
    }
}

/// A member's SpcIndirectDataContent attribute, of a PE, with `digest`.
pub(super) fn digest_attribute(hash: crypto::Hash, digest: &[u8]) -> Vec<u8> {
    attr(
        cms::INDIRECT,
        seq(&[
            seq(&[
                oid(&[43, 6, 1, 4, 1, 130, 55, 2, 1, 15]),
                seq(&[vec![3, 1, 0]]),
            ]),
            seq(&[hash_alg(hash), tlv(4, digest)]),
        ]),
    )
}

/// An entry with `tag` and `attributes`.
pub(super) fn member(tag: &[u8], attributes: &[Vec<u8>]) -> Vec<u8> {
    seq(&[tlv(4, tag), tlv(0x31, &attributes.concat())])
}

/// What makecat writes for the file `contents` in version 2: its SHA-1, a tag
/// alone, and its SHA-256.
pub(super) fn members(contents: &[u8]) -> Vec<Vec<u8>> {
    let digest = crypto::Hash::Sha256.digest(contents);
    vec![
        member(&crypto::Hash::Sha1.digest(contents), &[]),
        member(&digest, &[digest_attribute(crypto::Hash::Sha256, &digest)]),
    ]
}

/// The catalog `list` signed by `id`, with the nested signatures `nested`.
pub(super) fn signed_by(id: &Identity, list: Vec<u8>, nested: Vec<Vec<u8>>) -> Vec<u8> {
    let unsigned = match nested.is_empty() {
        true => vec![],
        false => vec![attr(cms::NESTED, nested.concat())],
    };
    let body = der::one(&list, 0x30).unwrap().body;
    let si = signer_info(id, body, Some(CTL), vec![], unsigned);
    signed_data(id, list, CTL, si)
}

/// The catalog `list` signed by the test publisher.
pub(super) fn signed(list: Vec<u8>) -> Vec<u8> {
    signed_by(identity(), list, vec![])
}

/// A catalog of version 1, whose members are SHA-1, signed with `hash`.
pub(super) fn legacy(hash: crypto::Hash) -> Vec<u8> {
    let digest = crypto::Hash::Sha1.digest(b"listed");
    let list = List::new(
        1,
        vec![member(
            &digest,
            &[digest_attribute(crypto::Hash::Sha1, &digest)],
        )],
    )
    .encode();
    let body = der::one(&list, 0x30).unwrap().body;
    let signer = rsa_signer_info_by(
        &rsa_publisher().cert,
        hash,
        body,
        vec![attr(&[42, 134, 72, 134, 247, 13, 1, 9, 3], oid(CTL))],
        vec![],
    );
    let certificates = [
        rsa_publisher().cert.to_der().unwrap(),
        identity().root.to_der().unwrap(),
    ]
    .concat();
    signed_data_parts(
        &[hash_alg(hash)],
        seq(&[oid(CTL), tlv(0xa0, &list)]),
        certificates,
        signer,
    )
}

/// A signed catalog of as many members as `octets` octets hold.
pub(super) fn of_most_members(octets: usize) -> Vec<u8> {
    let least = member(&[], &[]);
    let mut list = List::new(2, vec![]);
    list.members = None;
    list.rest = tlv(0x30, &least.repeat(octets / least.len()));
    signed(list.encode())
}

/// A catalog with no signer, as makecat writes it.
pub(super) fn unsigned(list: &[u8]) -> Vec<u8> {
    seq(&[
        oid(cms::SIGNED_DATA),
        tlv(
            0xa0,
            &seq(&[
                vec![2, 1, 1],
                tlv(0x31, &[]),
                seq(&[oid(CTL), tlv(0xa0, list)]),
                tlv(0x31, &[]),
            ]),
        ),
    ])
}

pub(super) fn write(out: &mut Generated) {
    let list = List::new(2, members(b"listed")).encode();
    let good = signed(list.clone());
    // One bit of a member's digest, which the signature covers.
    let digest = crypto::Hash::Sha256.digest(b"listed");
    let mut changed = good.clone();
    let at = changed
        .windows(digest.len())
        .rposition(|window| window == digest)
        .unwrap();
    changed[at] ^= 1;
    out.put("bad-cat-member.cat", changed);
    out.put("bad-cat-trailing.cat", [good.clone(), vec![0]].concat());
    out.put("good.cat", good);
    out.put("unsigned.cat", unsigned(&list));
    // The nested signature has a list of its own, of another file.
    let other = List::new(2, members(b"another")).encode();
    out.put(
        "good-cat-nested.cat",
        signed_by(
            identity(),
            list,
            vec![signed_by(signature_policy::other_signer(), other, vec![])],
        ),
    );
    out.put("legacy-cat-sha1.cat", legacy(crypto::Hash::Sha1));
    let mut empty = List::new(1, vec![]);
    empty.members = None;
    out.put("bad-cat-no-members.cat", signed(empty.encode()));
    // The same list, of szOID_ROOT_LIST_SIGNER (1.3.6.1.4.1.311.10.3.9), as
    // in authroot.stl.
    empty.usage = seq(&[oid(&[43, 6, 1, 4, 1, 130, 55, 10, 3, 9])]);
    out.put("unsupported-format-root-list.stl", signed(empty.encode()));
    out.put(
        "unsupported-format.mof",
        "#pragma namespace(\"\\\\\\\\.\\\\root\\\\cimv2\")\r\n\
         instance of __Namespace\r\n{\r\n    Name = \"rssig_test\";\r\n};\r\n",
    );
}

#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_catalog_fixtures() {
    regenerate("catalog_fixtures::write");
}

/// An entry of version 2 that lists a file by `digest`, its SHA-256.
fn by_sha256(digest: &[u8]) -> Vec<u8> {
    member(digest, &[digest_attribute(crypto::Hash::Sha256, digest)])
}

/// The entry of a file whose whole contents are digested.
pub(super) fn whole(contents: &[u8]) -> Vec<u8> {
    by_sha256(&crypto::Hash::Sha256.digest(contents))
}

/// The octets of a `base_pe(true)`, signed or not, that its Authenticode
/// digest covers, with the zeros that end an image of another size.
pub(super) fn image_octets(pe: &[u8]) -> Vec<u8> {
    const DIRECTORY: usize = 152 + 144;
    let start = u32::from_le_bytes(pe[DIRECTORY..][..4].try_into().unwrap()) as usize;
    let end = if start == 0 { pe.len() } else { start };
    let mut covered = [&pe[..216], &pe[220..DIRECTORY], &pe[DIRECTORY + 8..end]].concat();
    covered.resize(covered.len() + end.next_multiple_of(8) - end, 0);
    covered
}

/// The entry of a PE, by its Authenticode digest, with no page hashes.
pub(super) fn image(pe: &[u8]) -> Vec<u8> {
    let digest = crypto::Hash::Sha256.digest(&image_octets(pe));
    let no_pages = tlv(0xa0, &tlv(0xa2, &tlv(0x80, &[])));
    let content = seq(&[
        seq(&[
            oid(&[43, 6, 1, 4, 1, 130, 55, 2, 1, 15]),
            seq(&[vec![3, 1, 0], no_pages]),
        ]),
        seq(&[sha256_alg(), tlv(4, &digest)]),
    ]);
    member(&digest, &[attr(cms::INDIRECT, content)])
}

/// The entry of a PE that also has the page hashes `pages`.
pub(super) fn paged(pe: &[u8], pages: Vec<u8>) -> Vec<u8> {
    member(
        b"pages",
        &[attr(cms::INDIRECT, image_content(pe, true, Some(pages)))],
    )
}

/// The entry of a CAB with a signature reserve, by its Authenticode digest.
pub(super) fn cabinet(cab: &[u8]) -> Vec<u8> {
    let end = u32::from_le_bytes(cab[8..12].try_into().unwrap()) as usize;
    let covered = [&cab[..4], &cab[8..34], &cab[56..end]].concat();
    by_sha256(&crypto::Hash::Sha256.digest(&covered))
}

/// The entry of a CAB with no signature reserve.
pub(super) fn cabinet_without_reserve(cab: &[u8]) -> Vec<u8> {
    by_sha256(&crypto::Hash::Sha256.digest(&[&cab[..4], &cab[8..]].concat()))
}

/// Catalogs that list committed fixtures, and the files that only a run
/// through one needs (CAT-005 to CAT-010).
pub(super) fn write_listing(out: &mut Generated) {
    let pe = out.read("unsigned.exe");
    let mut odd = pe.clone();
    odd.extend(b"odd");
    let cab = out.read("unsigned.cab");
    let mut members = vec![
        image(&pe),
        image(&odd),
        cabinet(&cab),
        cabinet_without_reserve(&out.read("unsigned-cab-no-reserve.cab")),
    ];
    for name in [
        "msi-good-pe64.msi",
        "good-powershell.ps1",
        "unsigned-powershell.ps1",
        "unsigned.rdp",
        "unsigned.navx",
        "unsigned.msix",
        "good.cat",
        "unsupported-format.mof",
        "msi-bad-stream-chain.msi",
        "bad-appx-block-hash.msix",
        "bad-cat-no-members.cat",
    ] {
        members.push(whole(&out.read(name)));
    }
    out.put("unsigned-odd-size.exe", odd);
    out.put(
        "bad-certificate-not-der.exe",
        attach(pe.clone(), &[0x30, 0x84, 255, 255, 255, 255, 0, 0], true),
    );
    let mut padded = out.read("good.cab");
    let last = padded.last_mut().unwrap();
    assert_eq!(*last, 0, "good.cab ends in padding");
    *last = 1;
    out.put("bad-cab-padding.cab", padded);

    let list = List::new(2, members).encode();
    let listing = signed(list.clone());
    let broken = |mut catalog: Vec<u8>| {
        *catalog.last_mut().unwrap() ^= 1;
        catalog
    };
    out.put("bad-listing-signature.cat", broken(listing.clone()));
    out.put("listing.cat", listing);
    // The primary lists another file, and the nested signature these.
    let other = List::new(2, vec![whole(b"another")]).encode();
    let nested = signed_by(signature_policy::other_signer(), list, vec![]);
    let holding = |nested| signed_by(identity(), other.clone(), vec![nested]);
    out.put("bad-listing-nested.cat", holding(broken(nested.clone())));
    out.put("listing-nested.cat", holding(nested));
    let sha1 = crypto::Hash::Sha1.digest(&out.read("unsigned.navx"));
    let sha1 = member(&sha1, &[digest_attribute(crypto::Hash::Sha1, &sha1)]);
    out.put(
        "listing-sha1.cat",
        signed(List::new(1, vec![sha1]).encode()),
    );
    let mut pages = crate::pe::Pe::parse(&out.read("good-pe64.exe"))
        .unwrap()
        .page_hashes(crypto::Hash::Sha256)
        .unwrap();
    pages[4] ^= 1;
    out.put(
        "bad-listing-pages.cat",
        signed(List::new(2, vec![paged(&pe, pages)]).encode()),
    );
}

#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_listing_fixtures() {
    regenerate("catalog_fixtures::write_listing");
}
