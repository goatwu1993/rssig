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
