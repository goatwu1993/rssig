//! What an error writes of a certificate it names and of the purposes a CA
//! lists: a subject on each side of the bound under which it is written
//! (PATH-042), and the number and the length of the purposes a
//! `required_eku_not_found` lists (PATH-026). And what a `path` writes of
//! such a subject, of a signer that verifies (CLI-T021).
use super::{
    certificate_limits::name_of,
    failure_certificates::{edited, issuer, leaf, named, signed},
    generated_fixtures::Generated,
    *,
};

/// The most octets of DER of a subject that an error writes.
const SUBJECT: usize = 1024;
/// The most purposes of an extKeyUsage that an error lists.
const PURPOSES: u8 = 16;
/// The most octets of a purpose that an error writes.
const PURPOSE: usize = 64;

const CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
const SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
const LATER: u64 = NOW + 10000;

fn pe_of(id: &Identity, held: &[Vec<u8>]) -> Vec<u8> {
    attach(base_pe(true), &signed(id, held, vec![]), true)
}

/// A PE of a signer under the test root whose subject's DER is `octets`
/// octets and whose one purpose is `purpose`: without codeSigning the error
/// names it, and with it the path does.
fn of_subject(octets: usize, purpose: &str) -> Vec<u8> {
    let root = identity();
    let name = root.root.tbs_certificate.subject.clone();
    let mut id = leaf(3001, &name, &root.root_key, Some(purpose), LATER, 0);
    id.cert = edited(id.cert, &root.root_key, |tbs| {
        tbs.subject = crate::universal_string::name_from_der(&name_of(octets)).unwrap();
    });
    let held = [id.cert.to_der().unwrap()];
    pe_of(&id, &held)
}

/// A PE of the test publisher's signature, which verifies, that carries one
/// by a signer that lacks codeSigning: `any` sets that one aside, and its
/// error names the signer's certificate.
fn set_aside() -> Vec<u8> {
    let root = identity();
    let name = root.root.tbs_certificate.subject.clone();
    let id = leaf(3005, &name, &root.root_key, Some(SERVER_AUTH), LATER, 0);
    let nested = signed(&id, &[id.cert.to_der().unwrap()], vec![]);
    let held = [root.cert.to_der().unwrap()];
    let primary = signed(root, &held, vec![attr(cms::NESTED, nested)]);
    attach(base_pe(true), &primary, true)
}

/// A PE of a signer whose issuing CA lists `purposes`, OID content octets,
/// in its extKeyUsage, and codeSigning is none of them.
fn of_purposes(purposes: &[Vec<u8>]) -> Vec<u8> {
    let root = identity();
    let (name, key) = (named("CA of purposes"), failure_certificates::key(3002));
    let ca = edited(issuer(3003, &name, &key, root, 0), &root.root_key, |tbs| {
        let list: Vec<u8> = purposes
            .iter()
            .flat_map(|purpose| tlv(6, purpose))
            .collect();
        tbs.extensions
            .as_mut()
            .unwrap()
            .push(crate::x509_model::Extension {
                extn_id: "2.5.29.37".parse().unwrap(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(tlv(0x30, &list)).unwrap(),
            });
    });
    let id = leaf(3004, &name, &key, Some(CODE_SIGNING), LATER, 0);
    let held = [id.cert.to_der().unwrap(), ca.to_der().unwrap()];
    pe_of(&id, &held)
}

/// The purposes 1.2.3.1 to 1.2.3.`count`.
fn short(count: u8) -> Vec<Vec<u8>> {
    (1..=count).map(|n| vec![42, 3, n]).collect()
}

/// The purpose 1.2.3.3 and so on, of `octets` octets.
fn long(octets: usize) -> Vec<u8> {
    let mut purpose = vec![3; octets];
    purpose[0] = 42;
    purpose
}

pub(super) fn write(out: &mut Generated) {
    for octets in [SUBJECT, SUBJECT + 1] {
        let file = format!("bad-signer-eku-subject-{octets}.exe");
        out.put(file, of_subject(octets, SERVER_AUTH));
        let file = format!("good-signer-subject-{octets}.exe");
        out.put(file, of_subject(octets, CODE_SIGNING));
    }
    out.put("good-nested-signer-eku.exe", set_aside());
    for count in [PURPOSES, PURPOSES + 1] {
        let file = format!("bad-ca-eku-{count}-purposes.exe");
        out.put(file, of_purposes(&short(count)));
    }
    for octets in [PURPOSE, PURPOSE + 1] {
        let file = format!("bad-ca-eku-purpose-of-{octets}-octets.exe");
        out.put(file, of_purposes(&[long(octets)]));
    }
}

#[test]
#[ignore = "regenerates committed binary fixtures; run explicitly and review the diff"]
fn regenerate_error_certificate_fixtures() {
    regenerate("error_certificates::write");
}
