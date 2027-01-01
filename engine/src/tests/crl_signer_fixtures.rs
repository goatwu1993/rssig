//! CRL-T092 maintenance builders: a CRL signed by another key than the one that
//! issued the certificate it speaks of. Public deterministic keys, inert signed
//! PE files.
use super::certificate_paths::{
    AUTHORITY_KEY_IDENTIFIER, SUBJECT_KEY_IDENTIFIER, authority_key_identifier, bc, certificate,
    extension, key, odd_key_identifier, sign, write_pe,
};
use super::*;
use crate::x509_model::{CertificateList, Extension, RevokedCert, TbsCertList};
use ::der::asn1::OctetString;
use x509_cert::Version;

/// The name of the signer's issuer, which each of its CRL signers has too.
const ISSUER: &str = "crl signer issuer";
/// The serial of the signer.
const LEAF: u32 = 200;
/// The serial of the CRL signer the root's CRL revokes.
const REVOKED: u32 = 215;
/// KeyUsage values: cRLSign alone, and digitalSignature alone.
const CRL_SIGN: [u8; 4] = [3, 2, 1, 2];
const DIGITAL_SIGNATURE: [u8; 4] = [3, 2, 7, 0x80];

/// A certificate of the issuer's name that signs CRLs and no certificate: no
/// CA, KeyUsage `usage`, no extKeyUsage.
fn crl_signer(
    subject: &str,
    serial: u32,
    subject_key: &SigningKey,
    issuer: (&Certificate, &str, &SigningKey),
    usage: [u8; 4],
) -> Certificate {
    let (issuer_cert, issuer_name, issuer_key) = issuer;
    let mut cert = certificate(subject, serial, subject_key, issuer_name, issuer_key, true);
    bc(&mut cert, false, None);
    extension(&mut cert, "2.5.29.15", true, Some(usage.to_vec()));
    extension(
        &mut cert,
        AUTHORITY_KEY_IDENTIFIER,
        false,
        Some(authority_key_identifier(issuer_cert)),
    );
    sign(&mut cert, issuer_key);
    cert
}

/// How a CRL's authorityKeyIdentifier names the certificate that signed it.
enum Names {
    Key,
    IssuerAndSerial,
    /// By all three, with a registeredID of 1.2.3 beside the issuer (ALG-T018).
    BesideShortOid,
    Nothing,
}

/// The one point some certificates of the own-key file list, and the scope of
/// the partition that covers them.
const POINT: &str = "http://crl.invalid/crl-signer.crl";

/// What a CRL is besides what it lists.
#[derive(Clone, Copy)]
enum Form {
    /// A full CRL.
    Full,
    /// A partition for [`POINT`].
    Partition,
    /// A full CRL whose cRLNumber is critical, so rssig does not use it
    /// (CRL-052).
    CriticalNumber,
    /// A full CRL that lists what it lists for reason removeFromCRL.
    Releases,
    /// A full CRL without nextUpdate (CRL-002).
    NoNextUpdate,
}

/// A CRL named as `signer`'s subject, signed by `signer_key`, issued at
/// `issued`, listing `revoked`.
fn crl(
    signer: &Certificate,
    signer_key: &SigningKey,
    names: Names,
    issued: u64,
    revoked: &[u32],
    form: Form,
) -> Vec<u8> {
    let named = match names {
        Names::Key => Some(authority_key_identifier(signer)),
        Names::IssuerAndSerial => {
            let issuer = signer.tbs_certificate.issuer.to_der().unwrap();
            Some(seq(&[
                tlv(0xa1, &tlv(0xa4, &issuer)),
                tlv(0x82, signer.tbs_certificate.serial_number.as_bytes()),
            ]))
        }
        Names::BesideShortOid => Some(odd_key_identifier(&[0x2a, 0x03], signer)),
        Names::Nothing => None,
    };
    let mut extensions = vec![Extension {
        extn_id: "2.5.29.20".parse().unwrap(),
        critical: matches!(form, Form::CriticalNumber),
        extn_value: OctetString::new([2, 1, 1]).unwrap(),
    }];
    extensions.extend(named.map(|value| Extension {
        extn_id: AUTHORITY_KEY_IDENTIFIER.parse().unwrap(),
        critical: false,
        extn_value: OctetString::new(value).unwrap(),
    }));
    let point = tlv(0xa0, &tlv(0xa0, &tlv(0x86, POINT.as_bytes())));
    extensions.extend(matches!(form, Form::Partition).then(|| Extension {
        extn_id: "2.5.29.28".parse().unwrap(),
        critical: true,
        extn_value: OctetString::new(seq(&[point])).unwrap(),
    }));
    let algorithm = signer.signature_algorithm.clone();
    let entries: Vec<RevokedCert> = revoked
        .iter()
        .map(|serial| RevokedCert {
            serial_number: crate::x509_model::tests::listed(SerialNumber::from(*serial)),
            revocation_date: tm(issued - 50),
            crl_entry_extensions: matches!(form, Form::Releases).then(|| {
                vec![Extension {
                    extn_id: "2.5.29.21".parse().unwrap(),
                    critical: false,
                    extn_value: OctetString::new([0x0a, 1, 8]).unwrap(),
                }]
            }),
        })
        .collect();
    let tbs = TbsCertList {
        version: Version::V2,
        signature: algorithm.clone(),
        issuer: signer.tbs_certificate.subject.clone(),
        this_update: tm(issued),
        next_update: (!matches!(form, Form::NoNextUpdate)).then(|| tm(NOW + 1000)),
        revoked_certificates: (!entries.is_empty()).then_some(entries),
        crl_extensions: Some(extensions),
    };
    let signature: Signature = signer_key.sign(&tbs.to_der().unwrap());
    CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: algorithm,
        signature: BitString::from_bytes(signature.to_der().as_bytes()).unwrap(),
    }
    .to_der()
    .unwrap()
}

pub(super) fn write(out: &mut Generated) {
    let mut files = Files::new();
    let (root_key, other_root_key, ca_key, leaf_key) = (key(60), key(61), key(62), key(42));
    let root_name = "crl signer root";
    let root = certificate(root_name, 210, &root_key, root_name, &root_key, true);
    let other_name = "crl signer other root";
    let other_root = certificate(
        other_name,
        211,
        &other_root_key,
        other_name,
        &other_root_key,
        true,
    );
    let ca = certificate(ISSUER, 212, &ca_key, root_name, &root_key, true);
    let leaf = certificate("publisher", LEAF, &leaf_key, ISSUER, &ca_key, false);
    let by_root = (&root, root_name, &root_key);
    // Each CRL signer has the issuer's name and a key of its own.
    let good_key = key(63);
    let good = crl_signer(ISSUER, 213, &good_key, by_root, CRL_SIGN);
    let elsewhere_key = key(64);
    let elsewhere = crl_signer(
        ISSUER,
        214,
        &elsewhere_key,
        (&other_root, other_name, &other_root_key),
        CRL_SIGN,
    );
    let revoked_key = key(65);
    let revoked = crl_signer(ISSUER, REVOKED, &revoked_key, by_root, CRL_SIGN);
    let no_crl_sign_key = key(66);
    let no_crl_sign = crl_signer(ISSUER, 216, &no_crl_sign_key, by_root, DIGITAL_SIGNATURE);
    let expired_key = key(67);
    let mut expired = crl_signer(ISSUER, 217, &expired_key, by_root, CRL_SIGN);
    expired.tbs_certificate.validity.not_after = tm(NOW - 50);
    sign(&mut expired, &root_key);
    // Issued by another CA of the root, whose CRL no case supplies.
    let (no_status_ca_key, no_status_key) = (key(68), key(69));
    let no_status_ca_name = "crl signer unlisted issuer";
    let no_status_ca = certificate(
        no_status_ca_name,
        218,
        &no_status_ca_key,
        root_name,
        &root_key,
        true,
    );
    let no_status = crl_signer(
        ISSUER,
        219,
        &no_status_key,
        (&no_status_ca, no_status_ca_name, &no_status_ca_key),
        CRL_SIGN,
    );
    // Issued by another CA of the root, whose CRL a CRL signer of its own
    // signs: that one's path would be a third.
    let (nested_ca_key, nested_key, third_key) = (key(70), key(71), key(72));
    let nested_ca_name = "crl signer nested issuer";
    let nested_ca = certificate(
        nested_ca_name,
        220,
        &nested_ca_key,
        root_name,
        &root_key,
        true,
    );
    let nested = crl_signer(
        ISSUER,
        221,
        &nested_key,
        (&nested_ca, nested_ca_name, &nested_ca_key),
        CRL_SIGN,
    );
    let third = crl_signer(nested_ca_name, 222, &third_key, by_root, CRL_SIGN);
    let critical_key = key(73);
    let mut critical = crl_signer(ISSUER, 223, &critical_key, by_root, CRL_SIGN);
    extension(&mut critical, "1.2.3.4.5", true, Some(tlv(5, &[])));
    sign(&mut critical, &root_key);

    put(&mut files, "crl-signer-root.der", root.to_der().unwrap());
    put(
        &mut files,
        "crl-signer-other-root.der",
        other_root.to_der().unwrap(),
    );
    write_pe(
        &mut files,
        "good-crl-signers",
        &leaf,
        &[
            ca.clone(),
            good.clone(),
            elsewhere.clone(),
            revoked.clone(),
            no_crl_sign.clone(),
            no_status_ca,
            no_status.clone(),
            nested_ca,
            nested.clone(),
            third.clone(),
            critical.clone(),
        ],
    );
    // ALG-T018: the good CRL signer with a subjectAltName that holds the OID
    // 1.2.3, two content octets, which const-oid refuses.
    let mut odd = good.clone();
    let names = seq(&[tlv(0x88, &[0x2a, 0x03])]);
    extension(&mut odd, "2.5.29.17", false, Some(names));
    sign(&mut odd, &root_key);
    write_pe(
        &mut files,
        "good-crl-signer-extension-oid-short",
        &leaf,
        &[ca.clone(), odd],
    );
    let fresh = NOW - 100;
    // In a file of its own: tried as the signer's issuer, it fails the path as
    // expired, which is reported before any CRL's failure.
    write_pe(
        &mut files,
        "bad-crl-signer-expired",
        &leaf,
        &[ca.clone(), expired.clone()],
    );
    // Each full, current and naming its signer's key.
    for (label, signer, signer_key, listed) in [
        ("root", &root, &root_key, &[REVOKED][..]),
        ("other-root", &other_root, &other_root_key, &[]),
        ("separate", &good, &good_key, &[]),
        ("separate-lists-signer", &good, &good_key, &[LEAF]),
        ("under-another-root", &elsewhere, &elsewhere_key, &[]),
        ("revoked", &revoked, &revoked_key, &[]),
        ("without-crl-sign", &no_crl_sign, &no_crl_sign_key, &[]),
        ("expired", &expired, &expired_key, &[]),
        ("without-a-status", &no_status, &no_status_key, &[]),
        ("with-a-critical-extension", &critical, &critical_key, &[]),
        ("nested", &nested, &nested_key, &[]),
        ("nested-issuer", &third, &third_key, &[]),
    ] {
        let bytes = crl(signer, signer_key, Names::Key, fresh, listed, Form::Full);
        put(&mut files, format!("crl-signer-{label}.crl"), bytes);
    }
    // The root's, which decides for the issuer and for its CRL signers.
    put(
        &mut files,
        "crl-signer-root-no-next-update.crl",
        crl(&root, &root_key, Names::Key, fresh, &[], Form::NoNextUpdate),
    );
    for (label, names, listed) in [
        ("separate-by-serial", Names::IssuerAndSerial, &[][..]),
        ("separate-not-named", Names::Nothing, &[]),
        (
            "separate-key-id-oid-short-lists-signer",
            Names::BesideShortOid,
            &[LEAF],
        ),
    ] {
        let bytes = crl(&good, &good_key, names, fresh, listed, Form::Full);
        put(&mut files, format!("crl-signer-{label}.crl"), bytes);
    }
    // The issuer's own, older than each of the above.
    for (label, listed, form) in [
        ("issuer-older", &[][..], Form::Full),
        ("issuer-older-lists-signer", &[LEAF], Form::Full),
        (
            "issuer-older-unusable-lists-signer",
            &[LEAF],
            Form::CriticalNumber,
        ),
        ("issuer-older-releases-signer", &[LEAF], Form::Releases),
    ] {
        let bytes = crl(&ca, &ca_key, Names::Key, NOW - 1000, listed, form);
        put(&mut files, format!("crl-signer-{label}.crl"), bytes);
    }

    // LIMIT-011: nine certificates of the issuer's name, each with a key of its
    // own and one key identifier, which the CRL names; the last signed it.
    let mut signers = vec![ca];
    let mut last = None;
    for number in 0..9u8 {
        let signer_key = key(80 + number);
        let mut signer = crl_signer(
            ISSUER,
            230 + u32::from(number),
            &signer_key,
            by_root,
            CRL_SIGN,
        );
        extension(
            &mut signer,
            SUBJECT_KEY_IDENTIFIER,
            false,
            Some(tlv(4, &[0x92; 20])),
        );
        sign(&mut signer, &root_key);
        signers.push(signer.clone());
        last = Some((signer, signer_key));
    }
    let (signer, signer_key) = last.unwrap();
    put(
        &mut files,
        "crl-signer-ninth.crl",
        crl(&signer, &signer_key, Names::Key, fresh, &[], Form::Full),
    );
    write_pe(&mut files, "limit-crl-signers-9", &leaf, &signers);
    signers.remove(1);
    write_pe(&mut files, "limit-crl-signers-8", &leaf, &signers);

    // A CA with its root's name, whose status no CRL gives: the root's one CRL
    // is a partition for a point the CA does not list. Two other certificates
    // of the CA's key list it: one that signs CRLs only, and a CA for another
    // purpose, which no path of the signer uses and which certifies a CRL
    // signer.
    let (top_key, own_key, below_key) = (key(74), key(75), key(76));
    let own_name = "crl signer own root";
    let top = certificate(own_name, 240, &top_key, own_name, &top_key, true);
    let own = certificate(own_name, 241, &own_key, own_name, &top_key, true);
    let own_leaf = certificate("publisher", 242, &leaf_key, own_name, &own_key, false);
    let by_top = (&top, own_name, &top_key);
    let points = seq(&[seq(&[tlv(0xa0, &tlv(0xa0, &tlv(0x86, POINT.as_bytes())))])]);
    let listing_the_point = |mut cert: Certificate| {
        extension(&mut cert, "2.5.29.31", false, Some(points.clone()));
        cert
    };
    let mut own_again = listing_the_point(crl_signer(own_name, 243, &own_key, by_top, CRL_SIGN));
    sign(&mut own_again, &top_key);
    let mut own_other_purpose = listing_the_point(certificate(
        own_name, 244, &own_key, own_name, &top_key, true,
    ));
    let server_auth = tlv(0x30, &oid(&[0x2b, 6, 1, 5, 5, 7, 3, 1]));
    extension(
        &mut own_other_purpose,
        "2.5.29.37",
        false,
        Some(server_auth),
    );
    sign(&mut own_other_purpose, &top_key);
    let below = crl_signer(
        own_name,
        245,
        &below_key,
        (&own, own_name, &own_key),
        CRL_SIGN,
    );
    put(&mut files, "crl-signer-own-root.der", top.to_der().unwrap());
    for (label, signer, signer_key, form) in [
        ("own-root-partition", &top, &top_key, Form::Partition),
        ("own-key", &own, &own_key, Form::Full),
        ("below-own-key", &below, &below_key, Form::Full),
    ] {
        put(
            &mut files,
            format!("crl-signer-{label}.crl"),
            crl(signer, signer_key, Names::Key, fresh, &[], form),
        );
    }
    write_pe(
        &mut files,
        "bad-crl-signer-own-key",
        &own_leaf,
        &[own, own_again, own_other_purpose, below],
    );
    out.extend(files);
}

#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_crl_signer_fixtures() {
    regenerate("crl_signer_fixtures::write");
}
