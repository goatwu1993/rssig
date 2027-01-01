//! CRL-T001 maintenance builders: CRLs whose freshness or structure is faulty,
//! issued either by the test root or by an unrelated issuer.
use super::*;
use crate::x509_model::{CertificateList, TbsCertList};
use x509_cert::Version;

fn crl(issuer: &str, key: &SigningKey, this_update: u64, next_update: Option<u64>) -> Vec<u8> {
    crl_with_aki(issuer, key, this_update, next_update, None)
}

/// `aki` is the raw DER extnValue of an authorityKeyIdentifier extension.
fn crl_with_aki(
    issuer: &str,
    key: &SigningKey,
    this_update: u64,
    next_update: Option<u64>,
    aki: Option<Vec<u8>>,
) -> Vec<u8> {
    crl_full(issuer, key, this_update, next_update, aki, vec![], None)
}

/// A fresh root CRL carrying one extra extension.
fn crl_with_extension(oid: &str, critical: bool, value: &[u8]) -> Vec<u8> {
    crl_with_extension_octets(
        ::der::asn1::ObjectIdentifier::new_unwrap(oid).as_bytes(),
        critical,
        value,
    )
}

/// A fresh root CRL carrying one extra extension whose id is exactly the octets
/// `id`, whatever they read as (ALG-T008).
fn crl_with_extension_octets(id: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let extension = certificate_paths::octets_extension(id, critical, value.to_vec());
    crl_full(
        "CN=rssig test root",
        &identity().root_key,
        NOW - 100,
        Some(NOW + 1000),
        None,
        vec![extension],
        None,
    )
}

/// A fresh root CRL whose cRLNumber, its only one, is marked critical, which
/// RFC 5280 section 5.2.3 forbids (CRL-052), issued at `this_update`, next
/// updated at `next_update` and listing `revoked`.
fn crl_with_critical_crl_number(
    this_update: u64,
    next_update: Option<u64>,
    revoked: Option<Vec<crate::x509_model::RevokedCert>>,
) -> Vec<u8> {
    let mut crl = <CertificateList as ::der::Decode>::from_der(&crl_full(
        "CN=rssig test root",
        &identity().root_key,
        this_update,
        next_update,
        None,
        vec![],
        revoked,
    ))
    .unwrap();
    crate::trust::mark_crl_number_critical(&mut crl.tbs_cert_list);
    signed(crl.tbs_cert_list, &identity().root_key)
}

/// A fresh root CRL (CRL-063) whose only extension is an
/// authorityKeyIdentifier naming the root's key `root_ski`: it has no
/// cRLNumber, which RFC 5280 section 5.2.3 requires every CRL issuer to
/// include. It is issued at `this_update` and lists `revoked`.
fn crl_without_crl_number(
    root_ski: &[u8],
    this_update: u64,
    revoked: Option<Vec<crate::x509_model::RevokedCert>>,
) -> Vec<u8> {
    let mut crl = <CertificateList as ::der::Decode>::from_der(&crl_full(
        "CN=rssig test root",
        &identity().root_key,
        this_update,
        Some(NOW + 1000),
        Some(aki_value(root_ski)),
        vec![],
        revoked,
    ))
    .unwrap();
    let extensions = crl.tbs_cert_list.crl_extensions.as_mut().unwrap();
    let crl_number = ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.20");
    extensions.retain(|extension| extension.extn_id != crl_number);
    assert_eq!(extensions.len(), 1);
    signed(crl.tbs_cert_list, &identity().root_key)
}

/// A fresh root CRL revoking an unrelated serial through an entry that carries
/// an unknown critical extension.
fn crl_with_entry_extension() -> Vec<u8> {
    let entry = crate::x509_model::RevokedCert {
        serial_number: crate::x509_model::tests::listed(SerialNumber::from(999u32)),
        revocation_date: tm(NOW - 50),
        crl_entry_extensions: Some(vec![crate::x509_model::Extension {
            extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("1.2.3.4").into(),
            critical: true,
            extn_value: ::der::asn1::OctetString::new([5, 0]).unwrap(),
        }]),
    };
    crl_full(
        "CN=rssig test root",
        &identity().root_key,
        NOW - 100,
        Some(NOW + 1000),
        None,
        vec![],
        Some(vec![entry]),
    )
}

/// A non-critical extension of `oid`.
fn extension_of(oid: &str, critical: bool, value: &[u8]) -> crate::x509_model::Extension {
    crate::x509_model::Extension {
        extn_id: ::der::asn1::ObjectIdentifier::new_unwrap(oid).into(),
        critical,
        extn_value: ::der::asn1::OctetString::new(value).unwrap(),
    }
}

/// An unfamiliar non-critical extension (CRL-060).
fn unknown_extension() -> crate::x509_model::Extension {
    extension_of("1.2.3.4", false, &[5, 0])
}

/// A fresh root CRL (CRL-060) whose authorityKeyIdentifier names the root's
/// key `root_ski`, with the extensions `extra` after its cRLNumber, and one
/// entry for an unrelated serial (999) whose extensions are `entry`.
fn crl_with_extensions(
    root_ski: &[u8],
    extra: &[crate::x509_model::Extension],
    entry: &[crate::x509_model::Extension],
) -> Vec<u8> {
    crl_full(
        "CN=rssig test root",
        &identity().root_key,
        NOW - 100,
        Some(NOW + 1000),
        Some(aki_value(root_ski)),
        extra.to_vec(),
        Some(vec![crate::x509_model::RevokedCert {
            serial_number: crate::x509_model::tests::listed(SerialNumber::from(999u32)),
            revocation_date: tm(NOW - 50),
            crl_entry_extensions: Some(entry.to_vec()),
        }]),
    )
}

/// An entry listing `serial` with reasonCode removeFromCRL (8), non-critical.
fn remove_from_crl(serial: u32) -> crate::x509_model::RevokedCert {
    crate::x509_model::RevokedCert {
        serial_number: crate::x509_model::tests::listed(SerialNumber::from(serial)),
        revocation_date: tm(NOW - 60),
        crl_entry_extensions: Some(vec![crate::x509_model::Extension {
            extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.21").into(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new([0x0a, 1, 8]).unwrap(),
        }]),
    }
}

/// An entry listing `serial` with no extension, revoked when
/// [`remove_from_crl`]'s entry is.
fn listed_without_reason(serial: u32) -> crate::x509_model::RevokedCert {
    crate::x509_model::RevokedCert {
        crl_entry_extensions: None,
        ..remove_from_crl(serial)
    }
}

/// [`listed_without_reason`] with a critical certificateIssuer that names
/// `issuer`.
fn listed_of(serial: u32, issuer: &str) -> crate::x509_model::RevokedCert {
    use x509_cert::ext::pkix::name::{GeneralName, GeneralNames};
    let names: GeneralNames = vec![GeneralName::DirectoryName(
        x509_cert::name::Name::from_str(issuer).unwrap(),
    )];
    crate::x509_model::RevokedCert {
        crl_entry_extensions: Some(vec![extension_of(
            "2.5.29.29",
            true,
            &names.to_der().unwrap(),
        )]),
        ..listed_without_reason(serial)
    }
}

/// A deltaCRLIndicator: BaseCRLNumber 1.
fn delta_indicator() -> crate::x509_model::Extension {
    extension_of("2.5.29.27", true, &[2, 1, 1])
}

/// A current root CRL, newer than good.crl, with `extension` and `entries`.
fn crl_listing(
    extension: crate::x509_model::Extension,
    entries: Vec<crate::x509_model::RevokedCert>,
) -> Vec<u8> {
    crl_full(
        "CN=rssig test root",
        &identity().root_key,
        NOW - 50,
        Some(NOW + 1000),
        None,
        vec![extension],
        Some(entries),
    )
}

/// An entry listing `serial` with reasonCode keyCompromise (1), non-critical,
/// revoked ten seconds before [`remove_from_crl`]'s entry.
fn key_compromise(serial: u32) -> crate::x509_model::RevokedCert {
    crate::x509_model::RevokedCert {
        serial_number: crate::x509_model::tests::listed(SerialNumber::from(serial)),
        revocation_date: tm(NOW - 70),
        crl_entry_extensions: Some(vec![crate::x509_model::Extension {
            extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.21").into(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new([0x0a, 1, 1]).unwrap(),
        }]),
    }
}

/// A non-critical extension of an arbitrary private OID that carries `len`
/// bytes: it makes a CRL larger without changing what the CRL says. The CRL
/// reader ignores an extension it does not know when it is not critical
/// (CRL-056).
pub(super) fn padding_extension(len: usize) -> crate::x509_model::Extension {
    crate::x509_model::Extension {
        extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.58").into(),
        critical: false,
        extn_value: ::der::asn1::OctetString::new(vec![0x5a; len]).unwrap(),
    }
}

/// `crl` with NULL parameters on its signature algorithm, inner and outer
/// (the identifier the adapter matches whole and rejects), the signature
/// itself unchanged.
fn with_null_algorithm_parameters(crl: &[u8]) -> Vec<u8> {
    use ::der::{Decode, Encode};
    let mut crl = CertificateList::from_der(crl).unwrap();
    let null = ::der::Any::from_der(&[0x05, 0x00]).unwrap();
    crl.signature_algorithm.parameters = Some(null.clone());
    crl.tbs_cert_list.signature.parameters = Some(null);
    crl.to_der().unwrap()
}

/// A root CRL, valid until `next_update`, that revokes the test publisher and
/// is one past each bound on what a failure holds of a CRL (CRL-065) but the
/// entries': an issuer
/// name of 257 octets of DER, equal to the root's under CRL-041 as
/// its extra spaces are ignored; nine extensions, where eight are listed, the
/// second's value of 256 octets and the third's of 257; and an entry with four
/// extensions, where three are listed, the second's value of 32 octets and the
/// third's of 33.
fn crl_past_report_bounds(next_update: u64) -> Vec<u8> {
    let padding = |arc: u32, len: usize| crate::x509_model::Extension {
        extn_id: format!("1.3.6.1.4.1.99999.58.{arc}").parse().unwrap(),
        ..padding_extension(len)
    };
    let mut entry = key_compromise(2);
    entry.crl_entry_extensions.as_mut().unwrap().extend([
        padding(1, 32),
        padding(2, 33),
        padding(3, 1),
    ]);
    crl_full_named(
        common_name(0x0c, &format!("rssig test{}root", " ".repeat(226))),
        &identity().root_key,
        NOW - 50,
        Some(next_update),
        None,
        // Eight beside the cRLNumber `crl_full_named` writes first.
        [256, 257, 1, 1, 1, 1, 1, 1]
            .into_iter()
            .zip(1..)
            .map(|(len, arc)| padding(arc, len))
            .collect(),
        Some(vec![entry]),
    )
}

/// A fresh root CRL that lists serial numbers 2 and 3 sixteen times each, each
/// entry with three extensions a failure names by digest, and has eight
/// extensions a failure holds in full, but for the first at their longest: a
/// value of 256 octets under an OID of 39.
fn crl_listing_two_signers_in_full() -> Vec<u8> {
    let extensions = |count: u8, len: usize| {
        (0..count).map(move |n| {
            let mut oid = [0x7f; 39];
            (oid[0], oid[38]) = (0x77, 0x7f - n);
            crate::x509_model::Extension {
                extn_id: ::der::asn1::ObjectIdentifier::from_bytes(&oid)
                    .unwrap()
                    .into(),
                ..padding_extension(len)
            }
        })
    };
    let entry = |serial| crate::x509_model::RevokedCert {
        crl_entry_extensions: Some(extensions(3, 33).collect()),
        ..listed_without_reason(serial)
    };
    crl_full(
        "CN=rssig test root",
        &identity().root_key,
        NOW - 50,
        Some(NOW + 1000),
        None,
        // Seven beside the cRLNumber `crl_full` writes first.
        extensions(7, 256).collect(),
        Some(
            [2, 3]
                .into_iter()
                .flat_map(|serial| vec![entry(serial); 16])
                .collect(),
        ),
    )
}

pub(super) fn crl_full(
    issuer: &str,
    key: &SigningKey,
    this_update: u64,
    next_update: Option<u64>,
    aki: Option<Vec<u8>>,
    extra: Vec<crate::x509_model::Extension>,
    revoked: Option<Vec<crate::x509_model::RevokedCert>>,
) -> Vec<u8> {
    crl_full_named(
        Name::from_str(issuer).unwrap(),
        key,
        this_update,
        next_update,
        aki,
        extra,
        revoked,
    )
}

/// A name with one commonName whose value has the given string tag
/// (0x0c UTF8String, 0x13 PrintableString): the same text can be encoded
/// either way.
fn common_name(tag: u8, text: &str) -> Name {
    common_name_bytes(tag, text.as_bytes())
}

/// The same with the value's bytes as they are encoded, for a string type
/// whose bytes are not the text's UTF-8 (0x14 TeletexString as Latin-1,
/// 0x1e BMPString as UTF-16BE).
fn common_name_bytes(tag: u8, value: &[u8]) -> Name {
    use ::der::Decode;
    let attribute = seq(&[tlv(6, &[0x55, 4, 3]), tlv(tag, value)]);
    Name::from_der(&seq(&[tlv(0x31, &attribute)])).unwrap()
}

/// `CN=unrelated test root` followed by a serialNumber (2.5.4.5) RDN, a
/// PrintableString the report decodes but has no short name for.
fn unrelated_with_serial_number() -> Name {
    use ::der::Decode;
    let common_name = seq(&[tlv(6, &[0x55, 4, 3]), tlv(0x0c, b"unrelated test root")]);
    let serial_number = seq(&[tlv(6, &[0x55, 4, 5]), tlv(0x13, b"7")]);
    Name::from_der(&seq(&[tlv(0x31, &common_name), tlv(0x31, &serial_number)])).unwrap()
}

/// UTF-16BE, the encoding of a BMPString.
fn bmp(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

/// UCS-4 big-endian, the encoding of a UniversalString.
fn universal(text: &str) -> Vec<u8> {
    text.chars()
        .flat_map(|c| u32::from(c).to_be_bytes())
        .collect()
}

/// A fresh CRL signed by the test root whose issuer is a commonName whose
/// value has identifier octet `tag` and exactly the content octets `value`,
/// for a UniversalString (0x1c) that x509-cert cannot hold: the issuer's
/// bytes replace a placeholder's in the tbsCertList, which is then signed.
fn crl_with_name_value(tag: u8, value: &[u8]) -> Vec<u8> {
    crl_with_name_value_until(tag, value, Some(NOW + 1000))
}

/// [`crl_with_name_value`] with the CRL's nextUpdate as given.
fn crl_with_name_value_until(tag: u8, value: &[u8], next_update: Option<u64>) -> Vec<u8> {
    use ::der::{Decode, Encode};
    let key = &identity().root_key;
    let placeholder = CertificateList::from_der(&crl_full_named(
        common_name(0x0c, "rssig test root"),
        key,
        NOW - 100,
        next_update,
        None,
        vec![],
        None,
    ))
    .unwrap();
    let tbs = placeholder.tbs_cert_list.to_der().unwrap();
    let old = placeholder.tbs_cert_list.issuer.to_der().unwrap();
    let new = seq(&[tlv(0x31, &seq(&[tlv(6, &[0x55, 4, 3]), tlv(tag, value)]))]);
    // The tbsCertList's header is a tag and a short or long length.
    let header = if tbs[1] < 0x80 {
        2
    } else {
        2 + usize::from(tbs[1] & 0x7f)
    };
    let body = &tbs[header..];
    let at = body.windows(old.len()).position(|w| w == old).unwrap();
    let tbs = tlv(0x30, &[&body[..at], &new, &body[at + old.len()..]].concat());
    let sig: Signature = key.sign(&tbs);
    seq(&[
        tbs,
        placeholder.signature_algorithm.to_der().unwrap(),
        BitString::from_bytes(sig.to_der().as_bytes())
            .unwrap()
            .to_der()
            .unwrap(),
    ])
}

pub(super) fn crl_full_named(
    issuer: Name,
    key: &SigningKey,
    this_update: u64,
    next_update: Option<u64>,
    aki: Option<Vec<u8>>,
    extra: Vec<crate::x509_model::Extension>,
    revoked: Option<Vec<crate::x509_model::RevokedCert>>,
) -> Vec<u8> {
    let tbs = TbsCertList {
        version: Version::V2,
        signature: identity().root.signature_algorithm.clone(),
        issuer,
        this_update: tm(this_update),
        next_update: next_update.map(tm),
        revoked_certificates: revoked,
        crl_extensions: Some(
            aki.map(|value| crate::x509_model::Extension {
                extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.35").into(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(value).unwrap(),
            })
            .into_iter()
            .chain([crate::x509_model::Extension {
                extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.20").into(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new([2, 1, 1]).unwrap(),
            }])
            .chain(extra)
            .collect(),
        ),
    };
    signed(tbs, key)
}

/// The CRL of `tbs`, signed by `key` under the tbsCertList's algorithm.
fn signed(tbs: TbsCertList, key: &SigningKey) -> Vec<u8> {
    let sig: Signature = key.sign(&tbs.to_der().unwrap());
    CertificateList {
        signature_algorithm: tbs.signature.clone(),
        tbs_cert_list: tbs,
        signature: BitString::from_bytes(sig.to_der().as_bytes()).unwrap(),
    }
    .to_der()
    .unwrap()
}

fn aki_value(id: &[u8]) -> Vec<u8> {
    x509_cert::ext::pkix::AuthorityKeyIdentifier {
        key_identifier: Some(::der::asn1::OctetString::new(id).unwrap()),
        authority_cert_issuer: None,
        authority_cert_serial_number: None,
    }
    .to_der()
    .unwrap()
}

/// CRL-005: authorityKeyIdentifier values with a field out of order or
/// repeated, by the tags in the order they stand: `[0]` keyIdentifier (the test
/// root's, but another key's where it repeats), `[1]` authorityCertIssuer (the
/// test root's name, but another where it repeats) and `[2]`
/// authorityCertSerialNumber (the test root's, 1, but 2 where it repeats).
fn misordered_akis() -> [(&'static str, Vec<u8>); 6] {
    let issuer = |name: &str| {
        let name = Name::from_str(name).unwrap().to_der().unwrap();
        tlv(0xa1, &tlv(0xa4, &name))
    };
    let key = tlv(0x80, &ski(&identity().root));
    let other_key = tlv(0x80, &[0xaa; 20]);
    let root = issuer("CN=rssig test root");
    let other_issuer = issuer("CN=unrelated test root");
    let serial = tlv(0x82, &[1]);
    let other_serial = tlv(0x82, &[2]);
    [
        ("1-0-2", seq(&[root.clone(), key.clone(), serial.clone()])),
        ("1-0", seq(&[root.clone(), key.clone()])),
        ("0-0", seq(&[key.clone(), other_key])),
        ("1-1-2", seq(&[root.clone(), other_issuer, serial.clone()])),
        ("1-2-0", seq(&[root.clone(), serial.clone(), key.clone()])),
        ("0-1-2-2", seq(&[key, root, serial, other_serial])),
    ]
}

/// A fresh CRL the test root signed, with this authorityKeyIdentifier value.
fn root_crl_with_aki(
    aki: Vec<u8>,
    revoked: Option<Vec<crate::x509_model::RevokedCert>>,
) -> Vec<u8> {
    crl_full(
        "CN=rssig test root",
        &identity().root_key,
        NOW - 100,
        Some(NOW + 1000),
        Some(aki),
        vec![],
        revoked,
    )
}

/// IDP whose distributionPoint fullName is one URI.
pub(super) fn idp_named_point(uri: &str) -> Vec<u8> {
    seq(&[single_uri_point(uri)])
}

/// AuthorityKeyIdentifier `[1]` authorityCertIssuer (directoryName) and
/// `[2]` authorityCertSerialNumber, without `[0]` keyIdentifier.
fn aki_issuer_serial() -> Vec<u8> {
    aki_issuer_serial_for("CN=rssig test root", 1)
}

/// The same for the named issuer and serial.
fn aki_issuer_serial_for(issuer: &str, serial: u8) -> Vec<u8> {
    let name = Name::from_str(issuer).unwrap().to_der().unwrap();
    seq(&[tlv(0xa1, &tlv(0xa4, &name)), tlv(0x82, &[serial])])
}

/// The test root re-issued with the same key and name but another
/// subjectKeyIdentifier (all 0xbb): to webpki the same trust anchor.
fn root_with_other_ski() -> Certificate {
    use ::der::asn1::OctetString;
    let id = identity();
    let mut cert = id.root.clone();
    let extension = cert
        .tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .iter_mut()
        .find(|e| e.extn_id == SKI_OID)
        .unwrap();
    extension.extn_value = OctetString::new(tlv(4, &[0xbb; 20])).unwrap();
    let signature: p256::ecdsa::Signature =
        id.root_key.sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = ::der::asn1::BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    cert
}

/// The test root re-issued with the same key and name and no
/// subjectKeyIdentifier, or with one that does not parse: to webpki the same
/// trust anchor, but its key cannot be named.
fn root_with_ski(extension_value: Option<Vec<u8>>) -> Certificate {
    use ::der::asn1::OctetString;
    let id = identity();
    let mut cert = id.root.clone();
    let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
    match extension_value {
        None => extensions.retain(|e| e.extn_id != SKI_OID),
        Some(value) => {
            extensions
                .iter_mut()
                .find(|e| e.extn_id == SKI_OID)
                .unwrap()
                .extn_value = OctetString::new(value).unwrap();
        }
    }
    let signature: p256::ecdsa::Signature =
        id.root_key.sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = ::der::asn1::BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    cert
}

fn ski(cert: &Certificate) -> Vec<u8> {
    use ::der::Decode;
    let ext = cert
        .tbs_certificate
        .extensions
        .as_ref()
        .unwrap()
        .iter()
        .find(|e| e.extn_id == SKI_OID)
        .unwrap();
    x509_cert::ext::pkix::SubjectKeyIdentifier::from_der(ext.extn_value.as_bytes())
        .unwrap()
        .0
        .as_bytes()
        .to_vec()
}

pub(super) fn crls() -> Vec<(&'static str, Vec<u8>)> {
    let root = "CN=rssig test root";
    let other = "CN=unrelated test root";
    let other_key = SigningKey::from_bytes((&[13u8; 32]).into()).unwrap();
    let root_key = &identity().root_key;
    let root_ski = ski(&identity().root);
    vec![
        // CRL-T004: a fresh, valid root CRL whose issuer is the root's name with
        // the commonName as a PrintableString, not the UTF8String the root
        // uses: the same name by CRL-041's comparison.
        (
            "crl-root-issuer-printable.crl",
            crl_full_named(
                common_name(0x13, "rssig test root"),
                root_key,
                NOW - 100,
                Some(NOW + 1000),
                None,
                vec![],
                None,
            ),
        ),
        // PATH-T006: the root's name with the commonName as a UniversalString
        // (UCS-4), which RFC 5280 section 7.1 makes optional.
        (
            "crl-root-issuer-universal.crl",
            crl_with_name_value(0x1c, &universal("rssig test root")),
        ),
        // PATH-034: without a nextUpdate, whose reading re-encodes the CRL to
        // compare it with its bytes (CRL-056), so it needs the UniversalString
        // written back as it was read.
        (
            "crl-root-issuer-universal-no-next-update.crl",
            crl_with_name_value_until(0x1c, &universal("rssig test root"), None),
        ),
        // PATH-034: one letter changed: not the root's name, so no CRL applies.
        (
            "crl-root-issuer-universal-other-text.crl",
            crl_with_name_value(0x1c, &universal("rssig test roof")),
        ),
        // PATH-034: a value of 59 octets, no whole number of characters, and
        // one holding a surrogate, which is no Unicode scalar value: each
        // refuses the whole CRL, as OpenSSL refuses the name.
        (
            "crl-root-issuer-universal-length.crl",
            crl_with_name_value(0x1c, &universal("rssig test root")[1..]),
        ),
        (
            "crl-root-issuer-universal-scalar.crl",
            crl_with_name_value(0x1c, &[0, 0, 0xd8, 0]),
        ),
        // PATH-034: the tag the reader holds a UniversalString under
        // (PRIVATE 28) is refused where it is written, so it names no
        // UniversalString.
        (
            "crl-root-issuer-private-28.crl",
            crl_with_name_value(0xdc, &universal("rssig test root")),
        ),
        // CRL-041: the root's name with the commonName as a BMPString and as a
        // TeletexString (Latin-1), the other DirectoryString types: the same
        // name, read as OpenSSL and Bouncy Castle read them.
        (
            "crl-root-issuer-bmp.crl",
            crl_full_named(
                common_name_bytes(0x1e, &bmp("rssig test root")),
                root_key,
                NOW - 100,
                Some(NOW + 1000),
                None,
                vec![],
                None,
            ),
        ),
        (
            "crl-root-issuer-teletex.crl",
            crl_full_named(
                common_name_bytes(0x14, b"RSSIG Test Root"),
                root_key,
                NOW - 100,
                Some(NOW + 1000),
                None,
                vec![],
                None,
            ),
        ),
        // PATH-051: the same with a VisibleString, which OpenSSL reads in no
        // name.
        (
            "crl-root-issuer-visible.crl",
            crl_full_named(
                common_name_bytes(0x1a, b"rssig  Test Root"),
                root_key,
                NOW - 100,
                Some(NOW + 1000),
                None,
                vec![],
                None,
            ),
        ),
        // CRL-041: the same BMPString spelling with one letter changed, signed
        // by the root: not the root's name, so no CRL applies.
        (
            "crl-root-issuer-bmp-other-text.crl",
            crl_full_named(
                common_name_bytes(0x1e, &bmp("rssig test roof")),
                root_key,
                NOW - 100,
                Some(NOW + 1000),
                None,
                vec![],
                None,
            ),
        ),
        // CRL-T004: a fresh, valid root CRL whose issuer is the root's name
        // in another ASCII case with extra white space, which CRL-041's
        // comparison folds.
        (
            "crl-root-issuer-case-space.crl",
            crl_full_named(
                common_name(0x0c, "  RSSIG   Test  Root "),
                root_key,
                NOW - 100,
                Some(NOW + 1000),
                None,
                vec![],
                None,
            ),
        ),
        // CRL-T004: a fresh CRL under the root's name in another case, signed by
        // another key and naming no key: a CRL of another CA whose name is
        // equal only under CRL-041's comparison, set aside rather than forged.
        (
            "crl-root-forged-issuer-case.crl",
            crl_full_named(
                common_name(0x0c, "RSSIG TEST ROOT"),
                &other_key,
                NOW - 100,
                Some(NOW + 1000),
                None,
                vec![],
                None,
            ),
        ),
        // CRL-T004: the same, but naming the root's own key: it claims this
        // issuer, so it is forged, not set aside, whatever its spelling.
        (
            "crl-root-forged-issuer-case-naming-root-key.crl",
            crl_full_named(
                common_name(0x0c, "RSSIG TEST ROOT"),
                &other_key,
                NOW - 100,
                Some(NOW + 1000),
                Some(aki_value(&root_ski)),
                vec![],
                None,
            ),
        ),
        // CRL-043, CRL-T127: the same, but naming the root's certificate by
        // its issuer and serial, the issuer spelled with a no-break space
        // (U+00A0), which OpenSSL's comparison keeps apart from the root's
        // issuer: it claims no issuer, so it is set aside, not forged.
        (
            "crl-root-forged-issuer-case-naming-nbsp-root-cert.crl",
            crl_full_named(
                common_name(0x0c, "RSSIG TEST ROOT"),
                &other_key,
                NOW - 100,
                Some(NOW + 1000),
                Some(aki_issuer_serial_for("CN=rssig test\u{a0}root", 1)),
                vec![],
                None,
            ),
        ),
        // CRL-T004: a fresh CRL signed by another key whose authorityKeyIdentifier
        // names the root's issuer and a serial the root does not have.
        (
            "crl-root-forged-aki-other-serial.crl",
            crl_with_aki(
                root,
                &other_key,
                NOW - 100,
                Some(NOW + 1000),
                Some(aki_issuer_serial_for("CN=rssig test root", 2)),
            ),
        ),
        // CRL-T004: signed by the root, with the same wrong serial: the signature
        // authenticates it.
        (
            "crl-root-signed-aki-other-serial.crl",
            crl_with_aki(
                root,
                root_key,
                NOW - 100,
                Some(NOW + 1000),
                Some(aki_issuer_serial_for("CN=rssig test root", 2)),
            ),
        ),
        // CRL-T004: signed by another key, naming another issuer and the root's
        // serial.
        (
            "crl-root-forged-aki-other-issuer.crl",
            crl_with_aki(
                root,
                &other_key,
                NOW - 100,
                Some(NOW + 1000),
                Some(aki_issuer_serial_for("CN=unrelated test root", 1)),
            ),
        ),
        // The root's name, a fresh period, signed by another key, naming the
        // subjectKeyIdentifier of `crl-root-other-ski.der`: forged when that
        // root is configured (it is the same anchor), another issuer's CRL
        // otherwise.
        (
            "crl-root-forged-other-ski.crl",
            crl_with_aki(
                root,
                &other_key,
                NOW - 100,
                Some(NOW + 1000),
                Some(aki_value(&[0xbb; 20])),
            ),
        ),
        // The root's name, but signed by another key that its authorityKeyIdentifier
        // names: a CRL of a rolled-over issuer, not of the chain's root.
        (
            "crl-root-name-other-aki-expired.crl",
            crl_with_aki(
                root,
                &other_key,
                NOW - 200,
                Some(NOW - 1),
                Some(aki_value(&[0xaa; 20])),
            ),
        ),
        // Signed by the root's own key, but with a mismatched authorityKeyIdentifier:
        // a valid signature from a chain issuer is never excluded.
        (
            "crl-root-signed-other-aki-expired.crl",
            crl_with_aki(
                root,
                root_key,
                NOW - 200,
                Some(NOW - 1),
                Some(aki_value(&[0xaa; 20])),
            ),
        ),
        // Same, but carrying the root's own key identifier.
        (
            "crl-root-aki-expired.crl",
            crl_with_aki(
                root,
                root_key,
                NOW - 200,
                Some(NOW - 1),
                Some(aki_value(&root_ski)),
            ),
        ),
        // An authorityKeyIdentifier that is not a SEQUENCE: fail closed, do not
        // fall back to name-only matching.
        (
            "crl-root-malformed-aki.crl",
            crl_with_aki(
                root,
                root_key,
                NOW - 100,
                Some(NOW + 1000),
                Some(vec![0x30, 0x05, 0x80]),
            ),
        ),
        // The same malformed authorityKeyIdentifier on a fresh root CRL that
        // lists the test signer (serial 2): the root signed it, so the listing
        // counts beside a usable CRL that does not list the signer.
        (
            "crl-root-malformed-aki-revoked.crl",
            crl_full(
                root,
                root_key,
                NOW - 100,
                Some(NOW + 1000),
                Some(vec![0x30, 0x05, 0x80]),
                vec![],
                Some(vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(SerialNumber::from(2u32)),
                    revocation_date: tm(NOW - 50),
                    crl_entry_extensions: None,
                }]),
            ),
        ),
        // An unrelated issuer's CRL is excluded before its extensions are read.
        (
            "crl-unrelated-malformed-aki.crl",
            crl_with_aki(
                other,
                &other_key,
                NOW - 100,
                Some(NOW + 1000),
                Some(vec![0x30, 0x05, 0x80]),
            ),
        ),
        // Unsupported CRL features from the chain's issuer must fail closed.
        (
            "crl-root-unknown-critical-extension.crl",
            crl_with_extension("1.2.3.4", true, &[5, 0]),
        ),
        // A critical cRLNumber: an unhandled critical extension (CRL-052).
        (
            "crl-root-critical-crl-number.crl",
            crl_with_critical_crl_number(NOW - 100, Some(NOW + 1000), None),
        ),
        // The same, older than good.crl and listing the test signer (serial
        // 2): a source's newer usable CRL decides (CRL-052, CRL-020).
        (
            "crl-root-critical-crl-number-revoked.crl",
            crl_with_critical_crl_number(
                NOW - 200,
                Some(NOW + 1000),
                Some(vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(SerialNumber::from(2u32)),
                    revocation_date: tm(NOW - 250),
                    crl_entry_extensions: None,
                }]),
            ),
        ),
        // The same without nextUpdate: CRL-052 alone makes it unusable (a
        // missing nextUpdate is no defect, CRL-002), so its listing does not
        // revoke alone (CRL-016).
        (
            "crl-root-critical-crl-number-no-next-update-revoked.crl",
            crl_with_critical_crl_number(
                NOW - 200,
                None,
                Some(vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(SerialNumber::from(2u32)),
                    revocation_date: tm(NOW - 250),
                    crl_entry_extensions: None,
                }]),
            ),
        ),
        // CRL-063: a fresh root CRL without cRLNumber, its only extension an
        // authorityKeyIdentifier naming the root: usable, so alone it clears
        // the test signer.
        (
            "crl-root-no-crl-number.crl",
            crl_without_crl_number(&root_ski, NOW - 100, None),
        ),
        // The same issued 50 seconds later, newer than revoked.crl: as the
        // newest usable CRL it clears that CRL's listing of the test signer.
        (
            "crl-root-no-crl-number-newer.crl",
            crl_without_crl_number(&root_ski, NOW - 50, None),
        ),
        // The same listing the test signer (serial 2): alone it revokes.
        (
            "crl-root-no-crl-number-revoked.crl",
            crl_without_crl_number(
                &root_ski,
                NOW - 100,
                Some(vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(SerialNumber::from(2u32)),
                    revocation_date: tm(NOW - 150),
                    crl_entry_extensions: None,
                }]),
            ),
        ),
        // The same unknown extension, non-critical: ignorable, so accepted.
        (
            "crl-root-unknown-noncritical-extension.crl",
            crl_with_extension("1.2.3.4", false, &[5, 0]),
        ),
        // CRL-060: a fresh root CRL whose every extension, in the CRL and in
        // its one entry (serial 999, not the test signer), occurs once: an
        // authorityKeyIdentifier naming the root, the cRLNumber and an
        // unfamiliar non-critical extension. The four below differ from it
        // only in that one extension of the CRL or of its entry occurs twice.
        (
            "crl-root-extensions-once.crl",
            crl_with_extensions(&root_ski, &[unknown_extension()], &[unknown_extension()]),
        ),
        (
            "crl-root-repeated-crl-number.crl",
            crl_with_extensions(
                &root_ski,
                &[
                    unknown_extension(),
                    extension_of("2.5.29.20", false, &[2, 1, 2]),
                ],
                &[unknown_extension()],
            ),
        ),
        (
            "crl-root-repeated-aki.crl",
            crl_with_extensions(
                &root_ski,
                &[
                    unknown_extension(),
                    extension_of("2.5.29.35", false, &aki_value(&[0xaa; 20])),
                ],
                &[unknown_extension()],
            ),
        ),
        (
            "crl-root-repeated-extension.crl",
            crl_with_extensions(
                &root_ski,
                &[unknown_extension(), unknown_extension()],
                &[unknown_extension()],
            ),
        ),
        // The same repeated cRLNumber on a CRL that lists the test signer
        // (serial 2): older than good.crl, so a newer usable CRL clears it
        // (CRL-016) and a source's replaces it (CRL-060, CRL-020); and newer,
        // so its listing counts beside good.crl.
        (
            "crl-root-repeated-crl-number-revoked.crl",
            crl_full(
                "CN=rssig test root",
                &identity().root_key,
                NOW - 200,
                Some(NOW + 1000),
                None,
                vec![extension_of("2.5.29.20", false, &[2, 1, 2])],
                Some(vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(SerialNumber::from(2u32)),
                    revocation_date: tm(NOW - 250),
                    crl_entry_extensions: None,
                }]),
            ),
        ),
        (
            "crl-root-repeated-crl-number-revoked-newer.crl",
            crl_full(
                "CN=rssig test root",
                &identity().root_key,
                NOW - 50,
                Some(NOW + 1000),
                None,
                vec![extension_of("2.5.29.20", false, &[2, 1, 2])],
                Some(vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(SerialNumber::from(2u32)),
                    revocation_date: tm(NOW - 60),
                    crl_entry_extensions: None,
                }]),
            ),
        ),
        (
            "crl-root-entry-repeated-extension.crl",
            crl_with_extensions(
                &root_ski,
                &[unknown_extension()],
                &[unknown_extension(), unknown_extension()],
            ),
        ),
        // webpki reads entries lazily; this must still fail closed as invalid_crl.
        (
            "crl-root-entry-critical-extension.crl",
            crl_with_entry_extension(),
        ),
        // deltaCRLIndicator: BaseCRLNumber 1.
        (
            "crl-root-delta.crl",
            crl_with_extension("2.5.29.27", true, &[2, 1, 1]),
        ),
        // Expired as well: the unsupported feature is reported, not freshness.
        (
            "crl-root-delta-expired.crl",
            crl_full(
                root,
                root_key,
                NOW - 200,
                Some(NOW - 1),
                None,
                vec![crate::x509_model::Extension {
                    extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.27").into(),
                    critical: true,
                    extn_value: ::der::asn1::OctetString::new([2, 1, 1]).unwrap(),
                }],
                None,
            ),
        ),
        // ALG-T008: an extension id const-oid holds but prints wrongly. `55 1d
        // 80 1c` writes the issuingDistributionPoint's arc 28 with a padding
        // 0x80 octet (not DER, X.690 8.19.2), which const-oid prints as
        // 2.5.29.28, the scope of crl-root-idp-user-certs.crl here: refused.
        // `55 1d 90 80 80 80 0e` is a valid DER OID, 2.5.29.4294967310, whose
        // arc const-oid cuts to 32 bits and prints as 2.5.29.14: read as
        // written, so this CRL, otherwise good, is the one of good.crl.
        (
            "crl-root-extension-oid-padded.crl",
            crl_with_extension_octets(&[0x55, 0x1d, 0x80, 0x1c], true, &[0x30, 3, 0x81, 1, 0xff]),
        ),
        (
            "crl-root-extension-oid-wide-arc.crl",
            crl_with_extension_octets(&[0x55, 0x1d, 0x90, 0x80, 0x80, 0x80, 0x0e], false, &[5, 0]),
        ),
        // issuingDistributionPoint with indirectCRL TRUE.
        (
            "crl-root-indirect.crl",
            crl_with_extension("2.5.29.28", true, &[0x30, 3, 0x84, 1, 0xff]),
        ),
        // issuingDistributionPoint with only a scope flag and no distribution
        // point, which covers that role (CRL-006).
        (
            "crl-root-idp-user-certs.crl",
            crl_with_extension("2.5.29.28", true, &[0x30, 3, 0x81, 1, 0xff]),
        ),
        (
            "crl-root-idp-ca-certs.crl",
            crl_with_extension("2.5.29.28", true, &[0x30, 3, 0x82, 1, 0xff]),
        ),
        // Both flags TRUE: no certificate has both roles.
        (
            "crl-root-idp-both-roles.crl",
            crl_with_extension("2.5.29.28", true, &[0x30, 6, 0x81, 1, 0xff, 0x82, 1, 0xff]),
        ),
        // CRL-T153: crl-root-remove-from-crl.crl with the user-certificate
        // scope, which releases the signer as that one does.
        (
            "crl-root-idp-user-certs-remove-from-crl.crl",
            crl_full(
                root,
                root_key,
                NOW - 50,
                Some(NOW + 1000),
                None,
                vec![crate::x509_model::Extension {
                    extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.28").into(),
                    critical: true,
                    extn_value: ::der::asn1::OctetString::new([0x30, 3, 0x81, 1, 0xff]).unwrap(),
                }],
                Some(vec![remove_from_crl(2)]),
            ),
        ),
        // The user-certificate partition without a distribution point,
        // listing the test signer (serial 2): in scope for an end entity in
        // OpenSSL and Bouncy Castle, so its listing counts beside a full CRL.
        (
            "crl-root-idp-user-certs-revoked.crl",
            crl_full(
                "CN=rssig test root",
                &identity().root_key,
                NOW - 100,
                Some(NOW + 1000),
                None,
                vec![crate::x509_model::Extension {
                    extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.28").into(),
                    critical: true,
                    extn_value: ::der::asn1::OctetString::new([0x30, 3, 0x81, 1, 0xff]).unwrap(),
                }],
                Some(vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(SerialNumber::from(2u32)),
                    revocation_date: tm(NOW - 150),
                    crl_entry_extensions: None,
                }]),
            ),
        ),
        // A named distribution point; the test certificates list none, so the
        // CRL may be a partition that does not cover them.
        (
            "crl-root-idp-named-point.crl",
            crl_with_extension(
                "2.5.29.28",
                true,
                &idp_named_point("http://crl.invalid/root.crl"),
            ),
        ),
        // PR #64: the same named point on a CRL without nextUpdate. The scope
        // defect decides, as with nextUpdate: a source's CRL can replace it.
        (
            "crl-root-idp-named-point-no-next-update.crl",
            crl_full(
                root,
                root_key,
                NOW - 100,
                None,
                None,
                vec![crate::x509_model::Extension {
                    extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.28").into(),
                    critical: true,
                    extn_value: ::der::asn1::OctetString::new(idp_named_point(
                        "http://crl.invalid/root.crl",
                    ))
                    .unwrap(),
                }],
                None,
            ),
        ),
        // AKI with authorityCertIssuer and serial but no keyIdentifier: matched by
        // name only, so the stale CRL fails closed.
        (
            "crl-root-aki-issuer-serial-expired.crl",
            crl_with_aki(
                root,
                root_key,
                NOW - 200,
                Some(NOW - 1),
                Some(aki_issuer_serial()),
            ),
        ),
        (
            "crl-root-no-next-update.crl",
            crl(root, root_key, NOW - 100, None),
        ),
        // CRL-059 (CRL-T103): the same, padded with an extension the reader
        // ignores so that it is larger than good.crl, which has a nextUpdate:
        // the one without nextUpdate decides although a byte order alone
        // would choose good.crl.
        (
            "crl-root-no-next-update-padded.crl",
            crl_full(
                root,
                root_key,
                NOW - 100,
                None,
                None,
                vec![padding_extension(64)],
                None,
            ),
        ),
        // CRL-002: shaped like a CA's CRL that never sets nextUpdate (v2, a
        // cRLNumber, an authorityKeyIdentifier naming the root's key, no
        // entries): current, so it clears the certificates it covers.
        (
            "crl-root-no-next-update-aki.crl",
            crl_with_aki(root, root_key, NOW - 100, None, Some(aki_value(&root_ski))),
        ),
        // PR #64: the same, newer than crl-root-no-next-update-revoked.crl:
        // a current, complete CRL that leaves the signer out, so that older
        // listing may be a released hold and does not revoke.
        (
            "crl-root-no-next-update-newer.crl",
            crl(root, root_key, NOW - 10, None),
        ),
        // A root CRL without nextUpdate that lists the test signer and is
        // newer than good.crl: it claims no expiry, so it is current and
        // usable (CRL-002), and its listing revokes, beside good.crl and
        // alone.
        (
            "crl-root-no-next-update-revoked.crl",
            crl_full(
                root,
                root_key,
                NOW - 50,
                None,
                None,
                vec![],
                Some(vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(SerialNumber::from(2u32)),
                    revocation_date: tm(NOW - 60),
                    crl_entry_extensions: None,
                }]),
            ),
        ),
        // An expired root CRL that lists the test signer (serial 2): a listing
        // counts only from a current CRL, so beside a fresh CRL that does not
        // list the signer it is ignored, and alone it is only expired.
        (
            "crl-root-expired-revoked.crl",
            crl_full(
                root,
                root_key,
                NOW - 200,
                Some(NOW - 1),
                None,
                vec![],
                Some(vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(SerialNumber::from(2u32)),
                    revocation_date: tm(NOW - 150),
                    crl_entry_extensions: None,
                }]),
            ),
        ),
        // CRL-059 (CRL-T107): a second CRL that fails at the rank of an
        // existing one, so that the two tie there (that one is
        // `bad-crl-not-yet-valid.crl`, `forged.crl`, and for the unsupported
        // signature algorithm the unlisted CRL below). The larger twins list
        // the test signer, which no failure makes definite, so only the
        // naming tells a pair apart. First, not yet valid (thisUpdate NOW + 1).
        (
            "crl-root-not-yet-valid-revoked.crl",
            crl_full(
                root,
                root_key,
                NOW + 1,
                Some(NOW + 1000),
                None,
                vec![],
                Some(vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(SerialNumber::from(2u32)),
                    revocation_date: tm(NOW - 50),
                    crl_entry_extensions: None,
                }]),
            ),
        ),
        // Current and listing the signer, with its signature's last byte
        // changed.
        ("crl-root-forged-revoked.crl", {
            let mut crl = crl_full(
                root,
                root_key,
                NOW - 100,
                Some(NOW + 1000),
                None,
                vec![],
                Some(vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(SerialNumber::from(2u32)),
                    revocation_date: tm(NOW - 50),
                    crl_entry_extensions: None,
                }]),
            );
            *crl.last_mut().unwrap() ^= 1;
            crl
        }),
        // Signed with an identifier the path builder's adapter rejects (the
        // ECDSA OID with NULL parameters, inner and outer), so that the
        // signature is never checked: unsupported, not forged. Without and
        // with a listing of the signer.
        (
            "crl-root-unsupported-signature-algorithm.crl",
            with_null_algorithm_parameters(&crl_full(
                root,
                root_key,
                NOW - 100,
                Some(NOW + 1000),
                None,
                vec![],
                None,
            )),
        ),
        (
            "crl-root-unsupported-signature-algorithm-revoked.crl",
            with_null_algorithm_parameters(&crl_full(
                root,
                root_key,
                NOW - 100,
                Some(NOW + 1000),
                None,
                vec![],
                Some(vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(SerialNumber::from(2u32)),
                    revocation_date: tm(NOW - 50),
                    crl_entry_extensions: None,
                }]),
            )),
        ),
        // A root CRL still within its validity but older than `good.crl`
        // (thisUpdate NOW - 200 against NOW - 100), listing the test signer:
        // superseded, so its listing does not count beside the newer CRL.
        (
            "crl-root-superseded-revoked.crl",
            crl_full(
                root,
                root_key,
                NOW - 200,
                Some(NOW + 1000),
                None,
                vec![],
                Some(vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(SerialNumber::from(2u32)),
                    revocation_date: tm(NOW - 150),
                    crl_entry_extensions: None,
                }]),
            ),
        ),
        // CRL-T078: a usable root CRL, newer than good.crl and revoked.crl,
        // whose one entry lists the test signer (serial 2) with reasonCode
        // removeFromCRL (8). Alone it releases the signer; beside another
        // usable CRL its listing still counts (CRL-T022).
        (
            "crl-root-remove-from-crl.crl",
            crl_full(
                root,
                root_key,
                NOW - 50,
                Some(NOW + 1000),
                None,
                vec![],
                Some(vec![remove_from_crl(2)]),
            ),
        ),
        // The same with the reasonCode marked critical: OpenSSL fails a CRL
        // with a critical entry extension, so it does not release.
        (
            "crl-root-remove-from-crl-critical.crl",
            crl_full(
                root,
                root_key,
                NOW - 50,
                Some(NOW + 1000),
                None,
                vec![],
                Some(vec![crate::x509_model::RevokedCert {
                    crl_entry_extensions: Some(vec![crate::x509_model::Extension {
                        extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.21").into(),
                        critical: true,
                        extn_value: ::der::asn1::OctetString::new([0x0a, 1, 8]).unwrap(),
                    }]),
                    ..remove_from_crl(2)
                }]),
            ),
        ),
        // The same listing beside serial 3's entry, whose invalidityDate is
        // critical: OpenSSL fails a CRL with any critical entry extension,
        // so the signer is not released.
        (
            "crl-root-remove-from-crl-beside-critical-entry.crl",
            crl_full(
                root,
                root_key,
                NOW - 50,
                Some(NOW + 1000),
                None,
                vec![],
                Some(vec![
                    remove_from_crl(2),
                    crate::x509_model::RevokedCert {
                        serial_number: crate::x509_model::tests::listed(SerialNumber::from(3u32)),
                        revocation_date: tm(NOW - 60),
                        crl_entry_extensions: Some(vec![crate::x509_model::Extension {
                            extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.24").into(),
                            critical: true,
                            extn_value: ::der::asn1::OctetString::new(
                                ::der::Encode::to_der(
                                    &::der::asn1::GeneralizedTime::from_unix_duration(
                                        core::time::Duration::from_secs(NOW - 70),
                                    )
                                    .unwrap(),
                                )
                                .unwrap(),
                            )
                            .unwrap(),
                        }]),
                    },
                ]),
            ),
        ),
        // CRL-016: the same entry in a delta CRL (BaseCRLNumber 1), which
        // revokes nothing beside good.crl, and with its reasonCode critical,
        // which revokes there.
        (
            "crl-root-delta-remove-from-crl.crl",
            crl_listing(delta_indicator(), vec![remove_from_crl(2)]),
        ),
        // The same for serial 0x386, the signer of time-expired-timestamped.exe.
        (
            "crl-root-delta-remove-from-crl-timestamped-signer.crl",
            crl_listing(delta_indicator(), vec![remove_from_crl(0x386)]),
        ),
        (
            "crl-root-delta-remove-from-crl-critical.crl",
            crl_listing(
                delta_indicator(),
                vec![crate::x509_model::RevokedCert {
                    crl_entry_extensions: Some(vec![extension_of(
                        "2.5.29.21",
                        true,
                        &[0x0a, 1, 8],
                    )]),
                    ..remove_from_crl(2)
                }],
            ),
        ),
        // CRL-016: an indirect CRL whose entry of serial 2 is another CA's, as
        // the entry before it names that CA (RFC 5280, section 5.3.3), and one
        // whose entry of serial 2 names the root again.
        (
            "crl-root-indirect-signer-entry-of-another-ca.crl",
            crl_listing(
                extension_of("2.5.29.28", true, &[0x30, 3, 0x84, 1, 0xff]),
                vec![listed_of(9, "CN=rssig other CA"), listed_without_reason(2)],
            ),
        ),
        (
            "crl-root-indirect-entry-of-its-own-ca.crl",
            crl_listing(
                extension_of("2.5.29.28", true, &[0x30, 3, 0x84, 1, 0xff]),
                vec![listed_of(9, "CN=rssig other CA"), listed_of(2, root)],
            ),
        ),
        // The removeFromCRL listing in a CRL without nextUpdate: the CRL is
        // usable (CRL-002), so alone it releases the signer (CRL-016).
        (
            "crl-root-no-next-update-remove-from-crl.crl",
            crl_full(
                root,
                root_key,
                NOW - 50,
                None,
                None,
                vec![],
                Some(vec![remove_from_crl(2)]),
            ),
        ),
        // The same with the reasonCode critical: not released, so it revokes.
        (
            "crl-root-no-next-update-remove-from-crl-critical.crl",
            crl_full(
                root,
                root_key,
                NOW - 50,
                None,
                None,
                vec![],
                Some(vec![crate::x509_model::RevokedCert {
                    crl_entry_extensions: Some(vec![crate::x509_model::Extension {
                        extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.21").into(),
                        critical: true,
                        extn_value: ::der::asn1::OctetString::new([0x0a, 1, 8]).unwrap(),
                    }]),
                    ..remove_from_crl(2)
                }]),
            ),
        ),
        // The same content under the root's name in another ASCII case and
        // spacing, which CRL-041 matches and webpki, comparing exact bytes,
        // does not.
        (
            "crl-root-issuer-case-space-remove-from-crl.crl",
            crl_full_named(
                common_name(0x0c, "  RSSIG   Test  Root "),
                root_key,
                NOW - 50,
                Some(NOW + 1000),
                None,
                vec![],
                Some(vec![remove_from_crl(2)]),
            ),
        ),
        // The same CRL revoking the test signer (serial 2) with no reason,
        // and listing serial 3 with removeFromCRL: an entry for another
        // serial releases nothing.
        (
            "crl-root-remove-from-crl-other-serial-revoked.crl",
            crl_full(
                root,
                root_key,
                NOW - 50,
                Some(NOW + 1000),
                None,
                vec![],
                Some(vec![
                    crate::x509_model::RevokedCert {
                        serial_number: crate::x509_model::tests::listed(SerialNumber::from(2u32)),
                        revocation_date: tm(NOW - 60),
                        crl_entry_extensions: None,
                    },
                    remove_from_crl(3),
                ]),
            ),
        ),
        // CRL-064: a usable root CRL that lists an unrelated serial (999)
        // twice, the two entries alike: the duplicate is no defect, so the
        // CRL clears the test signer (serial 2) and TSA (serial 3), which it
        // leaves out.
        (
            "crl-root-other-serial-listed-twice.crl",
            crl_full(
                root,
                root_key,
                NOW - 50,
                Some(NOW + 1000),
                None,
                vec![],
                Some(vec![listed_without_reason(999), listed_without_reason(999)]),
            ),
        ),
        // The same CRL listing the test signer twice, the two entries
        // alike: alone it revokes definitely.
        (
            "crl-root-signer-listed-twice.crl",
            crl_full(
                root,
                root_key,
                NOW - 50,
                Some(NOW + 1000),
                None,
                vec![],
                Some(vec![listed_without_reason(2), listed_without_reason(2)]),
            ),
        ),
        // CRL-016: the same CRL listing the test signer twice, both entries
        // removeFromCRL: every entry releases, so alone it releases.
        (
            "crl-root-signer-listed-twice-remove-from-crl.crl",
            crl_full(
                root,
                root_key,
                NOW - 50,
                Some(NOW + 1000),
                None,
                vec![],
                Some(vec![remove_from_crl(2), remove_from_crl(2)]),
            ),
        ),
        // CRL-016: the same CRL listing the test signer twice with entries
        // that differ in reason and date: first removeFromCRL, then
        // keyCompromise ten seconds earlier. A second entry that revokes
        // counts, so it revokes, though OpenSSL and Bouncy Castle read the
        // first entry alone and release.
        (
            "crl-root-signer-listed-twice-remove-from-crl-first.crl",
            crl_full(
                root,
                root_key,
                NOW - 50,
                Some(NOW + 1000),
                None,
                vec![],
                Some(vec![remove_from_crl(2), key_compromise(2)]),
            ),
        ),
        // The same two entries in the other order: it revokes too.
        (
            "crl-root-signer-listed-twice-remove-from-crl-last.crl",
            crl_full(
                root,
                root_key,
                NOW - 50,
                Some(NOW + 1000),
                None,
                vec![],
                Some(vec![key_compromise(2), remove_from_crl(2)]),
            ),
        ),
        // CRL-065: a current root CRL that lists the test publisher (serial
        // 2) after 700 other serial numbers. Reported in full it took a
        // failure past the 64 KiB a failure's report may hold; the
        // revocation names the CRL by digest and the one entry.
        (
            "crl-root-signer-listed-among-700.crl",
            crl_full(
                root,
                root_key,
                NOW - 50,
                Some(NOW + 1000),
                None,
                vec![],
                Some((1000..1700).chain([2]).map(listed_without_reason).collect()),
            ),
        ),
        // CRL-065: a current root CRL that lists the test publisher (serial
        // 2) 300 times, among entries for serial numbers below and above it,
        // one of which its octets begin. A failure names the first 16 of the
        // publisher's entries and counts its others; with all of them it
        // passed the 64 KiB a failure's report may hold.
        (
            "crl-root-signer-listed-300-times.crl",
            crl_full(
                root,
                root_key,
                NOW - 50,
                Some(NOW + 1000),
                None,
                vec![],
                Some(
                    [0x10, 0x0200]
                        .into_iter()
                        .chain([2; 300])
                        .chain([1])
                        .map(key_compromise)
                        .collect(),
                ),
            ),
        ),
        // CRL-065: one past each bound on what a failure holds of a CRL but
        // the entries', with a value on each bound of a value beside the one
        // past it: current, and expired.
        (
            "crl-root-past-report-bounds-revoked.crl",
            crl_past_report_bounds(NOW + 1000),
        ),
        (
            "crl-root-past-report-bounds-expired.crl",
            crl_past_report_bounds(NOW - 1),
        ),
        // CRL-065: a current root CRL that revokes the test publisher (serial
        // 2) and the second test signer (serial 3) with most of what a failure
        // can hold of each: a failure of one of them fits the 64 KiB a failure's
        // report may hold, and a file both signed, whose failure holds that
        // part three times, does not.
        (
            "crl-root-two-signers-listed-16-times.crl",
            crl_listing_two_signers_in_full(),
        ),
        // CRL-065: a current CRL of another issuer that lists 1,500 serial
        // numbers. No path reads it; a result names it once.
        (
            "crl-unrelated-1500-entries.crl",
            crl_full(
                other,
                &other_key,
                NOW - 100,
                Some(NOW + 1000),
                None,
                vec![],
                Some((1..=1500).map(listed_without_reason).collect()),
            ),
        ),
        (
            "crl-unrelated-expired.crl",
            crl(other, &other_key, NOW - 200, Some(NOW - 1)),
        ),
        (
            "crl-unrelated-not-yet-valid.crl",
            crl(other, &other_key, NOW + 100, Some(NOW + 1000)),
        ),
        (
            "crl-unrelated-no-next-update.crl",
            crl(other, &other_key, NOW - 100, None),
        ),
        // LIB-T012: an unrelated issuer whose name holds a serialNumber
        // (2.5.4.5), an attribute the report has no short name for, so its
        // `name` is left out of the report.
        (
            "crl-unrelated-issuer-serial-number.crl",
            crl_full_named(
                unrelated_with_serial_number(),
                &other_key,
                NOW - 100,
                Some(NOW + 1000),
                None,
                vec![],
                None,
            ),
        ),
    ]
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_crl_fixtures() {
    regenerate("crl_applicability::write");
}

/// Every CRL applicability fixture.
pub(super) fn write(out: &mut Generated) {
    for (name, bytes) in crls() {
        out.put(name, bytes);
    }
    for (tags, aki) in misordered_akis() {
        out.put(
            format!("crl-root-aki-fields-{tags}.crl"),
            root_crl_with_aki(aki.clone(), None),
        );
        out.put(
            format!("crl-root-aki-fields-{tags}-revoked.crl"),
            root_crl_with_aki(
                aki,
                Some(vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(SerialNumber::from(2u32)),
                    revocation_date: tm(NOW - 50),
                    crl_entry_extensions: None,
                }]),
            ),
        );
    }
    out.put(
        "crl-root-other-ski.der",
        root_with_other_ski().to_der().unwrap(),
    );
    out.put("crl-root-no-ski.der", root_with_ski(None).to_der().unwrap());
    // An empty SEQUENCE where the OCTET STRING key identifier belongs.
    out.put(
        "crl-root-malformed-ski.der",
        root_with_ski(Some(vec![0x30, 0x00])).to_der().unwrap(),
    );
}
