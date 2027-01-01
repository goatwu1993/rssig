//! PATH-033 (ALG-T008): a certificate or CRL is decoded only when every OID in
//! it is a DER OID, at every position x509-cert decodes an OID, and every OID
//! is written from its octets.
use super::*;
use ::der::{Decode, Encode, asn1::ObjectIdentifier};
use x509_cert::crl::CertificateList;

const ROOT: &[u8] = include_bytes!("../../../tests/fixtures/path-root.der");
const ROOT_CRL: &[u8] = include_bytes!("../../../tests/fixtures/path-root.crl");
const ENTRY_EXTENSION_CRL: &[u8] =
    include_bytes!("../../../tests/fixtures/crl-root-entry-critical-extension.crl");

/// The OIDs x509-cert holds and const-oid prints other than as written, with
/// whether rssig reads them: `55 04 80 03`, commonName's arc 3 padded with a
/// 0x80 octet (printed 2.5.4.3), no DER OID, refused; and the valid DER OIDs
/// `2a ff ff ff ff 0f` (1.2.34359738255, printed 1.2.4294967183) and `2a 90 80
/// 80 80 00` (1.2.4294967296, printed 1.2.0), read as written.
fn held() -> [(ObjectIdentifier, Option<&'static str>); 3] {
    [
        (
            ObjectIdentifier::from_bytes(&[0x55, 0x04, 0x80, 0x03]).unwrap(),
            None,
        ),
        (
            ObjectIdentifier::from_bytes(&[0x2a, 0xff, 0xff, 0xff, 0xff, 0x0f]).unwrap(),
            Some("1.2.34359738255"),
        ),
        (
            ObjectIdentifier::from_bytes(&[0x2a, 0x90, 0x80, 0x80, 0x80, 0x00]).unwrap(),
            Some("1.2.4294967296"),
        ),
    ]
}

/// A change of one OID of a decoded `T`, for the position its name says.
type Change<T> = (&'static str, fn(&mut T, ObjectIdentifier));

/// `name` with its first attribute's type `oid`.
fn retype(name: &mut Name, oid: ObjectIdentifier) {
    let rdn = &mut name.0[0];
    let mut attributes: Vec<_> = rdn.0.iter().cloned().collect();
    attributes[0].oid = oid;
    rdn.0 = attributes.try_into().unwrap();
}

/// The certificates of the SignedData `cms` (a ContentInfo), decoded with
/// x509-cert alone, for a file that rssig refuses at them (PATH-033): the
/// fixture generators check what a refused fixture holds by them.
pub(super) fn raw_certificates(cms: &[u8]) -> Vec<Certificate> {
    let content_info = crate::der::one(cms, 0x30).unwrap().children().unwrap();
    let signed_data = crate::der::one(content_info[1].body, 0x30).unwrap();
    let certificates = signed_data
        .children()
        .unwrap()
        .into_iter()
        .find(|field| field.tag == 0xa0)
        .expect("a SignedData with certificates");
    certificates
        .children()
        .unwrap()
        .iter()
        .map(|node| Certificate::from_der(node.full).unwrap())
        .collect()
}

#[test]
fn a_certificate_oid_that_is_no_der_oid_is_refused_and_a_wide_arc_read_exactly_at_every_position() {
    let base = Certificate::from_der(ROOT).unwrap();
    assert!(crate::oid::certificate_from_der(ROOT).is_ok());
    let positions: [Change<Certificate>; 6] = [
        ("tbsCertificate signature", |c, o| {
            c.tbs_certificate.signature.oid = o
        }),
        ("subjectPublicKeyInfo algorithm", |c, o| {
            c.tbs_certificate.subject_public_key_info.algorithm.oid = o
        }),
        ("signatureAlgorithm", |c, o| c.signature_algorithm.oid = o),
        ("issuer attribute", |c, o| {
            retype(&mut c.tbs_certificate.issuer, o)
        }),
        ("subject attribute", |c, o| {
            retype(&mut c.tbs_certificate.subject, o)
        }),
        ("extension id", |c, o| {
            c.tbs_certificate.extensions.as_mut().unwrap()[0].extn_id = o
        }),
    ];
    for (oid, exact) in held() {
        for (position, change) in positions {
            let mut certificate = base.clone();
            change(&mut certificate, oid);
            let der = certificate.to_der().unwrap();
            // x509-cert decodes it: what makes the check the refusal.
            assert!(Certificate::from_der(&der).is_ok(), "{position}");
            match (crate::oid::certificate_from_der(&der), exact) {
                (Err(error), None) => {
                    assert_eq!(error.to_string(), "malformed OID", "{position}");
                }
                // Read, and written from its octets, not as const-oid prints it.
                (Ok(_), Some(dotted)) => assert_eq!(crate::oid::dotted(&oid), dotted),
                (read, exact) => panic!("{position}: {oid:?} read as {read:?}, expected {exact:?}"),
            }
        }
    }
}

#[test]
fn a_crl_oid_that_is_no_der_oid_is_refused_and_a_wide_arc_read_exactly_at_every_position() {
    let base = CertificateList::from_der(ENTRY_EXTENSION_CRL).unwrap();
    assert!(crate::oid::crl_from_der(ENTRY_EXTENSION_CRL).is_ok());
    assert!(crate::oid::crl_from_der(ROOT_CRL).is_ok());
    let positions: [Change<CertificateList>; 5] = [
        ("tbsCertList signature", |c, o| {
            c.tbs_cert_list.signature.oid = o
        }),
        ("signatureAlgorithm", |c, o| c.signature_algorithm.oid = o),
        ("issuer attribute", |c, o| {
            retype(&mut c.tbs_cert_list.issuer, o)
        }),
        ("crl extension id", |c, o| {
            c.tbs_cert_list.crl_extensions.as_mut().unwrap()[0].extn_id = o
        }),
        ("crl entry extension id", |c, o| {
            c.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0]
                .crl_entry_extensions
                .as_mut()
                .unwrap()[0]
                .extn_id = o
        }),
    ];
    for (oid, exact) in held() {
        for (position, change) in positions {
            let mut crl = base.clone();
            change(&mut crl, oid);
            let der = crl.to_der().unwrap();
            assert!(CertificateList::from_der(&der).is_ok(), "{position}");
            match (crate::oid::crl_from_der(&der), exact) {
                (Err(error), None) => {
                    assert_eq!(error.to_string(), "malformed OID", "{position}");
                }
                (Ok(_), Some(dotted)) => assert_eq!(crate::oid::dotted(&oid), dotted),
                (read, exact) => panic!("{position}: {oid:?} read as {read:?}, expected {exact:?}"),
            }
        }
    }
}

/// `der`, one TLV, with every OID of content `old` written as `new`, every
/// length adjusted. A primitive value other than an OID is copied, so an
/// extension's value is never read.
fn rewrite_oid(der: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    fn walk(node: crate::der::Node<'_>, old: &[u8], new: &[u8]) -> Vec<u8> {
        if node.tag == 0x06 && node.body == old {
            tlv(0x06, new)
        } else if node.tag & 0x20 != 0 {
            let children: Vec<u8> = node
                .children()
                .unwrap()
                .into_iter()
                .flat_map(|child| walk(child, old, new))
                .collect();
            tlv(node.tag, &children)
        } else {
            node.full.to_vec()
        }
    }
    walk(crate::der::one(der, 0x30).unwrap(), old, new)
}

/// The valid DER OIDs const-oid refuses (and so x509-cert), by class: the
/// octets, and the name the fixtures and cases give the class.
fn refused_classes() -> [(&'static str, Vec<u8>); 4] {
    let mut long = vec![0x2a];
    long.extend([0x01; 40]);
    [
        // 1.2.3: fewer than three content octets.
        ("short", vec![0x2a, 0x03]),
        // 1.2 and 40 arcs of 1: 41 octets.
        ("long", long),
        // 2.999.1: a first sub-identifier of 120 or more.
        ("root-2", vec![0x88, 0x37, 0x01]),
        // 1.2.34359738369: an arc of six octets.
        (
            "six-octet-arc",
            vec![0x2a, 0x81, 0x80, 0x80, 0x80, 0x80, 0x01],
        ),
    ]
}

/// The OIDs const-oid refuses, and so x509-cert, are refused with the whole
/// certificate or CRL, before and after PATH-033: a verdict, not a report.
/// They are valid DER OIDs (X.690 8.19) that it does not read: the classes of
/// `refused_classes`, at any position, in a certificate or a CRL. PATH-033
/// does not change what they do; ALG-T009 asks whether to read them.
#[test]
fn an_oid_const_oid_refuses_refuses_the_certificate_and_the_crl() {
    // An OID of each position: the signature algorithm (the tbs's and the
    // outer one are one OID here), the subjectPublicKeyInfo's, a name
    // attribute's type and an extension id.
    let certificate_oids: [&[u8]; 4] = [
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
        &[0x55, 0x04, 0x03],
        &[0x55, 0x1d, 0x0e],
    ];
    let crl_oids: [&[u8]; 3] = [
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
        &[0x55, 0x04, 0x03],
        &[0x55, 0x1d, 0x14],
    ];
    for (class, new) in refused_classes() {
        for old in certificate_oids {
            let der = rewrite_oid(ROOT, old, &new);
            assert_ne!(der, ROOT, "{class}: {old:02x?} is not in the certificate");
            assert!(Certificate::from_der(&der).is_err(), "{class}: x509-cert");
            assert!(crate::oid::certificate_from_der(&der).is_err(), "{class}");
        }
        for old in crl_oids {
            let der = rewrite_oid(ROOT_CRL, old, &new);
            assert_ne!(der, ROOT_CRL, "{class}: {old:02x?} is not in the CRL");
            assert!(
                CertificateList::from_der(&der).is_err(),
                "{class}: x509-cert"
            );
            assert!(crate::oid::crl_from_der(&der).is_err(), "{class}");
        }
    }
}

/// ALG-T008 (PATH-033): the same verdict as a file: `good-path-basic.exe` with
/// the commonName type of each embedded certificate written as an OID of each
/// class const-oid refuses, so no certificate of it decodes. Not re-signed:
/// the certificate is refused before its signature is read.
pub(super) fn write(out: &mut Generated) {
    let good = out.read("good-path-basic.exe");
    for (class, new) in refused_classes() {
        out.put(
            format!("bad-cert-oid-{class}.exe"),
            super::noncanonical_certificates::rewrite_certificates(&good, true, |certificate| {
                rewrite_oid(certificate, &[0x55, 0x04, 0x03], &new)
            }),
        );
    }
    // CRL-T111: the padded revoking CRL of the PATH-T001 issuer with its
    // extension id rewritten to `2a 03` (1.2.3), a valid DER OID const-oid
    // refuses: refused when a source returns it, as a padded one is. Not
    // re-signed: the CRL is refused before its signature is read.
    let padded = out.read("crl-issuer-extension-oid-padded-revoked.crl");
    out.put(
        "crl-issuer-extension-oid-short-revoked.crl",
        rewrite_oid(&padded, &[0x55, 0x1d, 0x80, 0x0f], &[0x2a, 0x03]),
    );
}

#[test]
#[ignore = "regenerates the refused-OID certificate fixtures; review binaries and update manifest"]
fn regenerate_certificate_oid_fixtures() {
    super::regenerate("certificate_oids::write");
}

/// An OID that is a DER OID is neither refused nor changed: every certificate
/// and CRL fixture that x509-cert decodes passes, except the ones that exist to
/// carry a padded OID.
#[test]
fn every_fixture_certificate_and_crl_that_decodes_is_read_except_the_padded_ones() {
    let mut checked = 0;
    for entry in std::fs::read_dir(generated_fixtures::fixtures_dir())
        .unwrap()
        .map(Result::unwrap)
    {
        let name = entry.file_name().into_string().unwrap();
        let (is_certificate, is_crl) = (name.ends_with(".der"), name.ends_with(".crl"));
        if !(is_certificate || is_crl) {
            continue;
        }
        let der = std::fs::read(entry.path()).unwrap();
        // A name is written as x509-cert writes it, unless it holds a type
        // const-oid prints wrongly (`good-path-leaf-name-oid-wide-arc.exe` is no
        // `.der`): `name_display` is the string of every name here.
        if is_certificate && let Ok(certificate) = Certificate::from_der(&der) {
            for name in [
                &certificate.tbs_certificate.subject,
                &certificate.tbs_certificate.issuer,
            ] {
                assert_eq!(
                    crate::report::name_display(name),
                    name.to_string(),
                    "{name}"
                );
            }
        }
        let refused = if is_certificate {
            Certificate::from_der(&der).is_ok() && crate::oid::certificate_from_der(&der).is_err()
        } else {
            CertificateList::from_der(&der).is_ok() && crate::oid::crl_from_der(&der).is_err()
        };
        // Only the fixtures of PATH-033, the CRL of PATH-034 whose name value
        // is written under the tag a UniversalString is read under, and the
        // CRL and root of PATH-040 whose names hold a value that is no
        // Unicode text, and those of PATH-051 whose names hold a
        // VisibleString.
        assert_eq!(
            refused,
            name.contains("oid-padded")
                || name.contains("private-28")
                || name.starts_with("crl-name-")
                || name == "root-name-utf8-not-utf8.der"
                || name == "root-name-visible-string.der"
                || name == "crl-root-issuer-visible.crl"
                || name == "crl-issuer-visible-string-revoked.crl",
            "{name}"
        );
        checked += 1;
    }
    assert!(checked > 100, "{checked} fixtures");
}

/// The OIDs a report prints are written from the octets, not from const-oid's
/// reading of them: an arc of 2^32 or more is not cut to 32 bits.
#[test]
fn a_report_writes_an_oid_from_its_octets() {
    let [(_, _), (wide, _), (past, _)] = held();
    assert_eq!(
        crate::oid::dotted(&ObjectIdentifier::new_unwrap("2.5.4.3")),
        "2.5.4.3"
    );
    assert_eq!(wide.to_string(), "1.2.4294967183");
    assert_eq!(crate::oid::dotted(&wide), "1.2.34359738255");
    assert_eq!(past.to_string(), "1.2.0");
    assert_eq!(crate::oid::dotted(&past), "1.2.4294967296");
}

/// The part of `text` before its first test module: a `mod` with a body at a
/// line start that is `tests` or follows a `cfg(test)` attribute. A module
/// declared in another file (`mod tests;`) ends nothing.
fn production_part(text: &str) -> &str {
    let mut offset = 0;
    let mut cfg_test = false;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_end();
        let module_body = trimmed.starts_with("mod ") && trimmed.ends_with(" {");
        if module_body && (cfg_test || trimmed == "mod tests {") {
            return &text[..offset];
        }
        if trimmed.starts_with("#[") {
            cfg_test =
                cfg_test || trimmed.contains("cfg(test)") || trimmed.contains("cfg(all(test");
        } else {
            cfg_test = false;
        }
        offset += line.len();
    }
    text
}

/// A certificate or CRL is decoded in the engine only by
/// `oid::certificate_from_der` and `oid::crl_from_der`, which refuse an OID
/// that x509-cert reads other than as written: a call of x509-cert's own
/// decoder in code that is not a test would read one unchecked.
#[test]
fn a_certificate_or_crl_is_decoded_only_through_the_oid_check() {
    // Each is how x509-cert (through der's `Decode`, or its `pem` feature)
    // reads a certificate or CRL. Split so this source does not match itself.
    let forbidden = [
        concat!("Certificate", "::from_der("),
        concat!("Certificate", "::from_der_partial("),
        concat!("Certificate", "::decode("),
        concat!("Certificate", "::from_pem("),
        concat!("Certificate", "::load_pem_chain("),
        concat!("Certificate", "::try_from("),
        concat!("CertificateList", "::from_der("),
        concat!("CertificateList", "::from_der_partial("),
        concat!("CertificateList", "::from_pem("),
        concat!("CertificateList", "::try_from("),
        // `<CertificateList as Decode>::from_der(`, however the trait is named.
        concat!("Certificate", " as "),
        concat!("CertificateList", " as "),
        concat!("decode::<", "Certificate"),
        concat!("decode::<x509_cert::", "Certificate"),
        // The decoders of `universal_string`, which `oid` calls and checks the
        // OIDs after; called elsewhere they would skip that check.
        // Any use, a call or a function value (`and_then(...)`) or an import.
        concat!("universal_string::decode_", "certificate"),
        concat!("universal_string::decode_", "crl"),
    ];
    let mut scanned = 0;
    for (path, text) in generated_fixtures::rust_sources() {
        let test_file = path.starts_with("tests/")
            || path.starts_with("src/tests")
            || path.ends_with("/tests.rs")
            || path.contains("/tests/")
            || path == "src/oid.rs"
            // The boundary that reads a UniversalString name, which x509-cert
            // cannot, and then decodes (PATH-034); `oid` reads through it.
            || path == "src/universal_string.rs";
        if test_file {
            continue;
        }
        let production = production_part(&text);
        scanned += production.len();
        for call in forbidden {
            // Not the end of a longer name (`DecodedCertificate::decode(`).
            let named = production.match_indices(call).any(|(at, _)| {
                !production[..at]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
            });
            assert!(
                !named,
                "{path} decodes with `{call}`: use crate::oid::certificate_from_der or crl_from_der"
            );
        }
    }
    assert!(
        scanned > 500_000,
        "only {scanned} bytes of production code scanned"
    );
    // A `mod tests;` declaration is not a test module: the code after it counts.
    let lib = production_part("#[cfg(test)]\nmod tests;\nfn after() {}\n");
    assert!(lib.contains("fn after"));
    let split = production_part("fn before() {}\n#[cfg(test)]\nmod unit {\nfn x() {}\n}\n");
    assert_eq!(split, "fn before() {}\n#[cfg(test)]\n");
}

/// A name is decoded and written back only through `universal_string`
/// (PATH-034): x509-cert holds a UniversalString under a placeholder tag, so a
/// name written back by x509-cert alone would carry the placeholder where the
/// file has the UniversalString, and one decoded by it alone would not decode.
/// This finds the spellings below in a run of `cargo test`; a name bound to
/// another variable no scan of the text finds: `make lint-decoders` reads it
/// from the compiled code (`tests/repository/name_decoders.rs`).
#[test]
fn a_name_is_decoded_and_encoded_only_through_the_universal_string_boundary() {
    // Whitespace is left out of the text searched, so a chain that rustfmt
    // has broken over lines is found too.
    let forbidden = [
        concat!("Name", "::from_der("),
        concat!("name::Name", "::from_der("),
        ".issuer.to_der(",
        ".subject.to_der(",
        // A whole certificate or CRL written back by x509-cert alone.
        "crl.to_der(",
        "certificate.to_der(",
        "cert.to_der(",
        "synthetic.to_der(",
    ];
    let mut scanned = 0;
    for (path, text) in generated_fixtures::rust_sources() {
        let test_file = path.starts_with("tests/")
            || path.starts_with("src/tests")
            || path.ends_with("/tests.rs")
            || path.contains("/tests/")
            || path == "src/universal_string.rs";
        if test_file {
            continue;
        }
        let production: String = production_part(&text)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        scanned += production.len();
        for call in forbidden {
            let call: String = call.chars().filter(|c| !c.is_whitespace()).collect();
            let named = production.match_indices(&call).any(|(at, _)| {
                !production[..at]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
            });
            assert!(
                !named,
                "{path} uses `{call}`: use crate::universal_string::name_from_der or name_der"
            );
        }
        // `Encode::to_der(&x.issuer)`, the same call written the other way.
        for (at, _) in production.match_indices("to_der(&") {
            let argument = production[at + "to_der(&".len()..]
                .split(')')
                .next()
                .unwrap_or_default();
            assert!(
                !(argument.ends_with(".issuer") || argument.ends_with(".subject")),
                "{path} encodes `{argument}`: use crate::universal_string::name_der"
            );
        }
    }
    assert!(
        scanned > 400_000,
        "only {scanned} bytes of production code scanned"
    );
}

/// LIMIT-T051: a name, or an extension that holds one, is decoded in the
/// engine only by `universal_string` and by `set_order::extension_value`,
/// `certificate_extension_value`, `extension`, `judge`, `issuing_point` and
/// `authority_key`, which give `der` each RDN in order: another call of x509-cert's decoder in code that is not a test would
/// let `der` sort an RDN by insertion. This finds one that names the type, as
/// `decoded_out_of_order` says, in a run of `cargo test`; one whose type
/// `rustc` infers, or that goes by an alias, and a set built from members, no
/// scan of the text finds: `make lint-decoders` reads those from the compiled
/// code (`tests/repository/name_decoders.rs`).
#[test]
fn a_name_or_its_extension_is_decoded_only_in_order() {
    let mut scanned = 0;
    for (path, text) in generated_fixtures::rust_sources() {
        if path.starts_with("tests/")
            || path.starts_with("src/tests")
            || path.ends_with("/tests.rs")
            || path.contains("/tests/")
            || path == "src/set_order.rs"
            || path == "src/universal_string.rs"
        {
            continue;
        }
        let production = production_part(&text);
        scanned += production.len();
        // A comment may name a decoder, webpki's among them.
        let code = |line: &&str| !line.trim_start().starts_with("//");
        let code: String = production.split_inclusive('\n').filter(code).collect();
        let found = decoded_out_of_order(&code);
        assert!(
            found.is_none(),
            "{path} decodes with `{}`: use crate::set_order or crate::universal_string",
            found.unwrap()
        );
    }
    assert!(scanned > 500_000, "only {scanned} bytes scanned");
    // Each spelling it must find, and those it must not.
    for call in [
        "Name::from_der(raw)",
        "x509_cert::name::Name::decode(reader)",
        "NameConstraints::from_der_partial(value)",
        "as_type::<NameConstraints>(value)",
        "decoded::<x509_cert::ext::pkix::AuthorityKeyIdentifier>(tbs, out)",
        "tbs.get::<CrlDistributionPoints>()",
        "tbs.filter::<IssuerAltName>()",
        "<GeneralName as ::der::Decode>::from_der(value)",
        "value.decode_as::<RelativeDistinguishedName>()",
        "value.map(SubjectAltName::from_der)",
        "SetOfVec::<Any>::from_der(value)",
        "Vec::<GeneralName>::from_der(value)",
        "Vec::<Vec<GeneralName>>::from_der(value)",
        "<Vec<GeneralName> as Decode>::from_der(value)",
        "<Name>::from_der(value)",
        "decoded::<Vec<GeneralName>>(tbs, out)",
        "tbs.get::<Option<(bool, Vec<x509_cert::ext::pkix::name::GeneralName>)>>()",
        "tbs.get::<\n    CrlDistributionPoints,\n>()",
        "x509_cert::name::Name\n    ::from_der(value)",
        "Name::from_pem(value)",
        "AuthorityInfoAccessSyntax::from_der(value)",
        "Vec::<AccessDescription>::from_der(value)",
        "TbsCertList::decode(reader)",
        "names::<NameConstraints>(value)",
        // `judge` is `set_order`'s only where the call says so.
        "judge::<NameConstraints>(value)",
        "policy::judge::<NameConstraints>(value)",
        "other_set_order::judge::<NameConstraints>(value)",
        "other::set_order::judge::<NameConstraints>(value)",
        "set_order::judged::<NameConstraints>(value)",
        "set_order::judge::<NameConstraints>(NameConstraints::from_der(value))",
        "as_type::<x509_cert::ext::pkix::FreshestCrl>(value)",
        "<SubjectAltName as ::der::Decode>\n    ::from_der(value)",
        "DistinguishedName::from_der(value)",
        "Vec::<x509_cert::Certificate>::from_der(value)",
        "<x509_cert::crl::CertificateList>::from_der(value)",
        "x509_cert::certificate::PkiPath::from_der(value)",
        "x509_cert::anchor::TrustAnchorChoice::from_der(value)",
    ] {
        assert!(decoded_out_of_order(call).is_some(), "{call}");
    }
    for call in [
        "extension_value::<NameConstraints>(value)",
        "certificate_extension_value::<NameConstraints>(value)",
        "crate::set_order::extension::<CrlDistributionPoints>(tbs)",
        "set_order::judge::<NameConstraints>(value)",
        "crate::set_order::judge::<x509_cert::ext::pkix::SubjectAltName>(value)",
        "BasicConstraints::from_der(value)",
        "OtherFileName::from_der(value)",
        "Name::from_str(text)",
        "<SubjectAltName as AssociatedOid>::OID",
        "extension_value::<\n    NameConstraints,\n>(value)",
        "Vec::<Name>::new()",
        "fn f(a: &Name) -> Vec<Name> { BasicConstraints::from_der(a) }",
        "if a < b { let x: Vec<Name> = c; } BasicConstraints::from_der(a)",
    ] {
        assert!(decoded_out_of_order(call).is_none(), "{call}");
    }
}

/// A certificate's validity as x509-cert decodes it may be a stand-in, and so
/// may what x509-cert writes of it, so no other module reads the one, and none
/// writes a decoded certificate without the octets it was read from. The path
/// builder reads its own `validity`, from the octets.
#[test]
fn a_validity_is_read_only_here() {
    let mut scanned = 0;
    for (path, text) in generated_fixtures::rust_sources() {
        if path.starts_with("tests/")
            || path.contains("/tests")
            || path == "src/early_time.rs"
            || path == "src/universal_string.rs"
        {
            continue;
        }
        let production: String = production_part(&text)
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .flat_map(|line| line.chars().filter(|c| !c.is_whitespace()))
            .collect();
        scanned += production.len();
        if !path.starts_with("src/trust/rssig_path/") {
            assert!(!production.contains(".validity"), "{path}: use early_time");
        }
        // The one it builds has no date before 1970.
        if path != "src/verify/timestamp.rs" && path != "src/report.rs" {
            assert!(
                !production.contains("universal_string::certificate_der("),
                "{path}: use read_certificate_der"
            );
        }
    }
    assert!(scanned > 400_000, "only {scanned} bytes scanned");
}

/// A CRL's date as x509-cert decodes it may be a stand-in too (CRL-071), so no
/// production code but `early_time` turns one into seconds. The other sites that
/// turn a decoded time into them, each with how often: a CMS attribute's and a
/// token's time; an invalidityDate and the times of a CRL that did not load,
/// where one before 1970 does not decode.
#[test]
fn a_crls_dates_are_read_only_here() {
    const OTHERS: [(&str, usize); 3] = [
        ("src/parse/nested.rs", 3),
        ("src/trust/loaded_crl.rs", 1),
        ("src/trust/loading.rs", 2),
    ];
    let mut found = Vec::new();
    for (path, text) in generated_fixtures::rust_sources() {
        if path.starts_with("tests/") || path.contains("/tests") || path == "src/early_time.rs" {
            continue;
        }
        let production = production_part(&text);
        let reads = production.matches("to_unix_duration").count()
            + production.matches("to_date_time").count();
        if reads > 0 {
            found.push((path.clone(), reads));
        }
    }
    found.sort();
    let found: Vec<_> = found.iter().map(|(path, n)| (path.as_str(), *n)).collect();
    assert_eq!(found, OTHERS, "use early_time");
}

/// `source` in one line, with no blank but around `as`, so that a call reads
/// alike however it is laid out.
fn unspaced(source: &str) -> String {
    source
        .replace(" as ", "\u{0}")
        .split_whitespace()
        .fold(String::new(), |mut line, word| {
            let word_ends = |c: char| c.is_alphanumeric() || c == '_';
            let apart = line.ends_with(word_ends) && word.starts_with(word_ends);
            line.push_str(if apart { " " } else { "" });
            line + word
        })
        .replace('\u{0}', " as ")
}

/// The first call in `source` that decodes a type holding an RDN with
/// x509-cert's own decoder: the type before `::from_der` or another name of a
/// decoder, also as `<T as Decode>`, or as the type argument, on any line and
/// inside any other type, of such a type or of a call that is not one of
/// `IN_ORDER`. A type `rustc` infers and an alias are not seen.
fn decoded_out_of_order(source: &str) -> Option<String> {
    const HOLDING: [&str; 35] = [
        "Certificate",
        "CertificateList",
        "PkiPath",
        "TrustAnchorChoice",
        "TrustAnchorInfo",
        "CertPathControls",
        "Name",
        "DistinguishedName",
        "RdnSequence",
        "RelativeDistinguishedName",
        "SetOfVec",
        "SetOf",
        "Attribute",
        "Attributes",
        "CertReq",
        "CertReqInfo",
        "TbsCertificate",
        "TbsCertificateInner",
        "TbsCertList",
        "GeneralName",
        "GeneralNames",
        "GeneralSubtree",
        "GeneralSubtrees",
        "DistributionPointName",
        "DistributionPoint",
        "SubjectAltName",
        "IssuerAltName",
        "NameConstraints",
        "CrlDistributionPoints",
        "FreshestCrl",
        "IssuingDistributionPoint",
        "AuthorityKeyIdentifier",
        "AuthorityInfoAccessSyntax",
        "SubjectInfoAccessSyntax",
        "AccessDescription",
    ];
    let source = unspaced(source);
    let word = |c: char| c.is_alphanumeric() || c == '_';
    HOLDING.iter().find_map(|name| {
        source.match_indices(name).find_map(|(at, _)| {
            let end = at + name.len();
            let whole = !source[..at].ends_with(word) && !source[end..].starts_with(word);
            let from = at.saturating_sub(30);
            let decodes = whole && decodes_type(&source, at, end);
            decodes.then(|| source.get(from..end + 30).unwrap_or(name).to_owned())
        })
    })
}

/// Whether the type at `start..end` of `source`, or one it is an argument of,
/// is decoded by a call that names it.
fn decodes_type(source: &str, start: usize, end: usize) -> bool {
    const IN_ORDER: [&str; 3] = [
        "extension_value",
        "certificate_extension_value",
        "extension",
    ];
    let word = |c: char| c.is_alphanumeric() || c == '_';
    // What follows the bracket that closes the one open before `rest`.
    let closed = |rest: &str| {
        let mut depth = 1;
        for (at, c) in rest.char_indices() {
            match c {
                '<' => depth += 1,
                '>' if !rest[..at].ends_with(['-', '=']) => depth -= 1,
                ';' | '{' | '}' => return None,
                _ => {}
            }
            if depth == 0 {
                return Some(rest.len() - at - 1);
            }
        }
        None
    };
    let decoder = |rest: &str| {
        ["::from_der", "::decode", "::from_pem", "::load_pem"]
            .iter()
            .any(|call| rest.starts_with(call))
    };
    let mut after = &source[end..];
    // Its own arguments, `SetOfVec::<T>` or `SetOfVec<T>`.
    let arguments = after.strip_prefix("::<").or(after.strip_prefix('<'));
    if let Some(left) = arguments.and_then(closed) {
        after = &source[source.len() - left..];
    }
    if decoder(after) {
        return true;
    }
    // The bracket it is in, past what closed before it.
    let mut depth = 0;
    let open = source[..start].char_indices().rev().find(|(at, c)| {
        match c {
            '>' if !source[..*at].ends_with(['-', '=']) => depth += 1,
            '<' if depth > 0 => depth -= 1,
            '<' | ';' | '{' | '}' => return true,
            _ => {}
        }
        false
    });
    let Some((open, '<')) = open else {
        return false;
    };
    let Some(left) = closed(&source[open + 1..]) else {
        return false;
    };
    let (before, after) = (&source[..open], source.len() - left);
    let path = before.trim_end_matches("::");
    let of = &path[path.trim_end_matches(word).len()..];
    if of.is_empty() {
        // `<T>::from_der` and `<T as Decode>::from_der`.
        decoder(&source[after..])
    } else if of.starts_with(char::is_lowercase) {
        // `judge` is too common a word to be taken for `set_order`'s alone.
        let module = path.trim_end_matches(word).strip_suffix("::");
        let of_set_order = module.is_some_and(|module| {
            let parent = module.strip_suffix("set_order");
            parent.is_some_and(|parent| {
                let of_crate = parent.strip_suffix("crate::");
                let parent = of_crate.unwrap_or(parent);
                !parent.ends_with(word) && !parent.ends_with(':')
            })
        });
        let in_order = IN_ORDER.contains(&of) || (of == "judge" && of_set_order);
        before.ends_with("::") && !in_order
    } else {
        // An argument of another type, which is then the one decoded.
        decoder(&source[after..]) || decodes_type(source, path.len() - of.len(), after)
    }
}
