use super::*;
use ::der::Decode;
pub(super) fn write(dir: &std::path::Path) {
    // Distinct, correctly signed CRLs isolate the retained-artifact boundary.
    let mut bundle = String::new();
    let id = identity();
    for number in 1..=65u8 {
        let mut list = x509_cert::crl::CertificateList::from_der(&crl(false, false)).unwrap();
        list.tbs_cert_list.crl_extensions.as_mut().unwrap()[0].extn_value =
            ::der::asn1::OctetString::new([2, 1, number]).unwrap();
        let signature: Signature = id.root_key.sign(&list.tbs_cert_list.to_der().unwrap());
        list.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
        bundle.push_str(
            &::der::pem::encode_string(
                "X509 CRL",
                ::der::pem::LineEnding::LF,
                &list.to_der().unwrap(),
            )
            .unwrap(),
        );
        if number >= 64 {
            std::fs::write(dir.join(format!("limit-fetch-{number}-crls.pem")), &bundle).unwrap();
        }
    }
    // CRL-T055: distribution points the built-in source refuses before
    // resolving (CRL-037), one fixture per class, and a whole-label near miss
    // it lets through. Each listed URL is one distribution point, in order.
    for (name, urls) in [
        (
            "good-crl-discovery.exe",
            &["http://crl.example.invalid/test.crl"][..],
        ),
        ("bad-crl-private-url.exe", &["http://127.0.0.1/test.crl"]),
        (
            "bad-crl-dp-single-label.exe",
            &["http://crl/test.crl", "http://crl./test.crl"],
        ),
        (
            "bad-crl-dp-special-use-names.exe",
            &[
                "http://crl.localhost/test.crl",
                "http://crl.local/test.crl",
                "http://crl.home.arpa/test.crl",
                "http://crl.invalid/test.crl",
                "http://crl.test/test.crl",
                "http://crl.example/test.crl",
                "http://crl.onion/test.crl",
                "http://crl.alt/test.crl",
                // A trailing dot is the same name.
                "http://crl.local./test.crl",
            ],
        ),
        (
            "bad-crl-dp-private-use-names.exe",
            &[
                "http://crl.intranet/test.crl",
                "http://crl.internal/test.crl",
                "http://crl.private/test.crl",
                "http://crl.corp/test.crl",
                "http://crl.home/test.crl",
                "http://crl.lan/test.crl",
                "http://crl.localdomain/test.crl",
            ],
        ),
        (
            "bad-crl-dp-nonpublic-addresses.exe",
            &[
                "http://10.0.0.1/test.crl",
                "http://192.168.0.1/test.crl",
                "http://169.254.169.254/test.crl",
                "http://[::1]/test.crl",
                "http://[fd00::1]/test.crl",
            ],
        ),
        (
            "bad-crl-dp-url-shape.exe",
            &[
                "http://crl.example.com:8080/test.crl",
                "http://crl.example.com/test.crl#a",
            ],
        ),
        (
            "good-crl-dp-public-name.exe",
            // A reserved label that is not the last, and a last label that
            // only ends in one: neither is a whole reserved label at the end.
            &[
                "http://crl.corp.example.com/test.crl",
                "http://crl.mycorp/test.crl",
            ],
        ),
    ] {
        let original = identity();
        let mut cert = original.cert.clone();
        cert.tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .push(x509_cert::ext::Extension {
                extn_id: "2.5.29.31".parse().unwrap(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(seq(&urls
                    .iter()
                    .map(|url| seq(&[single_uri_point(url)]))
                    .collect::<Vec<_>>()))
                .unwrap(),
            });
        let signature: Signature = original
            .root_key
            .sign(&cert.tbs_certificate.to_der().unwrap());
        cert.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
        let id = Identity {
            key: original.key.clone(),
            cert,
            root: original.root.clone(),
            root_key: original.root_key.clone(),
        };
        let base = base_pe(true);
        let content = image_content(&base, true, None);
        let si = signer_info(
            &id,
            der::one(&content, 0x30).unwrap().body,
            Some(cms::INDIRECT),
            vec![],
            vec![],
        );
        let bytes = attach(base, &signed_data(&id, content, cms::INDIRECT, si), true);
        std::fs::write(dir.join(name), &bytes).unwrap();
        if name == "good-crl-discovery.exe" {
            let mut bad = bytes;
            bad[700] ^= 1;
            std::fs::write(dir.join("bad-crl-discovery-image.exe"), bad).unwrap();
        }
    }
}
#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_crl_discovery_fixtures() {
    write(&std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/..")).join("tests/fixtures"));
}
