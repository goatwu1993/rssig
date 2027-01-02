//! Deterministic, inert RDP fixtures. Never open these in an RDP client.
use super::*;
use crate::Verification;
use crate::domain::{ErrorCode, Stage, VerificationError};
use base64ct::{Base64, Encoding};
use rand::SeedableRng;

const DATA: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 7, 1];
const BODY: &str = "desktopwidth:i:1024\r\nredirectclipboard:i:0\r\nfull address:s:example.invalid\r\nserver port:i:3389\r\n";
const SCOPE: &str = "Full Address,Server Port,RedirectClipboard";
fn canonical() -> Vec<u8> {
    format!("full address:s:example.invalid\r\nserver port:i:3389\r\nredirectclipboard:i:0\r\nsignscope:s:{SCOPE}\r\n\0")
        .encode_utf16().flat_map(u16::to_le_bytes).collect()
}
fn alg(hash: crypto::Hash) -> Vec<u8> {
    let value = match hash {
        crypto::Hash::Sha1 => vec![43, 14, 3, 2, 26],
        crypto::Hash::Sha256 => vec![96, 134, 72, 1, 101, 3, 4, 2, 1],
        crypto::Hash::Sha384 => vec![96, 134, 72, 1, 101, 3, 4, 2, 2],
        crypto::Hash::Sha512 => vec![96, 134, 72, 1, 101, 3, 4, 2, 3],
    };
    seq(&[oid(&value), vec![5, 0]])
}
pub(super) fn fields(bytes: &[u8]) -> Vec<Vec<u8>> {
    der::one(bytes, 0x30)
        .unwrap()
        .children()
        .unwrap()
        .iter()
        .map(|n| n.full.to_vec())
        .collect()
}
pub(super) fn envelope(
    certificate: &Certificate,
    hash: crypto::Hash,
    signer: &[u8],
    extra: &[Vec<u8>],
) -> Vec<u8> {
    let mut certs = certificate.to_der().unwrap();
    certs.extend(identity().root.to_der().unwrap());
    for cert in extra {
        certs.extend(cert);
    }
    seq(&[
        oid(cms::SIGNED_DATA),
        tlv(
            0xa0,
            &seq(&[
                vec![2, 1, 1],
                tlv(0x31, &alg(hash)),
                seq(&[oid(DATA)]),
                tlv(0xa0, &certs),
                tlv(0x31, signer),
            ]),
        ),
    ])
}
pub(super) fn signer(
    cert: &Certificate,
    hash: crypto::Hash,
    attributes: bool,
    signature: impl Fn(&[u8]) -> Vec<u8>,
    rsa: bool,
) -> Vec<u8> {
    signer_of(canonical(), cert, hash, attributes, signature, rsa)
}
pub(super) fn signer_of(
    mut to_sign: Vec<u8>,
    cert: &Certificate,
    hash: crypto::Hash,
    attributes: bool,
    signature: impl Fn(&[u8]) -> Vec<u8>,
    rsa: bool,
) -> Vec<u8> {
    let mut si = vec![
        vec![2, 1, 1],
        seq(&[
            cert.tbs_certificate.issuer.to_der().unwrap(),
            cert.tbs_certificate.serial_number.to_der().unwrap(),
        ]),
        alg(hash),
    ];
    if attributes {
        let mut attrs = [
            attr(&[42, 134, 72, 134, 247, 13, 1, 9, 3], oid(DATA)),
            attr(
                &[42, 134, 72, 134, 247, 13, 1, 9, 4],
                tlv(4, &hash.digest(&to_sign)),
            ),
        ];
        attrs.sort();
        to_sign = tlv(0x31, &attrs.concat());
        si.push(tlv(0xa0, &attrs.concat()));
    }
    si.push(if rsa {
        seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 1]), vec![5, 0]])
    } else {
        seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, 2])])
    });
    si.push(tlv(4, &signature(&to_sign)));
    seq(&si)
}
pub(super) fn ec_signer(cert: &Certificate, attributes: bool) -> Vec<u8> {
    signer(
        cert,
        crypto::Hash::Sha256,
        attributes,
        |b| {
            let s: Signature = identity().key.sign(b);
            s.to_der().as_bytes().to_vec()
        },
        false,
    )
}
pub(super) fn frame(cms: &[u8]) -> String {
    let mut blob = vec![1, 0, 1, 0, 1, 0, 0, 0];
    blob.extend((cms.len() as u32).to_le_bytes());
    blob.extend(cms);
    format!(
        "{BODY}signscope:s:{SCOPE}\r\nsignature:s:{}\r\n",
        Base64::encode_string(&blob)
    )
}
/// A good RDP signature timestamped by the test TSA: by a countersignature
/// when `legacy`, else an RFC 3161 token; `bad` breaks the imprint, and
/// `noncritical_eku` clears the TSA certificate's extKeyUsage critical flag
/// (TSA-003's critical-TSA-EKU policy).
fn timestamped(legacy: bool, bad: bool, noncritical_eku: bool) -> Vec<u8> {
    let id = identity();
    let mut tsa = tsa_identity();
    if noncritical_eku {
        let extensions = tsa.cert.tbs_certificate.extensions.as_mut().unwrap();
        let eku = extensions
            .iter_mut()
            .find(|e| e.extn_id.to_string() == "2.5.29.37")
            .unwrap();
        assert!(eku.critical);
        eku.critical = false;
        let sig: Signature = tsa
            .root_key
            .sign(&tsa.cert.tbs_certificate.to_der().unwrap());
        tsa.cert.signature = BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
    }
    let si = ec_signer(&id.cert, false);
    let mut parts = fields(&si);
    let signature = der::one(parts.last().unwrap(), 4).unwrap().body;
    let mut imprint = crypto::Hash::Sha256.digest(signature);
    if bad {
        imprint[0] ^= 1;
    }
    let unsigned = if legacy {
        attr(
            cms::COUNTERSIGN,
            signer_info(
                &tsa,
                signature,
                None,
                vec![attr(&[42, 134, 72, 134, 247, 13, 1, 9, 5], utc_time(NOW))],
                vec![],
            ),
        )
    } else {
        let info = seq(&[
            vec![2, 1, 1],
            oid(&[42, 3, 4]),
            seq(&[sha256_alg(), tlv(4, &imprint)]),
            vec![2, 1, 1],
            tm(NOW).to_der().unwrap(),
        ]);
        let ts = token_signer_info(&tsa, &info, vec![], vec![]);
        attr(
            cms::RFC3161,
            signed_data(&tsa, tlv(4, &info), cms::TST_INFO, ts),
        )
    };
    parts.push(tlv(0xa1, &unsigned));
    envelope(
        &id.cert,
        crypto::Hash::Sha256,
        &seq(&parts),
        &[tsa.cert.to_der().unwrap()],
    )
}
fn changed_cert(eku: Option<&[&str]>, key_usage: bool) -> Certificate {
    let id = identity();
    let mut cert = id.cert.clone();
    let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
    extensions.retain(|e| e.extn_id.to_string() != "2.5.29.37");
    if let Some(eku) = eku {
        extensions.push(crate::x509_model::Extension {
            extn_id: "2.5.29.37".parse().unwrap(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new(certificate_paths::purposes(eku)).unwrap(),
        });
    }
    if !key_usage {
        let extension = extensions
            .iter_mut()
            .find(|e| e.extn_id.to_string() == "2.5.29.15")
            .unwrap();
        extension.extn_value = ::der::asn1::OctetString::new([3, 2, 5, 0x20]).unwrap();
    }
    let signature: Signature = id.root_key.sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    cert
}
pub(super) fn write(out: &mut Generated) {
    let id = identity();
    let hash = crypto::Hash::Sha256;
    let bare = envelope(&id.cert, hash, &ec_signer(&id.cert, false), &[]);
    let attrs = envelope(&id.cert, hash, &ec_signer(&id.cert, true), &[]);
    let good = frame(&bare);
    out.put("good.rdp", good.as_bytes());
    // CMS-010: the parser's cap of 64 SignerInfos per SignedData, reached
    // through RDP, which keeps several signers (CMS-017 is Authenticode's):
    // the file's one signer 64 and 65 times.
    let one = ec_signer(&id.cert, false);
    for count in [64, 65] {
        out.put(
            format!("limit-rdp-signers-{count}.rdp"),
            frame(&envelope(&id.cert, hash, &one.repeat(count), &[])).as_bytes(),
        );
    }
    // LIMIT-003: the 64 signers again, in a SignedData holding the signer's certificate and the root and
    // then `copies` more copies of the signer's certificate (identical
    // copies are one candidate, CMS-004): 31 or 32 certificates, which nothing
    // counts.
    for (certificates, copies) in [(31, 29), (32, 30)] {
        out.put(
            format!("limit-rdp-report-certificates-{certificates}.rdp"),
            frame(&envelope(
                &id.cert,
                hash,
                &one.repeat(64),
                &vec![id.cert.to_der().unwrap(); copies],
            ))
            .as_bytes(),
        );
    }
    // POLICY-012: each signer of an RDP file must verify, whatever its
    // place: a valid signer and one whose signature value is changed, in
    // either order, so a later signer is no alternative to a failing one.
    let mut bad = one.clone();
    *bad.last_mut().unwrap() ^= 1;
    out.put(
        "bad-rdp-good-then-bad-signers.rdp",
        frame(&envelope(
            &id.cert,
            hash,
            &[one.clone(), bad.clone()].concat(),
            &[],
        ))
        .as_bytes(),
    );
    out.put(
        "bad-rdp-bad-then-good-signers.rdp",
        frame(&envelope(&id.cert, hash, &[bad, one].concat(), &[])).as_bytes(),
    );
    out.put("rdp-misnamed.bin", good.as_bytes());
    out.put("good-rdp-attributes.rdp", frame(&attrs).as_bytes());
    out.put(
        "good-rdp-utf8-bom.rdp",
        format!("\u{feff}{good}").as_bytes(),
    );
    out.put(
        "good-rdp-utf16le.rdp",
        format!("\u{feff}{good}")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    out.put(
        "good-rdp-utf16be.rdp",
        format!("\u{feff}{good}")
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect::<Vec<_>>(),
    );
    out.put("good-rdp-lf.rdp", good.replace("\r\n", "\n").as_bytes());
    out.put(
        "good-rdp-no-final-newline.rdp",
        good.trim_end_matches("\r\n").as_bytes(),
    );
    out.put(
        "good-rdp-unsigned-change.rdp",
        good.replace("desktopwidth:i:1024", "desktopwidth:i:2048")
            .as_bytes(),
    );
    out.put(
        "good-rdp-unicode-unsigned.rdp",
        format!("username:s:café 😀\r\n{good}").as_bytes(),
    );
    out.put(
        "bad-rdp-setting.rdp",
        good.replace("example.invalid", "example.invalie")
            .as_bytes(),
    );
    out.put(
        "bad-rdp-attributes-setting.rdp",
        frame(&attrs)
            .replace("example.invalid", "example.invalie")
            .as_bytes(),
    );
    out.put(
        "bad-rdp-scope-order.rdp",
        good.replace(SCOPE, "Server Port,Full Address,RedirectClipboard")
            .as_bytes(),
    );
    let mut broken = bare.clone();
    *broken.last_mut().unwrap() ^= 1;
    out.put("bad-rdp-cms-signature.rdp", frame(&broken).as_bytes());
    for (name, legacy, bad, noncritical_eku) in [
        ("good-rdp-rfc3161.rdp", false, false, false),
        ("good-rdp-countersignature.rdp", true, false, false),
        ("bad-rdp-timestamp-imprint.rdp", false, true, false),
        (
            "good-rdp-rfc3161-tsa-eku-noncritical.rdp",
            false,
            false,
            true,
        ),
        (
            "good-rdp-countersignature-tsa-eku-noncritical.rdp",
            true,
            false,
            true,
        ),
    ] {
        out.put(
            name,
            frame(&timestamped(legacy, bad, noncritical_eku)).as_bytes(),
        );
    }
    for (name, eku, ku) in [
        (
            "good-rdp-server-auth.rdp",
            Some(&["1.3.6.1.5.5.7.3.1"][..]),
            true,
        ),
        (
            "good-rdp-signing-usage.rdp",
            Some(&["1.3.6.1.4.1.311.54.1.1"][..]),
            true,
        ),
        (
            "bad-rdp-remote-auth.rdp",
            Some(&["1.3.6.1.4.1.311.54.1.2"][..]),
            true,
        ),
        ("bad-rdp-eku.rdp", Some(&["1.3.6.1.5.5.7.3.2"][..]), true),
        (
            "good-rdp-server-auth-any-eku.rdp",
            Some(&["1.3.6.1.5.5.7.3.1", certificate_paths::ANY_EKU][..]),
            true,
        ),
        (
            "bad-rdp-any-eku.rdp",
            Some(&[certificate_paths::ANY_EKU][..]),
            true,
        ),
        ("bad-rdp-no-eku.rdp", None, true),
        (
            "bad-rdp-key-usage.rdp",
            Some(&["1.3.6.1.5.5.7.3.3"][..]),
            false,
        ),
    ] {
        let cert = changed_cert(eku, ku);
        out.put(
            name,
            frame(&envelope(&cert, hash, &ec_signer(&cert, false), &[])).as_bytes(),
        );
    }
    // PATH-039 (PATH-T032): the signer of good-rdp-server-auth.rdp without its
    // authorityKeyIdentifier, re-signed by the root.
    let mut cert = changed_cert(Some(&["1.3.6.1.5.5.7.3.1"]), true);
    cert.tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .retain(|e| e.extn_id.to_string() != "2.5.29.35");
    let signature: Signature = identity()
        .root_key
        .sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    out.put(
        "good-rdp-no-aki.rdp",
        frame(&envelope(&cert, hash, &ec_signer(&cert, false), &[])).as_bytes(),
    );
    let mut rng = rand::rngs::StdRng::seed_from_u64(42);
    let private = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let public = rsa::RsaPublicKey::from(&private);
    let mut builder = CertificateBuilder::new(
        Profile::Leaf {
            issuer: id.root.tbs_certificate.subject.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        },
        SerialNumber::from(4u32),
        Validity {
            not_before: tm(NOW - 10000),
            not_after: tm(NOW + 10000),
        },
        Name::from_str("CN=rssig RDP RSA publisher").unwrap(),
        SubjectPublicKeyInfo::from_key(public).unwrap(),
        &id.root_key,
    )
    .unwrap();
    builder
        .add_extension(&ExtendedKeyUsage(vec![
            "1.3.6.1.5.5.7.3.3".parse().unwrap(),
        ]))
        .unwrap();
    let cert = builder.build::<p256::ecdsa::DerSignature>().unwrap();
    for (name, hash) in [
        ("good-rdp-rsa.rdp", crypto::Hash::Sha256),
        ("good-rdp-sha384.rdp", crypto::Hash::Sha384),
        ("good-rdp-sha512.rdp", crypto::Hash::Sha512),
        ("legacy-rdp-sha1.rdp", crypto::Hash::Sha1),
    ] {
        let si = signer(
            &cert,
            hash,
            false,
            |b| {
                use rsa::pkcs1v15::SigningKey as RsaSigner;
                use signature::SignatureEncoding;
                match hash {
                    crypto::Hash::Sha1 => RsaSigner::<sha1::Sha1>::new(private.clone())
                        .sign(b)
                        .to_vec(),
                    crypto::Hash::Sha256 => RsaSigner::<sha2::Sha256>::new(private.clone())
                        .sign(b)
                        .to_vec(),
                    crypto::Hash::Sha384 => RsaSigner::<sha2::Sha384>::new(private.clone())
                        .sign(b)
                        .to_vec(),
                    crypto::Hash::Sha512 => RsaSigner::<sha2::Sha512>::new(private.clone())
                        .sign(b)
                        .to_vec(),
                }
            },
            true,
        );
        out.put(name, frame(&envelope(&cert, hash, &si, &[])).as_bytes());
    }

    // Preserve mandatory signed attributes in the existing Authenticode path.
    let pe_bytes = out.read("good-pe64.exe");
    let pe = pe::Pe::parse(&pe_bytes).unwrap();
    let mut outer = fields(pe.certificate().unwrap());
    let mut sd = fields(der::one(&outer[1], 0xa0).unwrap().body);
    let ci = fields(&sd[2]);
    let content = der::one(der::one(&ci[1], 0xa0).unwrap().body, 0x30)
        .unwrap()
        .body;
    let mut si = fields(der::one(&sd[4], 0x31).unwrap().body);
    si.remove(3);
    let signature: Signature = id.key.sign(content);
    si[4] = tlv(4, signature.to_der().as_bytes());
    sd[4] = tlv(0x31, &seq(&si));
    outer[1] = tlv(0xa0, &seq(&sd));
    out.put(
        "bad-rdp-pe-no-attributes.exe",
        attach(base_pe(true), &seq(&outer), true),
    );
    let mut nested_si = fields(&ec_signer(&id.cert, false));
    nested_si.push(tlv(0xa1, &attr(cms::NESTED, bare.clone())));
    out.put(
        "bad-rdp-nested.rdp",
        frame(&envelope(&id.cert, hash, &seq(&nested_si), &[])).as_bytes(),
    );
    let ps_body = "<#\r\nsignscope:s:not-rdp\r\nsignature:s:not-rdp\r\n#>\r\n";
    let ps_cms = powershell_fixtures::cms_for(ps_body, hash, None);
    out.put(
        "good-rdp-powershell-comment.bin",
        format!("{ps_body}{}", powershell_fixtures::block(&ps_cms)).as_bytes(),
    );
    out.put("unsigned.rdp", BODY.as_bytes());
    for (name, text) in [
        (
            "bad-rdp-duplicate.rdp",
            format!("full address:s:other.invalid\r\n{good}"),
        ),
        (
            "bad-rdp-case-duplicate.rdp",
            format!("Full Address:s:other.invalid\r\n{good}"),
        ),
        (
            "bad-rdp-duplicate-signature.rdp",
            format!("{good}{}", good.lines().last().unwrap()),
        ),
        (
            "bad-rdp-duplicate-scope.rdp",
            good.replace(
                SCOPE,
                "Full Address,Full Address,Server Port,RedirectClipboard",
            ),
        ),
        (
            "bad-rdp-unknown-scope.rdp",
            good.replace(SCOPE, "Full Address,Unsupported Scope"),
        ),
        (
            "bad-rdp-missing-setting.rdp",
            good.replace("server port:i:3389\r\n", ""),
        ),
        (
            "bad-rdp-wrong-type.rdp",
            good.replace("server port:i:3389", "server port:s:3389"),
        ),
        (
            "bad-rdp-invalid-integer.rdp",
            good.replace("server port:i:3389", "server port:i:abc"),
        ),
        (
            "bad-rdp-missing-scope.rdp",
            good.replace(&format!("signscope:s:{SCOPE}\r\n"), ""),
        ),
        ("bad-rdp-empty-scope.rdp", good.replace(SCOPE, "")),
        (
            "bad-rdp-scope-no-host.rdp",
            good.replace(SCOPE, "Server Port,RedirectClipboard"),
        ),
        ("bad-rdp-blank-line.rdp", format!("\r\n{good}")),
        ("bad-rdp-lone-cr.rdp", good.replacen("\r\n", "\r", 1)),
        (
            "bad-rdp-empty-host.rdp",
            good.replace("example.invalid", ""),
        ),
        ("bad-rdp-invalid-line.rdp", format!("nonsense\r\n{good}")),
    ] {
        out.put(name, text.as_bytes());
    }
    // RDP-002: good.rdp with more settings, each signed.
    let with_signed = |lines: &str, names: &str| {
        let scope = format!("{SCOPE},{names}");
        let to_sign = format!("full address:s:example.invalid\r\nserver port:i:3389\r\nredirectclipboard:i:0\r\n{lines}signscope:s:{scope}\r\n\0")
            .encode_utf16().flat_map(u16::to_le_bytes).collect();
        let sign = |b: &[u8]| {
            let s: Signature = id.key.sign(b);
            s.to_der().as_bytes().to_vec()
        };
        let si = signer_of(to_sign, &id.cert, hash, false, sign, false);
        let text = frame(&envelope(&id.cert, hash, &si, &[])).replace(SCOPE, &scope);
        format!("{lines}{text}")
    };
    // The two names of IronRDP's list that nfedera and RAWeb lack.
    let text = with_signed(
        "redirecttextprocessing:i:1\r\nallowed security protocols:s:TLS\r\n",
        "RedirectTextProcessing,allowed security protocols",
    );
    for (name, from, to) in [
        ("good-rdp-ironrdp-scopes.rdp", "", ""),
        (
            "bad-rdp-ironrdp-scopes-text-changed.rdp",
            "redirecttextprocessing:i:1",
            "redirecttextprocessing:i:0",
        ),
        (
            "bad-rdp-ironrdp-scopes-protocols-changed.rdp",
            "protocols:s:TLS",
            "protocols:s:*",
        ),
    ] {
        out.put(name, text.replacen(from, to, 1).as_bytes());
    }
    // A setting signscope does not name: of the settings that must be signed,
    // but for the last.
    for (name, line) in [
        (
            "bad-rdp-unsigned-gateway.rdp",
            "gatewayhostname:s:other.invalid",
        ),
        (
            "bad-rdp-unsigned-alternate-address.rdp",
            "alternate full address:s:other.invalid",
        ),
        (
            "good-rdp-unsigned-event-log-address.rdp",
            "eventloguploadaddress:s:other.invalid",
        ),
    ] {
        out.put(name, format!("{line}\r\n{good}").as_bytes());
    }
    // The two names RAWeb signs and nfedera does not.
    let text = with_signed(
        "enablerdsaadauth:i:1\r\nredirectwebauthn:i:1\r\n",
        "EnableRdsAadAuth,RedirectWebAuthn",
    );
    for (name, from, to) in [
        ("good-rdp-newer-scopes.rdp", "", ""),
        (
            "bad-rdp-newer-scopes-aad-changed.rdp",
            "enablerdsaadauth:i:1",
            "enablerdsaadauth:i:0",
        ),
        (
            "bad-rdp-newer-scopes-webauthn-changed.rdp",
            "redirectwebauthn:i:1",
            "redirectwebauthn:i:0",
        ),
        (
            "bad-rdp-newer-scopes-webauthn-string.rdp",
            "redirectwebauthn:i:1",
            "redirectwebauthn:s:1",
        ),
    ] {
        out.put(name, text.replacen(from, to, 1).as_bytes());
    }
    let sig_start = good.find("signature:s:").unwrap() + 12;
    let mut b = good.as_bytes().to_vec();
    b[sig_start] = b'!';
    out.put("bad-rdp-base64.rdp", &b);
    // RDP-011: the signature value in runs with spaces between and after them.
    let spaced = |run: usize, gap: &str, end: &str| {
        let value = good[sig_start..].trim().as_bytes();
        let runs: Vec<_> = value
            .chunks(run)
            .map(|run| core::str::from_utf8(run).unwrap())
            .collect();
        assert!(runs.len() > 2);
        format!("{}{}{end}\r\n", &good[..sig_start], runs.join(gap))
    };
    let two = spaced(64, "  ", "  ");
    for (name, text) in [
        (
            "bad-rdp-two-spaces-setting.rdp",
            two.replace("example.invalid", "changed.invalid"),
        ),
        (
            "bad-rdp-mixed-spaces.rdp",
            format!(
                "{}{}",
                &two[..sig_start],
                two[sig_start..].replacen("  ", " ", 1)
            ),
        ),
        ("good-rdp-two-spaces.rdp", two),
        ("good-rdp-one-space.rdp", spaced(64, " ", "")),
        ("bad-rdp-one-space-at-end.rdp", spaced(64, " ", " ")),
        ("bad-rdp-two-spaces-none-at-end.rdp", spaced(64, "  ", "")),
        ("bad-rdp-spaces-after-60.rdp", spaced(60, "  ", "  ")),
    ] {
        out.put(name, text.as_bytes());
    }
    // RDP-002: both pre-authentication settings, signed.
    let pre = with_signed(
        "require pre-authentication:i:1\r\npre-authentication server address:s:https://example.invalid/rdweb/\r\n",
        "Require pre-authentication,Pre-authentication server address",
    );
    for (name, text) in [
        (
            "bad-rdp-pre-authentication-setting.rdp",
            pre.replace("invalid/rdweb/", "invalid/other/"),
        ),
        ("good-rdp-pre-authentication.rdp", pre),
        (
            "bad-rdp-pre-authentication-unsigned.rdp",
            format!("pre-authentication server address:s:https://other.invalid/\r\n{good}"),
        ),
        // RDP-004: the one name with capitals.
        (
            "good-rdp-smart-raw-printers.rdp",
            format!("SmartRawPrinters:s:*\r\n{good}"),
        ),
    ] {
        out.put(name, text.as_bytes());
    }
    let raw = Base64::decode_vec(good[sig_start..].trim()).unwrap();
    for (name, at, value) in [
        ("bad-rdp-header.rdp", 0, 2),
        ("bad-rdp-version.rdp", 4, 2),
        ("bad-rdp-length.rdp", 8, 255),
    ] {
        let mut b = raw.clone();
        b[at] = value;
        out.put(
            name,
            format!("{}{}\r\n", &good[..sig_start], Base64::encode_string(&b)).as_bytes(),
        );
    }
    out.put(
        "bad-rdp-short-header.rdp",
        format!("{}AAAA\r\n", &good[..sig_start]).as_bytes(),
    );
    let mut trailer = bare.clone();
    trailer.push(0);
    out.put("bad-rdp-cms-trailing.rdp", frame(&trailer).as_bytes());
    out.put("bad-rdp-malformed-cms.rdp", frame(&[0, 0]).as_bytes());
    let pe = out.read("good-pe64.exe");
    let pe = pe::Pe::parse(&pe).unwrap();
    out.put(
        "bad-rdp-attached-cms.rdp",
        frame(pe.certificate().unwrap()).as_bytes(),
    );
    let mut b = good.as_bytes().to_vec();
    b[0] = 255;
    out.put("bad-rdp-utf8.rdp", &b);
    let mut b: Vec<_> = format!("\u{feff}{good}")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    b.pop();
    out.put("bad-rdp-odd-utf16.rdp", &b);
}

#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_rdp_fixtures() {
    regenerate("rdp_fixtures::write");
}

/// The EKU-retry fixtures, signed by the RDP root and by a CA under it.
pub(super) fn write_eku_retry_fixtures(out: &mut Generated) {
    write_eku_retry_fixture(out);
    write_eku_retry_ca_fixture(out);
}

fn write_eku_retry_fixture(out: &mut Generated) {
    let mut cert = changed_cert(Some(&["1.3.6.1.5.5.7.3.3"]), true);
    let extension = cert
        .tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .iter_mut()
        .find(|e| e.extn_id.to_string() == "2.5.29.37")
        .unwrap();
    extension.extn_value = ::der::asn1::OctetString::new(seq(&[
        oid(&[43, 6, 1, 5, 5, 7, 3, 3]),
        oid(&[43, 6, 1, 5, 5, 7, 3, 1]),
    ]))
    .unwrap();
    let signature: Signature = identity()
        .root_key
        .sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    let bytes = frame(&envelope(
        &cert,
        crypto::Hash::Sha256,
        &ec_signer(&cert, false),
        &[],
    ));
    out.put("good-rdp-multiple-ekus.rdp", bytes);
    // PATH-013: the same signer with an extKeyUsage that does not decode.
    let mut malformed = cert.clone();
    malformed
        .tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .iter_mut()
        .find(|e| e.extn_id.to_string() == "2.5.29.37")
        .unwrap()
        .extn_value = ::der::asn1::OctetString::new(vec![0x30, 0x02, 0x05, 0x00]).unwrap();
    let signature: Signature = identity()
        .root_key
        .sign(&malformed.tbs_certificate.to_der().unwrap());
    malformed.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    let bytes = frame(&envelope(
        &malformed,
        crypto::Hash::Sha256,
        &ec_signer(&malformed, false),
        &[],
    ));
    out.put("bad-rdp-malformed-eku.rdp", bytes);
    // PATH-014: the same signer with its extKeyUsage twice.
    let mut repeated = cert.clone();
    let extensions = repeated.tbs_certificate.extensions.as_mut().unwrap();
    let eku = extensions
        .iter()
        .find(|e| e.extn_id.to_string() == "2.5.29.37")
        .unwrap()
        .clone();
    extensions.push(eku);
    let signature: Signature = identity()
        .root_key
        .sign(&repeated.tbs_certificate.to_der().unwrap());
    repeated.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    let bytes = frame(&envelope(
        &repeated,
        crypto::Hash::Sha256,
        &ec_signer(&repeated, false),
        &[],
    ));
    out.put("bad-rdp-repeated-eku.rdp", bytes);
    // PATH-006: the same signer with a critical SCT list, which rssig does not
    // process.
    let mut sct = cert.clone();
    sct.tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .push(crate::x509_model::Extension {
            extn_id: super::certificate_paths::SCT_LIST_OID.parse().unwrap(),
            critical: true,
            extn_value: ::der::asn1::OctetString::new(super::certificate_paths::sct_list())
                .unwrap(),
        });
    let signature: Signature = identity()
        .root_key
        .sign(&sct.tbs_certificate.to_der().unwrap());
    sct.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    let bytes = frame(&envelope(
        &sct,
        crypto::Hash::Sha256,
        &ec_signer(&sct, false),
        &[],
    ));
    out.put("bad-rdp-critical-sct.rdp", bytes);
}

/// A signer with codeSigning and serverAuth under a CA whose own EKU admits
/// serverAuth only: the codeSigning attempt fails on the path, and only the
/// serverAuth attempt can verify, given the CA's CRL.
fn write_eku_retry_ca_fixture(out: &mut Generated) {
    use crate::x509_model::{CertificateList, TbsCertList};
    let id = identity();
    let ca_key = SigningKey::from_bytes((&[46u8; 32]).into()).unwrap();
    let ca_name = Name::from_str("CN=rssig test RDP server CA").unwrap();
    let validity = Validity {
        not_before: tm(NOW - 10000),
        not_after: tm(NOW + 10000),
    };
    let eku = |usages: &[&[u8]]| crate::x509_model::Extension {
        extn_id: "2.5.29.37".parse().unwrap(),
        critical: false,
        extn_value: ::der::asn1::OctetString::new(seq(&usages
            .iter()
            .map(|usage| oid(usage))
            .collect::<Vec<_>>()))
        .unwrap(),
    };
    const SERVER_AUTH: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 1];
    let mut ca = CertificateBuilder::new(
        Profile::SubCA {
            issuer: id.root.tbs_certificate.subject.clone(),
            path_len_constraint: None,
        },
        SerialNumber::from(60u32),
        validity,
        ca_name.clone(),
        SubjectPublicKeyInfo::from_key(*ca_key.verifying_key()).unwrap(),
        &id.root_key,
    )
    .unwrap()
    .build::<p256::ecdsa::DerSignature>()
    .unwrap();
    ca.tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .push(eku(&[SERVER_AUTH]));
    let signature: Signature = id.root_key.sign(&ca.tbs_certificate.to_der().unwrap());
    ca.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    let mut cert = CertificateBuilder::new(
        Profile::Leaf {
            issuer: ca_name.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        },
        SerialNumber::from(61u32),
        validity,
        Name::from_str("CN=rssig test RDP publisher").unwrap(),
        SubjectPublicKeyInfo::from_key(*id.key.verifying_key()).unwrap(),
        &ca_key,
    )
    .unwrap()
    .build::<p256::ecdsa::DerSignature>()
    .unwrap();
    cert.tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .push(eku(&[&[43, 6, 1, 5, 5, 7, 3, 3], SERVER_AUTH]));
    let signature: Signature = ca_key.sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    let bytes = frame(&envelope(
        &cert,
        crypto::Hash::Sha256,
        &ec_signer(&cert, false),
        &[ca.to_der().unwrap()],
    ));
    out.put("good-rdp-eku-retry-ca.rdp", bytes);
    // The CA's CRL, empty, and the same CRL revoking the signer (serial 61):
    // the serverAuth usage is then revoked while codeSigning fails its EKU.
    for (name, revoked) in [
        ("rdp-eku-retry-ca.crl", None),
        ("rdp-eku-retry-ca-revoked.crl", Some(61u32)),
    ] {
        let algorithm = ca.signature_algorithm.clone();
        let tbs = TbsCertList {
            version: x509_cert::Version::V2,
            signature: algorithm.clone(),
            issuer: ca_name.clone(),
            this_update: tm(NOW - 100),
            next_update: Some(tm(NOW + 1000)),
            revoked_certificates: revoked.map(|serial| {
                vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(SerialNumber::from(serial)),
                    revocation_date: tm(NOW - 50),
                    crl_entry_extensions: None,
                }]
            }),
            crl_extensions: Some(vec![crate::x509_model::Extension {
                extn_id: "2.5.29.20".parse().unwrap(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new([2, 1, 1]).unwrap(),
            }]),
        };
        let signature: Signature = ca_key.sign(&tbs.to_der().unwrap());
        let crl = CertificateList {
            tbs_cert_list: tbs,
            signature_algorithm: algorithm,
            signature: BitString::from_bytes(signature.to_der().as_bytes()).unwrap(),
        };
        out.put(name, crl.to_der().unwrap());
    }
}

#[test]
#[ignore = "explicit fixture maintenance only"]
fn regenerate_rdp_eku_retry_fixture() {
    regenerate("rdp_fixtures::write_eku_retry_fixtures");
}

fn verified(bytes: &[u8], format: crate::format::Format) -> anyhow::Result<Verification> {
    let budget = crate::verify::budget::Budget::default();
    crate::verify::verify_inner_budget(bytes, &opts(None, false), format, &budget)
}

/// The error a file is refused with, as code, stage and full message.
fn refusal(bytes: &[u8], format: crate::format::Format) -> (ErrorCode, Stage, String) {
    let error = verified(bytes, format).expect_err("accepted");
    let message = format!("{error:#}");
    let error = VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms);
    (error.code, error.stage, message)
}

/// CMS-021: a signer without signed attributes verifies in an RDP file alone.
/// Each other signer here signs its content directly and correctly, and the
/// message shows that the missing attributes refuse it: an Authenticode signer,
/// the signer of a token and a countersigner, the last two on an RDP file. The
/// last row is a countersigner whose signature is wrong and whose certificate
/// is not in the file: the missing attributes are still what refuses it.
#[test]
fn only_an_rdp_signer_may_lack_signed_attributes() {
    let read = |name: &str| std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
    let missing = "SignerInfo must contain authenticated attributes";
    let (code, stage, message) = refusal(
        &read("bad-rdp-pe-no-attributes.exe"),
        crate::format::Format::Pe,
    );
    assert_eq!((code, stage), (ErrorCode::InvalidSignature, Stage::Cms));
    assert!(message.contains(missing), "{message}");

    let (id, tsa) = (identity(), tsa_identity());
    let si = ec_signer(&id.cert, false);
    let signature = der::one(fields(&si).last().unwrap(), 4)
        .unwrap()
        .body
        .to_vec();
    let bare = |content: &[u8]| {
        let signed: Signature = tsa.key.sign(content);
        seq(&[
            vec![2, 1, 1],
            seq(&[
                tsa.cert.tbs_certificate.issuer.to_der().unwrap(),
                tsa.cert.tbs_certificate.serial_number.to_der().unwrap(),
            ]),
            alg(crypto::Hash::Sha256),
            seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, 2])]),
            tlv(4, signed.to_der().as_bytes()),
        ])
    };
    let info = seq(&[
        vec![2, 1, 1],
        oid(&[42, 3, 4]),
        seq(&[
            sha256_alg(),
            tlv(4, &crypto::Hash::Sha256.digest(&signature)),
        ]),
        vec![2, 1, 1],
        tm(NOW).to_der().unwrap(),
    ]);
    let file = |unsigned: Option<Vec<u8>>, others: &[Vec<u8>]| {
        let mut parts = fields(&si);
        parts.extend(unsigned.map(|attribute| tlv(0xa1, &attribute)));
        frame(&envelope(
            &id.cert,
            crypto::Hash::Sha256,
            &seq(&parts),
            others,
        ))
    };
    let rdp = crate::format::Format::Rdp;
    let known = [tsa.cert.to_der().unwrap()];
    verified(file(None, &known).as_bytes(), rdp).unwrap();
    for (unsigned, others) in [
        (
            attr(
                cms::RFC3161,
                signed_data(&tsa, tlv(4, &info), cms::TST_INFO, bare(&info)),
            ),
            &known[..],
        ),
        (attr(cms::COUNTERSIGN, bare(&signature)), &known[..]),
        (attr(cms::COUNTERSIGN, bare(b"another signature")), &[]),
    ] {
        let (code, stage, message) = refusal(file(Some(unsigned), others).as_bytes(), rdp);
        assert_eq!(
            (code, stage),
            (ErrorCode::InvalidTimestamp, Stage::Timestamp)
        );
        assert!(message.contains(missing), "{message}");
    }
}

/// RDP-006: the CMS of an RDP file is refused for a content type other than
/// id-data and for embedded content, each alone.
#[test]
fn an_rdp_cms_is_id_data_and_embeds_no_content() {
    let id = identity();
    let cms = envelope(
        &id.cert,
        crypto::Hash::Sha256,
        &ec_signer(&id.cert, false),
        &[],
    );
    let with = |content_info: Vec<u8>| {
        let mut outer = fields(&cms);
        let mut signed = fields(der::one(&outer[1], 0xa0).unwrap().body);
        signed[2] = content_info;
        outer[1] = tlv(0xa0, &seq(&signed));
        frame(&seq(&outer))
    };
    let rdp = crate::format::Format::Rdp;
    let same = with(seq(&[oid(DATA)]));
    assert_eq!(same, frame(&cms));
    verified(same.as_bytes(), rdp).unwrap();
    for content_info in [
        seq(&[oid(cms::TST_INFO)]),
        seq(&[oid(DATA), tlv(0xa0, &tlv(4, &canonical()))]),
    ] {
        let (code, stage, message) = refusal(with(content_info).as_bytes(), rdp);
        assert_eq!((code, stage), (ErrorCode::MalformedCms, Stage::Cms));
        assert!(
            message.contains("must use id-data without embedded content"),
            "{message}"
        );
    }
}

/// RDP-007: a nested signature, here one that is no CMS at all, refuses the
/// file, but a wrong signature of the signer that holds it is told first.
#[test]
fn a_nested_rdp_signature_is_refused_after_its_signer_verifies() {
    let id = identity();
    let file = |wrong: bool| {
        let mut parts = fields(&ec_signer(&id.cert, false));
        if wrong {
            let signature = parts.last_mut().unwrap();
            let signed: Signature = id.key.sign(b"another file");
            *signature = tlv(4, signed.to_der().as_bytes());
        }
        parts.push(tlv(0xa1, &attr(cms::NESTED, vec![5, 0])));
        frame(&envelope(&id.cert, crypto::Hash::Sha256, &seq(&parts), &[]))
    };
    let rdp = crate::format::Format::Rdp;
    let (code, stage, message) = refusal(file(false).as_bytes(), rdp);
    assert_eq!((code, stage), (ErrorCode::MalformedCms, Stage::Cms));
    assert!(message.contains("nested RDP signatures"), "{message}");
    let (code, stage, _) = refusal(file(true).as_bytes(), rdp);
    assert_eq!((code, stage), (ErrorCode::InvalidSignature, Stage::Cms));
}

/// PATH-039 (PATH-T032): `good-rdp-no-aki.rdp` holds the certificates of
/// `good-rdp-server-auth.rdp`, but for one, the signer, which is the good
/// one's without its authorityKeyIdentifier and nothing else.
#[test]
fn the_rdp_signer_without_an_authority_key_identifier_differs_only_by_it() {
    let certificates = |name: &str| {
        let bytes = std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
        let rdp = crate::parse::Rdp::parse(&bytes).unwrap();
        let sd = cms::DetachedData::parse(rdp.signature()).unwrap();
        plain(&sd.certs)
    };
    let good = certificates("good-rdp-server-auth.rdp");
    let bad = certificates("good-rdp-no-aki.rdp");
    assert_eq!(good.len(), bad.len());
    let changed: Vec<_> = good.iter().zip(&bad).filter(|(g, b)| g != b).collect();
    assert_eq!(changed.len(), 1);
    let (good, bad) = changed[0];
    let extensions = good.tbs_certificate.extensions.as_ref().unwrap();
    let at = extensions
        .iter()
        .position(|e| e.extn_id.to_string() == "2.5.29.35")
        .expect("the good RDP signer carries an authorityKeyIdentifier");
    let mut bad = bad.tbs_certificate.clone();
    bad.extensions
        .as_mut()
        .unwrap()
        .insert(at, extensions[at].clone());
    assert_eq!(bad, good.tbs_certificate);
    assert_eq!(
        good.tbs_certificate.subject.to_string(),
        identity().cert.tbs_certificate.subject.to_string()
    );
}

/// RDP-003: the signers that list any usage are
/// `good-rdp-server-auth.rdp`'s with other purposes and nothing else changed.
#[test]
fn the_rdp_any_eku_signers_differ_only_by_their_purposes() {
    let signer = |name: &str| {
        let bytes = std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
        let rdp = crate::parse::Rdp::parse(&bytes).unwrap();
        let sd = cms::DetachedData::parse(rdp.signature()).unwrap();
        let subject = &identity().cert.tbs_certificate.subject;
        plain(&sd.certs)
            .into_iter()
            .find(|c| c.tbs_certificate.subject == *subject)
            .unwrap()
    };
    let good = signer("good-rdp-server-auth.rdp");
    for (name, usages) in [
        ("bad-rdp-any-eku.rdp", &[certificate_paths::ANY_EKU][..]),
        (
            "good-rdp-server-auth-any-eku.rdp",
            &["1.3.6.1.5.5.7.3.1", certificate_paths::ANY_EKU],
        ),
    ] {
        let mut expected = good.clone();
        certificate_paths::extension(
            &mut expected,
            "2.5.29.37",
            false,
            Some(certificate_paths::purposes(usages)),
        );
        assert_eq!(
            signer(name).tbs_certificate,
            expected.tbs_certificate,
            "{name}"
        );
    }
}

/// Where the object `certificate` is held: the text of its SHA-256 is the
/// object's own, so two certificates that give one address are one object,
/// and two made of the same octets apart give two.
pub(super) fn held_at(certificate: &crate::x509::Certificate) -> *const u8 {
    certificate.sha256().as_ptr()
}

/// Whether the two are one object.
pub(super) fn one_object(a: &crate::x509::Certificate, b: &crate::x509::Certificate) -> bool {
    held_at(a) == held_at(b)
}

/// How many certificate objects the verified signatures of `verification`
/// hold between them: their signers, the certificates of their SignedData,
/// their paths, and their timestamps' signers and paths.
pub(super) fn objects_held(verification: &crate::Verification) -> usize {
    let mut held = alloc::collections::BTreeSet::new();
    for signature in verification.verified() {
        held.insert(held_at(signature.signer()));
        held.extend(signature.certificates().iter().map(held_at));
        let paths = [
            signature.path(),
            signature.timestamp().and_then(|timestamp| timestamp.path()),
        ];
        for path in paths.into_iter().flatten() {
            held.extend(path.certificates().iter().map(held_at));
        }
        if let Some(timestamp) = signature.timestamp() {
            held.insert(held_at(timestamp.signer()));
        }
    }
    held.len()
}

/// The signers of an RDP signature share one certificate set, whose objects
/// are built once, not once a signer: `limit-rdp-report-certificates-31.rdp`
/// is `limit-rdp-signers-64.rdp`'s 64 signers with 29 more copies of the
/// signer's certificate, and its result holds exactly 29 more certificate
/// objects, and no verification builds a report of one. Reports built for
/// every signer made the 31-certificate file cost twice as much as the
/// 64-signer one and time out the `verify_trusted` fuzz target as a seed
/// (RDP-T007).
#[test]
fn rdp_signers_share_one_object_of_each_certificate() {
    use crate::report::REPORTS_BUILT;
    let store = trust();
    let options = opts(Some(&store), false);
    let built = |name: &str| {
        let bytes = std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
        REPORTS_BUILT.with(|built| built.set(0));
        let report = crate::verify::verify_inner_budget(
            &bytes,
            &options,
            crate::format::Format::Rdp,
            &crate::verify::budget::Budget::default(),
        )
        .unwrap();
        assert_eq!(report.verified().count(), 64);
        assert_eq!(REPORTS_BUILT.with(core::cell::Cell::get), 0, "{name}");
        objects_held(&report)
    };
    let two = built("limit-rdp-signers-64.rdp");
    let thirty_one = built("limit-rdp-report-certificates-31.rdp");
    assert_eq!(
        thirty_one - two,
        29,
        "the 29 extra copies of the signer's certificate are held once, \
         not once a signer (64 * 29 = 1,856 more when built for each)"
    );
}

/// LIMIT-003: a signature or timestamp is counted before a certificate of it
/// is made an object: with room for none, or for the signer's alone, none is.
#[test]
fn a_certificates_object_is_made_after_its_signature_is_counted() {
    use crate::verify::budget::{Budget, Counter};
    for (name, reports) in [
        ("limit-rdp-report-certificates-31.rdp", 0),
        ("good-rdp-rfc3161.rdp", 1),
        ("good-rdp-countersignature.rdp", 1),
    ] {
        let budget = Budget {
            signatures_and_timestamps: Counter::new("signatures_and_timestamps", reports),
            ..Budget::default()
        };
        let (error, hashed) = failure(name, Some(&trust()), &budget);
        let error = error.unwrap();
        assert_eq!(error.code, crate::domain::ErrorCode::ResourceLimitExceeded);
        assert_eq!(
            error.details()["resource"],
            "signatures_and_timestamps",
            "{name}"
        );
        assert_eq!(hashed, 0, "{name}");
    }
}

/// The signers of an RDP signature hold one copy of the lists their one
/// SignedData gives them all, the certificates and the certificates
/// of other forms, not a copy each (LIMIT-T037): with a copy for each, 64 signers over 2,048 certificates
/// took hundreds of MB. Compared by address on a signature like
/// `limit-rdp-report-certificates-31.rdp`'s, of 64 signers over 30
/// certificates and one OtherCertificateFormat choice, which no fixture
/// holds beside 64 signers.
#[test]
fn rdp_signers_hold_one_copy_of_what_their_signed_data_gives_them_all() {
    let id = identity();
    let copies = vec![id.cert.to_der().unwrap(); 28];
    let other = tlv(0xa3, &[oid(&[42, 3, 4]), vec![5, 0]].concat());
    let file = frame(&envelope(
        &id.cert,
        crypto::Hash::Sha256,
        &ec_signer(&id.cert, false).repeat(64),
        &[copies, vec![other]].concat(),
    ));
    let store = trust();
    let report = crate::verify::verify_inner_budget(
        file.as_bytes(),
        &opts(Some(&store), false),
        crate::format::Format::Rdp,
        &crate::verify::budget::Budget::default(),
    )
    .unwrap();
    assert_eq!(report.verified().count(), 64);
    let first = report.signatures[0].result().unwrap();
    assert_eq!(first.certificates().len(), 30);
    assert_eq!(first.other_certificate_choices().len(), 1);
    for (index, signer) in report.verified().enumerate() {
        assert_eq!(
            signer.certificates().as_ptr(),
            first.certificates().as_ptr(),
            "signer {index} holds its own certificates"
        );
        assert_eq!(
            signer.other_certificate_choices().as_ptr(),
            first.other_certificate_choices().as_ptr(),
            "signer {index} holds its own certificates of other forms"
        );
    }
}

/// The signer that verified before another failed gives every certificate of
/// the SignedData the two share, itself among them, as in a file that
/// verifies.
#[test]
fn a_rejected_rdp_files_verified_signer_gives_its_certificates() {
    let file = include_bytes!("../../../tests/fixtures/bad-rdp-good-then-bad-signers.rdp");
    let options = VerifyOptions::integrity_only(NOW);
    let rejection = crate::verify::verify(file, &options).unwrap_err();
    let [verified, failed] = rejection.signatures() else {
        panic!("{:?}", rejection.signatures());
    };
    assert!(failed.result().is_err());
    let verified = verified.result().unwrap();
    let rdp = crate::parse::Rdp::parse(file).unwrap();
    let carried = cms::DetachedData::parse(rdp.signature()).unwrap().certs;
    let carried: Vec<_> = carried.iter().map(|c| c.object()).collect();
    assert!(!carried.is_empty());
    let digests = |list: &[crate::x509::Certificate]| {
        let digests = list.iter().map(|c| c.sha256().to_owned());
        digests.collect::<Vec<_>>()
    };
    assert_eq!(digests(verified.certificates()), digests(&carried));
    assert!(digests(&carried).contains(&verified.signer().sha256().to_owned()));
}

/// An RFC 3161 token is given its signer's certificates as candidates, which
/// for an RDP signature are the same for every signer: they are handed over
/// without a second copy of the decoded certificate or of its bytes
/// (LIMIT-T037).
#[test]
fn a_decoded_certificate_handed_on_is_not_copied() {
    let held = crate::report::DecodedCertificate::from_certificate(identity().cert.clone());
    let handed = held.clone();
    assert_eq!(held.der().as_ptr(), handed.der().as_ptr());
    assert_eq!(
        held.tbs_certificate.subject.0.as_ptr(),
        handed.tbs_certificate.subject.0.as_ptr()
    );
}

/// The verified signatures of `file`, an RDP signature that verifies
/// trusted. Each holds the objects the result does.
fn trusted_signatures(file: &str) -> Vec<crate::VerifiedSignature> {
    let store = trust();
    crate::verify::verify_inner_budget(
        file.as_bytes(),
        &opts(Some(&store), false),
        crate::format::Format::Rdp,
        &crate::verify::budget::Budget::default(),
    )
    .unwrap()
    .verified()
    .cloned()
    .collect()
}

/// The signers of an RDP signature that name one certificate hold one object
/// of it, which gives its subject, and so do their paths, whose first
/// certificate it is and which end at one root (LIMIT-T039): with a report
/// for each, 64 signers naming one
/// certificate of 8 MB held 2 GB.
#[test]
fn rdp_signers_naming_one_certificate_hold_one_object_of_it() {
    let id = identity();
    let signatures = trusted_signatures(&frame(&envelope(
        &id.cert,
        crypto::Hash::Sha256,
        &ec_signer(&id.cert, false).repeat(64),
        &[],
    )));
    assert_eq!(signatures.len(), 64);
    let first = &signatures[0];
    assert_eq!(first.signer().der(), id.cert.to_der().unwrap());
    assert_eq!(first.signer().subject().display, "CN=rssig test publisher");
    let root = &first.path().unwrap().certificates()[1];
    assert_eq!(root.der(), id.root.to_der().unwrap());
    for (index, signer) in signatures.iter().enumerate() {
        // The subject is read from the object, so one object is one subject.
        assert!(
            one_object(signer.signer(), first.signer()),
            "signer {index} holds its own object of its certificate"
        );
        let chain = signer.path().unwrap().certificates();
        assert_eq!(chain.len(), 2);
        assert!(
            one_object(&chain[0], first.signer()),
            "the path of signer {index} holds its own object of the signer"
        );
        assert!(
            one_object(&chain[1], root),
            "the path of signer {index} holds its own object of the root"
        );
    }
}

/// Signers that name different certificates of one SignedData each give
/// their own, here two that differ in serial number alone, so that neither a
/// shared subject, key nor issuer makes them one (LIMIT-T039).
#[test]
fn rdp_signers_naming_different_certificates_do_not_share_an_object() {
    let id = identity();
    let mut other = id.cert.clone();
    other.tbs_certificate.serial_number = SerialNumber::from(77u32);
    let signature: Signature = id.root_key.sign(&other.tbs_certificate.to_der().unwrap());
    other.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    let signers = [&id.cert, &other, &id.cert].map(|cert| ec_signer(cert, false));
    let signatures = trusted_signatures(&frame(&envelope(
        &id.cert,
        crypto::Hash::Sha256,
        &signers.concat(),
        &[other.to_der().unwrap()],
    )));
    assert_eq!(signatures.len(), 3);
    for (signer, cert) in signatures.iter().zip([&id.cert, &other, &id.cert]) {
        let der = cert.to_der().unwrap();
        assert_eq!(signer.signer().der(), der);
        assert_eq!(
            signer.signer().sha256(),
            crate::domain::hex(&crypto::Hash::Sha256.digest(&der))
        );
        assert_eq!(signer.path().unwrap().certificates()[0].der(), der);
    }
    // Each lists the certificates in the order the SignedData holds them.
    let listed = signatures[0].certificates().iter();
    assert_eq!(
        listed.map(|held| held.der().to_vec()).collect::<Vec<_>>(),
        [&id.cert, &id.root, &other].map(|cert| cert.to_der().unwrap())
    );
    assert!(!one_object(signatures[0].signer(), signatures[1].signer()));
    assert!(one_object(signatures[0].signer(), signatures[2].signer()));
}

/// A certificate of `profile` for a serial number, subject and key, signed by
/// `by`, with the extKeyUsage `usage` if any.
fn issued(
    profile: Profile,
    (serial, subject, key): (u32, &Name, &SigningKey),
    by: &SigningKey,
    usage: Option<&str>,
) -> Certificate {
    let mut builder = CertificateBuilder::new(
        profile,
        SerialNumber::from(serial),
        Validity {
            not_before: tm(NOW - 10000),
            not_after: tm(NOW + 10000),
        },
        subject.clone(),
        SubjectPublicKeyInfo::from_key(*key.verifying_key()).unwrap(),
        by,
    )
    .unwrap();
    if let Some(usage) = usage {
        builder
            .add_extension(&ExtendedKeyUsage(vec![usage.parse().unwrap()]))
            .unwrap();
    }
    builder.build::<p256::ecdsa::DerSignature>().unwrap()
}

/// The unsigned attribute that countersigns `signature` by `tsa`.
fn countersignature(tsa: &Identity, signature: &[u8]) -> Vec<u8> {
    let signing_time = attr(&[42, 134, 72, 134, 247, 13, 1, 9, 5], utc_time(NOW));
    attr(
        cms::COUNTERSIGN,
        signer_info(tsa, signature, None, vec![signing_time], vec![]),
    )
}

/// The signers of an RDP signature may also share the certificates above
/// theirs, and a TSA whose certificate the SignedData carries, named by a
/// countersignature or by an RFC 3161 token that does not carry it. Each has
/// one object between all their paths and timestamps (LIMIT-T039): with a
/// report for each, 64
/// countersignatures naming one certificate of 8 MB held 2 GB, and 64
/// timestamped signers over one path of seven certificates of 60 KB,
/// a file of 0.7 MB, 247 MB.
#[test]
fn rdp_signers_hold_one_object_of_a_shared_issuer_and_authority() {
    let id = identity();
    let tsa = tsa_identity();
    let ca_key = SigningKey::from_bytes((&[60u8; 32]).into()).unwrap();
    let ca_name = Name::from_str("CN=rssig test RDP shared CA").unwrap();
    let ca = issued(
        Profile::SubCA {
            issuer: id.root.tbs_certificate.subject.clone(),
            path_len_constraint: None,
        },
        (80, &ca_name, &ca_key),
        &id.root_key,
        None,
    );
    let below = |serial, like: &Certificate, key: &SigningKey, usage| {
        issued(
            Profile::Leaf {
                issuer: ca_name.clone(),
                enable_key_agreement: false,
                enable_key_encipherment: false,
            },
            (serial, &like.tbs_certificate.subject, key),
            &ca_key,
            Some(usage),
        )
    };
    let leaf = below(81, &id.cert, &id.key, "1.3.6.1.5.5.7.3.3");
    let tsa = Identity {
        cert: below(82, &tsa.cert, &tsa.key, "1.3.6.1.5.5.7.3.8"),
        ..tsa
    };
    let bare = ec_signer(&leaf, false);
    let signature = der::one(fields(&bare).last().unwrap(), 4)
        .unwrap()
        .body
        .to_vec();
    let countersignature = countersignature(&tsa, &signature);
    let info = seq(&[
        vec![2, 1, 1],
        oid(&[42, 3, 4]),
        seq(&[
            sha256_alg(),
            tlv(4, &crypto::Hash::Sha256.digest(&signature)),
        ]),
        vec![2, 1, 1],
        tm(NOW).to_der().unwrap(),
    ]);
    // The token carries the root alone, not its signer's certificate.
    let token = attr(
        cms::RFC3161,
        signed_data_parts(
            &[sha256_alg()],
            seq(&[oid(cms::TST_INFO), tlv(0xa0, &tlv(4, &info))]),
            id.root.to_der().unwrap(),
            token_signer_info(&tsa, &info, vec![], vec![]),
        ),
    );
    let signers = [&countersignature, &token, &countersignature, &token].map(|timestamp| {
        let mut parts = fields(&bare);
        parts.push(tlv(0xa1, timestamp));
        seq(&parts)
    });
    let signatures = trusted_signatures(&frame(&envelope(
        &leaf,
        crypto::Hash::Sha256,
        &signers.concat(),
        &[ca.to_der().unwrap(), tsa.cert.to_der().unwrap()],
    )));
    assert_eq!(signatures.len(), 4);
    let stamp = |index: usize| signatures[index].timestamp().unwrap();
    assert_ne!(stamp(0).kind(), stamp(1).kind());
    let [leaf, ca, authority, root] =
        [&leaf, &ca, &tsa.cert, &id.root].map(|cert| cert.to_der().unwrap());
    let path = signatures[0].path().unwrap().certificates();
    let first = stamp(0);
    assert_eq!(first.signer().der(), authority);
    for (index, signer) in signatures.iter().enumerate() {
        let chain = signer.path().unwrap().certificates();
        let above = stamp(index).path().unwrap().certificates();
        let der = |chain: &[crate::x509::Certificate]| {
            chain.iter().map(|c| c.der().to_vec()).collect::<Vec<_>>()
        };
        assert_eq!(der(chain), [&*leaf, &*ca, &*root]);
        assert_eq!(der(above), [&*authority, &*ca, &*root]);
        for (what, held, shared) in [
            ("the signer's issuer", &chain[1], &path[1]),
            ("the TSA", stamp(index).signer(), first.signer()),
            ("the TSA on its path", &above[0], first.signer()),
            ("the TSA's issuer", &above[1], &path[1]),
            ("the TSA's root", &above[2], &path[2]),
        ] {
            assert!(
                one_object(held, shared),
                "signer {index} holds its own object of {what}"
            );
        }
        // Each path is named by its certificates, in their order, each by
        // the subject and the SHA-256 its object gives (CLI-T021).
        let named: Vec<_> = signer.path().unwrap().named().collect();
        let named_above: Vec<_> = stamp(index).path().unwrap().named().collect();
        for (names, objects) in [(&named, chain), (&named_above, above)] {
            let of_names: Vec<_> = names
                .iter()
                .map(|n| (n.subject.as_deref().map(str::to_owned), &*n.sha256))
                .collect();
            let of_objects: Vec<_> = objects
                .iter()
                .map(|c| (Some(c.subject().display), c.sha256()))
                .collect();
            assert_eq!(of_names, of_objects);
        }
    }
}

/// Of configured roots the path builder cannot tell apart (one name, one key,
/// no constraint), a path names the first configured: either of the two when
/// it is the one given first.
#[test]
fn a_path_ends_at_the_first_configured_of_equal_roots() {
    let id = identity();
    let name = &id.root.tbs_certificate.subject;
    let twin = issued(Profile::Root, (92, name, &id.root_key), &id.root_key, None);
    let (first, second) = (id.root.to_der().unwrap(), twin.to_der().unwrap());
    assert_ne!(first, second);
    let file = include_bytes!("../../../tests/fixtures/good.rdp");
    for roots in [[&first, &second], [&second, &first]] {
        let mut store = TrustStore::default();
        for root in roots {
            store.add_roots(root).unwrap();
        }
        let verification = crate::verify::verify(file, &opts(Some(&store), false)).unwrap();
        let path = verification.verified().next().unwrap().path().unwrap();
        assert_eq!(path.anchor().unwrap().der(), roots[0].as_slice());
    }
}

/// A verification keeps one object of each root its paths end at, and each
/// path lists its own (LIMIT-T039): here the TSA's path ends at one
/// configured root and the signer's, built after it, at the other.
#[test]
fn each_path_reports_the_root_it_ends_at() {
    let id = identity();
    let tsa = tsa_identity();
    let root_key = SigningKey::from_bytes((&[61u8; 32]).into()).unwrap();
    let root_name = Name::from_str("CN=rssig test RDP TSA root").unwrap();
    let tsa_root = issued(Profile::Root, (90, &root_name, &root_key), &root_key, None);
    let tsa = Identity {
        cert: issued(
            Profile::Leaf {
                issuer: root_name,
                enable_key_agreement: false,
                enable_key_encipherment: false,
            },
            (91, &tsa.cert.tbs_certificate.subject, &tsa.key),
            &root_key,
            Some("1.3.6.1.5.5.7.3.8"),
        ),
        ..tsa
    };
    let mut parts = fields(&ec_signer(&id.cert, false));
    let signature = der::one(parts.last().unwrap(), 4).unwrap().body.to_vec();
    parts.push(tlv(0xa1, &countersignature(&tsa, &signature)));
    let file = frame(&envelope(
        &id.cert,
        crypto::Hash::Sha256,
        &seq(&parts),
        &[tsa.cert.to_der().unwrap()],
    ));
    let mut store = trust();
    store.add_roots(&tsa_root.to_der().unwrap()).unwrap();
    let bundle = crate::verify::verify_inner_budget(
        file.as_bytes(),
        &opts(Some(&store), false),
        crate::format::Format::Rdp,
        &crate::verify::budget::Budget::default(),
    )
    .unwrap();
    let signer = bundle.signatures[0].result().unwrap();
    let stamp = signer.timestamp().unwrap();
    for (what, path, root) in [
        ("signer", signer.path(), &id.root),
        ("TSA", stamp.path(), &tsa_root),
    ] {
        assert_eq!(
            path.unwrap().anchor().unwrap().der(),
            root.to_der().unwrap(),
            "the {what}'s path ends at its own root"
        );
    }
}

/// The error verifying the RDP fixture `name` ends with, if any, and how many
/// certificates it hashed, which making an object of one does first.
fn failure(
    name: &str,
    store: Option<&TrustStore>,
    budget: &crate::verify::budget::Budget<'_>,
) -> (Option<crate::domain::VerificationError>, usize) {
    let bytes = std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
    crate::trust::certificates_hashed();
    let format = crate::format::Format::Rdp;
    let result = crate::verify::verify_inner_budget(&bytes, &opts(store, false), format, budget);
    let hashed = crate::trust::certificates_hashed();
    let error = result.err().map(|error| error.downcast().unwrap());
    (error, hashed)
}
