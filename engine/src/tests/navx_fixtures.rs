//! Deterministic test-only NAVX recipes, independent of the production parser.
use super::*;

fn base() -> Vec<u8> {
    let mut b = vec![0; 40];
    b[..4].copy_from_slice(b"NAVX");
    b[28..32].copy_from_slice(&4u32.to_le_bytes());
    b[36..40].copy_from_slice(b"NAVX");
    b.extend(b"test");
    b
}
fn content(hash: crypto::Hash, fault: &str) -> Vec<u8> {
    content_of(&base(), hash, fault)
}
fn content_of(file: &[u8], hash: crypto::Hash, fault: &str) -> Vec<u8> {
    let mut sip = vec![
        vec![2, 1, 1],
        tlv(
            4,
            &[
                0x12, 0x34, 0x12, 0x34, 0xf8, 0x04, 0, 0, 0x78, 0x1d, 0x12, 0x34, 0x12, 0x34, 0x12,
                0x34,
            ],
        ),
    ];
    sip.extend(vec![vec![2, 1, 0]; 5]);
    match fault {
        "sip-version" => sip[0] = vec![2, 1, 2],
        // NAVX-003: a UUID is 16 octets.
        "sip-uuid" => sip[1] = tlv(4, &[0; 15]),
        // NAVX-003: the UUID rssig asks of an MSI package.
        "msi-uuid" => {
            sip[1] = tlv(
                4,
                &[
                    0xf1, 0x10, 0x0c, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
                ],
            );
        }
        // NAVX-003: the value in Microsoft_Tests-Local.app of Business
        // Central 25.3 (build 29378), which names no SIP.
        "other-uuid" => {
            sip[1] = tlv(
                4,
                &[
                    0x90, 0x45, 0x65, 0x05, 0x6c, 0x05, 0, 0, 0x98, 0xcd, 0xc9, 0x04, 0, 0, 0, 0,
                ],
            );
        }
        "sip-reserved" => sip[2] = vec![2, 1, 1],
        _ => {}
    }
    let alg = match hash {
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
    let ty = if fault == "sip-type" { 25 } else { 30 };
    seq(&[
        seq(&[oid(&[43, 6, 1, 4, 1, 130, 55, 2, 1, ty]), seq(&sip)]),
        seq(&[alg, tlv(4, &hash.digest(file))]),
    ])
}
fn attach(cms: &[u8]) -> Vec<u8> {
    attach_to(base(), cms)
}
fn attach_to(mut b: Vec<u8>, cms: &[u8]) -> Vec<u8> {
    let end = b.len() as u32;
    b.extend(b"NXSB");
    b.extend(cms);
    b.extend(end.to_le_bytes());
    b.extend(b"NXSB");
    b
}
/// The NAVX file signed by the SignedData `cms` builds over its SHA-256
/// content.
pub(super) fn signed_by(cms: &dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    attach(&cms(&content(crypto::Hash::Sha256, "")))
}
/// A NAVX file of `payload`, signed as [`signed_by`] says.
#[cfg(feature = "path-differential")]
pub(super) fn signed_of(payload: &[u8], cms: &dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let mut file = base()[..40].to_vec();
    file[28..32].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    file.extend(payload);
    let signature = cms(&content_of(&file, crypto::Hash::Sha256, ""));
    attach_to(file, &signature)
}
pub(super) fn write(out: &mut Generated) {
    out.put("unsigned.navx", base());
    // CMS-017: a SignedData with two SignerInfos that would each verify.
    out.put(
        "cms-017-two-signers.navx",
        signed_by(&signature_policy::two_signers),
    );
    for (name, hash, fault) in [
        ("good.navx", crypto::Hash::Sha256, ""),
        ("good-navx-sha384.navx", crypto::Hash::Sha384, ""),
        ("good-navx-sha512.navx", crypto::Hash::Sha512, ""),
        ("legacy-navx-sha1.navx", crypto::Hash::Sha1, ""),
        ("bad-navx-sip-type.navx", crypto::Hash::Sha256, "sip-type"),
        (
            "bad-navx-sip-version.navx",
            crypto::Hash::Sha256,
            "sip-version",
        ),
        ("bad-navx-sip-uuid.navx", crypto::Hash::Sha256, "sip-uuid"),
        ("good-navx-msi-uuid.navx", crypto::Hash::Sha256, "msi-uuid"),
        (
            "good-navx-other-uuid.navx",
            crypto::Hash::Sha256,
            "other-uuid",
        ),
        (
            "bad-navx-sip-reserved.navx",
            crypto::Hash::Sha256,
            "sip-reserved",
        ),
    ] {
        // CMS-018: the signer digests with the content's algorithm.
        out.put(name, attach(&signed_with(hash, content(hash, fault))));
    }
    let good = out.read("good.navx");
    for (name, at) in [
        ("digest", 40),
        ("header", 36),
        ("size", 28),
        ("block", 44),
        ("offset", good.len() - 8),
        ("trailer", good.len() - 1),
        ("cms-signature", good.len() - 9),
    ] {
        let mut b = good.clone();
        b[at] ^= 1;
        out.put(format!("bad-navx-{name}.navx"), &b);
    }
    for (fault, source) in [
        ("nested", "good-nested.exe"),
        ("rfc3161", "good-rfc3161.exe"),
        ("countersignature", "good-countersignature.exe"),
        ("bad-nested", "bad-nested-signature.exe"),
        ("timestamp-imprint", "bad-timestamp-imprint.exe"),
    ] {
        let pe = out.read(source);
        let pe = pe::Pe::parse(&pe).unwrap();
        let sig = msi_fixtures::convert_cms(
            pe.certificate().unwrap(),
            &content(crypto::Hash::Sha256, ""),
        );
        let prefix = if fault.starts_with("bad") || fault == "timestamp-imprint" {
            "bad"
        } else {
            "good"
        };
        out.put(format!("{prefix}-navx-{fault}.navx"), attach(&sig));
    }
    let mut sig = good[48..good.len() - 8].to_vec();
    sig.push(0);
    out.put("bad-navx-cms-trailing.navx", attach(&sig));
    let mut framing_and_digest = attach(&sig);
    framing_and_digest[40] ^= 1;
    out.put("bad-navx-framing-and-digest.navx", &framing_and_digest);
    out.put("bad-navx-malformed-cms.navx", attach(&[0, 0]));
    let mut b = good.clone();
    b.push(0);
    out.put("bad-navx-trailing.navx", &b);
    out.put("bad-navx-truncated.navx", &good[..39]);
    out.put("navx-misnamed.ps1", &good);
}

#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_navx_fixtures() {
    regenerate("navx_fixtures::write");
}
