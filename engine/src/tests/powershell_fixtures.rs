//! Test-only script recipes; never execute fixture scripts.
use super::*;
use base64ct::{Base64, Encoding};

pub(super) const BODY: &str = "# rssig test-only\r\n# café 😀\r\n";
const UUID: &[u8] = &[
    0x1f, 0xcc, 0x3b, 0x60, 0x59, 0x4b, 0x08, 0x4e, 0xb7, 0x24, 0xd2, 0xc6, 0x29, 0x7e, 0xf3, 0x51,
];
fn algorithm(hash: crypto::Hash) -> Vec<u8> {
    match hash {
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
    }
}
pub(super) fn content(body: &str, hash: crypto::Hash, fault: Option<&str>) -> Vec<u8> {
    let input: Vec<u8> = body.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut sip = vec![
        vec![2, 3, 1, 0, 0],
        tlv(4, UUID),
        vec![2, 1, 0],
        vec![2, 1, 0],
        vec![2, 1, 0],
        vec![2, 1, 0],
        vec![2, 1, 0],
    ];
    match fault {
        Some("version") => sip[0] = vec![2, 1, 1],
        Some("uuid") => sip[1] = tlv(4, &[0; 16]),
        Some("reserved") => sip[2] = vec![2, 1, 1],
        _ => {}
    }
    let sip_oid = if fault == Some("type") {
        oid(&[43, 6, 1, 4, 1, 130, 55, 2, 1, 15])
    } else {
        oid(&[43, 6, 1, 4, 1, 130, 55, 2, 1, 30])
    };
    seq(&[
        seq(&[sip_oid, seq(&sip)]),
        seq(&[algorithm(hash), tlv(4, &hash.digest(&input))]),
    ])
}
pub(super) fn cms_for(body: &str, hash: crypto::Hash, fault: Option<&str>) -> Vec<u8> {
    // CMS-018: the signer digests with the content's algorithm.
    signed_with(hash, content(body, hash, fault))
}
pub(super) fn block(signature: &[u8]) -> String {
    let mut block = String::from("\r\n# SIG # Begin signature block\r\n");
    let b64 = Base64::encode_string(signature);
    for chunk in b64.as_bytes().chunks(64) {
        block.push_str("# ");
        block.push_str(std::str::from_utf8(chunk).unwrap());
        block.push_str("\r\n");
    }
    block.push_str("# SIG # End signature block\r\n");
    block
}
/// The script `BODY` signed by the SignedData `cms` builds over its SHA-256
/// content.
pub(super) fn signed_by(cms: &dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let signature = cms(&content(BODY, crypto::Hash::Sha256, None));
    format!("{BODY}{}", block(&signature)).into_bytes()
}
pub(super) fn write(out: &mut Generated) {
    let signature = cms_for(BODY, crypto::Hash::Sha256, None);
    let good = format!("{BODY}{}", block(&signature));
    out.put("good-powershell.ps1", good.as_bytes());
    // CMS-017: a SignedData with two SignerInfos that would each verify.
    out.put(
        "cms-017-two-signers.ps1",
        signed_by(&signature_policy::two_signers),
    );
    out.put(
        "bad-powershell-payload-no-crlf.ps1",
        good.replace(
            "\r\n# SIG # End signature block",
            "# SIG # End signature block",
        )
        .as_bytes(),
    );
    out.put(
        "powershell-binary-precedence.ps1",
        out.read("good-pe64.exe"),
    );
    out.put("good-powershell.psm1", good.as_bytes());
    out.put("good-powershell.psd1", good.as_bytes());
    out.put("powershell-misnamed.bin", good.as_bytes());
    out.put(
        "bad-powershell-digest.ps1",
        good.replacen("test-only", "Test-only", 1).as_bytes(),
    );
    out.put(
        "bad-powershell-line-endings.ps1",
        good.replacen(BODY, &BODY.replace("\r\n", "\n"), 1)
            .as_bytes(),
    );
    let mut bad_sig = signature.clone();
    *bad_sig.last_mut().unwrap() ^= 1;
    out.put(
        "bad-powershell-cms-signature.ps1",
        format!("{BODY}{}", block(&bad_sig)).as_bytes(),
    );
    for (name, body) in [
        ("good-powershell-lf.ps1", BODY.replace("\r\n", "\n")),
        ("good-powershell-no-newline.ps1", "# test-only".into()),
        ("good-powershell-empty.ps1", String::new()),
    ] {
        out.put(
            name,
            format!(
                "{body}{}",
                block(&cms_for(&body, crypto::Hash::Sha256, None))
            )
            .as_bytes(),
        );
    }
    let bom_body = format!("\u{feff}{BODY}");
    let bom_good = format!(
        "{bom_body}{}",
        block(&cms_for(&bom_body, crypto::Hash::Sha256, None))
    );
    out.put("good-powershell-utf8-bom.ps1", bom_good.as_bytes());
    out.put(
        "good-powershell-utf16le.ps1",
        bom_good
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    out.put(
        "good-powershell-utf16be.ps1",
        bom_good
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect::<Vec<_>>(),
    );
    out.put(
        "bad-powershell-missing-bom.ps1",
        bom_good.trim_start_matches('\u{feff}').as_bytes(),
    );
    for (name, hash) in [
        ("good-powershell-sha384.ps1", crypto::Hash::Sha384),
        ("good-powershell-sha512.ps1", crypto::Hash::Sha512),
        ("legacy-powershell-sha1.ps1", crypto::Hash::Sha1),
    ] {
        out.put(
            name,
            format!("{BODY}{}", block(&cms_for(BODY, hash, None))).as_bytes(),
        );
    }
    for fault in ["version", "uuid", "reserved", "type"] {
        out.put(
            format!("bad-powershell-sip-{fault}.ps1"),
            format!(
                "{BODY}{}",
                block(&cms_for(BODY, crypto::Hash::Sha256, Some(fault)))
            )
            .as_bytes(),
        );
    }
    for (name, source) in [
        ("good-powershell-nested.ps1", "good-nested.exe"),
        ("good-powershell-rfc3161.ps1", "good-rfc3161.exe"),
        (
            "good-powershell-countersignature.ps1",
            "good-countersignature.exe",
        ),
        (
            "bad-powershell-timestamp-imprint.ps1",
            "bad-timestamp-imprint.exe",
        ),
        ("bad-powershell-nested.ps1", "bad-nested-signature.exe"),
    ] {
        let pe_bytes = out.read(source);
        let pe = pe::Pe::parse(&pe_bytes).unwrap();
        let cms = msi_fixtures::convert_cms(
            pe.certificate().unwrap(),
            &content(BODY, crypto::Hash::Sha256, None),
        );
        out.put(name, format!("{BODY}{}", block(&cms)).as_bytes());
    }
    out.put("unsigned-powershell.ps1", BODY.as_bytes());
    out.put(
        "bad-powershell-duplicate.ps1",
        format!("{good}{}", block(&signature)).as_bytes(),
    );
    out.put(
        "bad-powershell-trailing.ps1",
        format!("{good}# appended\r\n").as_bytes(),
    );
    out.put(
        "bad-powershell-missing-end.ps1",
        good.replace("# SIG # End signature block\r\n", "")
            .as_bytes(),
    );
    out.put(
        "bad-powershell-missing-begin.ps1",
        good.replace("# SIG # Begin signature block\r\n", "")
            .as_bytes(),
    );
    out.put(
        "bad-powershell-marker-lf.ps1",
        good.replace("\r\n# SIG #", "\n# SIG #").as_bytes(),
    );
    out.put(
        "bad-powershell-base64.ps1",
        good.replacen("# MI", "# !I", 1).as_bytes(),
    );
    out.put(
        "bad-powershell-comment.ps1",
        good.replacen("# MI", "  MI", 1).as_bytes(),
    );
    out.put(
        "bad-powershell-empty-signature.ps1",
        format!("{BODY}{}", block(&[])).as_bytes(),
    );
    let mut cms_trailer = signature.clone();
    cms_trailer.push(0);
    out.put(
        "bad-powershell-cms-trailing.ps1",
        format!("{BODY}{}", block(&cms_trailer)).as_bytes(),
    );
    out.put(
        "bad-powershell-malformed-cms.ps1",
        format!("{BODY}{}", block(&[0, 0])).as_bytes(),
    );
    // PS-005: after a byte order mark; without one it is PS-010's.
    let mut utf8 = bom_good.as_bytes().to_vec();
    utf8[3] = 255;
    out.put("bad-powershell-utf8.ps1", &utf8);
    let mut utf16: Vec<_> = bom_good.encode_utf16().flat_map(u16::to_le_bytes).collect();
    utf16.pop();
    out.put("bad-powershell-odd-utf16.ps1", &utf16);
    let mut utf16: Vec<_> = bom_good.encode_utf16().flat_map(u16::to_le_bytes).collect();
    utf16[2..4].copy_from_slice(&0xd800u16.to_le_bytes());
    out.put("bad-powershell-surrogate.ps1", &utf16);
    out.put(
        "bad-powershell-no-utf16-bom.ps1",
        good.encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    // PS-010: `BODY` in UTF-8, signed as the Windows-1252 text of its bytes.
    let read = BODY.replace("é 😀", "Ã© ðŸ˜€");
    let of_read = content(&read, crypto::Hash::Sha256, None);
    let signature = signed_with(crypto::Hash::Sha256, of_read.clone());
    out.put(
        "good-powershell-windows1252-of-utf8.ps1",
        format!("{BODY}{}", block(&signature)).as_bytes(),
    );
    // Two signatures of one algorithm, and one of another.
    let other = cms_for(&read, crypto::Hash::Sha384, None);
    let nested = attr(crate::cms::NESTED, [signature.clone(), other].concat());
    let nested = signed_with_unsigned(crypto::Hash::Sha256, of_read, vec![nested]);
    out.put(
        "good-powershell-windows1252-nested.ps1",
        format!("{BODY}{}", block(&nested)).as_bytes(),
    );
    // Text saved in the code page, which is not UTF-8; and one byte changed.
    let (before, after) = ("# rssig test-only\r\n# caf", "\r\n");
    let read = format!("{before}é{after}");
    let signature = block(&cms_for(&read, crypto::Hash::Sha256, None));
    for (name, byte) in [
        ("good-powershell-windows1252.ps1", 0xe9),
        ("bad-powershell-windows1252-digest.ps1", 0xe8),
    ] {
        let bytes = [
            before.as_bytes(),
            &[byte],
            after.as_bytes(),
            signature.as_bytes(),
        ];
        out.put(name, bytes.concat());
    }
}

/// PS-003: the signed content names the PowerShell SIP, and each field that
/// differs alone is refused.
#[test]
fn each_field_of_the_powershell_sip_identity_is_checked_alone() {
    let zero = vec![2, 1, 0];
    let good: Vec<Vec<u8>> = [
        vec![vec![2, 3, 1, 0, 0], tlv(4, UUID)],
        vec![zero.clone(); 5],
    ]
    .concat();
    let sip = oid(&[43, 6, 1, 4, 1, 130, 55, 2, 1, 30]);
    let read = |data: Vec<u8>| {
        let digest = seq(&[algorithm(crypto::Hash::Sha256), tlv(4, &[0; 32])]);
        let signature = signed_with(crypto::Hash::Sha256, seq(&[data, digest]));
        let parsed = crate::cms::SignedData::parse(&signature).unwrap();
        match parsed.script_digest() {
            Ok(_) => "accepted".to_owned(),
            Err(e) => format!("{e:#}"),
        }
    };
    assert_eq!(read(seq(&[sip.clone(), seq(&good)])), "accepted");
    // The type of a PE image, over the same value.
    let other = oid(&[43, 6, 1, 4, 1, 130, 55, 2, 1, 15]);
    assert_eq!(
        read(seq(&[other, seq(&good)])),
        "invalid PowerShell SIP type"
    );
    // A SET in place of each SEQUENCE, over the same fields.
    let set = |fields: &[Vec<u8>]| tlv(0x31, &fields.concat());
    let no_sequence = "expected DER tag 0x30, got 0x31";
    assert_eq!(read(set(&[sip.clone(), seq(&good)])), no_sequence);
    assert_eq!(read(seq(&[sip.clone(), set(&good)])), no_sequence);
    for (field, value, message) in [
        // The version of the MSI SIP.
        (0, vec![2, 1, 1], "unsupported PowerShell SIP version"),
        (1, tlv(4, &[0; 16]), "invalid PowerShell SIP UUID"),
        (1, tlv(4, &UUID[..15]), "invalid PowerShell SIP UUID"),
        (2, vec![2, 1, 1], "invalid PowerShell SIP reserved field"),
        (3, vec![2, 1, 1], "invalid PowerShell SIP reserved field"),
        (4, vec![2, 1, 1], "invalid PowerShell SIP reserved field"),
        (5, vec![2, 1, 1], "invalid PowerShell SIP reserved field"),
        (6, vec![2, 1, 1], "invalid PowerShell SIP reserved field"),
        // The right value under another tag.
        (0, tlv(4, &[1, 0, 0]), "expected DER tag 0x2, got 0x4"),
        (1, tlv(2, UUID), "expected DER tag 0x4, got 0x2"),
        (2, tlv(4, &[0]), "expected DER tag 0x2, got 0x4"),
    ] {
        let mut fields = good.clone();
        fields[field] = value;
        assert_eq!(read(seq(&[sip.clone(), seq(&fields)])), message, "{field}");
    }
    // A field more or fewer, and a third member beside the type and the value.
    let more = [good.clone(), vec![zero.clone()]].concat();
    for (data, message) in [
        (
            vec![sip.clone(), seq(&more)],
            "expected 7 DER fields, got 8",
        ),
        (
            vec![sip.clone(), seq(&good[..6])],
            "expected 7 DER fields, got 6",
        ),
        (vec![sip, seq(&good), zero], "expected 2 DER fields, got 3"),
    ] {
        assert_eq!(read(seq(&data)), message);
    }
}

#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_powershell_fixtures() {
    regenerate("powershell_fixtures::write");
}
