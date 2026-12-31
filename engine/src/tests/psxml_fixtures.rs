//! Inert PowerShell XML text; never load or execute these fixtures.
use super::*;
use base64ct::{Base64, Encoding};
const BODY: &str = "<Types />\r\n";
pub(super) fn block(cms: &[u8]) -> String {
    let encoded = Base64::encode_string(cms);
    let mut text = String::from("\r\n<!-- SIG # Begin signature block -->\r\n");
    for chunk in encoded.as_bytes().chunks(64) {
        text.push_str("<!-- ");
        text.push_str(std::str::from_utf8(chunk).unwrap());
        text.push_str(" -->\r\n");
    }
    text.push_str("<!-- SIG # End signature block -->\r\n");
    text
}
fn signed(body: &str, hash: crypto::Hash) -> String {
    format!(
        "{body}{}",
        block(&powershell_fixtures::cms_for(body, hash, None))
    )
}
/// The PowerShell XML `BODY` signed by the SignedData `cms` builds over its
/// SHA-256 content.
pub(super) fn signed_by(cms: &dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let signature = cms(&powershell_fixtures::content(
        BODY,
        crypto::Hash::Sha256,
        None,
    ));
    format!("{BODY}{}", block(&signature)).into_bytes()
}
pub(super) fn write(out: &mut Generated) {
    let hash = crypto::Hash::Sha256;
    let good = signed(BODY, hash);
    out.put("good-psxml.ps1xml", good.as_bytes());
    // CMS-017: a SignedData with two SignerInfos that would each verify.
    out.put(
        "cms-017-two-signers.ps1xml",
        signed_by(&signature_policy::two_signers),
    );
    out.put("psxml-misnamed.bin", good.as_bytes());
    out.put(
        "bad-psxml-digest.ps1xml",
        good.replacen("Types", "TypeS", 1).as_bytes(),
    );
    out.put(
        "bad-psxml-line-endings.ps1xml",
        good.replacen(BODY, "<Types />\n", 1).as_bytes(),
    );
    out.put(
        "good-psxml-lf.ps1xml",
        signed("<Types />\n", hash).as_bytes(),
    );
    let ascii_bom = signed(&format!("\u{feff}{BODY}"), hash);
    out.put("good-psxml-ascii-bom.ps1xml", ascii_bom.as_bytes());
    out.put(
        "bad-psxml-missing-bom.ps1xml",
        ascii_bom.trim_start_matches('\u{feff}').as_bytes(),
    );
    let unicode = signed("\u{feff}<Types><!-- café 😀 --></Types>\r\n", hash);
    out.put("good-psxml-utf8-bom.ps1xml", unicode.as_bytes());
    out.put(
        "good-psxml-utf16le.ps1xml",
        unicode
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    out.put(
        "good-psxml-utf16be.ps1xml",
        unicode
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect::<Vec<_>>(),
    );
    out.put(
        "bad-psxml-ambiguous-utf8.ps1xml",
        unicode.trim_start_matches('\u{feff}').as_bytes(),
    );
    out.put("unsigned.ps1xml", BODY.as_bytes());
    for (name, text) in [
        (
            "bad-psxml-duplicate.ps1xml",
            format!("{good}{}", &good[BODY.len()..]),
        ),
        (
            "bad-psxml-trailing.ps1xml",
            format!("{good}<!-- unsigned -->\r\n"),
        ),
        (
            "bad-psxml-missing-end.ps1xml",
            good.replace("<!-- SIG # End signature block -->\r\n", ""),
        ),
        (
            "bad-psxml-marker-lf.ps1xml",
            good.replace("\r\n<!-- SIG #", "\n<!-- SIG #"),
        ),
        (
            "bad-psxml-payload-no-crlf.ps1xml",
            good.replace("\r\n<!-- SIG # End", "<!-- SIG # End"),
        ),
        (
            "bad-psxml-comment-end.ps1xml",
            good.replacen(" -->\r\n<!-- SIG # End", "\r\n<!-- SIG # End", 1),
        ),
        (
            "bad-psxml-base64.ps1xml",
            good.replacen("<!-- MI", "<!-- !I", 1),
        ),
    ] {
        out.put(name, text.as_bytes());
    }
    for (name, h) in [
        ("good-psxml-sha384.ps1xml", crypto::Hash::Sha384),
        ("good-psxml-sha512.ps1xml", crypto::Hash::Sha512),
        ("legacy-psxml-sha1.ps1xml", crypto::Hash::Sha1),
    ] {
        out.put(name, signed(BODY, h).as_bytes());
    }
    let cms = powershell_fixtures::cms_for(BODY, hash, None);
    let mut bad = cms.clone();
    *bad.last_mut().unwrap() ^= 1;
    out.put(
        "bad-psxml-cms-signature.ps1xml",
        format!("{BODY}{}", block(&bad)).as_bytes(),
    );
    let mut bad = cms;
    bad.push(0);
    out.put(
        "bad-psxml-cms-trailing.ps1xml",
        format!("{BODY}{}", block(&bad)).as_bytes(),
    );
    out.put(
        "bad-psxml-sip.ps1xml",
        format!(
            "{BODY}{}",
            block(&powershell_fixtures::cms_for(BODY, hash, Some("type")))
        )
        .as_bytes(),
    );
    out.put(
        "bad-psxml-hash-style.ps1xml",
        format!(
            "{BODY}{}",
            powershell_fixtures::block(&powershell_fixtures::cms_for(BODY, hash, None))
        )
        .as_bytes(),
    );
    let mut b = good.as_bytes().to_vec();
    b[0] = 255;
    out.put("bad-psxml-encoding.ps1xml", &b);
    let mut b: Vec<_> = unicode.encode_utf16().flat_map(u16::to_le_bytes).collect();
    b.pop();
    out.put("bad-psxml-odd-utf16.ps1xml", &b);
    for (name, source) in [
        ("good-psxml-nested.ps1xml", "good-nested.exe"),
        ("good-psxml-rfc3161.ps1xml", "good-rfc3161.exe"),
        (
            "good-psxml-countersignature.ps1xml",
            "good-countersignature.exe",
        ),
        (
            "bad-psxml-timestamp-imprint.ps1xml",
            "bad-timestamp-imprint.exe",
        ),
    ] {
        let pe = out.read(source);
        let pe = pe::Pe::parse(&pe).unwrap();
        let cms = msi_fixtures::convert_cms(
            pe.certificate().unwrap(),
            &powershell_fixtures::content(BODY, hash, None),
        );
        out.put(name, format!("{BODY}{}", block(&cms)).as_bytes());
    }
}

#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_psxml_fixtures() {
    regenerate("psxml_fixtures::write");
}
