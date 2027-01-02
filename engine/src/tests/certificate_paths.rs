//! PATH-T001 maintenance builders: public deterministic keys, inert signed PE files.
use super::*;
use crate::x509_model::Extension;
use ::der::asn1::{ObjectIdentifier, OctetString};
use x509_cert::ext::pkix::BasicConstraints;

/// CRL-T001 distribution-point fixtures. First the single-point signer: the point
/// it lists, another point, and the issuer CRL partitions as (label, scope,
/// revokes the leaf). `point_forms`, `scope_forms` and `root_scope_forms` below
/// hold the other signer and CRL forms.
const LISTED_POINT: &str = "http://crl.invalid/sec10-a.crl";
const OTHER_POINT: &str = "http://crl.invalid/sec10-b.crl";
const SCOPED_LEAF_SERIAL: u32 = 121;
/// The listed point with its scheme and host in upper case: a different URI.
const CASE_POINT: &str = "HTTP://CRL.INVALID/sec10-a.crl";
/// The three URIs the `multi` signer lists across two points.
const MULTI_POINTS: [&str; 3] = [
    "http://crl.invalid/sec10-c.crl",
    "http://crl.invalid/sec10-d.crl",
    "http://crl.invalid/sec10-e.crl",
];
/// The point the `crl-ca-crl-dp` intermediate lists.
const ISSUER_POINT: &str = "http://crl.invalid/sec10-issuer.crl";
/// CRL-T126: the URI the `crl-leaf-issuer-alt` signer's issuerAltName holds;
/// it lists no distribution point.
const ISSUER_ALT_POINT: &str = "http://crl.invalid/sec10-issuer-alt.crl";
/// CRL-T126: the serial of the `crl-leaf-issuer-alt` signer.
const ISSUER_ALT_SERIAL: u32 = 133;
/// CRL-T130: the serial of the `crl-leaf-issuer-alt-x400` signer, whose
/// issuerAltName holds an x400Address before that URI.
const ISSUER_ALT_X400_SERIAL: u32 = 145;
/// CRL-T130: the serial of the `crl-leaf-issuer-alt-underscore` signer, whose
/// issuerAltName holds an x400Address and `CN=Acme_CA` as a PrintableString,
/// which has no underscore.
const ISSUER_ALT_UNDERSCORE_SERIAL: u32 = 146;
/// PATH-T069: the serial of the `crl-leaf-issuer-alt-not-utf8` signer, whose
/// issuerAltName holds a name that is no Unicode text before that URI.
const ISSUER_ALT_NOT_UTF8_SERIAL: u32 = 154;
/// CRL-T130: the serial of the `crl-leaf-crl-dp-underscore-reasons` signer,
/// whose point has reasons and is that PrintableString name.
const POINT_UNDERSCORE_SERIAL: u32 = 147;
/// CRL-T147: the serial of the `crl-leaf-crl-dp-underscore` signer, whose point
/// is that PrintableString name alone.
const PLAIN_UNDERSCORE_SERIAL: u32 = 148;
/// CRL-T147: the serials of the intermediate `CN=SEC-06 Acme_CA`, a UTF8String,
/// and of its two signers ([`underscore_issuer_signers`]).
const UNDERSCORE_ISSUER_SERIAL: u32 = 151;
const UNDERSCORE_ISSUED_SERIAL: u32 = 152;
const UNDERSCORE_POINTS_SERIAL: u32 = 153;
/// The PATH-T001 issuer certificate's serial, revoked by
/// `crl-path-root-revoked-issuer.crl`.
const ISSUER_SERIAL: u32 = 110;
/// PATH-013: the extensions rssig or webpki decode in a path certificate,
/// each given a value that is one well-formed DER element of the wrong type.
const MALFORMED_EXTENSIONS: [(&str, &str); 8] = [
    ("bc", "2.5.29.19"),
    ("ku", "2.5.29.15"),
    ("eku", "2.5.29.37"),
    ("san", "2.5.29.17"),
    ("nc", "2.5.29.30"),
    ("crldp", "2.5.29.31"),
    ("ski", "2.5.29.14"),
    ("aki", "2.5.29.35"),
];
/// PATH-014: the certificate that repeats an extension, a label and the
/// extension. webpki keeps basicConstraints and subjectAltName and rejects
/// their repeat itself; the report decodes basicConstraints and not
/// subjectAltName. 1.2.3.4.5 is an extension nothing decodes.
const REPEATED_EXTENSIONS: [(&str, &str, &str); 6] = [
    ("leaf", "ski", "2.5.29.14"),
    ("leaf", "eku", "2.5.29.37"),
    ("leaf", "unfamiliar", "1.2.3.4.5"),
    ("ca", "ski", "2.5.29.14"),
    ("ca", "bc", "2.5.29.19"),
    ("ca", "san", "2.5.29.17"),
];
/// PATH-014 with PATH-013: the certificate that repeats its
/// authorityKeyIdentifier and, at an earlier position, has a
/// subjectKeyIdentifier that does not decode.
const BOTH_DEFECTS: [&str; 2] = ["leaf", "ca"];
/// PATH-006: the signedCertificateTimestampList extension (RFC 6962 section
/// 3.3). rssig does not process SCTs, so a critical one must fail the path;
/// webpki 0.103.17 accepts it, and 0.103.16 rejects it as it rejects any
/// extension it does not keep.
pub(super) const SCT_LIST_OID: &str = "1.3.6.1.4.1.11129.2.4.2";
/// The value of an SCT list extension: an OCTET STRING holding a TLS-encoded
/// SignedCertificateTimestampList with one v1 SCT (RFC 6962 section 3.2)
/// from a made-up log, whose signature nothing checks.
pub(super) fn sct_list() -> Vec<u8> {
    let mut sct = vec![0u8];
    sct.extend([0x5a; 32]);
    sct.extend(1_800_000_000_000u64.to_be_bytes());
    sct.extend([0, 0]);
    sct.extend([4, 3]);
    sct.extend([0, 2, 0x30, 0x00]);
    let len = u16::try_from(sct.len()).unwrap();
    let mut list = (len + 2).to_be_bytes().to_vec();
    list.extend(len.to_be_bytes());
    list.extend(sct);
    tlv(4, &list)
}
/// SEQUENCE { NULL }: none of the extensions above decodes from it.
const MALFORMED_VALUE: [u8; 4] = [0x30, 0x02, 0x05, 0x00];
/// PATH-T016: a nameConstraints that excludes one otherName, whose value holds
/// a NULL where its type-id belongs.
fn undecodable_other_name() -> Vec<u8> {
    seq(&[tlv(0xa1, &seq(&[tlv(0xa0, &[5, 0])]))])
}
/// PATH-T016: an extKeyUsage of codeSigning and `2b 06 01 05 05 07 03 80 08`,
/// timeStamping with a padded arc, which is no DER OID (PATH-033).
fn padded_purpose() -> Vec<u8> {
    seq(&[
        tlv(
            6,
            ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3").as_bytes(),
        ),
        tlv(6, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x80, 0x08]),
    ])
}
const PARTITIONS: [(&str, &str, bool); 5] = [
    ("match", LISTED_POINT, false),
    ("match-revoked", LISTED_POINT, true),
    ("other", OTHER_POINT, false),
    ("other-revoked", OTHER_POINT, true),
    ("case", CASE_POINT, false),
];

/// cRLDistributionPoints with exactly one DistributionPoint naming
/// `LISTED_POINT`. A DistributionPoint that has only a fullName encodes like an
/// issuingDistributionPoint that has only a fullName.
fn listed_points() -> Vec<u8> {
    one_point(LISTED_POINT)
}

/// cRLDistributionPoints with exactly one DistributionPoint naming one URI.
fn one_point(value: &str) -> Vec<u8> {
    seq(&[seq(&[full_name(&[uri(value)])])])
}

use super::{dp_full_name as full_name, uri_general_name as uri};

/// `[0] distributionPoint` holding nameRelativeToCRLIssuer `CN=sec10`.
fn relative_name() -> Vec<u8> {
    relative_name_of("sec10")
}

/// `[0] distributionPoint` holding nameRelativeToCRLIssuer `CN=<common_name>`.
fn relative_name_of(common_name: &str) -> Vec<u8> {
    let cn = seq(&[tlv(6, &[0x55, 4, 3]), tlv(0x0c, common_name.as_bytes())]);
    tlv(0xa0, &tlv(0xa1, &cn))
}

/// LIMIT-T018: cRLDistributionPoints of `count` issuer-relative points,
/// `CN=sec10-1` and so on, the last of them the `relative` signer's
/// (`relative_name`).
fn relative_points(count: usize) -> Vec<u8> {
    let points: Vec<Vec<u8>> = (1..count)
        .map(|n| relative_name_of(&format!("sec10-{n}")))
        .chain([relative_name()])
        .map(|name| seq(&[name]))
        .collect();
    seq(&points)
}

/// A directoryName GeneralName: the PATH-T001 issuer's DN followed by `CN=sec10`.
fn expanded_relative_name() -> Vec<u8> {
    expanded_relative_name_with("sec10")
}

/// The issuer's name followed by an RDN of the commonName `last`, as a
/// directoryName.
fn expanded_relative_name_with(last: &str) -> Vec<u8> {
    let issuer = name("issuer").to_der().unwrap();
    let cn = seq(&[tlv(6, &[0x55, 4, 3]), tlv(0x0c, last.as_bytes())]);
    let mut rdns = der::one(&issuer, 0x30).unwrap().body.to_vec();
    rdns.extend(tlv(0x31, &cn));
    tlv(0xa4, &tlv(0x30, &rdns))
}

/// CRL-T001 signers with other cRLDistributionPoints forms, as (label, serial,
/// extension value). Each is `crl-leaf-crl-dp-{label}.exe`.
fn point_forms() -> Vec<(&'static str, u32, Vec<u8>)> {
    let dns = tlv(0x82, b"crl.invalid");
    let reasons = tlv(0x81, &[6, 0x40]);
    let crl_issuer = tlv(0xa2, &tlv(0xa4, &name("upper").to_der().unwrap()));
    vec![
        // Two points; the second has two names.
        (
            "multi",
            122,
            seq(&[
                seq(&[full_name(&[uri(MULTI_POINTS[0])])]),
                seq(&[full_name(&[uri(MULTI_POINTS[1]), uri(MULTI_POINTS[2])])]),
            ]),
        ),
        // A dNSName, which is not a URI.
        ("dns", 123, seq(&[seq(&[full_name(&[dns])])])),
        ("relative", 124, seq(&[seq(&[relative_name()])])),
        // LIMIT-T018: the most issuer-relative points OpenSSL expands, and one
        // more; the last is the `relative` signer's.
        ("relative-16", 136, relative_points(16)),
        ("relative-17", 137, relative_points(17)),
        // The listed URI, but partitioned by reason (keyCompromise).
        (
            "reasons",
            125,
            seq(&[seq(&[full_name(&[uri(LISTED_POINT)]), reasons])]),
        ),
        // The listed URI, but naming another CRL issuer (an indirect CRL).
        (
            "crl-issuer",
            126,
            seq(&[seq(&[full_name(&[uri(LISTED_POINT)]), crl_issuer])]),
        ),
        // An https URI: the engine passes it to the source, which decides.
        (
            "https",
            128,
            seq(&[seq(&[full_name(&[uri("https://crl.invalid/sec10-a.crl")])])]),
        ),
        // CRL-T126: a directoryName, the one the `relative` signer's
        // issuer-relative name expands to.
        (
            "dirname",
            131,
            seq(&[seq(&[full_name(&[expanded_relative_name()])])]),
        ),
        // CRL-T126: the issuer's own name, partitioned by reason
        // (keyCompromise): the point matches a partition named after the
        // issuer, which then covers that reason only.
        (
            "issuer-name-reasons",
            134,
            seq(&[seq(&[
                full_name(&[issuer_directory_name()]),
                tlv(0x81, &[6, 0x40]),
            ])]),
        ),
        // CRL-T126: the listed URI, with a cRLIssuer that names the
        // signer's own issuer, the issuer of its CRLs.
        (
            "crl-issuer-self",
            132,
            seq(&[seq(&[
                full_name(&[uri(LISTED_POINT)]),
                tlv(0xa2, &tlv(0xa4, &name("issuer").to_der().unwrap())),
            ])]),
        ),
        // A reason-partitioned point, then the listed URI as a plain point.
        (
            "mixed",
            127,
            seq(&[
                seq(&[full_name(&[uri(MULTI_POINTS[0])]), tlv(0x81, &[6, 0x40])]),
                seq(&[full_name(&[uri(LISTED_POINT)])]),
            ]),
        ),
        // CRL-T147: `CN=Acme_CA` as a PrintableString, which has no
        // underscore: a point, and one with the reason keyCompromise.
        (
            "underscore",
            PLAIN_UNDERSCORE_SERIAL,
            seq(&[seq(&[full_name(&[underscore_name(0x13)])])]),
        ),
        (
            "underscore-reasons-alone",
            149,
            seq(&[seq(&[
                full_name(&[underscore_name(0x13)]),
                tlv(0x81, &[6, 0x40]),
            ])]),
        ),
    ]
}

/// CRL-T147: the directoryName `CN=Acme_CA`, its value of the string type
/// `tag`.
fn underscore_name(tag: u8) -> Vec<u8> {
    common_name_general_name(tag, b"Acme_CA")
}

/// CRL-T147: the name of the intermediate `SEC-06 Acme_CA` as a
/// PrintableString, which OpenSSL finds equal to its UTF8String and rssig does
/// not.
fn underscore_issuer_printable() -> Name {
    printable_name(&name("Acme_CA"))
}

/// CRL-T147: the signers the intermediate `SEC-06 Acme_CA` issued, as (file,
/// serial, cRLDistributionPoints): one that lists no point, and one of 17
/// issuer-relative points whose cRLIssuer is the intermediate's name as a
/// PrintableString, then the listed URI.
fn underscore_issuer_signers() -> [(&'static str, u32, Option<Vec<u8>>); 2] {
    let printable = tlv(0xa4, &underscore_issuer_printable().to_der().unwrap());
    let points: Vec<Vec<u8>> = (1..=17)
        .map(|n| {
            let name = relative_name_of(&format!("sec10-{n}"));
            seq(&[name, tlv(0xa2, &printable)])
        })
        .chain([seq(&[full_name(&[uri(LISTED_POINT)])])])
        .collect();
    [
        ("crl-underscore-issuer-leaf", UNDERSCORE_ISSUED_SERIAL, None),
        (
            "crl-underscore-issuer-leaf-relative-17",
            UNDERSCORE_POINTS_SERIAL,
            Some(seq(&points)),
        ),
    ]
}

/// A CRL as (file, issuer, issuingDistributionPoint, revoked serials).
type IssuedCrl = (&'static str, Name, Option<Vec<u8>>, &'static [u32]);

/// CRL-T147: the CRLs of the intermediate `SEC-06 Acme_CA`.
fn underscore_issuer_crls() -> [IssuedCrl; 4] {
    let listed = seq(&[full_name(&[uri(LISTED_POINT)])]);
    [
        ("crl-underscore-issuer.crl", name("Acme_CA"), None, &[]),
        (
            "crl-underscore-issuer-idp-match.crl",
            name("Acme_CA"),
            Some(listed),
            &[],
        ),
        (
            "crl-underscore-issuer-printable.crl",
            underscore_issuer_printable(),
            None,
            &[],
        ),
        (
            "crl-underscore-issuer-printable-revoked.crl",
            underscore_issuer_printable(),
            None,
            &[UNDERSCORE_ISSUED_SERIAL],
        ),
    ]
}

/// CRL-T001 issuer CRLs with other issuingDistributionPoint forms, as (label,
/// extension value). Each is `crl-issuer-idp-{label}.crl` and revokes nothing.
fn scope_forms() -> Vec<(&'static str, Vec<u8>)> {
    let listed = full_name(&[uri(LISTED_POINT)]);
    vec![
        // The listed URI with onlyContainsUserCerts or onlyContainsCACerts.
        ("match-user", seq(&[listed.clone(), tlv(0x81, &[0xff])])),
        ("match-ca", seq(&[listed, tlv(0x82, &[0xff])])),
        // Two names; only the second is the listed URI.
        (
            "two-names",
            seq(&[full_name(&[uri(OTHER_POINT), uri(LISTED_POINT)])]),
        ),
        // The second name of the `multi` signer's second point.
        ("second-point", seq(&[full_name(&[uri(MULTI_POINTS[2])])])),
        ("dns", seq(&[full_name(&[tlv(0x82, b"crl.invalid")])])),
        // CRL-T132: onlyContainsUserCerts and no point, which scopes the CRL
        // by role (CRL-006); and the flag FALSE, which the CRL reader rejects
        // (CRL-089).
        ("role-only", seq(&[tlv(0x81, &[0xff])])),
        ("role-false", seq(&[tlv(0x81, &[0])])),
        ("relative", seq(&[relative_name()])),
        // The directoryName that `CN=sec10` relative to the issuer expands to
        // (RFC 5280 6.3.3), so it matches the `relative` signer.
        (
            "relative-expanded",
            seq(&[full_name(&[expanded_relative_name()])]),
        ),
        // CRL-T126: the issuer's own name as a directoryName, the point RFC
        // 5280 6.3.3 assumes for a certificate that lists none.
        ("issuer-name", seq(&[full_name(&[issuer_directory_name()])])),
        // CRL-T126: the `crl-leaf-issuer-alt` signer's issuerAltName URI.
        ("issuer-alt", seq(&[full_name(&[uri(ISSUER_ALT_POINT)])])),
        // CRL-T126: the issuer's commonName as UCS-4 bytes, tagged 0xdc
        // (PRIVATE 28), the tag that stands for a UniversalString only in a
        // name rssig has read (PATH-034): not the issuer's name.
        (
            "issuer-name-private",
            seq(&[full_name(&[issuer_private_name()])]),
        ),
        // CRL-T130: names x509-cert does not decode. The issuer's name with its
        // commonName a UniversalString; `CN=sec10` relative to the issuer, so;
        // the x400Address of the `crl-leaf-issuer-alt-x400` signer's
        // issuerAltName, alone and before the listed URI.
        (
            "issuer-name-universal",
            seq(&[full_name(&[issuer_universal_name()])]),
        ),
        ("relative-universal", seq(&[relative_universal_name()])),
        ("x400", seq(&[full_name(&[x400_address()])])),
        (
            "x400-and-listed",
            seq(&[full_name(&[x400_address(), uri(LISTED_POINT)])]),
        ),
        // The point of the `crl-leaf-crl-dp-underscore-reasons` signer, a
        // UTF8String here, and the URI of its issuerAltName.
        (
            "underscore-and-issuer-alt",
            seq(&[full_name(&[
                common_name_general_name(0x0c, b"Acme_CA"),
                uri(ISSUER_ALT_POINT),
            ])]),
        ),
        // CRL-T147: the point of the `underscore` signers, the octets of theirs;
        // and a UTF8String of the same text, then the issuer's name.
        (
            "underscore-printable",
            seq(&[full_name(&[underscore_name(0x13)])]),
        ),
        (
            "underscore-and-issuer-name",
            seq(&[full_name(&[underscore_name(0x0c), issuer_directory_name()])]),
        ),
        // PATH-T069: the listed URI beside a name that is no Unicode text.
        ("match-name-not-utf8", match_beside_name_not_utf8()),
    ]
}

/// PATH-T069: a directoryName GeneralName whose UTF8String is not UTF-8.
fn name_not_utf8() -> Vec<u8> {
    common_name_general_name(0x0c, &[b'a', 0xff])
}

/// PATH-T069: an issuingDistributionPoint of the listed URI and of
/// [`name_not_utf8`].
fn match_beside_name_not_utf8() -> Vec<u8> {
    seq(&[full_name(&[uri(LISTED_POINT), name_not_utf8()])])
}

/// PATH-T069: the extensions of the `bad-path-leaf-*-name-*` signers `issuer`
/// issued, each with a directoryName that is no Unicode text, as (file, OID,
/// value). None has a nameConstraints: a signer with one fails already. A root
/// has.
fn extensions_of_no_unicode_text(
    issuer: &Certificate,
) -> [(&'static str, &'static str, Vec<u8>); 3] {
    let odd_length = common_name_general_name(0x1e, &[0, b'a', 0]);
    let surrogate = common_name_general_name(0x1e, &[0xd8, 0]);
    let key_identifier = authority_key_identifier(issuer);
    let key_identifier = der::one(&key_identifier, 0x30).unwrap().body.to_vec();
    [
        (
            "bad-path-leaf-san-name-not-utf8",
            "2.5.29.17",
            seq(&[name_not_utf8()]),
        ),
        (
            "bad-path-leaf-aki-name-bmp-odd-length",
            AUTHORITY_KEY_IDENTIFIER,
            seq(&[
                key_identifier,
                tlv(0xa1, &odd_length),
                tlv(0x82, &[ISSUER_SERIAL as u8]),
            ]),
        ),
        (
            "bad-path-leaf-crldp-name-bmp-surrogate",
            "2.5.29.31",
            seq(&[seq(&[full_name(&[uri(LISTED_POINT), surrogate])])]),
        ),
    ]
}

/// CRL-067 issuingDistributionPoints whose fields stand out of DER order or
/// twice, as (label, extension value). Each is `crl-issuer-idp-{label}.crl`
/// and revokes nothing. x509-cert reads neither as written: it drops a
/// distributionPoint that follows onlyContainsUserCerts.
fn misordered_scope_forms() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("point-after-role", point_after_role()),
        ("role-repeated", role_repeated()),
    ]
}

/// onlyContainsUserCerts, then the other URI.
fn point_after_role() -> Vec<u8> {
    seq(&[tlv(0x81, &[0xff]), full_name(&[uri(OTHER_POINT)])])
}

/// The listed URI, then onlyContainsUserCerts twice.
fn role_repeated() -> Vec<u8> {
    seq(&[
        full_name(&[uri(LISTED_POINT)]),
        tlv(0x81, &[0xff]),
        tlv(0x81, &[0]),
    ])
}

/// CRL-T126 issuer partitions that revoke signers, as (label, extension
/// value, revoked serials). Each is `crl-issuer-idp-{label}.crl`: every
/// serial it revokes is a signer whose point RFC 5280 6.3.3 matches with
/// the partition's name, but for serial 126, whose point's cRLIssuer names
/// another issuer.
fn revoking_scope_forms() -> Vec<(&'static str, Vec<u8>, &'static [u32])> {
    vec![
        // The `relative` (124) and `dirname` (131) signers.
        ("relative-revoked", seq(&[relative_name()]), &[124, 131]),
        (
            "relative-expanded-revoked",
            seq(&[full_name(&[expanded_relative_name()])]),
            &[124, 131],
        ),
        // The `dns` signer.
        (
            "dns-revoked",
            seq(&[full_name(&[tlv(0x82, b"crl.invalid")])]),
            &[123],
        ),
        // The listed URI: the `reasons` (125), `crl-issuer` (126) and
        // `crl-issuer-self` (132) signers.
        (
            "match-revoked-forms",
            seq(&[full_name(&[uri(LISTED_POINT)])]),
            &[125, 126, 132],
        ),
        // The issuer's name: the plain PATH-T001 leaf (120), which lists no
        // point.
        (
            "issuer-name-revoked",
            seq(&[full_name(&[issuer_directory_name()])]),
            &[120],
        ),
        // The `crl-leaf-issuer-alt` signer's issuerAltName URI.
        (
            "issuer-alt-revoked",
            seq(&[full_name(&[uri(ISSUER_ALT_POINT)])]),
            &[ISSUER_ALT_SERIAL],
        ),
        // PATH-T069: the listed URI beside a name that is no Unicode text: the
        // `crl-leaf-crl-dp` signer.
        (
            "match-name-not-utf8-revoked",
            match_beside_name_not_utf8(),
            &[SCOPED_LEAF_SERIAL],
        ),
        // CRL-T130: the issuer's name as a UniversalString; the same an octet
        // too long for one, which is malformed (CRL-013).
        (
            "issuer-name-universal-revoked",
            seq(&[full_name(&[issuer_universal_name()])]),
            &[120],
        ),
        (
            "issuer-name-universal-malformed-revoked",
            seq(&[full_name(&[common_name_general_name(
                0x1c,
                &[ucs4("SEC-06 issuer"), vec![0]].concat(),
            )])]),
            &[120],
        ),
        // The `crl-leaf-issuer-alt-x400` signer: by its x400Address, and in a
        // partition for another point.
        (
            "x400-revoked",
            seq(&[full_name(&[x400_address()])]),
            &[ISSUER_ALT_X400_SERIAL],
        ),
        (
            "other-revoked-issuer-alt-x400",
            seq(&[full_name(&[uri(OTHER_POINT)])]),
            &[ISSUER_ALT_X400_SERIAL],
        ),
        // The directoryName of the `crl-leaf-issuer-alt-underscore` signer's
        // issuerAltName, a UTF8String here.
        (
            "underscore-revoked",
            seq(&[full_name(&[common_name_general_name(0x0c, b"Acme_CA")])]),
            &[ISSUER_ALT_UNDERSCORE_SERIAL],
        ),
        // CRL-T147: the `underscore` signer, its point a UTF8String here.
        (
            "underscore-point-revoked",
            seq(&[full_name(&[underscore_name(0x0c)])]),
            &[PLAIN_UNDERSCORE_SERIAL],
        ),
    ]
}

/// A directoryName GeneralName holding `CN=` the PATH-T001 issuer's
/// commonName in UCS-4 under the tag 0xdc (PRIVATE 28).
fn issuer_private_name() -> Vec<u8> {
    common_name_general_name(0xdc, &ucs4("SEC-06 issuer"))
}

/// CRL-T130: a directoryName GeneralName holding the PATH-T001 issuer's
/// commonName as a UniversalString, a name that compares equal to the issuer's
/// (CRL-041) and that x509-cert does not decode.
fn issuer_universal_name() -> Vec<u8> {
    common_name_general_name(0x1c, &ucs4("SEC-06 issuer"))
}

/// CRL-T130: `[0] distributionPoint` holding nameRelativeToCRLIssuer
/// `CN=sec10`, the commonName a UniversalString.
fn relative_universal_name() -> Vec<u8> {
    let cn = seq(&[tlv(6, &[0x55, 4, 3]), tlv(0x1c, &ucs4("sec10"))]);
    tlv(0xa0, &tlv(0xa1, &cn))
}

/// CRL-T130: an x400Address GeneralName, `[3]` IMPLICIT ORAddress, of one
/// built-in standard attribute, the country name `XX`.
fn x400_address() -> Vec<u8> {
    tlv(0xa3, &seq(&[tlv(0x61, &tlv(0x13, b"XX"))]))
}

/// CRL-T130: the issuerAltName and cRLDistributionPoints of the
/// `crl-leaf-crl-dp-underscore-reasons` signer.
fn underscore_reasons_extensions() -> [(&'static str, Vec<u8>); 2] {
    let point = full_name(&[common_name_general_name(0x13, b"Acme_CA")]);
    let key_compromise = tlv(0x81, &[6, 0x40]);
    [
        ("2.5.29.18", seq(&[x400_address(), uri(ISSUER_ALT_POINT)])),
        ("2.5.29.31", seq(&[seq(&[point, key_compromise])])),
    ]
}

fn ucs4(text: &str) -> Vec<u8> {
    text.chars()
        .flat_map(|c| u32::from(c).to_be_bytes())
        .collect()
}

/// A directoryName GeneralName of one commonName, its value of this tag and
/// contents.
fn common_name_general_name(tag: u8, value: &[u8]) -> Vec<u8> {
    let cn = seq(&[tlv(6, &[0x55, 4, 3]), tlv(tag, value)]);
    tlv(0xa4, &seq(&[tlv(0x31, &cn)]))
}

/// A directoryName GeneralName holding the PATH-T001 issuer's DN.
fn issuer_directory_name() -> Vec<u8> {
    tlv(0xa4, &name("issuer").to_der().unwrap())
}

/// CRL-T001 PATH-T001 root CRLs naming `ISSUER_POINT` with a role scope, and one
/// of the role alone (CRL-006), as (label, extension value). Each is `crl-path-root-idp-{label}.crl`.
fn root_scope_forms() -> Vec<(&'static str, Vec<u8>)> {
    let point = full_name(&[uri(ISSUER_POINT)]);
    vec![
        ("ca", seq(&[point.clone(), tlv(0x82, &[0xff])])),
        ("user", seq(&[point, tlv(0x81, &[0xff])])),
        ("ca-alone", seq(&[tlv(0x82, &[0xff])])),
    ]
}

/// How a CRL-T113 fixture writes the length of a constructed element: a
/// definite length padded with leading zeros (`84 00 00 hh ll`), or
/// indefinite (`80`, ended by `00 00`). Neither is DER.
#[derive(Clone, Copy)]
enum Framing {
    Padded,
    Indefinite,
}

fn frame(tag: u8, body: &[u8], framing: Framing) -> Vec<u8> {
    match framing {
        Framing::Padded => {
            let len = u16::try_from(body.len()).unwrap().to_be_bytes();
            [&[tag, 0x84, 0, 0, len[0], len[1]][..], body].concat()
        }
        Framing::Indefinite => [&[tag, 0x80][..], body, &[0, 0]].concat(),
    }
}

/// The three parts of a DER CRL and the fields of its tbsCertList.
fn crl_parts(der: &[u8]) -> (Vec<crate::der::Node<'_>>, Vec<crate::der::Node<'_>>) {
    let outer = crate::der::one(der, 0x30).unwrap().children().unwrap();
    let tbs = outer[0].expect(0x30).unwrap().children().unwrap();
    (outer, tbs)
}

/// `node` with every constructed element in it re-framed, its primitive
/// elements as they are.
fn reframe_all(node: &crate::der::Node<'_>, framing: Framing) -> Vec<u8> {
    if node.tag & 0x20 == 0 {
        return node.full.to_vec();
    }
    let children: Vec<u8> = node
        .children()
        .unwrap()
        .iter()
        .flat_map(|child| reframe_all(child, framing))
        .collect();
    frame(node.tag, &children, framing)
}

/// An end-entity certificate of no signer here, and the CA that issued it
/// with `change` made to it, issued by the path root: on no path of the
/// signer. Their serials are `serial` and the next.
fn on_no_path(
    serial: u32,
    root_key: &SigningKey,
    change: impl FnOnce(&mut Certificate),
) -> [Certificate; 2] {
    let stranger = certificate("stranger", serial, &key(47), "dangling", &key(48), false);
    let mut dangling = certificate("dangling", serial + 1, &key(48), "root", root_key, true);
    change(&mut dangling);
    sign(&mut dangling, root_key);
    [stranger, dangling]
}

thread_local! {
    /// The bytes `key` has been called with on this thread, so
    /// `generated_keys` can tell which keys `files` uses.
    static KEYS_USED: std::cell::RefCell<std::collections::BTreeSet<u8>> =
        const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
}
/// The public test-only P-256 key `[byte; 32]`.
pub(super) fn key(byte: u8) -> SigningKey {
    KEYS_USED.with(|used| used.borrow_mut().insert(byte));
    SigningKey::from_bytes((&[byte; 32]).into()).unwrap()
}
fn name(value: &str) -> Name {
    Name::from_str(&format!("CN=SEC-06 {value}")).unwrap()
}
pub(super) fn certificate(
    subject: &str,
    serial: u32,
    subject_key: &SigningKey,
    issuer: &str,
    issuer_key: &SigningKey,
    ca: bool,
) -> Certificate {
    let profile = if ca {
        Profile::SubCA {
            issuer: name(issuer),
            path_len_constraint: None,
        }
    } else {
        Profile::Leaf {
            issuer: name(issuer),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        }
    };
    let mut builder = CertificateBuilder::new(
        profile,
        SerialNumber::from(serial),
        Validity {
            not_before: tm(NOW - 10000),
            not_after: tm(NOW + 10000),
        },
        name(subject),
        SubjectPublicKeyInfo::from_key(*subject_key.verifying_key()).unwrap(),
        issuer_key,
    )
    .unwrap();
    if !ca {
        builder
            .add_extension(&ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap(
                "1.3.6.1.5.5.7.3.3",
            )]))
            .unwrap();
    }
    builder.build::<p256::ecdsa::DerSignature>().unwrap()
}
pub(super) const AUTHORITY_KEY_IDENTIFIER: &str = "2.5.29.35";
pub(super) const SUBJECT_KEY_IDENTIFIER: &str = "2.5.29.14";
/// The purposes of the signers that list anyExtendedKeyUsage (PATH-007).
const CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
pub(super) const ANY_EKU: &str = "2.5.29.37.0";
/// An extKeyUsage value that lists `usages`.
pub(super) fn purposes(usages: &[&str]) -> Vec<u8> {
    let usages: Vec<_> = usages
        .iter()
        .map(|usage| oid(usage.parse::<ObjectIdentifier>().unwrap().as_bytes()))
        .collect();
    seq(&usages)
}
/// The keyUsage of a fixture's signer (digitalSignature and nonRepudiation)
/// with keyCertSign added (PATH-046).
pub(super) const KEY_USAGE_WITH_CERT_SIGN: [u8; 4] = [3, 2, 2, 0xc4];
/// Asserts that `changed` is `good` with keyCertSign added to its keyUsage,
/// and that neither is a CA (PATH-046).
pub(super) fn assert_only_cert_sign_added(good: &Certificate, changed: &Certificate) {
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};
    let usage = |cert: &Certificate| cert.tbs_certificate.get::<KeyUsage>().unwrap().unwrap().1;
    assert!(usage(good).digital_signature() && !usage(good).key_cert_sign());
    assert!(usage(changed).digital_signature() && usage(changed).key_cert_sign());
    let constraints = good.tbs_certificate.get::<BasicConstraints>().unwrap();
    assert!(constraints.is_none_or(|(_, constraints)| !constraints.ca));
    let mut undone = changed.tbs_certificate.clone();
    for e in undone.extensions.as_mut().unwrap() {
        if e.extn_id.to_string() == "2.5.29.15" {
            assert_eq!(e.extn_value.as_bytes(), KEY_USAGE_WITH_CERT_SIGN);
            e.extn_value = OctetString::new([3, 2, 6, 0xc0]).unwrap();
        }
    }
    assert_eq!(undone, good.tbs_certificate);
}
/// An authorityKeyIdentifier value naming `issuer`'s key: its
/// subjectKeyIdentifier as the keyIdentifier, as a cross-certificate's must
/// (PATH-039).
pub(super) fn authority_key_identifier(issuer: &Certificate) -> Vec<u8> {
    use ::der::Decode;
    let ski = extension_value(issuer, SUBJECT_KEY_IDENTIFIER);
    let key_id = OctetString::from_der(&ski).unwrap();
    seq(&[tlv(0x80, key_id.as_bytes())])
}
pub(super) fn extension(cert: &mut Certificate, oid: &str, critical: bool, value: Option<Vec<u8>>) {
    let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
    extensions.retain(|e| e.extn_id.to_string() != oid);
    if let Some(value) = value {
        extensions.push(Extension {
            extn_id: oid.parse().unwrap(),
            critical,
            extn_value: OctetString::new(value).unwrap(),
        });
    }
}
/// The subject of the certificate ALG-T009 adds to a file, on no path.
const UNUSED: &str = "unused";
/// Whether `cert` names an algorithm no reader here knows, so that the checks
/// of a fixture's keys and signatures have nothing to ask of it.
fn of_unknown_algorithm(cert: &Certificate) -> bool {
    cert.tbs_certificate.subject == name(UNUSED) && cert.signature_algorithm.oid.held().is_none()
}
/// Whether `name` is a fixture of PATH-033 that rssig does not read: a
/// certificate with a padded OID, which is no DER OID.
fn is_refused_oid_fixture(name: &str) -> bool {
    name.ends_with(".exe") && name.contains("-oid-padded")
}
/// The first element of `input` (CRL-T113): its exact bytes, its content and
/// what follows, with a length in any form and an indefinite one ended by
/// `00 00`. Written apart from the engine's reader so that a fault in one is
/// not the other's, for the fixtures this test reads and nothing else.
fn ber_take(input: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let (header, content) = match input[1] {
        0x80 => {
            let mut rest = &input[2..];
            while !rest.starts_with(&[0, 0]) {
                rest = ber_take(rest).2;
            }
            (2, input.len() - 2 - rest.len())
        }
        len if len & 0x80 == 0 => (2, usize::from(len)),
        count => {
            let count = usize::from(count & 0x7f);
            let len = input[2..2 + count]
                .iter()
                .fold(0usize, |len, b| (len << 8) | usize::from(*b));
            (2 + count, len)
        }
    };
    let end = header + content + if input[1] == 0x80 { 2 } else { 0 };
    (
        &input[..end],
        &input[header..header + content],
        &input[end..],
    )
}
/// An extension whose id is exactly the octets `id`, whatever they read as
/// (ALG-T008), so also an id that is no DER OID.
pub(super) fn octets_extension(id: &[u8], critical: bool, value: Vec<u8>) -> Extension {
    Extension {
        extn_id: crate::x509_model::Oid::unchecked(id),
        critical,
        extn_value: OctetString::new(value).unwrap(),
    }
}
/// Append a second instance of `cert`'s extension `oid`; when it has none,
/// add a noncritical one holding NULL and a second holding an empty OCTET
/// STRING, so that the two values differ.
fn repeat_extension(cert: &mut Certificate, oid: &str) {
    let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
    let copy = extensions
        .iter()
        .find(|e| e.extn_id.to_string() == oid)
        .cloned()
        .unwrap_or_else(|| {
            let added = Extension {
                extn_id: oid.parse().unwrap(),
                critical: false,
                extn_value: OctetString::new([0x05, 0x00]).unwrap(),
            };
            extensions.push(added.clone());
            Extension {
                extn_value: OctetString::new([0x04, 0x00]).unwrap(),
                ..added
            }
        });
    extensions.push(copy);
}
pub(super) fn sign(cert: &mut Certificate, key: &SigningKey) {
    let sig: Signature = key.sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
}
pub(super) fn bc(cert: &mut Certificate, ca: bool, path_len: Option<u8>) {
    extension(
        cert,
        "2.5.29.19",
        true,
        Some(
            BasicConstraints {
                ca,
                path_len_constraint: path_len,
            }
            .to_der()
            .unwrap(),
        ),
    );
}
fn dns(cert: &mut Certificate, value: &str) {
    extension(
        cert,
        "2.5.29.17",
        false,
        Some(seq(&[tlv(0x82, value.as_bytes())])),
    );
}
fn constraints(cert: &mut Certificate, permitted: &str, excluded: Option<&str>) {
    let mut fields = vec![tlv(0xa0, &seq(&[tlv(0x82, permitted.as_bytes())]))];
    if let Some(excluded) = excluded {
        fields.push(tlv(0xa1, &seq(&[tlv(0x82, excluded.as_bytes())])));
    }
    extension(cert, "2.5.29.30", true, Some(seq(&fields)));
}
/// PATH-T073: the publisher's subject with `emailAddress=publisher@mail.invalid`
/// (1.2.840.113549.1.9.1, an IA5String) as a second RDN.
fn email_subject() -> Name {
    use ::der::Decode;
    let mut subject = name("publisher");
    let attribute = seq(&[
        tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 1]),
        tlv(0x16, b"publisher@mail.invalid"),
    ]);
    subject.0.push(
        crate::x509_model::RelativeDistinguishedName::from_der(&tlv(0x31, &attribute)).unwrap(),
    );
    subject
}
/// PATH-T073: an otherName of type SmtpUTF8Mailbox (1.3.6.1.5.5.7.8.9, RFC
/// 9598) whose local part is not ASCII, at mail.invalid.
fn smtp_utf8_mailbox() -> Vec<u8> {
    tlv(
        0xa0,
        &[
            tlv(0x06, &[0x2b, 6, 1, 5, 5, 7, 8, 9]),
            tlv(0xa0, &tlv(0x0c, "\u{51fa}\u{7248}@mail.invalid".as_bytes())),
        ]
        .concat(),
    )
}
/// PATH-T036: a nameConstraints with one list, of tag `list`, of a
/// directoryName subtree for each name.
fn directory_constraint(list: u8, names: &[Vec<u8>]) -> Vec<u8> {
    let subtrees: Vec<Vec<u8>> = names.iter().map(|name| seq(&[tlv(0xa4, name)])).collect();
    seq(&[tlv(list, &subtrees.concat())])
}
/// PATH-T036: `CN=SEC-06 <value>`, as the generator names its certificates.
fn directory(value: &str) -> Vec<u8> {
    name(value).to_der().unwrap()
}
/// PATH-T036: `CN=sec-06  ISSUER`, a PrintableString: the issuer's name as
/// PATH-037 compares names, and not in bytes.
fn issuer_respelled() -> Vec<u8> {
    let attribute = [tlv(0x06, &[0x55, 4, 3]), tlv(0x13, b"sec-06  ISSUER")];
    seq(&[tlv(0x31, &seq(&attribute))])
}
/// ALG-T018: the Name of one attribute of the type `id` and the value `text`.
fn odd_directory(id: &[u8], text: &str) -> Vec<u8> {
    seq(&[tlv(0x31, &seq(&[oid(id), tlv(0x0c, text.as_bytes())]))])
}
/// ALG-T018: the authorityKeyIdentifier that names `issuer` by its key, issuer
/// and serial, with a registeredID of `id` after that issuer.
pub(super) fn odd_key_identifier(id: &[u8], issuer: &Certificate) -> Vec<u8> {
    let key = authority_key_identifier(issuer);
    let names = [
        tlv(0xa4, &issuer.tbs_certificate.issuer.to_der().unwrap()),
        tlv(0x88, id),
    ];
    seq(&[
        der::one(&key, 0x30).unwrap().body.to_vec(),
        tlv(0xa1, &names.concat()),
        tlv(0x82, issuer.tbs_certificate.serial_number.as_bytes()),
    ])
}
/// ALG-T018: the extensions of a signer `issuer` issued that hold the OID `id`,
/// by extension: `named` is the directoryName of its subjectAltName.
fn odd_extensions(id: &[u8], named: &[u8], issuer: &Certificate) -> [(&'static str, Vec<u8>); 4] {
    let other_name = [oid(id), tlv(0xa0, &tlv(0x0c, b"x"))].concat();
    [
        (
            "2.5.29.17",
            seq(&[tlv(0xa4, named), tlv(0xa0, &other_name), tlv(0x88, id)]),
        ),
        ("2.5.29.37", seq(&[oid(trust::CODE_SIGNING), oid(id)])),
        (AUTHORITY_KEY_IDENTIFIER, odd_key_identifier(id, issuer)),
        ("2.5.29.31", seq(&[seq(&[full_name(&[tlv(0x88, id)])])])),
    ]
}
/// PATH-T073: a nameConstraints with one list, of tag `list`, of one
/// rfc822Name subtree.
fn email_constraint(list: u8, host: &[u8]) -> Vec<u8> {
    seq(&[tlv(list, &seq(&[tlv(0x81, host)]))])
}
/// PATH-022: the URI of `good-path-uri-name.exe`.
const URI_NAME: &str = "https://www.mail.invalid/publisher";
/// PATH-022: each root with a URI constraint: its file's label, whether its one
/// subtree is permitted (0xa0) or excluded (0xa1), and that subtree.
const URI_ROOTS: [(&str, u8, &str); 4] = [
    ("root-uri-permitted", 0xa0, "elsewhere.invalid"),
    ("root-uri-excluded", 0xa1, ".mail.invalid"),
    ("root-uri-domain-permitted", 0xa0, ".mail.invalid"),
    ("root-uri-elsewhere-excluded", 0xa1, "elsewhere.invalid"),
];
/// A nameConstraints with one list, of tag `list`, of one URI subtree.
fn uri_constraint(list: u8, base: &str) -> Vec<u8> {
    seq(&[tlv(list, &seq(&[uri(base)]))])
}
pub(super) fn write_pe(
    out: &mut Files,
    label: &str,
    leaf: &Certificate,
    candidates: &[Certificate],
) {
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let cms = signed_data(&content, leaf, candidates);
    put(out, format!("{label}.exe"), attach(base, &cms, true));
}
/// PATH-T054: the MSI twin of `write_pe`, the package the MSI generator
/// signs (`msi_fixtures::recipe`, `content` and `container`), signed here by
/// `leaf`, whose key the MSI generator's re-signing does not hold.
fn write_msi(out: &mut Files, label: &str, leaf: &Certificate, candidates: &[Certificate]) {
    let (digest, prehash) = super::msi_fixtures::recipe(true, crypto::Hash::Sha256);
    let package = super::msi_fixtures::content(&digest, crypto::Hash::Sha256);
    let cms = signed_data(&package, leaf, candidates);
    put(
        out,
        format!("{label}.msi"),
        super::msi_fixtures::container(Some(&cms), Some(&prehash), cfb::Version::V3),
    );
}
/// PATH-T062: the CAB, MSP, NAVX and script twins of `write_msi`, each the
/// file its generator's `signed_by` builds, signed here by `leaf` with
/// `issuer` embedded.
fn write_formats(out: &mut Files, label: &str, leaf: &Certificate, issuer: &Certificate) {
    let sign = |content: &[u8]| signed_data(content, leaf, core::slice::from_ref(issuer));
    let cab = super::cab_fixtures::base();
    for (format, extension, file) in [
        ("cab", "cab", super::cab_fixtures::signed_by(&sign)),
        ("msp", "msp", super::msp_fixtures::signed_by(&cab, &sign)),
        ("navx", "navx", super::navx_fixtures::signed_by(&sign)),
        (
            "powershell",
            "ps1",
            super::powershell_fixtures::signed_by(&sign),
        ),
        ("psxml", "ps1xml", super::psxml_fixtures::signed_by(&sign)),
        ("wsh", "vbs", super::wsh_fixtures::signed_by(&sign)),
    ] {
        put(out, format!("{format}-{label}.{extension}"), file);
    }
}
/// A validity date before 1970, which x509-cert cannot write, and the date of
/// the same length it writes in its place here.
const DATES_BEFORE_1970: [(&[u8], &[u8]); 2] = [
    (b"\x17\x0d300101000000Z", b"\x17\x0d500101000000Z"),
    (b"\x18\x0f39691231235959Z", b"\x18\x0f19691231235959Z"),
];

/// `der` with each date of `DATES_BEFORE_1970` in the place of the one written.
fn with_dates_before_1970(mut der: Vec<u8>) -> Vec<u8> {
    for (written, date) in DATES_BEFORE_1970 {
        for at in 0..der.len().saturating_sub(written.len()) {
            if der[at..].starts_with(written) {
                der[at..at + date.len()].copy_from_slice(date);
            }
        }
    }
    der
}
/// An Authenticode SignedData over `content` (an SpcIndirectDataContent),
/// signed by `leaf` with the generator's key 42, embedding `leaf` and then
/// `candidates` in order.
fn signed_data(content: &[u8], leaf: &Certificate, candidates: &[Certificate]) -> Vec<u8> {
    let id = Identity {
        key: key(42),
        cert: leaf.clone(),
        root_key: key(41),
        root: candidates[0].clone(),
    };
    let signer = signer_info(
        &id,
        der::one(content, 0x30).unwrap().body,
        Some(cms::INDIRECT),
        vec![],
        vec![],
    );
    let certs: Vec<u8> = core::iter::once(leaf)
        .chain(candidates)
        .flat_map(|c| c.to_der().unwrap())
        .collect();
    seq(&[
        oid(cms::SIGNED_DATA),
        tlv(
            0xa0,
            &seq(&[
                tlv(2, &[1]),
                tlv(0x31, &sha256_alg()),
                seq(&[oid(cms::INDIRECT), tlv(0xa0, content)]),
                tlv(0xa0, &certs),
                tlv(0x31, &signer),
            ]),
        ),
    ])
}
fn write_crl(out: &mut Files, issuer: &Certificate, issuer_key: &SigningKey, label: &str) {
    write_crl_with(out, issuer, issuer_key, label, false, None);
}
/// With `key_identified`, the CRL carries an authorityKeyIdentifier naming
/// the issuer's subjectKeyIdentifier.
fn write_crl_with(
    out: &mut Files,
    issuer: &Certificate,
    issuer_key: &SigningKey,
    label: &str,
    key_identified: bool,
    revoked: Option<u32>,
) {
    write_crl_at(
        out,
        issuer,
        issuer_key,
        label,
        key_identified,
        revoked,
        (NOW - 100, NOW + 1000),
    );
}
/// `window` is (thisUpdate, nextUpdate).
fn write_crl_at(
    out: &mut Files,
    issuer: &Certificate,
    issuer_key: &SigningKey,
    label: &str,
    key_identified: bool,
    revoked: Option<u32>,
    window: (u64, u64),
) {
    write_crl_named(
        out,
        issuer,
        issuer_key,
        label,
        key_identified,
        revoked,
        window,
        issuer.tbs_certificate.subject.clone(),
    );
}

/// `name` with every UTF8String value re-encoded as a PrintableString: the
/// same name as OpenSSL compares names (PATH-037), different bytes.
fn printable_name(name: &Name) -> Name {
    use ::der::{Any, Tag, Tagged};
    let mut name = name.clone();
    for rdn in name.0.iter_mut() {
        let attributes: Vec<_> = rdn
            .0
            .iter()
            .map(|attribute| {
                let mut attribute = attribute.clone();
                if attribute.value.tag() == Tag::Utf8String {
                    attribute.value =
                        Any::new(Tag::PrintableString, attribute.value.value()).unwrap();
                }
                attribute
            })
            .collect();
        rdn.0 = attributes;
    }
    name
}

#[allow(clippy::too_many_arguments)]
fn write_crl_named(
    out: &mut Files,
    issuer: &Certificate,
    issuer_key: &SigningKey,
    label: &str,
    key_identified: bool,
    revoked: Option<u32>,
    window: (u64, u64),
    issuer_name: Name,
) {
    use crate::x509_model::{CertificateList, TbsCertList};
    use x509_cert::Version;
    let algorithm = issuer.signature_algorithm.clone();
    let mut crl_extensions = vec![Extension {
        extn_id: "2.5.29.20".parse().unwrap(),
        critical: false,
        extn_value: OctetString::new([2, 1, 1]).unwrap(),
    }];
    if key_identified {
        let ski = issuer
            .tbs_certificate
            .extensions
            .iter()
            .flatten()
            .find(|e| e.extn_id == SKI_OID)
            .expect("issuer subjectKeyIdentifier");
        // SKI is OCTET STRING { id }; AKI is SEQUENCE { [0] id }.
        let id = &ski.extn_value.as_bytes()[2..];
        crl_extensions.push(Extension {
            extn_id: "2.5.29.35".parse().unwrap(),
            critical: false,
            extn_value: OctetString::new(tlv(0x30, &tlv(0x80, id))).unwrap(),
        });
    }
    let tbs = TbsCertList {
        version: Version::V2,
        signature: algorithm.clone(),
        issuer: issuer_name,
        this_update: tm(window.0),
        next_update: Some(tm(window.1)),
        revoked_certificates: revoked.map(|serial| {
            vec![crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(SerialNumber::from(serial)),
                revocation_date: tm(NOW - 50),
                crl_entry_extensions: None,
            }]
        }),
        crl_extensions: Some(crl_extensions),
    };
    let sig: Signature = issuer_key.sign(&tbs.to_der().unwrap());
    let crl = CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: algorithm,
        signature: BitString::from_bytes(sig.to_der().as_bytes()).unwrap(),
    };
    put(out, format!("path-{label}.crl"), crl.to_der().unwrap());
}
/// Write a fresh CRL-T001 CRL from `issuer` with this critical
/// issuingDistributionPoint value, if any, revoking `revoked`, if any.
fn write_scoped_crl(
    out: &mut Files,
    file: &str,
    issuer: (&Certificate, &SigningKey),
    scope: Option<Vec<u8>>,
    revoked: Option<&Certificate>,
) {
    let scope = scope.map(|value| Extension {
        extn_id: "2.5.29.28".parse().unwrap(),
        critical: true,
        extn_value: OctetString::new(value).unwrap(),
    });
    let entries = revoked.map(|cert| {
        vec![crate::x509_model::RevokedCert {
            serial_number: crate::x509_model::tests::listed(
                cert.tbs_certificate.serial_number.clone(),
            ),
            revocation_date: tm(NOW - 50),
            crl_entry_extensions: None,
        }]
    });
    let crl = crl_applicability::crl_full(
        &issuer.0.tbs_certificate.subject.to_string(),
        issuer.1,
        NOW - 100,
        Some(NOW + 1000),
        None,
        scope.into_iter().collect(),
        entries,
    );
    put(out, file, crl);
}
/// An issuer CRL like `write_scoped_crl`'s, scoped by `scope` and revoking
/// each of `serials`.
fn write_scoped_crl_revoking(
    out: &mut Files,
    file: &str,
    issuer: (&Certificate, &SigningKey),
    scope: Vec<u8>,
    serials: &[u32],
) {
    let scope = Extension {
        extn_id: "2.5.29.28".parse().unwrap(),
        critical: true,
        extn_value: OctetString::new(scope).unwrap(),
    };
    let entries = serials
        .iter()
        .map(|serial| crate::x509_model::RevokedCert {
            serial_number: crate::x509_model::tests::listed(SerialNumber::from(*serial)),
            revocation_date: tm(NOW - 50),
            crl_entry_extensions: None,
        })
        .collect();
    let crl = crl_applicability::crl_full(
        &issuer.0.tbs_certificate.subject.to_string(),
        issuer.1,
        NOW - 100,
        Some(NOW + 1000),
        None,
        vec![scope],
        Some(entries),
    );
    put(out, file, crl);
}
fn write_cert(out: &mut Files, label: &str, cert: &Certificate) {
    put(out, format!("path-{label}.der"), cert.to_der().unwrap());
}
/// Builds every path fixture.
pub(super) fn write(out: &mut Generated) {
    out.extend(files().clone());
}
/// Every path fixture, generated in memory once per test run.
/// `generated_keys` records the keys `generate` builds, so it calls
/// `generate` afresh on the calling thread instead.
fn files() -> &'static Files {
    static FILES: std::sync::OnceLock<Files> = std::sync::OnceLock::new();
    FILES.get_or_init(|| {
        let mut out = Files::new();
        generate(&mut out);
        out
    })
}
fn generate(out: &mut Files) {
    let root_key = key(40);
    let ca_key = key(41);
    let leaf_key = key(42);
    let upper_key = key(43);
    let other_key = key(44);
    let root = certificate("root", 100, &root_key, "root", &root_key, true);
    let other = certificate(
        "other root",
        101,
        &other_key,
        "other root",
        &other_key,
        true,
    );
    let mut ca = certificate("issuer", ISSUER_SERIAL, &ca_key, "root", &root_key, true);
    bc(&mut ca, true, Some(0));
    sign(&mut ca, &root_key);
    let leaf = certificate("publisher", 120, &leaf_key, "issuer", &ca_key, false);
    let mut upper = certificate("upper", 130, &upper_key, "root", &root_key, true);
    bc(&mut upper, true, Some(1));
    sign(&mut upper, &root_key);
    for (label, cert, key) in [
        ("root", &root, &root_key),
        ("issuer", &ca, &ca_key),
        ("upper", &upper, &upper_key),
        ("other-root", &other, &other_key),
    ] {
        write_cert(out, label, cert);
        write_crl(out, cert, key, label);
    }
    write_cert(out, "leaf", &leaf);
    write_pe(out, "good-path-basic", &leaf, core::slice::from_ref(&ca));
    // Each bad variant retains valid image, CMS and certificate signatures.
    for label in [
        "ca-false",
        "ca-missing-bc",
        "ca-critical",
        "ca-critical-sct",
        "ca-noncritical",
        "ca-eku",
        "ca-good-eku",
        "ca-eku-open-arc",
        "ca-ku",
        "ca-no-ku",
        "ca-empty-subtrees",
        "ca-no-aki",
        "ca-no-ski",
    ] {
        let mut changed = ca.clone();
        match label {
            "ca-false" => bc(&mut changed, false, None),
            "ca-missing-bc" => extension(&mut changed, "2.5.29.19", true, None),
            "ca-critical" | "ca-noncritical" => extension(
                &mut changed,
                "1.2.3.4.5",
                label == "ca-critical",
                Some(tlv(5, &[])),
            ),
            "ca-critical-sct" => extension(&mut changed, SCT_LIST_OID, true, Some(sct_list())),
            "ca-eku" | "ca-good-eku" => extension(
                &mut changed,
                "2.5.29.37",
                false,
                Some(
                    ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap(if label == "ca-eku" {
                        "1.3.6.1.5.5.7.3.1"
                    } else {
                        "1.3.6.1.5.5.7.3.3"
                    })])
                    .to_der()
                    .unwrap(),
                ),
            ),
            // PATH-T044: the one purpose is 1.3.6.1.5.5.7.3.3 with its last
            // arc left open (`81` ends it), which webpki's decoder drops, so
            // it reads as the required purpose; it is no OID, and the report
            // must say so. Only this purpose differs from "ca-good-eku".
            "ca-eku-open-arc" => extension(
                &mut changed,
                "2.5.29.37",
                false,
                Some(tlv(
                    0x30,
                    &tlv(6, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03, 0x81]),
                )),
            ),
            // cRLSign but no keyCertSign: CRL checking must not mask the CA rule.
            "ca-ku" => extension(&mut changed, "2.5.29.15", true, Some(tlv(3, &[1, 2]))),
            "ca-no-ku" => extension(&mut changed, "2.5.29.15", true, None),
            // PATH-023 (PATH-T033): a nameConstraints whose permitted and
            // excluded lists are both present and empty, which RFC 5280's
            // GeneralSubtrees (SIZE (1..MAX)) forbids.
            "ca-empty-subtrees" => extension(
                &mut changed,
                "2.5.29.30",
                true,
                Some(seq(&[tlv(0xa0, &[]), tlv(0xa1, &[])])),
            ),
            // PATH-039 (PATH-T032): an intermediate without the
            // authorityKeyIdentifier or the subjectKeyIdentifier RFC 5280
            // sections 4.2.1.1 and 4.2.1.2 require of it, and rssig only of a
            // self-issued one.
            "ca-no-aki" => extension(&mut changed, AUTHORITY_KEY_IDENTIFIER, false, None),
            "ca-no-ski" => extension(&mut changed, SUBJECT_KEY_IDENTIFIER, false, None),
            _ => unreachable!(),
        }
        sign(&mut changed, &root_key);
        let witness = matches!(label, "ca-noncritical" | "ca-no-ku" | "ca-good-eku");
        let good = witness || matches!(label, "ca-no-aki" | "ca-no-ski");
        if witness {
            write_cert(out, label, &changed);
        }
        if label == "ca-ku" {
            write_pe(
                out,
                "good-path-ca-ku-first",
                &leaf,
                &[changed.clone(), ca.clone()],
            );
            write_pe(
                out,
                "good-path-ca-ku-last",
                &leaf,
                &[ca.clone(), changed.clone()],
            );
        }
        write_pe(
            out,
            &format!("{}-path-{label}", if good { "good" } else { "bad" }),
            &leaf,
            &[changed],
        );
    }
    // ALG-T008: a certificate with an OID x509-cert holds but const-oid prints
    // wrongly. Each is the narrow change of `good-path-basic.exe`, re-signed.
    // `55 04 80 03` is commonName with an arc written with a padding 0x80
    // octet (not DER, X.690 8.19.2: refused); `55 1d 80 0f` keyUsage the same
    // way; `55 04 90 80 80 80 03` and `55 1d 90 80 80 80 0e` are valid DER
    // OIDs (2.5.4.4294967299 and 2.5.29.4294967310) whose arc const-oid cuts
    // to 32 bits and prints as commonName and subjectKeyIdentifier: read as
    // written (PATH-033).
    let attribute = |id: &[u8], text: &str| {
        crate::x509_model::RelativeDistinguishedName::try_from(vec![
            crate::x509_model::AttributeTypeAndValue {
                oid: crate::x509_model::Oid::unchecked(id),
                value: ::der::Any::new(::der::Tag::Utf8String, text.as_bytes()).unwrap(),
            },
        ])
        .unwrap()
    };
    for (file, id, text) in [
        (
            "bad-path-leaf-name-oid-padded",
            &[0x55, 0x04, 0x80, 0x03][..],
            "padded",
        ),
        (
            "good-path-leaf-name-oid-wide-arc",
            &[0x55, 0x04, 0x90, 0x80, 0x80, 0x80, 0x03][..],
            "wide",
        ),
    ] {
        let mut changed = leaf.clone();
        changed.tbs_certificate.subject.0.push(attribute(id, text));
        sign(&mut changed, &ca_key);
        write_pe(out, file, &changed, core::slice::from_ref(&ca));
    }
    // ALG-T009: for each class of valid DER OID that const-oid refuses, the
    // narrow change of `good-path-basic.exe` whose signer has it as the type of
    // one more attribute of its subject and as the id of one more extension,
    // noncritical, and which carries one more certificate, on no path, that
    // names it as its signature's and its key's algorithm.
    for (class, id, _) in super::certificate_oids::refused_by_const_oid() {
        let mut changed = leaf.clone();
        changed
            .tbs_certificate
            .subject
            .0
            .push(attribute(&id, class));
        let extensions = changed.tbs_certificate.extensions.as_mut().unwrap();
        extensions.push(octets_extension(&id, false, tlv(5, &[])));
        sign(&mut changed, &ca_key);
        let mut unused = certificate(UNUSED, 160, &other_key, "issuer", &ca_key, false);
        let id = crate::x509_model::Oid::unchecked(&id);
        unused.tbs_certificate.signature.oid = id.clone();
        unused.tbs_certificate.subject_public_key_info.algorithm.oid = id.clone();
        unused.signature_algorithm.oid = id;
        sign(&mut unused, &ca_key);
        write_pe(
            out,
            &format!("good-path-cert-oid-{class}"),
            &changed,
            &[ca.clone(), unused],
        );
    }
    // ALG-T018: for each class, the narrow change of `good-path-basic.exe`
    // whose extensions hold the OID at each place of a value the path reads:
    // the signer's subjectAltName (a name's attribute, an otherName, a
    // registeredID), extKeyUsage, authorityKeyIdentifier and
    // cRLDistributionPoints, and its issuer's extKeyUsage and nameConstraints,
    // which excludes another name of that attribute.
    for (class, id, _) in super::certificate_oids::refused_by_const_oid() {
        let mut changed = leaf.clone();
        let named = odd_directory(&id, "publisher");
        for (extension_id, value) in odd_extensions(&id, &named, &ca) {
            extension(&mut changed, extension_id, false, Some(value));
        }
        sign(&mut changed, &ca_key);
        let constrained = |excluded: &str| {
            let mut issuer = ca.clone();
            let purposes = seq(&[oid(trust::CODE_SIGNING), oid(&id)]);
            extension(&mut issuer, "2.5.29.37", false, Some(purposes));
            let excluded = directory_constraint(0xa1, &[odd_directory(&id, excluded)]);
            extension(&mut issuer, "2.5.29.30", true, Some(excluded));
            sign(&mut issuer, &root_key);
            issuer
        };
        let file = format!("good-path-extension-oid-{class}");
        write_pe(out, &file, &changed, &[constrained("another")]);
        // The same with the signer's own name excluded.
        if class == "short" {
            let file = "bad-path-extension-oid-short-excluded";
            write_pe(out, file, &changed, &[constrained("publisher")]);
        }
    }
    // ALG-T018: a full CRL of the issuer, which lists nothing, its
    // authorityKeyIdentifier naming the issuer's certificate by key, issuer
    // and serial, with a registeredID of 1.2.3 beside that issuer.
    put(
        out,
        "crl-issuer-key-id-oid-short.crl",
        crl_applicability::crl_full(
            &ca.tbs_certificate.subject.to_string(),
            &ca_key,
            NOW - 100,
            Some(NOW + 1000),
            Some(odd_key_identifier(&[0x2a, 0x03], &ca)),
            vec![],
            None,
        ),
    );
    // ALG-T009: such an extension id, critical: an extension rssig does not
    // process (PATH-006).
    // The longer one an error gives by its length and SHA-256 (LIMIT-013).
    for (class, id) in [("short", &[0x2a, 0x03][..]), ("long", &[0x2a; 65])] {
        let mut changed = leaf.clone();
        let extensions = changed.tbs_certificate.extensions.as_mut().unwrap();
        extensions.push(octets_extension(id, true, tlv(5, &[])));
        sign(&mut changed, &ca_key);
        write_pe(
            out,
            &format!("bad-path-leaf-critical-extension-oid-{class}"),
            &changed,
            core::slice::from_ref(&ca),
        );
    }
    // The same for an OID inside an extension's value, which no decoder here
    // checks: the CA's extKeyUsage lists codeSigning and a purpose written
    // `2b 06 01 05 05 07 03 80 08` (timeStamping with a padded arc), which
    // const-oid reads as 1.3.6.1.5.5.7.3.8. The path is the one of
    // good-path-basic (the purposes are read by their octets, PATH-T044); the
    // report must not name the second purpose as another OID.
    let mut padded_ca = ca.clone();
    extension(&mut padded_ca, "2.5.29.37", false, Some(padded_purpose()));
    sign(&mut padded_ca, &root_key);
    write_pe(out, "good-path-ca-eku-padded-purpose", &leaf, &[padded_ca]);
    for (label, id) in [
        ("padded", &[0x55, 0x1d, 0x80, 0x0f][..]),
        ("wide-arc", &[0x55, 0x1d, 0x90, 0x80, 0x80, 0x80, 0x0e][..]),
    ] {
        let (pe, root_file) = if label == "padded" {
            (
                format!("bad-path-ca-extension-oid-{label}"),
                format!("bad-root-extension-oid-{label}.der"),
            )
        } else {
            (
                format!("good-path-ca-extension-oid-{label}"),
                format!("path-root-extension-oid-{label}.der"),
            )
        };
        let mut changed = ca.clone();
        changed
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .push(octets_extension(id, false, tlv(5, &[])));
        sign(&mut changed, &root_key);
        write_pe(out, &pe, &leaf, &[changed]);
        // The same extension on the configured root: a padded one is refused when
        // the root is loaded.
        let mut anchor = root.clone();
        anchor
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .push(octets_extension(id, false, tlv(5, &[])));
        sign(&mut anchor, &root_key);
        put(out, root_file, anchor.to_der().unwrap());
    }
    // CRL-T001: the issuer signs certificates and the CRL with the same key; only
    // its KeyUsage decides whether that CRL may be used.
    let mut usages = Vec::new();
    for (label, bits) in [("ca-no-crl-sign", [2u8, 0x04]), ("ca-crl-sign", [1, 0x06])] {
        let mut changed = ca.clone();
        extension(&mut changed, "2.5.29.15", true, Some(tlv(3, &bits)));
        sign(&mut changed, &root_key);
        write_pe(
            out,
            &format!("crl-{label}"),
            &leaf,
            core::slice::from_ref(&changed),
        );
        usages.push(changed);
    }
    // The candidate without cRLSign comes first; path building must fall back.
    write_pe(out, "crl-ca-crl-sign-fallback", &leaf, &usages);
    // CRL-015: the same root key and name as a configured anchor whose KeyUsage
    // lacks cRLSign, so path-root.crl is not usable, and as one with no
    // KeyUsage, so it is.
    let mut anchor = root.clone();
    extension(&mut anchor, "2.5.29.15", true, Some(tlv(3, &[2, 0x04])));
    sign(&mut anchor, &root_key);
    put(out, "crl-root-no-crl-sign.der", anchor.to_der().unwrap());
    let mut anchor = root.clone();
    extension(&mut anchor, "2.5.29.15", true, None);
    sign(&mut anchor, &root_key);
    put(out, "crl-root-no-key-usage.der", anchor.to_der().unwrap());
    // CRL-053: one whose KeyUsage does not decode, so it cannot grant cRLSign.
    let mut anchor = root.clone();
    extension(
        &mut anchor,
        "2.5.29.15",
        true,
        Some(MALFORMED_VALUE.to_vec()),
    );
    sign(&mut anchor, &root_key);
    put(
        out,
        "crl-root-malformed-key-usage.der",
        anchor.to_der().unwrap(),
    );
    // CRL-053: one whose name is the root's spelled as a PrintableString and
    // whose KeyUsage omits cRLSign: the same issuer of the same CRLs
    // (CRL-041), though webpki ends the path at the root that matches the
    // issuer's bytes.
    let mut anchor = root.clone();
    anchor.tbs_certificate.subject = printable_name(&root.tbs_certificate.subject);
    anchor.tbs_certificate.issuer = printable_name(&root.tbs_certificate.issuer);
    extension(&mut anchor, "2.5.29.15", true, Some(tlv(3, &[2, 0x04])));
    sign(&mut anchor, &root_key);
    put(
        out,
        "crl-root-printable-no-crl-sign.der",
        anchor.to_der().unwrap(),
    );
    // CRL-053, CRL-T127: one whose name is the root's with a no-break space
    // (U+00A0) after it and whose KeyUsage omits cRLSign: another name to
    // OpenSSL's comparison, so another issuer, which restricts nothing.
    let mut anchor = root.clone();
    anchor.tbs_certificate.subject = name("root\u{a0}");
    anchor.tbs_certificate.issuer = name("root\u{a0}");
    extension(&mut anchor, "2.5.29.15", true, Some(tlv(3, &[2, 0x04])));
    sign(&mut anchor, &root_key);
    put(
        out,
        "crl-root-nbsp-no-crl-sign.der",
        anchor.to_der().unwrap(),
    );
    // CRL-T001: a leaf with its own serial that lists one CRL distribution point,
    // and issuer CRLs partitioned by issuingDistributionPoint.
    let mut scoped = certificate(
        "publisher",
        SCOPED_LEAF_SERIAL,
        &leaf_key,
        "issuer",
        &ca_key,
        false,
    );
    extension(&mut scoped, "2.5.29.31", false, Some(listed_points()));
    sign(&mut scoped, &ca_key);
    write_pe(out, "crl-leaf-crl-dp", &scoped, core::slice::from_ref(&ca));
    for (label, uri, revoked) in PARTITIONS {
        write_scoped_crl(
            out,
            &format!("crl-issuer-idp-{label}.crl"),
            (&ca, &ca_key),
            Some(crl_applicability::idp_named_point(uri)),
            revoked.then_some(&scoped),
        );
    }
    // ALG-T008, ALG-T009 (PATH-033): the issuer's CRL that revokes the same
    // signer, a full CRL (no issuingDistributionPoint) with a non-critical
    // extension whose id is a valid DER OID const-oid misreads (2.5.29.4294967310,
    // `55 1d 90 80 80 80 0e`, printed 2.5.29.14) or refuses (1.2.3, `2a 03`). It
    // is read as written and revokes; a verifier that refused its extension
    // would not load it, and a second current CRL of the issuer that lists
    // nothing would decide the signer good.
    for (label, id) in [
        ("wide-arc", &[0x55, 0x1d, 0x90, 0x80, 0x80, 0x80, 0x0e][..]),
        ("short", &[0x2a, 0x03][..]),
    ] {
        put(
            out,
            format!("crl-issuer-extension-oid-{label}-revoked.crl"),
            crl_applicability::crl_full(
                &ca.tbs_certificate.subject.to_string(),
                &ca_key,
                NOW - 100,
                Some(NOW + 1000),
                None,
                vec![octets_extension(id, false, tlv(5, &[]))],
                Some(vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(
                        scoped.tbs_certificate.serial_number.clone(),
                    ),
                    revocation_date: tm(NOW - 50),
                    crl_entry_extensions: None,
                }]),
            ),
        );
    }
    // PATH-051: a fresh CRL of this issuer that revokes the same signer, its
    // issuer's commonName in a VisibleString.
    let visible = {
        let name = ca.tbs_certificate.subject.to_der().unwrap();
        let at = name.windows(2).position(|w| w == [3, 0x0c]).unwrap() + 1;
        let mut name = name;
        name[at] = 0x1a;
        crate::universal_string::name_from_der(&name).unwrap()
    };
    put(
        out,
        "crl-issuer-visible-string-revoked.crl",
        crl_applicability::crl_full_named(
            visible,
            &ca_key,
            NOW - 100,
            Some(NOW + 1000),
            None,
            vec![],
            Some(vec![crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(
                    scoped.tbs_certificate.serial_number.clone(),
                ),
                revocation_date: tm(NOW - 50),
                crl_entry_extensions: None,
            }]),
        ),
    );
    // ALG-T008 (PATH-033): the same CRL with its extension id padded, `55 1d 80
    // 0e` (keyUsage's arc 15 with a padding 0x80 octet, no DER OID): refused
    // when a source returns it, so it adds nothing, and leaves the issuer's
    // status unknown beside a good CRL of it (CRL-061).
    put(
        out,
        "crl-issuer-extension-oid-padded-revoked.crl",
        crl_applicability::crl_full(
            &ca.tbs_certificate.subject.to_string(),
            &ca_key,
            NOW - 100,
            Some(NOW + 1000),
            None,
            vec![octets_extension(
                &[0x55, 0x1d, 0x80, 0x0f],
                false,
                tlv(5, &[]),
            )],
            Some(vec![crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(
                    scoped.tbs_certificate.serial_number.clone(),
                ),
                revocation_date: tm(NOW - 50),
                crl_entry_extensions: None,
            }]),
        ),
    );
    // CRL-T111 (PATH-033): the padded revoking CRL as `crl-issuer-extension-oid-
    // padded-revoked.crl` but older than the good CRLs of the issuer (thisUpdate
    // NOW - 200, theirs NOW - 100): a CRL of that issuer that is newer decides
    // beside the refused body, which it supersedes.
    let padded_revoked = |this_update: u64, issuer: &str| {
        crl_applicability::crl_full(
            issuer,
            &ca_key,
            this_update,
            Some(NOW + 1000),
            None,
            vec![octets_extension(
                &[0x55, 0x1d, 0x80, 0x0f],
                false,
                tlv(5, &[]),
            )],
            Some(vec![crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(
                    scoped.tbs_certificate.serial_number.clone(),
                ),
                revocation_date: tm(NOW - 250),
                crl_entry_extensions: None,
            }]),
        )
    };
    let issuer_name = ca.tbs_certificate.subject.to_string();
    put(
        out,
        "crl-issuer-extension-oid-padded-older.crl",
        padded_revoked(NOW - 200, &issuer_name),
    );
    // CRL-T111: the padded revoking CRL claiming another issuer's name: not the
    // signer's issuer's, so refusing it leaves the signer's status alone.
    put(
        out,
        "crl-issuer-extension-oid-padded-other-issuer.crl",
        padded_revoked(NOW - 100, "CN=unrelated test root"),
    );
    // CRL-061 (CRL-T127, owner "4 A"): the same padded revoking CRL naming
    // the signer's issuer with a no-break space (U+00A0) after it, which
    // OpenSSL's comparison keeps apart: another issuer's, so refusing it
    // leaves the signer's status alone.
    put(
        out,
        "crl-issuer-extension-oid-padded-nbsp-issuer.crl",
        padded_revoked(NOW - 100, &format!("{issuer_name}\u{a0}")),
    );
    // CRL-T118 (CRL-062): the padded revoking CRL of the root, which revokes the
    // issuer's certificate and is as new as the root's good CRL
    // (`path-root.crl`): refused when a source returns it, so that it leaves the
    // issuer certificate's status unknown beside that good CRL, however the
    // source returns it (CRL-061). `crl-chain-shared-crl-dp.exe` lists one point
    // for the signer and for this certificate.
    put(
        out,
        "crl-path-root-revoked-issuer-extension-oid-padded.crl",
        crl_applicability::crl_full(
            &root.tbs_certificate.subject.to_string(),
            &root_key,
            NOW - 100,
            Some(NOW + 1000),
            None,
            vec![octets_extension(
                &[0x55, 0x1d, 0x80, 0x0f],
                false,
                tlv(5, &[]),
            )],
            Some(vec![crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(
                    ca.tbs_certificate.serial_number.clone(),
                ),
                revocation_date: tm(NOW - 50),
                crl_entry_extensions: None,
            }]),
        ),
    );
    // CRL-T111 (CRL-061): 65 CRLs of the issuer in one PEM body, so that loading
    // it takes the retained CRLs past their cap of 64 and none of them is kept.
    // The first revokes the signer; the others revoke other serials, so that
    // the 65 are distinct. Each is as new as the issuer's good CRLs.
    let pem = (0..65u8)
        .map(|i| {
            let serial = if i == 0 {
                scoped.tbs_certificate.serial_number.clone()
            } else {
                x509_cert::serial_number::SerialNumber::new(&[0x7f, i]).unwrap()
            };
            let der = crl_applicability::crl_full(
                &issuer_name,
                &ca_key,
                NOW - 100,
                Some(NOW + 1000),
                None,
                Vec::new(),
                Some(vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(serial),
                    revocation_date: tm(NOW - 50),
                    crl_entry_extensions: None,
                }]),
            );
            ::der::pem::encode_string("X509 CRL", ::der::pem::LineEnding::LF, &der).unwrap()
        })
        .collect::<String>();
    put(out, "crl-issuer-65-crls.pem", pem.into_bytes());
    // CRL-T111 (CRL-061): a CRL that loads and revokes the signer, in PEM at
    // 64 columns with an empty line inside its body, which the loader refuses
    // (TRUST-009; OpenSSL does too, Bouncy Castle reads it): it is refused for
    // its framing alone, so beside a good CRL of the issuer that is not newer
    // the status is unknown, not good.
    let revoking = crl_applicability::crl_full(
        &issuer_name,
        &ca_key,
        NOW - 100,
        Some(NOW + 1000),
        None,
        Vec::new(),
        Some(vec![crate::x509_model::RevokedCert {
            serial_number: crate::x509_model::tests::listed(
                scoped.tbs_certificate.serial_number.clone(),
            ),
            revocation_date: tm(NOW - 50),
            crl_entry_extensions: None,
        }]),
    );
    put(
        out,
        "crl-issuer-revoked-body-blank.pem",
        body_blank(&revoking),
    );
    // CRL-T113 (CRL-061): the same revoking CRL with the length of its outer
    // SEQUENCE padded (`30 84 00 00 hh ll`, no DER length): the loader refuses
    // it for the length alone, and OpenSSL and Bouncy Castle read it. Its
    // tbsCertList is untouched, so its signature verifies in both.
    let (outer, _) = crl_parts(&revoking);
    put(
        out,
        "crl-issuer-revoked-outer-length-padded.crl",
        frame(
            0x30,
            &[outer[0].full, outer[1].full, outer[2].full].concat(),
            Framing::Padded,
        ),
    );
    // CRL-T113 (CRL-061): a CRL as BER writes it, the outer SEQUENCE, the
    // tbsCertList, the revokedCertificates and the extensions all of
    // indefinite length (each ended by `00 00`), signed over that tbsCertList
    // as OpenSSL reads it (Bouncy Castle signs over its DER). The older one
    // (thisUpdate NOW - 200) is superseded by a newer CRL of the issuer.
    let indefinite = |der: &[u8]| {
        let (outer, tbs) = crl_parts(der);
        let tail = &tbs[tbs.len() - 2..];
        assert_eq!(
            (tail[0].tag, tail[1].tag),
            (0x30, 0xa0),
            "revoked, extensions"
        );
        let extensions = tail[1].expect(0xa0).unwrap().children().unwrap();
        let rewritten = [
            tbs[..tbs.len() - 2]
                .iter()
                .map(|n| n.full)
                .collect::<Vec<_>>()
                .concat(),
            frame(0x30, tail[0].body, Framing::Indefinite),
            frame(
                0xa0,
                &frame(0x30, extensions[0].body, Framing::Indefinite),
                Framing::Indefinite,
            ),
        ]
        .concat();
        let tbs = frame(0x30, &rewritten, Framing::Indefinite);
        let sig: Signature = ca_key.sign(&tbs);
        let sig = tlv(0x03, &[&[0][..], sig.to_der().as_bytes()].concat());
        frame(
            0x30,
            &[tbs, outer[1].full.to_vec(), sig].concat(),
            Framing::Indefinite,
        )
    };
    put(
        out,
        "crl-issuer-revoked-indefinite.crl",
        indefinite(&revoking),
    );
    put(
        out,
        "crl-issuer-revoked-indefinite-older.crl",
        indefinite(&crl_applicability::crl_full(
            &issuer_name,
            &ca_key,
            NOW - 200,
            Some(NOW + 1000),
            None,
            Vec::new(),
            Some(vec![crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(
                    scoped.tbs_certificate.serial_number.clone(),
                ),
                revocation_date: tm(NOW - 250),
                crl_entry_extensions: None,
            }]),
        )),
    );
    // CRL-T113 (CRL-061): the revoking CRL whose issuer Name, the value the
    // claim is compared by, is indefinite at every level (SEQUENCE, SET,
    // SEQUENCE; `30 80 31 80 30 80 .. 00 00 00 00 00 00`), signed over its
    // tbsCertList as written. Its issuer reads as the issuer's own.
    let with_issuer = |issuer: Vec<u8>| {
        let (outer, tbs) = crl_parts(&revoking);
        let tbs_body = [
            tbs[..2].iter().map(|n| n.full).collect::<Vec<_>>().concat(),
            issuer,
            tbs[3..].iter().map(|n| n.full).collect::<Vec<_>>().concat(),
        ]
        .concat();
        let tbs_der = tlv(0x30, &tbs_body);
        let sig: Signature = ca_key.sign(&tbs_der);
        let sig = tlv(0x03, &[&[0][..], sig.to_der().as_bytes()].concat());
        tlv(0x30, &[tbs_der, outer[1].full.to_vec(), sig].concat())
    };
    let issuer = crl_parts(&revoking).1[2];
    put(
        out,
        "crl-issuer-revoked-issuer-indefinite.crl",
        with_issuer(reframe_all(&issuer, Framing::Indefinite)),
    );
    // CRL-T122 (CRL-061): the revoking CRL whose issuer Name holds its
    // UTF8String as BER's constructed string, two OCTET STRING segments: every
    // length definite and minimal, so that the strict reader reads the
    // envelope, or the string and the Name around it of indefinite length,
    // which only the lenient reader reads.
    let constructed = |framing: Option<Framing>| {
        let wrap = |tag: u8, body: &[u8]| match framing {
            None => tlv(tag, body),
            Some(framing) => frame(tag, body, framing),
        };
        let rdn = issuer.children().unwrap()[0];
        let attribute = rdn.children().unwrap()[0].children().unwrap();
        let value = attribute[1].expect(0x0c).unwrap().body;
        let string = wrap(0x2c, &[tlv(4, &value[..6]), tlv(4, &value[6..])].concat());
        let attribute = wrap(0x30, &[attribute[0].full, &string].concat());
        with_issuer(wrap(0x30, &wrap(0x31, &attribute)))
    };
    put(
        out,
        "crl-issuer-revoked-issuer-constructed.crl",
        constructed(None),
    );
    put(
        out,
        "crl-issuer-revoked-issuer-constructed-indefinite.crl",
        constructed(Some(Framing::Indefinite)),
    );
    // CRL-T114 (CRL-061): the revoking CRL again, revoked four seconds earlier
    // so that its DER is not a multiple of 3 octets long (the last base64
    // quantum is then padded, and has bits no octet uses).
    let revoking = crl_applicability::crl_full(
        &issuer_name,
        &ca_key,
        NOW - 100,
        Some(NOW + 1000),
        None,
        Vec::new(),
        Some(vec![crate::x509_model::RevokedCert {
            serial_number: crate::x509_model::tests::listed(
                scoped.tbs_certificate.serial_number.clone(),
            ),
            revocation_date: tm(NOW - 54),
            crl_entry_extensions: None,
        }]),
    );
    // The same CRL in PEM at 64 columns, whose last base64
    // character has an unused bit set. OpenSSL's and Bouncy Castle's decoders
    // ignore those bits and read the CRL; base64ct refuses it. It is refused
    // for that alone, so beside a good CRL of the issuer that is not newer the
    // status is unknown, not good. The DER is the same octets, so a verifier
    // that reads it finds the signer revoked.
    assert_ne!(revoking.len() % 3, 0, "the last quantum needs padding");
    let mut base64 =
        <base64ct::Base64 as base64ct::Encoding>::encode_string(&revoking).into_bytes();
    let padding = base64.iter().rev().take_while(|c| **c == b'=').count();
    let last = base64.len() - padding - 1;
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let value = ALPHABET.iter().position(|c| *c == base64[last]).unwrap();
    assert_eq!(value & 1, 0, "the unused bits are zero as encoded");
    base64[last] = ALPHABET[value | 1];
    let wrapped: Vec<&str> = base64
        .chunks(64)
        .map(|line| core::str::from_utf8(line).unwrap())
        .collect();
    put(
        out,
        "crl-issuer-revoked-trailing-bits.pem",
        format!(
            "-----BEGIN X509 CRL-----\n{}\n-----END X509 CRL-----\n",
            wrapped.join("\n")
        )
        .into_bytes(),
    );
    // CRL-T111 (CRL-061): the issuer's good CRL for the signer's point, with an
    // empty line inside its body so that the loader refuses it for its
    // framing: the same CRL as
    // `crl-issuer-idp-match.crl`, which loads. A body that carries it unreadably
    // must not block it when it loads from another body, in either order.
    let good = out["crl-issuer-idp-match.crl"].clone();
    put(
        out,
        "crl-issuer-idp-match-body-blank.pem",
        body_blank(&good),
    );
    // CRL-T001: an expired partition for another point. It cannot decide the
    // signer, so its age must not either.
    let other_scope = Extension {
        extn_id: "2.5.29.28".parse().unwrap(),
        critical: true,
        extn_value: OctetString::new(crl_applicability::idp_named_point(OTHER_POINT)).unwrap(),
    };
    put(
        out,
        "crl-issuer-idp-other-expired.crl",
        crl_applicability::crl_full(
            &ca.tbs_certificate.subject.to_string(),
            &ca_key,
            NOW - 200,
            Some(NOW - 1),
            None,
            vec![other_scope],
            None,
        ),
    );
    // CRL-T001: other distribution-point forms on the signer and on issuer CRLs.
    for (label, serial, points) in point_forms() {
        let mut signer = certificate("publisher", serial, &leaf_key, "issuer", &ca_key, false);
        extension(&mut signer, "2.5.29.31", false, Some(points));
        sign(&mut signer, &ca_key);
        write_pe(
            out,
            &format!("crl-leaf-crl-dp-{label}"),
            &signer,
            core::slice::from_ref(&ca),
        );
    }
    for (label, scope) in scope_forms().into_iter().chain(misordered_scope_forms()) {
        let file = format!("crl-issuer-idp-{label}.crl");
        write_scoped_crl(out, &file, (&ca, &ca_key), Some(scope), None);
    }
    // CRL-067: the repeated-role partition revoking the `crl-leaf-crl-dp`
    // signer, older than the issuer's other CRLs (thisUpdate NOW - 200).
    put(
        out,
        "crl-issuer-idp-role-repeated-revoked.crl",
        crl_applicability::crl_full(
            &ca.tbs_certificate.subject.to_string(),
            &ca_key,
            NOW - 200,
            Some(NOW + 1000),
            None,
            vec![crate::x509_model::Extension {
                extn_id: "2.5.29.28".parse().unwrap(),
                critical: true,
                extn_value: OctetString::new(role_repeated()).unwrap(),
            }],
            Some(vec![crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(
                    scoped.tbs_certificate.serial_number.clone(),
                ),
                revocation_date: tm(NOW - 250),
                crl_entry_extensions: None,
            }]),
        ),
    );
    // CRL-T132: a full CRL that revokes the `relative` signer (124), older
    // than `crl-issuer-idp-relative.crl`, the partition named relative to the
    // issuer, which so decides over it (CRL-016).
    put(
        out,
        "crl-issuer-revoked-relative-older.crl",
        crl_applicability::crl_full(
            &ca.tbs_certificate.subject.to_string(),
            &ca_key,
            NOW - 200,
            Some(NOW + 1000),
            None,
            vec![],
            Some(vec![crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(SerialNumber::from(124u32)),
                revocation_date: tm(NOW - 250),
                crl_entry_extensions: None,
            }]),
        ),
    );
    // CRL-067: a full issuer CRL that lists `good-path-basic.exe`'s signer
    // with reasonCode removeFromCRL (8), which releases it (CRL-016).
    put(
        out,
        "crl-issuer-remove-from-crl-basic.crl",
        crl_applicability::crl_full(
            &ca.tbs_certificate.subject.to_string(),
            &ca_key,
            NOW - 100,
            Some(NOW + 1000),
            None,
            vec![],
            Some(vec![crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(SerialNumber::from(120u32)),
                revocation_date: tm(NOW - 250),
                crl_entry_extensions: Some(vec![crate::x509_model::Extension {
                    extn_id: "2.5.29.21".parse().unwrap(),
                    critical: false,
                    extn_value: OctetString::new([0x0a, 1, 8]).unwrap(),
                }]),
            }]),
        ),
    );
    // CRL-T126: partitions revoking signers that RFC 5280 6.3.3 matches with
    // their names, and a signer that lists no point but names
    // ISSUER_ALT_POINT in its issuerAltName.
    for (label, scope, serials) in revoking_scope_forms() {
        let file = format!("crl-issuer-idp-{label}.crl");
        write_scoped_crl_revoking(out, &file, (&ca, &ca_key), scope, serials);
    }
    // CRL-010, CRL-T127: a partition named as the `dirname` signer's point
    // with a no-break space (U+00A0) after `sec10`, which OpenSSL's
    // comparison keeps apart from it, revoking that signer.
    write_scoped_crl_revoking(
        out,
        "crl-issuer-idp-dirname-nbsp-revoked.crl",
        (&ca, &ca_key),
        seq(&[full_name(&[expanded_relative_name_with("sec10\u{a0}")])]),
        &[131],
    );
    // CRL-T130: and one whose issuerAltName holds an x400Address before it.
    for (file, serial, names) in [
        (
            "crl-leaf-issuer-alt",
            ISSUER_ALT_SERIAL,
            seq(&[uri(ISSUER_ALT_POINT)]),
        ),
        (
            "crl-leaf-issuer-alt-x400",
            ISSUER_ALT_X400_SERIAL,
            seq(&[x400_address(), uri(ISSUER_ALT_POINT)]),
        ),
        (
            "crl-leaf-issuer-alt-underscore",
            ISSUER_ALT_UNDERSCORE_SERIAL,
            seq(&[x400_address(), common_name_general_name(0x13, b"Acme_CA")]),
        ),
        (
            "crl-leaf-issuer-alt-not-utf8",
            ISSUER_ALT_NOT_UTF8_SERIAL,
            seq(&[name_not_utf8(), uri(ISSUER_ALT_POINT)]),
        ),
    ] {
        let mut alt = certificate("publisher", serial, &leaf_key, "issuer", &ca_key, false);
        extension(&mut alt, "2.5.29.18", false, Some(names));
        sign(&mut alt, &ca_key);
        write_pe(out, file, &alt, core::slice::from_ref(&ca));
    }
    let mut odd = certificate(
        "publisher",
        POINT_UNDERSCORE_SERIAL,
        &leaf_key,
        "issuer",
        &ca_key,
        false,
    );
    for (oid, value) in underscore_reasons_extensions() {
        extension(&mut odd, oid, false, Some(value));
    }
    sign(&mut odd, &ca_key);
    let chain = core::slice::from_ref(&ca);
    write_pe(out, "crl-leaf-crl-dp-underscore-reasons", &odd, chain);
    // CRL-T147: an intermediate whose name holds an underscore, its signers and
    // its CRLs, some of which name it as a PrintableString.
    let underscore = certificate(
        "Acme_CA",
        UNDERSCORE_ISSUER_SERIAL,
        &ca_key,
        "root",
        &root_key,
        true,
    );
    for (file, serial, points) in underscore_issuer_signers() {
        let mut signer = certificate("publisher", serial, &leaf_key, "Acme_CA", &ca_key, false);
        extension(&mut signer, "2.5.29.31", false, points);
        sign(&mut signer, &ca_key);
        write_pe(out, file, &signer, core::slice::from_ref(&underscore));
    }
    for (file, issuer, scope, revoked) in underscore_issuer_crls() {
        let scope = scope.map(|value| Extension {
            extn_id: "2.5.29.28".parse().unwrap(),
            critical: true,
            extn_value: OctetString::new(value).unwrap(),
        });
        let revoked = revoked.iter().map(|serial| crate::x509_model::RevokedCert {
            serial_number: crate::x509_model::tests::listed(SerialNumber::from(*serial)),
            revocation_date: tm(NOW - 50),
            crl_entry_extensions: None,
        });
        let revoked: Vec<_> = revoked.collect();
        let crl = crl_applicability::crl_full_named(
            issuer,
            &ca_key,
            NOW - 100,
            Some(NOW + 1000),
            None,
            scope.into_iter().collect(),
            (!revoked.is_empty()).then_some(revoked),
        );
        put(out, file, crl);
    }
    // CRL-T001: an intermediate that lists a distribution point, and PATH-T001 root
    // CRLs naming it with a CA-only or user-only scope.
    let mut pointed = ca.clone();
    extension(
        &mut pointed,
        "2.5.29.31",
        false,
        Some(one_point(ISSUER_POINT)),
    );
    sign(&mut pointed, &root_key);
    write_pe(out, "crl-ca-crl-dp", &leaf, core::slice::from_ref(&pointed));
    // CRL-T001: both selected certificates list a distribution point, the signer
    // LISTED_POINT and its issuer ISSUER_POINT.
    write_pe(
        out,
        "crl-chain-crl-dp",
        &scoped,
        core::slice::from_ref(&pointed),
    );
    // CRL-050 and CRL-051: the signer and its issuer, two certificates of two
    // issuers, list one point, the signer's LISTED_POINT.
    let mut shared = ca.clone();
    extension(
        &mut shared,
        "2.5.29.31",
        false,
        Some(one_point(LISTED_POINT)),
    );
    sign(&mut shared, &root_key);
    write_pe(
        out,
        "crl-chain-shared-crl-dp",
        &scoped,
        core::slice::from_ref(&shared),
    );
    for (label, scope) in root_scope_forms() {
        let file = format!("crl-path-root-idp-{label}.crl");
        write_scoped_crl(out, &file, (&root, &root_key), Some(scope), None);
    }
    // PATH-039: what an authorityKeyIdentifier says is not judged. An
    // intermediate's names, by issuer and serial number, another certificate
    // than its issuer; a signer's has one of those two fields without the
    // other, or names the self-issued signer itself, by key or by issuer and
    // serial number; and a self-issued signer has no subjectKeyIdentifier. The first three keep the keyIdentifier of
    // the issuer. OpenSSL refuses each, the unpaired ones only when strict.
    let cert_issuer = |label: &str| tlv(0xa1, &tlv(0xa4, &name(label).to_der().unwrap()));
    let cert_serial = |serial: u8| tlv(0x82, &[serial]);
    let key_of = |issuer: &Certificate| {
        let value = authority_key_identifier(issuer);
        der::one(&value, 0x30).unwrap().body.to_vec()
    };
    let mut elsewhere = ca.clone();
    extension(
        &mut elsewhere,
        AUTHORITY_KEY_IDENTIFIER,
        false,
        Some(seq(&[
            key_of(&root),
            cert_issuer("other root"),
            cert_serial(99),
        ])),
    );
    sign(&mut elsewhere, &root_key);
    write_pe(out, "good-path-ca-aki-other-issuer", &leaf, &[elsewhere]);
    for label in [
        "aki-issuer-no-serial",
        "aki-serial-no-issuer",
        "self-issued-aki-own-key",
        "self-issued-aki-own-serial",
        "self-issued-no-ski",
    ] {
        let mut changed = leaf.clone();
        if label.starts_with("self-issued") {
            changed.tbs_certificate.subject = name("issuer");
        }
        let own = authority_key_identifier(&changed);
        let (oid, value) = match label {
            "aki-issuer-no-serial" => (
                AUTHORITY_KEY_IDENTIFIER,
                Some(seq(&[key_of(&ca), cert_issuer("root")])),
            ),
            "aki-serial-no-issuer" => (
                AUTHORITY_KEY_IDENTIFIER,
                Some(seq(&[key_of(&ca), cert_serial(ISSUER_SERIAL as u8)])),
            ),
            "self-issued-aki-own-key" => (AUTHORITY_KEY_IDENTIFIER, Some(own)),
            "self-issued-aki-own-serial" => {
                let serial = changed.tbs_certificate.serial_number.as_bytes();
                let names_itself = seq(&[cert_issuer("issuer"), tlv(0x82, serial)]);
                (AUTHORITY_KEY_IDENTIFIER, Some(names_itself))
            }
            _ => (SUBJECT_KEY_IDENTIFIER, None),
        };
        extension(&mut changed, oid, false, value);
        sign(&mut changed, &ca_key);
        write_pe(
            out,
            &format!("good-path-leaf-{label}"),
            &changed,
            core::slice::from_ref(&ca),
        );
    }
    // CRL-T001: a full root CRL that revokes the intermediate issuer.
    write_scoped_crl(
        out,
        "crl-path-root-revoked-issuer.crl",
        (&root, &root_key),
        None,
        Some(&ca),
    );
    // CRL-T001: a full other-root CRL that revokes the cross certificate (the
    // issuer re-signed by the other root, same serial), so that one candidate
    // path is revoked while the other only lacks a root CRL.
    write_scoped_crl(
        out,
        "crl-path-other-root-revoked-cross.crl",
        (&other, &other_key),
        None,
        Some(&ca),
    );
    for label in [
        "leaf-ca",
        "leaf-no-bc",
        "leaf-critical",
        "leaf-critical-sct",
        "leaf-critical-no-eku",
        "leaf-critical-no-ds",
        "leaf-noncritical",
        "leaf-no-ku",
        "leaf-no-eku",
        "leaf-no-aki",
        "leaf-empty-aki",
        "leaf-self-issued-no-aki",
        "leaf-cert-sign",
        "leaf-serial-zero",
        "leaf-san-no-subject",
        "leaf-san-underscore",
        "leaf-san-ip-as-dns",
        "leaf-any-eku",
        "leaf-code-signing-any-eku",
    ] {
        let mut changed = leaf.clone();
        match label {
            // PATH-007: anyExtendedKeyUsage alone, and beside codeSigning.
            "leaf-any-eku" => {
                extension(&mut changed, "2.5.29.37", false, Some(purposes(&[ANY_EKU])))
            }
            "leaf-code-signing-any-eku" => extension(
                &mut changed,
                "2.5.29.37",
                false,
                Some(purposes(&[CODE_SIGNING, ANY_EKU])),
            ),
            // PATH-046: a signer that is no CA, whose keyUsage adds
            // keyCertSign.
            "leaf-cert-sign" => extension(
                &mut changed,
                "2.5.29.15",
                true,
                Some(KEY_USAGE_WITH_CERT_SIGN.to_vec()),
            ),
            // PATH-017: RFC 5280 asks for a positive serial number.
            "leaf-serial-zero" => {
                changed.tbs_certificate.serial_number = SerialNumber::from(0u32);
            }
            // PATH-047: what RFC 5280 asks of a subjectAltName and rssig
            // does not judge.
            "leaf-san-no-subject" => {
                changed.tbs_certificate.subject = Name::default();
                dns(&mut changed, "app.allowed.invalid");
            }
            "leaf-san-underscore" => dns(&mut changed, "app_1.allowed.invalid"),
            "leaf-san-ip-as-dns" => dns(&mut changed, "192.0.2.1"),
            // PATH-039 (PATH-T032): a signer without the authorityKeyIdentifier
            // RFC 5280 section 4.2.1.1 requires of a certificate that is not
            // self-signed, or with one that names nothing, both accepted; and
            // one without it whose subject is its issuer's name, which is
            // refused (OpenSSL takes it as self-signed).
            "leaf-no-aki" => extension(&mut changed, AUTHORITY_KEY_IDENTIFIER, false, None),
            "leaf-empty-aki" => extension(
                &mut changed,
                AUTHORITY_KEY_IDENTIFIER,
                false,
                Some(seq(&[])),
            ),
            "leaf-self-issued-no-aki" => {
                changed.tbs_certificate.subject = name("issuer");
                extension(&mut changed, AUTHORITY_KEY_IDENTIFIER, false, None);
            }
            "leaf-ca" => bc(&mut changed, true, None),
            "leaf-no-bc" => extension(&mut changed, "2.5.29.19", true, None),
            "leaf-no-eku" => extension(&mut changed, "2.5.29.37", false, None),
            "leaf-no-ku" => extension(&mut changed, "2.5.29.15", true, None),
            "leaf-critical-sct" => extension(&mut changed, SCT_LIST_OID, true, Some(sct_list())),
            // PATH-006 before PATH-007: the signer's own failure is judged
            // before its usage.
            "leaf-critical-no-eku" => {
                extension(&mut changed, "2.5.29.37", false, None);
                extension(&mut changed, "1.2.3.4.5", true, Some(tlv(5, &[])));
            }
            // PATH-006 before PATH-008: a keyUsage of keyEncipherment alone.
            "leaf-critical-no-ds" => {
                extension(&mut changed, "2.5.29.15", true, Some(tlv(3, &[5, 0x20])));
                extension(&mut changed, "1.2.3.4.5", true, Some(tlv(5, &[])));
            }
            _ => extension(
                &mut changed,
                "1.2.3.4.5",
                label == "leaf-critical",
                Some(tlv(5, &[])),
            ),
        }
        sign(&mut changed, &ca_key);
        // PATH-007 (PATH-T054): a signer without an extKeyUsage under a
        // chain that carries none verifies, as Microsoft's Authenticode
        // specification states.
        let witness = matches!(
            label,
            "leaf-no-bc" | "leaf-noncritical" | "leaf-no-ku" | "leaf-no-eku"
        );
        let good = witness
            || matches!(
                label,
                "leaf-ca" | "leaf-no-aki" | "leaf-empty-aki" | "leaf-cert-sign"
            )
            || label == "leaf-serial-zero"
            || label == "leaf-code-signing-any-eku"
            || label.starts_with("leaf-san-");
        if witness {
            write_cert(out, label, &changed);
        }
        if label == "leaf-no-eku" {
            // TEST-T037: the signer and its issuer as one run of DER objects,
            // the input `verify_chain` and `compare_paths` read, so the
            // `verify_chain` fuzzer starts from a path
            // `verify_chain_without_signer_usage` accepts
            // (`the_chain_seed_without_an_eku_is_an_accepted_path`).
            put(
                out,
                "path-chain-leaf-no-eku.der",
                [changed.to_der().unwrap(), ca.to_der().unwrap()].concat(),
            );
        }
        if label == "leaf-no-eku" {
            // PATH-T054: that signer under an issuer whose extKeyUsage
            // lists codeSigning, so the chain is not free of EKUs; and the
            // root re-issued, same subject and key, with an extKeyUsage that
            // lists codeSigning, for the cases that configure it in place of
            // path-root.der under the unchanged chain.
            let mut issuer_eku = ca.clone();
            extension(
                &mut issuer_eku,
                "2.5.29.37",
                false,
                Some(
                    ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3")])
                        .to_der()
                        .unwrap(),
                ),
            );
            sign(&mut issuer_eku, &root_key);
            write_pe(
                out,
                "bad-path-leaf-no-eku-ca-eku",
                &changed,
                core::slice::from_ref(&issuer_eku),
            );
            // The search goes on past a path that carries an EKU: the
            // issuer with one is offered first, the issuer without one
            // second, and the second path is accepted.
            write_pe(
                out,
                "good-path-leaf-no-eku-eku-issuer-first",
                &changed,
                &[issuer_eku.clone(), ca.clone()],
            );
            // The rule is every Authenticode format's but MSIX/AppX's
            // (PATH-T063): the MSI twins.
            write_msi(out, "msi-good-path-leaf-no-eku", &changed, &[ca.clone()]);
            write_msi(
                out,
                "msi-bad-path-leaf-no-eku-ca-eku",
                &changed,
                core::slice::from_ref(&issuer_eku),
            );
            // PATH-T062: the same two chains in the other Authenticode
            // formats, each signing its own generator's content.
            write_formats(out, "good-path-leaf-no-eku", &changed, &ca);
            write_formats(out, "bad-path-leaf-no-eku-ca-eku", &changed, &issuer_eku);
            // An issuer whose extKeyUsage omits code signing: the builder's
            // own EKU check rejects it (at `certificate_chain`), alone, and
            // first or second beside the issuer that lists code signing (the
            // two rank alike, so the first decides).
            let mut issuer_server = ca.clone();
            extension(
                &mut issuer_server,
                "2.5.29.37",
                false,
                Some(
                    ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1")])
                        .to_der()
                        .unwrap(),
                ),
            );
            sign(&mut issuer_server, &root_key);
            write_pe(
                out,
                "bad-path-leaf-no-eku-ca-server-eku",
                &changed,
                core::slice::from_ref(&issuer_server),
            );
            write_pe(
                out,
                "bad-path-leaf-no-eku-ca-server-eku-first",
                &changed,
                &[issuer_server.clone(), issuer_eku.clone()],
            );
            write_pe(
                out,
                "bad-path-leaf-no-eku-ca-eku-first",
                &changed,
                &[issuer_eku.clone(), issuer_server],
            );
            // An issuer that lists Microsoft's Application Policies (the
            // syntax of certificatePolicies) for serverAuth, not critical,
            // and no extKeyUsage: not counted (owner, PR #290), so it
            // verifies.
            let mut issuer_app_policies = ca.clone();
            extension(
                &mut issuer_app_policies,
                "1.3.6.1.4.1.311.21.10",
                false,
                Some(seq(&[seq(&[oid(&[43, 6, 1, 5, 5, 7, 3, 1])])])),
            );
            sign(&mut issuer_app_policies, &root_key);
            write_pe(
                out,
                "good-path-leaf-no-eku-ca-app-policies",
                &changed,
                &[issuer_app_policies],
            );
            // An issuer whose extKeyUsage lists nothing, second beside one
            // that lists code signing: the builder's empty-EKU failure
            // ranks above the EKU-free rejection, so it decides though it
            // is not first.
            let mut issuer_empty_eku = ca.clone();
            extension(&mut issuer_empty_eku, "2.5.29.37", false, Some(seq(&[])));
            sign(&mut issuer_empty_eku, &root_key);
            write_pe(
                out,
                "bad-path-leaf-no-eku-ca-eku-then-ca-empty-eku",
                &changed,
                &[issuer_eku.clone(), issuer_empty_eku],
            );
            // The rule is judged before rssig's other path checks: an issuer
            // that lists code signing and whose keyUsage lacks keyCertSign
            // (cRLSign alone, as "ca-ku") is reported for its EKU.
            let mut issuer_eku_no_cert_sign = issuer_eku;
            extension(
                &mut issuer_eku_no_cert_sign,
                "2.5.29.15",
                true,
                Some(tlv(3, &[1, 2])),
            );
            sign(&mut issuer_eku_no_cert_sign, &root_key);
            write_pe(
                out,
                "bad-path-leaf-no-eku-ca-eku-no-cert-sign",
                &changed,
                &[issuer_eku_no_cert_sign],
            );
            // A signer without an extKeyUsage that carries Microsoft's
            // Application Policies (serverAuth): Application Policies is no
            // extKeyUsage (owner, PR #290), so it verifies under a chain that
            // carries none.
            let mut signer_app_policies = changed.clone();
            extension(
                &mut signer_app_policies,
                "1.3.6.1.4.1.311.21.10",
                false,
                Some(seq(&[seq(&[oid(&[43, 6, 1, 5, 5, 7, 3, 1])])])),
            );
            sign(&mut signer_app_policies, &ca_key);
            write_pe(
                out,
                "good-path-leaf-app-policies-no-eku",
                &signer_app_policies,
                &[ca.clone()],
            );
            let mut root_eku = root.clone();
            extension(
                &mut root_eku,
                "2.5.29.37",
                false,
                Some(
                    ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3")])
                        .to_der()
                        .unwrap(),
                ),
            );
            sign(&mut root_eku, &root_key);
            write_cert(out, "root-eku", &root_eku);
            // A root whose extKeyUsage lists only serverAuth, and one whose
            // extKeyUsage is a SEQUENCE holding no OID (an INTEGER), which
            // loads (TRUST-003 reads only the SEQUENCE): each carries one.
            // A root whose extKeyUsage is no SEQUENCE (a NULL) is refused
            // when loaded and never reaches the rule.
            for (label, value) in [
                (
                    "root-server-eku",
                    ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1")])
                        .to_der()
                        .unwrap(),
                ),
                ("root-eku-not-oids", seq(&[tlv(2, &[0])])),
                ("root-malformed-eku", tlv(5, &[])),
            ] {
                let mut variant = root.clone();
                extension(&mut variant, "2.5.29.37", false, Some(value));
                sign(&mut variant, &root_key);
                write_cert(out, label, &variant);
            }
            // The root's key under another name, with an extKeyUsage that
            // lists code signing: a root of the anchor's key whatever its
            // name, so it closes the path through path-root.der.
            let mut other_name_eku = certificate(
                "root by another name",
                102,
                &root_key,
                "root by another name",
                &root_key,
                true,
            );
            extension(
                &mut other_name_eku,
                "2.5.29.37",
                false,
                Some(
                    ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3")])
                        .to_der()
                        .unwrap(),
                ),
            );
            sign(&mut other_name_eku, &root_key);
            write_cert(out, "root-other-name-eku", &other_name_eku);
            // The root with Microsoft's Application Policies (serverAuth)
            // and no extKeyUsage: not counted for PATH-007 (owner, PR
            // #290).
            let mut root_app_policies = root.clone();
            extension(
                &mut root_app_policies,
                "1.3.6.1.4.1.311.21.10",
                false,
                Some(seq(&[seq(&[oid(&[43, 6, 1, 5, 5, 7, 3, 1])])])),
            );
            sign(&mut root_app_policies, &root_key);
            write_cert(out, "root-app-policies", &root_app_policies);
            // The root's key cross-signed by the other root, no extKeyUsage:
            // beside path-root-eku.der, whose extKeyUsage restricts that
            // key, the path through it to path-other-root.der carries one
            // too (owner, PR #290); beside path-root.der it verifies.
            let cross_root = certificate("root", 103, &root_key, "other root", &other_key, true);
            write_pe(
                out,
                "path-leaf-no-eku-cross-root",
                &changed,
                &[ca.clone(), cross_root],
            );
        }
        write_pe(
            out,
            &format!("{}-path-{label}", if good { "good" } else { "bad" }),
            &changed,
            &[ca.clone()],
        );
    }
    for (label, oid) in MALFORMED_EXTENSIONS {
        let mut changed_ca = ca.clone();
        extension(&mut changed_ca, oid, false, Some(MALFORMED_VALUE.to_vec()));
        sign(&mut changed_ca, &root_key);
        if label == "ski" {
            // PATH-013 with PATH-009: the malformed candidate comes first, and
            // path building must go on to the valid issuer.
            write_pe(
                out,
                "good-path-ca-malformed-first",
                &leaf,
                &[changed_ca.clone(), ca.clone()],
            );
            // PATH-013 with PATH-008: one candidate lacks keyCertSign and the
            // other has a malformed extension; the malformed extension is
            // reported.
            let mut no_cert_sign = ca.clone();
            extension(&mut no_cert_sign, "2.5.29.15", true, Some(tlv(3, &[1, 2])));
            sign(&mut no_cert_sign, &root_key);
            write_pe(
                out,
                "bad-path-ca-ku-and-malformed",
                &leaf,
                &[changed_ca.clone(), no_cert_sign],
            );
        }
        if label == "bc" {
            // PATH-013: a candidate whose basicConstraints does not decode is
            // set aside by the path, and reported with the extension marked.
            write_pe(
                out,
                "good-path-ca-malformed-bc-first",
                &leaf,
                &[changed_ca.clone(), ca.clone()],
            );
        }
        write_pe(
            out,
            &format!("bad-path-ca-malformed-{label}"),
            &leaf,
            &[changed_ca],
        );
        let mut changed_leaf = leaf.clone();
        extension(
            &mut changed_leaf,
            oid,
            false,
            Some(MALFORMED_VALUE.to_vec()),
        );
        sign(&mut changed_leaf, &ca_key);
        write_pe(
            out,
            &format!("bad-path-leaf-malformed-{label}"),
            &changed_leaf,
            &[ca.clone()],
        );
    }
    // PATH-013: webpki itself rejects a subjectAltName that is no SEQUENCE.
    let mut san_octets = ca.clone();
    extension(&mut san_octets, "2.5.29.17", false, Some(vec![0x04, 0x00]));
    sign(&mut san_octets, &root_key);
    write_pe(
        out,
        "bad-path-ca-san-not-a-sequence",
        &leaf,
        core::slice::from_ref(&san_octets),
    );
    // PATH-013: the signer's issuer is missing, and a malformed CA issues only
    // an unrelated embedded certificate, so it is not the cause.
    let unrelated = on_no_path(140, &root_key, |dangling| {
        extension(dangling, "2.5.29.14", false, Some(MALFORMED_VALUE.to_vec()));
    });
    write_pe(
        out,
        "bad-path-unrelated-malformed-issuer",
        &leaf,
        &unrelated,
    );
    // PATH-013: an rfc822Name with a byte above 0x7F is no IA5String.
    let mut non_ascii = leaf.clone();
    extension(
        &mut non_ascii,
        "2.5.29.17",
        false,
        Some(seq(&[tlv(0x81, b"us\xc3\xa9r@example.invalid")])),
    );
    sign(&mut non_ascii, &ca_key);
    write_pe(
        out,
        "bad-path-leaf-san-non-ascii",
        &non_ascii,
        core::slice::from_ref(&ca),
    );
    // PATH-013 (PATH-T069): a directoryName that is no Unicode text in the
    // signer's extensions, and in a root's.
    for (file, oid, value) in extensions_of_no_unicode_text(&ca) {
        let mut signer = leaf.clone();
        extension(&mut signer, oid, false, Some(value));
        sign(&mut signer, &ca_key);
        write_pe(out, file, &signer, core::slice::from_ref(&ca));
    }
    for (file, oid, value) in [
        (
            "root-san-name-not-utf8",
            "2.5.29.17",
            seq(&[name_not_utf8()]),
        ),
        (
            "root-nc-name-not-utf8",
            "2.5.29.30",
            seq(&[tlv(0xa1, &seq(&[name_not_utf8()]))]),
        ),
    ] {
        let mut damaged = root.clone();
        extension(&mut damaged, oid, oid == "2.5.29.30", Some(value));
        sign(&mut damaged, &root_key);
        write_cert(out, file, &damaged);
    }
    // PATH-013 (PATH-T071): a tagged field written twice or after a higher
    // numbered one, which x509-cert drops while a still higher one may follow.
    // The signer's one distribution point names the listed point and then the
    // other one, whose partition `crl-issuer-idp-other-revoked.crl` revokes
    // its serial.
    let named = |point: &str| tlv(0xa0, &tlv(0xa0, &tlv(0x86, point.as_bytes())));
    let (listed, dropped) = (named(LISTED_POINT), named(OTHER_POINT));
    for (label, point) in [
        ("repeated", vec![listed.clone(), dropped.clone()]),
        (
            "repeated-after-reasons",
            vec![listed, tlv(0x81, &[6, 0x40]), dropped],
        ),
    ] {
        let mut signer = certificate(
            "publisher",
            SCOPED_LEAF_SERIAL,
            &leaf_key,
            "issuer",
            &ca_key,
            false,
        );
        extension(&mut signer, "2.5.29.31", false, Some(seq(&[seq(&point)])));
        sign(&mut signer, &ca_key);
        write_pe(
            out,
            &format!("bad-path-leaf-crldp-name-{label}"),
            &signer,
            core::slice::from_ref(&ca),
        );
    }
    let key_identifier_of = |issuer: &Certificate| {
        let value = authority_key_identifier(issuer);
        der::one(&value, 0x30).unwrap().body.to_vec()
    };
    // The keyIdentifier between authorityCertIssuer and the serial number.
    let mut misordered = leaf.clone();
    let issuer_of_ca = tlv(0xa1, &tlv(0xa4, &name("root").to_der().unwrap()));
    let serial_of_ca = tlv(0x82, &[ISSUER_SERIAL as u8]);
    extension(
        &mut misordered,
        AUTHORITY_KEY_IDENTIFIER,
        false,
        Some(seq(&[issuer_of_ca, key_identifier_of(&ca), serial_of_ca])),
    );
    sign(&mut misordered, &ca_key);
    write_pe(
        out,
        "bad-path-leaf-aki-key-after-issuer",
        &misordered,
        core::slice::from_ref(&ca),
    );
    let key_twice = seq(&[key_identifier_of(&root), key_identifier_of(&root)]);
    let mut repeating = ca.clone();
    extension(
        &mut repeating,
        AUTHORITY_KEY_IDENTIFIER,
        false,
        Some(key_twice.clone()),
    );
    sign(&mut repeating, &root_key);
    write_pe(out, "bad-path-ca-aki-key-repeated", &leaf, &[repeating]);
    // PATH-013 with PATH-009: a rollover whose cross-certificate, first in the
    // file, repeats its keyIdentifier, beside a certificate of the same name
    // and key by the other root.
    let rolled_key = key(45);
    let mut cross = certificate("root", 170, &rolled_key, "root", &root_key, true);
    extension(&mut cross, AUTHORITY_KEY_IDENTIFIER, false, Some(key_twice));
    sign(&mut cross, &root_key);
    write_pe(
        out,
        "good-path-rollover-aki-key-repeated-first",
        &certificate("publisher", 172, &leaf_key, "root", &rolled_key, false),
        &[
            cross,
            certificate("root", 171, &rolled_key, "other root", &other_key, true),
        ],
    );
    // PATH-038: a cRLDistributionPoints whose one point has neither a
    // distributionPoint nor a cRLIssuer (an empty SEQUENCE), or a cRLIssuer
    // that holds no name, which RFC 5280 section 4.2.1.13 forbids, in the
    // signer and in the intermediate; beside them the narrowly changed good
    // point, a cRLIssuer alone naming the certificate's issuer, which the
    // RFC allows. A full CRL of the issuer that revokes the signer (serial
    // 120) shows that the signer's point is judged before its revocation.
    write_crl_with(out, &ca, &ca_key, "issuer-revoked-leaf", false, Some(120));
    // PATH-038 with PATH-011: a configured root is a key, so the root with
    // an empty point still anchors `good-path-basic.exe`.
    let mut root_empty_point = root.clone();
    extension(
        &mut root_empty_point,
        "2.5.29.31",
        false,
        Some(seq(&[seq(&[])])),
    );
    sign(&mut root_empty_point, &root_key);
    write_cert(out, "root-crldp-empty-point", &root_empty_point);
    // PATH-013 with PATH-011 (PATH-T016): the root with one extension that does
    // not decode, for each of the eight, one whose nameConstraints holds an
    // otherName that does not decode, which the path builder does not read,
    // and one whose extKeyUsage holds a purpose that is no DER OID.
    for (label, oid, value) in MALFORMED_EXTENSIONS
        .map(|(label, oid)| (label, oid, MALFORMED_VALUE.to_vec()))
        .into_iter()
        .chain([
            ("nc-other-name", "2.5.29.30", undecodable_other_name()),
            ("eku-padded-purpose", "2.5.29.37", padded_purpose()),
        ])
    {
        let mut damaged = root.clone();
        extension(&mut damaged, oid, false, Some(value));
        sign(&mut damaged, &root_key);
        write_cert(out, &format!("root-undecodable-{label}"), &damaged);
    }
    // The other root, for a file with a path to each (PATH-013 with CRL-011).
    for (label, oid) in [("ski", "2.5.29.14"), ("bc", "2.5.29.19")] {
        let mut damaged = other.clone();
        extension(&mut damaged, oid, false, Some(MALFORMED_VALUE.to_vec()));
        sign(&mut damaged, &other_key);
        write_cert(out, &format!("other-root-undecodable-{label}"), &damaged);
    }
    // PATH-014 with PATH-011 (PATH-T085): each root with its
    // subjectKeyIdentifier twice, the second a copy of the first.
    for (label, clean, signer) in [
        ("root", &root, &root_key),
        ("other-root", &other, &other_key),
    ] {
        let mut repeating = clean.clone();
        repeat_extension(&mut repeating, "2.5.29.14");
        sign(&mut repeating, signer);
        write_cert(out, &format!("{label}-repeated-ski"), &repeating);
    }
    for (label, cert, issuer, issuer_key) in [
        ("leaf", &leaf, "issuer", &ca_key),
        ("ca", &ca, "root", &root_key),
    ] {
        let named = tlv(0xa2, &tlv(0xa4, &name(issuer).to_der().unwrap()));
        for (form, good, point) in [
            ("crl-issuer-only", true, seq(&[named])),
            ("empty-point", false, seq(&[])),
            ("empty-crl-issuer", false, seq(&[tlv(0xa2, &[])])),
        ] {
            let mut changed = cert.clone();
            extension(&mut changed, "2.5.29.31", false, Some(seq(&[point])));
            sign(&mut changed, issuer_key);
            let (signer, chain) = if label == "leaf" {
                (changed, ca.clone())
            } else {
                (leaf.clone(), changed)
            };
            write_pe(
                out,
                &format!(
                    "{}-path-{label}-crldp-{form}",
                    if good { "good" } else { "bad" }
                ),
                &signer,
                &[chain],
            );
        }
    }
    // PATH-014: a certificate that repeats an extension, the second instance
    // a copy of the first so that each one decodes.
    for (who, label, oid) in REPEATED_EXTENSIONS {
        let (mut changed_leaf, mut changed_ca) = (leaf.clone(), ca.clone());
        if who == "leaf" {
            repeat_extension(&mut changed_leaf, oid);
            sign(&mut changed_leaf, &ca_key);
        } else {
            if label == "san" {
                dns(&mut changed_ca, "issuer.example.invalid");
            }
            repeat_extension(&mut changed_ca, oid);
            sign(&mut changed_ca, &root_key);
        }
        if (who, label) == ("ca", "ski") {
            // PATH-014 with PATH-009: the repeating candidate comes first,
            // and path building must go on to the valid issuer.
            write_pe(
                out,
                "good-path-ca-repeated-first",
                &leaf,
                &[changed_ca.clone(), ca.clone()],
            );
        }
        if (who, label) == ("ca", "san") {
            // PATH-014 with PATH-009: a candidate webpki rejects comes first,
            // and path building must go on to the valid issuer.
            write_pe(
                out,
                "good-path-ca-repeated-san-first",
                &leaf,
                &[changed_ca.clone(), ca.clone()],
            );
            // PATH-044: the signer's issuer is missing, and a CA that
            // repeats its subjectAltName issues only an unrelated embedded
            // certificate, so it is on no path; and the same with the CA's
            // subjectAltName once, so that it reads.
            let unread = on_no_path(142, &root_key, |dangling| {
                dns(dangling, "dangling.example.invalid");
                repeat_extension(dangling, "2.5.29.17");
            });
            write_pe(out, "bad-path-unrelated-repeated-issuer", &leaf, &unread);
            let reads = on_no_path(142, &root_key, |dangling| {
                dns(dangling, "dangling.example.invalid");
            });
            write_pe(out, "bad-path-unrelated-issuer", &leaf, &reads);
            // PATH-044 with PATH-035: the signer's issuer, which lacks
            // keyCertSign as in "ca-ku", beside the CA that does not read.
            let mut no_cert_sign = ca.clone();
            extension(&mut no_cert_sign, "2.5.29.15", true, Some(tlv(3, &[1, 2])));
            sign(&mut no_cert_sign, &root_key);
            let [stranger, dangling] = unread;
            write_pe(
                out,
                "bad-path-ca-ku-beside-unrelated-repeated-issuer",
                &leaf,
                &[no_cert_sign, stranger, dangling],
            );
        }
        write_pe(
            out,
            &format!("bad-path-{who}-repeated-{label}"),
            &changed_leaf,
            &[changed_ca],
        );
    }
    // PATH-014 with PATH-013: the repeat is reported, though the malformed
    // value sits before it.
    for who in BOTH_DEFECTS {
        let (mut changed, issuer_key) = if who == "leaf" {
            (leaf.clone(), &ca_key)
        } else {
            (ca.clone(), &root_key)
        };
        changed
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|e| e.extn_id.to_string() == "2.5.29.14")
            .unwrap()
            .extn_value = OctetString::new(MALFORMED_VALUE.to_vec()).unwrap();
        repeat_extension(&mut changed, "2.5.29.35");
        sign(&mut changed, issuer_key);
        let (signer, candidate) = if who == "leaf" {
            (changed, ca.clone())
        } else {
            (leaf.clone(), changed)
        };
        write_pe(
            out,
            &format!("bad-path-{who}-repeated-and-malformed"),
            &signer,
            &[candidate],
        );
    }
    // PATH-039 (PATH-T032): a self-signed signer with neither key
    // identifier, trusted as its own root: the root at the top of its own
    // path, which needs neither.
    let mut own = certificate("own signer", 150, &leaf_key, "own signer", &leaf_key, false);
    extension(&mut own, AUTHORITY_KEY_IDENTIFIER, false, None);
    extension(&mut own, SUBJECT_KEY_IDENTIFIER, false, None);
    sign(&mut own, &leaf_key);
    write_cert(out, "own-signer", &own);
    write_pe(
        out,
        "good-path-own-signer-no-key-identifiers",
        &own,
        core::slice::from_ref(&own),
    );
    // PATH-045 (PATH-T052): an intermediate and a signer that each carry both
    // unique identifiers, the subject's of three bits; and a signer whose
    // issuerUniqueID has a bit set among its unused bits, which is not DER.
    let bits = |unused, octet| Some(::der::asn1::BitString::new(unused, vec![octet]).unwrap());
    let mut unique_ca = ca.clone();
    let mut unique_leaf = leaf.clone();
    for (cert, key) in [(&mut unique_ca, &root_key), (&mut unique_leaf, &ca_key)] {
        cert.tbs_certificate.issuer_unique_id = bits(0, 0x01);
        cert.tbs_certificate.subject_unique_id = bits(5, 0xa0);
        sign(cert, key);
    }
    write_pe(out, "good-path-unique-ids", &unique_leaf, &[unique_ca]);
    let mut padded = leaf.clone();
    padded.tbs_certificate.issuer_unique_id = bits(5, 0xa1);
    sign(&mut padded, &ca_key);
    write_pe(
        out,
        "bad-path-leaf-unique-id-unused-bits",
        &padded,
        core::slice::from_ref(&ca),
    );
    // PATH-020: dates before 1970. An intermediate from 1950 with a signer from
    // the last second of 1969; a signer whose validity ended in that second;
    // and the root, with a validity that did.
    let written = DATES_BEFORE_1970.map(|(written, _)| {
        <x509_cert::time::Time as ::der::Decode>::from_der(written).expect("a time x509-cert reads")
    });
    let early = |cert: &Certificate, dates: [Option<_>; 2], key: &SigningKey| {
        let mut cert = cert.clone();
        let validity = &mut cert.tbs_certificate.validity;
        validity.not_before = dates[0].unwrap_or(validity.not_before);
        validity.not_after = dates[1].unwrap_or(validity.not_after);
        let tbs = with_dates_before_1970(cert.tbs_certificate.to_der().unwrap());
        let signature: Signature = key.sign(&tbs);
        cert.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
        cert
    };
    let ended = [Some(written[0]), Some(written[1])];
    for (label, signer, issuer) in [
        (
            "good-path-before-1970",
            early(&leaf, [Some(written[1]), None], &ca_key),
            early(&ca, [Some(written[0]), None], &root_key),
        ),
        (
            "bad-path-leaf-ended-before-1970",
            early(&leaf, ended, &ca_key),
            ca.clone(),
        ),
    ] {
        let base = base_pe(true);
        let content = image_content(&base, true, None);
        let cms = with_dates_before_1970(signed_data(&content, &signer, &[issuer]));
        put(out, format!("{label}.exe"), attach(base, &cms, true));
    }
    put(
        out,
        "path-root-before-1970.der".to_string(),
        with_dates_before_1970(early(&root, ended, &root_key).to_der().unwrap()),
    );
    // CRL-071: the issuer's CRL with a date before 1970, one kind of date each.
    let invalid = Extension {
        extn_id: "2.5.29.24".parse().unwrap(),
        critical: false,
        extn_value: OctetString::new(DATES_BEFORE_1970[1].0).unwrap(),
    };
    let serial = |cert: &Certificate| cert.tbs_certificate.serial_number.clone();
    for (file, dates, listing) in [
        ("issued", [Some(written[0]), None], None),
        ("next-update", ended, None),
        (
            "revoked-leaf",
            [None, None],
            Some((serial(&leaf), written[0], None)),
        ),
        (
            "revoked-leaf-invalid",
            [None, None],
            Some((serial(&leaf), tm(NOW - 50), Some(vec![invalid.clone()]))),
        ),
        (
            "revoked-other",
            [None, None],
            Some((serial(&ca), written[0], Some(vec![invalid]))),
        ),
    ] {
        let tbs = crate::x509_model::TbsCertList {
            version: x509_cert::Version::V2,
            signature: ca.signature_algorithm.clone(),
            issuer: ca.tbs_certificate.subject.clone(),
            this_update: dates[0].unwrap_or(tm(NOW - 100)),
            next_update: Some(dates[1].unwrap_or(tm(NOW + 1000))),
            revoked_certificates: listing.map(
                |(serial_number, revocation_date, crl_entry_extensions)| {
                    vec![crate::x509_model::RevokedCert {
                        serial_number: crate::x509_model::tests::listed(serial_number),
                        revocation_date,
                        crl_entry_extensions,
                    }]
                },
            ),
            crl_extensions: Some(vec![Extension {
                extn_id: "2.5.29.20".parse().unwrap(),
                critical: false,
                extn_value: OctetString::new([2, 1, 1]).unwrap(),
            }]),
        };
        let tbs = with_dates_before_1970(tbs.to_der().unwrap());
        let signature: Signature = ca_key.sign(&tbs);
        let signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
        let algorithm = ca.signature_algorithm.to_der().unwrap();
        let crl = seq(&[tbs, algorithm, signature.to_der().unwrap()]);
        put(out, format!("crl-issuer-{file}-before-1970.crl"), crl);
    }
    // CRL-076: the issuer's CRL with an extension rssig does not know, whose
    // value is one octet longer than webpki takes.
    for (file, critical, listed) in [
        ("long-extension", false, false),
        ("long-extension-revoked-leaf", false, true),
        ("long-critical-extension", true, false),
    ] {
        let extension = |oid: &str, critical, value: &[u8]| Extension {
            extn_id: oid.parse().unwrap(),
            critical,
            extn_value: OctetString::new(value).unwrap(),
        };
        let tbs = crate::x509_model::TbsCertList {
            version: x509_cert::Version::V2,
            signature: ca.signature_algorithm.clone(),
            issuer: ca.tbs_certificate.subject.clone(),
            // Newer than `crl-issuer-revoked-leaf-before-1970.crl`.
            this_update: tm(NOW - 50),
            next_update: Some(tm(NOW + 1000)),
            revoked_certificates: listed.then(|| {
                vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(serial(&leaf)),
                    revocation_date: tm(NOW - 50),
                    crl_entry_extensions: None,
                }]
            }),
            crl_extensions: Some(vec![
                extension("2.5.29.20", false, &[2, 1, 1]),
                extension("1.2.3.4.5", critical, &vec![0; 65_535]),
            ]),
        };
        let tbs = tbs.to_der().unwrap();
        let signature: Signature = ca_key.sign(&tbs);
        let signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
        let algorithm = ca.signature_algorithm.to_der().unwrap();
        let crl = seq(&[tbs, algorithm, signature.to_der().unwrap()]);
        put(out, format!("crl-issuer-{file}.crl"), crl);
    }
    let mut lower = ca.clone();
    lower.tbs_certificate.issuer = name("upper");
    // Cross-signing: the AKI names the new issuer's key (PATH-039).
    extension(
        &mut lower,
        AUTHORITY_KEY_IDENTIFIER,
        false,
        Some(authority_key_identifier(&upper)),
    );
    sign(&mut lower, &upper_key);
    write_cert(out, "lower", &lower);
    write_pe(
        out,
        "good-path-pathlen",
        &leaf,
        &[lower.clone(), upper.clone()],
    );
    let mut short = upper.clone();
    bc(&mut short, true, Some(0));
    sign(&mut short, &root_key);
    write_pe(out, "bad-path-pathlen", &leaf, &[lower, short]);
    // PATH-004, PATH-005 (PATH-T036): the issuer's old key, which certified the
    // key the signer is issued under: a self-issued certificate below one whose
    // pathLenConstraint is 0, and below one that excludes the issuer's own name.
    // The second signer has that name itself, and the old key issued it. Each
    // key's CRL names its key (CRL-008).
    let old_key = key(45);
    let old = certificate("issuer", 180, &old_key, "root", &root_key, true);
    let renewed = certificate("issuer", 181, &ca_key, "issuer", &old_key, true);
    let mut limited = old.clone();
    bc(&mut limited, true, Some(0));
    sign(&mut limited, &root_key);
    let mut excluding = old.clone();
    extension(
        &mut excluding,
        "2.5.29.30",
        true,
        Some(directory_constraint(0xa1, &[directory("issuer")])),
    );
    sign(&mut excluding, &root_key);
    for (label, above) in [("pathlen", limited), ("name-excluded", excluding.clone())] {
        write_pe(
            out,
            &format!("good-path-self-issued-{label}"),
            &leaf,
            &[renewed.clone(), above],
        );
    }
    write_pe(
        out,
        "bad-path-self-issued-signer-name-excluded",
        &certificate("issuer", 182, &leaf_key, "issuer", &old_key, false),
        &[excluding],
    );
    write_crl_with(out, &ca, &ca_key, "issuer-akid", true, None);
    write_crl_with(out, &old, &old_key, "issuer-old-akid", true, None);
    let mut constrained = ca.clone();
    constraints(
        &mut constrained,
        "allowed.invalid",
        Some("blocked.allowed.invalid"),
    );
    sign(&mut constrained, &root_key);
    write_cert(out, "constrained", &constrained);
    for (label, host) in [
        ("good", "app.allowed.invalid"),
        ("outside", "outside.invalid"),
        ("excluded", "blocked.allowed.invalid"),
    ] {
        let mut changed = leaf.clone();
        dns(&mut changed, host);
        sign(&mut changed, &ca_key);
        if label == "good" {
            write_cert(out, &format!("dns-{label}"), &changed);
        }
        write_pe(
            out,
            &format!(
                "{}-path-name-{label}",
                if label == "good" { "good" } else { "bad" }
            ),
            &changed,
            &[constrained.clone()],
        );
    }
    // Same DN, wrong key is not an issuer; test both candidate orders.
    let wrong = certificate("issuer", 111, &key(45), "root", &root_key, true);
    write_pe(
        out,
        "bad-path-wrong-key",
        &leaf,
        core::slice::from_ref(&wrong),
    );
    write_pe(
        out,
        "good-path-wrong-key-first",
        &leaf,
        &[wrong.clone(), ca.clone()],
    );
    write_pe(out, "good-path-wrong-key-last", &leaf, &[ca.clone(), wrong]);
    let mut cross = ca.clone();
    cross.tbs_certificate.issuer = name("other root");
    extension(
        &mut cross,
        AUTHORITY_KEY_IDENTIFIER,
        false,
        Some(authority_key_identifier(&other)),
    );
    sign(&mut cross, &other_key);
    write_cert(out, "cross", &cross);
    write_pe(
        out,
        "bad-path-cross-untrusted",
        &leaf,
        &[cross.clone(), other.clone()],
    );
    write_pe(
        out,
        "good-path-cross-first",
        &leaf,
        &[cross.clone(), other.clone(), ca.clone()],
    );
    // CRL-T001: a cross certificate whose KeyUsage lacks keyCertSign (cRLSign
    // only), first, so that its path fails the path checks whatever its CRLs say.
    let mut cross_no_cert_sign = cross.clone();
    extension(
        &mut cross_no_cert_sign,
        "2.5.29.15",
        true,
        Some(tlv(3, &[1, 2])),
    );
    sign(&mut cross_no_cert_sign, &other_key);
    write_pe(
        out,
        "crl-path-cross-no-cert-sign",
        &leaf,
        &[cross_no_cert_sign.clone(), other.clone(), ca.clone()],
    );
    // PATH-035: the same certificates with the issuer first, so that with
    // only the other root configured the issuer the search follows to no
    // root is tried before the path that lacks keyCertSign.
    write_pe(
        out,
        "bad-path-cross-no-cert-sign-last",
        &leaf,
        &[ca.clone(), other.clone(), cross_no_cert_sign],
    );
    // CRL-T004: a self-issued key rollover. The root's name is carried by a
    // second key, certified by the root; the signer is issued under that
    // name by the second key. Two certificates on the path therefore have
    // issuers of the same name and different keys, each with its own CRL.
    let rollover_key = key(45);
    let rollover = certificate("root", 140, &rollover_key, "root", &root_key, true);
    let rolled_leaf = certificate("publisher", 141, &leaf_key, "root", &rollover_key, false);
    write_pe(
        out,
        "good-path-self-issued-rollover",
        &rolled_leaf,
        core::slice::from_ref(&rollover),
    );
    write_crl(out, &rollover, &rollover_key, "rollover");
    // CRL-067: a partition of the rollover key that names no key and holds
    // onlyContainsUserCerts before its distributionPoint.
    write_scoped_crl(
        out,
        "crl-rollover-idp-point-after-role.crl",
        (&rollover, &rollover_key),
        Some(point_after_role()),
        None,
    );
    // PATH-037, CRL-T035: the same rollover with a name spelled in another
    // ASCII case, which the builder still links (OpenSSL's name comparison),
    // so CRL-008 must still see two issuers of one name. First the signer's
    // issuer, "ROOT" against the rollover certificate's subject "root"; then
    // the rollover certificate's own subject "ROOT", the signer's issuer
    // written to match, against the root's subject "root".
    write_pe(
        out,
        "good-path-self-issued-rollover-signer-issuer-case",
        &certificate("publisher", 142, &leaf_key, "ROOT", &rollover_key, false),
        core::slice::from_ref(&rollover),
    );
    let rollover_upper = certificate("ROOT", 144, &rollover_key, "root", &root_key, true);
    write_pe(
        out,
        "good-path-self-issued-rollover-subject-case",
        &certificate("publisher", 143, &leaf_key, "ROOT", &rollover_key, false),
        core::slice::from_ref(&rollover_upper),
    );
    // Its rollover key's CRL naming no key, spelled as that key's certificate
    // names itself ("ROOT"), as such a CA writes it: CRL-008 still rejects,
    // and webpki, which pairs CRLs by exact bytes, has no failure to show.
    write_crl(out, &rollover_upper, &rollover_key, "rollover-upper");
    // CRL-008, CRL-T127: a rollover certificate named "root" with a no-break
    // space (U+00A0) after it, which OpenSSL's comparison keeps apart from
    // "root": two issuers of two names on the path, each with its own CRL
    // naming no key.
    let rollover_nbsp = certificate("root\u{a0}", 150, &rollover_key, "root", &root_key, true);
    write_pe(
        out,
        "good-path-rollover-subject-nbsp",
        &certificate(
            "publisher",
            151,
            &leaf_key,
            "root\u{a0}",
            &rollover_key,
            false,
        ),
        core::slice::from_ref(&rollover_nbsp),
    );
    write_crl(out, &rollover_nbsp, &rollover_key, "rollover-nbsp");
    // CRL-T004: the same CRL with its issuer as a PrintableString. Its bytes
    // differ from the root CRL's issuer, but the two issuers on the path are
    // still one name, so CRL-008 still rejects the path.
    write_crl_named(
        out,
        &rollover,
        &rollover_key,
        "rollover-printable",
        false,
        None,
        (NOW - 100, NOW + 1000),
        printable_name(&rollover.tbs_certificate.subject),
    );
    // The same two CRLs, each naming its issuer's key: the case in which
    // OpenSSL, BoringSSL and Bouncy Castle all tell the two issuers apart.
    // CRL-T001: the root's CRL, expired: on a cross-certified file the root
    // path's only CRL then needs a refresh while the other path is revoked.
    write_crl_at(
        out,
        &root,
        &root_key,
        "root-expired",
        false,
        None,
        (NOW - 2000, NOW - 1000),
    );
    // PR #64: the root's CRL, not yet valid: a CRL a source could replace,
    // named under certificates_with_replaceable_crl rather than as expired.
    write_crl_at(
        out,
        &root,
        &root_key,
        "root-not-yet-valid",
        false,
        None,
        (NOW + 1000, NOW + 2000),
    );
    write_crl_with(out, &root, &root_key, "root-akid", true, None);
    write_crl_with(out, &rollover, &rollover_key, "rollover-akid", true, None);
    // PATH-022 (PATH-T073): a newer CRL of the same key that lists the signer
    // of good-path-rollover-email-subject.exe.
    write_crl_at(
        out,
        &rollover,
        &rollover_key,
        "rollover-akid-revoked-signer",
        true,
        Some(172),
        (NOW - 50, NOW + 1000),
    );
    // CRL-058 (CRL-T103): path-rollover.crl, naming no key, padded with an
    // extension the reader ignores so that it is larger than
    // path-rollover-akid.crl: the CRL that names no key decides although a
    // byte order alone would choose the smaller, identified one.
    put(
        out,
        "path-rollover-padded.crl",
        crl_applicability::crl_full(
            &rollover.tbs_certificate.subject.to_string(),
            &rollover_key,
            NOW - 100,
            Some(NOW + 1000),
            None,
            vec![crl_applicability::padding_extension(64)],
            None,
        ),
    );
    // The root key's CRL revoking the rollover certificate, which webpki's
    // confirmation of such a path does not look at.
    write_crl_with(
        out,
        &root,
        &root_key,
        "root-akid-revoked-rollover",
        true,
        Some(140),
    );
    // CRL-T001: an expired cross certificate, first, so that webpki's highest
    // ranked error (expiry) comes from a path other than the one that only
    // lacks a root CRL.
    let mut cross_expired = cross.clone();
    cross_expired.tbs_certificate.validity.not_after = tm(NOW - 1);
    sign(&mut cross_expired, &other_key);
    write_pe(
        out,
        "crl-path-cross-expired-first",
        &leaf,
        &[cross_expired, other.clone(), ca.clone()],
    );
    // PATH-025: two issuers of one name and key, both expired at NOW, one
    // second apart. Each fails with a validity error of the same rank, so the
    // search reports the one it tried first: the embedded order, not the
    // certificates' contents, decides which notAfter is reported.
    let expired_issuer = |seconds: u64| {
        let mut expired = ca.clone();
        expired.tbs_certificate.validity.not_after = tm(NOW - seconds);
        sign(&mut expired, &root_key);
        expired
    };
    let (earlier, later) = (expired_issuer(2), expired_issuer(1));
    write_pe(
        out,
        "bad-path-ca-expired-earlier-first",
        &leaf,
        &[earlier.clone(), later.clone()],
    );
    write_pe(
        out,
        "bad-path-ca-expired-later-first",
        &leaf,
        &[later, earlier],
    );
    write_pe(
        out,
        "good-path-cross-last",
        &leaf,
        &[ca.clone(), cross, other],
    );
    // Cryptographically valid A -> B -> A cycle with distinct subject/key
    // pairs, each AKI naming the key that signs it (PATH-039).
    let mut cycle_a = ca.clone();
    cycle_a.tbs_certificate.issuer = name("upper");
    bc(&mut cycle_a, true, None);
    extension(
        &mut cycle_a,
        AUTHORITY_KEY_IDENTIFIER,
        false,
        Some(authority_key_identifier(&upper)),
    );
    sign(&mut cycle_a, &upper_key);
    let mut cycle_b = upper.clone();
    cycle_b.tbs_certificate.issuer = name("issuer");
    bc(&mut cycle_b, true, None);
    extension(
        &mut cycle_b,
        AUTHORITY_KEY_IDENTIFIER,
        false,
        Some(authority_key_identifier(&ca)),
    );
    sign(&mut cycle_b, &ca_key);
    write_pe(
        out,
        "bad-path-cycle",
        &leaf,
        &[cycle_a.clone(), cycle_b.clone()],
    );
    write_pe(
        out,
        "bad-path-cycle-reversed",
        &leaf,
        &[cycle_b.clone(), cycle_a.clone()],
    );
    write_pe(
        out,
        "good-path-cycle-escape",
        &leaf,
        &[cycle_a.clone(), cycle_b.clone(), ca.clone()],
    );
    write_pe(
        out,
        "good-path-cycle-escape-reversed",
        &leaf,
        &[ca.clone(), cycle_b, cycle_a],
    );
    // Configured anchors are trusted key/name/constraints, not path certificates.
    let mut expired = root.clone();
    expired.tbs_certificate.validity.not_after = tm(NOW - 1);
    sign(&mut expired, &root_key);
    write_cert(out, "root-expired", &expired);
    let mut profile = root.clone();
    bc(&mut profile, false, Some(0));
    // digitalSignature and cRLSign but not keyCertSign: not a CA profile, yet
    // its CRLs are usable (CRL-015), so only PATH-011 decides the case.
    extension(&mut profile, "2.5.29.15", true, Some(tlv(3, &[1, 0x82])));
    extension(
        &mut profile,
        "2.5.29.37",
        false,
        Some(
            ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1")])
                .to_der()
                .unwrap(),
        ),
    );
    sign(&mut profile, &root_key);
    write_cert(out, "root-profile", &profile);
    let mut root_nc = root.clone();
    constraints(&mut root_nc, "allowed.invalid", None);
    sign(&mut root_nc, &root_key);
    write_cert(out, "root-constrained", &root_nc);
    let mut root_deny = root.clone();
    constraints(&mut root_deny, "elsewhere.invalid", None);
    sign(&mut root_deny, &root_key);
    write_cert(out, "root-denied", &root_deny);
    let mut named = leaf.clone();
    dns(&mut named, "app.allowed.invalid");
    sign(&mut named, &ca_key);
    write_pe(out, "good-path-root-name", &named, &[ca.clone()]);
    // PATH-023 (PATH-T033): roots whose name constraints RFC 5280's syntax
    // forbids, each of which would otherwise permit the signer of
    // good-path-root-name.exe (app.allowed.invalid): an empty permitted list
    // beside an excluded one that does not match, an empty excluded list
    // beside a permitted one that matches, neither list, and a dNSName
    // constraint with a leading period, which takes the names below it and is
    // not refused.
    for (label, value) in [
        (
            "root-empty-permitted",
            seq(&[
                tlv(0xa0, &[]),
                tlv(0xa1, &seq(&[tlv(0x82, b"elsewhere.invalid")])),
            ]),
        ),
        (
            "root-empty-excluded",
            seq(&[
                tlv(0xa0, &seq(&[tlv(0x82, b"allowed.invalid")])),
                tlv(0xa1, &[]),
            ]),
        ),
        ("root-no-subtrees", tlv(0x30, &[])),
        (
            "root-leading-period",
            seq(&[tlv(0xa0, &seq(&[tlv(0x82, b".allowed.invalid")]))]),
        ),
    ] {
        let mut constrained = root.clone();
        extension(&mut constrained, "2.5.29.30", true, Some(value));
        sign(&mut constrained, &root_key);
        write_cert(out, label, &constrained);
    }
    // PATH-036 (PATH-T033): the signer of good-path-root-name.exe with the
    // root-constrained root's own constraints, which RFC 5280 allows in a CA
    // certificate only and rssig ignores.
    let mut constrained_signer = named.clone();
    constraints(&mut constrained_signer, "allowed.invalid", None);
    sign(&mut constrained_signer, &ca_key);
    write_pe(
        out,
        "good-path-signer-name-constraints",
        &constrained_signer,
        &[ca.clone()],
    );
    // PATH-022 (PATH-T073): the two email names a certificate can hold beside
    // an rfc822Name, each at mail.invalid: an emailAddress in the subject, of
    // a signer with no subjectAltName and of one with the dNSName of
    // good-path-root-name.exe, and a SmtpUTF8Mailbox in the subjectAltName.
    // The roots permit an rfc822Name at another host, and exclude this one.
    for (label, from) in [("email-subject", &leaf), ("email-subject-dns-name", &named)] {
        let mut email = from.clone();
        email.tbs_certificate.subject = email_subject();
        sign(&mut email, &ca_key);
        write_pe(out, &format!("good-path-{label}"), &email, &[ca.clone()]);
    }
    let mut mailbox = leaf.clone();
    extension(
        &mut mailbox,
        "2.5.29.17",
        false,
        Some(seq(&[smtp_utf8_mailbox()])),
    );
    sign(&mut mailbox, &ca_key);
    write_pe(out, "good-path-smtp-utf8-mailbox", &mailbox, &[ca.clone()]);
    // PATH-022 (PATH-T074): an rfc822Name at the same host.
    let mut email_name = leaf.clone();
    extension(
        &mut email_name,
        "2.5.29.17",
        false,
        Some(seq(&[tlv(0x81, b"publisher@mail.invalid")])),
    );
    sign(&mut email_name, &ca_key);
    write_pe(out, "good-path-email-name", &email_name, &[ca.clone()]);
    // PATH-022 with PATH-009: a rollover whose signer has an email name, its
    // CA certified first by the root an rfc822Name constraint can be on and
    // then by the other root.
    let mut rolled = certificate("publisher", 172, &leaf_key, "root", &rolled_key, false);
    rolled.tbs_certificate.subject = email_subject();
    sign(&mut rolled, &rolled_key);
    write_pe(
        out,
        "good-path-rollover-email-subject",
        &rolled,
        &[
            certificate("root", 170, &rolled_key, "root", &root_key, true),
            certificate("root", 171, &rolled_key, "other root", &other_key, true),
        ],
    );
    // PATH-023 and PATH-039 with PATH-009 (PATH-T077): the same file whose
    // first CA certificate breaks one of the two rules.
    for (label, oid, critical, value) in [
        ("empty-subtrees", "2.5.29.30", true, Some(seq(&[]))),
        ("no-ski", SUBJECT_KEY_IDENTIFIER, false, None),
    ] {
        let mut cross = certificate("root", 170, &rolled_key, "root", &root_key, true);
        extension(&mut cross, oid, critical, value);
        sign(&mut cross, &root_key);
        write_pe(
            out,
            &format!("good-path-rollover-{label}-first"),
            &rolled,
            &[
                cross,
                certificate("root", 171, &rolled_key, "other root", &other_key, true),
            ],
        );
    }
    for (label, value) in [
        (
            "root-email-permitted",
            email_constraint(0xa0, b"elsewhere.invalid"),
        ),
        (
            "root-email-excluded",
            email_constraint(0xa1, b"mail.invalid"),
        ),
        // PATH-T074: the two the other way around, which the names keep.
        (
            "root-email-host-permitted",
            email_constraint(0xa0, b"mail.invalid"),
        ),
        (
            "root-email-elsewhere-excluded",
            email_constraint(0xa1, b"elsewhere.invalid"),
        ),
    ] {
        let mut constrained = root.clone();
        extension(&mut constrained, "2.5.29.30", true, Some(value));
        sign(&mut constrained, &root_key);
        write_cert(out, label, &constrained);
        // PATH-013 (PATH-T016): the excluding root with an extKeyUsage that
        // does not decode, as `root-eku-not-oids`.
        if label == "root-email-excluded" {
            extension(
                &mut constrained,
                "2.5.29.37",
                false,
                Some(seq(&[tlv(2, &[0])])),
            );
            sign(&mut constrained, &root_key);
            write_cert(out, "root-email-excluded-eku-not-oids", &constrained);
            // The same with the subjectKeyIdentifier of `root-undecodable-ski`.
            let mut damaged = constrained.clone();
            damaged
                .tbs_certificate
                .extensions
                .as_mut()
                .unwrap()
                .retain(|e| e.extn_id.to_string() != "2.5.29.37");
            extension(
                &mut damaged,
                "2.5.29.14",
                false,
                Some(MALFORMED_VALUE.to_vec()),
            );
            sign(&mut damaged, &root_key);
            write_cert(out, "root-email-excluded-undecodable-ski", &damaged);
        }
    }
    // PATH-022: a URI, and roots that permit or exclude one.
    let mut uri_name = leaf.clone();
    extension(
        &mut uri_name,
        "2.5.29.17",
        false,
        Some(seq(&[uri(URI_NAME)])),
    );
    sign(&mut uri_name, &ca_key);
    write_pe(out, "good-path-uri-name", &uri_name, &[ca.clone()]);
    for (label, list, base) in URI_ROOTS {
        let mut constrained = root.clone();
        extension(
            &mut constrained,
            "2.5.29.30",
            true,
            Some(uri_constraint(list, base)),
        );
        sign(&mut constrained, &root_key);
        write_cert(out, label, &constrained);
    }
    // PATH-022 (PATH-T036): roots that permit or exclude directoryNames, for
    // the signer of good-path-basic.exe, `CN=SEC-06 publisher` under
    // `CN=SEC-06 issuer`, and one with a directoryName in its subjectAltName.
    let mut directory_name = leaf.clone();
    extension(
        &mut directory_name,
        "2.5.29.17",
        false,
        Some(seq(&[tlv(0xa4, &directory("other"))])),
    );
    sign(&mut directory_name, &ca_key);
    write_pe(
        out,
        "good-path-directory-name",
        &directory_name,
        &[ca.clone()],
    );
    for (label, list, names) in [
        (
            "permitted",
            0xa0,
            [issuer_respelled(), directory("publisher")].as_slice(),
        ),
        (
            "issuer-permitted",
            0xa0,
            &[issuer_respelled(), directory("other")],
        ),
        ("excluded", 0xa1, &[directory("publisher")]),
        ("elsewhere-excluded", 0xa1, &[directory("other")]),
    ] {
        let mut constrained = root.clone();
        extension(
            &mut constrained,
            "2.5.29.30",
            true,
            Some(directory_constraint(list, names)),
        );
        sign(&mut constrained, &root_key);
        write_cert(out, &format!("root-directory-{label}"), &constrained);
    }
    use ::der::EncodePem;
    let pem = [
        root_deny.to_pem(::der::pem::LineEnding::LF).unwrap(),
        root_nc.to_pem(::der::pem::LineEnding::LF).unwrap(),
    ]
    .concat();
    put(out, "path-roots-alternative.pem", pem);
    policy_fixtures(out, &ca, &leaf, &root_key, &ca_key);
}

/// anyPolicy, 2.5.29.32.0 (RFC 5280 section 4.2.1.4).
pub(super) const ANY_POLICY: &str = "2.5.29.32.0";
/// The policies the PATH-T039 fixtures assert: OIDs nothing registers.
const POLICY_1: &str = "1.2.3.4.1";
const POLICY_2: &str = "1.2.3.4.2";

/// An OID from its dotted form, each arc in its shortest base-128 form.
/// Not through const-oid, which encodes an arc of 128 as `80 00`, a form
/// DER forbids.
fn policy_oid(value: &str) -> Vec<u8> {
    let arcs: Vec<u64> = value.split('.').map(|arc| arc.parse().unwrap()).collect();
    let mut encoded = Vec::new();
    for arc in core::iter::once(arcs[0] * 40 + arcs[1]).chain(arcs[2..].iter().copied()) {
        let mut octets = vec![(arc & 0x7f) as u8];
        let mut rest = arc >> 7;
        while rest > 0 {
            octets.push(0x80 | (rest & 0x7f) as u8);
            rest >>= 7;
        }
        octets.reverse();
        encoded.extend(octets);
    }
    oid(&encoded)
}

/// certificatePolicies (RFC 5280 section 4.2.1.4): each policy, with a CPS
/// pointer qualifier (an IA5String) when one is given.
pub(super) fn certificate_policies(policies: &[(&str, Option<&str>)]) -> Vec<u8> {
    seq(&policies
        .iter()
        .map(|(policy, cps)| match cps {
            Some(cps) => seq(&[
                policy_oid(policy),
                seq(&[seq(&[
                    policy_oid("1.3.6.1.5.5.7.2.1"),
                    tlv(0x16, cps.as_bytes()),
                ])]),
            ]),
            None => seq(&[policy_oid(policy)]),
        })
        .collect::<Vec<_>>())
}

/// certificatePolicies with one policy whose qualifier is not a
/// PolicyQualifierInfo: an INTEGER where the SEQUENCE belongs.
pub(super) fn certificate_policies_bad_qualifier(policy: &str) -> Vec<u8> {
    seq(&[seq(&[policy_oid(policy), seq(&[tlv(2, &[1])])])])
}

/// policyMappings (RFC 5280 section 4.2.1.5), (issuerDomainPolicy,
/// subjectDomainPolicy) pairs in order.
fn policy_mappings(pairs: &[(&str, &str)]) -> Vec<u8> {
    seq(&pairs
        .iter()
        .map(|(issuer, subject)| seq(&[policy_oid(issuer), policy_oid(subject)]))
        .collect::<Vec<_>>())
}

/// policyConstraints (RFC 5280 section 4.2.1.11) with requireExplicitPolicy
/// only.
fn require_explicit_policy(skip: u8) -> Vec<u8> {
    seq(&[tlv(0x80, &[skip])])
}

/// PATH-T039: the PATH-T001 path (leaf, issuer, root) with policy
/// extensions in the issuer and certificatePolicies in the leaf. Each pair
/// differs in one extension of one certificate.
fn policy_fixtures(
    out: &mut Files,
    ca: &Certificate,
    leaf: &Certificate,
    root_key: &SigningKey,
    ca_key: &SigningKey,
) {
    const PC: &str = "2.5.29.36";
    const PM: &str = "2.5.29.33";
    const CP: &str = "2.5.29.32";
    const IAP: &str = "2.5.29.54";
    // The many mappings that grow the tree to the node cap: the issuer maps
    // POLICY_1 to `n` policies and the leaf asserts anyPolicy, so the tree
    // holds the root, POLICY_1 and one node for each (PATH-029).
    let fanned = |n: u32| -> Vec<(String, String)> {
        (1..=n)
            .map(|i| (POLICY_1.to_string(), format!("1.2.3.5.{i}")))
            .collect()
    };
    type Edit = Vec<(&'static str, bool, Vec<u8>)>;
    let p1 = || certificate_policies(&[(POLICY_1, None)]);
    let cases: Vec<(&str, bool, Edit, Option<Vec<u8>>)> = vec![
        // requireExplicitPolicy 0 in the issuer: the leaf must keep a policy.
        (
            "require-explicit",
            false,
            vec![(CP, false, p1()), (PC, false, require_explicit_policy(0))],
            None,
        ),
        (
            "require-explicit-leaf-policy",
            true,
            vec![(CP, false, p1()), (PC, false, require_explicit_policy(0))],
            Some(p1()),
        ),
        (
            "require-explicit-critical",
            false,
            vec![(CP, true, p1()), (PC, true, require_explicit_policy(0))],
            None,
        ),
        (
            "require-explicit-critical-leaf-policy",
            true,
            vec![(CP, true, p1()), (PC, true, require_explicit_policy(0))],
            Some(p1()),
        ),
        (
            "require-explicit-critical-other-policy",
            false,
            vec![(CP, true, p1()), (PC, true, require_explicit_policy(0))],
            Some(certificate_policies(&[(POLICY_2, None)])),
        ),
        // POLICY_1 maps to POLICY_2: the leaf must assert POLICY_2.
        (
            "mapping-critical",
            true,
            vec![
                (CP, true, p1()),
                (PM, true, policy_mappings(&[(POLICY_1, POLICY_2)])),
                (PC, true, require_explicit_policy(0)),
            ],
            Some(certificate_policies(&[(POLICY_2, None)])),
        ),
        (
            "mapping-critical-unmapped",
            false,
            vec![
                (CP, true, p1()),
                (PM, true, policy_mappings(&[(POLICY_1, POLICY_2)])),
                (PC, true, require_explicit_policy(0)),
            ],
            Some(p1()),
        ),
        // anyPolicy may not be mapped (RFC 5280 section 6.1.4 (a)).
        (
            "mapping-critical-any-policy",
            false,
            vec![
                (CP, true, p1()),
                (PM, true, policy_mappings(&[(ANY_POLICY, POLICY_2)])),
                (PC, true, require_explicit_policy(0)),
            ],
            Some(certificate_policies(&[(POLICY_2, None)])),
        ),
        // inhibitAnyPolicy 0: the leaf's anyPolicy no longer matches.
        (
            "inhibit-any-critical",
            true,
            vec![
                (CP, true, certificate_policies(&[(ANY_POLICY, None)])),
                (IAP, true, tlv(2, &[0])),
                (PC, true, require_explicit_policy(0)),
            ],
            Some(p1()),
        ),
        (
            "inhibit-any-critical-leaf-any",
            false,
            vec![
                (CP, true, certificate_policies(&[(ANY_POLICY, None)])),
                (IAP, true, tlv(2, &[0])),
                (PC, true, require_explicit_policy(0)),
            ],
            Some(certificate_policies(&[(ANY_POLICY, None)])),
        ),
        // A critical certificatePolicies alone, in the issuer and in the
        // signer.
        (
            "critical-policies",
            true,
            vec![(
                CP,
                true,
                certificate_policies(&[(POLICY_1, Some("https://cps.invalid/repository.htm"))]),
            )],
            None,
        ),
        // A noncritical certificatePolicies that does not decode, and one
        // whose qualifier does not.
        (
            "malformed-policies",
            false,
            vec![(CP, false, MALFORMED_VALUE.to_vec())],
            None,
        ),
        (
            "bad-qualifier",
            false,
            vec![(CP, false, certificate_policies_bad_qualifier(POLICY_1))],
            None,
        ),
        // Two policies, and a policy or anyPolicy named twice: RFC 5280
        // section 4.2.1.4 forbids the repeat (PATH-028, PATH-T042).
        (
            "two-policies",
            true,
            vec![(
                CP,
                false,
                certificate_policies(&[(POLICY_1, None), (POLICY_2, None)]),
            )],
            None,
        ),
        (
            "repeated-policy",
            false,
            vec![(
                CP,
                false,
                certificate_policies(&[(POLICY_1, None), (POLICY_1, None)]),
            )],
            None,
        ),
        (
            "repeated-any-policy",
            false,
            vec![(
                CP,
                false,
                certificate_policies(&[(ANY_POLICY, None), (ANY_POLICY, None)]),
            )],
            None,
        ),
        // An empty policyConstraints, critical (PATH-028).
        (
            "empty-policy-constraints",
            false,
            vec![(CP, true, p1()), (PC, true, seq(&[]))],
            None,
        ),
        // A critical certificatePolicies, then a basicConstraints with an
        // octet after its SEQUENCE: rssig's builder reads past the first and fails on the
        // second (BadDer), webpki fails on the first (the path
        // differential's predicted difference; found by fuzzing).
        (
            "critical-then-malformed-bc",
            false,
            vec![
                (
                    CP,
                    true,
                    certificate_policies(&[(POLICY_1, Some("https://cps.invalid/repository.htm"))]),
                ),
                ("2.5.29.19", true, vec![0x30, 0x00, 0x05, 0x00]),
            ],
            None,
        ),
    ];
    for (label, good, edits, leaf_policies) in cases {
        let mut issuer = ca.clone();
        for (oid, critical, value) in edits {
            extension(&mut issuer, oid, critical, Some(value));
        }
        sign(&mut issuer, root_key);
        let mut signer = leaf.clone();
        if let Some(policies) = leaf_policies {
            extension(&mut signer, CP, false, Some(policies));
            sign(&mut signer, ca_key);
        }
        let verdict = if good { "good" } else { "bad" };
        // Each certificate alone too: seeds for the chain fuzz targets.
        write_cert(out, &format!("policy-{label}-ca"), &issuer);
        if signer != *leaf {
            write_cert(out, &format!("policy-{label}-leaf"), &signer);
        }
        write_pe(
            out,
            &format!("{verdict}-path-policy-{label}"),
            &signer,
            &[issuer],
        );
    }
    // The signer's own certificatePolicies: critical, malformed, two
    // policies, and one policy twice (PATH-028).
    for (label, good, critical, value) in [
        (
            "leaf-critical-policies",
            true,
            true,
            certificate_policies(&[(POLICY_1, Some("https://cps.invalid/repository.htm"))]),
        ),
        (
            "leaf-malformed-policies",
            false,
            false,
            MALFORMED_VALUE.to_vec(),
        ),
        (
            "leaf-two-policies",
            true,
            false,
            certificate_policies(&[(POLICY_1, None), (POLICY_2, None)]),
        ),
        (
            "leaf-repeated-policy",
            false,
            false,
            certificate_policies(&[(POLICY_1, None), (POLICY_1, None)]),
        ),
    ] {
        let mut signer = leaf.clone();
        extension(&mut signer, CP, critical, Some(value));
        sign(&mut signer, ca_key);
        let verdict = if good { "good" } else { "bad" };
        write_cert(out, &format!("policy-{label}"), &signer);
        write_pe(
            out,
            &format!("{verdict}-path-policy-{label}"),
            &signer,
            core::slice::from_ref(ca),
        );
    }
    // PATH-029: the node cap, met and exceeded by one.
    for (label, good, n) in [("node-cap", true, 998), ("node-cap-exceeded", false, 999)] {
        let mut issuer = ca.clone();
        let pairs = fanned(n);
        let pairs: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        extension(&mut issuer, CP, false, Some(p1()));
        extension(&mut issuer, PM, false, Some(policy_mappings(&pairs)));
        sign(&mut issuer, root_key);
        let mut signer = leaf.clone();
        extension(
            &mut signer,
            CP,
            false,
            Some(certificate_policies(&[(ANY_POLICY, None)])),
        );
        sign(&mut signer, ca_key);
        let verdict = if good { "good" } else { "bad" };
        write_cert(out, &format!("policy-{label}-ca"), &issuer);
        write_cert(out, &format!("policy-{label}-leaf"), &signer);
        write_pe(
            out,
            &format!("{verdict}-path-policy-{label}"),
            &signer,
            &[issuer],
        );
    }
}
#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_path_fixtures() {
    regenerate("certificate_paths::write");
}

#[test]
fn certificate_paths_fixtures_preserve_image_cms_and_certificate_signatures() {
    use ::der::Decode;
    // The files checked are the ones `write` generates, in memory, so a
    // fixture added to the generator is checked without a hand-kept list or
    // count to update; `committed_fixtures_match_their_generators` requires
    // them to be exactly the files the manifest attributes to this generator,
    // each committed with the generated bytes. A failure here means the
    // generator builds a fixture whose signatures do not verify; only that
    // test reports committed bytes that differ.
    let generated = files();
    // The issuers outside each PE, taken from the generated files.
    let witnesses: Vec<Certificate> = ["root", "issuer", "upper", "other-root"]
        .iter()
        .map(|label| {
            let name = format!("path-{label}.der");
            let der = generated
                .get(&name)
                .unwrap_or_else(|| panic!("the generator no longer writes {name}"));
            Certificate::from_der(der).unwrap()
        })
        .collect();
    let pes: Vec<(&str, &Vec<u8>)> = generated
        .iter()
        .filter(|(name, _)| name.ends_with(".exe"))
        .map(|(name, bytes)| (name.as_str(), bytes))
        .collect();
    assert!(!pes.is_empty());
    for (filename, bytes) in pes {
        // Reduced-policy verification is evidence only of container/CMS integrity.
        let integrity = verify::verify_pe(bytes, &verify::VerifyOptions::integrity_only(NOW));
        let pe = pe::Pe::parse(bytes).unwrap();
        let envelope = pe.certificate().unwrap();
        let certs = if is_refused_oid_fixture(filename) {
            // PATH-033: an OID x509-cert reads otherwise than as written fails
            // the file at its certificate, so the file is read here with
            // x509-cert alone: its certificates are signed all the same.
            let error = integrity.expect_err(filename);
            assert_eq!(
                error.error().code,
                crate::domain::ErrorCode::MalformedCms,
                "{filename}"
            );
            certificate_oids::raw_certificates(envelope)
        } else {
            // PATH-013 and PATH-014 judge path certificates only, and the report
            // marks an extension it cannot decode, so every fixture verifies.
            if let Err(error) = integrity {
                panic!("{filename}: {error:?}");
            }
            let sd = cms::SignedData::parse(envelope).unwrap();
            plain(&sd.certs)
        };
        for cert in certs.iter().filter(|cert| !of_unknown_algorithm(cert)) {
            // An issuer as the path builder finds one (PATH-037).
            let named = |issuer: &Certificate| {
                crate::trust::CanonicalName::new(cert.tbs_certificate.issuer.to_der().unwrap())
                    .matches(&crate::trust::CanonicalName::new(
                        issuer.tbs_certificate.subject.to_der().unwrap(),
                    ))
            };
            let valid = certs.iter().chain(&witnesses).any(|issuer| {
                named(issuer)
                    && crypto::verify_spki(
                        &issuer
                            .tbs_certificate
                            .subject_public_key_info
                            .to_der()
                            .unwrap(),
                        crypto::Hash::Sha256,
                        cert.signature_algorithm.oid.as_bytes(),
                        &with_dates_before_1970(cert.tbs_certificate.to_der().unwrap()),
                        cert.signature.as_bytes().unwrap(),
                    )
                    .is_ok()
            });
            assert!(
                valid,
                "{filename}: certificate signature must be valid before exercising the path checks"
            );
        }
    }
}

/// The bytes of every key `generate` builds through `key`, each key being
/// `[byte; 32]`. It relies on `generate` building its keys on the calling thread;
/// `every_path_certificate_and_crl_uses_recorded_keys` fails on a key in or
/// signing a certificate or CRL that it did not record, however it was built.
fn generated_keys() -> std::collections::BTreeSet<u8> {
    KEYS_USED.with(|used| used.borrow_mut().clear());
    generate(&mut Files::new());
    KEYS_USED.with(|used| used.take())
}

/// The `keys` provenance of a file the generator writes, naming each key it
/// uses for any of its files.
fn keys_provenance(keys: &std::collections::BTreeSet<u8>) -> String {
    let bytes: Vec<String> = keys.iter().map(u8::to_string).collect();
    format!(
        "Public test-only P-256 keys [b; 32] for b in {}, the generator's whole set (a file \
         need not use each); deterministic RustCrypto signatures. No external verifier or \
         Windows oracle.",
        bytes.join(", ")
    )
}

/// The generator the manifest attributes the path fixtures to.
const GENERATOR: &str = "engine/src/tests/certificate_paths.rs::regenerate_path_fixtures";

/// `GENERATOR` names the one maintenance test of this generator, as
/// `committed_fixtures_match_their_generators` finds it, so the key checks
/// read the artifacts the byte comparison reads.
#[test]
fn generator_names_the_path_maintenance_test() {
    let tests = super::maintenance_tests();
    let test = tests
        .iter()
        .find(|t| t.generator.as_deref() == Some("certificate_paths::write"))
        .unwrap_or_else(|| panic!("no maintenance test runs certificate_paths::write"));
    assert_eq!(
        format!("engine/{}::regenerate_{}", test.path, test.name),
        GENERATOR
    );
}

/// The artifacts `manifest` attributes to this generator, as
/// `assert_committed_files_match` finds them, each with whether its provenance
/// `keys` states exactly `keys`.
fn keys_stated<'a>(
    manifest: &'a serde_json::Value,
    keys: &std::collections::BTreeSet<u8>,
) -> Vec<(&'a str, bool)> {
    let expected = keys_provenance(keys);
    generated_fixtures::artifacts_of(manifest, GENERATOR)
        .map(|artifact| {
            (
                generated_fixtures::file(artifact),
                artifact["provenance"]["keys"].as_str() == Some(expected.as_str()),
            )
        })
        .collect()
}

/// TEST-T018: the manifest names every key the generator uses and no other,
/// so a key added to or dropped from the generator, or a provenance that
/// misstates them, fails here.
#[test]
fn the_manifest_states_exactly_the_keys_the_path_generator_uses() {
    let keys = generated_keys();
    assert_eq!(
        keys,
        [40, 41, 42, 43, 44, 45, 47, 48].into(),
        "the keys changed: update this list and the manifest's provenance"
    );
    let manifest = generated_fixtures::manifest();
    let stated = keys_stated(&manifest, &keys);
    assert!(
        !stated.is_empty(),
        "no manifest artifact is attributed to the path generator"
    );
    let wrong: Vec<&str> = stated
        .iter()
        .filter(|(_, exact)| !exact)
        .map(|(file, _)| *file)
        .collect();
    assert_eq!(
        wrong,
        Vec::<&str>::new(),
        "artifacts whose provenance keys are not \"{}\"",
        keys_provenance(&keys)
    );
}

/// `der` as an `X509 CRL` PEM block at 64 columns with an empty line after
/// its first Base64 line, which the loader refuses (TRUST-009).
fn body_blank(der: &[u8]) -> Vec<u8> {
    let pem = ::der::pem::encode_string("X509 CRL", ::der::pem::LineEnding::LF, der).unwrap();
    let second = pem.find('\n').unwrap() + 1 + 65;
    assert!(second < pem.len() - "-----END X509 CRL-----\n".len());
    [&pem[..second], "\n", &pem[second..]].concat().into_bytes()
}

/// The DER of each `X509 CRL` block of a PEM body.
fn pem_crls(pem: &[u8]) -> Vec<Vec<u8>> {
    let text = core::str::from_utf8(pem).unwrap();
    text.split_inclusive("-----END X509 CRL-----")
        .filter(|block| block.contains("-----BEGIN X509 CRL-----"))
        .map(|block| {
            // Whatever the width of the lines and empty ones (CRL-T111).
            let mut body: Vec<u8> = block
                .lines()
                .filter(|line| !line.starts_with("-----"))
                .collect::<String>()
                .into_bytes();
            // Nor the bits of the last character that no octet uses
            // (CRL-T114 has one set): base64ct refuses them, so they are
            // cleared and the octets are those a verifier that ignores them reads.
            let padding = body.iter().rev().take_while(|c| **c == b'=').count();
            if let (1 | 2, Some(last)) = (padding, (body.len() - padding).checked_sub(1)) {
                const ALPHABET: &[u8; 64] =
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                let value = ALPHABET.iter().position(|c| *c == body[last]).unwrap();
                let unused = if padding == 1 { 0b11 } else { 0b1111 };
                body[last] = ALPHABET[value & !unused];
            }
            <base64ct::Base64 as base64ct::Encoding>::decode_vec(
                core::str::from_utf8(&body).unwrap(),
            )
            .unwrap()
        })
        .collect()
}

/// The signature a signed path fixture embeds, read by its format's parser.
fn envelope_of(extension: &str, bytes: &[u8]) -> Vec<u8> {
    use crate::parse::{Powershell, wsh};
    match extension {
        "exe" => pe::Pe::parse(bytes)
            .unwrap()
            .certificate()
            .unwrap()
            .to_vec(),
        // The MSI and MSP twins: the DigitalSignature stream.
        "msi" | "msp" => {
            use std::io::Read;
            let mut cf = cfb::CompoundFile::open(std::io::Cursor::new(bytes)).unwrap();
            let mut stream = Vec::new();
            cf.open_stream("\u{5}DigitalSignature")
                .unwrap()
                .read_to_end(&mut stream)
                .unwrap();
            stream
        }
        // A CAB pads its SignedData with zeros to eight bytes.
        "cab" => {
            let mut rest = crate::parse::Cab::parse(bytes).unwrap().signature();
            let object = der::take(&mut rest).unwrap().full.to_vec();
            assert!(rest.len() < 8 && rest.iter().all(|b| *b == 0), "padding");
            object
        }
        "navx" => crate::parse::Navx::parse(bytes)
            .unwrap()
            .signature()
            .to_vec(),
        "ps1" => Powershell::parse(bytes).unwrap().signature().to_vec(),
        "ps1xml" => Powershell::parse_xml(bytes).unwrap().signature().to_vec(),
        "vbs" => wsh::Wsh::parse(bytes, wsh::Kind::VbScript)
            .unwrap()
            .signature()
            .to_vec(),
        other => panic!("no signature reader for {other:?} files"),
    }
}

/// Every certificate the generator writes, as a `.der` or `.pem` file or in a
/// signed file's CMS, holds a key `generated_keys` recorded and is signed by
/// one, and so is every CRL, so a key built without `key` (`identity()` in
/// another module builds `[7; 32]` and `[9; 32]`) that ends up in a file, or
/// signs one of them, shows here. Each signed file holds one signature,
/// verified here under one of the certificates checked, and no certificate
/// this test cannot read, CRL or unsigned attribute to carry others. Every
/// recorded key is found this way, so none is listed that no file uses.
#[test]
fn every_path_certificate_and_crl_uses_recorded_keys() {
    use ::der::{Decode, Encode};
    let keys = generated_keys();
    let recorded: Vec<(p256::ecdsa::VerifyingKey, SubjectPublicKeyInfo)> = keys
        .iter()
        .map(|byte| {
            let verifying = *key(*byte).verifying_key();
            (
                verifying,
                SubjectPublicKeyInfo::from_key(verifying).unwrap(),
            )
        })
        .collect();
    // The generator signs with ecdsa-with-SHA256 only; another algorithm
    // needs its hash here before its signer can be told apart.
    let ecdsa_sha256 = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
    // The recorded key that signed `tbs`, by its index.
    let signer_of =
        |what: &str, algorithm: &crate::x509_model::Oid, tbs: &[u8], signature: &[u8]| {
            assert_eq!(*algorithm, ecdsa_sha256, "{what}: not ecdsa-with-SHA256");
            recorded.iter().position(|(_, spki)| {
                crypto::verify_spki(
                    &spki.to_der().unwrap(),
                    crypto::Hash::Sha256,
                    algorithm.as_bytes(),
                    tbs,
                    signature,
                )
                .is_ok()
            })
        };
    let mut found = std::collections::BTreeSet::new();
    let (mut certificates_checked, mut crls_checked) = (0, 0);
    for (name, bytes) in files() {
        let certificates = match name.rsplit_once('.').map(|(_, ext)| ext) {
            Some("der") if !name.starts_with("path-chain-") => {
                match name.contains("-oid-padded") {
                    // PATH-033: no certificate to rssig, as the files below.
                    true => vec![x509_cert::Certificate::from_der(bytes).unwrap().into()],
                    false => vec![crate::universal_string::decode_certificate(bytes).unwrap()],
                }
            }
            // A run of certificates: a fuzz seed (TEST-T037).
            Some("der") => {
                use ::der::Reader;
                let mut reader = ::der::SliceReader::new(bytes).unwrap();
                let mut run = Vec::new();
                while !reader.is_finished() {
                    run.push(Certificate::decode(&mut reader).unwrap());
                }
                assert!(run.len() > 1, "{name}: not a run of certificates");
                run
            }
            Some("exe") if is_refused_oid_fixture(name) => {
                // PATH-033: read with x509-cert alone, as the signature test does.
                certificate_oids::raw_certificates(
                    pe::Pe::parse(bytes).unwrap().certificate().unwrap(),
                )
            }
            Some(
                extension @ ("exe" | "msi" | "msp" | "cab" | "navx" | "ps1" | "ps1xml" | "vbs"),
            ) => {
                let envelope = &envelope_of(extension, bytes);
                let parsed = crate::parse::SignedData::parse_inner(envelope).unwrap();
                assert!(
                    parsed.revocation_choices_der().is_empty(),
                    "{name}: CRLs in the CMS"
                );
                let sd = cms::SignedData::parse(envelope).unwrap();
                assert!(
                    sd.unverified_certificate_choices.is_empty(),
                    "{name}: certificate choices that are not X.509 certificates"
                );
                // Each signer verifies under one of the certificates checked
                // below and carries no timestamp or nested signature.
                assert_eq!(sd.signers.len(), 1, "{name}: one SignerInfo");
                for node in &sd.signers {
                    let signer = sd.verify(*node, false).unwrap();
                    assert!(signer.unsigned.is_empty(), "{name}: unsigned attributes");
                }
                plain(&sd.certs)
            }
            // A CRL, or CRL-T111's body of CRLs in PEM: each is checked.
            Some("crl" | "pem") if name.ends_with(".crl") || name.starts_with("crl-") => {
                let blocks = match bytes.starts_with(b"-----BEGIN") {
                    true => pem_crls(bytes),
                    false => vec![bytes.to_vec()],
                };
                assert!(!blocks.is_empty(), "{name}: no CRL");
                for block in blocks {
                    // The tbsCertList as written, which a signature over BER
                    // lengths, or a date before 1970 (CRL-071), is over.
                    let (_, body, _) = ber_take(&block);
                    let (tbs, _, rest) = ber_take(body);
                    let (algorithm, _, rest) = ber_take(rest);
                    let (signature, _, rest) = ber_take(rest);
                    assert!(rest.is_empty(), "{name}: three parts");
                    let algorithm =
                        crate::x509_model::AlgorithmIdentifier::from_der(algorithm).unwrap();
                    let signature = BitString::from_der(signature).unwrap();
                    let signer =
                        signer_of(name, &algorithm.oid, tbs, signature.as_bytes().unwrap());
                    found
                        .insert(signer.unwrap_or_else(|| {
                            panic!("{name} is not signed by a key `key` built")
                        }));
                    crls_checked += 1;
                }
                continue;
            }
            Some("pem") => Certificate::load_pem_chain(bytes).unwrap(),
            other => panic!("{name}: no key check for {other:?} files"),
        };
        for cert in certificates
            .iter()
            .filter(|cert| !of_unknown_algorithm(cert))
        {
            let subject = &cert.tbs_certificate.subject;
            let spki = &cert.tbs_certificate.subject_public_key_info;
            // The point decoded, so a recorded key in compressed form still
            // matches, under the recorded keys' algorithm and curve.
            let held =
                p256::ecdsa::VerifyingKey::from_sec1_bytes(spki.subject_public_key.raw_bytes())
                    .ok()
                    .and_then(|held| {
                        recorded.iter().position(|(key, recorded)| {
                            *key == held && recorded.algorithm == spki.algorithm
                        })
                    });
            found.insert(
                held.unwrap_or_else(|| panic!("{name}: {subject} holds a key `key` did not build")),
            );
            let signer = signer_of(
                &format!("{name}: {subject}"),
                &cert.signature_algorithm.oid,
                &with_dates_before_1970(cert.tbs_certificate.to_der().unwrap()),
                cert.signature.as_bytes().unwrap(),
            );
            found.insert(
                signer.unwrap_or_else(|| {
                    panic!("{name}: {subject} is not signed by a key `key` built")
                }),
            );
            certificates_checked += 1;
        }
    }
    assert!(certificates_checked > 0, "no certificate checked");
    assert!(crls_checked > 0, "no CRL checked");
    let unfound: Vec<u8> = keys
        .iter()
        .enumerate()
        .filter(|(index, _)| !found.contains(index))
        .map(|(_, byte)| *byte)
        .collect();
    assert_eq!(unfound, Vec::<u8>::new(), "keys built that no file uses");
}

/// The comparison rejects a provenance that leaves out or adds a key, and an
/// attributed artifact that states none, however it names the generator.
#[test]
fn a_provenance_that_misstates_the_path_generator_keys_is_found() {
    let stated = |keys: &[u8]| {
        serde_json::json!({ "artifacts": [{
            "file": "path-root.der",
            "provenance": {
                "generator": GENERATOR,
                "keys": keys_provenance(&keys.iter().copied().collect()),
            },
        }] })
    };
    let used = [40, 47].into();
    assert_eq!(
        keys_stated(&stated(&[40, 47]), &used),
        [("path-root.der", true)]
    );
    assert_eq!(
        keys_stated(&stated(&[40]), &used),
        [("path-root.der", false)]
    );
    assert_eq!(
        keys_stated(&stated(&[40, 47, 48]), &used),
        [("path-root.der", false)]
    );
    let unstated = serde_json::json!({ "artifacts": [
        { "file": "a.exe", "generator": GENERATOR },
        { "file": "b.exe", "generator": format!("{GENERATOR} (a note)") },
        { "file": "c.exe", "provenance": { "generator": GENERATOR } },
        { "file": "d.exe", "generator": "g::other" },
    ] });
    assert_eq!(
        keys_stated(&unstated, &used),
        [("a.exe", false), ("b.exe", false), ("c.exe", false)]
    );
}

fn committed(name: &str) -> Vec<u8> {
    std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap()
}

fn committed_certificate(name: &str) -> Certificate {
    use ::der::Decode;
    Certificate::from_der(&committed(name)).unwrap()
}

/// The first embedded certificate issued by `issuer` in a committed PE.
fn embedded(name: &str, issuer: &Certificate) -> Certificate {
    let signed = committed(name);
    let pe = pe::Pe::parse(&signed).unwrap();
    let sd = cms::SignedData::parse(pe.certificate().unwrap()).unwrap();
    plain(&sd.certs)
        .into_iter()
        .find(|c| c.tbs_certificate.issuer == issuer.tbs_certificate.subject)
        .unwrap()
}

fn extension_value(cert: &Certificate, oid: &str) -> Vec<u8> {
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id.to_string() == oid)
        .unwrap()
        .extn_value
        .as_bytes()
        .to_vec()
}

/// PATH-014's cases rest on each fixture changing one certificate so that
/// it carries exactly one extension twice, and the other certificate
/// carrying none. The two instances are equal (so each decodes as the single
/// one did), except those of the unfamiliar extension, which nothing decodes
/// and which differ.
#[test]
fn the_repeated_extension_cases_rest_on_one_repeat_in_one_certificate() {
    let (root, issuer) = (
        committed_certificate("path-root.der"),
        committed_certificate("path-issuer.der"),
    );
    let repeats = |cert: &Certificate| {
        let extensions = cert.tbs_certificate.extensions.as_ref().unwrap();
        let mut repeated = Vec::new();
        for (index, extension) in extensions.iter().enumerate() {
            if let Some(first) = extensions[..index]
                .iter()
                .find(|e| e.extn_id == extension.extn_id)
            {
                let unfamiliar = extension.extn_id.to_string() == "1.2.3.4.5";
                assert_eq!(first == extension, !unfamiliar);
                repeated.push(extension.extn_id.to_string());
            }
        }
        repeated
    };
    for (who, label, oid) in REPEATED_EXTENSIONS {
        let name = format!("bad-path-{who}-repeated-{label}.exe");
        let (leaf, ca) = (embedded(&name, &issuer), embedded(&name, &root));
        let (changed, other) = if who == "leaf" {
            (&leaf, &ca)
        } else {
            (&ca, &leaf)
        };
        assert_eq!(repeats(changed), [oid], "{name}");
        assert!(repeats(other).is_empty(), "{name}");
    }
    // A root repeats one extension and is otherwise the clean one.
    for label in ["root", "other-root"] {
        let mut root = committed_certificate(&format!("path-{label}-repeated-ski.der"));
        assert_eq!(repeats(&root), ["2.5.29.14"]);
        root.tbs_certificate.extensions.as_mut().unwrap().pop();
        let clean = committed_certificate(&format!("path-{label}.der"));
        assert_eq!(root.tbs_certificate, clean.tbs_certificate);
    }
    // The candidate offered first repeats; the second is the committed issuer.
    let first = embedded("good-path-ca-repeated-first.exe", &root);
    assert_eq!(repeats(&first), ["2.5.29.14"]);
    assert_eq!(
        embedded("bad-path-ca-repeated-ski.exe", &root),
        first,
        "the same repeating intermediate"
    );
    // The same for the subjectAltName webpki rejects, an extension the
    // certificate report does not decode.
    let first = embedded("good-path-ca-repeated-san-first.exe", &root);
    assert_eq!(repeats(&first), ["2.5.29.17"]);
    assert_eq!(embedded("bad-path-ca-repeated-san.exe", &root), first);
    // It is the committed issuer with one subjectAltName added twice, offered
    // before the committed issuer itself.
    let mut unchanged = first.tbs_certificate.clone();
    unchanged
        .extensions
        .as_mut()
        .unwrap()
        .retain(|e| e.extn_id.to_string() != "2.5.29.17");
    assert_eq!(unchanged, issuer.tbs_certificate);
    let signed = committed("good-path-ca-repeated-san-first.exe");
    let pe = pe::Pe::parse(&signed).unwrap();
    let sd = cms::SignedData::parse(pe.certificate().unwrap()).unwrap();
    assert_eq!(plain(&sd.certs)[1..], [first.clone(), issuer.clone()]);
    // The CA on no path repeats its subjectAltName, and the signer's issuer
    // is neither it nor any other embedded certificate.
    let leaf = committed_certificate("path-leaf.der");
    let signed = committed("bad-path-unrelated-repeated-issuer.exe");
    let pe = pe::Pe::parse(&signed).unwrap();
    let sd = cms::SignedData::parse(pe.certificate().unwrap()).unwrap();
    assert!(
        sd.certs
            .iter()
            .all(|c| c.tbs_certificate.subject != leaf.tbs_certificate.issuer)
    );
    let dangling = embedded("bad-path-unrelated-repeated-issuer.exe", &root);
    assert_eq!(repeats(&dangling), ["2.5.29.17"]);
    // The signer is the committed leaf, and the only other certificate is the
    // one the CA issued, which repeats nothing.
    assert_eq!(sd.certs.len(), 3);
    assert_eq!(*sd.certs[0], leaf);
    let stranger = embedded("bad-path-unrelated-repeated-issuer.exe", &dangling);
    assert!(repeats(&stranger).is_empty());
    // The control's certificates are the same but for the repeat.
    let control = committed("bad-path-unrelated-issuer.exe");
    let pe = pe::Pe::parse(&control).unwrap();
    let control = plain(
        &cms::SignedData::parse(pe.certificate().unwrap())
            .unwrap()
            .certs,
    );
    let mut once = dangling.tbs_certificate.clone();
    let extensions = once.extensions.as_mut().unwrap();
    let last = extensions
        .iter()
        .rposition(|e| e.extn_id.to_string() == "2.5.29.17");
    extensions.remove(last.unwrap());
    assert_eq!(control[..2], [leaf.clone(), stranger.clone()]);
    assert_eq!(control[2].tbs_certificate, once);
    assert_eq!(control.len(), 3);
    // Beside the issuer that lacks keyCertSign stand the same two.
    let beside = committed("bad-path-ca-ku-beside-unrelated-repeated-issuer.exe");
    let pe = pe::Pe::parse(&beside).unwrap();
    let beside = plain(
        &cms::SignedData::parse(pe.certificate().unwrap())
            .unwrap()
            .certs,
    );
    let no_cert_sign = embedded("bad-path-ca-ku.exe", &root);
    assert_eq!(beside, [leaf.clone(), no_cert_sign, stranger, dangling]);
    // With both defects, the subjectKeyIdentifier that does not decode sits
    // before the repeated authorityKeyIdentifier, so a scan that reported
    // the first defect it met would report it instead.
    for who in BOTH_DEFECTS {
        let name = format!("bad-path-{who}-repeated-and-malformed.exe");
        let changed = embedded(&name, if who == "leaf" { &issuer } else { &root });
        assert_eq!(repeats(&changed), ["2.5.29.35"], "{name}");
        let extensions = changed.tbs_certificate.extensions.as_ref().unwrap();
        let position = |oid: &str| {
            extensions
                .iter()
                .rposition(|e| e.extn_id.to_string() == oid)
                .unwrap()
        };
        assert!(position("2.5.29.14") < position("2.5.29.35"), "{name}");
        assert_eq!(
            extension_value(&changed, "2.5.29.14"),
            MALFORMED_VALUE,
            "{name}"
        );
        // Otherwise it is the committed certificate: drop the copy and
        // restore the subjectKeyIdentifier.
        let committed = if who == "leaf" { &leaf } else { &issuer };
        let mut restored = changed.tbs_certificate.clone();
        let extensions = restored.extensions.as_mut().unwrap();
        assert_eq!(extensions.pop().unwrap().extn_id.to_string(), "2.5.29.35");
        let ski = extensions
            .iter_mut()
            .find(|e| e.extn_id.to_string() == "2.5.29.14")
            .unwrap();
        ski.extn_value = OctetString::new(extension_value(committed, "2.5.29.14")).unwrap();
        assert_eq!(&restored, &committed.tbs_certificate, "{name}");
        // The other certificate is the committed one.
        if who == "leaf" {
            assert_eq!(embedded(&name, &root), issuer, "{name}");
        } else {
            assert_eq!(embedded(&name, &issuer), leaf, "{name}");
        }
    }
}

/// A committed CRL is signed by `issuer` over its committed TBS bytes (as
/// production verifies them), carries exactly this critical
/// issuingDistributionPoint value or none, and revokes exactly these serials.
fn assert_crl(name: &str, issuer: &Certificate, scope: Option<&[u8]>, revoked: &[u32]) {
    use crate::x509_model::CertificateList;
    use ::der::Decode;
    let bytes = committed(name);
    let crl = CertificateList::from_der(&bytes).unwrap();
    let tbs = &crl.tbs_cert_list;
    let signed = der::one(&bytes, 0x30).unwrap().children().unwrap()[0].full;
    assert_eq!(tbs.issuer, issuer.tbs_certificate.subject, "{name}");
    crypto::verify_spki(
        &issuer
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .unwrap(),
        crypto::Hash::Sha256,
        crl.signature_algorithm.oid.as_bytes(),
        signed,
        crl.signature.as_bytes().unwrap(),
    )
    .unwrap();
    let idp = tbs
        .crl_extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id.to_string() == "2.5.29.28");
    assert_eq!(idp.map(|e| e.critical), scope.map(|_| true), "{name}");
    assert_eq!(idp.map(|e| e.extn_value.as_bytes()), scope, "{name}");
    let serials: Vec<_> = tbs
        .revoked_certificates
        .iter()
        .flatten()
        .map(|r| r.serial_number.clone())
        .collect();
    let expected: Vec<_> = revoked
        .iter()
        .map(|s| crate::x509_model::tests::listed(SerialNumber::from(*s)))
        .collect();
    assert_eq!(serials, expected, "{name}");
}

#[test]
fn crl_partitioned_crls_are_signed_by_the_issuer_and_scoped() {
    let issuer = committed_certificate("path-issuer.der");
    let leaf = embedded("crl-leaf-crl-dp.exe", &issuer);
    assert_eq!(extension_value(&leaf, "2.5.29.31"), listed_points());
    assert_eq!(
        leaf.tbs_certificate.serial_number,
        SerialNumber::from(SCOPED_LEAF_SERIAL)
    );
    for (label, uri, revoked) in PARTITIONS {
        // The whole IDP value: one fullName URI, no scope flags or reasons.
        assert_crl(
            &format!("crl-issuer-idp-{label}.crl"),
            &issuer,
            Some(&crl_applicability::idp_named_point(uri)),
            if revoked { &[SCOPED_LEAF_SERIAL] } else { &[] },
        );
    }
}

#[test]
fn the_shared_point_cases_rest_on_the_fixtures_certificates() {
    let root = committed_certificate("path-root.der");
    let issuer = committed_certificate("path-issuer.der");
    // CRL-050 and CRL-051 rest on two certificates of two issuers listing one
    // point (the CRL-062 cases only on the two certificates), and their cases name the certificates by hash: signer first, then
    // its issuer.
    let (signer, shared) = (
        embedded("crl-chain-shared-crl-dp.exe", &issuer),
        embedded("crl-chain-shared-crl-dp.exe", &root),
    );
    for cert in [&signer, &shared] {
        assert_eq!(extension_value(cert, "2.5.29.31"), one_point(LISTED_POINT));
    }
    assert_eq!(
        signer.tbs_certificate.serial_number,
        SerialNumber::from(SCOPED_LEAF_SERIAL)
    );
    assert_eq!(
        shared.tbs_certificate.serial_number,
        SerialNumber::from(ISSUER_SERIAL)
    );
    let cases: serde_json::Value = serde_json::from_slice(&committed("../cases.json")).unwrap();
    let hash = |cert: &Certificate| {
        use ::der::Encode;
        use sha2::Digest;
        sha2::Sha256::digest(cert.to_der().unwrap())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let (signer_hash, shared_hash) = (hash(&signer), hash(&shared));
    fn collect(value: &serde_json::Value, out: &mut std::collections::BTreeSet<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    if key == "certificate_sha256" {
                        out.insert(value.as_str().unwrap().to_owned());
                    } else if key == "crl_certificate_responses" {
                        out.extend(value.as_object().unwrap().keys().cloned());
                    } else {
                        collect(value, out);
                    }
                }
            }
            serde_json::Value::Array(items) => {
                items.iter().for_each(|item| collect(item, out));
            }
            _ => {}
        }
    }
    let mut named = Vec::new();
    for case in cases["cases"].as_array().unwrap() {
        if case["input"] != "crl-chain-shared-crl-dp.exe" {
            continue;
        }
        // Every certificate hash a case names (`certificate_sha256` values and
        // `crl_certificate_responses` keys) is one of the two certificates',
        // so a stale hash fails here rather than as a mismatch.
        let mut hashes = std::collections::BTreeSet::new();
        collect(case, &mut hashes);
        for found in &hashes {
            assert!(
                *found == signer_hash || *found == shared_hash,
                "{}: {found}",
                case["id"]
            );
        }
        assert!(!hashes.is_empty(), "{}", case["id"]);
        named.push(case["id"].as_str().unwrap().to_owned());
    }
    // Which certificate each case answers by certificate: the first case the
    // signer's (its point is then left unused), the second the issuer
    // certificate's (the signer's point is answered by URL).
    let keys = |id: &str| -> Vec<String> {
        let case = cases["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["id"] == id)
            .unwrap();
        case["crl_certificate_responses"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect()
    };
    assert_eq!(
        keys("crl-050-a-point-left-unused-is-offered-for-a-certificate-of-another-issuer"),
        core::slice::from_ref(&signer_hash)
    );
    assert_eq!(
        keys("crl-050-a-certificate-whose-point-another-used-is-still-asked"),
        core::slice::from_ref(&shared_hash)
    );
    // The shared point is the one the cases script, and the crl-051 cases script
    // no answer for it: they are about a point that fails.
    for case in cases["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        if case["input"] != "crl-chain-shared-crl-dp.exe" {
            continue;
        }
        // The entry a case names is its id's: CRL-050, CRL-051 or CRL-062.
        assert_eq!(
            case["decision"].as_str().unwrap(),
            id.splitn(3, '-')
                .take(2)
                .collect::<Vec<_>>()
                .join("-")
                .to_uppercase(),
            "{id}"
        );
        let responses = case["crl_responses"].as_object().unwrap();
        if id.starts_with("crl-051-") {
            assert!(responses.is_empty(), "{id}");
            assert!(case.get("crl_certificate_responses").is_none(), "{id}");
        }
        // The URL answers each case rests on: both crl-050 cases script the
        // shared point, the crl-051 cases script none and differ in the error.
        let errors = case.get("crl_errors").and_then(|e| e.as_object());
        match id {
            "crl-050-a-point-left-unused-is-offered-for-a-certificate-of-another-issuer"
            | "crl-050-a-certificate-whose-point-another-used-is-still-asked" => {
                assert_eq!(responses.len(), 1, "{id}");
                assert!(errors.is_none(), "{id}");
                // The pairing each case rests on: the first leaves the
                // signer's point unused, so the root CRL comes from the URL
                // and the issuer's CRL from the answer by certificate; the
                // second is the reverse, and the issuer certificate's scripted
                // answer names the shared point, which the runner accepts only
                // if that certificate's request carried it (CRL-050).
                let (url_file, certificate_file) = if id.contains("unused") {
                    ("path-root.crl", "path-issuer.crl")
                } else {
                    ("path-issuer.crl", "path-root.crl")
                };
                assert_eq!(responses[LISTED_POINT], url_file, "{id}");
                let answers = case["crl_certificate_responses"].as_object().unwrap();
                assert_eq!(answers.len(), 1, "{id}");
                let answer = answers.values().next().unwrap();
                if id.contains("unused") {
                    assert_eq!(answer, certificate_file, "{id}");
                } else {
                    assert_eq!(answer["crls"][0]["file"], certificate_file, "{id}");
                    assert_eq!(answer["crls"][0]["url"], LISTED_POINT, "{id}");
                }
            }
            // CRL-062's entry-bound cases script no point: the signer's answer
            // is a response past the bound, which drops all its bodies, and the
            // issuer certificate's answer carries the good CRL of the signer's
            // issuer that the dropped response could not (whatever a source
            // returns is judged as a supplied CRL is, CRL-048).
            id if id.starts_with("crl-062-a-response-past-the-entry-bound-") => {
                assert!(responses.is_empty() && errors.is_none(), "{id}");
                let answers = case["crl_certificate_responses"].as_object().unwrap();
                assert_eq!(answers.len(), 2, "{id}");
                let bodies = |hash: &str| answers[hash]["crls"].as_array().unwrap().clone();
                // How many bodies make it past the entry bound is held by
                // `specification_the_crl_062_entry_bound_cases_rest_on_the_engines_bound`.
                assert!(
                    bodies(&signer_hash).len() > bodies(&shared_hash).len(),
                    "{id}"
                );
                let files: Vec<_> = bodies(&shared_hash)
                    .iter()
                    .map(|body| body["file"].as_str().unwrap().to_owned())
                    .collect();
                assert_eq!(files, ["path-root.crl", "crl-issuer-idp-match.crl"], "{id}");
                // The signer's bodies: the 'unknown' case holds the issuer's
                // loadable revoking CRL once, neither first nor last, among
                // refused bodies of another issuer, which is what lets it fail
                // when an engine notes only the first or last body of a dropped
                // response; each control is one refused file repeated.
                let signer: Vec<String> = bodies(&signer_hash)
                    .iter()
                    .map(|body| body["file"].as_str().unwrap().to_owned())
                    .collect();
                let (revoking, other, older) = (
                    "crl-issuer-idp-match-revoked.crl",
                    "crl-issuer-extension-oid-padded-other-issuer.crl",
                    "crl-issuer-extension-oid-padded-older.crl",
                );
                if id.contains("-claiming-the-issuer-") {
                    let at: Vec<_> = (0..signer.len())
                        .filter(|i| signer[*i] == revoking)
                        .collect();
                    assert_eq!(at.len(), 1, "{id}");
                    assert!(at[0] > 0 && at[0] + 1 < signer.len(), "{id}");
                    assert!(
                        signer.iter().filter(|f| *f != revoking).all(|f| f == other),
                        "{id}"
                    );
                } else {
                    let control = if id.contains("-older-") { older } else { other };
                    assert!(signer.iter().all(|f| f == control), "{id}");
                }
            }
            "crl-051-a-failed-point-is-asked-and-recorded-for-each-certificate" => {
                assert!(errors.is_none(), "{id}");
            }
            "crl-051-a-denied-point-is-recorded-for-each-certificate" => {
                assert_eq!(errors.unwrap().len(), 1, "{id}");
                assert_eq!(errors.unwrap()[LISTED_POINT], "denied", "{id}");
            }
            _ => panic!("{id} is not a known case of the shared-point fixture"),
        }
        for url in responses.keys().chain(
            case.get("crl_errors")
                .iter()
                .flat_map(|e| e.as_object().unwrap().keys()),
        ) {
            assert_eq!(url, LISTED_POINT, "{id}");
        }
    }
    // The manifest lists exactly these cases for the fixture.
    let manifest: serde_json::Value = serde_json::from_slice(&committed("manifest.json")).unwrap();
    let artifact = manifest["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["file"] == "crl-chain-shared-crl-dp.exe")
        .unwrap();
    let listed = artifact["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    let described = artifact["description"].as_str().unwrap();
    assert!(described.contains(&signer_hash) && described.contains(&shared_hash));
    let (named, listed): (std::collections::BTreeSet<_>, std::collections::BTreeSet<_>) =
        (named.into_iter().collect(), listed.into_iter().collect());
    assert_eq!(named, listed);
    assert_eq!(
        named,
        [
            "crl-050-a-point-left-unused-is-offered-for-a-certificate-of-another-issuer",
            "crl-050-a-certificate-whose-point-another-used-is-still-asked",
            "crl-051-a-failed-point-is-asked-and-recorded-for-each-certificate",
            "crl-051-a-denied-point-is-recorded-for-each-certificate",
            "crl-062-a-response-past-the-entry-bound-claiming-the-issuer-beside-a-good-crl-leaves-status-unknown",
            "crl-062-a-response-past-the-entry-bound-older-than-a-good-crl-is-superseded",
            "crl-062-a-response-past-the-entry-bound-of-another-issuer-is-skipped",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    );
}

#[test]
fn crl_distribution_point_forms_are_signed_and_encoded() {
    let root = committed_certificate("path-root.der");
    let issuer = committed_certificate("path-issuer.der");
    for (label, serial, points) in point_forms() {
        let name = format!("crl-leaf-crl-dp-{label}.exe");
        let leaf = embedded(&name, &issuer);
        assert_eq!(extension_value(&leaf, "2.5.29.31"), points, "{name}");
        assert_eq!(
            leaf.tbs_certificate.serial_number,
            SerialNumber::from(serial),
            "{name}"
        );
    }
    for (label, scope) in scope_forms().into_iter().chain(misordered_scope_forms()) {
        assert_crl(
            &format!("crl-issuer-idp-{label}.crl"),
            &issuer,
            Some(&scope),
            &[],
        );
    }
    for (label, scope, serials) in revoking_scope_forms() {
        assert_crl(
            &format!("crl-issuer-idp-{label}.crl"),
            &issuer,
            Some(&scope),
            serials,
        );
    }
    let odd = embedded("crl-leaf-crl-dp-underscore-reasons.exe", &issuer);
    for (oid, value) in underscore_reasons_extensions() {
        assert_eq!(extension_value(&odd, oid), value);
    }
    assert_eq!(
        odd.tbs_certificate.serial_number,
        SerialNumber::from(POINT_UNDERSCORE_SERIAL)
    );
    // CRL-T147: the signers and CRLs of the intermediate named with an
    // underscore, whose CRLs `assert_crl` finds by the name they have.
    for (file, serial, points) in underscore_issuer_signers() {
        let signed = format!("{file}.exe");
        let intermediate = embedded(&signed, &root);
        assert_eq!(intermediate.tbs_certificate.subject, name("Acme_CA"));
        let leaf = embedded(&signed, &intermediate);
        let points_of = |e: &&Extension| e.extn_id.to_string() == "2.5.29.31";
        let listed = leaf.tbs_certificate.extensions.iter().flatten();
        let listed = listed.clone().find(points_of);
        let listed = listed.map(|e| e.extn_value.as_bytes().to_vec());
        assert_eq!(listed, points, "{file}");
        assert_eq!(
            leaf.tbs_certificate.serial_number,
            SerialNumber::from(serial)
        );
        for (crl, issuer, scope, revoked) in underscore_issuer_crls() {
            let mut named = intermediate.clone();
            named.tbs_certificate.subject = issuer;
            assert_crl(crl, &named, scope.as_deref(), revoked);
        }
    }
    // CRL-T126: the issuerAltName signer lists no point.
    for (file, serial, names) in [
        (
            "crl-leaf-issuer-alt.exe",
            ISSUER_ALT_SERIAL,
            seq(&[uri(ISSUER_ALT_POINT)]),
        ),
        (
            "crl-leaf-issuer-alt-x400.exe",
            ISSUER_ALT_X400_SERIAL,
            seq(&[x400_address(), uri(ISSUER_ALT_POINT)]),
        ),
        (
            "crl-leaf-issuer-alt-underscore.exe",
            ISSUER_ALT_UNDERSCORE_SERIAL,
            seq(&[x400_address(), common_name_general_name(0x13, b"Acme_CA")]),
        ),
        (
            "crl-leaf-issuer-alt-not-utf8.exe",
            ISSUER_ALT_NOT_UTF8_SERIAL,
            seq(&[name_not_utf8(), uri(ISSUER_ALT_POINT)]),
        ),
    ] {
        let alt = embedded(file, &issuer);
        assert_eq!(extension_value(&alt, "2.5.29.18"), names, "{file}");
        assert!(
            !alt.tbs_certificate
                .extensions
                .iter()
                .flatten()
                .any(|e| e.extn_id.to_string() == "2.5.29.31"),
            "{file}"
        );
        assert_eq!(
            alt.tbs_certificate.serial_number,
            SerialNumber::from(serial),
            "{file}"
        );
    }
    let pointed = embedded("crl-ca-crl-dp.exe", &root);
    assert_eq!(
        extension_value(&pointed, "2.5.29.31"),
        one_point(ISSUER_POINT)
    );
    assert_eq!(
        pointed.tbs_certificate.serial_number,
        SerialNumber::from(ISSUER_SERIAL)
    );
    for (label, scope) in root_scope_forms() {
        assert_crl(
            &format!("crl-path-root-idp-{label}.crl"),
            &root,
            Some(&scope),
            &[],
        );
    }
    assert_crl(
        "crl-path-root-revoked-issuer.crl",
        &root,
        None,
        &[ISSUER_SERIAL],
    );
    assert_crl(
        "crl-path-other-root-revoked-cross.crl",
        &committed_certificate("path-other-root.der"),
        None,
        &[ISSUER_SERIAL],
    );
}

/// What a decoded DistributionPointName holds, read with x509-cert's typed
/// decoder rather than the hand-written encoders above.
#[derive(Debug, PartialEq)]
enum NameForm {
    Uris(Vec<String>),
    Dns(String),
    /// A directoryName with this many RDNs.
    Directory(usize),
    Relative,
}

fn name_form(name: &Option<x509_cert::ext::pkix::name::DistributionPointName>) -> NameForm {
    use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
    let names = match name.as_ref().unwrap() {
        DistributionPointName::NameRelativeToCRLIssuer(_) => return NameForm::Relative,
        DistributionPointName::FullName(names) => names,
    };
    match names.as_slice() {
        [GeneralName::DnsName(dns)] => NameForm::Dns(dns.to_string()),
        [GeneralName::DirectoryName(name)] => NameForm::Directory(name.0.len()),
        names => NameForm::Uris(
            names
                .iter()
                .map(|name| match name {
                    GeneralName::UniformResourceIdentifier(uri) => uri.to_string(),
                    other => panic!("unexpected general name {other:?}"),
                })
                .collect(),
        ),
    }
}

fn uris(values: &[&str]) -> NameForm {
    NameForm::Uris(values.iter().map(|v| v.to_string()).collect())
}

#[test]
fn crl_distribution_point_forms_decode_as_intended() {
    use ::der::Decode;
    use x509_cert::ext::pkix::{CrlDistributionPoints, crl::dp::IssuingDistributionPoint};
    let issuer = committed_certificate("path-issuer.der");
    // Per point: its name, and whether it has reasons or a cRLIssuer.
    let points = |label: &str| -> Vec<(NameForm, bool, bool)> {
        let leaf = embedded(&format!("crl-leaf-crl-dp-{label}.exe"), &issuer);
        CrlDistributionPoints::from_der(&extension_value(&leaf, "2.5.29.31"))
            .unwrap()
            .0
            .iter()
            .map(|p| {
                (
                    name_form(&p.distribution_point),
                    p.reasons.is_some(),
                    p.crl_issuer.is_some(),
                )
            })
            .collect()
    };
    let [c, d, e] = MULTI_POINTS;
    assert_eq!(
        points("multi"),
        [(uris(&[c]), false, false), (uris(&[d, e]), false, false)]
    );
    assert_eq!(
        points("dns"),
        [(NameForm::Dns("crl.invalid".into()), false, false)]
    );
    assert_eq!(points("relative"), [(NameForm::Relative, false, false)]);
    for (label, count) in [("relative-16", 16), ("relative-17", 17)] {
        let relative = points(label);
        assert_eq!(relative.len(), count, "{label}");
        assert!(
            relative
                .iter()
                .all(|point| *point == (NameForm::Relative, false, false)),
            "{label}"
        );
    }
    assert_eq!(points("reasons"), [(uris(&[LISTED_POINT]), true, false)]);
    assert_eq!(points("crl-issuer"), [(uris(&[LISTED_POINT]), false, true)]);
    assert_eq!(points("dirname"), [(NameForm::Directory(2), false, false)]);
    assert_eq!(
        points("crl-issuer-self"),
        [(uris(&[LISTED_POINT]), false, true)]
    );
    assert_eq!(
        points("issuer-name-reasons"),
        [(NameForm::Directory(1), true, false)]
    );
    // Per CRL: its name, then onlyContainsUserCerts and onlyContainsCACerts.
    let scope = |file: &str| -> (NameForm, bool, bool) {
        use crate::x509_model::CertificateList;
        let crl = CertificateList::from_der(&committed(file)).unwrap();
        let value = crl
            .tbs_cert_list
            .crl_extensions
            .iter()
            .flatten()
            .find(|e| e.extn_id.to_string() == "2.5.29.28")
            .unwrap()
            .extn_value
            .as_bytes()
            .to_vec();
        let idp = IssuingDistributionPoint::from_der(&value).unwrap();
        assert!(
            idp.only_some_reasons.is_none() && !idp.indirect_crl,
            "{file}"
        );
        (
            name_form(&idp.distribution_point),
            idp.only_contains_user_certs,
            idp.only_contains_ca_certs,
        )
    };
    let issuer_scope = |label: &str| scope(&format!("crl-issuer-idp-{label}.crl"));
    assert_eq!(
        issuer_scope("match-user"),
        (uris(&[LISTED_POINT]), true, false)
    );
    assert_eq!(
        issuer_scope("match-ca"),
        (uris(&[LISTED_POINT]), false, true)
    );
    assert_eq!(
        issuer_scope("two-names"),
        (uris(&[OTHER_POINT, LISTED_POINT]), false, false)
    );
    assert_eq!(issuer_scope("second-point"), (uris(&[e]), false, false));
    assert_eq!(
        issuer_scope("dns"),
        (NameForm::Dns("crl.invalid".into()), false, false)
    );
    assert_eq!(issuer_scope("relative"), (NameForm::Relative, false, false));
    assert_eq!(
        issuer_scope("relative-revoked"),
        (NameForm::Relative, false, false)
    );
    assert_eq!(
        issuer_scope("dns-revoked"),
        (NameForm::Dns("crl.invalid".into()), false, false)
    );
    assert_eq!(
        issuer_scope("match-revoked-forms"),
        (uris(&[LISTED_POINT]), false, false)
    );
    for label in ["issuer-alt", "issuer-alt-revoked"] {
        assert_eq!(
            issuer_scope(label),
            (uris(&[ISSUER_ALT_POINT]), false, false)
        );
    }
    // A commonName under a private tag is no name form `name_form` reads:
    // its one RDN is checked by octets.
    let private = committed("crl-issuer-idp-issuer-name-private.crl");
    assert!(private.windows(3).any(|w| w == [0xdc, 0x34, 0x00]));
    // CRL-T130: x509-cert decodes none of these, whose octets the test above
    // holds to the encoders.
    let issuer_scopes = scope_forms().into_iter();
    let revoking = revoking_scope_forms().into_iter();
    let undecoded: Vec<&str> = issuer_scopes
        .chain(revoking.map(|(label, scope, _)| (label, scope)))
        .filter(|(_, scope)| IssuingDistributionPoint::from_der(scope).is_err())
        .map(|(label, _)| label)
        .collect();
    assert_eq!(
        undecoded,
        [
            "issuer-name-universal",
            "relative-universal",
            "x400",
            "x400-and-listed",
            "issuer-name-universal-revoked",
            "issuer-name-universal-malformed-revoked",
            "x400-revoked",
        ]
    );
    // The issuer's single RDN.
    for label in ["issuer-name", "issuer-name-revoked"] {
        assert_eq!(issuer_scope(label), (NameForm::Directory(1), false, false));
    }
    // The issuer's single RDN followed by CN=sec10.
    for label in ["relative-expanded", "relative-expanded-revoked"] {
        assert_eq!(issuer_scope(label), (NameForm::Directory(2), false, false));
    }
    assert_eq!(
        scope("crl-path-root-idp-ca.crl"),
        (uris(&[ISSUER_POINT]), false, true)
    );
    assert_eq!(
        scope("crl-path-root-idp-user.crl"),
        (uris(&[ISSUER_POINT]), true, false)
    );
    // The intermediate lists the point; its signer is the plain PATH-T001 leaf.
    let root = committed_certificate("path-root.der");
    let pointed = embedded("crl-ca-crl-dp.exe", &root);
    let listed = CrlDistributionPoints::from_der(&extension_value(&pointed, "2.5.29.31")).unwrap();
    assert_eq!(listed.0.len(), 1);
    assert_eq!(
        name_form(&listed.0[0].distribution_point),
        uris(&[ISSUER_POINT])
    );
    let signer = embedded("crl-ca-crl-dp.exe", &issuer);
    assert_eq!(
        signer.tbs_certificate.serial_number,
        SerialNumber::from(120u32)
    );
    assert!(
        signer
            .tbs_certificate
            .extensions
            .iter()
            .flatten()
            .all(|e| e.extn_id.to_string() != "2.5.29.31")
    );
}

/// PATH-013, PATH-011: a path ends at a configured root, and fails when that
/// root, or another configured root of its subject and key, has one of the
/// eight extensions and it does not decode. The error names the first such
/// root in configuration order.
#[test]
fn a_path_to_a_root_with_an_extension_that_does_not_decode_fails() {
    let root_key = key(40);
    let root = certificate("root", 100, &root_key, "root", &root_key, true);
    basic_verified_under(&[&root]).unwrap();
    for (_, oid) in MALFORMED_EXTENSIONS {
        for critical in [false, true] {
            let damaged = with_root_extension(&root, oid, critical, &MALFORMED_VALUE);
            for roots in [vec![&root, &damaged], vec![&damaged, &root], vec![&damaged]] {
                let error = basic_verified_under(&roots).unwrap_err();
                assert_eq!(
                    error.code,
                    crate::domain::ErrorCode::CertificateChainInvalid
                );
                assert_eq!(error.stage, crate::domain::Stage::CertificateChain);
                // The builder reads a root's name constraints, and finds no
                // path when no other root serves (PATH-005).
                if oid == "2.5.29.30" && roots.len() == 1 {
                    assert_eq!(error.details()["failure"], "bad_der");
                    continue;
                }
                assert_eq!(
                    error.message,
                    format!("configured root extension {oid} does not decode")
                );
                assert_eq!(error.details()["reason"], "malformed_extension", "{oid}");
                assert_eq!(error.details()["extension"], oid);
                assert_eq!(
                    error.details()["certificate_sha256"],
                    certificate_hash(&damaged)
                );
                assert_eq!(error.details()["required_eku"], "1.3.6.1.5.5.7.3.3");
                assert_ne!(
                    error.details()["certificate"]["sha256"],
                    certificate_hash(&damaged)
                );
                assert!(!error.details().contains_key("lifetime_signing"));
            }
        }
    }
    // Of two damaged copies, the first configured is named.
    let first = with_root_extension(&root, "2.5.29.14", false, &MALFORMED_VALUE);
    let second = with_root_extension(&root, "2.5.29.35", false, &MALFORMED_VALUE);
    for (a, b) in [(&first, &second), (&second, &first)] {
        let error = basic_verified_under(&[&root, a, b]).unwrap_err();
        assert_eq!(error.details()["certificate_sha256"], certificate_hash(a));
    }
    // A root that repeats one of the three a report decodes never gets that
    // far: the path builder refuses it as an anchor when the roots are loaded.
    for oid in ["2.5.29.19", "2.5.29.15", "2.5.29.37"] {
        let mut changed = root.clone();
        repeat_extension(&mut changed, oid);
        sign(&mut changed, &root_key);
        let mut store = crate::TrustStore::default();
        assert!(
            store.add_roots(&changed.to_der().unwrap()).is_err(),
            "{oid}"
        );
    }
}

/// PATH-038, PATH-013: a cRLDistributionPoints of a point that names no CRL and
/// one that does not decode, in either order, does not decode. A signer's is
/// reported so, and a configured root's fails the path, where a point that names
/// no CRL alone fails none: were the first answered as it is read, a root
/// refused today would be trusted (LIMIT-T061).
#[test]
fn a_point_that_does_not_decode_outranks_one_that_names_no_crl() {
    // An empty point; one whose fullName holds a NULL.
    let (nameless, broken) = (seq(&[]), seq(&[tlv(0xa0, &tlv(0xa0, &[5, 0]))]));
    let root_key = key(40);
    let root = certificate("root", 100, &root_key, "root", &root_key, true);
    let judged = |points: &[&Vec<u8>]| {
        let value = seq(&points.iter().map(|p| p.to_vec()).collect::<Vec<_>>());
        let damaged = with_root_extension(&root, "2.5.29.31", false, &value);
        let as_root = basic_verified_under(&[&damaged]).map(drop);
        let mut store = crate::TrustStore::default();
        store.add_roots(&root.to_der().unwrap()).unwrap();
        let leaf = crate::report::DecodedCertificate::from_certificate(damaged);
        let as_signer = store.check_signer(&leaf);
        let as_signer = as_signer.unwrap_err();
        let as_signer = as_signer.downcast_ref::<VerificationError>().unwrap();
        assert_eq!(as_signer.details()["reason"], "malformed_extension");
        assert_eq!(as_signer.details()["extension"], "2.5.29.31");
        (as_root.map_err(|e| e.message), as_signer.message.clone())
    };
    let (as_root, as_signer) = judged(&[&nameless]);
    assert_eq!(as_root, Ok(()));
    assert!(as_signer.contains("neither a distributionPoint nor a cRLIssuer name"));
    for points in [
        &[&broken][..],
        &[&nameless, &broken],
        &[&broken, &nameless],
        &[&nameless, &nameless, &broken],
    ] {
        let (as_root, as_signer) = judged(points);
        let said = "extension 2.5.29.31 does not decode";
        assert_eq!(as_root, Err(format!("configured root {said}")));
        assert_eq!(as_signer, format!("certificate {said}"));
    }
}

/// PATH-013, PATH-011: the copies of a root are the configured roots of its
/// subject, compared as CRL-053 compares it, and key, whatever their name
/// constraints; a root of another key or another subject is none, one of an
/// intermediate's key included, where PATH-007 counts it.
#[test]
fn a_damaged_root_counts_for_the_paths_of_its_subject_and_key_only() {
    let root_key = key(40);
    let root = certificate("root", 100, &root_key, "root", &root_key, true);
    let damage = |cert: &Certificate| with_root_extension(cert, "2.5.29.14", false, &[5, 0]);
    let mut spelled = root.clone();
    spelled.tbs_certificate.subject = printable_name(&root.tbs_certificate.subject);
    assert_ne!(
        spelled.tbs_certificate.subject.to_der().unwrap(),
        root.tbs_certificate.subject.to_der().unwrap()
    );
    // excludedSubtrees: the dNSName "unrelated.invalid".
    let subtree = seq(&[tlv(0x82, b"unrelated.invalid")]);
    let constrained = with_root_extension(&root, "2.5.29.30", true, &seq(&[tlv(0xa1, &subtree)]));
    let issued_by_another = certificate("root", 101, &root_key, "another", &key(43), true);
    let other_key = certificate("root", 102, &key(43), "root", &key(43), true);
    let other_subject = certificate("another", 103, &root_key, "another", &root_key, true);
    // The key of the path's intermediate, which the path does not end at.
    let intermediates_key = certificate("another", 104, &key(41), "another", &key(41), true);
    for (label, copy, counts) in [
        ("spelled otherwise", &spelled, true),
        ("other name constraints", &constrained, true),
        ("another issuer", &issued_by_another, true),
        ("another key", &other_key, false),
        ("another subject", &other_subject, false),
        ("an intermediate's key", &intermediates_key, false),
    ] {
        basic_verified_under(&[&root, copy]).unwrap();
        let damaged = damage(copy);
        for roots in [[&root, &damaged], [&damaged, &root]] {
            let result = basic_verified_under(&roots);
            assert_eq!(result.is_err(), counts, "{label}");
            if let Err(error) = result {
                assert_eq!(
                    error.details()["certificate_sha256"],
                    certificate_hash(&damaged)
                );
            }
        }
    }
}

/// PATH-013, PATH-033 (ALG-T018): a configured root with an OID const-oid
/// refuses in an extension's value ends a path, and one with an OID neither
/// reads does not.
#[test]
fn a_root_with_an_oid_const_oid_refuses_in_an_extension_ends_a_path() {
    let root_key = key(40);
    let root = certificate("root", 100, &root_key, "root", &root_key, true);
    let with = |id: &[u8]| {
        odd_extensions(id, &odd_directory(id, "root"), &root)
            .map(|(extension_id, value)| with_root_extension(&root, extension_id, false, &value))
    };
    for (class, id, _) in super::certificate_oids::refused_by_const_oid() {
        for root in with(&id) {
            let verified = basic_verified_under(&[&root]);
            assert!(verified.is_ok(), "{class}: {:?}", verified.err());
        }
    }
    // A last arc not ended.
    for root in with(&[0x2a, 0x81]) {
        let error = basic_verified_under(&[&root]).unwrap_err();
        assert_eq!(error.details()["reason"], "malformed_extension");
    }
}

/// PATH-013, TIME-013: the failure carries what a failed path search's does,
/// for a lifetime signer with the time a timestamp gave it and without one.
#[test]
fn a_root_that_does_not_decode_is_reported_with_the_lifetime_details() {
    let signed = committed("time-lifetime-untimestamped.exe");
    let pe = pe::Pe::parse(&signed).unwrap();
    let sd = cms::SignedData::parse(pe.certificate().unwrap()).unwrap();
    let root = committed("crl-root-malformed-ski.der");
    let mut store = crate::TrustStore::default();
    store.add_roots(&root).unwrap();
    let root = <Certificate as ::der::Decode>::from_der(&root).unwrap();
    for signed_at in [None, Some(NOW - 1)] {
        let error = store
            .verify(
                crate::trust::ChainRequest {
                    leaf: &sd.certs[0],
                    certificates: &sd.certs,
                    eku: crate::trust::CODE_SIGNING,
                    signing_time: signed_at.map(|seconds| crate::trust::SigningTime {
                        seconds,
                        fraction: None,
                    }),
                    now: NOW,
                    revocation: false,
                    critical_tsa_eku: false,
                    absent_eku: crate::trust::AbsentEku::EkuFreeChain,
                },
                &crate::verify::budget::Budget::default(),
            )
            .unwrap_err();
        let error = error
            .downcast_ref::<crate::domain::VerificationError>()
            .unwrap();
        assert_eq!(error.details()["reason"], "malformed_extension");
        assert_eq!(error.details()["extension"], "2.5.29.14");
        assert_eq!(
            error.details()["certificate_sha256"],
            certificate_hash(&root)
        );
        assert_eq!(error.details()["required_eku"], "1.3.6.1.5.5.7.3.3");
        assert_eq!(
            error.details()["certificate"]["sha256"],
            certificate_hash(&sd.certs[0])
        );
        assert_eq!(error.details()["lifetime_signing"], true);
        assert_eq!(
            error.details().get("signing_time"),
            signed_at.map(serde_json::Value::from).as_ref()
        );
    }
}

/// PATH-013, CRL-011: before the first request the search goes on past every
/// path that ends at a damaged root once it has passed one over, but stops at
/// the first path when that root's own report has an extension that does not
/// decode, as before PATH-T016 (PATH-T076). The file has three paths: two to
/// roots of one key, which are two anchors by their name constraints, both
/// revoked, and one a source's CRL completes. An extension a report lists is
/// any of basicConstraints, keyUsage and extendedKeyUsage alone.
#[cfg(feature = "retrieval")]
#[test]
fn a_source_is_asked_past_every_damaged_root_unless_the_first_was_judged_before() {
    use crate::retrieval::{
        CrlRequest, CrlResponse, CrlSource, CrlSourceError, SourcedCrl, verify_with_crl_source,
    };
    /// Answers each request with these CRLs, and counts the requests.
    struct Answers(&'static [&'static str], usize);
    impl CrlSource for Answers {
        fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            self.1 += 1;
            Ok(self.0.iter().fold(CrlResponse::new(), |answer, crl| {
                answer.with_crl(SourcedCrl::new(committed(crl)))
            }))
        }
    }
    let verify = |roots: &[&[u8]], crls: &[&str], mut source: Answers| {
        let mut store = crate::TrustStore::default();
        for root in roots {
            store.add_roots(root).unwrap();
        }
        for crl in crls {
            store.add_crl(&committed(crl)).unwrap();
        }
        let result = verify_with_crl_source(
            &committed("good-path-cross-first.exe"),
            None,
            &verify::VerifyOptions::trusted(&store, NOW),
            &mut source,
        );
        let result = result.map(|_| ()).map_err(crate::Rejection::into_error);
        (result, source.1)
    };
    let root = committed("path-root.der");
    let ski = committed("path-other-root-undecodable-ski.der");
    let constrained = ["2.5.29.19", "2.5.29.15", "2.5.29.37"].map(|undecodable| {
        let mut constrained = committed_certificate("path-other-root.der");
        let subtree = seq(&[tlv(0x82, b"unrelated.invalid")]);
        let subtrees = seq(&[tlv(0xa1, &subtree)]);
        extension(&mut constrained, "2.5.29.30", true, Some(subtrees));
        let value = seq(&[vec![5, 0]]);
        extension(&mut constrained, undecodable, false, Some(value));
        sign(&mut constrained, &key(44));
        constrained.to_der().unwrap()
    });
    let orders = constrained
        .iter()
        .flat_map(|constrained| [(&ski, constrained, true), (constrained, &ski, false)]);
    for (first, second, verifies) in orders {
        let (result, asked) = verify(
            &[first, second, &root],
            &["path-issuer.crl", "crl-path-other-root-revoked-cross.crl"],
            Answers(&["path-root.crl"], 0),
        );
        assert_eq!(asked, usize::from(verifies));
        match result {
            Ok(()) => assert!(verifies),
            Err(error) => {
                assert!(!verifies, "{error:?}");
                assert_eq!(error.details()["reason"], "malformed_extension");
            }
        }
    }
    // PATH-014, PATH-T076: that the first root also repeats an extension,
    // and is reported for it, does not let the search go on.
    for constrained in &constrained {
        let mut repeating = <Certificate as ::der::Decode>::from_der(constrained).unwrap();
        repeat_extension(&mut repeating, "2.5.29.14");
        let (result, asked) = verify(
            &[&repeating.to_der().unwrap(), &root],
            &["path-issuer.crl", "crl-path-other-root-revoked-cross.crl"],
            Answers(&["path-root.crl"], 0),
        );
        assert_eq!(asked, 0);
        let error = result.unwrap_err();
        assert_eq!(error.details()["reason"], "repeated_extension");
    }
    // Only that first verification goes on: one answer completes both paths,
    // and the first, which ends at the damaged root, still fails the file.
    let both = Answers(&["path-other-root.crl", "path-root.crl"], 0);
    let (result, asked) = verify(&[&ski, &root], &["path-issuer.crl"], both);
    assert_eq!(asked, 1);
    assert_eq!(
        result.unwrap_err().details()["reason"],
        "malformed_extension"
    );
}

/// PATH-013, CRL-011: a timestamp signer's search before the first request
/// goes on past a damaged root too, and only that one does.
#[cfg(feature = "retrieval")]
#[test]
fn a_timestamp_signers_search_before_the_requests_goes_on_past_a_damaged_root() {
    let signed = committed("good-path-cross-first.exe");
    let pe = pe::Pe::parse(&signed).unwrap();
    let mut certificates = cms::SignedData::parse(pe.certificate().unwrap())
        .unwrap()
        .certs;
    let mut tsa = certificate("tsa", 121, &key(42), "issuer", &key(41), false);
    let usage = ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8")]);
    extension(&mut tsa, "2.5.29.37", true, Some(usage.to_der().unwrap()));
    sign(&mut tsa, &key(41));
    let tsa = crate::report::DecodedCertificate::decode(&tsa.to_der().unwrap()).unwrap();
    certificates[0] = tsa.clone();
    let mut store = crate::TrustStore::default();
    for root in ["path-other-root-undecodable-ski.der", "path-root.der"] {
        store.add_roots(&committed(root)).unwrap();
    }
    let budget = crate::verify::budget::Budget::default();
    let verify = || {
        store.verify(
            crate::trust::ChainRequest {
                leaf: &tsa,
                certificates: &certificates,
                eku: crate::trust::TIME_STAMPING,
                signing_time: None,
                now: NOW,
                revocation: false,
                critical_tsa_eku: true,
                absent_eku: crate::trust::AbsentEku::Rejected,
            },
            &budget,
        )
    };
    budget.trust.before_requests(verify).unwrap();
    let error = verify().unwrap_err();
    let error = error
        .downcast_ref::<crate::domain::VerificationError>()
        .unwrap();
    assert_eq!(error.details()["reason"], "malformed_extension");
}

/// PATH-025, PATH-013: before the first request the failure of a path passed
/// over for its root is reported whatever the search kept, a path too deep
/// included, in either order.
#[cfg(feature = "retrieval")]
#[test]
fn a_root_passed_over_is_reported_over_a_search_limit() {
    let decode = |cert: &Certificate| {
        crate::report::DecodedCertificate::decode(&cert.to_der().unwrap()).unwrap()
    };
    let (ca_key, upper) = (key(41), key(43));
    let leaf = decode(&certificate(
        "publisher",
        120,
        &key(42),
        "issuer",
        &ca_key,
        false,
    ));
    let under_the_root = decode(&certificate("issuer", 1, &ca_key, "root", &key(40), true));
    // Another issuer of the signer, under a line of CAs that is too long.
    let mut deep = vec![decode(&certificate(
        "issuer", 2, &ca_key, "ca 0", &upper, true,
    ))];
    for at in 0..8 {
        let (subject, issuer) = (format!("ca {at}"), format!("ca {}", at + 1));
        deep.push(decode(&certificate(
            &subject,
            10 + at,
            &upper,
            &issuer,
            &upper,
            true,
        )));
    }
    let mut store = crate::TrustStore::default();
    store
        .add_roots(&committed("path-root-undecodable-ski.der"))
        .unwrap();
    let details = |issuers: &[&[crate::report::DecodedCertificate]]| {
        let certificates = [&[core::slice::from_ref(&leaf)], issuers].concat().concat();
        let budget = crate::verify::budget::Budget::default();
        let error = budget
            .trust
            .before_requests(|| {
                store.verify(
                    crate::trust::ChainRequest {
                        leaf: &leaf,
                        certificates: &certificates,
                        eku: crate::trust::CODE_SIGNING,
                        signing_time: None,
                        now: NOW,
                        revocation: false,
                        critical_tsa_eku: false,
                        absent_eku: crate::trust::AbsentEku::Rejected,
                    },
                    &budget,
                )
            })
            .unwrap_err();
        error
            .downcast_ref::<crate::domain::VerificationError>()
            .unwrap()
            .details()
            .clone()
    };
    let root = core::slice::from_ref(&under_the_root);
    assert_eq!(details(&[&deep])["failure"], "path_depth_limit");
    for issuers in [[&deep[..], root], [root, &deep[..]]] {
        assert_eq!(details(&issuers)["reason"], "malformed_extension");
    }
}

/// PATH-013, PATH-014: every format reports the root the same way, a timestamp's chain
/// and an RDP signer of several usages included, and `any` sets the failure
/// aside as the signature's own (POLICY-001): the nested signature is tried.
#[test]
fn a_root_that_does_not_decode_or_repeats_fails_a_timestamp_an_rdp_signer_and_any() {
    for (root, reason) in [
        ("crl-root-malformed-ski.der", "malformed_extension"),
        ("root-repeated-extension.der", "repeated_extension"),
    ] {
        every_format_fails_under(root, reason);
    }
}

fn every_format_fails_under(root: &str, reason: &str) {
    let mut store = crate::TrustStore::default();
    store.add_roots(&committed(root)).unwrap();
    let mut options = verify::VerifyOptions::trusted_with_revocation(
        &store,
        NOW,
        verify::RevocationPolicy::Disabled,
    );
    for (name, usage) in [
        ("good-rfc3161.exe", "1.3.6.1.5.5.7.3.8"),
        ("good-countersignature.exe", "1.3.6.1.5.5.7.3.8"),
        ("good-rdp-multiple-ekus.rdp", "1.3.6.1.5.5.7.3.3"),
    ] {
        let bytes = committed(name);
        let error = if name.ends_with(".rdp") {
            verify::verify_rdp(&bytes, &options).unwrap_err()
        } else {
            verify::verify_pe(&bytes, &options).unwrap_err()
        };
        let error = error.error();
        assert_eq!(
            error.code,
            crate::domain::ErrorCode::CertificateChainInvalid,
            "{name}"
        );
        assert_eq!(
            error.stage,
            crate::domain::Stage::CertificateChain,
            "{name}"
        );
        assert_eq!(error.details()["reason"], reason, "{name}");
        assert_eq!(error.details()["required_eku"], usage, "{name}");
    }
    options.signatures = crate::SignaturePolicy::Any;
    let error = verify::verify_pe(&committed("bad-nested-signature.exe"), &options).unwrap_err();
    assert_eq!(error.error().details()["reason"], reason);
    let outcomes = error.signatures();
    assert_eq!(outcomes.len(), 2);
    // Both signatures are valid but for the root, which each path ends at.
    let error = verify::verify_pe(&committed("good-nested.exe"), &options).unwrap_err();
    let outcomes = error.signatures();
    assert_eq!(outcomes.len(), 2);
    for outcome in outcomes {
        let error = outcome.result().unwrap_err();
        assert_eq!(error.details()["reason"], reason);
    }
}

/// `good-path-basic.exe` verified under `roots`, without revocation.
fn basic_verified_under(roots: &[&Certificate]) -> Result<(), crate::domain::VerificationError> {
    let mut store = crate::TrustStore::default();
    for root in roots {
        store.add_roots(&root.to_der().unwrap()).unwrap();
    }
    let options = verify::VerifyOptions::trusted_with_revocation(
        &store,
        NOW,
        verify::RevocationPolicy::Disabled,
    );
    verify::verify_pe(&committed("good-path-basic.exe"), &options)
        .map(|_| ())
        .map_err(crate::Rejection::into_error)
}

/// `root` with `value` as its extension `oid`. Its signature is not renewed:
/// nothing checks a configured root's (PATH-011).
fn with_root_extension(root: &Certificate, oid: &str, critical: bool, value: &[u8]) -> Certificate {
    let mut changed = root.clone();
    extension(&mut changed, oid, critical, Some(value.to_vec()));
    changed
}

fn certificate_hash(cert: &Certificate) -> serde_json::Value {
    serde_json::Value::from(crate::domain::hex(
        &crate::crypto::Hash::Sha256.digest(&cert.to_der().unwrap()),
    ))
}

/// CRL-053, CRL-054: a configured root whose KeyUsage does not decode cannot show
/// cRLSign, so with revocation its CRLs are not usable (`invalid_key_usage` at
/// `revocation`), before the path fails for the root (PATH-013).
#[test]
fn a_root_whose_key_usage_does_not_decode_issues_no_usable_crl() {
    let bytes = committed("good-path-basic.exe");
    let root_key = key(40);
    let verify_with = |roots: &[&Certificate]| {
        let mut store = crate::TrustStore::default();
        for root in roots {
            store.add_roots(&root.to_der().unwrap()).unwrap();
        }
        for crl in ["path-root.crl", "path-issuer.crl"] {
            store.add_crl(&committed(crl)).unwrap();
        }
        verify::verify_pe(&bytes, &verify::VerifyOptions::trusted(&store, NOW))
            .map_err(crate::Rejection::into_error)
    };
    let root = certificate("root", 100, &root_key, "root", &root_key, true);
    verify_with(&[&root]).unwrap();
    let hash = |cert: &Certificate| {
        serde_json::Value::from(crate::domain::hex(
            &crate::crypto::Hash::Sha256.digest(&cert.to_der().unwrap()),
        ))
    };
    for critical in [false, true] {
        let mut changed = root.clone();
        extension(
            &mut changed,
            "2.5.29.15",
            critical,
            Some(MALFORMED_VALUE.to_vec()),
        );
        sign(&mut changed, &root_key);
        let error = verify_with(&[&changed]).unwrap_err();
        assert_eq!(
            error.code,
            crate::domain::ErrorCode::InvalidKeyUsage,
            "critical {critical}"
        );
        assert_ne!(hash(&changed), hash(&root));
        assert_eq!(
            error.stage,
            crate::domain::Stage::Revocation,
            "critical {critical}"
        );
        assert_eq!(error.details()["reason"], "malformed_extension");
        assert_eq!(error.details()["extension"], "2.5.29.15");
        // A root that omits cRLSign is reported without that reason.
        let mut omits = root.clone();
        extension(&mut omits, "2.5.29.15", true, Some(vec![3, 2, 2, 0x04]));
        sign(&mut omits, &root_key);
        let error = verify_with(&[&omits]).unwrap_err();
        assert_eq!(error.code, crate::domain::ErrorCode::InvalidKeyUsage);
        assert!(!error.details().contains_key("reason"));
        // Beside one that omits it, in either order, the omission is the
        // failure, not the malformed KeyUsage.
        for roots in [[&omits, &changed], [&changed, &omits]] {
            let error = verify_with(&roots).unwrap_err();
            assert_eq!(error.code, crate::domain::ErrorCode::InvalidKeyUsage);
            assert!(!error.details().contains_key("reason"));
        }
        // Beside a root for the same anchor that permits cRLSign, it still
        // forbids the CRL, in either order (CRL-053), and is named (CRL-054).
        for roots in [[&root, &changed], [&changed, &root]] {
            let error = verify_with(&roots).unwrap_err();
            assert_eq!(error.code, crate::domain::ErrorCode::InvalidKeyUsage);
            assert_eq!(error.stage, crate::domain::Stage::Revocation);
            assert_eq!(error.details()["reason"], "malformed_extension");
            assert_eq!(error.details()["certificate_sha256"], hash(&changed));
        }
        // Of two roots whose KeyUsage does not decode, the first loaded is
        // named, in either order.
        let mut other = root.clone();
        extension(&mut other, "2.5.29.15", critical, Some(vec![0x04, 0x00]));
        sign(&mut other, &root_key);
        for (first, second) in [(&changed, &other), (&other, &changed)] {
            let error = verify_with(&[first, second]).unwrap_err();
            assert_eq!(error.code, crate::domain::ErrorCode::InvalidKeyUsage);
            assert_eq!(error.details()["certificate_sha256"], hash(first));
        }
    }
}

/// CRL-053: the configured roots that restrict an anchor's cRLSign are those
/// of its key whose subject is the anchor's, whoever issued either: a root
/// need not be self-issued. In each pair the path ends at the first root and
/// the second, of the same key, omits cRLSign.
#[test]
fn a_root_restricts_crl_sign_by_its_subject_not_its_issuer() {
    let bytes = committed("good-path-basic.exe");
    let root_key = key(40);
    let root = |subject: &str, issuer: &str, omits: bool| {
        let mut root = certificate(subject, 100, &root_key, issuer, &root_key, true);
        if omits {
            extension(&mut root, "2.5.29.15", true, Some(vec![3, 2, 2, 0x04]));
            sign(&mut root, &root_key);
        }
        root.to_der().unwrap()
    };
    for (anchor_issuer, subject, issuer, restricts) in [
        ("root", "root", "root", true),
        ("root", "root", "another", true),
        ("root", "another", "root", false),
        ("another", "root", "root", true),
        ("another", "root", "another", true),
        ("another", "another", "root", false),
        ("another", "another", "another", false),
    ] {
        let roots = [
            root("root", anchor_issuer, false),
            root(subject, issuer, true),
        ];
        for order in [[0, 1], [1, 0]] {
            let mut store = crate::TrustStore::default();
            for at in order {
                store.add_roots(&roots[at]).unwrap();
            }
            for crl in ["path-root.crl", "path-issuer.crl"] {
                store.add_crl(&committed(crl)).unwrap();
            }
            let options = verify::VerifyOptions::trusted(&store, NOW);
            let code = verify::verify_pe(&bytes, &options)
                .err()
                .map(|error| error.error().code);
            let expected = restricts.then_some(crate::domain::ErrorCode::InvalidKeyUsage);
            assert_eq!(
                code, expected,
                "root by {anchor_issuer}, {subject} by {issuer}, {order:?}"
            );
        }
    }
}

/// A certificate with two defects lists them in the report's own order.
#[test]
fn undecoded_extensions_are_listed_basic_constraints_first() {
    use crate::domain::{CertificateReport, UndecodedReason};
    let mut cert = committed_certificate("path-issuer.der");
    extension(
        &mut cert,
        "2.5.29.37",
        false,
        Some(MALFORMED_VALUE.to_vec()),
    );
    repeat_extension(&mut cert, "2.5.29.19");
    let report = CertificateReport::parse(&crate::report::DecodedCertificate::from_certificate(
        cert.clone(),
    ));
    let listed: Vec<_> = report
        .undecoded_extensions
        .iter()
        .map(|u| (u.oid.as_str(), u.reason))
        .collect();
    assert_eq!(
        listed,
        [
            ("2.5.29.19", UndecodedReason::RepeatedExtension),
            ("2.5.29.37", UndecodedReason::MalformedExtension),
        ]
    );
    assert!(report.basic_constraints.is_none() && report.extended_key_usage.is_none());
    assert!(report.key_usage.is_some());
    // Only the three extensions the report decodes are ever listed (PATH-015).
    let mut cert = committed_certificate("path-issuer.der");
    for (_, oid) in MALFORMED_EXTENSIONS {
        extension(&mut cert, oid, false, Some(MALFORMED_VALUE.to_vec()));
    }
    extension(
        &mut cert,
        "1.2.3.4.5",
        false,
        Some(MALFORMED_VALUE.to_vec()),
    );
    repeat_extension(&mut cert, "1.2.3.4.5");
    let report = CertificateReport::parse(&crate::report::DecodedCertificate::from_certificate(
        cert.clone(),
    ));
    let listed: Vec<_> = report
        .undecoded_extensions
        .iter()
        .map(|u| u.oid.as_str())
        .collect();
    assert_eq!(listed, ["2.5.29.19", "2.5.29.15", "2.5.29.37"]);
}

/// PATH-023 and PATH-036 (PATH-T033): each name-constraint case rests on one
/// certificate that is a committed one with a nameConstraints added and
/// nothing else changed, the value being exactly what the case names.
#[test]
fn the_name_constraint_cases_rest_on_one_added_extension() {
    const NAME_CONSTRAINTS: &str = "2.5.29.30";
    let without = |cert: &Certificate| {
        let mut tbs = cert.tbs_certificate.clone();
        tbs.extensions
            .as_mut()
            .unwrap()
            .retain(|e| e.extn_id.to_string() != NAME_CONSTRAINTS);
        tbs
    };
    let (root, issuer) = (
        committed_certificate("path-root.der"),
        committed_certificate("path-issuer.der"),
    );
    // The roots: path-root.der with one constraint each.
    let dns = |name: &[u8]| seq(&[tlv(0x82, name)]);
    for (file, value) in [
        (
            "path-root-empty-permitted.der",
            seq(&[tlv(0xa0, &[]), tlv(0xa1, &dns(b"elsewhere.invalid"))]),
        ),
        (
            "path-root-empty-excluded.der",
            seq(&[tlv(0xa0, &dns(b"allowed.invalid")), tlv(0xa1, &[])]),
        ),
        ("path-root-no-subtrees.der", vec![0x30, 0x00]),
        (
            "path-root-leading-period.der",
            seq(&[tlv(0xa0, &dns(b".allowed.invalid"))]),
        ),
    ] {
        let changed = committed_certificate(file);
        assert_eq!(without(&changed), root.tbs_certificate, "{file}");
        assert_eq!(extension_value(&changed, NAME_CONSTRAINTS), value, "{file}");
    }
    // The intermediate: path-issuer.der with both lists present and empty.
    let ca = embedded("bad-path-ca-empty-subtrees.exe", &root);
    assert_eq!(without(&ca), issuer.tbs_certificate);
    assert_eq!(
        extension_value(&ca, NAME_CONSTRAINTS),
        [0x30, 0x04, 0xa0, 0x00, 0xa1, 0x00]
    );
    // The signer: good-path-root-name.exe's with root-constrained's
    // constraints (permitted dNSName allowed.invalid).
    let signer = embedded("good-path-signer-name-constraints.exe", &issuer);
    assert_eq!(
        without(&signer),
        embedded("good-path-root-name.exe", &issuer).tbs_certificate
    );
    assert_eq!(
        extension_value(&signer, NAME_CONSTRAINTS),
        extension_value(
            &committed_certificate("path-root-constrained.der"),
            NAME_CONSTRAINTS
        )
    );
}

/// PATH-004, PATH-005, PATH-022 (PATH-T036): each directoryName case rests on
/// a committed certificate with one directoryName or one constraint added, and
/// the two self-issued chains differ in what the old key's certificate limits.
#[test]
fn the_directory_name_cases_rest_on_one_added_name_or_constraint() {
    let split = |cert: &Certificate, oid: &str| {
        let mut tbs = cert.tbs_certificate.clone();
        let extensions = tbs.extensions.as_mut().unwrap();
        extensions.retain(|e| e.extn_id.to_string() != oid);
        (tbs, extension_value(cert, oid))
    };
    let root = committed_certificate("path-root.der").tbs_certificate;
    for (file, value) in [
        (
            "permitted",
            directory_constraint(0xa0, &[issuer_respelled(), directory("publisher")]),
        ),
        (
            "issuer-permitted",
            directory_constraint(0xa0, &[issuer_respelled(), directory("other")]),
        ),
        (
            "excluded",
            directory_constraint(0xa1, &[directory("publisher")]),
        ),
        (
            "elsewhere-excluded",
            directory_constraint(0xa1, &[directory("other")]),
        ),
    ] {
        let changed = committed_certificate(&format!("path-root-directory-{file}.der"));
        assert_eq!(
            split(&changed, "2.5.29.30"),
            (root.clone(), value),
            "{file}"
        );
    }
    let issuer = committed_certificate("path-issuer.der");
    let leaf = committed_certificate("path-leaf.der").tbs_certificate;
    assert_eq!(
        split(
            &embedded("good-path-directory-name.exe", &issuer),
            "2.5.29.17"
        ),
        (leaf.clone(), seq(&[tlv(0xa4, &directory("other"))]))
    );
    let held = |file: &str| {
        let signed = committed(file);
        let pe = pe::Pe::parse(&signed).unwrap();
        let held = plain(
            &cms::SignedData::parse(pe.certificate().unwrap())
                .unwrap()
                .certs,
        );
        held.into_iter()
            .map(|held| held.tbs_certificate)
            .collect::<Vec<_>>()
    };
    let (limited, excluding) = (
        held("good-path-self-issued-pathlen.exe"),
        held("good-path-self-issued-name-excluded.exe"),
    );
    assert_eq!(limited[0], leaf);
    assert_eq!(limited[..2], excluding[..2]);
    // The new key's certificate is self-issued, and its key the issuer's.
    assert_eq!(limited[1].subject, limited[1].issuer);
    assert_eq!(
        limited[1].subject_public_key_info,
        issuer.tbs_certificate.subject_public_key_info
    );
    let signer = held("bad-path-self-issued-signer-name-excluded.exe");
    assert_eq!(signer[0].subject, signer[0].issuer);
    assert_eq!(signer[1], excluding[2]);
}

/// PATH-022: each URI case rests on a committed certificate with one URI or
/// one URI constraint added.
#[test]
fn the_uri_name_cases_rest_on_one_added_name_or_constraint() {
    let added = |cert: &Certificate, base: &str, oid: &str, value: Vec<u8>| {
        let mut tbs = cert.tbs_certificate.clone();
        let extensions = tbs.extensions.as_mut().unwrap();
        extensions.retain(|e| e.extn_id.to_string() != oid);
        assert_eq!(tbs, committed_certificate(base).tbs_certificate);
        assert_eq!(extension_value(cert, oid), value);
    };
    for (label, list, base) in URI_ROOTS {
        let root = committed_certificate(&format!("path-{label}.der"));
        added(
            &root,
            "path-root.der",
            "2.5.29.30",
            uri_constraint(list, base),
        );
    }
    let issuer = committed_certificate("path-issuer.der");
    let signer = embedded("good-path-uri-name.exe", &issuer);
    added(&signer, "path-leaf.der", "2.5.29.17", seq(&[uri(URI_NAME)]));
}

/// PATH-022 (PATH-T073): each email-name case rests on a committed certificate
/// with one email name or one rfc822Name constraint added. Three fixtures change
/// one more thing, which is checked too: the rollover's first CA certificate
/// has a well-formed authorityKeyIdentifier, and two constrained roots an
/// extension that does not decode.
#[test]
fn the_email_name_cases_rest_on_one_added_name_or_constraint() {
    let without = |cert: &Certificate, oid: &str| {
        let mut tbs = cert.tbs_certificate.clone();
        tbs.extensions
            .as_mut()
            .unwrap()
            .retain(|e| e.extn_id.to_string() != oid);
        tbs
    };
    let (root, issuer, leaf) = (
        committed_certificate("path-root.der"),
        committed_certificate("path-issuer.der"),
        committed_certificate("path-leaf.der"),
    );
    for (file, value) in [
        (
            "path-root-email-permitted.der",
            email_constraint(0xa0, b"elsewhere.invalid"),
        ),
        (
            "path-root-email-excluded.der",
            email_constraint(0xa1, b"mail.invalid"),
        ),
        (
            "path-root-email-host-permitted.der",
            email_constraint(0xa0, b"mail.invalid"),
        ),
        (
            "path-root-email-elsewhere-excluded.der",
            email_constraint(0xa1, b"elsewhere.invalid"),
        ),
    ] {
        let changed = committed_certificate(file);
        assert_eq!(
            without(&changed, "2.5.29.30"),
            root.tbs_certificate,
            "{file}"
        );
        assert_eq!(extension_value(&changed, "2.5.29.30"), value, "{file}");
    }
    for (file, base) in [
        ("good-path-email-subject.exe", &leaf),
        (
            "good-path-email-subject-dns-name.exe",
            &embedded("good-path-root-name.exe", &issuer),
        ),
    ] {
        let signer = embedded(file, &issuer);
        assert_eq!(
            signer.tbs_certificate.subject.to_string(),
            "EMAIL=publisher@mail.invalid,CN=SEC-06 publisher",
            "{file}"
        );
        let mut tbs = signer.tbs_certificate.clone();
        tbs.subject = base.tbs_certificate.subject.clone();
        assert_eq!(tbs, base.tbs_certificate, "{file}");
    }
    let mailbox = embedded("good-path-smtp-utf8-mailbox.exe", &issuer);
    assert_eq!(without(&mailbox, "2.5.29.17"), leaf.tbs_certificate);
    assert_eq!(
        extension_value(&mailbox, "2.5.29.17"),
        seq(&[smtp_utf8_mailbox()])
    );
    let email_name = embedded("good-path-email-name.exe", &issuer);
    assert_eq!(without(&email_name, "2.5.29.17"), leaf.tbs_certificate);
    assert_eq!(
        extension_value(&email_name, "2.5.29.17"),
        seq(&[tlv(0x81, b"publisher@mail.invalid")])
    );
    // The rollover: the signer of `good-path-rollover-aki-key-repeated-first.exe`
    // with an email name, under the same two certificates of one name and key,
    // the first with a well-formed authorityKeyIdentifier.
    let certificates = |file: &str| {
        let signed = committed(file);
        let pe = pe::Pe::parse(&signed).unwrap();
        plain(
            &cms::SignedData::parse(pe.certificate().unwrap())
                .unwrap()
                .certs,
        )
    };
    let (email, base) = (
        certificates("good-path-rollover-email-subject.exe"),
        certificates("good-path-rollover-aki-key-repeated-first.exe"),
    );
    assert_eq!((email.len(), base.len()), (3, 3));
    let mut signer = email[0].tbs_certificate.clone();
    assert_eq!(signer.subject, email_subject());
    signer.subject = base[0].tbs_certificate.subject.clone();
    assert_eq!(signer, base[0].tbs_certificate);
    assert_eq!(
        without(&email[1], AUTHORITY_KEY_IDENTIFIER),
        without(&base[1], AUTHORITY_KEY_IDENTIFIER)
    );
    assert_eq!(
        extension_value(&email[1], AUTHORITY_KEY_IDENTIFIER),
        extension_value(
            &committed_certificate("path-root.der"),
            AUTHORITY_KEY_IDENTIFIER
        )
    );
    assert_eq!(email[2], base[2]);
    let changed = committed_certificate("path-root-email-excluded-undecodable-ski.der");
    assert_eq!(
        without(&changed, "2.5.29.14"),
        without(
            &committed_certificate("path-root-email-excluded.der"),
            "2.5.29.14"
        )
    );
    assert_eq!(extension_value(&changed, "2.5.29.14"), MALFORMED_VALUE);
    let changed = committed_certificate("path-root-email-excluded-eku-not-oids.der");
    assert_eq!(
        without(&changed, "2.5.29.37"),
        committed_certificate("path-root-email-excluded.der").tbs_certificate
    );
    assert_eq!(
        extension_value(&changed, "2.5.29.37"),
        extension_value(
            &committed_certificate("path-root-eku-not-oids.der"),
            "2.5.29.37"
        )
    );
}

/// PATH-023 and PATH-039 (PATH-T077): each rollover with a refused
/// cross-certificate is `good-path-rollover-email-subject.exe`, which CRL-008
/// and PATH-013 reject, with one extension of that certificate changed.
#[test]
fn a_refused_cross_certificate_differs_in_one_extension() {
    let certificates = |file: &str| {
        let signed = committed(file);
        let pe = pe::Pe::parse(&signed).unwrap();
        plain(
            &cms::SignedData::parse(pe.certificate().unwrap())
                .unwrap()
                .certs,
        )
    };
    let base = certificates("good-path-rollover-email-subject.exe");
    for (label, oid, critical, value) in [
        ("empty-subtrees", "2.5.29.30", true, Some(seq(&[]))),
        ("no-ski", SUBJECT_KEY_IDENTIFIER, false, None),
    ] {
        let changed = certificates(&format!("good-path-rollover-{label}-first.exe"));
        let mut cross = base[1].clone();
        extension(&mut cross, oid, critical, value);
        assert_ne!(cross.tbs_certificate, base[1].tbs_certificate, "{label}");
        assert_eq!(changed[1].tbs_certificate, cross.tbs_certificate, "{label}");
        assert_eq!((&changed[0], &changed[2]), (&base[0], &base[2]), "{label}");
        assert_eq!(changed.len(), base.len(), "{label}");
    }
}

/// PATH-039: each key-identifier case rests on one certificate of
/// `good-path-basic.exe` with one identifier removed, emptied or replaced and
/// nothing else changed but, for a self-issued signer, its subject; each
/// replaced one is, octet for octet, what the case is named for; and each
/// cross-signed or cycle certificate's authorityKeyIdentifier names the key
/// that signs it, so those cases do not fail for want of one.
#[test]
fn the_key_identifier_cases_rest_on_one_changed_extension() {
    let without = |cert: &Certificate, oid: &str| {
        let mut tbs = cert.tbs_certificate.clone();
        tbs.extensions
            .as_mut()
            .unwrap()
            .retain(|e| e.extn_id.to_string() != oid);
        tbs
    };
    let (root, issuer) = (
        committed_certificate("path-root.der"),
        committed_certificate("path-issuer.der"),
    );
    let leaf = embedded("good-path-basic.exe", &issuer);
    assert_eq!(leaf, committed_certificate("path-leaf.der"));
    for (file, oid) in [
        ("good-path-ca-no-aki.exe", AUTHORITY_KEY_IDENTIFIER),
        ("good-path-ca-no-ski.exe", SUBJECT_KEY_IDENTIFIER),
    ] {
        let ca = embedded(file, &root);
        assert_eq!(ca.tbs_certificate, without(&issuer, oid), "{file}");
    }
    let no_aki = embedded("good-path-leaf-no-aki.exe", &issuer);
    assert_eq!(
        no_aki.tbs_certificate,
        without(&leaf, AUTHORITY_KEY_IDENTIFIER)
    );
    let empty = embedded("good-path-leaf-empty-aki.exe", &issuer);
    assert_eq!(
        without(&empty, AUTHORITY_KEY_IDENTIFIER),
        without(&leaf, AUTHORITY_KEY_IDENTIFIER)
    );
    assert_eq!(
        extension_value(&empty, AUTHORITY_KEY_IDENTIFIER),
        [0x30, 0x00]
    );
    let self_issued = embedded("bad-path-leaf-self-issued-no-aki.exe", &issuer);
    let mut expected = without(&leaf, AUTHORITY_KEY_IDENTIFIER);
    expected.subject = issuer.tbs_certificate.subject.clone();
    assert_eq!(self_issued.tbs_certificate, expected);
    assert_eq!(
        self_issued.tbs_certificate.subject,
        self_issued.tbs_certificate.issuer
    );
    // What an identifier says is not judged: one changed extension each, and
    // the self-issued signers' subject.
    let elsewhere = embedded("good-path-ca-aki-other-issuer.exe", &root);
    assert_eq!(
        without(&elsewhere, AUTHORITY_KEY_IDENTIFIER),
        without(&issuer, AUTHORITY_KEY_IDENTIFIER)
    );
    // The keyIdentifier of `of`, an authorityCertIssuer and a serial number.
    let key_of = |of: &Certificate| {
        let value = authority_key_identifier(of);
        der::one(&value, 0x30).unwrap().body.to_vec()
    };
    let issued_by = |cert: &Certificate| {
        tlv(
            0xa1,
            &tlv(0xa4, &cert.tbs_certificate.issuer.to_der().unwrap()),
        )
    };
    let serial = |cert: &Certificate| tlv(0x82, cert.tbs_certificate.serial_number.as_bytes());
    let other_root = committed_certificate("path-other-root.der");
    assert_ne!(issued_by(&other_root), issued_by(&root));
    assert_ne!(serial(&root), tlv(0x82, &[99]));
    assert_eq!(
        extension_value(&elsewhere, AUTHORITY_KEY_IDENTIFIER),
        seq(&[key_of(&root), issued_by(&other_root), tlv(0x82, &[99])])
    );
    for (label, value) in [
        (
            "aki-issuer-no-serial",
            seq(&[key_of(&issuer), issued_by(&issuer)]),
        ),
        (
            "aki-serial-no-issuer",
            seq(&[key_of(&issuer), serial(&issuer)]),
        ),
        ("self-issued-aki-own-key", authority_key_identifier(&leaf)),
        (
            "self-issued-aki-own-serial",
            seq(&[issued_by(&leaf), serial(&leaf)]),
        ),
    ] {
        let signer = embedded(&format!("good-path-leaf-{label}.exe"), &issuer);
        let mut expected = without(&leaf, AUTHORITY_KEY_IDENTIFIER);
        if label.starts_with("self-issued") {
            expected.subject = issuer.tbs_certificate.subject.clone();
        }
        assert_eq!(
            without(&signer, AUTHORITY_KEY_IDENTIFIER),
            expected,
            "{label}"
        );
        assert_eq!(
            extension_value(&signer, AUTHORITY_KEY_IDENTIFIER),
            value,
            "{label}"
        );
    }
    let no_ski = embedded("good-path-leaf-self-issued-no-ski.exe", &issuer);
    let mut expected = without(&leaf, SUBJECT_KEY_IDENTIFIER);
    assert_ne!(expected, leaf.tbs_certificate);
    expected.subject = issuer.tbs_certificate.subject.clone();
    assert_eq!(no_ski.tbs_certificate, expected);
    // Nor does a file hold the unchanged certificate beside the changed one,
    // through which its path could go instead.
    let held = |file: &str| {
        let signed = committed(file);
        let pe = pe::Pe::parse(&signed).unwrap();
        let sd = cms::SignedData::parse(pe.certificate().unwrap()).unwrap();
        plain(&sd.certs)
    };
    assert_eq!(
        held("good-path-ca-aki-other-issuer.exe"),
        [leaf.clone(), elsewhere]
    );
    for label in [
        "aki-issuer-no-serial",
        "aki-serial-no-issuer",
        "self-issued-aki-own-key",
        "self-issued-aki-own-serial",
        "self-issued-no-ski",
    ] {
        let file = format!("good-path-leaf-{label}.exe");
        assert_eq!(held(&file), [embedded(&file, &issuer), issuer.clone()]);
    }
    // Cross-signed and cycle certificates: each AKI is its issuer's SKI.
    let upper = committed_certificate("path-upper.der");
    let other = committed_certificate("path-other-root.der");
    // The cycle's two CAs: "issuer" signed by upper, "upper" by issuer.
    let cycle = |subject: &Certificate, signer: &Certificate| {
        let signed = committed("bad-path-cycle.exe");
        let pe = pe::Pe::parse(&signed).unwrap();
        let sd = cms::SignedData::parse(pe.certificate().unwrap()).unwrap();
        plain(&sd.certs)
            .into_iter()
            .find(|c| {
                c.tbs_certificate.subject == subject.tbs_certificate.subject
                    && c.tbs_certificate.issuer == signer.tbs_certificate.subject
            })
            .unwrap()
    };
    for (cert, signer) in [
        (committed_certificate("path-lower.der"), &upper),
        (committed_certificate("path-cross.der"), &other),
        (cycle(&issuer, &upper), &upper),
        (cycle(&upper, &issuer), &issuer),
    ] {
        assert_eq!(
            extension_value(&cert, AUTHORITY_KEY_IDENTIFIER),
            authority_key_identifier(signer),
            "{}",
            cert.tbs_certificate.subject
        );
    }
}

/// PATH-046, PATH-047 and PATH-017: each signer is `good-path-basic.exe`'s
/// with the one change its name says.
#[test]
fn the_signer_profile_cases_rest_on_one_change() {
    let issuer = committed_certificate("path-issuer.der");
    let leaf = embedded("good-path-basic.exe", &issuer);
    // `extension` puts what it changes last, so the lists are compared sorted.
    let sorted = |cert: &Certificate| {
        let mut cert = cert.clone();
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        extensions.sort_by_key(|e| e.extn_id.clone());
        cert
    };
    let leaf = sorted(&leaf);
    let signer = |label: &str| sorted(&embedded(&format!("{label}.exe"), &issuer));
    assert_only_cert_sign_added(&leaf, &signer("good-path-leaf-cert-sign"));

    let mut expected = leaf.tbs_certificate.clone();
    expected.serial_number = SerialNumber::from(0u32);
    assert_eq!(
        signer("good-path-leaf-serial-zero").tbs_certificate,
        expected
    );

    for (label, name, has_subject) in [
        ("san-no-subject", "app.allowed.invalid", false),
        ("san-underscore", "app_1.allowed.invalid", true),
        ("san-ip-as-dns", "192.0.2.1", true),
    ] {
        let mut tbs = signer(&format!("good-path-leaf-{label}")).tbs_certificate;
        let extensions = tbs.extensions.as_mut().unwrap();
        let at = extensions
            .iter()
            .position(|e| e.extn_id.to_string() == "2.5.29.17")
            .unwrap();
        let san = extensions.remove(at);
        assert!(!san.critical, "{label}");
        assert_eq!(
            san.extn_value.as_bytes(),
            seq(&[tlv(0x82, name.as_bytes())]),
            "{label}"
        );
        assert_eq!(tbs.subject.0.is_empty(), !has_subject, "{label}");
        tbs.subject = leaf.tbs_certificate.subject.clone();
        assert_eq!(tbs, leaf.tbs_certificate, "{label}");
    }
}

/// PATH-007: each signer is `good-path-basic.exe`'s with the purposes its
/// name says, and nothing else changed.
#[test]
fn the_any_eku_signers_differ_only_by_their_purposes() {
    let issuer = committed_certificate("path-issuer.der");
    let leaf = embedded("good-path-basic.exe", &issuer);
    for (file, value) in [
        ("bad-path-leaf-any-eku.exe", purposes(&[ANY_EKU])),
        (
            "good-path-leaf-code-signing-any-eku.exe",
            purposes(&[CODE_SIGNING, ANY_EKU]),
        ),
    ] {
        let mut expected = leaf.clone();
        extension(&mut expected, "2.5.29.37", false, Some(value));
        assert_eq!(
            embedded(file, &issuer).tbs_certificate,
            expected.tbs_certificate,
            "{file}"
        );
    }
}

/// PATH-045 (PATH-T052): the unique-identifier files are
/// `good-path-basic.exe` with the fields added to its certificates and
/// nothing else changed.
#[test]
fn the_unique_identifier_cases_rest_on_the_added_fields() {
    let (root, issuer) = (
        committed_certificate("path-root.der"),
        committed_certificate("path-issuer.der"),
    );
    let leaf = committed_certificate("path-leaf.der");
    let octets = |id: &Option<::der::asn1::BitString>| {
        id.as_ref()
            .map(|bits| (bits.unused_bits(), bits.raw_bytes().to_vec()))
    };
    let (one, three_bits) = (Some((0, vec![0x01])), Some((5, vec![0xa0])));
    for (file, signer, plain, ids) in [
        (
            "good-path-unique-ids.exe",
            &root,
            &issuer,
            (one.clone(), three_bits.clone()),
        ),
        (
            "good-path-unique-ids.exe",
            &issuer,
            &leaf,
            (one, three_bits),
        ),
        (
            "bad-path-leaf-unique-id-unused-bits.exe",
            &issuer,
            &leaf,
            (Some((5, vec![0xa1])), None),
        ),
    ] {
        let mut tbs = embedded(file, signer).tbs_certificate;
        assert_eq!(
            (
                octets(&tbs.issuer_unique_id),
                octets(&tbs.subject_unique_id)
            ),
            ids,
            "{file}"
        );
        tbs.issuer_unique_id = None;
        tbs.subject_unique_id = None;
        assert_eq!(tbs, plain.tbs_certificate, "{file}");
    }
}

/// PATH-020: the files with a date before 1970 are `good-path-basic.exe` and
/// its root with those dates and nothing else changed.
#[test]
fn the_cases_before_1970_rest_on_the_dates() {
    let (root, issuer) = (
        committed_certificate("path-root.der"),
        committed_certificate("path-issuer.der"),
    );
    let leaf = committed_certificate("path-leaf.der");
    let early_root =
        crate::report::DecodedCertificate::decode(&committed("path-root-before-1970.der")).unwrap();
    assert_eq!(
        [
            crate::early_time::not_before(&early_root),
            crate::early_time::not_after(&early_root)
        ],
        [-631_152_000, -1]
    );
    for (what, early, plain) in [
        ("root", (*early_root).clone(), &root),
        ("CA", embedded("good-path-before-1970.exe", &root), &issuer),
        (
            "signer",
            embedded("good-path-before-1970.exe", &issuer),
            &leaf,
        ),
        (
            "ended signer",
            embedded("bad-path-leaf-ended-before-1970.exe", &issuer),
            &leaf,
        ),
    ] {
        let mut tbs = early.tbs_certificate;
        assert_ne!(tbs, plain.tbs_certificate, "{what}");
        tbs.validity = plain.tbs_certificate.validity;
        assert_eq!(tbs, plain.tbs_certificate, "{what}");
    }
    let ca = embedded("bad-path-leaf-ended-before-1970.exe", &root);
    assert_eq!(ca, issuer);
}

/// LIMIT-011: no CRL signer is tried where the source has the issuer's own CRL,
/// which verifies the file as it does when it is supplied; where it has none,
/// the ninth ends the run.
#[cfg(feature = "retrieval")]
#[test]
fn a_source_is_asked_before_nine_crl_signers_are_tried() {
    use crate::domain::ErrorCode;
    use crate::retrieval::{
        CrlRequest, CrlResponse, CrlSource, CrlSourceError, SourcedCrl, verify_with_crl_source,
    };
    const OWN: &str = "crl-signer-issuer-older.crl";
    struct Answers(bool, usize);
    impl CrlSource for Answers {
        fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            self.1 += 1;
            let answer = CrlResponse::new();
            Ok(if self.0 {
                answer.with_crl(SourcedCrl::new(committed(OWN)))
            } else {
                answer
            })
        }
    }
    let verify = |crls: &[&str], has_own| {
        let mut store = crate::TrustStore::default();
        store.add_roots(&committed("crl-signer-root.der")).unwrap();
        for crl in crls {
            store.add_crl(&committed(crl)).unwrap();
        }
        let mut source = Answers(has_own, 0);
        let result = verify_with_crl_source(
            &committed("limit-crl-signers-9.exe"),
            None,
            &verify::VerifyOptions::trusted(&store, NOW),
            &mut source,
        );
        (
            result.map(|_| ()).map_err(|error| error.error().code),
            source.1,
        )
    };
    let supplied = ["crl-signer-root.crl", "crl-signer-ninth.crl"];
    let refused = Err(ErrorCode::ResourceLimitExceeded);
    assert_eq!(verify(&supplied, true), (Ok(()), 1));
    assert_eq!(verify(&supplied, false), (refused, 1));
    assert_eq!(verify(&[supplied[0], supplied[1], OWN], false), (Ok(()), 0));
}

/// CRL-007: a source is asked for the issuer's own CRL before a supplied CRL
/// of another key clears a certificate, which it does when the source has
/// none or stops.
#[cfg(feature = "retrieval")]
#[test]
fn a_source_is_asked_for_the_issuers_own_crl_before_another_keys_clears() {
    use crate::domain::ErrorCode;
    use crate::retrieval::{
        CrlRequest, CrlResponse, CrlSource, CrlSourceError, CrlSourceErrorKind, SourcedCrl,
        verify_with_crl_source,
    };
    /// Answers each request alike, and counts the requests.
    struct Answers(Result<Option<&'static str>, CrlSourceErrorKind>, usize);
    impl CrlSource for Answers {
        fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            self.1 += 1;
            match self.0 {
                Ok(crl) => Ok(crl.into_iter().fold(CrlResponse::new(), |answer, crl| {
                    answer.with_crl(SourcedCrl::new(committed(crl)))
                })),
                Err(kind) => Err(CrlSourceError::new(kind, "no answer")),
            }
        }
    }
    let verify = |crls: &[&str], answer| {
        let mut store = crate::TrustStore::default();
        store.add_roots(&committed("crl-signer-root.der")).unwrap();
        for crl in crls {
            store.add_crl(&committed(crl)).unwrap();
        }
        let mut source = Answers(answer, 0);
        let result = verify_with_crl_source(
            &committed("good-crl-signers.exe"),
            None,
            &verify::VerifyOptions::trusted(&store, NOW),
            &mut source,
        );
        (
            result.map(|_| ()).map_err(|error| error.error().code),
            source.1,
        )
    };
    let supplied = ["crl-signer-root.crl", "crl-signer-separate.crl"];
    let lists = "crl-signer-issuer-older-lists-signer.crl";
    assert_eq!(
        verify(&supplied, Ok(Some(lists))),
        (Err(ErrorCode::CertificateRevoked), 1)
    );
    for answer in [
        Ok(Some("crl-signer-issuer-older.crl")),
        // A CRL already held, none, and no answer.
        Ok(Some(supplied[1])),
        Ok(None),
        Err(CrlSourceErrorKind::Failed),
        Err(CrlSourceErrorKind::Abort),
    ] {
        assert_eq!(verify(&supplied, answer), (Ok(()), 1), "{answer:?}");
    }
    // Beside a usable CRL of the issuer's own nothing is asked.
    let own = [supplied[0], supplied[1], "crl-signer-issuer-older.crl"];
    assert_eq!(verify(&own, Ok(Some(lists))), (Ok(()), 0));
    // Nor where a newer one of another key revokes beside it.
    let revoked = Err(ErrorCode::CertificateRevoked);
    let newer = "crl-signer-separate-lists-signer.crl";
    let beside = [supplied[0], newer, "crl-signer-issuer-older.crl"];
    assert_eq!(verify(&beside, Ok(None)), (revoked, 0));
    // Where another key's CRL revokes it is asked too, as without that CRL.
    assert_eq!(verify(&[supplied[0], newer], Ok(None)), (revoked, 1));
}
