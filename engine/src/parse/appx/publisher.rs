//! The manifest Publisher, read by Windows' grammar.
//!
//! Microsoft's manifest schemas restrict the Identity element's Publisher to
//! one pattern (docs/appx.md, "XML, identity, and catalogs"): 1 to 8192
//! characters of `KEY=VALUE` RDNs separated by a comma and a space, each value
//! either unquoted, without `,+="<>#;`, or `"`-quoted, with `""` for a quote
//! inside it and no line break, and each key an attribute keyword of the schema or
//! `OID.<dotted OID>`. The keywords are `CN`, `L`, `O`, `OU`, `E`, `C`, `S`,
//! `STREET`, `T`, `G`, `I`, `SN`, `DC` and `SERIALNUMBER` in the Windows 8
//! package schema, and those plus `Description`, `PostalCode`, `POBox`,
//! `Phone`, `X21Address` and `dnQualifier` in the bundle schema, which Windows
//! 10 package and bundle manifests read. This module reads that grammar and
//! no other: no RFC 4514 escapes, `#` hex values, multi-valued RDNs or keys
//! outside the keywords (APPX-T006). Beyond the pattern it refuses a
//! backslash anywhere (the owner's answer rejects backslash escapes), an
//! empty value (APPX-T005), an unquoted value that Windows would have quoted
//! (white space at an edge, or a newline), a quoted value that Windows would
//! not have quoted (`CN="a"`), so each name has one spelling, and `OID.` for
//! an OID a keyword names (docs/appx.md lists which of these the owner
//! decided).
use anyhow::{Result, anyhow, bail};
use der::asn1::{Any, ObjectIdentifier, SetOfVec, Utf8StringRef};
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::name::{Name, RdnSequence, RelativeDistinguishedName};

/// Which schema's Publisher keywords a manifest uses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Keywords {
    /// A Windows 8 (`http://schemas.microsoft.com/appx/2010/manifest`)
    /// package manifest: the Windows 8 package schema's list.
    Windows8,
    /// A Windows 10 package or a bundle manifest: the bundle schema's longer
    /// list. Microsoft documents no pattern for Windows 10; the owner's answer
    /// reads `PostalCode`, a bundle-only keyword, in a Windows 10 package
    /// (docs/appx.md).
    Extended,
    /// Any schema's spelling: the bundle schema's keywords, and `OID.` for
    /// any OID. For a Publisher its manifest's schema already admitted when
    /// the package was parsed; every schema maps a key it admits to the same
    /// OID, so this only maps and never admits what parsing refused.
    Admitted,
}

/// Each Publisher keyword and the OID of the attribute it names: the keys and
/// OIDs of CertStrToName's table where it lists the keyword, and the X.520
/// attribute type of the same name (RFC 4519) for the others. The first
/// [`WINDOWS8`] are the Windows 8 package schema's.
const KEYWORDS: &[(&str, &str)] = &[
    ("CN", "2.5.4.3"),
    ("L", "2.5.4.7"),
    ("O", "2.5.4.10"),
    ("OU", "2.5.4.11"),
    ("E", "1.2.840.113549.1.9.1"),
    ("C", "2.5.4.6"),
    ("S", "2.5.4.8"),
    ("STREET", "2.5.4.9"),
    ("T", "2.5.4.12"),
    ("G", "2.5.4.42"),
    ("I", "2.5.4.43"),
    ("SN", "2.5.4.4"),
    ("DC", "0.9.2342.19200300.100.1.25"),
    ("SERIALNUMBER", "2.5.4.5"),
    ("Description", "2.5.4.13"),
    ("PostalCode", "2.5.4.17"),
    ("POBox", "2.5.4.18"),
    ("Phone", "2.5.4.20"),
    ("X21Address", "2.5.4.24"),
    ("dnQualifier", "2.5.4.46"),
];
const WINDOWS8: usize = 14;

/// The most characters the schemas' pattern gives a Publisher.
const MAX_CHARS: usize = 8192;

impl Keywords {
    fn list(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Windows8 => &KEYWORDS[..WINDOWS8],
            Self::Extended | Self::Admitted => KEYWORDS,
        }
    }
    /// The OID a Publisher key names under these keywords: an exact,
    /// case-sensitive keyword, or `OID.` followed by a dotted OID in its
    /// canonical spelling that no keyword names (Windows requires the
    /// keyword where one exists).
    fn oid(self, key: &str) -> Result<ObjectIdentifier> {
        let list = self.list();
        if let Some((_, oid)) = list.iter().find(|(keyword, _)| *keyword == key) {
            return Ok(ObjectIdentifier::new(oid)?);
        }
        if self == Self::Windows8 && KEYWORDS[WINDOWS8..].iter().any(|(k, _)| *k == key) {
            bail!("Publisher keyword outside the Windows 8 package schema");
        }
        let Some(dotted) = key.strip_prefix("OID.") else {
            bail!("Publisher key outside the schema's keywords");
        };
        let oid = dotted_oid(dotted).ok_or_else(|| anyhow!("malformed OID in a Publisher key"))?;
        if self != Self::Admitted && list.iter().any(|(_, named)| *named == dotted) {
            bail!("Publisher OID that has a keyword");
        }
        Ok(oid)
    }
}

/// The largest arc after the first two: `const-oid` reads an arc back from
/// at most four base-128 bytes.
const MAX_ARC: u32 = (1 << 28) - 1;

/// The OID a dotted string names: three or more arcs (`const-oid` holds no
/// shorter OID), each spelled
/// `0|[1-9][0-9]*` as the pattern spells it, the first at most 2 and the
/// second at most 39 (one root byte, as `const-oid` takes them), every other
/// at most [`MAX_ARC`], and an encoding of at most
/// [`ObjectIdentifier::MAX_SIZE`] bytes. rssig encodes it itself and has
/// `const-oid` decode it: `const-oid`'s own string parser overflows on an arc
/// past 32 bits, encodes arcs it cannot read back (and then panics printing
/// them), and encodes an arc of 128 as 0.
fn dotted_oid(dotted: &str) -> Option<ObjectIdentifier> {
    let mut arcs = Vec::new();
    for arc in dotted.split('.') {
        let canonical = !arc.is_empty()
            && arc.bytes().all(|b| b.is_ascii_digit())
            && (arc == "0" || !arc.starts_with('0'));
        arcs.push(arc.parse::<u32>().ok().filter(|_| canonical)?);
    }
    let [first, second, rest @ ..] = arcs.as_slice() else {
        return None;
    };
    if rest.is_empty() {
        return None;
    }
    if *first > 2 || *second > 39 || rest.iter().any(|arc| *arc > MAX_ARC) {
        return None;
    }
    let mut encoded = vec![u8::try_from(first * 40 + second).ok()?];
    for arc in rest {
        let groups = (0..4).rev().map(|i| (arc >> (7 * i)) & 0x7f);
        let significant: Vec<_> = groups
            .skip_while(|group| *group == 0)
            .map(|group| group as u8)
            .collect();
        match significant.split_last() {
            None => encoded.push(0),
            Some((last, leading)) => {
                encoded.extend(leading.iter().map(|group| group | 0x80));
                encoded.push(*last);
            }
        }
    }
    if encoded.len() > ObjectIdentifier::MAX_SIZE {
        return None;
    }
    // `from_bytes` takes three bytes or more; a shorter OID has no arc past
    // 127, which `const-oid`'s parser encodes as rssig does.
    let oid = if encoded.len() >= 3 {
        ObjectIdentifier::from_bytes(&encoded).ok()?
    } else {
        ObjectIdentifier::new(dotted).ok()?
    };
    (oid.as_bytes() == encoded.as_slice() && oid.to_string() == dotted).then_some(oid)
}

/// Whether Windows writes `value` quoted: when it has white space at either
/// end (Unicode's; Microsoft does not say which) or one of `,+="<>#;` or a
/// newline ("Identity (Windows 8 package schema)", docs/appx.md).
fn windows_quotes(value: &str) -> bool {
    value.starts_with(char::is_whitespace)
        || value.ends_with(char::is_whitespace)
        || value.contains([',', '+', '=', '"', '<', '>', '#', ';', '\n'])
}

/// Reads the Publisher value at the start of `s`, the text after its key's
/// `=`, and returns it with the text after it. A quoted value ends at a `"`
/// that is not doubled, an unquoted one at the next comma.
fn value(s: &str) -> Result<(String, &str)> {
    let (value, rest) = if let Some(quoted) = s.strip_prefix('"') {
        let mut value = String::new();
        let mut chars = quoted.char_indices();
        let rest = loop {
            match chars.next() {
                None => bail!("unterminated quoted Publisher value"),
                Some((_, '\\')) => bail!("backslash in a Publisher value"),
                // The pattern's `".*"`: an XML Schema `.` is no line break.
                Some((_, '\n' | '\r')) => bail!("line break in a quoted Publisher value"),
                Some((i, '"')) if quoted[i + 1..].starts_with('"') => {
                    value.push('"');
                    chars.next();
                }
                Some((i, '"')) => break &quoted[i + 1..],
                Some((_, c)) => value.push(c),
            }
        };
        // Windows quotes a value only when it must, and the Publisher must
        // match its spelling exactly, so `CN="a"` is not Windows' `CN=a`.
        if !value.is_empty() && !windows_quotes(&value) {
            bail!("quoted Publisher value Windows would not quote");
        }
        (value, rest)
    } else {
        let (value, rest) = s.split_at(s.find(',').unwrap_or(s.len()));
        if value.starts_with('#') {
            bail!("`#` at the start of an unquoted Publisher value");
        }
        if value.contains('\\') {
            bail!("backslash in a Publisher value");
        }
        // A `+` before another `KEY=` joins a second attribute to the RDN;
        // any other `+` is a character Windows quotes (`CN="C++ Inc."`).
        if value
            .split_once('+')
            .is_some_and(|(_, after)| after.contains('='))
        {
            bail!("multi-valued Publisher RDN");
        }
        if value.contains(['+', '=', '"', '<', '>', '#', ';', '\n']) {
            bail!("character Windows quotes in an unquoted Publisher value");
        }
        // Microsoft does not define the white space it quotes; Unicode's
        // (`char::is_whitespace`) is the widest reading, so a value that
        // starts or ends with any of it is refused (APPX `publisher` rule).
        if value.starts_with(char::is_whitespace) || value.ends_with(char::is_whitespace) {
            bail!("white space at the edge of an unquoted Publisher value");
        }
        (value.to_owned(), rest)
    };
    if value.is_empty() {
        bail!("empty Publisher value");
    }
    Ok((value, rest))
}

/// Reads a manifest Publisher as a name, by the grammar of the module
/// documentation under the schema's `keywords`. The string lists the RDNs
/// last first, as Windows writes them, so the name holds them in reverse.
/// Each value is a UTF8String; the comparison with the signer normalizes
/// string types.
pub(crate) fn publisher_name(publisher: &str, keywords: Keywords) -> Result<Name> {
    if publisher.chars().count() > MAX_CHARS {
        bail!("Publisher longer than {MAX_CHARS} characters");
    }
    let mut rdns = Vec::new();
    let mut rest = publisher;
    loop {
        let (key, after) = rest
            .split_once('=')
            .ok_or_else(|| anyhow!("Publisher RDN without `=`"))?;
        let oid = keywords.oid(key)?;
        let (value, after) = value(after)?;
        let value = Any::encode_from(&Utf8StringRef::new(&value)?)?;
        let attribute = AttributeTypeAndValue { oid, value };
        rdns.push(RelativeDistinguishedName(SetOfVec::try_from(vec![
            attribute,
        ])?));
        if after.is_empty() {
            break;
        }
        rest = after
            .strip_prefix(", ")
            .ok_or_else(|| anyhow!("Publisher RDNs not separated by a comma and a space"))?;
    }
    rdns.reverse();
    Ok(RdnSequence(rdns))
}

/// What any string read as a Publisher must keep, for the fuzz target and
/// the tests: whatever a schema reads, [`Keywords::Admitted`] reads to the
/// same name, so the comparison sees what parsing saw, and nothing read holds
/// a backslash or passes the length limit, and each OID prints and each value
/// decodes, as the comparison needs. Panics otherwise.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn check_publisher(publisher: &str) {
    let admitted = publisher_name(publisher, Keywords::Admitted).ok();
    for keywords in [Keywords::Windows8, Keywords::Extended] {
        if let Ok(name) = publisher_name(publisher, keywords) {
            assert_eq!(Some(&name), admitted.as_ref(), "{publisher:?} {keywords:?}");
        }
    }
    if let Some(name) = admitted {
        assert!(!publisher.contains('\\'), "{publisher:?}");
        assert!(publisher.chars().count() <= MAX_CHARS);
        // The comparison prints each OID and decodes each value.
        for attribute in name.0.iter().flat_map(|rdn| rdn.0.iter()) {
            let _ = attribute.oid.to_string();
            attribute.value.decode_as::<String>().unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Keywords::{Admitted, Extended, Windows8};
    use core::str::FromStr;

    fn oids(publisher: &str, keywords: Keywords) -> Vec<Vec<String>> {
        publisher_name(publisher, keywords)
            .unwrap()
            .0
            .iter()
            .map(|rdn| rdn.0.iter().map(|a| a.oid.to_string()).collect())
            .collect()
    }

    /// Each RDN's value, in name (DER) order.
    fn values(publisher: &str) -> Vec<String> {
        publisher_name(publisher, Extended)
            .unwrap()
            .0
            .iter()
            .map(|rdn| rdn.0.get(0).unwrap().value.decode_as::<String>().unwrap())
            .collect()
    }

    /// The Publisher Windows writes for `name`, as the Windows 8 package
    /// schema's Identity page describes it: the RDNs last first, joined by a
    /// comma and a space, the keyword where `keywords` has one, and a value
    /// quoted, with `""` for a quote, when it has white space at an edge or
    /// one of `,+="<>#;` or a newline.
    fn windows(name: &Name, keywords: Keywords) -> String {
        name.0
            .iter()
            .rev()
            .map(|rdn| {
                let attribute = rdn.0.get(0).unwrap();
                let dotted = attribute.oid.to_string();
                let key = keywords
                    .list()
                    .iter()
                    .find(|(_, oid)| *oid == dotted)
                    .map_or(format!("OID.{dotted}"), |(k, _)| (*k).to_owned());
                let v = attribute.value.decode_as::<String>().unwrap();
                let quote = v.starts_with(char::is_whitespace)
                    || v.ends_with(char::is_whitespace)
                    || v.contains([',', '+', '=', '"', '<', '>', '#', ';', '\n']);
                if quote {
                    format!("{key}=\"{}\"", v.replace('"', "\"\""))
                } else {
                    format!("{key}={v}")
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    #[test]
    fn every_windows_keyword_maps_to_its_oid() {
        for (keyword, oid) in KEYWORDS {
            let publisher = format!("{keyword}=v");
            assert_eq!(oids(&publisher, Extended), [[oid.to_string()]], "{keyword}");
        }
        for (keyword, oid) in &KEYWORDS[..WINDOWS8] {
            let publisher = format!("{keyword}=v");
            assert_eq!(oids(&publisher, Windows8), [[oid.to_string()]], "{keyword}");
        }
        assert_eq!(oids("OID.2.5.4.97=v", Windows8), [["2.5.4.97"]]);
        assert_eq!(oids("OID.2.5.4.97=v", Extended), [["2.5.4.97"]]);
        // The largest arc `const-oid` reads back.
        assert_eq!(oids("OID.2.25.268435455=v", Extended), [["2.25.268435455"]]);
        // Windows 8 has no Phone keyword, so its OID may be spelled with `OID.`.
        assert_eq!(oids("OID.2.5.4.20=a", Windows8), [["2.5.4.20"]]);
    }

    /// Whatever a schema admits, `Admitted` reads to the same name, so the
    /// comparison after parsing sees what parsing saw.
    #[test]
    fn admitted_reads_every_schemas_spelling_alike() {
        for (publisher, keywords) in [
            ("OID.2.5.4.20=a, T=b", Windows8),
            ("Phone=a, T=b", Extended),
            ("OID.2.5.4.97=a, S=b", Windows8),
            ("OID.2.5.4.97=a, S=b", Extended),
        ] {
            assert_eq!(
                publisher_name(publisher, Admitted).unwrap(),
                publisher_name(publisher, keywords).unwrap(),
                "{publisher}"
            );
        }
        assert_eq!(oids("OID.2.5.4.20=a", Admitted), oids("Phone=a", Admitted));
        assert!(publisher_name("T=#0c0161", Admitted).is_err());
    }

    /// The Windows 8 list is the schema's, in order, and stops before the
    /// bundle schema's additions.
    #[test]
    fn windows8_list_is_the_package_schemas() {
        let names: Vec<_> = Windows8.list().iter().map(|(k, _)| *k).collect();
        assert_eq!(
            names.join("|"),
            "CN|L|O|OU|E|C|S|STREET|T|G|I|SN|DC|SERIALNUMBER"
        );
    }

    /// A keyword `x509-cert`'s RFC 4514 reader also knows by name maps to the
    /// OID it gives that name.
    #[test]
    fn known_keywords_keep_their_oid() {
        let mut known = Vec::new();
        for (keyword, oid) in KEYWORDS {
            if let Ok(before) = Name::from_str(&format!("{keyword}=v")) {
                assert_eq!(
                    before.0[0].0.get(0).unwrap().oid.to_string(),
                    *oid,
                    "{keyword}"
                );
                known.push(*keyword);
            }
        }
        // The names x509-cert knows today, so the check above compares some.
        assert_eq!(
            known.join("|"),
            "CN|L|O|OU|C|STREET|SN|DC|SERIALNUMBER|Description|PostalCode|dnQualifier"
        );
    }

    /// RDNs separated by a comma and a space read last first, and quoted
    /// values read with `""` as a quote and anything else but a backslash as
    /// itself, as in Microsoft's own examples.
    #[test]
    fn windows_form_reads() {
        assert_eq!(
            oids("CN=JohnSmith, O=Contoso", Extended),
            [["2.5.4.10"], ["2.5.4.3"]]
        );
        assert_eq!(values("CN=JohnSmith, O=Contoso"), ["Contoso", "JohnSmith"]);
        assert_eq!(
            values(r#"CN=" JohnSmith", O="C++ Inc.""#),
            ["C++ Inc.", " JohnSmith"]
        );
        assert_eq!(
            values(r#"CN="William ""Bill"" Smith""#),
            [r#"William "Bill" Smith"#]
        );
        assert_eq!(
            values(r#"O="Contoso, Inc.", CN=a b"#),
            ["a b", "Contoso, Inc."]
        );
        assert_eq!(values(r#"CN="a=<>#;+,b""#), ["a=<>#;+,b"]);
        assert_eq!(values(r#"CN="""""#), [r#"""#]);
        assert_eq!(values(r#"CN=" ", O="a ""b"", c""#), [r#"a "b", c"#, " "]);
        assert_eq!(values("CN=a'b\u{e9}"), ["a'b\u{e9}"]);
        // A CR inside a value Windows does not quote reads unquoted.
        assert_eq!(values("CN=a\rb"), ["a\rb"]);
        // Unicode white space at an edge is quoted, as other white space is.
        assert_eq!(values("CN=\"a\u{a0}\""), ["a\u{a0}"]);
        assert_eq!(values("CN=\"\u{3000}a\""), ["\u{3000}a"]);
    }

    /// No `OID.` key panics, whatever its arcs: `const-oid` overflows on an
    /// arc past 32 bits and cannot print one from 2^28 up, so each is
    /// refused before it is used, and whatever reads prints as written.
    #[test]
    fn oid_keys_never_panic() {
        let arcs = [
            "0",
            "1",
            "2",
            "3",
            "39",
            "40",
            "127",
            "128",
            "268435455",
            "268435456",
            "2147483648",
            "4294967295",
            "4294967296",
            "99999999999999999999",
        ];
        for first in arcs {
            for second in arcs {
                for third in ["", ".0", ".4294967295", ".268435455"] {
                    let dotted = format!("{first}.{second}{third}");
                    for keywords in [Windows8, Extended, Admitted] {
                        if let Ok(name) = publisher_name(&format!("OID.{dotted}=v"), keywords) {
                            assert_eq!(name.0[0].0.get(0).unwrap().oid.to_string(), dotted);
                        }
                    }
                }
            }
        }
    }

    /// `OID.` keys read to the OID they spell, encoded as X.690 encodes it,
    /// short ones and arcs `const-oid`'s parser mis-encodes (128) included,
    /// up to its limits: three arcs or more, the root arcs, arcs below 2^28
    /// and 39 bytes.
    #[test]
    fn oid_keys_read_as_spelled() {
        let bytes = |dotted: &str| {
            publisher_name(&format!("OID.{dotted}=v"), Extended)
                .map(|name| name.0[0].0.get(0).unwrap().oid.as_bytes().to_vec())
                .map_err(|e| e.to_string())
        };
        for (dotted, der) in [
            ("1.2.3", &[0x2a, 0x03][..]),
            ("2.5.29", &[0x55, 0x1d]),
            ("2.5.4.128", &[0x55, 0x04, 0x81, 0x00]),
            ("1.2.840.113549", &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d]),
            ("1.3.6.1.4.1.16384", &[0x2b, 6, 1, 4, 1, 0x81, 0x80, 0x00]),
            ("0.39.0", &[0x27, 0x00]),
            ("2.39.268435455", &[0x77, 0xff, 0xff, 0xff, 0x7f]),
        ] {
            assert_eq!(bytes(dotted), Ok(der.to_vec()), "{dotted}");
        }
        let long = |n: usize| format!("1.2{}", ".1".repeat(n));
        assert_eq!(bytes(&long(38)).unwrap().len(), 39);
        for dotted in [
            "2.5".to_owned(),
            "3.1.1".into(),
            "1.40.1".into(),
            "2.40.1".into(),
            "2.25.268435456".into(),
            "2.25.4026531840".into(),
            long(39),
        ] {
            assert_eq!(
                bytes(&dotted),
                Err("malformed OID in a Publisher key".into()),
                "{dotted}"
            );
        }
    }

    /// The pattern gives a Publisher 1 to 8192 characters, counted as
    /// characters, not bytes.
    #[test]
    fn length_is_bounded() {
        let at = |n: usize| format!("CN={}", "\u{e9}".repeat(n - 3));
        assert!(publisher_name(&at(MAX_CHARS), Extended).is_ok());
        let error = publisher_name(&at(MAX_CHARS + 1), Extended).unwrap_err();
        assert_eq!(error.to_string(), "Publisher longer than 8192 characters");
    }

    /// Each form Windows' grammar does not have fails, with its reason.
    #[test]
    fn other_forms_fail() {
        for (publisher, keywords, reason) in [
            ("", Extended, "Publisher RDN without `=`"),
            ("CN", Extended, "Publisher RDN without `=`"),
            ("CN=a, ", Extended, "Publisher RDN without `=`"),
            (
                "CN=a,O=b",
                Extended,
                "Publisher RDNs not separated by a comma and a space",
            ),
            (
                "CN=a,",
                Extended,
                "Publisher RDNs not separated by a comma and a space",
            ),
            (
                "CN=a;O=b",
                Extended,
                "character Windows quotes in an unquoted Publisher value",
            ),
            (
                r#"CN="a,"b"#,
                Extended,
                "Publisher RDNs not separated by a comma and a space",
            ),
            (
                r#"CN="a,",O=b"#,
                Extended,
                "Publisher RDNs not separated by a comma and a space",
            ),
            (
                r#"CN="a""#,
                Extended,
                "quoted Publisher value Windows would not quote",
            ),
            (
                r#"CN="a b", O=c"#,
                Extended,
                "quoted Publisher value Windows would not quote",
            ),
            (
                "CN=\"a'b\u{e9}\"",
                Extended,
                "quoted Publisher value Windows would not quote",
            ),
            (
                "CN=a,  O=b",
                Extended,
                "Publisher key outside the schema's keywords",
            ),
            ("CN=a+O=b", Extended, "multi-valued Publisher RDN"),
            (
                "CN=C++ Inc.",
                Extended,
                "character Windows quotes in an unquoted Publisher value",
            ),
            (
                "CN=a+",
                Extended,
                "character Windows quotes in an unquoted Publisher value",
            ),
            ("CN=a + O=b", Extended, "multi-valued Publisher RDN"),
            ("CN=a\\,b", Extended, "backslash in a Publisher value"),
            ("CN=a\\2cb", Extended, "backslash in a Publisher value"),
            ("CN=a\\", Extended, "backslash in a Publisher value"),
            (r#"CN="a\b""#, Extended, "backslash in a Publisher value"),
            (
                "CN=\"a\nb\"",
                Extended,
                "line break in a quoted Publisher value",
            ),
            (
                "CN=\"a\rb\"",
                Extended,
                "line break in a quoted Publisher value",
            ),
            (
                "CN=\"\n\"",
                Extended,
                "line break in a quoted Publisher value",
            ),
            // A CR Windows would quote has no spelling: quoted, it is a line
            // break; unquoted, white space at an edge.
            (
                "CN=\"a\r\"",
                Extended,
                "line break in a quoted Publisher value",
            ),
            (
                "CN=a\r",
                Extended,
                "white space at the edge of an unquoted Publisher value",
            ),
            (r#"CN="a\""#, Extended, "backslash in a Publisher value"),
            (
                "CN=#0c0161",
                Extended,
                "`#` at the start of an unquoted Publisher value",
            ),
            (
                "T=#0c0161",
                Windows8,
                "`#` at the start of an unquoted Publisher value",
            ),
            (
                "cn=#0c0161",
                Extended,
                "Publisher key outside the schema's keywords",
            ),
            (
                "CN=a#b",
                Extended,
                "character Windows quotes in an unquoted Publisher value",
            ),
            (
                "CN=a=b",
                Extended,
                "character Windows quotes in an unquoted Publisher value",
            ),
            (
                "CN=a<b",
                Extended,
                "character Windows quotes in an unquoted Publisher value",
            ),
            (
                "CN=a>b",
                Extended,
                "character Windows quotes in an unquoted Publisher value",
            ),
            (
                "CN=a\"b",
                Extended,
                "character Windows quotes in an unquoted Publisher value",
            ),
            (
                "CN=a\nb",
                Extended,
                "character Windows quotes in an unquoted Publisher value",
            ),
            (
                "CN=a\u{a0}",
                Extended,
                "white space at the edge of an unquoted Publisher value",
            ),
            (
                "CN=\u{3000}a",
                Extended,
                "white space at the edge of an unquoted Publisher value",
            ),
            (
                "CN= a",
                Extended,
                "white space at the edge of an unquoted Publisher value",
            ),
            (
                "CN=a , O=b",
                Extended,
                "white space at the edge of an unquoted Publisher value",
            ),
            ("CN=", Extended, "empty Publisher value"),
            ("CN=", Windows8, "empty Publisher value"),
            (r#"CN="""#, Extended, "empty Publisher value"),
            ("CN=a, OID.2.5.4.97=", Windows8, "empty Publisher value"),
            (r#"CN="a"#, Extended, "unterminated quoted Publisher value"),
            (
                r#"CN="a"""#,
                Extended,
                "unterminated quoted Publisher value",
            ),
            (
                "cn=a",
                Extended,
                "Publisher key outside the schema's keywords",
            ),
            (
                "st=a",
                Extended,
                "Publisher key outside the schema's keywords",
            ),
            (
                "ST=a",
                Extended,
                "Publisher key outside the schema's keywords",
            ),
            (
                "title=a",
                Extended,
                "Publisher key outside the schema's keywords",
            ),
            (
                "postalcode=a",
                Extended,
                "Publisher key outside the schema's keywords",
            ),
            (
                "Email=a",
                Extended,
                "Publisher key outside the schema's keywords",
            ),
            (
                "2.5.4.3=a",
                Extended,
                "Publisher key outside the schema's keywords",
            ),
            (
                " CN=a",
                Extended,
                "Publisher key outside the schema's keywords",
            ),
            (
                "CN =a",
                Extended,
                "Publisher key outside the schema's keywords",
            ),
            (
                "X=a",
                Extended,
                "Publisher key outside the schema's keywords",
            ),
            (
                "OID.2.5.4.3=a",
                Windows8,
                "Publisher OID that has a keyword",
            ),
            (
                "OID.2.5.4.12=a",
                Windows8,
                "Publisher OID that has a keyword",
            ),
            (
                "OID.2.5.4.20=a",
                Extended,
                "Publisher OID that has a keyword",
            ),
            ("OID.cn=a", Extended, "malformed OID in a Publisher key"),
            ("OID.2.05.4=a", Extended, "malformed OID in a Publisher key"),
            ("OID.2=a", Extended, "malformed OID in a Publisher key"),
            ("OID.=a", Extended, "malformed OID in a Publisher key"),
            // The pattern admits any arc; the OID type takes 32-bit arcs, and
            // its parser would overflow on a longer one.
            (
                "OID.2.25.329800735698586629295641978511506172918=a",
                Extended,
                "malformed OID in a Publisher key",
            ),
            (
                "OID.2.5.4294967296=a",
                Extended,
                "malformed OID in a Publisher key",
            ),
            (
                "OID.2.5.99999999999=a",
                Windows8,
                "malformed OID in a Publisher key",
            ),
            (
                "OID.2.5.4.97.=a",
                Extended,
                "malformed OID in a Publisher key",
            ),
            ("OID..2.5=a", Extended, "malformed OID in a Publisher key"),
            ("OID.2.+5=a", Extended, "malformed OID in a Publisher key"),
        ]
        .map(|(publisher, keywords, reason)| (publisher.to_owned(), keywords, reason))
        .into_iter()
        .chain(
            [
                "POBox",
                "Phone",
                "X21Address",
                "PostalCode",
                "Description",
                "dnQualifier",
            ]
            .map(|k| {
                let reason = "Publisher keyword outside the Windows 8 package schema";
                (format!("{k}=a"), Windows8, reason)
            }),
        ) {
            let error = publisher_name(&publisher, keywords).unwrap_err();
            assert_eq!(error.to_string(), reason, "{publisher:?}");
        }
    }

    /// Every string over the pieces, up to `len` pieces.
    fn strings(pieces: &[&str], len: usize) -> Vec<String> {
        let mut all = vec![String::new()];
        let mut last = all.clone();
        for _ in 0..len {
            last = last
                .iter()
                .flat_map(|s| pieces.iter().map(move |p| format!("{s}{p}")))
                .collect();
            all.extend(last.iter().cloned());
        }
        all
    }

    /// Every string over keys, separators, quotes, escapes and the characters
    /// Windows quotes: none panics, and whatever reads is exactly the
    /// Publisher Windows writes for the name it reads to, so each name has
    /// one spelling.
    #[test]
    fn exhaustive_reads_only_what_windows_writes() {
        let pieces = [
            "CN=",
            "T=",
            "Phone=",
            "cn=",
            "OID.2.5.4.3=",
            "=",
            ",",
            ", ",
            " ",
            "+",
            "\"",
            "\\",
            "#",
            "a",
        ];
        let (mut several, mut quoted) = (0, 0);
        for s in strings(&pieces, 5) {
            for keywords in [Windows8, Extended, Admitted] {
                let Ok(name) = publisher_name(&s, keywords) else {
                    continue;
                };
                several += usize::from(name.0.len() > 1);
                quoted += usize::from(s.contains('"'));
                let written = windows(&name, keywords);
                assert_eq!(
                    publisher_name(&written, keywords).unwrap(),
                    name,
                    "{s:?} {keywords:?}"
                );
                if keywords != Admitted {
                    assert_eq!(written, s, "{keywords:?}");
                }
            }
        }
        // The pieces reach Publishers of several RDNs and quoted values.
        assert!(several > 0 && quoted > 0, "{several} {quoted}");
    }

    /// Whatever either schema admits, `Admitted` reads to the same name, and
    /// no string panics: the comparison sees what parsing saw.
    #[test]
    fn exhaustive_admitted_agrees_with_each_schema() {
        let pieces = [
            "T",
            "PostalCode",
            "Phone",
            "OID.",
            "2.5.4.20",
            "2.5.4.3",
            "=",
            ", ",
            "\"",
            "a",
        ];
        for s in strings(&pieces, 5) {
            check_publisher(&s);
        }
    }
}
