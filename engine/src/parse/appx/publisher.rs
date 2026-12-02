//! The manifest Publisher's attribute keywords.
//!
//! Microsoft's manifest schemas restrict the Identity element's Publisher to a
//! pattern of attribute keywords: `CN`, `L`, `O`, `OU`, `E`, `C`, `S`,
//! `STREET`, `T`, `G`, `I`, `SN`, `DC`, `SERIALNUMBER` and `OID.<dotted OID>`
//! in the Windows 8 package schema, and those plus `Description`,
//! `PostalCode`, `POBox`, `Phone`, `X21Address` and `dnQualifier` in the
//! bundle schema, which Windows 10 package and bundle manifests read
//! (docs/appx.md, "XML, identity, and catalogs"). The RFC 4514 reader of
//! `x509-cert` knows some of them only under other names, so each keyword of
//! the manifest's schema is rewritten to its dotted OID before the
//! string reaches that reader. Nothing else about the string changes:
//! separators, escapes and every key that is not a keyword are read as before,
//! except that a Windows 8 manifest refuses the bundle schema's six keywords
//! even where that reader knows the name, a keyword's value may be neither
//! empty nor `#` hex, and no value under any key may end inside an escape.
use anyhow::{Result, bail};
use core::str::FromStr;
use der::asn1::ObjectIdentifier;
use std::borrow::Cow;
use x509_cert::name::Name;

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
    /// keyword where one exists). `None` leaves the key to the RFC 4514
    /// reader.
    fn oid(self, key: &str) -> Option<Cow<'static, str>> {
        let list = self.list();
        if let Some((_, oid)) = list.iter().find(|(keyword, _)| *keyword == key) {
            return Some(Cow::Borrowed(oid));
        }
        let dotted = key.strip_prefix("OID.")?;
        let oid = ObjectIdentifier::new(dotted).ok()?;
        let named = self != Self::Admitted && list.iter().any(|(_, named)| *named == dotted);
        (oid.to_string() == dotted && !named).then(|| Cow::Owned(dotted.to_owned()))
    }
}

/// Whether a value ends inside an escape (`\` alone, or `\` and one hex
/// digit), by the escape rules `x509-cert`'s RFC 4514 reader unescapes with.
/// That reader drops an unfinished escape, so `CN=a\` would read as `CN=a`.
/// An escape that reader refuses outright is left for it to refuse.
fn unfinished_escape(value: &str) -> bool {
    #[derive(PartialEq)]
    enum State {
        None,
        Some,
        Hex,
    }
    let mut state = State::None;
    for c in value.bytes() {
        state = match (state, c) {
            (State::Hex, c) if c.is_ascii_hexdigit() => State::None,
            (State::Some, c) if c.is_ascii_hexdigit() => State::Hex,
            (State::Some, b' ' | b'"' | b'#' | b'=' | b'\\' | b'+' | b',' | b';' | b'<' | b'>') => {
                State::None
            }
            (State::None, b'\\') => State::Some,
            (State::None, _) => State::None,
            _ => return false,
        };
    }
    state != State::None
}

/// Whether the separator at `i` is not escaped, by the rule `x509-cert`'s
/// RFC 4514 reader splits with: the byte before is not a backslash, or is an
/// escaped one.
fn unescaped(bytes: &[u8], i: usize) -> bool {
    i == 0 || bytes[i - 1] != b'\\' || (i >= 2 && bytes[i - 2] == b'\\')
}

/// Reads a manifest Publisher as a name, mapping the attribute keywords of
/// its schema to their OIDs. A keyword's value may not be empty or the `#`
/// hex DER form, which the schemas' pattern does not allow, and a Windows 8 manifest
/// may not use a keyword only the bundle schema has, even one the RFC 4514
/// reader knows by that name, so that whatever a schema admits reads the same
/// under [`Keywords::Admitted`]. No value, under any key, may end inside an
/// escape, which that reader would drop.
pub(crate) fn publisher_name(publisher: &str, keywords: Keywords) -> Result<Name> {
    let bytes = publisher.as_bytes();
    let mut rewritten = String::with_capacity(publisher.len());
    let mut start = 0;
    for i in 0..=bytes.len() {
        let end = i == bytes.len();
        if !end && !(matches!(bytes[i], b',' | b'+') && unescaped(bytes, i)) {
            continue;
        }
        let attribute = &publisher[start..i];
        let key_value = attribute.split_once('=');
        if keywords == Keywords::Windows8
            && key_value.is_some_and(|(key, _)| KEYWORDS[WINDOWS8..].iter().any(|(k, _)| *k == key))
        {
            bail!("Publisher keyword outside the Windows 8 package schema");
        }
        if key_value.is_some_and(|(_, value)| !value.starts_with('#') && unfinished_escape(value)) {
            bail!("unfinished escape in a Publisher value");
        }
        let mapped = key_value.and_then(|(key, value)| Some((keywords.oid(key)?, value)));
        match mapped {
            Some((_, "")) => bail!("empty value under a Publisher keyword"),
            Some((_, value)) if value.starts_with('#') => {
                bail!("hex value under a Publisher keyword")
            }
            Some((oid, value)) => {
                rewritten.push_str(&oid);
                rewritten.push('=');
                rewritten.push_str(value);
            }
            None => rewritten.push_str(attribute),
        }
        if !end {
            rewritten.push(char::from(bytes[i]));
        }
        start = i + 1;
    }
    Ok(Name::from_str(&rewritten)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Keywords::{Admitted, Extended, Windows8};
    use der::Encode;

    fn oids(publisher: &str, keywords: Keywords) -> Vec<Vec<String>> {
        publisher_name(publisher, keywords)
            .unwrap()
            .0
            .iter()
            .map(|rdn| rdn.0.iter().map(|a| a.oid.to_string()).collect())
            .collect()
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
    }

    /// Whatever a schema admits, `Admitted` reads to the same name, so the
    /// comparison after parsing sees what parsing saw.
    #[test]
    fn admitted_reads_every_schemas_spelling_alike() {
        for (publisher, keywords) in [
            ("OID.2.5.4.20=a,T=b", Windows8),
            ("Phone=a,T=b", Extended),
            ("OID.2.5.4.97=a,S=b", Windows8),
            ("OID.2.5.4.97=a,S=b", Extended),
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

    /// A keyword `x509-cert` already knew maps to the same OID as before, so
    /// the table only adds keywords and never moves one.
    #[test]
    fn known_keywords_keep_their_oid() {
        for (keyword, oid) in KEYWORDS {
            if let Ok(before) = Name::from_str(&format!("{keyword}=v")) {
                assert_eq!(
                    before.0[0].0.get(0).unwrap().oid.to_string(),
                    *oid,
                    "{keyword}"
                );
            }
        }
    }

    /// Only the key changes: the encoded name is the one the dotted OID
    /// spelling gives, separators, multi-valued RDNs and escapes included.
    #[test]
    fn only_keys_are_rewritten() {
        for (windows, dotted) in [
            ("T=a\\,b,S=c", "2.5.4.12=a\\,b,2.5.4.8=c"),
            (
                "CN=a+T=b,E=x",
                "2.5.4.3=a+2.5.4.12=b,1.2.840.113549.1.9.1=x",
            ),
            ("CN=a\\\\,T=b", "2.5.4.3=a\\\\,2.5.4.12=b"),
            ("CN=T\\=x", "2.5.4.3=T\\=x"),
            ("cn=a,2.5.4.12=b", "cn=a,2.5.4.12=b"),
        ] {
            assert_eq!(
                publisher_name(windows, Extended).unwrap().to_der().unwrap(),
                Name::from_str(dotted).unwrap().to_der().unwrap(),
                "{windows}"
            );
        }
    }

    /// Keys outside the schema's list stay errors: keywords are
    /// case-sensitive, the Windows 8 schema lacks the bundle's additions,
    /// `OID.` takes a canonical dotted OID that no keyword names, a keyword's
    /// value is never hex DER, and the separator stays a bare comma.
    #[test]
    fn other_keys_still_fail() {
        for (publisher, keywords) in [
            ("t=a", Extended),
            ("s=a", Extended),
            ("POBox=a", Windows8),
            ("Phone=a", Windows8),
            ("X21Address=a", Windows8),
            ("PostalCode=a", Windows8),
            ("Description=a", Windows8),
            ("dnQualifier=a", Windows8),
            ("PostalCode=#0c0161", Windows8),
            ("OID.cn=a", Extended),
            ("OID.2.05.4=a", Extended),
            ("OID.2=a", Extended),
            ("OID.=a", Extended),
            ("OID.2.5.4.3=a", Windows8),
            ("OID.2.5.4.12=a", Windows8),
            ("OID.2.5.4.20=a", Extended),
            ("T=#0c0161", Extended),
            ("T=", Extended),
            ("CN=", Extended),
            ("CN=", Windows8),
            ("CN=a,OID.2.5.4.97=", Windows8),
            ("CN=#0c0161", Windows8),
            ("X=a", Extended),
            ("CN=a, T=b", Extended),
        ] {
            assert!(publisher_name(publisher, keywords).is_err(), "{publisher}");
        }
        // Windows 8 has no Phone keyword, so its OID may be spelled with `OID.`.
        assert_eq!(oids("OID.2.5.4.20=a", Windows8), [["2.5.4.20"]]);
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

    /// Every sequence of two attributes whose keys are keywords (`T`, which
    /// `x509-cert` does not know, `CN`, and `OID.`) and whose values mix
    /// escapes, escaped backslashes and plain text reads exactly as
    /// `x509-cert` reads the same sequence spelled with names it knows: the
    /// rewrite splits where `x509-cert` splits, never mapping a key inside a
    /// value or missing one after an escaped backslash.
    #[test]
    fn exhaustive_split_matches_x509_cert() {
        let keys = [("T", "title"), ("CN", "CN"), ("OID.2.5.4.97", "2.5.4.97")];
        // Not empty: an empty value under a keyword is refused (`other_keys_still_fail`).
        let mut values = strings(&["a", "\\\\", "\\,", "\\+", "\\=", " "], 2);
        values.retain(|v| !v.is_empty());
        let attributes: Vec<_> = keys
            .iter()
            .flat_map(|(windows, known)| {
                values
                    .iter()
                    .map(move |v| (format!("{windows}={v}"), format!("{known}={v}")))
            })
            .collect();
        for (first, first_known) in &attributes {
            for separator in [",", "+"] {
                for (second, second_known) in &attributes {
                    let s = format!("{first}{separator}{second}");
                    let known = format!("{first_known}{separator}{second_known}");
                    assert_eq!(
                        publisher_name(&s, Extended)
                            .ok()
                            .map(|n| n.to_der().unwrap()),
                        Name::from_str(&known).ok().map(|n| n.to_der().unwrap()),
                        "{s:?}"
                    );
                }
            }
        }
    }

    /// Every string over separators (`,`, `+`), spaces, escapes, `#` and keys
    /// that are not keywords (`cn`, a bare dotted OID): the rewrite never
    /// panics and reads exactly as `x509-cert` reads it, so a key outside the
    /// list keeps today's behaviour.
    #[test]
    fn exhaustive_non_keywords_read_as_x509_cert() {
        let pieces = [
            "cn", "2.5.4.3", "=", ",", "+", " ", "\\", "#", "0c0161", "a", ";", "4",
        ];
        for s in strings(&pieces, 5) {
            // An unfinished escape is refused where x509-cert drops it;
            // otherwise the two agree.
            let refused = ends_inside_escape(&s);
            let theirs = Name::from_str(&s).ok().map(|n| n.to_der().unwrap());
            for keywords in [Windows8, Extended, Admitted] {
                match publisher_name(&s, keywords) {
                    Ok(name) => {
                        assert!(!refused, "{s:?} ends inside an escape");
                        assert_eq!(Some(name.to_der().unwrap()), theirs, "{s:?}");
                    }
                    Err(_) => assert!(theirs.is_none() || refused, "{s:?}"),
                }
            }
        }
    }

    /// Whether some attribute value of `s` ends inside an escape, judged
    /// independently of `unfinished_escape`'s state machine by counting
    /// trailing backslashes: an odd run at the end, or an odd run followed by
    /// one hex digit. It may also flag escapes `x509-cert` refuses outright
    /// (`\\4\\4`); it only relaxes the Err arm above. The split rule is the
    /// one `unescaped` uses, not an independent one: that it matches
    /// `x509-cert`'s split is what `exhaustive_split_matches_x509_cert` tests.
    fn ends_inside_escape(s: &str) -> bool {
        let odd_tail = |v: &str| v.bytes().rev().take_while(|b| *b == b'\\').count() % 2 == 1;
        let b = s.as_bytes();
        let mut start = 0;
        let mut found = false;
        for i in 0..=b.len() {
            let split = i == b.len()
                || (matches!(b[i], b',' | b'+')
                    && (i == 0 || b[i - 1] != b'\\' || (i >= 2 && b[i - 2] == b'\\')));
            if split {
                if let Some((_, v)) = s[start..i].split_once('=') {
                    let last_hex = v.bytes().last().is_some_and(|c| c.is_ascii_hexdigit());
                    found |= !v.starts_with('#')
                        && (odd_tail(v) || (last_hex && odd_tail(&v[..v.len() - 1])));
                }
                start = i + 1;
            }
        }
        found
    }

    /// A value ending inside an escape fails under any key, keyword or not,
    /// while complete escapes still read.
    #[test]
    fn unfinished_escapes_fail() {
        for publisher in [
            "T=\\",
            "T=a\\4",
            "CN=a\\",
            "cn=a\\",
            "2.5.4.3=a\\c",
            "CN=a\\,T=b\\",
            "CN=a\\\\\\",
        ] {
            for keywords in [Windows8, Extended, Admitted] {
                let error = publisher_name(publisher, keywords).unwrap_err();
                assert_eq!(
                    error.to_string(),
                    "unfinished escape in a Publisher value",
                    "{publisher}"
                );
            }
        }
        for publisher in [
            "CN=a\\\\", "CN=a\\2c", "CN=a\\,b", "T=a\\ ", "CN=a\\;", "CN=a\\#", "cn=a\\<",
            "CN=a\\\"",
        ] {
            assert!(publisher_name(publisher, Extended).is_ok(), "{publisher}");
        }
        assert_eq!(oids("CN=a\\2cb", Extended), [["2.5.4.3"]]);
    }

    /// What the cases and tests above assume of `x509-cert`'s name table:
    /// it reads `PostalCode`, `Description` and `dnQualifier` (so the Windows
    /// 8 refusal of them is this module's), and not `T` or the other
    /// keywords added here (so `exhaustive_split_matches_x509_cert` tests the
    /// rewrite, not `x509-cert` against itself).
    #[test]
    fn x509_cert_names_relied_on() {
        for known in [
            "PostalCode",
            "Description",
            "dnQualifier",
            "CN",
            "STREET",
            "SERIALNUMBER",
        ] {
            assert!(Name::from_str(&format!("{known}=v")).is_ok(), "{known}");
        }
        for unknown in [
            "T",
            "S",
            "E",
            "G",
            "I",
            "POBox",
            "Phone",
            "X21Address",
            "OID.2.5.4.97",
        ] {
            assert!(
                Name::from_str(&format!("{unknown}=v")).is_err(),
                "{unknown}"
            );
        }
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
            ",",
            "\\",
            "#0c0161",
            "a",
        ];
        for s in strings(&pieces, 5) {
            let admitted = publisher_name(&s, Admitted).ok();
            for keywords in [Windows8, Extended] {
                if let Ok(name) = publisher_name(&s, keywords) {
                    assert_eq!(Some(&name), admitted.as_ref(), "{s:?} {keywords:?}");
                }
            }
        }
    }
}
