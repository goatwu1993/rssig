//! RFC 5280 section 7.1 comparison of distinguished names, used to match a
//! CRL's issuer to a certificate's issuer (CRL-041) and a timestamp's TSTInfo
//! `tsa` directoryName to its TSA certificate's names (TSA-006). For a CRL, a
//! name it misses leaves the CRL unused; for a timestamp, a missed name is a
//! `tsa_name_mismatch` rejection, and a name it matches beyond OpenSSL (by
//! the non-ASCII case folding CRL-041 describes, or by non-ASCII white space,
//! which OpenSSL also leaves as it is) accepts the token.
//!
//! Two names match when they have the same RDNs in the same order, an RDN's
//! attributes match as a set, and two attributes match when their types are
//! equal and their values are equal after the RFC 4518 string preparation the
//! RFC requires for PrintableString and UTF8String values. rssig applies the
//! parts of it that decide equality in practice: lower-casing (each
//! character's Unicode lowercase mapping, not the full RFC 3454 case folding,
//! so `ß` and `ss` differ) and insignificant space handling. It applies no
//! Unicode normalization, map-to-nothing or prohibited-character step, so it
//! matches fewer names than the RFC; a
//! name it does not match is an unknown CRL issuer, never a trusted one, and
//! the CRL is authenticated by its signature either way. The string types
//! that OpenSSL and Bouncy Castle both read as text, and this stack can
//! decode, compare as text: PrintableString and UTF8String, BMPString
//! (UTF-16BE), TeletexString (as Latin-1) and VisibleString, with IA5String
//! (domainComponent, emailAddress), which RFC 5280 section 7.3 and PKCS #9
//! match case-insensitively, and a UniversalString (UCS-4, PATH-034): an RDN
//! that holds one compares with ASCII case and ASCII white space folded on
//! both sides only, as OpenSSL does. Any other string type, a malformed value, and a
//! PrintableString outside its character set compare by exact bytes.
//!
//! A path compares names as OpenSSL's `X509_NAME_cmp` does instead
//! (`CanonicalName`, PATH-037): the same preparation of the same string types,
//! with ASCII case and ASCII white space folded only, in every RDN; a name
//! holding a BMPString or UTF8String that is no Unicode text, which OpenSSL
//! refuses to read, matches only its own bytes.
use ::der::{Encode, Tag, Tagged};
use alloc::{string::String, vec::Vec};
use x509_cert::{attr::AttributeTypeAndValue, name::RelativeDistinguishedName};

/// A DER-encoded name and, when it decodes, its prepared form: each RDN in
/// order as the sorted keys of its attributes. Two names match when their
/// bytes are equal or their prepared forms are, except that where either holds
/// a UniversalString the RDNs that do compare as OpenSSL does (`matches`); a
/// name that does not decode matches only its own bytes. A value prepares its name only when it is
/// first compared with different bytes, and keeps the result, so its later
/// comparisons are equality checks. Separate values of one name prepare it
/// separately: a CRL's issuer when the prefilter reads it and again when the
/// CRL is loaded, and a certificate's issuer on each candidate path (CRL-T033).
#[derive(Clone, Debug)]
pub(crate) struct ComparableName {
    der: Vec<u8>,
    /// Whether every RDN folds ASCII case and ASCII white space only
    /// (`CanonicalName`); never true for a name compared under CRL-041.
    ascii: bool,
    prepared: core::cell::OnceCell<Option<Prepared>>,
}

/// A DER-encoded name compared as OpenSSL's `X509_NAME_cmp` compares names
/// (PATH-037): the RDNs in order, an RDN's attributes as a multiset, and each
/// value of a string type `ComparableName` reads as text folded for ASCII case
/// and ASCII white space only, in every RDN; other values by exact bytes.
/// OpenSSL 3a3f1356 `crypto/x509/x509_cmp.c:293-326` compares the canonical
/// encoding `crypto/x509/x_name.c:316-401` makes (`asn1_string_canon`,
/// `x_name.c:403-480`, with each SET OF sorted, `crypto/asn1/tasn_enc.c:453`).
/// A separate type from `ComparableName`, so a path name is never compared
/// with a name folded otherwise.
#[derive(Clone, Debug)]
pub(crate) struct CanonicalName(ComparableName);

impl CanonicalName {
    pub(crate) fn new(der: Vec<u8>) -> Self {
        Self(ComparableName::folding(der, true))
    }

    /// Whether the two are the same name as OpenSSL compares them.
    pub(crate) fn matches(&self, other: &Self) -> bool {
        self.0.matches(&other.0)
    }

    /// A key equal for two names exactly when they `match`: the prepared
    /// RDNs of a name that decodes, else its bytes, which then match only
    /// themselves. For a map of names as a path compares them
    /// (`rdp::usage_steers_the_path`).
    pub(crate) fn key(&self) -> NameKey {
        match self.0.prepared() {
            Some(prepared) => {
                NameKey::Prepared(prepared.rdns.iter().map(|rdn| rdn.keys.clone()).collect())
            }
            None => NameKey::Bytes(self.0.der.clone()),
        }
    }
}

/// [`CanonicalName::key`]: the keys of each RDN in order, or the bytes of a
/// name that does not decode. Two names that do not decode match only when
/// their bytes do, and a name that decodes never has the bytes of one that
/// does not, so the two kinds never stand for one name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NameKey {
    Prepared(Vec<Vec<Key>>),
    Bytes(Vec<u8>),
}

#[cfg(all(test, feature = "std"))]
std::thread_local! {
    /// Names prepared (decoded) on this thread: what a test bounds a
    /// search's name work by (`a_search_prepares_each_distinct_name_once`).
    pub(crate) static PREPARED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// A name's RDNs, each prepared (`Rdn`).
#[derive(Clone, Debug, PartialEq)]
struct Prepared {
    rdns: Vec<Rdn>,
}

/// One RDN prepared. `ascii` is the key of its one attribute folded for ASCII
/// case and ASCII white space only, as OpenSSL folds a name that holds a
/// UniversalString; it is made when first needed, once, from `single`, so
/// comparing two names that hold one repeats no decoding or preparation.
#[derive(Clone, Debug, PartialEq)]
struct Rdn {
    keys: Vec<Key>,
    universal: bool,
    /// The attribute of an RDN that has only one: a UniversalString is never
    /// in another (PATH-034), so no other RDN compares by `ascii`.
    single: Option<AttributeTypeAndValue>,
    ascii: core::cell::OnceCell<Option<Key>>,
}

impl Rdn {
    fn new(rdn: &RelativeDistinguishedName, ascii: bool) -> Option<Self> {
        Some(Self {
            keys: sorted_keys(rdn, ascii)?,
            universal: universal(rdn),
            single: match rdn.0.as_slice() {
                [only] => Some(only.clone()),
                _ => None,
            },
            ascii: core::cell::OnceCell::new(),
        })
    }

    fn ascii(&self) -> Option<&Key> {
        self.ascii
            .get_or_init(|| self.single.as_ref().and_then(|only| key(only, true)))
            .as_ref()
    }

    /// Whether the two RDNs match: with ASCII-only folding of both when either
    /// holds a UniversalString (`ComparableName::matches`), else by `keys`.
    /// RDNs of a `CanonicalName` (`ascii`) have keys folded so already.
    fn matches(&self, other: &Self, ascii: bool) -> bool {
        if !ascii && (self.universal || other.universal) {
            matches!((self.ascii(), other.ascii()), (Some(a), Some(b)) if a == b)
        } else {
            self.keys == other.keys
        }
    }
}

/// An attribute's type and its prepared value or exact encoding.
type Key = (Vec<u8>, Vec<u8>);

impl ComparableName {
    pub(crate) fn new(der: Vec<u8>) -> Self {
        Self::folding(der, false)
    }

    fn folding(der: Vec<u8>, ascii: bool) -> Self {
        Self {
            der,
            ascii,
            prepared: core::cell::OnceCell::new(),
        }
    }

    fn prepared(&self) -> Option<&Prepared> {
        self.prepared
            .get_or_init(|| {
                #[cfg(all(test, feature = "std"))]
                PREPARED.with(|count| count.set(count.get() + 1));
                let name = crate::universal_string::name_from_der(&self.der).ok()?;
                let rdns: Vec<Rdn> = name
                    .0
                    .iter()
                    .map(|rdn| Rdn::new(rdn, self.ascii))
                    .collect::<Option<_>>()?;
                Some(Prepared { rdns })
            })
            .as_ref()
    }

    /// The name as DER, exactly as given.
    pub(crate) fn der(&self) -> &[u8] {
        &self.der
    }

    /// Whether the two are the same name under RFC 5280 section 7.1: an RDN's
    /// attributes compare as a multiset (sorted keys), RDNs in order.
    ///
    /// An RDN of either name that holds a UniversalString compares with the
    /// other as OpenSSL's `asn1_string_canon` makes names comparable: both
    /// sides' text folded for ASCII case and ASCII white space only (PATH-034),
    /// where every other RDN folds Unicode (CRL-041). So the result for two
    /// names depends on whether either holds one, and `matches` is symmetric
    /// but not transitive across such names.
    pub(crate) fn matches(&self, other: &Self) -> bool {
        debug_assert_eq!(self.ascii, other.ascii, "names folded two ways");
        self.der == other.der
            || match (self.prepared(), other.prepared()) {
                (Some(a), Some(b)) => {
                    a.rdns.len() == b.rdns.len()
                        && a.rdns
                            .iter()
                            .zip(&b.rdns)
                            .all(|(x, y)| x.matches(y, self.ascii))
                }
                _ => false,
            }
    }
}

/// Whether an RDN holds an attribute written as a UniversalString.
fn universal(rdn: &RelativeDistinguishedName) -> bool {
    rdn.0
        .iter()
        .any(|attribute| crate::universal_string::is_placeholder(attribute.value.tag()))
}

/// The keys of an RDN's attributes, sorted, folded for ASCII only when
/// `ascii`.
fn sorted_keys(rdn: &RelativeDistinguishedName, ascii: bool) -> Option<Vec<Key>> {
    let mut keys: Vec<Key> = rdn
        .0
        .iter()
        .map(|attribute| key(attribute, ascii))
        .collect::<Option<_>>()?;
    keys.sort_unstable();
    Some(keys)
}

/// An attribute's type and value in a form that is equal exactly when the
/// attributes match: a prepared value is marked 0, an exact encoding 1, so the
/// two cannot collide.
///
/// For a path (`ascii_only`, `CanonicalName`), a BMPString or UTF8String that
/// is no Unicode text has no key, so its whole name compares by its bytes:
/// OpenSSL refuses such a name (`crypto/asn1/a_mbstr.c:81-84`, `:99-103`,
/// `:128-131`; `crypto/x509/x_name.c:195-197`), so folding the name's other
/// values would match names OpenSSL never reads (PATH-037; PATH-T057).
fn key(attribute: &AttributeTypeAndValue, ascii_only: bool) -> Option<Key> {
    let value = match prepared(&attribute.value, ascii_only) {
        Some(text) => [&[0][..], text.as_bytes()].concat(),
        None if ascii_only && matches!(attribute.value.tag(), Tag::Utf8String | Tag::BmpString) => {
            return None;
        }
        None => [&[1][..], &attribute.value.to_der().ok()?].concat(),
    };
    Some((attribute.oid.as_bytes().to_vec(), value))
}

/// The text of a DirectoryString or IA5String value after lower-casing and
/// insignificant space handling; `None` for any other type or bytes that are
/// not valid text, which compare by exact bytes.
fn prepared(value: &::der::Any, ascii_only: bool) -> Option<String> {
    // A UniversalString folds as OpenSSL's `asn1_string_canon` folds the UTF-8
    // text it makes of it: ASCII case and ASCII white space only (PATH-034);
    // so does any value compared with one (`ComparableName::matches`).
    let ascii_only = ascii_only || crate::universal_string::is_placeholder(value.tag());
    let text: String = match value.tag() {
        Tag::Utf8String => core::str::from_utf8(value.value()).ok()?.into(),
        // A PrintableString outside its character set is malformed.
        Tag::PrintableString if value.value().iter().all(|b| printable(*b)) => {
            core::str::from_utf8(value.value()).ok()?.into()
        }
        Tag::Ia5String if value.value().is_ascii() => {
            core::str::from_utf8(value.value()).ok()?.into()
        }
        // A VisibleString is printable ASCII (X.680 section 41.4); both
        // references read it as text.
        Tag::VisibleString if value.value().iter().all(|b| (0x20..0x7f).contains(b)) => {
            core::str::from_utf8(value.value()).ok()?.into()
        }
        // RFC 4518 section 2.1: a BMPString is Unicode, UCS-2 in UTF-16BE
        // units. An odd length or a surrogate unit, which is no character of
        // UCS-2, is malformed.
        Tag::BmpString => {
            let bytes = value.value();
            if !bytes.len().is_multiple_of(2) {
                return None;
            }
            let (units, _) = bytes.as_chunks::<2>();
            units
                .iter()
                .map(|unit| char::from_u32(u32::from(u16::from_be_bytes(*unit))))
                .collect::<Option<String>>()?
        }
        // RFC 4518 section 2.1: a UniversalString is Unicode, UCS-4 (PATH-034).
        // Its tag reads as the placeholder (`crate::universal_string`); a length
        // that is no whole number of characters or a value that is no Unicode
        // scalar value does not decode at all, so none reaches here.
        tag if crate::universal_string::is_placeholder(tag) => {
            crate::universal_string::text(value.value())?
        }
        // RFC 4518 section 2.1 leaves the TeletexString mapping "a local
        // matter"; OpenSSL and Bouncy Castle read each byte as Latin-1.
        Tag::TeletexString => value.value().iter().map(|b| char::from(*b)).collect(),
        _ => return None,
    };
    // RFC 4518 section 2.2 maps U+0009 to U+000D, U+0085 and every other
    // Separator (Zs, Zl, Zp) code point to a space, which is exactly what
    // `char::is_whitespace` accepts. Its map-to-nothing characters are not
    // dropped, so such a value matches fewer names than the RFC (CRL-041).
    let mut out = String::new();
    let mut gap = false;
    for c in text.chars() {
        let space = if ascii_only {
            matches!(c, ' ' | '\t'..='\r')
        } else {
            c.is_whitespace()
        };
        if space {
            gap = true;
            continue;
        }
        if gap && !out.is_empty() {
            out.push(' ');
        }
        gap = false;
        if ascii_only {
            out.push(c.to_ascii_lowercase());
        } else {
            out.extend(c.to_lowercase());
        }
    }
    // RFC 4518 section 2.6.1 pads a value with one space at each end, doubles
    // inner runs of spaces, and makes a value of only spaces two spaces.
    // Trimming, single inner spaces and one space for an empty value give the
    // same equalities.
    if out.is_empty() {
        out.push(' ');
    }
    Some(out)
}

/// The PrintableString character set (X.680 section 41.4).
fn printable(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&byte)
}

#[cfg(test)]
mod tests {
    use super::ComparableName;
    use alloc::{string::String, vec, vec::Vec};

    #[test]
    fn a_prepared_name_compares_alike_every_time() {
        let root = ComparableName::new(name(&[&[(CN, UTF8, "rssig test root")]]));
        let printable = ComparableName::new(name(&[&[(CN, PRINTABLE, "RSSIG Test Root")]]));
        let other = ComparableName::new(name(&[&[(CN, UTF8, "another root")]]));
        let garbage = ComparableName::new(vec![0x30, 0x00, 0x00]);
        // Equal bytes need no preparation.
        assert!(root.matches(&root.clone()));
        assert!(root.prepared.get().is_none());
        // A first comparison with different bytes prepares both, once.
        assert!(root.matches(&printable));
        assert!(root.prepared.get().is_some_and(Option::is_some));
        assert!(printable.prepared.get().is_some_and(Option::is_some));
        // A name that does not decode keeps that result.
        assert!(!garbage.matches(&root));
        assert_eq!(garbage.prepared.get(), Some(&None));
        // The same value, compared repeatedly and in either order, after a
        // mismatch and after a name that does not decode.
        for _ in 0..2 {
            assert!(root.matches(&printable));
            assert!(printable.matches(&root));
            assert!(!root.matches(&other));
            assert!(!root.matches(&garbage));
            assert!(!garbage.matches(&root));
            assert!(garbage.matches(&garbage.clone()));
        }
        // A clone keeps the prepared form and still compares alike.
        let copy = root.clone();
        assert!(copy.matches(&printable));
        assert!(!copy.matches(&other));
        // Two names that do not decode never match unless their bytes do.
        assert!(!garbage.matches(&ComparableName::new(vec![0x30, 0x00, 0x01])));
    }

    fn names_match(a: &[u8], b: &[u8]) -> bool {
        ComparableName::new(a.to_vec()).matches(&ComparableName::new(b.to_vec()))
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        assert!(body.len() < 128);
        [&[tag, body.len() as u8][..], body].concat()
    }

    /// A name of one RDN per `(type, string tag, value)` group.
    fn name(rdns: &[&[(&[u8], u8, &str)]]) -> Vec<u8> {
        let rdns: Vec<Vec<u8>> = rdns
            .iter()
            .map(|attributes| {
                let attributes: Vec<u8> = attributes
                    .iter()
                    .flat_map(|(oid, tag, value)| {
                        tlv(0x30, &[tlv(6, oid), tlv(*tag, value.as_bytes())].concat())
                    })
                    .collect();
                tlv(0x31, &attributes)
            })
            .collect();
        tlv(0x30, &rdns.concat())
    }

    /// A name of one attribute whose value is the given bytes.
    fn name_bytes(oid: &[u8], tag: u8, value: &[u8]) -> Vec<u8> {
        tlv(
            0x30,
            &tlv(0x31, &tlv(0x30, &[tlv(6, oid), tlv(tag, value)].concat())),
        )
    }

    /// One RDN of many attributes, with long-form lengths.
    fn big_name(attributes: &[(&[u8], u8, &str)]) -> Vec<u8> {
        fn long(tag: u8, body: &[u8]) -> Vec<u8> {
            let len = body.len();
            let mut out = vec![tag, 0x82, (len >> 8) as u8, len as u8];
            out.extend_from_slice(body);
            out
        }
        let body: Vec<u8> = attributes
            .iter()
            .flat_map(|(oid, tag, value)| {
                tlv(0x30, &[tlv(6, oid), tlv(*tag, value.as_bytes())].concat())
            })
            .collect();
        long(0x30, &long(0x31, &body))
    }

    const CN: &[u8] = &[0x55, 4, 3];
    const O: &[u8] = &[0x55, 4, 10];
    const UTF8: u8 = 0x0c;
    const PRINTABLE: u8 = 0x13;
    const TELETEX: u8 = 0x14;
    const VIDEOTEX: u8 = 0x15;
    const BMP: u8 = 0x1e;
    const UNIVERSAL: u8 = 0x1c;
    const VISIBLE: u8 = 0x1a;
    const NUMERIC: u8 = 0x12;
    const IA5: u8 = 0x16;
    const DC: &[u8] = &[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19];

    /// PATH-034, CRL-041: a UniversalString is UCS-4 text, as OpenSSL
    /// canonicalises it, so it matches the same text in another string type
    /// and another case; a value that is no whole number of characters or no
    /// Unicode scalar value does not decode and matches only its own bytes.
    #[test]
    fn a_universal_string_name_matches_a_utf8_string_name_of_the_same_text() {
        let ucs4 = |text: &str| -> Vec<u8> {
            text.chars()
                .flat_map(|c| u32::from(c).to_be_bytes())
                .collect()
        };
        let universal = |text: &str| name_bytes(CN, UNIVERSAL, &ucs4(text));
        let root = name(&[&[(CN, UTF8, "rssig test root")]]);
        assert!(names_match(&root, &universal("rssig test root")));
        assert!(names_match(&universal("rssig test root"), &root));
        assert!(names_match(&root, &universal("  RSSIG   Test  Root ")));
        // An RDN with a UniversalString compares as OpenSSL does: both sides
        // fold ASCII case and ASCII white space only, whichever side holds the
        // UniversalString, where two UTF8Strings fold Unicode (CRL-041).
        let utf8 = |text: &str| name(&[&[(CN, UTF8, text)]]);
        for (universal_text, utf8_text, matched) in [
            // The same text, capitals included, matches as OpenSSL matches it.
            ("ZOË CA", "ZOË CA", true),
            ("Zoë CA", "Zoë CA", true),
            ("a \t\u{b}\r b", "a b", true),
            // Another case of a non-ASCII letter does not, in either direction.
            ("Zoë CA", "ZOË CA", false),
            ("ZOË CA", "Zoë CA", false),
            // Nor does a non-ASCII space or a compatibility letter.
            ("a\u{a0}b", "a b", false),
            ("a b", "a\u{a0}b", false),
            ("k", "\u{212a}", false),
        ] {
            assert_eq!(
                names_match(&universal(universal_text), &utf8(utf8_text)),
                matched,
                "{universal_text:?} and {utf8_text:?}"
            );
            assert_eq!(
                names_match(&utf8(utf8_text), &universal(universal_text)),
                matched,
                "{utf8_text:?} and {universal_text:?}"
            );
        }
        // An RDN without one still folds Unicode, in a name that has another
        // RDN with one.
        let mixed = |first: &str, second: &str| {
            [
                name(&[&[(CN, UTF8, first)]]),
                name_bytes(O, UNIVERSAL, &ucs4(second)),
            ]
            .map(|rdn| rdn[2..].to_vec())
            .concat()
        };
        let der = |body: Vec<u8>| tlv(0x30, &body);
        assert!(names_match(
            &der(mixed("ZOË", "org")),
            &der(mixed("Zoë", "ORG"))
        ));
        assert!(!names_match(
            &der(mixed("ZOË", "org")),
            &der(mixed("Zoë", "ORË"))
        ));
        // Another UCS-4 spelling of the same text: all four octets count.
        assert!(!names_match(&root, &universal("rssig test roof")));
        // The same octets under the BMPString tag are not the same text.
        assert!(!names_match(
            &name_bytes(CN, BMP, &ucs4("rssig test root")),
            &universal("rssig test root")
        ));
        // A partial character or a surrogate does not decode: only its own
        // bytes match it.
        for bad in [vec![0, 0, 0], vec![0, 0, 0xd8, 0], vec![0, 0x11, 0, 0]] {
            let name = name_bytes(CN, UNIVERSAL, &bad);
            assert!(names_match(&name, &name.clone()));
            assert!(!names_match(&name, &root));
        }
    }

    /// PATH-034: comparing names of which one holds a UniversalString decodes
    /// and prepares each once, as any comparison does: the second comparison
    /// finds the folded keys made by the first, and a different RDN count
    /// fails before any RDN is looked at.
    #[test]
    fn comparing_a_name_with_a_universal_string_prepares_each_rdn_once() {
        let rdn =
            |tag: u8, value: &[u8]| tlv(0x31, &tlv(0x30, &[tlv(6, CN), tlv(tag, value)].concat()));
        let der = |rdns: &[Vec<u8>]| tlv(0x30, &rdns.concat());
        let universal =
            ComparableName::new(der(&[rdn(UTF8, b"a"), rdn(UNIVERSAL, &[0, 0, 0, b'B'])]));
        let utf8 = ComparableName::new(der(&[rdn(UTF8, b"A"), rdn(UTF8, b"b")]));
        let longer = ComparableName::new(der(&[
            rdn(UTF8, b"a"),
            rdn(UNIVERSAL, &[0, 0, 0, b'b']),
            rdn(UTF8, b"c"),
        ]));
        assert!(universal.matches(&utf8));
        let folded = |name: &ComparableName| -> Vec<bool> {
            name.prepared()
                .unwrap()
                .rdns
                .iter()
                .map(|rdn| rdn.ascii.get().is_some())
                .collect()
        };
        // The RDN pair that holds a UniversalString made its folded keys; the
        // other pair compared by the keys made when the names were prepared.
        assert_eq!(folded(&universal), [false, true]);
        assert_eq!(folded(&utf8), [false, true]);
        assert!(utf8.matches(&universal));
        assert_eq!(folded(&universal), [false, true]);
        // A name of another RDN count fails on the count: nothing is folded.
        assert!(!universal.matches(&longer));
        assert!(!longer.matches(&utf8));
        assert_eq!(folded(&longer), [false, false, false]);
    }

    /// PATH-034, CRL-041: a value that CRL-041 compares by its exact bytes (a
    /// PrintableString outside its character set, a non-ASCII IA5String, a
    /// VisibleString outside printable ASCII) is not read as text facing a
    /// UniversalString either, where OpenSSL reads such a value as Latin-1.
    #[test]
    fn a_malformed_narrow_string_facing_a_universal_string_compares_by_its_bytes() {
        let ucs4 = |text: &str| -> Vec<u8> {
            text.chars()
                .flat_map(|c| u32::from(c).to_be_bytes())
                .collect()
        };
        let universal = |text: &str| name_bytes(CN, UNIVERSAL, &ucs4(text));
        assert!(!names_match(
            &universal("acme_ca"),
            &name_bytes(CN, PRINTABLE, b"Acme_CA")
        ));
        assert!(!names_match(
            &universal("\u{e9}"),
            &name_bytes(CN, IA5, &[0xe9])
        ));
        assert!(!names_match(
            &universal("a b"),
            &name_bytes(CN, VISIBLE, b"a\tb")
        ));
        // The same text in a well-formed value does match.
        assert!(names_match(
            &universal("acme"),
            &name_bytes(CN, PRINTABLE, b"Acme")
        ));
    }

    /// PATH-034: a name value written under the placeholder tag (0xDC) does
    /// not decode as a name, so the whole name compares by its own bytes: its
    /// other attributes no longer compare as text (they did before PATH-034,
    /// each attribute by itself), as OpenSSL, which refuses such a value, would
    /// not match it either.
    #[test]
    fn a_name_with_a_placeholder_tag_value_compares_by_its_bytes() {
        let two = |common_name: &str, tag: u8| {
            // Two RDNs: a UniversalString in an RDN of several attributes does
            // not read (PATH-034).
            let rdn = |oid: &[u8], tag: u8, value: &[u8]| {
                tlv(0x31, &tlv(0x30, &[tlv(6, oid), tlv(tag, value)].concat()))
            };
            tlv(
                0x30,
                &[
                    rdn(CN, UTF8, common_name.as_bytes()),
                    rdn(O, tag, &[0, 0, 0, b'x']),
                ]
                .concat(),
            )
        };
        let marked = two("TSA", 0xdc);
        assert!(names_match(&marked, &marked.clone()));
        // The common names differ only in case; the other value is the same.
        assert!(!names_match(&marked, &two("tsa", 0xdc)));
        // Without the placeholder value the same two names match as text.
        assert!(names_match(&two("TSA", UNIVERSAL), &two("tsa", UNIVERSAL)));
        assert!(!names_match(&marked, &name(&[&[(CN, UTF8, "TSA")]])));
    }

    fn path_names_match(a: &[u8], b: &[u8]) -> bool {
        super::CanonicalName::new(a.to_vec()).matches(&super::CanonicalName::new(b.to_vec()))
    }

    /// PATH-037: a path compares names as OpenSSL's `X509_NAME_cmp` does:
    /// the string types CRL-041 reads as text, ASCII case and ASCII white
    /// space folded, in every RDN; non-ASCII case and non-ASCII white space
    /// left as they are, where CRL-041 folds them; a SET OF in any order.
    #[test]
    fn a_path_name_folds_ascii_only() {
        let utf8 = name(&[&[(CN, UTF8, "rssig CA")]]);
        for (other, path, crl) in [
            (name(&[&[(CN, PRINTABLE, "RSSIG  ca")]]), true, true),
            (name(&[&[(CN, UTF8, " rssig\tca ")]]), true, true),
            (name(&[&[(CN, UTF8, "rssig CB")]]), false, false),
        ] {
            assert_eq!(path_names_match(&utf8, &other), path, "{other:02x?}");
            assert_eq!(names_match(&utf8, &other), crl, "{other:02x?}");
        }
        // Non-ASCII case and a non-ASCII space (U+00A0).
        for (a, b) in [("zoë", "ZOË"), ("a\u{a0}b", "a b")] {
            let (a, b) = (name(&[&[(CN, UTF8, a)]]), name(&[&[(CN, UTF8, b)]]));
            assert!(!path_names_match(&a, &b));
            assert!(names_match(&a, &b));
        }
        // A UniversalString of the same text, ASCII-folded either way.
        let universal = name_bytes(CN, UNIVERSAL, &[0, 0, 0, b'R', 0, 0, 0, b'A']);
        assert!(path_names_match(&universal, &name(&[&[(CN, UTF8, "ra")]])));
        // A multi-valued RDN in either order; RDNs only in order.
        let set = |first, second| name(&[&[first, second]]);
        assert!(path_names_match(
            &set((CN, UTF8, "a"), (O, UTF8, "b")),
            &set((O, PRINTABLE, "B"), (CN, UTF8, "A"))
        ));
        assert!(!path_names_match(
            &name(&[&[(CN, UTF8, "a")], &[(O, UTF8, "b")]]),
            &name(&[&[(O, UTF8, "b")], &[(CN, UTF8, "a")]])
        ));
    }

    /// PATH-037: OpenSSL refuses a name holding a BMPString or UTF8String
    /// value that is no Unicode text (an odd length, a surrogate unit, bytes
    /// that are not UTF-8), so the path's comparison folds nothing in such a
    /// name: it matches only a name of the same bytes, as before PATH-037,
    /// and a name that differs elsewhere only in ASCII case is another name
    /// (PATH-T057 asks whether to refuse it). CRL-041's comparison is
    /// unchanged: it still compares only that value by its bytes.
    #[test]
    fn a_name_with_a_value_that_is_no_unicode_text_matches_only_its_bytes_on_a_path() {
        let with = |value: Vec<u8>, other: &str| {
            let rdn = |attribute: Vec<u8>| tlv(0x31, &attribute);
            let attribute = |oid: &[u8], tag: u8, bytes: &[u8]| {
                tlv(0x30, &[tlv(6, oid), tlv(tag, bytes)].concat())
            };
            tlv(
                0x30,
                &[
                    rdn(attribute(O, UTF8, other.as_bytes())),
                    rdn(attribute(CN, value[0], &value[1..])),
                ]
                .concat(),
            )
        };
        for value in [
            vec![BMP, 0xd8, 0x00],
            vec![BMP, 0x00, 0x61, 0x62],
            vec![UTF8, 0xff, 0x61],
        ] {
            let a = with(value.clone(), "rssig");
            let b = with(value.clone(), "RSSIG");
            assert!(path_names_match(&a, &a.clone()), "{value:02x?}");
            assert!(!path_names_match(&a, &b), "{value:02x?}");
            assert!(names_match(&a, &b), "{value:02x?}");
        }
    }

    /// PATH-037: `CanonicalName::key` is equal for two names exactly when
    /// they match, so a map keyed by it finds every name a path would take.
    #[test]
    fn a_canonical_key_is_equal_exactly_when_names_match() {
        let names = [
            name(&[&[(CN, UTF8, "rssig CA")]]),
            name(&[&[(CN, PRINTABLE, "RSSIG CA")]]),
            name(&[&[(CN, UTF8, "  rssig   ca ")]]),
            name(&[&[(CN, UTF8, "rssig CB")]]),
            name(&[&[(CN, UTF8, "zoë")]]),
            name(&[&[(CN, UTF8, "ZOË")]]),
            name_bytes(CN, BMP, &[0, b'r']),
            name_bytes(CN, BMP, &[0, b'R']),
            name_bytes(CN, BMP, &[0xd8, 0]),
            vec![0x30, 0x00, 0x00],
            vec![0x30, 0x00, 0x01],
        ];
        for a in &names {
            for b in &names {
                let (x, y) = (
                    super::CanonicalName::new(a.clone()),
                    super::CanonicalName::new(b.clone()),
                );
                assert_eq!(x.key() == y.key(), x.matches(&y), "{a:02x?} {b:02x?}");
            }
        }
    }

    #[test]
    fn names_match_as_rfc_5280_compares_them() {
        let root = name(&[&[(CN, UTF8, "rssig test root")]]);
        // The string type does not matter.
        assert!(names_match(
            &root,
            &name(&[&[(CN, PRINTABLE, "rssig test root")]])
        ));
        // Nor does case, nor leading, trailing or repeated white space.
        assert!(names_match(
            &root,
            &name(&[&[(CN, UTF8, "  RSSIG   Test  Root ")]])
        ));
        // Non-ASCII text folds too.
        assert!(names_match(
            &name(&[&[(CN, UTF8, "Zoë CA")]]),
            &name(&[&[(CN, UTF8, "ZOË ca")]])
        ));
        // IA5String (domainComponent) compares the same way, across tags.
        assert!(names_match(
            &name(&[&[(DC, IA5, "Example")]]),
            &name(&[&[(DC, UTF8, "example")]])
        ));
        // Different text, a different type or another RDN count does not.
        assert!(!names_match(
            &root,
            &name(&[&[(CN, UTF8, "rssig test roof")]])
        ));
        assert!(!names_match(
            &root,
            &name(&[&[(O, UTF8, "rssig test root")]])
        ));
        assert!(!names_match(
            &root,
            &name(&[&[(CN, UTF8, "rssig test root")], &[(O, UTF8, "x")]])
        ));
        // RDNs compare in order; the attributes of one RDN as a set.
        let first = name(&[&[(CN, UTF8, "a")], &[(O, UTF8, "b")]]);
        let swapped = name(&[&[(O, UTF8, "b")], &[(CN, UTF8, "a")]]);
        assert!(!names_match(&first, &swapped));
        let multi = name(&[&[(CN, UTF8, "a"), (O, UTF8, "b")]]);
        let multi_swapped = name(&[&[(O, PRINTABLE, "B"), (CN, PRINTABLE, "A")]]);
        assert!(names_match(&multi, &multi_swapped));
        // One attribute cannot match two.
        assert!(!names_match(
            &name(&[&[(CN, UTF8, "a"), (CN, UTF8, "a")]]),
            &name(&[&[(CN, UTF8, "a"), (CN, UTF8, "b")]])
        ));
        // A value of only spaces is one space, however many.
        assert!(names_match(
            &name(&[&[(CN, UTF8, "   ")]]),
            &name(&[&[(CN, PRINTABLE, " ")]])
        ));
        // A PrintableString with a character outside its set is malformed.
        assert!(!names_match(
            &name(&[&[(CN, PRINTABLE, "a@b")]]),
            &name(&[&[(CN, UTF8, "a@b")]])
        ));
        // A VisibleString is ASCII text; a byte outside 0x20-0x7e is malformed.
        let visible = |bytes: &[u8]| name_bytes(CN, VISIBLE, bytes);
        assert!(names_match(
            &visible(b"Root"),
            &name(&[&[(CN, UTF8, "root")]])
        ));
        assert!(!names_match(
            &visible(b"Ro\x07t"),
            &name(&[&[(CN, UTF8, "ro\x07t")]])
        ));
        // A string type that is not text to both references compares by exact
        // bytes: a NumericString (OpenSSL copies it as it is) and others.
        let numeric = name_bytes(CN, NUMERIC, b"12 34");
        assert!(names_match(&numeric, &numeric.clone()));
        assert!(!names_match(&numeric, &name(&[&[(CN, UTF8, "12 34")]])));
        let videotex = name(&[&[(CN, VIDEOTEX, "Root")]]);
        assert!(names_match(&videotex, &videotex.clone()));
        assert!(!names_match(&videotex, &name(&[&[(CN, UTF8, "root")]])));
        assert!(!names_match(&videotex, &name(&[&[(CN, VIDEOTEX, "root")]])));
        // A TeletexString is read as Latin-1, as OpenSSL and Bouncy Castle
        // read it: the same text, case and spacing as a UTF8String.
        let teletex = |bytes: &[u8]| name_bytes(CN, TELETEX, bytes);
        assert!(names_match(
            &teletex(b"Root"),
            &name(&[&[(CN, UTF8, "root")]])
        ));
        assert!(names_match(
            &teletex(b"Zo\xeb  CA"),
            &name(&[&[(CN, UTF8, "ZOË ca")]])
        ));
        // U+00A0 (byte 0xa0) is a space, and a different letter is another name.
        assert!(names_match(
            &teletex(b"a\xa0b"),
            &name(&[&[(CN, UTF8, "a b")]])
        ));
        assert!(!names_match(
            &teletex(b"Zo\xeb"),
            &name(&[&[(CN, UTF8, "zoe")]])
        ));
        // A BMPString is UTF-16BE.
        let bmp = |text: &str| {
            let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
            name_bytes(CN, BMP, &units)
        };
        assert!(names_match(&bmp("Root"), &name(&[&[(CN, UTF8, "root")]])));
        assert!(names_match(&bmp("ZOË"), &name(&[&[(CN, UTF8, "zoë")]])));
        assert!(!names_match(&bmp("Roof"), &name(&[&[(CN, UTF8, "root")]])));
        // Read literally: UTF-8 bytes in a TeletexString are Latin-1 text, and a
        // surrogate pair in a BMPString is two malformed units, so neither
        // matches the UTF8String it was meant to spell.
        assert!(!names_match(
            &teletex(b"\xc3\xa9"),
            &name(&[&[(CN, UTF8, "é")]])
        ));
        assert!(!names_match(
            &name_bytes(CN, BMP, &[0xd8, 0x3d, 0xde, 0x00]),
            &name(&[&[(CN, UTF8, "\u{1f600}")]])
        ));
        // A BMPString of an odd length, or with a surrogate code unit (which
        // is no character of UCS-2), is malformed and compares by exact bytes.
        assert!(!names_match(
            &name_bytes(CN, BMP, &[0, b'a', 0]),
            &name(&[&[(CN, UTF8, "a")]])
        ));
        let lone = name_bytes(CN, BMP, &[0xd8, 0x00]);
        assert!(names_match(&lone, &lone.clone()));
        assert!(!names_match(&lone, &name_bytes(CN, BMP, &[0xd8, 0x01])));
        // A large multi-valued RDN in reverse order still matches, prepared once
        // per attribute.
        let values: Vec<String> = (0..200).map(|i| alloc::format!("v{i}")).collect();
        let forward: Vec<(&[u8], u8, &str)> =
            values.iter().map(|v| (CN, UTF8, v.as_str())).collect();
        let reverse: Vec<(&[u8], u8, &str)> = values
            .iter()
            .rev()
            .map(|v| (CN, PRINTABLE, v.as_str()))
            .collect();
        assert!(names_match(&big_name(&forward), &big_name(&reverse)));
        // Bytes that are not names match only themselves.
        assert!(names_match(&[1, 2], &[1, 2]));
        assert!(!names_match(&[1, 2], &[1, 3]));
        assert!(!names_match(&root, &[0x30, 0x00, 0x00]));
    }
}
