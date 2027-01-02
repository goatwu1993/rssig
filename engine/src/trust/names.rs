//! Distinguished-name comparison as OpenSSL's `X509_NAME_cmp` compares
//! names, used wherever rssig compares two names: to find a certificate's
//! issuer on a path (PATH-037), to match a CRL's issuer to a certificate's
//! issuer (CRL-041) and two path issuers' names (CRL-008), to tell whether a
//! certificate is self-issued (PATH-004, PATH-027) or within a directoryName
//! constraint (PATH-022), to match a timestamp's TSTInfo `tsa`
//! directoryName to its TSA certificate's names (TSA-006), and to find a
//! signer's certificate ([`NameDigest::of_signer`], CMS-003).
//!
//! Two names match when they have the same RDNs in the same order, an RDN's
//! attributes match as a multiset, and two attributes match when their types
//! are equal and their values are equal after ASCII case folding and ASCII
//! white-space compression, as OpenSSL 3a3f1356 compares the canonical
//! encoding `crypto/x509/x_name.c:316-401` makes (`asn1_string_canon`,
//! `x_name.c:403-480`: a non-ASCII byte is copied as it is,
//! `x_name.c:453-455`; an RDN's SET OF sorted, `crypto/asn1/tasn_enc.c:453`;
//! compared by `crypto/x509/x509_cmp.c:293-326`). Bouncy Castle e03fee0b
//! folds case the same way (`Strings.toLowerCase`, `'A'..'Z'` only) and white
//! space less (U+0020 only, where OpenSSL and rssig also fold U+0009 to
//! U+000D; CRL-041 records it). RFC 5280 section 7.1, through RFC 4518, would
//! also fold Unicode case and Unicode white space; rssig follows both
//! references instead (CRL-T127, owner, 2026-12-15), so a name that differs
//! only in a non-ASCII letter's case or a non-ASCII space is another name.
//!
//! The string types OpenSSL and Bouncy Castle both read as text compare as
//! text: PrintableString and UTF8String, BMPString (UTF-16BE), TeletexString
//! (as Latin-1), VisibleString, IA5String and UniversalString (UCS-4,
//! PATH-034). Any other string type, and a PrintableString, VisibleString or
//! IA5String outside its character set, compare by exact bytes. A name
//! holding a BMPString or UTF8String that is no Unicode text, which OpenSSL
//! refuses to read, does not decode (`crate::universal_string`, PATH-040):
//! a certificate, CRL or TSTInfo `tsa` name holding one is refused before any
//! comparison, an extension with one does not decode (`crate::set_order`), and
//! a name read only to be compared (in a CRL's authorityKeyIdentifier, a refused
//! CRL's claimed issuer) matches only a name of its own bytes, as any name that
//! does not decode.
//!
//! OpenSSL finds more names equal than that: it reads a PrintableString or
//! IA5String outside its character set as Latin-1 text. A name is read so too
//! ([`CanonicalName::openssl`]) for the names of a CRL and under an excluded
//! directoryName constraint, and never to accept: a match that only that
//! reading finds counts what the CRL lists and keeps the CRL from deciding
//! (CRL-010, CRL-041; CRL-T147, owner, 2026-12-24), or excludes the name
//! (PATH-022), or tells that a certificate without a key identifier is
//! self-issued (PATH-039).
use crate::der::{Node, one, take};
use crate::universal_string::{BMP_STRING, UNIVERSAL_STRING, UTF8_STRING};
use alloc::{rc::Rc, string::String, vec::Vec};
use sha2::{Digest, Sha256};

const PRINTABLE_STRING: u8 = 0x13;
const TELETEX_STRING: u8 = 0x14;
const IA5_STRING: u8 = 0x16;
const VISIBLE_STRING: u8 = 0x1a;
const BIT_STRING: u8 = 0x03;

/// A DER-encoded name and, when it decodes or `super::written_names` read it,
/// its prepared form: each RDN in order as the sorted keys of its attributes.
/// Two names match when their bytes are equal or their prepared forms are; any
/// other name (one holding a BMPString or UTF8String value that is no Unicode text
/// among them, PATH-040) matches only a name of the same bytes. A value
/// prepares its name only when it is first compared with different bytes
/// (one `written_names` read, at once), and keeps the result, so its later
/// comparisons are equality checks.
/// Separate values of one name prepare it separately: a CRL's issuer when the
/// prefilter reads it and again when the CRL is loaded, and a certificate's
/// issuer on each candidate path (CRL-T033).
#[derive(Clone, Debug)]
pub(crate) struct CanonicalName {
    der: Vec<u8>,
    prepared: core::cell::OnceCell<Option<Prepared>>,
    /// [`Self::openssl`].
    openssl: core::cell::OnceCell<Option<Rc<[u8]>>>,
}

impl CanonicalName {
    pub(crate) fn new(der: Vec<u8>) -> Self {
        Self {
            der,
            prepared: core::cell::OnceCell::new(),
            openssl: core::cell::OnceCell::new(),
        }
    }

    fn prepared(&self) -> Option<&Prepared> {
        self.prepared
            .get_or_init(|| {
                #[cfg(test)]
                PREPARED.with(|count| count.set(count.get() + 1));
                let decodes = crate::universal_string::name_from_der(&self.der).is_ok()
                    || crate::universal_string::compared_name_decodes(&self.der);
                decodes.then(|| Prepared::of(&self.der, own_value, true))?
            })
            .as_ref()
    }

    /// The name of this DER, which the caller has read
    /// (`super::written_names`), so that one x509-cert does not decode is
    /// compared by its prepared form too; `None` where it is no Name.
    pub(super) fn read(der: Vec<u8>) -> Option<Self> {
        let prepared = Prepared::of(&der, own_value, true)?;
        Some(Self {
            der,
            prepared: core::cell::OnceCell::from(Some(prepared)),
            openssl: core::cell::OnceCell::new(),
        })
    }

    /// This name, which is `base` and one RDN more, a nameRelativeToCRLIssuer
    /// whose attributes are `written` in that order: OpenSSL appends each as
    /// an RDN of its own (`ossl_dist_point_name_full`, `v3_crld.c:535-558`).
    pub(super) fn relative_to(self, base: &Self, written: &[u8]) -> Self {
        let form = base.openssl_form().zip(rdns_apart(written));
        let form = form.map(|(base, rdns)| Rc::from([base, &rdns].concat()));
        let form = form.filter(|form: &Rc<[u8]>| self.prepared_octets() != Some(&**form));
        Self {
            openssl: core::cell::OnceCell::from(form),
            ..self
        }
    }

    /// The name as DER, exactly as given.
    pub(crate) fn der(&self) -> &[u8] {
        &self.der
    }

    /// Whether the two are the same name as OpenSSL compares them. The
    /// comparison is an equivalence: equal exactly when `key` is.
    pub(crate) fn matches(&self, other: &Self) -> bool {
        self.der == other.der
            || match (self.prepared(), other.prepared()) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            }
    }

    /// The prepared form as OpenSSL reads the name, where that is another than
    /// rssig's: `X509_NAME_cmp` finds two names equal exactly when these, or
    /// rssig's for a name that has none, are equal. A name that does not
    /// decode has none, and matches only its own bytes here too.
    pub(super) fn openssl(&self) -> Option<&[u8]> {
        let read = || {
            let own = self.prepared().filter(|own| !own.1)?;
            let form = Prepared::of(&self.der, openssl_value, false)?.0;
            (form != own.0).then_some(form)
        };
        self.openssl.get_or_init(read).as_deref()
    }

    /// [`Self::openssl`], or rssig's form for a name OpenSSL reads alike.
    pub(super) fn openssl_form(&self) -> Option<&[u8]> {
        self.openssl().or_else(|| self.prepared_octets())
    }

    /// [`Self::octets`] of the name as OpenSSL reads it, in parts.
    pub(super) fn openssl_parts(&self) -> [&[u8]; 2] {
        match self.openssl() {
            Some(form) => [&[0], form],
            None => self.parts(),
        }
    }

    /// Whether the two `match`, or OpenSSL finds them equal.
    pub(super) fn openssl_matches(&self, other: &Self) -> bool {
        self.matches(other) || self.openssl_parts() == other.openssl_parts()
    }

    /// What tells whether another name begins with this one, or this one with
    /// it ([`NamePrefix`]); `None` for a name that does not decode.
    pub(super) fn prefix(&self) -> Option<NamePrefix> {
        Some(NamePrefix {
            own: self.prepared()?.0.clone(),
            openssl: self.openssl().map(Rc::from),
        })
    }

    /// Whether each value is text and each RDN has one attribute. OpenSSL
    /// `match`es two such names exactly when they do here. It finds more values
    /// equal that compare here by their bytes, drops an RDN without attributes,
    /// and appends a CRL
    /// issuer-relative name of several attributes as an RDN each (CRL-010).
    pub(super) fn plain(&self) -> bool {
        self.prepared().is_some_and(|prepared| prepared.1)
    }

    /// A key equal for two names exactly when they `match`: the prepared
    /// RDNs of a name that has them, else its bytes, which then match only
    /// themselves. For a map of names as a path compares them
    /// (`rdp::usage_steers_the_path`).
    pub(crate) fn key(&self) -> NameKey {
        match self.prepared() {
            Some(prepared) => NameKey::Prepared(prepared.clone()),
            None => NameKey::Bytes(self.der.clone()),
        }
    }

    /// [`Self::key`] as octets, equal exactly when `key` is: a mark for each of
    /// its two kinds, then the prepared form or the bytes.
    pub(super) fn octets(&self) -> Vec<u8> {
        self.parts().concat()
    }

    /// [`Self::octets`], in parts.
    fn parts(&self) -> [&[u8]; 2] {
        match self.prepared() {
            Some(prepared) => [&[0], &prepared.0],
            None => [&[1], &self.der],
        }
    }

    /// The SHA-256 of [`Self::octets`], equal for two names exactly when they
    /// `match`.
    pub(super) fn digest(&self) -> NameDigest {
        NameDigest(Sha256::digest(self.octets()).into())
    }

    /// The SHA-256 of the name's octets as OpenSSL reads it, which two names
    /// that match share, and two that only OpenSSL finds equal.
    pub(super) fn openssl_digest(&self) -> NameDigest {
        NameDigest(Sha256::digest(self.openssl_parts().concat()).into())
    }

    /// Its digests, which tell how it compares with another name without
    /// reading either again.
    pub(super) fn digests(&self) -> NameDigests {
        NameDigests {
            name: self.digest(),
            openssl: self.openssl_digest(),
            octets: crate::crypto::Hash::Sha256.digest(&self.der),
        }
    }

    /// The octets it holds, for a test that bounds them.
    #[cfg(test)]
    pub(super) fn kept(&self) -> usize {
        let prepared = self.prepared.get().and_then(Option::as_ref);
        let openssl = self.openssl.get().and_then(Option::as_ref);
        self.der.capacity()
            + prepared.map_or(0, |prepared| prepared.0.len())
            + openssl.map_or(0, |form| form.len())
    }

    /// The prepared form, of a name that has one.
    pub(super) fn prepared_octets(&self) -> Option<&[u8]> {
        self.prepared().map(|prepared| &*prepared.0)
    }
}

/// A name's prepared form, and OpenSSL's where that is another, to compare its
/// leading RDNs with a directoryName constraint (PATH-022). Each RDN's octets
/// say how long they are ([`write_rdn`]), so one form begins with another
/// exactly when the name's leading RDNs are the other's.
pub(super) struct NamePrefix {
    own: Rc<[u8]>,
    openssl: Option<Rc<[u8]>>,
}

impl NamePrefix {
    /// Whether the name has no RDN.
    pub(super) fn is_empty(&self) -> bool {
        self.own.is_empty()
    }

    /// Whether the leading RDNs of the name `match` those of `base`, all of
    /// them.
    pub(super) fn begins_with(&self, base: &Self) -> bool {
        self.own.starts_with(&base.own)
    }

    /// [`Self::begins_with`], or OpenSSL finds it so (`nc_dn`,
    /// `crypto/x509/v3_ncons.c:609-627`).
    pub(super) fn openssl_begins_with(&self, base: &Self) -> bool {
        let form = |name: &Self| name.openssl.clone().unwrap_or_else(|| name.own.clone());
        self.begins_with(base) || form(self).starts_with(&form(base))
    }
}

/// A name's digest ([`CanonicalName::digest`], [`CanonicalName::openssl_digest`]),
/// so that a name is looked up among many without comparing names as long as a
/// certificate (LIMIT-T048).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct NameDigest([u8; 32]);

impl NameDigest {
    /// [`CanonicalName::digest`] of the name of this DER, of which no more than one
    /// RDN is held decoded or prepared (LIMIT-T068): a name decoded whole takes
    /// up to 37 times its octets.
    pub(crate) fn of(der: &[u8]) -> Self {
        let mut prepared = Sha256::new_with_prefix([0]);
        let written = crate::universal_string::compared_name_decodes(der)
            .then(|| prepare(der, own_value, true, &mut |part| prepared.update(part)))
            .flatten();
        let digest = match written {
            Some(_) => prepared,
            None => return Self::of_octets(der),
        };
        Self(digest.finalize().into())
    }

    /// The digest of a name that matches its own octets alone.
    fn of_octets(der: &[u8]) -> Self {
        let octets = Sha256::new_with_prefix([1]).chain_update(der);
        Self(octets.finalize().into())
    }

    /// [`Self::of`] the issuer a SignerInfo or its signer's certificate names
    /// (CMS-003), but that a name with a value of a type OpenSSL refuses, as
    /// a VisibleString, matches its own octets alone: of a certificate's, those
    /// `name_der` gives, each RDN in DER order.
    pub(crate) fn of_signer(der: &[u8]) -> Self {
        /// Those of `B_ASN1_PRINTABLE` (`include/openssl/asn1.h.in:498`), but
        /// for the reserved and rare ones it calls unknown.
        const READ: [u8; 9] = [
            BIT_STRING,
            UTF8_STRING,
            0x12, // NumericString
            PRINTABLE_STRING,
            TELETEX_STRING,
            IA5_STRING,
            UNIVERSAL_STRING,
            BMP_STRING,
            0x30, // SEQUENCE
        ];
        if crate::universal_string::name_holds_only(der, &READ) {
            return Self::of(der);
        }
        Self::of_octets(der)
    }
}

/// A name's digests: as names match, as OpenSSL finds them equal, and of its
/// DER alone (LIMIT-T078).
pub(super) struct NameDigests {
    pub(super) name: NameDigest,
    pub(super) openssl: NameDigest,
    /// The SHA-256 of its DER.
    pub(super) octets: Vec<u8>,
}

#[cfg(test)]
impl NameDigests {
    /// The octets it holds outside itself, for a test that bounds them.
    pub(super) fn kept(&self) -> usize {
        self.octets.capacity()
    }
}

/// Octet strings to look others up in, sorted, in one run: one CRL or one
/// certificate can have as many names as it is long, and a box for each would
/// take many times its octets (LIMIT-T018).
#[derive(Default)]
pub(super) struct Sorted {
    octets: Vec<u8>,
    /// Where each string ends in `octets`.
    ends: Vec<usize>,
}

impl Sorted {
    /// `strings`, which are sorted.
    pub(super) fn of<'s>(strings: impl Iterator<Item = &'s [u8]>) -> Self {
        let mut sorted = Self::default();
        for string in strings {
            sorted.octets.extend(string);
            sorted.ends.push(sorted.octets.len());
        }
        sorted.octets.shrink_to_fit();
        sorted.ends.shrink_to_fit();
        sorted
    }

    /// `strings` sorted, each once. They are gathered in one run too, as an
    /// allocation for each, until they are sorted, would hold many times the
    /// octets of short ones (LIMIT-T054).
    pub(super) fn once<S: AsRef<[u8]>>(strings: impl IntoIterator<Item = S>) -> Self {
        let mut gathered = Self::default();
        for string in strings {
            gathered.push(string.as_ref());
        }
        gathered.sorted()
    }

    /// Adds `string` last, whatever its order: [`Self::sorted`] follows.
    pub(super) fn push(&mut self, string: &[u8]) {
        self.octets.extend(string);
        self.ends.push(self.octets.len());
    }

    /// What was pushed, sorted, each once.
    pub(super) fn sorted(self) -> Self {
        let mut order: Vec<usize> = (0..self.len()).collect();
        order.sort_unstable_by(|&a, &b| self.get(a).cmp(self.get(b)));
        order.dedup_by(|a, b| self.get(*a) == self.get(*b));
        Self::of(order.iter().map(|&at| self.get(at)))
    }

    pub(super) fn len(&self) -> usize {
        self.ends.len()
    }

    pub(super) fn get(&self, at: usize) -> &[u8] {
        let start = at.checked_sub(1).map_or(0, |before| self.ends[before]);
        &self.octets[start..self.ends[at]]
    }

    /// Every string.
    pub(super) fn iter(&self) -> impl Iterator<Item = &[u8]> {
        (0..self.len()).map(|at| self.get(at))
    }

    /// Where the string `parts` make, one after the other, stands: the place
    /// of the first of it, if any, by a binary search.
    pub(super) fn find(&self, parts: &[&[u8]]) -> Option<usize> {
        let (mut from, mut to) = (0, self.len());
        while from < to {
            let middle = from + (to - from) / 2;
            #[cfg(test)]
            super::counts::add(&super::counts::CRL_NAMES_COMPARED, 1);
            if compare(self.get(middle), parts).is_lt() {
                from = middle + 1;
            } else {
                to = middle;
            }
        }
        (from < self.len() && compare(self.get(from), parts).is_eq()).then_some(from)
    }

    /// Whether a string is in both: the shorter list's are looked up in the
    /// longer.
    pub(super) fn meets(&self, other: &Self) -> bool {
        let (few, many) = if self.len() <= other.len() {
            (self, other)
        } else {
            (other, self)
        };
        few.iter().any(|string| many.find(&[string]).is_some())
    }

    /// The octets it holds, for a test that bounds them.
    #[cfg(test)]
    pub(super) fn kept(&self) -> usize {
        self.octets.capacity() + self.ends.capacity() * size_of::<usize>()
    }
}

/// `string` compared with the one `parts` make, one after the other.
fn compare(string: &[u8], parts: &[&[u8]]) -> core::cmp::Ordering {
    let mut rest = string;
    for part in parts {
        let (start, after) = rest.split_at(part.len().min(rest.len()));
        let order = start.cmp(part);
        if order.is_ne() {
            return order;
        }
        rest = after;
    }
    rest.len().cmp(&0)
}

/// Names to look others up in, by their prepared form: one is found exactly
/// when it `match`es one of them, by a binary search and not by comparing it
/// with each (LIMIT-T046). Each is held once.
pub(super) struct NameIndex(Sorted);

impl FromIterator<CanonicalName> for NameIndex {
    fn from_iter<T: IntoIterator<Item = CanonicalName>>(names: T) -> Self {
        Self(Sorted::once(names.into_iter().map(|name| name.octets())))
    }
}

impl NameIndex {
    pub(super) fn is_empty(&self) -> bool {
        self.0.len() == 0
    }

    /// Whether one of the names `match`es `name`.
    pub(super) fn holds(&self, name: &CanonicalName) -> bool {
        !self.is_empty() && self.0.find(&name.parts()).is_some()
    }

    /// The [`CanonicalName::octets`] of each.
    pub(super) fn sorted(&self) -> &Sorted {
        &self.0
    }
}

/// [`CanonicalName::key`]: the keys of each RDN in order, or the bytes of a
/// name compared by its bytes. Two such names match only when their bytes do,
/// and a name with prepared keys never matches one compared by its bytes, so
/// the two kinds never stand for one name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NameKey {
    Prepared(Prepared),
    Bytes(Vec<u8>),
}

#[cfg(test)]
impl NameKey {
    /// The octets it holds, for a test that bounds them.
    pub(super) fn kept(&self) -> usize {
        match self {
            Self::Prepared(prepared) => prepared.0.len(),
            Self::Bytes(der) => der.len(),
        }
    }
}

#[cfg(test)]
std::thread_local! {
    /// Names prepared (decoded) on this thread: what a test bounds a
    /// search's name work by (`a_search_prepares_each_distinct_name_once`).
    pub(crate) static PREPARED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// A name's prepared form as one run of octets, which every copy shares: for
/// each RDN the number of its attributes, then the sorted keys of them, each
/// value's length before it, so that no two forms are written alike and a
/// comparison is one of octets. A name of short attributes takes about as many
/// as its DER, where a list for each RDN and two for each attribute took 14
/// times that (LIMIT-T042). Beside it, whether the name is
/// [`plain`](CanonicalName::plain).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Prepared(Rc<[u8]>, bool);

impl Prepared {
    /// Of the DER of a name that was read, as [`prepare`] gives it; `None` where
    /// it is no Name.
    fn of(der: &[u8], read: fn(Node<'_>) -> Vec<u8>, empty: bool) -> Option<Self> {
        let mut out = Vec::new();
        let plain = prepare(der, read, empty, &mut |part| out.extend_from_slice(part))?;
        Some(Self(out.into(), plain))
    }
}

/// Gives `out` the prepared form of the DER of a name that was read, in order, one
/// RDN's keys held at a time, each value as `read` gives it; whether the name is
/// [`plain`](CanonicalName::plain), and `None` where it is no Name. `empty`
/// says whether an RDN without attributes stands in it: OpenSSL drops one
/// (`x509_name_canon`, `x_name.c:316-372`).
fn prepare(
    der: &[u8],
    read: fn(Node<'_>) -> Vec<u8>,
    empty: bool,
    out: &mut impl FnMut(&[u8]),
) -> Option<bool> {
    let mut plain = true;
    let mut rdns = one(der, 0x30).ok()?.body;
    while !rdns.is_empty() {
        let mut keys = keys(take(&mut rdns).ok()?.expect(0x31).ok()?.body, read)?;
        keys.sort_unstable();
        plain &= matches!(&keys[..], [(_, value)] if value[0] == 0);
        if empty || !keys.is_empty() {
            write_rdn(out, &keys);
        }
    }
    Some(plain)
}

/// Gives `out` an RDN of the attributes `keys` in a prepared form.
fn write_rdn(out: &mut impl FnMut(&[u8]), keys: &[Key]) {
    /// `count`, seven bits an octet, the last of them without the high bit.
    fn write(out: &mut impl FnMut(&[u8]), mut count: usize) {
        while count >= 0x80 {
            out(&[count as u8 | 0x80]);
            count >>= 7;
        }
        out(&[count as u8]);
    }
    write(out, keys.len());
    for part in keys.iter().flat_map(|(oid, value)| [oid, value]) {
        write(out, part.len());
        out(part);
    }
}

/// The prepared form of the attributes `rdn`, as OpenSSL reads them, each an
/// RDN of its own in the order they stand.
pub(super) fn rdns_apart(rdn: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for key in keys(rdn, openssl_value)? {
        write_rdn(&mut |part| out.extend_from_slice(part), &[key]);
    }
    Some(out)
}

/// An attribute's type and its prepared value or exact encoding.
type Key = (Vec<u8>, Vec<u8>);

/// The attributes of an RDN of these contents, in the order they stand, each
/// value as `read` gives it.
fn keys(mut rdn: &[u8], read: fn(Node<'_>) -> Vec<u8>) -> Option<Vec<Key>> {
    let mut keys: Vec<Key> = Vec::new();
    while !rdn.is_empty() {
        let mut attribute = take(&mut rdn).ok()?.expect(0x30).ok()?.body;
        let oid = take(&mut attribute).ok()?.expect(0x06).ok()?;
        let value = one(attribute, *attribute.first()?).ok()?;
        keys.push((oid.body.to_vec(), read(value)));
    }
    Some(keys)
}

/// An attribute's value in a form that is equal exactly when two values
/// match: a prepared value is marked 0, an exact encoding 1, so the two cannot
/// collide. A BMPString or UTF8String that is no Unicode text never reaches
/// here: its name does not decode (PATH-040).
fn own_value(value: Node<'_>) -> Vec<u8> {
    match prepared(value) {
        Some(text) => [&[0][..], text.as_bytes()].concat(),
        None => [&[1][..], value.full].concat(),
    }
}

/// [`own_value`] as OpenSSL reads the value (`asn1_string_canon`,
/// `x_name.c:403-480`): a PrintableString or IA5String of any octets as
/// Latin-1 text, and a BIT STRING by its [`bits`], marked 2. It refuses a name
/// that holds a VisibleString (`ASN1_PRINTABLE`), so a malformed one stays its
/// bytes; and rssig decodes no name that holds an EXTERNAL, EMBEDDED PDV or
/// CHARACTER STRING, whose inner tags OpenSSL drops (`asn1_collect`).
fn openssl_value(value: Node<'_>) -> Vec<u8> {
    match value.tag {
        PRINTABLE_STRING | IA5_STRING => {
            let text = folded(value.body.iter().map(|octet| char::from(*octet)));
            [&[0][..], text.as_bytes()].concat()
        }
        _ => match bits(value) {
            // Their count of unused bits is encoded too, but for no octets.
            Some(octets) => {
                let unused = if octets.is_empty() { 0 } else { value.body[0] };
                [&[2, unused][..], &octets].concat()
            }
            None => own_value(value),
        },
    }
}

/// The octets OpenSSL holds of a BIT STRING, the unused bits cleared
/// (`ossl_c2i_ASN1_BIT_STRING`, `a_bitstr.c`); `None` for a value of any other
/// type, or malformed.
pub(super) fn bits(value: Node<'_>) -> Option<Vec<u8>> {
    let (unused, octets) = value.body.split_first()?;
    let kept = 0xffu8.checked_shl(u32::from(*unused))?;
    let mut octets = octets.to_vec();
    if let Some(last) = octets.last_mut() {
        *last &= kept;
    }
    (value.tag == BIT_STRING).then_some(octets)
}

/// The text of a DirectoryString or IA5String value after ASCII case folding
/// and ASCII white-space compression; `None` for any other type or bytes that
/// are not valid text, which compare by exact bytes.
fn prepared(value: Node<'_>) -> Option<String> {
    let as_written = || Some(String::from(core::str::from_utf8(value.body).ok()?));
    let text: String = match value.tag {
        UTF8_STRING => as_written()?,
        // A PrintableString outside its character set is malformed.
        PRINTABLE_STRING if value.body.iter().all(|b| printable(*b)) => as_written()?,
        IA5_STRING if value.body.is_ascii() => as_written()?,
        // A VisibleString is printable ASCII (X.680 section 41.4). No issuer
        // or subject of a certificate or CRL holds one (PATH-051).
        VISIBLE_STRING if value.body.iter().all(|b| (0x20..0x7f).contains(b)) => as_written()?,
        // RFC 4518 section 2.1: a BMPString is Unicode, UCS-2 in UTF-16BE
        // units. An odd length or a surrogate unit, which is no character of
        // UCS-2, is malformed: its name does not decode (PATH-040), so none
        // reaches here; a decoded one is checked again all the same.
        BMP_STRING => {
            let bytes = value.body;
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
        // A length that is no whole number of characters or a value that is no
        // Unicode scalar value is not read at all, so none reaches here.
        UNIVERSAL_STRING => crate::universal_string::text(value.body)?,
        // RFC 4518 section 2.1 leaves the TeletexString mapping "a local
        // matter"; OpenSSL and Bouncy Castle read each byte as Latin-1.
        TELETEX_STRING => value.body.iter().map(|b| char::from(*b)).collect(),
        _ => return None,
    };
    Some(folded(text.chars()))
}

/// `text` after ASCII case folding and ASCII white-space compression. OpenSSL
/// folds ASCII white space (`ossl_isspace`: space and U+0009 to U+000D) and
/// ASCII letters only, and copies every other character as it is
/// (`x_name.c:453-471`).
fn folded(text: impl Iterator<Item = char>) -> String {
    let mut out = String::new();
    let mut gap = false;
    for c in text {
        if matches!(c, ' ' | '\t'..='\r') {
            gap = true;
            continue;
        }
        if gap && !out.is_empty() {
            out.push(' ');
        }
        gap = false;
        out.push(c.to_ascii_lowercase());
    }
    // Leading and trailing white space is dropped and each inner run is one
    // space, so a value of only white space prepares as an empty one does, as
    // OpenSSL trims both to nothing (`x_name.c:434-446`).
    out
}

/// The PrintableString character set (X.680 section 41.4).
pub(super) fn printable(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&byte)
}

#[cfg(test)]
mod tests {
    use super::CanonicalName;
    use alloc::{string::String, vec, vec::Vec};

    /// CRL-041.
    #[test]
    fn a_prepared_name_compares_alike_every_time() {
        let root = CanonicalName::new(name(&[&[(CN, UTF8, "rssig test root")]]));
        let printable = CanonicalName::new(name(&[&[(CN, PRINTABLE, "RSSIG Test Root")]]));
        let other = CanonicalName::new(name(&[&[(CN, UTF8, "another root")]]));
        let garbage = CanonicalName::new(vec![0x30, 0x00, 0x00]);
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
        assert!(!garbage.matches(&CanonicalName::new(vec![0x30, 0x00, 0x01])));
    }

    fn names_match(a: &[u8], b: &[u8]) -> bool {
        CanonicalName::new(a.to_vec()).matches(&CanonicalName::new(b.to_vec()))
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

    /// PATH-034: a UniversalString is UCS-4 text, as OpenSSL canonicalises
    /// it, so it matches the same text in another string type and another
    /// ASCII case; a value that is no whole number of characters or no
    /// Unicode scalar value does not decode and matches only its own bytes (CRL-041).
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
        // Both sides fold ASCII case and ASCII white space only, whichever
        // side holds the UniversalString, as two UTF8Strings do (CRL-T127).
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
        // Beside another attribute of its RDN, for a signer's issuer too (CMS-003).
        let organization = (&[0x55, 4, 10][..], UTF8, "o");
        let shared = name(&[&[(CN, UNIVERSAL, "\0\0\0a"), organization]]);
        for (text, matched) in [("A", true), ("b", false)] {
            let other = name(&[&[(CN, UTF8, text), organization]]);
            assert_eq!(names_match(&shared, &other), matched, "{text}");
            let [a, b] = [&shared, &other].map(|name| super::NameDigest::of_signer(name));
            assert_eq!(a == b, matched, "{text}");
        }
        // An RDN without one folds ASCII only too, in a name that has another
        // RDN with one, so the comparison is the same whatever a name holds
        // (CRL-T127; PATH-T051 asked whether it should be).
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
            &der(mixed("ZOË", "ORG"))
        ));
        assert!(!names_match(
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

    /// PATH-034, CRL-041: a value compared by its exact bytes (a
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
        assert!(!names_match(
            &universal("a\u{7f}"),
            &name_bytes(CN, VISIBLE, b"a\x7f")
        ));
        assert!(!names_match(
            &universal("a\u{1f}b"),
            &name_bytes(CN, VISIBLE, b"a\x1fb")
        ));
        assert!(names_match(
            &universal("a ~"),
            &name_bytes(CN, VISIBLE, b"A ~")
        ));
        // Octets that are UTF-8 are no more an IA5String.
        assert!(!names_match(
            &name_bytes(CN, UTF8, "\u{e9}".as_bytes()),
            &name_bytes(CN, IA5, "\u{e9}".as_bytes())
        ));
        // Bytes compare with their type, and never as a text.
        assert!(!names_match(
            &name_bytes(CN, NUMERIC, b"Acme_CA"),
            &name_bytes(CN, PRINTABLE, b"Acme_CA")
        ));
        assert!(!names_match(
            &name_bytes(CN, NUMERIC, b"1"),
            &name_bytes(CN, UTF8, b"\x12\x011")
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
            // Two RDNs, so that the order of their attributes is the file's.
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

    /// PATH-037, CRL-041, TSA-006 (CRL-T127): names compare as OpenSSL's
    /// `X509_NAME_cmp` does: the string types read as text, ASCII case and
    /// ASCII white space folded, in every RDN; a non-ASCII letter's case and a
    /// non-ASCII space left as they are; a SET OF in any order.
    #[test]
    fn names_fold_ascii_only() {
        let utf8 = name(&[&[(CN, UTF8, "rssig CA")]]);
        for (other, matched) in [
            (name(&[&[(CN, PRINTABLE, "RSSIG  ca")]]), true),
            (name(&[&[(CN, UTF8, " rssig\tca ")]]), true),
            (name(&[&[(CN, UTF8, "rssig CB")]]), false),
        ] {
            assert_eq!(names_match(&utf8, &other), matched, "{other:02x?}");
        }
        // Non-ASCII case, a non-ASCII space (U+00A0, U+3000, U+0085), and a
        // compatibility letter (KELVIN SIGN).
        for (a, b) in [
            ("zoë", "ZOË"),
            ("a\u{a0}b", "a b"),
            ("a\u{3000}b", "a b"),
            ("a\u{85}b", "a b"),
            ("k", "\u{212a}"),
        ] {
            let (a, b) = (name(&[&[(CN, UTF8, a)]]), name(&[&[(CN, UTF8, b)]]));
            assert!(!names_match(&a, &b));
        }
        // ASCII case beside a non-ASCII letter still folds.
        assert!(names_match(
            &name(&[&[(CN, UTF8, "Zoë CA")]]),
            &name(&[&[(CN, UTF8, "zoë ca")]])
        ));
        // A UniversalString of the same text, ASCII-folded either way.
        let universal = name_bytes(CN, UNIVERSAL, &[0, 0, 0, b'R', 0, 0, 0, b'A']);
        assert!(names_match(&universal, &name(&[&[(CN, UTF8, "ra")]])));
        // A multi-valued RDN in either order; RDNs only in order.
        let set = |first, second| name(&[&[first, second]]);
        assert!(names_match(
            &set((CN, UTF8, "a"), (O, UTF8, "b")),
            &set((O, PRINTABLE, "B"), (CN, UTF8, "A"))
        ));
        assert!(!names_match(
            &name(&[&[(CN, UTF8, "a")], &[(O, UTF8, "b")]]),
            &name(&[&[(O, UTF8, "b")], &[(CN, UTF8, "a")]])
        ));
    }

    /// PATH-040 (PATH-T057): OpenSSL refuses a name holding a BMPString or
    /// UTF8String value that is no Unicode text (an odd length, a surrogate
    /// unit, bytes that are not UTF-8), and so does rssig's decoder, so the
    /// comparison folds nothing in such a name, read only to be compared (an
    /// extension's directoryName, a refused CRL's claimed issuer): it matches
    /// only a name of its own bytes, so the same name in another ASCII case
    /// elsewhere, or with its SET OF in another order, is another name.
    #[test]
    fn a_name_with_a_value_that_is_no_unicode_text_does_not_decode_and_matches_only_its_bytes() {
        let attribute =
            |oid: &[u8], tag: u8, value: &[u8]| tlv(0x30, &[tlv(6, oid), tlv(tag, value)].concat());
        for value in [
            vec![BMP, 0xd8, 0x00],
            vec![BMP, 0x00, 0x61, 0x62],
            vec![UTF8, 0xff, 0x61],
        ] {
            let bad = attribute(CN, value[0], &value[1..]);
            let named = |organization: &[u8], sorted: bool| {
                let other = attribute(O, UTF8, organization);
                let set = if sorted {
                    [other, bad.clone()].concat()
                } else {
                    [bad.clone(), other].concat()
                };
                tlv(0x30, &tlv(0x31, &set))
            };
            let a = named(b"rssig", false);
            assert!(
                crate::universal_string::name_from_der(&a).is_err(),
                "{value:02x?}"
            );
            assert!(names_match(&a, &a.clone()), "{value:02x?}");
            for other in [named(b"RSSIG", false), named(b"rssig", true)] {
                assert!(!names_match(&a, &other), "{value:02x?}");
                assert_ne!(
                    CanonicalName::new(a.clone()).key(),
                    CanonicalName::new(other).key()
                );
            }
        }
    }

    /// PATH-037: `CanonicalName::key` is equal for two names exactly when
    /// they match, so a map keyed by it finds every name a path would take.
    /// The comparison is an equivalence, whatever string types the names
    /// hold (CRL-T127): the CRL prefilter (`TrustStore::applicable_crls`)
    /// keeps only CRLs matching a subject on the chain, so a CRL matching a
    /// certificate's issuer field must match its issuer's subject. Where the
    /// old comparison was not transitive (a UniversalString RDN beside
    /// Unicode-folded ones) is in the list.
    #[test]
    fn a_canonical_key_is_equal_exactly_when_names_match() {
        let ucs4 = |text: &str| -> Vec<u8> {
            text.chars()
                .flat_map(|c| u32::from(c).to_be_bytes())
                .collect()
        };
        // A name of a UTF8String CN RDN and then an O RDN of `tag`.
        let mixed = |common_name: &str, tag: u8, organization: &[u8]| {
            [
                name(&[&[(CN, UTF8, common_name)]]),
                name_bytes(O, tag, organization),
            ]
            .map(|rdn| rdn[2..].to_vec())
            .concat()
        };
        let mixed = |common_name: &str, tag: u8, organization: &[u8]| {
            tlv(0x30, &mixed(common_name, tag, organization))
        };
        let names = [
            name(&[&[(CN, UTF8, "rssig CA")]]),
            name(&[&[(CN, PRINTABLE, "RSSIG CA")]]),
            name(&[&[(CN, UTF8, "  rssig   ca ")]]),
            name(&[&[(CN, UTF8, "rssig CB")]]),
            name(&[&[(CN, UTF8, "zoë")]]),
            name(&[&[(CN, UTF8, "ZOË")]]),
            name(&[&[(CN, UTF8, "Zoë")]]),
            name_bytes(CN, UNIVERSAL, &ucs4("ZOË")),
            name_bytes(CN, UNIVERSAL, &ucs4("Zoë")),
            name_bytes(CN, UNIVERSAL, &ucs4("rssig ca")),
            name_bytes(CN, TELETEX, b"Zo\xeb"),
            name_bytes(CN, TELETEX, b"ZO\xcb"),
            name_bytes(CN, UTF8, "a\u{a0}b".as_bytes()),
            name_bytes(CN, UTF8, b"a b"),
            mixed("ZOË", UNIVERSAL, &ucs4("org")),
            mixed("Zoë", UNIVERSAL, &ucs4("ORG")),
            mixed("zoë", UTF8, b"ORG"),
            mixed("Zoë", UTF8, b"org"),
            name_bytes(CN, BMP, &[0, b'r']),
            name_bytes(CN, BMP, &[0, b'R']),
            name_bytes(CN, BMP, &[0xd8, 0]),
            vec![0x30, 0x00, 0x00],
            vec![0x30, 0x00, 0x01],
        ];
        let prepared: Vec<_> = names
            .iter()
            .map(|der| super::CanonicalName::new(der.clone()))
            .collect();
        for (a, x) in names.iter().zip(&prepared) {
            for (b, y) in names.iter().zip(&prepared) {
                assert_eq!(x.key() == y.key(), x.matches(y), "{a:02x?} {b:02x?}");
                assert_eq!(x.digest() == y.digest(), x.matches(y), "{a:02x?} {b:02x?}");
                assert_eq!(super::NameDigest::of(b), y.digest(), "{b:02x?}");
                for z in &prepared {
                    if x.matches(y) && y.matches(z) {
                        assert!(x.matches(z), "{a:02x?} {b:02x?} {:02x?}", z.der());
                    }
                }
            }
        }
        // `NameIndex` finds a name exactly when it matches one it holds, one
        // among many as one alone; names of the same attributes in other RDNs,
        // or of the same text split elsewhere, are among those it tells apart.
        const ARC: &[u8] = &[0x2a, 3, 4];
        // A name of one attribute whose value is `count` octets of text.
        let text_of =
            |count: usize| super::super::rssig_path::tests::forge::name(&"a".repeat(count));
        // A name of one RDN of type ARC for each of `values`.
        let of_arcs = |values: &[&str]| {
            use super::super::rssig_path::tests::forge::tlv;
            let rdn = |value: &&str| {
                let attribute = [tlv(6, ARC), tlv(UTF8, value.as_bytes())].concat();
                tlv(0x31, &tlv(0x30, &attribute))
            };
            tlv(0x30, &values.iter().flat_map(rdn).collect::<Vec<_>>())
        };
        // One RDN of 121 `b`, and its 128 octets in the prepared form.
        let b = "b".repeat(121);
        let of_b = alloc::format!("\u{1}\u{3}*\u{3}\u{4}z\0{b}");
        // The prepared form by hand, a length of one octet, of two and of three.
        for (count, length) in [
            (126, &[127][..]),
            (200, &[0xc9, 1]),
            (16_384, &[0x81, 0x80, 1]),
        ] {
            let text = alloc::vec![b'a'; count];
            let form = [&[1, 3, 0x55, 4, 3][..], length, &[0], &text].concat();
            let name = super::CanonicalName::new(text_of(count));
            assert_eq!(name.prepared_octets(), Some(&form[..]));
        }
        let split = [
            name(&[&[(CN, UTF8, "a"), (O, UTF8, "b")]]),
            name(&[&[(CN, UTF8, "a")], &[(O, UTF8, "b")]]),
            name(&[&[(O, UTF8, "b")], &[(CN, UTF8, "a")]]),
            name(&[&[(CN, UTF8, "ab")], &[(O, UTF8, "")]]),
            // Two values of one RDN whose octets, types included, run on alike.
            name(&[&[(ARC, UTF8, "a*\u{3}\u{4}\0b"), (ARC, UTF8, "c")]]),
            name(&[&[(ARC, UTF8, "a"), (ARC, UTF8, "b*\u{3}\u{4}\0c")]]),
            name(&[&[(CN, UTF8, "a")]]),
            name(&[]),
            // Lengths of one octet and of two, and counts of them, in the
            // prepared form (`Prepared`).
            of_arcs(&["a", &b, &b]),
            // The same octets, were a length written as its last eight bits.
            of_arcs(&[&alloc::format!("a{of_b}{of_b}")]),
            text_of(125),
            text_of(126),
            text_of(127),
            text_of(128),
            text_of(16_382),
            text_of(16_383),
            text_of(16_384),
            big_name(&[(CN, UTF8, "a"); 127]),
            big_name(&[(CN, UTF8, "a"); 128]),
            big_name(&[(CN, UTF8, "a"); 129]),
            Vec::new(),
            // Not a name: its one octet is all the key of the name of no RDN
            // is, but for the mark of its kind.
            vec![0],
        ]
        .map(super::CanonicalName::new);
        for (i, x) in split.iter().enumerate() {
            for (j, y) in split.iter().enumerate() {
                assert_eq!(x.matches(y), i == j, "{x:02x?} {y:02x?}");
                assert_eq!(x.digest() == y.digest(), i == j, "{x:02x?} {y:02x?}");
                assert_eq!(super::NameDigest::of(y.der()), y.digest(), "{y:02x?}");
            }
        }
        let all: Vec<_> = prepared.iter().chain(&split).collect();
        for x in &all {
            let one = super::NameIndex::from_iter([(*x).clone()]);
            let others = |y: &&&super::CanonicalName| !y.matches(x);
            let rest: super::NameIndex = all.iter().filter(others).map(|y| (*y).clone()).collect();
            for y in &all {
                assert_eq!(one.holds(y), x.matches(y), "{x:02x?} {y:02x?}");
                assert_eq!(rest.holds(y), !x.matches(y), "{x:02x?} {y:02x?}");
                let y_alone = super::NameIndex::from_iter([(*y).clone()]);
                for (a, b) in [(&rest, &y_alone), (&y_alone, &rest)] {
                    assert_eq!(
                        a.sorted().meets(b.sorted()),
                        !x.matches(y),
                        "{x:02x?} {y:02x?}"
                    );
                }
            }
        }
        assert!(!super::NameIndex::from_iter([]).holds(split.last().unwrap()));
        // The pairs the old comparison linked across a UniversalString one
        // way only are now one name or two, both ways.
        assert!(prepared[6].matches(&prepared[8]));
        assert!(!prepared[5].matches(&prepared[8]));
        assert!(prepared[15].matches(&prepared[17]));
        assert!(!prepared[14].matches(&prepared[15]));
    }

    #[test]
    fn a_name_of_an_extension_with_a_padded_oid_is_compared_by_its_prepared_form() {
        // 2.5.4 and then 3 with a padding octet before it; 1.2.3, of two octets.
        for oid in [&[0x55, 4, 0x80, 3][..], &[0x2a, 3]] {
            let (a, b) = (
                name(&[&[(oid, UTF8, "Acme")]]),
                name(&[&[(oid, PRINTABLE, "ACME")]]),
            );
            assert!(names_match(&a, &b), "{oid:02x?}");
            assert_eq!(
                super::NameDigest::of(&a),
                super::NameDigest::of(&b),
                "{oid:02x?}"
            );
            let prefix = |der: &[u8]| CanonicalName::new(der.to_vec()).prefix().unwrap();
            assert!(prefix(&a).begins_with(&prefix(&b)), "{oid:02x?}");
            // Beside a UniversalString, in either order of the two (PATH-034).
            let beside = [(oid, UTF8, "Acme"), (CN, 0x1c, "\0\0\0A")];
            let reversed = [(CN, UTF8, "a"), (oid, PRINTABLE, "ACME")];
            assert!(
                names_match(&name(&[&beside]), &name(&[&reversed])),
                "{oid:02x?}"
            );
            // The OID it is without the padding is another.
            let plain = name(&[&[(CN, UTF8, "Acme")]]);
            assert!(!names_match(&a, &plain), "{oid:02x?}");
            assert_ne!(
                super::NameDigest::of(&a),
                super::NameDigest::of(&plain),
                "{oid:02x?}"
            );
        }
    }

    #[test]
    fn names_match_as_openssl_compares_them() {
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
        // Non-ASCII text does not fold (CRL-T127).
        assert!(!names_match(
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
        // A value of only spaces is empty, however many, as OpenSSL trims it.
        assert!(names_match(
            &name(&[&[(CN, UTF8, "   ")]]),
            &name(&[&[(CN, PRINTABLE, " ")]])
        ));
        assert!(names_match(
            &name(&[&[(CN, UTF8, "   ")]]),
            &name(&[&[(CN, UTF8, "")]])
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
            &name(&[&[(CN, UTF8, "zoë ca")]])
        ));
        assert!(!names_match(
            &teletex(b"Zo\xeb  CA"),
            &name(&[&[(CN, UTF8, "ZOË ca")]])
        ));
        // U+00A0 (byte 0xa0) is no space, and a different letter is another
        // name.
        assert!(!names_match(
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
        assert!(names_match(&bmp("ZOË"), &name(&[&[(CN, UTF8, "zOË")]])));
        assert!(!names_match(&bmp("ZOË"), &name(&[&[(CN, UTF8, "zoë")]])));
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
