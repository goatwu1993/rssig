//! Putting the attributes of a relative distinguished name in DER order before
//! `der` reads them (LIMIT-T051).
//!
//! An RDN is a SET OF, and `der` 0.7 sorts the members of one by insertion as
//! it decodes them (`der_sort`, `src/asn1/set_of.rs`): an RDN whose attributes
//! are in no order takes time quadratic in their count, minutes for one that
//! OpenSSL reads in a moment. [`put_in_order`] sorts them first, in n log n, in
//! a copy that the decoder alone reads, as Bouncy Castle came to sort a SET
//! (`ASN1Set.java:473-506`). What is decoded is the same:
//!
//! - `der` orders attributes by their tag, length, type and value, each as its
//!   octets are, and reads only minimal lengths, so its order is that of the
//!   attributes' octets.
//! - An RDN is put in order only when each of its attributes decodes; in any
//!   other, `der` fails at the first that does not, before it sorts. Nothing
//!   changes length, so an error names the octet it did. A repeated attribute
//!   stays one, which `der` refuses and the engine's own readers of an RDN keep
//!   (PATH-048).
//!
//! `der` sorts an RDN before it reads what comes after it, so the walk to the
//! RDNs asks nothing of the rest: it takes one element after another, however
//! many there are, and stops only where one is not whole, as `der` does. `der`
//! also skips a context-specific field whose number is under the one it wants
//! and looks on, and reads a field that is not marked constructed before it
//! refuses it, so a field is known by its number alone, wherever it stands. An
//! RDN that `der` never comes to may be put in order too, which nothing sees.
//!
//! An x400Address, which x509-cert has no choice for, is read from that copy
//! too, as an iPAddress (`readable`, PATH-013).
//!
//! The octets rssig hashes, verifies, compares and reports are the file's, not
//! this copy's: only the names' decoders (`crate::universal_string`) and this
//! module's readers of an extension's value read it.
#[cfg(feature = "verify-core")]
use alloc::borrow::Cow;
use alloc::vec::Vec;

use crate::der::{Node, take};
use crate::universal_string::{PLACEHOLDER, UNIVERSAL_STRING, text};
#[cfg(feature = "verify-core")]
use crate::x509_model::extensions::{
    AuthorityKeyIdentifier, CrlDistributionPoints, DistributionPointName, GeneralName,
    IssuerAltName, IssuingDistributionPoint, NameConstraints, RelativeDistinguishedName,
    SubjectAltName,
};

/// What an encoding holds, which says where its names are.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Shape {
    Certificate,
    #[cfg(feature = "verify-core")]
    Crl,
    #[cfg(feature = "verify-core")]
    Name,
    /// A Name that is compared, its attributes those of one in an extension.
    #[cfg(feature = "verify-core")]
    ComparedName,
    #[cfg(feature = "verify-core")]
    GeneralName,
    /// A subjectAltName.
    #[cfg(feature = "verify-core")]
    GeneralNames,
    #[cfg(feature = "verify-core")]
    IssuerAltNames,
    #[cfg(feature = "verify-core")]
    NameConstraints,
    #[cfg(feature = "verify-core")]
    DistributionPoints,
    #[cfg(feature = "verify-core")]
    IssuingPoint,
    #[cfg(feature = "verify-core")]
    AuthorityKey,
}

/// Writes in `copy`, which is made from `der` when there is none yet, each RDN
/// of `der` as `der` 0.7 reads it: a UniversalString value under its stand-in
/// tag (`crate::universal_string`), then the attributes in order.
pub(crate) fn make_readable(der: &[u8], shape: Shape, copy: &mut Option<Vec<u8>>) {
    each_rdn(der, shape, &mut |rdn| {
        if !retag(der, rdn, (UNIVERSAL_STRING, PLACEHOLDER), shape, copy) {
            put_in_order(der, rdn, shape, copy);
        }
    });
}

/// `der`, an encoding of `shape` written from what [`make_readable`] had read,
/// with each UniversalString under its own tag and its RDN in the order of that.
#[cfg(feature = "verify-core")]
pub(crate) fn restored(der: Vec<u8>, shape: Shape) -> Vec<u8> {
    let mut copy = None;
    each_rdn(&der, shape, &mut |rdn| {
        retag(&der, rdn, (PLACEHOLDER, UNIVERSAL_STRING), shape, &mut copy);
    });
    copy.unwrap_or(der)
}

/// Gives each value of the RDN `rdn` of `der` that is the text of a
/// UniversalString under the tag `from` the tag `to`, and puts the RDN in order
/// by it. Whether there was one.
fn retag(
    der: &[u8],
    rdn: &[u8],
    (from, to): (u8, u8),
    shape: Shape,
    copy: &mut Option<Vec<u8>>,
) -> bool {
    let start = offset(der, rdn);
    let mut any = false;
    for value in elements(rdn).filter_map(value_of) {
        if value.tag == from && text(value.body).is_some() {
            copy.get_or_insert_with(|| der.to_vec())[offset(der, value.full)] = to;
            any = true;
        }
    }
    if any && let Some(copy) = copy {
        let rdn = &mut copy[start..start + rdn.len()];
        // `der` has no UniversalString, so cannot say that one decodes; what it
        // wrote does.
        if let Some(attributes) = sorted(rdn, (to == PLACEHOLDER).then_some(shape)) {
            let attributes = attributes.concat();
            rdn.copy_from_slice(&attributes);
        }
    }
    any
}

/// The value of an attribute that is a type and a value.
fn value_of(attribute: Node<'_>) -> Option<Node<'_>> {
    let mut parts = attribute.expect(0x30).ok()?.body;
    take(&mut parts).ok()?;
    let value = take(&mut parts).ok()?;
    parts.is_empty().then_some(value)
}

/// The offset of `part`, a sub-slice, in `whole`.
fn offset(whole: &[u8], part: &[u8]) -> usize {
    part.as_ptr() as usize - whole.as_ptr() as usize
}

/// Writes the attributes of the RDN `rdn` of `der` in order, when they are not.
fn put_in_order(der: &[u8], rdn: &[u8], shape: Shape, copy: &mut Option<Vec<u8>>) {
    if let Some(attributes) = sorted(rdn, Some(shape)) {
        let mut at = offset(der, rdn);
        let copy = copy.get_or_insert_with(|| der.to_vec());
        for attribute in attributes {
            copy[at..at + attribute.len()].copy_from_slice(attribute);
            at += attribute.len();
        }
    }
}

/// The attributes of an RDN of these contents in DER order; `None` when they
/// are in it, or, given a `shape`, when one does not decode as the type that is
/// read by.
fn sorted(rdn: &[u8], shape: Option<Shape>) -> Option<Vec<&[u8]>> {
    let (mut count, mut in_order) = (0usize, true);
    let (mut rest, mut before) = (rdn, &[][..]);
    while !rest.is_empty() {
        let attribute = take(&mut rest).ok()?.full;
        in_order &= before <= attribute;
        before = attribute;
        count += 1;
    }
    if in_order {
        return None;
    }
    // As many as there are: a list that grew would take twice the room.
    let mut attributes = Vec::with_capacity(count);
    attributes.extend(elements(rdn).map(|attribute| attribute.full));
    let decodes = |attribute: &&[u8]| shape.is_none_or(|shape| attribute_decodes(attribute, shape));
    if !attributes.iter().all(decodes) {
        return None;
    }
    attributes.sort_unstable();
    Some(attributes)
}

/// Whether `der` decodes as an attribute of a name in `shape`: one in an
/// extension or a GeneralName, and so one that is compared, may have a padded
/// OID (`x509_model::extensions`).
fn attribute_decodes(der: &[u8], shape: Shape) -> bool {
    use ::der::Decode;
    match shape {
        Shape::Certificate => crate::x509_model::AttributeTypeAndValue::from_der(der).is_ok(),
        #[cfg(feature = "verify-core")]
        Shape::Crl | Shape::Name => crate::x509_model::AttributeTypeAndValue::from_der(der).is_ok(),
        #[cfg(feature = "verify-core")]
        _ => crate::x509_model::extensions::AttributeTypeAndValue::from_der(der).is_ok(),
    }
}

/// The elements of `body` up to the first that is not whole.
fn elements(mut body: &[u8]) -> impl Iterator<Item = Node<'_>> {
    core::iter::from_fn(move || {
        if body.is_empty() {
            return None;
        }
        take(&mut body).ok()
    })
}

/// What the walk to the names of an encoding comes to.
#[derive(Clone, Copy)]
enum Part<'a> {
    /// The contents of an RDN.
    Rdn(&'a [u8]),
    /// A GeneralName that is no directoryName.
    #[cfg(feature = "verify-core")]
    Other(Node<'a>),
}

/// Calls `visit` on the contents of each RDN of `der`.
fn each_rdn<'a>(der: &'a [u8], shape: Shape, visit: &mut impl FnMut(&'a [u8])) {
    each_part(der, shape, &mut |part| match part {
        Part::Rdn(rdn) => visit(rdn),
        #[cfg(feature = "verify-core")]
        Part::Other(_) => {}
    });
}

/// Calls `visit` on each [`Part`] of `der`.
fn each_part<'a>(der: &'a [u8], shape: Shape, visit: &mut impl FnMut(Part<'a>)) {
    let Some(top) = elements(der).next() else {
        return;
    };
    match shape {
        // [0] version, serial, signature, issuer, validity, subject.
        Shape::Certificate => {
            let tbs = elements(top.body).next();
            let mut fields = elements(tbs.map_or(&[], |tbs| tbs.body))
                .enumerate()
                .filter(|(at, field)| *at > 0 || field.tag != 0xa0)
                .map(|(_, field)| field);
            for name in [fields.nth(2), fields.nth(1)].into_iter().flatten() {
                each_of_name(name, visit);
            }
        }
        // version, signature, issuer.
        #[cfg(feature = "verify-core")]
        Shape::Crl => {
            let tbs = elements(top.body).next();
            if let Some(name) = elements(tbs.map_or(&[], |tbs| tbs.body)).nth(2) {
                each_of_name(name, visit);
            }
        }
        #[cfg(feature = "verify-core")]
        Shape::Name | Shape::ComparedName => each_of_name(top, visit),
        #[cfg(feature = "verify-core")]
        Shape::GeneralName => each_of_general_name(top, visit),
        #[cfg(feature = "verify-core")]
        Shape::GeneralNames | Shape::IssuerAltNames => each_of_general_names(top, visit),
        // [0] and [1], each of subtrees that begin with a GeneralName.
        #[cfg(feature = "verify-core")]
        Shape::NameConstraints => {
            for subtree in elements(top.body)
                .filter(|field| matches!(number(field), Some(0 | 1)))
                .flat_map(|subtrees| elements(subtrees.body))
            {
                if let Some(base) = elements(subtree.body).next() {
                    each_of_general_name(base, visit);
                }
            }
        }
        // Each [0] distributionPoint, [1] reasons, [2] cRLIssuer.
        #[cfg(feature = "verify-core")]
        Shape::DistributionPoints => {
            for field in elements(top.body).flat_map(|point| elements(point.body)) {
                match number(&field) {
                    Some(0) => each_of_point_name(field, visit),
                    Some(2) => each_of_general_names(field, visit),
                    _ => {}
                }
            }
        }
        // [0] distributionPoint, then flags and reasons.
        #[cfg(feature = "verify-core")]
        Shape::IssuingPoint => elements(top.body)
            .filter(|field| number(field) == Some(0))
            .for_each(|field| each_of_point_name(field, visit)),
        // [0] keyIdentifier, [1] authorityCertIssuer, [2] its serial number.
        #[cfg(feature = "verify-core")]
        Shape::AuthorityKey => elements(top.body)
            .filter(|field| number(field) == Some(1))
            .for_each(|field| each_of_general_names(field, visit)),
    }
}

/// The number of a context-specific field, marked constructed or not.
#[cfg(feature = "verify-core")]
fn number(field: &Node<'_>) -> Option<u8> {
    (field.tag & 0xc0 == 0x80).then_some(field.tag & 0x1f)
}

fn each_of_name<'a>(name: Node<'a>, visit: &mut impl FnMut(Part<'a>)) {
    if name.tag == 0x30 {
        elements(name.body)
            .take_while(|rdn| rdn.tag == 0x31)
            .for_each(|rdn| visit(Part::Rdn(rdn.body)));
    }
}

/// Of a directoryName, `[4] EXPLICIT Name`, its RDNs: no other holds one.
#[cfg(feature = "verify-core")]
fn each_of_general_name<'a>(name: Node<'a>, visit: &mut impl FnMut(Part<'a>)) {
    if name.tag != 0xa4 {
        visit(Part::Other(name));
    } else if let Some(name) = elements(name.body).next() {
        each_of_name(name, visit);
    }
}

#[cfg(feature = "verify-core")]
fn each_of_general_names<'a>(names: Node<'a>, visit: &mut impl FnMut(Part<'a>)) {
    elements(names.body).for_each(|name| each_of_general_name(name, visit));
}

/// Of a DistributionPointName: `[0]` a fullName, `[1]` an RDN.
#[cfg(feature = "verify-core")]
fn each_of_point_name<'a>(field: Node<'a>, visit: &mut impl FnMut(Part<'a>)) {
    match elements(field.body).next() {
        Some(names) if names.tag == 0xa0 => each_of_general_names(names, visit),
        Some(rdn) if rdn.tag == 0xa1 => visit(Part::Rdn(rdn.body)),
        _ => {}
    }
}

/// `der` with each RDN in order, not copied when each is.
#[cfg(feature = "verify-core")]
fn in_order(der: &[u8], shape: Shape) -> Cow<'_, [u8]> {
    let mut copy = None;
    each_rdn(der, shape, &mut |rdn| {
        put_in_order(der, rdn, shape, &mut copy)
    });
    copy.map_or(Cow::Borrowed(der), Cow::Owned)
}

/// The value of an extension that holds names, or a name alone, as the copy it
/// is judged by: each RDN as [`make_readable`] writes it, and each
/// UniversalString of an ediPartyName, for which x509-cert has no type, a
/// UTF8String of as many NULs (PATH-034), and an x400Address as [`readable`] has
/// it. Only whether the copy decodes may be
/// asked of it: what compares a name takes the octets of the file. A value with
/// a name under the stand-in tag itself is no UniversalString's, and OpenSSL
/// reads none: beside one, a UniversalString is left, which `der` refuses.
#[cfg(feature = "verify-core")]
pub(crate) fn judged_copy(der: &[u8], shape: Shape) -> Cow<'_, [u8]> {
    let (mut stands_in, mut copy) = (false, None);
    each_rdn(der, shape, &mut |rdn| {
        stands_in |= elements(rdn)
            .filter_map(value_of)
            .any(|value| value.tag == PLACEHOLDER);
    });
    if stands_in || matches!(shape, Shape::IssuerAltNames | Shape::IssuingPoint) {
        return readable(der, shape);
    }
    make_readable(der, shape, &mut copy);
    each_part(der, shape, &mut |part| {
        address_as_ip(der, part, &mut copy);
        let Part::Other(name) = part else { return };
        let party = if name.tag == 0xa5 { name.body } else { &[] };
        for value in elements(party).filter_map(|field| elements(field.body).next()) {
            if value.tag == UNIVERSAL_STRING && text(value.body).is_some() {
                let copy = copy.get_or_insert_with(|| der.to_vec());
                copy[offset(der, value.full)] = crate::universal_string::UTF8_STRING;
                let at = offset(der, value.body);
                copy[at..at + value.body.len()].fill(0);
            }
        }
    });
    copy.map_or(Cow::Borrowed(der), Cow::Owned)
}

/// [`in_order`], with an iPAddress in the place of each x400Address that CRL-010
/// reads: x509-cert has no choice for one, and reads any octets as the
/// contents of an iPAddress (PATH-013; PATH-T012, owner, 2027-01-01). Nothing
/// changes length, and one that is malformed stays, which x509-cert refuses.
/// Who compares the names takes an x400Address from the value as it is written
/// ([`written_points`]). In an issuerAltName and a CRL's
/// issuingDistributionPoint it stays too, as `crate::trust::written_names`
/// reads the names of one that fails.
#[cfg(feature = "verify-core")]
fn readable(der: &[u8], shape: Shape) -> Cow<'_, [u8]> {
    if matches!(shape, Shape::IssuerAltNames | Shape::IssuingPoint) {
        return in_order(der, shape);
    }
    let mut copy = None;
    each_rdn(der, shape, &mut |rdn| {
        put_in_order(der, rdn, shape, &mut copy)
    });
    each_part(der, shape, &mut |part| {
        address_as_ip(der, part, &mut copy);
    });
    copy.map_or(Cow::Borrowed(der), Cow::Owned)
}

/// Gives `part` of `der`, if it is a well-formed x400Address, the tag of an
/// iPAddress.
#[cfg(feature = "verify-core")]
fn address_as_ip(der: &[u8], part: Part<'_>, copy: &mut Option<Vec<u8>>) {
    /// An x400Address, `[3]` constructed, and an iPAddress, `[7]` primitive.
    const X400_ADDRESS: u8 = 0xa3;
    const IP_ADDRESS: u8 = 0x87;
    if let Part::Other(name) = part
        && name.tag == X400_ADDRESS
        && crate::trust::x400_address_decodes(name)
    {
        copy.get_or_insert_with(|| der.to_vec())[offset(der, name.full)] = IP_ADDRESS;
    }
}

/// An extension whose value holds names.
#[cfg(feature = "verify-core")]
pub(crate) trait HoldsNames: for<'a> ::der::Decode<'a> + ::der::oid::AssociatedOid {
    const SHAPE: Shape;

    /// Whether [`extension_value`] gives it. An issuerAltName and a CRL's
    /// issuingDistributionPoint with an OID x509-cert does not hold are read by
    /// `crate::trust::written_names` alone, which is stricter of what stands
    /// beside it, and whose names may keep a CRL from deciding (CRL-010).
    fn given(&self) -> bool {
        true
    }
}

#[cfg(feature = "verify-core")]
macro_rules! holds_names {
    ($($extension:path: $shape:ident $(, $given:expr)?;)*) => {
        $(impl HoldsNames for $extension {
            const SHAPE: Shape = Shape::$shape;
            $(fn given(&self) -> bool {
                $given(self)
            })?
        })*
    };
}

#[cfg(feature = "verify-core")]
holds_names! {
    SubjectAltName: GeneralNames;
    IssuerAltName: IssuerAltNames, |names: &Self| names.0.iter().all(GeneralName::held);
    NameConstraints: NameConstraints;
    CrlDistributionPoints: DistributionPoints;
    IssuingDistributionPoint: IssuingPoint, |point: &Self| match &point.distribution_point {
        None => true,
        Some(DistributionPointName::FullName(names)) => names.iter().all(GeneralName::held),
        Some(DistributionPointName::NameRelativeToCRLIssuer(rdn)) => rdn.held(),
    };
    AuthorityKeyIdentifier: AuthorityKey;
}

/// What is not [`HoldsNames::given`].
#[cfg(feature = "verify-core")]
fn not_given() -> ::der::Error {
    ::der::ErrorKind::OidMalformed.into()
}

/// The value of an extension that holds names, decoded as x509-cert does but for
/// an OID it does not hold (`x509_model::extensions`), which fails too for a name that is no Unicode text (PATH-013, CRL-013). With
/// [`certificate_extension_value`], which calls it, [`judge`], which keeps
/// none of its names, and [`issuing_point`] and [`authority_key`], which give
/// them one at a time, the only way to decode one in the engine, as
/// `crate::universal_string` is for a name; `make lint-decoders` pins both.
#[cfg(feature = "verify-core")]
pub(crate) fn extension_value<T: HoldsNames>(value: &[u8]) -> Result<T, ::der::Error> {
    let read = T::from_der(&readable(value, T::SHAPE))?;
    names_are_text(value, T::SHAPE)?;
    if !read.given() {
        return Err(not_given());
    }
    Ok(read)
}

/// Fails at the first attribute value in the names of `value`, which decodes
/// as `shape`, that is no Unicode text (`crate::universal_string`, PATH-040).
/// `der` checks no value of an attribute.
#[cfg(feature = "verify-core")]
fn names_are_text(value: &[u8], shape: Shape) -> Result<(), ::der::Error> {
    let mut refused = None;
    each_rdn(value, shape, &mut |rdn| {
        for attribute in elements(rdn) {
            // The type, then the value.
            let Some(text) = elements(attribute.body).nth(1) else {
                continue;
            };
            if refused.is_none()
                && let Some(kind) = crate::universal_string::no_unicode_text(text.tag, text.body)
            {
                let at = text.full.as_ptr() as usize - value.as_ptr() as usize;
                let at = ::der::Length::try_from(at).unwrap_or(::der::Length::ZERO);
                refused = Some(::der::Error::new(kind, at));
            }
        }
    });
    refused.map_or(Ok(()), Err)
}

/// [`extension_value`] of a certificate's extension, which also fails unless
/// each tagged field stands once and in the order of its number (PATH-013).
/// `der` skips one that repeats the field before it, or follows a higher
/// numbered one, wherever the type has a field of a still higher number to
/// look for, so the value would be read without it.
#[cfg(feature = "verify-core")]
pub(crate) fn certificate_extension_value<T: HoldsNames>(value: &[u8]) -> Result<T, ::der::Error> {
    let read = extension_value(value)?;
    if !fields_ascend(value, T::SHAPE) {
        let tag = ::der::Tag::Sequence;
        return Err(::der::ErrorKind::Noncanonical { tag }.into());
    }
    Ok(read)
}

/// An extension [`judge`] reads without its names. This and the types it is read
/// as are this module's own: `der` reads each from any octets, and only this
/// module's readers give it a value put in order.
#[cfg(feature = "verify-core")]
trait Judged: HoldsNames {
    /// What it is read as, by the calls `der` and the derived decoder of
    /// the whole value make for it, so that the error is theirs, to its kind and octet.
    type Read: for<'a> ::der::Decode<'a> + Element;
}

#[cfg(feature = "verify-core")]
impl Judged for SubjectAltName {
    type Read = Each<OneName>;
}

#[cfg(feature = "verify-core")]
impl Judged for NameConstraints {
    type Read = Constraints;
}

#[cfg(feature = "verify-core")]
impl Judged for CrlDistributionPoints {
    type Read = Each<Point>;
}

#[cfg(feature = "verify-core")]
impl Judged for AuthorityKeyIdentifier {
    type Read = KeyIdentifier;
}

/// Whether `value` decodes as the certificate's extension `T`: the error of
/// [`certificate_extension_value`], or whether it is a cRLDistributionPoints
/// with a point that names no CRL (PATH-038). Each
/// element of its lists is dropped as it is read (LIMIT-T061). A list of empty
/// names takes 40 times its octets decoded, and a signer's extensions are
/// judged before the path builder refuses it for its length. The answer is
/// handed out only when the whole value decodes.
#[cfg(feature = "verify-core")]
#[expect(private_bounds, reason = "no other module may decode what is read")]
pub(crate) fn judge<T: Judged>(value: &[u8]) -> Result<bool, ::der::Error> {
    judged_as::<T::Read>(value, T::SHAPE).map(|read| read.names_no_crl())
}

/// Whether `der` decodes as a Name that is compared: its RDNs are read one at a
/// time, as [`judge`] reads an extension's (LIMIT-T068). The octets do not say
/// where an RDN stood: a nameRelativeToCRLIssuer's follow an issuer's, read by the
/// engine's types, which may repeat an attribute (PATH-048), and are of an
/// extension, which may hold a padded OID (PATH-033).
#[cfg(feature = "verify-core")]
pub(crate) fn judge_compared_name(der: &[u8]) -> Result<(), ::der::Error> {
    judged_as::<Each<RepeatingRdn>>(der, Shape::ComparedName).map(|_| ())
}

/// Whether `der`, a GeneralName of a timestamp token, decodes, with the error
/// decoding it whole gives, the RDNs of a directoryName read one at a time; but
/// that an RDN may repeat an attribute (PATH-048), as none in an extension may.
#[cfg(feature = "verify-core")]
pub(crate) fn judge_general_name(der: &[u8]) -> Result<(), ::der::Error> {
    judged_as::<TokenName>(der, Shape::GeneralName).map(|_| ())
}

/// `value`, of `shape`, made [`readable`] and read as `R`.
#[cfg(feature = "verify-core")]
fn judged_as<R: for<'a> ::der::Decode<'a>>(value: &[u8], shape: Shape) -> Result<R, ::der::Error> {
    let read = R::from_der(&judged_copy(value, shape))?;
    // A name alone is refused for its text before it is judged
    // (`crate::universal_string`, PATH-040).
    if !matches!(
        shape,
        Shape::Name | Shape::ComparedName | Shape::GeneralName
    ) {
        names_are_text(value, shape)?;
    }
    if !fields_ascend(value, shape) {
        let tag = ::der::Tag::Sequence;
        return Err(::der::ErrorKind::Noncanonical { tag }.into());
    }
    Ok(read)
}

/// A CRL's issuingDistributionPoint as [`extension_value`] decodes it, but for
/// its distributionPoint, which is left out, and what `name` makes of each name
/// of that, or `relative` of the RDN it is. Each name is dropped as the next is
/// decoded: a CRL may be filled by names of two octets each, and a list of them
/// holds many times that (LIMIT-T054).
#[cfg(feature = "verify-core")]
pub(crate) fn issuing_point<T, N: FromIterator<T>>(
    value: &[u8],
    mut name: impl FnMut(&GeneralName) -> Option<T>,
    relative: impl FnOnce(RelativeDistinguishedName) -> N,
) -> Result<(IssuingDistributionPoint, Option<N>), ::der::Error> {
    use ::der::{Decode, asn1::ContextSpecific};
    let ordered = in_order(value, Shape::IssuingPoint);
    let IssuingPoint(point) = IssuingPoint::from_der(&ordered)?;
    names_are_text(value, Shape::IssuingPoint)?;
    let named = field(&ordered, 0);
    let names = match named.and_then(|named| elements(named.body).next()) {
        None => None,
        Some(full) if full.tag == 0xa0 => {
            let mut given = true;
            let names = each_name(full, |read| {
                given &= read.held();
                name(read)
            })?;
            if !given {
                return Err(not_given());
            }
            Some(names)
        }
        Some(rdn) => {
            let mut reader = ::der::SliceReader::new(rdn.full)?;
            let rdn = ContextSpecific::<RelativeDistinguishedName>::decode_implicit(
                &mut reader,
                ::der::TagNumber::N1,
            )?;
            if rdn.as_ref().is_some_and(|rdn| !rdn.value.held()) {
                return Err(not_given());
            }
            rdn.map(|rdn| relative(rdn.value))
        }
    };
    Ok((point, names))
}

/// A CRL's authorityKeyIdentifier as [`extension_value`] decodes it, but for its
/// authorityCertIssuer, which is left out, and what `name` makes of the octets of
/// each Name of that, its directoryNames, as [`issuing_point`] reads them. One
/// with a UniversalString is read (PATH-034). One with a name that is no Unicode
/// text is read too, and the name matches its own bytes only, since the CRL's
/// signature decides whose it is (CRL-044).
#[cfg(feature = "verify-core")]
pub(crate) fn authority_key<T, N: FromIterator<T>>(
    value: &[u8],
    name: impl FnMut(&[u8]) -> T,
) -> Result<(AuthorityKeyIdentifier, Option<N>), ::der::Error> {
    use ::der::Decode;
    let KeyIdentifier(key) = KeyIdentifier::from_der(&judged_copy(value, Shape::AuthorityKey))?;
    let value = in_order(value, Shape::AuthorityKey);
    let issuers = field(&value, 1).map(|names| {
        let names = elements(names.body).filter_map(crate::trust::directory_name);
        names.map(name).collect()
    });
    Ok((key, issuers))
}

/// A DistributionPoint of a certificate, by the octets of its fields.
#[cfg(feature = "verify-core")]
#[derive(Clone, Copy)]
pub(crate) struct WrittenPoint<'a> {
    /// The fullName, `[0]` of GeneralNames, or the nameRelativeToCRLIssuer,
    /// `[1]` of an RDN's attributes.
    pub(crate) name: Option<Node<'a>>,
    pub(crate) has_reasons: bool,
    pub(crate) crl_issuer: Option<Node<'a>>,
}

/// The cRLDistributionPoints of `tbs`, each RDN that `der` decodes in order (a
/// comparison sorts one with a UniversalString), if it has one; its
/// error when it is repeated or [`judge`] fails it. [`written_points`] gives its
/// points. The decoder holds no UniversalString (PATH-034), so no decoded value
/// tells what a point names.
#[cfg(feature = "verify-core")]
pub(crate) fn distribution_points(
    tbs: &crate::x509_model::TbsCertificate,
) -> Result<Option<Cow<'_, [u8]>>, ::der::Error> {
    use ::der::oid::AssociatedOid;
    let Some(points) = only(tbs, CrlDistributionPoints::OID)? else {
        return Ok(None);
    };
    let value = points.extn_value.as_bytes();
    judge::<CrlDistributionPoints>(value)?;
    Ok(Some(in_order(value, Shape::DistributionPoints)))
}

/// The points of what [`distribution_points`] gave.
#[cfg(feature = "verify-core")]
pub(crate) fn written_points(value: &[u8]) -> impl Iterator<Item = WrittenPoint<'_>> {
    let points = elements(value).next().map_or(&[][..], |points| points.body);
    elements(points).map(|point| {
        let field = |wanted| elements(point.body).find(|field| number(field) == Some(wanted));
        WrittenPoint {
            name: field(0).and_then(|name| elements(name.body).next()),
            has_reasons: field(1).is_some(),
            crl_issuer: field(2),
        }
    })
}

/// The field `wanted` of `value`, which decodes, as `der` finds it: past those
/// of a lower number, and none past one of a higher.
#[cfg(feature = "verify-core")]
fn field(value: &[u8], wanted: u8) -> Option<Node<'_>> {
    elements(elements(value).next()?.body)
        .find(|field| number(field).is_none_or(|number| number >= wanted))
        .filter(|field| number(field) == Some(wanted))
}

/// What `name` makes of each name of `names`, a GeneralNames that decodes.
#[cfg(feature = "verify-core")]
fn each_name<T, N: FromIterator<T>>(
    names: Node<'_>,
    mut name: impl FnMut(&GeneralName) -> Option<T>,
) -> Result<N, ::der::Error> {
    use ::der::Decode;
    let mut read = |der: Node<'_>| {
        #[cfg(test)]
        let held = elements::Held::new();
        let decoded = GeneralName::from_der(der.full)?;
        #[cfg(test)]
        let decoded = held.with(decoded);
        Ok(name(&decoded))
    };
    elements(names.body)
        .filter_map(|der| read(der).transpose())
        .collect()
}

/// What [`judge`] gives `der`, for the tests that it is in order.
#[cfg(all(test, feature = "verify"))]
pub(crate) fn given_by_judge<R: for<'a> ::der::Decode<'a>>(
    value: &[u8],
    shape: Shape,
) -> Result<R, ::der::Error> {
    judged_as(value, shape)
}

/// What [`judge`] reads: an element of a list, or the list.
#[cfg(feature = "verify-core")]
trait Element {
    /// Whether it is, or holds, a distribution point that names no CRL (PATH-038).
    fn names_no_crl(&self) -> bool {
        false
    }
}

/// A SEQUENCE OF read as `der` reads a `Vec`, but for keeping its elements.
#[cfg(feature = "verify-core")]
struct Each<T> {
    /// Whether it has no element.
    empty: bool,
    /// Whether an element [`Element::names_no_crl`].
    names_no_crl: bool,
    of: core::marker::PhantomData<T>,
}

#[cfg(feature = "verify-core")]
impl<T> Element for Each<T> {
    fn names_no_crl(&self) -> bool {
        self.names_no_crl
    }
}

/// A GeneralName, a directoryName's RDNs read one at a time.
#[cfg(feature = "verify-core")]
struct OneName;

#[cfg(feature = "verify-core")]
impl Element for OneName {}

#[cfg(feature = "verify-core")]
impl Element for RelativeDistinguishedName {}

/// [`OneName`] in a timestamp token, whose RDNs are each a [`RepeatingRdn`].
#[cfg(feature = "verify-core")]
struct TokenName;

/// An RDN as an extension's is read, but that it may repeat an attribute
/// (PATH-048): each that a certificate, a CRL, a token or an extension may hold.
#[cfg(feature = "verify-core")]
struct RepeatingRdn;

#[cfg(feature = "verify-core")]
impl Element for RepeatingRdn {}

#[cfg(feature = "verify-core")]
impl ::der::FixedTag for RepeatingRdn {
    const TAG: ::der::Tag = ::der::Tag::Set;
}

#[cfg(feature = "verify-core")]
impl<'a> ::der::DecodeValue<'a> for RepeatingRdn {
    fn decode_value<R: ::der::Reader<'a>>(
        reader: &mut R,
        header: ::der::Header,
    ) -> ::der::Result<Self> {
        reader.read_nested(header.length, read_repeating_rdn)
    }
}

/// A GeneralSubtree.
#[cfg(feature = "verify-core")]
struct Subtree;

#[cfg(feature = "verify-core")]
impl Element for Subtree {}

/// A NameConstraints.
#[cfg(feature = "verify-core")]
struct Constraints;

#[cfg(feature = "verify-core")]
impl Element for Constraints {}

/// An AuthorityKeyIdentifier, its authorityCertIssuer left out.
#[cfg(feature = "verify-core")]
struct KeyIdentifier(AuthorityKeyIdentifier);

/// An IssuingDistributionPoint, its distributionPoint left out.
#[cfg(feature = "verify-core")]
struct IssuingPoint(IssuingDistributionPoint);

#[cfg(feature = "verify-core")]
impl Element for KeyIdentifier {}

/// A DistributionPoint.
#[cfg(feature = "verify-core")]
struct Point {
    /// PATH-038: whether it has no distributionPoint and no cRLIssuer that
    /// holds a name, which RFC 5280 section 4.2.1.13 forbids ("either
    /// distributionPoint or cRLIssuer MUST be present") and OpenSSL's
    /// `setup_dp` rejects (`dp->distpoint == NULL &&
    /// sk_GENERAL_NAME_num(dp->CRLissuer) <= 0`), marking the certificate
    /// invalid.
    names_no_crl: bool,
}

#[cfg(feature = "verify-core")]
impl Element for Point {
    fn names_no_crl(&self) -> bool {
        self.names_no_crl
    }
}

/// A DistributionPointName.
#[cfg(feature = "verify-core")]
struct PointName;

// The functions that read them, each named so that the check of the engine's
// decoders of names can list it (`tests/repository/name_decoders.rs`).

#[cfg(feature = "verify-core")]
fn read_each<'a, T, R>(reader: &mut R) -> ::der::Result<Each<T>>
where
    T: ::der::Decode<'a> + Element,
    R: ::der::Reader<'a>,
{
    let mut each = Each {
        empty: true,
        names_no_crl: false,
        of: core::marker::PhantomData,
    };
    while !reader.is_finished() {
        #[cfg(test)]
        let held = elements::Held::new();
        // Not `reader.decode()`, which adds this list's own position to an
        // error's: `Vec` does not.
        let element = T::decode(reader)?;
        #[cfg(test)]
        let element = held.with(element);
        each.empty = false;
        each.names_no_crl |= element.names_no_crl();
    }
    Ok(each)
}

#[cfg(feature = "verify-core")]
fn read_name<'a, R: ::der::Reader<'a>>(reader: &mut R) -> ::der::Result<OneName> {
    read_name_of::<RelativeDistinguishedName, R>(reader)?;
    Ok(OneName)
}

#[cfg(feature = "verify-core")]
fn read_repeating_rdn<'a, R: ::der::Reader<'a>>(reader: &mut R) -> ::der::Result<RepeatingRdn> {
    use ::der::Decode;
    while !reader.is_finished() {
        crate::x509_model::extensions::AttributeTypeAndValue::decode(reader)?;
    }
    Ok(RepeatingRdn)
}

#[cfg(feature = "verify-core")]
fn read_token_name<'a, R: ::der::Reader<'a>>(reader: &mut R) -> ::der::Result<TokenName> {
    read_name_of::<RepeatingRdn, R>(reader)?;
    Ok(TokenName)
}

/// A GeneralName, the RDNs of a directoryName read as `N`.
#[cfg(feature = "verify-core")]
fn read_name_of<'a, N, R>(reader: &mut R) -> ::der::Result<()>
where
    N: ::der::Decode<'a> + Element,
    R: ::der::Reader<'a>,
{
    use ::der::{Decode, Tag, TagNumber, asn1::ContextSpecific};
    const DIRECTORY_NAME: Tag = Tag::ContextSpecific {
        number: TagNumber::N4,
        constructed: true,
    };
    if reader.peek_tag()? == DIRECTORY_NAME {
        ContextSpecific::<Each<N>>::decode(reader)?;
    } else {
        GeneralName::decode(reader)?;
    }
    Ok(())
}

#[cfg(feature = "verify-core")]
fn read_subtree<'a, R: ::der::Reader<'a>>(reader: &mut R) -> ::der::Result<Subtree> {
    use ::der::{TagNumber, asn1::ContextSpecific};
    // A field that is not optional: the derive's `reader.decode()`.
    reader.decode::<OneName>()?;
    ContextSpecific::<u32>::decode_implicit(reader, TagNumber::N0)?;
    ContextSpecific::<u32>::decode_implicit(reader, TagNumber::N1)?;
    Ok(Subtree)
}

#[cfg(feature = "verify-core")]
fn read_constraints<'a, R: ::der::Reader<'a>>(reader: &mut R) -> ::der::Result<Constraints> {
    use ::der::{TagNumber, asn1::ContextSpecific};
    ContextSpecific::<Each<Subtree>>::decode_implicit(reader, TagNumber::N0)?;
    ContextSpecific::<Each<Subtree>>::decode_implicit(reader, TagNumber::N1)?;
    Ok(Constraints)
}

#[cfg(feature = "verify-core")]
fn read_key_identifier<'a, R: ::der::Reader<'a>>(reader: &mut R) -> ::der::Result<KeyIdentifier> {
    use ::der::{TagNumber, asn1::ContextSpecific, asn1::OctetString};
    use x509_cert::serial_number::SerialNumber;
    let key = ContextSpecific::<OctetString>::decode_implicit(reader, TagNumber::N0)?;
    ContextSpecific::<Each<OneName>>::decode_implicit(reader, TagNumber::N1)?;
    let serial = ContextSpecific::<SerialNumber>::decode_implicit(reader, TagNumber::N2)?;
    Ok(KeyIdentifier(AuthorityKeyIdentifier {
        key_identifier: key.map(|field| field.value),
        authority_cert_issuer: None,
        authority_cert_serial_number: serial.map(|field| field.value),
    }))
}

#[cfg(feature = "verify-core")]
fn read_issuing_point<'a, R: ::der::Reader<'a>>(reader: &mut R) -> ::der::Result<IssuingPoint> {
    use ::der::{TagNumber, asn1::ContextSpecific};
    use x509_cert::ext::pkix::crl::dp::ReasonFlags;
    fn flag<'a, R: ::der::Reader<'a>>(reader: &mut R, number: TagNumber) -> ::der::Result<bool> {
        let field = ContextSpecific::<bool>::decode_implicit(reader, number)?;
        Ok(field.is_some_and(|field| field.value))
    }
    ContextSpecific::<PointName>::decode_explicit(reader, TagNumber::N0)?;
    // Read in the order they are written here, which is that of their numbers.
    Ok(IssuingPoint(IssuingDistributionPoint {
        distribution_point: None,
        only_contains_user_certs: flag(reader, TagNumber::N1)?,
        only_contains_ca_certs: flag(reader, TagNumber::N2)?,
        only_some_reasons: ContextSpecific::<ReasonFlags>::decode_implicit(reader, TagNumber::N3)?
            .map(|field| field.value),
        indirect_crl: flag(reader, TagNumber::N4)?,
        only_contains_attribute_certs: flag(reader, TagNumber::N5)?,
    }))
}

#[cfg(feature = "verify-core")]
fn read_point<'a, R: ::der::Reader<'a>>(reader: &mut R) -> ::der::Result<Point> {
    use ::der::{TagNumber, asn1::ContextSpecific};
    use x509_cert::ext::pkix::crl::dp::ReasonFlags;
    let name = ContextSpecific::<PointName>::decode_explicit(reader, TagNumber::N0)?;
    ContextSpecific::<ReasonFlags>::decode_implicit(reader, TagNumber::N1)?;
    let issuers = ContextSpecific::<Each<OneName>>::decode_implicit(reader, TagNumber::N2)?;
    Ok(Point {
        names_no_crl: name.is_none() && issuers.is_none_or(|issuers| issuers.value.empty),
    })
}

#[cfg(feature = "verify-core")]
fn read_point_name<'a, R: ::der::Reader<'a>>(reader: &mut R) -> ::der::Result<PointName> {
    use ::der::{Tag, TagNumber, asn1::ContextSpecific};
    match reader.peek_tag()? {
        Tag::ContextSpecific {
            number: TagNumber::N0,
            constructed: true,
        } => {
            ContextSpecific::<Each<OneName>>::decode_implicit(reader, TagNumber::N0)?;
        }
        Tag::ContextSpecific {
            number: TagNumber::N1,
            constructed: true,
        } => {
            ContextSpecific::<RelativeDistinguishedName>::decode_implicit(reader, TagNumber::N1)?;
        }
        actual => {
            let expected = None;
            return Err(::der::ErrorKind::TagUnexpected { expected, actual }.into());
        }
    }
    Ok(PointName)
}

/// Has `der` read a SEQUENCE by one of these functions, as the types it derives
/// a decoder for, or a CHOICE.
#[cfg(feature = "verify-core")]
macro_rules! read_by {
    (SEQUENCE $read:ty $(, $of:ident)?: $function:ident) => {
        impl<'a $(, $of: ::der::Decode<'a> + Element)?> ::der::DecodeValue<'a> for $read {
            fn decode_value<R: ::der::Reader<'a>>(
                reader: &mut R,
                header: ::der::Header,
            ) -> ::der::Result<Self> {
                reader.read_nested(header.length, |reader| $function(reader))
            }
        }

        impl $(<$of>)? ::der::FixedTag for $read {
            const TAG: ::der::Tag = ::der::Tag::Sequence;
        }
    };
    (CHOICE $read:ty: $function:ident) => {
        impl<'a> ::der::Decode<'a> for $read {
            fn decode<R: ::der::Reader<'a>>(reader: &mut R) -> ::der::Result<Self> {
                $function(reader)
            }
        }
    };
}

#[cfg(feature = "verify-core")]
read_by!(SEQUENCE Each<T>, T: read_each);
#[cfg(feature = "verify-core")]
read_by!(SEQUENCE Subtree: read_subtree);
#[cfg(feature = "verify-core")]
read_by!(SEQUENCE Constraints: read_constraints);
#[cfg(feature = "verify-core")]
read_by!(SEQUENCE KeyIdentifier: read_key_identifier);
#[cfg(feature = "verify-core")]
read_by!(SEQUENCE IssuingPoint: read_issuing_point);
#[cfg(feature = "verify-core")]
read_by!(SEQUENCE Point: read_point);
#[cfg(feature = "verify-core")]
read_by!(CHOICE OneName: read_name);
#[cfg(feature = "verify-core")]
read_by!(CHOICE TokenName: read_token_name);

#[cfg(feature = "verify-core")]
read_by!(CHOICE PointName: read_point_name);

/// Whether the tagged fields of a SEQUENCE of these contents stand once each and
/// in the order of their numbers.
#[cfg(feature = "verify-core")]
pub(crate) fn ascend(fields: &[u8]) -> bool {
    let mut last = None;
    elements(fields).all(|field| last.replace(number(&field)) < Some(number(&field)))
}

/// Whether the optional tagged fields of each SEQUENCE in `value`, which
/// decodes as `shape`, stand once each and in the order of their numbers. The
/// names in a GeneralNames are no such fields: they stand in any order.
#[cfg(feature = "verify-core")]
fn fields_ascend(value: &[u8], shape: Shape) -> bool {
    let Some(top) = elements(value).next() else {
        return true;
    };
    match shape {
        Shape::DistributionPoints => elements(top.body).all(|point| ascend(point.body)),
        Shape::AuthorityKey => ascend(top.body),
        // A subtree's minimum and maximum follow its base, a GeneralName that
        // is tagged itself.
        Shape::NameConstraints => {
            ascend(top.body)
                && elements(top.body)
                    .flat_map(|subtrees| elements(subtrees.body))
                    .all(|subtree| {
                        let mut fields = subtree.body;
                        take(&mut fields).is_ok() && ascend(fields)
                    })
        }
        // An ediPartyName, the one SEQUENCE of tagged fields a GeneralNames can
        // hold, does not decode out of order: its last field is not optional.
        Shape::GeneralNames
        | Shape::IssuerAltNames
        | Shape::GeneralName
        | Shape::Name
        | Shape::ComparedName => true,
        // A CRL's, which `der` reads past such a field (CRL-067), and no
        // extension.
        Shape::IssuingPoint | Shape::Crl | Shape::Certificate => true,
    }
}

/// The extension `T` of `tbs` and whether it is critical, as x509-cert's
/// `TbsCertificate::get` reads it, but by [`certificate_extension_value`]: a
/// repeated one fails. It gives the criticality as `get` does, though no caller
/// reads it today.
#[cfg(feature = "verify-core")]
pub(crate) fn extension<T: HoldsNames>(
    tbs: &crate::x509_model::TbsCertificate,
) -> Result<Option<(bool, T)>, ::der::Error> {
    let Some(first) = only(tbs, T::OID)? else {
        return Ok(None);
    };
    let value = certificate_extension_value(first.extn_value.as_bytes())?;
    Ok(Some((first.critical, value)))
}

/// The extension `id` of `tbs` as it is written, if it has it; a repeated one
/// fails.
#[cfg(feature = "verify-core")]
pub(crate) fn only(
    tbs: &crate::x509_model::TbsCertificate,
    id: ::der::asn1::ObjectIdentifier,
) -> Result<Option<&crate::x509_model::Extension>, ::der::Error> {
    let mut found = tbs.extensions.iter().flatten();
    let mut next = || found.find(|extension| extension.extn_id == id);
    let first = next();
    if next().is_some() {
        return Err(::der::ErrorKind::Failed.into());
    }
    Ok(first)
}

/// How many elements of the lists [`judge`] and [`each_name`] read are held at
/// once, for the tests that neither keeps one: a count that falls when an element is dropped,
/// not when a call returns.
#[cfg(all(test, feature = "verify-core"))]
pub(crate) mod elements {
    use core::cell::Cell;
    std::thread_local! {
        /// Held now, the most held, and read in all.
        static ELEMENTS: Cell<[usize; 3]> = const { Cell::new([0; 3]) };
    }

    /// Kept with an element from before it is read until it is dropped.
    pub(super) struct Held;

    impl Held {
        pub(super) fn new() -> Self {
            let [held, most, read] = ELEMENTS.get();
            ELEMENTS.set([held + 1, most.max(held + 1), read + 1]);
            Self
        }

        pub(super) fn with<T>(self, element: T) -> With<T> {
            With(element, self)
        }
    }

    /// An element and its count.
    pub(super) struct With<T>(T, #[allow(dead_code)] Held);

    impl<T> core::ops::Deref for With<T> {
        type Target = T;
        fn deref(&self) -> &T {
            &self.0
        }
    }

    impl Drop for Held {
        fn drop(&mut self) {
            let [held, most, read] = ELEMENTS.get();
            ELEMENTS.set([held - 1, most, read]);
        }
    }

    /// The most held at once and how many were read, since last asked.
    pub(crate) fn take() -> (usize, usize) {
        let [held, most, read] = ELEMENTS.replace([0; 3]);
        assert_eq!(held, 0, "an element outlived its reading");
        (most, read)
    }
}

/// Fuzzing and tests only: panics unless the decoder of each kind of encoding
/// that holds names reads `der` the same with its RDNs put in order as it was
/// written: one value, or one error at one octet. An x400Address, which
/// x509-cert reads in none, is compared as the iPAddress it is read as
/// ([`readable`]). And unless the engine's writes
/// what x509-cert's does of what x509-cert reads, or refuses it for an OID, which
/// it does not in an extension (PATH-033). The value of each
/// extension of a certificate or CRL is read so too. And unless each RDN is
/// then in the order of its attributes' octets, which `der` would sort it into
/// again whatever this gave it, but in quadratic time. And unless [`judge`]
/// gives the error decoding the value whole does, and its extension is judged
/// as one decoded whole is, a GeneralName and a policyMappings too (`crate::trust::check_judged`,
/// LIMIT-T061). And unless a Name that either type reads whole is one
/// [`judge_compared_name`] takes. And unless [`issuing_point`] and [`authority_key`] give the
/// fields and names, or the error, decoding the value whole does (LIMIT-T054).
/// An extension that holds a UniversalString is compared with what its
/// [`judged_copy`] decodes as, and a GeneralName or an authorityKeyIdentifier
/// that does is not compared: x509-cert does not read it (PATH-034).
/// `None`, unread, for more
/// octets than `der` sorts in a moment, as it is the oracle.
#[cfg(any(
    all(test, feature = "verify"),
    all(feature = "fuzzing", feature = "verify-core")
))]
pub(crate) fn check(der: &[u8]) -> Option<()> {
    use crate::x509_model::{Certificate, CertificateList, Name, extensions};
    use ::der::Decode;
    use x509_cert::ext::pkix;
    fn same<T>(der: &[u8], shape: Shape) -> Result<T, ::der::Error>
    where
        T: for<'a> ::der::Decode<'a> + PartialEq + core::fmt::Debug,
    {
        let ordered = in_order(der, shape);
        assert_eq!(ordered.len(), der.len(), "{shape:?}");
        let read = T::from_der(&ordered);
        assert_eq!(read, T::from_der(der), "{shape:?}");
        assert_eq!(readable(der, shape).len(), der.len(), "{shape:?}");
        each_rdn(&ordered, shape, &mut |rdn| {
            let attributes: Vec<&[u8]> = elements(rdn).map(|attribute| attribute.full).collect();
            let decodes = attributes.concat().len() == rdn.len()
                && attributes.iter().all(|der| attribute_decodes(der, shape));
            assert!(!decodes || attributes.is_sorted(), "{shape:?} out of order");
        });
        // What this module reads, an x400Address too, which x509-cert does not.
        T::from_der(&readable(der, shape))
    }
    // An extension's type against x509-cert's: what that reads is read, and
    // written alike, and what neither reads fails as it does there, but for an
    // OID, which x509-cert refuses with an error of its own: const-oid's, or for
    // one over 39 octets `der`'s.
    fn refuses_an_oid(error: &::der::Error) -> bool {
        let length = ::der::ErrorKind::Length {
            tag: ::der::Tag::ObjectIdentifier,
        };
        [::der::ErrorKind::OidMalformed, length].contains(&error.kind())
    }
    fn extension_as_x509_cert<T: ::der::Encode, X: for<'a> Decode<'a> + ::der::Encode>(
        der: &[u8],
        read: &Result<T, ::der::Error>,
    ) {
        match (read, X::from_der(der)) {
            (Ok(ours), Ok(theirs)) => assert_eq!(ours.to_der(), theirs.to_der(), "the model"),
            (Err(error), Ok(_)) => panic!("x509-cert reads what fails: {error}"),
            (Err(ours), Err(theirs)) => assert!(
                *ours == theirs || refuses_an_oid(&theirs),
                "{ours}, not {theirs}"
            ),
            (Ok(_), Err(theirs)) => assert!(refuses_an_oid(&theirs), "{theirs}"),
        }
    }
    fn as_in_x509_cert<T, X>(der: &[u8], shape: Shape)
    where
        T: for<'a> Decode<'a> + ::der::Encode + PartialEq + core::fmt::Debug,
        X: for<'a> Decode<'a> + ::der::Encode,
    {
        extension_as_x509_cert::<T, X>(&readable(der, shape), &same::<T>(der, shape));
    }
    fn by_name(der: &[u8]) {
        let of_rdn = |rdn| {
            alloc::vec![GeneralName::DirectoryName(extensions::Name(alloc::vec![
                rdn
            ]))]
        };
        let whole = extension_value::<IssuingDistributionPoint>(der);
        let whole = whole.map(|mut point| {
            let names = point.distribution_point.take().map(|name| match name {
                DistributionPointName::FullName(names) => names,
                DistributionPointName::NameRelativeToCRLIssuer(rdn) => of_rdn(rdn),
            });
            (point, names)
        });
        let read = issuing_point(der, |name| Some(name.clone()), of_rdn);
        assert_eq!(read, whole, "issuingDistributionPoint");
        // Read with a name that is no Unicode text too (CRL-044).
        let whole = same::<AuthorityKeyIdentifier>(der, Shape::AuthorityKey);
        let whole = whole.map(|mut key| {
            let names = key.authority_cert_issuer.take();
            (key, names)
        });
        // x509-cert refuses a UniversalString, which is read (PATH-034).
        if *judged_copy(der, Shape::AuthorityKey) == *readable(der, Shape::AuthorityKey) {
            let whole = whole.map(|(key, names)| {
                let names = names.map(|names| {
                    let names = names.into_iter().filter_map(|name| match name {
                        GeneralName::DirectoryName(name) => ::der::Encode::to_der(&name).ok(),
                        _ => None,
                    });
                    names.collect::<Vec<_>>()
                });
                (key, names)
            });
            let read = authority_key(der, <[u8]>::to_vec);
            assert_eq!(read, whole, "authorityKeyIdentifier");
        }
    }
    fn value(der: &[u8]) {
        by_name(der);
        for id in [17, 30, 31, 33, 35] {
            crate::trust::check_judged(id, der);
        }
        as_in_x509_cert::<SubjectAltName, pkix::SubjectAltName>(der, Shape::GeneralNames);
        as_in_x509_cert::<NameConstraints, pkix::NameConstraints>(der, Shape::NameConstraints);
        as_in_x509_cert::<CrlDistributionPoints, pkix::CrlDistributionPoints>(
            der,
            Shape::DistributionPoints,
        );
        as_in_x509_cert::<IssuingDistributionPoint, pkix::crl::dp::IssuingDistributionPoint>(
            der,
            Shape::IssuingPoint,
        );
        as_in_x509_cert::<AuthorityKeyIdentifier, pkix::AuthorityKeyIdentifier>(
            der,
            Shape::AuthorityKey,
        );
        extension_as_x509_cert::<extensions::ExtendedKeyUsage, pkix::ExtendedKeyUsage>(
            der,
            &Decode::from_der(der),
        );
    }
    const MOST: usize = 8 * 1024;
    if der.len() > MOST {
        return None;
    }
    value(der);
    let name = same::<Name>(der, Shape::Name);
    // A name either type reads whole is one that is compared.
    if name.is_ok() || <x509_cert::name::Name as Decode>::from_der(der).is_ok() {
        assert_eq!(judge_compared_name(der), Ok(()));
    }
    if let Ok(name) = name {
        // What `der` writes of a name it has sorted is what it was given.
        let written = ::der::Encode::to_der(&name).expect("a name that decodes");
        assert_eq!(written, *in_order(der, Shape::Name), "not in `der`'s order");
    }
    let name = same::<GeneralName>(der, Shape::GeneralName);
    extension_as_x509_cert::<_, pkix::name::GeneralName>(&readable(der, Shape::GeneralName), &name);
    // But for a repeated attribute, past which only the engine reads (PATH-048).
    let failed = name.as_ref().err();
    if *judged_copy(der, Shape::GeneralName) == *readable(der, Shape::GeneralName)
        && failed.is_none_or(|error| error.kind() != ::der::ErrorKind::SetDuplicate)
    {
        assert_eq!(judge_general_name(der).as_ref().err(), failed);
    }
    let certificate = same::<Certificate>(der, Shape::Certificate);
    let crl = same::<CertificateList>(der, Shape::Crl);
    // The engine's model against x509-cert's: what both read they write alike,
    // and the model refuses nothing x509-cert reads but an OID that is no DER OID.
    fn as_x509_cert<T: ::der::Encode, X: for<'a> ::der::Decode<'a> + ::der::Encode>(
        der: &[u8],
        read: &Result<T, ::der::Error>,
    ) {
        if let Ok(theirs) = X::from_der(der) {
            match read {
                Ok(ours) => assert_eq!(ours.to_der(), theirs.to_der(), "the model"),
                Err(error) => assert_eq!(error.kind(), ::der::ErrorKind::OidMalformed),
            }
        }
    }
    as_x509_cert::<_, x509_cert::Certificate>(der, &certificate);
    as_x509_cert::<_, x509_cert::crl::CertificateList>(der, &crl);
    as_x509_cert::<_, x509_cert::name::Name>(der, &<Name as Decode>::from_der(der));
    let (certificate, crl) = (certificate.ok(), crl.ok());
    let of_certificate = certificate.and_then(|certificate| certificate.tbs_certificate.extensions);
    let of_crl = crl.and_then(|crl| crl.tbs_cert_list.crl_extensions);
    for extension in of_certificate.iter().chain(&of_crl).flatten() {
        value(extension.extn_value.as_bytes());
    }
    Some(())
}
