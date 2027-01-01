//! Reading the names of a scope from their DER, where x509-cert does not
//! decode them (CRL-010, CRL-013; CRL-T130, owner, 2026-12-23).
//!
//! x509-cert 0.2 has no x400Address in its GeneralName, reads no
//! UniversalString in an extension (PATH-034), holds fewer OIDs (PATH-033), and
//! fails the whole value for one name it does not read. OpenSSL 3a3f1356 reads each of these, so a
//! partition naming its point or its issuer so is matched there. The reader
//! here is asked only for a value `crate::set_order::extension_value` fails to
//! read: what that reads is read as before. A name that is no Unicode text
//! (PATH-T069) comes here too, and is refused here as well. A CRL entry's
//! certificateIssuer is read here alone (CRL-016).
//!
//! A name is read when OpenSSL reads it, and then compared as CRL-010 says,
//! after OpenSSL's `GENERAL_NAME_cmp` (`crypto/x509/v3_genn.c:99-164`): a
//! directoryName as CRL-041 compares names, any other by its DER. What OpenSSL
//! refuses, and refuses the CRL for (`crypto/x509/x_crl.c:252-257`), stays
//! unread, and so does what OpenSSL reads and its type forbids: a string that
//! is no Unicode text (PATH-040), a rfc822Name, dNSName or URI that is no
//! IA5String (PATH-013), an ediPartyName with a character no PrintableString
//! has, an RDN of no attribute, and at any depth of an x400Address, an
//! otherName's value or an attribute's what CRL-013 lists. One name that is
//! not read leaves the whole value unread, as it leaves it undecoded in
//! x509-cert.
use super::loaded_crl::PointName;
use super::names::{CanonicalName, printable};
use crate::der::{Node, one, take, take_any};
use crate::parse::CertificateLimit;
use crate::set_order::{ascend, extension_value, only};
use crate::universal_string::{UNIVERSAL_STRING, no_unicode_text, text};
use crate::x509_model::extensions::{IssuerAltName, IssuingDistributionPoint};
use ::der::{Encode, oid::AssociatedOid};
use alloc::{vec, vec::Vec};

/// An issuingDistributionPoint that has a distributionPoint: its other fields,
/// as x509-cert decodes them, and the names of the point, one relative to the
/// CRL's issuer appended to `issuer`, the DER of that issuer's name. Each name
/// is read as `N` comes to it: a CRL may be filled by them (LIMIT-T054).
pub(super) fn issuing_point<N: FromIterator<PointName>>(
    value: &[u8],
    issuer: &[u8],
) -> Option<(IssuingDistributionPoint, N)> {
    let mut fields = one(value, 0x30).ok()?.body;
    if !ascend(fields) {
        return None;
    }
    let point = take(&mut fields).ok()?.expect(0xa0).ok()?;
    let rest = extension_value(&sequence(fields)?).ok()?;
    let name = explicit(point)?;
    let names = match name.tag {
        0xa0 => names(name.body)?,
        0xa1 => {
            attributes(name.body)?;
            // The RDN, whose `[1]` IMPLICIT stands for its SET.
            let mut rdn = name.full.to_vec();
            rdn[0] = 0x31;
            let expanded = sequence(&[one(issuer, 0x30).ok()?.body, &rdn].concat())?;
            let name = PointName::Directory(CanonicalName::read(expanded)?);
            core::iter::once(name).collect()
        }
        _ => return None,
    };
    Some((rest, names))
}

/// The attributes, in the order written, of the nameRelativeToCRLIssuer of an
/// issuingDistributionPoint or a DistributionPoint of these contents, if it
/// names its point so: `der` puts them in DER order, and OpenSSL keeps
/// theirs (`ossl_dist_point_name_full`, `v3_crld.c:535-558`).
pub(super) fn relative_name(mut point: &[u8]) -> Option<&[u8]> {
    let name = take(&mut point).ok()?.expect(0xa0).ok()?;
    let name = explicit(name).filter(|name| name.tag == 0xa1)?;
    Some(name.body)
}

/// The names of the issuerAltName of `tbs`; `None` when it is malformed or
/// repeated, or there is none.
pub(super) fn issuer_alt_names<N: FromIterator<PointName>>(
    tbs: &crate::x509_model::TbsCertificate,
) -> Option<N> {
    let extension = only(tbs, IssuerAltName::OID).ok()??;
    general_names(extension.extn_value.as_bytes())
}

/// The names of a GeneralNames, the value of an issuerAltName or of a CRL
/// entry's certificateIssuer.
pub(super) fn general_names<N: FromIterator<PointName>>(value: &[u8]) -> Option<N> {
    names(one(value, 0x30).ok()?.body)
}

/// The DER of a SEQUENCE of these contents.
fn sequence(body: &[u8]) -> Option<Vec<u8>> {
    let sequence = ::der::asn1::AnyRef::new(::der::Tag::Sequence, body).ok()?;
    sequence.to_der().ok()
}

/// The names of these contents; `None` when one is not read.
fn names<N: FromIterator<PointName>>(mut body: &[u8]) -> Option<N> {
    core::iter::from_fn(|| {
        if body.is_empty() {
            return None;
        }
        Some(take(&mut body).ok().and_then(general_name))
    })
    .collect()
}

/// A GeneralName (RFC 5280 section 4.2.1.6), by its tag.
fn general_name(name: Node<'_>) -> Option<PointName> {
    let read = match name.tag {
        // otherName: type-id, `[0]` EXPLICIT value of any type.
        0xa0 => {
            let mut fields = name.body;
            let id = take(&mut fields).ok()?;
            let value = one(fields, 0xa0).ok().and_then(explicit)?;
            id.tag == 0x06 && decodes(id) && decodes(value)
        }
        // rfc822Name, dNSName and uniformResourceIdentifier: an IA5String.
        0x81 | 0x82 | 0x86 => name.body.is_ascii(),
        0xa3 => x400_address_decodes(name),
        0xa4 => {
            let written = one(name.body, 0x30).ok()?;
            // OpenSSL reads no longer Name (`x_name.c`, X509_NAME_MAX).
            if written.full.len() > CertificateLimit::NAME_OCTETS {
                return None;
            }
            let mut rdns = written.body;
            while !rdns.is_empty() {
                attributes(take(&mut rdns).ok()?.expect(0x31).ok()?.body)?;
            }
            let name = CanonicalName::read(written.full.to_vec())?;
            return Some(PointName::Directory(name));
        }
        // ediPartyName: `[0]` nameAssigner OPTIONAL, `[1]` partyName.
        0xa5 => {
            let mut fields = name.body;
            let mut field = take(&mut fields).ok()?;
            let mut read = true;
            if field.tag == 0xa0 {
                read = directory_string(field);
                field = take(&mut fields).ok()?;
            }
            read && field.tag == 0xa1 && directory_string(field) && fields.is_empty()
        }
        // iPAddress: an OCTET STRING.
        0x87 => true,
        // registeredID.
        0x88 => object_identifier(name.body),
        _ => false,
    };
    read.then(|| PointName::Other(name.full.to_vec()))
}

/// Whether an x400Address is read: an ORAddress, whose first field is not
/// optional. OpenSSL does not look into it ("Don't decode this",
/// `v3_genn.c:36-37`). The one reading of it, in a CRL or a certificate
/// (`crate::set_order::readable`, PATH-013).
pub(crate) fn x400_address_decodes(name: Node<'_>) -> bool {
    !name.body.is_empty() && decodes(name)
}

/// The one element of an EXPLICIT tag.
fn explicit(field: Node<'_>) -> Option<Node<'_>> {
    let mut body = field.body;
    let element = take_any(&mut body).ok()?;
    body.is_empty().then_some(element)
}

/// `Some` when each AttributeTypeAndValue of an RDN of these contents is read,
/// and it has one.
fn attributes(mut rdn: &[u8]) -> Option<()> {
    /// The types OpenSSL reads a name's value of (`X509_NAME_ENTRY`'s
    /// ASN1_PRINTABLE, `B_ASN1_PRINTABLE` in `asn1.h.in:498-499`, through
    /// `tag2bit`, `tasn_dec.c:61-103`), each in the form DER gives it: BIT
    /// STRING, UTF8String, NumericString, PrintableString, TeletexString,
    /// IA5String, UniversalString, BMPString, SEQUENCE, and those it has no
    /// name for (`B_ASN1_UNKNOWN`).
    const VALUES: [u8; 17] = [
        0x03, 0x0c, 0x12, 0x13, 0x14, 0x16, 0x1c, 0x1e, 0x30, // named
        0x07, 0x28, 0x09, 0x2b, 0x0d, 0x0e, 0x0f, 0x3d,
    ];
    if rdn.is_empty() {
        return None;
    }
    while !rdn.is_empty() {
        let mut attribute = take(&mut rdn).ok()?.expect(0x30).ok()?.body;
        let kind = take(&mut attribute).ok()?;
        let value = take(&mut attribute).ok()?;
        let read =
            kind.tag == 0x06 && decodes(kind) && VALUES.contains(&value.tag) && decodes(value);
        if !read || !attribute.is_empty() {
            return None;
        }
    }
    Some(())
}

/// Whether the EXPLICIT `field` holds a DirectoryString.
fn directory_string(field: Node<'_>) -> bool {
    explicit(field).is_some_and(|value| match value.tag {
        0x13 => value.body.iter().all(|byte| printable(*byte)),
        0x0c | 0x14 | 0x1c | 0x1e => decodes(value),
        _ => false,
    })
}

/// Whether `value`, and at any depth each element in it, is [`typed`]. OpenSSL
/// keeps an x400Address, and a value that is a SEQUENCE, a SET or of no
/// universal type, as it is written (`tasn_dec.c:784-809`), so nothing there
/// tells one from a malformed one. It collects the contents of any other
/// constructed value, and refuses one with more than five constructed elements
/// in one another (`asn1_collect`, ASN1_MAX_STRING_NEST, `:1073-1138`).
fn decodes(value: Node<'_>) -> bool {
    let deepest = match value.tag {
        0x28 | 0x2b | 0x3d => 5,
        _ => usize::MAX,
    };
    // What is left of `value`, of its contents and of each element in them that
    // is being read, the innermost last.
    let mut open = vec![value.full];
    while let Some(elements) = open.last_mut() {
        if elements.is_empty() {
            open.pop();
            continue;
        }
        let Ok(element) = take_any(elements) else {
            return false;
        };
        if !typed(element) {
            return false;
        }
        if element.tag & 0x20 != 0 {
            // 0 for `value` itself, 1 for a constructed element of its contents.
            if open.len() - 1 > deepest {
                return false;
            }
            open.push(element.body);
        }
    }
    true
}

/// Whether an element has the form of its type, constructed or primitive, and
/// a primitive one the contents as OpenSSL reads them (`asn1_ex_c2i`,
/// `tasn_dec.c:858-966`), a BOOLEAN and a BIT STRING as DER has them, and a
/// string Unicode text where its type is one of it. Nothing else is checked: the
/// character set of another string, the form of a time, a REAL, a relative
/// OID (CRL-013).
fn typed(value: Node<'_>) -> bool {
    let body = value.body;
    match value.tag {
        // SEQUENCE and SET, and the types defined as a SEQUENCE: EXTERNAL,
        // EMBEDDED PDV and CHARACTER STRING.
        0x30 | 0x31 | 0x28 | 0x2b | 0x3d => true,
        // Of no universal type.
        tag if tag & 0xc0 != 0 => true,
        // Those as primitives, and any other constructed (X.690 section 10.2).
        0x08 | 0x0b | 0x10 | 0x11 | 0x1d | 0x20.. => false,
        // X.690 section 11.1.
        0x01 => matches!(body, [0] | [0xff]),
        0x02 | 0x0a => match body {
            [] => false,
            [_] => true,
            [0, second, ..] => second & 0x80 != 0,
            [0xff, second, ..] => second & 0x80 == 0,
            _ => true,
        },
        0x03 => super::rssig_path::reader::is_bit_string(body),
        0x05 => body.is_empty(),
        0x06 => object_identifier(body),
        0x17 => body.len() >= 13,
        0x18 => body.len() >= 15,
        UNIVERSAL_STRING => text(body).is_some(),
        tag => no_unicode_text(tag, body).is_none(),
    }
}

/// Whether these are the contents of an OBJECT IDENTIFIER, of any length:
/// whole subidentifiers, each without leading zeros
/// (`ossl_c2i_ASN1_OBJECT`, `a_object.c`). x509-cert reads 39 octets at most.
fn object_identifier(body: &[u8]) -> bool {
    let starts = |at: usize| at == 0 || body[at - 1] & 0x80 == 0;
    body.last().is_some_and(|last| last & 0x80 == 0)
        && body
            .iter()
            .enumerate()
            .all(|(at, octet)| *octet != 0x80 || !starts(at))
}

/// Fuzzing and tests only: panics unless this reader gives the names
/// decoding the extension gives (`x509_model::extensions`), for each value of `der` that both read, taken as an
/// issuingDistributionPoint and as a GeneralNames, and for each such extension
/// of a certificate, CRL or CRL entry that `der` holds. How many both read.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn check(der: &[u8]) -> usize {
    use super::loaded_crl::point_names;
    use crate::x509_model::extensions::DistributionPointName;
    use ::der::Tagged as _;
    fn compared(names: &[PointName]) -> Vec<(bool, Vec<u8>)> {
        let of = |name: &PointName| match name {
            PointName::Directory(name) => (true, name.octets()),
            PointName::Other(name) => (false, name.clone()),
        };
        names.iter().map(of).collect()
    }
    /// Each attribute's type, and its value's tag and octets, sorted.
    type Attributes = Vec<(Vec<u8>, u8, Vec<u8>)>;
    fn attributes_of(mut rdn: &[u8]) -> Option<Attributes> {
        let mut attributes = Vec::new();
        while !rdn.is_empty() {
            let mut fields = take(&mut rdn).ok()?.expect(0x30).ok()?.body;
            let id = take(&mut fields).ok()?.expect(0x06).ok()?;
            let value = take(&mut fields).ok()?;
            attributes.push((id.body.to_vec(), value.tag, value.body.to_vec()));
        }
        attributes.sort_unstable();
        Some(attributes)
    }
    // `CN=issuer`.
    const ISSUER: &[u8] = b"\x30\x11\x31\x0f\x30\x0d\x06\x03\x55\x04\x03\x0c\x06issuer";
    let mut both = 0;
    let mut value = |der: &[u8]| {
        if let (Ok(theirs), Some((rest, ours))) = (
            extension_value::<IssuingDistributionPoint>(der),
            issuing_point::<Vec<PointName>>(der, ISSUER),
        ) {
            let named = theirs.distribution_point.as_ref();
            let names = point_names(named.expect("a point rssig reads"), ISSUER);
            assert_eq!(
                compared(&names),
                compared(&ours),
                "issuingDistributionPoint"
            );
            let written = one(der, 0x30).ok().and_then(|p| relative_name(p.body));
            let written = written.map(|rdn| {
                assert!(super::names::rdns_apart(rdn).is_some(), "a relative name");
                attributes_of(rdn).expect("attributes x509-cert reads")
            });
            let relative = match named {
                Some(DistributionPointName::NameRelativeToCRLIssuer(rdn)) => {
                    let of = |attribute: &crate::x509_model::extensions::AttributeTypeAndValue| {
                        let (id, value) = (attribute.oid.as_bytes(), &attribute.value);
                        (id.to_vec(), value.tag().octet(), value.value().to_vec())
                    };
                    let mut attributes: Attributes = rdn.0.iter().map(of).collect();
                    attributes.sort_unstable();
                    Some(attributes)
                }
                _ => None,
            };
            assert_eq!(written, relative, "nameRelativeToCRLIssuer");
            let unnamed = IssuingDistributionPoint {
                distribution_point: None,
                ..theirs
            };
            assert_eq!(rest, unnamed, "issuingDistributionPoint");
            both += 1;
        }
        if let (Ok(theirs), Some(ours)) = (
            extension_value::<IssuerAltName>(der),
            general_names::<Vec<PointName>>(der),
        ) {
            let names: Vec<PointName> = theirs.0.iter().filter_map(PointName::of).collect();
            assert_eq!(compared(&names), compared(&ours), "issuerAltName");
            both += 1;
        }
    };
    value(der);
    let certificate = crate::oid::certificate_from_der(der).ok();
    let crl = crate::oid::crl_from_der(der).ok();
    let of_certificate = certificate.and_then(|certificate| certificate.tbs_certificate.extensions);
    let (of_crl, entries) = crl
        .map(|crl| crl.tbs_cert_list)
        .map(|tbs| (tbs.crl_extensions, tbs.revoked_certificates))
        .unwrap_or_default();
    let of_entries = entries.iter().flatten();
    let of_entries = of_entries.flat_map(|entry| &entry.crl_entry_extensions);
    let lists = of_certificate.iter().chain(&of_crl).chain(of_entries);
    for extension in lists.flatten() {
        value(extension.extn_value.as_bytes());
    }
    both
}

#[cfg(test)]
mod tests;
