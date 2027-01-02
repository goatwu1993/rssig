//! Reading a name that carries a UniversalString (PATH-T006), and refusing one
//! whose BMPString or UTF8String is no Unicode text (PATH-T057).
//!
//! `der` 0.7, and so a decoder built on it, has no tag for a UniversalString (0x1C), so
//! a certificate or CRL whose issuer or subject holds one does not decode.
//! RFC 5280 section 7.1 makes support for it optional; OpenSSL reads it as
//! UCS-4 text, and the owner decided rssig does too (PATH-034).
//!
//! The decode here reads a copy that differs from the file in four ways alone:
//! this identifier octet, the order of the attributes of an RDN that are
//! not in DER order (`crate::set_order`, LIMIT-T051), which `der` would put in
//! order itself, and a digit of the year of a certificate's or CRL's date
//! before 1970 (`crate::early_time`), none of which changes a length, so no
//! offset after them moves; and the version a v1 CRL leaves out (CRL-077,
//! `with_version`), which moves what follows it. Before
//! `crate::x509_model` reads a certificate or CRL, `readable` re-tags each UniversalString
//! attribute value of its issuer and subject as a primitive PRIVATE tag
//! number 28 (0xDC), which `der` holds as any other value: the length and
//! contents do not move, so no offset does. Whatever re-encodes a decoded
//! name or certificate for its bytes calls `name_der`, `certificate_der`
//! or `crl_der`, which put the original tag back but not an order that is not
//! DER's, as `der` never kept one. A name value that already carries
//! 0xDC is refused (`TagUnknown`), so the placeholder is never ambiguous; no
//! name rssig read before holds one except by mistake.
//!
//! `der` sorts the attributes of an RDN as it decodes, by type and then by
//! tag, and a larger tag can move a re-tagged value past another of its type:
//! the copy is put in order after it is re-tagged, and what is written back
//! after the original tag is, so an RDN that was in DER order is again.
//!
//! A UniversalString whose length is not a multiple of 4, or that holds a
//! code point that is no Unicode scalar value (a surrogate, or above
//! U+10FFFF), is left as it is: `der` then refuses the whole
//! certificate or CRL on the 0x1C it cannot read, as it does for any value
//! OpenSSL's name canonicalisation would refuse (`asn1_string_canon`,
//! `crypto/asn1/a_mbstr.c` `traverse_string`).
//!
//! A BMPString of odd length or holding a surrogate unit, and a UTF8String
//! that is not UTF-8, are no Unicode text, which OpenSSL refuses to read
//! (`crypto/asn1/a_mbstr.c`, `crypto/x509/x_name.c:195-197`): the walk refuses
//! the name holding one, and with it the certificate, CRL, Name or GeneralName
//! (PATH-040), in an RDN of any number of attributes.
//!
//! A VisibleString in a certificate's issuer or subject or in a CRL's issuer
//! refuses it too, as OpenSSL does (PATH-051, CRL-T163); a bare Name or
//! GeneralName that holds one is read.
//!
//! Only the attribute values of a certificate's issuer and subject, of a CRL's
//! issuer, of a bare Name and of a directoryName GeneralName that is decoded
//! as one (a TSTInfo `tsa` field) are re-tagged here. An extension that holds
//! names is judged by such a copy too (`crate::set_order::judged_copy`), and its
//! names are compared from the file's octets; a CRL's scope, an issuerAltName
//! and a CRL entry's certificateIssuer are read by
//! `crate::trust::written_names` (CRL-010). A GeneralName is decoded only to
//! be judged well formed (its Name is compared from its own bytes), so a value
//! under 0xDC in it is not refused: it decoded before, and nothing reads it as a UniversalString.
//! A value that is no Unicode text is refused there too (PATH-040), and in an
//! extension by `crate::set_order`.
//!
//! A certificate is refused before any of this when its issuer or subject is
//! over 1 MiB, or when it has more fields than the walk to its names reads
//! (PATH-041); a CRL, a bare Name and a GeneralName are not.
use crate::x509_model::Certificate;
#[cfg(feature = "verify-core")]
use crate::x509_model::{CertificateList, Name};
#[cfg(feature = "verify-core")]
use ::der::Encode;
use ::der::{Error, ErrorKind, Length};
use alloc::{borrow::Cow, string::String, vec::Vec};

use crate::der::{Node, one, take};
use crate::parse::{CertificateError, CertificateLimit};
use crate::set_order::Shape;

/// The identifier octet of a UniversalString.
pub(crate) const UNIVERSAL_STRING: u8 = 0x1c;

/// The identifier octet `der` reads in its place: PRIVATE class,
/// primitive, number 28.
pub(crate) const PLACEHOLDER: u8 = 0xdc;

/// Whether a decoded value's tag is the placeholder, that is, a name value that
/// was a UniversalString.
#[cfg(feature = "verify-core")]
pub(crate) fn is_placeholder(tag: ::der::Tag) -> bool {
    u8::from(tag) == PLACEHOLDER
}

/// A UniversalString's content octets as text: UCS-4, big endian (X.680
/// clause 41, Table 9). `None` when the length is not a multiple of 4 or a
/// value is no Unicode scalar value.
pub(crate) fn text(content: &[u8]) -> Option<String> {
    let (units, rest) = content.as_chunks::<4>();
    if !rest.is_empty() {
        return None;
    }
    units
        .iter()
        .map(|unit| char::from_u32(u32::from_be_bytes(*unit)))
        .collect()
}

/// Where the names are in the DER being read.
#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Certificate,
    #[cfg(feature = "verify-core")]
    Crl,
    #[cfg(feature = "verify-core")]
    Name,
    /// A GeneralName: only a directoryName, `[4] EXPLICIT Name`, holds one.
    #[cfg(feature = "verify-core")]
    GeneralName,
}

impl Kind {
    fn shape(self) -> Shape {
        match self {
            Self::Certificate => Shape::Certificate,
            #[cfg(feature = "verify-core")]
            Self::Crl => Shape::Crl,
            #[cfg(feature = "verify-core")]
            Self::Name => Shape::Name,
            #[cfg(feature = "verify-core")]
            Self::GeneralName => Shape::GeneralName,
        }
    }
}

/// The names `kind` holds in `der`: at most two, or `None` where the DER is
/// not the shape expected, which the decoder then reports as it did before
/// this module. The fields around the names of a certificate or CRL are a
/// handful, so reading them whole is bounded; the names themselves are
/// walked without being collected (`walk`).
fn names(der: &[u8], kind: Kind) -> Option<Vec<Node<'_>>> {
    #[cfg(feature = "verify-core")]
    if let Kind::GeneralName = kind {
        let explicit = one(der, 0xa4).ok()?;
        return Some(alloc::vec![*explicit.children().ok()?.first()?]);
    }
    let top = one(der, 0x30).ok()?;
    #[cfg(feature = "verify-core")]
    if let Kind::Name = kind {
        return Some(alloc::vec![top]);
    }
    let tbs = top
        .children()
        .ok()?
        .first()?
        .expect(0x30)
        .ok()?
        .children()
        .ok()?;
    match kind {
        // [0] version, serial, signature, issuer, validity, subject.
        Kind::Certificate => {
            let first = usize::from(tbs.first().is_some_and(|field| field.tag == 0xa0));
            Some(alloc::vec![*tbs.get(first + 2)?, *tbs.get(first + 4)?])
        }
        // version INTEGER, signature, issuer; a v1 CRL has no version.
        #[cfg(feature = "verify-core")]
        Kind::Crl => {
            let first = usize::from(tbs.first().is_some_and(|field| field.tag == 0x02));
            Some(alloc::vec![*tbs.get(first + 1)?])
        }
        #[cfg(feature = "verify-core")]
        Kind::Name | Kind::GeneralName => None,
    }
}

/// Calls `visit` on the value of each attribute of the names `kind` holds in
/// `der` (`SEQUENCE OF SET OF SEQUENCE { type, value }`), in order; `None` where
/// the DER is not that shape. It holds no collection of the elements, so a name of any
/// number of RDNs costs no more memory than one of few, and has no count
/// limit: the decoder reads as many.
fn walk(der: &[u8], kind: Kind, mut visit: impl FnMut(Node<'_>)) -> Option<()> {
    for name in names(der, kind)? {
        let mut rdns = name.expect(0x30).ok()?.body;
        while !rdns.is_empty() {
            let mut attributes = take(&mut rdns).ok()?.expect(0x31).ok()?.body;
            while !attributes.is_empty() {
                let mut parts = take(&mut attributes).ok()?.expect(0x30).ok()?.body;
                take(&mut parts).ok()?;
                let value = take(&mut parts).ok()?;
                if parts.is_empty() {
                    visit(value);
                }
            }
        }
    }
    Some(())
}

/// Whether the identifier octet of each attribute value of the Name `der` is
/// one of `tags`; false for what is no Name.
#[cfg(feature = "verify-core")]
pub(crate) fn name_holds_only(der: &[u8], tags: &[u8]) -> bool {
    let mut only = true;
    walk(der, Kind::Name, |value| only &= tags.contains(&value.tag)).is_some() && only
}

/// The identifier octet of a UTF8String.
pub(crate) const UTF8_STRING: u8 = 0x0c;

/// The identifier octet of a BMPString.
pub(crate) const BMP_STRING: u8 = 0x1e;

/// The identifier octet of a VisibleString.
const VISIBLE_STRING: u8 = 0x1a;

/// The refusal of a certificate or CRL whose issuer or subject holds a
/// VisibleString, which OpenSSL reads in no name (PATH-051). `der` knows the
/// tag, so it never gives this kind itself.
pub(crate) const NAME_WITH_A_VISIBLE_STRING: ErrorKind = ErrorKind::TagUnknown {
    byte: VISIBLE_STRING,
};

/// Why a name value of identifier octet `tag` and content octets `body` is no
/// Unicode text, which OpenSSL refuses to read (PATH-040): a UTF8String that
/// is not UTF-8 (`crypto/asn1/a_mbstr.c:99-103`), or a BMPString of odd
/// length (`:81-84`) or holding a surrogate unit, which is no character of
/// UCS-2 (`:128-131`, `type_str` at `:363-364`). `None` for any other value.
pub(crate) fn no_unicode_text(tag: u8, body: &[u8]) -> Option<ErrorKind> {
    match tag {
        UTF8_STRING => core::str::from_utf8(body).err().map(ErrorKind::Utf8),
        BMP_STRING => {
            let (units, rest) = body.as_chunks::<2>();
            (!rest.is_empty()
                || units
                    .iter()
                    .any(|unit| (0xd800..=0xdfff).contains(&u16::from_be_bytes(*unit))))
            .then_some(ErrorKind::Value {
                tag: ::der::Tag::BmpString,
            })
        }
        _ => None,
    }
}

/// The offset of `part`, a sub-slice, in `whole`.
fn offset(whole: &[u8], part: &[u8]) -> usize {
    part.as_ptr() as usize - whole.as_ptr() as usize
}

/// `der` with each UniversalString name value re-tagged for `der`, and
/// the attributes of each RDN in DER order (`crate::set_order`).
#[cfg(feature = "verify-core")]
pub(crate) fn readable(der: &[u8], kind: Kind) -> Result<Cow<'_, [u8]>, Error> {
    walked_readable(der, kind).map(|(readable, _)| readable)
}

/// `readable`, and whether the names were walked to their last value.
fn walked_readable(der: &[u8], kind: Kind) -> Result<(Cow<'_, [u8]>, bool), Error> {
    let mut refused = None;
    #[cfg(feature = "verify-core")]
    let refuses_placeholder = !matches!(kind, Kind::GeneralName);
    #[cfg(not(feature = "verify-core"))]
    let refuses_placeholder = true;
    // A bare Name or GeneralName is read to be compared, whatever it holds.
    #[cfg(feature = "verify-core")]
    let of_file = matches!(kind, Kind::Certificate | Kind::Crl);
    #[cfg(not(feature = "verify-core"))]
    let of_file = true;
    let walked = walk(der, kind, |value| {
        let at = offset(der, value.full);
        let refusal = match value.tag {
            PLACEHOLDER if refuses_placeholder => Some(ErrorKind::TagUnknown { byte: PLACEHOLDER }),
            VISIBLE_STRING if of_file => Some(NAME_WITH_A_VISIBLE_STRING),
            tag => no_unicode_text(tag, value.body),
        };
        if let Some(kind) = refusal
            && refused.is_none()
        {
            let position = Length::try_from(at).unwrap_or(Length::ZERO);
            refused = Some(Error::new(kind, position));
        }
    });
    if let Some(error) = refused {
        return Err(error);
    }
    // After the walk, so that a refusal is of the first value the file holds.
    let mut readable = None;
    crate::set_order::make_readable(der, kind.shape(), &mut readable);
    let readable = readable.map_or(Cow::Borrowed(der), Cow::Owned);
    Ok((readable, walked.is_some()))
}

/// How many fields the tbsCertificate of `der` has, up to the first that is
/// not whole; or the limit that refuses the certificate (PATH-041), asked
/// before anything of it is decoded: more fields than `names` reads, which
/// would leave its names unread by the walk, or a name longer than OpenSSL
/// reads. Only a certificate's names are capped: a CRL that did not load, or a
/// compared name that did not decode, would be gone on without, and white space
/// makes any name as long as its writer likes (CRL-041).
fn fields_within_limits(der: &[u8]) -> Result<usize, CertificateLimit> {
    let tbs = one(der, 0x30).and_then(|top| take(&mut { top.body }));
    let (mut rest, mut fields) = (tbs.map_or(&[][..], |tbs| tbs.body), 0);
    while !rest.is_empty() && take(&mut rest).is_ok() {
        if fields == CertificateLimit::FIELDS {
            return Err(CertificateLimit::Fields(fields));
        }
        fields += 1;
    }
    let names = names(der, Kind::Certificate).unwrap_or_default();
    match names.iter().map(|name| name.full.len()).max() {
        Some(octets) if octets > CertificateLimit::NAME_OCTETS => {
            Err(CertificateLimit::Name(octets))
        }
        _ => Ok(fields),
    }
}

/// The first field after the subjectPublicKeyInfo of `der`, a certificate that
/// `x509_model` decodes, that is not `[1]`, `[2]` or `[3]`, each at most once and
/// in this order (PATH-049). `der` skips each context-specific field of a
/// lower number than the one it looks for.
fn stray_field(der: &[u8]) -> Option<Error> {
    let tbs = one(der, 0x30).and_then(|top| take(&mut { top.body }));
    let mut rest = tbs.map_or(&[][..], |tbs| tbs.body);
    // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo,
    // after the version where there is one.
    let mut before = 6 + usize::from(rest.first() == Some(&0xa0));
    let mut last = 0;
    while !rest.is_empty() {
        let at = Length::try_from(offset(der, rest)).unwrap_or(Length::ZERO);
        let Ok(field) = take(&mut rest) else {
            return Some(Error::new(ErrorKind::Failed, at));
        };
        if before > 0 {
            before -= 1;
            continue;
        }
        let number = field.tag & 0x1f;
        if field.tag & 0xc0 != 0x80 || number <= last || number > 3 {
            let kind = match ::der::Tag::try_from(field.tag) {
                Ok(actual) => ErrorKind::TagUnexpected {
                    expected: None,
                    actual,
                },
                Err(error) => error.kind(),
            };
            return Some(Error::new(kind, at));
        }
        last = number;
    }
    None
}

/// The attributes of `rdn`, decoded here, in the order of their encodings in
/// the file, if that was DER's: a UniversalString stands where its own tag puts
/// it, not the one it is held under.
#[cfg(feature = "verify-core")]
pub(crate) fn in_written_order(
    rdn: &crate::x509_model::RelativeDistinguishedName,
) -> Vec<&crate::x509_model::AttributeTypeAndValue> {
    use ::der::{Encode, Tagged};
    let mut attributes: Vec<_> = rdn.0.iter().collect();
    let held = |value: &::der::Any| u8::from(value.tag()) == PLACEHOLDER;
    if attributes.len() > 1 && attributes.iter().any(|attribute| held(&attribute.value)) {
        attributes.sort_by_cached_key(|attribute| {
            let mut der = attribute.to_der().unwrap_or_default();
            if held(&attribute.value) {
                let value = attribute.value.encoded_len().ok();
                let at = value.and_then(|length| usize::try_from(length).ok());
                let at = at.and_then(|length| der.len().checked_sub(length));
                if let Some(tag) = at.and_then(|at| der.get_mut(at)) {
                    *tag = UNIVERSAL_STRING;
                }
            }
            der
        });
    }
    attributes
}

/// Gives back the room the lists of `name` do not use, which changes nothing
/// it holds. `der` grows a list as it reads it, from room for four, and
/// most RDNs hold one attribute: without this a name of many takes three times
/// the memory (LIMIT-T049). Each RDN is cloned, which has the room it needs:
/// `shrink_to_fit` leaves what it gives back in pieces too small to use again, and
/// the `ShortRdns` rows of `held_memory_figures` then take up to 2.6 times as much.
fn trim_name(name: &mut crate::x509_model::Name) {
    name.0.shrink_to_fit();
    for rdn in &mut name.0 {
        *rdn = rdn.clone();
    }
}

/// A certificate decoded as `x509_model` decodes it, but for the
/// UniversalString names described in the module documentation and a date
/// before 1970 (`crate::early_time`), its lists with the room they need. One over a limit is not decoded (PATH-041), nor is
/// one with a stray field after its key (PATH-049), nor
/// one `x509_model` decodes whose names the walk does not read whole: what it
/// would refuse there was not looked at. None is known
/// (`every_certificate_x509_cert_decodes_has_its_names_located`).
pub(crate) fn decode_certificate(der: &[u8]) -> Result<Certificate, CertificateError> {
    use ::der::Decode;
    let fields = fields_within_limits(der)?;
    let (mut readable, walked) = walked_readable(der, Kind::Certificate)?;
    crate::early_time::put_stand_ins(der, &mut readable);
    let mut certificate = Certificate::from_der(&readable)?;
    if !walked {
        return Err(CertificateLimit::Fields(fields).into());
    }
    if let Some(error) = stray_field(der) {
        return Err(error.into());
    }
    let tbs = &mut certificate.tbs_certificate;
    trim_name(&mut tbs.issuer);
    trim_name(&mut tbs.subject);
    tbs.extensions.iter_mut().for_each(Vec::shrink_to_fit);
    Ok(certificate)
}

/// A CRL decoded as [`decode_certificate`] decodes a certificate, a v1 CRL that
/// leaves its version out too (CRL-077). One that has extensions all the same,
/// which need v2, or that does not decode, is refused for the missing version.
#[cfg(feature = "verify-core")]
pub(crate) fn decode_crl(der: &[u8]) -> Result<CertificateList, Error> {
    if let Some(written) = with_version(der)
        && let Ok(crl) = decode_versioned_crl(&written)
        && !has_extensions(&crl)
    {
        return Ok(crl);
    }
    decode_versioned_crl(der)
}

/// Whether the CRL or an entry of it has the field for extensions, even of none.
#[cfg(feature = "verify-core")]
fn has_extensions(crl: &CertificateList) -> bool {
    let tbs = &crl.tbs_cert_list;
    let mut entries = tbs.revoked_certificates.iter().flatten();
    tbs.crl_extensions.is_some() || entries.any(|entry| entry.crl_entry_extensions.is_some())
}

/// The v1 CRL `der`, which leaves its version out, with version 0 written:
/// `crate::x509_model` decodes no CRL without one. `None` for anything else.
#[cfg(feature = "verify-core")]
pub(crate) fn with_version(der: &[u8]) -> Option<Vec<u8>> {
    const V1: [u8; 3] = [0x02, 1, 0];
    let mut rest = der;
    let mut list = take(&mut rest).ok()?.expect(0x30).ok()?.body;
    let tbs = take(&mut list).ok()?.expect(0x30).ok()?.body;
    // signature, issuer, thisUpdate.
    let mut fields = tbs;
    take(&mut fields).ok()?.expect(0x30).ok()?;
    take(&mut fields).ok()?.expect(0x30).ok()?;
    matches!(take(&mut fields).ok()?.tag, 0x17 | 0x18).then_some(())?;
    let inner = header(::der::Tag::Sequence, V1.len() + tbs.len())?;
    let outer = header(
        ::der::Tag::Sequence,
        inner.len() + V1.len() + tbs.len() + list.len(),
    )?;
    Some([&outer, &inner, &V1[..], tbs, list, rest].concat())
}

/// The identifier and length octets of a value of `octets` octets.
#[cfg(feature = "verify-core")]
pub(crate) fn header(tag: ::der::Tag, octets: usize) -> Option<Vec<u8>> {
    ::der::Header::new(tag, octets).ok()?.to_der().ok()
}

#[cfg(feature = "verify-core")]
fn decode_versioned_crl(der: &[u8]) -> Result<CertificateList, Error> {
    use ::der::Decode;
    let mut readable = readable(der, Kind::Crl)?;
    crate::early_time::put_crl_stand_ins(der, &mut readable);
    let mut crl = CertificateList::from_der(&readable)?;
    let tbs = &mut crl.tbs_cert_list;
    trim_name(&mut tbs.issuer);
    tbs.crl_extensions.iter_mut().for_each(Vec::shrink_to_fit);
    if let Some(entries) = &mut tbs.revoked_certificates {
        entries.shrink_to_fit();
        for entry in entries {
            entry
                .crl_entry_extensions
                .iter_mut()
                .for_each(Vec::shrink_to_fit);
        }
    }
    Ok(crl)
}

/// Whether a GeneralName decodes as [`decode_certificate`] decodes a certificate, a
/// directoryName with a UniversalString too, one RDN held decoded at a time
/// (LIMIT-T068).
#[cfg(feature = "verify-core")]
pub(crate) fn judge_general_name(der: &[u8]) -> Result<(), Error> {
    crate::set_order::judge_general_name(&readable(der, Kind::GeneralName)?)
}

/// Whether a Name decodes that is compared, one RDN held decoded at a time
/// (`set_order::judge_compared_name`): one [`name_from_der`] refuses too, whose
/// RDN stood in an extension with a padded OID.
#[cfg(feature = "verify-core")]
pub(crate) fn compared_name_decodes(der: &[u8]) -> bool {
    readable(der, Kind::Name).is_ok_and(|der| crate::set_order::judge_compared_name(&der).is_ok())
}

/// A Name decoded as [`decode_certificate`] decodes a certificate.
#[cfg(feature = "verify-core")]
pub(crate) fn name_from_der(der: &[u8]) -> Result<Name, Error> {
    use ::der::Decode;
    Name::from_der(&readable(der, Kind::Name)?)
}

/// The DER of `name` with its UniversalString values as they were read.
#[cfg(feature = "verify-core")]
pub(crate) fn name_der(name: &Name) -> Result<Vec<u8>, Error> {
    Ok(crate::set_order::restored(
        name.to_der()?,
        Kind::Name.shape(),
    ))
}

/// The DER of `certificate`, built or decoded, with its UniversalString name
/// values as they were read; a date before 1970 has its stand-in, so one that
/// was decoded is encoded by [`read_certificate_der`].
#[cfg(feature = "verify-core")]
pub(crate) fn certificate_der(certificate: &Certificate) -> Result<Vec<u8>, Error> {
    Ok(crate::set_order::restored(
        certificate.to_der()?,
        Kind::Certificate.shape(),
    ))
}

/// [`certificate_der`] of the certificate decoded from `der`, with its dates as
/// `der` has them (`crate::early_time`).
#[cfg(feature = "verify-core")]
pub(crate) fn read_certificate_der(
    certificate: &Certificate,
    der: &[u8],
) -> Result<Vec<u8>, Error> {
    Ok(crate::early_time::restore(
        certificate_der(certificate)?,
        der,
    ))
}

/// The DER of `crl` with its UniversalString name values as they were read; a
/// date before 1970 has its stand-in (`crate::early_time`).
#[cfg(feature = "verify-core")]
pub(crate) fn crl_der(crl: &CertificateList) -> Result<Vec<u8>, Error> {
    Ok(crate::set_order::restored(crl.to_der()?, Kind::Crl.shape()))
}

#[cfg(all(test, feature = "verify-core"))]
mod tests {
    use super::*;
    use ::der::Tagged;
    use alloc::vec;

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match body.len() {
            short @ 0..128 => out.push(short as u8),
            short @ 128..256 => out.extend([0x81, short as u8]),
            short @ 256..0x1_0000 => out.extend([0x82, (short >> 8) as u8, short as u8]),
            long => out.extend([0x83, (long >> 16) as u8, (long >> 8) as u8, long as u8]),
        }
        out.extend_from_slice(body);
        out
    }

    fn ucs4(text: &str) -> Vec<u8> {
        text.chars()
            .flat_map(|c| u32::from(c).to_be_bytes())
            .collect()
    }

    fn seq(body: &[u8]) -> Vec<u8> {
        tlv(0x30, body)
    }

    /// `CN=<value>` with the value of the given identifier octet.
    fn name(tag: u8, value: &[u8]) -> Vec<u8> {
        let attribute = tlv(0x30, &[tlv(6, &[0x55, 4, 3]), tlv(tag, value)].concat());
        tlv(0x30, &tlv(0x31, &attribute))
    }

    #[test]
    fn a_ucs4_value_reads_as_text() {
        assert_eq!(text(&ucs4("rssig ß 😀")).as_deref(), Some("rssig ß 😀"));
        assert_eq!(text(&[]).as_deref(), Some(""));
        // Not whole characters.
        assert_eq!(text(&[0, 0, 0]), None);
        assert_eq!(text(&[0, 0, 0, b'a', 0]), None);
        // A surrogate and a value past U+10FFFF are no scalar value.
        assert_eq!(text(&[0, 0, 0xd8, 0]), None);
        assert_eq!(text(&[0, 0x11, 0, 0]), None);
        assert_eq!(text(&[0xff, 0xff, 0xff, 0xff]), None);
    }

    #[test]
    fn a_name_with_a_universal_string_decodes_and_encodes_as_it_was_written() {
        let der = name(0x1c, &ucs4("rssig test root"));
        assert!(::der::Decode::from_der(&der).map(|_: Name| ()).is_err());
        let decoded = name_from_der(&der).unwrap();
        let value = &decoded.0[0].0.as_slice()[0].value;
        assert!(is_placeholder(value.tag()));
        assert_eq!(text(value.value()).as_deref(), Some("rssig test root"));
        // `der` writes the placeholder; the module writes what was read.
        assert_ne!(decoded.to_der().unwrap(), der);
        assert_eq!(name_der(&decoded).unwrap(), der);
    }

    #[test]
    fn other_names_decode_unchanged() {
        for tag in [0x0c, 0x13, 0x1e] {
            let der = name(tag, b"\0a");
            assert!(matches!(readable(&der, Kind::Name), Ok(Cow::Borrowed(_))));
            assert_eq!(name_der(&name_from_der(&der).unwrap()).unwrap(), der);
        }
    }

    #[test]
    fn a_malformed_universal_string_is_left_for_x509_cert_to_refuse() {
        for value in [vec![0, 0, 0], vec![0, 0, 0xd8, 0], vec![0, 0x11, 0, 0]] {
            let der = name(0x1c, &value);
            assert!(matches!(readable(&der, Kind::Name), Ok(Cow::Borrowed(_))));
            let error = name_from_der(&der).unwrap_err();
            assert!(
                matches!(error.kind(), ErrorKind::TagUnknown { byte: 0x1c }),
                "{error}"
            );
        }
    }

    /// PATH-034: an extension is judged by a copy that `der` reads, which
    /// holds no UniversalString, and its value is not changed; x509-cert by
    /// itself reads none there.
    #[test]
    fn an_extension_name_with_a_universal_string_is_judged_to_decode() {
        use crate::set_order::judge;
        use crate::x509_model::extensions::SubjectAltName;
        use ::der::Decode;
        let san = |name: &[u8]| tlv(0x30, name);
        let directory = |rdns: &[Vec<u8>]| tlv(0xa4, &tlv(0x30, &rdns.concat()));
        let text = ucs4("\u{e9}");
        let good = [(3, 0x1c, &text[..])];
        let party = |tag: u8, value: &[u8]| {
            let field = |number, tag, value: &[u8]| tlv(number, &tlv(tag, value));
            let fields = [field(0xa0, tag, value), field(0xa1, 0x0c, b"p")];
            tlv(0xa5, &fields.concat())
        };
        for name in [
            directory(&[rdn(&good)]),
            directory(&[rdn(&[(3, 0x0c, b"a"), (11, 0x1c, &text)])]),
            party(0x1c, &text),
        ] {
            assert!(SubjectAltName::from_der(&san(&name)).is_err());
            assert!(judge::<SubjectAltName>(&san(&name)).is_ok(), "{name:02x?}");
        }
        for name in [
            // No whole character, and a surrogate.
            directory(&[rdn(&[(3, 0x1c, &[0, 0, 0])])]),
            party(0x1c, &[0, 0, 0xd8, 0]),
            // The tag it is held under beside it, in any RDN.
            directory(&[rdn(&good), rdn(&[(3, PLACEHOLDER, &text)])]),
            directory(&[rdn(&[(3, PLACEHOLDER, &text), (11, 0x1c, &text)])]),
        ] {
            assert!(judge::<SubjectAltName>(&san(&name)).is_err(), "{name:02x?}");
        }
        // Beside an x400Address both are read (PATH-013), and an RDN that
        // repeats one is refused, as any an extension holds (PATH-048).
        let x400_address = tlv(0xa3, &tlv(0x30, &[]));
        let beside = [
            &x400_address[..],
            &directory(&[rdn(&good)]),
            &party(0x1c, &text),
        ];
        assert!(judge::<SubjectAltName>(&san(&beside.concat())).is_ok());
        let twice = directory(&[rdn(&[good[0], good[0]])]);
        assert!(judge::<SubjectAltName>(&san(&twice)).is_err());
        // That tag alone decodes, as any private tag.
        let private = directory(&[rdn(&[(3, PLACEHOLDER, &text)])]);
        assert!(judge::<SubjectAltName>(&san(&private)).is_ok());
    }

    /// An RDN of the given `(type, tag, content)` attributes.
    fn rdn(attributes: &[(u8, u8, &[u8])]) -> Vec<u8> {
        let attributes: Vec<u8> = attributes
            .iter()
            .flat_map(|(last, tag, content)| {
                tlv(
                    0x30,
                    &[tlv(6, &[0x55, 4, *last]), tlv(*tag, content)].concat(),
                )
            })
            .collect();
        tlv(0x31, &attributes)
    }

    /// `der` sorts the attributes of an RDN as it decodes, by type and then by
    /// tag: the placeholder, a larger tag, moves a UniversalString past another
    /// value of its type, and the name is written back, and its attributes
    /// reported, in the order of the file (PATH-034).
    #[test]
    fn a_universal_string_in_a_multi_valued_rdn_is_read_and_written_back() {
        let (a, b) = (ucs4("a"), ucs4("b"));
        for (attributes, moves) in [
            // Beside a value of its own type, with a tag between the two.
            (
                vec![(11, 0x1c, &a[..]), (11, 0x1e, &[0u8, b'b', 0, b'c'][..])],
                true,
            ),
            // Two of them, and beside another type.
            (vec![(11, 0x1c, &a[..]), (11, 0x1c, &b[..])], false),
            (vec![(3, 0x0c, &b"a"[..]), (11, 0x1c, &a[..])], false),
            // One that stands twice (PATH-048).
            (vec![(11, 0x1c, &a[..]), (11, 0x1c, &a[..])], false),
        ] {
            let der = tlv(0x30, &rdn(&attributes));
            let name = name_from_der(&der).unwrap();
            assert_eq!(name_der(&name).unwrap(), der);
            assert_eq!(judge_general_name(&tlv(0xa4, &der)), Ok(()));
            let held: Vec<_> = name.0[0].0.iter().collect();
            let written = in_written_order(&name.0[0]);
            assert_eq!(held != written, moves, "{der:02x?}");
            for (attribute, (_, tag, content)) in written.iter().zip(&attributes) {
                let held = if *tag == 0x1c { PLACEHOLDER } else { *tag };
                assert_eq!(u8::from(attribute.value.tag()), held);
                assert_eq!(attribute.value.value(), *content);
            }
            // Written in another order, it is the same name, in DER order.
            let reversed: Vec<_> = attributes.iter().rev().copied().collect();
            let reversed = name_from_der(&tlv(0x30, &rdn(&reversed))).unwrap();
            assert_eq!(name_der(&reversed).unwrap(), der);
        }
        // One that is no text, or beside its stand-in tag, is refused there too.
        for attributes in [
            [(3, 0x0c, &b"a"[..]), (11, 0x1c, &[0, 0, 0][..])],
            [(3, 0x0c, &b"a"[..]), (11, PLACEHOLDER, &a[..])],
        ] {
            assert!(name_from_der(&tlv(0x30, &rdn(&attributes))).is_err());
        }
    }

    /// The same beside a type that only the engine's model holds, of one octet
    /// or of 40 (PATH-033), which a GeneralName is read with too.
    #[test]
    fn a_universal_string_beside_a_type_const_oid_does_not_hold_is_written_back() {
        for octets in [1, 40] {
            let id = tlv(6, &[0x2a; 40][..octets]);
            let other = tlv(0x30, &[id, tlv(0x0c, b"a")].concat());
            let text = tlv(
                0x30,
                &[tlv(6, &[0x55, 4, 11]), tlv(0x1c, &ucs4("a"))].concat(),
            );
            let mut attributes = [other, text];
            attributes.sort();
            let der = tlv(0x30, &tlv(0x31, &attributes.concat()));
            attributes.reverse();
            let reversed = tlv(0x30, &tlv(0x31, &attributes.concat()));
            for written in [&der, &reversed] {
                let name = name_from_der(written).unwrap();
                assert_eq!(name_der(&name).unwrap(), der);
                assert_eq!(judge_general_name(&tlv(0xa4, written)), Ok(()));
            }
        }
    }

    /// A name of any number of RDNs is walked: the walk has no element cap,
    /// so a UniversalString in the last of 20 000 RDNs is read, and the
    /// placeholder tag is refused there as anywhere.
    #[test]
    fn a_name_of_many_rdns_is_walked_to_its_last_value() {
        let many = |tag: u8, content: &[u8]| {
            let mut rdns = rdn(&[(11, 0x0c, b"a")]).repeat(20_000);
            rdns.extend(rdn(&[(3, tag, content)]));
            let len = rdns.len();
            let mut der = vec![0x30, 0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8];
            der.extend(rdns);
            der
        };
        let der = many(0x1c, &ucs4("last"));
        let name = name_from_der(&der).unwrap();
        assert_eq!(name.0.len(), 20_001);
        assert_eq!(name_der(&name).unwrap(), der);
        let error = name_from_der(&many(PLACEHOLDER, &ucs4("last"))).unwrap_err();
        assert!(
            matches!(error.kind(), ErrorKind::TagUnknown { byte: PLACEHOLDER }),
            "{error}"
        );
    }

    /// A directoryName GeneralName is decoded to be judged well formed and its
    /// Name is compared from its own bytes, so a value under 0xDC in it still
    /// decodes, as it did before PATH-034; a UniversalString there reads.
    #[test]
    fn a_general_name_with_the_placeholder_tag_still_decodes() {
        let general = |tag: u8, content: &[u8]| tlv(0xa4, &name(tag, content));
        assert!(judge_general_name(&general(PLACEHOLDER, &ucs4("rssig"))).is_ok());
        assert!(judge_general_name(&general(0x1c, &ucs4("rssig"))).is_ok());
        // A UniversalString that is no whole character does not.
        assert!(judge_general_name(&general(0x1c, &[0, 0, 0])).is_err());
    }

    #[test]
    fn the_placeholder_tag_in_a_name_is_refused() {
        let der = name(PLACEHOLDER, &ucs4("rssig"));
        let error = name_from_der(&der).unwrap_err();
        assert!(
            matches!(error.kind(), ErrorKind::TagUnknown { byte: PLACEHOLDER }),
            "{error}"
        );
    }

    /// PATH-040 (PATH-T057): a BMPString of odd length or holding a
    /// surrogate unit, and a UTF8String that is not UTF-8, refuse the name
    /// that holds one, alone in its RDN or beside another attribute, as a
    /// Name and as a directoryName GeneralName (a certificate's and a CRL's
    /// names go through the same walk: `a_name_that_is_no_unicode_text_refuses_what_holds_it`
    /// in `tests/cli/certificate_paths.rs`); whole values read.
    #[test]
    fn a_name_value_that_is_no_unicode_text_is_refused() {
        let bmp = |error: &Error| {
            matches!(
                error.kind(),
                ErrorKind::Value {
                    tag: ::der::Tag::BmpString
                }
            )
        };
        let utf8 = |error: &Error| matches!(error.kind(), ErrorKind::Utf8(_));
        for (tag, value, refused) in [
            (BMP_STRING, &[0xd8, 0x00][..], bmp as fn(&Error) -> bool),
            (BMP_STRING, &[0xdf, 0xff][..], bmp),
            (BMP_STRING, &[0x00, 0x61, 0x00][..], bmp),
            (UTF8_STRING, &[0x61, 0xff][..], utf8),
            // A surrogate written as UTF-8 (CESU-8) is no UTF-8 either.
            (UTF8_STRING, &[0xed, 0xa0, 0x80][..], utf8),
        ] {
            let alone = name(tag, value);
            let beside = tlv(0x30, &rdn(&[(3, 0x0c, b"a"), (10, tag, value)]));
            for der in [&alone, &beside] {
                let error = name_from_der(der).unwrap_err();
                assert!(refused(&error), "{value:02x?}: {error}");
                let general = tlv(0xa4, der);
                assert!(judge_general_name(&general).is_err(), "{value:02x?}");
            }
        }
        // Whole values read: a BMPString of whole units holding no
        // surrogate, as high as U+FFFF, and UTF-8 of any length.
        for (tag, value) in [
            (BMP_STRING, &[0x00, 0x61, 0xff, 0xff][..]),
            (BMP_STRING, &[0xd7, 0xff, 0xe0, 0x00][..]),
            (UTF8_STRING, "zoë 💡".as_bytes()),
        ] {
            assert!(name_from_der(&name(tag, value)).is_ok(), "{value:02x?}");
        }
    }

    /// PATH-051: a VisibleString refuses the certificate or CRL whose issuer or
    /// subject holds it, in an RDN of one attribute or several, and no name
    /// that is read only to be compared.
    #[test]
    fn a_visible_string_refuses_a_certificate_or_crl_and_no_bare_name() {
        let visible = name(VISIBLE_STRING, b"a");
        let beside = tlv(0x30, &rdn(&[(3, 0x0c, b"a"), (10, VISIBLE_STRING, b"b")]));
        let other = name(0x0c, b"a");
        let empty = tlv(0x30, &[]);
        let certificate = |issuer: &[u8], subject: &[u8]| {
            tlv(
                0x30,
                &tlv(
                    0x30,
                    &[&tlv(2, &[1]), &empty, issuer, &empty, subject].concat(),
                ),
            )
        };
        let crl = |issuer: &[u8]| tlv(0x30, &tlv(0x30, &[&empty[..], issuer].concat()));
        // Of a type const-oid does not hold (PATH-033).
        let [short, long] = [2, 40].map(|octets| {
            let id = tlv(6, &[0x2a; 40][..octets]);
            let attribute = tlv(0x30, &[id, tlv(VISIBLE_STRING, b"a")].concat());
            tlv(0x30, &tlv(0x31, &attribute))
        });
        for named in [&visible, &beside, &short, &long] {
            for (der, kind) in [
                (certificate(named, &other), Kind::Certificate),
                (certificate(&other, named), Kind::Certificate),
                (crl(named), Kind::Crl),
            ] {
                let error = readable(&der, kind).unwrap_err();
                assert_eq!(error.kind(), NAME_WITH_A_VISIBLE_STRING);
            }
            assert!(name_from_der(named).is_ok());
        }
        // A GeneralName's may hold one.
        for named in [&visible, &beside, &short, &long] {
            assert!(judge_general_name(&tlv(0xa4, named)).is_ok());
        }
        assert!(readable(&certificate(&other, &other), Kind::Certificate).is_ok());
        assert!(readable(&crl(&other), Kind::Crl).is_ok());
    }

    #[test]
    fn a_name_that_is_not_a_name_is_left_to_x509_cert() {
        for der in [vec![], vec![0x30], vec![0x31, 0], vec![0x30, 2, 0x31, 0]] {
            assert!(matches!(readable(&der, Kind::Name), Ok(Cow::Borrowed(_))));
        }
    }

    /// PATH-041: a certificate's issuer and subject are read up to 1,048,576
    /// octets each, as OpenSSL reads a name, and no other name has a cap: a CRL
    /// or a compared name that did not decode would be gone on without.
    #[test]
    fn a_certificates_names_are_read_up_to_a_mebibyte() {
        const MOST: usize = 1 << 20;
        let name = |octets: usize| {
            // The headers of the SEQUENCE, SET, SEQUENCE and value are of five octets.
            let value = tlv(0x0c, &vec![b'a'; octets - 25]);
            let name = seq(&tlv(
                0x31,
                &seq(&[&[6, 3, 0x55, 4, 12][..], &value].concat()),
            ));
            assert_eq!(name.len(), octets);
            name
        };
        let algorithm = seq(&[6, 3, 42, 3, 4]);
        let time = tlv(0x17, b"270101000000Z");
        let bits = [3, 1, 0];
        let certificate = |issuer: &[u8], subject: &[u8]| {
            let validity = seq(&[&time[..], &time].concat());
            let key = seq(&[&algorithm[..], &bits].concat());
            let tbs = [&[2, 1, 1][..], &algorithm, issuer, &validity, subject, &key];
            seq(&[&seq(&tbs.concat())[..], &algorithm, &bits].concat())
        };
        let (most, over) = (name(MOST), name(MOST + 1));
        assert!(decode_certificate(&certificate(&most, &most)).is_ok());
        for (issuer, subject) in [(&over, &most), (&most, &over)] {
            let decoded = decode_certificate(&certificate(issuer, subject));
            // Not the certificate, which a failure would print whole.
            let text = decoded
                .err()
                .map(|error| alloc::format!("{error}"))
                .unwrap_or_default();
            assert!(text.contains("1048577 octets"), "{text}");
        }
        let crl = seq(&[
            &seq(&[&[2, 1, 1][..], &algorithm, &over, &time].concat())[..],
            &algorithm,
            &bits,
        ]
        .concat());
        assert!(decode_crl(&crl).is_ok());
        assert!(name_from_der(&over).is_ok());
        assert!(judge_general_name(&tlv(0xa4, &over)).is_ok());
    }

    /// CRL-077: a v1 CRL that leaves its version out decodes as the one that
    /// writes it, at lengths of one octet and of more; an error's position is that
    /// of the octets given; and nothing else is given a version.
    #[test]
    fn a_v1_crl_decodes_without_its_version() {
        let name = seq(&rdn(&[(3, 0x0c, b"a")]));
        let algorithm = seq(&[6, 3, 42, 3, 4]);
        let time = tlv(0x17, b"270101000000Z");
        let entry = seq(&[&[2, 1, 7][..], &time].concat());
        let crl = |version: &[u8], after: &[u8]| {
            let tbs = [version, &algorithm, &name, &time, after].concat();
            seq(&[&seq(&tbs)[..], &algorithm, &[3, 1, 0]].concat())
        };
        for entries in [0, 1, 3, 4, 10, 20] {
            let entries = seq(&entry.repeat(entries));
            let (absent, written) = (crl(&[], &entries), crl(&[2, 1, 0], &entries));
            assert_eq!(with_version(&absent).as_ref(), Some(&written));
            assert_eq!(decode_crl(&absent), decode_crl(&written));
            assert!(decode_crl(&absent).is_ok());
            assert_eq!(with_version(&written), None);
        }
        // What does not decode, and a v1 CRL with extensions, even of none, is
        // refused as what it is without its version.
        let listed = seq(&seq(&[&[2, 1, 7][..], &time, &[0x30, 0]].concat()));
        for after in [&[5, 0][..], &[0xa0, 2, 0x30, 0], &listed] {
            let (absent, written) = (crl(&[], after), crl(&[2, 1, 0], after));
            assert_eq!(decode_crl(&written).is_ok(), after != [5, 0]);
            assert_eq!(decode_crl(&absent), decode_versioned_crl(&absent));
            assert!(decode_crl(&absent).is_err());
        }
        assert_eq!(with_version(&name), None);
        assert_eq!(with_version(&[]), None);
    }

    /// PATH-049: what follows a certificate's key is `[1]`, `[2]` and `[3]`, each
    /// at most once and in this order. Every row of up to four of `[0]` to
    /// `[4]`, with and without a version field; `x509-cert` alone decodes more.
    #[test]
    fn a_certificates_fields_after_its_key_are_each_once_and_in_order() {
        use ::der::Decode;
        let name = seq(&rdn(&[(3, 0x0c, b"a")]));
        let algorithm = seq(&[6, 3, 42, 3, 4]);
        let validity = seq(&tlv(0x17, b"270101000000Z").repeat(2));
        let key = seq(&[&algorithm[..], &[3, 1, 0]].concat());
        let written: [&[u8]; 5] = [
            &[0xa0, 0],
            &[0x81, 2, 0, 1],
            &[0x82, 2, 0, 1],
            &[0xa3, 2, 0x30, 0],
            &[0x84, 0],
        ];
        let mut skipped = 0;
        for version in [&[][..], &[0xa0, 3, 2, 1, 2]] {
            let head = [
                version,
                &[2, 1, 1],
                &algorithm,
                &name,
                &validity,
                &name,
                &key,
            ]
            .concat();
            let mut rows: Vec<Vec<usize>> = vec![vec![]];
            for at in 0.. {
                let Some(row) = rows.get(at).cloned() else {
                    break;
                };
                let after: Vec<u8> = row.iter().flat_map(|n| written[*n]).copied().collect();
                let tbs = seq(&[&head[..], &after].concat());
                let der = seq(&[&tbs[..], &algorithm, &[3, 1, 0]].concat());
                let in_order = row.iter().all(|n| (1..=3).contains(n))
                    && row.is_sorted_by(|before, after| before < after);
                let decoded = decode_certificate(&der);
                assert_eq!(decoded.is_ok(), in_order, "{row:?}");
                if !in_order && Certificate::from_der(&der).is_ok() {
                    skipped += 1;
                    // The octet of the first field that is out of place.
                    let good = (0..row.len())
                        .take_while(|end| {
                            row[..=*end].iter().all(|n| (1..=3).contains(n))
                                && row[..=*end].is_sorted_by(|before, after| before < after)
                        })
                        .map(|at| written[row[at]].len())
                        .sum::<usize>();
                    let octet =
                        offset(&der, &der[der.len() - 3 - algorithm.len()..]) - after.len() + good;
                    let error = alloc::format!("{}", decoded.unwrap_err());
                    assert!(
                        error.ends_with(&alloc::format!("at DER byte {octet}")),
                        "{row:?}: {error}"
                    );
                }
                if row.len() < 4 {
                    rows.extend((0..written.len()).map(|n| [&row[..], &[n]].concat()));
                }
            }
        }
        assert!(skipped > 0);
    }

    /// PATH-041: only the count of its fields keeps a certificate that
    /// `x509_model` decodes from having its names walked to the last value, where
    /// the cap, PATH-040 and PATH-034's placeholder are checked. For each
    /// committed certificate, and each change of one octet of two small ones.
    /// Where another way appears, such a certificate is refused as a limit, and
    /// this fails.
    #[test]
    fn every_certificate_x509_cert_decodes_has_its_names_located() {
        use ::der::Decode;
        let located = |der: &[u8]| {
            let decodes = Certificate::from_der(der).is_ok();
            if decodes {
                assert_eq!(
                    names(der, Kind::Certificate).map(|names| names.len()),
                    Some(2)
                );
                assert!(walk(der, Kind::Certificate, |_| {}).is_some());
            }
            decodes
        };
        let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures");
        let mut committed = 0;
        for entry in std::fs::read_dir(fixtures).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|extension| extension == "der") {
                committed += usize::from(located(&std::fs::read(&path).unwrap()));
            }
        }
        assert!(committed > 10, "{committed}");
        let root = std::fs::read(std::path::Path::new(fixtures).join("root.der")).unwrap();
        // Of no extensions and one attribute a name.
        let name = seq(&rdn(&[(3, 0x0c, b"a")]));
        let algorithm = seq(&[6, 3, 42, 3, 4]);
        let validity = seq(&tlv(0x17, b"270101000000Z").repeat(2));
        let key = seq(&[&algorithm[..], &[3, 1, 0]].concat());
        let tbs = [
            &[0xa0, 3, 2, 1, 2, 2, 1, 1][..],
            &algorithm,
            &name,
            &validity,
            &name,
            &key,
        ];
        let small = seq(&[&seq(&tbs.concat())[..], &algorithm, &[3, 1, 0]].concat());
        for whole in [small, root] {
            assert!(located(&whole));
            let mut changed = whole.clone();
            for at in 0..whole.len() {
                for octet in 0..=u8::MAX {
                    changed[at] = octet;
                    located(&changed);
                }
                changed[at] = whole[at];
            }
        }
    }
}
