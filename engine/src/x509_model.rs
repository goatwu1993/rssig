//! The certificate and the CRL the engine reads: the fields and the ASN.1 of
//! x509-cert's types, with an OID that holds its octets at any length.
//!
//! const-oid, and so x509-cert, holds an OID in 39 octets and refuses a valid
//! DER OID (X.690 8.19) of fewer than three octets, of more than 39, with a
//! first sub-identifier of 120 or more, or with an arc of six octets or more or
//! of five whose last is 0x10 or more (PATH-033). Its types name that OID, so a certificate or
//! CRL with such an OID as an algorithm, a name attribute's type or an
//! extension id did not decode (PATH-033, ALG-T009).
//!
//! Only what holds such an OID is defined here. The rest of a field (a serial
//! number, a time, a name value) is x509-cert's or `der`'s own type, and the
//! derive is the one x509-cert uses, so all else decodes, fails and encodes as
//! theirs, but for an RDN that repeats an attribute, which is read (PATH-048),
//! and a serial number of any length that a CRL lists (CRL-076):
//! `the_model_reads_what_x509_cert_reads`. The names, purposes
//! and key identifier of an extension are read with the types of `extensions`.
#[cfg(feature = "verify-core")]
use ::der::{Decode, Error, asn1::Int, oid::AssociatedOid};
use ::der::{
    DecodeValue, DerOrd, EncodeValue, ErrorKind, FixedTag, Header, Length, Reader, Sequence, Tag,
    ValueOrd, Writer,
    asn1::{Any, BitString, ObjectIdentifier, OctetString},
};
use alloc::{boxed::Box, vec::Vec};
use core::{cmp::Ordering, fmt};
#[cfg(feature = "verify-core")]
use x509_cert::time::Time;
use x509_cert::{Version, serial_number::SerialNumber, time::Validity};

/// The octets [`Oid`] holds in place: with its two tags, 24 octets in all.
const IN_PLACE: usize = 22;

/// A DER OID by its content octets. One that decoded is a DER OID that
/// `crate::oid::exact_oid` writes: no other octets decode as one.
#[derive(Clone)]
pub(crate) struct Oid(Octets);

#[derive(Clone)]
enum Octets {
    InPlace(u8, [u8; IN_PLACE]),
    Long(Box<[u8]>),
}

impl Oid {
    fn of(content: &[u8]) -> Self {
        let mut octets = [0; IN_PLACE];
        Self(match octets.get_mut(..content.len()) {
            Some(place) => {
                place.copy_from_slice(content);
                // At most `IN_PLACE`.
                Octets::InPlace(content.len() as u8, octets)
            }
            None => Octets::Long(content.into()),
        })
    }

    /// Its content octets.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            Octets::InPlace(length, octets) => &octets[..usize::from(*length)],
            Octets::Long(octets) => octets,
        }
    }

    /// It as const-oid holds it; `None` when const-oid does not. For comparing
    /// it with the OIDs the engine names and for x509-cert, and to
    /// tell which an extension may hold padded (`extensions`), never for its text.
    #[cfg(feature = "verify-core")]
    pub(crate) fn held(&self) -> Option<ObjectIdentifier> {
        ObjectIdentifier::from_bytes(self.as_bytes()).ok()
    }
}

impl AsRef<[u8]> for Oid {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// As const-oid holds it: for an OID the engine names.
impl From<ObjectIdentifier> for Oid {
    fn from(oid: ObjectIdentifier) -> Self {
        Self::of(oid.as_bytes())
    }
}

impl PartialEq for Oid {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for Oid {}

impl PartialEq<ObjectIdentifier> for Oid {
    fn eq(&self, other: &ObjectIdentifier) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl PartialOrd for Oid {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// By its octets.
impl Ord for Oid {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Oid({:02x?})", self.as_bytes())
    }
}

impl FixedTag for Oid {
    const TAG: Tag = Tag::ObjectIdentifier;
}

impl Oid {
    /// The octets of an OBJECT IDENTIFIER, whatever they are.
    fn read<'a, R: Reader<'a>>(reader: &mut R, header: Header) -> ::der::Result<Self> {
        let length = usize::try_from(header.length)?;
        let mut octets = [0; IN_PLACE];
        if let Some(place) = octets.get_mut(..length) {
            return Ok(Self::of(reader.read_into(place)?));
        }
        // Asked before room is made for what the length says.
        if header.length > reader.remaining_len() {
            // As const-oid asks for one it has room for, so that the error is the same.
            if let Some(room) = [0; 39].get_mut(..length) {
                reader.read_into(room)?;
            }
            return Err(reader.error(ErrorKind::Incomplete {
                expected_len: (reader.position() + header.length)?,
                actual_len: reader.input_len(),
            }));
        }
        Ok(Self(Octets::Long(reader.read_vec(header.length)?.into())))
    }
}

impl<'a> DecodeValue<'a> for Oid {
    fn decode_value<R: Reader<'a>>(reader: &mut R, header: Header) -> ::der::Result<Self> {
        let oid = Self::read(reader, header)?;
        if !crate::oid::is_exact(oid.as_bytes()) {
            return Err(reader.error(ErrorKind::OidMalformed));
        }
        Ok(oid)
    }
}

impl EncodeValue for Oid {
    fn value_len(&self) -> ::der::Result<Length> {
        Length::try_from(self.as_bytes().len())
    }

    fn encode_value(&self, writer: &mut impl Writer) -> ::der::Result<()> {
        writer.write(self.as_bytes())
    }
}

/// `der` orders two values of one length so, and a shorter one first.
impl ValueOrd for Oid {
    fn value_cmp(&self, other: &Self) -> ::der::Result<Ordering> {
        Ok(self.cmp(other))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub(crate) struct AlgorithmIdentifier {
    pub(crate) oid: Oid,
    pub(crate) parameters: Option<Any>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub(crate) struct SubjectPublicKeyInfo {
    pub(crate) algorithm: AlgorithmIdentifier,
    pub(crate) subject_public_key: BitString,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub(crate) struct AttributeTypeAndValue {
    pub(crate) oid: Oid,
    pub(crate) value: Any,
}

#[cfg(feature = "verify-core")]
impl AttributeTypeAndValue {
    /// It as x509-cert holds it, for its text; `None` when const-oid does not
    /// hold its type.
    pub(crate) fn held(&self) -> Option<x509_cert::attr::AttributeTypeAndValue> {
        Some(x509_cert::attr::AttributeTypeAndValue {
            oid: self.oid.held()?,
            value: self.value.clone(),
        })
    }
}

/// A type that is its one member, which it is read and written as.
macro_rules! is_its_member {
    ($outer:ty: $inner:ty) => {
        is_its_member!($outer: $inner, unordered);

        impl ValueOrd for $outer {
            fn value_cmp(&self, other: &Self) -> ::der::Result<Ordering> {
                self.0.value_cmp(&other.0)
            }
        }
    };
    ($outer:ty: $inner:ty, unordered) => {
        impl FixedTag for $outer {
            const TAG: Tag = <$inner as FixedTag>::TAG;
        }

        impl<'a> DecodeValue<'a> for $outer {
            fn decode_value<R: Reader<'a>>(reader: &mut R, header: Header) -> ::der::Result<Self> {
                <$inner as DecodeValue>::decode_value(reader, header).map(Self)
            }
        }

        impl EncodeValue for $outer {
            fn value_len(&self) -> ::der::Result<Length> {
                self.0.value_len()
            }

            fn encode_value(&self, writer: &mut impl Writer) -> ::der::Result<()> {
                self.0.encode_value(writer)
            }
        }
    };
}

#[cfg(feature = "verify-core")]
pub(crate) mod extensions;

/// An RDN, its attributes in DER order. Equal ones are all kept, where `der`'s own
/// SET OF refuses them (PATH-048).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct RelativeDistinguishedName(pub(crate) Vec<AttributeTypeAndValue>);

impl RelativeDistinguishedName {
    /// The RDN of `attributes`, which are put in order.
    fn of(mut attributes: Vec<AttributeTypeAndValue>) -> ::der::Result<Self> {
        let mut failed = None;
        attributes.sort_unstable_by(|a, b| {
            a.der_cmp(b).unwrap_or_else(|error| {
                failed = Some(error);
                Ordering::Equal
            })
        });
        failed.map_or(Ok(Self(attributes)), Err)
    }
}

impl FixedTag for RelativeDistinguishedName {
    const TAG: Tag = Tag::Set;
}

impl<'a> DecodeValue<'a> for RelativeDistinguishedName {
    fn decode_value<R: Reader<'a>>(reader: &mut R, header: Header) -> ::der::Result<Self> {
        Self::of(Vec::decode_value(reader, header)?)
    }
}

impl EncodeValue for RelativeDistinguishedName {
    fn value_len(&self) -> ::der::Result<Length> {
        self.0.value_len()
    }

    fn encode_value(&self, writer: &mut impl Writer) -> ::der::Result<()> {
        self.0.encode_value(writer)
    }
}

impl ValueOrd for RelativeDistinguishedName {
    fn value_cmp(&self, other: &Self) -> ::der::Result<Ordering> {
        self.0.value_cmp(&other.0)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Name(pub(crate) Vec<RelativeDistinguishedName>);
is_its_member!(Name: Vec<RelativeDistinguishedName>);

#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub(crate) struct Extension {
    pub(crate) extn_id: Oid,
    #[asn1(default = "Default::default")]
    pub(crate) critical: bool,
    pub(crate) extn_value: OctetString,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub(crate) struct TbsCertificate {
    #[asn1(context_specific = "0", default = "Default::default")]
    pub(crate) version: Version,
    pub(crate) serial_number: SerialNumber,
    pub(crate) signature: AlgorithmIdentifier,
    pub(crate) issuer: Name,
    pub(crate) validity: Validity,
    pub(crate) subject: Name,
    pub(crate) subject_public_key_info: SubjectPublicKeyInfo,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub(crate) issuer_unique_id: Option<BitString>,
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", optional = "true")]
    pub(crate) subject_unique_id: Option<BitString>,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    pub(crate) extensions: Option<Vec<Extension>>,
}

#[cfg(feature = "verify-core")]
impl TbsCertificate {
    /// The extension `T` and whether it is critical; a repeated one fails.
    pub(crate) fn get<'a, T: Decode<'a> + AssociatedOid>(
        &'a self,
    ) -> Result<Option<(bool, T)>, Error> {
        let mut found = self.filter::<T>();
        let first = found.next();
        if first.is_some() && found.next().is_some() {
            return Err(ErrorKind::Failed.into());
        }
        first.transpose()
    }

    /// Each extension `T`, and whether it is critical.
    pub(crate) fn filter<'a, T: Decode<'a> + AssociatedOid>(
        &'a self,
    ) -> impl Iterator<Item = Result<(bool, T), Error>> + 'a {
        self.extensions
            .iter()
            .flatten()
            .filter(|extension| extension.extn_id == T::OID)
            .map(|extension| {
                let value = T::from_der(extension.extn_value.as_bytes())?;
                Ok((extension.critical, value))
            })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub(crate) struct Certificate {
    pub(crate) tbs_certificate: TbsCertificate,
    pub(crate) signature_algorithm: AlgorithmIdentifier,
    pub(crate) signature: BitString,
}

#[cfg(feature = "verify-core")]
#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub(crate) struct RevokedCert {
    /// One over the 21 octets of a certificate's names no certificate read here.
    pub(crate) serial_number: Int,
    pub(crate) revocation_date: Time,
    pub(crate) crl_entry_extensions: Option<Vec<Extension>>,
}

#[cfg(feature = "verify-core")]
#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub(crate) struct TbsCertList {
    pub(crate) version: Version,
    pub(crate) signature: AlgorithmIdentifier,
    pub(crate) issuer: Name,
    pub(crate) this_update: Time,
    pub(crate) next_update: Option<Time>,
    pub(crate) revoked_certificates: Option<Vec<RevokedCert>>,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub(crate) crl_extensions: Option<Vec<Extension>>,
}

#[cfg(feature = "verify-core")]
#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub(crate) struct CertificateList {
    pub(crate) tbs_cert_list: TbsCertList,
    pub(crate) signature_algorithm: AlgorithmIdentifier,
    pub(crate) signature: BitString,
}

#[cfg(all(test, feature = "verify-core"))]
pub(crate) mod tests;
