//! The names, purposes and key identifiers in a certificate's and a CRL's
//! extensions (policies are `trust::policy`'s): the fields and the ASN.1 of x509-cert's types, with an OID that holds its octets
//! at any length, as the rest of the model has (PATH-033, ALG-T018).
//!
//! x509-cert keeps a padded OID, which [`Oid`] refuses, and an extension with
//! one was always read. It still is ([`ExtensionOid`]): a CRL whose
//! authorityKeyIdentifier was refused for it would go unused, and a revocation
//! it lists with it. A name is compared, and a purpose found, by its octets, so
//! a padded OID is never another.
use super::Oid;
use ::der::{
    Choice, DecodeValue, EncodeValue, ErrorKind, FixedTag, Header, Length, Reader, Sequence, Tag,
    ValueOrd, Writer,
    asn1::{Any, Ia5String, ObjectIdentifier, OctetString, SetOfVec},
    oid::AssociatedOid,
};
use alloc::vec::Vec;
use core::cmp::Ordering;
use x509_cert::{
    ext::pkix::{crl::dp::ReasonFlags, name::EdiPartyName},
    serial_number::SerialNumber,
};

/// An OID in an extension's value: one [`Oid`] reads, or a padded one that
/// const-oid holds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ExtensionOid(Oid);

impl ExtensionOid {
    /// Its content octets.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Whether const-oid, and so x509-cert, holds it.
    fn held(&self) -> bool {
        self.0.held().is_some()
    }
}

impl AsRef<[u8]> for ExtensionOid {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl FixedTag for ExtensionOid {
    const TAG: Tag = Tag::ObjectIdentifier;
}

impl<'a> DecodeValue<'a> for ExtensionOid {
    fn decode_value<R: Reader<'a>>(reader: &mut R, header: Header) -> ::der::Result<Self> {
        let oid = Oid::read(reader, header)?;
        if !crate::oid::is_exact(oid.as_bytes()) && oid.held().is_none() {
            return Err(reader.error(ErrorKind::OidMalformed));
        }
        Ok(Self(oid))
    }
}

impl EncodeValue for ExtensionOid {
    fn value_len(&self) -> ::der::Result<Length> {
        self.0.value_len()
    }

    fn encode_value(&self, writer: &mut impl Writer) -> ::der::Result<()> {
        self.0.encode_value(writer)
    }
}

impl ValueOrd for ExtensionOid {
    fn value_cmp(&self, other: &Self) -> ::der::Result<Ordering> {
        self.0.value_cmp(&other.0)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub(crate) struct AttributeTypeAndValue {
    pub(crate) oid: ExtensionOid,
    pub(crate) value: Any,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct RelativeDistinguishedName(pub(crate) SetOfVec<AttributeTypeAndValue>);
is_its_member!(RelativeDistinguishedName: SetOfVec<AttributeTypeAndValue>);

impl RelativeDistinguishedName {
    /// Whether x509-cert holds each of its OIDs.
    pub(crate) fn held(&self) -> bool {
        self.0.iter().all(|attribute| attribute.oid.held())
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Name(pub(crate) Vec<RelativeDistinguishedName>);
is_its_member!(Name: Vec<RelativeDistinguishedName>);

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct OtherName {
    pub(crate) type_id: ExtensionOid,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    pub(crate) value: Any,
}

/// As x509-cert has it, so without an x400Address.
#[derive(Clone, Debug, Eq, PartialEq, Choice)]
pub(crate) enum GeneralName {
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", constructed = "true")]
    OtherName(OtherName),
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT")]
    Rfc822Name(Ia5String),
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT")]
    DnsName(Ia5String),
    #[asn1(context_specific = "4", tag_mode = "EXPLICIT", constructed = "true")]
    DirectoryName(Name),
    #[asn1(context_specific = "5", tag_mode = "IMPLICIT", constructed = "true")]
    EdiPartyName(EdiPartyName),
    #[asn1(context_specific = "6", tag_mode = "IMPLICIT")]
    UniformResourceIdentifier(Ia5String),
    #[asn1(context_specific = "7", tag_mode = "IMPLICIT")]
    IpAddress(OctetString),
    #[asn1(context_specific = "8", tag_mode = "IMPLICIT")]
    RegisteredId(ExtensionOid),
}

impl GeneralName {
    /// Whether x509-cert holds each of its OIDs.
    pub(crate) fn held(&self) -> bool {
        match self {
            Self::OtherName(name) => name.type_id.held(),
            Self::DirectoryName(name) => name.0.iter().all(RelativeDistinguishedName::held),
            Self::RegisteredId(id) => id.held(),
            _ => true,
        }
    }
}

pub(crate) type GeneralNames = Vec<GeneralName>;

#[derive(Clone, Debug, Eq, PartialEq, Choice)]
pub(crate) enum DistributionPointName {
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", constructed = "true")]
    FullName(GeneralNames),
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", constructed = "true")]
    NameRelativeToCRLIssuer(RelativeDistinguishedName),
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct DistributionPoint {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub(crate) distribution_point: Option<DistributionPointName>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub(crate) reasons: Option<ReasonFlags>,
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", optional = "true")]
    pub(crate) crl_issuer: Option<GeneralNames>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct IssuingDistributionPoint {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub(crate) distribution_point: Option<DistributionPointName>,
    #[asn1(
        context_specific = "1",
        tag_mode = "IMPLICIT",
        default = "Default::default"
    )]
    pub(crate) only_contains_user_certs: bool,
    #[asn1(
        context_specific = "2",
        tag_mode = "IMPLICIT",
        default = "Default::default"
    )]
    pub(crate) only_contains_ca_certs: bool,
    #[asn1(context_specific = "3", tag_mode = "IMPLICIT", optional = "true")]
    pub(crate) only_some_reasons: Option<ReasonFlags>,
    #[asn1(
        context_specific = "4",
        tag_mode = "IMPLICIT",
        default = "Default::default"
    )]
    pub(crate) indirect_crl: bool,
    #[asn1(
        context_specific = "5",
        tag_mode = "IMPLICIT",
        default = "Default::default"
    )]
    pub(crate) only_contains_attribute_certs: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct GeneralSubtree {
    pub(crate) base: GeneralName,
    #[asn1(
        context_specific = "0",
        tag_mode = "IMPLICIT",
        default = "Default::default"
    )]
    pub(crate) minimum: u32,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub(crate) maximum: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct NameConstraints {
    #[asn1(context_specific = "0", optional = "true", tag_mode = "IMPLICIT")]
    pub(crate) permitted_subtrees: Option<Vec<GeneralSubtree>>,
    #[asn1(context_specific = "1", optional = "true", tag_mode = "IMPLICIT")]
    pub(crate) excluded_subtrees: Option<Vec<GeneralSubtree>>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Sequence)]
pub(crate) struct AuthorityKeyIdentifier {
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub(crate) key_identifier: Option<OctetString>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub(crate) authority_cert_issuer: Option<GeneralNames>,
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", optional = "true")]
    pub(crate) authority_cert_serial_number: Option<SerialNumber>,
}

/// An extension whose value is a list.
macro_rules! is_a_list {
    ($($extension:ident: $element:ty,)*) => {
        $(#[derive(Clone, Debug, Default, Eq, PartialEq)]
        pub(crate) struct $extension(pub(crate) Vec<$element>);
        is_its_member!($extension: Vec<$element>, unordered);)*
    };
}

is_a_list! {
    SubjectAltName: GeneralName,
    IssuerAltName: GeneralName,
    CrlDistributionPoints: DistributionPoint,
    ExtendedKeyUsage: ExtensionOid,
}

/// The id of each, under id-ce (2.5.29).
macro_rules! has_id {
    ($($extension:ident: $id:literal,)*) => {
        $(impl AssociatedOid for $extension {
            const OID: ObjectIdentifier = ObjectIdentifier::new_unwrap($id);
        })*
    };
}

has_id! {
    SubjectAltName: "2.5.29.17",
    IssuerAltName: "2.5.29.18",
    IssuingDistributionPoint: "2.5.29.28",
    NameConstraints: "2.5.29.30",
    CrlDistributionPoints: "2.5.29.31",
    AuthorityKeyIdentifier: "2.5.29.35",
    ExtendedKeyUsage: "2.5.29.37",
}
