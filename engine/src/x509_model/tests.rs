//! What the tests build a certificate or CRL of, as x509-cert makes it, and
//! the tests of the model.
use super::*;
use ::der::Encode;
use core::str::FromStr;
use signature::{Keypair, Signer};
use x509_cert::{
    builder::{self, Builder},
    ext::AsExtension,
    spki::{DynSignatureAlgorithmIdentifier, EncodePublicKey, SignatureBitStringEncoding},
};

impl Oid {
    /// The octets it holds outside itself.
    #[cfg(feature = "verify")]
    pub(crate) fn boxed(&self) -> usize {
        match &self.0 {
            Octets::InPlace(..) => 0,
            Octets::Long(octets) => octets.len(),
        }
    }

    /// One of these content octets, a DER OID or not.
    pub(crate) fn unchecked(content: &[u8]) -> Self {
        Self::of(content)
    }
}

impl FromStr for Oid {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let arcs: Result<Vec<u128>, _> = text.split('.').map(str::parse).collect();
        let arcs = arcs.map_err(|_| ErrorKind::OidMalformed)?;
        let [root, second, rest @ ..] = &arcs[..] else {
            return Err(ErrorKind::OidMalformed.into());
        };
        let mut content = Vec::new();
        for arc in core::iter::once(&(root * 40 + second)).chain(rest) {
            let septets = (128 - arc.leading_zeros()).div_ceil(7).max(1);
            content.extend((0..septets).rev().map(|at| {
                let more = if at > 0 { 0x80 } else { 0 };
                (arc >> (7 * at)) as u8 & 0x7f | more
            }));
        }
        Ok(Self::of(&content))
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::oid::dotted(self))
    }
}

impl FromStr for Name {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        Self::from_der(&::der::Encode::to_der(&x509_cert::name::Name::from_str(
            text,
        )?)?)
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::report::name_display(self))
    }
}

impl From<Vec<RelativeDistinguishedName>> for Name {
    fn from(rdns: Vec<RelativeDistinguishedName>) -> Self {
        Self(rdns)
    }
}

impl TryFrom<Vec<AttributeTypeAndValue>> for RelativeDistinguishedName {
    type Error = Error;

    fn try_from(attributes: Vec<AttributeTypeAndValue>) -> Result<Self, Error> {
        Self::of(attributes)
    }
}

impl From<x509_cert::spki::AlgorithmIdentifierOwned> for AlgorithmIdentifier {
    fn from(made: x509_cert::spki::AlgorithmIdentifierOwned) -> Self {
        Self {
            oid: made.oid.into(),
            parameters: made.parameters,
        }
    }
}

impl From<x509_cert::spki::SubjectPublicKeyInfoOwned> for SubjectPublicKeyInfo {
    fn from(made: x509_cert::spki::SubjectPublicKeyInfoOwned) -> Self {
        Self {
            algorithm: made.algorithm.into(),
            subject_public_key: made.subject_public_key,
        }
    }
}

impl SubjectPublicKeyInfo {
    pub(crate) fn from_key<K: x509_cert::spki::EncodePublicKey>(
        key: K,
    ) -> x509_cert::spki::Result<Self> {
        x509_cert::spki::SubjectPublicKeyInfoOwned::from_key(key).map(Into::into)
    }
}

/// What x509-cert decoded, also with an OID that is no DER OID.
impl From<x509_cert::Certificate> for Certificate {
    fn from(read: x509_cert::Certificate) -> Self {
        let tbs = read.tbs_certificate;
        let extensions = tbs.extensions.map(|extensions| {
            extensions
                .into_iter()
                .map(|extension| Extension {
                    extn_id: extension.extn_id.into(),
                    critical: extension.critical,
                    extn_value: extension.extn_value,
                })
                .collect()
        });
        Self {
            tbs_certificate: TbsCertificate {
                version: tbs.version,
                serial_number: tbs.serial_number,
                signature: tbs.signature.into(),
                issuer: tbs.issuer.into(),
                validity: tbs.validity,
                subject: tbs.subject.into(),
                subject_public_key_info: tbs.subject_public_key_info.into(),
                issuer_unique_id: tbs.issuer_unique_id,
                subject_unique_id: tbs.subject_unique_id,
                extensions,
            },
            signature_algorithm: read.signature_algorithm.into(),
            signature: read.signature,
        }
    }
}

impl From<x509_cert::name::Name> for Name {
    fn from(read: x509_cert::name::Name) -> Self {
        let attribute = |read: &x509_cert::attr::AttributeTypeAndValue| AttributeTypeAndValue {
            oid: read.oid.into(),
            value: read.value.clone(),
        };
        let rdns = read.0.iter();
        rdns.map(|rdn| {
            let attributes: Vec<_> = rdn.0.iter().map(attribute).collect();
            attributes.try_into().unwrap()
        })
        .collect::<Vec<_>>()
        .into()
    }
}

impl ::der::pem::PemLabel for Certificate {
    const PEM_LABEL: &'static str = "CERTIFICATE";
}

#[cfg(feature = "verify")]
impl Certificate {
    pub(crate) fn load_pem_chain(pem: &[u8]) -> Result<Vec<Self>, Error> {
        x509_cert::Certificate::load_pem_chain(pem)?
            .iter()
            .map(|certificate| Self::from_der(&certificate.to_der()?))
            .collect()
    }
}

/// x509-cert's, with the model's names.
pub(crate) enum Profile {
    Root,
    SubCA {
        issuer: Name,
        path_len_constraint: Option<u8>,
    },
    Leaf {
        issuer: Name,
        enable_key_agreement: bool,
        enable_key_encipherment: bool,
    },
}

/// x509-cert's `CertificateBuilder`, given and giving the model's types.
pub(crate) struct CertificateBuilder<'s, S>(builder::CertificateBuilder<'s, S>);

/// `name` as x509-cert holds it, which holds each of its OIDs.
pub(crate) fn as_x509_cert(name: &Name) -> x509_cert::name::Name {
    Decode::from_der(&name.to_der().unwrap()).unwrap()
}

impl<'s, S> CertificateBuilder<'s, S>
where
    S: Keypair + DynSignatureAlgorithmIdentifier,
    S::VerifyingKey: EncodePublicKey,
{
    pub(crate) fn new(
        profile: Profile,
        serial_number: SerialNumber,
        validity: Validity,
        subject: Name,
        key: SubjectPublicKeyInfo,
        signer: &'s S,
    ) -> Result<Self, builder::Error> {
        let profile = match profile {
            Profile::Root => builder::Profile::Root,
            Profile::SubCA {
                issuer,
                path_len_constraint,
            } => builder::Profile::SubCA {
                issuer: as_x509_cert(&issuer),
                path_len_constraint,
            },
            Profile::Leaf {
                issuer,
                enable_key_agreement,
                enable_key_encipherment,
            } => builder::Profile::Leaf {
                issuer: as_x509_cert(&issuer),
                enable_key_agreement,
                enable_key_encipherment,
            },
        };
        builder::CertificateBuilder::new(
            profile,
            serial_number,
            validity,
            as_x509_cert(&subject),
            Decode::from_der(&key.to_der()?)?,
            signer,
        )
        .map(Self)
    }

    pub(crate) fn add_extension<E: AsExtension>(
        &mut self,
        extension: &E,
    ) -> Result<(), builder::Error> {
        self.0.add_extension(extension)
    }

    pub(crate) fn build<T: SignatureBitStringEncoding>(self) -> Result<Certificate, builder::Error>
    where
        S: Signer<T>,
    {
        Ok(Certificate::from_der(&self.0.build::<T>()?.to_der()?)?)
    }
}

/// A certificate's serial number as a CRL lists it.
pub(crate) fn listed(serial: SerialNumber) -> ::der::asn1::Int {
    ::der::asn1::Int::new(serial.as_bytes()).unwrap()
}

/// What the engine reads with the model: a certificate or a CRL.
fn read<T: for<'a> Decode<'a> + Encode>(der: &[u8]) -> Result<Vec<u8>, Error> {
    T::from_der(der)?.to_der()
}

/// PATH-033 (ALG-T009): what x509-cert reads the model reads and writes alike,
/// and what x509-cert refuses it refuses for the same reason,
/// but for an OID: it refuses a padded one x509-cert reads, and reads a valid
/// one x509-cert refuses; and for an RDN that repeats an attribute, which it
/// reads (PATH-048). Over each certificate and CRL fixture, and over two
/// of them with each octet changed and cut at each octet.
/// A CRL that lists a serial number over 21 octets is read where x509-cert
/// refuses it (CRL-076).
#[test]
fn the_model_reads_what_x509_cert_reads() {
    fn compare(what: &str, der: &[u8]) -> bool {
        let pairs = [
            (
                read::<Certificate>(der),
                read::<x509_cert::Certificate>(der),
            ),
            (
                read::<CertificateList>(der),
                read::<x509_cert::crl::CertificateList>(der),
            ),
        ];
        // const-oid refuses an OID for its length before it reads it.
        let length = ErrorKind::Length {
            tag: Tag::ObjectIdentifier,
        };
        let malformed = |error: &Error| [ErrorKind::OidMalformed, length].contains(&error.kind());
        let long_serial = Tag::Integer.value_error().kind();
        pairs.into_iter().fold(false, |any, (model, x509_cert)| {
            match (&model, &x509_cert) {
                (Err(error), _) | (_, Err(error)) if malformed(error) => {}
                (Ok(_), Err(error)) if error.kind() == long_serial && lists_long_serial(der) => {}
                (_, Err(error)) if error.kind() == ErrorKind::SetDuplicate => {}
                _ => {
                    let kind = |error: Error| error.kind();
                    let (model, x509_cert) = (model.clone(), x509_cert.clone());
                    assert_eq!(model.map_err(kind), x509_cert.map_err(kind), "{what}");
                }
            }
            any | model.is_ok()
        })
    }
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/fixtures");
    let mut read = 0;
    for entry in std::fs::read_dir(&fixtures).unwrap().map(Result::unwrap) {
        let name = entry.file_name().into_string().unwrap();
        if name.ends_with(".der") || name.ends_with(".crl") {
            read += usize::from(compare(&name, &std::fs::read(entry.path()).unwrap()));
        }
    }
    assert!(read > 100, "{read} fixtures read");
    for name in ["path-root.der", "crl-root-entry-critical-extension.crl"] {
        let der = std::fs::read(fixtures.join(name)).unwrap();
        let mut read = 0;
        for at in 0..der.len() {
            for change in [0x01, 0x80, 0xff] {
                let mut changed = der.clone();
                changed[at] ^= change;
                let what = std::format!("{name}: octet {at} ^ {change:#x}");
                read += usize::from(compare(&what, &changed));
            }
            assert!(!compare(&std::format!("{name} cut at {at}"), &der[..at]));
        }
        assert!(read > der.len(), "{name}: {read} changed ones read");
    }
}

/// Whether a CRL lists a serial number longer than x509-cert reads.
fn lists_long_serial(der: &[u8]) -> bool {
    CertificateList::from_der(der).is_ok_and(|crl| {
        let mut entries = crl.tbs_cert_list.revoked_certificates.iter().flatten();
        entries.any(|entry| entry.serial_number.as_bytes().len() > 21)
    })
}

/// CRL-076: an entry's serial number is read and written at any length and of
/// any sign, in its shortest form alone.
#[test]
fn a_crl_may_list_a_serial_number_of_any_length() {
    let tlv = |tag: u8, body: &[u8]| {
        let mut der = OctetString::new(body).unwrap().to_der().unwrap();
        der[0] = tag;
        der
    };
    for length in [2, 20, 21, 22, 127, 128, 70_000] {
        for (first, second, shortest) in [
            (0x01, 0x01, true),
            (0x81, 0x01, true),
            (0x00, 0x80, true),
            (0xff, 0x7f, true),
            (0x00, 0x7f, false),
            (0xff, 0x80, false),
        ] {
            let mut serial = std::vec![0x01; length];
            serial[..2].copy_from_slice(&[first, second]);
            let fields = [tlv(0x02, &serial), tlv(0x17, b"270101000000Z")];
            let der = tlv(0x30, &fields.concat());
            let read = RevokedCert::from_der(&der);
            if shortest {
                let read = read.unwrap();
                assert_eq!(read.serial_number.as_bytes(), serial);
                assert_eq!(read.to_der().unwrap(), der);
            } else {
                let refused = Tag::Integer.non_canonical_error().kind();
                assert_eq!(read.unwrap_err().kind(), refused, "{first:#x} of {length}");
            }
        }
    }
}

/// An OID is held, compared and written by its octets whether it stands in
/// place or not.
#[test]
fn an_oid_is_its_octets_in_place_or_not() {
    let oid = |length: usize, last: u8| {
        let mut content = std::vec![0x2a; length];
        content[length - 1] = last;
        content
    };
    for length in [1, IN_PLACE - 1, IN_PLACE, IN_PLACE + 1, 127, 128, 70_000] {
        let content = oid(length, 1);
        let mut der = OctetString::new(&content[..]).unwrap().to_der().unwrap();
        der[0] = 0x06;
        let read = Oid::from_der(&der).unwrap();
        assert_eq!(matches!(read.0, Octets::InPlace(..)), length <= IN_PLACE);
        let octets = std::format!("Oid({content:02x?})");
        assert_eq!(std::format!("{read:?}"), octets);
        assert_eq!(read.as_bytes(), content);
        assert_eq!(read.to_der().unwrap(), der);
        let next = Oid::of(&oid(length, 2));
        assert!(read < next && read != next && read == read.clone());
        assert!(length == 1 || Oid::of(&content[..length - 1]) < read);
        // Cut, and of a length past what is there, which takes no room.
        assert!(Oid::from_der(&der[..der.len() - 1]).is_err());
    }
    let error = Oid::from_der(&[0x06, 0x83, 0xff, 0xff, 0xff, 0x2a]).unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::Incomplete { .. }),
        "{error}"
    );
    assert_eq!(core::mem::size_of::<Oid>(), 24);
}
