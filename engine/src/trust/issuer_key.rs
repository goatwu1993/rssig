//! The key a certificate's CRLs are checked under: its issuer's on one path,
//! with the names, the identifiers and the cRLSign permission that go with it.
use super::names::CanonicalName;
use crate::report::DecodedCertificate;
use ::der::oid::AssociatedOid;
use ::der::{Decode, Encode};
use alloc::{rc::Rc, vec, vec::Vec};
use anyhow::Result;
use x509_cert::{Certificate, ext::pkix::SubjectKeyIdentifier};

/// A certificate of an issuer: its issuer name and serial number.
#[derive(Clone)]
pub(super) struct CertificateName {
    pub(super) issuer: Rc<CanonicalName>,
    pub(super) serial: Vec<u8>,
}

impl CertificateName {
    pub(super) fn of(cert: &DecodedCertificate) -> Result<Self> {
        let issuer = cert.scope().issuer(cert);
        anyhow::ensure!(!issuer.der().is_empty(), "an issuer has no encoding");
        Ok(Self {
            issuer: Rc::clone(issuer),
            serial: cert.tbs_certificate.serial_number.as_bytes().to_vec(),
        })
    }
}

/// A certificate's subjectPublicKeyInfo as it is written, one copy for all that
/// keeps it while its certificate is held, with its SHA-256: all that is kept
/// with a CRL's signature checked under it. A CRL may name an embedded
/// certificate as its signer whose key is as long as the file, and outlives
/// the certificate where a CRL source is asked (LIMIT-011).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Spki {
    der: Rc<[u8]>,
    pub(super) sha256: [u8; 32],
}

impl From<Vec<u8>> for Spki {
    fn from(der: Vec<u8>) -> Self {
        use sha2::Digest;
        Self {
            sha256: sha2::Sha256::digest(&der).into(),
            der: der.into(),
        }
    }
}

impl core::ops::Deref for Spki {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.der
    }
}

/// The key, identifier and CRL-signing permission of a certificate's issuer
/// on one path.
#[derive(Clone)]
pub(super) struct IssuerKey {
    pub(super) spki: Spki,
    pub(super) key_id: Option<Vec<u8>>,
    /// The issuer's certificate, and any configured root that is this same
    /// anchor: the certificates an authorityKeyIdentifier may name by issuer
    /// and serial.
    pub(super) certificates: Vec<CertificateName>,
    /// Identifiers of other configured roots that are this same anchor.
    pub(super) other_key_ids: Vec<Vec<u8>>,
    /// Another configured root that is this same anchor names no key, so a
    /// CRL naming a different one cannot be disproved.
    pub(super) undisprovable: bool,
    /// Whether the key may sign CRLs: its certificate's KeyUsage, when
    /// present, includes cRLSign (CRL-015). For an anchor, every configured
    /// root that is this same anchor must permit it (CRL-053); webpki does
    /// not track anchor KeyUsage, so rssig reads it from the configured roots.
    pub(super) crl_sign: bool,
    /// The first configured root that is this anchor and whose KeyUsage
    /// does not decode, so it does not permit cRLSign (CRL-053). Named with
    /// the failure when no root's KeyUsage decodes and omits cRLSign
    /// (`key_usage_omits`, CRL-054).
    pub(super) key_usage_malformed: Option<DecodedCertificate>,
    /// A configured root that is this anchor has a KeyUsage that decodes and
    /// omits cRLSign: that, not a malformed one, is then the failure.
    pub(super) key_usage_omits: bool,
}

/// What a configured root's KeyUsage says about cRLSign (CRL-015, CRL-053).
/// A KeyUsage that does not decode cannot show cRLSign, so it does not
/// permit it, and its CRLs fail closed; without revocation such a root fails
/// the path that ends at it (PATH-013).
#[derive(Clone, Copy)]
pub(super) enum RootCrlSign {
    /// No KeyUsage, or one that includes cRLSign.
    Permits,
    /// A KeyUsage that decodes and omits cRLSign.
    Omits,
    /// A KeyUsage that does not decode.
    Malformed,
}

impl RootCrlSign {
    pub(super) fn of(root: &Certificate) -> Self {
        match permits_crl_sign(root) {
            Ok(true) => Self::Permits,
            Ok(false) => Self::Omits,
            Err(_) => Self::Malformed,
        }
    }
}

/// Whether a certificate's KeyUsage, when present, includes cRLSign
/// (RFC 5280 section 4.2.1.3).
fn permits_crl_sign(cert: &Certificate) -> Result<bool> {
    use x509_cert::ext::pkix::KeyUsage;
    Ok(cert
        .tbs_certificate
        .get::<KeyUsage>()
        .map_err(crate::compat_error)?
        .is_none_or(|(_, ku)| ku.crl_sign()))
}

/// The public key `spki` holds, alike however it is written: an elliptic curve
/// point by its x coordinate, compressed or not, and any other key by its bits
/// alone, not its AlgorithmIdentifier. Two keys it takes for one that are not
/// (a point and its negative, whose private keys are each other's) are one
/// holder's. An `spki` that does not decode, under which no signature verifies,
/// is itself.
pub(super) fn key_value(spki: &[u8]) -> &[u8] {
    const EC_PUBLIC_KEY: ::der::asn1::ObjectIdentifier =
        ::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    let Ok((algorithm, bits)) = algorithm_and_key(spki) else {
        return spki;
    };
    if algorithm != EC_PUBLIC_KEY {
        return bits;
    }
    // SEC 1 section 2.3.3: 4, x and y, or 2 or 3 (by y) and x.
    match bits.split_first() {
        Some((4, point)) => &point[..point.len() / 2],
        Some((_, x)) => x,
        None => &[],
    }
}

/// The algorithm of `spki` and its subjectPublicKey's octets:
/// SEQUENCE { SEQUENCE { algorithm, parameters }, subjectPublicKey }. The
/// parameters are not read.
fn algorithm_and_key(spki: &[u8]) -> ::der::Result<(::der::asn1::ObjectIdentifier, &[u8])> {
    use ::der::{Header, Reader, SliceReader, asn1::BitStringRef};
    let mut reader = SliceReader::new(spki)?;
    Header::decode(&mut reader)?;
    let identifier = Header::decode(&mut reader)?;
    let end = (reader.position() + identifier.length)?;
    let algorithm = ::der::asn1::ObjectIdentifier::decode(&mut reader)?;
    let parameters = (end - reader.position())?;
    reader.read_slice(parameters)?;
    let key = BitStringRef::decode(&mut reader)?;
    Ok((algorithm, key.raw_bytes()))
}

impl IssuerKey {
    /// Its public key as [`key_value`] gives it.
    pub(super) fn value(&self) -> &[u8] {
        key_value(&self.spki)
    }

    pub(super) fn of(cert: &DecodedCertificate, anchor: bool) -> Result<Self> {
        let identity = cert.scope().identity(cert)?.clone();
        let mut key = Self {
            spki: identity.spki,
            key_id: identity.key_id,
            certificates: vec![CertificateName::of(cert)?],
            other_key_ids: Vec::new(),
            undisprovable: false,
            crl_sign: true,
            key_usage_malformed: None,
            key_usage_omits: false,
        };
        // An anchor's permission is set by every configured root for its
        // key (`PathEvaluator::anchor_key`).
        if !anchor {
            key.crl_sign = permits_crl_sign(cert)?;
        }
        Ok(key)
    }
    /// Let a configured root with this anchor's name and key forbid cRLSign
    /// (CRL-015, CRL-053): one whose KeyUsage omits it, or does not decode
    /// and so cannot show it.
    pub(super) fn restrict_crl_sign_by(
        &mut self,
        permission: RootCrlSign,
        root: &DecodedCertificate,
    ) {
        match permission {
            RootCrlSign::Permits => {}
            RootCrlSign::Omits => {
                self.crl_sign = false;
                self.key_usage_omits = true;
            }
            RootCrlSign::Malformed => {
                self.crl_sign = false;
                if self.key_usage_malformed.is_none() {
                    self.key_usage_malformed = Some(root.clone());
                }
            }
        }
    }
    /// The root whose KeyUsage does not decode, when that is why the anchor
    /// may not sign CRLs (CRL-054).
    pub(super) fn malformed_key_usage(&self) -> Option<&DecodedCertificate> {
        self.key_usage_malformed
            .as_ref()
            .filter(|_| !self.crl_sign && !self.key_usage_omits)
    }
    /// Whether `identifier` names this key.
    pub(super) fn names(&self, identifier: &[u8]) -> bool {
        self.key_id.as_deref() == Some(identifier)
            || self.other_key_ids.iter().any(|id| id == identifier)
    }
}

#[derive(Clone)]
pub(super) struct IssuerIdentity {
    pub(super) key_id: Option<Vec<u8>>,
    pub(super) spki: Spki,
}

/// The subject key identifier bytes when present, and the SPKI DER.
pub(super) fn issuer_identity(cert: &Certificate) -> Result<IssuerIdentity> {
    let key_id = cert
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id == SubjectKeyIdentifier::OID)
        .and_then(|e| SubjectKeyIdentifier::from_der(e.extn_value.as_bytes()).ok())
        .map(|ski| ski.0.as_bytes().to_vec());
    let spki = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(crate::compat_error)?
        .into();
    Ok(IssuerIdentity { key_id, spki })
}
