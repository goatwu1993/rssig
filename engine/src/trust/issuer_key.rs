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

/// The key, identifier and CRL-signing permission of a certificate's issuer
/// on one path.
#[derive(Clone)]
pub(super) struct IssuerKey {
    pub(super) spki: Vec<u8>,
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

impl IssuerKey {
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
    pub(super) spki: Vec<u8>,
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
        .map_err(crate::compat_error)?;
    Ok(IssuerIdentity { key_id, spki })
}
