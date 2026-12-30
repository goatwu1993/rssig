//! What an error that names certificates a CRL could settle carries of them,
//! beside the names its `details` hold (LIMIT-T055): why each is asked
//! about, and the octets a CRL source is asked with, which a caller of the
//! error can take too (LIMIT-T053).
use crate::report::DecodedCertificate;
use alloc::sync::Arc;

/// Why a CRL source is asked about a certificate, in the order it is asked.
/// A new reason joins [`Gap::ALL`], and every list of the three follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gap {
    /// The certificate has no CRL at all.
    WithoutCrl,
    /// Its only CRLs have expired.
    Expired,
    /// Its only CRLs are unusable for another reason a CRL from a source
    /// could replace.
    Replaceable,
}

impl Gap {
    pub(crate) const ALL: [Self; 3] = [Self::WithoutCrl, Self::Expired, Self::Replaceable];

    /// The detail that lists the names of these certificates: the only
    /// place in the engine that holds the three names
    /// (`product_code_reads_nothing_out_of_details`).
    pub(crate) const fn key(self) -> &'static str {
        match self {
            Self::WithoutCrl => "certificates_without_crl",
            Self::Expired => "certificates_with_expired_crl",
            Self::Replaceable => "certificates_with_replaceable_crl",
        }
    }
}

/// A list of `T` for each [`Gap`], in the order of [`Gap::ALL`].
pub(crate) type ByGap<T> = [T; Gap::ALL.len()];

/// A certificate an error names, as the file holds it (PATH-031): one it asks
/// about, the one it is about, or the one of its path it affects. It
/// shares its octets with the certificate they were decoded into, so an error,
/// its outcome and their clones hold them once.
#[derive(Clone)]
pub(crate) struct AskedCertificate {
    sha256: Arc<str>,
    der: Arc<[u8]>,
}

impl AskedCertificate {
    pub(crate) fn of(certificate: &DecodedCertificate) -> Self {
        Self {
            sha256: certificate.scope().sha256(certificate).into(),
            der: certificate.shared_der(),
        }
    }

    /// The SHA-256 of its octets, lowercase hex, as its name gives it.
    pub(crate) fn sha256(&self) -> &str {
        &self.sha256
    }

    pub(crate) fn der(&self) -> &Arc<[u8]> {
        &self.der
    }

    /// Its object, decoded now: an error holds the octets alone (LIMIT-T053).
    /// They decoded when the verification read them, so it is never `None`.
    pub(crate) fn object(&self) -> Option<crate::x509::Certificate> {
        let certificate = crate::oid::certificate_from_der(&self.der).ok()?;
        Some(crate::x509::Certificate::shared(
            Arc::clone(&self.der),
            Arc::new(certificate),
            &self.sha256,
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::domain::VerificationError;
    use alloc::vec::Vec;

    /// The certificates `error` asks a CRL source about, which are those its
    /// `details` list, by gap and in order; and it says it is of a lifetime
    /// signer when its `details` do.
    pub(crate) fn asked_as_listed(error: &VerificationError) -> Vec<&AskedCertificate> {
        let mut every = Vec::new();
        for (gap, certificates) in error.asked() {
            let listed: Vec<&str> = error
                .details()
                .get(gap.key())
                .and_then(|list| list.as_array())
                .into_iter()
                .flatten()
                .map(|report| report["sha256"].as_str().unwrap())
                .collect();
            let named: Vec<&str> = certificates.iter().map(|c| c.sha256()).collect();
            assert_eq!(named, listed, "{gap:?}");
            every.extend(certificates);
        }
        // An error that carries nothing gives no gap to compare above.
        let listed = |gap: Gap| error.details().get(gap.key())?.as_array().map(Vec::len);
        let listed: usize = Gap::ALL.into_iter().filter_map(listed).sum();
        assert_eq!(every.len(), listed);
        assert_eq!(error.asks(), listed > 0);
        assert_eq!(
            error.is_of_a_lifetime_signer(),
            error.details().contains_key("lifetime_signing")
        );
        every
    }
}
