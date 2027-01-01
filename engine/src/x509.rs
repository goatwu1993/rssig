//! Certificate and CRL objects (LIB-T037): a certificate or a CRL decoded from
//! DER, with the bytes it was decoded from and readers of its fields.
//!
//! An object is a decoding, never a verdict: nothing here checks a signature,
//! a validity period, a trust store or a revocation status, and an object
//! that decodes says nothing about whether its certificate is trusted.
//! `from_der` reads through the one boundary that decodes a certificate or a
//! CRL in the engine (`crate::oid`), so it accepts DER exactly when
//! verification and trust loading decode it (PATH-033, PATH-034, PATH-040).
//! It refuses, as they do, a certificate over a limit of PATH-041 or with a
//! stray field after its key (PATH-049).
//!
//! A certificate's reader gives the value its report has for the field, in the
//! report's type but for `sha256`, which lends the text made with the object, and for the
//! three decoded extensions, whose readers also say why one does not decode.
//! It builds that value when it is called, but for `sha256` and a CRL's two
//! dates, which `from_der` makes once. The three readers of a decoded extension and `extensions` read
//! through the functions the report is built with (`crate::report`); each
//! other field is read here and again where the report is built, and tests
//! compare the two over the committed `.der` fixtures that decode, and a CRL's
//! readers with the engine's decoding over the `.crl` ones.
// No `unwrap`, `expect`, `panic!` or `unreachable!` outside tests, as in
// `report.rs`: every reader runs on whatever DER a caller decoded.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable
    )
)]
use crate::{
    crypto::Hash,
    domain::{
        BasicConstraintsReport, CertificateReport, DistinguishedName, EkuReport, ExtensionReport,
        KeyUsageReport, OidReport, UndecodedReason, hex,
    },
    report,
};
use alloc::{string::String, sync::Arc, vec::Vec};
use core::fmt;

/// A certificate decoded from DER, with those bytes.
///
/// Two are equal, and hash alike, when their DER is: a certificate written
/// two ways (an extension's `critical FALSE` written out, which DER leaves
/// out) decodes to the same fields and is two objects (PATH-031). A clone
/// shares the bytes and the decoding.
#[derive(Clone)]
pub struct Certificate(Arc<HeldCertificate>);

struct HeldCertificate {
    /// Shared with the verification that decoded it, when one did.
    der: Arc<[u8]>,
    sha256: String,
    /// Shared as `der` is: a result holds one decoding of a certificate.
    certificate: Arc<crate::x509_model::Certificate>,
}

impl Certificate {
    /// The certificate `der` encodes: one DER certificate and nothing after
    /// it, not PEM. It fails on DER that does not decode, as verification
    /// refuses a file's certificate and trust loading a root, and before
    /// decoding a certificate whose issuer or subject is over 1 MiB or that
    /// has more than 16,384 fields (PATH-041). It sets
    /// no limit on the length of the whole: the memory a decoding takes
    /// grows with the DER, so a caller bounds the length of DER it does not
    /// trust.
    pub fn from_der(der: &[u8]) -> Result<Self, DecodeError> {
        let certificate = crate::oid::certificate_from_der(der)
            .map_err(|error| DecodeError::new(Decoded::Certificate, error.into()))?;
        Ok(Self(Arc::new(HeldCertificate {
            der: der.into(),
            sha256: hex(&Hash::Sha256.digest(der)),
            certificate: Arc::new(certificate),
        })))
    }

    /// The bytes it was decoded from, never the decoding encoded again
    /// (PATH-031).
    pub fn der(&self) -> &[u8] {
        &self.0.der
    }

    /// [`der`](Self::der) as a PEM `CERTIFICATE` block: the base64 in lines
    /// of 64 characters, each line ended by a line feed.
    pub fn to_pem(&self) -> String {
        pem("CERTIFICATE", &self.0.der)
    }

    /// SHA-256 of [`der`](Self::der), in lowercase hex, as every result
    /// names a certificate. Computed once, when the object is made.
    pub fn sha256(&self) -> &str {
        &self.0.sha256
    }

    /// 1, 2 or 3.
    pub fn version(&self) -> u8 {
        self.tbs().version as u8 + 1
    }

    /// The serial number's content octets, in lowercase hex.
    pub fn serial_number(&self) -> String {
        hex(self.tbs().serial_number.as_bytes())
    }

    pub fn subject(&self) -> DistinguishedName {
        DistinguishedName::parse(&self.tbs().subject)
    }

    pub fn issuer(&self) -> DistinguishedName {
        DistinguishedName::parse(&self.tbs().issuer)
    }

    /// notBefore, in seconds since the Unix epoch, negative before 1970.
    pub fn not_before(&self) -> i64 {
        crate::early_time::dates(&self.0.certificate, &self.0.der)[0]
    }

    /// notAfter, in seconds since the Unix epoch, negative before 1970.
    pub fn not_after(&self) -> i64 {
        crate::early_time::dates(&self.0.certificate, &self.0.der)[1]
    }

    /// The algorithm of the subject's public key.
    pub fn public_key_algorithm(&self) -> OidReport {
        OidReport::new(&self.tbs().subject_public_key_info.algorithm.oid)
    }

    /// The algorithm the certificate is signed with.
    pub fn signature_algorithm(&self) -> OidReport {
        OidReport::new(&self.0.certificate.signature_algorithm.oid)
    }

    /// Every extension, in the certificate's order, each with its value as
    /// DER; empty for a certificate without extensions.
    pub fn extensions(&self) -> Vec<ExtensionReport> {
        report::extensions(self.tbs().extensions.as_deref().unwrap_or_default())
    }

    /// basicConstraints: `Ok(None)` when the certificate does not carry it,
    /// and the reason when it is there and does not decode or is repeated,
    /// so the two stay different answers (PATH-015).
    pub fn basic_constraints(&self) -> Result<Option<BasicConstraintsReport>, UndecodedReason> {
        report::basic_constraints(self.tbs())
    }

    /// keyUsage, as [`basic_constraints`](Self::basic_constraints) reads
    /// basicConstraints.
    pub fn key_usage(&self) -> Result<Option<KeyUsageReport>, UndecodedReason> {
        report::key_usage(self.tbs())
    }

    /// extKeyUsage, as [`basic_constraints`](Self::basic_constraints) reads
    /// basicConstraints. A purpose that is no DER OID makes it one that does
    /// not decode.
    pub fn extended_key_usage(&self) -> Result<Option<EkuReport>, UndecodedReason> {
        report::extended_key_usage(self.tbs())
    }

    /// The object of a certificate a verification decoded, which shares
    /// the octets and the decoding, and takes the digest the verification
    /// made of those octets: nothing is decoded or hashed again.
    pub(crate) fn shared(
        der: Arc<[u8]>,
        certificate: Arc<crate::x509_model::Certificate>,
        sha256: &str,
    ) -> Self {
        Self(Arc::new(HeldCertificate {
            der,
            sha256: sha256.into(),
            certificate,
        }))
    }

    /// The decoded certificate, for the engine's own judgements.
    #[cfg(feature = "appx")]
    pub(crate) fn decoded(&self) -> &crate::x509_model::Certificate {
        &self.0.certificate
    }

    /// The certificate as a result names one (PATH-042): its SHA-256 and
    /// its subject, or the subject's length when its DER is over the cut.
    pub(crate) fn named(&self) -> crate::domain::NamedCertificate {
        crate::domain::NamedCertificate::named(&self.0.certificate, &self.0.sha256, || {
            report::name_display(&self.tbs().subject).into()
        })
    }

    /// Its report, which [`crate::inspect::certificate`] returns.
    pub(crate) fn report(&self) -> CertificateReport {
        CertificateReport::new(&self.0.certificate, &self.0.der)
    }

    fn tbs(&self) -> &crate::x509_model::TbsCertificate {
        &self.0.certificate.tbs_certificate
    }
}

/// A CRL decoded from DER, with those bytes.
///
/// Beside its bytes it holds the CRL's header, decoded, and not its entries:
/// it says which CRL this is,
/// as a result's `crls` does (CRL-065), and has no reader of who is listed.
/// Two are equal, and hash alike, when their DER is, and a clone shares the
/// bytes and the header.
#[derive(Clone)]
pub struct Crl(Arc<HeldCrl>);

struct HeldCrl {
    /// Shared with the trust store that held it, when one did.
    der: Arc<[u8]>,
    sha256: String,
    issuer: crate::x509_model::Name,
    dates: crate::early_time::CrlDates,
    signature_algorithm: crate::x509_model::Oid,
    extensions: Vec<crate::x509_model::Extension>,
}

impl Crl {
    /// The CRL `der` encodes: one DER CRL and nothing after it, not PEM. It
    /// fails on DER that does not decode, as trust loading refuses a CRL.
    /// Decoding checks syntax only, never the CRL's signature, issuer or
    /// dates. It sets no limit of size of its own,
    /// nor on its issuer's name, as [`Certificate::from_der`] does on a
    /// certificate's (PATH-041).
    pub fn from_der(der: &[u8]) -> Result<Self, DecodeError> {
        Self::shared(der.into())
            .map_err(|error| DecodeError::new(Decoded::Crl, crate::compat_error(error)))
    }

    /// The object of a CRL whose octets something else holds, which it
    /// shares: a trust store's, in a verification's result.
    pub(crate) fn shared(der: Arc<[u8]>) -> ::der::Result<Self> {
        let crl = crate::oid::crl_from_der(&der)?;
        let sha256 = hex(&Hash::Sha256.digest(&der));
        let dates = crate::early_time::crl_dates(&crl.tbs_cert_list, &der);
        Ok(Self::of(
            der,
            &crl.tbs_cert_list,
            dates,
            &crl.signature_algorithm.oid,
            sha256,
        ))
    }

    /// The object of a CRL already decoded from `der`, of `dates`, whose SHA-256
    /// is `sha256`, in hex: nothing is decoded or hashed again.
    pub(crate) fn of(
        der: Arc<[u8]>,
        tbs: &crate::x509_model::TbsCertList,
        dates: crate::early_time::CrlDates,
        signature_algorithm: &crate::x509_model::Oid,
        sha256: String,
    ) -> Self {
        Self(Arc::new(HeldCrl {
            der,
            sha256,
            issuer: tbs.issuer.clone(),
            dates,
            signature_algorithm: signature_algorithm.clone(),
            extensions: tbs.crl_extensions.clone().unwrap_or_default(),
        }))
    }

    /// The bytes it was decoded from.
    pub fn der(&self) -> &[u8] {
        &self.0.der
    }

    /// [`der`](Self::der) as a PEM `X509 CRL` block: the base64 in lines of
    /// 64 characters, each line ended by a line feed.
    pub fn to_pem(&self) -> String {
        pem("X509 CRL", &self.0.der)
    }

    /// SHA-256 of [`der`](Self::der), in lowercase hex, as every result
    /// names a CRL. Computed once, when the object is made.
    pub fn sha256(&self) -> &str {
        &self.0.sha256
    }

    pub fn issuer(&self) -> DistinguishedName {
        DistinguishedName::parse(&self.0.issuer)
    }

    /// thisUpdate, in seconds since the Unix epoch, negative before 1970
    /// (CRL-071).
    pub fn this_update(&self) -> i64 {
        self.0.dates.this_update
    }

    /// nextUpdate, as [`this_update`](Self::this_update) gives thisUpdate;
    /// `None` for a CRL without one.
    pub fn next_update(&self) -> Option<i64> {
        self.0.dates.next_update
    }

    /// The algorithm the CRL is signed with.
    pub fn signature_algorithm(&self) -> OidReport {
        OidReport::new(&self.0.signature_algorithm)
    }

    /// The CRL's own extensions, not its entries', in the CRL's order, each
    /// with its value as DER.
    pub fn extensions(&self) -> Vec<ExtensionReport> {
        report::extensions(&self.0.extensions)
    }
}

/// Equality, hashing and `Debug` by the bytes, for both objects.
macro_rules! by_der {
    ($object:ident) => {
        impl PartialEq for $object {
            fn eq(&self, other: &Self) -> bool {
                self.0.der == other.0.der
            }
        }

        impl Eq for $object {}

        impl core::hash::Hash for $object {
            fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
                self.0.der.hash(state);
            }
        }

        /// Names the object by its SHA-256; the fields are behind the readers.
        impl fmt::Debug for $object {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($object))
                    .field("sha256", &self.0.sha256)
                    .finish_non_exhaustive()
            }
        }
    };
}

by_der!(Certificate);
by_der!(Crl);

/// `der` as a PEM block of `label` (RFC 7468): the markers, and between them
/// the base64 in lines of 64 characters, every line ended by a line feed.
/// The text has exactly its room and each line is written into it: no other
/// text of the block is made.
pub(crate) fn pem(label: &str, der: &[u8]) -> String {
    use base64ct::{Base64, Encoding};
    /// The octets a line of 64 characters writes.
    const OCTETS: usize = 48;
    let mut out = String::with_capacity(
        Base64::encoded_len(der)
            + der.len().div_ceil(OCTETS)
            + 2 * label.len()
            + "-----BEGIN -----\n-----END -----\n".len(),
    );
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    let mut line = [0u8; 64];
    // At most the last line holds a number of octets that is no multiple of
    // three, so at most it is padded, as the base64 of the whole is.
    for octets in der.chunks(OCTETS) {
        match Base64::encode(octets, &mut line) {
            Ok(text) => out.push_str(text),
            // 48 octets are 64 characters, so the line is never short of
            // room; were it, the octets are still written.
            Err(_) => out.push_str(&Base64::encode_string(octets)),
        }
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Which object some DER did not decode as.
#[derive(Clone, Copy, Debug)]
enum Decoded {
    Certificate,
    Crl,
}

/// DER that does not decode as the object asked for.
///
/// `{}` says which object, `{:#}` adds the decoder's cause once, and
/// `source()` walks it. The cause's wording is a diagnostic, not an
/// interface: there is one failure, and nothing to match.
#[derive(Debug)]
pub struct DecodeError {
    decoded: Decoded,
    inner: anyhow::Error,
}

impl DecodeError {
    /// `inner` is the decoder's cause: a certificate's keeps its type in
    /// every set of features, so that a limit stays one in a chain that holds
    /// this error (PATH-041).
    fn new(decoded: Decoded, inner: anyhow::Error) -> Self {
        Self { decoded, inner }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.decoded {
            Decoded::Certificate => "invalid certificate encoding",
            Decoded::Crl => "invalid CRL encoding",
        })?;
        if f.alternate() {
            write!(f, ": {:#}", self.inner)?;
        }
        Ok(())
    }
}

impl core::error::Error for DecodeError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        let inner: &(dyn core::error::Error + 'static) = self.inner.as_ref();
        Some(inner)
    }
}

#[cfg(test)]
mod tests;
