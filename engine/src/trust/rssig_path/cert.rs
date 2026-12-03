//! Reading a certificate, and a configured root as an anchor, the way rssig's
//! path builder needs them: the fields path building judges, kept as the
//! encoded values the checks read, and every rejection webpki 0.103.16 makes
//! while reading one (`cert.rs`, `x509.rs`, `trust_anchor.rs`,
//! `signed_data.rs`).
//!
//! The certificates a production search reads arrive re-encoded by
//! x509-cert, which has already refused much of what is not DER; configured
//! roots arrive as configured. Either way each rejection below is named and
//! made here, in webpki's order, so that a certificate fails for the same
//! reason in both builders.
use super::error::{PathError, Structure};
use super::reader::{
    CONTEXT_0, CONTEXT_3, INTEGER, OCTET_STRING, OID, Reader, SEQUENCE, nested, optional_boolean,
    read_all, small_unsigned, whole_octets,
};

/// The signed part of a certificate and its signature.
pub(crate) struct SignedData<'a> {
    /// The TBSCertificate's whole encoding: what the signature covers.
    pub(super) data: &'a [u8],
    /// The outer signatureAlgorithm's value (the AlgorithmIdentifier's
    /// content octets).
    pub(super) algorithm: &'a [u8],
    /// The signature's octets.
    pub(super) signature: &'a [u8],
}

/// A certificate as rssig's builder reads it. Each field is the encoded
/// value (content octets) of the element it names.
pub(crate) struct Cert<'a> {
    /// The whole certificate as given.
    pub(super) der: &'a [u8],
    pub(super) signed: SignedData<'a>,
    pub(super) issuer: &'a [u8],
    pub(super) validity: &'a [u8],
    pub(super) subject: &'a [u8],
    /// The subjectPublicKeyInfo's content octets.
    pub(super) spki: &'a [u8],
    /// The extensions the builder reads, by [`Remembered`] position.
    remembered: [Option<&'a [u8]>; 6],
}

/// The extensions a certificate's reading remembers, by the last octet of
/// their id-ce OID (2.5.29.n): webpki 0.103.16 `cert.rs`,
/// `remember_cert_extension`. Any other extension is not read, and one of
/// them that is critical fails the certificate under the strict policy.
#[derive(Clone, Copy)]
pub(super) enum Remembered {
    KeyUsage = 0,
    SubjectAltName = 1,
    BasicConstraints = 2,
    NameConstraints = 3,
    CrlDistributionPoints = 4,
    ExtendedKeyUsage = 5,
}

impl Remembered {
    fn of(id_ce: u8) -> Option<Self> {
        Some(match id_ce {
            15 => Self::KeyUsage,
            17 => Self::SubjectAltName,
            19 => Self::BasicConstraints,
            30 => Self::NameConstraints,
            31 => Self::CrlDistributionPoints,
            37 => Self::ExtendedKeyUsage,
            _ => return None,
        })
    }
}

/// What a critical extension the builder does not read does to a
/// certificate.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum UnreadCritical {
    /// It fails the certificate: a signer or a candidate issuer.
    Reject,
    /// It is ignored: a configured root, which is a key (PATH-011).
    Ignore,
}

/// id-ce, 2.5.29: the arc of every extension the builder reads.
const ID_CE: [u8; 2] = [0x55, 0x1d];

impl<'a> Cert<'a> {
    /// The value of a remembered extension: the KeyUsage BIT STRING's whole
    /// encoding, or the content octets of any other's SEQUENCE.
    pub(super) fn extension(&self, which: Remembered) -> Option<&'a [u8]> {
        self.remembered[which as usize]
    }

    /// Read a signer or a candidate issuer (webpki `Cert::from_der`).
    pub(super) fn read(der: &'a [u8]) -> Result<Self, PathError> {
        Self::read_with(der, UnreadCritical::Reject)
    }

    /// webpki 0.103.16 `cert.rs`, `Cert::from_input`.
    pub(super) fn read_with(der: &'a [u8], unread: UnreadCritical) -> Result<Self, PathError> {
        let (tbs, signed) = read_all(der, PathError::TrailingData(Structure::Certificate), |c| {
            nested(
                c,
                SEQUENCE,
                PathError::TrailingData(Structure::SignedData),
                signed_data,
            )
        })?;
        read_all(
            tbs,
            PathError::TrailingData(Structure::CertificateTbsCertificate),
            |tbs| {
                version_3(tbs)?;
                // The serial number is any INTEGER: webpki reads it leniently
                // (`lenient_certificate_serial_number`) and path building
                // never uses it. PATH-T034 decides a serial of zero.
                tbs.expect(INTEGER)?;
                let signature = tbs.expect(SEQUENCE)?;
                if signature != signed.algorithm {
                    return Err(PathError::SignatureAlgorithmMismatch);
                }
                let issuer = tbs.expect(SEQUENCE)?;
                let validity = tbs.expect(SEQUENCE)?;
                let subject = tbs.expect(SEQUENCE)?;
                let spki = tbs.expect(SEQUENCE)?;
                let mut cert = Cert {
                    der,
                    signed,
                    issuer,
                    validity,
                    subject,
                    spki,
                    remembered: [None; 6],
                };
                // Nothing may follow subjectPublicKeyInfo but `[3]`
                // extensions: issuerUniqueID and subjectUniqueID are refused
                // here, as `[3]` mismatches.
                if !tbs.at_end() {
                    nested(
                        tbs,
                        CONTEXT_3,
                        PathError::TrailingData(Structure::CertificateExtensions),
                        |tagged| extensions(tagged, &mut cert, unread),
                    )?;
                }
                Ok(cert)
            },
        )
    }
}

/// Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
/// signatureValue }, read inside the outer SEQUENCE (webpki
/// `signed_data.rs`, `SignedData::from_der`): the TBSCertificate's value and
/// the signed data.
fn signed_data<'a>(c: &mut Reader<'a>) -> Result<(&'a [u8], SignedData<'a>), PathError> {
    let (data, tbs) = c.expect_whole(SEQUENCE)?;
    let algorithm = c.expect(SEQUENCE)?;
    let signature = whole_octets(c)?;
    Ok((
        tbs,
        SignedData {
            data,
            algorithm,
            signature,
        },
    ))
}

/// `[0] EXPLICIT Version` must be present and v3 (2). Anything else,
/// including its absence, is `UnsupportedCertVersion`, except an INTEGER
/// that is not DER, which is `BadDer` (webpki `cert.rs`, `version3`).
fn version_3(tbs: &mut Reader<'_>) -> Result<(), PathError> {
    nested(
        tbs,
        CONTEXT_0,
        PathError::UnsupportedCertVersion,
        |v| match small_unsigned(v)? {
            2 => Ok(()),
            _ => Err(PathError::UnsupportedCertVersion),
        },
    )
}

/// `extensions [3] EXPLICIT SEQUENCE OF Extension`, possibly empty, each
/// read in turn (webpki `der.rs`, `nested_of_mut`, with empty allowed).
fn extensions<'a>(
    tagged: &mut Reader<'a>,
    cert: &mut Cert<'a>,
    unread: UnreadCritical,
) -> Result<(), PathError> {
    let error = PathError::TrailingData(Structure::Extension);
    nested(tagged, SEQUENCE, error.clone(), |list| {
        while !list.at_end() {
            nested(list, SEQUENCE, error.clone(), |extension| {
                remember(extension, cert, unread)
            })?;
        }
        Ok(())
    })
}

/// One Extension ::= SEQUENCE { extnID, critical BOOLEAN DEFAULT FALSE,
/// extnValue OCTET STRING } (webpki `x509.rs`, `Extension::from_der` and
/// `remember_extension`; `cert.rs`, `remember_cert_extension`).
fn remember<'a>(
    extension: &mut Reader<'a>,
    cert: &mut Cert<'a>,
    unread: UnreadCritical,
) -> Result<(), PathError> {
    let id = extension.expect(OID)?;
    let critical = optional_boolean(extension)?;
    let value = extension.expect(OCTET_STRING)?;
    let which = match id {
        [a, b, last] if [*a, *b] == ID_CE => Remembered::of(*last),
        _ => None,
    };
    let Some(which) = which else {
        // PATH-T031 changes this for a critical certificatePolicies
        // (2.5.29.32) after the switch; webpki refuses it, so it is refused
        // here until then.
        return match (unread, critical) {
            (UnreadCritical::Reject, true) => Err(PathError::UnsupportedCriticalExtension),
            _ => Ok(()),
        };
    };
    let slot = &mut cert.remembered[which as usize];
    if slot.is_some() {
        return Err(PathError::ExtensionValueInvalid);
    }
    // The value must be one element and nothing more: KeyUsage is kept
    // whole and unread (path building never reads it); every other is a
    // SEQUENCE, of which the content octets are kept.
    *slot = Some(read_all(value, PathError::BadDer, |v| match which {
        Remembered::KeyUsage => Ok(v.read_to_end()),
        _ => v.expect(SEQUENCE),
    })?);
    Ok(())
}

/// A configured root as an anchor: the name, key and name constraints path
/// building uses, and nothing else (PATH-011).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Anchor<'a> {
    pub(super) subject: &'a [u8],
    pub(super) spki: &'a [u8],
    pub(super) name_constraints: Option<&'a [u8]>,
}

impl<'a> Anchor<'a> {
    /// webpki 0.103.16 `trust_anchor.rs`, `anchor_from_trusted_cert`: a v3
    /// certificate read with unread critical extensions ignored; one that is
    /// not v3 is read as a v1 certificate, whose any failure is `BadDer`.
    pub(super) fn read(der: &'a [u8]) -> Result<Self, PathError> {
        match Cert::read_with(der, UnreadCritical::Ignore) {
            Ok(cert) => Ok(Self {
                subject: cert.subject,
                spki: cert.spki,
                name_constraints: cert.extension(Remembered::NameConstraints),
            }),
            Err(PathError::UnsupportedCertVersion) => version_1(der).map_err(|_| PathError::BadDer),
            Err(error) => Err(error),
        }
    }
}

/// A certificate with no version field, read for its subject and key only:
/// SEQUENCE { SEQUENCE { serialNumber INTEGER, signature, issuer, validity,
/// subject, subjectPublicKeyInfo }, signatureAlgorithm, BIT STRING }, each
/// field only by its tag, and no name constraints (webpki
/// `trust_anchor.rs`, `extract_trust_anchor_from_v1_cert_der`).
fn version_1(der: &[u8]) -> Result<Anchor<'_>, PathError> {
    read_all(der, PathError::BadDer, |c| {
        nested(c, SEQUENCE, PathError::BadDer, |c| {
            let anchor = nested(c, SEQUENCE, PathError::BadDer, |tbs| {
                tbs.expect(INTEGER)?;
                tbs.expect(SEQUENCE)?;
                tbs.expect(SEQUENCE)?;
                tbs.expect(SEQUENCE)?;
                let subject = tbs.expect(SEQUENCE)?;
                let spki = tbs.expect(SEQUENCE)?;
                Ok(Anchor {
                    subject,
                    spki,
                    name_constraints: None,
                })
            });
            c.expect(SEQUENCE)?;
            c.expect(super::reader::BIT_STRING)?;
            anchor
        })
    })
}
