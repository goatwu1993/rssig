//! Reading a certificate, and a configured root as an anchor, the way rssig's
//! path builder needs them: the fields path building judges, kept as the
//! encoded values the checks read, and every rejection webpki 0.103.16 makes
//! while reading one (`cert.rs`, `x509.rs`, `trust_anchor.rs`,
//! `signed_data.rs`).
//!
//! The certificates a production search reads arrive as the file holds them
//! (PATH-032), after x509-cert has decoded them and refused much of what is
//! not DER; configured roots arrive as configured. Either way each rejection
//! below is named and
//! made here, in webpki's order, so that a certificate fails for the same
//! reason in both builders.
use super::error::{PathError, Structure};
use super::reader::{
    CONTEXT_0, CONTEXT_1_PRIMITIVE, CONTEXT_2_PRIMITIVE, CONTEXT_3, INTEGER, OCTET_STRING, OID,
    Reader, SEQUENCE, is_bit_string, nested, optional_boolean, read_all, small_unsigned,
    whole_octets,
};
use core::ops::Range;

/// The signed part of a certificate and its signature.
#[derive(Clone)]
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
#[derive(Clone)]
pub(crate) struct Cert<'a> {
    /// Whose reading this is, for what is read of it later (`validity`).
    pub(super) reading: Reading,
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
    /// The extnValue octets of the first authorityKeyIdentifier and
    /// subjectKeyIdentifier, whose presence PATH-039 requires in a self-issued one. Neither is
    /// read further, nor remembered as webpki 0.103.16 remembers extensions:
    /// a critical one is still `UnsupportedCriticalExtension`, and a repeated
    /// or malformed one is rssig's check's (PATH-014, PATH-013).
    pub(super) key_identifiers: KeyIdentifiers<'a>,
    /// [`Cert::subject_holds_email`], once asked.
    subject_email: core::cell::OnceCell<bool>,
}

/// A certificate's authorityKeyIdentifier and subjectKeyIdentifier values
/// (extnValue octets), where present (PATH-039).
#[derive(Clone, Copy, Default)]
pub(super) struct KeyIdentifiers<'a> {
    pub(super) authority: Option<&'a [u8]>,
    pub(super) subject: Option<&'a [u8]>,
}

/// id-ce-authorityKeyIdentifier (2.5.29.35) and id-ce-subjectKeyIdentifier
/// (2.5.29.14), by the last octet of their id-ce OID.
const AUTHORITY_KEY_IDENTIFIER: u8 = 35;
const SUBJECT_KEY_IDENTIFIER: u8 = 14;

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

/// The last octet of each policy extension's id-ce OID: certificatePolicies
/// (32), policyMappings (33), policyConstraints (36) and inhibitAnyPolicy
/// (54). rssig's check processes them (PATH-027), so the builder lets them
/// be critical without reading them.
const POLICY_EXTENSIONS: [u8; 4] = [32, 33, 36, 54];

/// Whose reading of a certificate: rssig's, or webpki 0.103.16's, which is
/// rssig's with each of its predicted differences from webpki undone. Only
/// the test-only path differential reads as webpki, to predict webpki's
/// result (`differential.rs`).
///
/// Each predicted difference is a rule rssig decided against webpki's,
/// named here with its entry and in the differential's
/// `PredictedDifference`; a later one (PATH-T037)
/// adds its own and is undone in the same place. PATH-037's
/// (`IssuerNameSpelling`) is undone in the search, which takes names as one
/// only by their bytes when it reads as webpki does (`Names::class`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reading {
    /// Production: every predicted difference taken.
    Rssig,
    /// Every predicted difference undone: a critical policy extension is
    /// `UnsupportedCriticalExtension`, as webpki 0.103.16 rejects it
    /// (PATH-027), a unique identifier is no field of a certificate or root
    /// (PATH-045), the search takes none of rssig's name-constraint rules
    /// webpki lacks (`names.rs`, PATH-022, PATH-023) nor its key-identifier
    /// rule (`key_identifiers`, PATH-039), it refuses a signer that is a CA
    /// (`check_basic_constraints`, PATH-003), it fails a validity with a date before
    /// 1970 (`first_year`, PATH-020), it exempts no self-issued issuer
    /// (PATH-004, PATH-005), it compares names by their
    /// bytes, as webpki does (PATH-037), it counts a candidate that does
    /// not read at every step (PATH-044), and it stops after webpki's
    /// path-build calls (`WEBPKI_PATH_BUILD_CALLS`, LIMIT-001). Test builds
    /// only.
    #[cfg(any(
        feature = "path-differential",
        all(feature = "revocation-crosscheck", debug_assertions)
    ))]
    Webpki,
}

impl Reading {
    /// The first year a certificate's validity may name (PATH-020): any a
    /// GeneralizedTime writes, or webpki's 1970.
    pub(in crate::trust) fn first_year(self) -> i64 {
        match self {
            Self::Rssig => 0,
            #[cfg(any(
                feature = "path-differential",
                all(feature = "revocation-crosscheck", debug_assertions)
            ))]
            Self::Webpki => super::FROM_1970,
        }
    }

    /// Whether a critical extension, not one the builder remembers, with
    /// the id-ce last octet `id_ce` (`None` outside id-ce) is let through.
    fn lets_critical(self, id_ce: Option<u8>) -> bool {
        match (self, id_ce) {
            (Self::Rssig, Some(last)) => POLICY_EXTENSIONS.contains(&last),
            _ => false,
        }
    }

    /// The subject a candidate that does not read is blamed by (PATH-044);
    /// for webpki, which blames it whatever it names, no name.
    pub(super) fn unread_subject(self, der: &[u8]) -> Option<&[u8]> {
        match self {
            Self::Rssig => subject(der),
            #[cfg(any(
                feature = "path-differential",
                all(feature = "revocation-crosscheck", debug_assertions)
            ))]
            Self::Webpki => Some(&[]),
        }
    }

    /// What a search keeps the failure of a candidate that does not read
    /// under, and looks it up by at a step that seeks an issuer of the name
    /// `class`: the name, or, for webpki, nothing.
    pub(super) fn unread_under(self, class: usize) -> Option<usize> {
        match self {
            Self::Rssig => Some(class),
            #[cfg(any(
                feature = "path-differential",
                all(feature = "revocation-crosscheck", debug_assertions)
            ))]
            Self::Webpki => None,
        }
    }
}

/// The subject (content octets) of a certificate that does not read, each
/// field before it read only by its tag, and whatever follows it not at all
/// (PATH-044). Any of these, the subject too, may be longer than the builder
/// reads (`SIZE_LIMIT`), which may be why the certificate does not read.
/// `None` when that much does not read.
pub(super) fn subject(der: &[u8]) -> Option<&[u8]> {
    let any = |reader: &mut Reader<'_>, tag| reader.expect_limited(tag, usize::MAX).map(|_| ());
    let certificate = Reader::new(der).expect_limited(SEQUENCE, usize::MAX).ok()?;
    let tbs = Reader::new(certificate).expect_limited(SEQUENCE, usize::MAX);
    let mut tbs = Reader::new(tbs.ok()?);
    if tbs.peek(CONTEXT_0) {
        any(&mut tbs, CONTEXT_0).ok()?;
    }
    // serialNumber, then signature, issuer and validity.
    any(&mut tbs, INTEGER).ok()?;
    for _ in 0..3 {
        any(&mut tbs, SEQUENCE).ok()?;
    }
    tbs.expect_limited(SEQUENCE, usize::MAX).ok()
}

impl<'a> Cert<'a> {
    /// The value of a remembered extension: the KeyUsage BIT STRING's whole
    /// encoding, or the content octets of any other's SEQUENCE.
    pub(super) fn extension(&self, which: Remembered) -> Option<&'a [u8]> {
        self.remembered[which as usize]
    }

    /// Whether the subject holds an emailAddress
    /// (`names::holds_email_address`), read when an rfc822Name constraint is
    /// first applied to this copy of the certificate, and the answer kept: a
    /// path holds its own copy of an issuer, and the signer's serves the
    /// whole search.
    pub(super) fn subject_holds_email(&self) -> bool {
        *self
            .subject_email
            .get_or_init(|| super::names::holds_email_address(self.subject))
    }

    /// Read a signer or a candidate issuer (webpki `Cert::from_der`), as
    /// rssig does.
    pub(super) fn read(der: &'a [u8]) -> Result<Self, PathError> {
        Self::read_as(der, Reading::Rssig)
    }

    /// Read a signer or a candidate issuer as `reading` does.
    pub(super) fn read_as(der: &'a [u8], reading: Reading) -> Result<Self, PathError> {
        Self::read_with(der, UnreadCritical::Reject, reading)
    }

    /// webpki 0.103.16 `cert.rs`, `Cert::from_input`, with rssig's
    /// predicted differences when `reading` takes them.
    pub(super) fn read_with(
        der: &'a [u8],
        unread: UnreadCritical,
        reading: Reading,
    ) -> Result<Self, PathError> {
        #[cfg(all(test, feature = "std"))]
        super::count(&super::PARSED);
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
                // never uses it (PATH-017).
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
                    reading,
                    der,
                    signed,
                    issuer,
                    validity,
                    subject,
                    spki,
                    remembered: [None; 6],
                    key_identifiers: KeyIdentifiers::default(),
                    subject_email: core::cell::OnceCell::new(),
                };
                // PATH-045: issuerUniqueID `[1]` and then subjectUniqueID
                // `[2]`, each at most once, are read and ignored. Nothing else
                // may follow subjectPublicKeyInfo but `[3]` extensions: one
                // repeated or out of order is refused below, as a `[3]`
                // mismatch, as webpki 0.103.16 refuses every one.
                if reading == Reading::Rssig {
                    unique_identifier(tbs, CONTEXT_1_PRIMITIVE)?;
                    unique_identifier(tbs, CONTEXT_2_PRIMITIVE)?;
                }
                if !tbs.at_end() {
                    nested(
                        tbs,
                        CONTEXT_3,
                        PathError::TrailingData(Structure::CertificateExtensions),
                        |tagged| extensions(tagged, &mut cert, unread, reading),
                    )?;
                }
                Ok(cert)
            },
        )
    }
}

/// UniqueIdentifier ::= BIT STRING, `tag` IMPLICIT and OPTIONAL, checked and
/// not kept (PATH-045).
fn unique_identifier(tbs: &mut Reader<'_>, tag: u8) -> Result<(), PathError> {
    if tbs.peek(tag) && !is_bit_string(tbs.expect(tag)?) {
        return Err(PathError::BadDer);
    }
    Ok(())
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
    reading: Reading,
) -> Result<(), PathError> {
    let error = PathError::TrailingData(Structure::Extension);
    nested(tagged, SEQUENCE, error.clone(), |list| {
        while !list.at_end() {
            nested(list, SEQUENCE, error.clone(), |extension| {
                remember(extension, cert, unread, reading)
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
    reading: Reading,
) -> Result<(), PathError> {
    let id = extension.expect(OID)?;
    let critical = optional_boolean(extension)?;
    let value = extension.expect(OCTET_STRING)?;
    let id_ce = match id {
        [a, b, last] if [*a, *b] == ID_CE => Some(*last),
        _ => None,
    };
    // PATH-039: the key identifiers' presence is kept, the first of each;
    // what follows treats them as any extension the builder does not read.
    let slot = match id_ce {
        Some(AUTHORITY_KEY_IDENTIFIER) => Some(&mut cert.key_identifiers.authority),
        Some(SUBJECT_KEY_IDENTIFIER) => Some(&mut cert.key_identifiers.subject),
        _ => None,
    };
    if let Some(slot) = slot {
        slot.get_or_insert(value);
    }
    let Some(which) = id_ce.and_then(Remembered::of) else {
        // A critical policy extension is processed by rssig's check
        // (PATH-027), not here: rssig lets it through, as webpki 0.103.16
        // does not.
        return match (unread, critical) {
            (UnreadCritical::Reject, true) if !reading.lets_critical(id_ce) => {
                Err(PathError::UnsupportedCriticalExtension)
            }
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
        Self::read_as(der, Reading::Rssig)
    }

    /// [`Anchor::read`], as `reading` does.
    pub(super) fn read_as(der: &'a [u8], reading: Reading) -> Result<Self, PathError> {
        match Cert::read_with(der, UnreadCritical::Ignore, reading) {
            Ok(cert) => Ok(Self {
                subject: cert.subject,
                spki: cert.spki,
                name_constraints: cert.extension(Remembered::NameConstraints),
            }),
            Err(PathError::UnsupportedCertVersion) => version_1(der).map_err(|_| PathError::BadDer),
            Err(error) => Err(error),
        }
    }

    /// Whether both hold one key: the same SubjectPublicKeyInfo as encoded.
    pub(crate) fn same_key(&self, other: &Anchor<'_>) -> bool {
        self.spki == other.spki
    }
}

/// Where an [`Anchor`]'s fields stand in the root it was read from, so that
/// the anchor of the same bytes is had again without reading them
/// (LIMIT-T029).
pub(crate) struct AnchorFields {
    subject: Range<usize>,
    spki: Range<usize>,
    name_constraints: Option<Range<usize>>,
}

impl AnchorFields {
    /// The fields of `anchor`, which [`Anchor::read`] read from `root`: every
    /// one is part of `root`, since the reader hands out nothing else. `None`
    /// for a field that is not, so that no later slicing of `root` can panic
    /// or yield other bytes.
    pub(super) fn of(anchor: &Anchor<'_>, root: &[u8]) -> Option<Self> {
        let within = |part: &[u8]| {
            let start = (part.as_ptr() as usize).checked_sub(root.as_ptr() as usize)?;
            let end = start.checked_add(part.len())?;
            (end <= root.len()).then_some(start..end)
        };
        Some(Self {
            subject: within(anchor.subject)?,
            spki: within(anchor.spki)?,
            name_constraints: match anchor.name_constraints {
                Some(part) => Some(within(part)?),
                None => None,
            },
        })
    }

    /// The anchor of `root`, the bytes these fields were taken from.
    pub(super) fn anchor<'a>(&self, root: &'a [u8]) -> Anchor<'a> {
        Anchor {
            subject: &root[self.subject.clone()],
            spki: &root[self.spki.clone()],
            name_constraints: self
                .name_constraints
                .as_ref()
                .map(|fields| &root[fields.clone()]),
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
