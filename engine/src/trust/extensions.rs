//! What a certificate's extensions fail a path for (PATH-006, PATH-013,
//! PATH-014; a configured root's: those two alone), or its issuer name
//! (PATH-050), whether it carries an extKeyUsage (PATH-007), and how such a
//! defect is reported.
#[cfg(test)]
use super::counts;
use super::policy;
use crate::domain::{ErrorCode, Stage, VerificationError};
use crate::report::DecodedCertificate;
use crate::set_order;
use crate::x509_model::extensions::AuthorityKeyIdentifier;
use crate::x509_model::{Certificate, Oid};
use ::der::oid::AssociatedOid;
use alloc::{format, vec, vec::Vec};
use x509_cert::ext::pkix::SubjectKeyIdentifier;

/// What a path certificate holds that fails the path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum CertificateDefect {
    /// PATH-014: the extension occurs more than once.
    Repeated(Oid),
    /// PATH-013: the extension's value does not decode, with the words of
    /// the message that names it (PATH-028: for a policy extension that is
    /// DER of its type, the RFC 5280 rule it breaks; PATH-038: for a
    /// cRLDistributionPoints, a point with neither a name nor a CRL issuer).
    Malformed(Oid, &'static str),
    /// PATH-006: the extension is critical and rssig does not process it.
    UnknownCritical(Oid),
    /// PATH-050: the issuer name holds no attribute.
    EmptyIssuer,
}

/// The defect `cert` fails a path for: a repeated extension (PATH-014) is
/// reported before a value that does not decode (PATH-013), that before a
/// critical extension rssig does not process (PATH-006), and an empty issuer
/// name last (PATH-050).
pub(super) fn certificate_defect(cert: &Certificate) -> Option<CertificateDefect> {
    repeated_extension(cert)
        .map(CertificateDefect::Repeated)
        .or_else(|| {
            malformed_extension(cert).map(|(oid, words)| CertificateDefect::Malformed(oid, words))
        })
        .or_else(|| unknown_critical_extension(cert).map(CertificateDefect::UnknownCritical))
        .or_else(|| has_empty_issuer(cert).then_some(CertificateDefect::EmptyIssuer))
}

/// PATH-050: whether `cert`'s issuer name holds no attribute: no RDN, or
/// none but empty ones, as OpenSSL counts a name's entries.
fn has_empty_issuer(cert: &Certificate) -> bool {
    let issuer = &cert.tbs_certificate.issuer;
    issuer.0.iter().all(|rdn| rdn.0.is_empty())
}

/// PATH-006: the extensions a path certificate may mark critical, the ones
/// rssig's checks or its path builder process on a path. basicConstraints
/// (the builder: PATH-003, PATH-004), keyUsage (rssig: PATH-008, TSA-003),
/// extKeyUsage (the builder and rssig: PATH-007, TSA-003), subjectAltName and
/// nameConstraints (the builder: PATH-005) and cRLDistributionPoints (rssig:
/// the CRL scope rules). These are the extensions the builder keeps
/// (`rssig_path/cert.rs`, `Remembered`), as webpki 0.103.16 does (`cert.rs`,
/// `remember_cert_extension`), and the four policy extensions, which rssig's
/// check processes in a policy tree (PATH-027): certificatePolicies,
/// policyMappings, policyConstraints and inhibitAnyPolicy. rssig decodes
/// subjectKeyIdentifier and authorityKeyIdentifier only to match CRLs, and
/// processes no SCT list.
const PROCESSED_EXTENSIONS: [::der::asn1::ObjectIdentifier; 10] = {
    use crate::x509_model::extensions::{
        CrlDistributionPoints, ExtendedKeyUsage, NameConstraints, SubjectAltName,
    };
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};
    [
        BasicConstraints::OID,
        KeyUsage::OID,
        ExtendedKeyUsage::OID,
        SubjectAltName::OID,
        NameConstraints::OID,
        CrlDistributionPoints::OID,
        ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.32"),
        ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.33"),
        ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.36"),
        ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.54"),
    ]
};

/// PATH-006: the first critical extension of `cert` that rssig does not
/// process (`PROCESSED_EXTENSIONS`). RFC 5280 section 4.2: a certificate
/// with one must be rejected. rssig judges this itself, so a path builder
/// that comes to keep another extension does not loosen it.
fn unknown_critical_extension(cert: &Certificate) -> Option<Oid> {
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| e.critical && !PROCESSED_EXTENSIONS.iter().any(|id| e.extn_id == *id))
        .map(|e| e.extn_id.clone())
}

/// PATH-014: the first extension of `cert` whose OID an earlier extension of
/// the certificate carries, whatever the extension and whether or not the two
/// values are equal (RFC 5280 section 4.2).
fn repeated_extension(cert: &Certificate) -> Option<Oid> {
    let mut seen = alloc::collections::BTreeSet::new();
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| !seen.insert(&e.extn_id))
        .map(|e| e.extn_id.clone())
}

/// PATH-013: the first extension of `cert` that rssig or its path builder decodes and
/// whose value does not decode as that extension, with the words of the
/// message that names it, from the one read that judged it: for a policy
/// extension that is DER of its type, the RFC 5280 rule it breaks (PATH-028);
/// for a cRLDistributionPoints that decodes, a point with neither a name
/// nor a CRL issuer (PATH-038). OpenSSL and BoringSSL mark a certificate invalid
/// for an extension that does not decode, and OpenSSL for such a point too
/// (`setup_dp`); an extension neither decodes is PATH-006's.
fn malformed_extension(cert: &Certificate) -> Option<(Oid, &'static str)> {
    // PATH-028: the policy extensions, as policy processing reads them.
    let defect = |oid: &Oid, value: &[u8]| {
        certificate_extension_defect(oid, value).or_else(|| policy::defect(oid.as_bytes(), value))
    };
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find_map(|e| {
            let words = defect(&e.extn_id, e.extn_value.as_bytes())??;
            Some((e.extn_id.clone(), words))
        })
}

/// What a configured root holds that fails the paths of its subject and key:
/// a repeated extension (PATH-014), reported first as for a path
/// certificate, or one that does not decode ([`undecodable_extension`]).
pub(super) fn root_defect(root: &Certificate) -> Option<CertificateDefect> {
    repeated_extension(root)
        .map(CertificateDefect::Repeated)
        .or_else(|| {
            undecodable_extension(root)
                .map(|oid| CertificateDefect::Malformed(oid, policy::DOES_NOT_DECODE))
        })
}

/// PATH-013 for a configured root (PATH-011): the first of the eight
/// extensions PATH-013 names that `root` carries and whose value does not
/// decode, by the reading [`malformed_extension`] has, or is an extKeyUsage
/// with a purpose that is no DER OID, which a report does not decode either
/// (PATH-033) and a path certificate may have. Nothing else of what a
/// root's extensions say is judged: not a distribution point that names no
/// CRL (PATH-038), a policy extension (PATH-028) or an unknown critical one
/// (PATH-006).
fn undecodable_extension(root: &Certificate) -> Option<Oid> {
    root.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| {
            certificate_extension_defect(&e.extn_id, e.extn_value.as_bytes())
                == Some(Some(policy::DOES_NOT_DECODE))
                || lists_no_der_oid(e)
        })
        .map(|e| e.extn_id.clone())
}

/// Whether `extension` is an extKeyUsage that decodes and lists a purpose
/// that is no DER OID.
fn lists_no_der_oid(extension: &crate::x509_model::Extension) -> bool {
    use crate::x509_model::extensions::ExtendedKeyUsage;
    use ::der::Decode;
    extension.extn_id == ExtendedKeyUsage::OID
        && ExtendedKeyUsage::from_der(extension.extn_value.as_bytes())
            .is_ok_and(|eku| !eku.0.iter().all(|oid| crate::oid::is_exact(oid.as_bytes())))
}

/// How `value` fails as the extension `oid`, one of the eight PATH-013
/// names, in the words of the message for it: `None` for any other
/// extension, `Some(None)` when it holds.
fn certificate_extension_defect(oid: &Oid, value: &[u8]) -> Option<Option<&'static str>> {
    use crate::x509_model::extensions::{
        CrlDistributionPoints, ExtendedKeyUsage, NameConstraints, SubjectAltName,
    };
    use ::der::Decode;
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};
    fn as_type<T: for<'a> Decode<'a>>(value: &[u8]) -> Option<Option<&'static str>> {
        Some(
            T::from_der(value)
                .is_err()
                .then_some(policy::DOES_NOT_DECODE),
        )
    }
    let judged = |decodes: bool| Some((!decodes).then_some(policy::DOES_NOT_DECODE));
    // const-oid holds each of them.
    match oid.held()? {
        BasicConstraints::OID => as_type::<BasicConstraints>(value),
        KeyUsage::OID => as_type::<KeyUsage>(value),
        ExtendedKeyUsage::OID => as_type::<ExtendedKeyUsage>(value),
        SubjectAltName::OID => judged(subject_alt_name_decodes(value)),
        NameConstraints::OID => judged(set_order::judge::<NameConstraints>(value).is_ok()),
        CrlDistributionPoints::OID => {
            #[cfg(test)]
            counts::add(&counts::CERT_POINTS_READ, 1);
            // A value that does not decode is that, whatever its points name.
            Some(match set_order::judge::<CrlDistributionPoints>(value) {
                Err(_) => Some(policy::DOES_NOT_DECODE),
                Ok(nameless) => nameless.then_some(NAMELESS_DISTRIBUTION_POINT),
            })
        }
        SubjectKeyIdentifier::OID => as_type::<SubjectKeyIdentifier>(value),
        AuthorityKeyIdentifier::OID => {
            judged(set_order::judge::<AuthorityKeyIdentifier>(value).is_ok())
        }
        _ => None,
    }
}

/// PATH-038: the words of the message for a cRLDistributionPoints that holds
/// a point that has neither (`crate::set_order::Point`).
const NAMELESS_DISTRIBUTION_POINT: &str =
    "has a distribution point with neither a distributionPoint nor a cRLIssuer name";

/// Whether a subjectAltName extension value decodes as GeneralNames: the one
/// decoder PATH-013 applies to a path certificate's subjectAltName and
/// TSA-006 to the TSA certificate's when it matches a timestamp's `tsa` name.
pub(crate) fn subject_alt_name_decodes(value: &[u8]) -> bool {
    set_order::judge::<crate::x509_model::extensions::SubjectAltName>(value).is_ok()
}

/// Fuzzing and tests only (LIMIT-T061): how `value` fails as the extension
/// 2.5.29.`id`, one of the five judged without being decoded whole, by
/// decoding it whole. Panics unless judging it says the same and, but for a
/// policyMappings, which has one error, fails with the same one at the same
/// octet. `None` for any other extension.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn check_judged(id: u8, value: &[u8]) -> Option<Option<&'static str>> {
    use crate::set_order::{Shape, certificate_extension_value};
    use crate::x509_model::extensions::{CrlDistributionPoints, NameConstraints, SubjectAltName};
    use ::der::Error;
    // What the value decoded whole is, if judging it fails as decoding it does.
    fn alike<T>(
        judged: core::result::Result<bool, Error>,
        whole: core::result::Result<T, Error>,
    ) -> core::result::Result<T, &'static str> {
        assert_eq!(judged.err().as_ref(), whole.as_ref().err());
        whole.map_err(|_| policy::DOES_NOT_DECODE)
    }
    /// Whether `point` has no distributionPoint and no cRLIssuer that holds
    /// a name (PATH-038).
    fn names_no_crl(point: &crate::x509_model::extensions::DistributionPoint) -> bool {
        let issuers = point.crl_issuer.iter().flatten();
        point.distribution_point.is_none() && issuers.count() == 0
    }
    // x509-cert reads no UniversalString (PATH-034): it is given what `judge`
    // has it read.
    let written = value;
    let shape = match id {
        17 => Some(Shape::GeneralNames),
        30 => Some(Shape::NameConstraints),
        31 => Some(Shape::DistributionPoints),
        35 => Some(Shape::AuthorityKey),
        33 => None,
        _ => return None,
    };
    let copy = shape.map(|shape| set_order::judged_copy(value, shape));
    let value = copy.as_deref().unwrap_or(value);
    let whole = match id {
        17 => alike(
            set_order::judge::<SubjectAltName>(value),
            certificate_extension_value::<SubjectAltName>(value),
        )
        .err(),
        30 => alike(
            set_order::judge::<NameConstraints>(value),
            certificate_extension_value::<NameConstraints>(value),
        )
        .err(),
        35 => alike(
            set_order::judge::<AuthorityKeyIdentifier>(value),
            certificate_extension_value::<AuthorityKeyIdentifier>(value),
        )
        .err(),
        31 => match alike(
            set_order::judge::<CrlDistributionPoints>(value),
            certificate_extension_value::<CrlDistributionPoints>(value),
        ) {
            Err(words) => Some(words),
            Ok(points) if points.0.iter().any(names_no_crl) => Some(NAMELESS_DISTRIBUTION_POINT),
            Ok(_) => None,
        },
        33 => (!policy::mappings_decode(value)).then_some(policy::DOES_NOT_DECODE),
        _ => return None,
    };
    let oid = Oid::from(::der::asn1::ObjectIdentifier::from_bytes(&[0x55, 0x1d, id]).ok()?);
    let judged = certificate_extension_defect(&oid, written)
        .or_else(|| policy::defect(oid.as_bytes(), written))?;
    assert_eq!(judged, whole, "2.5.29.{id}: {value:02x?}");
    Some(whole)
}

/// The failure of PATH-013, PATH-014, PATH-006 or PATH-050 for `cert`, which
/// has `defect`.
pub(super) fn certificate_defect_error(
    cert: &DecodedCertificate,
    defect: &CertificateDefect,
) -> VerificationError {
    let (oid, reason, words) = match defect {
        CertificateDefect::Repeated(oid) => (oid, "repeated_extension", "occurs more than once"),
        CertificateDefect::Malformed(oid, words) => (oid, "malformed_extension", *words),
        CertificateDefect::UnknownCritical(oid) => (
            oid,
            "unknown_critical_extension",
            "is critical and rssig does not process it",
        ),
        CertificateDefect::EmptyIssuer => {
            return with_certificate(
                VerificationError::new(
                    ErrorCode::CertificateChainInvalid,
                    Stage::CertificateChain,
                    "certificate issuer name is empty",
                )
                .detail("reason", "empty_issuer_name"),
                cert,
            );
        }
    };
    let message = format!(
        "certificate extension {} {words}",
        crate::quoted::oid_in_words(oid)
    );
    let error = VerificationError::new(
        ErrorCode::CertificateChainInvalid,
        Stage::CertificateChain,
        message,
    );
    with_extension_defect(error, cert, reason, crate::quoted::oid(oid))
}

/// PATH-013's names for a certificate's extension defect: `reason`,
/// `extension` and `certificate_sha256`, hashed from the bytes the certificate
/// was decoded from, so it is the `sha256` a result names it by (PATH-031).
/// CRL-054 names a root's KeyUsage the same way.
pub(super) fn with_extension_defect(
    error: VerificationError,
    cert: &DecodedCertificate,
    reason: &str,
    oid: impl Into<serde_json::Value>,
) -> VerificationError {
    with_certificate(
        error
            .detail("reason", reason)
            .detail("extension", oid.into()),
        cert,
    )
}

/// `error` with the `certificate_sha256` of `cert`.
fn with_certificate(error: VerificationError, cert: &DecodedCertificate) -> VerificationError {
    error.detail(
        "certificate_sha256",
        crate::domain::hex(&crate::crypto::Hash::Sha256.digest(cert.der())),
    )
}

/// For each configured root, by index, a configured root of its key that
/// carries an EKU (`carries_eku`), if one does: itself first. Roots of one
/// key vouch with that key whatever their names and name constraints (which
/// only make other anchors to the builder), so a root with an EKU closes the
/// path through every root of its key (PATH-007; owner, PR #290). Names are
/// not compared, which can
/// only reject more (CRL-053, by contrast, groups a CRL issuer's roots by
/// name too). A key is its SubjectPublicKeyInfo as encoded, as CRL-053 and
/// the builder's anchors compare keys; one key encoded two ways is
/// PATH-T065. A cross-certificate of such a root's key carries one too
/// (`check_eku_free`).
pub(super) fn roots_with_eku(roots: &[DecodedCertificate]) -> Vec<Option<DecodedCertificate>> {
    let carriers: Vec<&DecodedCertificate> =
        roots.iter().filter(|root| carries_eku(root)).collect();
    if carriers.is_empty() {
        return vec![None; roots.len()];
    }
    roots
        .iter()
        .map(|root| {
            carriers
                .iter()
                .find(|carrier| core::ptr::eq(**carrier, root))
                .or_else(|| {
                    carriers.iter().find(|carrier| {
                        carrier.tbs_certificate.subject_public_key_info
                            == root.tbs_certificate.subject_public_key_info
                    })
                })
                .map(|carrier| (*carrier).clone())
        })
        .collect()
}

/// Whether `cert` carries an extKeyUsage, whatever it lists or whether it
/// decodes (PATH-007). Microsoft's Application Policies extension
/// (1.3.6.1.4.1.311.21.10) is not one: Microsoft's rule names EKUs (owner,
/// PR #290; how Windows treats it is PATH-T064).
pub(super) fn carries_eku(cert: &DecodedCertificate) -> bool {
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .any(|extension| extension.extn_id == crate::x509_model::extensions::ExtendedKeyUsage::OID)
}

pub(super) fn has_extension(cert: &Certificate, oid: &str) -> bool {
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .any(|e| crate::oid::dotted(&e.extn_id) == oid)
}

#[cfg(test)]
mod tests;
