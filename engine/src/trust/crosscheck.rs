//! Test-only revocation cross-check (CRL-T011), compiled only with the
//! `revocation-crosscheck` feature, which only the test targets and the
//! detached `limbo/` and `pkits/` crates enable, and with debug assertions.
//!
//! rssig decides revocation alone. This module re-runs webpki's own
//! revocation check on the accepted path with the CRLs rssig chose, the check
//! rssig ran in production before CRL-T011, and panics if the two disagree. It
//! guards the parts webpki can judge independently: serial lookup, the CRL
//! signature under the adapter, scope and expiry (for a CRL webpki judges:
//! not one a prediction replaces, TEST-T041, though the scope of a
//! `ScopeName`, `IssuerNameSpelling` or `IssuerRelativePoint` one is proved
//! here instead, apart from rssig's matcher, as is that of any partition of a
//! certificate that lists no point, its cRLDistributionPoints absent, which
//! webpki takes for authoritative whatever it names, or empty, CRL-T136),
//! and the cRLSign bit of an issuer inside a run
//! (webpki reads no anchor's keyUsage, so the cRLSign bit of a configured
//! root, or of the issuer made the anchor of a run, is not compared).
//! It cannot judge which CRL rssig chose. For a timestamped signer or a TSA
//! that a counting CRL lists, it also proves TIME-015's conditions across the
//! issuer's CRLs and refused bodies ([`confirm_discount`], TIME-T015).
//!
//! Every certificate on the path is judged with an unknown status denied
//! (CRL-T100), each by its own chosen CRL and no other: webpki matches a CRL
//! to a certificate by its issuer's exact bytes, so it is handed only the
//! CRLs of a run of certificates in which no two certificates of one issuer
//! name have different chosen CRLs ([`runs`]). A run is checked from the
//! certificate above it, made the anchor, down to the certificate below it,
//! whose signature check stops webpki ([`Watch`]).
//!
//! Where rssig decides a certificate's status otherwise than webpki can, on
//! purpose, the difference is typed (`PredictedDifference`): webpki's
//! outcome for that certificate is predicted exactly, and anything else
//! panics. There is no allowlist.
//!
//! It never changes a result: nothing it does is counted or logged. What it compared is counted
//! ([`crate::RevocationCrosscheckCounts`]).
use super::issuer_key::{IssuerKey, Spki};
use super::listed_points::Reading;
use super::loaded_crl::{LoadedCrl, PointName, listed_after_signing, lists_releasing};
use super::loading::RefusedCrls;
use super::path::AcceptedPath;
use super::revocation::{ChosenCrl, SignedAt, claims_issuer};
use super::{CanonicalName, NameKey, webpki_crl};
use crate::RevocationCrosscheckCounts as Counts;
use crate::crypto::ALGORITHMS;
use crate::report::DecodedCertificate;
use crate::set_order::{extension, extension_value};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::time::Duration;
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, SignatureVerificationAlgorithm, UnixTime,
};

/// The issuingDistributionPoint extension (RFC 5280, 5.2.5).
const ISSUING_DISTRIBUTION_POINT: ::der::asn1::ObjectIdentifier =
    ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.28");

/// Every panic message starts with this.
const DISAGREES: &str = "CRL-T011 revocation cross-check";

/// A certificate's status that rssig decides on purpose otherwise than
/// webpki 0.103.16 can, with webpki's outcome for that certificate predicted
/// exactly. Each is read from the CRL data rssig chose, never from rssig's
/// verdict, so a wrong verdict cannot hide itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PredictedDifference {
    /// CRL-002, CRL-T098: the certificate's chosen CRL has no nextUpdate,
    /// which rssig counts as current and webpki cannot parse. Predicted:
    /// webpki rejects the CRL's octets exactly as rssig's reader does
    /// (`rssig_crl::webpki_reading`), so it has no CRL to judge the certificate
    /// with, and is handed none.
    WithoutNextUpdate,
    /// CRL-010, CRL-056 (CRL-T132): the chosen CRL has a nextUpdate and names
    /// its point relative to its issuer, which rssig expands and webpki cannot
    /// parse. Predicted: webpki rejects the CRL's octets as naming no point
    /// (`rssig_crl::webpki_reading`), so it has no CRL to judge the certificate
    /// with, and is handed none. That the CRL covers the certificate is proved
    /// here, by [`scope_name_holds`], as it is of such a CRL without
    /// nextUpdate.
    IssuerRelativePoint,
    /// CRL-041: the chosen CRL's issuer is the certificate's issuer under
    /// CRL-041's comparison but not in the same bytes, which webpki compares.
    /// Predicted: handed that CRL alone, webpki finds no CRL for the
    /// certificate, `UnknownRevocationStatus`.
    IssuerEncoding,
    /// CRL-016: the chosen CRL lists the certificate only with reasonCode
    /// removeFromCRL, which releases it; webpki revokes on any entry.
    /// Predicted: handed that CRL alone, webpki returns `CertRevoked`.
    RemoveFromCrl,
    /// PATH-037: the certificate, or one below it on the path, has an issuer
    /// written otherwise than the subject of the certificate above it (or of
    /// the root the path ends at), which rssig's builder matched as OpenSSL
    /// compares names ([`spelled_from`]). webpki finds an issuer by its exact
    /// bytes and builds the run's chain from the signer up before it judges
    /// any status, so it cannot build it. Predicted: handed the
    /// certificate's CRL alone, webpki returns `UnknownIssuer`. That CRL's
    /// scope is then proved here (CRL-T135), by [`webpki_scope_holds`] or
    /// [`scope_name_holds`], as webpki never reaches it; of a certificate that
    /// lists no points, by the latter as well (CRL-T136).
    IssuerNameSpelling,
    /// CRL-010, CRL-009 (CRL-T126): the chosen CRL is a partition whose
    /// scope rssig matches as RFC 5280 6.3.3 does, by a name that is not a
    /// URI of a point without reasons or cRLIssuer, or by the issuer's name
    /// or an issuerAltName entry, for a certificate that lists points. webpki
    /// 0.103.16 (`IssuingDistributionPoint::authoritative_for`) matches only
    /// such URIs. Predicted: handed that CRL alone, webpki finds no
    /// authoritative CRL, `UnknownRevocationStatus`.
    ScopeName,
    /// CRL-007: the chosen CRL is signed by another certified key of the
    /// certificate's issuer than the path's. webpki verifies a CRL under the
    /// key of the certificate above alone. That the CRL is signed by the key
    /// rssig recorded, and not by the path's issuer, is proved here.
    /// Predicted: handed that CRL alone, webpki returns
    /// `InvalidCrlSignatureForPublicKey`.
    AnotherKey,
    /// TIME-015: the chosen CRL lists the timestamped signer (or the TSA,
    /// TIME-017) only with entries dated after its signing time (a TSA's
    /// token's time), for a reason that states no compromise (for the TSA,
    /// RFC 3161's four, unspecified included), which do not revoke it;
    /// webpki revokes on any entry.
    /// Read from the CRL and the signing time the request carries.
    /// Predicted: handed that CRL alone, webpki returns `CertRevoked`. That
    /// the issuer's other CRLs and refused bodies let the listing be
    /// discounted is proved apart ([`confirm_discount`]).
    RevokedAfterSigning,
}

impl PredictedDifference {
    /// The predicted difference of the certificate `at`, if any, from the
    /// CRL rssig chose for it (`crl`, read by webpki as `parsed`).
    fn of(
        at: &PathCertificate<'_>,
        crl: &LoadedCrl,
        by_another_key: bool,
        parsed: Option<&webpki::OwnedCertRevocationList>,
        signed_at: Option<SignedAt>,
    ) -> Option<Self> {
        let Some(parsed) = parsed else {
            return Some(match crl.tbs.next_update {
                None => Self::WithoutNextUpdate,
                Some(_) => Self::IssuerRelativePoint,
            });
        };
        let issuer = webpki::CertRevocationList::from(parsed.clone())
            .issuer()
            .to_vec();
        if issuer != at.issuer
            && crl
                .issuer
                .matches(&CanonicalName::new(at.issuer_name.clone()))
        {
            return Some(Self::IssuerEncoding);
        }
        // The reason is proved from the CRL and the certificate, apart from
        // rssig's matcher: a partition webpki cannot match and this reading
        // cannot either is no predicted difference, and webpki's
        // `UnknownRevocationStatus` then fails the run.
        if !webpki_authoritative(&crl.tbs, &at.certificate) {
            return scope_name_holds(&crl.tbs, &at.certificate).then_some(Self::ScopeName);
        }
        // webpki verifies the signature before it looks for the serial.
        if by_another_key {
            return Some(Self::AnotherKey);
        }
        if signed_at.is_some_and(|time| listed_after_signing(crl, &at.serial, time).is_some()) {
            return Some(Self::RevokedAfterSigning);
        }
        lists_releasing(crl, &at.serial).then_some(Self::RemoveFromCrl)
    }

    /// webpki's predicted outcome for a run of the certificate alone.
    fn predicted(self) -> webpki::Error {
        match self {
            Self::WithoutNextUpdate | Self::IssuerRelativePoint => {
                unreachable!("webpki is handed no CRL for it")
            }
            Self::IssuerEncoding | Self::ScopeName => webpki::Error::UnknownRevocationStatus,
            Self::AnotherKey => webpki::Error::InvalidCrlSignatureForPublicKey,
            Self::RemoveFromCrl | Self::RevokedAfterSigning => webpki::Error::CertRevoked,
            Self::IssuerNameSpelling => webpki::Error::UnknownIssuer,
        }
    }
}

/// The lowest position on the path whose certificate's issuer is not, in
/// the same bytes, the subject of the certificate above it, or of the root
/// the path ends at (PATH-037): from there up webpki cannot build a run's
/// chain ([`PredictedDifference::IssuerNameSpelling`]).
fn spelled_from(certificates: &[PathCertificate<'_>], top: &[u8]) -> Option<usize> {
    certificates
        .iter()
        .enumerate()
        .position(|(at, certificate)| {
            let above = certificates
                .get(at + 1)
                .map_or(top, |above| above.subject.as_slice());
            certificate.issuer != above
        })
}

/// Whether webpki 0.103.16 finds `tbs` authoritative for `cert`, its role
/// flags not read. In `PredictedDifference::of` they need not be: a CRL
/// whose role leaves the certificate out is one webpki does not find
/// authoritative either, and no prediction matches that in either branch.
/// Where this returns false, `scope_name_holds` checks the role and predicts
/// nothing; where it returns true (a matching URI), `of` predicts nothing,
/// `RevokedAfterSigning` or `RemoveFromCrl`, which webpki's
/// `UnknownRevocationStatus` fails. So the run fails as it should. Under
/// `IssuerNameSpelling` webpki does not get that far, so
/// [`webpki_scope_holds`] reads the role there.
/// Authoritative here means:
/// no issuingDistributionPoint, a certificate without cRLDistributionPoints
/// (whatever the partition names, so `confirm` proves that apart, CRL-T136),
/// or a
/// fullName URI of the issuingDistributionPoint equal byte for byte to a
/// fullName URI of a point without reasons or cRLIssuer
/// (`IssuingDistributionPoint::authoritative_for`, src/crl/types.rs:590-648).
fn webpki_authoritative(tbs: &x509_cert::crl::TbsCertList, cert: &x509_cert::Certificate) -> bool {
    use x509_cert::ext::pkix::{
        CrlDistributionPoints,
        crl::dp::IssuingDistributionPoint,
        name::{DistributionPointName, GeneralName},
    };
    let Some(idp) = tbs
        .crl_extensions
        .iter()
        .flatten()
        .find(|extension| extension.extn_id == ISSUING_DISTRIBUTION_POINT)
    else {
        return true;
    };
    let Ok(Some((_, points))) = extension::<CrlDistributionPoints>(&cert.tbs_certificate) else {
        return true;
    };
    let uris = |name: &Option<DistributionPointName>| -> Vec<Vec<u8>> {
        match name {
            Some(DistributionPointName::FullName(names)) => names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::UniformResourceIdentifier(uri) => Some(uri.as_bytes().to_vec()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    };
    let value = idp.extn_value.as_bytes();
    let scope = match extension_value::<IssuingDistributionPoint>(value) {
        Ok(idp) => uris(&idp.distribution_point),
        // webpki compares a URI beside a name x509-cert does not decode.
        Err(_) => written_scope(tbs, value)
            .into_iter()
            .flat_map(|(_, names)| names)
            .filter_map(|name| match name {
                PointName::Other(name) => Some(crate::der::one(&name, 0x86).ok()?.body.to_vec()),
                PointName::Directory(_) => None,
            })
            .collect(),
    };
    points
        .0
        .iter()
        .filter(|point| point.reasons.is_none() && point.crl_issuer.is_none())
        .flat_map(|point| uris(&point.distribution_point))
        .any(|uri| scope.contains(&uri))
}

/// The issuingDistributionPoint `value` of `tbs`, which x509-cert does not
/// decode, as rssig reads it: the reading of it, not the matching, is rssig's
/// own here (`written_names`), so a wrong one hides from this check (TEST-T041);
/// its tests hold it to OpenSSL's reading.
fn written_scope(
    tbs: &x509_cert::crl::TbsCertList,
    value: &[u8],
) -> Option<(
    x509_cert::ext::pkix::crl::dp::IssuingDistributionPoint,
    Vec<PointName>,
)> {
    let issuer = crate::universal_string::name_der(&tbs.issuer).ok()?;
    super::written_names::issuing_point(value, &issuer)
}

/// Whether `tbs`'s issuingDistributionPoint covers `cert` as webpki 0.103.16
/// matches it ([`webpki_authoritative`]), its role flags included, which
/// webpki reads by the certificate's position: the signer (`end_entity`) or a
/// CA above it. The issuers' names are compared in `confirm`, not here. It
/// serves a certificate no run of webpki judges (`IssuerNameSpelling`), so
/// under an issuingDistributionPoint, one that does not decode, or
/// cRLDistributionPoints that do not, prove nothing: stricter than webpki,
/// which skips a point it cannot read. Of a certificate without the extension
/// it proves the role alone: `confirm` asks for the name too (CRL-T136).
fn webpki_scope_holds(
    tbs: &x509_cert::crl::TbsCertList,
    cert: &x509_cert::Certificate,
    end_entity: bool,
) -> bool {
    use x509_cert::ext::pkix::{CrlDistributionPoints, crl::dp::IssuingDistributionPoint};
    let Some(idp) = tbs
        .crl_extensions
        .iter()
        .flatten()
        .find(|extension| extension.extn_id == ISSUING_DISTRIBUTION_POINT)
    else {
        return true;
    };
    let Ok(idp) = extension_value::<IssuingDistributionPoint>(idp.extn_value.as_bytes()) else {
        return false;
    };
    let left_out = if end_entity {
        idp.only_contains_ca_certs
    } else {
        idp.only_contains_user_certs
    };
    !left_out
        && extension::<CrlDistributionPoints>(&cert.tbs_certificate).is_ok()
        && webpki_authoritative(tbs, cert)
}

/// Whether `tbs`'s issuingDistributionPoint names `cert`'s scope by a name
/// webpki does not compare (`ScopeName`), proved here apart from rssig's
/// matcher (`ListedPoints`), a directoryName compared as CRL-041 compares
/// names (`CanonicalName`) and any other GeneralName by its DER encoding,
/// taking each point as RFC 5280 section 6.3.3 and that matcher take it:
/// - a partition whose onlyContainsUserCerts or onlyContainsCACerts leaves
///   the certificate out (by its basicConstraints cA) covers it by no name;
/// - a point with a cRLIssuer is this CRL's only when a directoryName in it
///   is the CRL's issuer; its issuer-relative name expands under the first
///   directoryName in it, a point without one under the certificate's
///   issuer; a point without a name matches;
/// - the partition is proved when one of its names, one relative to the
///   CRL's issuer expanded under that issuer, equals a name of a point that
///   has a name and neither reasons nor a cRLIssuer; or,
///   when no point matches it at all, when one equals the certificate's
///   issuer or an entry of its issuerAltName (OpenSSL `idp_check_issuer`).
///
/// The certificate's and the CRL's issuer are compared with their
/// UniversalString values restored (PATH-034), as rssig's `read_name`
/// compares them; names from extensions as written. The names of an
/// issuingDistributionPoint or issuerAltName x509-cert does not decode are
/// read as rssig reads them ([`written_scope`]) and compared here.
fn scope_name_holds(tbs: &x509_cert::crl::TbsCertList, cert: &x509_cert::Certificate) -> bool {
    use ::der::Encode;
    use x509_cert::ext::pkix::{
        CrlDistributionPoints, IssuerAltName,
        crl::dp::IssuingDistributionPoint,
        name::{DistributionPointName, GeneralName},
    };
    let Some(idp) = tbs
        .crl_extensions
        .iter()
        .flatten()
        .find(|extension| extension.extn_id == ISSUING_DISTRIBUTION_POINT)
    else {
        return false;
    };
    let value = idp.extn_value.as_bytes();
    let (point, written) = match extension_value::<IssuingDistributionPoint>(value) {
        Ok(point) if point.distribution_point.is_none() => return false,
        Ok(point) => (point, Vec::new()),
        Err(_) => match written_scope(tbs, value) {
            Some(read) => read,
            None => return false,
        },
    };
    // A partition whose role flags leave the certificate out covers it by no
    // name (webpki rejects it on its role too, with the same error, so the
    // role is checked here rather than assumed from rssig's choice). A CA is
    // a certificate whose basicConstraints asserts cA, as OpenSSL's
    // `EXFLAG_CA` reads it; a signer that is one fails its path (PATH-003).
    let ca = cert
        .tbs_certificate
        .get::<x509_cert::ext::pkix::BasicConstraints>()
        .ok()
        .flatten()
        .is_some_and(|(_, constraints)| constraints.ca);
    if point.only_contains_ca_certs && !ca || point.only_contains_user_certs && ca {
        return false;
    }
    /// A GeneralName as this proof compares it.
    #[derive(PartialEq)]
    enum Compared {
        Directory(NameKey),
        Other(Vec<u8>),
    }
    // A directoryName holding the Name `name` (DER).
    let directory = |name: Vec<u8>| Compared::Directory(CanonicalName::new(name).key());
    let compared = |name: &GeneralName| match name {
        GeneralName::DirectoryName(name) => name.to_der().ok().map(directory),
        other => other.to_der().ok().map(Compared::Other),
    };
    let as_written = |name: PointName| match name {
        PointName::Directory(name) => Compared::Directory(name.key()),
        PointName::Other(name) => Compared::Other(name),
    };
    let (Ok(issuer), Ok(crl_issuer)) = (
        crate::universal_string::name_der(&cert.tbs_certificate.issuer),
        crate::universal_string::name_der(&tbs.issuer),
    ) else {
        return false;
    };
    // `base` (a Name, DER) with `rdn` appended, as a directoryName.
    let expanded = |base: &[u8], rdn: &x509_cert::name::RelativeDistinguishedName| {
        let body = [crate::der::one(base, 0x30).ok()?.body, &rdn.to_der().ok()?].concat();
        let name = ::der::asn1::AnyRef::new(::der::Tag::Sequence, &body)
            .ok()?
            .to_der()
            .ok()?;
        Some(directory(name))
    };
    let names = |point: &DistributionPointName, base: &[u8]| -> Vec<Compared> {
        match point {
            DistributionPointName::FullName(names) => names.iter().filter_map(compared).collect(),
            DistributionPointName::NameRelativeToCRLIssuer(rdn) => {
                expanded(base, rdn).into_iter().collect()
            }
        }
    };
    let decoded = point.distribution_point.iter();
    let scope: Vec<Compared> = decoded
        .flat_map(|name| names(name, &crl_issuer))
        .chain(written.into_iter().map(as_written))
        .collect();
    let of_crl_issuer = directory(crl_issuer);
    // Points that do not decode are not "no points": rssig never lets a
    // partition decide for such a certificate, by any name.
    let points = match extension::<CrlDistributionPoints>(&cert.tbs_certificate) {
        Ok(Some((_, points))) => points.0,
        Ok(None) => Vec::new(),
        Err(_) => return false,
    };
    let named = |point: &x509_cert::ext::pkix::crl::dp::DistributionPoint| {
        let base = match &point.crl_issuer {
            None => issuer.clone(),
            Some(names) => {
                let directories: Vec<Vec<u8>> = names
                    .iter()
                    .filter_map(|name| match name {
                        GeneralName::DirectoryName(name) => name.to_der().ok(),
                        _ => None,
                    })
                    .collect();
                if !directories
                    .iter()
                    .any(|name| directory(name.clone()) == of_crl_issuer)
                {
                    return false;
                }
                directories[0].clone()
            }
        };
        point
            .distribution_point
            .as_ref()
            .is_none_or(|name| names(name, &base).iter().any(|name| scope.contains(name)))
    };
    if points
        .iter()
        .filter(|point| {
            point.reasons.is_none()
                && point.crl_issuer.is_none()
                && point.distribution_point.is_some()
        })
        .any(named)
    {
        return true;
    }
    if points.iter().any(named) {
        return false;
    }
    let alternatives: Vec<Compared> = match extension::<IssuerAltName>(&cert.tbs_certificate) {
        Ok(names) => names
            .iter()
            .flat_map(|(_, names)| &names.0)
            .filter_map(compared)
            .collect(),
        Err(_) => super::written_names::issuer_alt_names::<Vec<PointName>>(&cert.tbs_certificate)
            .into_iter()
            .flatten()
            .map(as_written)
            .collect(),
    };
    [directory(issuer)]
        .into_iter()
        .chain(alternatives)
        .any(|name| scope.contains(&name))
}

/// A certificate on the accepted path, as the cross-check needs it.
struct PathCertificate<'a> {
    der: &'a CertificateDer<'a>,
    /// The certificate decoded, for its distribution points (CRL-010).
    certificate: x509_cert::Certificate,
    /// The issuer, in the exact bytes webpki compares with a CRL's issuer
    /// (the Name's contents, without its SEQUENCE header).
    issuer: Vec<u8>,
    /// The subject, in the same form, which webpki compares with the issuer
    /// of the certificate below (PATH-037).
    subject: Vec<u8>,
    /// The issuer as a DER Name, for CRL-041's comparison.
    issuer_name: Vec<u8>,
    serial: Vec<u8>,
    /// The tbsCertificate as signed, and the subjectPublicKey: what webpki
    /// hands an algorithm when it checks a signature by this certificate.
    tbs: Vec<u8>,
    key: Vec<u8>,
}

impl<'a> PathCertificate<'a> {
    fn read(der: &'a CertificateDer<'a>) -> Self {
        use ::der::{Decode, Reader};
        let webpki = webpki::EndEntityCert::try_from(der).expect("a path certificate");
        let certificate = crate::oid::certificate_from_der(der).expect("a path certificate");
        let tbs = ::der::SliceReader::new(der)
            .and_then(|mut reader| {
                ::der::Header::decode(&mut reader)?;
                reader.tlv_bytes().map(<[u8]>::to_vec)
            })
            .expect("a path certificate");
        Self {
            der,
            certificate: certificate.clone(),
            issuer: webpki.issuer().to_vec(),
            subject: webpki.subject().to_vec(),
            issuer_name: crate::universal_string::name_der(&certificate.tbs_certificate.issuer)
                .expect("a path certificate's issuer re-encodes"),
            serial: certificate
                .tbs_certificate
                .serial_number
                .as_bytes()
                .to_vec(),
            tbs,
            key: certificate
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .raw_bytes()
                .to_vec(),
        }
    }
}

/// Panic unless webpki judges every certificate on the accepted path as
/// rssig did, and rejects the path exactly when rssig does. `rejects` is
/// rssig's decision for the path after its per-certificate evaluation
/// accepted every certificate on it (`ambiguous_issuer_keys`). The path is
/// the seam's (`path.rs`): the signer, its intermediates, and the configured
/// roots its anchor stands for, the first of which is the anchor webpki is
/// given.
///
/// webpki judges CRL freshness at `validation_time`, rssig at `now`. They
/// cannot disagree on freshness: a timestamp later than `now` is rejected
/// (`timestamp_in_future`, pinned in `tests/cases.json`), so
/// `validation_time <= now`, and a CRL current at `now` is current at any
/// earlier time.
///
/// `refused` holds the bodies a source returned that did not load (CRL-061),
/// which [`confirm_discount`] reads with every CRL of the signer's issuer.
#[allow(clippy::too_many_arguments)]
pub(super) fn confirm(
    signer: &CertificateDer<'_>,
    path: &AcceptedPath,
    roots: &[CertificateDer<'static>],
    validation_time: u64,
    signer_signed_at: Option<SignedAt>,
    eku: &'static [u8],
    chosen: &[ChosenCrl],
    crls: &[LoadedCrl],
    refused: RefusedCrls<'_>,
    now: u64,
    rejects: bool,
) {
    // A root with a unique identifier, which webpki refuses, stands without it
    // (PATH-045).
    let roots = &*super::rssig_path::webpki_roots(roots);
    let ders: Vec<&CertificateDer<'_>> = core::iter::once(signer)
        .chain(path.intermediates.iter())
        .collect();
    // A path with a certificate webpki cannot read by design, for a critical
    // policy extension (PATH-027), a unique identifier (PATH-045) or a date
    // before 1970 (PATH-020), the path differential's predicted differences,
    // gives webpki nothing to check: it is not cross-checked, and is counted
    // apart.
    if ders
        .iter()
        .any(|der| super::rssig_path::has_predicted_difference(der.as_ref()))
    {
        add(Counts {
            unreadable_paths: 1,
            ..Counts::default()
        });
        return;
    }
    assert!(
        chosen.len() == ders.len(),
        "{DISAGREES}: an accepted path has {} certificates and {} chosen CRLs",
        ders.len(),
        chosen.len(),
    );
    let certificates: Vec<PathCertificate<'_>> =
        ders.into_iter().map(PathCertificate::read).collect();
    // webpki's own parse of each chosen CRL's original bytes
    // (`webpki_crl::parsed`). Apart from one without nextUpdate and one whose
    // point is named relative to its issuer (CRL-056), rssig never chooses a
    // CRL that webpki cannot parse (it reports it as `invalid_crl` and sets it
    // aside); if rssig starts to accept other CRL features
    // webpki lacks (CRL-T006), each needs a predicted difference.
    let parsed: Vec<Option<webpki::OwnedCertRevocationList>> = chosen
        .iter()
        .map(|choice| {
            let crl = &crls[choice.index];
            if crl.tbs.next_update.is_none()
                || super::rssig_crl::named_in_full(&crl.bytes).is_some()
            {
                expect_unreadable(&crl.bytes);
                return None;
            }
            Some(webpki_crl::parsed(&crl.bytes).unwrap_or_else(|error| {
                panic!("{DISAGREES}: webpki cannot parse a chosen CRL: {error:?}")
            }))
        })
        .collect();
    // The root the path ends at, whose subject the top certificate's issuer
    // is compared with (PATH-037).
    let top = path
        .anchor_roots
        .first()
        .and_then(|index| roots.get(*index))
        .map(|root| {
            webpki::anchor_from_trusted_cert(root)
                .expect("a configured root loads as an anchor")
                .subject
                .as_ref()
                .to_vec()
        })
        .expect("the accepted path's anchor stands for a configured root");
    let spelled = spelled_from(&certificates, &top);
    // Only the signer's own listing is judged against the signing time
    // (TIME-015), a TSA's against its token's time (TIME-017).
    let signed_at = |position: usize| signer_signed_at.filter(|_| position == 0);
    let differences: Vec<Option<PredictedDifference>> = certificates
        .iter()
        .zip(chosen)
        .zip(&parsed)
        .enumerate()
        .map(|(position, ((at, choice), parsed))| {
            let of = PredictedDifference::of(
                at,
                &crls[choice.index],
                signed_by_another(choice).is_some(),
                parsed.as_ref(),
                signed_at(position),
            );
            match of {
                // No CRL is handed to webpki for it at all.
                Some(
                    PredictedDifference::WithoutNextUpdate
                    | PredictedDifference::IssuerRelativePoint,
                ) => of,
                _ if spelled.is_some_and(|from| position >= from) => {
                    Some(PredictedDifference::IssuerNameSpelling)
                }
                _ => of,
            }
        })
        .collect();
    // Whatever webpki says of a CRL another key signed, the key that did is
    // the one rssig recorded, and not the path issuer's (CRL-007).
    for (position, choice) in chosen.iter().enumerate() {
        if let Some(key) = signed_by_another(choice) {
            let crl = &crls[choice.index];
            assert!(
                crl.algorithm_accepted
                    && crl.signed_under(key) == Some(true)
                    && crl.signed_under(&choice.issuer_spki) != Some(true),
                "{DISAGREES}: rssig judges certificate {position} with a CRL that the other key \
                 it recorded did not sign, or that its issuer's own key did",
            );
        }
    }
    // webpki says nothing of the status of a certificate whose CRL it is not
    // handed (no nextUpdate, a relative point), cannot match (the issuer's
    // encoding) or cannot authenticate (another key), so the
    // listing is read from the CRL itself: rssig clears the certificate, so
    // the CRL must not list it unless a removeFromCRL listing releases it
    // (CRL-016) or every listing is dated after the signing time (TIME-015).
    for (position, ((at, choice), difference)) in certificates
        .iter()
        .zip(chosen)
        .zip(&differences)
        .enumerate()
    {
        if matches!(
            difference,
            Some(
                PredictedDifference::WithoutNextUpdate
                    | PredictedDifference::IssuerRelativePoint
                    | PredictedDifference::IssuerEncoding
                    | PredictedDifference::IssuerNameSpelling
                    | PredictedDifference::ScopeName
                    | PredictedDifference::AnotherKey
            )
        ) {
            let crl = &crls[choice.index];
            assert!(
                crl.issuer
                    .matches(&CanonicalName::new(at.issuer_name.clone())),
                "{DISAGREES}: rssig clears a certificate with a CRL ({difference:?}) of another \
                 issuer",
            );
            // webpki judges a CRL's scope only once it has built the chain
            // (CRL-T135).
            if *difference == Some(PredictedDifference::IssuerNameSpelling) {
                assert!(
                    webpki_scope_holds(&crl.tbs, &at.certificate, position == 0)
                        || scope_name_holds(&crl.tbs, &at.certificate),
                    "{DISAGREES}: rssig judges certificate {position} ({difference:?}) with a \
                     CRL whose scope is not proved to cover it",
                );
            }
            assert!(
                !has_entry(crl, &at.serial)
                    || lists_releasing(crl, &at.serial)
                    || signed_at(position)
                        .is_some_and(|time| listed_after_signing(crl, &at.serial, time).is_some()),
                "{DISAGREES}: rssig clears a certificate its chosen CRL ({difference:?}) lists \
                 as revoked",
            );
        }
    }
    let context = Context {
        certificates: &certificates,
        chosen,
        crls,
        parsed: &parsed,
        path,
        roots,
        time: UnixTime::since_unix_epoch(Duration::from_secs(validation_time)),
        eku,
    };
    let mut tally = Counts {
        paths: 1,
        ..Counts::default()
    };
    // A certificate a removeFromCRL listing releases is a run of its own,
    // judged as predicted; every other run is checked as on any path.
    for run in runs(&certificates, chosen, &differences) {
        let size = run.high - run.low + 1;
        match run.difference {
            Some(
                PredictedDifference::WithoutNextUpdate | PredictedDifference::IssuerRelativePoint,
            ) => {}
            Some(difference) => {
                context.expect(&run, &[run.low], &[Outcome::Failed(difference.predicted())]);
            }
            None => {
                let handed: Vec<usize> = distinct(chosen, run.low..=run.high).collect();
                // The run ends at the signer, or webpki is stopped at the
                // signature check of the certificate below it.
                let expected: &[Outcome] = if run.low != 0 {
                    &[Outcome::Stopped]
                } else if context.names_refused(&run) {
                    // webpki judges every status of a path before its names,
                    // so this error says it cleared one (PATH-022), as an
                    // acceptance does: of another path through the run's
                    // certificates, without the constraint. Its fatal limit
                    // of comparisons, reached on such a path, says nothing
                    // of a status.
                    &[
                        Outcome::Failed(webpki::Error::NameConstraintViolation),
                        Outcome::Accepted,
                        Outcome::Failed(webpki::Error::MaximumNameConstraintComparisonsExceeded),
                    ]
                } else {
                    &[Outcome::Accepted]
                };
                context.expect(&run, &handed, expected);
            }
        }
        *tally.of(run.difference) += size;
    }
    // Issuers of one name with different keys whose CRLs cannot be told
    // apart (`ambiguous_issuer_keys`): rssig rejects the path, as OpenSSL
    // does. That rssig's verdict matches the chosen CRLs is asserted from
    // them (the same rule, so it guards the wiring, not the rule). webpki,
    // which picks a CRL by its issuer's name alone, confirms the rejection on
    // the whole path where it can pair the CRLs as rssig's rule describes:
    // given every chosen CRL, it checks one of those issuers' certificates
    // with the other's CRL, whose signature fails under that issuer's key.
    // That needs every chosen CRL read by webpki, matched by its issuer's
    // exact bytes and unscoped (an issuingDistributionPoint can leave a
    // certificate out of its scope), and two of those issuers whose names the
    // certificates write in the same bytes (CRL-T129), since CRL-008 compares
    // them as CRL-041 matches names (CRL-T035) and webpki gives issuers
    // spelled otherwise, a SET OF in another order included, a CRL each. A
    // path with a predicted difference, a scoped CRL or no such pair is
    // counted as unconfirmed instead: rssig rejects it by rule, and webpki
    // has no failure to show
    // (`crl-008-self-issued-rollover-whose-issuers-differ-in-case-with-crls-spelled-as-their-issuers-is-rejected`).
    let pairs = || {
        super::revocation::same_name_different_keys(chosen)
            .filter(|(first, second)| !(first.names_issuer && second.names_issuer))
    };
    let ambiguous = pairs().next().is_some();
    // Read from the certificate, not `ChosenCrl.issuer_name`, which is
    // re-encoded and so has its SET OFs sorted.
    let written = |choice: &ChosenCrl| {
        chosen
            .iter()
            .zip(&certificates)
            .find(|(other, _)| core::ptr::eq(*other, choice))
            .map(|(_, certificate)| certificate.issuer.as_slice())
            .expect("a pair is of the chosen CRLs")
    };
    let in_bytes = pairs().any(|(first, second)| written(first) == written(second));
    assert!(
        ambiguous == rejects,
        "{DISAGREES}: the chosen CRLs of the path {} issuers of one name with keys they do not \
         tell apart, and rssig {} the path",
        if ambiguous { "leave" } else { "do not leave" },
        if rejects { "rejects" } else { "accepts" },
    );
    if ambiguous {
        let scoped = chosen
            .iter()
            .any(|choice| is_partition(&crls[choice.index].tbs));
        if scoped || differences.iter().any(Option::is_some) || !in_bytes {
            tally.unconfirmed_rejections += 1;
        } else {
            let handed: Vec<usize> = distinct(chosen, 0..=chosen.len() - 1).collect();
            let whole = Run {
                low: 0,
                high: certificates.len() - 1,
                difference: None,
            };
            let outcome = context.run(&whole, &handed, webpki::UnknownStatusPolicy::Allow);
            assert!(
                outcome == Outcome::Failed(webpki::Error::InvalidCrlSignatureForPublicKey),
                "{DISAGREES}: rssig rejects the path for issuers of one name with keys their \
                 CRLs do not tell apart, webpki {outcome:?}",
            );
        }
    }
    // webpki takes any partition for a certificate without
    // cRLDistributionPoints, so neither its run nor `webpki_scope_holds` says
    // which one rssig may choose (CRL-T136). An empty list lists no point
    // either, so it needs the proof too. The CRL reader admits only a partition
    // that names a point (CRL-056), so one covers such a certificate by its
    // issuer's name or an issuerAltName entry (CRL-009). One that names its
    // point relative to its issuer is never handed to webpki, so it needs the
    // proof for every certificate (CRL-T132). Last, so that a failure webpki
    // shows is reported first.
    for (position, ((at, choice), difference)) in certificates
        .iter()
        .zip(chosen)
        .zip(&differences)
        .enumerate()
    {
        let tbs = &crls[choice.index].tbs;
        let lists_points = matches!(
            extension::<x509_cert::ext::pkix::CrlDistributionPoints>(
                &at.certificate.tbs_certificate
            ),
            Ok(Some((_, points))) if !points.0.is_empty()
        );
        assert!(
            !is_partition(tbs)
                || lists_points && names_point_in_full(tbs)
                || scope_name_holds(tbs, &at.certificate),
            "{DISAGREES}: rssig judges certificate {position} ({difference:?}) with a CRL \
             whose scope is not proved to cover it",
        );
    }
    if let Some(signed_at) = signed_at(0) {
        let issuers: Vec<&CertificateDer<'_>> = match path.intermediates.first() {
            Some(issuer) => alloc::vec![issuer],
            None => path
                .anchor_roots
                .iter()
                .map(|&index| &roots[index])
                .collect(),
        };
        let signer = &certificates[0];
        confirm_discount(signer, &issuers, &chosen[0], crls, refused, signed_at, now);
    }
    add(tally);
}

/// The key that signed the chosen CRL, when it is another than the path
/// issuer's (CRL-007).
fn signed_by_another(choice: &ChosenCrl) -> Option<&Spki> {
    let signed = |(index, _): &&(usize, Spki)| *index == choice.index;
    let (_, key) = choice.by_another_key.iter().find(signed)?;
    Some(key)
}

/// Whether `crl` holds an entry for `serial`, read entry by entry, apart from
/// the index rssig's own lookups use (`CrlContent::place_of`, `listing`).
fn has_entry(crl: &LoadedCrl, serial: &[u8]) -> bool {
    crl.tbs
        .revoked_certificates
        .iter()
        .flatten()
        .any(|entry| entry.serial_number.as_bytes() == serial)
}

/// Panic unless rssig may clear the path's first certificate, a signer signed
/// at `signed_at` or a TSA at its token's time, with the CRL `chosen`, though
/// one of `crls` lists it (TIME-015, TIME-017). `issuers` is the certificate
/// above it, or every configured root the path's anchor stands for.
///
/// A listing counts in a CRL that is authenticated, under the issuer's key or
/// another certified one that rssig recorded (CRL-007), current at `now`,
/// covers the certificate and is at least as new as `chosen` (CRL-016), or of
/// any age under the issuer's own key when another signed `chosen`. With none there is nothing to discount, nor with none
/// but that of `chosen`, or of a copy, when it releases the certificate; that
/// no other CRL is usable beside a release is CRL-T144. Otherwise rssig
/// discounted the listing, which it may do only when, whatever the age of
/// what lists the certificate:
/// - every authenticated, current listing is dated after the signing time for
///   a reason that states no compromise, whether or not its CRL covers the
///   certificate;
/// - every such listing in a CRL that covers it is in a usable CRL;
/// - no CRL of the issuer's name that cannot be authenticated lists it, but
///   for one whose issuer is the certificate's only as CRL-041 compares names
///   and that does not claim this issuer: another CA's (CRL-018);
/// - no current refused body claims the issuer (CRL-061).
///
/// The conditions are asserted here apart from `evaluate_crls`; what one CRL
/// says is read with rssig's own helpers (TEST-T041).
fn confirm_discount(
    signer: &PathCertificate<'_>,
    issuers: &[&CertificateDer<'_>],
    choice: &ChosenCrl,
    crls: &[LoadedCrl],
    refused: RefusedCrls<'_>,
    signed_at: SignedAt,
    now: u64,
) {
    let chosen = &crls[choice.index];
    let serial = signer.serial.as_slice();
    let issuer_name = CanonicalName::new(signer.issuer_name.clone());
    let listing: Vec<&LoadedCrl> = crls
        .iter()
        .filter(|crl| crl.issuer.matches(&issuer_name) && has_entry(crl, serial))
        .collect();
    if listing.is_empty() {
        return;
    }
    let decoded = |der: &CertificateDer<'_>| {
        DecodedCertificate::decode(der).expect("a path certificate or a configured root")
    };
    let certificate = decoded(signer.der);
    // The roots of one anchor share its key. Each is read as an anchor, so
    // that its keyUsage is not: `chosen` is usable, so the issuer signs CRLs.
    let issuers: Vec<IssuerKey> = issuers
        .iter()
        .map(|der| IssuerKey::of(&decoded(der), true).expect("an issuer's key and name"))
        .collect();
    let own = |crl: &LoadedCrl| crl.signed_under(&issuers[0].spki) == Some(true);
    let another = |crl: &LoadedCrl| {
        let signed = |(index, key): &(usize, Spki)| {
            core::ptr::eq(&crls[*index], crl) && crl.signed_under(key) == Some(true)
        };
        choice.by_another_key.iter().any(signed)
    };
    let authenticated = |crl: &LoadedCrl| crl.algorithm_accepted && (own(crl) || another(crl));
    let issued = |crl: &LoadedCrl| crl.tbs.this_update.to_unix_duration().as_secs();
    let current = |crl: &LoadedCrl| {
        let next_update = crl.tbs.next_update;
        issued(crl) <= now && next_update.is_none_or(|next| next.to_unix_duration().as_secs() > now)
    };
    let coverage = |crl: &LoadedCrl| certificate.scope().coverage(&certificate, crl, true).own;
    let released = lists_releasing(chosen, serial);
    let discounted = listing.iter().any(|crl| {
        authenticated(crl)
            && current(crl)
            && coverage(crl).covers
            && (issued(crl) >= issued(chosen) || own(crl) && !own(chosen))
            && !(released && crl.same_bytes(chosen))
    });
    if !discounted {
        return;
    }
    let refuse = |why: &str| -> ! {
        panic!("{DISAGREES}: rssig clears a signer that a CRL lists, against TIME-015: {why}")
    };
    for crl in listing {
        if !authenticated(crl) {
            let key = crl.authority_key.as_ref().ok().and_then(Option::as_ref);
            let claims =
                |issuer| claims_issuer(key, crl.authority_cert.as_ref(), issuer, Reading::Own);
            if crl.issuer.der() == issuer_name.der() || issuers.iter().any(claims) {
                refuse("a CRL of its issuer that cannot be authenticated lists it");
            }
            continue;
        }
        if !current(crl) {
            continue;
        }
        let coverage = coverage(crl);
        let qualifies = listed_after_signing(crl, serial, signed_at).is_some();
        if !qualifies && coverage.covers {
            refuse("a CRL that covers it lists it otherwise than after the signing time");
        }
        if !qualifies && !coverage.covers {
            refuse("a CRL not known to cover it lists it otherwise than after the signing time");
        }
        let usable = coverage.authority == Some(true)
            && crl.authority_key.is_ok()
            && crl.rejection().is_none();
        if coverage.covers && !usable {
            refuse("a CRL that covers it and is not usable lists it");
        }
    }
    if refused.could_count(&issuer_name, 0, now) {
        refuse("a current body that did not load claims its issuer");
    }
    #[cfg(test)]
    tests::note_discount(now, refused.bodies.len());
}

/// Whether `tbs` has an issuingDistributionPoint.
fn is_partition(tbs: &x509_cert::crl::TbsCertList) -> bool {
    tbs.crl_extensions
        .iter()
        .flatten()
        .any(|extension| extension.extn_id == ISSUING_DISTRIBUTION_POINT)
}

/// Whether the issuingDistributionPoint of `tbs` reads and names its point by
/// a fullName, the only name webpki reads (CRL-056).
fn names_point_in_full(tbs: &x509_cert::crl::TbsCertList) -> bool {
    use x509_cert::ext::pkix::{crl::dp::IssuingDistributionPoint, name::DistributionPointName};
    tbs.crl_extensions
        .iter()
        .flatten()
        .find(|extension| extension.extn_id == ISSUING_DISTRIBUTION_POINT)
        .and_then(|idp| extension_value::<IssuingDistributionPoint>(idp.extn_value.as_bytes()).ok())
        .is_some_and(|idp| {
            matches!(
                idp.distribution_point,
                Some(DistributionPointName::FullName(_))
            )
        })
}

/// Panic unless webpki cannot read `der`, a CRL without nextUpdate or one that
/// names its point relative to its issuer, exactly as rssig's reader predicts
/// without rssig's own rules ([`PredictedDifference::WithoutNextUpdate`],
/// [`PredictedDifference::IssuerRelativePoint`]).
fn expect_unreadable(der: &[u8]) {
    let predicted = super::rssig_crl::webpki_reading(der);
    let theirs = webpki_crl::verdict(der);
    assert!(
        matches!(predicted, super::crl_reading::CrlReading::Rejected(_)) && predicted == theirs,
        "{DISAGREES}: a chosen CRL without nextUpdate or with a relative point, predicted as \
         {predicted:?}, webpki read as {theirs:?}",
    );
}

/// A run of consecutive certificates on the path, `low` to `high` (the
/// signer is 0), judged in one webpki check; a certificate with a predicted
/// difference is a run of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Run {
    low: usize,
    high: usize,
    difference: Option<PredictedDifference>,
}

/// The runs that cover the path, from the signer up. A certificate without
/// a predicted difference joins the run below it unless one in that run has
/// an issuer of the same bytes and a different chosen CRL: webpki takes the
/// first CRL whose issuer matches, so it would judge one of the two with
/// the other's CRL. That is the case on a key rollover (CRL-007), where an
/// issuer and the root it replaces share a name.
fn runs(
    certificates: &[PathCertificate<'_>],
    chosen: &[ChosenCrl],
    differences: &[Option<PredictedDifference>],
) -> Vec<Run> {
    let mut runs: Vec<Run> = Vec::new();
    for (position, difference) in differences.iter().enumerate() {
        let joins = |run: &Run| {
            difference.is_none()
                && run.difference.is_none()
                && (run.low..=run.high).all(|other| {
                    certificates[other].issuer != certificates[position].issuer
                        || chosen[other].index == chosen[position].index
                })
        };
        match runs.last_mut() {
            Some(run) if joins(run) => run.high = position,
            _ => runs.push(Run {
                low: position,
                high: position,
                difference: *difference,
            }),
        }
    }
    runs
}

/// The positions in `positions` whose chosen CRL no earlier one there has,
/// so that each CRL is handed to webpki once.
fn distinct(
    chosen: &[ChosenCrl],
    positions: core::ops::RangeInclusive<usize>,
) -> impl Iterator<Item = usize> + '_ {
    let low = *positions.start();
    positions.filter(move |&position| {
        !chosen[low..position]
            .iter()
            .any(|earlier| earlier.index == chosen[position].index)
    })
}

/// How one webpki check of a run ended.
#[derive(Clone, Debug, PartialEq)]
enum Outcome {
    /// webpki accepted: the run ends at the signer.
    Accepted,
    /// webpki judged every certificate of the run and was stopped at the
    /// signature check of the certificate below it ([`Watch`]).
    Stopped,
    /// webpki's error otherwise; `InvalidCrlSignatureForPublicKey` for a
    /// handed CRL whose signature failed, which webpki ranks with the stop
    /// and may report as the stop where it tries more than one path
    /// (`Error::most_specific`).
    Failed(webpki::Error),
}

/// What every webpki check of one path shares.
struct Context<'a> {
    certificates: &'a [PathCertificate<'a>],
    chosen: &'a [ChosenCrl],
    crls: &'a [LoadedCrl],
    parsed: &'a [Option<webpki::OwnedCertRevocationList>],
    path: &'a AcceptedPath,
    roots: &'a [CertificateDer<'static>],
    time: UnixTime,
    eku: &'static [u8],
}

impl Context<'_> {
    /// The certificate above `run`, or the root the path ends at.
    fn above(&self, run: &Run) -> &CertificateDer<'_> {
        match self.certificates.get(run.high + 1) {
            Some(issuer) => issuer.der,
            None => self
                .path
                .anchor_roots
                .first()
                .and_then(|index| self.roots.get(*index))
                .expect("the accepted path's anchor stands for a configured root"),
        }
    }

    /// Whether webpki fails a name of `run`, which ends at the signer, that
    /// rssig finds within the constraints above it (an rfc822Name, PATH-022).
    fn names_refused(&self, run: &Run) -> bool {
        let below: Vec<&[u8]> = self.certificates[..=run.high]
            .iter()
            .rev()
            .map(|certificate| certificate.der.as_ref())
            .collect();
        super::rssig_path::webpki_refuses_names(self.above(run), &below)
    }

    /// Panic unless webpki, judging `run` with an unknown status denied and
    /// the chosen CRLs of the positions `handed`, ends as one of `expected`.
    fn expect(&self, run: &Run, handed: &[usize], expected: &[Outcome]) {
        let outcome = self.run(run, handed, webpki::UnknownStatusPolicy::Deny);
        assert!(
            expected.contains(&outcome),
            "{DISAGREES}: rssig judges certificates {} to {} (the signer is 0{}), predicting \
             webpki {expected:?}; webpki {outcome:?}",
            run.low,
            run.high,
            match run.difference {
                Some(difference) => alloc::format!(", a predicted difference: {difference:?}"),
                None => alloc::string::String::new(),
            },
        );
    }

    /// webpki's revocation check of `run`, with the chosen CRLs of the
    /// positions `handed`. The certificate above the run (or the path's
    /// anchor) is the anchor, so webpki judges the run's top first; the
    /// signature check of the certificate below the run is stopped
    /// ([`Watch`]), so webpki judges none below it. webpki does not read an
    /// anchor's keyUsage, so the cRLSign bit of the top's issuer is not
    /// checked.
    fn run(&self, run: &Run, handed: &[usize], policy: webpki::UnknownStatusPolicy) -> Outcome {
        let crls: Vec<webpki::CertRevocationList<'_>> = handed
            .iter()
            .map(|&position| {
                webpki::CertRevocationList::from(
                    self.parsed[position]
                        .clone()
                        .expect("only a CRL webpki parsed is handed to it"),
                )
            })
            .collect();
        let crl_refs: Vec<&webpki::CertRevocationList<'_>> = crls.iter().collect();
        let options = webpki::RevocationOptionsBuilder::new(&crl_refs)
            .expect("at least one CRL")
            .with_depth(webpki::RevocationCheckDepth::Chain)
            .with_status_policy(policy)
            .with_expiration_policy(webpki::ExpirationPolicy::Enforce)
            .build();
        let anchor = [webpki::anchor_from_trusted_cert(self.above(run))
            .expect("a path certificate or a configured root loads as an anchor")];
        let watch = Watch {
            stop: run.low.checked_sub(1).map(|below| {
                (
                    self.certificates[below].tbs.clone(),
                    self.certificates[run.low].key.clone(),
                )
            }),
            crls: handed
                .iter()
                .map(|&position| self.crls[self.chosen[position].index].signed.clone())
                .collect(),
            stopped: AtomicBool::new(false),
            crl_signature_failed: AtomicBool::new(false),
        };
        let watched: Vec<Watched<'_>> = ALGORITHMS
            .iter()
            .map(|&inner| Watched {
                inner,
                watch: &watch,
            })
            .collect();
        let algorithms: Vec<&dyn SignatureVerificationAlgorithm> = watched
            .iter()
            .map(|watched| watched as &dyn SignatureVerificationAlgorithm)
            .collect();
        let leaf = webpki::EndEntityCert::try_from(self.certificates[0].der)
            .expect("the signer the search accepted");
        let verified = leaf.verify_for_usage(
            &algorithms,
            &anchor,
            &self.path.intermediates[..run.high],
            self.time,
            webpki::KeyUsage::required_if_present(self.eku),
            Some(options),
            None,
        );
        let crl_signature_failed = watch.crl_signature_failed.load(Ordering::Relaxed);
        match verified {
            Ok(_) => Outcome::Accepted,
            Err(
                webpki::Error::InvalidSignatureForPublicKey
                | webpki::Error::InvalidCrlSignatureForPublicKey,
            ) if crl_signature_failed => {
                Outcome::Failed(webpki::Error::InvalidCrlSignatureForPublicKey)
            }
            // A CRL's algorithm the key is not one for: the key did not sign
            // it.
            Err(webpki::Error::UnsupportedCrlSignatureAlgorithmForPublicKeyContext(_)) => {
                Outcome::Failed(webpki::Error::InvalidCrlSignatureForPublicKey)
            }
            Err(webpki::Error::InvalidSignatureForPublicKey)
                if watch.stopped.load(Ordering::Relaxed) =>
            {
                Outcome::Stopped
            }
            Err(error) => Outcome::Failed(error),
        }
    }
}

/// What the algorithms webpki is given watch for, in one webpki check.
#[derive(Debug)]
struct Watch {
    /// The tbsCertificate of the certificate below the run and the key of
    /// its issuer, the run's lowest certificate: that signature check fails,
    /// so webpki judges nothing below the run.
    stop: Option<(Vec<u8>, Vec<u8>)>,
    /// The signed tbsCertList of each CRL handed to webpki.
    crls: Vec<Vec<u8>>,
    /// Whether the stop was reached.
    stopped: AtomicBool,
    /// Whether the signature of a handed CRL failed.
    crl_signature_failed: AtomicBool,
}

/// One of [`ALGORITHMS`], watched ([`Watch`]).
#[derive(Debug)]
struct Watched<'a> {
    inner: &'static dyn SignatureVerificationAlgorithm,
    watch: &'a Watch,
}

impl SignatureVerificationAlgorithm for Watched<'_> {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.inner.public_key_alg_id()
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.inner.signature_alg_id()
    }
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        if let Some((tbs, key)) = &self.watch.stop
            && tbs == message
            && key == public_key
        {
            self.watch.stopped.store(true, Ordering::Relaxed);
            return Err(InvalidSignature);
        }
        let result = self.inner.verify_signature(public_key, message, signature);
        if result.is_err() && self.watch.crls.iter().any(|tbs| tbs == message) {
            self.watch
                .crl_signature_failed
                .store(true, Ordering::Relaxed);
        }
        result
    }
}

#[cfg(feature = "std")]
std::thread_local! {
    /// What the cross-check compared on this thread.
    static THREAD: core::cell::Cell<Counts> = const { core::cell::Cell::new(Counts::ZERO) };
}

/// What the cross-check compared in this process, one atomic per field of
/// [`Counts::to_array`].
static PROCESS: [AtomicUsize; Counts::FIELDS] = [const { AtomicUsize::new(0) }; Counts::FIELDS];

/// Add `tally`, process-wide and, with `std`, on this thread.
fn add(tally: Counts) {
    for (total, value) in PROCESS.iter().zip(tally.to_array()) {
        total.fetch_add(value, Ordering::Relaxed);
    }
    #[cfg(feature = "std")]
    THREAD.with(|counts| {
        let mut sum = counts.get().to_array();
        for (total, value) in sum.iter_mut().zip(tally.to_array()) {
            *total += value;
        }
        counts.set(Counts::from_array(sum));
    });
}

/// The comparisons made so far in this process.
pub(crate) fn counts() -> Counts {
    Counts::from_array(
        PROCESS
            .each_ref()
            .map(|total| total.load(Ordering::Relaxed)),
    )
}

/// The comparisons made so far on this thread.
#[cfg(feature = "std")]
pub(crate) fn thread_counts() -> Counts {
    THREAD.with(core::cell::Cell::get)
}

impl Counts {
    const FIELDS: usize = 12;
    #[cfg(feature = "std")]
    const ZERO: Self = Self::from_array([0; Self::FIELDS]);

    const fn from_array(
        [
            paths,
            confirmed,
            without_next_update,
            issuer_relative_point,
            issuer_encoding,
            remove_from_crl,
            issuer_name_spelling,
            scope_name,
            another_key,
            revoked_after_signing,
            unreadable_paths,
            unconfirmed_rejections,
        ]: [usize; Self::FIELDS],
    ) -> Self {
        Self {
            paths,
            confirmed,
            without_next_update,
            issuer_relative_point,
            issuer_encoding,
            remove_from_crl,
            issuer_name_spelling,
            scope_name,
            another_key,
            revoked_after_signing,
            unreadable_paths,
            unconfirmed_rejections,
        }
    }

    fn to_array(self) -> [usize; Self::FIELDS] {
        let Self {
            paths,
            confirmed,
            without_next_update,
            issuer_relative_point,
            issuer_encoding,
            remove_from_crl,
            issuer_name_spelling,
            scope_name,
            another_key,
            revoked_after_signing,
            unreadable_paths,
            unconfirmed_rejections,
        } = self;
        [
            paths,
            confirmed,
            without_next_update,
            issuer_relative_point,
            issuer_encoding,
            remove_from_crl,
            issuer_name_spelling,
            scope_name,
            another_key,
            revoked_after_signing,
            unreadable_paths,
            unconfirmed_rejections,
        ]
    }

    /// The count of certificates judged with `difference`, or confirmed.
    fn of(&mut self, difference: Option<PredictedDifference>) -> &mut usize {
        match difference {
            None => &mut self.confirmed,
            Some(PredictedDifference::WithoutNextUpdate) => &mut self.without_next_update,
            Some(PredictedDifference::IssuerRelativePoint) => &mut self.issuer_relative_point,
            Some(PredictedDifference::IssuerEncoding) => &mut self.issuer_encoding,
            Some(PredictedDifference::RemoveFromCrl) => &mut self.remove_from_crl,
            Some(PredictedDifference::IssuerNameSpelling) => &mut self.issuer_name_spelling,
            Some(PredictedDifference::ScopeName) => &mut self.scope_name,
            Some(PredictedDifference::AnotherKey) => &mut self.another_key,
            Some(PredictedDifference::RevokedAfterSigning) => &mut self.revoked_after_signing,
        }
    }
}

#[cfg(test)]
mod tests;
