//! The rules asked of a CRL's fields each time, as before LIMIT-T046:
//! each finds the extension, decodes it and compares every name.
use crate::trust::loaded_crl::*;
use crate::trust::*;
use x509_cert::crl::TbsCertList;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::{
    CrlDistributionPoints, IssuerAltName,
    crl::dp::{DistributionPoint, IssuingDistributionPoint},
    name::DistributionPointName,
};

fn points(tbs: &TbsCertList) -> impl Iterator<Item = &Extension> {
    tbs.crl_extensions
        .iter()
        .flatten()
        .filter(|e| crate::oid::dotted(&e.extn_id) == "2.5.29.28")
}

/// The first point: `None` when the CRL has none, `Err` when it does
/// not decode.
fn point(tbs: &TbsCertList) -> Option<Result<IssuingDistributionPoint, ()>> {
    points(tbs)
        .next()
        .map(|e| IssuingDistributionPoint::from_der(e.extn_value.as_bytes()).map_err(|_| ()))
}

/// Whether any of `names` is one of `scope`.
fn any_of(scope: &[PointName], names: &[PointName]) -> bool {
    names
        .iter()
        .any(|name| scope.iter().any(|named| named.matches(name)))
}

/// A certificate's points, read as PATH-013 judges them.
fn certificate_points(
    cert: &Certificate,
) -> Result<Option<(bool, CrlDistributionPoints)>, ::der::Error> {
    crate::set_order::extension(&cert.tbs_certificate)
}

fn matches(
    point: &DistributionPoint,
    scope: &[PointName],
    cert: &Certificate,
    crl_issuer: &CanonicalName,
) -> bool {
    let base = match &point.crl_issuer {
        None => read_name(&cert.tbs_certificate.issuer),
        Some(names) => {
            let directories: Vec<CanonicalName> = names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DirectoryName(name) => Some(comparable(name)),
                    _ => None,
                })
                .collect();
            if !directories.iter().any(|name| name.matches(crl_issuer)) {
                return false;
            }
            directories[0].clone()
        }
    };
    point
        .distribution_point
        .as_ref()
        .is_none_or(|name| any_of(scope, &point_names(name, base.der())))
}

fn names_issuer(scope: &[PointName], cert: &Certificate) -> Option<bool> {
    let issuer = PointName::Directory(read_name(&cert.tbs_certificate.issuer));
    if any_of(scope, &[issuer]) {
        return Some(true);
    }
    let alternatives = cert.tbs_certificate.get::<IssuerAltName>().ok()?;
    let alternatives: Vec<PointName> = alternatives
        .iter()
        .flat_map(|(_, names)| &names.0)
        .filter_map(PointName::of)
        .collect();
    Some(any_of(scope, &alternatives))
}

pub(in crate::trust) fn listing_in_scope(
    tbs: &TbsCertList,
    cert: &Certificate,
    end_entity: bool,
) -> bool {
    let idp = match point(tbs) {
        None => return true,
        Some(Err(())) => return false,
        Some(Ok(idp)) => idp,
    };
    if idp.only_contains_ca_certs && end_entity || idp.only_contains_user_certs && !end_entity {
        return false;
    }
    let Some(name) = &idp.distribution_point else {
        return true;
    };
    let points = match certificate_points(cert) {
        Ok(points) => points.map(|(_, points)| points.0).unwrap_or_default(),
        Err(_) => return true,
    };
    let crl_issuer = read_name(&tbs.issuer);
    let scope = point_names(name, crl_issuer.der());
    points
        .iter()
        .any(|point| matches(point, &scope, cert, &crl_issuer))
        || names_issuer(&scope, cert).unwrap_or(true)
}

pub(in crate::trust) fn authority_for(
    tbs: &TbsCertList,
    cert: &Certificate,
    end_entity: bool,
) -> Option<bool> {
    let idp = match point(tbs) {
        None => return Some(true),
        Some(idp) => idp.ok()?,
    };
    if idp.only_contains_ca_certs && end_entity || idp.only_contains_user_certs && !end_entity {
        return Some(false);
    }
    let points = certificate_points(cert).ok()?;
    let points = points.map(|(_, points)| points.0);
    let name = match (&idp.distribution_point, &points) {
        (Some(name @ DistributionPointName::FullName(_)), _) => name,
        (None, None) => return Some(true),
        _ => return None,
    };
    let crl_issuer = read_name(&tbs.issuer);
    let scope = point_names(name, crl_issuer.der());
    let matched: Vec<DistributionPoint> = points
        .into_iter()
        .flatten()
        .filter(|point| matches(point, &scope, cert, &crl_issuer))
        .collect();
    let plain = |p: &DistributionPoint| {
        p.reasons.is_none() && p.crl_issuer.is_none() && p.distribution_point.is_some()
    };
    if !matched.is_empty() {
        return Some(matched.iter().any(plain));
    }
    Some(names_issuer(&scope, cert).unwrap_or(false))
}

pub(in crate::trust) fn names_distribution_point(tbs: &TbsCertList) -> bool {
    points(tbs).any(|e| {
        crate::der::one(e.extn_value.as_bytes(), 0x30)
            .and_then(|idp| idp.children())
            .map_or(true, |fields| fields.iter().any(|f| f.tag == 0xa0))
    })
}

pub(in crate::trust) fn marks_crl_number_critical(tbs: &TbsCertList) -> bool {
    tbs.crl_extensions
        .iter()
        .flatten()
        .any(|e| e.critical && e.extn_id == CRL_NUMBER)
}
