//! The rules asked of a CRL's fields each time, as before LIMIT-T046:
//! each finds the extension, decodes it and compares every name.
use crate::trust::loaded_crl::*;
use crate::trust::*;
use x509_cert::crl::TbsCertList;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::{
    CrlDistributionPoints, IssuerAltName,
    crl::dp::{DistributionPoint, IssuingDistributionPoint},
};

fn points(tbs: &TbsCertList) -> impl Iterator<Item = &Extension> {
    tbs.crl_extensions
        .iter()
        .flatten()
        .filter(|e| crate::oid::dotted(&e.extn_id) == "2.5.29.28")
}

/// A point and its names, if it has any.
type FreshPoint = (IssuingDistributionPoint, Option<Vec<PointName>>);

/// The first point and its names, if it has any: `None` when the CRL has
/// none, `Err` when it is malformed. The names x509-cert does not decode are
/// read by the reader the rules use, which its own tests check.
fn point(tbs: &TbsCertList) -> Option<Result<FreshPoint, ()>> {
    let crl_issuer = read_name(&tbs.issuer);
    points(tbs).next().map(|e| {
        let value = e.extn_value.as_bytes();
        match extension_value::<IssuingDistributionPoint>(value) {
            Ok(idp) => {
                let name = idp.distribution_point.as_ref();
                let names = name.map(|name| point_names(name, crl_issuer.der()));
                Ok((idp, names))
            }
            Err(_) => written_names::issuing_point(value, crl_issuer.der())
                .map(|(idp, names)| (idp, Some(names)))
                .ok_or(()),
        }
    })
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

/// Whether each name of the issuer and of the points is plain.
fn plain_certificate(cert: &Certificate) -> bool {
    let points = certificate_points(cert).ok().flatten();
    let points = points.map(|(_, points)| points.0).unwrap_or_default();
    let mut listed = points.iter().flat_map(|point| {
        let named = point.distribution_point.iter();
        let issuers = point.crl_issuer.iter().flatten();
        named
            .flat_map(|name| point_names(name, &[0x30, 0]))
            .chain(issuers.filter_map(PointName::of))
    });
    read_name(&cert.tbs_certificate.issuer).plain() && listed.all(|name| name.plain())
}

fn names_issuer(scope: &[PointName], cert: &Certificate) -> Option<bool> {
    let issuer = PointName::Directory(read_name(&cert.tbs_certificate.issuer));
    if any_of(scope, &[issuer]) {
        return Some(true);
    }
    let alternatives: Vec<PointName> =
        match crate::set_order::extension::<IssuerAltName>(&cert.tbs_certificate) {
            Ok(alternatives) => alternatives
                .iter()
                .flat_map(|(_, names)| &names.0)
                .filter_map(PointName::of)
                .collect(),
            Err(_) => {
                let names = written_names::issuer_alt_names(&cert.tbs_certificate)?;
                let plain = names.iter().chain(scope).all(PointName::plain);
                if !any_of(scope, &names) && !(plain && plain_certificate(cert)) {
                    return None;
                }
                names
            }
        };
    Some(any_of(scope, &alternatives))
}

pub(in crate::trust) fn listing_in_scope(
    tbs: &TbsCertList,
    cert: &Certificate,
    end_entity: bool,
) -> bool {
    let (idp, scope) = match point(tbs) {
        None => return true,
        Some(Err(())) => return false,
        Some(Ok(read)) => read,
    };
    if idp.only_contains_ca_certs && end_entity || idp.only_contains_user_certs && !end_entity {
        return false;
    }
    let Some(scope) = scope else {
        return true;
    };
    let points = match certificate_points(cert) {
        Ok(points) => points.map(|(_, points)| points.0).unwrap_or_default(),
        Err(_) => return true,
    };
    let crl_issuer = read_name(&tbs.issuer);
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
    let (idp, scope) = match point(tbs) {
        None => return Some(true),
        Some(read) => read.ok()?,
    };
    if idp.only_contains_ca_certs && end_entity || idp.only_contains_user_certs && !end_entity {
        return Some(false);
    }
    let listed = certificate_points(cert).ok()?;
    let listed = listed.map(|(_, points)| points.0);
    let scope = match (scope, &listed) {
        (Some(scope), _) => scope,
        (None, None) => return Some(true),
        _ => return None,
    };
    let crl_issuer = read_name(&tbs.issuer);
    let all_plain = scope.iter().all(PointName::plain) && plain_certificate(cert);
    let value = points(tbs).next()?.extn_value.as_bytes();
    if extension_value::<IssuingDistributionPoint>(value).is_err() && !all_plain {
        return Some(false);
    }
    let matched: Vec<DistributionPoint> = listed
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
    let issuer = PointName::Directory(read_name(&cert.tbs_certificate.issuer));
    // An entry x509-cert does not decode.
    let undecoded = crate::set_order::extension::<IssuerAltName>(&cert.tbs_certificate).is_err();
    if undecoded && !all_plain && !any_of(&scope, &[issuer]) {
        return Some(false);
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
