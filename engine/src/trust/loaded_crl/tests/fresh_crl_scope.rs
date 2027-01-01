//! The rules asked of a CRL's fields each time, as before LIMIT-T046:
//! each finds the extension, decodes it and compares every name, by
//! rssig's reading of them or by OpenSSL's too (CRL-T147).
use crate::set_order::{self, extension_value};
use crate::trust::listed_points::{Coverage, Coverages, Reading};
use crate::trust::loaded_crl::*;
use crate::trust::*;
use crate::x509_model::Extension;
use crate::x509_model::TbsCertList;
use crate::x509_model::extensions::{
    CrlDistributionPoints, DistributionPoint, IssuerAltName, IssuingDistributionPoint,
};
use ::der::oid::AssociatedOid;

fn points(tbs: &TbsCertList) -> impl Iterator<Item = &Extension> {
    tbs.crl_extensions
        .iter()
        .flatten()
        .filter(|e| crate::oid::dotted(&e.extn_id) == "2.5.29.28")
}

/// A name of a point, and as OpenSSL builds it: a relative name's attributes
/// are an RDN each there, in the order written.
struct Name {
    own: PointName,
    openssl: PointName,
}

impl Name {
    /// The `names` of a point of these fields, relative to `base` if they are.
    fn all(names: Vec<PointName>, fields: &[u8], base: &[u8]) -> Vec<Self> {
        let apart = written_names::relative_name(fields).and_then(|attributes| {
            let base = crate::der::one(base, 0x30).ok()?.body;
            let tlv = crate::trust::rssig_path::tests::forge::tlv;
            let attributes = tlv(0x30, attributes);
            let attributes = crate::der::one(&attributes, 0x30).ok()?.children().ok()?;
            let rdns = attributes.iter().flat_map(|each| tlv(0x31, each.full));
            let name = tlv(0x30, &base.iter().copied().chain(rdns).collect::<Vec<_>>());
            Some(PointName::Directory(CanonicalName::new(name)))
        });
        let name = |own: PointName| Self {
            openssl: apart.clone().unwrap_or_else(|| own.clone()),
            own,
        };
        names.into_iter().map(name).collect()
    }
}

/// A point and its names, if it has any.
type FreshPoint = (IssuingDistributionPoint, Option<Vec<Name>>);

/// The first point and its names, if it has any: `None` when the CRL has
/// none, `Err` when it is malformed. The names x509-cert does not decode are
/// read by the reader the rules use, which its own tests check.
fn point(tbs: &TbsCertList) -> Option<Result<FreshPoint, ()>> {
    let crl_issuer = read_name(&tbs.issuer);
    points(tbs).next().map(|e| {
        let value = e.extn_value.as_bytes();
        let named = |names| {
            let fields = crate::der::one(value, 0x30).unwrap().body;
            Name::all(names, fields, crl_issuer.der())
        };
        match extension_value::<IssuingDistributionPoint>(value) {
            Ok(idp) => {
                let name = idp.distribution_point.as_ref();
                let names = name.map(|name| point_names(name, crl_issuer.der()));
                Ok((idp, names.map(named)))
            }
            Err(_) => written_names::issuing_point(value, crl_issuer.der())
                .map(|(idp, names)| (idp, Some(named(names))))
                .ok_or(()),
        }
    })
}

/// Whether any of `names` is one of `scope`.
fn any_of(scope: &[Name], names: &[Name], reading: Reading) -> bool {
    let same = |a: &Name, b: &Name| {
        a.own.matches(&b.own)
            || reading == Reading::OpenSsl && a.openssl.openssl_matches(&b.openssl)
    };
    names
        .iter()
        .any(|name| scope.iter().any(|named| same(named, name)))
}

/// The names of `names`, none relative.
fn whole(names: Vec<PointName>) -> Vec<Name> {
    Name::all(names, &[], &[])
}

/// A certificate's points, read as PATH-013 judges them, and whether the tag
/// that stands for a UniversalString is one in them (PATH-034): in a value
/// x509-cert reads only from the copy it is judged by.
fn certificate_points(
    cert: &Certificate,
) -> Result<Option<(bool, CrlDistributionPoints)>, ::der::Error> {
    let Some(points) = set_order::only(&cert.tbs_certificate, CrlDistributionPoints::OID)? else {
        return Ok(None);
    };
    let value = points.extn_value.as_bytes();
    if let Ok(points) = set_order::certificate_extension_value(value) {
        return Ok(Some((false, points)));
    }
    let copy = set_order::judged_copy(value, set_order::Shape::DistributionPoints);
    set_order::certificate_extension_value(&copy).map(|points| Some((true, points)))
}

/// `name`, of points [`certificate_points`] read, as the file writes it.
fn as_the_file(name: PointName, stands_in: bool) -> PointName {
    match name {
        PointName::Directory(name) if stands_in => {
            let der = set_order::restored(name.der().to_vec(), set_order::Shape::Name);
            PointName::Directory(CanonicalName::new(der))
        }
        name => name,
    }
}

/// The points of `points`, each with its fields as written.
fn with_fields(
    cert: &Certificate,
    points: Vec<DistributionPoint>,
) -> Vec<(DistributionPoint, Vec<u8>)> {
    let mut extensions = cert.tbs_certificate.extensions.iter().flatten();
    let Some(listed) = extensions.find(|e| crate::oid::dotted(&e.extn_id) == "2.5.29.31") else {
        return Vec::new();
    };
    let written = crate::der::one(listed.extn_value.as_bytes(), 0x30).unwrap();
    let written = written.children().unwrap();
    assert_eq!(written.len(), points.len());
    let fields = written.iter().map(|point| point.body.to_vec());
    points.into_iter().zip(fields).collect()
}

fn matches(
    (point, fields): &(DistributionPoint, Vec<u8>),
    stands_in: bool,
    scope: Option<&[Name]>,
    cert: &Certificate,
    crl_issuer: &CanonicalName,
    reading: Reading,
) -> bool {
    let base = match &point.crl_issuer {
        None => read_name(&cert.tbs_certificate.issuer),
        Some(names) => {
            let directories: Vec<CanonicalName> = names
                .iter()
                .filter_map(|name| match as_the_file(PointName::of(name)?, stands_in) {
                    PointName::Directory(name) => Some(name),
                    PointName::Other(_) => None,
                })
                .collect();
            let same = |name: &CanonicalName| match reading {
                Reading::Own => name.matches(crl_issuer),
                Reading::OpenSsl => name.openssl_matches(crl_issuer),
            };
            if !directories.iter().any(same) {
                return false;
            }
            directories[0].clone()
        }
    };
    point.distribution_point.as_ref().is_none_or(|name| {
        let mut names = point_names(name, base.der());
        // An x400Address, decoded as an iPAddress, as it is written.
        let written = crate::der::take(&mut &fields[..]).unwrap();
        let written = written.children().unwrap();
        if let [full] = &written[..]
            && full.tag == 0xa0
        {
            for (name, written) in names.iter_mut().zip(full.children().unwrap()) {
                if written.tag == 0xa3 {
                    *name = PointName::Other(written.full.to_vec());
                }
            }
        }
        let names = names.into_iter();
        let names = names.map(|name| as_the_file(name, stands_in)).collect();
        let names = Name::all(names, fields, base.der());
        scope.is_none_or(|scope| any_of(scope, &names, reading))
    })
}

/// Whether each name of the issuer and of the points is plain.
fn plain_certificate(cert: &Certificate) -> bool {
    let points = certificate_points(cert).ok().flatten();
    let (stands_in, points) = points.map_or((false, vec![]), |(tag, points)| (tag, points.0));
    let mut listed = points.iter().flat_map(|point| {
        let named = point.distribution_point.iter();
        let issuers = point.crl_issuer.iter().flatten();
        named
            .flat_map(|name| point_names(name, &[0x30, 0]))
            .chain(issuers.filter_map(PointName::of))
            .map(move |name| as_the_file(name, stands_in))
    });
    read_name(&cert.tbs_certificate.issuer).plain() && listed.all(|name| name.plain())
}

fn names_issuer(scope: &[Name], cert: &Certificate, reading: Reading) -> Option<bool> {
    let issuer = PointName::Directory(read_name(&cert.tbs_certificate.issuer));
    if any_of(scope, &whole(vec![issuer]), reading) {
        return Some(true);
    }
    let alternatives: Vec<Name> =
        match crate::set_order::extension::<IssuerAltName>(&cert.tbs_certificate) {
            Ok(alternatives) => whole(
                alternatives
                    .iter()
                    .flat_map(|(_, names)| &names.0)
                    .filter_map(PointName::of)
                    .collect(),
            ),
            Err(_) => {
                let names: Vec<PointName> = written_names::issuer_alt_names(&cert.tbs_certificate)?;
                let scoped = scope.iter().map(|name| &name.own);
                let plain = names.iter().chain(scoped).all(PointName::plain);
                let names = whole(names);
                if !any_of(scope, &names, reading) && !(plain && plain_certificate(cert)) {
                    return None;
                }
                names
            }
        };
    Some(any_of(scope, &alternatives, reading))
}

/// What [`Coverages`] holds of a certificate with no too many points.
pub(in crate::trust) fn coverages(
    tbs: &TbsCertList,
    cert: &Certificate,
    end_entity: bool,
) -> Coverages {
    let by = |reading| Coverage {
        authority: authority_for(tbs, cert, end_entity, reading),
        covers: listing_in_scope(tbs, cert, end_entity, reading),
        too_many: false,
    };
    let (own, read) = (by(Reading::Own), by(Reading::OpenSsl));
    let withheld = own.authority == Some(true) && read.authority != Some(true);
    let openssl = Coverage {
        authority: if withheld { Some(false) } else { own.authority },
        covers: own.covers || read.covers,
        too_many: false,
    };
    Coverages { own, openssl }
}

fn listing_in_scope(
    tbs: &TbsCertList,
    cert: &Certificate,
    end_entity: bool,
    reading: Reading,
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
    let (stands_in, points) = match certificate_points(cert) {
        Ok(points) => points.map_or((false, vec![]), |(tag, points)| (tag, points.0)),
        Err(_) => return true,
    };
    let crl_issuer = read_name(&tbs.issuer);
    with_fields(cert, points)
        .iter()
        .any(|point| matches(point, stands_in, Some(&scope), cert, &crl_issuer, reading))
        || names_issuer(&scope, cert, reading).unwrap_or(true)
}

fn authority_for(
    tbs: &TbsCertList,
    cert: &Certificate,
    end_entity: bool,
    reading: Reading,
) -> Option<bool> {
    let (idp, scope) = match point(tbs) {
        None => return Some(true),
        Some(read) => read.ok()?,
    };
    if idp.only_contains_ca_certs && end_entity || idp.only_contains_user_certs && !end_entity {
        return Some(false);
    }
    let listed = certificate_points(cert).ok()?;
    let stands_in = listed.as_ref().is_some_and(|(tag, _)| *tag);
    let listed = listed.map(|(_, points)| points.0);
    let crl_issuer = read_name(&tbs.issuer);
    let names = scope.iter().flatten();
    let all_plain = names.clone().all(|name| name.own.plain()) && plain_certificate(cert);
    let value = points(tbs).next()?.extn_value.as_bytes();
    if extension_value::<IssuingDistributionPoint>(value).is_err() && !all_plain {
        return Some(false);
    }
    let listed = with_fields(cert, listed.unwrap_or_default());
    let matched: Vec<DistributionPoint> = listed
        .into_iter()
        .filter(|point| {
            matches(
                point,
                stands_in,
                scope.as_deref(),
                cert,
                &crl_issuer,
                reading,
            )
        })
        .map(|(point, _)| point)
        .collect();
    let plain = |p: &DistributionPoint| {
        p.reasons.is_none()
            && (scope.is_none() || p.crl_issuer.is_none() && p.distribution_point.is_some())
    };
    if !matched.is_empty() {
        return Some(matched.iter().any(plain));
    }
    let Some(scope) = scope else {
        return Some(true);
    };
    let issuer = PointName::Directory(read_name(&cert.tbs_certificate.issuer));
    // An entry x509-cert does not decode.
    let undecoded = crate::set_order::extension::<IssuerAltName>(&cert.tbs_certificate).is_err();
    if undecoded && !all_plain && !any_of(&scope, &whole(vec![issuer]), reading) {
        return Some(false);
    }
    Some(names_issuer(&scope, cert, reading).unwrap_or(false))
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
