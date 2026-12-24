//! RDP signs selected settings, not the whole text file. No client is launched.
use crate::report::DecodedCertificate;
use crate::{
    asked::ByGap,
    cms::{self, DetachedData},
    crypto::Hash,
    domain::*,
    result::{Signature, Verification, VerifiedSignature},
    verify::{VerifyOptions, budget::Budget, timestamp::verify_timestamp},
};
use alloc::{sync::Arc, vec, vec::Vec};
use anyhow::Result;
/// The report's name for a parsed scope; exhaustive, so a scope added to the
/// parser fails to compile until it is mapped.
pub(crate) fn sign_scope(scope: crate::parse::RdpScope) -> RdpSignScope {
    use crate::domain::RdpSignScope as D;
    use crate::parse::RdpScope as S;
    match scope {
        S::FullAddress => D::FullAddress,
        S::AlternateFullAddress => D::AlternateFullAddress,
        S::Pcb => D::Pcb,
        S::UseRedirectionServerName => D::UseRedirectionServerName,
        S::ServerPort => D::ServerPort,
        S::NegotiateSecurityLayer => D::NegotiateSecurityLayer,
        S::EnableCredSspSupport => D::EnableCredSspSupport,
        S::DisableConnectionSharing => D::DisableConnectionSharing,
        S::AutoReconnectionEnabled => D::AutoReconnectionEnabled,
        S::GatewayHostname => D::GatewayHostname,
        S::GatewayUsageMethod => D::GatewayUsageMethod,
        S::GatewayProfileUsageMethod => D::GatewayProfileUsageMethod,
        S::GatewayCredentialsSource => D::GatewayCredentialsSource,
        S::SupportUrl => D::SupportUrl,
        S::PromptCredentialOnce => D::PromptCredentialOnce,
        S::RequirePreAuthentication => D::RequirePreAuthentication,
        S::PreAuthenticationServerAddress => D::PreAuthenticationServerAddress,
        S::AlternateShell => D::AlternateShell,
        S::ShellWorkingDirectory => D::ShellWorkingDirectory,
        S::RemoteApplicationProgram => D::RemoteApplicationProgram,
        S::RemoteApplicationExpandWorkingdir => D::RemoteApplicationExpandWorkingdir,
        S::RemoteApplicationMode => D::RemoteApplicationMode,
        S::RemoteApplicationGuid => D::RemoteApplicationGuid,
        S::RemoteApplicationName => D::RemoteApplicationName,
        S::RemoteApplicationIcon => D::RemoteApplicationIcon,
        S::RemoteApplicationFile => D::RemoteApplicationFile,
        S::RemoteApplicationFileExtensions => D::RemoteApplicationFileExtensions,
        S::RemoteApplicationCmdLine => D::RemoteApplicationCmdLine,
        S::RemoteApplicationExpandCmdLine => D::RemoteApplicationExpandCmdLine,
        S::PromptForCredentials => D::PromptForCredentials,
        S::AuthenticationLevel => D::AuthenticationLevel,
        S::AudioMode => D::AudioMode,
        S::RedirectDrives => D::RedirectDrives,
        S::RedirectPrinters => D::RedirectPrinters,
        S::RedirectComPorts => D::RedirectComPorts,
        S::RedirectSmartCards => D::RedirectSmartCards,
        S::RedirectPosDevices => D::RedirectPosDevices,
        S::RedirectClipboard => D::RedirectClipboard,
        S::DevicesToRedirect => D::DevicesToRedirect,
        S::DrivesToRedirect => D::DrivesToRedirect,
        S::LoadBalanceInfo => D::LoadBalanceInfo,
        S::RedirectDirectX => D::RedirectDirectX,
        S::RdgIsKdcProxy => D::RdgIsKdcProxy,
        S::KdcProxyName => D::KdcProxyName,
        S::EventLogUploadAddress => D::EventLogUploadAddress,
    }
}
#[cfg(test)]
use std::path::Path;

#[cfg(test)]
use crate::parse::rdp::{MAX_FILE, MAX_SETTINGS};
struct Rdp {
    signature: Vec<u8>,
    canonical: Vec<u8>,
    coverage: RdpCoverage,
}
impl Rdp {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let parsed = crate::parse::Rdp::parse(bytes).map_err(VerificationError::from)?;
        let settings = |values: &[crate::parse::RdpSetting]| {
            values
                .iter()
                .map(|setting| RdpSetting {
                    name: setting.name.clone(),
                    value: setting.value.clone(),
                    value_type: match setting.value_type {
                        crate::parse::RdpValueType::String => RdpValueType::String,
                        crate::parse::RdpValueType::Integer => RdpValueType::Integer,
                        crate::parse::RdpValueType::Binary => RdpValueType::Binary,
                    },
                })
                .collect()
        };
        Ok(Self {
            signature: parsed.signature().to_vec(),
            canonical: parsed.canonical_bytes().to_vec(),
            coverage: RdpCoverage {
                full_file_signed: false,
                signscope: parsed.signscope().iter().copied().map(sign_scope).collect(),
                signed_settings: settings(parsed.signed_settings()),
                unsigned_settings: settings(parsed.unsigned_settings()),
                canonical_sha256: hex(&Hash::Sha256.digest(parsed.canonical_bytes())),
            },
        })
    }
}
#[cfg(test)]
pub(crate) fn has_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|v| v.to_str())
        .is_some_and(|v| v.eq_ignore_ascii_case("rdp"))
}
fn at<T>(result: Result<T>, code: ErrorCode, stage: Stage) -> Result<T> {
    result.map_err(|e| VerificationError::from_internal(e, code, stage).into())
}
pub(crate) fn verify(bytes: &[u8], options: &VerifyOptions<'_>) -> Result<Verification> {
    let budget = Budget::default();
    budget.container(bytes)?;
    crate::verify::with_crls(verify_budget(bytes, options, &budget)?, options, &budget)
}
pub(crate) fn verify_budget(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
    budget: &Budget,
) -> Result<Verification> {
    let rdp = at(Rdp::parse(bytes), ErrorCode::InvalidRdp, Stage::Rdp)?;
    at(
        budget.cms(&rdp.signature),
        ErrorCode::MalformedCms,
        Stage::Cms,
    )?;
    let mut sd = at(
        DetachedData::parse(&rdp.signature),
        ErrorCode::MalformedCms,
        Stage::Cms,
    )?;
    let mut signatures: Vec<Signature> = Vec::new();
    // Every signer signs the same settings: digested once for each
    // algorithm the signers name (LIMIT-T028).
    let content = cms::Content::new(&rdp.canonical);
    for si in &sd.signers {
        // Every signer is a primary with no nested signatures, so it must
        // verify on its own under either policy (POLICY-012).
        let verified = (|| -> Result<VerifiedSignature> {
            budget.report(sd.certs.len() + 1)?;
            budget.certificate_bytes(&sd.certs)?;
            for choice in sd.unverified_certificate_choices.iter() {
                budget.decoded_bytes.charge(choice.der.len())?;
            }
            budget.hash_bytes.charge(si.full.len())?;
            budget.crypto.charge(1)?;
            budget.hash_bytes.charge(rdp.canonical.len())?;
            let signer = at(
                sd.verify(*si, &content, options.allow_sha1),
                ErrorCode::InvalidSignature,
                Stage::Cms,
            )?;
            if signer.unsigned.iter().any(|(id, _)| id == cms::NESTED) {
                return Err(VerificationError::new(
                    ErrorCode::MalformedCms,
                    Stage::Cms,
                    "nested RDP signatures are unsupported",
                )
                .into());
            }
            let timestamp = at(
                verify_timestamp(&sd.certs, &signer, options, budget, false),
                ErrorCode::InvalidTimestamp,
                Stage::Timestamp,
            )?;
            let path = if let Some(store) = options.trust {
                let trusted = at(
                    verify_trust(
                        store,
                        signer.cert,
                        &sd.certs,
                        timestamp.as_ref().map(crate::trust::SigningTime::of),
                        options,
                        budget,
                    ),
                    ErrorCode::CertificateChainInvalid,
                    Stage::CertificateChain,
                )?;
                Some(trusted.path)
            } else {
                None
            };
            // One object for every signer that names this certificate, built
            // after the first one's charges (LIMIT-T039).
            let certificate = signer.cert.object();
            crate::verify::log_signer(
                budget,
                &certificate,
                &signer.cert.subject(),
                timestamp.as_ref().map(|t| t.signing_time),
                path.as_ref(),
            );
            Ok(VerifiedSignature {
                digest_algorithm: signer.hash.algorithm(),
                digests: Digests::default(),
                signer: certificate,
                // Listed once nothing reads them decoded (`list_certificates`).
                certificates: [].into(),
                other_certificate_choices: Arc::clone(&sd.unverified_certificate_choices),
                path,
                timestamp,
            })
        })();
        match verified {
            Ok(signature) => signatures.push(Signature::verified(0, None, signature)),
            Err(error) => {
                list_certificates(&mut signatures, core::mem::take(&mut sd.certs));
                return Err(crate::verify::primary_signer_failure(
                    error,
                    options.signatures,
                    signatures,
                ));
            }
        }
    }
    budget.hash_bytes.charge(bytes.len())?;
    list_certificates(&mut signatures, core::mem::take(&mut sd.certs));
    Ok(Verification {
        format: VerifiedFormat::RdpSignedSettings,
        file_sha256: hex(&Hash::Sha256.digest(bytes)),
        policy: Policy::of(options, true),
        signatures,
        // Listed by the entry point (`with_crls`).
        crls: Vec::new(),
        rdp: Some(rdp.coverage),
        appx: None,
        members: Vec::new(),
        crl_retrieval: None,
    })
}
/// Give each signer that verified the `certificates` of the SignedData. The
/// signers share the one set, for which each was charged (RDP-T007), so every
/// signer's result holds the one list (LIMIT-T037), of the objects the signers
/// and their paths hold; what the checks read of each certificate is dropped
/// as it is listed (LIMIT-T049). Without a signer nothing is listed.
fn list_certificates(signatures: &mut [Signature], certificates: Vec<DecodedCertificate>) {
    if signatures.is_empty() {
        return;
    }
    let listed: Arc<[_]> = certificates
        .into_iter()
        .map(|certificate| certificate.object())
        .collect();
    for signature in signatures.iter_mut().filter_map(Signature::verified_mut) {
        signature.certificates = Arc::clone(&listed);
    }
}
/// The usages an RDP signer is tried under, in order: codeSigning,
/// serverAuth and Remote Desktop Authentication.
const USAGES: &[&[u8]] = &[
    crate::trust::CODE_SIGNING,
    &[43, 6, 1, 5, 5, 7, 3, 1],
    &[43, 6, 1, 4, 1, 130, 55, 54, 1, 2],
];
fn verify_trust(
    store: &crate::TrustStore,
    leaf: &DecodedCertificate,
    certificates: &[DecodedCertificate],
    signing_time: Option<crate::trust::SigningTime<'_>>,
    options: &VerifyOptions<'_>,
    budget: &Budget,
) -> Result<crate::trust::Trusted> {
    use x509_cert::ext::pkix::ExtendedKeyUsage;
    // Without a configured root every format reports `untrusted_root` before
    // judging the signer (PATH-001, PATH-013, PATH-014, PATH-006): ask `verify` once, as the
    // other formats do, before the EKU is read (RDP-T005).
    if store.root_count() == 0 {
        return store.verify(
            crate::trust::ChainRequest {
                leaf,
                certificates,
                eku: USAGES[0],
                signing_time,
                now: options.now,
                revocation: options.check_revocation,
                critical_tsa_eku: false,
                absent_eku: crate::trust::AbsentEku::Rejected,
            },
            budget,
        );
    }
    // PATH-013, PATH-014 and PATH-006 for the signer before its EKU is read,
    // as `verify` makes them for every other format.
    store.check_signer(leaf, budget)?;
    let usage = leaf
        .tbs_certificate
        .get::<ExtendedKeyUsage>()
        .map_err(crate::compat_error)?;
    // LIMIT-T007: each usage is a whole path search, so a failure no
    // other usage can change ends the search. Every usage after it would fail
    // the same way, naming only another `required_eku`, so the failure
    // `choose_usage_failure` ranks from the usages tried (the first, with
    // its own CRL gaps) is the one it would rank from all of them (CRL-027).
    // When in doubt the search goes on: stopping can only reject.
    // Whether a certificate can steer the path is asked once, and only after
    // a failure that the signer alone does not explain.
    let mut steers = None;
    let mut failures = Vec::new();
    let accepted: Vec<&'static [u8]> = USAGES
        .iter()
        .copied()
        .filter(|eku| {
            usage
                .as_ref()
                .is_some_and(|(_, u)| u.0.iter().any(|v| v.as_bytes() == *eku))
        })
        .collect();
    for (tried, eku) in accepted.iter().enumerate() {
        match store.verify(
            crate::trust::ChainRequest {
                leaf,
                certificates,
                eku,
                signing_time,
                now: options.now,
                revocation: options.check_revocation,
                critical_tsa_eku: false,
                absent_eku: crate::trust::AbsentEku::Rejected,
            },
            budget,
        ) {
            Ok(report) => return Ok(report),
            Err(e) => {
                if typed_code(&e) == Some(ErrorCode::ResourceLimitExceeded) {
                    return Err(e);
                }
                // The last usage asks nothing: no search is left to skip.
                let settled = tried + 1 == accepted.len()
                    || (signer_alone(&e)
                        && crate::trust::fails_before_any_path(leaf, signing_time))
                    || !match steers {
                        Some(steers) => steers,
                        None => *steers.insert(usage_steers_the_path(leaf, certificates, budget)?),
                    };
                failures.push(e);
                if settled {
                    break;
                }
            }
        }
    }
    let held = || core::iter::once(leaf).chain(certificates);
    Err(match choose_usage_failure(failures, held) {
        Some(failure) => failure,
        None => no_accepted_usage(leaf)?.into(),
    })
}

/// The `invalid_eku` failure of a signer that lists none of the usages in
/// `USAGES`, with the signer named in `details.certificate` (RDP-T006).
/// No usage was tried, so `details.required_eku` names the first that would
/// be, code signing, though any of them would do (PATH-007).
fn no_accepted_usage(leaf: &DecodedCertificate) -> Result<VerificationError> {
    crate::trust::signer_eku_failure(
        leaf,
        USAGES[0],
        "RDP signer requires codeSigning, serverAuth, or Remote Desktop Authentication EKU",
    )
}

/// Whether the usage tried can change the paths rssig's path builder builds,
/// and so the result of `TrustStore::verify` (LIMIT-T007). The builder
/// (`trust/rssig_path`) reads the requested usage in one place only: a
/// certificate on a candidate path that carries an extKeyUsage must list it
/// (`check_usage`, from `usage_listed`; absent, any usage passes), and
/// a configured anchor carries none: the builder keeps only its name, key
/// and name constraints (`Anchor`, `anchors_hold_no_usage`). The signer's
/// own list holds every usage tried, and has decoded as a SEQUENCE OF OBJECT
/// IDENTIFIER, so the builder finds each of them in it. That leaves the
/// embedded certificates other than the signer that can be on a path: the
/// builder takes an intermediate only when its subject is the issuer of the
/// path's head as OpenSSL compares names (PATH-037), so one is a candidate
/// when its subject is the signer's issuer or another candidate's under that
/// comparison. Names are compared the same way here, re-encoded, which gives
/// the builder's result for the names the file holds: `TrustStore::verify`
/// hands the builder the signer and certificates as the file holds them
/// (PATH-032), and re-encoding changes a name only by sorting a SET OF,
/// which the comparison sorts anyway, so a certificate the builder would take
/// is never missed here, which this rests on.
/// A timestamp authority's certificate beside them is one only if its subject
/// is on that issuer chain, which it usually is not. While no
/// candidate carries an extKeyUsage, every usage builds the same paths with
/// the same results, and its failure differs only in the `required_eku` it
/// names. Any such extension, however malformed, counts as steering.
fn usage_steers_the_path(
    leaf: &DecodedCertificate,
    certificates: &[DecodedCertificate],
    budget: &Budget,
) -> Result<bool> {
    use ::der::oid::AssociatedOid;
    use alloc::collections::{BTreeMap, BTreeSet};
    use x509_cert::ext::pkix::ExtendedKeyUsage;
    // Names are compared re-encoded, as the builder compares them (see
    // above), by their keys (`CanonicalName::key`). Each certificate is
    // looked up once, so the work is linear in the certificates, and its
    // names are encoded and prepared once for the file, whose signers share
    // the certificates (`CertificateScope`, LIMIT-T048). The encoded names are
    // charged as decoded bytes for each signer. A name that does not
    // re-encode, which is kept without bytes, counts as steering.
    let mut by_subject: BTreeMap<crate::trust::NameKey, Vec<&DecodedCertificate>> = BTreeMap::new();
    for certificate in certificates
        .iter()
        .filter(|certificate| *certificate != leaf)
    {
        let subject = certificate.scope().subject(certificate);
        if subject.der().is_empty() {
            return Ok(true);
        }
        budget.decoded_bytes.charge(subject.der().len())?;
        by_subject
            .entry(subject.key())
            .or_default()
            .push(certificate);
    }
    let issuer = leaf.scope().issuer(leaf);
    if issuer.der().is_empty() {
        return Ok(true);
    }
    budget.decoded_bytes.charge(issuer.der().len())?;
    let mut seen = BTreeSet::new();
    let mut pending = vec![issuer.key()];
    while let Some(name) = pending.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        for certificate in by_subject.get(&name).into_iter().flatten() {
            if certificate
                .tbs_certificate
                .extensions
                .iter()
                .flatten()
                .any(|extension| extension.extn_id == ExtendedKeyUsage::OID)
            {
                return Ok(true);
            }
            let issuer = certificate.scope().issuer(certificate);
            if issuer.der().is_empty() {
                return Ok(true);
            }
            budget.decoded_bytes.charge(issuer.der().len())?;
            pending.push(issuer.key());
        }
    }
    Ok(false)
}

/// Whether a usage's failure is one of the signer alone that
/// `fails_before_any_path` describes: the signer's KeyUsage
/// (`invalid_key_usage` at `certificate`) or its lifetime signing time
/// (`certificate_not_yet_valid` with `lifetime_signing`). Both must agree
/// before the search stops, so a usage-dependent rejection placed ahead of
/// those checks keeps it going.
fn signer_alone(e: &anyhow::Error) -> bool {
    VerificationError::typed_layer(e).is_some_and(|error| match error.code {
        ErrorCode::InvalidKeyUsage => error.stage == Stage::Certificate,
        ErrorCode::CertificateNotYetValid => error.is_of_a_lifetime_signer(),
        _ => false,
    })
}

/// The failure reported when no usage verifies, as for candidate paths: a
/// revocation is definite and is the result (the first, if several), naming
/// every certificate any other usage reports without a CRL
/// (`certificates_without_crl`), with only expired ones
/// (`certificates_with_expired_crl`) or with only ones a source's CRL could
/// replace (`certificates_with_replaceable_crl`), once each, so that
/// `--fetch-crls` can still complete that usage. Otherwise a usage that
/// only lacks CRLs a source could supply is reported ahead of another
/// usage's failure; on a tie, the first. `held` gives the signer's certificate
/// and those beside it, which every candidate path of the usages was built
/// from.
fn choose_usage_failure<'c, C: Iterator<Item = &'c DecodedCertificate>>(
    failures: Vec<anyhow::Error>,
    held: impl Fn() -> C,
) -> Option<anyhow::Error> {
    // A failure's code is that of its typed layer, found as
    // `VerificationError::from_internal` finds it (CRL-T061).
    let revoked_at = failures
        .iter()
        .position(|e| typed_code(e) == Some(ErrorCode::CertificateRevoked));
    let Some(position) = revoked_at else {
        let mut chosen: Option<anyhow::Error> = None;
        for e in failures {
            if chosen
                .as_ref()
                .is_none_or(|kept| completable_by_crl(&e) > completable_by_crl(kept))
            {
                chosen = Some(e);
            }
        }
        return chosen;
    };
    let mut gaps: ByGap<Vec<DecodedCertificate>> = Default::default();
    for error in failures.iter().filter_map(VerificationError::typed_layer) {
        for ((_, asked), into) in error.asked().zip(gaps.iter_mut()) {
            for certificate in asked {
                // Once each, by SHA-256. A certificate on a candidate path is
                // the signer's or one held beside it, so it is found, and
                // nothing is decoded again
                // (`a_merged_list_names_each_certificate_and_builds_no_report`).
                let same =
                    |held: &&DecodedCertificate| held.scope().sha256(held) == certificate.sha256();
                if !into.iter().any(|kept| same(&kept)) {
                    into.extend(held().find(same).cloned());
                }
            }
        }
    }
    let mut revoked = failures.into_iter().nth(position)?;
    // The revocation takes the names in place, keeping any context around
    // it, so the reported causes are the same with or without them.
    if let Some(error) = revoked
        .downcast_mut::<VerificationError>()
        .filter(|error| error.code == ErrorCode::CertificateRevoked)
    {
        error.ask_about(gaps);
        return Some(revoked);
    }
    // Otherwise (the revocation is the source of another error type, or sits
    // below a parser error, not an anyhow context), it is reported at the top
    // with the names. The typed layer is what `from_internal` reports for it,
    // its causes included: the messages of the entries above it, then its
    // own. The outer error's type is not kept: nothing downcasts to it, and
    // the revocation has no sources.
    let mut error = VerificationError::typed_layer(&revoked)?;
    error.ask_about(gaps);
    Some(anyhow::Error::new(error))
}

/// How far CRLs from a source could complete a failed usage that is not a
/// revocation (a revocation is chosen before any ranking): 2 when the
/// failure is an unknown status or an expired or replaceable CRL that names
/// the certificates to ask about, and 0 otherwise. An empty list names nothing:
/// it is what the verifier returns when no path passes the path checks.
fn completable_by_crl(e: &anyhow::Error) -> u8 {
    VerificationError::typed_layer(e).map_or(0, |error| {
        if error.asks() && error.code != ErrorCode::CertificateRevoked {
            2
        } else {
            0
        }
    })
}

/// The code of a failure's typed layer, as `from_internal` reports it.
fn typed_code(e: &anyhow::Error) -> Option<ErrorCode> {
    VerificationError::typed_layer(e).map(|error| error.code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asked::{Gap, tests::asked_as_listed};
    use ::der::Encode;
    use alloc::{
        format,
        string::{String, ToString},
    };

    /// LIMIT-T028: the settings every signer of an RDP signature signs are
    /// digested once for each algorithm the signers name, not once for each
    /// signer. The file of 64 signers digested them 64 times before.
    #[test]
    fn the_settings_are_digested_once_for_all_signers() {
        let bytes = include_bytes!("../../tests/fixtures/limit-rdp-signers-64.rdp");
        cms::CONTENT_DIGESTS.with(|count| count.set(0));
        let bundle = verify(bytes, &VerifyOptions::integrity_only(1_800_000_000)).unwrap();
        assert_eq!(bundle.verified().count(), 64);
        assert_eq!(cms::CONTENT_DIGESTS.with(core::cell::Cell::take), 1);
    }
    #[test]
    fn a_signer_with_no_accepted_usage_reports_its_certificate() {
        let certificate =
            DecodedCertificate::decode(&fixture("root.der")).expect("root.der is a certificate");
        let expected = CertificateReport::parse(&certificate).sha256;
        let reported = no_accepted_usage(&certificate).expect("USAGES[0] is an OID");
        assert_eq!(reported.code, ErrorCode::InvalidEku);
        assert_eq!(reported.details["certificate"]["sha256"], expected);
        assert_eq!(reported.details["required_eku"], "1.3.6.1.5.5.7.3.3");
    }
    /// Certificates `a`, `b`, `e` and `u`, which the usages of a signer share.
    fn four() -> [DecodedCertificate; 4] {
        [1, 2, 3, 4].map(|key| {
            let cert = crate::trust::path_forge::Cert::ca("any", key, "root", 9);
            DecodedCertificate::decode(&cert.der()).unwrap()
        })
    }
    /// `error`, asking about `certificates` for `gap`.
    fn asking(
        mut error: VerificationError,
        gap: Gap,
        certificates: &[&DecodedCertificate],
    ) -> VerificationError {
        error.ask_about(Gap::ALL.map(|listed| {
            let named = certificates.iter().filter(|_| listed == gap);
            named.map(|&certificate| certificate.clone()).collect()
        }));
        error
    }
    /// The failure the usage search chooses of `failures`, of a signer whose
    /// file holds `held`: what it asks about is what its `details` list.
    fn chosen_of(
        failures: Vec<anyhow::Error>,
        held: &[DecodedCertificate],
    ) -> Option<anyhow::Error> {
        let chosen = super::choose_usage_failure(failures, || held.iter());
        if let Some(chosen) = &chosen {
            asked_as_listed(&VerificationError::typed_layer(chosen).unwrap());
        }
        chosen
    }
    #[test]
    fn a_revoked_usage_is_reported_and_names_another_usages_gaps() {
        let held = four();
        let [a, b, e, u] = &held;
        let choose_usage_failure = |failures| chosen_of(failures, &held);
        let name = |certificate: &DecodedCertificate| {
            serde_json::to_value(crate::domain::NamedCertificate::of(certificate)).unwrap()
        };
        let error = |code| VerificationError::new(code, Stage::Revocation, "x");
        let revoked = |gaps: Vec<&DecodedCertificate>| {
            anyhow::Error::from(asking(
                error(ErrorCode::CertificateRevoked),
                Gap::WithoutCrl,
                &gaps,
            ))
        };
        let unknown = |gaps: Vec<&DecodedCertificate>| {
            anyhow::Error::from(asking(
                error(ErrorCode::RevocationUnknown),
                Gap::WithoutCrl,
                &gaps,
            ))
        };
        let expired =
            || anyhow::Error::from(asking(error(ErrorCode::CrlExpired), Gap::Expired, &[e]));
        let code = |e: &anyhow::Error| e.downcast_ref::<VerificationError>().unwrap().code;
        let details = |e: &anyhow::Error| {
            e.downcast_ref::<VerificationError>()
                .unwrap()
                .details
                .clone()
        };
        // Either order: the revocation is the result, naming the gaps of the
        // usage that only lacks a CRL, so a source can still complete it.
        for failures in [
            vec![revoked(vec![]), unknown(vec![a])],
            vec![unknown(vec![a]), revoked(vec![])],
        ] {
            let chosen = choose_usage_failure(failures).unwrap();
            assert_eq!(code(&chosen), ErrorCode::CertificateRevoked);
            assert_eq!(
                details(&chosen)["certificates_without_crl"],
                serde_json::json!([name(a)])
            );
        }
        // Two revocations: the first is reported, and a later one's gaps are
        // kept; every certificate is named once.
        let chosen = choose_usage_failure(vec![
            revoked(vec![a]),
            revoked(vec![b, a]),
            unknown(vec![b]),
        ])
        .unwrap();
        assert_eq!(
            details(&chosen)["certificates_without_crl"],
            serde_json::json!([name(a), name(b)])
        );
        // A source is asked about both, not only about the revoked usage's.
        let layer = VerificationError::typed_layer(&chosen).unwrap();
        let asked: Vec<_> = asked_as_listed(&layer).iter().map(|c| c.sha256()).collect();
        assert_eq!(asked, [a, b].map(|c| c.scope().sha256(c)));
        // A certificate whose only CRL expired is named too, as for
        // candidate paths: a source can refresh it.
        let chosen = choose_usage_failure(vec![revoked(vec![]), expired(), expired()]).unwrap();
        assert_eq!(code(&chosen), ErrorCode::CertificateRevoked);
        assert!(!details(&chosen).contains_key("certificates_without_crl"));
        assert_eq!(
            details(&chosen)["certificates_with_expired_crl"],
            serde_json::json!([name(e)])
        );
        // A certificate whose only CRL a source's CRL could replace is named
        // too, once each, beside the other lists.
        let replaceable = || {
            anyhow::Error::from(asking(
                error(ErrorCode::CrlNotYetValid),
                Gap::Replaceable,
                &[u],
            ))
        };
        let chosen = choose_usage_failure(vec![
            revoked(vec![]),
            replaceable(),
            replaceable(),
            unknown(vec![a]),
        ])
        .unwrap();
        assert_eq!(code(&chosen), ErrorCode::CertificateRevoked);
        assert_eq!(
            details(&chosen)[Gap::Replaceable.key()],
            serde_json::json!([name(u)])
        );
        assert_eq!(
            details(&chosen)["certificates_without_crl"],
            serde_json::json!([name(a)])
        );
        assert_eq!(completable_by_crl(&replaceable()), 2);
        // A revocation under added context takes the names and keeps it.
        let wrapped = revoked(vec![]).context("usage");
        let chosen = choose_usage_failure(vec![wrapped, unknown(vec![a])]).unwrap();
        assert_eq!(chosen.to_string(), "usage");
        assert_eq!(code(&chosen), ErrorCode::CertificateRevoked);
        assert_eq!(
            details(&chosen)["certificates_without_crl"],
            serde_json::json!([name(a)])
        );
        // Without a revocation, the completable usage is preferred.
        let other = || anyhow::Error::from(error(ErrorCode::InvalidEku));
        let chosen = choose_usage_failure(vec![other(), unknown(vec![a])]).unwrap();
        assert_eq!(code(&chosen), ErrorCode::RevocationUnknown);
        let chosen = choose_usage_failure(vec![other(), revoked(vec![])]).unwrap();
        assert_eq!(code(&chosen), ErrorCode::CertificateRevoked);
        assert!(choose_usage_failure(Vec::new()).is_none());
    }
    /// CRL-027: the certificates a revocation names of another usage's path
    /// are the ones that path lists, each by its name, in that
    /// path's order and not the file's. The signer's CA has two certificates
    /// of one name and key: the one for codeSigning is revoked, and the one
    /// for serverAuth is on a path that lacks CRLs for it and for the signer.
    #[test]
    fn a_merged_list_names_each_certificate_and_builds_no_report() {
        use crate::trust::path_forge::{self as forge, Cert, tlv};
        let numbered = |mut cert: Cert, serial: u8| {
            cert.serial = tlv(0x02, &[serial]);
            cert
        };
        let mut signer = Cert::leaf("signer", 5, "issuing", 2);
        signer.extensions = Some(vec![
            forge::eku(&[forge::CODE_SIGNING, forge::SERVER_AUTH]),
            forge::authority_key_identifier(2),
        ]);
        let revoked = numbered(Cert::ca("issuing", 2, "root", 1), 16)
            .with(forge::eku(&[forge::CODE_SIGNING]));
        let open = numbered(Cert::ca("issuing", 2, "middle", 3), 17)
            .with(forge::eku(&[forge::SERVER_AUTH]));
        let middle = Cert::ca("middle", 3, "root", 1);
        let crl = crate::trust::crl_under(&forge::name("root"), 1, vec![], |crl| {
            crl.revoked_certificates = Some(vec![x509_cert::crl::RevokedCert {
                serial_number: 16u8.into(),
                revocation_date: crl.this_update,
                crl_entry_extensions: None,
            }]);
        });
        let mut store = crate::TrustStore::default();
        store
            .add_roots(&Cert::ca("root", 1, "root", 1).der())
            .unwrap();
        store.add_crl(&crl).unwrap();
        let certificates: Vec<_> = [&middle, &open, &revoked, &signer]
            .iter()
            .map(|cert| DecodedCertificate::decode(&cert.der()).unwrap())
            .collect();
        crate::report::REPORTS_BUILT.with(|built| built.set(0));
        let error = json(
            verify_trust(
                &store,
                &certificates[3],
                // Without the signer's, which the merge has from the signer.
                &certificates[..3],
                None,
                &VerifyOptions::trusted(&store, forge::NOW),
                &Budget::default(),
            )
            .unwrap_err(),
        );
        // Neither the paths nor the merge need one.
        let built = crate::report::REPORTS_BUILT.with(core::cell::Cell::get);
        assert_eq!(built, 0);
        assert_eq!(error["code"], "certificate_revoked", "{error}");
        let name = |index: usize| {
            serde_json::to_value(crate::domain::NamedCertificate::of(&certificates[index])).unwrap()
        };
        assert_eq!(
            error["details"]["certificates_without_crl"],
            serde_json::json!([name(3), name(1)])
        );
        for key in [
            "certificates_with_expired_crl",
            "certificates_with_replaceable_crl",
        ] {
            assert!(error["details"].get(key).is_none(), "{error}");
        }
    }
    type Shape = fn(VerificationError) -> anyhow::Error;

    /// The shapes in which a usage failure can carry a typed error: as it is,
    /// under a context, and as the typed layer of a parser error that is a
    /// chain entry, itself or another error's source (CRL-T061).
    /// `from_internal` takes the outermost typed layer of each.
    fn shapes() -> [(&'static str, Shape); 4] {
        use crate::parse::{Error, ErrorKind};
        fn alone(typed: VerificationError) -> anyhow::Error {
            anyhow::Error::new(typed)
        }
        fn context(typed: VerificationError) -> anyhow::Error {
            anyhow::Error::new(typed).context("usage")
        }
        fn parser(typed: VerificationError) -> anyhow::Error {
            let inner = anyhow::Error::new(typed).context("signature");
            anyhow::Error::new(Error::new(ErrorKind::MalformedCms, inner))
        }
        fn parser_under_outer(typed: VerificationError) -> anyhow::Error {
            let parser = Error::new(ErrorKind::InvalidRdp, anyhow::Error::new(typed));
            anyhow::Error::new(crate::parse::Outer(parser)).context("usage")
        }
        [
            ("alone", alone),
            ("context", context),
            ("parser", parser),
            ("parser under outer", parser_under_outer),
        ]
    }

    /// A failure's chosen result converts as `from_internal` converts it
    /// alone, whatever carries the typed error (CRL-T061). The causes of a
    /// revocation rebuilt below a parser error are what fails without the
    /// shared lookup; the ranking assertions are parity guards, for the
    /// lookup that reads no code a `VerificationError`-only lookup misses.
    #[test]
    fn a_usage_failure_is_ranked_by_the_typed_layer_from_internal_reports() {
        let held = four();
        let choose_usage_failure = |failures| chosen_of(failures, &held);
        let error = |code, stage| VerificationError::new(code, stage, "x");
        let unknown = || {
            asking(
                error(ErrorCode::RevocationUnknown, Stage::Revocation),
                Gap::WithoutCrl,
                &[&held[0]],
            )
        };
        let internal = |e: anyhow::Error| {
            VerificationError::from_internal(e, ErrorCode::InternalError, Stage::Input)
        };
        for (name, shape) in shapes() {
            // The failure the search chooses, converted, is the one it
            // converts to alone, with the other usages' gaps added.
            let alone = internal(shape(error(
                ErrorCode::CertificateRevoked,
                Stage::Revocation,
            )));
            assert_eq!(alone.code, ErrorCode::CertificateRevoked, "{name}");
            let chosen = choose_usage_failure(vec![
                shape(error(ErrorCode::InvalidEku, Stage::CertificateChain)),
                shape(error(ErrorCode::CertificateRevoked, Stage::Revocation)),
                anyhow::Error::from(unknown()),
            ])
            .unwrap();
            let chosen = internal(chosen);
            assert_eq!(
                (chosen.code, chosen.stage, &chosen.causes),
                (alone.code, alone.stage, &alone.causes),
                "{name}"
            );
            assert_eq!(
                chosen.details["certificates_without_crl"],
                serde_json::json!([crate::domain::NamedCertificate::of(&held[0])]),
                "{name}"
            );
            // The ranking reads the layer's code and what it carries.
            assert!(
                signer_alone(&shape(error(
                    ErrorCode::InvalidKeyUsage,
                    Stage::Certificate
                ))),
                "{name}"
            );
            assert!(
                !signer_alone(&shape(error(
                    ErrorCode::InvalidKeyUsage,
                    Stage::CertificateChain
                ))),
                "{name}"
            );
            assert_eq!(completable_by_crl(&shape(unknown())), 2, "{name}");
            let chosen = choose_usage_failure(vec![
                shape(error(ErrorCode::InvalidEku, Stage::CertificateChain)),
                shape(unknown()),
            ])
            .unwrap();
            assert_eq!(
                internal(chosen).code,
                ErrorCode::RevocationUnknown,
                "{name}"
            );
        }
    }

    /// A parser error that is an entry and carries no typed layer of its own
    /// decides by its kind, as `from_internal` reports it. The search reads
    /// that code too: it names no gap, is no revocation and no signer failure.
    /// A parity guard: a `VerificationError`-only lookup finds nothing here and
    /// ranks the same, as no ranking reads a parser kind's code.
    #[test]
    fn a_parser_error_with_no_typed_layer_is_ranked_by_its_kind() {
        use crate::parse::{Error, ErrorKind};
        let failure = |kind| anyhow::Error::new(Error::new(kind, anyhow::anyhow!("leaf")));
        let held = four();
        let choose_usage_failure = |failures| chosen_of(failures, &held);
        for (kind, code) in [
            (ErrorKind::MalformedCms, ErrorCode::MalformedCms),
            (ErrorKind::InvalidPe, ErrorCode::InvalidPe),
            (ErrorKind::InvalidRdp, ErrorCode::InvalidRdp),
        ] {
            let reported = VerificationError::typed_layer(&failure(kind)).unwrap();
            assert_eq!(reported.code, code);
            let internal = VerificationError::from_internal(
                failure(kind),
                ErrorCode::InternalError,
                Stage::Input,
            );
            assert_eq!(
                (reported.code, reported.stage),
                (internal.code, internal.stage)
            );
            assert_eq!(reported.causes, internal.causes);
            assert!(!signer_alone(&failure(kind)));
            assert_eq!(completable_by_crl(&failure(kind)), 0);
            let unknown =
                VerificationError::new(ErrorCode::RevocationUnknown, Stage::Revocation, "y");
            let unknown = asking(unknown, Gap::WithoutCrl, &[&held[0]]);
            let chosen =
                choose_usage_failure(vec![failure(kind), anyhow::Error::from(unknown)]).unwrap();
            let chosen =
                VerificationError::from_internal(chosen, ErrorCode::InternalError, Stage::Input);
            assert_eq!(chosen.code, ErrorCode::RevocationUnknown);
            let alone = choose_usage_failure(vec![failure(kind)]).unwrap();
            assert_eq!(
                VerificationError::from_internal(alone, ErrorCode::InternalError, Stage::Input)
                    .code,
                code
            );
        }
        // A chain with no typed layer has none to find.
        assert!(VerificationError::typed_layer(&anyhow::anyhow!("text").context("c")).is_none());
    }

    /// The usage search finds a failure's typed error only through
    /// `VerificationError::typed_layer`, the lookup `from_internal` uses
    /// (CRL-T061). Any downcast of a chain entry in the code ahead of the
    /// tests, however it is spelled or split over lines, is another lookup;
    /// `downcast_mut` is not one, it edits the error the lookup chose.
    #[test]
    fn the_usage_search_finds_a_typed_error_only_through_typed_layer() {
        let source = include_str!("rdp.rs");
        let production = &source[..source.find("#[cfg(test)]\nmod tests {").unwrap()];
        let squeezed: String = production
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .flat_map(|line| line.split_whitespace())
            .collect();
        for lookup in ["downcast_ref", "downcast::<", "downcast(", "is::<"] {
            assert!(
                !squeezed.contains(lookup),
                "engine/src/rdp.rs finds a typed error with `{lookup}` ahead of its tests, \
                 not through VerificationError::typed_layer"
            );
        }
        assert!(squeezed.contains("VerificationError::typed_layer"));
    }

    #[test]
    fn a_revocation_that_is_another_errors_source_keeps_the_outer_causes() {
        #[derive(Debug)]
        struct Outer(VerificationError);
        impl std::fmt::Display for Outer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("outer failure")
            }
        }
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        let revoked = VerificationError::new(ErrorCode::CertificateRevoked, Stage::Revocation, "x");
        let held = four();
        let choose_usage_failure = |failures| chosen_of(failures, &held);
        let unknown = VerificationError::new(ErrorCode::RevocationUnknown, Stage::Revocation, "y");
        let unknown = asking(unknown, Gap::WithoutCrl, &[&held[0]]);
        let chosen = choose_usage_failure(vec![
            anyhow::Error::new(Outer(revoked)).context("usage"),
            anyhow::Error::from(unknown),
        ])
        .unwrap();
        // As `at` reports it: the rebuilt revocation already carries the
        // messages above it and then its own (`typed_layer`), which
        // `from_internal` keeps.
        let error = VerificationError::from_internal(
            chosen,
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
        );
        assert_eq!(error.code, ErrorCode::CertificateRevoked);
        assert!(error.details.contains_key("certificates_without_crl"));
        assert_eq!(error.causes, vec!["usage", "outer failure", "x"]);
        // As the public `verify_rdp` boundary converts `at`'s result again:
        // the outer messages survive it (CLI-T004).
        let error = VerificationError::from_internal(
            anyhow::Error::new(error),
            ErrorCode::InvalidCertificate,
            Stage::Certificate,
        );
        assert_eq!(error.code, ErrorCode::CertificateRevoked);
        assert_eq!(error.causes, vec!["usage", "outer failure", "x"]);
        // A revocation an earlier conversion gave causes keeps them behind
        // the outer messages through the rebuild and both conversions.
        let mut converted =
            VerificationError::new(ErrorCode::CertificateRevoked, Stage::Revocation, "x");
        converted.causes = vec!["inner".into(), "x".into()];
        let chosen = choose_usage_failure(vec![
            anyhow::Error::new(Outer(converted)).context("usage"),
            anyhow::Error::from(VerificationError::new(
                ErrorCode::RevocationUnknown,
                Stage::Revocation,
                "y",
            )),
        ])
        .unwrap();
        let once = VerificationError::from_internal(
            chosen,
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
        );
        let error = VerificationError::from_internal(
            anyhow::Error::new(once),
            ErrorCode::InvalidCertificate,
            Stage::Certificate,
        );
        assert_eq!(error.causes, vec!["usage", "outer failure", "inner", "x"]);
    }
    #[test]
    fn only_a_named_missing_crl_ranks_a_usage_failure_as_completable() {
        let [named, ..] = &four();
        let error = |code| VerificationError::new(code, Stage::Revocation, "x");
        let rank = |e: VerificationError| completable_by_crl(&anyhow::Error::from(e));
        let missing = |code| asking(error(code), Gap::WithoutCrl, &[named]);
        // Unknown, expired or replaceable, naming certificates a source
        // could cover.
        assert_eq!(rank(missing(ErrorCode::RevocationUnknown)), 2);
        let expired = asking(error(ErrorCode::CrlExpired), Gap::Expired, &[named]);
        assert_eq!(rank(expired), 2);
        let early = asking(error(ErrorCode::CrlNotYetValid), Gap::Replaceable, &[named]);
        assert_eq!(rank(early), 2);
        // A revocation is chosen before any ranking: it ranks nothing.
        assert_eq!(rank(missing(ErrorCode::CertificateRevoked)), 0);
        // An empty list names nothing to ask: no path passes the path checks.
        let empty = asking(error(ErrorCode::RevocationUnknown), Gap::WithoutCrl, &[]);
        assert_eq!(empty.details[Gap::WithoutCrl.key()], serde_json::json!([]));
        assert_eq!(rank(empty), 0);
        assert_eq!(rank(error(ErrorCode::RevocationUnknown)), 0);
        assert_eq!(rank(error(ErrorCode::CertificateRevoked)), 0);
        // Found through added context too.
        let wrapped = anyhow::Error::from(missing(ErrorCode::RevocationUnknown)).context("usage");
        assert_eq!(completable_by_crl(&wrapped), 2);
    }
    /// LIMIT-T055: what an error asks about, and that its signer signs for
    /// its lifetime, go with it through a clone and each conversion, and are
    /// in no JSON: an error read back asks about nothing.
    #[test]
    fn what_a_failure_asks_about_is_kept_by_a_conversion_and_not_written() {
        let asked = |error: &VerificationError| -> Vec<(Gap, Vec<String>)> {
            let lists = error.asked();
            lists
                .map(|(gap, list)| (gap, list.iter().map(|c| c.sha256().to_string()).collect()))
                .collect()
        };
        let held = four();
        let [a, b, e, u] = &held;
        let mut error =
            VerificationError::new(ErrorCode::CertificateRevoked, Stage::Revocation, "x");
        let written = serde_json::to_value(&error).unwrap();
        error.ask_about([a, e, u].map(|c| vec![c.clone(), b.clone()]));
        let error = error.of_a_lifetime_signer();
        let sha = |c: &DecodedCertificate| CertificateReport::parse(c).sha256;
        let expected = [
            (Gap::WithoutCrl, vec![sha(a), sha(b)]),
            (Gap::Expired, vec![sha(e), sha(b)]),
            (Gap::Replaceable, vec![sha(u), sha(b)]),
        ];
        assert_eq!(asked(&error), expected);
        assert!(error.is_of_a_lifetime_signer());
        assert_eq!(asked(&error.clone()), expected);
        for (name, shape) in shapes() {
            let kept = VerificationError::from_internal(
                shape(error.clone()),
                ErrorCode::InternalError,
                Stage::Input,
            );
            assert_eq!(asked(&kept), expected, "{name}");
            assert!(kept.is_of_a_lifetime_signer(), "{name}");
        }
        // The members an error has always had, and the two details.
        let mut json = serde_json::to_value(&error).unwrap();
        let details = json["details"].take();
        assert_eq!(details.as_object().unwrap().len(), Gap::ALL.len() + 1);
        json["details"] = serde_json::json!({});
        assert_eq!(json, written);
        json["details"] = details;
        let back: VerificationError = serde_json::from_value(json.clone()).unwrap();
        assert!(!back.asks() && !back.is_of_a_lifetime_signer());
        assert_eq!(serde_json::to_value(back).unwrap(), json);
    }
    /// The same of the error a retrieval its source aborted returns in place
    /// of the unknown status.
    #[cfg(feature = "retrieval")]
    #[test]
    fn what_a_failure_asks_about_is_kept_when_retrieval_is_aborted() {
        use crate::retrieval::*;
        struct Stops;
        impl CrlSource for Stops {
            fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
                Err(CrlSourceError::new(CrlSourceErrorKind::Abort, "stopped"))
            }
        }
        let mut store = crate::TrustStore::default();
        store.add_roots(&fixture("root.der")).unwrap();
        let options = VerifyOptions::trusted(&store, 1_800_000_000);
        let error = verify_with_crl_source(&fixture("good.rdp"), None, &options, &mut Stops)
            .unwrap_err()
            .into_error();
        assert_eq!(error.code, ErrorCode::CrlFetchAborted, "{error:?}");
        let listed = error.details[Gap::WithoutCrl.key()].as_array().unwrap();
        assert!(!listed.is_empty());
        let (gap, asked) = error.asked().next().unwrap();
        assert_eq!(gap, Gap::WithoutCrl);
        let asked: Vec<_> = asked.iter().map(|c| c.sha256()).collect();
        assert_eq!(
            asked,
            listed.iter().map(|r| &r["sha256"]).collect::<Vec<_>>()
        );
    }
    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(
            Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
                .join("tests/fixtures")
                .join(name),
        )
        .unwrap()
    }
    fn disabled_revocation(store: &crate::TrustStore) -> VerifyOptions<'_> {
        VerifyOptions::trusted_with_revocation(
            store,
            1800000000,
            crate::verify::RevocationPolicy::Disabled,
        )
    }
    fn json(error: anyhow::Error) -> serde_json::Value {
        serde_json::to_value(VerificationError::from_internal(
            error,
            ErrorCode::InternalError,
            Stage::Cms,
        ))
        .unwrap()
    }
    /// Leave exactly one path search in a fresh budget.
    fn one_search_left() -> Budget<'static> {
        let budget = Budget::default();
        budget
            .path_searches
            .charge(budget.path_searches.limit() - 1)
            .unwrap();
        budget
    }
    fn signers_certificates(name: &str) -> Vec<DecodedCertificate> {
        let rdp = Rdp::parse(&fixture(name)).unwrap();
        DetachedData::parse(&rdp.signature).unwrap().certs
    }
    /// The signers of a file share its certificates, whose names are prepared
    /// for the first signer alone (LIMIT-T048); each is charged alike: the
    /// others' subjects, its issuer, and the issuer of each on its chain.
    #[test]
    fn the_names_that_may_steer_a_path_are_prepared_once_for_every_signer() {
        use crate::trust::path_forge::{self as forge, Cert};
        let mut signer = Cert::leaf("signer", 1, "issuer", 2);
        signer.extensions = None;
        let chain = [
            signer,
            Cert::ca("issuer", 2, "a longer name", 3),
            Cert::ca("A longer  name", 3, "the root", 4),
            Cert::ca("of no path", 5, "another root of none", 6),
        ];
        let certificates: Vec<_> = chain
            .iter()
            .map(|cert| DecodedCertificate::decode(&cert.der()).unwrap())
            .collect();
        let of = |name: &str| forge::name(name).len();
        let subjects = of("issuer") + of("A longer  name") + of("of no path");
        let issuers = of("issuer") + of("a longer name") + of("the root");
        let prepared = crate::trust::names_prepared;
        prepared();
        for signer in 0..3 {
            let budget = Budget::default();
            assert!(!usage_steers_the_path(&certificates[0], &certificates, &budget).unwrap());
            assert_eq!(prepared() > 0, signer == 0, "{signer}");
            assert_eq!(budget.decoded_bytes.used(), subjects + issuers);
        }
        // One whose names do not encode, the signer or another, counts as
        // steering.
        for nameless in [0, 1] {
            let certificates: Vec<_> = chain
                .iter()
                .map(|cert| DecodedCertificate::decode(&cert.der()).unwrap())
                .collect();
            certificates[nameless].scope().without_names();
            let steers = usage_steers_the_path(&certificates[0], &certificates, &Budget::default());
            assert!(steers.unwrap(), "{nameless}");
        }
    }

    /// LIMIT-T007: in `good-rdp-multiple-ekus.rdp` only the signer carries an
    /// extKeyUsage, so codeSigning and serverAuth build the same paths and
    /// the first usage's failure is final: one search is made, not one
    /// per usage, and the result is the one a second search would rank.
    #[test]
    fn rdp_stops_after_a_path_failure_no_other_eku_can_change() {
        let bytes = fixture("good-rdp-multiple-ekus.rdp");
        let certificates = signers_certificates("good-rdp-multiple-ekus.rdp");
        assert!(
            !usage_steers_the_path(&certificates[0], &certificates, &Budget::default()).unwrap()
        );
        // A configured root that issued nothing here: the path fails
        // `untrusted_root` whatever the usage.
        let mut store = crate::TrustStore::default();
        store.add_roots(&fixture("unrelated-root.der")).unwrap();
        let options = disabled_revocation(&store);
        let budget = Budget::default();
        let error = json(verify_budget(&bytes, &options, &budget).unwrap_err());
        assert_eq!(error["code"], "untrusted_root");
        assert_eq!(error["details"]["required_eku"], "1.3.6.1.5.5.7.3.3");
        assert_eq!(budget.path_searches.used(), 1);
        // One search is enough, and the result is the same.
        let limited = json(verify_budget(&bytes, &options, &one_search_left()).unwrap_err());
        assert_eq!(limited, error);
    }
    /// What `usage_steers_the_path` rests on, on the fixtures that exercise
    /// it: while only the signer carries an extKeyUsage, `TrustStore::verify`
    /// gives every usage the same result apart from the `required_eku` it
    /// names, failing or verifying. A change to rssig's path builder, or a
    /// path check that reads the usage, that breaks this fails here.
    #[test]
    fn without_a_steering_certificate_every_usage_has_the_same_result() {
        use x509_cert::ext::pkix::ExtendedKeyUsage;
        let certificates = signers_certificates("good-rdp-multiple-ekus.rdp");
        let original = &certificates[0];
        assert_eq!(
            original.tbs_certificate.subject.to_string(),
            "CN=rssig test publisher"
        );
        // The signer rewritten to list all three usages: its own signature no
        // longer verifies, but every usage meets that the same way.
        let mut every: x509_cert::Certificate = (**original).clone();
        let extension = every
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|e| e.extn_id == <ExtendedKeyUsage as ::der::oid::AssociatedOid>::OID)
            .unwrap();
        extension.extn_value = ::der::asn1::OctetString::new(
            ExtendedKeyUsage(
                USAGES
                    .iter()
                    .map(|eku| ::der::asn1::ObjectIdentifier::from_bytes(eku).unwrap())
                    .collect(),
            )
            .to_der()
            .unwrap(),
        )
        .unwrap();
        let without_usage = |mut value: serde_json::Value| {
            if let Some(object) = value.as_object_mut() {
                object.remove("required_eku");
                if let Some(details) = object.get_mut("details").and_then(|d| d.as_object_mut()) {
                    details.remove("required_eku");
                }
            }
            value
        };
        // Everything an accepted path gives, the usage it was judged for
        // under `required_eku`.
        let path_json = |path: &crate::result::CertificatePath| {
            let chain: Vec<_> = path.certificates().iter().map(|c| c.report()).collect();
            serde_json::json!({
                "validation_time": path.validation_time(),
                "time_from": path.time_from(),
                "lifetime_signing": path.lifetime_signing(),
                "required_eku": path.required_eku(),
                "chain": chain,
                "revocation": {
                    "status": path.revocation().status,
                    "method": path.revocation().method,
                    "decided_without_next_update":
                        alloc::format!("{:?}", path.decided_without_next_update),
                    "revoked_after_signing": alloc::format!("{:?}", path.revoked_after_signing),
                },
            })
        };
        let every = DecodedCertificate::from_certificate(every);
        for (leaf, usages) in [(original, &USAGES[..2]), (&every, USAGES)] {
            assert!(!usage_steers_the_path(leaf, &certificates, &Budget::default()).unwrap());
            for (root, crls, revocation, outcome) in [
                ("unrelated-root.der", &[][..], false, "untrusted_root"),
                ("root.der", &[][..], false, "verified"),
                ("root.der", &["good.crl"][..], true, "verified"),
                ("root.der", &[][..], true, "revocation_unknown"),
                (
                    "root.der",
                    &["crl-root-expired-revoked.crl"][..],
                    true,
                    "crl_expired",
                ),
            ] {
                let mut store = crate::TrustStore::default();
                store.add_roots(&fixture(root)).unwrap();
                for crl in crls {
                    store.add_crl(&fixture(crl)).unwrap();
                }
                let results: Vec<_> = usages
                    .iter()
                    .map(|eku| {
                        let result = store.verify(
                            crate::trust::ChainRequest {
                                leaf,
                                certificates: &certificates,
                                eku,
                                signing_time: None,
                                now: 1_800_000_000,
                                revocation,
                                critical_tsa_eku: false,
                                absent_eku: crate::trust::AbsentEku::Rejected,
                            },
                            &Budget::default(),
                        );
                        without_usage(match result {
                            Ok(trusted) => path_json(&trusted.path),
                            Err(error) => json(error),
                        })
                    })
                    .collect();
                if leaf == original {
                    let code = results[0]["code"].as_str().unwrap_or("verified");
                    assert_eq!(code, outcome, "{root} {crls:?}");
                }
                for other in &results[1..] {
                    assert_eq!(&results[0], other, "{root} {crls:?}");
                }
            }
        }
    }
    /// PATH-013: a configured root that does not decode fails one usage's
    /// search, and the next usage is still tried where a certificate could
    /// steer it: here a copy of the root that carries an extKeyUsage.
    #[test]
    fn a_root_that_does_not_decode_leaves_the_next_usage_to_be_tried() {
        use x509_cert::ext::pkix::ExtendedKeyUsage;
        let mut certificates = signers_certificates("good-rdp-multiple-ekus.rdp");
        let leaf = certificates[0].clone();
        let mut store = crate::TrustStore::default();
        store
            .add_roots(&fixture("crl-root-malformed-ski.der"))
            .unwrap();
        let options = disabled_revocation(&store);
        let mut steering: x509_cert::Certificate =
            ::der::Decode::from_der(&fixture("root.der")).unwrap();
        let usages = USAGES[..2]
            .iter()
            .map(|eku| ::der::asn1::ObjectIdentifier::from_bytes(eku).unwrap());
        let usages = ExtendedKeyUsage(usages.collect()).to_der().unwrap();
        let extensions = steering.tbs_certificate.extensions.as_mut().unwrap();
        extensions.push(x509_cert::ext::Extension {
            extn_id: <ExtendedKeyUsage as ::der::oid::AssociatedOid>::OID,
            critical: false,
            extn_value: ::der::asn1::OctetString::new(usages).unwrap(),
        });
        let steering = DecodedCertificate::from_certificate(steering);
        for searches in [1, 2] {
            let budget = Budget::default();
            let error = verify_trust(&store, &leaf, &certificates, None, &options, &budget);
            let error = json(error.unwrap_err());
            assert_eq!(error["details"]["reason"], "malformed_extension");
            assert_eq!(error["details"]["required_eku"], "1.3.6.1.5.5.7.3.3");
            assert_eq!(budget.path_searches.used(), searches);
            certificates.push(steering.clone());
        }
    }

    /// PATH-037: the builder finds an issuer as OpenSSL compares names, so a
    /// CA whose subject is the signer's issuer spelled otherwise (here in
    /// another case) can be on the path and steers it; one of another name
    /// does not. The signer's signature is not checked here.
    #[test]
    fn a_certificate_whose_subject_matches_by_openssls_comparison_steers_the_path() {
        use core::str::FromStr;
        let retry = signers_certificates("good-rdp-eku-retry-ca.rdp");
        let publisher = |c: &DecodedCertificate| {
            c.tbs_certificate.subject.to_string() == "CN=rssig test RDP publisher"
        };
        for (issuer, steers) in [
            ("CN=RSSIG Test RDP Server CA", true),
            ("CN=rssig test RDP server CB", false),
        ] {
            let mut certificate: x509_cert::Certificate =
                (**retry.iter().find(|c| publisher(c)).unwrap()).clone();
            certificate.tbs_certificate.issuer = x509_cert::name::Name::from_str(issuer).unwrap();
            let leaf = DecodedCertificate::from_certificate(certificate);
            let certificates: Vec<_> = retry
                .iter()
                .map(|c| {
                    if publisher(c) {
                        leaf.clone()
                    } else {
                        c.clone()
                    }
                })
                .collect();
            assert_eq!(
                usage_steers_the_path(&leaf, &certificates, &Budget::default()).unwrap(),
                steers,
                "{issuer}"
            );
        }
    }

    /// Which embedded certificates can steer: a CA on the signer's path
    /// that carries an extKeyUsage does; a timestamp authority's certificate
    /// beside the signer's, which issues nothing on it, does not.
    #[test]
    fn only_a_certificate_that_can_be_on_the_path_steers_it() {
        let retry = signers_certificates("good-rdp-eku-retry-ca.rdp");
        let leaf = retry
            .iter()
            .find(|c| c.tbs_certificate.subject.to_string() == "CN=rssig test RDP publisher")
            .unwrap();
        assert!(usage_steers_the_path(leaf, &retry, &Budget::default()).unwrap());
        let without_ca: Vec<_> = retry
            .iter()
            .filter(|c| c.tbs_certificate.subject.to_string() != "CN=rssig test RDP server CA")
            .cloned()
            .collect();
        assert!(!usage_steers_the_path(leaf, &without_ca, &Budget::default()).unwrap());
        let timestamped = signers_certificates("time-rdp-expired-timestamped.rdp");
        let tsa = timestamped
            .iter()
            .find(|c| c.tbs_certificate.subject.to_string() == "CN=rssig test TSA")
            .unwrap();
        assert!(
            tsa.tbs_certificate
                .get::<x509_cert::ext::pkix::ExtendedKeyUsage>()
                .unwrap()
                .is_some()
        );
        let signer = timestamped
            .iter()
            .find(|c| c.tbs_certificate.subject.to_string() == "CN=SEC-09 rdp-expired-timestamped")
            .unwrap();
        assert!(!usage_steers_the_path(signer, &timestamped, &Budget::default()).unwrap());
        // The argument is rssig's path builder's: the usage is read in one
        // place, and rssig's own path checks read none.
        // It reads the builder's files, so it needs `std`; every build with
        // `std` runs it.
        #[cfg(feature = "std")]
        crate::trust::usage_is_read_once();
        crate::trust::path_checks_hold_no_usage();
        // The builder keeps no extension of a configured anchor but its name
        // constraints, so a root's extKeyUsage cannot steer.
        crate::trust::anchors_hold_no_usage(&fixture("root.der"));
    }
    /// Only the signer's own KeyUsage and lifetime failures count as the
    /// signer alone; an intermediate's KeyUsage, or a validity failure that is
    /// not lifetime signing's, does not.
    #[test]
    fn only_the_signers_own_failures_are_the_signer_alone() {
        let error = |code, stage| VerificationError::new(code, stage, "x");
        let alone = |e: VerificationError| signer_alone(&anyhow::Error::from(e).context("usage"));
        assert!(alone(error(ErrorCode::InvalidKeyUsage, Stage::Certificate)));
        assert!(!alone(error(
            ErrorCode::InvalidKeyUsage,
            Stage::CertificateChain
        )));
        assert!(alone(
            error(ErrorCode::CertificateNotYetValid, Stage::CertificateChain)
                .of_a_lifetime_signer()
        ));
        assert!(!alone(error(
            ErrorCode::CertificateNotYetValid,
            Stage::CertificateChain
        )));
        // What it carries besides does not make it one.
        let unsaid = error(ErrorCode::CertificateNotYetValid, Stage::CertificateChain);
        assert!(!alone(asking(unsaid, Gap::WithoutCrl, &[&four()[0]])));
        assert!(!alone(error(
            ErrorCode::UntrustedRoot,
            Stage::CertificateChain
        )));
    }
    /// LIMIT-T007: a failure of the signer alone, found before any path is
    /// built, is the same for every usage, so it ends the search even where
    /// a CA's extKeyUsage steers the path: a KeyUsage without
    /// digitalSignature, and a lifetime signer issued after its signing time.
    #[test]
    fn rdp_stops_after_a_signer_failure_no_other_eku_can_change() {
        use x509_cert::ext::pkix::ExtendedKeyUsage;
        let embedded = signers_certificates("good-rdp-eku-retry-ca.rdp");
        let publisher = |c: &DecodedCertificate| {
            c.tbs_certificate.subject.to_string() == "CN=rssig test RDP publisher"
        };
        let original = embedded.iter().find(|c| publisher(c)).unwrap();
        let with = |oid: &str, value: Vec<u8>| {
            let mut leaf: x509_cert::Certificate = (**original).clone();
            let extensions = leaf.tbs_certificate.extensions.as_mut().unwrap();
            let extension = extensions
                .iter_mut()
                .find(|e| e.extn_id.to_string() == oid)
                .unwrap();
            extension.extn_value = ::der::asn1::OctetString::new(value).unwrap();
            DecodedCertificate::from_certificate(leaf)
        };
        let oid = |s: &str| s.parse::<::der::asn1::ObjectIdentifier>().unwrap();
        let lifetime = ExtendedKeyUsage(vec![
            oid("1.3.6.1.5.5.7.3.3"),
            oid("1.3.6.1.5.5.7.3.1"),
            oid("1.3.6.1.4.1.311.10.3.13"),
        ])
        .to_der()
        .unwrap();
        let not_before = original
            .tbs_certificate
            .validity
            .not_before
            .to_unix_duration()
            .as_secs();
        let mut store = crate::TrustStore::default();
        store.add_roots(&fixture("root.der")).unwrap();
        let options = disabled_revocation(&store);
        for (leaf, signed_at, code) in [
            // keyEncipherment only.
            (
                with("2.5.29.15", vec![3, 2, 5, 0x20]),
                None,
                "invalid_key_usage",
            ),
            (
                with("2.5.29.37", lifetime),
                Some(not_before - 1),
                "certificate_not_yet_valid",
            ),
        ] {
            // The rewritten signer replaces the original, so only the CA's
            // extKeyUsage (serverAuth alone) steers the path.
            let certificates: Vec<_> = embedded
                .iter()
                .map(|c| {
                    if publisher(c) {
                        leaf.clone()
                    } else {
                        c.clone()
                    }
                })
                .collect();
            assert!(usage_steers_the_path(&leaf, &certificates, &Budget::default()).unwrap());
            let signing_time = signed_at.map(|seconds| crate::trust::SigningTime {
                seconds,
                fraction: None,
            });
            let run = |budget: &Budget| {
                verify_trust(&store, &leaf, &certificates, signing_time, &options, budget)
                    .unwrap_err()
            };
            let budget = Budget::default();
            let error = json(run(&budget));
            assert_eq!(error["code"], code);
            assert_eq!(budget.path_searches.used(), 1);
            assert_eq!(json(run(&one_search_left())), error);
        }
    }
    /// `good-rdp-eku-retry-ca.rdp`'s CA admits serverAuth only, so the
    /// codeSigning path fails and serverAuth is searched again; budget
    /// exhaustion on that retry propagates with its typed details.
    #[test]
    fn rdp_eku_retry_propagates_later_budget_exhaustion() {
        let bytes = fixture("good-rdp-eku-retry-ca.rdp");
        let certificates = signers_certificates("good-rdp-eku-retry-ca.rdp");
        let leaf = certificates
            .iter()
            .find(|c| c.tbs_certificate.subject.to_string() == "CN=rssig test RDP publisher")
            .unwrap();
        assert!(usage_steers_the_path(leaf, &certificates, &Budget::default()).unwrap());
        let mut store = crate::TrustStore::default();
        store.add_roots(&fixture("root.der")).unwrap();
        let options = disabled_revocation(&store);
        let budget = Budget::default();
        let report = verify_budget(&bytes, &options, &budget).unwrap();
        let path = report.signatures[0].result().unwrap().path().unwrap();
        assert_eq!(path.required_eku().oid, "1.3.6.1.5.5.7.3.1");
        assert_eq!(budget.path_searches.used(), 2);

        // The first accepted EKU fails on its path; the second must
        // propagate budget exhaustion.
        let error = verify_budget(&bytes, &options, &one_search_left()).unwrap_err();
        let error = VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms);
        assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(error.stage, Stage::Cms);
        let json = serde_json::to_value(error).unwrap();
        assert_eq!(json["code"], "resource_limit_exceeded");
        assert_eq!(
            json["details"],
            serde_json::json!({
                "resource": "path_searches", "limit": 64, "used": 64, "requested": 1,
            })
        );
    }

    #[test]
    fn signed_and_unsigned_mutations_have_distinct_cryptographic_effects() {
        for (good, bad, unsigned) in [
            (
                "good.rdp",
                "bad-rdp-setting.rdp",
                "good-rdp-unsigned-change.rdp",
            ),
            (
                "rdp-independent-nfedera.rdp",
                "bad-rdp-independent-setting.rdp",
                "good-rdp-independent-unsigned-change.rdp",
            ),
        ] {
            let good = Rdp::parse(&fixture(good)).unwrap();
            let bad = Rdp::parse(&fixture(bad)).unwrap();
            let unsigned = Rdp::parse(&fixture(unsigned)).unwrap();
            assert_eq!(good.signature, bad.signature);
            assert_eq!(good.signature, unsigned.signature);
            assert_ne!(good.canonical, bad.canonical);
            assert_eq!(good.canonical, unsigned.canonical);
            let sd = DetachedData::parse(&bad.signature).unwrap();
            sd.verify(sd.signers[0], &cms::Content::new(&good.canonical), false)
                .unwrap();
            assert!(
                sd.verify(sd.signers[0], &cms::Content::new(&bad.canonical), false)
                    .is_err()
            );
            assert!(!good.coverage.full_file_signed);
            assert_eq!(unsigned.coverage.unsigned_settings[0].value, "2048");
        }
        let good = Rdp::parse(&fixture("good-rdp-attributes.rdp")).unwrap();
        let bad = Rdp::parse(&fixture("bad-rdp-attributes-setting.rdp")).unwrap();
        assert_eq!(good.signature, bad.signature);
        let sd = DetachedData::parse(&bad.signature).unwrap();
        sd.verify(sd.signers[0], &cms::Content::new(&good.canonical), false)
            .unwrap();
        let error = sd
            .verify(sd.signers[0], &cms::Content::new(&bad.canonical), false)
            .err()
            .unwrap();
        assert_eq!(
            error.downcast_ref::<VerificationError>().unwrap().code,
            ErrorCode::ContentDigestMismatch
        );
    }
    /// PATH-014's RDP case rests on the signer of `bad-rdp-repeated-eku.rdp`
    /// being that of `good-rdp-multiple-ekus.rdp` with one copy of its
    /// extKeyUsage appended, and every other certificate unchanged.
    #[test]
    fn the_repeated_eku_rdp_signer_differs_only_by_the_appended_copy() {
        let certs = |name: &str| {
            let rdp = Rdp::parse(&fixture(name)).unwrap();
            DetachedData::parse(&rdp.signature).unwrap().certs
        };
        let (good, bad) = (
            certs("good-rdp-multiple-ekus.rdp"),
            certs("bad-rdp-repeated-eku.rdp"),
        );
        assert_eq!(bad.len(), good.len());
        let mut changed = Vec::new();
        for (good, bad) in good.iter().zip(&bad).filter(|(good, bad)| good != bad) {
            let mut bad = bad.tbs_certificate.clone();
            let extensions = bad.extensions.as_mut().unwrap();
            let copy = extensions.pop().unwrap();
            assert_eq!(copy.extn_id.to_string(), "2.5.29.37");
            assert!(extensions.contains(&copy));
            assert_eq!(bad, good.tbs_certificate);
            changed.push(good.tbs_certificate.subject.to_string());
        }
        assert_eq!(changed, ["CN=rssig test publisher"]);
    }
    #[test]
    fn direct_signatures_do_not_relax_authenticode_or_countersignature_policy() {
        let pe_bytes = fixture("bad-rdp-pe-no-attributes.exe");
        let pe = crate::pe::Pe::parse(&pe_bytes).unwrap();
        let cms = pe.certificate().unwrap();
        let sd = cms::SignedData::parse(cms).unwrap();
        let (hash, expected) = sd.image_digest().unwrap();
        assert_eq!(pe.digest(hash).unwrap(), expected);
        let si = sd.signers[0].children().unwrap();
        assert_eq!(si.len(), 5);
        let signer = sd
            .certs
            .iter()
            .find(|cert| {
                cert.tbs_certificate.serial_number.to_der().unwrap()
                    == si[1].children().unwrap()[1].full
            })
            .unwrap();
        crate::crypto::verify_spki(
            &signer
                .tbs_certificate
                .subject_public_key_info
                .to_der()
                .unwrap(),
            hash,
            si[3].children().unwrap()[0].body,
            sd.content.body,
            si[4].body,
        )
        .unwrap();
        assert!(sd.verify(sd.signers[0], false).is_err());
        let rdp = Rdp::parse(&fixture("good.rdp")).unwrap();
        assert!(cms::SignedData::parse(&rdp.signature).is_err());
        let detached = DetachedData::parse(&rdp.signature).unwrap();
        assert!(
            cms::verify_countersigner(
                &detached.certs,
                detached.signers[0],
                &rdp.canonical,
                false,
                false,
            )
            .is_err()
        );
    }
    #[test]
    fn truncation_and_parser_budgets_fail_closed() {
        for (name, newline_bytes) in [
            ("good.rdp", 2),
            ("good-rdp-utf16le.rdp", 4),
            ("good-rdp-utf16be.rdp", 4),
        ] {
            let bytes = fixture(name);
            for end in 0..bytes.len() {
                if end == bytes.len() - newline_bytes {
                    assert!(Rdp::parse(&bytes[..end]).is_ok());
                } else {
                    assert!(
                        Rdp::parse(&bytes[..end]).is_err(),
                        "accepted {name} prefix {end}"
                    );
                }
            }
        }
        assert!(
            Rdp::parse(&vec![b'a'; MAX_FILE + 1])
                .err()
                .unwrap()
                .to_string()
                .contains("limit")
        );
        let many: String = (0..MAX_SETTINGS + 1)
            .map(|i| format!("setting{i}:s:x\n"))
            .collect();
        assert!(
            Rdp::parse(many.as_bytes())
                .err()
                .unwrap()
                .to_string()
                .contains("too many")
        );
        let good = String::from_utf8(fixture("good.rdp")).unwrap();
        for prefix in [
            "x:b:0\n",
            "x:b:zz\n",
            "x:z:a\n",
            "x:i:2147483648\n",
            "x:s:a\0b\n",
            "x:s:\u{7}\n",
        ] {
            assert!(Rdp::parse(format!("{prefix}{good}").as_bytes()).is_err());
        }
        let mut utf16 = fixture("good-rdp-utf16le.rdp");
        utf16[2..4].copy_from_slice(&0xd800u16.to_le_bytes());
        assert!(Rdp::parse(&utf16).is_err());
        let text = "full address:s:example.invalid\r\n";
        let no_bom: Vec<_> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(Rdp::parse(&no_bom).is_err());
        let with_binary = format!("password 51:b:0011aaff\r\n{good}");
        let parsed = Rdp::parse(with_binary.as_bytes()).unwrap();
        assert!(matches!(
            parsed.coverage.unsigned_settings[0].value_type,
            RdpValueType::Binary
        ));
        assert!(has_extension(Path::new("connection.RDP")));
        assert!(!has_extension(Path::new("connection")));
        assert!(!has_extension(Path::new("connection.exe")));
    }
    /// The only fixture with a revoked usage beside another usage's failure
    /// reports the revocation as that usage's own error, so its causes, as
    /// `at` reports them, are its message alone. A change that makes the
    /// revocation another error type's source adds the outer messages here,
    /// and needs an end-to-end case for that branch of `choose_usage_failure`.
    #[test]
    fn a_revoked_usage_from_a_fixture_is_not_another_errors_source() {
        let mut trust = crate::TrustStore::default();
        trust.add_roots(&fixture("root.der")).unwrap();
        trust.add_crl(&fixture("good.crl")).unwrap();
        trust
            .add_crl(&fixture("rdp-eku-retry-ca-revoked.crl"))
            .unwrap();
        let options = VerifyOptions {
            trust: Some(&trust),
            check_revocation: true,
            allow_sha1: false,
            require_critical_tsa_eku: false,
            allow_countersignature_content_type: false,
            now: 1_800_000_000,
            signatures: crate::domain::SignaturePolicy::All,
        };
        let error = verify(&fixture("good-rdp-eku-retry-ca.rdp"), &options).unwrap_err();
        let error = error.downcast_ref::<VerificationError>().unwrap();
        assert_eq!(error.code, ErrorCode::CertificateRevoked);
        assert_eq!(error.causes, vec![error.message.clone()]);
    }
    #[test]
    fn trust_selection_and_serialized_coverage_are_explicit() {
        let mut trust = crate::TrustStore::default();
        trust.add_roots(&fixture("root.der")).unwrap();
        trust.add_crl(&fixture("good.crl")).unwrap();
        let options = VerifyOptions {
            trust: Some(&trust),
            check_revocation: true,
            allow_sha1: false,
            require_critical_tsa_eku: false,
            allow_countersignature_content_type: false,
            now: 1_800_000_000,
            signatures: crate::domain::SignaturePolicy::All,
        };
        for (name, usage) in [
            ("good.rdp", "1.3.6.1.5.5.7.3.3"),
            ("good-rdp-server-auth.rdp", "1.3.6.1.5.5.7.3.1"),
            ("good-rdp-remote-auth.rdp", "1.3.6.1.4.1.311.54.1.2"),
        ] {
            let bytes = fixture(name);
            for report in [
                crate::verify(&bytes, &options).unwrap(),
                crate::verify_rdp(&bytes, &options).unwrap(),
            ] {
                let rdp = report.rdp.as_ref().unwrap();
                assert!(!rdp.full_file_signed);
                assert_eq!(
                    rdp.signscope,
                    [
                        RdpSignScope::FullAddress,
                        RdpSignScope::ServerPort,
                        RdpSignScope::RedirectClipboard
                    ]
                );
                assert_eq!(rdp.signed_settings[0].name, "full address");
                assert_eq!(rdp.unsigned_settings[0].name, "desktopwidth");
                let json = serde_json::to_value(report.answer(crate::Include::none())).unwrap();
                assert_eq!(json["rdp"]["signed_settings"][1]["value_type"], "i");
                let path = report.signatures[0].result().unwrap().path().unwrap();
                assert_eq!(path.required_eku().oid, usage);
                let roundtrip: Answer = serde_json::from_value(json.clone()).unwrap();
                assert_eq!(serde_json::to_value(roundtrip).unwrap(), json);
            }
        }
        let err = crate::verify_rdp(&fixture("unsigned.rdp"), &options).unwrap_err();
        let json = serde_json::to_value(err.error()).unwrap();
        assert_eq!(json["code"], "unsigned");
        assert_eq!(json["stage"], "rdp");
    }
}
