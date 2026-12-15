//! Verify every embedded bundle package and bind its identity and signer.
use super::{
    VerifyOptions, authenticode::verify_container_budget, budget::Budget, container::Container,
    tagged,
};
use crate::{appx::Appx, domain::*, format::Format, parse::BundlePackageType};
use alloc::{boxed::Box, vec::Vec};
use anyhow::{Context, Result};

/// The verified signatures through which a bundle and its member bind
/// (POLICY-002), or `None` when none verified. `signatures` holds only
/// signatures that verified completely under the caller's options (path,
/// revocation, timestamp and the AppX Publisher binding included), so a
/// signature that failed on either side is never among them. Under `all`
/// every signature verified, and its primary binds: an MSIX/AppX signature's
/// primary SignedData holds one SignerInfo, so each side has one; under
/// `any`, each verified signature binds.
fn binding_signers(
    signatures: &[SignatureReport],
    policy: SignaturePolicy,
) -> Option<Vec<&SignatureReport>> {
    let signers: Vec<&SignatureReport> = match policy {
        SignaturePolicy::All => signatures
            .iter()
            .filter(|signature| signature.nested_depth == 0)
            .collect(),
        SignaturePolicy::Any => signatures.iter().collect(),
    };
    // Fail closed on a side with nothing to bind, a primary under `all`
    // included: two empty lists would otherwise compare equal.
    (!signers.is_empty()).then_some(signers)
}

/// What a bundle and its member bind by (POLICY-002): the SHA-256 of the
/// signing certificate's DER as rssig re-encodes it. That is the signature's
/// `certificate_sha256` for a certificate that re-encodes to itself, and the
/// same certificate written two ways still binds, as before a report held the
/// bytes it was decoded from (PATH-031). A verification that checks the path
/// verifies each copy over its own bytes (PATH-032), so such a pair is met in
/// practice in integrity-only verification.
fn binding_digest(signature: &SignatureReport) -> Result<String> {
    let hex = signature.certificate.der_hex.as_bytes();
    let der = hex
        .chunks(2)
        .map(|pair| {
            core::str::from_utf8(pair)
                .ok()
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect::<Option<Vec<u8>>>()
        .context("malformed certificate report")?;
    let certificate =
        crate::report::DecodedCertificate::decode(&der).map_err(crate::compat_error)?;
    let reencoded =
        crate::universal_string::certificate_der(&certificate).map_err(crate::compat_error)?;
    Ok(hex_digest(&reencoded))
}

/// The binding digests of `signatures`, taken once for a bundle's, not once
/// per member.
fn binding_digests(signatures: &[&SignatureReport]) -> Result<Vec<String>> {
    signatures
        .iter()
        .map(|signature| binding_digest(signature))
        .collect()
}

/// Whether a member binds to its bundle, whose binding digests are `bundle`
/// (POLICY-002). Under `all` the member's primary must have the bundle's
/// primary's signing certificate: an MSIX/AppX signature holds one primary,
/// and comparing the two sides' primaries as lists stays fail-closed should
/// a side ever hold more. Under `any` one shared certificate binds.
fn binds(bundle: &[String], package: &[&SignatureReport], policy: SignaturePolicy) -> Result<bool> {
    match policy {
        SignaturePolicy::All => Ok(binding_digests(package)? == bundle),
        SignaturePolicy::Any => {
            for signature in package {
                if bundle.contains(&binding_digest(signature)?) {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    hex(&crate::crypto::Hash::Sha256.digest(bytes))
}

pub(super) fn verify_bundle(
    appx: &Appx<'_>,
    verification: &mut VerificationBundle,
    options: &VerifyOptions<'_>,
    budget: &Budget,
) -> Result<()> {
    let bundle_signers = binding_signers(&verification.signatures, options.signatures)
        .context("bundle has no verified signing certificate")?;
    let bundle_digests = binding_digests(&bundle_signers)?;
    let packages = appx.bundle_packages().map_err(VerificationError::from)?;
    let mut package_reports = Vec::with_capacity(packages.len());
    for package in &packages {
        // Charge before the preliminary child parse as well as its verification.
        budget.container(package.bytes)?;
        tagged(
            budget.appx(package.bytes),
            ErrorCode::InvalidAppx,
            Stage::Appx,
        )?;
        let nested = tagged(
            Appx::parse(package.bytes).map_err(VerificationError::from),
            ErrorCode::InvalidAppx,
            Stage::Appx,
        )?;
        if nested.is_bundle() {
            return Err(VerificationError::new(
                ErrorCode::UnsupportedAppx,
                Stage::Appx,
                "nested MSIX/AppX bundles are unsupported",
            )
            .detail("file_name", package.file_name.as_str())
            .into());
        }
        let package_verification = verify_container_budget(
            package.bytes,
            options,
            Format::Appx,
            Container::Appx(&nested),
            budget,
            // As the conversion below, so a member's outcomes hold the
            // errors the member reports.
            (ErrorCode::InvalidAppx, Stage::Appx),
        )
        .map_err(|error| {
            VerificationError::from_internal(error, ErrorCode::InvalidAppx, Stage::Appx)
                .detail("bundle_package", package.file_name.as_str())
        })?;
        let package_report = package_verification
            .appx
            .as_ref()
            .context("verified bundle package has no AppX report")?;
        if !(package_report.kind == AppxKind::Package
            && package_report.identity.name == verification.appx.as_ref().unwrap().identity.name
            && package_report.identity.version == package.version
            && package_report.identity.resource_id == package.resource_id
            && (package.package_type == BundlePackageType::Resource)
                == tagged(
                    nested.resource_package().map_err(VerificationError::from),
                    ErrorCode::InvalidAppx,
                    Stage::Appx,
                )?
            && package.architecture.is_none_or(|entry| {
                package_report
                    .identity
                    .processor_architecture
                    .unwrap_or(AppxArchitecture::Neutral)
                    == crate::appx::architecture(entry)
            }))
        {
            return Err(VerificationError::new(
                ErrorCode::InvalidAppx,
                Stage::Appx,
                "bundle package identity differs from its manifest entry",
            )
            .detail("bundle_package", package.file_name.as_str())
            .into());
        }
        let package_signers = binding_signers(&package_verification.signatures, options.signatures)
            .context("bundle package has no verified signing certificate")?;
        if !binds(&bundle_digests, &package_signers, options.signatures)? {
            // The details name each side's first binding signature: under
            // `all` its primary.
            return Err(VerificationError::new(
                ErrorCode::AppxPublisherMismatch,
                Stage::Appx,
                match options.signatures {
                    SignaturePolicy::All => {
                        "bundle package and bundle use different signing certificates"
                    }
                    SignaturePolicy::Any => {
                        "bundle package and bundle share no verified signing certificate"
                    }
                },
            )
            .detail("file_name", package.file_name.as_str())
            .detail(
                "bundle_certificate_sha256",
                bundle_signers[0].certificate_sha256.as_str(),
            )
            .detail(
                "package_certificate_sha256",
                package_signers[0].certificate_sha256.as_str(),
            )
            .into());
        }
        package_reports.push(AppxBundlePackageReport {
            file_name: package.file_name.clone(),
            package_type: match package.package_type {
                BundlePackageType::Application => AppxPackageType::Application,
                BundlePackageType::Resource => AppxPackageType::Resource,
            },
            architecture: package.architecture.map(crate::appx::architecture),
            resource_id: package.resource_id.clone(),
            version: package.version.clone(),
            offset: package.offset,
            size: package.size,
            verification: Box::new(package_verification),
        });
    }
    verification
        .appx
        .as_mut()
        .context("verified bundle has no AppX report")?
        .bundle_packages = Some(package_reports);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::{VerifyOptions, verify_pe};

    /// POLICY-002: a side with no signature to bind has no binding signers,
    /// and under `all` neither has a side whose signatures are all nested,
    /// so two such sides never bind as two empty lists.
    #[test]
    fn a_side_with_nothing_to_bind_has_no_binding_signers() {
        let mut nested = verify_pe(
            include_bytes!("../../../tests/fixtures/good-pe64.exe"),
            &VerifyOptions::integrity_only(1_800_000_000),
        )
        .unwrap()
        .signatures[0]
            .clone();
        for policy in [SignaturePolicy::All, SignaturePolicy::Any] {
            assert!(binding_signers(&[], policy).is_none());
        }
        assert_eq!(
            binding_signers(core::slice::from_ref(&nested), SignaturePolicy::All).map(|s| s.len()),
            Some(1)
        );
        nested.nested_depth = 1;
        assert!(binding_signers(core::slice::from_ref(&nested), SignaturePolicy::All).is_none());
        assert_eq!(
            binding_signers(core::slice::from_ref(&nested), SignaturePolicy::Any).map(|s| s.len()),
            Some(1)
        );
    }

    /// POLICY-002 binds by the signing certificate as rssig re-encodes it, so
    /// the same certificate written two ways (PATH-031: one with
    /// `critical FALSE` written out, its signature left over the canonical
    /// bytes, as in `bad-explicit-false-signer.exe`, which only the path
    /// check rejects, PATH-032) binds, though the reports' fingerprints, which
    /// are of the bytes each file holds, differ.
    #[test]
    fn one_certificate_written_two_ways_binds_alike() {
        let signer = |bytes: &[u8]| {
            let result = verify_pe(bytes, &VerifyOptions::integrity_only(1_800_000_000)).unwrap();
            result.signatures[0].clone()
        };
        let plain = signer(include_bytes!(
            "../../../tests/fixtures/good-intermediate.exe"
        ));
        let written = signer(include_bytes!(
            "../../../tests/fixtures/bad-explicit-false-signer.exe"
        ));
        assert_ne!(plain.certificate_sha256, written.certificate_sha256);
        assert_eq!(
            binding_digest(&plain).unwrap(),
            binding_digest(&written).unwrap()
        );
        assert_eq!(binding_digest(&plain).unwrap(), plain.certificate_sha256);
        // The comparison `verify_bundle` makes: written two ways binds, and
        // another certificate does not.
        let (one, two) = (
            binding_digests(&[&plain]).unwrap(),
            binding_digests(&[&written]).unwrap(),
        );
        let other = signer(include_bytes!("../../../tests/fixtures/good-pe64.exe"));
        for policy in [SignaturePolicy::All, SignaturePolicy::Any] {
            assert!(binds(&one, &[&written], policy).unwrap());
            assert!(binds(&two, &[&plain], policy).unwrap());
            assert!(!binds(&one, &[&other], policy).unwrap());
        }
    }
}
