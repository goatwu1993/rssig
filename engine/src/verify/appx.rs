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
/// every signature verified and the first is the primary, which alone binds;
/// under `any`, each binds.
fn binding_signers(
    signatures: &[SignatureReport],
    policy: SignaturePolicy,
) -> Option<&[SignatureReport]> {
    match policy {
        _ if signatures.is_empty() => None,
        SignaturePolicy::All => Some(&signatures[..1]),
        SignaturePolicy::Any => Some(signatures),
    }
}

pub(super) fn verify_bundle(
    appx: &Appx<'_>,
    verification: &mut VerificationBundle,
    options: &VerifyOptions<'_>,
    budget: &Budget,
) -> Result<()> {
    let bundle_signers = binding_signers(&verification.signatures, options.signatures)
        .context("bundle has no verified signing certificate")?
        .iter()
        .map(|signature| signature.certificate_sha256.clone())
        .collect::<Vec<_>>();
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
        if !package_signers
            .iter()
            .any(|signer| bundle_signers.contains(&signer.certificate_sha256))
        {
            // The details name each side's first verified certificate: under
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
            .detail("bundle_certificate_sha256", bundle_signers[0].as_str())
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
