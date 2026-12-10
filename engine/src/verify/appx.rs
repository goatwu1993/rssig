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
fn binding_digests(signatures: &[SignatureReport]) -> Result<Vec<String>> {
    signatures.iter().map(binding_digest).collect()
}

/// Whether a member's verified signature and one of its bundle's, whose
/// digests are `bundle`, share a signing certificate (POLICY-002).
fn binds(bundle: &[String], package: &[SignatureReport]) -> Result<bool> {
    for signature in package {
        if bundle.contains(&binding_digest(signature)?) {
            return Ok(true);
        }
    }
    Ok(false)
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
    let bundle_digests = binding_digests(bundle_signers)?;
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
        if !binds(&bundle_digests, package_signers)? {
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
            binding_digests(core::slice::from_ref(&plain)).unwrap(),
            binding_digests(core::slice::from_ref(&written)).unwrap(),
        );
        assert!(binds(&one, core::slice::from_ref(&written)).unwrap());
        assert!(binds(&two, core::slice::from_ref(&plain)).unwrap());
        let other = signer(include_bytes!("../../../tests/fixtures/good-pe64.exe"));
        assert!(!binds(&one, &[other]).unwrap());
    }
}
