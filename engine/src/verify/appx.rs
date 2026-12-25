//! Verify every embedded bundle package and bind its identity and signer.
use super::{
    VerifyOptions, authenticode::verify_container_budget, budget::Budget, container::Container,
    tagged,
};
use crate::{
    appx::Appx,
    domain::*,
    format::Format,
    parse::{
        BundlePackageType,
        appx::{MAX_SIGNATURE_PART, zip::MAX_TOTAL},
    },
    result::{Signature, Verification, VerifiedSignature},
};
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
    signatures: &[Signature],
    policy: SignaturePolicy,
) -> Option<Vec<&VerifiedSignature>> {
    let verified = signatures
        .iter()
        .filter_map(|signature| Some((signature.nested_depth(), signature.result().ok()?)));
    let signers: Vec<&VerifiedSignature> = match policy {
        SignaturePolicy::All => verified
            .filter(|(depth, _)| *depth == 0)
            .map(|(_, signature)| signature)
            .collect(),
        SignaturePolicy::Any => verified.map(|(_, signature)| signature).collect(),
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
fn binding_digest(signature: &VerifiedSignature) -> Result<String> {
    let reencoded = crate::universal_string::certificate_der(signature.signer.decoded())
        .map_err(crate::compat_error)?;
    Ok(hex_digest(&reencoded))
}

/// The binding digests of `signatures`, taken once for a bundle's, not once
/// per member.
fn binding_digests(signatures: &[&VerifiedSignature]) -> Result<Vec<String>> {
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
fn binds(
    bundle: &[String],
    package: &[&VerifiedSignature],
    policy: SignaturePolicy,
) -> Result<bool> {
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

/// What a bundle and its packages may expand to together.
#[derive(Clone, Copy)]
struct Caps {
    /// The uncompressed bytes their ZIPs declare.
    declared: usize,
    /// Their signature parts (APPX-014).
    signatures: usize,
}

/// `sum` and the `more` bytes of one more ZIP, within `cap`, or an error that
/// says `message`.
fn expanded(
    sum: usize,
    more: usize,
    cap: usize,
    message: &str,
) -> core::result::Result<usize, VerificationError> {
    sum.checked_add(more)
        .filter(|sum| *sum <= cap)
        .ok_or_else(|| VerificationError::new(ErrorCode::InvalidAppx, Stage::Appx, message))
}
const DECLARED_LIMIT: &str = "bundle packages' total uncompressed size limit";
const SIGNATURE_LIMIT: &str = "bundle packages' total signature size limit";

/// Verify a bundle's packages, which with the bundle itself declare at most
/// `MAX_TOTAL` uncompressed bytes, as one ZIP does, and whose signature parts
/// expand with its own to at most `MAX_SIGNATURE_PART`, as one does.
pub(super) fn verify_bundle(
    appx: &Appx<'_>,
    verification: &mut Verification,
    options: &VerifyOptions<'_>,
    budget: &Budget,
) -> Result<()> {
    let caps = Caps {
        declared: MAX_TOTAL,
        signatures: MAX_SIGNATURE_PART,
    };
    verify_bundle_within(appx, verification, options, budget, caps)
}

/// [`verify_bundle`], with the caps on what the bundle and its packages
/// expand to a parameter for the tests.
fn verify_bundle_within(
    appx: &Appx<'_>,
    verification: &mut Verification,
    options: &VerifyOptions<'_>,
    budget: &Budget,
    caps: Caps,
) -> Result<()> {
    let mut total = expanded(0, appx.declared_total(), caps.declared, DECLARED_LIMIT)?;
    let own = appx.signature_part_len();
    let mut signatures = expanded(0, own, caps.signatures, SIGNATURE_LIMIT)?;
    let bundle_signers = binding_signers(&verification.signatures, options.signatures)
        .context("bundle has no verified signing certificate")?;
    let bundle_digests = binding_digests(&bundle_signers)?;
    let packages = appx.bundle_packages().map_err(VerificationError::from)?;
    let mut package_reports = Vec::with_capacity(packages.len());
    let mut members = Vec::with_capacity(packages.len());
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
        // Each package is a ZIP with a total and a signature part of its own:
        // bound their sums before this one is verified. Parsing read only its
        // signature part.
        let named =
            |error: VerificationError| error.detail("bundle_package", package.file_name.as_str());
        let declared = nested.declared_total();
        total = expanded(total, declared, caps.declared, DECLARED_LIMIT).map_err(named)?;
        // What a report holds of a signature grows with what it expands to,
        // not with the file (APPX-014).
        let part = nested.signature_part_len();
        signatures = expanded(signatures, part, caps.signatures, SIGNATURE_LIMIT).map_err(named)?;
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
                bundle_signers[0].signer.sha256(),
            )
            .detail(
                "package_certificate_sha256",
                package_signers[0].signer.sha256(),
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
            verification: Box::new(package_verification.own_answer()),
        });
        members.push(package_verification);
    }
    verification
        .appx
        .as_mut()
        .context("verified bundle has no AppX report")?
        .bundle_packages = Some(package_reports);
    verification.members = members;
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
        let primary = verify_pe(
            include_bytes!("../../../tests/fixtures/good-pe64.exe"),
            &VerifyOptions::integrity_only(1_800_000_000),
        )
        .unwrap()
        .signatures[0]
            .clone();
        assert_eq!(primary.nested_depth(), 0);
        for policy in [SignaturePolicy::All, SignaturePolicy::Any] {
            assert!(binding_signers(&[], policy).is_none());
        }
        assert_eq!(
            binding_signers(core::slice::from_ref(&primary), SignaturePolicy::All).map(|s| s.len()),
            Some(1)
        );
        // The same signature one level down.
        let nested = Signature::verified(1, None, primary.result().unwrap().clone());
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
            result.signatures[0].result().unwrap().clone()
        };
        let plain = signer(include_bytes!(
            "../../../tests/fixtures/good-intermediate.exe"
        ));
        let written = signer(include_bytes!(
            "../../../tests/fixtures/bad-explicit-false-signer.exe"
        ));
        assert_ne!(plain.signer().sha256(), written.signer().sha256());
        assert_eq!(
            binding_digest(&plain).unwrap(),
            binding_digest(&written).unwrap()
        );
        assert_eq!(binding_digest(&plain).unwrap(), plain.signer().sha256());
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

    const MIB: usize = 1024 * 1024;
    const OVER: &str = "bundle packages' total uncompressed size limit";
    const SIGNATURES_OVER: &str = "bundle packages' total signature size limit";

    /// What a ZIP's directory declares its entries expand to together.
    fn declared(appx: &Appx<'_>) -> usize {
        appx.parts().map(|part| part.uncompressed_size()).sum()
    }

    fn declaring_at_most(declared: usize) -> Caps {
        Caps {
            declared,
            signatures: MAX_SIGNATURE_PART,
        }
    }

    /// Verify the packages of `file`, a good bundle, again within `caps` and
    /// `budget`.
    fn packages_within(
        file: &[u8],
        caps: Caps,
        budget: &Budget,
    ) -> core::result::Result<usize, VerificationError> {
        let options = VerifyOptions::integrity_only(1_800_000_000);
        let mut verification = crate::verify::verify_appx(file, &options).unwrap();
        verification.appx.as_mut().unwrap().bundle_packages = None;
        let appx = Appx::parse(file).unwrap();
        verify_bundle_within(&appx, &mut verification, &options, budget, caps)
            .map(|()| {
                let report = verification.appx.unwrap();
                report.bundle_packages.unwrap().len()
            })
            .map_err(|error| {
                VerificationError::from_internal(
                    error,
                    ErrorCode::InvalidCertificate,
                    Stage::Certificate,
                )
            })
    }

    /// APPX-T013: a bundle's own declared uncompressed total and every
    /// package's are one sum, bounded by one inclusive cap. The package that
    /// takes it past the cap is named, after its budget charges and before
    /// it is verified.
    #[test]
    fn a_bundle_and_its_packages_share_one_expansion_cap() {
        let file = include_bytes!("../../../tests/fixtures/good-appxbundle-multi.msixbundle");
        let appx = Appx::parse(file).unwrap();
        let own = declared(&appx);
        let packages = appx.bundle_packages().unwrap();
        let sizes: Vec<usize> = packages
            .iter()
            .map(|package| declared(&Appx::parse(package.bytes).unwrap()))
            .collect();
        let [first, second] = sizes[..] else {
            panic!("the fixture holds two packages");
        };
        let all = own + first + second;
        assert_eq!(
            packages_within(file, declaring_at_most(all), &Budget::default()).unwrap(),
            2
        );
        for (cap, name, containers, verified) in [
            (all - 1, Some("arm64.msix"), 2, 1),
            (own + first, Some("arm64.msix"), 2, 1),
            (own + first - 1, Some("x64.appx"), 1, 0),
            (own, Some("x64.appx"), 1, 0),
            (own - 1, None, 0, 0),
        ] {
            let budget = Budget::default();
            let error = packages_within(file, declaring_at_most(cap), &budget).unwrap_err();
            assert_eq!(
                (error.code, error.stage, error.message.as_str()),
                (ErrorCode::InvalidAppx, Stage::Appx, OVER),
                "{cap}"
            );
            assert_eq!(
                error
                    .details
                    .get("bundle_package")
                    .and_then(|name| name.as_str()),
                name,
                "{cap}"
            );
            assert_eq!(budget.containers.used(), containers, "{cap}");
            assert_eq!(budget.cms_objects.used(), verified, "{cap}");
        }
    }

    /// The signature parts' lengths as the directories of the ZIPs give them.
    fn signature_part(appx: &Appx<'_>) -> usize {
        appx.parts().last().unwrap().uncompressed_size()
    }

    fn signatures_at_most(signatures: usize) -> Caps {
        Caps {
            declared: MAX_TOTAL,
            signatures,
        }
    }

    fn named(error: &VerificationError) -> Option<&str> {
        let name = error.details.get("bundle_package")?;
        name.as_str()
    }

    /// APPX-014: a bundle's own signature part and every package's are one
    /// sum, bounded by one inclusive cap, and the package that takes it past
    /// the cap is named.
    #[test]
    fn a_bundle_and_its_packages_share_one_signature_cap() {
        let file = include_bytes!("../../../tests/fixtures/good-appxbundle-multi.msixbundle");
        let appx = Appx::parse(file).unwrap();
        let own = signature_part(&appx);
        let packages = appx.bundle_packages().unwrap();
        let [first, second] = [0, 1].map(|index: usize| {
            let package = Appx::parse(packages[index].bytes).unwrap();
            signature_part(&package)
        });
        let all = own + first + second;
        let within = |cap| packages_within(file, signatures_at_most(cap), &Budget::default());
        assert_eq!(within(all).unwrap(), 2);
        for (cap, name) in [
            (all - 1, Some("arm64.msix")),
            (own + first, Some("arm64.msix")),
            (own + first - 1, Some("x64.appx")),
            (own, Some("x64.appx")),
            (own - 1, None),
        ] {
            let error = within(cap).unwrap_err();
            assert_eq!(
                (error.code, error.stage, error.message.as_str()),
                (ErrorCode::InvalidAppx, Stage::Appx, SIGNATURES_OVER),
                "{cap}"
            );
            assert_eq!(named(&error), name, "{cap}");
        }
    }

    /// APPX-014: a package past the cap is refused before it is verified. The
    /// package here has a bad signature, which is what fails at the cap; one
    /// octet under it, the cap does, under either signature policy.
    #[test]
    fn a_package_past_the_signature_cap_is_not_verified() {
        let good = include_bytes!("../../../tests/fixtures/good.msixbundle");
        let bad =
            include_bytes!("../../../tests/fixtures/bad-appxbundle-child-signature.msixbundle");
        let appx = Appx::parse(bad).unwrap();
        let package = Appx::parse(appx.bundle_packages().unwrap()[0].bytes).unwrap();
        let all = signature_part(&appx) + signature_part(&package);
        for (cap, signatures, code) in [
            (all, SignaturePolicy::All, ErrorCode::InvalidSignature),
            (all, SignaturePolicy::Any, ErrorCode::InvalidSignature),
            (all - 1, SignaturePolicy::All, ErrorCode::InvalidAppx),
            (all - 1, SignaturePolicy::Any, ErrorCode::InvalidAppx),
        ] {
            let options = VerifyOptions {
                signatures,
                ..VerifyOptions::integrity_only(1_800_000_000)
            };
            // The signer's certificate is the good bundle's.
            let mut verification = crate::verify::verify_appx(good, &options).unwrap();
            let caps = signatures_at_most(cap);
            let budget = Budget::default();
            let error = verify_bundle_within(&appx, &mut verification, &options, &budget, caps)
                .unwrap_err();
            let error = VerificationError::from_internal(
                error,
                ErrorCode::InternalError,
                Stage::Certificate,
            );
            assert_eq!(error.code, code, "{error:?}");
            assert_eq!(named(&error), Some("neutral.appx"));
        }
    }

    /// A package past both caps fails the one on what the ZIPs declare, whose
    /// error came first (APPX-T013).
    #[test]
    fn the_expansion_cap_is_checked_before_the_signature_cap() {
        let file = include_bytes!("../../../tests/fixtures/good.msixbundle");
        let appx = Appx::parse(file).unwrap();
        for package in [0, 1] {
            // Past both with the bundle's own, then with the package.
            let caps = Caps {
                declared: declared(&appx) + package - 1,
                signatures: signature_part(&appx) + package - 1,
            };
            let error = packages_within(file, caps, &Budget::default()).unwrap_err();
            assert_eq!(error.message, OVER);
            assert_eq!(named(&error), [None, Some("neutral.appx")][package]);
        }
    }

    /// The sum is refused, not wrapped, when it passes `usize`.
    #[test]
    fn the_expansion_sum_does_not_wrap() {
        let expanded = |sum, more| expanded(sum, more, usize::MAX, OVER);
        assert_eq!(expanded(1, usize::MAX - 1).unwrap(), usize::MAX);
        for (sum, declared) in [(usize::MAX, 1), (1, usize::MAX), (usize::MAX, usize::MAX)] {
            let error = expanded(sum, declared).unwrap_err();
            assert_eq!(
                (error.code, error.stage, error.message.as_str()),
                (ErrorCode::InvalidAppx, Stage::Appx, OVER)
            );
        }
    }

    fn u32_at(bytes: &[u8], at: usize) -> usize {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
    }

    /// Write `value` in a ZIP entry's local header, at `local`, and in its
    /// directory record, at `central`. Every record keeps its length.
    fn set(zip: &mut [u8], name: &str, local: usize, central: usize, value: usize) {
        let value = u32::try_from(value).unwrap().to_le_bytes();
        let mut at = u32_at(zip, zip.len() - 6);
        while &zip[at + 46..at + 46 + name.len()] != name.as_bytes() {
            let lengths = &zip[at + 28..at + 32];
            at += 46
                + usize::from(u16::from_le_bytes([lengths[0], lengths[1]]))
                + usize::from(u16::from_le_bytes([lengths[2], lengths[3]]));
        }
        let header = u32_at(zip, at + 42);
        zip[header + local..header + local + 4].copy_from_slice(&value);
        zip[at + central..at + central + 4].copy_from_slice(&value);
    }

    /// `package` with its unsigned directory declaring `total` uncompressed
    /// bytes; its parts are left as they are, so none can be read.
    fn declaring(package: &[u8], total: usize) -> Vec<u8> {
        let mut out = package.to_vec();
        let mut rest = total
            - Appx::parse(package)
                .unwrap()
                .parts()
                .last()
                .unwrap()
                .uncompressed_size();
        for name in [
            "data.bin",
            "AppxManifest.xml",
            "AppxBlockMap.xml",
            "[Content_Types].xml",
        ] {
            let size = rest.min(64 * MIB);
            set(&mut out, name, 22, 24, size);
            rest -= size;
        }
        assert_eq!(rest, 0);
        out
    }

    /// The cap `verify_bundle` uses is one ZIP's, 256 MiB, inclusive. The
    /// file declares its size without holding it: the figure is read from the
    /// package's directory before the package is verified. Under the default
    /// budget the package is refused first, by `decoded_bytes`, charged four
    /// times what the package declares, so no verdict shows the cap.
    #[test]
    fn a_bundle_expands_to_at_most_256_mib_with_its_packages() {
        use crate::verify::budget::Counter;
        assert_eq!(MAX_TOTAL, 256 * MIB);
        let good = include_bytes!("../../../tests/fixtures/good.appxbundle");
        let appx = Appx::parse(good).unwrap();
        let own = declared(&appx);
        let package = appx.bundle_packages().unwrap().remove(0);
        let with_package_of = |total: usize| {
            let member = declaring(package.bytes, total);
            assert_eq!(declared(&Appx::parse(&member).unwrap()), total);
            let mut file = good.to_vec();
            file[package.offset..package.offset + package.size].copy_from_slice(&member);
            let crc = crc32fast::hash(&member) as usize;
            set(&mut file, &package.file_name, 14, 16, crc);
            file
        };
        let run = |total: usize, budget: Budget| {
            let options = VerifyOptions::integrity_only(1_800_000_000);
            let mut verification = crate::verify::verify_appx(good, &options).unwrap();
            let file = with_package_of(total);
            let appx = Appx::parse(&file).unwrap();
            let error = verify_bundle(&appx, &mut verification, &options, &budget).unwrap_err();
            VerificationError::from_internal(
                error,
                ErrorCode::InvalidCertificate,
                Stage::Certificate,
            )
        };
        let roomy = || Budget {
            decoded_bytes: Counter::new("decoded_bytes", usize::MAX),
            hash_bytes: Counter::new("hash_bytes", usize::MAX),
            ..Budget::default()
        };
        let room = 256 * MIB - own;
        let over = run(room + 1, roomy());
        assert_eq!(
            (over.code, over.stage, over.message.as_str()),
            (ErrorCode::InvalidAppx, Stage::Appx, OVER)
        );
        assert_eq!(over.details["bundle_package"], "neutral.appx");
        // At the cap the package's own verification begins, and refuses the
        // first part it reads.
        let at = run(room, roomy());
        assert_eq!(
            at.message, "ZIP entry exceeds size limit: [Content_Types].xml",
            "{at:?}"
        );
        assert_eq!(at.details["bundle_package"], "neutral.appx");
        let today = run(room + 1, Budget::default());
        assert_eq!(today.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(today.details["resource"], "decoded_bytes");
    }

    /// The error one package over a ZIP's own total takes, whose code and
    /// stage the bundle's error above shares.
    #[test]
    fn a_package_over_its_own_zip_total_is_invalid_appx() {
        let good = include_bytes!("../../../tests/fixtures/good.msix");
        let error = crate::verify::verify_appx(
            &declaring(good, 256 * MIB + 1),
            &VerifyOptions::integrity_only(1_800_000_000),
        )
        .unwrap_err()
        .into_error();
        assert_eq!(
            (error.code, error.stage, error.message.as_str()),
            (
                ErrorCode::InvalidAppx,
                Stage::Appx,
                "ZIP total uncompressed size limit"
            )
        );
    }
}
