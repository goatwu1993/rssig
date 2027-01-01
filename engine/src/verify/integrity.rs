//! Bind Authenticode content to container bytes before authenticating signers.
use super::{container::Container, listed::Found, tagged};
use crate::{cms::SignedData, crypto::Hash, domain::*, quoted};
use alloc::boxed::Box;
#[cfg(feature = "appx")]
use alloc::vec::Vec;
use anyhow::Result;

pub(super) struct Integrity {
    /// The algorithm of the content digest; `None` for a security catalog,
    /// whose trust list is no digest of a file.
    pub hash: Option<Hash>,
    pub appx: Option<Box<AppxReport>>,
    pub image_digest: Option<DigestReport>,
    pub package_digest: Option<DigestReport>,
    pub script_digest: Option<DigestReport>,
    pub extended_digest: Option<DigestReport>,
    pub page_hashes: Option<DigestReport>,
    /// What a catalog's list says of the file verified through it.
    pub listed: Found,
}

impl Integrity {
    /// What a verified signature gives of them: each digest once, the
    /// computed one, which equals the one the signature states.
    pub(super) fn digests(&self) -> crate::domain::Digests {
        if let Some(digests) = &self.listed.digests {
            return digests.clone();
        }
        let of = |digest: &Option<DigestReport>| {
            digest
                .as_ref()
                .map(|digest| Digest::new(digest.algorithm, digest.computed.clone()))
        };
        crate::domain::Digests {
            image: of(&self.image_digest),
            package: of(&self.package_digest),
            script: of(&self.script_digest),
            extended: of(&self.extended_digest),
            page_hashes: of(&self.page_hashes),
            file: None,
        }
    }
}

/// A failure as the verification's boundary converts it, and whether it had
/// a typed layer (`Walk::convert`).
pub(super) type Failure = (Box<VerificationError>, bool);

/// What digesting a container under one algorithm gave.
#[derive(Clone)]
struct Digested {
    computed: alloc::vec::Vec<u8>,
    extended_digest: Option<DigestReport>,
    #[cfg(feature = "appx")]
    components: Vec<AppxComponentReport>,
}

/// One container's digests, kept by digest algorithm (LIMIT-T028): the
/// container's own, a PE's page hashes and an AppX package's validation
/// against its block map. A container holds any number of signatures, the
/// primary and those nested in it, and each names a digest algorithm; what
/// one of them made the verifier compute is kept for the next that names
/// the same algorithm, so the container is read once for each of the four
/// algorithms at most, as Bouncy Castle digests a SignedData's content once
/// for the signers that share an algorithm (bc-java e03fee0b
/// `pkix/src/main/java/org/bouncycastle/cms/ContentDigestCache.java`).
///
/// A failure is kept as well, converted as the boundary converts it, so a
/// later signature meets the same failure without the work: under
/// `--signatures any` a signature's own failure is set aside and the walk
/// goes on (POLICY-001).
#[derive(Default)]
pub(super) struct Digests {
    container: [Option<core::result::Result<Digested, Failure>>; 4],
    /// A script's digest as Windows-1252 text, where it has that reading.
    windows_1252: [Option<Option<alloc::vec::Vec<u8>>>; 4],
    pages: [Option<core::result::Result<alloc::vec::Vec<u8>, Failure>>; 4],
    #[cfg(feature = "appx")]
    validated: [Option<core::result::Result<Box<AppxReport>, Failure>>; 4],
}

/// What `slot` holds, computing it with `compute` the first time and
/// keeping its failure as `convert` gives it.
fn kept<T: Clone>(
    slot: &mut Option<core::result::Result<T, Failure>>,
    convert: &dyn Fn(anyhow::Error) -> Failure,
    compute: impl FnOnce() -> Result<T>,
) -> core::result::Result<T, Fault> {
    slot.get_or_insert_with(|| compute().map_err(convert))
        .clone()
        .map_err(Fault::Kept)
}

/// Why the binding failed: an error this call met, which the boundary has
/// yet to convert, or one kept from the first time the work was done.
enum Fault {
    Fresh(anyhow::Error),
    Kept(Failure),
}
impl From<anyhow::Error> for Fault {
    fn from(error: anyhow::Error) -> Self {
        Self::Fresh(error)
    }
}
impl From<VerificationError> for Fault {
    fn from(error: VerificationError) -> Self {
        Self::Fresh(error.into())
    }
}

/// Bind `sd`'s content to `container`, whose digests are kept in `digests`
/// by algorithm. An error is returned as `convert` gives it, converted once
/// whether this call met it or an earlier one did.
pub(super) fn verify(
    container: &mut Container<'_, '_>,
    digests: &mut Digests,
    sd: &SignedData<'_>,
    allow_sha1: bool,
    convert: &dyn Fn(anyhow::Error) -> Failure,
) -> core::result::Result<Integrity, Failure> {
    bind(container, digests, sd, allow_sha1, convert).map_err(|fault| match fault {
        Fault::Fresh(error) => convert(error),
        Fault::Kept(failure) => failure,
    })
}

fn bind(
    container: &mut Container<'_, '_>,
    digests: &mut Digests,
    sd: &SignedData<'_>,
    allow_sha1: bool,
    convert: &dyn Fn(anyhow::Error) -> Failure,
) -> core::result::Result<Integrity, Fault> {
    // Each of a catalog's signatures is over a trust list of its own
    // (CAT-002), and no file is compared with it (CAT-001) but one that is
    // verified through the catalog (CAT-005).
    if let Container::Catalog(_, file) = container {
        let found = match file {
            Some(file) => file.find(sd, allow_sha1),
            None => sd.catalog_members(&mut |_| ()).map(|()| Found::default()),
        };
        let listed = tagged(found, ErrorCode::MalformedCms, Stage::Cms)?;
        return Ok(Integrity {
            hash: None,
            appx: None,
            image_digest: None,
            package_digest: None,
            script_digest: None,
            extended_digest: None,
            page_hashes: None,
            listed,
        });
    }
    #[cfg(not(feature = "msi"))]
    let is_msi = false;
    #[cfg(feature = "msi")]
    let is_msi = matches!(container, Container::Msi(_));
    let is_navx = matches!(container, Container::Navx(_));
    let is_cab = matches!(container, Container::Cab(_));
    let is_script = matches!(container, Container::Powershell(_) | Container::Wsh(_));
    #[cfg(not(feature = "appx"))]
    let is_appx = false;
    #[cfg(feature = "appx")]
    let is_appx = matches!(container, Container::Appx(_));
    let is_package = is_msi || is_cab || is_appx || is_navx;
    let stage = if is_script {
        Stage::ScriptDigest
    } else if is_package {
        Stage::PackageDigest
    } else {
        Stage::ImageDigest
    };
    let mut digest = || -> Result<_> {
        #[cfg(feature = "appx")]
        if let Container::Appx(appx) = container {
            let (hash, expected, signed_bundle) =
                tagged(sd.appx_digest(), ErrorCode::MalformedCms, Stage::Cms)?;
            return Ok((hash, expected, Some((signed_bundle, appx.is_bundle()))));
        }
        let (hash, expected) = tagged(
            if let Container::Wsh(script) = container {
                sd.wsh_digest(script.kind)
            } else if is_script {
                sd.script_digest()
            } else if is_navx {
                sd.navx_digest()
            } else if is_cab {
                sd.cab_digest()
            } else if is_msi {
                sd.package_digest()
            } else {
                sd.image_digest()
            },
            ErrorCode::MalformedCms,
            Stage::Cms,
        )?;
        Ok((hash, expected, None::<(bool, bool)>))
    };
    let (hash, expected, appx_kind) = digest()?;
    if let Some((signed_bundle, package_is_bundle)) = appx_kind
        && signed_bundle != package_is_bundle
    {
        return Err(VerificationError::new(
            ErrorCode::MalformedCms,
            Stage::Cms,
            "MSIX/AppX SIP UUID does not match the package kind",
        )
        .into());
    }
    if !allow_sha1 && hash == Hash::Sha1 {
        return Err(VerificationError::new(
            ErrorCode::WeakAlgorithm,
            stage,
            "SHA-1 image/package/script digest requires --allow-sha1",
        )
        .into());
    }
    let Digested {
        mut computed,
        extended_digest,
        #[cfg(feature = "appx")]
        components,
    } = kept(&mut digests.container[hash.index()], convert, || {
        digest_container(container, hash)
    })?;
    // PS-010: the signature may be over the script's other reading. What a
    // mismatch reports stays the digest of the first.
    if computed != expected
        && let Container::Powershell(script) = container
        && let Some(other) = digests.windows_1252[hash.index()].get_or_insert_with(|| {
            #[cfg(test)]
            counts::WINDOWS_1252.with(|count| count.set(count.get() + 1));
            script.windows_1252_digest(hash)
        })
        && other == expected
    {
        computed.clone_from(other);
    }
    if computed != expected {
        #[cfg(feature = "appx")]
        if is_appx {
            return Err(crate::appx::mismatch(expected, &computed, hash).into());
        }
        return Err(VerificationError::new(
            if is_script {
                ErrorCode::ScriptDigestMismatch
            } else if is_navx {
                ErrorCode::NavxDigestMismatch
            } else if is_cab {
                ErrorCode::CabDigestMismatch
            } else if is_msi {
                ErrorCode::PackageDigestMismatch
            } else {
                ErrorCode::ImageDigestMismatch
            },
            stage,
            if is_script {
                "Script digest mismatch (file was modified)"
            } else if is_navx {
                "NAVX digest mismatch (file was modified)"
            } else if is_cab {
                "CAB digest mismatch (file was modified)"
            } else if is_msi {
                "MSI package digest mismatch (file was modified)"
            } else {
                "PE image digest mismatch (file was modified)"
            },
        )
        .detail(
            "digest",
            quoted::digests(hash.algorithm(), expected, &computed, quoted::SHORT),
        )
        .into());
    }
    let image_digest = DigestReport {
        algorithm: hash.algorithm(),
        expected: hex(expected),
        computed: hex(&computed),
    };
    #[cfg(not(feature = "appx"))]
    let appx = None;
    #[cfg(feature = "appx")]
    let appx = if let Container::Appx(appx) = container {
        Some(kept(&mut digests.validated[hash.index()], convert, || {
            #[cfg(test)]
            counts::VALIDATIONS.with(|count| count.set(count.get() + 1));
            tagged(
                crate::appx::validate(appx, hash, components),
                ErrorCode::InvalidAppx,
                Stage::Appx,
            )
        })?)
    } else {
        None
    };
    let mut page_hashes = None;
    if let Container::Pe(pe, _) = container
        && let Some((hash, expected)) =
            tagged(sd.page_hashes(), ErrorCode::MalformedCms, Stage::PageHashes)?
    {
        if !allow_sha1 && hash == Hash::Sha1 {
            return Err(VerificationError::new(
                ErrorCode::WeakAlgorithm,
                Stage::PageHashes,
                "SHA-1 page hashes require --allow-sha1",
            )
            .into());
        }
        let computed = kept(&mut digests.pages[hash.index()], convert, || {
            #[cfg(test)]
            counts::PAGES.with(|count| count.set(count.get() + 1));
            // The image cannot be page-hashed (PE-002).
            tagged(
                pe.page_hashes(hash),
                ErrorCode::InvalidPe,
                Stage::PageHashes,
            )
        })?;
        if computed != expected {
            return Err(VerificationError::new(
                ErrorCode::PageHashMismatch,
                Stage::PageHashes,
                "PE page hash mismatch",
            )
            .detail(
                "page_hashes",
                quoted::digests(hash.algorithm(), expected, &computed, quoted::WRITTEN),
            )
            .into());
        }
        page_hashes = Some(DigestReport {
            algorithm: hash.algorithm(),
            expected: hex(expected),
            computed: hex(&computed),
        });
    }
    Ok(Integrity {
        hash: Some(hash),
        appx,
        image_digest: (!is_package && !is_script).then(|| image_digest.clone()),
        package_digest: is_package.then(|| image_digest.clone()),
        script_digest: is_script.then_some(image_digest),
        extended_digest,
        page_hashes,
        listed: Found::default(),
    })
}

/// `container` digested under `hash`: its digest, an MSI's extended digest
/// and an AppX package's components.
fn digest_container(container: &mut Container<'_, '_>, hash: Hash) -> Result<Digested> {
    #[cfg(test)]
    counts::CONTAINER.with(|count| count.set(count.get() + 1));
    #[cfg(feature = "appx")]
    let mut components = Vec::new();
    let (computed, extended_digest) = match container {
        Container::Pe(pe, _) => (pe.digest(hash)?, None),
        #[cfg(feature = "msi")]
        Container::Msi(msi) => crate::msi::digests(msi, hash)?,
        #[cfg(feature = "appx")]
        Container::Appx(appx) => {
            let (computed, evidence) = tagged(
                crate::appx::digests(appx, hash),
                ErrorCode::InvalidAppx,
                Stage::Appx,
            )?;
            components = evidence;
            (computed, None)
        }
        Container::Cab(cab) => (cab.digest(hash), None),
        Container::Navx(navx) => (navx.digest(hash), None),
        Container::Powershell(script) => (script.digest(hash), None),
        Container::Wsh(script) => (script.digest(hash), None),
        // `bind` returns before it asks for one.
        Container::Catalog(..) => anyhow::bail!("a security catalog has no content digest"),
    };
    Ok(Digested {
        computed,
        extended_digest,
        #[cfg(feature = "appx")]
        components,
    })
}

/// How often this thread did each piece of work that is kept by digest
/// algorithm (LIMIT-T028), for the tests below.
#[cfg(test)]
mod counts {
    use core::cell::Cell;
    std::thread_local! {
        /// Containers digested.
        pub(super) static CONTAINER: Cell<usize> = const { Cell::new(0) };
        /// Scripts asked for the digest of their other reading.
        pub(super) static WINDOWS_1252: Cell<usize> = const { Cell::new(0) };
        /// Page-hash tables computed.
        pub(super) static PAGES: Cell<usize> = const { Cell::new(0) };
        /// AppX packages validated against their block map.
        pub(super) static VALIDATIONS: Cell<usize> = const { Cell::new(0) };
    }
    /// The three counts since the last call, which it resets.
    pub(super) fn take() -> (usize, usize, usize) {
        (
            CONTAINER.with(Cell::take),
            PAGES.with(Cell::take),
            VALIDATIONS.with(Cell::take),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Failure, counts, kept};
    use crate::{
        domain::*,
        format::Format,
        result::VerifiedSignature,
        verify::{VerifyOptions, verify_inner},
    };
    use alloc::{boxed::Box, collections::BTreeSet, string::String, vec::Vec};

    /// The verified signatures `bytes` has under integrity-only checks with
    /// SHA-1 allowed, and how often the container was digested, its page
    /// hashes computed and its AppX package validated on the way.
    fn digested(bytes: &[u8], format: Format) -> (Vec<VerifiedSignature>, (usize, usize, usize)) {
        counts::take();
        let mut options = VerifyOptions::integrity_only(1_800_000_000);
        options.allow_sha1 = true;
        let verification = verify_inner(bytes, &options, format).unwrap();
        let signatures = verification.verified().cloned().collect();
        (signatures, counts::take())
    }

    /// The digest algorithms `signatures` bind their container by.
    fn algorithms(signatures: &[VerifiedSignature]) -> BTreeSet<String> {
        signatures
            .iter()
            .map(|signature| {
                let digests = signature.digests();
                let digest = digests
                    .image
                    .as_ref()
                    .or(digests.package.as_ref())
                    .or(digests.script.as_ref())
                    .expect("a verified signature reports its container's digest");
                alloc::format!("{:?}", digest.algorithm)
            })
            .collect()
    }

    /// LIMIT-T028: a container is digested once for each digest algorithm
    /// its signatures name, however many signatures name it. The file of 32
    /// signatures, all over SHA-256, was digested 32 times before.
    #[test]
    fn a_file_is_digested_once_for_each_algorithm_its_signatures_name() {
        let (signatures, (containers, _, _)) = digested(
            include_bytes!("../../../tests/fixtures/limit-reports-64.exe"),
            Format::Pe,
        );
        assert_eq!(signatures.len(), 32);
        assert_eq!(algorithms(&signatures).len(), 1);
        assert_eq!(containers, 1);
    }

    /// PS-010: so is a script's other reading, and only when a signature is
    /// not over the first.
    #[test]
    fn a_script_is_digested_once_more_for_its_other_reading() {
        for (bytes, named, others) in [
            (
                include_bytes!("../../../tests/fixtures/good-powershell-windows1252-nested.ps1")
                    .as_slice(),
                (3, 2),
                2,
            ),
            (
                include_bytes!("../../../tests/fixtures/good-powershell.ps1"),
                (1, 1),
                0,
            ),
        ] {
            counts::WINDOWS_1252.with(core::cell::Cell::take);
            let (signatures, (containers, _, _)) = digested(bytes, Format::Powershell);
            assert_eq!((signatures.len(), algorithms(&signatures).len()), named);
            assert_eq!(containers, named.1);
            assert_eq!(counts::WINDOWS_1252.with(core::cell::Cell::take), others);
        }
    }

    /// LIMIT-T028 holds for each format that carries nested signatures: a
    /// file of two signatures is digested once for each algorithm the two
    /// name, and both signatures still report the digest.
    #[test]
    fn every_format_digests_its_container_once_for_each_algorithm() {
        use crate::wsh::Kind;
        // A build without a format's feature refuses its files as a
        // configuration error before any is digested.
        let files: &[(&str, &[u8], Format)] = &[
            (
                "good-nested.exe",
                include_bytes!("../../../tests/fixtures/good-nested.exe"),
                Format::Pe,
            ),
            #[cfg(feature = "msi")]
            (
                "msi-good-nested.msi",
                include_bytes!("../../../tests/fixtures/msi-good-nested.msi"),
                Format::Msi,
            ),
            (
                "good-cab-nested.cab",
                include_bytes!("../../../tests/fixtures/good-cab-nested.cab"),
                Format::Cab,
            ),
            (
                "good-navx-nested.navx",
                include_bytes!("../../../tests/fixtures/good-navx-nested.navx"),
                Format::Navx,
            ),
            (
                "good-powershell-nested.ps1",
                include_bytes!("../../../tests/fixtures/good-powershell-nested.ps1"),
                Format::Powershell,
            ),
            (
                "good-psxml-nested.ps1xml",
                include_bytes!("../../../tests/fixtures/good-psxml-nested.ps1xml"),
                Format::PowershellXml,
            ),
            (
                "good-wsh-nested.js",
                include_bytes!("../../../tests/fixtures/good-wsh-nested.js"),
                Format::Wsh(Kind::JScript),
            ),
            (
                "good-wsh-nested.wsf",
                include_bytes!("../../../tests/fixtures/good-wsh-nested.wsf"),
                Format::Wsh(Kind::Wsf),
            ),
            #[cfg(feature = "appx")]
            (
                "good-appx-nested.msix",
                include_bytes!("../../../tests/fixtures/good-appx-nested.msix"),
                Format::Appx,
            ),
        ];
        for &(name, bytes, format) in files {
            let (signatures, (containers, _, validations)) = digested(bytes, format);
            assert!(signatures.len() >= 2, "{name}: {}", signatures.len());
            let named = algorithms(&signatures).len();
            // Two signatures share an algorithm, so one digest is reused.
            assert!(signatures.len() > named, "{name}: no digest is shared");
            assert_eq!(containers, named, "{name}");
            if format == Format::Appx {
                assert_eq!(validations, named, "{name}");
            }
        }
    }

    /// LIMIT-T028: a PE's page hashes are computed once for each algorithm,
    /// as its digest is. The one committed file with page hashes holds one
    /// signature, so the test binds it twice.
    #[test]
    fn page_hashes_are_computed_once_for_each_algorithm() {
        use super::super::container::Container;
        let bytes = include_bytes!("../../../tests/fixtures/good-page-hashes.exe");
        let pe = crate::pe::Pe::parse(bytes).unwrap();
        let signature = pe.certificate().unwrap();
        let der = super::super::container::cms_der(signature, Format::Pe).unwrap();
        let sd = crate::cms::SignedData::parse(der).unwrap();
        let mut container = Container::Pe(pe, core::marker::PhantomData);
        let mut digests = super::Digests::default();
        let convert = |error| -> Failure {
            (
                Box::new(VerificationError::from_internal(
                    error,
                    ErrorCode::InvalidCertificate,
                    Stage::Certificate,
                )),
                false,
            )
        };
        counts::take();
        for _ in 0..3 {
            let bound = super::verify(&mut container, &mut digests, &sd, false, &convert)
                .map_err(|(error, _)| error)
                .unwrap();
            assert!(bound.page_hashes.is_some());
            assert!(bound.image_digest.is_some());
        }
        assert_eq!(counts::take(), (1, 1, 0));
    }

    /// LIMIT-T028 through `verify`: a package whose payload does not match
    /// its block map fails each signature that names the algorithm with the
    /// same error, digested, validated and converted once.
    #[cfg(feature = "appx")]
    #[test]
    fn a_failed_validation_is_met_again_without_digesting_the_package() {
        use super::super::container::Container;
        let bytes = include_bytes!("../../../tests/fixtures/bad-appx-block-hash.msix");
        let appx = crate::appx::Appx::parse(bytes).unwrap();
        let signature = appx.signature().to_vec();
        let der = super::super::container::cms_der(&signature, Format::Appx).unwrap();
        let sd = crate::cms::SignedData::parse(der).unwrap();
        let mut container = Container::Appx(&appx);
        let mut digests = super::Digests::default();
        let converted = core::cell::Cell::new(0);
        let convert = |error| -> Failure {
            converted.set(converted.get() + 1);
            (
                Box::new(VerificationError::from_internal(
                    error,
                    ErrorCode::InvalidAppx,
                    Stage::Appx,
                )),
                true,
            )
        };
        counts::take();
        let failures: Vec<_> = (0..3)
            .map(|_| {
                super::verify(&mut container, &mut digests, &sd, false, &convert)
                    .err()
                    .expect("the payload does not match the block map")
            })
            .collect();
        assert_eq!(counts::take(), (1, 0, 1));
        assert_eq!(converted.get(), 1);
        let json = |failure: &Failure| serde_json::to_value(&failure.0).unwrap();
        assert_eq!(json(&failures[0])["code"], "block_hash_mismatch");
        assert!(failures.iter().all(|failure| failure.1));
        assert_eq!(json(&failures[0]), json(&failures[1]));
        assert_eq!(json(&failures[0]), json(&failures[2]));
    }

    /// LIMIT-T028: a failure of the work is kept as its result is, converted
    /// once, so the next signature that names the algorithm meets the same
    /// failure without the work being done again (under `--signatures any`
    /// the walk goes on after a signature's own failure, POLICY-001).
    #[test]
    fn a_failure_is_kept_and_met_again_without_the_work() {
        let convert = |error: anyhow::Error| -> Failure {
            (
                Box::new(VerificationError::from_internal(
                    error,
                    ErrorCode::InvalidAppx,
                    Stage::Appx,
                )),
                true,
            )
        };
        let mut slot: Option<core::result::Result<u8, Failure>> = None;
        let mut computed = 0;
        let mut failures = Vec::new();
        for _ in 0..3 {
            let result = kept(&mut slot, &convert, || {
                computed += 1;
                Err(VerificationError::new(
                    ErrorCode::BlockHashMismatch,
                    Stage::Appx,
                    "block hash mismatch",
                )
                .detail("block", 7)
                .into())
            });
            match result {
                Err(super::Fault::Kept(failure)) => failures.push(failure),
                _ => panic!("the kept failure is returned as kept"),
            }
        }
        assert_eq!(computed, 1);
        let json = |failure: &Failure| serde_json::to_value(&failure.0).unwrap();
        assert_eq!(json(&failures[0])["code"], "block_hash_mismatch");
        assert_eq!(json(&failures[0])["details"]["block"], 7);
        assert!(failures.iter().all(|failure| failure.1));
        assert_eq!(json(&failures[0]), json(&failures[1]));
        assert_eq!(json(&failures[0]), json(&failures[2]));
        // A result is kept the same way.
        let mut slot = None;
        let mut computed = 0;
        for _ in 0..3 {
            let value = kept(&mut slot, &convert, || {
                computed += 1;
                Ok(9u8)
            });
            assert!(matches!(value, Ok(9)));
        }
        assert_eq!(computed, 1);
    }
}
