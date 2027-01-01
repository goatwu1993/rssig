//! Integrity checks and reports over immutable MSIX/AppX structural views.
pub(crate) use crate::parse::Appx;
use crate::x509_model::Name;
use crate::{
    crypto::Hash,
    domain::*,
    parse::{AppxDigestTag, BlockMap, BundlePackage},
    quoted,
};
use anyhow::{Result, ensure};
#[cfg(test)]
use std::path::Path;
#[cfg(test)]
pub(crate) fn has_extension(path: &Path) -> bool {
    path.extension().and_then(|s| s.to_str()).is_some_and(|s| {
        ["appx", "msix", "appxbundle", "msixbundle"]
            .iter()
            .any(|v| s.eq_ignore_ascii_case(v))
    })
}
fn tagged<T>(r: Result<T>, stage: Stage) -> Result<T> {
    r.map_err(|e| VerificationError::from_internal(e, ErrorCode::InvalidAppx, stage).into())
}
pub(crate) fn digests(appx: &Appx<'_>, hash: Hash) -> Result<(Vec<u8>, Vec<AppxComponentReport>)> {
    let values = appx.digest_inputs().map_err(VerificationError::from)?;
    let mut bundle = b"APPX".to_vec();
    let mut components = Vec::with_capacity(values.len());
    for input in values {
        let tag = input.tag;
        let value = hash.digest(&input.bytes);
        bundle.extend(tag.as_str().as_bytes());
        bundle.extend(&value);
        components.push(AppxComponentReport {
            component: match tag {
                AppxDigestTag::Axpc => AppxComponent::Axpc,
                AppxDigestTag::Axcd => AppxComponent::Axcd,
                AppxDigestTag::Axct => AppxComponent::Axct,
                AppxDigestTag::Axbm => AppxComponent::Axbm,
                AppxDigestTag::Axci => AppxComponent::Axci,
            },
            digest: DigestReport {
                algorithm: hash.algorithm(),
                expected: hex(&value),
                computed: hex(&value),
            },
        });
    }
    Ok((bundle, components))
}
pub(crate) fn mismatch(expected: &[u8], computed: &[u8], hash: Hash) -> VerificationError {
    let size = hash.digest(b"").len();
    let component = expected
        .get(4..)
        .and_then(|b| {
            b.chunks_exact(4 + size).enumerate().find(|(i, v)| {
                computed.get(4 + i * (4 + size)..4 + (i + 1) * (4 + size)) != Some(*v)
            })
        })
        .map(|(_, v)| String::from_utf8_lossy(&v[..4]).into_owned())
        .unwrap_or_else(|| "digest_bundle".into());
    VerificationError::new(
        ErrorCode::AppxDigestMismatch,
        Stage::PackageDigest,
        "MSIX/AppX signed package digest mismatch",
    )
    .detail("component", component)
    .detail(
        "digest",
        DigestReport {
            algorithm: hash.algorithm(),
            expected: hex(expected),
            computed: hex(computed),
        },
    )
}
pub(crate) fn validate(
    appx: &Appx<'_>,
    hash: Hash,
    components: Vec<AppxComponentReport>,
) -> Result<Box<AppxReport>> {
    described(appx, Some(hash), components)
}
/// What [`validate`] checks of a package but for its signature, which a
/// catalog's stands in for (CAT-007).
pub(crate) fn structure(appx: &Appx<'_>) -> Result<Box<AppxReport>> {
    described(appx, None, Vec::new())
}
/// `signed` is the digest algorithm of the package's signature, which its
/// block map must share.
fn described(
    appx: &Appx<'_>,
    signed: Option<Hash>,
    components: Vec<AppxComponentReport>,
) -> Result<Box<AppxReport>> {
    appx.content_types().map_err(VerificationError::from)?;
    let (identity, packages) = if appx.is_bundle() {
        appx.bundle_identity().map_err(VerificationError::from)?
    } else {
        (
            appx.identity().map_err(VerificationError::from)?,
            Vec::new(),
        )
    };
    let block_map = tagged(block_map(appx, signed, &packages), Stage::BlockMap)?;
    let catalog = appx
        .code_integrity_catalog()
        .map_err(VerificationError::from)?
        .map(|b| AppxCatalogReport {
            sha256: hex(&Hash::Sha256.digest(&b)),
            signature_verified: false,
        });
    Ok(Box::new(AppxReport {
        kind: if appx.is_bundle() {
            AppxKind::Bundle
        } else {
            AppxKind::Package
        },
        identity: AppxIdentity {
            name: identity.name,
            publisher: identity.publisher,
            version: identity.version,
            processor_architecture: identity.processor_architecture.map(architecture),
            resource_id: identity.resource_id,
        },
        block_map,
        components,
        code_integrity_catalog: catalog,
        bundle_packages: None,
    }))
}
pub(crate) fn publisher(
    report: &AppxReport,
    cert: &crate::report::DecodedCertificate,
) -> Result<()> {
    let publisher = &report.identity.publisher;
    // Parsing the manifest already admitted the Publisher by its schema.
    let name =
        crate::parse::appx::publisher_name(publisher, crate::parse::appx::Keywords::Admitted)?;
    if canonical_publisher(&name) != canonical(&cert.tbs_certificate.subject) {
        return Err(VerificationError::new(
            ErrorCode::AppxPublisherMismatch,
            Stage::Appx,
            "manifest Publisher does not match the signing certificate subject",
        )
        .detail("publisher", quoted::text(publisher))
        .about(cert)
        .into());
    }
    Ok(())
}
fn block_map(
    appx: &Appx<'_>,
    signature_hash: Option<Hash>,
    packages: &[BundlePackage<'_>],
) -> Result<AppxBlockMapReport> {
    let bytes = appx.block_map_bytes().map_err(|e| e.inner)?;
    let map = BlockMap::parse(&bytes).map_err(|e| e.inner)?;
    let hash = match map.hash_method().map_err(|e| e.inner)? {
        "http://www.w3.org/2001/04/xmlenc#sha256" => Hash::Sha256,
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => Hash::Sha384,
        "http://www.w3.org/2001/04/xmlenc#sha512" => Hash::Sha512,
        _ => {
            return Err(VerificationError::new(
                ErrorCode::UnsupportedAlgorithm,
                Stage::BlockMap,
                "unsupported block-map hash method",
            )
            .into());
        }
    };
    ensure!(
        signature_hash.is_none_or(|signed| signed == hash),
        "block-map and signed package digest algorithms differ"
    );
    let expected = appx.payload_parts(packages);
    let files = map.files();
    ensure!(
        files.len() == expected.len(),
        "block map must cover every payload part exactly once"
    );
    let mut blocks_verified = 0;
    let mut total = 0;
    for (file, e) in files.into_iter().zip(&expected) {
        let blocks = file.check_part(e)?;
        let data = e.read(64 * 1024 * 1024)?;
        let mut compressed_sizes = Vec::new();
        for (index, (block, content)) in blocks.into_iter().zip(data.chunks(65536)).enumerate() {
            let expected = block.hash().map_err(|e| e.inner)?;
            ensure!(
                expected.len() == hash.digest(b"").len(),
                "block-map digest length mismatch"
            );
            let computed = hash.digest(content);
            if expected != computed {
                return Err(VerificationError::new(
                    ErrorCode::BlockHashMismatch,
                    Stage::BlockMap,
                    "package payload block does not match the signed block map",
                )
                .detail("file", quoted::text(&e.name))
                .detail("block", index)
                .detail(
                    "digest",
                    DigestReport {
                        algorithm: hash.algorithm(),
                        expected: hex(&expected),
                        computed: hex(&computed),
                    },
                )
                .into());
            }
            if let Some(size) = block.check_compression(e.method)? {
                compressed_sizes.push(size);
            }
            blocks_verified += 1;
        }
        if e.method == 8 {
            crate::parse::appx::check_compressed_blocks(e, &compressed_sizes)?;
        }
        total += e.size;
    }
    Ok(AppxBlockMapReport {
        algorithm: hash.algorithm(),
        files_verified: expected.len(),
        blocks_verified,
        uncompressed_bytes: total,
    })
}
/// The report's name for a parsed architecture; exhaustive, so one added to
/// the parser fails to compile until it is mapped.
pub(crate) fn architecture(value: crate::parse::AppxArchitecture) -> AppxArchitecture {
    use crate::parse::AppxArchitecture as P;
    match value {
        P::Neutral => AppxArchitecture::Neutral,
        P::X86 => AppxArchitecture::X86,
        P::X64 => AppxArchitecture::X64,
        P::Arm => AppxArchitecture::Arm,
        P::Arm64 => AppxArchitecture::Arm64,
    }
}

// A value it cannot decode is written `<tag>:<hex>`, the tag in `der`'s
// `Debug` spelling it had before the report's `asn1_tag` became a
// documented value (LIB-T015), so that change left every match as it
// was; APPX-T008 replaces the spelling with a mismatch.
pub(crate) fn canonical(name: &Name) -> Vec<Vec<(String, String)>> {
    let rdns = name.0.iter().map(|rdn| {
        let attributes = rdn.0.iter();
        attributes.map(|a| (a.oid.as_bytes(), &a.value)).collect()
    });
    keyed(rdns)
}

/// [`canonical`] of a manifest's Publisher.
fn canonical_publisher(name: &x509_cert::name::Name) -> Vec<Vec<(String, String)>> {
    let rdns = name.0.iter().map(|rdn| {
        let attributes = rdn.0.iter();
        attributes.map(|a| (a.oid.as_bytes(), &a.value)).collect()
    });
    keyed(rdns)
}

/// The type and the value of each attribute of each RDN.
fn keyed<'a>(
    rdns: impl Iterator<Item = Vec<(&'a [u8], &'a ::der::Any)>>,
) -> Vec<Vec<(String, String)>> {
    use ::der::Tagged;
    rdns.map(|rdn| {
        let mut v: Vec<_> = rdn
            .iter()
            .map(|(oid, value)| {
                let (tag, raw) = (value.tag(), value.value());
                // A UniversalString is held under a placeholder tag
                // (PATH-034) that is not what the file holds: it is
                // written as the tag it is, in the same spelling.
                let spelled = if crate::universal_string::is_placeholder(tag) {
                    "Tag(0x1c: UniversalString)".into()
                } else {
                    format!("{tag:?}")
                };
                (
                    crate::oid::dotted(oid),
                    crate::report::attribute_text(tag, raw)
                        .unwrap_or_else(|| format!("{spelled}:{}", hex(raw))),
                )
            })
            .collect();
        v.sort();
        v
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(
            Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
                .join("tests/fixtures")
                .join(name),
        )
        .unwrap()
    }
    /// PATH-034: a UniversalString subject is not text to the Publisher check
    /// (APPX-T008 decides what it is), and its key is spelled with the tag it
    /// is, not the placeholder tag it is held under: a Publisher written with
    /// that tag's spelling matches nothing.
    #[test]
    fn a_universal_string_subject_is_keyed_by_its_own_tag_not_the_placeholder() {
        let name = crate::universal_string::name_from_der(&[
            0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x1c, 0x01, 0x61,
        ])
        .err();
        // One octet is no whole character: the name does not decode.
        assert!(name.is_some());
        let universal = crate::universal_string::name_from_der(&[
            0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x1c, 0x04, 0, 0, 0,
            b'a',
        ])
        .unwrap();
        let key = canonical(&universal);
        assert_eq!(
            key,
            vec![vec![(
                "2.5.4.3".to_string(),
                "Tag(0x1c: UniversalString):00000061".to_string()
            )]]
        );
        assert!(!format!("{key:?}").contains("PRIVATE"));
    }
    /// PATH-033: a Publisher attribute type is compared by its octets, so `55 04
    /// 90 80 80 80 03` (2.5.4.4294967299, which const-oid prints as
    /// commonName) is not commonName: a certificate whose subject has it does not
    /// match `CN=...`.
    #[test]
    fn a_wide_arc_attribute_type_is_not_the_common_name_const_oid_prints() {
        use crate::x509_model::{AttributeTypeAndValue, RelativeDistinguishedName};
        use ::der::{Any, Tag, asn1::ObjectIdentifier};
        let name = |id: &[u8]| {
            Name::from(vec![
                RelativeDistinguishedName::try_from(vec![AttributeTypeAndValue {
                    oid: ObjectIdentifier::from_bytes(id).unwrap().into(),
                    value: Any::new(Tag::Utf8String, b"Contoso".as_slice()).unwrap(),
                }])
                .unwrap(),
            ])
        };
        let common_name = name(&[0x55, 0x04, 0x03]);
        let wide = name(&[0x55, 0x04, 0x90, 0x80, 0x80, 0x80, 0x03]);
        assert_ne!(common_name, wide);
        assert_eq!(common_name.to_string(), "CN=Contoso");
        assert_ne!(canonical(&common_name), canonical(&wide));
    }

    #[test]
    fn payload_faults_preserve_signature_math_and_isolate_axpc() {
        for (good, bad) in [
            ("good.msix", "bad-appx-payload.msix"),
            (
                "appx-independent-jsign.msix",
                "bad-appx-independent-payload.msix",
            ),
        ] {
            let good_bytes = fixture(good);
            let bad_bytes = fixture(bad);
            let good = Appx::parse(&good_bytes).unwrap();
            let bad = Appx::parse(&bad_bytes).unwrap();
            assert_eq!(good.signature(), bad.signature());
            let signature = bad.signature().to_vec();
            let sd = crate::cms::SignedData::parse(&signature).unwrap();
            sd.verify(sd.signers[0], false).unwrap();
            let (hash, expected, _) = sd.appx_digest().unwrap();
            assert_eq!(digests(&good, hash).unwrap().0, expected);
            let computed = digests(&bad, hash).unwrap().0;
            assert_ne!(computed, expected);
            let error = mismatch(expected, &computed, hash);
            assert_eq!(error.code, ErrorCode::AppxDigestMismatch);
            assert_eq!(error.details()["component"], "AXPC");
        }
    }
    #[test]
    fn signed_invalid_metadata_is_not_a_container_or_setup_failure() {
        for (name, code) in [
            ("bad-appx-block-hash.msix", ErrorCode::BlockHashMismatch),
            ("bad-appx-compressed-size.msix", ErrorCode::InvalidAppx),
        ] {
            let bytes = fixture(name);
            let package = Appx::parse(&bytes).unwrap();
            let signature = package.signature().to_vec();
            let sd = crate::cms::SignedData::parse(&signature).unwrap();
            sd.verify(sd.signers[0], false).unwrap();
            let (hash, expected, _) = sd.appx_digest().unwrap();
            assert_eq!(digests(&package, hash).unwrap().0, expected);
            let error = validate(&package, hash, digests(&package, hash).unwrap().1).unwrap_err();
            assert_eq!(
                error.downcast_ref::<VerificationError>().unwrap().code,
                code
            );
        }
        let bytes = fixture("bad-appx-publisher.msix");
        let package = Appx::parse(&bytes).unwrap();
        let signature = package.signature().to_vec();
        let sd = crate::cms::SignedData::parse(&signature).unwrap();
        let signer = sd.verify(sd.signers[0], false).unwrap();
        let (hash, expected, _) = sd.appx_digest().unwrap();
        assert_eq!(digests(&package, hash).unwrap().0, expected);
        let report = validate(&package, hash, digests(&package, hash).unwrap().1).unwrap();
        let error = publisher(&report, signer.cert).unwrap_err();
        assert_eq!(
            error.downcast_ref::<VerificationError>().unwrap().code,
            ErrorCode::AppxPublisherMismatch
        );
    }
    /// APPX-002: the block map names the algorithm of the signed digest, or it
    /// is refused before a block is hashed.
    #[test]
    fn a_block_map_of_another_algorithm_than_the_signature_is_refused() {
        for (name, own) in [
            ("good.msix", Hash::Sha256),
            ("good-appx-sha384.msix", Hash::Sha384),
            ("good-appx-sha512.msix", Hash::Sha512),
        ] {
            let bytes = fixture(name);
            let package = Appx::parse(&bytes).unwrap();
            for signed in [Hash::Sha256, Hash::Sha384, Hash::Sha512] {
                let components = digests(&package, signed).unwrap().1;
                let result = validate(&package, signed, components);
                if signed == own {
                    result.unwrap();
                    continue;
                }
                let error = result.unwrap_err();
                let error = error.downcast_ref::<VerificationError>().unwrap();
                assert_eq!(
                    (error.code, error.stage),
                    (ErrorCode::InvalidAppx, Stage::BlockMap)
                );
                assert_eq!(
                    error.message,
                    "block-map and signed package digest algorithms differ"
                );
            }
        }
    }
    /// LIB-T015 pin: the Publisher comparison writes a signer attribute it
    /// cannot decode as `<tag>:<hex>`, in the spelling it had before the
    /// report's `asn1_tag` became a documented value, so changing that value
    /// changes no match. The first publisher matching is the defect APPX-T008
    /// removes; its fix flips that row to `false`.
    #[test]
    fn publisher_match_of_an_undecoded_signer_attribute_is_unchanged() {
        use crate::x509_model::AttributeTypeAndValue;
        use crate::x509_model::RelativeDistinguishedName;
        use ::der::{Any, Tag, asn1::SetOfVec};
        let bytes = fixture("appx-independent-signtool.msix");
        let package = Appx::parse(&bytes).unwrap();
        let signature = package.signature().to_vec();
        let sd = crate::cms::SignedData::parse(&signature).unwrap();
        let signer = sd.verify(sd.signers[0], false).unwrap();
        let (hash, _, _) = sd.appx_digest().unwrap();
        let mut report = validate(&package, hash, digests(&package, hash).unwrap().1).unwrap();
        let mut cert: crate::x509_model::Certificate = (**signer.cert).clone();
        cert.tbs_certificate.subject = "CN=Pin".parse().unwrap();
        cert.tbs_certificate
            .subject
            .0
            .push(RelativeDistinguishedName(
                SetOfVec::try_from(vec![AttributeTypeAndValue {
                    oid: "1.2.3.4".parse().unwrap(),
                    value: Any::new(Tag::OctetString, b"ab".to_vec()).unwrap(),
                }])
                .unwrap(),
            ));
        let cert = crate::report::DecodedCertificate::from_certificate(cert);
        for (spelled, matches) in [
            ("OID.1.2.3.4=Tag(0x04: OCTET STRING):6162, CN=Pin", true),
            ("OID.1.2.3.4=octet_string:6162, CN=Pin", false),
            ("OID.1.2.3.4=ab, CN=Pin", false),
            ("OID.1.2.3.4=6162, CN=Pin", false),
        ] {
            report.identity.publisher = spelled.into();
            let result = publisher(&report, &cert);
            assert_eq!(result.is_ok(), matches, "{spelled}");
            if let Err(error) = result {
                assert_eq!(
                    error.downcast_ref::<VerificationError>().unwrap().code,
                    ErrorCode::AppxPublisherMismatch,
                    "{spelled}"
                );
            }
        }
    }
    #[test]
    fn independent_signtool_checks_zip64_components_and_every_payload_block() {
        let bytes = fixture("appx-independent-signtool.msix");
        let package = Appx::parse(&bytes).unwrap();
        let signature = package.signature().to_vec();
        let sd = crate::cms::SignedData::parse(&signature).unwrap();
        let signer = sd.verify(sd.signers[0], false).unwrap();
        let (hash, expected, _) = sd.appx_digest().unwrap();
        assert_eq!(digests(&package, hash).unwrap().0, expected);
        let report = validate(&package, hash, digests(&package, hash).unwrap().1).unwrap();
        publisher(&report, signer.cert).unwrap();
        assert_eq!(report.block_map.files_verified, 5);
        assert_eq!(report.block_map.blocks_verified, 5);
        assert_eq!(
            report
                .components
                .iter()
                .map(|c| c.component.as_str())
                .collect::<Vec<_>>(),
            ["AXPC", "AXCD", "AXCT", "AXBM"]
        );
    }
    #[test]
    fn bundle_faults_retain_valid_outer_signature_and_digest_math() {
        for fault in [
            "offset",
            "size",
            "duplicate",
            "missing",
            "orphan",
            "orphan-other",
            "architecture",
            "version",
            "name",
            "namespace",
            "unknown",
            "empty",
            "compressed",
            "child-digest",
            "child-signature",
            "child-unsigned",
            "child-timestamp",
            "different-signer",
            "nested-bundle",
            "block-hash",
            "content-types",
            "stub",
            "flat",
            "resource-id",
            "resource-type",
            "architecture-default",
            "package-child",
            "package-ctype",
            "child-crc",
            "resource-boolean",
        ] {
            let bytes = fixture(&format!("bad-appxbundle-{fault}.msixbundle"));
            let appx = Appx::parse(&bytes).unwrap();
            assert!(appx.is_bundle());
            let signature = appx.signature().to_vec();
            let sd = crate::cms::SignedData::parse(&signature).unwrap();
            let (hash, expected, bundle) = sd.appx_digest().unwrap();
            assert!(bundle);
            sd.verify(sd.signers[0], false).unwrap();
            assert_eq!(digests(&appx, hash).unwrap().0, expected, "{fault}");
        }
    }
    #[test]
    fn independent_bundle_payload_fault_retains_the_original_signature() {
        let good_bytes = fixture("appxbundle-independent-jsign.msixbundle");
        let bad_bytes = fixture("bad-appxbundle-independent-payload.msixbundle");
        let good = Appx::parse(&good_bytes).unwrap();
        let bad = Appx::parse(&bad_bytes).unwrap();
        assert_eq!(good.signature(), bad.signature());
        let signature = bad.signature().to_vec();
        let sd = crate::cms::SignedData::parse(&signature).unwrap();
        sd.verify(sd.signers[0], false).unwrap();
        let (hash, expected, bundle) = sd.appx_digest().unwrap();
        assert!(bundle);
        let computed = digests(&bad, hash).unwrap().0;
        assert_ne!(computed, expected);
        assert_eq!(
            mismatch(expected, &computed, hash).details()["component"],
            "AXPC"
        );
    }
    #[test]
    fn domain_fields_and_explicit_library_api_are_format_specific() {
        let mut roots = crate::TrustStore::default();
        roots.add_roots(&fixture("root.der")).unwrap();
        roots.add_crl(&fixture("good.crl")).unwrap();
        let options = crate::VerifyOptions {
            trust: Some(&roots),
            check_revocation: true,
            allow_sha1: false,
            require_critical_tsa_eku: false,
            allow_countersignature_content_type: false,
            now: 1_800_000_000,
            signatures: crate::domain::SignaturePolicy::All,
        };
        let bytes = fixture("good.msix");
        for report in [
            crate::verify(&bytes, &options).unwrap(),
            crate::verify_appx(&bytes, &options).unwrap(),
        ] {
            let appx = report.appx.as_ref().unwrap();
            assert_eq!(appx.identity.publisher, "CN=rssig test publisher");
            assert_eq!(appx.block_map.files_verified, 2);
            assert_eq!(appx.block_map.blocks_verified, 2);
            assert!(report.rdp.is_none());
            for c in &appx.components {
                assert_eq!(c.digest.expected, c.digest.computed);
                assert_eq!(c.digest.expected.len(), 64);
            }
            let value = serde_json::to_value(report.answer(crate::Include::none())).unwrap();
            assert_eq!(value["format"], "appx_authenticode");
            assert!(value.pointer("/signatures/0/digests/image").is_none());
            let roundtrip: crate::domain::Answer = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(serde_json::to_value(roundtrip).unwrap(), value);
            let mut without_kind = value.clone();
            without_kind["appx"].as_object_mut().unwrap().remove("kind");
            let err = serde_json::from_value::<crate::domain::Answer>(without_kind).unwrap_err();
            assert!(err.to_string().contains("missing field `kind`"), "{err}");
        }
        let bytes = fixture("good-appx-catalog.msix");
        let report = crate::verify_appx(&bytes, &options).unwrap();
        assert!(
            !report
                .appx
                .unwrap()
                .code_integrity_catalog
                .unwrap()
                .signature_verified
        );
        let rejection = crate::verify_appx(b"MZ", &options).unwrap_err();
        let value = serde_json::to_value(rejection.error()).unwrap();
        assert_eq!(value["code"], "invalid_appx");
        assert_eq!(value["stage"], "appx");
        assert!(has_extension(Path::new("P.MSIX")));
        assert!(has_extension(Path::new("P.APPX")));
        assert!(!has_extension(Path::new("P.zip")));
    }
}
