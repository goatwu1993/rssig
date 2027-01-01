use crate::domain::{ErrorCode, Stage, VerificationError};
use crate::parse::{
    CertificateLimit,
    catalog::{self, CTL},
};
use crate::report::DecodedCertificate;
use crate::trust::NameDigest;
use crate::{
    crypto::{self, Hash},
    der::{self, Node},
};
use ::der::{Decode, Encode};
use alloc::{sync::Arc, vec::Vec};
use anyhow::{Context, Result, ensure};

pub(crate) const DATA: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 7, 1];
#[cfg(all(test, feature = "verify"))]
pub(crate) use crate::parse::cms::SIGNED_DATA;
pub(crate) const INDIRECT: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 2, 1, 4];
const PE_IMAGE: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 2, 1, 15];
pub(crate) const CONTENT_TYPE: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 3];
const MESSAGE_DIGEST: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 4];
const SIGNING_TIME: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 5];
pub(crate) const NESTED: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 2, 4, 1];
pub(crate) const RFC3161: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 3, 3, 1];
pub(crate) const CMS_TIMESTAMP: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 16, 2, 14];
pub(crate) const COUNTERSIGN: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 6];
pub(crate) const SIGNING_CERTIFICATE: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 16, 2, 12];
pub(crate) const SIGNING_CERTIFICATE_V2: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 16, 2, 47];
pub(crate) const TST_INFO: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 16, 1, 4];

pub(crate) struct SignedData<'a> {
    pub content: Node<'a>,
    pub content_type: &'a [u8],
    pub certs: Vec<DecodedCertificate>,
    pub unverified_certificate_choices: Vec<crate::domain::UnverifiedCertificateChoice>,
    pub signers: Vec<Node<'a>>,
    digest_algorithms: Vec<Hash>,
}
pub(crate) struct Signer<'a, 'c> {
    pub hash: Hash,
    pub cert: &'c DecodedCertificate,
    pub signature: &'a [u8],
    pub unsigned: Vec<(Vec<u8>, Vec<Node<'a>>)>,
    pub signed: Vec<(Vec<u8>, Vec<Node<'a>>)>,
    /// What CMS-023 says of this signer's attributes. The caller fails for it
    /// after the signature's timestamp and both certificate paths, so that
    /// under `--signatures any` it spares no work a limit would have refused.
    pub guarded: Result<()>,
}

pub(crate) fn algorithm(node: Node<'_>) -> Result<Hash> {
    let fields = crate::parse::cms::algorithm_fields(node, "invalid AlgorithmIdentifier")?;
    if fields.len() == 2 {
        ensure!(
            fields[1].tag == 5 && fields[1].body.is_empty(),
            "unsupported digest parameters"
        );
    }
    Hash::from_oid(fields[0].body)
}

impl<'a> SignedData<'a> {
    /// An Authenticode SignedData (CMS-010, owner, CMS-T010): read as
    /// `parse_timestamp_token` reads it, but only at version 1, as
    /// Microsoft's Authenticode profile sets, never at the 3, 4 or 5 RFC 5652
    /// derives from SpcIndirectDataContent and the certificate and revocation
    /// choices. Every Authenticode signature, primary or nested, in every
    /// format, is read with it (`verify_signature`); only an RFC 3161 token
    /// takes another version.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        Self::parse_versioned(bytes, true)
    }

    /// An RFC 3161 timestamp token's SignedData: attached, of version 1 or
    /// of the version RFC 5652 derives from its content and its certificate
    /// and revocation choices, 3, 4 beside a version 2 attribute
    /// certificate, 5 beside an other certificate or revocation choice
    /// (CMS-010). An
    /// Authenticode SignedData takes only version 1 and is read with `parse`.
    pub fn parse_timestamp_token(bytes: &'a [u8]) -> Result<Self> {
        Self::parse_versioned(bytes, false)
    }

    /// `parse` when `authenticode` is set, else `parse_timestamp_token`. The
    /// version is checked once the envelope is framed and before its digest
    /// algorithms are interpreted, so an Authenticode SignedData of version 3
    /// is `malformed_cms` as one of version 9 is, whatever its digest
    /// algorithms (`the_version_is_checked_before_the_digest_algorithms`).
    fn parse_versioned(bytes: &'a [u8], authenticode: bool) -> Result<Self> {
        let parsed = crate::parse::SignedData::parse_inner(bytes)?;
        ensure!(
            !authenticode || parsed.version.body == [1],
            "unsupported Authenticode SignedData version"
        );
        let cms_version = if parsed.certificate_choices().iter().any(|c| c.tag() == 0xa3)
            || parsed
                .revocation_choices_der()
                .iter()
                .any(|c| c.first() == Some(&0xa1))
        {
            5
        } else if parsed.certificate_choices().iter().any(|c| c.tag() == 0xa2) {
            4
        } else {
            3
        };
        ensure!(
            parsed.version.body == [1] || parsed.version.body == [cms_version],
            "unsupported attached SignedData version"
        );
        let digest_algorithms = parsed
            .digest_algorithms()
            .iter()
            .map(|a| algorithm(a.node))
            .collect::<Result<Vec<_>>>()?;
        let content_type = parsed.content_type_bytes;
        let mut content = parsed
            .content
            .context("missing attached SignedData content")?
            .expect(if content_type == TST_INFO { 4 } else { 0x30 })?;
        // RFC 5652 wraps TSTInfo in an OCTET STRING; legacy Authenticode uses ANY.
        if content.tag == 4 {
            content = der::one(content.body, 0x30)?;
        }
        ensure!(!parsed.signer_infos().is_empty(), "invalid signer count");
        let signers = parsed
            .signer_infos()
            .iter()
            .map(|bytes| der::one(bytes, 0x30))
            .collect::<Result<_>>()?;
        let (certs, unverified_certificate_choices) = certificate_candidates(parsed);
        Ok(Self {
            content,
            content_type,
            certs,
            unverified_certificate_choices,
            signers,
            digest_algorithms,
        })
    }

    pub fn verify(&self, signer: Node<'a>, allow_sha1: bool) -> Result<Signer<'a, '_>> {
        // Authenticode hashes the contents of the sequence, and so does a
        // catalog (CAT-002); RFC 3161 hashes its full encoding.
        let content = if [INDIRECT, CTL].contains(&self.content_type) {
            self.content.body
        } else {
            self.content.full
        };
        self.verify_signer(signer, content, self.content_type, allow_sha1)
    }

    pub fn verify_signer(
        &self,
        signer: Node<'a>,
        content: &[u8],
        content_type: &[u8],
        allow_sha1: bool,
    ) -> Result<Signer<'a, '_>> {
        verify_signer_inner(
            &self.certs,
            &self.digest_algorithms,
            signer,
            &Content::new(content),
            Expected::Content(content_type),
            allow_sha1,
            false,
        )
    }

    pub fn image_digest(&self) -> Result<(Hash, &'a [u8])> {
        ensure!(
            self.content_type == INDIRECT,
            "not an Authenticode signature"
        );
        let indirect = der::fields(self.content, 2)?;
        let data = indirect[0].expect(0x30)?.children()?;
        ensure!(
            !data.is_empty() && der::oid(data[0], PE_IMAGE),
            "not a PE image signature"
        );
        self.indirect_digest()
    }
    pub fn cab_digest(&self) -> Result<(Hash, &'a [u8])> {
        ensure!(
            self.content_type == INDIRECT,
            "not a CAB Authenticode signature"
        );
        let indirect = der::fields(self.content, 2)?;
        let data = indirect[0].expect(0x30)?.children()?;
        ensure!(
            (1..=2).contains(&data.len())
                && der::oid(data[0], &[43, 6, 1, 4, 1, 130, 55, 2, 1, 25]),
            "not a CAB signature"
        );
        self.indirect_digest()
    }
    /// CMS-018: an Authenticode SignedData names one digest algorithm, that
    /// of its one signer (`signer`, CMS-017), and its SpcIndirectDataContent
    /// digests the file (`content`) with the same algorithm. A catalog's
    /// trust list digests no file (`None`).
    pub fn authenticode_digest_algorithms(
        &self,
        signer: Hash,
        content: Option<Hash>,
    ) -> Result<()> {
        ensure!(
            self.digest_algorithms == [signer],
            "Authenticode SignedData digestAlgorithms must hold the signer's digest algorithm alone"
        );
        ensure!(
            content.is_none_or(|content| content == signer),
            "Authenticode signed content digest algorithm must be the signer's"
        );
        Ok(())
    }
    /// Read the trust list of a security catalog, and give `each` the digest
    /// of every member (CAT-003).
    pub(crate) fn catalog_members(
        &self,
        each: &mut dyn FnMut(catalog::MemberDigest<'a>),
    ) -> Result<()> {
        ensure!(self.content_type == CTL, "not a security catalog signature");
        catalog::read(self.content, each).context("catalog trust list")
    }
    fn indirect_digest(&self) -> Result<(Hash, &'a [u8])> {
        let indirect = der::fields(self.content, 2)?;
        let digest = der::fields(indirect[1].expect(0x30)?, 2)?;
        Ok((algorithm(digest[0])?, digest[1].expect(4)?.body))
    }

    pub fn script_digest(&self) -> Result<(Hash, &'a [u8])> {
        ensure!(
            self.content_type == INDIRECT,
            "not a PowerShell Authenticode signature"
        );
        let indirect = der::fields(self.content, 2)?;
        let data = der::fields(indirect[0].expect(0x30)?, 2)?;
        ensure!(
            der::oid(data[0], &[43, 6, 1, 4, 1, 130, 55, 2, 1, 30]),
            "invalid PowerShell SIP type"
        );
        let sip = der::fields(data[1].expect(0x30)?, 7)?;
        ensure!(
            sip[0].expect(2)?.body == [1, 0, 0],
            "unsupported PowerShell SIP version"
        );
        ensure!(
            sip[1].expect(4)?.body
                == [
                    0x1f, 0xcc, 0x3b, 0x60, 0x59, 0x4b, 0x08, 0x4e, 0xb7, 0x24, 0xd2, 0xc6, 0x29,
                    0x7e, 0xf3, 0x51
                ],
            "invalid PowerShell SIP UUID"
        );
        for reserved in &sip[2..] {
            ensure!(
                reserved.expect(2)?.body == [0],
                "invalid PowerShell SIP reserved field"
            );
        }
        self.indirect_digest()
    }

    pub fn navx_digest(&self) -> Result<(Hash, &'a [u8])> {
        ensure!(
            self.content_type == INDIRECT,
            "not a NAVX Authenticode signature"
        );
        let indirect = der::fields(self.content, 2)?;
        let data = der::fields(indirect[0].expect(0x30)?, 2)?;
        ensure!(
            der::oid(data[0], &[43, 6, 1, 4, 1, 130, 55, 2, 1, 30]),
            "invalid NAVX SIP type"
        );
        let sip = der::fields(data[1].expect(0x30)?, 7)?;
        ensure!(
            sip[0].expect(2)?.body == [1],
            "unsupported NAVX SIP version"
        );
        // NAVX-003: the UUID is not compared; Microsoft's own files hold
        // no fixed one.
        ensure!(sip[1].expect(4)?.body.len() == 16, "invalid NAVX SIP UUID");
        for reserved in &sip[2..] {
            ensure!(
                reserved.expect(2)?.body == [0],
                "invalid NAVX SIP reserved field"
            );
        }
        self.indirect_digest()
    }

    pub fn wsh_digest(&self, kind: crate::wsh::Kind) -> Result<(Hash, &'a [u8])> {
        ensure!(
            self.content_type == INDIRECT,
            "not a WSH Authenticode signature"
        );
        let indirect = der::fields(self.content, 2)?;
        let data = der::fields(indirect[0].expect(0x30)?, 2)?;
        ensure!(
            der::oid(data[0], &[43, 6, 1, 4, 1, 130, 55, 2, 1, 30]),
            "invalid WSH SIP type"
        );
        let sip = der::fields(data[1].expect(0x30)?, 7)?;
        ensure!(sip[0].expect(2)?.body == [1], "unsupported WSH SIP version");
        ensure!(
            sip[1].expect(4)?.body == kind.uuid(),
            "invalid WSH SIP UUID"
        );
        for reserved in &sip[2..] {
            ensure!(
                reserved.expect(2)?.body == [0],
                "invalid WSH SIP reserved field"
            );
        }
        self.indirect_digest()
    }

    #[cfg(feature = "appx")]
    pub fn appx_digest(&self) -> Result<(Hash, &'a [u8], bool)> {
        ensure!(
            self.content_type == INDIRECT,
            "not an MSIX/AppX Authenticode signature"
        );
        let indirect = der::fields(self.content, 2)?;
        let data = der::fields(indirect[0].expect(0x30)?, 2)?;
        ensure!(
            der::oid(data[0], &[43, 6, 1, 4, 1, 130, 55, 2, 1, 30]),
            "invalid MSIX/AppX SIP type"
        );
        let sip = der::fields(data[1].expect(0x30)?, 7)?;
        ensure!(
            sip[0].expect(2)?.body == [1, 1, 0, 0],
            "unsupported MSIX/AppX SIP version"
        );
        let uuid = sip[1].expect(4)?.body;
        let is_bundle = if uuid
            == [
                0x4b, 0xdf, 0xc5, 0x0a, 7, 0xce, 0xe2, 0x4d, 0xb7, 0x6e, 0x23, 0xc8, 0x39, 0xa0,
                0x9f, 0xd1,
            ] {
            false
        } else {
            ensure!(
                uuid == [
                    0xb3, 0x58, 0x5f, 0x0f, 0xde, 0xaa, 0x9a, 0x4b, 0xa4, 0x34, 0x95, 0x74, 0x2d,
                    0x92, 0xec, 0xeb,
                ],
                "unsupported MSIX/AppX SIP UUID"
            );
            true
        };
        for value in &sip[2..] {
            ensure!(
                value.expect(2)?.body == [0],
                "invalid MSIX/AppX SIP reserved field"
            );
        }
        let (hash, digest) = self.indirect_digest()?;
        if hash == Hash::Sha1 {
            return Err(VerificationError::new(
                ErrorCode::UnsupportedAlgorithm,
                Stage::PackageDigest,
                "MSIX/AppX requires SHA-256, SHA-384, or SHA-512",
            )
            .into());
        }
        let width = hash.digest(b"").len() + 4;
        ensure!(
            digest.starts_with(b"APPX") && [4 + 4 * width, 4 + 5 * width].contains(&digest.len()),
            "invalid MSIX/AppX digest bundle size"
        );
        for (i, name) in [b"AXPC", b"AXCD", b"AXCT", b"AXBM", b"AXCI"]
            .iter()
            .take((digest.len() - 4) / width)
            .enumerate()
        {
            ensure!(
                &digest[4 + i * width..8 + i * width] == *name,
                "unknown, duplicate, or reordered MSIX/AppX digest component"
            );
        }
        Ok((hash, digest, is_bundle))
    }

    pub fn package_digest(&self) -> Result<(Hash, &'a [u8])> {
        ensure!(
            self.content_type == INDIRECT,
            "not an MSI Authenticode signature"
        );
        let indirect = der::fields(self.content, 2)?;
        let data = der::fields(indirect[0].expect(0x30)?, 2)?;
        ensure!(
            der::oid(data[0], &[43, 6, 1, 4, 1, 130, 55, 2, 1, 30]),
            "invalid MSI SIP type"
        );
        let sip = der::fields(data[1].expect(0x30)?, 7)?;
        ensure!(
            matches!(sip[0].expect(2)?.body, [1] | [2]),
            "unsupported MSI SIP version"
        );
        ensure!(
            sip[1].expect(4)?.body
                == [
                    0xf1, 0x10, 0x0c, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46
                ],
            "invalid MSI SIP UUID"
        );
        for reserved in &sip[2..] {
            ensure!(
                reserved.expect(2)?.body == [0],
                "invalid MSI SIP reserved field"
            );
        }
        self.indirect_digest()
    }

    pub fn page_hashes(&self) -> Result<Option<(Hash, &'a [u8])>> {
        page_hashes(self.content)
    }
}

/// Read the trust list of the security catalog `bytes` to its end (CAT-003),
/// signed or not. Of the rest of its SignedData the form is read, each
/// certificate's too, and nothing is verified.
pub(crate) fn read_catalog(bytes: &[u8]) -> Result<()> {
    let parsed = crate::parse::SignedData::parse_inner(bytes)?;
    let list = parsed.content.context("missing trust list")?;
    catalog::read(list, &mut |_| ()).context("catalog trust list")
}
/// The page hashes of a catalog's member, which only one of a PE has.
pub(crate) fn member_page_hashes(indirect: Node<'_>) -> Result<Option<(Hash, &[u8])>> {
    let data = der::fields(indirect, 2)?[0].expect(0x30)?.children()?;
    if data.first().is_some_and(|oid| der::oid(*oid, PE_IMAGE)) {
        page_hashes(indirect)
    } else {
        Ok(None)
    }
}

/// The page hashes a PE's SpcIndirectDataContent holds, if any (PE-002).
fn page_hashes(content: Node<'_>) -> Result<Option<(Hash, &[u8])>> {
    let indirect = der::fields(content, 2)?;
    let data = indirect[0].expect(0x30)?.children()?;
    ensure!(data.len() <= 2, "invalid SpcAttributePeImageData");
    if data.len() == 1 {
        return Ok(None);
    }
    let image = data[1].expect(0x30)?.children()?;
    ensure!(image.len() == 2, "invalid SpcPeImageData");
    image[0].expect(3)?;
    let link = der::one(image[1].expect(0xa0)?.body, 0xa1);
    // A file-name link [2] carries no page hashes.
    let mut bytes = image[1].body;
    let choice = der::take(&mut bytes)?;
    ensure!(bytes.is_empty(), "invalid SpcLink");
    if choice.tag == 0xa2 || choice.tag == 0x80 {
        return Ok(None);
    }
    let moniker = der::fields(link?, 2)?;
    const CLASS: &[u8] = &[
        0xa6, 0xb5, 0x86, 0xd5, 0xb4, 0xa1, 0x24, 0x66, 0xae, 5, 0xa2, 0x17, 0xda, 0x8e, 0x60, 0xd6,
    ];
    ensure!(
        moniker[0].expect(4)?.body == CLASS,
        "unknown SpcSerializedObject class"
    );
    let set = der::fields(der::one(moniker[1].expect(4)?.body, 0x31)?, 1)?;
    let attr = der::fields(set[0].expect(0x30)?, 2)?;
    let hash = if der::oid(attr[0], &[43, 6, 1, 4, 1, 130, 55, 2, 3, 1]) {
        Hash::Sha1
    } else if der::oid(attr[0], &[43, 6, 1, 4, 1, 130, 55, 2, 3, 2]) {
        Hash::Sha256
    } else {
        anyhow::bail!("unknown page hash algorithm");
    };
    let values = der::fields(attr[1].expect(0x31)?, 1)?;
    Ok(Some((hash, values[0].expect(4)?.body)))
}

pub(crate) type Attributes<'a> = Vec<(Vec<u8>, Vec<Node<'a>>)>;
fn attributes(node: Node<'_>) -> Result<Attributes<'_>> {
    let parsed = crate::parse::Attributes::from_node(node)?;
    // CMS-009: only these attributes may occur once, and a repeat is rejected.
    // RFC 5652 sections 11.1 to 11.3 limit contentType, messageDigest and
    // signingTime in the signed set; the nested-signature attribute is
    // rssig's own written choice. Any other OID, and a repeated countersignature
    // or timestamp attribute (rejected later by TSA-004), passes this rule;
    // which set an attribute may sit in is `check_placement`'s (CMS-019).
    let once: &[&[u8]] = if node.tag == 0xa0 {
        &[CONTENT_TYPE, MESSAGE_DIGEST, SIGNING_TIME]
    } else {
        &[NESTED]
    };
    for (index, attribute) in parsed.attributes().iter().enumerate() {
        ensure!(
            !once.contains(&attribute.oid_bytes)
                || !parsed.attributes()[..index]
                    .iter()
                    .any(|earlier| earlier.oid_bytes == attribute.oid_bytes),
            "duplicate CMS attribute"
        );
    }
    Ok(parsed
        .attributes()
        .iter()
        .map(|attr| {
            (
                attr.oid_bytes.to_vec(),
                attr.values().iter().map(|v| v.node).collect(),
            )
        })
        .collect())
}
/// CMS-019: RFC 5652 sections 11.1 to 11.3 allow contentType, messageDigest
/// and signingTime only among the signed attributes, and section 11.4 a
/// countersignature only among the unsigned ones. `signed` names the set
/// `attrs` was read from. Only the verifier applies this: a misplaced
/// attribute fails its own SignerInfo, and `nested_signatures` still reads
/// the nested signatures beside it (POLICY-001).
fn check_placement(attrs: &Attributes<'_>, signed: bool) -> Result<()> {
    const SIGNED_ONLY: [(&[u8], &str); 3] = [
        (CONTENT_TYPE, "contentType"),
        (MESSAGE_DIGEST, "messageDigest"),
        (SIGNING_TIME, "signingTime"),
    ];
    for (oid, _) in attrs {
        if signed {
            ensure!(
                oid != COUNTERSIGN,
                "countersignature must be an unsigned attribute"
            );
        } else if let Some((_, name)) = SIGNED_ONLY.iter().find(|(only, _)| oid == only) {
            anyhow::bail!("{name} must be a signed attribute");
        }
    }
    Ok(())
}
/// CMS-023: signingCertificate, signingCertificateV2, receiptRequest and
/// cmsAlgorithmProtect sit only among the signed attributes, once and with one
/// value, and a cmsAlgorithmProtect names the algorithms of its SignerInfo:
/// `digest` and `signature`, each the fields of an AlgorithmIdentifier.
fn check_guarded(
    signed: &Attributes<'_>,
    unsigned: &Attributes<'_>,
    digest: &[Node<'_>],
    signature: &[Node<'_>],
) -> Result<()> {
    const ALGORITHM_PROTECT: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 52];
    const GUARDED: [(&[u8], &str); 4] = [
        (SIGNING_CERTIFICATE, "signingCertificate"),
        (SIGNING_CERTIFICATE_V2, "signingCertificateV2"),
        (
            &[42, 134, 72, 134, 247, 13, 1, 9, 16, 2, 1],
            "receiptRequest",
        ),
        (ALGORITHM_PROTECT, "cmsAlgorithmProtect"),
    ];
    for (guarded, name) in GUARDED {
        ensure!(
            !unsigned.iter().any(|(oid, _)| oid == guarded),
            "{name} must be a signed attribute"
        );
        let mut found = signed.iter().filter(|(oid, _)| oid == guarded);
        let Some((_, values)) = found.next() else {
            continue;
        };
        ensure!(found.next().is_none(), "{name} must occur once");
        ensure!(values.len() == 1, "{name} must have one value");
        if guarded == ALGORITHM_PROTECT {
            check_protection(values[0], digest, signature)?;
        }
    }
    Ok(())
}
/// CMS-023: the value of a cmsAlgorithmProtect names `digest` and `signature`.
fn check_protection(value: Node<'_>, digest: &[Node<'_>], signature: &[Node<'_>]) -> Result<()> {
    let (named_digest, named_signature) =
        algorithm_protection(value).context("cmsAlgorithmProtect is malformed")?;
    ensure!(
        same_algorithm(&named_digest, digest),
        "cmsAlgorithmProtect names another digest algorithm"
    );
    ensure!(
        same_algorithm(&named_signature, signature),
        "cmsAlgorithmProtect names another signature algorithm"
    );
    Ok(())
}
/// Fuzzing and tests only: [`check_protection`] on `input`, a digest and a
/// signature AlgorithmIdentifier and then the attribute's value: whether the
/// value names the two, or `None` when `input` is not three DER objects or
/// one of the first two is no AlgorithmIdentifier. Panics unless the value
/// that RFC 6211 makes of the two names them.
#[cfg(any(all(test, feature = "verify"), feature = "fuzzing"))]
pub(crate) fn fuzz_algorithm_protection(mut input: &[u8]) -> Option<bool> {
    use ::der::{Header, Tag, TagNumber};
    let mut read = || {
        let node = der::take(&mut input).ok()?;
        let fields = crate::parse::cms::algorithm_fields(node, "invalid AlgorithmIdentifier");
        Some((node, fields.ok()?))
    };
    let ((digest, digest_fields), (signature, signature_fields)) = (read()?, read()?);
    let value = der::take(&mut input).ok()?;
    let encode = |tag, body: &[u8]| {
        let header = Header::new(tag, body.len()).and_then(|header| header.to_der());
        [&header.expect("an input's length encodes"), body].concat()
    };
    let implicit = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber::N1,
    };
    let body = [digest.full, &encode(implicit, signature.body)].concat();
    let made = encode(Tag::Sequence, &body);
    let made = der::one(&made, 0x30).expect("the value made is one SEQUENCE");
    check_protection(made, &digest_fields, &signature_fields)
        .expect("the value made of two algorithms names them");
    Some(check_protection(value, &digest_fields, &signature_fields).is_ok())
}
/// The digest and the signature algorithm of a CMSAlgorithmProtection (RFC
/// 6211 section 2), each as the fields of its AlgorithmIdentifier. The second
/// has the implicit tag `[1]`; the MAC algorithm's `[2]` is refused, as only an
/// AuthenticatedData holds one.
fn algorithm_protection(value: Node<'_>) -> Result<(Vec<Node<'_>>, Vec<Node<'_>>)> {
    let fields = der::fields(value.expect(0x30)?, 2)?;
    let signature = Node {
        tag: 0x30,
        ..fields[1].expect(0xa1)?
    };
    let read = |node| crate::parse::cms::algorithm_fields(node, "invalid AlgorithmIdentifier");
    Ok((read(fields[0])?, read(signature)?))
}
/// Whether two AlgorithmIdentifiers, by their fields, name one algorithm with
/// the same parameters, where NULL ones are the same as none (CMS-023).
fn same_algorithm(one: &[Node<'_>], other: &[Node<'_>]) -> bool {
    let parameters = |fields: &[Node<'_>]| {
        fields
            .get(1)
            .map(|node| node.full.to_vec())
            .filter(|full| full != &[5, 0])
    };
    one[0].body == other[0].body && parameters(one) == parameters(other)
}
pub(crate) fn attribute<'a>(attrs: &Attributes<'a>, oid: &[u8]) -> Result<Option<Node<'a>>> {
    if let Some((_, values)) = attrs.iter().find(|(o, _)| o == oid) {
        ensure!(values.len() == 1, "expected single CMS attribute value");
        Ok(Some(values[0]))
    } else {
        Ok(None)
    }
}

/// What a SignerInfo's signed contentType attribute must be (CMS-006).
#[derive(Clone, Copy)]
enum Expected<'a> {
    /// A SignedData signer: contentType must name the encapsulated content.
    Content(&'a [u8]),
    /// A PKCS#9 countersignature: no contentType, or, in a legacy
    /// Authenticode countersignature (`id_data`), id-data.
    Countersignature { id_data: bool },
}

/// The content a SignerInfo signs, with its digests kept by algorithm
/// (LIMIT-T028): an RDP signature's signers all sign the same settings, so
/// they are digested once for each algorithm the signers name, not once for
/// each signer.
pub(crate) struct Content<'a> {
    bytes: &'a [u8],
    digests: core::cell::RefCell<[Option<Vec<u8>>; 4]>,
}

impl<'a> Content<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            digests: Default::default(),
        }
    }

    /// The content's digest under `hash`, computed the first time.
    fn digest(&self, hash: Hash) -> Vec<u8> {
        self.digests.borrow_mut()[hash.index()]
            .get_or_insert_with(|| {
                #[cfg(test)]
                CONTENT_DIGESTS.with(|count| count.set(count.get() + 1));
                hash.digest(self.bytes)
            })
            .clone()
    }
}

/// Why a signer that digests with SHA-1 is refused without the opt-in
/// (ALG-001), by what it signs. An Authenticode signer is not advised to opt
/// in: it gets here only over a content digest that is not SHA-1, as a SHA-1
/// one was refused before any signer was checked, and CMS-018 rejects that
/// signature with the opt-in too.
fn sha1_signer_refused(expected: Expected<'_>) -> VerificationError {
    let (code, stage, message) = match expected {
        Expected::Content(INDIRECT) => (
            ErrorCode::InvalidSignature,
            Stage::Cms,
            "SHA-1 signer digest over an Authenticode content digest that is not SHA-1",
        ),
        Expected::Content(TST_INFO) | Expected::Countersignature { .. } => (
            ErrorCode::WeakAlgorithm,
            Stage::Timestamp,
            "SHA-1 timestamp signer digest requires --allow-sha1",
        ),
        Expected::Content(CTL) => (
            ErrorCode::WeakAlgorithm,
            Stage::Cms,
            "SHA-1 security catalog signature requires --allow-sha1",
        ),
        // An RDP signature's id-data, the only other content a signer here
        // signs.
        Expected::Content(_) => (
            ErrorCode::WeakAlgorithm,
            Stage::Cms,
            "SHA-1 RDP CMS requires --allow-sha1",
        ),
    };
    VerificationError::new(code, stage, message)
}

#[cfg(test)]
std::thread_local! {
    /// How often this thread digested a signer's content, for the tests of
    /// LIMIT-T028.
    pub(crate) static CONTENT_DIGESTS: core::cell::Cell<usize> =
        const { core::cell::Cell::new(0) };
}

fn verify_signer_inner<'a, 'c>(
    certificates: &'c [DecodedCertificate],
    digest_algorithms: &[Hash],
    signer: Node<'a>,
    content: &Content<'_>,
    expected: Expected<'_>,
    allow_sha1: bool,
    allow_bare: bool,
) -> Result<Signer<'a, 'c>> {
    let si = crate::parse::signer::signer_fields(signer)?;
    let has_attributes = si.get(3).is_some_and(|n| n.tag == 0xa0);
    ensure!(
        has_attributes || allow_bare,
        "SignerInfo must contain authenticated attributes"
    );
    let fields = crate::parse::signer::signer_field_count(&si, has_attributes)?;
    ensure!(
        si[0].expect(2)?.body == [1],
        "unsupported issuer-and-serial SignerInfo version"
    );
    let sid = der::fields(si[1].expect(0x30)?, 2)?;
    ::der::asn1::UintRef::from_der(sid[1].full).map_err(crate::compat_error)?;
    let hash = algorithm(si[2])?;
    if !allow_sha1 && hash == Hash::Sha1 {
        return Err(sha1_signer_refused(expected).into());
    }
    if let Expected::Content(_) = expected {
        ensure!(
            digest_algorithms.contains(&hash),
            "signer digest absent from SignedData digestAlgorithms"
        );
    }
    // Identity matching is independent of signature validity and trust checks.
    // Identical decoded DER certificates are harmless duplicates; any distinct
    // matching certificate is ambiguous, including one carrying the same key.
    let mut selected: Option<&DecodedCertificate> = None;
    let mut matching_certificates = 0usize;
    let mut ambiguous = false;
    // The issuer as a name (CMS-003). One longer than a certificate's may be
    // (PATH-041) is no certificate's, and is not read.
    let issuer = (sid[0].full.len() <= CertificateLimit::NAME_OCTETS)
        .then(|| NameDigest::of_signer(sid[0].full));
    for candidate in certificates {
        let serial = candidate.tbs_certificate.serial_number.to_der();
        if serial.map_err(crate::compat_error)? != sid[1].full
            || Some(candidate.scope().signer_issuer_digest(candidate)?) != issuer.as_ref()
        {
            continue;
        }
        matching_certificates += 1;
        if let Some(first) = selected {
            ambiguous |= candidate != first;
            // Certificates that decode alike but are written differently are
            // one candidate; the smaller encoding is the one reported, so
            // that the order they come in never shows (CMS-004, PATH-031).
            if candidate.der() < first.der() {
                selected = Some(candidate);
            }
        } else {
            selected = Some(candidate);
        }
    }
    if ambiguous {
        return Err(VerificationError::new(
            ErrorCode::AmbiguousSignerCertificate,
            Stage::Cms,
            "distinct certificates match the signer issuer and serial",
        )
        .detail("matching_certificates", matching_certificates)
        .into());
    }
    let cert = selected.context("signer certificate missing")?;
    let signed = if has_attributes {
        attributes(si[3].expect(0xa0)?)?
    } else {
        Vec::new()
    };
    check_placement(&signed, true)?;
    let mut attrs_der = Vec::new();
    if has_attributes {
        let md = attribute(&signed, MESSAGE_DIGEST)?.context("missing signed messageDigest")?;
        let computed = content.digest(hash);
        if md.tag != 4 || md.body != computed {
            return Err(VerificationError::new(
                ErrorCode::ContentDigestMismatch,
                Stage::Cms,
                "CMS content digest mismatch",
            )
            .detail(
                "expected",
                crate::quoted::octets(md.body, crate::quoted::SHORT),
            )
            .detail("computed", crate::domain::hex(&computed))
            .into());
        }
        match expected {
            Expected::Content(content_type) => ensure!(
                attribute(&signed, CONTENT_TYPE)?.is_some_and(|n| der::oid(n, content_type)),
                "signed contentType mismatch"
            ),
            // CMS-006: RFC 5652 section 11.4 forbids contentType in a
            // countersignature, but Microsoft's legacy Authenticode timestamps
            // carry id-data, so with the allowance (POLICY-006) id-data alone
            // is accepted there. CMS-026: the reason names which check failed.
            Expected::Countersignature { id_data } => {
                let rejection = match attribute(&signed, CONTENT_TYPE)? {
                    None => None,
                    Some(_) if !id_data => Some((
                        "countersignature must omit contentType",
                        "countersignature_content_type_not_allowed",
                    )),
                    Some(value) if !der::oid(value, DATA) => Some((
                        "countersignature contentType must be id-data",
                        "countersignature_content_type_not_id_data",
                    )),
                    Some(_) => None,
                };
                if let Some((message, reason)) = rejection {
                    return Err(VerificationError::new(
                        ErrorCode::InvalidTimestamp,
                        Stage::Timestamp,
                        message,
                    )
                    .detail("reason", reason)
                    .into());
                }
            }
        }
        attrs_der = si[3].full.to_vec();
        attrs_der[0] = 0x31;
    }
    let algorithm_index = if has_attributes { 4 } else { 3 };
    let alg =
        crate::parse::cms::algorithm_fields(si[algorithm_index], "invalid signature algorithm")?;
    if alg[0].body == [42, 134, 72, 206, 61, 4, 3, 2]
        || alg[0].body == [42, 134, 72, 206, 61, 4, 3, 3]
    {
        ensure!(alg.len() == 1, "ECDSA signature parameters must be absent");
    }
    if alg.len() == 2 {
        ensure!(
            alg[1].tag == 5 && alg[1].body.is_empty(),
            "unsupported signature parameters"
        );
    }
    let signature = si[algorithm_index + 1].expect(4)?.body;
    let spki = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(crate::compat_error)?;
    if has_attributes {
        crypto::verify_spki(&spki, hash, alg[0].body, &attrs_der, signature)?;
    } else {
        // A signature over the content itself: over its digest, which is
        // kept (LIMIT-T028).
        crypto::verify_spki_digest(&spki, hash, alg[0].body, &content.digest(hash), signature)?;
    }
    let unsigned = if si.len() == fields + 1 {
        attributes(si[fields].expect(0xa1)?)?
    } else {
        Vec::new()
    };
    check_placement(&unsigned, false)?;
    // CMS-022, and CMS-009 in a timestamp's signer: a signingTime has one
    // value, though only a countersignature's is read. Asked after the
    // checks above, whose errors stay; what the caller reads out of
    // `unsigned`, a timestamp or a nested signature, is judged later.
    attribute(&signed, SIGNING_TIME)?;
    let digest = crate::parse::cms::algorithm_fields(si[2], "invalid AlgorithmIdentifier")?;
    let guarded = check_guarded(&signed, &unsigned, &digest, &alg);
    Ok(Signer {
        hash,
        cert,
        signature,
        unsigned,
        signed,
        guarded,
    })
}

/// The nested signatures (SpcNestedSignature values) in a SignerInfo's
/// unsigned attributes, in attribute order, read without verifying the
/// SignerInfo. Only the field framing and CMS-009's attribute rules are
/// shared with `verify_signer_inner`; its placement rule (CMS-019)
/// and its other structural
/// checks, such as the version and the required signed attributes, are not
/// applied, as they decide that signer's own failure and not whether its
/// nested signatures are checked. An error means the unsigned attributes
/// could not be read, so no nested signature can be found. POLICY-001 reads
/// them here for a signature that failed, whose nested signatures `any`
/// still checks.
pub(crate) fn nested_signatures(signer: Node<'_>) -> Result<Vec<Node<'_>>> {
    let si = crate::parse::signer::signer_fields(signer)?;
    let has_attributes = si.get(3).is_some_and(|n| n.tag == 0xa0);
    let fields = crate::parse::signer::signer_field_count(&si, has_attributes)?;
    if si.len() != fields + 1 {
        return Ok(Vec::new());
    }
    Ok(attributes(si[fields].expect(0xa1)?)?
        .into_iter()
        .filter(|(oid, _)| oid == NESTED)
        .flat_map(|(_, values)| values)
        .collect())
}

/// A PKCS#9 countersignature's SignerInfo over `content`. `allow_id_data`
/// allows the signed contentType id-data that Microsoft's legacy Authenticode
/// timestamps carry (CMS-006): only a legacy Authenticode countersignature,
/// under `VerifyOptions::allow_countersignature_content_type`, passes `true`.
pub(crate) fn verify_countersigner<'a, 'c>(
    certificates: &'c [DecodedCertificate],
    signer: Node<'a>,
    content: &[u8],
    allow_sha1: bool,
    allow_id_data: bool,
) -> Result<Signer<'a, 'c>> {
    let expected = Expected::Countersignature {
        id_data: allow_id_data,
    };
    verify_signer_inner(
        certificates,
        &[],
        signer,
        &Content::new(content),
        expected,
        allow_sha1,
        false,
    )
}

/// Explicit detached id-data CMS entry point. Authenticode stays attached and
/// requires signed attributes through SignedData::parse/verify.
pub(crate) struct DetachedData<'a> {
    pub certs: Vec<DecodedCertificate>,
    /// Shared, as every signer's report lists them (LIMIT-T037).
    pub unverified_certificate_choices: Arc<[crate::domain::UnverifiedCertificateChoice]>,
    pub signers: Vec<Node<'a>>,
    digest_algorithms: Vec<Hash>,
}
impl<'a> DetachedData<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let parsed = crate::parse::SignedData::parse_inner(bytes)?;
        ensure!(
            parsed.version.body == [1],
            "invalid detached SignedData version or fields"
        );
        let digest_algorithms = parsed
            .digest_algorithms()
            .iter()
            .map(|a| algorithm(a.node))
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            !digest_algorithms.is_empty(),
            "empty detached digestAlgorithms"
        );
        ensure!(
            parsed.content_type_bytes == DATA && parsed.content.is_none(),
            "detached RDP signature must use id-data without embedded content"
        );
        ensure!(
            !parsed.signer_infos().is_empty(),
            "invalid detached signer count"
        );
        let signers = parsed
            .signer_infos()
            .iter()
            .map(|bytes| der::one(bytes, 0x30))
            .collect::<Result<_>>()?;
        let (certs, unverified_certificate_choices) = certificate_candidates(parsed);
        Ok(Self {
            certs,
            unverified_certificate_choices: unverified_certificate_choices.into(),
            signers,
            digest_algorithms,
        })
    }

    pub fn verify(
        &self,
        signer: Node<'a>,
        content: &Content<'_>,
        allow_sha1: bool,
    ) -> Result<Signer<'a, '_>> {
        verify_signer_inner(
            &self.certs,
            &self.digest_algorithms,
            signer,
            content,
            Expected::Content(DATA),
            allow_sha1,
            true,
        )
    }
}

fn certificate_candidates(
    parsed: crate::parse::SignedData<'_>,
) -> (
    Vec<DecodedCertificate>,
    Vec<crate::domain::UnverifiedCertificateChoice>,
) {
    let mut certs = Vec::new();
    let mut opaque = Vec::new();
    for choice in parsed.into_certificate_choices() {
        let tag = choice.tag();
        let der = choice.as_der();
        if let Some(cert) = choice.into_x509() {
            // The choice's DER is the certificate's: it was decoded from it.
            certs.push(DecodedCertificate::from_decoded(cert, der));
        } else {
            opaque.push(crate::domain::UnverifiedCertificateChoice {
                tag,
                der: crate::domain::hex(der),
            });
        }
    }
    (certs, opaque)
}

#[cfg(test)]
mod borrowing_tests {
    use super::*;

    #[test]
    fn certificate_candidates_move_decoded_storage() {
        let pe =
            crate::parse::Pe::parse(include_bytes!("../../tests/fixtures/good-pe64.exe")).unwrap();
        let mut rest = pe.signature().unwrap();
        let bytes = crate::der::take(&mut rest).unwrap().full;
        let parsed = crate::parse::SignedData::parse(bytes).unwrap();
        let before: Vec<_> = parsed
            .certificate_choices()
            .iter()
            .filter_map(|c| c.x509())
            .map(|c| c.tbs_certificate.subject.0.as_ptr())
            .collect();
        let (certs, _) = certificate_candidates(parsed);
        assert!(!certs.is_empty());
        assert_eq!(
            before,
            certs
                .iter()
                .map(|c| c.tbs_certificate.subject.0.as_ptr())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn signer_borrows_selected_certificate() {
        let bytes = include_bytes!("../../tests/fixtures/good-pe64.exe");
        let pe = crate::parse::Pe::parse(bytes).unwrap();
        let mut rest = pe.signature().unwrap();
        let cms = crate::der::take(&mut rest).unwrap().full;
        let sd = SignedData::parse(cms).unwrap();
        let signer = sd.verify(sd.signers[0], false).unwrap();
        assert!(sd.certs.iter().any(|cert| core::ptr::eq(cert, signer.cert)));
    }
}
