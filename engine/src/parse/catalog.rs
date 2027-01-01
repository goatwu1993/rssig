//! A security catalog's certificate trust list and its members: what tells a
//! catalog from another trust list (CLI-005), and the profile its list is held
//! to (CAT-003). No hash, signature or file is looked at.
use super::{cms, error::DecodeError};
use crate::der::{self, Node};
use ::der::Decode;
use alloc::format;
use anyhow::{Context, Result, ensure};
use x509_cert::time::Time;

/// szOID_CTL (1.3.6.1.4.1.311.10.1): the eContentType of a certificate trust
/// list, which a security catalog is and a root-list STL also is.
pub(crate) const CTL: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 10, 1];
/// szOID_CATALOG_LIST (1.3.6.1.4.1.311.12.1.1): the CTL subjectUsage that makes
/// a trust list a security catalog.
pub(crate) const CATALOG_LIST: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 12, 1, 1];
/// szOID_CATALOG_LIST_MEMBER (1.3.6.1.4.1.311.12.1.2), of a version 1 catalog.
const LIST_MEMBER: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 12, 1, 2];
/// 1.3.6.1.4.1.311.12.1.3, of a version 2 catalog.
const LIST_MEMBER_V2: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 12, 1, 3];
/// SPC_INDIRECT_DATA_OBJID (1.3.6.1.4.1.311.2.1.4): the attribute that holds a
/// member's digest.
const INDIRECT: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 2, 1, 4];
/// The digests a member may name, and the octets of each.
const DIGESTS: [(&[u8], usize); 4] = [
    (&[43, 14, 3, 2, 26], 20),
    (&[96, 134, 72, 1, 101, 3, 4, 2, 1], 32),
    (&[96, 134, 72, 1, 101, 3, 4, 2, 2], 48),
    (&[96, 134, 72, 1, 101, 3, 4, 2, 3], 64),
];

/// A security catalog: a DER ContentInfo holding SignedData whose
/// eContentType is szOID_CTL and whose CTL subjectUsage lists
/// szOID_CATALOG_LIST. Only the headers up to that usage are read; the rest of
/// the trust list and the signature are neither parsed nor checked.
pub(crate) fn is_catalog(bytes: &[u8]) -> bool {
    let lists_catalog_usage = || -> Result<bool> {
        let mut signed_data = signed_data(bytes)?;
        der::take(&mut signed_data)?.expect(2)?;
        der::take(&mut signed_data)?.expect(0x31)?;
        let mut content_info = der::take(&mut signed_data)?.expect(0x30)?.body;
        if !der::oid(der::take(&mut content_info)?, CTL) {
            return Ok(false);
        }
        // The CTL, held directly (legacy PKCS#7) or in an OCTET STRING (CMS).
        let mut explicit = der::one(content_info, 0xa0)?.body;
        let mut content = der::take(&mut explicit)?;
        ensure!(explicit.is_empty(), "trailing DER data");
        if content.tag == 4 {
            content = der::one(content.body, 0x30)?;
        }
        let mut ctl = content.expect(0x30)?.body;
        let mut usage = der::take(&mut ctl)?;
        if usage.tag == 2 {
            usage = der::take(&mut ctl)?;
        }
        Ok(usage
            .expect(0x30)?
            .children()?
            .into_iter()
            .any(|oid| der::oid(oid, CATALOG_LIST)))
    };
    lists_catalog_usage().unwrap_or(false)
}

/// Whether the SignedData `bytes` ends in an empty signerInfos (CAT-004).
/// Only the fields are framed: another fault beside no signer is not named,
/// and what cannot be framed is left to its own parser.
pub(crate) fn is_unsigned(bytes: &[u8]) -> bool {
    let signer_infos = || -> Result<Option<Node<'_>>> {
        let mut rest = signed_data(bytes)?;
        let mut last = None;
        while !rest.is_empty() {
            last = Some(der::take(&mut rest)?);
        }
        Ok(last)
    };
    matches!(signer_infos(), Ok(Some(last)) if last.tag == 0x31 && last.body.is_empty())
}

/// The fields of the one ContentInfo of SignedData that `bytes` is.
fn signed_data(bytes: &[u8]) -> Result<&[u8]> {
    let outer = der::fields(der::one(bytes, 0x30)?, 2)?;
    ensure!(der::oid(outer[0], cms::SIGNED_DATA), "not CMS SignedData");
    Ok(der::one(outer[1].expect(0xa0)?.body, 0x30)?.body)
}

/// A member's digest and the SpcIndirectDataContent that holds it.
pub(crate) struct MemberDigest<'a> {
    /// The OID of one of [`DIGESTS`].
    pub(crate) algorithm: &'a [u8],
    pub(crate) value: &'a [u8],
    pub(crate) indirect: Node<'a>,
}

/// Read the trust list of a catalog, and give `each` the digest of every
/// member that has one, in the list's order. Each octet is framed once and no
/// member is kept, so the work and the memory are bounded by the list's own
/// size, whatever it holds (CAT-003). What `each` was given is the list's only
/// once this has returned `Ok`.
pub(crate) fn read<'a>(list: Node<'a>, each: &mut dyn FnMut(MemberDigest<'a>)) -> Result<()> {
    let mut rest = list.expect(0x30)?.body;
    let usage = der::take(&mut rest)?;
    ensure!(usage.tag != 2, "a catalog's trust list has a version");
    let usage = der::fields(usage.expect(0x30)?, 1).context("subjectUsage")?;
    ensure!(
        der::oid(usage[0], CATALOG_LIST),
        "the trust list is not a catalog's"
    );
    der::take(&mut rest)?.expect(4).context("listIdentifier")?;
    let this_update = der::take(&mut rest)?;
    ensure!(
        this_update.tag != 2,
        "a catalog's trust list has a sequenceNumber"
    );
    Time::from_der(this_update.full)
        .map_err(DecodeError)
        .context("thisUpdate")?;
    let algorithm = der::take(&mut rest)?;
    ensure!(
        !matches!(algorithm.tag, 0x17 | 0x18),
        "a catalog's trust list has a nextUpdate"
    );
    let algorithm = algorithm_oid(algorithm).context("subjectAlgorithm")?;
    ensure!(
        algorithm == LIST_MEMBER || algorithm == LIST_MEMBER_V2,
        "unsupported catalog member type"
    );
    ensure!(!rest.is_empty(), "the catalog lists no member");
    let mut members = der::take(&mut rest)?.expect(0x30)?.body;
    ensure!(!members.is_empty(), "the catalog lists no member");
    let mut count = 0;
    while !members.is_empty() {
        let digest = member(der::take(&mut members)?).with_context(|| format!("member {count}"))?;
        if let Some(digest) = digest {
            each(digest);
        }
        count += 1;
    }
    if !rest.is_empty() {
        let extensions = der::take(&mut rest)?.expect(0xa0)?;
        for extension in der::one(extensions.body, 0x30)?.children()? {
            // A third field is `critical`, which DER writes only when true.
            let fields = der::fields(extension.expect(0x30)?, 2)
                .context("a critical or malformed trust list extension")?;
            fields[0].expect(6)?;
            fields[1].expect(4)?;
        }
    }
    ensure!(rest.is_empty(), "trailing trust list fields");
    Ok(())
}

/// Read one entry: a tag, which the signer chose, and a set of attributes, of
/// which at most one holds the digest.
fn member(entry: Node<'_>) -> Result<Option<MemberDigest<'_>>> {
    let fields = der::fields(entry.expect(0x30)?, 2)?;
    fields[0].expect(4)?;
    let mut attributes = fields[1].expect(0x31)?.body;
    let mut digest = None;
    while !attributes.is_empty() {
        let attribute = der::fields(der::take(&mut attributes)?.expect(0x30)?, 2)?;
        attribute[0].expect(6)?;
        let values = attribute[1].expect(0x31)?;
        ensure!(!values.body.is_empty(), "an attribute has no value");
        if !der::oid(attribute[0], INDIRECT) {
            let mut values = values.body;
            while !values.is_empty() {
                der::take(&mut values)?;
            }
            continue;
        }
        ensure!(digest.is_none(), "more than one digest");
        digest = Some(indirect(der::one(values.body, 0x30)?)?);
    }
    Ok(digest)
}

/// Read a member's SpcIndirectDataContent, whose digest has its algorithm's
/// length.
fn indirect(content: Node<'_>) -> Result<MemberDigest<'_>> {
    let fields = der::fields(content, 2)?;
    let data = fields[0].expect(0x30)?.children()?;
    ensure!(
        (1..=2).contains(&data.len()) && data[0].tag == 6,
        "invalid SpcAttributeTypeAndOptionalValue"
    );
    let digest = der::fields(fields[1].expect(0x30)?, 2)?;
    let algorithm = algorithm_oid(digest[0])?;
    let octets = DIGESTS.iter().find(|(oid, _)| *oid == algorithm);
    let (_, octets) = octets.context("unsupported digest algorithm")?;
    let value = digest[1].expect(4)?.body;
    ensure!(
        value.len() == *octets,
        "the digest has not its algorithm's length"
    );
    Ok(MemberDigest {
        algorithm,
        value,
        indirect: content,
    })
}

/// The OID of an AlgorithmIdentifier whose parameters are NULL or absent.
fn algorithm_oid(node: Node<'_>) -> Result<&[u8]> {
    let fields = cms::algorithm_fields(node, "invalid AlgorithmIdentifier")?;
    if let Some(parameters) = fields.get(1) {
        ensure!(parameters.full == [5, 0], "unsupported parameters");
    }
    Ok(fields[0].body)
}
