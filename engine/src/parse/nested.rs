//! Bounded structural inspection. Every assertion here remains unauthenticated.
use super::{AlgorithmIdentifier, Error, ErrorKind, SignedData, SignerInfo, error::DecodeError};
use crate::der::{self, Node};
use ::der::{Decode, asn1::UintRef};
use alloc::{string::String, vec, vec::Vec};
use anyhow::{Result, ensure};

const NESTED: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 2, 4, 1];
const RFC3161: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 3, 3, 1];
const CMS_TIMESTAMP: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 16, 2, 14];
const COUNTERSIGN: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 6];
const SIGNING_TIME: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 5];
const TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";

/// Shared limits across nested CMS, timestamp tokens, countersigners, and siblings.
#[derive(Clone, Copy, Debug)]
pub struct InspectionLimits {
    /// Root depth is zero. Values above eight are clamped to eight.
    pub max_depth: usize,
    pub max_objects: usize,
    /// Cumulative input bytes, including repeated inspection of nested encodings.
    pub max_bytes: usize,
    /// Cumulative DER nodes visited during framing preflight.
    pub max_der_nodes: usize,
}
impl Default for InspectionLimits {
    fn default() -> Self {
        Self {
            max_depth: 8,
            max_objects: 64,
            max_bytes: 16 * 1024 * 1024,
            max_der_nodes: 65536,
        }
    }
}

/// Consumable work budget. Reuse across top-level signatures to bound total work.
/// Failed calls retain their charges; a depleted budget never resets itself.
#[derive(Debug, Default)]
pub struct InspectionBudget {
    limits: InspectionLimits,
    objects: usize,
    bytes: usize,
    nodes: usize,
}
impl InspectionBudget {
    pub fn new(limits: InspectionLimits) -> Self {
        Self {
            limits,
            objects: 0,
            bytes: 0,
            nodes: 0,
        }
    }
    fn charge(&mut self, bytes: &[u8], depth: usize) -> Result<()> {
        let deepest = self.limits.max_depth.min(8);
        limit(
            depth <= deepest,
            InspectionStop::one("inspection_depth", deepest),
        )?;
        let objects = self.limits.max_objects;
        limit(
            self.objects < objects,
            InspectionStop::one("inspection_objects", objects),
        )?;
        self.objects += 1;
        let most = self.limits.max_bytes;
        limit(
            bytes.len() <= most.saturating_sub(self.bytes),
            InspectionStop {
                resource: "inspection_bytes",
                limit: most,
                used: self.bytes,
                requested: bytes.len(),
            },
        )?;
        self.bytes += bytes.len();
        self.scan(der::take(&mut &*bytes)?, 0)
    }
    fn scan(&mut self, node: Node<'_>, depth: usize) -> Result<()> {
        limit(
            depth < DER_LEVELS,
            InspectionStop::one("inspection_der_levels", DER_LEVELS),
        )?;
        let nodes = self.limits.max_der_nodes;
        limit(
            self.nodes < nodes,
            InspectionStop::one("inspection_der_nodes", nodes),
        )?;
        self.nodes += 1;
        if node.tag & 0x20 != 0 {
            let mut rest = node.body;
            while !rest.is_empty() {
                self.scan(der::take(&mut rest)?, depth + 1)?;
            }
        }
        Ok(())
    }
}

/// The levels of DER one object may hold, its root among them (LIMIT-008).
const DER_LEVELS: usize = 97;

/// The bound of an [`InspectionBudget`] that ended an inspection, in the
/// members a refusal's `details` have. It is an entry of the error's chain,
/// as `pe::DuplicateEntry` is.
#[derive(Debug)]
#[cfg_attr(not(feature = "verify-core"), allow(dead_code))]
pub(crate) struct InspectionStop {
    pub(crate) resource: &'static str,
    pub(crate) limit: usize,
    pub(crate) used: usize,
    pub(crate) requested: usize,
}
impl InspectionStop {
    /// A bound that is counted one at a time and used up.
    fn one(resource: &'static str, limit: usize) -> Self {
        Self {
            resource,
            limit,
            used: limit,
            requested: 1,
        }
    }
}
impl core::fmt::Display for InspectionStop {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CMS inspection work/depth limit exceeded")
    }
}
impl core::error::Error for InspectionStop {}

fn limit(ok: bool, stop: InspectionStop) -> Result<()> {
    if !ok {
        return Err(Error::new(ErrorKind::InspectionLimit, stop.into()).into());
    }
    Ok(())
}

/// A decoded time assertion, never a verified signing time.
#[derive(Debug)]
pub struct ParsedTime<'a> {
    node: Node<'a>,
    seconds: u64,
    fraction: Option<&'a str>,
}
impl<'a> ParsedTime<'a> {
    pub fn parse(bytes: &'a [u8]) -> core::result::Result<Self, Error> {
        let result = (|| {
            let mut rest = bytes;
            let node = der::take(&mut rest)?;
            ensure!(rest.is_empty(), "trailing time DER");
            Self::from_node(node)
        })();
        result.map_err(|e| Error::new(ErrorKind::MalformedCms, e))
    }
    fn from_node(node: Node<'a>) -> Result<Self> {
        let mut fraction = None;
        let seconds = match node.tag {
            0x17 => ::der::asn1::UtcTime::from_der(node.full)
                .map_err(DecodeError)?
                .to_unix_duration()
                .as_secs(),
            0x18 if node.body.len() > 15 => {
                let b = node.body;
                ensure!(
                    b.len() <= 80 && b[14] == b'.' && b.last() == Some(&b'Z'),
                    "noncanonical fractional GeneralizedTime"
                );
                let f = &b[15..b.len() - 1];
                ensure!(
                    !f.is_empty() && f.iter().all(u8::is_ascii_digit) && f.last() != Some(&b'0'),
                    "noncanonical fractional GeneralizedTime"
                );
                fraction = Some(core::str::from_utf8(f)?);
                let mut whole = vec![0x18, 15];
                whole.extend_from_slice(&b[..14]);
                whole.push(b'Z');
                ::der::asn1::GeneralizedTime::from_der(&whole)
                    .map_err(DecodeError)?
                    .to_unix_duration()
                    .as_secs()
            }
            0x18 => ::der::asn1::GeneralizedTime::from_der(node.full)
                .map_err(DecodeError)?
                .to_unix_duration()
                .as_secs(),
            _ => anyhow::bail!("invalid timestamp time encoding"),
        };
        Ok(Self {
            node,
            seconds,
            fraction,
        })
    }
    pub fn as_der(&self) -> &'a [u8] {
        self.node.full
    }
    pub fn unix_seconds(&self) -> u64 {
        self.seconds
    }
    pub fn fractional_seconds(&self) -> Option<&'a str> {
        self.fraction
    }
}

// Accuracy uses implicit positive INTEGERs for millis/micros, each 1..=999.
fn validate_accuracy(node: Node<'_>) -> Result<()> {
    let mut last = 0;
    for field in node.children()? {
        let rank = match field.tag {
            2 => 1,
            0x80 => 2,
            0x81 => 3,
            _ => anyhow::bail!("invalid TSTInfo accuracy field"),
        };
        ensure!(rank > last, "invalid TSTInfo accuracy field order");
        last = rank;
        if rank == 1 {
            UintRef::from_der(field.full).map_err(DecodeError)?;
        } else {
            let b = field.body;
            ensure!(
                !b.is_empty() && b[0] & 128 == 0 && !(b.len() > 1 && b[0] == 0 && b[1] & 128 == 0),
                "invalid TSTInfo accuracy integer"
            );
            ensure!(b.len() <= 2, "TSTInfo accuracy out of range");
            let value = b.iter().fold(0u16, |v, b| (v << 8) | u16::from(*b));
            ensure!((1..=999).contains(&value), "TSTInfo accuracy out of range");
        }
    }
    Ok(())
}

/// RFC3161 TSTInfo fields. Unknown TSA policy OIDs and algorithms are preserved
/// without checks, but a policy must be a DER OID that `crate::oid::exact_oid`
/// can write (TSA-005): a padded arc or a sub-identifier past 128 bits is
/// `MalformedCms`.
#[derive(Debug)]
pub struct TstInfo<'a> {
    der: &'a [u8],
    pub version_der: &'a [u8],
    /// The TSA policy, dotted: the OID's content octets are an OID that
    /// re-encodes to exactly them (TSA-005, `oid::exact_oid`).
    pub policy: String,
    pub imprint_algorithm: AlgorithmIdentifier<'a>,
    pub imprint: &'a [u8],
    pub serial_number_der: &'a [u8],
    pub parsed_time: ParsedTime<'a>,
    /// Optional fields retained as DER; their semantics are not interpreted.
    pub optional_fields: Vec<&'a [u8]>,
}
impl<'a> TstInfo<'a> {
    pub fn parse(bytes: &'a [u8]) -> core::result::Result<Self, Error> {
        Self::inner(bytes).map_err(|e| Error::new(ErrorKind::MalformedCms, e))
    }
    fn inner(bytes: &'a [u8]) -> Result<Self> {
        let f = der::one(bytes, 0x30)?.children()?;
        ensure!(f.len() >= 5, "truncated TSTInfo");
        UintRef::from_der(f[0].full).map_err(DecodeError)?;
        // A DER OID of any length and with no sub-identifier past 128 bits (X.690 8.19), not const-oid's
        // reading, which misreads `2a 80 01` as 1.2.1 and refuses `2a 03`.
        let policy = crate::oid::exact_oid(f[1].expect(0x06)?.body)
            .ok_or_else(|| anyhow::anyhow!("TSTInfo policy is not a DER OID"))?;
        let imprint = der::fields(f[2].expect(0x30)?, 2)?;
        UintRef::from_der(f[3].full).map_err(DecodeError)?;
        f[4].expect(0x18)?;
        // Optional RFC3161 fields must retain their prescribed order and unique tags.
        let mut last = 0;
        for n in &f[5..] {
            let rank = match n.tag {
                0x30 => 1,
                1 => 2,
                2 => 3,
                0xa0 => 4,
                0xa1 => 5,
                _ => anyhow::bail!("invalid TSTInfo optional field"),
            };
            ensure!(rank > last, "invalid TSTInfo optional field order");
            last = rank;
            match n.tag {
                1 => {
                    ensure!(n.body == [255], "noncanonical TSTInfo ordering");
                }
                2 => {
                    UintRef::from_der(n.full).map_err(DecodeError)?;
                }
                0x30 => validate_accuracy(*n)?,
                _ => {
                    n.children()?;
                }
            }
        }
        Ok(Self {
            der: bytes,
            version_der: f[0].full,
            policy,
            imprint_algorithm: AlgorithmIdentifier::from_node(imprint[0])?,
            imprint: imprint[1].expect(4)?.body,
            serial_number_der: f[3].full,
            parsed_time: ParsedTime::from_node(f[4])?,
            optional_fields: f[5..].iter().map(|n| n.full).collect(),
        })
    }
    pub fn as_der(&self) -> &'a [u8] {
        self.der
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InspectionKind {
    Nested,
    Rfc3161,
    Pkcs9Countersignature,
}

/// A recognized unsigned attribute value, retaining the original encoding.
#[derive(Debug)]
pub struct InspectedChild<'a> {
    pub kind: InspectionKind,
    pub value_der: &'a [u8],
    pub cms: Option<InspectedCms<'a>>,
    pub countersigner: Option<InspectedSigner<'a>>,
    pub parsed_time: Option<ParsedTime<'a>>,
}
#[derive(Debug)]
pub struct InspectedSigner<'a> {
    pub signer: SignerInfo<'a>,
    pub children: Vec<InspectedChild<'a>>,
}
#[derive(Debug)]
pub struct InspectedCms<'a> {
    pub signed_data: SignedData<'a>,
    pub signers: Vec<InspectedSigner<'a>>,
    pub tst_info: Option<TstInfo<'a>>,
}

impl<'a> SignedData<'a> {
    /// Recursively inspect known unsigned attributes with one consumable budget.
    /// Unknown attributes remain opaque in the signer views. No hashes, signatures,
    /// imprint bindings, certificates, time checks, or trust are verified.
    pub fn inspect(
        bytes: &'a [u8],
        budget: &mut InspectionBudget,
    ) -> core::result::Result<InspectedCms<'a>, Error> {
        inspect_cms(bytes, budget, 0).map_err(|e| Error::new(ErrorKind::MalformedCms, e))
    }
}
fn inspect_cms<'a>(
    bytes: &'a [u8],
    budget: &mut InspectionBudget,
    depth: usize,
) -> Result<InspectedCms<'a>> {
    budget.charge(bytes, depth)?;
    let signed_data = SignedData::parse(bytes)?;
    let tst_info = if signed_data.content_type() == TST_INFO {
        let content = signed_data
            .content()
            .ok_or_else(|| anyhow::anyhow!("detached TSTInfo"))?;
        ensure!(content.tag() == 4, "invalid TSTInfo content wrapper");
        budget.charge(content.value(), depth)?;
        Some(TstInfo::parse(content.value())?)
    } else {
        None
    };
    let mut signers = Vec::new();
    for raw in signed_data.signer_infos() {
        signers.push(inspect_signer(raw, budget, depth)?);
    }
    Ok(InspectedCms {
        signed_data,
        signers,
        tst_info,
    })
}
fn inspect_signer<'a>(
    bytes: &'a [u8],
    budget: &mut InspectionBudget,
    depth: usize,
) -> Result<InspectedSigner<'a>> {
    budget.charge(bytes, depth)?;
    let signer = SignerInfo::parse(bytes)?;
    let mut children = Vec::new();
    if let Some(attrs) = signer.unsigned_attributes() {
        for attr in attrs.attributes() {
            let kind = match attr.oid_bytes() {
                NESTED => InspectionKind::Nested,
                RFC3161 | CMS_TIMESTAMP => InspectionKind::Rfc3161,
                COUNTERSIGN => InspectionKind::Pkcs9Countersignature,
                _ => continue,
            };
            for value in attr.values() {
                let (cms, countersigner, parsed_time) =
                    if kind == InspectionKind::Pkcs9Countersignature {
                        let counter = inspect_signer(value.as_der(), budget, depth + 1)?;
                        let mut time = None;
                        if let Some(attrs) = counter.signer.signed_attributes() {
                            for attr in attrs.attributes() {
                                if attr.oid_bytes() == SIGNING_TIME {
                                    ensure!(
                                        time.is_none() && attr.values().len() == 1,
                                        "multiple signingTime values"
                                    );
                                    time = Some(ParsedTime::parse(attr.values()[0].as_der())?);
                                }
                            }
                        }
                        (None, Some(counter), time)
                    } else {
                        let cms = inspect_cms(value.as_der(), budget, depth + 1)?;
                        let time = if kind == InspectionKind::Rfc3161 {
                            let info = cms
                                .tst_info
                                .as_ref()
                                .ok_or_else(|| anyhow::anyhow!("timestamp token lacks TSTInfo"))?;
                            Some(ParsedTime::parse(info.parsed_time.as_der())?)
                        } else {
                            None
                        };
                        (Some(cms), None, time)
                    };
                children.push(InspectedChild {
                    kind,
                    value_der: value.as_der(),
                    cms,
                    countersigner,
                    parsed_time,
                });
            }
        }
    }
    Ok(InspectedSigner { signer, children })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `levels` SEQUENCEs, each holding the next, the innermost empty.
    fn nested(levels: usize) -> Vec<u8> {
        let mut bytes = vec![0x30, 0x00];
        for _ in 1..levels {
            let mut outer = vec![0x30];
            match bytes.len() {
                n if n < 128 => outer.push(n as u8),
                n if n < 256 => outer.extend([0x81, n as u8]),
                n => outer.extend([0x82, (n >> 8) as u8, n as u8]),
            }
            outer.extend(bytes);
            bytes = outer;
        }
        bytes
    }

    /// LIMIT-008: the inspection budget's defaults, which its entry states.
    #[test]
    fn the_inspection_defaults_are_those_of_limit_008() {
        let limits = InspectionLimits::default();
        assert_eq!(
            (
                limits.max_depth,
                limits.max_objects,
                limits.max_bytes,
                limits.max_der_nodes
            ),
            (8, 64, 16 * 1024 * 1024, 65536)
        );
    }

    /// LIMIT-008: each bound names itself, what was used and what was asked.
    #[cfg(feature = "verify-core")]
    #[test]
    fn each_inspection_bound_names_itself_and_its_figures() {
        use crate::domain::{ErrorCode, Stage, VerificationError};
        let bounded = |change: fn(&mut InspectionLimits)| {
            let mut limits = InspectionLimits::default();
            change(&mut limits);
            InspectionBudget::new(limits)
        };
        let three = nested(3);
        for (mut budget, bytes, depth, expected) in [
            (bounded(|_| ()), &three, 9, ("inspection_depth", 8, 8, 1)),
            (
                bounded(|limits| limits.max_objects = 1),
                &three,
                0,
                ("inspection_objects", 1, 1, 1),
            ),
            (
                bounded(|limits| limits.max_bytes = 7),
                &three,
                0,
                ("inspection_bytes", 7, 6, 6),
            ),
            (
                bounded(|limits| limits.max_der_nodes = 4),
                &three,
                0,
                ("inspection_der_nodes", 4, 4, 1),
            ),
            (
                bounded(|_| ()),
                &nested(98),
                0,
                ("inspection_der_levels", 97, 97, 1),
            ),
        ] {
            // The first charge of six bytes, one object and three nodes fits.
            budget.charge(&three, 0).unwrap();
            let error = budget.charge(bytes, depth).unwrap_err();
            let error = VerificationError::from(Error::new(ErrorKind::MalformedCms, error));
            assert_eq!(
                (error.code, error.stage),
                (ErrorCode::ResourceLimitExceeded, Stage::Cms)
            );
            let (resource, limit, used, requested) = expected;
            assert_eq!(
                serde_json::to_value(error.details()).unwrap(),
                serde_json::json!({
                    "resource": resource,
                    "limit": limit,
                    "used": used,
                    "requested": requested,
                })
            );
        }
    }

    /// LIMIT-008: one object holds the root and at most 96 levels of DER
    /// below it, 97 in all.
    #[test]
    fn one_object_holds_the_root_and_96_levels_of_der() {
        let mut budget = InspectionBudget::default();
        budget.charge(&nested(97), 0).unwrap();
        let error = budget.charge(&nested(98), 0).unwrap_err();
        assert!(
            error
                .downcast_ref::<Error>()
                .is_some_and(|e| e.kind() == ErrorKind::InspectionLimit),
            "{error:?}"
        );
    }
}
