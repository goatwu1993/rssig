//! Inspection: read an untrusted signature into the parser's objects, and
//! project those into the report `rssig parse` prints. Nothing here is
//! verified: no signature, digest, trust store, clock, or filesystem access
//! belongs in this module.
use crate::crypto::Hash;
use crate::{
    domain::*,
    parse::{
        AlgorithmIdentifier, InspectedCms, InspectedSigner, InspectionBudget, InspectionKind,
        ParsedTime, Pe, SignedData,
    },
};
use alloc::{boxed::Box, collections::BTreeSet, string::String, string::ToString, vec};

/// The signature a file holds, read and not verified. It borrows the file:
/// each part of the signature is the parser's view of it, with its own octets.
#[derive(Debug)]
pub struct Inspection<'a> {
    format: InspectedFormat,
    signature: InspectedCms<'a>,
}
impl<'a> Inspection<'a> {
    /// What the file was read as.
    pub fn format(&self) -> InspectedFormat {
        self.format
    }
    /// The signature, with those nested in it, its timestamps and its
    /// countersignatures under their signers.
    pub fn signature(&self) -> &InspectedCms<'a> {
        &self.signature
    }
    /// What `rssig parse` prints: each part once, decoded, without its octets.
    pub fn report(&self) -> ParseReport {
        self.reported(false)
    }
    /// [`report`](Self::report) with the octets of each part as hex, what
    /// `rssig parse --include der` prints.
    pub fn report_with_der(&self) -> ParseReport {
        self.reported(true)
    }
    fn reported(&self, der: bool) -> ParseReport {
        let mut projection = Projection {
            der,
            certificates: BTreeSet::new(),
            revocations: BTreeSet::new(),
        };
        ParseReport {
            format: self.format,
            verification_performed: false,
            signatures: vec![projection.cms(&self.signature)],
        }
    }
}

/// The CMS signature embedded in a signed PE image, unverified.
pub fn pe(bytes: &[u8]) -> Result<Inspection<'_>, VerificationError> {
    inspect(Pe::parse(bytes)?.signature()?, InspectedFormat::Pe)
}

/// A standalone DER CMS SignedData, unverified.
pub fn cms(bytes: &[u8]) -> Result<Inspection<'_>, VerificationError> {
    inspect(bytes, InspectedFormat::Cms)
}

fn inspect(bytes: &[u8], format: InspectedFormat) -> Result<Inspection<'_>, VerificationError> {
    Ok(Inspection {
        format,
        signature: SignedData::inspect(bytes, &mut InspectionBudget::default())?,
    })
}

/// The report of a certificate object: every field a result or `parse`
/// prints of a certificate, from the bytes the object was decoded from.
/// Nothing is verified, and the report judges nothing: a basicConstraints,
/// keyUsage or extKeyUsage that does not decode, or is repeated, is listed
/// in `undecoded_extensions` (PATH-015). The report
/// holds the certificate's DER again, as hex.
pub fn certificate(certificate: &crate::x509::Certificate) -> CertificateReport {
    certificate.report()
}

/// Writes one report. A signature nested in another often carries the same
/// certificates, so a choice is written whole at its first place only.
struct Projection {
    /// Whether the octets of each part were asked for.
    der: bool,
    /// The digests of the certificate choices written so far.
    certificates: BTreeSet<String>,
    /// Those of the revocation choices, which are not decoded: one that holds
    /// a certificate's octets does not stand for the certificate.
    revocations: BTreeSet<String>,
}
impl Projection {
    fn octets(&self, der: &[u8]) -> Option<String> {
        self.der.then(|| hex(der))
    }
    fn cms(&mut self, cms: &InspectedCms<'_>) -> ParsedCmsReport {
        let parsed = &cms.signed_data;
        ParsedCmsReport {
            version: small(parsed.version_der()),
            version_der: self.octets(parsed.version_der()),
            content_type: parsed.content_type().to_string(),
            detached: parsed.content_der().is_none(),
            content_der: parsed.content_der().and_then(|der| self.octets(der)),
            digest_algorithms: parsed
                .digest_algorithms()
                .iter()
                .map(|algorithm| self.algorithm(algorithm))
                .collect(),
            certificate_choices: parsed
                .certificate_choices()
                .iter()
                .map(|choice| {
                    let (sha256, first) = first(&mut self.certificates, choice.as_der());
                    ParsedCertificateChoice {
                        tag: choice.tag(),
                        sha256,
                        der: self.octets(choice.as_der()).filter(|_| first),
                        certificate: choice
                            .x509()
                            .filter(|_| first)
                            .map(|certificate| self.certificate(certificate, choice.as_der())),
                    }
                })
                .collect(),
            revocation_choices: parsed
                .revocation_choices_der()
                .iter()
                .map(|der| {
                    let (sha256, first) = first(&mut self.revocations, der);
                    ParsedRevocationChoice {
                        tag: der[0],
                        sha256,
                        der: self.octets(der).filter(|_| first),
                    }
                })
                .collect(),
            inspection: ParsedCmsInspection {
                signers: cms.signers.iter().map(|s| self.signer(s)).collect(),
                tst_info: cms.tst_info.as_ref().map(|info| ParsedTstInfo {
                    policy: info.policy.clone(),
                    imprint_algorithm: self.algorithm(&info.imprint_algorithm),
                    imprint: hex(info.imprint),
                    serial_number: hex(content(info.serial_number_der)),
                    parsed_time: self.time(&info.parsed_time),
                    optional_fields: info
                        .optional_fields
                        .iter()
                        .map(|field| ParsedOptionalField {
                            tag: field[0],
                            der: self.octets(field),
                        })
                        .collect(),
                }),
            },
        }
    }
    fn algorithm(&self, algorithm: &AlgorithmIdentifier<'_>) -> ParsedAlgorithmReport {
        ParsedAlgorithmReport {
            oid: algorithm.oid().to_string(),
            parameters_der: algorithm.parameters_der().and_then(|der| self.octets(der)),
        }
    }
    fn certificate(
        &self,
        certificate: &crate::x509_model::Certificate,
        der: &[u8],
    ) -> CertificateReport {
        let mut report = CertificateReport::new(certificate, der);
        // The choice has it as `der`.
        report.der_hex = None;
        if !self.der {
            for extension in &mut report.extensions {
                extension.value_der_hex = None;
            }
            for name in [&mut report.subject, &mut report.issuer] {
                for attribute in name.rdns.iter_mut().flatten() {
                    // A value that is no text has nothing else to show it.
                    if attribute.value.is_some() {
                        attribute.raw_value_hex = None;
                    }
                }
            }
        }
        report
    }
    fn time(&self, time: &ParsedTime<'_>) -> ParsedTimeReport {
        ParsedTimeReport {
            der: self.octets(time.as_der()),
            unix_seconds: time.unix_seconds(),
            fractional_seconds: time.fractional_seconds().map(Into::into),
        }
    }
    fn signer(&mut self, signer: &InspectedSigner<'_>) -> ParsedSignerInspection {
        ParsedSignerInspection {
            der: self.octets(signer.signer.as_der()),
            children: signer
                .children
                .iter()
                .map(|child| ParsedChildInspection {
                    kind: match child.kind {
                        InspectionKind::Nested => InspectionChildKind::Nested,
                        InspectionKind::Rfc3161 => InspectionChildKind::Rfc3161,
                        InspectionKind::Pkcs9Countersignature => {
                            InspectionChildKind::Pkcs9Countersignature
                        }
                    },
                    value_der: self
                        .octets(child.value_der)
                        .filter(|_| child.countersigner.is_none()),
                    cms: child.cms.as_ref().map(|cms| Box::new(self.cms(cms))),
                    countersigner: child.countersigner.as_ref().map(|s| self.signer(s)),
                    parsed_time: child.parsed_time.as_ref().map(|time| self.time(time)),
                })
                .collect(),
        }
    }
}

/// The digest of a choice, and whether `written` did not have it yet.
fn first(written: &mut BTreeSet<String>, der: &[u8]) -> (String, bool) {
    let sha256 = hex(&Hash::Sha256.digest(der));
    let first = written.insert(sha256.clone());
    (sha256, first)
}

/// The octets of a DER value that the parser has read.
fn content(mut der: &[u8]) -> &[u8] {
    crate::der::take(&mut der).map_or(&[], |node| node.body)
}

/// A nonnegative INTEGER of at most 64 bits.
fn small(der: &[u8]) -> Option<u64> {
    let octets = content(der);
    let octets = octets.strip_prefix(&[0]).unwrap_or(octets);
    (octets.len() <= 8).then(|| octets.iter().fold(0, |n, b| n << 8 | u64::from(*b)))
}

/// The CMS signature embedded in a signed CAB, unverified.
pub fn cab(bytes: &[u8]) -> Result<Inspection<'_>, VerificationError> {
    container(crate::parse::Cab::parse(bytes)?.signature(), true)
}

/// The CMS signature embedded in a signed NAVX file, unverified.
pub fn navx(bytes: &[u8]) -> Result<Inspection<'_>, VerificationError> {
    container(crate::parse::Navx::parse(bytes)?.signature(), false)
}

fn container(signature: &[u8], cab: bool) -> Result<Inspection<'_>, VerificationError> {
    // CAB can contain up to seven trailing zero padding bytes after CMS.
    let mut rest = signature;
    let node = crate::der::take(&mut rest)
        .map_err(|e| VerificationError::from_internal(e, ErrorCode::MalformedCms, Stage::Cms))?;
    let valid_padding = if cab {
        rest.len() <= 7 && rest.iter().all(|b| *b == 0)
    } else {
        rest.is_empty()
    };
    if !valid_padding {
        return Err(VerificationError::new(
            ErrorCode::MalformedCms,
            Stage::Cms,
            "invalid trailing data in embedded CMS signature",
        ));
    }
    let format = if cab {
        InspectedFormat::Cab
    } else {
        InspectedFormat::Navx
    };
    inspect(node.full, format)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A version is read to 64 bits, with or without the zero octet that
    /// keeps an INTEGER positive, and left out beyond them.
    #[test]
    fn a_version_is_a_number_of_at_most_64_bits() {
        for (der, version) in [
            (&[2, 1, 0][..], Some(0)),
            (&[2, 1, 99], Some(99)),
            (&[2, 2, 0, 0x80], Some(0x80)),
            (&[2, 2, 1, 2], Some(0x0102)),
            (
                &[2, 9, 0, 0xff, 255, 255, 255, 255, 255, 255, 255],
                Some(u64::MAX),
            ),
            (&[2, 9, 1, 0, 0, 0, 0, 0, 0, 0, 0], None),
        ] {
            assert_eq!(small(der), version, "{der:?}");
        }
    }

    /// INSPECT-004: a TSTInfo's serial number and the fields after its time
    /// are the token's, the latter with their DER only when asked.
    #[test]
    fn a_tst_info_is_reported_from_its_own_octets() {
        let file = include_bytes!("../../tests/fixtures/tsa-extensions.exe");
        let inspection = pe(file).unwrap();
        let child = &inspection.signature().signers[0].children[0];
        let info = child.cms.as_ref().unwrap().tst_info.as_ref().unwrap();
        for (report, asked) in [
            (inspection.report(), false),
            (inspection.report_with_der(), true),
        ] {
            let token = report.signatures[0].inspection.signers[0].children[0]
                .cms
                .as_ref()
                .unwrap();
            let reported = token.inspection.tst_info.as_ref().unwrap();
            assert!(!info.optional_fields.is_empty());
            assert_eq!(
                hex(&info.serial_number_der[2..]),
                reported.serial_number,
                "a short INTEGER"
            );
            assert_eq!(reported.imprint, hex(info.imprint));
            assert_eq!(info.optional_fields.len(), reported.optional_fields.len());
            for (field, reported) in info.optional_fields.iter().zip(&reported.optional_fields) {
                assert_eq!(reported.tag, field[0]);
                assert_eq!(reported.der, asked.then(|| hex(field)));
            }
            assert!(!token.detached);
        }
        let detached = include_bytes!("../../tests/fixtures/parse-nested-depth8.der");
        assert!(cms(detached).unwrap().report().signatures[0].detached);
    }
}
