//! Inspection: project untrusted parser values into owned, serializable
//! reports. Nothing here is verified: no signature, digest, trust store,
//! clock, or filesystem access belongs in this module.
use crate::{
    domain::*,
    parse::{InspectedCms, InspectedSigner, InspectionBudget, ParsedTime, Pe, SignedData},
};
use alloc::{boxed::Box, string::ToString, vec};

/// The CMS signatures embedded in a signed PE image, unverified.
pub fn pe(bytes: &[u8]) -> Result<ParseReport, VerificationError> {
    let pe = Pe::parse(bytes)?;
    let mut budget = InspectionBudget::default();
    Ok(ParseReport {
        format: InspectedFormat::Pe,
        verification_performed: false,
        signatures: pe
            .signatures()?
            .into_iter()
            .map(|bytes| signed_data(bytes, &mut budget))
            .collect::<Result<_, _>>()?,
    })
}

/// A standalone DER CMS SignedData, unverified.
pub fn cms(bytes: &[u8]) -> Result<ParseReport, VerificationError> {
    Ok(ParseReport {
        format: InspectedFormat::Cms,
        verification_performed: false,
        signatures: vec![signed_data(bytes, &mut InspectionBudget::default())?],
    })
}

fn signed_data(
    bytes: &[u8],
    budget: &mut InspectionBudget,
) -> Result<ParsedCmsReport, VerificationError> {
    inspected(SignedData::inspect(bytes, budget)?)
}

fn project(
    parsed: &SignedData<'_>,
    inspection: ParsedCmsInspection,
) -> Result<ParsedCmsReport, VerificationError> {
    let certificate_choices = parsed
        .certificate_choices()
        .iter()
        .map(|choice| {
            Ok(ParsedCertificateChoice {
                tag: choice.tag(),
                der: hex(choice.as_der()),
                certificate: choice
                    .x509()
                    .map(|certificate| CertificateReport::new(certificate, choice.as_der()))
                    .transpose()
                    .map_err(|error| {
                        VerificationError::from_internal(
                            error,
                            ErrorCode::InvalidCertificate,
                            Stage::Certificate,
                        )
                    })?,
            })
        })
        .collect::<Result<_, VerificationError>>()?;
    Ok(ParsedCmsReport {
        version_der: hex(parsed.version_der()),
        content_type: parsed.content_type().to_string(),
        content_der: parsed.content_der().map(hex),
        digest_algorithms: parsed
            .digest_algorithms()
            .iter()
            .map(|algorithm| ParsedAlgorithmReport {
                oid: algorithm.oid().to_string(),
                der: hex(algorithm.as_der()),
                parameters_der: algorithm.parameters_der().map(hex),
            })
            .collect(),
        certificate_choices,
        revocation_choices_der: parsed
            .revocation_choices_der()
            .iter()
            .map(|der| hex(der))
            .collect(),
        signer_infos_der: parsed.signer_infos().iter().copied().map(hex).collect(),
        inspection,
    })
}

fn parsed_time(time: &ParsedTime<'_>) -> ParsedTimeReport {
    ParsedTimeReport {
        der: hex(time.as_der()),
        unix_seconds: time.unix_seconds(),
        fractional_seconds: time.fractional_seconds().map(Into::into),
    }
}
fn inspected(cms: InspectedCms<'_>) -> Result<ParsedCmsReport, VerificationError> {
    let inspection = ParsedCmsInspection {
        signers: cms
            .signers
            .into_iter()
            .map(inspected_signer)
            .collect::<Result<_, _>>()?,
        tst_info: cms.tst_info.map(|info| ParsedTstInfo {
            der: hex(info.as_der()),
            policy: info.policy.to_string(),
            imprint_algorithm: ParsedAlgorithmReport {
                oid: info.imprint_algorithm.oid().to_string(),
                der: hex(info.imprint_algorithm.as_der()),
                parameters_der: info.imprint_algorithm.parameters_der().map(hex),
            },
            imprint: hex(info.imprint),
            serial_number_der: hex(info.serial_number_der),
            parsed_time: parsed_time(&info.parsed_time),
            optional_fields_der: info.optional_fields.into_iter().map(hex).collect(),
        }),
    };
    project(&cms.signed_data, inspection)
}
fn inspected_signer(
    signer: InspectedSigner<'_>,
) -> Result<ParsedSignerInspection, VerificationError> {
    Ok(ParsedSignerInspection {
        der: hex(signer.signer.as_der()),
        children: signer
            .children
            .into_iter()
            .map(|child| {
                Ok(ParsedChildInspection {
                    kind: match child.kind {
                        crate::parse::InspectionKind::Nested => InspectionChildKind::Nested,
                        crate::parse::InspectionKind::Rfc3161 => InspectionChildKind::Rfc3161,
                        crate::parse::InspectionKind::Pkcs9Countersignature => {
                            InspectionChildKind::Pkcs9Countersignature
                        }
                    },
                    value_der: hex(child.value_der),
                    cms: child.cms.map(inspected).transpose()?.map(Box::new),
                    countersigner: child.countersigner.map(inspected_signer).transpose()?,
                    parsed_time: child.parsed_time.as_ref().map(parsed_time),
                })
            })
            .collect::<Result<_, VerificationError>>()?,
    })
}

/// The CMS signature embedded in a signed CAB, unverified.
pub fn cab(bytes: &[u8]) -> Result<ParseReport, VerificationError> {
    container(crate::parse::Cab::parse(bytes)?.signature(), true)
}

/// The CMS signature embedded in a signed NAVX file, unverified.
pub fn navx(bytes: &[u8]) -> Result<ParseReport, VerificationError> {
    container(crate::parse::Navx::parse(bytes)?.signature(), false)
}

fn container(signature: &[u8], cab: bool) -> Result<ParseReport, VerificationError> {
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
    let mut report = cms(node.full)?;
    report.format = if cab {
        InspectedFormat::Cab
    } else {
        InspectedFormat::Navx
    };
    Ok(report)
}
