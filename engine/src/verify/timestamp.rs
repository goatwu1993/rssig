//! Timestamp binding, TSA trust and canonical time decoding.
use super::{VerifyOptions, budget::Budget};
use crate::{
    cms::{self, SignedData},
    crypto::Hash,
    der::{self, Node},
    domain::*,
    trust,
};
#[cfg(test)]
use alloc::{format, vec};
use alloc::{string::String, vec::Vec};
use anyhow::{Context, Result, ensure};

/// `timestamp_in_future`, with the timestamp's fraction only when it has one
/// (LIB-T013: an absent value is left out, never `null`).
fn timestamp_in_future(at: u64, fractional_seconds: Option<&str>, now: u64) -> VerificationError {
    let error = VerificationError::new(
        ErrorCode::TimestampInFuture,
        Stage::Timestamp,
        "timestamp is in the future",
    )
    .detail("signing_time", at);
    error
        .detail_if_some("fractional_seconds", fractional_seconds)
        .detail("validation_time", now)
}

/// The signer's one timestamp, if any. `authenticode` is false for an RDP
/// signer: `VerifyOptions::allow_countersignature_content_type` lets only a
/// legacy Authenticode countersignature carry contentType id-data (CMS-006).
pub(crate) fn verify_timestamp(
    certificates: &[crate::report::DecodedCertificate],
    signer: &cms::Signer<'_, '_>,
    options: &VerifyOptions<'_>,
    budget: &Budget,
    authenticode: bool,
) -> Result<Option<TimestampReport>> {
    // TSA-004: a signer has at most one timestamp. Count them before judging any,
    // so a second timestamp is never masked by the first one's own failure.
    let timestamps: usize = signer
        .unsigned
        .iter()
        .filter(|(oid, _)| {
            matches!(
                oid.as_slice(),
                cms::RFC3161 | cms::CMS_TIMESTAMP | cms::COUNTERSIGN
            )
        })
        .map(|(_, values)| values.len())
        .sum();
    ensure!(timestamps <= 1, "multiple timestamps are unsupported");
    let mut timestamp = None;
    for (oid, values) in &signer.unsigned {
        if oid.as_slice() == cms::RFC3161 || oid.as_slice() == cms::CMS_TIMESTAMP {
            ensure!(
                values.len() == 1 && timestamp.is_none(),
                "multiple timestamps are unsupported"
            );
            budget.cms(values[0].full)?;
            let mut token = SignedData::parse_timestamp_token(values[0].full)?;
            budget.certificates.charge(certificates.len())?;
            budget.certificate_bytes(certificates)?;
            token.certs.extend(certificates.iter().cloned());
            ensure!(
                token.content_type == cms::TST_INFO && token.signers.len() == 1,
                "invalid RFC3161 token"
            );
            let parsed =
                crate::parse::TstInfo::parse(token.content.full).map_err(|error| error.inner)?;
            ensure!(
                parsed.version_der == [2, 1, 1],
                "unsupported TSTInfo version"
            );
            // TSA-006: extensions have no rules yet and are rejected; the tsa
            // name is matched against the TSA certificate once the token's
            // signature has identified it.
            let mut tsa_name = None;
            for field in &parsed.optional_fields {
                ensure!(field[0] != 0xa1, "TSTInfo extensions are unsupported");
                if field[0] == 0xa0 {
                    tsa_name = Some(*field);
                }
            }
            let info = token.content.children()?;
            let imprint = der::fields(info[2].expect(0x30)?, 2)?;
            let hash = cms::algorithm(imprint[0])?;
            ensure!(
                options.allow_sha1 || hash != Hash::Sha1,
                "SHA-1 timestamp requires --allow-sha1"
            );
            let expected = imprint[1].expect(4)?.body;
            budget.hash_bytes.charge(signer.signature.len())?;
            let computed = hash.digest(signer.signature);
            if expected != computed {
                return Err(VerificationError::new(
                    ErrorCode::TimestampImprintMismatch,
                    Stage::Timestamp,
                    "timestamp imprint mismatch",
                )
                .detail("expected", hex(expected))
                .detail("computed", hex(&computed))
                .into());
            }
            let at = parsed.parsed_time.unix_seconds();
            let fractional_seconds: Option<String> =
                parsed.parsed_time.fractional_seconds().map(Into::into);
            if at > options.now || (at == options.now && fractional_seconds.is_some()) {
                return Err(
                    timestamp_in_future(at, fractional_seconds.as_deref(), options.now).into(),
                );
            }
            budget.signer()?;
            budget.crypto.charge(1)?;
            budget.report(1)?;
            budget.hash_bytes.charge(token.content.full.len())?;
            budget.hash_bytes.charge(token.signers[0].full.len())?;
            let tsa = token.verify(token.signers[0], options.allow_sha1)?;
            if let Some(field) = tsa_name {
                let checked = check_tsa_name(field, tsa.cert, budget);
                // The fuzz seeds of the matcher are the calls the committed
                // fixtures make (TSA-T005).
                #[cfg(all(test, feature = "verify"))]
                crate::tests::tsa_name_seeds::record(field, tsa.cert, &checked);
                checked?;
            }
            let trust_report = if let Some(trust) = options.trust {
                Some(trust.verify(
                    trust::ChainRequest {
                        leaf: tsa.cert,
                        certificates: &token.certs,
                        eku: trust::TIME_STAMPING,
                        signing_time: Some(trust::SigningTime {
                            seconds: at,
                            fraction: fractional_seconds.as_deref(),
                        }),
                        now: options.now,
                        revocation: options.check_revocation,
                        critical_tsa_eku: options.require_critical_tsa_eku,
                        absent_eku: trust::AbsentEku::Rejected,
                    },
                    budget,
                )?)
            } else {
                None
            };
            budget.certificate_bytes(core::slice::from_ref(tsa.cert))?;
            let certificate = CertificateReport::parse(tsa.cert);
            timestamp = Some(TimestampReport {
                fractional_seconds,
                kind: TimestampKind::Rfc3161,
                unverified_certificate_choices: token.unverified_certificate_choices,
                signing_time: at,
                certificate,
                trust: trust_report,
            });
        } else if oid.as_slice() == cms::COUNTERSIGN {
            ensure!(
                values.len() == 1 && timestamp.is_none(),
                "multiple timestamps are unsupported"
            );
            budget.cms_bytes.charge(values[0].full.len())?;
            budget.signer()?;
            budget.crypto.charge(1)?;
            budget.report(1)?;
            budget.hash_bytes.charge(signer.signature.len())?;
            budget.hash_bytes.charge(values[0].full.len())?;
            let tsa = cms::verify_countersigner(
                certificates,
                values[0],
                signer.signature,
                options.allow_sha1,
                authenticode && options.allow_countersignature_content_type,
            )?;
            let time = cms::attribute(&tsa.signed, &[42, 134, 72, 134, 247, 13, 1, 9, 5])?
                .context("countersignature lacks signingTime")?;
            let (at, fractional_seconds) = parse_time(time)?;
            if at > options.now || (at == options.now && fractional_seconds.is_some()) {
                return Err(
                    timestamp_in_future(at, fractional_seconds.as_deref(), options.now).into(),
                );
            }
            let trust_report = if let Some(trust) = options.trust {
                Some(trust.verify(
                    trust::ChainRequest {
                        leaf: tsa.cert,
                        certificates,
                        eku: trust::TIME_STAMPING,
                        signing_time: Some(trust::SigningTime {
                            seconds: at,
                            fraction: fractional_seconds.as_deref(),
                        }),
                        now: options.now,
                        revocation: options.check_revocation,
                        critical_tsa_eku: options.require_critical_tsa_eku,
                        absent_eku: trust::AbsentEku::Rejected,
                    },
                    budget,
                )?)
            } else {
                None
            };
            budget.certificate_bytes(core::slice::from_ref(tsa.cert))?;
            timestamp = Some(TimestampReport {
                fractional_seconds,
                kind: TimestampKind::Pkcs9Countersignature,
                unverified_certificate_choices: Vec::new(),
                signing_time: at,
                certificate: CertificateReport::parse(tsa.cert),
                trust: trust_report,
            });
        }
    }
    Ok(timestamp)
}

/// TSA-006: the TSTInfo `tsa` field (`[0] EXPLICIT GeneralName`) must name
/// the certificate that verified the token (RFC 3161 section 2.4.2). A
/// directoryName matches the subject or a directoryName in the
/// subjectAltName by OpenSSL's name comparison (CRL-041's); any other
/// GeneralName matches a subjectAltName entry with the same DER. This is
/// OpenSSL's `ts_check_signer_name`. The field must decode as a GeneralName,
/// and each subjectAltName searched as GeneralNames, with the decoder PATH-013
/// applies to a path certificate's subjectAltName
/// (`trust::subject_alt_name_decodes`), so trusted and integrity-only
/// verification agree on which names are malformed; the field alone also
/// reads a UniversalString in a directoryName (PATH-034), which that decoder
/// does not. A malformed field or subjectAltName fails closed without a
/// mismatch reason (TSA-008).
pub(crate) fn check_tsa_name(
    field: &[u8],
    cert: &crate::report::DecodedCertificate,
    budget: &Budget,
) -> Result<()> {
    use ::der::oid::AssociatedOid;
    let mut body = der::one(field, 0xa0)?.body;
    let name = der::take(&mut body)?;
    ensure!(
        body.is_empty(),
        "TSTInfo tsa holds more than one GeneralName"
    );
    let wanted = general_name(name).context("TSTInfo tsa is not a GeneralName")?;
    // The wanted Name is prepared once, however many names it meets, in the
    // encoding the certificate's names are compared in (`name_der`), so a
    // name compared by its bytes matches itself whichever order its SET OF
    // is written in (CRL-T127).
    let wanted = wanted.map(trust::CanonicalName::written_back);
    // Each comparison prepares the other name and may compare the wanted one
    // in full: charge both.
    let compare = |wanted: &trust::CanonicalName, other: &[u8]| -> Result<bool> {
        budget.decoded_bytes.charge(wanted.der().len())?;
        budget.decoded_bytes.charge(other.len())?;
        // The subject is already in that encoding; a subjectAltName's
        // directoryName is as written, so it is written back too.
        Ok(wanted.matches(&trust::CanonicalName::written_back(other)))
    };
    if let Some(wanted) = &wanted
        && compare(
            wanted,
            &crate::universal_string::name_der(&cert.tbs_certificate.subject)
                .map_err(crate::compat_error)?,
        )?
    {
        return Ok(());
    }
    // Every subjectAltName, as OpenSSL reads them; a repeated one fails the
    // TSA's path (PATH-014) in trusted verification.
    for extension in cert
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .filter(|extension| {
            extension.extn_id == <x509_cert::ext::pkix::SubjectAltName as AssociatedOid>::OID
        })
    {
        // The whole extension decodes before any entry compares, so a
        // malformed entry after the matching one still fails the token.
        let value = extension.extn_value.as_bytes();
        ensure!(
            trust::subject_alt_name_decodes(value),
            "TSA certificate subjectAltName does not decode"
        );
        for alt_name in der::one(value, 0x30)?.children()? {
            let found = match (&wanted, directory_name(alt_name)) {
                (Some(wanted), Some(alt_name)) => compare(wanted, alt_name)?,
                _ => alt_name.full == name.full,
            };
            if found {
                return Ok(());
            }
        }
    }
    // The report copies the field, in hex, and the certificate, as on the
    // success path.
    budget
        .decoded_bytes
        .charge(name.full.len().saturating_mul(2))?;
    budget.certificate_bytes(core::slice::from_ref(cert))?;
    Err(VerificationError::new(
        ErrorCode::InvalidTimestamp,
        Stage::Timestamp,
        "TSTInfo tsa does not name the TSA certificate",
    )
    .detail("reason", "tsa_name_mismatch")
    .detail("tsa_name", hex(name.full))
    .detail("certificate", CertificateReport::parse(cert))
    .into())
}

/// Fuzzing and tests only (TSA-T005): [`check_tsa_name`] on a `tsa` field
/// and a TSA certificate that carries `subject` (a DER Name) and one
/// subjectAltName extension per entry of `alt_names`, whose value is that
/// entry's octets, decodable or not. The issuer repeats the subject, and
/// every other field of the certificate is fixed: the matcher reads only the
/// subject and the subjectAltNames, and the mismatch report copies the whole
/// certificate. `None` when no
/// certificate can carry the input: `subject` does not decode as a Name, or
/// an `alt_names` entry is longer than the `der` crate encodes (256 MiB);
/// otherwise the matcher's result, tagged as the verifier tags its timestamp
/// step.
#[cfg(any(all(test, feature = "verify"), feature = "fuzzing"))]
pub(crate) fn fuzz_tsa_name(
    field: &[u8],
    subject: &[u8],
    alt_names: &[&[u8]],
) -> Option<core::result::Result<(), VerificationError>> {
    use ::der::asn1::{BitString, GeneralizedTime, OctetString};
    use x509_cert::{
        certificate::{Certificate, TbsCertificate, Version},
        ext::Extension,
        serial_number::SerialNumber,
        spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
        time::{Time, Validity},
    };
    let subject = crate::universal_string::name_from_der(subject).ok()?;
    let time = |seconds| {
        GeneralizedTime::from_unix_duration(core::time::Duration::from_secs(seconds))
            .map(Time::GeneralTime)
            .expect("a time between 1970 and 9999")
    };
    // ecdsa-with-SHA256 and id-ecPublicKey: identifiers only, nothing reads
    // the key or the signature.
    let algorithm = |oid| AlgorithmIdentifierOwned {
        oid,
        parameters: None,
    };
    let signature = algorithm(::der::oid::ObjectIdentifier::new_unwrap(
        "1.2.840.10045.4.3.2",
    ));
    let extensions = alt_names
        .iter()
        .map(|value| {
            Some(Extension {
                extn_id: <x509_cert::ext::pkix::SubjectAltName as ::der::oid::AssociatedOid>::OID,
                critical: false,
                extn_value: OctetString::new(*value).ok()?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let cert = Certificate {
        tbs_certificate: TbsCertificate {
            version: Version::V3,
            serial_number: SerialNumber::new(&[1]).expect("a one-octet serial"),
            signature: signature.clone(),
            issuer: subject.clone(),
            validity: Validity {
                not_before: time(1_700_000_000),
                not_after: time(1_900_000_000),
            },
            subject,
            subject_public_key_info: SubjectPublicKeyInfoOwned {
                algorithm: algorithm(::der::oid::ObjectIdentifier::new_unwrap(
                    "1.2.840.10045.2.1",
                )),
                subject_public_key: BitString::from_bytes(&[4]).expect("one octet"),
            },
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Some(extensions),
        },
        signature_algorithm: signature,
        signature: BitString::from_bytes(&[]).expect("no octets"),
    };
    let cert = {
        // An encoding that fails is not the report's concern: the matcher's
        // own budget charge reads the encoding too.
        crate::report::DecodedCertificate::from_decoded(
            cert.clone(),
            &crate::universal_string::certificate_der(&cert).unwrap_or_default(),
        )
    };
    Some(
        check_tsa_name(field, &cert, &Budget::default()).map_err(|error| {
            VerificationError::from_internal(error, ErrorCode::InvalidTimestamp, Stage::Timestamp)
        }),
    )
}

/// Decodes a GeneralName as x509-cert does (the decoder PATH-013 applies to a
/// subjectAltName, but for a UniversalString in a directoryName, PATH-034), and returns the Name a directoryName holds, or
/// `None` for any other alternative.
fn general_name(node: Node<'_>) -> Result<Option<&[u8]>> {
    crate::universal_string::decode_general_name(node.full)
        .map_err(|_| anyhow::anyhow!("GeneralName {:#x} does not decode", node.tag))?;
    Ok(directory_name(node))
}

/// The Name a directoryName (`[4] EXPLICIT Name`) holds, or `None` for any
/// other GeneralName. Only called on a GeneralName that decodes.
fn directory_name(node: Node<'_>) -> Option<&[u8]> {
    if node.tag != 0xa4 {
        return None;
    }
    der::one(node.body, 0x30).ok().map(|name| name.full)
}

fn parse_time(node: Node<'_>) -> Result<(u64, Option<String>)> {
    let time = crate::parse::ParsedTime::parse(node.full).map_err(|error| error.inner)?;
    Ok((
        time.unix_seconds(),
        time.fractional_seconds().map(Into::into),
    ))
}

#[cfg(test)]
mod time_tests {
    use super::*;

    fn time(text: &str) -> Result<(u64, Option<String>)> {
        let mut bytes = vec![0x18, text.len() as u8];
        bytes.extend_from_slice(text.as_bytes());
        parse_time(der::one(&bytes, 0x18)?)
    }

    #[test]
    fn generalized_time_preserves_fraction_and_requires_canonical_bounded_precision() {
        assert_eq!(time("20270115080000Z").unwrap(), (1800000000, None));
        assert_eq!(
            time("20270115080000.009Z").unwrap(),
            (1800000000, Some("009".into()))
        );
        assert!(time(&format!("20270115080000.{}1Z", "0".repeat(63))).is_ok());
        assert!(time(&format!("20270115080000.{}1Z", "0".repeat(64))).is_err());
        for text in [
            "20270115080000.Z",
            "20270115080000.0Z",
            "20270115080000.50Z",
            "20270115080000,5Z",
            "20270115080000.5+0000",
            "20270115080000.aZ",
            "20270230080000.5Z",
            "20270115086000.5Z",
        ] {
            assert!(time(text).is_err(), "{text}");
        }
    }
}
