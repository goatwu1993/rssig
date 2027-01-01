//! Timestamp binding, TSA trust and canonical time decoding.
use super::{VerifyOptions, budget::Budget};
use crate::{
    cms::{self, SignedData},
    crypto::Hash,
    der::{self, Node},
    domain::*,
    quoted,
    result::Timestamp,
    trust,
};
use ::der::{Decode, Encode};
#[cfg(test)]
use alloc::vec;
use alloc::{format, string::String, vec::Vec};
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
/// Beside it stands what CMS-023 (`cms::Signer::guarded`) and, for an RFC 3161
/// token, TSA-011 say of the timestamp's own signer, which the caller fails
/// for after the signature's certificate path.
pub(crate) fn verify_timestamp(
    certificates: &[crate::report::DecodedCertificate],
    signer: &cms::Signer<'_, '_>,
    options: &VerifyOptions<'_>,
    budget: &Budget,
    authenticode: bool,
) -> Result<(Option<Timestamp>, Result<()>)> {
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
    let mut guarded = Ok(());
    for (oid, values) in &signer.unsigned {
        if oid.as_slice() == cms::RFC3161 || oid.as_slice() == cms::CMS_TIMESTAMP {
            ensure!(
                values.len() == 1 && timestamp.is_none(),
                "multiple timestamps are unsupported"
            );
            let mut token = SignedData::parse_timestamp_token(values[0].full)?;
            // The token's own certificates, before the signature's join them
            // as path candidates: what a result gives of the token. The
            // octets and the decoding are shared, not copied, and none is
            // hashed until it is asked for.
            let token_certificates = token
                .certs
                .iter()
                .map(crate::result::TokenCertificate::of)
                .collect();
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
            if !options.allow_sha1 && hash == Hash::Sha1 {
                return Err(VerificationError::new(
                    ErrorCode::WeakAlgorithm,
                    Stage::Timestamp,
                    "SHA-1 timestamp imprint requires --allow-sha1",
                )
                .into());
            }
            let expected = imprint[1].expect(4)?.body;
            let computed = hash.digest(signer.signature);
            if expected != computed {
                return Err(VerificationError::new(
                    ErrorCode::TimestampImprintMismatch,
                    Stage::Timestamp,
                    "timestamp imprint mismatch",
                )
                .detail("expected", quoted::octets(expected, quoted::SHORT))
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
            budget.signatures_and_timestamps.charge(1)?;
            let tsa = token.verify(token.signers[0], options.allow_sha1)?;
            if let Some(field) = tsa_name {
                let checked = check_tsa_name(field, tsa.cert);
                // The fuzz seeds of the matcher are the calls the committed
                // fixtures make (TSA-T005).
                #[cfg(all(test, feature = "verify"))]
                crate::tests::tsa_name_seeds::record(field, tsa.cert, &checked);
                checked?;
            }
            let path = if let Some(trust) = options.trust {
                let trusted = trust.verify(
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
                )?;
                Some(trusted.path)
            } else {
                None
            };
            let named = check_signing_certificate(&tsa.signed, tsa.cert);
            guarded = tsa.guarded.and(named);
            timestamp = Some(Timestamp {
                kind: TimestampKind::Rfc3161,
                signing_time: at,
                fractional_seconds,
                signer: tsa.cert.object(),
                token_certificates,
                other_certificate_choices: token.unverified_certificate_choices,
                path,
            });
        } else if oid.as_slice() == cms::COUNTERSIGN {
            ensure!(
                values.len() == 1 && timestamp.is_none(),
                "multiple timestamps are unsupported"
            );
            budget.signatures_and_timestamps.charge(1)?;
            let tsa = cms::verify_countersigner(
                certificates,
                values[0],
                signer.signature,
                options.allow_sha1,
                authenticode && options.allow_countersignature_content_type,
            )?;
            let time = cms::attribute(&tsa.signed, &[42, 134, 72, 134, 247, 13, 1, 9, 5])?
                .context("countersignature lacks signingTime")?;
            let at = countersignature_time(time)?;
            if at > options.now {
                return Err(timestamp_in_future(at, None, options.now).into());
            }
            let path = if let Some(trust) = options.trust {
                let trusted = trust.verify(
                    trust::ChainRequest {
                        leaf: tsa.cert,
                        certificates,
                        eku: trust::TIME_STAMPING,
                        signing_time: Some(trust::SigningTime {
                            seconds: at,
                            fraction: None,
                        }),
                        now: options.now,
                        revocation: options.check_revocation,
                        critical_tsa_eku: options.require_critical_tsa_eku,
                        absent_eku: trust::AbsentEku::Rejected,
                    },
                    budget,
                )?;
                Some(trusted.path)
            } else {
                None
            };
            guarded = tsa.guarded;
            timestamp = Some(Timestamp {
                kind: TimestampKind::Pkcs9Countersignature,
                signing_time: at,
                fractional_seconds: None,
                signer: tsa.cert.object(),
                token_certificates: Vec::new(),
                other_certificate_choices: Vec::new(),
                path,
            });
        }
    }
    Ok((timestamp, guarded))
}

/// TSA-011: an RFC 3161 token's signer signs a signingCertificate or a
/// signingCertificateV2, and the first ID of each it signs names `cert`, the
/// certificate that verified the token. A later ID may name any certificate.
/// CMS-023 holds each attribute to one instance and one value.
fn check_signing_certificate(
    signed: &cms::Attributes<'_>,
    cert: &crate::report::DecodedCertificate,
) -> Result<()> {
    let mut found = false;
    for (id, name) in [
        (cms::SIGNING_CERTIFICATE, "signingCertificate"),
        (cms::SIGNING_CERTIFICATE_V2, "signingCertificateV2"),
    ] {
        let Some(value) = cms::attribute(signed, id)? else {
            continue;
        };
        found = true;
        let v2 = id == cms::SIGNING_CERTIFICATE_V2;
        let named = names_certificate(value, v2, cert)
            .with_context(|| format!("the token's {name} is malformed"))?;
        ensure!(
            named,
            "the token's {name} does not name the TSA certificate first"
        );
    }
    ensure!(
        found,
        "the token's signer has no signingCertificate or signingCertificateV2"
    );
    Ok(())
}

/// Whether the first ID of a SigningCertificate, or of a SigningCertificateV2
/// where `v2`, names `cert`: by the digest of its octets and, where the ID has
/// them, by its serial number and an issuer of one directoryName, compared as
/// TSA-006 compares names. Every ID, and the policies after them, must have
/// their shape (RFC 5035 sections 3 to 6).
fn names_certificate(
    value: Node<'_>,
    v2: bool,
    cert: &crate::report::DecodedCertificate,
) -> Result<bool> {
    let fields = value.expect(0x30)?.children()?;
    let (ids, policies) = match fields.as_slice() {
        [ids] => (ids, None),
        [ids, policies] => (ids, Some(policies)),
        _ => anyhow::bail!("expected a list of IDs and at most one of policies"),
    };
    // RFC 5035 lets the list be empty, as a certificate's may not be.
    if let Some(policies) = policies.map(|list| list.expect(0x30)).transpose()? {
        ensure!(
            policies.body.is_empty() || trust::policies_decode(policies.full),
            "the policies do not decode"
        );
    }
    let ids = ids.expect(0x30)?.children()?;
    let ids = ids
        .iter()
        .map(|id| CertificateId::read(*id, v2))
        .collect::<Result<Vec<_>>>()?;
    let first = ids.first().context("the list of IDs is empty")?;
    let hash = match first.algorithm {
        Some(algorithm) => cms::algorithm(algorithm)?,
        None if v2 => Hash::Sha256,
        None => Hash::Sha1,
    };
    if first.digest != hash.digest(cert.der()) {
        return Ok(false);
    }
    let Some((names, serial)) = first.issuer_serial else {
        return Ok(true);
    };
    let names = der::fields(names, 1)?;
    let issuer = trust::directory_name(names[0]).context("the issuer is no directoryName")?;
    let own = &cert.tbs_certificate;
    let own_issuer = crate::universal_string::name_der(&own.issuer).map_err(crate::compat_error)?;
    let own_serial = own.serial_number.to_der().map_err(crate::compat_error)?;
    Ok(serial.full == own_serial
        && trust::NameDigest::of(issuer) == trust::NameDigest::of(&own_issuer))
}

fn judge_oid(node: Node<'_>) -> Result<()> {
    ensure!(
        crate::oid::is_oid_content(node.expect(6)?.body),
        "malformed OID"
    );
    Ok(())
}

/// An ESSCertID, or an ESSCertIDv2, which alone may name its digest's
/// algorithm. The issuer is GeneralNames.
struct CertificateId<'a> {
    algorithm: Option<Node<'a>>,
    digest: &'a [u8],
    issuer_serial: Option<(Node<'a>, Node<'a>)>,
}

impl<'a> CertificateId<'a> {
    fn read(id: Node<'a>, v2: bool) -> Result<Self> {
        let fields = id.expect(0x30)?.children()?;
        let (algorithm, fields) = match fields.as_slice() {
            [algorithm, rest @ ..] if v2 && algorithm.tag == 0x30 => {
                let fields =
                    crate::parse::cms::algorithm_fields(*algorithm, "invalid hashAlgorithm")?;
                judge_oid(fields[0])?;
                (Some(*algorithm), rest)
            }
            fields => (None, fields),
        };
        let (digest, issuer_serial) = match fields {
            [digest] => (digest, None),
            [digest, issuer_serial] => {
                let fields = der::fields(issuer_serial.expect(0x30)?, 2)?;
                let (issuer, serial) = (fields[0].expect(0x30)?, fields[1]);
                let names = issuer.children()?;
                ensure!(!names.is_empty(), "the issuer has no name");
                for name in names {
                    // An x400Address decodes elsewhere, and not here (TSA-011).
                    ensure!(
                        name.tag != 0xa3
                            && crate::universal_string::judge_general_name(name.full).is_ok(),
                        "an issuer does not decode"
                    );
                }
                ::der::asn1::IntRef::from_der(serial.full).map_err(crate::compat_error)?;
                (digest, Some((issuer, serial)))
            }
            _ => anyhow::bail!("expected a digest and at most an issuer and serial number"),
        };
        let digest = digest.expect(4)?.body;
        ensure!(!digest.is_empty(), "an ID's digest is empty");
        Ok(Self {
            algorithm,
            digest,
            issuer_serial,
        })
    }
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
/// reads in a directoryName a UniversalString (PATH-034) and an RDN that repeats
/// an attribute (PATH-048), which that decoder does not. A malformed field or
/// subjectAltName fails closed without a mismatch reason (TSA-008).
pub(crate) fn check_tsa_name(field: &[u8], cert: &crate::report::DecodedCertificate) -> Result<()> {
    let mut body = der::one(field, 0xa0)?.body;
    let name = der::take(&mut body)?;
    ensure!(
        body.is_empty(),
        "TSTInfo tsa holds more than one GeneralName"
    );
    crate::universal_string::judge_general_name(name.full)
        .map_err(|_| anyhow::anyhow!("GeneralName {:#x} does not decode", name.tag))
        .context("TSTInfo tsa is not a GeneralName")?;
    // Of a name, its digest as names compare.
    let wanted = trust::directory_name(name).map(trust::NameDigest::of);
    let scope = cert.scope();
    if let Some(wanted) = &wanted
        && scope.subject_digest(cert)? == wanted
    {
        return Ok(());
    }
    // Every subjectAltName, as OpenSSL reads them; a repeated one fails the
    // TSA's path (PATH-014) in trusted verification.
    let names = scope.alternative_names(cert);
    let found = match &wanted {
        Some(wanted) => names.find(wanted),
        None => names.holds(cert, name.full),
    };
    if found {
        return Ok(());
    }
    if let Some(failure) = &names.failure {
        anyhow::bail!("{failure}");
    }
    Err(VerificationError::new(
        ErrorCode::InvalidTimestamp,
        Stage::Timestamp,
        "TSTInfo tsa does not name the TSA certificate",
    )
    .detail("reason", "tsa_name_mismatch")
    .detail("tsa_name", quoted::octets(name.full, quoted::WRITTEN))
    .about(cert)
    .into())
}

/// Fuzzing and tests only: [`check_signing_certificate`] on `input`, a Name
/// and then the value of the attribute, taken as each of the two, for a
/// certificate of that subject and issuer; whether the value names it as each,
/// or `None` when the Name does not decode. Panics unless the value that RFC
/// 5035 makes of the certificate names it.
#[cfg(any(all(test, feature = "verify"), feature = "fuzzing"))]
pub(crate) fn fuzz_signing_certificate(mut input: &[u8]) -> Option<[bool; 2]> {
    use ::der::{Header, Tag, TagNumber};
    let name = der::take(&mut input).ok()?.full;
    let cert = fuzz_certificate(name, &[])?;
    let value = der::take(&mut input).ok()?;
    let encode = |tag, body: &[u8]| {
        let header = Header::new(tag, body.len()).and_then(|header| header.to_der());
        [&header.expect("an input's length encodes"), body].concat()
    };
    let issuer = crate::universal_string::name_der(&cert.tbs_certificate.issuer).ok()?;
    let directory = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber::N4,
    };
    let names = encode(Tag::Sequence, &encode(directory, &issuer));
    let serial = cert.tbs_certificate.serial_number.to_der().ok()?;
    let issuer_serial = encode(Tag::Sequence, &[names, serial].concat());
    fn judge(id: &[u8], value: Node<'_>, cert: &crate::report::DecodedCertificate) -> Result<()> {
        check_signing_certificate(&Vec::from([(id.to_vec(), Vec::from([value]))]), cert)
    }
    Some(
        [
            (cms::SIGNING_CERTIFICATE, Hash::Sha1),
            (cms::SIGNING_CERTIFICATE_V2, Hash::Sha256),
        ]
        .map(|(id, hash)| {
            let digest = encode(Tag::OctetString, &hash.digest(cert.der()));
            let made = [digest, issuer_serial.clone()].concat();
            let made = (0..3).fold(made, |body, _| encode(Tag::Sequence, &body));
            let made = der::one(&made, 0x30).expect("the value made is one SEQUENCE");
            judge(id, made, &cert).expect("the value made of the certificate names it");
            judge(id, value, &cert).is_ok()
        }),
    )
}

/// Fuzzing and tests only (TSA-T005): [`check_tsa_name`] on a `tsa` field
/// and a TSA certificate that carries `subject` (a DER Name) and one
/// subjectAltName extension per entry of `alt_names`, whose value is that
/// entry's octets, decodable or not. The issuer repeats the subject, and
/// every other field of the certificate is fixed: the matcher reads only the
/// subject and the subjectAltNames, and the mismatch error names the
/// certificate by its subject and its digest. `None` when no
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
    let cert = fuzz_certificate(subject, alt_names)?;
    Some(check_tsa_name(field, &cert).map_err(|error| {
        VerificationError::from_internal(error, ErrorCode::InvalidTimestamp, Stage::Timestamp)
    }))
}

/// The certificate of [`fuzz_tsa_name`].
#[cfg(any(all(test, feature = "verify"), feature = "fuzzing"))]
pub(crate) fn fuzz_certificate(
    subject: &[u8],
    alt_names: &[&[u8]],
) -> Option<crate::report::DecodedCertificate> {
    use crate::x509_model::{
        AlgorithmIdentifier, Certificate, Extension, SubjectPublicKeyInfo, TbsCertificate,
    };
    use ::der::asn1::{BitString, GeneralizedTime, OctetString};
    use x509_cert::{
        certificate::Version, serial_number::SerialNumber, time::Time, time::Validity,
    };
    let subject = crate::universal_string::name_from_der(subject).ok()?;
    let time = |seconds| {
        GeneralizedTime::from_unix_duration(core::time::Duration::from_secs(seconds))
            .map(Time::GeneralTime)
            .expect("a time between 1970 and 9999")
    };
    // ecdsa-with-SHA256 and id-ecPublicKey: identifiers only, nothing reads
    // the key or the signature.
    let algorithm = |oid| AlgorithmIdentifier {
        oid,
        parameters: None,
    };
    let signature =
        algorithm(::der::oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2").into());
    let extensions = alt_names
        .iter()
        .map(|value| {
            Some(Extension {
                extn_id: <x509_cert::ext::pkix::SubjectAltName as ::der::oid::AssociatedOid>::OID
                    .into(),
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
            subject_public_key_info: SubjectPublicKeyInfo {
                algorithm: algorithm(
                    ::der::oid::ObjectIdentifier::new_unwrap("1.2.840.10045.2.1").into(),
                ),
                subject_public_key: BitString::from_bytes(&[4]).expect("one octet"),
            },
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Some(extensions),
        },
        signature_algorithm: signature,
        signature: BitString::from_bytes(&[]).expect("no octets"),
    };
    // An encoding that fails is not the report's concern.
    Some(crate::report::DecodedCertificate::from_decoded(
        cert.clone(),
        &crate::universal_string::certificate_der(&cert).unwrap_or_default(),
    ))
}

/// 2050-01-01T00:00:00Z, the first second a UTCTime cannot write.
const YEAR_2050: u64 = 2_524_608_000;

/// TSA-005: the Unix seconds of a PKCS#9 countersignature's signingTime, in
/// the form RFC 5652 section 11.3 gives its year: a UTCTime before 2050, a
/// GeneralizedTime from 2050 on, and never a fraction. An RFC 3161 token's
/// genTime has its own profile (`crate::parse::TstInfo`), and inspection
/// reads a signingTime in either form (`ParsedTime`).
fn countersignature_time(node: Node<'_>) -> Result<u64> {
    let time = crate::parse::ParsedTime::parse(node.full).map_err(|error| error.inner)?;
    let at = time.unix_seconds();
    ensure!(
        time.fractional_seconds().is_none() && (node.tag == 0x17 || at >= YEAR_2050),
        "countersignature signingTime must be a UTCTime before 2050 and have no fraction"
    );
    Ok(at)
}

#[cfg(test)]
mod time_tests {
    use super::*;
    use alloc::string::ToString;

    fn time(tag: u8, text: &str) -> Result<u64> {
        let mut bytes = vec![tag, text.len() as u8];
        bytes.extend_from_slice(text.as_bytes());
        countersignature_time(der::one(&bytes, tag)?)
    }

    #[test]
    fn a_countersignature_time_has_the_form_rfc_5652_gives_its_year() {
        for (tag, text, seconds) in [
            (0x17, "700101000000Z", 0),
            (0x17, "270115080000Z", 1_800_000_000),
            (0x17, "491231235959Z", YEAR_2050 - 1),
            (0x18, "20500101000000Z", YEAR_2050),
            (0x18, "99991231235959Z", 253_402_300_799),
        ] {
            assert_eq!(time(tag, text).unwrap(), seconds, "{text}");
        }
        let form = |tag, text: &str| {
            let error = time(tag, text).unwrap_err().to_string();
            assert!(error.contains("must be a UTCTime before 2050"), "{text}");
        };
        // A four-digit year before 2050, and a fraction in any year.
        for text in [
            "19700101000000Z",
            "20270115080000Z",
            "20491231235959Z",
            "20270115080000.5Z",
            "20491231235959.999Z",
            "20500101000000.5Z",
        ] {
            form(0x18, text);
        }
        // No Time rssig reads: noncanonical, no calendar date, or before 1970,
        // which RFC 5652 writes as a UTCTime from 1950 and as a
        // GeneralizedTime before it.
        for (tag, text) in [
            (0x17, "270230080000Z"),
            (0x17, "2701150800Z"),
            (0x17, "270115080000+0000"),
            (0x17, "691231235959Z"),
            (0x18, "19491231235959Z"),
            (0x18, "20500101000000.50Z"),
            (0x18, "20500101000000+0000"),
            (0x04, "270115080000Z"),
        ] {
            assert!(time(tag, text).is_err(), "{text}");
        }
    }

    /// PATH-020 reads a certificate's date before 1970, not a signingTime's or
    /// a genTime's.
    #[test]
    fn a_signing_time_before_1970_is_not_read() {
        for (der, read) in [
            (&b"\x17\x0d700101000000Z"[..], true),
            (b"\x17\x0d691231235959Z", false),
            (b"\x18\x0f19700101000000Z", true),
            (b"\x18\x0f19691231235959Z", false),
        ] {
            assert_eq!(crate::parse::ParsedTime::parse(der).is_ok(), read);
        }
    }
}
