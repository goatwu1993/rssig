//! Convert decoded certificate/CRL metadata into the public JSON domain.
// No `unwrap`, `expect`, `panic!` or `unreachable!` outside tests, as in
// `domain.rs` (LIB-T023): a report is built inside error construction.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable
    )
)]
use crate::x509_model::{Certificate, Name};
use crate::{crypto::Hash, domain::*};
use ::der::{Decode, Tagged};
use alloc::{
    borrow::ToOwned,
    format,
    rc::Rc,
    string::{String, ToString},
    sync::Arc,
    vec,
    vec::Vec,
};
use core::{cell::OnceCell, ops::Deref};

/// A certificate with the bytes it was decoded from (PATH-031, LIB-T018).
///
/// Decoding is not lossless: x509-cert accepts a DEFAULT value written out
/// (an extension's `critical FALSE`) and its encoder leaves it out, so
/// `to_der` of a decoded certificate can differ from its input. A report
/// names the input, so the bytes travel with the certificate wherever one is
/// reported. It dereferences to the decoded certificate, which is what every
/// judgement reads.
///
/// A clone shares both: an RFC 3161 token is given every certificate of the
/// signature it stamps, and an RDP signature may carry a token for each of its
/// signers (LIMIT-T037). It shares the certificate's object too
/// ([`crate::x509::Certificate`]), so whatever gives the certificate to a
/// result, a signer, a timestamp or a path, gives one decoding of it
/// (LIMIT-T039, LIMIT-T043), and what the trust checks have read of it
/// (LIMIT-T018, LIMIT-T048).
#[derive(Clone, Debug)]
pub(crate) struct DecodedCertificate(Rc<Held>);

/// What every clone of a [`DecodedCertificate`] shares.
#[derive(Debug)]
struct Held {
    /// Shared with the object a result gives of it.
    certificate: Arc<Certificate>,
    /// Shared with the errors that ask about it (`asked`, LIMIT-T055) and
    /// with the object.
    der: Arc<[u8]>,
    /// The certificate as a result gives it, once it has been asked for.
    object: OnceCell<crate::x509::Certificate>,
    /// Its subject as the report writes it, once it has been asked for.
    subject: OnceCell<Arc<str>>,
    /// What the trust checks have read of it (LIMIT-T018, LIMIT-T048).
    scope: crate::trust::CertificateScope,
    #[cfg(test)]
    _counted: Counted,
}

/// Counts a decoded certificate in [`DECODED_HELD`] while it is held.
#[cfg(test)]
#[derive(Debug)]
struct Counted;

#[cfg(test)]
impl Counted {
    fn new() -> Self {
        DECODED_HELD.with(|held| {
            let (now, most) = held.get();
            held.set((now + 1, most.max(now + 1)));
        });
        Self
    }
}

#[cfg(test)]
impl Drop for Counted {
    fn drop(&mut self) {
        DECODED_HELD.with(|held| {
            let (now, most) = held.get();
            held.set((now - 1, most));
        });
    }
}

impl Held {
    fn new(certificate: Certificate, der: Arc<[u8]>) -> Self {
        Self {
            certificate: Arc::new(certificate),
            der,
            object: OnceCell::new(),
            subject: OnceCell::new(),
            scope: Default::default(),
            #[cfg(test)]
            _counted: Counted::new(),
        }
    }
}

impl DecodedCertificate {
    /// The certificate `der` encodes.
    pub(crate) fn decode(der: &[u8]) -> Result<Self, crate::parse::CertificateError> {
        Ok(Self::from_decoded(
            crate::oid::certificate_from_der(der)?,
            der,
        ))
    }

    /// `certificate` with the bytes to report for it: those the caller decoded
    /// it from, or its encoding for one built in memory.
    pub(crate) fn from_decoded(certificate: Certificate, der: &[u8]) -> Self {
        Self(Rc::new(Held::new(certificate, der.into())))
    }

    /// A certificate built in memory, whose bytes are its encoding.
    #[cfg(test)]
    pub(crate) fn from_certificate(certificate: Certificate) -> Self {
        let der =
            crate::universal_string::certificate_der(&certificate).expect("a certificate encodes");
        Self(Rc::new(Held::new(certificate, der.into())))
    }

    /// The certificate as a result gives it, which every clone shares: it
    /// holds these octets and this decoding, and the digest the trust
    /// checks made or make of the octets, so that a certificate is decoded
    /// once and hashed once however many signatures, paths and timestamps
    /// give it (LIMIT-T043).
    pub(crate) fn object(&self) -> crate::x509::Certificate {
        self.0
            .object
            .get_or_init(|| {
                crate::x509::Certificate::shared(
                    Arc::clone(&self.0.der),
                    Arc::clone(&self.0.certificate),
                    self.0.scope.sha256(self),
                )
            })
            .clone()
    }

    /// Its subject as a report writes it, shared by every clone: an error
    /// or a result that names the certificate builds no report.
    pub(crate) fn subject(&self) -> Arc<str> {
        Arc::clone(
            self.0
                .subject
                .get_or_init(|| name_display(&self.0.certificate.tbs_certificate.subject).into()),
        )
    }

    /// What the trust checks have read of it, which every clone shares: the
    /// paths and searches that judge it read it once (LIMIT-T018, LIMIT-T048).
    pub(crate) fn scope(&self) -> &crate::trust::CertificateScope {
        &self.0.scope
    }

    /// The bytes it was decoded from.
    pub(crate) fn der(&self) -> &[u8] {
        &self.0.der
    }

    /// The decoded certificate, shared with what a result holds of it.
    pub(crate) fn shared_certificate(&self) -> Arc<Certificate> {
        Arc::clone(&self.0.certificate)
    }

    /// [`Self::der`], shared: what holds it keeps the octets.
    pub(crate) fn shared_der(&self) -> Arc<[u8]> {
        Arc::clone(&self.0.der)
    }
}

/// Equal when the decoded certificates are, and their dates, which a decoded
/// one may stand in for (`crate::early_time`): the judgements of a path read
/// those, and a path rejection compares as it did before the bytes travelled
/// with the certificate.
impl PartialEq for DecodedCertificate {
    fn eq(&self, other: &Self) -> bool {
        self.0.certificate == other.0.certificate
            && crate::early_time::dates(self, self.der())
                == crate::early_time::dates(other, other.der())
    }
}

impl Eq for DecodedCertificate {}

impl Deref for DecodedCertificate {
    type Target = Certificate;

    fn deref(&self) -> &Certificate {
        &self.0.certificate
    }
}

/// `name` as RFC 4514 writes it, as x509-cert's `Display` does, but with each
/// attribute type written from its octets: x509-cert prints an OID as const-oid
/// does, which cuts an arc of 2^32 or more to 32 bits, so `55 04 90 80 80 80
/// 03` would show as `2.5.4.3`. Such a type has no short name, so it is
/// written `<oid>=#<value DER>` as x509-cert writes an unnamed one (PATH-033).
pub(crate) fn name_display(name: &Name) -> String {
    use ::der::Encode;
    let attribute = |atv: &crate::x509_model::AttributeTypeAndValue| {
        let exact = crate::oid::dotted(&atv.oid);
        if crate::universal_string::is_placeholder(atv.value.tag()) {
            // x509-cert holds a UniversalString under a placeholder tag and would
            // write that: write the value as it was, as for any type it has
            // no text for (PATH-034).
            let mut value = atv.value.to_der().unwrap_or_default();
            if let Some(first) = value.first_mut() {
                *first = crate::universal_string::UNIVERSAL_STRING;
            }
            format!("{exact}=#{}", hex(&value))
        } else if let Some(held) = atv.held().filter(|held| exact == held.oid.to_string()) {
            held.to_string()
        } else {
            let value = atv.value.to_der().unwrap_or_default();
            format!("{exact}=#{}", hex(&value))
        }
    };
    name.0
        .iter()
        .rev()
        .map(|rdn| {
            let attributes = crate::universal_string::in_written_order(rdn).into_iter();
            attributes.map(&attribute).collect::<Vec<_>>().join("+")
        })
        .collect::<Vec<_>>()
        .join(",")
}

impl DistinguishedName {
    /// The report of `name`, each of its lists with the room it needs: a
    /// result holds one for every certificate of a file (LIMIT-T049).
    pub(crate) fn parse(name: &Name) -> Self {
        let mut result = Self {
            display: name_display(name),
            common_names: vec![],
            organizations: vec![],
            organizational_units: vec![],
            countries: vec![],
            rdns: Vec::with_capacity(name.0.len()),
        };
        for rdn in &name.0 {
            let mut attributes = Vec::with_capacity(rdn.0.len());
            for atv in crate::universal_string::in_written_order(rdn) {
                let oid = crate::oid::dotted(&atv.oid);
                let raw = atv.value.value();
                let tag = atv.value.tag();
                // A UniversalString is read under a placeholder tag
                // (`crate::universal_string`), named and decoded as one.
                let placeholder = crate::universal_string::is_placeholder(tag);
                let value = if placeholder {
                    crate::universal_string::text(raw)
                } else {
                    attribute_text(tag, raw)
                };
                if let Some(value) = &value {
                    match oid.as_str() {
                        "2.5.4.3" => result.common_names.push(value.clone()),
                        "2.5.4.10" => result.organizations.push(value.clone()),
                        "2.5.4.11" => result.organizational_units.push(value.clone()),
                        "2.5.4.6" => result.countries.push(value.clone()),
                        _ => {}
                    }
                }
                let short = attribute_name(&oid);
                attributes.push(NameAttribute {
                    oid,
                    name: short,
                    value,
                    asn1_tag: if placeholder {
                        "universal_string".into()
                    } else {
                        asn1_tag_name(tag)
                    },
                    raw_value_hex: Some(hex(raw)),
                });
            }
            result.rdns.push(attributes);
        }
        for texts in [
            &mut result.common_names,
            &mut result.organizations,
            &mut result.organizational_units,
            &mut result.countries,
        ] {
            texts.shrink_to_fit();
        }
        result
    }
}

/// The short name rssig gives a name attribute's OID, if it has one.
fn attribute_name(oid: &str) -> Option<NameAttributeName> {
    match oid {
        "2.5.4.3" => Some(NameAttributeName::Cn),
        "2.5.4.10" => Some(NameAttributeName::O),
        "2.5.4.11" => Some(NameAttributeName::Ou),
        "2.5.4.6" => Some(NameAttributeName::C),
        "2.5.4.7" => Some(NameAttributeName::L),
        "2.5.4.8" => Some(NameAttributeName::St),
        "1.2.840.113549.1.9.1" => Some(NameAttributeName::EmailAddress),
        _ => None,
    }
}

/// The bits a keyUsage extension sets, in RFC 5280's order.
fn key_usage_names(ku: &x509_cert::ext::pkix::KeyUsage) -> Vec<KeyUsageName> {
    [
        (KeyUsageName::DigitalSignature, ku.digital_signature()),
        (KeyUsageName::ContentCommitment, ku.non_repudiation()),
        (KeyUsageName::KeyEncipherment, ku.key_encipherment()),
        (KeyUsageName::DataEncipherment, ku.data_encipherment()),
        (KeyUsageName::KeyAgreement, ku.key_agreement()),
        (KeyUsageName::KeyCertSign, ku.key_cert_sign()),
        (KeyUsageName::CrlSign, ku.crl_sign()),
        (KeyUsageName::EncipherOnly, ku.encipher_only()),
        (KeyUsageName::DecipherOnly, ku.decipher_only()),
    ]
    .into_iter()
    .filter(|(_, enabled)| *enabled)
    .map(|(name, _)| name)
    .collect()
}

/// The text of a name attribute's value, for the string types rssig decodes;
/// `None` for any other tag, whose bytes the report keeps instead of guessing.
pub(crate) fn attribute_text(tag: ::der::Tag, raw: &[u8]) -> Option<String> {
    match tag {
        ::der::Tag::Utf8String
        | ::der::Tag::PrintableString
        | ::der::Tag::Ia5String
        | ::der::Tag::VisibleString
        | ::der::Tag::NumericString => core::str::from_utf8(raw).ok().map(str::to_owned),
        ::der::Tag::BmpString if raw.len().is_multiple_of(2) => String::from_utf16(
            &raw.as_chunks::<2>()
                .0
                .iter()
                .map(|b| u16::from_be_bytes(*b))
                .collect::<Vec<_>>(),
        )
        .ok(),
        _ => None, // Preserve unfamiliar encodings instead of guessing or losing bytes.
    }
}

/// The names of the universal tag numbers 0 to 30, from X.680 (02/2021)
/// clause 8.6, Table 1, written in lowercase snake case; `None` for a number
/// X.680 reserves.
const UNIVERSAL_TAGS: [Option<&str>; 31] = [
    None, // 0: reserved for the encoding rules
    Some("boolean"),
    Some("integer"),
    Some("bit_string"),
    Some("octet_string"),
    Some("null"),
    Some("object_identifier"),
    Some("object_descriptor"),
    Some("external"),
    Some("real"),
    Some("enumerated"),
    Some("embedded_pdv"),
    Some("utf8_string"),
    Some("relative_oid"),
    Some("time"),
    None, // 15: reserved
    Some("sequence"),
    Some("set"),
    Some("numeric_string"),
    Some("printable_string"),
    Some("teletex_string"),
    Some("videotex_string"),
    Some("ia5_string"),
    Some("utc_time"),
    Some("generalized_time"),
    Some("graphic_string"),
    Some("visible_string"),
    Some("general_string"),
    Some("universal_string"),
    Some("character_string"),
    Some("bmp_string"),
];

/// A tag as `docs/compatibility.md` ("ASN.1 tags") names it, from its
/// identifier octet alone, so the name depends on no library's `Debug` text:
/// a universal tag by its X.680 name (`utf8_string`), or `universal_<n>` for
/// a reserved number or a primitive SEQUENCE or SET; any other class as
/// `application_<n>`,
/// `context_specific_<n>` or `private_<n>`. A constructed encoding of a
/// type other than `sequence` and `set` adds `_constructed`. The mapping is
/// one to one.
pub(crate) fn asn1_tag_name(tag: ::der::Tag) -> String {
    octet_name(u8::from(tag))
}

/// [`asn1_tag_name`] of a low tag number form identifier octet.
fn octet_name(octet: u8) -> String {
    let number = octet & 0x1f;
    let constructed = octet & 0x20 != 0;
    let mut name = match octet >> 6 {
        // SEQUENCE and SET are named only in their constructed form, so a
        // primitive 0x10 or 0x11 cannot share their name.
        0 if matches!(octet, 0x10 | 0x11) => format!("universal_{number}"),
        0 => match UNIVERSAL_TAGS.get(usize::from(number)).copied().flatten() {
            Some(name) => name.to_owned(),
            None => format!("universal_{number}"),
        },
        1 => format!("application_{number}"),
        2 => format!("context_specific_{number}"),
        _ => format!("private_{number}"),
    };
    if constructed && !matches!(octet, 0x30 | 0x31) {
        name.push_str("_constructed");
    }
    name
}

impl OidReport {
    pub(crate) fn new(oid: &impl AsRef<[u8]>) -> Self {
        Self::from_dotted(crate::oid::dotted(oid))
    }

    /// The report of the dotted OID `oid`.
    pub(crate) fn from_dotted(oid: String) -> Self {
        let name = match oid.as_str() {
            "1.3.6.1.5.5.7.3.1" => Some(OidName::ServerAuth),
            "1.3.6.1.5.5.7.3.2" => Some(OidName::ClientAuth),
            "1.3.6.1.5.5.7.3.3" => Some(OidName::CodeSigning),
            "1.3.6.1.5.5.7.3.8" => Some(OidName::TimeStamping),
            "2.5.29.37.0" => Some(OidName::AnyExtendedKeyUsage),
            "1.2.840.113549.1.1.1" => Some(OidName::RsaEncryption),
            "1.2.840.113549.1.1.11" => Some(OidName::Sha256WithRsa),
            "1.2.840.113549.1.1.12" => Some(OidName::Sha384WithRsa),
            "1.2.840.113549.1.1.13" => Some(OidName::Sha512WithRsa),
            "1.2.840.10045.2.1" => Some(OidName::EcPublicKey),
            "1.2.840.10045.4.3.2" => Some(OidName::EcdsaSha256),
            "1.2.840.10045.4.3.3" => Some(OidName::EcdsaSha384),
            _ => None,
        };
        Self { oid, name }
    }
}
/// The extension `T` of `tbs`: its criticality and value, `None` when the
/// certificate does not carry it, or the reason it cannot be decoded
/// (PATH-015). A repeat is one reason whatever its values, as PATH-014 names
/// it first.
fn decoded<T>(tbs: &crate::x509_model::TbsCertificate) -> Result<Option<(bool, T)>, UndecodedReason>
where
    T: for<'a> Decode<'a> + ::der::oid::AssociatedOid,
{
    let mut instances = tbs
        .extensions
        .iter()
        .flatten()
        .filter(|e| e.extn_id == T::OID);
    let Some(first) = instances.next() else {
        return Ok(None);
    };
    if instances.next().is_some() {
        return Err(UndecodedReason::RepeatedExtension);
    }
    match T::from_der(first.extn_value.as_bytes()) {
        Ok(value) => Ok(Some((first.critical, value))),
        Err(_) => Err(UndecodedReason::MalformedExtension),
    }
}

/// The basicConstraints of `tbs` as a report holds it: absent, decoded, or
/// the reason it is not ([`decoded`]). A certificate report and a
/// [`crate::x509::Certificate`] both read through it, and through the two
/// functions below, so they cannot differ.
pub(crate) fn basic_constraints(
    tbs: &crate::x509_model::TbsCertificate,
) -> Result<Option<BasicConstraintsReport>, UndecodedReason> {
    use x509_cert::ext::pkix::BasicConstraints;
    Ok(
        decoded::<BasicConstraints>(tbs)?.map(|(critical, bc)| BasicConstraintsReport {
            critical,
            ca: bc.ca,
            path_length: bc.path_len_constraint,
        }),
    )
}

/// The keyUsage of `tbs`, as [`basic_constraints`] reads basicConstraints.
pub(crate) fn key_usage(
    tbs: &crate::x509_model::TbsCertificate,
) -> Result<Option<KeyUsageReport>, UndecodedReason> {
    use x509_cert::ext::pkix::KeyUsage;
    Ok(
        decoded::<KeyUsage>(tbs)?.map(|(critical, ku)| KeyUsageReport {
            critical,
            usages: key_usage_names(&ku),
        }),
    )
}

/// The extKeyUsage of `tbs`, as [`basic_constraints`] reads basicConstraints.
/// A purpose is an OID inside the extension's value, which the boundary that
/// decoded the certificate does not read (PATH-033): one that is no DER OID, a
/// padded arc, makes the extension one that does not decode, rather than name
/// another OID. Any other is written in full, as an extension's id is: the
/// report holds the extension's octets itself when asked.
pub(crate) fn extended_key_usage(
    tbs: &crate::x509_model::TbsCertificate,
) -> Result<Option<EkuReport>, UndecodedReason> {
    use crate::x509_model::extensions::ExtendedKeyUsage;
    let Some((critical, eku)) = decoded::<ExtendedKeyUsage>(tbs)? else {
        return Ok(None);
    };
    if !eku.0.iter().all(|oid| crate::oid::is_exact(oid.as_bytes())) {
        return Err(UndecodedReason::MalformedExtension);
    }
    Ok(Some(EkuReport {
        critical,
        usages: eku.0.iter().map(OidReport::new).collect(),
    }))
}

/// What a report holds of an extension read by one of the three functions
/// above: its value, or `None` with the extension `T` added to `undecoded`
/// when it is present and does not decode.
fn or_undecoded<T: ::der::oid::AssociatedOid, R>(
    read: Result<Option<R>, UndecodedReason>,
    undecoded: &mut Vec<UndecodedExtension>,
) -> Option<R> {
    read.unwrap_or_else(|reason| {
        undecoded.push(UndecodedExtension {
            oid: crate::oid::dotted(&T::OID),
            reason,
        });
        None
    })
}

#[cfg(test)]
std::thread_local! {
    /// How many certificate reports this thread has built, for tests that
    /// check a certificate is not decoded again for every signer.
    pub(crate) static REPORTS_BUILT: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    /// How many certificates this thread holds decoded and the most it has
    /// held at once, for the test that a signature's are dropped with its
    /// reports made (LIMIT-T049).
    pub(crate) static DECODED_HELD: core::cell::Cell<(isize, isize)> =
        const { core::cell::Cell::new((0, 0)) };
    /// How many CRLs this thread has decoded, and hashed, for a report, for
    /// tests that check a loaded CRL is not (LIMIT-T044).
    pub(crate) static CRLS_DECODED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    /// How many values and issuers of a CRL this thread has hashed because a
    /// failure does not hold them in full, for tests that check each is
    /// hashed once for a verification (LIMIT-T045).
    pub(crate) static FAILURE_VALUES_HASHED: core::cell::Cell<usize> =
        const { core::cell::Cell::new(0) };
}

impl CertificateReport {
    /// The report of `cert`, which names the bytes it was decoded from
    /// (PATH-031). It reports and does not judge, as OpenSSL decodes a
    /// certificate's extensions only when it validates a path (PATH-013): an
    /// extension it cannot decode is listed in `undecoded_extensions`, never
    /// an error.
    #[cfg(test)]
    pub(crate) fn parse(cert: &DecodedCertificate) -> Self {
        Self::new(cert, cert.der())
    }

    /// The report of `cert`, decoded from `der`.
    pub(crate) fn new(cert: &Certificate, der: &[u8]) -> Self {
        #[cfg(test)]
        REPORTS_BUILT.with(|built| built.set(built.get() + 1));
        use crate::x509_model::extensions::ExtendedKeyUsage;
        use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};
        let tbs = &cert.tbs_certificate;
        let [not_before, not_after] = crate::early_time::dates(cert, der);
        // In this order: `undecoded_extensions` lists them so (PATH-015).
        let mut undecoded_extensions = Vec::new();
        let basic_constraints =
            or_undecoded::<BasicConstraints, _>(basic_constraints(tbs), &mut undecoded_extensions);
        let key_usage = or_undecoded::<KeyUsage, _>(key_usage(tbs), &mut undecoded_extensions);
        let extended_key_usage =
            or_undecoded::<ExtendedKeyUsage, _>(extended_key_usage(tbs), &mut undecoded_extensions);
        Self {
            sha256: hex(&Hash::Sha256.digest(der)),
            der_hex: Some(hex(der)),
            serial_number: hex(tbs.serial_number.as_bytes()),
            version: tbs.version as u8 + 1,
            subject: DistinguishedName::parse(&tbs.subject),
            issuer: DistinguishedName::parse(&tbs.issuer),
            not_before,
            not_after,
            public_key_algorithm: OidReport::new(&tbs.subject_public_key_info.algorithm.oid),
            signature_algorithm: OidReport::new(&cert.signature_algorithm.oid),
            extended_key_usage,
            key_usage,
            basic_constraints,
            undecoded_extensions,
            extensions: extensions(tbs.extensions.as_deref().unwrap_or_default()),
        }
    }
}
/// Each extension of `ext` as a report holds it, in their order.
pub(crate) fn extensions(ext: &[crate::x509_model::Extension]) -> Vec<ExtensionReport> {
    ext.iter()
        .map(|e| ExtensionReport {
            oid: crate::oid::dotted(&e.extn_id),
            critical: e.critical,
            value_der_hex: Some(hex(e.extn_value.as_bytes())),
        })
        .collect()
}

// What one failure holds of the CRL it names (CRL-065, LIMIT-T045). The bounds
// are rssig's own: a verification may keep a failure for each of a file's
// signatures (`SignaturePolicy::Any`), so what one holds must not grow with
// the CRL. Together they keep it under 18 KiB, less than a third of what
// the command line lets a failure's report take (LIMIT-007).

/// Entries that list the revoked certificate, as CRL-024 keeps 16 failures of
/// one certificate.
pub(crate) const FAILURE_CRL_ENTRIES: usize = 16;
/// Extensions of one such entry.
const FAILURE_ENTRY_EXTENSIONS: usize = 3;
/// Octets of its id written in full: const-oid holds no more, and the 18 KiB
/// of CRL-065 are of entries of three such.
const FAILURE_ENTRY_OID: usize = 39;
/// Octets of an entry's extension value written in full.
const FAILURE_ENTRY_VALUE: usize = 32;
/// Octets of DER of the CRL's issuer name written in full.
const FAILURE_ISSUER: usize = 256;

/// How many of `all` are left out when at most `kept` are listed, `None` when
/// that is none.
fn omitted(all: usize, kept: usize) -> Option<u64> {
    all.checked_sub(kept)
        .filter(|&more| more > 0)
        .map(|more| more as u64)
}

/// The first `count` of `ext` as a failure holds them, a value over `value`
/// octets and a long id by its length and digest, and how many more there are.
fn failure_extensions(
    ext: Option<&Vec<crate::x509_model::Extension>>,
    count: usize,
    value: usize,
) -> (Vec<FailureExtensionReport>, Option<u64>) {
    let ext = ext.map(Vec::as_slice).unwrap_or_default();
    let listed = ext
        .iter()
        .take(count)
        .map(|e| {
            let octets = e.extn_value.as_bytes();
            let (value_der_hex, cut) = short_or_digest(octets, value);
            let (oid, long) = short_or_digest(e.extn_id.as_bytes(), FAILURE_ENTRY_OID);
            FailureExtensionReport {
                oid: oid.map(|oid| crate::oid::dotted(&oid)),
                oid_length: long.as_ref().map(|(length, _)| *length),
                oid_sha256: long.map(|(_, sha256)| sha256),
                critical: e.critical,
                value_der_hex: value_der_hex.map(hex),
                value_length: cut.as_ref().map(|(length, _)| *length),
                value_sha256: cut.map(|(_, sha256)| sha256),
            }
        })
        .collect();
    (listed, omitted(ext.len(), count))
}

/// `octets` when there are at most `bound`, else their number and SHA-256.
fn short_or_digest(octets: &[u8], bound: usize) -> (Option<&[u8]>, Option<(u64, String)>) {
    if octets.len() <= bound {
        (Some(octets), None)
    } else {
        #[cfg(test)]
        FAILURE_VALUES_HASHED.with(|hashed| hashed.set(hashed.get() + 1));
        let sha256 = hex(&Hash::Sha256.digest(octets));
        (None, Some((octets.len() as u64, sha256)))
    }
}

impl RevokedCertificateReport {
    /// The first [`FAILURE_CRL_ENTRIES`] of `entries`, those a CRL holds for
    /// one serial, each with its revocationDate, in the CRL's order: what a revocation error names of the
    /// listing it rests on (CRL-065). A CRL may list a serial more than once
    /// (CRL-064).
    pub(crate) fn listing<'a>(
        entries: impl Iterator<Item = (&'a crate::x509_model::RevokedCert, i64)>,
    ) -> Vec<Self> {
        entries
            .take(FAILURE_CRL_ENTRIES)
            .map(|(entry, revocation_time)| {
                let (extensions, extensions_omitted) = failure_extensions(
                    entry.crl_entry_extensions.as_ref(),
                    FAILURE_ENTRY_EXTENSIONS,
                    FAILURE_ENTRY_VALUE,
                );
                Self {
                    serial_number: hex(entry.serial_number.as_bytes()),
                    revocation_time,
                    extensions,
                    extensions_omitted,
                }
            })
            .collect()
    }
}

impl NamedCrl {
    /// The name of a CRL of `name`, whose DER is `issuer`, and of `dates`,
    /// whose own DER has the SHA-256 `sha256`, in hex.
    pub(crate) fn of(
        name: &crate::x509_model::Name,
        dates: crate::early_time::CrlDates,
        sha256: String,
        issuer: &[u8],
    ) -> Self {
        let (short, cut) = short_or_digest(issuer, FAILURE_ISSUER);
        Self {
            sha256,
            issuer: short.map(|_| name_display(name)),
            issuer_length: cut.as_ref().map(|(length, _)| *length),
            issuer_sha256: cut.map(|(_, sha256)| sha256),
            this_update: dates.this_update,
            next_update: dates.next_update,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::der::Tag;

    /// The attributes of one RDN, listed in the order of the file's tags where a
    /// UniversalString is one (PATH-034), and each text a name is known by in its
    /// own list.
    #[test]
    fn the_texts_of_an_rdn_are_listed_by_their_type() {
        // Each under 128 octets.
        let tlv = |tag: u8, body: &[u8]| [&[tag, body.len() as u8][..], body].concat();
        let attribute = |kind: u8, tag: u8, value: &[u8]| {
            tlv(0x30, &[tlv(6, &[0x55, 4, kind]), tlv(tag, value)].concat())
        };
        // A BMPString after a UniversalString, whose stand-in tag is the larger.
        let attributes = [
            attribute(3, 0x0c, b"n"),
            attribute(6, 0x13, b"c"),
            attribute(10, 0x0c, b"o"),
            attribute(11, 0x1c, b"\0\0\0u"),
            attribute(11, 0x1e, b"\0v\0w"),
        ];
        let der = tlv(0x30, &tlv(0x31, &attributes.concat()));
        let name = crate::universal_string::name_from_der(&der).unwrap();
        let report = DistinguishedName::parse(&name);
        assert_eq!(report.common_names, ["n"]);
        assert_eq!(report.countries, ["c"]);
        assert_eq!(report.organizations, ["o"]);
        assert_eq!(report.organizational_units, ["u", "vw"]);
        assert_eq!(
            report.display,
            "CN=n+C=c+O=o+2.5.4.11=#1c0400000075+2.5.4.11=#1e0400760077"
        );
    }

    /// TIME-T006, LIB-T029: no certificate that decodes can fail to be
    /// reported. `parse` holds the bytes it was given (LIB-T018), so a report
    /// has no failure to branch on; `SignerRequirements::not_valid_at_signing`, the
    /// fractional-expiry error and RDP's `invalid_eku` rest on it and give no
    /// other shape. This stops compiling where `parse` is bound to a
    /// `CertificateReport` if it can fail again, and checks that each report
    /// names the bytes it was decoded from.
    #[test]
    fn every_decoded_certificate_is_reported_from_its_own_bytes() {
        let mut seen = 0;
        for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures"))
            .expect("the fixture directory reads")
        {
            let path = entry.expect("an entry").path();
            if path.extension().is_none_or(|e| e != "der") {
                continue;
            }
            let der = std::fs::read(&path).expect("a fixture reads");
            let Ok(cert) = DecodedCertificate::decode(&der) else {
                continue;
            };
            let report = CertificateReport::parse(&cert);
            assert_eq!(report.der_hex, Some(hex(&der)), "{}", path.display());
            assert_eq!(report.sha256, hex(&Hash::Sha256.digest(&der)));
            seen += 1;
        }
        assert!(seen > 10, "only {seen} certificates were reported");
    }

    /// CRL-065: a CRL the store loads is one a result can list. Loading
    /// decodes a CRL with the reader its object uses, so `crl_objects`, which
    /// a result's `crls` is built from, fails for no CRL a store holds: for
    /// every committed CRL file that loads, the store gives each CRL it
    /// took, by the digest of its DER.
    #[test]
    fn every_crl_that_loads_is_reported_by_its_digest() {
        let (mut loaded, mut refused) = (0, 0);
        for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures"))
            .expect("the fixture directory reads")
        {
            let path = entry.expect("a directory entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("crl") {
                continue;
            }
            let bytes = std::fs::read(&path).expect("a fixture reads");
            let mut store = crate::trust::TrustStore::default();
            if store.add_crl(&bytes).is_err() {
                refused += 1;
                continue;
            }
            let objects = store
                .crl_objects(&Default::default())
                .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
            assert!(!objects.is_empty(), "{}", path.display());
            // A DER file is one CRL, named by the file's own digest.
            if bytes.first() == Some(&0x30) {
                assert_eq!(objects.len(), 1, "{}", path.display());
                assert_eq!(objects[0].sha256(), hex(&Hash::Sha256.digest(&bytes)));
            }
            loaded += 1;
        }
        assert!(loaded > 100, "only {loaded} CRL files loaded");
        assert!(refused > 0, "no CRL file was refused on load");
    }

    /// LIB-T016: each OID rssig names, beside the string the JSON result
    /// wrote before the names were an enum, so a swapped pair fails here and
    /// not only in the enum's own table.
    #[test]
    fn each_named_oid_keeps_the_name_it_was_written_with() {
        let named = [
            ("1.3.6.1.5.5.7.3.1", "server_auth"),
            ("1.3.6.1.5.5.7.3.2", "client_auth"),
            ("1.3.6.1.5.5.7.3.3", "code_signing"),
            ("1.3.6.1.5.5.7.3.8", "time_stamping"),
            ("2.5.29.37.0", "any_extended_key_usage"),
            ("1.2.840.113549.1.1.1", "rsa_encryption"),
            ("1.2.840.113549.1.1.11", "sha256_with_rsa"),
            ("1.2.840.113549.1.1.12", "sha384_with_rsa"),
            ("1.2.840.113549.1.1.13", "sha512_with_rsa"),
            ("1.2.840.10045.2.1", "ec_public_key"),
            ("1.2.840.10045.4.3.2", "ecdsa_sha256"),
            ("1.2.840.10045.4.3.3", "ecdsa_sha384"),
        ];
        for (oid, name) in named {
            let json = serde_json::to_value(OidReport::from_dotted(oid.to_owned())).unwrap();
            assert_eq!(json["name"], name, "{oid}");
        }
        let json = serde_json::to_value(OidReport::from_dotted("1.2.3".to_owned())).unwrap();
        assert!(json.get("name").is_none(), "{json}");
    }

    #[test]
    fn each_named_attribute_keeps_the_name_it_was_written_with() {
        for (oid, name) in [
            ("2.5.4.3", "CN"),
            ("2.5.4.10", "O"),
            ("2.5.4.11", "OU"),
            ("2.5.4.6", "C"),
            ("2.5.4.7", "L"),
            ("2.5.4.8", "ST"),
            ("1.2.840.113549.1.9.1", "emailAddress"),
        ] {
            let json = serde_json::to_value(attribute_name(oid)).unwrap();
            assert_eq!(json, name, "{oid}");
        }
        assert!(attribute_name("2.5.4.5").is_none());
    }

    #[test]
    fn each_key_usage_bit_keeps_the_name_it_was_written_with() {
        use x509_cert::ext::pkix::{KeyUsage, KeyUsages};
        for (bit, name) in [
            (KeyUsages::DigitalSignature, "digital_signature"),
            (KeyUsages::NonRepudiation, "content_commitment"),
            (KeyUsages::KeyEncipherment, "key_encipherment"),
            (KeyUsages::DataEncipherment, "data_encipherment"),
            (KeyUsages::KeyAgreement, "key_agreement"),
            (KeyUsages::KeyCertSign, "key_cert_sign"),
            (KeyUsages::CRLSign, "crl_sign"),
            (KeyUsages::EncipherOnly, "encipher_only"),
            (KeyUsages::DecipherOnly, "decipher_only"),
        ] {
            let json = serde_json::to_value(key_usage_names(&KeyUsage(bit.into()))).unwrap();
            assert_eq!(json, serde_json::json!([name]), "{name}");
        }
    }

    /// LIB-T015: the documented name of each tag `der` reads, beside the
    /// `Debug` text the report wrote before, of which its migration note in
    /// docs/library.md gives examples.
    #[test]
    fn asn1_tag_names_replace_the_debug_text() {
        for (tag, debug, name) in [
            (Tag::Utf8String, "Tag(0x0c: UTF8String)", "utf8_string"),
            (
                Tag::PrintableString,
                "Tag(0x13: PrintableString)",
                "printable_string",
            ),
            (Tag::Ia5String, "Tag(0x16: IA5String)", "ia5_string"),
            (
                Tag::NumericString,
                "Tag(0x12: NumericString)",
                "numeric_string",
            ),
            (Tag::BmpString, "Tag(0x1e: BMPString)", "bmp_string"),
            (
                Tag::TeletexString,
                "Tag(0x14: TeletexString)",
                "teletex_string",
            ),
            (
                Tag::VisibleString,
                "Tag(0x1a: VisibleString)",
                "visible_string",
            ),
            (Tag::OctetString, "Tag(0x04: OCTET STRING)", "octet_string"),
            (Tag::Sequence, "Tag(0x30: SEQUENCE)", "sequence"),
            (Tag::Set, "Tag(0x31: SET)", "set"),
            (
                Tag::try_from(0xa0).unwrap(),
                "Tag(0xa0: CONTEXT-SPECIFIC [0] (constructed))",
                "context_specific_0_constructed",
            ),
            (
                Tag::try_from(0x83).unwrap(),
                "Tag(0x83: CONTEXT-SPECIFIC [3] (primitive))",
                "context_specific_3",
            ),
            (
                Tag::try_from(0x41).unwrap(),
                "Tag(0x41: APPLICATION [1] (primitive))",
                "application_1",
            ),
            (
                Tag::try_from(0xfe).unwrap(),
                "Tag(0xfe: PRIVATE [30] (constructed))",
                "private_30_constructed",
            ),
        ] {
            assert_eq!(format!("{tag:?}"), debug);
            assert_eq!(asn1_tag_name(tag), name, "{debug}");
        }
    }

    /// Every one-octet tag `der` reads has a name, no two share one, and none
    /// carries `Debug` punctuation, so the names stay a closed snake-case
    /// vocabulary whatever `der` accepts.
    #[test]
    fn asn1_tag_names_are_one_to_one_and_snake_case() {
        let mut seen = alloc::collections::BTreeMap::new();
        for octet in 0..=u8::MAX {
            let Ok(tag) = Tag::try_from(octet) else {
                continue;
            };
            let name = asn1_tag_name(tag);
            assert!(
                name.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "{name}"
            );
            if let Some(other) = seen.insert(name.clone(), octet) {
                panic!("{name} names both 0x{other:02x} and 0x{octet:02x}");
            }
        }
        assert!(seen.len() > 100, "the scan reads every class");
    }

    /// The names hold one to one only for the low tag number form (0 to 30):
    /// the identifier octet of a high tag number (low bits 31) does not carry
    /// the number, so `der` must keep refusing it; a primitive SEQUENCE or SET
    /// is named apart from the constructed one.
    #[test]
    fn asn1_tag_names_cover_only_the_low_tag_number_form() {
        for octet in [0x1f_u8, 0x3f, 0x5f, 0x7f, 0x9f, 0xbf, 0xdf, 0xff] {
            assert!(Tag::try_from(octet).is_err(), "0x{octet:02x}");
        }
        assert_eq!(UNIVERSAL_TAGS.len(), 31);
        // The other three classes are read in every low tag number, primitive
        // and constructed, as the same document says.
        for octet in 0x40..=u8::MAX {
            assert_eq!(
                Tag::try_from(octet).is_ok(),
                octet & 0x1f != 0x1f,
                "0x{octet:02x}"
            );
        }
        // docs/compatibility.md ("ASN.1 tags") lists these as the universal
        // tags a report can hold; a `der` that reads another fails here.
        let read: Vec<_> = (0..0x40_u8)
            .filter_map(|octet| Tag::try_from(octet).ok().map(asn1_tag_name))
            .collect();
        assert_eq!(
            read,
            [
                "boolean",
                "integer",
                "bit_string",
                "octet_string",
                "null",
                "object_identifier",
                "real",
                "enumerated",
                "utf8_string",
                "numeric_string",
                "printable_string",
                "teletex_string",
                "videotex_string",
                "ia5_string",
                "utc_time",
                "generalized_time",
                "visible_string",
                "bmp_string",
                "sequence",
                "set",
            ]
        );
        for (octet, name) in [
            (0x10, "universal_16"),
            (0x11, "universal_17"),
            (0x30, "sequence"),
            (0x31, "set"),
            (0x00, "universal_0"),
            (0x2c, "utf8_string_constructed"),
        ] {
            assert_eq!(octet_name(octet), name, "0x{octet:02x}");
        }
    }
}
