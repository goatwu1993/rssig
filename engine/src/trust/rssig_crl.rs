//! rssig's own CRL reader (CRL-T093), the one production uses: whether a CRL
//! is usable apart from rssig's own rules (its signature, issuer, scope,
//! time and entries, judged in `loaded_crl.rs`, `listed_points.rs` and
//! `revocation.rs`), returned as `CrlReading`.
//!
//! It admits and rejects exactly the CRLs webpki 0.103.16's
//! `BorrowedCertRevocationList::from_der` and `to_owned` do, every entry
//! read, with the same error at the same place (CRL-056, CRL-057), but for
//! rules of its own (`Rules::Rssig`): a CRL, or an entry, that repeats
//! an extension is rejected (CRL-060), and so is an issuingDistributionPoint
//! whose fields are out of order or repeated (CRL-067), and an invalidityDate
//! that is a UTCTime (CRL-071); and one that names its
//! point relative to the CRL's issuer is admitted (CRL-056), which webpki
//! refuses as it does one that names no point, and so are one that names none
//! but is scoped by role (CRL-006), refused alike, one with a date before
//! 1970 (CRL-071), which webpki does not read, and one with a value of 65,535
//! octets or longer (CRL-076), which webpki takes only as the CRL, its
//! tbsCertList and its list of entries, and so is a v1 CRL and one without
//! extensions (CRL-077), neither of which webpki reads. The rejection is part
//! of what is reported (`crl_reading.rs`). The rules, in the order they are checked,
//! with webpki's source for each:
//!
//! 1. The CRL is one SEQUENCE of fewer than 2^32 - 1 octets of three
//!    fields: a tbsCertList SEQUENCE of the same bound, a signatureAlgorithm
//!    SEQUENCE and a signature BIT STRING with no unused bits (`types.rs`,
//!    `from_der`; `signed_data.rs`, `SignedData::from_der`). A header that
//!    does not read, or octets after the three, is
//!    `TrailingData(CertRevocationList)`.
//! 2. The tbsCertList (`types.rs`, `from_der`): a version that is v2 (1), or
//!    v1 (0 or absent; CRL-077; webpki takes v2 alone), the signature AlgorithmIdentifier equal byte for
//!    byte to the outer one, the issuer, thisUpdate and nextUpdate (both
//!    required, read as a certificate's times are), the list of entries if
//!    present (a SEQUENCE of fewer than 2^32 - 1 octets), and crlExtensions,
//!    which may be absent or empty (CRL-077; webpki takes neither), and in a v1
//!    CRL must be absent, as must each entry's. Octets left over are `BadDer`.
//! 3. Each CRL extension (`types.rs`, `remember_extension`): an extension
//!    whose extnID an earlier one has is rejected, as RepeatedExtension
//!    (CRL-060; webpki does so only for the issuingDistributionPoint);
//!    cRLNumber, if present (CRL-063), a nonnegative INTEGER of at most 20
//!    octets whatever its critical flag (CRL-052 is rssig's own rule, after
//!    this reader),
//!    deltaCRLIndicator rejected, issuingDistributionPoint at most once,
//!    authorityKeyIdentifier not read here, any other extension rejected if
//!    critical.
//! 4. The issuingDistributionPoint (`types.rs`,
//!    `IssuingDistributionPoint::from_der`), after the whole tbsCertList:
//!    only its first SEQUENCE is read, each field in turn; the CRL is
//!    rejected for onlyContainsAttributeCerts, indirectCRL, onlySomeReasons,
//!    and a distribution point that is absent without a role flag that is TRUE
//!    (CRL-006; webpki refuses it with one too), or neither a fullName nor a
//!    nameRelativeToCRLIssuer that holds something (CRL-056; webpki takes a
//!    fullName alone); after these, for fields out of tag order or repeated (CRL-067; webpki reads
//!    them past, but for a repeated distributionPoint or onlySomeReasons).
//! 5. Octets after the CRL (`der.rs`, `read_all`).
//! 6. Each entry (`types.rs`, `BorrowedRevokedCert::from_der`): an INTEGER
//!    serial of any sign and length, the revocationDate, and entry
//!    extensions if present: an extension whose extnID an earlier one of the
//!    entry has is rejected (CRL-060; webpki does so only for reasonCode and
//!    invalidityDate), reasonCode one of the values RFC 5280 defines,
//!    invalidityDate a GeneralizedTime (CRL-071; webpki takes a UTCTime too),
//!    certificateIssuer rejected, any other extension rejected if critical.
//!
//! Where webpki departs from RFC 5280 or from what rssig should do, the
//! reader departs alike, and the spot names the task that decides it. With
//! the test-only `crl-differential` feature, webpki reads every CRL this
//! reader reads and any difference but the predicted differences (CRL-T094,
//! CRL-060, CRL-067, CRL-056, CRL-071, CRL-076, CRL-077, CRL-006) panics (`crl_differential.rs`).
use super::crl_reading::{CrlDefect, CrlReading, Malformation, Unjudged};
use super::rssig_path::PathError;
use super::rssig_path::reader::{
    CONTEXT_0, INTEGER, OCTET_STRING, OID, Reader, SEQUENCE, SIZE_LIMIT, UTC_TIME, nested,
    nonnegative_integer, optional_boolean, read_all, read_whole, small_unsigned, whole_octets,
};
use super::rssig_path::{Reading, read_time};
#[cfg(test)]
use ::der::Encode;
use alloc::{borrow::Cow, collections::BTreeSet};

use crate::x509_model::CertificateList;

/// The reader's verdict on the CRL `crl`, decoded from `bytes`.
///
/// A CRL with nextUpdate is read as it is. A CRL without nextUpdate is
/// judged on a copy re-encoded with a stand-in nextUpdate (its thisUpdate),
/// as before CRL-T093, when webpki, which requires nextUpdate, read it; every
/// other rule applies. The signature is not checked here; it is
/// authenticated over the original bytes.
///
/// A CRL without nextUpdate that does not re-encode to exactly its original
/// bytes, but for the stand-in of a date before 1970 (CRL-071), is [`CrlReading::NotJudged`] ([`Unjudged::NotCanonical`]): the
/// reader must never judge a normalized copy of an encoding it would reject,
/// so such a CRL neither revokes alone, clears a listing nor is set aside.
/// One whose stand-in copy does not encode is not judged either
/// ([`Unjudged::StandInDoesNotEncode`]), a difference from webpki that the
/// CRL differential predicts (`crl_differential::PredictedDifference`).
pub(super) fn read(crl: &CertificateList, bytes: &[u8]) -> CrlReading {
    let reading = read_with(crl, bytes, verdict);
    #[cfg(feature = "crl-differential")]
    if reading == CrlReading::NotJudged(Unjudged::StandInDoesNotEncode) {
        super::crl_differential::expect_predicted(
            bytes,
            &reading,
            super::crl_differential::PredictedDifference::StandInDoesNotEncode,
        );
    }
    reading
}

/// Whether `crl`, which [`read`] gave `reading`, has no defect but that it is
/// a delta or an indirect CRL, or names no distribution point, so that what
/// its entries say can be told (CRL-016). Read again, and only for such a CRL:
/// the first reading stops at that defect.
pub(super) fn entries_are_read(crl: &CertificateList, bytes: &[u8], reading: &CrlReading) -> bool {
    matches!(
        reading,
        CrlReading::Rejected(CrlDefect::DeltaCrl | CrlDefect::IndirectCrl)
    ) && read_with(crl, bytes, |der| read_by(der, Rules::Entries)) == CrlReading::Admitted
}

/// `verdict` of the CRL's bytes, or of its stand-in copy's ([`read`]).
fn read_with(
    crl: &CertificateList,
    bytes: &[u8],
    verdict: impl FnOnce(&[u8]) -> CrlReading,
) -> CrlReading {
    if crl.tbs_cert_list.next_update.is_some() {
        return verdict(bytes);
    }
    // `crl` was decoded with the version a v1 CRL leaves out (CRL-077), and the
    // copy judged below has it, which is read alike.
    let written = crate::universal_string::with_version(bytes);
    let bytes = written.as_deref().unwrap_or(bytes);
    // `crl` holds a date before 1970 as its stand-in (CRL-071), and so does the
    // copy judged below, which is read alike.
    let mut readable = Cow::Borrowed(bytes);
    crate::early_time::put_crl_stand_ins(bytes, &mut readable);
    if crate::universal_string::crl_der(crl).ok().as_deref() != Some(&*readable) {
        return CrlReading::NotJudged(Unjudged::NotCanonical);
    }
    let mut synthetic = crl.clone();
    synthetic.tbs_cert_list.next_update = Some(synthetic.tbs_cert_list.this_update);
    let encoded = crate::universal_string::crl_der(&synthetic);
    drop(synthetic);
    stand_in_verdict(encoded, verdict)
}

/// The reader's verdict on the stand-in copy's encoding;
/// [`Unjudged::StandInDoesNotEncode`] when the copy does not encode.
fn stand_in_verdict(
    encoded: ::der::Result<alloc::vec::Vec<u8>>,
    verdict: impl FnOnce(&[u8]) -> CrlReading,
) -> CrlReading {
    match encoded {
        Ok(der) => verdict(&der),
        Err(_) => CrlReading::NotJudged(Unjudged::StandInDoesNotEncode),
    }
}

/// The reader's verdict on `der`. With the test-only `crl-differential`
/// feature, webpki's verdict on the same octets must be the same.
pub(super) fn verdict(der: &[u8]) -> CrlReading {
    let reading = reading(der);
    #[cfg(feature = "crl-differential")]
    super::crl_differential::compare(der, &reading);
    reading
}

/// The reader's verdict on `der`, compared with nothing.
pub(super) fn reading(der: &[u8]) -> CrlReading {
    read_by(der, Rules::Rssig)
}

/// The verdict of the reader without rssig's own rules (CRL-060, CRL-067,
/// CRL-071, CRL-076, CRL-077, CRL-006 and the relative name of CRL-056): what webpki reads `der` as, which the CRL
/// differential predicts for a CRL one of them reads otherwise, and the
/// revocation cross-check for one webpki cannot be handed.
#[cfg(any(
    test,
    feature = "crl-differential",
    all(feature = "revocation-crosscheck", debug_assertions)
))]
pub(super) fn webpki_reading(der: &[u8]) -> CrlReading {
    read_by(der, Rules::Webpki)
}

/// A CRL whose first defect to webpki is an issuingDistributionPoint that names
/// its point relative to the CRL's issuer, which rssig reads (CRL-056): its
/// octets with that name's tag made a fullName's. Neither reader looks at the
/// names, so webpki reads the rest of the CRL there as rssig must read it in
/// `der`. `None` for any other CRL, as one that names no point.
#[cfg(any(
    test,
    feature = "crl-differential",
    all(feature = "revocation-crosscheck", debug_assertions)
))]
pub(super) fn named_in_full(der: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    let Err(Fault::IssuerRelativePoint(tag)) = certificate_list(der, Rules::Webpki) else {
        return None;
    };
    let mut named = der.to_vec();
    named[tag - der.as_ptr() as usize] = 0xa0;
    Some(named)
}

/// A CRL of version 1, or without extensions, neither of which webpki reads
/// (CRL-077): the same CRL of version 2, with a noncritical extension no reader
/// processes where it has none. webpki reads the rest of the CRL there as rssig
/// must read it in `der`, unless rssig refuses it for what its version forbids.
/// `None` for any other CRL.
#[cfg(any(
    test,
    feature = "crl-differential",
    all(feature = "revocation-crosscheck", debug_assertions)
))]
pub(super) fn completed(der: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    use crate::der::take;
    use crate::universal_string::header;
    use ::der::Tag::{ContextSpecific, Sequence};
    /// `SEQUENCE { SEQUENCE { 1.2.3.4, OCTET STRING {} } }`.
    const UNPROCESSED: &[u8] = &[0x30, 9, 0x30, 7, 6, 3, 42, 3, 4, 4, 0];
    let mut rest = der;
    let mut signature = take(&mut rest).ok()?.expect(0x30).ok()?.body;
    let tbs = take(&mut signature).ok()?.expect(0x30).ok()?.body;
    let mut fields = tbs;
    let v1 = match take(&mut { tbs }).ok()? {
        version if version.tag != INTEGER => true,
        version => {
            fields = &tbs[version.full.len()..];
            version.body == [0]
        }
    };
    // What precedes crlExtensions, if there are any, and what follows them.
    let mut end = fields;
    let extensions = core::iter::from_fn(|| take(&mut end).ok()).find(|f| f.tag == CONTEXT_0);
    let before = fields.len() - end.len() - extensions.as_ref().map_or(0, |f| f.full.len());
    let list = match &extensions {
        Some(tagged) => tagged.body.strip_prefix(&[SEQUENCE, 0]),
        None => end.is_empty().then_some(&[][..]),
    };
    let fields_with_one = list.and_then(|after| {
        let tag = ContextSpecific {
            constructed: true,
            number: ::der::TagNumber::N0,
        };
        let tag = header(tag, UNPROCESSED.len() + after.len())?;
        Some([&fields[..before], &tag, UNPROCESSED, after, end].concat())
    });
    if !v1 && fields_with_one.is_none() {
        return None;
    }
    let completed = fields_with_one.as_deref().unwrap_or(fields);
    let version: &[u8] = if v1 {
        &[INTEGER, 1, 1]
    } else {
        &tbs[..tbs.len() - fields.len()]
    };
    let inner = header(Sequence, version.len() + completed.len())?;
    let octets = inner.len() + version.len() + completed.len() + signature.len();
    let outer = header(Sequence, octets)?;
    Some([&outer, &inner, version, completed, signature, rest].concat())
}

/// Whether webpki reads `der` otherwise for a value longer than it takes
/// (CRL-076): it then refuses the CRL there, and reads nothing after it.
#[cfg(any(
    test,
    feature = "crl-differential",
    all(feature = "revocation-crosscheck", debug_assertions)
))]
pub(super) fn has_long_value(der: &[u8]) -> bool {
    read_by(der, Rules::WebpkiOfAnyLength) != webpki_reading(der)
}

/// A CRL whose first defect to webpki is an issuingDistributionPoint that names
/// no point and scopes the CRL by role, which rssig reads (CRL-006): its octets
/// with that extension's OID made authorityKeyIdentifier's, whose value neither
/// reader looks at, so webpki reads the rest of the CRL there as rssig must read
/// it in `der`. `None` for any other CRL.
#[cfg(any(
    test,
    feature = "crl-differential",
    all(feature = "revocation-crosscheck", debug_assertions)
))]
pub(super) fn without_role(der: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    const ISSUING_DISTRIBUTION_POINT: &[u8] = &[OID, 3, 0x55, 0x1d, 28];
    let Err(Fault::RoleWithoutPoint(value)) = certificate_list(der, Rules::Webpki) else {
        return None;
    };
    // Between the OID and the value stand only the critical flag and a header.
    let before = &der[..value - der.as_ptr() as usize];
    let id = before
        .windows(ISSUING_DISTRIBUTION_POINT.len())
        .rposition(|octets| octets == ISSUING_DISTRIBUTION_POINT)?;
    let mut without = der.to_vec();
    without[id + ISSUING_DISTRIBUTION_POINT.len() - 1] = 35;
    Some(without)
}

fn read_by(der: &[u8], rules: Rules) -> CrlReading {
    match certificate_list(der, rules) {
        Ok(()) => CrlReading::Admitted,
        Err(fault) => CrlReading::Rejected(fault.defect()),
    }
}

/// Which rules the reader applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rules {
    /// rssig's: webpki's, and a CRL or entry that repeats an extension
    /// (CRL-060), or an issuingDistributionPoint with a field out of order or
    /// repeated (CRL-067), or an invalidityDate that is a UTCTime (CRL-071), is
    /// rejected, and one that names its point relative
    /// to the CRL's issuer is admitted (CRL-056), as are one that names none but
    /// has a role flag that is TRUE (CRL-006), one with a date before 1970
    /// (CRL-071) or a long value (CRL-076), and a v1 CRL and one without
    /// extensions (CRL-077).
    Rssig,
    /// rssig's, but a delta CRL, an indirect one and one that names no
    /// distribution point are read to the end ([`entries_are_read`]), and one
    /// with a long value is not (CRL-076).
    Entries,
    /// webpki 0.103.16's alone, which repeats only the
    /// issuingDistributionPoint, reasonCode and invalidityDate refuse, and
    /// which takes no point but a fullName, no date before 1970, no long
    /// value, no v1 CRL and none without extensions.
    #[cfg(any(
        test,
        feature = "crl-differential",
        all(feature = "revocation-crosscheck", debug_assertions)
    ))]
    Webpki,
    /// webpki's, without its bound on a value ([`has_long_value`]).
    #[cfg(any(
        test,
        feature = "crl-differential",
        all(feature = "revocation-crosscheck", debug_assertions)
    ))]
    WebpkiOfAnyLength,
}

impl Rules {
    fn rejects_repeats(self) -> bool {
        matches!(self, Self::Rssig | Self::Entries)
    }

    fn rejects_disorder(self) -> bool {
        matches!(self, Self::Rssig | Self::Entries)
    }

    /// Whether an invalidityDate must be a GeneralizedTime (CRL-071).
    fn rejects_utc_invalidity(self) -> bool {
        matches!(self, Self::Rssig | Self::Entries)
    }

    /// Whether a v1 CRL is read, and one without extensions (CRL-077).
    fn reads_without_extensions(self) -> bool {
        matches!(self, Self::Rssig | Self::Entries)
    }

    fn reads_entries(self) -> bool {
        self == Self::Entries
    }

    /// The first year a date may name: that of a certificate's (CRL-071).
    fn first_year(self) -> i64 {
        match self {
            Self::Rssig | Self::Entries => Reading::Rssig.first_year(),
            #[cfg(any(
                test,
                feature = "crl-differential",
                all(feature = "revocation-crosscheck", debug_assertions)
            ))]
            Self::Webpki | Self::WebpkiOfAnyLength => super::rssig_path::FROM_1970,
        }
    }

    /// A value of this many octets or more is refused (CRL-076).
    fn limit(self) -> usize {
        match self {
            #[cfg(any(
                test,
                feature = "crl-differential",
                all(feature = "revocation-crosscheck", debug_assertions)
            ))]
            Self::Webpki => SIZE_LIMIT,
            // What a delta or an indirect CRL lists keeps counting where a
            // value is longer (CRL-T171).
            Self::Entries => SIZE_LIMIT,
            _ => MAX_SIZE,
        }
    }

    /// Whether a point named relative to the CRL's issuer is refused, as
    /// webpki does (CRL-056).
    #[cfg(any(
        test,
        feature = "crl-differential",
        all(feature = "revocation-crosscheck", debug_assertions)
    ))]
    fn refuses_relative_point(self) -> bool {
        matches!(self, Self::Webpki | Self::WebpkiOfAnyLength)
    }
}

/// The extnIDs of the extensions of one list read so far, to find a repeat
/// (CRL-060). The ids are compared as the octets of their encoding, one for
/// each OID: `oid::crl_from_der` refuses a CRL with a non-shortest one before
/// this reader has it (PATH-033). A list of one extension, most entries',
/// allocates nothing.
#[derive(Default)]
struct Seen<'a> {
    first: Option<&'a [u8]>,
    others: BTreeSet<&'a [u8]>,
}

impl<'a> Seen<'a> {
    /// Record `id`; whether no extension of the list had it before.
    fn first_of(&mut self, id: &'a [u8]) -> bool {
        match self.first {
            None => {
                self.first = Some(id);
                true
            }
            Some(first) => first != id && self.others.insert(id),
        }
    }

    /// `Ok` unless `id` repeats an extension, when `rules` reject that.
    fn check(&mut self, rules: Rules, id: &'a [u8]) -> Result<(), Fault> {
        if self.first_of(id) || !rules.rejects_repeats() {
            Ok(())
        } else {
            Err(Fault::RepeatedExtension)
        }
    }
}

/// The most octets der 0.7 encodes, header included (`Length::MAX`).
#[cfg(test)]
pub(super) const DER_MAX: usize = 0x0fff_ffff;

/// Testing only (CRL-T094): `crl`, a CRL without nextUpdate, grown to `len`
/// octets (at most [`DER_MAX`], and large enough that the extension it adds
/// holds at least 2^24 octets of zeros, which it asserts) with a
/// non-critical extension of zeros, and its encoding, which is canonical.
/// Its stand-in copy is longer by the encoded thisUpdate (15 octets for a
/// UTCTime, 17 for a GeneralizedTime), so it does not encode when `len` is
/// fewer than that many octets below [`DER_MAX`].
#[cfg(test)]
pub(super) fn without_next_update_of_length(
    mut crl: CertificateList,
    len: usize,
) -> (CertificateList, alloc::vec::Vec<u8>) {
    use ::der::asn1::{ObjectIdentifier, OctetString};
    assert!(crl.tbs_cert_list.next_update.is_none());
    assert_eq!(
        usize::try_from(u32::from(::der::Length::MAX)).unwrap(),
        DER_MAX
    );
    let with = |octets: usize| {
        let mut copy = crl.clone();
        copy.tbs_cert_list
            .crl_extensions
            .get_or_insert_with(alloc::vec::Vec::new)
            .push(crate::x509_model::Extension {
                extn_id: ObjectIdentifier::new_unwrap("1.2.3.4").into(),
                critical: false,
                extn_value: OctetString::new(alloc::vec![0; octets]).unwrap(),
            });
        copy
    };
    // Every length around the extension's value takes five octets (0x84
    // and four) from 2^24 octets of value up, so the octets around it are as many at
    // 2^24 as at any larger size.
    let around = with(1 << 24).to_der().unwrap().len() - (1 << 24);
    let value = len
        .checked_sub(around)
        .filter(|value| *value >= 1 << 24)
        .unwrap_or_else(|| panic!("{len} is too small"));
    crl = with(value);
    let bytes = crate::universal_string::crl_der(&crl).unwrap();
    assert_eq!(bytes.len(), len);
    (crl, bytes)
}

/// A value of this many octets or more is refused (CRL-076): webpki's largest
/// limit (`der.rs`, `MAX_DER_SIZE`), which it has for the CRL, its tbsCertList
/// and its list of entries alone.
const MAX_SIZE: usize = 0xffff_ffff;

/// The ENUMERATED tag (a reasonCode).
const ENUMERATED: u8 = 0x0a;

/// Why the reader rejects a CRL, by the name webpki 0.103.16 gives the same
/// rejection (`error.rs`, `Error`), which [`Fault::defect`] carries into the
/// report.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Fault {
    /// A failure of the shared DER reader or time reading, named as they name
    /// it (`BadDer`, `BadDerTime`, `TrailingData(Time)`, `TrailingData(Bool)`,
    /// `TrailingData(BitString)`): the same names webpki gives.
    Der(PathError),
    /// One of the extensions read at most once occurs again.
    ExtensionValueInvalid,
    /// Any extension of a list occurs again (CRL-060), which webpki does not
    /// refuse; reported as it reports [`Fault::ExtensionValueInvalid`].
    RepeatedExtension,
    InvalidCrlNumber,
    /// An entry's serial that is not an INTEGER.
    InvalidSerialNumber,
    MalformedExtensions,
    /// The signature AlgorithmIdentifier inside the tbsCertList differs from
    /// the one outside it.
    SignatureAlgorithmMismatch,
    TrailingData(Structure),
    UnsupportedCriticalExtension,
    UnsupportedCrlIssuingDistributionPoint,
    /// An issuingDistributionPoint that names its point relative to the CRL's
    /// issuer, which webpki reports as it does one that names none; the
    /// address of the name's tag, for [`named_in_full`].
    #[cfg(any(
        test,
        feature = "crl-differential",
        all(feature = "revocation-crosscheck", debug_assertions)
    ))]
    IssuerRelativePoint(usize),
    /// An issuingDistributionPoint that names no point and has a role flag that
    /// is TRUE (CRL-006), which webpki reports as it does any that names none;
    /// the address of its value, for [`without_role`].
    #[cfg(any(
        test,
        feature = "crl-differential",
        all(feature = "revocation-crosscheck", debug_assertions)
    ))]
    RoleWithoutPoint(usize),
    UnsupportedCrlVersion,
    UnsupportedDeltaCrl,
    UnsupportedIndirectCrl,
    UnsupportedRevocationReason,
    UnsupportedRevocationReasonsPartitioning,
}

/// The CRL structures whose header or trailing octets the reader reports by
/// name, as webpki names them (`error.rs`, `DerTypeId`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Structure {
    CertRevocationList,
    CertRevocationListExtension,
    IssuingDistributionPoint,
    RevocationReason,
    RevokedCertEntry,
    RevokedCertificateExtension,
}

impl Structure {
    /// The structure's name in `details.structure`, snake case.
    fn name(self) -> &'static str {
        match self {
            Self::CertRevocationList => "crl",
            Self::CertRevocationListExtension => "crl_extension",
            Self::IssuingDistributionPoint => "issuing_distribution_point",
            Self::RevocationReason => "reason_code",
            Self::RevokedCertEntry => "revoked_certificate_entry",
            Self::RevokedCertificateExtension => "entry_extension",
        }
    }
}

impl From<PathError> for Fault {
    fn from(error: PathError) -> Self {
        Self::Der(error)
    }
}

/// A tag, length or value that is not DER as the reader reads it.
const BAD_DER: Fault = Fault::Der(PathError::BadDer);

impl Fault {
    /// How the report names a fault no [`CrlDefect`] names alone. The shared
    /// reader gives `Fault::Der` only a bad tag, length or value, a bad time
    /// or trailing data after a DER structure; any other is a bad value.
    fn malformation(&self) -> Malformation {
        match self {
            Self::Der(PathError::BadDerTime) => Malformation::BadDerTime,
            Self::Der(PathError::TrailingData(structure)) => {
                Malformation::TrailingData(structure.name())
            }
            Self::Der(_) => Malformation::BadDer,
            Self::ExtensionValueInvalid | Self::RepeatedExtension => {
                Malformation::RepeatedExtension
            }
            Self::InvalidSerialNumber => Malformation::InvalidSerialNumber,
            Self::SignatureAlgorithmMismatch => Malformation::SignatureAlgorithmMismatch,
            Self::TrailingData(structure) => Malformation::TrailingData(structure.name()),
            // The faults a defect names alone.
            _ => Malformation::BadDer,
        }
    }

    /// rssig's name for the rejection, as `webpki_crl.rs` maps webpki's.
    fn defect(self) -> CrlDefect {
        match self {
            Self::UnsupportedCriticalExtension => CrlDefect::UnknownCriticalExtension,
            Self::UnsupportedDeltaCrl => CrlDefect::DeltaCrl,
            Self::UnsupportedIndirectCrl => CrlDefect::IndirectCrl,
            Self::UnsupportedCrlIssuingDistributionPoint => CrlDefect::IssuingDistributionPoint,
            #[cfg(any(
                test,
                feature = "crl-differential",
                all(feature = "revocation-crosscheck", debug_assertions)
            ))]
            Self::IssuerRelativePoint(_) | Self::RoleWithoutPoint(_) => {
                CrlDefect::IssuingDistributionPoint
            }
            Self::UnsupportedCrlVersion => CrlDefect::Version,
            Self::MalformedExtensions => CrlDefect::MalformedExtensions,
            Self::UnsupportedRevocationReasonsPartitioning => {
                CrlDefect::RevocationReasonsPartitioning
            }
            Self::UnsupportedRevocationReason => CrlDefect::RevocationReason,
            Self::InvalidCrlNumber => CrlDefect::InvalidCrlNumber,
            other => CrlDefect::UnsupportedOrMalformed(other.malformation()),
        }
    }
}

/// Read the CRL `der` (rules 1 to 6 of the module documentation).
fn certificate_list(der: &[u8], rules: Rules) -> Result<(), Fault> {
    let outer = Fault::TrailingData(Structure::CertRevocationList);
    let whole = |value| Reader::with_limit(value, rules.limit());
    let (v1, entries) = read_whole(whole(der), outer.clone(), |reader| {
        let value = reader
            .expect_limited(SEQUENCE, MAX_SIZE)
            .map_err(|_| outer.clone())?;
        let (tbs, algorithm) = read_whole(whole(value), outer.clone(), signed_data)?;
        let TbsFields { v1, point, entries } = read_whole(whole(tbs), BAD_DER, |tbs| {
            tbs_cert_list(tbs, algorithm, rules)
        })?;
        if let Some(point) = point {
            issuing_distribution_point(point, rules)?;
        }
        Ok((v1, entries))
    })?;
    // Every entry, which webpki reads only once the CRL has read whole
    // (`to_owned`). A serial listed more than once is admitted (CRL-064).
    let mut list = whole(entries);
    while !list.at_end() {
        nested(
            &mut list,
            SEQUENCE,
            Fault::TrailingData(Structure::RevokedCertEntry),
            |reader| entry(reader, rules, v1),
        )?;
    }
    Ok(())
}

/// The CRL's three fields: the tbsCertList's value and the signature
/// AlgorithmIdentifier's (webpki `SignedData::from_der`).
fn signed_data<'a>(reader: &mut Reader<'a>) -> Result<(&'a [u8], &'a [u8]), Fault> {
    let tbs = reader.expect_limited(SEQUENCE, MAX_SIZE)?;
    let algorithm = reader.expect(SEQUENCE)?;
    whole_octets(reader)?;
    Ok((tbs, algorithm))
}

/// What the tbsCertList says of the rest of the reading.
struct TbsFields<'a> {
    v1: bool,
    /// The issuingDistributionPoint's value, if any.
    point: Option<&'a [u8]>,
    /// The list of entries' value, empty if absent.
    entries: &'a [u8],
}

/// The tbsCertList's fields.
fn tbs_cert_list<'a>(
    tbs: &mut Reader<'a>,
    algorithm: &[u8],
    rules: Rules,
) -> Result<TbsFields<'a>, Fault> {
    // To webpki a version that is absent is `BadDer`, not
    // `UnsupportedCrlVersion`: the next field is not an INTEGER.
    let v1 = if rules.reads_without_extensions() && !tbs.peek(INTEGER) {
        true
    } else {
        match small_unsigned(tbs)? {
            1 => false,
            0 if rules.reads_without_extensions() => true,
            _ => return Err(Fault::UnsupportedCrlVersion),
        }
    };
    if tbs.expect(SEQUENCE)? != algorithm {
        return Err(Fault::SignatureAlgorithmMismatch);
    }
    tbs.expect(SEQUENCE)?;
    read_time(tbs, rules.first_year())?;
    // nextUpdate is required here: a CRL without it reaches this reader
    // only as its stand-in copy ([`read`]).
    read_time(tbs, rules.first_year())?;
    let entries = if tbs.peek(SEQUENCE) {
        tbs.expect_limited(SEQUENCE, MAX_SIZE)?
    } else {
        &[]
    };
    let mut point = None;
    let mut seen = Seen::default();
    if rules.reads_without_extensions() && tbs.at_end() {
        return Ok(TbsFields { v1, point, entries });
    }
    // RFC 5280 section 5.1: "if present, version MUST be v2".
    if v1 && tbs.peek(CONTEXT_0) {
        return Err(Fault::UnsupportedCrlVersion);
    }
    // A CRL without cRLNumber is admitted (CRL-063).
    nested(tbs, CONTEXT_0, Fault::MalformedExtensions, |tagged| {
        let error = Fault::TrailingData(Structure::CertRevocationListExtension);
        nested(tagged, SEQUENCE, error.clone(), |list| {
            if rules.reads_without_extensions() && list.at_end() {
                return Ok(());
            }
            loop {
                nested(list, SEQUENCE, error.clone(), |extension| {
                    crl_extension(extension, &mut point, &mut seen, rules)
                })?;
                if list.at_end() {
                    return Ok(());
                }
            }
        })
    })?;
    Ok(TbsFields { v1, point, entries })
}

/// An Extension's extnID, critical flag and extnValue's octets (webpki
/// `x509.rs`, `Extension::from_der`). A `critical FALSE` written out is read
/// (CRL-075).
fn extension<'a>(reader: &mut Reader<'a>) -> Result<(&'a [u8], bool, &'a [u8]), Fault> {
    let id = reader.expect(OID)?;
    let critical = optional_boolean(reader)?;
    let value = reader.expect(OCTET_STRING)?;
    Ok((id, critical, value))
}

/// The third octet of an extnID of three octets that starts `id-ce`
/// (2.5.29), whatever it is, as webpki reads it (`x509.rs`,
/// `remember_extension`): an arc below 128, or the first octet of a longer
/// one that does not encode.
fn id_ce(id: &[u8]) -> Option<u8> {
    match id {
        [0x55, 0x1d, arc] => Some(*arc),
        _ => None,
    }
}

/// An extension the reader does not process: rejected if critical.
fn unprocessed(critical: bool) -> Result<(), Fault> {
    if critical {
        Err(Fault::UnsupportedCriticalExtension)
    } else {
        Ok(())
    }
}

/// Keep `read`'s value in `slot`, which must be empty: a second occurrence
/// is `ExtensionValueInvalid` before it is read (webpki `x509.rs`,
/// `set_extension_once`). A repeated extension the reader does not keep is
/// webpki's to admit: rssig rejects it before this (CRL-060, [`Seen`]).
fn once<T>(slot: &mut Option<T>, read: impl FnOnce() -> Result<T, Fault>) -> Result<(), Fault> {
    if slot.is_some() {
        return Err(Fault::ExtensionValueInvalid);
    }
    *slot = Some(read()?);
    Ok(())
}

/// One CRL extension (rule 3).
fn crl_extension<'a>(
    reader: &mut Reader<'a>,
    point: &mut Option<&'a [u8]>,
    seen: &mut Seen<'a>,
    rules: Rules,
) -> Result<(), Fault> {
    let (id, critical, value) = extension(reader)?;
    seen.check(rules, id)?;
    match id_ce(id) {
        Some(20) => crl_number(value),
        // Its BaseCRLNumber has a cRLNumber's form.
        Some(27) if rules.reads_entries() => crl_number(value),
        // A delta CRL is rejected (CRL-T079).
        Some(27) => Err(Fault::UnsupportedDeltaCrl),
        Some(28) => once(point, || Ok(value)),
        // authorityKeyIdentifier, whatever its critical flag (CRL-056).
        Some(35) => Ok(()),
        _ => unprocessed(critical),
    }
}

/// A cRLNumber: one nonnegative INTEGER of at most 20 octets, its leading
/// zero not counted. Every defect is `InvalidCrlNumber`.
fn crl_number(value: &[u8]) -> Result<(), Fault> {
    read_all(
        value,
        Fault::InvalidCrlNumber,
        |number| match nonnegative_integer(number) {
            Ok(octets) if octets.len() <= 20 => Ok(()),
            _ => Err(Fault::InvalidCrlNumber),
        },
    )
}

/// An issuingDistributionPoint's value (rule 4).
fn issuing_distribution_point(value: &[u8], rules: Rules) -> Result<(), Fault> {
    // Every field read below has a tag number under 31, in its low five bits.
    let mut last = None;
    let mut disordered = false;
    let mut point = None;
    let mut reasons = None;
    let mut indirect = false;
    let mut attributes = false;
    let mut role = false;
    // Only the first SEQUENCE is read: octets after it in the extension's
    // value are not looked at, as in webpki (CRL-057).
    nested(
        &mut Reader::with_limit(value, rules.limit()),
        SEQUENCE,
        Fault::TrailingData(Structure::IssuingDistributionPoint),
        |fields| {
            while !fields.at_end() {
                let (tag, value) = fields.tlv()?;
                disordered |= last.replace(tag & 0x1f) >= Some(tag & 0x1f);
                match tag {
                    0xa0 => once(&mut point, || Ok(value))?,
                    // onlyContainsUserCerts and onlyContainsCACerts, which
                    // scope the CRL (`loaded_crl.rs`).
                    0x81 | 0x82 => role |= boolean(value)?,
                    0x83 => once(&mut reasons, || bit_string_flags(value))?,
                    0x84 => indirect = boolean(value)?,
                    0x85 => attributes = boolean(value)?,
                    _ => return Err(BAD_DER),
                }
            }
            Ok(())
        },
    )?;
    if attributes {
        return Err(Fault::MalformedExtensions);
    }
    if indirect && !rules.reads_entries() {
        return Err(Fault::UnsupportedIndirectCrl);
    }
    if reasons.is_some() {
        return Err(Fault::UnsupportedRevocationReasonsPartitioning);
    }
    // The distributionPoint's name: a fullName or a nameRelativeToCRLIssuer,
    // whose names `loaded_crl.rs` reads (CRL-056); none beside a role flag that
    // is TRUE, which scopes the CRL alone (CRL-006); any other none, or a relative one
    // that holds nothing and so names no point, is unsupported; any other is
    // malformed. Octets after the name are not looked at.
    match point.map(|point| (point, Reader::with_limit(point, rules.limit()).tlv())) {
        Some((_, Ok((0xa0, _)))) => Ok(()),
        #[cfg(any(
            test,
            feature = "crl-differential",
            all(feature = "revocation-crosscheck", debug_assertions)
        ))]
        Some((point, Ok((0xa1, name)))) if rules.refuses_relative_point() && !name.is_empty() => {
            Err(Fault::IssuerRelativePoint(point.as_ptr() as usize))
        }
        Some((_, Ok((0xa1, name)))) if !name.is_empty() => Ok(()),
        #[cfg(any(
            test,
            feature = "crl-differential",
            all(feature = "revocation-crosscheck", debug_assertions)
        ))]
        None if rules.refuses_relative_point() && role => {
            Err(Fault::RoleWithoutPoint(value.as_ptr() as usize))
        }
        None if role || rules.reads_entries() => Ok(()),
        Some((_, Ok((0xa1, _)))) | None => Err(Fault::UnsupportedCrlIssuingDistributionPoint),
        Some(_) => Err(Fault::MalformedExtensions),
    }?;
    // The fields of a SEQUENCE stand once each, in the order of their tags.
    // x509-cert, which reads the fields a certificate is matched with
    // (`loaded_crl.rs`), discards one that follows a higher tag, so a CRL read
    // past it would be matched short (CRL-067). After webpki's own rules, so
    // that a CRL one of them rejects keeps its reason.
    if disordered && rules.rejects_disorder() {
        return Err(Fault::MalformedExtensions);
    }
    Ok(())
}

/// An issuingDistributionPoint BOOLEAN's value: one octet, 0xff or 0x00
/// (webpki `decode_bool`, which reads the explicit default for
/// compatibility).
fn boolean(value: &[u8]) -> Result<bool, Fault> {
    match value {
        [0xff] => Ok(true),
        [0x00] => Ok(false),
        _ => Err(BAD_DER),
    }
}

/// onlySomeReasons' BIT STRING value: an unused-bit count below 8, no unused
/// bits without octets, and every unused bit zero (webpki `der.rs`,
/// `bit_string_flags`).
fn bit_string_flags(value: &[u8]) -> Result<(), Fault> {
    match value.split_first() {
        Some((&unused, octets)) => match (unused, octets.last()) {
            (8.., _) | (1.., None) => Err(BAD_DER),
            (1..=7, Some(last)) if last & ((1 << unused) - 1) != 0 => Err(BAD_DER),
            _ => Ok(()),
        },
        None => Err(BAD_DER),
    }
}

/// One entry's value (rule 6).
fn entry(der: &mut Reader<'_>, rules: Rules, v1: bool) -> Result<(), Fault> {
    // Any INTEGER, of any sign and length (webpki
    // `lenient_certificate_serial_number`).
    der.expect(INTEGER)
        .map_err(|_| Fault::InvalidSerialNumber)?;
    read_time(der, rules.first_year())?;
    if der.at_end() {
        return Ok(());
    }
    // As of the CRL's own.
    if v1 && der.peek(SEQUENCE) {
        return Err(Fault::UnsupportedCrlVersion);
    }
    let extensions = der.expect(SEQUENCE)?;
    if extensions.is_empty() {
        return Ok(());
    }
    let mut list = Reader::with_limit(extensions, rules.limit());
    let mut reason = None;
    let mut invalidity = None;
    let mut seen = Seen::default();
    // A critical reasonCode or invalidityDate is admitted (CRL-072).
    loop {
        nested(
            &mut list,
            SEQUENCE,
            Fault::TrailingData(Structure::RevokedCertificateExtension),
            |reader| {
                let (id, critical, value) = extension(reader)?;
                seen.check(rules, id)?;
                match id_ce(id) {
                    Some(21) => once(&mut reason, || reason_code(value)),
                    Some(24) => once(&mut invalidity, || {
                        read_all(value, BAD_DER, |time| {
                            if rules.rejects_utc_invalidity() && time.peek(UTC_TIME) {
                                return Err(Fault::Der(PathError::BadDerTime));
                            }
                            Ok(read_time(time, rules.first_year())?)
                        })
                    }),
                    // `loaded_crl::names_an_issuer` reads its names.
                    Some(29) if rules.reads_entries() => Ok(()),
                    Some(29) => Err(Fault::UnsupportedIndirectCrl),
                    _ => unprocessed(critical),
                }
            },
        )?;
        if list.at_end() {
            return Ok(());
        }
    }
}

/// A reasonCode's value: one ENUMERATED of one octet that RFC 5280 defines
/// (0 to 6, 8 to 10; webpki `RevocationReason`).
fn reason_code(value: &[u8]) -> Result<(), Fault> {
    read_all(
        value,
        Fault::TrailingData(Structure::RevocationReason),
        |reader| match reader.expect(ENUMERATED)? {
            [0..=6 | 8..=10] => Ok(()),
            [_] => Err(Fault::UnsupportedRevocationReason),
            _ => Err(BAD_DER),
        },
    )
}

#[cfg(test)]
mod tests;
