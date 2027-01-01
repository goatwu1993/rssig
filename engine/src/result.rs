//! What a verification returns (LIMIT-T043): `Ok(Verification)` for an
//! accepted file and `Err(Rejection)` for a rejected one, so that a rejected
//! file is never a value that reads as success. Both give every signature
//! of the file in file order, the failed ones beside the verified, and a
//! verified one gives objects ([`crate::x509::Certificate`]): the signer,
//! the certificates its SignedData carries, its path and its timestamp. A
//! caller reads from them what it wants to know; nothing here is a decoded
//! report of a certificate, which [`crate::inspect::certificate`] builds
//! when asked.
//!
//! What `rssig verify` prints is an answer ([`Verification::answer`],
//! [`Rejection::answer`]), built when it is asked for: who signed, by
//! subject and SHA-256, and no certificate or CRL but those asked for
//! ([`Include`]).
// No `unwrap`, `expect`, `panic!` or `unreachable!` outside tests, as in
// `domain.rs` (LIB-T023): a result is built inside error construction too.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable
    )
)]
use crate::{domain::*, x509};
use alloc::{boxed::Box, collections::BTreeSet, string::String, sync::Arc, vec::Vec};
use core::fmt;

/// An accepted file: every signature the signature policy asked for
/// verified. Under `any` some of [`Self::signatures`] may have failed
/// (POLICY-001): read [`Signature::result`] of each.
#[derive(Clone, Debug)]
pub struct Verification {
    pub(crate) format: VerifiedFormat,
    pub(crate) file_sha256: String,
    pub(crate) policy: Policy,
    pub(crate) signatures: Vec<Signature>,
    pub(crate) crls: Vec<x509::Crl>,
    pub(crate) rdp: Option<RdpCoverage>,
    pub(crate) appx: Option<Box<AppxReport>>,
    pub(crate) members: Vec<Verification>,
    pub(crate) crl_retrieval: Option<CrlRetrievalReport>,
    pub(crate) catalog: Option<ListingCatalog>,
}

impl Verification {
    /// The format the file was verified as.
    pub fn format(&self) -> VerifiedFormat {
        self.format
    }

    /// SHA-256 of the file, in lowercase hex.
    pub fn file_sha256(&self) -> &str {
        &self.file_sha256
    }

    /// The mode the verification judged in.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Every signature, primary and nested, in file order, the failed ones
    /// included (POLICY-003).
    pub fn signatures(&self) -> &[Signature] {
        &self.signatures
    }

    /// The verified signatures, in file order: those a caller may rely on.
    pub fn verified(&self) -> impl Iterator<Item = &VerifiedSignature> {
        self.signatures
            .iter()
            .filter_map(|signature| signature.result().ok())
    }

    /// What qualifies the file's answer: what the policy left unchecked,
    /// what an RDP file's or a package's own report says of it, and that no
    /// file was checked against a security catalog. A
    /// bundle's hold none of its members' ([`Self::bundle_members`]).
    pub fn warnings(&self) -> Vec<Warning> {
        let mut warnings = self.policy.warnings();
        let unsigned = |rdp: &RdpCoverage| !rdp.unsigned_settings.is_empty();
        if self.rdp.as_ref().is_some_and(unsigned) {
            warnings.push(Warning::UnsignedSettings);
        }
        let unverified = |appx: &AppxReport| {
            appx.code_integrity_catalog
                .as_ref()
                .is_some_and(|catalog| !catalog.signature_verified)
        };
        if self.appx.as_deref().is_some_and(unverified) {
            warnings.push(Warning::CatalogNotVerified);
        }
        if self.format == VerifiedFormat::CatalogAuthenticode && self.catalog.is_none() {
            warnings.push(Warning::NoFileChecked);
        }
        warnings
    }

    /// Every CRL the trust store held when revocation was checked, used or
    /// not, in the store's order, a retrieved one after the supplied
    /// (CRL-065). Empty when revocation was not checked, and for an AppX
    /// bundle's member, which was verified under its bundle's store.
    pub fn crls(&self) -> &[x509::Crl] {
        &self.crls
    }

    /// What an RDP file's signature covers; none for any other format, and
    /// for a file verified through a catalog.
    pub fn rdp(&self) -> Option<&RdpCoverage> {
        self.rdp.as_ref()
    }

    /// A package's or a bundle's own report. Each entry of its
    /// `bundle_packages` holds the answer of that member, and
    /// [`Self::bundle_members`] its result. None for any other format, and for
    /// a file verified through a catalog.
    pub fn appx(&self) -> Option<&AppxReport> {
        self.appx.as_deref()
    }

    /// The result of each member an AppX bundle's verification verified,
    /// in the order of `appx().bundle_packages`; empty for any other file.
    pub fn bundle_members(&self) -> &[Verification] {
        &self.members
    }

    /// The security catalog the file was verified through, when one was given
    /// ([`crate::verify::Verifier::with_catalog`]): [`Self::signatures`] are
    /// then the catalog's, and the file's own signature was not checked.
    pub fn catalog(&self) -> Option<&ListingCatalog> {
        self.catalog.as_ref()
    }

    /// What CRL retrieval did, when the verification retrieved CRLs.
    pub fn crl_retrieval(&self) -> Option<&CrlRetrievalReport> {
        self.crl_retrieval.as_ref()
    }

    /// What `rssig verify` prints of the file, with the certificates and
    /// CRLs `include` asks for, each once and as PEM.
    ///
    /// `certificates` lists each distinct certificate in the order first
    /// met: of each verified signature in turn the signer, the certificates
    /// its SignedData carries, its path with the configured root, its
    /// timestamp's signer, that path and the certificates an RFC 3161 token
    /// carries; then, of each signature that failed, the certificates its
    /// error names, the one it is about first; then the same of each AppX
    /// bundle member's result, whose own answer lists none. Certificates of
    /// other forms ([`VerifiedSignature::other_certificate_choices`]) are
    /// not listed.
    pub fn answer(&self, include: Include) -> Answer {
        let mut answer = self.own_answer();
        if include.certificates {
            let mut seen = BTreeSet::new();
            self.list_certificates(&mut seen, &mut answer.certificates);
        }
        if include.crls {
            answer.crls = self
                .crls
                .iter()
                .map(|crl| IncludedCrl {
                    sha256: crl.sha256().into(),
                    pem: crl.to_pem(),
                })
                .collect();
        }
        answer
    }

    /// The answer without what a caller asks for.
    pub(crate) fn own_answer(&self) -> Answer {
        Answer {
            crl_retrieval: self.crl_retrieval.clone(),
            catalog: self.catalog.clone(),
            format: self.format,
            file_sha256: self.file_sha256.clone(),
            policy: self.policy.clone(),
            signatures: self.signatures.iter().map(Signature::answer).collect(),
            warnings: self.warnings(),
            crls: Vec::new(),
            certificates: Vec::new(),
            rdp: self.rdp.clone(),
            appx: self.appx.clone(),
        }
    }

    fn list_certificates(
        &self,
        seen: &mut BTreeSet<String>,
        listed: &mut Vec<IncludedCertificate>,
    ) {
        let mut list = |certificate: &x509::Certificate| {
            list_der(seen, listed, certificate.sha256(), certificate.der());
        };
        for signature in self.verified() {
            list(&signature.signer);
            signature.certificates.iter().for_each(&mut list);
            let path = signature.path.iter();
            path.flat_map(|path| &path.certificates).for_each(&mut list);
            if let Some(timestamp) = &signature.timestamp {
                list(&timestamp.signer);
                let path = timestamp.path.iter();
                path.flat_map(|path| &path.certificates).for_each(&mut list);
                for certificate in &timestamp.token_certificates {
                    list(&certificate.object());
                }
            }
        }
        // What the error of each entry that failed names: only it holds them.
        let failed = self.signatures.iter();
        for error in failed.filter_map(|signature| signature.result().err()) {
            for certificate in error.held_certificates() {
                list_der(seen, listed, certificate.sha256(), certificate.der());
            }
        }
        for member in &self.members {
            member.list_certificates(seen, listed);
        }
    }
}

/// Add the certificate `der` encodes unless `seen` has its SHA-256.
fn list_der(
    seen: &mut BTreeSet<String>,
    listed: &mut Vec<IncludedCertificate>,
    sha256: &str,
    der: &[u8],
) {
    if seen.insert(sha256.into()) {
        listed.push(IncludedCertificate {
            sha256: sha256.into(),
            pem: x509::pem("CERTIFICATE", der),
        });
    }
}

/// What an answer holds whole because it was asked to: nothing by default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Include {
    /// List each distinct certificate of the result in `certificates`.
    pub certificates: bool,
    /// List the CRLs the trust store held in `crls`.
    pub crls: bool,
}

impl Include {
    /// Nothing: the answer names certificates and holds none.
    pub const fn none() -> Self {
        Self {
            certificates: false,
            crls: false,
        }
    }

    /// With the certificates too, or without them.
    #[must_use]
    pub const fn certificates(mut self, include: bool) -> Self {
        self.certificates = include;
        self
    }

    /// With the CRLs too, or without them.
    #[must_use]
    pub const fn crls(mut self, include: bool) -> Self {
        self.crls = include;
        self
    }
}

impl Policy {
    /// The mode `options` set for a file, an RDP file when `rdp`: its
    /// signers take no countersignature content type (CMS-T006), and the
    /// rule of a critical TSA extKeyUsage is one of trust.
    pub(crate) fn of(options: &crate::verify::VerifyOptions<'_>, rdp: bool) -> Self {
        let trusted = options.trust.is_some();
        Self {
            signatures: options.signatures,
            trust: if trusted {
                PolicyTrust::Roots
            } else {
                PolicyTrust::None
            },
            revocation: if trusted && options.check_revocation {
                PolicyRevocation::Crl
            } else {
                PolicyRevocation::None
            },
            validation_time: options.now,
            require_critical_tsa_eku: trusted && options.require_critical_tsa_eku,
            allow_countersignature_content_type: !rdp
                && options.allow_countersignature_content_type,
        }
    }

    /// What the policy left unchecked, as a file's warnings say it.
    fn warnings(&self) -> Vec<Warning> {
        let mut warnings = Vec::new();
        if self.trust == PolicyTrust::None {
            warnings.push(Warning::TrustNotChecked);
        }
        if self.revocation == PolicyRevocation::None {
            warnings.push(Warning::RevocationNotChecked);
        }
        warnings
    }
}

/// A rejected file: the `Err` of every verify function. It holds why, the
/// signatures checked before verification stopped, and the mode it judged
/// in. A verified signature among them says nothing for the file.
#[derive(Clone, Debug)]
pub struct Rejection {
    // Boxed, so that an `Err` is no larger than the `Ok` beside it needs.
    error: Box<VerificationError>,
    signatures: Vec<Signature>,
    policy: Policy,
    catalog: Option<ListingCatalog>,
}

impl Rejection {
    /// The rejection `error` is, whose signatures it carried up to here. They
    /// were judged under `policy`, but without revocation where the check
    /// before the first CRL request failed (CRL-011).
    pub(crate) fn new(mut error: VerificationError, mut policy: Policy) -> Self {
        if error.is_before_requests() {
            policy.revocation = PolicyRevocation::None;
        }
        let signatures = error.signatures.take().unwrap_or_default();
        Self {
            error: Box::new(error),
            signatures,
            policy,
            catalog: None,
        }
    }

    /// The rejection of a file judged through `catalog`, if one was given.
    pub(crate) fn through(mut self, catalog: Option<&[u8]>) -> Self {
        self.catalog = catalog.map(|bytes| ListingCatalog {
            sha256: hex(&crate::crypto::Hash::Sha256.digest(bytes)),
        });
        self
    }

    /// The security catalog the file was judged through, when one was given:
    /// [`Self::signatures`] are then the catalog's.
    pub fn catalog(&self) -> Option<&ListingCatalog> {
        self.catalog.as_ref()
    }

    /// Why the file was rejected: the deciding signature's error, or the
    /// file's own (POLICY-003).
    pub fn error(&self) -> &VerificationError {
        &self.error
    }

    /// Every signature checked before verification stopped, in file order, or
    /// those of the bundle member whose failure the error is, the bundle's own
    /// when a member does not bind to it, or the catalog's when it does not
    /// list the file; empty when the error is another that is no signature's
    /// (POLICY-004).
    pub fn signatures(&self) -> &[Signature] {
        &self.signatures
    }

    /// The mode the verification judged in.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// What qualifies the file's answer: what the policy left unchecked.
    pub fn warnings(&self) -> Vec<Warning> {
        self.policy.warnings()
    }

    /// The error alone, without the signatures.
    pub fn into_error(self) -> VerificationError {
        *self.error
    }

    /// What `rssig verify` prints of the file. It holds no certificate or
    /// CRL: a rejected file's result names them. Of a signature that
    /// verified it prints `verified`, `nested_depth` and `parent` alone.
    pub fn answer(&self) -> RejectedAnswer {
        let listed = |signature: &Signature| match signature.result() {
            Ok(_) => SignatureAnswer::bare(signature, true),
            Err(_) => signature.answer(),
        };
        RejectedAnswer {
            error: (*self.error).clone(),
            policy: self.policy.clone(),
            signatures: (!self.signatures.is_empty())
                .then(|| self.signatures.iter().map(listed).collect()),
            warnings: self.warnings(),
            catalog: self.catalog.clone(),
        }
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.error, f)
    }
}

impl core::error::Error for Rejection {}

impl From<Rejection> for VerificationError {
    fn from(rejection: Rejection) -> Self {
        *rejection.error
    }
}

/// One signature of a file, primary or nested, with its own result
/// (POLICY-003).
#[derive(Clone, Debug)]
pub struct Signature {
    nested_depth: usize,
    parent: Option<usize>,
    result: Result<Box<VerifiedSignature>, Box<VerificationError>>,
}

impl Signature {
    pub(crate) fn verified(
        nested_depth: usize,
        parent: Option<usize>,
        signature: VerifiedSignature,
    ) -> Self {
        Self {
            nested_depth,
            parent,
            result: Ok(Box::new(signature)),
        }
    }

    /// A failed signature. Its error carries no signatures of its own.
    pub(crate) fn failed(
        nested_depth: usize,
        parent: Option<usize>,
        mut error: VerificationError,
    ) -> Self {
        error.signatures = None;
        Self {
            nested_depth,
            parent,
            result: Err(Box::new(error)),
        }
    }

    /// 0 for a primary signature, one more for each nesting level.
    pub fn nested_depth(&self) -> usize {
        self.nested_depth
    }

    /// The position, in the same list, of the signature whose
    /// nested-signature attribute carries this one; `None` for a primary.
    pub fn parent(&self) -> Option<usize> {
        self.parent
    }

    /// The verified signature, or why it failed. A signer is reached only
    /// through `Ok`: a failed signature has none to read as good.
    pub fn result(&self) -> Result<&VerifiedSignature, &VerificationError> {
        match &self.result {
            Ok(signature) => Ok(signature),
            Err(error) => Err(error),
        }
    }

    /// Whether this signature verified completely.
    pub fn is_verified(&self) -> bool {
        self.result.is_ok()
    }

    /// What qualifies this signature: a verified one's own, and none of a
    /// failed one.
    pub fn warnings(&self) -> Vec<Warning> {
        match &self.result {
            Ok(signature) => signature.warnings(),
            Err(_) => Vec::new(),
        }
    }

    pub(crate) fn verified_mut(&mut self) -> Option<&mut VerifiedSignature> {
        self.result.as_deref_mut().ok()
    }

    /// The entry as an accepted file's answer prints it, and as a rejected
    /// file's prints a failed one.
    fn answer(&self) -> SignatureAnswer {
        let mut answer = SignatureAnswer::bare(self, false);
        match &self.result {
            Ok(signature) => {
                answer.digest_algorithm = Some(signature.digest_algorithm);
                // Absent where the signature has none, as an RDP file's.
                answer.digests =
                    (signature.digests != Digests::default()).then(|| signature.digests.clone());
                answer.signer = Some(signature.signer.named());
                answer.path = signature
                    .path
                    .iter()
                    .flat_map(CertificatePath::named)
                    .collect();
                answer.time = signature.time();
                answer.timestamp = signature.timestamp.as_ref().map(Timestamp::answer);
            }
            Err(error) => answer.error = Some(VerificationError::clone(error)),
        }
        answer
    }
}

impl SignatureAnswer {
    /// `verified`, `nested_depth` and `parent` of `signature`, and its
    /// warnings unless the entry is `alone`: a verified signature of a
    /// rejected file.
    fn bare(signature: &Signature, alone: bool) -> Self {
        Self {
            verified: signature.is_verified(),
            nested_depth: signature.nested_depth,
            parent: signature.parent,
            digest_algorithm: None,
            digests: None,
            signer: None,
            path: Vec::new(),
            time: None,
            timestamp: None,
            error: None,
            warnings: (!alone).then(|| signature.warnings()),
        }
    }
}

/// A signature that verified completely under the policy: its content
/// digest matches the file, its signer signed it, and, unless the policy
/// required no trust, its path ends at a configured root.
#[derive(Clone, Debug)]
pub struct VerifiedSignature {
    pub(crate) digest_algorithm: DigestAlgorithm,
    pub(crate) digests: Digests,
    pub(crate) signer: x509::Certificate,
    pub(crate) certificates: Arc<[x509::Certificate]>,
    pub(crate) other_certificate_choices: Arc<[UnverifiedCertificateChoice]>,
    pub(crate) path: Option<CertificatePath>,
    pub(crate) timestamp: Option<Timestamp>,
}

impl VerifiedSignature {
    /// The algorithm of the content digest the signature signs.
    pub fn digest_algorithm(&self) -> DigestAlgorithm {
        self.digest_algorithm
    }

    /// The digests of the file the signature signs.
    pub fn digests(&self) -> &Digests {
        &self.digests
    }

    /// The signer's certificate. The signers of one SignedData (an RDP
    /// signature's) that name one certificate share it (LIMIT-T039).
    pub fn signer(&self) -> &x509::Certificate {
        &self.signer
    }

    /// Every certificate the signature's SignedData carries: untrusted
    /// path candidates, the signer's among them. The signers of one
    /// SignedData share the list (LIMIT-T037).
    pub fn certificates(&self) -> &[x509::Certificate] {
        &self.certificates
    }

    /// The SignedData's certificates of other forms (CMS-012): not decoded,
    /// not authenticated and not used for trust.
    pub fn other_certificate_choices(&self) -> &[UnverifiedCertificateChoice] {
        &self.other_certificate_choices
    }

    /// The signer's path to a configured root; `None` when the policy
    /// required none (integrity only).
    pub fn path(&self) -> Option<&CertificatePath> {
        self.path.as_ref()
    }

    /// The verified timestamp; `None` for an untimestamped signature.
    pub fn timestamp(&self) -> Option<&Timestamp> {
        self.timestamp.as_ref()
    }

    /// The time the path was judged at, and what gave it; `None` when no
    /// path was required.
    pub fn time(&self) -> Option<SignatureTime> {
        self.path.as_ref().map(|path| SignatureTime {
            at: path.validation_time,
            from: path.time_from,
        })
    }

    /// What qualifies this signature: of its path, then of its
    /// timestamp's, a status a CRL without nextUpdate decided (CRL-069)
    /// and a listing that did not count (TIME-016, TIME-017).
    pub fn warnings(&self) -> Vec<Warning> {
        let mut warnings = Vec::new();
        if let Some(path) = &self.path {
            path.warn(WarnedPath::Signer, &mut warnings);
        }
        if let Some(path) = self.timestamp.as_ref().and_then(|t| t.path.as_ref()) {
            path.warn(WarnedPath::Timestamp, &mut warnings);
        }
        warnings
    }
}

/// A path that was accepted: its certificates, what it was judged for and
/// at, and how its certificates' revocation was decided.
#[derive(Clone, Debug)]
pub struct CertificatePath {
    pub(crate) certificates: Vec<x509::Certificate>,
    pub(crate) validation_time: u64,
    pub(crate) time_from: TimeSource,
    pub(crate) lifetime_signing: bool,
    pub(crate) required_eku: OidReport,
    pub(crate) revocation: Revocation,
    pub(crate) decided_without_next_update: Vec<DecidedWithoutNextUpdate>,
    pub(crate) revoked_after_signing: Vec<RevokedAfterSigning>,
}

/// A certificate whose revocation status a CRL without nextUpdate decided
/// (CRL-069), as a path holds it for its warning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DecidedWithoutNextUpdate {
    pub(crate) certificate_sha256: String,
    pub(crate) crl_sha256: String,
    /// The CRL signer whose own path the certificate is on (CRL-007).
    pub(crate) crl_signer_sha256: Option<String>,
}

/// A CRL listing that did not revoke a certificate (TIME-015, TIME-017),
/// as a path holds it for its warning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RevokedAfterSigning {
    pub(crate) certificate_sha256: String,
    pub(crate) crl_sha256: String,
    pub(crate) revocation_time: u64,
    pub(crate) invalidity_time: Option<u64>,
    pub(crate) reason: DatedRevocationReason,
}

impl CertificatePath {
    /// The path, the signer or TSA first and the configured root last
    /// (PATH-012). The paths of one verification share a root they end at
    /// and a certificate of one SignedData they pass through (LIMIT-T039).
    pub fn certificates(&self) -> &[x509::Certificate] {
        &self.certificates
    }

    /// The configured root the path ends at: the last of
    /// [`Self::certificates`]. Of several with one name, key and constraints
    /// it is the first configured.
    pub fn anchor(&self) -> Option<&x509::Certificate> {
        self.certificates.last()
    }

    /// Whole-second time at which the path was validated.
    pub fn validation_time(&self) -> u64 {
        self.validation_time
    }

    /// What gave [`Self::validation_time`]: the signature's timestamp, or
    /// the validation time.
    pub fn time_from(&self) -> TimeSource {
        self.time_from
    }

    /// The signer has the lifetime-signing EKU, so its path was validated
    /// at the validation time rather than at the timestamp.
    pub fn lifetime_signing(&self) -> bool {
        self.lifetime_signing
    }

    /// The purpose the path was judged for.
    pub fn required_eku(&self) -> &OidReport {
        &self.required_eku
    }

    /// How the revocation of the path's certificates was decided.
    pub fn revocation(&self) -> &Revocation {
        &self.revocation
    }

    /// The path as an answer prints it (PATH-042).
    pub(crate) fn named(&self) -> impl Iterator<Item = NamedCertificate> + '_ {
        self.certificates.iter().map(x509::Certificate::named)
    }

    /// What qualifies this path, as the warnings of a signature that has it
    /// as the path `path` names ([`VerifiedSignature::warnings`]).
    pub fn warnings(&self, path: WarnedPath) -> Vec<Warning> {
        let mut warnings = Vec::new();
        self.warn(path, &mut warnings);
        warnings
    }

    /// This path's warnings, in the order of its certificates within each
    /// kind.
    fn warn(&self, path: WarnedPath, warnings: &mut Vec<Warning>) {
        for decided in &self.decided_without_next_update {
            warnings.push(Warning::DecidedWithoutNextUpdate {
                path,
                certificate_sha256: decided.certificate_sha256.clone(),
                crl_sha256: decided.crl_sha256.clone(),
                crl_signer_sha256: decided.crl_signer_sha256.clone(),
            });
        }
        for listing in &self.revoked_after_signing {
            warnings.push(Warning::RevokedAfterSigning {
                path,
                certificate_sha256: listing.certificate_sha256.clone(),
                crl_sha256: listing.crl_sha256.clone(),
                revocation_time: listing.revocation_time,
                invalidity_time: listing.invalidity_time,
                reason: listing.reason,
            });
        }
    }
}

/// How the revocation of a path's certificates was decided
/// ([`CertificatePath::revocation`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Revocation {
    pub status: RevocationStatus,
    /// How the status was decided; `None` when revocation was not checked.
    pub method: Option<RevocationMethod>,
}

/// A verified timestamp: an RFC 3161 token or a legacy countersignature.
#[derive(Clone, Debug)]
pub struct Timestamp {
    pub(crate) kind: TimestampKind,
    pub(crate) signing_time: u64,
    pub(crate) fractional_seconds: Option<String>,
    pub(crate) signer: x509::Certificate,
    pub(crate) token_certificates: Vec<TokenCertificate>,
    pub(crate) other_certificate_choices: Vec<UnverifiedCertificateChoice>,
    pub(crate) path: Option<CertificatePath>,
}

/// A certificate an RFC 3161 token carries, as its timestamp holds it: the
/// octets and the decoding, shared with the verification, and no digest,
/// which is made when the certificate is asked for.
#[derive(Clone)]
pub(crate) struct TokenCertificate {
    der: Arc<[u8]>,
    certificate: Arc<crate::x509_model::Certificate>,
}

impl TokenCertificate {
    pub(crate) fn of(certificate: &crate::report::DecodedCertificate) -> Self {
        Self {
            der: certificate.shared_der(),
            certificate: certificate.shared_certificate(),
        }
    }

    fn object(&self) -> x509::Certificate {
        let sha256 = hex(&crate::crypto::Hash::Sha256.digest(&self.der));
        x509::Certificate::shared(
            Arc::clone(&self.der),
            Arc::clone(&self.certificate),
            &sha256,
        )
    }
}

impl fmt::Debug for TokenCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenCertificate")
            .field("octets", &self.der.len())
            .finish_non_exhaustive()
    }
}

impl Timestamp {
    /// The form of the timestamp.
    pub fn kind(&self) -> TimestampKind {
        self.kind
    }

    /// The time the timestamp states, in whole seconds since the Unix
    /// epoch.
    pub fn signing_time(&self) -> u64 {
        self.signing_time
    }

    /// Exact decimal digits after the seconds, without a leading decimal
    /// point, when the timestamp states any.
    pub fn fractional_seconds(&self) -> Option<&str> {
        self.fractional_seconds.as_deref()
    }

    /// The TSA's certificate. Several signers of an RDP signature may be
    /// timestamped with one certificate of its SignedData; they share it
    /// (LIMIT-T039).
    pub fn signer(&self) -> &x509::Certificate {
        &self.signer
    }

    /// The certificates an RFC 3161 token carries; empty for a
    /// countersignature, whose certificates are the signature's own. Built
    /// when called: each object shares the token's octets and decoding,
    /// and its digest is made then.
    pub fn certificates(&self) -> Vec<x509::Certificate> {
        self.token_certificates
            .iter()
            .map(TokenCertificate::object)
            .collect()
    }

    /// The token's certificates of other forms (CMS-012).
    pub fn other_certificate_choices(&self) -> &[UnverifiedCertificateChoice] {
        &self.other_certificate_choices
    }

    /// The TSA's path to a configured root; `None` when the policy
    /// required none.
    pub fn path(&self) -> Option<&CertificatePath> {
        self.path.as_ref()
    }

    fn answer(&self) -> TimestampAnswer {
        TimestampAnswer {
            kind: self.kind,
            signing_time: self.signing_time,
            fractional_seconds: self.fractional_seconds.clone(),
            signer: self.signer.named(),
            path: self.path.iter().flat_map(CertificatePath::named).collect(),
        }
    }
}
