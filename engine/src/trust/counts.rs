//! How often this thread did each piece of work that depends on the trust
//! store alone and is kept for a verification (LIMIT-T029), for
//! the tests of `cache.rs`, `listed_points.rs` and `loaded_crl.rs`.
use core::cell::Cell;
use std::thread::LocalKey;
std::thread_local! {
    /// Configured roots read as anchors.
    pub(super) static ANCHORS: Cell<usize> = const { Cell::new(0) };
    /// Configured roots decoded for revocation and PATH-007.
    pub(super) static DECODES: Cell<usize> = const { Cell::new(0) };
    /// CRLs loaded in full.
    pub(super) static LOADS: Cell<usize> = const { Cell::new(0) };
    /// CRLs whose issuer the prefilter read.
    pub(super) static ISSUERS: Cell<usize> = const { Cell::new(0) };
    /// Readings of all the decoded roots together: their cRLSign
    /// permissions, the roots of an extKeyUsage's key, their subjects.
    pub(super) static ROOT_READINGS: Cell<usize> = const { Cell::new(0) };
    /// Configured roots of the key a path ends at, read to judge their
    /// extensions (PATH-013, PATH-014).
    pub(super) static ROOT_COPIES_READ: Cell<usize> = const { Cell::new(0) };
    /// CRL signatures checked under an issuer key (LIMIT-T038).
    pub(super) static CRL_CHECKS: Cell<usize> = const { Cell::new(0) };
    /// CRL tbsCertLists digested for a signature check (LIMIT-T038).
    pub(super) static CRL_DIGESTS: Cell<usize> = const { Cell::new(0) };
    /// CRL entries read to index a CRL by serial (LIMIT-T041).
    pub(super) static CRL_ENTRIES_INDEXED: Cell<usize> = const { Cell::new(0) };
    /// CRL entries whose serial a lookup read (LIMIT-T041).
    pub(super) static CRL_ENTRIES_READ: Cell<usize> = const { Cell::new(0) };
    /// certificateIssuers of CRL entries read to tell another CA (CRL-016).
    pub(super) static CRL_ENTRY_ISSUERS_READ: Cell<usize> = const { Cell::new(0) };
    /// CRLs hashed whole for the SHA-256 a result names (LIMIT-T044).
    pub(super) static CRL_HASHES: Cell<usize> = const { Cell::new(0) };
    /// Names of a CRL made for a failure (LIMIT-T045).
    pub(super) static CRL_FAILURE_REPORTS: Cell<usize> = const { Cell::new(0) };
    /// CRLs compared by their bytes, to tell a copy (LIMIT-T044) or to
    /// order two (LIMIT-T046).
    pub(super) static CRL_COMPARISONS: Cell<usize> = const { Cell::new(0) };
    /// CRL extensions read to find those the rules judge a CRL's scope
    /// and cRLNumber by (LIMIT-T046).
    pub(super) static CRL_EXTENSIONS_READ: Cell<usize> = const { Cell::new(0) };
    /// CRL issuingDistributionPoints decoded for the rules (LIMIT-T046).
    pub(super) static CRL_POINTS_READ: Cell<usize> = const { Cell::new(0) };
    /// Names of those points made ready to be compared (LIMIT-T046).
    pub(super) static CRL_NAMES_READ: Cell<usize> = const { Cell::new(0) };
    /// Names of a CRL, of its point or its authorityKeyIdentifier, that a
    /// certificate's name was compared with (LIMIT-T046).
    pub(super) static CRL_NAMES_COMPARED: Cell<usize> = const { Cell::new(0) };
    /// Judgements of whether a CRL covers a certificate, one for each reading
    /// of their names (CRL-T147).
    pub(super) static COVERAGES: Cell<usize> = const { Cell::new(0) };
    /// Names of certificates encoded again for rssig's check of a path or
    /// a CRL's issuer (LIMIT-T048).
    pub(super) static CERT_NAMES_ENCODED: Cell<usize> = const { Cell::new(0) };
    /// Certificates hashed to name them in what a path established
    /// (LIMIT-T048).
    pub(super) static CERT_HASHES: Cell<usize> = const { Cell::new(0) };
    /// Certificates encoded again to tell copies apart (LIMIT-T048).
    pub(super) static CERT_ENCODINGS: Cell<usize> = const { Cell::new(0) };
    /// Times a CRL's issuer was looked up to tell whether the CRL may
    /// apply to a search (LIMIT-T048).
    pub(super) static CRLS_LOOKED_UP: Cell<usize> = const { Cell::new(0) };
    /// Certificates compared whole with one on a path (LIMIT-T048).
    pub(super) static CERTIFICATES_COMPARED: Cell<usize> = const { Cell::new(0) };
    /// Embedded certificates looked at to find one a path or a report names
    /// (LIMIT-T072).
    pub(super) static CERTIFICATES_LOOKED_AT: Cell<usize> = const { Cell::new(0) };
    /// Keys of embedded certificates read as CRL signers', to number them or
    /// to compare one with a certificate's own (LIMIT-T072).
    pub(super) static SIGNER_KEYS_READ: Cell<usize> = const { Cell::new(0) };
    /// Mappings of policyMappings read, and those put in a map (LIMIT-T061).
    static MAPPINGS: Cell<[usize; 2]> = const { Cell::new([0; 2]) };
    /// Certificates whose key was read as an issuer's (LIMIT-T048).
    pub(super) static CERT_KEYS: Cell<usize> = const { Cell::new(0) };
    /// Issuers of certificates and CRLs digested, to compare the one's with
    /// the other's (LIMIT-T078).
    pub(super) static ISSUERS_DIGESTED: Cell<usize> = const { Cell::new(0) };
    /// CRLs with an issuingDistributionPoint matched with a certificate
    /// (LIMIT-T078).
    pub(super) static CRLS_MATCHED: Cell<usize> = const { Cell::new(0) };
    /// Certificates that came to keep [`MANY_ANSWERS`] answers of CRLs
    /// (LIMIT-T078).
    pub(super) static CERTIFICATES_OF_MANY_ANSWERS: Cell<usize> = const { Cell::new(0) };
    /// Certificates' cRLDistributionPoints decoded, to judge the path's
    /// extensions or a CRL's scope (LIMIT-T018).
    pub(super) static CERT_POINTS_READ: Cell<usize> = const { Cell::new(0) };
    /// Names of certificates' points and issuerAltNames made ready to be
    /// compared (LIMIT-T018).
    pub(super) static CERT_NAMES_READ: Cell<usize> = const { Cell::new(0) };
}
/// How many answers make a certificate one of `CERTIFICATES_OF_MANY_ANSWERS`.
pub(super) const MANY_ANSWERS: usize = 1_000;
/// Count `more` pieces of one kind of work.
pub(super) fn add(count: &'static LocalKey<Cell<usize>>, more: usize) {
    count.with(|count| count.set(count.get() + more));
}
/// The counts since the last call, which it resets.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Work {
    pub(super) anchors: usize,
    pub(super) decodes: usize,
    pub(super) loads: usize,
    pub(super) issuers: usize,
}
/// The readings of all the decoded roots since the last call, which it
/// resets.
pub(super) fn root_readings() -> usize {
    ROOT_READINGS.with(Cell::take)
}
/// The configured roots read to judge the extensions of the root a path
/// ends at since the last call, which it resets (PATH-013, PATH-014).
pub(super) fn root_copies_read() -> usize {
    ROOT_COPIES_READ.with(Cell::take)
}
/// The CRL signature checks and CRL digests since the last call, which
/// it resets (LIMIT-T038).
pub(super) fn crl_signature_work() -> (usize, usize) {
    (CRL_CHECKS.with(Cell::take), CRL_DIGESTS.with(Cell::take))
}
/// The CRL entries indexed and the entries lookups read since the last
/// call, which it resets (LIMIT-T041).
pub(super) fn crl_entry_work() -> (usize, usize) {
    (
        CRL_ENTRIES_INDEXED.with(Cell::take),
        CRL_ENTRIES_READ.with(Cell::take),
    )
}
/// The certificateIssuers read since the last call, which it resets.
pub(super) fn crl_entry_issuers_read() -> usize {
    CRL_ENTRY_ISSUERS_READ.take()
}
/// Since the last call, which resets them (LIMIT-T044): the CRLs hashed
/// whole for a result, a report made from a CRL's DER included, and the
/// CRLs such a report decoded.
pub(super) fn whole_crl_work() -> (usize, usize) {
    let decoded = crate::report::CRLS_DECODED.with(Cell::take);
    (CRL_HASHES.with(Cell::take) + decoded, decoded)
}
/// The CRL extensions, issuingDistributionPoints and names of those
/// points read since the last call, which it resets (LIMIT-T046).
pub(super) fn crl_scope_work() -> (usize, usize, usize) {
    (
        CRL_EXTENSIONS_READ.with(Cell::take),
        CRL_POINTS_READ.with(Cell::take),
        CRL_NAMES_READ.with(Cell::take),
    )
}
/// The names of certificates encoded again, the certificates hashed,
/// encoded again and read as an issuer, and the issuers of certificates and CRLs
/// digested, since the last call, which it resets (LIMIT-T048, LIMIT-T078).
pub(super) fn certificate_work() -> [usize; 5] {
    [
        CERT_NAMES_ENCODED.with(Cell::take),
        CERT_HASHES.with(Cell::take),
        CERT_ENCODINGS.with(Cell::take),
        CERT_KEYS.with(Cell::take),
        ISSUERS_DIGESTED.with(Cell::take),
    ]
}
/// The cRLDistributionPoints of certificates decoded, and the names of
/// certificates made ready, since the last call, which it resets
/// (LIMIT-T018).
pub(super) fn certificate_scope_work() -> (usize, usize) {
    (
        CERT_POINTS_READ.with(Cell::take),
        CERT_NAMES_READ.with(Cell::take),
    )
}
/// The keys read as CRL signers', and the embedded certificates looked at to
/// find one, since the last call, which it resets (LIMIT-T072).
pub(super) fn crl_signer_work() -> [usize; 2] {
    [
        SIGNER_KEYS_READ.with(Cell::take),
        CERTIFICATES_LOOKED_AT.with(Cell::take),
    ]
}
/// The CRLs matched with a certificate, and the certificates of
/// [`MANY_ANSWERS`], since the last call, which it resets (LIMIT-T078).
#[cfg(all(feature = "verify", feature = "path-differential"))]
pub(super) fn answer_work() -> [usize; 2] {
    [
        CRLS_MATCHED.with(Cell::take),
        CERTIFICATES_OF_MANY_ANSWERS.with(Cell::take),
    ]
}
/// Counts a policyMappings' mapping as read, or as put in a map.
pub(super) fn mapping(kept: bool) {
    let mut mappings = MAPPINGS.get();
    mappings[usize::from(kept)] += 1;
    MAPPINGS.set(mappings);
}
/// The mappings read, and those put in a map, since the last call.
pub(super) fn mapping_work() -> [usize; 2] {
    MAPPINGS.take()
}
pub(super) fn take() -> Work {
    Work {
        anchors: ANCHORS.with(Cell::take),
        decodes: DECODES.with(Cell::take),
        loads: LOADS.with(Cell::take),
        issuers: ISSUERS.with(Cell::take),
    }
}
