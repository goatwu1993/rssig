//! Verification checks and reports over the shared MSI/MSP structural adapter.
use crate::crypto::DigestSink;
pub(crate) use crate::parse::Msi;

use crate::{crypto::Hash, domain::*};
use anyhow::Result;

/// Reads what a signature's digests cover, and keeps nothing of it.
struct Unkept;
impl digest::Update for Unkept {
    fn update(&mut self, _: &[u8]) {}
}

/// Read every stream [`digests`] would, for the faults it would meet: what the
/// container's directory alone does not show (CAT-007). The metadata counts
/// only for the signature that has an extended digest.
pub(crate) fn well_formed(msi: &Msi<'_>) -> core::result::Result<(), crate::parse::Error> {
    if msi.extended_digest().is_some() {
        msi.update_metadata(&mut Unkept)?;
    }
    msi.update_content(&mut Unkept)
}

pub(crate) fn digests(msi: &Msi<'_>, hash: Hash) -> Result<(Vec<u8>, Option<DigestReport>)> {
    let mut digest = hash.hasher();
    let extended = if let Some(expected) = msi.extended_digest().map(<[u8]>::to_vec) {
        let mut metadata = hash.hasher();
        msi.update_metadata(&mut DigestSink(&mut *metadata))
            .map_err(VerificationError::from)?;
        let computed = metadata.finalize().to_vec();
        let report = DigestReport {
            algorithm: hash.algorithm(),
            expected: hex(&expected),
            computed: hex(&computed),
        };
        if expected != computed {
            return Err(VerificationError::new(
                ErrorCode::ExtendedDigestMismatch,
                Stage::PackageDigest,
                "MSI extended digest mismatch",
            )
            .detail("extended_digest", &report)
            .into());
        }
        Some(report)
    } else {
        None
    };
    msi.update_content(&mut DigestSink(&mut *digest))
        .map_err(VerificationError::from)?;
    Ok((digest.finalize().to_vec(), extended))
}
