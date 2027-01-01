//! What one verification shares: its log, its count of reports and what it
//! has read of the trust store.
use crate::domain::*;
use anyhow::Result;
use core::cell::Cell;

/// A count that is never reset or given back.
#[derive(Debug)]
pub(crate) struct Counter {
    name: &'static str,
    limit: usize,
    used: Cell<usize>,
    /// What was used and asked for when a charge was first refused.
    failed: Cell<Option<(usize, usize)>>,
}
impl Counter {
    pub(crate) const fn new(name: &'static str, limit: usize) -> Self {
        Self {
            name,
            limit,
            used: Cell::new(0),
            failed: Cell::new(None),
        }
    }
    /// What has been charged so far.
    #[cfg(test)]
    pub(crate) fn used(&self) -> usize {
        self.used.get()
    }
    pub(crate) fn charge(&self, requested: usize) -> Result<()> {
        let used = self.used.get();
        match used.checked_add(requested) {
            Some(next) if next <= self.limit => {
                self.used.set(next);
                Ok(())
            }
            _ => {
                self.failed
                    .set(self.failed.get().or(Some((used, requested))));
                Err(self.error(used, requested).into())
            }
        }
    }
    fn error(&self, used: usize, requested: usize) -> VerificationError {
        VerificationError::new(
            ErrorCode::ResourceLimitExceeded,
            Stage::Cms,
            "verification limit exceeded",
        )
        .detail("resource", self.name)
        .detail("limit", self.limit)
        .detail("used", used)
        .detail("requested", requested)
    }
    /// Whether this counter has refused a charge.
    #[cfg(any(test, feature = "retrieval"))]
    pub(crate) fn refused(&self) -> bool {
        self.failed.get().is_some()
    }
    /// The first refusal, if any.
    pub(crate) fn check(&self) -> Result<()> {
        match self.failed.get() {
            None => Ok(()),
            Some((used, requested)) => Err(self.error(used, requested).into()),
        }
    }
}

/// Shared by every signature, timestamp and bundle member of a verification
/// and by the passes of CRL retrieval. `signatures_and_timestamps` is the one total of a file
/// (LIMIT-003); each structure and each path search has limits of its own.
#[derive(Debug)]
pub(crate) struct Budget<'a> {
    /// Caller-injected diagnostics for this verification; never affects a
    /// result.
    pub(crate) log: crate::log::Sink<'a>,
    /// The catalog each file of this verification is judged through
    /// (CAT-005). It is here so that every pass over the file has it.
    pub(crate) catalog: Option<&'a [u8]>,
    /// Signatures and timestamps examined (LIMIT-003).
    pub(crate) signatures_and_timestamps: Counter,
    /// What this verification has read of the configured roots and CRLs
    /// (LIMIT-T029).
    pub(crate) trust: crate::trust::TrustCache,
    #[cfg(test)]
    pub(crate) tally: Tally,
}
impl Default for Budget<'_> {
    fn default() -> Self {
        Self {
            log: crate::log::Sink::default(),
            catalog: None,
            signatures_and_timestamps: Counter::new("signatures_and_timestamps", 64),
            trust: Default::default(),
            #[cfg(test)]
            tally: Default::default(),
        }
    }
}
impl<'a> Budget<'a> {
    pub(crate) fn with_logger(logger: Option<&'a dyn crate::log::Logger>) -> Self {
        Self {
            log: crate::log::Sink(logger),
            ..Self::default()
        }
    }
    /// The budget of the verification made last (`verify::judged_last`), a
    /// whole one with the same limit: what the first one counted cannot fail it.
    pub(crate) fn for_the_last(&self) -> Self {
        Self {
            log: self.log,
            catalog: self.catalog,
            trust: self.trust.for_the_last(),
            ..Self::default()
        }
    }
}

/// The work of a verification's path searches, for tests: it limits nothing.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Tally {
    /// Path searches, those for a CRL signer's path included.
    pub(crate) searches: Cell<usize>,
    /// Signatures the path builder checked, and (CRL, issuer key) pairs each
    /// search asked about (LIMIT-012).
    pub(crate) checks: Cell<usize>,
    /// Issuers the path builder tried.
    pub(crate) issuers: Cell<usize>,
    /// Name-constraint subtrees the path builder read.
    pub(crate) subtrees: Cell<usize>,
    /// Steps the policy trees took (PATH-029).
    pub(crate) policy_steps: Cell<usize>,
}
#[cfg(test)]
impl Tally {
    pub(crate) fn add(count: &Cell<usize>, more: usize) {
        count.set(count.get() + more);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        format::Format,
        verify::{VerifyOptions, verify_inner_budget},
    };

    /// LIMIT-003: `signatures_and_timestamps` is the only count of a verification. The budget is
    /// destructured, so a counter added later fails here.
    #[test]
    fn a_verification_counts_its_reports_alone() {
        let Budget {
            log: _,
            catalog: _,
            signatures_and_timestamps,
            trust: _,
            tally: _,
        } = Budget::default();
        assert_eq!(
            (
                signatures_and_timestamps.name,
                signatures_and_timestamps.limit
            ),
            ("signatures_and_timestamps", 64)
        );
    }

    #[test]
    fn counters_reject_overflow_and_keep_their_first_refusal() {
        let counter = Counter::new("test", 2);
        counter.charge(1).unwrap();
        counter.check().unwrap();
        assert!(!counter.refused());
        for requested in [usize::MAX, 2] {
            let error = counter.charge(requested).unwrap_err();
            let error = error.downcast_ref::<VerificationError>().unwrap();
            assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
            assert_eq!(error.stage, Stage::Cms);
            assert_eq!(error.details()["requested"], requested);
        }
        // A refused charge takes nothing.
        assert_eq!(counter.used(), 1);
        counter.charge(1).unwrap();
        assert!(counter.refused());
        let error = counter.check().unwrap_err();
        let error = error.downcast_ref::<VerificationError>().unwrap();
        assert_eq!(
            serde_json::to_value(error.details()).unwrap(),
            serde_json::json!({
                "resource": "test", "limit": 2, "used": 1, "requested": usize::MAX,
            })
        );
    }

    fn fails(bytes: &[u8], format: Format, budget: &Budget) {
        let error = verify_inner_budget(
            bytes,
            &VerifyOptions::integrity_only(1800000000),
            format,
            budget,
        )
        .unwrap_err();
        let error = VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms);
        assert_eq!(error.code, ErrorCode::ResourceLimitExceeded, "{error:?}");
        assert_eq!(error.details()["resource"], "signatures_and_timestamps");
    }

    /// LIMIT-003: every signer verified is charged a report, so `signatures_and_timestamps`
    /// bounds signers and no counter of its own does (LIMIT-T021): a
    /// primary, a nested signer, an RFC 3161 token's signer, a PKCS#9
    /// countersigner, an RDP signer and a bundle's member each take one, as each file verifies
    /// with exactly as many reports as it has signers and fails `signatures_and_timestamps`
    /// with one fewer. A signer `any` sets aside takes one too
    /// (`set_aside_signers_are_charged_to_the_reports_budget`).
    #[test]
    fn every_signer_is_charged_a_report() {
        for (bytes, format, signers) in [
            (
                include_bytes!("../../../tests/fixtures/good-pe64.exe").as_slice(),
                Format::Pe,
                1,
            ),
            (
                include_bytes!("../../../tests/fixtures/good-nested.exe").as_slice(),
                Format::Pe,
                2,
            ),
            (
                include_bytes!("../../../tests/fixtures/good-rfc3161.exe").as_slice(),
                Format::Pe,
                2,
            ),
            (
                include_bytes!("../../../tests/fixtures/good-countersignature.exe").as_slice(),
                Format::Pe,
                2,
            ),
            (
                include_bytes!("../../../tests/fixtures/good-rdp-rfc3161.rdp").as_slice(),
                Format::Rdp,
                2,
            ),
            #[cfg(feature = "appx")]
            (
                include_bytes!("../../../tests/fixtures/good.msixbundle").as_slice(),
                Format::Appx,
                2,
            ),
        ] {
            let budget = Budget {
                signatures_and_timestamps: Counter::new("signatures_and_timestamps", signers),
                ..Budget::default()
            };
            verify_inner_budget(
                bytes,
                &VerifyOptions::integrity_only(1800000000),
                format,
                &budget,
            )
            .unwrap();
            assert_eq!(budget.signatures_and_timestamps.used(), signers);
            let budget = Budget {
                signatures_and_timestamps: Counter::new("signatures_and_timestamps", signers - 1),
                ..Budget::default()
            };
            fails(bytes, format, &budget);
        }
    }
}
