//! What one verification carries: its log sink, its count of reports and what
//! it has read of its trust store. Never reset for siblings or children.
use crate::domain::*;
use anyhow::Result;
use core::cell::Cell;

/// A count of a structure, refused past its limit (LIMIT-003).
#[derive(Debug)]
pub(crate) struct Counter {
    name: &'static str,
    limit: usize,
    used: Cell<usize>,
}
impl Counter {
    pub(crate) const fn new(name: &'static str, limit: usize) -> Self {
        Self {
            name,
            limit,
            used: Cell::new(0),
        }
    }
    /// What has been counted so far, for tests.
    #[cfg(test)]
    pub(crate) fn used(&self) -> usize {
        self.used.get()
    }
    /// Count one more, or fail with `resource_limit_exceeded` and leave the
    /// count as it is.
    pub(crate) fn charge(&self) -> Result<()> {
        let used = self.used.get();
        if used >= self.limit {
            return Err(VerificationError::new(
                ErrorCode::ResourceLimitExceeded,
                Stage::Cms,
                "verification work budget exhausted",
            )
            .detail("resource", self.name)
            .detail("limit", self.limit)
            .detail("used", used)
            .detail("requested", 1)
            .into());
        }
        self.used.set(used + 1);
        Ok(())
    }
}

/// One verification's context, shared by every signature, timestamp and
/// bundle package in the file.
#[derive(Debug)]
pub(crate) struct Budget<'a> {
    /// Caller-injected diagnostics for this verification; never affects a
    /// result.
    pub(crate) log: crate::log::Sink<'a>,
    /// Signatures and timestamps checked, each one report (LIMIT-003).
    pub(crate) reports: Counter,
    /// What this verification has read of the configured roots and CRLs
    /// (LIMIT-T029).
    pub(crate) trust: crate::trust::TrustCache,
}
impl Default for Budget<'_> {
    fn default() -> Self {
        Self {
            log: crate::log::Sink::default(),
            reports: Counter::new("reports", 64),
            trust: Default::default(),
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
    /// The depth of a nested signature (LIMIT-004).
    pub(crate) fn depth(&self, depth: usize) -> Result<()> {
        if depth > 8 {
            return Err(VerificationError::new(
                ErrorCode::MalformedCms,
                Stage::Cms,
                "too many nested signatures",
            )
            .detail("resource", "nesting")
            .detail("limit", 8)
            .detail("used", depth - 1)
            .detail("requested", 1)
            .into());
        }
        Ok(())
    }
    /// Count the report of a signature or timestamp about to be checked:
    /// before its signature and its path search (LIMIT-003).
    pub(crate) fn report(&self) -> Result<()> {
        self.reports.charge()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        format::Format,
        verify::{VerifyOptions, verify_inner_budget},
    };
    use alloc::string::ToString;

    /// LIMIT-003: the one count the entry states, and the context's whole
    /// destructuring, so a counter added later is stated there too.
    #[test]
    fn the_report_limit_is_that_of_limit_003() {
        let Budget {
            log: _,
            reports,
            trust: _,
        } = Budget::default();
        assert_eq!((reports.name, reports.limit), ("reports", 64));
    }

    #[test]
    fn a_refused_report_leaves_the_count_as_it_is() {
        let counter = Counter::new("test", 2);
        counter.charge().unwrap();
        counter.charge().unwrap();
        for _ in 0..2 {
            let error = counter.charge().unwrap_err();
            let error = error.downcast_ref::<VerificationError>().unwrap();
            let json = serde_json::to_value(error).unwrap();
            assert_eq!(json["code"], "resource_limit_exceeded");
            assert_eq!(json["stage"], "cms");
            assert_eq!(
                json["details"],
                serde_json::json!({
                    "resource": "test", "limit": 2, "used": 2, "requested": 1,
                })
            );
            assert_eq!(counter.used(), 2);
        }
    }

    /// `bytes` fails with the count of reports refused, where `limit` are
    /// allowed.
    fn fails(bytes: &[u8], format: Format, limit: usize) {
        let budget = Budget {
            reports: Counter::new("reports", limit),
            ..Budget::default()
        };
        let error = verify_inner_budget(
            bytes,
            &VerifyOptions::integrity_only(1800000000),
            format,
            &budget,
        )
        .unwrap_err();
        let error = VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms);
        assert_eq!(error.code, ErrorCode::ResourceLimitExceeded, "{error:?}");
        assert_eq!(error.details["resource"], "reports");
    }

    /// LIMIT-003: a report is counted before the signature it is for is
    /// checked: with none left, a signature that does not verify is refused
    /// for the count, a primary, an RDP signer and a timestamp of each kind
    /// alike.
    #[test]
    fn a_report_is_counted_before_its_signature_is_checked() {
        for (bytes, format, limit) in [
            (
                include_bytes!("../../../tests/fixtures/policy-bad-primary-good-nested.exe")
                    .as_slice(),
                Format::Pe,
                0,
            ),
            (
                include_bytes!("../../../tests/fixtures/bad-rdp-bad-then-good-signers.rdp"),
                Format::Rdp,
                0,
            ),
            (
                include_bytes!("../../../tests/fixtures/bad-timestamp-signature.exe"),
                Format::Pe,
                1,
            ),
            (
                include_bytes!("../../../tests/fixtures/bad-countersignature-signature.exe"),
                Format::Pe,
                1,
            ),
        ] {
            let error = verify_inner_budget(
                bytes,
                &VerifyOptions::integrity_only(1800000000),
                format,
                &Budget::default(),
            )
            .unwrap_err();
            let error =
                VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms);
            assert_ne!(error.code, ErrorCode::ResourceLimitExceeded);
            fails(bytes, format, limit);
        }
    }

    /// LIMIT-003: every signer verified is counted as a report: a
    /// primary, a nested signer, an RFC 3161 token's signer, a PKCS#9
    /// countersigner and an RDP signer each take one, as each file verifies
    /// with exactly as many reports as it has signers and fails `reports`
    /// with one fewer. A signer `any` sets aside takes one too
    /// (`set_aside_signers_are_counted_as_reports`).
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
        ] {
            let budget = Budget {
                reports: Counter::new("reports", signers),
                ..Budget::default()
            };
            verify_inner_budget(
                bytes,
                &VerifyOptions::integrity_only(1800000000),
                format,
                &budget,
            )
            .unwrap();
            assert_eq!(budget.reports.used(), signers);
            fails(bytes, format, signers - 1);
        }
    }

    #[test]
    fn depth_is_checked_before_decoding_malformed_child() {
        let budget = Budget::default();
        budget.depth(8).unwrap();
        let error = budget.depth(9).unwrap_err();
        assert!(error.to_string().contains("too many nested signatures"));
    }

    #[cfg(feature = "appx")]
    #[test]
    fn bundle_children_do_not_get_fresh_budgets() {
        fails(
            include_bytes!("../../../tests/fixtures/good.msixbundle"),
            Format::Appx,
            1,
        );
    }
}
