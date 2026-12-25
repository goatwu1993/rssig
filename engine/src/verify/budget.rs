//! Per-verification consumable work limits. Never reset for siblings or children.
use crate::{der, domain::*};
use anyhow::Result;
use core::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug)]
pub(crate) struct Counter {
    name: &'static str,
    limit: usize,
    used: AtomicUsize,
    // 0: no failure, 1: snapshot being written, 2: snapshot published.
    failure_state: AtomicUsize,
    failed_used: AtomicUsize,
    failed_requested: AtomicUsize,
    /// How many charges this counter has refused, for the test-only path
    /// differential (PATH-T028), which compares a search only when none was
    /// refused during it.
    #[cfg(feature = "path-differential")]
    refusals: AtomicUsize,
}
impl Counter {
    pub(crate) const fn new(name: &'static str, limit: usize) -> Self {
        Self {
            name,
            limit,
            used: AtomicUsize::new(0),
            failure_state: AtomicUsize::new(0),
            failed_used: AtomicUsize::new(0),
            failed_requested: AtomicUsize::new(0),
            #[cfg(feature = "path-differential")]
            refusals: AtomicUsize::new(0),
        }
    }
    /// The limit, for tests.
    #[cfg(test)]
    pub(crate) fn limit(&self) -> usize {
        self.limit
    }
    /// What has been charged so far, for tests and the test-only path
    /// differential, which compares what each path builder charged.
    #[cfg(any(test, feature = "path-differential"))]
    pub(crate) fn used(&self) -> usize {
        self.used.load(core::sync::atomic::Ordering::Relaxed)
    }
    pub(crate) fn charge(&self, requested: usize) -> Result<()> {
        let mut used = self.used.load(Ordering::Relaxed);
        loop {
            let Some(next) = used
                .checked_add(requested)
                .filter(|next| *next <= self.limit)
            else {
                #[cfg(feature = "path-differential")]
                self.refusals.fetch_add(1, Ordering::Relaxed);
                if self
                    .failure_state
                    .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    self.failed_used.store(used, Ordering::Relaxed);
                    self.failed_requested.store(requested, Ordering::Relaxed);
                    self.failure_state.store(2, Ordering::Release);
                }
                return Err(self.error(used, requested).into());
            };
            match self
                .used
                .compare_exchange_weak(used, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return Ok(()),
                Err(current) => used = current,
            }
        }
    }

    fn error(&self, used: usize, requested: usize) -> VerificationError {
        VerificationError::new(
            ErrorCode::ResourceLimitExceeded,
            Stage::Cms,
            "verification work budget exhausted",
        )
        .detail("resource", self.name)
        .detail("limit", self.limit)
        .detail("used", used)
        .detail("requested", requested)
    }
    /// Whether this counter has refused a charge.
    pub(crate) fn refused(&self) -> bool {
        self.failure_state.load(Ordering::Acquire) != 0
    }
    pub(crate) fn check(&self) -> Result<()> {
        loop {
            match self.failure_state.load(Ordering::Acquire) {
                0 => return Ok(()),
                1 => core::hint::spin_loop(),
                _ => {
                    return Err(self
                        .error(
                            self.failed_used.load(Ordering::Relaxed),
                            self.failed_requested.load(Ordering::Relaxed),
                        )
                        .into());
                }
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct Budget<'a> {
    /// Caller-injected diagnostics for this verification; never affects charges.
    pub(crate) log: crate::log::Sink<'a>,
    pub(crate) cms_objects: Counter,
    pub(crate) cms_bytes: Counter,
    pub(crate) certificates: Counter,
    pub(crate) reports: Counter,
    pub(crate) report_certificates: Counter,
    pub(crate) decoded_bytes: Counter,
    pub(crate) hash_bytes: Counter,
    pub(crate) containers: Counter,
    /// Path searches begun (LIMIT-T015): one per `TrustStore::verify`.
    pub(crate) path_searches: Counter,
    /// Issuers the path builder tried, one per path-build call, charged as
    /// each is made (LIMIT-T015).
    pub(crate) path_work: Counter,
    /// Name-constraint subtrees the path builder read, charged as each is
    /// read (LIMIT-T015).
    pub(crate) name_constraint_comparisons: Counter,
    /// Steps the certificate policy trees took, charged as each is taken
    /// (LIMIT-T015, PATH-029).
    pub(crate) policy_steps: Counter,
    pub(crate) crypto: Counter,
    /// What this verification has read of the configured roots and CRLs
    /// (LIMIT-T029). No limit: every search charges them as if it read them
    /// (`TrustStore::charge_loaded`).
    pub(crate) trust: crate::trust::TrustCache,
}
impl Default for Budget<'_> {
    fn default() -> Self {
        Self {
            log: crate::log::Sink::default(),
            cms_objects: Counter::new("cms_objects", 64),
            cms_bytes: Counter::new("cms_bytes", 64 * 1024 * 1024),
            certificates: Counter::new("certificates", 256),
            reports: Counter::new("reports", 64),
            report_certificates: Counter::new("report_certificates", 4096),
            decoded_bytes: Counter::new("decoded_bytes", 512 * 1024 * 1024),
            hash_bytes: Counter::new("hash_bytes", 1024 * 1024 * 1024),
            containers: Counter::new("containers", 64),
            path_searches: Counter::new("path_searches", crate::trust::MAX_SEARCHES),
            path_work: Counter::new("path_work", crate::trust::MAX_PATH_WORK),
            name_constraint_comparisons: Counter::new(
                "name_constraint_comparisons",
                crate::trust::MAX_NAME_CONSTRAINT_COMPARISONS,
            ),
            policy_steps: Counter::new("policy_steps", crate::trust::MAX_POLICY_STEPS),
            crypto: Counter::new("crypto_operations", 1024),
            trust: Default::default(),
        }
    }
}
impl<'a> Budget<'a> {
    /// Every counter, for what is asked of the whole budget. Destructured, so
    /// a counter added later is not missed.
    #[cfg(any(feature = "path-differential", feature = "retrieval"))]
    fn counters(&self) -> [&Counter; 13] {
        let Self {
            log: _,
            cms_objects,
            cms_bytes,
            certificates,
            reports,
            report_certificates,
            decoded_bytes,
            hash_bytes,
            containers,
            path_searches,
            path_work,
            name_constraint_comparisons,
            policy_steps,
            crypto,
            trust: _,
        } = self;
        [
            cms_objects,
            cms_bytes,
            certificates,
            reports,
            report_certificates,
            decoded_bytes,
            hash_bytes,
            containers,
            path_searches,
            path_work,
            name_constraint_comparisons,
            policy_steps,
            crypto,
        ]
    }
    /// Whether any counter has refused a charge.
    #[cfg(feature = "retrieval")]
    pub(crate) fn ran_out(&self) -> bool {
        self.counters().iter().any(|counter| counter.refused())
    }
    /// How many charges every counter has refused so far (test-only path
    /// differential, PATH-T028): a search during which this grew is not
    /// compared.
    #[cfg(feature = "path-differential")]
    pub(crate) fn refusals(&self) -> usize {
        self.counters()
            .iter()
            .map(|counter| counter.refusals.load(Ordering::Relaxed))
            .sum()
    }
    /// A budget that never runs out and logs nothing: the path
    /// differential's second search charges this, never the caller's.
    #[cfg(feature = "path-differential")]
    pub(crate) fn unlimited() -> Self {
        let unlimited = |name| Counter::new(name, usize::MAX);
        Self {
            log: crate::log::Sink::default(),
            cms_objects: unlimited("cms_objects"),
            cms_bytes: unlimited("cms_bytes"),
            certificates: unlimited("certificates"),
            reports: unlimited("reports"),
            report_certificates: unlimited("report_certificates"),
            decoded_bytes: unlimited("decoded_bytes"),
            hash_bytes: unlimited("hash_bytes"),
            containers: unlimited("containers"),
            path_searches: unlimited("path_searches"),
            path_work: unlimited("path_work"),
            name_constraint_comparisons: unlimited("name_constraint_comparisons"),
            policy_steps: unlimited("policy_steps"),
            crypto: unlimited("crypto_operations"),
            trust: Default::default(),
        }
    }
    pub(crate) fn with_logger(logger: Option<&'a dyn crate::log::Logger>) -> Self {
        Self {
            log: crate::log::Sink(logger),
            ..Self::default()
        }
    }
    /// Which of the counters the path search charges as it works have
    /// refused a charge so far (LIMIT-T015): a search ends when one it did
    /// not begin with has.
    pub(crate) fn path_refusals(&self) -> [bool; 3] {
        [
            self.path_work.refused(),
            self.name_constraint_comparisons.refused(),
            self.policy_steps.refused(),
        ]
    }
    /// The first refusal of a counter the path search charges as it works,
    /// as the typed error the verification reports (LIMIT-T015).
    pub(crate) fn check_path(&self) -> Result<()> {
        self.path_work.check()?;
        self.name_constraint_comparisons.check()?;
        self.policy_steps.check()
    }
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
    pub(crate) fn container(&self, bytes: &[u8]) -> Result<()> {
        self.containers.charge(1)?;
        // Reserve whole-text decoding and adapter copies before parsing. Host reads
        // and caller-owned input memory are a separate boundary (LIMIT-T003).
        for _ in 0..4 {
            self.decoded_bytes.charge(bytes.len())?;
        }
        Ok(())
    }
    pub(crate) fn cms(&self, bytes: &[u8]) -> Result<()> {
        self.cms_objects.charge(1)?;
        self.cms_bytes.charge(bytes.len())?;
        self.decoded_bytes.charge(bytes.len())?;
        // Shallow framing only: do not eagerly inspect unsigned nested objects,
        // which would change first-failure precedence. Charge each certificate
        // choice before the structural parser allocates its decoded X.509 value.
        let outer = der::fields(der::one(bytes, 0x30)?, 2)?;
        let fields = der::one(outer[1].expect(0xa0)?.body, 0x30)?.children()?;
        if let Some(certificates) = fields.get(3).filter(|n| n.tag == 0xa0) {
            let mut rest = certificates.body;
            while !rest.is_empty() {
                self.certificates.charge(1)?;
                der::take(&mut rest)?;
            }
        }
        Ok(())
    }
    /// Count one signature or timestamp examined, whatever is kept of it, and
    /// the `certificates` its report may list: none for a nested signature
    /// `any` sets aside whole.
    pub(crate) fn report(&self, certificates: usize) -> Result<()> {
        self.reports.charge(1)?;
        self.report_certificates.charge(certificates)
    }
    pub(crate) fn certificate_bytes(
        &self,
        certificates: &[crate::report::DecodedCertificate],
    ) -> Result<()> {
        for cert in certificates {
            // The bytes the file holds, which the path builder reads
            // (PATH-032).
            let length = cert.der().len();
            // Reserve DER hex plus decoded names/extensions/report copies.
            for _ in 0..8 {
                self.hash_bytes.charge(length)?;
                self.decoded_bytes.charge(length)?;
            }
        }
        Ok(())
    }
    #[cfg(feature = "appx")]
    pub(crate) fn appx(&self, bytes: &[u8]) -> Result<()> {
        // ZIP metadata is bounded independently. Reserve all expanded entry bytes
        // before any decompression, including repeated footprint/block-map reads.
        let zip = crate::parse::appx::zip::Zip::parse(bytes)?;
        for entry in &zip.entries {
            for _ in 0..4 {
                self.decoded_bytes.charge(entry.size)?;
            }
        }
        Ok(())
    }
    #[cfg(feature = "appx")]
    pub(crate) fn appx_hash(&self, bytes: &[u8]) -> Result<()> {
        let zip = crate::parse::appx::zip::Zip::parse(bytes)?;
        for entry in &zip.entries {
            for _ in 0..4 {
                self.hash_bytes.charge(entry.size)?;
            }
        }
        Ok(())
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

    /// LIMIT-003: the allowances the entry states, and the budget's whole
    /// destructuring, so a counter added later is stated there too. The path
    /// counters' are LIMIT-001's
    /// (`the_allowances_are_the_searches_worth_of_each_own_limit`).
    #[test]
    fn the_allowances_are_those_of_limit_003() {
        let Budget {
            log: _,
            cms_objects,
            cms_bytes,
            certificates,
            reports,
            report_certificates,
            decoded_bytes,
            hash_bytes,
            containers,
            path_searches: _,
            path_work: _,
            name_constraint_comparisons: _,
            policy_steps: _,
            crypto,
            trust: _,
        } = Budget::default();
        for (counter, limit) in [
            (cms_objects, 64),
            (cms_bytes, 64 << 20),
            (certificates, 256),
            (reports, 64),
            (report_certificates, 4096),
            (decoded_bytes, 512 << 20),
            (hash_bytes, 1 << 30),
            (containers, 64),
            (crypto, 1024),
        ] {
            assert_eq!(counter.limit(), limit, "{}", counter.name);
        }
    }

    #[test]
    fn callback_preserves_first_failed_charge_details() {
        use rustls_pki_types::SignatureVerificationAlgorithm;
        let budget = Budget {
            hash_bytes: Counter::new("hash_bytes", 1500),
            ..Budget::default()
        };
        budget.hash_bytes.charge(1000).unwrap();
        let adapter = crate::crypto::BudgetedAlgorithm::new(crate::crypto::ALGORITHMS[0], &budget);
        assert!(adapter.verify_signature(&[], &[0; 1000], &[]).is_err());
        // A later callback may consume remaining allowance or fail differently.
        budget.hash_bytes.charge(100).unwrap();
        assert!(budget.hash_bytes.charge(2000).is_err());
        let error = budget.hash_bytes.check().unwrap_err();
        let error = error.downcast_ref::<VerificationError>().unwrap();
        let json = serde_json::to_value(error).unwrap();
        assert_eq!(json["code"], "resource_limit_exceeded");
        assert_eq!(json["stage"], "cms");
        assert_eq!(
            json["details"],
            serde_json::json!({
                "resource": "hash_bytes", "limit": 1500, "used": 1000, "requested": 1000,
            })
        );
    }

    #[test]
    fn counters_reject_overflow_and_preserve_consumed_units() {
        let counter = Counter::new("test", 2);
        counter.charge(2).unwrap();
        let error = counter.charge(usize::MAX).unwrap_err();
        let error = error.downcast_ref::<VerificationError>().unwrap();
        assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(error.details["used"], 2);
        assert_eq!(error.details["requested"], usize::MAX);
        assert_eq!(counter.used.load(Ordering::Relaxed), 2);
    }

    fn fails(bytes: &[u8], format: Format, budget: &Budget, resource: &str) {
        let error = verify_inner_budget(
            bytes,
            &VerifyOptions::integrity_only(1800000000),
            format,
            budget,
        )
        .unwrap_err();
        let error = VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms);
        assert_eq!(error.code, ErrorCode::ResourceLimitExceeded, "{error:?}");
        assert_eq!(error.details["resource"], resource);
    }

    #[test]
    fn each_allowance_is_checked_before_work() {
        let pe = include_bytes!("../../../tests/fixtures/good-pe64.exe");
        for resource in [
            "decoded_bytes",
            "certificates",
            "cms_bytes",
            "hash_bytes",
            "reports",
            "report_certificates",
            "crypto_operations",
        ] {
            let mut budget = Budget::default();
            let counter = Counter::new(resource, 0);
            match resource {
                "decoded_bytes" => budget.decoded_bytes = counter,
                "certificates" => budget.certificates = counter,
                "cms_bytes" => budget.cms_bytes = counter,
                "hash_bytes" => budget.hash_bytes = counter,
                "reports" => budget.reports = counter,
                "report_certificates" => budget.report_certificates = counter,
                _ => budget.crypto = counter,
            }
            fails(pe, Format::Pe, &budget, resource);
        }
    }

    /// LIMIT-003: a signature charges a report and, of report certificates,
    /// each its SignedData carries and one more, its signer's. A content
    /// digest that differs is charged so under `any` alone, which may set it
    /// aside; under `all` it ends the run, and no counter changes its error.
    #[test]
    fn a_signature_is_charged_its_certificates_and_one_and_a_fatal_one_nothing() {
        use crate::{SignaturePolicy, VerifyOptions, format::Format};
        let options = |signatures| VerifyOptions {
            signatures,
            ..VerifyOptions::integrity_only(1_800_000_000)
        };
        let run = |file: &[u8], policy| {
            let budget = Budget::default();
            let result = verify_inner_budget(file, &options(policy), Format::Pe, &budget);
            let charged = (budget.reports.used(), budget.report_certificates.used());
            (result.is_ok(), charged)
        };
        let good = include_bytes!("../../../tests/fixtures/good-pe64.exe");
        let signature = crate::parse::pe::Pe::parse(good).unwrap();
        let signature = signature.certificate().unwrap();
        let carried = crate::cms::SignedData::parse(signature)
            .unwrap()
            .certs
            .len();
        assert_ne!(carried, 0);
        let whole = (1, carried + 1);
        assert_eq!(run(good, SignaturePolicy::All), (true, whole));
        let mut changed = good.to_vec();
        // The DOS stub: hashed, and read by no parser.
        changed[0x4e] ^= 1;
        assert_eq!(run(&changed, SignaturePolicy::Any), (false, whole));
        assert_eq!(run(&changed, SignaturePolicy::All), (false, (0, 0)));
    }

    /// LIMIT-003: every signer verified is charged a report, so `reports`
    /// bounds signers and no counter of its own does (LIMIT-T021): a
    /// primary, a nested signer, an RFC 3161 token's signer, a PKCS#9
    /// countersigner and an RDP signer each take one, as each file verifies
    /// with exactly as many reports as it has signers and fails `reports`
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
            let budget = Budget {
                reports: Counter::new("reports", signers - 1),
                ..Budget::default()
            };
            fails(bytes, format, &budget, "reports");
        }
    }

    #[test]
    fn nested_and_timestamp_objects_share_allowances() {
        let nested = include_bytes!("../../../tests/fixtures/good-nested.exe");
        let budget = Budget {
            cms_objects: Counter::new("cms_objects", 1),
            ..Budget::default()
        };
        fails(nested, Format::Pe, &budget, "cms_objects");
        for bytes in [
            include_bytes!("../../../tests/fixtures/good-rfc3161.exe").as_slice(),
            include_bytes!("../../../tests/fixtures/good-countersignature.exe").as_slice(),
        ] {
            let budget = Budget {
                crypto: Counter::new("crypto_operations", 1),
                ..Budget::default()
            };
            fails(bytes, Format::Pe, &budget, "crypto_operations");
            assert_eq!(budget.crypto.used.load(Ordering::Relaxed), 1);
        }
        let budget = Budget {
            cms_objects: Counter::new("cms_objects", 1),
            ..Budget::default()
        };
        fails(
            include_bytes!("../../../tests/fixtures/good-rdp-rfc3161.rdp"),
            Format::Rdp,
            &budget,
            "cms_objects",
        );
    }

    #[test]
    fn depth_is_checked_before_decoding_malformed_child() {
        let budget = Budget::default();
        budget.depth(8).unwrap();
        let error = budget.depth(9).unwrap_err();
        assert!(error.to_string().contains("too many nested signatures"));
        assert_eq!(budget.cms_objects.used.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn path_searches_are_shared() {
        let mut store = crate::TrustStore::default();
        store
            .add_roots(include_bytes!("../../../tests/fixtures/root.der"))
            .unwrap();
        let budget = Budget {
            path_searches: Counter::new("path_searches", 1),
            ..Budget::default()
        };
        let options = VerifyOptions::trusted_with_revocation(
            &store,
            1800000000,
            crate::verify::RevocationPolicy::Disabled,
        );
        let bytes = include_bytes!("../../../tests/fixtures/good-pe64.exe");
        verify_inner_budget(bytes, &options, Format::Pe, &budget).unwrap();
        let error = verify_inner_budget(bytes, &options, Format::Pe, &budget).unwrap_err();
        let error = error.downcast_ref::<VerificationError>().unwrap();
        assert_eq!(error.details["resource"], "path_searches");
    }

    /// LIMIT-T015: the path builder charges `path_work` for the issuers it
    /// tries as it tries them, and a refusal ends the verification with the
    /// counter's typed error, though the search itself would have found a
    /// path.
    #[test]
    fn path_work_refusal_keeps_typed_error() {
        let mut store = crate::TrustStore::default();
        store
            .add_roots(include_bytes!("../../../tests/fixtures/root.der"))
            .unwrap();
        let options = VerifyOptions::trusted_with_revocation(
            &store,
            1800000000,
            crate::verify::RevocationPolicy::Disabled,
        );
        let bytes = include_bytes!("../../../tests/fixtures/good-intermediate.exe");
        let budget = Budget::default();
        verify_inner_budget(bytes, &options, Format::Pe, &budget).unwrap();
        let tried = budget.path_work.used();
        assert_eq!(budget.path_searches.used(), 1);
        assert!(tried > 0, "the fixture's path has an intermediate");
        assert!(tried < 100, "an unreserved search charges what it did");
        // Enough for every issuer the path tries: no refusal.
        let enough = Budget {
            path_work: Counter::new("path_work", tried),
            ..Budget::default()
        };
        verify_inner_budget(bytes, &options, Format::Pe, &enough).unwrap();
        // One short: the search stops, and the verification reports why.
        let short = Budget {
            path_work: Counter::new("path_work", tried - 1),
            ..Budget::default()
        };
        let error = verify_inner_budget(bytes, &options, Format::Pe, &short).unwrap_err();
        let error = error.downcast_ref::<VerificationError>().unwrap();
        assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(error.details["resource"], "path_work");
        assert_eq!(error.details["limit"], tried - 1);
        assert_eq!(error.details["used"], tried - 1);
        assert_eq!(error.details["requested"], 1);
    }

    #[test]
    fn chain_crypto_exhaustion_keeps_typed_error() {
        let mut store = crate::TrustStore::default();
        store
            .add_roots(include_bytes!("../../../tests/fixtures/root.der"))
            .unwrap();
        let options = VerifyOptions::trusted_with_revocation(
            &store,
            1800000000,
            crate::verify::RevocationPolicy::Disabled,
        );
        let budget = Budget {
            crypto: Counter::new("crypto_operations", 1),
            ..Budget::default()
        };
        let error = verify_inner_budget(
            include_bytes!("../../../tests/fixtures/good-pe64.exe"),
            &options,
            Format::Pe,
            &budget,
        )
        .unwrap_err();
        let error = VerificationError::from_internal(
            error,
            ErrorCode::InternalError,
            Stage::CertificateChain,
        );
        assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(error.details["resource"], "crypto_operations");
        assert_eq!(error.details["used"], 1);
        assert!(budget.crypto.check().is_err());
    }

    #[cfg(feature = "appx")]
    #[test]
    fn bundle_children_do_not_get_fresh_budgets() {
        let budget = Budget {
            containers: Counter::new("containers", 1),
            ..Budget::default()
        };
        fails(
            include_bytes!("../../../tests/fixtures/good.msixbundle"),
            Format::Appx,
            &budget,
            "containers",
        );
        let budget = Budget {
            reports: Counter::new("reports", 1),
            ..Budget::default()
        };
        fails(
            include_bytes!("../../../tests/fixtures/good.msixbundle"),
            Format::Appx,
            &budget,
            "reports",
        );
    }
}
