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
    pub(crate) certificate_entries: Counter,
    pub(crate) cms_bytes: Counter,
    pub(crate) certificates: Counter,
    pub(crate) signers: Counter,
    pub(crate) reports: Counter,
    pub(crate) report_certificates: Counter,
    pub(crate) decoded_bytes: Counter,
    pub(crate) hash_bytes: Counter,
    pub(crate) containers: Counter,
    pub(crate) path_work: Counter,
    pub(crate) crypto: Counter,
}
impl Default for Budget<'_> {
    fn default() -> Self {
        Self {
            log: crate::log::Sink::default(),
            certificate_entries: Counter::new("certificate_entries", 64),
            cms_objects: Counter::new("cms_objects", 64),
            cms_bytes: Counter::new("cms_bytes", 64 * 1024 * 1024),
            certificates: Counter::new("certificates", 256),
            signers: Counter::new("signers", 128),
            reports: Counter::new("reports", 64),
            report_certificates: Counter::new("report_certificates", 4096),
            decoded_bytes: Counter::new("decoded_bytes", 512 * 1024 * 1024),
            hash_bytes: Counter::new("hash_bytes", 1024 * 1024 * 1024),
            containers: Counter::new("containers", 64),
            path_work: Counter::new("path_work", 64 * crate::trust::SEARCH_WORK),
            crypto: Counter::new("crypto_operations", 1024),
        }
    }
}
impl<'a> Budget<'a> {
    /// Every counter, for the path differential's checks of the whole
    /// budget. Destructured, so a counter added later is not missed.
    #[cfg(feature = "path-differential")]
    fn counters(&self) -> [&Counter; 12] {
        let Self {
            log: _,
            cms_objects,
            certificate_entries,
            cms_bytes,
            certificates,
            signers,
            reports,
            report_certificates,
            decoded_bytes,
            hash_bytes,
            containers,
            path_work,
            crypto,
        } = self;
        [
            cms_objects,
            certificate_entries,
            cms_bytes,
            certificates,
            signers,
            reports,
            report_certificates,
            decoded_bytes,
            hash_bytes,
            containers,
            path_work,
            crypto,
        ]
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
            certificate_entries: unlimited("certificate_entries"),
            cms_bytes: unlimited("cms_bytes"),
            certificates: unlimited("certificates"),
            signers: unlimited("signers"),
            reports: unlimited("reports"),
            report_certificates: unlimited("report_certificates"),
            decoded_bytes: unlimited("decoded_bytes"),
            hash_bytes: unlimited("hash_bytes"),
            containers: unlimited("containers"),
            path_work: unlimited("path_work"),
            crypto: unlimited("crypto_operations"),
        }
    }
    pub(crate) fn with_logger(logger: Option<&'a dyn crate::log::Logger>) -> Self {
        Self {
            log: crate::log::Sink(logger),
            ..Self::default()
        }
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
    pub(crate) fn signer(&self) -> Result<()> {
        self.signers.charge(1)
    }
    pub(crate) fn report(&self, certificates: usize) -> Result<()> {
        self.reports.charge(1)?;
        self.report_certificates.charge(certificates)
    }
    pub(crate) fn certificate_bytes(&self, certificates: &[x509_cert::Certificate]) -> Result<()> {
        use ::der::Encode;
        for cert in certificates {
            let length = usize::try_from(cert.encoded_len().map_err(crate::compat_error)?)
                .map_err(crate::compat_error)?;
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

    #[test]
    fn callback_preserves_first_failed_charge_details() {
        use rustls_pki_types::SignatureVerificationAlgorithm;
        let budget = Budget {
            hash_bytes: Counter::new("hash_bytes", 1500),
            ..Budget::default()
        };
        budget.hash_bytes.charge(1000).unwrap();
        let adapter = crate::crypto::BudgetedAlgorithm {
            algorithm: crate::crypto::ALGORITHMS[0],
            budget: &budget,
        };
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
            "signers",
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
                "signers" => budget.signers = counter,
                "reports" => budget.reports = counter,
                "report_certificates" => budget.report_certificates = counter,
                _ => budget.crypto = counter,
            }
            fails(pe, Format::Pe, &budget, resource);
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
    fn path_search_reservation_is_shared() {
        let mut store = crate::TrustStore::default();
        store
            .add_roots(include_bytes!("../../../tests/fixtures/root.der"))
            .unwrap();
        let budget = Budget {
            path_work: Counter::new("path_work", crate::trust::SEARCH_WORK),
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
        assert_eq!(error.details["resource"], "path_work");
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

    #[test]
    fn bounded_table_collection_stops_before_allocating_more_entries() {
        let bytes = include_bytes!("../../../tests/fixtures/limit-entries-65.exe");
        let pe = crate::parse::Pe::parse(bytes).unwrap();
        let budget = Budget::default();
        assert!(
            pe.certificates_bounded(|| budget.certificate_entries.charge(1))
                .is_err()
        );
        assert_eq!(budget.certificate_entries.used.load(Ordering::Relaxed), 64);
        // Ordinary parsing retains its separate structural contract.
        assert_eq!(pe.signatures().unwrap().len(), 65);
    }
}
