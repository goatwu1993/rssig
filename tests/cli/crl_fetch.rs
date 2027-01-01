use super::support::*;
#[test]
fn crl_fetch_rejects_private_destinations_and_checks_integrity_first() {
    // A denied private destination is no evidence: the status is unknown and
    // the denial is recorded. A bad image fails before any discovery.
    for (file, code, denied) in [
        ("bad-crl-private-url.exe", "revocation_unknown", true),
        (
            "bad-crl-discovery-image.exe",
            "image_digest_mismatch",
            false,
        ),
    ] {
        let out = run_fixture(
            file,
            &[
                "verify",
                "--no-system-roots",
                "--roots",
                "fixtures/root.der",
                "--time",
                "1800000000",
                "--fetch-crls",
            ],
        );
        assert_eq!(out.exit_code, 1);
        let error = &out.json["results"][0]["error"];
        assert_eq!(error["code"], code);
        let failures = &error["details"]["crl_retrieval"]["failures"];
        if denied {
            assert_eq!(failures[0]["code"], "crl_fetch_denied");
            assert_eq!(failures[0]["causes"], serde_json::json!([]));
        } else {
            assert!(failures.is_null());
        }
    }
}

#[test]
fn crl_fetch_builtin_source_says_a_refused_name_is_not_public() {
    // CRL-037 (CRL-T055): each private-use name is refused by the built-in
    // source with no cause and its URL, and nothing is retrieved. The cases
    // pin only the code, source error and URL; this implementation also
    // says, in the one message every refused host shares, that the host is
    // not public.
    let out = run_fixture(
        "bad-crl-dp-private-use-names.exe",
        &[
            "verify",
            "--no-system-roots",
            "--roots",
            "fixtures/root.der",
            "--time",
            "1800000000",
            "--fetch-crls",
        ],
    );
    assert_eq!(out.exit_code, 1);
    let error = &out.json["results"][0]["error"];
    assert_eq!(error["code"], "revocation_unknown");
    let retrieval = &error["details"]["crl_retrieval"];
    assert_eq!(retrieval["artifacts"], serde_json::json!([]));
    let failures = retrieval["failures"].as_array().unwrap();
    let labels = [
        "intranet",
        "internal",
        "private",
        "corp",
        "home",
        "lan",
        "localdomain",
    ];
    assert_eq!(failures.len(), labels.len());
    for (failure, label) in failures.iter().zip(labels) {
        assert_eq!(failure["url"], format!("http://crl.{label}/test.crl"));
        assert_eq!(failure["code"], "crl_fetch_denied");
        assert_eq!(failure["source_error"], "denied");
        assert_eq!(failure["causes"], serde_json::json!([]));
        assert!(
            failure["message"]
                .as_str()
                .unwrap()
                .contains("host is not public"),
            "{failure}"
        );
    }
}

#[test]
fn crl_fetch_injected_bytes_are_authenticated_and_reported() {
    struct Source {
        bytes: Vec<u8>,
        calls: usize,
    }
    impl rssig_engine::retrieval::CrlSource for Source {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(rssig_engine::retrieval::fetch_each(
                request,
                |url, _max_bytes| {
                    assert_eq!(url, "http://crl.example.invalid/test.crl");
                    self.calls += 1;
                    Ok(rssig_engine::retrieval::SourcedCrl::new(self.bytes.clone()))
                },
            ))
        }
    }
    for (crl, expected) in [
        ("good.crl", None),
        ("revoked.crl", Some("certificate_revoked")),
        ("forged.crl", Some("invalid_crl_signature")),
        ("expired.crl", Some("crl_expired")),
    ] {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let input = base.join("good-crl-discovery.exe");
        let root = base.join("root.der");
        let mut source = Source {
            bytes: std::fs::read(base.join(crl)).unwrap(),
            calls: 0,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = rssig::cli::run_with_crl_source(
            [
                "rssig",
                "verify",
                "--no-system-roots",
                "--roots",
                root.to_str().unwrap(),
                "--time",
                "1800000000",
                "--fetch-crls",
                input.to_str().unwrap(),
            ],
            &mut out,
            &mut err,
            &mut source,
        )
        .unwrap();
        assert!(err.is_empty());
        assert_eq!(source.calls, 1);
        let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        if let Some(expected) = expected {
            assert_eq!(code, 1);
            assert_eq!(json["results"][0]["error"]["code"], expected);
        } else {
            assert_eq!(code, 0);
            assert_eq!(json["results"][0]["signatures"][0]["verified"], true);
            assert_eq!(json["results"][0]["policy"]["revocation"], "crl");
            assert_eq!(
                json["results"][0]["crl_retrieval"]["artifacts"][0]["url"],
                "http://crl.example.invalid/test.crl"
            );
        }
    }
}

/// CRL-061 (CRL-T127, owner "4 A"): a body the loader refuses (an extension
/// OID padded with 0x80), returned beside the issuer's good partition CRL,
/// leaves the signer's status unknown when it names the issuer, and is
/// another issuer's, leaving the status good, when it names the issuer with a
/// no-break space (U+00A0), which CRL-041's comparison keeps apart.
#[test]
fn crl_061_a_refused_body_naming_the_issuer_beyond_ascii_is_another_issuers() {
    struct Source(Vec<Vec<u8>>);
    impl rssig_engine::retrieval::CrlSource for Source {
        fn crls(
            &mut self,
            _request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(self.0.iter().fold(
                rssig_engine::retrieval::CrlResponse::new(),
                |response, bytes| {
                    response.with_crl(rssig_engine::retrieval::SourcedCrl::new(bytes.clone()))
                },
            ))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    for (refused, good) in [
        ("crl-issuer-extension-oid-padded-revoked.crl", false),
        ("crl-issuer-extension-oid-padded-nbsp-issuer.crl", true),
        // PATH-051: one with a VisibleString in its issuer counts whichever
        // issuer it names.
        ("crl-issuer-visible-string-revoked.crl", false),
        ("crl-root-issuer-visible.crl", false),
    ] {
        let mut source = Source(vec![
            std::fs::read(base.join(refused)).unwrap(),
            std::fs::read(base.join("crl-issuer-idp-match.crl")).unwrap(),
        ]);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = rssig::cli::run_with_crl_source(
            [
                "rssig".to_owned(),
                "verify".to_owned(),
                "--no-system-roots".to_owned(),
                "--roots".to_owned(),
                path("path-root.der"),
                "--time".to_owned(),
                "1800000000".to_owned(),
                "--fetch-crls".to_owned(),
                "--crl".to_owned(),
                path("path-root.crl"),
                "--crl".to_owned(),
                path("crl-issuer-idp-other.crl"),
                path("crl-leaf-crl-dp.exe"),
            ],
            &mut out,
            &mut err,
            &mut source,
        )
        .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
        if good {
            assert_eq!(code, 0, "{refused}: {report}");
        } else {
            assert_eq!(code, 1, "{refused}: {report}");
            assert_eq!(
                report["results"][0]["error"]["code"], "revocation_unknown",
                "{refused}"
            );
        }
    }
}

/// CRL-018, CRL-041 (CRL-T127, owner "5 A"): a supplied CRL whose signature
/// fails and whose authorityKeyIdentifier names the root's certificate by an
/// issuer spelled with a no-break space claims no issuer, so it is set aside,
/// not forged: the source is asked and its good CRL decides, where a forged
/// supplied CRL would stop retrieval (`invalid_crl_signature`).
#[test]
fn crl_fetch_a_crl_claiming_no_issuer_by_another_spelling_does_not_stop_retrieval() {
    struct Source {
        calls: usize,
    }
    impl rssig_engine::retrieval::CrlSource for Source {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
            Ok(rssig_engine::retrieval::fetch_each(
                request,
                |url, _max_bytes| {
                    assert_eq!(url, "http://crl.example.invalid/test.crl");
                    self.calls += 1;
                    Ok(rssig_engine::retrieval::SourcedCrl::new(
                        std::fs::read(base.join("good.crl")).unwrap(),
                    ))
                },
            ))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let run = |supplied: &str| {
        let mut source = Source { calls: 0 };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = rssig::cli::run_with_crl_source(
            [
                "rssig",
                "verify",
                "--no-system-roots",
                "--roots",
                base.join("root.der").to_str().unwrap(),
                "--time",
                "1800000000",
                "--crl",
                base.join(supplied).to_str().unwrap(),
                "--fetch-crls",
                base.join("good-crl-discovery.exe").to_str().unwrap(),
            ],
            &mut out,
            &mut err,
            &mut source,
        )
        .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        (code, json, source.calls)
    };
    let (code, json, calls) = run("crl-root-forged-issuer-case-naming-nbsp-root-cert.crl");
    assert_eq!(code, 0, "{json}");
    assert_eq!(calls, 1);
    assert_eq!(
        json["results"][0]["crl_retrieval"]["artifacts"][0]["url"],
        "http://crl.example.invalid/test.crl"
    );
    // The same CRL naming the root's own key claims it: forged, nothing asked.
    let (code, json, calls) = run("crl-root-forged-issuer-case-naming-root-key.crl");
    assert_eq!(code, 1, "{json}");
    assert_eq!(calls, 0);
    assert_eq!(json["results"][0]["error"]["code"], "invalid_crl_signature");
}

#[test]
fn crl_fetch_undecodable_response_reports_each_cause_once() {
    struct Source;
    impl rssig_engine::retrieval::CrlSource for Source {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            // A certificate is valid DER but not a CertificateList.
            Ok(rssig_engine::retrieval::fetch_each(
                request,
                |_url, _max_bytes| {
                    Ok(rssig_engine::retrieval::SourcedCrl::new(
                        include_bytes!("../fixtures/root.der").to_vec(),
                    ))
                },
            ))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let input = base.join("good-crl-discovery.exe");
    let root = base.join("root.der");
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = rssig::cli::run_with_crl_source(
        [
            "rssig",
            "verify",
            "--no-system-roots",
            "--roots",
            root.to_str().unwrap(),
            "--time",
            "1800000000",
            "--fetch-crls",
            input.to_str().unwrap(),
        ],
        &mut out,
        &mut err,
        &mut Source,
    )
    .unwrap();
    assert!(err.is_empty());
    assert_eq!(code, 1);
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let error = &json["results"][0]["error"];
    // An undecodable body is no evidence: the file fails as revocation_unknown
    // and the decode failure is reported per certificate.
    assert_eq!(error["code"], "revocation_unknown");
    assert_eq!(error["stage"], "revocation");
    let failures = error["details"]["crl_retrieval"]["failures"]
        .as_array()
        .unwrap();
    assert_eq!(failures.len(), 1);
    let failure = &failures[0];
    assert_eq!(failure["code"], "invalid_crl");
    assert_eq!(failure["stage"], "revocation");
    assert_eq!(failure["url"], "http://crl.example.invalid/test.crl");
    let message = failure["message"].as_str().unwrap();
    assert!(
        message
            .starts_with("decoding retrieved CRL: invalid CRL encoding in trust input entry 1: "),
        "{message}"
    );
    assert_eq!(
        message.matches("trust input entry 1").count(),
        1,
        "{message}"
    );
    // A recorded failure is built directly, never converted: its message
    // carries the chain and it has no causes (docs/cli.md, CLI-007).
    assert_eq!(failure["causes"], serde_json::json!([]));
}

#[test]
fn usable_supplied_crls_and_offline_mode_do_not_call_the_provider() {
    struct NoCalls;
    impl rssig_engine::retrieval::CrlSource for NoCalls {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(rssig_engine::retrieval::fetch_each(
                request,
                |_url, _max_bytes| {
                    panic!("supplied CRL or offline mode must not call the provider");
                },
            ))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let root = base.join("root.der");
    let input = base.join("good-crl-discovery.exe");
    for (fetch, crl, expected) in [
        (false, "good.crl", 0),
        (true, "good.crl", 0),
        (false, "expired.crl", 1),
    ] {
        let crl = base.join(crl);
        let mut args = vec![
            "rssig",
            "verify",
            "--no-system-roots",
            "--roots",
            root.to_str().unwrap(),
            "--crl",
            crl.to_str().unwrap(),
            "--time",
            "1800000000",
        ];
        if fetch {
            args.push("--fetch-crls");
        }
        args.push(input.to_str().unwrap());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            rssig::cli::run_with_crl_source(args, &mut out, &mut err, &mut NoCalls).unwrap(),
            expected
        );
        assert!(err.is_empty());
        let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
        let result = &report["results"][0];
        if expected == 0 {
            assert_eq!(result["signatures"][0]["verified"], true);
            assert_eq!(result["policy"]["revocation"], "crl");
            if fetch {
                assert_eq!(result["crl_retrieval"]["artifacts"], serde_json::json!([]));
            } else {
                assert!(result.get("crl_retrieval").is_none());
            }
        } else {
            assert_eq!(result["error"]["code"], "crl_expired");
            assert_eq!(result["error"]["stage"], "revocation");
        }
    }
}

#[test]
fn a_fetched_bundle_past_the_retained_crl_limit_is_not_loaded() {
    struct Source {
        bytes: Vec<u8>,
        calls: usize,
    }
    impl rssig_engine::retrieval::CrlSource for Source {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(rssig_engine::retrieval::fetch_each(
                request,
                |_url, _max_bytes| {
                    self.calls += 1;
                    Ok(rssig_engine::retrieval::SourcedCrl::new(self.bytes.clone()))
                },
            ))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for (count, supplied) in [(64, false), (65, false), (64, true)] {
        let mut source = Source {
            bytes: std::fs::read(base.join(format!("limit-fetch-{count}-crls.pem"))).unwrap(),
            calls: 0,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let root = base.join("root.der");
        let input = base.join("good-crl-discovery.exe");
        let local = base.join("good-intermediate.crl");
        let mut args = vec![
            "rssig",
            "verify",
            "--no-system-roots",
            "--roots",
            root.to_str().unwrap(),
            "--time",
            "1800000000",
            "--fetch-crls",
            // The result lists the CRLs the store held.
            "--include",
            "crls",
            input.to_str().unwrap(),
        ];
        if supplied {
            args.extend(["--crl", local.to_str().unwrap()]);
        }
        let code = rssig::cli::run_with_crl_source(args, &mut out, &mut err, &mut source).unwrap();
        assert!(err.is_empty());
        assert_eq!(source.calls, 1);
        let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        let result = &json["results"][0];
        assert_eq!(
            code,
            u8::from(count + usize::from(supplied) > 64),
            "{count} CRLs must respect the artifact limit"
        );
        if count == 64 && !supplied {
            assert_eq!(result["signatures"][0]["verified"], true);
            assert_eq!(result["policy"]["revocation"], "crl");
            let crls = result["crls"].as_array().unwrap();
            assert_eq!(crls.len(), 64);
            let unique: std::collections::HashSet<_> =
                crls.iter().map(|c| c["sha256"].as_str().unwrap()).collect();
            assert_eq!(unique.len(), 64);
        } else {
            // LIMIT-T004: a response that would take the retained CRLs past
            // the cap is not loaded and is recorded; the verifier's result
            // with the evidence it has stands, instead of ending the run.
            assert_eq!(result["ok"], false);
            // The one signature is listed beside the error, as failed.
            let listed = result["signatures"].as_array().unwrap();
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0]["verified"], false);
            assert_eq!(listed[0]["error"]["code"], "revocation_unknown");
            assert_eq!(result["error"]["code"], "revocation_unknown");
            assert_eq!(result["error"]["stage"], "revocation");
            let retrieval = &result["error"]["details"]["crl_retrieval"];
            assert_eq!(retrieval["artifacts"].as_array().unwrap().len(), 1);
            let failures = retrieval["failures"].as_array().unwrap();
            assert_eq!(failures.len(), 1, "{failures:?}");
            assert_eq!(failures[0]["code"], "resource_limit_exceeded");
            // A limit failure is built directly, so it has no causes, and
            // its reworded message is its detail too (CRL-T060).
            assert_eq!(failures[0]["causes"], serde_json::json!([]));
            assert_eq!(
                failures[0]["message"],
                "not loaded: the body would take the retained CRLs past their cap"
            );
            assert_eq!(failures[0]["detail"], failures[0]["message"]);
            assert_eq!(failures[0]["url"], "http://crl.example.invalid/test.crl");
            let details = &failures[0]["details"];
            assert_eq!(details["resource"], "retrieval_crl_artifacts");
            assert_eq!(details["limit"], 64);
            assert_eq!(details["used"], usize::from(supplied));
            assert_eq!(details["requested"], count);
        }
    }
}

/// LIMIT-T004: with 64 CRLs supplied the store retains as many as it may, so a
/// certificate without a CRL is not asked about and each of its points is
/// recorded as not tried (`retrieval_crl_artifacts`); the result is the
/// verifier's.
#[test]
fn a_store_holding_64_crls_asks_the_source_nothing() {
    struct Never;
    impl rssig_engine::retrieval::CrlSource for Never {
        fn crls(
            &mut self,
            _: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            panic!("no source is asked with 64 CRLs retained")
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let root = base.join("path-root.der");
    let crls = base.join("limit-fetch-64-crls.pem");
    let input = base.join("crl-chain-crl-dp.exe");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = rssig::cli::run_with_crl_source(
        [
            "rssig",
            "verify",
            "--no-system-roots",
            "--roots",
            root.to_str().unwrap(),
            "--crl",
            crls.to_str().unwrap(),
            "--time",
            "1800000000",
            "--fetch-crls",
            input.to_str().unwrap(),
        ],
        &mut out,
        &mut err,
        &mut Never,
    )
    .unwrap();
    assert!(err.is_empty());
    assert_eq!(code, 1);
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let error = &json["results"][0]["error"];
    assert_eq!(error["code"], "revocation_unknown");
    let retrieval = &error["details"]["crl_retrieval"];
    assert_eq!(retrieval["artifacts"].as_array().unwrap().len(), 0);
    let failures = retrieval["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 2, "{failures:?}");
    for failure in failures {
        assert_eq!(failure["code"], "resource_limit_exceeded");
        assert_eq!(failure["details"]["resource"], "retrieval_crl_artifacts");
        assert_eq!(failure["details"]["used"], 64);
        // The reworded message is the detail too (CRL-T060).
        assert_eq!(
            failure["message"],
            "not tried: the CRLs this verification retains are at or over their cap"
        );
        assert_eq!(failure["detail"], failure["message"]);
    }
}

/// CRL-T001: a supplied CRL suppresses retrieval only when it would be
/// authoritative for the certificate, not merely because it has the issuer's
/// name. Each row is (input, supplied CRLs, fetched response, requested URLs,
/// expected error code).
#[test]
fn crl_fetch_coverage_uses_the_verification_authority_rule() {
    struct Source {
        response: Option<Vec<u8>>,
        requests: Vec<String>,
    }
    impl rssig_engine::retrieval::CrlSource for Source {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(rssig_engine::retrieval::fetch_each(
                request,
                |url, _max_bytes| {
                    self.requests.push(url.into());
                    Ok(rssig_engine::retrieval::SourcedCrl::new(
                        self.response.clone().expect("unexpected provider call"),
                    ))
                },
            ))
        }
    }
    const LEAF: &str = "crl-leaf-crl-dp.exe";
    const CA: &str = "crl-ca-crl-dp.exe";
    const NO_POINT: &str = "good-path-basic.exe";
    const LEAF_POINT: &str = "http://crl.invalid/sec10-a.crl";
    const CA_POINT: &str = "http://crl.invalid/sec10-issuer.crl";
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let root = base.join("path-root.der");
    type Row = (
        &'static str,
        [&'static str; 2],
        Option<&'static str>,
        &'static [&'static str],
        Option<&'static str>,
    );
    #[rustfmt::skip]
    let rows: [Row; 15] = [
        // Another partition's CRL has the issuer's name but is not authoritative.
        (LEAF, ["path-root.crl", "crl-issuer-idp-other.crl"], Some("crl-issuer-idp-match.crl"), &[LEAF_POINT], None),
        (LEAF, ["path-root.crl", "crl-issuer-idp-other.crl"], Some("crl-issuer-idp-match-revoked.crl"), &[LEAF_POINT], Some("certificate_revoked")),
        // The fetched bytes are held to the same rule: still no authoritative CRL.
        (LEAF, ["path-root.crl", "crl-issuer-idp-other.crl"], Some("crl-issuer-idp-other.crl"), &[LEAF_POINT], Some("revocation_unknown")),
        // Role flags: a CA-only CRL does not cover the signer, nor a user-only CRL an issuer.
        (LEAF, ["path-root.crl", "crl-issuer-idp-match-ca.crl"], Some("crl-issuer-idp-match.crl"), &[LEAF_POINT], None),
        (CA, ["crl-path-root-idp-user.crl", "path-issuer.crl"], Some("crl-path-root-idp-ca.crl"), &[CA_POINT], None),
        // Authoritative supplied CRLs still suppress retrieval.
        (LEAF, ["path-root.crl", "crl-issuer-idp-match.crl"], None, &[], None),
        (LEAF, ["path-root.crl", "crl-issuer-idp-match-user.crl"], None, &[], None),
        (LEAF, ["path-root.crl", "path-issuer.crl"], None, &[], None),
        (CA, ["crl-path-root-idp-ca.crl", "path-issuer.crl"], None, &[], None),
        // So do partitions matched by another name form, or named after the
        // issuer for a signer listing no point (CRL-010, CRL-009, CRL-T126).
        ("crl-leaf-crl-dp-dns.exe", ["path-root.crl", "crl-issuer-idp-dns.crl"], None, &[], None),
        (NO_POINT, ["path-root.crl", "crl-issuer-idp-issuer-name.crl"], None, &[], None),
        // A signer listing no point has nothing to fetch: the partition is reported, not skipped.
        (NO_POINT, ["path-root.crl", "crl-issuer-idp-match.crl"], None, &[], Some("invalid_crl")),
        // A listed point that discovery does not support is not fetched. Verification
        // decides, as without --fetch-crls; the point is listed in the report's failures.
        ("crl-leaf-crl-dp-reasons.exe", ["path-root.crl", "crl-issuer-idp-match.crl"], None, &[], Some("revocation_unknown")),
        ("crl-leaf-crl-dp-crl-issuer.exe", ["path-root.crl", "crl-issuer-idp-match.crl"], None, &[], Some("revocation_unknown")),
        ("crl-leaf-crl-dp-dns.exe", ["path-root.crl", "crl-issuer-idp-other.crl"], None, &[], Some("revocation_unknown")),
    ];
    for (input, supplied, response, requests, error) in rows {
        let label = format!("{input} with {supplied:?}");
        let input = base.join(input);
        let supplied = supplied.map(|crl| base.join(crl));
        let mut source = Source {
            response: response.map(|crl| std::fs::read(base.join(crl)).unwrap()),
            requests: Vec::new(),
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = rssig::cli::run_with_crl_source(
            [
                "rssig",
                "verify",
                "--no-system-roots",
                "--roots",
                root.to_str().unwrap(),
                "--time",
                "1800000000",
                "--fetch-crls",
                "--crl",
                supplied[0].to_str().unwrap(),
                "--crl",
                supplied[1].to_str().unwrap(),
                input.to_str().unwrap(),
            ],
            &mut out,
            &mut err,
            &mut source,
        )
        .unwrap();
        assert!(err.is_empty(), "{label}");
        assert_eq!(source.requests, requests, "{label}");
        let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
        let result = &report["results"][0];
        if let Some(error) = error {
            assert_eq!(code, 1, "{label}");
            assert_eq!(result["error"]["code"], error, "{label}");
            assert_eq!(result["error"]["stage"], "revocation", "{label}");
            let artifacts = result["error"]["details"]["crl_retrieval"]["artifacts"]
                .as_array()
                .unwrap();
            assert_eq!(artifacts.len(), requests.len(), "{label}");
            for (artifact, request) in artifacts.iter().zip(requests) {
                assert_eq!(artifact["url"], *request, "{label}");
            }
        } else {
            assert_eq!(code, 0, "{label}: {result}");
            assert_eq!(result["signatures"][0]["verified"], true, "{label}");
            assert_eq!(result["policy"]["revocation"], "crl", "{label}");
            assert_eq!(
                result["crl_retrieval"]["artifacts"]
                    .as_array()
                    .unwrap()
                    .len(),
                requests.len(),
                "{label}"
            );
        }
    }
}

/// CRL-T001: retrieval follows the verifier's result. Each row is (input, root,
/// supplied CRLs, responses by URL, requested URLs in order, expected error
/// code and `details.reason`). A URL without a response fails the request.
#[test]
fn crl_fetch_follows_the_verification_result() {
    struct Source {
        responses: Vec<(&'static str, Vec<u8>)>,
        requests: Vec<String>,
    }
    impl rssig_engine::retrieval::CrlSource for Source {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(rssig_engine::retrieval::fetch_each(
                request,
                |url, _max_bytes| {
                    self.requests.push(url.into());
                    let (_, bytes) = self
                        .responses
                        .iter()
                        .find(|(known, _)| *known == url)
                        .ok_or_else(|| {
                            rssig_engine::retrieval::CrlSourceError::new(
                                rssig_engine::domain::CrlSourceErrorKind::Failed,
                                "no response for this URL",
                            )
                        })?;
                    Ok(rssig_engine::retrieval::SourcedCrl::new(bytes.clone()))
                },
            ))
        }
    }
    const EXAMPLE_POINT: &str = "http://crl.example.invalid/test.crl";
    const LEAF_POINT: &str = "http://crl.invalid/sec10-a.crl";
    const CA_POINT: &str = "http://crl.invalid/sec10-issuer.crl";
    type Row = (
        &'static str,
        &'static str,
        &'static [&'static str],
        &'static [(&'static str, &'static str)],
        &'static [&'static str],
        Option<(&'static str, &'static str)>,
    );
    #[rustfmt::skip]
    let rows: [Row; 8] = [
        // A CRL with the issuer's name from another key is excluded by verification,
        // so it does not stand in for the listed point.
        ("good-crl-discovery.exe", "root.der", &["crl-root-name-other-aki-expired.crl"], &[(EXAMPLE_POINT, "good.crl")], &[EXAMPLE_POINT], None),
        // A CRL scoped to a point, for a signer that lists none: no URL is requested
        // (the signer lists none); the signer is asked about by certificate, which
        // this source does not answer, so the error stands. A source answering by
        // certificate completes it: crl-021-fetch-no-listed-point-scope-crl-replaced-by-certificate.
        ("good-path-basic.exe", "path-root.der", &["path-root.crl", "crl-issuer-idp-match-ca.crl"], &[], &[], Some(("invalid_crl", "distribution_point_scope"))),
        // A supplied CRL whose scope cannot be used is one a source's CRL can replace
        // (PR #64): the listed point is requested, and without an answer the error stands.
        ("crl-leaf-crl-dp.exe", "path-root.der", &["path-root.crl", "crl-issuer-idp-role-false.crl"], &[(LEAF_POINT, "crl-issuer-idp-match.crl")], &[LEAF_POINT], None),
        ("crl-leaf-crl-dp.exe", "path-root.der", &["path-root.crl", "crl-issuer-idp-role-false.crl"], &[], &[LEAF_POINT], Some(("invalid_crl", "issuing_distribution_point"))),
        // Both selected certificates list a point. The verifier reports only the
        // issuer as lacking a CRL, so only its point is requested.
        ("crl-chain-crl-dp.exe", "path-root.der", &["path-issuer.crl"], &[(CA_POINT, "path-root.crl")], &[CA_POINT], None),
        // A partition that is not authoritative for the signer, and no root CRL: both
        // certificates lack a CRL and are asked about in path order, in one round.
        ("crl-chain-crl-dp.exe", "path-root.der", &["crl-issuer-idp-other.crl"], &[(CA_POINT, "path-root.crl"), (LEAF_POINT, "crl-issuer-idp-match.crl")], &[LEAF_POINT, CA_POINT], None),
        // The signer is covered and its issuer is not (a user-only root partition):
        // only the issuer is asked about; the signer's point is never requested.
        ("crl-chain-crl-dp.exe", "path-root.der", &["path-issuer.crl", "crl-path-root-idp-user.crl"], &[(CA_POINT, "path-root.crl")], &[CA_POINT], None),
        // A reason-partitioned point beside a plain one: the plain URI is still requested,
        // and the partitioned point is listed in the report's failures.
        ("crl-leaf-crl-dp-mixed.exe", "path-root.der", &["path-root.crl", "crl-issuer-idp-other.crl"], &[(LEAF_POINT, "crl-issuer-idp-match.crl")], &[LEAF_POINT], None),
    ];
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    for (input, root, supplied, responses, requests, error) in rows {
        let label = format!("{input} with {supplied:?}");
        let mut args = vec![
            "rssig".to_owned(),
            "verify".to_owned(),
            "--no-system-roots".to_owned(),
            "--roots".to_owned(),
            path(root),
            "--time".to_owned(),
            "1800000000".to_owned(),
            "--fetch-crls".to_owned(),
            // The result lists the CRLs the store held.
            "--include".to_owned(),
            "crls".to_owned(),
        ];
        for crl in supplied {
            args.extend(["--crl".to_owned(), path(crl)]);
        }
        args.push(path(input));
        let mut source = Source {
            responses: responses
                .iter()
                .map(|(url, file)| (*url, std::fs::read(base.join(file)).unwrap()))
                .collect(),
            requests: Vec::new(),
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = rssig::cli::run_with_crl_source(args, &mut out, &mut err, &mut source).unwrap();
        assert!(err.is_empty(), "{label}");
        assert_eq!(source.requests, requests, "{label}");
        let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
        let result = &report["results"][0];
        if let Some((error, reason)) = error {
            assert_eq!(code, 1, "{label}");
            assert_eq!(result["error"]["code"], error, "{label}");
            assert_eq!(result["error"]["stage"], "revocation", "{label}");
            assert_eq!(result["error"]["details"]["reason"], reason, "{label}");
            assert_eq!(
                result["error"]["details"]["crl_retrieval"]["artifacts"],
                serde_json::json!([]),
                "{label}"
            );
        } else {
            assert_eq!(code, 0, "{label}: {result}");
            assert_eq!(result["signatures"][0]["verified"], true, "{label}");
            assert_eq!(result["policy"]["revocation"], "crl", "{label}");
            // Only answered requests become artifacts.
            let answered: Vec<_> = requests
                .iter()
                .filter(|url| responses.iter().any(|(known, _)| known == *url))
                .collect();
            let artifacts = result["crl_retrieval"]["artifacts"].as_array().unwrap();
            assert_eq!(artifacts.len(), answered.len(), "{label}");
            // Each artifact names the path's certificate it was asked for: the
            // issuer's point for the issuer, any other for the signer.
            let chain = &result["signatures"][0]["path"];
            for (artifact, request) in artifacts.iter().zip(&answered) {
                assert_eq!(artifact["url"], **request, "{label}");
                let depth = usize::from(**request == CA_POINT);
                assert_eq!(
                    artifact["certificate_sha256"], chain[depth]["sha256"],
                    "{label}"
                );
            }
            // Every unanswered request, and the mixed signer's partitioned point, is a
            // reported failure.
            let failures = result["crl_retrieval"]["failures"]
                .as_array()
                .map_or(0, Vec::len);
            let partitioned = usize::from(input == "crl-leaf-crl-dp-mixed.exe");
            assert_eq!(
                failures,
                requests.len() - answered.len() + partitioned,
                "{label}"
            );
            // Supplied CRLs stay loaded beside the fetched ones, and the
            // result lists the store in its order: the supplied as given,
            // then the retrieved as they were recorded (CRL-065).
            let listed: Vec<&str> = result["crls"]
                .as_array()
                .unwrap()
                .iter()
                .map(|crl| crl["sha256"].as_str().unwrap())
                .collect();
            let held: Vec<String> = supplied
                .iter()
                .map(|crl| fixture_sha256(crl))
                .chain(
                    artifacts
                        .iter()
                        .map(|artifact| artifact["sha256"].as_str().unwrap().to_owned()),
                )
                .collect();
            assert_eq!(listed, held, "{label}");
        }
    }
}

/// CRL-T001: only the certificate the verifier reports as lacking a CRL is asked
/// about. The signer is covered by a supplied CRL and is never asked; the
/// issuer's point fails, so the status stays unknown with that failure.
#[test]
fn crl_fetch_asks_only_the_certificate_without_a_crl() {
    struct Unreachable(Vec<String>);
    impl rssig_engine::retrieval::CrlSource for Unreachable {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(rssig_engine::retrieval::fetch_each(
                request,
                |url, _max_bytes| {
                    self.0.push(url.into());
                    Err(rssig_engine::retrieval::CrlSourceError::new(
                        rssig_engine::domain::CrlSourceErrorKind::Failed,
                        "unreachable",
                    ))
                },
            ))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let args = [
        "rssig".to_owned(),
        "verify".to_owned(),
        "--no-system-roots".to_owned(),
        "--roots".to_owned(),
        path("path-root.der"),
        "--time".to_owned(),
        "1800000000".to_owned(),
        "--crl".to_owned(),
        path("path-issuer.crl"),
        "--fetch-crls".to_owned(),
        path("crl-chain-crl-dp.exe"),
    ];
    let mut source = Unreachable(Vec::new());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = rssig::cli::run_with_crl_source(args, &mut out, &mut err, &mut source).unwrap();
    assert!(err.is_empty());
    assert_eq!(code, 1);
    assert_eq!(source.0, ["http://crl.invalid/sec10-issuer.crl"]);
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let error = &report["results"][0]["error"];
    assert_eq!(error["code"], "revocation_unknown");
    let failures = error["details"]["crl_retrieval"]["failures"]
        .as_array()
        .unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0]["url"], "http://crl.invalid/sec10-issuer.crl");
    assert_eq!(failures[0]["code"], "crl_fetch_failed");
    // The failure names the certificate it was for: the issuer, the one
    // certificate the verifier reported without a CRL.
    let issuer = "8dc7731929354e18379fa5f78b071548885ed9f2bb12aded834dddfb44815fbb";
    assert_eq!(failures[0]["certificate_sha256"], issuer);
    assert_eq!(
        error["details"]["certificates_without_crl"][0]["sha256"],
        issuer
    );
}

/// PATH-031 (CRL-T109): a certificate that does not re-encode to itself is
/// asked about by the bytes the file holds, and its retrieval failure and the
/// result name it by their fingerprint, the one the path has.
#[test]
fn crl_fetch_names_and_asks_about_a_certificate_by_the_bytes_it_was_given_in() {
    struct Recorder(Vec<Vec<u8>>);
    impl rssig_engine::retrieval::CrlSource for Recorder {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            self.0.push(request.certificate.to_vec());
            Err(rssig_engine::retrieval::CrlSourceError::new(
                rssig_engine::domain::CrlSourceErrorKind::Failed,
                "unreachable",
            ))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let args = [
        "rssig".to_owned(),
        "verify".to_owned(),
        "--no-system-roots".to_owned(),
        "--roots".to_owned(),
        path("root-explicit-false.der"),
        "--time".to_owned(),
        "1800000000".to_owned(),
        "--crl".to_owned(),
        path("good.crl"),
        "--fetch-crls".to_owned(),
        path("good-intermediate-explicit-false.exe"),
    ];
    let mut source = Recorder(Vec::new());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = rssig::cli::run_with_crl_source(args, &mut out, &mut err, &mut source).unwrap();
    assert!(err.is_empty());
    assert_eq!(code, 1);
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let error = &report["results"][0]["error"];
    assert_eq!(error["code"], "revocation_unknown");
    // The premise: the leaf's fingerprint a path would carry is the file's,
    // and the certificate does not re-encode to it.
    let leaf = "46e884b8aedb11c0cbf04bbdc03479c6d99ec5fcc2a0be101dbb4cbd2f6b13a3";
    // The leaf's re-encoding, computed from the bytes the source was asked
    // about so that it cannot go stale with the fixture.
    let canonical = {
        use x509_cert::der::{Decode, Encode};
        let reencoded = x509_cert::Certificate::from_der(&source.0[0])
            .unwrap()
            .to_der()
            .unwrap();
        sha256_hex(&reencoded)
    };
    assert_eq!(source.0.len(), 1);
    assert_eq!(sha256_hex(&source.0[0]), leaf);
    assert_ne!(sha256_hex(&source.0[0]), canonical);
    let failures = error["details"]["crl_retrieval"]["failures"]
        .as_array()
        .unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0]["certificate_sha256"], leaf);
    assert_eq!(
        error["details"]["certificates_without_crl"][0]["sha256"],
        leaf
    );
}

/// CRL-T001: a response that is not a CRL, and a failed request, are no evidence;
/// another listed point of the same certificate still supplies its CRL.
#[test]
fn crl_fetch_bad_response_is_no_evidence_beside_another_point() {
    struct Source(Vec<String>);
    impl rssig_engine::retrieval::CrlSource for Source {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(rssig_engine::retrieval::fetch_each(
                request,
                |url, _max_bytes| {
                    self.0.push(url.into());
                    let file = match url {
                        "http://crl.invalid/sec10-c.crl" => "path-root.der", // a certificate
                        "http://crl.invalid/sec10-e.crl" => "crl-issuer-idp-second-point.crl",
                        _ => {
                            return Err(rssig_engine::retrieval::CrlSourceError::new(
                                rssig_engine::domain::CrlSourceErrorKind::Failed,
                                "unreachable",
                            ));
                        }
                    };
                    let base =
                        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
                    Ok(rssig_engine::retrieval::SourcedCrl::new(
                        std::fs::read(base.join(file)).unwrap(),
                    ))
                },
            ))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let args = [
        "rssig".to_owned(),
        "verify".to_owned(),
        "--no-system-roots".to_owned(),
        "--roots".to_owned(),
        path("path-root.der"),
        "--time".to_owned(),
        "1800000000".to_owned(),
        "--crl".to_owned(),
        path("path-root.crl"),
        "--fetch-crls".to_owned(),
        path("crl-leaf-crl-dp-multi.exe"),
    ];
    let mut source = Source(Vec::new());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = rssig::cli::run_with_crl_source(args, &mut out, &mut err, &mut source).unwrap();
    assert!(err.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let result = &report["results"][0];
    assert_eq!(code, 0, "{result}");
    assert_eq!(
        source.0,
        [
            "http://crl.invalid/sec10-c.crl",
            "http://crl.invalid/sec10-d.crl",
            "http://crl.invalid/sec10-e.crl"
        ]
    );
    let failures = result["crl_retrieval"]["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 2);
    assert_eq!(failures[0]["url"], "http://crl.invalid/sec10-d.crl");
    assert_eq!(failures[0]["source_error"], "failed");
    let bad = &failures[1];
    assert_eq!(bad["url"], "http://crl.invalid/sec10-c.crl");
    assert_eq!(bad["code"], "invalid_crl");
    assert_eq!(bad["stage"], "revocation");
    assert_eq!(bad["title"], "Invalid CRL");
    assert!(
        bad["type"]
            .as_str()
            .unwrap()
            .ends_with("problems.md#invalid_crl")
    );
    assert_eq!(result["signatures"][0]["verified"], true);
    assert_eq!(result["policy"]["revocation"], "crl");
}

/// CRL-T001: one candidate path is revoked by a supplied CRL and the other only
/// lacks its root's CRL. Retrieval asks about exactly that path's issuer, by
/// certificate and issuer name (it lists no point), and the path verifies.
#[test]
fn crl_fetch_completes_the_path_without_a_crl_beside_a_revoked_path() {
    struct ByCertificate {
        crl: Vec<u8>,
        asked: Vec<(Vec<u8>, Vec<u8>, usize)>,
    }
    impl rssig_engine::retrieval::CrlSource for ByCertificate {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            self.asked.push((
                request.certificate.to_vec(),
                request.issuer.to_vec(),
                request.distribution_points.len(),
            ));
            Ok(rssig_engine::retrieval::CrlResponse::new()
                .with_crl(rssig_engine::retrieval::SourcedCrl::new(self.crl.clone())))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let read = |name: &str| std::fs::read(base.join(name)).unwrap();
    let args = [
        "rssig".to_owned(),
        "verify".to_owned(),
        "--no-system-roots".to_owned(),
        "--roots".to_owned(),
        path("path-root.der"),
        "--roots".to_owned(),
        path("path-other-root.der"),
        "--time".to_owned(),
        "1800000000".to_owned(),
        "--crl".to_owned(),
        path("path-issuer.crl"),
        "--crl".to_owned(),
        path("crl-path-other-root-revoked-cross.crl"),
        "--fetch-crls".to_owned(),
        path("good-path-cross-first.exe"),
    ];
    let mut source = ByCertificate {
        crl: read("path-root.crl"),
        asked: Vec::new(),
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = rssig::cli::run_with_crl_source(args, &mut out, &mut err, &mut source).unwrap();
    assert!(err.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(code, 0, "{report}");
    // Asked once, about the issuer under the root, never about the revoked
    // cross certificate or a covered one.
    assert_eq!(source.asked.len(), 1);
    let (certificate, issuer, points) = &source.asked[0];
    assert_eq!(certificate, &read("path-issuer.der"));
    assert_eq!(*points, 0);
    // The issuer name is the root's subject, as the root's CRL names it.
    let root_crl = read("path-root.crl");
    assert!(
        root_crl
            .windows(issuer.len())
            .any(|w| w == issuer.as_slice()),
        "the request's issuer name is the root CRL's issuer"
    );
    let result = &report["results"][0];
    assert_eq!(result["signatures"][0]["verified"], true);
    assert_eq!(result["policy"]["revocation"], "crl");
    let artifacts = result["crl_retrieval"]["artifacts"].as_array().unwrap();
    assert_eq!(artifacts.len(), 1);
    assert_eq!(
        artifacts[0]["certificate_sha256"],
        "d04249adc82c33d5cc0b2de207defa23a91114277340d310e10c34d6a95d54ea"
    );
}

/// CRL-T001: one path is revoked and the other's only root CRL has expired.
/// The revocation names the certificate whose CRL a source could refresh;
/// offline that is the result, and a source answering with a fresh CRL
/// completes the other path, as Bouncy Castle would.
#[test]
fn crl_a_revocation_names_and_fetch_refreshes_another_paths_expired_crl() {
    struct Fresh(Vec<u8>, usize);
    impl rssig_engine::retrieval::CrlSource for Fresh {
        fn crls(
            &mut self,
            _: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            self.1 += 1;
            Ok(rssig_engine::retrieval::CrlResponse::new()
                .with_crl(rssig_engine::retrieval::SourcedCrl::new(self.0.clone())))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let args = |fetch: bool| {
        let mut args = vec![
            "rssig".to_owned(),
            "verify".to_owned(),
            "--no-system-roots".to_owned(),
            "--roots".to_owned(),
            path("path-root.der"),
            "--roots".to_owned(),
            path("path-other-root.der"),
            "--time".to_owned(),
            "1800000000".to_owned(),
            "--crl".to_owned(),
            path("path-issuer.crl"),
            "--crl".to_owned(),
            path("crl-path-other-root-revoked-cross.crl"),
            "--crl".to_owned(),
            path("path-root-expired.crl"),
        ];
        if fetch {
            args.push("--fetch-crls".to_owned());
        }
        args.push(path("good-path-cross-first.exe"));
        args
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        rssig::cli::run_with_writers(args(false), &mut out, &mut err).unwrap(),
        1
    );
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let error = &report["results"][0]["error"];
    assert_eq!(error["code"], "certificate_revoked");
    assert_eq!(
        error["details"]["certificates_with_expired_crl"][0]["sha256"],
        "d04249adc82c33d5cc0b2de207defa23a91114277340d310e10c34d6a95d54ea"
    );
    let mut source = Fresh(std::fs::read(base.join("path-root.crl")).unwrap(), 0);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code =
        rssig::cli::run_with_crl_source(args(true), &mut out, &mut err, &mut source).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(code, 0, "{report}");
    assert_eq!(source.1, 1);
}

/// CRL-T001: one path is revoked and the other only lacks its root's CRL. The
/// source aborts before that path could be completed: the revocation keeps
/// its code, and the result marks that retrieval was cut short.
#[test]
fn crl_fetch_abort_beside_a_revoked_path_is_reported() {
    struct Aborts(usize);
    impl rssig_engine::retrieval::CrlSource for Aborts {
        fn crls(
            &mut self,
            _: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            self.0 += 1;
            Err(rssig_engine::retrieval::CrlSourceError::new(
                rssig_engine::domain::CrlSourceErrorKind::Abort,
                "deadline",
            ))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let args = [
        "rssig".to_owned(),
        "verify".to_owned(),
        "--no-system-roots".to_owned(),
        "--roots".to_owned(),
        path("path-root.der"),
        "--roots".to_owned(),
        path("path-other-root.der"),
        "--time".to_owned(),
        "1800000000".to_owned(),
        "--crl".to_owned(),
        path("path-issuer.crl"),
        "--crl".to_owned(),
        path("crl-path-other-root-revoked-cross.crl"),
        "--fetch-crls".to_owned(),
        path("good-path-cross-first.exe"),
    ];
    let mut source = Aborts(0);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = rssig::cli::run_with_crl_source(args, &mut out, &mut err, &mut source).unwrap();
    assert!(err.is_empty());
    assert_eq!(code, 1);
    assert_eq!(source.0, 1);
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let error = &report["results"][0]["error"];
    assert_eq!(error["code"], "certificate_revoked", "{error}");
    let details = &error["details"];
    assert_eq!(details["retrieval_aborted"], true, "{details}");
    assert_eq!(
        details["certificates_without_crl"][0]["sha256"],
        "d04249adc82c33d5cc0b2de207defa23a91114277340d310e10c34d6a95d54ea"
    );
    assert_eq!(
        details["crl_retrieval"]["failures"][0]["source_error"],
        "abort"
    );
}

/// A path that fails for an email name (PATH-022; PATH-T073, the owner
/// questions of PR #390), for a nameConstraints without a subtree (PATH-023)
/// or for a missing subjectKeyIdentifier (PATH-039; PATH-T077 for both) has no
/// CRL asked for, so nothing such a request brings or
/// uses up reaches the other path, which verifies the file. Without the
/// defect the first path's CRL is asked for, and the file is rejected: the source aborts (CRL-047), or returns a newer CRL that
/// lists the signer, a body that does not load (CRL-061), or so many CRLs
/// that the store is full and the other path's is not asked for (LIMIT-002).
#[test]
fn crl_fetch_asks_nothing_for_a_path_refused_before_its_revocation() {
    /// Answers with `other` for the certificate `other root` issued, and for
    /// any other with `first`, or an abort when that is `None`; counts each.
    struct Source {
        first: Option<Vec<Vec<u8>>>,
        other: Vec<u8>,
        asked_first: usize,
        asked_other: usize,
    }
    impl rssig_engine::retrieval::CrlSource for Source {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            use rssig_engine::retrieval::{CrlResponse, CrlSourceError, SourcedCrl};
            if request.issuer.windows(10).any(|w| w == b"other root") {
                self.asked_other += 1;
                return Ok(CrlResponse::new().with_crl(SourcedCrl::new(self.other.clone())));
            }
            self.asked_first += 1;
            let first = self.first.iter().flatten().cloned();
            match self.first {
                Some(_) => Ok(first.fold(CrlResponse::new(), |response, crl| {
                    response.with_crl(SourcedCrl::new(crl))
                })),
                None => Err(CrlSourceError::new(
                    rssig_engine::domain::CrlSourceErrorKind::Abort,
                    "deadline",
                )),
            }
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let read = |name: &str| std::fs::read(base.join(name)).unwrap();
    // 63 CRLs of another issuer, beside the one supplied: each differs in its
    // signature's last octet, which loading does not verify.
    let fill = (0..63)
        .map(|n| {
            let mut crl = read("path-upper.crl");
            *crl.last_mut().unwrap() ^= n;
            crl
        })
        .collect();
    let other = read("path-other-root.crl");
    for (first, code, asked) in [
        (None, "crl_fetch_aborted", (1, 0)),
        (
            Some(vec![read("path-rollover-akid-revoked-signer.crl")]),
            "certificate_revoked",
            (1, 0),
        ),
        (
            Some(vec![read(
                "crl-path-root-revoked-issuer-extension-oid-padded.crl",
            )]),
            "revocation_unknown",
            // The signer too, whose status the body makes unknown.
            (2, 1),
        ),
        (Some(fill), "revocation_unknown", (1, 0)),
    ] {
        let plain = "good-path-rollover-email-subject.exe";
        for (root, input, code, asked) in [
            ("path-root-email-excluded.der", plain, None, (0, 1)),
            ("path-root-empty-permitted.der", plain, None, (0, 1)),
            (
                "path-root.der",
                "good-path-rollover-empty-subtrees-first.exe",
                None,
                (0, 1),
            ),
            (
                "path-root.der",
                "good-path-rollover-no-ski-first.exe",
                None,
                (0, 1),
            ),
            ("path-root.der", plain, Some(code), asked),
        ] {
            let args = [
                "rssig".to_owned(),
                "verify".to_owned(),
                "--no-system-roots".to_owned(),
                "--roots".to_owned(),
                path(root),
                "--roots".to_owned(),
                path("path-other-root.der"),
                "--time".to_owned(),
                "1800000000".to_owned(),
                "--crl".to_owned(),
                path("path-rollover-akid.crl"),
                "--fetch-crls".to_owned(),
                path(input),
            ];
            let mut source = Source {
                first: first.clone(),
                other: other.clone(),
                asked_first: 0,
                asked_other: 0,
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let exit =
                rssig::cli::run_with_crl_source(args, &mut out, &mut err, &mut source).unwrap();
            let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
            let error = &report["results"][0]["error"];
            assert_eq!(error["code"].as_str(), code, "{root} {input}: {error}");
            assert_eq!(exit, u8::from(code.is_some()), "{root} {input}: {error}");
            let counted = (source.asked_first, source.asked_other);
            assert_eq!(counted, asked, "{root} {input}, {code:?}");
        }
    }
}

/// CRL-T001: the only path's intermediate lacks keyCertSign, and its root CRL
/// is unusable or revokes it. That is definite evidence, so with retrieval
/// it keeps its code, as without it, and no source is asked. (Only an
/// unknown status naming nothing is replaced by the path failure with
/// retrieval: `crl_fetch_never_asks_about_a_path_failing_key_usage`.)
#[test]
fn crl_fetch_keeps_a_definite_crl_result_on_a_path_failing_key_usage() {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    for (crl, code) in [
        ("crl-path-root-idp-user.crl", "invalid_crl"),
        ("crl-path-root-revoked-issuer.crl", "certificate_revoked"),
    ] {
        let mut results = Vec::new();
        for fetch in [false, true] {
            let mut args = vec![
                "rssig".to_owned(),
                "verify".to_owned(),
                "--no-system-roots".to_owned(),
                "--roots".to_owned(),
                path("path-root.der"),
                "--time".to_owned(),
                "1800000000".to_owned(),
                "--crl".to_owned(),
                path("path-issuer.crl"),
                "--crl".to_owned(),
                path(crl),
            ];
            if fetch {
                args.push("--fetch-crls".to_owned());
            }
            args.push(path("bad-path-ca-ku.exe"));
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let exit = rssig::cli::run_with_writers(args, &mut out, &mut err).unwrap();
            assert_eq!(exit, 1);
            let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
            results.push(report["results"][0]["error"]["code"].clone());
        }
        assert_eq!(results, [code, code], "{crl}");
    }
}

/// CRL-T001: the only path's intermediate lacks keyCertSign and its root CRL.
/// No CRL could make that path verify, so nothing is named for retrieval:
/// the source is never asked, and with retrieval the path failure itself is
/// reported.
#[test]
fn crl_fetch_never_asks_about_a_path_failing_key_usage() {
    struct Counts(usize);
    impl rssig_engine::retrieval::CrlSource for Counts {
        fn crls(
            &mut self,
            _: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            self.0 += 1;
            Ok(rssig_engine::retrieval::CrlResponse::new())
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let args = |fetch: bool| {
        let mut args = vec![
            "rssig".to_owned(),
            "verify".to_owned(),
            "--no-system-roots".to_owned(),
            "--roots".to_owned(),
            path("path-root.der"),
            "--time".to_owned(),
            "1800000000".to_owned(),
            "--crl".to_owned(),
            path("path-issuer.crl"),
        ];
        if fetch {
            args.push("--fetch-crls".to_owned());
        }
        args.push(path("bad-path-ca-ku.exe"));
        args
    };
    // Offline: revocation is reported first, as on main, naming nothing.
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        rssig::cli::run_with_writers(args(false), &mut out, &mut err).unwrap(),
        1
    );
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let error = &report["results"][0]["error"];
    assert_eq!(error["code"], "revocation_unknown");
    assert_eq!(
        error["details"]["certificates_without_crl"],
        serde_json::json!([])
    );
    // With retrieval: no request. Nothing can be asked, so the whole input
    // is checked without revocation and the real cause is the result, as on
    // main, instead of sending the user to look for CRLs.
    let mut source = Counts(0);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code =
        rssig::cli::run_with_crl_source(args(true), &mut out, &mut err, &mut source).unwrap();
    assert_eq!(code, 1);
    assert_eq!(source.0, 0);
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let error = &report["results"][0]["error"];
    assert_eq!(error["code"], "invalid_key_usage");
    assert_eq!(error["stage"], "certificate_chain");
}

/// CRL-015: a CRL a source returns for a configured root whose KeyUsage lacks
/// cRLSign is not used, as a supplied one is not. With none supplied the
/// issuer is still asked about (CRL-T072); with one supplied it is not
/// (CRL-018).
#[test]
fn crl_fetch_root_crl_without_crl_sign_is_not_used() {
    struct Answers(usize, Vec<u8>);
    impl rssig_engine::retrieval::CrlSource for Answers {
        fn crls(
            &mut self,
            _: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            use rssig_engine::retrieval::{CrlResponse, SourcedCrl};
            self.0 += 1;
            Ok(CrlResponse::new().with_crl(SourcedCrl::new(self.1.clone())))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let with_root_crl = |root: &str| {
        let mut args = vec![
            "rssig".to_owned(),
            "verify".to_owned(),
            "--no-system-roots".to_owned(),
            "--roots".to_owned(),
            path(root),
            "--time".to_owned(),
            "1800000000".to_owned(),
            "--crl".to_owned(),
            path("path-issuer.crl"),
            "--fetch-crls".to_owned(),
            path("good-path-basic.exe"),
        ];
        args.splice(7..7, ["--crl".to_owned(), path("path-root.crl")]);
        args
    };
    let args = |root: &str| {
        let mut args = with_root_crl(root);
        args.drain(7..9);
        args
    };
    let root_crl = std::fs::read(base.join("path-root.crl")).unwrap();
    // With a root that permits cRLSign, the same answer verifies the file.
    let mut source = Answers(0, root_crl.clone());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code =
        rssig::cli::run_with_crl_source(args("path-root.der"), &mut out, &mut err, &mut source)
            .unwrap();
    assert_eq!((code, source.0), (0, 1));
    let mut source = Answers(0, root_crl);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = rssig::cli::run_with_crl_source(
        args("crl-root-no-crl-sign.der"),
        &mut out,
        &mut err,
        &mut source,
    )
    .unwrap();
    assert_eq!((code, source.0), (1, 1));
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let error = &report["results"][0]["error"];
    assert_eq!(error["code"], "invalid_key_usage");
    assert_eq!(error["stage"], "revocation");
    assert_eq!(
        error["details"]["affected_certificate"]["sha256"],
        "d04249adc82c33d5cc0b2de207defa23a91114277340d310e10c34d6a95d54ea"
    );
    // The CRL that fails is the one the source returned for the issuer.
    let artifacts = error["details"]["crl_retrieval"]["artifacts"]
        .as_array()
        .unwrap();
    assert_eq!(artifacts.len(), 1);
    assert_eq!(
        artifacts[0]["certificate_sha256"],
        "d04249adc82c33d5cc0b2de207defa23a91114277340d310e10c34d6a95d54ea"
    );
    // With the root's CRL supplied, nothing is asked: a fetched CRL would
    // have the same issuer (CRL-018).
    let mut source = Answers(0, Vec::new());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = rssig::cli::run_with_crl_source(
        with_root_crl("crl-root-no-crl-sign.der"),
        &mut out,
        &mut err,
        &mut source,
    )
    .unwrap();
    assert_eq!((code, source.0), (1, 0));
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(report["results"][0]["error"]["code"], "invalid_key_usage");
}

/// CRL-T001: the source answers the issuer's request with its CRL and then
/// aborts; the signer was asked first and its point failed. What is still
/// missing (the signer's CRL) was asked about before the abort, so the result
/// is the verifier's own unknown status, not an abort.
#[test]
fn crl_fetch_abort_that_cut_nothing_short_is_not_reported() {
    struct Source(Vec<u8>);
    impl rssig_engine::retrieval::CrlSource for Source {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            use rssig_engine::domain::CrlSourceErrorKind;
            use rssig_engine::retrieval::{CrlResponse, CrlSourceError, SourcedCrl};
            if request
                .distribution_points
                .iter()
                .any(|p| p.ends_with("sec10-issuer.crl"))
            {
                return Ok(CrlResponse::new()
                    .with_crl(SourcedCrl::new(self.0.clone()))
                    .with_failure(CrlSourceError::new(CrlSourceErrorKind::Abort, "deadline")));
            }
            Ok(rssig_engine::retrieval::fetch_each(request, |_, _| {
                Err(CrlSourceError::new(CrlSourceErrorKind::Failed, "down"))
            }))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let args = [
        "rssig".to_owned(),
        "verify".to_owned(),
        "--no-system-roots".to_owned(),
        "--roots".to_owned(),
        path("path-root.der"),
        "--time".to_owned(),
        "1800000000".to_owned(),
        "--fetch-crls".to_owned(),
        path("crl-chain-crl-dp.exe"),
    ];
    let mut source = Source(std::fs::read(base.join("path-root.crl")).unwrap());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = rssig::cli::run_with_crl_source(args, &mut out, &mut err, &mut source).unwrap();
    assert_eq!(code, 1);
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let error = &report["results"][0]["error"];
    assert_eq!(error["code"], "revocation_unknown", "{error}");
    let missing = error["details"]["certificates_without_crl"]
        .as_array()
        .unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0]["subject"], "CN=SEC-06 publisher");
}

/// CRL-T001: a signer listing only an https point. An injected source is asked
/// about it whatever the scheme; the built-in HTTP source refuses it before
/// any network work, so the status stays unknown with that denial.
#[test]
fn crl_fetch_https_point_is_the_source_decision() {
    struct Answers(Vec<u8>, Vec<String>);
    impl rssig_engine::retrieval::CrlSource for Answers {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(rssig_engine::retrieval::fetch_each(request, |url, _| {
                self.1.push(url.to_owned());
                Ok(rssig_engine::retrieval::SourcedCrl::new(self.0.clone()).with_url(url))
            }))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let args = [
        "rssig".to_owned(),
        "verify".to_owned(),
        "--no-system-roots".to_owned(),
        "--roots".to_owned(),
        path("path-root.der"),
        "--time".to_owned(),
        "1800000000".to_owned(),
        "--crl".to_owned(),
        path("path-root.crl"),
        "--fetch-crls".to_owned(),
        path("crl-leaf-crl-dp-https.exe"),
    ];
    let mut source = Answers(
        std::fs::read(base.join("path-issuer.crl")).unwrap(),
        Vec::new(),
    );
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code =
        rssig::cli::run_with_crl_source(args.clone(), &mut out, &mut err, &mut source).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(code, 0, "{report}");
    assert_eq!(source.1, ["https://crl.invalid/sec10-a.crl"]);
    assert_eq!(
        report["results"][0]["crl_retrieval"]["artifacts"][0]["url"],
        "https://crl.invalid/sec10-a.crl"
    );
    // The built-in source: refused before any network work.
    let mut out = Vec::new();
    assert_eq!(rssig::cli::run(args, &mut out).unwrap(), 1);
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let error = &report["results"][0]["error"];
    assert_eq!(error["code"], "revocation_unknown");
    let failure = &error["details"]["crl_retrieval"]["failures"][0];
    assert_eq!(failure["url"], "https://crl.invalid/sec10-a.crl");
    assert_eq!(failure["code"], "crl_fetch_denied");
    assert_eq!(failure["source_error"], "denied");
}

/// CRL-T001: an expired cross certificate's path and the issuer's path, which
/// only lacks its root's CRL. Offline the gap is named ahead of the expiry;
/// with a source answering for that certificate, the issuer's path verifies.
#[test]
fn crl_an_expired_path_does_not_hide_a_path_that_lacks_only_a_crl() {
    struct ByCertificate(Vec<u8>, usize);
    impl rssig_engine::retrieval::CrlSource for ByCertificate {
        fn crls(
            &mut self,
            _: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            self.1 += 1;
            Ok(rssig_engine::retrieval::CrlResponse::new()
                .with_crl(rssig_engine::retrieval::SourcedCrl::new(self.0.clone())))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let args = |fetch: bool| {
        let mut args = vec![
            "rssig".to_owned(),
            "verify".to_owned(),
            "--no-system-roots".to_owned(),
            "--roots".to_owned(),
            path("path-root.der"),
            "--roots".to_owned(),
            path("path-other-root.der"),
            "--time".to_owned(),
            "1800000000".to_owned(),
            "--crl".to_owned(),
            path("path-issuer.crl"),
        ];
        if fetch {
            args.push("--fetch-crls".to_owned());
        }
        args.push(path("crl-path-cross-expired-first.exe"));
        args
    };
    let issuer = "d04249adc82c33d5cc0b2de207defa23a91114277340d310e10c34d6a95d54ea";
    let mut out = Vec::new();
    assert_eq!(rssig::cli::run(args(false), &mut out).unwrap(), 1);
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let error = &report["results"][0]["error"];
    assert_eq!(error["code"], "revocation_unknown", "{error}");
    let missing = error["details"]["certificates_without_crl"]
        .as_array()
        .unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0]["sha256"], issuer);
    let mut source = ByCertificate(std::fs::read(base.join("path-root.crl")).unwrap(), 0);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code =
        rssig::cli::run_with_crl_source(args(true), &mut out, &mut err, &mut source).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(code, 0, "{report}");
    assert_eq!(source.1, 1);
    assert_eq!(
        report["results"][0]["signatures"][0]["path"][1]["sha256"],
        issuer
    );
}

/// A certificate whose only supplied CRL has expired is offered to the source,
/// as Bouncy Castle drops expired CRLs and fetches from the certificate's
/// points: a fresh CRL verifies, and without one the result stays
/// `crl_expired`, naming the certificate.
#[test]
fn a_stale_supplied_crl_is_refreshed_from_the_provider() {
    struct Source(Option<Vec<u8>>, Vec<String>);
    impl rssig_engine::retrieval::CrlSource for Source {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(rssig_engine::retrieval::fetch_each(request, |url, _| {
                self.1.push(url.to_owned());
                self.0
                    .clone()
                    .map(rssig_engine::retrieval::SourcedCrl::new)
                    .ok_or_else(|| {
                        rssig_engine::retrieval::CrlSourceError::new(
                            rssig_engine::domain::CrlSourceErrorKind::Failed,
                            "down",
                        )
                    })
            }))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let args = [
        "rssig".to_owned(),
        "verify".to_owned(),
        "--no-system-roots".to_owned(),
        "--roots".to_owned(),
        path("root.der"),
        "--crl".to_owned(),
        path("expired.crl"),
        "--time".to_owned(),
        "1800000000".to_owned(),
        "--fetch-crls".to_owned(),
        path("good-crl-discovery.exe"),
    ];
    let point = "http://crl.example.invalid/test.crl";
    let mut source = Source(
        Some(std::fs::read(base.join("good.crl")).unwrap()),
        Vec::new(),
    );
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code =
        rssig::cli::run_with_crl_source(args.clone(), &mut out, &mut err, &mut source).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(code, 0, "{report}");
    assert_eq!(source.1, [point]);
    let mut source = Source(None, Vec::new());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = rssig::cli::run_with_crl_source(args, &mut out, &mut err, &mut source).unwrap();
    assert_eq!(code, 1);
    assert_eq!(source.1, [point]);
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let error = &report["results"][0]["error"];
    assert_eq!(error["code"], "crl_expired");
    // The signer and the timestamp signer share the expired CRL.
    assert!(
        !error["details"]["certificates_with_expired_crl"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        error["details"]["crl_retrieval"]["failures"][0]["code"],
        "crl_fetch_failed"
    );
}

/// CRL-T001: a source keyed by certificate answers the signer with its issuer's
/// CRL, naming no URL, and never uses the signer's listed point. The point is
/// not a failure: nothing is reported in `crl_retrieval.failures`.
#[test]
fn crl_fetch_by_certificate_answer_leaves_no_point_failures() {
    struct ByCertificate(Vec<u8>, Vec<usize>);
    impl rssig_engine::retrieval::CrlSource for ByCertificate {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            self.1.push(request.distribution_points.len());
            Ok(rssig_engine::retrieval::CrlResponse::new()
                .with_crl(rssig_engine::retrieval::SourcedCrl::new(self.0.clone())))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let args = [
        "rssig".to_owned(),
        "verify".to_owned(),
        "--no-system-roots".to_owned(),
        "--roots".to_owned(),
        path("path-root.der"),
        "--time".to_owned(),
        "1800000000".to_owned(),
        "--crl".to_owned(),
        path("path-root.crl"),
        "--fetch-crls".to_owned(),
        path("crl-leaf-crl-dp.exe"),
    ];
    let mut source = ByCertificate(
        std::fs::read(base.join("path-issuer.crl")).unwrap(),
        Vec::new(),
    );
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = rssig::cli::run_with_crl_source(args, &mut out, &mut err, &mut source).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(code, 0, "{report}");
    // Asked once, with the signer's one listed point as a hint.
    assert_eq!(source.1, [1]);
    let retrieval = &report["results"][0]["crl_retrieval"];
    assert_eq!(retrieval["artifacts"].as_array().unwrap().len(), 1);
    assert!(retrieval["artifacts"][0].get("url").is_none());
    assert!(retrieval.get("failures").is_none(), "{retrieval}");
}

/// The arguments of one verification of the signer that lists one point, with
/// retrieval on and no CRL supplied.
fn discovery_args() -> Vec<String> {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    vec![
        "rssig".to_owned(),
        "verify".to_owned(),
        "--no-system-roots".to_owned(),
        "--roots".to_owned(),
        path("root.der"),
        "--time".to_owned(),
        "1800000000".to_owned(),
        "--fetch-crls".to_owned(),
        path("good-crl-discovery.exe"),
    ]
}

/// CRL-034: a CRL that names the issuer in another case and spacing is the
/// source's answer by certificate (CRL-041). One that settles the status
/// leaves no failure for the point; one set aside as another CA's leaves the
/// point recorded as not used.
#[test]
fn crl_fetch_by_certificate_an_answer_of_the_compared_name_is_the_issuers() {
    struct Answer(Vec<u8>);
    impl rssig_engine::retrieval::CrlSource for Answer {
        fn crls(
            &mut self,
            _: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(rssig_engine::retrieval::CrlResponse::new()
                .with_crl(rssig_engine::retrieval::SourcedCrl::new(self.0.clone())))
        }
    }
    let run = |name: &str| {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let mut source = Answer(std::fs::read(base.join(name)).unwrap());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code =
            rssig::cli::run_with_crl_source(discovery_args(), &mut out, &mut err, &mut source)
                .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
        (code, report["results"][0].clone())
    };
    let (code, result) = run("crl-root-issuer-case-space.crl");
    assert_eq!(code, 0, "{result}");
    let retrieval = &result["crl_retrieval"];
    assert!(retrieval.get("failures").is_none(), "{retrieval}");

    let (code, result) = run("crl-root-forged-issuer-case.crl");
    assert_eq!(code, 1, "{result}");
    assert_eq!(result["error"]["code"], "revocation_unknown");
    let failures = &result["error"]["details"]["crl_retrieval"]["failures"];
    assert_eq!(failures.as_array().unwrap().len(), 1, "{failures}");
    assert_eq!(failures[0]["url"], DISCOVERY_POINT);
    let message = failures[0]["message"].as_str().unwrap();
    assert!(message.starts_with("not used: "), "{message}");
}

/// The lower-case hex SHA-256 of `bytes`, as the report and the spec cases
/// name certificates.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

const DISCOVERY_POINT: &str = "http://crl.example.invalid/test.crl";
const DISCOVERY_SIGNER: &str = "56b97d82c4c9355b70a45a3d04e96a1c8b100bffccaf701305574c397f573f19";
/// Said when a source is never asked about the signer, which means the hash
/// above no longer is `good-crl-discovery.exe`'s signer (the fixture changed).
const STALE_SIGNER: &str = "the signer was never asked about: DISCOVERY_SIGNER is stale, \
     check it against good-crl-discovery.exe and the keys in tests/cases.json";

/// CRL-026 (and CRL-047 for the two abort rows): what a source answering by
/// certificate can fail with, as the report serializes it, and that a failure
/// naming no URL, or the whole request, is recorded for the listed point. The
/// spec cases pin the code, the cause and the point of all eight rows; this
/// also pins the stage, the problem type and the title.
#[test]
fn crl_fetch_by_certificate_failures_are_serialized_for_the_listed_point() {
    use rssig_engine::domain::CrlSourceErrorKind::{self, Abort, Denied, Failed, Unknown};
    use rssig_engine::retrieval::{CrlRequest, CrlResponse, CrlSource, CrlSourceError};
    // Fails for the signer only, as the spec cases do: the chain's other
    // certificates are asked about too, and get nothing. The last field
    // records that the signer was asked.
    struct Fails(CrlSourceErrorKind, bool, bool);
    impl CrlSource for Fails {
        fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            if sha256_hex(request.certificate) != DISCOVERY_SIGNER {
                return Ok(CrlResponse::new());
            }
            self.2 = true;
            let error = CrlSourceError::new(self.0, "injected");
            if self.1 {
                Err(error)
            } else {
                Ok(CrlResponse::new().with_failure(error))
            }
        }
    }
    for (kind, whole_request, code, result_code, cause) in [
        (
            Denied,
            false,
            "crl_fetch_denied",
            "revocation_unknown",
            "denied",
        ),
        (
            Failed,
            false,
            "crl_fetch_failed",
            "revocation_unknown",
            "failed",
        ),
        (
            Unknown,
            false,
            "crl_fetch_failed",
            "revocation_unknown",
            "unknown",
        ),
        (
            Abort,
            false,
            "crl_fetch_aborted",
            "crl_fetch_aborted",
            "abort",
        ),
        (
            Denied,
            true,
            "crl_fetch_denied",
            "revocation_unknown",
            "denied",
        ),
        (
            Failed,
            true,
            "crl_fetch_failed",
            "revocation_unknown",
            "failed",
        ),
        (
            Unknown,
            true,
            "crl_fetch_failed",
            "revocation_unknown",
            "unknown",
        ),
        (
            Abort,
            true,
            "crl_fetch_aborted",
            "crl_fetch_aborted",
            "abort",
        ),
    ] {
        let label = format!("{cause}, whole request: {whole_request}");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut source = Fails(kind, whole_request, false);
        let status =
            rssig::cli::run_with_crl_source(discovery_args(), &mut out, &mut err, &mut source)
                .unwrap();
        assert!(source.2, "{label}: {STALE_SIGNER}");
        assert_eq!(status, 1, "{label}");
        let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
        let error = &report["results"][0]["error"];
        assert_eq!(error["code"], result_code, "{label}");
        assert_eq!(error["stage"], "revocation", "{label}");
        let failures = error["details"]["crl_retrieval"]["failures"]
            .as_array()
            .unwrap();
        // The source's own failure is recorded for the signer's one listed
        // point; the signer is named rather than taken from the first entry.
        let failure = failures
            .iter()
            .find(|f| f["source_error"] == cause && f["certificate_sha256"] == DISCOVERY_SIGNER)
            .unwrap_or_else(|| {
                panic!("{label}: no failure with source_error {cause} for the signer: {failures:?}")
            });
        assert_eq!(failure["code"], code, "{label}");
        assert_eq!(failure["stage"], "revocation", "{label}");
        assert_eq!(failure["certificate_sha256"], DISCOVERY_SIGNER, "{label}");
        assert_eq!(failure["url"], DISCOVERY_POINT, "{label}");
        assert!(
            failure["type"]
                .as_str()
                .unwrap()
                .ends_with(&format!("#{code}")),
            "{label}: {failure}"
        );
        assert!(!failure["title"].as_str().unwrap().is_empty(), "{label}");
    }
}

/// A source answering by certificate with one body, for the signer only, as
/// the spec cases do: the chain's other certificates are asked about too, and
/// get nothing. Returns the exit status and the result's `crl_retrieval`,
/// whose failures are the signer's: the chain's other certificates list no
/// points, which `the_only_failure`'s count checks.
fn answer_the_signer_with(body: Vec<u8>) -> (u8, serde_json::Value) {
    answer_the_signer_with_crl(rssig_engine::retrieval::SourcedCrl::new(body))
}

/// [`answer_the_signer_with`], with the body as the source describes it.
fn answer_the_signer_with_crl(
    body: rssig_engine::retrieval::SourcedCrl,
) -> (u8, serde_json::Value) {
    struct OneBody(rssig_engine::retrieval::SourcedCrl, bool);
    impl rssig_engine::retrieval::CrlSource for OneBody {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            let signer = sha256_hex(request.certificate);
            let response = rssig_engine::retrieval::CrlResponse::new();
            self.1 |= signer == DISCOVERY_SIGNER;
            Ok(if signer == DISCOVERY_SIGNER {
                response.with_crl(self.0.clone())
            } else {
                response
            })
        }
    }
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut source = OneBody(body, false);
    let status =
        rssig::cli::run_with_crl_source(discovery_args(), &mut out, &mut err, &mut source).unwrap();
    assert!(source.1, "{STALE_SIGNER}");
    assert!(err.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let error = &report["results"][0]["error"];
    assert_eq!(error["code"], "revocation_unknown");
    (status, error["details"]["crl_retrieval"].clone())
}

/// The one failure a refused body naming no URL leaves (CRL-049): its
/// refusal, recorded for the listed point it was meant to answer, never a
/// second "returned nothing" entry for that point.
fn the_only_failure(retrieval: &serde_json::Value, code: &str) -> serde_json::Value {
    let failures = retrieval["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 1, "{failures:?}");
    let failure = &failures[0];
    assert_eq!(failure["code"], code, "{failure}");
    assert_eq!(failure["url"], DISCOVERY_POINT, "{failure}");
    assert_eq!(failure["certificate_sha256"], DISCOVERY_SIGNER, "{failure}");
    assert!(failure.get("source_error").is_none(), "{failure}");
    failure.clone()
}

/// CRL-048: a body that is not a CRL is never evidence; CRL-034: it is no
/// answer. The spec cases pin the result, the artifact and the failure; this
/// pins the same from a source written in Rust: the undecodable body is
/// recorded for the listed point it left (CRL-049).
#[test]
fn crl_fetch_by_certificate_a_body_that_is_not_a_crl_is_recorded_for_the_point_it_left() {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let (status, retrieval) = answer_the_signer_with(std::fs::read(base.join("root.der")).unwrap());
    assert_eq!(status, 1);
    // The body was taken (it is an artifact) but is no CRL.
    assert_eq!(retrieval["artifacts"].as_array().unwrap().len(), 1);
    let failure = the_only_failure(&retrieval, "invalid_crl");
    assert!(
        failure["message"]
            .as_str()
            .unwrap()
            .starts_with("decoding retrieved CRL"),
        "{failure}"
    );
}

/// CRL-055: a body naming the listed point by a spelling that fails
/// screening (a trailing tab) answers that point, so its artifact and its
/// rejection are recorded under the point as listed, never under the
/// spelling given (CRL-T057). The spec case pins the same from a scripted
/// source.
#[test]
fn crl_fetch_by_certificate_a_body_naming_the_point_by_a_withheld_spelling_is_recorded_under_it() {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let body =
        rssig_engine::retrieval::SourcedCrl::new(std::fs::read(base.join("root.der")).unwrap())
            .with_url(format!("{DISCOVERY_POINT}\t"));
    let (status, retrieval) = answer_the_signer_with_crl(body);
    assert_eq!(status, 1);
    let artifacts = retrieval["artifacts"].as_array().unwrap();
    assert_eq!(artifacts.len(), 1, "{retrieval}");
    assert_eq!(artifacts[0]["url"], DISCOVERY_POINT, "{retrieval}");
    assert_eq!(artifacts[0]["final_url"], DISCOVERY_POINT, "{retrieval}");
    the_only_failure(&retrieval, "invalid_crl");
}

/// CRL-055: a failure naming the listed point by a spelling that fails
/// screening (a trailing tab) is that point's entry, recorded under the
/// point as listed with the source's kind, and the point gets no "returned
/// nothing" entry beside it (CRL-T057). The spec case pins the same from a
/// scripted source.
#[test]
fn crl_fetch_by_certificate_a_failure_naming_the_point_by_a_withheld_spelling_is_recorded_under_it()
{
    struct Denies(bool);
    impl rssig_engine::retrieval::CrlSource for Denies {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            self.0 |= sha256_hex(request.certificate) == DISCOVERY_SIGNER;
            Ok(rssig_engine::retrieval::CrlResponse::new().with_failure(
                rssig_engine::retrieval::CrlSourceError::new(
                    rssig_engine::retrieval::CrlSourceErrorKind::Denied,
                    "not allowed",
                )
                .with_url(format!("{DISCOVERY_POINT}\t")),
            ))
        }
    }
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut source = Denies(false);
    let status =
        rssig::cli::run_with_crl_source(discovery_args(), &mut out, &mut err, &mut source).unwrap();
    assert!(source.0, "{STALE_SIGNER}");
    assert_eq!(status, 1);
    assert!(err.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let error = &report["results"][0]["error"];
    assert_eq!(error["code"], "revocation_unknown");
    let failures = error["details"]["crl_retrieval"]["failures"]
        .as_array()
        .unwrap();
    let signer: Vec<_> = failures
        .iter()
        .filter(|f| f["certificate_sha256"] == DISCOVERY_SIGNER)
        .collect();
    assert_eq!(signer.len(), 1, "{failures:?}");
    assert_eq!(signer[0]["url"], DISCOVERY_POINT);
    assert_eq!(signer[0]["code"], "crl_fetch_denied");
    assert_eq!(signer[0]["source_error"], "denied");
    assert_eq!(signer[0]["message"], "not allowed");
}

/// CRL-055: a body naming no URL is recorded without the redirect target
/// its source reported, so the artifact carries neither `url` nor
/// `final_url`, whatever the target names (CRL-T058).
#[test]
fn crl_fetch_by_certificate_a_body_is_recorded_without_its_redirect_target() {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let body =
        rssig_engine::retrieval::SourcedCrl::new(std::fs::read(base.join("root.der")).unwrap())
            .with_final_url("http://other.example.invalid/x.crl");
    let (status, retrieval) = answer_the_signer_with_crl(body);
    assert_eq!(status, 1);
    let artifacts = retrieval["artifacts"].as_array().unwrap();
    assert_eq!(artifacts.len(), 1, "{retrieval}");
    let artifact = artifacts[0].as_object().unwrap();
    assert!(!artifact.contains_key("url"), "{retrieval}");
    assert!(!artifact.contains_key("final_url"), "{retrieval}");
    the_only_failure(&retrieval, "invalid_crl");
}

/// CRL-045 and CRL-046: a body over the per-CRL cap is rejected as
/// `resource_limit_exceeded` with the cap it hit, recorded for the listed
/// point it left (CRL-049). The spec cases pin the same; this pins it from a
/// source written in Rust, with the cap read from `MAX_CRL_BYTES`.
#[test]
fn crl_fetch_by_certificate_a_body_over_the_size_cap_is_recorded_for_the_point_it_left() {
    let cap = rssig_engine::retrieval::MAX_CRL_BYTES;
    let (status, retrieval) = answer_the_signer_with(vec![0; cap + 1]);
    assert_eq!(status, 1);
    assert!(retrieval["artifacts"].as_array().unwrap().is_empty());
    let failure = the_only_failure(&retrieval, "resource_limit_exceeded");
    assert_eq!(failure["details"]["resource"], "crl_response_bytes");
    assert_eq!(failure["details"]["limit"], cap);
    // The per-body cap counts no earlier body (CRL-046).
    assert_eq!(failure["details"]["used"], 0);
    assert_eq!(failure["details"]["requested"], cap + 1);
}

/// LIMIT-T004: a body that would take the retained CRLs past their cap is
/// not loaded, and, naming no URL, is recorded for the listed point it left
/// (CRL-049). The cap is read from `MAX_RETAINED_CRLS`; the fixture holds
/// one CRL more.
#[test]
fn crl_fetch_by_certificate_a_body_past_the_retained_crl_cap_is_recorded_for_the_point_it_left() {
    let cap = rssig_engine::retrieval::MAX_RETAINED_CRLS;
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let body = std::fs::read(base.join(format!("limit-fetch-{}-crls.pem", cap + 1))).unwrap();
    let (status, retrieval) = answer_the_signer_with(body);
    assert_eq!(status, 1);
    // Taken as a body, then not loaded.
    assert_eq!(retrieval["artifacts"].as_array().unwrap().len(), 1);
    let failure = the_only_failure(&retrieval, "resource_limit_exceeded");
    assert_eq!(failure["details"]["resource"], "retrieval_crl_artifacts");
    assert_eq!(failure["details"]["limit"], cap);
    assert_eq!(failure["details"]["used"], 0);
    assert_eq!(failure["details"]["requested"], cap + 1);
}

/// The outer signer is trusted and only lacks a CRL, but the nested signature
/// is invalid. The whole input passes integrity and trust checks before any
/// source is asked: no request, and the integrity failure is the result.
#[test]
fn fetch_asks_nothing_before_the_whole_input_is_authenticated() {
    struct NoCalls;
    impl rssig_engine::retrieval::CrlSource for NoCalls {
        fn crls(
            &mut self,
            _: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            panic!("a source must not be asked before the input is authenticated");
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let args = [
        "rssig".to_owned(),
        "verify".to_owned(),
        "--no-system-roots".to_owned(),
        "--roots".to_owned(),
        path("root.der"),
        "--time".to_owned(),
        "1800000000".to_owned(),
        "--fetch-crls".to_owned(),
        path("bad-nested-signature.exe"),
    ];
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = rssig::cli::run_with_crl_source(args, &mut out, &mut err, &mut NoCalls).unwrap();
    assert_eq!(code, 1);
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(report["results"][0]["error"]["code"], "invalid_signature");
}

/// PR #64: a supplied CRL that a source's CRL could replace is refreshed, as
/// OpenSSL and BoringSSL look the issuer's CRLs up again when the supplied
/// one scores below a valid CRL (times, scope, critical extensions) and
/// Bouncy Castle fetches after a CRL failure. A forged one is reported as it
/// is and nothing is asked: neither OpenSSL nor BoringSSL scores the
/// signature.
#[test]
fn crl_fetch_refreshes_a_replaceable_supplied_crl_and_not_a_forged_one() {
    struct Fresh(Vec<u8>, usize);
    impl rssig_engine::retrieval::CrlSource for Fresh {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(rssig_engine::retrieval::fetch_each(request, |_, _| {
                self.1 += 1;
                Ok(rssig_engine::retrieval::SourcedCrl::new(self.0.clone()))
            }))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    for (crl, offline, asked, fetched) in [
        ("bad-crl-not-yet-valid.crl", "crl_not_yet_valid", true, None),
        (
            "crl-root-unknown-critical-extension.crl",
            "invalid_crl",
            true,
            None,
        ),
        (
            "forged.crl",
            "invalid_crl_signature",
            false,
            Some("invalid_crl_signature"),
        ),
    ] {
        let args = |fetch: bool| {
            let mut args: Vec<String> = [
                "rssig",
                "verify",
                "--no-system-roots",
                "--roots",
                &path("root.der"),
                "--time",
                "1800000000",
                "--crl",
                &path(crl),
            ]
            .map(str::to_owned)
            .to_vec();
            if fetch {
                args.push("--fetch-crls".to_owned());
            }
            args.push(path("good-crl-discovery.exe"));
            args
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            rssig::cli::run_with_writers(args(false), &mut out, &mut err).unwrap(),
            1
        );
        let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
        let error = &report["results"][0]["error"];
        assert_eq!(error["code"], offline, "{crl}");
        // Offline, the error names the certificates to ask about only when
        // a source's CRL could replace the unusable one.
        assert_eq!(
            error["details"]["certificates_with_replaceable_crl"].is_array(),
            asked,
            "{crl}"
        );
        let mut source = Fresh(std::fs::read(base.join("good.crl")).unwrap(), 0);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code =
            rssig::cli::run_with_crl_source(args(true), &mut out, &mut err, &mut source).unwrap();
        let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
        match fetched {
            None => {
                assert_eq!(code, 0, "{crl}: {report}");
                assert_eq!(source.1, 1, "{crl}");
            }
            Some(expected) => {
                assert_eq!(code, 1, "{crl}");
                assert_eq!(report["results"][0]["error"]["code"], expected, "{crl}");
                assert_eq!(source.1, 0, "{crl}");
            }
        }
    }
}

/// CRL-002, CRL-069 (CRL-T098): a CRL without nextUpdate is current, so a
/// supplied one that covers the certificate decides and no source is asked,
/// as OpenSSL, BoringSSL and Bouncy Castle use it and do not look again; and
/// one a source returns decides as a supplied one would. Either way a
/// warning of the signature, `decided_without_next_update`, names it on the
/// signer's path.
#[test]
fn crl_fetch_a_crl_without_next_update_decides_supplied_or_retrieved() {
    struct Counted(Vec<u8>, usize);
    impl rssig_engine::retrieval::CrlSource for Counted {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(rssig_engine::retrieval::fetch_each(request, |_, _| {
                self.1 += 1;
                Ok(rssig_engine::retrieval::SourcedCrl::new(self.0.clone()))
            }))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let without = std::fs::read(base.join("crl-root-no-next-update-aki.crl")).unwrap();
    let digest = |bytes: &[u8]| {
        use sha2::Digest;
        sha2::Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let run = |supplied: Option<&str>, source: &mut Counted| {
        let mut args: Vec<String> = [
            "rssig",
            "verify",
            "--no-system-roots",
            "--roots",
            &path("root.der"),
            "--time",
            "1800000000",
            "--fetch-crls",
        ]
        .map(str::to_owned)
        .to_vec();
        if let Some(crl) = supplied {
            args.extend(["--crl".to_owned(), path(crl)]);
        }
        args.push(path("good-crl-discovery.exe"));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = rssig::cli::run_with_crl_source(args, &mut out, &mut err, source).unwrap();
        let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
        (code, report)
    };
    // The warnings of the first signature that are of its signer's path,
    // and the one that names the signer and the CRL without nextUpdate.
    let of_signer = |report: &serde_json::Value| {
        let signature = &report["results"][0]["signatures"][0];
        let warnings = signature["warnings"].as_array().unwrap().iter();
        let of_signer: Vec<_> = warnings
            .filter(|w| w["path"] == "signer")
            .cloned()
            .collect();
        let expected = serde_json::json!([{
            "code": "decided_without_next_update",
            "path": "signer",
            "certificate_sha256": signature["path"][0]["sha256"],
            "crl_sha256": digest(&without),
        }]);
        (serde_json::Value::from(of_signer), expected)
    };
    // Supplied: used, and nothing is asked, though the source holds good.crl.
    let mut source = Counted(std::fs::read(base.join("good.crl")).unwrap(), 0);
    let (code, report) = run(Some("crl-root-no-next-update-aki.crl"), &mut source);
    assert_eq!(code, 0, "{report}");
    assert_eq!(source.1, 0);
    let (warnings, expected) = of_signer(&report);
    assert_eq!(warnings, expected);
    // Retrieved: asked once, and the source's CRL decides.
    let mut source = Counted(without.clone(), 0);
    let (code, report) = run(None, &mut source);
    assert_eq!(code, 0, "{report}");
    assert_eq!(source.1, 1);
    let (warnings, expected) = of_signer(&report);
    assert_eq!(warnings, expected);
}

/// PR #64: the unusable-CRL list beside other evidence. On the `path`
/// chain whose root CRL is not yet valid, an unknown status names the signer
/// without a CRL and the issuer whose CRL a source could replace; a source
/// answering both points completes the path.
#[test]
fn crl_unknown_status_names_a_missing_and_a_replaceable_crl() {
    struct Points(Vec<(&'static str, Vec<u8>)>, Vec<String>);
    impl rssig_engine::retrieval::CrlSource for Points {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(rssig_engine::retrieval::fetch_each(request, |url, _| {
                self.1.push(url.to_owned());
                let (_, bytes) = self.0.iter().find(|(known, _)| *known == url).unwrap();
                Ok(rssig_engine::retrieval::SourcedCrl::new(bytes.clone()))
            }))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let args = |fetch: bool| {
        let mut args: Vec<String> = [
            "rssig",
            "verify",
            "--no-system-roots",
            "--roots",
            &path("path-root.der"),
            "--time",
            "1800000000",
            "--crl",
            &path("path-root-not-yet-valid.crl"),
        ]
        .map(str::to_owned)
        .to_vec();
        if fetch {
            args.push("--fetch-crls".to_owned());
        }
        args.push(path("crl-chain-crl-dp.exe"));
        args
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        rssig::cli::run_with_writers(args(false), &mut out, &mut err).unwrap(),
        1
    );
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let details = &report["results"][0]["error"]["details"];
    assert_eq!(report["results"][0]["error"]["code"], "revocation_unknown");
    let sha = |key: &str| -> Vec<String> {
        details[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["sha256"].as_str().unwrap().to_owned())
            .collect()
    };
    let leaf = "53af4ab427625a14a3f148cb35f101dd2c79725123085d301dec3df57dc419a1";
    let issuer = "8dc7731929354e18379fa5f78b071548885ed9f2bb12aded834dddfb44815fbb";
    assert_eq!(sha("certificates_without_crl"), [leaf]);
    assert_eq!(sha("certificates_with_replaceable_crl"), [issuer]);
    assert_eq!(details["unusable_crl"]["code"], "crl_not_yet_valid");

    let mut source = Points(
        vec![
            (
                "http://crl.invalid/sec10-a.crl",
                std::fs::read(base.join("crl-issuer-idp-match.crl")).unwrap(),
            ),
            (
                "http://crl.invalid/sec10-issuer.crl",
                std::fs::read(base.join("path-root.crl")).unwrap(),
            ),
        ],
        Vec::new(),
    );
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code =
        rssig::cli::run_with_crl_source(args(true), &mut out, &mut err, &mut source).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(code, 0, "{report}");
    assert_eq!(
        source.1,
        [
            "http://crl.invalid/sec10-a.crl",
            "http://crl.invalid/sec10-issuer.crl"
        ]
    );
}

/// CRL-047 (also the case
/// `crl-047-an-abort-beside-a-revoking-crl-leaves-the-result-unmarked`): a
/// definite result keeps its code after an abort, and is marked
/// `retrieval_aborted` (CRL-036) only when the abort cut retrieval short for
/// a certificate the result names; a revocation names none.
#[test]
fn crl_fetch_an_abort_beside_a_revoking_crl_leaves_the_result_unmarked() {
    use rssig_engine::domain::CrlSourceErrorKind;
    use rssig_engine::retrieval::{CrlRequest, CrlResponse, CrlSource, CrlSourceError, SourcedCrl};
    // The signer gets a CRL revoking it and an abort in the same response.
    struct RevokesAndAborts(Vec<u8>, bool);
    impl CrlSource for RevokesAndAborts {
        fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            if sha256_hex(request.certificate) != DISCOVERY_SIGNER {
                return Ok(CrlResponse::new());
            }
            self.1 = true;
            Ok(CrlResponse::new()
                .with_crl(SourcedCrl::new(self.0.clone()))
                .with_failure(CrlSourceError::new(CrlSourceErrorKind::Abort, "stop")))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut source = RevokesAndAborts(std::fs::read(base.join("revoked.crl")).unwrap(), false);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status =
        rssig::cli::run_with_crl_source(discovery_args(), &mut out, &mut err, &mut source).unwrap();
    assert!(source.1, "{STALE_SIGNER}");
    assert_eq!(status, 1);
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let error = &report["results"][0]["error"];
    assert_eq!(error["code"], "certificate_revoked", "{error}");
    assert!(
        error["details"].get("retrieval_aborted").is_none(),
        "{error}"
    );
    // The abort was recorded: the source did abort.
    let aborted = error["details"]["crl_retrieval"]["failures"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["source_error"] == "abort");
    assert!(aborted, "{error}");
}

/// CRL-052 (owner answer in PR #130): a current CRL that marks its cRLNumber
/// critical and lists the signer is no definite revocation. Alone it is a
/// replaceable `invalid_crl`, so `--fetch-crls` asks the source, and the
/// issuer's newer usable CRL, which leaves the signer out, decides, as
/// OpenSSL's store lookup and Bouncy Castle's fetch would.
#[test]
fn crl_052_a_source_replaces_a_crl_with_a_critical_crl_number_that_lists_the_signer() {
    struct Source(Vec<u8>, Vec<String>);
    impl rssig_engine::retrieval::CrlSource for Source {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(rssig_engine::retrieval::fetch_each(request, |url, _| {
                self.1.push(url.to_owned());
                Ok(rssig_engine::retrieval::SourcedCrl::new(self.0.clone()))
            }))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let args = |crl: &str, fetch: bool| {
        let mut args = vec![
            "rssig".to_owned(),
            "verify".to_owned(),
            "--no-system-roots".to_owned(),
            "--roots".to_owned(),
            path("root.der"),
            "--crl".to_owned(),
            path(crl),
            "--time".to_owned(),
            "1800000000".to_owned(),
        ];
        if fetch {
            args.push("--fetch-crls".to_owned());
        }
        args.push(path("good-crl-discovery.exe"));
        args
    };
    let run = |crl: &str, fetch: bool, source: &mut Source| {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code =
            rssig::cli::run_with_crl_source(args(crl, fetch), &mut out, &mut err, source).unwrap();
        (
            code,
            serde_json::from_slice::<serde_json::Value>(&out).unwrap(),
        )
    };
    // Each fixture lists the signer (serial 2): the cases rest on the
    // listing, which revoked definitely before CRL-052.
    let signer_listed = |name: &str| {
        let bytes = std::fs::read(base.join(name)).unwrap();
        let crl =
            <x509_cert::crl::CertificateList as x509_cert::der::Decode>::from_der(&bytes).unwrap();
        crl.tbs_cert_list
            .revoked_certificates
            .iter()
            .flatten()
            .any(|entry| entry.serial_number.as_bytes() == [2])
    };
    // With or without nextUpdate (CRL-016), the listing does not revoke alone.
    for crl in [
        "crl-root-critical-crl-number-revoked.crl",
        "crl-root-critical-crl-number-no-next-update-revoked.crl",
    ] {
        assert!(signer_listed(crl), "{crl}");
        let mut source = Source(std::fs::read(base.join("good.crl")).unwrap(), Vec::new());
        let (code, report) = run(crl, false, &mut source);
        assert_eq!(code, 1, "{crl}: {report}");
        let error = &report["results"][0]["error"];
        assert_eq!(error["code"], "invalid_crl", "{crl}");
        assert_eq!(error["details"]["reason"], "unknown_critical_extension");
        assert!(source.1.is_empty());
        let (code, report) = run(crl, true, &mut source);
        assert_eq!(code, 0, "{crl}: {report}");
        assert_eq!(source.1, ["http://crl.example.invalid/test.crl"]);
    }
}

/// CRL-060: a CRL that repeats an extension and lists the signer revoked
/// definitely before it. It is now unusable, as CRL-052's is (owner's answer,
/// 2026-12-09): alone it is a replaceable `invalid_crl`, and with
/// `--fetch-crls` a source's newer usable CRL that omits the signer decides,
/// so the file verifies.
#[test]
fn crl_060_a_source_replaces_a_crl_that_repeats_an_extension_and_lists_the_signer() {
    struct Source(Vec<u8>, Vec<String>);
    impl rssig_engine::retrieval::CrlSource for Source {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(rssig_engine::retrieval::fetch_each(request, |url, _| {
                self.1.push(url.to_owned());
                Ok(rssig_engine::retrieval::SourcedCrl::new(self.0.clone()))
            }))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let crl = "crl-root-repeated-crl-number-revoked.crl";
    let listed = std::fs::read(base.join(crl)).unwrap();
    let parsed =
        <x509_cert::crl::CertificateList as x509_cert::der::Decode>::from_der(&listed).unwrap();
    assert!(
        parsed
            .tbs_cert_list
            .revoked_certificates
            .iter()
            .flatten()
            .any(|entry| entry.serial_number.as_bytes() == [2])
    );
    let run = |fetch: bool, source: &mut Source| {
        let mut args = vec![
            "rssig".to_owned(),
            "verify".to_owned(),
            "--no-system-roots".to_owned(),
            "--roots".to_owned(),
            path("root.der"),
            "--crl".to_owned(),
            path(crl),
            "--time".to_owned(),
            "1800000000".to_owned(),
        ];
        if fetch {
            args.push("--fetch-crls".to_owned());
        }
        args.push(path("good-crl-discovery.exe"));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = rssig::cli::run_with_crl_source(args, &mut out, &mut err, source).unwrap();
        (
            code,
            serde_json::from_slice::<serde_json::Value>(&out).unwrap(),
        )
    };
    let mut source = Source(std::fs::read(base.join("good.crl")).unwrap(), Vec::new());
    let (code, report) = run(false, &mut source);
    assert_eq!(code, 1, "{report}");
    let error = &report["results"][0]["error"];
    assert_eq!(error["code"], "invalid_crl");
    assert_eq!(error["details"]["failure"], "repeated_extension");
    assert!(source.1.is_empty());
    let (code, report) = run(true, &mut source);
    assert_eq!(code, 0, "{report}");
    assert_eq!(source.1, ["http://crl.example.invalid/test.crl"]);
}

/// CRL-062: a source built on `fetch_each` fetches a CRL of the issuer as
/// the second body over the cap (the fixture is the revoking CRL of another
/// signer: what it lists does not matter, its envelope is what is read). `fetch_each` reports it as a failure without
/// its bytes (CRL-046) and keeps what its envelope claims, so the issuer's good
/// CRL, fetched for the third point, does not decide the status good. Both
/// over-cap bodies are reported as before, each under its point, and neither is
/// an artifact.
#[test]
fn crl_062_a_later_over_cap_body_of_a_fetch_each_source_leaves_the_status_unknown() {
    struct Source(std::collections::BTreeMap<String, Vec<u8>>);
    impl rssig_engine::retrieval::CrlSource for Source {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            Ok(rssig_engine::retrieval::fetch_each(request, |url, _| {
                Ok(rssig_engine::retrieval::SourcedCrl::new(
                    self.0[url].clone(),
                ))
            }))
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let over = rssig_engine::retrieval::MAX_CRL_BYTES + 1;
    let padded = |name: &str| {
        let mut bytes = std::fs::read(base.join(name)).unwrap();
        bytes.resize(over, 0);
        bytes
    };
    let (c, d, e) = (
        "http://crl.invalid/sec10-c.crl",
        "http://crl.invalid/sec10-d.crl",
        "http://crl.invalid/sec10-e.crl",
    );
    let args = [
        "rssig".to_owned(),
        "verify".to_owned(),
        "--no-system-roots".to_owned(),
        "--roots".to_owned(),
        path("path-root.der"),
        "--time".to_owned(),
        "1800000000".to_owned(),
        "--crl".to_owned(),
        path("path-root.crl"),
        "--fetch-crls".to_owned(),
        path("crl-leaf-crl-dp-multi.exe"),
    ];
    let run = |revoking: &str| {
        let mut source = Source(
            [
                (c, padded("root.der")),
                (d, padded(revoking)),
                (
                    e,
                    std::fs::read(base.join("crl-issuer-idp-second-point.crl")).unwrap(),
                ),
            ]
            .into_iter()
            .map(|(url, bytes)| (url.to_owned(), bytes))
            .collect(),
        );
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code =
            rssig::cli::run_with_crl_source(args.clone(), &mut out, &mut err, &mut source).unwrap();
        (
            code,
            serde_json::from_slice::<serde_json::Value>(&out).unwrap(),
        )
    };
    let (code, report) = run("crl-issuer-extension-oid-padded-revoked.crl");
    assert_eq!(code, 1, "{report}");
    let error = &report["results"][0]["error"];
    assert_eq!(error["code"], "revocation_unknown", "{error}");
    let retrieval = &error["details"]["crl_retrieval"];
    // The good CRL of the third point is the only artifact.
    let artifacts = retrieval["artifacts"].as_array().unwrap();
    assert_eq!(artifacts.len(), 1, "{retrieval}");
    assert_eq!(artifacts[0]["url"], e);
    // Each over-cap body is a failure under its point, as before: the second
    // as `fetch_each` reports it, listed first as a source's failures are, and
    // the first as the engine reports a body over the cap.
    let failures: Vec<_> = retrieval["failures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["url"].as_str().unwrap(), f["code"].as_str().unwrap()))
        .collect();
    assert_eq!(
        failures,
        [(d, "crl_fetch_failed"), (c, "resource_limit_exceeded")],
        "{retrieval}"
    );
    // The same response with the later body older than the good CRL, or of
    // another issuer (including one naming the issuer with a no-break space,
    // U+00A0, which CRL-041 keeps apart: CRL-T127, owner "4 A"), leaves the
    // status good: it only holds against a CRL it could supersede.
    for body in [
        "crl-issuer-extension-oid-padded-older.crl",
        "crl-issuer-extension-oid-padded-other-issuer.crl",
        "crl-issuer-extension-oid-padded-nbsp-issuer.crl",
    ] {
        let (code, report) = run(body);
        assert_eq!(code, 0, "{body}: {report}");
    }
}
