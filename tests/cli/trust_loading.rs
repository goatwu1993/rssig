//! TRUST-T001 loading failures are configuration errors, not verification verdicts.
use super::support::*;
use x509_cert::der::Decode;

fn rejected(file: &str, flag: &str, fragment: &str) {
    let path = |name: &str| format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = rssig::cli::run_with_writers(
        [
            "rssig",
            "verify",
            "--no-system-roots",
            "--time",
            "1800000000",
            "--roots",
            &path("root.der"),
            "--crl",
            &path("good.crl"),
            flag,
            &path(file),
            &path("good-pe64.exe"),
        ],
        &mut stdout,
        &mut stderr,
    )
    .unwrap();
    assert_eq!(code, 2, "{file}: {}", String::from_utf8_lossy(&stdout));
    assert!(stdout.is_empty());
    let stderr = String::from_utf8(stderr).unwrap();
    assert!(stderr.starts_with("error:"), "{stderr}");
    assert!(stderr.contains(file), "{stderr}");
    // Each cause is printed once, not repeated through the error's source chain.
    assert_eq!(stderr.matches(fragment).count(), 1, "{stderr}");
}

/// PATH-033 (ALG-T008): a configured root or a supplied CRL with an OID that is
/// no DER OID, a padded arc (`55 1d 80 0f`, which const-oid prints as keyUsage),
/// is refused when it is loaded.
#[test]
fn a_root_or_crl_with_a_padded_oid_is_refused() {
    for (file, flag) in [
        ("bad-root-extension-oid-padded.der", "--roots"),
        ("crl-root-extension-oid-padded.crl", "--crl"),
    ] {
        rejected(file, flag, "malformed OID");
    }
}

#[test]
fn unsupported_anchor_is_not_silently_excluded() {
    let bytes = include_bytes!("../fixtures/root-unsupported.der");
    // Isolate anchor conversion, not malformed X.509 input: the root
    // decodes, and the engine refuses it at its anchor reading (rssig's path
    // builder, PATH-011), as webpki, which the path differential compares on
    // every root loaded, also does.
    x509_cert::Certificate::from_der(bytes).unwrap();
    assert_eq!(
        rssig_engine::TrustStore::default()
            .add_roots(bytes)
            .unwrap_err()
            .code(),
        rssig_engine::TrustLoadErrorCode::UnsupportedAnchor
    );
    assert!(
        webpki::anchor_from_trusted_cert(&rustls_pki_types::CertificateDer::from(bytes.as_slice()))
            .is_err()
    );
    rejected(
        "root-unsupported.der",
        "--roots",
        "unsupported trust anchor",
    );
    rejected("root-bundle-unsupported.pem", "--roots", "entry 2");
}

#[test]
fn mixed_and_trailing_root_input_is_rejected() {
    for (file, entry) in [
        ("root-bundle-invalid.pem", "entry 2"),
        ("root-bundle-invalid-first.pem", "entry 1"),
        ("root-bundle-trailing.pem", "entry 2"),
        ("root-bundle-truncated.pem", "entry 2"),
    ] {
        rejected(file, "--roots", entry);
    }
}

#[test]
fn mixed_and_trailing_crl_input_is_rejected() {
    for (file, entry) in [
        ("crl-bundle-invalid.pem", "entry 2"),
        ("crl-bundle-invalid-first.pem", "entry 1"),
        ("crl-bundle-trailing.pem", "entry 2"),
    ] {
        rejected(file, "--crl", entry);
    }
}

#[test]
fn empty_and_wrong_label_inputs_are_rejected() {
    for flag in ["--roots", "--crl"] {
        rejected("trust-empty.pem", flag, "empty trust input");
    }
    rejected(
        "crl-bundle-good.pem",
        "--roots",
        "expected CERTIFICATE PEM label",
    );
    rejected(
        "root-bundle-good.pem",
        "--crl",
        "expected X509 CRL PEM label",
    );
}

fn loaded(root: &str, crl: &str) -> Output {
    run_fixture(
        "good-pe64.exe",
        &[
            "verify",
            "--no-system-roots",
            "--time",
            "1800000000",
            "--roots",
            root,
            "--crl",
            crl,
        ],
    )
}

#[test]
fn valid_pem_and_duplicates_preserve_exact_reports() {
    let baseline = loaded("fixtures/root.der", "fixtures/good.crl");
    expect_success(&baseline);
    for (root, crl) in [
        (
            "fixtures/root-bundle-good.pem",
            "fixtures/crl-bundle-good.pem",
        ),
        (
            "fixtures/root-bundle-duplicate.pem",
            "fixtures/crl-bundle-duplicate.pem",
        ),
        ("fixtures/root-bundle-whitespace.pem", "fixtures/good.crl"),
    ] {
        let out = loaded(root, crl);
        expect_success(&out);
        assert_eq!(out.json, baseline.json);
        let sig = &out.json["results"][0]["signatures"][0];
        assert_eq!(sig["chain_trusted"], true);
        assert_eq!(sig["revocation_checked"], true);
        let crls = sig["trust"]["revocation"]["crls"].as_array().unwrap();
        assert_eq!(crls.len(), 1);
        assert_eq!(crls[0]["role"], "supplied");
        assert!(crls[0].get("signature_verified").is_none());
        assert_eq!(
            out.success().signatures[0]
                .trust
                .as_ref()
                .unwrap()
                .revocation
                .crls
                .len(),
            1
        );
    }
}

#[test]
fn crl_loading_does_not_authenticate_it() {
    let out = loaded("fixtures/root.der", "fixtures/crl-bundle-forged.pem");
    assert_eq!(out.exit_code, 1);
    assert_eq!(
        out.json["results"][0]["error"]["code"],
        "invalid_crl_signature"
    );
    assert_eq!(out.json["results"][0]["error"]["stage"], "revocation");
}

#[test]
fn empty_store_remains_untrusted() {
    let out = run_fixture(
        "good-pe64.exe",
        &[
            "verify",
            "--no-system-roots",
            "--time",
            "1800000000",
            "--crl",
            "fixtures/good.crl",
        ],
    );
    assert_eq!(out.exit_code, 1);
    assert_eq!(out.json["results"][0]["error"]["code"], "untrusted_root");
    assert_eq!(
        out.json["results"][0]["error"]["stage"],
        "certificate_chain"
    );
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// `file`, given with `flag`, stops the command (`rejected`) at `entry`, or
/// as empty input when there is none. The library's code and position for
/// each of these fixtures are pinned in `engine/tests/trust_loading.rs`
/// (`each_refused_trust_input_reports_its_code_and_entry`).
fn refused(file: &str, flag: &str, entry: Option<usize>) {
    let fragment = match entry {
        Some(entry) => format!("entry {entry}"),
        None => "empty trust input".to_owned(),
    };
    rejected(file, flag, &fragment);
}

/// The lines of a PEM file that are not markers.
fn body_lines(pem: &[u8]) -> Vec<&str> {
    std::str::from_utf8(pem)
        .unwrap()
        .lines()
        .filter(|line| !line.contains("-----"))
        .collect()
}

/// TRUST-002 (TRUST-T004): a body that is not Base64, text before the first
/// block or between two blocks, and a byte after a DER root or CRL refuse
/// the input. Text before the first block makes it DER, which then fails
/// to decode, at entry 1. Each fixture is the good input with that one
/// change, checked here, so it fails for the reason its case names.
#[test]
fn bad_base64_text_around_blocks_and_bytes_after_der_are_refused() {
    for (kind, flag, der, pem) in [
        ("root", "--roots", "root.der", "root-bundle-good.pem"),
        ("crl", "--crl", "good.crl", "crl-bundle-good.pem"),
    ] {
        let (der, pem) = (fixture_bytes(der), fixture_bytes(pem));
        let bad = fixture_bytes(&format!("{kind}-bundle-bad-base64.pem"));
        assert_eq!(bad.len(), pem.len());
        let changed: Vec<_> = (0..pem.len()).filter(|&i| bad[i] != pem[i]).collect();
        assert_eq!(changed.len(), 1);
        assert_eq!(bad[changed[0]], b'!');
        assert_eq!(
            fixture_bytes(&format!("{kind}-bundle-preamble.pem")),
            [b"preamble\n".as_slice(), &pem].concat()
        );
        assert_eq!(
            fixture_bytes(&format!("{kind}-bundle-between.pem")),
            [pem.as_slice(), b"between\n", &pem].concat()
        );
        let trailing = match kind {
            "root" => "root-trailing.der",
            _ => "crl-trailing.crl",
        };
        assert_eq!(fixture_bytes(trailing), [der.as_slice(), b"\n"].concat());
        for (file, entry) in [
            (format!("{kind}-bundle-bad-base64.pem"), 1),
            (format!("{kind}-bundle-preamble.pem"), 1),
            (format!("{kind}-bundle-between.pem"), 2),
            (trailing.to_owned(), 1),
        ] {
            refused(&file, flag, Some(entry));
        }
    }
}

/// TRUST-002 and TRUST-006 as they stand until TRUST-T005 decides them, for
/// roots and CRLs: a body wrapped at 76 columns, whitespace after a
/// `-----BEGIN` marker and on a body line, leading or trailing, are refused.
/// (A space after an `-----END` marker loads:
/// `a_space_after_an_end_marker_loads_the_block`.)
#[test]
fn a_76_column_body_and_whitespace_after_begin_or_in_a_body_are_refused() {
    for (kind, flag) in [("root", "--roots"), ("crl", "--crl")] {
        let good = fixture_bytes(&format!("{kind}-bundle-good.pem"));
        let wide = fixture_bytes(&format!("{kind}-bundle-76.pem"));
        let lines = body_lines(&wide);
        assert_eq!(lines.concat(), body_lines(&good).concat());
        assert!(lines.len() > 1, "{kind}: one line is no width");
        assert!(lines[..lines.len() - 1].iter().all(|l| l.len() == 76));
        refused(&format!("{kind}-bundle-76.pem"), flag, Some(1));
    }
    for (kind, flag) in [("root", "--roots"), ("crl", "--crl")] {
        let good = fixture_bytes(&format!("{kind}-bundle-good.pem"));
        let begin = good.iter().position(|&b| b == b'\n').unwrap();
        for (name, at) in [
            ("begin-space", begin),
            ("body-leading-space", begin + 1),
            ("body-trailing-space", begin + 1 + 64),
        ] {
            let file = format!("{kind}-bundle-{name}.pem");
            assert_eq!(
                fixture_bytes(&file),
                [&good[..at], b" ", &good[at..]].concat(),
                "{file}"
            );
            refused(&file, flag, Some(1));
        }
    }
}

/// TRUST-006 as it stands until TRUST-T005 decides it: whitespace before a
/// `-----BEGIN` marker on its line loads the block. The indented block is
/// `root.der`, after `path-other-root.der`, which anchors nothing here, so a
/// reader that skipped the indented block would leave the chain untrusted.
#[test]
fn whitespace_before_a_begin_marker_loads_the_block() {
    let good = fixture_bytes("root-bundle-good.pem");
    let indented = fixture_bytes("root-bundle-indented.pem");
    let (first, rest) = indented.split_at(indented.len() - good.len() - 2);
    assert_eq!(rest, [b" \t".as_slice(), &good].concat());
    let (label, der) = x509_cert::der::pem::decode_vec(first).unwrap();
    assert_eq!(
        (label, der),
        ("CERTIFICATE", fixture_bytes("path-other-root.der"))
    );
    let alone = loaded("fixtures/path-other-root.der", "fixtures/good.crl");
    assert_eq!(alone.exit_code, 1);
    assert_eq!(alone.json["results"][0]["error"]["code"], "untrusted_root");
    let out = loaded("fixtures/root-bundle-indented.pem", "fixtures/good.crl");
    expect_success(&out);
    assert_eq!(
        out.json["results"][0]["signatures"][0]["chain_trusted"],
        true
    );
}

/// TRUST-006 as it stands until TRUST-T005 decides it: a space after the
/// first block's `-----END` marker loads that block. The spaced block is the
/// one the result needs: after it come `path-other-root.der`, which alone
/// leaves the chain untrusted, and `path-issuer.crl`, which alone leaves the
/// revocation unknown (`path-001-other-root-alone-leaves-the-chain-untrusted`,
/// `crl-001-another-issuers-crl-alone-leaves-revocation-unknown`).
#[test]
fn a_space_after_an_end_marker_loads_the_block() {
    for (kind, second) in [("root", "path-other-root.der"), ("crl", "path-issuer.crl")] {
        let good = fixture_bytes(&format!("{kind}-bundle-good.pem"));
        let spaced = fixture_bytes(&format!("{kind}-bundle-end-space.pem"));
        let end = good.len() - 1;
        assert_eq!(spaced[..=end], [&good[..end], b" "].concat(), "{kind}");
        // The block after it is the control fixture, which alone does not
        // give this result.
        let after = x509_cert::der::pem::decode_vec(spaced[end + 1..].trim_ascii()).unwrap();
        let label = if kind == "root" {
            "CERTIFICATE"
        } else {
            "X509 CRL"
        };
        assert_eq!(after, (label, fixture_bytes(second)), "{kind}");
    }
    let alone = loaded("fixtures/root.der", "fixtures/path-issuer.crl");
    assert_eq!(alone.exit_code, 1);
    assert_eq!(
        alone.json["results"][0]["error"]["code"],
        "revocation_unknown"
    );
    let out = loaded(
        "fixtures/root-bundle-end-space.pem",
        "fixtures/crl-bundle-end-space.pem",
    );
    expect_success(&out);
    let sig = &out.json["results"][0]["signatures"][0];
    assert_eq!(sig["chain_trusted"], true);
    assert_eq!(sig["trust"]["revocation"]["status"], "good");
}

/// TRUST-004 (TRUST-T004): a file of ASCII whitespace alone is refused as
/// an empty one is, with no entry position.
#[test]
fn a_whitespace_only_input_is_refused_as_empty() {
    let bytes = fixture_bytes("trust-whitespace.pem");
    assert!(!bytes.is_empty() && bytes.iter().all(u8::is_ascii_whitespace));
    for flag in ["--roots", "--crl"] {
        refused("trust-whitespace.pem", flag, None);
    }
}

/// TRUST-003 (TRUST-T004): a version 1 root, `root.der` with no version
/// field and no extensions, is read for its name and key and anchors the
/// chain; the report shows it as version 1.
#[test]
fn a_version_1_root_is_loaded_and_anchors_the_chain() {
    let root = fixture_certificate("root-v1.der");
    assert_eq!(
        root.tbs_certificate.version,
        x509_cert::certificate::Version::V1
    );
    assert!(root.tbs_certificate.extensions.is_none());
    assert_eq!(
        root.tbs_certificate.subject_public_key_info,
        fixture_certificate("root.der")
            .tbs_certificate
            .subject_public_key_info
    );
    let out = loaded("fixtures/root-v1.der", "fixtures/good.crl");
    expect_success(&out);
    let trust = &out.json["results"][0]["signatures"][0]["trust"];
    assert_eq!(
        out.json["results"][0]["signatures"][0]["chain_trusted"],
        true
    );
    assert_eq!(trust["chain"][1]["version"], 1);
    assert_eq!(trust["revocation"]["status"], "good");
}

/// TRUST-003 (TRUST-T004): roots that decode as X.509 but break the path
/// builder's reading are refused at load as `UnsupportedAnchor`: a version
/// 3 root that carries an issuerUniqueID, one that repeats BasicConstraints
/// (an extension the builder remembers, PATH-014) and a version-less one
/// that keeps its extensions after its key. Each is `root.der` with that one
/// change, and decodes, so the refusal is the anchor reading's.
#[test]
fn roots_the_builder_cannot_read_are_refused_at_load() {
    use x509_cert::certificate::Version;
    let good = fixture_certificate("root.der").tbs_certificate;
    let unique = fixture_certificate("root-unique-id.der").tbs_certificate;
    assert!(unique.issuer_unique_id.is_some() && unique.version == Version::V3);
    assert_eq!(unique.extensions, good.extensions);
    let repeated = fixture_certificate("root-duplicate-extension.der").tbs_certificate;
    let extensions = repeated.extensions.unwrap();
    let basic = |e: &&x509_cert::ext::Extension| e.extn_id.to_string() == "2.5.29.19";
    assert_eq!(extensions.iter().filter(basic).count(), 2);
    assert_eq!(extensions[..3], good.extensions.clone().unwrap()[..]);
    let versionless = fixture_certificate("root-v1-extensions.der").tbs_certificate;
    assert_eq!(versionless.version, Version::V1);
    assert_eq!(versionless.extensions, good.extensions);
    for file in [
        "root-unique-id.der",
        "root-duplicate-extension.der",
        "root-v1-extensions.der",
    ] {
        refused(file, "--roots", Some(1));
        rejected(file, "--roots", "unsupported trust anchor");
    }
}

/// TRUST-007 (TRUST-T004): a repeat spends none of the CLI's limits on the
/// loaded store. 63 files of 66 copies of `root.der` are 4158 roots read,
/// over the 4096 the CLI loads, and 65 copies of `good.crl` are over its 64
/// CRLs; each repeat is loaded once, and the report is that of one root and
/// one CRL. (The 32 MiB of retained DER cannot be reached through repeats
/// without first spending the 32 MiB the CLI reads:
/// `repeats_still_spend_the_bytes_read`.)
#[test]
fn repeats_spend_none_of_the_loaded_store_limits() {
    let count = |file: &str, label: &str| {
        let text = String::from_utf8(fixture_bytes(file)).unwrap();
        let block = String::from_utf8(fixture_bytes(&format!("{label}-bundle-good.pem"))).unwrap();
        assert_eq!(text.len() % block.len(), 0);
        assert_eq!(text, block.repeat(text.len() / block.len()));
        text.len() / block.len()
    };
    let roots = count("root-bundle-duplicate-66.pem", "root");
    let crls = count("crl-bundle-duplicate-65.pem", "crl");
    // The limits are those of `the_loaded_trust_store_is_bounded_before_verification`
    // (`tests/cli/host_limits.rs`) and `the_loaded_store_bounds_are_inclusive`;
    // `the_repeat_case_reads_past_the_loaded_store_limits` (`src/cli/limits.rs`)
    // checks the case against the constants themselves.
    assert!(63 * roots > 4096 && crls > 64);
    let mut args = vec!["verify", "--no-system-roots", "--time", "1800000000"];
    for _ in 0..63 {
        args.extend(["--roots", "fixtures/root-bundle-duplicate-66.pem"]);
    }
    args.extend(["--crl", "fixtures/crl-bundle-duplicate-65.pem"]);
    let out = run_fixture("good-pe64.exe", &args);
    expect_success(&out);
    assert_eq!(
        out.json,
        loaded("fixtures/root.der", "fixtures/good.crl").json
    );
}

/// TRUST-007 (TRUST-T004): the bytes the CLI reads for roots and CRLs, at
/// most 32 MiB across every file, count a repeat's bytes too. A file of one
/// root and whitespace to 8 MiB (the most one file may hold) loads four
/// times, one root retained; a fifth read finds no budget left. It runs with
/// `--no-revocation` and no local CRL: a CRL file's bytes come out of the
/// same budget, and revocation is not what it pins.
#[test]
fn repeats_still_spend_the_bytes_read() {
    const FILE: usize = 8 * 1024 * 1024;
    let mut bytes = fixture_bytes("root-bundle-good.pem");
    bytes.resize(FILE, b'\n');
    let scratch = Scratch::new("trust-repeat-budget");
    let path = scratch.0.join("root.pem");
    std::fs::write(&path, &bytes).unwrap();
    let path_text = path.to_str().unwrap().to_owned();
    let run = |times: usize| {
        let mut args = vec![
            "rssig".to_owned(),
            "verify".into(),
            "--no-system-roots".into(),
            "--no-revocation".into(),
            "--time".into(),
            "1800000000".into(),
        ];
        for _ in 0..times {
            args.extend(["--roots".to_owned(), path_text.clone()]);
        }
        args.push(format!(
            "{}/tests/fixtures/good-pe64.exe",
            env!("CARGO_MANIFEST_DIR")
        ));
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = rssig::cli::run_with_writers(args, &mut stdout, &mut stderr).unwrap();
        (code, stdout, String::from_utf8(stderr).unwrap())
    };
    let four = run(4);
    let five = run(5);
    assert_eq!(four.0, 0, "{}", four.2);
    let json: serde_json::Value = serde_json::from_slice(&four.1).unwrap();
    assert_eq!(json["results"][0]["signatures"][0]["chain_trusted"], true);
    assert_eq!(five.0, 2);
    assert!(five.1.is_empty());
    assert!(five.2.starts_with("error:"), "{}", five.2);
    assert!(
        five.2
            .contains("root/CRL input exceeds host byte budget (0 bytes available)"),
        "{}",
        five.2
    );
}

/// TRUST-005 (TRUST-T004): an operating-system root listing with an error
/// stops `verify` with exit 2 before any file is verified: nothing on
/// stdout, and no fallback to the roots it returned or to integrity-only.
/// So does an empty listing, and one with a root that does not load. The
/// listing is injected through `Host::with_system_roots`; the CLI hands it,
/// as it does the built-in one, to `TrustStore::from_system_roots` at one
/// call site. A listing that loads is used, so each failure is the listing's.
#[test]
fn a_failing_system_root_enumeration_stops_the_cli() {
    let root = fixture_bytes("root.der");
    let run = |roots: Vec<Vec<u8>>, errors: Vec<String>| {
        let listing = || (roots.clone(), errors.clone());
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let path = |name: &str| format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        let code = rssig::cli::run_with_host(
            [
                "rssig".to_owned(),
                "verify".into(),
                "--time".into(),
                "1800000000".into(),
                "--crl".into(),
                path("good.crl"),
                path("good-pe64.exe"),
            ],
            &mut stdout,
            &mut stderr,
            rssig::cli::Host::new().with_system_roots(&listing),
        )
        .unwrap();
        (code, stdout, String::from_utf8(stderr).unwrap())
    };
    let (code, stdout, stderr) = run(vec![root.clone()], Vec::new());
    assert_eq!(code, 0, "{stderr}");
    let json: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(json["results"][0]["signatures"][0]["chain_trusted"], true);
    for (roots, errors, fragments) in [
        (
            vec![root.clone()],
            vec!["injected enumeration failure".to_owned()],
            &[
                "system root enumeration failed",
                "1 returned certificates discarded",
                "injected enumeration failure",
            ][..],
        ),
        (Vec::new(), Vec::new(), &["empty system root store"][..]),
        (
            vec![root.clone(), vec![0x30, 0]],
            Vec::new(),
            &["entry 2"][..],
        ),
    ] {
        let (code, stdout, stderr) = run(roots, errors);
        assert_eq!(code, 2, "{stderr}");
        assert!(stdout.is_empty());
        assert!(stderr.starts_with("error:"), "{stderr}");
        for fragment in fragments {
            assert_eq!(stderr.matches(fragment).count(), 1, "{stderr}");
        }
    }
}

/// TRUST-005 (TRUST-T004): an injected system-root listing is called only
/// when `verify` uses system roots, never with `--no-system-roots` or
/// `--integrity-only` (`Host::system_roots`). A listing that fails would
/// stop the command, so a call there would show as exit 2.
#[test]
fn a_system_root_listing_is_not_called_without_system_roots() {
    let path = |name: &str| format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let called = std::cell::Cell::new(0);
    let listing = || {
        called.set(called.get() + 1);
        (Vec::new(), vec!["listing called".to_owned()])
    };
    for flags in [
        vec!["--no-system-roots", "--roots", "ROOT", "--crl", "CRL"],
        vec!["--integrity-only"],
    ] {
        let (root, crl) = (path("root.der"), path("good.crl"));
        let mut args = vec!["rssig", "verify", "--time", "1800000000"];
        args.extend(flags.iter().map(|flag| match *flag {
            "ROOT" => root.as_str(),
            "CRL" => crl.as_str(),
            flag => flag,
        }));
        let input = path("good-pe64.exe");
        args.push(&input);
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = rssig::cli::run_with_host(
            args,
            &mut stdout,
            &mut stderr,
            rssig::cli::Host::new().with_system_roots(&listing),
        )
        .unwrap();
        assert_eq!(code, 0, "{flags:?}: {}", String::from_utf8_lossy(&stderr));
    }
    assert_eq!(called.get(), 0);
}
