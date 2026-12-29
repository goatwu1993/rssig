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
    loaded_with(root, crl, &[])
}

/// [`loaded`] with more arguments.
fn loaded_with(root: &str, crl: &str, more: &[&str]) -> Output {
    let arguments = [
        "verify",
        "--no-system-roots",
        "--time",
        "1800000000",
        "--roots",
        root,
        "--crl",
        crl,
    ];
    run_fixture("good-pe64.exe", &[&arguments, more].concat())
}

#[test]
fn valid_pem_and_duplicates_preserve_exact_reports() {
    // With the CRLs the store held, which a result lists when asked.
    let loaded = |root, crl| loaded_with(root, crl, &["--include", "crls"]);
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
        let result = &out.json["results"][0];
        let sig = &result["signatures"][0];
        assert_eq!(sig["verified"], true);
        assert_eq!(result["policy"]["trust"], "roots");
        assert_eq!(result["policy"]["revocation"], "crl");
        // The CRLs are the result's, not a signature's.
        assert!(sig.get("crls").is_none());
        let crls = result["crls"].as_array().unwrap();
        assert_eq!(crls.len(), 1);
        // A listed CRL is its SHA-256 and its PEM: it has no role and no
        // `signature_verified`.
        assert_eq!(crls[0]["sha256"], fixture_sha256("good.crl"));
        let members: Vec<_> = crls[0].as_object().unwrap().keys().collect();
        assert_eq!(members, ["pem", "sha256"]);
        assert_eq!(out.success().crls.len(), 1);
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

/// TRUST-009 (TRUST-T005, owner "1 A"), for roots and CRLs: a
/// body wrapped at 76 columns, at 40, on one line or in lines of differing
/// widths, and spaces and tabs after a `-----BEGIN` marker, on a line of
/// their own before the body or anywhere on a body line load, and the report
/// is the DER run's. Each fixture is checked to be the good input with that
/// one change, so it loads for the reason its case names.
#[test]
fn a_body_of_any_width_and_spaces_or_tabs_in_a_block_load_as_der_does() {
    let baseline = loaded("fixtures/root.der", "fixtures/good.crl");
    expect_success(&baseline);
    let run = |kind: &str, file: &str| {
        let file = format!("fixtures/{file}");
        if kind == "root" {
            loaded(&file, "fixtures/good.crl")
        } else {
            loaded("fixtures/root.der", &file)
        }
    };
    for kind in ["root", "crl"] {
        let good = fixture_bytes(&format!("{kind}-bundle-good.pem"));
        let wide = fixture_bytes(&format!("{kind}-bundle-76.pem"));
        let lines = body_lines(&wide);
        assert_eq!(lines.concat(), body_lines(&good).concat());
        assert!(lines.len() > 1, "{kind}: one line is no width");
        assert!(lines[..lines.len() - 1].iter().all(|l| l.len() == 76));
        assert_eq!(
            run(kind, &format!("{kind}-bundle-76.pem")).json,
            baseline.json
        );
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
            assert_eq!(run(kind, &file).json, baseline.json, "{file}");
        }
    }
    let good = fixture_bytes("root-bundle-good.pem");
    for (file, widths) in [
        ("root-bundle-40.pem", vec![40]),
        (
            "root-bundle-one-line.pem",
            vec![body_lines(&good).concat().len()],
        ),
        ("root-bundle-ragged.pem", vec![64, 50, 70, 13]),
    ] {
        let bytes = fixture_bytes(file);
        let lines = body_lines(&bytes);
        assert_eq!(lines.concat(), body_lines(&good).concat(), "{file}");
        for (line, width) in lines[..lines.len() - 1].iter().zip(widths.iter().cycle()) {
            assert_eq!(line.len(), *width, "{file}");
        }
        assert_eq!(run("root", file).json, baseline.json, "{file}");
    }
    let begin = good.iter().position(|&b| b == b'\n').unwrap();
    for (file, at, text) in [
        (
            "root-bundle-body-inner-space.pem",
            begin + 1 + 65 + 30,
            b" \t".as_slice(),
        ),
        ("root-bundle-begin-blank.pem", begin + 1, b" \t\n"),
    ] {
        assert_eq!(
            fixture_bytes(file),
            [&good[..at], text, &good[at..]].concat(),
            "{file}"
        );
        assert_eq!(run("root", file).json, baseline.json, "{file}");
    }
}

/// TRUST-006 (TRUST-T005): a `-----BEGIN` marker starts its line. One with a
/// space and a tab before it, first in the input or after a block, or on
/// the line of the block before's `-----END` marker, refuses the input at
/// its block. The indented block is `root.der`, after
/// `path-other-root.der`, which anchors nothing here, so the refusal is not
/// a chain that would have failed anyway.
#[test]
fn a_begin_marker_that_does_not_start_its_line_is_refused() {
    let good = fixture_bytes("root-bundle-good.pem");
    let other = fixture_bytes("path-other-root.der");
    let indented = fixture_bytes("root-bundle-indented.pem");
    let (first, rest) = indented.split_at(indented.len() - good.len() - 2);
    assert_eq!(rest, [b" \t".as_slice(), &good].concat());
    let (label, der) = x509_cert::der::pem::decode_vec(first).unwrap();
    assert_eq!((label, der), ("CERTIFICATE", other.clone()));
    let alone = loaded("fixtures/path-other-root.der", "fixtures/good.crl");
    assert_eq!(alone.exit_code, 1);
    assert_eq!(alone.json["results"][0]["error"]["code"], "untrusted_root");
    refused("root-bundle-indented.pem", "--roots", Some(2));
    assert_eq!(
        fixture_bytes("root-bundle-indented-first.pem"),
        [b" \t".as_slice(), &good].concat()
    );
    refused("root-bundle-indented-first.pem", "--roots", Some(1));
    let same_line = fixture_bytes("root-bundle-begin-after-end.pem");
    let (first, rest) = same_line.split_at(same_line.len() - good.len() - 1);
    assert_eq!(rest, [b" ".as_slice(), &good].concat());
    assert_eq!(
        x509_cert::der::pem::decode_vec(first).unwrap(),
        ("CERTIFICATE", other)
    );
    refused("root-bundle-begin-after-end.pem", "--roots", Some(2));
}

/// TRUST-009 (TRUST-T005): an empty line inside a body, a form feed on a
/// body line and a space before an `-----END` marker refuse the input.
/// Each fixture is `root-bundle-good.pem` with that one insertion.
#[test]
fn a_blank_body_line_a_form_feed_and_an_indented_end_marker_are_refused() {
    let good = fixture_bytes("root-bundle-good.pem");
    let begin = good.iter().position(|&b| b == b'\n').unwrap();
    let second = begin + 1 + 65;
    let end = good.len() - b"-----END CERTIFICATE-----\n".len();
    for (file, at, text) in [
        ("root-bundle-body-blank.pem", second, b"\n".as_slice()),
        ("root-bundle-body-formfeed.pem", second - 1, b"\x0c"),
        ("root-bundle-end-indented.pem", end, b" "),
    ] {
        assert_eq!(
            fixture_bytes(file),
            [&good[..at], text, &good[at..]].concat(),
            "{file}"
        );
        refused(file, "--roots", Some(1));
    }
}

/// TRUST-009: what OpenSSL refuses after a blank line before the body (it
/// then reads lines 64 bytes wide only, counting the spaces and tabs before
/// and among their characters, and no second such line) and a file of
/// bare-CR line endings, one line to OpenSSL, refuse the input, though
/// bc-java reads each. Each fixture is
/// checked to be the form its case names.
#[test]
fn after_a_blank_line_only_a_64_column_body_loads_and_a_bare_cr_ends_no_line() {
    let good = fixture_bytes("root-bundle-good.pem");
    let begin = good.iter().position(|&b| b == b'\n').unwrap() + 1;
    let blank = |pem: &[u8]| {
        let at = pem.iter().position(|&b| b == b'\n').unwrap() + 1;
        [&pem[..at], b" \t\n", &pem[at..]].concat()
    };
    assert_eq!(fixture_bytes("root-bundle-begin-blank.pem"), blank(&good));
    assert_eq!(
        fixture_bytes("root-bundle-begin-blank-76.pem"),
        blank(&fixture_bytes("root-bundle-76.pem"))
    );
    let second = begin + 65;
    assert_eq!(
        fixture_bytes("root-bundle-begin-blank-inner-space.pem"),
        blank(&[&good[..second + 30], b" ", &good[second + 30..]].concat())
    );
    assert_eq!(
        fixture_bytes("root-bundle-begin-two-blank.pem"),
        [&good[..begin], b"\n\n", &good[begin..]].concat()
    );
    let cr: Vec<u8> = good
        .iter()
        .map(|&b| if b == b'\n' { b'\r' } else { b })
        .collect();
    assert_eq!(fixture_bytes("root-bundle-cr.pem"), cr);
    for file in [
        "root-bundle-begin-blank-76.pem",
        "root-bundle-begin-blank-inner-space.pem",
        "root-bundle-begin-two-blank.pem",
        "root-bundle-cr.pem",
    ] {
        refused(file, "--roots", Some(1));
    }
}

/// TRUST-009: OpenSSL's 254-byte pieces and its count of a line's width
/// after a blank line. A CR before the END marker that ends no line, a
/// BEGIN line of 254 bytes before a 76-column body and a Base64 line after
/// 254 spaces are refused, as OpenSSL refuses them; 253 spaces before a
/// line, and after a blank line lines of a space and 63 characters, or of
/// 63 with a tab among them, load as the DER run does, as both references
/// read them.
#[test]
fn openssl_pieces_and_widths_bound_what_loads() {
    let good = fixture_bytes("root-bundle-good.pem");
    let begin = good.iter().position(|&b| b == b'\n').unwrap() + 1;
    let second = begin + 65;
    let end = good.len() - b"-----END CERTIFICATE-----\n".len();
    assert_eq!(
        fixture_bytes("root-bundle-cr-before-end.pem"),
        [&good[..end], b"\r", &good[end..]].concat()
    );
    for (file, spaces) in [
        ("root-bundle-body-lead-254.pem", 254),
        ("root-bundle-body-lead-253.pem", 253),
    ] {
        assert_eq!(
            fixture_bytes(file),
            [
                &good[..second],
                " ".repeat(spaces).as_bytes(),
                &good[second..]
            ]
            .concat(),
            "{file}"
        );
    }
    let long = fixture_bytes("root-bundle-begin-long.pem");
    let line = long.iter().position(|&b| b == b'\n').unwrap();
    assert_eq!(line, 254);
    assert_eq!(
        body_lines(&long).concat(),
        body_lines(&fixture_bytes("root-bundle-76.pem")).concat()
    );
    for file in [
        "root-bundle-cr-before-end.pem",
        "root-bundle-begin-long.pem",
        "root-bundle-body-lead-254.pem",
    ] {
        refused(file, "--roots", Some(1));
    }
    let baseline = loaded("fixtures/root.der", "fixtures/good.crl");
    for file in [
        "root-bundle-body-lead-253.pem",
        "root-bundle-begin-blank-lead.pem",
        "root-bundle-begin-blank-inner-tab.pem",
    ] {
        let bytes = fixture_bytes(file);
        if file.contains("begin-blank") {
            let text = std::str::from_utf8(&bytes).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines[1], "", "{file}");
            let body = &lines[2..lines.len() - 1];
            assert!(
                body[..body.len() - 1].iter().all(|l| l.len() == 64),
                "{file}"
            );
            assert!(
                body[..body.len() - 1].iter().all(|l| l
                    .chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .count()
                    == 63),
                "{file}"
            );
        }
        assert_eq!(
            loaded(&format!("fixtures/{file}"), "fixtures/good.crl").json,
            baseline.json,
            "{file}"
        );
    }
}

/// TRUST-009: a CR within a line is whitespace, as both references read it:
/// Base64 lines ending in a bare CR between LF-ended markers, a CR inside a
/// line and CR CR LF endings load as the DER run does. After a blank line a
/// short line that is not the last refuses the input, as OpenSSL refuses it.
#[test]
fn a_cr_within_a_line_is_whitespace_and_a_short_line_after_a_blank_line_is_refused() {
    let good = fixture_bytes("root-bundle-good.pem");
    let text = |file: &str| String::from_utf8(fixture_bytes(file)).unwrap();
    let strip = |s: String| s.replace('\r', "\n").replace("\n\n", "\n");
    for file in [
        "root-bundle-body-cr.pem",
        "root-bundle-body-mid-cr.pem",
        "root-bundle-crcrlf.pem",
    ] {
        assert!(text(file).contains('\r'), "{file}");
        assert_eq!(
            body_lines(strip(text(file)).as_bytes()).concat(),
            body_lines(&good).concat(),
            "{file}"
        );
        assert_eq!(
            loaded(&format!("fixtures/{file}"), "fixtures/good.crl").json,
            loaded("fixtures/root.der", "fixtures/good.crl").json,
            "{file}"
        );
    }
    let short = text("root-bundle-begin-blank-40.pem");
    let lines: Vec<&str> = short.lines().collect();
    assert_eq!(lines[1], " \t");
    assert!(lines[2..lines.len() - 2].iter().all(|l| l.len() == 40));
    refused("root-bundle-begin-blank-40.pem", "--roots", Some(1));
}

/// TRUST-009 and TRUST-006: forms OpenSSL refuses, some of which loaded
/// before TRUST-T005, are refused: an empty line or a line of a lone CR
/// before the END marker, a BEGIN line ended by a bare CR with Base64 after
/// it, a line after 254 CRs, and a bare CR before a BEGIN marker, first or
/// second. CRLF endings with an empty line before a 64-column body, and a
/// BEGIN line of 253 bytes, load as the DER run does, as both references
/// read them. Each fixture is checked to be the form its case names.
#[test]
fn what_openssl_refuses_around_markers_and_crs_is_refused() {
    let good = fixture_bytes("root-bundle-good.pem");
    let begin = good.iter().position(|&b| b == b'\n').unwrap();
    let second = begin + 1 + 65;
    let end = good.len() - b"-----END CERTIFICATE-----\n".len();
    let at = |at: usize, text: &[u8]| [&good[..at], text, &good[at..]].concat();
    let crl = fixture_bytes("crl-bundle-good.pem");
    let crl_end = crl.len() - b"-----END X509 CRL-----\n".len();
    let mut begin_cr = good.clone();
    begin_cr[begin] = b'\r';
    let other = fixture_bytes("root-bundle-indented.pem");
    let other = &other[..other.len() - good.len() - 2];
    for (file, bytes, entry) in [
        ("root-bundle-blank-before-end.pem", at(end, b"\n"), 1),
        ("root-bundle-cr-line-before-end.pem", at(end, b"\r\n"), 1),
        ("root-bundle-begin-cr.pem", begin_cr, 1),
        (
            "root-bundle-body-lead-254-cr.pem",
            at(second, &[b'\r'; 254]),
            1,
        ),
        ("root-bundle-cr-before-begin.pem", at(0, b"\r"), 1),
        (
            "root-bundle-cr-before-second-begin.pem",
            [&other[..other.len() - 1], b"\r", &good].concat(),
            2,
        ),
    ] {
        assert_eq!(fixture_bytes(file), bytes, "{file}");
        refused(file, "--roots", Some(entry));
    }
    assert_eq!(
        fixture_bytes("crl-bundle-blank-before-end.pem"),
        [&crl[..crl_end], b"\n", &crl[crl_end..]].concat()
    );
    refused("crl-bundle-blank-before-end.pem", "--crl", Some(1));
    let crlf: Vec<u8> = good
        .split_inclusive(|&b| b == b'\n')
        .flat_map(|line| [&line[..line.len() - 1], b"\r\n"].concat())
        .collect();
    let crlf_begin = crlf.iter().position(|&b| b == b'\n').unwrap() + 1;
    assert_eq!(
        fixture_bytes("root-bundle-crlf-begin-blank.pem"),
        [&crlf[..crlf_begin], b"\r\n", &crlf[crlf_begin..]].concat()
    );
    let long = fixture_bytes("root-bundle-begin-253.pem");
    assert_eq!(long.iter().position(|&b| b == b'\n'), Some(253));
    assert_eq!(long, at(begin, " ".repeat(253 - begin).as_bytes()));
    let baseline = loaded("fixtures/root.der", "fixtures/good.crl");
    for file in [
        "root-bundle-crlf-begin-blank.pem",
        "root-bundle-begin-253.pem",
    ] {
        assert_eq!(
            loaded(&format!("fixtures/{file}"), "fixtures/good.crl").json,
            baseline.json,
            "{file}"
        );
    }
}

/// TRUST-009: text or a sixth dash after the BEGIN marker, and after a blank
/// line a last line wider than 64, refuse the input, as OpenSSL refuses
/// them; so does a line of 300 spaces before the body, which both
/// references read (a departure that rejects more).
#[test]
fn text_after_begin_a_wide_last_line_and_a_long_blank_line_are_refused() {
    let good = fixture_bytes("root-bundle-good.pem");
    let begin = good.iter().position(|&b| b == b'\n').unwrap();
    let at = |at: usize, text: &[u8]| [&good[..at], text, &good[at..]].concat();
    let blank300 = [" ".repeat(300).as_bytes(), b"\n"].concat();
    for (file, bytes) in [
        ("root-bundle-begin-text.pem", at(begin, b" text")),
        ("root-bundle-begin-dash.pem", at(begin, b"-")),
        ("root-bundle-begin-blank-300.pem", at(begin + 1, &blank300)),
    ] {
        assert_eq!(fixture_bytes(file), bytes, "{file}");
    }
    let wide = fixture_bytes("root-bundle-begin-blank-last-wide.pem");
    let lines: Vec<&[u8]> = wide.split(|&b| b == b'\n').collect();
    let body = &lines[2..lines.len() - 2];
    assert_eq!(lines[1], b"");
    assert!(body[..body.len() - 1].iter().all(|l| l.len() == 64));
    assert!(body[body.len() - 1].len() > 64);
    assert_eq!(body.concat(), body_lines(&good).concat().as_bytes());
    for file in [
        "root-bundle-begin-text.pem",
        "root-bundle-begin-dash.pem",
        "root-bundle-begin-blank-last-wide.pem",
        "root-bundle-begin-blank-300.pem",
    ] {
        refused(file, "--roots", Some(1));
    }
}

/// TRUST-009 and TRUST-006: a BEGIN line of 254 bytes counting the CR of
/// its CRLF before a 76-column body, a Base64 line after 254 tabs, a line of
/// a space and a tab inside the body, a vertical tab inside a Base64 line
/// and a form feed before a BEGIN marker are refused, as OpenSSL refuses
/// each; after a blank line, a tab after a 64-column line loads as the DER
/// run does, as both references read it.
#[test]
fn crs_tabs_and_control_characters_at_the_edges_of_a_line() {
    let good = fixture_bytes("root-bundle-good.pem");
    let begin = good.iter().position(|&b| b == b'\n').unwrap();
    let second = begin + 1 + 65;
    let at = |at: usize, text: &[u8]| [&good[..at], text, &good[at..]].concat();
    let wide = fixture_bytes("root-bundle-76.pem");
    let wide_end = wide.iter().position(|&b| b == b'\n').unwrap();
    let long = [
        &wide[..wide_end],
        " ".repeat(253 - wide_end).as_bytes(),
        b"\r",
        &wide[wide_end..],
    ]
    .concat();
    let blank = at(begin + 1, b" \t\n");
    let trail = [&blank[..begin + 4 + 64], b"\t", &blank[begin + 4 + 64..]].concat();
    for (file, bytes) in [
        ("root-bundle-begin-253-crlf.pem", long),
        (
            "root-bundle-body-lead-254-tab.pem",
            at(second, &[b'\t'; 254]),
        ),
        ("root-bundle-body-blank-space.pem", at(second, b" \t\n")),
        ("root-bundle-body-vt.pem", at(second - 30, b"\x0b")),
        ("root-bundle-ff-before-begin.pem", at(0, b"\x0c")),
        ("root-bundle-begin-blank-trail-tab.pem", trail),
    ] {
        assert_eq!(fixture_bytes(file), bytes, "{file}");
    }
    for file in [
        "root-bundle-begin-253-crlf.pem",
        "root-bundle-body-lead-254-tab.pem",
        "root-bundle-body-blank-space.pem",
        "root-bundle-body-vt.pem",
        "root-bundle-ff-before-begin.pem",
    ] {
        refused(file, "--roots", Some(1));
    }
    assert_eq!(
        loaded(
            "fixtures/root-bundle-begin-blank-trail-tab.pem",
            "fixtures/good.crl"
        )
        .json,
        loaded("fixtures/root.der", "fixtures/good.crl").json
    );
}

/// TRUST-009: after a blank line before the body, OpenSSL's bounds: a CR
/// inside a 64-character line, a first line of 63, a short line before the
/// last and an empty line before the END marker refuse the input; a space
/// after a 64-column line loads as the DER run does. A form feed after the
/// BEGIN marker is refused though both references read it (a departure that
/// rejects more).
#[test]
fn widths_after_a_blank_line_and_a_control_byte_after_begin() {
    let good = fixture_bytes("root-bundle-good.pem");
    let begin = good.iter().position(|&b| b == b'\n').unwrap();
    let blanked = fixture_bytes("root-bundle-begin-blank.pem");
    let first = begin + 4;
    let end = blanked.len() - b"-----END CERTIFICATE-----\n".len();
    let at = |bytes: &[u8], at: usize, text: &[u8]| [&bytes[..at], text, &bytes[at..]].concat();
    for (file, bytes) in [
        (
            "root-bundle-begin-blank-inner-cr.pem",
            at(&blanked, first + 30, b"\r"),
        ),
        (
            "root-bundle-begin-blank-trail-space.pem",
            at(&blanked, first + 64, b" "),
        ),
        (
            "root-bundle-begin-blank-blank-end.pem",
            at(&blanked, end, b"\n"),
        ),
        ("root-bundle-begin-ff.pem", at(&good, begin, b"\x0c")),
    ] {
        assert_eq!(fixture_bytes(file), bytes, "{file}");
    }
    let base64 = body_lines(&good).concat();
    for (file, widths) in [
        (
            "root-bundle-begin-blank-63.pem",
            vec![63, 64, 64, 64, 64, 64, 64, 37],
        ),
        (
            "root-bundle-begin-blank-short-penult.pem",
            vec![64, 64, 64, 64, 64, 64, 40, 60],
        ),
    ] {
        let bytes = fixture_bytes(file);
        let text = std::str::from_utf8(&bytes).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[1], " \t", "{file}");
        let body = &lines[2..lines.len() - 1];
        assert_eq!(
            body.iter().map(|l| l.len()).collect::<Vec<_>>(),
            widths,
            "{file}"
        );
        assert_eq!(body.concat(), base64, "{file}");
    }
    for file in [
        "root-bundle-begin-blank-inner-cr.pem",
        "root-bundle-begin-blank-63.pem",
        "root-bundle-begin-blank-short-penult.pem",
        "root-bundle-begin-blank-blank-end.pem",
        "root-bundle-begin-ff.pem",
    ] {
        refused(file, "--roots", Some(1));
    }
    assert_eq!(
        loaded(
            "fixtures/root-bundle-begin-blank-trail-space.pem",
            "fixtures/good.crl"
        )
        .json,
        loaded("fixtures/root.der", "fixtures/good.crl").json
    );
}

/// TRUST-009: a form feed alone on the line before the body, and one after
/// a 64-column line that follows a blank line, are refused, as bc-java
/// refuses them. A vertical tab after the BEGIN marker, and a last Base64
/// character with a bit set that no octet uses, are refused though both
/// references read them (departures that reject more).
#[test]
fn control_bytes_around_a_blank_line_and_unused_base64_bits_are_refused() {
    let good = fixture_bytes("root-bundle-good.pem");
    let begin = good.iter().position(|&b| b == b'\n').unwrap();
    let blanked = fixture_bytes("root-bundle-begin-blank.pem");
    let at = |bytes: &[u8], at: usize, text: &[u8]| [&bytes[..at], text, &bytes[at..]].concat();
    let pad = good.iter().position(|&b| b == b'=').unwrap();
    let mut unused = good.clone();
    assert_eq!(unused[pad - 1], b'I');
    unused[pad - 1] = b'L';
    for (file, bytes) in [
        (
            "root-bundle-begin-blank-ff.pem",
            at(&good, begin + 1, b"\x0c\n"),
        ),
        (
            "root-bundle-begin-blank-trail-ff.pem",
            at(&blanked, begin + 4 + 64, b"\x0c"),
        ),
        ("root-bundle-begin-vt.pem", at(&good, begin, b"\x0b")),
        ("root-bundle-unused-bits.pem", unused),
    ] {
        assert_eq!(fixture_bytes(file), bytes, "{file}");
        refused(file, "--roots", Some(1));
    }
}

/// TRUST-006: between blocks, a line of a form feed or of a tab is
/// whitespace and both blocks load; a line of a vertical tab is not, and
/// refuses the input at the second block, though both references read it.
#[test]
fn whitespace_between_blocks_is_ascii_whitespace_without_the_vertical_tab() {
    let good = fixture_bytes("root-bundle-good.pem");
    let indented = fixture_bytes("root-bundle-indented.pem");
    let other = &indented[..indented.len() - good.len() - 2];
    for (name, line) in [("vt", b"\x0b\n"), ("ff", b"\x0c\n"), ("tab", b"\t\n")] {
        let file = format!("root-bundle-{name}-between.pem");
        assert_eq!(
            fixture_bytes(&file),
            [other, line.as_slice(), &good].concat(),
            "{file}"
        );
    }
    refused("root-bundle-vt-between.pem", "--roots", Some(2));
    for file in ["root-bundle-ff-between.pem", "root-bundle-tab-between.pem"] {
        let out = loaded(&format!("fixtures/{file}"), "fixtures/good.crl");
        expect_success(&out);
        assert_eq!(
            out.json["results"][0]["signatures"][0]["verified"], true,
            "{file}"
        );
        assert_eq!(out.json["results"][0]["policy"]["trust"], "roots", "{file}");
    }
}

/// TRUST-002: an END marker that overlaps the dashes closing the BEGIN
/// marker is no block, and the input is refused, not a panic.
#[test]
fn an_end_marker_inside_the_begin_marker_is_refused() {
    refused("root-bundle-overlap.pem", "--roots", Some(1));
    refused("crl-bundle-overlap.pem", "--crl", Some(1));
}

/// TRUST-006: a space after the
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
    let result = &out.json["results"][0];
    assert_eq!(result["signatures"][0]["verified"], true);
    assert_eq!(result["policy"]["trust"], "roots");
    assert_eq!(result["policy"]["revocation"], "crl");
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
    let result = &out.json["results"][0];
    assert_eq!(result["signatures"][0]["verified"], true);
    assert_eq!(result["policy"]["trust"], "roots");
    assert_eq!(result["policy"]["revocation"], "crl");
    // The command's JSON names the path's certificates; the library gives
    // them.
    let verification = verify_library(
        "good-pe64.exe",
        &["root-v1.der"],
        &["good.crl"],
        1_800_000_000,
    )
    .unwrap();
    let path = verification.signatures()[0]
        .result()
        .unwrap()
        .path()
        .unwrap();
    assert_eq!(
        result["signatures"][0]["path"][1]["sha256"],
        path.certificates()[1].sha256()
    );
    assert_eq!(path.certificates()[1].version(), 1);
    assert_eq!(
        path.revocation().status,
        rssig_engine::domain::RevocationStatus::Good
    );
}

/// TRUST-003 and PATH-045 (PATH-T052): a root that carries an issuerUniqueID,
/// `root.der` with the field added, is loaded and anchors the chain.
#[test]
fn a_root_with_a_unique_identifier_is_loaded_and_anchors_the_chain() {
    let mut root = fixture_certificate("root-unique-id.der").tbs_certificate;
    assert!(root.issuer_unique_id.take().is_some());
    assert_eq!(root, fixture_certificate("root.der").tbs_certificate);
    let out = loaded("fixtures/root-unique-id.der", "fixtures/good.crl");
    expect_success(&out);
    let result = &out.json["results"][0];
    assert_eq!(result["policy"]["trust"], "roots");
    assert_eq!(result["policy"]["revocation"], "crl");
    assert_eq!(result["signatures"][0]["verified"], true);
}

/// TRUST-003 (TRUST-T004): roots that decode as X.509 but break the path
/// builder's reading are refused at load as `UnsupportedAnchor`: a version
/// 3 root that repeats BasicConstraints
/// (an extension the builder remembers, PATH-014) and a version-less one
/// that keeps its extensions after its key. Each is `root.der` with that one
/// change, and decodes, so the refusal is the anchor reading's.
#[test]
fn roots_the_builder_cannot_read_are_refused_at_load() {
    use x509_cert::certificate::Version;
    let good = fixture_certificate("root.der").tbs_certificate;
    let repeated = fixture_certificate("root-duplicate-extension.der").tbs_certificate;
    let extensions = repeated.extensions.unwrap();
    let basic = |e: &&x509_cert::ext::Extension| e.extn_id.to_string() == "2.5.29.19";
    assert_eq!(extensions.iter().filter(basic).count(), 2);
    assert_eq!(extensions[..3], good.extensions.clone().unwrap()[..]);
    let versionless = fixture_certificate("root-v1-extensions.der").tbs_certificate;
    assert_eq!(versionless.version, Version::V1);
    assert_eq!(versionless.extensions, good.extensions);
    for file in ["root-duplicate-extension.der", "root-v1-extensions.der"] {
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
    assert_eq!(json["results"][0]["signatures"][0]["verified"], true);
    assert_eq!(json["results"][0]["policy"]["trust"], "roots");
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
    assert_eq!(json["results"][0]["signatures"][0]["verified"], true);
    assert_eq!(json["results"][0]["policy"]["trust"], "roots");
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
