use super::support::*;
#[test]
fn input_and_report_limits_return_ordered_json_failures() {
    for (flag, resource) in [
        ("--max-input-bytes", "input_bytes"),
        ("--max-report-bytes", "report_bytes"),
    ] {
        let out = run_fixture(
            "good-pe64.exe",
            &[
                "verify",
                "--integrity-only",
                "--time",
                "1800000000",
                flag,
                "100",
            ],
        );
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.json["ok"], false);
        let result = &out.json["results"][0];
        assert!(result.get("signatures").is_none());
        assert_eq!(result["error"]["code"], "resource_limit_exceeded");
        assert_eq!(result["error"]["stage"], "input");
        assert_eq!(result["error"]["details"]["resource"], resource);
        assert_eq!(result["error"]["details"]["limit"], 100);
    }
}

#[test]
fn batch_limits_keep_every_result_in_order() {
    let fixture = format!(
        "{}/tests/fixtures/good-pe64.exe",
        env!("CARGO_MANIFEST_DIR")
    );
    let size = std::fs::metadata(&fixture).unwrap().len().to_string();
    let mut output = Vec::new();
    let code = rssig::cli::run(
        [
            "rssig",
            "verify",
            "--integrity-only",
            "--time",
            "1800000000",
            "--max-total-input-bytes",
            &size,
            &fixture,
            &fixture,
        ],
        &mut output,
    )
    .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(code, 1);
    assert_eq!(json["results"].as_array().unwrap().len(), 2);
    assert_eq!(json["results"][0]["ok"], true);
    assert_eq!(
        json["results"][1]["error"]["details"]["resource"],
        "total_input_bytes"
    );
}

#[test]
fn invalid_limits_are_plain_configuration_errors() {
    let path = format!(
        "{}/tests/fixtures/good-pe64.exe",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = rssig::cli::run_with_writers(
        [
            "rssig",
            "verify",
            "--integrity-only",
            "--max-input-bytes",
            "0",
            &path,
        ],
        &mut stdout,
        &mut stderr,
    )
    .unwrap();
    assert_eq!(code, 2);
    assert!(stdout.is_empty());
    assert!(
        String::from_utf8(stderr)
            .unwrap()
            .contains("max-input-bytes")
    );
}

#[test]
fn total_report_limit_preserves_prior_success() {
    let path = format!(
        "{}/tests/fixtures/good-pe64.exe",
        env!("CARGO_MANIFEST_DIR")
    );
    let baseline = run_fixture("good-pe64.exe", INTEGRITY);
    let size = serde_json::to_vec(&baseline.json["results"][0])
        .unwrap()
        .len()
        .to_string();
    let mut output = Vec::new();
    let code = rssig::cli::run(
        [
            "rssig",
            "verify",
            "--integrity-only",
            "--time",
            "1800000000",
            "--max-total-report-bytes",
            &size,
            &path,
            &path,
        ],
        &mut output,
    )
    .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(code, 1);
    assert_eq!(json["results"].as_array().unwrap().len(), 2);
    assert_eq!(json["results"][0]["ok"], true);
    assert_eq!(
        json["results"][1]["error"]["details"]["resource"],
        "total_report_bytes"
    );
}

#[test]
fn sparse_oversized_root_is_a_configuration_failure() {
    let path = std::env::temp_dir().join(format!("rssig-host-limit-root-{}", std::process::id()));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    file.set_len(8 * 1024 * 1024 + 1).unwrap();
    let input = format!(
        "{}/tests/fixtures/good-pe64.exe",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let result = rssig::cli::run_with_writers(
        [
            "rssig",
            "verify",
            "--no-system-roots",
            "--no-revocation",
            "--time",
            "1800000000",
            "--roots",
            path.to_str().unwrap(),
            &input,
        ],
        &mut stdout,
        &mut stderr,
    );
    std::fs::remove_file(path).unwrap();
    assert_eq!(result.unwrap(), 2);
    assert!(stdout.is_empty());
    assert!(
        String::from_utf8(stderr)
            .unwrap()
            .contains("root/CRL input exceeds")
    );
}

/// `--catalog` names one file, no longer than an input may be, and one that is
/// longer ends the command before any input is read (CAT-005, LIMIT-006).
#[test]
fn a_catalog_is_one_file_within_the_input_limit() {
    let fixture = |name: &str| format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let catalog = fixture("listing.cat");
    let octets = std::fs::metadata(&catalog).unwrap().len();
    let run = |more: &[&str]| {
        let mut command = vec!["rssig", "verify", "--time", "1800000000"];
        if !more.contains(&"--roots") {
            command.push("--integrity-only");
        }
        command.extend(more);
        let input = fixture("unsigned.cab");
        command.push(&input);
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = rssig::cli::run_with_writers(command, &mut stdout, &mut stderr).unwrap();
        assert_eq!(stdout.is_empty(), code == 2);
        (code, String::from_utf8(stderr).unwrap())
    };
    let limited = |limit: u64| {
        let limit = limit.to_string();
        run(&["--catalog", &catalog, "--max-input-bytes", &limit])
    };
    assert_eq!(limited(octets).0, 0);
    let long = "a".repeat(4097);
    for ((code, stderr), said) in [
        (limited(octets - 1), "exceeds --max-input-bytes"),
        // Before any file is read.
        (run(&["--catalog", &long, "--roots", "absent.pem"]), "4096"),
        (
            run(&["--catalog", &catalog, "--catalog", &catalog]),
            "cannot be used multiple times",
        ),
    ] {
        assert_eq!(code, 2, "{said}");
        assert!(stderr.contains(said), "{stderr}");
    }
}

#[test]
fn batch_count_is_checked_before_reads() {
    let mut args = vec!["rssig", "verify", "--integrity-only"];
    args.extend(std::iter::repeat_n("does-not-exist", 129));
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    assert_eq!(
        rssig::cli::run_with_writers(args, &mut stdout, &mut stderr).unwrap(),
        2
    );
    assert!(stdout.is_empty());
    assert!(
        String::from_utf8(stderr)
            .unwrap()
            .contains("at most 128 file paths")
    );
}

/// The loaded trust store is bounded by the application, before any file is
/// verified: 64 CRLs load, a 65th is a configuration error. The bundles hold
/// 64 and 65 distinct CRLs.
#[test]
fn the_loaded_trust_store_is_bounded_before_verification() {
    let fixture = |name: &str| format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let run = |crls: &str| {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = rssig::cli::run_with_writers(
            [
                "rssig",
                "verify",
                "--no-system-roots",
                "--roots",
                &fixture("root.der"),
                "--crl",
                &fixture(crls),
                "--time",
                "1800000000",
                &fixture("good-pe64.exe"),
            ],
            &mut stdout,
            &mut stderr,
        )
        .unwrap();
        (code, stdout, String::from_utf8(stderr).unwrap())
    };
    let (code, stdout, stderr) = run("limit-fetch-65-crls.pem");
    assert_eq!(code, 2);
    assert!(stdout.is_empty());
    assert_eq!(stderr, "error: too many loaded roots or CRLs\n");
    // At the bound the store loads and verification runs: a JSON result,
    // whatever its verdict.
    let (code, stdout, stderr) = run("limit-fetch-64-crls.pem");
    assert_ne!(code, 2, "{stderr}");
    assert!(stderr.is_empty());
    let json: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(json["command"], "verify");
}

/// LIMIT-006: the roots and CRLs named on the command line are bounded
/// before anything is read: 64 files together, none with a path over 4,096
/// bytes. Both are configuration errors, plain stderr and exit 2.
#[test]
fn root_and_crl_file_counts_and_paths_are_checked_before_reads() {
    let run = |extra: Vec<String>| {
        let mut args = vec![
            "rssig".to_owned(),
            "verify".to_owned(),
            "--no-system-roots".to_owned(),
            "--no-revocation".to_owned(),
            "--time".to_owned(),
            "1800000000".to_owned(),
        ];
        args.extend(extra);
        args.push("does-not-exist".to_owned());
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = rssig::cli::run_with_writers(args, &mut stdout, &mut stderr).unwrap();
        assert!(stdout.is_empty());
        (code, String::from_utf8(stderr).unwrap())
    };
    let mut files = Vec::new();
    for i in 0..33 {
        files.extend(["--roots".to_owned(), format!("no-root-{i}")]);
        files.extend(["--crl".to_owned(), format!("no-crl-{i}")]);
    }
    let (code, stderr) = run(files[..130].to_vec());
    assert_eq!(code, 2);
    assert!(
        stderr.contains("at most 64 root/CRL files are allowed"),
        "{stderr}"
    );
    let (code, stderr) = run(vec!["--roots".to_owned(), "r".repeat(4097)]);
    assert_eq!(code, 2);
    assert!(stderr.contains("must not exceed 4096 bytes"), "{stderr}");
    // At 64 the count passes and the first unreadable file is what fails.
    let (code, stderr) = run(files[..128].to_vec());
    assert_eq!(code, 2);
    assert!(stderr.contains("no-root-0"), "{stderr}");
}

/// The bytes of a committed fixture.
fn fixture_bytes(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// `root.der` with the last two bytes of its signature XORed with `n + 1`:
/// a root distinct from `root.der` and from every other variant, which still
/// loads, since loading reads the anchor's name and key and never checks the
/// root's own signature (TRUST-003). Its last bytes are the signature's `s`
/// INTEGER's last, so the DER stays valid.
fn root_variant(n: usize) -> Vec<u8> {
    let mut root = fixture_bytes("root.der");
    let tag = u16::try_from(n + 1).unwrap().to_be_bytes();
    let len = root.len();
    root[len - 2] ^= tag[0];
    root[len - 1] ^= tag[1];
    root
}

/// `count` distinct roots that load, `root.der` first, so the chain of
/// `good-pe64.exe` is anchored whatever else the store holds.
fn distinct_roots(count: usize) -> Vec<Vec<u8>> {
    std::iter::once(fixture_bytes("root.der"))
        .chain((0..count - 1).map(root_variant))
        .collect()
}

/// A CERTIFICATE PEM bundle of `roots`, each body wrapped at 64 columns.
fn pem_bundle(roots: &[Vec<u8>]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for der in roots {
        let mut body = Vec::new();
        for chunk in der.chunks(3) {
            let word = chunk.iter().enumerate().fold(0u32, |word, (i, byte)| {
                word | u32::from(*byte) << (16 - 8 * i)
            });
            for i in 0..4 {
                body.push(if i <= chunk.len() {
                    ALPHABET[(word >> (18 - 6 * i) & 63) as usize]
                } else {
                    b'='
                });
            }
        }
        out.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
        for line in body.chunks(64) {
            out.extend_from_slice(line);
            out.push(b'\n');
        }
        out.extend_from_slice(b"-----END CERTIFICATE-----\n");
    }
    out
}

/// Runs `verify` on `good-pe64.exe` at the fixed time with `arguments` and,
/// when given, `listing` as the system-root listing (`Host::with_system_roots`).
fn verify_with(
    arguments: &[String],
    listing: Option<&rssig::cli::SystemRootListing<'_>>,
) -> (u8, Vec<u8>, String) {
    let mut args = vec![
        "rssig".to_owned(),
        "verify".to_owned(),
        "--time".to_owned(),
        "1800000000".to_owned(),
    ];
    args.extend_from_slice(arguments);
    args.push(format!(
        "{}/tests/fixtures/good-pe64.exe",
        env!("CARGO_MANIFEST_DIR")
    ));
    let mut host = rssig::cli::Host::new();
    if let Some(listing) = listing {
        host = host.with_system_roots(listing);
    }
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = rssig::cli::run_with_host(args, &mut stdout, &mut stderr, host).unwrap();
    (code, stdout, String::from_utf8(stderr).unwrap())
}

/// The run loaded its store and verified `good-pe64.exe` to a trusted chain.
fn expect_trusted((code, stdout, stderr): (u8, Vec<u8>, String)) {
    assert_eq!(code, 0, "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    let json: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(json["results"][0]["signatures"][0]["verified"], true);
    assert_eq!(json["results"][0]["policy"]["trust"], "roots");
}

/// The run stopped on the loaded store, as a configuration error.
fn expect_store_refused((code, stdout, stderr): (u8, Vec<u8>, String), message: &str) {
    assert_eq!(code, 2, "{stderr}");
    assert!(stdout.is_empty());
    assert_eq!(stderr, format!("error: {message}\n"));
}

/// LIMIT-006: a command loads at most 4,096 roots, counted after the
/// system-root listing and after each root file. 4,096 distinct roots load
/// and a 4,097th is refused, from a root file alone, from the listing alone
/// (`check_trust` after the listing in `src/cli/verify.rs`) and from a root
/// file read after a listing that already holds 4,096; a repeat of a loaded
/// root spends none of it (TRUST-007). Each refusal is pinned twice: with the
/// over-bound load last, so that a check made before each read instead of
/// after would let it through to verification, and followed by a root file
/// that does not exist, so that a check made only after every file is read
/// would report that file instead. A named test, not a case: a case cannot
/// inject a listing, and a bundle of 4,097 distinct roots would be a fixture
/// of about 2 MB; the test builds the roots instead.
///
/// A signed file verifies against a store of 4,096 roots.
#[test]
fn a_command_loads_4096_roots_and_refuses_the_4097th() {
    const TOO_MANY: &str = "too many loaded roots or CRLs";
    let roots = distinct_roots(4097);
    let scratch = Scratch::new("limit-4096-roots");
    let file = |name: &str, roots: &[Vec<u8>]| {
        let path = scratch.0.join(name);
        std::fs::write(&path, pem_bundle(roots)).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let at_bound = file("4096.pem", &roots[..4096]);
    let over = file("4097.pem", &roots);
    let one_more = file("one-more.pem", &roots[4096..]);
    let repeat = file("repeat.pem", &roots[..1]);
    let missing = scratch.0.join("missing.pem").to_str().unwrap().to_owned();
    let no_system = |paths: &[&str]| {
        let mut args = vec!["--no-system-roots".to_owned(), "--no-revocation".to_owned()];
        for path in paths {
            args.extend(["--roots".to_owned(), (*path).to_owned()]);
        }
        verify_with(&args, None)
    };
    expect_trusted(no_system(&[&at_bound]));
    expect_store_refused(no_system(&[&over]), TOO_MANY);
    expect_store_refused(no_system(&[&over, &missing]), TOO_MANY);
    let listed = |count: usize, extra: &[&str]| {
        let listing = || (roots[..count].to_vec(), Vec::new());
        let mut args = vec!["--no-revocation".to_owned()];
        for path in extra {
            args.extend(["--roots".to_owned(), (*path).to_owned()]);
        }
        verify_with(&args, Some(&listing))
    };
    expect_trusted(listed(4096, &[]));
    expect_store_refused(listed(4097, &[]), TOO_MANY);
    expect_store_refused(listed(4097, &[&missing]), TOO_MANY);
    expect_trusted(listed(4096, &[&repeat]));
    expect_store_refused(listed(4096, &[&one_more]), TOO_MANY);
    expect_store_refused(listed(4096, &[&one_more, &missing]), TOO_MANY);
}

/// LIMIT-006: the loaded store holds at most 32 MiB of DER, its roots' and
/// its CRLs' together, checked after the system-root listing and after each
/// root and CRL file. Only a listing reaches it: a file's DER is at most the
/// bytes read for it, which share 32 MiB with every other root and CRL file
/// (`root_and_crl_files_share_the_read_budget`). A listing of exactly 32 MiB
/// loads; one byte more is refused after the listing, and a root file or a
/// CRL file loaded beside the 32 MiB listing is refused after that file. Each
/// refusal is pinned with the over-bound load last and again followed by a
/// file that does not exist, as in
/// `a_command_loads_4096_roots_and_refuses_the_4097th`. The listing is
/// `root.der` and distinct roots of at most 60,000 bytes (a root's content
/// may be at most 65,534 octets, PATH-016) whose signatures make up the rest:
/// loading never reads a root's signature. A named test, not a case: a case
/// cannot inject a listing.
#[test]
fn a_store_over_32_mib_of_der_is_refused() {
    const TOO_LARGE: &str = "loaded roots/CRLs exceed 32 MiB";
    const BOUND: usize = 32 * 1024 * 1024;
    const LARGEST: usize = 60_000;
    let root = fixture_bytes("root.der");
    // DER TLV with a definite length in the fewest bytes.
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            len @ 0..0x80 => out.push(len as u8),
            len => {
                let bytes = len.to_be_bytes();
                let skip = bytes.iter().take_while(|b| **b == 0).count();
                out.push(0x80 | (bytes.len() - skip) as u8);
                out.extend_from_slice(&bytes[skip..]);
            }
        }
        out.extend_from_slice(content);
        out
    }
    // root.der's tbsCertificate and signatureAlgorithm: the outer SEQUENCE's
    // content without its final element, the signature BIT STRING.
    assert_eq!(&root[..2], &[0x30, 0x82]);
    let content = &root[4..];
    let tbs_len = 4 + usize::from(u16::from_be_bytes([content[2], content[3]]));
    let alg_len = 2 + usize::from(content[tbs_len + 1]);
    let signed = &content[..tbs_len + alg_len];
    assert_eq!(content[tbs_len + alg_len], 0x03, "the signature follows");
    // Root `index` of exactly `size` bytes (from 1,024 to LARGEST):
    // `root.der`'s name and key with a signature that starts with the index,
    // so no two are alike. Both headers take a two-byte length.
    let root_of = |index: usize, size: usize| {
        assert!((1024..=LARGEST).contains(&size), "{size}");
        // The first byte, zero, says no bits are unused.
        let mut signature = vec![0u8; size - signed.len() - 2 * 4];
        signature[1..9].copy_from_slice(&index.to_be_bytes());
        let built = tlv(0x30, &[signed, &tlv(0x03, &signature)].concat());
        assert_eq!(built.len(), size);
        built
    };
    // `root.der` and roots of LARGEST bytes, the last of what is left;
    // `total` bytes of DER in all.
    let listing_of = |total: usize| {
        let mut listing = vec![root.clone()];
        let mut left = total - root.len();
        while left > 0 {
            // The root before the last gives way so that the last is not
            // under 1,024 bytes.
            let size = if left <= LARGEST {
                left
            } else {
                LARGEST.min(left - 1024)
            };
            listing.push(root_of(listing.len(), size));
            left -= size;
        }
        assert_eq!(listing.iter().map(Vec::len).sum::<usize>(), total);
        listing
    };
    let run = |listing: Vec<Vec<u8>>, extra: &[&str]| {
        let listing = || (listing.clone(), Vec::new());
        let args: Vec<String> = extra.iter().map(|arg| (*arg).to_owned()).collect();
        verify_with(&args, Some(&listing))
    };
    let crl = format!("{}/tests/fixtures/good.crl", env!("CARGO_MANIFEST_DIR"));
    let scratch = Scratch::new("limit-32-mib-der");
    let path = |name: &str| scratch.0.join(name).to_str().unwrap().to_owned();
    let (missing_root, missing_crl, other_root) =
        (path("missing.der"), path("missing.crl"), path("other.der"));
    // A root of `root.der`'s size, unlike every root of a listing.
    std::fs::write(&other_root, root_variant(0)).unwrap();
    expect_trusted(run(listing_of(BOUND), &["--no-revocation"]));
    let refusals: [(usize, &[&str]); 6] = [
        (BOUND + 1, &["--no-revocation"]),
        (BOUND + 1, &["--no-revocation", "--roots", &missing_root]),
        (BOUND, &["--no-revocation", "--roots", &other_root]),
        (
            BOUND,
            &[
                "--no-revocation",
                "--roots",
                &other_root,
                "--roots",
                &missing_root,
            ],
        ),
        (BOUND, &["--crl", &crl]),
        (BOUND, &["--crl", &crl, "--crl", &missing_crl]),
    ];
    for (total, extra) in refusals {
        expect_store_refused(run(listing_of(total), extra), TOO_LARGE);
    }
    // The same CRL loads beside a listing that leaves room for it.
    let room = BOUND - fixture_bytes("good.crl").len();
    expect_trusted(run(listing_of(room), &["--crl", &crl]));
}

/// LIMIT-006: the root files and the CRL files share one 32 MiB budget of
/// bytes read (`trust_remaining` in `src/cli/verify.rs`), spent in order,
/// roots first. Three root files and a CRL file of 8 MiB each, the most one
/// file may hold, load and verify with revocation checked; after four 8 MiB
/// root files a CRL file finds none of the budget left. Each 8 MiB file is a
/// one-object PEM bundle padded with newlines after its END line. A named
/// test, not a case: a case cannot commit 32 MiB of fixtures.
/// (`repeats_still_spend_the_bytes_read`, `tests/cli/trust_loading.rs`, pins
/// the roots' share alone.)
#[test]
fn root_and_crl_files_share_the_read_budget() {
    const FILE: usize = 8 * 1024 * 1024;
    let scratch = Scratch::new("limit-shared-trust-reads");
    let padded = |name: &str, fixture: &str| {
        let mut bytes = fixture_bytes(fixture);
        bytes.resize(FILE, b'\n');
        let path = scratch.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let root = padded("root.pem", "root-bundle-good.pem");
    let crl = padded("crl.pem", "crl-bundle-good.pem");
    let run = |roots: usize, crl: &str| {
        let mut args = vec!["--no-system-roots".to_owned()];
        for _ in 0..roots {
            args.extend(["--roots".to_owned(), root.clone()]);
        }
        args.extend(["--crl".to_owned(), crl.to_owned()]);
        verify_with(&args, None)
    };
    let (code, stdout, stderr) = run(3, &crl);
    assert_eq!(code, 0, "{stderr}");
    let json: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    let result = &json["results"][0];
    assert_eq!(result["signatures"][0]["verified"], true);
    assert_eq!(result["policy"]["trust"], "roots");
    assert_eq!(result["policy"]["revocation"], "crl");
    let small = format!("{}/tests/fixtures/good.crl", env!("CARGO_MANIFEST_DIR"));
    let (code, stdout, stderr) = run(4, &small);
    assert_eq!(code, 2, "{stderr}");
    assert!(stdout.is_empty());
    assert_eq!(
        stderr,
        format!(
            "error: reading {small}: root/CRL input exceeds host byte budget (0 bytes available)\n"
        )
    );
}

/// LIMIT-007: a file refused for a name that is no Unicode text (PATH-013,
/// PATH-T069), an empty nameConstraints (PATH-023) or a missing key identifier
/// (PATH-039; PATH-T077 for both) takes no room of a command's successful
/// results, so a later file fits.
#[test]
fn a_file_refused_by_a_path_rule_leaves_its_room_to_a_later_file() {
    let path = |file: &str| format!("{}/tests/fixtures/{file}", env!("CARGO_MANIFEST_DIR"));
    let (root, good) = (path("path-root.der"), path("good-path-basic.exe"));
    let verify = |room: &str, files: &[&String]| {
        let mut arguments = vec![
            "rssig",
            "verify",
            "--no-system-roots",
            "--roots",
            &root,
            "--no-revocation",
            "--time",
            "1800000000",
            "--max-total-report-bytes",
            room,
        ];
        arguments.extend(files.iter().map(|file| file.as_str()));
        let mut output = Vec::new();
        rssig::cli::run(arguments, &mut output).unwrap();
        serde_json::from_slice::<serde_json::Value>(&output).unwrap()
    };
    let alone = verify("100000", &[&good]);
    let room = serde_json::to_vec(&alone["results"][0]).unwrap().len();
    let room = room.to_string();
    let after = |first: &String| verify(&room, &[first, &good])["results"].clone();
    let results = after(&good);
    assert_eq!(results[0]["ok"], true);
    assert_eq!(
        results[1]["error"]["details"]["resource"],
        "total_report_bytes"
    );
    for refused in [
        "bad-path-leaf-san-name-not-utf8.exe",
        "bad-path-ca-empty-subtrees.exe",
        "bad-path-leaf-self-issued-no-aki.exe",
    ] {
        let results = after(&path(refused));
        let code = &results[0]["error"]["code"];
        assert_eq!(code, "certificate_chain_invalid", "{refused}");
        assert_eq!(results[1]["ok"], true, "{refused}");
    }
}
