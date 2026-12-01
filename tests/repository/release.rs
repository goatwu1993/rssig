//! Release support checks (docs/release.md): the declared minimum supported
//! Rust version is not below what a locked dependency declares, and each
//! packaged crate ships only its sources and licence files.
//!
//! Both run Cargo itself (the `CARGO` that runs the tests), never the `rssig`
//! binary: what Cargo resolves and packages is the claim being checked.

use std::{collections::BTreeSet, path::Path, process::Command};

/// The packages of the workspace, which the checks below cover.
const PACKAGES: [&str; 2] = ["rssig", "rssig-engine"];

/// Files Cargo adds to or keeps in every packaged crate besides `include`:
/// the normalized and original manifests, the lockfile, and the VCS record,
/// which is absent outside a git checkout.
const CARGO_FILES: [&str; 4] = [
    "Cargo.toml",
    "Cargo.toml.orig",
    "Cargo.lock",
    ".cargo_vcs_info.json",
];

/// The repository root, which is the root package's directory.
fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// Runs the Cargo that runs these tests in the repository root and returns
/// its standard output, failing the test with Cargo's error otherwise. It
/// runs offline first, so a run without network passes whenever Cargo's
/// cache holds what the command reads, and goes online only when it does
/// not (a dependency of a feature the build left out, on a cold cache). A
/// failure reports both runs' errors, so a network error online does not hide
/// the real one offline. Without `CARGO` (the test binary run by hand), the
/// `cargo` on `PATH` runs.
fn cargo(args: &[&str]) -> String {
    let run = |offline: bool| {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut command = Command::new(cargo);
        if offline {
            command.arg("--offline");
        }
        command
            .args(args)
            .current_dir(root())
            .output()
            .unwrap_or_else(|error| panic!("cargo {args:?}: {error}"))
    };
    let offline = run(true);
    if offline.status.success() {
        return String::from_utf8(offline.stdout).expect("Cargo writes UTF-8");
    }
    let online = run(false);
    assert!(
        online.status.success(),
        "cargo {args:?}\noffline: {}\nonline: {}",
        String::from_utf8_lossy(&offline.stderr),
        String::from_utf8_lossy(&online.stderr)
    );
    String::from_utf8(online.stdout).expect("Cargo writes UTF-8")
}

/// A `rust-version` as `(major, minor, patch)`. Cargo accepts one to three
/// numeric parts, and an omitted part is zero: `1.89` is `1.89.0`.
fn rust_version(value: &str) -> Result<(u64, u64, u64), String> {
    let parts = value
        .split('.')
        .map(|part| {
            // `u64::from_str` takes a leading `+`; a version never has one.
            if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(format!("rust-version {value:?} is not 1 to 3 numbers"));
            }
            part.parse::<u64>()
                .map_err(|error| format!("rust-version {value:?}: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    match parts[..] {
        [major] => Ok((major, 0, 0)),
        [major, minor] => Ok((major, minor, 0)),
        [major, minor, patch] => Ok((major, minor, patch)),
        _ => Err(format!("rust-version {value:?} is not 1 to 3 numbers")),
    }
}

/// The problems with a resolved package graph, given as
/// `(id, name, version, rust_version)` for each package and the ids of the
/// workspace members: a member that declares no `rust-version` or another
/// one than `declared`, and a dependency that declares a newer one. A graph
/// in which no dependency declares one is a problem too, so a check that
/// read nothing does not pass.
fn msrv_problems(
    declared: &str,
    packages: &[(String, String, String, Option<String>)],
    members: &BTreeSet<String>,
) -> Vec<String> {
    let msrv = match rust_version(declared) {
        Ok(msrv) => msrv,
        Err(problem) => return vec![problem],
    };
    let mut problems = Vec::new();
    let mut declaring = 0;
    for (id, name, version, rust) in packages {
        if members.contains(id) {
            // Compared as versions: `1.89.0` declares the same as `1.89`.
            if rust.as_deref().map(rust_version) != Some(Ok(msrv)) {
                problems.push(format!(
                    "workspace member {name} declares rust-version {rust:?}, not {declared:?}"
                ));
            }
            continue;
        }
        let Some(rust) = rust else { continue };
        declaring += 1;
        match rust_version(rust) {
            Ok(needed) if needed > msrv => problems.push(format!(
                "{name} {version} requires Rust {rust}, above the declared {declared}"
            )),
            Ok(_) => {}
            Err(problem) => problems.push(format!("{name} {version}: {problem}")),
        }
    }
    if declaring == 0 {
        problems.push("no dependency declares a rust-version".to_owned());
    }
    problems
}

/// The host target, from `cargo -vV`, so that the dependencies this platform
/// builds are judged (CI runs this on Linux and macOS), with those of the
/// no_std target.
fn host() -> String {
    cargo(&["-vV"])
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .expect("cargo -vV names the host")
        .to_owned()
}

/// The declared minimum supported Rust version (`[workspace.package]
/// rust-version`, docs/release.md) holds for every dependency in Cargo.lock
/// that this host builds, with every feature of the workspace packages
/// (`--all-features`) and every dev-dependency: Cargo refuses
/// to build a package on an older toolchain than it declares, so a lockfile
/// update that raises the floor fails here instead of on the next MSRV build.
/// It cannot see our own code using a newer language feature; Clippy's
/// `incompatible_msrv` (in `make lint`) sees newer standard-library APIs.
#[test]
fn no_locked_dependency_requires_a_newer_rust_than_the_declared_msrv() {
    let host = host();
    let metadata = cargo(&[
        "metadata",
        "--locked",
        "--all-features",
        "--format-version",
        "1",
        "--filter-platform",
        &host,
        // The no_std target CI builds the engine for.
        "--filter-platform",
        "thumbv7em-none-eabi",
    ]);
    let metadata: serde_json::Value = serde_json::from_str(&metadata).unwrap();
    let text = |value: &serde_json::Value| value.as_str().unwrap().to_owned();
    let members = metadata["workspace_members"]
        .as_array()
        .unwrap()
        .iter()
        .map(text)
        .collect::<BTreeSet<_>>();
    let packages = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|package| {
            (
                text(&package["id"]),
                text(&package["name"]),
                text(&package["version"]),
                package["rust_version"].as_str().map(str::to_owned),
            )
        })
        .collect::<Vec<_>>();
    let names = packages
        .iter()
        .filter(|(id, ..)| members.contains(id))
        .map(|(_, name, ..)| name.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(names, BTreeSet::from(PACKAGES), "workspace members");
    let declared = env!("CARGO_PKG_RUST_VERSION");
    let problems = msrv_problems(declared, &packages, &members);
    assert!(problems.is_empty(), "{host}: {problems:#?}");
}

#[test]
fn a_rust_version_has_one_to_three_numeric_parts() {
    assert_eq!(rust_version("1"), Ok((1, 0, 0)));
    assert_eq!(rust_version("1.89"), Ok((1, 89, 0)));
    assert_eq!(rust_version("1.89.0"), Ok((1, 89, 0)));
    assert_eq!(rust_version("1.89.1"), Ok((1, 89, 1)));
    for bad in ["", "1.", ".89", "1.89.0.0", "1.+89", "1.89-beta", "v1.89"] {
        assert!(rust_version(bad).is_err(), "{bad:?}");
    }
    // Compared as numbers, not text: 1.100 is newer than 1.89.
    assert!(rust_version("1.100").unwrap() > rust_version("1.89.0").unwrap());
}

#[test]
fn the_msrv_check_reports_a_newer_dependency_and_a_mismatched_member() {
    let package = |id: &str, rust: Option<&str>| {
        (
            id.to_owned(),
            id.to_owned(),
            "1.0.0".to_owned(),
            rust.map(str::to_owned),
        )
    };
    let members = BTreeSet::from(["app".to_owned(), "engine".to_owned()]);
    let good = [
        package("app", Some("1.89")),
        package("engine", Some("1.89")),
        package("at", Some("1.89.0")),
        package("below", Some("1.60")),
        package("none", None),
    ];
    assert_eq!(msrv_problems("1.89", &good, &members), Vec::<String>::new());

    let mut newer = good.to_vec();
    newer.push(package("newer", Some("1.89.1")));
    assert_eq!(
        msrv_problems("1.89", &newer, &members),
        ["newer 1.0.0 requires Rust 1.89.1, above the declared 1.89"]
    );

    let mut spelled = good.to_vec();
    spelled[1] = package("engine", Some("1.89.0"));
    assert_eq!(
        msrv_problems("1.89", &spelled, &members),
        Vec::<String>::new()
    );

    let mut mismatched = good.to_vec();
    mismatched[1] = package("engine", None);
    assert_eq!(
        msrv_problems("1.89", &mismatched, &members),
        ["workspace member engine declares rust-version None, not \"1.89\""]
    );

    let unread = [
        package("app", Some("1.89")),
        package("engine", Some("1.89")),
        package("none", None),
    ];
    assert_eq!(
        msrv_problems("1.89", &unread, &members),
        ["no dependency declares a rust-version"]
    );

    let mut malformed = good.to_vec();
    malformed.push(package("odd", Some("1.x")));
    assert_eq!(
        msrv_problems("1.89", &malformed, &members),
        ["odd 1.0.0: rust-version \"1.x\" is not 1 to 3 numbers"]
    );
}

/// The problems with a packaged crate's file list: a file other than a Rust
/// source under `src/`, the licence files, the README where `readme` allows
/// one, and Cargo's own files ([`CARGO_FILES`]); a test source under `src/`
/// (a `tests.rs` or a `tests/` directory at any depth) or a by-product there
/// (a name starting with `.` or ending in `~`); and a list without `src/lib.rs`, so a
/// list that is empty or misread does not pass.
fn package_problems(files: &[&str], readme: bool) -> Vec<String> {
    let mut problems = Vec::new();
    for &file in files {
        let source = file.starts_with("src/") && file.ends_with(".rs");
        // A test module or tree at any depth (`tests.rs` or a `tests/`
        // directory) or a by-product (a hidden name or a `name~` backup), as
        // both `include` lists exclude them.
        let test = file.split('/').skip(1).any(|part| {
            part == "tests" || part == "tests.rs" || part.starts_with('.') || part.ends_with('~')
        });
        let allowed = (source && !test)
            || CARGO_FILES.contains(&file)
            || ["LICENSE", "NOTICE"].contains(&file)
            || (readme && file == "README.md");
        if !allowed {
            problems.push(format!("ships {file}"));
        }
    }
    if !files.contains(&"src/lib.rs") {
        problems.push("does not ship src/lib.rs".to_owned());
    }
    problems
}

/// Each packaged crate, as `cargo package --list` lists it, holds only its
/// Rust sources, licence files and Cargo's own files (and the application's
/// README): no tests, fixtures, fixture signing keys, documentation,
/// reference clones or repository housekeeping (docs/release.md, "Packaged
/// crates"). A tree with uncommitted changes is listed as it stands.
#[test]
fn packaged_crates_ship_only_sources_and_licence_files() {
    for package in PACKAGES {
        let list = cargo(&[
            "package",
            "--list",
            "--locked",
            "--allow-dirty",
            "-p",
            package,
        ]);
        let files = list.lines().collect::<Vec<_>>();
        let problems = package_problems(&files, package == "rssig");
        assert!(problems.is_empty(), "{package}: {problems:#?}");
    }
}

#[test]
fn the_package_check_reports_test_material_and_a_missing_library() {
    let good = [
        "Cargo.toml",
        "Cargo.toml.orig",
        "Cargo.lock",
        "LICENSE",
        "NOTICE",
        "src/lib.rs",
        "src/parse/pe.rs",
        // A name that only contains "tests" is not a test module.
        "src/contests.rs",
    ];
    assert_eq!(package_problems(&good, false), Vec::<String>::new());
    let with_readme = [&good[..], &["README.md"]].concat();
    assert_eq!(package_problems(&with_readme, true), Vec::<String>::new());
    assert_eq!(package_problems(&with_readme, false), ["ships README.md"]);

    for stray in [
        "src/tests.rs",
        "src/tests/fixtures.rs",
        "src/verify/tests.rs",
        "src/verify/tests/keys.rs",
        "src/._lib.rs",
        "src/parse/.#pe.rs",
        "src/.hidden/pe.rs",
        "src/pe.rs~",
        "tests/cli.rs",
        "tests/fixtures/keys/leaf.key.pem",
        "src/key.pem",
        "docs/release.md",
        "jsign/README.md",
        "osslsigncode/osslsigncode.c",
        "AGENTS.md",
    ] {
        let files = [&good[..], &[stray]].concat();
        assert_eq!(
            package_problems(&files, true),
            [format!("ships {stray}")],
            "{stray}"
        );
    }
    assert_eq!(
        package_problems(&["Cargo.toml", "src/main.rs"], false),
        ["does not ship src/lib.rs"]
    );
}
