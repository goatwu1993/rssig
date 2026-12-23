//! Release support checks (docs/release.md): the declared minimum supported
//! Rust version is not below what a locked dependency declares, and each
//! packaged crate ships only its sources and licence files.
//!
//! Both run Cargo itself (the `CARGO` that runs the tests), never the `rssig`
//! binary: what Cargo resolves and packages is the claim being checked.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::Command,
};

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
/// not (a dependency of a feature or platform the build left out, on a cold
/// cache). A
/// failure reports both runs' errors, so a network error online does not hide
/// the real one offline. Without `CARGO` (the test binary run by hand), the
/// `cargo` on `PATH` runs.
pub(crate) fn cargo(args: &[&str]) -> String {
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

/// Product code reads PEM with its own reader (TRUST-009), so no product
/// build compiles pem-rfc7468: only dev-dependencies enable a `pem` feature
/// that pulls it in (BUILD-T031). Every feature of both packages is on, and
/// every target's dependencies are read, so each smaller build is covered.
/// So that a check that read too little does not pass, the product tree
/// holds schannel, a Windows dependency of the system-root adapter, and the
/// tree with dev-dependencies holds pem-rfc7468.
#[test]
fn no_product_build_compiles_pem_rfc7468() {
    let tree = |edges: &str| {
        cargo(&[
            "tree",
            "--locked",
            "--workspace",
            "--all-features",
            "--target",
            "all",
            "--edges",
            edges,
            "--prefix",
            "none",
        ])
    };
    let holds = |tree: &str, name: &str| {
        tree.lines()
            .any(|line| line.split(' ').next() == Some(name))
    };
    let product = tree("normal,build");
    assert!(
        !holds(&product, "pem-rfc7468"),
        "a product build compiles it"
    );
    assert!(holds(&product, "schannel"), "only one target was read");
    assert!(
        holds(&tree("normal,build,dev"), "pem-rfc7468"),
        "dev-dependencies were not read"
    );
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

/// The engine feature sets `scripts/package-check.sh` builds
/// (BUILD-T010), relative to the repository root.
const PACKAGE_SETS: &str = "scripts/package-features.txt";

/// The sets `scripts/package-features.txt` must keep, as `(kind, set)`:
/// those of the CI jobs `library-features` and `verification-features`, which
/// build each on the host (`verify` is the default build) and type-check the
/// no_std ones for `thumbv7em-none-eabi` (BUILD-T010). Each compiles `cfg`
/// code no other packaged build does (the file says which), so dropping one
/// would leave code no packaged build compiles, which placing every feature
/// does not notice. The file may add sets.
const REQUIRED_PACKAGE_SETS: [(&str, &str); 11] = [
    ("host", "-"),
    ("host", "xml"),
    ("host", "std"),
    ("host", "msi"),
    ("host", "appx"),
    ("host", "appx,msi"),
    ("host", "verify-core"),
    ("host", "retrieval"),
    ("no_std", "-"),
    ("no_std", "xml"),
    ("no_std", "verify-core"),
];

/// What is wrong with `scripts/package-features.txt` against the engine's
/// features: a line that is not `<kind> <features> <why>` with a known kind,
/// a name that is no engine feature (a typo would make the build fail, or a
/// set silently differ from the one meant), a `covered` line naming more than
/// one feature, a set naming a feature twice or listed twice in any order, a
/// required set missing
/// (`REQUIRED_PACKAGE_SETS`), and an engine feature in no host set and not
/// covered, which no packaged build would compile alone.
fn package_set_problems(features: &BTreeSet<String>, text: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let mut placed = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut words = line.split_whitespace();
        let (Some(kind), Some(set), Some(_why)) = (words.next(), words.next(), words.next()) else {
            problems.push(format!("line {number}: not `<kind> <features> <why>`"));
            continue;
        };
        if !["host", "no_std", "covered"].contains(&kind) {
            problems.push(format!("line {number}: unknown kind `{kind}`"));
            continue;
        }
        let names: Vec<&str> = if set == "-" && kind != "covered" {
            Vec::new()
        } else {
            set.split(',').collect()
        };
        let mut sorted = names.clone();
        sorted.sort_unstable();
        if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
            problems.push(format!("line {number}: `{set}` names a feature twice"));
        }
        sorted.dedup();
        let key = if names.is_empty() {
            "-".to_owned()
        } else {
            sorted.join(",")
        };
        if !seen.insert((kind.to_owned(), key)) {
            problems.push(format!("line {number}: `{kind} {set}` listed twice"));
        }
        if kind == "covered" && names.len() != 1 {
            problems.push(format!("line {number}: `covered` names one feature"));
        }
        for name in sorted {
            if !features.contains(name) {
                problems.push(format!("line {number}: `{name}` is no engine feature"));
            } else if kind != "no_std" {
                placed.insert(name.to_owned());
            }
        }
    }
    for (kind, set) in REQUIRED_PACKAGE_SETS {
        if !seen.contains(&(kind.to_owned(), set.to_owned())) {
            problems.push(format!("required set `{kind} {set}` is missing"));
        }
    }
    for feature in features.difference(&placed) {
        problems.push(format!(
            "engine feature `{feature}` is in no host set and not covered"
        ));
    }
    problems
}

/// Every engine feature, as Cargo reads the engine's `[features]`, is built
/// alone from the packaged copy or covered by a named build, every name in
/// `scripts/package-features.txt` is one, and the required sets are there
/// (docs/testing.md, "Packaged crates").
#[test]
fn every_engine_feature_has_a_packaged_build() {
    let metadata = cargo(&["metadata", "--locked", "--no-deps", "--format-version", "1"]);
    let metadata: serde_json::Value = serde_json::from_str(&metadata).unwrap();
    let engine = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|package| package["name"] == "rssig-engine")
        .expect("cargo metadata lists rssig-engine");
    let features = engine["features"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect::<BTreeSet<_>>();
    assert!(features.contains("verify-core"), "{features:?}");
    let text = std::fs::read_to_string(root().join(PACKAGE_SETS)).unwrap();
    assert_eq!(package_set_problems(&features, &text), Vec::<String>::new());
}

/// The engine's reduced sets as a table of `docs/testing.md` lists them, as
/// `(host, no_std)` sets in the file's spelling (`-` for none): the table
/// whose first header cell starts "Engine features" and whose others are
/// exactly "Host" and "thumbv7em-none-eabi", a set per row (a code span, or
/// "none"), "built" in each column where built. `None` without such a table.
fn documented_package_sets(text: &str) -> Option<(Vec<String>, Vec<String>)> {
    use pulldown_cmark::{Event, Parser, Tag, TagEnd};
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut cell: Option<String> = None;
    let mut in_table = false;
    let mut found = false;
    for event in Parser::new_ext(text, crate::markdown_options()) {
        match event {
            Event::Start(Tag::Table(_)) => {
                in_table = true;
                rows.clear();
            }
            Event::End(TagEnd::Table) => {
                in_table = false;
                if rows
                    .first()
                    .and_then(|header| header.first())
                    .is_some_and(|first| first.starts_with("Engine features"))
                {
                    found = true;
                    break;
                }
            }
            Event::Start(Tag::TableHead | Tag::TableRow) if in_table => rows.push(Vec::new()),
            Event::Start(Tag::TableCell) if in_table => cell = Some(String::new()),
            Event::End(TagEnd::TableCell) if in_table => {
                let text = cell.take().unwrap_or_default();
                rows.last_mut().unwrap().push(text.trim().to_owned());
            }
            Event::Text(text) | Event::Code(text) => {
                if let Some(cell) = cell.as_mut() {
                    cell.push_str(&text);
                }
            }
            _ => {}
        }
    }
    // The columns by their headers, so a swapped or added column is not
    // read as another.
    if !found || rows[0][1..] != ["Host", "thumbv7em-none-eabi"] {
        return None;
    }
    let (mut host, mut no_std) = (Vec::new(), Vec::new());
    for row in &rows[1..] {
        let set = if row[0] == "none" { "-" } else { &row[0] };
        if row.get(1).is_some_and(|cell| cell == "built") {
            host.push(set.to_owned());
        }
        if row.get(2).is_some_and(|cell| cell == "built") {
            no_std.push(set.to_owned());
        }
    }
    Some((host, no_std))
}

/// The sets of one kind in `scripts/package-features.txt`, in order.
fn package_sets_of(text: &str, kind: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some(kind)).then(|| words.next().unwrap_or_default().to_owned())
        })
        .collect()
}

/// `make -s <args> CARGO=echo` from the root, with no make or
/// `LINT_SET_FILE` setting of the caller's: its exit status, standard
/// output and standard error.
#[cfg(unix)]
fn make_with_echo_cargo(args: &[&str]) -> (bool, String, String) {
    let output = Command::new("make")
        .args(["-s", "--no-print-directory", "CARGO=echo"])
        .args(args)
        .current_dir(root())
        .env_remove("MAKEFLAGS")
        .env_remove("MAKELEVEL")
        .env_remove("MFLAGS")
        .env_remove("GNUMAKEFLAGS")
        .env_remove("MAKEFILES")
        .env_remove("LINT_SET_FILE")
        .output()
        .expect("make runs");
    (
        output.status.success(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

/// `make lint-features` with `CARGO` set to `echo` and `extra` make
/// arguments: its exit status, every command it would run but its own
/// progress lines, one per line, and its standard error.
#[cfg(unix)]
fn lint_features_run(extra: &[&str]) -> (bool, Vec<String>, String) {
    let args: Vec<&str> = ["lint-features"].iter().chain(extra).copied().collect();
    let (ok, stdout, stderr) = make_with_echo_cargo(&args);
    let commands = stdout
        .lines()
        .filter(|line| !line.starts_with("lint-features: "))
        .map(str::to_owned)
        .collect();
    (ok, commands, stderr)
}

/// BUILD-T016: `make lint-features` runs Clippy on every target, warnings
/// denied, of the engine alone under each host set of
/// `scripts/package-features.txt` and `verify`, and of the application alone
/// under each of its collaborators, and it fails when it reads no host set
/// (a moved or reshaped file would otherwise leave `verify` alone); and
/// `make lint` runs it.
#[test]
#[cfg(unix)]
fn lint_features_lints_every_ci_set() {
    let file = std::fs::read_to_string(root().join(PACKAGE_SETS)).unwrap();
    let features = |set: &str| {
        if set == "-" {
            String::new()
        } else {
            format!(" --features {set}")
        }
    };
    let mut expected: Vec<String> = package_sets_of(&file, "host")
        .iter()
        .map(String::as_str)
        .chain(["verify"])
        .map(|set| {
            format!(
                "clippy -p rssig-engine --all-targets --locked --no-default-features{} -- -D warnings",
                features(set)
            )
        })
        .collect();
    expected.extend(["crl-fetch", "system-roots", "cli"].map(|set| {
        format!(
            "clippy -p rssig --all-targets --locked --no-default-features{} -- -D warnings",
            features(set)
        )
    }));
    let (ok, commands, stderr) = lint_features_run(&[]);
    assert!(ok, "{stderr}");
    assert!(package_sets_of(&file, "host").len() > 1);
    assert_eq!(commands, expected);
    let (ok, commands, stderr) = lint_features_run(&["LINT_SET_FILE=/dev/null"]);
    assert!(!ok, "no host set read must fail: {commands:?}");
    assert!(commands.is_empty(), "{commands:?}");
    assert!(
        stderr.contains("no host set read from /dev/null"),
        "{stderr}"
    );
    // `make lint` reaches it: under `-n` the recursive `$(MAKE)` line still
    // runs, so the dry run of `lint` holds the dry run of `lint-features`.
    let (ok, lint, stderr) = make_with_echo_cargo(&["-n", "lint"]);
    assert!(ok, "{stderr}");
    let (ok, dry_run, stderr) = make_with_echo_cargo(&["-n", "lint-features"]);
    assert!(ok, "{stderr}");
    assert!(dry_run.contains("echo clippy -p rssig-engine"), "{dry_run}");
    assert!(
        lint.contains(&dry_run),
        "make lint does not run lint-features"
    );
    // ... and fails when it fails: the recursive line ignores no error.
    let makefile = std::fs::read_to_string(root().join("Makefile")).unwrap();
    let lint_rule = makefile
        .split("\n\n")
        .find(|rule| rule.contains("\nlint: "))
        .expect("the Makefile has a lint rule");
    assert!(
        lint_rule
            .lines()
            .any(|line| line == "\t$(MAKE) --no-print-directory lint-features"),
        "{lint_rule}"
    );
    // A failing set stops it there, in either loop: a stand-in Cargo that
    // fails one set. It is a shell function, not a file, so no path (which
    // may hold a blank) or freshly written executable is involved.
    for failing_set in ["msi", "system-roots"] {
        let cargo = format!(
            "CARGO=stub() {{ echo \"$$*\"; case \"$$*\" in *\" --features {failing_set} -- \"*) return 101 ;; esac; }}; stub"
        );
        let (ok, commands, stderr) = lint_features_run(&[&cargo]);
        assert!(!ok, "a failing {failing_set} set must fail: {commands:?}");
        let failing = expected
            .iter()
            .position(|command| {
                command.ends_with(&format!(" --features {failing_set} -- -D warnings"))
            })
            .expect("the failing set is linted");
        assert!(failing + 1 < expected.len(), "a set follows {failing_set}");
        assert_eq!(commands, expected[..=failing], "{stderr}");
    }
}

/// The engine's test-only features, read from `engine/Cargo.toml`: those of
/// its `[features]` table whose comment starts "Testing only" or "Fuzzing
/// only".
fn test_only_engine_features(manifest: &str) -> BTreeSet<String> {
    let mut features = BTreeSet::new();
    let mut in_features = false;
    let mut first_comment: Option<&str> = None;
    let mut previous_was_comment = false;
    for line in manifest.lines() {
        if line.starts_with('[') {
            in_features = line == "[features]";
        }
        if line.starts_with('#') {
            if !previous_was_comment {
                first_comment = Some(line);
            }
            previous_was_comment = true;
            continue;
        }
        previous_was_comment = false;
        let name = line.split_once(" = ").map(|(name, _)| name);
        if let (true, Some(name), Some(comment)) = (in_features, name, first_comment)
            && !name.starts_with(char::is_whitespace)
            && (comment.starts_with("# Testing only") || comment.starts_with("# Fuzzing only"))
        {
            features.insert(name.to_owned());
        }
        first_comment = None;
    }
    features
}

/// The features a manifest's `rssig-engine` dependency in `section`
/// (`dependencies` or `dev-dependencies`) enables, on one line as every
/// manifest of the repository writes it.
fn engine_dependency_features(manifest: &str, section: &str) -> BTreeSet<String> {
    let mut current = "";
    for line in manifest.lines() {
        if let Some(header) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            current = header;
        } else if current == section && line.starts_with("rssig-engine = ") {
            let list = line
                .split_once("features = [")
                .and_then(|(_, rest)| rest.split_once(']'))
                .unwrap_or_else(|| panic!("no feature list in {line}"))
                .0;
            return list
                .split(',')
                .map(|name| name.trim().trim_matches('"').to_owned())
                .filter(|name| !name.is_empty())
                .collect();
        }
    }
    panic!("no rssig-engine in [{section}]");
}

/// The lines of a manifest that mention debug assertions outside a comment,
/// in any spelling TOML allows a profile key (a dotted or quoted key, a
/// header with a trailing comment, an inline table). No line scan of the
/// profile tables could tell the release profile's from the others', so the
/// workspace manifest mentions them nowhere.
fn debug_assertion_lines(manifest: &str) -> Vec<String> {
    manifest
        .lines()
        .filter(|line| {
            let code = line.split('#').next().unwrap_or_default();
            code.contains("debug-assertions") || code.contains("debug_assertions")
        })
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_manifest_that_sets_debug_assertions_is_found() {
    let ok = "[profile.release]\nlto = true # not debug-assertions\n# debug-assertions = true\n";
    assert_eq!(debug_assertion_lines(ok), Vec::<String>::new());
    for bad in [
        "[profile.release]\ndebug-assertions = true\n",
        "[profile.release] # CRL-T100\ndebug-assertions = true\n",
        "[profile.release]\npackage.rssig-engine.debug-assertions = true\n",
        "[profile]\nrelease.debug-assertions = true\n",
        "[profile.release]\n\"debug-assertions\" = true\n",
        "[profile.release.package.\"*\"]\n  debug-assertions = true\n",
        "profile = { release = { debug-assertions = true } }\n",
    ] {
        assert_eq!(debug_assertion_lines(bad).len(), 1, "{bad}");
    }
}

/// BUILD-T018: `make lint-release` runs Clippy in the release profile, which
/// has no debug assertions, on the engine with each test-only feature alone
/// and the combinations the application's dev-dependency, `fuzz/`, `limbo/`
/// and `pkits/` use, then on the whole workspace; and `make lint` runs it.
/// The revocation cross-check compiles only with debug assertions, so what
/// only it uses is dead code in a release build that the debug run cannot
/// see.
#[test]
#[cfg(unix)]
fn lint_release_lints_every_test_only_feature_without_debug_assertions() {
    let expected_sets = [
        "revocation-crosscheck,path-differential,crl-differential",
        "revocation-crosscheck",
        "path-differential",
        "crl-differential",
        "chain-harness",
        "fuzzing",
        "retrieval,fuzzing,chain-harness,path-differential,crl-differential",
        "revocation-crosscheck,path-differential,crl-differential,chain-harness",
    ];
    let mut expected: Vec<String> = expected_sets
        .iter()
        .map(|set| {
            format!(
                "clippy --release --config profile.release.debug-assertions=false -p rssig-engine --lib --locked --features {set} -- -D warnings"
            )
        })
        .collect();
    expected.push("clippy --release --config profile.release.debug-assertions=false --all-targets --locked -- -D warnings".to_owned());
    let run = |extra: &[&str]| {
        let args: Vec<&str> = ["lint-release"].iter().chain(extra).copied().collect();
        let (ok, stdout, stderr) = make_with_echo_cargo(&args);
        let commands: Vec<String> = stdout
            .lines()
            .filter(|line| !line.starts_with("lint-release: "))
            .map(str::to_owned)
            .collect();
        (ok, commands, stderr)
    };
    let (ok, commands, stderr) = run(&[]);
    assert!(ok, "{stderr}");
    assert_eq!(commands, expected);

    // Every test-only feature of the engine runs alone and in a combination,
    // so a feature added later fails here until it is placed.
    let engine = std::fs::read_to_string(root().join("engine/Cargo.toml")).unwrap();
    let test_only = test_only_engine_features(&engine);
    assert_eq!(
        test_only.iter().map(String::as_str).collect::<Vec<_>>(),
        [
            "chain-harness",
            "crl-differential",
            "fuzzing",
            "path-differential",
            "revocation-crosscheck"
        ],
        "a test-only feature was added or removed: place it in LINT_RELEASE_SETS"
    );
    let sets: Vec<BTreeSet<&str>> = expected_sets
        .iter()
        .map(|set| set.split(',').collect())
        .collect();
    for feature in &test_only {
        assert!(
            sets.iter()
                .any(|set| set.len() == 1 && set.contains(feature.as_str())),
            "{feature} is not linted alone"
        );
        assert!(
            sets.iter()
                .any(|set| set.len() > 1 && set.contains(feature.as_str())),
            "{feature} is not linted in a combination"
        );
    }
    // Each manifest that enables the engine's test-only features enables a
    // set that is run, so a manifest that gains or drops one is noticed.
    for (manifest, section) in [
        ("Cargo.toml", "dev-dependencies"),
        ("fuzz/Cargo.toml", "dependencies"),
        ("limbo/Cargo.toml", "dependencies"),
        ("pkits/Cargo.toml", "dependencies"),
    ] {
        let text = std::fs::read_to_string(root().join(manifest)).unwrap();
        let mut features = engine_dependency_features(&text, section);
        features.remove("verify");
        let features: BTreeSet<&str> = features.iter().map(String::as_str).collect();
        assert!(
            features.iter().any(|f| test_only.contains(*f)),
            "{manifest} enables no test-only feature"
        );
        assert!(
            sets.contains(&features),
            "{manifest} enables {features:?}, which no release run lints"
        );
    }

    // A release build has no debug assertions only if nothing turns them on
    // for the engine: no mention of debug assertions in the workspace
    // manifest, as `limbo/` and `pkits/` have for their own release profile,
    // and none in a Cargo configuration file of the repository. The
    // `--config` each command passes (asserted above) covers a release
    // profile in a configuration file outside the repository and the
    // profile's environment variable, not a package override or `RUSTFLAGS`.
    let root_manifest = std::fs::read_to_string(root().join("Cargo.toml")).unwrap();
    assert_eq!(debug_assertion_lines(&root_manifest), Vec::<String>::new());
    for name in [".cargo/config.toml", ".cargo/config"] {
        if let Ok(config) = std::fs::read_to_string(root().join(name)) {
            assert!(
                !config.contains("debug-assertions") && !config.contains("debug_assertions"),
                "{name} sets debug assertions"
            );
        }
    }

    // `make lint` reaches it, on a line that ignores no error.
    let (ok, lint, stderr) = make_with_echo_cargo(&["-n", "lint"]);
    assert!(ok, "{stderr}");
    let (ok, dry_run, stderr) = make_with_echo_cargo(&["-n", "lint-release"]);
    assert!(ok, "{stderr}");
    assert!(dry_run.contains("echo clippy --release"), "{dry_run}");
    assert!(
        lint.contains(&dry_run),
        "make lint does not run lint-release"
    );
    let makefile = std::fs::read_to_string(root().join("Makefile")).unwrap();
    let lint_rule = makefile
        .split("\n\n")
        .find(|rule| rule.contains("\nlint: "))
        .expect("the Makefile has a lint rule");
    assert!(
        lint_rule
            .lines()
            .any(|line| line == "\t$(MAKE) --no-print-directory lint-release"),
        "{lint_rule}"
    );

    // A failing run stops it there: a stand-in Cargo that fails one set, and
    // one that fails the workspace run.
    for (failing, pattern) in [
        ("chain-harness", " --features chain-harness -- ".to_owned()),
        ("the workspace", " --all-targets ".to_owned()),
    ] {
        let cargo = format!(
            "CARGO=stub() {{ echo \"$$*\"; case \"$$*\" in *\"{pattern}\"*) return 101 ;; esac; }}; stub"
        );
        let (ok, commands, stderr) = run(&[&cargo]);
        assert!(!ok, "a failing {failing} run must fail: {commands:?}");
        let at = expected
            .iter()
            .position(|command| command.contains(&pattern))
            .expect("the failing run is linted");
        assert_eq!(commands, expected[..=at], "{stderr}");
    }
}

#[test]
fn the_test_only_features_are_read_from_their_comments() {
    let manifest = "[package]\nx = 1\n\n[features]\ndefault = [\"a\"]\n# Plain.\n\
        a = []\n# Testing only, never for a product build: b.\n# More.\nb = [\"dep:c\"]\n\
        # Fuzzing only: d.\nd = [\n    \"a\",\n]\n# Not first: Testing only.\n\
        e = []\n# Testing only\n\n[other]\nf = 1\n# Testing only\ng = 1\n";
    assert_eq!(
        test_only_engine_features(manifest),
        ["b", "d"].map(str::to_owned).into_iter().collect()
    );
    let deps = "[dependencies]\nrssig-engine = { path = \"e\", features = [\"verify\", \"x\"] }\n\
        [dev-dependencies]\nrssig-engine = { path = \"e\", features = [\"y\"] }\n";
    assert_eq!(
        engine_dependency_features(deps, "dev-dependencies"),
        ["y".to_owned()].into_iter().collect()
    );
    assert_eq!(
        engine_dependency_features(deps, "dependencies"),
        ["verify", "x"].map(str::to_owned).into_iter().collect()
    );
}

/// `docs/testing.md`, "Packaged crates", tables exactly the reduced sets
/// `scripts/package-features.txt` builds, in its order.
#[test]
fn the_documented_package_sets_are_the_built_ones() {
    let doc = std::fs::read_to_string(root().join("docs/testing.md")).unwrap();
    let file = std::fs::read_to_string(root().join(PACKAGE_SETS)).unwrap();
    let (host, no_std) = documented_package_sets(&doc).expect("docs/testing.md tables the sets");
    assert_eq!(host, package_sets_of(&file, "host"));
    assert_eq!(no_std, package_sets_of(&file, "no_std"));
}

#[test]
fn the_documented_sets_are_read_from_their_table() {
    let doc = "| Package | Features |\n| --- | --- |\n| `x` | `y` |\n\n\
               | Engine features (`--features`) | Host | `thumbv7em-none-eabi` |\n| --- | --- | --- |\n\
               | none | built | built |\n| `msi,appx` | built | |\n| `xml` | | built |\n";
    assert_eq!(
        documented_package_sets(doc),
        Some((
            vec!["-".to_owned(), "msi,appx".to_owned()],
            vec!["-".to_owned(), "xml".to_owned()]
        ))
    );
    assert_eq!(
        documented_package_sets("| a | b |\n| --- | --- |\n| c | d |\n"),
        None
    );
    // Columns swapped, or one added, are no such table, though each is a
    // table: its delimiter and body rows are as wide as its header.
    for header in [
        "| Engine features | thumbv7em-none-eabi | Host |",
        "| Engine features | Host | thumbv7em-none-eabi | Other |",
    ] {
        let width = header.matches('|').count() - 1;
        let doc = format!(
            "{header}\n|{}\n|{}\n",
            " --- |".repeat(width),
            " built |".repeat(width)
        );
        let columns =
            pulldown_cmark::Parser::new_ext(&doc, crate::markdown_options()).find_map(|event| {
                match event {
                    pulldown_cmark::Event::Start(pulldown_cmark::Tag::Table(columns)) => {
                        Some(columns.len())
                    }
                    _ => None,
                }
            });
        assert_eq!(columns, Some(width), "{doc}");
        assert_eq!(documented_package_sets(&doc), None, "{header}");
    }
}

#[test]
fn the_package_sets_check_reports_an_unplaced_feature_and_an_unknown_name() {
    // The required sets' features, those only `all` places, and `extra`.
    let mut features = REQUIRED_PACKAGE_SETS
        .iter()
        .flat_map(|(_, set)| set.split(','))
        .filter(|name| *name != "-")
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    features.extend(["default", "verify", "extra"].map(str::to_owned));
    let required = REQUIRED_PACKAGE_SETS
        .iter()
        .map(|(kind, set)| format!("{kind} {set} why\n"))
        .collect::<String>();
    let all = "host default,verify,extra rest\n";
    let good = format!("# comment\n\n{required}{all}");
    assert_eq!(package_set_problems(&features, &good), Vec::<String>::new());

    // A feature only a no_std set builds is not placed: the host builds it
    // nowhere alone.
    let no_std_only = format!("{required}host default,verify d\nno_std extra x\n");
    assert_eq!(
        package_set_problems(&features, &no_std_only),
        ["engine feature `extra` is in no host set and not covered"]
    );
    for (text, problem) in [
        ("host std,xlm typo\n", "line 1: `xlm` is no engine feature"),
        ("host std\n", "line 1: not `<kind> <features> <why>`"),
        ("target std why\n", "line 1: unknown kind `target`"),
        (
            "covered std,xml why\n",
            "line 1: `covered` names one feature",
        ),
        ("covered - why\n", "line 1: `-` is no engine feature"),
        (
            "host std,msi a\nhost std,msi b\n",
            "line 2: `host std,msi` listed twice",
        ),
        (
            "host std,msi a\nhost msi,std b\n",
            "line 2: `host msi,std` listed twice",
        ),
        (
            "host xml,xml,msi a\n",
            "line 1: `xml,xml,msi` names a feature twice",
        ),
        (
            "host xlm,xlm a\n",
            "line 1: `xlm,xlm` names a feature twice",
        ),
    ] {
        let text = format!("{text}{required}{all}");
        let mut expected = vec![problem.to_owned()];
        if text.starts_with("host xlm,xlm") {
            // Once, for both mentions.
            expected.push("line 1: `xlm` is no engine feature".to_owned());
        }
        assert_eq!(package_set_problems(&features, &text), expected, "{text}");
    }
    // A repeat inside a set is the same build as the set without it.
    let text = format!("host std,xml a\nhost std,xml,xml b\n{required}{all}");
    assert_eq!(
        package_set_problems(&features, &text),
        [
            "line 2: `std,xml,xml` names a feature twice",
            "line 2: `host std,xml,xml` listed twice"
        ],
        "{text}"
    );
    for (kind, set) in REQUIRED_PACKAGE_SETS {
        let text = required
            .lines()
            .filter(|line| *line != format!("{kind} {set} why"))
            .map(|line| format!("{line}\n"))
            .collect::<String>()
            + all;
        // Dropping a set may also leave its feature unplaced.
        let problems = package_set_problems(&features, &text);
        assert_eq!(
            problems.first(),
            Some(&format!("required set `{kind} {set}` is missing")),
            "{text}"
        );
        assert!(
            problems[1..]
                .iter()
                .all(|problem| problem.ends_with("is in no host set and not covered")),
            "{problems:?}"
        );
    }
}

/// A note on the real standard error, which libtest does not capture, so a
/// skipped case shows on a passing run too.
#[cfg(unix)]
fn note(text: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{text}");
}

/// `scripts/package-check.sh` run with stand-ins for Cargo and rustc that
/// log their arguments, and `bin` first on `PATH`: each build it asks Cargo
/// for, what it asks rustc (`<which rustc>|<RUSTUP_TOOLCHAIN>|<arguments>`),
/// and its standard error. It fails the test unless the script succeeds.
#[cfg(unix)]
fn run_package_check(
    scratch: &Path,
    bin: &Path,
    cargo: &str,
    env: &[(&str, &Path)],
    libdir: &Path,
) -> (Vec<String>, Vec<String>, String) {
    let (code, calls, asked, stderr) = try_package_check(scratch, bin, cargo, env, libdir);
    assert_eq!(code, Some(0), "{stderr}");
    (calls, asked, stderr)
}

/// `run_package_check` without the check that the script succeeded.
#[cfg(unix)]
fn try_package_check(
    scratch: &Path,
    bin: &Path,
    cargo: &str,
    env: &[(&str, &Path)],
    libdir: &Path,
) -> (Option<i32>, Vec<String>, Vec<String>, String) {
    package_check_from(scratch, false, bin, cargo, env, libdir)
}

/// `try_package_check`, run from `scratch` by the script's absolute path,
/// or, with `from_root`, from the repository root by its relative path, as
/// `make package-check` runs it. The script's exit code comes first.
#[cfg(unix)]
fn package_check_from(
    scratch: &Path,
    from_root: bool,
    bin: &Path,
    cargo: &str,
    env: &[(&str, &Path)],
    libdir: &Path,
) -> (Option<i32>, Vec<String>, Vec<String>, String) {
    use std::os::unix::process::CommandExt;
    let logs = scratch.join("logs");
    let _ = std::fs::remove_dir_all(&logs);
    std::fs::create_dir_all(&logs).unwrap();
    let temp = scratch.join("tmp");
    let _ = std::fs::remove_dir_all(&temp);
    std::fs::create_dir_all(&temp).unwrap();
    let mut path = std::ffi::OsString::from(bin);
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap_or_default());
    let (script, directory) = if from_root {
        (Path::new("scripts/package-check.sh").to_owned(), root())
    } else {
        (root().join("scripts/package-check.sh"), scratch)
    };
    let output = Command::new("sh")
        .arg(script)
        .arg("--allow-dirty")
        .env("PATH", path)
        .env("CARGO", cargo)
        .env_remove("RUSTC")
        .env_remove("CARGO_BUILD_RUSTC")
        .env_remove("RUSTUP_TOOLCHAIN")
        // Rustup sets these for what it runs; a run names its own.
        .env_remove("CARGO_HOME")
        .env_remove("RUSTUP_HOME")
        // The script's private home is under the target directory: every run
        // gets its own, never the developer's `target/package-check-home`.
        .env("CARGO_TARGET_DIR", scratch.join("target"))
        .env_remove("STUB_FAIL")
        .env_remove("STUB_FAIL_CARGO")
        .env_remove("STUB_SIGNAL")
        .env_remove("CDPATH")
        .env("TMPDIR", &temp)
        .current_dir(directory)
        // Its own process group, which a stand-in may signal.
        .process_group(0)
        .envs(env.iter().map(|(name, value)| (name, value)))
        .env("STUB_LOGS", &logs)
        .env("STUB_LIBDIR", libdir)
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    let read = |name: &str| {
        std::fs::read_to_string(logs.join(name))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    // Every Cargo command runs from the root, so Cargo reads the
    // repository's configuration.
    let root_directory = root().canonicalize().unwrap();
    for directory in read("cargo-directory") {
        assert_eq!(Path::new(&directory), root_directory);
    }
    // The script leaves no temporary file behind, however it ends.
    let left = std::fs::read_dir(&temp).unwrap().count();
    assert_eq!(left, 0, "temporary files left in {}", temp.display());
    (output.status.code(), read("cargo"), read("rustc"), stderr)
}

/// The Cargo calls `scripts/package-check.sh` makes, from the sets file:
/// the workspace, every feature, each host set, then each no_std set when
/// `no_std`, every one with `--allow-dirty` passed through.
#[cfg(unix)]
fn expected_package_calls(prefix: &str, no_std: bool) -> Vec<String> {
    let text = std::fs::read_to_string(root().join(PACKAGE_SETS)).unwrap();
    let sets = |kind: &str| package_sets_of(&text, kind);
    let engine = |set: &str, target: &str| {
        let features = if set == "-" {
            String::new()
        } else {
            format!(" --features {set}")
        };
        format!(
            "{prefix}package -p rssig-engine --locked --no-default-features{features}{target} --allow-dirty"
        )
    };
    let mut calls = vec![
        format!("{prefix}package --workspace --locked --allow-dirty"),
        format!("{prefix}package -p rssig-engine --locked --all-features --allow-dirty"),
    ];
    calls.extend(sets("host").iter().map(|set| engine(set, "")));
    if no_std {
        calls.extend(
            sets("no_std")
                .iter()
                .map(|set| engine(set, " --target thumbv7em-none-eabi")),
        );
    }
    calls
}

/// `make package-check` passes a multi-word `CARGO` through (`cargo
/// +1.89.0`), builds every set in `scripts/package-features.txt`, and asks
/// the rustc of Cargo's own toolchain whether `thumbv7em-none-eabi` is
/// installed: `RUSTC`, else `CARGO_BUILD_RUSTC`, else the `rustc` beside a
/// `CARGO` path, else `rustc` on `PATH`, each given CARGO's `+toolchain` as
/// `RUSTUP_TOOLCHAIN`; it skips the no_std builds with a message where that
/// rustc has no such target.
#[cfg(unix)]
#[test]
fn the_package_check_script_builds_each_set_with_cargos_toolchain() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-package-check-{}", std::process::id()));
    let _remove = crate::Scratch::new(&scratch);
    // Each stand-in rustc logs its label; `on path` is first on PATH, `beside`
    // sits beside a Cargo named by path, and `named` has a space in its name.
    let stub = |path: &Path, body: String| {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    // The stand-in Cargo fails a build whose arguments hold STUB_FAIL_CARGO.
    let cargo = "printf '%s\\n' \"$*\" >> \"$STUB_LOGS/cargo\"\npwd -P >> \"$STUB_LOGS/cargo-directory\"\nif [ -n \"${STUB_FAIL_CARGO:-}\" ]; then case \"$*\" in *\"$STUB_FAIL_CARGO\"*) exit 101 ;; esac; fi\n".to_owned();
    let rustc = |label: &str| {
        format!(
            "printf '%s|%s|%s\\n' '{label}' \"${{RUSTUP_TOOLCHAIN:-}}\" \"$*\" >> \"$STUB_LOGS/rustc\"\nif [ -n \"${{STUB_FAIL:-}}\" ]; then echo 'error: no such toolchain' >&2; exit 1; fi\nif [ -n \"${{STUB_SIGNAL:-}}\" ]; then kill -s \"$STUB_SIGNAL\" 0; sleep 5; fi\nprintf '%s\\n' \"$STUB_LIBDIR\"\n"
        )
    };
    let on_path = scratch.join("on path");
    stub(&on_path.join("cargo"), cargo.clone());
    stub(&on_path.join("rustc"), rustc("on path"));
    let beside = scratch.join("beside");
    stub(&beside.join("cargo"), cargo.clone());
    stub(&beside.join("rustc"), rustc("beside"));
    let named = scratch.join("tool chain/named rustc");
    stub(&named, rustc("named"));
    let blank = scratch.join("tool chain");
    stub(&blank.join("cargo"), cargo.clone());
    stub(&blank.join("rustc"), rustc("blank"));
    let installed = scratch.join("lib");
    std::fs::create_dir_all(&installed).unwrap();
    let missing = scratch.join("missing");
    let probe = "--print target-libdir --target thumbv7em-none-eabi";

    // A bare `cargo +1.89.0`, as most runs have it: rustc on PATH, given the
    // toolchain.
    let (calls, asked, _) = run_package_check(&scratch, &on_path, "cargo +1.89.0", &[], &installed);
    assert_eq!(calls, expected_package_calls("+1.89.0 ", true));
    assert_eq!(asked, [format!("on path|1.89.0|{probe}")]);

    let (calls, asked, stderr) =
        run_package_check(&scratch, &on_path, "cargo +1.89.0", &[], &missing);
    assert_eq!(calls, expected_package_calls("+1.89.0 ", false));
    assert_eq!(asked, [format!("on path|1.89.0|{probe}")]);
    assert!(
        stderr.contains("SKIPPED the engine for thumbv7em-none-eabi")
            && stderr
                .contains("rustc (toolchain 1.89.0) has no such target; run `rustup target add"),
        "{stderr}"
    );

    // RUSTC, or else CARGO_BUILD_RUSTC, names the compiler, a path with a
    // space included, and still gets the toolchain, as rustup gives it to
    // what Cargo runs.
    for name in ["RUSTC", "CARGO_BUILD_RUSTC"] {
        let (calls, asked, _) = run_package_check(
            &scratch,
            &on_path,
            "cargo +1.89.0",
            &[(name, &named)],
            &installed,
        );
        assert_eq!(calls, expected_package_calls("+1.89.0 ", true), "{name}");
        assert_eq!(asked, [format!("named|1.89.0|{probe}")], "{name}");
    }
    // RUSTC wins over CARGO_BUILD_RUSTC, as in Cargo.
    let other = beside.join("rustc");
    let (_, asked, _) = run_package_check(
        &scratch,
        &on_path,
        "cargo",
        &[("RUSTC", &named), ("CARGO_BUILD_RUSTC", &other)],
        &installed,
    );
    assert_eq!(asked, [format!("named||{probe}")]);

    // rustup reads a `+toolchain` only right after `cargo`.
    let (calls, asked, _) =
        run_package_check(&scratch, &on_path, "cargo --offline +9.9", &[], &installed);
    assert_eq!(calls, expected_package_calls("--offline +9.9 ", true));
    assert_eq!(asked, [format!("on path||{probe}")]);

    // A rustc that cannot be asked is reported with its error, not as a
    // missing target.
    let (calls, _, stderr) = run_package_check(
        &scratch,
        &on_path,
        "cargo",
        &[("STUB_FAIL", &installed)],
        &installed,
    );
    assert_eq!(calls, expected_package_calls("", false));
    assert!(
        stderr.contains(
            "rustc could not be asked for its target-libdir:\n    error: no such toolchain"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains("rustup target add"), "{stderr}");
    // A skip message shows the rustc as named, a backslash included.
    let backslash = scratch.join(r"back\cslash/rustc");
    stub(&backslash, rustc("backslash"));
    let (_, _, stderr) = run_package_check(
        &scratch,
        &on_path,
        "cargo",
        &[("RUSTC", &backslash)],
        &missing,
    );
    assert!(
        stderr.contains(&format!(
            "  {} has no such target; run `rustup target add thumbv7em-none-eabi`\n",
            backslash.display()
        )),
        "{stderr}"
    );

    // A rustc that answers with nothing is reported as such.
    let (_, _, stderr) = run_package_check(&scratch, &on_path, "cargo", &[], Path::new(""));
    assert!(
        stderr.contains("rustc printed no target-libdir"),
        "{stderr}"
    );

    // Stopped by a signal while it asks rustc, the script exits as that
    // signal ends a process (128 and its number), removing its temporary
    // file (checked by `package_check_from`).
    // A signal ignored when the tests started (`nohup`, a background job)
    // stays ignored in every shell below, which can neither trap nor reset
    // it: such a case is skipped with a message.
    for (signal, expected) in [("HUP", 129), ("INT", 130), ("TERM", 143)] {
        let killed = Command::new("sh")
            .args(["-c", "kill -s \"$1\" $$; exit 0", "sh", signal])
            .status()
            .unwrap();
        if killed.success() {
            note(&format!(
                "skipped the {signal} case: {signal} is ignored here"
            ));
            continue;
        }
        let (code, _, asked, _) = try_package_check(
            &scratch,
            &on_path,
            "cargo",
            &[("STUB_SIGNAL", Path::new(signal))],
            &installed,
        );
        assert_eq!(code, Some(expected), "{signal}");
        assert_eq!(asked, [format!("on path||{probe}")], "{signal}");
    }

    // The first build that fails fails the script, and no build follows it:
    // a host set, and a no_std one.
    let all = expected_package_calls("", true);
    for failing in ["--features msi --allow-dirty", "--features xml --target"] {
        let (code, calls, _, stderr) = try_package_check(
            &scratch,
            &on_path,
            "cargo",
            &[("STUB_FAIL_CARGO", Path::new(failing))],
            &installed,
        );
        assert_eq!(code, Some(101), "{failing}: {stderr}");
        let last = all.iter().position(|call| call.contains(failing)).unwrap();
        assert_eq!(calls, all[..=last], "{failing}");
    }

    // `make package-check` runs the script by a relative path from the
    // root; a CDPATH, which makes `cd` print where it went, changes nothing.
    let cdpath = std::ffi::OsString::from(format!("{}:.", scratch.display()));
    let (code, calls, _, stderr) = package_check_from(
        &scratch,
        true,
        &on_path,
        "cargo",
        &[("CDPATH", Path::new(&cdpath))],
        &installed,
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(calls, expected_package_calls("", true));

    // CARGO's words are split, never globbed, in the caller's directory or
    // the root.
    std::fs::write(scratch.join("--config=x1"), "").unwrap();
    let (calls, _, _) = run_package_check(
        &scratch,
        &on_path,
        "cargo --config=x[1] --c*",
        &[],
        &installed,
    );
    assert_eq!(calls, expected_package_calls("--config=x[1] --c* ", true));

    // The log shows each command as run, a backslash included.
    let (_, _, stderr) = run_package_check(&scratch, &on_path, "cargo", &[], &installed);
    assert!(
        stderr.contains("package-check: cargo package --workspace --locked --allow-dirty\n"),
        "{stderr}"
    );
    let (calls, _, stderr) =
        run_package_check(&scratch, &on_path, r"cargo --config=a\cb", &[], &installed);
    assert_eq!(calls, expected_package_calls(r"--config=a\cb ", true));
    assert!(
        stderr.contains(
            r"package-check: cargo --config=a\cb package --workspace --locked --allow-dirty"
        ),
        "{stderr}"
    );

    // A CARGO that is a path alone may hold blanks, and asks the rustc
    // beside it.
    let cargo = blank.join("cargo");
    let (calls, asked, _) =
        run_package_check(&scratch, &on_path, cargo.to_str().unwrap(), &[], &installed);
    assert_eq!(calls, expected_package_calls("", true));
    assert_eq!(asked, [format!("blank||{probe}")]);

    // Relative paths are the caller's: the script runs from `scratch`, and
    // makes them absolute before it changes to the root.
    let (calls, asked, _) = run_package_check(&scratch, &on_path, "beside/cargo", &[], &installed);
    assert_eq!(calls, expected_package_calls("", true));
    assert_eq!(asked, [format!("beside||{probe}")]);
    let (_, asked, _) = run_package_check(
        &scratch,
        &on_path,
        "cargo",
        &[("RUSTC", Path::new("tool chain/named rustc"))],
        &installed,
    );
    assert_eq!(asked, [format!("named||{probe}")]);

    // A `cargo` path, as Cargo exports CARGO to what it runs, asks the rustc
    // beside it. The path is split on blanks, so a checkout with one in its
    // path cannot run this part.
    if beside
        .to_str()
        .is_some_and(|path| !path.contains(char::is_whitespace))
    {
        let cargo = beside.join("cargo");
        let cargo = cargo.to_str().unwrap();
        let (calls, asked, _) = run_package_check(&scratch, &on_path, cargo, &[], &installed);
        assert_eq!(calls, expected_package_calls("", true));
        assert_eq!(asked, [format!("beside||{probe}")]);
        // A tab splits as a space does, the first word too.
        let words = format!("{cargo}\t+1.89.0\t--config=a/b");
        let (calls, asked, _) = run_package_check(&scratch, &on_path, &words, &[], &installed);
        assert_eq!(calls, expected_package_calls("+1.89.0 --config=a/b ", true));
        assert_eq!(asked, [format!("beside|1.89.0|{probe}")]);
    } else {
        note(&format!(
            "skipped the `cargo` path cases: {} has a blank",
            beside.display()
        ));
    }
}

/// BUILD-T020: `scripts/package-check.sh` runs Cargo with a private
/// `CARGO_HOME`, `<target dir>/package-check-home`, so a package an earlier
/// run extracted (`registry/src/*/rssig-*`) cannot be built against: those
/// extractions are removed before every run, and only those, so the
/// dependencies' extractions keep their paths between runs and are not rebuilt
/// each time. The private home links the caller's registry index and
/// downloaded crates and Cargo configuration, whether the caller's home is
/// named by `CARGO_HOME` (an absolute or a relative path), the default
/// `$HOME/.cargo` or missing, and the caller's home is not changed.
#[cfg(unix)]
#[test]
fn the_package_check_runs_cargo_with_a_private_cargo_home() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "repository-package-check-home-{}",
        std::process::id()
    ));
    let _remove = crate::Scratch::new(&scratch);
    // The script makes a relative path absolute with `$PWD`, which the `sh`
    // started here gets as the physical directory (`getcwd`), so the expected
    // paths are canonical (a temporary directory behind a link, as on macOS,
    // would otherwise differ).
    let scratch = scratch.canonicalize().unwrap();
    // A stand-in Cargo that records what the private home holds at the time
    // of each call: its own path, what each registry entry is and links to,
    // and the extractions it can see.
    let bin = scratch.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(
        bin.join("cargo"),
        "#!/bin/sh\n\
         printf '%s\\n' \"$*\" >> \"$STUB_LOGS/cargo\"\n\
         pwd -P >> \"$STUB_LOGS/cargo-directory\"\n\
         {\n\
           echo \"home=$CARGO_HOME\"\n\
           for entry in registry/index registry/cache config.toml config credentials.toml credentials; do\n\
             if [ -L \"$CARGO_HOME/$entry\" ]; then echo \"$entry -> $(readlink \"$CARGO_HOME/$entry\")\"\n\
             elif [ -e \"$CARGO_HOME/$entry\" ]; then echo \"$entry is not a link\"\n\
             else echo \"$entry missing\"; fi\n\
           done\n\
           echo \"rssig extractions visible: $(ls \"$CARGO_HOME\"/registry/src/*/ 2>/dev/null | grep -c '^rssig-' || true)\"\n\
           echo \"other extractions kept: $(ls \"$CARGO_HOME\"/registry/src/*/ 2>/dev/null | grep -vc '^rssig-' || true)\"\n\
           echo \"target=${CARGO_TARGET_DIR:-unset}\"\n\
         } >> \"$STUB_LOGS/home\"\n",
    )
    .unwrap();
    std::fs::set_permissions(bin.join("cargo"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        bin.join("rustc"),
        "#!/bin/sh\nprintf '%s\\n' \"$STUB_LIBDIR\"\n",
    )
    .unwrap();
    std::fs::set_permissions(bin.join("rustc"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let libdir = scratch.join("lib");
    std::fs::create_dir_all(&libdir).unwrap();
    let target = scratch.join("target");
    let private = target.join("package-check-home");

    // The caller's home: a registry holding an old extraction of the engine,
    // a published crate, the index and downloaded crates, and Cargo
    // configuration, current and legacy.
    let home = scratch.join("home");
    let stale = home.join("registry/src/index.crates.io-0/rssig-engine-0.2.0/STALE");
    std::fs::create_dir_all(stale.parent().unwrap()).unwrap();
    std::fs::write(&stale, "old").unwrap();
    std::fs::create_dir_all(home.join("registry/src/index.crates.io-0/serde-1.0.0")).unwrap();
    std::fs::create_dir_all(home.join("registry/index")).unwrap();
    std::fs::create_dir_all(home.join("registry/cache")).unwrap();
    std::fs::write(home.join("config.toml"), "[net]\nretry = 1\n").unwrap();
    std::fs::write(home.join("config"), "[net]\nretry = 2\n").unwrap();
    std::fs::write(home.join("credentials.toml"), "[registry]\n").unwrap();
    std::fs::write(home.join("credentials"), "x\n").unwrap();
    let listing = |dir: &Path| {
        let mut names = Vec::new();
        let mut pending = vec![dir.to_owned()];
        while let Some(path) = pending.pop() {
            for entry in std::fs::read_dir(&path).unwrap() {
                let entry = entry.unwrap().path();
                names.push(entry.strip_prefix(dir).unwrap().to_owned());
                if entry.is_dir() && !entry.is_symlink() {
                    pending.push(entry);
                }
            }
        }
        names.sort();
        names
    };
    let before = listing(&home);

    // Ten lines a call, in the order the stand-in writes them.
    let home_log = |scratch: &Path| -> Vec<String> {
        let log: Vec<String> = std::fs::read_to_string(scratch.join("logs/home"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect();
        // Every run called Cargo: an `.all` over an empty log is true.
        assert!(
            !log.is_empty() && log.len().is_multiple_of(10),
            "the stand-in Cargo was not called, or logged a partial call: {log:?}"
        );
        log
    };
    // An earlier run's leftovers in the private home: a stale extraction of
    // the engine and a published crate's, which must stay.
    let leftover = private.join("registry/src/index.crates.io-0");
    std::fs::create_dir_all(leftover.join("rssig-engine-0.2.0")).unwrap();
    std::fs::create_dir_all(leftover.join("serde-1.0.0")).unwrap();
    for (label, value) in [
        ("an absolute CARGO_HOME", home.clone()),
        ("a relative CARGO_HOME", Path::new("home").to_owned()),
    ] {
        let (calls, _, stderr) = run_package_check(
            &scratch,
            &bin,
            "cargo",
            &[
                ("CARGO_HOME", value.as_path()),
                ("CARGO_TARGET_DIR", target.as_path()),
            ],
            &libdir,
        );
        assert_eq!(calls, expected_package_calls("", true), "{label}: {stderr}");
        let log = home_log(&scratch);
        assert!(
            log.len().is_multiple_of(10) && !log.is_empty(),
            "{label}: {log:?}"
        );
        for call in log.chunks(10) {
            // The same private home, under the target directory, every call
            // and every run: its path does not change, so the dependencies
            // built from it are not rebuilt.
            assert_eq!(call[0], format!("home={}", private.display()), "{label}");
            for (line, entry) in [
                (1, "registry/index"),
                (2, "registry/cache"),
                (3, "config.toml"),
                (4, "config"),
                (5, "credentials.toml"),
                (6, "credentials"),
            ] {
                assert_eq!(
                    call[line],
                    format!("{entry} -> {}", home.join(entry).display()),
                    "{label}"
                );
            }
            // The old extraction is not there to build against, and the
            // published crate's is.
            assert_eq!(call[7], "rssig extractions visible: 0", "{label}");
            assert_eq!(call[8], "other extractions kept: 1", "{label}");
            assert_eq!(call[9], format!("target={}", target.display()), "{label}");
        }
        // The caller's home is as it was, the stale extraction included.
        assert_eq!(listing(&home), before, "{label}");
        assert_eq!(std::fs::read_to_string(&stale).unwrap(), "old", "{label}");
        // The next run finds a stale extraction again, as after a real run.
        std::fs::create_dir_all(leftover.join("rssig-0.2.0")).unwrap();
    }

    // A home that does not exist: nothing is linked, and the run goes on.
    let missing = scratch.join("no-such-home");
    let (calls, _, stderr) = run_package_check(
        &scratch,
        &bin,
        "cargo",
        &[
            ("CARGO_HOME", missing.as_path()),
            ("CARGO_TARGET_DIR", target.as_path()),
        ],
        &libdir,
    );
    assert_eq!(calls, expected_package_calls("", true), "{stderr}");
    let log = home_log(&scratch);
    assert!(
        log.chunks(10)
            .all(|call| call[1] == "registry/index missing"
                && call[2] == "registry/cache missing"
                && call[3] == "config.toml missing"
                && call[4] == "config missing"
                && call[5] == "credentials.toml missing"
                && call[6] == "credentials missing"),
        "{log:?}"
    );
    assert!(!missing.exists());

    // A real directory in the private home is what Cargo downloaded when the
    // caller had no registry: it stays while the caller has none, and gives
    // way to the link when the caller has one.
    let real = private.join("registry/index");
    let _ = std::fs::remove_file(&real);
    std::fs::create_dir_all(&real).unwrap();
    std::fs::write(real.join("DOWNLOADED"), "x").unwrap();
    let (_, _, stderr) = run_package_check(
        &scratch,
        &bin,
        "cargo",
        &[("CARGO_HOME", missing.as_path())],
        &libdir,
    );
    assert!(real.join("DOWNLOADED").exists(), "{stderr}");
    assert!(
        home_log(&scratch)
            .chunks(10)
            .all(|call| call[1] == "registry/index is not a link")
    );
    let (_, _, stderr) = run_package_check(
        &scratch,
        &bin,
        "cargo",
        &[("CARGO_HOME", home.as_path())],
        &libdir,
    );
    assert!(!real.join("DOWNLOADED").exists(), "{stderr}");
    assert!(home_log(&scratch).chunks(10).all(|call| call[1]
        == format!(
            "registry/index -> {}",
            home.join("registry/index").display()
        )));

    // A caller whose CARGO_HOME is the private home itself (exported to look
    // at a run by hand) has nothing to link: what it holds, a downloaded
    // index here, is kept, and no link points at itself.
    let _ = std::fs::remove_file(&real);
    std::fs::create_dir_all(&real).unwrap();
    std::fs::write(real.join("DOWNLOADED"), "x").unwrap();
    let (_, _, stderr) = run_package_check(
        &scratch,
        &bin,
        "cargo",
        &[("CARGO_HOME", private.as_path())],
        &libdir,
    );
    assert!(real.join("DOWNLOADED").exists(), "{stderr}");
    assert!(!real.is_symlink(), "registry/index became a link: {stderr}");
    assert!(
        home_log(&scratch)
            .chunks(10)
            .all(|call| call[1] == "registry/index is not a link"),
        "{stderr}"
    );
    // The same home reached another way is the same home: through a link to
    // it, with a trailing slash, with a `..` in the path. A string comparison
    // of the two paths would miss each of them.
    let link = scratch.join("link-to-private");
    std::os::unix::fs::symlink(&private, &link).unwrap();
    let slash = PathBuf::from(format!("{}/", private.display()));
    let dotdot = scratch.join("home/../target/package-check-home");
    for (label, spelling) in [
        ("a link to it", link.clone()),
        ("a trailing slash", slash),
        ("a .. in the path", dotdot),
    ] {
        let (_, _, stderr) = run_package_check(
            &scratch,
            &bin,
            "cargo",
            &[("CARGO_HOME", spelling.as_path())],
            &libdir,
        );
        assert!(
            real.join("DOWNLOADED").exists() && !real.is_symlink(),
            "CARGO_HOME as {label} linked the private home to itself: {stderr}"
        );
    }
    std::fs::remove_dir_all(&real).unwrap();

    // A relative CARGO_TARGET_DIR names the same directory to the private
    // home and to Cargo, which runs from the root.
    let (_, _, stderr) = run_package_check(
        &scratch,
        &bin,
        "cargo",
        &[
            ("CARGO_HOME", home.as_path()),
            ("CARGO_TARGET_DIR", Path::new("target")),
        ],
        &libdir,
    );
    assert!(
        home_log(&scratch)
            .chunks(10)
            .all(|call| call[0] == format!("home={}", private.display())
                && call[9] == format!("target={}", target.display())),
        "{stderr}"
    );

    // Without a CARGO_TARGET_DIR the private home is in the checkout's
    // `target/`: a copy of the script in a scratch checkout, so no run here
    // touches this repository's.
    let checkout = scratch.join("checkout");
    std::fs::create_dir_all(checkout.join("scripts")).unwrap();
    for name in ["package-check.sh", "package-features.txt"] {
        std::fs::copy(
            root().join("scripts").join(name),
            checkout.join("scripts").join(name),
        )
        .unwrap();
    }
    let logs = scratch.join("default-logs");
    std::fs::create_dir_all(&logs).unwrap();
    let mut path = std::ffi::OsString::from(&bin);
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap_or_default());
    let output = Command::new("sh")
        .arg(checkout.join("scripts/package-check.sh"))
        .arg("--allow-dirty")
        .current_dir(&scratch)
        .env("PATH", path)
        .env("CARGO", "cargo")
        .env("STUB_LOGS", &logs)
        .env("STUB_LIBDIR", &libdir)
        .env_remove("CARGO_HOME")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("RUSTC")
        .env_remove("CARGO_BUILD_RUSTC")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let first = std::fs::read_to_string(logs.join("home")).unwrap();
    assert_eq!(
        first.lines().next().unwrap(),
        format!(
            "home={}",
            checkout
                .canonicalize()
                .unwrap()
                .join("target/package-check-home")
                .display()
        )
    );
    assert!(first.lines().any(|l| l == "target=unset"), "{first}");

    // The default home is `$HOME/.cargo`. (Every run here is given a
    // CARGO_TARGET_DIR; the default one is tested with the copied script
    // above.)
    let fake_home = scratch.join("fake-home");
    std::fs::create_dir_all(fake_home.join(".cargo/registry/index")).unwrap();
    let (calls, _, stderr) = run_package_check(
        &scratch,
        &bin,
        "cargo",
        &[
            ("HOME", fake_home.as_path()),
            ("CARGO_TARGET_DIR", target.as_path()),
        ],
        &libdir,
    );
    assert_eq!(calls, expected_package_calls("", true), "{stderr}");
    let log = home_log(&scratch);
    assert!(
        log.chunks(10).all(|call| call[1]
            == format!(
                "registry/index -> {}",
                fake_home.join(".cargo/registry/index").display()
            )),
        "{log:?}"
    );
}
