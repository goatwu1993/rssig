//! What the `ARCH-` entries (docs/architecture-decisions.md) say of the whole
//! workspace: no foreign crypto library in what Cargo resolves for it, and no
//! subprocess in the application. The engine's own reach is
//! `engine/src/trust/tests/boundary_tests.rs`'s.

use crate::release::cargo;
use crate::typed_text::{Kind, scanned_files_in, tokens};
use std::path::Path;

/// The crates that bring a crypto library of another language or another
/// project's primitives, by name; one ending in `*` takes every name that
/// starts so.
const FOREIGN_CRYPTO: [&str; 16] = [
    "openssl",
    "openssl-sys",
    "openssl-src",
    "native-tls",
    "ring",
    "aws-lc*",
    "boring*",
    "mbedtls*",
    "wolfssl*",
    "gnutls*",
    "nettle*",
    "libsodium*",
    "sodiumoxide",
    "botan*",
    "libgcrypt*",
    "wincrypt*",
];

/// The crates that reach the operating system's certificate validation. The
/// root adapter's `rustls-native-certs` uses some of them to list roots; a
/// package of the workspace depends on none itself.
const NATIVE_VALIDATION: [&str; 5] = [
    "schannel",
    "security-framework*",
    "windows*",
    "winapi",
    "rustls-platform-verifier",
];

/// The names among `tree`, the lines of a `cargo tree`, that `list` takes.
fn taken<'a>(tree: &'a str, list: &[&str]) -> Vec<&'a str> {
    let mut found: Vec<&str> = tree
        .lines()
        .filter_map(|line| line.split(' ').next())
        .filter(|name| {
            list.iter().any(|taken| match taken.strip_suffix('*') {
                Some(start) => name.starts_with(start),
                None => name == taken,
            })
        })
        .collect();
    found.sort_unstable();
    found.dedup();
    found
}

/// ARCH-002: with every feature and target, dev-dependencies too, the
/// workspace compiles no foreign crypto library, and neither package depends
/// itself on a crate of native validation. `ring` stands in `Cargo.lock` as a
/// feature of rustls-webpki that nothing enables, so the tree is read and not
/// the lockfile. That `schannel` is in the whole tree shows that every target
/// was read, and `clap` in the short one that it is not empty. The harnesses
/// with a lockfile of their own (`fuzz/`, `limbo/`, `pkits/`, `references/`) are
/// not read.
#[test]
fn no_build_of_the_workspace_compiles_foreign_crypto() {
    let tree = |more: &[&str]| {
        let mut args = vec![
            "tree",
            "--locked",
            "--workspace",
            "--all-features",
            "--target",
            "all",
            "--edges",
            "normal,build,dev",
            "--prefix",
            "none",
        ];
        args.extend(more);
        cargo(&args)
    };
    let whole = tree(&[]);
    assert_eq!(taken(&whole, &FOREIGN_CRYPTO), Vec::<&str>::new());
    assert_eq!(taken(&whole, &["schannel"]), ["schannel"]);
    let direct = tree(&["--depth", "1"]);
    assert_eq!(taken(&direct, &NATIVE_VALIDATION), Vec::<&str>::new());
    assert_eq!(taken(&direct, &["clap"]), ["clap"]);
}

#[test]
fn a_foreign_crate_is_found_by_its_whole_name_or_its_start() {
    let tree = "rssig v0.3.0 (/x)\nopenssl-probe v0.1.6\nring v0.17.8\nstring v1.0.0\n\
                aws-lc-rs v1.0.0\nring v0.17.8 (*)\nopenssl v0.10.0\n";
    assert_eq!(
        taken(tree, &FOREIGN_CRYPTO),
        ["aws-lc-rs", "openssl", "ring"]
    );
}

/// The uses of a module named `process` in `source` but its `ExitCode` and
/// `id`, each as its line; one that names the module whole is a finding, since
/// what is taken from it is then not on the line.
fn process_uses(source: &str) -> Vec<usize> {
    let tokens = tokens(source);
    let mut found = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        if !matches!(&token.kind, Kind::Ident(name) if name == "process") {
            continue;
        }
        let allowed = matches!(
            tokens.get(at + 1..at + 4),
            Some([a, b, c]) if a.kind == Kind::Punct(':')
                && b.kind == Kind::Punct(':')
                && matches!(&c.kind, Kind::Ident(name) if name == "ExitCode" || name == "id")
        );
        if !allowed {
            found.push(token.line);
        }
    }
    found
}

/// ARCH-002: the application starts no program. Its tests under `src/` are
/// read as well, and start none. One started through `libc` needs `unsafe`,
/// which `unsafe_scope.rs` keeps to the startup probe.
#[test]
fn the_application_starts_no_subprocess() {
    let files = scanned_files_in(Path::new(env!("CARGO_MANIFEST_DIR")), &["src"]);
    assert!(files.iter().any(|(path, _)| path == "src/main.rs"));
    let found: Vec<String> = files
        .iter()
        .flat_map(|(path, source)| {
            process_uses(source)
                .into_iter()
                .map(move |line| format!("{path}:{line}"))
        })
        .collect();
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_subprocess_is_found_however_it_is_named() {
    for source in [
        "use std::process::Command;",
        "use std::process;",
        "use std::process as p;",
        "use std::{io, process::{Command, ExitCode}};",
        "fn f() { std::process::Command::new(\"openssl\"); }",
        "use std::process::*;",
        "m!(process =: id);",
        "m!(process := id);",
    ] {
        assert_eq!(process_uses(source), [1], "{source}");
    }
    for source in [
        "use std::{io, process::ExitCode};",
        "fn f() -> u32 { std::process::id() }",
        "// std::process::Command\nfn run_process() {}",
    ] {
        assert!(process_uses(source).is_empty(), "{source}");
    }
}
