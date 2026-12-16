//! The `rssig` package allows `unsafe` in the binary's startup probe alone.
//!
//! The probe (`src/startup.rs`, CLI-T019) needs a constructor's link section
//! and one `fcntl` call, so the package's lint tables deny `unsafe_code`
//! instead of forbidding it, and the probe allows it on those two items.
//! `deny` lets any target of the package, or `-A unsafe_code`, allow the lint
//! again, which `forbid` did not, so this check keeps the rest as it was:
//! every lint table otherwise the workspace's, the engine on the workspace's
//! and the library forbidding the lint, no repository Cargo configuration
//! naming it, only library, binary and test targets, each declared under
//! `src/` or `tests/` with no link on the way and its file among those
//! scanned, no Rust under `tests/fixtures/` (data, which the scan skips), and
//! the keyword and the lint named in those sources only where the probe and
//! `src/lib.rs` name them. It reads the sources as tokens, with what they
//! compile in from elsewhere, so a comment or a string is not seen and a `//`
//! inside a string hides nothing.

use crate::doc_examples::{code_blocks, document_at, document_path};
use crate::typed_text::{Kind, normalized, scanned_files_in, tokens};
use std::path::Path;

/// The lines of the TOML table `header` in `text`, comments and blank lines
/// left out, up to the next table.
fn toml_table<'a>(text: &'a str, header: &str) -> Vec<&'a str> {
    let mut lines = text.lines().map(str::trim);
    assert!(lines.any(|line| line == header), "no {header}");
    lines
        .take_while(|line| !line.starts_with('['))
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

/// Every token of `files` that is the `unsafe` keyword or the `unsafe_code`
/// lint, as `path: <its line, trimmed>`; line numbers are left out, so an edit
/// elsewhere in the file does not move the expected list.
fn findings(files: &[(String, String)]) -> Vec<String> {
    let mut found = Vec::new();
    for (path, source) in files {
        let lines: Vec<&str> = source.lines().collect();
        for token in tokens(source) {
            if matches!(&token.kind, Kind::Ident(name) if name == "unsafe" || name == "unsafe_code")
            {
                found.push(format!("{path}: {}", lines[token.line - 1].trim()));
            }
        }
    }
    found.sort();
    found
}

/// Every line of code in a fenced block of a line doc comment (`///` or
/// `//!`) of `files` that names the `unsafe` keyword or the lint, as
/// `path: <its line, trimmed>`. A doc test is a crate of its own that no
/// lint table reaches, under `forbid` as under `deny`, and the token scan
/// skips comments, so its code is read here. A document taken as doc text,
/// `doc = include_str!("..")` (TEST-T050), is read with `read_document`,
/// given its path from the repository root, and each line of its code
/// blocks that names them, whatever their tag, as a `///` block is read, is
/// reported as `document: <its line, trimmed>`.
/// Doc text in a form this reading does not follow, a block doc comment
/// (`/**`, `/*!`) or another `doc = ..` attribute, is reported as it stands,
/// so it fails the check.
fn doc_test_findings(
    files: &[(String, String)],
    read_document: &dyn Fn(&str) -> String,
) -> Vec<String> {
    let names_unsafe = |code: &str| {
        code.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '-'))
            .any(|word| matches!(word, "unsafe" | "unsafe_code" | "unsafe-code"))
    };
    let mut found = Vec::new();
    for (path, source) in files {
        let lines: Vec<&str> = source.lines().collect();
        let tokens = tokens(source);
        // `doc =` where an attribute takes it: after `[`, or inside a
        // `cfg_attr(..)` after `(` or `,` (not `let doc = ..`). One that
        // includes a document is followed into it.
        for (i, three) in tokens.windows(3).enumerate() {
            if matches!(three[0].kind, Kind::Punct('[' | '(' | ','))
                && matches!(&three[1].kind, Kind::Ident(name) if name == "doc")
                && three[2].kind == Kind::Punct('=')
            {
                let Some(document) = document_at(source, &tokens, i + 1) else {
                    found.push(format!("{path}: {}", lines[three[1].line - 1].trim()));
                    continue;
                };
                let document = document_path(path, &document);
                for block in code_blocks(&read_document(&document)) {
                    for line in block.code.lines().filter(|line| names_unsafe(line)) {
                        found.push(format!("{document}: {}", line.trim()));
                    }
                }
            }
        }
        // A block doc comment, found where comments are: between tokens.
        let mut gaps = vec![(0, tokens.first().map_or(source.len(), |t| t.start))];
        gaps.extend(tokens.windows(2).map(|pair| (pair[0].end, pair[1].start)));
        gaps.push((tokens.last().map_or(0, |t| t.end), source.len()));
        for (start, end) in gaps {
            let gap = &source[start..end];
            let mut at = 0;
            while at < gap.len() {
                let rest = &gap[at..];
                if rest.starts_with("//") {
                    at += rest.find('\n').unwrap_or(rest.len());
                } else if rest.starts_with("/*") {
                    let doc = (rest.starts_with("/**") && !rest.starts_with("/**/"))
                        || rest.starts_with("/*!");
                    if doc {
                        let line = source[..start + at].matches('\n').count();
                        found.push(format!("{path}: {}", lines[line].trim()));
                    }
                    // Nested block comments: depth counted as the tokenizer does.
                    let mut depth = 0;
                    loop {
                        let rest = &gap[at..];
                        if rest.starts_with("/*") {
                            depth += 1;
                            at += 2;
                        } else if rest.starts_with("*/") {
                            depth -= 1;
                            at += 2;
                            if depth == 0 {
                                break;
                            }
                        } else {
                            at += rest.chars().next().map_or(1, char::len_utf8);
                        }
                    }
                } else {
                    at += rest.chars().next().map_or(1, char::len_utf8);
                }
            }
        }
        let mut fenced = false;
        for line in source.lines() {
            let trimmed = line.trim();
            let Some(doc) = trimmed
                .strip_prefix("///")
                .or_else(|| trimmed.strip_prefix("//!"))
            else {
                fenced = false;
                continue;
            };
            // Rustdoc also runs a block indented four spaces past the one
            // after the marker; any such line is read as code.
            let indented = doc.starts_with("     ") || doc.starts_with('\t');
            let doc = doc.trim();
            if doc.starts_with("```") || doc.starts_with("~~~") {
                fenced = !fenced;
            } else if (fenced || indented) && names_unsafe(doc) {
                found.push(format!("{path}: {trimmed}"));
            }
        }
    }
    found.sort();
    found
}

/// The `X` of every table header `<prefix>X]` in `text`, in order. Panics on
/// a line that names lints in another form (a comment or spaces in the
/// header, a quoted name, a bare `[lints]` table with dotted keys), which
/// this reading would miss.
fn lint_tables<'a>(text: &'a str, prefix: &str) -> Vec<&'a str> {
    let mut tables = Vec::new();
    for line in text.lines().map(str::trim) {
        let plain = |name: &str| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        };
        let header = ["[workspace.lints.", "[lints."]
            .into_iter()
            .find_map(|known| Some((known, line.strip_prefix(known)?.strip_suffix(']')?)));
        if let Some((known, name)) = header {
            assert!(plain(name), "a lint table this check cannot read: {line}");
            if known == prefix {
                tables.push(name);
            }
        } else {
            let code = line.split('#').next().unwrap_or_default();
            assert!(
                !(code.contains("lints") && (code.starts_with('[') || code.starts_with("lints"))),
                "a lint table this check cannot read: {line}"
            );
        }
    }
    tables
}

/// Every `config` or `config.toml` file in a `.cargo` directory under
/// `root`, at any depth, but in build output (`target`), git's own
/// directory, and the read-only reference clones at the root, which
/// `.gitignore` lists before its first blank line. A link is not followed.
fn cargo_configs(root: &Path) -> Vec<std::path::PathBuf> {
    let ignore = std::fs::read_to_string(root.join(".gitignore")).unwrap();
    let clones: Vec<&str> = ignore
        .lines()
        .take_while(|line| !line.is_empty())
        .filter(|line| !line.starts_with('#'))
        .collect();
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let name = entry.file_name();
            if !entry.file_type().unwrap().is_dir()
                || name == "target"
                || name == ".git"
                || (directory == root && clones.iter().any(|clone| name == *clone))
            {
                continue;
            }
            if name == ".cargo" {
                for config in ["config", "config.toml"] {
                    if path.join(config).is_file() {
                        found.push(path.join(config));
                    }
                }
            }
            pending.push(path);
        }
    }
    found.sort();
    found
}

/// Whether a component of `relative`, taken from `base`, is a symbolic link.
fn link_on_the_way(base: &Path, relative: &Path) -> bool {
    let mut on_the_way = base.to_path_buf();
    relative.components().any(|component| {
        on_the_way.push(component);
        std::fs::symlink_metadata(&on_the_way)
            .unwrap()
            .file_type()
            .is_symlink()
    })
}

/// Every file under `directory`, at any depth, whose extension is `rs` in
/// any case (a case-insensitive file system opens `x.RS` for `mod x;`).
/// A link is not followed.
fn rust_files_under(directory: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if std::fs::symlink_metadata(&path).unwrap().is_dir() {
                pending.push(path);
            } else if path
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("rs"))
            {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

#[test]
fn only_the_startup_probe_allows_unsafe() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let forbid = r#"unsafe_code = "forbid""#;
    // Every workspace lint table has the package's twin, equal to it but for
    // `unsafe_code` (a table added later is not left behind).
    assert_eq!(
        lint_tables(&manifest, "[workspace.lints."),
        lint_tables(&manifest, "[lints.")
    );
    assert!(toml_table(&manifest, "[workspace.lints.rust]").contains(&forbid));
    // `deny`, unlike `forbid`, gives way to `-A unsafe_code`: no Cargo
    // configuration in the repository, in any directory Cargo may run from,
    // may pass it.
    for config in cargo_configs(root) {
        let text = std::fs::read_to_string(&config).unwrap();
        assert!(
            !text.contains("unsafe_code") && !text.contains("unsafe-code"),
            "{} names the lint",
            config.display()
        );
    }
    for table in lint_tables(&manifest, "[lints.") {
        let expected = toml_table(&manifest, &format!("[workspace.lints.{table}]"))
            .into_iter()
            .map(|line| {
                if line == forbid {
                    r#"unsafe_code = "deny""#
                } else {
                    line
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(toml_table(&manifest, &format!("[lints.{table}]")), expected);
    }
    assert!(
        !manifest.contains("\n[lints]"),
        "the package inherits no lints"
    );

    // The engine keeps the workspace's `forbid`.
    let engine = std::fs::read_to_string(root.join("engine/Cargo.toml")).unwrap();
    assert_eq!(toml_table(&engine, "[lints]"), ["workspace = true"]);

    // No target the scan below does not read: Cargo's own list of the
    // package's targets, however the manifest spells them, holds only the
    // library, binaries and tests, each under `src/` or `tests/` (not
    // `tests/fixtures/`, which the scan skips): no build script, example or
    // bench.
    let metadata: serde_json::Value = serde_json::from_str(&crate::release::cargo(&[
        "metadata",
        "--no-deps",
        "--format-version",
        "1",
        "--locked",
    ]))
    .unwrap();
    let package = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|package| package["name"] == "rssig")
        .unwrap();
    // Cargo's paths, as declared: rustc finds a target's `mod name;` files
    // next to the path it is given, not where a link leads, so the paths
    // are normalized without reading the file system and no component may
    // be a link.
    let package_dir = Path::new(package["manifest_path"].as_str().unwrap())
        .parent()
        .unwrap()
        .to_path_buf();
    let targets = package["targets"].as_array().unwrap();
    assert!(targets.len() > 2, "{targets:?}");
    let mut target_paths = Vec::new();
    for target in targets {
        let kinds = target["kind"].as_array().unwrap();
        assert!(
            kinds
                .iter()
                .all(|kind| ["lib", "bin", "test"].contains(&kind.as_str().unwrap())),
            "a target the scan does not read: {target}"
        );
        let path = normalized(Path::new(target["src_path"].as_str().unwrap()));
        let relative = path
            .strip_prefix(&package_dir)
            .unwrap_or_else(|_| panic!("a target outside the package: {target}"));
        assert!(
            (relative.starts_with("src") || relative.starts_with("tests"))
                && !relative.starts_with("tests/fixtures"),
            "a target outside src/ and tests/: {target}"
        );
        assert!(
            !link_on_the_way(&package_dir, relative),
            "a target through a link: {target}"
        );
        target_paths.push(relative.to_str().unwrap().replace('\\', "/"));
    }

    // The scan skips `tests/fixtures/` (data); no Rust may be there, since a
    // `mod` declared under `tests/` could compile it in unscanned.
    assert_eq!(
        rust_files_under(&root.join("tests/fixtures")),
        Vec::<std::path::PathBuf>::new()
    );

    // No doc test of either package uses `unsafe` or names the lint.
    let read_document = |document: &str| std::fs::read_to_string(root.join(document)).unwrap();
    let engine_files = scanned_files_in(root, &["engine/src"]);
    assert!(engine_files.len() > 10);
    assert_eq!(
        doc_test_findings(&engine_files, &read_document),
        Vec::<String>::new()
    );
    let files = scanned_files_in(root, &["src", "tests"]);
    assert_eq!(
        doc_test_findings(&files, &read_document),
        Vec::<String>::new()
    );
    // The scan read every target's own file, whatever its name.
    for path in &target_paths {
        assert!(
            files.iter().any(|(scanned, _)| scanned == path),
            "the target {path} is not scanned"
        );
    }
    assert_eq!(
        findings(&files),
        [
            "src/lib.rs: #![forbid(unsafe_code)]",
            "src/startup.rs: #[allow(unsafe_code)]",
            "src/startup.rs: #[allow(unsafe_code)]",
            "src/startup.rs: #[cfg_attr(target_os = \"linux\", unsafe(link_section = \".init_array\"))]",
            "src/startup.rs: #[cfg_attr(target_os = \"macos\", unsafe(link_section = \"__DATA,__mod_init_func\"))]",
            "src/startup.rs: let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };",
        ]
    );
}

#[test]
fn the_unsafe_scan_sees_through_strings_and_skips_text() {
    let file = |source: &str| vec![("a.rs".to_owned(), source.to_owned())];
    let no_document = |document: &str| -> String { panic!("reads {document}") };
    // A `//` in a string ends no line, and an attribute may span lines.
    assert_eq!(
        findings(&file(
            "#[cfg_attr(not(feature = \"//\"), allow(unsafe_code))]\nfn f() {}\n"
        )),
        ["a.rs: #[cfg_attr(not(feature = \"//\"), allow(unsafe_code))]"]
    );
    assert_eq!(
        findings(&file("fn f() { call(\"http://x\", unsafe { g() }); }\n")),
        ["a.rs: fn f() { call(\"http://x\", unsafe { g() }); }"]
    );
    assert_eq!(
        findings(&file(
            "#[allow(\n    dead_code,\n    unsafe_code,\n)]\nfn f() {}\n"
        )),
        ["a.rs: unsafe_code,"]
    );
    // Code in a doc comment's fenced block is a doc test, read as code;
    // prose that names the keyword is not.
    let doc = "/// Uses no `unsafe`.\n///\n/// ```\n/// let x = unsafe { f() };\n/// ```\n//! ```\n//! #![allow(unsafe-code)]\n//! ```\nfn f() {}\n";
    assert_eq!(
        doc_test_findings(&file(doc), &no_document),
        [
            "a.rs: //! #![allow(unsafe-code)]",
            "a.rs: /// let x = unsafe { f() };"
        ]
    );
    // An indented doc block is code too.
    assert_eq!(
        doc_test_findings(
            &file("/// Uses no `unsafe`.\n///\n///     let x = unsafe { f() };\nfn f() {}\n"),
            &no_document
        ),
        ["a.rs: ///     let x = unsafe { f() };"]
    );
    // A block doc comment, a `doc = ..` attribute and a `~~~` fence are
    // reported or read; `#[doc(hidden)]` is not doc text.
    assert_eq!(
        doc_test_findings(
            &file(
                "/** x */\n#[doc = \"y\"]\n#[cfg_attr(test, doc = \"z\")]\n#[doc(hidden)]\n/// ~~~\n/// unsafe { f() }\n/// ~~~\nfn f() { let doc = \"/** not a comment */\"; /* /** nested */ */ }\n// a /** in a line comment\n/*! inner */\n"
            ),
            &no_document
        ),
        [
            "a.rs: #[cfg_attr(test, doc = \"z\")]",
            "a.rs: #[doc = \"y\"]",
            "a.rs: /*! inner */",
            "a.rs: /** x */",
            "a.rs: /// unsafe { f() }"
        ]
    );
    // A document taken as doc text is read from where the file names it,
    // and every code block of it is code, whatever its tag, as a `///`
    // block is: rustdoc runs some a reading of tags could miss (TEST-T050).
    let document = |document: &str| -> String {
        assert_eq!(document, "docs/a.md");
        "Prose names `unsafe`.\n\n```rust\nlet x = unsafe { f() };\n```\n\n```sh\nunsafe\n```\n\n    #![allow(unsafe_code)]\n".to_owned()
    };
    assert_eq!(
        doc_test_findings(
            &[(
                "src/tests/a.rs".to_owned(),
                "#[cfg(doctest)]\n#[doc = include_str!(\"../../docs/a.md\")]\nstruct A;\n"
                    .to_owned()
            )],
            &document
        ),
        [
            "docs/a.md: #![allow(unsafe_code)]",
            "docs/a.md: let x = unsafe { f() };",
            "docs/a.md: unsafe"
        ]
    );
    // Comments, doc comments and strings that name them are text.
    assert!(
        findings(&file(
            "// unsafe { }\n/// unsafe_code\n/* unsafe */\nconst A: &str = \"unsafe\";\nconst B: &str = r#\"unsafe_code\"#;\n"
        ))
        .is_empty()
    );
}

#[test]
fn the_guards_helpers_find_lint_tables_links_and_rust_at_any_depth() {
    let manifest = "[workspace.lints.rust]\na = 1\n[workspace.lints.rustdoc]\n[lints.rust]\n";
    assert_eq!(
        lint_tables(manifest, "[workspace.lints."),
        ["rust", "rustdoc"]
    );
    assert_eq!(lint_tables(manifest, "[lints."), ["rust"]);
    // A header in a form the check does not read fails it.
    for unread in [
        "[workspace.lints.rustdoc] # doc lints",
        "[ workspace.lints.rustdoc ]",
        "[workspace.lints.\"rustdoc\"]",
        "[workspace.lints]",
        "[lints]",
        "lints.rust.unsafe_code = \"allow\"",
    ] {
        let text = format!("{manifest}{unread}\n");
        let read = std::panic::catch_unwind(|| lint_tables(&text, "[workspace.lints.").len());
        assert!(read.is_err(), "{unread}");
    }

    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-unsafe-scope-{}", std::process::id()));
    let _remove = super::Scratch::new(&scratch);
    std::fs::create_dir_all(scratch.join("fixtures/deep/er")).unwrap();
    std::fs::write(scratch.join("fixtures/a.der"), "").unwrap();
    std::fs::write(scratch.join("fixtures/deep/er/b.RS"), "").unwrap();
    std::fs::write(scratch.join("fixtures/deep/c.rs"), "").unwrap();
    assert_eq!(
        rust_files_under(&scratch.join("fixtures")),
        [
            scratch.join("fixtures/deep/c.rs"),
            scratch.join("fixtures/deep/er/b.RS")
        ]
    );
    assert!(!link_on_the_way(&scratch, Path::new("fixtures/deep/c.rs")));
    // A Cargo configuration at any depth is found; one in build output or a
    // reference clone is not.
    std::fs::write(scratch.join(".gitignore"), "# clones\nclone\n\n/target/\n").unwrap();
    for directory in ["a/b/.cargo", "target/.cargo", "clone/.cargo", ".cargo"] {
        std::fs::create_dir_all(scratch.join(directory)).unwrap();
        std::fs::write(scratch.join(directory).join("config.toml"), "").unwrap();
    }
    assert_eq!(
        cargo_configs(&scratch),
        [
            scratch.join(".cargo/config.toml"),
            scratch.join("a/b/.cargo/config.toml")
        ]
    );
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(scratch.join("fixtures/deep"), scratch.join("linked")).unwrap();
        assert!(link_on_the_way(&scratch, Path::new("linked/c.rs")));
        std::os::unix::fs::symlink(scratch.join("fixtures/deep/c.rs"), scratch.join("d.rs"))
            .unwrap();
        assert!(link_on_the_way(&scratch, Path::new("d.rs")));
    }
}
