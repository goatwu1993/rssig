//! The webpki boundary's guard (CRL-T083, PATH-T029).
use alloc::vec::Vec;

/// What lets `source` (a module's text) name webpki outside tests: the
/// shadow must be declared, and nothing that no shadow can stop may
/// appear: a path from the crate root (`::` before the crate's name, or
/// a use tree there), or an `extern` crate item, which can alias the crate.
fn findings(source: &str) -> Vec<&'static str> {
    let mut found = Vec::new();
    // The guard's declaration: an empty module that shadows the webpki
    // crate in `trust.rs`'s code outside tests, on unindented lines, so
    // it is an item of `trust`, not of one nested in it. It carries
    // that one cfg: another attribute above it could remove it from
    // builds outside tests. Read by lines, whatever their endings.
    let lines: Vec<&str> = source.lines().collect();
    let shadowed = lines.windows(2).enumerate().any(|(i, pair)| {
        pair == ["#[cfg(not(test))]", "mod webpki {}"]
            && !(i > 0 && lines[i - 1].trim_start().starts_with("#["))
    });
    if !shadowed {
        found.push("no shadow");
    }
    if crate_root_paths(source) {
        found.push("crate-root path");
    }
    if source.contains(concat!("extern ", "crate")) {
        found.push("extern-crate item");
    }
    if untested_inline_modules(source) {
        found.push("inline module");
    }
    found
}

/// Whether `source` declares an inline module outside tests other than
/// the shadow: the shadow does not reach into one, so its code could
/// name webpki. Every inline `mod <name> {`, at any indentation and
/// one-line or not, must follow an unindented `#[cfg(test)]` line: so
/// none outside tests, and none nested in a test module.
fn untested_inline_modules(source: &str) -> bool {
    let lines: Vec<&str> = source.lines().collect();
    lines.iter().enumerate().any(|(i, line)| {
        // After any visibility, and before any trailing comment.
        let item = without_visibility(line.trim_start());
        let code = item.split("//").next().unwrap_or(item).trim_end();
        let inline = item.starts_with("mod ") && code.contains('{');
        let shadow = *line == "mod webpki {}";
        inline && !shadow && (i == 0 || lines[i - 1] != "#[cfg(test)]")
    })
}

/// `line` after any visibility (`pub`, `pub(...)`).
fn without_visibility(line: &str) -> &str {
    line.strip_prefix("pub")
        .map_or(line, |rest| match rest.strip_prefix('(') {
            Some(scoped) => scoped.split_once(')').map_or(rest, |(_, after)| after),
            None => rest,
        })
        .trim_start()
}

/// Whether `source` has a path from the crate root that may name the
/// webpki crate: `::` before the crate's name, or before a use tree
/// (`{`), which can name or alias it. Not a segment such as
/// `error::webpki_error`, whose `::` follows a name, nor a longer name
/// such as `webpki_path` after `::`.
fn crate_root_paths(source: &str) -> bool {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    source.match_indices("::").any(|(at, _)| {
        let before = source[..at].chars().next_back();
        // `<T as Trait>::` is a qualified path, but `->::` and `=>::`
        // start one at the crate root.
        let qualified =
            before == Some('>') && !matches!(source[..at - 1].chars().next_back(), Some('-' | '='));
        if before.is_some_and(ident) || qualified {
            return false;
        }
        let rest = source[at + 2..].trim_start();
        let rest = rest.strip_prefix("r#").unwrap_or(rest);
        rest.starts_with('{')
            || rest
                .strip_prefix("webpki")
                .is_some_and(|after| !after.chars().next().is_some_and(ident))
    })
}

/// Whether `source` (a child module's text) can re-export a webpki item
/// to `trust`: a visible `use` of one, a visible type alias that
/// names one anywhere, or an alias of the crate itself, through which a
/// visible `use` would not name it.
fn reexports(source: &str) -> bool {
    let crate_alias = [concat!("use ", "webpki as"), concat!("use ::", "webpki as")];
    source.lines().map(str::trim_start).any(|line| {
        let visible = line.starts_with("pub");
        let visible_use = visible
            && [
                concat!("use ", "webpki"),
                concat!("use ::", "webpki"),
                concat!("{", "webpki"),
            ]
            .iter()
            .any(|form| line.contains(form));
        let visible_type =
            visible && line.contains("type ") && line.contains(concat!("webpki", "::"));
        visible_use || visible_type || crate_alias.iter().any(|form| line.contains(form))
    })
}

/// The modules `source` (the text of `trust.rs`) declares in files:
/// `mod <name>;` with any visibility.
fn file_modules(source: &str) -> Vec<&str> {
    source
        .lines()
        .filter(|line| !line.starts_with(char::is_whitespace))
        .filter_map(|line| {
            without_visibility(line)
                .strip_prefix("mod ")?
                .strip_suffix(';')
        })
        .collect()
}

#[test]
fn no_child_module_reexports_webpki() {
    // Every module `trust` declares in a file, by name, and its text.
    let children = [
        ("alternative_names", include_str!("../alternative_names.rs")),
        ("cache", include_str!("../cache.rs")),
        ("counts", include_str!("../counts.rs")),
        ("crl_differential", include_str!("../crl_differential.rs")),
        ("crl_reading", include_str!("../crl_reading.rs")),
        ("crl_signer", include_str!("../crl_signer.rs")),
        ("crosscheck", include_str!("../crosscheck.rs")),
        ("differential", include_str!("../differential.rs")),
        ("error", include_str!("../error.rs")),
        ("extensions", include_str!("../extensions.rs")),
        ("issuer_key", include_str!("../issuer_key.rs")),
        ("listed_points", include_str!("../listed_points.rs")),
        ("loaded_crl", include_str!("../loaded_crl.rs")),
        ("loading", include_str!("../loading.rs")),
        ("names", include_str!("../names.rs")),
        ("path", include_str!("../path.rs")),
        ("path_check", include_str!("../path_check.rs")),
        ("policy", include_str!("../policy.rs")),
        ("revocation", include_str!("../revocation.rs")),
        ("rssig_crl", include_str!("../rssig_crl.rs")),
        ("rssig_path", include_str!("../rssig_path/mod.rs")),
        ("signer", include_str!("../signer.rs")),
        ("tests", include_str!("../tests.rs")),
        ("webpki_crl", include_str!("../webpki_crl.rs")),
        ("webpki_path", include_str!("../webpki_path.rs")),
        ("written_names", include_str!("../written_names.rs")),
    ];
    for (name, source) in children {
        assert!(!reexports(source), "{name}");
    }
    // The list scanned is exactly the modules `trust` declares.
    let mut declared = file_modules(include_str!("../../trust.rs"));
    declared.sort_unstable();
    let scanned: Vec<&str> = children.iter().map(|(name, _)| *name).collect();
    assert_eq!(declared, scanned);
    assert_eq!(
        file_modules(
            "mod a;\npub(crate) mod b;\npub(super) mod e;\npub mod f;\nmod c {}\n    mod d;\n"
        ),
        ["a", "b", "e", "f"]
    );
    // Negative cases: each form is a re-export; a private import, an
    // associated type and an rssig item are not.
    for line in [
        concat!("pub(super) use ", "webpki::Error as E;"),
        concat!("pub(crate) use ::", "webpki::Error;"),
        concat!("pub use ", "webpki;"),
        concat!("pub(super) use ::", "{webpki as w};"),
        concat!("pub(super) type E = ", "webpki::Error;"),
        concat!("pub(super) type P = Result<(), ", "webpki::Error>;"),
        concat!("use ", "webpki as w;"),
    ] {
        assert!(reexports(line), "{line}");
    }
    for line in [
        concat!("    use ", "webpki::Error as W;"),
        concat!("    type Signer<'a> = ", "webpki::EndEntityCert<'a>;"),
        "pub(super) use crl_reading::CrlReading;",
        "pub(crate) use error::webpki_error;",
    ] {
        assert!(!reexports(line), "{line}");
    }
}

/// `line` without a trailing `//` comment. A line with any quote is kept
/// whole: its `//` may be in a string, one opened on this line or closed
/// on it, so a guard reading it may see more than the code, never less.
#[cfg(feature = "std")]
pub(crate) fn code_of(line: &str) -> &str {
    match line.find("//") {
        Some(at) if !line.contains('"') => &line[..at],
        _ => line,
    }
}

/// Whether `source` names the webpki crate in code (not a comment): a
/// path or use tree that starts with it, or an alias of it.
#[cfg(feature = "std")]
fn names_webpki(source: &str) -> bool {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    source.lines().any(|line| {
        let code = code_of(line);
        code.match_indices("webpki").any(|(at, _)| {
            let before = code[..at].chars().next_back();
            let rest = &code[at + "webpki".len()..];
            let after = rest.trim_start();
            !before.is_some_and(|c| ident(c) || c == '"')
                && !rest.starts_with(ident)
                && (after.starts_with("::")
                    || after.starts_with(';')
                    || after.starts_with(',')
                    || after.starts_with('}')
                    || after.starts_with("as "))
        })
    })
}

/// The test-only modules that name webpki, each with its declaration in
/// `trust.rs`: a cfg that only tests and the test-only features meet.
#[cfg(feature = "std")]
const TEST_ONLY: [(&str, &str); 5] = [
    (
        "webpki_path",
        "#[cfg(any(test, feature = \"path-differential\"))]\nmod webpki_path;",
    ),
    (
        "differential",
        "#[cfg(feature = \"path-differential\")]\npub(crate) mod differential;",
    ),
    (
        "crosscheck",
        "#[cfg(all(feature = \"revocation-crosscheck\", debug_assertions))]\nmod crosscheck;",
    ),
    (
        "crl_differential",
        "#[cfg(feature = \"crl-differential\")]\nmod crl_differential;",
    ),
    (
        "webpki_crl",
        "#[cfg(any(\n    test,\n    feature = \"crl-differential\",\n    all(feature = \"revocation-crosscheck\", debug_assertions)\n))]\nmod webpki_crl;",
    ),
];

/// The engine's features that only tests and the detached test crates
/// enable (`engine/Cargo.toml`), the only ones that may enable webpki.
#[cfg(feature = "std")]
const TEST_FEATURES: [&str; 3] = [
    "revocation-crosscheck",
    "path-differential",
    "crl-differential",
];

/// CRL-T093's boundary: no production module names webpki. webpki is an
/// optional dependency that only the test-only features enable
/// (`webpki_is_a_test_only_dependency`), so a product build that names it
/// does not compile; and in a build with those features, every file that
/// names it is a test-only module (declared under a cfg only tests and
/// the test-only features meet), a test file, or a production module
/// whose code outside tests the shadow keeps from naming it.
#[test]
#[cfg(feature = "std")]
fn no_production_module_names_webpki() {
    use alloc::string::String;
    let this = include_str!("../../trust.rs").replace("\r\n", "\n");
    for (module, declaration) in TEST_ONLY {
        assert_eq!(this.matches(declaration).count(), 1, "{declaration}");
        // Declared nowhere else, under no other cfg.
        let item = declaration.rsplit('\n').next().unwrap();
        assert_eq!(
            this.matches(&alloc::format!("\n{item}\n")).count(),
            1,
            "{module}"
        );
        let attribute = &declaration[..declaration.len() - item.len()];
        assert!(test_only_attribute(attribute), "{module}: {attribute}");
    }
    for (attribute, expected) in [
        ("#[cfg(test)]\n", true),
        ("#[cfg(feature = \"path-differential\")]\n", true),
        ("#[cfg(any(test, feature = \"crl-differential\"))]\n", true),
        (
            "#[cfg(all(feature = \"crl-differential\", feature = \"std\"))]\n",
            true,
        ),
        ("#[cfg(any(test, feature = \"verify\"))]\n", false),
        ("#[cfg(feature = \"std\")]\n", false),
        ("#[cfg(not(test))]\n", false),
        (
            "#[cfg(any(test, not(feature = \"crl-differential\")))]\n",
            false,
        ),
        ("#[allow(dead_code)]\n", false),
    ] {
        assert_eq!(test_only_attribute(attribute), expected, "{attribute}");
    }
    // Every `#[path]` module is a test module: one could otherwise bring
    // a file into production under a name the scan below skips.
    let mut unchecked_paths = Vec::new();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut pending = vec![root.clone()];
    let mut files = Vec::new();
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
    }
    let mut unguarded = Vec::new();
    let mut named = Vec::new();
    for path in files {
        let name: String = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let source = std::fs::read_to_string(&path)
            .unwrap()
            .replace("\r\n", "\n");
        if path_attribute_outside_tests(&source) {
            unchecked_paths.push(name.clone());
        }
        if !names_webpki(&source) {
            continue;
        }
        named.push(name.clone());
        let test_file = test_module_parent(&name).is_some_and(|parent| {
            let source = std::fs::read_to_string(root.join(&parent)).unwrap_or_default();
            declares_tests_for_tests_only(&source)
        });
        let test_only = TEST_ONLY
            .iter()
            .any(|(module, _)| name == alloc::format!("trust/{module}.rs"));
        if test_file || test_only {
            continue;
        }
        if !findings(&source).is_empty() {
            unguarded.push(name);
        }
    }
    assert_eq!(unguarded, Vec::<String>::new());
    assert_eq!(unchecked_paths, Vec::<String>::new());
    assert!(path_attribute_outside_tests(
        "#[path = \"tests/x.rs\"]\nmod x;\n"
    ));
    assert!(path_attribute_outside_tests(
        "#[allow(dead_code)]\n#[path = \"x.rs\"]\nmod x;\n"
    ));
    assert!(!path_attribute_outside_tests(
        "#[cfg(all(test, feature = \"verify-core\"))]\n#[path = \"tests/x.rs\"]\nmod x;\n"
    ));
    assert!(!path_attribute_outside_tests(
        "#[path = \"tests/x.rs\"]\n#[cfg(test)]\nmod x;\n"
    ));
    assert!(!path_attribute_outside_tests(
        "#[cfg(doctest)]\n#[path = \"tests/x.rs\"]\nmod x;\n"
    ));
    assert!(path_attribute_outside_tests(
        "#[cfg(any(doctest, feature = \"std\"))]\n#[path = \"x.rs\"]\nmod x;\n"
    ));
    // Each test file is skipped only through the declaration above it.
    for (file, parent) in [
        ("trust/rssig_path/tests.rs", "trust/rssig_path/mod.rs"),
        ("trust/differential/tests.rs", "trust/differential.rs"),
        ("trust/loaded_crl/tests/x.rs", "trust/loaded_crl.rs"),
        ("trust/tests/boundary_tests.rs", "trust.rs"),
        ("trust/tests.rs", "trust.rs"),
        ("tests/certificate_paths.rs", "lib.rs"),
    ] {
        assert_eq!(test_module_parent(file).as_deref(), Some(parent));
    }
    assert_eq!(test_module_parent("trust/loading.rs"), None);
    // The scan finds what it must: the test-only modules, a production
    // module whose tests name webpki, and a test file that does.
    for name in [
        "trust/webpki_crl.rs",
        "trust/webpki_path.rs",
        "trust/error.rs",
        "trust/extensions/tests.rs",
    ] {
        assert!(named.iter().any(|n| n == name), "{name}: {named:?}");
    }
    // The detector: paths, use trees and aliases name the crate; a
    // comment, a longer name or a string does not.
    for line in [
        concat!("use ", "webpki::Error;"),
        concat!("fn f(_: ", "webpki::Error) {}"),
        concat!("use ", "webpki;"),
        concat!("use {", "webpki, x};"),
        concat!("use ", "webpki as w;"),
        // A `//` in a string does not hide the code after it.
        concat!("const U: &str = \"a//b\"; use ", "webpki::Error;"),
        // Nor one in a string closed on this line.
        concat!("   https://x\", ", "webpki::Error::BadDer)"),
    ] {
        assert!(names_webpki(line), "{line}");
    }
    for line in [
        concat!("// ", "webpki::Error"),
        "use super::webpki_crl;",
        "let x = error::webpki_error(e);",
        "mod webpki_path;",
        "\"webpki\"",
    ] {
        assert!(!names_webpki(line), "{line}");
    }
}

/// Whether `attribute` (attribute lines, each ending in a newline) is one
/// `#[cfg(...)]` that only tests or a test-only feature can meet: every
/// predicate it names is `test`, `debug_assertions`, `feature = "std"`
/// or a test-only feature, combined with `any` and `all`, and at least
/// one alternative needs `test` or a test-only feature. `not` and any
/// other attribute fail it.
#[cfg(feature = "std")]
fn test_only_attribute(attribute: &str) -> bool {
    let Some(predicate) = attribute
        .strip_prefix("#[cfg(")
        .and_then(|rest| rest.strip_suffix(")]\n"))
    else {
        return false;
    };
    let predicate: alloc::string::String = predicate.split_whitespace().collect();
    test_only_predicate(&predicate)
}

/// [`test_only_attribute`]'s predicate, without whitespace: whether every
/// way it holds needs `test` or a test-only feature.
#[cfg(feature = "std")]
fn test_only_predicate(predicate: &str) -> bool {
    let gate = |p: &str| {
        p == "test"
            || TEST_FEATURES
                .iter()
                .any(|f| p == alloc::format!("feature=\"{f}\""))
    };
    let neutral = |p: &str| p == "debug_assertions" || p == "feature=\"std\"";
    if let Some(inner) = predicate
        .strip_prefix("any(")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        return split_top(inner).iter().all(|p| test_only_predicate(p));
    }
    if let Some(inner) = predicate
        .strip_prefix("all(")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        let parts = split_top(inner);
        return parts
            .iter()
            .all(|p| neutral(p) || gate(p) || test_only_predicate(p))
            && parts.iter().any(|p| gate(p) || test_only_predicate(p));
    }
    gate(predicate)
}

/// `list` split at its top-level commas.
#[cfg(feature = "std")]
fn split_top(list: &str) -> Vec<&str> {
    let (mut parts, mut depth, mut from) = (Vec::new(), 0usize, 0);
    for (at, c) in list.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&list[from..at]);
                from = at + 1;
            }
            _ => {}
        }
    }
    parts.push(&list[from..]);
    parts.retain(|p| !p.is_empty());
    parts
}

/// The items of each `name = [ ... ]` in `manifest`'s `[features]`
/// table, quotes removed, comments skipped.
#[cfg(feature = "std")]
fn features(manifest: &str) -> Vec<(String, Vec<String>)> {
    use alloc::string::String;
    let unquote = |text: &str| -> String { text.trim_matches(['"', '\'']).into() };
    let mut header = String::new();
    let mut table = Vec::new();
    for code in toml_lines(manifest) {
        if code.starts_with('[') {
            header = code;
            continue;
        }
        let Some((name, value)) = code.split_once('=') else {
            continue;
        };
        if header != "[features]" {
            continue;
        }
        let items = value
            .trim_start_matches('[')
            .trim_end_matches(']')
            .split(',')
            .map(unquote)
            .filter(|item| !item.is_empty())
            .collect();
        table.push((unquote(name), items));
    }
    table
}

/// The packages a `Cargo.lock` lists as depending on `name`, sorted.
#[cfg(feature = "std")]
fn dependents(lock: &str, name: &str) -> Vec<String> {
    let mut found: Vec<String> = lock
        .split("[[package]]")
        .filter(|block| {
            block
                .split_once("dependencies = [")
                .is_some_and(|(_, list)| {
                    list.split(']').next().unwrap_or("").split(',').any(|item| {
                        let item = item.trim().trim_matches('"');
                        item == name || item.starts_with(&alloc::format!("{name} "))
                    })
                })
        })
        .filter_map(|block| {
            let line = block.lines().find(|line| line.starts_with("name = "))?;
            Some(line["name = ".len()..].trim_matches('"').into())
        })
        .collect();
    found.sort_unstable();
    found
}

/// `manifest`'s logical TOML lines, without white space or comments: a
/// `#` outside a string starts a comment, and a value whose brackets or
/// braces are open goes on to the lines that close them. Enough TOML for
/// [`product_dependency_findings`] to read every form a key, a header
/// or an inline table can take; it panics on what it cannot read.
#[cfg(feature = "std")]
fn toml_lines(manifest: &str) -> Vec<String> {
    // A multi-line string is not read: quotes inside one could put the
    // reader out of step and back, hiding the lines between.
    assert!(
        !manifest.contains("\"\"\"") && !manifest.contains("'''"),
        "toml_lines cannot read this manifest: it has a multi-line string"
    );
    let mut lines = Vec::new();
    let mut line = String::new();
    let (mut quote, mut escaped, mut comment, mut depth) = (None, false, false, 0i32);
    for c in manifest.chars().chain(core::iter::once('\n')) {
        if let Some(q) = quote {
            line.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' && q == '"' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        if comment && c != '\n' {
            continue;
        }
        match c {
            '\n' => {
                comment = false;
                if depth <= 0 {
                    depth = 0;
                    if !line.is_empty() {
                        lines.push(core::mem::take(&mut line));
                    }
                }
            }
            '#' => comment = true,
            '"' | '\'' => {
                quote = Some(c);
                line.push(c);
            }
            '[' | '{' => {
                depth += 1;
                line.push(c);
            }
            ']' | '}' => {
                depth -= 1;
                line.push(c);
            }
            c if c.is_whitespace() => {}
            c => line.push(c),
        }
    }
    // A manifest this reader ends inside a string or an open value of
    // (an unclosed quote or bracket) is one it cannot read: fail rather
    // than check nothing after that point.
    assert!(
        quote.is_none() && depth <= 0 && line.is_empty(),
        "toml_lines cannot read this manifest: it ends inside a string or value"
    );
    lines
}

/// What lets a product build of `manifest` compile webpki or a test-only
/// feature through a dependency table: in every table that is not a
/// dev-dependency table (`[dependencies]`, `[build-dependencies]`, each
/// `[target.*.dependencies]`, a dotted `[dependencies.<name>]`), a line or
/// header naming webpki, other than `allowed` in `[dependencies]`, and a
/// line naming a test-only feature. A line that inherits from
/// `workspace`'s `[workspace.dependencies]` (`workspace = true`) is read
/// with the entry it inherits, which is otherwise only a declaration.
/// Comments are skipped.
#[cfg(feature = "std")]
fn product_dependency_findings(
    manifest: &str,
    workspace: &str,
    allowed: Option<&str>,
) -> Vec<String> {
    // A line without its comment or any white space, so every spacing
    // reads alike.
    // The key a line sets, unquoted: `name = ...` or a dotted
    // `name.key = ...`.
    let key = |code: &str| -> String {
        code.split(['=', '.'])
            .next()
            .unwrap_or("")
            .trim_matches(['"', '\''])
            .into()
    };
    // The dependency a dotted table header names
    // (`[dependencies.<name>]`, `[target.*.dependencies.<name>]`).
    let dotted = |header: &str| -> Option<String> {
        header
            .strip_suffix(']')?
            .split_once("dependencies.")
            .map(|(_, name)| name.trim_matches(['"', '\'']).into())
    };
    // Each `[workspace.dependencies]` entry, by name, inline or dotted.
    let mut inherited: alloc::collections::BTreeMap<String, String> =
        alloc::collections::BTreeMap::new();
    let mut header = String::new();
    for code in toml_lines(workspace) {
        if code.starts_with('[') {
            header = code;
            continue;
        }
        let name = if header == "[workspace.dependencies]" {
            key(&code)
        } else if header.starts_with("[workspace.dependencies.") {
            dotted(&header).unwrap_or_default()
        } else {
            continue;
        };
        inherited.entry(name).or_default().push_str(&code);
    }
    let allowed = allowed.and_then(|line| toml_lines(line).pop());
    let mut found = Vec::new();
    let mut header = String::new();
    for code in toml_lines(manifest) {
        if code.starts_with('[') {
            header = code;
            if header.contains("webpki") && !header.contains("dev-dependencies") {
                found.push(header.clone());
            }
            continue;
        }
        // `[workspace.dependencies]` declares versions; it is no
        // package's dependency until a package inherits from it.
        let dependency_table = header.contains("dependencies") && !header.starts_with("[workspace");
        if !dependency_table || header.contains("dev-dependencies") || code.is_empty() {
            continue;
        }
        let name = dotted(&header).unwrap_or_else(|| key(&code));
        let entry = if code.contains("workspace=true") {
            inherited.get(&name).cloned().unwrap_or_default()
        } else {
            String::new()
        };
        let text = alloc::format!("{code} {entry}");
        let webpki = name.starts_with("webpki") || text.contains("rustls-webpki");
        if webpki && !(header == "[dependencies]" && Some(&code) == allowed.as_ref()) {
            found.push(alloc::format!("{header} {code}"));
        }
        if TEST_FEATURES.iter().any(|feature| text.contains(feature)) {
            found.push(alloc::format!("{header} {code}"));
        }
    }
    found
}

/// CRL-T093: webpki is an optional dependency of the engine that only
/// its test-only features enable, and no feature enables one of those;
/// no dependency table of either package outside its dev-dependencies
/// names webpki or enables a test-only feature, nor does any feature of
/// the application.
#[test]
#[cfg(feature = "std")]
fn webpki_is_a_test_only_dependency() {
    let engine = include_str!("../../../Cargo.toml").replace("\r\n", "\n");
    let dependency = engine
        .split("\n[dependencies]\n")
        .nth(1)
        .and_then(|rest| rest.split("\n[").next())
        .unwrap()
        .lines()
        .filter(|line| line.starts_with("webpki "))
        .collect::<Vec<_>>();
    assert_eq!(
        dependency,
        ["webpki = { workspace = true, optional = true }"]
    );
    let table = features(&engine);
    assert!(table.len() > 5, "{table:?}");
    let enabling: Vec<&str> = table
        .iter()
        .filter(|(_, items)| {
            items
                .iter()
                .any(|i| i == "dep:webpki" || i.starts_with("webpki"))
        })
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(enabling, TEST_FEATURES);
    for (name, items) in &table {
        for feature in TEST_FEATURES {
            assert!(
                !items.iter().any(|i| i == feature),
                "{name} enables {feature}"
            );
        }
    }
    // The application: its dependency on the engine and its features.
    let application =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.toml"))
            .unwrap()
            .replace("\r\n", "\n");
    let normal = application
        .split("\n[dependencies]\n")
        .nth(1)
        .and_then(|rest| rest.split("\n[").next())
        .unwrap();
    let engine_line: Vec<&str> = normal
        .lines()
        .filter(|line| line.starts_with("rssig-engine "))
        .collect();
    assert_eq!(engine_line.len(), 1);
    for (name, items) in features(&application)
        .iter()
        .map(|(n, i)| (n.as_str(), i))
        .chain(core::iter::once(("[dependencies]", &Vec::new())))
    {
        for feature in TEST_FEATURES {
            assert!(
                !items
                    .iter()
                    .any(|i| i.ends_with(&alloc::format!("/{feature}"))),
                "{name} enables {feature}"
            );
            assert!(!engine_line[0].contains(feature), "{feature}");
        }
        assert!(!items.iter().any(|i| i.contains("webpki")), "{name}");
    }
    assert!(!normal.lines().any(|line| line.starts_with("webpki ")));
    // Every dependency table of both packages, target-specific and build
    // ones included.
    assert_eq!(
        product_dependency_findings(&engine, &application, Some(dependency[0])),
        Vec::<String>::new()
    );
    assert_eq!(
        product_dependency_findings(&application, &application, None),
        Vec::<String>::new()
    );
    // The detector: each way a product build could reach webpki or a
    // test-only feature is a finding; dev-dependencies, comments and a
    // workspace declaration no package inherits are not.
    const WORKSPACE: &str = "[workspace.dependencies]\nwebpki = { package = \"rustls-webpki\" }\ne = { path = \"e\", features = [\"crl-differential\"] }\nw2 = { package = \"rustls-webpki\" }\nplain = \"1\"\nm = { path = \"m\", features = [\n    \"crl-differential\",\n] }\n[workspace.dependencies.d]\npath = \"d\"\nfeatures = [\"path-differential\"]\n";
    const ALLOWED: &str = "webpki = { workspace = true, optional = true }";
    for manifest in [
        "[dependencies]\ne = { workspace = true, features = [\"verify\"] }\n",
        "[dependencies]\nw2 = { workspace = true }\n",
        "[target.'cfg(unix)'.dependencies.e]\nworkspace = true\n",
        "[dependencies]\ne.workspace = true\n",
        "[dependencies]\ne = { workspace=true }\n",
        "[dependencies]\nd.workspace = true\n",
        "[dependencies]\nm = { workspace = true }\n",
        "[build-dependencies]\n\"w2\" = { workspace = true }\n",
        "[dependencies.\"webpki\"]\nversion = \"1\"\n",
        "[dependencies]\nx = { git = \"https://e/x#main\", features = [\"crl-differential\"] }\n",
        "[dependencies]\nx = { path = \"x\", features = [\n    \"verify\", # a note\n    \"crl-differential\",\n] }\n",
        "[target.'cfg(unix)'.dependencies]\nrssig-engine = { path = \"e\", features = [\"crl-differential\"] }\n",
        "[build-dependencies]\nwebpki = { workspace = true }\n",
        "[dependencies]\nw = { package = \"rustls-webpki\", version = \"1\" }\n",
        "[dependencies.webpki]\nversion = \"1\"\n",
        "[dependencies]\nwebpki = { workspace = true }\n",
        "[target.'cfg(unix)'.dependencies.rssig-engine]\nfeatures = [\"path-differential\"]\n",
    ] {
        assert!(
            !product_dependency_findings(manifest, WORKSPACE, Some(ALLOWED)).is_empty(),
            "{manifest}"
        );
    }
    for manifest in [
        "[dev-dependencies]\nwebpki = { workspace = true }\nrssig-engine = { features = [\"crl-differential\"] }\n",
        "[target.'cfg(unix)'.dev-dependencies]\nwebpki = { workspace = true }\n",
        "[dependencies]\n# webpki = {}  crl-differential\nwebpki = { workspace = true, optional = true }\n",
        "[features]\nx = [\"crl-differential\"]\n",
        "[workspace.dependencies]\nwebpki = { package = \"rustls-webpki\" }\n",
        "[dependencies]\nx = { path = \"x\" } # crl-differential, webpki\n",
        "[dependencies]\nplain = { workspace = true }\nwebpki = { workspace = true, optional = true }\n",
    ] {
        assert_eq!(
            product_dependency_findings(manifest, WORKSPACE, Some(ALLOWED)),
            Vec::<String>::new(),
            "{manifest}"
        );
    }
    // The reader of lines drops comments outside strings only, keeps an
    // escaped quote inside one, and joins a value across lines.
    assert_eq!(
        toml_lines("a = \"x#y\" # z\nb = [\n  1, # c\n  2,\n]\n[t] # h\nc = \"q\\\"#\"\n"),
        ["a=\"x#y\"", "b=[1,2,]", "[t]", "c=\"q\\\"#\""]
    );
    // The resolved graph (`Cargo.lock`): only the engine (optional) and
    // the application (a dev-dependency) depend on webpki, so no other
    // package brings it into a product build.
    let lock =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.lock")).unwrap();
    assert_eq!(
        dependents(&lock, "rustls-webpki"),
        ["rssig", "rssig-engine"]
    );
    assert_eq!(
        dependents(
            "[[package]]\nname = \"a\"\ndependencies = [\n \"rustls-webpki\",\n]\n\n[[package]]\nname = \"rustls-webpki\"\n\n[[package]]\nname = \"b\"\ndependencies = [\n \"rustls-webpki 0.103.16\",\n \"x\",\n]\n",
            "rustls-webpki"
        ),
        ["a", "b"]
    );
    // The reader of features reads every form the manifests use.
    assert_eq!(
        features(
            "x\n[features]\na = []\n# c = [\"d\"]\nb = [\n    \"x\", # note\n    \"dep:y\",\n]\n[deps]\n"
        ),
        [
            ("a".into(), Vec::<String>::new()),
            ("b".into(), alloc::vec!["x".into(), "dep:y".into()])
        ]
    );
    assert_eq!(
        features("[features]\nfast =[\"e/crl-differential\"]\n\"q\"=[\"z\"]\n[x]\ny = [\"w\"]\n"),
        [
            ("fast".into(), alloc::vec!["e/crl-differential".into()]),
            ("q".into(), alloc::vec!["z".into()])
        ]
    );
}

/// Whether the item after `before` (text ending just before it) is
/// plainly ungated: above its doc comment and blank lines, if any, comes
/// the end of another item (a line ending `;` or `}`), not an attribute,
/// a comment or the continuation of a multi-line attribute. Anything
/// else counts as gated, so a guard using this fails rather than passes
/// when the layout changes.
fn plainly_ungated(before: &str) -> bool {
    let mut lines = before
        .lines()
        .rev()
        .map(str::trim_end)
        .skip_while(|line| line.trim_start().starts_with("///") || line.trim().is_empty());
    lines.next().is_some_and(|line| {
        !line.trim_start().starts_with('#')
            && !line.trim_start().starts_with("//")
            && (line.ends_with(';') || line.ends_with('}'))
    })
}

/// The file that declares the test module `name` (a path under `src`)
/// is in or under, when `name` is a `tests.rs` or under a `tests/`
/// directory: `lib.rs`, `<dir>.rs` or `<dir>/mod.rs`.
#[cfg(feature = "std")]
fn test_module_parent(name: &str) -> Option<alloc::string::String> {
    use alloc::string::String;
    let dir = if name == "tests.rs" || name.starts_with("tests/") {
        ""
    } else if let Some(dir) = name.strip_suffix("/tests.rs") {
        dir
    } else {
        name.split_once("/tests/")?.0
    };
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    Some(if dir.is_empty() {
        String::from("lib.rs")
    } else if root.join(alloc::format!("{dir}.rs")).is_file() {
        alloc::format!("{dir}.rs")
    } else {
        alloc::format!("{dir}/mod.rs")
    })
}

/// Whether `source` declares its module's tests for tests only: it has an
/// unindented `mod tests;` (any visibility), and every unindented one is
/// right below a `#[cfg(...)]` that requires `test` ([`test_only_cfg`]).
/// An indented declaration belongs to a nested module and is not read.
fn declares_tests_for_tests_only(source: &str) -> bool {
    let lines: Vec<&str> = source.lines().map(str::trim_end).collect();
    // Every unindented `mod tests;`, an item of the file's own module,
    // sits right below a cfg that requires `test`; and there is one.
    let mut declarations = lines.iter().enumerate().filter(|(_, line)| {
        !line.starts_with(char::is_whitespace) && without_visibility(line) == "mod tests;"
    });
    let mut any = false;
    declarations.all(|(i, _)| {
        any = true;
        i > 0 && test_only_cfg(lines[i - 1])
    }) && any
}

/// Whether `line`, as given (callers decide whether to trim it), is a
/// `#[cfg(...)]` that requires `test`: `#[cfg(test)]` or
/// `#[cfg(all(test, ...))]`.
fn test_only_cfg(line: &str) -> bool {
    line == "#[cfg(test)]" || line.starts_with("#[cfg(all(test,")
}

/// Whether `source` has a `#[path]` attribute whose run of attributes,
/// above and below it up to its item, holds no `cfg` that requires
/// `test`, or `doctest`, which only rustdoc sets, when it builds doc
/// tests (the documents' examples, TEST-T050).
#[cfg(feature = "std")]
fn path_attribute_outside_tests(source: &str) -> bool {
    let lines: Vec<&str> = source.lines().map(str::trim).collect();
    let attribute = |line: &&&str| line.starts_with("#[");
    lines.iter().enumerate().any(|(i, line)| {
        line.starts_with("#[path")
            && !lines[..i]
                .iter()
                .rev()
                .take_while(attribute)
                .chain(lines[i + 1..].iter().take_while(attribute))
                .any(|other| test_only_cfg(other) || *other == "#[cfg(doctest)]")
    })
}

/// A value left open leaves the reader inside it: it fails rather than
/// skip the rest of the manifest.
#[test]
#[cfg(feature = "std")]
#[should_panic(expected = "it ends inside a string or value")]
fn the_manifest_reader_fails_on_what_it_cannot_read() {
    toml_lines("b = [\n1,\n[dependencies]\nwebpki = { workspace = true }\n");
}

/// The same with an escaped quote after the multi-line string, which
/// would put a reader of single quotes back in step, ending outside it.
#[test]
#[cfg(feature = "std")]
#[should_panic(expected = "it has a multi-line string")]
fn the_manifest_reader_refuses_a_multi_line_string() {
    toml_lines(
        "[package]\nd = \"\"\"a \"b\"\"\"\n[dependencies]\nwebpki = { workspace = true }\nf = \"q\\\"r\"\n",
    );
}

/// A string in single quotes is read: the guard reads the manifests.
#[test]
#[cfg(feature = "std")]
fn the_manifest_reader_reads_single_quoted_strings() {
    assert_eq!(toml_lines("a = 'x#\"'\n"), ["a='x#\"'"]);
}

#[test]
fn a_test_file_counts_only_when_declared_for_tests_only() {
    assert!(declares_tests_for_tests_only(
        "#[cfg(test)]\npub(super) mod tests;\n"
    ));
    assert!(declares_tests_for_tests_only(
        "#[cfg(all(test, feature = \"verify\"))]\nmod tests;\n"
    ));
    assert!(!declares_tests_for_tests_only("pub(super) mod tests;\n"));
    assert!(!declares_tests_for_tests_only(
        "#[cfg(feature = \"x\")]\nmod tests;\n"
    ));
    assert!(!declares_tests_for_tests_only(
        "#[cfg(test)]\nmod helpers;\nmod tests;\n"
    ));
    // A nested test-gated declaration does not stand for an ungated one.
    assert!(!declares_tests_for_tests_only(
        "mod inner {\n    #[cfg(test)]\n    mod tests;\n}\nmod tests;\n"
    ));
    assert!(!declares_tests_for_tests_only(
        "mod inner {\n    #[cfg(test)]\n    mod tests;\n}\n"
    ));
}

/// PATH-T029: production builds every path with rssig's builder, and,
/// since CRL-T093, reads every CRL with rssig's reader. webpki's builder
/// and CRL reading are compiled only for tests and the test-only
/// features (`no_production_module_names_webpki` pins their
/// declarations), so a product build cannot name either.
#[test]
fn production_builds_paths_with_rssigs_builder() {
    let this = include_str!("../../trust.rs").replace("\r\n", "\n");
    assert_eq!(this.matches("\ntype Builder =").count(), 1);
    // Neither the builder type nor rssig's builder's module is gated, and
    // the module gates nothing of itself.
    for item in [
        "\ntype Builder = rssig_path::Rssig;\n",
        "\nmod rssig_path;\n",
        "\nmod rssig_crl;\n",
    ] {
        let at = this.find(item).unwrap_or_else(|| panic!("{item}"));
        assert!(plainly_ungated(&this[..at]), "{item}");
    }
    assert!(!include_str!("../rssig_path/mod.rs").contains("#![cfg"));
    for gated in [
        "mod a;\n#[cfg(feature = \"x\")]\n/// doc\n/// more",
        "mod a;\n/// doc\n#[cfg(test)]",
        "mod a;\n#[cfg(any(\n    test,\n    feature = \"x\"\n))]",
        "mod a;\n#[cfg(test)]\n// note",
        "mod a;\n#[cfg(test)]\n\n",
    ] {
        assert!(!plainly_ungated(gated), "{gated}");
    }
    assert!(plainly_ungated("mod other;\n/// doc\n/// (PATH-T029)."));
    assert!(plainly_ungated("fn f() {\n}\n"));
    // Every CRL is read with rssig's reader, where it is loaded, and neither
    // `trust.rs` nor a module it was split into names
    // webpki's CRL reading.
    let loaded = include_str!("../loaded_crl.rs").replace("\r\n", "\n");
    assert!(loaded.contains(concat!("let reading = rssig_crl::", "read(&crl, bytes);")));
    let split = [
        &*this,
        &*loaded,
        include_str!("../extensions.rs"),
        include_str!("../issuer_key.rs"),
        include_str!("../path_check.rs"),
        include_str!("../revocation.rs"),
        include_str!("../signer.rs"),
    ];
    let reads = |source: &&str| source.matches(concat!("rssig_crl::", "read(")).count();
    assert_eq!(split.iter().map(reads).sum::<usize>(), 1);
    for source in split {
        assert!(!source.contains(concat!("webpki_crl", "::")));
    }
}

#[test]
fn this_module_shadows_webpki_outside_tests() {
    assert_eq!(findings(include_str!("../../trust.rs")), Vec::<&str>::new());
    // Negative cases: each finding fires alone.
    assert_eq!(findings("mod webpki_path;\n"), ["no shadow"]);
    assert_eq!(
        findings(concat!(
            "\n#[cfg(not(test))]\nmod webpki {}\nuse ::",
            "webpki::Error;\n"
        )),
        ["crate-root path"]
    );
    assert_eq!(
        findings(concat!(
            "\n#[cfg(not(test))]\nmod webpki {}\nfn f(_: &::",
            "webpki::Error) {}\n"
        )),
        ["crate-root path"]
    );
    // Neither a segment nor a longer name is a crate-root path.
    assert!(!crate_root_paths(
        "use error::webpki_error;\nuse super::webpki_crl;\n"
    ));
    assert!(!crate_root_paths(concat!("use ::", "webpki_path;\n")));
    assert!(!crate_root_paths(concat!("<T as Trait>::", "webpki\n")));
    assert_eq!(
        findings(concat!(
            "\n#[cfg(not(test))]\nmod webpki {}\nuse ::",
            "{webpki as w};\n"
        )),
        ["crate-root path"]
    );
    assert_eq!(
        findings(concat!(
            "\n#[cfg(not(test))]\nmod webpki {}\nextern ",
            "crate webpki as w;\n"
        )),
        ["extern-crate item"]
    );
    assert_eq!(
        findings(concat!(
            "\n#[cfg(not(test))]\nmod webpki {}\nfn f(_: &::r#",
            "webpki::Error) {}\n"
        )),
        ["crate-root path"]
    );
    assert_eq!(
        findings(concat!(
            "\n#[cfg(not(test))]\nmod webpki {}\nfn f()->::",
            "webpki::Error {}\n"
        )),
        ["crate-root path"]
    );
    // An inline module outside tests is out of the shadow's reach,
    // whatever its visibility or a trailing comment; one in tests is not.
    for module in [
        "mod helpers {",
        "pub mod helpers {",
        "pub(crate) mod helpers {",
        "pub(super) mod helpers { // note",
        "fn f() {\n    pub mod helpers {",
    ] {
        let source = alloc::format!("\n#[cfg(not(test))]\nmod webpki {{}}\n{module}\n}}\n");
        assert_eq!(findings(&source), ["inline module"], "{module}");
    }
    assert_eq!(
        findings("\n#[cfg(not(test))]\nmod webpki {}\n#[cfg(test)]\nmod helpers {\n}\n"),
        Vec::<&str>::new()
    );
    assert_eq!(
        findings(concat!(
            "\n#[cfg(not(test))]\nmod webpki {}\nmod w { pub(super) use ",
            "webpki::Error; }\n"
        )),
        ["inline module"]
    );
    // Another attribute above the shadow could remove it outside tests.
    assert_eq!(
        findings("\n#[cfg(feature = \"x\")]\n#[cfg(not(test))]\nmod webpki {}\n"),
        ["no shadow"]
    );
    // Line endings do not matter.
    assert_eq!(
        findings("\r\n#[cfg(not(test))]\r\nmod webpki {}\r\n"),
        Vec::<&str>::new()
    );
    // A shadow nested in another module shadows nothing here.
    assert_eq!(
        findings("mod inner {\n    #[cfg(not(test))]\n    mod webpki {}\n}\n"),
        ["no shadow", "inline module"]
    );
    // The shadow must be test-gated as written: an ungated one would
    // also hide webpki from `trust.rs`'s tests.
    assert_eq!(findings("mod webpki {}\n"), ["no shadow"]);
}

// LIB-T032: what rssig's path builder and CRL reader may name outside
// `trust/`. The scans read the sources (comments, strings and the items a
// test-only `cfg` gates left out), so a new `crate::` path or external
// crate in the builder's or the reader's code fails the test until the
// lists below say so.

#[cfg(feature = "std")]
fn ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `source` with its comments blanked, and the insides of its string and
/// character literals too when `strings`: as many characters, newlines
/// kept, so a character keeps its offset.
#[cfg(feature = "std")]
fn blanked(source: &str, strings: bool) -> alloc::string::String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = alloc::string::String::new();
    let mut i = 0;
    while i < chars.len() {
        let end = literal_or_comment_end(&chars, i);
        if end == i || (!strings && chars[i] != '/') {
            out.extend(&chars[i..end.max(i + 1)]);
            i = end.max(i + 1);
        } else {
            out.extend(
                chars[i..end]
                    .iter()
                    .map(|&c| if c == '\n' { c } else { ' ' }),
            );
            i = end;
        }
    }
    out
}

/// Where the comment or literal that starts at `chars[i]` ends: `i` when
/// none starts there.
#[cfg(feature = "std")]
fn literal_or_comment_end(chars: &[char], i: usize) -> usize {
    let at = |k: usize| chars.get(k).copied();
    // A raw string starts at its `r`, after an optional `b` or `c`.
    let free = |k: usize| !k.checked_sub(1).is_some_and(|b| ident_char(chars[b]));
    let raw = free(i) || (i > 0 && matches!(chars[i - 1], 'b' | 'c') && free(i - 1));
    match (chars[i], at(i + 1)) {
        ('/', Some('/')) => (i..chars.len())
            .find(|&k| chars[k] == '\n')
            .unwrap_or(chars.len()),
        ('/', Some('*')) => {
            let (mut k, mut depth) = (i, 0);
            while k < chars.len() {
                match (chars[k], at(k + 1)) {
                    ('/', Some('*')) => (depth, k) = (depth + 1, k + 2),
                    ('*', Some('/')) => (depth, k) = (depth - 1, k + 2),
                    _ => k += 1,
                }
                if depth == 0 {
                    break;
                }
            }
            k.min(chars.len())
        }
        ('"', _) => {
            let mut k = i + 1;
            while k < chars.len() && chars[k] != '"' {
                k += if chars[k] == '\\' { 2 } else { 1 };
            }
            (k + 1).min(chars.len())
        }
        ('r', _) if raw => {
            let hashes = chars[i + 1..].iter().take_while(|&&c| c == '#').count();
            if at(i + 1 + hashes) != Some('"') {
                return i;
            }
            let close: Vec<char> = core::iter::once('"')
                .chain(core::iter::repeat_n('#', hashes))
                .collect();
            (i + 2 + hashes..chars.len())
                .find(|&k| chars[k..].starts_with(&close))
                .map_or(chars.len(), |k| k + close.len())
        }
        ('\'', Some('\\')) => (i + 3..chars.len())
            .find(|&k| chars[k] == '\'')
            .map_or(chars.len(), |k| k + 1),
        ('\'', Some(c)) if c != '\'' && at(i + 2) == Some('\'') => i + 3,
        _ => i,
    }
}

/// Where the item or statement that starts at `text[from..]` ends: after
/// its closing brace (with an `else` branch, and a `;` right after it) or
/// at its first `;` outside brackets.
#[cfg(feature = "std")]
fn item_end(text: &[char], from: usize) -> usize {
    let skip_whitespace = |mut at: usize| {
        while at < text.len() && text[at].is_whitespace() {
            at += 1;
        }
        at
    };
    let mut at = from;
    // Attributes between the `cfg` and the item.
    loop {
        at = skip_whitespace(at);
        if !text[at..].starts_with(&['#', '[']) {
            break;
        }
        let mut depth = 0;
        while at < text.len() {
            depth += match text[at] {
                '[' => 1,
                ']' => -1,
                _ => 0,
            };
            at += 1;
            if depth == 0 {
                break;
            }
        }
    }
    // A field, a variant or a match arm ends at its comma; what starts
    // with an item keyword, a statement or a block does not.
    let word_at = |k: usize| -> alloc::string::String {
        text[k..].iter().take_while(|&&c| ident_char(c)).collect()
    };
    let mut first = word_at(at);
    if first == "pub" {
        at = skip_whitespace(at + 3);
        if text.get(at) == Some(&'(') {
            at = skip_whitespace(
                (at..text.len())
                    .find(|&k| text[k] == ')')
                    .map_or(text.len(), |k| k + 1),
            );
        }
        first = word_at(at);
    }
    const STARTS: [&str; 17] = [
        "async", "const", "enum", "extern", "fn", "for", "if", "impl", "let", "loop", "match",
        "mod", "static", "struct", "trait", "type", "unsafe",
    ];
    let comma_ends = !STARTS.contains(&first.as_str())
        && !["union", "use", "while", "macro_rules"].contains(&first.as_str())
        && text.get(at) != Some(&'{');
    let (mut braces, mut brackets) = (0i32, 0i32);
    while at < text.len() {
        match text[at] {
            // The last parameter or field of a list the item sits in.
            ')' | ']' if brackets == 0 => return at,
            '(' | '[' => brackets += 1,
            ')' | ']' => brackets -= 1,
            '{' => braces += 1,
            ',' if comma_ends && braces == 0 && brackets == 0 => return at + 1,
            '}' if braces == 0 => return at,
            '}' => {
                braces -= 1;
                if braces == 0 && brackets == 0 {
                    at += 1;
                    let next = skip_whitespace(at);
                    let word = |k: usize| {
                        text[k..].starts_with(&['e', 'l', 's', 'e'])
                            && !text.get(k + 4).is_some_and(|&c| ident_char(c))
                    };
                    if word(next) {
                        at = next + 4;
                        continue;
                    }
                    while at < text.len() && text[at] == ' ' {
                        at += 1;
                    }
                    return if text.get(at) == Some(&';') {
                        at + 1
                    } else {
                        at
                    };
                }
            }
            ';' if braces == 0 && brackets == 0 => return at + 1,
            _ => {}
        }
        at += 1;
    }
    text.len()
}

/// `source` as a product build compiles it: blanked as above, and
/// without any item or statement that a `#[cfg(...)]`, wherever it
/// stands, limits to tests and the test-only features
/// (`test_only_attribute`).
#[cfg(feature = "std")]
fn production_text(source: &str) -> alloc::string::String {
    production_texts(source).0
}

/// [`production_text`], and the same with the insides of its literals.
#[cfg(feature = "std")]
fn production_texts(source: &str) -> (alloc::string::String, alloc::string::String) {
    let mut code: Vec<char> = blanked(source, true).chars().collect();
    // The attributes are read with their strings.
    let mut attributes: Vec<char> = blanked(source, false).chars().collect();
    let mut i = 0;
    while i < code.len() {
        if !(code[i] == '#' && code.get(i + 1) == Some(&'[')) {
            i += 1;
            continue;
        }
        let mut depth = 0;
        let mut end = i + 1;
        while end < code.len() {
            depth += match code[end] {
                '[' => 1,
                ']' => -1,
                _ => 0,
            };
            end += 1;
            if depth == 0 {
                break;
            }
        }
        let attribute: alloc::string::String = attributes[i..end].iter().collect();
        if !test_only_attribute(&alloc::format!("{attribute}\n")) {
            i = end;
            continue;
        }
        let item = item_end(&code, end);
        for text in [&mut code, &mut attributes] {
            for c in &mut text[i..item] {
                if *c != '\n' {
                    *c = ' ';
                }
            }
        }
        i = item;
    }
    (code.into_iter().collect(), attributes.into_iter().collect())
}

/// The engine's sources that hold product code: every file under `src` but
/// tests and the two modules that `trust.rs` declares for tests and
/// test-only features alone, each with its text.
#[cfg(feature = "std")]
fn product_sources() -> Vec<(alloc::string::String, alloc::string::String)> {
    const TEST_ONLY: [&str; 2] = ["differential", "webpki_path"];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let (mut pending, mut found) = (vec![root.clone()], Vec::new());
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.strip_prefix(&root).unwrap().to_string_lossy();
            let name = name.replace('\\', "/");
            if path.is_dir() {
                if name != "tests" && !name.ends_with("/tests") {
                    pending.push(path);
                }
            } else if name.ends_with(".rs") && name != "tests.rs" && !name.ends_with("/tests.rs") {
                let text = std::fs::read_to_string(&path)
                    .unwrap()
                    .replace("\r\n", "\n");
                found.push((name, text));
            }
        }
    }
    let (_, trust) = found.iter().find(|(name, _)| name == "trust.rs").unwrap();
    // As a product build compiles it, `trust.rs` declares neither.
    let product = production_text(trust);
    for module in TEST_ONLY {
        let declared = alloc::format!("mod {module};");
        assert!(
            trust.contains(&declared) && !product.contains(&declared),
            "{module}"
        );
    }
    found.retain(|(name, _)| {
        !TEST_ONLY
            .iter()
            .any(|module| *name == alloc::format!("trust/{module}.rs"))
    });
    found.sort();
    found
}

/// What the engine's product code takes from `std`, each path as
/// [`paths_after`] reads it: what `core` and `alloc` have too, the readers of
/// a borrowed buffer, a file's name as a report holds it, and the types that
/// turn a file's own times into text. What two of them can do beyond that is
/// [`REACHING_CALLS`]'s.
#[cfg(feature = "std")]
const STD_PATHS: &[&str] = &[
    "borrow::Cow",
    "collections::BTreeMap",
    "collections::BTreeSet",
    "collections::btree_map::Entry::Vacant",
    "hash::Hash",
    "hash::Hasher",
    // Over a borrowed buffer and the CFB reader's streams of it.
    "io::Cursor",
    "io::Read",
    "iter::from_fn",
    // A name, for a report and for the CFB reader.
    "path::Path",
    "path::PathBuf",
    "str::from_utf8",
    // What test-only modules, which the scan reads too, count with.
    "thread::LocalKey",
    "thread_local",
    // The CFB reader's form of the times a package holds.
    "time::SystemTime",
    "time::UNIX_EPOCH",
];

/// [`production_text`] of `source`, whose tests may also stand under
/// `all(test, ..)` with a feature of the product, or under `#[test]` alone.
#[cfg(feature = "std")]
fn engine_text(source: &str) -> alloc::string::String {
    let mut source = source.replace("#[test]\n", "#[cfg(test)]\n");
    for feature in ["verify-core", "appx"] {
        let gate = alloc::format!("all(test, feature = \"{feature}\")");
        source = source.replace(&gate, "test");
    }
    production_text(&source)
}

/// The methods and functions of the listed types that reach the system: those
/// of `Path` that ask the file system, and those of `SystemTime` that read the
/// clock.
#[cfg(feature = "std")]
const REACHING_CALLS: &[&str] = &[
    "canonicalize",
    "elapsed",
    "exists",
    "is_dir",
    "is_file",
    "is_symlink",
    "metadata",
    "now",
    "read_dir",
    "read_link",
    "symlink_metadata",
    "try_exists",
];

/// What of `text`, product code ([`engine_text`]), reaches past what the engine
/// is given (ARCH-003): a path of `std` that [`STD_PATHS`] does not list, a
/// module under another name (`std as`, `self as`), a macro that writes to a
/// stream or reads the build's environment, and one of [`REACHING_CALLS`]
/// after a `.` or a `::`, called or passed on.
#[cfg(feature = "std")]
fn reaches_outside(text: &str) -> alloc::collections::BTreeSet<alloc::string::String> {
    let mut found: alloc::collections::BTreeSet<_> = paths_after(text, "std::")
        .into_iter()
        .filter(|path| !STD_PATHS.contains(&path.as_str()))
        .map(|path| alloc::format!("std::{path}"))
        .collect();
    let words: Vec<&str> = text
        .split(|c: char| !ident_char(c))
        .filter(|word| !word.is_empty())
        .collect();
    for pair in words.windows(2) {
        if pair[1] == "as" && ["std", "self"].contains(&pair[0]) {
            found.insert(pair.join(" "));
        }
    }
    let code: alloc::string::String = text.split_whitespace().collect();
    for name in REACHING_CALLS {
        // `now` takes no receiver: after a `.` it is a field, the time given.
        let before: &[&str] = if *name == "now" {
            &["::"]
        } else {
            &[".", "::"]
        };
        for before in before {
            let call = alloc::format!("{before}{name}");
            if code
                .match_indices(&call)
                .any(|(at, _)| !code[at + call.len()..].starts_with(ident_char))
            {
                found.insert(call);
            }
        }
    }
    for call in [
        "print!",
        "println!",
        "eprint!",
        "eprintln!",
        "dbg!",
        "env!",
        "option_env!",
    ] {
        if text
            .match_indices(call)
            .any(|(at, _)| !text[..at].ends_with(ident_char))
        {
            found.insert(call.into());
        }
    }
    found
}

/// ARCH-003: the engine's product code reads no file, clock, environment or
/// network, writes to no stream and starts no process: it takes from `std`
/// only [`STD_PATHS`], each of which it uses, and calls none of
/// [`REACHING_CALLS`]. A dependency's own reads are not seen here.
#[cfg(feature = "std")]
#[test]
fn the_engine_reaches_nothing_outside_its_input() {
    let mut problems = Vec::new();
    let mut used = alloc::collections::BTreeSet::new();
    let mut scanned = 0;
    for (name, text) in product_sources() {
        let text = engine_text(&text);
        scanned += text.len();
        used.extend(paths_after(&text, "std::"));
        for found in reaches_outside(&text) {
            problems.push(alloc::format!("{name}: {found}"));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    let unused: Vec<_> = STD_PATHS
        .iter()
        .filter(|path| !used.contains(**path))
        .collect();
    assert!(unused.is_empty(), "listed and not used: {unused:?}");
    assert!(scanned > 1_000_000, "only {scanned} bytes scanned");
}

#[cfg(feature = "std")]
#[test]
fn a_reach_outside_the_engine_is_found_in_each_form() {
    let found = |source: &str| {
        reaches_outside(&engine_text(source))
            .into_iter()
            .collect::<Vec<_>>()
    };
    for (source, expected) in [
        ("fn f() { std::fs::read(p); }", "std::fs::read"),
        (
            "use std::{io::Read, net::TcpStream};",
            "std::net::TcpStream",
        ),
        ("use std::env;", "std::env"),
        ("use std::process::Command;", "std::process::Command"),
        ("use std::time::Instant;", "std::time::Instant"),
        ("use std::io::*;", "std::io::*"),
        ("use std as s;", "std as"),
        ("extern crate std as s;", "std as"),
        ("use std::{self as s};", "self as"),
        ("fn f() { SystemTime::now(); }", "::now"),
        ("fn f() { t.unwrap_or_else(SystemTime::now); }", "::now"),
        ("fn f() { UNIX_EPOCH.elapsed(); }", ".elapsed"),
        ("fn f(p: &Path) { p.read_dir(); }", ".read_dir"),
        ("fn f(p: &Path) { p\n    .exists(); }", ".exists"),
        ("fn f() { env!(\"X\"); }", "env!"),
        ("fn f() { option_env!(\"X\"); }", "option_env!"),
        ("fn f() { std::println!(); }", "println!"),
        ("fn f() { eprintln!(); }", "eprintln!"),
        ("fn f() { dbg!(x); }", "dbg!"),
    ] {
        assert!(
            found(source).iter().any(|f| f == expected),
            "{source}: {:?}",
            found(source)
        );
    }
    for source in [
        "use std::{io::{Cursor, Read}, time::UNIX_EPOCH};",
        "// std::fs::read(p)\nfn f() -> &str { \"std::fs::read println!\" }",
        "#[cfg(test)]\nmod tests { use std::fs; }",
        "#[cfg(all(test, feature = \"verify-core\"))]\nmod tests { use std::fs; }",
        "#[test]\nfn f() { println!(); }",
        "fn f() { my_println!(); }",
        "fn f(p: &Path) { p.metadata_of(); p.file_name(); let now = options.now; }",
    ] {
        assert_eq!(
            found(source),
            Vec::<alloc::string::String>::new(),
            "{source}"
        );
    }
}

/// How often `source`'s product code has const-oid read an OID's octets, by a
/// name that shows it: a decoder of `ObjectIdentifier`, called or passed on,
/// `decode::<ObjectIdentifier>()`, or the type cast to a trait. Not seen: a
/// call whose type is inferred (`let oid: ObjectIdentifier = f(b)?`), and a
/// structure of x509-cert that holds an OID.
#[cfg(feature = "std")]
fn const_oid_reads(source: &str) -> usize {
    let text: alloc::string::String = engine_text(source).split_whitespace().collect();
    [
        "ObjectIdentifier::from_der",
        "ObjectIdentifier::decode",
        "ObjectIdentifier::from_bytes",
        "ObjectIdentifier::try_from",
        "ObjectIdentifier>()",
        "ObjectIdentifieras",
    ]
    .iter()
    .map(|form| text.matches(form).count())
    .sum()
}

/// ARCH-004: const-oid misreads some OIDs and refuses others, so product code
/// has it read one directly only here.
#[cfg(feature = "std")]
#[test]
fn const_oid_decodes_an_oid_only_where_listed() {
    let found: Vec<_> = product_sources()
        .into_iter()
        .map(|(name, text)| (name, const_oid_reads(&text)))
        .filter(|(_, reads)| *reads > 0)
        .collect();
    let found: Vec<_> = found.iter().map(|(name, n)| (name.as_str(), *n)).collect();
    assert_eq!(
        found,
        [
            // Octets that rssig encoded itself, from a Publisher's dotted text.
            ("parse/appx/publisher.rs", 1),
            // An attribute's, whose octets `validate_oid` checked and which is
            // held beside them (CMS-011).
            ("parse/signer.rs", 1),
            // The three octets of an id under 2.5.29, which rssig puts together.
            ("trust/extensions.rs", 1),
            // The usage a path is asked for: one of rssig's own constants.
            ("trust/signer.rs", 2),
            // An OID for comparing it, and whether const-oid holds one of an extension (`Oid::held`).
            ("x509_model.rs", 1),
        ]
    );
}

#[cfg(feature = "std")]
#[test]
fn each_named_read_of_an_oid_by_const_oid_is_counted() {
    for source in [
        "fn f() { ObjectIdentifier::from_bytes(b); }",
        "fn f() { ::der::asn1::ObjectIdentifier::from_der(b); }",
        "fn f() { b.and_then(ObjectIdentifier::from_der_partial); }",
        "fn f() { ObjectIdentifier::decode_value(r, h); }",
        "fn f() { ObjectIdentifier::try_from(b); }",
        "fn f() { r.decode::<der::asn1::ObjectIdentifier>(); }",
        "fn f() { <ObjectIdentifier as Decode>::from_der(b); }",
    ] {
        assert_eq!(const_oid_reads(source), 1, "{source}");
    }
    for source in [
        "fn f() { ObjectIdentifier::new(text); }",
        "#[cfg(test)]\nmod tests { fn f() { ObjectIdentifier::from_bytes(b); } }",
        "// ObjectIdentifier::from_bytes(b)\n",
    ] {
        assert_eq!(const_oid_reads(source), 0, "{source}");
    }
}

/// Each form in which the product code of `source` uses the word `details`,
/// with how often: the word with what stands directly before and after it,
/// blanks and line breaks left out, and the call that follows, so that
/// `.details.insert(` is one form and `.details.get(` another wherever
/// rustfmt breaks the line, and so are `.details().clone(` and `.details().get(`. The insides of strings count, comments do not.
#[cfg(feature = "std")]
fn uses_of_details(source: &str) -> alloc::collections::BTreeMap<alloc::string::String, usize> {
    const WORD: &str = "details";
    let text: Vec<char> = production_texts(source).1.chars().collect();
    let word: Vec<char> = WORD.chars().collect();
    let ink = |mut at: usize| {
        while text.get(at).is_some_and(|c| c.is_whitespace()) {
            at += 1;
        }
        at
    };
    let mut found = alloc::collections::BTreeMap::new();
    for at in 0..text.len() {
        let end = at + word.len();
        if !text[at..].starts_with(&word)
            || at > 0 && ident_char(text[at - 1])
            || text.get(end).copied().is_some_and(ident_char)
        {
            continue;
        }
        let before = text[..at].iter().rfind(|c| !c.is_whitespace());
        let mut form = alloc::string::String::new();
        form.extend(before.filter(|c| !ident_char(**c)));
        form.push_str(WORD);
        let mut next = ink(end);
        // The accessor's call is part of the word: what follows it is the use.
        let close = ink(next + 1);
        if text.get(next) == Some(&'(') && text.get(close) == Some(&')') {
            form.push_str("()");
            next = ink(close + 1);
        }
        form.extend(text.get(next));
        if text.get(next) == Some(&'.') {
            next = ink(next + 1);
            while let Some(c) = text.get(next).filter(|c| ident_char(**c)) {
                form.push(*c);
                next += 1;
            }
            form.extend(text.get(ink(next)));
        }
        *found.entry(form).or_default() += 1;
    }
    found
}

/// What `uses_of_details` finds: every spelling of a read, however it is laid
/// out, as a form of its own, so that a listed write cannot hide it.
#[cfg(feature = "std")]
#[test]
fn every_use_of_details_is_found_in_its_form() {
    let forms = |source: &str| -> Vec<(alloc::string::String, usize)> {
        uses_of_details(source).into_iter().collect()
    };
    let one = |form: &str| vec![(alloc::string::String::from(form), 1)];
    for (read, form) in [
        ("e.details.get(\"reason\")", ".details.get("),
        ("e\n    .details\n    .get(\"reason\")", ".details.get("),
        (
            "e.details\n    // why\n    .get_mut(\"crl\")",
            ".details.get_mut(",
        ),
        ("e.details[\"crl\"]", ".details["),
        ("e.details.contains_key(KEY)", ".details.contains_key("),
        ("let n = e.details.remove(KEY);", ".details.remove("),
        ("let map = &e.details;", ".details;"),
        ("let map = e.details.clone();", ".details.clone("),
        ("read(&e.details)", ".details)"),
        ("e.details().get(\"reason\")", ".details().get("),
        ("e\n    .details()\n    .clone()", ".details().clone("),
        ("e.details()[\"crl\"]", ".details()["),
        ("read(e.details())", ".details())"),
        ("let VerificationError { details, .. } = e;", "{details,"),
        (
            "let VerificationError { code, details: d, .. } = e;",
            ",details:",
        ),
        ("value[\"details\"]", "\"details\""),
        ("value.pointer(\"/details/crl\")", "/details/"),
    ] {
        assert_eq!(forms(read), one(form), "{read}");
    }
    // A split read beside a listed split write, the line `.details` of both
    // alike; and a listed write turned into a read.
    let write = "e\n    .details\n    .insert(key, value);\n";
    let read = "e\n    .details\n    .get(key);\n";
    assert_eq!(forms(write), one(".details.insert("));
    assert_eq!(forms(&[write, read].concat()).len(), 2);
    assert_ne!(forms(&write.replace("insert", "get")), forms(write));
    // One more of a listed form is counted.
    assert_eq!(forms(&write.repeat(2)), [(".details.insert(".into(), 2)]);
    // Not a use: a longer name, a comment, a test.
    for other in [
        "e.detail(key, value); my_details.get(key); details_of(e);",
        "// e.details.get(key)\n/* e.details[key] */",
        "#[cfg(test)]\nmod tests {\n    fn f() { e.details.get(key); }\n}\n",
        "#[cfg(test)]\nfn f() { e.details[\"details\"]; }\n",
    ] {
        assert!(forms(other).is_empty(), "{other}");
    }
}

/// LIMIT-T055: no product code of the engine reads a value out of an error's
/// `details`, or a retrieval failure's: they are for a caller, and what the
/// engine needs of an error is in `VerificationError::carried`. Rust reaches
/// a field only by its name, so every use of the word is counted, in the
/// form it has: one that is not listed here, or one more of a listed form, is
/// a new use to look at, and a listed one that is gone goes from the list.
///
/// It does not find a read that never writes the word (the whole error
/// serialized and walked by position, or its `Debug` text), a name a macro
/// puts together, or what a listed use does with what it gets: a callee with
/// the map or a copy of it, or an `insert` or `remove` whose result is used.
/// It reads no code of the application, which CRL-T146 is about.
#[cfg(feature = "std")]
#[test]
fn product_code_reads_nothing_out_of_details() {
    let listed: &[(&str, &[(&str, usize)])] = &[
        // `record`, which writes a value into the map it is given.
        ("detail.rs", &[("(details:", 1), ("}details.insert(", 1)]),
        (
            "domain.rs",
            &[
                // The two fields, and an error's without a detail.
                (",details:", 2),
                ("details:", 1),
                // `VerificationError::details`, for a caller, and the map it lends.
                ("details(", 1),
                (".details}", 1),
                // Moved whole into the error of an aborted run.
                (".details.extend(", 1),
                (".details)", 1),
                // Handed to `record`, by `detail` and by `ask_about`.
                (".details,", 2),
            ],
        ),
        (
            "retrieval.rs",
            &[
                // A source error's field, and its value without a detail.
                ("details:", 1),
                (",details:", 2),
                // Handed to `record`, by a source error's `detail`.
                (".details,", 1),
                // Each detail of the source's but `url`, which is the engine's
                // to set.
                (".details.into_iter(", 1),
                // The count of the entries that are not listed.
                (".details.insert(", 1),
                // Copied whole into a failure entry.
                (".details().clone(", 1),
            ],
        ),
        // A method of a CRL's defect, and its call.
        ("trust/crl_reading.rs", &[("details(", 1)]),
        ("trust/revocation.rs", &[(".details())", 1)]),
        // A local of that name.
        (
            "trust/rssig_path/error.rs",
            &[(",details)", 1), ("=detailse", 1)],
        ),
    ];
    let mut scanned = 0;
    let mut problems = Vec::new();
    let mut keys = [0; crate::asked::Gap::ALL.len()];
    for (name, text) in product_sources() {
        scanned += text.len();
        let code = production_texts(&text).1;
        for (gap, count) in crate::asked::Gap::ALL.into_iter().zip(&mut keys) {
            let accessor = alloc::format!("fn {}(", gap.key());
            *count += code.matches(gap.key()).count() - code.matches(&accessor).count();
        }
        let expected = listed.iter().find(|(file, _)| *file == name);
        let expected: alloc::collections::BTreeMap<_, _> = expected
            .iter()
            .flat_map(|(_, forms)| forms.iter())
            .map(|(form, count)| (alloc::string::String::from(*form), *count))
            .collect();
        let found = uses_of_details(&text);
        if found != expected {
            problems.push(alloc::format!("{name}: {found:?}, listed {expected:?}"));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert!(scanned > 1_000_000, "only {scanned} bytes scanned");
    // `Gap::key` holds the only spelling of each list's name, but for the
    // accessor `VerificationError` defines for a caller.
    assert_eq!(keys, [1; crate::asked::Gap::ALL.len()]);
}

/// The elements of the use tree whose `{` is `chars[open]`, each as its
/// characters, and where the tree ends.
#[cfg(feature = "std")]
fn use_group(chars: &[char], open: usize) -> (Vec<Vec<char>>, usize) {
    let (mut depth, mut elements, mut current) = (0, Vec::new(), Vec::new());
    for (k, &c) in chars.iter().enumerate().skip(open) {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            elements.push(current);
            return (elements, k + 1);
        }
        if c == ',' && depth == 1 {
            elements.push(core::mem::take(&mut current));
        } else if !(c == '{' && depth == 1) {
            current.push(c);
        }
    }
    panic!("a use tree without its closing brace");
}

/// Every path the use tree or path at `chars[*at..]` names, appended to
/// `found` after `segments`: one for a path, one for each element of a
/// tree, nested or not (`domain::{ErrorCode, Stage}` is `domain::ErrorCode`
/// and `domain::Stage`), `*` for a glob. `*at` is left after the path.
#[cfg(feature = "std")]
fn read_paths(
    chars: &[char],
    at: &mut usize,
    mut segments: Vec<alloc::string::String>,
    found: &mut alloc::collections::BTreeSet<alloc::string::String>,
) {
    loop {
        while chars.get(*at).is_some_and(|c| c.is_whitespace()) {
            *at += 1;
        }
        match chars.get(*at) {
            Some('{') => {
                let (elements, end) = use_group(chars, *at);
                for element in elements {
                    read_paths(&element, &mut 0, segments.clone(), found);
                }
                *at = end;
                return;
            }
            Some('*') => {
                segments.push("*".into());
                *at += 1;
            }
            _ => {
                let start = *at;
                while chars.get(*at).is_some_and(|&c| ident_char(c)) {
                    *at += 1;
                }
                if *at > start {
                    segments.push(chars[start..*at].iter().collect());
                }
            }
        }
        if chars[*at..].starts_with(&[':', ':', '<']) || !chars[*at..].starts_with(&[':', ':']) {
            break;
        }
        *at += 2;
    }
    if segments.last().is_some_and(|last| last == "self") {
        segments.pop();
    }
    if !segments.is_empty() {
        found.insert(segments.join("::"));
    }
}

/// The paths `text` writes that start with `prefix` (such as `crate::`),
/// without it, as [`read_paths`] reads them.
#[cfg(feature = "std")]
fn paths_after(text: &str, prefix: &str) -> alloc::collections::BTreeSet<alloc::string::String> {
    let chars: Vec<char> = text.chars().collect();
    let needle: Vec<char> = prefix.chars().collect();
    let mut found = alloc::collections::BTreeSet::new();
    let mut i = 0;
    while i < chars.len() {
        let own = chars[i..].starts_with(&needle)
            && !i.checked_sub(1).is_some_and(|b| ident_char(chars[b]));
        if own {
            i += needle.len();
            read_paths(&chars, &mut i, Vec::new(), &mut found);
        } else {
            i += 1;
        }
    }
    found
}

/// `text` with each `use` statement blanked, and the statements.
#[cfg(feature = "std")]
fn without_uses(text: &str) -> (alloc::string::String, Vec<alloc::string::String>) {
    let mut chars: Vec<char> = text.chars().collect();
    let mut uses = Vec::new();
    let mut i = 0;
    while i + 4 < chars.len() {
        let keyword = chars[i..].starts_with(&['u', 's', 'e'])
            && chars[i + 3].is_whitespace()
            && !i
                .checked_sub(1)
                .is_some_and(|b| ident_char(chars[b]) || chars[b] == ':');
        if !keyword {
            i += 1;
            continue;
        }
        let end = (i..chars.len())
            .find(|&k| chars[k] == ';')
            .expect("a use statement");
        uses.push(chars[i + 3..end].iter().collect());
        chars[i..=end].fill(' ');
        i = end;
    }
    (chars.into_iter().collect(), uses)
}

/// The first name of every path `text` names, as a crate or a module
/// would be: in a use statement, after a leading `::`, or before `::`
/// where no path precedes it; not a `Type::` (uppercase), a primitive's
/// `u64::from`, `Self`, `crate`, `super`, `self`, a keyword, or a module
/// a `use` of `core`, `alloc`, `std`, `super`, `self` or `crate` brings
/// in (`use core::fmt;`, then `fmt::Formatter`).
#[cfg(feature = "std")]
fn path_roots(text: &str) -> alloc::collections::BTreeSet<alloc::string::String> {
    const KEYWORDS: [&str; 24] = [
        "as", "break", "const", "continue", "dyn", "else", "fn", "for", "if", "impl", "in", "let",
        "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "static", "unsafe", "where",
        "while",
    ];
    let (code, uses) = without_uses(text);
    let mut roots = alloc::collections::BTreeSet::new();
    let mut bound = alloc::collections::BTreeSet::new();
    let mut used = alloc::collections::BTreeSet::new();
    // Roots written with a leading `::` are crates whatever else binds
    // their name.
    let mut rooted = alloc::collections::BTreeSet::new();
    for statement in &uses {
        // `use core::fmt as f;` binds `f`, and `use a::b;` binds `b`.
        let words: Vec<&str> = statement
            .split(|c: char| !ident_char(c))
            .filter(|w| !w.is_empty())
            .collect();
        bound.extend(
            words
                .windows(2)
                .filter(|pair| pair[0] == "as")
                .map(|pair| pair[1].to_owned()),
        );
        // The names it aliases: `b` in `b as c`, and the name before
        // `self` in `a::{self as c}`.
        let mut aliased: Vec<&str> = Vec::new();
        for (k, word) in words.iter().enumerate() {
            if *word == "as" && k >= 1 {
                aliased.push(words[k - 1]);
                if words[k - 1] == "self" && k >= 2 {
                    aliased.push(words[k - 2]);
                }
            }
        }
        let chars: Vec<char> = statement.trim().trim_start_matches("::").chars().collect();
        let mut paths = alloc::collections::BTreeSet::new();
        read_paths(&chars, &mut 0, Vec::new(), &mut paths);
        for path in paths {
            let mut segments = path.split("::");
            let root = segments.next().unwrap();
            roots.insert(root.to_owned());
            used.insert(root.to_owned());
            // `use a::b;` binds `b`, unless the statement aliases that
            // name (`use a::b as c;`, `use a::{self as c};`).
            bound.extend(
                segments
                    .last()
                    .filter(|last| !aliased.contains(last))
                    .map(|last| (*last).to_owned()),
            );
        }
    }
    let chars: Vec<char> = code.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if !(chars[i].is_alphabetic() || chars[i] == '_')
            || i.checked_sub(1)
                .is_some_and(|b| ident_char(chars[b]) || chars[b] == '\'')
        {
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && ident_char(chars[i]) {
            i += 1;
        }
        let after = i + chars[i..].iter().take_while(|c| c.is_whitespace()).count();
        if !chars[after..].starts_with(&[':', ':']) || chars.get(after + 2) == Some(&'<') {
            continue;
        }
        // What stands right before the name: a path segment (`a::`,
        // `<T>::`) makes it a middle one; a `::` after anything else (a
        // space, `->`, `(`) starts a crate-root path.
        let before = &chars[..start];
        if before.ends_with(&[':', ':']) {
            let beyond = &before[..before.len() - 2];
            let arrow = beyond.ends_with(&['-', '>']) || beyond.ends_with(&['=', '>']);
            if beyond
                .last()
                .is_some_and(|&c| ident_char(c) || (c == '>' && !arrow))
            {
                continue;
            }
            rooted.insert(chars[start..i].iter().collect::<alloc::string::String>());
        }
        roots.insert(chars[start..i].iter().collect());
    }
    const PRIMITIVES: [&str; 17] = [
        "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
        "f32", "f64", "bool", "char", "str",
    ];
    roots.retain(|r| {
        !["crate", "super", "self", "Self"].contains(&r.as_str())
            && !r.starts_with(char::is_uppercase)
            && !PRIMITIVES.contains(&r.as_str())
            && !KEYWORDS.contains(&r.as_str())
            && !["clippy", "rustdoc", "rustfmt", "rust_analyzer"].contains(&r.as_str())
            && (!bound.contains(r) || used.contains(r) || rooted.contains(r))
    });
    roots
}

/// Whether `text` imports the crate root, `super` or `trust` itself as a
/// module (`use crate as c;`, `use super::{self as t};`,
/// `use crate::trust;`): what it then names through the alias is not
/// seen as a path from `crate` or `trust`.
#[cfg(feature = "std")]
fn imports_a_root_module(text: &str) -> bool {
    let (_, uses) = without_uses(text);
    uses.iter().any(|statement| {
        let chars: Vec<char> = statement.trim().trim_start_matches("::").chars().collect();
        let mut paths = alloc::collections::BTreeSet::new();
        read_paths(&chars, &mut 0, Vec::new(), &mut paths);
        paths.iter().any(|path| {
            path == "crate::trust"
                || path
                    .split("::")
                    .all(|s| ["crate", "super", "self"].contains(&s))
        })
    })
}

/// How many `super` a path in `text` climbs, at most: `super::super::x`
/// is 2, as is `super::{super::x}`.
#[cfg(feature = "std")]
fn climb(text: &str) -> usize {
    fn from(chars: &[char], mut at: usize) -> usize {
        let mut count = 0;
        loop {
            while chars.get(at).is_some_and(|c| c.is_whitespace()) {
                at += 1;
            }
            if !chars[at..].starts_with(&['s', 'u', 'p', 'e', 'r'])
                || chars.get(at + 5).is_some_and(|&c| ident_char(c))
            {
                return count;
            }
            count += 1;
            at += 5;
            while chars.get(at).is_some_and(|c| c.is_whitespace()) {
                at += 1;
            }
            if !chars[at..].starts_with(&[':', ':']) {
                return count;
            }
            at += 2;
            while chars.get(at).is_some_and(|c| c.is_whitespace()) {
                at += 1;
            }
            if chars.get(at) == Some(&'{') {
                let (elements, _) = use_group(chars, at);
                return count + elements.iter().map(|e| from(e, 0)).max().unwrap_or(0);
            }
        }
    }
    let chars: Vec<char> = text.chars().collect();
    (0..chars.len())
        .filter(|&i| !i.checked_sub(1).is_some_and(|b| ident_char(chars[b])))
        .map(|i| from(&chars, i))
        .max()
        .unwrap_or(0)
}

/// Whether `text` brings the module `module` in under another name
/// (`use super::rssig_path as p;`).
#[cfg(feature = "std")]
fn aliases(text: &str, module: &str) -> bool {
    text.match_indices(module).any(|(at, _)| {
        let rest = text[at + module.len()..].trim_start();
        // `m as p`, or `m::{self as p}`.
        let tree = rest
            .strip_prefix("::")
            .and_then(|tree| tree.strip_prefix('{'))
            .and_then(|tree| tree.split('}').next())
            .is_some_and(|tree| tree.split(',').any(|e| e.trim().starts_with("self ")));
        !text[..at].ends_with(ident_char) && (rest.starts_with("as ") || tree)
    })
}

/// One unit of rssig's builder or reader: what its code names outside
/// `trust/` and, as external crates, anywhere.
#[cfg(feature = "std")]
struct Unit {
    /// The unit's files under `src/trust` (a directory ends in `/`),
    /// without its `tests.rs`, which a test-only declaration compiles.
    files: &'static str,
    /// Whether the unit declares a `tests` module, for tests only.
    tests: bool,
    /// Every path the code names that starts with `crate::`, outside
    /// `trust`, without the `crate::`.
    crate_paths: &'static [&'static str],
    /// Every first name the code takes from `trust` itself by `super`:
    /// a sibling module, or an item or an import of `trust.rs`.
    trust_names: &'static [&'static str],
    /// Every external crate it names (`core` and `alloc` included).
    externals: &'static [&'static str],
}

/// The units (LIB-T032).
/// `rssig_path/` and `rssig_crl.rs` are the builder and the reader
/// themselves; `path.rs` is the seam they sit behind.
#[cfg(feature = "std")]
const UNITS: [Unit; 3] = [
    Unit {
        files: "rssig_path/",
        tests: true,
        crate_paths: &[
            // `error.rs` writes the path reports of the JSON contract
            // (LIB-T021).
            "domain::ErrorCode",
            "domain::Stage",
            "domain::VerificationError",
            "domain::hex",
            // A path error gives a long value of a certificate by its length and
            // SHA-256 (LIMIT-013).
            "quoted",
            // A path error names an OID from its octets.
            "oid::exact_oid",
            // A type that is no DER OID cannot be told from an email name's
            // (PATH-022).
            "oid::is_oid_content",
            // A date of a rejected certificate, and how a date compares with
            // a time (PATH-020).
            "early_time::is_after",
            "early_time::not_after",
            "early_time::not_before",
        ],
        // An issuer is found by OpenSSL's name comparison, `names`
        // (PATH-037), and the names compared so far are the verification's
        // (LIMIT-T048).
        trust_names: &["TrustCache", "names", "path"],
        externals: &["alloc", "anyhow", "core", "rustls_pki_types", "serde_json"],
    },
    Unit {
        files: "rssig_crl.rs",
        tests: true,
        // The reader re-encodes the CRL and its stand-in copy, and compares the
        // first with the octets its decoding read (CRL-071).
        crate_paths: &[
            "early_time::put_crl_stand_ins",
            "universal_string::crl_der",
            "universal_string::with_version",
            "x509_model::CertificateList",
        ],
        trust_names: &["crl_reading", "rssig_path"],
        externals: &["alloc", "der"],
    },
    Unit {
        files: "path.rs",
        tests: false,
        crate_paths: &["domain::VerificationError"],
        trust_names: &[
            "DecodedCertificate",
            "CertificateDefect",
            "TrustCache",
            "policy",
        ],
        externals: &["alloc", "anyhow", "core", "rustls_pki_types"],
    },
];

/// What is wrong with `files` (name and text) of a unit, one line each:
/// a `crate::` path, a name taken from `trust` by `super` or an external
/// crate they name that the unit does not list, one it lists that they no
/// longer name, and a form the scans cannot read (a glob import, an
/// extern-crate item, an `include!`, an inline module, a `#[path]`
/// outside tests, a `super::` that climbs past `trust`).
#[cfg(feature = "std")]
fn unit_findings(
    files: &[(alloc::string::String, alloc::string::String)],
    listed: (&[&str], &[&str], &[&str]),
    local_modules: &[&str],
) -> Vec<alloc::string::String> {
    use alloc::collections::BTreeSet;
    let (crate_paths, trust_names, externals) = listed;
    let mut findings = Vec::new();
    let (mut named_paths, mut named_trust, mut named_roots) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for (name, source) in files {
        let text = production_text(source);
        // How deep the file's module is under `trust`: `super` climbs
        // that many modules at most, and the last is `trust` itself.
        let module = name.trim_end_matches(".rs");
        let module = module.strip_suffix("/mod").unwrap_or(module);
        let limit = module.split('/').count();
        if climb(&text) > limit {
            findings.push(alloc::format!("{name}: a `super::` that leaves trust"));
        }
        // What the file takes from `trust` by `super::`, whatever the
        // spelling (`super::super::x`, `super::{super::x}`).
        named_trust.extend(
            paths_after(&text, "super::")
                .into_iter()
                .filter_map(|path| {
                    let segments: Vec<&str> = path.split("::").collect();
                    let up = segments.iter().take_while(|s| **s == "super").count();
                    segments
                        .get(limit - 1)
                        .filter(|_| up == limit - 1)
                        .map(|s| (*s).to_owned())
                }),
        );
        for (form, found) in [
            ("a glob import of a crate or module", text.contains("::*")),
            (
                "an extern-crate item",
                text.contains(concat!("extern ", "crate")),
            ),
            ("an include! macro", text.contains("include!")),
            (
                "an import of the crate root, `super` or `trust` as a module",
                imports_a_root_module(&text),
            ),
            ("an inline module", untested_inline_modules(source)),
            (
                "a #[path] attribute outside tests",
                path_attribute_outside_tests(source),
            ),
        ] {
            if found {
                findings.push(alloc::format!("{name}: {form}"));
            }
        }
        named_paths.extend(paths_after(&text, "crate::"));
        named_roots.extend(path_roots(&text));
    }
    // `crate::trust::x` is a name taken from `trust` too.
    named_trust.extend(named_paths.iter().filter_map(|path| {
        let rest = path.strip_prefix("trust::")?;
        Some(rest.split("::").next().unwrap().to_owned())
    }));
    named_paths.retain(|p| p.split("::").next() != Some("trust"));
    named_roots.retain(|r| !local_modules.contains(&r.as_str()));
    for (kind, named, listed) in [
        ("crate path", &named_paths, crate_paths),
        ("name from trust by super", &named_trust, trust_names),
        ("external crate", &named_roots, externals),
    ] {
        for new in named.iter().filter(|n| !listed.contains(&n.as_str())) {
            findings.push(alloc::format!("{kind} named, not listed: {new}"));
        }
        for stale in listed.iter().filter(|l| !named.contains(**l)) {
            findings.push(alloc::format!("{kind} listed, not named: {stale}"));
        }
    }
    findings
}

/// The `.rs` files of `unit`, as (path under `src/trust`, text).
#[cfg(feature = "std")]
fn unit_files(unit: &Unit) -> Vec<(alloc::string::String, alloc::string::String)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/trust");
    let mut found = Vec::new();
    let mut pending = vec![root.join(unit.files)];
    while let Some(path) = pending.pop() {
        if path.is_dir() {
            for entry in std::fs::read_dir(&path).unwrap() {
                let path = entry.unwrap().path();
                // The unit's own `tests.rs` or `tests/` is left out;
                // `declares_tests_for_tests_only` holds it to a
                // test-only declaration.
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if !(path.parent() == Some(&root.join(unit.files))
                    && (name == "tests" || name == "tests.rs"))
                {
                    pending.push(path);
                }
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            let name = path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let source = std::fs::read_to_string(&path)
                .unwrap()
                .replace("\r\n", "\n");
            found.push((name, source));
        }
    }
    found.sort();
    found
}

/// The names of `manifest`'s dependencies, with `-` as `_`, in the
/// `dependencies` tables, whatever form the key takes (`a = ...`,
/// `a.workspace = true`).
#[cfg(feature = "std")]
fn dependency_names(manifest: &str) -> Vec<alloc::string::String> {
    let mut names = Vec::new();
    let mut in_dependencies = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_dependencies = line.contains("dependencies");
            // `[dependencies.name]`
            if let Some((_, name)) = line.trim_matches(['[', ']']).split_once("dependencies.") {
                names.push(name.replace('-', "_"));
                in_dependencies = false;
            }
        } else if in_dependencies && !line.starts_with('#') && line.contains('=') {
            let key: alloc::string::String = line
                .chars()
                .take_while(|c| !c.is_whitespace() && !matches!(c, '=' | '.'))
                .collect();
            names.push(key.replace('-', "_"));
        }
    }
    names
}

/// LIB-T032: the path builder (`rssig_path/`) and the CRL reader
/// (`rssig_crl.rs`), with the seam they sit behind (`path.rs`), name
/// outside `trust/` only the `crate::` paths, the names taken from
/// `trust` by `super` and the external crates of [`UNITS`]. A new one
/// fails here, so the dependency on the rest of the engine cannot grow
/// unseen (LIB-T033 narrows it, LIB-T034 asks whether it becomes a
/// package).
#[test]
#[cfg(feature = "std")]
fn the_path_builder_and_crl_reader_name_only_what_is_listed() {
    let dependencies = dependency_names(include_str!("../../../Cargo.toml"));
    assert!(
        dependencies.iter().any(|d| d == "anyhow"),
        "{dependencies:?}"
    );
    for unit in &UNITS {
        let files = unit_files(unit);
        assert!(!files.is_empty(), "{}", unit.files);
        let main_name = if unit.files.ends_with('/') {
            alloc::format!("{}mod.rs", unit.files)
        } else {
            unit.files.into()
        };
        let main = &files.iter().find(|(name, _)| *name == main_name).unwrap().1;
        // The module's tests are compiled for tests only, so the scan
        // may leave their file out.
        if unit.tests {
            assert!(declares_tests_for_tests_only(main), "{}", unit.files);
        }
        // A unit of one file has no child module but its tests, whose
        // file the scan would not read.
        let local: Vec<&str> = file_modules(main);
        if !unit.files.ends_with('/') {
            let allowed: &[&str] = if unit.tests { &["tests"] } else { &[] };
            assert!(local.iter().all(|m| allowed.contains(m)), "{}", unit.files);
        }
        // A child module of the unit is not a crate: its name is not
        // one a dependency has.
        for module in &local {
            assert!(
                !dependencies.iter().any(|d| d == module)
                    && !["core", "alloc", "std"].contains(module),
                "{module} is a dependency's name"
            );
        }
        let findings = unit_findings(
            &files,
            (unit.crate_paths, unit.trust_names, unit.externals),
            &local,
        );
        assert_eq!(
            findings,
            Vec::<alloc::string::String>::new(),
            "{}",
            unit.files
        );
    }
}

/// What each test-only module (`TEST_ONLY`) names of rssig's builder and
/// reader outside tests: its reach into their internals (LIB-T032).
/// Each is declared under a cfg only tests and the test-only features
/// meet (`no_production_module_names_webpki`), so none of it is in a
/// product build.
#[cfg(feature = "std")]
const DIFFERENTIAL_REACH: [(&str, &[&str]); 5] = [
    (
        "crl_differential.rs",
        &[
            "rssig_crl::completed",
            "rssig_crl::has_long_value",
            "rssig_crl::named_in_full",
            "rssig_crl::read",
            "rssig_crl::reading",
            "rssig_crl::verdict",
            "rssig_crl::webpki_reading",
            "rssig_crl::without_role",
        ],
    ),
    (
        "crosscheck.rs",
        &[
            "rssig_crl::completed",
            "rssig_crl::has_long_value",
            "rssig_crl::named_in_full",
            "rssig_crl::webpki_reading",
            "rssig_crl::without_role",
            // PATH-T036: webpki's error for the names of a path rssig accepts.
            "rssig_path::PathError",
            "rssig_path::has_predicted_difference",
            // PATH-T052: the roots without the fields webpki refuses.
            "rssig_path::webpki_roots",
            // PATH-T074: how webpki fails the names of a path rssig
            // accepts, which its revocation check then reports.
            "rssig_path::webpki_refuses_names",
        ],
    ),
    (
        "differential.rs",
        &[
            "rssig_path::ConstraintRule",
            "rssig_path::PathError",
            "rssig_path::Prediction",
            "rssig_path::Rssig",
            // PATH-T033: which name-constraint rules of rssig's search,
            // ones webpki lacks, a search's certificates and roots meet.
            "rssig_path::constraint_rules",
            // PATH-020: which of them have a date before 1970.
            "rssig_path::has_early_validity",
            // PATH-T036: which certificates carry a directoryName constraint, or
            // a URI one over a URI (PATH-T082), and which self-issued ones rssig's search may exempt.
            "rssig_path::directory_and_uri_constraints",
            // PATH-003: whether the signer is a CA.
            "rssig_path::is_ca_signer",
            // PATH-T032: which signer and candidates meet the
            // key-identifier rule of rssig's search, which webpki lacks.
            "rssig_path::key_identifier_rules",
            "rssig_path::long_purpose_text",
            "rssig_path::purpose_text",
            "rssig_path::readings",
            "rssig_path::root_reads_otherwise",
            "rssig_path::self_issued_rules",
            "rssig_path::spells_a_name_otherwise",
            "rssig_path::webpki_roots",
        ],
    ),
    ("webpki_crl.rs", &[]),
    (
        "webpki_path.rs",
        &[
            "rssig_path::LISTED_PURPOSES",
            "rssig_path::algorithm_oid",
            "rssig_path::purpose_text",
            "rssig_path::required_eku_message",
        ],
    ),
];

/// Every item the differentials reach, the file of `src/trust` that
/// declares it and whether a product build compiles it. An item only a
/// test-only module needs is declared behind a cfg that only tests and
/// the test-only features meet, so a product build cannot name it.
#[cfg(feature = "std")]
const REACHED: [(&str, &str, bool); 29] = [
    // The builder and the reader themselves.
    ("rssig_path::PathError", "rssig_path/mod.rs", true),
    ("rssig_path::Rssig", "rssig_path/mod.rs", true),
    ("rssig_crl::read", "rssig_crl.rs", true),
    ("rssig_crl::reading", "rssig_crl.rs", true),
    ("rssig_crl::verdict", "rssig_crl.rs", true),
    // Only the test-only modules read what these give.
    ("rssig_crl::completed", "rssig_crl.rs", false),
    ("rssig_crl::has_long_value", "rssig_crl.rs", false),
    ("rssig_crl::named_in_full", "rssig_crl.rs", false),
    ("rssig_crl::webpki_reading", "rssig_crl.rs", false),
    ("rssig_crl::without_role", "rssig_crl.rs", false),
    ("rssig_path::Prediction", "rssig_path/mod.rs", false),
    ("rssig_path::webpki_roots", "rssig_path/mod.rs", false),
    (
        "rssig_path::root_reads_otherwise",
        "rssig_path/mod.rs",
        false,
    ),
    ("rssig_path::algorithm_oid", "rssig_path/mod.rs", false),
    ("rssig_path::ConstraintRule", "rssig_path/mod.rs", false),
    ("rssig_path::constraint_rules", "rssig_path/mod.rs", false),
    ("rssig_path::is_ca_signer", "rssig_path/mod.rs", false),
    (
        "rssig_path::directory_and_uri_constraints",
        "rssig_path/mod.rs",
        false,
    ),
    ("rssig_path::self_issued_rules", "rssig_path/mod.rs", false),
    (
        "rssig_path::key_identifier_rules",
        "rssig_path/mod.rs",
        false,
    ),
    ("rssig_path::has_early_validity", "rssig_path/mod.rs", false),
    (
        "rssig_path::has_predicted_difference",
        "rssig_path/mod.rs",
        false,
    ),
    (
        "rssig_path::webpki_refuses_names",
        "rssig_path/mod.rs",
        false,
    ),
    ("rssig_path::LISTED_PURPOSES", "rssig_path/mod.rs", false),
    ("rssig_path::long_purpose_text", "rssig_path/mod.rs", false),
    ("rssig_path::purpose_text", "rssig_path/mod.rs", false),
    ("rssig_path::readings", "rssig_path/mod.rs", false),
    (
        "rssig_path::spells_a_name_otherwise",
        "rssig_path/mod.rs",
        false,
    ),
    (
        "rssig_path::required_eku_message",
        "rssig_path/mod.rs",
        false,
    ),
];

/// Whether `text` declares `name`: as a function, a struct or an enum, or in a
/// `use`.
#[cfg(feature = "std")]
fn declares(text: &str, name: &str) -> bool {
    let word = |at: usize, in_text: &str| {
        !in_text[..at].chars().next_back().is_some_and(ident_char)
            && !in_text[at + name.len()..]
                .chars()
                .next()
                .is_some_and(ident_char)
    };
    let named = |in_text: &str| in_text.match_indices(name).any(|(at, _)| word(at, in_text));
    let (code, uses) = without_uses(text);
    uses.iter().any(|statement| named(statement))
        || code.lines().any(|line| {
            let item = without_visibility(line.trim_start());
            ["fn ", "struct ", "enum "].iter().any(|kind| {
                item.strip_prefix(kind).is_some_and(|rest| {
                    rest.starts_with(name)
                        && !rest[name.len()..].chars().next().is_some_and(ident_char)
                })
            })
        })
}

/// LIB-T032: the test-only modules reach into the builder and the reader
/// only as [`DIFFERENTIAL_REACH`] lists, and each item they reach is
/// where [`REACHED`] says and compiled in a product build only if it
/// says so.
#[test]
#[cfg(feature = "std")]
fn the_test_only_modules_reach_only_the_listed_builder_internals() {
    use alloc::collections::BTreeSet;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/trust");
    let read = |file: &str| {
        std::fs::read_to_string(root.join(file))
            .unwrap()
            .replace("\r\n", "\n")
    };
    // Every test-only module is scanned.
    assert_eq!(DIFFERENTIAL_REACH.len(), TEST_ONLY.len());
    let mut reached = BTreeSet::new();
    for (file, listed) in DIFFERENTIAL_REACH {
        // The file is a test-only module.
        assert!(
            TEST_ONLY
                .iter()
                .any(|(module, _)| alloc::format!("{module}.rs") == file),
            "{file}"
        );
        let text = production_text(&read(file));
        let mut named = BTreeSet::new();
        for module in ["rssig_path", "rssig_crl"] {
            for path in paths_after(&text, &alloc::format!("{module}::")) {
                named.insert([module, path.split("::").next().unwrap()].join("::"));
            }
        }
        let listed: BTreeSet<alloc::string::String> =
            listed.iter().map(|item| (*item).into()).collect();
        assert_eq!(named, listed, "{file}");
        // A module brought in under another name hides what it names.
        assert!(
            !aliases(&text, "rssig_path") && !aliases(&text, "rssig_crl"),
            "{file}"
        );
        reached.extend(named);
    }
    let rows: BTreeSet<alloc::string::String> =
        REACHED.iter().map(|(item, _, _)| (*item).into()).collect();
    assert_eq!(reached, rows);
    for (item, home, product) in REACHED {
        let name = item.split_once("::").unwrap().1;
        let source = read(home);
        assert!(declares(&blanked(&source, true), name), "{item} in {home}");
        assert_eq!(declares(&production_text(&source), name), product, "{item}");
    }
    // The detector: a declaration is one, a call or a longer name is not.
    for (text, name, expected) in [
        ("pub(crate) fn readings(\n", "readings", true),
        ("pub(crate) struct Prediction;\n", "Prediction", true),
        (
            "pub(crate) use error::{algorithm_oid, purpose_text};\n",
            "purpose_text",
            true,
        ),
        (
            "fn readings_of() {}\nuse e::Prediction2;\nlet _ = readings(x);\n",
            "readings",
            false,
        ),
        (
            "fn readings_of() {}\nuse e::Prediction2;\n",
            "Prediction",
            false,
        ),
    ] {
        assert_eq!(declares(text, name), expected, "{text}");
    }
}

/// The scans find what they must (LIB-T032): a new `crate::` path or
/// external crate, planted in the real sources, is a finding; a comment,
/// a string and an item only tests compile are not.
#[test]
#[cfg(feature = "std")]
fn the_boundary_scans_read_what_they_must() {
    use alloc::collections::BTreeSet;
    fn texts(set: &BTreeSet<alloc::string::String>) -> Vec<&str> {
        set.iter().map(String::as_str).collect()
    }
    // What the scans leave out of the text, and what they keep.
    let source = concat!(
        "// chrono::Utc\n/* a::b /* c::d */ */\nfn a() { let _ = \"e::f\"; let _ = 'g'; }\n",
        "fn b<'a>(x: &'a str) -> &'a str { x }\nconst R: &str = r#\"h::i \" j::k\"#;\n",
    );
    assert_eq!(
        blanked(source, true).split_whitespace().collect::<Vec<_>>(),
        [
            "fn", "a()", "{", "let", "_", "=", ";", "let", "_", "=", ";", "}", "fn", "b<'a>(x:",
            "&'a", "str)", "->", "&'a", "str", "{", "x", "}", "const", "R:", "&str", "=", ";"
        ]
    );
    assert_eq!(blanked(source, true).len(), source.len());
    let with_strings = blanked("let a = \"x::y\"; // z\n", false);
    assert!(with_strings.contains("x::y") && !with_strings.contains('z'));
    // A raw byte string and a raw string with a prefix end where they do.
    for prefix in ["br", "cr", "r"] {
        let text = alloc::format!("const A: &[u8] = {prefix}#\"a\\\"#; use url::X;");
        assert_eq!(texts(&path_roots(&text)), ["url"], "{prefix}");
    }
    // The items and statements a test-only `cfg` gates are left out,
    // whatever follows the attribute and wherever it stands.
    let gated = "use a::A;\n#[cfg(test)]\nuse ::der::Encode;\n#[cfg(any(\n    test,\n    feature = \"crl-differential\"\n))]\n/// doc\n#[allow(dead_code)]\npub(super) fn f(a: [u8; 4]) {\n    chrono::Utc::now();\n}\n#[cfg(feature = \"std\")]\nuse b::B;\nfn g() {\n    #[cfg(feature = \"crl-differential\")]\n    if x {\n        c::d();\n    }\n    #[cfg(test)]\n    let _ = e::f();\n    h::i();\n}\n#[cfg(not(test))]\nuse j::J;\n#[cfg(all(test, feature = \"std\"))]\nuse k::{K, L};\nuse m::M;\n";
    let kept = production_text(gated);
    for name in ["a::A", "b::B", "h::i", "j::J", "m::M"] {
        assert!(kept.contains(name), "{name}: {kept}");
    }
    for name in ["der", "chrono", "c::d", "e::f", "k::"] {
        assert!(!kept.contains(name), "{name}: {kept}");
    }
    let kept = production_text(
        "fn f() {\n    #[cfg(test)] // note\n    let x = if a { 1 } else { url::x() };\n    #[cfg(test)] let _ = p::q();\n    keep::it();\n}\n#[cfg(test)] // note\nuse gone::G;\nuse stay::S;\n",
    );
    for name in ["keep::it", "stay::S"] {
        assert!(kept.contains(name), "{name}: {kept}");
    }
    for name in ["url::", "p::q", "gone::G"] {
        assert!(!kept.contains(name), "{name}: {kept}");
    }
    // A gated last parameter or field leaves what follows the list.
    for text in [
        "fn f(a: u8, #[cfg(test)] b: u8) {}\nuse keep::K;",
        "struct S(u8, #[cfg(test)] u8);\nuse keep::K;",
        "const A: [u8; 2] = [1, #[cfg(test)] 2];\nuse keep::K;",
    ] {
        assert!(production_text(text).contains("keep::K"), "{text}");
    }
    // A gated field, variant or match arm ends at its comma.
    let kept = production_text(
        "enum E { A, #[cfg(test)] B(u8), C(keep::U) }\nstruct S { a: u8, #[cfg(test)] pub(crate) b: u8, c: keep::V }\nfn f() { match x { A => 1, #[cfg(test)] B => { gone::g() }, C => keep::w() } }\n",
    );
    for name in ["keep::U", "keep::V", "keep::w"] {
        assert!(kept.contains(name), "{name}: {kept}");
    }
    assert!(!kept.contains("gone"), "{kept}");
    // Paths and use trees, a tree directly after the prefix and a
    // nested one included, and a glob.
    let paths = paths_after(
        "use crate::domain::{ErrorCode as E,\n    Stage};\nuse crate::oid::exact_oid;\nfn f() { crate::domain::hex(x); crate::a::B::<T>::c; my_crate::y; }\nuse crate::{p::P, q::{Q, R}, s::*};\n",
        "crate::",
    );
    assert_eq!(
        texts(&paths),
        [
            "a::B",
            "domain::ErrorCode",
            "domain::Stage",
            "domain::hex",
            "oid::exact_oid",
            "p::P",
            "q::Q",
            "q::R",
            "s::*"
        ]
    );
    // The names a path starts with, which are crates or modules.
    let roots = path_roots(concat!(
        "use alloc::{boxed::Box, vec::Vec};\nuse anyhow::{self, Result};\nuse ::der::Encode;\n",
        "use serde_json;\nuse {core::time::Duration, rsa as r};\n",
        "use super::path::X;\nuse crate::a::B;\n",
        "fn f(_: ::x509_cert::Name) { let _ = u64::from(1u8); Self::A; Vec::<u8>::new();\n",
        "    let _ = a.collect::<Vec<_>>(); <T as Tr>::Assoc::v(); chrono ::Utc::now(); p::q::r::s(); }",
    ));
    assert_eq!(
        texts(&roots),
        [
            "alloc",
            "anyhow",
            "chrono",
            "core",
            "der",
            "p",
            "rsa",
            "serde_json",
            "x509_cert"
        ]
    );
    // A path from the crate root after `->`, `=>` or a keyword, and one
    // in a tree after `::`, is a root; a module a `use` brings in is not.
    for text in [
        "fn f() -> ::url::Url { 1 }",
        "fn f() { match x { A => ::url::x(), } }",
        "impl ::url::Tr for X {}",
        "fn f<T: ::url::Tr>() {}",
        "fn f(_: <T as ::url::Tr>::Out) {}",
        "fn f() { loop { break ::url::x(); } }",
        "fn f(_: &'a ::url::T) {}",
        concat!("use :", ":{url::Url};"),
    ] {
        assert_eq!(texts(&path_roots(text)), ["url"], "{text}");
    }
    for (text, expected) in [
        ("use core::fmt;\nfn f(_: fmt::Formatter) {}", &["core"][..]),
        (
            "use core::{slice, iter};\nfn f() { slice::from_ref(x); iter::once(y); }",
            &["core"],
        ),
        ("use super::crl_reading;\nfn f() { crl_reading::X; }", &[]),
        ("fn f(_: <T as Tr>::Out::V) {}", &[]),
        ("use core::fmt as f;\nfn g(_: f::Formatter) {}", &["core"]),
        (
            "use x509_cert::ext::pkix;\nfn f(_: pkix::Foo) {}",
            &["x509_cert"],
        ),
        (
            "use anyhow::anyhow;\nfn f() { anyhow::anyhow!(\"x\"); }",
            &["anyhow"],
        ),
        (
            "use x509_cert::der as xder;\nfn f() -> der::Result<()> { xder::x() }",
            &["der", "x509_cert"],
        ),
        ("use a::sha2;\nfn f() { ::sha2::X::new(); }", &["a", "sha2"]),
        (
            "use core::{fmt, ptr as p};\nfn f(_: fmt::Formatter, _: p::X) {}",
            &["core"],
        ),
        ("use a::{b, c as d};\nfn f() { b::x(); d::y(); }", &["a"]),
        (
            "use super::{rssig_path as p, crl_reading};\nfn g() { crl_reading::X; p::Y; }",
            &[],
        ),
        (
            "use x509_cert::der::{self as d};\nfn f() -> der::Result<()> { der::x() }",
            &["der", "x509_cert"],
        ),
        (
            "#[allow(clippy::too_many_arguments)]\n#[rustfmt::skip]\nfn f() {}",
            &[],
        ),
    ] {
        assert_eq!(texts(&path_roots(text)), expected, "{text}");
    }
    assert_eq!(
        dependency_names(
            "[package]\nname = \"x\"\n[dependencies.foo-bar]\nversion = \"1\"\n[dev-dependencies]\nbaz.workspace = true\n# c = 1\nqux = { workspace = true }\n"
        ),
        ["foo_bar", "baz", "qux"]
    );
    // How far a path climbs, and a module under another name.
    for (text, expected) in [
        ("pub(super) fn f() {}", 1),
        ("let _ = super::x;", 1),
        ("let _ = super::super::x;", 2),
        ("use super::{super::domain::X};", 2),
        ("use super::{a, super::{b}};", 2),
        ("use super::{a, b};", 1),
        ("let supers = 1;", 0),
    ] {
        assert_eq!(climb(text), expected, "{text}");
    }
    for (text, expected) in [
        ("use crate as c;", true),
        ("use crate::trust as t;", true),
        ("use crate::trust;", true),
        ("use super::{self as t};", true),
        ("use super::super as t;", true),
        ("use crate::{self};", true),
        ("use crate::domain::X;", false),
        ("use super::path::X;", false),
        ("use crate::trust::TrustStore;", false),
        ("use self::x::Y;", false),
    ] {
        assert_eq!(imports_a_root_module(text), expected, "{text}");
    }
    assert!(aliases("use super::rssig_path as p;", "rssig_path"));
    assert!(aliases("use super::rssig_path::{self as p};", "rssig_path"));
    assert!(!aliases(
        "use super::rssig_path::{a, selfish};",
        "rssig_path"
    ));
    assert!(!aliases("use super::rssig_path::X;", "rssig_path"));
    assert!(!aliases("use super::my_rssig_path as p;", "rssig_path"));
    // The unit check, on the real sources with one violation planted
    // each: a new `crate::` path, a new name from `trust`, a new crate
    // (in a use and in a path), an unreadable form, a climb past `trust`;
    // and the same in a test.
    let unit = &UNITS[0];
    let files = unit_files(unit);
    let mod_rs = files
        .iter()
        .find(|(n, _)| n == "rssig_path/mod.rs")
        .unwrap();
    let local = file_modules(&mod_rs.1);
    let listed = (unit.crate_paths, unit.trust_names, unit.externals);
    let check_in = |file: &str, plant: &str| {
        let mut planted = files.clone();
        let target = planted.iter_mut().find(|(name, _)| name == file).unwrap();
        target.1.push_str(plant);
        unit_findings(&planted, listed, &local)
    };
    let check = |plant: &str| check_in("rssig_path/mod.rs", plant);
    assert_eq!(unit_findings(&files, listed, &local), Vec::<String>::new());
    for (plant, expected) in [
        (
            "fn f() { let _ = crate::report::DecodedCertificate::decode; }",
            &["crate path named, not listed: report::DecodedCertificate::decode"][..],
        ),
        (
            "use crate::{domain::Code, oid::exact_oid};",
            &["crate path named, not listed: domain::Code"],
        ),
        (
            "use super::DecodedCertificate;",
            &["name from trust by super named, not listed: DecodedCertificate"],
        ),
        (
            "use chrono::Utc;",
            &["external crate named, not listed: chrono"],
        ),
        (
            "fn f() -> u8 { ::url::x() }",
            &["external crate named, not listed: url"],
        ),
        (
            "#[derive(serde::Deserialize)]\nstruct S;",
            &["external crate named, not listed: serde"],
        ),
        (
            "use super::*;",
            &[
                "rssig_path/mod.rs: a glob import of a crate or module",
                "name from trust by super named, not listed: *",
            ],
        ),
        (
            "use super::{super::domain::X};",
            &["rssig_path/mod.rs: a `super::` that leaves trust"],
        ),
        (
            "include!(\"x.rs\");",
            &["rssig_path/mod.rs: an include! macro"],
        ),
        ("mod inner {}", &["rssig_path/mod.rs: an inline module"]),
    ] {
        assert_eq!(check(&alloc::format!("\n{plant}\n")), expected, "{plant}");
    }
    // A name taken from `trust` by its path, and by a tree in a file of
    // the unit's own directory, is one too.
    assert_eq!(
        check("\nuse crate::trust::TrustStore;\nfn f() { crate::trust::policy::x(); }\n"),
        [
            "name from trust by super named, not listed: TrustStore",
            "name from trust by super named, not listed: policy"
        ]
    );
    assert_eq!(
        check_in("rssig_path/cert.rs", "\nuse super::{super::unlisted::X};\n"),
        ["name from trust by super named, not listed: unlisted"]
    );
    assert_eq!(
        check_in("rssig_path/cert.rs", "\nuse super::{super::super::X};\n"),
        ["rssig_path/cert.rs: a `super::` that leaves trust"]
    );
    assert_eq!(
        check("\nuse crate as c;\nfn f() { c::report::X::y(); }\n"),
        ["rssig_path/mod.rs: an import of the crate root, `super` or `trust` as a module"]
    );
    // `super::super` climbs to `trust` from the file of a nested module.
    let nested = [(
        "rssig_path/sub/mod.rs".to_owned(),
        "use super::super::x;".to_owned(),
    )];
    let found = unit_findings(&nested, (&[], &["x"], &[]), &[]);
    assert_eq!(found, Vec::<String>::new());
    // What a test-only `cfg` gates, a comment and a string do not count.
    assert_eq!(
        check(
            "\n#[cfg(test)]\nfn f() { chrono::Utc::now(); let _ = crate::report::X; let _ = super::Y; }\n// url::x\nconst S: &str = \"url::x\";\n"
        ),
        Vec::<String>::new()
    );
    // A listed entry no code names is stale.
    let stale = unit_findings(&files, (&["domain::hex", "gone::X"], &[], &[]), &local);
    assert!(
        stale
            .iter()
            .any(|f| f == "crate path listed, not named: gone::X"),
        "{stale:?}"
    );
}
