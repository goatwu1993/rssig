//! The engine reads XML in one place, `engine/src/parse/xml.rs`, which asks
//! the limit of APPX-015 and WSH-001 first (LIMIT-T058), and with the version
//! of the parser that the limit is counted for.
#[path = "common/crosscheck.rs"]
mod crosscheck;

use std::{fs, path::Path};

/// The one source that calls the parser.
const READER: &str = "parse/xml.rs";

/// The only lines of another source that name the parser or its document,
/// each with its file: what a reader needs to hold a document [`READER`] parsed.
/// Another name for either (`use ... as`, a type alias) is a line of its own.
const NAMED: [(&str, &str); 3] = [
    ("parse/appx.rs", "use roxmltree::{Document, Node};"),
    (
        "parse/appx.rs",
        "fn xml(bytes: &[u8]) -> Result<Document<'_>> {",
    ),
    ("parse/appx.rs", "doc: Document<'xml>,"),
];

/// Every Rust source under `directory`, by its path below it, but the test
/// sources, whose name or directory is `tests`, and those of a hidden name.
fn sources(directory: &Path, below: &str, found: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name.starts_with('.') || ["tests", "tests.rs"].contains(&name.as_str()) {
            continue;
        }
        let at = format!("{below}{name}");
        if path.is_dir() {
            sources(&path, &format!("{at}/"), found);
        } else if name.ends_with(".rs") {
            found.push((at, fs::read_to_string(&path).unwrap()));
        }
    }
}

/// Whether `line` holds `word`, with no letter, digit or `_` beside it.
fn holds(line: &str, word: &str) -> bool {
    let part = |c: char| c.is_alphanumeric() || c == '_';
    line.match_indices(word)
        .any(|(at, _)| !line[..at].ends_with(part) && !line[at + word.len()..].starts_with(part))
}

/// The lines of `text`, the source `path`, that could call the parser.
fn calls<'a>(path: &str, text: &'a str) -> Vec<&'a str> {
    let named = |line: &str| {
        let holds = ["roxmltree", "Document"]
            .iter()
            .any(|word| holds(line, word));
        holds && !NAMED.contains(&(path, line))
    };
    text.lines()
        .map(str::trim)
        .filter(|line| line.contains("parse_with_options") || named(line))
        .collect()
}

/// A reader that called the parser itself would read a document of any cost.
#[test]
fn only_one_module_calls_the_xml_parser() {
    let mut found = Vec::new();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    sources(&root, "", &mut found);
    // A walk that read little would pass.
    assert!(found.len() > 50, "{} sources", found.len());
    assert!(found.iter().any(|(path, _)| path == READER));
    for (path, text) in found.iter().filter(|(path, _)| path != READER) {
        assert_eq!(calls(path, text), Vec::<&str>::new(), "{path}");
    }
    for (path, line) in NAMED {
        let held = |(at, text): &(String, String)| {
            at == path && text.lines().any(|one| one.trim() == line)
        };
        assert!(found.iter().any(held), "{path} no longer has: {line}");
    }
}

/// The ways past the check above that its review found, and others like them.
#[test]
fn a_call_under_another_name_is_found() {
    for (path, text) in [
        (
            "parse/appx.rs",
            "use roxmltree::Document as Tree;\nTree::parse(text)",
        ),
        ("parse/appx/zip.rs", "super::Document::parse(text)"),
        ("parse/appx.rs", "type Tree<'a> = Document<'a>;"),
        ("parse/appx.rs", "    Ok(Document::parse(text)?)"),
        ("parse/wsf_xml.rs", "use roxmltree::{Document, Node};"),
        ("parse/wsf_xml.rs", "Tree::parse_with_options(text, how)"),
        ("lib.rs", "extern crate roxmltree as tree;"),
    ] {
        assert_eq!(calls(path, text).len(), 1, "{text}");
    }
    let held = "use roxmltree::{Document, Node};\nMyDocument::parse(text)";
    assert!(calls("parse/appx.rs", held).is_empty());
}

/// The steps are counted for one version of the parser, which a lockfile
/// does not hold a program that uses the engine to. BUILD-T066, which moves
/// to another, checks the count again and takes this out or moves it.
#[test]
fn the_xml_parser_is_the_version_the_steps_are_counted_for() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let manifest = fs::read_to_string(manifest).unwrap();
    let required: Vec<_> = manifest
        .lines()
        .filter(|line| line.starts_with("roxmltree"))
        .collect();
    let [required] = required[..] else {
        panic!("{required:?}");
    };
    assert!(
        required.starts_with("roxmltree = { version = \"=0.21.2\", "),
        "{required}"
    );
}
