//! Every Rust example of the repository's documents is a doc test
//! (TEST-T050).
//!
//! Rustdoc runs the code blocks of an item's doc text, and an item whose doc
//! text is a whole document (`#[doc = include_str!("..")]`, under
//! `#[cfg(doctest)]`) runs that document's examples. Two files hold such
//! items: `engine/src/tests/doc_examples.rs` for the documents that
//! show its API, and the `rssig` package's for those that drive its CLI.
//! This check requires every tracked Markdown document with a block rustdoc
//! may run to be one of theirs, unless it is listed as holding no rssig
//! example, so an API change that breaks an example fails
//! `cargo test --locked`; no block of theirs to have an info string this
//! check does not read, or a Rust tag rustdoc ignores, or to be one rustdoc
//! skips (`ignore`) or runs on some targets only (`ignore-<target>`), that
//! passes whatever the API (`compile_fail`), or that it compiles out (a
//! `#[test]` function, which exists only under `--test`, and rustdoc builds
//! only a `test_harness` block so); no block rustdoc skips to name a tag
//! outside a short list of languages, which a typo of `rust` would be; no cfg of a host item or of a run block
//! to hold anything but `all`, `any` and features `cargo test --locked`
//! enables; and both packages to be default members with their doc tests
//! on, so no example is left out of the default run.

use crate::typed_text::{Kind, Token, normalized, tokens};
use std::path::Path;

/// The files whose items run documents as doc tests, their package, and
/// how its library declares each.
const HOSTS: [(&str, &str, &str, &str); 2] = [
    (
        "engine/src/tests/doc_examples.rs",
        "rssig-engine",
        "engine/src/lib.rs",
        "#[cfg(doctest)]\n#[path = \"tests/doc_examples.rs\"]\nmod doc_examples;\n",
    ),
    (
        "src/tests/doc_examples.rs",
        "rssig",
        "src/lib.rs",
        "#[cfg(doctest)]\n#[path = \"tests/doc_examples.rs\"]\nmod doc_examples;\n",
    ),
];

/// Documents whose Rust blocks are no rssig example, and why: they are not
/// run, and each must still have such a block.
const NOT_RSSIG: [(&str, &str); 1] = [(
    ".claude/skills/owner-question/SKILL.md",
    "an untagged block, the template of a question, not Rust",
)];

/// A code block rustdoc runs as a doc test.
#[derive(Debug, PartialEq)]
pub(crate) struct Block {
    /// The line of the document the block starts on, from 1.
    pub line: usize,
    /// The info string of a fenced block; empty for an indented one.
    pub info: String,
    /// The block's text, hidden (`# `) lines included.
    pub code: String,
}

/// How this check reads a fenced block's info string.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Reading {
    /// Rustdoc runs the block as a doc test.
    Rust,
    /// Rustdoc leaves the block alone.
    NotRust,
    /// A string outside the grammar [`info_tags`] reads (a group left open,
    /// a stray `}`, an `#id` group, `title="a.rs"`, a no-break space), or
    /// with the `custom` tag. A run document may not have one; any other document
    /// with one is held to a run document's rules, as if it were Rust.
    Unread,
}

/// The tags of an info string, or `None` for a string [`Reading::Unread`]
/// covers. The string is read only in a small grammar rustdoc runs as it
/// reads it, and anything outside it is unread: tags of ASCII letters,
/// digits, `_` and `-`, separated by commas, spaces and tabs (rustdoc
/// rejects other whitespace, such as a no-break space, and skips the block),
/// and `{..}` groups, after a separator or at the start, of `.word` and
/// `word=word` attributes, separated by spaces and tabs, which are left out.
/// The `custom` tag is unread as well.
fn info_tags(info: &str) -> Option<Vec<String>> {
    let word = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    };
    let separator = |c: char| matches!(c, ' ' | ',' | '\t');
    let mut tags = Vec::new();
    let mut rest = info;
    while let Some(c) = rest.chars().next() {
        if separator(c) {
            rest = &rest[1..];
        } else if c == '{' {
            let (group, after) = rest[1..].split_once('}')?;
            let attribute = |attribute: &str| match attribute.split_once('=') {
                Some((key, value)) => word(key) && word(value),
                None => attribute.strip_prefix('.').is_some_and(word),
            };
            if !group
                .split([' ', '\t'])
                .filter(|part| !part.is_empty())
                .all(attribute)
            {
                return None;
            }
            // A group is followed by a separator or the end.
            if after.chars().next().is_some_and(|c| !separator(c)) {
                return None;
            }
            rest = after;
        } else {
            let end = rest.find(|c: char| separator(c)).unwrap_or(rest.len());
            let tag = &rest[..end];
            if !word(tag) || tag == "custom" {
                return None;
            }
            tags.push(tag.to_owned());
            rest = &rest[end..];
        }
    }
    Some(tags)
}

/// Whether `tag` is one a writer of Rust uses, in any case and with `-` or
/// `_` anywhere, as rustdoc's own help for a misspelt attribute reads it:
/// `rust`, with or without an edition, `rs` (which GitHub highlights as
/// Rust and rustdoc takes for a foreign tag), an `edition*`, or a rustdoc
/// attribute (`no_run`, but also `no-run`, `NO_RUN` and `Ignore`, which
/// rustdoc skips with a warning).
fn rust_tag(tag: &str) -> bool {
    let bare: String = tag
        .chars()
        .filter(|c| !matches!(c, '-' | '_'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    bare.starts_with("rust")
        || bare == "rs"
        || bare.starts_with("edition")
        || bare.starts_with("ignore")
        || matches!(
            bare.as_str(),
            "shouldpanic" | "norun" | "compilefail" | "testharness" | "standalonecrate"
        )
}

/// Whether a block tagged `info` that rustdoc does not run carries a Rust
/// tag ([`rust_tag`]): an example a writer meant to be run.
fn rust_tagged(info: &str) -> bool {
    info_tags(info)
        .unwrap_or_default()
        .iter()
        .any(|tag| rust_tag(tag))
}

/// How rustdoc reads a fenced block with info string `info`
/// (`LangString::parse`), modelled on its tag rules and checked against the
/// running one by `the_tag_model_never_contradicts_the_running_rustdoc`. Outside
/// [`Reading::Unread`], the block is Rust when it has no foreign tag, or
/// when the flag its tags leave is set: `rust` sets it; `should_panic`,
/// `no_run`, `ignore` and `ignore-*` set it only before any foreign tag and
/// clear it after one; `compile_fail`, `test_harness` and
/// `standalone_crate` set it before any foreign tag and keep it after one.
/// `edition*`, `rust` followed by an edition (`rust2021`, `rustfuture`) and
/// `{..}` groups of `.class` and `key=value` attributes are neutral; any
/// other tag is foreign, an error code (`E0425`) included on a stable
/// toolchain.
pub(crate) fn reading(info: &str) -> Reading {
    let Some(tags) = info_tags(info) else {
        return Reading::Unread;
    };
    let (mut rust, mut foreign) = (false, false);
    for tag in &tags {
        let tag = tag.as_str();
        match tag {
            "rust" => rust = true,
            "should_panic" | "no_run" | "ignore" => rust = !foreign,
            _ if tag.starts_with("ignore-") => rust = !foreign,
            "compile_fail" | "test_harness" | "standalone_crate" => rust = !foreign || rust,
            _ if tag.starts_with("edition") => {}
            "rust2015" | "rust2018" | "rust2021" | "rust2024" | "rustfuture" => {}
            _ => foreign = true,
        }
    }
    if rust || !foreign {
        Reading::Rust
    } else {
        Reading::NotRust
    }
}

/// Every code block of `markdown`, fenced or indented, read with
/// `pulldown-cmark` as rustdoc reads a document.
pub(crate) fn code_blocks(markdown: &str) -> Vec<Block> {
    use pulldown_cmark::{CodeBlockKind, Event, Parser, Tag, TagEnd};
    let mut blocks = Vec::new();
    let mut open: Option<Block> = None;
    for (event, range) in Parser::new_ext(markdown, crate::markdown_options()).into_offset_iter() {
        match event {
            Event::Start(Tag::CodeBlock(kind)) => {
                let info = match kind {
                    CodeBlockKind::Fenced(info) => info.to_string(),
                    CodeBlockKind::Indented => String::new(),
                };
                let line = markdown[..range.start].matches('\n').count() + 1;
                open = Some(Block {
                    line,
                    info,
                    code: String::new(),
                });
            }
            Event::Text(text) => {
                if let Some(block) = open.as_mut() {
                    block.code.push_str(&text);
                }
            }
            Event::End(TagEnd::CodeBlock) => blocks.extend(open.take()),
            _ => {}
        }
    }
    blocks
}

/// Every code block of `markdown` that rustdoc may run as a doc test, or
/// that a writer meant as Rust: an indented one, a fenced one this check
/// does not read as [`Reading::NotRust`], and one with a Rust tag that
/// rustdoc skips (`rs`, `rust,sh,no_run`), which a run document may not hold.
pub(crate) fn rust_blocks(markdown: &str) -> Vec<Block> {
    code_blocks(markdown)
        .into_iter()
        .filter(|block| reading(&block.info) != Reading::NotRust || rust_tagged(&block.info))
        .collect()
}

/// The languages a block of a run document may name instead of Rust. Any
/// other tag there, a typo of `rust` (`rsut`) above all, could be an
/// example rustdoc skips, so it is reported.
const OTHER_LANGUAGES: [&str; 9] = [
    "sh", "bash", "console", "text", "toml", "json", "yaml", "diff", "python",
];

/// The problems of the info strings of `blocks`, every code block of a run
/// document: one this check does not read, one with a Rust tag that rustdoc
/// does not run (`rust,sh,no_run`), and one rustdoc skips that names no
/// language of [`OTHER_LANGUAGES`], each of which could leave an example
/// unchecked.
fn unrun_problems(document: &str, blocks: &[Block]) -> Vec<String> {
    let mut problems = Vec::new();
    for block in blocks {
        match reading(&block.info) {
            Reading::Rust => {}
            Reading::Unread => problems.push(format!(
                "{document}:{}: an info string this check does not read (`{}`)",
                block.line, block.info
            )),
            Reading::NotRust => {
                let tags = info_tags(&block.info).unwrap_or_default();
                if rust_tagged(&block.info) {
                    problems.push(format!(
                        "{document}:{}: a Rust block rustdoc does not run (`{}`)",
                        block.line, block.info
                    ));
                } else if !tags
                    .iter()
                    .all(|tag| OTHER_LANGUAGES.contains(&tag.as_str()))
                {
                    problems.push(format!(
                        "{document}:{}: a tag this check does not know (`{}`): name `rust` or a language of OTHER_LANGUAGES",
                        block.line, block.info
                    ));
                }
            }
        }
    }
    problems
}

/// `code` as rustdoc compiles it: a hidden line (`# ..`, or `#` alone) with
/// its marker taken off.
fn compiled(code: &str) -> String {
    code.lines()
        .map(|line| {
            let trimmed = line.trim_start();
            if trimmed == "#" {
                ""
            } else {
                trimmed.strip_prefix("# ").unwrap_or(line)
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The features every `cfg(..)` predicate and `cfg_attr(..)` predicate of
/// `code` names (`feature = ".."`), or a problem where a predicate holds
/// anything else (`test`, `doctest`, `windows`, `not(..)`, `false`): this
/// reading cannot tell whether `cargo test --locked` sets it, and a doc test
/// sets neither `test` nor `doctest`. Only `all`, `any` and `feature = ".."`
/// are read.
fn cfg_features(code: &str) -> Result<Vec<String>, String> {
    let tokens = tokens(code);
    let ident = |i: usize, name: &str| {
        tokens
            .get(i)
            .is_some_and(|token| matches!(&token.kind, Kind::Ident(found) if found == name))
    };
    let punct = |i: usize, c: char| {
        tokens
            .get(i)
            .is_some_and(|token| token.kind == Kind::Punct(c))
    };
    let mut features = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let attribute = ident(i, "cfg_attr");
        if !((ident(i, "cfg") || attribute) && punct(i + 1, '(')) {
            i += 1;
            continue;
        }
        // The predicate: the whole group of a `cfg`, the first argument of
        // a `cfg_attr`, whose attributes after it are read on (a `cfg` in
        // them is a predicate of its own).
        let mut depth = 0usize;
        let mut j = i + 1;
        while j < tokens.len() {
            let token = &tokens[j];
            match &token.kind {
                Kind::Punct('(') => depth += 1,
                Kind::Punct(')') => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                Kind::Punct(',') if attribute && depth == 1 => break,
                Kind::Punct(',' | '=') => {}
                // `any()`, with nothing in it, is false.
                Kind::Ident(name) if name == "any" && punct(j + 1, '(') && punct(j + 2, ')') => {
                    return Err(format!(
                        "line {}: `any()` in a cfg, which is never set",
                        token.line
                    ));
                }
                Kind::Ident(name) if name == "all" || name == "any" => {}
                Kind::Ident(name)
                    if name == "feature"
                        && punct(j + 1, '=')
                        && tokens.get(j + 2).is_some_and(|t| t.kind == Kind::Str) =>
                {
                    let text = &code[tokens[j + 2].start..tokens[j + 2].end];
                    features.push(text.trim_matches('"').to_owned());
                    j += 2;
                }
                _ => {
                    return Err(format!(
                        "line {}: `{}` in a cfg, which this check does not follow",
                        token.line,
                        &code[token.start..token.end]
                    ));
                }
            }
            j += 1;
        }
        i = j + 1;
    }
    Ok(features)
}

/// Whether `library` declares the doc-test module as `declaration` at its
/// top level, read as tokens (not in a comment), with no other attribute
/// on it and no other declaration of the module.
fn declares(library: &str, declaration: &str) -> bool {
    let text = |source: &str, tokens: &[Token]| -> Vec<String> {
        tokens
            .iter()
            .map(|token| source[token.start..token.end].to_owned())
            .collect()
    };
    let found = tokens(library);
    let found_text = text(library, &found);
    let wanted = text(declaration, &tokens(declaration));
    let starts: Vec<usize> = (0..found_text.len())
        .filter(|&i| found_text[i..].starts_with(&wanted))
        .collect();
    let mentions = found_text
        .windows(2)
        .filter(|pair| pair[0] == "mod" && pair[1] == "doc_examples")
        .count();
    let [start] = starts[..] else {
        return false;
    };
    let mut depth = 0isize;
    for token in &found[..start] {
        match token.kind {
            Kind::Punct('{') => depth += 1,
            Kind::Punct('}') => depth -= 1,
            _ => {}
        }
    }
    let after_item = start == 0 || matches!(found[start - 1].kind, Kind::Punct(';' | '}'));
    mentions == 1 && depth == 0 && after_item
}

/// The document `doc = include_str!("..")` takes as doc text, as written,
/// where `tokens[i]` (of `source`) is its `doc`; `None` for another form.
pub(crate) fn document_at(source: &str, tokens: &[Token], i: usize) -> Option<String> {
    let is = |n: usize, kind: Kind| tokens.get(i + n).is_some_and(|token| token.kind == kind);
    let includes = is(0, Kind::Ident("doc".to_owned()))
        && is(1, Kind::Punct('='))
        && is(2, Kind::Ident("include_str".to_owned()))
        && is(3, Kind::Punct('!'))
        && is(4, Kind::Punct('('))
        && is(5, Kind::Str)
        && is(6, Kind::Punct(')'));
    if !includes {
        return None;
    }
    let text = &source[tokens[i + 5].start..tokens[i + 5].end];
    assert!(
        text.starts_with('"') && !text.contains('\\'),
        "line {}: an included document this check cannot read: {text}",
        tokens[i + 5].line
    );
    Some(text[1..text.len() - 1].to_owned())
}

/// The documents `source` takes as doc text with `doc = include_str!("..")`,
/// as written.
pub(crate) fn included_documents(source: &str) -> Vec<String> {
    let tokens = tokens(source);
    (0..tokens.len())
        .filter_map(|i| document_at(source, &tokens, i))
        .collect()
}

/// `document`, as `including` (a path from the repository root) names it,
/// from the repository root.
pub(crate) fn document_path(including: &str, document: &str) -> String {
    let directory = Path::new(including).parent().unwrap();
    normalized(&directory.join(document))
        .to_str()
        .unwrap()
        .replace('\\', "/")
}

/// The problems of `blocks`, a hosted document's Rust examples: a block
/// rustdoc does not run (`ignore`) or runs on some targets only
/// (`ignore-<target>`; the examples are to run wherever the suite does), one
/// that passes whatever the API (`compile_fail`), and a `#[test]` function
/// outside a `test_harness` block, which a doc test compiles out, as rustdoc
/// builds only a `test_harness` block with `--test`.
fn hosted_problems(document: &str, blocks: &[Block]) -> Vec<String> {
    let mut problems = Vec::new();
    for block in blocks {
        let tags = info_tags(&block.info).unwrap_or_default();
        let problem = if tags.iter().any(|tag| tag == "ignore") {
            Some("a Rust block rustdoc does not run")
        } else if tags.iter().any(|tag| tag.starts_with("ignore-")) {
            Some("a Rust block rustdoc runs on some targets only")
        } else if tags.iter().any(|tag| tag == "compile_fail") {
            Some("a Rust block that passes whatever the API")
        } else {
            None
        };
        if let Some(problem) = problem {
            problems.push(format!(
                "{document}:{}: {problem} (`{}`)",
                block.line, block.info
            ));
        }
        if tags.iter().any(|tag| tag == "test_harness") {
            continue;
        }
        let code = compiled(&block.code);
        let tokens = tokens(&code);
        let punct = |i: usize, set: &[char]| {
            tokens
                .get(i)
                .is_some_and(|t| matches!(t.kind, Kind::Punct(c) if set.contains(&c)))
        };
        // `test` as an attribute, inside any `#[..]`: `#[test]`,
        // `#[core::prelude::v1::test]`, `#[cfg_attr(feature = "x", test)]`.
        let mut end = 0;
        for i in 0..tokens.len() {
            if punct(i, &['#']) {
                let open = if punct(i + 1, &['!']) { i + 2 } else { i + 1 };
                if punct(open, &['[']) {
                    let mut depth = 0usize;
                    end = open;
                    while end < tokens.len() {
                        match tokens[end].kind {
                            Kind::Punct('[' | '(' | '{') => depth += 1,
                            Kind::Punct(']' | ')' | '}') => {
                                depth -= 1;
                                if depth == 0 {
                                    break;
                                }
                            }
                            _ => {}
                        }
                        end += 1;
                    }
                }
            }
            if i < end
                && matches!(&tokens[i].kind, Kind::Ident(name) if name == "test")
                && i.checked_sub(1)
                    .is_some_and(|before| punct(before, &['[', ':', ',']))
                && punct(i + 1, &[']', ')', ','])
            {
                problems.push(format!(
                    "{document}:{}: a `#[test]` function, which a doc test compiles out: {}",
                    block.line,
                    code.lines()
                        .nth(tokens[i].line - 1)
                        .unwrap_or_default()
                        .trim()
                ));
            }
        }
    }
    problems
}

/// What `cargo metadata` says of the workspace, its dependencies resolved.
fn metadata() -> serde_json::Value {
    serde_json::from_str(&crate::release::cargo(&[
        "metadata",
        "--format-version",
        "1",
        "--locked",
    ]))
    .unwrap()
}

/// The name of the package `id` names in `metadata`.
fn package_name(metadata: &serde_json::Value, id: &serde_json::Value) -> String {
    metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|package| package["id"] == *id)
        .map(|package| package["name"].as_str().unwrap().to_owned())
        .unwrap()
}

/// The features `cargo test --locked` enables for each workspace package,
/// unified across the workspace as Cargo resolves them.
fn enabled_features(
    metadata: &serde_json::Value,
) -> std::collections::BTreeMap<String, Vec<String>> {
    let members = metadata["workspace_members"].as_array().unwrap();
    metadata["resolve"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|node| members.contains(&node["id"]))
        .map(|node| {
            let features = node["features"].as_array().unwrap();
            (
                package_name(metadata, &node["id"]),
                features
                    .iter()
                    .map(|f| f.as_str().unwrap().to_owned())
                    .collect(),
            )
        })
        .collect()
}

/// The problems that would keep `cargo test --locked` from running the doc
/// tests of `packages`: one that is no default member of the workspace, and
/// a library whose doc tests are off (`[lib] doctest = false`).
fn doc_test_problems(metadata: &serde_json::Value, packages: &[&str]) -> Vec<String> {
    let mut problems = Vec::new();
    let defaults = metadata["workspace_default_members"].as_array().unwrap();
    // The resolved features are the whole workspace's on every platform;
    // they are the default run's only while every member is a default one
    // and no member depends on another for one platform alone.
    let members = metadata["workspace_members"].as_array().unwrap();
    for member in members.iter().filter(|member| !defaults.contains(member)) {
        problems.push(format!(
            "{}: a workspace member that `cargo test --locked` does not build",
            package_name(metadata, member)
        ));
    }
    for package in metadata["packages"].as_array().unwrap() {
        if !members.contains(&package["id"]) {
            continue;
        }
        for dependency in package["dependencies"].as_array().unwrap() {
            let local = members
                .iter()
                .any(|member| package_name(metadata, member) == dependency["name"]);
            if local && !dependency["target"].is_null() {
                problems.push(format!(
                    "{}: depends on {} for `{}` alone",
                    package["name"].as_str().unwrap(),
                    dependency["name"].as_str().unwrap(),
                    dependency["target"].as_str().unwrap_or_default()
                ));
            }
        }
    }
    for name in packages {
        let Some(package) = metadata["packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|package| package["name"] == *name)
        else {
            problems.push(format!("{name}: no such package"));
            continue;
        };
        if !defaults.contains(&package["id"]) {
            problems.push(format!("{name}: no default member of the workspace"));
        }
        let libraries: Vec<&serde_json::Value> = package["targets"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|target| {
                target["kind"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|kind| kind == "lib")
            })
            .collect();
        match libraries[..] {
            [library] if library["doctest"] == true => {}
            [_] => problems.push(format!("{name}: its library's doc tests are off")),
            _ => problems.push(format!("{name}: {} libraries", libraries.len())),
        }
    }
    problems
}

#[test]
fn every_rust_example_of_the_documents_is_a_doc_test() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let metadata = metadata();
    let enabled = enabled_features(&metadata);
    let packages = HOSTS.map(|(_, package, _, _)| package);
    let mut problems = doc_test_problems(&metadata, &packages);
    // Each run document, with the package whose doc tests run it.
    let mut hosted: Vec<(String, &str)> = Vec::new();
    for (host, package, library, declaration) in HOSTS {
        let source = std::fs::read_to_string(root.join(host)).unwrap();
        let library_source = std::fs::read_to_string(root.join(library))
            .unwrap()
            .replace("\r\n", "\n");
        assert!(
            declares(&library_source, declaration),
            "{library} does not declare {host} as `{declaration}` alone, at its top level"
        );
        // An item gated on a feature `cargo test --locked` leaves off would
        // run its document nowhere.
        problems.extend(unset_features(host, &source, &enabled[package]));
        for document in included_documents(&source) {
            hosted.push((document_path(host, &document), package));
        }
    }
    assert!(hosted.len() >= 4, "{hosted:?}");

    let documents: Vec<String> = crate::links::repository_paths(root)
        .into_iter()
        .filter(|path| path.ends_with(".md"))
        .collect();
    // A run or exempt document the listing lost would go unchecked.
    for document in hosted
        .iter()
        .map(|(document, _)| document.as_str())
        .chain(NOT_RSSIG.map(|(name, _)| name))
    {
        assert!(
            documents.iter().any(|listed| listed == document),
            "{document} is no tracked Markdown document"
        );
    }
    for document in &documents {
        let text = std::fs::read_to_string(root.join(document)).unwrap();
        let blocks = rust_blocks(&text);
        if let Some((_, package)) = hosted.iter().find(|(run, _)| run == document) {
            if blocks.is_empty() {
                problems.push(format!(
                    "{document}: run as doc tests, but has no Rust block"
                ));
            }
            problems.extend(unrun_problems(document, &code_blocks(&text)));
            problems.extend(hosted_problems(document, &blocks));
            for block in &blocks {
                let at = format!("{document}:{}", block.line);
                problems.extend(unset_features(
                    &at,
                    &compiled(&block.code),
                    &enabled[*package],
                ));
            }
        } else if NOT_RSSIG.iter().any(|(name, _)| name == document) {
            if blocks.is_empty() {
                problems.push(format!(
                    "{document}: listed in NOT_RSSIG, but has no Rust block"
                ));
            }
        } else if let Some(block) = blocks.first() {
            problems.push(format!(
                "{document}:{}: a Rust block, but no doc_examples.rs runs the document",
                block.line
            ));
        }
    }
    assert_eq!(problems, Vec::<String>::new());
}

/// The problems of the cfgs of `code` (at `at`) against `enabled`, the
/// features of the package whose doc tests compile it: one it names that
/// is not enabled, which compiles its example out of every default run, and
/// one this reading does not follow.
fn unset_features(at: &str, code: &str, enabled: &[String]) -> Vec<String> {
    match cfg_features(code) {
        Ok(features) => features
            .into_iter()
            .filter(|feature| !enabled.contains(feature))
            .map(|feature| {
                format!(
                    "{at}: `feature = \"{feature}\"`, which `cargo test --locked` does not enable"
                )
            })
            .collect(),
        Err(problem) => vec![format!("{at}: {problem}")],
    }
}

/// Info strings of every form [`reading`] tells apart, and forms near them
/// that it leaves unread.
const INFO_STRINGS: &[&str] = &[
    "",
    "rust",
    "rust2021",
    "rusty",
    "{.sh}",
    "{ .sh }",
    "{ .a .b }",
    ".sh",
    "sh",
    "text",
    "custom",
    "sh,no_run",
    "no_run,sh",
    "no_run",
    "ignore",
    "compile_fail",
    "test_harness",
    "standalone_crate",
    "should_panic",
    "should_panic,sh",
    "compile_fail,sh",
    "sh,edition2021",
    "edition2021",
    "E0425",
    "sh,E0425",
    "sh rust",
    "sh,rust",
    "{.rust}",
    "sh,{.rust}",
    "rust,{.sh}",
    "{.sh},sh",
    "ignore-windows",
    "sh,ignore-windows",
    "rust,ignore",
    "rust,sh,no_run",
    "ignore,sh,no_run",
    "rust2021,sh",
    "{.a}sh",
    "sh{.a}",
    "rust,sh,compile_fail",
    "rust,sh,test_harness",
    "rust,sh,standalone_crate",
    "sh,compile_fail",
    "sh,test_harness",
    "sh,standalone_crate",
    "rust,sh,should_panic",
    "rust,sh,ignore",
    "edition2021,sh",
    "editionfoo",
    "editionfoo,sh",
    "rust2015",
    "rust2018",
    "rust2024",
    "rustfuture",
    "rust2019",
    "rust2027",
    "sh,rust2021",
    "rust,custom",
    "custom,rust",
    "rust,custom,ignore",
    "rust{",
    "sh{",
    "{",
    "{.a",
    "rust,{.a",
    "rust {.a",
    "{.a}{",
    "rust}",
    "}",
    "{#id}",
    "rust,{#x}",
    "{#x},rust",
    "no_run,{#x}",
    "{.a #x}",
    "{key=v}",
    "rust,{key=v}",
    "{key=\"v w\"}",
    "{.a key=v}",
    "rust,{ }",
    "{}",
    "rs",
    "Rust",
    "RUST",
    "rust,{key=}",
    "rust,{a=b=c}",
    "{=v}",
    "rust,{key=\"\"}",
    "rust title=x",
    "rust,title=x",
    "rust title=\"a.rs\"",
    "rust,ignore title=x",
    "rust,no_run=true",
    "rust hl_lines=\"1\"",
    "rust,=",
    "rust,#x",
    "rust,[x]",
    "rust,é",
    "rust,a.b",
    "rust,(x)",
    "rust,a#b",
    "rust showLineNumbers",
    "rust\u{a0}",
    "rust\u{a0}sh",
    "sh\u{a0}rust",
    "rust\u{3000}",
    "rust\u{2003}sh",
    "rust\u{c}sh",
    "sh\u{c}rust",
    "rust\u{b}sh",
    "rust\tsh",
    "{.}",
    "rust,{.}",
    "{.é}",
    "{key=é}",
    "{key=v,w}",
    "{key='v'}",
    "{.a.b}",
    "{key=v.w}",
    "no-run",
    "norun",
    "No_run",
    "NO_RUN",
    "noRun",
    "should-panic",
    "compile-fail",
    "test-harness",
    "Ignore",
    "Edition2021",
    "standalone-crate",
];

/// Whether the rustdoc of the toolchain that runs this test takes a block
/// with each of `infos` for a doc test. Each is the doc text of an item of its
/// own, as the documents are (rustdoc reads a Markdown file it is given
/// otherwise: no `rust2021` block of one is a test), so no block left open
/// reaches the next.
fn run_by_rustdoc(infos: &[&str]) -> Vec<bool> {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("doc-example-tags-{}", std::process::id()));
    let _scratch = crate::Scratch::new(&dir);
    let items: String = infos
        .iter()
        .enumerate()
        .map(|(i, info)| {
            let doc = format!("```{info}\nlet a = 1;\n```\n");
            format!("#[doc = {doc:?}]\npub struct Item{i};\n")
        })
        .collect();
    std::fs::write(dir.join("lib.rs"), items).unwrap();
    // The one beside the Cargo that built this test.
    let rustdoc =
        Path::new(env!("CARGO")).with_file_name(format!("rustdoc{}", std::env::consts::EXE_SUFFIX));
    // Not through Cargo: a nightly one gives rustc options that
    // `RUSTC_BOOTSTRAP=-1` has it refuse.
    let output = std::process::Command::new(&rustdoc)
        .args(["--edition", "2024", "--crate-type", "lib", "--test"])
        .args(["--test-args=--list", "lib.rs"])
        // A nightly reads an error code (`E0425`) as Rust; as a stable one.
        .env("RUSTC_BOOTSTRAP", "-1")
        .current_dir(&dir)
        .output()
        .unwrap_or_else(|error| panic!("{}: {error}", rustdoc.display()));
    let listed = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    (0..infos.len())
        .map(|i| listed.contains(&format!(" - Item{i} (line ")))
        .collect()
}

/// [`reading`] never contradicts the running rustdoc, which CI installs as
/// the newest stable: a release that reads a tag otherwise fails here. What it
/// leaves unread is held to a run document's rules, whatever rustdoc does.
#[test]
fn the_tag_model_never_contradicts_the_running_rustdoc() {
    let contradicted: Vec<String> = INFO_STRINGS
        .iter()
        .zip(run_by_rustdoc(INFO_STRINGS))
        .filter(|(info, run)| match reading(info) {
            Reading::Rust => !run,
            Reading::NotRust => *run,
            Reading::Unread => false,
        })
        .map(|(info, run)| format!("{info:?}: read as {:?}, run: {run}", reading(info)))
        .collect();
    assert_eq!(contradicted, Vec::<String>::new());
}

#[test]
fn the_doc_example_helpers_read_documents_as_rustdoc_does() {
    // What the model leaves unread: malformed strings, `#id` groups, an
    // empty, quoted or doubled `key=value`, `custom`.
    for info in [
        "rust,{key=}",
        "rust,{a=b=c}",
        "rust,{key=\"\"}",
        "rust title=\"a.rs\"",
        "rust,#x",
        "rust,a.b",
        "rust\u{a0}",
        "{.}",
        "{.a.b}",
        "{key=v.w}",
        "rust,custom",
        "rust{",
        "{.a",
        "rust}",
        "{#id}",
        "sh{.a}",
        "{.a}{",
    ] {
        assert_eq!(reading(info), Reading::Unread, "{info:?}");
    }
    // A run document may hold no unread info string, and no Rust block that
    // rustdoc skips; a block of another language is its own.
    let unrun = code_blocks(
        "```rust,custom\nlet a = 1;\n```\n\n```rust,sh,no_run\nlet b = 2;\n```\n\n```sh\nls\n```\n\n```rust,{key=v}\nlet c = 3;\n```\n",
    );
    assert_eq!(
        unrun_problems("e.md", &unrun),
        [
            "e.md:1: an info string this check does not read (`rust,custom`)",
            "e.md:5: a Rust block rustdoc does not run (`rust,sh,no_run`)",
        ]
    );
    // In a run document, a block rustdoc skips names a known language: a
    // typo of `rust` could be an example.
    let typos = code_blocks("```rsut\nlet a = 1;\n```\n\n```sh,text\nls\n```\n");
    assert_eq!(
        unrun_problems("t.md", &typos),
        [
            "t.md:1: a tag this check does not know (`rsut`): name `rust` or a language of OTHER_LANGUAGES"
        ]
    );
    // `rs` and `Rust` render as Rust on GitHub, and a misspelt attribute
    // reads as meant, but rustdoc skips them all.
    let skipped = code_blocks(
        "```rs\nlet a = 1;\n```\n\n```Rust\nlet b = 2;\n```\n\n```no-run\nlet c = 3;\n```\n\n```Ignore\nlet d = 4;\n```\n\n```should-panic\nlet e = 5;\n```\n",
    );
    assert_eq!(
        unrun_problems("g.md", &skipped),
        [
            "g.md:1: a Rust block rustdoc does not run (`rs`)",
            "g.md:5: a Rust block rustdoc does not run (`Rust`)",
            "g.md:9: a Rust block rustdoc does not run (`no-run`)",
            "g.md:13: a Rust block rustdoc does not run (`Ignore`)",
            "g.md:17: a Rust block rustdoc does not run (`should-panic`)",
        ]
    );
    // An unread block, or a Rust-tagged one rustdoc skips, counts as Rust
    // where no document runs it.
    assert_eq!(rust_blocks("```{#id}\nx\n```\n").len(), 1);
    assert_eq!(rust_blocks("```rs\nx\n```\n\n```sh\nls\n```\n").len(), 1);

    let markdown = "# Title\n\n```rust\nlet a = 1;\n```\n\n```sh\nls\n```\n\n~~~\n# let b = 2;\n~~~\n\nText:\n\n    let c = 3;\n\n- item\n\n  ```rust,ignore\n  #[test]\n  fn f() {}\n  ```\n";
    let blocks = rust_blocks(markdown);
    let at = |line: usize, info: &str, code: &str| Block {
        line,
        info: info.to_owned(),
        code: code.to_owned(),
    };
    assert_eq!(
        blocks,
        [
            at(3, "rust", "let a = 1;\n"),
            at(11, "", "# let b = 2;\n"),
            at(17, "", "let c = 3;\n"),
            at(21, "rust,ignore", "#[test]\nfn f() {}\n"),
        ]
    );
    // Every block, Rust or not, for the unsafe scan.
    assert_eq!(code_blocks(markdown).len(), 5);
    assert_eq!(
        hosted_problems("a.md", &blocks),
        [
            "a.md:21: a Rust block rustdoc does not run (`rust,ignore`)",
            "a.md:21: a `#[test]` function, which a doc test compiles out: #[test]",
        ]
    );
    // A `#[test]` in any spelling, hidden or not, is compiled out too, and a
    // `compile_fail` block passes whatever the API.
    let spelled = rust_blocks(
        "```\n# #[test]\n# fn f() {}\n```\n\n```compile_fail\n#[allow(dead_code)] #[ test ]\nfn g() {}\n#[core::prelude::v1::test]\nfn h() {}\n```\n\n```\nlet test = [1][0]; // not an attribute\n```\n",
    );
    assert_eq!(
        hosted_problems("b.md", &spelled),
        [
            "b.md:1: a `#[test]` function, which a doc test compiles out: #[test]",
            "b.md:6: a Rust block that passes whatever the API (`compile_fail`)",
            "b.md:6: a `#[test]` function, which a doc test compiles out: #[allow(dead_code)] #[ test ]",
            "b.md:6: a `#[test]` function, which a doc test compiles out: #[core::prelude::v1::test]",
        ]
    );
    // A package outside the default members, or with its doc tests off,
    // runs no document under `cargo test --locked`.
    let workspace = serde_json::json!({
        "workspace_members": ["a", "b"],
        "workspace_default_members": ["a"],
        "packages": [
            {"id": "a", "name": "x", "targets": [{"kind": ["lib"], "doctest": true}],
             "dependencies": [
                {"name": "y", "target": "cfg(windows)"},
                {"name": "serde", "target": "cfg(unix)"},
                {"name": "y", "target": null}
             ]},
            {"id": "b", "name": "y", "targets": [
                {"kind": ["lib"], "doctest": false},
                {"kind": ["test"], "doctest": false}
            ], "dependencies": []}
        ]
    });
    assert_eq!(
        doc_test_problems(&workspace, &["x", "y", "z"]),
        [
            "y: a workspace member that `cargo test --locked` does not build",
            "x: depends on y for `cfg(windows)` alone",
            "y: no default member of the workspace",
            "y: its library's doc tests are off",
            "z: no such package",
        ]
    );
    // A `test_harness` block is built with `--test`, so its `#[test]` runs;
    // `ignore-<target>` runs on some targets only.
    let harness = rust_blocks(
        "```rust,test_harness\n#[test]\nfn f() {}\n```\n\n```ignore-windows\nlet a = 1;\n```\n",
    );
    assert_eq!(
        hosted_problems("h.md", &harness),
        ["h.md:6: a Rust block rustdoc runs on some targets only (`ignore-windows`)"]
    );
    // Through `cfg_attr` too; `test` as a name or a cfg predicate is no
    // test attribute.
    let through = rust_blocks(
        "```\n#[cfg_attr(feature = \"verify\", test)]\nfn f() {}\n#![cfg_attr(all(), test, allow(dead_code))]\nfn g(test: u8) { h(1, test); }\n#[cfg_attr(test, allow(dead_code))]\nfn i() {}\n```\n",
    );
    assert_eq!(
        hosted_problems("f.md", &through),
        [
            "f.md:1: a `#[test]` function, which a doc test compiles out: #[cfg_attr(feature = \"verify\", test)]",
            "f.md:1: a `#[test]` function, which a doc test compiles out: #![cfg_attr(all(), test, allow(dead_code))]",
        ]
    );

    // The features a cfg names, in an item's attribute or a hidden line.
    assert_eq!(
        cfg_features(&compiled(
            "# #[cfg(all(feature = \"appx\", feature = \"verify\"))] {\nlet feature = \"x\";\n# }\n"
        )),
        Ok(vec!["appx".to_owned(), "verify".to_owned()])
    );
    let enabled = ["verify".to_owned()];
    assert_eq!(
        unset_features(
            "c.md:1",
            "#[cfg_attr(feature = \"verify\", cfg(feature = \"retreival\"))]\n#[cfg(feature = \"verify\")]\nstruct A;\n",
            &enabled
        ),
        ["c.md:1: `feature = \"retreival\"`, which `cargo test --locked` does not enable"]
    );
    // A predicate other than `all`, `any` and `feature` is not followed: a
    // doc test sets neither `test` nor `doctest`.
    for (cfg, word) in [
        ("#[cfg(not(feature = \"verify\"))]", "not"),
        ("# #[cfg(test)] {", "test"),
        ("#[cfg(doctest)]", "doctest"),
        ("#[cfg(all(feature = \"verify\", windows))]", "windows"),
        ("#[cfg_attr(test, doc = include_str!(\"x.md\"))]", "test"),
        ("#[cfg(false)]", "false"),
    ] {
        assert_eq!(
            unset_features("d.md:1", &compiled(cfg), &enabled),
            [format!(
                "d.md:1: line 1: `{word}` in a cfg, which this check does not follow"
            )],
            "{cfg}"
        );
    }
    assert_eq!(
        cfg_features("#[cfg(all(any(), feature = \"verify\"))]"),
        Err("line 1: `any()` in a cfg, which is never set".to_owned())
    );
    // A `cfg_attr`'s attributes are not its predicate; a `cfg` among them is
    // one of its own.
    assert_eq!(
        cfg_features(
            "#[cfg_attr(feature = \"verify\", doc = include_str!(\"x.md\"), cfg(feature = \"appx\"))]"
        ),
        Ok(vec!["verify".to_owned(), "appx".to_owned()])
    );

    // The doc-test module is declared at the top level, alone, as code.
    let declaration = "#[cfg(doctest)]\n#[path = \"tests/doc_examples.rs\"]\nmod doc_examples;\n";
    assert!(declares(declaration, declaration));
    assert!(declares(
        &format!("mod a;\n{declaration}fn f() {{}}\n"),
        declaration
    ));
    for library in [
        format!("mod a;\n#[cfg(feature = \"nope\")]\n{declaration}"),
        format!("/*\n{declaration}*/\n"),
        format!("mod a {{\n{declaration}}}\n"),
        format!("{declaration}#[cfg(test)]\nmod doc_examples;\n"),
        "#[cfg(doctest)]\nmod doc_examples;\n".to_owned(),
    ] {
        assert!(!declares(&library, declaration), "{library}");
    }

    let source = "#[cfg(doctest)]\n#[doc = include_str!(\"../../README.md\")]\npub struct A;\n#[doc = \"text\"]\n#[cfg_attr(doctest, doc = include_str!(\"x.md\"))]\npub struct B;\n";
    assert_eq!(included_documents(source), ["../../README.md", "x.md"]);
    assert_eq!(
        document_path("engine/src/tests/doc_examples.rs", "../../../README.md"),
        "README.md"
    );
    assert_eq!(
        document_path("src/tests/doc_examples.rs", "../../docs/testing.md"),
        "docs/testing.md"
    );
}

/// `docs/library.md`'s CRL-source migration example stands in for the
/// application's `check_public_http_url`, which the engine's doc test cannot
/// name, and the `rssig` package's doc test `CheckPublicHttpUrl` pins the
/// real function to a signature: the stand-in has that same signature, so
/// the example matches the function its text names.
#[test]
fn the_stand_in_for_check_public_http_url_has_the_pinned_signature() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let library = std::fs::read_to_string(root.join("docs/library.md")).unwrap();
    let stand_ins: Vec<&str> = library
        .lines()
        .filter_map(|line| line.strip_prefix("# fn check_public_http_url"))
        .collect();
    let [stand_in] = stand_ins[..] else {
        panic!("docs/library.md has {} stand-ins", stand_ins.len());
    };
    // `(_: &str) -> R { .. }` as the type `fn(&str) -> R`.
    let (signature, _) = stand_in.split_once(" {").unwrap();
    let stand_in = format!("fn{}", signature.replace("_: ", ""));
    let host = std::fs::read_to_string(root.join("src/tests/doc_examples.rs")).unwrap();
    let pinned: Vec<&str> = host
        .lines()
        .filter_map(|line| {
            line.strip_prefix("/// let _: ")?
                .strip_suffix(" = rssig::crl::check_public_http_url;")
        })
        .collect();
    assert_eq!(pinned, [stand_in.as_str()]);
}
