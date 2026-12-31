//! What documents name in the tree (TEST-T052): the names of code, the tests
//! of an entry's "Unit tests", lines of rssig's own source, and the kinds of
//! predicted difference.
//!
//! The documents are every Markdown file but the changelog, which says what
//! was, and the copies under `docs/rfc/`. A rename leaves a name stale in the
//! others, and no reader of one can tell.

use std::collections::{BTreeMap, BTreeSet};

use pulldown_cmark::{Event, Parser};

use crate::{
    forms::form_block,
    links::repository_paths,
    markdown_options,
    tasks::{read, root},
};

/// The names documents give that the tree's code does not hold: another
/// project's, or one rssig removed. One a line, `#` starting a comment; a
/// line ending in `*` takes every name that starts so.
const FOREIGN: &str = "tests/repository/foreign-names.txt";

/// This file, of which only the words after `fn` or `mod` are code.
const SELF: &str = "tests/repository/names.rs";

/// Where the tree's code is: what a name a document gives is looked for in,
/// Markdown, the fixtures and [`FOREIGN`] aside.
const CODE: [&str; 11] = [
    "engine/",
    "src/",
    "tests/",
    "fuzz/",
    "limbo/",
    "pkits/",
    "references/",
    "scripts/",
    ".github/",
    "Makefile",
    "Cargo.toml",
];

/// The names that mark a citation of a source path outside `engine/` as
/// another project's when one stands before it on its line, as a word of its
/// own. A project the documents come to cite is added here.
const REFERENCES: [&str; 18] = [
    "webpki",
    "OpenSSL",
    "BoringSSL",
    "Bouncy Castle",
    "bc-java",
    "osslsigncode",
    "jsign",
    "relic",
    "rsa ",
    "x509-cert",
    "aws-lc",
    "authenticode-rs",
    "rsigncode",
    "pe-sign",
    "const-oid",
    "roxmltree",
    "der ",
    "`der`",
];

/// The words of `text`: its runs of letters, digits and `_`.
pub(crate) fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|word| !word.is_empty())
}

/// Whether the document at `path` says how things are now.
fn says_how_things_are(path: &str) -> bool {
    path != "CHANGELOG.md" && !path.starts_with("docs/rfc/")
}

/// Every Markdown file that says how things are now, as (path, text).
fn documents() -> Vec<(String, String)> {
    repository_paths(root())
        .into_iter()
        .filter(|path| path.ends_with(".md") && says_how_things_are(path))
        .map(|path| {
            let text = read(&path);
            (path, text)
        })
        .collect()
}

/// Every word of the tree's code, and every file's name without its
/// extension (a fuzz target is named by its file).
fn code_words() -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for path in repository_paths(root()) {
        let name = path.rsplit('/').next().unwrap_or(&path);
        found.insert(name.split('.').next().unwrap_or(name).to_owned());
        if !CODE.iter().any(|at| path.starts_with(at))
            || path.ends_with(".md")
            || path.starts_with("tests/fixtures/")
            || path == FOREIGN
        {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(root().join(&path)) {
            if path == SELF {
                found.extend(definitions(&text).into_iter().map(str::to_owned));
            } else {
                found.extend(words(&text).map(str::to_owned));
            }
        }
    }
    found
}

/// Whether `word` is written as Rust writes a name that no sentence would:
/// `snake_case`, `SCREAMING_CASE` or a `CamelCase` of two words or more. A
/// name of one word, or in another language's casing, is not read.
fn is_shaped(word: &str) -> bool {
    let parts: Vec<&str> = word.split('_').collect();
    let joined = parts.len() > 1 && parts.iter().all(|part| !part.is_empty());
    let all = |f: fn(char) -> bool| word.chars().all(|c| f(c) || c.is_ascii_digit() || c == '_');
    let starts = word.starts_with(|c: char| c.is_ascii_alphabetic());
    let camel = word.starts_with(|c: char| c.is_ascii_uppercase())
        && word.chars().all(|c| c.is_ascii_alphanumeric())
        && word.chars().skip(1).any(|c| c.is_ascii_uppercase())
        && word
            .as_bytes()
            .windows(2)
            .all(|pair| !pair[0].is_ascii_uppercase() || !pair[1].is_ascii_uppercase());
    starts
        && (camel
            || (joined && (all(|c| c.is_ascii_lowercase()) || all(|c| c.is_ascii_uppercase()))))
}

/// Adds the names of code that `span`, a code span's text with `after`
/// following it, gives: a span that is a name or a path of names (`a::b`), or
/// a call of one (`b()`, `b(x)`), each part of it shaped as [`is_shaped`]
/// says. A span marked "(new)" right after names what a task adds.
fn add_names(span: &str, after: &str, found: &mut BTreeSet<String>) {
    if after.trim_start().starts_with("(new)") {
        return;
    }
    let called = match span.split_once('(') {
        Some((head, _)) if span.ends_with(')') => head,
        _ => span,
    };
    let parts: Vec<&str> = called.split("::").collect();
    if parts
        .iter()
        .all(|part| !part.is_empty() && words(part).eq([*part]))
    {
        found.extend(
            parts
                .into_iter()
                .filter(|part| is_shaped(part))
                .map(str::to_owned),
        );
    }
}

/// The names of code that the document at `path` gives: those of its code
/// spans, and, in a task document, of the spans of its task form, a YAML
/// block whose backticks Markdown does not read.
fn named(path: &str, text: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for (event, range) in Parser::new_ext(text, markdown_options()).into_offset_iter() {
        if let Event::Code(span) = event {
            add_names(&span, &text[range.end..], &mut found);
        }
    }
    let task = path.starts_with("docs/tasks/");
    if let Some(Ok(scope)) = form_block(text).filter(|_| task) {
        let parts: Vec<&str> = scope.split('`').collect();
        for at in (1..parts.len()).step_by(2) {
            add_names(
                parts[at],
                parts.get(at + 1).copied().unwrap_or(""),
                &mut found,
            );
        }
    }
    found
}

/// Markdown reads no code span inside a block of code.
#[test]
fn the_names_of_a_task_form_are_read_in_a_task_document_alone() {
    let text = "`a_name`\n\n## Task form\n\n```yaml\ngoal: \"`b_name`, not `c_name` (new)\"\n```\n";
    let names = |path: &str| named(path, text).into_iter().collect::<Vec<_>>();
    assert_eq!(names("docs/tasks/crl-t001.md"), ["a_name", "b_name"]);
    assert_eq!(names("docs/crl.md"), ["a_name"]);
}

/// The lines of `list` that take names: each without its `#` comment.
fn listed_lines(list: &str) -> Vec<&str> {
    list.lines()
        .map(|line| line.split('#').next().unwrap_or(line).trim())
        .filter(|line| !line.is_empty())
        .collect()
}

/// What is wrong with the names `documents` give, held against the words of
/// the tree's code and the listed names: a name in neither, and a line of the
/// list that no document gives. A listed name the code comes to hold, as in a
/// comment, is no fault.
fn name_problems(
    documents: &[(String, String)],
    code: &BTreeSet<String>,
    list: &str,
) -> Vec<String> {
    let listed = listed_lines(list);
    let mut used = BTreeSet::new();
    let mut problems = Vec::new();
    for (path, text) in documents {
        for name in named(path, text) {
            let line = listed.iter().find(|line| match line.strip_suffix('*') {
                Some(start) => name.starts_with(start),
                None => name == **line,
            });
            match line {
                Some(line) => {
                    used.insert(*line);
                }
                None if !code.contains(&name) => problems.push(format!(
                    "{path} names `{name}`, which the code does not hold: name what it is \
                     called now, mark a name a task adds \"(new)\", or list another project's \
                     in {FOREIGN}"
                )),
                None => {}
            }
        }
    }
    problems.extend(
        listed
            .iter()
            .filter(|line| !used.contains(*line))
            .map(|line| format!("{FOREIGN} lists {line}, which no document gives")),
    );
    problems
}

#[test]
fn every_name_of_code_a_document_gives_is_in_the_code_or_listed() {
    let documents = documents();
    let given: BTreeSet<String> = documents
        .iter()
        .flat_map(|(path, text)| named(path, text))
        .collect();
    // A scan that read nothing would pass.
    assert!(given.len() > 500, "{}", given.len());
    let problems = name_problems(&documents, &code_words(), &read(FOREIGN));
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn a_stale_name_and_an_unneeded_listed_name_are_reported() {
    let code: BTreeSet<String> = ["read_it", "Reader", "MAX_BYTES"].map(str::to_owned).into();
    let one = |text: &str| vec![("docs/x.md".to_owned(), text.to_owned())];
    let good = "`read_it`, `Reader::read_it()`, `MAX_BYTES`, `X509_cmp`, `getCrls`, \
                `Logger`, `HEAD`, `cargo test`, `a-b`, `write_it` (new), \
                ``openssl_call``, `EXFLAG_SS`\n\n```\n`gone_name`\n```\n";
    let list = "# another's\nopenssl_call # why\nEXFLAG_*\n";
    assert_eq!(name_problems(&one(good), &code, list), Vec::<String>::new());
    for (text, name) in [
        ("`read_its`", "read_its"),
        ("`Reader::write_it`", "write_it"),
        ("`GoneReader`", "GoneReader"),
        ("`MAX_OCTETS`", "MAX_OCTETS"),
        ("`gone_name()`", "gone_name"),
        ("`rssig::gone_name`", "gone_name"),
        ("`gone_name(cert, now)`", "gone_name"),
    ] {
        let found = name_problems(&one(&format!("{good} {text}")), &code, list);
        assert!(
            found.len() == 1 && found[0].contains(&format!("names `{name}`")),
            "{text}: {found:?}"
        );
    }
    // A listed name that a comment of the code comes to hold is no fault.
    let in_code = format!("{list}read_it\n");
    assert_eq!(
        name_problems(&one(good), &code, &in_code),
        Vec::<String>::new()
    );
    // What this file only spells in a test's input is no code.
    assert!(!code_words().contains("gone_name"));
    // A task form's spans are read, a planned name of one marked.
    let block = |span: &str| format!("{good}\n## Task form\n\n```yaml\nx: \"{span}\"\n```\n");
    let scope = |span: &str| vec![("docs/tasks/x-t001.md".to_owned(), block(span))];
    // The same block elsewhere, as in the template of a skill, is not read.
    assert_eq!(
        name_problems(&one(&block("`gone_name`")), &code, list),
        Vec::<String>::new()
    );
    assert_eq!(
        name_problems(&scope("`gone_name` (new)"), &code, list),
        Vec::<String>::new()
    );
    let found = name_problems(&scope("`gone_name`"), &code, list);
    assert!(
        found.len() == 1 && found[0].contains("names `gone_name`"),
        "{found:?}"
    );
    for line in ["unused_name", "PEM_*"] {
        let found = name_problems(&one(good), &code, &format!("{list}{line}\n"));
        assert!(
            found.len() == 1 && found[0].contains(&format!("lists {line}")),
            "{line}: {found:?}"
        );
    }
    assert!(!says_how_things_are("CHANGELOG.md"));
    assert!(!says_how_things_are("docs/rfc/rfc.md"));
    for path in [
        "docs/tasks/x-t001.md",
        "docs/x.md",
        ".claude/skills/x/SKILL.md",
    ] {
        assert!(says_how_things_are(path), "{path}");
    }
}

/// The lines of `list` ending in `*` that take a name `source` defines: the
/// list would pass that name after a rename.
fn prefixes_taking<'a>(list: &'a str, source: &str) -> Vec<&'a str> {
    let found: Vec<&str> = words(source).collect();
    listed_lines(list)
        .into_iter()
        .filter(|line| {
            line.strip_suffix('*').is_some_and(|start| {
                found.windows(2).any(|pair| {
                    ["const", "static", "fn", "struct", "enum"].contains(&pair[0])
                        && pair[1].starts_with(start)
                })
            })
        })
        .collect()
}

#[test]
fn no_listed_prefix_takes_a_name_rssig_defines() {
    let source = "const CMS_TIMESTAMP: u8 = 0;";
    assert_eq!(
        prefixes_taking("CMS_*\nCMS_R_*\nCMS_TIMESTAMP", source),
        ["CMS_*"]
    );
    assert_eq!(prefixes_taking(" CMS_* # why", source), ["CMS_*"]);
    let list = read(FOREIGN);
    for path in repository_paths(root()) {
        if (path.starts_with("engine/") || path.starts_with("src/")) && path.ends_with(".rs") {
            let taking = prefixes_taking(&list, &read(&path));
            assert!(
                taking.is_empty(),
                "{path} defines a name that {taking:?} takes"
            );
        }
    }
}

/// The tails of each of `paths`: the path and every path that ends it at a
/// `/`.
fn tails(paths: &[String]) -> BTreeSet<&str> {
    paths
        .iter()
        .flat_map(|path| {
            std::iter::once(path.as_str())
                .chain(path.match_indices('/').map(|(at, _)| &path[at + 1..]))
        })
        .collect()
}

/// The citations in `line` of a line of one of rssig's own Rust files, whose
/// [`tails`] are `own`: a path followed by `:N`, `#LN`, `~N` or "line N", a comma, a
/// parenthesis or "at" allowed between, on `line` or at the start of `next`.
/// A path under `engine/` is rssig's; another is, unless a reference is named
/// before it on the line with no "rssig" after that name.
fn cited_lines(line: &str, next: &str, own: &BTreeSet<&str>) -> Vec<String> {
    let text = format!("{line} {}", next.trim_start());
    let in_path = |c: char| c.is_ascii_alphanumeric() || "_-./".contains(c);
    let mut cited = Vec::new();
    for (at, _) in text.match_indices(".rs").filter(|(at, _)| *at < line.len()) {
        let end = at + ".rs".len();
        let start = text[..at].rfind(|c| !in_path(c)).map_or(0, |found| {
            found + text[found..].chars().next().map_or(1, char::len_utf8)
        });
        let mut path = &text[start..end];
        while let Some(rest) = path.strip_prefix("../").or_else(|| path.strip_prefix("./")) {
            path = rest;
        }
        let rest = text[end..].trim_start_matches('`');
        let rest = [",", " (", " at"]
            .iter()
            .find_map(|joint| rest.strip_prefix(joint))
            .unwrap_or(rest);
        let number = [
            ":", "#L", " ~", " line ", " lines ", "line ", "lines ", "`:", " `:",
        ]
        .iter()
        .any(|before| {
            rest.strip_prefix(before)
                .is_some_and(|n| n.starts_with(|c: char| c.is_ascii_digit()))
        });
        let before = &line[..start];
        let starts_a_word =
            |at: usize| !before[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_');
        let reference = REFERENCES
            .iter()
            .flat_map(|name| before.match_indices(name))
            .filter(|(at, _)| starts_a_word(*at))
            .map(|(at, name)| at + name.len())
            .max();
        let another = !path.starts_with("engine/")
            && reference.is_some_and(|from| !words(&before[from..]).any(|word| word == "rssig"));
        if number && own.contains(path) && !another {
            cited.push(path.to_owned());
        }
    }
    cited
}

#[test]
fn no_document_cites_a_line_of_rssigs_own_source() {
    let sources: Vec<String> = repository_paths(root())
        .into_iter()
        .filter(|path| path.ends_with(".rs") && !path.starts_with("tests/fixtures/"))
        .collect();
    let mut problems = Vec::new();
    let documents = documents();
    let own = tails(&sources);
    for (path, text) in &documents {
        let lines: Vec<&str> = text.lines().collect();
        for (number, line) in lines.iter().enumerate() {
            let next = lines.get(number + 1).copied().unwrap_or("");
            problems.extend(cited_lines(line, next, &own).iter().map(|cited| {
                format!(
                    "{path}:{} cites a line of {cited}: name the function, which does not \
                     move (another project's path goes after its name on the line, with no \
                     \"rssig\" between; a project not in REFERENCES of {SELF} is added there)",
                    number + 1
                )
            }));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert!(sources.len() > 50 && !documents.is_empty());
}

#[test]
fn a_cited_line_is_read_in_each_form() {
    let sources = [
        "engine/src/trust.rs",
        "engine/src/trust/rssig_path/cert.rs",
        "src/trust.rs",
    ]
    .map(str::to_owned);
    let own = tails(&sources);
    for line in [
        "`engine/src/trust.rs:12`",
        "`engine/src/trust.rs:12-20`",
        "`trust.rs`:3425",
        "`trust.rs` ~2482-2502",
        "trust.rs line 5",
        "`rssig_path/cert.rs` lines 5 to 9",
        "[x](../engine/src/trust.rs#L5)",
        "`trust.rs` (line 3267)",
        "`engine/src/trust.rs`, line 3267",
        "`engine/src/trust.rs`, lines 3267 to 3270",
        "`engine/src/trust.rs` at `:3267`",
        "`engine/src/trust.rs` (`:709-716`)",
        "webpki refuses it; rssig checks it in `trust.rs:3267`",
        "webpki does, see `engine/src/trust.rs:1`",
        "under `trust.rs:1`",
        "(é`trust.rs:1`)",
        "webpki does; `engine/src/trust.rs:1`",
        "`cert.rs:290` of webpki",
    ] {
        assert_eq!(cited_lines(line, "", &own).len(), 1, "{line}");
    }
    // A number that the next line starts with, counted once.
    let path = "see `engine/src/trust.rs`,";
    let number = "  line 3267 for it";
    assert_eq!(cited_lines(path, number, &own).len(), 1);
    assert!(cited_lines(number, "", &own).is_empty());
    assert!(cited_lines("see", "`trust.rs:1`", &own).is_empty());
    for line in [
        "`engine/src/trust.rs` (`evaluate_crls`)",
        "`engine/src/trust.rs`: 12 lines",
        "`src/gone.rs:12`",
        "`xtrust.rs:12`",
        "webpki 0.103.16 `cert.rs:290`",
        "webpki `src/cert.rs:1`",
        "`trust.rsx:1`",
        "authenticode-rs `src/trust.rs:3`",
        "the `der` crate's `trust.rs:3`",
        "der 0.7.9 `src/trust.rs:3`",
        "relic `src/trust.rs:3`, as rssig does",
        "OpenSSL, unlike rssig; webpki `trust.rs:3`",
    ] {
        assert_eq!(cited_lines(line, "", &own), Vec::<String>::new(), "{line}");
    }
}

/// The functions and modules `source` defines.
fn definitions(source: &str) -> BTreeSet<&str> {
    let found: Vec<&str> = words(source).collect();
    found
        .windows(2)
        .filter(|pair| pair[0] == "fn" || pair[0] == "mod")
        .map(|pair| pair[1])
        .collect()
}

/// The "Unit tests" fields of the entries in `text`, each with its entry.
fn unit_test_fields(text: &str) -> Vec<(&str, String)> {
    let mut fields = Vec::new();
    let mut entry = "";
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if let Some(heading) = line.strip_prefix("### ") {
            entry = heading.split(':').next().unwrap_or(heading);
        }
        let Some(first) = line.strip_prefix("- **Unit tests:**") else {
            continue;
        };
        let mut field = first.to_owned();
        while let Some(next) = lines.next_if(|l| l.starts_with("  ")) {
            field.push(' ');
            field.push_str(next.trim());
        }
        fields.push((entry, field));
    }
    fields
}

/// The lines of `text` that label an entry's test field "Unit test", or put
/// the colon outside the bold, which [`unit_test_fields`] would not read.
fn mislabelled_fields(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| {
            line.strip_prefix("- **Unit test")
                .is_some_and(|rest| [":**", "**:", "s**:"].iter().any(|l| rest.starts_with(l)))
        })
        .collect()
}

/// What is wrong with one "Unit tests" field. Each code span outside
/// parentheses that is written as a test is (`snake_case`, with or without a
/// path) is a `fn` or `mod` of one of the `.rs` files the field names, inside
/// parentheses or not; `source` reads one. A field that names a file names a
/// test outside parentheses, unless it takes them all as "those of" the file.
fn unit_test_problems(field: &str, source: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    let mut names = Vec::new();
    let mut files = Vec::new();
    let mut depth = 0_i32;
    for (at, part) in field.split('`').enumerate() {
        if at % 2 == 0 {
            // A `)` that closes nothing, as after a list's letter, opens no
            // room below the text outside parentheses.
            for c in part.chars() {
                match c {
                    '(' => depth += 1,
                    ')' => depth = (depth - 1).max(0),
                    _ => {}
                }
            }
        } else if part.ends_with(".rs") {
            files.push(part);
        } else if depth == 0 {
            let name = part.rsplit("::").next().unwrap_or(part);
            if name.contains('_') && is_shaped(name) && name == name.to_ascii_lowercase() {
                names.push(name);
            }
        }
    }
    let mut problems = Vec::new();
    if names.is_empty() && !files.is_empty() && !field.trim_start().starts_with("those of ") {
        problems.push("names a file and no test outside parentheses".to_owned());
    }
    let mut sources = Vec::new();
    for file in files {
        match source(file) {
            Some(text) => sources.push(text),
            None => problems.push(format!("`{file}` is no file of the tree")),
        }
    }
    let defined: BTreeSet<&str> = sources.iter().flat_map(|s| definitions(s)).collect();
    problems.extend(
        names
            .iter()
            .filter(|name| !defined.contains(*name))
            .map(|name| format!("`{name}` is in none of the files the field names")),
    );
    problems
}

#[test]
fn every_unit_test_an_entry_names_is_in_a_file_it_names() {
    let mut problems = Vec::new();
    let mut fields = 0;
    let source = |path: &str| std::fs::read_to_string(root().join(path)).ok();
    for path in repository_paths(root()) {
        if !path.starts_with("docs/") || path.matches('/').count() != 1 || !path.ends_with(".md") {
            continue;
        }
        let text = read(&path);
        problems.extend(
            mislabelled_fields(&text)
                .iter()
                .map(|line| format!("{path} labels a field other than \"Unit tests:\": {line}")),
        );
        for (entry, field) in unit_test_fields(&text) {
            fields += 1;
            problems.extend(
                unit_test_problems(&field, &source)
                    .iter()
                    .map(|problem| format!("{path}, {entry}, \"Unit tests\": {problem}")),
            );
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert!(fields > 50, "{fields}");
}

#[test]
fn a_missing_renamed_or_unplaced_unit_test_is_reported() {
    let source = |path: &str| {
        (path == "a.rs").then(|| "fn read_it() {}\nmod reads_all {}\n// gone_it\n".to_owned())
    };
    let text = "### X-001: A rule\n\n- **Unit tests:** `read_it` and\n  `m::reads_all` in \
                `a.rs` (`not_a_test`, the `other_word`), `--flag`, `Some::Variant`.\n\
                - **Note:** `left_out`.\n";
    for label in [
        "- **Unit test:** `x`",
        "- **Unit test**: `x`",
        "- **Unit tests**: `x`",
    ] {
        assert_eq!(mislabelled_fields(label), [label]);
    }
    assert!(mislabelled_fields(text).is_empty());
    assert!(mislabelled_fields("- **Unit tests** and **Note**, where").is_empty());
    let fields = unit_test_fields(text);
    assert_eq!(fields.len(), 1);
    assert_eq!(fields[0].0, "X-001");
    assert_eq!(
        unit_test_problems(&fields[0].1, &source),
        Vec::<String>::new()
    );
    assert_eq!(
        unit_test_problems(" those of `a.rs`: what a failure holds", &source),
        Vec::<String>::new()
    );
    for (field, problem) in [
        ("`read_its` (`a.rs`)", "`read_its` is in none"),
        ("`gone_it` (`a.rs`)", "`gone_it` is in none"),
        ("`read_it`", "`read_it` is in none"),
        ("`a.rs` (`read_its`)", "names a file and no test"),
        ("`read_it`, b) `read_its` (`a.rs`)", "`read_its` is in none"),
        ("`read_it` (`a.rs`, `b.rs`)", "`b.rs` is no file"),
    ] {
        let found = unit_test_problems(field, &source);
        assert!(
            found.len() == 1 && found[0].contains(problem),
            "{field}: {found:?}"
        );
    }
}

/// The variants of each enum named `PredictedDifference` that `source`
/// declares.
fn predicted_differences(source: &str) -> Vec<String> {
    let file = syn::parse_file(source).expect("an engine source is Rust");
    file.items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Enum(found) if found.ident == "PredictedDifference" => Some(found),
            _ => None,
        })
        .flat_map(|found| found.variants.iter().map(|v| v.ident.to_string()))
        .collect()
}

/// The variants of `variants` that each document of `documents` leaves
/// unnamed.
fn unnamed(variants: &[String], documents: &BTreeMap<&str, String>) -> Vec<String> {
    let mut problems = Vec::new();
    for (path, text) in documents {
        let given: BTreeSet<&str> = words(text).collect();
        problems.extend(
            variants
                .iter()
                .filter(|variant| !given.contains(variant.as_str()))
                .map(|variant| {
                    format!("{path} does not name the predicted difference `{variant}`")
                }),
        );
    }
    problems
}

#[test]
fn every_predicted_difference_is_named_in_the_glossary_and_testing_md() {
    let mut variants = Vec::new();
    let mut declared_in = 0;
    for path in repository_paths(root()) {
        if path.starts_with("engine/src/") && path.ends_with(".rs") {
            let found = predicted_differences(&read(&path));
            declared_in += usize::from(!found.is_empty());
            variants.extend(found);
        }
    }
    // The path differential, the CRL differential and the cross-check each
    // declare one.
    assert!(
        declared_in >= 3 && variants.len() >= 15,
        "{declared_in} {variants:?}"
    );
    let documents = ["docs/glossary.md", "docs/testing.md"]
        .map(|path| (path, read(path)))
        .into();
    let problems = unnamed(&variants, &documents);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn an_unnamed_predicted_difference_is_reported() {
    let variants =
        predicted_differences("enum PredictedDifference { One, Two(u8) }\nenum Other { Three }\n");
    assert_eq!(variants, ["One", "Two"]);
    let documents = [
        ("a.md", "`One`, Two".to_owned()),
        ("b.md", "One Twofold".to_owned()),
    ]
    .into();
    assert_eq!(
        unnamed(&variants, &documents),
        ["b.md does not name the predicted difference `Two`"]
    );
}
