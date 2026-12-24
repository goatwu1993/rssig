//! The harness's version (docs/harness.md), and the words a skill or a
//! document quotes from AGENTS.md and docs/testing.md.

use crate::{
    markdown_options,
    tasks::{read, root},
};

/// What is wrong with the harness's version (docs/glossary.md, "harness
/// version"): the first line under the title of `harness` gives it and links
/// the history page, no later line gives one, and the headings under "##
/// Versions" in `history` are numbered from 1 with none left out or repeated,
/// the last being it, with no numbered one outside that section.
fn version_problems(harness: &str, history: &str) -> Vec<String> {
    let numbered = |text: &str| text.starts_with(|first: char| first.is_ascii_digit());
    let mut under_title = harness.lines().skip(1).skip_while(|line| line.is_empty());
    let first = under_title.next();
    let Some(stated) = first
        .filter(|line| line.contains("](harness-history.md)"))
        .and_then(|line| line.strip_prefix("Version ")?.split_once(' '))
        .and_then(|(number, _)| number.parse::<usize>().ok())
    else {
        return vec![format!(
            "docs/harness.md gives no \"Version <number>\" line that links its history: {first:?}"
        )];
    };
    let mut problems: Vec<String> = under_title
        .filter(|line| line.strip_prefix("Version ").is_some_and(numbered))
        .map(|line| format!("docs/harness.md has a second version line: {line:?}"))
        .collect();
    let (mut versions, mut headings) = (false, Vec::new());
    for line in history.lines() {
        if let Some(section) = line.strip_prefix("## ") {
            versions = section == "Versions";
        } else if let Some(heading) = line.strip_prefix("### ") {
            if versions {
                headings.push(heading);
            } else if numbered(heading) {
                problems.push(format!("{heading:?} is headed outside \"Versions\""));
            }
        }
    }
    problems.extend(
        (1..)
            .zip(&headings)
            .filter(|(number, heading)| !heading.starts_with(&format!("{number}: ")))
            .map(|(number, heading)| format!("version {number} is headed {heading:?}")),
    );
    if headings.len() != stated {
        problems.push(format!(
            "docs/harness.md gives version {stated} and the history has {} versions",
            headings.len()
        ));
    }
    problems
}

#[test]
fn the_harness_version_is_the_history_pages_last() {
    let problems = version_problems(&read("docs/harness.md"), &read("docs/harness-history.md"));
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn a_harness_version_that_disagrees_with_its_history_is_named() {
    let line = "# The harness\n\nVersion 2 of it; [history](harness-history.md).\n\nProse.\n";
    let history = "## Versions\n\n### 1: a (d)\n\n### 2: b (d)\n\n## After\n\n### Not one\n";
    assert_eq!(version_problems(line, history), Vec::<String>::new());
    let differs = |harness: &str, history: &str, named: &[&str]| {
        let found = version_problems(harness, history);
        assert!(
            found.len() == named.len() && found.iter().zip(named).all(|(f, n)| f.contains(n)),
            "{harness:?} {history:?}: {found:?}"
        );
    };
    // The line and the history differ, each way.
    let more = line.replace("Version 2", "Version 3");
    differs(&more, history, &["gives version 3 and the history has 2"]);
    let fewer = line.replace("Version 2", "Version 1");
    differs(&fewer, history, &["gives version 1 and the history has 2"]);
    // No line, a line with no number, one with no link, one that is not first
    // under the title, and a second line.
    for harness in [
        "# The harness\n\nHow work\n".to_owned(),
        line.replace("Version 2", "Version two"),
        line.replace("harness-history.md", "x.md"),
        line.replace(
            "[history](harness-history.md)",
            "[harness-history.md](x.md)",
        ),
        line.replace("Version 2", "Prose.\n\nVersion 2"),
    ] {
        differs(&harness, history, &["gives no \"Version <number>\" line"]);
    }
    let twice = line.replace("Prose.", "Version 3 of it.");
    differs(&twice, history, &["has a second version line"]);
    // A heading with no colon, a number repeated, one left out, one headed
    // outside "Versions" (with a colon, without, and under a longer name),
    // and no "Versions" section.
    let no_colon = history.replace("### 2: b", "### 2 b");
    differs(line, &no_colon, &["version 2 is headed \"2 b (d)\""]);
    let repeated = history.replace("### 2", "### 1");
    differs(line, &repeated, &["version 2 is headed \"1: b (d)\""]);
    let left_out = history.replace("### 1", "### 3");
    differs(line, &left_out, &["version 1 is headed \"3: a (d)\""]);
    let outside = history.replace("### Not one", "### 3: c (d)");
    differs(line, &outside, &["\"3: c (d)\" is headed outside"]);
    let outside_no_colon = history.replace("### Not one", "### 3 c (d)");
    differs(line, &outside_no_colon, &["\"3 c (d)\" is headed outside"]);
    let longer_name = history.replace(
        "## After\n\n### Not one",
        "## Versions of x\n\n### 3: c (d)",
    );
    differs(line, &longer_name, &["\"3: c (d)\" is headed outside"]);
    let none = history.replace("## Versions", "## Past");
    differs(
        line,
        &none,
        &["\"1: a (d)\"", "\"2: b (d)\"", "the history has 0 versions"],
    );
}

/// The documents a skill or a document under `docs/` quotes by name, each
/// with the name it is cited by: `AGENTS.md, "Ask the owner first"`,
/// `docs/testing.md "Development cycle"`.
const QUOTED: [(&str, &str); 2] = [
    ("AGENTS.md", "AGENTS.md"),
    ("docs/testing.md", "testing.md"),
];

/// `text` on one line: each run of white space one space, and a quotation
/// mark escaped inside a YAML string plain.
fn flat(text: &str) -> String {
    text.replace("\\\"", "\"")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The words `text` (already [`flat`]) quotes right after naming `name`:
/// `name "words"`, `name, "words"`, `name: "words"`, `name section "words"`,
/// `name ("words")`, `name's "words"`, the name possibly in backticks or the
/// text of a link; and each further quotation joined to that one by a comma,
/// "and" or "or".
fn quoted_after<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
    let quotation = |rest: &'a str| rest.strip_prefix('"').and_then(|r| r.split_once('"'));
    let mut quoted = Vec::new();
    for (at, _) in text.match_indices(name) {
        let mut rest = &text[at + name.len()..];
        rest = rest.trim_start_matches('`');
        if let Some(link) = rest.strip_prefix("](") {
            let Some((_, after)) = link.split_once(')') else {
                continue;
            };
            rest = after;
        }
        for optional in ["'s", ",", ":", " section", " ", "("] {
            rest = rest.strip_prefix(optional).unwrap_or(rest);
        }
        let Some((words, mut rest)) = quotation(rest) else {
            continue;
        };
        quoted.push(words);
        // One that goes on "in" or "of" is taken for another document's and
        // not read here; `quoted_before` reads it where that document is
        // AGENTS.md or testing.md.
        while let Some((words, after)) = [", and ", ", or ", " and ", " or ", ", "]
            .iter()
            .find_map(|join| rest.strip_prefix(join).and_then(quotation))
            .filter(|(_, after)| {
                let after = [" rule", " section", " bullet"]
                    .iter()
                    .find_map(|word| after.strip_prefix(word))
                    .unwrap_or(after);
                !after.starts_with(" in ") && !after.starts_with(" of ")
            })
        {
            quoted.push(words);
            rest = after;
        }
    }
    quoted
}

/// The words `text` (already [`flat`]) quotes before naming `name`:
/// `"words" in name`, `"words" of name`, `"words" section of name`, with
/// "rule" or "bullet" for "section" and "the" before the name.
fn quoted_before<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
    text.match_indices(name)
        .filter_map(|(at, _)| {
            // The backtick, bracket and directory the name may be written
            // with.
            let before = text[..at].trim_end_matches(|c: char| {
                c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '`' | '[')
            });
            let before = before.strip_suffix(' ')?;
            let before = before.strip_suffix(" the").unwrap_or(before);
            let before = before
                .strip_suffix(" of")
                .or_else(|| before.strip_suffix(" in"))?;
            let before = [" rule", " section", " bullet"]
                .iter()
                .find_map(|word| before.strip_suffix(word))
                .unwrap_or(before);
            let (_, words) = before.strip_suffix('"')?.rsplit_once('"')?;
            Some(words)
        })
        .collect()
}

/// `text` without its code spans that hold a quotation mark: such a span
/// shows how a citation is written, or what a command prints, and cites
/// nothing. A code block is kept.
fn without_quoting_code(text: &str) -> String {
    use pulldown_cmark::{Event, Parser};
    let mut kept = String::new();
    let mut from = 0;
    for (event, range) in Parser::new_ext(text, markdown_options()).into_offset_iter() {
        if matches!(event, Event::Code(code) if code.contains('"')) {
            kept.push_str(&text[from..range.start]);
            kept.push_str("``");
            from = range.end;
        }
    }
    kept.push_str(&text[from..]);
    kept
}

/// The text each block of `source` starts with, in lower case: each heading,
/// paragraph, list item and table cell, as a reader sees it.
fn openings(source: &str) -> Vec<String> {
    use pulldown_cmark::{Event, Parser, Tag, TagEnd};
    let mut blocks: Vec<String> = Vec::new();
    let mut open = false;
    for event in Parser::new_ext(source, markdown_options()) {
        match event {
            Event::Start(Tag::Paragraph | Tag::Heading { .. } | Tag::Item | Tag::TableCell) => {
                blocks.push(String::new());
                open = true;
            }
            Event::End(
                TagEnd::Paragraph | TagEnd::Heading(_) | TagEnd::Item | TagEnd::TableCell,
            ) => open = false,
            Event::Text(text) | Event::Code(text) => {
                if let Some(block) = blocks.last_mut().filter(|_| open) {
                    block.push_str(&text);
                }
            }
            Event::SoftBreak | Event::HardBreak => {
                if let Some(block) = blocks.last_mut().filter(|_| open) {
                    block.push(' ');
                }
            }
            _ => {}
        }
    }
    blocks.iter().map(|b| flat(b).to_lowercase()).collect()
}

/// The words `text` quotes from the document named `name` that `source`, that
/// document, does not hold as quoted, and how many quotations were read.
///
/// Quoted words are in the document in any case (a heading's words are among
/// its words). A quotation of one or two words also starts a heading,
/// paragraph, item or cell, since a word or two of a section that moved are
/// often left in the text.
fn quotations_not_in(text: &str, name: &str, source: &str) -> (Vec<String>, usize) {
    let body = flat(source).to_lowercase();
    let starts = openings(source);
    let text = flat(&without_quoting_code(text));
    let mut quoted = quoted_after(&text, name);
    quoted.extend(quoted_before(&text, name));
    let missing = quoted
        .iter()
        .filter(|words| {
            let words = words.to_lowercase();
            let short = words.split(' ').count() <= 2;
            let opens = || {
                starts.iter().any(|block| {
                    block
                        .strip_prefix(&words)
                        .is_some_and(|rest| !rest.starts_with(char::is_alphanumeric))
                })
            };
            !body.contains(&words) || (short && !opens())
        })
        .map(|words| (*words).to_owned())
        .collect();
    (missing, quoted.len())
}

/// Every Markdown file under `dir`, as (path from the root, text).
fn markdown_under(dir: &str, found: &mut Vec<(String, String)>) {
    let mut names: Vec<String> = std::fs::read_dir(root().join(dir))
        .unwrap_or_else(|error| panic!("{dir} is read: {error}"))
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    for name in names {
        let path = format!("{dir}/{name}");
        if root().join(&path).is_dir() {
            markdown_under(&path, found);
        } else if name.ends_with(".md") {
            found.push((path.clone(), read(&path)));
        }
    }
}

/// A skill or a document that names AGENTS.md or testing.md and quotes it
/// quotes words it holds, as [`quotations_not_in`] says. Words that leave the
/// document, or a section cited before it is written, fail here and not in
/// the session that follows the citation and finds nothing.
#[test]
fn words_quoted_from_agents_md_and_testing_md_are_in_them() {
    let mut texts = Vec::new();
    markdown_under("docs", &mut texts);
    markdown_under(".claude/skills", &mut texts);
    texts.push(("TODO.md".to_owned(), read("TODO.md")));
    let mut problems = Vec::new();
    for (path, text) in &texts {
        problems.extend(items_of_no_list(text).into_iter().map(|cited| {
            format!("{path} cites an item where AGENTS.md has no numbered list: {cited:?}")
        }));
    }
    for (document, name) in QUOTED {
        let source = read(document);
        // Quotations read in the documents, and in the skills.
        let mut checked = [0, 0];
        for (path, text) in texts.iter().filter(|(path, _)| path != document) {
            let (missing, quoted) = quotations_not_in(text, name, &source);
            checked[usize::from(path.starts_with(".claude/skills/"))] += quoted;
            problems.extend(missing.iter().map(|words| {
                format!(
                    "{path} quotes {words:?} from {document}, which has no such heading and \
                     no such words (one or two words must start a heading, paragraph, item \
                     or cell; write a command's words in a code span)"
                )
            }));
        }
        assert!(
            checked[0] > 0 && checked[1] > 0,
            "the scan finds the citations of {document}, in docs/ and in .claude/skills/: \
             {checked:?}"
        );
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The items `text` cites by number, `item 2`, of a section of AGENTS.md that
/// numbers none, or of the flow it no longer has: the words before each.
fn items_of_no_list(text: &str) -> Vec<String> {
    let text = flat(text).to_lowercase();
    text.match_indices(" item")
        .filter(|(at, item)| {
            let after = &text[at + item.len()..];
            let after = after.strip_prefix('s').unwrap_or(after);
            let number = after.strip_prefix(' ').unwrap_or("");
            number.starts_with(|c: char| c.is_ascii_digit())
        })
        .filter_map(|(at, _)| {
            let before = text[..at].trim_end_matches([',', '"', ')']);
            [
                "pre-1.0",
                "pre-1.0 flow",
                "ask the owner first",
                "#ask-the-owner-first",
            ]
            .iter()
            .find(|cited| before.ends_with(*cited))
        })
        .map(|cited| (*cited).to_owned())
        .collect()
}

#[test]
fn an_item_of_a_section_that_numbers_none_is_found() {
    for (text, cited) in [
        ("under Pre-1.0 item 2", "pre-1.0"),
        ("(Pre-1.0 flow item 1)", "pre-1.0 flow"),
        ("AGENTS.md \"Pre-1.0 flow\", item 1", "pre-1.0 flow"),
        (
            "AGENTS.md, \"Ask the owner first\"\nitems 1 and 2",
            "ask the owner first",
        ),
        (
            "[AGENTS.md](../AGENTS.md#ask-the-owner-first), item 1",
            "#ask-the-owner-first",
        ),
    ] {
        assert_eq!(items_of_no_list(text), [cited], "{text}");
    }
    for text in [
        "AGENTS.md, \"Code\", item 4",
        "AGENTS.md, \"Ask the owner first\": item by item",
        "\"Ask the owner first\" items",
        "docs/release.md, item 1",
    ] {
        assert_eq!(items_of_no_list(text), Vec::<String>::new(), "{text}");
    }
}

#[test]
fn a_quotation_is_read_after_the_name_of_its_document() {
    let text = flat(
        "AGENTS.md \"Pre-1.0 flow\" item 3; (AGENTS.md,\n  \"Task tracking\"); \
         AGENTS.md (\"Commands\"); AGENTS.md's \"Commands\" line; \
         [AGENTS.md](../AGENTS.md) \"Fuzzing\"; in a scope: AGENTS.md, \\\"Fixtures\\\" \
         and AGENTS.md says \"no\"; AGENTS.md. \"Nor this\"; \
         AGENTS.md: \"Release status\"; AGENTS.md section \"Review findings\"; \
         `AGENTS.md`: \"Start here\"; [`AGENTS.md`](../AGENTS.md) \"Fixtures\"; \
         ``AGENTS.md``, \"Commands\"",
    );
    assert_eq!(
        quoted_after(&text, "AGENTS.md"),
        [
            "Pre-1.0 flow",
            "Task tracking",
            "Commands",
            "Commands",
            "Fuzzing",
            "Fixtures",
            "Release status",
            "Review findings",
            "Start here",
            "Fixtures",
            "Commands"
        ]
    );
    assert_eq!(
        quoted_after("docs/testing.md \"Development cycle\"", "testing.md"),
        ["Development cycle"]
    );
    // Quoted words are words the document holds, a heading's among them,
    // in any case and however they wrap; any others are named.
    let source = "# Rules\n\n## Task tracking\n\nOne task, one PR,\n  one commit.\n\n- Fail closed \
                  for data.\n- **Lead in.** Then more.\n\n| Cell words | x |\n|---|---|\n\n\
                  It was [moved away](x.md) from here.\n";
    assert_eq!(
        quotations_not_in(
            "AGENTS.md \"Task tracking\", AGENTS.md \"one task, one\n  PR\" and \
             AGENTS.md's \"Rules\"",
            "AGENTS.md",
            source
        ),
        (Vec::new(), 3)
    );
    assert_eq!(
        quotations_not_in(
            "AGENTS.md \"Task tracking\" and AGENTS.md, \"Two tasks\"; \
             AGENTS.md \"tracking tasks\"",
            "AGENTS.md",
            source
        ),
        (vec!["Two tasks".to_owned(), "tracking tasks".to_owned()], 3)
    );
    // One or two words start a heading, paragraph, item or cell: words left
    // in a section that moved are no citation of it.
    for (cited, holds) in [
        ("AGENTS.md \"Task tracking\"", true),
        ("AGENTS.md \"Fail closed\"", true),
        ("AGENTS.md \"Lead in\"", true),
        ("AGENTS.md \"Cell words\"", true),
        ("AGENTS.md \"moved away\"", false),
        ("AGENTS.md \"one commit\"", false),
        ("AGENTS.md \"Fail clo\"", false),
    ] {
        let found = quotations_not_in(cited, "AGENTS.md", source).0;
        assert_eq!(found.is_empty(), holds, "{cited}: {found:?}");
    }
    // Each further quotation and the one before the name are read.
    for cited in [
        "AGENTS.md \"Task tracking\" and \"No such section\"",
        "AGENTS.md \"Task tracking\", \"Rules\" or \"No such section\"",
        "AGENTS.md \"Task tracking\", and \"No such section\"",
        "the \"No such section\" rule of AGENTS.md",
        "\"No such section\" in [AGENTS.md](../AGENTS.md)",
        "\"No such section\" section of the `AGENTS.md`",
        "\"No such section\" bullet in docs/AGENTS.md",
    ] {
        assert_eq!(
            quotations_not_in(cited, "AGENTS.md", source).0,
            ["No such section"],
            "{cited}"
        );
    }
    // A further quotation that goes on to another document is not this one's.
    for cited in [
        "AGENTS.md \"Task tracking\" and \"Elsewhere\" in [x.md](x.md)",
        "AGENTS.md \"Task tracking\" and \"Elsewhere\" section of x.md",
    ] {
        assert_eq!(
            quotations_not_in(cited, "AGENTS.md", source),
            (Vec::new(), 1),
            "{cited}"
        );
    }
    // A code span that holds a quotation mark cites nothing: it shows a
    // citation, or a command's words after the document's name.
    for shown in [
        "`AGENTS.md \"No such section\"`",
        "AGENTS.md `\"printed words\"`",
        "AGENTS.md: ``it says \"no\"``, `the \"Nor this\" rule of AGENTS.md`",
    ] {
        assert_eq!(
            quotations_not_in(shown, "AGENTS.md", source),
            (Vec::new(), 0),
            "{shown}"
        );
    }
}
