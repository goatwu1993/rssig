//! Repository checks: committed files that no product code reads, checked so
//! that a malformed one fails `cargo test --locked` instead of passing
//! unnoticed, source conventions the compiler cannot check (`typed_text`,
//! `compatibility`), the Markdown links (`links`), the release claims Cargo can check (`release`: the
//! MSRV and the packaged files), the task-tracking files (`tasks`), the forms of a description and of a
//! task document (`forms`) and the
//! development commands (`cycle`: `make help`, `make quick`, bare `make`;
//! `pr_check`: `make pr-check`; `merge_check`: `scripts/merge-check.sh`; `toolchain`: the note on an old toolchain), when
//! CI tests macOS (`ci`) and what its build cache holds (`build_cache`). See
//! `docs/testing.md`, "Repository checks".
//!
//! YAML is parsed with `yaml-rust2`, a real YAML 1.2 parser, never matched
//! with a pattern: a file that a pattern accepts can still be invalid YAML.

#[path = "repository/architecture.rs"]
mod architecture;
#[cfg(unix)]
#[path = "repository/break_conditions.rs"]
mod break_conditions;
#[path = "repository/build_cache.rs"]
mod build_cache;
#[path = "common/by_product.rs"]
mod by_product;
#[path = "repository/ci.rs"]
mod ci;
#[path = "repository/ci_state.rs"]
mod ci_state;
#[path = "repository/compatibility.rs"]
mod compatibility;
#[path = "common/crosscheck.rs"]
mod crosscheck;
#[path = "repository/cycle.rs"]
mod cycle;
#[path = "repository/doc_examples.rs"]
mod doc_examples;
#[path = "repository/forms.rs"]
mod forms;
#[path = "repository/fuzz_entry_points.rs"]
mod fuzz_entry_points;
#[path = "repository/fuzz_seed_exclude.rs"]
mod fuzz_seed_exclude;
#[path = "repository/fuzz_workflow.rs"]
mod fuzz_workflow;
#[path = "repository/harness.rs"]
mod harness;
#[path = "repository/links.rs"]
mod links;
#[path = "repository/lint_doc.rs"]
mod lint_doc;
#[path = "repository/merge_check.rs"]
mod merge_check;
#[path = "repository/milestones.rs"]
mod milestones;
#[path = "repository/moved_assertions.rs"]
mod moved_assertions;
#[path = "repository/mutants.rs"]
mod mutants;
#[path = "repository/name_decoders.rs"]
mod name_decoders;
#[path = "repository/names.rs"]
mod names;
#[path = "repository/output_schema.rs"]
mod output_schema;
#[path = "repository/pr_check.rs"]
mod pr_check;
#[path = "repository/release.rs"]
mod release;
#[path = "repository/release_please.rs"]
mod release_please;
#[path = "repository/tasks.rs"]
mod tasks;
#[path = "repository/toolchain.rs"]
mod toolchain;
#[path = "repository/typed_text.rs"]
mod typed_text;
#[path = "repository/unsafe_scope.rs"]
mod unsafe_scope;

use by_product::local_by_product;
use std::{collections::BTreeSet, path::Path};
use yaml_rust2::{Yaml, YamlLoader};

/// The directory of the project skills, relative to the repository root.
const SKILLS: &str = ".claude/skills";

/// The file that defines a skill, directly inside its directory.
const SKILL_FILE: &str = "SKILL.md";

/// The most characters a skill's `name` may have. "Maximum 64 characters":
/// Agent Skills, "Field requirements"
/// (<https://platform.claude.com/docs/en/agents-and-tools/agent-skills/overview>,
/// read 2026-12-01), the rules Claude Code's skills page defers to outside
/// Claude Code. See `docs/testing.md`, "Skill field limits".
const NAME_MAX: usize = 64;

/// The most characters a skill's `description` may have. "Maximum 1,024
/// characters": the same section.
const DESCRIPTION_MAX: usize = 1024;

/// The words a skill's `name` cannot contain. "Cannot contain reserved
/// words: `anthropic`, `claude`": the same section.
const RESERVED_WORDS: [&str; 2] = ["anthropic", "claude"];

/// The YAML frontmatter of a Markdown file: the lines between an opening `---`
/// line, which must be the file's first line, and the next `---` line, which
/// may end the file. CRLF line endings, which a Windows checkout with
/// `core.autocrlf` produces from the committed LF, are read as LF; nothing
/// else is relaxed, so the check is no looser than the committed file.
fn frontmatter(text: &str) -> Result<String, String> {
    // One line ending: `\n`, or `\r\n`, never more; a `\r` alone is not one.
    let content = |line: &str| -> String {
        match line.strip_suffix('\n') {
            Some(line) => line.strip_suffix('\r').unwrap_or(line),
            None => line,
        }
        .to_owned()
    };
    // Whether `line` is a `---` delimiter; a near miss is a problem.
    let delimiter = |line: &str| -> Result<bool, String> {
        if content(line) == "---" {
            Ok(true)
        } else if line.trim_end() == "---" {
            Err("has a `---` line with trailing whitespace or a stray `\\r`".to_owned())
        } else {
            Ok(false)
        }
    };
    let mut lines = text.split_inclusive('\n');
    match lines.next().map(delimiter) {
        Some(Ok(true)) => {}
        Some(Err(problem)) => return Err(problem),
        _ => return Err("does not start with a `---` frontmatter line".to_owned()),
    }
    let mut yaml = String::new();
    for line in lines {
        if delimiter(line)? {
            return Ok(yaml);
        }
        yaml.push_str(&content(line));
        yaml.push('\n');
    }
    Err("has no closing `---` frontmatter line".to_owned())
}

/// The problems of a nonempty skill `name` against the documented field
/// requirements: at most [`NAME_MAX`] characters, "only lowercase letters,
/// numbers, and hyphens" (read as ASCII `a`-`z`, `0`-`9` and `-`, the
/// stricter reading) and none of the [`RESERVED_WORDS`].
fn name_problems(value: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let length = value.chars().count();
    if length > NAME_MAX {
        problems.push(format!(
            "has a `name` of {length} characters, over the limit of {NAME_MAX}"
        ));
    }
    let others: Vec<String> = value
        .chars()
        .filter(|c| !matches!(c, 'a'..='z' | '0'..='9' | '-'))
        .map(|c| format!("{c:?}"))
        .collect();
    if !others.is_empty() {
        problems.push(format!(
            "has `name` {value:?}, with characters other than lowercase letters, digits \
             and hyphens: {}",
            others.join(", ")
        ));
    }
    let lowercase = value.to_ascii_lowercase();
    for word in RESERVED_WORDS {
        if lowercase.contains(word) {
            problems.push(format!(
                "has `name` {value:?}, which contains the reserved word {word:?}"
            ));
        }
    }
    problems
}

/// The problems of one skill's `SKILL.md`, read from the directory `name`:
/// its frontmatter must be one YAML mapping with a string `name` equal to the
/// directory's name and passing [`name_problems`], and a nonblank string
/// `description` of at most [`DESCRIPTION_MAX`] characters.
fn skill_problems(name: &str, text: &str) -> Vec<String> {
    let subject = format!("{SKILLS}/{name}/{SKILL_FILE}");
    let yaml = match frontmatter(text) {
        Ok(yaml) => yaml,
        Err(problem) => return vec![format!("{subject} {problem}")],
    };
    let documents = match YamlLoader::load_from_str(&yaml) {
        Ok(documents) => documents,
        Err(error) => return vec![format!("{subject} frontmatter is not valid YAML: {error}")],
    };
    let [document] = documents.as_slice() else {
        return vec![format!(
            "{subject} frontmatter holds {} YAML documents, not one",
            documents.len()
        )];
    };
    let Yaml::Hash(fields) = document else {
        return vec![format!("{subject} frontmatter is not a YAML mapping")];
    };
    let field = |key: &str| fields.get(&Yaml::String(key.to_owned()));
    let mut problems = Vec::new();
    match field("name") {
        None => problems.push(format!("{subject} has no `name`")),
        Some(Yaml::Null) => problems.push(format!("{subject} has a blank `name`")),
        Some(Yaml::String(value)) if value.trim().is_empty() => {
            problems.push(format!("{subject} has a blank `name`"))
        }
        Some(Yaml::String(value)) => {
            if value != name {
                problems.push(format!(
                    "{subject} has `name` {value:?}, not its directory's name {name:?}"
                ));
            }
            problems.extend(
                name_problems(value)
                    .into_iter()
                    .map(|problem| format!("{subject} {problem}")),
            );
        }
        Some(_) => problems.push(format!("{subject} has a `name` that is not a string")),
    }
    match field("description") {
        None => problems.push(format!("{subject} has no `description`")),
        Some(Yaml::String(value)) if !value.trim().is_empty() => {
            let length = value.chars().count();
            if length > DESCRIPTION_MAX {
                problems.push(format!(
                    "{subject} has a `description` of {length} characters, over the \
                     limit of {DESCRIPTION_MAX}"
                ));
            }
        }
        Some(Yaml::String(_) | Yaml::Null) => {
            problems.push(format!("{subject} has a blank `description`"))
        }
        Some(_) => problems.push(format!(
            "{subject} has a `description` that is not a string"
        )),
    }
    problems
}

/// Checks every entry of `.claude/skills/` but by-product regular files
/// ([`local_by_product`]):
/// each is a directory holding a `SKILL.md` whose frontmatter passes
/// [`skill_problems`]. Returns the names of the skills whose `SKILL.md` was
/// read and the problems found.
fn committed_skills(root: &Path) -> (BTreeSet<String>, Vec<String>) {
    let directory = root.join(SKILLS);
    let mut names = BTreeSet::new();
    let mut problems = Vec::new();
    // Neither `.claude` nor `.claude/skills` may be a symbolic link.
    let mut prefix = root.to_path_buf();
    for component in Path::new(SKILLS).components() {
        prefix.push(component);
        let relative = prefix.strip_prefix(root).unwrap().display().to_string();
        match std::fs::symlink_metadata(&prefix) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return (names, vec![format!("{relative} is a symbolic link")]);
            }
            Ok(_) => return (names, vec![format!("{relative} is not a directory")]),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return (names, vec![format!("{relative} is not a directory")]);
            }
            Err(error) => return (names, vec![format!("{relative}: {error}")]),
        }
    }
    let entries = match std::fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) => return (names, vec![format!("{SKILLS}: {error}")]),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                problems.push(format!("{SKILLS}: {error}"));
                continue;
            }
        };
        let name = match entry.file_name().into_string() {
            Ok(name) => name,
            Err(name) => {
                problems.push(format!("{SKILLS}/{name:?} is not a UTF-8 name"));
                continue;
            }
        };
        // As in `tests/manifest.rs`, the entry's own type: a symbolic link
        // is never followed, so it is neither skipped nor a skill directory.
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(error) => {
                problems.push(format!("{SKILLS}/{name}: {error}"));
                continue;
            }
        };
        let path = entry.path();
        if file_type.is_file() && local_by_product(&name) {
            continue;
        }
        if file_type.is_symlink() {
            problems.push(format!("{SKILLS}/{name} is a symbolic link"));
            continue;
        }
        if !file_type.is_dir() {
            problems.push(format!("{SKILLS}/{name} is not a skill directory"));
            continue;
        }
        // Listed by its exact name: a case-insensitive file system (macOS)
        // would otherwise open `skill.md` as `SKILL.md`.
        let listed = std::fs::read_dir(&path).and_then(|entries| {
            for entry in entries {
                let entry = entry?;
                if entry.file_name() == SKILL_FILE {
                    return entry.file_type().map(Some);
                }
            }
            Ok(None)
        });
        match listed {
            Ok(Some(file_type)) if file_type.is_file() => {}
            Ok(Some(file_type)) if file_type.is_symlink() => {
                problems.push(format!("{SKILLS}/{name}/{SKILL_FILE} is a symbolic link"));
                continue;
            }
            Ok(Some(_)) => {
                problems.push(format!(
                    "{SKILLS}/{name}/{SKILL_FILE} is not a regular file"
                ));
                continue;
            }
            Ok(None) => {
                problems.push(format!("{SKILLS}/{name} has no {SKILL_FILE}"));
                continue;
            }
            Err(error) => {
                problems.push(format!("{SKILLS}/{name}: {error}"));
                continue;
            }
        }
        match std::fs::read_to_string(path.join(SKILL_FILE)) {
            Ok(text) => {
                problems.extend(skill_problems(&name, &text));
                names.insert(name);
            }
            Err(error) => problems.push(format!("{SKILLS}/{name}/{SKILL_FILE}: {error}")),
        }
    }
    (names, problems)
}

/// Whether `after` starts with the word `skill` or `skills`, in any case,
/// after any whitespace (a line break too), and not with a longer word.
fn followed_by_the_word_skill(after: &str) -> bool {
    let word: String = after
        .trim_start()
        .chars()
        .take_while(|c| c.is_alphanumeric() || "_-".contains(*c))
        .collect();
    word.eq_ignore_ascii_case("skill") || word.eq_ignore_ascii_case("skills")
}

/// The skills `text` (AGENTS.md) names: a backticked `name` followed by the
/// word `skill`, or a backticked `/name` command. AGENTS.md writes `/name`
/// only for a project skill, so a built-in command written that way fails the
/// check loudly rather than passing. Unbalanced backticks or a code fence would shift the spans, so
/// they fail the check instead of hiding names.
fn named_skills(text: &str) -> BTreeSet<String> {
    assert!(
        !text.contains("``"),
        "AGENTS.md has a code fence or a double backtick"
    );
    assert!(!text.contains("\\`"), "AGENTS.md has an escaped backtick");
    assert!(
        text.matches('`').count().is_multiple_of(2),
        "AGENTS.md has an unbalanced backtick"
    );
    // Any one word: the name format is not this scan's to judge.
    let skill_name =
        |name: &str| !name.is_empty() && !name.contains(|c: char| c.is_whitespace() || c == '/');
    let spans: Vec<&str> = text.split('`').collect();
    let mut names = BTreeSet::new();
    for (index, span) in spans.iter().enumerate().skip(1).step_by(2) {
        // A command is its first word: `/review-loop --fix` names review-loop.
        if let Some(command) = span.strip_prefix('/') {
            let command = command.split_whitespace().next().unwrap_or("");
            assert!(
                skill_name(command),
                "AGENTS.md names a command `{span}` with no name"
            );
            names.insert(command.to_owned());
        } else if skill_name(span)
            && spans
                .get(index + 1)
                .is_some_and(|after| followed_by_the_word_skill(after))
        {
            names.insert((*span).to_owned());
            // A list before the word: "the `a`, `b` and `c` skills".
            let mut at = index;
            while at >= 3
                && matches!(spans[at - 1].trim(), "," | "and" | "or" | ", and" | ", or")
                && skill_name(spans[at - 2])
            {
                names.insert(spans[at - 2].to_owned());
                at -= 2;
            }
        }
    }
    names
}

#[test]
fn project_skills_have_a_name_and_a_description() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (names, problems) = committed_skills(root);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // An empty or unread directory would pass the loop above: every skill
    // AGENTS.md names must be among those checked.
    let named = named_skills(&std::fs::read_to_string(root.join("AGENTS.md")).unwrap());
    // The skills AGENTS.md names today: a rewording the scan no longer sees
    // fails here instead of leaving a skill unchecked.
    for skill in [
        "coordinate-release",
        "owner-question",
        "pr-maintenance",
        "review-loop",
        "take-task",
    ] {
        assert!(
            named.contains(skill),
            "AGENTS.md no longer names {skill}: {named:?}"
        );
    }
    for skill in &named {
        assert!(
            names.contains(skill),
            "AGENTS.md names {skill}, which {SKILLS} does not define"
        );
    }
}

#[test]
fn agents_md_names_a_skill_in_backticks_or_as_a_command() {
    for broken in [
        "Ask the `owner-question skill.",
        "```\n`review-loop` skill\n```",
        "Use ``a`b`` then `review-loop` skill.",
        "Use \\`x\\` then `review-loop` skill.",
        "Run `/` or `/ --all`.",
    ] {
        assert!(
            std::panic::catch_unwind(|| named_skills(broken)).is_err(),
            "{broken}"
        );
    }
    assert_eq!(
        named_skills(
            "Ask with the `owner-question` skill. `/review-loop` runs. Keep it with the \
             `pr-maintenance`\n  skill. `/fix-it --all` runs. `cargo test` and `docs/x.md` skill and \
             `y` skill_z and `z` skillset are not; `owner_question` skill is, its format judged \
             where the skill is checked, and so are the `a` and `b` Skills and the `c`, `d`, or `e` skills."
        ),
        BTreeSet::from(
            [
                "a",
                "b",
                "c",
                "d",
                "e",
                "fix-it",
                "owner-question",
                "owner_question",
                "pr-maintenance",
                "review-loop"
            ]
            .map(String::from)
        )
    );
}

/// A `SKILL.md` with `fields` as its frontmatter.
fn skill(fields: &str) -> String {
    format!("---\n{fields}---\n\nBody.\n")
}

#[test]
fn skill_frontmatter_accepts_plain_folded_and_quoted_strings() {
    for fields in [
        "name: review-loop\ndescription: Review a PR.\n",
        "name: \"review-loop\"\ndescription: >-\n  Review a PR: fix every\n  valid finding.\n",
        "name: review-loop\ndescription: \"Review a PR: fix every valid finding.\"\n",
    ] {
        assert_eq!(
            skill_problems("review-loop", &skill(fields)),
            Vec::<String>::new(),
            "{fields}"
        );
    }
}

#[test]
fn skill_frontmatter_must_be_valid_yaml() {
    // An unquoted ": " inside a plain scalar: the case that once passed
    // unnoticed.
    let problems = skill_problems(
        "review-loop",
        &skill("name: review-loop\ndescription: Use when: a PR is pushed.\n"),
    );
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("is not valid YAML"), "{problems:?}");

    let problems = skill_problems(
        "review-loop",
        &skill("name: review-loop\nname: review-loop\ndescription: Review.\n"),
    );
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("is not valid YAML"), "{problems:?}");
}

#[test]
fn skill_frontmatter_reads_crlf_and_a_closing_last_line() {
    for text in [
        "---\r\nname: review-loop\r\ndescription: Review.\r\n---\r\nBody.\r\n",
        "---\nname: review-loop\ndescription: Review.\n---",
    ] {
        assert_eq!(
            skill_problems("review-loop", text),
            Vec::<String>::new(),
            "{text:?}"
        );
    }
    // Nothing else is relaxed: a byte order mark is no `---` line, and a
    // delimiter with trailing whitespace or a stray `\r` is a near miss.
    let subject = format!("{SKILLS}/review-loop/{SKILL_FILE}");
    let near_miss = "has a `---` line with trailing whitespace or a stray `\\r`";
    for (text, problem) in [
        (
            "\u{feff}---\nname: review-loop\ndescription: Review.\n---\n",
            "does not start with a `---` frontmatter line",
        ),
        (
            "--- \nname: review-loop\ndescription: Review.\n---\n",
            near_miss,
        ),
        (
            "---\r\r\nname: review-loop\ndescription: Review.\n---\n",
            near_miss,
        ),
        (
            "---\nname: review-loop\ndescription: Review.\n---\r",
            near_miss,
        ),
    ] {
        assert_eq!(
            skill_problems("review-loop", text),
            [format!("{subject} {problem}")],
            "{text:?}"
        );
    }
}

#[test]
fn skill_frontmatter_must_open_and_close() {
    let subject = "rssig-skill";
    for (text, problem) in [
        (
            "name: x\n---\n",
            "does not start with a `---` frontmatter line",
        ),
        (
            "\n---\nname: x\n---\n",
            "does not start with a `---` frontmatter line",
        ),
        (
            "---\nname: x\ndescription: y\n",
            "has no closing `---` frontmatter line",
        ),
        (
            "---\nname: x\n--- \nBody.\n---\n",
            "has a `---` line with trailing whitespace or a stray `\\r`",
        ),
    ] {
        assert_eq!(
            skill_problems(subject, text),
            [format!("{SKILLS}/{subject}/{SKILL_FILE} {problem}")],
            "{text:?}"
        );
    }
}

#[test]
fn skill_frontmatter_is_one_mapping() {
    let subject = format!("{SKILLS}/review-loop/{SKILL_FILE}");
    assert_eq!(
        skill_problems("review-loop", &skill("- name\n- description\n")),
        [format!("{subject} frontmatter is not a YAML mapping")]
    );
    assert_eq!(
        skill_problems("review-loop", "---\n---\n"),
        [format!(
            "{subject} frontmatter holds 0 YAML documents, not one"
        )]
    );
    assert_eq!(
        skill_problems("review-loop", &skill("name: review-loop\n...\n--- other\n")),
        [format!(
            "{subject} frontmatter holds 2 YAML documents, not one"
        )]
    );
}

#[test]
fn skill_frontmatter_names_its_directory_and_describes_itself() {
    let subject = format!("{SKILLS}/review-loop/{SKILL_FILE}");
    for (fields, expected) in [
        (
            "description: Review.\n",
            vec![format!("{subject} has no `name`")],
        ),
        (
            "name: code-review\ndescription: Review.\n",
            vec![format!(
                "{subject} has `name` \"code-review\", not its directory's name \"review-loop\""
            )],
        ),
        (
            "name:\ndescription: Review.\n",
            vec![format!("{subject} has a blank `name`")],
        ),
        (
            "name: [review-loop]\ndescription: Review.\n",
            vec![format!("{subject} has a `name` that is not a string")],
        ),
        (
            "name: review-loop\n",
            vec![format!("{subject} has no `description`")],
        ),
        (
            "name: review-loop\ndescription: \"  \"\n",
            vec![format!("{subject} has a blank `description`")],
        ),
        (
            "name: review-loop\ndescription:\n",
            vec![format!("{subject} has a blank `description`")],
        ),
        (
            "name: review-loop\ndescription: 10\n",
            vec![format!(
                "{subject} has a `description` that is not a string"
            )],
        ),
        (
            "other: x\n",
            vec![
                format!("{subject} has no `name`"),
                format!("{subject} has no `description`"),
            ],
        ),
    ] {
        assert_eq!(
            skill_problems("review-loop", &skill(fields)),
            expected,
            "{fields}"
        );
    }
}

#[test]
fn skill_name_has_the_documented_format() {
    let subject = format!("{SKILLS}/review-loop/{SKILL_FILE}");
    let not_format = |value: &str, characters: &str| {
        format!(
            "{subject} has `name` {value:?}, with characters other than lowercase \
             letters, digits and hyphens: {characters}"
        )
    };
    let mismatch = |value: &str| {
        format!("{subject} has `name` {value:?}, not its directory's name \"review-loop\"")
    };
    for (fields, expected) in [
        (
            "name: Review-loop\ndescription: Review.\n",
            vec![mismatch("Review-loop"), not_format("Review-loop", "'R'")],
        ),
        (
            "name: review loop\ndescription: Review.\n",
            vec![mismatch("review loop"), not_format("review loop", "' '")],
        ),
        (
            "name: review_lööp\ndescription: Review.\n",
            vec![
                mismatch("review_lööp"),
                not_format("review_lööp", "'_', 'ö', 'ö'"),
            ],
        ),
        (
            "name: claude-review\ndescription: Review.\n",
            vec![
                mismatch("claude-review"),
                format!(
                    "{subject} has `name` \"claude-review\", which contains the reserved word \"claude\""
                ),
            ],
        ),
        (
            "name: \"\"\ndescription: Review.\n",
            vec![format!("{subject} has a blank `name`")],
        ),
        (
            "name: \"  \"\ndescription: Review.\n",
            vec![format!("{subject} has a blank `name`")],
        ),
    ] {
        assert_eq!(
            skill_problems("review-loop", &skill(fields)),
            expected,
            "{fields}"
        );
    }
    // The directory's own name is judged, not only its agreement with `name`.
    let subject = format!("{SKILLS}/Anthropic-Loop/{SKILL_FILE}");
    assert_eq!(
        skill_problems(
            "Anthropic-Loop",
            &skill("name: Anthropic-Loop\ndescription: Review.\n")
        ),
        [
            format!(
                "{subject} has `name` \"Anthropic-Loop\", with characters other than lowercase \
             letters, digits and hyphens: 'A', 'L'"
            ),
            format!(
                "{subject} has `name` \"Anthropic-Loop\", which contains the reserved word \"anthropic\""
            )
        ]
    );
    let subject = format!("{SKILLS}/anthropic-loop/{SKILL_FILE}");
    assert_eq!(
        skill_problems(
            "anthropic-loop",
            &skill("name: anthropic-loop\ndescription: Review.\n")
        ),
        [format!(
            "{subject} has `name` \"anthropic-loop\", which contains the reserved word \"anthropic\""
        )]
    );
}

#[test]
fn skill_name_and_description_have_the_documented_lengths() {
    // At the limit passes; a description is counted in characters, not bytes.
    let name = "a".repeat(NAME_MAX);
    for description in ["d".repeat(DESCRIPTION_MAX), "é".repeat(DESCRIPTION_MAX)] {
        assert_eq!(
            skill_problems(
                &name,
                &skill(&format!("name: {name}\ndescription: {description}\n"))
            ),
            Vec::<String>::new()
        );
    }
    // One over the limit fails. The expected messages spell the documented
    // limits out, so a constant that drifts from them fails here.
    let name = "a".repeat(NAME_MAX + 1);
    let subject = format!("{SKILLS}/{name}/{SKILL_FILE}");
    assert_eq!(
        skill_problems(&name, &skill(&format!("name: {name}\ndescription: d\n"))),
        [format!(
            "{subject} has a `name` of 65 characters, over the limit of 64"
        )]
    );
    let subject = format!("{SKILLS}/review-loop/{SKILL_FILE}");
    let description = "é".repeat(DESCRIPTION_MAX + 1);
    assert_eq!(
        skill_problems(
            "review-loop",
            &skill(&format!("name: review-loop\ndescription: {description}\n"))
        ),
        [format!(
            "{subject} has a `description` of 1025 characters, over the limit of 1024"
        )]
    );
    // The parsed value is counted: a folded description's line breaks are
    // spaces, and its indentation is not counted.
    let folded = format!(
        "name: review-loop\ndescription: >-\n  {}\n  {}\n",
        "d".repeat(512),
        "d".repeat(511)
    );
    assert_eq!(
        skill_problems("review-loop", &skill(&folded)),
        Vec::<String>::new()
    );
    let folded = format!(
        "name: review-loop\ndescription: >-\n  {}\n  {}\n",
        "d".repeat(512),
        "d".repeat(512)
    );
    assert_eq!(
        skill_problems("review-loop", &skill(&folded)),
        [format!(
            "{subject} has a `description` of 1025 characters, over the limit of 1024"
        )]
    );
    // A `>` block without `-` keeps its final line break in the value, and
    // that line break is counted.
    let clipped = format!(
        "name: review-loop\ndescription: >\n  {}\n",
        "d".repeat(DESCRIPTION_MAX)
    );
    assert_eq!(
        skill_problems("review-loop", &skill(&clipped)),
        [format!(
            "{subject} has a `description` of 1025 characters, over the limit of 1024"
        )]
    );
}

/// A scratch directory under `CARGO_TARGET_TMPDIR`, created empty and
/// removed on every path, a failed assertion too.
struct Scratch<'a>(&'a Path);

impl<'a> Scratch<'a> {
    fn new(path: &'a Path) -> Self {
        let _ = std::fs::remove_dir_all(path);
        std::fs::create_dir_all(path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0);
    }
}

/// Writes a program for a test to run. Another process writes it: while this
/// one held it open for writing, a program another test starts at that moment
/// would inherit it, and until that one runs the system refuses to run this
/// one ("Text file busy"). It is read-only, so a test that writes over it fails,
/// but not as root.
#[cfg(unix)]
fn stand_in(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut child = std::process::Command::new("sh")
        .args(["-c", "rm -f \"$0\" && cat > \"$0\" && chmod 555 \"$0\""])
        .arg(path)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("sh runs");
    let mut input = child.stdin.take().unwrap();
    std::io::Write::write_all(&mut input, text.as_bytes()).unwrap();
    drop(input);
    assert!(child.wait().unwrap().success(), "{}", path.display());
}

/// A test that made its own file a program would have written it too, and could
/// find it busy.
#[test]
fn only_stand_in_makes_a_program() {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let modules = std::fs::read_dir(tests.join("repository")).unwrap();
    let mut files: Vec<_> = modules.map(|entry| entry.unwrap().path()).collect();
    files.push(tests.join("repository.rs"));
    files.retain(|path| path.extension().is_some_and(|e| e == "rs"));
    assert!(files.len() > 20, "{files:?}");
    for path in files {
        let text = std::fs::read_to_string(&path).unwrap();
        let own = text.contains(concat!("Permissions", "Ext"));
        assert!(!own, "{}: use `stand_in`", path.display());
    }
}

#[test]
fn committed_skills_needs_real_directories_down_to_the_skills() {
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-skill-root-{}", std::process::id()));
    let _remove = Scratch::new(&scratch);
    let (names, problems) = committed_skills(&scratch);
    assert!(names.is_empty());
    assert_eq!(problems, [".claude is not a directory"]);
    #[cfg(unix)]
    {
        let real = scratch.join("real");
        std::fs::create_dir_all(real.join("skills")).unwrap();
        std::os::unix::fs::symlink(&real, scratch.join(".claude")).unwrap();
        assert_eq!(committed_skills(&scratch).1, [".claude is a symbolic link"]);
        // A real `.claude` whose `skills` is a symbolic link.
        std::fs::remove_file(scratch.join(".claude")).unwrap();
        std::fs::create_dir_all(scratch.join(".claude")).unwrap();
        std::os::unix::fs::symlink(real.join("skills"), scratch.join(SKILLS)).unwrap();
        assert_eq!(
            committed_skills(&scratch).1,
            [format!("{SKILLS} is a symbolic link")]
        );
    }
}

/// An entry whose name is not UTF-8 is reported, never read under a lossy
/// name.
#[cfg(target_os = "linux")]
#[test]
fn committed_skills_reports_a_name_that_is_not_utf8() {
    use std::os::unix::ffi::OsStrExt;
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-skill-utf8-{}", std::process::id()));
    let _remove = Scratch::new(&scratch);
    let skills = scratch.join(SKILLS);
    std::fs::create_dir_all(skills.join(std::ffi::OsStr::from_bytes(b"\xff"))).unwrap();
    let (names, problems) = committed_skills(&scratch);
    assert!(names.is_empty());
    assert_eq!(
        problems,
        [format!("{SKILLS}/\"\\xFF\" is not a UTF-8 name")]
    );
}

#[test]
fn committed_skills_reports_a_directory_without_a_skill_and_a_stray_file() {
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-skills-{}", std::process::id()));
    let skills = scratch.join(SKILLS);
    let _remove = Scratch::new(&scratch);
    std::fs::create_dir_all(skills.join("good")).unwrap();
    std::fs::create_dir_all(skills.join("empty")).unwrap();
    std::fs::write(
        skills.join("good").join(SKILL_FILE),
        "---\nname: good\ndescription: Good.\n---\n",
    )
    .unwrap();
    std::fs::write(skills.join("stray.md"), "").unwrap();
    std::fs::write(skills.join(".DS_Store"), "").unwrap();
    // A symbolic link, even to a skill directory, is not one.
    #[cfg(unix)]
    std::os::unix::fs::symlink(skills.join("good"), skills.join("linked")).unwrap();
    #[cfg(unix)]
    {
        std::fs::create_dir_all(skills.join("pointer")).unwrap();
        std::os::unix::fs::symlink(
            skills.join("good").join(SKILL_FILE),
            skills.join("pointer").join(SKILL_FILE),
        )
        .unwrap();
    }
    // Only the exact name counts, even where the file system ignores case.
    std::fs::create_dir_all(skills.join("lower")).unwrap();
    std::fs::write(
        skills.join("lower").join("skill.md"),
        "---\nname: lower\ndescription: Lower.\n---\n",
    )
    .unwrap();
    // A directory with a by-product name is still a skill directory.
    std::fs::create_dir_all(skills.join("._draft")).unwrap();
    std::fs::write(skills.join("._draft").join(SKILL_FILE), "no frontmatter\n").unwrap();

    let (names, mut problems) = committed_skills(&scratch);
    problems.sort();
    assert_eq!(
        names,
        BTreeSet::from(["._draft".to_owned(), "good".to_owned()])
    );
    #[cfg(unix)]
    {
        let links = [
            format!("{SKILLS}/linked is a symbolic link"),
            format!("{SKILLS}/pointer/{SKILL_FILE} is a symbolic link"),
        ];
        for link in &links {
            assert!(problems.contains(link), "{problems:?}");
        }
        problems.retain(|problem| !links.contains(problem));
    }
    assert_eq!(problems.len(), 4, "{problems:?}");
    assert_eq!(
        problems[0],
        format!("{SKILLS}/._draft/{SKILL_FILE} does not start with a `---` frontmatter line")
    );
    assert_eq!(problems[1], format!("{SKILLS}/empty has no {SKILL_FILE}"));
    assert_eq!(problems[2], format!("{SKILLS}/lower has no {SKILL_FILE}"));
    assert_eq!(
        problems[3],
        format!("{SKILLS}/stray.md is not a skill directory")
    );
}

/// POLICY-013: verification never meets the parser's inspection limit, whose
/// bounds are `parse`'s own (LIMIT-008): one would end the verification of a
/// file that verification's limits let through. Only the `parse` command
/// (`engine/src/inspect.rs`) and the parser that defines the CMS inspector
/// use it; `domain.rs` only maps its kind.
#[test]
fn only_the_parse_command_uses_the_cms_inspector() {
    fn sources(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    sources(&root.join("engine/src"), &mut files);
    let allowed = [
        "engine/src/inspect.rs",
        "engine/src/domain.rs",
        "engine/src/parse/mod.rs",
        "engine/src/parse/nested.rs",
        "engine/src/parse/error.rs",
    ];
    let mut users = Vec::new();
    for path in &files {
        let relative = path
            .strip_prefix(root)
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/");
        let text = std::fs::read_to_string(path).unwrap();
        let uses = ["InspectedCms", "InspectionBudget", "InspectionLimit"]
            .iter()
            .any(|name| text.contains(name));
        if uses && !allowed.contains(&relative.as_str()) {
            users.push(relative);
        }
    }
    assert_eq!(
        users,
        Vec::<String>::new(),
        "verification uses the CMS inspector"
    );
    // A scan that read nothing would pass above.
    assert!(
        std::fs::read_to_string(root.join("engine/src/inspect.rs"))
            .unwrap()
            .contains("InspectedCms")
    );
}

/// The security documents (DOC-T008) and the files that must link each, by
/// path from the repository root, so neither can be dropped or unlinked
/// silently: GitHub shows `SECURITY.md` as the repository's security policy,
/// and the README and the boundaries are where a reader looks for it.
const SECURITY_LINKS: [(&str, &[&str]); 3] = [
    ("README.md", &["SECURITY.md", "docs/security-review.md"]),
    (
        "SECURITY.md",
        &["docs/security-review.md", "docs/boundaries.md"],
    ),
    (
        "docs/boundaries.md",
        &["docs/security-review.md", "SECURITY.md"],
    ),
];

/// The repository paths that the Markdown links of the file at `from` point
/// to, parsed with `pulldown-cmark` as CommonMark with GitHub's tables,
/// strikethrough, task lists and footnotes, so what a reader sees as code, an
/// HTML comment, an image or a footnote is no link, and a reference-style
/// link is one. A link inside a footnote's text does not count either, even
/// in a referenced footnote: GitHub drops a footnote that nothing
/// references, and this check does not match references to definitions. A link with no visible text (`[](target)`, or only spaces or
/// invisible characters) is skipped, since a reader sees nothing to follow;
/// text counts once it has a `visible` character, and an image with a
/// source inside the link is visible. A link inside an image's alt text
/// is not one: a reader sees only the image. Each
/// target, before any `?` query or `#` fragment, is resolved from `from`'s
/// directory, or from the repository root when it starts with `/`, as GitHub
/// resolves it. A URL with a scheme (letters, digits, `+`, `-` or `.` after a
/// letter, then `:`, before any `/`), an autolink or email link, a
/// fragment-only link, an empty path segment (`a//b`, a trailing `/`), a
/// last segment of `.` or `..`, and a
/// target that climbs above the repository root are skipped, so a link that
/// opens something else does not count. CommonMark backslash escapes
/// (`SECURITY\.md`) and entities (`security&#45;review.md`) are decoded by
/// the parser and count. A percent-encoded target, a backslash that is no
/// escape (`docs\security-review.md`, which this check does not read as `/`)
/// and a raw HTML link are not read, so a required link written so is
/// reported missing. Whether a fragment names a heading, and every other
/// link, is `links.rs`'s check (DOC-T018).
fn linked_paths(from: &str, text: &str) -> BTreeSet<String> {
    use pulldown_cmark::{Event, LinkType, Parser, Tag, TagEnd};
    let mut paths = BTreeSet::new();
    // The resolved path of the link being read, until its text shows.
    let mut open: Option<Option<String>> = None;
    // How many images the parser is inside: their alt text is not shown.
    let mut images = 0usize;
    // How many footnote definitions the parser is inside: GitHub drops one
    // that nothing references, so a link in one is not counted.
    let mut footnotes = 0usize;
    for event in Parser::new_ext(text, markdown_options()) {
        match event {
            Event::Start(Tag::FootnoteDefinition(_)) => footnotes += 1,
            Event::End(TagEnd::FootnoteDefinition) => footnotes -= 1,
            _ if footnotes > 0 => {}
            Event::Start(Tag::Image { dest_url, .. }) => {
                // An image with no source shows nothing.
                if images == 0
                    && !dest_url.trim().is_empty()
                    && let Some(Some(path)) = open.take()
                {
                    paths.insert(path);
                }
                images += 1;
            }
            Event::End(TagEnd::Image) => images -= 1,
            _ if images > 0 => {}
            Event::Start(Tag::Link {
                link_type,
                dest_url,
                ..
            }) => {
                let path = (!matches!(link_type, LinkType::Autolink | LinkType::Email))
                    .then(|| resolve_link(from, &dest_url))
                    .flatten();
                open = Some(path);
            }
            Event::Text(text) | Event::Code(text) if text.chars().any(visible) => {
                if let Some(Some(path)) = open.take() {
                    paths.insert(path);
                }
            }
            Event::End(TagEnd::Link) => open = None,
            _ => {}
        }
    }
    paths
}

/// The Markdown the repository checks read: CommonMark with GitHub's
/// tables, strikethrough, task lists and footnotes.
fn markdown_options() -> pulldown_cmark::Options {
    use pulldown_cmark::Options;
    Options::ENABLE_TABLES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_FOOTNOTES
}

/// Whether a reader sees `c`: not whitespace, not a Unicode
/// Default_Ignorable_Code_Point (Unicode 16.0 `DerivedCoreProperties.txt`:
/// soft hyphen, joiners, zero-width, directional and variation characters,
/// Hangul fillers, tags and the rest), which Rust's standard library does not
/// classify, and not the braille blank U+2800, which shows as a space.
fn visible(c: char) -> bool {
    !c.is_whitespace()
        && !matches!(
            c,
            '\u{AD}'
                | '\u{34F}'
                | '\u{61C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFF8}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

/// The repository path a link target opens from the file at `from`, as
/// `linked_paths` resolves it, or `None` when it skips the target.
fn resolve_link(from: &str, target: &str) -> Option<String> {
    let target = target.split(['?', '#']).next().unwrap_or("");
    let first = target.split('/').next().unwrap_or("");
    let scheme = first.split_once(':').is_some_and(|(name, _)| {
        name.starts_with(|c: char| c.is_ascii_alphabetic())
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    });
    if target.is_empty() || scheme {
        return None;
    }
    let mut parts: Vec<&str> = from.split('/').collect();
    parts.pop();
    let relative = match target.strip_prefix('/') {
        Some(rest) => {
            parts.clear();
            rest
        }
        None => target,
    };
    // The last segment names the file: `a/.` and `a/` open a directory.
    if matches!(relative.rsplit('/').next(), Some("." | "..")) {
        return None;
    }
    for part in relative.split('/') {
        match part {
            "" => return None,
            "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// What `from`'s text lacks of the links `SECURITY_LINKS` requires of it.
fn missing_links(from: &str, text: &str, targets: &[&str]) -> Vec<String> {
    let linked = linked_paths(from, text);
    targets
        .iter()
        .filter(|target| !linked.contains(**target))
        .map(|target| format!("{from} does not link {target}"))
        .collect()
}

/// The first problem of the file at `path` under `root`, or `None`: each
/// name on its path must be listed exactly by its directory (so a
/// differently cased name fails on a case-insensitive file system too, as a
/// GitHub link would), no name may be a symbolic link, and the file must be a
/// regular file.
fn document_problem(root: &Path, path: &str) -> Option<String> {
    entry_problem(root, path, false)
}

/// `document_problem` for a regular file, or for a directory when
/// `directory` is set.
fn entry_problem(root: &Path, path: &str, directory: bool) -> Option<String> {
    let mut walked = root.to_path_buf();
    let mut shown = String::new();
    for part in path.split('/') {
        let names: Result<Vec<_>, _> = std::fs::read_dir(&walked).and_then(|entries| {
            entries
                .map(|entry| entry.map(|entry| entry.file_name()))
                .collect()
        });
        let names = match names {
            Ok(names) => names,
            Err(error) => return Some(format!("{}/: {error}", walked.display())),
        };
        walked.push(part);
        if !shown.is_empty() {
            shown.push('/');
        }
        shown.push_str(part);
        if !names.iter().any(|name| name == part) {
            return Some(format!("{shown} does not exist"));
        }
        match std::fs::symlink_metadata(&walked) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Some(format!("{shown} is a symbolic link"));
            }
            Ok(meta) if shown == path && !directory && !meta.is_file() => {
                return Some(format!("{path} is not a regular file"));
            }
            Ok(meta) if shown == path && directory && !meta.is_dir() => {
                return Some(format!("{path} is not a directory"));
            }
            Ok(_) => {}
            Err(error) => return Some(format!("{shown}: {error}")),
        }
    }
    None
}

/// The problems of `SECURITY_LINKS` in the repository at `root`: each
/// file's `document_problem`, a linking file that cannot be read as UTF-8,
/// and a missing link. A linking file with a problem is not read: through a
/// symbolic link its text is not the repository's.
fn security_link_problems(root: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    for (from, targets) in SECURITY_LINKS {
        problems.extend(
            targets
                .iter()
                .filter_map(|path| document_problem(root, path)),
        );
        match document_problem(root, from) {
            Some(problem) => problems.push(problem),
            None => match std::fs::read_to_string(root.join(from)) {
                Ok(text) => problems.extend(missing_links(from, &text, targets)),
                Err(error) => problems.push(format!("{from}: {error}")),
            },
        }
    }
    problems.sort();
    problems.dedup();
    problems
}

#[test]
fn security_policy_and_review_exist_and_are_linked() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert_eq!(security_link_problems(root), Vec::<String>::new());
}

#[test]
fn security_documents_must_be_regular_files_reached_without_a_link() {
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-security-{}", std::process::id()));
    let _remove = Scratch::new(&scratch);
    let linked =
        |names: &[&str]| -> String { names.iter().map(|name| format!("[x](/{name}) ")).collect() };
    let write = |path: &str, text: &str| std::fs::write(scratch.join(path), text).unwrap();
    std::fs::create_dir_all(scratch.join("docs")).unwrap();
    write(
        "README.md",
        &linked(&["SECURITY.md", "docs/security-review.md"]),
    );
    write(
        "SECURITY.md",
        &linked(&["docs/security-review.md", "docs/boundaries.md"]),
    );
    write(
        "docs/boundaries.md",
        &linked(&["docs/security-review.md", "SECURITY.md"]),
    );
    // Every document there but the review.
    assert_eq!(
        security_link_problems(&scratch),
        ["docs/security-review.md does not exist"]
    );
    // A directory where the review should be.
    std::fs::create_dir_all(scratch.join("docs/security-review.md")).unwrap();
    assert_eq!(
        security_link_problems(&scratch),
        ["docs/security-review.md is not a regular file"]
    );
    std::fs::remove_dir(scratch.join("docs/security-review.md")).unwrap();
    write("docs/security-review.md", "");
    assert_eq!(security_link_problems(&scratch), Vec::<String>::new());
    // A linking file that is not UTF-8 is reported, never passed unread.
    let readme = std::fs::read(scratch.join("README.md")).unwrap();
    std::fs::write(scratch.join("README.md"), b"caf\xe9").unwrap();
    let problems = security_link_problems(&scratch);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].starts_with("README.md: "), "{problems:?}");
    std::fs::write(scratch.join("README.md"), readme).unwrap();
    // A differently cased name is another file to GitHub, on any file system.
    std::fs::rename(scratch.join("SECURITY.md"), scratch.join("Security.md")).unwrap();
    assert_eq!(
        security_link_problems(&scratch),
        ["SECURITY.md does not exist"]
    );
    std::fs::rename(scratch.join("Security.md"), scratch.join("SECURITY.md")).unwrap();
    assert_eq!(security_link_problems(&scratch), Vec::<String>::new());
    #[cfg(unix)]
    {
        // The policy as a symbolic link, then `docs` as one. What a link
        // leads to is not read: the policy it leads to links nothing, and
        // the boundaries behind a linked `docs` link nothing either.
        let real = scratch.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("SECURITY.md"), "").unwrap();
        std::fs::rename(scratch.join("SECURITY.md"), scratch.join("kept.md")).unwrap();
        std::os::unix::fs::symlink(real.join("SECURITY.md"), scratch.join("SECURITY.md")).unwrap();
        assert_eq!(
            security_link_problems(&scratch),
            ["SECURITY.md is a symbolic link"]
        );
        std::fs::remove_file(scratch.join("SECURITY.md")).unwrap();
        std::fs::rename(scratch.join("kept.md"), scratch.join("SECURITY.md")).unwrap();
        std::fs::rename(scratch.join("docs"), real.join("docs")).unwrap();
        write("real/docs/boundaries.md", "");
        std::os::unix::fs::symlink(real.join("docs"), scratch.join("docs")).unwrap();
        assert_eq!(
            security_link_problems(&scratch),
            ["docs is a symbolic link"]
        );
    }
}

#[test]
fn a_security_link_counts_only_when_it_resolves_to_the_file() {
    let wanted = ["SECURITY.md", "docs/security-review.md"];
    // Relative to the linking file, with or without a fragment or title, and
    // as a reference-style link.
    let good = "See [policy](SECURITY.md#reporting) and [review][r].\n\n\
                [r]: ./docs/security-review.md \"title\"\n";
    assert_eq!(
        missing_links("README.md", good, &wanted),
        Vec::<String>::new()
    );
    // From a subdirectory, relative or from the root (GitHub resolves a
    // leading `/` from the repository root), around a badge image, with
    // code or emphasis as its text, and with a query.
    for nested in [
        "[policy](../SECURITY.md) [review](security-review.md)",
        "[policy](/SECURITY.md) [review](/docs/security-review.md)",
        "[![badge](badge.svg)](../SECURITY.md) `x` [review](<security-review.md>)",
        "[`policy`](./../SECURITY.md?plain=1) [**review**](security-review.md?a=b#c)",
        "[policy](../SECURITY.md) [review](./x:y/../security-review.md)",
        "[§](../SECURITY.md) [→](security-review.md)",
    ] {
        assert_eq!(
            missing_links("docs/boundaries.md", nested, &wanted),
            Vec::<String>::new(),
            "{nested}"
        );
    }
    // CommonMark escapes and entities are decoded before the target is read.
    assert_eq!(
        missing_links(
            "README.md",
            "[policy](SECURITY\\.md) [review](docs/security&#45;review.md)",
            &wanted
        ),
        Vec::<String>::new()
    );
    // The same targets from the wrong directory, from the root where the
    // file is not, above the root, as an external URL or autolink, as plain
    // text, only as link text, as an image, where a reader sees no link (a
    // code span, a fenced or indented code block, an HTML comment, a link
    // with no visible text or only an image with no source, a footnote,
    // referenced or not), or with an empty path
    // segment, which
    // GitHub does not open as the file, do not count.
    for bad in [
        "[policy](../SECURITY.md) [review](security-review.md)",
        "[policy](/docs/SECURITY.md) [review](/security-review.md)",
        "[policy](../../SECURITY.md) [review](../docs/security-review.md)",
        "[policy](https://example.invalid/SECURITY.md) \
         <https://example.invalid/docs/security-review.md>",
        "SECURITY.md and docs/security-review.md",
        "[SECURITY.md](#security) [docs/security-review.md](#review)",
        "![policy](SECURITY.md) ![review](docs/security-review.md)",
        "`[policy](SECURITY.md)` ``[review](docs/security-review.md)``",
        "````md\n```\n[policy](SECURITY.md)\n```\n[review](docs/security-review.md)\n````",
        "Text.\n\n    [policy](SECURITY.md)\n\n<!--\n[review](docs/security-review.md)\n-->",
        "a <!-- [policy](SECURITY.md) [review](docs/security-review.md) --> b",
        "[](SECURITY.md) [ ](docs/security-review.md)",
        "[policy](SECURITY.md/) [review](docs//security-review.md)",
        "[policy](SECURITY.md/.) [review](docs/security-review.md/x/..)",
        "[^1] [^2]\n\n[^1]: SECURITY.md\n[^2]: docs/security-review.md\n",
        "See[^1].\n\n[^1]: The [policy](SECURITY.md).\n[^2]: [review](docs/security-review.md)\n",
        "[![]()](SECURITY.md) [![alt]( )](docs/security-review.md)",
        "![see [policy](SECURITY.md)](a.png) ![![x](b.png) [review](docs/security-review.md)](c.png)",
        "[\u{200B}\u{AD}\u{3164}](SECURITY.md) [\u{FEFF}\u{2060} \u{202E}\u{2800}\u{E0041}](docs/security-review.md)",
        "[policy](file:SECURITY.md) [review](a+b.c-d:docs/security-review.md)",
        // Not decoded or parsed: a required link written so is reported
        // missing (docs/testing.md).
        "[policy](.\\SECURITY.md) [review](docs\\security-review.md)",
        "[policy](SECURITY%2Emd) [review](docs%2Fsecurity-review.md)",
        "<a href=\"SECURITY.md\">policy</a> <a href=\"docs/security-review.md\">review</a>",
    ] {
        assert_eq!(
            missing_links("README.md", bad, &wanted),
            vec![
                "README.md does not link SECURITY.md".to_string(),
                "README.md does not link docs/security-review.md".to_string(),
            ],
            "{bad}"
        );
    }
}

/// The problems of the code spans in `text`, docs/security-review.md at
/// `root` (DOC-T008), so its review priorities never send a reviewer to a
/// file that moved: a span that names a repository path (starting with
/// `engine/`, `src/`, `fuzz/`, `limbo/`, `pkits/`, `references/`, `tests/` or `docs/`) must name an existing
/// file, or directory when it ends with `/`, reached as `document_problem`
/// requires (exact names, no symbolic link, no `..`); a bare `.rs` name,
/// which no check could find, is reported; and a span that is a Rust name
/// with an underscore or an uppercase letter (`evaluate_crls`,
/// `HttpCrlSource`, `Logger`) must occur as a whole word in one of the `.rs`
/// files the text names. A word in a comment or string counts too.
fn security_review_problems(root: &Path, text: &str) -> Vec<String> {
    use pulldown_cmark::{Event, Parser};
    const PREFIXES: [&str; 8] = [
        "engine/",
        "src/",
        "fuzz/",
        "limbo/",
        "pkits/",
        "references/",
        "tests/",
        "docs/",
    ];
    let spans: Vec<String> = Parser::new_ext(text, markdown_options())
        .filter_map(|event| match event {
            Event::Code(code) => Some(code.into_string()),
            _ => None,
        })
        .collect();
    let mut problems = Vec::new();
    let mut sources = String::new();
    for span in &spans {
        if PREFIXES.iter().any(|prefix| span.starts_with(prefix)) {
            let (path, directory) = match span.strip_suffix('/') {
                Some(path) => (path, true),
                None => (span.as_str(), false),
            };
            if let Some(problem) = entry_problem(root, path, directory) {
                problems.push(format!("`{span}`: {problem}"));
            } else if span.ends_with(".rs") {
                match std::fs::read_to_string(root.join(path)) {
                    Ok(text) => {
                        sources.push_str(&text);
                        sources.push('\n');
                    }
                    Err(error) => problems.push(format!("`{span}`: {error}")),
                }
            }
        } else if span.ends_with(".rs") {
            problems.push(format!("`{span}` is not a path from the repository root"));
        }
    }
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    // Whole words of the sources, not parts of longer names.
    let held: BTreeSet<&str> = names::words(&sources).collect();
    for span in &spans {
        let name = span.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && span.chars().all(word)
            && (span.contains('_') || span.chars().any(|c| c.is_ascii_uppercase()));
        if name && !held.contains(span.as_str()) {
            problems.push(format!("`{span}` is in none of the files named"));
        }
    }
    problems.sort();
    problems.dedup();
    problems
}

#[test]
fn the_security_review_cites_paths_and_names_that_exist() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("docs/security-review.md")).unwrap();
    assert_eq!(security_review_problems(root, &text), Vec::<String>::new());
    // A scan that checked nothing would pass above.
    assert!(text.contains("`engine/src/trust/revocation.rs`") && text.contains("`evaluate_crls`"));
}

#[test]
fn a_moved_file_or_renamed_name_in_the_security_review_is_reported() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = "`engine/src/trust/revocation.rs` (`evaluate_crls`), `src/crl.rs` \
                (`HttpCrlSource`), `engine/src/trust/`, `pkits/src/main.rs`, \
                `limbo/src/main.rs`, `fuzz/targets.txt` and `cargo test --locked`.";
    assert_eq!(security_review_problems(root, text), Vec::<String>::new());
    let broken = "`engine/src/gone.rs`, `engine/src/trust.rs/`, `engine/src/cms.rs` \
                  (`evaluate_crls_renamed`, `NoSuchType`, `Nosuch`, `evaluate`), \
                  `names.rs`, `engine/src/../src/crl.rs`, `engine/src/Trust.rs`, \
                  `pkits/src/gone.rs`, `limbo/gone/`, `fuzz/gone.txt`, \
                  and ``evaluate_crls`` in a file not named.";
    assert_eq!(
        security_review_problems(root, broken),
        [
            "`NoSuchType` is in none of the files named",
            "`Nosuch` is in none of the files named",
            "`engine/src/../src/crl.rs`: engine/src/.. does not exist",
            "`engine/src/Trust.rs`: engine/src/Trust.rs does not exist",
            "`engine/src/gone.rs`: engine/src/gone.rs does not exist",
            "`engine/src/trust.rs/`: engine/src/trust.rs is not a directory",
            "`evaluate_crls_renamed` is in none of the files named",
            "`evaluate_crls` is in none of the files named",
            "`fuzz/gone.txt`: fuzz/gone.txt does not exist",
            "`limbo/gone/`: limbo/gone does not exist",
            "`names.rs` is not a path from the repository root",
            "`pkits/src/gone.rs`: pkits/src/gone.rs does not exist",
        ]
    );
}
