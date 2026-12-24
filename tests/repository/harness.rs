//! The harness's data (docs/harness.md): the task scope a task document
//! carries under "## Task scope", and the words a skill or a document quotes
//! from AGENTS.md and docs/testing.md.
//!
//! A task scope is checked in each task document that has one, and required
//! in the record of a task finished after the rule began
//! ([`SCOPE_REQUIRED_AFTER_PR`]). The checks are of form and of references
//! (a file an open task names is in the tree, a named milestone has its
//! file, an entry an open task reads is in an index, an ID has a task's
//! shape): whether a scope says the right thing is the review's question.

use std::collections::BTreeSet;

use yaml_rust2::{Yaml, YamlLoader};

use crate::{
    markdown_options,
    milestones::{as_task, milestone_files},
    tasks::{document_id, open_entry_heading, read, root, scopes, task_documents},
};

/// The heading a task scope sits under, written exactly but for blanks at
/// its end.
const HEADING: &str = "## Task scope";

/// The record of a task finished in a pull request numbered above this one
/// must carry a task scope. It is the last pull request opened before the
/// rule landed: a task finished in it or in an earlier one was taken before
/// the rule held.
const SCOPE_REQUIRED_AFTER_PR: u32 = 346;

/// The fields every task scope has, and those it may have.
const REQUIRED: [&str; 14] = [
    "outcome",
    "changelog",
    "changes",
    "must_not_change",
    "entries_read",
    "entries_changed",
    "cases",
    "done_when",
    "ask_first",
    "depends_on",
    "touches",
    "review",
    "milestone",
    "checked_against",
];
const OPTIONAL: [&str; 4] = ["already_done", "open_points", RISK, CLAIMED];

/// The risk class a scope gives its pull request (docs/glossary.md, "risk
/// class"): `low: <reason>` or `high: <reason>`, and high when the field is
/// absent. `scripts/pr-check.sh` reads the line, so it starts on the key's
/// line in double quotes.
const RISK: &str = "risk";

/// The field a session writes first, alone, with the date: the task is held
/// and its scope is being written (the take-task skill, section 2). It is
/// the first commit of the task's draft pull request, so it is all an open
/// task's scope has to hold; a record never has it.
const CLAIMED: &str = "claimed";

/// How `ask_first` begins when the task has a question for the owner: with
/// [`ASKED`] until the owner answers, then with [`ANSWERED`] and the date.
const ASKED: &str = "not answered: ";
const ANSWERED: &str = "answered ";

/// Whether `value` is a date of the calendar written `YYYY-MM-DD`.
fn is_date(value: &str) -> bool {
    let written = value.len() == 10
        && value.bytes().enumerate().all(|(at, b)| match at {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        });
    if !written {
        return false;
    }
    let number = |from: usize, to: usize| value[from..to].parse::<u32>().unwrap_or(0);
    let (year, month, day) = (number(0, 4), number(5, 7), number(8, 10));
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    (1..=days).contains(&day)
}

/// A `#` heading that reads as the scope's and is not [`HEADING`] exactly:
/// another level, another case, an indent, more blanks between its words,
/// or punctuation or more words after it. Such a block would be read by no
/// check.
fn near_heading(text: &str) -> Option<&str> {
    text.lines().map(str::trim_end).find(|line| {
        let title = line.trim_start().trim_start_matches('#');
        let words: Vec<String> = title
            .split(|c: char| !c.is_alphanumeric())
            .filter(|word| !word.is_empty())
            .map(str::to_lowercase)
            .collect();
        title.len() < line.trim_start().len()
            && words.starts_with(&["task".to_owned(), "scope".to_owned()])
            && *line != HEADING
    })
}

/// The YAML of the fenced block under [`HEADING`]: `None` when the document
/// has no such heading, an error when the heading is not followed by a
/// ```` ```yaml ```` block that closes.
pub(crate) fn scope_block(text: &str) -> Option<Result<String, String>> {
    block_under(text, HEADING)
}

/// The same under another `heading`.
fn block_under(text: &str, heading: &str) -> Option<Result<String, String>> {
    let mut lines = text.lines().skip_while(|line| line.trim_end() != heading);
    lines.next()?;
    let mut lines = lines.skip_while(|line| line.trim().is_empty());
    if lines.next().map(str::trim_end) != Some("```yaml") {
        return Some(Err(format!(
            "\"{heading}\" is not followed by a ```yaml block"
        )));
    }
    let mut yaml = String::new();
    for line in lines {
        if line.trim_end() == "```" {
            return Some(Ok(yaml));
        }
        yaml.push_str(line);
        yaml.push('\n');
    }
    Some(Err(format!("the block under \"{heading}\" does not close")))
}

/// Whether `value` is one decision entry ID of a listed scope, such as
/// `PATH-006`.
fn is_entry(value: &str, scopes: &[String]) -> bool {
    value.rsplit_once('-').is_some_and(|(scope, number)| {
        scopes.iter().any(|s| s == scope)
            && number.len() == 3
            && number.bytes().all(|b| b.is_ascii_digit())
    })
}

/// The files a scope's text names: each `path/to/file.ext` in single
/// backticks, whatever the extension, with a `:line` dropped, unless the
/// item marks it "(new)" right after.
fn named_files(item: &str) -> Vec<&str> {
    let mut files = Vec::new();
    let mut parts = item.split('`');
    parts.next();
    while let (Some(span), Some(after)) = (parts.next(), parts.next()) {
        let path = span.split(':').next().unwrap_or(span);
        let is_path = !path.contains(char::is_whitespace)
            && path
                .rsplit_once('/')
                .is_some_and(|(_, file)| file.contains('.'));
        if is_path && !after.trim_start().starts_with("(new)") {
            files.push(path);
        }
    }
    files
}

/// What is wrong with the task scope of the task `id`, whose YAML is `yaml`:
/// a missing or unknown field, a field of the wrong shape, an ID that is no
/// task's or entry's, a milestone with no file and, for an open task (one
/// of `open_tasks`), a named file that `exists` does not find or an entry
/// under `entries_read` that is not one of `entries`. A task under
/// `depends_on` or `touches` may have finished since: its ID has a listed
/// scope here, and the task-tracking check finds its number below that
/// scope's next one. `depends_on` is one line, as `scripts/status.sh` reads
/// it. A record's scope is whole: it is not a claim and its question, if it
/// had one, is answered.
fn scope_problems(
    id: &str,
    yaml: &str,
    open_tasks: &BTreeSet<&str>,
    scopes: &[String],
    milestones: &BTreeSet<String>,
    entries: &BTreeSet<String>,
    exists: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    let documents = match YamlLoader::load_from_str(yaml) {
        Ok(documents) => documents,
        Err(error) => return vec![format!("{id}: the task scope is not valid YAML: {error}")],
    };
    let [Yaml::Hash(fields)] = documents.as_slice() else {
        return vec![format!("{id}: the task scope is not one YAML mapping")];
    };
    let open = open_tasks.contains(id);
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    for key in fields.keys() {
        match key.as_str() {
            Some(key) if REQUIRED.contains(&key) || OPTIONAL.contains(&key) => {
                seen.insert(key.to_owned());
            }
            _ => problems.push(format!("{id}: the task scope has an unknown field {key:?}")),
        }
    }
    if seen.contains(CLAIMED) {
        let dated = matches!(
            fields.get(&Yaml::String(CLAIMED.to_owned())),
            Some(Yaml::String(date)) if is_date(date)
        );
        if !dated {
            problems.push(format!("{id}: `{CLAIMED}` is not `<YYYY-MM-DD>`"));
        }
        if !open {
            problems.push(format!(
                "{id}: a finished task's scope still says `{CLAIMED}`"
            ));
        }
        // The claim alone: the scope is still being written.
        if fields.len() == 1 {
            return problems;
        }
    }
    for key in REQUIRED {
        if !seen.contains(key) {
            problems.push(format!("{id}: the task scope has no `{key}`"));
        }
    }
    let field = |key: &str| fields.get(&Yaml::String(key.to_owned()));
    // A nonblank string.
    let text = |key: &str, problems: &mut Vec<String>| -> Option<String> {
        match field(key)? {
            Yaml::String(value) if !value.trim().is_empty() => Some(value.clone()),
            _ => {
                problems.push(format!("{id}: `{key}` is not a nonblank string"));
                None
            }
        }
    };
    // A list of nonblank strings, nonempty where `needed`.
    let list = |key: &str, needed: bool, problems: &mut Vec<String>| -> Vec<String> {
        let Some(value) = field(key) else {
            return Vec::new();
        };
        let items: Option<Vec<String>> = value.as_vec().map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().filter(|s| !s.trim().is_empty()))
                .map(str::to_owned)
                .collect()
        });
        match items {
            Some(items) if items.len() == value.as_vec().map_or(0, Vec::len) => {
                if needed && items.is_empty() {
                    problems.push(format!("{id}: `{key}` is empty"));
                }
                items
            }
            _ => {
                problems.push(format!("{id}: `{key}` is not a list of nonblank strings"));
                Vec::new()
            }
        }
    };
    text("outcome", &mut problems);
    text("changelog", &mut problems);
    if let Some(ask) = text("ask_first", &mut problems) {
        let answered = ask
            .strip_prefix(ANSWERED)
            .and_then(|rest| rest.split_once(": "))
            .is_some_and(|(date, answer)| is_date(date) && !answer.trim().is_empty());
        let asked = ask
            .strip_prefix(ASKED)
            .is_some_and(|question| !question.trim().is_empty());
        if ask != "none" && !answered && !asked {
            problems.push(format!(
                "{id}: `ask_first` is not `none`, `{ASKED}<question>` or \
                 `{ANSWERED}<YYYY-MM-DD>: <question and answer>`"
            ));
        }
        if asked && !open {
            problems.push(format!(
                "{id}: a finished task's `ask_first` is still \"{}\"",
                ASKED.trim_end_matches(": ")
            ));
        }
    }
    let mut sites = list("changes", true, &mut problems);
    sites.extend(list("must_not_change", true, &mut problems));
    sites.extend(list("done_when", true, &mut problems));
    list("cases", false, &mut problems);
    list("already_done", false, &mut problems);
    list("open_points", false, &mut problems);
    for key in ["entries_read", "entries_changed"] {
        for entry in list(key, false, &mut problems) {
            if !is_entry(&entry, scopes) {
                problems.push(format!(
                    "{id}: `{key}` names {entry:?}, which is no decision entry ID"
                ));
            } else if open && key == "entries_read" && !entries.contains(&entry) {
                problems.push(format!("{id}: `{key}` names {entry}, which no index has"));
            }
        }
    }
    for key in ["depends_on", "touches"] {
        let tasks = list(key, false, &mut problems);
        for task in &tasks {
            if !as_task(task).is_some_and(|(scope, _)| scopes.contains(&scope) && task != id) {
                problems.push(format!(
                    "{id}: `{key}` names {task:?}, which is no other task's ID"
                ));
            }
        }
        // `scripts/status.sh` reads the IDs on the line that starts with the
        // key: the whole list is there, and nothing else is.
        let line = format!("{key}: [{}]", tasks.join(", "));
        let written: Vec<&str> = yaml
            .lines()
            .filter(|l| l.trim_start_matches(['"', '\'']).starts_with(key))
            .collect();
        if key == "depends_on" && seen.contains(key) && written != [line.as_str()] {
            problems.push(format!(
                "{id}: `{key}` is not written on one line as `{line}`"
            ));
        }
    }
    if let Some(review) = text("review", &mut problems) {
        let reason = review
            .strip_prefix("opus: ")
            .or_else(|| review.strip_prefix("sonnet: "));
        if reason.is_none_or(|reason| reason.trim().is_empty()) {
            problems.push(format!(
                "{id}: `review` is not `opus: <reason>` or `sonnet: <reason>`"
            ));
        }
    }
    if let Some(risk) = text(RISK, &mut problems) {
        let class = ["low", "high"].into_iter().find(|class| {
            risk.strip_prefix(class)
                .and_then(|rest| rest.strip_prefix(": "))
                .is_some_and(|reason| !reason.trim().is_empty())
        });
        match class {
            None => problems.push(format!(
                "{id}: `{RISK}` is not `low: <reason>` or `high: <reason>`"
            )),
            Some(class) => {
                let start = format!("{RISK}: \"{class}: ");
                if !yaml.lines().any(|line| line.starts_with(&start)) {
                    problems.push(format!(
                        "{id}: `{RISK}` does not start on one line as `{start}`"
                    ));
                }
            }
        }
    }
    if let Some(milestone) = text("milestone", &mut problems)
        && milestone != "none"
        && !milestones.contains(&milestone)
    {
        problems.push(format!(
            "{id}: `milestone` names {milestone:?}, and milestones/{milestone}.txt is not there"
        ));
    }
    if let Some(checked) = text("checked_against", &mut problems) {
        let good = checked.split_once(' ').is_some_and(|(commit, date)| {
            (7..=40).contains(&commit.len())
                && commit
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && is_date(date)
        });
        if !good {
            problems.push(format!(
                "{id}: `checked_against` is not `<commit> <YYYY-MM-DD>`"
            ));
        }
    }
    if open {
        for site in &sites {
            for file in named_files(site) {
                if !exists(file) {
                    problems.push(format!(
                        "{id}: the task scope names `{file}`, which is not in the tree \
                         (write \"(new)\" after a file the task adds)"
                    ));
                }
            }
        }
    }
    problems
}

/// The pull request a record's header names ("finished in PR #55", the PR
/// possibly a link), read from the header's first lines.
fn record_pr(text: &str) -> Option<u32> {
    let header = text.lines().take(6).collect::<Vec<_>>().join(" ");
    let (_, rest) = header.split_once("**, finished in ")?;
    let digits: String = rest
        .trim_start_matches('[')
        .strip_prefix("PR #")?
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// What is wrong with the task document `name`, and whether it holds a
/// task scope that `scope` was given: a heading that only reads as the
/// scope's, a block that is not fenced or does not close, what `scope`
/// finds in the block, and no block in the record of a task finished after
/// the rule.
fn document_problems(
    name: &str,
    text: &str,
    scope: &dyn Fn(&str) -> Vec<String>,
) -> (Vec<String>, bool) {
    let mut problems = Vec::new();
    if let Some(heading) = near_heading(text) {
        problems.push(format!(
            "docs/tasks/{name}: {heading:?} is not \"{HEADING}\", so no check reads its block"
        ));
    }
    let has_scope = match scope_block(text) {
        Some(Ok(yaml)) => {
            problems.extend(scope(&yaml));
            true
        }
        Some(Err(problem)) => {
            problems.push(format!("docs/tasks/{name}: {problem}"));
            false
        }
        None => {
            if record_pr(text).is_some_and(|pr| pr > SCOPE_REQUIRED_AFTER_PR) {
                problems.push(format!(
                    "docs/tasks/{name} is the record of a task finished after PR \
                     #{SCOPE_REQUIRED_AFTER_PR} and has no \"{HEADING}\""
                ));
            }
            false
        }
    };
    (problems, has_scope)
}

/// What is wrong with the task scope that the description of a pull request
/// holds under `heading` for the task `id`, of which the commit holds no
/// document: what [`document_problems`] finds in a document, and no block at
/// all. The scope of a second task is under [`HEADING`], a colon and its ID.
fn description_problems(
    id: &str,
    heading: &str,
    text: &str,
    scope: &dyn Fn(&str) -> Vec<String>,
) -> Vec<String> {
    let of_a_task = |line: &str| {
        line.strip_prefix(HEADING)
            .and_then(|rest| rest.strip_prefix(": "))
            .is_some_and(|id| as_task(id).is_some())
    };
    let others: Vec<&str> = text.lines().filter(|line| !of_a_task(line)).collect();
    let mut problems: Vec<String> = near_heading(&others.join("\n"))
        .map(|near| format!("{id}: {near:?} is not \"{HEADING}\" or \"{HEADING}: <ID>\""))
        .into_iter()
        .collect();
    match block_under(text, heading) {
        Some(Ok(yaml)) => problems.extend(scope(&yaml)),
        Some(Err(problem)) => problems.push(format!("{id}: {problem}")),
        None => problems.push(format!("{id}: there is no \"{heading}\"")),
    }
    problems
}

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

#[test]
fn every_task_scope_has_its_fields_and_names_what_exists() {
    let todo = read("TODO.md");
    let open: BTreeSet<&str> = todo.lines().filter_map(open_entry_heading).collect();
    assert!(
        !open.is_empty() && open.iter().all(|id| as_task(id).is_some()),
        "the scan finds the open tasks"
    );
    let scopes = scopes();
    let milestones: BTreeSet<String> = milestone_files().into_keys().collect();
    // The decision entries: each `### <ID>: <title>` of a document directly
    // under `docs/`.
    let entries: BTreeSet<String> = std::fs::read_dir(root().join("docs"))
        .expect("docs/ is read")
        .filter_map(|entry| std::fs::read_to_string(entry.unwrap().path()).ok())
        .flat_map(|text| {
            text.lines()
                .filter_map(|line| line.strip_prefix("### ")?.split_once(": "))
                .map(|(entry, _)| entry.to_owned())
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(entries.contains("CRL-008"), "the scan finds the entries");
    let exists = |path: &str| root().join(path).is_file();
    assert!(
        exists("AGENTS.md") && !exists("docs") && !exists("docs/no-such.md"),
        "a named file is looked for in the tree"
    );
    let (mut problems, mut checked) = (Vec::new(), 0);
    for (name, text) in task_documents() {
        let (Some(text), Some((scope, number))) = (text, document_id(&name)) else {
            continue;
        };
        let id = format!("{scope}-T{number:03}");
        let (found, has_scope) = document_problems(&name, &text, &|yaml| {
            scope_problems(&id, yaml, &open, &scopes, &milestones, &entries, &exists)
        });
        problems.extend(found);
        checked += usize::from(has_scope);
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert!(checked >= 3, "the scan finds the task scopes: {checked}");
    // The template a session copies is a scope the check passes, and shows
    // every field but the claim. Its files are examples.
    let template = scope_block(&read(".claude/skills/take-task/scope.md"))
        .expect("the template has the heading")
        .expect("and the block");
    let task = *open.first().expect("a task is open");
    assert_eq!(
        scope_problems(
            task,
            &template,
            &open,
            &scopes,
            &milestones,
            &entries,
            &|_| true
        ),
        Vec::<String>::new()
    );
    for key in REQUIRED
        .iter()
        .chain(&OPTIONAL)
        .filter(|key| **key != CLAIMED)
    {
        assert!(
            template
                .lines()
                .any(|line| line.starts_with(&format!("{key}:"))),
            "the template has no `{key}`"
        );
    }
}

/// Run by `scripts/pr-check.sh` for a task of which the commit holds no
/// document, with the task, its scope's heading and a file of the description
/// in the environment.
/// The scope is held to the rules for a finished task's.
#[test]
#[ignore = "run by scripts/pr-check.sh on a pull request's description"]
fn the_scope_a_description_holds_is_a_finished_tasks() {
    let given = |name: &str| std::env::var(name).unwrap_or_else(|e| panic!("{name}: {e}"));
    let id = given("PR_CHECK_TASK");
    let text = std::fs::read_to_string(given("PR_CHECK_SCOPE_IN")).expect("the file is read");
    let milestones: BTreeSet<String> = milestone_files().into_keys().collect();
    let none = BTreeSet::new();
    let problems = description_problems(&id, &given("PR_CHECK_HEADING"), &text, &|yaml| {
        // No task is open here, so neither files nor entries are looked for.
        scope_problems(
            &id,
            yaml,
            &BTreeSet::new(),
            &scopes(),
            &milestones,
            &none,
            &|_| true,
        )
    });
    // Each on a line of its own, whatever the harness prints before it.
    println!();
    for problem in &problems {
        println!("scope: problem: {}", problem.replace('\n', " "));
    }
    println!("scope: read");
}

#[test]
fn a_task_scope_is_read_from_its_block_and_its_mistakes_are_named() {
    assert_eq!(scope_block("# X\n\n## Scope\n"), None);
    assert!(scope_block("## Task scope\n\ntext\n").unwrap().is_err());
    assert!(
        scope_block("## Task scope\n```yaml\na: 1\n")
            .unwrap()
            .is_err()
    );
    assert_eq!(
        scope_block("## Task scope\n\n```yaml\na: 1\n```\nmore\n"),
        Some(Ok("a: 1\n".to_owned()))
    );
    // The block as `scripts/status.sh` reads it too: a blank may end the
    // heading and the fences, a line of the block may start as a heading
    // does, and only the first fence that closes ends it.
    assert_eq!(
        scope_block("## Task scope \n\n\n```yaml \na: 1\n## b\n\n```  \nc: 2\n```\n"),
        Some(Ok("a: 1\n## b\n\n".to_owned()))
    );
    assert!(
        scope_block("## Task scope\n\n```yaml\na: 1\n## Later\n")
            .unwrap()
            .is_err()
    );
    // Only the heading written exactly starts it, only a ```yaml fence
    // right after it opens it, and only a bare fence closes it.
    assert_eq!(
        scope_block("## Task scope (draft)\n\n```yaml\na: 1\n```\n"),
        None
    );
    for unfenced in [
        "## Task scope\n\ntext\n\n```yaml\na: 1\n```\n",
        "## Task scope\n\n```text\na: 1\n```\n",
        "## Task scope\n\n```yamlc\na: 1\n```\n",
        "## Task scope\n\n```\na: 1\n```\n",
    ] {
        assert!(scope_block(unfenced).unwrap().is_err(), "{unfenced}");
    }
    assert_eq!(
        scope_block("## Task scope\n\n```yaml\na: 1\n```text\nb: 2\n```\n"),
        Some(Ok("a: 1\n```text\nb: 2\n".to_owned()))
    );
    let good = "\
outcome: The row says which failures carry the EKU.
changelog: none
changes:
  - \"`docs/problems.md`, the row\"
  - \"`tests/cli/new.rs` (new): one test\"
must_not_change: [any verdict]
entries_read: [PATH-006]
entries_changed: []
cases: []
done_when: [\"`cargo test --locked` passes\"]
ask_first: none
depends_on: [TIME-T014]
touches: []
review: \"sonnet: documents and one test\"
milestone: \"0.4.0\"
checked_against: 30c69b1 2026-12-22
";
    let scopes = ["PATH".to_owned(), "TIME".to_owned()];
    let milestones = BTreeSet::from(["0.4.0".to_owned()]);
    let entries = BTreeSet::from(["PATH-006".to_owned()]);
    let exists = |path: &str| path == "docs/problems.md";
    let open_tasks = BTreeSet::from(["PATH-T053", "TIME-T014"]);
    let later = BTreeSet::from(["TIME-T015"]);
    let problems = |yaml: &str, open| {
        let tasks = if open { &open_tasks } else { &later };
        scope_problems(
            "PATH-T053",
            yaml,
            tasks,
            &scopes,
            &milestones,
            &entries,
            &exists,
        )
    };
    assert_eq!(problems(good, true), Vec::<String>::new());
    // The edges of what is accepted: a leap day, a commit written whole, a
    // milestone of none, the optional lists.
    for (from, to) in [
        ("30c69b1 2026-12-22", "30c69b1 2028-02-29"),
        ("30c69b1 2026-12-22", "30c69b1 2000-02-29"),
        (
            "30c69b1 2026-12-22",
            "30c69b130c69b130c69b130c69b130c69b130c69 2026-01-31",
        ),
        ("milestone: \"0.4.0\"", "milestone: none"),
        (
            "ask_first: none",
            "ask_first: none\nalready_done: [one thing]\nopen_points: [another]",
        ),
        ("sonnet: documents", "opus: code"),
        (
            "ask_first: none",
            "ask_first: none\nrisk: \"low: one document\"",
        ),
        (
            "ask_first: none",
            "ask_first: none\nrisk: \"high: a case\n  and its fixture\"",
        ),
        // An entry the task adds is in no index yet, and only `depends_on`
        // keeps to one line.
        ("entries_changed: []", "entries_changed: [PATH-099]"),
        ("touches: []", "touches:\n  - TIME-T014"),
    ] {
        assert!(good.contains(from), "{from}");
        assert_eq!(
            problems(&good.replacen(from, to, 1), true),
            Vec::<String>::new(),
            "{to}"
        );
    }
    // A task it names may have finished since.
    assert_eq!(
        problems(&good.replace("[TIME-T014]", "[TIME-T015]"), true),
        Vec::<String>::new()
    );
    // A record's files and entries are not looked for: they may have gone.
    let gone = good
        .replace("docs/problems.md", "docs/gone.md")
        .replace("[PATH-006]", "[PATH-007]")
        .replace(" (new)", "");
    assert_eq!(problems(&gone, true).len(), 3);
    assert_eq!(problems(&gone, false), Vec::<String>::new());
    // Each mistake is named, and only it.
    for (from, to, problem) in [
        ("changelog: none\n", "", "has no `changelog`"),
        (
            "ask_first: none",
            "ask_first: none\nextra: 1",
            "unknown field",
        ),
        (
            "outcome: The",
            "outcome: [The]\n#",
            "`outcome` is not a nonblank string",
        ),
        (
            "must_not_change: [any verdict]",
            "must_not_change: []",
            "`must_not_change` is empty",
        ),
        ("[PATH-006]", "[PATH-T006]", "no decision entry ID"),
        ("[PATH-006]", "[XYZ-006]", "no decision entry ID"),
        ("[PATH-006]", "[PATH-007]", "PATH-007, which no index has"),
        // `depends_on` in any form but the one line the status script reads.
        (
            "depends_on: [TIME-T014]",
            "depends_on:\n  - TIME-T014",
            "`depends_on` is not written on one line",
        ),
        (
            "depends_on: [TIME-T014]",
            "depends_on: [TIME-T014,\n  TIME-T015]",
            "`depends_on` is not written on one line",
        ),
        (
            "depends_on: [TIME-T014]",
            "\"depends_on\": [TIME-T014]",
            "`depends_on` is not written on one line",
        ),
        (
            "depends_on: [TIME-T014]",
            "depends_on: [TIME-T014] # after TIME-T015",
            "`depends_on` is not written on one line",
        ),
        (
            "30c69b1 2026-12-22",
            "30c69b1 2026-02-30",
            "`checked_against` is not",
        ),
        ("[TIME-T014]", "[TIME-014]", "no other task's ID"),
        ("[TIME-T014]", "[PATH-T053]", "no other task's ID"),
        ("ask_first: none", "ask_first: asked", "`ask_first` is not"),
        (
            "ask_first: none",
            "ask_first: \"not answered: \"",
            "`ask_first` is not",
        ),
        (
            "ask_first: none",
            "ask_first: \"answered soon: keep it\"",
            "`ask_first` is not",
        ),
        (
            "ask_first: none",
            "ask_first: none\nclaimed: soon",
            "`claimed` is not",
        ),
        (
            "sonnet: documents and one test",
            "haiku: cheap",
            "`review` is not",
        ),
        // The class, and the one line `scripts/pr-check.sh` reads it from.
        (
            "ask_first: none",
            "ask_first: none\nrisk: medium",
            "`risk` is not",
        ),
        (
            "ask_first: none",
            "ask_first: none\nrisk: \"low: \"",
            "`risk` is not",
        ),
        (
            "ask_first: none",
            "ask_first: none\nrisk: >-\n  low: one document",
            "`risk` does not start on one line",
        ),
        (
            "ask_first: none",
            "ask_first: none\nrisk: 'high: a case'",
            "`risk` does not start on one line",
        ),
        (
            "\"0.4.0\"",
            "\"0.9.0\"",
            "milestones/0.9.0.txt is not there",
        ),
        (
            "30c69b1 2026-12-22",
            "main 2026-12-22",
            "`checked_against` is not",
        ),
        (
            "30c69b1 2026-12-22",
            "30c69b1 22 December",
            "`checked_against` is not",
        ),
        (
            "`docs/problems.md`",
            "`docs/gone.md`",
            "`docs/gone.md`, which is not in the tree",
        ),
        (" (new)", "", "`tests/cli/new.rs`, which is not in the tree"),
        // A date is one of the calendar, written `YYYY-MM-DD`.
        (
            "30c69b1 2026-12-22",
            "30c69b1 2026-04-31",
            "`checked_against` is not",
        ),
        (
            "30c69b1 2026-12-22",
            "30c69b1 2026-02-29",
            "`checked_against` is not",
        ),
        (
            "30c69b1 2026-12-22",
            "30c69b1 2100-02-29",
            "`checked_against` is not",
        ),
        (
            "30c69b1 2026-12-22",
            "30c69b1 2026-00-10",
            "`checked_against` is not",
        ),
        (
            "30c69b1 2026-12-22",
            "30c69b1 2026-12-00",
            "`checked_against` is not",
        ),
        (
            "30c69b1 2026-12-22",
            "30c69b1 2026/12-22",
            "`checked_against` is not",
        ),
        (
            "30c69b1 2026-12-22",
            "30c69b1 2026-12/22",
            "`checked_against` is not",
        ),
        (
            "30c69b1 2026-12-22",
            "30c69b1 2026-12-2",
            "`checked_against` is not",
        ),
        (
            "30c69b1 2026-12-22",
            "30c69b1 2026-12-222",
            "`checked_against` is not",
        ),
        // A commit is seven to forty hex digits.
        (
            "30c69b1 2026-12-22",
            "30c69b 2026-12-22",
            "`checked_against` is not",
        ),
        (
            "30c69b1 2026-12-22",
            "30c69b130c69b130c69b130c69b130c69b130c69b 2026-12-22",
            "`checked_against` is not",
        ),
        (
            "30c69b1 2026-12-22",
            "30c69bg 2026-12-22",
            "`checked_against` is not",
        ),
        (
            "30c69b1 2026-12-22",
            "30C69B1 2026-12-22",
            "`checked_against` is not",
        ),
        ("[PATH-006]", "[PATH-06]", "no decision entry ID"),
        ("[PATH-006]", "[PATH-0006]", "no decision entry ID"),
        ("[PATH-006]", "[PATH-0A6]", "no decision entry ID"),
        (
            "outcome: The row says which failures carry the EKU.",
            "outcome: \"\"",
            "`outcome` is not a nonblank string",
        ),
        (
            "outcome: The row says which failures carry the EKU.",
            "outcome: \"  \"",
            "`outcome` is not a nonblank string",
        ),
        (
            "ask_first: none",
            "ask_first: \"answered 2026-12-22: \"",
            "`ask_first` is not",
        ),
        (
            "ask_first: none",
            "ask_first: \"answered 2026-12-22 which bound\"",
            "`ask_first` is not",
        ),
        (
            "ask_first: none",
            "ask_first: none\nalready_done: nothing",
            "`already_done` is not a list of nonblank strings",
        ),
        (
            "ask_first: none",
            "ask_first: none\nopen_points: [\"\"]",
            "`open_points` is not a list of nonblank strings",
        ),
        (
            "milestone: \"0.4.0\"",
            "milestone: 0.4",
            "`milestone` is not a nonblank string",
        ),
        // A file named under either of the other two fields is looked for.
        (
            "must_not_change: [any verdict]",
            "must_not_change: [\"`docs/gone.md`\"]",
            "`docs/gone.md`, which is not in the tree",
        ),
        (
            "`cargo test --locked` passes",
            "`docs/gone.md` holds it",
            "`docs/gone.md`, which is not in the tree",
        ),
        ("touches: []", "touches: [TIME-014]", "`touches` names"),
        ("touches: []", "touches: [XYZ-T014]", "`touches` names"),
        ("[TIME-T014]", "[XYZ-T014]", "`depends_on` names"),
        (
            "entries_changed: []",
            "entries_changed: PATH-006",
            "`entries_changed` is not a list of nonblank strings",
        ),
        (
            "entries_changed: []",
            "entries_changed: [PATH-T006]",
            "`entries_changed` names",
        ),
        (
            "changelog: none",
            "changelog: [none]",
            "`changelog` is not a nonblank string",
        ),
        (
            "cases: []",
            "cases: none",
            "`cases` is not a list of nonblank strings",
        ),
        (
            "changes:\n  - \"`docs/problems.md`, the row\"\n  - \"`tests/cli/new.rs` (new): one test\"\n",
            "changes: []\n",
            "`changes` is empty",
        ),
        (
            "done_when: [\"`cargo test --locked` passes\"]",
            "done_when: []",
            "`done_when` is empty",
        ),
        (
            "must_not_change: [any verdict]",
            "must_not_change: [any verdict, \"  \"]",
            "`must_not_change` is not a list of nonblank strings",
        ),
        (
            "sonnet: documents and one test",
            "sonnet:  ",
            "`review` is not",
        ),
    ] {
        assert!(good.contains(from), "{from}");
        let found = problems(&good.replacen(from, to, 1), true);
        assert!(
            found.len() == 1 && found[0].contains(problem),
            "{from} -> {to}: {found:?}"
        );
    }
    // A finished task's scope may name a file a later change removed, an
    // entry a reindex renamed, and tasks that have finished since.
    assert_eq!(
        problems(&good.replace("`docs/problems.md`", "`docs/gone.md`"), false),
        Vec::<String>::new()
    );
    assert_eq!(
        problems(&good.replace("[PATH-006]", "[PATH-007]"), false),
        Vec::<String>::new()
    );
    assert!(is_date("2028-02-29") && !is_date("2026-02-29") && !is_date("2026-13-01"));
    // A heading that only reads as the scope's is named; the exact one and
    // other headings are not.
    assert_eq!(near_heading("# T\n\n## Task scope\n\n## Scope\n"), None);
    // A heading on another subject, and a sentence that starts with the
    // words, are not near it.
    assert_eq!(
        near_heading(
            "# T\n\n## Task list\n\n## The scope\n\n## Task scopes\n\nTask scope is above.\n"
        ),
        None
    );
    for heading in [
        "### Task scope",
        "## Task Scope",
        "## Task scope (draft)",
        "# task scope",
        "## Task  scope",
        "  ## Task scope",
        "## Task scope:",
        "## Task scope.",
        "## Task scope(draft)",
        "## Task scope\u{2014}draft",
    ] {
        assert_eq!(
            near_heading(&format!("# T\n\n{heading}  \n")),
            Some(heading)
        );
    }
    // A question is asked, then answered with its date; a finished task's is
    // answered.
    let asked = good.replace(
        "ask_first: none",
        "ask_first: \"not answered: which bound\"",
    );
    let answered = good.replace(
        "ask_first: none",
        "ask_first: \"answered 2026-12-22: which bound; the owner: none\"",
    );
    assert_eq!(problems(&asked, true), Vec::<String>::new());
    assert_eq!(problems(&answered, true), Vec::<String>::new());
    assert_eq!(problems(&answered, false), Vec::<String>::new());
    let unanswered = problems(&asked, false);
    assert!(
        unanswered.len() == 1 && unanswered[0].contains("is still \"not answered\""),
        "{unanswered:?}"
    );
    // The claim alone is an open task's whole scope while it is written; it
    // may stay beside the fields until they are checked; a record has none.
    assert_eq!(
        problems("claimed: 2026-12-22\n", true),
        Vec::<String>::new()
    );
    assert_eq!(
        problems(&format!("{good}claimed: 2026-12-22\n"), true),
        Vec::<String>::new()
    );
    for record in [
        "claimed: 2026-12-22\n".to_owned(),
        format!("{good}claimed: 2026-12-22\n"),
    ] {
        let found = problems(&record, false);
        assert!(
            found.len() == 1 && found[0].contains("still says `claimed`"),
            "{found:?}"
        );
    }
    // A claim beside one field is a scope with the other fields missing.
    let partial = problems("claimed: 2026-12-22\noutcome: One thing.\n", true);
    assert!(
        partial.len() == REQUIRED.len() - 1 && partial.iter().all(|p| p.contains("has no `")),
        "{partial:?}"
    );
    let undated = problems("claimed: soon\n", true);
    assert!(
        undated.len() == 1 && undated[0].contains("`claimed` is not"),
        "{undated:?}"
    );
    assert_eq!(problems("- a\n", true).len(), 1);
    // One mapping: a second YAML document after it is not read as fields.
    let second = problems(&format!("{good}---\nextra: 1\n"), true);
    assert!(
        second.len() == 1 && second[0].contains("not one YAML mapping"),
        "{second:?}"
    );
    let broken = problems("a: [", true);
    assert!(
        broken.len() == 1 && broken[0].contains("not valid YAML"),
        "{broken:?}"
    );
    assert_eq!(
        named_files(
            "`a/b.rs:12` and `c.rs` and `x y/z.md` and `d/e.md` (new) and `f/g` and `h.i/j` \
             and `tests/fixtures/gone.exe` and `.github/workflows/gone.yaml` and `k/l.md` \
             beside the (new) one"
        ),
        [
            "a/b.rs",
            "tests/fixtures/gone.exe",
            ".github/workflows/gone.yaml",
            "k/l.md"
        ]
    );
    // Words after the task's ID that hold "finished in" name no pull request.
    assert_eq!(
        record_pr("# T\n\nTask detail for **X-T001**; X-T002 was finished in PR #999.\n"),
        None
    );
    assert_eq!(
        record_pr("# T\n\nRecord of **X-T001**, finished in PR #340.\n"),
        Some(340)
    );
    assert_eq!(
        record_pr("# T\n\nRecord of **X-T001**, finished in [PR #55](u)."),
        Some(55)
    );
    assert_eq!(record_pr("# T\n\nTask detail for **X-T001**.\n"), None);
    // Only the header's first lines are read.
    assert_eq!(
        record_pr(
            "# T\n\nTask detail for **X-T001**.\n\nA\n\nB\n\nRecord of **X-T002**, finished in PR #999.\n"
        ),
        None
    );
    // A document whole. An open task's scope is read and what it names is
    // looked for; a record needs a scope only after the rule.
    let document =
        |text: &str| document_problems("path-t053.md", text, &|yaml| problems(yaml, true));
    let fenced = |yaml: &str| {
        format!("# T\n\nTask detail for **PATH-T053**.\n\n{HEADING}\n\n```yaml\n{yaml}```\n")
    };
    assert_eq!(document(&fenced(good)), (Vec::new(), true));
    assert_eq!(
        document("# T\n\nTask detail for **PATH-T053**.\n"),
        (Vec::new(), false)
    );
    let record = |pr: u32| format!("# T\n\nRecord of **PATH-T053**, finished in PR #{pr}.\n");
    assert_eq!(
        document(&record(SCOPE_REQUIRED_AFTER_PR)),
        (Vec::new(), false)
    );
    for (text, has_scope, problem) in [
        (
            record(SCOPE_REQUIRED_AFTER_PR + 1),
            false,
            "is the record of a task finished after PR",
        ),
        (
            fenced(good).replace(HEADING, "### Task scope"),
            false,
            "\"### Task scope\" is not \"## Task scope\"",
        ),
        (fenced(good).replace("```\n", ""), false, "does not close"),
        (
            fenced(good).replace("```yaml\n", ""),
            false,
            "is not followed by a ```yaml block",
        ),
        (
            fenced(&good.replace("docs/problems.md", "docs/gone.md")),
            true,
            "`docs/gone.md`, which is not in the tree",
        ),
    ] {
        let (found, scope) = document(&text);
        assert!(
            found.len() == 1 && found[0].contains(problem) && scope == has_scope,
            "{text:?}: {found:?}"
        );
    }
}

/// The documents a skill or a document under `docs/` quotes by name, each
/// with the name it is cited by: `AGENTS.md, "Pre-1.0 flow"`,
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
/// text of a link. With `whole`, each further quotation joined to that one by
/// a comma, "and" or "or" is read too.
fn quoted_after<'a>(text: &'a str, name: &str, whole: bool) -> Vec<&'a str> {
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
        if !whole {
            continue;
        }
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
/// its words). With `whole`, for a document that says how things are now, a
/// quotation of one or two words also starts a heading, paragraph, item or
/// cell, since a word or two of a section that moved are often left in the
/// text; and the quotations [`quoted_before`] and the further ones of
/// [`quoted_after`] are read. A finished task's record is held to the words
/// that directly follow the name, as they were when it was written.
fn quotations_not_in(text: &str, name: &str, source: &str, whole: bool) -> (Vec<String>, usize) {
    let body = flat(source).to_lowercase();
    let starts = openings(source);
    let text = flat(&without_quoting_code(text));
    let mut quoted = quoted_after(&text, name, whole);
    if whole {
        quoted.extend(quoted_before(&text, name));
    }
    let missing = quoted
        .iter()
        .filter(|words| {
            let words = words.to_lowercase();
            let short = whole && words.split(' ').count() <= 2;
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
    let mut problems = Vec::new();
    for (document, name) in QUOTED {
        let source = read(document);
        // Quotations read in the documents, and in the skills.
        let mut checked = [0, 0];
        for (path, text) in texts.iter().filter(|(path, _)| path != document) {
            let whole = record_pr(text).is_none();
            let (missing, quoted) = quotations_not_in(text, name, &source, whole);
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
        quoted_after(&text, "AGENTS.md", false),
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
        quoted_after("docs/testing.md \"Development cycle\"", "testing.md", true),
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
            source,
            true
        ),
        (Vec::new(), 3)
    );
    assert_eq!(
        quotations_not_in(
            "AGENTS.md \"Task tracking\" and AGENTS.md, \"Two tasks\"; \
             AGENTS.md \"tracking tasks\"",
            "AGENTS.md",
            source,
            true
        ),
        (vec!["Two tasks".to_owned(), "tracking tasks".to_owned()], 3)
    );
    // One or two words start a heading, paragraph, item or cell: words left
    // in a section that moved are no citation of it. A record keeps the
    // looser check.
    for (cited, holds) in [
        ("AGENTS.md \"Task tracking\"", true),
        ("AGENTS.md \"Fail closed\"", true),
        ("AGENTS.md \"Lead in\"", true),
        ("AGENTS.md \"Cell words\"", true),
        ("AGENTS.md \"moved away\"", false),
        ("AGENTS.md \"one commit\"", false),
        ("AGENTS.md \"Fail clo\"", false),
    ] {
        let found = quotations_not_in(cited, "AGENTS.md", source, true).0;
        assert_eq!(found.is_empty(), holds, "{cited}: {found:?}");
    }
    assert_eq!(
        quotations_not_in("AGENTS.md \"moved away\"", "AGENTS.md", source, false),
        (Vec::new(), 1)
    );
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
            quotations_not_in(cited, "AGENTS.md", source, true).0,
            ["No such section"],
            "{cited}"
        );
        assert_eq!(
            quotations_not_in(cited, "AGENTS.md", source, false).0,
            Vec::<String>::new(),
            "{cited}"
        );
    }
    // A further quotation that goes on to another document is not this one's.
    for cited in [
        "AGENTS.md \"Task tracking\" and \"Elsewhere\" in [x.md](x.md)",
        "AGENTS.md \"Task tracking\" and \"Elsewhere\" section of x.md",
    ] {
        assert_eq!(
            quotations_not_in(cited, "AGENTS.md", source, true),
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
            quotations_not_in(shown, "AGENTS.md", source, true),
            (Vec::new(), 0),
            "{shown}"
        );
    }
}
