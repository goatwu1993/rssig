//! The milestone files under `milestones/` and `scripts/status.sh`, which
//! counts a milestone from them, `TODO.md`, the task forms and the open
//! pull requests.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use crate::tasks::{document_id, open_entry_heading, read, root, scopes, task_documents, task_ids};

/// The one task ID `value` is, written whole.
pub(crate) fn as_task(value: &str) -> Option<(String, u32)> {
    match task_ids(value).as_slice() {
        [(scope, number)] if value == format!("{scope}-T{number:03}") => {
            Some((scope.clone(), *number))
        }
        _ => None,
    }
}

/// A milestone file's lines: its release task, its required tasks, its
/// if-ready tasks and those taken out, with what is wrong with the file.
#[derive(Default, Debug, PartialEq)]
struct Milestone {
    release: Vec<String>,
    required: Vec<String>,
    if_ready: Vec<String>,
    out: Vec<String>,
    problems: Vec<String>,
}

fn milestone(name: &str, text: &str, scopes: &[String]) -> Milestone {
    let mut read = Milestone::default();
    let mut seen = BTreeMap::new();
    // `lines` drops a carriage return that awk, in the script, would keep.
    if text.contains('\r') {
        read.problems
            .push(format!("{name} holds a carriage return"));
    }
    for line in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let listed = match line.split_once(' ') {
            Some(("release", task)) => Some((&mut read.release, task)),
            Some(("required", task)) => Some((&mut read.required, task)),
            Some(("if-ready", task)) => Some((&mut read.if_ready, task)),
            Some(("out", task)) => Some((&mut read.out, task)),
            _ => None,
        };
        match listed {
            Some((list, task))
                if as_task(task).is_some_and(|(scope, _)| scopes.contains(&scope)) =>
            {
                if let Some(first) = seen.insert(task.to_owned(), line.to_owned()) {
                    read.problems
                        .push(format!("{name} lists {task} twice: {first:?}, {line:?}"));
                }
                list.push(task.to_owned());
            }
            _ => read.problems.push(format!(
                "{name} has a line that is not `release|required|if-ready|out <ID>`: {line:?}"
            )),
        }
    }
    if read.release.len() != 1 {
        read.problems
            .push(format!("{name} does not name one release task"));
    }
    read
}

/// The milestone files, by version: every regular `*.txt` under
/// `milestones/`.
pub(crate) fn milestone_files() -> BTreeMap<String, String> {
    std::fs::read_dir(root().join("milestones"))
        .expect("milestones/ is read")
        .filter_map(|entry| {
            let name = entry.unwrap().file_name().into_string().unwrap();
            let version = name.strip_suffix(".txt")?.to_owned();
            Some((version, read(&format!("milestones/{name}"))))
        })
        .collect()
}

#[test]
fn every_milestone_file_lists_each_task_once_and_names_its_release_task() {
    let scopes = scopes();
    let files = milestone_files();
    assert!(files.contains_key("0.4.0"), "{:?}", files.keys());
    let attributes = read(".gitattributes");
    assert!(
        attributes
            .lines()
            .any(|line| line == "milestones/*.txt merge=union"),
        "a milestone file merges by union, which is why a line stands alone"
    );
    for (version, text) in &files {
        let name = format!("milestones/{version}.txt");
        let read = milestone(&name, text, &scopes);
        assert!(read.problems.is_empty(), "{}", read.problems.join("\n"));
        assert!(!read.required.is_empty(), "{name} requires no task");
    }
}

#[test]
fn a_milestone_files_mistakes_are_named() {
    let scopes = ["CRL".to_owned(), "BUILD".to_owned()];
    let read = |text: &str| milestone("m", text, &scopes);
    let good =
        read("# why\n\nrelease BUILD-T027\nrequired CRL-T001\nif-ready CRL-T002\nout CRL-T003\n");
    assert_eq!(good.problems, Vec::<String>::new());
    assert_eq!(good.release, ["BUILD-T027"]);
    assert_eq!(good.required, ["CRL-T001"]);
    assert_eq!(good.if_ready, ["CRL-T002"]);
    assert_eq!(good.out, ["CRL-T003"]);
    for (text, problem) in [
        ("required CRL-T001\n", "does not name one release task"),
        (
            "release BUILD-T027\nrelease CRL-T001\n",
            "does not name one release task",
        ),
        (
            "release BUILD-T027\nrequired CRL-T001\nif-ready CRL-T001\n",
            "lists CRL-T001 twice",
        ),
        (
            "release BUILD-T027\nrequired CRL-T001\nrequired CRL-T001\n",
            "lists CRL-T001 twice",
        ),
        // What a union merge leaves of a task taken out on one side.
        (
            "release BUILD-T027\nrequired CRL-T001\nout CRL-T001\n",
            "lists CRL-T001 twice",
        ),
        (
            "release BUILD-T027\r\nrequired CRL-T001\r\n",
            "holds a carriage return",
        ),
        (
            "release BUILD-T027\nrequired  CRL-T001\n",
            "has a line that is not",
        ),
        (
            "release BUILD-T027\noptional CRL-T001\n",
            "has a line that is not",
        ),
        (
            "release BUILD-T027\nrequired XYZ-T001\n",
            "has a line that is not",
        ),
        (
            "release BUILD-T027\nrequired CRL-T001 and more\n",
            "has a line that is not",
        ),
        (
            "release BUILD-T027\n  required CRL-T001\n",
            "has a line that is not",
        ),
    ] {
        let found = read(text).problems;
        assert!(
            found.len() == 1 && found[0].contains(problem),
            "{text:?}: {found:?}"
        );
    }
}

/// `scripts/status.sh` takes a task as open from a line of `TODO.md` that
/// starts `- [ ] **`. The task-tracking checks read an entry more widely
/// (another list marker, an indent, more blanks): an entry written so would
/// pass them and count as done in the script.
#[test]
fn every_open_entry_is_written_as_the_status_script_reads_it() {
    let odd = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|line| open_entry_heading(line).is_some() && !line.starts_with("- [ ] **"))
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(
        odd(
            "- [ ] **CRL-T001** fix: A.\n* [ ] **CRL-T002** fix: B.\n  - [ ] **CRL-T003** fix: C.\n\
             -  [ ] **CRL-T004** fix: D.\n- [x] **CRL-T005** fix: E.\n"
        ),
        [
            "* [ ] **CRL-T002** fix: B.",
            "  - [ ] **CRL-T003** fix: C.",
            "-  [ ] **CRL-T004** fix: D."
        ]
    );
    let todo = read("TODO.md");
    assert!(todo.lines().any(|line| line.starts_with("- [ ] **")));
    assert_eq!(odd(&todo), Vec::<String>::new());
}

/// Each open entry of `todo` as `scripts/status.sh` reads it: its ID and
/// its lines joined, up to a blank line or a heading.
fn open_entries(todo: &str) -> BTreeMap<String, String> {
    let mut entries = BTreeMap::<String, String>::new();
    let mut current = None;
    for line in todo.lines() {
        if let Some(rest) = line.strip_prefix("- [ ] **") {
            current = rest.split_once("**").map(|(id, _)| id.to_owned());
            if let Some(id) = &current {
                entries.insert(id.clone(), line.to_owned());
            }
        } else if line.is_empty() || line.starts_with('#') {
            current = None;
        } else if let Some(body) = current.as_ref().and_then(|id| entries.get_mut(id)) {
            body.push(' ');
            body.push_str(line.trim_start());
        }
    }
    entries
}

/// What follows a "Waits for", up to a colon, a semicolon or the full stop
/// that ends the sentence.
pub(crate) fn wait_clause(rest: &str) -> &str {
    let end = rest
        .char_indices()
        .find(|&(at, c)| {
            c == ':'
                || c == ';'
                || (c == '.' && matches!(rest[at + 1..].chars().next(), None | Some(' ' | '\t')))
        })
        .map_or(rest.len(), |(at, _)| at);
    &rest[..end]
}

#[test]
fn a_clause_of_a_wait_ends_at_a_colon_a_semicolon_or_a_full_stop() {
    for (rest, clause) in [
        ("A: B", "A"),
        ("A; B", "A"),
        ("A. B", "A"),
        ("A.\tB", "A"),
        ("A.", "A"),
        ("[A](a.md) B", "[A](a.md) B"),
    ] {
        assert_eq!(wait_clause(rest), clause, "{rest:?}");
    }
    assert_eq!(entry_waits_for("A. Waits for CRL-T002: B."), ["CRL-T002"]);
}

/// The tasks an entry says it waits for, as the script reads them: after
/// each "Waits for", the IDs up to a colon, a semicolon or the full stop
/// that ends the sentence.
fn entry_waits_for(entry: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = entry;
    while let Some(at) = rest.find("Waits for ") {
        rest = &rest[at + "Waits for ".len()..];
        found.extend(
            task_ids(wait_clause(rest))
                .into_iter()
                .map(|(scope, number)| format!("{scope}-T{number:03}")),
        );
    }
    found
}

/// The tasks a task document's form says the task waits for, as the
/// script reads them: the IDs of the block's `waits_for` line, `None` when
/// the document has no form or its form no such line.
fn form_waits_for(document: &str) -> Option<Vec<String>> {
    let yaml = crate::forms::form_block(document)?.ok()?;
    let line = yaml.lines().find(|line| line.starts_with("waits_for:"))?;
    Some(
        task_ids(line)
            .into_iter()
            .map(|(scope, number)| format!("{scope}-T{number:03}"))
            .collect(),
    )
}

/// The open tasks of a milestone that wait for an open task the milestone
/// does not hold in a class as firm as their own: a `release` or `required`
/// task (`counted`) waits only for counted tasks, an `if-ready` task for
/// counted or `if-ready` ones. A waited task that is `out` or has no line
/// is outside the count although a listed one cannot start before it.
/// `document` gives a task's document, whose form's `waits_for` is read
/// before the entry, as the script does.
fn waits_outside_the_milestone(
    todo: &str,
    counted: &BTreeSet<String>,
    if_ready: &BTreeSet<String>,
    document: impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    let entries = open_entries(todo);
    let mut outside = Vec::new();
    for (id, entry) in &entries {
        let firm = counted.contains(id);
        if !firm && !if_ready.contains(id) {
            continue;
        }
        let waits = document(id)
            .and_then(|text| form_waits_for(&text))
            .unwrap_or_else(|| entry_waits_for(entry));
        for waited in waits {
            let held = counted.contains(&waited) || (!firm && if_ready.contains(&waited));
            if entries.contains_key(&waited) && !held {
                outside.push(format!("{id} waits for {waited}"));
            }
        }
    }
    outside
}

/// What `waits_outside_the_milestone` finds in each milestone file whose
/// release task is open. The file of a finished release takes no line more, so
/// a task it still lists may wait for one it does not.
fn waits_outside_open_milestones(
    files: &BTreeMap<String, String>,
    todo: &str,
    scopes: &[String],
    document: impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    let open = open_entries(todo);
    let mut outside = Vec::new();
    for (version, text) in files {
        let read = milestone(version, text, scopes);
        if !read.release.iter().any(|id| open.contains_key(id)) {
            continue;
        }
        let counted = read.release.into_iter().chain(read.required).collect();
        let if_ready = read.if_ready.into_iter().collect();
        for wait in waits_outside_the_milestone(todo, &counted, &if_ready, &document) {
            outside.push(format!("milestones/{version}.txt: {wait}"));
        }
    }
    outside
}

#[test]
fn an_open_task_a_milestone_lists_waits_only_for_tasks_it_lists() {
    let todo = "- [ ] **CRL-T001** fix: A, required.\n  Waits for CRL-T002 and\n  CRL-T003; then CRL-T009. Waits\n  \
                for nothing. Waits for [CRL-T004](docs/tasks/crl-t004.md) (why), CRL-T005 and CRL-T007.\n\
                - [ ] **CRL-T002** fix: B, required.\n\
                - [ ] **CRL-T003** fix: C, open with no line.\n\n  Waits for CRL-T009.\n\
                - [ ] **CRL-T005** fix: E, open and taken out. Waits for CRL-T003.\n\
                - [ ] **CRL-T006** fix: F, if ready.\n  \
                Waits for CRL-T002, CRL-T003, CRL-T004, CRL-T005 and CRL-T007.\n\
                - [ ] **CRL-T007** fix: G, if ready.\n\
                - [ ] **CRL-T009** fix: I, with no line. Waits for CRL-T003.\n";
    let entries = open_entries(todo);
    assert_eq!(
        entry_waits_for(&entries["CRL-T001"]),
        ["CRL-T002", "CRL-T003", "CRL-T004", "CRL-T005", "CRL-T007"]
    );
    assert_eq!(entry_waits_for(&entries["CRL-T003"]), Vec::<String>::new());
    // A finished task (CRL-T004) holds nobody. A required task waits only
    // for a required one; an if-ready task may wait for an if-ready one
    // too; a task taken out or with no line may wait for what it likes and
    // serves nobody.
    let set =
        |ids: &[&str]| -> BTreeSet<String> { ids.iter().map(|id| (*id).to_owned()).collect() };
    let (counted, if_ready) = (
        set(&["CRL-T001", "CRL-T002"]),
        set(&["CRL-T006", "CRL-T007"]),
    );
    assert_eq!(
        waits_outside_the_milestone(todo, &counted, &if_ready, |_| None),
        [
            "CRL-T001 waits for CRL-T003",
            "CRL-T001 waits for CRL-T005",
            "CRL-T001 waits for CRL-T007",
            "CRL-T006 waits for CRL-T003",
            "CRL-T006 waits for CRL-T005",
        ]
    );
    // A form's `waits_for` is read in place of the entry; a form with
    // no such line has none.
    // The line is the first that starts with the key: not a comment that
    // holds it, and not a key nested under another.
    let form = |line: &str| {
        format!(
            "# T\n\n## Task form\n\n```yaml\n# waits_for: [CRL-T003]\nouter:\n  \
             waits_for: [CRL-T003]\n{line}\n```\n"
        )
    };
    assert_eq!(
        waits_outside_the_milestone(todo, &counted, &if_ready, |id| {
            Some(match id {
                "CRL-T001" => form("waits_for: [CRL-T002, CRL-T004]\nwaits_for: [CRL-T003]"),
                "CRL-T002" => form("waits_for: [CRL-T007, CRL-T009]"),
                "CRL-T006" => form("goal: One read"),
                _ => "# T\n\nwaits_for: [CRL-T003]\n".to_owned(),
            })
        }),
        [
            "CRL-T002 waits for CRL-T007",
            "CRL-T002 waits for CRL-T009",
            "CRL-T006 waits for CRL-T003",
            "CRL-T006 waits for CRL-T005",
        ]
    );
    assert_eq!(
        waits_outside_the_milestone(todo, &counted, &if_ready, |_| Some(form("waits_for: []"))),
        Vec::<String>::new()
    );
    let scopes = scopes();
    // CRL-T009 is open and CRL-T004 is not: only the first file is read.
    let files = BTreeMap::from([
        ("0.2.0", "release CRL-T009\nrequired CRL-T001\n"),
        ("0.1.0", "release CRL-T004\nrequired CRL-T001\n"),
    ])
    .into_iter()
    .map(|(version, lines)| (version.to_owned(), lines.to_owned()))
    .collect();
    assert_eq!(
        waits_outside_open_milestones(&files, todo, &scopes, |id| {
            (id == "CRL-T001").then(|| form("waits_for: [CRL-T003]"))
        }),
        [
            "milestones/0.2.0.txt: CRL-T001 waits for CRL-T003",
            "milestones/0.2.0.txt: CRL-T009 waits for CRL-T003",
        ]
    );
    let todo = read("TODO.md");
    // A task's document is `docs/tasks/<its ID in lower case>.md`: each one
    // in the tree is found by its ID.
    let document = |id: &str| {
        std::fs::read_to_string(root().join(format!("docs/tasks/{}.md", id.to_lowercase()))).ok()
    };
    for (name, text) in task_documents() {
        let (scope, number) = document_id(&name).expect("a document is named for its task");
        assert_eq!(document(&format!("{scope}-T{number:03}")), text, "{name}");
    }
    assert_eq!(document("DOC-T000"), None);
    assert_eq!(
        waits_outside_open_milestones(&milestone_files(), &todo, &scopes, document),
        Vec::<String>::new(),
        "a task a listed one waits for has a line as firm as its own"
    );
}

/// `scripts/status.sh` on a small tree. A task with no open entry is done.
/// An open one is held, first that applies, by being the release task, by
/// an open task (its form's `waits_for` when it has one, else the entry's
/// "Waits for"), by the owner ("(owner decision" in any spelling), or by an
/// open pull request whose title names it; else it is ready. An entry's
/// marker may wrap, a task taken `out` is
/// not counted, a list wraps between IDs, and pull requests that were not
/// read are said to be not read.
#[cfg(unix)]
#[test]
fn the_status_script_counts_a_milestone_from_the_tree() {
    use std::{ffi::OsStr, process::Command};
    let top = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-status-{}", std::process::id()));
    let _remove = crate::Scratch::new(&top);
    std::fs::create_dir_all(top.join("milestones")).unwrap();
    std::fs::create_dir_all(top.join("docs/tasks")).unwrap();
    // A repository of its own, so that the script reads no remote of ours.
    let git = |arguments: &[&str]| {
        let status = Command::new("git")
            .args(arguments)
            .current_dir(&top)
            .status()
            .expect("git runs");
        assert!(status.success(), "git {arguments:?}");
    };
    git(&["init", "-q"]);
    let milestone = "# a comment\nrelease BUILD-T001\nrequired CRL-T001\n\
         required CRL-T002\nrequired CRL-T003\nrequired CRL-T004\nrequired CRL-T005\n\
         required CRL-T008\nrequired CRL-T009\nrequired CRL-T010\nrequired CRL-T011\n\
         required CRL-T015\nrequired CRL-T016\nrequired CRL-T017\nrequired CRL-T018\n\
         required CRL-T020\nrequired P7S-T001\n\
         if-ready CRL-T006\nif-ready CRL-T007\nif-ready CRL-T012\nif-ready CRL-T013\n\
         if-ready CRL-T019\n\
         out CRL-T014\n";
    // Text that is no entry follows a ready task twice, after a heading and
    // after a blank line: read as part of the entry, it would hold the task.
    let todo = "# Roadmap\n\n- [ ] **BUILD-T001** build: Release.\n\
         - [ ] **BUILD-T003** build: The release after.\n\
         - [ ] **CRL-T002** fix: One (owner decision: CI change).\n\
         - [ ] **CRL-T003** fix: Two (owner decision: it changes a skill).\n  \
         Waits for CRL-T009.\n\
         - [ ] **CRL-T004** fix: Three.\n  Its second line (owner\n  decision) says so.\n\
         - [ ] **CRL-T005** fix: Four.\n  Waits for CRL-T009: its form says otherwise.\n\
         - [ ] **CRL-T006** fix: Five.\n\
         - [ ] **CRL-T008** fix: Six.\n  \
         Waits for CRL-T009 and CRL-T001 (a reason): then CRL-T002 is no wait.\n\
         - [ ] **CRL-T010** fix: Eight.\n\
         - [ ] **CRL-T011** fix: Nine.\n  Waits\n  for CRL-T009. Waits for CRL-T009.\n\
         - [ ] **CRL-T012** fix: Ten (owner decision).\n\
         - [ ] **CRL-T013** fix: Eleven.\n  Waits for CRL-T009.\n\
         - [ ] **CRL-T014** fix: Twelve, taken out.\n\
         - [ ] **CRL-T019** fix: Seventeen (owner decision).\n  Waits for CRL-T009.\n\
         - [ ] **CRL-T020** fix: Eighteen.\n  \
         Waits for [CRL-T004](docs/tasks/crl-t004.md) (why) and CRL-T009.\n\
         - [ ] **P7S-T001** feat: A subject with a digit.\n\
         - [ ] **CRL-T015** fix: Thirteen (owner decision).\n\
         - [ ] **CRL-T017** fix: Fifteen.\n  Waits for CRL-T004. CRL-T002 is no wait; it also\n  \
         Waits for CRL-T009; then CRL-T003 is no wait.\n\
         - [ ] **CRL-T018** fix: Sixteen.\n  Waits for CRL-T002, CRL-T003, CRL-T004, \
         CRL-T005, CRL-T008, CRL-T009,\n  CRL-T010 and CRL-T011.\n\
         - [ ] **CRL-T016** fix: Fourteen.\n  Owner decision (PR #1): no marker.\n\
         ### A heading (owner decision)\n\
         Waits for CRL-T002.\n\
         - [ ] **CRL-T009** fix: Seven, which CRL-T010 does not wait for.\n\n\
         Prose about CRL-T001 (owner decision), which is no entry.\n\
         Waits for CRL-T002.\n";
    std::fs::write(top.join("milestones/8.0.0.txt"), milestone).unwrap();
    // A finished milestone, whose release task has no open entry, and a
    // second open one.
    std::fs::write(
        top.join("milestones/7.0.0.txt"),
        "release BUILD-T002\nrequired CRL-T001\nrequired CRL-T009\n",
    )
    .unwrap();
    std::fs::write(
        top.join("milestones/9.0.0.txt"),
        "release BUILD-T003\nrequired CRL-T009\n",
    )
    .unwrap();
    // The test of a waited task's milestone line reads "Waits for" as the
    // script does: the same entries, the same answers as the lines below,
    // before the script drops a finished task (CRL-T001).
    let waits = open_entries(todo);
    for (task, waited) in [
        ("CRL-T008", &["CRL-T009", "CRL-T001"][..]),
        ("CRL-T011", &["CRL-T009", "CRL-T009"]),
        ("CRL-T017", &["CRL-T004", "CRL-T009"]),
        ("CRL-T020", &["CRL-T004", "CRL-T009"]),
        ("CRL-T016", &[]),
    ] {
        assert_eq!(entry_waits_for(&waits[task]), waited, "{task}");
    }
    std::fs::write(top.join("TODO.md"), todo).unwrap();
    // A form's `waits_for` is read in place of the entry's words, each
    // task once and only from the block, which the repository test reads the
    // same way: a blank may end the heading and a fence, a comment of the
    // YAML may start as a heading does, and the line is the first that
    // starts with the key. A form without the line has none, so the
    // entry is read, whatever follows the block.
    let form = "# CRL-T005 fix: Four\n\n## Task form \n\n```yaml \nouter:\n  waits_for: [CRL-T002]\n\
         ## waits_for: [CRL-T002]\n\
         waits_for: [CRL-T008, CRL-T001, CRL-T004, CRL-T008]\nwaits_for: [CRL-T002]\n```\n\n\
         ## Later\n\nwaits_for: [BUILD-T001]\n";
    std::fs::write(top.join("docs/tasks/crl-t005.md"), form).unwrap();
    let block = crate::forms::form_block(form).unwrap().unwrap();
    assert!(block.contains("\nwaits_for: [CRL-T008, ") && !block.contains("BUILD-T001"));
    assert_eq!(
        form_waits_for(form).unwrap(),
        ["CRL-T008", "CRL-T001", "CRL-T004", "CRL-T008"]
    );
    // A form that waits for nothing is believed over an entry that waits.
    std::fs::write(
        top.join("docs/tasks/crl-t008.md"),
        "# CRL-T008 fix: Six\n\n## Task form\n\n```yaml\nwaits_for: []\n```\n",
    )
    .unwrap();
    std::fs::write(
        top.join("docs/tasks/crl-t011.md"),
        "# CRL-T011 fix: Nine\n\n## Task form\n\n```yaml\ngoal: One read\n``` \n\n\
         waits_for: [CRL-T002]\n\n## Later\n\nwaits_for: [CRL-T002]\n",
    )
    .unwrap();
    // What the repository test does not read as a form's block is no form
    // here either, so each of these tasks waits as its entry says: more
    // words in the heading, an indent before it, the heading twice, a fence
    // of another kind, text before the fence.
    for (task, document) in [
        (
            "crl-t013",
            "## Task form (draft)\n\n```yaml\nwaits_for: []\n```\n",
        ),
        (
            "crl-t017",
            "  ## Task form\n\n```yaml\nwaits_for: []\n```\n",
        ),
        (
            "crl-t020",
            "## Task form\n\n## Task form\n\n```yaml\nwaits_for: []\n```\n",
        ),
        ("crl-t003", "## Task form\n\n```text\nwaits_for: []\n```\n"),
        (
            "crl-t019",
            "## Task form\n\nNot yet.\n\n```yaml\nwaits_for: []\n```\n",
        ),
    ] {
        assert!(
            !matches!(crate::forms::form_block(document), Some(Ok(_))),
            "{task}"
        );
        std::fs::write(
            top.join(format!("docs/tasks/{task}.md")),
            format!("# A task\n\n{document}"),
        )
        .unwrap();
    }
    // The open pull requests: number, draft, title. One names four tasks,
    // two of them `if-ready` tasks that the owner or another task holds, and
    // one names a task twice. Two name the same task. One names a task
    // whose subject holds a digit.
    // The last four name none: an ID is a whole word.
    let open_pulls = [
        (7, false, "fix(crl): CRL-T003 ask the owner"),
        (8, true, "fix(crl): CRL-T010 eight"),
        (10, false, "fix(crl): CRL-T010 again"),
        (
            4,
            false,
            "fix(crl): CRL-T015, CRL-T006, CRL-T012 and CRL-T013 together",
        ),
        (
            5,
            false,
            "docs(build): BUILD-T001 release, BUILD-T001 again",
        ),
        (3, false, "feat(p7s): P7S-T001 a subject with a digit"),
        (9, false, "docs: group the tasks"),
        (6, false, "fix(crl): CRL-T0090 another"),
        (2, false, "fix(crl): xCRL-T009 another"),
        (1, false, "fix(crl): CRL-T009x another"),
    ];
    let pulls = top.join("pulls.txt");
    let printed: String = open_pulls
        .iter()
        .map(|(number, draft, title)| {
            format!(
                "#{number}{}  {title}\n",
                if *draft { " (draft)" } else { "" }
            )
        })
        .collect();
    std::fs::write(&pulls, printed).unwrap();
    // No scheduled fuzz run, for every read but the ones about them.
    let fuzz = top.join("fuzz.txt");
    std::fs::write(&fuzz, "").unwrap();
    let run = |version: Option<&str>, variables: &[(&str, &OsStr)]| {
        let mut command = Command::new("bash");
        command
            .arg(root().join("scripts/status.sh"))
            .args(version)
            .env("STATUS_ROOT", &top)
            .env_remove("STATUS_PULLS")
            .env_remove("STATUS_OFFLINE")
            .env_remove("STATUS_GH")
            .env("STATUS_FUZZ", &fuzz)
            .envs(variables.iter().copied());
        command.output().expect("bash runs")
    };
    let lines_of = |version: Option<&str>, variables: &[(&str, &OsStr)]| -> Vec<String> {
        let output = run(version, variables);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let printed = String::from_utf8(output.stdout).unwrap();
        printed.lines().map(|line| line.trim().to_owned()).collect()
    };
    // With no version: every milestone whose release task is open.
    let lines = |variables: &[(&str, &OsStr)]| lines_of(None, variables);
    let last = |variables: &[(&str, &OsStr)]| lines(variables).pop().unwrap();
    let from_file = [("STATUS_PULLS", pulls.as_os_str())];
    let read = lines(&from_file);
    assert_eq!(
        read,
        [
            "8.0.0  [##......................................]  1 / 16  6%   (release task BUILD-T001)",
            "Required and open: 15",
            "ready: nothing holds it (3):",
            "CRL-T008 CRL-T009 CRL-T016",
            "held by an open pull request (2):",
            "CRL-T010(#8)(#10) P7S-T001(#3)",
            "waiting for the owner's decision (3):",
            "CRL-T002 CRL-T004 CRL-T015(#4)",
            "waiting for an open task (task<-what it waits for) (6):",
            "CRL-T003(#7)<-CRL-T009 CRL-T005<-CRL-T004, CRL-T008 CRL-T011<-CRL-T009",
            "CRL-T017<-CRL-T004, CRL-T009 CRL-T018<-CRL-T002, CRL-T003, CRL-T004,",
            "CRL-T005, CRL-T008, CRL-T009, CRL-T010, CRL-T011 CRL-T020<-CRL-T004,",
            "CRL-T009",
            "the release task, taken when the rest is done (1):",
            "BUILD-T001(#5)",
            "If ready and open: 4",
            "ready, or held by the pull request shown (1):",
            "CRL-T006(#4)",
            "waiting for the owner's decision (1):",
            "CRL-T012(#4)",
            "waiting for an open task (task<-what it waits for) (2):",
            "CRL-T013(#4)<-CRL-T009 CRL-T019<-CRL-T009",
            "9.0.0  [........................................]  0 / 2  0%   (release task BUILD-T003)",
            "Required and open: 2",
            "ready: nothing holds it (1):",
            "CRL-T009",
            "the release task, taken when the rest is done (1):",
            "BUILD-T003",
            "If ready and open: 0",
            "Scheduled fuzz runs: none was found",
            "Open pull requests that name a task:",
            "#7  fix(crl): CRL-T003 ask the owner",
            "#8 (draft)  fix(crl): CRL-T010 eight",
            "#10  fix(crl): CRL-T010 again",
            "#4  fix(crl): CRL-T015, CRL-T006, CRL-T012 and CRL-T013 together",
            "#5  docs(build): BUILD-T001 release, BUILD-T001 again",
            "#3  feat(p7s): P7S-T001 a subject with a digit",
        ]
    );
    // A version names its milestone alone, open or finished.
    let second = read
        .iter()
        .position(|line| line.starts_with("9.0.0"))
        .unwrap();
    let pulls_at = read
        .iter()
        .position(|line| line.starts_with("Scheduled fuzz"))
        .unwrap();
    assert_eq!(
        lines_of(Some("8.0.0"), &from_file),
        [&read[..second], &read[pulls_at..]].concat()
    );
    assert_eq!(lines_of(Some("9.0.0"), &from_file), read[second..]);
    assert_eq!(
        lines_of(Some("7.0.0"), &from_file)[..3],
        [
            "7.0.0  [##########################..............]  2 / 3  66%   (release task BUILD-T002)",
            "Required and open: 1",
            "ready: nothing holds it (1):",
        ]
    );
    // Pull requests that were not read are said so, with the reason, and
    // the ready list says it may hold a task in flight.
    let unread = lines(&[("STATUS_OFFLINE", OsStr::new("1"))]);
    assert_eq!(
        unread[1..4],
        [
            "Required and open: 15",
            "ready, unless a pull request holds it (pull requests not read) (5):",
            "CRL-T008 CRL-T009 CRL-T010 CRL-T016 P7S-T001"
        ],
        "{unread:?}"
    );
    assert!(!unread.iter().any(|line| line.contains("(#")), "{unread:?}");
    assert_eq!(
        unread.last().map(String::as_str),
        Some("Open pull requests: not read (STATUS_OFFLINE is set)")
    );
    // The same when there is no `gh`, and when `gh` fails.
    assert_eq!(
        last(&[("STATUS_GH", OsStr::new("no-such-gh"))]),
        "Open pull requests: not read (gh is not installed)"
    );
    let stub = |name: &str, script: &str| {
        let path = top.join(name);
        crate::stand_in(&path, script);
        path
    };
    let failing = stub("gh-fails", "#!/bin/sh\nexit 1\n");
    assert_eq!(
        last(&[("STATUS_GH", failing.as_os_str())]),
        "Open pull requests: not read (gh could not read the pull requests of the repository)"
    );
    // `gh` is asked for the open pull requests of the remote's repository
    // with a filter, and what the filter prints is read as the file was.
    // The stand-in runs the filter with `jq`, which CI's runner has; where
    // there is none it prints the lines, and the filter is not run.
    git(&[
        "remote",
        "add",
        "origin",
        "https://example.invalid/an-owner/a-name.git",
    ]);
    let json: Vec<String> = open_pulls
        .iter()
        .map(|(number, draft, title)| {
            format!(r#"{{"number": {number}, "draft": {draft}, "title": "{title}"}}"#)
        })
        .collect();
    std::fs::write(top.join("pulls.json"), format!("[{}]", json.join(","))).unwrap();
    let answering = stub(
        "gh-answers",
        "#!/bin/sh\n\
         [ \"$1 $2 $3\" = 'api repos/an-owner/a-name/pulls?state=open&per_page=100 --jq' ] || exit 1\n\
         here=\"$(dirname \"$0\")\"\n\
         if command -v jq >/dev/null 2>&1; then jq -r \"$4\" \"$here/pulls.json\"\n\
         else cat \"$here/pulls.txt\"; fi\n",
    );
    assert_eq!(lines(&[("STATUS_GH", answering.as_os_str())]), read);
    // Read, and none names a task.
    std::fs::write(&pulls, "#9  docs: group the tasks\n").unwrap();
    assert_eq!(
        last(&from_file),
        "Open pull requests that name a task: none"
    );
    // A full page may not be every pull request.
    std::fs::write(&pulls, "#9  docs: group the tasks\n".repeat(100)).unwrap();
    assert_eq!(
        last(&from_file),
        "Open pull requests: 100 were read, and there may be more"
    );
    // Carriage returns change nothing the script prints.
    std::fs::write(
        top.join("milestones/8.0.0.txt"),
        milestone.replace('\n', "\r\n"),
    )
    .unwrap();
    std::fs::write(top.join("TODO.md"), todo.replace('\n', "\r\n")).unwrap();
    std::fs::write(
        top.join("docs/tasks/crl-t005.md"),
        form.replace('\n', "\r\n"),
    )
    .unwrap();
    assert_eq!(lines(&[("STATUS_OFFLINE", OsStr::new("1"))]), unread);
    // A version with no file is an error, not an empty report.
    assert!(!run(Some("1.2.3"), &[]).status.success());
}

/// The section of `scripts/status.sh` on the scheduled fuzz runs. A finished
/// run is listed when it did not succeed, when it was started again (the first
/// attempt's result is gone) or when its shrink uploaded an input, until
/// `fuzz/handled-runs.txt` names it: a green run after it clears nothing
/// (BUILD-T047). Runs that were not read are said to be not read.
#[cfg(unix)]
#[test]
fn the_status_script_lists_each_scheduled_fuzz_run_until_it_is_handled() {
    use std::{ffi::OsStr, process::Command};
    let top = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-status-fuzz-{}", std::process::id()));
    let _remove = crate::Scratch::new(&top);
    for directory in ["milestones", "docs/tasks", "fuzz"] {
        std::fs::create_dir_all(top.join(directory)).unwrap();
    }
    let git = |arguments: &[&str]| {
        let status = Command::new("git")
            .args(arguments)
            .current_dir(&top)
            .status()
            .expect("git runs");
        assert!(status.success(), "git {arguments:?}");
    };
    git(&["init", "-q"]);
    git(&[
        "remote",
        "add",
        "origin",
        "https://example.invalid/an-owner/a-name.git",
    ]);
    std::fs::write(top.join("milestones/8.0.0.txt"), "release BUILD-T001\n").unwrap();
    std::fs::write(
        top.join("TODO.md"),
        "- [ ] **BUILD-T001** build: Release.\n",
    )
    .unwrap();
    std::fs::write(top.join("pulls.txt"), "#9  docs: a title\n").unwrap();
    // The section: its line and those indented under it.
    let section = |variables: &[(&str, &OsStr)]| -> Vec<String> {
        let output = Command::new("bash")
            .arg(root().join("scripts/status.sh"))
            .env("STATUS_ROOT", &top)
            .env("STATUS_PULLS", top.join("pulls.txt"))
            .env_remove("STATUS_OFFLINE")
            .env_remove("STATUS_GH")
            .env_remove("STATUS_FUZZ")
            .envs(variables.iter().copied())
            .output()
            .expect("bash runs");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .skip_while(|line| !line.starts_with("Scheduled fuzz"))
            .take_while(|line| !line.starts_with("Open pull"))
            .map(|line| line.trim().to_owned())
            .collect()
    };
    // Newest first, as GitHub lists them: id, attempt, day, how it ended.
    let runs = [
        (19, 1, "2026-01-09", "in_progress", "null"),
        (18, 1, "2026-01-08", "completed", "\"success\""),
        (17, 1, "2026-01-07", "completed", "\"success\""),
        (16, 2, "2026-01-06", "completed", "\"success\""),
        (15, 1, "2026-01-05", "completed", "\"cancelled\""),
        (14, 1, "2026-01-04", "completed", "\"failure\""),
        (13, 1, "2026-01-03", "completed", "\"failure\""),
    ];
    let json = |chosen: &[(u32, u32, &str, &str, &str)]| {
        let runs: Vec<String> = chosen
            .iter()
            .map(|(id, attempt, day, status, conclusion)| {
                format!(
                    r#"{{"id": {id}, "run_attempt": {attempt}, "created_at": "{day}T00:00:00Z",
                        "status": "{status}", "conclusion": {conclusion}, "html_url": "u/{id}"}}"#
                )
            })
            .collect();
        format!(r#"{{"workflow_runs": [{}]}}"#, runs.join(","))
    };
    // Run 13 is only among the failed ones, as one older than the first page.
    std::fs::write(top.join("runs.json"), json(&runs[..6])).unwrap();
    std::fs::write(top.join("failed.json"), json(&runs[5..])).unwrap();
    std::fs::write(
        top.join("artifacts.json"),
        r#"{"artifacts": [{"workflow_run": {"id": 17}}, {"workflow_run": {"id": 99}}]}"#,
    )
    .unwrap();
    // The lines those answers are read into, for `STATUS_FUZZ` and for a
    // stand-in where there is no `jq`.
    let line = |(id, attempt, day, status, conclusion): &(u32, u32, &str, &str, &str)| {
        let ended = if *status == "completed" {
            conclusion.trim_matches('"')
        } else {
            "unfinished"
        };
        format!("run {id} {attempt} {day} {ended} u/{id}\n")
    };
    let given =
        |chosen: &[(u32, u32, &str, &str, &str)]| -> String { chosen.iter().map(line).collect() };
    std::fs::write(top.join("runs.txt"), given(&runs[..6])).unwrap();
    std::fs::write(top.join("failed.txt"), given(&runs[5..])).unwrap();
    std::fs::write(top.join("artifacts.txt"), "shrink 17\nshrink 99\n").unwrap();
    let stub = |name: &str, script: &str| {
        let path = top.join(name);
        crate::stand_in(&path, script);
        path
    };
    // The artifact the script asks for is the one the workflow uploads: under
    // another name no green run would be listed.
    let uploads = read(".github/workflows/fuzz.yml").replace("${{ github.run_attempt }}", "1");
    assert!(uploads.contains("name: fuzz-artifacts-1-shrink\n"));
    let base = "repos/an-owner/a-name/actions";
    let script = |broken: &str| {
        format!(
            "#!/bin/sh\nhere=\"$(dirname \"$0\")\"\n[ \"$1 $3\" = 'api --jq' ] || exit 1\n\
             case \"$2\" in\n{broken}\
             '{base}/workflows/fuzz.yml/runs?event=schedule&per_page=100') f=runs ;;\n\
             '{base}/workflows/fuzz.yml/runs?event=schedule&status=failure&per_page=100') f=failed ;;\n\
             '{base}/artifacts?name=fuzz-artifacts-1-shrink&per_page=100') f=artifacts ;;\n\
             *) exit 1 ;;\nesac\n\
             if command -v jq >/dev/null 2>&1; then jq -r \"$4\" \"$here/$f.json\"\n\
             else cat \"$here/$f.txt\"; fi\n"
        )
    };
    let answering = stub("gh-answers", &script(""));
    let from_gh = [("STATUS_GH", answering.as_os_str())];
    let all = [
        "Scheduled fuzz runs: the newest is of 2026-01-09 (unfinished); 5 to handle (docs/fuzzing.md, \"A scheduled run to handle\")",
        "17  2026-01-07  success, its shrink uploaded an input  u/17",
        "16  2026-01-06  success, attempt 2  u/16",
        "15  2026-01-05  cancelled  u/15",
        "14  2026-01-04  failure  u/14",
        "13  2026-01-03  failure  u/13",
    ];
    assert_eq!(section(&from_gh), all);
    // The same lines from a file, for a session whose `gh` cannot read them,
    // whatever ends its lines.
    let file = top.join("fuzz.txt");
    std::fs::write(&file, format!("{}shrink 17\n", given(&runs))).unwrap();
    let from_file = [("STATUS_FUZZ", file.as_os_str())];
    assert_eq!(section(&from_file), all);
    let given = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, given.replace('\n', "\r\n")).unwrap();
    assert_eq!(section(&from_file), all);
    // An open pull request that names a run, whole, is shown with it.
    let pulls = top.join("two-pulls.txt");
    std::fs::write(
        &pulls,
        "#8 (draft)  docs: handle fuzz run 14\n#7  docs: handle fuzz run 140\n\
         #6  docs: handle fuzz run 14\n",
    )
    .unwrap();
    let mut held = all.map(str::to_owned);
    held[4].push_str("  (#8)  (#6)");
    assert_eq!(
        section(&[from_file[0], ("STATUS_PULLS", pulls.as_os_str())]),
        held
    );
    // A line of the file takes its run off the list, and no other: an ID is
    // read whole, and only where a line starts. It takes off the attempts it
    // counts, not a later one.
    let handled = top.join("fuzz/handled-runs.txt");
    std::fs::write(
        &handled,
        "# 15 1\n14 1 as 16 was\n1 9 none\n16 1 fixed\n17 1 a slow input\n",
    )
    .unwrap();
    assert_eq!(section(&from_gh)[1..], [all[2], all[3], all[5]]);
    std::fs::write(&handled, "13 1 a\n14 1 a\n15 1 a\n16 2 a\n17 1 a").unwrap();
    assert_eq!(
        section(&from_gh),
        ["Scheduled fuzz runs: the newest is of 2026-01-09 (unfinished); none to handle"]
    );
    // With no newline at the end of the file, the run read next is still listed.
    // A second attempt under way does not hide that the first one failed.
    std::fs::write(&handled, "13 1 a").unwrap();
    std::fs::write(&file, "run 14 2 2026-01-04 unfinished u/14\n").unwrap();
    assert_eq!(
        section(&from_file),
        [
            "Scheduled fuzz runs: the newest is of 2026-01-04 (unfinished); 1 to handle (docs/fuzzing.md, \"A scheduled run to handle\")",
            "14  2026-01-04  unfinished, attempt 2  u/14",
        ]
    );
    // Once that failure is handled there is nothing to handle until it ends.
    std::fs::write(&handled, "14 1 a").unwrap();
    assert_eq!(
        section(&from_file),
        ["Scheduled fuzz runs: the newest is of 2026-01-04 (unfinished); none to handle"]
    );
    std::fs::write(&handled, "13 1 a").unwrap();
    // Between two milestones the script still fails, and says all the rest: the
    // runs, and that the pull requests, one of which may hold a run, were not read.
    std::fs::write(top.join("TODO.md"), "").unwrap();
    let between = Command::new("bash")
        .arg(root().join("scripts/status.sh"))
        .env("STATUS_ROOT", &top)
        .env_remove("STATUS_PULLS")
        .env("STATUS_OFFLINE", "1")
        .env("STATUS_FUZZ", &file)
        .output()
        .expect("bash runs");
    assert_eq!(between.status.code(), Some(1));
    let printed = String::from_utf8_lossy(&between.stdout);
    assert!(
        printed.contains("14  2026-01-04  unfinished")
            && printed.ends_with("Open pull requests: not read (STATUS_OFFLINE is set)\n"),
        "{printed}"
    );
    assert_eq!(
        String::from_utf8_lossy(&between.stderr),
        "no milestone with an open release task\n"
    );
    std::fs::write(
        top.join("TODO.md"),
        "- [ ] **BUILD-T001** build: Release.\n",
    )
    .unwrap();
    // Not read: the reason, and never "none to handle". One read of the three
    // that fails is enough.
    let unread = |reason: &str| vec![format!("Scheduled fuzz runs: not read ({reason})")];
    assert_eq!(
        section(&[("STATUS_OFFLINE", OsStr::new("1"))]),
        unread("STATUS_OFFLINE is set")
    );
    assert_eq!(
        section(&[("STATUS_GH", OsStr::new("no-such-gh"))]),
        unread("gh is not installed")
    );
    for broken in ["*schedule?per_page*", "*failure*", "*artifacts?name*"] {
        let failing = stub("gh-fails", &script(&format!("{broken}) exit 1 ;;\n")));
        assert_eq!(
            section(&[("STATUS_GH", failing.as_os_str())]),
            unread("gh could not read the runs of an-owner/a-name"),
            "{broken}"
        );
    }
}

/// What is wrong with the lines of `fuzz/handled-runs.txt`: each but a comment
/// is a run's ID, once in the file, how many of its attempts are handled, and
/// what became of the run.
fn handled_run_problems(text: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .filter(|line| {
            let mut parts = line.splitn(3, ' ');
            let mut next = || parts.next().unwrap_or("");
            let (id, attempts, became) = (next(), next(), next());
            id.parse::<u64>().is_err()
                || attempts.parse::<u32>().is_err()
                || became.trim().is_empty()
                || !seen.insert(id)
        })
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_handled_runs_mistakes_are_named() {
    assert_eq!(
        handled_run_problems(
            "# a comment\n12 1 fixed\n13 1\n14 1 \nx5 1 fixed\n\n12 1 again\n 16 1 fixed\n17 fixed it\n"
        ),
        [
            "13 1",
            "14 1 ",
            "x5 1 fixed",
            "",
            "12 1 again",
            " 16 1 fixed",
            "17 fixed it"
        ]
    );
}

#[test]
fn every_handled_fuzz_run_says_what_became_of_it() {
    let problems = handled_run_problems(&read("fuzz/handled-runs.txt"));
    assert!(problems.is_empty(), "{problems:#?}");
}
