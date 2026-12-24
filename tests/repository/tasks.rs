//! Task tracking checks (AGENTS.md, "Task tracking"): `TODO.md` holds open
//! tasks only, its "Next task numbers" table has a row per scope in
//! `scopes.yml` and counts past every task ID named anywhere in the tree, each
//! `docs/tasks/` document is of an open task or one of [`RECORDS`], and
//! `CHANGELOG.md` has the "Unreleased" section user-visible changes go to.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};

use crate::by_product::local_by_product;

/// The documents of tasks finished before a finished task's document was
/// deleted (AGENTS.md, "Task tracking"). They are deleted without a change
/// here, and none joins them: the list is sealed by [`RECORDS_SHA256`] and
/// goes whole with the last of them (DOC-T052).
const RECORDS: [&str; 72] = [
    "alg-t006.md",
    "alg-t010.md",
    "alg-t013.md",
    "appx-t006.md",
    "build-t028.md",
    "build-t032.md",
    "build-t033.md",
    "build-t040.md",
    "build-t043.md",
    "build-t046.md",
    "build-t047.md",
    "build-t048.md",
    "build-t049.md",
    "build-t051.md",
    "cms-t008.md",
    "cms-t014.md",
    "cms-t017.md",
    "crl-t001.md",
    "crl-t010.md",
    "crl-t011.md",
    "crl-t035.md",
    "crl-t061.md",
    "crl-t129.md",
    "crl-t131.md",
    "crl-t132.md",
    "crl-t134.md",
    "crl-t135.md",
    "crl-t136.md",
    "crl-t143.md",
    "doc-t026.md",
    "doc-t027.md",
    "doc-t029.md",
    "doc-t030.md",
    "doc-t032.md",
    "doc-t038.md",
    "doc-t040.md",
    "doc-t042.md",
    "doc-t043.md",
    "inspect-t006.md",
    "lib-t032.md",
    "lib-t036.md",
    "lib-t037.md",
    "limit-t018.md",
    "limit-t047.md",
    "limit-t048.md",
    "limit-t049.md",
    "limit-t050.md",
    "limit-t051.md",
    "limit-t052.md",
    "limit-t055.md",
    "limit-t056.md",
    "path-t016.md",
    "path-t026.md",
    "path-t028.md",
    "path-t029.md",
    "path-t038.md",
    "path-t039.md",
    "path-t053.md",
    "path-t057.md",
    "path-t058.md",
    "path-t060.md",
    "path-t062.md",
    "path-t071.md",
    "path-t073.md",
    "policy-t001.md",
    "test-t031.md",
    "test-t052.md",
    "test-t057.md",
    "time-t015.md",
    "time-t018.md",
    "tsa-t012.md",
    "tsa-t013.md",
];

/// The SHA-256 of [`RECORDS`], a name a line. A name added, changed or taken
/// out fails `the_list_of_records_is_sealed`: delete the document instead.
const RECORDS_SHA256: &str = "dc9f7567e44721ee0242c732c9c244a433b7a01b763d44988cd9ec7aedd7ebfa";

/// The repository root, which is the root package's directory.
pub(crate) fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

pub(crate) fn read(path: &str) -> String {
    std::fs::read_to_string(root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// Every `<SCOPE>-T<NNN>` in `text`, as (scope, number).
pub(crate) fn task_ids(text: &str) -> Vec<(String, u32)> {
    let bytes = text.as_bytes();
    let mut ids = Vec::new();
    for (at, _) in text.match_indices("-T") {
        // A scope is uppercase letters and digits, starting with a letter
        // (`CRL`, `P7S`).
        let mut scope_start = text[..at]
            .char_indices()
            .rev()
            .find(|(_, c)| !(c.is_ascii_uppercase() || c.is_ascii_digit()))
            .map_or(0, |(i, c)| i + c.len_utf8());
        while scope_start < at && bytes[scope_start].is_ascii_digit() {
            scope_start += 1;
        }
        // An ID starts a word: `xCRL-T001` names no task. `_` does not join,
        // so Markdown emphasis (`_CRL-T001_`) is read.
        let joined = text[..scope_start]
            .chars()
            .next_back()
            .is_some_and(char::is_alphanumeric);
        let digits = &bytes[at + 2..(at + 5).min(bytes.len())];
        let next = bytes.get(at + 5);
        if scope_start < at
            && !joined
            && digits.len() == 3
            && digits.iter().all(u8::is_ascii_digit)
            && !next.is_some_and(u8::is_ascii_alphanumeric)
        {
            let number = std::str::from_utf8(digits).unwrap().parse().unwrap();
            ids.push((text[scope_start..at].to_owned(), number));
        }
    }
    ids
}

/// The "Next task numbers" table of `TODO.md`: scope to its next number, and
/// what is wrong with its rows (a row repeating a scope, a malformed row, a
/// last taken that is not the ID just below the next one with its title).
/// The title makes two PRs that take the same number write different rows, so
/// git reports the second as a conflict.
fn next_numbers(todo: &str) -> (BTreeMap<String, u32>, Vec<String>) {
    let (mut next, mut problems) = (BTreeMap::new(), Vec::new());
    let Some(rows) = split_table(todo).0 else {
        problems.push("TODO.md has no \"### Next task numbers\" heading".to_owned());
        return (next, problems);
    };
    for line in rows {
        let cells: Vec<&str> = line
            .split('|')
            .map(|c| c.trim().trim_matches('`'))
            .collect();
        let ids = cells.get(2).map(|next| task_ids(next)).unwrap_or_default();
        match (cells.get(1), ids.as_slice()) {
            (Some(&scope), [(id_scope, number)]) if id_scope == scope => {
                let last = cells.get(3).copied().unwrap_or("");
                let named = match number.checked_sub(1) {
                    None => false,
                    Some(0) => last == "—",
                    Some(taken) => last
                        .strip_prefix(&format!("{scope}-T{taken:03} "))
                        .is_some_and(|title| !title.trim().is_empty()),
                };
                if !named {
                    problems.push(format!(
                        "the {scope} row's last taken is not the ID below {scope}-T{number:03} with its title"
                    ));
                }
                // A repeated row is reported, and the higher number counts,
                // so a repeat never lowers the bar.
                let first = next.insert(scope.to_owned(), *number);
                if let Some(first) = first {
                    problems.push(format!("\"Next task numbers\" repeats {scope}"));
                    next.insert(scope.to_owned(), first.max(*number));
                }
            }
            _ => problems.push(format!(
                "a \"Next task numbers\" row names no next ID of its own scope: {line}"
            )),
        }
    }
    (next, problems)
}

/// The scopes `scopes.yml` lists, uppercased as task IDs spell them.
pub(crate) fn scopes() -> Vec<String> {
    let yaml = yaml_rust2::YamlLoader::load_from_str(&read("scopes.yml")).unwrap();
    yaml[0]["scopes"]
        .as_hash()
        .expect("scopes.yml has a `scopes` mapping")
        .keys()
        .map(|k| k.as_str().unwrap().to_ascii_uppercase())
        .collect()
}

/// An entry of `docs/tasks/`: its file name and, for a regular file, its
/// text. A directory or a link has no text, and is reported.
pub(crate) type Document = (String, Option<String>);

/// What a TODO.md checkbox line says is wrong with it: a top-level checked
/// item, or a checked item that starts with a task ID however marked up, is
/// finished work, and a top-level unchecked item must be an entry
/// (`- [ ] **<ID>** …`). Any other step nested under an entry, checked or not,
/// is the entry's own business.
fn checkbox_problem(line: &str) -> Option<String> {
    let item = list_item(line)?;
    let top_level = !line.starts_with([' ', '\t']);
    let checked = item.starts_with("[x]") || item.starts_with("[X]");
    // A checked item that names a task at its start, however marked up
    // (`**ID**`, `[ID](…)`, `` `ID` ``, `~~ID~~`, `_ID_`).
    let names_task = checked && {
        let rest = item[3..]
            .trim_start()
            .trim_start_matches(['*', '[', '`', '~', '_']);
        task_ids(rest)
            .first()
            .is_some_and(|(scope, number)| rest.starts_with(&format!("{scope}-T{number:03}")))
    };
    if checked && (top_level || names_task) {
        Some(format!("a finished task stays in TODO.md: {line}"))
    } else if item.starts_with("[ ]") && top_level && open_entry_heading(line).is_none() {
        Some(format!("an entry is not `- [ ] **<ID>** …`: {line}"))
    } else {
        None
    }
}

/// A Markdown list item's text after its marker (`-`, `*`, `+`, `1.` or
/// `1)`) and the blanks that follow it, however indented.
fn list_item(line: &str) -> Option<&str> {
    let line = line.trim_start();
    let rest = match line.strip_prefix(['-', '*', '+']) {
        Some(rest) => rest,
        None => {
            let digits = line.len() - line.trim_start_matches(|c: char| c.is_ascii_digit()).len();
            (digits > 0)
                .then(|| line[digits..].strip_prefix(['.', ')']))
                .flatten()?
        }
    };
    let item = rest.trim_start_matches([' ', '\t']);
    (item.len() < rest.len()).then_some(item)
}

/// The heading of an open `TODO.md` entry (`- [ ] **CRL-T012** fix: …` has
/// `CRL-T012`), for every check that asks whether a task is open.
pub(crate) fn open_entry_heading(line: &str) -> Option<&str> {
    list_item(line)?.strip_prefix("[ ] **")?.split("**").next()
}

/// The ID in a task document's file name, which is exactly the ID in
/// lowercase (`crl-t012.md` is `CRL-T012`; `CRL-T012.md` and
/// `crl-t012-notes.md` are no task document).
pub(crate) fn document_id(name: &str) -> Option<(String, u32)> {
    let ids = task_ids(&name.strip_suffix(".md")?.to_ascii_uppercase());
    match ids.as_slice() {
        [(scope, number)] if name == format!("{}-t{number:03}.md", scope.to_ascii_lowercase()) => {
            Some((scope.clone(), *number))
        }
        _ => None,
    }
}

/// `TODO.md` split at its "Next task numbers" table, for both readers: the
/// table's rows (`None` without the heading, written exactly), which name
/// each scope's next number and no task, and the rest of the text, the
/// section's other lines included.
fn split_table(todo: &str) -> (Option<Vec<&str>>, String) {
    let (mut in_section, mut rows, mut rest) = (false, None, String::new());
    for line in todo.lines() {
        if line.starts_with('#') {
            in_section = line.trim_end() == "### Next task numbers";
            if in_section {
                rows.get_or_insert_with(Vec::new);
            }
        }
        match &mut rows {
            Some(rows) if in_section && line.starts_with("| `") => rows.push(line),
            _ => {
                rest.push_str(line);
                rest.push('\n');
            }
        }
    }
    (rows, rest)
}

/// What is wrong with a TODO.md text, the task documents and the other texts
/// of the tree, against the scopes: a finished entry, a scope with no row or a
/// row for no scope, an entry or document for no scope, an ID anywhere at or
/// past its scope's next number, a document whose header does not say whether
/// its task is open, and a finished task's document that is not one of
/// `records`.
fn task_problems(
    todo: &str,
    documents: &[Document],
    records: &[&str],
    texts: &[(PathBuf, String)],
    scopes: &[String],
) -> Vec<String> {
    let mut problems = Vec::new();
    problems.extend(todo.lines().filter_map(checkbox_problem));
    let (next, table_problems) = next_numbers(todo);
    problems.extend(table_problems);
    for scope in scopes {
        if !next.contains_key(scope) {
            problems.push(format!("scope {scope} has no row in \"Next task numbers\""));
        }
    }
    for scope in next.keys().filter(|s| !scopes.contains(s)) {
        problems.push(format!(
            "\"Next task numbers\" names {scope}, which scopes.yml does not"
        ));
    }
    // The open entries, by the ID in their heading.
    let mut open = Vec::new();
    for (line, heading) in todo
        .lines()
        .filter_map(|l| Some((l, open_entry_heading(l)?)))
    {
        match task_ids(heading).as_slice() {
            [(scope, number)]
                if scopes.contains(scope) && heading == format!("{scope}-T{number:03}") =>
            {
                if open.contains(&(scope.clone(), *number)) {
                    problems.push(format!("{scope}-T{number:03} names two open entries"));
                }
                open.push((scope.clone(), *number));
            }
            _ => problems.push(format!(
                "an entry's heading is not one task ID of a listed scope: {line}"
            )),
        }
    }
    for (name, text) in documents {
        let Some(text) = text else {
            problems.push(format!("docs/tasks/{name} is not a regular file"));
            continue;
        };
        let Some((scope, number)) = document_id(name) else {
            problems.push(format!("docs/tasks/{name} is not named for a task"));
            continue;
        };
        if !scopes.contains(&scope) {
            problems.push(format!(
                "docs/tasks/{name} names scope {scope}, which scopes.yml does not"
            ));
        }
        // An open task's document points at its entry; a finished one's is
        // deleted (AGENTS.md, "Task tracking"), and one of `records` says it
        // is the record.
        let is_open = open.contains(&(scope.clone(), number));
        if !is_open && !records.contains(&name.as_str()) {
            problems.push(format!(
                "docs/tasks/{name} is for a finished task: delete it (AGENTS.md, \"Task tracking\")"
            ));
            continue;
        }
        let header = text.lines().take(6).collect::<Vec<_>>().join(" ");
        let id = format!("{scope}-T{number:03}");
        let (wanted, state) = if is_open {
            (format!("Task detail for **{id}**"), "open")
        } else {
            (
                format!("Record of **{id}**, finished in PR #<n>"),
                "finished",
            )
        };
        let says = match wanted.strip_suffix("PR #<n>") {
            // The PR may be a link: `finished in [PR #55](…)`.
            Some(record) => header.split_once(record).is_some_and(|(_, rest)| {
                rest.trim_start_matches('[')
                    .strip_prefix("PR #")
                    .is_some_and(|n| n.starts_with(|c: char| c.is_ascii_digit()))
            }),
            None => header.contains(&wanted),
        };
        if !says {
            problems.push(format!(
                "docs/tasks/{name} is for a {state} task but does not say \"{wanted}\""
            ));
        }
    }
    let named = task_ids(&split_table(todo).1)
        .into_iter()
        .chain(documents.iter().filter_map(|(name, _)| document_id(name)))
        .chain(
            documents
                .iter()
                .flat_map(|(_, text)| task_ids(text.as_deref().unwrap_or(""))),
        )
        .chain(texts.iter().flat_map(|(_, text)| task_ids(text)));
    for (scope, number) in named {
        match next.get(&scope) {
            Some(&n) if number >= n => {
                problems.push(format!("{scope}-T{number:03} is not below {scope}-T{n:03}"))
            }
            _ => {}
        }
    }
    problems.sort();
    problems.dedup();
    problems
}

/// The task documents under `docs/tasks/`, the tracked ones in a checkout.
pub(crate) fn task_documents() -> Vec<Document> {
    documents_in(&root().join("docs/tasks"), tracked_files().as_ref())
}

/// Every entry of `dir`, sorted, but an editor's or the operating system's
/// by-product files (`.DS_Store`, `._x.md`, `x.md~`) and links that lead
/// nowhere (an editor's lock, `.#x.md`). Any other link or directory comes
/// with no text, so it is reported; a file that is not UTF-8 text fails the
/// check, naming it. With a list of tracked files, an entry git does not
/// track (a file or link not listed, a directory holding no listed file) is
/// a developer's own and is left out, as in the tree scan.
fn documents_in(dir: &Path, tracked: Option<&BTreeSet<PathBuf>>) -> Vec<Document> {
    let mut documents: Vec<Document> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .map(|e| (e.file_name().into_string().unwrap(), e.file_type().unwrap()))
        .filter(|(name, file_type)| {
            let path = dir.join(name);
            let dangling = file_type.is_symlink() && !path.exists();
            let ours = tracked.is_none_or(|tracked| {
                tracked.contains(&path) || tracked.iter().any(|file| file.starts_with(&path))
            });
            ours && !(dangling || file_type.is_file() && local_by_product(name))
        })
        .map(|(name, file_type)| {
            let text = file_type.is_file().then(|| {
                let path = dir.join(&name);
                std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
            });
            (name, text)
        })
        .collect();
    documents.sort();
    documents
}

/// Whether a file is one of rssig's own text sources: Markdown, Rust, data,
/// scripts and the Makefile. A copy such as `TODO.md.orig` is not.
fn text_source(name: &str) -> bool {
    const EXTENSIONS: &[&str] = &["md", "rs", "json", "yml", "yaml", "toml", "sh", "txt"];
    name == "Makefile"
        || name
            .rsplit_once('.')
            .is_some_and(|(_, extension)| EXTENSIONS.contains(&extension))
}

/// Every text source of the tree but `TODO.md` and the task documents, so an
/// ID named anywhere (a decision entry, a code comment, the changelog) keeps
/// its number. A directory holding `.git` is another checkout (a reference
/// clone, a worktree) and `target` is build output, so neither is read.
fn tree_texts() -> Tree {
    // The target directory holds `CARGO_TARGET_TMPDIR`, wherever it is.
    let build = Path::new(env!("CARGO_TARGET_TMPDIR")).parent().unwrap();
    tree_under(root(), build, tracked_files().as_ref())
}

/// The files git tracks, so a developer's untracked notes are not read; a
/// new file counts once it is added.
pub(super) fn tracked_files() -> Option<BTreeSet<PathBuf>> {
    tracked_by("git", root())
}

/// The files `git` tracks under `top`, or `None`, where every text source is
/// read: when `top` is not itself a checkout (a source archive, even one
/// unpacked inside another repository, whose listing would be empty), when
/// git is missing or refuses the repository (another owner's bind mount), or
/// when it lists nothing. Reading everything only checks more, so falling
/// back never hides a reused number.
fn tracked_by(git: &str, top: &Path) -> Option<BTreeSet<PathBuf>> {
    if !top.join(".git").exists() {
        return None;
    }
    let listed = std::process::Command::new(git)
        .arg("-C")
        .arg(top)
        .args(["ls-files", "-z"])
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    let tracked: BTreeSet<PathBuf> = String::from_utf8_lossy(&listed.stdout)
        .split('\0')
        .filter(|name| !name.is_empty())
        .map(|name| top.join(name))
        .collect();
    (!tracked.is_empty()).then_some(tracked)
}

/// The text sources under `top` and the symbolic links the scan would
/// otherwise walk or read, which are reported rather than followed, as the
/// other repository checks report them; a link it would skip anyway, or one
/// that leads nowhere, is not.
#[derive(Default)]
struct Tree {
    texts: Vec<(PathBuf, String)>,
    links: Vec<PathBuf>,
}

fn tree_under(top: &Path, build: &Path, tracked: Option<&BTreeSet<PathBuf>>) -> Tree {
    // Compared as the directory it names, however spelled (`/tmp` and
    // `/private/tmp`, a linked home).
    let build = build.canonicalize().unwrap_or_else(|_| build.to_path_buf());
    let build = build.as_path();
    fn walk(
        top: &Path,
        build: &Path,
        tracked: Option<&BTreeSet<PathBuf>>,
        dir: &Path,
        tree: &mut Tree,
    ) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let file_type = entry.file_type().unwrap();
            // A directory the scan leaves out, followed through a link too.
            // Build output is `target` at the top and in the detached fuzz,
            // limbo and pkits crates; a directory of that name elsewhere is
            // read.
            let skipped_dir = name == ".git"
                || path == top.join("target")
                || path == top.join("fuzz/target")
                || path == top.join("limbo/target")
                || path == top.join("pkits/target")
                || path.canonicalize().is_ok_and(|p| p == build)
                || path.join(".git").exists()
                || path == top.join("docs/tasks");
            // git tracks files and links, never a directory.
            let ours = tracked.is_none_or(|tracked| tracked.contains(&path));
            let read_file = ours
                && text_source(&name)
                && !local_by_product(&name)
                && path != top.join("TODO.md");
            if file_type.is_symlink() {
                // Reported only where the scan would otherwise walk or read;
                // a dangling link (an editor's lock, `.#TODO.md`) hides
                // nothing.
                let walked = ours && path.is_dir() && !skipped_dir;
                if walked || (path.is_file() && read_file) {
                    tree.links.push(path);
                }
            } else if file_type.is_dir() {
                if !skipped_dir {
                    walk(top, build, tracked, &path, tree);
                }
            } else if file_type.is_file() && read_file {
                let text = std::fs::read_to_string(&path)
                    .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                tree.texts.push((path, text));
            }
        }
    }
    let mut tree = Tree::default();
    walk(top, build, tracked, top, &mut tree);
    tree
}

#[test]
fn todo_holds_open_tasks_numbered_below_each_scopes_next_number() {
    let todo = read("TODO.md");
    assert!(todo.contains("- [ ] **"), "the scan finds open tasks");
    let Tree { texts, links } = tree_texts();
    assert_eq!(
        links,
        Vec::<PathBuf>::new(),
        "no symbolic link hides a text"
    );
    for read in [
        "docs/crl.md",
        "engine/src/trust.rs",
        "CHANGELOG.md",
        "AGENTS.md",
    ] {
        assert!(
            texts.iter().any(|(path, _)| *path == root().join(read)),
            "the scan reads {read}"
        );
    }
    for skipped in ["TODO.md", "docs/tasks", "target", "jsign"] {
        assert!(
            !texts
                .iter()
                .any(|(path, _)| path.starts_with(root().join(skipped))),
            "the scan leaves out {skipped}"
        );
    }
    assert_eq!(
        task_problems(&todo, &task_documents(), &RECORDS, &texts, &scopes()),
        Vec::<String>::new()
    );
}

#[test]
fn task_problems_name_a_finished_entry_a_missing_scope_and_a_reused_number() {
    let todo = "\
### Next task numbers

| Scope | Next ID |
|---|---|
| `CRL` | `CRL-T011` | CRL-T010 fix: Takes the next number without raising it |
| `OLD` | `OLD-T002` | OLD-T002 fix: Names itself, not the one below |
| `CRL` | `CRL-T010` | CRL-T009 |
| `PATH` |

Raised for CRL-T013 (a note under the table is read).

## P0

- [x] **CRL-T001** fix: Done already.
  - [X] **CRL-T002** fix: Done, indented and capital.
- [ ] **CRL-T010** fix: Takes the next number without raising it.
- [ ] **CRL-T009** fix: Fine.
- [ ] **CLR-T001** fix: A mistyped scope.
- [ ] **CRL-T007 fix:** The bold runs past the ID.
  - [ ] **CRL-T008** fix: Open, indented.
    - [x] fixtures committed (a checked step is no task)
    - [x] CRL-T006 fix: Finished, nested, not bold.
    - [x] [CRL-T003](docs/tasks/crl-t003.md) fix: Finished, nested, linked.
    - ok
- A→B
- [x] Done, no bold.
- [ ] CRL-T009 fix: Opened without bold.
* [x] **CRL-T005** fix: Done, another marker.
+ [ ] **CRL-T009** fix: Opened twice.
1. [x] **CRL-T007** fix: Done, ordered.
-  [x] **CRL-T004** fix: Done, two blanks.
";
    let mut documents = vec![
        (
            "crl-t011.md".to_owned(),
            Some(
                "Record of **CRL-T011**, finished in\n[PR #65](https://example.test/65)".to_owned(),
            ),
        ),
        (
            "crl-t003.md".to_owned(),
            Some("# CRL-T003\n\nTask detail for **CRL-T003** in TODO.md".to_owned()),
        ),
        (
            "crl-t009.md".to_owned(),
            Some("Task detail for **CRL-T009** in TODO.md".to_owned()),
        ),
        (
            "clr-t002.md".to_owned(),
            Some("Record of **CLR-T002**, finished in PR #2".to_owned()),
        ),
        (
            "crl-t008.md".to_owned(),
            Some("Task detail for **CRL-T008** in TODO.md".to_owned()),
        ),
    ];
    documents.extend([
        ("crl-t006".to_owned(), None),
        (
            "crl-t005.md".to_owned(),
            Some("Record of **CRL-T005**, a finished task".to_owned()),
        ),
        ("notes~".to_owned(), None),
        (
            "CRL-T004.md".to_owned(),
            Some("Task detail for **CRL-T004**".to_owned()),
        ),
    ]);
    let texts = vec![(
        PathBuf::from("docs/crl.md"),
        "As decided in “CRL-T012”.".to_owned(),
    )];
    let scopes = vec!["CRL".to_owned(), "PATH".to_owned()];
    // `crl-t003.md` is not listed, and `crl-t001.md` is deleted.
    let records = ["clr-t002.md", "crl-t001.md", "crl-t005.md", "crl-t011.md"];
    assert_eq!(
        task_problems(todo, &documents, &records, &texts, &scopes),
        [
            "\"Next task numbers\" names OLD, which scopes.yml does not",
            "\"Next task numbers\" repeats CRL",
            "CRL-T009 names two open entries",
            "CRL-T011 is not below CRL-T011",
            "CRL-T012 is not below CRL-T011",
            "CRL-T013 is not below CRL-T011",
            "a \"Next task numbers\" row names no next ID of its own scope: | `PATH` |",
            "a finished task stays in TODO.md:     - [x] CRL-T006 fix: Finished, nested, not bold.",
            "a finished task stays in TODO.md:     - [x] [CRL-T003](docs/tasks/crl-t003.md) fix: Finished, nested, linked.",
            "a finished task stays in TODO.md:   - [X] **CRL-T002** fix: Done, indented and capital.",
            "a finished task stays in TODO.md: * [x] **CRL-T005** fix: Done, another marker.",
            "a finished task stays in TODO.md: -  [x] **CRL-T004** fix: Done, two blanks.",
            "a finished task stays in TODO.md: - [x] **CRL-T001** fix: Done already.",
            "a finished task stays in TODO.md: - [x] Done, no bold.",
            "a finished task stays in TODO.md: 1. [x] **CRL-T007** fix: Done, ordered.",
            "an entry is not `- [ ] **<ID>** …`: - [ ] CRL-T009 fix: Opened without bold.",
            "an entry's heading is not one task ID of a listed scope: - [ ] **CLR-T001** fix: A mistyped scope.",
            "an entry's heading is not one task ID of a listed scope: - [ ] **CRL-T007 fix:** The bold runs past the ID.",
            "docs/tasks/CRL-T004.md is not named for a task",
            "docs/tasks/clr-t002.md names scope CLR, which scopes.yml does not",
            "docs/tasks/crl-t003.md is for a finished task: delete it (AGENTS.md, \"Task tracking\")",
            "docs/tasks/crl-t005.md is for a finished task but does not say \"Record of **CRL-T005**, finished in PR #<n>\"",
            "docs/tasks/crl-t006 is not a regular file",
            "docs/tasks/notes~ is not a regular file",
            "scope PATH has no row in \"Next task numbers\"",
            "the CRL row's last taken is not the ID below CRL-T010 with its title",
            "the OLD row's last taken is not the ID below OLD-T002 with its title",
        ]
    );
}

/// Fails for a list with one more record, or another in the place of one.
#[test]
fn the_list_of_records_is_sealed() {
    let sealed = |names: &[&str]| {
        let digest = Sha256::digest(names.join("\n"));
        let digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        digest == RECORDS_SHA256
    };
    assert!(sealed(&RECORDS), "no document joins RECORDS: delete it");
    let more: Vec<&str> = RECORDS.into_iter().chain(["crl-t999.md"]).collect();
    assert!(!sealed(&more) && !sealed(&more[1..]));
}

#[test]
fn a_changed_table_heading_is_named_not_read_as_reused_numbers() {
    let todo = "\
### Next task numbers (per scope)

| `CRL` | `CRL-T010` | CRL-T009 fix: Nine |

## P0

- [ ] **CRL-T009** fix: Nine.
";
    assert_eq!(
        task_problems(todo, &[], &[], &[], &["CRL".to_owned()]),
        [
            "TODO.md has no \"### Next task numbers\" heading",
            "scope CRL has no row in \"Next task numbers\"",
        ]
    );
    // A trailing blank is still the heading.
    let todo = todo.replace(" (per scope)", " ");
    assert_eq!(
        task_problems(&todo, &[], &[], &[], &["CRL".to_owned()]),
        Vec::<String>::new()
    );
}

#[test]
fn a_repeated_row_keeps_the_higher_number_whichever_comes_first() {
    let todo = "\
### Next task numbers

| `CRL` | `CRL-T010` | CRL-T009 fix: Nine |
| `CRL` | `CRL-T011` | CRL-T010 fix: Below the higher row |

## P0

- [ ] **CRL-T010** fix: Below the higher row.
";
    assert_eq!(
        task_problems(todo, &[], &[], &[], &["CRL".to_owned()]),
        ["\"Next task numbers\" repeats CRL"]
    );
}

#[test]
fn a_task_document_is_named_exactly_for_its_id() {
    assert_eq!(document_id("crl-t012.md"), Some(("CRL".to_owned(), 12)));
    assert_eq!(document_id("p7s-t001.md"), Some(("P7S".to_owned(), 1)));
    for name in [
        "CRL-T012.md",
        "crl-t012-notes.md",
        "old-crl-t012.md",
        "crl-t012.txt",
    ] {
        assert_eq!(document_id(name), None, "{name}");
    }
}

#[test]
fn the_tree_scan_reads_text_sources_only() {
    for name in [
        "crl.md",
        "trust.rs",
        "cases.json",
        "scopes.yml",
        "Cargo.toml",
        "Makefile",
        "verdict-report.sh",
    ] {
        assert!(text_source(name), "{name}");
    }
    for name in ["TODO.md.orig", "fixture.exe", "Cargo.lock", "README"] {
        assert!(!text_source(name), "{name}");
    }
}

#[cfg(unix)]
#[test]
fn the_tree_scan_reports_links_and_skips_other_checkouts() {
    let top = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-tasks-{}", std::process::id()));
    let _remove = crate::Scratch::new(&top);
    std::fs::create_dir_all(top.join("docs")).unwrap();
    std::fs::create_dir_all(top.join("clone/.git")).unwrap();
    std::fs::write(top.join("docs/crl.md"), "XYZ-T001").unwrap();
    std::fs::write(top.join("clone/notes.md"), "XYZ-T999").unwrap();
    std::fs::write(top.join("TODO.md~"), "XYZ-T999").unwrap();
    std::fs::write(top.join("docs/._crl.md"), [0xff, 0xfe, 0x00]).unwrap();
    std::os::unix::fs::symlink(top.join("docs/crl.md"), top.join("docs/link.md")).unwrap();
    // Links the scan would neither walk nor read are not reported.
    std::os::unix::fs::symlink(top.join("clone"), top.join("target")).unwrap();
    std::os::unix::fs::symlink(top.join("clone"), top.join("jsign")).unwrap();
    std::os::unix::fs::symlink(top.join("docs/crl.md"), top.join("fixture.exe")).unwrap();
    std::os::unix::fs::symlink(top.join("docs"), top.join("docs-link")).unwrap();
    std::os::unix::fs::symlink("user@host.1234:5678", top.join("docs/.#crl.md")).unwrap();
    std::fs::create_dir_all(top.join("_build/tmp")).unwrap();
    std::fs::write(top.join("_build/tmp/notes.md"), "XYZ-T999").unwrap();
    // `target` is build output only at the top and in the fuzz, limbo and
    // pkits crates.
    std::fs::create_dir_all(top.join("docs/target")).unwrap();
    std::fs::write(top.join("docs/target/plan.md"), "XYZ-T002").unwrap();
    std::fs::create_dir_all(top.join("fuzz/target")).unwrap();
    std::fs::write(top.join("fuzz/target/built.md"), "XYZ-T999").unwrap();
    std::fs::create_dir_all(top.join("limbo/target")).unwrap();
    std::fs::write(top.join("limbo/target/built.md"), "XYZ-T999").unwrap();
    std::fs::create_dir_all(top.join("pkits/target")).unwrap();
    std::fs::write(top.join("pkits/target/built.md"), "XYZ-T999").unwrap();
    // The build directory named through a link still names `_build`.
    let aliases = top.with_extension("aliases");
    let _remove_aliases = crate::Scratch::new(&aliases);
    let alias = aliases.join("top");
    std::os::unix::fs::symlink(&top, &alias).unwrap();
    let tree = tree_under(&top, &alias.join("_build"), None);
    // With a list of tracked files, an untracked text is not read.
    let tracked = BTreeSet::from([top.join("README.md")]);
    let only_tracked = tree_under(&top, &alias.join("_build"), Some(&tracked));
    assert_eq!(only_tracked.texts, []);
    assert_eq!(only_tracked.links, Vec::<PathBuf>::new());
    let mut read: Vec<_> = tree.texts.iter().map(|(path, _)| path.clone()).collect();
    read.sort();
    assert_eq!(
        read,
        [top.join("docs/crl.md"), top.join("docs/target/plan.md")]
    );
    let mut links = tree.links.clone();
    links.sort();
    assert_eq!(links, [top.join("docs/link.md"), top.join("docs-link")]);
}

#[cfg(unix)]
#[test]
fn task_documents_report_what_is_not_a_document_and_skip_what_hides_nothing() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-task-documents-{}", std::process::id()));
    let _remove = crate::Scratch::new(&dir);
    std::fs::write(dir.join("crl-t001.md"), "Record of **CRL-T001**, x").unwrap();
    std::fs::write(dir.join(".DS_Store"), [0xff, 0x00]).unwrap();
    std::fs::create_dir(dir.join("notes~")).unwrap();
    std::os::unix::fs::symlink("user@host.1234:5678", dir.join(".#crl-t001.md")).unwrap();
    std::os::unix::fs::symlink(dir.join("crl-t001.md"), dir.join("crl-t002.md")).unwrap();
    // With a list of tracked files, only they and what holds them count.
    let tracked = BTreeSet::from([dir.join("crl-t001.md"), dir.join("notes~/kept.md")]);
    let names: Vec<String> = documents_in(&dir, Some(&tracked))
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(names, ["crl-t001.md", "notes~"]);
    assert_eq!(
        documents_in(&dir, None),
        [
            (
                "crl-t001.md".to_owned(),
                Some("Record of **CRL-T001**, x".to_owned())
            ),
            ("crl-t002.md".to_owned(), None),
            ("notes~".to_owned(), None),
        ]
    );
}

#[cfg(unix)]
#[test]
#[should_panic(expected = "crl-t001.md")]
fn a_task_document_that_is_not_text_fails_naming_it() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-task-binary-{}", std::process::id()));
    let _remove = crate::Scratch::new(&dir);
    std::fs::write(dir.join("crl-t001.md"), [0xff, 0xfe, 0x00]).unwrap();
    documents_in(&dir, None);
}

#[test]
fn the_tracked_list_is_used_only_from_a_working_git_in_its_own_checkout() {
    // A directory inside this checkout that is no checkout itself: git
    // answers there with an empty list, which must not empty the scan.
    let inside = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-tasks-archive-{}", std::process::id()));
    let _remove = crate::Scratch::new(&inside);
    std::fs::write(inside.join("README.md"), "text").unwrap();
    assert_eq!(tracked_by("git", &inside), None);
    // A checkout whose git is missing or fails, and one that tracks nothing.
    std::fs::create_dir(inside.join(".git")).unwrap();
    assert_eq!(tracked_by("rssig-no-such-git", &inside), None);
    assert_eq!(tracked_by("git", &inside), None);
    // Without a list, every text source is read.
    let tree = tree_under(&inside, &inside.join("_build"), None);
    assert_eq!(tree.texts.len(), 1);
}

#[test]
fn task_ids_are_read_whole() {
    assert_eq!(
        task_ids(
            "CRL-T012, docs/tasks/crl-t012.md, CRL-012, ABC-T1234, X-T001x, P7S-T001, 9-T002, PATH-T030, “TIME-T004”, —PE-T002, xCRL-T003, 7CRL-T005, _CRL-T006_."
        ),
        [
            ("CRL".to_owned(), 12),
            ("P7S".to_owned(), 1),
            ("PATH".to_owned(), 30),
            ("TIME".to_owned(), 4),
            ("PE".to_owned(), 2),
            ("CRL".to_owned(), 6)
        ]
    );
}

/// What is wrong with the entries under "Unreleased", which git merges by
/// union (`.gitattributes`). It keeps the lines both sides add at one place, so
/// two entries that share their first or last lines come out as one, or as a
/// piece and one; and an entry main edited stands beside its old lines. A piece
/// ends with no full stop, and an entry put together from two has the end of
/// both: a task ID, a bracket and a full stop, `CRL-T012).`.
fn changelog_problems(changelog: &str) -> Vec<String> {
    let unreleased = changelog
        .lines()
        .skip_while(|line| *line != "## Unreleased")
        .skip(1)
        .take_while(|line| !line.starts_with("## "));
    let mut entries: Vec<Vec<&str>> = Vec::new();
    let mut starts = true;
    for line in unreleased.map(str::trim_end).filter(|l| !l.is_empty()) {
        // A heading ends an entry and is none.
        if line.starts_with('#') {
            starts = true;
            continue;
        }
        match entries.last_mut() {
            Some(entry) if !starts && !line.starts_with("- ") => entry.push(line),
            _ => entries.push(vec![line]),
        }
        starts = false;
    }
    let ends = |line: &&&str| {
        line.strip_suffix(").").is_some_and(|text| {
            let text = text.trim_end_matches(')');
            let word = text.rsplit([' ', '(']).next().unwrap_or(text);
            matches!(task_ids(word).as_slice(), [(scope, number)] if word == format!("{scope}-T{number:03}"))
        })
    };
    let mut problems = Vec::new();
    for (at, entry) in entries.iter().enumerate() {
        let first = entry[0];
        if entries[..at].contains(entry) {
            problems.push(format!("an unreleased entry is repeated: {first}"));
        }
        if !entry.last().is_some_and(|line| line.ends_with('.')) {
            problems.push(format!("an unreleased entry is cut off: {first}"));
        }
        if entry.iter().filter(ends).count() > 1 {
            problems.push(format!("an unreleased entry has two ends: {first}"));
        }
    }
    problems
}

#[test]
fn the_changelog_has_an_unreleased_section_of_whole_entries() {
    let changelog = read("CHANGELOG.md");
    assert_eq!(
        changelog.lines().next(),
        Some("# Changelog"),
        "CHANGELOG.md starts with its title"
    );
    assert!(
        changelog.lines().any(|l| l == "## Unreleased"),
        "CHANGELOG.md has an \"## Unreleased\" section for the next release"
    );
    assert!(
        read(".gitattributes")
            .lines()
            .any(|line| line == "CHANGELOG.md merge=union"),
        "the changelog merges by union, which is what its entries are checked for"
    );
    assert_eq!(changelog_problems(&changelog), Vec::<String>::new());
}

/// Each text is what `git merge-file --union` makes of two sides of one base.
#[test]
fn what_a_union_merge_leaves_of_two_entries_is_named() {
    const OLD: &str = "- An old one\n  goes on (CRL-T001).\n";
    const ONE: &str = "- One side\n  goes on (CRL-T002).\n";
    const OTHER: &str = "- Another side\n  goes on (CRL-T003).\n";
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-tasks-union-{}", std::process::id()));
    let _remove = crate::Scratch::new(&scratch);
    let merged = |base: &str, ours: &str, theirs: &str| {
        for (name, unreleased) in [("ours", ours), ("base", base), ("theirs", theirs)] {
            // A released section is not read.
            let text =
                format!("# Changelog\n\n## Unreleased\n\n{unreleased}\n## 0.1.0\n\n- x\n- x\n");
            std::fs::write(scratch.join(name), text).unwrap();
        }
        let output = std::process::Command::new("git")
            // Whatever style the developer's git has: `diff3` keeps a common
            // last line in both sides.
            .args(["-c", "merge.conflictStyle=merge"])
            .args(["merge-file", "-p", "--union", "ours", "base", "theirs"])
            .current_dir(&scratch)
            .output()
            .expect("git runs");
        assert!(output.status.success(), "{output:?}");
        changelog_problems(&String::from_utf8(output.stdout).unwrap())
    };
    // Two entries at one place, and one that says no task.
    let ours = format!("{ONE}{OLD}");
    let theirs = format!("{OTHER}- No task, `a`.\n{OLD}");
    assert_eq!(merged(OLD, &ours, &theirs), Vec::<String>::new());
    let headed = format!("### Added\n\n{OLD}\n### Fixed\n\nA line of text.\n\n{ONE}");
    assert_eq!(merged(OLD, &headed, OLD), Vec::<String>::new());
    // The same entry, added at two places.
    assert_eq!(
        merged(OLD, &ours, &format!("{OLD}{ONE}")),
        ["an unreleased entry is repeated: - One side"]
    );
    // One last line, and then one first line, in both.
    assert_eq!(
        merged(
            OLD,
            &format!("- One side\n  goes on.\n{OLD}"),
            &format!("- Another\n  goes on.\n{OLD}")
        ),
        ["an unreleased entry is cut off: - One side"]
    );
    assert_eq!(
        merged(
            OLD,
            &ours,
            &format!("- One side\n  differs (CRL-T003).\n{OLD}")
        ),
        ["an unreleased entry has two ends: - One side"]
    );
    // Main edits the old entry's first line, and then its last, beside ours.
    assert_eq!(
        merged(
            OLD,
            &OLD.replace("An old", "The old"),
            &format!("{OTHER}{OLD}")
        ),
        ["an unreleased entry is cut off: - The old one"]
    );
    assert_eq!(
        merged(
            OLD,
            &OLD.replace("goes on", "ends"),
            &format!("{OLD}{OTHER}")
        ),
        ["an unreleased entry has two ends: - An old one"]
    );
}
