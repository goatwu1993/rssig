//! Task tracking checks (TODO.md, its first lines): `TODO.md` holds open
//! tasks only, its "Next task numbers" table has a row per scope in
//! `scopes.yml` and counts past every task ID named anywhere in the tree, each
//! `docs/tasks/` document is of an open task, and `CHANGELOG.md` has one line
//! for each pull request, in one form.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

use crate::by_product::local_by_product;

/// The repository root, which is the root package's directory.
pub(crate) fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

pub(crate) fn read(path: &str) -> String {
    std::fs::read_to_string(root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// A path of its own for each call, for what a test writes: tests run beside
/// each other in one process, and two may give one name.
pub(crate) fn scratch_path(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-{name}-{}-{next}", std::process::id()))
}

#[test]
fn two_scratch_paths_of_one_name_differ() {
    assert_ne!(scratch_path("a"), scratch_path("a"));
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
/// past its scope's next number, an open task's document whose header does not
/// say so, and a finished task's document.
fn task_problems(
    todo: &str,
    documents: &[Document],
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
        // deleted (TODO.md, its first lines).
        if !open.contains(&(scope.clone(), number)) {
            problems.push(format!(
                "docs/tasks/{name} is for a finished task: delete it (TODO.md, its first lines)"
            ));
            continue;
        }
        let header = text.lines().take(6).collect::<Vec<_>>().join(" ");
        let wanted = format!("Task detail for **{scope}-T{number:03}**");
        if !header.contains(&wanted) {
            problems.push(format!(
                "docs/tasks/{name} is for an open task but does not say \"{wanted}\""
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

/// The names and numbers of a list of what was over a limit when its check
/// came: `<name> <number>` a line, a comment after `#`. `make pr-check` fails
/// a name added or a number raised.
pub(crate) fn shrinking(path: &str, list: &str) -> BTreeMap<String, usize> {
    list.lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(|line| {
            line.split_once(' ')
                .and_then(|(name, number)| Some((name.to_owned(), number.parse().ok()?)))
                .unwrap_or_else(|| panic!("{path}: {line:?} is not `<name> <number>`"))
        })
        .collect()
}

/// The most lines of an open entry, as TODO.md's first lines say.
const ENTRY_LINES: usize = 3;
/// What to cut first and what never, as docs/harness.md, "Size limits", says.
pub(crate) const CUT_ENTRY: &str = "cut first history and detail, to the task's document; never the title, a marker or an \
     owner's answer";
/// The entries over the limit when its check came: ID and lines.
const LONGER_ENTRIES: &str = "tests/repository/task-entries.txt";

/// The open entries of `todo` with more lines than [`ENTRY_LINES`] or than
/// `listed` gives them. An entry is its first line and those after it up to a
/// blank line, a heading or the next item at the margin; each is counted, a
/// "Waits for" or an owner's answer too.
fn long_entries(todo: &str, listed: &BTreeMap<String, usize>) -> Vec<String> {
    let mut entries: Vec<(&str, usize)> = Vec::new();
    let mut inside = false;
    for line in todo.lines() {
        if let Some(id) = open_entry_heading(line) {
            entries.push((id, 1));
            inside = true;
        } else if line.trim().is_empty() || line.starts_with(['#', '-']) {
            inside = false;
        } else if let Some((_, lines)) = entries.last_mut().filter(|_| inside) {
            *lines += 1;
        }
    }
    entries
        .into_iter()
        .map(|(id, lines)| (id, lines, *listed.get(id).unwrap_or(&ENTRY_LINES)))
        .filter(|(_, lines, most)| lines > most)
        .map(|(id, lines, most)| {
            format!("TODO.md: {id} has {lines} lines, over {most}: {CUT_ENTRY}")
        })
        .collect()
}

#[test]
fn an_open_entry_has_three_lines_or_is_listed_and_has_not_grown() {
    let listed = shrinking(LONGER_ENTRIES, &read(LONGER_ENTRIES));
    assert_eq!(
        long_entries(&read("TODO.md"), &listed),
        Vec::<String>::new()
    );
}

#[test]
fn an_entry_over_three_lines_is_named_with_what_to_cut() {
    let listed = shrinking("a list", "# a comment\n\nCRL-T002 4\n");
    let entry =
        |id: &str, lines: usize| format!("- [ ] **{id}** fix: A.\n{}", "  B.\n".repeat(lines - 1));
    let long = |text: &str| long_entries(text, &listed);
    // At the limit and at the listed number; what follows is no part of it.
    for text in [
        entry("CRL-T001", 3) + "\nC.\n",
        entry("CRL-T001", 3) + "# D\nC.\n",
        entry("CRL-T001", 3) + "- C.\n  D.\n",
        entry("CRL-T001", 3) + &entry("CRL-T003", 3),
        entry("CRL-T002", 4),
    ] {
        assert_eq!(long(&text), Vec::<String>::new(), "{text}");
    }
    for (text, says) in [
        (
            entry("CRL-T001", 4),
            "CRL-T001 has 4 lines, over 3: cut first history",
        ),
        (
            entry("CRL-T001", 3) + "  Waits for CRL-T002.\n",
            "4 lines, over 3",
        ),
        (entry("CRL-T002", 5), "CRL-T002 has 5 lines, over 4"),
        (entry("CRL-T003", 1) + &entry("CRL-T001", 4), "CRL-T001"),
    ] {
        let found = long(&text);
        assert!(
            found.len() == 1 && found[0].contains(says),
            "{says}: {found:?}"
        );
    }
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
        task_problems(&todo, &task_documents(), &texts, &scopes()),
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
            Some("Record of **CRL-T008**, finished in PR #8".to_owned()),
        ),
    ];
    documents.extend([
        ("crl-t006".to_owned(), None),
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
    assert_eq!(
        task_problems(todo, &documents, &texts, &scopes),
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
            "docs/tasks/clr-t002.md is for a finished task: delete it (TODO.md, its first lines)",
            "docs/tasks/clr-t002.md names scope CLR, which scopes.yml does not",
            "docs/tasks/crl-t003.md is for a finished task: delete it (TODO.md, its first lines)",
            "docs/tasks/crl-t006 is not a regular file",
            "docs/tasks/crl-t008.md is for an open task but does not say \"Task detail for **CRL-T008**\"",
            "docs/tasks/crl-t011.md is for a finished task: delete it (TODO.md, its first lines)",
            "docs/tasks/notes~ is not a regular file",
            "scope PATH has no row in \"Next task numbers\"",
            "the CRL row's last taken is not the ID below CRL-T010 with its title",
            "the OLD row's last taken is not the ID below OLD-T002 with its title",
        ]
    );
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
        task_problems(todo, &[], &[], &["CRL".to_owned()]),
        [
            "TODO.md has no \"### Next task numbers\" heading",
            "scope CRL has no row in \"Next task numbers\"",
        ]
    );
    // A trailing blank is still the heading.
    let todo = todo.replace(" (per scope)", " ");
    assert_eq!(
        task_problems(&todo, &[], &[], &["CRL".to_owned()]),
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
        task_problems(todo, &[], &[], &["CRL".to_owned()]),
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

/// The most characters a line of the changelog holds.
const CHANGELOG_LINE: usize = 120;
const CHANGELOG_GROUPS: [&str; 3] = ["### Features", "### Fixes", "### Others"];

/// What a changelog line ends with, `(#305)` or, for a commit of no pull
/// request, `(aa738e50)`, or what is wrong with the line:
/// `- **scope:** text (#305)`, the scope left out where the title has none.
fn changelog_line<'a>(line: &'a str, scopes: &[String]) -> Result<&'a str, &'static str> {
    if line.chars().count() > CHANGELOG_LINE {
        return Err("is over 120 characters");
    }
    let text = line
        .strip_prefix("- ")
        .ok_or("does not start with \"- \"")?;
    let (text, end) = text
        .rsplit_once(" (")
        .and_then(|(text, end)| Some((text, end.strip_suffix(')')?)))
        .ok_or("does not end with a pull request's number")?;
    let is_number = |end: &str| {
        end.strip_prefix('#').is_some_and(|digits| {
            !digits.is_empty()
                && !digits.starts_with('0')
                && digits.bytes().all(|b| b.is_ascii_digit())
        })
    };
    let is_commit = end.len() == 8 && end.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !is_number(end) && !is_commit {
        return Err("does not end with a pull request's number");
    }
    let text = match text.strip_prefix("**") {
        None => text,
        Some(rest) => match rest.split_once(":** ") {
            Some((scope, text)) if scopes.iter().any(|s| s.to_lowercase() == scope) => text,
            _ => return Err("does not start with a scope of scopes.yml, as in `**crl:** `"),
        },
    };
    // A squash commit's subject pasted whole, with the number put after it.
    if text
        .rsplit_once(" (")
        .and_then(|(_, end)| end.strip_suffix(')'))
        .is_some_and(is_number)
    {
        return Err("ends with more than one number");
    }
    if text.is_empty() || text.trim() != text {
        return Err("has no text, or a blank around it");
    }
    let first = text.split(' ').next().unwrap_or(text);
    if !task_ids(first).is_empty() {
        return Err("starts with its task's ID, which the pull request's title gives");
    }
    // A title pasted whole: `fix(crl): …`, `docs: …`.
    if first.ends_with(':') {
        return Err("starts with a title's type, which its group gives");
    }
    Ok(end)
}

/// Whether a section's heading is `## 0.3.0 — 2026-12-15`.
fn is_release(heading: &str) -> bool {
    let number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    heading
        .strip_prefix("## ")
        .and_then(|rest| rest.split_once(" — "))
        .is_some_and(|(version, date)| {
            version.split('.').count() == 3
                && version.split('.').all(number)
                && date.split('-').map(str::len).eq([4, 2, 2])
                && date.split('-').all(number)
        })
}

/// What in the changelog has another form than the one its first lines show
/// (DOC-T057): under each section, "Unreleased" first, then the releases and
/// the baseline, the groups in their order, and in a group one line for each
/// pull request. "Unreleased" holds every group, the empty ones too, so that a
/// merge by union (`.gitattributes`) never puts two headings together. Such a
/// merge can still leave a line twice, or a line beside its reworded self:
/// a number stands once in the whole file.
fn changelog_problems(changelog: &str, scopes: &[String]) -> Vec<String> {
    let mut problems = Vec::new();
    // Above the sections one line stands, the one that shows the form.
    let shown = changelog
        .lines()
        .take_while(|line| !line.starts_with("## "))
        .filter(|line| line.starts_with("- "))
        .count();
    if shown != 1 {
        problems.push(format!(
            "{shown} changelog lines are above the first section, not the one that shows the form"
        ));
    }
    // Each section: its heading, and each group's with its number of lines.
    let mut sections: Vec<(&str, Vec<(&str, usize)>)> = Vec::new();
    let mut ends = BTreeSet::new();
    for line in changelog
        .lines()
        .skip_while(|line| !line.starts_with("## "))
    {
        if line.is_empty() {
        } else if line.starts_with("## ") {
            sections.push((line, Vec::new()));
        } else if let Some((section, groups)) = sections.last_mut() {
            if CHANGELOG_GROUPS.contains(&line) {
                groups.push((line, 0));
                continue;
            }
            match changelog_line(line, scopes) {
                Err(problem) => problems.push(format!("a changelog line {problem}: {line}")),
                Ok(end) => {
                    if !ends.insert(end) {
                        problems.push(format!("a changelog line repeats ({end}): {line}"));
                    }
                    if *section == "## Unreleased" && !end.starts_with('#') {
                        problems.push(format!(
                            "a changelog line does not end with a pull request's number: {line}"
                        ));
                    }
                }
            }
            match groups.last_mut() {
                Some((_, lines)) => *lines += 1,
                None => problems.push(format!("a changelog line is under no group: {line}")),
            }
        }
    }
    if sections.first().map(|(heading, _)| *heading) != Some("## Unreleased") {
        problems.push("the changelog's first section is not \"## Unreleased\"".to_owned());
    }
    for (at, (heading, groups)) in sections.iter().enumerate() {
        let known = match *heading {
            "## Unreleased" => at == 0,
            "## Baseline" => at + 1 == sections.len(),
            _ => is_release(heading),
        };
        let version = |heading: &str| heading.split(" — ").next().map(str::to_owned);
        if sections[..at]
            .iter()
            .any(|(earlier, _)| version(earlier) == version(heading))
        {
            problems.push(format!("a changelog section repeats: {heading}"));
        }
        if !known {
            problems.push(format!(
                "a changelog section is not `## <version> — <date>`: {heading}"
            ));
        }
        let held: Vec<&str> = groups.iter().map(|(group, _)| *group).collect();
        let every: Vec<&str> = CHANGELOG_GROUPS
            .into_iter()
            .filter(|group| at == 0 || held.contains(group))
            .collect();
        if held != every {
            problems.push(format!(
                "the groups under \"{heading}\" are not {}, each once, in this order",
                every.join(", ")
            ));
        }
        if at > 0 && (groups.is_empty() || groups.iter().any(|(_, lines)| *lines == 0)) {
            problems.push(format!("a group under \"{heading}\" is empty"));
        }
    }
    problems
}

#[test]
fn the_changelog_is_one_line_a_pull_request_in_three_groups() {
    let changelog = read("CHANGELOG.md");
    assert_eq!(
        changelog.lines().next(),
        Some("# Changelog"),
        "CHANGELOG.md starts with its title"
    );
    assert_eq!(
        changelog_problems(&changelog, &scopes()),
        Vec::<String>::new()
    );
    // The form its first lines show is the one the test holds.
    let shown = changelog
        .lines()
        .take_while(|line| !line.starts_with("## "))
        .find(|line| line.starts_with("- "))
        .expect("the changelog's first lines show a line");
    assert_eq!(changelog_line(shown, &scopes()), Ok("#305"));
}

/// The sample is right, and each change to it alone is named.
#[test]
fn each_other_form_of_a_changelog_line_is_named() {
    let scopes = ["CRL".to_owned()];
    let sample = "# Changelog\n\nWords.\n\n- **crl:** shown (#305)\n\n## Unreleased\n\n\
        ### Features\n\n### Fixes\n\n- **crl:** read it once (#12)\n\n### Others\n\n\
        - track (#3) and CRL-T001 in read() (#11)\n\n## 0.2.0 — 2026-01-02\n\n### Fixes\n\n- a fix (#9)\n\n\
        ## Baseline\n\n### Others\n\n- init (0123abcd)\n";
    let found = |text: &str| changelog_problems(text, &scopes);
    assert_eq!(found(sample), Vec::<String>::new());
    let long = |more: usize| {
        let line = format!("- {}(#12)", "é ".repeat(56));
        assert_eq!(line.chars().count(), 119);
        line.replacen("- ", &format!("- {}", "x".repeat(more)), 1)
    };
    let fix = "- **crl:** read it once (#12)";
    assert_eq!(found(&sample.replace(fix, &long(1))), Vec::<String>::new());
    let number = "does not end with a pull request's number";
    let groups = "the groups under";
    for (from, to, says) in [
        (fix, long(2).as_str(), "is over 120 characters"),
        (
            fix,
            "* **crl:** read it once (#12)",
            "does not start with \"- \"",
        ),
        (
            fix,
            "- **crl:** read it once (#12)\n  and more",
            "does not start with",
        ),
        (fix, "- **crl:** read it once", number),
        (fix, "- **crl:** read it once (#12).", number),
        (fix, "- **crl:** read it once (#012)", number),
        (fix, "- **crl:** read it once (#)", number),
        (fix, "- **crl:** read it once (12)", number),
        (fix, "- **crl:** read it once(#12)", number),
        // A commit in place of a pull request, where every change has one.
        (fix, "- **crl:** read it once (0123abce)", number),
        (
            fix,
            "- **p7s:** read it once (#12)",
            "a scope of scopes.yml",
        ),
        (
            fix,
            "- **CRL:** read it once (#12)",
            "a scope of scopes.yml",
        ),
        (fix, "- **crl** read it once (#12)", "a scope of scopes.yml"),
        (fix, "- **crl:**  read it once (#12)", "a blank around it"),
        (fix, "- **crl:**  (#12)", "has no text"),
        (
            fix,
            "- **crl:** CRL-T001 read it once (#12)",
            "its task's ID",
        ),
        (
            fix,
            "- **crl:** CRL-T001: read it once (#12)",
            "its task's ID",
        ),
        (
            fix,
            "- **crl:** (CRL-T001) read it once (#12)",
            "its task's ID",
        ),
        // A title pasted whole.
        (fix, "- fix: read it once (#12)", "a title's type"),
        (
            fix,
            "- fix(crl)!: CRL-T001 read it once (#12)",
            "a title's type",
        ),
        (fix, "- **crl:** fix: read it once (#12)", "a title's type"),
        (fix, "- **crl:** read it once (#9)", "repeats (#9)"),
        (
            fix,
            "- **crl:** read it once (#13) (#12)",
            "more than one number",
        ),
        ("Words.", "- early (#3)", "2 changelog lines are above"),
        (
            "- **crl:** shown (#305)\n",
            "",
            "0 changelog lines are above",
        ),
        (
            "### Fixes\n\n- **crl",
            "### Fixed\n\n- **crl",
            "does not start with",
        ),
        ("### Features\n\n### Fixes", "### Fixes", groups),
        (
            "### Features\n\n### Fixes",
            "### Fixes\n\n### Features",
            groups,
        ),
        (
            "### Features\n\n### Fixes",
            "### Features\n\n### Fixes\n\n### Fixes",
            groups,
        ),
        (
            "### Features",
            "- early (#3)\n\n### Features",
            "is under no group",
        ),
        ("### Fixes\n\n- a fix (#9)\n", "### Fixes\n", "is empty"),
        ("### Fixes\n\n- a fix (#9)\n", "", "is empty"),
        (
            "## 0.2.0 — 2026-01-02",
            "## 0.2.0",
            "a changelog section is not",
        ),
        (
            "## 0.2.0 — 2026-01-02",
            "## 0.2 — 2026-01-02",
            "a changelog section is not",
        ),
        (
            "## 0.2.0 — 2026-01-02",
            "## 0.2.0 — 2026-1-02",
            "a changelog section is not",
        ),
        (
            "## 0.2.0 — 2026-01-02",
            "## Baseline",
            "a changelog section is not",
        ),
        (
            "## 0.2.0 — 2026-01-02",
            "## Unreleased",
            "a changelog section is not",
        ),
        (
            "## Unreleased",
            "## 0.3.0 — 2026-01-03",
            "first section is not",
        ),
        (
            "## Baseline",
            "## 0.2.0 — 2026-01-01\n\n### Others\n\n- more (#8)\n\n## Baseline",
            "a changelog section repeats",
        ),
    ] {
        assert_eq!(sample.matches(from).count(), 1, "{from}");
        let problems = found(&sample.replace(from, to));
        assert!(!problems.is_empty(), "{to}: nothing found");
        assert!(
            problems.iter().any(|p| p.contains(says)),
            "{to}: {problems:?}"
        );
    }
}
