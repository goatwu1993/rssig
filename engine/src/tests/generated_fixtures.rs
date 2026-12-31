//! Fixture files a generator builds in memory, and the check that the
//! committed fixtures hold exactly what it builds. Only `write_files`, for
//! explicit maintenance, writes.
use std::collections::BTreeSet;

/// Generated fixture files by name.
pub(super) type Files = std::collections::BTreeMap<String, Vec<u8>>;

/// Adds one generated file; a name generated twice would leave only the
/// second on disk, so it fails instead.
pub(super) fn put(out: &mut Files, name: impl Into<String>, bytes: impl Into<Vec<u8>>) {
    let name = name.into();
    assert!(
        out.insert(name.clone(), bytes.into()).is_none(),
        "{name} generated twice"
    );
}

#[test]
#[should_panic(expected = "x.bin generated twice")]
fn a_fixture_name_generated_twice_fails() {
    let mut out = Files::new();
    put(&mut out, "x.bin", vec![1]);
    put(&mut out, "x.bin", vec![2]);
}

/// Writes `files` into `dir`. Private, so that only `write_generated` and
/// `write_generated_one` write, and only files `generate_each` checked.
fn write_files(dir: &std::path::Path, files: Files) {
    std::fs::create_dir_all(dir).unwrap();
    for (name, bytes) in files {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
}

/// The files one generator builds, beside the files of the generators run
/// before it, which it may read but not build again (`generate`).
pub(super) struct Generated<'a> {
    earlier: &'a Files,
    files: Files,
    /// The files of earlier generators read (`read`).
    read: std::cell::RefCell<BTreeSet<String>>,
    /// The committed fixtures read as inputs (`committed`).
    committed: std::cell::RefCell<BTreeSet<String>>,
}

impl<'a> Generated<'a> {
    /// A generator's empty output, beside the files `earlier` generators built.
    pub(super) fn new(earlier: &'a Files) -> Self {
        Self {
            earlier,
            files: Files::new(),
            read: Default::default(),
            committed: Default::default(),
        }
    }

    /// Adds one file (`put`).
    pub(super) fn put(&mut self, name: impl Into<String>, bytes: impl AsRef<[u8]>) {
        put(&mut self.files, name, bytes.as_ref());
    }

    /// Adds every file in `files` (`put`).
    pub(super) fn extend(&mut self, files: Files) {
        for (name, bytes) in files {
            self.put(name, bytes);
        }
    }

    /// A file this generator or an earlier one built. A file neither built
    /// fails rather than being read from disk, where a run could be about to
    /// replace it; an input no generator builds is read with `committed`.
    pub(super) fn read(&self, name: &str) -> Vec<u8> {
        if let Some(bytes) = self.files.get(name) {
            return bytes.clone();
        }
        self.read.borrow_mut().insert(name.to_owned());
        self.earlier
            .get(name)
            .unwrap_or_else(|| panic!("{name} is read before any generator builds it"))
            .clone()
    }

    /// The names of the files the generators before this one built, each
    /// readable with `read`.
    pub(super) fn earlier_names(&self) -> impl Iterator<Item = &str> {
        self.earlier.keys().map(String::as_str)
    }

    /// This generator's own files, the files of earlier generators it read,
    /// and the committed fixtures it read.
    pub(super) fn into_parts(self) -> (Files, BTreeSet<String>, BTreeSet<String>) {
        (
            self.files,
            self.read.into_inner(),
            self.committed.into_inner(),
        )
    }

    /// A committed fixture that no generator builds, such as one signed by an
    /// external tool. `generate_each` fails if a generator builds a file of
    /// that name. It cannot tell whether the committed file was made from a
    /// file the run rebuilds, such as the jsign inputs (docs/appx.md,
    /// docs/msi.md).
    pub(super) fn committed(&self, name: &str) -> Vec<u8> {
        self.committed.borrow_mut().insert(name.to_owned());
        std::fs::read(fixtures_dir().join(name))
            .unwrap_or_else(|error| panic!("committed fixture {name}: {error}"))
    }
}

/// A fixture generator: it builds its files into a `Generated`.
pub(super) type Generator = fn(&mut Generated);

/// Runs `generators`, each named, in order, each beside the files of those
/// before it, hands `each` every generator's name, own files and the names of
/// the earlier files it read, and returns all their files. A name two generators build fails: written into one
/// directory, the later file would silently replace the earlier. So does a
/// name one builds and one reads as `committed`.
pub(super) fn generate_each(
    generators: &[(&str, Generator)],
    mut each: impl FnMut(&str, &Files, &BTreeSet<String>),
) -> Files {
    let mut all = Files::new();
    let mut built_by = std::collections::BTreeMap::new();
    let mut committed = std::collections::BTreeMap::new();
    for (generator, generate) in generators {
        let mut out = Generated::new(&all);
        generate(&mut out);
        let (files, read, inputs) = out.into_parts();
        each(generator, &files, &read);
        for input in inputs {
            committed.entry(input).or_insert(*generator);
        }
        for (name, bytes) in files {
            if let Some(earlier) = built_by.insert(name.clone(), *generator) {
                panic!("{name} built by both {earlier} and {generator}");
            }
            all.insert(name, bytes);
        }
    }
    for (name, reader) in committed {
        if let Some(builder) = built_by.get(&name) {
            panic!("{name} read as committed by {reader} but built by {builder}");
        }
    }
    all
}

/// Every file `generators` build (`generate_each`).
pub(super) fn generate(generators: &[(&str, Generator)]) -> Files {
    generate_each(generators, |_, _, _| {})
}

/// Writes every file `generators` build into the committed fixtures: an
/// explicit maintenance run, which writes nothing if `generate_each` fails
/// (an I/O error while writing can still leave only some files written).
pub(super) fn write_generated(generators: &[(&str, Generator)]) {
    write_files(&fixtures_dir(), generate(generators));
}

/// Writes into the committed fixtures the files the generator `name` in
/// `generators` builds (`generate_one`): an explicit maintenance run of one
/// generator, which leaves the files of those before it alone. So it fails,
/// writing nothing, if an earlier file it read differs from the committed
/// one: its output would not match the committed input. It checks names
/// against the generators up to `name` only; `cli_generators_build_distinct_files`
/// checks them across the whole list.
pub(super) fn write_generated_one(generators: &[(&str, Generator)], name: &str) {
    let (own, inputs) = generate_one(generators, name);
    assert_eq!(
        committed_differences(&fixtures_dir(), &inputs),
        (Vec::new(), Vec::new()),
        "{name} reads files of earlier generators that cannot be read or differ from the \
         committed ones; regenerate them first, or run regenerate_cli_fixtures"
    );
    write_files(&fixtures_dir(), own);
}

/// The files the generator `name` in `generators` builds beside those of the
/// generators before it, which run first (`generate_each`), then the files of
/// theirs it read.
pub(super) fn generate_one(generators: &[(&str, Generator)], name: &str) -> (Files, Files) {
    let at = generators
        .iter()
        .position(|(generator, _)| *generator == name)
        .unwrap_or_else(|| panic!("{name} is not a listed generator"));
    let (mut own, mut read) = (Files::new(), BTreeSet::new());
    let all = generate_each(&generators[..=at], |generator, files, earlier| {
        if generator == name {
            own = files.clone();
            read = earlier.clone();
        }
    });
    let inputs = read
        .into_iter()
        .map(|file| {
            let bytes = all[&file].clone();
            (file, bytes)
        })
        .collect();
    (own, inputs)
}

#[test]
fn generators_read_earlier_files_and_build_distinct_names() {
    let first: Generator = |out| out.put("a.bin", vec![1]);
    let second: Generator = |out| {
        assert_eq!(out.read("a.bin"), [1]);
        out.put("b.bin", vec![2]);
        assert_eq!(out.read("b.bin"), [2]);
    };
    let generators = [("first", first), ("second", second)];
    let all = generate(&generators);
    assert_eq!(all.keys().collect::<Vec<_>>(), ["a.bin", "b.bin"]);
    // Each generator's own files, apart from the earlier ones it reads.
    let mut each = Vec::new();
    generate_each(&generators, |generator, files, read| {
        let names = |names: Vec<&String>| names.into_iter().cloned().collect::<Vec<_>>();
        each.push((
            generator.to_owned(),
            names(files.keys().collect()),
            names(read.iter().collect()),
        ));
    });
    let names = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    assert_eq!(
        each,
        [
            ("first".into(), names(&["a.bin"]), names(&[])),
            // Its own b.bin, read back, is not an earlier file.
            ("second".into(), names(&["b.bin"]), names(&["a.bin"])),
        ]
    );
    let (own, inputs) = generate_one(&generators, "second");
    assert_eq!(own.keys().collect::<Vec<_>>(), ["b.bin"]);
    assert_eq!(inputs, Files::from([("a.bin".into(), vec![1])]));
}

#[test]
#[should_panic(expected = "absent is not a listed generator")]
fn generating_a_generator_not_listed_fails() {
    let first: Generator = |out| out.put("a.bin", vec![1]);
    generate_one(&[("first", first)], "absent");
}

#[test]
#[should_panic(expected = "a.bin built by both first and second")]
fn a_fixture_name_two_generators_build_fails() {
    let first: Generator = |out| out.put("a.bin", vec![1]);
    let second: Generator = |out| out.put("a.bin", vec![2]);
    generate(&[("first", first), ("second", second)]);
}

/// A generator that reads a committed fixture another one builds would read
/// a copy the run may be about to replace.
#[test]
#[should_panic(expected = "manifest.json read as committed by reader but built by builder")]
fn reading_a_committed_fixture_a_generator_builds_fails() {
    let reader: Generator = |out| {
        out.committed("manifest.json");
    };
    let builder: Generator = |out| out.put("manifest.json", vec![1]);
    generate(&[("reader", reader), ("builder", builder)]);
}

#[test]
#[should_panic(expected = "a.bin is read before any generator builds it")]
fn reading_a_file_no_earlier_generator_built_fails() {
    let late: Generator = |out| {
        out.read("a.bin");
    };
    let first: Generator = |out| out.put("a.bin", vec![1]);
    generate(&[("late", late), ("first", first)]);
}

/// The committed fixtures directory.
pub(super) fn fixtures_dir() -> std::path::PathBuf {
    std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/..")).join("tests/fixtures")
}

/// The modules under `src/tests` find committed fixtures at run time through
/// `fixtures_dir` alone, so every comparison and maintenance run reads and
/// writes the one directory: no line names the package directory or the
/// fixtures directory unless it starts with `//` or holds a compile-time
/// `include_bytes!(`. Each line is read alone, so a `/* */` comment is not
/// skipped (TEST-T030 covers the test modules beside the code).
#[test]
fn test_modules_find_fixtures_through_fixtures_dir() {
    let mut found = Vec::new();
    for (path, text) in rust_sources() {
        let in_tests = path == "src/tests.rs" || path.starts_with("src/tests/");
        if !in_tests || path == "src/tests/generated_fixtures.rs" {
            continue;
        }
        for (number, line) in text.lines().enumerate() {
            let line = line.trim_start();
            // Split so this test's own source does not match.
            let names = line.contains(concat!("CARGO_MANIFEST", "_DIR"))
                || line.contains(concat!("tests/", "fixtures"));
            if names && !line.starts_with("//") && !line.contains(concat!("include", "_bytes!(")) {
                found.push(format!("{path}:{}", number + 1));
            }
        }
    }
    assert_eq!(found, Vec::<String>::new());
}

/// `tests/fixtures/manifest.json`, parsed.
pub(super) fn manifest() -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(fixtures_dir().join("manifest.json")).unwrap()).unwrap()
}

/// A manifest artifact's `file`, naming the artifact when it has none.
pub(super) fn file(artifact: &serde_json::Value) -> &str {
    artifact["file"]
        .as_str()
        .unwrap_or_else(|| panic!("manifest artifact without a string file: {artifact}"))
}

/// The artifacts `manifest` attributes to `generator` (`<source>::<test>`),
/// whether it names it at the top of an artifact or in its provenance.
pub(super) fn artifacts_of<'a>(
    manifest: &'a serde_json::Value,
    generator: &'a str,
) -> impl Iterator<Item = &'a serde_json::Value> {
    manifest["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(move |artifact| {
            let named = artifact["generator"]
                .as_str()
                .or_else(|| artifact["provenance"]["generator"].as_str());
            // A generator may be followed by whitespace and a note.
            named.and_then(|g| g.split_whitespace().next()) == Some(generator)
        })
}

/// The files `manifest` attributes to `generator`.
fn attributed_to(manifest: &serde_json::Value, generator: &str) -> BTreeSet<String> {
    artifacts_of(manifest, generator)
        .map(|artifact| file(artifact).to_owned())
        .collect()
}

/// The files in `manifest` whose names start with one of `prefixes` but that
/// are not in `generated`, so a generator that owns those prefixes can require
/// that no file with one is left unchecked by being attributed elsewhere.
fn listed_with_prefix_not_generated(
    manifest: &serde_json::Value,
    prefixes: &[&str],
    generated: &Files,
) -> Vec<String> {
    manifest["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .map(file)
        .filter(|file| {
            prefixes.iter().any(|prefix| file.starts_with(prefix)) && !generated.contains_key(*file)
        })
        .map(str::to_owned)
        .collect()
}

/// Asserts that `generated` is exactly the set of files the committed
/// manifest, parsed as `manifest`, attributes to `generator`
/// (`<source>::<test>`, its ignored maintenance test), that each committed
/// file holds the generated bytes (`assert_files_match`), and that no
/// manifest file with one of `owned_prefixes`, the name prefixes no other
/// generator uses, is left out of the comparison by being attributed
/// elsewhere. Every caller states its prefixes, even none.
pub(super) fn assert_committed_files_match(
    manifest: &serde_json::Value,
    generator: &str,
    owned_prefixes: &[&str],
    generated: &Files,
) {
    assert_files_match(manifest, &fixtures_dir(), generator, generated);
    assert_eq!(
        listed_with_prefix_not_generated(manifest, owned_prefixes, generated),
        Vec::<String>::new(),
        "fixtures in the manifest with a prefix {generator} owns ({owned_prefixes:?}) that it \
         does not generate"
    );
}

/// Asserts that `generated` is exactly the set of files `manifest` attributes
/// to `generator` and that each file in `dir` holds the generated bytes.
///
/// A generated file the manifest does not attribute to the generator fails
/// the first assertion, an attributed file it no longer generates the second,
/// and a committed file the manifest does not list at all fails
/// `committed_manifest_fixtures_and_cases_are_consistent`, which also checks
/// each committed file's SHA-256 against the manifest. A generator with fixed
/// keys and RFC 6979 ECDSA is deterministic, so a change to it without a
/// regeneration fails the last assertion.
fn assert_files_match(
    manifest: &serde_json::Value,
    dir: &std::path::Path,
    generator: &str,
    generated: &Files,
) {
    let attributed = attributed_to(manifest, generator);
    let names: BTreeSet<String> = generated.keys().cloned().collect();
    assert_eq!(
        names.difference(&attributed).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "generated but not listed with {generator} in the manifest"
    );
    assert_eq!(
        attributed.difference(&names).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "listed with {generator} in the manifest but not generated"
    );
    // Every unreadable or changed file is listed at once; only a changed one
    // calls for regeneration.
    let (unreadable, stale) = committed_differences(dir, generated);
    let (source, test) = generator
        .split_once("::")
        .unwrap_or_else(|| panic!("{generator} is not <source>::<test>"));
    assert_eq!(
        (unreadable, stale),
        (Vec::<String>::new(), Vec::<String>::new()),
        "committed files that cannot be read (not a reason to regenerate), then committed \
         bytes that differ from the generator's. If the generator changed, run the ignored \
         test `{test}` in {source} (`cargo test --locked {test} -- --ignored`), review the \
         binaries and update the manifest (docs/testing.md#fixtures); first rule \
         out a checkout that rewrote line endings"
    );
}

/// The generated files that cannot be read from `dir`, each with its error,
/// then those whose committed bytes differ from the generated ones.
fn committed_differences(dir: &std::path::Path, generated: &Files) -> (Vec<String>, Vec<String>) {
    let mut unreadable = Vec::new();
    let mut stale = Vec::new();
    for (name, bytes) in generated {
        match std::fs::read(dir.join(name)) {
            Err(error) => unreadable.push(format!("{name}: {error}")),
            Ok(committed) if committed != *bytes => stale.push(name.clone()),
            Ok(_) => {}
        }
    }
    (unreadable, stale)
}

// The comparison's own failures, against a hand-built manifest and the
// committed `manifest.json` (read, never written), so a broken comparison
// cannot pass every generator's test by checking nothing.

/// `manifest.json`'s committed bytes, generated by `g::regen`.
fn one_committed_file() -> (serde_json::Value, Files) {
    let manifest = serde_json::json!({ "artifacts": [
        { "file": "manifest.json", "generator": "g::regen" },
    ] });
    let mut generated = Files::new();
    put(
        &mut generated,
        "manifest.json",
        std::fs::read(fixtures_dir().join("manifest.json")).unwrap(),
    );
    (manifest, generated)
}

#[test]
fn matching_files_pass_whether_named_on_top_or_in_provenance() {
    let (manifest, generated) = one_committed_file();
    assert_files_match(&manifest, &fixtures_dir(), "g::regen", &generated);
    let manifest = serde_json::json!({ "artifacts": [
        { "file": "manifest.json", "provenance": { "generator": "g::regen  (a note)" } },
    ] });
    assert_files_match(&manifest, &fixtures_dir(), "g::regen", &generated);
    // A top-level generator that is not a string defers to the provenance.
    let manifest = serde_json::json!({ "artifacts": [
        { "file": "manifest.json", "generator": null, "provenance": { "generator": "g::regen" } },
    ] });
    assert_files_match(&manifest, &fixtures_dir(), "g::regen", &generated);
}

#[test]
#[should_panic(expected = "generated but not listed with g::regen in the manifest")]
fn a_generated_file_the_manifest_does_not_attribute_fails() {
    let (_, generated) = one_committed_file();
    let manifest = serde_json::json!({ "artifacts": [
        { "file": "manifest.json", "generator": "g::other" },
    ] });
    assert_files_match(&manifest, &fixtures_dir(), "g::regen", &generated);
}

#[test]
#[should_panic(expected = "listed with g::regen in the manifest but not generated")]
fn an_attributed_file_not_generated_fails() {
    let (manifest, _) = one_committed_file();
    assert_files_match(&manifest, &fixtures_dir(), "g::regen", &Files::new());
}

#[test]
fn a_committed_file_with_other_bytes_is_stale() {
    let (_, mut generated) = one_committed_file();
    assert_eq!(
        committed_differences(&fixtures_dir(), &generated),
        (vec![], vec![])
    );
    generated.get_mut("manifest.json").unwrap().push(b'\n');
    assert_eq!(
        committed_differences(&fixtures_dir(), &generated),
        (vec![], vec!["manifest.json".to_owned()])
    );
}

#[test]
fn a_file_that_is_not_committed_is_unreadable() {
    let mut generated = Files::new();
    put(&mut generated, "not-committed.bin", vec![0]);
    let (unreadable, stale) = committed_differences(&fixtures_dir(), &generated);
    assert_eq!(unreadable.len(), 1, "{unreadable:?}");
    assert!(unreadable[0].starts_with("not-committed.bin: "));
    assert_eq!(stale, Vec::<String>::new());
}

/// The last assertion, reached only once the attribution checks pass, fails
/// on a stale file.
#[test]
#[should_panic(expected = "committed files that cannot be read")]
fn a_stale_attributed_file_fails_the_comparison() {
    let (manifest, mut generated) = one_committed_file();
    generated.get_mut("manifest.json").unwrap().push(b'\n');
    assert_files_match(&manifest, &fixtures_dir(), "g::regen", &generated);
}

#[test]
fn a_prefixed_file_attributed_elsewhere_is_found() {
    let manifest = serde_json::json!({ "artifacts": [
        { "file": "x-a.bin", "generator": "g::regen" },
        { "file": "x-b.bin", "generator": "g::other" },
        { "file": "y-c.bin", "generator": "g::other" },
        { "file": "z-d.bin" },
    ] });
    let mut generated = Files::new();
    put(&mut generated, "x-a.bin", vec![0]);
    assert_eq!(
        listed_with_prefix_not_generated(&manifest, &["x-", "z-"], &generated),
        ["x-b.bin", "z-d.bin"]
    );
}

/// Every Rust source of the engine package, by path relative to it, with its
/// text, sorted by path.
pub(super) fn rust_sources() -> Vec<(String, String)> {
    fn visit(dir: &std::path::Path, root: &std::path::Path, found: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                visit(&path, root, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let name = path.strip_prefix(root).unwrap().to_string_lossy();
                // As checked out, whatever the line endings.
                let text = std::fs::read_to_string(&path)
                    .unwrap()
                    .replace("\r\n", "\n");
                found.push((name.replace('\\', "/"), text));
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    for dir in ["src", "tests", "benches", "examples"] {
        if root.join(dir).is_dir() {
            visit(&root.join(dir), root, &mut found);
        }
    }
    found.sort();
    found
}

/// In the engine package, only `write_files`, which only `write_generated`
/// and `write_generated_one` call, writes fixtures, so every file a
/// maintenance run writes has passed `generate_each`'s checks. The engine's
/// other file writes put in the system temporary directory the temporary
/// signing key and certificate `msi_fixtures` gives an external signer, and
/// the inputs `held_memory`, its `names` and `set_aside_figures` measure in
/// another process, or `held_memory` in the directory `RSSIG_FIGURE_KEEP`
/// gives a run by hand; `held_memory`, `names` and `bundle_report_figures`, whose
/// `reset_peak` `set_aside_figures` calls, also reset a process's peak memory in `/proc`.
/// It searches this package's sources for the standard library's and `cfb`'s
/// ways to create, write, copy or rename a file, imported grouped, aliased or
/// not; a call split across lines escapes it, and the root package is not
/// searched (TEST-T027).
#[test]
fn only_write_files_writes_fixtures() {
    let mut found = Vec::new();
    for (path, text) in rust_sources() {
        // Split so this test's own source does not match.
        let writes: usize = [
            concat!("fs::", "write"),
            concat!("File::", "create("),
            concat!("File::", "create_new("),
            concat!("File::", "options("),
            concat!("Open", "Options"),
            concat!("fs::", "copy("),
            concat!("fs::", "rename("),
            concat!("fs::", "hard_link("),
            concat!("fs::", "{"),
            concat!("fs ", "as "),
            concat!("File ", "as "),
            concat!("Options ", "as "),
            concat!("CompoundFile::", "create("),
            concat!("open", "_rw("),
        ]
        .iter()
        .map(|needle| text.matches(needle).count())
        .sum();
        if writes > 0 {
            found.push((path, writes));
        }
    }
    assert_eq!(
        found,
        [
            ("src/tests/bundle_report_figures.rs".to_owned(), 1),
            ("src/tests/generated_fixtures.rs".to_owned(), 1),
            ("src/tests/held_memory.rs".to_owned(), 10),
            ("src/tests/held_memory/names.rs".to_owned(), 2),
            ("src/tests/msi_fixtures.rs".to_owned(), 2),
            ("src/tests/set_aside_figures.rs".to_owned(), 1),
        ]
    );
}
