//! `fuzz/entry-points.txt` says what fuzzes each function a caller can give
//! untrusted bytes or text (BUILD-T050): a new one without a fuzz target fails
//! here until its line names the target, or says why it needs none. A
//! method of a trait's `impl` needs a line whatever its type's visibility. Any
//! other parser that is not `pub` is not seen: the `take-task` and `review-loop` skills ask
//! for its target.

use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};
use syn::{
    Attribute, Ident, ImplItem, ImplItemFn, ItemFn, ItemImpl, ItemMod, ItemTrait, Macro, TraitItem,
    Visibility,
};

use crate::tasks::{read, root};
use crate::typed_text::{Kind, scanned_files_in, tokens};

const LIST: &str = "fuzz/entry-points.txt";

/// The names of a type that can hold untrusted input as it was given.
const INPUT: [&str; 3] = ["u8", "str", "String"];

/// Whether what it visits names a type of [`INPUT`].
#[derive(Default)]
struct TakesInput(bool);

impl<'ast> Visit<'ast> for TakesInput {
    fn visit_ident(&mut self, ident: &'ast Ident) {
        self.0 |= INPUT.iter().any(|name| ident == name);
    }
}

/// Whether a function of this signature is given input: a parameter or a bound
/// names such a type, or its name says that it parses or verifies, as
/// `verify_parsed_pe` does, which is given what was parsed.
fn takes_input(signature: &syn::Signature, block: Option<&syn::Generics>) -> bool {
    let name = signature.ident.to_string();
    let mut found = TakesInput(name.starts_with("parse") || name.starts_with("verify"));
    for input in &signature.inputs {
        found.visit_fn_arg(input);
    }
    for generics in block.into_iter().chain([&signature.generics]) {
        found.visit_generics(generics);
    }
    found.0
}

/// Whether the item is compiled for the unit tests alone.
fn of_tests(attributes: &[Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        attribute.path().is_ident("cfg")
            && attribute
                .parse_args::<Ident>()
                .is_ok_and(|only| only == "test")
    })
}

/// The entry points of one source file: `name`, or `Type::name` of a method.
#[derive(Default)]
struct EntryPoints {
    found: BTreeSet<String>,
    /// What this check cannot list, so none may be there.
    unread: Vec<String>,
}

impl EntryPoints {
    fn add(&mut self, name: String) {
        if !self.found.insert(name.clone()) {
            self.unread
                .push(format!("two functions named {name}: rename or move one"));
        }
    }
}

/// Whether a macro's tokens hold one of `words`, at any depth.
fn holds(text: &str, words: &[&str]) -> bool {
    tokens(text)
        .iter()
        .any(|token| matches!(&token.kind, Kind::Ident(name) if words.contains(&name.as_str())))
}

impl<'ast> Visit<'ast> for EntryPoints {
    fn visit_item_mod(&mut self, item: &'ast ItemMod) {
        if !of_tests(&item.attrs) {
            visit::visit_item_mod(self, item);
        }
    }

    fn visit_item_fn(&mut self, item: &'ast ItemFn) {
        let public = matches!(item.vis, Visibility::Public(_));
        if public && !of_tests(&item.attrs) && takes_input(&item.sig, None) {
            self.add(item.sig.ident.to_string());
        }
        visit::visit_item_fn(self, item);
    }

    fn visit_item_trait(&mut self, item: &'ast ItemTrait) {
        // `trait Read: AsRef<[u8]>`: the input is the receiver.
        let mut receiver = TakesInput::default();
        for bound in &item.supertraits {
            receiver.visit_type_param_bound(bound);
        }
        for part in &item.items {
            // One without a body is each implementation's.
            if let TraitItem::Fn(method) = part
                && method.default.is_some()
                && matches!(item.vis, Visibility::Public(_))
                && !of_tests(&item.attrs)
                && (receiver.0 || takes_input(&method.sig, Some(&item.generics)))
            {
                self.add(format!("{}::{}", item.ident, method.sig.ident));
            }
        }
        visit::visit_item_trait(self, item);
    }

    fn visit_item_impl(&mut self, item: &'ast ItemImpl) {
        if of_tests(&item.attrs) {
            return;
        }
        let owner = match &*item.self_ty {
            syn::Type::Path(path) => path.path.segments.last().unwrap().ident.to_string(),
            _ => "_".to_owned(),
        };
        // `impl TryInto<Pe> for &[u8]`: the input is the receiver.
        let mut receiver = TakesInput::default();
        receiver.visit_type(&item.self_ty);
        for part in &item.items {
            let ImplItem::Fn(ImplItemFn {
                attrs, vis, sig, ..
            }) = part
            else {
                continue;
            };
            // A trait's method has no `pub` of its own.
            let public = item.trait_.is_some() || matches!(vis, Visibility::Public(_));
            let given =
                takes_input(sig, Some(&item.generics)) || (receiver.0 && sig.receiver().is_some());
            if public && !of_tests(attrs) && given {
                self.add(format!("{owner}::{}", sig.ident));
            }
        }
        visit::visit_item_impl(self, item);
    }

    fn visit_macro(&mut self, item: &'ast Macro) {
        let text = item.tokens.to_string();
        // `pub(crate)` is not public.
        let public = tokens(&text).windows(2).any(|two| {
            matches!(&two[0].kind, Kind::Ident(name) if name == "pub")
                && two[1].kind != Kind::Punct('(')
        }) || (holds(&text, &["impl"]) && holds(&text, &INPUT));
        if holds(&text, &["fn"]) && public {
            self.unread.push(format!("a macro that writes {text}"));
        }
    }
}

/// Whether the source of a target names `entry`, imports aside: `Type::name`
/// so written, or as a method called in a source that names the type; a
/// function behind its module, or alone where the source imports it.
fn names(source: &str, entry: &str) -> bool {
    let (mut words, mut imported) = (Vec::new(), BTreeSet::new());
    let mut import = false;
    for token in tokens(source) {
        let word = match token.kind {
            Kind::Ident(name) => name,
            Kind::Punct(mark) => mark.to_string(),
            _ => "\"".to_owned(),
        };
        import |= word == "use";
        if !import {
            words.push(word);
        } else if word == ";" {
            import = false;
        } else {
            imported.insert(word);
        }
    }
    let (owner, name) = match entry.split_once("::") {
        Some((owner, name)) => (Some(owner), name),
        None => (None, entry),
    };
    words.iter().enumerate().any(|(at, word)| {
        let before = |back: usize| at.checked_sub(back).map_or("", |i| words[i].as_str());
        // One followed by a colon is a segment of a longer path, or a field,
        // unless what follows is `::<T>`.
        let after = &words[at + 1..];
        let segment = after.first().is_some_and(|after| after == ":")
            && !after.starts_with(&[":", ":", "<"].map(str::to_owned));
        if word != name || segment {
            return false;
        }
        // What stands before `::`, or nothing.
        let path = if before(1) == ":" && before(2) == ":" {
            before(3)
        } else {
            ""
        };
        match owner {
            Some(owner) if before(1) == "." => words.iter().any(|word| word == owner),
            Some(owner) => path == owner,
            None if path.is_empty() => before(1) != "." && imported.contains(name),
            None => !path.starts_with(char::is_uppercase),
        }
    })
}

/// What a line says of its entry point.
enum Fuzzed<'a> {
    By(Vec<&'a str>),
    As(Vec<&'a str>),
    Not(&'a str),
}

/// Each problem of `list` against the entry points `found` in the engine and
/// the application, `path name` each, and the sources of the targets.
fn problems(
    list: &str,
    found: &BTreeSet<String>,
    targets: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut problems = Vec::new();
    let mut lines = BTreeMap::new();
    for line in list
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let Some((entry, how)) = line.split_once(": ") else {
            problems.push(format!(
                "`{line}` is not `<file> <function>: <what fuzzes it>`"
            ));
            continue;
        };
        let how = match how.split_once(' ') {
            Some(("as", others)) => Fuzzed::As(others.split(' ').collect()),
            Some(("none,", reason)) => Fuzzed::Not(reason),
            _ => Fuzzed::By(how.split(' ').collect()),
        };
        if lines.insert(entry, how).is_some() {
            problems.push(format!("`{entry}` has two lines"));
        }
    }
    for entry in found
        .iter()
        .filter(|entry| !lines.contains_key(entry.as_str()))
    {
        problems.push(format!(
            "`{entry}` can be given untrusted input and has no line: add its fuzz target \
             (docs/fuzzing.md) and `{entry}: <target>`"
        ));
    }
    for (entry, how) in &lines {
        if !found.contains(*entry) {
            problems.push(format!("`{entry}` is no entry point: take its line out"));
        }
        let name = entry.rsplit(' ').next().unwrap();
        match how {
            Fuzzed::By(by) => {
                for target in by {
                    match targets.get(*target) {
                        None => problems.push(format!("`{entry}`: no fuzz target `{target}`")),
                        Some(source) if !names(source, name) => {
                            problems.push(format!("`{entry}`: `{target}` does not call it"));
                        }
                        Some(_) => {}
                    }
                }
            }
            Fuzzed::As(others) => {
                for other in others {
                    let direct = lines.iter().any(|(entry, how)| {
                        entry.rsplit(' ').next() == Some(*other) && matches!(how, Fuzzed::By(_))
                    });
                    if !direct {
                        problems.push(format!("`{entry}`: no line gives `{other}` a target"));
                    }
                }
            }
            Fuzzed::Not(reason) => {
                if reason.trim().is_empty() {
                    problems.push(format!("`{entry}` has no reason"));
                }
            }
        }
    }
    problems
}

/// The entry points of the source files `files`, `path name` each.
fn entry_points(files: &[(String, String)]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for (path, source) in files {
        if path.contains("/tests/") || path.ends_with("/tests.rs") {
            continue;
        }
        let mut file = EntryPoints::default();
        file.visit_file(&syn::parse_file(source).unwrap());
        assert!(
            file.unread.is_empty(),
            "{path} has what this check cannot list: {:?}",
            file.unread
        );
        found.extend(file.found.iter().map(|name| format!("{path} {name}")));
    }
    found
}

/// The targets of `fuzz/targets.txt`, each with its source and what that
/// compiles in with `#[path]`.
fn targets() -> BTreeMap<String, String> {
    let list = read("fuzz/targets.txt");
    let names = list
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_whitespace().next());
    names
        .map(|name| {
            let mut source = read(&format!("fuzz/fuzz_targets/{name}.rs"));
            let included: Vec<String> = source
                .lines()
                .filter_map(|line| line.strip_prefix("#[path = \"../../")?.strip_suffix("\"]"))
                .map(read)
                .collect();
            source.extend(included);
            (name.to_owned(), source)
        })
        .collect()
}

#[test]
fn every_entry_point_given_untrusted_input_has_a_fuzz_target_or_a_reason() {
    let found = entry_points(&scanned_files_in(root(), &["engine/src", "src"]));
    let problems = problems(&read(LIST), &found, &targets());
    assert!(problems.is_empty(), "{LIST}:\n{}", problems.join("\n"));
}

/// The entry points `source` has as the file `a.rs`, without the path.
fn of(source: &str) -> Vec<String> {
    entry_points(&[("a.rs".to_owned(), source.to_owned())])
        .iter()
        .map(|entry| entry.replacen("a.rs ", "", 1))
        .collect()
}

#[test]
fn a_function_given_untrusted_input_is_found_in_each_spelling() {
    for (source, entry) in [
        ("pub fn f(a: &[u8]) {}", "f"),
        ("pub fn f(a: u32, b: Option<&str>) {}", "f"),
        ("pub fn f(a: impl Into<String>) {}", "f"),
        ("pub fn f<T: AsRef<[u8]>>(a: T) {}", "f"),
        ("pub fn f<T>(a: T) where T: AsRef<str> {}", "f"),
        ("pub fn verify_parsed(a: Pe) {}", "verify_parsed"),
        ("pub fn parse_parsed(a: Pe) {}", "parse_parsed"),
        ("pub mod m { pub fn f(a: &[u8]) {} }", "f"),
        (
            "#[cfg(feature = \"x\")] mod m { pub fn f(a: &[u8]) {} }",
            "f",
        ),
        ("#[cfg(unix)] mod m { pub fn f(a: &[u8]) {} }", "f"),
        ("#[doc(test)] mod m { pub fn f(a: &[u8]) {} }", "f"),
        ("impl a::Pe<'_> { pub fn f(a: &[u8]) {} }", "Pe::f"),
        ("impl<T: AsRef<[u8]>> Pe<T> { pub fn f(a: T) {} }", "Pe::f"),
        (
            "impl TryFrom<&[u8]> for Pe { fn try_from(a: &[u8]) {} }",
            "Pe::try_from",
        ),
        (
            "impl From<&[u8]> for [Pe; 1] { fn from(a: &[u8]) {} }",
            "_::from",
        ),
        (
            "impl TryInto<Pe> for &[u8] { fn try_into(self) {} }",
            "_::try_into",
        ),
        (
            "impl Read for str { fn read(&self) {} fn new() {} }",
            "str::read",
        ),
        ("pub trait Read { fn read(a: &[u8]) {} }", "Read::read"),
        (
            "pub trait Read: AsRef<[u8]> { fn read(&self) {} }",
            "Read::read",
        ),
        (
            "fn g() { impl From<&str> for Pe { fn from(a: &str) {} } }",
            "Pe::from",
        ),
    ] {
        assert_eq!(of(source), [entry], "{source}");
    }
    for source in [
        "pub fn f(a: u32) -> Vec<u8> {}",
        "fn f(a: &[u8]) {}",
        "pub(crate) fn parse(a: &[u8]) {}",
        "impl Pe { fn f(a: &[u8]) {} }",
        "impl Pe { pub fn f(&self) {} }",
        "impl Pe { pub const F: &[u8] = b\"\"; }",
        "#[cfg(test)] mod m { pub fn f(a: &[u8]) {} }",
        "#[cfg(test)] pub fn f(a: &[u8]) {}",
        "#[cfg(test)] impl Pe { pub fn f(a: &[u8]) {} }",
        "impl Pe { #[cfg(test)] pub fn f(a: &[u8]) {} }",
        "pub trait Read { fn read(a: &[u8]); fn new() {} }",
        "trait Read { fn read(a: &[u8]) {} }",
        "#[cfg(test)] pub trait Read { fn read(a: &[u8]) {} }",
        "macro_rules! m { () => { fn f(a: &[u8]) {} } }",
        "macro_rules! m { () => { pub(crate) fn f(a: &[u8]) {} } }",
        "macro_rules! m { () => { impl S { fn f(&self) {} } } }",
        "macro_rules! m { () => { impl S for u8 {} } }",
        "macro_rules! m { () => { pub struct S; } }",
    ] {
        assert!(of(source).is_empty(), "{source}");
    }
    for path in ["a/tests/b.rs", "a/tests.rs"] {
        let file = (path.to_owned(), "pub fn f(a: &[u8]) {}".to_owned());
        assert!(entry_points(&[file]).is_empty(), "{path}");
    }
}

#[test]
fn what_the_check_cannot_list_is_refused() {
    for source in [
        "macro_rules! m { ($n:ident) => { pub fn $n(a: &[u8]) {} } }",
        "macro_rules! m { ($n:ident) => { impl From<&[u8]> for $n { fn from(a: &[u8]) {} } } }",
        "impl Pe { m! { pub fn f(a: &[u8]) {} } }",
        "impl A<&[u8]> for Pe { fn f(a: &[u8]) {} } impl A<&str> for Pe { fn f(a: &str) {} }",
    ] {
        let refused = std::panic::catch_unwind(|| of(source));
        assert!(refused.is_err(), "{source}");
    }
}

#[test]
fn a_target_calls_an_entry_point_only_where_it_names_it_outside_an_import() {
    for (source, entry) in [
        ("use a::f; f(data);", "f"),
        ("inspect::f(data);", "f"),
        ("inspect::f::<u8>(data);", "f"),
        ("use a::f; each(f);", "f"),
        ("use a::f; let a: Pe = &f(data);", "f"),
        ("Pe::parse(data);", "Pe::parse"),
        ("Store::default().add(data);", "Store::add"),
    ] {
        assert!(names(source, entry), "{source}");
    }
    for (source, entry) in [
        ("use a::f; g(data);", "f"),
        ("// f(data)\ng(\"f\");", "f"),
        ("Pe::f(data);", "f"),
        ("a::f::g(data);", "f"),
        ("let f = 1;", "f"),
        ("fn f(data: u8) {}", "f"),
        ("mod f {}", "f"),
        ("S { a: 1, name: f };", "f"),
        ("S { name: &f };", "f"),
        ("use a::f; a.f(data);", "f"),
        ("let Ok(mut f) = Pe::parse(data); g(f);", "f"),
        ("Cab::parse(data); Pe::new();", "Pe::parse"),
        ("parse(data); Pe::new();", "Pe::parse"),
        ("store.add(data);", "Store::add"),
        ("use a::Store; store.add(data);", "Store::add"),
    ] {
        assert!(!names(source, entry), "{source}");
    }
}

#[test]
fn each_fault_of_a_line_is_named() {
    let found = ["a.rs f", "a.rs g", "b.rs f"].map(str::to_owned).into();
    let targets = [("one", "use a::f; f(data);"), ("two", "")]
        .map(|(name, source)| (name.to_owned(), source.to_owned()))
        .into();
    let good = "# comment\n\na.rs f: one\na.rs g: as f\nb.rs f: none, a reason\n";
    assert_eq!(problems(good, &found, &targets), [""; 0]);
    for (from, to, problem) in [
        (
            "a.rs g: as f\n",
            "",
            "`a.rs g` can be given untrusted input and has no line",
        ),
        ("a.rs g: as f", "a.rs g as f", "is not `<file> <function>"),
        (
            "a.rs g: as f",
            "a.rs g: as f g",
            "no line gives `g` a target",
        ),
        (
            "a.rs f: one",
            "a.rs f: one two",
            "`a.rs f`: `two` does not call it",
        ),
        (
            "a.rs f: one",
            "a.rs f: three",
            "`a.rs f`: no fuzz target `three`",
        ),
        (
            "a.rs f: one",
            "a.rs f: none, x",
            "no line gives `f` a target",
        ),
        ("a reason", " ", "`b.rs f` has no reason"),
        ("# comment", "c.rs h: none, x", "`c.rs h` is no entry point"),
        ("# comment", "a.rs f: one", "`a.rs f` has two lines"),
    ] {
        let list = good.replacen(from, to, 1);
        let named = problems(&list, &found, &targets);
        assert!(named.iter().any(|p| p.contains(problem)), "{list}{named:?}");
    }
}
