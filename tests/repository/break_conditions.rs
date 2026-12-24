//! BUILD-T054: `make break-conditions` takes out, one at a time, each
//! condition and match arm that docs/testing.md, "Breaking each condition of a
//! check", lists, of the functions a branch adds or changes in a repository
//! check, and prints those no test of the check fails without.
//!
//! Every change is compiled into one copy of the checks, and each run of that
//! copy makes one of them at most: a place with changes becomes a `match` on the
//! number the run is given, whose last arm is the code as written.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::Metadata;
use std::ops::Range;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::Value;
use syn::parse::{ParseStream, Parser};
use syn::spanned::Spanned;
use syn::token::If;
use syn::visit::{self, Visit};
use syn::{BinOp, Expr, Pat, Token};

use crate::lint_doc::without_the_callers_build;
use crate::tasks::root;

/// The file that holds the checks' modules, which gets [`CHOOSER`].
const CRATE: &str = "tests/repository.rs";

/// The directory of the other checks.
const CHECKS: &str = "tests/repository";

/// What the copy's crate gets: the number of the change this run makes, 0 for
/// none, and a note of each place reached where the run asks for one.
const CHOOSER: &str = r#"
pub(crate) fn taken_out(site: usize) -> usize {
    use std::io::Write;
    static CHOSEN: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    static REACHED: std::sync::Mutex<std::collections::BTreeSet<usize>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let chosen = *CHOSEN.get_or_init(|| {
        std::env::var("RSSIG_TAKEN_OUT").map_or(0, |number| number.parse().unwrap())
    });
    if chosen == 0
        && REACHED.lock().unwrap().insert(site)
        && let Some(path) = std::env::var_os("RSSIG_REACHED")
    {
        let mut file = std::fs::OpenOptions::new().append(true).create(true).open(path).unwrap();
        file.write_all(format!("{site}\n").as_bytes()).unwrap();
    }
    chosen
}
"#;

/// The most address space, in KiB, a run of the copy may take: a loop that
/// lost its end may fill memory before its time is up.
const MEMORY: &str = "4194304";

/// One change: where it is, what it takes out, and the text it puts in the
/// place of its site.
struct Change {
    file: usize,
    line: usize,
    function: String,
    what: String,
    text: String,
}

/// How a site's `match` is written where the code it replaces stood.
enum Form {
    /// In parentheses: an operand or a condition.
    Operand,
    /// As it is: an `if`, a `while` or a `match`, which stands wherever a
    /// `match` may.
    Block,
    /// In braces: the `if` after an `else`.
    Else,
    /// A `let` statement, by the names it binds, which the `match` gives back:
    /// `let (mut a, mut b,) = match ... { _ => { let ...; (a, b,) } };`.
    Let(BTreeSet<String>),
}

/// An expression or a `let` statement with its changes, if any, and the site it
/// lies in, if any.
struct Site {
    file: usize,
    range: Range<usize>,
    parent: Option<usize>,
    form: Form,
    changes: Range<usize>,
}

/// What the run takes out of the files, and what it cannot.
#[derive(Default)]
struct Plan {
    /// Each file's path and text.
    files: Vec<(String, String)>,
    sites: Vec<Site>,
    changes: Vec<Change>,
    /// Conditions the run has no way to take out, each with its place.
    left: Vec<String>,
}

/// Lines of the new file that a hunk of `git diff -U0` holds: the first, and
/// how many. With none, lines were taken out after the first.
type Hunk = (usize, usize);

/// The hunks of one file's `git diff -U0`.
fn hunks(diff: &str) -> Vec<Hunk> {
    diff.lines()
        .filter_map(|line| line.strip_prefix("@@ -")?.split_once(" +"))
        .map(|(_, new)| {
            let new = new.split(' ').next().unwrap();
            let (first, count) = new.split_once(',').unwrap_or((new, "1"));
            (first.parse().unwrap(), count.parse().unwrap())
        })
        .collect()
}

/// Whether a hunk changes the lines `first` to `last`.
fn changed(hunks: &[Hunk], first: usize, last: usize) -> bool {
    hunks.iter().any(|&(line, count)| match count {
        0 => first <= line && line < last,
        _ => line <= last && first < line + count,
    })
}

/// Whether an attribute keeps the item out: a test, or what only a test
/// build holds.
fn of_a_test(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|a| {
        a.path().is_ident("test")
            || (a.path().is_ident("cfg")
                && a.parse_args::<syn::Path>()
                    .is_ok_and(|p| p.is_ident("test")))
    })
}

impl Plan {
    /// Adds a file's changes: those of each function `hunks` touches, or of
    /// every function with none given.
    fn add(&mut self, path: &str, source: &str, hunks: Option<&[Hunk]>) -> Result<(), String> {
        let parsed = syn::parse_file(source).map_err(|e| format!("{path}: {e}"))?;
        self.files.push((path.to_owned(), source.to_owned()));
        Functions {
            plan: self,
            source,
            hunks,
        }
        .visit_file(&parsed);
        Ok(())
    }

    /// Where a change or a site is, for the reader.
    fn place(&self, file: usize, line: usize, function: &str) -> String {
        format!("{}:{line} `{function}`", self.files[file].0)
    }
}

/// Finds the functions, constants and statics to take conditions out of.
struct Functions<'a> {
    plan: &'a mut Plan,
    source: &'a str,
    hunks: Option<&'a [Hunk]>,
}

impl Functions<'_> {
    /// Finds in an item what `find` looks for, if the diff touches it and it is
    /// not a test's.
    fn item(
        &mut self,
        attributes: &[syn::Attribute],
        whole: &impl Spanned,
        name: &syn::Ident,
        find: impl Fn(&mut Finder),
    ) {
        let whole = whole.span();
        let (first, last) = (whole.start().line, whole.end().line);
        if !of_a_test(attributes) && self.hunks.is_none_or(|hunks| changed(hunks, first, last)) {
            find(&mut Finder {
                source: self.source,
                function: name.to_string(),
                parents: Vec::new(),
                plan: self.plan,
            });
        }
    }

    /// A macro that is an item is not read, and named if it may hold a
    /// condition.
    fn a_macro(
        &mut self,
        attributes: &[syn::Attribute],
        whole: &impl Spanned,
        name: &syn::Ident,
        mac: &syn::Macro,
    ) {
        if may_hold_a_condition(mac.tokens.clone()) {
            self.item(attributes, whole, name, |finder| {
                finder.leave(whole, "a macro outside a function");
            });
        }
    }
}

/// The last name of a macro's path.
fn called(mac: &syn::Macro) -> &syn::Ident {
    &mac.path.segments.last().unwrap().ident
}

impl<'ast> Visit<'ast> for Functions<'_> {
    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        self.item(&i.attrs, i, &i.sig.ident, |f| f.visit_block(&i.block));
    }

    fn visit_impl_item_fn(&mut self, i: &'ast syn::ImplItemFn) {
        self.item(&i.attrs, i, &i.sig.ident, |f| f.visit_block(&i.block));
    }

    fn visit_trait_item_fn(&mut self, i: &'ast syn::TraitItemFn) {
        if let Some(block) = &i.default {
            self.item(&i.attrs, i, &i.sig.ident, |f| f.visit_block(block));
        }
    }

    fn visit_item_const(&mut self, i: &'ast syn::ItemConst) {
        self.item(&i.attrs, i, &i.ident, |f| f.visit_expr(&i.expr));
    }

    fn visit_item_static(&mut self, i: &'ast syn::ItemStatic) {
        self.item(&i.attrs, i, &i.ident, |f| f.visit_expr(&i.expr));
    }

    fn visit_impl_item_const(&mut self, i: &'ast syn::ImplItemConst) {
        self.item(&i.attrs, i, &i.ident, |f| f.visit_expr(&i.expr));
    }

    fn visit_trait_item_const(&mut self, i: &'ast syn::TraitItemConst) {
        if let Some((_, value)) = &i.default {
            self.item(&i.attrs, i, &i.ident, |f| f.visit_expr(value));
        }
    }

    fn visit_item_macro(&mut self, i: &'ast syn::ItemMacro) {
        let name = i.ident.as_ref().unwrap_or(called(&i.mac));
        self.a_macro(&i.attrs, i, name, &i.mac);
    }

    fn visit_impl_item_macro(&mut self, i: &'ast syn::ImplItemMacro) {
        self.a_macro(&i.attrs, i, called(&i.mac), &i.mac);
    }

    fn visit_trait_item_macro(&mut self, i: &'ast syn::TraitItemMacro) {
        self.a_macro(&i.attrs, i, called(&i.mac), &i.mac);
    }

    fn visit_item_mod(&mut self, i: &'ast syn::ItemMod) {
        if !of_a_test(&i.attrs) {
            visit::visit_item_mod(self, i);
        }
    }

    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        if !of_a_test(&i.attrs) {
            visit::visit_item_impl(self, i);
        }
    }

    fn visit_item_trait(&mut self, i: &'ast syn::ItemTrait) {
        if !of_a_test(&i.attrs) {
            visit::visit_item_trait(self, i);
        }
    }
}

/// A change to a site before it has its text: the line it is on, what it
/// takes out and what it writes over which part of the file.
struct Edit {
    line: usize,
    what: String,
    range: Range<usize>,
    text: String,
}

/// Finds the changes of one function.
struct Finder<'a> {
    source: &'a str,
    function: String,
    /// The sites the walk is in, the innermost last.
    parents: Vec<usize>,
    plan: &'a mut Plan,
}

/// How a chain of an operator that joins conditions is written.
fn joined_by(expr: &Expr) -> Option<&'static str> {
    match expr {
        Expr::Binary(b) => match b.op {
            BinOp::And(_) => Some(" && "),
            BinOp::Or(_) => Some(" || "),
            _ => None,
        },
        _ => None,
    }
}

/// The operands of a chain of one operator, `&&` or `||`; any other
/// expression is its own only one.
fn operands(chain: &Expr) -> Vec<&Expr> {
    fn gather<'e>(expr: &'e Expr, operator: &str, found: &mut Vec<&'e Expr>) {
        match expr {
            Expr::Binary(b) if joined_by(expr) == Some(operator) => {
                gather(&b.left, operator, found);
                gather(&b.right, operator, found);
            }
            _ => found.push(expr),
        }
    }
    let mut found = Vec::new();
    gather(chain, joined_by(chain).unwrap_or_default(), &mut found);
    found
}

/// Whether an expression is one condition by its form: a comparison or a
/// negation.
fn lone(expr: &Expr) -> bool {
    match expr {
        Expr::Binary(b) => matches!(
            b.op,
            BinOp::Eq(_) | BinOp::Ne(_) | BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_)
        ),
        Expr::Unary(u) => matches!(u.op, syn::UnOp::Not(_)),
        _ => false,
    }
}

/// The condition a closure's whole body is, in braces or parentheses or not: a
/// comparison, a negation or a `matches!`.
fn whole(body: &Expr) -> Option<&Expr> {
    match body {
        Expr::Paren(inner) => whole(&inner.expr),
        Expr::Block(inner) => match &inner.block.stmts[..] {
            [syn::Stmt::Expr(last, None)] => whole(last),
            _ => None,
        },
        Expr::Macro(inner) if is_matches(&inner.mac) => Some(body),
        _ => lone(body).then_some(body),
    }
}

/// Whether a pattern can be named by a value alone: a literal, a range, a
/// constant or a variant without fields, or alternatives of those.
fn fixed(pattern: &Pat) -> bool {
    match pattern {
        Pat::Lit(_) | Pat::Range(_) | Pat::Path(_) => true,
        Pat::Ident(name) => constant(&name.ident),
        Pat::Or(or) => or.cases.iter().all(fixed),
        Pat::Paren(inner) => fixed(&inner.pat),
        Pat::Reference(inner) => fixed(&inner.pat),
        _ => false,
    }
}

/// Whether an identifier in a pattern names a constant or a variant and binds
/// nothing, by how Rust writes them.
fn constant(name: &syn::Ident) -> bool {
    name.to_string().starts_with(|c: char| c.is_uppercase())
}

/// Whether a pattern in a slice stands for any number of elements.
fn rest(pattern: &Pat) -> bool {
    match pattern {
        Pat::Rest(_) => true,
        Pat::Ident(name) => name.subpat.as_ref().is_some_and(|(_, inner)| rest(inner)),
        _ => false,
    }
}

/// The names a pattern binds.
fn bound(pattern: &Pat) -> BTreeSet<String> {
    struct Names(BTreeSet<String>);
    impl<'ast> Visit<'ast> for Names {
        fn visit_pat_ident(&mut self, name: &'ast syn::PatIdent) {
            if !constant(&name.ident) {
                self.0.insert(name.ident.to_string());
            }
            visit::visit_pat_ident(self, name);
        }
    }
    let mut names = Names(BTreeSet::new());
    names.visit_pat(pattern);
    names.0
}

/// Whether an operand of a condition is a `let`.
fn holds_a_let(condition: &Expr) -> bool {
    let parts = operands(condition);
    parts.iter().any(|part| matches!(part, Expr::Let(_)))
}

/// Whether an operand is a `let` that binds a name.
fn binds(operand: &Expr) -> bool {
    matches!(operand, Expr::Let(l) if !bound(&l.pat).is_empty())
}

/// Whether an arm takes everything, so that no later one is left without it.
fn takes_everything(arm: &syn::Arm) -> bool {
    arm.guard.is_none()
        && match &arm.pat {
            Pat::Wild(_) => true,
            Pat::Ident(name) => name.subpat.is_none() && !constant(&name.ident),
            _ => false,
        }
}

/// The guard of a pattern, with its `if`.
type Guard = Option<(If, Expr)>;

/// Whether a macro is `matches!`, by whatever path.
fn is_matches(mac: &syn::Macro) -> bool {
    called(mac) == "matches"
}

/// The parts of `matches!(value, pattern if guard)`.
fn parts_of_matches(input: ParseStream) -> syn::Result<(Expr, Pat, Guard)> {
    let value = input.parse()?;
    input.parse::<Token![,]>()?;
    let pattern = Pat::parse_multi_with_leading_vert(input)?;
    let guard = match input.parse::<Option<If>>()? {
        Some(word) => Some((word, input.parse()?)),
        None => None,
    };
    input.parse::<Option<Token![,]>>()?;
    Ok((value, pattern, guard))
}

/// Whether the tokens of a macro that does not hold expressions may hold a
/// condition: an `if`, a `match`, a `matches!`, `&&` or `||`.
fn may_hold_a_condition(tokens: proc_macro2::TokenStream) -> bool {
    let mut before = None;
    tokens.into_iter().any(|token| {
        let last = before.take();
        match token {
            proc_macro2::TokenTree::Group(group) => may_hold_a_condition(group.stream()),
            proc_macro2::TokenTree::Ident(word) => {
                ["if", "match", "matches"].iter().any(|held| word == held)
            }
            proc_macro2::TokenTree::Punct(mark) => {
                before = Some(mark.as_char());
                last == before && matches!(mark.as_char(), '&' | '|')
            }
            proc_macro2::TokenTree::Literal(_) => false,
        }
    })
}

impl Finder<'_> {
    fn text(&self, range: Range<usize>) -> &str {
        &self.source[range]
    }

    /// `code` on one line, cut where a reader has seen enough of it.
    fn named(&self, code: &impl Spanned) -> String {
        let text = self.text(code.span().byte_range());
        let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
        match line.char_indices().nth(90) {
            Some((end, _)) => format!("`{}...`", &line[..end]),
            None => format!("`{line}`"),
        }
    }

    fn edit(&self, at: &impl Spanned, what: &str, text: &str) -> Edit {
        Edit {
            line: at.span().start().line,
            what: format!("{} {what}", self.named(at)),
            range: at.span().byte_range(),
            text: text.to_owned(),
        }
    }

    /// Makes a site of `range` with a change for each edit, and walks what is
    /// in it.
    fn site(
        &mut self,
        range: Range<usize>,
        form: Form,
        edits: Vec<Edit>,
        walk: impl Fn(&mut Self),
    ) {
        let file = self.plan.files.len() - 1;
        let first = self.plan.changes.len();
        for edit in edits {
            let before = self.text(range.start..edit.range.start);
            let after = self.text(edit.range.end..range.end);
            let text = format!("{before}{}{after}", edit.text);
            self.plan.changes.push(Change {
                file,
                line: edit.line,
                function: self.function.clone(),
                what: edit.what,
                text,
            });
        }
        self.plan.sites.push(Site {
            file,
            range,
            parent: self.parents.last().copied(),
            form,
            changes: first..self.plan.changes.len(),
        });
        self.parents.push(self.plan.sites.len() - 1);
        walk(self);
        self.parents.pop();
    }

    /// Each operand of a chain taken out; a `let` that binds a name stays,
    /// since what follows reads the name.
    fn without_each(&self, chain: &Expr) -> Vec<Edit> {
        let Some(operator) = joined_by(chain) else {
            return Vec::new();
        };
        let operands = operands(chain);
        let left_without = |out: usize| {
            let others = operands.iter().enumerate().filter(|(at, _)| *at != out);
            let texts: Vec<_> = others
                .map(|(_, operand)| self.text(operand.span().byte_range()))
                .collect();
            texts.join(operator)
        };
        operands
            .iter()
            .enumerate()
            .filter(|(_, operand)| !binds(operand))
            .map(|(at, operand)| Edit {
                range: chain.span().byte_range(),
                text: left_without(at),
                ..self.edit(operand, "taken out", "")
            })
            .collect()
    }

    /// What a pattern asks for, taken out one at a time: each alternative,
    /// each fixed value inside it, which `_` then stands for, and the length of
    /// a slice.
    fn pattern(&self, pattern: &Pat, edits: &mut Vec<Edit>) {
        if let Pat::Or(or) = pattern {
            for out in 0..or.cases.len() {
                let others = or.cases.iter().enumerate().filter(|(at, _)| *at != out);
                let texts: Vec<_> = others
                    .map(|(_, case)| self.text(case.span().byte_range()))
                    .collect();
                edits.push(Edit {
                    range: or.span().byte_range(),
                    text: texts.join(" | "),
                    ..self.edit(&or.cases[out], "taken out of the pattern", "")
                });
            }
            for case in &or.cases {
                self.pattern(case, edits);
            }
            return;
        }
        let inside: Vec<&Pat> = match pattern {
            Pat::Ident(name) => name.subpat.iter().map(|(_, inner)| &**inner).collect(),
            Pat::Paren(inner) => return self.pattern(&inner.pat, edits),
            Pat::Reference(inner) => return self.pattern(&inner.pat, edits),
            Pat::Type(typed) => return self.pattern(&typed.pat, edits),
            Pat::Slice(slice) => slice.elems.iter().collect(),
            Pat::Struct(fields) => fields.fields.iter().map(|field| &*field.pat).collect(),
            Pat::Tuple(tuple) => tuple.elems.iter().collect(),
            Pat::TupleStruct(tuple) => tuple.elems.iter().collect(),
            _ => Vec::new(),
        };
        if let Pat::Slice(slice) = pattern
            && !slice.elems.iter().any(rest)
        {
            // Up to its own bracket: a comment before it ends with its line.
            let end = slice.bracket_token.span.close().byte_range().start;
            let elements = self.text(slice.span().byte_range().start..end);
            let comma = if slice.elems.is_empty() || slice.elems.trailing_punct() {
                ""
            } else {
                ","
            };
            let more = format!("{elements}{comma} ..]");
            edits.push(self.edit(pattern, "widened to let more follow", &more));
        }
        for part in inside {
            if fixed(part) {
                edits.push(self.edit(part, "widened to `_`", "_"));
            }
            self.pattern(part, edits);
        }
    }

    /// A guard taken out and, where it holds a `let`, which nothing may stand
    /// around, the changes inside it.
    fn guard(&self, word: &If, guard: &Expr, edits: &mut Vec<Edit>) {
        edits.push(Edit {
            range: word.span().byte_range().start..guard.span().byte_range().end,
            ..self.edit(guard, "taken out, a guard", "")
        });
        if holds_a_let(guard) {
            edits.extend(self.without_each(guard));
            self.asked(guard, edits);
        }
    }

    /// The changes to the pattern of each `let` of a condition.
    fn asked(&self, condition: &Expr, edits: &mut Vec<Edit>) {
        for part in operands(condition) {
            if let Expr::Let(l) = part {
                self.pattern(&l.pat, edits);
            }
        }
    }

    /// Finds what is inside a condition whose own changes are found.
    fn inside(&mut self, condition: &Expr) {
        if holds_a_let(condition) {
            for part in operands(condition) {
                self.visit_expr(part);
            }
        } else {
            self.visit_expr(condition);
        }
    }

    /// An `if` or a `while`: its whole is the site where the condition holds
    /// a `let`, whose names the block reads, and the condition alone where it
    /// does not. `alone` is what a condition that is no chain is replaced by;
    /// with a `let` that binds, it is only taken not to hold.
    fn conditional(
        &mut self,
        whole: Range<usize>,
        form: Form,
        condition: &Expr,
        alone: &[(&str, &str)],
        walk: impl Fn(&mut Self),
    ) {
        let parts = operands(condition);
        let alone = || {
            alone
                .iter()
                .map(|(what, text)| self.edit(condition, what, text))
        };
        if holds_a_let(condition) {
            let mut edits = self.without_each(condition);
            if parts.iter().any(|part| binds(part)) {
                let text = self.text(condition.span().byte_range());
                let never = format!("false && {text}");
                edits.push(self.edit(condition, "taken not to hold", &never));
            } else if parts.len() == 1 {
                edits.extend(alone());
            }
            self.asked(condition, &mut edits);
            self.site(whole, form, edits, |finder| {
                finder.inside(condition);
                walk(finder);
            });
        } else if parts.len() > 1 {
            self.visit_expr(condition);
            walk(self);
        } else {
            let edits = alone().collect();
            self.site(
                condition.span().byte_range(),
                Form::Operand,
                edits,
                |finder| finder.visit_expr(condition),
            );
            walk(self);
        }
    }

    fn an_if(&mut self, expr: &syn::ExprIf, form: Form) {
        let alone = [("taken to hold", "true"), ("taken not to hold", "false")];
        let range = expr.span().byte_range();
        self.conditional(range, form, &expr.cond, &alone, |finder| {
            finder.visit_block(&expr.then_branch);
            match expr.else_branch.as_ref().map(|(_, other)| &**other) {
                Some(Expr::If(next)) => finder.an_if(next, Form::Else),
                Some(other) => finder.visit_expr(other),
                None => {}
            }
        });
    }
}

impl<'ast> Visit<'ast> for Finder<'_> {
    fn visit_expr(&mut self, expr: &'ast Expr) {
        let range = expr.span().byte_range();
        match expr {
            _ if joined_by(expr).is_some() => {
                let edits = self.without_each(expr);
                self.site(range, Form::Operand, edits, |finder| {
                    for operand in operands(expr) {
                        finder.visit_expr(operand);
                    }
                });
            }
            Expr::If(inner) => self.an_if(inner, Form::Block),
            Expr::While(inner) => {
                // A loop whose only condition always holds has no end.
                let alone = [("taken not to hold", "false")];
                self.conditional(range, Form::Block, &inner.cond, &alone, |finder| {
                    finder.visit_block(&inner.body);
                });
            }
            Expr::Match(inner) => {
                let mut edits = Vec::new();
                for arm in &inner.arms {
                    if !matches!(arm.pat, Pat::Or(_)) && !takes_everything(arm) {
                        edits.push(Edit {
                            range: arm.span().byte_range(),
                            ..self.edit(&arm.pat, "taken out, an arm", "")
                        });
                    }
                    self.pattern(&arm.pat, &mut edits);
                    if let Some((word, guard)) = &arm.guard {
                        self.guard(word, guard, &mut edits);
                    }
                }
                self.site(range, Form::Block, edits, |finder| {
                    finder.visit_expr(&inner.expr);
                    for arm in &inner.arms {
                        if let Some((_, guard)) = &arm.guard {
                            finder.inside(guard);
                        }
                        finder.visit_expr(&arm.body);
                    }
                });
            }
            Expr::Closure(inner) => match whole(&inner.body) {
                Some(body) => {
                    let edits = vec![self.edit(body, "taken to hold", "true")];
                    let range = body.span().byte_range();
                    self.site(range, Form::Operand, edits, |finder| {
                        visit::visit_expr(finder, body);
                    });
                }
                None => visit::visit_expr(self, expr),
            },
            _ => visit::visit_expr(self, expr),
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if is_matches(mac)
            && let Ok((value, pattern, guard)) = mac.parse_body_with(parts_of_matches)
        {
            let mut edits = Vec::new();
            self.pattern(&pattern, &mut edits);
            if let Some((word, guard)) = &guard {
                self.guard(word, guard, &mut edits);
            }
            self.site(mac.span().byte_range(), Form::Operand, edits, |finder| {
                finder.visit_expr(&value);
                if let Some((_, guard)) = &guard {
                    finder.inside(guard);
                }
            });
            return;
        }
        let list = syn::punctuated::Punctuated::<Expr, Token![,]>::parse_terminated;
        match list.parse2(mac.tokens.clone()) {
            Ok(arguments) => arguments.iter().for_each(|a| self.visit_expr(a)),
            Err(_) if may_hold_a_condition(mac.tokens.clone()) => {
                self.leave(mac, "the arguments of a macro");
            }
            Err(_) => {}
        }
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        let mut edits = Vec::new();
        self.pattern(&local.pat, &mut edits);
        let names = bound(&local.pat);
        let other = local.init.as_ref().and_then(|init| init.diverge.as_ref());
        if let Some((_, other)) = other {
            let names: String = names.iter().map(|n| format!("{n}, ")).collect();
            let other = self.text(other.span().byte_range());
            edits.push(Edit {
                range: local.span().byte_range(),
                text: format!("let ({names}) = {other};"),
                ..self.edit(&local.pat, "taken not to match", "")
            });
        }
        self.site(
            local.span().byte_range(),
            Form::Let(names),
            edits,
            |finder| visit::visit_local(finder, local),
        );
    }
}

impl Finder<'_> {
    fn leave(&mut self, at: &impl Spanned, why: &str) {
        let file = self.plan.files.len() - 1;
        let place = self
            .plan
            .place(file, at.span().start().line, &self.function);
        let named = self.named(at);
        self.plan.left.push(format!("{place}: {named}, {why}"));
    }
}

/// Part of a written file: a site, or one of its changes.
struct Written {
    range: Range<usize>,
    site: usize,
    change: Option<usize>,
}

/// The changes and sites that are not written, each with why.
#[derive(Default)]
struct Refused {
    changes: BTreeMap<usize, String>,
    sites: BTreeMap<usize, String>,
}

/// The text of a file with every change of it that is not refused, and where
/// each stands. A change has its number and one, so that 0 is none.
fn written(plan: &Plan, file: usize, refused: &Refused) -> (String, Vec<Written>) {
    struct Writer<'a> {
        plan: &'a Plan,
        file: usize,
        refused: &'a Refused,
        text: String,
        parts: Vec<Written>,
    }
    impl Writer<'_> {
        /// The code as it is written, but for the sites directly in `parent`.
        fn code(&mut self, range: Range<usize>, parent: Option<usize>) {
            let plan = self.plan;
            let source = &plan.files[self.file].1;
            let mut inside: Vec<usize> = (0..plan.sites.len())
                .filter(|&s| plan.sites[s].file == self.file && plan.sites[s].parent == parent)
                .collect();
            inside.sort_by_key(|&s| plan.sites[s].range.start);
            let mut at = range.start;
            for site in inside {
                self.text
                    .push_str(&source[at..plan.sites[site].range.start]);
                self.site(site);
                at = plan.sites[site].range.end;
            }
            self.text.push_str(&source[at..range.end]);
        }

        fn site(&mut self, number: usize) {
            let site = &self.plan.sites[number];
            let changes: Vec<usize> = site
                .changes
                .clone()
                .filter(|change| !self.refused.changes.contains_key(change))
                .collect();
            if changes.is_empty() || self.refused.sites.contains_key(&number) {
                return self.code(site.range.clone(), Some(number));
            }
            let (open, close) = match &site.form {
                Form::Operand => ("(".to_owned(), ")"),
                Form::Block => (String::new(), ""),
                Form::Else => ("{ ".to_owned(), " }"),
                Form::Let(names) => {
                    let names: String = names.iter().map(|n| format!("mut {n}, ")).collect();
                    (format!("let ({names}) = "), ";")
                }
            };
            // What stands around each text of the site inside its arm.
            let (before, after) = match &site.form {
                Form::Let(names) => {
                    let names: String = names.iter().map(|n| format!("{n}, ")).collect();
                    ("{ ", format!("({names}) }}"))
                }
                // An arm that starts with a block would end with it.
                Form::Operand => ("(", ")".to_owned()),
                Form::Block | Form::Else => ("", String::new()),
            };
            let start = self.text.len();
            self.text
                .push_str(&format!("{open}match crate::taken_out({number}) {{"));
            for change in changes {
                self.text.push_str(&format!("\n{} => {before}", change + 1));
                let from = self.text.len();
                self.text.push_str(&self.plan.changes[change].text);
                self.parts.push(Written {
                    range: from..self.text.len(),
                    site: number,
                    change: Some(change),
                });
                self.text.push_str(&format!("\n{after},"));
            }
            self.text.push_str(&format!("\n_ => {before}"));
            self.code(site.range.clone(), Some(number));
            self.text.push_str(&format!("\n{after}}}{close}"));
            self.parts.push(Written {
                range: start..self.text.len(),
                site: number,
                change: None,
            });
        }
    }
    let mut writer = Writer {
        plan,
        file,
        refused,
        text: String::new(),
        parts: Vec::new(),
    };
    writer.code(0..plan.files[file].1.len(), None);
    if plan.files[file].0 == CRATE {
        writer.text.push_str(CHOOSER);
    }
    (writer.text, writer.parts)
}

/// Marks what a compiler's error is about as refused: the smallest written
/// part that holds one of the error's places. A change goes first, as the
/// error may be found in the code around the change that makes it; with none,
/// the site whose code holds a place. False when no part does.
fn refuse(error: &Value, parts: &BTreeMap<String, Vec<Written>>, refused: &mut Refused) -> bool {
    let code = error["code"]["code"].as_str().unwrap_or("no code");
    let mut places: Vec<&Value> = error["spans"].as_array().into_iter().flatten().collect();
    places.sort_by_key(|place| place["is_primary"] != true);
    let mut holders = Vec::new();
    for place in places {
        let mut next = Some(place);
        while let Some(place) = next.filter(|place| place.is_object()) {
            let offset = |end: &str| usize::try_from(place[end].as_u64().unwrap()).unwrap();
            let (start, end) = (offset("byte_start"), offset("byte_end"));
            let holder = parts
                .get(place["file_name"].as_str().unwrap())
                .into_iter()
                .flatten()
                .filter(|part| part.range.start <= start && end <= part.range.end)
                .min_by_key(|part| part.range.len());
            holders.extend(holder);
            next = place["expansion"].get("span");
        }
    }
    if let Some(change) = holders.iter().find_map(|part| part.change) {
        refused.changes.insert(change, code.to_owned());
    } else if let Some(part) = holders.first() {
        refused.sites.insert(part.site, code.to_owned());
    }
    !holders.is_empty()
}

/// The output of a command that must succeed.
fn output(command: &mut Command) -> Result<String, String> {
    let output = command.output().map_err(|e| format!("{command:?}: {e}"))?;
    if !output.status.success() {
        let said = String::from_utf8_lossy(&output.stderr);
        return Err(format!("{command:?}: {said}"));
    }
    String::from_utf8(output.stdout).map_err(|e| format!("{command:?}: {e}"))
}

/// The variables that name a repository, or a part of one, to git.
const OF_A_REPOSITORY: [&str; 7] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_PREFIX",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
];

/// `command` without the caller's variables that name a repository.
fn of_no_repository(command: &mut Command) -> &mut Command {
    for variable in OF_A_REPOSITORY {
        command.env_remove(variable);
    }
    command
}

/// `git` in `directory`, whatever repository the caller's variables name.
fn git(directory: &Path, arguments: &[&str]) -> Result<String, String> {
    let mut command = Command::new("git");
    output(of_no_repository(
        command.args(arguments).current_dir(directory),
    ))
}

/// The checks to break: the one named, whole, or each that differs from where
/// the branch left main, by the functions that differ.
fn planned(root: &Path, check: Option<&str>) -> Result<Plan, String> {
    let read =
        |path: &str| std::fs::read_to_string(root.join(path)).map_err(|e| format!("{path}: {e}"));
    let mut plan = Plan::default();
    if let Some(check) = check {
        // As the compiler names it: `./` and `//` are read past.
        let parts = Path::new(check).components();
        let path: PathBuf = parts.filter(|part| *part != Component::CurDir).collect();
        let check = path.to_str().unwrap();
        if check != CRATE && Path::new(check).parent() != Some(Path::new(CHECKS)) {
            return Err(format!("{check} is no repository check"));
        }
        plan.add(check, &read(check)?, None)?;
        return Ok(plan);
    }
    let base = git(root, &["merge-base", "origin/main", "HEAD"])?;
    let base = base.trim();
    let within = ["--", CRATE, CHECKS];
    let names = |arguments: &[&str]| -> Result<Vec<String>, String> {
        let names = git(root, &[arguments, &within].concat())?;
        let rust = names.split('\0').filter(|name| name.ends_with(".rs"));
        Ok(rust.map(str::to_owned).collect())
    };
    for path in names(&["diff", "--name-only", "-z", "--diff-filter=d", base])? {
        let options = ["diff", "-U0", "--no-color", "--no-ext-diff", base, "--"];
        let diff = git(root, &[&options[..], &[&path]].concat())?;
        plan.add(&path, &read(&path)?, Some(&hunks(&diff)))?;
    }
    for path in names(&["ls-files", "--others", "--exclude-standard", "-z"])? {
        plan.add(&path, &read(&path)?, None)?;
    }
    Ok(plan)
}

/// Writes `text` to `path` unless it holds it, so that Cargo compiles again
/// only what changed.
fn put(path: &Path, text: &[u8]) -> Result<(), String> {
    if std::fs::read(path).is_ok_and(|held| held == text) {
        return Ok(());
    }
    std::fs::create_dir_all(path.parent().unwrap())
        .and_then(|()| std::fs::write(path, text))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Takes out of `directory` what is not in `kept`, each symbolic link, which
/// a write would follow, what stands where one is to be, and each directory
/// left empty.
fn clear(directory: &Path, tree: &Path, kept: &BTreeMap<PathBuf, Metadata>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let name = path.strip_prefix(tree).unwrap();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            clear(&path, tree, kept)?;
            // Fails where something is left in it.
            let _ = std::fs::remove_dir(&path);
        } else if kind.is_symlink() || kept.get(name).is_none_or(Metadata::is_symlink) {
            std::fs::remove_file(&path)?;
        }
    }
    Ok(())
}

/// Makes `tree` a repository that holds the files of the checkout at `root`
/// git does not ignore, and nothing else: not what is in `build`, Cargo's
/// target directory, wherever that is. Those in `later` are written after, and
/// git holds them as the checkout does.
fn copy(root: &Path, tree: &Path, later: &BTreeSet<PathBuf>, build: &Path) -> Result<(), String> {
    let failed = |path: &Path, e: std::io::Error| format!("{}: {e}", path.display());
    let listed = git(root, &["ls-files", "-z", "-co", "--exclude-standard"])?;
    let mut kept = BTreeMap::new();
    for name in listed.split_terminator('\0') {
        // A file taken out of the checkout is still listed, and a repository
        // inside it is listed as a directory.
        let path = root.join(name);
        if let Ok(held) = std::fs::symlink_metadata(&path)
            && !held.is_dir()
            && (root.starts_with(build) || !path.starts_with(build))
        {
            kept.insert(PathBuf::from(name), held);
        }
    }
    std::fs::create_dir_all(tree).map_err(|e| failed(tree, e))?;
    clear(tree, tree, &kept).map_err(|e| failed(tree, e))?;
    for (name, held) in kept.iter().filter(|(name, _)| !later.contains(*name)) {
        let (from, to) = (root.join(name), tree.join(name));
        if held.is_symlink() {
            std::fs::create_dir_all(to.parent().unwrap()).map_err(|e| failed(&to, e))?;
            let target = std::fs::read_link(&from).map_err(|e| failed(&from, e))?;
            std::os::unix::fs::symlink(target, &to).map_err(|e| failed(&to, e))?;
        } else {
            put(&to, &std::fs::read(&from).map_err(|e| failed(&from, e))?)?;
            std::fs::set_permissions(&to, held.permissions()).map_err(|e| failed(&to, e))?;
        }
    }
    git(tree, &["init", "--quiet"])?;
    // Only what is kept is there, and git may hold a file it would ignore.
    git(tree, &["add", "--all", "--force"])?;
    let held = format!("--git-dir={}", tree.join(".git").display());
    let mut add = vec![&held, "--work-tree=.", "add", "--force", "--"];
    add.extend(later.iter().map(|name| name.to_str().unwrap()));
    git(root, &add)?;
    Ok(())
}

/// Compiles the copy's checks: the test program, or the compiler's errors.
fn compile(tree: &Path) -> Result<Result<PathBuf, Vec<Value>>, String> {
    let mut command = without_the_callers_build(Command::new(env!("CARGO")), tree);
    // Beside the tree, which is moved away for a while.
    command.env("CARGO_TARGET_DIR", tree.with_file_name("target"));
    command.env("CARGO_PROFILE_DEV_DEBUG", "0").args([
        "rustc",
        "--locked",
        "--offline",
        "--quiet",
        "--test",
        "repository",
        "--message-format=json",
        "--",
        // A change may leave a name unused or an arm unreachable.
        "--cap-lints=allow",
    ]);
    let output = command.output().map_err(|e| format!("cargo: {e}"))?;
    let messages: Vec<Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    let program = messages
        .iter()
        .filter(|m| m["target"]["name"] == "repository")
        .find_map(|m| m["executable"].as_str());
    if let Some(program) = program {
        return Ok(Ok(PathBuf::from(program)));
    }
    let errors: Vec<Value> = messages
        .into_iter()
        .map(|mut m| m["message"].take())
        .filter(|message| message["level"] == "error")
        .collect();
    if errors.is_empty() {
        let said = String::from_utf8_lossy(&output.stderr);
        return Err(format!("the copy does not compile: {said}"));
    }
    Ok(Err(errors))
}

/// Compiles the copy with every change the compiler takes, each it refuses
/// left out in turn.
fn built(root: &Path, tree: &Path, plan: &Plan) -> Result<(PathBuf, Refused), String> {
    let mut refused = Refused::default();
    loop {
        let mut parts = BTreeMap::new();
        for (file, (path, _)) in plan.files.iter().enumerate() {
            let (text, places) = written(plan, file, &refused);
            syn::parse_file(&text).map_err(|e| format!("{path} as the run writes it: {e}"))?;
            put(&tree.join(path), text.as_bytes())?;
            parts.insert(path.clone(), places);
        }
        if !parts.contains_key(CRATE) {
            let text =
                std::fs::read_to_string(root.join(CRATE)).map_err(|e| format!("{CRATE}: {e}"))?;
            put(&tree.join(CRATE), format!("{text}{CHOOSER}").as_bytes())?;
        }
        let errors = match compile(tree)? {
            Ok(program) => return Ok((program, refused)),
            Err(errors) => errors,
        };
        for error in errors {
            if !refuse(&error, &parts, &mut refused) {
                let said = error["rendered"].as_str().unwrap_or("no text").to_owned();
                return Err(format!("the copy does not compile: {said}"));
            }
        }
    }
}

/// A test of a check, as it is with nothing taken out.
struct Test {
    name: String,
    /// The sites it reaches.
    reaches: BTreeSet<usize>,
    takes: Duration,
}

/// How long a run of tests that take `usual` may last, on a machine busy with
/// others, before it counts as one that does not end.
fn limit(patience: Duration, usual: Duration) -> Duration {
    patience + usual * 10
}

/// A script that runs its arguments with bounds that what they start inherits:
/// a program that left the group [`passes`] kills and does not wait ends by its
/// processor time. A bound that cannot be set is left out: on macOS that of
/// memory, and in a run inside another a longer time than the other's. Beside
/// them waits a loop that kills the group once the process `own` is gone, as
/// when the whole is stopped by hand.
fn bounded(limit: Duration, own: u32) -> String {
    let seconds = limit.as_secs() + 1;
    format!(
        "ulimit -t {seconds} 2>/dev/null; ulimit -v {MEMORY} 2>/dev/null
        (while kill -0 {own}; do sleep 1; done; kill -s KILL -- -$$) 2>/dev/null &
        exec \"$0\" \"$@\""
    )
}

/// Runs `tests` of the copy's program in one process, one after another, with
/// a change made or, with 0, none; whether they pass within `limit`. Their git
/// finds the copy's repository, not one the caller's variables name nor one
/// around it, as the checkout is where its target directory holds the copy.
fn passes(
    program: &Path,
    directory: &Path,
    tests: &[&str],
    change: usize,
    reached: Option<&Path>,
    limit: Duration,
) -> bool {
    let mut command = without_the_callers_build(Command::new("sh"), directory);
    of_no_repository(&mut command)
        .args(["-c", &bounded(limit, std::process::id())])
        .arg(program)
        .args(["--exact", "--test-threads=1"])
        .args(tests)
        .env_remove("CARGO_TARGET_DIR")
        .env("CARGO_MANIFEST_DIR", directory)
        .env("GIT_CEILING_DIRECTORIES", directory.parent().unwrap())
        .env("RSSIG_TAKEN_OUT", change.to_string())
        .env_remove("RSSIG_REACHED")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(reached) = reached {
        command.env("RSSIG_REACHED", reached);
    }
    // A group of its own, so that what the tests started ends with them.
    let mut child = command.process_group(0).spawn().expect("sh runs");
    let started = Instant::now();
    let status = loop {
        match child.try_wait().unwrap() {
            None if started.elapsed() <= limit => std::thread::sleep(Duration::from_millis(2)),
            ended => break ended,
        }
    };
    let kill = format!("kill -s KILL -- -{} 2>/dev/null", child.id());
    let _ = Command::new("sh").args(["-c", &kill]).status();
    let _ = child.kill();
    let _ = child.wait();
    status.is_some_and(|status| status.success())
}

/// How many runs are made at once: as many as the machine has processors, and
/// two at least, so that what fails beside itself does so on every machine.
fn threads() -> usize {
    std::thread::available_parallelism().map_or(2, |processors| processors.get().max(2))
}

/// `work` of each item, by as many threads as [`threads`] says.
fn each<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let done = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..threads() {
            scope.spawn(|| {
                loop {
                    let at = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(at) else { break };
                    let result = work(item);
                    done.lock().unwrap().push((at, result));
                }
            });
        }
    });
    let mut done = done.into_inner().unwrap();
    done.sort_by_key(|(at, _)| *at);
    done.into_iter().map(|(_, result)| result).collect()
}

/// The file a test is in.
fn file_of(name: &str) -> String {
    match name.split_once("::") {
        None => CRATE.to_owned(),
        Some((module, _)) => format!("{CHECKS}/{module}.rs"),
    }
}

/// The names of the tests in `files` that a plain run runs, from the
/// program's lists of all and of the ignored ones.
fn tests_of(files: &[(String, String)], all: &str, ignored: &str) -> Vec<String> {
    let names = |list: &str| -> BTreeSet<String> {
        let names = list.lines().filter_map(|line| line.strip_suffix(": test"));
        names.map(str::to_owned).collect()
    };
    let ignored = names(ignored);
    names(all)
        .into_iter()
        .filter(|name| !ignored.contains(name))
        .filter(|name| files.iter().any(|(path, _)| *path == file_of(name)))
        .collect()
}

/// Runs each test of the planned files with nothing taken out: those that reach
/// a site of their own file, with what they reach.
fn tests(program: &Path, tree: &Path, plan: &Plan) -> Result<Vec<Test>, String> {
    let list = |more: &[&str]| {
        let arguments = [&["--list", "--format", "terse"], more].concat();
        output(Command::new(program).args(arguments).current_dir(tree))
    };
    let names = tests_of(&plan.files, &list(&[])?, &list(&["--ignored"])?);
    let notes = tree.with_file_name("reached");
    let _ = std::fs::remove_dir_all(&notes);
    std::fs::create_dir_all(&notes).map_err(|e| format!("{}: {e}", notes.display()))?;
    let long = Duration::from_secs(300);
    let found = each(&names, |name| {
        let note = notes.join(name.replace("::", "."));
        let started = Instant::now();
        let passed = passes(program, tree, &[name], 0, Some(&note), long);
        let takes = started.elapsed();
        let reached = std::fs::read_to_string(&note).unwrap_or_default();
        let sites = reached.lines().map(|line| line.parse().unwrap());
        let file = file_of(name);
        let test = Test {
            name: name.clone(),
            reaches: sites
                .filter(|&site: &usize| plan.files[plan.sites[site].file].0 == file)
                .collect(),
            takes,
        };
        (passed, test)
    });
    if let Some((_, test)) = found.iter().find(|(passed, _)| !passed) {
        return Err(format!("{} fails with nothing taken out", test.name));
    }
    let mut found: Vec<Test> = found.into_iter().map(|(_, test)| test).collect();
    found.retain(|test| !test.reaches.is_empty());
    Ok(found)
}

/// `work` with the copy moved away, so that no test finds a checkout to read.
fn without_the_checkout<T>(tree: &Path, work: impl FnOnce() -> T) -> Result<T, String> {
    let away = tree.with_file_name("away");
    let moved = |from: &Path, to: &Path| {
        std::fs::rename(from, to).map_err(|e| format!("{}: {e}", from.display()))
    };
    let _ = std::fs::remove_dir_all(&away);
    moved(tree, &away)?;
    let result = work();
    // What a test wrote where the checkout was.
    let _ = std::fs::remove_dir_all(tree);
    moved(&away, tree)?;
    Ok(result)
}

/// What is said of tests that fail as [`steady`] runs them.
const UNSTEADY_RUN: &str =
    ": with nothing taken out, fails after another in one process, or beside another run of itself";

/// Runs `tests` as the changes will, each of which takes those that reach it:
/// the quick ones in one process, and as many such runs at once as there will
/// be. One that then fails would seem to catch a change it does not. A lock on
/// each test would run one after another the changes that wait for the same
/// slow test.
fn steady(
    program: &Path,
    directory: &Path,
    tests: &[&Test],
    patience: Duration,
) -> Result<(), String> {
    for run in runs(tests) {
        let at_once = vec![run; threads()];
        let passed = each(&at_once, |run| {
            !caught(program, directory, run, 0, patience)
        });
        if passed.contains(&false) {
            let names: Vec<&str> = at_once[0].iter().map(|test| test.name.as_str()).collect();
            return Err(format!("{}{UNSTEADY_RUN}", names.join(", ")));
        }
    }
    Ok(())
}

/// What the tests say of a change.
#[derive(Clone, Copy, PartialEq)]
enum Verdict {
    /// A test that passes with no checkout to read fails without one and with
    /// one: the input is its own.
    Caught,
    /// Each test that fails is another, or fails in one of the two alone.
    ByTheCheckout,
    /// Each test that reaches it passes with the checkout there.
    Missed,
    /// No test of its file reaches it.
    Unreached,
}

/// The runs to make of `tests`, the quickest first: the quick ones in one, as
/// a program's start costs more than such a test, and each other alone.
fn runs<'a>(tests: &[&'a Test]) -> Vec<Vec<&'a Test>> {
    let mut sorted = tests.to_vec();
    sorted.sort_by_key(|test| test.takes);
    sorted
        .chunk_by(|_, next| next.takes < Duration::from_millis(300))
        .map(<[&Test]>::to_vec)
        .collect()
}

/// Whether one of `tests` fails in `directory` with the change made.
fn caught(
    program: &Path,
    directory: &Path,
    tests: &[&Test],
    change: usize,
    patience: Duration,
) -> bool {
    runs(tests).iter().any(|run| {
        let names: Vec<&str> = run.iter().map(|test| test.name.as_str()).collect();
        let usual = run.iter().map(|test| test.takes).sum();
        !passes(
            program,
            directory,
            &names,
            change,
            None,
            limit(patience, usual),
        )
    })
}

/// The quickest of `tests` that fails in `directory` by itself with the change
/// made.
fn first_to_fail<'a>(
    program: &Path,
    directory: &Path,
    tests: &[&'a Test],
    change: usize,
    patience: Duration,
) -> Option<&'a Test> {
    let fails = |tests: &[&Test]| caught(program, directory, tests, change, patience);
    for run in runs(tests) {
        if fails(&run) {
            // Which one, unless it ran by itself.
            let alone = run.len() == 1;
            if let Some(test) = run.into_iter().find(|test| alone || fails(&[test])) {
                return Some(test);
            }
        }
    }
    None
}

/// Those of `tests` that reach a site.
fn reaching<'a>(tests: &[&'a Test], site: usize) -> Vec<&'a Test> {
    let mut tests = tests.to_vec();
    tests.retain(|test| test.reaches.contains(&site));
    tests
}

/// Makes the run for the checkout at `root`, in `work`: the report, or why it
/// could not be made.
fn run(
    root: &Path,
    work: &Path,
    check: Option<&str>,
    patience: Duration,
) -> Result<String, String> {
    let plan = planned(root, check)?;
    if plan.files.is_empty() {
        return Ok("break-conditions: no repository check differs from main\n".to_owned());
    }
    let tree = work.join("tree");
    std::fs::create_dir_all(work).map_err(|e| format!("{}: {e}", work.display()))?;
    let lock = std::fs::File::create(work.join("lock")).map_err(|e| e.to_string())?;
    lock.lock().map_err(|e| e.to_string())?;
    let mut written = BTreeSet::from([PathBuf::from(CRATE)]);
    written.extend(plan.files.iter().map(|(path, _)| PathBuf::from(path)));
    // It holds Cargo's directory for tests, wherever it is.
    let build = Path::new(env!("CARGO_TARGET_TMPDIR")).parent().unwrap();
    copy(root, &tree, &written, build)?;
    let (program, refused) = built(root, &tree, &plan)?;
    let tests = tests(&program, &tree, &plan)?;
    let tests: Vec<&Test> = tests.iter().collect();
    let mut tried = Vec::new();
    for (number, site) in plan.sites.iter().enumerate() {
        if !refused.sites.contains_key(&number) {
            let kept = site.changes.clone();
            tried.extend(
                kept.filter(|change| !refused.changes.contains_key(change))
                    .map(|change| (number, change)),
            );
        }
    }
    let own = without_the_checkout(&tree, || {
        let passes = each(&tests, |test| !caught(&program, work, &[test], 0, patience));
        let own = tests.iter().zip(passes).filter(|(_, passes)| *passes);
        let own: Vec<&Test> = own.map(|(test, _)| *test).collect();
        steady(&program, work, &own, patience).map(|()| own)
    })??;
    steady(&program, &tree, &tests, patience)?;
    // One test must fail with the copy away and with it back: one may fail only
    // for want of the checkout, and another only for what is committed. Each
    // time round takes the first to fail of each change not caught yet.
    let mut found = BTreeSet::new();
    let mut open: Vec<_> = tried
        .iter()
        .map(|&(site, change)| (change, reaching(&own, site)))
        .collect();
    while !open.is_empty() {
        let first = without_the_checkout(&tree, || {
            each(&open, |(change, tests)| {
                first_to_fail(&program, work, tests, change + 1, patience)
            })
        })?;
        let failed: Vec<_> = open
            .into_iter()
            .zip(first)
            .filter_map(|((change, tests), first)| Some((change, tests, first?)))
            .collect();
        let both = each(&failed, |(change, _, first)| {
            caught(&program, &tree, &[first], change + 1, patience)
        });
        open = Vec::new();
        for ((change, mut tests, first), both) in failed.into_iter().zip(both) {
            if both {
                found.insert(change);
            } else {
                tests.retain(|test| test.name != first.name);
                open.push((change, tests));
            }
        }
    }
    let verdicts = each(&tried, |&(site, change)| {
        let tests = reaching(&tests, site);
        if found.contains(&change) {
            Verdict::Caught
        } else if tests.is_empty() {
            Verdict::Unreached
        } else if caught(&program, &tree, &tests, change + 1, patience) {
            Verdict::ByTheCheckout
        } else {
            Verdict::Missed
        }
    });
    let verdicts: Vec<(usize, Verdict)> = tried
        .iter()
        .zip(verdicts)
        .map(|((_, change), verdict)| (*change, verdict))
        .collect();
    Ok(report(&plan, &refused, tests.len(), &verdicts))
}

/// The report: a line for each change that is not caught, and for each the
/// run could not try, but a match that lacks an arm, which is counted.
fn report(plan: &Plan, refused: &Refused, tests: usize, verdicts: &[(usize, Verdict)]) -> String {
    let line = |change: usize| {
        let Change {
            file,
            line,
            function,
            what,
            ..
        } = &plan.changes[change];
        format!("{}: {what}", plan.place(*file, *line, function))
    };
    let of = |wanted: Verdict| -> Vec<String> {
        let found = verdicts.iter().filter(|(_, verdict)| *verdict == wanted);
        found.map(|(change, _)| line(*change)).collect()
    };
    // Each change not tried, by the compiler's error: its own, or its site's.
    let mut codes = refused.changes.clone();
    for (site, code) in &refused.sites {
        for change in plan.sites[*site].changes.clone() {
            codes.entry(change).or_insert_with(|| code.clone());
        }
    }
    // A match that lacks an arm it needs is the compiler's to catch.
    let every = codes.len();
    codes.retain(|_, code| code != "E0004");
    let needed = every - codes.len();
    let mut untried = plan.left.clone();
    untried.extend(
        codes
            .iter()
            .map(|(change, code)| format!("{} ({code})", line(*change))),
    );
    let files: Vec<&str> = plan.files.iter().map(|(path, _)| path.as_str()).collect();
    let mut text = format!(
        "break-conditions: {}\n{} changes tried on {tests} tests; {} caught, {} more refused by \
         the compiler as a match that lacks an arm\n",
        files.join(", "),
        verdicts.len(),
        of(Verdict::Caught).len(),
        needed,
    );
    for (title, lines) in [
        ("no test fails without", of(Verdict::Missed)),
        (
            "only a test that reads the checkout fails without",
            of(Verdict::ByTheCheckout),
        ),
        ("no test of the file reaches", of(Verdict::Unreached)),
        ("not tried", untried),
    ] {
        if !lines.is_empty() {
            text.push_str(&format!("\n{title} ({}):\n", lines.len()));
            for line in lines {
                text.push_str(&format!("  {line}\n"));
            }
        }
    }
    text
}

#[test]
#[ignore = "on demand: `make break-conditions`"]
fn each_condition_of_a_changed_check_is_taken_out() {
    let work = Path::new(env!("CARGO_TARGET_TMPDIR")).join("break-conditions");
    let check = std::env::var("CHECK")
        .ok()
        .filter(|check| !check.is_empty());
    match run(root(), &work, check.as_deref(), Duration::from_secs(10)) {
        Ok(report) => println!("{report}"),
        Err(why) => panic!("the run could not be made: {why}"),
    }
}

/// Each change of a source, with the text of its site when it is made.
fn changes(source: &str) -> Vec<(String, String)> {
    let mut plan = Plan::default();
    plan.add("a.rs", source, None).unwrap();
    assert_eq!(plan.left, [""; 0], "{source}");
    let (text, _) = written(&plan, 0, &Refused::default());
    assert!(syn::parse_file(&text).is_ok(), "{text}");
    plan.changes
        .into_iter()
        .map(|change| (change.what, change.text))
        .collect()
}

#[test]
fn each_condition_and_arm_is_taken_out_once() {
    for (body, expected) in [
        // A chain, flat or in parentheses, and a macro that holds one.
        (
            "a && b(1) && !c",
            &[
                ("`a` taken out", "b(1) && !c"),
                ("`b(1)` taken out", "a && !c"),
                ("`!c` taken out", "a && b(1)"),
            ][..],
        ),
        (
            "a || (b && c)",
            &[
                ("`a` taken out", "(b && c)"),
                ("`(b && c)` taken out", "a"),
                ("`b` taken out", "c"),
                ("`c` taken out", "b"),
            ],
        ),
        (
            "assert!(a || b, \"{c}\")",
            &[("`a` taken out", "b"), ("`b` taken out", "a")],
        ),
        (
            "a || b || c",
            &[
                ("`a` taken out", "b || c"),
                ("`b` taken out", "a || c"),
                ("`c` taken out", "a || b"),
            ],
        ),
        // `&&` binds closer than `||`.
        (
            "a && b || c",
            &[
                ("`a && b` taken out", "c"),
                ("`c` taken out", "a && b"),
                ("`a` taken out", "b"),
                ("`b` taken out", "a"),
            ],
        ),
        ("m!(x, y | z)", &[]),
        (
            "if a && b { x() }",
            &[("`a` taken out", "b"), ("`b` taken out", "a")],
        ),
        // A condition alone.
        (
            "if a { x() } else if b == 1 { y() }",
            &[
                ("`a` taken to hold", "true"),
                ("`a` taken not to hold", "false"),
                ("`b == 1` taken to hold", "true"),
                ("`b == 1` taken not to hold", "false"),
            ],
        ),
        ("while a { x() }", &[("`a` taken not to hold", "false")]),
        ("l.any(|p| p == q)", &[("`p == q` taken to hold", "true")]),
        ("l.any(|p| !p)", &[("`!p` taken to hold", "true")]),
        (
            "l.any(|p| { p == q })",
            &[("`p == q` taken to hold", "true")],
        ),
        ("l.any(|p| (p == q))", &[("`p == q` taken to hold", "true")]),
        (
            "l.any(|p| matches!(p, S(_)))",
            &[("`matches!(p, S(_))` taken to hold", "true")],
        ),
        (
            "l.any(|p| std::matches!(p, S(_)))",
            &[("`std::matches!(p, S(_))` taken to hold", "true")],
        ),
        (
            "core::matches!(a, B | C)",
            &[
                ("`B` taken out of the pattern", "core::matches!(a, C)"),
                ("`C` taken out of the pattern", "core::matches!(a, B)"),
            ],
        ),
        ("l.map(|p| m!(p))", &[]),
        ("l.map(|p| { p })", &[]),
        ("l.map(|p| { { p == q } r })", &[]),
        ("l.map(|p| { p == q; })", &[]),
        ("l.map(|p| { let r = p; r == q })", &[]),
        ("l.map(|p| p + 1)", &[]),
        ("l.map(|p| -p)", &[]),
        // A `let` that binds stays; what it asks for does not.
        (
            "if let Some(n) = a && b { n }",
            &[
                ("`b` taken out", "if let Some(n) = a { n }"),
                (
                    "`let Some(n) = a && b` taken not to hold",
                    "if false && let Some(n) = a && b { n }",
                ),
            ],
        ),
        (
            "if let None = a && b { n }",
            &[
                ("`let None = a` taken out", "if b { n }"),
                ("`b` taken out", "if let None = a { n }"),
            ],
        ),
        (
            "if let None = a { n }",
            &[
                ("`let None = a` taken to hold", "if true { n }"),
                ("`let None = a` taken not to hold", "if false { n }"),
            ],
        ),
        (
            "while let None = a { n }",
            &[("`let None = a` taken not to hold", "while false { n }")],
        ),
        (
            "while let (A, n) = a() { n }",
            &[
                (
                    "`let (A, n) = a()` taken not to hold",
                    "while false && let (A, n) = a() { n }",
                ),
                ("`A` widened to `_`", "while let (_, n) = a() { n }"),
            ],
        ),
        (
            "let (true, n) = a else { return };",
            &[
                ("`true` widened to `_`", "let (_, n) = a else { return };"),
                ("`(true, n)` taken not to match", "let (n, ) = { return };"),
            ],
        ),
        (
            "let (1, n): (u8, u8) = a;",
            &[("`1` widened to `_`", "let (_, n): (u8, u8) = a;")],
        ),
        // What starts with a block is no statement of its own.
        (
            "if match a { A => 1, _ => 2 } == 1 { x() }",
            &[
                ("`match a { A => 1, _ => 2 } == 1` taken to hold", "true"),
                (
                    "`match a { A => 1, _ => 2 } == 1` taken not to hold",
                    "false",
                ),
                ("`A` taken out, an arm", "match a {  _ => 2 }"),
            ],
        ),
        (
            "l.any(|a| match a { A => 1, _ => 2 } == 1)",
            &[
                ("`match a { A => 1, _ => 2 } == 1` taken to hold", "true"),
                ("`A` taken out, an arm", "match a {  _ => 2 }"),
            ],
        ),
        (
            "let x = if a { 1 } else { 0 } == 1 && b;",
            &[
                ("`if a { 1 } else { 0 } == 1` taken out", "b"),
                ("`b` taken out", "if a { 1 } else { 0 } == 1"),
                ("`a` taken to hold", "true"),
                ("`a` taken not to hold", "false"),
            ],
        ),
        // A chain in a guard, without a `let` and with one.
        (
            "match a { n if b && c => n, _ => z }",
            &[
                ("`n` taken out, an arm", "match a {  _ => z }"),
                ("`b && c` taken out, a guard", "match a { n  => n, _ => z }"),
                ("`b` taken out", "c"),
                ("`c` taken out", "b"),
            ],
        ),
        (
            "match a { n if let S(2 | D) = b => n, _ => z }",
            &[
                ("`n` taken out, an arm", "match a {  _ => z }"),
                (
                    "`let S(2 | D) = b` taken out, a guard",
                    "match a { n  => n, _ => z }",
                ),
                (
                    "`2 | D` widened to `_`",
                    "match a { n if let S(_) = b => n, _ => z }",
                ),
                (
                    "`2` taken out of the pattern",
                    "match a { n if let S(D) = b => n, _ => z }",
                ),
                (
                    "`D` taken out of the pattern",
                    "match a { n if let S(2) = b => n, _ => z }",
                ),
            ],
        ),
        (
            "matches!(a, n if b && let S(2) = f(c && d))",
            &[
                (
                    "`b && let S(2) = f(c && d)` taken out, a guard",
                    "matches!(a, n )",
                ),
                ("`b` taken out", "matches!(a, n if let S(2) = f(c && d))"),
                ("`let S(2) = f(c && d)` taken out", "matches!(a, n if b)"),
                (
                    "`2` widened to `_`",
                    "matches!(a, n if b && let S(_) = f(c && d))",
                ),
                ("`c` taken out", "d"),
                ("`d` taken out", "c"),
            ],
        ),
        // Arms, guards and what a pattern asks for.
        (
            "match a { 1 => x, B | C if d => y, n if e => n, _ => z }",
            &[
                (
                    "`1` taken out, an arm",
                    "match a {  B | C if d => y, n if e => n, _ => z }",
                ),
                (
                    "`B` taken out of the pattern",
                    "match a { 1 => x, C if d => y, n if e => n, _ => z }",
                ),
                (
                    "`C` taken out of the pattern",
                    "match a { 1 => x, B if d => y, n if e => n, _ => z }",
                ),
                (
                    "`d` taken out, a guard",
                    "match a { 1 => x, B | C  => y, n if e => n, _ => z }",
                ),
                (
                    "`n` taken out, an arm",
                    "match a { 1 => x, B | C if d => y,  _ => z }",
                ),
                (
                    "`e` taken out, a guard",
                    "match a { 1 => x, B | C if d => y, n  => n, _ => z }",
                ),
            ],
        ),
        (
            "match a { m @ 1 => x, n => n }",
            &[
                ("`m @ 1` taken out, an arm", "match a {  n => n }"),
                ("`1` widened to `_`", "match a { m @ _ => x, n => n }"),
            ],
        ),
        (
            "matches!(a, T((B | S(_))))",
            &[
                ("`B` taken out of the pattern", "matches!(a, T((S(_))))"),
                ("`S(_)` taken out of the pattern", "matches!(a, T((B)))"),
            ],
        ),
        (
            "matches!(a, [\"x\" | \"y\", n, ..] | S { f: 1..=2, .. } if n > b)",
            &[
                (
                    "`[\"x\" | \"y\", n, ..]` taken out of the pattern",
                    "matches!(a, S { f: 1..=2, .. } if n > b)",
                ),
                (
                    "`S { f: 1..=2, .. }` taken out of the pattern",
                    "matches!(a, [\"x\" | \"y\", n, ..] if n > b)",
                ),
                (
                    "`\"x\" | \"y\"` widened to `_`",
                    "matches!(a, [_, n, ..] | S { f: 1..=2, .. } if n > b)",
                ),
                (
                    "`\"x\"` taken out of the pattern",
                    "matches!(a, [\"y\", n, ..] | S { f: 1..=2, .. } if n > b)",
                ),
                (
                    "`\"y\"` taken out of the pattern",
                    "matches!(a, [\"x\", n, ..] | S { f: 1..=2, .. } if n > b)",
                ),
                (
                    "`1..=2` widened to `_`",
                    "matches!(a, [\"x\" | \"y\", n, ..] | S { f: _, .. } if n > b)",
                ),
                (
                    "`n > b` taken out, a guard",
                    "matches!(a, [\"x\" | \"y\", n, ..] | S { f: 1..=2, .. } )",
                ),
            ],
        ),
        // Each form a fixed value has, and each pattern that holds one.
        (
            "matches!(a, (a::B, &1, (2), C, m @ 3, T(4), &(5, _), n @ D))",
            &[
                (
                    "`a::B` widened to `_`",
                    "matches!(a, (_, &1, (2), C, m @ 3, T(4), &(5, _), n @ D))",
                ),
                (
                    "`&1` widened to `_`",
                    "matches!(a, (a::B, _, (2), C, m @ 3, T(4), &(5, _), n @ D))",
                ),
                (
                    "`(2)` widened to `_`",
                    "matches!(a, (a::B, &1, _, C, m @ 3, T(4), &(5, _), n @ D))",
                ),
                (
                    "`C` widened to `_`",
                    "matches!(a, (a::B, &1, (2), _, m @ 3, T(4), &(5, _), n @ D))",
                ),
                (
                    "`3` widened to `_`",
                    "matches!(a, (a::B, &1, (2), C, m @ _, T(4), &(5, _), n @ D))",
                ),
                (
                    "`4` widened to `_`",
                    "matches!(a, (a::B, &1, (2), C, m @ 3, T(_), &(5, _), n @ D))",
                ),
                (
                    "`5` widened to `_`",
                    "matches!(a, (a::B, &1, (2), C, m @ 3, T(4), &(_, _), n @ D))",
                ),
                (
                    "`D` widened to `_`",
                    "matches!(a, (a::B, &1, (2), C, m @ 3, T(4), &(5, _), n @ _))",
                ),
            ],
        ),
        // The length of a slice, unless it has none.
        (
            "matches!(a, ([], [b], [c, ], [d, ..], [r @ .., e]))",
            &[
                (
                    "`[]` widened to let more follow",
                    "matches!(a, ([ ..], [b], [c, ], [d, ..], [r @ .., e]))",
                ),
                (
                    "`[b]` widened to let more follow",
                    "matches!(a, ([], [b, ..], [c, ], [d, ..], [r @ .., e]))",
                ),
                (
                    "`[c, ]` widened to let more follow",
                    "matches!(a, ([], [b], [c,  ..], [d, ..], [r @ .., e]))",
                ),
            ],
        ),
        (
            "matches!(a, [b, [c]])",
            &[
                (
                    "`[b, [c]]` widened to let more follow",
                    "matches!(a, [b, [c], ..])",
                ),
                (
                    "`[c]` widened to let more follow",
                    "matches!(a, [b, [c, ..]])",
                ),
            ],
        ),
        // A comment ends with its line.
        (
            "matches!(a, [\n b // B\n])",
            &[(
                "`[ b // B ]` widened to let more follow",
                "matches!(a, [\n b // B\n, ..])",
            )],
        ),
    ] {
        let found = changes(&format!("fn f() {{ {body} }}"));
        let found: Vec<_> = found
            .iter()
            .map(|(what, text)| (what.as_str(), text.as_str()))
            .collect();
        assert_eq!(found, expected, "{body}");
    }
}

#[test]
fn a_comparison_alone_in_a_closure_is_taken_to_hold() {
    for operator in ["==", "!=", "<", "<=", ">", ">="] {
        assert_eq!(
            changes(&format!("fn f() {{ l.any(|p| p {operator} q) }}")),
            [(format!("`p {operator} q` taken to hold"), "true".to_owned())]
        );
    }
}

#[test]
fn conditions_in_each_part_of_an_expression_are_found() {
    for body in [
        "if a && b { x() }",
        "if let S(n) = f(a && b) { x() }",
        "if let S(n) = o && f(a && b) { x() }",
        "if let S(n) = o { f(a && b) }",
        "if let S(n) = o { x() } else { f(a && b) }",
        "if let S(n) = o { x() } else if let T(n) = p { f(a && b) }",
        "while a && b { x() }",
        "while let S(n) = f(a && b) { x() }",
        "while let S(n) = o { f(a && b) }",
        "match f(a && b) { n => x() }",
        "match o { n => a && b }",
        "match o { n if f(a && b) => x() }",
        "matches!(f(a && b), S(_))",
        "matches!(o, n if f(a && b))",
        "l.map(|p| a && b)",
        "let S(n) = f(a && b) else { return };",
        "let S(n) = o else { return f(a && b) };",
        "fn g() { a && b }",
        "for n in l { println!(\"{}\", a && b) }",
    ] {
        let found: Vec<String> = changes(&format!("fn f() {{ {body} }}"))
            .into_iter()
            .map(|(what, _)| what)
            .filter(|what| what.ends_with("taken out"))
            .filter(|what| what.starts_with("`a") || what.starts_with("`b"))
            .collect();
        assert_eq!(found, ["`a` taken out", "`b` taken out"], "{body}");
    }
}

#[test]
fn functions_are_the_changed_ones_and_not_the_tests() {
    let source = "fn first(a: bool) -> bool {\n    a && true\n}\n\
                  /// The second.\nfn second(a: bool) -> bool {\n    a && true\n}\n\
                  struct S;\nimpl S {\n    fn third(a: bool) -> bool { a && true }\n}\n\
                  trait T {\n    fn none();\n    fn fourth(a: bool) -> bool { a && true }\n}\n\
                  mod m {\n    fn fifth(a: bool) -> bool { a && true }\n}\n\
                  #[test]\nfn a_test() {\n    assert!(true && true);\n}\n\
                  #[cfg(test)]\nfn of_tests(a: bool) -> bool { a && true }\n\
                  #[cfg(test)]\nmod tests {\n    fn inner(a: bool) -> bool { a && true }\n}\n\
                  #[other(test)]\nfn sixth(a: bool) -> bool { a && true }\n\
                  #[cfg(unix)]\nfn seventh(a: bool) -> bool { a && true }\n\
                  const EIGHTH: F = |a| a && true;\nstatic NINTH: F = |a| a && true;\n\
                  impl S {\n    const TENTH: F = |a| a && true;\n}\n\
                  trait U {\n    const NONE: F;\n    const LAST: F = |a| a && true;\n}\n\
                  #[cfg(test)]\nconst OF_TESTS: F = |a| a && true;\n\
                  #[cfg(test)]\nstatic OF_TESTS_TOO: F = |a| a && true;\n\
                  #[cfg(test)]\nimpl S {\n    fn inner(a: bool) -> bool { a && true }\n}\n\
                  #[cfg(test)]\ntrait V {\n    fn inner(a: bool) -> bool { a && true }\n}\n\
                  impl S {\n    #[cfg(test)]\n    fn inner(a: bool) -> bool { a && true }\n}\n";
    let functions = |hunks: Option<&[Hunk]>| {
        let mut plan = Plan::default();
        plan.add("a.rs", source, hunks).unwrap();
        let names: Vec<_> = plan.changes.into_iter().map(|c| c.function).collect();
        let mut once = names.clone();
        once.dedup();
        assert_eq!(names.len(), 2 * once.len());
        once
    };
    let all = [
        "first", "second", "third", "fourth", "fifth", "sixth", "seventh", "EIGHTH", "NINTH",
        "TENTH", "LAST",
    ];
    assert_eq!(functions(None), all);
    assert_eq!(functions(Some(&[])), [""; 0]);
    // Lines 1 to 3 are the first function's; 4, its comment, begins the second.
    assert_eq!(functions(Some(&[(3, 1)])), ["first"]);
    assert_eq!(functions(Some(&[(4, 1)])), ["second"]);
    assert_eq!(functions(Some(&[(3, 2)])), ["first", "second"]);
    // Lines taken out after line 2 were the function's; after line 3, not.
    assert_eq!(functions(Some(&[(2, 0)])), ["first"]);
    assert_eq!(functions(Some(&[(1, 0)])), ["first"]);
    assert_eq!(functions(Some(&[(3, 0)])), [""; 0]);
    let diff = "diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n\
                @@ -1 +2 @@ fn f() {\n-a\n+b\n@@ -7,2 +8,0 @@\n-a\n-b\n@@ -9,0 +9,3 @@\n+a\n";
    assert_eq!(hunks(diff), [(2, 1), (8, 0), (9, 3)]);
}

#[test]
fn a_macro_the_run_cannot_read_is_named_if_it_may_hold_a_condition() {
    for (tokens, left) in [
        ("a => b && c", true),
        ("a => { b || c }", true),
        ("a => if b { c }", true),
        ("a => match b { c => d }", true),
        ("a => matches!(b, C)", true),
        ("a => b & c | d", false),
        ("a => b == c", false),
        ("a => \"b && c\"", false),
    ] {
        let mut plan = Plan::default();
        let source = format!("\nfn f() {{ m! {{ {tokens} }} }}");
        plan.add("a.rs", &source, None).unwrap();
        assert!(plan.changes.is_empty());
        let line = format!("a.rs:2 `f`: `m! {{ {tokens} }}`, the arguments of a macro");
        assert_eq!(
            plan.left,
            if left { vec![line] } else { vec![] },
            "{tokens}"
        );
    }
    // Outside a function too, but for what is a test's or not changed.
    let source = "macro_rules! m {\n    ($a:expr) => { $a && b };\n}\nm! { a => b }\n\
                  m! { a => b || c }\nimpl S {\n    m! { a => b || c }\n}\n\
                  #[cfg(test)]\nm! { a => b || c }\ntrait T {\n    m! { a => b || c }\n}\n";
    let left = |hunks: Option<&[Hunk]>| {
        let mut plan = Plan::default();
        plan.add("a.rs", source, hunks).unwrap();
        plan.left
    };
    let used = "`m! { a => b || c }`, a macro outside a function";
    assert_eq!(
        left(None),
        [
            "a.rs:1 `m`: `macro_rules! m { ($a:expr) => { $a && b }; }`, a macro outside a function"
                .to_owned(),
            format!("a.rs:5 `m`: {used}"),
            format!("a.rs:7 `m`: {used}"),
            format!("a.rs:12 `m`: {used}"),
        ]
    );
    assert_eq!(left(Some(&[(4, 2)])), [format!("a.rs:5 `m`: {used}")]);
}

#[test]
fn the_tests_of_a_file_are_those_of_its_module_that_a_plain_run_runs() {
    let all = "a::one: test\na::two: test\nb::three: test\nfour: test\nfive: bench\n";
    let of = |path: &str| {
        let files = [(path.to_owned(), String::new())];
        tests_of(&files, all, "a::two: test\n")
    };
    assert_eq!(of("tests/repository/a.rs"), ["a::one"]);
    assert_eq!(of("tests/repository/b.rs"), ["b::three"]);
    assert_eq!(of(CRATE), ["four"]);
}

/// Each file gets its own changes alone, and the crate's file the function
/// that chooses one.
#[test]
fn each_file_is_written_with_its_own_changes() {
    let mut plan = Plan::default();
    plan.add(CRATE, "fn f() { a && b }", None).unwrap();
    plan.add("a.rs", "fn g() { let B = c; }", None).unwrap();
    plan.add("b.rs", "fn h() { c || d }\n// end", None).unwrap();
    let text = |file: usize, refused: &Refused| written(&plan, file, refused).0;
    let mut refused = Refused::default();
    let first =
        "fn f() { (match crate::taken_out(0) {\n1 => (b\n),\n2 => (a\n),\n_ => (a && b\n)}) }";
    assert_eq!(text(0, &refused), format!("{first}{CHOOSER}"));
    // A `let` with nothing to take out of its pattern stays as it is.
    assert_eq!(text(1, &refused), plan.files[1].1);
    let number = plan.sites.len() - 1;
    assert_eq!(
        text(2, &refused),
        format!(
            "fn h() {{ (match crate::taken_out({number}) {{\n3 => (d\n),\n4 => (c\n),\n_ => (c || d\n)}}) }}\n// end"
        )
    );
    refused.changes.insert(0, "E0000".to_owned());
    assert_eq!(
        text(0, &refused),
        format!("{}{CHOOSER}", first.replace("\n1 => (b\n),", ""))
    );
    refused.sites.insert(number, "E0000".to_owned());
    assert_eq!(text(2, &refused), plan.files[2].1);
}

/// A change that is no Rust is the run's own fault, not one to list as refused.
#[test]
fn a_change_that_does_not_parse_stops_the_run() {
    let mut plan = Plan::default();
    plan.add("a.rs", "fn f() { a && b }", None).unwrap();
    plan.changes[0].text = "]".to_owned();
    let nowhere = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("break-conditions-nowhere-{}", std::process::id()));
    let _remove = crate::Scratch::new(&nowhere);
    let why = built(&nowhere, &nowhere, &plan).map(|_| ()).unwrap_err();
    assert!(why.starts_with("a.rs as the run writes it: "), "{why}");
    assert!(!nowhere.join("a.rs").exists());
}

/// The smallest part that holds an error's place is refused: its primary
/// place before another, and where a macro was called for what is in one.
#[test]
fn an_error_refuses_the_smallest_part_that_holds_it() {
    let part = |range: Range<usize>, site: usize, change: Option<usize>| Written {
        range,
        site,
        change,
    };
    let parts = BTreeMap::from([(
        "a.rs".to_owned(),
        vec![
            part(10..90, 0, None),
            part(20..40, 0, Some(7)),
            part(50..80, 1, None),
            part(60..70, 1, Some(8)),
        ],
    )]);
    let at = |file: &str, start: usize, end: usize| {
        serde_json::json!({
            "file_name": file, "byte_start": start, "byte_end": end, "expansion": null,
        })
    };
    let mark = |mut place: Value, name: &str, value: Value| {
        place[name] = value;
        place
    };
    let primary = |place: Value| mark(place, "is_primary", true.into());
    let inside = |outer: Value| {
        mark(
            at("std.rs", 1, 2),
            "expansion",
            serde_json::json!({"span": outer}),
        )
    };
    for (spans, changes, sites) in [
        (vec![primary(at("a.rs", 60, 70))], &[8][..], &[][..]),
        (vec![primary(at("a.rs", 59, 70))], &[], &[1]),
        (vec![primary(at("a.rs", 60, 71))], &[], &[1]),
        (vec![primary(at("a.rs", 41, 42))], &[], &[0]),
        (
            vec![at("a.rs", 25, 26), primary(at("a.rs", 61, 62))],
            &[8],
            &[],
        ),
        (
            vec![at("a.rs", 25, 26), primary(at("a.rs", 1, 2))],
            &[7],
            &[],
        ),
        (
            vec![at("a.rs", 25, 26), primary(at("a.rs", 41, 42))],
            &[7],
            &[],
        ),
        (
            vec![at("a.rs", 11, 12), primary(at("a.rs", 51, 52))],
            &[],
            &[1],
        ),
        (vec![primary(inside(inside(at("a.rs", 25, 26))))], &[7], &[]),
        (vec![primary(at("b.rs", 25, 26))], &[], &[]),
        (vec![], &[], &[]),
    ] {
        let mut refused = Refused::default();
        let error = serde_json::json!({"code": {"code": "E0001"}, "spans": spans});
        assert_eq!(
            refuse(&error, &parts, &mut refused),
            !(changes.is_empty() && sites.is_empty()),
            "{error}"
        );
        assert!(refused.changes.keys().eq(changes), "{error}");
        assert!(refused.sites.keys().eq(sites), "{error}");
        let codes = refused.changes.values().chain(refused.sites.values());
        assert!(codes.into_iter().all(|code| code == "E0001"));
    }
}

#[test]
fn quick_tests_share_a_run_and_slow_ones_have_their_own() {
    let test = |name: &str, takes: u64| Test {
        name: name.to_owned(),
        reaches: BTreeSet::new(),
        takes: Duration::from_millis(takes),
    };
    let of = |tests: &[Test]| -> Vec<Vec<String>> {
        let made = runs(&tests.iter().collect::<Vec<_>>());
        let names = |run: &Vec<&Test>| run.iter().map(|test| test.name.clone()).collect();
        made.iter().map(names).collect()
    };
    let tests = [test("d", 900), test("b", 299), test("c", 300), test("a", 1)];
    assert_eq!(of(&tests), [vec!["a", "b"], vec!["c"], vec!["d"]]);
    assert_eq!(of(&tests[..1]), [["d"]]);
    assert_eq!(of(&[]), Vec::<Vec<String>>::new());
}

/// A run past its time fails, and nothing in its process group runs on.
#[test]
fn a_run_without_an_end_is_ended_with_what_it_started() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("break-conditions-end-{}", std::process::id()));
    let _remove = crate::Scratch::new(&scratch);
    let program = scratch.join("program");
    let run = |text: &str| {
        put(&program, format!("#!/bin/sh\n{text}\n").as_bytes()).unwrap();
        std::fs::set_permissions(&program, PermissionsExt::from_mode(0o755)).unwrap();
        let second = Duration::from_secs(1);
        passes(&program, &scratch, &["a"], 7, None, second)
    };
    assert!(run(
        r#"[ "$*" = "--exact --test-threads=1 a" ] && [ "$RSSIG_TAKEN_OUT" = 7 ]"#
    ));
    assert!(!run("exit 1"));
    // One that waits uses no processor time.
    assert!(!run("exec sleep 30"));
    let inside = Command::new("sh")
        .args(["-c", "ulimit -t 1; exec sh -c \"$0\" true"])
        .arg(bounded(Duration::from_secs(9), std::process::id()))
        .status();
    assert!(inside.unwrap().success());
    let endless = "while :; do :; done";
    let pipe = scratch.join("pipe");
    assert!(
        Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success()
    );
    for (beside, then) in [
        (endless, endless),
        ("exec sleep 300", endless),
        // A run that ends by itself leaves nothing either.
        ("exec sleep 300", "exit 1"),
    ] {
        // Each process of the run holds the pipe open until it is gone.
        let (sent, ended) = std::sync::mpsc::channel();
        let read = pipe.clone();
        std::thread::spawn(move || sent.send(std::fs::read(read).is_ok()));
        let held = std::fs::File::options().write(true).open(&pipe).unwrap();
        assert!(!run(&format!("exec > pipe; ({beside}) & {then}")));
        drop(held);
        let minute = Duration::from_secs(60);
        assert_eq!(ended.recv_timeout(minute), Ok(true), "{beside}");
    }
    // What leaves the group that is killed ends by its processor time.
    let left = Command::new("sh")
        .args(["-c", &bounded(Duration::ZERO, std::process::id())])
        .args(["sh", "-c", endless])
        .status();
    assert!(!left.unwrap().success());
    // And a run whose own is stopped, here a process that stands for it.
    let mut own = Command::new("sleep").arg("300").spawn().unwrap();
    let mut under_way = Command::new("sh")
        .args(["-c", &bounded(Duration::from_secs(9), own.id())])
        .args(["sleep", "300"])
        .process_group(0)
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert!(under_way.try_wait().unwrap().is_none());
    own.kill().unwrap();
    own.wait().unwrap();
    let waited = Instant::now();
    while under_way.try_wait().unwrap().is_none() && waited.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let ended = under_way.try_wait().unwrap().is_some();
    let _ = under_way.kill();
    assert!(ended);
}

/// What an earlier run left in the copy goes, a link is made again and never
/// written through, and what the checkout ignores stays out.
#[test]
fn the_copy_holds_the_files_of_the_checkout_and_nothing_else() {
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("break-conditions-copy-{}", std::process::id()));
    let _remove = crate::Scratch::new(&scratch);
    let (root, tree) = (scratch.join("checkout"), scratch.join("tree"));
    let link = |to: &str, at: PathBuf| std::os::unix::fs::symlink(to, at).unwrap();
    a_checkout(&root);
    put(&root.join("inner/a.txt"), b"in").unwrap();
    git(&root.join("inner"), &["init", "--quiet"]).unwrap();
    std::fs::remove_file(root.join("src/lib.rs")).unwrap();
    link("list.txt", root.join("link"));
    // From an earlier run: a link where a file is now, a file and a directory
    // the checkout does not have.
    put(&scratch.join("outside"), b"outside").unwrap();
    put(&tree.join("old/stale"), b"").unwrap();
    put(&tree.join("stale"), b"").unwrap();
    link("../outside", tree.join("list.txt"));
    // And a file where a link is now.
    put(&tree.join("link"), b"").unwrap();
    let build = root.join("built");
    put(&build.join("debug/program"), b"").unwrap();
    let later = BTreeSet::from([PathBuf::from(CRATE)]);
    copy(&root, &tree, &later, &build).unwrap();
    let listed = git(&tree, &["ls-files"]).unwrap();
    let expected = [
        ".gitignore",
        "Cargo.lock",
        "Cargo.toml",
        "held",
        "lines.txt",
        "link",
        "list.txt",
        "src/main.rs",
        CRATE,
        "tests/repository/check.rs",
        "tests/repository/other.rs",
    ];
    assert_eq!(listed.lines().collect::<Vec<_>>(), expected);
    assert!(!tree.join("old").exists());
    assert_eq!(std::fs::read(scratch.join("outside")).unwrap(), b"outside");
    assert_eq!(std::fs::read(tree.join("list.txt")).unwrap(), b"ab");
    let to = std::fs::read_link(tree.join("link")).unwrap();
    assert_eq!(to, Path::new("list.txt"));
    // A file that is the same is not written again, so Cargo finds it fresh.
    let old = std::time::SystemTime::UNIX_EPOCH;
    let file = std::fs::File::options()
        .write(true)
        .open(tree.join("Cargo.toml"));
    file.unwrap().set_modified(old).unwrap();
    // What the last run wrote is not what git holds, as in the first run.
    put(&tree.join(CRATE), b"changed").unwrap();
    copy(&root, &tree, &later, &scratch).unwrap();
    assert_eq!(std::fs::read(tree.join(CRATE)).unwrap(), b"changed");
    let held = std::fs::metadata(tree.join("Cargo.toml")).unwrap();
    assert_eq!(held.modified().unwrap(), old);
    let staged = git(&tree, &["show", &format!(":{CRATE}")]).unwrap();
    assert_eq!(staged, std::fs::read_to_string(root.join(CRATE)).unwrap());
    assert!(tree.join("built/debug/program").exists());
}

/// The test that fails is found by running it by itself, but once where it
/// already did.
#[test]
fn the_first_to_fail_is_run_by_itself_once() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("break-conditions-first-{}", std::process::id()));
    let _remove = crate::Scratch::new(&scratch);
    let program = scratch.join("program");
    let text = b"#!/bin/sh\necho \"$*\" >> ran\ncase \"$*\" in *b*) exit 1;; esac\n";
    put(&program, text).unwrap();
    std::fs::set_permissions(&program, PermissionsExt::from_mode(0o755)).unwrap();
    let first = |tests: &[(&str, u64)]| {
        let tests: Vec<Test> = tests
            .iter()
            .map(|(name, takes)| Test {
                name: (*name).to_owned(),
                reaches: BTreeSet::new(),
                takes: Duration::from_millis(*takes),
            })
            .collect();
        let _ = std::fs::remove_file(scratch.join("ran"));
        let long = Duration::from_secs(60);
        let first = first_to_fail(
            &program,
            &scratch,
            &tests.iter().collect::<Vec<_>>(),
            1,
            long,
        );
        let ran = std::fs::read_to_string(scratch.join("ran")).unwrap_or_default();
        let ran = ran
            .lines()
            .map(|line| line.rsplit("=1 ").next().unwrap().to_owned());
        (first.map(|test| test.name.clone()), ran.collect::<Vec<_>>())
    };
    let b = || Some("b".to_owned());
    let quick = [("a", 1), ("b", 2), ("c", 3)];
    assert_eq!(
        first(&quick),
        (b(), ["a b c", "a", "b"].map(str::to_owned).to_vec())
    );
    let slow = [("a", 900), ("b", 901)];
    assert_eq!(first(&slow), (b(), ["a", "b"].map(str::to_owned).to_vec()));
    assert_eq!(first(&slow[..1]), (None, vec!["a".to_owned()]));
}

/// A test's git finds no repository around the copy, whether or not the copy is
/// there, and finds the copy's own.
#[test]
fn a_run_reaches_no_repository_around_the_copy() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("break-conditions-around-{}", std::process::id()));
    let _remove = crate::Scratch::new(&scratch);
    let program = scratch.join("program");
    put(&program, b"#!/bin/sh\ncd ./$4 && git rev-parse\n").unwrap();
    std::fs::set_permissions(&program, PermissionsExt::from_mode(0o755)).unwrap();
    let tree = scratch.join("tree");
    put(&tree.join("inside/file"), b"").unwrap();
    put(&scratch.join("target/tmp/file"), b"").unwrap();
    git(&scratch, &["init", "--quiet"]).unwrap();
    let long = Duration::from_secs(60);
    let finds = |place: &str| passes(&program, &tree, &["a", place], 0, None, long);
    assert!(!finds("inside") && !finds("../target/tmp"));
    git(&tree, &["init", "--quiet"]).unwrap();
    assert!(finds("inside") && !finds("../target/tmp"));
    // Nor one the caller's variables name, as in a git hook.
    if std::env::var_os("GIT_DIR").is_none() {
        let mut again = Command::new(std::env::current_exe().unwrap());
        again.args([
            "--exact",
            "break_conditions::a_run_reaches_no_repository_around_the_copy",
        ]);
        let around = scratch.join(".git");
        again.envs(OF_A_REPOSITORY.map(|variable| (variable, &around)));
        output(&mut again).unwrap();
    }
}

/// A checkout of a package whose main is what is committed: two checks, one of
/// them empty until a test writes it.
fn a_checkout(root: &Path) {
    let write = |name: &str, text: &str| put(&root.join(name), text.as_bytes()).unwrap();
    write(
        "Cargo.toml",
        "[package]\nname = \"checks\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
         autotests = false\n[workspace]\n[[test]]\nname = \"repository\"\n\
         path = \"tests/repository.rs\"\n",
    );
    write(
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"checks\"\nversion = \"0.0.0\"\n",
    );
    write("src/lib.rs", "");
    write("src/main.rs", "fn main() {}");
    write("list.txt", "ab");
    write("lines.txt", "ab\n\n");
    write(".gitignore", "/ignored\n/held\n");
    write("ignored", "");
    write("held", "");
    write(
        CRATE,
        "#[path = \"repository/check.rs\"]\nmod check;\n#[path = \"repository/other.rs\"]\nmod other;\n",
    );
    write(
        "tests/repository/other.rs",
        "fn alone(a: bool) -> bool {\n    a && true\n}\n",
    );
    write("tests/repository/check.rs", "");
    // Without the hooks and the ignored names of whoever runs the tests.
    git(root, &["init", "--quiet", "--template="]).unwrap();
    git(root, &["config", "core.hooksPath", "/dev/null"]).unwrap();
    git(root, &["config", "core.excludesFile", "/dev/null"]).unwrap();
    git(root, &["add", "--all"]).unwrap();
    git(root, &["add", "--force", "held"]).unwrap();
    let author = ["-c", "user.name=a", "-c", "user.email=a@localhost"];
    let commit = ["-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "a"];
    git(root, &[&author[..], &commit].concat()).unwrap();
    git(root, &["update-ref", "refs/remotes/origin/main", "HEAD"]).unwrap();
}

/// The check of [`a_checkout`]. `ends` does not end when its second condition
/// always holds, `adds` gives a closure of another type at each place it is
/// written, and a constant function calls no other to learn what is taken out.
const A_CHECK: &str = r#"
fn short(text: &str) -> bool {
    text.len() < 9 && text.starts_with('a') && text.is_ascii()
}
fn kind(text: &str) -> u8 {
    match text {
        "a" => 1,
        "b" => 2,
        "c" => 3,
        _ => 0,
    }
}
fn all(value: Option<u8>) -> u8 {
    match value {
        Some(1) => 1,
        Some(n) => n,
        None => 0,
    }
}
fn ends(mut left: u8) -> u8 {
    loop {
        if left == 0 {
            return left;
        }
        left -= 1;
        left = left.max(0);
        if left == 200 {
            left = 199;
        }
    }
}
fn paired(pair: (bool, u8)) -> u8 {
    let (true, mut n) = pair else { return 0 };
    n += 1;
    n
}
fn adds(value: Option<u8>, one: u8) -> u8 {
    let add = match value {
        Some(1) | None => move |n: u8| n + one,
        _ => return 0,
    };
    add(1)
}
const fn fixed(a: bool, b: bool) -> bool {
    a && b
}
fn otherwise(value: Option<(bool, u8)>, other: Option<(bool, u8)>) -> u8 {
    if let Some((true, n)) = value {
        n
    } else if let Some((true, n)) = other {
        n
    } else {
        0
    }
}
fn read_alone(a: bool, b: bool) -> bool {
    a && b
}
fn unused(a: bool, b: bool) -> bool {
    a || b
}
fn listed(line: &str) -> bool {
    line.starts_with('a') && line.ends_with('c')
}
fn short_list(path: &std::path::Path) -> bool {
    if !path.is_file() {
        return true;
    }
    std::fs::read_to_string(path).unwrap().len() < 9
}
fn allowed(line: &str) -> bool {
    line.is_empty() || line.starts_with('a')
}
fn known(line: &str) -> bool {
    line.is_empty() || line.starts_with('a')
}
fn lines() -> String {
    let lines = concat!(env!("CARGO_MANIFEST_DIR"), "/lines.txt");
    std::fs::read_to_string(lines).unwrap_or_default()
}

#[test]
fn on_its_own() {
    assert!(short("a") && !short("b") && !short("a23456789"));
    assert_eq!((kind("a"), kind("z")), (1, 0));
    assert_eq!((all(Some(1)), all(Some(2)), all(None)), (1, 2, 0));
    assert_eq!(ends(3), 0);
    assert_eq!((paired((true, 1)), paired((false, 1))), (2, 0));
    assert_eq!(adds(None, 1), 2);
    assert_eq!(otherwise(None, Some((true, 2))), 2);
    assert_eq!(otherwise(None, Some((false, 2))), 0);
    assert!(fixed(true, true));
}

#[test]
fn of_nothing() {}

#[test]
fn on_the_checkout() {
    assert!(!read_alone(true, false) && !read_alone(false, true));
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/list.txt");
    assert_eq!(kind(&std::fs::read_to_string(root).unwrap()[1..]), 2);
}

#[test]
fn passes_without_the_checkout() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/list.txt");
    let list = std::fs::read_to_string(root).unwrap_or_default();
    assert!(!list.lines().any(listed));
    assert!(short_list(root.as_ref()));
    assert!(crate::second(true, false) && crate::second(false, true));
}

#[test]
fn the_first_line() {
    let first = lines().lines().next().unwrap_or("").to_owned();
    assert!(allowed(&first) && known(&first));
}

#[test]
fn every_line() {
    assert!(lines().lines().all(allowed));
}

#[test]
fn a_line_of_its_own() {
    // After the first line's test, which fails too, but only by itself.
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(known("") && known("a") && !known("b"));
}
"#;

/// What the run says of [`A_CHECK`].
const EXPECTED: &str = r#"break-conditions: tests/repository.rs, tests/repository/check.rs
34 changes tried on 7 tests; 15 caught, 2 more refused by the compiler as a match that lacks an arm

no test fails without (9):
  tests/repository/check.rs:3 `short`: `text.is_ascii()` taken out
  tests/repository/check.rs:9 `kind`: `"c"` taken out, an arm
  tests/repository/check.rs:15 `all`: `Some(1)` taken out, an arm
  tests/repository/check.rs:27 `ends`: `left == 200` taken not to hold
  tests/repository/check.rs:48 `otherwise`: `let Some((true, n)) = value` taken not to hold
  tests/repository/check.rs:48 `otherwise`: `true` widened to `_`
  tests/repository/check.rs:63 `listed`: `line.starts_with('a')` taken out
  tests/repository/check.rs:66 `short_list`: `!path.is_file()` taken to hold
  tests/repository/check.rs:66 `short_list`: `!path.is_file()` taken not to hold

only a test that reads the checkout fails without (6):
  tests/repository/check.rs:8 `kind`: `"b"` taken out, an arm
  tests/repository/check.rs:57 `read_alone`: `a` taken out
  tests/repository/check.rs:57 `read_alone`: `b` taken out
  tests/repository/check.rs:63 `listed`: `line.ends_with('c')` taken out
  tests/repository/check.rs:72 `allowed`: `line.is_empty()` taken out
  tests/repository/check.rs:72 `allowed`: `line.starts_with('a')` taken out

no test of the file reaches (4):
  tests/repository.rs:13 `second`: `a` taken out
  tests/repository.rs:13 `second`: `b` taken out
  tests/repository/check.rs:60 `unused`: `a` taken out
  tests/repository/check.rs:60 `unused`: `b` taken out

not tried (5):
  tests/repository/check.rs:39 `adds`: `Some(1)` taken out of the pattern (E0308)
  tests/repository/check.rs:39 `adds`: `None` taken out of the pattern (E0308)
  tests/repository/check.rs:39 `adds`: `1` widened to `_` (E0308)
  tests/repository/check.rs:45 `fixed`: `a` taken out (E0015)
  tests/repository/check.rs:45 `fixed`: `b` taken out (E0015)
"#;

/// What the branch adds to the crate's own file.
const AT_THE_ROOT: &str = "fn first(a: bool, b: bool) -> bool {\n    a || b\n}\n\
     #[test]\nfn of_the_first() {\n    assert!(first(true, false) && first(false, true));\n}\n\
     fn second(a: bool, b: bool) -> bool {\n    a || b\n}\n";

/// The function the tests below reach: one that fails beside another run of
/// itself, one that does so only with no checkout to read, and two of which the
/// later fails after the other.
const UNSTEADY: &str = r#"
fn either(a: bool, b: bool) -> bool {
    a || b
}
"#;
const BESIDE_ITSELF: &str = r#"
#[test]
fn with_one_directory() {
    assert!(either(true, false));
    let held = concat!(env!("CARGO_MANIFEST_DIR"), "/../held");
    std::fs::create_dir(held).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(100));
    std::fs::remove_dir(held).unwrap();
}
"#;
const BESIDE_ITSELF_ALONE: &str = r#"
#[test]
fn with_no_list() {
    assert!(either(true, false));
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    if !root.join("list.txt").exists() {
        std::fs::create_dir(root.with_file_name("held")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        std::fs::remove_dir(root.with_file_name("held")).unwrap();
    }
}
"#;
const AFTER_ANOTHER: &str = r#"
static RAN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[test]
fn one() {
    assert!(either(true, false) && !RAN.swap(true, std::sync::atomic::Ordering::Relaxed));
}
#[test]
fn two() {
    one();
}
"#;

#[test]
fn a_run_lists_what_no_test_fails_without() {
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("break-conditions-test-{}", std::process::id()));
    let _remove = crate::Scratch::new(&scratch);
    let (root, work) = (scratch.join("checkout"), scratch.join("work"));
    a_checkout(&root);
    let run = |check: Option<&str>| run(&root, &work, check, Duration::from_secs(3));
    assert_eq!(
        run(None).unwrap(),
        "break-conditions: no repository check differs from main\n"
    );
    // A check named is broken whole, one that is main's too. It is the first
    // run, so nothing an earlier one wrote is in the copy.
    assert_eq!(
        run(Some("tests/repository/other.rs")).unwrap(),
        "break-conditions: tests/repository/other.rs\n2 changes tried on 0 tests; 0 caught, \
         0 more refused by the compiler as a match that lacks an arm\n\n\
         no test of the file reaches (2):\n\
         \x20 tests/repository/other.rs:2 `alone`: `a` taken out\n\
         \x20 tests/repository/other.rs:2 `alone`: `true` taken out\n"
    );
    let check = "tests/repository/check.rs";
    put(&root.join(check), A_CHECK.as_bytes()).unwrap();
    let mut top = std::fs::read_to_string(root.join(CRATE)).unwrap();
    top.push_str(AT_THE_ROOT);
    put(&root.join(CRATE), top.as_bytes()).unwrap();
    let report = run(None).unwrap();
    assert_eq!(report, EXPECTED, "{report}");
    // The checkout is as it was, and the copy holds what git does not ignore.
    assert_eq!(std::fs::read_to_string(root.join(check)).unwrap(), A_CHECK);
    let status = git(&root, &["status", "--porcelain", "--ignored"]).unwrap();
    let changed = " M tests/repository.rs\n M tests/repository/check.rs\n!! ignored\n";
    assert_eq!(status, changed);
    assert!(work.join("tree/list.txt").exists() && !work.join("tree/ignored").exists());

    assert_eq!(planned(&root, Some(CRATE)).unwrap().changes.len(), 4);
    let plan = planned(&root, Some("./tests/./repository//other.rs")).unwrap();
    assert_eq!(plan.files[0].0, "tests/repository/other.rs");

    // A test that fails before anything is taken out stops the run.
    put(&root.join("list.txt"), b"ac").unwrap();
    assert_eq!(
        run(None).unwrap_err(),
        "check::on_the_checkout fails with nothing taken out"
    );
    let named = |check: &str| run(Some(check)).unwrap_err();
    assert_eq!(named("src/lib.rs"), "src/lib.rs is no repository check");
    // So does what Cargo itself refuses, and git.
    std::fs::remove_file(root.join("Cargo.lock")).unwrap();
    let refused = named(check);
    assert!(
        refused.starts_with("the copy does not compile"),
        "{refused}"
    );
    git(&root, &["update-ref", "-d", "refs/remotes/origin/main"]).unwrap();
    let refused = run(None).unwrap_err();
    assert!(refused.contains("origin/main"), "{refused}");
}

/// They would seem to catch changes they do not.
#[test]
fn tests_that_fail_as_the_run_runs_them_stop_it() {
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("break-conditions-steady-{}", std::process::id()));
    let _remove = crate::Scratch::new(&scratch);
    let (root, work) = (scratch.join("checkout"), scratch.join("work"));
    a_checkout(&root);
    let check = "tests/repository/check.rs";
    for (tests, named) in [
        (BESIDE_ITSELF, "check::with_one_directory"),
        (BESIDE_ITSELF_ALONE, "check::with_no_list"),
        (AFTER_ANOTHER, "check::one, check::two"),
    ] {
        put(&root.join(check), format!("{UNSTEADY}{tests}").as_bytes()).unwrap();
        let refused = run(&root, &work, Some(check), Duration::from_secs(3)).unwrap_err();
        let tests = refused.strip_suffix(UNSTEADY_RUN).expect(&refused);
        let mut tests: Vec<&str> = tests.split(", ").collect();
        tests.sort_unstable();
        assert_eq!(tests.join(", "), named);
    }
}
