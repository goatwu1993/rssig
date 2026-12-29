//! The report types agree with `docs/compatibility.md` (DOC-T006).
//!
//! Three of its conventions are mechanical, so they are read from the source rather
//! than trusted to review: every public struct in `engine/src/domain.rs` is
//! `#[non_exhaustive]` (LIB-T014), every unit-only enum in `engine/src/domain.rs` (a
//! vocabulary), and every enum serde tags by a member (its variant names are
//! one), is `#[non_exhaustive]` and listed in the document's
//! "Vocabularies" table, and every `Option` field that still serializes as
//! `null` is listed, with an open task, in its "Serialized as null today"
//! table. The source is parsed with `syn`, never matched with a pattern, so a
//! comment or a string that names an attribute is not one.

use std::{collections::BTreeSet, path::Path};
use syn::{Attribute, Fields, Item, Type, Visibility};

/// The report types, relative to the repository root.
pub const DOMAIN: &str = "engine/src/domain.rs";
/// The compatibility conventions, relative to the repository root.
pub const DOCUMENT: &str = "docs/compatibility.md";
/// The heading of the vocabulary table in [`DOCUMENT`].
const VOCABULARIES: &str = "## Vocabularies";
/// The heading of the table of fields still serialized as `null`.
const NULL_FIELDS: &str = "### Serialized as null today";

/// What the report types declare, as the two checks read it.
#[derive(Debug, Default, PartialEq)]
pub struct Domain {
    /// Every public unit-only enum, and every public enum that serde tags by
    /// a member (`#[serde(tag = "..")]`), whose variant names that member
    /// writes: with whether it is `#[non_exhaustive]` (the bare attribute; a
    /// `cfg_attr` form is reported, failing closed).
    pub vocabularies: Vec<(String, bool)>,
    /// Every other public enum with a variant that carries data, with
    /// whether it is `#[serde(untagged)]`: one serde tags by the variant's
    /// name as a key would write a vocabulary of variant names that the
    /// first check does not see.
    pub data_enums: Vec<(String, bool)>,
    /// Every `Type.field` of a struct, of any visibility, and every
    /// `Enum::Variant.field` of an enum tagged by a member, whose type is
    /// `Option<..>` and that serializes as `null` when it has no value.
    pub null_fields: BTreeSet<String>,
    /// Every such field that is omitted instead, so a scan that recognizes no
    /// attribute is seen. A field serde never writes is in neither set.
    pub omitted_fields: BTreeSet<String>,
    /// Items the scan cannot judge: an inline module other than the unit
    /// tests (its types would be unread), a type alias, a renaming `use` or
    /// one of `Option`, or a field whose type wraps an `Option` (an `Option`
    /// behind one would not be seen), a public re-export, an item macro, a
    /// tuple struct, an enum that is not public, a data variant that does not
    /// wrap exactly one type without an `Option` (or, of an enum tagged by a
    /// member, that is neither a unit nor one of named fields), and a type serde writes
    /// otherwise than its derive says (a hand-written `Serialize`, or
    /// `serde(into, transparent, remote)`). Both checks fail on any.
    pub unread: Vec<String>,
}

fn has_path(attrs: &[Attribute], name: &str) -> bool {
    attrs.iter().any(|attr| attr.path().is_ident(name))
}

/// Read the value of a nested `name = value` or `name(..)`, if it has one.
fn skip_value(meta: &syn::meta::ParseNestedMeta) -> syn::Result<()> {
    if meta.input.peek(syn::Token![=]) {
        meta.value()?.parse::<syn::Expr>()?;
    } else if meta.input.peek(syn::token::Paren) {
        meta.parse_nested_meta(|inner| skip_value(&inner))?;
    }
    Ok(())
}

/// The names of the top-level keys of the `#[serde(..)]` attributes in
/// `attrs`, with or without values: `untagged`, `rename`, `into`.
fn serde_keys(attrs: &[Attribute]) -> Vec<String> {
    let mut keys = Vec::new();
    for attr in attrs.iter().filter(|attr| attr.path().is_ident("serde")) {
        attr.parse_nested_meta(|meta| {
            if let Some(ident) = meta.path.get_ident() {
                keys.push(ident.to_string());
            }
            skip_value(&meta)
        })
        .expect("a serde attribute parses");
    }
    keys
}

/// Whether `attrs` derive the trait whose last path segment is `name`, in a
/// `derive` or in a `cfg_attr(.., derive(..))`, which derives it when its
/// configuration holds.
fn derives(attrs: &[Attribute], name: &str) -> bool {
    fn listed(meta: &syn::meta::ParseNestedMeta, name: &str, found: &mut bool) -> syn::Result<()> {
        if meta.path.is_ident("derive") {
            meta.parse_nested_meta(|derived| {
                *found |= derived
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == name);
                Ok(())
            })
        } else {
            skip_value(meta)
        }
    }
    let mut found = false;
    for attr in attrs {
        if attr.path().is_ident("derive") {
            attr.parse_nested_meta(|derived| {
                found |= derived
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == name);
                Ok(())
            })
            .expect("a derive attribute parses");
        } else if attr.path().is_ident("cfg_attr") {
            attr.parse_nested_meta(|meta| listed(&meta, name, &mut found))
                .expect("a cfg_attr attribute parses");
        }
    }
    found
}

/// The spellings of `Option::is_none` counted as omitting `None`.
const IS_NONE: [&str; 3] = [
    "Option::is_none",
    "core::option::Option::is_none",
    "std::option::Option::is_none",
];

/// How serde writes an `Option` field that has no value.
#[derive(Debug, PartialEq)]
enum Written {
    /// Left out: `skip_serializing_if` with [`IS_NONE`], or `flatten`, which
    /// writes no member for `None`.
    Omitted,
    /// As `null`: any other attributes, another predicate included.
    Null,
    /// Never: `skip` or `skip_serializing`.
    Never,
}

fn written(attrs: &[Attribute]) -> Written {
    let mut written = Written::Null;
    for attr in attrs.iter().filter(|attr| attr.path().is_ident("serde")) {
        attr.parse_nested_meta(|meta| {
            let is = |name| meta.path.is_ident(name);
            if is("skip") || is("skip_serializing") {
                written = Written::Never;
            } else if is("flatten") && written == Written::Null {
                written = Written::Omitted;
            }
            if meta.input.peek(syn::token::Paren) {
                // A list form such as `rename(serialize = "..")`, or a
                // `skip_serializing_if` written so, which is not the one form
                // counted as omitted: read and judged as `null`.
                meta.parse_nested_meta(|inner| skip_value(&inner))?;
            } else if meta.input.peek(syn::Token![=]) {
                let value = meta.value()?.parse::<syn::Expr>()?;
                let none = matches!(&value, syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(s), .. })
                    if IS_NONE.contains(&s.value().as_str()));
                if is("skip_serializing_if") && none && written == Written::Null {
                    written = Written::Omitted;
                }
            }
            Ok(())
        })
        .expect("a serde attribute parses");
    }
    written
}

fn is_option(ty: &Type) -> bool {
    matches!(ty, Type::Path(path) if path.path.segments.last().is_some_and(|s| s.ident == "Option"))
}

/// The types outside `domain.rs` a report field may name: none of them is,
/// or can be made, an alias of `Option`.
const KNOWN: [&str; 25] = [
    "Option", "String", "Vec", "Box", "Arc", "BTreeMap", "Value", "PathBuf", "bool", "char", "str",
    "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize", "f32",
    "f64",
];

/// The crates a qualified type path may start with and still be judged by
/// its last segment: none of them holds an alias of `Option` named as one of
/// [`KNOWN`] or as a `domain.rs` type.
const ROOTS: [&str; 4] = ["core", "alloc", "std", "serde_json"];

/// Every type path in `ty`, generic arguments included: its last segment, or,
/// for a qualified path that does not start in [`ROOTS`], the whole path, so
/// `crate::util::Value` is not taken for `serde_json::Value`.
fn named_types(ty: &Type) -> Vec<String> {
    struct Find(Vec<String>);
    impl<'ast> syn::visit::Visit<'ast> for Find {
        fn visit_type_path(&mut self, path: &'ast syn::TypePath) {
            let segments = &path.path.segments;
            let rooted = segments.len() == 1 || ROOTS.iter().any(|root| segments[0].ident == root);
            if path.qself.is_some() || !rooted {
                let names: Vec<String> = segments.iter().map(|s| s.ident.to_string()).collect();
                self.0.push(names.join("::"));
            } else if let Some(last) = segments.last() {
                self.0.push(last.ident.to_string());
            }
            syn::visit::visit_type_path(self, path);
        }
    }
    let mut find = Find(Vec::new());
    syn::visit::Visit::visit_type(&mut find, ty);
    find.0
}

/// The types `ty` names that the scan cannot see through: neither declared
/// in `domain.rs` (`declared`), a generic parameter nor one of [`KNOWN`].
fn unknown_types(ty: &Type, declared: &BTreeSet<String>, generics: &syn::Generics) -> Vec<String> {
    named_types(ty)
        .into_iter()
        .filter(|name| {
            !declared.contains(name)
                && !generics.type_params().any(|p| p.ident == name)
                && !KNOWN.contains(&name.as_str())
        })
        .collect()
}

/// The type argument of an `Option<T>`.
fn option_argument(ty: &Type) -> Option<&Type> {
    let Type::Path(path) = ty else { return None };
    let syn::PathArguments::AngleBracketed(arguments) = &path.path.segments.last()?.arguments
    else {
        return None;
    };
    arguments.args.iter().find_map(|argument| match argument {
        syn::GenericArgument::Type(ty) => Some(ty),
        _ => None,
    })
}

/// Whether `ty` names `Option` anywhere, as `Box<Option<T>>` does.
fn mentions_option(ty: &Type) -> bool {
    struct Find(bool);
    impl<'ast> syn::visit::Visit<'ast> for Find {
        fn visit_path_segment(&mut self, segment: &'ast syn::PathSegment) {
            self.0 |= segment.ident == "Option";
            syn::visit::visit_path_segment(self, segment);
        }
    }
    let mut find = Find(false);
    syn::visit::Visit::visit_type(&mut find, ty);
    find.0
}

/// Whether a `use` tree renames anything or imports `Option`, which would
/// hide an `Option` from [`is_option`].
fn hides_option(tree: &syn::UseTree) -> bool {
    match tree {
        syn::UseTree::Path(path) => path.ident == "Option" || hides_option(&path.tree),
        syn::UseTree::Name(name) => name.ident == "Option",
        syn::UseTree::Rename(_) => true,
        // A glob may bring in an alias of `Option` under any name.
        syn::UseTree::Glob(_) => true,
        syn::UseTree::Group(group) => group.items.iter().any(hides_option),
    }
}

/// Whether serde writes the type `ident` declared with `attrs` as its derive
/// says. A type with no derived `Serialize` is not written by one (`None`,
/// unless `manual` names it: then the scan cannot read it); a derived one
/// with `into`, `transparent` or `remote` is written as another type.
fn derived(
    ident: &syn::Ident,
    attrs: &[Attribute],
    manual: &BTreeSet<String>,
    unread: &mut Vec<String>,
) -> bool {
    if !derives(attrs, "Serialize") {
        if manual.contains(&ident.to_string()) {
            unread.push(format!("manual Serialize for {ident}"));
        } else if derives(attrs, "Deserialize") {
            // A report type, written by a `Serialize` the scan cannot see.
            unread.push(format!("Deserialize without Serialize for {ident}"));
        }
        return false;
    }
    let keys = serde_keys(attrs);
    for key in ["into", "transparent", "remote"] {
        if keys.iter().any(|k| k == key) {
            unread.push(format!("serde({key}) on {ident}"));
            return false;
        }
    }
    true
}

/// Whether a macro's tokens name `Serialize`, as words of their text: a
/// string literal that names it is counted too, which only fails closed.
fn names_serialize(mac: &syn::Macro) -> bool {
    mac.tokens
        .to_string()
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .any(|word| word == "Serialize")
}

/// The types a source implements `Serialize` for by hand, by their last
/// path segment, at any depth (inside a module, a function or a `const`
/// block); and every item macro, a `macro_rules!` definition included, whose
/// tokens name `Serialize`, which could expand to such an impl unseen.
pub fn manual_serialize(file: &syn::File) -> (BTreeSet<String>, Vec<String>) {
    #[derive(Default)]
    struct Find(BTreeSet<String>, Vec<String>);
    impl<'ast> syn::visit::Visit<'ast> for Find {
        fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
            let serialize = item.trait_.as_ref().is_some_and(|(_, path, _)| {
                path.segments.last().is_some_and(|s| s.ident == "Serialize")
            });
            if serialize {
                self.0.insert(match &*item.self_ty {
                    Type::Path(path) => path.path.segments.last().unwrap().ident.to_string(),
                    _ => "a type".to_owned(),
                });
            }
            syn::visit::visit_item_impl(self, item);
        }
        fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
            if names_serialize(&item.mac) {
                let path = &item.mac.path.segments.last().unwrap().ident;
                self.1
                    .push(format!("{}!", item.ident.as_ref().unwrap_or(path)));
            }
        }
        // A macro in statement position, as in a `const _` block or a
        // function body, may expand to items too.
        fn visit_stmt_macro(&mut self, stmt: &'ast syn::StmtMacro) {
            if names_serialize(&stmt.mac) {
                let path = &stmt.mac.path.segments.last().unwrap().ident;
                self.1.push(format!("{path}!"));
            }
        }
    }
    let mut find = Find::default();
    syn::visit::Visit::visit_file(&mut find, file);
    (find.0, find.1)
}

/// Read one named field, `name` being `Type.field` or
/// `Enum::Variant.field`: what the scan cannot see through, and how an
/// `Option` with no value is written. A field serde never writes
/// (`skip`, `skip_serializing`) is not read: its type reaches no document.
fn read_field(
    domain: &mut Domain,
    name: String,
    field: &syn::Field,
    declared: &BTreeSet<String>,
    generics: &syn::Generics,
) {
    let written = written(&field.attrs);
    if written == Written::Never {
        return;
    }
    for unknown in unknown_types(&field.ty, declared, generics) {
        domain
            .unread
            .push(format!("field {name} of unknown type {unknown}"));
    }
    if !is_option(&field.ty) {
        if mentions_option(&field.ty) {
            domain
                .unread
                .push(format!("field {name} wrapping an Option"));
        }
        return;
    }
    // `Some(None)` of an `Option` inside writes `null` whatever the outer
    // attribute says.
    if option_argument(&field.ty).is_some_and(mentions_option) {
        domain
            .unread
            .push(format!("field {name} wrapping an Option"));
        return;
    }
    match written {
        Written::Omitted => domain.omitted_fields.insert(name),
        Written::Null => domain.null_fields.insert(name),
        Written::Never => false,
    };
}

/// Read the top-level items of a domain source.
pub fn domain(source: &str) -> Domain {
    domain_with(source, &BTreeSet::new())
}

/// Read the top-level items of a domain source, where `elsewhere` names the
/// types other files implement `Serialize` for by hand.
pub fn domain_with(source: &str, elsewhere: &BTreeSet<String>) -> Domain {
    let file = syn::parse_file(source).expect("the domain source parses");
    let mut domain = Domain::default();
    // Types with a hand-written `Serialize`, which the scan cannot read.
    let (mut manual, macros) = manual_serialize(&file);
    manual.extend(elsewhere.iter().cloned());
    // An item macro naming `Serialize` at any depth, the top level included.
    domain
        .unread
        .extend(macros.into_iter().map(|m| format!("item macro {m}")));
    // Every type a field names must be one the scan can see through: a type
    // declared here, a generic parameter, or one of `KNOWN`; anything else
    // may be an alias of `Option` from another module.
    let declared: BTreeSet<String> = file
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Struct(item) => Some(item.ident.to_string()),
            Item::Enum(item) => Some(item.ident.to_string()),
            _ => None,
        })
        .collect();
    for item in file.items {
        match item {
            Item::Enum(item) if !derived(&item.ident, &item.attrs, &manual, &mut domain.unread) => {
            }
            // serde writes a private type held by a public one, so neither
            // is skipped for its visibility: a struct of any visibility is
            // read, and an enum that is not public is one the scan cannot
            // judge (the vocabulary convention is for public enums).
            Item::Enum(item) if !matches!(item.vis, Visibility::Public(_)) => {
                domain
                    .unread
                    .push(format!("non-public enum {}", item.ident));
            }
            Item::Enum(item) => {
                let name = item.ident.to_string();
                if item
                    .variants
                    .iter()
                    .all(|v| matches!(v.fields, Fields::Unit))
                {
                    let open = has_path(&item.attrs, "non_exhaustive");
                    domain.vocabularies.push((name, open));
                } else if serde_keys(&item.attrs).iter().any(|k| k == "tag") {
                    // A member holds the variant's name, so the names are a
                    // vocabulary; a variant's fields are the members beside
                    // it, read as a struct's are.
                    let open = has_path(&item.attrs, "non_exhaustive");
                    for variant in &item.variants {
                        match &variant.fields {
                            Fields::Unit => {}
                            Fields::Named(fields) => {
                                for field in &fields.named {
                                    let field_name = field.ident.as_ref().unwrap();
                                    let at = format!("{name}::{}.{field_name}", variant.ident);
                                    read_field(&mut domain, at, field, &declared, &item.generics);
                                }
                            }
                            Fields::Unnamed(_) => domain
                                .unread
                                .push(format!("variant {name}::{}", variant.ident)),
                        }
                    }
                    domain.vocabularies.push((name, open));
                } else {
                    let untagged = serde_keys(&item.attrs).iter().any(|k| k == "untagged");
                    // A variant's own fields are not read: each must be a
                    // tagged unit or wrap one report type, which the scan
                    // reads as a struct.
                    for variant in &item.variants {
                        let wraps_one = match &variant.fields {
                            // An untagged unit variant is written as `null`.
                            Fields::Unit => !untagged,
                            Fields::Unnamed(f) => {
                                f.unnamed.len() == 1
                                    && !mentions_option(&f.unnamed[0].ty)
                                    && unknown_types(&f.unnamed[0].ty, &declared, &item.generics)
                                        .is_empty()
                            }
                            Fields::Named(_) => false,
                        };
                        if !wraps_one {
                            domain
                                .unread
                                .push(format!("variant {name}::{}", variant.ident));
                        }
                    }
                    domain.data_enums.push((name, untagged));
                }
            }
            Item::Struct(item)
                if !derived(&item.ident, &item.attrs, &manual, &mut domain.unread) => {}
            Item::Struct(item) => {
                let Fields::Named(fields) = item.fields else {
                    if !matches!(item.fields, Fields::Unit) {
                        domain.unread.push(format!("tuple struct {}", item.ident));
                    }
                    continue;
                };
                for field in &fields.named {
                    // serde writes private fields too, so visibility is no test.
                    let name = format!("{}.{}", item.ident, field.ident.as_ref().unwrap());
                    read_field(&mut domain, name, field, &declared, &item.generics);
                }
            }
            Item::Mod(item) if !has_cfg_test(&item.attrs) => {
                domain.unread.push(format!("module {}", item.ident));
            }
            Item::Type(item) => domain.unread.push(format!("type alias {}", item.ident)),
            // A re-export brings in a type the scan does not read; a private
            // `use` only names one for this file, unless it renames a type or
            // imports `Option`, which `is_option` would then miss.
            Item::Use(item) if !matches!(item.vis, Visibility::Inherited) => {
                domain.unread.push("re-export".to_owned());
            }
            Item::Use(item) if hides_option(&item.tree) => {
                domain
                    .unread
                    .push("use that renames, globs or imports Option".to_owned());
            }
            // One naming `Serialize` is reported with the macros above.
            Item::Macro(item) if !names_serialize(&item.mac) => {
                let path = &item.mac.path.segments.last().unwrap().ident;
                let name = item.ident.as_ref().unwrap_or(path);
                domain.unread.push(format!("item macro {name}!"));
            }
            _ => {}
        }
    }
    domain
}

/// Whether `attrs` hold `#[cfg(test)]`.
fn has_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr
                .parse_args::<syn::Ident>()
                .is_ok_and(|ident| ident == "test")
    })
}

/// The items the scan cannot judge, as problems.
fn unread_problems(domain: &Domain) -> Vec<String> {
    domain
        .unread
        .iter()
        .map(|item| format!("{DOMAIN} has a {item} the compatibility checks do not read"))
        .collect()
}

/// The body rows of the first table after the line `heading`, as cells.
fn table(document: &str, heading: &str) -> Vec<Vec<String>> {
    let mut lines = document.lines().skip_while(|line| *line != heading);
    assert!(lines.next().is_some(), "{DOCUMENT} has no `{heading}`");
    lines
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        .skip(2)
        .map(|line| {
            line.trim_matches('|')
                .split('|')
                .map(|cell| cell.trim().to_owned())
                .collect()
        })
        .collect()
}

/// A problem for each row that does not have the tables' two cells.
fn malformed(rows: &[Vec<String>]) -> Vec<String> {
    rows.iter()
        .filter(|row| row.len() != 2)
        .map(|row| format!("a table row has {} cells, not 2: {row:?}", row.len()))
        .collect()
}

/// The text of a cell that is one backticked name.
fn name(cell: &str) -> String {
    let inner = cell.strip_prefix('`').and_then(|c| c.strip_suffix('`'));
    match inner {
        Some(inner) if !inner.contains('`') => inner.to_owned(),
        _ => panic!("a table cell is one backticked name: {cell}"),
    }
}

/// Problems with the vocabulary convention: an enum that is not
/// `#[non_exhaustive]`, one the table does not list, or a row that names no
/// such enum.
pub fn vocabulary_problems(domain: &Domain, document: &str) -> Vec<String> {
    let mut problems = unread_problems(domain);
    for (vocabulary, open) in &domain.vocabularies {
        if !open {
            problems.push(format!("{vocabulary} is not #[non_exhaustive]"));
        }
    }
    for (data, untagged) in &domain.data_enums {
        if !untagged {
            problems.push(format!("{data} carries data and is not #[serde(untagged)]"));
        }
    }
    let declared: BTreeSet<String> = domain.vocabularies.iter().map(|(v, _)| v.clone()).collect();
    let rows = table(document, VOCABULARIES);
    problems.extend(malformed(&rows));
    let listed: BTreeSet<String> = rows
        .iter()
        .filter(|row| row.len() == 2)
        .map(|row| name(&row[0]))
        .collect();
    for missing in declared.difference(&listed) {
        problems.push(format!("{missing} is not in the vocabularies table"));
    }
    for stale in listed.difference(&declared) {
        problems.push(format!(
            "the vocabularies table lists {stale}, no enum of names"
        ));
    }
    problems
}

/// Problems with the struct convention (LIB-T014): a public struct of the
/// report types that is not bare `#[non_exhaustive]`, so a consumer could build
/// it with a struct literal and a new field would break them. A `cfg_attr`
/// form is reported too, failing closed. A new public struct in the source is
/// caught here with no list to update.
pub fn struct_problems(source: &str) -> Vec<String> {
    let file = syn::parse_file(source).expect("the domain source parses");
    file.items
        .iter()
        .filter_map(|item| match item {
            Item::Struct(item)
                if matches!(item.vis, Visibility::Public(_))
                    && !has_path(&item.attrs, "non_exhaustive") =>
            {
                Some(format!("{} is not #[non_exhaustive]", item.ident))
            }
            _ => None,
        })
        .collect()
}

/// Problems with the null-field convention: a field serialized as `null` that the
/// table does not list, a row that names no such field, or a row whose task
/// is not an open task in `todo`.
pub fn null_field_problems(domain: &Domain, document: &str, todo: &str) -> Vec<String> {
    let mut problems = unread_problems(domain);
    let mut rows = table(document, NULL_FIELDS);
    problems.extend(malformed(&rows));
    rows.retain(|row| row.len() == 2);
    let mut listed = BTreeSet::new();
    for row in &rows {
        if !listed.insert(name(&row[0])) {
            problems.push(format!("the table lists {} twice", row[0]));
        }
    }
    for missing in domain.null_fields.difference(&listed) {
        problems.push(format!(
            "{missing} serializes as null and is not in the table"
        ));
    }
    for stale in listed.difference(&domain.null_fields) {
        problems.push(format!(
            "the table lists {stale}, which does not serialize as null"
        ));
    }
    for row in &rows {
        let task = &row[1];
        if !todo
            .lines()
            .any(|l| crate::tasks::open_entry_heading(l) == Some(task.as_str()))
        {
            problems.push(format!("{} names {task}, not an open task", row[0]));
        }
    }
    problems
}

fn read(relative: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)).unwrap()
}

/// The report types as the checks read them, with the types every other
/// engine source implements `Serialize` for by hand.
fn engine_domain() -> Domain {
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
    assert!(files.len() > 10, "the engine sources are found");
    let mut elsewhere = BTreeSet::new();
    let mut macros = Vec::new();
    let domain = root.join(DOMAIN);
    for path in files.iter().filter(|path| **path != domain) {
        let text = std::fs::read_to_string(path).unwrap();
        let (impls, invoked) = manual_serialize(&syn::parse_file(&text).unwrap());
        elsewhere.extend(impls);
        let relative = path.strip_prefix(root).unwrap().display();
        macros.extend(
            invoked
                .into_iter()
                .map(|m| format!("item macro {m} in {relative}")),
        );
    }
    let mut domain = domain_with(&read(DOMAIN), &elsewhere);
    domain.unread.extend(macros);
    domain
}

#[test]
fn every_report_vocabulary_enum_is_non_exhaustive_and_listed() {
    let domain = engine_domain();
    assert!(
        domain.vocabularies.iter().any(|(v, _)| v == "ErrorCode"),
        "the scan finds the vocabularies"
    );
    assert_eq!(
        vocabulary_problems(&domain, &read(DOCUMENT)),
        Vec::<String>::new()
    );
}

#[test]
fn every_public_report_struct_is_non_exhaustive() {
    let source = read(DOMAIN);
    assert!(
        source.contains("pub struct VerificationError"),
        "the scan finds the report structs"
    );
    assert_eq!(struct_problems(&source), Vec::<String>::new());
}

#[test]
fn a_report_struct_without_non_exhaustive_is_reported() {
    let sample = "#[non_exhaustive]\npub struct Open { pub a: u8 }\n\
                  pub struct Closed { pub a: u8 }\n\
                  #[cfg_attr(feature = \"std\", non_exhaustive)]\npub struct Configured;\n\
                  struct Private { a: u8 }\n";
    assert_eq!(
        struct_problems(sample),
        [
            "Closed is not #[non_exhaustive]",
            "Configured is not #[non_exhaustive]"
        ]
    );
}

#[test]
fn every_null_report_field_is_listed_with_an_open_task() {
    // The classifier tells the two apart on a fixed source, and the real file
    // yields an omitted field that no task will move back to `null`; a table
    // row the scan misreads as omitted is reported below. Neither example
    // depends on a field a later task moves (LIB-T013).
    let sample = domain(
        "#[derive(Serialize)] pub struct S { pub a: Option<u8>, \
         #[serde(skip_serializing_if = \"Option::is_none\")] pub b: Option<u8> }",
    );
    assert!(
        sample.null_fields.contains("S.a") && sample.omitted_fields.contains("S.b"),
        "the scan tells omitted fields from null ones"
    );
    let domain = engine_domain();
    assert!(
        domain.omitted_fields.contains("SignatureAnswer.timestamp"),
        "the scan reads the engine's domain types"
    );
    assert_eq!(
        null_field_problems(&domain, &read(DOCUMENT), &read("TODO.md")),
        Vec::<String>::new()
    );
}

const SAMPLE: &str = r#"
#[derive(Serialize)]
#[non_exhaustive]
pub enum Open { A, B }
#[derive(Serialize)]
pub enum Closed { A }
#[derive(Clone, Serialize)]
#[serde(untagged)]
pub enum Union { Success(u8), Failure(u16) }
#[derive(serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tagged { Unit, Data(u8) }
#[derive(Serialize)]
#[serde(rename(serialize = "list_form"), bound(serialize = "T: Serialize"))]
#[serde(untagged)]
pub enum ListForm<T> { One(T) }
#[derive(Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ByMember {
    Unit,
    Fields {
        #[serde(skip_serializing_if = "Option::is_none")]
        left_out: Option<u8>,
        null: Option<u8>,
        #[serde(skip)]
        unwritten: Option<crate::elsewhere::Unseen>,
        always: Inner,
    },
}
#[derive(Serialize)]
#[serde(tag = "kind")]
pub enum ByMemberClosed { Unit, Wrapped(Inner), Alias { arch: crate::appx::MaybeArch } }
pub enum NotSerialized { A }
#[cfg_attr(feature = "std", derive(Debug, Serialize))]
pub struct Configured { pub x: Option<u8> }
pub struct Unwritten { pub x: Option<u8> }
#[derive(Serialize)]
pub struct Inner {}
#[derive(Serialize)]
pub struct Report {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omitted: Option<u8>,
    #[serde(skip_serializing_if = "core::option::Option::is_none")]
    pub qualified: Option<u8>,
    #[serde(rename = "type")]
    pub null: Option<u8>,
    #[serde(flatten)]
    pub flattened: Option<Inner>,
    /// skip_serializing_if in a comment is not an attribute.
    pub commented: Option<u8>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub other_predicate: Option<bool>,
    #[serde(rename(serialize = "renamed"), default)]
    pub renamed: Option<u8>,
    #[serde(skip)]
    pub skipped: Option<u8>,
    #[serde(skip_serializing, default)]
    pub not_written: Option<u8>,
    #[serde(skip)]
    pub(crate) carried: Option<Vec<crate::elsewhere::Unseen>>,
    pub always: Vec<u8>,
    private: Option<u8>,
}
"#;

const SAMPLE_DOCUMENT: &str = "\
## Vocabularies

| Rust enum | JSON members |
| --- | --- |
| `Open` | `open` |
| `ByMember` | `code` |
| `Gone` | `gone` |

### Serialized as null today

| Field | Task |
| --- | --- |
| `Report.null` | XYZ-T900 |
| `Report.omitted` | XYZ-T901 |
| `Report.null` | XYZ-T900 |
";

#[test]
fn the_compatibility_checks_read_attributes_not_text() {
    let domain = domain(SAMPLE);
    assert_eq!(
        domain.vocabularies,
        vec![
            ("Open".to_owned(), true),
            ("Closed".to_owned(), false),
            ("ByMember".to_owned(), true),
            ("ByMemberClosed".to_owned(), false),
        ]
    );
    // A variant that wraps a type, and a field of a type the scan cannot
    // see through, in an enum tagged by a member; a field serde never
    // writes is of any type.
    assert_eq!(
        domain.unread,
        [
            "variant ByMemberClosed::Wrapped",
            "field ByMemberClosed::Alias.arch of unknown type crate::appx::MaybeArch",
        ]
    );
    assert_eq!(
        domain.data_enums,
        vec![
            ("Union".to_owned(), true),
            ("Tagged".to_owned(), false),
            ("ListForm".to_owned(), true)
        ]
    );
    assert_eq!(
        domain.null_fields,
        ["null", "commented", "other_predicate", "renamed", "private"]
            .map(|f| format!("Report.{f}"))
            .into_iter()
            .chain(["Configured.x".to_owned()])
            .chain(["ByMember::Fields.null".to_owned()])
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        domain.omitted_fields,
        ["omitted", "qualified", "flattened"]
            .map(|f| format!("Report.{f}"))
            .into_iter()
            .chain(["ByMember::Fields.left_out".to_owned()])
            .collect::<BTreeSet<_>>()
    );
}

#[test]
fn the_compatibility_checks_report_each_disagreement() {
    let domain = domain(SAMPLE);
    assert_eq!(
        vocabulary_problems(&domain, SAMPLE_DOCUMENT),
        [
            "engine/src/domain.rs has a variant ByMemberClosed::Wrapped the compatibility checks \
             do not read",
            "engine/src/domain.rs has a field ByMemberClosed::Alias.arch of unknown type \
             crate::appx::MaybeArch the compatibility checks do not read",
            "Closed is not #[non_exhaustive]",
            "ByMemberClosed is not #[non_exhaustive]",
            "Tagged carries data and is not #[serde(untagged)]",
            "ByMemberClosed is not in the vocabularies table",
            "Closed is not in the vocabularies table",
            "the vocabularies table lists Gone, no enum of names",
        ]
    );
    // `XYZ` is no scope in scopes.yml, so the task-number check (tasks.rs)
    // reads these sample IDs as no task of this repository.
    let todo = "  * [ ] **XYZ-T900** fix: open.\n- [x] **XYZ-T901** fix: done.\n";
    assert_eq!(
        null_field_problems(&domain, SAMPLE_DOCUMENT, todo),
        [
            "engine/src/domain.rs has a variant ByMemberClosed::Wrapped the compatibility checks \
             do not read",
            "engine/src/domain.rs has a field ByMemberClosed::Alias.arch of unknown type \
             crate::appx::MaybeArch the compatibility checks do not read",
            "the table lists `Report.null` twice",
            "ByMember::Fields.null serializes as null and is not in the table",
            "Configured.x serializes as null and is not in the table",
            "Report.commented serializes as null and is not in the table",
            "Report.other_predicate serializes as null and is not in the table",
            "Report.private serializes as null and is not in the table",
            "Report.renamed serializes as null and is not in the table",
            "the table lists Report.omitted, which does not serialize as null",
            "`Report.omitted` names XYZ-T901, not an open task",
        ]
    );
}

/// An inline module or a type alias would hide report types or an `Option`
/// from the scan, so both checks fail on one; the unit tests' module is not
/// report code. A struct without fields (`Marker`) hides nothing, and a field
/// of an enum the file declares (`Aliased.kind`) is of a type the scan sees.
#[test]
fn the_compatibility_checks_fail_on_items_they_cannot_read() {
    let source = r#"
pub mod reports { pub struct Hidden { pub arch: Option<String> } }
pub type MaybeTime = Option<u64>;
pub use crate::report::Elsewhere;
use alloc::string::String;
use core::option::Option as Maybe;
use crate::report::*;
report_types!();
#[derive(Serialize)]
pub struct Pair(pub Option<u8>);
#[derive(Serialize)]
#[serde(untagged)]
pub enum Shapes { One(Inner), Fields { arch: Option<String> }, Two(u8, u8), Maybe(Box<Option<u8>>), Alias(crate::appx::MaybeArch) }
derive_reports!(Serialize);
#[derive(Serialize)]
pub(crate) enum Internal { A }
#[derive(Serialize)]
pub(crate) struct Inner { pub arch: Option<String>, pub boxed: Box<Option<u8>>, pub shared: Arc<[Option<u8>]> }
#[derive(Serialize)]
pub struct Aliased { pub arch: crate::appx::MaybeArch, pub time: crate::util::Value, pub path: std::path::PathBuf, pub kind: Results }
#[derive(Serialize)]
pub struct Marker;
const _: () = { impl_reports!(Serialize); };
pub struct Manual { pub x: Option<u8> }
impl Serialize for Manual {}
#[derive(Serialize)]
#[serde(transparent)]
pub struct Wrapper { pub x: Option<u8> }
#[derive(Deserialize)]
pub struct ReadOnly { pub x: Option<u8> }
pub struct External { pub x: Option<u8> }
#[derive(Serialize)]
#[serde(untagged)]
pub enum Results { Success(Inner), Skipped }
#[derive(Serialize)]
pub struct Nested { #[serde(skip_serializing_if = "Option::is_none")] pub x: Option<Option<u8>> }
#[cfg(test)]
mod tests { pub enum Ignored { A } }
"#;
    let domain = domain_with(source, &BTreeSet::from(["External".to_owned()]));
    let items = [
        "item macro derive_reports!",
        "item macro impl_reports!",
        "module reports",
        "type alias MaybeTime",
        "re-export",
        "use that renames, globs or imports Option",
        "use that renames, globs or imports Option",
        "item macro report_types!",
        "tuple struct Pair",
        "variant Shapes::Fields",
        "variant Shapes::Two",
        "variant Shapes::Maybe",
        "variant Shapes::Alias",
        "non-public enum Internal",
        "field Inner.boxed wrapping an Option",
        "field Inner.shared wrapping an Option",
        "field Aliased.arch of unknown type crate::appx::MaybeArch",
        "field Aliased.time of unknown type crate::util::Value",
        "manual Serialize for Manual",
        "serde(transparent) on Wrapper",
        "Deserialize without Serialize for ReadOnly",
        "manual Serialize for External",
        "variant Results::Skipped",
        "field Nested.x wrapping an Option",
    ];
    assert_eq!(domain.unread, items);
    assert!(domain.vocabularies.is_empty());
    assert_eq!(
        domain.null_fields,
        BTreeSet::from(["Inner.arch".to_owned()])
    );
    let unread: Vec<String> = items
        .iter()
        .map(|item| format!("{DOMAIN} has a {item} the compatibility checks do not read"))
        .collect();
    let document = "## Vocabularies\n\n| a | b |\n| - | - |\n\n### Serialized as null today\n\n| a | b |\n| - | - |\n";
    assert_eq!(vocabulary_problems(&domain, document), unread);
    let mut null = unread.clone();
    null.push("Inner.arch serializes as null and is not in the table".to_owned());
    assert_eq!(null_field_problems(&domain, document, ""), null);
}

/// A hand-written `Serialize` is found at any depth, and an item macro whose
/// tokens name `Serialize`, a `macro_rules!` definition included, is
/// reported; one that does not (`thread_local!`) is not.
#[test]
fn a_hand_written_serialize_is_found_at_any_depth() {
    let file = syn::parse_file(
        r#"
mod ser { impl serde::Serialize for super::domain::CrlReport {} }
fn helper() { impl Serialize for Local {} }
const _: () = { impl Serialize for Hidden {} };
impl Clone for NotSerialize {}
macro_rules! reports { ($t:ident) => { impl Serialize for $t {} } }
reports!(Generated);
thread_local! { static CACHE: u8 = 0; }
derive_all!(Serialize);
"#,
    )
    .unwrap();
    let (impls, macros) = manual_serialize(&file);
    assert_eq!(
        impls,
        BTreeSet::from(["CrlReport", "Local", "Hidden"].map(str::to_owned))
    );
    assert_eq!(macros, ["reports!", "derive_all!"]);
}

/// A row without the tables' two cells is reported, not read past its end.
#[test]
fn a_malformed_table_row_is_reported() {
    let domain = domain(SAMPLE);
    let document = "## Vocabularies\n\n| a | b |\n| - | - |\n| `Open` |\n\n\
        ### Serialized as null today\n\n| a | b |\n| - | - |\n| `Report.null` |\n";
    let vocabulary = vocabulary_problems(&domain, document);
    assert!(vocabulary.contains(&r#"a table row has 1 cells, not 2: ["`Open`"]"#.to_owned()));
    // Such a row lists nothing.
    assert!(vocabulary.contains(&"Open is not in the vocabularies table".to_owned()));
    let null = null_field_problems(&domain, document, "");
    assert!(null.contains(&r#"a table row has 1 cells, not 2: ["`Report.null`"]"#.to_owned()));
}
