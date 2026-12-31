//! `tests/output.schema.json` against the report types it describes: a member
//! of `engine/src/domain.rs` that another implementation could not read of in
//! the schema fails here. Every case's output is judged by the schema in
//! `tests/common/output_schema.rs`.
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
use syn::{Attribute, Fields, Item, Type};

/// The report types whose members no document writes as an object of their
/// own.
const NOT_WRITTEN: [&str; 4] = [
    // `FileFailure` has its members.
    "RejectedAnswer",
    // Of the library's result alone (docs/compatibility.md, "Vocabularies").
    "RevocationStatus",
    "RevocationMethod",
    "UnverifiedCertificateChoice",
];

/// `details` members a source and the command tell each other, which
/// `src/crl.rs` takes out before a report.
const NOT_REPORTED: [&str; 2] = ["io_error", "source_spent"];

/// What serde is told of a type, a field or a variant.
#[derive(Default)]
struct Serde {
    rename: Option<String>,
    snake_case: bool,
    flatten: bool,
    skip: bool,
    skip_if: Option<String>,
}

fn serde(attrs: &[Attribute]) -> Serde {
    let mut found = Serde::default();
    for attr in attrs.iter().filter(|attr| attr.path().is_ident("serde")) {
        attr.parse_nested_meta(|meta| {
            let key = meta.path.get_ident().unwrap().to_string();
            let value = || meta.value()?.parse::<syn::LitStr>().map(|s| s.value());
            match key.as_str() {
                "rename" => found.rename = Some(value()?),
                "rename_all" => {
                    assert_eq!(value()?, "snake_case");
                    found.snake_case = true;
                }
                "skip_serializing_if" => found.skip_if = Some(value()?),
                "flatten" => found.flatten = true,
                "skip" => found.skip = true,
                "default" | "untagged" => {}
                "tag" => assert_eq!(value()?, "code"),
                other => panic!("this check does not know serde({other})"),
            }
            Ok(())
        })
        .unwrap();
    }
    found
}

fn snake(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_uppercase() && !out.is_empty() {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

/// A type path's last name and its type arguments.
fn parts(ty: &Type) -> (String, Vec<&Type>) {
    let Type::Path(path) = ty else {
        panic!("a report field that is no path")
    };
    let last = path.path.segments.last().unwrap();
    let arguments = match &last.arguments {
        syn::PathArguments::AngleBracketed(given) => given
            .args
            .iter()
            .filter_map(|argument| match argument {
                syn::GenericArgument::Type(ty) => Some(ty),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    (last.ident.to_string(), arguments)
}

struct Check {
    defs: Map<String, Value>,
    problems: Vec<String>,
}

impl Check {
    /// What `schema` holds a value to: a report type's name, or a JSON type,
    /// an integer's with its range.
    fn holds(&self, schema: &Value, reports: &BTreeSet<String>) -> String {
        if let Some(name) = schema["$ref"].as_str() {
            let name = name.strip_prefix("#/$defs/").unwrap();
            return if reports.contains(name) {
                name.to_owned()
            } else {
                self.holds(&self.defs[name], reports)
            };
        }
        if let Some(value) = schema.get("const") {
            return match value {
                Value::Bool(_) => "boolean",
                Value::Number(_) => "integer from 0",
                _ => "another constant",
            }
            .to_owned();
        }
        let mut held = schema["type"].as_str().unwrap_or("anything").to_owned();
        for (key, word) in [("minimum", "from"), ("maximum", "to")] {
            if let Some(bound) = schema.get(key) {
                held += &format!(" {word} {bound}");
            }
        }
        if held == "array" {
            held = match schema.get("items") {
                Some(items) => format!("array of {}", self.holds(items, reports)),
                None => "array".to_owned(),
            };
        }
        held
    }

    /// A struct's members, or a warning's, against the schema's entry.
    fn members<'a>(
        &mut self,
        name: &str,
        fields: impl Iterator<Item = &'a syn::Field>,
        reports: &BTreeSet<String>,
    ) {
        let Some(entry) = self.defs.get(name).cloned() else {
            self.problems.push(format!("no entry for {name}"));
            return;
        };
        let required: BTreeSet<&str> = entry["required"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|member| member.as_str().unwrap())
            .collect();
        let mut listed: BTreeSet<&str> = entry["properties"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        for field in fields {
            let told = serde(&field.attrs);
            if told.skip {
                continue;
            }
            let ident = field.ident.as_ref().unwrap().to_string();
            let (outer, arguments) = parts(&field.ty);
            let optional = outer == "Option";
            let ty = if optional { arguments[0] } else { &field.ty };
            let expected = written(ty, reports);
            if told.flatten {
                let reference = json!({"$ref": format!("#/$defs/{expected}")});
                // An optional one is in the branch where it is written.
                let there = entry["allOf"].as_array().into_iter().flatten().any(|part| {
                    *part == reference || optional && part["else"]["$ref"] == reference["$ref"]
                });
                if !there {
                    self.problems
                        .push(format!("{name} is not held to {expected}"));
                }
                continue;
            }
            let member = told.rename.unwrap_or(ident);
            let Some(schema) = entry["properties"].get(&member) else {
                self.problems.push(format!("{name} lacks {member}"));
                continue;
            };
            listed.remove(member.as_str());
            let held = self.holds(schema, reports);
            if held != expected {
                self.problems.push(format!(
                    "{name}.{member} is {expected}, in the schema {held}"
                ));
            }
            let always = !optional && told.skip_if.is_none();
            if always != required.contains(member.as_str()) {
                self.problems.push(format!(
                    "{name}.{member} is {} written",
                    if always { "always" } else { "not always" }
                ));
            }
            let never_empty = told.skip_if.as_deref() == Some("Vec::is_empty");
            if never_empty != (schema["minItems"] == 1) {
                self.problems.push(format!(
                    "{name}.{member} is {} written empty",
                    if never_empty { "never" } else { "also" }
                ));
            }
        }
        for member in listed {
            self.problems
                .push(format!("{name}.{member} is no member of the report type"));
        }
    }

    fn names(&mut self, name: &str, values: Vec<String>) {
        let entry = &self.defs.get(name).cloned().unwrap_or_default();
        let listed: Vec<String> =
            serde_json::from_value(entry["examples"].clone()).unwrap_or_default();
        if listed != values {
            self.problems
                .push(format!("{name} names {values:?}, in the schema {listed:?}"));
        }
        if entry["type"] != "string" || entry.get("enum").is_some() {
            self.problems.push(format!("{name} is no open list"));
        }
    }
}

/// What a value of `ty` is written as, in the words of [`Check::holds`].
fn written(ty: &Type, reports: &BTreeSet<String>) -> String {
    let (name, arguments) = parts(ty);
    match name.as_str() {
        "Box" | "Arc" => written(arguments[0], reports),
        "Vec" => match &*parts(arguments[0]).0 {
            // `CommandReport`'s results, which its `command` decides.
            "T" => "array".into(),
            _ => format!("array of {}", written(arguments[0], reports)),
        },
        "BTreeMap" => "object".into(),
        "String" | "str" | "PathBuf" => "string".into(),
        "bool" => "boolean".into(),
        "u8" => "integer from 0 to 255".into(),
        "u32" | "u64" | "usize" => "integer from 0".into(),
        "i64" => "integer".into(),
        _ => {
            assert!(reports.contains(&name), "this check does not know {name}");
            name
        }
    }
}

/// What the schema and the report types of `source` disagree on.
fn problems(source: &str, schema: &Value) -> Vec<String> {
    let file = syn::parse_file(source).unwrap();
    let written_type = |attrs: &[Attribute], ident: &syn::Ident| {
        let derives = attrs.iter().any(|attr| {
            attr.path().is_ident("derive")
                && attr
                    .meta
                    .require_list()
                    .unwrap()
                    .tokens
                    .to_string()
                    .contains("Serialize")
        });
        derives && !NOT_WRITTEN.contains(&ident.to_string().as_str())
    };
    let mut reports = BTreeSet::new();
    for item in &file.items {
        match item {
            Item::Struct(item) if written_type(&item.attrs, &item.ident) => {
                reports.insert(item.ident.to_string());
            }
            Item::Enum(item) if written_type(&item.attrs, &item.ident) => {
                reports.insert(item.ident.to_string());
            }
            _ => {}
        }
    }
    let mut check = Check {
        defs: schema["$defs"].as_object().unwrap().clone(),
        problems: Vec::new(),
    };
    for name in NOT_WRITTEN {
        if check.defs.contains_key(name) {
            check.problems.push(format!("{name} is written nowhere"));
        }
    }
    for item in &file.items {
        match item {
            Item::Struct(item) if reports.contains(&item.ident.to_string()) => {
                check.members(&item.ident.to_string(), item.fields.iter(), &reports);
            }
            Item::Enum(item) if reports.contains(&item.ident.to_string()) => {
                let name = item.ident.to_string();
                let told = serde(&item.attrs);
                // `FileResult` and `ParseFileResult`: one of two reports.
                if item
                    .variants
                    .iter()
                    .any(|v| matches!(v.fields, Fields::Unnamed(_)))
                {
                    if !check.defs.contains_key(&name) {
                        check.problems.push(format!("no entry for {name}"));
                    }
                    continue;
                }
                let mut values = Vec::new();
                let mut branches = BTreeMap::new();
                for variant in &item.variants {
                    let value = serde(&variant.attrs).rename.unwrap_or_else(|| {
                        assert!(told.snake_case, "{name}::{}", variant.ident);
                        snake(&variant.ident.to_string())
                    });
                    if let Fields::Named(fields) = &variant.fields {
                        branches.insert(value.clone(), fields);
                    }
                    values.push(value);
                }
                if name == "Warning" {
                    let sent: Vec<_> = check.defs[&name]["allOf"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|branch| {
                            let code = branch["if"]["properties"]["code"]["const"].as_str();
                            let code = code.unwrap().to_owned();
                            let to = format!("#/$defs/{name}.{code}");
                            assert_eq!(branch["then"]["$ref"], to.as_str());
                            code
                        })
                        .collect();
                    if sent != branches.keys().cloned().collect::<Vec<_>>() {
                        check
                            .problems
                            .push(format!("{name} has branches for {sent:?}"));
                    }
                    for (value, fields) in branches {
                        let branch = format!("{name}.{value}");
                        check.members(&branch, fields.named.iter(), &reports);
                    }
                    check.names("WarningCode", values);
                } else if name == "CommandName" {
                    // The schema is of these two documents, not an open list.
                    let commands = &check.defs[&name]["enum"];
                    assert_eq!(*commands, json!(values));
                } else {
                    check.names(&name, values);
                }
            }
            _ => {}
        }
    }
    check.problems
}

fn read(relative: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)).unwrap()
}

fn schema() -> Value {
    serde_json::from_str(&read("tests/output.schema.json")).unwrap()
}

const DOMAIN: &str = "engine/src/domain.rs";

#[test]
fn the_output_schema_has_every_member_and_name_of_the_report_types() {
    assert_eq!(problems(&read(DOMAIN), &schema()), Vec::<String>::new());
}

/// Each change of a report type that the schema would have to follow.
#[test]
fn a_report_type_the_output_schema_does_not_follow_is_named() {
    let source = read(DOMAIN);
    for (from, to, problem) in [
        (
            "pub struct Policy {",
            "pub struct Policy {\n    pub added: bool,",
            "Policy lacks added",
        ),
        (
            "    RevocationNotChecked,",
            "    RevocationNotChecked,\n    Added { path: WarnedPath },",
            "Warning has branches for",
        ),
        (
            "        revocation_time: u64,",
            "        revocation_time: u64,\n        added: u64,",
            "Warning.revoked_after_signing lacks added",
        ),
        (
            "    pub subject: DistinguishedName,",
            "",
            "CertificateReport.subject is no member of the report type",
        ),
        (
            "    pub validation_time: u64,",
            "    pub validation_time: String,",
            "Policy.validation_time is string, in the schema integer from 0",
        ),
        (
            "    pub tag: u8,\n    /// SHA-256",
            "    pub tag: u64,\n    /// SHA-256",
            "ParsedCertificateChoice.tag is integer from 0, in the schema integer from 0 to 255",
        ),
        (
            "    pub detached: bool,",
            "    pub detached: Option<bool>,",
            "ParsedCmsReport.detached is not always written",
        ),
        (
            "    pub common_names: Vec<String>,",
            "    #[serde(skip_serializing_if = \"Vec::is_empty\")]\n    pub common_names: Vec<String>,",
            "DistinguishedName.common_names is never written empty",
        ),
        (
            "    #[serde(flatten)]\n    pub answer: Answer,",
            "    #[serde(flatten)]\n    pub answer: Policy,",
            "FileSuccess is not held to Policy",
        ),
        (
            "    pub problem: Option<ProblemDetails>,",
            "    pub problem: ProblemDetails,",
            "CommandReport is not held to ProblemDetails",
        ),
        (
            "    pub problem: Option<ProblemDetails>,",
            "    pub problem: Option<Policy>,",
            "CommandReport is not held to Policy",
        ),
        (
            "    #[serde(skip_serializing_if = \"Option::is_none\")]\n    pub resource_id: Option<String>,",
            "    pub resource_id: String,",
            "AppxIdentity.resource_id is always written",
        ),
        (
            "    #[serde(default, skip_serializing_if = \"Vec::is_empty\")]\n    pub failures",
            "    pub failures",
            "CrlRetrievalReport.failures is also written empty",
        ),
        ("    BlockMap,", "    BlockMap,\n    Added,", "Stage names"),
        (
            "/// One digest of a file",
            "#[derive(Serialize)]\npub struct Added {}\n/// One digest of a file",
            "no entry for Added",
        ),
    ] {
        assert!(source.contains(from), "{from}");
        let changed = source.replacen(from, to, 1);
        let found = problems(&changed, &schema());
        assert!(
            found.iter().any(|one| one.starts_with(problem)),
            "{problem}: {found:?}"
        );
    }
}

/// Each change of the schema's own entries that no report type shows.
#[test]
fn an_entry_that_is_not_as_a_report_type_is_written_is_named() {
    let source = read(DOMAIN);
    for (entry, value, problem) in [
        (
            "Stage",
            json!({"type": "string", "enum": []}),
            "Stage is no open list",
        ),
        ("Stage", json!({"type": "integer"}), "Stage is no open list"),
        ("FileResult", Value::Null, "no entry for FileResult"),
        (
            "RejectedAnswer",
            json!({}),
            "RejectedAnswer is written nowhere",
        ),
    ] {
        let mut changed = schema();
        let defs = changed["$defs"].as_object_mut().unwrap();
        if value.is_null() {
            defs.remove(entry);
        } else {
            defs.insert(entry.into(), value);
        }
        let found = problems(&source, &changed);
        assert!(
            found.iter().any(|one| one == problem),
            "{problem}: {found:?}"
        );
    }
}

/// The keys product code gives `detail` and `detail_if_some`.
fn detail_keys(file: &syn::File) -> BTreeSet<String> {
    #[derive(Default)]
    struct Find(BTreeSet<String>);
    impl<'ast> syn::visit::Visit<'ast> for Find {
        fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
            let test = |attr: &Attribute| {
                attr.path().is_ident("cfg")
                    && attr.meta.require_list().unwrap().tokens.to_string() == "test"
            };
            if !item.attrs.iter().any(test) {
                syn::visit::visit_item_mod(self, item);
            }
        }
        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            if (call.method == "detail" || call.method == "detail_if_some")
                && let Some(syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(key),
                    ..
                })) = call.args.first()
            {
                self.0.insert(key.value());
            }
            syn::visit::visit_expr_method_call(self, call);
        }
    }
    let mut find = Find::default();
    syn::visit::Visit::visit_file(&mut find, file);
    find.0
}

#[test]
fn the_details_scan_reads_product_code_alone() {
    let file = syn::parse_str(
        r#"
        fn a() { e.detail("one", 1).detail_if_some("two", x).other("three").detail(name, 1); }
        #[cfg(unix)]
        mod b { fn c() { e.detail("four", 1); } }
        #[cfg(test)]
        mod tests { fn d() { e.detail("five", 1); } }
        "#,
    )
    .unwrap();
    let keys: Vec<_> = detail_keys(&file).into_iter().collect();
    assert_eq!(keys, ["four", "one", "two"]);
}

/// No case reaches some, such as `http_status`; one that a `json!` or a
/// constant names is seen only by the case that writes it.
#[test]
fn the_output_schema_lists_every_details_member_the_code_names() {
    fn sources(dir: &Path, keys: &mut BTreeSet<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            if path.is_dir() && name != "tests" {
                sources(&path, keys);
            } else if name.ends_with(".rs") && name != "tests.rs" {
                let text = std::fs::read_to_string(&path).unwrap();
                keys.extend(detail_keys(&syn::parse_file(&text).unwrap()));
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut keys = BTreeSet::new();
    sources(&root.join("engine/src"), &mut keys);
    sources(&root.join("src"), &mut keys);
    for key in ["http_status", "trailing_bytes"]
        .iter()
        .chain(&NOT_REPORTED)
    {
        assert!(keys.contains(*key), "the scan finds {key}");
    }
    let schema = schema();
    let listed = schema["$defs"]["Details"]["properties"]
        .as_object()
        .unwrap();
    let missing: Vec<_> = keys
        .iter()
        .filter(|key| !listed.contains_key(*key) && !NOT_REPORTED.contains(&key.as_str()))
        .collect();
    assert!(missing.is_empty(), "{missing:?}");
}
