//! LIB-T016: every closed string vocabulary a report writes is a Rust enum,
//! and the strings it writes are the ones `docs/compatibility.md` lists under
//! "Vocabulary values". Each enum is listed by an exhaustive `match`, so a new
//! variant fails to compile here until it is listed and documented.
use crate::domain::*;
use serde::Serialize;

/// The values the document lists for `vocabulary`, in its order.
fn documented(vocabulary: &str) -> Vec<String> {
    let document = include_str!("../../../docs/compatibility.md");
    let section = document
        .split("### Vocabulary values")
        .nth(1)
        .expect("the document has a `Vocabulary values` section");
    let row = section
        .lines()
        .take_while(|line| !line.starts_with("## ") && !line.starts_with("### "))
        .find(|line| line.starts_with(&format!("| `{vocabulary}` |")))
        .unwrap_or_else(|| panic!("`{vocabulary}` has no row in `Vocabulary values`"));
    let cell = row.trim_matches('|').split('|').nth(1).unwrap().trim();
    cell.split(", ")
        .map(|value| value.trim_matches('`').to_owned())
        .collect()
}

fn written<T: Serialize>(values: &[T]) -> Vec<String> {
    values
        .iter()
        .map(|v| match serde_json::to_value(v).unwrap() {
            serde_json::Value::String(text) => text,
            other => panic!("not a string: {other}"),
        })
        .collect()
}

/// `all` is every variant, in the document's order.
fn check<T: Serialize + core::fmt::Display>(vocabulary: &str, all: &[T]) {
    let expected = documented(vocabulary);
    assert_eq!(written(all), expected, "{vocabulary} serialized");
    let shown: Vec<String> = all.iter().map(ToString::to_string).collect();
    assert_eq!(shown, expected, "{vocabulary} Display");
}

macro_rules! vocabulary {
    ($test:ident, $name:ident: $($variant:ident),+ $(,)?) => {
        #[test]
        fn $test() {
            // Exhaustive: a variant added to the enum fails to compile here.
            #[allow(dead_code)]
            fn every(v: $name) {
                match v { $($name::$variant => (),)+ }
            }
            check(stringify!($name), &[$($name::$variant),+]);
            for v in [$($name::$variant),+] {
                let json = serde_json::to_string(&v).unwrap();
                let back: $name = serde_json::from_str(&json).unwrap();
                assert_eq!(back, v, "{json} reads back");
            }
            // A report names only the values its version knows: a string
            // outside the table is an error, never another variant.
            assert!(serde_json::from_str::<$name>("\"unlisted\"").is_err());
        }
    };
}

/// Every vocabulary, as one test each, and the names of them all.
macro_rules! vocabularies {
    ($(($test:ident, $name:ident: $($variant:ident),+ $(,)?)),+ $(,)?) => {
        $(vocabulary!($test, $name: $($variant),+);)+
        const NAMES: &[&str] = &[$(stringify!($name)),+];
    };
}

vocabularies! {
    (command_name, CommandName: Verify, Parse),
    (verified_format, VerifiedFormat:
    PeAuthenticode, MsiAuthenticode, CabAuthenticode, NavxAuthenticode,
    PowershellAuthenticode, PowershellXmlAuthenticode, VbscriptAuthenticode,
    JscriptAuthenticode, WsfAuthenticode, AppxAuthenticode, RdpSignedSettings),
    (inspected_format, InspectedFormat: Pe, Cms, Cab, Navx),
    (crl_role, CrlRole: Supplied),
    (revocation_method, RevocationMethod: Crl),
    (timestamp_kind, TimestampKind: Rfc3161, Pkcs9Countersignature),
    (inspection_child_kind, InspectionChildKind: Nested, Rfc3161, Pkcs9Countersignature),
    (appx_package_type, AppxPackageType: Application, Resource),
    (appx_component, AppxComponent: Axpc, Axcd, Axct, Axbm, Axci),
    (key_usage_name, KeyUsageName:
    DigitalSignature, ContentCommitment, KeyEncipherment, DataEncipherment,
    KeyAgreement, KeyCertSign, CrlSign, EncipherOnly, DecipherOnly),
    (name_attribute_name, NameAttributeName: Cn, O, Ou, C, L, St, EmailAddress),
    (oid_name, OidName:
    ServerAuth, ClientAuth, CodeSigning, TimeStamping, AnyExtendedKeyUsage,
    RsaEncryption, Sha256WithRsa, Sha384WithRsa, Sha512WithRsa, EcPublicKey,
    EcdsaSha256, EcdsaSha384),
}

/// The enum names a table lists, in order, down to the next blank line.
fn table_names(section: &str) -> Vec<String> {
    section
        .lines()
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        .skip(2)
        .map(|line| {
            let cell = line.trim_matches('|').split('|').next().unwrap().trim();
            cell.trim_matches('`').to_owned()
        })
        .collect()
}

/// The document's claim that every enum from `CommandName` on has a row of
/// values: the first table's enums from there, the values table's rows and
/// the `vocabularies!` list above are one set.
#[test]
fn every_enum_from_command_name_on_has_a_values_row_and_a_test() {
    let document = include_str!("../../../docs/compatibility.md");
    let after = |heading: &str| {
        let start = document
            .find(heading)
            .unwrap_or_else(|| panic!("no {heading}"));
        &document[start + heading.len()..]
    };
    let listed = table_names(after("\n## Vocabularies\n"));
    let from = listed.iter().position(|n| n == "CommandName").unwrap();
    let mut listed: Vec<String> = listed[from..].to_vec();
    let mut values = table_names(after("\n### Vocabulary values\n"));
    let mut tested: Vec<String> = NAMES.iter().map(|n| (*n).to_owned()).collect();
    listed.sort();
    values.sort();
    tested.sort();
    assert_eq!(listed, values, "the first table and the values table");
    assert_eq!(values, tested, "the values table and vocabularies!");
}
