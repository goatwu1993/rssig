//! TEST-T057: the engine decodes a name, or a type that may hold one, only at
//! the sites listed here, so that `der` is given no RDN to sort by insertion
//! (LIMIT-T051) and no UniversalString it cannot read (PATH-034). A scan of the
//! source text cannot see a type `rustc` infers or one that goes by an alias;
//! this reads the MIR `rustc` writes for the engine's library, where each call
//! names its types. `make lint` runs it (`lint-decoders`): it compiles the
//! engine under each set of features, which `cargo test` is spared.
//!
//! TEST-T058: the same MIR shows where the engine writes such a type back.
//! x509-cert holds a UniversalString of a name under a placeholder tag, and
//! writes that tag back: the sites of `ENCODED` put the right one in its place
//! or write nothing that holds it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use crate::Scratch;
use crate::lint_doc::without_the_callers_build;
use crate::tasks::{read, root};

/// The types `der` may decode anywhere, as they hold no RDN and no name, by the
/// last segment of their path. A decoder of any other type, a type parameter
/// included, is reported.
const NO_NAME: [&str; 19] = [
    "AttributeTypeAndValue",
    "BasicConstraints",
    "BitStringRef",
    "ExtendedKeyUsage",
    "ExtensionOid",
    "GeneralizedTime",
    "Header",
    "IntRef",
    "KeyUsage",
    "ObjectIdentifier",
    "OctetString",
    "Oid",
    "SerialNumber",
    "String",
    "SubjectKeyIdentifier",
    "Time",
    "UintRef",
    "UtcTime",
    "u32",
];

/// The type of `NO_NAME` that holds a name's value, and so its placeholder tag.
const ATTRIBUTE: &str = "AttributeTypeAndValue";

/// The type that holds no name's value and yet is no type of `NO_NAME`, as the
/// engine only writes it: a decoder of it is still reported.
const ONLY_WRITTEN: &str = "Utf8StringRef";

/// The types whose `Display` writes a value it has no text for as its DER.
const PRINTED: [&str; 3] = [ATTRIBUTE, "RdnSequence", "RelativeDistinguishedName"];

/// The types that building from members or text sorts, or that hold such a set.
const SETS: [&str; 5] = [
    "CertReq",
    "RdnSequence",
    "RelativeDistinguishedName",
    "SetOf",
    "SetOfVec",
];

/// The types that parsing from text builds no set for, besides `NO_NAME`.
const PRIMITIVES: [&str; 16] = [
    "bool", "char", "f32", "f64", "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32",
    "u64", "u128", "usize",
];

/// The types of `der` and `spki` whose `TryFrom` decodes the types they are of.
const DECODED_BY_TRY_FROM: [&str; 3] = [
    "AlgorithmIdentifier",
    "ContextSpecific",
    "SubjectPublicKeyInfo",
];

/// The releases whose decoders [`reported`] names, and whose encoders
/// [`encodes`] does.
const READ_FROM: [(&str, &str); 3] = [("der", "0.7.10"), ("spki", "0.7.3"), ("x509-cert", "0.2.5")];

/// The listed functions that decode their type parameter as it is given: a
/// call of one is judged by the type it names. `set_order`'s
/// `extension_value` takes a parameter too, but puts each RDN in order first;
/// its `same`, the property the fuzz target asserts, decodes each value as
/// written as well, and its calls are not judged.
const GENERIC: [&str; 2] = ["as_type", "decoded"];

/// What the engine's own certificate, CRL, Name and extensions that hold names
/// read and write their fields with (PATH-033), where x509-cert's types did it in x509-cert: the functions
/// that only a decoder or an encoder of the whole calls, which is judged, and
/// what each may call it with: the reader or the writer it is given, and not
/// octets of its own.
const MODEL: [(&str, [&str; 2]); 7] = [
    (
        "x509_model::<impl at engine/src/x509_model.rs>::decode_value",
        ["NestedReader<'_, R>", ">::decode_value::<R>"],
    ),
    (
        "x509_model::<impl at engine/src/x509_model.rs>::encode_value",
        ["::encode::<impl ::Writer>", "::encode_value::<impl Writer>"],
    ),
    (
        "x509_model::extensions::<impl at engine/src/x509_model.rs>::decode_value",
        ["NestedReader<'_, R>", ">::decode_value::<R>"],
    ),
    (
        "x509_model::extensions::<impl at engine/src/x509_model.rs>::encode_value",
        ["::encode::<impl ::Writer>", "::encode_value::<impl Writer>"],
    ),
    (
        "x509_model::extensions::<impl at engine/src/x509_model/extensions.rs>::decode",
        ["::decode_implicit::<'_, R>", "::decode::<R>"],
    ),
    (
        "x509_model::extensions::<impl at engine/src/x509_model/extensions.rs>::decode_value",
        ["NestedReader<'_, R>", ">::decode_value::<R>"],
    ),
    (
        "x509_model::extensions::<impl at engine/src/x509_model/extensions.rs>::encode_value",
        [
            "::encode::<impl ::Writer>",
            "::encode_value::<impl ::Writer>",
        ],
    ),
];

/// The types of x509-cert and of the engine's model, besides `TbsCert*`, that a
/// reader of an extension by its type could be added to.
const X509: [&str; 6] = [
    "Certificate",
    "CertificateInner",
    "CertificateList",
    "Extension",
    "RevokedCert",
    "Self",
];

/// Where the engine may: the function and the call. `rustc` writes only as much
/// of a function's path as tells it from the others it compiled, so a listed
/// path stands for each of its ends (`is`): a second function of a listed name
/// is written with more path, which is not an end of it, but for one at the
/// crate's root, which `sharing` finds. The paths in a call are listed without
/// their modules (`short`).
const LISTED: [(&str, &str); 34] = [
    // `universal_string`: a certificate, a CRL, a GeneralName and a Name, each
    // from a copy with its RDNs in order.
    (
        "universal_string::decode_certificate",
        "<Certificate as Decode<'_>>::from_der",
    ),
    (
        "universal_string::decode_versioned_crl",
        "<CertificateList as Decode<'_>>::from_der",
    ),
    (
        "universal_string::name_from_der",
        "<Name as Decode<'_>>::from_der",
    ),
    // `set_order`: an extension that holds names, and the property the fuzz
    // target asserts, which reads each as it was written too.
    ("set_order::extension_value", "<T as Decode<'_>>::from_der"),
    ("set_order::check::same", "<T as Decode<'_>>::from_der"),
    // The same property, of the engine's types against x509-cert's.
    ("set_order::check", "<Name as Decode<'_>>::from_der"),
    ("set_order::check", "<RdnSequence as Decode<'_>>::from_der"),
    (
        "set_order::check::as_x509_cert",
        "<X as Decode<'_>>::from_der",
    ),
    (
        "set_order::check::extension_as_x509_cert",
        "<X as Decode<'_>>::from_der",
    ),
    // `set_order::judge`, by `judged_as`: the same of a certificate's, its names
    // dropped as they are read, and what it reads them by, from the copy it puts in order.
    ("set_order::judged_as", "<R as Decode<'_>>::from_der"),
    ("set_order::read_each", "<T as Decode<'_>>::decode::<R>"),
    (
        "set_order::read_name_of",
        "<ContextSpecific<Each<N>> as Decode<'_>>::decode::<R>",
    ),
    (
        "set_order::read_name_of",
        "<GeneralName as Decode<'_>>::decode::<R>",
    ),
    (
        "set_order::read_subtree",
        "<R as Reader<'_>>::decode::<OneName>",
    ),
    (
        "set_order::read_constraints",
        "ContextSpecific::<Each<Subtree>>::decode_implicit::<'_, R>",
    ),
    (
        "set_order::read_key_identifier",
        "ContextSpecific::<Each<OneName>>::decode_implicit::<'_, R>",
    ),
    (
        "set_order::read_point",
        "ContextSpecific::<PointName>::decode_explicit::<'_, R>",
    ),
    (
        "set_order::read_point",
        "ContextSpecific::<FlagSet<Reasons>>::decode_implicit::<'_, R>",
    ),
    (
        "set_order::read_point",
        "ContextSpecific::<Each<OneName>>::decode_implicit::<'_, R>",
    ),
    (
        "set_order::read_point_name",
        "ContextSpecific::<Each<OneName>>::decode_implicit::<'_, R>",
    ),
    (
        "set_order::read_point_name",
        "ContextSpecific::<RelativeDistinguishedName>::decode_implicit::<'_, R>",
    ),
    // A CRL's issuingDistributionPoint and authorityKeyIdentifier, whose names
    // are then decoded one at a time, from the same copy.
    (
        "set_order::authority_key",
        "<KeyIdentifier as Decode<'_>>::from_der",
    ),
    (
        "set_order::read_issuing_point",
        "ContextSpecific::<PointName>::decode_explicit::<'_, R>",
    ),
    (
        "set_order::read_issuing_point",
        "ContextSpecific::<FlagSet<Reasons>>::decode_implicit::<'_, R>",
    ),
    (
        "set_order::read_issuing_point::flag",
        "ContextSpecific::<bool>::decode_implicit::<'_, R>",
    ),
    (
        "set_order::each_name::{closure#0}",
        "<GeneralName as Decode<'_>>::from_der",
    ),
    (
        "set_order::issuing_point",
        "<IssuingPoint as Decode<'_>>::from_der",
    ),
    (
        "set_order::issuing_point",
        "ContextSpecific::<RelativeDistinguishedName>::decode_implicit::<'_, SliceReader<'_>>",
    ),
    // The engine's own readers of one extension: a call of either is judged by
    // the type it names.
    (
        "x509_model::<impl at engine/src/x509_model.rs>::get",
        "TbsCertificate::filter::<'_, T>",
    ),
    (
        "x509_model::<impl at engine/src/x509_model.rs>::filter::{closure#1}",
        "<T as Decode<'_>>::from_der",
    ),
    // `GENERIC`.
    ("report::decoded", "<T as Decode<'_>>::from_der"),
    (
        "trust::extensions::certificate_extension_defect::as_type",
        "<T as Decode<'_>>::from_der",
    ),
    // A manifest Publisher: a set of one attribute, which has one order
    // (`other_forms_fail` refuses a multi-valued RDN).
    (
        "parse::appx::publisher::publisher_name",
        "<SetOfVec<AttributeTypeAndValue> as TryFrom<Vec<AttributeTypeAndValue>>>::try_from",
    ),
    // `crypto`: the key of an RSA signature (ALG-009), as the `rsa` crate reads
    // it. The parameters of its algorithm are compared with NULL and no more.
    (
        "crypto::rsa_key_of_spki",
        "<SubjectPublicKeyInfo<AnyRef<'_>, BitStringRef<'_>> as TryFrom<&[u8]>>::try_from",
    ),
];

/// Where the engine may write a type that may hold a name's value: the function
/// (`enclosing`), the call, and on how many lines of MIR the function and its
/// closures have it, in each build that has it, so that one more does not pass. A call
/// is on one line; a function value is on several, so list a call in its place.
const ENCODED: [(&str, &str, usize); 25] = [
    // `universal_string`, which puts the tag back.
    ("universal_string::name_der", "<Name as Encode>::to_der", 1),
    (
        "universal_string::certificate_der",
        "<Certificate as Encode>::to_der",
        1,
    ),
    (
        "universal_string::crl_der",
        "<CertificateList as Encode>::to_der",
        1,
    ),
    // What the attributes of an RDN are put in order by, the tag put back.
    (
        "universal_string::in_written_order",
        "<AttributeTypeAndValue as Encode>::to_der",
        1,
    ),
    // One value of a name: the tag is put back in the first, and the second
    // and the text are of a value under another tag.
    ("report::name_display", "<Any as Encode>::to_der", 2),
    (
        "report::name_display",
        "<AttributeTypeAndValue as ToString>::to_string",
        1,
    ),
    // Names of an extension, where no value is re-tagged.
    (
        "trust::loaded_crl::<impl at engine/src/trust/loaded_crl.rs>::of",
        "<GeneralName as Encode>::to_der",
        1,
    ),
    (
        "trust::loaded_crl::comparable",
        "<Name as Encode>::to_der",
        1,
    ),
    (
        "trust::loaded_crl::point_names",
        "<RelativeDistinguishedName as Encode>::to_der",
        1,
    ),
    (
        "trust::crosscheck::scope_name_holds",
        "<Name as Encode>::to_der",
        1,
    ),
    (
        "trust::crosscheck::scope_name_holds",
        "<GeneralName as Encode>::to_der",
        1,
    ),
    (
        "trust::crosscheck::scope_name_holds",
        "<RelativeDistinguishedName as Encode>::to_der",
        1,
    ),
    // A header around bytes that hold no placeholder: an issuer's are those
    // `name_der` gave.
    (
        "trust::loaded_crl::point_names",
        "<AnyRef<'_> as Encode>::to_der",
        1,
    ),
    (
        "trust::loaded_crl::written_point_names",
        "<AnyRef<'_> as Encode>::to_der",
        1,
    ),
    (
        "trust::crosscheck::scope_name_holds",
        "<AnyRef<'_> as Encode>::to_der",
        1,
    ),
    (
        "trust::written_names::sequence",
        "<AnyRef<'_> as Encode>::to_der",
        1,
    ),
    // The parameters of an algorithm or a key.
    (
        "trust::loaded_crl::<impl at engine/src/trust/loaded_crl.rs>::load_as",
        "<AlgorithmIdentifier as Encode>::to_der",
        1,
    ),
    (
        "trust::issuer_key::issuer_identity",
        "<SubjectPublicKeyInfo as Encode>::to_der",
        1,
    ),
    (
        "cms::verify_signer_inner",
        "<SubjectPublicKeyInfo as Encode>::to_der",
        1,
    ),
    // The property the fuzz target asserts, of a name decoded as it was given.
    ("set_order::check", "<Name as Encode>::to_der", 1),
    ("set_order::check::as_x509_cert", "<T as Encode>::to_der", 1),
    ("set_order::check::as_x509_cert", "<X as Encode>::to_der", 1),
    ("set_order::check::by_name", "<Name as Encode>::to_der", 1),
    (
        "set_order::check::extension_as_x509_cert",
        "<T as Encode>::to_der",
        1,
    ),
    (
        "set_order::check::extension_as_x509_cert",
        "<X as Encode>::to_der",
        1,
    ),
];

/// Whether the function `rustc` wrote is the listed one: the path or an end of
/// it.
fn is(written: &str, listed: &str) -> bool {
    listed
        .strip_suffix(written)
        .is_some_and(|head| head.is_empty() || head.ends_with("::"))
}

/// Each listed path that more than one of the functions `written` in one build
/// matches, with those: one at the crate's root is written by its bare name,
/// an end of any listed path of that name.
fn sharing<'a>(
    written: impl IntoIterator<Item = &'a String>,
    listed: impl IntoIterator<Item = &'static str>,
) -> BTreeMap<&'static str, BTreeSet<&'a String>> {
    let written: BTreeSet<&String> = written.into_iter().collect();
    let matching = |path: &str| -> BTreeSet<&'a String> {
        let functions = written.iter().copied();
        functions.filter(|function| is(function, path)).collect()
    };
    listed
        .into_iter()
        .map(|path| (path, matching(path)))
        .filter(|(_, functions)| functions.len() > 1)
        .collect()
}

/// `path` without its modules: each lower-case identifier before a `::`, but
/// one before its own arguments.
fn short(path: &str) -> String {
    let mut out = String::new();
    let mut at = 0;
    while at < path.len() {
        let rest = &path[at..];
        let word = rest
            .find(|c: char| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        if word == 0 {
            let next = rest.chars().next().map_or(1, char::len_utf8);
            out.push_str(&rest[..next]);
            at += next;
            continue;
        }
        let module = rest.starts_with(|c: char| c.is_lowercase())
            && rest[word..].starts_with("::")
            && !rest[word + 2..].starts_with(['<', '{']);
        if module {
            at += word + 2;
        } else {
            out.push_str(&rest[..word]);
            at += word;
        }
    }
    out
}

/// `text` without what its string literals hold.
fn unquoted(text: &str) -> String {
    let text = text.replace("'\"'", "' '");
    let mut out = String::new();
    let (mut quoted, mut escaped) = (false, false);
    for c in text.chars() {
        if c == '"' && !escaped {
            quoted = !quoted;
            out.push(c);
        } else if !quoted {
            out.push(c);
        }
        escaped = quoted && c == '\\' && !escaped;
    }
    out
}

/// The length of the bracketed text `text` starts with.
fn bracketed(text: &str) -> usize {
    let mut depth = 0usize;
    let mut before = ' ';
    for (at, c) in text.char_indices() {
        match c {
            '<' | '(' | '[' | '{' => depth += 1,
            '>' if matches!(before, '-' | '=') => {}
            '>' | ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        if depth == 0 {
            return at + c.len_utf8();
        }
        before = c;
    }
    text.len()
}

/// The parts of `text` that `separator` divides outside any bracket.
fn split<'a>(text: &'a str, separator: &str) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let (mut start, mut at) = (0, 0);
    while at < text.len() {
        let rest = &text[at..];
        if rest.starts_with(separator) {
            parts.push(&text[start..at]);
            at += separator.len();
            start = at;
        } else if rest.starts_with(['<', '(', '[', '{']) {
            at += bracketed(rest);
        } else {
            at += rest.chars().next().map_or(1, char::len_utf8);
        }
    }
    parts.push(&text[start..]);
    parts
}

/// The arguments of `<..>`, lifetimes left out.
fn arguments(generics: &str) -> Vec<&str> {
    let inner = generics
        .strip_prefix('<')
        .and_then(|rest| rest.strip_suffix('>'))
        .unwrap_or_default();
    split(inner, ", ")
        .into_iter()
        .filter(|argument| !argument.is_empty() && !argument.starts_with('\''))
        .collect()
}

/// The last segment of a type's path, without its arguments, and those.
fn named(ty: &str) -> (&str, Vec<&str>) {
    let ty = ty.trim_start_matches('&');
    let segments = split(ty, "::");
    let mut segments = segments.iter().rev();
    let mut last = segments.next().copied().unwrap_or_default();
    // `Name::<T>`: the arguments are a segment of their own.
    let mut generics = "";
    if last.starts_with('<') {
        generics = last;
        last = segments.next().copied().unwrap_or_default();
    }
    match last.find('<') {
        Some(at) if at > 0 => (&last[..at], arguments(&last[at..])),
        _ => (last, arguments(generics)),
    }
}

fn holds_no_name(ty: &str) -> bool {
    let (name, arguments) = named(ty);
    arguments.is_empty() && NO_NAME.contains(&name)
}

fn is_set(ty: &str) -> bool {
    SETS.contains(&named(ty).0)
}

/// Whether parsing `ty` from text may build a set: any type but those known not
/// to, a type parameter included.
fn parses_a_set(ty: &str) -> bool {
    !holds_no_name(ty) && !PRIMITIVES.contains(&ty)
}

/// Whether converting `from` to `to` may decode a name or build a set: `to` is
/// a set, or is decoded as a type that may hold a name, or `from` is made of
/// attributes, whatever `to` is, a type parameter included.
fn converts_to_a_set(from: &[&str], to: &str) -> bool {
    let (name, of) = named(to);
    is_set(to)
        || (DECODED_BY_TRY_FROM.contains(&name) && !of.iter().all(|ty| holds_no_name(ty)))
        || from
            .iter()
            .any(|ty| ty.contains("AttributeTypeAndValue") && !holds_no_name(ty))
}

/// Whether the call of `method` on `qualifier` with `generics` decodes a type
/// that may hold a name, or builds a set.
fn reported(qualifier: &str, method: &str, generics: &str) -> bool {
    let given = arguments(generics);
    let decodes_given = || !given.first().is_some_and(|ty| holds_no_name(ty));
    let as_trait = qualifier
        .strip_prefix('<')
        .and_then(|rest| rest.strip_suffix('>'))
        .map(|rest| split(rest, " as "));
    if let Some([this, of]) = as_trait.as_deref() {
        let (of, of_arguments) = named(of);
        return match of {
            "Decode" | "DecodeOwned" | "DecodePem" | "DecodeValue" => !holds_no_name(this),
            "Reader" => matches!(method, "decode" | "context_specific") && decodes_given(),
            "FromStr" => parses_a_set(this),
            "TryFrom" => converts_to_a_set(&of_arguments, this),
            "TryInto" => of_arguments.iter().any(|to| converts_to_a_set(&[this], to)),
            _ => false,
        };
    }
    let (on, on_arguments) = named(qualifier);
    match method {
        "decode_as" | "decode_into" | "decode_msg" => decodes_given(),
        // Each decodes an extension of the type asked for.
        "get" | "filter" => (on.starts_with("TbsCert") || X509.contains(&on)) && decodes_given(),
        "decode_explicit" | "decode_implicit" => {
            on == "ContextSpecific" && !on_arguments.iter().all(|ty| holds_no_name(ty))
        }
        "add" | "extend" | "from_iter" | "insert" | "insert_ordered" => {
            matches!(on, "SetOf" | "SetOfVec")
        }
        // `str::parse`; another type's `parse` is its own function.
        "parse" => on == "str" && given.first().is_some_and(|ty| parses_a_set(ty)),
        "encode_from_string" => is_set(qualifier),
        "load_pem_chain" => true,
        _ => false,
    }
}

/// Whether writing `ty` may write a name's value: any type but those known to
/// hold none, a type parameter included.
fn writes_a_value(ty: &str) -> bool {
    let name = named(ty).0;
    name != ONLY_WRITTEN && (!holds_no_name(ty) || name == ATTRIBUTE)
}

/// Whether the call of `method` on `qualifier` with `generics` writes a type
/// that may hold a name's value. A length alone is not reported: the
/// placeholder is one octet, as the tag it stands for.
fn encodes(qualifier: &str, method: &str, generics: &str) -> bool {
    let given = arguments(generics);
    let writes_given = || given.first().is_none_or(|ty| writes_a_value(ty));
    // Behind a reference or a pointer type too.
    let prints = |ty: &str| PRINTED.iter().any(|printed| ty.contains(printed));
    let as_trait = qualifier
        .strip_prefix('<')
        .and_then(|rest| rest.strip_suffix('>'))
        .map(|rest| split(rest, " as "));
    if let Some([this, of]) = as_trait.as_deref() {
        return match named(of).0 {
            "Encode" | "EncodePem" | "EncodeValue" => {
                !matches!(method, "encoded_len" | "value_len") && writes_a_value(this)
            }
            "AsExtension" => method == "to_extension" && writes_a_value(this),
            "Display" | "ToString" => prints(this),
            _ => false,
        };
    }
    match (named(qualifier).0, method) {
        ("Any", "encode_from")
        | ("Document" | "SecretDocument", "encode_msg")
        | ("SliceWriter", "context_specific" | "encode") => writes_given(),
        ("Argument", "new_display") => given.iter().any(|ty| prints(ty)),
        _ => false,
    }
}

/// `function` without what an edit elsewhere in its file moves: the place of
/// an `impl`, and the closures in it, which are read as the function's own.
fn enclosing(function: &str) -> String {
    placeless(function.split("::{closure#").next().unwrap_or_default())
}

/// `function` without the place in its file of the `impl` it is in.
fn placeless(function: &str) -> String {
    let Some((before, rest)) = function.split_once("<impl at ") else {
        return function.to_owned();
    };
    let (place, after) = rest.split_once('>').unwrap_or((rest, ""));
    let file = place.split(':').next().unwrap_or_default();
    format!("{before}<impl at {file}>{after}")
}

/// Each function of `mir` that writes a type that may hold a name's value, the
/// call, and on how many lines it has it.
fn encoders(mir: &str) -> BTreeMap<(String, String), usize> {
    let mut found = BTreeMap::new();
    each_line(mir, |function, line| {
        // A line may name one call twice, as a value and in its type.
        let calls: BTreeSet<String> = all_paths(line)
            .into_iter()
            .filter(|call| {
                parts(call).is_some_and(|(qualifier, method, generics)| {
                    encodes(&qualifier, method, generics)
                })
            })
            .map(short)
            .collect();
        for call in calls {
            *found.entry((enclosing(function), call)).or_default() += 1;
        }
    });
    found
}

/// What [`decoders`] reads in MIR.
#[derive(Default)]
struct Read {
    /// Each function and each call or function value in it that is reported.
    found: BTreeSet<(String, String)>,
    /// The `GENERIC` functions read instantiated, whatever the type.
    instantiated: BTreeSet<&'static str>,
}

/// Calls `visit` on each line of `mir` that is code, without what its string
/// literals hold, with the function it is of.
fn each_line(mir: &str, mut visit: impl FnMut(&str, &str)) {
    let mut function = "";
    for line in mir.lines() {
        if let Some(header) = ["fn ", "const ", "static "]
            .iter()
            .find_map(|keyword| line.strip_prefix(keyword))
        {
            let end = header.find("(_1: ").or_else(|| header.find("() -> "));
            function = &header[..end.unwrap_or(header.len())];
            continue;
        }
        let line = line.trim_start();
        if ["debug ", "scope ", "//"]
            .iter()
            .any(|start| line.starts_with(start))
        {
            continue;
        }
        visit(function, &unquoted(line));
    }
}

/// The qualifier, the method and the generic arguments of the path `call`.
fn parts(call: &str) -> Option<(String, &str, &str)> {
    let mut segments = split(call, "::");
    let generics = if segments.last().is_some_and(|last| last.starts_with('<')) {
        segments.pop().unwrap_or_default()
    } else {
        ""
    };
    let method = segments.pop()?;
    Some((segments.join("::"), method, generics))
}

fn decoders(mir: &str) -> Read {
    let mut read = Read::default();
    each_line(mir, |function, line| {
        for call in all_paths(line) {
            let Some((qualifier, method, generics)) = parts(call) else {
                continue;
            };
            let path = if qualifier.is_empty() {
                method.to_owned()
            } else {
                format!("{qualifier}::{method}")
            };
            let mut judged = !qualifier.is_empty() && reported(&qualifier, method, generics);
            if let Some(generic) = GENERIC.iter().find(|generic| **generic == short(&path))
                && !generics.is_empty()
            {
                read.instantiated.insert(generic);
                judged = !arguments(generics).iter().all(|ty| holds_no_name(ty));
            }
            if judged {
                read.found.insert((placeless(function), short(call)));
            }
        }
    });
    read
}

/// The paths of `line` and of each brace group in it, where MIR writes the
/// function that a value of a function item's type calls, as one a function
/// returns is called.
fn all_paths(line: &str) -> Vec<&str> {
    let mut found = paths(line);
    for (at, _) in line.match_indices('{') {
        let group = &line[at..at + bracketed(&line[at..])];
        let inner = group
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'));
        found.extend(paths(inner.unwrap_or_default()));
    }
    found
}

/// The paths of values in a line of MIR: what stands between blanks and the
/// punctuation around it, a bracket's contents kept whole.
fn paths(line: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let (mut start, mut at) = (0, 0);
    while at < line.len() {
        let rest = &line[at..];
        let c = rest.chars().next().unwrap_or(' ');
        // A `(` or `{` that starts a word, and a call's arguments, are read
        // for the paths they hold; a path's own brackets are kept whole.
        if c == '<' || (matches!(c, '(' | '{') && line[start..at].ends_with("::")) {
            at += bracketed(rest);
            continue;
        }
        if matches!(
            c,
            ' ' | ',' | ';' | '=' | '&' | '(' | ')' | '[' | ']' | '{' | '}'
        ) {
            if start < at {
                found.push(&line[start..at]);
            }
            start = at + c.len_utf8();
        }
        at += c.len_utf8();
    }
    if start < line.len() {
        found.push(&line[start..]);
    }
    found
}

/// The MIR of the library of `package` in the workspace at `dir`, built under
/// `target` with `flags`, with or without debug assertions.
fn mir(dir: &Path, target: &Path, package: &str, flags: &[&str], assertions: bool) -> String {
    let cargo = |arguments: &[&str]| {
        let mut command = without_the_callers_build(Command::new(env!("CARGO")), dir);
        let output = command
            .env("CARGO_TARGET_DIR", target)
            .env("CARGO_INCREMENTAL", "0")
            .env("CARGO_PROFILE_DEV_DEBUG", "0")
            // An optimised build's MIR has functions inlined into their callers.
            .env("CARGO_PROFILE_DEV_OPT_LEVEL", "0")
            .env("CARGO_PROFILE_DEV_DEBUG_ASSERTIONS", assertions.to_string())
            .args(arguments)
            .output()
            .expect("cargo runs");
        assert!(
            output.status.success(),
            "cargo {arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    // Cargo does not compile what it holds as built, so what an earlier run
    // wrote would be read.
    cargo(&["clean", "--offline", "--quiet", "-p", package]);
    let out = target.join(format!("{package}.mir"));
    let emit = format!("--emit=mir={}", out.display());
    let mut arguments = vec!["rustc", "--offline", "--quiet", "--lib", "-p", package];
    arguments.extend(flags);
    arguments.extend(["--", emit.as_str()]);
    cargo(&arguments);
    std::fs::read_to_string(out).unwrap()
}

/// Where the builds of these tests are kept, each test under its own name, so
/// a later run compiles no dependency again.
fn builds(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("name-decoders-{name}"))
}

/// The builds of the engine to read, as feature flags and whether with debug
/// assertions: every feature, each set `make lint-features` lints, which
/// compiles the `not(feature)` code, and the product's without the test-only
/// features or debug assertions.
fn engine_builds() -> Vec<(Vec<String>, bool)> {
    let file = read("scripts/package-features.txt");
    let host = file.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        (words.next() == Some("host"))
            .then(|| words.next())
            .flatten()
    });
    let set = |set: &str| {
        let mut flags = vec!["--no-default-features".to_owned()];
        if set != "-" {
            flags.extend(["--features".to_owned(), set.to_owned()]);
        }
        flags
    };
    let mut builds: Vec<_> = host
        .chain(["verify"])
        .map(|name| (set(name), true))
        .collect();
    assert!(builds.len() > 1, "no host set read");
    builds.push((vec!["--all-features".to_owned()], true));
    builds.push((set("retrieval"), false));
    builds
}

/// The normal and build dependencies of the application, in `cargo
/// metadata`'s JSON, that could decode a name, however they are declared.
fn decoder_dependencies(metadata: &str) -> Vec<String> {
    let metadata: serde_json::Value = serde_json::from_str(metadata).unwrap();
    let packages = metadata["packages"].as_array().unwrap();
    let application = packages
        .iter()
        .find(|package| package["name"] == "rssig")
        .expect("the application");
    application["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|dependency| dependency["kind"] != "dev")
        .filter_map(|dependency| dependency["name"].as_str())
        .filter(|name| READ_FROM.iter().any(|(decoder, _)| decoder == name))
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_decoder_among_the_applications_dependencies_is_found_however_declared() {
    let metadata = r#"{"packages": [{"name": "rssig", "dependencies": [
        {"name": "der", "kind": null, "rename": "asn1", "target": null},
        {"name": "x509-cert", "kind": "build", "target": "cfg(unix)"},
        {"name": "x509-cert", "kind": "dev"},
        {"name": "serde", "kind": null}
    ]}]}"#;
    assert_eq!(decoder_dependencies(metadata), ["der", "x509-cert"]);
}

/// A release of a crate of `READ_FROM` may add a decoder `reported` does not
/// name, or an encoder `encodes` does not, which would pass unseen.
#[test]
fn the_decoders_are_listed_for_the_locked_releases() {
    let lock = read("Cargo.lock");
    for (name, version) in READ_FROM {
        let locked: Vec<&str> = lock
            .split("[[package]]")
            .filter_map(|package| {
                package
                    .strip_prefix(&format!("\nname = \"{name}\"\nversion = \""))?
                    .split('"')
                    .next()
            })
            .collect();
        assert_eq!(
            locked,
            [version],
            "{name} changed: add what it newly decodes with to `reported`, what it newly \
             encodes with to `encodes` and the spelling to `SPELLINGS` or `WRITTEN`, then move `READ_FROM`"
        );
    }
}

#[test]
#[ignore = "compiles the engine; `make lint` runs it"]
fn the_compiled_engine_decodes_and_encodes_a_name_only_where_listed() {
    let target = builds("engine");
    let (mut seen, mut instantiated) = ([false; LISTED.len()], BTreeSet::new());
    let mut written = [false; ENCODED.len()];
    let mut model = [false; MODEL.len()];
    let of_the_model = |function: &str, call: &str| {
        let function = enclosing(function);
        MODEL.iter().position(|(model, [within, end])| {
            *model == function && (call.contains(within) || call.ends_with(end))
        })
    };
    for (flags, assertions) in engine_builds() {
        let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
        let mir = mir(root(), &target, "rssig-engine", &flags, assertions);
        let read = decoders(&mir);
        let mut unlisted = Vec::new();
        for (function, call) in &read.found {
            if let Some(at) = of_the_model(function, call) {
                model[at] = true;
                continue;
            }
            let listed = LISTED
                .iter()
                .position(|(path, listed)| is(function, path) && call == listed);
            match listed {
                Some(at) => seen[at] = true,
                None => unlisted.push((function, call)),
            }
        }
        assert!(
            unlisted.is_empty(),
            "{flags:?} decodes a name or builds a set in (function, call) {unlisted:#?}: \
             use crate::universal_string or crate::set_order, or add a type that holds no name and \
             takes no arguments to NO_NAME"
        );
        let functions = read.found.iter().map(|(function, _)| function);
        let shared = sharing(functions, LISTED.map(|(path, _)| path));
        assert!(shared.is_empty(), "rename one of each: {shared:#?}");
        instantiated.extend(read.instantiated);
        let mut unlisted = Vec::new();
        let encoders = encoders(&mir);
        let functions = encoders.keys().map(|(function, _)| function);
        let shared = sharing(functions, ENCODED.map(|(path, _, _)| path));
        assert!(shared.is_empty(), "rename one of each: {shared:#?}");
        for ((function, call), count) in encoders {
            if let Some(at) = of_the_model(&function, &call) {
                model[at] = true;
                continue;
            }
            let listed = ENCODED.iter().position(|(path, listed, lines)| {
                is(&function, path) && call == *listed && count == *lines
            });
            match listed {
                Some(at) => written[at] = true,
                None => unlisted.push((function, call, count)),
            }
        }
        assert!(
            unlisted.is_empty(),
            "{flags:?} writes what may hold a name's value in (function, call, lines of MIR) \
             {unlisted:#?}: use name_der, certificate_der or crl_der of crate::universal_string, \
             or list in ENCODED what holds no value of a certificate's or CRL's issuer or subject"
        );
    }
    // A site that is gone, or MIR this no longer reads, is not passed over.
    let gone: Vec<_> = LISTED
        .iter()
        .zip(seen)
        .filter_map(|(site, seen)| (!seen).then_some(site))
        .collect();
    assert!(gone.is_empty(), "listed and not found: {gone:#?}");
    let gone: Vec<_> = ENCODED
        .iter()
        .zip(written)
        .filter_map(|(site, written)| (!written).then_some(site))
        .collect();
    assert!(gone.is_empty(), "listed and not found: {gone:#?}");
    assert_eq!(model, [true; MODEL.len()], "a model that reads no field");
    assert_eq!(
        instantiated,
        BTreeSet::from(GENERIC),
        "a generic helper no call of which is read"
    );
    // The application decodes none: it has no crate of `READ_FROM` to do it
    // with.
    let metadata = without_the_callers_build(Command::new(env!("CARGO")), root())
        .env_remove("CARGO_TARGET_DIR")
        .args(["metadata", "--locked", "--offline", "--no-deps"])
        .args(["--format-version", "1"])
        .output()
        .expect("cargo runs");
    assert!(metadata.status.success(), "{metadata:?}");
    assert_eq!(
        decoder_dependencies(&String::from_utf8(metadata.stdout).unwrap()),
        [""; 0],
        "the application can decode a name: read its library here too"
    );
}

/// A function for each spelling, and `allowed`, which holds what is not to be
/// reported.
const SPELLINGS: &str = r#"
use core::str::FromStr;
use der::DecodePem;
use der::asn1::AnyRef;
use der::asn1::{OctetStringRef, SetOf, SetOfVec, UintRef};
use der::{Any, Decode, Document, Reader, Sequence, SliceReader, TagMode};
use der::TagNumber;
use der::asn1::ContextSpecific;
use x509_cert::{Certificate, TbsCertificate};
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::request::CertReq;
use x509_cert::spki::AlgorithmIdentifier;
use x509_cert::ext::pkix::{BasicConstraints, SubjectAltName, name::GeneralName};
use x509_cert::name::Name as Subject;
use x509_cert::name::{Name, RelativeDistinguishedName};

type Dn = Name;
type Members = Vec<AttributeTypeAndValue>;

pub fn inferred(raw: &[u8]) -> usize {
    let name: Name = Decode::from_der(raw).unwrap();
    name.0.len()
}
pub fn alias(raw: &[u8]) -> bool {
    Subject::from_der(raw).is_ok()
}
pub fn type_alias(raw: &[u8]) -> bool {
    Dn::from_der(raw).is_ok()
}
pub fn function_value(raws: &[&[u8]]) -> usize {
    raws.iter().copied().map(Name::from_der).count()
}
pub fn reader(raw: &[u8]) -> usize {
    let mut reader = SliceReader::new(raw).unwrap();
    let name: Name = reader.decode().unwrap();
    name.0.len()
}
pub fn any(value: &Any) -> usize {
    let name: Vec<GeneralName> = value.decode_as().unwrap();
    name.len()
}
pub fn extension(tbs: &TbsCertificate) -> bool {
    let found: Option<(bool, SubjectAltName)> = tbs.get().unwrap();
    found.is_some()
}
pub fn nested(raw: &[u8]) -> usize {
    let names: Vec<GeneralName> = Decode::from_der(raw).unwrap();
    names.len()
}
pub fn as_type<T: for<'a> Decode<'a>>(raw: &[u8]) -> Option<T> {
    T::from_der(raw).ok()
}
pub fn generic_call(raw: &[u8]) -> bool {
    let name: Option<Name> = as_type(raw);
    name.is_some()
}
pub fn generic_value(raws: &[&[u8]]) -> usize {
    raws.iter().copied().filter_map(as_type::<Name>).count()
}
pub fn explicit(raw: &[u8]) -> bool {
    let mut reader = SliceReader::new(raw).unwrap();
    ContextSpecific::<Name>::decode_explicit(&mut reader, TagNumber::N0).is_ok()
}
pub fn decode_into(value: OctetStringRef<'_>) -> bool {
    let name: der::Result<Name> = value.decode_into();
    name.is_ok()
}
pub fn context_specific(raw: &[u8]) -> bool {
    let mut reader = SliceReader::new(raw).unwrap();
    let name: der::Result<Option<Name>> = reader.context_specific(TagNumber::N0, TagMode::Explicit);
    name.is_ok()
}
pub fn parsed<T: FromStr>(written: &str) -> Option<T> {
    written.parse().ok()
}
pub fn parsed_by_trait<T: FromStr>(written: &str) -> Option<T> {
    T::from_str(written).ok()
}
pub fn gathered<T: TryFrom<Members>>(members: Members) -> Option<T> {
    T::try_from(members).ok()
}
pub fn gathered_into<T>(members: Members) -> Option<T>
where
    Members: TryInto<T>,
{
    members.try_into().ok()
}
fn give() -> impl Fn(&'static [u8]) -> der::Result<Name> {
    Name::from_der
}
pub fn returned(raw: &'static [u8]) -> bool {
    give()(raw).is_ok()
}
fn give_generic() -> impl Fn(&'static [u8]) -> Option<Name> {
    as_type::<Name>
}
pub fn returned_generic(raw: &'static [u8]) -> bool {
    give_generic()(raw).is_some()
}
pub fn context_try_from(value: AnyRef<'_>) -> bool {
    ContextSpecific::<Name>::try_from(value).is_ok()
}
pub fn context_try_into(value: AnyRef<'_>) -> bool {
    let name: der::Result<ContextSpecific<Name>> = value.try_into();
    name.is_ok()
}
pub fn algorithm(raw: &[u8]) -> bool {
    AlgorithmIdentifier::<Name>::try_from(raw).is_ok()
}
pub fn implicit(raw: &[u8]) -> bool {
    let mut reader = SliceReader::new(raw).unwrap();
    ContextSpecific::<Name>::decode_implicit(&mut reader, TagNumber::N0).is_ok()
}
pub fn pem(raw: &[u8]) -> bool {
    Certificate::from_pem(raw).is_ok()
}
pub fn filtered(tbs: &TbsCertificate) -> usize {
    tbs.filter::<SubjectAltName>().count()
}
fn each(read: &dyn Fn(&'static [u8]) -> der::Result<Name>, raws: &[&'static [u8]]) -> usize {
    raws.iter().filter(|raw| read(raw).is_ok()).count()
}
pub fn lent(raws: &[&'static [u8]]) -> usize {
    let read = Name::from_der;
    each(&read, raws)
}
pub fn lent_in_place(raws: &[&'static [u8]]) -> usize {
    each(&Name::from_der, raws)
}
pub fn set_extend(set: &mut SetOfVec<AttributeTypeAndValue>, members: Members) {
    set.extend(members).unwrap();
}
pub fn document(raw: &[u8]) -> bool {
    Document::try_from(raw).unwrap().decode_msg::<Name>().is_ok()
}
pub fn chain(raw: &[u8]) -> usize {
    Certificate::load_pem_chain(raw).unwrap().len()
}
pub fn request(raw: &[u8]) -> bool {
    CertReq::try_from(raw).is_ok()
}
pub fn set_try_into(members: Members) -> usize {
    let set: SetOfVec<AttributeTypeAndValue> = members.try_into().unwrap();
    set.len()
}
pub fn rdn_try_from(members: Members) -> usize {
    RelativeDistinguishedName::try_from(members).unwrap().0.len()
}
pub fn set_insert(set: &mut SetOfVec<AttributeTypeAndValue>, member: AttributeTypeAndValue) {
    set.insert(member).unwrap();
}
pub fn set_add(set: &mut SetOfVec<AttributeTypeAndValue>, member: AttributeTypeAndValue) {
    set.add(member).unwrap();
}
pub fn set_insert_ordered(
    set: &mut SetOf<AttributeTypeAndValue, 2>,
    member: AttributeTypeAndValue,
) {
    set.insert_ordered(member).unwrap();
}
pub fn written(name: &str) -> bool {
    Name::encode_from_string(name).is_ok()
}
pub fn set_from_iter(members: Members) -> usize {
    SetOfVec::from_iter(members).unwrap().len()
}
pub fn text(written: &str) -> usize {
    let name: Name = written.parse().unwrap();
    name.0.len()
}
pub fn text_from_str(written: &str) -> usize {
    Name::from_str(written).unwrap().0.len()
}
#[derive(Sequence)]
pub struct Derived {
    pub name: Name,
}

pub fn allowed(raw: &[u8], tbs: &TbsCertificate, mut members: Members) -> usize {
    let number = UintRef::from_der(raw).is_ok();
    let attribute = AttributeTypeAndValue::from_der(raw).unwrap();
    let constraints: Option<(bool, BasicConstraints)> = tbs.get().unwrap();
    let octets: Result<[u8; 4], _> = <[u8; 4]>::try_from(raw);
    let typed: Option<BasicConstraints> = as_type(raw);
    let count = core::str::from_utf8(raw).unwrap().parse::<u32>().is_ok()
        && core::str::from_utf8(raw).unwrap().parse::<f32>().is_ok()
        && core::str::from_utf8(raw).unwrap().parse::<f64>().is_ok();
    members.push(attribute);
    println!("Name::from_der(raw) '\"' <Name as Decode>::from_der");
    usize::from(number && typed.is_some() && count)
        + usize::from(constraints.is_some() && octets.is_ok())
        + members.len()
}
"#;

/// A function for each spelling of an encode, and `not_written`, which holds
/// what is not to be reported. It follows `SPELLINGS` in one file.
const WRITTEN: &str = r#"
use der::asn1::{ContextSpecificRef, OctetString, Utf8StringRef};
use der::{Encode, EncodePem, EncodeValue, SliceWriter};
use x509_cert::ext::AsExtension;

pub fn to_der_of_a_variable(certificate: &Certificate) -> usize {
    let bound = &certificate.tbs_certificate.issuer;
    bound.to_der().unwrap().len()
}
pub fn to_der_by_trait(name: &Subject) -> bool {
    Encode::to_der(name).is_ok()
}
pub fn to_der_twice(name: &Dn) -> usize {
    let both = |name: &Dn| name.to_der().unwrap().len();
    both(name) + name.to_der().unwrap().len()
}
pub fn to_der_value(names: &[Name]) -> usize {
    names.iter().map(Name::to_der).count()
}
pub fn to_der_generic<T: Encode>(value: &T) -> bool {
    value.to_der().is_ok()
}
pub fn to_der_attribute(attribute: &AttributeTypeAndValue) -> bool {
    attribute.to_der().is_ok()
}
pub fn to_der_any(attribute: &AttributeTypeAndValue) -> bool {
    attribute.value.to_der().is_ok()
}
pub fn to_der_optional(certificate: &TbsCertificate) -> bool {
    Some(certificate.subject.clone()).to_der().is_ok()
}
pub fn to_der_context(name: &Name) -> bool {
    let value = ContextSpecificRef { tag_number: TagNumber::N0, tag_mode: TagMode::Explicit, value: name };
    value.to_der().is_ok()
}
fn give_to_der() -> impl Fn(&Name) -> der::Result<Vec<u8>> {
    Name::to_der
}
pub fn to_der_returned(name: &Name) -> bool {
    give_to_der()(name).is_ok()
}
pub fn to_vec(name: &Name, out: &mut Vec<u8>) -> bool {
    name.encode_to_vec(out).is_ok()
}
pub fn to_slice(name: &Name, out: &mut [u8]) -> bool {
    name.encode_to_slice(out).is_ok()
}
pub fn to_writer(name: &Name, out: &mut [u8]) -> bool {
    name.encode(&mut SliceWriter::new(out)).is_ok()
}
pub fn value_to_writer(name: &Name, out: &mut [u8]) -> bool {
    name.encode_value(&mut SliceWriter::new(out)).is_ok()
}
pub fn by_writer(name: &Name, out: &mut [u8]) -> bool {
    SliceWriter::new(out).encode(name).is_ok()
}
pub fn context_by_writer(name: &Name, out: &mut [u8]) -> bool {
    SliceWriter::new(out).context_specific(TagNumber::N0, TagMode::Explicit, name).is_ok()
}
pub fn to_text(certificate: &Certificate) -> bool {
    certificate.to_pem(der::pem::LineEnding::LF).is_ok()
}
pub fn to_any(name: &Name) -> bool {
    Any::encode_from(name).is_ok()
}
pub fn to_document(name: &Name) -> bool {
    Document::encode_msg(name).is_ok()
}
pub fn to_extension(names: &SubjectAltName, subject: &Name) -> bool {
    names.to_extension(subject, &[]).is_ok()
}
pub fn printed(name: &Name) -> String {
    name.to_string()
}
pub fn printed_rdn(names: &Name) -> Vec<String> {
    names.0.iter().map(ToString::to_string).collect()
}
pub fn printed_in_a_text(attribute: &AttributeTypeAndValue) -> String {
    format!("subject {attribute}")
}
pub fn printed_by_reference(name: &&mut Name) -> String {
    format!("{name}")
}
pub fn printed_by_trait(name: &Name, out: &mut core::fmt::Formatter<'_>) -> bool {
    core::fmt::Display::fmt(name, out).is_ok()
}
#[derive(Sequence)]
pub struct WrittenBack {
    pub subject: Name,
}

pub fn not_written(name: &Name, octets: &OctetString, number: u32, out: &mut [u8]) -> usize {
    let text = Utf8StringRef::new("name.to_der()").unwrap();
    let any = Any::encode_from(&text).is_ok() && octets.to_der().is_ok();
    let writer = SliceWriter::new(out).encode(&number).is_ok();
    println!("{number} {} <Name as Encode>::to_der", octets.as_bytes().len());
    usize::from(any && writer)
        + number.to_string().len()
        + usize::try_from(name.encoded_len().unwrap()).unwrap()
        + usize::try_from(name.value_len().unwrap()).unwrap()
}
"#;

#[test]
#[ignore = "compiles a crate of the engine's dependencies; `make lint` runs it"]
fn each_spelling_that_decodes_or_encodes_a_name_is_found_in_compiled_code() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("name-decoders-scratch-{}", std::process::id()));
    let _remove = Scratch::new(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"spellings\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
         [workspace]\n\
         [dependencies]\n\
         der = { version = \"0.7\", default-features = false, features = [\"alloc\", \"derive\", \"oid\"] }\n\
         x509-cert = { version = \"0.2\", default-features = false, features = [\"pem\"] }\n",
    )
    .unwrap();
    std::fs::write(dir.join("src/lib.rs"), [SPELLINGS, WRITTEN].concat()).unwrap();
    // The versions the engine is built with.
    std::fs::copy(root().join("Cargo.lock"), dir.join("Cargo.lock")).unwrap();
    let mir = mir(&dir, &builds("spellings"), "spellings", &[], true);
    let found = decoders(&mir).found;
    let in_function = |name: &str| found.iter().any(|(function, _)| function == name);
    for spelling in [
        "inferred",
        "alias",
        "type_alias",
        "function_value",
        "reader",
        "any",
        "extension",
        "nested",
        "as_type",
        "generic_call",
        "generic_value",
        "explicit",
        "decode_into",
        "context_specific",
        "parsed",
        "parsed_by_trait",
        "gathered",
        "gathered_into",
        "returned",
        "returned_generic",
        "context_try_from",
        "context_try_into",
        "algorithm",
        "implicit",
        "pem",
        "filtered",
        "set_extend",
        "lent",
        "lent_in_place",
        "document",
        "chain",
        "request",
        "written",
        "set_try_into",
        "rdn_try_from",
        "set_insert",
        "set_add",
        "set_insert_ordered",
        "set_from_iter",
        "text",
        "text_from_str",
    ] {
        assert!(in_function(spelling), "{spelling} is not found: {found:#?}");
    }
    assert!(
        found
            .iter()
            .any(|(function, _)| function.contains(">::decode_value")),
        "a derived decoder is not found: {found:#?}"
    );
    assert!(!in_function("allowed"), "{found:#?}");

    let found = encoders(&mir);
    let count = |name: &str| -> usize {
        let of = found.iter().filter(|((function, _), _)| function == name);
        of.map(|(_, count)| count).sum()
    };
    for spelling in [
        "to_der_of_a_variable",
        "to_der_by_trait",
        "to_der_value",
        "to_der_generic",
        "to_der_attribute",
        "to_der_any",
        "to_der_optional",
        "to_der_context",
        "to_der_returned",
        "to_vec",
        "to_slice",
        "to_writer",
        "value_to_writer",
        "by_writer",
        "context_by_writer",
        "to_text",
        "to_any",
        "to_document",
        "to_extension",
        "printed",
        "printed_rdn",
        "printed_in_a_text",
        "printed_by_reference",
        "printed_by_trait",
    ] {
        assert!(count(spelling) > 0, "{spelling} is not found: {found:#?}");
    }
    // One in the function and one in its closure.
    assert_eq!(count("to_der_twice"), 2, "{found:#?}");
    assert!(
        found
            .keys()
            .any(|(function, _)| function.ends_with(">::encode_value")),
        "a derived encoder is not found: {found:#?}"
    );
    assert_eq!(count("not_written"), 0, "{found:#?}");
}

#[test]
fn a_function_is_named_without_its_closures_and_the_place_of_its_impl() {
    for (written, named) in [
        ("a::load", "a::load"),
        ("a::load::{closure#5}::{closure#0}", "a::load"),
        (
            "a::<impl at engine/src/a.rs:5:1: 5:15>::load::{closure#0}",
            "a::<impl at engine/src/a.rs>::load",
        ),
    ] {
        assert_eq!(enclosing(written), named);
    }
}

/// Each condition of `encodes` and `encoders`, on lines as `rustc` writes them,
/// which `cargo test` runs without a build.
#[test]
fn an_encode_is_judged_by_the_type_the_mir_names() {
    let of = |line: &str| {
        let mir = format!("fn f(_1: &T) -> U {{\n    {line}\n}}\n");
        encoders(&mir).into_values().sum::<usize>()
    };
    for call in [
        "<RdnSequence as Encode>::to_der",
        "<RdnSequence as Encode>::encode::<SliceWriter<'_>>",
        "<RdnSequence as der::EncodePem>::to_pem",
        "<RdnSequence as EncodeValue>::encode_value::<W>",
        "<AttributeTypeAndValue as Encode>::to_der",
        "<der::Any as Encode>::to_der",
        "<T as Encode>::to_der",
        "<Vec<Header> as Encode>::to_der",
        "<SubjectAltName as AsExtension>::to_extension",
        "<RdnSequence as ToString>::to_string",
        "<RelativeDistinguishedName as std::fmt::Display>::fmt",
        "core::fmt::rt::Argument::<'_>::new_display::<&&mut RdnSequence>",
        "der::Any::encode_from::<RdnSequence>",
        "Document::encode_msg::<T>",
        "SecretDocument::encode_msg::<AttributeTypeAndValue>",
        "SliceWriter::<'_>::encode::<RdnSequence>",
        "SliceWriter::<'_>::context_specific::<RdnSequence>",
        "SliceWriter::<'_>::encode",
    ] {
        assert_eq!(of(&format!("_2 = {call}(copy _1) -> bb1;")), 1, "{call}");
    }
    for call in [
        "<RdnSequence as Encode>::encoded_len",
        "<RdnSequence as EncodeValue>::value_len",
        "<RdnSequence as Clone>::clone",
        "<SerialNumber as Encode>::to_der",
        "<BasicConstraints as AsExtension>::to_extension",
        "<SubjectAltName as AsExtension>::critical",
        "<der::Error as ToString>::to_string",
        "core::fmt::rt::Argument::<'_>::new_display::<u32>",
        "core::fmt::rt::Argument::<'_>::new_debug::<RdnSequence>",
        "der::Any::encode_from::<Utf8StringRef<'_>>",
        "der::Any::new::<RdnSequence>",
        "Document::encode_msg::<OctetString>",
        "SliceWriter::<'_>::encode::<u32>",
        "TrustStore::encode::<RdnSequence>",
        "TrustStore::encode_from::<RdnSequence>",
        "TrustStore::encode_msg::<RdnSequence>",
        "TrustStore::new_display::<RdnSequence>",
        "Document::from_msg::<RdnSequence>",
        "SliceWriter::<'_>::sequence::<RdnSequence>",
        "universal_string::name_der",
        "to_der",
    ] {
        assert_eq!(of(&format!("_2 = {call}(copy _1) -> bb1;")), 0, "{call}");
    }
    // What the engine only writes is still reported where it is decoded.
    let decode =
        "fn f(_1: &T) -> U {\n _2 = <Utf8StringRef<'_> as Decode<'_>>::from_der(copy _1);\n}\n";
    assert_eq!(decoders(decode).found.len(), 1);
    // Named twice on one line it is one call; what is no code is not read.
    let to_der = "<RdnSequence as Encode>::to_der";
    assert_eq!(of(&format!("_2 = {{{to_der}}}(const {to_der});")), 1);
    assert_eq!(of(&format!("debug name => const {to_der};")), 0);
    assert_eq!(of(&format!("// {to_der}")), 0);
    // A closure's are its function's.
    let mir = format!(
        "fn a::f(_1: &T) -> U {{\n _2 = {to_der}(copy _1);\n}}\n\
         fn a::f::{{closure#0}}(_1: &T) -> U {{\n _2 = {to_der}(copy _1);\n}}\n"
    );
    let two = [(("a::f".to_owned(), to_der.to_owned()), 2)];
    assert_eq!(encoders(&mir), BTreeMap::from(two));
}

#[test]
fn a_second_function_that_one_listed_path_stands_for_is_found() {
    let written = |functions: &[&str]| functions.iter().map(|f| f.to_string()).collect::<Vec<_>>();
    let root = written(&["check", "set_order::check", "other"]);
    let shared = sharing(&root, ["set_order::check", "a::other"]);
    assert_eq!(
        shared,
        BTreeMap::from([("set_order::check", root[..2].iter().collect())])
    );
    // One function with two calls, and another module's of that name.
    let apart = written(&["set_order::check", "set_order::check", "a::check"]);
    assert_eq!(sharing(&apart, ["set_order::check"]), BTreeMap::new());
}
