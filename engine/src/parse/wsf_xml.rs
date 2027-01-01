//! XML-dependent WSF placement validation, separate from text/block framing.
use alloc::{borrow::Cow, string::String, vec::Vec};
use anyhow::{Context, Result, ensure};
/// `signed` is where the signature block starts and ends; without one the file
/// has no signature element either.
pub(super) fn validate(text: &str, signed: Option<(usize, usize)>) -> Result<()> {
    super::xml::ensure_slots(text)?;
    let text = without_scripts(text);
    let doc = super::xml::parse(&text)?;
    let root = doc.root_element();
    let package = root.has_tag_name("package");
    ensure!(
        (package || root.has_tag_name("job")) && root.tag_name().namespace().is_none(),
        "WSF requires an unqualified job or package root"
    );
    let jobs: Vec<_> = root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "job")
        .collect();
    let job = if package {
        ensure!(
            jobs.iter()
                .all(|n| n.parent() == Some(root) && n.tag_name().namespace().is_none()),
            "a job of a WSF package must be its unqualified child"
        );
        *jobs.last().context("WSF package has no job")?
    } else {
        ensure!(jobs.len() == 1, "nested WSF jobs unsupported");
        root
    };
    let signatures: Vec<_> = root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "signature")
        .collect();
    let Some((start, after)) = signed else {
        ensure!(
            signatures.is_empty(),
            "WSF has a signature element without a signature"
        );
        return Ok(());
    };
    ensure!(
        signatures.len() == 1,
        "WSF requires exactly one signature element"
    );
    let node = signatures[0];
    ensure!(
        node.tag_name().namespace().is_none()
            && node.attributes().len() == 0
            && node.parent() == Some(job),
        "invalid WSF signature element"
    );
    ensure!(
        job.children().rfind(|n| n.is_element()) == Some(node),
        "WSF signature must be the last child element"
    );
    ensure!(
        node.range() == (start + 2..after - 2) && text[after..].starts_with("</job>"),
        "invalid WSF signature placement"
    );
    Ok(())
}

/// `text` with a space for each octet between a `<script>` tag and the next
/// `</script>`, so that every other octet keeps its place; as it is when it
/// opens with `<?XML`, in any letter case, which has scripts read as XML
/// (WSH-005). What is not closed is left for the parser to refuse.
fn without_scripts(text: &str) -> Cow<'_, str> {
    // The parser passes over a mark that the decoder left, a second one.
    let strict = text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .get(..5)
        .is_some_and(|open| open.eq_ignore_ascii_case("<?xml"));
    let mut out = String::new();
    // Up to where `text` is in `out`, and up to where it is read.
    let (mut copied, mut at) = (0, 0);
    while !strict && let Some(found) = text[at..].find('<') {
        at += found;
        let rest = &text[at..];
        let markup = [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>")]
            .into_iter()
            .find(|(open, _)| rest.starts_with(open));
        let end = match markup {
            Some((open, close)) => rest[open.len()..]
                .find(close)
                .map(|n| open.len() + n + close.len()),
            None => tag_end(rest),
        };
        let Some(end) = end else { break };
        at += end;
        let tag = &rest[..end];
        let opens = tag.strip_prefix("<script").is_some_and(|after| {
            after.starts_with([' ', '\t', '\r', '\n', '>']) && !after.ends_with("/>")
        });
        if opens {
            let Some(length) = script_length(&text[at..]) else {
                break;
            };
            out.reserve_exact(text.len() - out.len());
            out.push_str(&text[copied..at]);
            out.extend(core::iter::repeat_n(' ', length));
            at += length;
            copied = at;
        }
    }
    if copied == 0 {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[copied..]);
    Cow::Owned(out)
}

/// Past the `>` that ends the tag `text` starts with, outside a quoted value.
fn tag_end(text: &str) -> Option<usize> {
    let mut quote = None;
    for (at, octet) in text.bytes().enumerate() {
        match (quote, octet) {
            (Some(open), _) if open == octet => quote = None,
            (None, b'"' | b'\'') => quote = Some(octet),
            (None, b'>') => return Some(at + 1),
            _ => {}
        }
    }
    None
}

/// How many octets stand before the first end tag of the name `script`, in any
/// letter case; none unless it is `</script>`, with or without white space
/// before its `>`, as a host that reads XML loosely may end the script there.
fn script_length(text: &str) -> Option<usize> {
    let (at, name, after) = text.match_indices("</").find_map(|(at, _)| {
        let (name, after) = text[at + 2..].split_at_checked("script".len())?;
        let longer = after.starts_with(|c: char| {
            c.is_ascii_alphanumeric() || !c.is_ascii() || "-_.:".contains(c)
        });
        (name.eq_ignore_ascii_case("script") && !longer).then_some((at, name, after))
    })?;
    let closed = after
        .trim_start_matches([' ', '\t', '\r', '\n'])
        .starts_with('>');
    (name == "script" && closed).then_some(at)
}
