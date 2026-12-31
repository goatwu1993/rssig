//! Every relative link of a tracked Markdown file, and its `#fragment`, must
//! reach something (DOC-T018). A renamed heading or a moved document breaks
//! the links to it silently: GitHub shows the link, and the reader lands at
//! the top of a page, or on a 404.
//!
//! The Markdown is parsed with `pulldown-cmark` as CommonMark with GitHub's
//! tables, strikethrough, task lists and footnotes (`markdown_options`), so a
//! code span, a code block and an HTML comment hold no link, and a
//! reference-style link is one. A destination is read the way a browser
//! follows it from GitHub's rendering: CommonMark backslash escapes and
//! entities are decoded by the parser, and the path and the fragment are
//! then percent-decoded. A raw HTML `<a href>`, the `src` of `<img>`,
//! `<source>`, `<video>`, `<audio>` and `<track>`, and the `srcset` of
//! `<img>` and `<source>` are links too. A fragment names what GitHub gives
//! an id:
//!
//! - a heading (`slug_of`, `Slugger`); a raw HTML heading has an id too, but
//!   is reported, since this check does not compute it;
//! - an explicit anchor: the `id` or `name` of a raw HTML `<a>` tag (`read_html`).
//!
//! The rules are what GitHub's own rendering of scratch pages gave on
//! 2026-12-31 (DOC-T023), read through its contents API and in a browser.
//!
//! A target with a scheme (`https:`, `mailto:`), a protocol-relative `//` one
//! and an autolink open something else, and are not read.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

use crate::{markdown_options, tasks::tracked_files};

/// The repository's tracked files and the directories above them, by path
/// from the root with `/` separators, so a link is resolved against what
/// GitHub shows (exactly cased names, nothing untracked).
struct Repo {
    files: BTreeSet<String>,
    /// The files that are symbolic links: GitHub shows the path one holds,
    /// not its target, so no fragment names anything in it.
    symlinks: BTreeSet<String>,
    directories: BTreeSet<String>,
}

impl Repo {
    fn new(files: impl IntoIterator<Item = String>) -> Self {
        let files: BTreeSet<String> = files.into_iter().collect();
        let mut directories = BTreeSet::new();
        for file in &files {
            for (at, _) in file.match_indices('/') {
                directories.insert(file[..at].to_string());
            }
        }
        Repo {
            files,
            symlinks: BTreeSet::new(),
            directories,
        }
    }
}

/// What a Markdown document links to and what a link may name in it.
#[derive(Debug, Default, PartialEq)]
struct Document {
    /// Each link destination as written once CommonMark has decoded its
    /// escapes and entities: `path?query#fragment`, still percent-encoded.
    links: Vec<String>,
    /// The ids a fragment may name: heading slugs and explicit anchors.
    anchors: BTreeSet<String>,
    /// The raw HTML headings (`h1` to `h6`). GitHub gives one an id and counts
    /// it when it numbers a repeated slug.
    raw_headings: Vec<String>,
}

/// GitHub's heading ids: the slug of a heading's text, made unique within
/// the document.
#[derive(Default)]
struct Slugger {
    occurrences: BTreeMap<String, u32>,
}

impl Slugger {
    fn slug(&mut self, text: &str) -> String {
        let original = slug_of(text);
        let mut result = original.clone();
        while self.occurrences.contains_key(&result) {
            let count = self.occurrences.entry(original.clone()).or_insert(0);
            *count += 1;
            result = format!("{original}-{count}");
        }
        self.occurrences.insert(result.clone(), 0);
        result
    }
}

/// `text` lowercased one character at a time, as GitHub does: a final `Σ` is
/// `σ`, where `str::to_lowercase` gives `ς`.
fn lowercase(text: &str) -> String {
    text.chars().flat_map(char::to_lowercase).collect()
}

/// The slug of `text` before it is made unique: lowercased, only word
/// characters, hyphens and spaces kept, each space a hyphen. `\w` is what
/// GitHub keeps: alphabetic characters, marks, decimal digits, connector
/// punctuation and the two joiners.
fn slug_of(text: &str) -> String {
    static DROPPED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^\w\- ]").unwrap());
    DROPPED.replace_all(&lowercase(text), "").replace(' ', "-")
}

/// `text` without its YAML front matter, which GitHub shows as a table: a
/// first line of `---`, and everything up to and including the next line that
/// is `---`. Only at the very top, and only when it closes; elsewhere `---`
/// is a rule or a setext heading's underline.
fn without_front_matter(text: &str) -> &str {
    let Some(rest) = text
        .strip_prefix("---\n")
        .or_else(|| text.strip_prefix("---\r\n"))
    else {
        return text;
    };
    let mut offset = 0;
    for line in rest.split_inclusive('\n') {
        offset += line.len();
        if line.trim_end() == "---" {
            return &rest[offset..];
        }
    }
    text
}

/// The links and anchors of one Markdown text.
fn parse_document(text: &str) -> Document {
    use pulldown_cmark::{Event, LinkType, Parser, Tag, TagEnd};
    let mut document = Document::default();
    let mut slugger = Slugger::default();
    // The text of the heading being read, and the images it is inside of
    // (an image shows no text, so its alt text is no part of the id).
    let mut heading: Option<String> = None;
    let mut images = 0usize;
    // A footnote reference shows its number, which is part of a heading's id;
    // the numbers follow the first references. A heading inside a footnote
    // has no id.
    let mut footnotes: Vec<String> = Vec::new();
    let mut in_footnotes = 0usize;
    // The raw HTML of the block being read, scanned whole: a tag may span
    // lines, which the parser reports one line at a time.
    let mut block: Option<String> = None;
    for event in Parser::new_ext(without_front_matter(text), markdown_options()) {
        match event {
            Event::Start(Tag::Heading { .. }) => heading = Some(String::new()),
            Event::End(TagEnd::Heading(_)) => {
                // A heading with nothing left for a slug has no id.
                if let Some(text) = heading.take()
                    && in_footnotes == 0
                    && !slug_of(&text).is_empty()
                {
                    document.anchors.insert(slugger.slug(&text));
                }
            }
            Event::Start(Tag::FootnoteDefinition(_)) => in_footnotes += 1,
            Event::End(TagEnd::FootnoteDefinition) => in_footnotes -= 1,
            Event::FootnoteReference(name) => {
                let name = lowercase(&name);
                let known = footnotes.iter().position(|known| *known == name);
                let index = known.unwrap_or_else(|| {
                    footnotes.push(name);
                    footnotes.len() - 1
                });
                if let Some(heading) = &mut heading {
                    heading.push_str(&(index + 1).to_string());
                }
            }
            Event::Start(Tag::Image { dest_url, .. }) => {
                images += 1;
                document.links.push(dest_url.into_string());
            }
            Event::End(TagEnd::Image) => images -= 1,
            Event::Start(Tag::Link {
                link_type,
                dest_url,
                ..
            }) if !matches!(link_type, LinkType::Autolink | LinkType::Email) => {
                document.links.push(dest_url.into_string());
            }
            Event::Text(text) | Event::Code(text) if images == 0 => {
                if let Some(heading) = &mut heading {
                    heading.push_str(&text);
                }
            }
            Event::Start(Tag::HtmlBlock) => block = Some(String::new()),
            Event::End(TagEnd::HtmlBlock) => {
                if let Some(html) = block.take() {
                    read_html(&html, &mut document);
                }
            }
            Event::Html(html) => match &mut block {
                Some(block) => block.push_str(&html),
                None => read_html(&html, &mut document),
            },
            Event::InlineHtml(html) => read_html(&html, &mut document),
            _ => {}
        }
    }
    document
}

/// The links and anchors of raw HTML: `href` of `<a>`, `src` of `<img>`,
/// `<source>`, `<video>`, `<audio>` and `<track>`, `srcset` of `<img>` and
/// `<source>`, and the `id` and `name` of `<a>`, lowercased as GitHub does.
/// GitHub keeps an id on other tags too, but not on each tag in each place;
/// `<a>` is the one way to write an anchor here. A comment holds nothing, and
/// attribute names and tag names are case-insensitive.
fn read_html(html: &str, document: &mut Document) {
    for (tag, attributes) in html_tags(html) {
        if matches!(tag.as_str(), "h1" | "h2" | "h3" | "h4" | "h5" | "h6") {
            document.raw_headings.push(tag.clone());
        }
        // A browser uses the first of a repeated attribute.
        let mut seen = BTreeSet::new();
        for (name, value) in attributes {
            if !seen.insert(name.clone()) {
                continue;
            }
            let value = decode_entities(&value);
            match (tag.as_str(), name.as_str()) {
                ("a", "href") | ("img" | "source" | "video" | "audio" | "track", "src") => {
                    document.links.push(url_value(&value));
                }
                ("img" | "source", "srcset") => {
                    // `url [descriptor], url [descriptor]`.
                    for candidate in value.split(',') {
                        if let Some(url) = candidate.split_whitespace().next() {
                            document.links.push(url_value(url));
                        }
                    }
                }
                ("a", "id" | "name") => {
                    document.anchors.insert(value.to_ascii_lowercase());
                }
                _ => {}
            }
        }
    }
}

/// A URL attribute as a browser reads it from GitHub's page: every tab and
/// line break removed, and trailing control characters and spaces stripped. A
/// leading space stays: GitHub puts the directory before it, so the link opens
/// nothing. So does a `\`, which a browser reads as `/`: another viewer need
/// not.
fn url_value(value: &str) -> String {
    value
        .replace(['\t', '\n', '\r'], "")
        .trim_end_matches(|c: char| c <= ' ')
        .to_string()
}

/// `text` with the character references of an HTML attribute value decoded:
/// the five XML entities, `&nbsp;`, and decimal and hexadecimal numbers. A
/// reference that is none of these, or names no character, stays as written
/// (so a link written with another named entity, `&sol;`, is reported).
fn decode_entities(text: &str) -> String {
    let mut decoded = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        decoded.push_str(&rest[..at]);
        rest = &rest[at..];
        let reference = rest
            .find(';')
            .filter(|end| *end <= 10)
            .map(|end| &rest[1..end]);
        let character = reference.and_then(|name| match name {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some('\u{A0}'),
            _ => {
                let number = name.strip_prefix('#')?;
                // Digits only: `from_str_radix` and `parse` take a sign.
                let code = match number.strip_prefix(['x', 'X']) {
                    Some(hex) if hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
                        u32::from_str_radix(hex, 16).ok()?
                    }
                    None if number.bytes().all(|b| b.is_ascii_digit()) => number.parse().ok()?,
                    _ => return None,
                };
                char::from_u32(code).filter(|c| *c != '\0')
            }
        });
        match (character, reference) {
            (Some(c), Some(name)) => {
                decoded.push(c);
                rest = &rest[name.len() + 2..];
            }
            _ => {
                decoded.push('&');
                rest = &rest[1..];
            }
        }
    }
    decoded.push_str(rest);
    decoded
}

/// The start tags of `html` with their attributes, names lowercased. A
/// comment, a bogus comment (`<!x`, `</ x`, `<?x`) and an end tag are
/// skipped, and a tag that never closes is dropped.
fn html_tags(html: &str) -> Vec<(String, Vec<(String, String)>)> {
    let bytes = html.as_bytes();
    let mut tags = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'<' {
            at += 1;
            continue;
        }
        if html[at..].starts_with("<!--") {
            // A comment ends at `-->` or `--!>`, and `<!-->` and `<!--->` are
            // empty ones, as a browser reads them.
            let rest = &html[at + 4..];
            if rest.starts_with('>') {
                at += 5;
            } else if rest.starts_with("->") {
                at += 6;
            } else {
                let end = [("-->", 3), ("--!>", 4)]
                    .iter()
                    .filter_map(|(close, length)| rest.find(close).map(|end| end + length))
                    .min();
                match end {
                    Some(end) => at += 4 + end,
                    None => break,
                }
            }
            continue;
        }
        // A bogus comment (`<!x`, `<![CDATA[`, `</` and a character that
        // starts no tag name) and a processing instruction end at the first
        // `>`, whatever they hold. An end tag (`</` and a letter) is read as
        // a tag, so a quoted `>` in its attributes does not end it.
        let end_tag =
            html[at..].starts_with("</") && bytes.get(at + 2).is_some_and(u8::is_ascii_alphabetic);
        if !end_tag
            && ["<!", "</", "<?"]
                .iter()
                .any(|open| html[at..].starts_with(open))
        {
            match html[at..].find('>') {
                Some(end) => at += end + 1,
                None => break,
            }
            continue;
        }
        at += if end_tag { 2 } else { 1 };
        if !bytes.get(at).is_some_and(u8::is_ascii_alphabetic) {
            continue;
        }
        let start = at;
        // A tag name runs to white space, `/` or `>`.
        while bytes
            .get(at)
            .is_some_and(|b| !b.is_ascii_whitespace() && !matches!(*b, b'/' | b'>'))
        {
            at += 1;
        }
        let tag = html[start..at].to_ascii_lowercase();
        let mut attributes = Vec::new();
        let closed = loop {
            while bytes
                .get(at)
                .is_some_and(|b| b.is_ascii_whitespace() || *b == b'/')
            {
                at += 1;
            }
            match bytes.get(at) {
                None => break false,
                Some(b'>') => {
                    at += 1;
                    break true;
                }
                Some(_) => {}
            }
            let start = at;
            // A `=` that starts an attribute is part of its name.
            if bytes.get(at) == Some(&b'=') {
                at += 1;
            }
            while bytes
                .get(at)
                .is_some_and(|b| !b.is_ascii_whitespace() && !matches!(*b, b'=' | b'>' | b'/'))
            {
                at += 1;
            }
            let name = html[start..at].to_ascii_lowercase();
            while bytes.get(at).is_some_and(u8::is_ascii_whitespace) {
                at += 1;
            }
            let mut value = String::new();
            if bytes.get(at) == Some(&b'=') {
                at += 1;
                while bytes.get(at).is_some_and(u8::is_ascii_whitespace) {
                    at += 1;
                }
                match bytes.get(at) {
                    Some(&quote @ (b'"' | b'\'')) => {
                        at += 1;
                        let start = at;
                        while bytes.get(at).is_some_and(|b| *b != quote) {
                            at += 1;
                        }
                        if at >= bytes.len() {
                            break false;
                        }
                        value = html[start..at].to_string();
                        at += 1;
                    }
                    _ => {
                        let start = at;
                        while bytes
                            .get(at)
                            .is_some_and(|b| !b.is_ascii_whitespace() && *b != b'>')
                        {
                            at += 1;
                        }
                        value = html[start..at].to_string();
                    }
                }
            }
            // The name has at least one byte: a leading `=` is taken above,
            // and any other byte that is not white space, `/` or `>` is taken
            // by the loop, so the scan always advances.
            attributes.push((name, value));
        };
        if closed && !end_tag {
            tags.push((tag, attributes));
        }
    }
    tags
}

/// `text` with each `%XX` replaced by its byte, or `None` when the result is
/// not UTF-8. A `%` not followed by two hexadecimal digits stays as written,
/// as a browser reads it.
fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let pair = bytes.get(at + 1..at + 3).and_then(|pair| {
            let digit = |b: u8| (b as char).to_digit(16);
            Some((digit(pair[0])? * 16 + digit(pair[1])?) as u8)
        });
        match (bytes[at], pair) {
            (b'%', Some(byte)) => {
                decoded.push(byte);
                at += 3;
            }
            (byte, _) => {
                decoded.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8(decoded).ok()
}

/// Whether `target` opens something outside the repository: a URL with a
/// scheme (a letter, then letters, digits, `+`, `-` or `.`, then `:`, before
/// any `/`, `?` or `#`) or a protocol-relative `//` one.
fn is_external(target: &str) -> bool {
    let first = target.split(['/', '?', '#']).next().unwrap_or("");
    target.starts_with("//")
        || first.split_once(':').is_some_and(|(scheme, _)| {
            scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        })
}

/// The lower and the higher line of one of GitHub's line anchors on a source file
/// (`L10`, `L10-L12`, `L10C2-L12C8`), or `None` when `fragment` is none.
/// GitHub marks the same lines for `L12-L10`.
fn line_range(fragment: &str) -> Option<(u64, u64)> {
    fn position(text: &str) -> Option<u64> {
        let rest = text.strip_prefix('L')?;
        let (line, column) = rest.split_once('C').unwrap_or((rest, "1"));
        let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        (number(line) && number(column)).then_some(())?;
        // A number too large for the type is no line of any file.
        Some(line.parse().unwrap_or(u64::MAX))
    }
    match fragment.split_once('-') {
        Some((from, to)) => {
            let (from, to) = (position(from)?, position(to)?);
            Some((from.min(to), from.max(to)))
        }
        None => position(fragment).map(|line| (line, line)),
    }
}

/// The path a destination names from the file at `from`: `Ok((path,
/// directory))` with `directory` set when the destination ends with `/`, `.`
/// or `..`, or `Err` with the reason it names nothing. Each segment is
/// percent-decoded on its own, as a browser reads it: `%2e%2e` is `..`, and a
/// `%2F` stays a character of its segment, which no file name can hold.
/// GitHub opens `a%2Fb.md` and `a//b.md` as `a/b.md`; they are reported all the
/// same, since a checkout or another viewer need not.
fn resolve(from: &str, path: &str) -> Result<(String, bool), String> {
    let mut parts: Vec<String> = from.split('/').map(str::to_string).collect();
    parts.pop();
    let relative = match path.strip_prefix('/') {
        Some(rest) => {
            parts.clear();
            rest
        }
        None => path,
    };
    let mut segments = Vec::new();
    for raw in relative.split('/') {
        let segment =
            percent_decode(raw).ok_or_else(|| "is not valid percent-encoded UTF-8".to_string())?;
        if segment.contains('/') {
            return Err("has an encoded slash (`%2F`) in a path segment".to_string());
        }
        segments.push(segment);
    }
    let directory = matches!(segments.last().map(String::as_str), Some("" | "." | ".."));
    let last = segments.len() - 1;
    for (index, segment) in segments.into_iter().enumerate() {
        match segment.as_str() {
            "" if index == last => {}
            "" => return Err("has an empty path segment".to_string()),
            "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err("climbs above the repository root".to_string());
                }
            }
            _ => parts.push(segment),
        }
    }
    Ok((parts.join("/"), directory))
}

/// What is wrong with the link `target` in the file at `from`, or `None`.
fn link_problem(
    repo: &Repo,
    anchors: &BTreeMap<String, BTreeSet<String>>,
    lines: &dyn Fn(&str) -> Option<usize>,
    from: &str,
    target: &str,
) -> Option<String> {
    if is_external(target) {
        return None;
    }
    let (before, fragment) = target.split_once('#').unwrap_or((target, ""));
    let (path, query) = before.split_once('?').unwrap_or((before, ""));
    // `?plain=1` shows a Markdown file as source, where lines have anchors.
    let plain = query.split('&').any(|pair| pair == "plain=1");
    let Some(fragment) = percent_decode(fragment) else {
        return Some("is not valid percent-encoded UTF-8".to_string());
    };
    let (resolved, directory) = if path.is_empty() {
        (from.to_string(), false)
    } else {
        match resolve(from, path) {
            Ok(found) => found,
            Err(reason) => return Some(reason),
        }
    };
    let is_file = repo.files.contains(&resolved);
    // GitHub opens `docs` as `docs/`; the repository root is a directory.
    let is_directory = resolved.is_empty() || repo.directories.contains(&resolved);
    if !(if directory {
        is_directory
    } else {
        is_file || is_directory
    }) {
        let other = repo
            .files
            .iter()
            .chain(&repo.directories)
            .find(|name| name.eq_ignore_ascii_case(&resolved));
        if directory && is_file {
            return Some(format!("ends with `/`, but `{resolved}` is a file"));
        }
        return Some(match other {
            Some(other) => format!("does not exist (`{other}` is spelled differently)"),
            None => format!("does not exist: `{resolved}` is no tracked file or directory"),
        });
    }
    if fragment.is_empty() {
        return None;
    }
    if repo.symlinks.contains(&resolved) {
        return Some(format!("follows the symbolic link `{resolved}`"));
    }
    // GitHub shows a directory's README below its files. Which of several it
    // shows was not tried, nor `.github`'s, which its documentation puts before
    // the root's.
    let mut document = resolved.clone();
    if !is_file {
        if !query.is_empty() {
            return Some("follows a directory with a query".to_string());
        }
        let is_readme = |file: &&String| {
            let (directory, name) = file.rsplit_once('/').unwrap_or(("", file));
            (directory == resolved || (resolved.is_empty() && directory == ".github"))
                && name.to_ascii_lowercase().starts_with("readme")
        };
        let own = format!("{resolved}/README.md");
        let own = own.trim_start_matches('/');
        let readmes: Vec<&String> = repo.files.iter().filter(is_readme).collect();
        match readmes[..] {
            [readme] if readme == own && anchors.contains_key(readme) => document = readme.clone(),
            _ => return Some("follows a directory without one `README.md` alone".to_string()),
        }
    }
    if !is_file || (resolved.ends_with(".md") && !plain) {
        // GitHub finds an id whatever the case of the fragment's ASCII letters;
        // others were not tried.
        let known = anchors.get(&document)?;
        (!known.contains(&fragment.to_ascii_lowercase()))
            .then(|| format!("names no heading or anchor of `{document}`"))
    } else {
        let Some((first, last)) = line_range(&fragment) else {
            return Some(format!(
                "is no line anchor (`L10`, `L10-L12`) of `{resolved}`"
            ));
        };
        match lines(&resolved) {
            None => Some(format!(
                "anchors a line of `{resolved}`, which is not UTF-8 text"
            )),
            Some(count) if first == 0 || last > count as u64 => Some(format!(
                "names lines {first} to {last}, which `{resolved}` of {count} lines does not have"
            )),
            Some(_) => None,
        }
    }
}

/// The problems of the links of `documents` (path from the root, text)
/// against `repo`, one per bad link, sorted.
fn link_problems(
    repo: &Repo,
    lines: &dyn Fn(&str) -> Option<usize>,
    documents: &BTreeMap<String, String>,
) -> Vec<String> {
    let parsed: BTreeMap<&String, Document> = documents
        .iter()
        .map(|(path, text)| (path, parse_document(text)))
        .collect();
    let anchors: BTreeMap<String, BTreeSet<String>> = parsed
        .iter()
        .map(|(path, document)| ((*path).clone(), document.anchors.clone()))
        .collect();
    let mut problems = BTreeSet::new();
    for (path, document) in &parsed {
        for tag in &document.raw_headings {
            problems.insert(format!(
                "{path}: a raw `<{tag}>` has an id this check does not compute: write a Markdown heading"
            ));
        }
        for target in &document.links {
            if let Some(problem) = link_problem(repo, &anchors, lines, path, target) {
                problems.insert(format!("{path}: link `{target}` {problem}"));
            }
        }
    }
    problems.into_iter().collect()
}

/// The tracked files of the repository at `root`, by path with `/`
/// separators: git's list, or without git (a source archive) every file
/// under `root` but build output and another checkout.
pub(crate) fn repository_paths(root: &Path) -> Vec<String> {
    match tracked_files() {
        Some(tracked) => tracked.iter().map(|path| relative(root, path)).collect(),
        None => walk_paths(root),
    }
}

/// The files under `root` that a source archive holds, by path with `/`
/// separators: regular files and links to one, but no build output (`target`
/// at the top and in the detached `fuzz`, `limbo`, `pkits` and `references` crates),
/// another checkout (a directory holding `.git`), an editor's by-product, a
/// link that leads nowhere, or a link to a directory, which is not followed.
fn walk_paths(root: &Path) -> Vec<String> {
    fn walk(root: &Path, build: &[PathBuf], dir: &Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if crate::by_product::local_by_product(&name) || name == ".git" {
                continue;
            }
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                if !build.contains(&path) && !path.join(".git").exists() {
                    walk(root, build, &path, found);
                }
            } else if kind.is_file() || (kind.is_symlink() && path.is_file()) {
                found.push(relative(root, &path));
            }
        }
    }
    let build: Vec<PathBuf> = [
        "target",
        "fuzz/target",
        "limbo/target",
        "pkits/target",
        "references/target",
    ]
    .iter()
    .map(|dir| root.join(dir))
    .collect();
    let mut found = Vec::new();
    walk(root, &build, root, &mut found);
    found.sort();
    found
}

/// `path` under `root`, with `/` separators.
fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap()
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// The extensions of Linguist's Markdown, MDX and Literate CoffeeScript, which
/// github/markup renders as Markdown, besides `.md`, and which the check does
/// not read: a file with one would be linked to without its anchors known.
const OTHER_MARKDOWN: [&str; 12] = [
    "markdown",
    "mdown",
    "mkdn",
    "mkd",
    "mkdown",
    "mdwn",
    "scd",
    "livemd",
    "ronn",
    "workbook",
    "mdx",
    "litcoffee",
];

/// The paths GitHub renders as Markdown that the check does not read: a
/// Markdown extension other than a lowercase `.md`, and the name
/// `contents.lr`.
fn unread_markdown(paths: &[String]) -> Vec<String> {
    paths
        .iter()
        .filter(|path| {
            path.rsplit('/').next() == Some("contents.lr")
                || path.rsplit_once('.').is_some_and(|(_, ext)| {
                    let lower = ext.to_ascii_lowercase();
                    (lower == "md" && ext != "md") || OTHER_MARKDOWN.contains(&lower.as_str())
                })
        })
        .map(|path| format!("{path} is Markdown to GitHub, but the link check reads only `.md`"))
        .collect()
}

/// Every tracked Markdown file, read, the repository around it, and the
/// problems of the files that could not be read (a tracked file deleted from
/// the work tree, one that is not UTF-8) and of the Markdown it does not
/// read: problems, not panics. A symbolic link is a file, but no document.
fn repository(root: &Path, paths: Vec<String>) -> (Repo, BTreeMap<String, String>, Vec<String>) {
    let symlinks: BTreeSet<String> = paths
        .iter()
        .filter(|path| root.join(path).is_symlink())
        .cloned()
        .collect();
    let mut documents = BTreeMap::new();
    let mut unreadable = unread_markdown(&paths);
    for path in paths
        .iter()
        .filter(|path| path.ends_with(".md") && !symlinks.contains(*path))
    {
        match std::fs::read_to_string(root.join(path)) {
            Ok(text) => {
                documents.insert(path.clone(), text);
            }
            Err(error) => unreadable.push(format!("{path}: {error}")),
        }
    }
    let repo = Repo {
        symlinks,
        ..Repo::new(paths)
    };
    (repo, documents, unreadable)
}

#[test]
fn every_markdown_link_and_fragment_reaches_its_target() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (repo, documents, unreadable) = repository(root, repository_paths(root));
    assert_eq!(unreadable, Vec::<String>::new());
    // A scan that read nothing, or lost a document, would pass.
    for read in [
        "README.md",
        "AGENTS.md",
        "TODO.md",
        "docs/testing.md",
        ".claude/skills/review-loop/SKILL.md",
    ] {
        assert!(documents.contains_key(read), "the scan reads {read}");
    }
    // A task document goes with its task, so none is named.
    assert!(
        documents.keys().any(|read| read.starts_with("docs/tasks/")),
        "the scan reads docs/tasks/"
    );
    let links: usize = documents
        .values()
        .map(|text| parse_document(text).links.len())
        .sum();
    assert!(links > 500, "the scan finds the links ({links})");
    let lines = |path: &str| {
        std::fs::read_to_string(root.join(path))
            .ok()
            .map(|text| text.lines().count())
    };
    assert_eq!(
        link_problems(&repo, &lines, &documents),
        Vec::<String>::new()
    );
}

/// A repository of the given files and Markdown documents.
fn fixture(files: &[&str], documents: &[(&str, &str)]) -> (Repo, BTreeMap<String, String>) {
    let paths = files
        .iter()
        .map(|path| path.to_string())
        .chain(documents.iter().map(|(path, _)| path.to_string()));
    (
        Repo::new(paths),
        documents
            .iter()
            .map(|(path, text)| (path.to_string(), text.to_string()))
            .collect(),
    )
}

/// The lines of a fixture file: a document's own, ten for any other file, and
/// none for `data.bin`, which is not text.
fn fixture_lines(documents: &BTreeMap<String, String>, path: &str) -> Option<usize> {
    match documents.get(path) {
        Some(text) => Some(text.lines().count()),
        None => (path != "data.bin").then_some(10),
    }
}

fn problems(files: &[&str], documents: &[(&str, &str)]) -> Vec<String> {
    let (repo, documents) = fixture(files, documents);
    link_problems(&repo, &|path| fixture_lines(&documents, path), &documents)
}

#[test]
fn a_heading_slug_follows_githubs_rule() {
    for (heading, slug) in [
        ("Hello, World!", "hello-world"),
        (
            "Already-hyphenated and_underscored",
            "already-hyphenated-and_underscored",
        ),
        // A removed character leaves its spaces: two hyphens.
        ("Decision — entry", "decision--entry"),
        ("What is `Retrieval`?", "what-is-retrieval"),
        ("1.2 Numbers (and 3)", "12-numbers-and-3"),
        ("Café §3 → ok ✅", "café-3--ok-"),
        // Every decimal digit is kept, and no superscript, fraction or
        // circled digit; a letter number and a circled letter are.
        ("١٢ १२ １２", "١٢-१२-１２"),
        ("Ⅳ Ⓐ 🄰 ㉠", "ⅳ-ⓐ-🄰-"),
        ("Step ① and x² ½ cup", "step--and-x--cup"),
        ("ÉCOLE", "école"),
        ("ΑΣ", "ασ"),
        ("İx", "i\u{307}x"),
        ("Tabs\tand  two", "tabsand--two"),
        ("A&B", "ab"),
        // A combining mark is part of the word.
        ("e\u{301}te\u{301}", "e\u{301}te\u{301}"),
        (
            "ก\u{E31}น ta\u{BCD} x\u{1E8D0}y",
            "ก\u{E31}น-ta\u{BCD}-x\u{1E8D0}y",
        ),
        (
            "☃\u{FE0F} a\u{200D}b a\u{200C}b",
            "\u{FE0F}-a\u{200D}b-a\u{200C}b",
        ),
        ("a\u{A0}b a‿b＿c", "ab-a‿b＿c"),
        // GitHub shows the emoji, and keeps the shortcode's word.
        ("A :rocket: b :+1:", "a-rocket-b-1"),
        ("", ""),
    ] {
        assert_eq!(slug_of(heading), slug, "{heading:?}");
    }
}

#[test]
fn a_repeated_heading_slug_takes_a_numeric_suffix_as_github_does() {
    let mut slugger = Slugger::default();
    let slugs: Vec<String> = ["Foo", "Foo", "Foo", "Foo 1", "Bar", "foo"]
        .iter()
        .map(|heading| slugger.slug(heading))
        .collect();
    // The third `Foo` is `foo-2`; `Foo 1` is `foo-1`, which is taken, so it
    // becomes `foo-1-1`; the last `foo` is the fourth.
    assert_eq!(slugs, ["foo", "foo-1", "foo-2", "foo-1-1", "bar", "foo-3"]);
    let document = parse_document("# A\n\n## A\n\n### A\n\n[x](#a-2)\n");
    assert_eq!(
        document.anchors.iter().collect::<Vec<_>>(),
        ["a", "a-1", "a-2"]
    );
}

#[test]
fn a_heading_id_is_made_of_the_text_a_reader_sees() {
    let document = parse_document(
        "# [Linked](x.md) *emphasis* ![image alt](i.png) <b>raw</b> `code` &amp; more\n\n\
         Setext heading\n-----\n\n\
         ```\n# not a heading\n```\n\n\
         <!-- # nor this -->\n\n    # nor this\n",
    );
    assert_eq!(
        document
            .anchors
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["linked-emphasis--raw-code--more", "setext-heading"]
    );
}

#[test]
fn a_heading_over_two_lines_with_a_footnote_or_with_no_word_has_githubs_id() {
    let document = parse_document(
        "Foo\nbar\n===\n\nTwo  \nhard\n---\n\n\
         # Named [^note]\n\n# Second [^other] ref\n\n# Again [^note]\n\n# Undefined [^nope]\n\n\
         #\n\n# ①\n\n#\n\n\
         [^note]: n\n\n    # Heading in note\n\n    > [^inner]: i\n\n    # Later in note\n\n[^other]: o\n\n# After\n",
    );
    assert_eq!(
        document
            .anchors
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        [
            "after",
            "again-1",
            "foobar",
            "named-1",
            "second-2-ref",
            "twohard",
            "undefined-nope"
        ]
    );
}

#[test]
fn a_raw_html_heading_is_reported_since_github_gives_it_an_id() {
    let text = "<h2 id=\"x\">Raw</h2>\n\n`<h3>` <h7>no heading</h7> <H1>a</H1>\n\n<!-- <h4> -->\n";
    assert_eq!(
        problems(&[], &[("README.md", text)]),
        [
            "README.md: a raw `<h1>` has an id this check does not compute: write a Markdown heading",
            "README.md: a raw `<h2>` has an id this check does not compute: write a Markdown heading",
        ]
    );
    for level in 1..=6 {
        let document = parse_document(&format!("<h{level}>x</h{level}>\n"));
        assert_eq!(document.raw_headings, [format!("h{level}")]);
    }
}

#[test]
fn a_raw_html_tag_gives_an_anchor_or_a_link_by_its_own_attributes_alone() {
    // GitHub keeps the `id` of a `<span>`; the check reads `<a>` alone.
    for (html, anchors) in [
        ("<a class=\"c\" id=\"X\">\n", vec!["x"]),
        ("<a title=\"t\" name=\"X\">\n", vec!["x"]),
        ("<span id=\"x\" name=\"y\">\n", vec![]),
    ] {
        let document = parse_document(html);
        assert_eq!(
            document.anchors.iter().collect::<Vec<_>>(),
            anchors,
            "{html}"
        );
    }
    let document = parse_document(
        "<p src=\"a.md\" srcset=\"b.md\" href=\"c.md\">\n<img alt=\"d.md\" src=\"e.png\">\n",
    );
    assert_eq!(document.links, ["e.png"]);
}

#[test]
fn a_symbolic_link_is_a_file_whose_text_no_fragment_names() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("repository-links-symlink-{}", std::process::id()));
        let _remove = crate::Scratch::new(&scratch);
        std::fs::create_dir_all(scratch.join("docs")).unwrap();
        std::fs::write(
            scratch.join("README.md"),
            "[a](copy.md) [b](copy.md#x) [c](dir) [d](dir/x.md) [e](gone.md) [f](copy.md?plain=1#L1)\n",
        )
        .unwrap();
        std::fs::write(scratch.join("docs/x.md"), "# X\n\n[broken](gone.md)\n").unwrap();
        std::fs::write(scratch.join("data.bin"), [0xFF]).unwrap();
        symlink("docs/x.md", scratch.join("copy.md")).unwrap();
        symlink("docs", scratch.join("dir")).unwrap();
        symlink("missing", scratch.join("gone.md")).unwrap();
        // Git's list names each link.
        let paths = [
            "README.md",
            "copy.md",
            "data.bin",
            "dir",
            "docs/x.md",
            "gone.md",
        ];
        let (repo, documents, unreadable) =
            repository(&scratch, paths.map(str::to_string).to_vec());
        assert_eq!(unreadable, Vec::<String>::new());
        assert_eq!(
            link_problems(&repo, &|path| fixture_lines(&documents, path), &documents),
            [
                "README.md: link `copy.md#x` follows the symbolic link `copy.md`",
                "README.md: link `copy.md?plain=1#L1` follows the symbolic link `copy.md`",
                "README.md: link `dir/x.md` does not exist: `dir/x.md` is no tracked file or directory",
                "docs/x.md: link `gone.md` does not exist: `docs/gone.md` is no tracked file or directory",
            ]
        );
    }
}

#[test]
fn a_fragment_on_a_directory_names_its_readme() {
    assert_eq!(
        problems(
            &["src/lib.rs"],
            &[
                (
                    "README.md",
                    "# Install\n\n[a](docs/#section) [b](docs#SECTION) [c](./#install) [d](/#install) \
                     [e](docs/#gone) [f](src/#section) [g](./#gone) [h](docs/?x=1#section)\n"
                ),
                ("docs/README.md", "# Section\n\n[up](../#install)\n"),
                // A bare fragment is the document's own.
                ("docs/a.md", "# Own\n\n[own](#own) [other](#section)\n"),
            ]
        ),
        [
            "README.md: link `./#gone` names no heading or anchor of `README.md`",
            "README.md: link `docs/#gone` names no heading or anchor of `docs/README.md`",
            "README.md: link `docs/?x=1#section` follows a directory with a query",
            "README.md: link `src/#section` follows a directory without one `README.md` alone",
            "docs/a.md: link `#section` names no heading or anchor of `docs/a.md`",
        ]
    );
    assert_eq!(
        problems(
            // A `README.md` that is no document, as a symbolic link is.
            &["link/README.md"],
            &[
                (
                    "README.md",
                    "# Root\n\n[a](./#root) [b](./#shown) [c](docs/#sub) [d](two/#two) [e](one/#one) [f](link/#x)\n"
                ),
                (".github/ReadMe.md", "# Shown\n"),
                ("docs/README.md", "# Sub\n"),
                ("two/README.md", "# Two\n"),
                ("two/readme.txt", ""),
                ("one/readme.md", "# One\n"),
            ]
        ),
        [
            "README.md: link `./#root` follows a directory without one `README.md` alone",
            "README.md: link `./#shown` follows a directory without one `README.md` alone",
            "README.md: link `link/#x` follows a directory without one `README.md` alone",
            "README.md: link `one/#one` follows a directory without one `README.md` alone",
            "README.md: link `two/#two` follows a directory without one `README.md` alone",
        ]
    );
}

#[test]
fn a_readme_in_github_alone_or_of_a_longer_name_is_not_the_directorys() {
    assert_eq!(
        problems(
            &[],
            &[
                (".github/README.md", "# Shown\n"),
                ("d/readme.README.md", "# X\n"),
                ("docs/a.md", "[a](../#shown) [b](../d/#x)\n"),
            ]
        ),
        [
            "docs/a.md: link `../#shown` follows a directory without one `README.md` alone",
            "docs/a.md: link `../d/#x` follows a directory without one `README.md` alone",
        ]
    );
}

#[test]
fn explicit_html_anchors_count_but_only_outside_comments_and_code() {
    let document = parse_document(
        "<a id=\"one\"></a> <A NAME='two'>x</A>\n\n\
         <a\n  href=\"gone.md\"\n  id=three>t</a>\n\n\
         <!--\n<a id=\"hidden\"></a>\n-->\n\n\
         `<a id=\"code\"></a>`\n\n```\n<a id=\"fenced\"></a>\n```\n\n\
         <span id=\"span\"></span> <a id=\"after\">ok</a> <a name=\"unclosed\n",
    );
    assert_eq!(
        document
            .anchors
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["after", "one", "three", "two"]
    );
    assert_eq!(document.links, ["gone.md"]);
}

#[test]
fn a_link_is_read_as_commonmark_and_a_browser_read_it() {
    let (repo, documents) = fixture(
        &["a b.md", "docs/é.md", "src/lib.rs", "Cargo.toml"],
        &[
            (
                "README.md",
                // Escapes and entities are decoded, a destination in angle
                // brackets may hold spaces, percent-encoding is decoded in
                // the path and the fragment, raw HTML links count, a query
                // and a line anchor are fine, a reference definition counts
                // when used.
                "[a](a\\ b.md) [b](<a b.md>) [c](a%20b.md#top-of-a-b) [d](docs/%C3%A9.md#%C3%A9)\n\
                 [e](docs&#47;é.md) [f](src/lib.rs#L9-L10) [g](Cargo.toml?plain=1#L1C2-L3C4)\n\
                 [h][r] <a href=\"docs/é.md#é\">i</a> <img src=\"a b.md\">\n\n\
                 [r]: docs/é.md#é\n\n[unused]: gone.md\n",
            ),
            ("a b.md", "# Top of a b\n"),
            ("docs/é.md", "# É\n"),
        ],
    );
    assert_eq!(
        link_problems(&repo, &|path| fixture_lines(&documents, path), &documents),
        Vec::<String>::new()
    );
}

#[test]
fn a_planted_broken_link_is_reported() {
    assert_eq!(
        problems(
            &["src/lib.rs"],
            &[
                (
                    "README.md",
                    "[gone](docs/gone.md) [case](Docs/b.md) <a href=\"nope.md\">x</a> \
                     ![img](missing.png) [dir](docs/) [dir2](nodir/) [up](../x.md) \
                     [empty](docs//b.md) [bad](a%FF.md) [code](src/lib.rs/..)\n"
                ),
                (
                    "docs/b.md",
                    "[back](../README.md) [root](/README.md) [self](b.md)\n"
                ),
            ]
        ),
        [
            "README.md: link `../x.md` climbs above the repository root",
            "README.md: link `Docs/b.md` does not exist (`docs/b.md` is spelled differently)",
            "README.md: link `a%FF.md` is not valid percent-encoded UTF-8",
            "README.md: link `docs//b.md` has an empty path segment",
            "README.md: link `docs/gone.md` does not exist: `docs/gone.md` is no tracked file or directory",
            "README.md: link `missing.png` does not exist: `missing.png` is no tracked file or directory",
            "README.md: link `nodir/` does not exist: `nodir` is no tracked file or directory",
            "README.md: link `nope.md` does not exist: `nope.md` is no tracked file or directory",
        ]
    );
}

#[test]
fn a_planted_broken_fragment_is_reported() {
    assert_eq!(
        problems(
            &["src/lib.rs"],
            &[
                (
                    "README.md",
                    "[ok](docs/b.md#section-one) [renamed](docs/b.md#section-1) \
                     [self](#intro) [upper](docs/b.md#É) [no self](#outro) [second](docs/b.md#dup-1) \
                     [third](docs/b.md#dup-2) [cased](docs/b.md#Section-One) \
                     [line](src/lib.rs#L3) [bad line](src/lib.rs#intro) \
                     [dir](docs/#section-one) [md line](docs/b.md#L3) [empty](docs/b.md#)\n\n\
                     # Intro\n"
                ),
                ("docs/b.md", "# Section one\n\n# Dup\n\n# Dup\n\n# É\n"),
            ]
        ),
        [
            "README.md: link `#outro` names no heading or anchor of `README.md`",
            "README.md: link `docs/#section-one` follows a directory without one `README.md` alone",
            "README.md: link `docs/b.md#L3` names no heading or anchor of `docs/b.md`",
            "README.md: link `docs/b.md#dup-2` names no heading or anchor of `docs/b.md`",
            "README.md: link `docs/b.md#section-1` names no heading or anchor of `docs/b.md`",
            "README.md: link `docs/b.md#É` names no heading or anchor of `docs/b.md`",
            "README.md: link `src/lib.rs#intro` is no line anchor (`L10`, `L10-L12`) of `src/lib.rs`",
        ]
    );
}

#[test]
fn what_is_not_a_relative_link_is_not_read() {
    assert_eq!(
        problems(
            &[],
            &[(
                "README.md",
                "[a](https://example.invalid/x.md#y) [b](mailto:a@b.invalid) <https://example.invalid/z> \
                 [c](//example.invalid/x) [d](file:gone.md) [e](a+b.c-d:gone.md) [f]()\n\n\
                 `[g](gone.md)`\n\n```\n[h](gone.md)\n```\n\n<!-- [i](gone.md) -->\n\n    [j](gone.md)\n"
            )]
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_scheme_is_a_letter_then_letters_digits_plus_hyphen_or_dot_before_a_colon() {
    for external in [
        "http://x",
        "mailto:a@b",
        "a+b.c-d:x",
        "//host/x",
        "https:#a",
    ] {
        assert!(is_external(external), "{external}");
    }
    for relative in [
        "a/b:c", "x.md#a:b", "./a:b", "1a:b", "a_b:c", "?q=a:b", ":x",
    ] {
        assert!(!is_external(relative), "{relative}");
    }
}

#[test]
fn percent_decoding_leaves_what_is_not_an_escape() {
    assert_eq!(percent_decode("a%20b%C3%A9").as_deref(), Some("a bé"));
    assert_eq!(percent_decode("100%").as_deref(), Some("100%"));
    assert_eq!(percent_decode("%zz%4").as_deref(), Some("%zz%4"));
    assert_eq!(percent_decode("%FF"), None);
}

#[test]
fn a_source_line_anchor_is_one_or_two_positions() {
    for (good, range) in [
        ("L1", (1, 1)),
        ("L10", (10, 10)),
        ("L10-L12", (10, 12)),
        ("L10C2", (10, 10)),
        ("L10C2-L12C8", (10, 12)),
        ("L12C8-L10C2", (10, 12)),
        ("L99999999999999999999999", (u64::MAX, u64::MAX)),
    ] {
        assert_eq!(line_range(good), Some(range), "{good}");
    }
    for bad in [
        "", "L", "l10", "L1-", "L1-12", "L1C", "L1C2C3", "10", "L1-L2-L3",
    ] {
        assert_eq!(line_range(bad), None, "{bad}");
    }
}

#[test]
fn a_line_anchor_names_lines_the_file_has() {
    assert_eq!(
        problems(
            &["src/lib.rs", "data.bin"],
            &[(
                "README.md",
                "[a](src/lib.rs#L1) [b](src/lib.rs#L10) [c](src/lib.rs#L10-L10) [d](src/lib.rs#L11) \
                 [e](src/lib.rs#L0) [f](src/lib.rs#L5-L3) [f2](src/lib.rs#L11-L3) [g](src/lib.rs#L99999999999999999999999) \
                 [h](data.bin#L1) [i](README.md?plain=1#L2) [j](README.md?plain=1#L3)\n\n"
            )]
        ),
        [
            "README.md: link `README.md?plain=1#L3` names lines 3 to 3, which `README.md` of 2 lines does not have",
            "README.md: link `data.bin#L1` anchors a line of `data.bin`, which is not UTF-8 text",
            "README.md: link `src/lib.rs#L0` names lines 0 to 0, which `src/lib.rs` of 10 lines does not have",
            "README.md: link `src/lib.rs#L11-L3` names lines 3 to 11, which `src/lib.rs` of 10 lines does not have",
            "README.md: link `src/lib.rs#L11` names lines 11 to 11, which `src/lib.rs` of 10 lines does not have",
            "README.md: link `src/lib.rs#L99999999999999999999999` names lines 18446744073709551615 to 18446744073709551615, which `src/lib.rs` of 10 lines does not have",
        ]
    );
}

#[test]
fn yaml_front_matter_holds_no_link_and_no_heading() {
    let document = parse_document(
        "---\nname: x\ndescription: see [gone](gone.md)\n---\n\n# Real\n[b](real.md)\n",
    );
    assert_eq!(document.links, ["real.md"]);
    assert_eq!(
        document
            .anchors
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["real"]
    );
    // CRLF closes it too; one that never closes is no front matter.
    let document = parse_document("---\r\nname: x\r\n---\r\n# Real\r\n");
    assert_eq!(
        document
            .anchors
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["real"]
    );
    let document = parse_document("---\nname: x\n\n# Real [a](a.md)\n");
    assert_eq!(document.links, ["a.md"]);
    // Not at the top, it is a rule and a heading, as on GitHub.
    let document = parse_document("text\n\n---\nname: x\n---\n");
    assert_eq!(
        document
            .anchors
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["name-x"]
    );
}

#[test]
fn a_raw_html_url_is_read_as_a_browser_reads_it_from_githubs_page() {
    let document = parse_document(
        "<a href=\"b.md \">t</a> <a href=\"c&#10;.md\">t</a> <img src=\"\td.png\n\">\n\n\
         <a href=\"docs&sol;e.md\">t</a> <a href=\" f.md\">t</a> \
         <a href=\"docs\\g.md?a\\b#c\\d\">t</a> [t](docs\\h.md)\n",
    );
    assert_eq!(
        document.links,
        [
            "b.md",
            "c.md",
            "d.png",
            "docs&sol;e.md",
            " f.md",
            "docs\\g.md?a\\b#c\\d",
            "docs\\h.md"
        ]
    );
}

#[test]
fn raw_html_attributes_decode_entities_and_the_first_repeat_wins() {
    let document = parse_document(
        "<a href=\"x&amp;y.md\" href=\"ignored.md\" id=\"a&#38;b\">t</a>\n\n\
         <a href=\"a&#x2F;b.md\">t</a> <a href=\"&bogus;.md\">t</a> <a href=\"&#0;.md\">t</a>\n\n\
         <picture><source srcset=\"s1.png 1x, s2.png 2x\" src=\"s3.png\"><img src=\"i.png\" \
         srcset=\"i2.png\"></picture>\n\n\
         <video src=\"v.mp4\"></video><audio src=\"au.mp3\"></audio><track src=\"t.vtt\">\n",
    );
    assert_eq!(
        document.links,
        [
            "x&y.md",
            "a/b.md",
            "&bogus;.md",
            "&#0;.md",
            "s1.png",
            "s2.png",
            "s3.png",
            "i.png",
            "i2.png",
            "v.mp4",
            "au.mp3",
            "t.vtt"
        ]
    );
    assert_eq!(
        document
            .anchors
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["a&b"]
    );
    assert_eq!(
        decode_entities("a&lt;b&gt;&quot;&apos;&nbsp;&"),
        "a<b>\"'\u{A0}&"
    );
    assert_eq!(
        decode_entities("&#x41;&#X42;&#67;&#xD800;&#;&;"),
        "ABC&#xD800;&#;&;"
    );
}

#[test]
fn an_encoded_slash_is_no_separator_and_an_encoded_dot_segment_is_one() {
    assert_eq!(
        problems(
            &["a/b.md", "a%2Fb.md", "c.md"],
            &[(
                "README.md",
                // `%2F` is a character of one segment, which no file
                // name holds; `%2e%2e` is `..`, and `%2E` is `.`.
                "[x](a%2Fb.md) [y](a/%2e%2e/c.md) [z](%2E/c.md) [w](a/%2e%2e/%2e%2e/c.md)\n"
            ),]
        ),
        [
            "README.md: link `a%2Fb.md` has an encoded slash (`%2F`) in a path segment",
            "README.md: link `a/%2e%2e/%2e%2e/c.md` climbs above the repository root",
        ]
    );
}

#[test]
fn a_plain_query_turns_a_markdown_target_into_source_with_line_anchors() {
    assert_eq!(
        problems(
            &[],
            &[
                (
                    "README.md",
                    "[a](docs/b.md?plain=1#L3) [b](docs/b.md?x=1&plain=1#L3-L4) \
                     [c](docs/b.md?plain=1#heading) [d](docs/b.md?plain=0#L3) \
                     [e](docs/b.md?plain=1#L3x) [f](docs/b.md#heading)\n"
                ),
                ("docs/b.md", "# Heading\n\n\n\n\n"),
            ]
        ),
        [
            "README.md: link `docs/b.md?plain=0#L3` names no heading or anchor of `docs/b.md`",
            "README.md: link `docs/b.md?plain=1#L3x` is no line anchor (`L10`, `L10-L12`) of `docs/b.md`",
            "README.md: link `docs/b.md?plain=1#heading` is no line anchor (`L10`, `L10-L12`) of `docs/b.md`",
        ]
    );
}

#[test]
fn markdown_that_is_not_a_lowercase_md_file_is_reported_not_skipped() {
    let paths: Vec<String> = [
        "README.md",
        "a/b.markdown",
        "c.MD",
        "d.Mkd",
        "e.mdown",
        "i.mdx",
        "j.LitCoffee",
        "k/contents.lr",
        "l.scd",
        "f.mdtxt",
        "f.mdtext",
        "f.lr",
        "my-contents.lr",
        "f.rs",
        "g.md.orig",
        "markdown",
        "h",
    ]
    .iter()
    .map(|path| path.to_string())
    .collect();
    assert_eq!(
        unread_markdown(&paths),
        [
            "a/b.markdown is Markdown to GitHub, but the link check reads only `.md`",
            "c.MD is Markdown to GitHub, but the link check reads only `.md`",
            "d.Mkd is Markdown to GitHub, but the link check reads only `.md`",
            "e.mdown is Markdown to GitHub, but the link check reads only `.md`",
            "i.mdx is Markdown to GitHub, but the link check reads only `.md`",
            "j.LitCoffee is Markdown to GitHub, but the link check reads only `.md`",
            "k/contents.lr is Markdown to GitHub, but the link check reads only `.md`",
            "l.scd is Markdown to GitHub, but the link check reads only `.md`",
        ]
    );
}

#[test]
fn the_scan_without_git_skips_build_output_checkouts_and_links_that_lead_nowhere() {
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-links-walk-{}", std::process::id()));
    let _remove = crate::Scratch::new(&scratch);
    let write = |path: &str| {
        let path = scratch.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "# x\n").unwrap();
    };
    for kept in [
        "README.md",
        "docs/a.md",
        "tests/target/b.md",
        "src/target.md",
    ] {
        write(kept);
    }
    for skipped in [
        "target/x.md",
        "fuzz/target/y.md",
        "limbo/target/z.md",
        "pkits/target/w.md",
        "references/target/u.md",
        "other/v.md",
        "docs/._a.md",
    ] {
        write(skipped);
    }
    std::fs::create_dir_all(scratch.join("other/.git")).unwrap();
    assert_eq!(
        walk_paths(&scratch),
        [
            "README.md",
            "docs/a.md",
            "src/target.md",
            "tests/target/b.md"
        ]
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        // An editor's lock leads nowhere, a link to a file is a file, and a
        // link to a directory is neither followed nor listed (it would
        // loop here).
        symlink("missing", scratch.join(".#README.md")).unwrap();
        symlink("missing", scratch.join("dangling.md")).unwrap();
        symlink("README.md", scratch.join("copy.md")).unwrap();
        symlink("..", scratch.join("docs/loop")).unwrap();
        assert_eq!(
            walk_paths(&scratch),
            [
                "README.md",
                "copy.md",
                "docs/a.md",
                "src/target.md",
                "tests/target/b.md"
            ]
        );
    }
}

#[test]
fn a_stray_equals_sign_starts_an_attribute_name_and_does_not_swallow_the_tag_end() {
    // The tag ends at its `>`; the text after it is text, not attributes. Inside
    // a raw HTML block, where an attribute name needs no valid start.
    let document = parse_document(
        "<div>\n<a =x>href=\"swallowed.md\"</a>\n<a =x href=\"two.md\">t</a>\n</div>\n",
    );
    assert_eq!(document.links, ["two.md"]);
}

#[test]
fn a_comment_ends_where_a_browser_ends_it() {
    // `<!-->` and `<!--->` are empty comments, and `--!>` closes one.
    for (html, links) in [
        (
            "<div><!--> <a href=\"live.md\">x</a></div>\n",
            vec!["live.md"],
        ),
        (
            "<div><!---> <a href=\"live.md\">x</a></div>\n",
            vec!["live.md"],
        ),
        (
            "<div><!-- c --!> <a href=\"live.md\">x</a> -->\n<a href=\"also.md\">x</a></div>\n",
            vec!["live.md", "also.md"],
        ),
        // An ordinary comment still hides what it holds, and an unclosed one
        // hides the rest.
        ("<div><!-- <a href=\"hid.md\">x</a> --></div>\n", vec![]),
        ("<div><!-- <a href=\"hid.md\">x</a></div>\n", vec![]),
    ] {
        assert_eq!(parse_document(html).links, links, "{html}");
    }
}

#[test]
fn a_numeric_reference_takes_digits_only_and_a_tag_name_runs_to_a_space() {
    assert_eq!(
        decode_entities("a&#+47;b&#x+2F;c&#-1;d&#4 7;e"),
        "a&#+47;b&#x+2F;c&#-1;d&#4 7;e"
    );
    assert_eq!(decode_entities("a&#47;b&#x2f;c"), "a/b/c");
    // `a_b` is another tag, whose `id` names nothing.
    let document = parse_document("<div>\n<a_b id=\"phantom\" href=\"x.md\">t</a_b>\n</div>\n");
    assert_eq!(document.links, Vec::<String>::new());
    assert!(document.anchors.is_empty(), "{:?}", document.anchors);
}

#[test]
fn a_directory_link_names_a_directory_the_root_or_a_file_not() {
    assert_eq!(
        problems(
            &["src/lib.rs"],
            &[(
                "docs/a.md",
                "[root](/) [dot](../) [dotdot](..) [here](.) [self](./) [src](../src/) \
                     [src2](../src) [file](../src/lib.rs/) [f2](../src/lib.rs/.) [f3](../src/lib.rs/x/..) [doc](a.md/) [mail](<a@b.invalid>) \
                     [mailto](mailto:a@b.invalid)\n\n<a@b.invalid> <https://x.invalid>\n"
            ),]
        ),
        [
            "docs/a.md: link `../src/lib.rs/.` ends with `/`, but `src/lib.rs` is a file",
            "docs/a.md: link `../src/lib.rs/` ends with `/`, but `src/lib.rs` is a file",
            "docs/a.md: link `../src/lib.rs/x/..` ends with `/`, but `src/lib.rs` is a file",
            "docs/a.md: link `a.md/` ends with `/`, but `docs/a.md` is a file",
            "docs/a.md: link `a@b.invalid` does not exist: `docs/a@b.invalid` is no tracked file or directory",
        ]
    );
    assert_eq!(
        parse_document("<a@b.invalid> <https://x.invalid>").links,
        Vec::<String>::new()
    );
}

#[test]
fn a_bogus_comment_an_end_tag_and_an_instruction_end_at_their_first_close_bracket() {
    // A browser ends each at its first `>`, so the `<a>` after it is live;
    // a `<!--` inside one opens nothing.
    for html in [
        "<div>\n<!x <!-- > <a href=\"live.md\">x</a>\n</div>\n",
        "<div>\n</ <!-- > <a href=\"live.md\">x</a>\n</div>\n",
        "<div>\n</1 <!-- > <a href=\"live.md\">x</a>\n</div>\n",
        "<div>\n</é <!-- > <a href=\"live.md\">x</a>\n</div>\n",
        // Not a tag name, so a quoted `>` still ends it, at the first `>`.
        "<div>\n</1 x=\">\"><a href=\"live.md\">x</a>\n</div>\n",
        "<div>\n<?x <!-- ?> <a href=\"live.md\">x</a>\n</div>\n",
        "<div>\n<![CDATA[ <!-- ]]> <a href=\"live.md\">x</a>\n</div>\n",
    ] {
        assert_eq!(parse_document(html).links, ["live.md"], "{html}");
    }
    // An end tag is read as a tag: a quoted `>` in its attributes does not
    // end it, and what it holds is no link.
    assert_eq!(
        parse_document("<div>\n</a href=\"end.md\">\n</div>\n").links,
        Vec::<String>::new()
    );
    assert_eq!(
        parse_document("<div>\n</a title=\"><a href='hid.md'>\">\n</div>\n").links,
        Vec::<String>::new()
    );
    assert_eq!(
        parse_document("<div>\n</a title=\">\"><a href=\"live.md\">x</a>\n</div>\n").links,
        ["live.md"]
    );
    // What such a construct holds is not a link.
    assert_eq!(
        parse_document("<div>\n<![CDATA[ <a href=\"hid.md\"> ]]>\n</div>\n").links,
        Vec::<String>::new()
    );
}
