//! The one way rssig reads XML: the documents of an MSIX/AppX package and a
//! `.wsf`, each refused first when the parser would reserve too much for it
//! (APPX-017, WSH-012), or its namespaces and attributes would cost
//! the parser too much (APPX-015, WSH-010).
//!
//! Before it reads, `parse` (`src/parse.rs`) of `roxmltree` 0.21.2 makes a list of
//! nodes with room for one at each `<` of the text and one of attributes with
//! room for one at each `=`, wherever they stand, in a comment too. A slot of
//! either takes 72 octets where a pointer has 64 bits. [`SLOTS`] bounds the two together.
//!
//! `roxmltree` copies every namespace in scope into each element that
//! declares one, but those whose prefix it declares again, looking for each among
//! those the element has so far; compares each
//! attribute of an element with those before it; and keeps the document's
//! distinct declarations sorted in one list, each new one moving those after
//! it. So its time grows with the square of what a document declares or a
//! tag holds. [`steps`] counts that work from above: a step is one comparison of
//! two names, and one more for each 32 octets that the longest names in play
//! may make it read, or the move of 16 entries of the list, which are of two octets
//! each: 32 octets read and written, as a comparison reads 32 of each name.
//! Two attributes that have a prefix take two comparisons, of the names of their
//! namespaces and, as these may be equal, of their local names.
//!
//! The count is an upper bound for `roxmltree` 0.21.2, the version
//! `engine/Cargo.toml` pins: another needs it checked again (BUILD-T066). By
//! its source:
//!
//! - `process_attribute` (`src/parse.rs:768-842`) looks for the prefix of each
//!   `xmlns:p` among those its tag has kept so far, and refuses one that is
//!   there; then `push_ns` keeps it. `d` is how many the tag keeps, as it
//!   writes them: for `xmlns` it looks for none (`push_ns(None, value)`), so one that a tag
//!   repeats is kept each time.
//! - `xmlns:xml` is looked for as the others are, but not kept (the branch
//!   `!is_xml_ns_uri`), as any other value of it is refused: `x` is how many a tag has, which
//!   no element below it sees.
//! - `resolve_namespaces` (`src/parse.rs:958-981`) gives an element whose tag kept
//!   none its parent's namespaces, all `m` of them, a repeated `xmlns` each time
//!   (`:963-965`). For any other it looks for each of the parent's among those
//!   the element has so far, by prefix (`exists`, `src/lib.rs:750-754`), and copies it if
//!   it is not there. So of a prefix that is declared again the element has its own alone:
//!   `n = d + (D - s)`, where `D` is how many distinct prefixes are in scope outside the
//!   element and `s` how many of those it declares again.
//! - All of that is at most `(n + x)(n + x + 1)/2` for the declarations looked
//!   for among those before them and for the namespaces not found, copied; `s d` for
//!   those declared again, each found among the `d` that come first; and `(m - D) n` for the parent's
//!   repeats of `xmlns`, each found among the `n`.
//! - `get_ns_idx_by_prefix` (`src/parse.rs:1255`) looks the prefix of the
//!   element and of each attribute that has one up among those in scope.
//! - `resolve_attributes` (`src/parse.rs:1014-1020`) compares each attribute
//!   with every earlier one of the element as an `ExpandedName`
//!   (`src/lib.rs:797`), whose `PartialEq` is derived over `uri`, an `Option`,
//!   and then `name`. So two with a prefix take a comparison of
//!   namespace names, `1 + V/32`, and, if those are equal, one of local names, `1 + L/32`:
//!   together at most `1 + (V + L)/32` and one. Two without take that of local names;
//!   one of each takes none and is counted as one.
//! - The prefix `xml` has a namespace that no text declares, given at
//!   `src/parse.rs:1000`. Nothing else is resolved so: an element of the prefix `xml` or
//!   `xmlns` is refused, and an attribute of the prefix `xmlns` declares.
//! - `push_ns` (`src/lib.rs:714-741`) keeps the document's distinct pairs of
//!   prefix and name sorted, that of `xml` from the start. A binary search
//!   among `k` looks at no more than `2 + log2 k`, and compares the prefix of
//!   each and, if it is equal, the name, no further than the declaration's own
//!   octets; `Vec::insert` then moves at most all `k`.
//!
//! The count keeps, beside the distinct declarations, the prefix of each
//! declaration of an open element, 16 octets each, how many declare each
//! prefix, and 40 octets for each open element that declares one. It reads
//! a tag no further than its declarations pass the limit, and no element past
//! the most nodes the parser reads, so it holds less than the parser would. A
//! prefix is looked for among `D` of them by at most `2 + log2 D` comparisons, where the
//! tag is counted `D` at least: so what the count takes is at most a small
//! multiple of the steps it allows, and of the text times that logarithm.
//!
//! A reference only shortens a value, and entities need a DTD, which is
//! refused. Markup is found by the rules of the parser's tokenizer; any text on
//! which the two could part is one the parser has refused by then.
use crate::quoted::in_words;
use alloc::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use alloc::{string::String, vec::Vec};
use anyhow::{Result, ensure};
use roxmltree::{Document, ParsingOptions};

/// The namespace the parser gives an attribute of the prefix `xml`, which no
/// text need declare.
const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";
/// What may stand between an attribute's name and its value, and before the name.
const AROUND_NAMES: [char; 5] = [' ', '\t', '\r', '\n', '='];

/// The most nodes of a document that is read, the document itself among them.
const NODES: u32 = 100_000;

/// The most `<` and `=` together of a document that is read, for each of which
/// the parser reserves a slot.
const SLOTS: usize = 1 << 22;

/// Parses `text`, without a DTD and of at most [`NODES`], unless the parser
/// would reserve more than [`SLOTS`] for it, or its
/// namespaces and attributes take more steps than [`budget`] allows.
pub(crate) fn parse(text: &str) -> Result<Document<'_>> {
    ensure_slots(text)?;
    let most = budget(text.len());
    ensure!(
        steps(text, most) <= most,
        "XML takes too many namespace and attribute comparisons to read"
    );
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: NODES,
        ..Default::default()
    };
    Ok(Document::parse_with_options(text, options).map_err(|error| XmlError(named(error)))?)
}

/// Refuses `text` when it has more than [`SLOTS`] `<` and `=` together.
pub(super) fn ensure_slots(text: &str) -> Result<()> {
    let slots = text.bytes().filter(|octet| matches!(octet, b'<' | b'='));
    ensure!(
        slots.count() <= SLOTS,
        "XML has too many < and = characters to read"
    );
    Ok(())
}

/// The steps a document of `octets` may take: 16 for each, and 2^20.
fn budget(octets: usize) -> u64 {
    (octets as u64).saturating_mul(16).saturating_add(1 << 20)
}

/// At least the steps the parser takes for the namespaces and attributes of
/// `text`, or, once they pass `most`, some number over it: `steps(text, most) <= most`
/// only if the whole text was counted, or, of text the parser refuses, all
/// that it reads. So it leaves early in two ways alone: with more than `most`, or
/// where the parser refuses the text.
fn steps(text: &str, most: u64) -> u64 {
    let mut total = 0u64;
    let mut depth = 0usize;
    let mut elements = 0u32;
    // The open elements that declare a namespace.
    let mut open: Vec<Open> = Vec::new();
    let mut prefixes = Prefixes::default();
    let mut kept = Kept::default();
    let mut rest = text;
    while let Some(at) = rest.find('<') {
        rest = &rest[at..];
        // What follows markup that ends at the first `end` after its start.
        let past = |start: &str, end: &str| {
            let body = &rest[start.len()..];
            body.find(end).map(|at| &body[at + end.len()..])
        };
        let next = if rest.starts_with("<!--") {
            past("<!--", "-->")
        } else if rest.starts_with("<![CDATA[") {
            past("<![CDATA[", "]]>")
        } else if rest.starts_with("<?") {
            past("<?", "?>")
        } else if rest.starts_with("<!") {
            // A DTD, or no markup: the parser refuses either here.
            None
        } else if let Some(name) = rest.strip_prefix("</") {
            if let Some(ended) = open.pop_if(|one| one.depth == depth) {
                prefixes.end(ended.first);
            }
            depth = depth.saturating_sub(1);
            Some(name)
        } else {
            let outer = open.last().map(|one| one.scope).unwrap_or_default();
            let Some(mut tag) = Tag::read(&rest["<".len()..], outer, &mut kept, most) else {
                return most.saturating_add(1);
            };
            tag.resolve(outer, &prefixes);
            total = tag.steps(total);
            elements += 1;
            // The parser refuses the last of these once it has read its tag.
            if total > most || elements == NODES {
                return total;
            }
            if tag.opens {
                depth += 1;
                if !tag.declared.is_empty() {
                    let first = prefixes.declare(&tag.declared);
                    let scope = tag.scope;
                    open.push(Open {
                        depth,
                        scope,
                        first,
                    });
                }
            }
            tag.after
        };
        // Markup that does not end, which the parser refuses.
        let Some(next) = next else { break };
        rest = next;
    }
    total
}

/// The distinct declarations of the document so far, by prefix, none for the
/// default namespace, and value as written. A reference is not read, so two
/// spellings of one value count as two where the parser keeps one.
///
/// Each look-up here compares the declaration with a number of others that
/// grows with the logarithm of theirs, and reads of each at most its own
/// octets, so all of them take time by the length of the text and that logarithm.
#[derive(Default)]
struct Kept<'a>(BTreeSet<(Option<&'a str>, &'a str)>);

impl<'a> Kept<'a> {
    /// The steps the parser takes to find `declared` among those it keeps and,
    /// if it is new, to put it in its place.
    fn keep(&mut self, declared: (Option<&'a str>, &'a str)) -> u64 {
        // It keeps that of `xml` from the start.
        let kept = 1 + self.0.len() as u64;
        let octets = declared.0.map_or(0, str::len) + declared.1.len();
        kept_among(kept, octets, self.0.insert(declared))
    }
}

/// The steps of finding a declaration of `octets` among `kept` sorted ones
/// and, if it is `new`, of moving at most all of them to put it in its place.
fn kept_among(kept: u64, octets: usize, new: bool) -> u64 {
    // A binary search looks at no more entries than one more than halving them
    // takes. Of each it compares the prefix and, if that is equal, the name;
    // what it reads of both is at most the declaration's own.
    let entry = 1 + comparison(octets);
    let searched = u64::from(2 + kept.ilog2()).saturating_mul(entry);
    let moved = if new {
        kept.div_ceil(ENTRIES_A_STEP)
    } else {
        0
    };
    searched.saturating_add(moved)
}

/// An open element that declares a namespace: its depth, the namespaces in scope
/// in it, and where its own are in [`Prefixes::declared`].
struct Open {
    depth: usize,
    scope: Scope,
    first: usize,
}

/// The prefixes in scope, none for the default namespace.
#[derive(Default)]
struct Prefixes<'a> {
    /// Those that open elements declare, one element's after another's.
    declared: Vec<Option<&'a str>>,
    /// The same, each once, with how many of `declared` it is.
    distinct: BTreeMap<Option<&'a str>, u32>,
}

impl<'a> Prefixes<'a> {
    /// Adds `own`, those an element declares, and gives where they begin.
    fn declare(&mut self, own: &[Option<&'a str>]) -> usize {
        let first = self.declared.len();
        self.declared.extend_from_slice(own);
        for one in own {
            *self.distinct.entry(*one).or_default() += 1;
        }
        first
    }

    /// Takes away those from `first` on, whose element ends.
    fn end(&mut self, first: usize) {
        for one in self.declared.drain(first..) {
            if let Entry::Occupied(mut held) = self.distinct.entry(one) {
                *held.get_mut() -= 1;
                if *held.get() == 0 {
                    held.remove();
                }
            }
        }
    }
}

/// The namespaces in scope: how many the parser keeps for the element, and the
/// octets of the longest prefix and of the longest name, shadowed ones too.
#[derive(Clone, Copy, Default)]
struct Scope {
    namespaces: u64,
    prefix: usize,
    name: usize,
}

/// What a start tag takes: the namespaces in scope, with its own once
/// [`Tag::resolve`] has put them there, the prefixes it declares, and of its
/// other attributes how many there are, how many have a prefix, and whether
/// one has `xml`, with the octets of the longest local name.
#[derive(Default)]
struct Tag<'a> {
    scope: Scope,
    /// The prefixes of the namespaces it declares, as written and, once
    /// resolved, each once.
    declared: Vec<Option<&'a str>>,
    /// How many times it declares that of `xml`, which the parser does not keep.
    xml_declared: u64,
    /// How many comparisons and copies of namespaces it takes to resolve it.
    copied: u64,
    attributes: u64,
    prefixed: u64,
    xml: bool,
    local: usize,
    /// The steps of keeping its declarations sorted among the document's.
    kept: u64,
    /// Whether an end tag is to come.
    opens: bool,
    /// The text after the tag, if the tag ends.
    after: Option<&'a str>,
}

impl<'a> Tag<'a> {
    /// Reads the start tag that `text` is in, after its `<`, below `outer`, and
    /// keeps its declarations in `kept`; or none if it takes more than `most` steps, for which
    /// it is not read to its end. A tag that does not end, which the parser refuses, is read
    /// as far as it goes.
    fn read(text: &'a str, outer: Scope, kept: &mut Kept<'a>, most: u64) -> Option<Self> {
        let mut tag = Tag {
            scope: outer,
            ..Default::default()
        };
        let mut rest = text;
        while let Some(at) = rest.find(['"', '\'', '>']) {
            let (before, from) = rest.split_at(at);
            if let Some(after) = from.strip_prefix('>') {
                tag.opens = !before.ends_with('/');
                tag.after = Some(after);
                break;
            }
            // A value ends at the quote that opens it.
            let (quote, value) = from.split_at(1);
            let Some(end) = value.find(quote) else { break };
            let name = before.trim_end_matches(AROUND_NAMES);
            let name = name.rsplit(AROUND_NAMES).next().unwrap_or_default();
            tag.attribute(name, &value[..end], kept);
            // One tag may hold every declaration of a document.
            if tag.kept.saturating_add(tag.compared_at_least()) > most {
                return None;
            }
            rest = &value[end + 1..];
        }
        Some(tag)
    }

    /// What [`Tag::resolve`] counts at least, by the declarations read so far:
    /// nothing while the parser keeps none of them.
    fn compared_at_least(&self) -> u64 {
        match self.declared.len() as u64 {
            0 => 0,
            written => pairs(written + self.xml_declared),
        }
    }

    /// Counts the attribute `name` of `value`, as written; no reference in it
    /// stands for more octets than it is written in.
    fn attribute(&mut self, name: &'a str, value: &'a str, kept: &mut Kept<'a>) {
        let (prefix, local) = name.split_once(':').unwrap_or(("", name));
        // The parser takes `p:xmlns` for the default namespace.
        if prefix == "xmlns" || local == "xmlns" {
            self.scope.name = self.scope.name.max(value.len());
            let declared = (prefix == "xmlns").then_some(local);
            if declared == Some("xml") {
                self.xml_declared += 1;
            } else {
                self.declared.push(declared);
            }
            let octets = declared.map_or(0, str::len);
            self.scope.prefix = self.scope.prefix.max(octets);
            self.kept = self.kept.saturating_add(kept.keep((declared, value)));
        } else {
            self.attributes += 1;
            self.prefixed += u64::from(!prefix.is_empty());
            self.xml |= prefix == "xml";
            self.local = self.local.max(local.len());
        }
    }

    /// Puts what the tag declares in scope below `outer`, whose prefixes are
    /// `prefixes`, and counts the comparisons and copies that takes the parser.
    fn resolve(&mut self, outer: Scope, prefixes: &Prefixes<'a>) {
        let written = self.declared.len() as u64;
        if written == 0 {
            return;
        }
        self.declared.sort_unstable();
        self.declared.dedup();
        let again = |one: &&Option<&str>| prefixes.distinct.contains_key(*one);
        let again = self.declared.iter().filter(again).count() as u64;
        let distinct = prefixes.distinct.len() as u64;
        self.scope.namespaces = written + (distinct - again);
        let resolved = Resolved {
            in_scope: self.scope.namespaces,
            written,
            xml: self.xml_declared,
            again,
            repeated: outer.namespaces.saturating_sub(distinct),
        };
        self.copied = resolved.steps();
    }

    /// The steps of this tag on top of `before`.
    fn steps(&self, before: u64) -> u64 {
        let in_scope = self.scope.namespaces;
        let name = match self.xml {
            true => self.scope.name.max(XML_NAMESPACE.len()),
            false => self.scope.name,
        };
        // Of two attributes with a prefix the parser compares the names of
        // their namespaces and, if those are equal, the local names too; of
        // two without one the local names alone; of one of each, neither.
        let compared = pairs(self.attributes)
            .saturating_mul(comparison(name + self.local))
            .saturating_add(pairs(self.prefixed));
        let prefix = comparison(self.scope.prefix);
        let looked_up = (1 + self.prefixed)
            .saturating_mul(in_scope)
            .saturating_mul(prefix);
        let copied = self.copied.saturating_mul(prefix);
        before
            .saturating_add(compared)
            .saturating_add(looked_up)
            .saturating_add(copied)
            .saturating_add(self.kept)
    }
}

/// What an element that declares a namespace has the parser compare and copy:
/// `n`, `d`, `x`, `s` and `m - D` of the module's documentation.
struct Resolved {
    in_scope: u64,
    written: u64,
    xml: u64,
    again: u64,
    repeated: u64,
}

impl Resolved {
    fn steps(&self) -> u64 {
        let compared = pairs(self.in_scope.saturating_add(self.xml).saturating_add(1));
        compared
            .saturating_add(self.again.saturating_mul(self.written))
            .saturating_add(self.repeated.saturating_mul(self.in_scope))
    }
}

/// How many entries of the parser's sorted list, each a `u16`, one step moves.
const ENTRIES_A_STEP: u64 = 16;

/// How many pairs `count` things make.
fn pairs(count: u64) -> u64 {
    count.saturating_mul(count.saturating_sub(1)) / 2
}

/// The steps of one comparison of names of at most `octets`.
fn comparison(octets: usize) -> u64 {
    1 + octets as u64 / 32
}

/// `error` with each name it holds of the document as a message writes it (LIMIT-013).
fn named(error: roxmltree::Error) -> roxmltree::Error {
    use roxmltree::Error::*;
    let words = |name: String| in_words(&name).into_owned();
    match error {
        DuplicatedNamespace(name, at) => DuplicatedNamespace(words(name), at),
        UnknownNamespace(name, at) => UnknownNamespace(words(name), at),
        UnexpectedCloseTag(expected, actual, at) => {
            UnexpectedCloseTag(words(expected), words(actual), at)
        }
        UnknownEntityReference(name, at) => UnknownEntityReference(words(name), at),
        DuplicatedAttribute(name, at) => DuplicatedAttribute(words(name), at),
        // The rest hold a place, a character or the parser's own words.
        other => other,
    }
}

/// What the parser says of a document it refuses, an error in `core` alone too.
#[derive(Debug)]
struct XmlError(roxmltree::Error);
impl core::fmt::Display for XmlError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}
impl core::error::Error for XmlError {}

/// What the parsed tree shows the parser compared, against which [`steps`] is
/// checked by the tests and by the `xml_steps` fuzz target.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) mod oracle {
    use super::*;
    use alloc::{collections::BTreeMap, rc::Rc, string::String};
    use roxmltree::Node;

    /// The steps of comparing `a` with `b`: strings of two lengths are told apart by them.
    fn compared(a: &str, b: &str) -> u64 {
        let same = a.len() == b.len();
        comparison(if same { a.len() } else { 0 })
    }

    /// The steps of finding `prefix`, empty for none, among the namespaces of
    /// `node`: all of them when none has it.
    fn found(node: Node<'_, '_>, prefix: &str) -> u64 {
        let mut total = 0;
        for one in node.namespaces() {
            total += compared(one.name().unwrap_or_default(), prefix);
            if one.name().unwrap_or_default() == prefix {
                break;
            }
        }
        total
    }

    /// The prefix that the name at the start of `text` has.
    fn prefix(text: &str) -> &str {
        let ends = |one: char| one.is_ascii_whitespace() || "=/>".contains(one);
        let name = text.split(ends).next().unwrap_or_default();
        name.split_once(':').map_or("", |(prefix, _)| prefix)
    }

    /// The steps of comparing two expanded names (`ExpandedName`, `roxmltree`
    /// `src/lib.rs:797`): the names of their namespaces if both have one, and
    /// their local names, a second comparison, if those are the same or
    /// neither has one. One of each kind takes a step, though no name is read.
    fn names_compared(one: (Option<&str>, &str), other: (Option<&str>, &str)) -> u64 {
        let namespaces = match (one.0, other.0) {
            (Some(one), Some(other)) => compared(one, other),
            (None, None) => 0,
            _ => 1,
        };
        let local = match one.0 == other.0 {
            true => compared(one.1, other.1),
            false => 0,
        };
        namespaces + local
    }

    /// What the start tag that `text` begins with, one the parser has read,
    /// declares: the prefixes in order, none for the default namespace.
    fn declared(text: &str) -> Vec<Option<&str>> {
        const SPACES: [char; 4] = [' ', '\t', '\r', '\n'];
        let mut found = Vec::new();
        let name = text.find(|one: char| SPACES.contains(&one) || "/>".contains(one));
        let mut rest = &text[name.unwrap()..];
        loop {
            rest = rest.trim_start_matches(SPACES);
            if rest.starts_with(['/', '>']) {
                return found;
            }
            let (name, value) = rest.split_once('=').unwrap();
            let name = name.trim_end_matches(SPACES);
            let value = value.trim_start_matches(SPACES);
            let (quote, value) = value.split_at(1);
            rest = value.split_once(quote).unwrap().1;
            match name.split_once(':') {
                Some(("xmlns", prefix)) => found.push(Some(prefix)),
                Some((_, "xmlns")) => found.push(None),
                None if name == "xmlns" => found.push(None),
                _ => {}
            }
        }
    }

    /// The namespaces of an element that declares `declared`, by prefix, below one
    /// that has `parent`, put together as the parser does (`roxmltree`
    /// `src/parse.rs:768-842` and `:958-981`), and the steps it takes: none if
    /// the element keeps no declaration, and so has its parent's.
    pub(super) fn resolved<'a>(
        declared: &[Option<&'a str>],
        parent: &[Option<&'a str>],
    ) -> (u64, Option<Vec<Option<&'a str>>>) {
        let mut steps = 0;
        let mut own: Vec<Option<&'a str>> = Vec::new();
        let exists = |own: &[Option<&str>], prefix: Option<&str>, steps: &mut u64| {
            own.iter().any(|one| {
                *steps += compared(one.unwrap_or_default(), prefix.unwrap_or_default());
                *one == prefix
            })
        };
        for one in declared {
            // The default namespace is asked for no earlier one of the tag.
            let again = one.is_some() && exists(&own, *one, &mut steps);
            assert!(!again, "the parser refuses this");
            // That of `xml` is known, and not kept.
            if *one != Some("xml") {
                own.push(*one);
            }
        }
        if own.is_empty() {
            return (steps, None);
        }
        for one in parent {
            if !exists(&own, *one, &mut steps) {
                own.push(*one);
                steps += 1;
            }
        }
        (steps, Some(own))
    }

    /// The steps the parser took for the namespaces and attributes of
    /// `document`, taken again as it takes them.
    pub(super) fn taken(document: &Document<'_>) -> u64 {
        let text = document.input_text();
        let mut total = 0;
        let mut kept = Sorted::default();
        // The namespaces of each element, by prefix.
        let mut namespaces: BTreeMap<usize, Rc<Vec<Option<&str>>>> = BTreeMap::new();
        for node in document.descendants().filter(Node::is_element) {
            let tag = &text[node.range().start..];
            let parent = node.parent_element();
            let parent = parent.map_or_else(Rc::default, |one| {
                Rc::clone(&namespaces[&one.id().get_usize()])
            });
            let declared = declared(tag);
            let (steps, own) = resolved(&declared, &parent);
            let own = own.map_or(parent, Rc::new);
            assert!(
                node.namespaces()
                    .map(|one| one.name())
                    .eq(own.iter().copied()),
                "{tag}"
            );
            namespaces.insert(node.id().get_usize(), own);
            total += steps;
            // What it declares comes first.
            let new = declared.iter().filter(|one| **one != Some("xml")).count();
            node.namespaces().take(new).for_each(|one| kept.keep(one));

            let attributes: Vec<_> = node.attributes().collect();
            for (at, one) in attributes.iter().enumerate() {
                for other in &attributes[..at] {
                    total += names_compared(
                        (one.namespace(), one.name()),
                        (other.namespace(), other.name()),
                    );
                }
                let prefix = prefix(&text[one.range_qname()]);
                if !["", "xml"].contains(&prefix) {
                    total += found(node, prefix);
                }
            }
            total += found(node, prefix(&tag[1..]));
        }
        total + kept.compared + kept.moved / ENTRIES_A_STEP
    }

    /// The document's distinct declarations, sorted, and the steps of keeping
    /// them so: each found by a search of the parser's own kind and put where the
    /// parser puts it.
    struct Sorted {
        kept: Vec<(Option<String>, String)>,
        compared: u64,
        moved: u64,
    }
    impl Default for Sorted {
        fn default() -> Self {
            Self {
                kept: alloc::vec![(Some("xml".into()), XML_NAMESPACE.into())],
                compared: 0,
                moved: 0,
            }
        }
    }
    impl Sorted {
        fn keep(&mut self, one: &roxmltree::Namespace<'_>) {
            let own: (Option<String>, String) = (one.name().map(String::from), one.uri().into());
            let compared = &mut self.compared;
            let found = self.kept.binary_search_by(|other| {
                // The prefixes, if both have one, and if those are the
                // same the names, up to the end of the shorter.
                let read = |one: &str, other: &str| comparison(one.len().min(other.len()));
                *compared += match (&other.0, &own.0) {
                    (Some(one), Some(other)) => read(one, other),
                    (None, None) => 0,
                    _ => 1,
                };
                if other.0 == own.0 {
                    *compared += read(&other.1, &own.1);
                }
                other.cmp(&own)
            });
            if let Err(at) = found {
                self.moved += (self.kept.len() - at) as u64;
                self.kept.insert(at, own);
            }
        }
    }

    /// What [`steps`] counts for `text`, as a share of its [`budget`].
    #[cfg(test)]
    pub(crate) fn share(text: &str) -> f64 {
        steps(text, u64::MAX) as f64 / budget(text.len()) as f64
    }

    /// Panics unless [`steps`] is within a limit only when it counted all of
    /// `text`: under limits below, at and over the whole count, it is that
    /// count or more than the limit.
    fn stops_only_over_the_limit(text: &str) {
        let whole = steps(text, u64::MAX);
        let mut state = whole | 1;
        let some = (0..3).map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % (whole + 2)
        });
        for most in some.chain([0, whole.saturating_sub(1), whole]) {
            let counted = steps(text, most);
            assert!(
                counted > most || counted == whole,
                "{counted} of {whole} counted, under a limit of {most}: {text:?}"
            );
        }
    }

    /// Panics unless [`steps`] counts at least what the parser took for `text`, if
    /// the limit and the parser let it be read, and, read or not, counts all of it
    /// or more than its limit. Returns whether it was read.
    pub(crate) fn check(text: &str) -> bool {
        stops_only_over_the_limit(text);
        let Ok(document) = parse(text) else {
            return false;
        };
        let (counted, taken) = (steps(text, u64::MAX), taken(&document));
        assert!(counted >= taken, "{counted} counted of {taken}: {text:?}");
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{
        format,
        string::{String, ToString},
        vec,
    };

    fn counted(text: &str) -> u64 {
        steps(text, u64::MAX)
    }
    /// What the sorted list takes for a document's first declaration, beside
    /// the one of `xml` it begins with, when that is of under 32 octets: two
    /// entries to search, a comparison of prefixes and one of names each, and
    /// one step to move the entry. For the second, three entries and one. For
    /// one that repeats the first, three entries of the list of two.
    const FIRST: u64 = 2 * 2 + 1;
    const SECOND: u64 = 2 * 3 + 1;
    const AGAIN: u64 = 2 * 3;
    /// `count` empty attributes, each of `prefix` and a name of `width` letters.
    fn attributes(prefix: &str, count: usize, width: u32) -> String {
        let name = |n: usize| -> String {
            let letter = |place| char::from(b'a' + (n / 26_usize.pow(place) % 26) as u8);
            (0..width).rev().map(letter).collect()
        };
        (0..count)
            .map(|n| format!(" {prefix}{}=\"\"", name(n)))
            .collect()
    }

    /// `count` empty attributes, each of one of `prefixes` prefixes in turn
    /// and a name of four or five letters, after the declarations of those,
    /// each bound to one of `names`.
    fn prefixed(count: usize, prefixes: usize, names: &[&str]) -> String {
        let declared = (0..prefixes).map(|n| {
            let name = names[n % names.len()];
            format!(" xmlns:{}=\"{name}\"", letters(n))
        });
        let used = (0..count).map(|n| {
            let more = if n % 3 == 0 { "z" } else { "" };
            format!(" {}:{}{more}=\"\"", letters(n % prefixes), letters(n))
        });
        format!("<x{}/>", declared.chain(used).collect::<String>())
    }

    /// Each rule of the count alone, worked out by hand (APPX-015).
    #[test]
    fn steps_are_those_of_each_rule() {
        let long = |octets| "n".repeat(octets);
        for (text, by_hand) in [
            // No namespace and no pair.
            ("<x/>".to_string(), 0),
            ("<x a=''/>".into(), 0),
            // Three pairs of attributes.
            ("<x a='' b='' c=''/>".into(), 3),
            // A name of 31 octets is one step to compare, of 32 two.
            (format!("<x a='' {}=''/>", long(31)), 1),
            (format!("<x a='' {}=''/>", long(32)), 2),
            // The longest counts, wherever it stands.
            (format!("<x {}='' a=''/>", long(32)), 2),
            (
                format!("<r xmlns:{}='u' xmlns:p='u'/>", long(32)),
                (2 * 3 + 1) + SECOND + 2 * (2 + 3),
            ),
            // A name of 40 octets makes the pair two, though one of one follows it.
            (
                format!("<x xmlns='{}' xmlns:p='u' a='' b=''/>", long(40)),
                (2 * 3 + 1) + SECOND + 2 + 3 + 2,
            ),
            // A value ends at the quote that opens it.
            ("<x a=\"'\" b='\"'/>".into(), 1),
            // A namespace of 30 octets and a name of one, or of two: 1 to look
            // `x` up, 1 to copy, and the pair.
            (
                format!("<x xmlns='{}' a='' b=''/>", long(30)),
                FIRST + 2 + 1,
            ),
            (
                format!("<x xmlns='{}' a='' bb=''/>", long(30)),
                FIRST + 2 + 2,
            ),
            // One in scope: looked up for `r`, copied, looked up for `p:x`.
            ("<r xmlns:p='u'><p:x/></r>".into(), FIRST + 1 + 1 + 1),
            // The same, looked up for two attributes too, and their pair: the
            // names of their namespaces, and their local names.
            (
                "<r xmlns:p='u'><p:x p:a='' p:b=''/></r>".into(),
                FIRST + 1 + 1 + 3 + 2,
            ),
            // Three pairs, one of them of two with a prefix.
            (
                "<r xmlns:p='u'><x p:a='' b='' p:c=''/></r>".into(),
                FIRST + 1 + 1 + 3 + 3 + 1,
            ),
            // Three prefixes of one namespace name and of two: 1,770 pairs, two
            // comparisons each, 61 look-ups among three and 6 to copy. The
            // third declaration is searched for among three entries.
            (
                prefixed(60, 3, &["uuuuuuuuuua"]),
                2 * 1_770 + 61 * 3 + 6 + FIRST + 2 * SECOND,
            ),
            (
                prefixed(60, 3, &["uuuuuuuuuua", "uuuuuuuuuub"]),
                2 * 1_770 + 61 * 3 + 6 + FIRST + 2 * SECOND,
            ),
            // 40 prefixes, 1,444,150 pairs. The declarations are searched for
            // among 1, 2 to 3, 4 to 7, 8 to 15, 16 to 31 and 32 to 40, and move
            // one step's entries 16 times, two 16 times and three 8 times.
            (
                prefixed(1_700, 40, &["uuuuuuuuuua"]),
                2 * 1_444_150
                    + 1_701 * 40
                    + 820
                    + 2 * (2 + 2 * 3 + 4 * 4 + 8 * 5 + 16 * 6 + 9 * 7)
                    + (16 + 2 * 16 + 3 * 8),
            ),
            // An attribute without a prefix is not looked up.
            ("<r xmlns:p='u'><p:x a=''/></r>".into(), FIRST + 1 + 1 + 1),
            // Two in scope, 2 and 3; then three, 3 and 6.
            (
                "<r xmlns:p='u' xmlns:q='u'><x xmlns='u'/></r>".into(),
                // The third is searched for among three.
                (FIRST + SECOND + 2 + 3) + (2 * 3 + 1 + 3 + 6),
            ),
            // A prefix of 32 octets doubles both, and is one step more for
            // each entry searched.
            (
                format!("<r xmlns:{}='u'/>", long(32)),
                2 * 3 + 1 + 2 * (1 + 1),
            ),
            (format!("<r xmlns:{}=''/>", long(31)), FIRST + 1 + 1),
            // So do a prefix and a name of 32 together, the search alone.
            (format!("<r xmlns:p='{}'/>", long(31)), 2 * 3 + 1 + 1 + 1),
        ] {
            assert_eq!(counted(&text), by_hand, "{text}");
        }
    }

    /// The parser gives an attribute of the prefix `xml` a namespace of 36
    /// octets that no text declares.
    #[test]
    fn the_namespace_of_the_prefix_xml_counts_undeclared() {
        let text = |declared: &str| format!("<x{declared}{}/>", attributes("xml:", 60, 2));
        // Two steps for the 36 octets, and one for the local names.
        assert_eq!(counted(&text("")), 3 * 1_770);
        // A longer name in scope counts in its place; 61 look-ups and a copy.
        let long = format!(" xmlns='{}'", "u".repeat(64));
        assert_eq!(counted(&text(&long)), 2 * 4 + 1 + 4 * 1_770 + 61 + 1);
        // A shorter one does not.
        assert_eq!(counted(&text(" xmlns='u'")), FIRST + 3 * 1_770 + 61 + 1);
        // One attribute of the prefix is enough, wherever it stands: each
        // of the three pairs is two, before a plain attribute or after it, and
        // the one of two with the prefix is one more.
        assert_eq!(counted("<x xml:aa='' xml:ab='' b=''/>"), 3 * 2 + 1);
        assert_eq!(counted("<x b='' xml:aa='' xml:ab=''/>"), 3 * 2 + 1);
        // Only that prefix has it.
        let other = text("").replace("xml:", "XML:");
        assert_eq!(counted(&other), 2 * 1_770);
    }

    /// A declaration counts until its element ends, and no longer.
    #[test]
    fn a_namespace_is_in_scope_until_its_element_ends() {
        let twice = (FIRST + 2) + (AGAIN + 2);
        for (text, by_hand) in [
            // Each of two siblings has one in scope, ended either way.
            ("<r><x xmlns='u'></x><y xmlns='u'/></r>", twice),
            ("<r><x xmlns='u'/><y xmlns='u'/></r>", twice),
            ("<r><x xmlns='u' /><y xmlns='u'/></r>", twice),
            // The end tags of elements that declare nothing end no scope.
            (
                "<r xmlns='u'><a><b xmlns='v'><c></c></b></a><d/></r>",
                // `b` declares that of `r` again.
                FIRST + 2 + 1 + (SECOND + 1 + 1 + 1) + 1 + 1,
            ),
            // More end tags than start tags, which the parser refuses.
            ("<r xmlns='u'></r></r></r><s/>", FIRST + 2),
            ("<r></r></r><s><t xmlns='u'/></s>", FIRST + 2),
        ] {
            assert_eq!(counted(text), by_hand, "{text}");
        }
    }

    /// Elements that declare one namespace each, none in scope of another:
    /// `n` of the prefix and value `of` gives.
    fn declaring(count: usize, of: impl Fn(usize) -> (String, String)) -> String {
        let one = |n| {
            let (prefix, value) = of(n);
            format!("<x xmlns:{prefix}='{value}'/>")
        };
        format!("<r>{}</r>", (0..count).map(one).collect::<String>())
    }
    /// The `n`th name of four letters.
    fn letters(n: usize) -> String {
        let letter = |place| char::from(b'a' + (n / 26_usize.pow(place) % 26) as u8);
        (0..4).rev().map(letter).collect()
    }

    /// The parser has one namespace in scope for each prefix, however often it
    /// is declared again, but for what this and the tests after it show.
    #[test]
    fn a_prefix_declared_again_is_in_scope_once() {
        // The pair of `xml`, as one of 39 octets among one, and among two.
        const XML: u64 = 2 * 3 + 1;
        let xml = format!("xmlns:xml='{XML_NAMESPACE}'");
        let both = FIRST + SECOND + 2 + 3;
        for (text, by_hand) in [
            // One in scope, with another name or the same: 1 to look `x` up,
            // 1 to compare and copy, and 1 to scan the one of `x` for that of `r`.
            (
                "<r xmlns:p='u'><x xmlns:p='v'/></r>".to_string(),
                (FIRST + 2) + (SECOND + 1 + 1 + 1),
            ),
            (
                "<r xmlns:p='u'><x xmlns:p='u'/></r>".into(),
                (FIRST + 2) + (AGAIN + 1 + 1 + 1),
            ),
            // Two, one of them again: 2, 3, and 1 to scan. The search is among three.
            (
                "<r xmlns:p='u' xmlns:q='u'><x xmlns:q='u'/></r>".into(),
                both + (2 * 3 + 2 + 3 + 1),
            ),
            // Both again: each scans the two.
            (
                "<r xmlns:p='u' xmlns:q='u'><x xmlns:q='u' xmlns:p='u'/></r>".into(),
                both + (2 * (2 * 3) + 2 + 3 + 2 * 2),
            ),
            // The default one is a prefix like any other, undeclared too, whose
            // empty name is new.
            (
                "<r xmlns='u'><x xmlns=''/></r>".into(),
                (FIRST + 2) + (SECOND + 1 + 1 + 1),
            ),
            // `y` has what `x` has, `z` below `r` what `r` has, though `x`
            // declared both prefixes again.
            (
                "<r xmlns:p='u' xmlns:q='u'><x xmlns:q='u' xmlns:p='u'><y/></x><z/></r>".into(),
                both + (2 * (2 * 3) + 2 + 3 + 2 * 2) + 2 + 2,
            ),
            // Three levels, each ended once: `z` has one again.
            (
                "<r xmlns:p='u'><x xmlns:p='u'><y xmlns:p='u'></y></x><z xmlns:p='u'/></r>".into(),
                (FIRST + 2) + 3 * (AGAIN + 1 + 1 + 1),
            ),
            // The namespace of `xml` is looked for but not kept: `r` has none.
            (format!("<r {xml}/>"), XML),
            // Beside another it is one more to compare: 1 in scope, 3 for two.
            (
                format!("<r xmlns:p='u' {xml}><x/></r>"),
                FIRST + (3 * 3 + 1) + 1 + 3 + 1,
            ),
            // A second `xmlns` in one tag is kept too, and `y` has both;
            // `x`, which declares, has it once: it scans its two for the second.
            (
                "<r xmlns='u' xmlns='u'><y/><x xmlns:p='u'><y/></x></r>".into(),
                (FIRST + AGAIN + 2 + 3) + 2 + (SECOND + 2 + 3 + 2) + 2,
            ),
        ] {
            assert_eq!(counted(&text), by_hand, "{text}");
            assert!(counted(&text) >= oracle::taken(&Document::parse(&text).unwrap()));
        }
        // A prefix declared twice in one tag is refused by the parser, and
        // counted twice: 2, 3 and 6 to look for it again.
        let twice = "<r xmlns:p='u' xmlns:p='u'/>";
        assert!(Document::parse(twice).is_err());
        assert_eq!(counted(twice), FIRST + AGAIN + 2 + 3);
    }

    /// `repeats` declarations of the default namespace in one tag and one of a
    /// prefix, then `below` round fifty elements of 60 attributes of that prefix.
    fn repeated_default(repeats: usize, below: (&str, &str)) -> String {
        let used: String = (0..60).map(|n| format!(" p:a{n}=''")).collect();
        let (start, end) = below;
        format!(
            "<a{} xmlns:p='v'>{start}{}{end}</a>",
            " xmlns='u'".repeat(repeats),
            format!("<b{used}/>").repeat(50)
        )
    }

    /// The parser keeps each `xmlns` that one tag repeats, which it looks for no
    /// duplicate of, and an element that declares nothing has them all: each
    /// look-up of a prefix walks past them. A count of one namespace for each
    /// prefix would be 195,111 here and let the document be read.
    #[test]
    fn a_default_namespace_repeated_in_one_tag_counts_each_time() {
        let text = repeated_default(2_000, ("", ""));
        assert_eq!(text.len(), 46_719);
        let taken = oracle::taken(&Document::parse(&text).unwrap());
        // `a`: its look-up, 2,001 to compare and copy, and the sorted list. Each
        // `b`: 61 look-ups past 2,001, and 1,770 pairs of two comparisons.
        let root = 2_001 + 2_001 * 2_002 / 2 + FIRST + 1_999 * AGAIN + SECOND;
        assert_eq!(counted(&text), root + 50 * (61 * 2_001 + 2 * 1_770));
        assert_eq!((taken, counted(&text)), (6_186_052, 8_297_058));
        assert!(parse(&text).is_err());
        // The most repeats that are read, and one more.
        assert!(parse(&repeated_default(417, ("", ""))).is_ok());
        assert!(parse(&repeated_default(418, ("", ""))).is_err());
    }

    /// The namespace of `xml` is not kept, so an element that declares it alone
    /// has its parent's as they are, repeated ones too. A count that took it for
    /// kept would be 2,297,674 here.
    #[test]
    fn the_declaration_of_the_prefix_xml_is_not_kept() {
        let start = format!("<c xmlns:xml='{XML_NAMESPACE}'>");
        let text = repeated_default(2_000, (&start, "</c>"));
        let taken = oracle::taken(&Document::parse(&text).unwrap());
        // `c` more: its look-up, and a search among three entries of three.
        let without = counted(&repeated_default(2_000, ("", "")));
        assert_eq!(counted(&text), without + 2_001 + 3 * 3 + 1);
        assert_eq!((taken, counted(&text)), (6_186_053, 8_299_069));
        assert!(parse(&text).is_err());
    }

    /// The parser looks for each namespace of the parent among those the
    /// element declares, found or not. `n(n + 1)/2` is 990 for 44 declared again,
    /// where it compares 1,936.
    #[test]
    fn a_shadowed_prefix_is_scanned_for() {
        let names: Vec<_> = LISTED.iter().map(|(prefix, _)| Some(*prefix)).collect();
        let (steps, own) = oracle::resolved(&names, &names);
        assert_eq!((steps, own.unwrap().len()), (1_936, 44));
        // 300 declared again on each of 300 elements: more than the limit's
        // 22,210,128 steps, which a count without the scans is 15 million of.
        let declared: String = (0..300).map(|n| format!(" xmlns:p{n}='u'")).collect();
        let text = format!("<a{declared}>{}</a>", format!("<b{declared}/>").repeat(300));
        let taken = oracle::taken(&Document::parse(&text).unwrap());
        assert!(taken > budget(text.len()), "{taken}");
        assert!(counted(&text) >= taken, "{} of {taken}", counted(&text));
        // Each `b`: 300 to look up, 300 in scope compared, 300 scans of 300.
        let one = format!("<a{declared}><b{declared}/></a>");
        let none = format!("<a{declared}></a>");
        // Searched for among 301 entries, all known.
        let kept = 300 * 2 * (2 + 8);
        assert_eq!(
            counted(&one) - counted(&none),
            300 + 300 * 301 / 2 + 300 * 300 + kept
        );
    }

    /// The parser keeps the distinct pairs of prefix and name sorted: each
    /// declaration is searched for among them, and a new one is put in its
    /// place, which moves at most all of them, 16 entries a step.
    #[test]
    fn each_distinct_declaration_moves_those_kept() {
        // Of 100 declarations, the nth among n kept, that of `xml` counted: a
        // search of 2 + log2(n) entries, two comparisons each, and 2 steps in
        // each element.
        let searched = 2 * (2 + 2 * 3 + 4 * 4 + 8 * 5 + 16 * 6 + 32 * 7 + 37 * 8);
        // Sixteen moves of each of 1 to 6 steps, and four of 7.
        let moved = 16 * (1 + 2 + 3 + 4 + 5 + 6) + 4 * 7;
        for of in [
            |n| (letters(n), "u".to_string()),
            |n| ("p".to_string(), letters(n)),
            |n| (letters(99 - n), "u".to_string()),
        ] {
            let text = declaring(100, of);
            assert_eq!(counted(&text), searched + moved + 100 * 2, "{text}");
        }
        // One pair again and again is searched for among two, and moves none.
        let same = declaring(100, |_| ("p".into(), "u".into()));
        assert_eq!(counted(&same), FIRST + 99 * AGAIN + 100 * 2);
        // Values equal only once read count as two, those of two prefixes too,
        // and those the parser takes for one default namespace as one.
        let of = |declared: &str| counted(&format!("<r><x xmlns='u'/><x {declared}/></r>"));
        let known = (FIRST + 2) + (AGAIN + 2);
        assert_eq!(of("xmlns='u'"), known);
        assert_eq!(of("q:xmlns=\"u\""), known);
        assert_eq!(of("xmlns='&#x75;'"), known + 1);
        assert_eq!(of("xmlns:p='u'"), known + 1);
    }

    /// A tag is read no further than its declarations take more than the
    /// limit, so that one of millions fills no set of them.
    #[test]
    fn a_tag_over_the_limit_is_not_read_to_its_end() {
        let text = "x xmlns:a='' xmlns:b='' xmlns:c=''/>";
        let read = |most| Tag::read(text, Scope::default(), &mut Kept::default(), most);
        // Three searches, among one to three entries, and three pairs.
        let whole = FIRST + SECOND + (2 * 3 + 1) + 3;
        assert!(read(FIRST).is_none());
        assert!(read(whole - 1).is_none());
        assert_eq!(read(whole).unwrap().declared.len(), 3);
        assert!(read(u64::MAX).unwrap().after.is_some());
        // One pair again and again costs the list little, and the tag's own the
        // more: the reading ends at the 1,443rd, long before the quote that is missing.
        let again = |of: &str| format!("<x{} b='", of.repeat(100_000));
        let declared = again(" xmlns:a=''");
        let mut kept = Kept::default();
        assert!(Tag::read(&declared[1..], Scope::default(), &mut kept, 1 << 20).is_none());
        assert_eq!(steps(&declared, 1 << 20), (1 << 20) + 1);
        assert!(steps(&declared, u64::MAX) > budget(declared.len()));
        // That of `xml` costs a search alone, and more once another is kept.
        let xml = again(" xmlns:xml=''");
        assert_eq!(steps(&xml, 1 << 20), FIRST + 99_999 * AGAIN);
        let both = xml.replace(" b='", " xmlns:a='' b='");
        assert_eq!(steps(&both, 1 << 20), (1 << 20) + 1);
        // The document is refused, whatever stands after the tag.
        for tag in [" xmlns:a=''", " xmlns=''"] {
            let text = format!("<r><x{}/><y/></r>", tag.repeat(5_000));
            assert!(steps(&text, budget(text.len())) > budget(text.len()));
            let error = parse(&text).unwrap_err().to_string();
            assert!(error.contains("comparisons"), "{error}");
        }
    }

    /// The edge of the budget for a document that costs what its distinct
    /// declarations do: the limit refuses it, though each element has one
    /// namespace in scope and no attribute.
    #[test]
    fn distinct_declarations_are_limited() {
        let of = |count| declaring(count, |n| (letters(count - n), String::new()));
        let most = |count| budget(of(count).len());
        let (read, refused) = (11_251, 11_252);
        assert!(counted(&of(read)) <= most(read), "{}", counted(&of(read)));
        assert!(parse(&of(read)).is_ok());
        assert!(counted(&of(refused)) > most(refused));
        assert!(parse(&of(refused)).is_err());
        // As many of one pair cost a small part of it.
        let same = declaring(refused, |_| ("p".into(), String::new()));
        assert!(counted(&same) < budget(same.len()) / 20);
    }

    /// What the parser takes for a declaration, and what it does not.
    #[test]
    fn every_declaration_counts() {
        // The third of `<r>`, over the two its root declares: 3 and 6.
        let third = |attribute: &str| {
            let text = format!("<r xmlns:p='u' xmlns:q='u'><x {attribute}/></r>");
            assert!(Document::parse(&text).is_ok(), "{text}");
            counted(&text) - (FIRST + SECOND + 2 + 3)
        };
        for declares in [
            "xmlns='u'",
            "xmlns:z='u'",
            "p:xmlns='u'",
            "xmlns \t\r\n=\n\"u\"",
            "xmlns:z\n= 'u'",
            "xmlns='>'",
            "xmlns='\"/>'",
        ] {
            // Searched for among three, and moved.
            assert_eq!(third(declares), 2 * 3 + 1 + 3 + 6, "{declares}");
        }
        // A second `xmlns` counts again: four in scope, 4 and 10.
        assert_eq!(
            third("xmlns='u' xmlns='v'"),
            (2 * 3 + 1) + (2 * 4 + 1) + 4 + 10
        );
        for other in ["a='xmlns'", "xmlnsa='u'", "a.xmlns='u'", "a=' xmlns:z=1'"] {
            assert_eq!(third(other), 2, "{other}");
        }
    }

    /// What looks like a tag inside other markup is none, wherever it ends.
    #[test]
    fn markup_inside_other_markup_does_not_count() {
        let tag = "<x xmlns='u' a='' b=''>";
        for around in [
            format!("<!--{tag}-->"),
            format!("<!-->{tag}-->"),
            format!("<!-- ' \" {tag}-->"),
            format!("<![CDATA[{tag}]]>"),
            format!("<![CDATA[>]]{tag}]]>"),
            format!("<?p {tag}?>"),
            format!("<?p >{tag}?>"),
            // What would end the count, were it read as markup.
            "<!--><!-->".into(),
            "<![CDATA[><!]]>".into(),
            "<?p ><!?>".into(),
            "xmlns='u' ' \" >".into(),
        ] {
            // One in scope for `<y>` after it, looked up and copied; the pair of `<y>`.
            let text = format!("<r>{around}<y xmlns='u' a='' b=''/></r>");
            assert_eq!(counted(&text), FIRST + 1 + 1 + 1, "{text}");
        }
        // Text that ends inside markup, or a DTD, ends the count, but for the
        // attributes of a tag cut short.
        for (cut, by_hand) in [
            ("<!--", 1),
            ("<![CDATA[", 1),
            ("<?p", 1),
            ("<!DOCTYPE r [", 1),
            ("<a", 1 + 1),
        ] {
            let text = format!("<r a='' b=''>{cut} <y a='' b=''/>");
            assert!(Document::parse(&text).is_err(), "{text}");
            assert_eq!(counted(&text), by_hand, "{text}");
        }
    }

    /// A document whose tag repeats `xmlns:xml`, which costs the parser nothing,
    /// and then declares `other`, before an element of as many `attributes`.
    fn after_repeats(repeats: usize, other: &str, attributes: usize) -> String {
        let xml = format!(" xmlns:xml=\"{XML_NAMESPACE}\"").repeat(repeats);
        let used: String = (0..attributes).map(|n| format!(" a{n:x}=\"\"")).collect();
        format!("<job><x{xml}{other}/><y{used}/></job>")
    }

    /// The count stops inside a tag only when the document is over the limit, and says so:
    /// what stands after the tag is not left out. The parser takes 199,990,000 steps
    /// for the first of these, of which a count that stopped at the repeats was 33,595.
    #[test]
    fn what_stands_after_a_tag_the_count_stops_in_is_counted() {
        for other in ["", " xmlns:a=\"u\""] {
            let text = after_repeats(4_000, other, 20_000);
            assert!(counted(&text) > 199_990_000);
            assert!(steps(&text, budget(text.len())) > budget(text.len()));
            assert!(parse(&text).is_err(), "{other}");
            // The fewest repeats at which such a count ended within the limit
            // before 3,000 attributes, and one less.
            for repeats in [2_636 - 1, 2_636] {
                let text = after_repeats(repeats, other, 3_000);
                assert!(parse(&text).is_err(), "{repeats}{other}");
            }
        }
        // The repeats alone cost little, and are read.
        assert!(parse(&after_repeats(4_000, "", 10)).is_ok());
    }

    /// The limit is inclusive: 1,600 attributes make 1,279,200 pairs, just
    /// what 14,414 octets allow.
    #[test]
    fn a_document_is_read_up_to_its_budget() {
        let of = |octets: usize| {
            let text = format!("<x{}", attributes("", 1_600, 4));
            format!("{text}{}/>", " ".repeat(octets - text.len() - 2))
        };
        assert_eq!(budget(14_414), 1_279_200);
        assert_eq!(counted(&of(14_414)), 1_279_200);
        assert!(parse(&of(14_414)).is_ok());
        assert_eq!(oracle::share(&of(14_414)).to_bits(), 1.0_f64.to_bits());
        assert!(oracle::share(&of(14_413)) > 1.0);
        let error = parse(&of(14_413)).unwrap_err();
        assert_eq!(
            error.to_string(),
            "XML takes too many namespace and attribute comparisons to read"
        );
        // The count stops where it is over, and not where it is at the limit.
        let two = "<r a='' b=''><x a='' b=''/></r>";
        assert_eq!(steps(two, 0), 1);
        assert_eq!(steps(two, 1), 2);
    }

    /// A document one step over its budget is refused, and so is one whose
    /// count is just the budget at one tag and passes it at a later one, which
    /// anyone can write by padding it.
    #[test]
    fn a_document_one_step_over_its_budget_is_refused() {
        // 1,279,200 steps at `<x>`, what 14,414 octets allow, then `after`.
        let of = |after: &str| {
            let text = format!("<r><x{}/>{after}</r>", attributes("", 1_600, 4));
            let padding = " ".repeat(14_414 - text.len());
            text.replacen("/>", &format!("{padding}/>"), 1)
        };
        let costly = format!("<y{}/>", attributes("", 100, 4));
        for (after, over) in [
            ("", 0),
            ("<y a=''/>", 0),
            ("<y a='' b=''/>", 1),
            (&costly, 4_950),
        ] {
            let text = of(after);
            assert_eq!(text.len(), 14_414);
            assert_eq!(counted(&text), budget(text.len()) + over);
            assert_eq!(parse(&text).is_ok(), over == 0, "{after}");
        }
    }

    /// The other limits of the parser are as they were.
    #[test]
    fn a_dtd_and_a_document_of_over_100_000_nodes_are_refused() {
        let nodes = |count| format!("<r>{}</r>", "<x/>".repeat(count));
        // The document and `<r>` are nodes too.
        assert!(parse(&nodes(99_998)).is_ok());
        let refused = |text: &str| parse(text).unwrap_err().to_string();
        assert_eq!(refused(&nodes(99_999)), "nodes limit reached");
        assert_eq!(refused("<!DOCTYPE r><r/>"), "XML with DTD detected");
    }

    /// `<` and `=` count together, wherever they stand, and the limit is inclusive.
    #[test]
    fn a_document_is_read_up_to_its_slots() {
        // Three of its own.
        let of = |filler: &str, count| format!("<r><!--{}--></r>", filler.repeat(count));
        let most = 4_194_304 - 3;
        for filler in ["=", "<"] {
            assert!(parse(&of(filler, most)).is_ok());
            assert_eq!(
                parse(&of(filler, most + 1)).unwrap_err().to_string(),
                "XML has too many < and = characters to read"
            );
        }
        assert!(parse(&of("<=", most / 2)).is_ok());
        assert!(parse(&of("<=", most / 2 + 1)).is_err());
        // Any other octet reserves nothing.
        assert!(parse(&of("t>", most)).is_ok());
    }

    /// The bound of `docs/parser-bounds.md` on what the parser reserves: 72
    /// octets a slot, 288 MiB, and 302 MiB when the list of nodes has to grow, as
    /// text is a node that no `<` announced. What reading a document at the limit
    /// adds to the peak address space of a process of its own, this test again,
    /// as little of the reservation becomes resident.
    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    #[test]
    fn what_the_parser_reserves_is_bounded() {
        const SHAPE: &str = "RSSIG_XML_SLOTS_SHAPE";
        const NAME: &str = "parse::xml::tests::what_the_parser_reserves_is_bounded";
        const MIB: usize = 1 << 20;
        // The filler, how many `<b/>` stand before it, and how many of those have a
        // text after them. The last has the list of nodes grow when it is longest.
        let shapes = [
            ("=", 0, 0),
            ("<", 0, 0),
            ("=", 49_990, 49_990),
            ("=", 99_990, 1),
        ];
        if let Ok(shape) = std::env::var(SHAPE) {
            let (filler, elements, texts) = shapes[shape.parse::<usize>().unwrap()];
            let count = 4_194_304 - 3 - elements;
            let text = format!(
                "<r>{}{}<!--{}--></r>",
                "<b/>".repeat(elements - texts),
                "<b/>t".repeat(texts),
                filler.repeat(count)
            );
            let status = |field: &str| {
                let status = std::fs::read_to_string("/proc/self/status").unwrap();
                let line = status.lines().find(|line| line.starts_with(field)).unwrap();
                let kilobytes = line.split_whitespace().nth(1).unwrap();
                kilobytes.parse::<usize>().unwrap() * 1024
            };
            let before = status("VmSize:");
            let read = parse(&text).is_ok();
            let added = status("VmPeak:") - before;
            assert!(read);
            std::println!("added {added} octets.");
            return;
        }
        for (shape, (filler, elements, texts)) in shapes.iter().enumerate() {
            let run = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--nocapture", "--exact", NAME])
                .env(SHAPE, shape.to_string())
                .output()
                .unwrap();
            let printed = String::from_utf8_lossy(&run.stdout);
            assert!(run.status.success(), "{printed}");
            let (_, said) = printed.split_once("added ").expect("the child read it");
            let added = said.split_once(" octets.").unwrap().0;
            std::println!("{filler:?}, {elements} elements, {texts} texts: {added} octets");
            let added: usize = added.parse().unwrap();
            // A page or two of rounding for each list, and the small rest.
            assert!((288 * MIB..=303 * MIB).contains(&added), "{added}");
        }
    }

    /// The count reads no further than the parser: the 100,000th element, which
    /// it refuses once it has read the tag, still counts, and none after it.
    #[test]
    fn the_count_ends_where_the_parser_has_too_many_nodes() {
        let costly = format!("<y{}/>", attributes("", 100, 4));
        let of = |before, times| {
            let elements = "<x/>".repeat(before) + &costly.repeat(times);
            counted(&format!("<r>{elements}</r>"))
        };
        assert_eq!(of(99_997, 1), 4_950);
        assert_eq!(of(99_997, 2), 2 * 4_950);
        assert_eq!(of(99_997, 9), 2 * 4_950);
        // Over the limit there, it is refused for that and not for its nodes.
        let over = format!(
            "<r>{}<y{}/></r>",
            "<x/>".repeat(99_998),
            attributes("", 5_000, 4)
        );
        let error = parse(&over).unwrap_err().to_string();
        assert!(error.contains("comparisons"), "{error}");
    }

    /// Each term, and their sum, stops at the most 64 bits hold, as a script
    /// of 64 MiB can pass it.
    #[test]
    fn a_count_past_64_bits_does_not_wrap() {
        let huge = 1 << 40;
        let names = Scope {
            namespaces: 1,
            name: usize::MAX / 2,
            ..Default::default()
        };
        let many = Scope {
            namespaces: huge,
            ..Default::default()
        };
        let none = Scope::default();
        let tag = |scope, attributes, prefixed| Tag {
            scope,
            attributes,
            prefixed,
            ..Default::default()
        };
        // The attributes, and the second comparison of a pair with prefixes on
        // top of that; the look-ups.
        assert_eq!(tag(names, huge, 0).steps(0), u64::MAX);
        assert_eq!(tag(names, huge, 2).steps(0), u64::MAX);
        assert_eq!(tag(many, 0, huge).steps(0), u64::MAX);
        // The look-ups pass it only by the length of the prefixes.
        let few = Scope {
            namespaces: 1 << 30,
            prefix: 1 << 20,
            ..Default::default()
        };
        assert_eq!(tag(few, 0, 1 << 30).steps(0), u64::MAX);
        // So do the copies.
        let copies = Tag {
            scope: Scope {
                prefix: 1 << 10,
                ..none
            },
            copied: 1 << 63,
            ..Default::default()
        };
        assert_eq!(copies.steps(0), u64::MAX);
        // What they are of: each product, and each sum.
        let of = |in_scope, written, xml, again, repeated| {
            let resolved = Resolved {
                in_scope,
                written,
                xml,
                again,
                repeated,
            };
            resolved.steps()
        };
        let most = pairs(u64::MAX);
        assert_eq!(of(2, 1, 1, 1, 1), 6 + 1 + 2);
        assert_eq!(of(u64::MAX, 0, 1, 0, 0), most);
        assert_eq!(of(u64::MAX - 1, 0, 1, 0, 0), most);
        assert_eq!(of(1, huge, 0, huge, 0), u64::MAX);
        assert_eq!(of(huge, 0, 0, 0, huge), u64::MAX);
        assert_eq!(of(1 << 33, 1, 0, u64::MAX - 1, 0), u64::MAX);
        assert_eq!(of(2, u64::MAX, 0, 1, 1), u64::MAX);
        // Each of the sums.
        assert_eq!(tag(none, 3, 0).steps(u64::MAX - 1), u64::MAX);
        assert_eq!(tag(names, 0, 3).steps(u64::MAX - 1), u64::MAX);
        let copies = Tag {
            copied: 2,
            ..Default::default()
        };
        assert_eq!(copies.steps(u64::MAX - 1), u64::MAX);
        let listed = Tag {
            kept: 2,
            ..Default::default()
        };
        assert_eq!(listed.steps(u64::MAX - 1), u64::MAX);
        let mut listed = Tag {
            kept: u64::MAX - 1,
            ..Default::default()
        };
        listed.attribute("xmlns", "u", &mut Kept::default());
        assert_eq!(listed.kept, u64::MAX);
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(kept_among(u64::MAX, usize::MAX, false), u64::MAX);
            assert_eq!(kept_among(u64::MAX, usize::MAX, true), u64::MAX);
        }
        #[cfg(target_pointer_width = "64")]
        for octets in [1 << 60, usize::MAX] {
            assert_eq!(budget(octets), u64::MAX);
        }
    }

    /// Numbers that look random and are the same in every run.
    struct Numbers(u64);
    impl Numbers {
        fn below(&mut self, count: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) as usize % count
        }
        fn one<'a>(&mut self, of: &[&'a str]) -> &'a str {
            of[self.below(of.len())]
        }
    }

    /// Octets on both sides of what makes a comparison take one step more.
    const LENGTHS: [usize; 9] = [1, 2, 31, 32, 33, 63, 64, 65, 100];

    /// An attribute or a declaration, most of them ones the parser reads. The prefixes `p`
    /// and `long`, which the root of [`document`] declares, are declared again
    /// and shadowed.
    fn attribute(numbers: &mut Numbers, long: &str) -> String {
        let length = LENGTHS[numbers.below(LENGTHS.len())];
        let name = match numbers.below(4) {
            0 => "\u{e9}".repeat(length.div_ceil(2)),
            1 => "\u{10400}".repeat(length.div_ceil(4)),
            _ => "n".repeat(length),
        };
        let prefix = ["p", "q", long][numbers.below(3)];
        let n = numbers.below(9);
        match numbers.below(16) {
            0 => format!("xmlns='{name}'"),
            1 => format!("{prefix}:xmlns='{name}'"),
            2 | 3 => format!("xmlns:{prefix}='{name}&#x3c;'"),
            4 => format!("xmlns:{name}='u'"),
            5 => format!("xmlns:xml='{XML_NAMESPACE}'"),
            6 | 7 => format!("xml:{name}{n}=''"),
            8 => format!("{name}{n}=\"xmlns:q='{name}'/>\""),
            9..=11 => format!("{prefix}:{name}{n}='>'"),
            12 => format!("xml{n}=''"),
            13 => format!("{name}{n}='&amp;\r\n&#9;'"),
            // One of the same length as that of `xml`, to be compared whole.
            14 => format!("xmlns:q='{}f'", &XML_NAMESPACE[..35]),
            _ => numbers
                .one(&[
                    "xmlns:='a'",
                    "xmlns:xmlns='a'",
                    "xmlnsx='a'",
                    "a.xmlns='a'",
                    "xmlns-='b'",
                    "x:y:z=''",
                    ":a=''",
                    ":xmlns='a'",
                    "XML:a=''",
                    "XMLNS:a=''",
                    "xmlns:e='http://www.w3.org/2000/xmlns/'",
                ])
                .into(),
        }
    }

    /// Elements inside each other that declare a few prefixes again and again:
    /// with the same name or another, the default one, none, or that repeated in
    /// one tag, and that of `xml`. One in 40 declares a prefix twice, which the
    /// parser refuses. Attributes of those prefixes and others look them up.
    fn redeclaring(numbers: &mut Numbers) -> String {
        let few = 2 + numbers.below(8);
        let xml = format!(" xmlns:xml='{XML_NAMESPACE}'");
        // How many of them an element below the root declares.
        let style = numbers.below(5);
        let mut text = String::new();
        let mut open: Vec<String> = vec![];
        for element in 0..2 + numbers.below(14) {
            while open.len() > 1 && numbers.below(5) == 0 {
                text += &format!("</{}>", open.pop().unwrap());
            }
            let count = match (element, style) {
                (0, 3) => 0,
                (0, _) | (_, 0) => few,
                (_, 1) => numbers.below(3),
                (_, 2) => numbers.below(2),
                _ => numbers.below(few + 1),
            };
            let first = numbers.below(few);
            let mut tag = String::new();
            for n in 0..count {
                let prefix = letters((first + n) % few);
                tag += &match numbers.below(8) {
                    0 => format!(" xmlns:{prefix}='v'"),
                    1 => format!(" xmlns:{prefix}='{}'", "w".repeat(1 + numbers.below(70))),
                    2 => format!(" xmlns:{prefix}='u{element}'"),
                    _ => format!(" xmlns:{prefix}='u'"),
                };
                if numbers.below(40 * few) == 0 {
                    tag += &format!(" xmlns:{prefix}='u'");
                }
            }
            tag += &match numbers.below(12) {
                0 => " xmlns='u'".into(),
                1 => " xmlns=''".into(),
                2 => " xmlns='u'".repeat(1 + numbers.below(12)),
                3 => " xmlns='' xmlns='u'".repeat(1 + numbers.below(3)) + &xml,
                4 => xml.repeat(1 + numbers.below(9)),
                _ => String::new(),
            };
            let count = [3, 14][usize::from(numbers.below(3) == 0)];
            for n in 0..numbers.below(count) {
                let prefix = match numbers.below(5) {
                    0 => String::new(),
                    1 => "xml:".into(),
                    _ => letters(numbers.below(few)) + ":",
                };
                tag += &format!(" {prefix}{}{}=''", "n".repeat(numbers.below(2)), letters(n));
            }
            let name = match numbers.below(3) {
                0 => letters(numbers.below(few)) + ":e",
                _ => "e".into(),
            };
            if element > 0 && numbers.below(4) == 0 {
                text += &format!("<{name}{tag}/>");
            } else {
                text += &format!("<{name}{tag}>");
                open.push(name);
            }
        }
        while let Some(name) = open.pop() {
            text += &format!("</{name}>");
        }
        text
    }

    /// A document of up to 30 pieces of markup, most of which the parser reads.
    fn document(numbers: &mut Numbers) -> String {
        if numbers.below(8) == 0 {
            return redeclaring(numbers);
        }
        // One in eight is an element of attributes that are nearly all it
        // costs: of a few prefixes at random, most of which share a
        // namespace name of one length, and local names of two lengths.
        if numbers.below(8) == 0 {
            let head = "u".repeat(numbers.below(40));
            let (prefixes, count) = (1 + numbers.below(4), 20 + numbers.below(60));
            let width = 1 + numbers.below(40);
            let mut text = String::from("<x");
            for n in 0..prefixes {
                let end = numbers.one(&["a", "a", "b", "&#x61;"]);
                text += &format!(" xmlns:{}='{head}{end}'", letters(n));
            }
            for n in 0..count {
                let prefix = letters(numbers.below(prefixes));
                let more = "n".repeat(width + numbers.below(2));
                text += &format!(" {prefix}:{more}{}=''", letters(n));
            }
            return text + "/>";
        }
        // One in eight declares nothing and has attributes of `xml` before
        // plain ones, so that nothing but them makes the count what it is.
        if numbers.below(8) == 0 {
            let name = "n".repeat(LENGTHS[numbers.below(LENGTHS.len())]);
            let of = |prefix: &str, count| -> String {
                (0..count)
                    .map(|n| format!(" {prefix}{name}{n}=''"))
                    .collect()
            };
            let first = of("xml:", 2 + numbers.below(6));
            let then = of("", 1 + numbers.below(3));
            return format!("<r><x{first}{then}/></r>");
        }
        const SPACES: [&str; 12] = [
            " ", " ", " ", " ", " ", " ", " ", "\n", "\t", "\r\n", "  ", "\n\t ",
        ];
        // White space to Unicode or to other parsers, none to XML.
        const NO_SPACES: [&str; 5] = ["\u{b}", "\u{c}", "\u{85}", "\u{a0}", "\u{2028}"];
        const BETWEEN: [&str; 13] = [
            "<!--<a x='1'>-->",
            "<!-- ' \" xmlns='-->",
            "<!--><a xmlns='u'>-->",
            "<![CDATA[<a xmlns:z='']]>",
            "<![CDATA[>]]<a>]]>",
            "<?p <a?>",
            "<?p '\"?>",
            "<?p ><!?>",
            "t>'\"=",
            "&lt;x xmlns='u'&gt;",
            "\r\n",
            "\u{e9}",
            "<?p?>",
        ];
        let long = "k".repeat(LENGTHS[numbers.below(LENGTHS.len())]);
        let mut text = String::from(numbers.one(&[
            "",
            "\u{feff}",
            "<?xml version='?>' encoding=\">\"?>",
            "<?xml version='1.0'?><!-- <a -->",
            "<?XML version='1.0'?>",
        ]));
        text += &format!("<r xmlns:p='u' xmlns:q='{long}' xmlns:{long}='v'>");
        let mut open: Vec<String> = vec!["r".into()];
        for _ in 0..numbers.below(30) {
            match numbers.below(6) {
                0..=2 => {
                    let name = match numbers.below(5) {
                        0 => "p:e".into(),
                        1 => "q:e".into(),
                        2 => format!("{long}:e"),
                        _ => String::from("e"),
                    };
                    text += &format!("<{name}");
                    for _ in 0..numbers.below(6) {
                        // One in 60 is no space of XML's.
                        text += match numbers.below(60) {
                            0 => numbers.one(&NO_SPACES),
                            _ => numbers.one(&SPACES),
                        };
                        let one = attribute(numbers, &long);
                        text += &match numbers.below(4) {
                            0 => one.replacen('=', numbers.one(&[" =", "= ", "\n=\t", "\r = "]), 1),
                            _ => one,
                        };
                    }
                    text += numbers.one(&["", "", " ", "\n"]);
                    if numbers.below(3) == 0 {
                        text += "/>";
                    } else {
                        text += ">";
                        open.push(name);
                    }
                }
                3 if open.len() > 1 => {
                    let name = open.pop().unwrap();
                    text += &format!("</{name}{}>", numbers.one(&["", " ", "\n"]));
                }
                _ => text += numbers.one(&BETWEEN),
            }
        }
        while let Some(name) = open.pop() {
            text += &format!("</{name}>");
        }
        text
    }

    /// The count is never below what the parsed tree shows was compared.
    #[test]
    fn the_count_is_never_below_what_the_parser_compares() {
        let numbers = &mut Numbers(0x9e37_79b9_7f4a_7c15);
        let read = (0..20_000)
            .filter(|_| oracle::check(&document(numbers)))
            .count();
        // Most of a run that read next to nothing would check nothing.
        assert!(read > 2_000, "{read} read");
        // Attributes of `xml` alone, and namespaces told apart at the end.
        for prefix in ["xml:", ""] {
            assert!(oracle::check(&format!("<x{}/>", attributes(prefix, 60, 2))));
        }
        let names = ["a", "b", "c"].map(|end| format!("{}{end}", "u".repeat(500)));
        let [a, b, c] = &names;
        assert!(oracle::check(&format!(
            "<r xmlns:a='{a}' xmlns:b='{b}' xmlns:c='{c}'><x a:n='' b:n='' c:n=''/></r>"
        )));
    }

    /// The prefixes and namespaces Microsoft lists for a manifest, each after
    /// `http://schemas.microsoft.com/appx/manifest/`: "What's different in
    /// Windows 10", cited in APPX-015, read on 2026-12-24.
    const LISTED: [(&str, &str); 44] = [
        ("desktop10", "desktop/windows10/10"),
        ("uap15", "uap/windows10/15"),
        ("desktop9", "desktop/windows10/9"),
        ("com5", "com/windows10/5"),
        ("desktop8", "desktop/windows10/8"),
        ("heap", "heap/windows10"),
        ("uap13", "uap/windows10/13"),
        ("com4", "com/windows10/4"),
        ("deployment", "deployment/windows10"),
        ("desktop7", "desktop/windows10/7"),
        ("uap12", "uap/windows10/12"),
        ("virtualization", "virtualization/windows10"),
        ("uap11", "uap/windows10/11"),
        ("cloudFiles", "cloudfiles/windows10"),
        ("uap10", "uap/windows10/10"),
        ("com3", "com/windows10/3"),
        ("printSupport", "printsupport/windows10"),
        ("uap8", "uap/windows10/8"),
        ("desktop6", "desktop/windows10/6"),
        ("rescap6", "foundation/windows10/restrictedcapabilities/6"),
        ("uap7", "uap/windows10/7"),
        ("desktop5", "desktop/windows10/5"),
        ("rescap5", "foundation/windows10/restrictedcapabilities/5"),
        ("uap6", "uap/windows10/6"),
        ("desktop4", "desktop/windows10/4"),
        ("rescap4", "foundation/windows10/restrictedcapabilities/4"),
        ("com2", "com/windows10/2"),
        ("desktop3", "desktop/windows10/3"),
        ("uap5", "uap/windows10/5"),
        ("com", "com/windows10"),
        ("desktop2", "desktop/windows10/2"),
        ("rescap3", "foundation/windows10/restrictedcapabilities/3"),
        ("uap4", "uap/windows10/4"),
        ("desktop", "desktop/windows10"),
        ("rescap2", "foundation/windows10/restrictedcapabilities/2"),
        ("uap3", "uap/windows10/3"),
        ("f2", "foundation/windows10/2"),
        ("uap2", "uap/windows10/2"),
        ("uap", "uap/windows10"),
        ("f", "foundation/windows10"),
        ("holo", "holographic/windows10"),
        ("mobile", "mobile/windows10"),
        ("rescap", "foundation/windows10/restrictedcapabilities"),
        ("serverpreview", "serverpreview/windows10"),
    ];

    /// How far Microsoft's 44 namespaces are from the limit when they are
    /// declared again, which APPX-015 states: below a root that declares them and the
    /// default one, in as much text as a part may hold.
    #[test]
    fn forty_four_namespaces_are_within_the_limit() {
        let one = |(prefix, name): &(&str, &str)| {
            format!(" xmlns:{prefix}=\"http://schemas.microsoft.com/appx/manifest/{name}\"")
        };
        let all: String = LISTED.iter().map(one).collect();
        let default = one(&("f", "foundation/windows10")).replace(":f", "");
        let root = |below: &str| format!("<r{default}{all}>{below}</r>");
        let nest = |depth| format!("<x{all}>").repeat(depth) + &"</x>".repeat(depth);
        let share = |text: &str| 100 * counted(text) / (16 * text.len() as u64);
        // All of them again on each of ten levels: once, and in 8 MiB.
        let once = root(&nest(10));
        assert_eq!(share(&once), 6);
        let most = root(&nest(10).repeat((8 << 20) / nest(10).len() - 1));
        assert_eq!(share(&most), 7);
        assert!(parse(&most).is_ok());
        // Deeper than any limit on a repeated declaration would read: seventeen
        // levels, twenty, eleven again and again, and as deep as 8 MiB let it be.
        for (depth, times, octets) in [(17, 1, 63_810), (20, 1, 74_433), (11, 43, 1_678_506)] {
            let text = root(&nest(depth).repeat(times));
            assert_eq!(text.len(), octets);
            assert!(parse(&text).is_ok(), "{depth}, {times} times");
            assert_eq!(share(&text), 7);
        }
        assert!(parse(&root(&nest(2_300))).is_ok());
        // The shortest again on each of 152 levels, and on five again and again.
        let com = format!("<x{}>", one(&("com", "com/windows10")));
        let deep = |depth| com.repeat(depth) + &"</x>".repeat(depth);
        let text = root(&deep(152));
        assert_eq!((text.len(), share(&text)), (15_165, 69));
        assert!(parse(&text).is_ok());
        let text = root(&deep(5).repeat(7_362));
        assert_eq!((text.len(), share(&text)), (2_801_173, 90));
        assert!(parse(&text).is_ok());
        // The shortest again on each of as many elements as are read.
        let again = format!("<x{}/>", one(&("com", "com/windows10")));
        let side = root(&again.repeat(99_990));
        assert_eq!(share(&side), 94);
        assert!(parse(&side).is_ok());
        // Under a prefix that is new, of one letter, there is one more in scope,
        // and that many are just over the limit.
        let new = root(&again.replace(":com=", ":a=").repeat(99_990));
        assert_eq!(new.len(), 7_102_903);
        assert!(parse(&new).is_err());
    }

    /// What [`steps`] is checked against counts each name the parser compares:
    /// of two attributes the names of their namespaces and their local names
    /// apart. An oracle that takes both for one comparison lets a count that does
    /// the same pass.
    #[test]
    fn the_oracle_takes_two_names_for_two_comparisons() {
        let taken = |text: &str| oracle::taken(&Document::parse(text).unwrap());
        // The namespace is searched for beside that of `xml`, whose prefix is
        // another, and `<x>` looks for the default one, in vain.
        let one = 1 + 1;
        for (attributes, by_hand) in [
            ("a='' b=''", 1),
            // A look-up each; `a` has a namespace and `b` none.
            ("p:a='' b=''", 1 + 1),
            // The same namespace, so the local names too.
            ("p:a='' p:b=''", 2 + 2),
            // A local name of 32 octets each, told apart at the end.
            (
                "p:nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnna='' p:nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnb=''",
                2 + 1 + 2,
            ),
            // That of `xml` is found without a look-up: 36 octets, and the name.
            ("xml:a='' xml:b=''", 2 + 1),
            ("xml:a='' p:b=''", 1 + 1),
        ] {
            let text = format!("<x xmlns:p='u' {attributes}/>");
            assert_eq!(taken(&text), one + by_hand, "{text}");
            assert!(counted(&text) >= taken(&text), "{text}");
        }
        // Two prefixes, the second found after the first: of one namespace
        // name, and of two, whose local names are not compared.
        let two = |name| format!("<x xmlns:p='u' xmlns:q='{name}' p:a='' q:b=''/>");
        // Two searches, a copy, `<x>` past both and look-ups of 1 and 2.
        let but_the_pair = (1 + 2) + 1 + 2 + 3;
        assert_eq!(taken(&two("u")), but_the_pair + 2);
        assert_eq!(taken(&two("v")), but_the_pair + 1);
        // A declaration of the prefix of one kept, among two: the other's
        // prefix, and of that one the prefix and the name. The first takes one,
        // and each element a look-up.
        let again = "<r><x xmlns:p='u'/><y xmlns:p='v'/></r>";
        assert_eq!(taken(again), 1 + (1 + 2) + 2);
        // Seventeen distinct prefixes that sort after `xml`: in ascending order
        // each goes to the end of the list and moves none, in descending order
        // the nth moves the n before it, 136 in all, of which 16 are a step.
        let kept = |order: &mut dyn Iterator<Item = usize>| {
            let one = |n| format!("<x xmlns:y{}='u'/>", letters(n));
            taken(&format!("<r>{}</r>", order.map(one).collect::<String>()))
        };
        assert_eq!(kept(&mut (0..17).rev()), kept(&mut (0..17)) + 136 / 16);
    }

    /// The name of every committed package, bundle and `.wsf`, and the text of
    /// each XML part, or of the script, that is UTF-8.
    #[cfg(feature = "appx")]
    fn fixtures() -> Vec<(String, Vec<String>)> {
        use crate::parse::Appx;
        use std::{fs, path::Path};

        fn documents(package: &[u8], found: &mut Vec<Vec<u8>>) {
            let Ok(appx) = Appx::parse(package) else {
                return;
            };
            for part in appx.parts() {
                let name = part.name();
                let Ok(bytes) = part.read(8 << 20) else {
                    continue;
                };
                if name.ends_with(".xml") {
                    found.push(bytes);
                } else if name.ends_with(".appx") || name.ends_with(".msix") {
                    documents(&bytes, found);
                }
            }
        }
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/fixtures");
        let mut all = Vec::new();
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let bytes = || fs::read(&path).unwrap();
            let mut found = Vec::new();
            match path.extension().and_then(|extension| extension.to_str()) {
                Some("msix" | "appx" | "msixbundle" | "appxbundle") => {
                    documents(&bytes(), &mut found);
                }
                Some("wsf") => found.push(bytes()),
                _ => continue,
            }
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let texts = found.into_iter();
            let texts = texts.filter_map(|text| String::from_utf8(text).ok());
            all.push((name, texts.collect()));
        }
        all
    }

    /// The same for the XML of every committed package, bundle and `.wsf` that
    /// is read, none of which takes over 2 percent of 16 steps an octet, but
    /// for the fixtures of APPX-015 and WSH-010.
    #[cfg(feature = "appx")]
    #[test]
    fn the_xml_of_every_fixture_is_counted_and_far_below_the_limit() {
        let mut read = 0;
        for (name, texts) in fixtures() {
            for text in texts.iter().filter(|text| oracle::check(text)) {
                read += 1;
                let most = text.len() as u64 * 16 / 50;
                assert!(
                    counted(text) <= most || name.contains("-xml-"),
                    "{name}: {} steps of {} octets",
                    counted(text),
                    text.len()
                );
            }
        }
        assert!(read > 500, "{read} read");
    }

    /// The fixtures of APPX-015 and WSH-010 are on their side of the limit: all
    /// the XML of a good one within its budget, one document of a bad one over.
    #[cfg(feature = "appx")]
    #[test]
    fn the_fixtures_of_the_limit_are_on_their_side_of_it() {
        let over = |text: &String| counted(text) > budget(text.len());
        let (mut good, mut bad) = (0, 0);
        for (name, texts) in fixtures() {
            if !name.contains("-xml-") {
                continue;
            }
            assert!(!texts.is_empty(), "{name}");
            let is_bad = name.starts_with("bad-");
            assert_eq!(texts.iter().any(over), is_bad, "{name}");
            *if is_bad { &mut bad } else { &mut good } += 1;
        }
        assert_eq!((good, bad), (6, 8));
    }
}
