//! XML that takes the most steps the limit of APPX-015 and WSH-010 allows, or
//! just over it, by what it is filled with. Each count is the most for the
//! document it is put in; `the_fixtures_of_the_limit_are_on_their_side_of_it`
//! (`engine/src/parse/xml.rs`) holds the fixtures to their side of the limit.
use super::*;

/// The `n`th name of three letters, in the order of their octets.
pub(super) fn name(n: usize) -> String {
    const LETTERS: &[u8; 52] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let letter = |at: usize| char::from(LETTERS[n / at % 52]);
    assert!(n < 52 * 52 * 52);
    [letter(52 * 52), letter(52), letter(1)].iter().collect()
}

/// `count` empty attributes, their names after `prefix`.
pub(super) fn attributes(prefix: &str, count: usize) -> String {
    let one = |n| format!(" {prefix}{}=\"\"", name(n));
    (0..count).map(one).collect()
}

/// `count` declarations of a namespace of one letter.
pub(super) fn namespaces(count: usize) -> String {
    let one = |n| format!(" xmlns:{}=\"u\"", name(n));
    (0..count).map(one).collect()
}

/// Two namespaces, `a` and `b`, whose names are of `octets` and differ in the last.
pub(super) fn long_names(octets: usize) -> String {
    let head = "u".repeat(octets - 1);
    format!(" xmlns:a=\"{head}a\" xmlns:b=\"{head}b\"")
}

/// Numbers below the one asked that look random, the same in every run for one
/// `seed`, which is not 0.
#[cfg(feature = "path-differential")]
pub(super) fn numbers(seed: u64) -> impl FnMut(usize) -> usize {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64.wrapping_mul(seed);
    move |most| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 11) as usize % most
    }
}

/// `count` declarations of prefixes of four or five letters, and about `octets` of nests
/// of ten elements `element`, no more than `elements`, that each declare a tenth of
/// those again, all at random: the slowest found of the shapes that declare again.
#[cfg(feature = "path-differential")]
pub(super) fn tenth_again(
    count: usize,
    element: &str,
    octets: usize,
    elements: usize,
) -> (String, String) {
    let mut below = numbers(1);
    let one = |n| (["n", "nn"][below(2)], n);
    let all: Vec<_> = (0..count).map(one).collect();
    let declare = |(head, n): (&str, usize)| format!(" xmlns:{head}{}=\"u\"", name(n));
    let declared: String = all.iter().copied().map(declare).collect();
    let mut order = all;
    let mut text = String::new();
    for _ in 0..elements / 10 {
        for _ in 0..10 {
            text += &format!("<{element}");
            // The first of an order that is shuffled as far as it is used.
            for at in 0..count.div_ceil(10) {
                let other = at + below(count - at);
                order.swap(at, other);
                text += &declare(order[at]);
            }
            text += ">";
        }
        text += &format!("</{element}>").repeat(10);
        if text.len() > octets {
            break;
        }
    }
    (declared, text)
}

/// One element that declares `prefixes` prefixes, each for one of two
/// namespace names of 11 octets at random, and has `count` empty attributes, `of_ten`
/// of ten with one of those prefixes and each of a local name of four or five
/// letters, all at random: the parser's comparisons of such attributes end at no two
/// places a processor could foresee, which makes them the slowest found
/// (LIMIT-T058). The same in every run.
#[cfg(feature = "path-differential")]
pub(super) fn irregular(prefixes: usize, count: usize, of_ten: usize) -> String {
    let mut below = numbers(1);
    let mut text = String::from("<x");
    for n in 0..prefixes {
        let end = ["a", "b"][below(2)];
        text += &format!(" xmlns:{}=\"uuuuuuuuuu{end}\"", name(n));
    }
    for n in 0..count {
        text += " ";
        if below(10) < of_ten {
            text += &format!("{}:", name(below(prefixes)));
        }
        text += &format!("{}{}=\"\"", ["n", "nn"][below(2)], name(n));
    }
    text + "/>"
}

/// Seeds of the `xml_steps` fuzz target, read by no case: the eight the parser
/// reads, then one it refuses. The first is 60 attributes of three prefixes for one
/// namespace name, short of two comparisons for each pair of which no count is right. The next three
/// are what a count of one namespace for each prefix in scope falls short of: a tag that
/// repeats `xmlns`, that above an element which declares `xmlns:xml` alone, and
/// 60 prefixes declared again on five levels. The two
/// after them are what a count that stops in a tag may leave out. Each other holds what the count tells apart: names
/// and prefixes of octets on both sides of a further step, prefixes declared
/// again and shadowed, the prefix `xml` and its likes, letters of two and of four
/// octets, white space round `=`, an instruction that holds what ends markup, `xml`
/// attributes before a plain one, and in the last names of two colons and
/// space that is none to XML.
pub(super) fn fuzz_seeds() -> [(&'static str, String); 9] {
    let lengths = [31, 32, 33, 63, 64, 65];
    let of = |octets| "n".repeat(octets);
    let mut text = String::from("<r xmlns:p='u' xmlns='v'>");
    for octets in lengths {
        let (long, last) = (of(octets), of(octets - 1));
        text += &format!(
            "<{long}:e xmlns:{long}='{last}a' xmlns:p='{last}b' {long}:a='' p:a='' {last}c=''>"
        );
        text += &format!("<p:e xmlns='{long}' p:{long}=''/></{long}:e>");
    }
    text += "</r>";
    let namespace = "http://www.w3.org/XML/1998/namespace";
    let near = "http://www.w3.org/XML/1998/namespacf";
    let xml = format!(
        "\u{feff}<?XML version='1.0'?><r xmlns:xml='{namespace}' xmlns:q='{near}' xmlns:XML='u' \
         p:xmlns='u' xml:a='' q:a='' XML:a='' xml:b \r\n\t= '' xmla='' \u{e9}='' \u{10400}b=\"'/>\">\
         <!--<a x='1'>--><![CDATA[<a xmlns:z='']]><?p <a?><?p ><!?><x xml:aa='' xml:ab='' b=''/></r>"
    );
    let odd = "<r><x \u{b}a=''/><x\u{c}a=''/><x \u{85}=''/><x \u{a0}xmlns='u'/><x \u{2028}a=''/>\
               <x x:y:z=''/><x :a='' :xmlns='u'/><x xmlns:=''/><x xmlns:xmlns='u'/>\
               <x xmlns-='u' a.xmlns='u'/><x xmlns='u' xmlns='v'/></r>";
    let mut one_name = String::from("<x xmlns:a='u' xmlns:b='u' xmlns:c='u'");
    for n in 0..60 {
        one_name += &format!(" {}:{}=''", ["a", "b", "c"][n % 3], name(n));
    }
    one_name += "/>";
    // A hundred `xmlns` in one tag, and ten look-ups past them in each of five
    // elements, inside `start` and `end`.
    let repeated = |start: &str, end: &str| {
        let used: String = (0..10).map(|n| format!(" p:{}=''", name(n))).collect();
        format!(
            "<a{} xmlns:p='v'>{start}{}{end}</a>",
            " xmlns='u'".repeat(100),
            format!("<b{used}/>").repeat(5)
        )
    };
    let again: String = (0..60).map(|n| format!(" xmlns:{}='u'", name(n))).collect();
    let again = format!("<x{again}>").repeat(5) + &"</x>".repeat(5);
    let declares_xml = format!("<c xmlns:xml='{namespace}'>");
    // Sixty of `xml` in one tag, at which a count may stop, and what stands after it.
    let after = |other: &str| {
        let xml = format!(" xmlns:xml='{namespace}'").repeat(60);
        format!("<r><x{xml}{other}/><y{}/></r>", attributes("", 80))
    };
    [
        ("fuzz-xml-steps-one-name.xml", one_name),
        ("fuzz-xml-steps-repeated-default.xml", repeated("", "")),
        (
            "fuzz-xml-steps-xml-declared.xml",
            repeated(&declares_xml, "</c>"),
        ),
        ("fuzz-xml-steps-declared-again.xml", again),
        ("fuzz-xml-steps-after-xml.xml", after("")),
        (
            "fuzz-xml-steps-after-xml-and-another.xml",
            after(" xmlns:a='u'"),
        ),
        ("fuzz-xml-steps-lengths.xml", text),
        ("fuzz-xml-steps-prefixes.xml", xml),
        ("fuzz-xml-steps-refused.xml", odd.into()),
    ]
}

/// The seeds are read, or refused, as they are meant to be, and those read
/// are counted at no less than the parser took.
#[test]
fn the_fuzz_seeds_reach_the_count() {
    let read = fuzz_seeds().map(|(_, text)| crate::parse::xml::oracle::check(&text));
    assert_eq!(
        read,
        [true, true, true, true, true, true, true, true, false]
    );
}

pub(super) fn write(out: &mut generated_fixtures::Generated) {
    for (name, text) in fuzz_seeds() {
        out.put(name, text.as_bytes());
    }
}

/// Explicit maintenance run of the seeds.
#[test]
#[ignore = "explicit fixture maintenance; review the files and update the manifest"]
fn regenerate_xml_step_seeds() {
    regenerate("xml_shapes::write");
}
