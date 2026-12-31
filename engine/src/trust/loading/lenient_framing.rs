//! A reader of BER lengths and constructed strings for the CRL envelope and
//! nothing else (CRL-061, CRL-T113, CRL-T122).
//!
//! The loader reads DER exactly. A CRL written with a non-minimal length
//! (`30 84 00 00 01 2c`, `81 05`) or an indefinite one (`30 80 .. 00 00`) is
//! refused by it, but OpenSSL (`ASN1_get_object`, crypto/asn1/asn1_lib.c, and
//! `asn1_check_tlen`, crypto/asn1/tasn_dec.c) and Bouncy Castle
//! (`ASN1InputStream.readLength`) read it, so it may be the CRL that revokes.
//! This module reads those lengths so that the envelope of such a body is
//! still seen, and it is only that: it is a private module of `loading`, whose
//! envelope reader is its one caller, so no CRL, certificate or signature is
//! ever loaded through it, and what it returns is never evidence of a status.
//!
//! What it reads, bounded:
//! - a definite length in either form, with leading zero octets in the long
//!   form and a long form for a short value, as both readers do;
//! - the indefinite length (`80`) of a constructed element, ended by `00 00`,
//!   found by reading each element inside it (at most `MAX_DEPTH` deep);
//! - only a tag of the low-tag-number form: a CRL envelope has no other.
//!
//! The element it returns has the exact bytes it spans (`full`) and its content
//! without the end-of-contents octets (`body`). `canonical` gives an element
//! with every length in DER's minimal definite form, which is the element
//! itself when it already is DER. `joined` also writes each constructed string
//! as the primitive one its segments make.
use alloc::vec::Vec;

/// The deepest nesting read to find the end of an indefinite element. The
/// elements read to find the issuer Name (SEQUENCE, SET, SEQUENCE, value) are
/// four deep, a CRL's extension values are skipped by their length, and the
/// bound keeps the recursion on a hostile body shallow.
pub(super) const MAX_DEPTH: usize = 16;

/// Most children of one element that [`Frame::children`] returns: the bound
/// of the strict reader (`der::Node::children`), so no CRL that framing alone
/// kept from being read before is dropped by a count.
pub(super) const MAX_CHILDREN: usize = 16384;

#[derive(Clone, Copy, Debug)]
pub(super) struct Frame<'a> {
    pub(super) tag: u8,
    /// Header, content and any end-of-contents octets, as written.
    pub(super) full: &'a [u8],
    /// The content: without the end-of-contents octets of an indefinite one.
    pub(super) body: &'a [u8],
}

/// The first element of `input`, which is left holding the rest. `None` when
/// it is truncated, has an end-of-contents or high-tag-number tag, an
/// indefinite length on a primitive, an element inside an indefinite one
/// that does not read, or nesting past `MAX_DEPTH`.
pub(super) fn take<'a>(input: &mut &'a [u8]) -> Option<Frame<'a>> {
    take_at(input, 0)
}

fn take_at<'a>(input: &mut &'a [u8], depth: usize) -> Option<Frame<'a>> {
    let original = *input;
    let (&tag, rest) = original.split_first()?;
    if tag == 0 || tag & 31 == 31 {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (header, content) = if first == 0x80 {
        // Indefinite: a constructed element, whose end is the first
        // end-of-contents octets between its elements.
        if tag & 0x20 == 0 || depth >= MAX_DEPTH {
            return None;
        }
        let mut cursor = rest;
        while !cursor.starts_with(&[0, 0]) {
            take_at(&mut cursor, depth + 1)?;
        }
        let content = rest.len() - cursor.len();
        let end = 2 + content + 2;
        *input = &original[end..];
        return Some(Frame {
            tag,
            full: &original[..end],
            body: &original[2..2 + content],
        });
    } else if first & 0x80 == 0 {
        (2, usize::from(first))
    } else {
        // Long form: leading zero octets are skipped, as both readers do.
        let count = usize::from(first & 0x7f);
        let octets = rest.get(..count)?;
        let significant = octets.iter().position(|b| *b != 0).unwrap_or(count);
        let octets = &octets[significant..];
        if octets.len() > core::mem::size_of::<usize>() {
            return None;
        }
        let len = octets
            .iter()
            .fold(0usize, |len, b| (len << 8) | usize::from(*b));
        (2 + count, len)
    };
    let end = header.checked_add(content)?;
    let full = original.get(..end)?;
    *input = &original[end..];
    Some(Frame {
        tag,
        full,
        body: &full[header..],
    })
}

impl<'a> Frame<'a> {
    /// The elements of its content, `None` when one does not read or there
    /// are more than `max`.
    pub(super) fn children(&self, max: usize) -> Option<Vec<Frame<'a>>> {
        let mut rest = self.body;
        let mut children = Vec::new();
        while !rest.is_empty() {
            if children.len() == max {
                return None;
            }
            children.push(take_at(&mut rest, 1)?);
        }
        Some(children)
    }

    /// The tag, if it is `tag`.
    pub(super) fn expect(self, tag: u8) -> Option<Self> {
        (self.tag == tag).then_some(self)
    }
}

/// `frame` with every length in DER's minimal definite form, each constructed
/// element re-written from its elements: the same bytes when `frame` is DER.
/// `None` when an element does not read, it is nested past `MAX_DEPTH`, it
/// is over [`MAX_CANONICAL`] octets or holds more than
/// [`MAX_CANONICAL_ELEMENTS`] elements: every element is copied once for each
/// level it sits in, so the work is bounded by those and not by the body's.
pub(super) fn canonical(frame: &Frame<'_>) -> Option<Vec<u8>> {
    if frame.full.len() > MAX_CANONICAL {
        return None;
    }
    canonical_at(frame, 0, &mut MAX_CANONICAL_ELEMENTS.clone(), false)
}

/// [`canonical`], with each constructed string in `frame` as the primitive
/// string its segments make, within the same bounds: the value OpenSSL
/// (`asn1_collect`, crypto/asn1/tasn_dec.c) reads, and Bouncy Castle for the
/// two types it reads so, a BIT STRING and an OCTET STRING. `None` when
/// `frame` holds no constructed string: one walk, nothing copied.
pub(super) fn joined(frame: &Frame<'_>) -> Option<Vec<u8>> {
    if frame.full.len() > MAX_CANONICAL || !frame.holds_constructed_string(0) {
        return None;
    }
    canonical_at(frame, 0, &mut MAX_CANONICAL_ELEMENTS.clone(), true)
}

/// Whether `tag` is a constructed one of a type that DER writes primitive
/// and OpenSSL joins: the string types of X.680 (ObjectDescriptor included)
/// and REAL, RELATIVE-OID, TIME and tag 15. The others it joins in a Name
/// (EXTERNAL, EMBEDDED PDV, CHARACTER STRING) are constructed in DER too, and
/// it reads no UTCTime or GeneralizedTime there.
fn is_constructed_string(tag: u8) -> bool {
    tag & 0xe0 == 0x20 && matches!(tag & 31, 3 | 4 | 7 | 9 | 12..=15 | 18..=22 | 25..=28 | 30)
}

/// Adds to `content` what the segments of a constructed string hold, whatever
/// their tags, as OpenSSL does (but for tag 0, which `take` does not read). A
/// BIT STRING's segment that is a BIT STRING itself starts with its count of
/// unused bits: the string's is the last one's (X.690, 8.6.4), where OpenSSL
/// would leave each inside the value.
fn join(
    string: &Frame<'_>,
    bits: bool,
    depth: usize,
    elements: &mut usize,
    content: &mut Vec<u8>,
) -> Option<()> {
    if depth >= MAX_DEPTH {
        return None;
    }
    let mut rest = string.body;
    while !rest.is_empty() {
        let segment = take_at(&mut rest, depth + 1)?;
        *elements = elements.checked_sub(1)?;
        if segment.tag & 0x20 != 0 {
            join(&segment, bits, depth + 1, elements, content)?;
        } else if bits && segment.tag == 3 {
            let (&unused, octets) = segment.body.split_first()?;
            match content.first_mut() {
                Some(count) => *count = unused,
                None => content.push(unused),
            }
            content.extend(octets);
        } else {
            content.extend(segment.body);
        }
    }
    Some(())
}

/// The largest element `canonical` re-writes: an issuer Name or a time is a
/// few hundred octets, and a Name over this is claimed as written.
pub(super) const MAX_CANONICAL: usize = 8 * 1024;

/// The most elements `canonical` re-writes in one element.
pub(super) const MAX_CANONICAL_ELEMENTS: usize = 256;

impl Frame<'_> {
    /// Whether it is, or holds in an element that reads, a constructed string.
    fn holds_constructed_string(&self, depth: usize) -> bool {
        if self.tag & 0x20 == 0 || depth >= MAX_DEPTH {
            return false;
        }
        if is_constructed_string(self.tag) {
            return true;
        }
        let mut rest = self.body;
        while let Some(child) = take_at(&mut rest, depth + 1) {
            if child.holds_constructed_string(depth + 1) {
                return true;
            }
        }
        false
    }

    /// Whether every length in it, its elements' included, is already DER's:
    /// definite and minimal. One walk, nothing copied, so that an element
    /// that needs no re-writing is not re-written.
    pub(super) fn is_minimal(&self) -> bool {
        self.is_minimal_at(0)
    }

    fn is_minimal_at(&self, depth: usize) -> bool {
        let len = self.body.len();
        // Definite (not `80`), and the short form below 128, else the long
        // form in exactly the octets the length needs.
        let minimal = match self.full[1] {
            0x80 => false,
            first if first < 0x80 => len < 128 && usize::from(first) == len,
            first => len >= 128 && usize::from(first & 0x7f) == octets(len),
        };
        if !minimal || depth >= MAX_DEPTH {
            return false;
        }
        if self.tag & 0x20 == 0 {
            return true;
        }
        let mut rest = self.body;
        while !rest.is_empty() {
            match take_at(&mut rest, depth + 1) {
                Some(child) if child.is_minimal_at(depth + 1) => {}
                _ => return false,
            }
        }
        true
    }
}

/// How many octets the minimal long form of `len` takes after its first.
fn octets(len: usize) -> usize {
    (usize::BITS - len.leading_zeros()).div_ceil(8) as usize
}

fn canonical_at(
    frame: &Frame<'_>,
    depth: usize,
    elements: &mut usize,
    join_strings: bool,
) -> Option<Vec<u8>> {
    if depth >= MAX_DEPTH {
        return None;
    }
    *elements = elements.checked_sub(1)?;
    let mut tag = frame.tag;
    let content = if frame.tag & 0x20 == 0 {
        frame.body.to_vec()
    } else if join_strings && is_constructed_string(frame.tag) {
        tag &= !0x20;
        let mut content = Vec::new();
        join(frame, tag == 3, depth, elements, &mut content)?;
        content
    } else {
        let mut content = Vec::new();
        let mut rest = frame.body;
        while !rest.is_empty() {
            let child = take_at(&mut rest, depth + 1)?;
            content.extend(canonical_at(&child, depth + 1, elements, join_strings)?);
        }
        content
    };
    #[cfg(test)]
    CANONICAL_BYTES.with(|bytes| bytes.set(bytes.get() + content.len()));
    let mut out = header(tag, content.len())?;
    out.extend(content);
    Some(out)
}

// The octets a test's `outer_canonical` calls have copied on this thread.
#[cfg(test)]
thread_local! {
    pub(super) static COPIED_BYTES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

// The octets a test's `canonical` calls have written on this thread: a call
// that must do no re-encoding leaves it where it was.
#[cfg(test)]
thread_local! {
    pub(super) static CANONICAL_BYTES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// `frame` with only its own length in DER's minimal form: its content as
/// written, one copy of it. Cheap for a body of any size, where `canonical`
/// re-writes every element, and the same bytes when `frame` already has a DER
/// length.
pub(super) fn outer_canonical(frame: &Frame<'_>) -> Option<Vec<u8>> {
    #[cfg(test)]
    COPIED_BYTES.with(|bytes| bytes.set(bytes.get() + frame.body.len()));
    let mut out = header(frame.tag, frame.body.len())?;
    out.extend(frame.body);
    Some(out)
}

/// The tag and the minimal definite length of `len` octets of content.
fn header(tag: u8, len: usize) -> Option<Vec<u8>> {
    let mut out = alloc::vec![tag];
    match u8::try_from(len) {
        Ok(len) if len < 128 => out.push(len),
        _ => {
            let octets = len.to_be_bytes();
            let first = octets.iter().position(|b| *b != 0)?;
            out.push(0x80 | (octets.len() - first) as u8);
            out.extend(&octets[first..]);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One element in DER.
    fn der(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = alloc::vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            out.extend([0x82, (body.len() >> 8) as u8, body.len() as u8]);
        }
        out.extend(body);
        out
    }

    #[test]
    fn a_der_element_is_read_as_the_strict_reader_reads_it() {
        let long = der(4, &[7; 300]);
        for element in [der(2, &[1]), der(0x30, &[]), long] {
            let mut lenient: &[u8] = &element;
            let mut strict: &[u8] = &element;
            let a = take(&mut lenient).unwrap();
            let b = crate::der::take(&mut strict).unwrap();
            assert_eq!((a.tag, a.full, a.body), (b.tag, b.full, b.body));
            assert!(lenient.is_empty() && strict.is_empty());
            // Already DER: the canonical form is the element.
            assert_eq!(canonical(&a).unwrap(), element);
        }
    }

    #[test]
    fn lengths_the_loader_refuses_are_read_as_openssl_and_bouncy_castle_read_them() {
        // A short value in the long form, and leading zero octets.
        for header in [
            &[0x81, 3][..],
            &[0x82, 0, 3],
            &[0x84, 0, 0, 0, 3],
            &[0x88, 0, 0, 0, 0, 0, 0, 0, 3],
        ] {
            let element = [&[4][..], header, &[1, 2, 3, 9]].concat();
            let mut input: &[u8] = &element;
            let frame = take(&mut input).unwrap();
            assert_eq!(frame.body, [1, 2, 3]);
            assert_eq!(input, [9]);
            assert!(crate::der::take(&mut &element[..]).is_err());
            assert_eq!(canonical(&frame).unwrap(), [4, 3, 1, 2, 3]);
        }
        // An indefinite SEQUENCE of a definite and an indefinite element.
        let inner = [0x31, 0x80, 2, 1, 5, 0, 0];
        let element = [&[0x30, 0x80, 2, 1, 4][..], &inner, &[0, 0, 0xff]].concat();
        let mut input: &[u8] = &element;
        let frame = take(&mut input).unwrap();
        assert_eq!(frame.full, &element[..element.len() - 1]);
        assert_eq!(frame.body, &element[2..element.len() - 3]);
        assert_eq!(input, [0xff]);
        assert_eq!(
            canonical(&frame).unwrap(),
            [0x30, 8, 2, 1, 4, 0x31, 3, 2, 1, 5]
        );
        let children = frame.children(MAX_CHILDREN).unwrap();
        assert_eq!(children.len(), 2);
        assert_eq!(children[1].tag, 0x31);
    }

    #[test]
    fn what_is_no_element_is_not_read() {
        let cases: [(&str, Vec<u8>); 11] = [
            ("empty", vec![]),
            ("a tag only", vec![0x30]),
            ("end-of-contents tag", vec![0, 0]),
            ("high tag number", vec![0x1f, 1, 0]),
            ("indefinite primitive", vec![4, 0x80, 0, 0]),
            ("indefinite without its end", vec![0x30, 0x80, 2, 1, 4]),
            (
                "indefinite, an element cut short",
                vec![0x30, 0x80, 2, 5, 4, 0, 0],
            ),
            ("definite past the input", vec![4, 5, 1, 2]),
            ("length octets cut short", vec![4, 0x84, 0, 0]),
            (
                "length past usize",
                vec![4, 0x89, 1, 0, 0, 0, 0, 0, 0, 0, 0],
            ),
            ("127 length octets, cut short", vec![4, 0xff]),
        ];
        for (name, bytes) in cases {
            assert!(take(&mut &bytes[..]).is_none(), "{name}");
        }
    }

    #[test]
    fn minimal_lengths_are_told_from_the_rest() {
        let long = der(4, &[7; 300]);
        for element in [
            der(2, &[1]),
            der(0x30, &der(2, &[1])),
            long.clone(),
            der(0x30, &long),
        ] {
            let frame = take(&mut &element[..]).unwrap();
            assert!(frame.is_minimal(), "{element:02x?}");
        }
        for element in [
            vec![4, 0x81, 3, 1, 2, 3],
            vec![4, 0x82, 0, 3, 1, 2, 3],
            vec![0x30, 0x80, 2, 1, 4, 0, 0],
            [&[4, 0x83, 0, 1, 0x2c][..], &[7; 300]].concat(),
            // A minimal element holding one that is not.
            vec![0x30, 5, 4, 0x81, 1, 9, 9],
        ] {
            let frame = take(&mut &element[..]).unwrap();
            assert!(!frame.is_minimal(), "{element:02x?}");
        }
    }

    #[test]
    fn canonical_is_bounded_by_size_and_by_elements() {
        // At the bound it re-writes, past it it does not.
        let at = der(4, &[0; MAX_CANONICAL - 4]);
        assert_eq!(at.len(), MAX_CANONICAL);
        assert!(canonical(&take(&mut &at[..]).unwrap()).is_some());
        let over = der(4, &[0; MAX_CANONICAL - 3]);
        assert!(canonical(&take(&mut &over[..]).unwrap()).is_none());
        // 256 elements (the SEQUENCE and 255 NULLs), and one more.
        let nulls = |count: usize| der(0x30, &[5, 0].repeat(count));
        let fits = nulls(MAX_CANONICAL_ELEMENTS - 1);
        assert!(canonical(&take(&mut &fits[..]).unwrap()).is_some());
        let over = nulls(MAX_CANONICAL_ELEMENTS);
        assert!(canonical(&take(&mut &over[..]).unwrap()).is_none());
    }

    /// CRL-T122: a constructed string is written as the primitive one its
    /// segments make, wherever it stands.
    #[test]
    fn a_constructed_string_is_joined_as_the_references_read_it() {
        let read = |element: &[u8]| joined(&take(&mut &element[..]).unwrap());
        let ab = [4, 1, b'a', 4, 1, b'b'];
        let indefinite = |tag: u8, body: &[u8]| [&[tag, 0x80][..], body, &[0, 0]].concat();
        for (name, element, want) in [
            ("definite", der(0x2c, &ab), der(12, b"ab")),
            ("indefinite", indefinite(0x2c, &ab), der(12, b"ab")),
            ("no segment", der(0x2c, &[]), der(12, &[])),
            ("an empty segment", der(0x2c, &[4, 0]), der(12, &[])),
            (
                "segments of any tag",
                der(0x33, &[12, 1, b'a', 0x82, 1, b'b']),
                der(19, b"ab"),
            ),
            (
                "nested, and a segment after it",
                der(0x2c, &[indefinite(0x24, &ab), der(4, b"c")].concat()),
                der(12, b"abc"),
            ),
            (
                "inside a Name, its lengths made minimal",
                indefinite(
                    0x30,
                    &der(0x31, &[&[5, 0x81, 0][..], &der(0x2c, &ab)].concat()),
                ),
                der(0x30, &der(0x31, &[&[5, 0][..], &der(12, b"ab")].concat())),
            ),
            ("OCTET STRING", der(0x24, &ab), der(4, b"ab")),
            (
                "BIT STRING, the last count kept",
                der(0x23, &[3, 2, 0, 0xaa, 3, 3, 4, 0xbb, 0xc0]),
                der(3, &[4, 0xaa, 0xbb, 0xc0]),
            ),
            (
                "BIT STRING of other segments, as OpenSSL reads it",
                der(0x23, &[4, 2, 0, 0xab, 4, 1, 0xcd]),
                der(3, &[0, 0xab, 0xcd]),
            ),
        ] {
            assert_eq!(read(&element), Some(want), "{name}");
        }
        // Every type DER writes primitive and OpenSSL joins, and no other.
        for number in 1..31 {
            let string = matches!(number, 3 | 4 | 7 | 9 | 12..=15 | 18..=22 | 25..=28 | 30);
            for class in [0, 0x40, 0x80, 0xc0] {
                let element = der(class | 0x20 | number, &[4, 1, 0]);
                assert_eq!(read(&element).is_some(), string && class == 0, "{number}");
            }
        }
        // What a primitive element holds is not read.
        assert_eq!(read(&der(0x30, &der(4, &der(0x2c, &ab)))), None);
        // A string whose segments do not read is not joined.
        for (name, body) in [
            ("cut short", &[4, 5, 1][..]),
            ("a high tag number", &[0x1f, 1, 0]),
            ("tag 0, which OpenSSL joins", &[0, 1, 7]),
            ("a BIT STRING segment without its count", &[3, 0]),
        ] {
            assert_eq!(read(&der(0x23, body)), None, "{name}");
        }
    }

    #[test]
    fn joining_is_bounded_as_canonical_is() {
        let read = |element: &[u8]| joined(&take(&mut &element[..]).unwrap());
        // The size.
        let at = der(0x2c, &der(4, &[7; MAX_CANONICAL - 8]));
        assert_eq!(at.len(), MAX_CANONICAL);
        assert!(read(&at).is_some());
        assert!(read(&der(0x2c, &der(4, &[7; MAX_CANONICAL - 7]))).is_none());
        // The elements: the string and its segments.
        let segments = |count: usize| der(0x2c, &[4, 1, 7].repeat(count));
        assert!(read(&segments(MAX_CANONICAL_ELEMENTS - 1)).is_some());
        assert!(read(&segments(MAX_CANONICAL_ELEMENTS)).is_none());
        // The nesting, of a string in a string and of what holds a string.
        let nested = |tag: u8, depth: usize| {
            (0..depth).fold(der(0x2c, &[4, 0]), |inner, _| der(tag, &inner))
        };
        for tag in [0x24, 0x30] {
            assert!(read(&nested(tag, MAX_DEPTH - 1)).is_some());
            assert!(read(&nested(tag, MAX_DEPTH)).is_none());
        }
    }

    #[test]
    fn nesting_and_children_are_bounded() {
        // Indefinite elements nested MAX_DEPTH deep read, one more does not.
        let nested = |depth: usize| {
            let mut element = der(2, &[1]);
            for _ in 0..depth {
                element = [&[0x30, 0x80][..], &element, &[0, 0]].concat();
            }
            element
        };
        assert!(take(&mut &nested(MAX_DEPTH)[..]).is_some());
        assert!(take(&mut &nested(MAX_DEPTH + 1)[..]).is_none());
        // Definite elements are skipped by their length: depth costs nothing.
        let mut deep = der(2, &[1]);
        for _ in 0..1000 {
            deep = der(0x30, &deep);
        }
        let frame = take(&mut &deep[..]).unwrap();
        assert!(canonical(&frame).is_none());
        // More children than a CRL has.
        let many = [2, 1, 0].repeat(MAX_CHILDREN + 1);
        let many = [
            &[0x30, 0x83, 0, (many.len() >> 8) as u8, many.len() as u8][..],
            &many,
        ]
        .concat();
        let frame = take(&mut &many[..]).unwrap();
        assert!(frame.children(MAX_CHILDREN).is_none());
        assert_eq!(
            frame.children(MAX_CHILDREN + 1).unwrap().len(),
            MAX_CHILDREN + 1
        );
    }
}
