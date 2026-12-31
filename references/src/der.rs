//! A reader of DER and BER of definite length that judges nothing: it finds
//! the parts of a signature that the references are asked about, in one rssig
//! refuses too.

/// One element: its tag octet, its contents and its whole encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Element<'a> {
    pub tag: u8,
    pub body: &'a [u8],
    pub full: &'a [u8],
}

/// The first element of `bytes`, and what follows it.
pub fn first(bytes: &[u8]) -> Option<(Element<'_>, &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&short, mut rest) = rest.split_first()?;
    let mut length = usize::from(short);
    if short >= 0x80 {
        let count = usize::from(short & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        length = rest[..count]
            .iter()
            .fold(0, |sum, octet| sum << 8 | usize::from(*octet));
        rest = &rest[count..];
    }
    let body = rest.get(..length)?;
    let used = bytes.len() - rest.len() + length;
    let element = Element {
        tag,
        body,
        full: &bytes[..used],
    };
    Some((element, &bytes[used..]))
}

/// Every element of `bytes`, which holds nothing else.
pub fn all(mut bytes: &[u8]) -> Option<Vec<Element<'_>>> {
    let mut found = Vec::new();
    while !bytes.is_empty() {
        let (element, rest) = first(bytes)?;
        found.push(element);
        bytes = rest;
    }
    Some(found)
}

pub fn encode(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let mut out = vec![tag];
    if length < 0x80 {
        out.push(length as u8);
    } else {
        let octets = length.to_be_bytes();
        let octets = &octets[octets.iter().take_while(|octet| **octet == 0).count()..];
        out.push(0x80 | octets.len() as u8);
        out.extend(octets);
    }
    for part in parts {
        out.extend(*part);
    }
    out
}

/// The seconds since 1970 of a UTCTime or a GeneralizedTime in UTC, its
/// fraction dropped.
pub fn time(element: Element<'_>) -> Option<u64> {
    let text = std::str::from_utf8(element.body).ok()?;
    let text = match element.tag {
        0x17 if text.get(..2)? < "50" => format!("20{text}"),
        0x17 => format!("19{text}"),
        0x18 => text.to_owned(),
        _ => return None,
    };
    let field = |from: usize, to: usize| text.get(from..to)?.parse::<u64>().ok();
    let (year, month, day) = (field(0, 4)?, field(4, 6)?, field(6, 8)?);
    if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Days from 1970-01-01, by the count of a year that starts in March.
    let (y, m) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day - 1 - 719_468;
    Some(days * 86_400 + field(8, 10)? * 3_600 + field(10, 12)? * 60 + field(12, 14)?)
}
