//! The DER reader rssig's path builder reads certificates with, and rssig's
//! CRL reader (`rssig_crl.rs`, CRL-T093) reads CRLs with.
//!
//! It reads the same encodings webpki 0.103.16 reads (`der.rs`) and fails
//! with the same error at the same place, since the error is part of what a
//! search or a CRL's rejection reports. The rules (X.690 DER, with webpki's
//! bounds):
//!
//! - a tag is one octet; the high-tag-number form is refused;
//! - a length is the short form or the long form in one to four octets, in
//!   its shortest form; the indefinite form is refused;
//! - no value may be `SIZE_LIMIT` octets or longer, except in a CRL, whose
//!   reader names a larger limit ([`Reader::with_limit`], CRL-076).
//!
//! A structure read with [`nested`] reports its own error for a header that
//! does not read, a tag that is not the one expected, or a value with
//! octets left over; a field read with [`Reader::expect`] reports `BadDer`.
//! [`nested`] and [`read_all`] report an error of the caller's type, so the
//! CRL reader names its own structures.
use super::error::PathError;

/// A certificate's value of this many octets or more is refused: webpki
/// 0.103.16 reads every certificate with this limit (`der.rs`,
/// `TWO_BYTE_DER_SIZE`, and `read_tag_and_get_value_limited`, which refuses a
/// length `>= size_limit`), so a certificate is at most 65,534 octets of
/// content.
pub(in crate::trust) const SIZE_LIMIT: usize = 0xffff;

pub(in crate::trust) const BOOLEAN: u8 = 0x01;
pub(in crate::trust) const INTEGER: u8 = 0x02;
pub(in crate::trust) const BIT_STRING: u8 = 0x03;
pub(in crate::trust) const OCTET_STRING: u8 = 0x04;
pub(in crate::trust) const OID: u8 = 0x06;
pub(in crate::trust) const SEQUENCE: u8 = 0x30;
pub(in crate::trust) const UTC_TIME: u8 = 0x17;
pub(in crate::trust) const GENERALIZED_TIME: u8 = 0x18;
/// `[1]` and `[2]` primitive, context-specific.
pub(in crate::trust) const CONTEXT_1_PRIMITIVE: u8 = 0x81;
pub(in crate::trust) const CONTEXT_2_PRIMITIVE: u8 = 0x82;
/// `[0] EXPLICIT`, `[1]` and `[3]` constructed, context-specific.
pub(in crate::trust) const CONTEXT_0: u8 = 0xa0;
pub(in crate::trust) const CONTEXT_1: u8 = 0xa1;
pub(in crate::trust) const CONTEXT_3: u8 = 0xa3;

/// A cursor over DER input.
pub(in crate::trust) struct Reader<'a> {
    input: &'a [u8],
    at: usize,
    /// A value of this many octets or more is refused, here and in what
    /// [`nested`] reads.
    limit: usize,
}

impl<'a> Reader<'a> {
    pub(in crate::trust) fn new(input: &'a [u8]) -> Self {
        Self::with_limit(input, SIZE_LIMIT)
    }

    /// A reader that refuses a value of `limit` octets or longer.
    pub(in crate::trust) fn with_limit(input: &'a [u8], limit: usize) -> Self {
        Self {
            input,
            at: 0,
            limit,
        }
    }

    pub(in crate::trust) fn at_end(&self) -> bool {
        self.at == self.input.len()
    }

    /// Whether the next octet is `octet`.
    pub(in crate::trust) fn peek(&self, octet: u8) -> bool {
        self.input.get(self.at) == Some(&octet)
    }

    pub(in crate::trust) fn read_byte(&mut self) -> Option<u8> {
        let octet = *self.input.get(self.at)?;
        self.at += 1;
        Some(octet)
    }

    fn read_bytes(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(count)?;
        let bytes = self.input.get(self.at..end)?;
        self.at = end;
        Some(bytes)
    }

    /// Every octet left.
    pub(in crate::trust) fn read_to_end(&mut self) -> &'a [u8] {
        let rest = &self.input[self.at..];
        self.at = self.input.len();
        rest
    }

    /// Skip `count` octets; false if fewer are left.
    pub(in crate::trust) fn skip(&mut self, count: usize) -> bool {
        self.read_bytes(count).is_some()
    }

    /// One tag-length-value: the tag and the value. Every defect is
    /// `BadDer`.
    pub(in crate::trust) fn tlv(&mut self) -> Result<(u8, &'a [u8]), PathError> {
        self.tlv_limited(self.limit)
    }

    /// [`Reader::tlv`], refusing a value of `limit` octets or longer
    /// (webpki `read_tag_and_get_value_limited`).
    fn tlv_limited(&mut self, limit: usize) -> Result<(u8, &'a [u8]), PathError> {
        let tag = self.read_byte().ok_or(PathError::BadDer)?;
        if tag & 0x1f == 0x1f {
            return Err(PathError::BadDer);
        }
        let first = self.read_byte().ok_or(PathError::BadDer)?;
        let length = if first & 0x80 == 0 {
            usize::from(first)
        } else {
            // The long form, 0x81 to 0x84: that many length octets, which
            // must need that many (no shorter form would do).
            let count = match first {
                0x81..=0x84 => usize::from(first & 0x7f),
                _ => return Err(PathError::BadDer),
            };
            let mut length = 0usize;
            for _ in 0..count {
                length = (length << 8) | usize::from(self.read_byte().ok_or(PathError::BadDer)?);
            }
            let shortest = match count {
                1 => 0x80,
                2 => 0x100,
                3 => 0x1_0000,
                _ => 0x100_0000,
            };
            if length < shortest {
                return Err(PathError::BadDer);
            }
            length
        };
        if length >= limit {
            return Err(PathError::BadDer);
        }
        let value = self.read_bytes(length).ok_or(PathError::BadDer)?;
        Ok((tag, value))
    }

    /// The value of the next element, which must have `tag`.
    pub(in crate::trust) fn expect(&mut self, tag: u8) -> Result<&'a [u8], PathError> {
        self.expect_limited(tag, self.limit)
    }

    /// [`Reader::expect`], refusing a value of `limit` octets or longer
    /// (webpki `expect_tag_and_get_value_limited`).
    pub(in crate::trust) fn expect_limited(
        &mut self,
        tag: u8,
        limit: usize,
    ) -> Result<&'a [u8], PathError> {
        let (actual, value) = self.tlv_limited(limit)?;
        if actual != tag {
            return Err(PathError::BadDer);
        }
        Ok(value)
    }

    /// The next element, which must have `tag`: its whole encoding and its
    /// value.
    pub(in crate::trust) fn expect_whole(
        &mut self,
        tag: u8,
    ) -> Result<(&'a [u8], &'a [u8]), PathError> {
        let start = self.at;
        let value = self.expect(tag)?;
        Ok((&self.input[start..self.at], value))
    }
}

/// Read all of `input` with `read`; `incomplete` if octets are left over.
pub(in crate::trust) fn read_all<'a, T, E>(
    input: &'a [u8],
    incomplete: E,
    read: impl FnOnce(&mut Reader<'a>) -> Result<T, E>,
) -> Result<T, E> {
    read_whole(Reader::new(input), incomplete, read)
}

/// [`read_all`] of what `reader` holds, with its limit.
pub(in crate::trust) fn read_whole<'a, T, E>(
    mut reader: Reader<'a>,
    incomplete: E,
    read: impl FnOnce(&mut Reader<'a>) -> Result<T, E>,
) -> Result<T, E> {
    let value = read(&mut reader)?;
    if reader.at_end() {
        Ok(value)
    } else {
        Err(incomplete)
    }
}

/// [`read_all`] of an optional value; `read` is given `None` when absent.
pub(in crate::trust) fn read_all_optional<'a, T>(
    input: Option<&'a [u8]>,
    incomplete: PathError,
    read: impl FnOnce(Option<&mut Reader<'a>>) -> Result<T, PathError>,
) -> Result<T, PathError> {
    match input {
        Some(input) => read_all(input, incomplete, |reader| read(Some(reader))),
        None => read(None),
    }
}

/// The next element, which must have `tag`, read entirely with `read`.
/// `error` for a header that does not read, another tag, or octets left
/// over; `read`'s own error otherwise.
pub(in crate::trust) fn nested<'a, T, E>(
    reader: &mut Reader<'a>,
    tag: u8,
    error: E,
    read: impl FnOnce(&mut Reader<'a>) -> Result<T, E>,
) -> Result<T, E> {
    match reader.expect(tag) {
        Ok(value) => read_whole(Reader::with_limit(value, reader.limit), error, read),
        Err(_) => Err(error),
    }
}

/// An INTEGER that is not negative: its octets without the leading zero
/// that only marks a high bit as not a sign (webpki `nonnegative_integer`).
pub(in crate::trust) fn nonnegative_integer<'a>(
    reader: &mut Reader<'a>,
) -> Result<&'a [u8], PathError> {
    let value = reader.expect(INTEGER)?;
    // The shortest two's-complement form of a nonnegative value: a leading
    // zero only before an octet with its high bit set.
    match value {
        [] => Err(PathError::BadDer),
        [0] => Ok(value),
        [0, second, ..] if second & 0x80 != 0 => Ok(&value[1..]),
        [0, ..] => Err(PathError::BadDer),
        [first, ..] if first & 0x80 == 0 => Ok(value),
        _ => Err(PathError::BadDer),
    }
}

/// An INTEGER that is not negative and fits one octet.
pub(in crate::trust) fn small_unsigned(reader: &mut Reader<'_>) -> Result<u8, PathError> {
    match nonnegative_integer(reader)? {
        [octet] => Ok(*octet),
        _ => Err(PathError::BadDer),
    }
}

/// A BOOLEAN DEFAULT FALSE: false when the next element is not a BOOLEAN.
/// Its value must be 0x00 or 0xff, one octet.
pub(in crate::trust) fn optional_boolean(reader: &mut Reader<'_>) -> Result<bool, PathError> {
    if !reader.peek(BOOLEAN) {
        return Ok(false);
    }
    nested(
        reader,
        BOOLEAN,
        PathError::TrailingData(super::error::Structure::Bool),
        |value| match value.read_byte() {
            Some(0xff) => Ok(true),
            Some(0x00) => Ok(false),
            _ => Err(PathError::BadDer),
        },
    )
}

/// Whether `value` is the content of a BIT STRING as DER has it: at most seven
/// unused bits, none without an octet to hold them, and each zero (X.690
/// sections 8.6.2 and 11.2.1).
pub(in crate::trust) fn is_bit_string(value: &[u8]) -> bool {
    match value {
        [] => false,
        [unused] => *unused == 0,
        [unused, .., last] => *unused <= 7 && last.trailing_zeros() >= u32::from(*unused),
    }
}

/// A BIT STRING with no unused bits: its octets.
pub(in crate::trust) fn whole_octets<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], PathError> {
    nested(
        reader,
        BIT_STRING,
        PathError::TrailingData(super::error::Structure::BitString),
        |value| match value.read_byte() {
            Some(0) => Ok(value.read_to_end()),
            _ => Err(PathError::BadDer),
        },
    )
}
