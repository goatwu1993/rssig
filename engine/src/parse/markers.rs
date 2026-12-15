//! One pass over the input for every text signature marker format detection
//! looks for (LIMIT-T014).
//!
//! Detection asks only whether each marker occurs anywhere in the input, as
//! ASCII/UTF-8 bytes, as UTF-16LE or as UTF-16BE code units, at any byte
//! offset and whatever the byte order mark says. It scanned the input once per
//! marker and encoding (21 passes); this matcher answers the same 21 questions
//! in one pass, starting a comparison only where a marker's first byte in some
//! encoding is found, so each start position reads a bounded number of bytes
//! (`MAX_READS_PER_START`, a bound the tests check) and the whole scan is
//! linear in the input.

/// Every text signature marker detection looks for, in [`Found`] bit order:
/// the WSH signature-line prefixes (`Kind::markers().2` without its trailing
/// space) for VBScript, JScript and WSF, the PowerShell and PowerShell XML
/// signature-block prefixes, and the two RDP signature properties.
pub(crate) const MARKERS: [&[u8]; 7] = [
    b"'' SIG ''",
    b"// SIG //",
    b"** SIG **",
    b"# SIG #",
    b"<!-- SIG #",
    b"signscope:s:",
    b"signature:s:",
];
pub(crate) const VBSCRIPT: usize = 0;
pub(crate) const JSCRIPT: usize = 1;
pub(crate) const WSF: usize = 2;
#[cfg(any(test, feature = "verify-core"))]
pub(crate) const POWERSHELL: usize = 3;
#[cfg(any(test, feature = "verify-core"))]
pub(crate) const POWERSHELL_XML: usize = 4;
#[cfg(any(test, feature = "verify-core"))]
pub(crate) const RDP_SIGNSCOPE: usize = 5;
#[cfg(any(test, feature = "verify-core"))]
pub(crate) const RDP_SIGNATURE: usize = 6;
const ALL: u8 = (1 << MARKERS.len()) - 1;

/// An upper bound on the input bytes the scan reads from one start position,
/// so on the reads per input byte: the byte itself and, for a zero byte, the
/// byte after it (2), then at most two markers' comparisons (only the two RDP
/// markers share a first character), each a UTF-8 comparison of at most 12
/// characters and a UTF-16 one of at most 24 bytes. A bound, not the cost:
/// the worst measured average is about 7.5 reads per byte (runs of UTF-16
/// `s`, `detection_reads_unmatched_input_in_one_bounded_pass`).
#[cfg(test)]
pub(crate) const MAX_READS_PER_START: usize = 2 + 2 * (12 + 24);

/// Which markers occur, in any of the three encodings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Found(u8);
impl Found {
    pub(crate) fn has(self, marker: usize) -> bool {
        self.0 & (1 << marker) != 0
    }
    /// Record `marker` as found, for the test-only oracle.
    #[cfg(any(test, all(feature = "fuzzing", feature = "verify-core")))]
    pub(crate) fn set(&mut self, marker: usize) {
        self.0 |= 1 << marker;
    }
    /// Whether any of the markers at `markers` occurs.
    #[cfg(feature = "verify-core")]
    pub(crate) fn any(self, markers: &[usize]) -> bool {
        markers.iter().any(|&m| self.has(m))
    }
}

/// Whether `rest` starts with `marker` as one byte per character.
fn narrow(rest: &[u8], marker: &[u8]) -> bool {
    let Some(candidate) = rest.get(..marker.len()) else {
        return false;
    };
    // The first byte is already known to match.
    for (&byte, &expected) in candidate.iter().zip(marker).skip(1) {
        work::note(1);
        if byte != expected {
            return false;
        }
    }
    true
}

/// Whether `rest` starts with `marker` as UTF-16 code units, each character
/// at `char_at` and a zero byte at the other offset of its unit. The first
/// unit is already known to match.
fn wide(rest: &[u8], marker: &[u8], char_at: usize) -> bool {
    let Some(candidate) = rest.get(..2 * marker.len()) else {
        return false;
    };
    for (unit, &expected) in candidate.as_chunks::<2>().0.iter().zip(marker).skip(1) {
        work::note(2);
        if unit[char_at] != expected || unit[1 - char_at] != 0 {
            return false;
        }
    }
    true
}

/// For each byte value, the markers whose first character it is.
const STARTS: [u8; 256] = {
    let mut table = [0; 256];
    let mut index = 0;
    while index < MARKERS.len() {
        table[MARKERS[index][0] as usize] |= 1 << index;
        index += 1;
    }
    table
};

/// Find every marker in one pass. Stops early once every marker is found.
pub(crate) fn scan(bytes: &[u8]) -> Found {
    let mut found = 0u8;
    // An indexed loop and a table lookup per byte: cheap even in an
    // unoptimized build, where the tests run.
    let mut start = 0;
    while start < bytes.len() {
        work::start();
        let first = bytes[start];
        work::note(1);
        let candidates = if first == 0 {
            // UTF-16BE: a zero byte, then the character.
            if start + 1 == bytes.len() {
                break;
            }
            work::note(1);
            STARTS[bytes[start + 1] as usize]
        } else {
            STARTS[first as usize]
        } & !found;
        if candidates != 0 {
            let rest = &bytes[start..];
            for (index, marker) in MARKERS.iter().enumerate() {
                if candidates & (1 << index) == 0 {
                    continue;
                }
                let hit = if first == 0 {
                    wide(rest, marker, 1)
                } else {
                    // UTF-8, then UTF-16LE: the character, then a zero byte.
                    narrow(rest, marker) || {
                        work::note(1);
                        rest.get(1) == Some(&0) && wide(rest, marker, 0)
                    }
                };
                if hit {
                    found |= 1 << index;
                }
            }
            if found == ALL {
                break;
            }
        }
        start += 1;
    }
    work::start();
    Found(found)
}

/// Input bytes the marker scan has read on this thread, for tests only.
#[cfg(test)]
pub(crate) mod work {
    use core::cell::Cell;
    std::thread_local! {
        static READS: Cell<usize> = const { Cell::new(0) };
        /// The reads when the current start position began.
        static MARK: Cell<usize> = const { Cell::new(0) };
        /// The most reads one start position has made.
        static MOST: Cell<usize> = const { Cell::new(0) };
    }
    pub(crate) fn note(reads: usize) {
        READS.with(|r| r.set(r.get() + reads));
    }
    /// Close the previous start position's reads and begin the next.
    pub(crate) fn start() {
        let now = READS.with(Cell::get);
        let since = now - MARK.with(Cell::get);
        MOST.with(|m| m.set(m.get().max(since)));
        MARK.with(|m| m.set(now));
    }
    /// Reset the counters, run `f`, and return what it read.
    pub(crate) fn count<T>(f: impl FnOnce() -> T) -> (T, usize) {
        for cell in [&READS, &MARK, &MOST] {
            cell.with(|c| c.set(0));
        }
        let value = f();
        (value, READS.with(Cell::get))
    }
    /// The most reads one start position made in the last [`count`].
    pub(crate) fn most_per_start() -> usize {
        MOST.with(Cell::get)
    }
}
#[cfg(not(test))]
pub(crate) mod work {
    #[inline(always)]
    pub(crate) fn note(_: usize) {}
    #[inline(always)]
    pub(crate) fn start() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{vec, vec::Vec};

    fn encode(marker: &[u8], encoding: usize) -> Vec<u8> {
        match encoding {
            0 => marker.to_vec(),
            1 => marker.iter().flat_map(|&c| [c, 0]).collect(),
            _ => marker.iter().flat_map(|&c| [0, c]).collect(),
        }
    }
    fn only(index: usize) -> Found {
        let mut found = Found::default();
        found.set(index);
        found
    }

    #[test]
    fn markers_are_the_ascii_markers_each_format_signs_with() {
        use crate::parse::wsh::Kind;
        for kind in [Kind::VbScript, Kind::JScript, Kind::Wsf] {
            assert_eq!(
                MARKERS[kind.marker()],
                kind.markers().2.trim_end().as_bytes()
            );
        }
        // The PowerShell and PowerShell XML signature blocks begin with these.
        for (index, block) in [
            (POWERSHELL, "# SIG # Begin signature block"),
            (POWERSHELL_XML, "<!-- SIG # Begin signature block -->"),
        ] {
            assert!(block.as_bytes().starts_with(MARKERS[index]));
        }
        // The RDP signature properties, with their string type.
        assert_eq!(MARKERS[RDP_SIGNSCOPE], b"signscope:s:");
        assert_eq!(MARKERS[RDP_SIGNATURE], b"signature:s:");
        for marker in MARKERS {
            assert!(marker.is_ascii() && !marker.contains(&0));
            assert!(marker.len() <= 12, "MAX_READS_PER_START assumes 12");
        }
        // Only the two RDP markers share a first character.
        let firsts: Vec<_> = MARKERS.iter().map(|m| m[0]).collect();
        for (i, a) in firsts.iter().enumerate() {
            for (j, b) in firsts.iter().enumerate().skip(i + 1) {
                assert!(a != b || (i, j) == (RDP_SIGNSCOPE, RDP_SIGNATURE));
            }
        }
    }

    /// Each marker in each encoding is found at offset 0, at an odd offset,
    /// and ending at the last byte, and not when its last byte is cut off.
    #[test]
    fn each_marker_is_found_in_each_encoding_at_either_end() {
        for (index, marker) in MARKERS.iter().enumerate() {
            for encoding in 0..3 {
                let needle = encode(marker, encoding);
                for prefix in [
                    &b""[..],
                    b"x",
                    b"xy",
                    b"\xff\xfe",
                    b"\xfe\xff",
                    b"\xef\xbb\xbf",
                ] {
                    for suffix in [&b""[..], b"z"] {
                        let bytes = [prefix, &needle, suffix].concat();
                        assert_eq!(scan(&bytes), only(index), "{bytes:?}");
                        let cut = [prefix, &needle[..needle.len() - 1]].concat();
                        assert_eq!(scan(&cut), Found::default(), "{cut:?}");
                    }
                }
            }
        }
    }

    /// A marker split by one inserted byte, or with one byte changed, is not
    /// found; one that overlaps a false start of itself is.
    #[test]
    fn split_and_overlapping_markers() {
        for (index, marker) in MARKERS.iter().enumerate() {
            for encoding in 0..3 {
                let needle = encode(marker, encoding);
                for at in 1..needle.len() {
                    let split = [&needle[..at], b"\x01", &needle[at..]].concat();
                    assert_eq!(scan(&split), Found::default(), "{split:?}");
                    let mut changed = needle.clone();
                    changed[at] ^= 0x40;
                    assert_eq!(scan(&changed), Found::default(), "{changed:?}");
                    // A false start that the real marker overlaps.
                    let overlap = [&needle[..at], &needle].concat();
                    assert!(scan(&overlap).has(index), "{overlap:?}");
                }
            }
        }
    }

    /// Detection ignores the byte order mark: a UTF-16 marker is found after
    /// either BOM, after a UTF-8 BOM, and at an odd offset.
    #[test]
    fn markers_are_found_whatever_the_byte_order_mark() {
        let le = encode(MARKERS[POWERSHELL], 1);
        let be = encode(MARKERS[POWERSHELL], 2);
        for bom in [&b"\xff\xfe"[..], b"\xfe\xff", b"\xef\xbb\xbf", b"", b"\x00"] {
            for needle in [&le, &be] {
                assert!(scan(&[bom, needle].concat()).has(POWERSHELL));
            }
        }
    }

    /// LIMIT-009: the bound its entry states.
    #[test]
    fn the_bound_on_reads_per_start_is_74() {
        assert_eq!(MAX_READS_PER_START, 74);
    }

    #[test]
    fn every_marker_together_and_the_bound_on_reads() {
        let all: Vec<u8> = (0..3)
            .flat_map(|e| MARKERS.iter().flat_map(move |m| encode(m, e)))
            .collect();
        assert_eq!(scan(&all), Found(ALL));
        // The longest comparisons one start makes: a marker that differs
        // only in its last character, in each encoding, with room after it
        // so every comparison runs to its end rather than to the input's.
        for (index, marker) in MARKERS.iter().enumerate() {
            let mut near = marker.to_vec();
            *near.last_mut().unwrap() ^= 0x20;
            for encoding in 0..3 {
                let bytes = [encode(&near, encoding), vec![b'z'; 4]].concat();
                let (found, reads) = work::count(|| scan(&bytes));
                assert_eq!(found, Found::default(), "{index}");
                assert!(reads <= MAX_READS_PER_START * bytes.len(), "{reads}");
                // Read before the next `count` resets it; the start at
                // offset 0 makes at least the comparison checked below.
                let most = work::most_per_start();
                assert!(most <= MAX_READS_PER_START, "{index}/{encoding}: {most}");
                // The comparison at offset 0 runs to the marker's last
                // character: one read per later character, two per later
                // UTF-16 unit.
                let (hit, compared) = work::count(|| match encoding {
                    0 => narrow(&bytes, marker),
                    1 => wide(&bytes, marker, 0),
                    _ => wide(&bytes, marker, 1),
                });
                assert!(!hit);
                let per_unit = if encoding == 0 { 1 } else { 2 };
                assert_eq!(compared, per_unit * (near.len() - 1), "{index}/{encoding}");
                assert!(most > compared, "{index}/{encoding}: {most}");
            }
        }
        for bytes in [
            vec![0; 64],
            vec![b's'; 64],
            b"s\0".repeat(32),
            b"\0s".repeat(32),
        ] {
            let (found, reads) = work::count(|| scan(&bytes));
            assert_eq!(found, Found::default());
            assert!(reads <= MAX_READS_PER_START * bytes.len(), "{reads}");
            assert!(work::most_per_start() <= MAX_READS_PER_START);
        }
    }
}
