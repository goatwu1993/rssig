//! MSI/MSP Authenticode hashing. Ordering and metadata layout follow the read-only
//! jsign MSIFile/MSIStreamName and relic authenticode/msiverify references.
use super::{Error, ErrorKind};
use anyhow::{Context, Result, ensure};
use digest::Update;
use std::{
    collections::HashSet,
    io::{Cursor, Read},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const MAGIC: &[u8] = &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const SIGNATURE: &str = "\u{5}DigitalSignature";
const EXTENDED: &str = "\u{5}MsiDigitalSignatureEx";
/// `cfb` lists a storage with a copy of the parent's path for each entry of a
/// left spine, which strict mode accepts: this bounds those copies by the file
/// (`docs/parser-bounds.md`, "What reading a structure holds").
const MAX_DEPTH: usize = 32;
const MAX_ENTRIES: usize = 100_000;

/// Untrusted MSI/MSP structure backed by the optional `msi` (`std`/CFB) adapter.
///
/// Borrows the immutable container; extracted signature streams are owned.
/// Hash input can be streamed repeatedly. No digest comparison or trust is performed.
pub struct Msi<'a> {
    file: cfb::CompoundFile<Cursor<&'a [u8]>>,
    data: &'a [u8],
    extended: Option<Vec<u8>>,
    signature: Vec<u8>,
    /// The root, then what it holds in the order of hashing, each storage before its
    /// entries, without the signature streams.
    nodes: Vec<Node>,
}
/// What hashing reads of an entry. A `cfb::Entry` holds its whole path too, which
/// for many entries in deep storages is far more than the directory.
struct Node {
    name: String,
    /// The storages it is in: none for the root.
    depth: usize,
    storage: bool,
    clsid: [u8; 16],
    state_bits: u32,
    created: SystemTime,
    modified: SystemTime,
    len: u64,
}
impl Node {
    fn new(entry: &cfb::Entry, depth: usize) -> Self {
        Self {
            name: entry.name().to_owned(),
            depth,
            storage: entry.is_storage(),
            clsid: entry.clsid().to_bytes_le(),
            state_bits: entry.state_bits(),
            created: entry.created(),
            modified: entry.modified(),
            len: entry.len(),
        }
    }
}
/// The tables of a container `cfb` opened in strict mode, which has checked them.
/// `cfb` follows a stream's chain to its end however short the stream is, and
/// says neither where a stream starts nor how long its chain is.
struct Chains<'a> {
    data: &'a [u8],
    sector_size: usize,
    /// The sectors of the FAT, of the MiniFAT and of the directory, in order.
    fat: Vec<u32>,
    minifat: Vec<u32>,
    directory: Vec<u32>,
}
impl<'a> Chains<'a> {
    const END: u32 = 0xffff_fffe;
    const NONE: u32 = 0xffff_ffff;
    const ENTRY: usize = 128;
    /// A stream shorter than this is in the mini stream.
    const CUTOFF: u64 = 4096;

    fn new(data: &'a [u8], sector_size: usize) -> Result<Self> {
        let mut chains = Self {
            data,
            sector_size,
            fat: vec![],
            minifat: vec![],
            directory: vec![],
        };
        let header = |at: usize| read_u32(data, at).context("truncated header");
        let count = usize::try_from(header(44)?)?;
        let mut fat: Vec<u32> = (0..count.min(109))
            .map(|n| header(76 + 4 * n))
            .collect::<Result<_>>()?;
        let mut difat = header(68)?;
        let last = sector_size / 4 - 1;
        while fat.len() < count {
            for n in 0..last.min(count - fat.len()) {
                fat.push(chains.word(difat, n).context("truncated DIFAT")?);
            }
            difat = chains.word(difat, last).context("truncated DIFAT")?;
        }
        chains.fat = fat;
        chains.directory = chains.sectors(header(48)?)?;
        chains.minifat = chains.sectors(header(60)?)?;
        Ok(chains)
    }
    /// The 32-bit number `index` of a sector.
    fn word(&self, sector: u32, index: usize) -> Option<u32> {
        let start = usize::try_from(sector)
            .ok()?
            .checked_add(1)?
            .checked_mul(self.sector_size)?;
        read_u32(self.data, start.checked_add(index.checked_mul(4)?)?)
    }
    /// The entry after `id` in the FAT or the MiniFAT, whose sectors `table` has.
    fn next(&self, table: &[u32], id: u32) -> Option<u32> {
        let id = usize::try_from(id).ok()?;
        let entries = self.sector_size / 4;
        self.word(*table.get(id / entries)?, id % entries)
    }
    /// The sectors of a chain of the FAT.
    fn sectors(&self, first: u32) -> Result<Vec<u32>> {
        let mut sectors = Vec::new();
        let mut id = first;
        while id != Self::END {
            ensure!(sectors.len() < self.data.len() / self.sector_size, "cycle");
            sectors.push(id);
            id = self.next(&self.fat, id).context("truncated FAT")?;
        }
        Ok(sectors)
    }
    /// How many entries following the chain of each stream of the tree once
    /// takes, or `None` past `limit`. A chain `cfb` cannot follow ends where
    /// it goes wrong, and is refused when it is read. No chain joins
    /// another, so one that goes round comes back to its start.
    fn steps(&self, limit: usize) -> Result<Option<usize>> {
        let mut steps = 0;
        // From the root; `cfb` found each entry in the tree once.
        let mut open = vec![0];
        while let Some(id) = open.pop() {
            if id == Self::NONE {
                continue;
            }
            let id = usize::try_from(id)?;
            let entries = self.sector_size / Self::ENTRY;
            let sector = *self.directory.get(id / entries).context("no such entry")?;
            let word = |at: usize| {
                self.word(sector, (id % entries * Self::ENTRY + at) / 4)
                    .context("truncated directory")
            };
            open.extend([word(68)?, word(72)?, word(76)?]);
            let stream = word(64)?.to_le_bytes()[2] == 2;
            // The high half of a length has no meaning in version 3.
            let high = if self.sector_size == 512 {
                0
            } else {
                word(124)?
            };
            let length = (u64::from(high) << 32) + u64::from(word(120)?);
            if !stream || length == 0 {
                continue;
            }
            let table = match length < Self::CUTOFF {
                true => &self.minifat,
                false => &self.fat,
            };
            let first = word(116)?;
            let mut at = first;
            while at != Self::END {
                steps += 1;
                if steps > limit {
                    return Ok(None);
                }
                match self.next(table, at) {
                    Some(next) if next != first => at = next,
                    _ => break,
                }
            }
        }
        Ok(Some(steps))
    }
}
fn read_u32(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}
fn name_bytes(name: &str) -> Vec<u8> {
    name.encode_utf16().flat_map(u16::to_le_bytes).collect()
}
fn decoded(name: &str) -> String {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
    let mut result = String::new();
    for c in name.chars() {
        let x = c as u32;
        if (0x3800..0x4800).contains(&x) {
            let n = x - 0x3800;
            result.push(ALPHABET[(n & 63) as usize] as char);
            result.push(ALPHABET[(n >> 6) as usize] as char);
        } else if (0x4800..0x4840).contains(&x) {
            result.push(ALPHABET[(x - 0x4800) as usize] as char);
        } else {
            result.push(c);
        }
    }
    result
}
fn ticks(time: SystemTime) -> Result<[u8; 8]> {
    const EPOCH: u64 = 116444736000000000;
    let value = match time.duration_since(UNIX_EPOCH) {
        Ok(d) => EPOCH.checked_add(u64::try_from(d.as_nanos() / 100)?),
        Err(e) => EPOCH.checked_sub(u64::try_from(e.duration().as_nanos() / 100)?),
    }
    .context("MSI metadata timestamp overflow")?;
    Ok(value.to_le_bytes())
}
impl<'a> Msi<'a> {
    pub fn parse(bytes: &'a [u8]) -> core::result::Result<Self, Error> {
        Self::parse_inner(bytes)
            .map_err(|e| Error::new(ErrorKind::InvalidMsi, e.context("MSI container")))
    }
    fn parse_inner(bytes: &'a [u8]) -> Result<Self> {
        ensure!(bytes.starts_with(MAGIC), "invalid MSI magic");
        let file = cfb::CompoundFile::open_strict(Cursor::new(bytes))?;
        let sector_size = match file.version() {
            cfb::Version::V3 => 512,
            cfb::Version::V4 => 4096,
        };
        ensure!(
            bytes.len().is_multiple_of(sector_size),
            "MSI container length is not sector aligned"
        );
        let mut result = Self {
            data: bytes,
            extended: None,
            signature: vec![],
            nodes: vec![Node::new(&file.root_entry(), 0)],
            file,
        };
        result.list(Path::new("/"), 0, &mut 0, &mut 0)?;
        if result.reserved(SIGNATURE)?.is_none() {
            return Err(Error::new(
                ErrorKind::UnsignedMsi,
                anyhow::anyhow!("no embedded MSI signature"),
            )
            .into());
        }
        ensure!(
            Chains::new(bytes, sector_size)
                .and_then(|chains| chains.steps(bytes.len()))
                .context("MSI sector chains")?
                .is_some(),
            "MSI streams share chains that take too many steps to follow"
        );
        result.signature = result.stream(Path::new(&format!("/{SIGNATURE}")))?;
        // Validate presence separately from length: an empty Ex stream is
        // malformed evidence, never permission to downgrade to legacy hashing.
        if let Some(entry) = result.reserved(EXTENDED)? {
            ensure!(
                entry.len() <= 64,
                "MSI extended digest stream exceeds supported digest size"
            );
            result.extended = Some(result.stream(entry.path())?);
        }
        Ok(result)
    }
    /// The root's entry of a reserved name. `cfb` finds more names equal to it than
    /// ASCII case tells apart, such as one with a long s.
    fn reserved(&self, name: &str) -> Result<Option<cfb::Entry>> {
        let Ok(entry) = self.file.entry(format!("/{name}")) else {
            return Ok(None);
        };
        ensure!(
            entry.name() == name,
            "ambiguous or misplaced MSI signature stream"
        );
        Ok(Some(entry))
    }
    /// Adds what the storage at `path` holds to `nodes`, checked.
    fn list(
        &mut self,
        path: &Path,
        depth: usize,
        count: &mut usize,
        total: &mut u64,
    ) -> Result<()> {
        ensure!(depth <= MAX_DEPTH, "MSI storage nesting limit exceeded");
        let mut children = Vec::new();
        let mut names = HashSet::new();
        for entry in self.file.read_storage(path)? {
            *count += 1;
            ensure!(*count <= MAX_ENTRIES, "MSI entry limit exceeded");
            let name = decoded(entry.name());
            if name.eq_ignore_ascii_case(SIGNATURE) || name.eq_ignore_ascii_case(EXTENDED) {
                ensure!(
                    depth == 0
                        && entry.is_stream()
                        && entry.name() == name
                        && (name == SIGNATURE || name == EXTENDED),
                    "ambiguous or misplaced MSI signature stream"
                );
            }
            // `cfb` opens an entry by its path, and finds names equal that differ in
            // case. Its strict mode compares a name with its parent's in the tree alone,
            // so a storage may hold two that are equal: one of them would be in the file
            // and in no hash. A name such as `.` opens a storage above.
            ensure!(
                names.insert(entry.name().to_owned()),
                "MSI storage holds a name twice"
            );
            ensure!(
                self.file
                    .entry(entry.path())
                    .is_ok_and(|opened| opened.name() == entry.name()),
                "MSI entry is not the one its path opens"
            );
            if entry.is_stream() {
                ensure!(
                    entry.len() <= self.data.len() as u64,
                    "MSI stream length exceeds container size"
                );
                *total = total
                    .checked_add(entry.len())
                    .context("MSI stream size overflow")?;
                ensure!(
                    *total <= self.data.len() as u64,
                    "MSI total stream size exceeds container size"
                );
            }
            if entry.name() != SIGNATURE && entry.name() != EXTENDED {
                children.push(Node::new(&entry, depth + 1));
            }
        }
        drop(names);
        children.sort_by_cached_key(|child| name_bytes(&child.name));
        for child in children {
            let below = child.storage.then(|| path.join(&child.name));
            self.nodes.push(child);
            if let Some(path) = below {
                self.list(&path, depth + 1, count, total)?;
            }
        }
        Ok(())
    }
    fn stream(&mut self, path: &Path) -> Result<Vec<u8>> {
        let length = self.file.entry(path)?.len();
        ensure!(
            length <= self.data.len() as u64,
            "MSI stream exceeds container size"
        );
        let mut data = Vec::new();
        self.file
            .open_stream(path)?
            .take(length + 1)
            .read_to_end(&mut data)?;
        ensure!(data.len() as u64 == length, "truncated MSI stream");
        Ok(data)
    }
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
    /// The original immutable CFB container.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.data
    }

    /// Stored extended metadata digest. `Some(&[])` preserves malformed empty evidence.
    pub fn extended_digest(&self) -> Option<&[u8]> {
        self.extended.as_deref()
    }

    /// Stream canonical extended metadata, excluding both signature streams.
    pub fn update_metadata(&mut self, digest: &mut impl Update) -> core::result::Result<(), Error> {
        self.update(true, digest)
    }

    /// Stream canonical content and storage CLSIDs, excluding both signature streams.
    /// For extended signing, the caller must first feed the computed metadata digest.
    pub fn update_content(&mut self, digest: &mut impl Update) -> core::result::Result<(), Error> {
        self.update(false, digest)
    }

    fn update(
        &mut self,
        metadata: bool,
        digest: &mut impl Update,
    ) -> core::result::Result<(), Error> {
        let fed = if metadata {
            self.feed_metadata(digest)
        } else {
            self.feed_content(digest)
        };
        fed.map_err(|e| Error::new(ErrorKind::InvalidMsi, e.context("MSI stream hashing")))
    }
    fn feed_metadata(&self, digest: &mut impl Update) -> Result<()> {
        for node in &self.nodes {
            let root = node.depth == 0;
            if !root {
                digest.update(&name_bytes(&node.name));
            }
            if node.storage {
                digest.update(&node.clsid);
            } else {
                digest.update(
                    &u32::try_from(node.len)
                        .context("MSI streams larger than 4 GiB are unsupported")?
                        .to_le_bytes(),
                );
            }
            digest.update(&node.state_bits.to_le_bytes());
            if !root {
                digest.update(&ticks(node.created)?);
                digest.update(&ticks(node.modified)?);
            }
        }
        Ok(())
    }
    fn feed_content(&mut self, digest: &mut impl Update) -> Result<()> {
        // The storages the node is in, whose CLSIDs follow what they hold, and
        // the path of the last.
        let mut open: Vec<&Node> = Vec::new();
        let mut path = PathBuf::from("/");
        for node in &self.nodes {
            while open.len() > node.depth {
                digest.update(&open.pop().context("MSI storage order")?.clsid);
                path.pop();
            }
            if node.storage {
                if node.depth > 0 {
                    path.push(&node.name);
                }
                open.push(node);
                continue;
            }
            if node.len == 0 {
                continue;
            }
            let mut stream = self.file.open_stream(path.join(&node.name))?;
            let mut remaining = node.len;
            let mut buffer = [0; 16384];
            while remaining > 0 {
                let n = usize::try_from(remaining.min(buffer.len() as u64))?;
                stream.read_exact(&mut buffer[..n])?;
                digest.update(&buffer[..n]);
                remaining -= n as u64;
            }
        }
        while let Some(storage) = open.pop() {
            digest.update(&storage.clsid);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn entry_budget_is_enforced_before_walking_streams() {
        let bytes = include_bytes!("../../../tests/fixtures/msi-good-pe64.msi");
        let mut msi = Msi::parse(bytes).unwrap();
        let mut count = MAX_ENTRIES;
        let mut total = 0;
        assert!(
            msi.list(Path::new("/"), 0, &mut count, &mut total)
                .unwrap_err()
                .to_string()
                .contains("MSI entry limit")
        );
    }
    /// In the root `..` opens nothing.
    #[test]
    fn a_name_that_opens_a_storage_above_or_nothing_is_refused_as_it_is_listed() {
        for (name, path, storage) in ["", ".", ".."]
            .into_iter()
            .flat_map(|name| ["S/NN", "NN"].map(|path| [(name, path, true), (name, path, false)]))
            .flatten()
        {
            let mut file =
                cfb::CompoundFile::create_with_version(cfb::Version::V3, Cursor::new(vec![]))
                    .unwrap();
            if path != "NN" {
                file.create_storage("S").unwrap();
            }
            match storage {
                true => file.create_storage(path).unwrap(),
                false => drop(file.create_stream(path).unwrap()),
            }
            let mut bytes = file.into_inner().into_inner();
            let entry = bytes
                .windows(6)
                .position(|at| at == [b'N', 0, b'N', 0, 0, 0])
                .unwrap();
            let written = name_bytes(name);
            bytes[entry..entry + 6].fill(0);
            bytes[entry..entry + written.len()].copy_from_slice(&written);
            bytes[entry + 64] = u8::try_from(written.len()).unwrap() + 2;
            let error = Msi::parse(&bytes).err().unwrap();
            let error = format!("{:#}", anyhow::Error::from(error));
            assert!(
                error.contains("not the one its path opens"),
                "{name:?} at {path}: {error}"
            );
        }
    }
    #[test]
    fn a_name_cfb_takes_for_a_reserved_one_is_refused() {
        for name in [SIGNATURE, EXTENDED] {
            let mut file =
                cfb::CompoundFile::create_with_version(cfb::Version::V3, Cursor::new(vec![]))
                    .unwrap();
            if name == EXTENDED {
                file.create_stream(SIGNATURE).unwrap();
            }
            file.create_stream(name.replacen('S', "\u{17f}", 1))
                .unwrap();
            let bytes = file.into_inner().into_inner();
            let error = Msi::parse(&bytes).err().unwrap();
            let error = format!("{:#}", anyhow::Error::from(error));
            assert!(error.contains("ambiguous"), "{name:?}: {error}");
        }
    }
    #[test]
    fn metadata_filetime_preserves_zero_and_subsecond_ticks() {
        assert_eq!(
            ticks(UNIX_EPOCH).unwrap(),
            116444736000000000u64.to_le_bytes()
        );
        let zero = UNIX_EPOCH
            .checked_sub(std::time::Duration::from_secs(11644473600))
            .unwrap();
        assert_eq!(ticks(zero).unwrap(), [0; 8]);
        assert_eq!(
            ticks(UNIX_EPOCH + std::time::Duration::from_nanos(100)).unwrap(),
            116444736000000001u64.to_le_bytes()
        );
    }
    const AT_THE_LIMIT: &[u8] = include_bytes!("../../../tests/fixtures/msi-good-shared-chain.msi");
    const OVER: &[u8] = include_bytes!("../../../tests/fixtures/msi-bad-shared-chain.msi");
    fn steps(bytes: &[u8], limit: usize) -> Option<usize> {
        let sector_size = 1 << bytes[30];
        let chains = Chains::new(bytes, sector_size).unwrap();
        chains.steps(limit).unwrap()
    }
    /// Where the directory entry of a name is.
    fn entry(bytes: &[u8], name: &str) -> usize {
        let mut name = name_bytes(name);
        name.resize(64, 0);
        bytes.windows(64).position(|at| at == name).unwrap()
    }
    #[test]
    fn the_steps_of_shared_chains_are_held_to_the_octets_of_the_file() {
        let steps_taken = steps(AT_THE_LIMIT, usize::MAX).unwrap();
        assert!((AT_THE_LIMIT.len() - 9..=AT_THE_LIMIT.len()).contains(&steps_taken));
        assert_eq!(steps(AT_THE_LIMIT, steps_taken), Some(steps_taken));
        assert_eq!(steps(AT_THE_LIMIT, steps_taken - 1), None);
        assert_eq!(OVER.len(), AT_THE_LIMIT.len());
        assert_eq!(steps(OVER, usize::MAX), Some(steps_taken + 10));
    }
    /// `cfb` gives the lengths; a writer's chains are no longer than those need.
    /// The last file has FAT sectors past those the header lists.
    #[test]
    fn a_chain_no_other_stream_shares_counts_its_sectors() {
        let mut long =
            cfb::CompoundFile::create_with_version(cfb::Version::V3, Cursor::new(vec![])).unwrap();
        for (name, length) in [("A", 4095), ("B", 4096), ("C", 16_000_000), ("D", 0)] {
            let mut stream = long.create_stream(name).unwrap();
            std::io::Write::write_all(&mut stream, &vec![1; length]).unwrap();
        }
        let long = long.into_inner().into_inner();
        assert!(read_u32(&long, 44).unwrap() > 109 + 127);
        for bytes in [
            include_bytes!("../../../tests/fixtures/msi-good-pe64.msi").as_slice(),
            include_bytes!("../../../tests/fixtures/msi-good-v4.msi"),
            include_bytes!("../../../tests/fixtures/msi-independent-signtool.msi"),
            &long,
        ] {
            let sector = 1 << bytes[30];
            let file = cfb::CompoundFile::open_strict(Cursor::new(bytes)).unwrap();
            let streams = file.walk().filter(|entry| entry.is_stream());
            let sectors = streams.map(|entry| match entry.len() {
                length @ 0..4096 => length.div_ceil(64),
                length => length.div_ceil(sector),
            });
            let expected = usize::try_from(sectors.sum::<u64>()).unwrap();
            assert_eq!(steps(bytes, bytes.len()), Some(expected));
        }
    }
    #[test]
    fn a_stream_that_is_empty_or_in_no_storage_takes_no_step() {
        let expected = steps(AT_THE_LIMIT, usize::MAX);
        let mut bytes = AT_THE_LIMIT.to_vec();
        let start = entry(&bytes, "S0") + 116;
        let empty = entry(&bytes, "T") + 116;
        bytes.copy_within(start..start + 4, empty);
        assert_eq!(steps(&bytes, usize::MAX), expected);
        let root = entry(&bytes, "Root Entry");
        bytes[root + 76..root + 80].fill(0xff);
        assert_eq!(steps(&bytes, usize::MAX), Some(0));
    }
    /// Version 3 ignores the high half of a length. In version 4 it makes `A`, of
    /// one mini sector, a stream of the FAT: here over the two sectors of `Data`.
    #[test]
    fn the_high_half_of_a_length_counts_in_version_4_alone() {
        let v3 = include_bytes!("../../../tests/fixtures/msi-good-pe64.msi").as_slice();
        let v4 = include_bytes!("../../../tests/fixtures/msi-good-v4.msi").as_slice();
        for (good, counts) in [(v3, false), (v4, true)] {
            let mut bytes = good.to_vec();
            let at = entry(&bytes, "A");
            let before = steps(good, usize::MAX).unwrap();
            bytes[at + 124] = 1;
            if counts {
                let data = entry(&bytes, "Data") + 116;
                bytes.copy_within(data..data + 4, at + 116);
            }
            let expected = before + usize::from(counts);
            assert_eq!(steps(&bytes, usize::MAX), Some(expected));
        }
    }
    #[test]
    fn a_chain_that_goes_round_or_nowhere_is_left_to_its_reading() {
        let good = include_bytes!("../../../tests/fixtures/msi-good-pe64.msi");
        let minifat = 512 * (read_u32(good, 60).unwrap() as usize + 1);
        let start = read_u32(good, entry(good, "A") + 116).unwrap();
        for next in [start, u32::MAX] {
            let mut bytes = good.to_vec();
            let at = minifat + 4 * start as usize;
            bytes[at..at + 4].copy_from_slice(&next.to_le_bytes());
            let mut msi = Msi::parse(&bytes).unwrap();
            let error = msi.update_content(&mut Nothing).unwrap_err();
            let error = format!("{:#}", anyhow::Error::from(error));
            assert!(error.contains("MSI stream hashing"), "{error}");
        }
    }
    struct Nothing;
    impl Update for Nothing {
        fn update(&mut self, _: &[u8]) {}
    }
    #[test]
    fn a_file_over_the_limit_without_a_signature_is_unsigned() {
        let mut bytes = OVER.to_vec();
        let last = entry(&bytes, SIGNATURE) + 2 * (SIGNATURE.len() - 1);
        bytes[last] += 1;
        let error = Msi::parse(&bytes).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::UnsignedMsi);
    }
}
