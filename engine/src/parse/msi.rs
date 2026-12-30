//! MSI/MSP Authenticode hashing. Ordering and metadata layout follow the read-only
//! jsign MSIFile/MSIStreamName and relic authenticode/msiverify references.
use super::{Error, ErrorKind};
use anyhow::{Context, Result, ensure};
use digest::Update;
use std::{
    io::{Cursor, Read},
    path::Path,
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
    chains: Chains<'a>,
    extended: Option<Vec<u8>>,
    signature: Vec<u8>,
    /// The root, then what it holds in the order of hashing, each storage before its
    /// entries, without the signature streams.
    nodes: Vec<Node>,
}
/// A container while it is parsed. `cfb` finds an entry only by its whole path from
/// the root, which costs far more than the entry, so no path is kept for hashing.
struct Listing<'a> {
    file: cfb::CompoundFile<Cursor<&'a [u8]>>,
    chains: Chains<'a>,
    nodes: Vec<Node>,
    #[cfg(test)]
    looked_up: usize,
}
/// What hashing reads of an entry. A `cfb::Entry` holds its whole path too, which
/// for many entries in deep storages is far more than the directory.
struct Node {
    /// Its number in the directory.
    id: u32,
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
    fn new(entry: &cfb::Entry, id: u32, depth: usize) -> Self {
        Self {
            id,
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
    /// The sectors of the mini stream: none if its chain goes wrong, which
    /// `cfb` too finds only when it reads a stream in it.
    mini: Vec<u32>,
}
/// What `Chains` reads of a directory entry.
struct Place {
    left: u32,
    right: u32,
    child: u32,
    stream: bool,
    first: u32,
    length: u64,
}
impl<'a> Chains<'a> {
    const ROOT: u32 = 0;
    const END: u32 = 0xffff_fffe;
    const NONE: u32 = 0xffff_ffff;
    const ENTRY: usize = 128;
    /// A stream shorter than this is in the mini stream.
    const CUTOFF: u64 = 4096;
    const MINI: usize = 64;

    fn new(data: &'a [u8], sector_size: usize) -> Result<Self> {
        let mut chains = Self {
            data,
            sector_size,
            fat: vec![],
            minifat: vec![],
            directory: vec![],
            mini: vec![],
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
        let root = chains.place(Self::ROOT)?;
        chains.mini = chains.sectors(root.first).unwrap_or_default();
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
    /// The entries of a chain, or an error for the one whose next `cfb` cannot
    /// follow. No chain joins another, so one that goes round comes back to
    /// its start.
    fn chain<'t>(&'t self, table: &'t [u32], first: u32) -> impl Iterator<Item = Result<u32>> + 't {
        let mut at = first;
        std::iter::from_fn(move || {
            if at == Self::END {
                return None;
            }
            let id = at;
            let next = self.next(table, id).filter(|&next| next != first);
            at = next.unwrap_or(Self::END);
            Some(next.map(|_| id).context("invalid sector chain"))
        })
    }
    /// The sectors of a chain of the FAT.
    fn sectors(&self, first: u32) -> Result<Vec<u32>> {
        self.chain(&self.fat, first).collect()
    }
    /// The table a stream of so many octets has its chain in.
    fn table(&self, length: u64) -> &[u32] {
        match length < Self::CUTOFF {
            true => &self.minifat,
            false => &self.fat,
        }
    }
    /// The entry `id` of the directory.
    fn place(&self, id: u32) -> Result<Place> {
        let id = usize::try_from(id)?;
        let entries = self.sector_size / Self::ENTRY;
        let sector = *self.directory.get(id / entries).context("no such entry")?;
        let word = |at: usize| {
            self.word(sector, (id % entries * Self::ENTRY + at) / 4)
                .context("truncated directory")
        };
        // The high half of a length has no meaning in version 3.
        let high = if self.sector_size == 512 {
            0
        } else {
            word(124)?
        };
        Ok(Place {
            left: word(68)?,
            right: word(72)?,
            child: word(76)?,
            stream: word(64)?.to_le_bytes()[2] == 2,
            first: word(116)?,
            length: (u64::from(high) << 32) + u64::from(word(120)?),
        })
    }
    /// How many entries following the chain of each stream of the tree once
    /// takes, or `None` past `limit`. A chain `cfb` cannot follow ends where
    /// it goes wrong, and is refused when it is read.
    fn steps(&self, limit: usize) -> Result<Option<usize>> {
        let mut steps = 0;
        // From the root; `cfb` found each entry in the tree once.
        let mut open = vec![Self::ROOT];
        while let Some(id) = open.pop() {
            if id == Self::NONE {
                continue;
            }
            let place = self.place(id)?;
            open.extend([place.left, place.right, place.child]);
            if !place.stream || place.length == 0 {
                continue;
            }
            for _ in self.chain(self.table(place.length), place.first) {
                steps += 1;
                if steps > limit {
                    return Ok(None);
                }
            }
        }
        Ok(Some(steps))
    }
    /// Feeds `digest` the stream `id`, and follows its chain to the end, past the
    /// stream's too: `cfb` refuses a stream whose chain goes wrong there.
    fn read(&self, id: u32, digest: &mut impl Update) -> Result<()> {
        let Place { first, length, .. } = self.place(id)?;
        let mini = length < Self::CUTOFF;
        let mut left = usize::try_from(length)?;
        for sector in self.chain(self.table(length), first) {
            let sector = sector?;
            if left == 0 {
                continue;
            }
            let (sector, within, size) = if mini {
                let sector = usize::try_from(sector)?;
                let each = self.sector_size / Self::MINI;
                let holds = self.mini.get(sector / each);
                let holds = *holds.context("mini sector outside the mini stream")?;
                (holds, sector % each * Self::MINI, Self::MINI)
            } else {
                (sector, 0, self.sector_size)
            };
            let taken = left.min(size);
            let start = (usize::try_from(sector)? + 1) * self.sector_size + within;
            let bytes = self.data.get(start..start + taken);
            digest.update(bytes.context("truncated sector")?);
            left -= taken;
        }
        ensure!(left == 0, "truncated MSI stream");
        Ok(())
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
/// The entries of a walk, each with the place of the storage it is in, as
/// `Msi::nodes` has them.
fn in_hashing_order(found: Vec<(usize, Node)>) -> Result<Vec<Node>> {
    // The entries of each storage together, the root first, as its own.
    let mut order: Vec<usize> = (0..found.len()).collect();
    order.sort_by_cached_key(|&at| {
        let (storage, node) = &found[at];
        (node.depth > 0, *storage, name_bytes(&node.name))
    });
    // One of two of a name would be in the file and in no hash.
    ensure!(
        order.iter().zip(order.iter().skip(1)).all(|(&one, &next)| {
            let ((above, one), (same, next)) = (&found[one], &found[next]);
            one.depth == 0 || above != same || one.name != next.name
        }),
        "MSI storage holds a name twice"
    );
    let mut held = vec![0..0; found.len()];
    for (place, &at) in order.iter().enumerate().skip(1) {
        let range = &mut held[found[at].0];
        if range.start == 0 {
            range.start = place;
        }
        range.end = place + 1;
    }
    let mut nodes = Vec::with_capacity(found.len());
    let mut found: Vec<Option<Node>> = found.into_iter().map(|(_, node)| Some(node)).collect();
    let mut open = vec![0];
    while let Some(at) = open.pop() {
        let node = found[at].take().context("MSI directory order")?;
        open.extend(order[held[at].clone()].iter().rev());
        if node.name != SIGNATURE && node.name != EXTENDED {
            nodes.push(node);
        }
    }
    Ok(nodes)
}
impl Listing<'_> {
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
    /// Fills `nodes` with the root and all below it, checked, at most `limit` entries
    /// beside the root. One walk gives every entry its path, and each is then looked
    /// up by it once.
    fn list(&mut self, limit: usize) -> Result<()> {
        // `cfb` lists none of the root's siblings, but opens one by its path in place of
        // what the root holds of the same name: a reader could see octets in no hash.
        let root = self.chains.place(Chains::ROOT)?;
        ensure!(
            root.left == Chains::NONE && root.right == Chains::NONE,
            "MSI root storage has a sibling"
        );
        // Each entry with the place in `found` of the storage it is in.
        let mut found: Vec<(usize, Node)> = Vec::new();
        // The walk of `cfb` again, for what it does not say: an entry's number. What
        // is right of an entry waits below what the entry holds, and each waits
        // below what is left of it.
        let mut open = vec![(Chains::ROOT, 0, 0)];
        let mut total = 0_u64;
        for entry in self.file.walk() {
            let (id, storage, depth) = open.pop().context("MSI directory order")?;
            let place = self.chains.place(id)?;
            ensure!(
                place.stream == entry.is_stream()
                    && (entry.is_storage() || place.length == entry.len()),
                "MSI directory order"
            );
            for (mut next, storage, depth) in [
                (place.right, storage, depth),
                (place.child, found.len(), depth + 1),
            ] {
                while next != Chains::NONE {
                    open.push((next, storage, depth));
                    next = self.chains.place(next)?.left;
                }
            }
            ensure!(
                entry.is_stream() || depth <= MAX_DEPTH,
                "MSI storage nesting limit exceeded"
            );
            if depth > 0 {
                ensure!(found.len() <= limit, "MSI entry limit exceeded");
                let name = decoded(entry.name());
                if name.eq_ignore_ascii_case(SIGNATURE) || name.eq_ignore_ascii_case(EXTENDED) {
                    ensure!(
                        depth == 1
                            && entry.is_stream()
                            && entry.name() == name
                            && (name == SIGNATURE || name == EXTENDED),
                        "ambiguous or misplaced MSI signature stream"
                    );
                }
                // `cfb` finds names equal that differ in case. Its strict mode compares a
                // name with its parent's in the tree alone, so a storage may hold two that
                // are equal, of which a path opens one. A name such as `.` opens a storage
                // above.
                #[cfg(test)]
                {
                    self.looked_up += 1;
                }
                ensure!(
                    self.file
                        .entry(entry.path())
                        .is_ok_and(|opened| opened.name() == entry.name()),
                    "MSI entry is not the one its path opens"
                );
            }
            if entry.is_stream() {
                ensure!(
                    entry.len() <= self.chains.data.len() as u64,
                    "MSI stream length exceeds container size"
                );
                total = total
                    .checked_add(entry.len())
                    .context("MSI stream size overflow")?;
                ensure!(
                    total <= self.chains.data.len() as u64,
                    "MSI total stream size exceeds container size"
                );
            }
            found.push((storage, Node::new(&entry, id, depth)));
        }
        self.nodes = in_hashing_order(found)?;
        Ok(())
    }
    fn stream(&mut self, path: &Path) -> Result<Vec<u8>> {
        let length = self.file.entry(path)?.len();
        ensure!(
            length <= self.chains.data.len() as u64,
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
        let mut listing = Listing {
            chains: Chains::new(bytes, sector_size).context("MSI sector chains")?,
            nodes: vec![],
            file,
            #[cfg(test)]
            looked_up: 0,
        };
        listing.list(MAX_ENTRIES)?;
        if listing.reserved(SIGNATURE)?.is_none() {
            return Err(Error::new(
                ErrorKind::UnsignedMsi,
                anyhow::anyhow!("no embedded MSI signature"),
            )
            .into());
        }
        ensure!(
            listing
                .chains
                .steps(bytes.len())
                .context("MSI sector chains")?
                .is_some(),
            "MSI streams share chains that take too many steps to follow"
        );
        let signature = listing.stream(Path::new(&format!("/{SIGNATURE}")))?;
        // Validate presence separately from length: an empty Ex stream is
        // malformed evidence, never permission to downgrade to legacy hashing.
        let mut extended = None;
        if let Some(entry) = listing.reserved(EXTENDED)? {
            ensure!(
                entry.len() <= 64,
                "MSI extended digest stream exceeds supported digest size"
            );
            extended = Some(listing.stream(entry.path())?);
        }
        Ok(Self {
            chains: listing.chains,
            extended,
            signature,
            nodes: listing.nodes,
        })
    }
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
    /// The original immutable CFB container.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.chains.data
    }

    /// Stored extended metadata digest. `Some(&[])` preserves malformed empty evidence.
    pub fn extended_digest(&self) -> Option<&[u8]> {
        self.extended.as_deref()
    }

    /// Stream canonical extended metadata, excluding both signature streams.
    pub fn update_metadata(&self, digest: &mut impl Update) -> core::result::Result<(), Error> {
        self.update(true, digest)
    }

    /// Stream canonical content and storage CLSIDs, excluding both signature streams.
    /// For extended signing, the caller must first feed the computed metadata digest.
    pub fn update_content(&self, digest: &mut impl Update) -> core::result::Result<(), Error> {
        self.update(false, digest)
    }

    fn update(&self, metadata: bool, digest: &mut impl Update) -> core::result::Result<(), Error> {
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
    fn feed_content(&self, digest: &mut impl Update) -> Result<()> {
        // The storages the node is in, whose CLSIDs follow what they hold.
        let mut open: Vec<&Node> = Vec::new();
        for node in &self.nodes {
            while open.len() > node.depth {
                digest.update(&open.pop().context("MSI storage order")?.clsid);
            }
            if node.storage {
                open.push(node);
            } else if node.len > 0 {
                self.chains.read(node.id, digest)?;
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
    fn listing(bytes: &[u8]) -> Listing<'_> {
        let file = cfb::CompoundFile::open_strict(Cursor::new(bytes)).unwrap();
        Listing {
            chains: Chains::new(bytes, 1 << bytes[30]).unwrap(),
            nodes: vec![],
            file,
            looked_up: 0,
        }
    }
    /// A look-up goes through the whole path, so a deep directory is mostly their cost.
    #[test]
    fn an_entry_is_looked_up_once() {
        let mut file =
            cfb::CompoundFile::create_with_version(cfb::Version::V3, Cursor::new(vec![])).unwrap();
        for storage in ["A", "A/B", "A/C", "D"] {
            file.create_storage(storage).unwrap();
        }
        file.create_stream("A/B/S").unwrap();
        let bytes = file.into_inner().into_inner();
        let mut listing = listing(&bytes);
        listing.list(MAX_ENTRIES).unwrap();
        assert_eq!(listing.nodes.len(), 6);
        assert_eq!(listing.looked_up, 5);
    }
    #[derive(Default)]
    struct Kept(Vec<u8>);
    impl Update for Kept {
        fn update(&mut self, data: &[u8]) {
            self.0.extend_from_slice(data);
        }
    }
    /// Lengths about a mini sector, a sector and the least of a stream of the FAT, written
    /// in turns so that no chain is in order; and streams that share a chain.
    #[test]
    fn each_stream_has_the_octets_cfb_reads() {
        let written = |version| {
            let mut file =
                cfb::CompoundFile::create_with_version(version, Cursor::new(vec![])).unwrap();
            file.create_storage("Z").unwrap();
            let lengths = [1, 63, 64, 65, 511, 512, 513, 4095, 4096, 4097, 8192, 20_000];
            for part in 0..3 {
                for (n, length) in lengths.into_iter().enumerate() {
                    let path = format!("{}{n}", ["", "Z/"][n % 2]);
                    let mut stream = match part {
                        0 => file.create_stream(path).unwrap(),
                        _ => file.open_stream(path).unwrap(),
                    };
                    let (from, to) = (length * part / 3, length * (part + 1) / 3);
                    let data: Vec<u8> = (from..to).map(|at| (at / 7 + n) as u8).collect();
                    std::io::Seek::seek(&mut stream, std::io::SeekFrom::End(0)).unwrap();
                    std::io::Write::write_all(&mut stream, &data).unwrap();
                }
            }
            file.into_inner().into_inner()
        };
        for bytes in [
            &written(cfb::Version::V3)[..],
            &written(cfb::Version::V4),
            AT_THE_LIMIT,
            include_bytes!("../../../tests/fixtures/msi-independent-signtool.msi"),
        ] {
            let mut listing = listing(bytes);
            listing.list(MAX_ENTRIES).unwrap();
            let (mut path, mut streams) = (vec![], 0);
            for node in std::mem::take(&mut listing.nodes) {
                path.truncate(node.depth.saturating_sub(1));
                if node.depth > 0 {
                    path.push(node.name);
                }
                if node.storage {
                    continue;
                }
                let mut kept = Kept::default();
                listing.chains.read(node.id, &mut kept).unwrap();
                let at = format!("/{}", path.join("/"));
                assert!(kept.0 == listing.stream(Path::new(&at)).unwrap(), "{at}");
                streams += 1;
            }
            assert!(streams > 5);
        }
    }
    /// Of `A`, the stream of a chain that ends too early, or goes wrong or round past
    /// the stream's own octets; and of a mini stream that does.
    #[test]
    fn a_chain_cfb_refuses_is_refused() {
        let mut file =
            cfb::CompoundFile::create_with_version(cfb::Version::V3, Cursor::new(vec![])).unwrap();
        for (name, length) in [("A", 200), ("B", 5000)] {
            let mut stream = file.create_stream(name).unwrap();
            std::io::Write::write_all(&mut stream, &vec![1; length]).unwrap();
        }
        let good = file.into_inner().into_inner();
        let mut refused = 0;
        for (name, short) in [("A", 1), ("B", 4096), ("Root Entry", 0)] {
            let at = entry(&good, name);
            let first = read_u32(&good, at + 116).unwrap();
            let table = if name == "A" { 60 } else { 76 };
            let link = |n: u32| 512 * (read_u32(&good, table).unwrap() + 1) + 4 * (first + n);
            for next in [first, Chains::END, Chains::NONE, 0xffff_fffd, 127] {
                for (n, length) in [(0, None), (0, Some(short)), (1, Some(short))] {
                    let mut bytes = good.clone();
                    let link = link(n) as usize;
                    bytes[link..link + 4].copy_from_slice(&next.to_le_bytes());
                    if let Some(length) = length.filter(|&length| length > 0) {
                        bytes[at + 120..at + 124].copy_from_slice(&u32::to_le_bytes(length));
                    }
                    if cfb::CompoundFile::open_strict(Cursor::new(&bytes)).is_err() {
                        continue;
                    }
                    let mut listing = listing(&bytes);
                    let directory = 512 * (listing.chains.directory[0] as usize + 1);
                    for name in ["A", "B"] {
                        let id = (entry(&bytes, name) - directory) / 128;
                        let mut kept = Kept::default();
                        let read = listing.chains.read(id as u32, &mut kept);
                        let expected = listing.stream(Path::new(&format!("/{name}"))).ok();
                        assert_eq!(read.ok().map(|()| kept.0), expected, "{name} {next:x} {n}");
                        refused += usize::from(expected.is_none());
                    }
                }
            }
        }
        assert!(refused > 10, "{refused}");
    }
    #[test]
    fn entry_budget_is_enforced() {
        let bytes = include_bytes!("../../../tests/fixtures/msi-good-pe64.msi");
        let mut listing = listing(bytes);
        let held = listing.file.walk().count() - 1;
        listing.list(held).unwrap();
        assert!(
            listing
                .list(held - 1)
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
    fn a_root_with_a_sibling_on_either_side_is_refused() {
        let left = include_bytes!("../../../tests/fixtures/msi-bad-root-sibling.msi");
        let mut right = left.to_vec();
        let root = entry(left, "Root Entry");
        right.copy_within(root + 68..root + 72, root + 72);
        right[root + 68..root + 72].fill(0xff);
        // The fourth entry; what is right of the root has a name after its own.
        let sibling = root + 3 * 128;
        let name = name_bytes("Root Entry A");
        right[sibling..sibling + name.len()].copy_from_slice(&name);
        right[sibling + 64] = name.len() as u8 + 2;
        for bytes in [&left[..], &right] {
            cfb::CompoundFile::open_strict(Cursor::new(bytes)).unwrap();
            let error = Msi::parse(bytes).err().unwrap();
            let error = format!("{:#}", anyhow::Error::from(error));
            assert!(error.contains("root storage has a sibling"), "{error}");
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
            let msi = Msi::parse(&bytes).unwrap();
            let error = msi.update_content(&mut Nothing).unwrap_err();
            let error = format!("{:#}", anyhow::Error::from(error));
            assert!(error.contains("MSI stream hashing"), "{error}");
        }
    }
    /// `cfb` never opens the chain of one, so nor may the hashing.
    #[test]
    fn an_empty_stream_may_start_anywhere() {
        let mut bytes = AT_THE_LIMIT.to_vec();
        let at = entry(&bytes, "T");
        assert_eq!(read_u32(&bytes, at + 120), Some(0));
        bytes[at + 116..at + 120].copy_from_slice(&0xffff_u32.to_le_bytes());
        let msi = Msi::parse(&bytes).unwrap();
        msi.update_content(&mut Nothing).unwrap();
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
