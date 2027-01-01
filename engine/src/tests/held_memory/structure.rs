//! What reading each format's own structure holds and takes: the rows (n) of
//! `held_memory_figures`, integrity-only files of one short certificate that
//! verify, each of the structure found to cost its format the most
//! (`docs/parser-bounds.md`, "What reading a structure holds").
use super::*;
use crate::parse::wsh::Kind;

/// As much as the command line reads, less room for a signature.
const FILE: usize = (128 << 20) - 8192;
/// A character of two octets in UTF-16 and three as rssig holds text.
const WIDE: &str = "\u{20ac}";
/// A character of two octets in UTF-16 and one as rssig holds text.
const NARROW: &str = "a";

/// The SignedData over `content` by the one short certificate.
fn sign(content: &[u8]) -> Vec<u8> {
    let id = identity();
    let held = [id.cert.to_der().unwrap()];
    failure_certificates::signed_over(id, content.to_vec(), &held, vec![])
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// `text` with a byte order mark, in UTF-16LE.
fn marked(text: &str) -> Vec<u8> {
    [vec![0xff, 0xfe], utf16(text)].concat()
}

/// A cabinet of `files` empty files and `folders` folders, among which `blocks`
/// data blocks of one octet are shared as evenly as goes.
fn cabinet(folders: usize, files: usize, blocks: usize) -> Vec<u8> {
    const HEADER: usize = 60;
    const BLOCK: usize = 9;
    let data = HEADER + 8 * folders + 18 * files;
    let end = data + BLOCK * blocks;
    let mut b = vec![0; HEADER];
    b[..4].copy_from_slice(b"MSCF");
    b[8..12].copy_from_slice(&(end as u32).to_le_bytes());
    b[16..20].copy_from_slice(&((HEADER + 8 * folders) as u32).to_le_bytes());
    b[24..26].copy_from_slice(&[3, 1]);
    b[26..28].copy_from_slice(&u16::try_from(folders).unwrap().to_le_bytes());
    b[28..30].copy_from_slice(&u16::try_from(files).unwrap().to_le_bytes());
    b[30] = 4;
    b[36] = 20;
    b[42] = 16;
    b[44..48].copy_from_slice(&(end as u32).to_le_bytes());
    let mut before = 0;
    for folder in 0..folders {
        let own = blocks / folders + usize::from(folder < blocks % folders);
        b.extend(((data + BLOCK * before) as u32).to_le_bytes());
        b.extend(u16::try_from(own).unwrap().to_le_bytes());
        b.extend([0; 2]);
        before += own;
    }
    for _ in 0..files {
        b.extend([0; 16]);
        b.extend(b"x\0");
    }
    b.extend([0, 0, 0, 0, 1, 0, 1, 0, b'x'].repeat(blocks));
    assert_eq!(b.len(), end);
    b
}

/// An unsigned PE of `sections` sections of `octets` octets each.
fn image(sections: usize, octets: usize) -> Vec<u8> {
    const TABLE: usize = 392;
    let mut b = base_pe(true);
    let headers = (TABLE + 40 * sections).next_multiple_of(512);
    b.resize(TABLE, 0);
    b[134..136].copy_from_slice(&u16::try_from(sections).unwrap().to_le_bytes());
    b[152 + 60..152 + 64].copy_from_slice(&(headers as u32).to_le_bytes());
    for section in 0..sections {
        let mut header = [0; 40];
        header[16..20].copy_from_slice(&(octets as u32).to_le_bytes());
        header[20..24].copy_from_slice(&((headers + section * octets) as u32).to_le_bytes());
        b.extend(header);
    }
    b.resize(headers, 0);
    b.resize((headers + sections * octets).next_multiple_of(8), 0xab);
    b
}

/// A PE of an image of `octets` octets and of `signatures` signatures side by
/// side, each of which holds the hash of every page of the image.
fn paged(octets: usize, signatures: usize) -> Vec<u8> {
    let image = image(1, octets);
    let framed = attach(image.clone(), &[0x30, 0], true);
    let pages = pe::Pe::parse(&framed)
        .unwrap()
        .page_hashes(crypto::Hash::Sha256)
        .unwrap();
    let content = image_content(&image, true, Some(pages));
    let nested = sign(&content).repeat(signatures - 1);
    let id = identity();
    let held = [id.cert.to_der().unwrap()];
    let unsigned = vec![attr(cms::NESTED, nested)];
    let signature = failure_certificates::signed_over(id, content, &held, unsigned);
    attach(image, &signature, true)
}

/// A PowerShell script of one comment of `letter`, of about `octets` octets in
/// UTF-16, or in UTF-8.
fn powershell(xml: bool, wide: bool, letter: &str, octets: usize) -> Vec<u8> {
    let count = octets / if wide { 2 } else { letter.len() };
    let mark = if wide { "\u{feff}" } else { "" };
    let (open, close) = if xml { ("<!--", "--><T/>") } else { ("# ", "") };
    let body = format!("{mark}{open}{}{close}\r\n", letter.repeat(count));
    let content = powershell_fixtures::content(&body, crypto::Hash::Sha256, None);
    let block = match xml {
        true => psxml_fixtures::block(&sign(&content)),
        false => powershell_fixtures::block(&sign(&content)),
    };
    let text = format!("{body}{block}");
    if wide {
        utf16(&text)
    } else {
        text.into_bytes()
    }
}

/// A PowerShell script of the comment `text`, of three signatures that digest
/// it, or `read` in its place, with an algorithm each.
fn three_algorithms(text: &str, read: Option<&str>) -> Vec<u8> {
    let comment = |text| format!("# {text}\r\n");
    let (written, body) = (comment(text), comment(read.unwrap_or(text)));
    let signed = |hash, unsigned| {
        let content = powershell_fixtures::content(&body, hash, None);
        signed_with_unsigned(hash, content, unsigned)
    };
    let nested = [crypto::Hash::Sha384, crypto::Hash::Sha512].map(|hash| signed(hash, vec![]));
    let unsigned = vec![attr(cms::NESTED, nested.concat())];
    let block = powershell_fixtures::block(&signed(crypto::Hash::Sha256, unsigned));
    format!("{written}{block}").into_bytes()
}

/// A script of Windows Script Host of one comment, or for a WSF of one
/// script, of `letter`, of about `octets` octets in UTF-16, or in UTF-8.
fn script(kind: Kind, wide: bool, letter: &str, octets: usize) -> Vec<u8> {
    let filler = letter.repeat(octets / if wide { 2 } else { letter.len() });
    let body = match kind {
        Kind::VbScript => format!("' {filler}\r\n"),
        Kind::JScript => format!("// {filler}\r\n"),
        Kind::Wsf => format!("<job><script>{filler}</script></job>\r\n"),
    };
    let text = wsh_fixtures::text_signed_by(kind, &body, &sign);
    if wide {
        marked(&text)
    } else {
        text.into_bytes()
    }
}

/// An RDP file whose signed `full address` is `address`, beside `others`,
/// lines that are not signed.
fn rdp(address: &str, others: &str, wide: bool) -> Vec<u8> {
    let signed = format!("full address:s:{address}\r\nsignscope:s:Full Address\r\n");
    let id = identity();
    let signer = rdp_fixtures::signer_of(
        utf16(&format!("{signed}\0")),
        &id.cert,
        crypto::Hash::Sha256,
        false,
        |octets| {
            let signature: Signature = id.key.sign(octets);
            signature.to_der().as_bytes().to_vec()
        },
        false,
    );
    let cms = rdp_fixtures::envelope(&id.cert, crypto::Hash::Sha256, &signer, &[]);
    let framed = frame(&cms);
    let (_, signature) = framed.split_once("signature:s:").unwrap();
    let text = format!("{others}{signed}signature:s:{signature}");
    if wide {
        marked(&text)
    } else {
        text.into_bytes()
    }
}

/// A package of `payloads`, and of a code-integrity catalog of `catalog`
/// octets if that is not 0.
fn package(payloads: Vec<appx_fixtures::Part>, catalog: usize) -> Vec<u8> {
    let mut all = payloads;
    all.extend(appx_fixtures::parts("", crypto::Hash::Sha256));
    package_of(all, catalog)
}
/// A package whose manifest begins with `octets` octets of empty DEFLATE blocks.
fn package_of_blocks(blocks: [u8; 5], octets: usize) -> Vec<u8> {
    let mut all = appx_fixtures::parts("", crypto::Hash::Sha256);
    let manifest = all.iter_mut().find(|part| part.name == "AppxManifest.xml");
    let manifest = manifest.unwrap();
    *manifest = appx_fixtures::part_after(&manifest.name, &manifest.data, blocks, octets);
    package_of(all, 0)
}
fn package_of(mut all: Vec<appx_fixtures::Part>, catalog: usize) -> Vec<u8> {
    use appx_fixtures::{BM, CI, block_map, part};
    let hash = crypto::Hash::Sha256;
    if catalog > 0 {
        all.push(part(CI, &vec![0; catalog], true));
    }
    let map = block_map(&all, hash, false);
    *all.iter_mut().find(|part| part.name == BM).unwrap() = part(BM, map.as_bytes(), true);
    bundle_report_figures::finish(all, false, &|content| sign(&content)).0
}

/// The most entries a package may have beside its five other parts.
const ENTRIES: usize = 4_096 - 5;

/// A bundle of packages of as many entries as one may have, all but five of one
/// octet and as many DEFLATE blocks as that may have. One package more is over
/// what a bundle and its packages may declare together.
fn bundle_of_entries() -> Vec<u8> {
    let part = |n| appx_fixtures::part_of_most_blocks(&format!("{n}.bin"), 1);
    let child = package((0..ENTRIES).map(part).collect(), 0);
    bundle_report_figures::bundle_of(&child, 55, &|content| sign(&content)).0
}

/// A bundle of as many packages as may expand together, each with a manifest of
/// 8 MiB of `filler` and as many DEFLATE blocks as that may have: a manifest is
/// expanded the most times of any part.
fn bundle_of_manifests(filler: &str) -> Vec<u8> {
    let mut all = appx_fixtures::parts("", crypto::Hash::Sha256);
    let manifest = all.iter_mut().find(|part| part.name == "AppxManifest.xml");
    let manifest = manifest.unwrap();
    let filler = filler.repeat(((8 << 20) - 2048) / filler.len());
    let text = appx_fixtures::filled_xml(&manifest.data, "Package", "", &filler);
    *manifest = appx_fixtures::part_after_most_blocks(&manifest.name, text.as_bytes());
    let child = package_of(all, 0);
    // The room is for what else a package and the bundle hold.
    let members = ((256 << 20) - (1 << 16)) / (child.len() + (8 << 20) + 12_000);
    bundle_report_figures::bundle_of(&child, members, &|content| sign(&content)).0
}

/// The rows (n): what each file is, how many times its octets it may hold
/// beside 24 MiB, and what makes it.
pub(super) fn rows() -> Vec<(String, Box<dyn Fn() -> Input>)> {
    type Made = Box<dyn Fn() -> Vec<u8>>;
    let part = |name: String, octets: usize| appx_fixtures::part(&name, &vec![0; octets], true);
    let rdp_room = (16 << 20) - 8192;
    let rows: Vec<(&str, usize, Made)> = vec![
        (
            "a NAVX of 128 MB",
            2,
            Box::new(|| navx_fixtures::signed_of(&vec![0xab; FILE], &sign)),
        ),
        (
            "a CAB of 65,535 folders and 65,535 files",
            3,
            Box::new(|| cab_fixtures::signed_of(cabinet(65_535, 65_535, 65_535), &sign)),
        ),
        (
            "a CAB of 14,900,000 data blocks",
            3,
            Box::new(|| cab_fixtures::signed_of(cabinet(230, 1, 14_900_000), &sign)),
        ),
        (
            "a catalog of 22,000,000 members",
            2,
            Box::new(|| catalog_fixtures::of_most_members(FILE)),
        ),
        (
            "a PE of 65,535 sections",
            5,
            Box::new(|| {
                let image = image(65_535, 1);
                let signature = sign(&image_content(&image, true, None));
                attach(image, &signature, true)
            }),
        ),
        (
            "a PE of 64 signatures of page hashes",
            5,
            Box::new(|| paged(80 << 20, 64)),
        ),
        (
            "a PowerShell script in UTF-8",
            6,
            Box::new(|| powershell(false, false, NARROW, FILE)),
        ),
        (
            "a PowerShell script of what nearly is a marker",
            6,
            Box::new(|| powershell(false, false, "# SIG ", FILE)),
        ),
        (
            "a PowerShell script of three digest algorithms",
            6,
            Box::new(|| three_algorithms(&NARROW.repeat(FILE - 8192), None)),
        ),
        (
            // PS-010: each algorithm digests both readings.
            "a PowerShell script of two readings and three digest algorithms",
            6,
            Box::new(|| {
                // One letter beyond ASCII, so that each has all the units.
                let text = NARROW.repeat(FILE - 8192);
                three_algorithms(&format!("{text}é"), Some(&format!("{text}Ã©")))
            }),
        ),
        (
            // 0x80 is the euro sign, of three octets once decoded.
            "a PowerShell script in Windows-1252",
            6,
            Box::new(|| {
                let count = FILE - 8192;
                let mut file = b"# ".to_vec();
                file.resize(count, 0x80);
                let read = format!("# {}", "€".repeat(count - 2));
                let content = powershell_fixtures::content(&read, crypto::Hash::Sha256, None);
                file.extend(powershell_fixtures::block(&sign(&content)).bytes());
                file
            }),
        ),
        (
            "a PowerShell script in UTF-16",
            6,
            Box::new(|| powershell(false, true, WIDE, FILE)),
        ),
        (
            "PowerShell XML in UTF-16",
            6,
            Box::new(|| powershell(true, true, WIDE, FILE)),
        ),
        (
            "a JScript in ASCII",
            6,
            Box::new(|| script(Kind::JScript, false, NARROW, FILE / 2)),
        ),
        (
            "a VBScript in UTF-16",
            6,
            Box::new(|| script(Kind::VbScript, true, WIDE, FILE / 2)),
        ),
        (
            "a WSF of one script in UTF-16",
            40,
            Box::new(|| script(Kind::Wsf, true, WIDE, FILE / 2)),
        ),
        (
            "a WSF of text the XML parser joins in UTF-16",
            40,
            Box::new(|| {
                // It copies a text that has a reference, and joins it to
                // what follows; the script has rssig copy the whole first.
                let text = WIDE.repeat(FILE / 4);
                let body = format!("<job><script></script>{text}&amp;<![CDATA[x]]></job>\r\n");
                marked(&wsh_fixtures::text_signed_by(Kind::Wsf, &body, &sign))
            }),
        ),
        (
            "an RDP of one signed setting in ASCII",
            20,
            Box::new(move || rdp(&NARROW.repeat(rdp_room), "", false)),
        ),
        (
            "an RDP of one signed setting in UTF-16",
            20,
            Box::new(move || rdp(&WIDE.repeat(rdp_room / 2), "", true)),
        ),
        (
            "an RDP of 4,093 unsigned settings in UTF-16",
            20,
            Box::new(move || {
                let value = WIDE.repeat(rdp_room / 2 / 4_093 - 16);
                let others: String = (0..4_093).map(|n| format!("n{n}:s:{value}\r\n")).collect();
                rdp("host", &others, true)
            }),
        ),
        (
            "a package of 4,091 entries of 62 KB",
            4,
            Box::new(move || {
                let parts = (0..ENTRIES).map(|n| part(format!("{n}.bin"), 62 << 10));
                package(parts.collect(), 0)
            }),
        ),
        (
            "a package of 4,091 empty entries of names of 1,900 octets",
            4,
            Box::new(|| {
                let name = |n| format!("{n:04}{}.bin", "x".repeat(1_892));
                let parts = (0..ENTRIES).map(|n| appx_fixtures::part(&name(n), &[], false));
                package(parts.collect(), 0)
            }),
        ),
        (
            "a package of 2,000 empty entries of 16,300 extra fields",
            4,
            Box::new(|| {
                // Each of its own number, but for the ZIP64 and Unicode ones.
                let numbers = (2..16_302u16).flat_map(|n| [n.to_le_bytes(), [0, 0]].concat());
                let extra: Vec<u8> = numbers.collect();
                let parts = (0..2_000).map(|n| {
                    let mut part = appx_fixtures::part(&format!("{n}.bin"), &[], false);
                    part.extra = extra.clone();
                    part
                });
                package(parts.collect(), 0)
            }),
        ),
        (
            "a package of 250 MB of the most DEFLATE blocks",
            4,
            Box::new(|| {
                let name = |n| format!("{n}.bin");
                let part = |n| appx_fixtures::part_of_most_blocks(&name(n), 50 << 20);
                package((0..5).map(part).collect(), 0)
            }),
        ),
        (
            "a package of 4,091 entries of 1 KB of the most DEFLATE blocks",
            4,
            Box::new(|| {
                let name = |n| format!("{n}.bin");
                let part = |n| appx_fixtures::part_of_most_blocks(&name(n), 1 << 10);
                package((0..ENTRIES).map(part).collect(), 0)
            }),
        ),
        (
            "a bundle of 55 packages of 4,096 entries of the most DEFLATE blocks",
            4,
            Box::new(bundle_of_entries),
        ),
        (
            "a bundle of 8 MB manifests of references and the most DEFLATE blocks",
            4,
            Box::new(|| bundle_of_manifests("&#65;")),
        ),
        (
            "a bundle of 8 MB manifests of carriage returns and the most DEFLATE blocks",
            4,
            Box::new(|| bundle_of_manifests("\r")),
        ),
        (
            "a package of a catalog of 8 MB",
            4,
            Box::new(|| package(vec![], 8 << 20)),
        ),
        (
            "a package of a catalog of 8 MB beside a payload of 60 MB",
            4,
            Box::new(move || package(vec![part("payload.bin".into(), 60 << 20)], 8 << 20)),
        ),
    ];
    // Over the limit of APPX-018.
    let refused: Vec<(&str, &str, Made)> = vec![
        (
            "a package of 1 MB of empty DEFLATE blocks",
            "payload.bin",
            Box::new(|| {
                let blocks = appx_fixtures::EMPTY_FIXED;
                let part = appx_fixtures::part_after("payload.bin", b"x", blocks, 1 << 20);
                package(vec![part], 0)
            }),
        ),
        (
            "a bundle of a package of 1 MB of empty DEFLATE blocks in its manifest",
            "AppxManifest.xml",
            Box::new(|| {
                let child = package_of_blocks(appx_fixtures::EMPTY_FIXED, 1 << 20);
                bundle_report_figures::bundle_of(&child, 1, &|content| sign(&content)).0
            }),
        ),
        (
            "a package of 100 MB of empty stored DEFLATE blocks in its manifest",
            "AppxManifest.xml",
            Box::new(|| package_of_blocks(appx_fixtures::EMPTY_STORED, 100 << 20)),
        ),
    ];
    let rows = rows
        .into_iter()
        .map(|(what, times, make)| (what, times, None, make));
    let refused = refused.into_iter().map(|(what, entry, make)| {
        let message = "ZIP entry has too many DEFLATE blocks for its size";
        let by: &str = format!("InvalidAppx \"{message}: {entry}\"").leak();
        (what, 4, Some(by), make)
    });
    rows.chain(refused)
        .map(|(what, times, refused, make)| {
            let input = move || Input {
                times: Some(times),
                refused,
                ..integrity_of(make())
            };
            (
                format!("(n) {what}"),
                Box::new(input) as Box<dyn Fn() -> Input>,
            )
        })
        .collect()
}
