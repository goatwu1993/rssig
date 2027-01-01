//! Independent ZIP and APPX digest recipes using public test-only keys.
use super::*;
use base64ct::{Base64, Encoding};
use std::io::Write;
pub(super) const CT: &str = "[Content_Types].xml";
pub(super) const BM: &str = "AppxBlockMap.xml";
pub(super) const SIG: &str = "AppxSignature.p7x";
const MANIFEST: &str = "AppxManifest.xml";
pub(super) const BUNDLE_MANIFEST: &str = "AppxMetadata/AppxBundleManifest.xml";
pub(super) const CI: &str = "AppxMetadata/CodeIntegrity.cat";
const CONTENT_TYPES: &str = "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"bin\" ContentType=\"application/octet-stream\"/><Default Extension=\"xml\" ContentType=\"application/vnd.ms-appx.manifest+xml\"/><Override PartName=\"/AppxBlockMap.xml\" ContentType=\"application/vnd.ms-appx.blockmap+xml\"/><Override PartName=\"/AppxSignature.p7x\" ContentType=\"application/vnd.ms-appx.signature\"/><Override PartName=\"/AppxMetadata/CodeIntegrity.cat\" ContentType=\"application/vnd.ms-pkiseccat\"/></Types>";
#[derive(Clone)]
pub(super) struct Part {
    pub(super) name: String,
    pub(super) data: Vec<u8>,
    compressed: Vec<u8>,
    method: u16,
    sizes: Vec<usize>,
    bad_crc: bool,
    /// The extra fields of its record in the directory.
    pub(super) extra: Vec<u8>,
}
pub(super) fn part(name: &str, data: &[u8], deflate: bool) -> Part {
    let mut sizes = Vec::new();
    let compressed = if deflate {
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        for block in data.chunks(65536) {
            let start = encoder.get_ref().len();
            encoder.write_all(block).unwrap();
            encoder.flush().unwrap();
            sizes.push(encoder.get_ref().len() - start);
        }
        encoder.finish().unwrap()
    } else {
        data.to_vec()
    };
    Part {
        name: name.into(),
        data: data.to_vec(),
        compressed,
        method: if deflate { 8 } else { 0 },
        sizes,
        bad_crc: false,
        extra: vec![],
    }
}
/// Four DEFLATE blocks of fixed codes that hold nothing, 10 bits each. The reader
/// builds the tables of the codes again for each.
#[cfg(feature = "path-differential")]
pub(super) const EMPTY_FIXED: [u8; 5] = [0x02, 0x08, 0x20, 0x80, 0x00];
/// A stored DEFLATE block that holds nothing.
pub(super) const EMPTY_STORED: [u8; 5] = [0, 0, 0, 0xff, 0xff];
/// A deflated part whose stream begins with `octets` octets of empty blocks.
pub(super) fn part_after(name: &str, data: &[u8], blocks: [u8; 5], octets: usize) -> Part {
    let mut part = part(name, data, true);
    let blocks = blocks.repeat(octets / 5);
    part.sizes[0] += blocks.len();
    part.compressed = [blocks, part.compressed].concat();
    part
}
/// A DEFLATE stream as it is written, bit by bit.
#[cfg(feature = "path-differential")]
#[derive(Default)]
struct Bits {
    octets: Vec<u8>,
    held: usize,
}
#[cfg(feature = "path-differential")]
impl Bits {
    /// The `count` low bits of `value`, the lowest first.
    fn number(&mut self, value: usize, count: usize) {
        for bit in 0..count {
            if self.held == 0 {
                self.octets.push(0);
            }
            *self.octets.last_mut().unwrap() |= ((value >> bit & 1) as u8) << self.held;
            self.held = (self.held + 1) % 8;
        }
    }
    /// The code `value` of `count` bits, the highest first.
    fn code(&mut self, value: usize, count: usize) {
        (0..count)
            .rev()
            .for_each(|bit| self.number(value >> bit, 1));
    }
    /// A block that holds nothing, of its own codes, one for each of the 286
    /// lengths and literals and the 30 distances there are, nearly all of 14 or 15
    /// bits: such codes take the reader the longest to put in its tables.
    fn empty(&mut self) {
        // Symbols 0 to 279 share what 280 to 285, of 1 to 6 bits, leave, and
        // distances 0 to 19 what 20 to 29, of 1 to 10 bits, do.
        let long = |of: usize, fifteen: usize| {
            (0..of).map(move |n| 14 + usize::from(n * fifteen % of < fifteen))
        };
        let symbols: Vec<usize> = long(280, 48).chain(1..=6).collect();
        let distances = long(20, 8).chain(1..=10);
        self.number(0b100, 3);
        for (value, count) in [(29, 5), (29, 5), (15, 4)] {
            self.number(value, count);
        }
        // The bits of each length's own code: 14 has one, 15 two, 1 to 6 five
        // and 7 to 10 six.
        for bits in [0, 0, 0, 0, 6, 6, 6, 5, 6, 5, 0, 5, 0, 5, 0, 5, 1, 5, 2] {
            self.number(bits, 3);
        }
        for length in symbols.iter().copied().chain(distances) {
            match length {
                14 => self.code(0, 1),
                15 => self.code(0b10, 2),
                1..=6 => self.code(23 + length, 5),
                _ => self.code(53 + length, 6),
            }
        }
        // The end of the block, symbol 256: canonical codes count from the
        // shortest on, and by symbol within a length.
        let own = symbols[256];
        let of = |length| symbols.iter().filter(move |of| **of == length).count();
        let first = (1..own).fold(0, |code, length| (code + of(length)) << 1);
        let before = symbols[..256].iter().filter(|of| **of == own).count();
        self.code(first + before, own);
    }
    /// A block of codes of 8 and 9 bits for all 286 lengths and literals. It holds `zeros` zeros, the first a literal if `first`.
    fn block(&mut self, zeros: usize, first: bool) {
        self.number(0b100, 3);
        for (value, count) in [(29, 5), (29, 5), (8, 4)] {
            self.number(value, count);
        }
        // Lengths 8, 9, 5 and 4 are written in two bits, no other is used.
        for length in [0, 0, 0, 0, 2, 0, 2, 0, 0, 2, 0, 2] {
            self.number(length, 3);
        }
        (0..286).for_each(|symbol| self.code(3 - usize::from((30..256).contains(&symbol)), 2));
        (0..30).for_each(|distance| self.code(usize::from(distance >= 2), 2));
        // The codes of nine bits: 0 to 29 from 452 on, 256 to 285 from 482 on.
        if first {
            self.code(452, 9);
        }
        let mut left = zeros - usize::from(first);
        // Runs of one length or nearly, each of 227 to 257 octets.
        for runs in (1..=left.div_ceil(257)).rev() {
            let run = left.div_ceil(runs);
            assert!((227..258).contains(&run));
            self.code(482 + 28, 9);
            self.number(run - 227, 5);
            self.code(0, 4);
            left -= run;
        }
        self.code(482, 9);
    }
}
/// A deflated part of `octets` zeros, of as many blocks as APPX-018 allows,
/// each of the costliest codes.
#[cfg(feature = "path-differential")]
pub(super) fn part_of_most_blocks(name: &str, octets: usize) -> Part {
    let mut part = part(name, &vec![0; octets], true);
    part.compressed.clear();
    for (index, chunk) in part.data.chunks(65536).enumerate() {
        let mut bits = Bits::default();
        // Its share of the blocks, less the one that ends it on an octet, and
        // for the first the 16, less the last block of the stream.
        let blocks = chunk.len() / 1024 + if index == 0 { 15 } else { 0 } - 1;
        bits.block(chunk.len(), index == 0);
        (1..blocks).for_each(|_| bits.empty());
        bits.number(0, 3);
        part.sizes[index] = bits.octets.len() + 4;
        part.compressed.extend(bits.octets);
        part.compressed.extend([0, 0, 255, 255]);
    }
    part.compressed.extend([3, 0]);
    part
}
/// `data` deflated as [`part`] does, each 64 KiB of it after its share of the
/// costliest blocks that APPX-018 leaves.
#[cfg(feature = "path-differential")]
pub(super) fn part_after_most_blocks(name: &str, data: &[u8]) -> Part {
    let mut part = part(name, data, true);
    let written = core::mem::take(&mut part.compressed);
    let mut rest = &written[..];
    for (index, chunk) in data.chunks(65536).enumerate() {
        // Less the flush after them, the block of the data and its flush, and for
        // the first the last block of the stream.
        let blocks = chunk.len() / 1024 + if index == 0 { 15 } else { 0 };
        let mut bits = Bits::default();
        (3..blocks).for_each(|_| bits.empty());
        bits.number(0, 3);
        let (deflated, after) = rest.split_at(part.sizes[index]);
        rest = after;
        part.sizes[index] += bits.octets.len() + 4;
        part.compressed.extend(bits.octets);
        part.compressed.extend([0, 0, 255, 255]);
        part.compressed.extend(deflated);
    }
    part.compressed.extend(rest);
    part
}
fn word(b: &mut Vec<u8>, v: u16) {
    b.extend(v.to_le_bytes());
}
fn dword(b: &mut Vec<u8>, v: u32) {
    b.extend(v.to_le_bytes());
}
fn qword(b: &mut Vec<u8>, v: u64) {
    b.extend(v.to_le_bytes());
}
pub(super) fn zip(parts: &[Part], zip64: bool, descriptor: bool) -> (Vec<u8>, usize) {
    let mut b = Vec::new();
    let mut records = Vec::new();
    for p in parts {
        let offset = b.len();
        let crc = crc32fast::hash(&p.data) ^ u32::from(p.bad_crc);
        let flags = if descriptor { 8 } else { 0 };
        dword(&mut b, 0x04034b50);
        word(&mut b, if zip64 { 45 } else { 20 });
        word(&mut b, flags);
        word(&mut b, p.method);
        b.extend([0; 4]);
        dword(&mut b, if descriptor { 0 } else { crc });
        dword(
            &mut b,
            if descriptor {
                0
            } else {
                p.compressed.len() as u32
            },
        );
        dword(&mut b, if descriptor { 0 } else { p.data.len() as u32 });
        word(&mut b, p.name.len() as u16);
        word(&mut b, 0);
        b.extend(p.name.as_bytes());
        b.extend(&p.compressed);
        if descriptor {
            dword(&mut b, 0x08074b50);
            dword(&mut b, crc);
            dword(&mut b, p.compressed.len() as u32);
            dword(&mut b, p.data.len() as u32);
        }
        let mut c = Vec::new();
        dword(&mut c, 0x02014b50);
        word(&mut c, 45);
        word(&mut c, if zip64 { 45 } else { 20 });
        word(&mut c, flags);
        word(&mut c, p.method);
        c.extend([0; 4]);
        dword(&mut c, crc);
        dword(&mut c, p.compressed.len() as u32);
        dword(&mut c, p.data.len() as u32);
        word(&mut c, p.name.len() as u16);
        word(&mut c, p.extra.len() as u16);
        c.extend([0; 10]);
        dword(&mut c, offset as u32);
        c.extend(p.name.as_bytes());
        c.extend(&p.extra);
        records.extend(c);
    }
    let cd = b.len();
    b.extend(&records);
    if zip64 {
        let off = b.len();
        dword(&mut b, 0x06064b50);
        qword(&mut b, 44);
        word(&mut b, 45);
        word(&mut b, 45);
        b.extend([0; 8]);
        qword(&mut b, parts.len() as u64);
        qword(&mut b, parts.len() as u64);
        qword(&mut b, records.len() as u64);
        qword(&mut b, cd as u64);
        dword(&mut b, 0x07064b50);
        dword(&mut b, 0);
        qword(&mut b, off as u64);
        dword(&mut b, 1);
    }
    dword(&mut b, 0x06054b50);
    b.extend([0; 4]);
    word(&mut b, if zip64 { 65535 } else { parts.len() as u16 });
    word(&mut b, if zip64 { 65535 } else { parts.len() as u16 });
    dword(
        &mut b,
        if zip64 {
            u32::MAX
        } else {
            records.len() as u32
        },
    );
    dword(&mut b, if zip64 { u32::MAX } else { cd as u32 });
    word(&mut b, 0);
    (b, cd)
}
fn manifest(publisher: &str) -> String {
    format!(
        "<Package xmlns=\"http://schemas.microsoft.com/appx/manifest/foundation/windows10\"><Identity Name=\"rssig.test\" Publisher=\"{publisher}\" Version=\"1.0.0.0\" ProcessorArchitecture=\"neutral\"/></Package>"
    )
}
pub(super) fn block_map(parts: &[Part], hash: crypto::Hash, bundle: bool) -> String {
    let method = match hash {
        crypto::Hash::Sha256 => "http://www.w3.org/2001/04/xmlenc#sha256",
        crypto::Hash::Sha384 => "http://www.w3.org/2001/04/xmldsig-more#sha384",
        crypto::Hash::Sha512 => "http://www.w3.org/2001/04/xmlenc#sha512",
        _ => unreachable!(),
    };
    let mut s = format!(
        "<BlockMap xmlns=\"http://schemas.microsoft.com/appx/2010/blockmap\" HashMethod=\"{method}\">"
    );
    for p in parts {
        if [CT, BM, SIG, CI].contains(&p.name.as_str())
            || (bundle && [".appx", ".msix"].iter().any(|ext| p.name.ends_with(ext)))
        {
            continue;
        }
        s.push_str(&format!(
            "<File Name=\"{}\" Size=\"{}\" LfhSize=\"{}\">",
            p.name.replace('/', "\\"),
            p.data.len(),
            30 + p.name.len()
        ));
        for (i, b) in p.data.chunks(65536).enumerate() {
            s.push_str(&format!(
                "<Block Hash=\"{}\"{} />",
                Base64::encode_string(&hash.digest(b)),
                if p.method == 8 {
                    format!(" Size=\"{}\"", p.sizes[i])
                } else {
                    String::new()
                }
            ));
        }
        s.push_str("</File>");
    }
    s.push_str("</BlockMap>");
    s
}
pub(super) fn content(hash: crypto::Hash, bundle: &[u8], is_bundle: bool) -> Vec<u8> {
    let suffix = match hash {
        crypto::Hash::Sha256 => 1,
        crypto::Hash::Sha384 => 2,
        crypto::Hash::Sha512 => 3,
        _ => unreachable!(),
    };
    seq(&[
        seq(&[
            oid(&[43, 6, 1, 4, 1, 130, 55, 2, 1, 30]),
            seq(&[
                vec![2, 4, 1, 1, 0, 0],
                tlv(
                    4,
                    if is_bundle {
                        &[
                            0xb3, 0x58, 0x5f, 0x0f, 0xde, 0xaa, 0x9a, 0x4b, 0xa4, 0x34, 0x95, 0x74,
                            0x2d, 0x92, 0xec, 0xeb,
                        ]
                    } else {
                        &[
                            0x4b, 0xdf, 0xc5, 0x0a, 7, 0xce, 0xe2, 0x4d, 0xb7, 0x6e, 0x23, 0xc8,
                            0x39, 0xa0, 0x9f, 0xd1,
                        ]
                    },
                ),
                vec![2, 1, 0],
                vec![2, 1, 0],
                vec![2, 1, 0],
                vec![2, 1, 0],
                vec![2, 1, 0],
            ]),
        ]),
        seq(&[
            seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, suffix]), vec![5, 0]]),
            tlv(4, bundle),
        ]),
    ])
}
/// Every attribute keyword of the Publisher pattern in Microsoft's bundle
/// manifest schema (the Identity element), with its OID, the ASN.1 string
/// type the signer's subject carries it in, and a value. In subject (DER)
/// order; the manifest Publisher lists them in reverse.
const PUBLISHER_KEYWORDS: &[(&str, &str, u8, &str)] = &[
    ("CN", "2.5.4.3", 0x0c, "rssig keyword publisher"),
    ("SERIALNUMBER", "2.5.4.5", 0x13, "1234"),
    ("C", "2.5.4.6", 0x13, "CC"),
    ("L", "2.5.4.7", 0x0c, "rssig locality"),
    ("S", "2.5.4.8", 0x0c, "rssig state"),
    ("STREET", "2.5.4.9", 0x0c, "rssig street"),
    ("O", "2.5.4.10", 0x0c, "rssig organization"),
    ("OU", "2.5.4.11", 0x0c, "rssig unit"),
    ("T", "2.5.4.12", 0x0c, "rssig title"),
    ("Description", "2.5.4.13", 0x0c, "rssig description"),
    ("PostalCode", "2.5.4.17", 0x0c, "12345"),
    ("POBox", "2.5.4.18", 0x0c, "rssig box"),
    ("Phone", "2.5.4.20", 0x13, "555 0100"),
    ("X21Address", "2.5.4.24", 0x12, "1234567"),
    ("SN", "2.5.4.4", 0x0c, "rssig surname"),
    ("G", "2.5.4.42", 0x0c, "rssig given"),
    ("I", "2.5.4.43", 0x0c, "RT"),
    ("dnQualifier", "2.5.4.46", 0x13, "rssig qualifier"),
    (
        "E",
        "1.2.840.113549.1.9.1",
        0x16,
        "publisher@example.invalid",
    ),
    ("DC", "0.9.2342.19200300.100.1.25", 0x16, "invalid"),
    ("OID.2.5.4.97", "2.5.4.97", 0x0c, "VATCC-1234"),
];
/// The manifest Publisher naming [`PUBLISHER_KEYWORDS`], for the
/// `publisher-keyword` fault `variant`: each by keyword, except that a `2010`
/// variant spells the six attributes only the bundle schema has a keyword for
/// as `OID.<oid>`, as the Windows 8 schema requires, but for the one
/// `-2010-phone` or `-2010-postalcode` names. `-mismatch` gives `T` another
/// value than the signer's title, and `-empty` an empty one.
fn keyword_publisher(variant: &str) -> String {
    const BUNDLE_ONLY: &[&str] = &[
        "Description",
        "PostalCode",
        "POBox",
        "Phone",
        "X21Address",
        "dnQualifier",
    ];
    let by_keyword = match variant {
        "-2010-phone" => Some("Phone"),
        "-2010-postalcode" => Some("PostalCode"),
        _ => None,
    };
    PUBLISHER_KEYWORDS
        .iter()
        .rev()
        .map(|(keyword, oid, _, value)| {
            let value = match variant {
                v if v.contains("-mismatch") && *keyword == "T" => "rssig other title",
                "-empty" if *keyword == "T" => "",
                _ => value,
            };
            if BUNDLE_ONLY.contains(keyword)
                && variant.contains("2010")
                && by_keyword != Some(*keyword)
            {
                format!("OID.{oid}={value}")
            } else {
                format!("{keyword}={value}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}
/// An attribute of a signer subject: its OID, ASN.1 string tag and value.
type Attribute = (&'static str, u8, &'static str);
/// The subject of relic 02c54d58's sample `functest/packages/App1_1.0.3.0_x64.appx`
/// (not committed), with rssig's values: its attributes in its order, each in
/// the string type its signer carries it in. In subject (DER) order.
const RELIC_SUBJECT: &[&[Attribute]] = &[
    &[("2.5.4.3", 0x0c, "rssig relic publisher")],
    &[("2.5.4.5", 0x13, "1234")],
    &[("2.5.4.6", 0x13, "CC")],
    &[("2.5.4.7", 0x0c, "rssig locality")],
    &[("2.5.4.8", 0x0c, "rssig state")],
    &[("2.5.4.9", 0x0c, "rssig street")],
    &[("2.5.4.10", 0x0c, "rssig organization")],
    &[("2.5.4.11", 0x0c, "rssig unit")],
    &[("2.5.4.12", 0x0c, "rssig title")],
    &[("2.5.4.17", 0x0c, "12345")],
];
/// A subject whose values Windows quotes: one with `, `, one with leading and
/// trailing spaces, and one with `"`. In subject (DER) order.
const QUOTED_SUBJECT: &[&[Attribute]] = &[
    &[("2.5.4.10", 0x0c, "rssig, Inc.")],
    &[("2.5.4.11", 0x0c, " rssig unit ")],
    &[("2.5.4.3", 0x0c, "rssig \"quoted\" publisher")],
];
/// A subject with one multi-valued RDN, which Microsoft's Publisher grammar
/// cannot spell.
const MULTIVALUED_SUBJECT: &[&[Attribute]] = &[&[
    ("2.5.4.3", 0x0c, "rssig multi publisher"),
    ("2.5.4.10", 0x0c, "rssig organization"),
]];
/// The Publisher Windows writes for `rdns`, as the Windows 8 package schema's
/// Identity page describes it, and as relic 02c54d58 formats it for these
/// values (`lib/x509tools/names.go:107-115,163-177`; relic also quotes `'`
/// and takes only a space as edge white space): the RDNs last first, joined by
/// a comma and a space, each value quoted, with `""` for a quote, when it
/// has leading or trailing white space or one of `,+="<>#;` or a newline.
/// Single-valued RDNs and the keywords of [`PUBLISHER_KEYWORDS`] only.
fn windows_publisher(rdns: &[&[Attribute]]) -> String {
    rdns.iter()
        .rev()
        .map(|rdn| {
            let [(oid, _, value)] = rdn else {
                panic!("multi-valued RDN")
            };
            let (keyword, ..) = PUBLISHER_KEYWORDS
                .iter()
                .find(|(_, o, ..)| o == oid)
                .unwrap();
            let quote = value.starts_with(char::is_whitespace)
                || value.ends_with(char::is_whitespace)
                || value.contains([',', '+', '=', '"', '\n', '<', '>', '#', ';']);
            if quote {
                format!("{keyword}=\"{}\"", value.replace('"', "\"\""))
            } else {
                format!("{keyword}={value}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}
/// The test publisher's key under `rdns`, issued by the test root as
/// certificate `serial`. Each RDN's attributes are sorted as DER sorts a SET
/// OF.
fn subject_identity(serial: u32, rdns: &[&[Attribute]]) -> Identity {
    let id = identity();
    let subject = seq(&rdns
        .iter()
        .map(|rdn| {
            let mut set: Vec<Vec<u8>> = rdn
                .iter()
                .map(|(dotted, tag, value)| {
                    seq(&[
                        ::der::asn1::ObjectIdentifier::new_unwrap(dotted)
                            .to_der()
                            .unwrap(),
                        tlv(*tag, value.as_bytes()),
                    ])
                })
                .collect();
            set.sort();
            tlv(0x31, &set.concat())
        })
        .collect::<Vec<_>>());
    leaf_identity(id, serial, &subject)
}
/// The test publisher's key under a subject holding every
/// [`PUBLISHER_KEYWORDS`] attribute, issued by the test root.
fn keyword_identity() -> &'static Identity {
    static ID: OnceLock<Identity> = OnceLock::new();
    ID.get_or_init(|| {
        let id = identity();
        let subject = seq(&PUBLISHER_KEYWORDS
            .iter()
            .map(|(_, dotted, tag, value)| {
                tlv(
                    0x31,
                    &seq(&[
                        ::der::asn1::ObjectIdentifier::new_unwrap(dotted)
                            .to_der()
                            .unwrap(),
                        tlv(*tag, value.as_bytes()),
                    ]),
                )
            })
            .collect::<Vec<_>>());
        leaf_identity(id, 70, &subject)
    })
}
/// The test publisher's key and root under the DER `subject`, as leaf
/// certificate `serial` with the code-signing EKU.
fn leaf_identity(id: &Identity, serial: u32, subject: &[u8]) -> Identity {
    leaf_identity_with(id, serial, subject, true)
}
/// The test publisher's key, subject and root as leaf certificate 74 without
/// an extKeyUsage (PATH-007: MSIX/AppX rejects such a signer).
fn no_eku_identity() -> Identity {
    let id = identity();
    let subject = id.cert.tbs_certificate.subject.to_der().unwrap();
    leaf_identity_with(id, 74, &subject, false)
}
/// [`leaf_identity`], with the code-signing EKU only if `code_signing`.
fn leaf_identity_with(id: &Identity, serial: u32, subject: &[u8], code_signing: bool) -> Identity {
    let validity = Validity {
        not_before: tm(NOW - 10000),
        not_after: tm(NOW + 10000),
    };
    let mut builder = CertificateBuilder::new(
        Profile::Leaf {
            issuer: id.root.tbs_certificate.subject.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        },
        SerialNumber::from(serial),
        validity,
        <Name as ::der::Decode>::from_der(subject).unwrap(),
        id.cert.tbs_certificate.subject_public_key_info.clone(),
        &id.root_key,
    )
    .unwrap();
    if code_signing {
        builder
            .add_extension(&ExtendedKeyUsage(vec![
                ::der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3"),
            ]))
            .unwrap();
    }
    Identity {
        key: id.key.clone(),
        cert: builder.build::<p256::ecdsa::DerSignature>().unwrap(),
        root_key: id.root_key.clone(),
        root: id.root.clone(),
    }
}
/// The manifest Publisher and its signer for the `publisher-` faults that
/// read a Publisher in Microsoft's grammar or one it forbids
/// (APPX-004, APPX-005), the signer `None` for the test publisher. `None`
/// for any other fault.
fn grammar_publisher(fault: &str) -> Option<(String, Option<Identity>)> {
    let relic = || Some(subject_identity(71, RELIC_SUBJECT));
    let quoted = || Some(subject_identity(72, QUOTED_SUBJECT));
    Some(match fault {
        "publisher-relic" => (windows_publisher(RELIC_SUBJECT), relic()),
        // As `publisher-relic`, but joined by a bare comma.
        "publisher-bare-comma" => (windows_publisher(RELIC_SUBJECT).replace(", ", ","), relic()),
        "publisher-quoted" => (windows_publisher(QUOTED_SUBJECT), quoted()),
        "publisher-quoted-mismatch" => (
            windows_publisher(QUOTED_SUBJECT).replace("rssig, Inc.", "rssig, Ltd."),
            quoted(),
        ),
        // The quoted subject in RFC 4514 escapes, as x509-cert reads it.
        "publisher-escape" => (
            "CN=rssig \\\"quoted\\\" publisher,OU=\\ rssig unit\\ ,O=rssig\\, Inc.".into(),
            quoted(),
        ),
        "publisher-multivalued" => (
            "CN=rssig multi publisher+O=rssig organization".into(),
            Some(subject_identity(73, MULTIVALUED_SUBJECT)),
        ),
        "publisher-lowercase" => ("cn=rssig test publisher".into(), None),
        // An `OID.` arc `const-oid` encodes but cannot read back.
        "publisher-oid-overflow" => (
            "OID.2.25.4294967295=rssig, CN=rssig test publisher".into(),
            None,
        ),
        _ => return None,
    })
}
/// `s` as XML attribute text.
fn xml_attribute(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;")
        .replace('\t', "&#9;")
        .replace('\n', "&#10;")
        .replace('\r', "&#13;")
}
/// APPX-015's fixtures: what the root of the manifest declares and what the
/// manifest holds besides, for the package faults `xml-…`, the good ones at
/// the limit and the `-over` ones past it.
fn xml_filling(fault: &str) -> Option<(String, String)> {
    let attributes = |count| format!("<x{}/>", xml_shapes::attributes("", count));
    // Elements that declare one namespace each.
    let declaring = || "<x xmlns:z=\"u\"/>".repeat(200);
    let pairs = |count| "<x a:n=\"\" b:n=\"\"/>".repeat(count);
    Some(match fault {
        "xml-attributes" => (String::new(), attributes(XML_ATTRIBUTES)),
        "xml-attributes-over" => (String::new(), attributes(XML_ATTRIBUTES + 1)),
        "xml-namespaces" => (xml_shapes::namespaces(XML_NAMESPACES), declaring()),
        "xml-namespaces-over" => (xml_shapes::namespaces(XML_NAMESPACES + 1), declaring()),
        "xml-long-names" => (xml_shapes::long_names(32_000), pairs(XML_PAIRS)),
        "xml-long-names-over" => (xml_shapes::long_names(32_000), pairs(XML_PAIRS + 1)),
        _ => return None,
    })
}
/// The most attributes, namespaces and pairs of attributes [`xml_filling`]
/// may put in the manifest.
const XML_ATTRIBUTES: usize = 876;
const XML_NAMESPACES: usize = 102;
const XML_PAIRS: usize = 2_856;
/// The most `<` and `=` together of a part (APPX-017).
const XML_SLOTS: usize = 4_194_304;
/// The text of `xml` with `declared` in its root's tag, which `root` names
/// and has attributes, and `elements` before its end.
pub(super) fn filled_xml(xml: &[u8], root: &str, declared: &str, elements: &str) -> String {
    let (start, end) = (format!("<{root} "), format!("</{root}>"));
    let text = core::str::from_utf8(xml).unwrap();
    assert!(text.contains(&start) && text.contains(&end));
    text.replacen(&start, &format!("<{root}{declared} "), 1)
        .replace(&end, &format!("{elements}{end}"))
}
/// A signed package whose part `name`, of the root `root`, is filled as
/// [`filled_xml`] says.
pub(super) fn filled_package(name: &str, root: &str, declared: &str, elements: &str) -> Vec<u8> {
    let hash = crypto::Hash::Sha256;
    let mut p = parts("", hash);
    let fill = |p: &mut Vec<Part>| {
        let one = p.iter_mut().find(|part| part.name == name).unwrap();
        let text = filled_xml(&one.data, root, declared, elements);
        *one = part(name, text.as_bytes(), true);
    };
    fill(&mut p);
    // The block map holds the manifest's hashes.
    if name != BM {
        let map = block_map(&p, hash, false);
        *p.iter_mut().find(|part| part.name == BM).unwrap() = part(BM, map.as_bytes(), true);
    }
    bundle_report_figures::finish(p, false, &|content| signed_with(hash, content)).0
}
pub(super) fn parts(fault: &str, hash: crypto::Hash) -> Vec<Part> {
    let keywords;
    let publisher = if let Some((publisher, _)) = grammar_publisher(fault) {
        keywords = publisher;
        &keywords
    } else if fault == "publisher" {
        "CN=other publisher"
    } else if fault == "external" {
        "CN=rssig independent MSI test signer"
    } else if let Some(rest) = fault.strip_prefix("publisher-keyword") {
        keywords = keyword_publisher(rest);
        &keywords
    } else if fault == "publisher-hex" {
        // The test publisher's CN as RFC 4514 hex DER (a UTF8String).
        let cn = "rssig test publisher";
        let hex: String = cn.bytes().map(|b| format!("{b:02x}")).collect();
        keywords = format!("CN=#0c{:02x}{hex}", cn.len());
        &keywords
    } else if fault == "publisher-oid-keyword" {
        "OID.2.5.4.3=rssig test publisher"
    } else if fault == "publisher-trailing-escape" {
        // An unfinished RFC 4514 escape, which such a reader drops.
        "CN=rssig test publisher\\"
    } else {
        "CN=rssig test publisher"
    };
    let payload = if fault == "multi" {
        vec![0x61; 70001]
    } else if fault == "empty" {
        vec![]
    } else {
        b"test".to_vec()
    };
    let mut p = vec![
        part(
            "data.bin",
            &payload,
            fault == "deflate" || fault == "multi" || fault == "compressed-size",
        ),
        part(
            MANIFEST,
            manifest(&xml_attribute(publisher))
                .replace(
                    "http://schemas.microsoft.com/appx/manifest/foundation/windows10",
                    if fault.contains("-2010") {
                        "http://schemas.microsoft.com/appx/2010/manifest"
                    } else {
                        "http://schemas.microsoft.com/appx/manifest/foundation/windows10"
                    },
                )
                .replace(
                    "rssig.test",
                    if fault == "other-name" {
                        "other.test"
                    } else {
                        "rssig.test"
                    },
                )
                .replace("ProcessorArchitecture=\"neutral\"", match fault { "x64" => "ProcessorArchitecture=\"x64\"", "arm64" => "ProcessorArchitecture=\"arm64\"", "no-architecture" => "", _ => "ProcessorArchitecture=\"neutral\"" })
                .replace("/></Package>", if ["resource", "resource-boolean"].contains(&fault) { " ResourceId=\"en-us\"/><Properties><ResourcePackage>true</ResourcePackage></Properties></Package>" } else { "/></Package>" })
                .replace("<ResourcePackage>true</ResourcePackage>", if fault == "resource-boolean" { "<ResourcePackage>true<!--split-->false</ResourcePackage>" } else { "<ResourcePackage>true</ResourcePackage>" })
                .as_bytes(),
            false,
        ),
    ];
    if let Some((declared, elements)) = xml_filling(fault) {
        let text = filled_xml(&p[1].data, "Package", &declared, &elements);
        p[1] = part(MANIFEST, text.as_bytes(), true);
    }
    // APPX-017: a comment of `=`, as many as the limit leaves the manifest, or
    // one more.
    if let Some(over) = ["markup", "markup-over"].iter().position(|of| fault == *of) {
        let own = p[1].data.iter().filter(|octet| b"<=".contains(octet));
        let filler = "=".repeat(XML_SLOTS - own.count() - 1 + over);
        let text = filled_xml(&p[1].data, "Package", "", &format!("<!--{filler}-->"));
        p[1] = part(MANIFEST, text.as_bytes(), true);
    }
    // APPX-018: as many DEFLATE blocks as the limit leaves the payload, or one
    // more. The encoder writes three: the data, its flush and the end.
    if let Some(over) = ["deflate-blocks", "deflate-blocks-over"]
        .iter()
        .position(|of| fault == *of)
    {
        let octets = (13 + over) * EMPTY_STORED.len();
        p[0] = part_after("data.bin", &payload, EMPTY_STORED, octets);
    }
    if fault == "catalog" {
        p.push(part(
            CI,
            b"opaque test catalog bytes, not an individually verified catalog",
            false,
        ));
    }
    if fault == "bundle" {
        p.push(part(
            "AppxMetadata/AppxBundleManifest.xml",
            b"<Bundle />",
            false,
        ));
    }
    let mut map = block_map(&p, hash, false);
    if fault == "compressed-size" {
        let block = map.find("<Block Hash=").unwrap();
        let start = block + map[block..].find(" Size=\"").unwrap() + 7;
        let end = start + map[start..].find('"').unwrap();
        let value: usize = map[start..end].parse().unwrap();
        map.replace_range(start..end, &(value + 1).to_string());
    }
    if fault == "block-hash" {
        let start = map.find("Hash=\"").unwrap() + 6;
        map.replace_range(
            start..start + 1,
            if &map[start..start + 1] == "A" {
                "B"
            } else {
                "A"
            },
        );
    }
    if fault == "block-missing" {
        let start = map.find("<File").unwrap();
        let end = map[start..].find("</File>").unwrap() + start + 7;
        map.replace_range(start..end, "");
    }
    if fault == "block-extra" {
        map = map.replace(
            "</BlockMap>",
            "<File Name=\"extra.bin\" Size=\"0\" LfhSize=\"39\"/></BlockMap>",
        );
    }
    if fault == "lfh" {
        map = map.replacen("LfhSize=\"38\"", "LfhSize=\"39\"", 1);
    }
    if fault == "dtd" {
        map = format!("<!DOCTYPE BlockMap [<!ENTITY x 'x'>]>{map}");
    }
    if fault == "namespace" {
        map = map.replace("appx/2010/blockmap", "appx/2099/blockmap");
    }
    if fault == "block-algorithm" {
        map = map.replace("xmlenc#sha256", "xmlenc#sha1");
    }
    p.push(part(BM, map.as_bytes(), false));
    let ct = if fault == "content-types" {
        CONTENT_TYPES.replace(
            "application/vnd.ms-appx.signature",
            "application/not-signature",
        )
    } else {
        CONTENT_TYPES.into()
    };
    p.push(part(CT, ct.as_bytes(), false));
    p
}
pub(super) fn package(out: &Generated, fault: &str, hash: crypto::Hash) -> Vec<u8> {
    let mut p = parts(fault, hash);
    let z64 = fault == "zip64";
    let dd = fault == "descriptor";
    let (unsigned, cd) = zip(&p, z64, dd);
    let mut bundle = b"APPX".to_vec();
    for (tag, bytes) in [
        (b"AXPC", &unsigned[..cd]),
        (b"AXCD", &unsigned[cd..]),
        (
            b"AXCT",
            p.iter().find(|p| p.name == CT).unwrap().data.as_slice(),
        ),
        (
            b"AXBM",
            p.iter().find(|p| p.name == BM).unwrap().data.as_slice(),
        ),
    ] {
        bundle.extend(tag);
        bundle.extend(hash.digest(bytes));
    }
    if let Some(c) = p.iter().find(|p| p.name == CI) {
        bundle.extend(b"AXCI");
        bundle.extend(hash.digest(&c.data));
    }
    if fault.starts_with("digest-") {
        let index = match fault {
            "digest-AXPC" => 0,
            "digest-AXCD" => 1,
            "digest-AXCT" => 2,
            _ => 3,
        };
        bundle[8 + index * (4 + hash.digest(b"").len())] ^= 1;
    }
    let content = content(hash, &bundle, false);
    let mut cms = if let Some(cms) = signature_policy::appx_cms(fault, &content)
        .or_else(|| signed_data_version::appx_cms(out, fault, &content))
    {
        cms
    } else if ["nested", "rfc3161", "countersignature", "timestamp-imprint"].contains(&fault) {
        let name = match fault {
            "nested" => "good-nested.exe",
            "rfc3161" => "good-rfc3161.exe",
            "countersignature" => "good-countersignature.exe",
            _ => "bad-timestamp-imprint.exe",
        };
        let b = out.read(name);
        let pe = pe::Pe::parse(&b).unwrap();
        msi_fixtures::convert_cms(pe.certificate().unwrap(), &content)
    } else {
        let grammar = grammar_publisher(fault).and_then(|(_, id)| id);
        let no_eku = (fault == "signer-no-eku").then(no_eku_identity);
        let id = if let Some(id) = grammar.as_ref().or(no_eku.as_ref()) {
            Some(id)
        } else if fault.starts_with("publisher-keyword") {
            Some(keyword_identity())
        } else {
            None
        };
        if let Some(id) = id {
            let si = signer_info(
                id,
                der::one(&content, 0x30).unwrap().body,
                Some(cms::INDIRECT),
                vec![],
                vec![],
            );
            signed_data(id, content, cms::INDIRECT, si)
        } else {
            // CMS-018: the signer digests with the content's algorithm.
            signed_with(hash, content)
        }
    };
    if fault == "cms-signature" {
        *cms.last_mut().unwrap() ^= 1;
    }
    if fault == "cms-trailing" {
        cms.push(0);
    }
    let mut sig = if fault == "pkcx" {
        b"BAD!".to_vec()
    } else {
        b"PKCX".to_vec()
    };
    sig.extend(cms);
    p.push(part(SIG, &sig, false));
    if fault == "signature-order" {
        let sig = p.pop().unwrap();
        p.insert(0, sig);
    }
    if fault == "duplicate" {
        p.insert(0, p[0].clone());
    }
    if fault == "path" {
        p[0].name = "../data.bin".into();
    }
    zip(&p, z64, dd).0
}

pub(super) fn bundle(out: &Generated, fault: &str, hash: crypto::Hash) -> Vec<u8> {
    let mut child = match fault {
        // A child signed as the `policy-` package fault after the prefix.
        f if f.starts_with("policy-child-") => {
            package(out, &f.replacen("policy-child-", "policy-", 1), hash)
        }
        // CMS-010: a member signed as the `cms-010-` package fault after the
        // prefix.
        f if f.starts_with("cms-010-child-") => {
            package(out, &f.replacen("cms-010-child-", "cms-010-", 1), hash)
        }
        // POLICY-002: a bundle and a member whose only certificate verified
        // on both sides is the bundle's nested signer, the test publisher's
        // second certificate (B); the test publisher (A) signs on both sides
        // but fails in the bundle (`policy-shared-nested`), or B signs the
        // member alone (`policy-good-other-nested`, `policy-embeds-other`).
        "policy-shared-nested" => package(out, "policy-good-other-nested", hash),
        "policy-good-other-nested" | "policy-embeds-other" => {
            package(out, "policy-other-alone", hash)
        }
        // CMS-017: B's SignerInfo alone signs the bundle, as in
        // `policy-bundle-two-signers` but over a member B signs, so the two
        // sides bind (`-beside-a` keeps A's member and does not bind).
        "policy-bundle-alone-other" => package(out, "policy-other-alone", hash),
        "rfc3161" | "countersignature" => package(out, fault, hash),
        "child-timestamp" => package(out, "timestamp-imprint", hash),
        "child-signature" => package(out, "cms-signature", hash),
        "child-unsigned" => zip(&parts("", hash), false, false).0,
        "external" | "different-signer" => out.committed("appx-independent-jsign.msix"),
        "nested-bundle" => bundle(out, "", hash),
        "name" => package(out, "other-name", hash),
        "resource" | "resource-id" | "resource-type" => package(out, "resource", hash),
        "resource-boolean" => package(out, "resource-boolean", hash),
        "architecture-default" | "multi" => package(out, "x64", hash),
        f if f.starts_with("publisher-keyword") => package(out, "publisher-keywords", hash),
        // APPX-015: a member whose manifest is over the limit.
        "xml-member" => package(out, "xml-namespaces-over", hash),
        _ => package(out, "", hash),
    };
    if fault == "child-digest" {
        child[38] ^= 1;
    }
    // One ZIP's own limit, which the bundle's directory then takes past it.
    if fault == "declared-over-256-mib" {
        child = declaring(&child, 256 << 20);
    }
    let filename = if fault == "multi" {
        "x64.appx"
    } else {
        "neutral.appx"
    };
    let offset = 30 + filename.len() + usize::from(fault == "offset");
    let size = child.len() + usize::from(fault == "size");
    let keywords;
    let publisher = if fault == "external" {
        "CN=rssig independent MSI test signer"
    } else if fault == "publisher" {
        "CN=other publisher"
    } else if let Some(rest) = fault.strip_prefix("publisher-keyword") {
        keywords = keyword_publisher(rest);
        &keywords
    } else {
        "CN=rssig test publisher"
    };
    let architecture = if ["architecture", "multi"].contains(&fault) {
        "x64"
    } else {
        "neutral"
    };
    let version = if fault == "version" {
        "2.0.0.0"
    } else {
        "1.0.0.0"
    };
    let mut entry = format!(
        "<Package Type=\"application\" Version=\"{version}\" Architecture=\"{architecture}\" FileName=\"{filename}\" Offset=\"{offset}\" Size=\"{size}\"/>"
    );
    if ["resource", "resource-id", "resource-boolean"].contains(&fault) {
        entry = entry.replace(
            "Type=\"application\"",
            "Type=\"resource\" ResourceId=\"en-us\"",
        );
    }
    if fault == "resource-id" {
        entry = entry.replace("ResourceId=\"en-us\"", "ResourceId=\"fr-fr\"");
    }
    if ["architecture-default", "no-architecture"].contains(&fault) {
        entry = entry.replace(" Architecture=\"neutral\"", "");
    }
    if fault == "package-child" {
        entry = entry.replace("/>", "><Unknown/></Package>");
    }
    if fault == "schema5" {
        entry = entry.replace("/>", "><Resources><Resource Language=\"en-us\"/></Resources><b4:Dependencies><b4:TargetDeviceFamily Name=\"Windows.Desktop\" MinVersion=\"10.0.17763.0\" MaxVersionTested=\"10.0.22000.1\"/></b4:Dependencies></Package>");
    }
    let mut entries = entry.clone();
    if fault == "duplicate" {
        entries.push_str(&entry);
    }
    if fault == "empty" {
        entries.clear();
    }
    if fault == "missing" {
        entries = entries.replace(filename, "missing.appx");
    }
    if fault == "stub" {
        entries = entries.replace("Type=", "IsStub=\"true\" Type=");
    }
    if fault == "flat" {
        entries = entries.replace(&format!("Offset=\"{offset}\""), "Offset=\"0\"");
    }
    let mut p = vec![part(filename, &child, fault == "compressed")];
    if fault == "child-crc" {
        p[0].bad_crc = true;
    }
    if fault == "orphan-other" {
        p.push(part("orphan.bin", b"extra", false));
    }
    if fault == "orphan" {
        p.push(part("orphan.appx", &child, false));
    }
    if fault == "multi" {
        let name = "arm64.msix";
        let second = package(out, "arm64", hash);
        let offset = 30 + filename.len() + child.len() + 30 + name.len();
        entries.push_str(&format!("<Package Type=\"application\" Version=\"1.0.0.0\" Architecture=\"arm64\" FileName=\"{name}\" Offset=\"{offset}\" Size=\"{}\"/>",second.len()));
        p.push(part(name, &second, false));
    }
    // LIMIT-003: the one package under 63 more names, so the signatures of
    // the bundle and its first 63 members are 64 reports and the 64th member's
    // is refused; with 62 more names (`containers-63`), the bundle verifies.
    // APPX-007: one identity under two names, of an application package
    // (`same-identity`) and, beside an application package, of a resource
    // package (`same-resource`).
    let members = match fault {
        "containers" => 64,
        "containers-63" => 63,
        "same-identity" => 2,
        "same-resource" => 3,
        _ => 1,
    };
    if members > 1 {
        let mut end = 30 + filename.len() + child.len();
        let (member, kind) = if fault == "same-resource" {
            let kind = "Type=\"resource\" ResourceId=\"en-us\"";
            (package(out, "resource", hash), kind)
        } else {
            (child.clone(), "Type=\"application\"")
        };
        for index in 1..members {
            let name = format!("p{index:02}.appx");
            let offset = end + 30 + name.len();
            entries.push_str(&format!("<Package {kind} Version=\"1.0.0.0\" Architecture=\"neutral\" FileName=\"{name}\" Offset=\"{offset}\" Size=\"{}\"/>", member.len()));
            p.push(part(&name, &member, false));
            end = offset + member.len();
        }
    }
    let mut manifest = format!(
        "<Bundle xmlns=\"http://schemas.microsoft.com/appx/2013/bundle\" SchemaVersion=\"1.0\"><Identity Name=\"rssig.test\" Publisher=\"{}\" Version=\"1.0.0.0\"/><Packages>{entries}</Packages></Bundle>",
        xml_attribute(publisher)
    );
    if fault == "namespace" {
        manifest = manifest.replace("appx/2013/bundle", "appx/2099/bundle");
    }
    if fault == "unknown" {
        manifest = manifest.replace("</Bundle>", "<Unknown/></Bundle>");
    }
    if fault == "schema5" {
        manifest = manifest.replace("SchemaVersion=\"1.0\"", "SchemaVersion=\"5.0\" IgnorableNamespaces=\"b4\" xmlns:b4=\"http://schemas.microsoft.com/appx/2018/bundle\"");
    }
    // APPX-015: the bundle's own manifest is over the limit, by namespaces
    // as in a package's, on elements a bundle may hold.
    if fault == "xml-manifest" {
        let resources = "<Resource xmlns:z=\"u\"/>".repeat(200);
        manifest = filled_xml(
            manifest.as_bytes(),
            "Bundle",
            &xml_shapes::namespaces(XML_NAMESPACES + 2),
            "",
        )
        .replace(
            "/></Packages>",
            &format!("><Resources>{resources}</Resources></Package></Packages>"),
        );
    }
    p.push(part(BUNDLE_MANIFEST, manifest.as_bytes(), false));
    let mut map = block_map(&p, hash, true);
    if fault == "block-hash" {
        let at = map.find("Hash=\"").unwrap() + 6;
        map.replace_range(at..at + 1, if &map[at..at + 1] == "A" { "B" } else { "A" });
    }
    p.push(part(BM, map.as_bytes(), false));
    let mut ct = format!(
        "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"appx\" ContentType=\"application/vnd.ms-appx\"/><Default Extension=\"msix\" ContentType=\"application/vnd.ms-appx\"/><Default Extension=\"xml\" ContentType=\"application/vnd.ms-appx.manifest+xml\"/><Override PartName=\"/{BUNDLE_MANIFEST}\" ContentType=\"application/vnd.ms-appx.bundlemanifest+xml\"/><Override PartName=\"/AppxBlockMap.xml\" ContentType=\"application/vnd.ms-appx.blockmap+xml\"/><Override PartName=\"/AppxSignature.p7x\" ContentType=\"application/vnd.ms-appx.signature\"/></Types>"
    );
    if fault == "content-types" {
        ct = ct.replace(
            "application/vnd.ms-appx.bundlemanifest+xml",
            "application/other",
        );
    }
    if fault == "package-ctype" {
        ct = ct.replace(
            "ContentType=\"application/vnd.ms-appx\"",
            "ContentType=\"application/other\"",
        );
    }
    if fault == "orphan-other" {
        ct = ct.replace(
            "</Types>",
            "<Default Extension=\"bin\" ContentType=\"application/octet-stream\"/></Types>",
        );
    }
    p.push(part(CT, ct.as_bytes(), false));
    let zip64 = fault == "zip64";
    let descriptor = fault == "descriptor";
    // Streaming descriptors add 16 bytes before the second file. The package
    // data offset itself remains unchanged for the one-package fixture.
    let (unsigned, cd) = zip(&p, zip64, descriptor);
    if fault == "external" {
        return unsigned;
    }
    let mut digest_bundle = b"APPX".to_vec();
    for (tag, bytes) in [
        (b"AXPC", &unsigned[..cd]),
        (b"AXCD", &unsigned[cd..]),
        (
            b"AXCT",
            p.iter().find(|p| p.name == CT).unwrap().data.as_slice(),
        ),
        (
            b"AXBM",
            p.iter().find(|p| p.name == BM).unwrap().data.as_slice(),
        ),
    ] {
        digest_bundle.extend(tag);
        digest_bundle.extend(hash.digest(bytes));
    }
    let signed_content = content(hash, &digest_bundle, fault != "sip");
    let cms = if let Some(cms) = signature_policy::appx_cms(fault, &signed_content)
        .or_else(|| signed_data_version::appx_cms(out, fault, &signed_content))
    {
        cms
    } else if ["rfc3161", "countersignature"].contains(&fault) {
        let name = if fault == "rfc3161" {
            "good-rfc3161.exe"
        } else {
            "good-countersignature.exe"
        };
        let bytes = out.read(name);
        let pe = pe::Pe::parse(&bytes).unwrap();
        msi_fixtures::convert_cms(pe.certificate().unwrap(), &signed_content)
    } else if let Some(over) = signature_filler(fault) {
        filled_cms(&signed_content, &child, over)
    } else if fault.starts_with("publisher-keyword") {
        let id = keyword_identity();
        let si = signer_info(
            id,
            der::one(&signed_content, 0x30).unwrap().body,
            Some(cms::INDIRECT),
            vec![],
            vec![],
        );
        signed_data(id, signed_content, cms::INDIRECT, si)
    } else {
        // CMS-018: the signer digests with the content's algorithm.
        signed_with(hash, signed_content)
    };
    let mut signature = b"PKCX".to_vec();
    signature.extend(cms);
    let compressed = signature_filler(fault).is_some();
    p.push(part(SIG, &signature, compressed));
    zip(&p, zip64, descriptor).0
}
fn u32_at(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

/// Write `value` in a ZIP entry's local header, at `local`, and in its
/// directory record, at `central`. Every record keeps its length.
pub(crate) fn set(zip: &mut [u8], name: &str, local: usize, central: usize, value: usize) {
    let value = u32::try_from(value).unwrap().to_le_bytes();
    let mut at = u32_at(zip, zip.len() - 6);
    while &zip[at + 46..at + 46 + name.len()] != name.as_bytes() {
        let lengths = &zip[at + 28..at + 32];
        at += 46
            + usize::from(u16::from_le_bytes([lengths[0], lengths[1]]))
            + usize::from(u16::from_le_bytes([lengths[2], lengths[3]]));
    }
    let header = u32_at(zip, at + 42);
    zip[header + local..header + local + 4].copy_from_slice(&value);
    zip[at + central..at + central + 4].copy_from_slice(&value);
}

/// `package` with its unsigned directory declaring `total` uncompressed
/// bytes; its parts are left as they are, so none can be read.
pub(crate) fn declaring(package: &[u8], total: usize) -> Vec<u8> {
    let mut out = package.to_vec();
    let mut rest = total
        - crate::appx::Appx::parse(package)
            .unwrap()
            .parts()
            .last()
            .unwrap()
            .uncompressed_size();
    for name in [
        "data.bin",
        "AppxManifest.xml",
        "AppxBlockMap.xml",
        "[Content_Types].xml",
    ] {
        let size = rest.min(64 << 20);
        set(&mut out, name, 22, 24, size);
        rest -= size;
    }
    assert_eq!(rest, 0);
    out
}
/// APPX-014's fixtures: how many octets past 4 MiB the signature parts of the
/// bundle `fault` and its package expand to together.
fn signature_filler(fault: &str) -> Option<usize> {
    match fault {
        "signatures-4-mib" => Some(0),
        "signatures-over-4-mib" => Some(1),
        _ => None,
    }
}
/// APPX-014: one signature part expands to at most 4 MiB, its `PKCX` header
/// included, stored compressed or not. The part here is a header and zeros,
/// which parsing a package does not look into.
#[test]
fn a_signature_part_expands_to_at_most_4_mib() {
    use crate::parse::{Appx, ErrorKind};
    const PART: usize = 4 * 1024 * 1024;
    let with_part_of = |octets: usize, compressed: bool| {
        let mut blob = b"PKCX".to_vec();
        blob.resize(octets, 0);
        let mut p = parts("", crypto::Hash::Sha256);
        p.push(part(SIG, &blob, compressed));
        zip(&p, false, false).0
    };
    for compressed in [false, true] {
        let file = with_part_of(PART, compressed);
        assert_eq!(Appx::parse(&file).unwrap().signature().len(), PART - 4);
        let file = with_part_of(PART + 1, compressed);
        let error = Appx::parse(&file).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::InvalidAppx);
        assert_eq!(
            format!("{error:#}"),
            "invalid MSIX/AppX package: ZIP entry exceeds size limit: AppxSignature.p7x"
        );
    }
}
/// APPX-014: `verify_appx` gives a bundle the cap itself, 4 MiB, inclusive:
/// the tests of the check in `engine/src/verify/appx.rs` choose their own.
#[test]
fn a_bundle_is_verified_under_the_4_mib_signature_cap() {
    let verify = |file: &[u8]| {
        let options = crate::verify::VerifyOptions::integrity_only(NOW);
        crate::verify::verify_appx(file, &options)
    };
    let good =
        include_bytes!("../../../tests/fixtures/good-appxbundle-signatures-4-mib.msixbundle");
    verify(good).unwrap();
    let bad =
        include_bytes!("../../../tests/fixtures/bad-appxbundle-signatures-over-4-mib.msixbundle");
    let error = verify(bad).unwrap_err().into_error();
    assert_eq!(error.code, crate::domain::ErrorCode::InvalidAppx);
    assert_eq!(error.message, "bundle packages' total signature size limit");
}
/// The test publisher's signature of the bundle's `content`, filled by an
/// unsigned attribute of zeros, which no report lists, until it and the
/// signature of `child` are parts of 4 MiB and `over` octets together.
fn filled_cms(content: &[u8], child: &[u8], over: usize) -> Vec<u8> {
    const TOTAL: usize = 4 * 1024 * 1024;
    let id = identity();
    let filled = |octets: usize| {
        // 1.3.6.1.4.1.99999.50
        let filler = attr(
            &[43, 6, 1, 4, 1, 134, 141, 31, 50],
            tlv(4, &vec![0; octets]),
        );
        let body = der::one(content, 0x30).unwrap().body;
        let si = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![filler]);
        signed_data(id, content.to_vec(), cms::INDIRECT, si)
    };
    let package = crate::parse::Appx::parse(child).unwrap();
    let room = TOTAL + over - 2 * b"PKCX".len() - package.signature().len();
    // The signature does not cover the filler, and the lengths around it take
    // as many octets for both sizes.
    let other = room - 5000;
    let cms = filled(room - (filled(other).len() - other));
    assert_eq!(cms.len(), room);
    cms
}
pub(super) fn write(out: &mut Generated) {
    let good = package(out, "", crypto::Hash::Sha256);
    out.put("good.msix", &good);
    out.put("good.appx", &good);
    out.put("good.appxbundle", bundle(out, "", crypto::Hash::Sha256));
    out.put("good.msixbundle", bundle(out, "", crypto::Hash::Sha256));
    for fault in [
        "multi",
        "same-identity",
        "same-resource",
        "zip64",
        "descriptor",
        "schema5",
        "resource",
        "rfc3161",
        "countersignature",
        "publisher-keywords",
        "no-architecture",
        "signatures-4-mib",
    ] {
        out.put(
            format!("good-appxbundle-{fault}.msixbundle"),
            bundle(out, fault, crypto::Hash::Sha256),
        );
    }
    for fault in [
        "resource-boolean",
        "child-timestamp",
        "child-crc",
        "orphan-other",
        "resource-id",
        "resource-type",
        "architecture-default",
        "package-child",
        "package-ctype",
        "offset",
        "size",
        "duplicate",
        "missing",
        "orphan",
        "publisher",
        "architecture",
        "version",
        "name",
        "namespace",
        "unknown",
        "empty",
        "compressed",
        "child-digest",
        "child-signature",
        "child-unsigned",
        "different-signer",
        "publisher-keyword-mismatch",
        "nested-bundle",
        "block-hash",
        "content-types",
        "stub",
        "flat",
        "sip",
        "signatures-over-4-mib",
        "declared-over-256-mib",
        "xml-manifest",
        "xml-member",
    ] {
        out.put(
            format!("bad-appxbundle-{fault}.msixbundle"),
            bundle(out, fault, crypto::Hash::Sha256),
        );
    }
    out.put(
        "limit-containers-65.msixbundle",
        bundle(out, "containers", crypto::Hash::Sha256),
    );
    out.put(
        "appxbundle-jsign-input.msixbundle",
        bundle(out, "external", crypto::Hash::Sha256),
    );
    for (name, hash) in [
        ("sha384", crypto::Hash::Sha384),
        ("sha512", crypto::Hash::Sha512),
    ] {
        out.put(
            format!("good-appxbundle-{name}.msixbundle"),
            bundle(out, "", hash),
        );
    }
    out.put("appx-misnamed.bin", &good);
    for fault in [
        "zip64",
        "descriptor",
        "deflate",
        "multi",
        "empty",
        "catalog",
        "nested",
        "rfc3161",
        "countersignature",
        "publisher-keywords",
        "publisher-keywords-2010",
        "publisher-relic",
        "publisher-quoted",
        "no-architecture",
        "xml-attributes",
        "xml-namespaces",
        "xml-long-names",
        "markup",
        "deflate-blocks",
    ] {
        out.put(
            format!("good-appx-{fault}.msix"),
            package(out, fault, crypto::Hash::Sha256),
        );
    }
    for fault in [
        "publisher",
        "publisher-keyword-mismatch",
        "publisher-keyword-empty",
        "publisher-keyword-2010-phone",
        "publisher-keyword-2010-postalcode",
        "publisher-hex",
        "publisher-oid-keyword",
        "publisher-trailing-escape",
        "publisher-quoted-mismatch",
        "publisher-bare-comma",
        "publisher-escape",
        "publisher-multivalued",
        "publisher-lowercase",
        "publisher-oid-overflow",
        "block-hash",
        "compressed-size",
        "block-missing",
        "block-extra",
        "lfh",
        "dtd",
        "namespace",
        "block-algorithm",
        "content-types",
        "bundle",
        "cms-signature",
        "cms-trailing",
        "pkcx",
        "signature-order",
        "duplicate",
        "path",
        "timestamp-imprint",
        "digest-AXPC",
        "digest-AXCD",
        "digest-AXCT",
        "digest-AXBM",
        "signer-no-eku",
        "xml-attributes-over",
        "xml-namespaces-over",
        "xml-long-names-over",
        "markup-over",
        "deflate-blocks-over",
    ] {
        out.put(
            format!("bad-appx-{fault}.msix"),
            package(out, fault, crypto::Hash::Sha256),
        );
    }
    for (name, h) in [
        ("good-appx-sha384.msix", crypto::Hash::Sha384),
        ("good-appx-sha512.msix", crypto::Hash::Sha512),
    ] {
        out.put(name, package(out, "", h));
    }
    let mut b = good.clone();
    b[38] ^= 1;
    out.put("bad-appx-payload.msix", &b);
    let mut b = good.clone();
    b.push(0);
    out.put("bad-appx-trailing.msix", &b);
    out.put("bad-appx-truncated.msix", &good[..100]);
    let p = parts("", crypto::Hash::Sha256);
    out.put("unsigned.msix", &zip(&p, false, false).0);
    out.put(
        "appx-jsign-input.msix",
        &zip(&parts("external", crypto::Hash::Sha256), false, false).0,
    );
}

#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_appx_fixtures() {
    regenerate("appx_fixtures::write");
}

/// Each RDN of `name` as sorted (OID, decoded value) pairs, as the Publisher
/// comparison reads a value it decodes. The comparison spells an undecoded
/// value `<tag>:<hex>` instead (APPX-T008), so this refuses one rather than
/// compare it differently.
fn canonical_name(name: &Name) -> Vec<Vec<(String, Option<String>)>> {
    crate::domain::DistinguishedName::parse(name)
        .rdns
        .into_iter()
        .map(|rdn| {
            let mut v: Vec<_> = rdn
                .into_iter()
                .map(|a| {
                    assert!(a.value.is_some(), "undecoded {} ({})", a.oid, a.asn1_tag);
                    (a.oid, a.value)
                })
                .collect();
            v.sort();
            v
        })
        .collect()
}

/// The `publisher-` grammar faults rest on their Publisher naming the
/// signer's subject: the accepted ones as rssig reads them, and the refused
/// ones in a spelling another reader takes for that subject (RFC 4514 for the
/// escapes, the multi-valued RDN and the lowercase key, Windows' separator
/// restored for the bare comma), so only the spelling is refused.
#[test]
fn grammar_publishers_spell_their_signers() {
    use crate::parse::appx::{Keywords, publisher_name};
    use crate::x509_model::Name;
    let subject = |fault: &str| {
        let (publisher, id) = grammar_publisher(fault).unwrap();
        let id = id.as_ref().unwrap_or_else(|| identity());
        (publisher, canonical_name(&id.cert.tbs_certificate.subject))
    };
    for fault in ["publisher-relic", "publisher-quoted"] {
        let (publisher, signer) = subject(fault);
        let read = Name::from(publisher_name(&publisher, Keywords::Extended).unwrap());
        assert_eq!(canonical_name(&read), signer, "{fault}");
    }
    for fault in [
        "publisher-escape",
        "publisher-multivalued",
        "publisher-lowercase",
    ] {
        let (publisher, signer) = subject(fault);
        let read = Name::from_str(&publisher).unwrap();
        assert_eq!(canonical_name(&read), signer, "{fault}");
    }
    let (publisher, signer) = subject("publisher-bare-comma");
    let read = publisher_name(&publisher.replace(',', ", "), Keywords::Extended).unwrap();
    let read = Name::from(read);
    assert_eq!(canonical_name(&read), signer);
    let (publisher, signer) = subject("publisher-quoted-mismatch");
    let read = Name::from(publisher_name(&publisher, Keywords::Extended).unwrap());
    assert_ne!(canonical_name(&read), signer);
}

/// A Publisher written into a manifest reads back as itself: XML attribute
/// normalization would turn a literal tab or line break into a space.
#[test]
fn xml_attribute_round_trips() {
    for s in ["a\tb\nc\rd", "a&b<c\"d>e", "CN=\"a, b\""] {
        let xml = format!("<a b=\"{}\"/>", xml_attribute(s));
        let doc = roxmltree::Document::parse(&xml).unwrap();
        assert_eq!(doc.root_element().attribute("b"), Some(s), "{s:?}");
    }
}

/// The APPX-T004 fixtures lack the attribute they exist to lack: the parser
/// reads a bundle entry without `Architecture` as `neutral`, so the report
/// cannot tell it from an entry that says so. The manifests are stored
/// uncompressed, and the control, `good.msixbundle`, is found by the same
/// search.
#[test]
fn the_no_architecture_fixtures_have_no_architecture_attribute() {
    let has = |bytes: &[u8], needle: &str| {
        bytes
            .windows(needle.len())
            .any(|window| window == needle.as_bytes())
    };
    let control = include_bytes!("../../../tests/fixtures/good.msixbundle");
    assert!(has(control, " Architecture=\"neutral\""));
    assert!(has(control, "ProcessorArchitecture=\"neutral\""));
    let bundle =
        include_bytes!("../../../tests/fixtures/good-appxbundle-no-architecture.msixbundle");
    assert!(
        !has(bundle, " Architecture=\""),
        "a bundle entry names its architecture"
    );
    assert!(
        has(bundle, "ProcessorArchitecture=\"neutral\""),
        "the child lost its architecture"
    );
    let package = include_bytes!("../../../tests/fixtures/good-appx-no-architecture.msix");
    assert!(
        !has(package, "Architecture=\""),
        "the manifest names an architecture"
    );
}

/// LIMIT-003: a bundle's members share its count of reports. One of 63 takes
/// 64, itself included, and verifies; one of 64 verifies once the count allows
/// 65.
#[test]
fn a_bundle_of_64_members_verifies_below_the_count_of_reports() {
    use crate::verify::budget::{Budget, Counter};
    let inputs = Files::new();
    let inputs = Generated::new(&inputs);
    let store = trust();
    for (fault, members) in [("containers-63", 63), ("containers", 64)] {
        let budget = Budget {
            signatures_and_timestamps: Counter::new("signatures_and_timestamps", members + 1),
            ..Budget::default()
        };
        let report = crate::verify::verify_inner_budget(
            &bundle(&inputs, fault, crypto::Hash::Sha256),
            &opts(Some(&store), false),
            crate::format::Format::Appx,
            &budget,
        )
        .unwrap();
        let packages = report.appx.unwrap().bundle_packages.unwrap();
        assert_eq!(packages.len(), members);
        assert_eq!(budget.signatures_and_timestamps.used(), members + 1);
        assert_eq!(budget.tally.searches.get(), members + 1);
    }
}

/// APPX-015: the stage at which a package is refused whose part `name`, of
/// the root `root`, declares 2,000 namespaces there; one of 1,000 verifies.
fn refused_part_stage(name: &str, root: &str) -> crate::domain::Stage {
    let verify = |count| {
        let file = filled_package(name, root, &xml_shapes::namespaces(count), "");
        let options = crate::verify::VerifyOptions::integrity_only(NOW);
        crate::verify::verify_appx(&file, &options)
    };
    verify(1_000).unwrap();
    let rejection = verify(2_000).unwrap_err();
    let error = rejection.error();
    assert_eq!(error.code, crate::domain::ErrorCode::InvalidAppx);
    assert_eq!(
        error.message,
        "XML takes too many namespace and attribute comparisons to read"
    );
    error.stage
}

/// APPX-015 and WSH-010: what stands after a tag that repeats `xmlns:xml`, which
/// costs the parser nothing, is held to the limit, in a manifest and in a `.wsf`.
#[test]
fn attributes_after_a_repeated_declaration_of_xml_are_refused() {
    let xml = " xmlns:xml=\"http://www.w3.org/XML/1998/namespace\"".repeat(4_000);
    for other in ["", " xmlns:a=\"u\""] {
        let elements = format!("<x{xml}{other}/><y{}/>", xml_shapes::attributes("", 4_000));
        let file = filled_package(MANIFEST, "Package", "", &elements);
        let options = crate::verify::VerifyOptions::integrity_only(NOW);
        let rejection = crate::verify::verify_appx(&file, &options).unwrap_err();
        let error = rejection.error();
        assert_eq!(error.code, crate::domain::ErrorCode::InvalidAppx);
        assert!(error.message.contains("comparisons"), "{}", error.message);
        // Its signature is two octets that do not parse, and is not reached.
        let body = format!("<job>{elements}</job>\r\n");
        let file = wsh_fixtures::wsf_signed_by(&body, &|_| vec![0x30, 0]);
        let rejection = crate::verify::verify_wsh(&file, &options).unwrap_err();
        let error = rejection.error();
        assert_eq!(error.code, crate::domain::ErrorCode::InvalidWsh);
        assert!(error.message.contains("comparisons"), "{}", error.message);
    }
}

/// APPX-015: the content types are held to the limit.
#[test]
fn content_types_over_the_limit_are_refused() {
    let stage = refused_part_stage(CT, "Types");
    assert_eq!(stage, crate::domain::Stage::Appx);
}

/// APPX-015: the block map is held to the limit, at the stage of any other
/// failure of its XML.
#[test]
fn a_block_map_over_the_limit_is_refused() {
    let stage = refused_part_stage(BM, "BlockMap");
    assert_eq!(stage, crate::domain::Stage::BlockMap);
}

/// APPX-001 and APPX-009: every field of the signed content has its one value,
/// and the digests their order. `verify` reports each failure as
/// `malformed_cms`.
#[test]
fn each_field_of_the_appx_signed_content_is_checked() {
    let hash = crypto::Hash::Sha256;
    let signed = |tags: &[&[u8; 4]], header: &[u8], is_bundle: bool| {
        let mut digests = header.to_vec();
        for tag in tags {
            digests.extend(*tag);
            digests.extend([0x5a; 32]);
        }
        content(hash, &digests, is_bundle)
    };
    let read = |content: Vec<u8>| {
        let signature = signed_with(hash, content);
        let sd = cms::SignedData::parse(&signature).unwrap();
        sd.appx_digest()
            .map(|(.., is_bundle)| is_bundle)
            .map_err(|error| error.to_string())
    };
    let four = [b"AXPC", b"AXCD", b"AXCT", b"AXBM"];
    let five = [b"AXPC", b"AXCD", b"AXCT", b"AXBM", b"AXCI"];
    for is_bundle in [false, true] {
        assert_eq!(read(signed(&four, b"APPX", is_bundle)), Ok(is_bundle));
        assert_eq!(read(signed(&five, b"APPX", is_bundle)), Ok(is_bundle));
    }

    let size = "invalid MSIX/AppX digest bundle size";
    let order = "unknown, duplicate, or reordered MSIX/AppX digest component";
    for (tags, header, message) in [
        (&four[..], b"APPY", size),
        (&four[..3], b"APPX", size),
        (&[b"AXPC"; 6][..], b"APPX", size),
        (&[b"AXCD", b"AXPC", b"AXCT", b"AXBM"], b"APPX", order),
        (&[b"AXPC", b"AXCD", b"AXCT", b"AXCT"], b"APPX", order),
        (
            &[b"AXPC", b"AXCD", b"AXCT", b"AXBM", b"AXBM"],
            b"APPX",
            order,
        ),
    ] {
        assert_eq!(read(signed(tags, header, false)), Err(message.into()));
    }

    // The type, the version, the UUID and the five integers, one octet each.
    let good = signed(&four, b"APPX", false);
    let version = good
        .windows(6)
        .position(|v| v == [2, 4, 1, 1, 0, 0])
        .unwrap();
    let uuid = version + 6 + 2;
    let mut fields = vec![
        (version - 3, "invalid MSIX/AppX SIP type"),
        (version + 5, "unsupported MSIX/AppX SIP version"),
        (uuid + 15, "unsupported MSIX/AppX SIP UUID"),
    ];
    for reserved in 0..5 {
        fields.push((
            uuid + 16 + reserved * 3 + 2,
            "invalid MSIX/AppX SIP reserved field",
        ));
    }
    for (at, message) in fields {
        let mut content = good.clone();
        content[at] ^= 1;
        assert_eq!(read(content), Err(message.into()), "octet {at}");
    }
}
