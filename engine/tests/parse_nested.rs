#[path = "common/crosscheck.rs"]
mod crosscheck;
use rssig_engine::parse::{ErrorKind, InspectionBudget, InspectionLimits, SignedData};
const RFC: &[u8] = include_bytes!("../../tests/fixtures/parse-rfc3161.der");

#[test]
fn recursive_inspection_borrows_and_shares_a_work_budget() {
    let mut budget = InspectionBudget::default();
    let cms = SignedData::inspect(RFC, &mut budget).unwrap();
    let child = &cms.signers[0].children[0];
    assert_eq!(child.kind, rssig_engine::parse::InspectionKind::Rfc3161);
    let time = child.parsed_time.as_ref().unwrap();
    assert!(time.as_der().as_ptr() >= RFC.as_ptr());
    assert!(time.as_der().as_ptr_range().end <= RFC.as_ptr_range().end);
    assert_eq!(time.unix_seconds(), 1800000000);
    let mut budget = InspectionBudget::new(InspectionLimits {
        max_objects: 1,
        ..Default::default()
    });
    assert_eq!(
        SignedData::inspect(RFC, &mut budget).unwrap_err().kind(),
        ErrorKind::InspectionLimit
    );
    assert_eq!(
        SignedData::inspect(RFC, &mut budget).unwrap_err().kind(),
        ErrorKind::InspectionLimit
    );
}

#[test]
fn nested_inspection_enforces_depth_bytes_and_nodes() {
    for limits in [
        InspectionLimits {
            max_depth: 0,
            ..Default::default()
        },
        InspectionLimits {
            max_bytes: RFC.len() - 1,
            ..Default::default()
        },
        InspectionLimits {
            max_der_nodes: 1,
            ..Default::default()
        },
    ] {
        assert_eq!(
            SignedData::inspect(RFC, &mut InspectionBudget::new(limits))
                .unwrap_err()
                .kind(),
            ErrorKind::InspectionLimit
        );
    }
    assert_eq!(
        SignedData::inspect(
            include_bytes!("../../tests/fixtures/parse-rfc3161-bad-time.der"),
            &mut InspectionBudget::default()
        )
        .unwrap_err()
        .kind(),
        ErrorKind::MalformedCms
    );
}

fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    if body.len() < 128 {
        bytes.push(body.len() as u8);
    } else {
        let len = body.len().to_be_bytes();
        let len = &len[len.iter().position(|b| *b != 0).unwrap()..];
        bytes.push(0x80 | len.len() as u8);
        bytes.extend_from_slice(len);
    }
    bytes.extend_from_slice(body);
    bytes
}
fn envelope(children: &[&[u8]]) -> Vec<u8> {
    let alg = [0x30, 5, 6, 3, 42, 3, 4];
    let mut si = vec![2, 1, 1, 0x80, 1, 7];
    si.extend_from_slice(&alg);
    si.extend_from_slice(&alg);
    si.extend_from_slice(&[4, 1, 9]);
    if !children.is_empty() {
        let mut attr = vec![6, 10, 43, 6, 1, 4, 1, 130, 55, 2, 4, 1];
        attr.extend(der(0x31, &children.concat()));
        si.extend(der(0xa1, &der(0x30, &attr)));
    }
    let mut sd = vec![2, 1, 1];
    sd.extend(der(0x31, &alg));
    sd.extend(der(0x30, &[6, 3, 42, 3, 4]));
    sd.extend(der(0x31, &der(0x30, &si)));
    let mut ci = vec![6, 9, 42, 134, 72, 134, 247, 13, 1, 7, 2];
    ci.extend(der(0xa0, &der(0x30, &sd)));
    der(0x30, &ci)
}

#[test]
fn sibling_values_and_repeated_calls_cannot_reset_the_budget() {
    let leaf = envelope(&[]);
    let siblings = envelope(&[&leaf, &leaf]);
    let limits = InspectionLimits {
        max_objects: 5,
        ..Default::default()
    };
    let error = SignedData::inspect(&siblings, &mut InspectionBudget::new(limits)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InspectionLimit);
    // A leaf costs one CMS and one signer, shared across distinct calls.
    let mut budget = InspectionBudget::new(InspectionLimits {
        max_objects: 3,
        ..Default::default()
    });
    SignedData::inspect(&leaf, &mut budget).unwrap();
    assert_eq!(
        SignedData::inspect(&leaf, &mut budget).unwrap_err().kind(),
        ErrorKind::InspectionLimit
    );
}

#[test]
fn depth_eight_is_supported_and_caller_cannot_raise_the_hard_depth_limit() {
    let mut bytes = envelope(&[]);
    for _ in 0..8 {
        bytes = envelope(&[&bytes]);
    }
    assert_eq!(
        bytes,
        include_bytes!("../../tests/fixtures/parse-nested-depth8.der")
    );
    SignedData::inspect(&bytes, &mut InspectionBudget::default()).unwrap();
    bytes = envelope(&[&bytes]);
    assert_eq!(
        bytes,
        include_bytes!("../../tests/fixtures/parse-nested-depth9.der")
    );
    let mut budget = InspectionBudget::new(InspectionLimits {
        max_depth: usize::MAX,
        ..Default::default()
    });
    assert_eq!(
        SignedData::inspect(&bytes, &mut budget).unwrap_err().kind(),
        ErrorKind::InspectionLimit
    );
}

/// Whether inspecting `bytes` under `limits` succeeds; any error but the
/// inspection limit fails the test, so a refusal here is the limit's.
fn inspects(bytes: &[u8], limits: InspectionLimits) -> bool {
    match SignedData::inspect(bytes, &mut InspectionBudget::new(limits)) {
        Ok(_) => true,
        Err(error) => {
            assert_eq!(error.kind(), ErrorKind::InspectionLimit, "{error:?}");
            false
        }
    }
}

/// LIMIT-008: the objects fixtures hold 64 and 65 objects, so their cases
/// meet the allowance of 64 and nothing else: the first inspects under 64
/// and not 63, the second under 65 and not 64.
#[test]
fn the_objects_fixtures_hold_64_and_65_objects() {
    let at = |max_objects| InspectionLimits {
        max_objects,
        ..Default::default()
    };
    for (bytes, objects) in [
        (
            include_bytes!("../../tests/fixtures/parse-limit-objects-64.der").as_slice(),
            64,
        ),
        (
            include_bytes!("../../tests/fixtures/parse-limit-objects-65.der").as_slice(),
            65,
        ),
    ] {
        assert!(inspects(bytes, at(objects)), "{objects}");
        assert!(!inspects(bytes, at(objects - 1)), "{objects}");
        assert_eq!(inspects(bytes, InspectionLimits::default()), objects <= 64);
    }
}

/// LIMIT-008: the bytes allowance counts every object's length, summed
/// across objects, and is inclusive. The 64-object fixture is charged its
/// own length for the envelope and 25 bytes for each of its 63 identical
/// SignerInfos: it inspects under exactly that total and not one byte less,
/// which is more than its length alone.
#[test]
fn the_bytes_allowance_is_cumulative_and_inclusive() {
    let bytes = include_bytes!("../../tests/fixtures/parse-limit-objects-64.der");
    let signer = &bytes[bytes.len() - 25..];
    assert_eq!(signer[..2], [0x30, 23]);
    assert_eq!(bytes.windows(25).filter(|w| *w == signer).count(), 63);
    let total = bytes.len() + 63 * signer.len();
    let at = |max_bytes| InspectionLimits {
        max_bytes,
        ..Default::default()
    };
    assert!(inspects(bytes, at(total)));
    assert!(!inspects(bytes, at(total - 1)));
}

/// A depth-eight chain of structural envelopes, the shape of
/// `signer_views::write_inspection_limits`'s node fixtures with an OCTET
/// STRING in place of their NULLs: its depth-eight signer holds one of
/// `filler` bytes in an opaque attribute. Returns the chain and the
/// bytes `parse` charges for it: each of the 18 objects (an envelope and its
/// signer at each depth) its own length. The outer envelope's revocation
/// choices hold an OCTET STRING of `remainder` bytes, which that envelope
/// alone is charged.
#[cfg(feature = "verify-core")]
fn bytes_chain(filler: usize, remainder: usize) -> (Vec<u8>, usize) {
    let alg = der(0x30, &[6, 3, 42, 3, 4]);
    let signer = |unsigned: Option<Vec<u8>>| {
        let mut si = vec![2, 1, 1, 0x80, 1, 7];
        si.extend(&alg);
        si.extend(&alg);
        si.extend([4, 1, 9]);
        if let Some(unsigned) = unsigned {
            si.extend(der(0xa1, &unsigned));
        }
        der(0x30, &si)
    };
    let envelope = |signer: &[u8], revocations: Option<&[u8]>| {
        let mut sd = vec![2, 1, 1];
        sd.extend(der(0x31, &alg));
        sd.extend(der(0x30, &[6, 3, 42, 3, 4]));
        if let Some(revocations) = revocations {
            sd.extend(der(0xa1, revocations));
        }
        sd.extend(der(0x31, signer));
        let mut ci = vec![6, 9, 42, 134, 72, 134, 247, 13, 1, 7, 2];
        ci.extend(der(0xa0, &der(0x30, &sd)));
        der(0x30, &ci)
    };
    let attribute = |oid: &[u8], value: &[u8]| {
        let mut attribute = oid.to_vec();
        attribute.extend(der(0x31, value));
        der(0x30, &attribute)
    };
    let nested = [6, 10, 43, 6, 1, 4, 1, 130, 55, 2, 4, 1];
    let mut si = signer(Some(attribute(
        &[6, 3, 42, 3, 6],
        &der(4, &vec![0; filler]),
    )));
    let mut bytes = envelope(&si, None);
    let mut charged = si.len() + bytes.len();
    for depth in (0..8).rev() {
        si = signer(Some(attribute(&nested, &bytes)));
        let revocations = (depth == 0).then(|| der(4, &vec![0; remainder]));
        bytes = envelope(&si, revocations.as_deref());
        charged += si.len() + bytes.len();
    }
    (bytes, charged)
}

/// A `bytes_chain` charged exactly `target` bytes.
#[cfg(feature = "verify-core")]
fn charged_exactly(target: usize) -> Vec<u8> {
    // The most filler whose chain, with no remainder, is charged no more.
    let (mut low, mut high) = (0, target / 18);
    while high - low > 1 {
        let middle = (low + high) / 2;
        if bytes_chain(middle, 0).1 <= target {
            low = middle;
        } else {
            high = middle;
        }
    }
    for filler in (low.saturating_sub(4)..=low).rev() {
        for remainder in 0..120 {
            let (bytes, charged) = bytes_chain(filler, remainder);
            if charged == target {
                return bytes;
            }
        }
    }
    panic!("no chain is charged {target} bytes");
}

/// Asserts that every entry point of `parse` (`rssig_engine::inspect`, which
/// the CLI calls) reads `cms`, by itself and as the signature of a PE, a CAB
/// and a NAVX file, or that each refuses it at the inspection limit.
#[cfg(feature = "verify-core")]
fn every_format_inspects(cms: &[u8], read: bool, what: &str) {
    use rssig_engine::{domain::ErrorCode, inspect};
    let u32_at =
        |file: &[u8], at: usize| u32::from_le_bytes(file[at..at + 4].try_into().unwrap()) as usize;
    let le = |n: usize| u32::try_from(n).unwrap().to_le_bytes();
    // Each container is a signed fixture with its signature replaced.
    let pe = {
        let good = include_bytes!("../../tests/fixtures/good-pe64.exe");
        let directory = u32_at(good, 60) + 24 + 112 + 32;
        let mut file = good[..u32_at(good, directory)].to_vec();
        let length = 8 + cms.len();
        file[directory + 4..directory + 8].copy_from_slice(&le(length.next_multiple_of(8)));
        file.extend(le(length));
        file.extend([0, 2, 2, 0]);
        file.extend(cms);
        file.resize(file.len().next_multiple_of(8), 0);
        file
    };
    let cab = {
        let good = include_bytes!("../../tests/fixtures/good.cab");
        let mut file = good[..u32_at(good, 8)].to_vec();
        file[48..52].copy_from_slice(&le(cms.len()));
        file.extend(cms);
        file
    };
    let navx = {
        let good = include_bytes!("../../tests/fixtures/good.navx");
        let end = 40 + u32_at(good, 28);
        [&good[..end], b"NXSB", cms, &le(end), b"NXSB"].concat()
    };
    for (format, result) in [
        ("cms", inspect::cms(cms)),
        ("pe", inspect::pe(&pe)),
        ("cab", inspect::cab(&cab)),
        ("navx", inspect::navx(&navx)),
    ] {
        match result {
            Ok(inspection) => {
                assert!(read, "{format} reads {what}");
                assert_eq!(inspection.format().as_str(), format);
            }
            Err(error) => {
                assert!(!read, "{format} refuses {what}: {error:?}");
                assert_eq!(
                    error.code,
                    ErrorCode::ResourceLimitExceeded,
                    "{format}, {what}"
                );
                assert_eq!(
                    error.message, "CMS inspection work/depth limit exceeded",
                    "{format}, {what}"
                );
            }
        }
    }
}

/// LIMIT-008: `parse` holds a signature to the same depth, objects, DER nodes
/// and DER levels in every format it reads: the fixture at each bound is
/// read and the one past it refused. The bytes are the next test's.
#[test]
#[cfg(feature = "verify-core")]
fn every_format_parse_reads_has_the_same_inspection_limits() {
    macro_rules! pair {
        ($at:literal, $past:literal) => {
            for (name, bytes, read) in [
                (
                    $at,
                    include_bytes!(concat!("../../tests/fixtures/", $at)).as_slice(),
                    true,
                ),
                (
                    $past,
                    include_bytes!(concat!("../../tests/fixtures/", $past)).as_slice(),
                    false,
                ),
            ] {
                every_format_inspects(bytes, read, name);
            }
        };
    }
    pair!("parse-nested-depth8.der", "parse-nested-depth9.der");
    pair!("parse-limit-objects-64.der", "parse-limit-objects-65.der");
    pair!(
        "parse-limit-der-nodes-65536.der",
        "parse-limit-der-nodes-65537.der"
    );
    pair!(
        "parse-limit-der-levels-97.der",
        "parse-limit-der-levels-98.der"
    );
}

/// LIMIT-008: `parse` reads, in every format, a signature charged its default
/// 16 MiB of bytes and refuses one charged a byte more, built in memory
/// (about 910 KiB each) as no fixture of that size is committed. Each is
/// first shown to be charged exactly that much at a matching allowance, so
/// the default refusal is the bytes bound's.
#[test]
#[cfg(feature = "verify-core")]
fn parse_reads_16_mib_of_charged_bytes_and_refuses_one_more() {
    const ALLOWANCE: usize = 16 * 1024 * 1024;
    let at = |max_bytes| InspectionLimits {
        max_bytes,
        ..Default::default()
    };
    let read = charged_exactly(ALLOWANCE);
    assert!(inspects(&read, at(ALLOWANCE)) && !inspects(&read, at(ALLOWANCE - 1)));
    every_format_inspects(&read, true, "16 MiB");
    let refused = charged_exactly(ALLOWANCE + 1);
    assert!(inspects(&refused, at(ALLOWANCE + 1)) && !inspects(&refused, at(ALLOWANCE)));
    every_format_inspects(&refused, false, "16 MiB and a byte");
}

/// LIMIT-008: the node fixtures scan 65,536 and 65,537 DER nodes, so their
/// cases meet the allowance of 65,536 and nothing else.
#[test]
fn the_node_fixtures_scan_65536_and_65537_der_nodes() {
    let at = |max_der_nodes| InspectionLimits {
        max_der_nodes,
        ..Default::default()
    };
    for (bytes, nodes) in [
        (
            include_bytes!("../../tests/fixtures/parse-limit-der-nodes-65536.der").as_slice(),
            65536,
        ),
        (
            include_bytes!("../../tests/fixtures/parse-limit-der-nodes-65537.der").as_slice(),
            65537,
        ),
    ] {
        assert!(inspects(bytes, at(nodes)), "{nodes}");
        assert!(!inspects(bytes, at(nodes - 1)), "{nodes}");
        assert_eq!(inspects(bytes, InspectionLimits::default()), nodes <= 65536);
    }
}

/// LIMIT-008: the level fixtures are 97 and 98 levels of DER deep, and the
/// second is a well-formed SignedData refused whatever the counters allow,
/// so by the fixed 97 levels alone.
#[test]
fn the_level_fixtures_are_97_and_98_der_levels_deep() {
    let good = include_bytes!("../../tests/fixtures/parse-limit-der-levels-97.der");
    let bad = include_bytes!("../../tests/fixtures/parse-limit-der-levels-98.der");
    let unbounded = InspectionLimits {
        max_objects: usize::MAX,
        max_bytes: usize::MAX,
        max_der_nodes: usize::MAX,
        ..Default::default()
    };
    assert!(inspects(good, InspectionLimits::default()));
    assert!(!inspects(bad, unbounded));
    SignedData::parse(bad).unwrap();
    assert_eq!(depth(good), 97);
    assert_eq!(depth(bad), 98);
}

/// The levels of DER in `bytes`, the root's included.
fn depth(bytes: &[u8]) -> usize {
    fn node(input: &mut &[u8]) -> usize {
        let tag = input[0];
        let (mut len, mut header) = (input[1] as usize, 2);
        if len & 0x80 != 0 {
            let count = len & 0x7f;
            len = input[2..2 + count]
                .iter()
                .fold(0, |n, b| (n << 8) | *b as usize);
            header += count;
        }
        let mut body = &input[header..header + len];
        *input = &input[header + len..];
        let mut deepest = 0;
        if tag & 0x20 != 0 {
            while !body.is_empty() {
                deepest = deepest.max(node(&mut body));
            }
        }
        1 + deepest
    }
    node(&mut &bytes[..])
}

#[test]
fn time_assertions_preserve_exact_fractions_and_reject_malformed_encodings() {
    use rssig_engine::parse::ParsedTime;
    let bytes = der(0x18, b"20270115080000.009Z");
    let time = ParsedTime::parse(&bytes).unwrap();
    assert_eq!(time.unix_seconds(), 1800000000);
    assert_eq!(time.fractional_seconds(), Some("009"));
    assert_eq!(time.as_der(), bytes);
    assert_eq!(
        ParsedTime::parse(&der(0x17, b"270115080000Z"))
            .unwrap()
            .unix_seconds(),
        1800000000
    );
    // At most 64 fractional digits.
    let digits = |zeros| format!("20270115080000.{}1Z", "0".repeat(zeros));
    assert!(ParsedTime::parse(&der(0x18, digits(63).as_bytes())).is_ok());
    for text in [
        "20270115080000.0Z",
        "20270230080000Z",
        "20270230080000.5Z",
        "20270115086000.5Z",
        "20270115080000.50Z",
        "20270115080000.Z",
        "20270115080000.aZ",
        "20270115080000,5Z",
        "20270115080000.5+0000",
        &digits(64),
    ] {
        assert_eq!(
            ParsedTime::parse(&der(0x18, text.as_bytes()))
                .unwrap_err()
                .kind(),
            ErrorKind::MalformedCms
        );
    }
}

#[test]
fn recursive_inspection_is_not_signature_or_imprint_verification() {
    use rssig_engine::parse::Pe;
    for bytes in [
        include_bytes!("../../tests/fixtures/bad-nested-signature.exe").as_slice(),
        include_bytes!("../../tests/fixtures/bad-countersignature-signature.exe").as_slice(),
        include_bytes!("../../tests/fixtures/bad-timestamp-imprint.exe").as_slice(),
    ] {
        let pe = Pe::parse(bytes).unwrap();
        SignedData::inspect(pe.signature().unwrap(), &mut InspectionBudget::default()).unwrap();
    }
}

/// INSPECT-002: a nested signature, a timestamp token and a countersignature
/// that do not parse each fail the file, as does a token of another content
/// type, while the envelope around them still parses: none is left out.
#[test]
fn a_malformed_child_of_each_kind_fails_the_inspection() {
    const VERSION: &[u8] = &[2, 1, 1];
    const TST_INFO: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 16, 1, 4];
    let nested = include_bytes!("../../tests/fixtures/parse-nested.der").as_slice();
    let counter = include_bytes!("../../tests/fixtures/parse-countersignature.der").as_slice();
    // The octet changed is the first of `VERSION`, its INTEGER tag, or the
    // last of `TST_INFO`, which then names another content type.
    for (file, field, octet) in [
        (nested, VERSION, 0),
        (RFC, VERSION, 0),
        (RFC, TST_INFO, TST_INFO.len() - 1),
        (counter, VERSION, 0),
    ] {
        let good = SignedData::inspect(file, &mut InspectionBudget::default()).unwrap();
        let child = good.signers[0].children[0].value_der;
        let start = child.as_ptr() as usize - file.as_ptr() as usize;
        let within = child
            .windows(field.len())
            .position(|bytes| bytes == field)
            .unwrap();
        let mut bad = file.to_vec();
        bad[start + within + octet] += 2;
        SignedData::parse(&bad).unwrap();
        let error = SignedData::inspect(&bad, &mut InspectionBudget::default()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::MalformedCms, "{error:?}");
    }
}

/// INSPECT-005: the values of one attribute are children in the file's order.
#[test]
fn the_values_of_one_attribute_are_children_in_the_files_order() {
    let leaf = envelope(&[]);
    let parent = envelope(&[&leaf]);
    for values in [[&leaf, &parent], [&parent, &leaf]] {
        let file = envelope(&[values[0], values[1]]);
        let cms = SignedData::inspect(&file, &mut InspectionBudget::default()).unwrap();
        let children = &cms.signers[0].children;
        assert_eq!(children.len(), 2);
        for (child, value) in children.iter().zip(values) {
            assert_eq!(child.value_der, value.as_slice());
        }
    }
}

/// The ContentInfo of a SignedData that holds `fields`.
fn content_info(fields: &[&[u8]]) -> Vec<u8> {
    let mut ci = vec![6, 9, 42, 134, 72, 134, 247, 13, 1, 7, 2];
    ci.extend(der(0xa0, &der(0x30, &fields.concat())));
    der(0x30, &ci)
}

/// The report of a CMS of version 99 without a signer: its content, of a type
/// rssig does not know, its certificate choices and its revocation choices.
#[cfg(feature = "verify-core")]
fn inspect_unsigned(
    content: &[u8],
    certificates: &[u8],
    choices: &[u8],
) -> Result<rssig_engine::domain::ParseReport, rssig_engine::domain::VerificationError> {
    let info = [[6, 3, 42, 3, 4].as_slice(), &der(0xa0, content)].concat();
    rssig_engine::inspect::cms(&content_info(&[
        &[2, 1, 99, 0x31, 0],
        &der(0x30, &info),
        &der(0xa0, certificates),
        &der(0xa1, choices),
        &[0x31, 0],
    ]))
    .map(|inspection| inspection.report_with_der())
}

/// INSPECT-002: an opaque certificate choice is read with 32 values inside each
/// other and not with 33, and 16,384 revocation choices are read and not one
/// more, each below LIMIT-008's allowance, to which alone content is held.
#[test]
#[cfg(feature = "verify-core")]
fn inspection_refuses_an_undecoded_value_over_the_parsers_bounds() {
    const NULL: &[u8] = &[5, 0];
    let levels = |levels| (0..levels).fold(Vec::new(), |inner, _| der(0x30, &inner));
    let nested = |count| {
        der(
            0xa3,
            &[[6, 3, 42, 3, 4].as_slice(), &levels(count)].concat(),
        )
    };
    for content in [levels(33), der(0x30, &NULL.repeat(16_385))] {
        inspect_unsigned(&content, &[], NULL).unwrap();
    }
    for (certificates, choices, message) in [
        (nested(32), NULL.repeat(16_384), None),
        (
            nested(33),
            NULL.to_vec(),
            Some("opaque certificate DER limit exceeded"),
        ),
        (
            nested(32),
            NULL.repeat(16_385),
            Some("too many DER elements"),
        ),
    ] {
        let error = inspect_unsigned(NULL, &certificates, &choices).err();
        assert_eq!(error.as_ref().map(|error| error.message.as_str()), message);
        assert!(error.is_none_or(|e| e.code == rssig_engine::domain::ErrorCode::MalformedCms));
    }
}

/// INSPECT-004: a version and an empty signer set that verification refuses,
/// a revocation choice that is no CRL and content that is no TSTInfo fail
/// nothing: each is reported as the file holds it.
#[test]
#[cfg(feature = "verify-core")]
fn inspection_reports_what_it_does_not_judge_as_the_file_holds_it() {
    const VALUE: &[u8] = &[0x30, 3, 2, 1, 5];
    let report = inspect_unsigned(VALUE, &[], VALUE).unwrap();
    let cms = &report.signatures[0];
    assert_eq!(cms.version, Some(99));
    assert_eq!(cms.version_der.as_deref(), Some("020163"));
    assert_eq!(cms.content_der.as_deref(), Some("3003020105"));
    assert_eq!(cms.revocation_choices.len(), 1);
    assert_eq!(cms.revocation_choices[0].tag, 0x30);
    assert_eq!(cms.revocation_choices[0].der.as_deref(), Some("3003020105"));
    assert!(cms.inspection.signers.is_empty());
}

/// INSPECT-002: a value inside content or a revocation choice that is not
/// framed as DER, or has a tag number of 31 or more, fails the file.
#[test]
#[cfg(feature = "verify-core")]
fn inspection_reads_the_framing_of_a_value_it_does_not_decode() {
    const GOOD: &[u8] = &[5, 0];
    inspect_unsigned(GOOD, &[], GOOD).unwrap();
    for (bad, message) in [
        ([0x30, 4, 2, 5, 1, 1].as_slice(), "truncated DER value"),
        (&[0x30, 4, 2, 0x81, 1, 5], "noncanonical DER length"),
        (&[0x30, 6, 0x24, 0x80, 5, 0, 0, 0], "invalid DER length"),
        (&[0x30, 2, 0, 0], "end-of-contents is forbidden in DER"),
        (
            &[0x30, 4, 0x9f, 31, 1, 5],
            "high-tag-number DER is unsupported",
        ),
    ] {
        for (content, choice) in [(bad, GOOD), (GOOD, bad)] {
            let error = inspect_unsigned(content, &[], choice).unwrap_err();
            assert_eq!(error.code, rssig_engine::domain::ErrorCode::MalformedCms);
            assert_eq!(error.message, message);
        }
    }
}

/// The AlgorithmIdentifier of an algorithm rssig does not know.
const UNKNOWN: &[u8] = &[0x30, 5, 6, 3, 42, 3, 4];

/// The PKCS#9 attribute 1.2.840.113549.1.9.`last`.
fn pkcs9(last: u8, values: &[u8]) -> Vec<u8> {
    let oid = [6, 9, 42, 134, 72, 134, 247, 13, 1, 9, last];
    der(0x30, &[oid.as_slice(), &der(0x31, values)].concat())
}
const SIGNING_TIME: u8 = 5;
const COUNTERSIGNATURE: u8 = 6;

/// A SignerInfo of `sid` with these attributes, an empty list left out.
fn signer_info(sid: &[u8], signed: &[u8], unsigned: &[u8]) -> Vec<u8> {
    let set = |tag, list: &[u8]| match list {
        [] => Vec::new(),
        _ => der(tag, list),
    };
    let fields = [
        &[2, 1, 1],
        sid,
        UNKNOWN,
        &set(0xa0, signed),
        UNKNOWN,
        &[4, 1, 9],
        &set(0xa1, unsigned),
    ];
    der(0x30, &fields.concat())
}
/// A subjectKeyIdentifier.
const KEY: &[u8] = &[0x80, 1, 7];

/// A SignedData of this encapContentInfo and signer.
fn signed_by(info: &[u8], signer: &[u8]) -> Vec<u8> {
    content_info(&[
        &[2, 1, 1],
        &der(0x31, UNKNOWN),
        &der(0x30, info),
        &der(0x31, signer),
    ])
}
const UNKNOWN_CONTENT: &[u8] = &[6, 3, 42, 3, 4];

/// INSPECT-008: a revocation choice is not decoded, so one with a
/// certificate's octets does not stand for the certificate a nested signature
/// carries.
#[test]
#[cfg(feature = "verify-core")]
fn a_revocation_choice_does_not_stand_for_a_certificate() {
    const CERTIFICATE: &[u8] = include_bytes!("../../tests/fixtures/root.der");
    let signed = |field: u8, signer: &[u8]| {
        content_info(&[
            &[2, 1, 1],
            &der(0x31, UNKNOWN),
            &der(0x30, UNKNOWN_CONTENT),
            &der(field, CERTIFICATE),
            &der(0x31, signer),
        ])
    };
    let inner = signed(0xa0, &signer_info(KEY, &[], &[]));
    // Microsoft's nested-signature attribute, 1.3.6.1.4.1.311.2.4.1.
    let oid = [6, 10, 43, 6, 1, 4, 1, 130, 55, 2, 4, 1];
    let nested = der(0x30, &[oid.as_slice(), &der(0x31, &inner)].concat());
    let file = signed(0xa1, &signer_info(KEY, &[], &nested));
    let report = rssig_engine::inspect::cms(&file).unwrap().report();
    let outer = &report.signatures[0];
    let nested = &outer.inspection.signers[0].children[0];
    let choice = &nested.cms.as_ref().unwrap().certificate_choices[0];
    assert_eq!(choice.sha256, outer.revocation_choices[0].sha256);
    assert!(choice.certificate.is_some());
}

/// The encapContentInfo of a TSTInfo with these fields after its genTime.
fn tst_info(optional: &[u8]) -> Vec<u8> {
    let imprint = der(0x30, &[UNKNOWN, &[4, 1, 0]].concat());
    let info = [
        &[2, 1, 1, 6, 3, 42, 3, 4],
        imprint.as_slice(),
        &[2, 1, 0],
        &der(0x18, b"20270115080000Z"),
        optional,
    ];
    let content = der(0xa0, &der(4, &der(0x30, &info.concat())));
    [
        &[6, 11, 42, 134, 72, 134, 247, 13, 1, 9, 16, 1, 4],
        content.as_slice(),
    ]
    .concat()
}

/// INSPECT-004 and INSPECT-002: a signer's signingTime that is no time, has two
/// values or is there twice fails nothing, and a countersigner's does when it is
/// among the signed attributes.
#[test]
fn of_a_signers_attribute_values_only_a_countersigners_signing_time_is_read() {
    let inspect = |signer: &[u8]| {
        let file = signed_by(UNKNOWN_CONTENT, signer);
        SignedData::inspect(&file, &mut InspectionBudget::default())
            .map(|_| ())
            .map_err(|error| error.kind())
    };
    let earlier = der(0x17, b"260101000000Z");
    let later = der(0x17, b"260101000001Z");
    let once = pkcs9(SIGNING_TIME, &earlier);
    for (signed, countersigner) in [
        (once.clone(), Ok(())),
        (pkcs9(SIGNING_TIME, &[5, 0]), Err(ErrorKind::MalformedCms)),
        (
            pkcs9(SIGNING_TIME, &[earlier, later].concat()),
            Err(ErrorKind::MalformedCms),
        ),
        (once.repeat(2), Err(ErrorKind::MalformedCms)),
    ] {
        let own = signer_info(KEY, &signed, &[]);
        assert_eq!(inspect(&own), Ok(()), "{signed:02x?}");
        let outer = signer_info(KEY, &once, &pkcs9(COUNTERSIGNATURE, &own));
        assert_eq!(inspect(&outer), countersigner, "{signed:02x?}");
        let unsigned = signer_info(KEY, &once, &signed);
        let outer = signer_info(KEY, &once, &pkcs9(COUNTERSIGNATURE, &unsigned));
        assert_eq!(inspect(&outer), Ok(()), "{signed:02x?}");
    }
}

/// INSPECT-002: an attribute without a value fails the file, signed or not, and
/// so do the values of a signed one out of order.
#[test]
fn an_attribute_holds_a_value_and_a_signed_ones_are_in_order() {
    // An attribute that `parse` does not know.
    let attribute = |values: &[u8]| pkcs9(99, values);
    let fails = |signed: &[u8], unsigned: &[u8]| {
        let file = signed_by(UNKNOWN_CONTENT, &signer_info(KEY, signed, unsigned));
        SignedData::inspect(&file, &mut InspectionBudget::default())
            .is_err_and(|error| error.kind() == ErrorKind::MalformedCms)
    };
    for (values, in_signed, in_unsigned) in [
        ([].as_slice(), true, true),
        (&[2, 1, 1, 2, 1, 2], false, false),
        (&[2, 1, 2, 2, 1, 1], true, false),
    ] {
        let attribute = attribute(values);
        assert_eq!(fails(&attribute, &[]), in_signed, "{values:?}");
        assert_eq!(fails(&[], &attribute), in_unsigned, "{values:?}");
    }
}

/// INSPECT-004: an issuer that is no Name, a `tsa` that is no GeneralName and
/// `extensions` that are none fail nothing.
#[test]
fn an_issuer_and_a_tokens_tsa_and_extensions_are_not_decoded() {
    let issuer = der(0x30, &[0x30, 2, 5, 0, 2, 1, 1]);
    let (tsa, extensions) = ([0xa0, 2, 5, 0], [0xa1, 2, 5, 0]);
    let file = signed_by(
        &tst_info(&[tsa, extensions].concat()),
        &signer_info(&issuer, &[], &[]),
    );
    let cms = SignedData::inspect(&file, &mut InspectionBudget::default()).unwrap();
    assert_eq!(
        cms.tst_info.unwrap().optional_fields,
        [tsa.as_slice(), &extensions]
    );
}

/// INSPECT-005: a countersigner has children, and so has a token's signer.
#[test]
fn a_countersigner_and_a_tokens_signer_have_children_too() {
    const TOKEN: u8 = 14;
    let innermost = signer_info(KEY, &[], &[]);
    let middle = signer_info(KEY, &[], &pkcs9(COUNTERSIGNATURE, &innermost));
    let token = signed_by(&tst_info(&[]), &middle);
    // id-aa-timeStampToken, 1.2.840.113549.1.9.16.2.14.
    let oid = [6, 11, 42, 134, 72, 134, 247, 13, 1, 9, 16, 2, TOKEN];
    let timestamp = der(0x30, &[oid.as_slice(), &der(0x31, &token)].concat());
    let unsigned = [pkcs9(COUNTERSIGNATURE, &middle), timestamp].concat();
    let file = signed_by(UNKNOWN_CONTENT, &signer_info(KEY, &[], &unsigned));
    let cms = SignedData::inspect(&file, &mut InspectionBudget::default()).unwrap();
    let [counter, token] = &cms.signers[0].children[..] else {
        panic!("{:?}", cms.signers[0].children);
    };
    let under_counter = &counter.countersigner.as_ref().unwrap().children;
    let under_token = &token.cms.as_ref().unwrap().signers[0].children;
    for children in [under_counter, under_token] {
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].value_der, innermost);
    }
}

/// INSPECT-002 and INSPECT-003: a SignedData without its content is read, but
/// not one whose content type is a TSTInfo.
#[test]
fn a_signed_data_of_type_tst_info_must_hold_one() {
    let detached = |oid: &[u8]| {
        let file = content_info(&[&[2, 1, 3, 0x31, 0], &der(0x30, &der(6, oid)), &[0x31, 0]]);
        SignedData::inspect(&file, &mut InspectionBudget::default())
            .map(|_| ())
            .map_err(|error| error.kind())
    };
    assert_eq!(detached(&[42, 3, 4]), Ok(()));
    assert_eq!(
        detached(&[42, 134, 72, 134, 247, 13, 1, 9, 16, 1, 4]),
        Err(ErrorKind::MalformedCms)
    );
}

#[test]
fn recursive_fixtures_are_exact_extractions_and_one_byte_time_mutation() {
    use rssig_engine::parse::Pe;
    for (pe, cms) in [
        (
            include_bytes!("../../tests/fixtures/good-rfc3161.exe").as_slice(),
            RFC,
        ),
        (
            include_bytes!("../../tests/fixtures/good-countersignature.exe").as_slice(),
            include_bytes!("../../tests/fixtures/parse-countersignature.der").as_slice(),
        ),
        (
            include_bytes!("../../tests/fixtures/good-nested.exe").as_slice(),
            include_bytes!("../../tests/fixtures/parse-nested.der").as_slice(),
        ),
    ] {
        assert_eq!(Pe::parse(pe).unwrap().signature().unwrap(), cms);
    }
    let mut expected = RFC.to_vec();
    let cms = SignedData::inspect(RFC, &mut InspectionBudget::default()).unwrap();
    let time = cms.signers[0].children[0]
        .parsed_time
        .as_ref()
        .unwrap()
        .as_der();
    let at = time.as_ptr() as usize - RFC.as_ptr() as usize + time.len() - 1;
    assert_eq!(expected[at], b'Z');
    expected[at] = b'X';
    assert_eq!(
        expected,
        include_bytes!("../../tests/fixtures/parse-rfc3161-bad-time.der")
    );
}

#[test]
fn recursive_cms_and_tst_info_reject_all_truncated_prefixes() {
    use rssig_engine::parse::TstInfo;
    for end in 0..RFC.len() {
        assert!(SignedData::inspect(&RFC[..end], &mut InspectionBudget::default()).is_err());
    }
    let cms = SignedData::inspect(RFC, &mut InspectionBudget::default()).unwrap();
    let info = cms.signers[0].children[0]
        .cms
        .as_ref()
        .unwrap()
        .tst_info
        .as_ref()
        .unwrap();
    assert_eq!(info.version_der, [2, 1, 1]);
    assert_eq!(
        info.imprint_algorithm.oid().to_string(),
        "2.16.840.1.101.3.4.2.1"
    );
    assert_eq!(info.imprint.len(), 32);
    for end in 0..info.as_der().len() {
        assert!(TstInfo::parse(&info.as_der()[..end]).is_err());
    }
}

#[test]
fn tst_info_accuracy_bounds_and_truncations() {
    use rssig_engine::parse::TstInfo;
    fn info(accuracy: &[u8]) -> Vec<u8> {
        let mut fields = vec![2, 1, 1, 6, 3, 42, 3, 4];
        fields.extend(der(
            0x30,
            &[
                0x30, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 1, 5, 0, 4, 1, 0,
            ],
        ));
        fields.extend([2, 1, 0]);
        fields.extend(der(0x18, b"20270115080000Z"));
        fields.extend(der(0x30, accuracy));
        der(0x30, &fields)
    }
    for accuracy in [
        &[][..],
        &[2, 1, 0],
        &[0x80, 1, 1],
        &[0x81, 2, 3, 231],
        &[2, 1, 1, 0x80, 2, 0, 128, 0x81, 2, 3, 231],
    ] {
        let bytes = info(accuracy);
        TstInfo::parse(&bytes).unwrap();
        for end in 0..bytes.len() {
            assert!(TstInfo::parse(&bytes[..end]).is_err());
        }
    }
    for accuracy in [
        &[0x80, 0][..],
        &[0x80, 1, 0],
        &[0x80, 1, 255],
        &[0x80, 2, 0, 1],
        &[0x80, 2, 3, 232],
        &[0x81, 3, 1, 0, 0],
        &[0x80, 1, 1, 0x80, 1, 1],
        &[0x81, 1, 1, 2, 1, 0],
        &[2, 1, 255],
        &[5, 0],
    ] {
        assert_eq!(
            TstInfo::parse(&info(accuracy)).unwrap_err().kind(),
            ErrorKind::MalformedCms
        );
    }
}

/// TSA-005 (TSA-T011): a TSTInfo policy is read as the DER OID it is
/// (`exact_oid`: an arc completes at the last octet, none is padded with a
/// leading 0x80 octet, none passes 128 bits), not as const-oid reads it.
#[test]
fn tst_info_policy_is_read_as_a_der_oid() {
    use rssig_engine::parse::TstInfo;
    fn info(policy: &[u8]) -> Vec<u8> {
        let mut fields = vec![2, 1, 1];
        fields.extend(policy);
        fields.extend(der(
            0x30,
            &[
                0x30, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 1, 5, 0, 4, 1, 0,
            ],
        ));
        fields.extend([2, 1, 0]);
        fields.extend(der(0x18, b"20270115080000Z"));
        der(0x30, &fields)
    }
    // An arc of exactly 128 bits (2^128 - 1) and one of exactly 2^128.
    let mut widest = vec![6, 20, 0x2a, 0x83];
    widest.extend([0xff; 17]);
    widest.push(0x7f);
    let mut too_wide = vec![6, 20, 0x2a, 0x84];
    too_wide.extend([0x80; 17]);
    too_wide.push(0);
    let mut huge = vec![6, 0x82, 0x10, 0x01, 42];
    huge.extend([1; 4096]);
    let huge_dotted = format!("1.2{}", ".1".repeat(4096));
    let mut long = vec![6, 41, 42];
    long.extend([1; 40]);
    let long_dotted = format!("1.2{}", ".1".repeat(40));
    for (policy, dotted) in [
        (&[6, 3, 42, 3, 4][..], Some("1.2.3.4")),
        // Two octets, which const-oid refuses.
        (&[6, 2, 42, 3], Some("1.2.3")),
        (&[6, 1, 42], Some("1.2")),
        (&[6, 1, 85], Some("2.5")),
        // A first sub-identifier of two octets, which const-oid refuses.
        (&[6, 3, 0x88, 0x37, 1], Some("2.999.1")),
        // An arc past `u32::MAX`, and more than const-oid's 39 octets.
        (
            &[6, 7, 42, 0x90, 0x80, 0x80, 0x80, 0x10, 1],
            Some("1.2.4294967312.1"),
        ),
        (&long, Some(&long_dotted)),
        // const-oid read this arc (2^32 + 15) as 15, cut to 32 bits.
        (
            &[6, 7, 42, 0x90, 0x80, 0x80, 0x80, 0x0f, 1],
            Some("1.2.4294967311.1"),
        ),
        // More than the 4096 octets Bouncy Castle allows.
        (&huge, Some(&huge_dotted)),
        (&widest, Some("1.2.340282366920938463463374607431768211455")),
        // Not DER: a padded arc const-oid reads as 1.2.1.
        (&[6, 3, 42, 0x80, 1], None),
        (&[6, 4, 42, 0x80, 0x80, 1], None),
        // An arc that does not complete, and no octets.
        (&[6, 2, 42, 0x81], None),
        (&[6, 0], None),
        // Past 128 bits, which no report can write exactly.
        (&too_wide, None),
        // A long-form length where the short form fits is not DER either.
        (&[6, 0x81, 2, 42, 3], None),
        // Not an OID at all.
        (&[4, 2, 42, 3], None),
    ] {
        let bytes = info(policy);
        let parsed = TstInfo::parse(&bytes);
        match dotted {
            Some(dotted) => assert_eq!(parsed.unwrap().policy, dotted, "{policy:02x?}"),
            None => assert_eq!(
                parsed.unwrap_err().kind(),
                ErrorKind::MalformedCms,
                "{policy:02x?}"
            ),
        }
    }
}

/// CMS-016 (INSPECT-T004): an AlgorithmIdentifier's OID, a SignedData's
/// contentType and an opaque certificate choice's OIDs are read as DER OIDs
/// (`exact_oid`), as a TSTInfo policy is: valid ones const-oid refused are
/// read, and a padded arc, an arc past 128 bits and an open arc are
/// `MalformedCms`.
#[test]
fn envelope_oids_are_read_as_der_oids() {
    use rssig_engine::parse::{AlgorithmIdentifier, SignedData};
    let mut widest = vec![0x2a, 0x83];
    widest.extend([0xff; 17]);
    widest.push(0x7f);
    let mut too_wide = vec![0x2a, 0x84];
    too_wide.extend([0x80; 17]);
    too_wide.push(0);
    let mut huge = vec![42];
    huge.extend([1; 4096]);
    let huge_dotted = format!("1.2{}", ".1".repeat(4096));
    let long: Vec<u8> = [&[42][..], &[1; 40]].concat();
    let long_dotted = format!("1.2{}", ".1".repeat(40));
    let table: [(&[u8], Option<&str>); 13] = [
        (&[42, 3, 4], Some("1.2.3.4")),
        // Valid DER OIDs const-oid refused.
        (&[42, 3], Some("1.2.3")),
        (&[42], Some("1.2")),
        (&[0x88, 0x37, 1], Some("2.999.1")),
        (
            &[42, 0x90, 0x80, 0x80, 0x80, 0x10, 1],
            Some("1.2.4294967312.1"),
        ),
        (&long, Some(&long_dotted)),
        (&huge, Some(&huge_dotted)),
        (&widest, Some("1.2.340282366920938463463374607431768211455")),
        // Read as another OID by const-oid (a padded arc, an arc cut to 32 bits).
        (&[42, 0x80, 1], None),
        (
            &[42, 0x90, 0x80, 0x80, 0x80, 0x0f, 1],
            Some("1.2.4294967311.1"),
        ),
        // Open arc, no octets, past 128 bits.
        (&[42, 0x81], None),
        (&[], None),
        (&too_wide, None),
    ];
    for (octets, dotted) in table {
        let algorithm = der(0x30, &[der(6, octets), vec![5, 0]].concat());
        let parsed = AlgorithmIdentifier::parse(&algorithm);
        let bytes = {
            let mut signed = vec![2, 1, 1];
            signed.extend(der(0x31, &[]));
            signed.extend(der(0x30, &der(6, octets)));
            signed.extend(der(0x31, &[]));
            let mut outer = vec![6, 9, 42, 134, 72, 134, 247, 13, 1, 7, 2];
            outer.extend(der(0xa0, &der(0x30, &signed)));
            der(0x30, &outer)
        };
        let envelope = SignedData::parse(&bytes);
        match dotted {
            Some(dotted) => {
                assert_eq!(parsed.unwrap().oid(), dotted, "{octets:02x?}");
                assert_eq!(envelope.unwrap().content_type(), dotted);
            }
            None => {
                assert_eq!(
                    parsed.unwrap_err().kind(),
                    ErrorKind::MalformedCms,
                    "{octets:02x?}"
                );
                assert_eq!(
                    envelope.unwrap_err().kind(),
                    ErrorKind::MalformedCms,
                    "{octets:02x?}"
                );
            }
        }
    }
}

/// CMS-016 (INSPECT-T004): the OID inside an opaque CertificateChoice is read as
/// a DER OID in each of the four choices (`[0]` to `[2]` carry a
/// signatureAlgorithm, `[3]` an otherCertFormat): a valid one const-oid refused
/// (two octets, 41 octets, an arc past `u32::MAX`, a first sub-identifier of
/// two octets) parses, and a padded or open arc is `MalformedCms`.
#[test]
fn opaque_choice_oids_are_read_as_der_oids() {
    use rssig_engine::parse::SignedData;
    let long: Vec<u8> = [&[42][..], &[1; 40]].concat();
    for (octets, valid) in [
        (&[42, 3][..], true),
        (&long[..], true),
        (&[42, 0x90, 0x80, 0x80, 0x80, 0x10, 1][..], true),
        (&[0x88, 0x37, 1][..], true),
        (&[42, 0x80, 1][..], false),
        (&[42, 0x81][..], false),
    ] {
        for tag in [0xa0, 0xa1, 0xa2, 0xa3] {
            let choice = if tag == 0xa3 {
                der(tag, &[der(6, octets), der(4, b"opaque")].concat())
            } else {
                der(
                    tag,
                    &[
                        der(0x30, &[]),
                        der(0x30, &[der(6, octets), vec![5, 0]].concat()),
                        der(3, &[0]),
                    ]
                    .concat(),
                )
            };
            let signed = [
                vec![2, 1, 1],
                der(0x31, &[]),
                der(0x30, &der(6, &[43, 6, 1, 5, 5, 7, 99])),
                der(0xa0, &choice),
                der(0x31, &[]),
            ]
            .concat();
            let outer = [
                vec![6, 9, 42, 134, 72, 134, 247, 13, 1, 7, 2],
                der(0xa0, &der(0x30, &signed)),
            ]
            .concat();
            let bytes = der(0x30, &outer);
            let parsed = SignedData::parse(&bytes);
            if valid {
                assert_eq!(
                    parsed.unwrap().certificate_choices()[0].tag(),
                    tag,
                    "{tag:#x} {octets:02x?}"
                );
            } else {
                assert_eq!(
                    parsed.unwrap_err().kind(),
                    ErrorKind::MalformedCms,
                    "{tag:#x} {octets:02x?}"
                );
            }
        }
    }
}
