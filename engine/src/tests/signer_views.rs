//! Deterministic inspection-only envelopes; no cryptographic assertions.
use super::*;
pub(super) fn write(out: &mut Generated) {
    write_long_oid(out);
    write_recursive_views(out);
    write_nested_depth(out);
    write_inspection_limits(out);
    let alg = seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, 1]), vec![5, 0]]);
    let sigalg = seq(&[oid(&[42, 3, 5]), seq(&[])]);
    let attr = seq(&[oid(&[42, 3, 4]), tlv(0x31, &tlv(4, b"opaque"))]);
    let unsigned = seq(&[
        oid(&[42, 3, 6]),
        tlv(0x31, &[tlv(4, b"x"), vec![5, 0]].concat()),
    ]);
    for bad in [false, true] {
        let signer = |ski: bool, bad: bool| {
            seq(&[
                vec![2, 1, if ski { 3 } else { 1 }],
                if ski {
                    tlv(0x80, b"key-id")
                } else {
                    seq(&[seq(&[]), vec![2, 1, 1]])
                },
                alg.clone(),
                tlv(0xa0, &attr),
                sigalg.clone(),
                tlv(if bad { 5 } else { 4 }, b"sig"),
                tlv(0xa1, &unsigned),
            ])
        };
        let cms = seq(&[
            oid(cms::SIGNED_DATA),
            tlv(
                0xa0,
                &seq(&[
                    vec![2, 1, 3],
                    tlv(0x31, &alg),
                    seq(&[oid(&[42, 3, 7]), tlv(0xa0, &tlv(4, b"hello"))]),
                    tlv(0x31, &[signer(false, bad), signer(true, false)].concat()),
                ]),
            ),
        ]);
        let name = if bad {
            "parse-signer-bad-signature-tag.der"
        } else {
            "parse-signer-views.der"
        };
        out.put(name, cms);
    }
}

#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_signer_view_fixtures() {
    regenerate("signer_views::write");
}

// Preserve the original authenticated attributes and signature while extending
// only unsigned metadata. This isolates unknown-OID handling from cryptography.
fn write_long_oid(out: &mut Generated) {
    let source = out.read("good-pe64.exe");
    let pe_offset = u32::from_le_bytes(source[60..64].try_into().unwrap()) as usize;
    let directory = pe_offset + 24 + 112 + 32;
    let offset = u32::from_le_bytes(source[directory..directory + 4].try_into().unwrap()) as usize;
    let mut rest = &source[offset + 8..];
    let outer = der::take(&mut rest).unwrap().children().unwrap();
    let mut sd = der::one(outer[1].body, 0x30).unwrap().children().unwrap();
    let si = sd.last().unwrap().children().unwrap()[0]
        .children()
        .unwrap();
    for bad in [false, true] {
        let mut id = vec![1; 41];
        id[0] = if bad { 0x80 } else { 42 };
        let mut signer: Vec<_> = si.iter().map(|n| n.full.to_vec()).collect();
        signer.push(tlv(0xa1, &attr(&id, vec![5, 0])));
        let signer_set = tlv(0x31, &seq(&signer));
        sd.pop();
        let mut fields: Vec<_> = sd.iter().map(|n| n.full.to_vec()).collect();
        fields.push(signer_set);
        let cms = seq(&[outer[0].full.to_vec(), tlv(0xa0, &seq(&fields))]);
        let mut table = ((8 + cms.len()) as u32).to_le_bytes().to_vec();
        table.extend([0, 2, 2, 0]);
        table.extend(cms);
        table.resize((table.len() + 7) & !7, 0);
        let mut bytes = source[..offset].to_vec();
        bytes[directory + 4..directory + 8].copy_from_slice(&(table.len() as u32).to_le_bytes());
        bytes.extend(table);
        let name = if bad {
            "bad-long-attribute-oid.exe"
        } else {
            "good-long-attribute-oid.exe"
        };
        out.put(name, bytes);
        // Restore the signer-set node for the next independent mutation.
        sd = der::one(outer[1].body, 0x30).unwrap().children().unwrap();
    }
}

// Exact extraction plus one-byte malformed genTime mutation.
fn write_recursive_views(out: &mut Generated) {
    for (kind, source) in [
        ("rfc3161", "good-rfc3161.exe"),
        ("countersignature", "good-countersignature.exe"),
        ("nested", "good-nested.exe"),
    ] {
        let bytes = out.read(source);
        let pe = crate::parse::Pe::parse(&bytes).unwrap();
        let cms = pe.signature().unwrap();
        out.put(format!("parse-{kind}.der"), cms);
        if kind == "rfc3161" {
            let inspected =
                crate::parse::SignedData::inspect(cms, &mut Default::default()).unwrap();
            let time = inspected.signers[0].children[0]
                .parsed_time
                .as_ref()
                .unwrap()
                .as_der();
            let offset = time.as_ptr() as usize - cms.as_ptr() as usize + time.len() - 1;
            assert_eq!(cms[offset], b'Z');
            let mut bad = cms.to_vec();
            bad[offset] = b'X';
            out.put("parse-rfc3161-bad-time.der", bad);
        }
    }
}

fn write_nested_depth(out: &mut Generated) {
    let envelope = |child: Option<Vec<u8>>| {
        let alg = seq(&[oid(&[42, 3, 4])]);
        let mut signer = vec![
            vec![2, 1, 1],
            tlv(0x80, &[7]),
            alg.clone(),
            alg.clone(),
            tlv(4, &[9]),
        ];
        if let Some(child) = child {
            signer.push(tlv(0xa1, &seq(&[oid(cms::NESTED), tlv(0x31, &child)])));
        }
        seq(&[
            oid(cms::SIGNED_DATA),
            tlv(
                0xa0,
                &seq(&[
                    vec![2, 1, 1],
                    tlv(0x31, &alg),
                    seq(&[oid(&[42, 3, 4])]),
                    tlv(0x31, &seq(&signer)),
                ]),
            ),
        ])
    };
    let mut bytes = envelope(None);
    for depth in 1..=9 {
        bytes = envelope(Some(bytes));
        if depth >= 8 {
            out.put(format!("parse-nested-depth{depth}.der"), &bytes);
        }
    }
}

/// A structural SignerInfo (opaque identifier, algorithms and signature)
/// with these unsigned attributes, if any.
fn limit_signer(unsigned: &[Vec<u8>]) -> Vec<u8> {
    let alg = seq(&[oid(&[42, 3, 4])]);
    let mut fields = vec![
        vec![2, 1, 1],
        tlv(0x80, &[7]),
        alg.clone(),
        alg,
        tlv(4, &[9]),
    ];
    if !unsigned.is_empty() {
        fields.push(tlv(0xa1, &unsigned.concat()));
    }
    seq(&fields)
}

/// A structural CMS SignedData holding these SignerInfos and, if given,
/// these opaque revocation choices (`[1]`, which `parse` reads as DER only).
fn limit_envelope(signers: &[Vec<u8>], revocations: Option<&[u8]>) -> Vec<u8> {
    let alg = seq(&[oid(&[42, 3, 4])]);
    let mut fields = vec![vec![2, 1, 1], tlv(0x31, &alg), seq(&[oid(&[42, 3, 4])])];
    if let Some(revocations) = revocations {
        fields.push(tlv(0xa1, revocations));
    }
    fields.push(tlv(0x31, &signers.concat()));
    seq(&[oid(cms::SIGNED_DATA), tlv(0xa0, &seq(&fields))])
}

/// An unsigned attribute of an OID `parse` does not inspect, holding these
/// values as they are.
fn opaque_attribute(values: &[u8]) -> Vec<u8> {
    seq(&[oid(&[42, 3, 6]), tlv(0x31, values)])
}

/// The DER nodes in `bytes` and the levels of the deepest, the root's
/// included: what `parse`'s scan of one object counts.
fn der_nodes_and_levels(bytes: &[u8]) -> (usize, usize) {
    let node = der::one(bytes, bytes[0]).unwrap();
    let (mut nodes, mut levels) = (1, 0);
    if node.tag & 0x20 != 0 {
        let mut rest = node.body;
        while !rest.is_empty() {
            let child = der::take(&mut rest).unwrap();
            let (n, l) = der_nodes_and_levels(child.full);
            nodes += n;
            levels = levels.max(l);
        }
    }
    (nodes, 1 + levels)
}

/// LIMIT-008: files at and one past `parse`'s inspection limits that a small
/// file reaches: 64 objects, 65,536 DER nodes and 97 DER levels.
/// `engine/tests/parse_nested.rs` checks each against the inspector at
/// chosen limits: `only_the_parse_command_uses_the_cms_inspector` keeps the
/// inspection budget's types, its limits among them, out of the rest of
/// `engine/src`, so the counts here are the generator's own.
fn write_inspection_limits(out: &mut Generated) {
    // Objects: the envelope is one, and each of its SignerInfos one more.
    for signers in [63, 64] {
        let bytes = limit_envelope(&vec![limit_signer(&[]); signers], None);
        // The same envelope as the signature of a PE.
        let pe = attach(base_pe(true), &bytes, true);
        out.put(format!("parse-limit-objects-{}.exe", signers + 1), pe);
        out.put(format!("parse-limit-objects-{}.der", signers + 1), bytes);
    }
    // DER nodes: every object's scan counts every node in it, so the filler
    // in the depth-eight signer is counted by the 18 objects that hold it (an
    // envelope and its signer at each depth from zero to eight), and the
    // revocation choices of the outer envelope by that envelope alone.
    let nodes = |filler: usize, revocations: usize| {
        let count = |bytes: &[u8]| der_nodes_and_levels(bytes).0;
        let mut signer = limit_signer(&[opaque_attribute(&[5, 0].repeat(filler))]);
        let mut bytes = limit_envelope(core::slice::from_ref(&signer), None);
        let mut scanned = count(&signer) + count(&bytes);
        for depth in (0..8).rev() {
            signer = limit_signer(&[seq(&[oid(cms::NESTED), tlv(0x31, &bytes)])]);
            let outer = (depth == 0).then(|| [5, 0].repeat(revocations));
            bytes = limit_envelope(core::slice::from_ref(&signer), outer.as_deref());
            scanned += count(&signer) + count(&bytes);
        }
        (bytes, scanned)
    };
    let base = nodes(1, 0).1;
    let filler = 1 + (65536 - base) / 18;
    let revocations = (65536 - base) % 18;
    for extra in [0, 1] {
        let (bytes, scanned) = nodes(filler, revocations + extra);
        assert_eq!(scanned, 65536 + extra);
        out.put(format!("parse-limit-der-nodes-{scanned}.der"), bytes);
    }
    // DER levels: an unsigned attribute value of SEQUENCEs, each in the last,
    // in the envelope, whose own scan goes deepest; the value starts at the
    // envelope's ninth level.
    for levels in [97, 98] {
        let mut value = vec![0x30, 0x00];
        for _ in 1..levels - 8 {
            value = seq(&[value]);
        }
        let bytes = limit_envelope(&[limit_signer(&[opaque_attribute(&value)])], None);
        assert_eq!(der_nodes_and_levels(&bytes).1, levels);
        out.put(format!("parse-limit-der-levels-{levels}.der"), bytes);
    }
}
