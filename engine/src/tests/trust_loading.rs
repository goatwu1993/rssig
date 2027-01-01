//! TRUST-T001 fixture generator: PEM wrapping and narrow loading mutations.
use super::{generated_fixtures::Generated, regenerate};

pub(super) fn write(out: &mut Generated) {
    let root = out.read("root.der");
    let crl = out.read("good.crl");
    let forged = out.read("forged.crl");
    let pem = |label, bytes: &[u8]| {
        ::der::pem::encode_string(label, ::der::pem::LineEnding::LF, bytes)
            .unwrap()
            .into_bytes()
    };
    let root_pem = pem("CERTIFICATE", &root);
    let crl_pem = pem("X509 CRL", &crl);
    let mut unsupported = root.clone();
    let at = unsupported
        .windows(5)
        .position(|w| w == [0xa0, 3, 2, 1, 2])
        .unwrap();
    unsupported[at + 4] = 1;
    let bad_root = pem("CERTIFICATE", &[0x30, 0]);
    let bad_crl = pem("X509 CRL", &[0x30, 0]);
    out.put("root-unsupported.der", unsupported.clone());
    out.put("root-bundle-good.pem", root_pem.clone());
    out.put(
        "root-bundle-duplicate.pem",
        [root_pem.as_slice(), &root_pem].concat(),
    );
    out.put(
        "root-bundle-unsupported.pem",
        [root_pem.as_slice(), &pem("CERTIFICATE", &unsupported)].concat(),
    );
    out.put(
        "root-bundle-invalid.pem",
        [root_pem.as_slice(), &bad_root].concat(),
    );
    out.put(
        "root-bundle-invalid-first.pem",
        [bad_root.as_slice(), &root_pem].concat(),
    );
    out.put(
        "root-bundle-trailing.pem",
        [root_pem.as_slice(), b"!"].concat(),
    );
    out.put(
        "root-bundle-truncated.pem",
        [root_pem.as_slice(), &root_pem[..root_pem.len() - 28]].concat(),
    );
    out.put(
        "root-bundle-whitespace.pem",
        [b" \t\r\n".as_slice(), &root_pem, b" \t\r\n"].concat(),
    );
    out.put("crl-bundle-good.pem", crl_pem.clone());
    out.put(
        "crl-bundle-duplicate.pem",
        [crl_pem.as_slice(), &crl_pem].concat(),
    );
    out.put(
        "crl-bundle-invalid.pem",
        [crl_pem.as_slice(), &bad_crl].concat(),
    );
    out.put(
        "crl-bundle-invalid-first.pem",
        [bad_crl.as_slice(), &crl_pem].concat(),
    );
    out.put(
        "crl-bundle-trailing.pem",
        [crl_pem.as_slice(), b"!"].concat(),
    );
    out.put("crl-bundle-forged.pem", pem("X509 CRL", &forged));
    out.put("trust-empty.pem", Vec::new());
    unread(out, &root, &crl, &root_pem, &crl_pem);
    anchors(out, &root);
}

/// TRUST-T004: inputs the loader refuses or reads that no case pinned before,
/// each one narrow change of `root.der`, `good.crl` or their PEM encoding.
fn unread(out: &mut Generated, root: &[u8], crl: &[u8], root_pem: &[u8], crl_pem: &[u8]) {
    // TRUST-002: one Base64 character of the body's second line made `!`.
    let bad_base64 = |pem: &[u8]| {
        let mut pem = pem.to_vec();
        let second = pem.iter().position(|&b| b == b'\n').unwrap() + 1 + 65;
        assert_ne!(pem[second], b'-');
        pem[second] = b'!';
        pem
    };
    // TRUST-002: text before the first block, and between two blocks.
    let preamble = |pem: &[u8]| [b"preamble\n".as_slice(), pem].concat();
    let between = |pem: &[u8]| [pem, b"between\n", pem].concat();
    // TRUST-009: the body wrapped at 76 columns, which loads.
    let wrapped = |label: &str, der: &[u8]| {
        let base64 = ::der::pem::encode_string(label, ::der::pem::LineEnding::LF, der)
            .unwrap()
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>();
        let mut text = format!("-----BEGIN {label}-----\n");
        for line in base64.as_bytes().chunks(76) {
            text.push_str(core::str::from_utf8(line).unwrap());
            text.push('\n');
        }
        text.push_str(&format!("-----END {label}-----\n"));
        text.into_bytes()
    };
    out.put("root-bundle-bad-base64.pem", bad_base64(root_pem));
    out.put("crl-bundle-bad-base64.pem", bad_base64(crl_pem));
    out.put("root-bundle-preamble.pem", preamble(root_pem));
    out.put("crl-bundle-preamble.pem", preamble(crl_pem));
    out.put("root-bundle-between.pem", between(root_pem));
    out.put("crl-bundle-between.pem", between(crl_pem));
    out.put("root-bundle-76.pem", wrapped("CERTIFICATE", root));
    out.put("crl-bundle-76.pem", wrapped("X509 CRL", crl));
    // TRUST-002: a DER object with one byte, a newline, after it.
    out.put("root-trailing.der", [root, b"\n"].concat());
    out.put("crl-trailing.crl", [crl, b"\n"].concat());
    // TRUST-006: whitespace on a marker's line before `-----BEGIN` refuses
    // the block; after it, or on a body line, it loads. The indented block
    // is the root that anchors the chain, after one that does not, so a
    // reader that skipped it would leave the chain untrusted.
    let other = ::der::pem::encode_string(
        "CERTIFICATE",
        ::der::pem::LineEnding::LF,
        &out.read("path-other-root.der"),
    )
    .unwrap();
    out.put(
        "root-bundle-indented.pem",
        [other.as_bytes(), b" \t", root_pem].concat(),
    );
    // Each kind: a space after the BEGIN marker, before and after the first
    // Base64 line, and after the END marker of the first of two blocks, each
    // of which loads. The spaced block is the one the result needs: the
    // second is `path-other-root.der` or `path-issuer.crl`, which alone
    // leave the chain untrusted or its revocation unknown.
    let other_crl = ::der::pem::encode_string(
        "X509 CRL",
        ::der::pem::LineEnding::LF,
        &out.read("path-issuer.crl"),
    )
    .unwrap();
    for (kind, pem, second) in [
        ("root", root_pem, other.as_bytes()),
        ("crl", crl_pem, other_crl.as_bytes()),
    ] {
        let marker = pem.iter().position(|&b| b == b'\n').unwrap();
        let body_end = marker + 1 + 64;
        let spaced = |at: usize| [&pem[..at], b" ", &pem[at..]].concat();
        out.put(format!("{kind}-bundle-begin-space.pem"), spaced(marker));
        out.put(
            format!("{kind}-bundle-body-leading-space.pem"),
            spaced(marker + 1),
        );
        out.put(
            format!("{kind}-bundle-body-trailing-space.pem"),
            spaced(body_end),
        );
        out.put(
            format!("{kind}-bundle-end-space.pem"),
            [spaced(pem.len() - 1).as_slice(), second].concat(),
        );
    }
    // TRUST-T005: `root.der`'s Base64 body re-wrapped: at 40 columns, on one
    // line, and in lines of differing widths.
    let rewrapped = |widths: &[usize]| {
        let base64 = body_of(root_pem);
        let mut text = b"-----BEGIN CERTIFICATE-----\n".to_vec();
        let mut rest = base64.as_slice();
        for width in widths.iter().copied().cycle() {
            if rest.is_empty() {
                break;
            }
            let (line, after) = rest.split_at(width.min(rest.len()));
            text.extend_from_slice(line);
            text.push(b'\n');
            rest = after;
        }
        text.extend_from_slice(b"-----END CERTIFICATE-----\n");
        text
    };
    out.put("root-bundle-40.pem", rewrapped(&[40]));
    out.put("root-bundle-one-line.pem", rewrapped(&[usize::MAX]));
    out.put("root-bundle-ragged.pem", rewrapped(&[64, 50, 70, 13]));
    // TRUST-T005: whitespace inside a block. `begin` is the end of the
    // BEGIN marker's line, `second` the start of the second Base64 line.
    let begin = root_pem.iter().position(|&b| b == b'\n').unwrap();
    let second = begin + 1 + 65;
    let insert = |at: usize, text: &[u8]| [&root_pem[..at], text, &root_pem[at..]].concat();
    // A space and a tab inside the second Base64 line.
    out.put(
        "root-bundle-body-inner-space.pem",
        insert(second + 30, b" \t"),
    );
    // A line of a space and a tab between the BEGIN marker and the body.
    out.put("root-bundle-begin-blank.pem", insert(begin + 1, b" \t\n"));
    // An empty line between the first and second Base64 lines.
    out.put("root-bundle-body-blank.pem", insert(second, b"\n"));
    // A form feed at the end of the first Base64 line.
    out.put("root-bundle-body-formfeed.pem", insert(second - 1, b"\x0c"));
    // A space before the END marker.
    let end = root_pem.len() - b"-----END CERTIFICATE-----\n".len();
    out.put("root-bundle-end-indented.pem", insert(end, b" "));
    // TRUST-009: what OpenSSL refuses after a line before the body, which
    // bc-java reads: one such line, then the body at 76 columns or with a
    // space inside a Base64 line; and two such lines. And bare-CR line
    // endings, which OpenSSL refuses too.
    let blank_line = |pem: &[u8]| {
        let begin = pem.iter().position(|&b| b == b'\n').unwrap() + 1;
        [&pem[..begin], b" \t\n", &pem[begin..]].concat()
    };
    out.put(
        "root-bundle-begin-blank-76.pem",
        blank_line(&wrapped("CERTIFICATE", root)),
    );
    out.put(
        "root-bundle-begin-blank-inner-space.pem",
        blank_line(&insert(second + 30, b" ")),
    );
    out.put(
        "root-bundle-begin-two-blank.pem",
        insert(begin + 1, b"\n\n"),
    );
    out.put(
        "root-bundle-cr.pem",
        root_pem
            .iter()
            .map(|&b| if b == b'\n' { b'\r' } else { b })
            .collect::<Vec<_>>(),
    );
    // TRUST-009: a CR before the END marker that ends no line; OpenSSL
    // finds no END line there.
    let end = root_pem.len() - b"-----END CERTIFICATE-----\n".len();
    out.put("root-bundle-cr-before-end.pem", insert(end, b"\r"));
    // TRUST-009: OpenSSL reads a line in pieces of 254 bytes, and a piece of
    // only spaces and tabs at the start of a line is a blank line to it.
    // The BEGIN line 254 bytes long, then a 76-column body; the second
    // Base64 line indented by 254 spaces (refused) and by 253 (loads).
    let begin_line = 254 - b"-----BEGIN CERTIFICATE-----".len();
    let long_begin = wrapped("CERTIFICATE", root);
    let marker_end = long_begin.iter().position(|&b| b == b'\n').unwrap();
    out.put(
        "root-bundle-begin-long.pem",
        [
            &long_begin[..marker_end],
            " ".repeat(begin_line).as_bytes(),
            &long_begin[marker_end..],
        ]
        .concat(),
    );
    out.put(
        "root-bundle-body-lead-254.pem",
        insert(second, " ".repeat(254).as_bytes()),
    );
    out.put(
        "root-bundle-body-lead-253.pem",
        insert(second, " ".repeat(253).as_bytes()),
    );
    // TRUST-009: after a blank line, lines of a space and 63 Base64
    // characters, and a line of 63 with a space inside: 64 wide with their
    // spaces, as OpenSSL counts a line.
    let base64 = body_of(root_pem);
    let mut lead = b"-----BEGIN CERTIFICATE-----\n\n".to_vec();
    for line in base64.chunks(63) {
        lead.push(b' ');
        lead.extend_from_slice(line);
        lead.push(b'\n');
    }
    lead.extend_from_slice(b"-----END CERTIFICATE-----\n");
    out.put("root-bundle-begin-blank-lead.pem", lead);
    let mut inner = b"-----BEGIN CERTIFICATE-----\n\n".to_vec();
    for (index, line) in base64.chunks(63).enumerate() {
        if index == 0 {
            inner.extend_from_slice(&line[..30]);
            inner.push(b'\t');
            inner.extend_from_slice(&line[30..]);
        } else {
            inner.push(b' ');
            inner.extend_from_slice(line);
        }
        inner.push(b'\n');
    }
    inner.extend_from_slice(b"-----END CERTIFICATE-----\n");
    out.put("root-bundle-begin-blank-inner-tab.pem", inner);
    // TRUST-009: a CR within a line is whitespace to both references:
    // every Base64 line ending in a bare CR, a CR inside the second Base64
    // line, and CR CR LF line endings load.
    let mut body_cr = Vec::new();
    for (index, line) in root_pem.split(|&b| b == b'\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        body_cr.extend_from_slice(line);
        body_cr.push(if index == 0 || line.starts_with(b"-----") {
            b'\n'
        } else {
            b'\r'
        });
    }
    let body_cr = [
        &body_cr[..body_cr.len() - b"-----END CERTIFICATE-----\n".len() - 1],
        b"\n-----END CERTIFICATE-----\n",
    ]
    .concat();
    out.put("root-bundle-body-cr.pem", body_cr);
    out.put("root-bundle-body-mid-cr.pem", insert(second + 30, b"\r"));
    out.put(
        "root-bundle-crcrlf.pem",
        root_pem
            .split_inclusive(|&b| b == b'\n')
            .flat_map(|line| [&line[..line.len() - 1], b"\r\r\n"].concat())
            .collect::<Vec<_>>(),
    );
    // TRUST-009: after a blank line, a short line that is not the last.
    out.put(
        "root-bundle-begin-blank-40.pem",
        blank_line(&rewrapped(&[40])),
    );
    // TRUST-009: forms that loaded before TRUST-T005 and that OpenSSL
    // refuses: an empty line before the END marker (root and CRL), a line of
    // a lone CR there, and a BEGIN line ended by a bare CR with Base64 after
    // it. A line starting with 254 CRs, which OpenSSL reads as a blank line.
    let crl_end = crl_pem.len() - b"-----END X509 CRL-----\n".len();
    out.put("root-bundle-blank-before-end.pem", insert(end, b"\n"));
    out.put(
        "crl-bundle-blank-before-end.pem",
        [&crl_pem[..crl_end], b"\n", &crl_pem[crl_end..]].concat(),
    );
    out.put("root-bundle-cr-line-before-end.pem", insert(end, b"\r\n"));
    let mut begin_cr = root_pem.to_vec();
    begin_cr[begin] = b'\r';
    out.put("root-bundle-begin-cr.pem", begin_cr);
    out.put(
        "root-bundle-body-lead-254-cr.pem",
        insert(second, &[b'\r'; 254]),
    );
    // TRUST-009: forms both references read at a boundary: CRLF endings with
    // an empty line before a 64-column body, and a BEGIN line of 253 bytes.
    let crlf: Vec<u8> = root_pem
        .split_inclusive(|&b| b == b'\n')
        .flat_map(|line| [&line[..line.len() - 1], b"\r\n"].concat())
        .collect();
    let crlf_begin = crlf.iter().position(|&b| b == b'\n').unwrap() + 1;
    out.put(
        "root-bundle-crlf-begin-blank.pem",
        [&crlf[..crlf_begin], b"\r\n", &crlf[crlf_begin..]].concat(),
    );
    out.put(
        "root-bundle-begin-253.pem",
        insert(begin, " ".repeat(253 - begin).as_bytes()),
    );
    // TRUST-009: text after the BEGIN marker on its line, a sixth dash
    // closing it, and, after a blank line, a last line wider than 64: each
    // OpenSSL refuses. A line of 300 spaces before a 64-column body, which
    // both references read and rssig refuses (a departure that rejects
    // more).
    out.put("root-bundle-begin-text.pem", insert(begin, b" text"));
    out.put("root-bundle-begin-dash.pem", insert(begin, b"-"));
    let body = body_of(root_pem);
    let last = 64 + body.len() % 64;
    let mut wide = b"-----BEGIN CERTIFICATE-----\n\n".to_vec();
    for line in body[..body.len() - last].chunks(64) {
        wide.extend_from_slice(line);
        wide.push(b'\n');
    }
    wide.extend_from_slice(&body[body.len() - last..]);
    wide.extend_from_slice(b"\n-----END CERTIFICATE-----\n");
    out.put("root-bundle-begin-blank-last-wide.pem", wide);
    out.put(
        "root-bundle-begin-blank-300.pem",
        insert(
            begin + 1,
            [" ".repeat(300).as_bytes(), b"\n"].concat().as_slice(),
        ),
    );
    // TRUST-009: a BEGIN line of 253 bytes ended by CRLF, 254 with its CR,
    // before a 76-column body; a Base64 line after 254 tabs; a line of a
    // space and a tab inside the body; a vertical tab inside a Base64 line
    // (each refused, as OpenSSL refuses it). After a blank line, a tab
    // after a 64-column line, which both references read.
    let long76 = wrapped("CERTIFICATE", root);
    let long76_end = long76.iter().position(|&b| b == b'\n').unwrap();
    out.put(
        "root-bundle-begin-253-crlf.pem",
        [
            &long76[..long76_end],
            " ".repeat(253 - long76_end).as_bytes(),
            b"\r",
            &long76[long76_end..],
        ]
        .concat(),
    );
    out.put(
        "root-bundle-body-lead-254-tab.pem",
        insert(second, &[b'\t'; 254]),
    );
    out.put("root-bundle-body-blank-space.pem", insert(second, b" \t\n"));
    out.put("root-bundle-body-vt.pem", insert(second - 30, b"\x0b"));
    out.put(
        "root-bundle-begin-blank-trail-tab.pem",
        insert(begin + 1, b" \t\n")
            .iter()
            .copied()
            .enumerate()
            .flat_map(|(i, b)| {
                if i == begin + 1 + 3 + 64 {
                    vec![b'\t', b]
                } else {
                    vec![b]
                }
            })
            .collect::<Vec<_>>(),
    );
    // TRUST-009: after a blank line before the body, OpenSSL's bounds:
    // a CR inside a 64-character line (65 bytes), a first line of 63, a
    // short line before the last, and an empty line before the END marker
    // are refused; a space after a 64-column line loads.
    let blanked = insert(begin + 1, b" \t\n");
    let first = begin + 1 + 3;
    out.put(
        "root-bundle-begin-blank-inner-cr.pem",
        [&blanked[..first + 30], b"\r", &blanked[first + 30..]].concat(),
    );
    out.put(
        "root-bundle-begin-blank-trail-space.pem",
        [&blanked[..first + 64], b" ", &blanked[first + 64..]].concat(),
    );
    let blank_end = blanked.len() - b"-----END CERTIFICATE-----\n".len();
    out.put(
        "root-bundle-begin-blank-blank-end.pem",
        [&blanked[..blank_end], b"\n", &blanked[blank_end..]].concat(),
    );
    let lines_of = |widths: &[usize]| {
        let mut text = b"-----BEGIN CERTIFICATE-----\n \t\n".to_vec();
        let mut rest = body.as_slice();
        for width in widths {
            let (line, after) = rest.split_at(*width);
            text.extend_from_slice(line);
            text.push(b'\n');
            rest = after;
        }
        text.extend_from_slice(rest);
        text.extend_from_slice(b"\n-----END CERTIFICATE-----\n");
        text
    };
    let full = body.len() / 64;
    out.put(
        "root-bundle-begin-blank-63.pem",
        lines_of(&[&[63][..], &vec![64; (body.len() - 63) / 64]].concat()),
    );
    out.put(
        "root-bundle-begin-blank-short-penult.pem",
        lines_of(&[&vec![64; full - 1][..], &[40]].concat()),
    );
    // TRUST-009: a form feed after the BEGIN marker on its line, which both
    // references read (OpenSSL strips trailing bytes up to a space) and
    // rssig refuses (a departure that rejects more).
    out.put("root-bundle-begin-ff.pem", insert(begin, b"\x0c"));
    // TRUST-009: control bytes bc-java refuses where OpenSSL strips them:
    // a form feed alone on the line before a 64-column body, and a form
    // feed after a 64-column line that follows a blank line. A vertical tab
    // after the BEGIN marker (both read it; a departure that rejects more).
    // The last Base64 character before `=` with a bit set that no octet
    // uses (both read it; a departure that rejects more).
    out.put(
        "root-bundle-begin-blank-ff.pem",
        insert(begin + 1, b"\x0c\n"),
    );
    out.put(
        "root-bundle-begin-blank-trail-ff.pem",
        [&blanked[..first + 64], b"\x0c", &blanked[first + 64..]].concat(),
    );
    out.put("root-bundle-begin-vt.pem", insert(begin, b"\x0b"));
    let pad = root_pem.iter().position(|&b| b == b'=').unwrap();
    let mut unused = root_pem.to_vec();
    assert_eq!(unused[pad - 1], b'I');
    unused[pad - 1] = b'L';
    out.put("root-bundle-unused-bits.pem", unused);
    // TRUST-006: whitespace between blocks: a line of a vertical tab
    // (refused at the second block), a line of a form feed and a line of a
    // tab (both load).
    for (name, line) in [("vt", b"\x0b\n"), ("ff", b"\x0c\n"), ("tab", b"\t\n")] {
        out.put(
            format!("root-bundle-{name}-between.pem"),
            [other.as_bytes(), line.as_slice(), root_pem].concat(),
        );
    }
    // TRUST-006: a form feed before the BEGIN marker on its line.
    out.put("root-bundle-ff-before-begin.pem", insert(0, b"\x0c"));
    // TRUST-006: a bare CR before the first BEGIN marker, and before the
    // second, in place of the LF that ended the first block.
    out.put(
        "root-bundle-cr-before-begin.pem",
        [b"\r", root_pem].concat(),
    );
    out.put(
        "root-bundle-cr-before-second-begin.pem",
        [&other.as_bytes()[..other.len() - 1], b"\r", root_pem].concat(),
    );
    // TRUST-002: an END marker that overlaps the dashes closing the BEGIN
    // marker, an unterminated block.
    out.put(
        "root-bundle-overlap.pem",
        b"-----BEGIN CERTIFICATE-----END CERTIFICATE-----\n",
    );
    out.put(
        "crl-bundle-overlap.pem",
        b"-----BEGIN X509 CRL-----END X509 CRL-----\n",
    );
    // TRUST-006: a BEGIN marker that does not start its line: the first
    // block indented, and a second block after the first one's END marker
    // on that marker's line.
    out.put("root-bundle-indented-first.pem", insert(0, b" \t"));
    out.put(
        "root-bundle-begin-after-end.pem",
        [&other.as_bytes()[..other.len() - 1], b" ", root_pem].concat(),
    );
    // TRUST-004: whitespace alone.
    out.put("trust-whitespace.pem", b" \t\r\n \n");
    // TRUST-007: more repeats than the CLI's limits on loaded roots (4096,
    // over 63 files) and CRLs (64) allow, were each repeat counted.
    out.put("root-bundle-duplicate-66.pem", root_pem.repeat(66));
    out.put("crl-bundle-duplicate-65.pem", crl_pem.repeat(65));
}

/// TRUST-003: roots that decode as X.509 and are read, or refused, as
/// anchors by rssig's path builder, each `root.der` with one field changed.
/// The self-signature is not checked for a configured root, and is left as
/// it was.
fn anchors(out: &mut Generated, root: &[u8]) {
    use crate::x509_model::Certificate;
    use ::der::{Decode, Encode};
    use x509_cert::certificate::Version;
    let decoded = Certificate::from_der(root).unwrap();
    assert_eq!(decoded.to_der().unwrap(), root, "root.der is not DER");
    let encode = |change: &dyn Fn(&mut Certificate)| {
        let mut cert = decoded.clone();
        change(&mut cert);
        cert.to_der().unwrap()
    };
    // A version 1 root: no version field and nothing after its key.
    out.put(
        "root-v1.der",
        encode(&|c| {
            c.tbs_certificate.version = Version::V1;
            c.tbs_certificate.extensions = None;
        }),
    );
    // No version field, with the extensions after its key kept.
    out.put(
        "root-v1-extensions.der",
        encode(&|c| c.tbs_certificate.version = Version::V1),
    );
    // A version 3 root with an issuerUniqueID.
    out.put(
        "root-unique-id.der",
        encode(&|c| {
            c.tbs_certificate.issuer_unique_id =
                Some(::der::asn1::BitString::from_bytes(&[0x01]).unwrap());
        }),
    );
    // BasicConstraints, which the builder remembers (PATH-014), twice.
    out.put(
        "root-duplicate-extension.der",
        encode(&|c| {
            let extensions = c.tbs_certificate.extensions.as_mut().unwrap();
            let basic = extensions
                .iter()
                .find(|e| e.extn_id.to_string() == "2.5.29.19")
                .unwrap()
                .clone();
            extensions.push(basic);
        }),
    );
}

#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_trust_loading_fixtures() {
    regenerate("trust_loading::write");
}

/// The Base64 characters of a PEM block's body, its lines joined.
fn body_of(pem: &[u8]) -> Vec<u8> {
    core::str::from_utf8(pem)
        .unwrap()
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>()
        .into_bytes()
}
