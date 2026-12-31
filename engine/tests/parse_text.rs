#[path = "common/crosscheck.rs"]
mod crosscheck;
use rssig_engine::parse::{ErrorKind, Powershell, Rdp, RdpScope, TextEncoding, Wsh, WshKind};
use sha2::{Digest, Sha256};

#[test]
fn powershell_preserves_stored_bytes_encoding_and_canonical_utf16() {
    for (bytes, encoding) in [
        (
            include_bytes!("../../tests/fixtures/good-powershell.ps1").as_slice(),
            TextEncoding::Utf8,
        ),
        (
            include_bytes!("../../tests/fixtures/good-powershell-utf16le.ps1").as_slice(),
            TextEncoding::Utf16Le,
        ),
        (
            include_bytes!("../../tests/fixtures/good-powershell-utf16be.ps1").as_slice(),
            TextEncoding::Utf16Be,
        ),
    ] {
        let script = Powershell::parse(bytes).unwrap();
        assert_eq!(script.as_bytes().as_ptr(), bytes.as_ptr());
        assert_eq!(script.encoding(), encoding);
        let expected: Vec<_> = script
            .body()
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(script.authenticode_bytes(), expected);
        let mut hash = Sha256::new();
        script.update_digest(&mut hash);
        assert_eq!(hash.finalize(), Sha256::digest(expected));
        assert!(!script.signature().is_empty());
    }
    Powershell::parse_xml(include_bytes!("../../tests/fixtures/good-psxml.ps1xml")).unwrap();
    assert_eq!(
        Powershell::parse(include_bytes!(
            "../../tests/fixtures/unsigned-powershell.ps1"
        ))
        .unwrap_err()
        .kind(),
        ErrorKind::UnsignedPowershell
    );
}

/// PS-010: which scripts have a second reading, and what each byte is in it.
#[test]
fn a_script_without_a_byte_order_mark_is_also_windows_1252_text() {
    let block = "\r\n# SIG # Begin signature block\r\n# AAAA\r\n# SIG # End signature block\r\n";
    let other = |script: &Powershell<'_>| {
        let mut digest = Sha256::new();
        script
            .update_windows_1252_digest(&mut digest)
            .then(|| digest.finalize())
    };
    let of = |text: &str| {
        let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        Sha256::digest(units)
    };
    for (body, encoding, second) in [
        ("# a", TextEncoding::Utf8, None),
        ("# é€", TextEncoding::Utf8, Some("# Ã©â‚¬")),
        ("\u{feff}# é", TextEncoding::Utf8Bom, None),
    ] {
        let file = format!("{body}{block}");
        let script = Powershell::parse(file.as_bytes()).unwrap();
        assert_eq!((script.body(), script.encoding()), (body, encoding));
        assert_eq!(other(&script), second.map(of), "{body}");
    }
    // Every byte from 0x80 on, as Microsoft's table of the code page has it.
    // The five bytes it leaves undefined are control characters.
    let high: Vec<u8> = (0x80..=0xff).collect();
    let file = [&high, block.as_bytes()].concat();
    let script = Powershell::parse(&file).unwrap();
    let latin: String = ('\u{a0}'..='\u{ff}').collect();
    assert_eq!(
        script.body(),
        format!("€\u{81}‚ƒ„…†‡ˆ‰Š‹Œ\u{8d}Ž\u{8f}\u{90}‘’“”•–—˜™š›œ\u{9d}žŸ{latin}")
    );
    assert_eq!(script.encoding(), TextEncoding::Windows1252);
    assert_eq!(other(&script), None);
}

/// PS-002, PS-004, PS-005 and PS-006: each check of the script parser, in both
/// comment styles, has a row that would be accepted without it. Three have none,
/// as another check rejects each such file too: reversed markers, an empty
/// payload and an empty CMS object. PS-009: a file with no marker text would be
/// rejected without its check too, with another error kind.
#[test]
fn each_check_of_the_powershell_parser_rejects_alone() {
    const MARKERS: &str = "missing or duplicate PowerShell signature markers";
    const BEGIN: &str = "requires a preceding CRLF and CRLF marker lines";
    const END: &str = "end marker must terminate the file with CRLF";
    const PAYLOAD: &str = "empty or oversized PowerShell signature block";
    const LINES: &str = "signature payload requires CRLF lines";
    const COMMENT: &str = "invalid comment delimiters";
    const LENGTH: &str = "invalid PowerShell base64 line length";
    const BASE64: &str = "invalid PowerShell signature base64";
    const NUL: &str = "NUL or unsupported script encoding";
    // The cap on the encoded block, its comment marks and line ends included.
    const CAP: usize = 16 * 1024 * 1024;
    let mut wrong = Vec::new();
    for (xml, open, close) in [(false, "# ", ""), (true, "<!-- ", " -->")] {
        let mut check = |what: &str, bytes: &[u8], expected: &str| {
            let parsed = if xml {
                Powershell::parse_xml(bytes)
            } else {
                Powershell::parse(bytes)
            };
            let got = match parsed {
                Ok(_) => "accepted".to_owned(),
                Err(e) => format!("{:?}: {e:#}", e.kind()),
            };
            if !got.contains(expected) {
                wrong.push(format!(
                    "{what} (xml: {xml}): expected {expected:?}, got {got:?}"
                ));
            }
        };
        let begin = format!("{open}SIG # Begin signature block{close}");
        let end = format!("{open}SIG # End signature block{close}");
        let line = |value: &str| format!("{open}{value}{close}\r\n");
        let block = |payload: &str| format!("\r\n{begin}\r\n{payload}{end}\r\n");
        let good = format!("{open}a{close}\r\n{}", block(&line("AAAA")));

        for (what, text, expected) in [
            ("the good file", good.clone(), "accepted"),
            ("an empty body", block(&line("AAAA")), "accepted"),
            // PS-002: one block, and nothing after it.
            (
                "two blocks",
                format!("{good}{}", block(&line("AAAA"))),
                MARKERS,
            ),
            (
                "a begin marker in the body",
                format!("{begin}\r\n{good}"),
                MARKERS,
            ),
            (
                "an end marker in the body",
                format!("{end}\r\n{good}"),
                MARKERS,
            ),
            ("no begin marker", good.replace(&begin, ""), MARKERS),
            ("no end marker", good.replace(&end, ""), MARKERS),
            (
                "a comment after the block",
                format!("{good}{open}b{close}\r\n"),
                END,
            ),
            ("a blank line after the block", format!("{good}\r\n"), END),
            ("a space after the block", format!("{good} "), END),
            // PS-004: the marker lines.
            (
                "a block with no line before it",
                good[good.find(&begin).unwrap()..].to_owned(),
                BEGIN,
            ),
            (
                "LF before the begin marker",
                good.replace(&format!("\r\n{begin}"), &format!("\n{begin}")),
                BEGIN,
            ),
            (
                "LF after the begin marker",
                good.replace(&format!("{begin}\r\n"), &format!("{begin}\n")),
                BEGIN,
            ),
            (
                "a space after the begin marker",
                good.replace(&begin, &format!("{begin} ")),
                BEGIN,
            ),
            (
                "LF after the end marker",
                good.replace(&format!("{end}\r\n"), &format!("{end}\n")),
                END,
            ),
            (
                "no line end after the end marker",
                good.trim_end().to_owned(),
                END,
            ),
            (
                "another letter case",
                good.replace("Begin", "begin"),
                MARKERS,
            ),
            // PS-004: the payload lines.
            ("no payload", block(""), PAYLOAD),
            (
                "LF before the end marker",
                block(&line("AAAA").replace("\r\n", "\n")),
                LINES,
            ),
            (
                "no line end before the end marker",
                block(line("AAAA").trim_end_matches("\r\n")),
                LINES,
            ),
            (
                "two spaces after the comment mark",
                block(&line(" AAAA")),
                LENGTH,
            ),
            (
                "a payload line with no comment mark",
                block("AAAA\r\n"),
                COMMENT,
            ),
            (
                "a blank payload line",
                block(&format!("{}\r\n", line("AAAA"))),
                COMMENT,
            ),
            (
                "LF between payload lines",
                block(&format!("{open}AAAA{close}\n{}", line("AAAA"))),
                LENGTH,
            ),
            ("a payload line with no value", block(&line("")), LENGTH),
            (
                "a line with no value before another",
                block(&format!("{}{}", line(""), line("AAAA"))),
                LENGTH,
            ),
            (
                "a payload line of 64",
                block(&line(&"A".repeat(64))),
                "accepted",
            ),
            (
                "a payload line of 68",
                block(&line(&"A".repeat(68))),
                LENGTH,
            ),
            ("a payload line of 5", block(&line("AAAAA")), LENGTH),
            (
                "lines of 5 and 3, right when joined",
                block(&format!("{}{}", line("AAAAA"), line("AAA"))),
                LENGTH,
            ),
            (
                "a short line before another",
                block(&format!("{}{}", line("AAAA"), line("AAAA"))),
                "accepted",
            ),
            ("padded base64", block(&line("AA==")), "accepted"),
            ("bits set under the padding", block(&line("AB==")), BASE64),
            ("base64 with no padding", block(&line("AAAAAAA")), LENGTH),
            (
                "padding before the last line",
                block(&format!("{}{}", line("AA=="), line("AAAA"))),
                BASE64,
            ),
            ("a character outside base64", block(&line("AA-_")), BASE64),
            // PS-009: no marker text at all, or some that is no block.
            (
                "no block",
                format!("{open}a{close}\r\n"),
                "UnsignedPowershell",
            ),
            (
                "marker text and no block",
                format!("{open}SIG # a{close}\r\n"),
                MARKERS,
            ),
            // PS-005: the text.
            ("a NUL", format!("\0{good}"), NUL),
            (
                "a NUL after a byte order mark",
                format!("\u{feff}\0{good}"),
                NUL,
            ),
            // PS-006 and PS-008: UTF-8 without a byte order mark.
            (
                "non-ASCII text",
                format!("{open}\u{e9}{close}{good}"),
                if xml { "must be ASCII" } else { "accepted" },
            ),
            (
                "non-ASCII text after a byte order mark",
                format!("\u{feff}{open}\u{e9}{close}{good}"),
                "accepted",
            ),
        ] {
            check(what, text.as_bytes(), expected);
        }
        if xml {
            // One style a file: the text of the other is refused anywhere.
            check(
                "hash-comment marker text",
                format!("<!-- # SIG # -->{good}").as_bytes(),
                "mixed hash/XML signature styles",
            );
            // Each half of the comment mark alone.
            for payload in ["<!-- AAAA\r\n", "AAAA -->\r\n"] {
                check(payload, block(payload).as_bytes(), COMMENT);
            }
            check(
                "a hash-comment block",
                b"\r\n# SIG # Begin signature block\r\n# AAAA\r\n# SIG # End signature block\r\n",
                "mixed hash/XML signature styles",
            );
        } else {
            check("an XML-comment block", b"\r\n<!-- SIG # Begin signature block -->\r\n<!-- AAAA -->\r\n<!-- SIG # End signature block -->\r\n", "UnsignedPowershell");
        }
        // At the cap the block is read, and fails for its one long line.
        for (length, expected) in [(CAP, LENGTH), (CAP + 1, PAYLOAD)] {
            let fill = length - line("").len();
            check(
                "the cap",
                block(&line(&"A".repeat(fill))).as_bytes(),
                expected,
            );
        }
        // Right lines that fill the cap exactly, and one more. The number of lines
        // is a multiple of four so that the values' length is one too.
        let marks = line("").len();
        let count = CAP.div_ceil(64 + marks).next_multiple_of(4);
        let mut spare = count * (64 + marks) - CAP;
        let mut full = String::with_capacity(CAP);
        for _ in 0..count {
            let cut = spare.min(60);
            spare -= cut;
            full.push_str(&line(&"A".repeat(64 - cut)));
        }
        assert_eq!((full.len(), spare), (CAP, 0));
        check("a block at the cap", block(&full).as_bytes(), "accepted");
        full.push_str(&line("AAAA"));
        check("a block over the cap", block(&full).as_bytes(), PAYLOAD);

        let marked = format!("\u{feff}{good}");
        let little: Vec<u8> = marked.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let big: Vec<u8> = marked.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let mut wide = vec![0xff, 0xfe, 0, 0];
        wide.extend(good.chars().flat_map(|c| (c as u32).to_le_bytes()));
        // A high surrogate in place of the first character after the mark.
        let mut surrogate = little.clone();
        surrogate[2..4].copy_from_slice(&[0, 0xd8]);
        let (utf8, utf16) = ("invalid utf-8", "invalid utf-16");
        // 0xff and the comment mark after it are no byte order mark, and 0xff is
        // neither UTF-8 nor ASCII: Windows-1252 text in a script (PS-010).
        let invalid = [b"\xff", good.as_bytes()].concat();
        let marked_invalid = [b"\xef\xbb\xbf\xff", good.as_bytes()].concat();
        for (what, bytes, expected) in [
            ("UTF-16LE", &little[..], "accepted"),
            ("UTF-16BE", &big, "accepted"),
            ("UTF-16LE with no byte order mark", &little[2..], NUL),
            ("UTF-16BE with no byte order mark", &big[2..], NUL),
            (
                "UTF-16LE with an odd byte",
                &[&little[..], &[0]].concat(),
                "odd-length UTF-16",
            ),
            (
                "UTF-16BE with an odd byte",
                &[&big[..], &[0]].concat(),
                "odd-length UTF-16",
            ),
            ("a lone surrogate", &surrogate, utf16),
            ("UTF-32LE", &wide, NUL),
            (
                "invalid UTF-8",
                &invalid,
                if xml { "must be ASCII" } else { "accepted" },
            ),
            (
                "invalid UTF-8 after a byte order mark",
                &marked_invalid,
                utf8,
            ),
        ] {
            check(what, bytes, expected);
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn wsh_preserves_text_and_hashes_the_insertion_position() {
    for (bytes, kind) in [
        (
            include_bytes!("../../tests/fixtures/good-wsh.vbs").as_slice(),
            WshKind::VbScript,
        ),
        (
            include_bytes!("../../tests/fixtures/good-wsh.js").as_slice(),
            WshKind::JScript,
        ),
    ] {
        let script = Wsh::parse(bytes, kind).unwrap();
        assert_eq!(Wsh::detect(bytes).unwrap(), kind);
        assert_eq!(script.kind(), kind);
        assert_eq!(script.as_bytes(), bytes);
        let mut expected: Vec<_> = script
            .body()
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        expected.extend(script.insertion_position().to_le_bytes());
        assert_eq!(script.authenticode_bytes(), expected);
        let mut hash = Sha256::new();
        script.update_digest(&mut hash);
        assert_eq!(hash.finalize(), Sha256::digest(expected));
    }
}

#[test]
fn rdp_exposes_canonical_bytes_and_explicit_untrusted_setting_coverage() {
    let bytes = include_bytes!("../../tests/fixtures/good.rdp");
    let good = Rdp::parse(bytes).unwrap();
    let changed = Rdp::parse(include_bytes!(
        "../../tests/fixtures/good-rdp-unsigned-change.rdp"
    ))
    .unwrap();
    let bad = Rdp::parse(include_bytes!("../../tests/fixtures/bad-rdp-setting.rdp")).unwrap();
    assert_eq!(good.as_bytes(), bytes);
    assert!(good.decoded_text().contains("\r\n"));
    assert_eq!(good.canonical_bytes(), changed.canonical_bytes());
    assert_ne!(good.canonical_bytes(), bad.canonical_bytes());
    assert_eq!(good.signature(), bad.signature());
    assert_eq!(
        good.signscope(),
        [
            RdpScope::FullAddress,
            RdpScope::ServerPort,
            RdpScope::RedirectClipboard
        ]
    );
    assert_eq!(good.signed_settings()[0].name, "full address");
    assert_eq!(good.unsigned_settings()[0].name, "desktopwidth");
    assert!(good.canonical_bytes().ends_with(&[13, 0, 10, 0, 0, 0]));
}

#[test]
fn wsf_requires_the_xml_adapter_and_never_falls_back_to_comment_only_framing() {
    let result = Wsh::parse(
        include_bytes!("../../tests/fixtures/good-wsh.wsf"),
        WshKind::Wsf,
    );
    #[cfg(feature = "xml")]
    assert!(result.is_ok());
    #[cfg(not(feature = "xml"))]
    assert_eq!(result.unwrap_err().kind(), ErrorKind::UnsupportedWsfXml);
}

#[test]
fn canonical_inputs_pin_bom_line_endings_unicode_offsets_and_rdp_scope_order() {
    let input = include_bytes!("../../tests/fixtures/good-powershell-utf8-bom.ps1");
    let ps = Powershell::parse(input).unwrap();
    assert_eq!(ps.encoding(), TextEncoding::Utf8Bom);
    assert_eq!(ps.body(), "\u{feff}# rssig test-only\r\n# café 😀\r\n");
    let xml =
        Powershell::parse_xml(include_bytes!("../../tests/fixtures/good-psxml.ps1xml")).unwrap();
    assert_eq!(xml.body(), "<Types />\r\n");
    let wsh = Wsh::parse(
        include_bytes!("../../tests/fixtures/good-wsh.vbs"),
        WshKind::VbScript,
    )
    .unwrap();
    assert_eq!(wsh.body(), "' rssig test-only\r\n");
    assert_eq!(wsh.insertion_position(), 19);
    let rdp = Rdp::parse(include_bytes!("../../tests/fixtures/good.rdp")).unwrap();
    let canonical: Vec<_> = "full address:s:example.invalid\r\nserver port:i:3389\r\nredirectclipboard:i:0\r\nsignscope:s:Full Address,Server Port,RedirectClipboard\r\n\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(rdp.canonical_bytes(), canonical);
}

#[test]
fn text_parser_errors_and_unsupported_scope_details_are_typed() {
    for (bytes, kind) in [
        (b"\0".as_slice(), ErrorKind::InvalidPowershell),
        // PS-010: Windows-1252 text with no block.
        (b"\xff".as_slice(), ErrorKind::UnsignedPowershell),
        (
            include_bytes!("../../tests/fixtures/unsigned-powershell.ps1").as_slice(),
            ErrorKind::UnsignedPowershell,
        ),
    ] {
        assert_eq!(Powershell::parse(bytes).unwrap_err().kind(), kind);
    }
    assert_eq!(
        Wsh::parse(b"' unsigned\r\n", WshKind::VbScript)
            .unwrap_err()
            .kind(),
        ErrorKind::UnsignedWsh
    );
    assert_eq!(
        Rdp::parse(include_bytes!("../../tests/fixtures/unsigned.rdp"))
            .unwrap_err()
            .kind(),
        ErrorKind::UnsignedRdp
    );
    // Scope metadata is not normalized or silently ignored.
    let text = String::from_utf8(include_bytes!("../../tests/fixtures/good.rdp").to_vec()).unwrap();
    let text = text.replace("Full Address,Server Port", "Unknown Scope,Server Port");
    let error = Rdp::parse(text.as_bytes()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::UnsupportedRdpScope);
    assert_eq!(error.rdp_scope_entry(), Some("Unknown Scope"));
}

/// Every check of the RDP parser refuses a file that breaks it and nothing
/// else (RDP-002, RDP-004, RDP-005, RDP-010): each row changes good.rdp in one
/// place, and the message tells which check refused it.
#[test]
fn each_check_of_the_rdp_parser_rejects_alone() {
    use base64ct::{Base64, Encoding};
    let good = core::str::from_utf8(include_bytes!("../../tests/fixtures/good.rdp")).unwrap();
    let parse = |bytes: &[u8]| match Rdp::parse(bytes) {
        Ok(_) => "accepted".to_owned(),
        Err(e) => format!("{:?}: {e:#}", e.kind()),
    };
    let mut wrong = Vec::new();
    let mut check = |what: &str, bytes: &[u8], expected: &str| {
        let got = parse(bytes);
        if !got.contains(expected) {
            wrong.push(format!("{what}: expected {expected:?}, got {got:?}"));
        }
    };

    // A line put before the good ones.
    for (line, expected) in [
        ("username:s:a", "accepted"),
        ("username:s:", "accepted"),
        ("username:s:a:b", "accepted"),
        // A name that only starts like a scoped one is another setting.
        ("server port 2:s:a", "accepted"),
        ("username:i:-2147483648", "accepted"),
        ("username:i:+5", "accepted"),
        ("username:b:", "accepted"),
        ("username:b:0aFF", "accepted"),
        ("username:s:a\0b", "NUL or unsupported RDP encoding"),
        ("username:s:a\rb", "lone CR in RDP text"),
        ("", "blank or padded RDP line"),
        (" username:s:a", "blank or padded RDP line"),
        ("username:s:a ", "blank or padded RDP line"),
        ("username", "missing RDP value type"),
        ("username:s", "missing RDP setting value"),
        (":s:a", "invalid RDP setting name"),
        ("username :s:a", "invalid RDP setting name"),
        ("user_name:s:a", "invalid RDP setting name"),
        ("usernamé:s:a", "invalid RDP setting name"),
        // A listed setting that signscope does not name, whatever its type.
        (
            "gatewayhostname:s:a",
            "RDP setting outside the signature scope: gatewayhostname",
        ),
        (
            "gatewayhostname:i:0",
            "RDP setting outside the signature scope: gatewayhostname",
        ),
        (
            "allowed security protocols:s:*",
            "RDP setting outside the signature scope: allowed security protocols",
        ),
        ("eventloguploadaddress:s:a", "accepted"),
        ("armpath:s:a", "accepted"),
        // The two names with a hyphen.
        (
            "pre-authentication server address:s:a",
            "RDP setting outside the signature scope: pre-authentication server address",
        ),
        (
            "require pre-authentication:i:0",
            "RDP setting outside the signature scope: require pre-authentication",
        ),
        (
            "require pre-authentication:s:a",
            "RDP setting outside the signature scope: require pre-authentication",
        ),
        (
            "require pre-authentication:i:0\r\nrequire pre-authentication:i:1",
            "duplicate RDP setting: require pre-authentication",
        ),
        ("Require pre-authentication:i:0", "invalid RDP setting name"),
        ("pre-authentication:s:a", "invalid RDP setting name"),
        ("user-name:s:a", "invalid RDP setting name"),
        ("Username:s:a", "noncanonical RDP setting name casing"),
        // The one name with capitals, in this spelling alone.
        ("SmartRawPrinters:s:*", "accepted"),
        ("smartrawprinters:s:*", "accepted"),
        (
            "SmartRawPrinters:i:1",
            "noncanonical RDP setting name casing",
        ),
        (
            "Smartrawprinters:s:*",
            "noncanonical RDP setting name casing",
        ),
        (
            "SmartRawPrinters:s:*\r\nsmartrawprinters:s:a",
            "duplicate RDP setting: smartrawprinters",
        ),
        ("server port:i:3389", "duplicate RDP setting: server port"),
        (
            "signscope:s:Full Address",
            "duplicate RDP setting: signscope",
        ),
        ("signature:s:AQ==", "duplicate RDP setting: signature"),
        ("username:s:a\tb", "control character in RDP setting"),
        ("username:s:a\u{85}b", "control character in RDP setting"),
        ("username:i:", "invalid RDP integer"),
        ("username:i:a", "invalid RDP integer"),
        ("username:i:2147483648", "invalid RDP integer"),
        ("username:b:abc", "invalid binary RDP setting"),
        ("username:b:zz", "invalid binary RDP setting"),
        ("username:x:a", "unsupported RDP value type"),
        ("username:S:a", "unsupported RDP value type"),
    ] {
        check(line, format!("{line}\r\n{good}").as_bytes(), expected);
    }
    check(
        "a repeat in another case",
        format!("{good}Server Port:i:3389\r\n").as_bytes(),
        "duplicate RDP setting: Server Port",
    );
    for (what, text) in [
        (
            "a blank line between two",
            good.replacen("\r\n", "\r\n\r\n", 1),
        ),
        ("a blank last line", format!("{good}\r\n")),
    ] {
        check(what, text.as_bytes(), "blank or padded RDP line");
    }
    let text = format!("username:s:a:b\r\n{good}");
    let parsed = Rdp::parse(text.as_bytes()).unwrap();
    assert_eq!(parsed.unsigned_settings()[0].value, "a:b");
    // The parser's cap of 16 MiB, reached by one long value.
    for (more, expected) in [(0, "accepted"), (1, "RDP file exceeds 16 MiB limit")] {
        let fill = 16 * 1024 * 1024 - good.len() - "username:s:\r\n".len() + more;
        let text = format!("username:s:{}\r\n{good}", "a".repeat(fill));
        check("16 MiB", text.as_bytes(), expected);
    }
    // The parser's cap of 4,096 settings: the good file has six.
    for (more, expected) in [(4090, "accepted"), (4091, "too many RDP settings")] {
        let more: String = (0..more).map(|i| format!("setting{i}:s:x\r\n")).collect();
        check("settings", format!("{more}{good}").as_bytes(), expected);
    }

    // The bytes the text is decoded from.
    let utf16 =
        |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let marked = utf16(&format!("\u{feff}{good}"));
    check("UTF-16LE", &marked, "accepted");
    let swapped: Vec<u8> = marked.chunks(2).flat_map(|b| [b[1], b[0]]).collect();
    check("UTF-16BE", &swapped, "accepted");
    check(
        "two byte order marks",
        format!("\u{feff}\u{feff}{good}").as_bytes(),
        "invalid RDP setting name",
    );
    check(
        "an odd byte",
        &[marked.as_slice(), &[0]].concat(),
        "odd-length UTF-16 RDP file",
    );
    check(
        "UTF-16LE without a byte order mark",
        &utf16(good),
        "NUL or unsupported RDP encoding",
    );
    let mut surrogate = utf16("\u{feff}username:s:");
    surrogate.extend([0, 0xd8]);
    surrogate.extend(utf16(&format!("\r\n{good}")));
    check("a lone surrogate", &surrogate, "invalid utf-16");
    check(
        "a legacy code page",
        &[b"username:s:caf\xe9\r\n", good.as_bytes()].concat(),
        "invalid utf-8",
    );

    // A line of the good file changed or, with nothing in its place, taken out.
    let line = |name: &str| {
        let start = good.find(&format!("{name}:")).unwrap();
        let end = start + good[start..].find("\r\n").unwrap() + 2;
        &good[start..end]
    };
    let scope = "Full Address,Server Port,RedirectClipboard";
    assert_eq!(line("signscope"), format!("signscope:s:{scope}\r\n"));
    for (name, new, expected) in [
        ("signscope", "", "RDP signature without signscope"),
        ("signature", "", "RDP scope without signature"),
        (
            "signscope",
            "signscope:b:00\r\n",
            "metadata must have string type",
        ),
        (
            "signature",
            "signature:i:1\r\n",
            "metadata must have string type",
        ),
        ("signscope", "signscope:s:\r\n", "empty RDP signature scope"),
        (
            "signscope",
            "signscope:s:Full Address,Full Address\r\n",
            "duplicate RDP scope entry",
        ),
        (
            "signscope",
            "signscope:s:Full Address,DesktopWidth\r\n",
            "UnsupportedRdpScope: ",
        ),
        (
            "signscope",
            "signscope:s:full address\r\n",
            "UnsupportedRdpScope: ",
        ),
        (
            "signscope",
            "signscope:s:Full Address, Server Port\r\n",
            "UnsupportedRdpScope: ",
        ),
        (
            "signscope",
            "signscope:s:Server Port\r\n",
            "must include a nonempty Full Address",
        ),
        (
            "full address",
            "",
            "missing RDP scoped setting: Full Address",
        ),
        (
            "full address",
            "full address:s:\r\n",
            "must include a nonempty Full Address",
        ),
        (
            "server port",
            "server port:s:3389\r\n",
            "incorrect type: Server Port",
        ),
        (
            "signscope",
            "remoteapplicationexpandcmdline:i:1\r\nsignscope:s:Full Address,RemoteApplicationExpandCmdLine\r\n",
            "incorrect type: RemoteApplicationExpandCmdLine",
        ),
        (
            "signscope",
            "remoteapplicationexpandworkingdir:i:1\r\nsignscope:s:Full Address,RemoteApplicationExpandWorkingdir\r\n",
            "incorrect type: RemoteApplicationExpandWorkingdir",
        ),
    ] {
        let text = good.replace(line(name), new);
        check(&format!("{name} as {new:?}"), text.as_bytes(), expected);
    }
    let text = good.replace(
        line("signscope"),
        "alternate full address:s:a\r\nsignscope:s:Alternate Full Address\r\n",
    );
    check(
        "Alternate Full Address alone",
        text.as_bytes(),
        "must include a nonempty Full Address",
    );
    let bare = good
        .replace(line("signscope"), "")
        .replace(line("signature"), "");
    check("neither property", bare.as_bytes(), "UnsignedRdp: ");
    check(
        "neither property, with a pre-authentication setting",
        format!("require pre-authentication:i:1\r\n{bare}").as_bytes(),
        "UnsignedRdp: ",
    );
    check(
        "neither property, and a line that is refused",
        format!("Username:s:a\r\n{bare}").as_bytes(),
        "InvalidRdp: invalid RDP file: noncanonical RDP setting name casing",
    );

    // The framing of the signature value.
    let value = line("signature").trim_end()["signature:s:".len()..].to_owned();
    let blob = Base64::decode_vec(&value).unwrap();
    let framed = |blob: &[u8]| good.replace(&value, &Base64::encode_string(blob));
    check("the same blob", framed(&blob).as_bytes(), "accepted");
    check(
        "no base64",
        good.replace(&value, "!!!!").as_bytes(),
        "invalid RDP signature base64",
    );
    // RDP-011: the two layouts of spaces, and what is near them.
    let runs = |len: usize| -> Vec<&str> {
        value
            .as_bytes()
            .chunks(len)
            .map(|run| core::str::from_utf8(run).unwrap())
            .collect()
    };
    let of_64 = runs(64);
    assert!(of_64.len() > 2 && of_64.last().unwrap().len() < 64);
    let layout = "spaces of an RDP signature follow no known layout";
    let line_end = "blank or padded RDP line";
    let two = format!("{}  ", of_64.join("  "));
    let one = of_64.join(" ");
    for (what, spaced, expected) in [
        ("two spaces after each run", two.clone(), "accepted"),
        ("one space between runs", one.clone(), "accepted"),
        ("two spaces, none at the end", of_64.join("  "), layout),
        ("one space, one at the end", format!("{one} "), layout),
        ("one space, two at the end", format!("{one}  "), layout),
        (
            "two spaces, one at the end",
            format!("{} ", of_64.join("  ")),
            layout,
        ),
        ("two spaces, three at the end", format!("{two} "), layout),
        ("two spaces, four at the end", format!("{two}  "), layout),
        (
            "one gap of one among two",
            two.replacen("  ", " ", 1),
            layout,
        ),
        (
            "one gap of two among one",
            one.replacen(' ', "  ", 1),
            layout,
        ),
        ("one gap missing", one.replacen(' ', "", 1), layout),
        ("three spaces", format!("{}   ", of_64.join("   ")), layout),
        ("runs of 60", format!("{}  ", runs(60).join("  ")), layout),
        ("runs of 68", runs(68).join(" "), layout),
        ("a space before the value", format!(" {one}"), layout),
        ("two spaces before the value", format!("  {two}"), layout),
        ("no run", " ".to_owned(), layout),
        ("no run, two spaces", "  ".to_owned(), layout),
        (
            "a tab for a space",
            one.replace(' ', "\t"),
            "control character",
        ),
        (
            "a no-break space at the end",
            format!("{value}\u{a0}"),
            line_end,
        ),
        (
            "an ideographic space after two",
            format!("{two}\u{3000}"),
            line_end,
        ),
    ] {
        check(what, good.replace(&value, &spaced).as_bytes(), expected);
    }
    // A scope name rssig does not know is reported before any fault of the
    // value: its spaces, wherever they stand, or its base64.
    let unknown = good.replace(scope, &format!("{scope},Unknown"));
    for (what, value_now) in [
        ("two spaces, none at the end", of_64.join("  ")),
        ("one space at the end", format!("{one} ")),
        ("three spaces", of_64.join("   ")),
        ("no base64", "!!!!".to_owned()),
    ] {
        let text = unknown.replace(&value, &value_now);
        let what = format!("an unknown scope name and {what}");
        check(&what, text.as_bytes(), "UnsupportedRdpScope: ");
    }
    // A last run of 64 is a run like the others.
    let full = framed(&[&blob[..], &vec![0; 48 - blob.len() % 48]].concat());
    let start = full.find("signature:s:").unwrap() + "signature:s:".len();
    let full_value = full[start..].trim_end();
    assert_eq!(full_value.len() % 64, 0);
    let full_runs: Vec<_> = full_value
        .as_bytes()
        .chunks(64)
        .map(|run| core::str::from_utf8(run).unwrap())
        .collect();
    for (what, spaced, expected) in [
        (
            "two spaces",
            format!("{}  ", full_runs.join("  ")),
            "length mismatch",
        ),
        (
            "two spaces twice",
            format!("{}    ", full_runs.join("  ")),
            layout,
        ),
        ("one space", full_runs.join(" "), "length mismatch"),
        (
            "one space at the end",
            format!("{} ", full_runs.join(" ")),
            layout,
        ),
        (
            "two spaces after one of 65",
            format!("{}A  ", full_runs.join("  ")),
            layout,
        ),
        (
            "one space before one of 65",
            format!("{}A", full_runs.join(" ")),
            layout,
        ),
    ] {
        let what = format!("a last run of 64, {what}");
        check(
            &what,
            full.replace(full_value, &spaced).as_bytes(),
            expected,
        );
    }
    // Only a string `signature` has a layout, and UTF-16 has the same ones.
    for (what, name, new) in [
        (
            "signature of another type",
            "signature",
            "signature:i:1  \r\n",
        ),
        (
            "signature in capitals",
            "signature",
            "Signature:s:AAAA  \r\n",
        ),
        ("signscope", "signscope", "signscope:s:Full Address  \r\n"),
        ("full address", "full address", "full address:s:a  \r\n"),
    ] {
        let text = good.replace(line(name), new);
        check(&format!("spaces after {what}"), text.as_bytes(), line_end);
    }
    let spaced = good.replace(&value, &two);
    check(
        "two spaces in UTF-16LE",
        &utf16(&format!("\u{feff}{spaced}")),
        "accepted",
    );
    let parsed = Rdp::parse(spaced.as_bytes()).map(|rdp| {
        let plain = Rdp::parse(good.as_bytes()).unwrap();
        assert_eq!(rdp.signature(), plain.signature());
        assert_eq!(rdp.canonical_bytes(), plain.canonical_bytes());
        assert_eq!(rdp.decoded_text(), spaced);
    });
    if parsed.is_err() {
        check("the parts of a spaced file", spaced.as_bytes(), "accepted");
    }
    let padded = (1..3)
        .map(|more| framed(&[&blob[..], &[0; 2][..more]].concat()))
        .find(|text| text.contains('='))
        .unwrap();
    check(
        "no padding",
        padded.replace('=', "").as_bytes(),
        "invalid RDP signature base64",
    );
    assert!(padded.contains("A="));
    check(
        "bits set beside the padding",
        padded.replacen("A=", "B=", 1).as_bytes(),
        "invalid RDP signature base64",
    );
    check(
        "eleven bytes",
        framed(&blob[..11]).as_bytes(),
        "truncated RDP signature header",
    );
    for at in 0..8 {
        let mut changed = blob.clone();
        changed[at] ^= 2;
        check(
            &format!("header byte {at}"),
            framed(&changed).as_bytes(),
            "unsupported RDP signature header",
        );
    }
    let mut empty = blob[..12].to_vec();
    empty[8..].fill(0);
    let mut longer = blob.clone();
    longer[10] ^= 1;
    for (what, changed) in [
        ("no CMS", empty),
        ("a length 65,536 too long", longer),
        ("a byte after the CMS", [&blob[..], &[0]].concat()),
        ("a byte missing", blob[..blob.len() - 1].to_vec()),
    ] {
        check(
            what,
            framed(&changed).as_bytes(),
            "RDP signature length mismatch or trailing data",
        );
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Every check of the WSH parser refuses a script that breaks it and nothing
/// else (WSH-002 to WSH-005, WSH-011): each row changes one accepted script in
/// one place, and the message tells which check refused it.
#[test]
fn each_check_of_the_wsh_parser_rejects_alone() {
    const VB: (WshKind, &str, &str, &str) = (
        WshKind::VbScript,
        "'' SIG '' Begin signature block",
        "'' SIG '' End signature block",
        "'' SIG '' ",
    );
    const JS: (WshKind, &str, &str, &str) = (
        WshKind::JScript,
        "// SIG // Begin signature block",
        "// SIG // End signature block",
        "// SIG // ",
    );
    const WSF: (WshKind, &str, &str, &str) =
        (WshKind::Wsf, "<signature>", "</signature>", "** SIG ** ");
    let styles = if cfg!(feature = "xml") {
        &[VB, JS, WSF][..]
    } else {
        &[VB, JS]
    };
    let mut wrong = Vec::new();
    let mut check = |what: &str, bytes: &[u8], kind: WshKind, expected: &str| {
        let got = match Wsh::parse(bytes, kind) {
            Ok(_) => "accepted".to_owned(),
            Err(e) => format!("{:?}: {e:#}", e.kind()),
        };
        if !got.contains(expected) {
            wrong.push(format!(
                "{kind:?}, {what}: expected {expected:?}, got {got:?}"
            ));
        }
    };
    let utf16 =
        |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };

    for &(kind, begin, end, prefix) in styles {
        let wsf = kind == WshKind::Wsf;
        let (before, after) = if wsf {
            ("<job>x", "</job>\r\n")
        } else {
            ("x\r\n", "")
        };
        let line = format!("{prefix}MAA=\r\n");
        let framed = |payload: &str| format!("{before}\r\n{begin}\r\n{payload}{end}\r\n{after}");
        let good = framed(&line);
        let mut row = |what: &str, text: &str, expected: &str| {
            check(what, text.as_bytes(), kind, expected);
        };
        row("the good script", &good, "accepted");
        let parsed = Wsh::parse(good.as_bytes(), kind).unwrap();
        assert_eq!(parsed.signature(), [0x30, 0]);
        assert_eq!(parsed.body(), format!("{before}{after}"));

        // WSH-003: one block, in its exact framing.
        let count = "missing or duplicate WSH signature markers";
        for (what, text) in [
            ("no begin", good.replace(&format!("{begin}\r\n"), "")),
            ("no end", good.replace(&format!("{end}\r\n"), "")),
            ("neither", good.replace(begin, "").replace(end, "")),
            (
                "two begins",
                good.replace(begin, &format!("{begin}\r\n{begin}")),
            ),
            ("two ends", good.replace(end, &format!("{end}\r\n{end}"))),
        ] {
            row(what, &text, count);
        }
        let lines = "requires preceding CRLF and CRLF marker lines";
        let block = good.strip_prefix(&format!("{before}\r\n")).unwrap();
        row("a block that starts the file", block, lines);
        for (what, from, to) in [
            (
                "LF before the begin",
                format!("\r\n{begin}"),
                format!("\n{begin}"),
            ),
            (
                "LF after the begin",
                format!("{begin}\r\n"),
                format!("{begin}\n"),
            ),
            (
                "text after the begin",
                begin.to_owned(),
                format!("{begin} "),
            ),
        ] {
            row(what, &good.replace(&from, &to), lines);
        }
        row(
            "the end before the begin",
            &format!("{before}\r\n{end}\r\n{begin}\r\n{line}{after}"),
            "reversed signature markers",
        );
        let crlf = "WSH end marker requires CRLF";
        row(
            "LF after the end",
            &good.replace(&format!("{end}\r\n"), &format!("{end}\n")),
            crlf,
        );
        row(
            "nothing after the end",
            &good.replace(&format!("{end}\r\n{after}"), end),
            crlf,
        );
        row(
            "no payload",
            &framed(""),
            "empty or oversized WSH signature",
        );
        row(
            "LF after the payload",
            &framed(&format!("{prefix}MAA=\n")),
            "WSH payload requires CRLF lines",
        );
        let bad_prefix = "invalid WSH signature line prefix";
        row("no prefix", &framed(&format!("MAA=\r\n{line}")), bad_prefix);
        row(
            "a prefix without its space",
            &framed(&line.replace(" M", "M")),
            bad_prefix,
        );
        row("a blank line", &framed(&format!("\r\n{line}")), bad_prefix);
        let length = "invalid WSH base64 line length";
        for (characters, expected) in [
            (0, length),
            (2, length),
            (4, "accepted"),
            (6, length),
            (64, "accepted"),
            (68, length),
        ] {
            row(
                &format!("a line of {characters} characters"),
                &framed(&format!("{prefix}{}\r\n{line}", "A".repeat(characters))),
                expected,
            );
        }
        for (what, value) in [
            ("a character outside the alphabet", "MA*="),
            ("the URL alphabet", "MA-_"),
            ("no padding", "MAA=MAAA"),
            ("bits left over", "MAB="),
        ] {
            row(
                what,
                &framed(&format!("{prefix}{value}\r\n")),
                "invalid WSH base64",
            );
        }
        // Nothing but a closing tag follows the block (WSH-005 has a WSF's).
        if !wsf {
            for more in ["x", "\r\n", " "] {
                row(
                    "text after the block",
                    &format!("{good}{more}"),
                    "WSH signature must terminate the file",
                );
            }
        }

        // WSH-004: no marker of another style, wherever it stands.
        for (other, _, _, marker) in [VB, JS, WSF] {
            if other != kind {
                row(
                    "another WSH style",
                    &good.replacen('x', marker.trim_end(), 1),
                    "mixed or mismatched WSH signature styles",
                );
            }
        }
        for marker in ["# SIG #", "<!-- SIG #"] {
            row(
                "a PowerShell style",
                &good.replacen('x', marker, 1),
                "mixed script signature styles",
            );
        }

        // WSH-011: no marker of the style at all; one part of a block is no
        // unsigned script.
        row("no block", &format!("{before}{after}"), "UnsignedWsh: ");
        for part in [begin, end, prefix.trim_end()] {
            row(
                "a part of a block",
                &format!("{before}\r\n{part}\r\n{after}"),
                count,
            );
        }

        // WSH-002: the bytes the text is decoded from.
        let marked = utf16(&format!("\u{feff}{good}"));
        check("UTF-16LE", &marked, kind, "accepted");
        let swapped: Vec<u8> = marked.chunks(2).flat_map(|b| [b[1], b[0]]).collect();
        check("UTF-16BE", &swapped, kind, "accepted");
        check(
            "UTF-8 with a byte order mark",
            format!("\u{feff}{}", good.replacen('x', "é😀", 1)).as_bytes(),
            kind,
            "accepted",
        );
        check(
            "UTF-8 without one",
            good.replacen('x', "é", 1).as_bytes(),
            kind,
            if wsf { "accepted" } else { "must be ASCII" },
        );
        let legacy: Vec<u8> = good
            .bytes()
            .map(|b| if b == b'x' { 0xe9 } else { b })
            .collect();
        check(
            "a legacy code page",
            &legacy,
            kind,
            if wsf {
                "invalid utf-8"
            } else {
                "must be ASCII"
            },
        );
        check(
            "a legacy code page after a byte order mark",
            &[b"\xef\xbb\xbf".as_slice(), &legacy].concat(),
            kind,
            "invalid utf-8",
        );
        check(
            "an odd byte",
            &[marked.as_slice(), &[0]].concat(),
            kind,
            "odd-length UTF-16 WSH input",
        );
        let mut surrogate = marked.clone();
        surrogate.splice(2..2, [0, 0xd8]);
        check("a lone surrogate", &surrogate, kind, "invalid utf-16");
        check(
            "a NUL",
            good.replacen('x', "\0", 1).as_bytes(),
            kind,
            "NUL or unsupported WSH encoding",
        );
        check(
            "a NUL in UTF-16",
            &utf16(&format!("\u{feff}{}", good.replacen('x', "\0", 1))),
            kind,
            "NUL or unsupported WSH encoding",
        );
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The same for the checks of a WSF's XML (WSH-005): each row is a script in
/// the framing of WSH-003 that one check of its layout refuses.
#[cfg(feature = "xml")]
#[test]
fn each_check_of_a_wsf_layout_rejects_alone() {
    const BLOCK: &str = "\r\n<signature>\r\n** SIG ** MAA=\r\n</signature>\r\n";
    // An element of the name that is not in the markers' spelling.
    const OTHER: &str = "<signature ></signature >";
    let root = "WSF requires an unqualified job or package root";
    let jobs = "a job of a WSF package must be its unqualified child";
    let one = "WSF requires exactly one signature element";
    let element = "invalid WSF signature element";
    let placement = "invalid WSF signature placement";
    let mut wrong = Vec::new();
    for (text, expected) in [
        (format!("<job>{BLOCK}</job>"), "accepted"),
        (
            format!("<?xml version=\"1.0\"?>\r\n<job id=\"a\"><x/>{BLOCK}</job>\r\n<!-- b -->"),
            "accepted",
        ),
        // Not well formed, and read: roxmltree 0.21.3 refuses them (BUILD-T066).
        (
            format!("<job><x xmlns=\"u\" xmlns=\"v\"/>{BLOCK}</job>"),
            "accepted",
        ),
        (format!("<job>&#xD800;{BLOCK}</job>"), "accepted"),
        (
            format!("<?XML version=\"1.0\"?><job>{BLOCK}</job>"),
            "accepted",
        ),
        (format!("<job>{BLOCK}</job"), "InvalidWsh: "),
        (format!("<!DOCTYPE job><job>{BLOCK}</job>"), "DTD detected"),
        (format!("<jobs>{BLOCK}</jobs>"), root),
        (format!("<job xmlns=\"urn:x\">{BLOCK}</job>"), root),
        (
            format!("<package><job/><job>{BLOCK}</job></package>"),
            "accepted",
        ),
        (
            format!("<package><job>{BLOCK}</job><x/></package>"),
            "accepted",
        ),
        (
            format!("<package xmlns=\"urn:x\"><job>{BLOCK}</job></package>"),
            root,
        ),
        (
            format!("<package xmlns:p=\"urn:x\"><p:job/><job>{BLOCK}</job></package>"),
            jobs,
        ),
        (
            format!("<package><job><job/></job><job>{BLOCK}</job></package>"),
            jobs,
        ),
        (
            format!("<package><!--{BLOCK}</job>--></package>"),
            "WSF package has no job",
        ),
        (format!("<package>{OTHER}<job>{BLOCK}</job></package>"), one),
        (
            format!("<package><job>{BLOCK}</job><job></job ></package>"),
            element,
        ),
        (
            format!("<package><job>{BLOCK}</job><job></job></package>"),
            element,
        ),
        // A script is not read as XML: Microsoft's rule for a file that does
        // not open with `<?XML?>`.
        (
            format!("<job><script>a < b && c</script><script>\u{b}</script >{BLOCK}</job>"),
            "accepted",
        ),
        (
            format!("<job><script a='>' b=\"'>\">a & </scripts></script>{BLOCK}</job>"),
            "accepted",
        ),
        (
            format!("<job><script\tsrc=\"a\"/><x>é</x><script\r\n>é & </script>{BLOCK}</job>"),
            "accepted",
        ),
        (
            format!("<job><!-- <script> --><![CDATA[<script>]]><?a <script>?>{BLOCK}</job>"),
            "accepted",
        ),
        // One mark is the encoding's; the parser passes over a second.
        (
            format!(
                "\u{feff}\u{feff}<?xml version=\"1.0\"?><job><script>a & b</script>{BLOCK}</job>"
            ),
            "InvalidWsh: ",
        ),
        (
            format!("\u{feff}\u{feff}<?xml version=\"1.0\"?><job><script>a</script>{BLOCK}</job>"),
            "accepted",
        ),
        // A loose reader may end the script where rssig would not.
        (
            format!("<job><script>a</SCRIPT ><x/><script>b</script>{BLOCK}</job>"),
            "InvalidWsh: ",
        ),
        (
            format!("<job><script>a</script x><x><script>b</script></x>{BLOCK}</job>"),
            "InvalidWsh: ",
        ),
        (
            format!("<job><script>a</script/><x/><script>b</script>{BLOCK}</job>"),
            "InvalidWsh: ",
        ),
        (
            format!("<job><script>& </script-a></scripté></script:a></script>{BLOCK}</job>"),
            "accepted",
        ),
        (
            format!("<job><script><![CDATA[</script x>]]></script>{BLOCK}</job>"),
            "accepted",
        ),
        (
            format!("<job><script><![CDATA[</SCRIPT>]]></script>{BLOCK}</job>"),
            "accepted",
        ),
        // The comment is passed whole: its end is not read as a tag.
        (
            format!("<job><!-- <'--><script>a & b</script>{BLOCK}</job>"),
            "accepted",
        ),
        (
            format!("<job><script></job><signature ></signature ><job></script>{BLOCK}</job>"),
            "accepted",
        ),
        (
            format!("<?XML version=\"1.0\"?><job><script>a & b</script>{BLOCK}</job>"),
            "InvalidWsh: ",
        ),
        (
            format!("<?xml version=\"1.0\"?><job><script>a & b</script>{BLOCK}</job>"),
            "InvalidWsh: ",
        ),
        (format!("<job><x>a & b</x>{BLOCK}</job>"), "InvalidWsh: "),
        (
            format!("<job><scripts>a & b</scripts>{BLOCK}</job>"),
            "InvalidWsh: ",
        ),
        (format!("<job><script>a & b{BLOCK}</job>"), "InvalidWsh: "),
        (format!("<job><script a=\"{BLOCK}</job>"), "InvalidWsh: "),
        (format!("<job><script>{BLOCK}</script></job>"), one),
        // What an XML parser would end after the CDATA section ends here.
        (
            format!("<job><script><![CDATA[</script>]]></script>{BLOCK}</job>"),
            "InvalidWsh: ",
        ),
        (
            format!("<job><job/>{BLOCK}</job>"),
            "nested WSF jobs unsupported",
        ),
        (
            format!("<job xmlns:p=\"urn:x\"><p:job/>{BLOCK}</job>"),
            "nested WSF jobs unsupported",
        ),
        (format!("<job><![CDATA[{BLOCK}]]></job>"), one),
        (format!("<job><!--{BLOCK}--></job>"), one),
        (format!("<job>{OTHER}{BLOCK}</job>"), one),
        (format!("<job><x>{BLOCK}</x></job>"), element),
        (
            format!("<job><![CDATA[{BLOCK}]]><signature a=\"\"></signature ></job>"),
            element,
        ),
        (
            format!("<job xmlns:p=\"urn:x\"><![CDATA[{BLOCK}]]><p:signature></p:signature ></job>"),
            element,
        ),
        (
            format!("<job>{BLOCK}<x/></job>"),
            "WSF signature must be the last child element",
        ),
        // The block stands in text, and the element elsewhere.
        (format!("<job><![CDATA[{BLOCK}]]>{OTHER}</job>"), placement),
        // The same in a comment, whose `</job>` is the last so spelled.
        (
            format!("<job>{OTHER}<!--{BLOCK}</job>--></job >"),
            placement,
        ),
        (format!("<job>{BLOCK} </job>"), placement),
        (format!("<job>{BLOCK}<!-- a --></job>"), placement),
        (
            format!("<job>{BLOCK}</job>\r\n<!-- </job> -->"),
            "ambiguous WSF insertion position",
        ),
    ] {
        let got = match Wsh::parse(text.as_bytes(), WshKind::Wsf) {
            Ok(_) => "accepted".to_owned(),
            Err(e) => format!("{:?}: {e:#}", e.kind()),
        };
        if !got.contains(expected) {
            wrong.push(format!("{text:?}: expected {expected:?}, got {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// WSH-012: what a script holds counts, though it is not read as XML.
#[cfg(feature = "xml")]
#[test]
fn wsh_012_counts_what_a_script_holds() {
    let filled = |count| {
        let text = format!(
            "<job><script>{}</script>\r\n<signature>\r\n** SIG ** MAA=\r\n</signature>\r\n</job>",
            "=".repeat(count)
        );
        Wsh::parse(text.as_bytes(), WshKind::Wsf).map(|_| ())
    };
    filled(1000).unwrap();
    let error = format!("{:#}", filled(1 << 22).unwrap_err());
    assert!(error.contains("too many < and = characters"), "{error}");
}

#[test]
fn truncated_script_and_rdp_inputs_fail_without_panicking() {
    for bytes in [
        include_bytes!("../../tests/fixtures/good-powershell.ps1").as_slice(),
        include_bytes!("../../tests/fixtures/good-powershell-utf16be.ps1").as_slice(),
    ] {
        for end in 0..bytes.len() {
            assert!(Powershell::parse(&bytes[..end]).is_err());
        }
    }
    let bytes = include_bytes!("../../tests/fixtures/good-wsh.js");
    for end in 0..bytes.len() {
        assert!(Wsh::parse(&bytes[..end], WshKind::JScript).is_err());
    }
    let bytes = include_bytes!("../../tests/fixtures/good-psxml.ps1xml");
    for end in 0..bytes.len() {
        assert!(Powershell::parse_xml(&bytes[..end]).is_err());
    }
    let bytes = include_bytes!("../../tests/fixtures/good-rdp-utf16be.rdp");
    for end in 0..bytes.len() {
        if end != bytes.len() - 4 {
            assert!(Rdp::parse(&bytes[..end]).is_err());
        }
    }
}

#[cfg(feature = "xml")]
#[test]
fn wsf_xml_adapter_rejects_malformed_placement_and_dtds() {
    for bytes in [
        include_bytes!("../../tests/fixtures/bad-wsh-xml.wsf").as_slice(),
        include_bytes!("../../tests/fixtures/bad-wsh-dtd.wsf").as_slice(),
        include_bytes!("../../tests/fixtures/bad-wsh-placement.wsf").as_slice(),
    ] {
        assert_eq!(
            Wsh::parse(bytes, WshKind::Wsf).unwrap_err().kind(),
            ErrorKind::InvalidWsh
        );
    }
    let bytes = include_bytes!("../../tests/fixtures/good-wsh.wsf");
    let wsf = Wsh::parse(bytes, WshKind::Wsf).unwrap();
    assert_eq!(
        wsf.body(),
        "<job id=\"rssig\"><!-- rssig test-only --></job>\r\n"
    );
    assert_eq!(wsf.insertion_position(), 40);
}
