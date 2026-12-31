//! Hash-comment and XML-comment PowerShell Authenticode signatures; scripts are never executed.
use super::{Error, ErrorKind, TextEncoding};
use alloc::{borrow::ToOwned, string::String, vec::Vec};
use anyhow::{Result, ensure};
use base64ct::{Base64, Encoding};

const BEGIN: &str = "# SIG # Begin signature block";
const END: &str = "# SIG # End signature block";
pub(crate) const PREFIX: &str = "\r\n# SIG # Begin signature block\r\n";
pub(crate) const SUFFIX: &str = "# SIG # End signature block\r\n";
pub(crate) const MAX_SIGNATURE_TEXT: usize = 16 * 1024 * 1024;

/// Untrusted hash-comment or XML-comment script, borrowing the exact stored bytes.
/// Decoding, block framing, and canonical bytes do not authenticate the script.
#[derive(Debug)]
pub struct Powershell<'a> {
    bytes: &'a [u8],
    body: String,
    encoding: TextEncoding,
    /// The body's bytes, where they are two texts: UTF-8, as `body` has it,
    /// and Windows-1252 (PS-010).
    windows_1252: Option<&'a [u8]>,
    signature: Vec<u8>,
}

/// A byte of Windows-1252 text. The five bytes the code page leaves undefined
/// are the control characters of their number, as Windows reads them.
fn windows_1252(byte: u8) -> char {
    const HIGH: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž',
        '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}',
        'ž', 'Ÿ',
    ];
    match byte {
        0x80..=0x9f => HIGH[usize::from(byte - 0x80)],
        _ => char::from(byte),
    }
}

fn decode(bytes: &[u8]) -> Result<(String, TextEncoding)> {
    let mut encoding = TextEncoding::detect(bytes);
    let text = if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        ensure!(
            bytes.len().is_multiple_of(2),
            "odd-length UTF-16 PowerShell script"
        );
        let little = bytes[0] == 0xff;
        let units: Vec<_> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| {
                let pair = [b[0], b[1]];
                if little {
                    u16::from_le_bytes(pair)
                } else {
                    u16::from_be_bytes(pair)
                }
            })
            .collect();
        String::from_utf16(&units)?
    } else {
        match core::str::from_utf8(bytes) {
            Ok(text) => text.to_owned(),
            Err(_) if encoding == TextEncoding::Utf8 => {
                encoding = TextEncoding::Windows1252;
                let chars = || bytes.iter().map(|byte| windows_1252(*byte));
                // Reserved whole: a string that grows holds up to twice its text.
                let mut text = String::with_capacity(chars().map(char::len_utf8).sum());
                text.extend(chars());
                text
            }
            Err(error) => return Err(error.into()),
        }
    };
    ensure!(
        !text.contains('\0'),
        "NUL or unsupported script encoding (UTF-16 requires a BOM)"
    );
    Ok((text, encoding))
}

impl<'a> Powershell<'a> {
    /// Parse a hash-comment block, without interpreting the script or CMS.
    pub fn parse(bytes: &'a [u8]) -> core::result::Result<Self, Error> {
        Self::parse_style(bytes, false).map_err(|e| Error::new(ErrorKind::InvalidPowershell, e))
    }
    /// Parse XML-comment framing; this is not XMLDSig or XML validation.
    pub fn parse_xml(bytes: &'a [u8]) -> core::result::Result<Self, Error> {
        Self::parse_style(bytes, true).map_err(|e| Error::new(ErrorKind::InvalidPowershell, e))
    }
    fn parse_style(bytes: &'a [u8], xml: bool) -> Result<Self> {
        if xml
            && !bytes.starts_with(&[0xef, 0xbb, 0xbf])
            && !bytes.starts_with(&[0xff, 0xfe])
            && !bytes.starts_with(&[0xfe, 0xff])
        {
            ensure!(
                bytes.is_ascii(),
                "BOM-less PowerShell XML must be ASCII; Unicode requires a BOM"
            );
        }
        let (begin, end, prefix, suffix, comment_start, comment_end, hint) = if xml {
            (
                "<!-- SIG # Begin signature block -->",
                "<!-- SIG # End signature block -->",
                "\r\n<!-- SIG # Begin signature block -->\r\n",
                "<!-- SIG # End signature block -->\r\n",
                "<!-- ",
                " -->",
                "SIG #",
            )
        } else {
            (BEGIN, END, PREFIX, SUFFIX, "# ", "", "# SIG #")
        };
        let (mut text, encoding) = decode(bytes)?;
        if !text.contains(hint) {
            return Err(Error::new(
                ErrorKind::UnsignedPowershell,
                anyhow::anyhow!("PowerShell script has no signature block"),
            )
            .into());
        }
        if xml {
            ensure!(
                !text.contains("# SIG #"),
                "mixed hash/XML signature styles are unsupported"
            );
        }
        ensure!(
            text.matches(begin).count() == 1 && text.matches(end).count() == 1,
            "missing or duplicate PowerShell signature markers"
        );
        let start = text.find(prefix).ok_or_else(|| {
            anyhow::anyhow!(
                "PowerShell signature block requires a preceding CRLF and CRLF marker lines"
            )
        })?;
        let encoded_start = start + prefix.len();
        let before_end = text.strip_suffix(suffix).ok_or_else(|| {
            anyhow::anyhow!("PowerShell signature end marker must terminate the file with CRLF")
        })?;
        ensure!(
            encoded_start <= before_end.len(),
            "reversed PowerShell signature markers"
        );
        let encoded = &before_end[encoded_start..];
        ensure!(
            !encoded.is_empty() && encoded.len() <= MAX_SIGNATURE_TEXT,
            "empty or oversized PowerShell signature block"
        );
        let lines = encoded
            .strip_suffix("\r\n")
            .ok_or_else(|| anyhow::anyhow!("PowerShell signature payload requires CRLF lines"))?;
        let mut base64 = String::with_capacity(lines.len());
        for line in lines.split("\r\n") {
            let value = line
                .strip_prefix(comment_start)
                .and_then(|v| v.strip_suffix(comment_end))
                .ok_or_else(|| {
                    anyhow::anyhow!("PowerShell signature line has invalid comment delimiters")
                })?;
            ensure!(
                !value.is_empty() && value.len() <= 64 && value.len().is_multiple_of(4),
                "invalid PowerShell base64 line length"
            );
            base64.push_str(value);
        }
        let signature = Base64::decode_vec(&base64)
            .map_err(|e| anyhow::anyhow!("invalid PowerShell signature base64: {e}"))?;
        ensure!(!signature.is_empty(), "empty PowerShell CMS signature");
        text.truncate(start);
        Ok(Self {
            bytes,
            // Of UTF-8 without a mark, text and bytes have one length.
            windows_1252: (encoding == TextEncoding::Utf8 && !text.is_ascii())
                .then(|| &bytes[..start]),
            body: text,
            encoding,
            signature,
        })
    }
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
    pub fn encoding(&self) -> TextEncoding {
        self.encoding
    }
    /// Decoded body excluding the signature block; BOM treatment is format-specific.
    pub fn body(&self) -> &str {
        &self.body
    }
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
    /// Canonical hash input: decoded body in UTF-16LE, including a stored BOM.
    /// A signature may be over another reading: `update_windows_1252_digest`.
    pub fn authenticode_bytes(&self) -> Vec<u8> {
        self.body
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect()
    }
    pub fn update_digest(&self, digest: &mut impl digest::Update) {
        for unit in self.body.encode_utf16() {
            digest.update(&unit.to_le_bytes());
        }
    }
    /// The hash input of the body read as Windows-1252, where that is another
    /// text than `body`: a hash-comment script in UTF-8 beyond ASCII without a
    /// byte order mark, which Windows may have signed so (PS-010). `false`, and
    /// nothing fed, for any other.
    pub fn update_windows_1252_digest(&self, digest: &mut impl digest::Update) -> bool {
        for byte in self.windows_1252.unwrap_or_default() {
            // Each character of the code page is one UTF-16 unit.
            digest.update(&(windows_1252(*byte) as u16).to_le_bytes());
        }
        self.windows_1252.is_some()
    }
}
