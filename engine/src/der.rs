//! Small, bounded DER reader for the legacy PKCS#7 Authenticode envelope.
use alloc::vec::Vec;
use anyhow::{Result, bail, ensure};

#[derive(Clone, Copy, Debug)]
pub(crate) struct Node<'a> {
    pub tag: u8,
    pub full: &'a [u8],
    pub body: &'a [u8],
}

pub(crate) fn take<'a>(input: &mut &'a [u8]) -> Result<Node<'a>> {
    let original = *input;
    ensure!(original.len() >= 2, "truncated DER header");
    let tag = original[0];
    ensure!(tag != 0, "end-of-contents is forbidden in DER");
    ensure!(tag & 31 != 31, "high-tag-number DER is unsupported");
    sized(input, 1)
}

/// [`take`], of a tag number of 31 or more too, up to `i32::MAX`, as OpenSSL
/// reads one: such a node's `tag` is its first identifier octet, which holds
/// the class and the form and not the number.
#[cfg(feature = "verify-core")]
pub(crate) fn take_any<'a>(input: &mut &'a [u8]) -> Result<Node<'a>> {
    if input.first().is_none_or(|first| first & 31 != 31) {
        return take(input);
    }
    let mut number = 0u32;
    for (at, octet) in input.iter().enumerate().skip(1) {
        ensure!(number <= (i32::MAX as u32) >> 7, "DER tag number overflow");
        number = number << 7 | u32::from(octet & 127);
        ensure!(number != 0, "noncanonical DER tag number");
        if octet & 128 == 0 {
            ensure!(number >= 31, "noncanonical DER tag number");
            return sized(input, at + 1);
        }
    }
    anyhow::bail!("truncated DER header")
}

/// The element at the start of `input` whose identifier has `identifier`
/// octets.
fn sized<'a>(input: &mut &'a [u8], identifier: usize) -> Result<Node<'a>> {
    let original = *input;
    ensure!(original.len() > identifier, "truncated DER header");
    let tag = original[0];
    let mut header = identifier + 1;
    let mut len = original[identifier] as usize;
    if len & 128 != 0 {
        let count = len & 127;
        ensure!(count > 0 && count <= 4, "invalid DER length");
        ensure!(
            original.len() >= header + count && original[header] != 0,
            "invalid DER length"
        );
        len = 0;
        for b in &original[header..header + count] {
            len = (len << 8) | *b as usize;
        }
        ensure!(len >= 128, "noncanonical DER length");
        header += count;
    }
    let end = header
        .checked_add(len)
        .ok_or_else(|| anyhow::anyhow!("DER length overflow"))?;
    ensure!(end <= original.len(), "truncated DER value");
    *input = &original[end..];
    Ok(Node {
        tag,
        full: &original[..end],
        body: &original[header..end],
    })
}

pub(crate) fn one(input: &[u8], tag: u8) -> Result<Node<'_>> {
    let mut remaining = input;
    let node = take(&mut remaining)?;
    ensure!(remaining.is_empty(), "trailing DER data");
    node.expect(tag)
}

/// The most children read of one element (LIMIT-T035).
pub(crate) const MAX_CHILDREN: usize = 16_384;

impl<'a> Node<'a> {
    pub fn expect(self, tag: u8) -> Result<Self> {
        ensure!(
            self.tag == tag,
            "expected DER tag {tag:#x}, got {:#x}",
            self.tag
        );
        Ok(self)
    }
    pub fn children(self) -> Result<Vec<Node<'a>>> {
        let mut bytes = self.body;
        let mut result = Vec::new();
        while !bytes.is_empty() {
            ensure!(result.len() < MAX_CHILDREN, "too many DER elements");
            result.push(take(&mut bytes)?);
        }
        Ok(result)
    }
}

pub(crate) fn oid(node: Node<'_>, expected: &[u8]) -> bool {
    node.tag == 6 && node.body == expected
}

pub(crate) fn fields(node: Node<'_>, count: usize) -> Result<Vec<Node<'_>>> {
    let fields = node.children()?;
    if fields.len() != count {
        bail!("expected {count} DER fields, got {}", fields.len());
    }
    Ok(fields)
}

/// The issuer Name of a certificate or CRL, as encoded in `der`, without
/// decoding the rest. `version_tag` is the optional leading version field's
/// tag (`0xa0` in a certificate, `0x02` in a CRL) and `index` the issuer's
/// position after it (2 in a certificate, 1 in a CRL).
#[cfg(feature = "verify-core")]
pub(crate) fn tbs_issuer(der: &[u8], version_tag: u8, index: usize) -> Option<&[u8]> {
    let fields = one(der, 0x30).ok()?.children().ok()?;
    let tbs = fields.first()?.expect(0x30).ok()?.children().ok()?;
    let at = index + usize::from(tbs.first().is_some_and(|f| f.tag == version_tag));
    Some(tbs.get(at)?.expect(0x30).ok()?.full)
}

#[cfg(all(test, feature = "verify-core"))]
mod tests {
    use super::{take, tbs_issuer};
    use ::der::{Decode, Encode};
    use alloc::vec::Vec;

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        assert!(body.len() < 128);
        let mut out = alloc::vec![tag, body.len() as u8];
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn reads_the_issuer_with_and_without_a_version() {
        let name = tlv(0x30, &tlv(0x31, &tlv(0x30, b"\x06\x03\x55\x04\x03")));
        let alg = tlv(0x30, &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2]));
        let wrap = |tbs: Vec<u8>| {
            tlv(
                0x30,
                &[tlv(0x30, &tbs), alg.clone(), tlv(0x03, &[0])].concat(),
            )
        };
        // A v1 CRL: signature, issuer.
        let v1 = wrap([alg.clone(), name.clone()].concat());
        assert_eq!(tbs_issuer(&v1, 0x02, 1), Some(name.as_slice()));
        // A v2 CRL: version INTEGER, signature, issuer.
        let v2 = wrap([tlv(0x02, &[1]), alg.clone(), name.clone()].concat());
        assert_eq!(tbs_issuer(&v2, 0x02, 1), Some(name.as_slice()));
        // A certificate: [0] version, serial, signature, issuer.
        let cert = wrap(
            [
                tlv(0xa0, &tlv(0x02, &[2])),
                tlv(0x02, &[7]),
                alg.clone(),
                name.clone(),
            ]
            .concat(),
        );
        assert_eq!(tbs_issuer(&cert, 0xa0, 2), Some(name.as_slice()));
        // Too few fields, a non-SEQUENCE issuer, truncation and trailing data.
        assert_eq!(tbs_issuer(&wrap(alg.clone()), 0x02, 1), None);
        assert_eq!(
            tbs_issuer(&wrap([alg.clone(), tlv(0x02, &[1])].concat()), 0x02, 1),
            None
        );
        assert_eq!(tbs_issuer(&v2[..v2.len() - 1], 0x02, 1), None);
        assert_eq!(tbs_issuer(&[v2.as_slice(), &[0]].concat(), 0x02, 1), None);
        assert_eq!(tbs_issuer(&[], 0x02, 1), None);
    }

    /// A length is read in its shortest form alone, of up to four octets.
    #[test]
    fn a_length_is_read_in_its_shortest_form() {
        let whole = |length: &[u8], octets: usize| {
            let der = [&[0x04][..], length, &alloc::vec![0; octets]].concat();
            take(&mut der.as_slice()).is_ok_and(|node| node.body.len() == octets)
        };
        assert!(whole(&[0x7f], 0x7f) && whole(&[0x81, 0x80], 0x80));
        assert!(whole(&[0x82, 1, 0], 0x100) && whole(&[0x84, 1, 0, 0, 0], 1 << 24));
        assert!(!whole(&[0x81, 0x7f], 0x7f) && !whole(&[0x82, 0, 0x80], 0x80));
        assert!(!whole(&[0x80], 0) && !whole(&[0x81, 0], 0) && !whole(&[0x81], 0));
    }

    #[test]
    fn matches_the_decoded_issuer_of_committed_fixtures() {
        let dir = concat!(
            concat!(env!("CARGO_MANIFEST_DIR"), "/.."),
            "/tests/fixtures/"
        );
        let crl = std::fs::read(alloc::format!("{dir}good.crl")).unwrap();
        let decoded = crate::x509_model::CertificateList::from_der(&crl).unwrap();
        assert_eq!(
            tbs_issuer(&crl, 0x02, 1).unwrap(),
            decoded.tbs_cert_list.issuer.to_der().unwrap()
        );
        let cert = std::fs::read(alloc::format!("{dir}path-issuer.der")).unwrap();
        let decoded = crate::x509_model::Certificate::from_der(&cert).unwrap();
        assert_eq!(
            tbs_issuer(&cert, 0xa0, 2).unwrap(),
            decoded.tbs_certificate.issuer.to_der().unwrap()
        );
    }
}
