//! What a CMS SignedData holds, taken apart for the references.
use crate::der::{self, Element};

const NESTED: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 2, 4, 1];
const MICROSOFT_TOKEN: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 3, 3, 1];
const CMS_TOKEN: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 16, 2, 14];
const COUNTERSIGNATURE: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 6];
const SIGNING_TIME: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 5];
const DATA: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 7, 1];
const SIGNED_DATA: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 7, 2];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stamp {
    /// An RFC 3161 token, whole.
    Token(Vec<u8>),
    /// A PKCS #9 countersignature, as a detached SignedData of its own.
    Counter(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Timestamp {
    pub stamp: Stamp,
    /// The time it states, when one can be read.
    pub at: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Signer {
    /// The octets a timestamp of this signer covers.
    pub signature: Vec<u8>,
    pub timestamps: Vec<Timestamp>,
    /// Each nested signature, whole.
    pub nested: Vec<Vec<u8>>,
    /// An unsigned attribute could not be taken apart.
    lost: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    /// The SignedData as a reference is given it.
    pub cms: Vec<u8>,
    /// What it signs, when that is not inside `cms`.
    pub content: Option<Vec<u8>>,
    pub signers: Vec<Signer>,
    /// A signer or an unsigned attribute could not be taken apart, so what it
    /// holds is not asked about on its own.
    pub lost: bool,
}

/// Take `cms` apart. Authenticode content is no OCTET STRING, so no reader of
/// RFC 5652 finds it there: it is taken out, and its contents, which is what
/// Authenticode signs, are given beside a SignedData that is otherwise the
/// file's, octet for octet within each field. `detached` is what the file
/// says a detached signature covers. A SignedData this cannot take apart goes
/// to the references as it is.
pub fn read(cms: &[u8], detached: Option<&[u8]>) -> Signature {
    let whole = der::first(cms).map_or(cms, |(element, _)| element.full);
    let (cms, content) = match detached {
        Some(content) => (whole.to_vec(), Some(content.to_vec())),
        None => match without_content(whole) {
            Some((cms, content)) => (cms, Some(content)),
            None => (whole.to_vec(), None),
        },
    };
    let signers = signers(whole);
    Signature {
        cms,
        content,
        lost: signers
            .as_ref()
            .is_none_or(|signers| signers.iter().any(|signer| signer.lost)),
        signers: signers.unwrap_or_default(),
    }
}

/// The fields of the SignedData.
fn fields(cms: &[u8]) -> Option<Vec<Element<'_>>> {
    let outer = der::all(der::first(cms)?.0.body)?;
    der::all(der::first(outer.get(1)?.body)?.0.body)
}

fn without_content(cms: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let outer = der::all(der::first(cms)?.0.body)?;
    let mut fields = fields(cms)?;
    let encapsulated = der::all(fields.get(2)?.body)?;
    let content = der::first(encapsulated.get(1)?.body)?.0;
    if content.tag == 4 {
        return None;
    }
    let bare = der::encode(0x30, &[encapsulated[0].full]);
    fields[2].full = &bare;
    let fields: Vec<&[u8]> = fields.iter().map(|field| field.full).collect();
    let signed = der::encode(0x30, &fields);
    let cms = der::encode(0x30, &[outer[0].full, &der::encode(0xa0, &[&signed])]);
    Some((cms, content.body.to_vec()))
}

fn signers(cms: &[u8]) -> Option<Vec<Signer>> {
    let fields = fields(cms)?;
    let certificates = fields.iter().find(|field| field.tag == 0xa0);
    let infos = fields.iter().skip(3).find(|field| field.tag == 0x31)?;
    der::all(infos.body)?
        .iter()
        .map(|info| signer(*info, certificates.map(|found| found.full)))
        .collect()
}

type Attribute<'a> = (&'a [u8], Vec<Element<'a>>);

/// The attributes of a SignerInfo under `tag`, each type and its values, and
/// whether one of them could not be taken apart.
fn attributes<'a>(info: &[Element<'a>], tag: u8) -> (Vec<Attribute<'a>>, bool) {
    let Some(set) = info.iter().skip(3).find(|field| field.tag == tag) else {
        return (Vec::new(), false);
    };
    let Some(all) = der::all(set.body) else {
        return (Vec::new(), true);
    };
    let read = |attribute: &Element<'a>| {
        let parts = der::all(attribute.body)?;
        Some((parts.first()?.body, der::all(parts.get(1)?.body)?))
    };
    let found: Vec<_> = all.iter().filter_map(read).collect();
    let lost = found.len() < all.len();
    (found, lost)
}

fn signer(info: Element<'_>, certificates: Option<&[u8]>) -> Option<Signer> {
    let fields = der::all(info.body)?;
    let mut found = Signer {
        signature: fields.iter().find(|field| field.tag == 4)?.body.to_vec(),
        ..Signer::default()
    };
    let (unsigned, lost) = attributes(&fields, 0xa1);
    found.lost = lost;
    for (kind, values) in unsigned {
        for value in values {
            if kind == NESTED {
                found.nested.push(value.full.to_vec());
            } else if kind == MICROSOFT_TOKEN || kind == CMS_TOKEN {
                found.timestamps.push(Timestamp {
                    at: token_time(value.full),
                    stamp: Stamp::Token(value.full.to_vec()),
                });
            } else if kind == COUNTERSIGNATURE {
                found.timestamps.push(Timestamp {
                    at: der::all(value.body).and_then(|info| {
                        let (signed, _) = attributes(&info, 0xa0);
                        let (_, times) = signed.iter().find(|(kind, _)| *kind == SIGNING_TIME)?;
                        der::time(*times.first()?)
                    }),
                    stamp: Stamp::Counter(counter(value, certificates)?),
                });
            }
        }
    }
    Some(found)
}

fn token_time(token: &[u8]) -> Option<u64> {
    let fields = fields(token)?;
    let encapsulated = der::all(fields.get(2)?.body)?;
    let octets = der::first(encapsulated.get(1)?.body)?.0;
    let info = der::all(der::first(octets.body)?.0.body)?;
    der::time(*info.get(4)?)
}

/// OpenSSL has no call for a countersignature. One is a SignerInfo over the
/// signature it stands in, so it is given as a detached SignedData that holds
/// it, with the certificates of the signature.
fn counter(info: Element<'_>, certificates: Option<&[u8]>) -> Option<Vec<u8>> {
    let digest = *der::all(info.body)?.get(2)?;
    let signed = der::encode(
        0x30,
        &[
            &[2, 1, 1],
            &der::encode(0x31, &[digest.full]),
            &der::encode(0x30, &[&der::encode(6, &[DATA])]),
            certificates.unwrap_or_default(),
            &der::encode(0x31, &[info.full]),
        ],
    );
    Some(der::encode(
        0x30,
        &[
            &der::encode(6, &[SIGNED_DATA]),
            &der::encode(0xa0, &[&signed]),
        ],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_part_that_cannot_be_taken_apart_is_lost_and_not_forgotten() {
        let read = |values: &[u8]| {
            let attribute = der::encode(0x30, &[&der::encode(6, &[CMS_TOKEN]), values]);
            let info = der::encode(
                0x30,
                &[
                    &[2, 1, 1],
                    &der::encode(0x30, &[]),
                    &der::encode(0x30, &[]),
                    &der::encode(4, &[b"signature"]),
                    &der::encode(0xa1, &[&attribute]),
                ],
            );
            let fields = [
                &[2, 1, 1][..],
                &der::encode(0x31, &[]),
                &der::encode(0x30, &[&der::encode(6, &[DATA])]),
                &der::encode(0x31, &[&info]),
            ];
            let signed = der::encode(0xa0, &[&der::encode(0x30, &fields)]);
            super::read(
                &der::encode(0x30, &[&der::encode(6, &[SIGNED_DATA]), &signed]),
                None,
            )
        };
        let whole = read(&der::encode(0x31, &[&der::encode(0x30, &[])]));
        assert!(!whole.lost && whole.signers[0].timestamps.len() == 1);
        // Its value has an indefinite length.
        let lost = read(&der::encode(0x31, &[&[0x30, 0x80, 0, 0]]));
        assert!(lost.lost && lost.signers[0].timestamps.is_empty());
        assert!(super::read(b"\x30\x00", None).lost);
    }
}
