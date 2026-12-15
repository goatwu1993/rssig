//! What the `match_tsa_name` fuzz target runs (TSA-T005): how it splits its
//! input into a TSTInfo `tsa` field and a TSA certificate's subject and
//! subjectAltNames, the calls it makes to TSA-006's matcher through the
//! engine's fuzzing-only `fuzz_tsa_name`, and the properties it asserts, in
//! one file that the target (`fuzz/fuzz_targets/match_tsa_name.rs`) and the
//! engine's seed tests (`engine/src/tests/tsa_name_seeds.rs`) both include,
//! so the tests that its seeds reach the matcher run exactly what the target
//! runs. The includer provides `fuzz_tsa_name` and `VerificationError`: the
//! target the public ones (`fuzz_tsa_name` exists only with the `fuzzing`
//! feature), the tests the engine's own.
//!
//! Beyond "no panic" it asserts what TSA-006 (`docs/tsa.md`) states:
//!
//! - a verdict depends on the field and the certificate alone, so the same
//!   input gives the same result twice;
//! - matching is equality, so a name matches itself: "A directoryName
//!   matches that certificate's subject [...] by OpenSSL's name comparison",
//!   which CRL-041 defines as OpenSSL's `X509_NAME_cmp` (the same RDNs in
//!   order, an RDN's attributes as a multiset, values of the string types it
//!   reads as text compared as text, whichever of those types holds them,
//!   after folding ASCII case and ASCII white space, and any other value by
//!   its exact bytes; a name holding a BMPString or UTF8String that is no
//!   Unicode text matches only its own bytes as x509-cert writes them back),
//!   and "Any other GeneralName matches a subjectAltName entry whose DER is
//!   the same". A field whose GeneralName is the certificate's subject, or
//!   its only subjectAltName entry, is never a `tsa_name_mismatch`; it may
//!   still be malformed, which TSA-006 rejects first;
//! - and, being equality, matching is symmetric: a directoryName compared
//!   with a subject, and a GeneralName other than a directoryName compared
//!   with a one-entry subjectAltName, give the same verdict with the two
//!   names swapped, whenever both ways are a match or a mismatch.

use super::{VerificationError, fuzz_tsa_name};

/// At most this many subjectAltName extensions are read from an input; the
/// rest of it is one more, whole.
const ALT_NAMES: usize = 8;

/// The empty Name, the subject when a property needs one that decodes and
/// matches no GeneralName but a directoryName holding it.
const EMPTY_NAME: &[u8] = &[0x30, 0x00];

/// What one call of the matcher found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// No certificate can carry the input (its subject does not decode as a
    /// Name, or a subjectAltName value is longer than the `der` crate
    /// encodes, 256 MiB): no call.
    NoCertificate,
    /// The field names the certificate.
    Match,
    /// TSA-006's rejection: `details.reason` is `tsa_name_mismatch`.
    Mismatch,
    /// Any other error: a malformed field or subjectAltName (TSA-006), a
    /// budget limit.
    Malformed,
}

/// Which call of [`run`] a verdict is from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Call {
    /// The input as it is split.
    Input,
    /// The field's directoryName against a certificate whose subject is the
    /// Name it holds, with no subjectAltName.
    NameAsSubject,
    /// The field's GeneralName against a certificate whose only
    /// subjectAltName holds just that GeneralName.
    NameAsAltName,
    /// The input's subject as the field's directoryName, against a
    /// certificate whose subject is the field's Name.
    SwappedSubject,
    /// The only entry of the input's first subjectAltName as the field,
    /// against a subjectAltName holding just the field's GeneralName.
    SwappedAltName,
}

fn verdict(outcome: &Option<Result<(), VerificationError>>) -> Verdict {
    match outcome {
        None => Verdict::NoCertificate,
        Some(Ok(())) => Verdict::Match,
        Some(Err(error))
            if error.details.get("reason").and_then(|r| r.as_str())
                == Some("tsa_name_mismatch") =>
        {
            Verdict::Mismatch
        }
        Some(Err(_)) => Verdict::Malformed,
    }
}

/// Split `data` into DER objects by their outer length, at most
/// `2 + ALT_NAMES`, then whatever is left as one more object, whole: so a
/// trailing object that does not fit is passed on for the matcher to reject.
fn objects(mut data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while out.len() < 2 + ALT_NAMES {
        let Some((header, len)) = header(data) else {
            break;
        };
        let end = header.saturating_add(len).min(data.len());
        out.push(&data[..end]);
        data = &data[end..];
    }
    if !data.is_empty() {
        out.push(data);
    }
    out
}

/// The header length and the content length of the DER object `data` starts
/// with, for a length of at most four octets.
fn header(data: &[u8]) -> Option<(usize, usize)> {
    match *data.get(1)? {
        n if n < 0x80 => Some((2, usize::from(n))),
        n @ 0x81..=0x84 => {
            let octets = usize::from(n - 0x80);
            let len = data
                .get(2..2 + octets)?
                .iter()
                .fold(0usize, |len, b| (len << 8) | usize::from(*b));
            Some((2 + octets, len))
        }
        _ => None,
    }
}

/// The contents of `data` when it is exactly one object with tag `tag`.
fn contents(data: &[u8], tag: u8) -> Option<&[u8]> {
    let (header, len) = header(data)?;
    (data[0] == tag && data.len().checked_sub(header)? == len).then(|| &data[header..])
}

/// `contents` with tag `tag`, in DER.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let len = contents.len();
    let mut out = vec![tag];
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let octets: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | octets.len() as u8);
        out.extend(octets);
    }
    out.extend_from_slice(contents);
    out
}

/// Whether two verdicts are both a match or a mismatch, so that a symmetric
/// comparison must give the same one.
fn compared(a: Verdict, b: Verdict) -> bool {
    [a, b]
        .iter()
        .all(|v| matches!(v, Verdict::Match | Verdict::Mismatch))
}

/// Everything the target asks of `data`, each verdict handed to `each` as it
/// is reached; panics when a property of TSA-006 fails. The first object is
/// the `tsa` field as TSTInfo carries it (`[0] EXPLICIT GeneralName`), the
/// second the certificate's subject, and each further one a subjectAltName
/// extension's `extnValue`: an OCTET STRING whose contents are the value.
/// Input with fewer than two objects asks nothing.
pub fn run(data: &[u8], mut each: impl FnMut(Call, Verdict)) {
    let objects = objects(data);
    let [field, subject, rest @ ..] = &objects[..] else {
        return;
    };
    // Each value framed as a certificate frames it, in an OCTET STRING, so a
    // value can hold anything, trailing data included; an object that is
    // not one OCTET STRING is a value as it is.
    let alt_names: Vec<&[u8]> = rest
        .iter()
        .map(|object| contents(object, 0x04).unwrap_or(object))
        .collect();
    let alt_names = &alt_names[..];
    let check = |field: &[u8], subject: &[u8], alt_names: &[&[u8]]| {
        verdict(&fuzz_tsa_name(field, subject, alt_names))
    };

    // The same input, the same result, error details included.
    let first = fuzz_tsa_name(field, subject, alt_names);
    let again = fuzz_tsa_name(field, subject, alt_names);
    assert_eq!(
        format!("{first:?}"),
        format!("{again:?}"),
        "the matcher gave two results for one input"
    );
    each(Call::Input, verdict(&first));

    // The field's one GeneralName, when it is exactly that.
    let Some(general_name) = contents(field, 0xa0) else {
        return;
    };
    let name = contents(general_name, 0xa4).filter(|name| contents(name, 0x30).is_some());

    if let Some(name) = name {
        // A directoryName matches a subject that is its own Name.
        let found = check(field, name, &[]);
        assert_ne!(
            found,
            Verdict::Mismatch,
            "a directoryName does not match the subject it holds"
        );
        each(Call::NameAsSubject, found);

        // And symmetrically: the subject's Name as the field, against the
        // field's Name as the subject.
        let forward = check(field, subject, &[]);
        let swapped = check(&tlv(0xa0, &tlv(0xa4, subject)), name, &[]);
        if compared(forward, swapped) {
            assert_eq!(
                forward, swapped,
                "a directoryName and a subject compare differently when swapped"
            );
        }
        each(Call::SwappedSubject, swapped);
    }

    // Any GeneralName matches a subjectAltName holding just it.
    let alt_name = tlv(0x30, general_name);
    let found = check(field, EMPTY_NAME, &[&alt_name]);
    assert_ne!(
        found,
        Verdict::Mismatch,
        "a GeneralName does not match the subjectAltName that holds it"
    );
    each(Call::NameAsAltName, found);

    // And symmetrically with a one-entry subjectAltName of the input, for
    // GeneralNames other than a directoryName, which compare by DER.
    let other = alt_names
        .first()
        .and_then(|alt_names| contents(alt_names, 0x30))
        .filter(|entry| {
            header(entry).is_some_and(|(h, len)| entry.len().checked_sub(h) == Some(len))
        });
    if let Some(other) = other
        && general_name.first() != Some(&0xa4)
        && other[0] != 0xa4
    {
        let forward = check(field, EMPTY_NAME, &[alt_names[0]]);
        let swapped = check(&tlv(0xa0, other), EMPTY_NAME, &[&alt_name]);
        if compared(forward, swapped) {
            assert_eq!(
                forward, swapped,
                "two GeneralNames compare differently when swapped"
            );
        }
        each(Call::SwappedAltName, swapped);
    }
}
