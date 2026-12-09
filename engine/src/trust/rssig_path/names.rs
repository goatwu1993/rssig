//! Name constraints as rssig's path builder applies them: which names of
//! which certificates are checked against which subtrees, and how a name
//! matches a subtree. Each rule is webpki 0.103.16's
//! (`subject_name/mod.rs`, `dns_name.rs`, `ip_address.rs`), including where
//! RFC 5280 says otherwise; those departures are owner decisions
//! (PATH-T033, PATH-T036) taken after the switch (PATH-T029).
use super::Limits;
use super::cert::{Cert, Remembered};
use super::error::{PathError, Structure};
use super::reader::{CONTEXT_0, CONTEXT_1, Reader, SEQUENCE, read_all, read_all_optional};

/// One GeneralName, as far as name constraints read it.
#[derive(Clone, Copy)]
enum Name<'a> {
    Dns(&'a [u8]),
    /// A directoryName. Its value is never compared: the subject is always
    /// checked as one, and any directoryName constraint fails it.
    Directory,
    Ip(&'a [u8]),
    /// A uniformResourceIdentifier. Its value is never compared: any URI
    /// constraint fails it.
    Uri,
    /// otherName, rfc822Name, x400Address, ediPartyName or registeredID, by
    /// its tag number.
    Unsupported(u8),
}

/// Read one GeneralName (webpki `subject_name/mod.rs`, `GeneralName`).
fn general_name<'a>(reader: &mut Reader<'a>) -> Result<Name<'a>, PathError> {
    let (tag, value) = reader.tlv()?;
    Ok(match tag {
        0x82 => Name::Dns(value),
        0xa4 => Name::Directory,
        0x87 => Name::Ip(value),
        0x86 => Name::Uri,
        0xa0 | 0x81 | 0xa3 | 0xa5 | 0x88 => Name::Unsupported(tag & 0x1f),
        _ => return Err(PathError::BadDer),
    })
}

/// Whether a subtree permits or excludes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Permitted,
    Excluded,
}

/// Apply every name constraint on a path: the anchor's to every certificate
/// on it, and each issuer's to the certificates it issued, down to the
/// signer. `path` runs from the certificate the anchor issued down to the
/// signer.
pub(super) fn check_path(
    path: &[&Cert<'_>],
    anchor_constraints: Option<&[u8]>,
    limits: &mut Limits<'_>,
) -> Result<(), PathError> {
    let mut constraints = anchor_constraints;
    for (at, cert) in path.iter().enumerate() {
        // The constraints of the certificate above apply to this one and to
        // every one below it, the issuer included where it is self-issued
        // (PATH-T036 decides RFC 5280's exemption of it).
        read_all_optional(constraints, PathError::BadDer, |value| {
            check_certificates(value, &path[at..], limits)
        })?;
        // The signer's own constraints apply to nothing (PATH-T033).
        constraints = cert.extension(Remembered::NameConstraints);
    }
    Ok(())
}

/// One NameConstraints value against `certificates`: each one's
/// subjectAltName names, in order, then its subject as a directoryName.
/// Octets after the subtrees fail it, but only once every certificate has
/// passed (`read_all_optional`). PATH-T033: an empty or malformed subtree
/// list is read as webpki reads it.
fn check_certificates<'v>(
    value: Option<&mut Reader<'v>>,
    certificates: &[&Cert<'_>],
    limits: &mut Limits<'_>,
) -> Result<(), PathError> {
    let Some(value) = value else {
        return Ok(());
    };
    let permitted = subtrees(value, CONTEXT_0)?;
    let excluded = subtrees(value, CONTEXT_1)?;
    for cert in certificates {
        if let Some(names) = cert.extension(Remembered::SubjectAltName) {
            let mut names = Reader::new(names);
            while !names.at_end() {
                let name = general_name(&mut names)?;
                conforms(name, permitted, excluded, limits)?;
            }
        }
        // The subject, whatever it holds, is checked as a directoryName:
        // PATH-T036 decides processing a directoryName constraint.
        conforms(Name::Directory, permitted, excluded, limits)?;
    }
    Ok(())
}

/// The permitted (`[0]`) or excluded (`[1]`) subtrees, when present.
fn subtrees<'v>(value: &mut Reader<'v>, tag: u8) -> Result<Option<&'v [u8]>, PathError> {
    Ok(if value.peek(tag) {
        Some(value.expect(tag)?)
    } else {
        None
    })
}

/// One name against the permitted subtrees, then the excluded ones. A name
/// passes a permitted list unless some subtree of its form does not match
/// it and none does; any excluded subtree of its form that matches it fails
/// it. Every subtree read counts against the comparison limit.
fn conforms(
    name: Name<'_>,
    permitted: Option<&[u8]>,
    excluded: Option<&[u8]>,
    limits: &mut Limits<'_>,
) -> Result<(), PathError> {
    for (kind, subtrees) in [(Kind::Permitted, permitted), (Kind::Excluded, excluded)] {
        let Some(subtrees) = subtrees else {
            continue;
        };
        let mut subtrees = Reader::new(subtrees);
        let (mut matched, mut unmatched) = (false, false);
        while !subtrees.at_end() {
            limits.compare_names()?;
            // GeneralSubtree ::= SEQUENCE { base GeneralName, ... }: minimum
            // and maximum are refused as trailing data.
            let value = subtrees.expect(SEQUENCE)?;
            let base = read_all(
                value,
                PathError::TrailingData(Structure::GeneralName),
                general_name,
            )?;
            let matches = match (name, base) {
                (Name::Dns(name), Name::Dns(base)) => dns_matches(name, base, kind)?,
                (Name::Ip(name), Name::Ip(base)) => ip_matches(name, base)?,
                // A directoryName or URI constraint is not processed: it never
                // permits, and always excludes, a name of its form.
                (Name::Directory, Name::Directory) | (Name::Uri, Name::Uri) => {
                    kind == Kind::Excluded
                }
                (Name::Unsupported(name), Name::Unsupported(base)) if name == base => {
                    return Err(PathError::NameConstraintViolation);
                }
                _ => continue,
            };
            match (kind, matches) {
                (Kind::Permitted, true) => matched = true,
                (Kind::Permitted, false) => unmatched = true,
                (Kind::Excluded, true) => return Err(PathError::NameConstraintViolation),
                (Kind::Excluded, false) => {}
            }
        }
        if unmatched && !matched {
            return Err(PathError::NameConstraintViolation);
        }
    }
    Ok(())
}

/// Whether a dNSName is within a dNSName subtree (webpki `dns_name.rs`,
/// `presented_id_matches_reference_id` with a name-constraint reference).
/// The name may be a wildcard; the constraint may not. A constraint is a
/// suffix on a label boundary, or, with a leading period, any name below it.
fn dns_matches(name: &[u8], constraint: &[u8], kind: Kind) -> Result<bool, PathError> {
    if !valid_dns(name, Role::Presented) {
        return Err(PathError::MalformedDnsIdentifier);
    }
    if !valid_dns(constraint, Role::Constraint) {
        return Err(PathError::MalformedNameConstraint);
    }
    let mut name_at = Reader::new(name);
    let mut constraint_at = Reader::new(constraint);
    if name.len() > constraint.len() {
        if constraint.is_empty() {
            return Ok(true);
        }
        if constraint.starts_with(b".") {
            name_at.skip(name.len() - constraint.len());
        } else {
            name_at.skip(name.len() - constraint.len() - 1);
            if name_at.read_byte() != Some(b'.') {
                return Ok(false);
            }
        }
    }
    // A wildcard name against an excluded subtree: its first label matches
    // the constraint's first label, whatever that is.
    if name_at.peek(b'*') && kind != Kind::Permitted {
        name_at.skip(1);
        loop {
            if constraint_at.read_byte().is_none() {
                return Ok(false);
            }
            if constraint_at.peek(b'.') {
                break;
            }
        }
    }
    // webpki also fails a name whose last octet here is a period
    // (`MalformedDnsIdentifier`); `valid_dns` has already refused any name
    // ending in one, so that cannot arise.
    loop {
        match (name_at.read_byte(), constraint_at.read_byte()) {
            (Some(n), Some(c)) if n.eq_ignore_ascii_case(&c) => {}
            _ => return Ok(false),
        }
        if name_at.at_end() {
            break;
        }
    }
    Ok(constraint_at.at_end())
}

/// What a DNS identifier is checked as.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    /// A certificate's dNSName: a wildcard first label is allowed.
    Presented,
    /// A dNSName constraint: no wildcard, and it may be empty or start with
    /// a period.
    Constraint,
}

/// Whether `name` is a DNS identifier as webpki accepts one
/// (`dns_name.rs`, `is_valid_dns_id`): at most 253 octets; labels of
/// letters, digits, hyphens and underscores, at most 63 octets, not
/// starting or ending with a hyphen; a last label not all digits; no empty
/// label but a constraint's leading one; and a wildcard `*.` only as the
/// first label of a presented name with at least three labels.
fn valid_dns(name: &[u8], role: Role) -> bool {
    const MAX_LABEL: usize = 63;
    if name.len() > 253 {
        return false;
    }
    if role == Role::Constraint && name.is_empty() {
        return true;
    }
    let mut input = Reader::new(name);
    let (mut dots, mut label) = (0usize, 0usize);
    let (mut all_digits, mut hyphen_last) = (false, false);
    let wildcard = role == Role::Presented && input.peek(b'*');
    let mut first = !wildcard;
    if wildcard {
        if input.read_byte() != Some(b'*') || input.read_byte() != Some(b'.') {
            return false;
        }
        dots += 1;
    }
    loop {
        match input.read_byte() {
            Some(b'-') => {
                if label == 0 {
                    return false;
                }
                all_digits = false;
                hyphen_last = true;
                label += 1;
            }
            Some(b'0'..=b'9') => {
                if label == 0 {
                    all_digits = true;
                }
                hyphen_last = false;
                label += 1;
            }
            // PATH-T034 decides the underscore.
            Some(b'a'..=b'z' | b'A'..=b'Z' | b'_') => {
                all_digits = false;
                hyphen_last = false;
                label += 1;
            }
            Some(b'.') => {
                // PATH-T033 decides a constraint's leading period.
                dots += 1;
                if label == 0 && (role != Role::Constraint || !first) {
                    return false;
                }
                if hyphen_last {
                    return false;
                }
                label = 0;
            }
            _ => return false,
        }
        if label > MAX_LABEL {
            return false;
        }
        first = false;
        if input.at_end() {
            break;
        }
    }
    if label == 0 || hyphen_last || all_digits {
        return false;
    }
    !wildcard || dots + 1 >= 3
}

/// Whether an iPAddress is within an iPAddress subtree (webpki
/// `ip_address.rs`, `presented_id_matches_constraint`): an address of 4 or
/// 16 octets against an address and mask of twice that, the mask a prefix.
/// An address of one family never matches a constraint of the other.
fn ip_matches(name: &[u8], constraint: &[u8]) -> Result<bool, PathError> {
    match (name.len(), constraint.len()) {
        (4, 8) | (16, 32) => {}
        (4, 32) | (16, 8) => return Ok(false),
        (4, _) | (16, _) => return Err(PathError::InvalidNetworkMaskConstraint),
        _ => return Err(PathError::BadDer),
    }
    let (address, mask) = constraint.split_at(name.len());
    let mut zero_seen = false;
    for ((name, address), mask) in name.iter().zip(address).zip(mask) {
        if mask.leading_ones() + mask.trailing_zeros() != 8 {
            return Err(PathError::InvalidNetworkMaskConstraint);
        }
        if zero_seen && *mask != 0 {
            return Err(PathError::InvalidNetworkMaskConstraint);
        }
        if *mask != 0xff {
            zero_seen = true;
        }
        if (name ^ address) & mask != 0 {
            return Ok(false);
        }
    }
    Ok(true)
}
