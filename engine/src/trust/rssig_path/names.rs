//! Name constraints as rssig's path builder applies them: which names of
//! which certificates are checked against which subtrees, and how a name
//! matches a subtree. Each rule is webpki 0.103.16's
//! (`subject_name/mod.rs`, `dns_name.rs`, `ip_address.rs`), including where
//! RFC 5280 says otherwise (PATH-T036 decides those departures), but for
//! the constraints RFC 5280 forbids, which rssig refuses and webpki reads
//! (PATH-023, PATH-036, PATH-T033): an empty subtree list or none, a dNSName
//! constraint with a leading period, and a signer's constraints; and for the
//! email names webpki compares with no rfc822Name constraint (PATH-022): an
//! emailAddress in the subject and a SmtpUTF8Mailbox. Those are
//! taken under `Reading::Rssig` only; `Reading::Webpki` reads them as
//! webpki does, for the path differential's prediction.
use super::Limits;
use super::cert::{Cert, Reading, Remembered};
use super::error::{PathError, Structure};
use super::reader::{CONTEXT_0, CONTEXT_1, OID, Reader, SEQUENCE, read_all, read_all_optional};

/// `SET OF`, as a RelativeDistinguishedName is.
const SET: u8 = 0x31;

/// emailAddress, 1.2.840.113549.1.9.1 (RFC 5280 appendix A.1).
const EMAIL_ADDRESS: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01];

/// id-on-SmtpUTF8Mailbox, 1.3.6.1.5.5.7.8.9 (RFC 9598 section 3).
const SMTP_UTF8_MAILBOX: [u8; 8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x09];

/// The tag number of an rfc822Name, as `Name::Unsupported` holds it.
const RFC822_NAME: u8 = 1;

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
    /// An otherName's content octets. Read only for its type, which may make
    /// it an email name (`is_mailbox`).
    Other(&'a [u8]),
    /// rfc822Name, x400Address, ediPartyName or registeredID, by its tag
    /// number.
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
        0xa0 => Name::Other(value),
        0x81 | 0xa3 | 0xa5 | 0x88 => Name::Unsupported(tag & 0x1f),
        _ => return Err(PathError::BadDer),
    })
}

/// Whether an otherName is a SmtpUTF8Mailbox, which an rfc822Name constraint
/// covers (RFC 9598 section 6), by its type-id. One whose type-id does not
/// read as a DER OID counts as one, since it cannot be told from one.
fn is_mailbox(other_name: &[u8]) -> bool {
    match Reader::new(other_name).expect(OID) {
        Ok(id) => may_be(id, &SMTP_UTF8_MAILBOX),
        Err(_) => true,
    }
}

/// Whether an OID's content octets are `sought`, or are no DER OID and so
/// cannot be told from it.
fn may_be(id: &[u8], sought: &[u8]) -> bool {
    id == sought || !crate::oid::is_oid_content(id)
}

/// Whether a subject (a Name's content octets) holds an emailAddress, in any
/// RDN and at any place in it, whatever its value. A subject that does not
/// read as far as that, or an attribute whose type is no DER OID, counts as
/// one.
pub(super) fn holds_email_address(subject: &[u8]) -> bool {
    fn search(subject: &[u8]) -> Result<bool, PathError> {
        let mut rdns = Reader::new(subject);
        while !rdns.at_end() {
            let mut attributes = Reader::new(rdns.expect(SET)?);
            while !attributes.at_end() {
                let mut attribute = Reader::new(attributes.expect(SEQUENCE)?);
                if may_be(attribute.expect(OID)?, &EMAIL_ADDRESS) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    search(subject).unwrap_or(true)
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
/// signer. The signer's own constraints apply to nothing: rssig refuses a
/// signer that carries any before a path is built (`signer_constraints`,
/// PATH-036).
pub(super) fn check_path(
    path: &[&Cert<'_>],
    anchor_constraints: Option<&[u8]>,
    limits: &mut Limits<'_>,
    reading: Reading,
) -> Result<(), PathError> {
    let mut constraints = anchor_constraints;
    for (at, cert) in path.iter().enumerate() {
        // The constraints of the certificate above apply to this one and to
        // every one below it, the issuer included where it is self-issued
        // (PATH-T036 decides RFC 5280's exemption of it).
        read_all_optional(constraints, PathError::BadDer, |value| {
            check_certificates(value, &path[at..], limits, reading)
        })?;
        constraints = cert.extension(Remembered::NameConstraints);
    }
    Ok(())
}

/// PATH-036: a signer must carry no nameConstraints, which RFC 5280 section
/// 4.2.1.10 allows in a CA certificate only, whatever its criticality and
/// value. Under `Reading::Webpki` it passes, as webpki 0.103.16 ignores a
/// signer's constraints.
pub(super) fn signer_constraints(signer: &Cert<'_>, reading: Reading) -> Result<(), PathError> {
    match (reading, signer.extension(Remembered::NameConstraints)) {
        (Reading::Rssig, Some(_)) => Err(PathError::EndEntityNameConstraints),
        _ => Ok(()),
    }
}

/// One NameConstraints value against `certificates`: each one's
/// subjectAltName names, in order, then its subject as a directoryName. An
/// emailAddress in the subject, beside a subjectAltName or not, and a
/// SmtpUTF8Mailbox count as rfc822Names too (PATH-022), which webpki 0.103.16
/// does not take them for. Octets after the subtrees fail it, but only once every certificate has
/// passed (`read_all_optional`). Under `Reading::Rssig`, a value that is
/// otherwise read whole but has neither subtree list, or a list with no
/// subtree, fails before any name is compared (PATH-023); webpki 0.103.16
/// reads an absent or empty list as no constraint.
fn check_certificates<'v>(
    value: Option<&mut Reader<'v>>,
    certificates: &[&Cert<'_>],
    limits: &mut Limits<'_>,
    reading: Reading,
) -> Result<(), PathError> {
    let Some(value) = value else {
        return Ok(());
    };
    let permitted = subtrees(value, CONTEXT_0)?;
    let excluded = subtrees(value, CONTEXT_1)?;
    if reading == Reading::Rssig && value.at_end() && empty(permitted, excluded) {
        return Err(PathError::EmptyNameConstraints);
    }
    for cert in certificates {
        if let Some(names) = cert.extension(Remembered::SubjectAltName) {
            let mut names = Reader::new(names);
            while !names.at_end() {
                let name = general_name(&mut names)?;
                let email = reading == Reading::Rssig
                    && matches!(name, Name::Other(other) if is_mailbox(other));
                conforms(name, email, permitted, excluded, limits, reading)?;
            }
        }
        // The subject, whatever it holds, is checked as a directoryName:
        // PATH-T036 decides processing a directoryName constraint.
        let email = reading == Reading::Rssig && cert.subject_holds_email();
        conforms(Name::Directory, email, permitted, excluded, limits, reading)?;
    }
    Ok(())
}

/// Whether a NameConstraints has neither subtree list, or one that holds no
/// subtree: RFC 5280 section 4.2.1.10 says "Conforming CAs MUST NOT issue
/// certificates where name constraints is an empty sequence", and each list
/// is `GeneralSubtrees ::= SEQUENCE SIZE (1..MAX) OF GeneralSubtree`.
fn empty(permitted: Option<&[u8]>, excluded: Option<&[u8]>) -> bool {
    let no_subtree = |list: Option<&[u8]>| list.is_some_and(<[u8]>::is_empty);
    (permitted.is_none() && excluded.is_none()) || no_subtree(permitted) || no_subtree(excluded)
}

/// Test-only: the failure a NameConstraints value (its content octets) has
/// under a rule of rssig's that webpki 0.103.16 does not have (PATH-023),
/// whatever names it is compared with: `EmptyNameConstraints` for neither
/// subtree list or an empty one, `MalformedNameConstraint` for a dNSName
/// constraint with a leading period, which fails only where a dNSName is
/// compared with it. `None` for a value without either, or one that does
/// not read as far as that. The path differential's prediction
/// (`differential.rs`, `PredictedDifference::of_constraints`).
#[cfg(feature = "path-differential")]
pub(super) fn constraints_rule(value: &[u8]) -> Option<PathError> {
    let mut value = Reader::new(value);
    let permitted = subtrees(&mut value, CONTEXT_0).ok()?;
    let excluded = subtrees(&mut value, CONTEXT_1).ok()?;
    if value.at_end() && empty(permitted, excluded) {
        return Some(PathError::EmptyNameConstraints);
    }
    for list in [permitted, excluded].into_iter().flatten() {
        let mut list = Reader::new(list);
        while !list.at_end() {
            let subtree = list.expect(SEQUENCE).ok()?;
            if let Ok((0x82, base)) = Reader::new(subtree).tlv()
                && base.starts_with(b".")
            {
                return Some(PathError::MalformedNameConstraint);
            }
        }
    }
    None
}

/// Test-only: whether a NameConstraints value (its content octets) has an
/// rfc822Name subtree, as far as it reads. The path differential's
/// prediction (`differential.rs`, `PredictedDifference::of_constraints`).
#[cfg(feature = "path-differential")]
pub(super) fn constrains_email(value: &[u8]) -> bool {
    fn search(value: &[u8]) -> Result<bool, PathError> {
        let mut value = Reader::new(value);
        for tag in [CONTEXT_0, CONTEXT_1] {
            let mut list = Reader::new(subtrees(&mut value, tag)?.unwrap_or_default());
            while !list.at_end() {
                let base = general_name(&mut Reader::new(list.expect(SEQUENCE)?))?;
                if matches!(base, Name::Unsupported(RFC822_NAME)) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    search(value).unwrap_or(false)
}

/// Test-only: whether `der`, read as a signer or candidate is, has an email
/// name webpki 0.103.16 compares with no rfc822Name constraint: an
/// emailAddress in its subject, or a SmtpUTF8Mailbox in its subjectAltName as
/// far as that reads. A certificate that does not read has none: it is on no
/// path.
#[cfg(feature = "path-differential")]
pub(super) fn holds_email_name(der: &[u8]) -> bool {
    let Ok(cert) = Cert::read(der) else {
        return false;
    };
    if cert.subject_holds_email() {
        return true;
    }
    let mut names = Reader::new(
        cert.extension(Remembered::SubjectAltName)
            .unwrap_or_default(),
    );
    while !names.at_end() {
        match general_name(&mut names) {
            Ok(Name::Other(other)) if is_mailbox(other) => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    false
}

/// Test-only: whether a dNSName of `der`, read as a signer or candidate is,
/// could be compared with a dNSName constraint: it has a subjectAltName
/// that holds one, or one that does not read as far as that (so whether it
/// does is left to the search). A certificate that does not read has none:
/// it is on no path.
#[cfg(feature = "path-differential")]
pub(super) fn may_compare_dns(der: &[u8]) -> bool {
    let Ok(cert) = Cert::read(der) else {
        return false;
    };
    let Some(names) = cert.extension(Remembered::SubjectAltName) else {
        return false;
    };
    let mut names = Reader::new(names);
    while !names.at_end() {
        match general_name(&mut names) {
            Ok(Name::Dns(_)) | Err(_) => return true,
            Ok(_) => {}
        }
    }
    false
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
/// it. Every subtree read counts against the comparison limit. With `email`
/// the name is, or holds, an email name that is no rfc822Name, and any
/// rfc822Name subtree fails it, as one fails an rfc822Name: the form is not
/// processed (PATH-022, PATH-T074).
fn conforms(
    name: Name<'_>,
    email: bool,
    permitted: Option<&[u8]>,
    excluded: Option<&[u8]>,
    limits: &mut Limits<'_>,
    reading: Reading,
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
                (Name::Dns(name), Name::Dns(base)) => dns_matches(name, base, kind, reading)?,
                (Name::Ip(name), Name::Ip(base)) => ip_matches(name, base)?,
                // A directoryName or URI constraint is not processed: it never
                // permits, and always excludes, a name of its form.
                (Name::Directory, Name::Directory) | (Name::Uri, Name::Uri) => {
                    kind == Kind::Excluded
                }
                (Name::Unsupported(name), Name::Unsupported(base)) if name == base => {
                    return Err(PathError::NameConstraintViolation);
                }
                (Name::Other(_), Name::Other(_)) => {
                    return Err(PathError::NameConstraintViolation);
                }
                (_, Name::Unsupported(RFC822_NAME)) if email => {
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
/// suffix on a label boundary. A constraint with a leading period is
/// malformed (PATH-023): RFC 5280 section 4.2.1.10 gives that form to URI and
/// rfc822Name constraints only. Under `Reading::Webpki` it is read as
/// webpki 0.103.16 reads it, as any name below it.
fn dns_matches(
    name: &[u8],
    constraint: &[u8],
    kind: Kind,
    reading: Reading,
) -> Result<bool, PathError> {
    if !valid_dns(name, Role::Presented) {
        return Err(PathError::MalformedDnsIdentifier);
    }
    let leading_period = reading == Reading::Rssig && constraint.starts_with(b".");
    if leading_period || !valid_dns(constraint, Role::Constraint) {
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
    /// A dNSName constraint: no wildcard, and it may be empty or, as webpki
    /// reads one, start with a period (`dns_matches` refuses that under
    /// `Reading::Rssig`, PATH-023).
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
                // A constraint's leading period: refused by `dns_matches`
                // under `Reading::Rssig` (PATH-023).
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
