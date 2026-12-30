//! Name constraints as rssig's path builder applies them: which names of
//! which certificates are checked against which subtrees, and how a name
//! matches a subtree. Each rule is webpki 0.103.16's
//! (`subject_name/mod.rs`, `dns_name.rs`, `ip_address.rs`), but for these,
//! taken under `Reading::Rssig` only (`Reading::Webpki` does as webpki does,
//! for the path differential's prediction):
//!
//! - the constraints RFC 5280 forbids, which rssig refuses and webpki reads
//!   (PATH-023, PATH-036, PATH-T033): an empty subtree list or none, a dNSName
//!   constraint with a leading period, and a signer's constraints;
//! - email names (PATH-022), which rssig compares with an rfc822Name
//!   constraint, an emailAddress in the subject and a SmtpUTF8Mailbox among
//!   them, where webpki fails every rfc822Name and compares neither of the
//!   others;
//! - URIs (PATH-022), which rssig compares with a URI constraint by their host
//!   and webpki fails under any;
//! - directoryNames (PATH-022), the subject among them, which rssig compares
//!   with a directoryName constraint and webpki fails under any;
//! - a self-issued intermediate, which rssig exempts from the constraints
//!   above it (PATH-005) and webpki does not.
use super::super::names::{CanonicalName, NamePrefix};
use super::Limits;
use super::cert::{Cert, Reading, Remembered};
use super::error::{PathError, Structure};
use super::name_der;
use super::reader::{CONTEXT_0, CONTEXT_1, OID, Reader, SEQUENCE, read_all, read_all_optional};
use alloc::collections::BTreeMap;
use core::marker::PhantomData;

/// `SET OF`, as a RelativeDistinguishedName is.
const SET: u8 = 0x31;

/// emailAddress, 1.2.840.113549.1.9.1 (RFC 5280 appendix A.1).
const EMAIL_ADDRESS: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01];

/// id-on-SmtpUTF8Mailbox, 1.3.6.1.5.5.7.8.9 (RFC 9598 section 3).
const SMTP_UTF8_MAILBOX: [u8; 8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x09];

/// An IA5String, which an emailAddress is.
const IA5_STRING: u8 = 0x16;

/// A UTF8String, which a SmtpUTF8Mailbox is.
const UTF8_STRING: u8 = 0x0c;

/// The longest email address read: RFC 5280's `ub-emailaddress-length`
/// (appendix A.1). It bounds the work of one comparison.
const MAX_EMAIL: usize = 255;

/// The most octets a URI's scheme and authority may have. It bounds the work
/// of reading one, and leaves a host of the longest a userinfo and a port.
const MAX_URI_AUTHORITY: usize = 512;

/// One GeneralName, as far as name constraints read it.
#[derive(Clone, Copy)]
enum Name<'a> {
    Dns(&'a [u8]),
    /// A directoryName, as it is written: the DER of a Name.
    Directory(&'a [u8]),
    /// A certificate's subject, a Name's content octets, which is checked as
    /// a directoryName.
    Subject(&'a [u8]),
    Ip(&'a [u8]),
    /// An rfc822Name as it is written: a constraint, or a certificate's name
    /// under `Reading::Webpki`, which any rfc822Name constraint fails.
    Rfc822(&'a [u8]),
    /// A certificate's email name, an rfc822Name or a subject's emailAddress;
    /// `None` when it does not read as one.
    Email(Option<Address<'a>>),
    /// A certificate's SmtpUTF8Mailbox: an email name that is an otherName
    /// too.
    Mailbox(Option<Address<'a>>),
    /// A uniformResourceIdentifier as it is written: a constraint, or a
    /// certificate's name under `Reading::Webpki`, which any URI constraint
    /// fails.
    Uri(&'a [u8]),
    /// The host of a certificate's URI; `None` when it does not read as one
    /// with a host that is a fully qualified domain name.
    UriHost(Option<&'a [u8]>),
    /// An otherName's content octets. Its type may make it an email name
    /// (`Name::presented`).
    Other(&'a [u8]),
    /// x400Address, ediPartyName or registeredID, by its tag.
    Unsupported(u8),
}

impl Name<'_> {
    /// A name of a certificate, with the address read where it is an email
    /// name and the host where it is a URI: once, however many subtrees it is
    /// compared with.
    fn presented(self) -> Self {
        match self {
            Name::Uri(value) => Name::UriHost(uri_host(value)),
            Name::Rfc822(value) => Name::Email(Address::ascii(value)),
            Name::Other(value) if is_mailbox(value) => Name::Mailbox(Address::mailbox(value)),
            other => other,
        }
    }
}

/// An email address, split at its "@".
#[derive(Clone, Copy)]
struct Address<'a> {
    local: &'a [u8],
    host: &'a [u8],
}

impl<'a> Address<'a> {
    /// `local "@" host`: the host a DNS name (`valid_host`), the local part
    /// atoms joined by single periods (RFC 5321 section 4.1.2, `Dot-string`),
    /// in which `octet` allows an octet. So there is one "@", and no quoted
    /// local part, which can spell one mailbox in several ways.
    fn read(value: &'a [u8], octet: fn(u8) -> bool) -> Option<Self> {
        if value.len() > MAX_EMAIL {
            return None;
        }
        let at = value.iter().position(|octet| *octet == b'@')?;
        let (local, host) = (value.get(..at)?, value.get(at + 1..)?);
        let atom = |atom: &[u8]| !atom.is_empty() && atom.iter().all(|c| octet(*c));
        (local.split(|c| *c == b'.').all(atom) && valid_host(host)).then_some(Self { local, host })
    }

    /// An rfc822Name's or an emailAddress's.
    fn ascii(value: &'a [u8]) -> Option<Self> {
        Self::read(value, is_atext)
    }

    /// The address of an otherName that `is_mailbox`, from its content
    /// octets: a UTF8String whose local part "includes one or more non-ASCII
    /// characters" (RFC 9598 section 5). A host with a U-label does not read:
    /// rssig converts none.
    fn mailbox(other_name: &'a [u8]) -> Option<Self> {
        let mut fields = Reader::new(other_name);
        if fields.expect(OID).ok()? != SMTP_UTF8_MAILBOX {
            return None;
        }
        let mut value = Reader::new(fields.expect(CONTEXT_0).ok()?);
        let address = value.expect(UTF8_STRING).ok()?;
        let text = core::str::from_utf8(address).ok()?;
        // "The UTF8String encoding MUST NOT contain a Byte Order Mark"
        // (RFC 9598 section 3).
        if !fields.at_end() || !value.at_end() || text.contains('\u{feff}') {
            return None;
        }
        Self::read(address, |c| is_atext(c) || !c.is_ascii()).filter(|a| !a.local.is_ascii())
    }
}

/// Whether an octet is RFC 5322's `atext`. As ranges, not a search of a list:
/// each comparison with a mailbox constraint reads its whole local part.
fn is_atext(octet: u8) -> bool {
    octet.is_ascii_alphanumeric()
        || matches!(octet, b'!' | b'#'..=b'\'' | b'*' | b'+' | b'-' | b'/' | b'=' | b'?' | b'^'..=b'~')
}

/// Whether an email address's or a URI's host is a DNS name: no address literal, no
/// wildcard and no empty label, a trailing one included.
fn valid_host(host: &[u8]) -> bool {
    !host.is_empty() && !host.starts_with(b".") && valid_dns(host, Role::Constraint)
}

/// The host of a URI, `scheme "://" [ userinfo "@" ] host [ ":" port ]` and
/// then its end, or a "/", "?" or "#" and octets that are not read (RFC 3986
/// section 3). `None` for any other, which RFC 5280 section 4.2.1.10 has
/// rejected where it has no host that is a fully qualified domain name, and
/// where OpenSSL and Bouncy Castle would take different hosts (PATH-022): a
/// second "@", an empty port, no "//".
fn uri_host(uri: &[u8]) -> Option<&[u8]> {
    // One octet more, which a longer authority would hold.
    let head = uri.get(..=MAX_URI_AUTHORITY).unwrap_or(uri);
    let colon = head.iter().position(|octet| *octet == b':')?;
    let (scheme, rest) = (head.get(..colon)?, head.get(colon + 1..)?);
    let scheme_octet = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.');
    if !scheme.first()?.is_ascii_alphabetic() || !scheme.iter().all(scheme_octet) {
        return None;
    }
    let rest = rest.strip_prefix(b"//")?;
    let end = rest.iter().position(|c| matches!(c, b'/' | b'?' | b'#'));
    let authority = match end {
        Some(end) => rest.get(..end)?,
        None if head.len() <= MAX_URI_AUTHORITY => rest,
        None => return None,
    };
    let host_and_port = match authority.iter().position(|octet| *octet == b'@') {
        Some(at) => {
            if !authority.get(..at)?.iter().all(|c| is_userinfo(*c)) {
                return None;
            }
            authority.get(at + 1..)?
        }
        None => authority,
    };
    let host = match host_and_port.iter().position(|octet| *octet == b':') {
        Some(at) => {
            if !is_port(host_and_port.get(at + 1..)?) {
                return None;
            }
            host_and_port.get(..at)?
        }
        None => host_and_port,
    };
    (valid_host(host) && host.contains(&b'.')).then_some(host)
}

/// Whether an octet is one RFC 3986 section 3.2.1 allows in a userinfo. A "%"
/// is not checked to begin an escape: no octet of a userinfo is compared.
fn is_userinfo(octet: u8) -> bool {
    octet.is_ascii_alphanumeric()
        || matches!(octet, b'!' | b'$'..=b'.' | b':' | b';' | b'=' | b'_' | b'~')
}

/// Whether `port` is a decimal number up to 65535: OpenSSL refuses a URI with
/// another, or with none after the ":".
fn is_port(port: &[u8]) -> bool {
    let number = port.iter().try_fold(0u32, |number, octet| {
        let digit = octet.is_ascii_digit().then(|| u32::from(octet - b'0'))?;
        Some(number * 10 + digit).filter(|number| *number <= 65_535)
    });
    !port.is_empty() && number.is_some()
}

/// Read one GeneralName (webpki `subject_name/mod.rs`, `GeneralName`).
fn general_name<'a>(reader: &mut Reader<'a>) -> Result<Name<'a>, PathError> {
    let (tag, value) = reader.tlv()?;
    Ok(match tag {
        0x82 => Name::Dns(value),
        0xa4 => Name::Directory(value),
        0x87 => Name::Ip(value),
        0x86 => Name::Uri(value),
        0xa0 => Name::Other(value),
        0x81 => Name::Rfc822(value),
        0xa3 | 0xa5 | 0x88 => Name::Unsupported(tag),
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

/// Give `found` each emailAddress of a subject (a Name's content octets), in
/// any RDN and at any place in it, until it fails: `None` for one whose value
/// is no IA5String holding an address, for an attribute whose type is no DER
/// OID, and, last, for a subject that does not read further.
fn each_email_address<'a>(
    subject: &'a [u8],
    mut found: impl FnMut(Option<Address<'a>>) -> Result<(), PathError>,
) -> Result<(), PathError> {
    let mut rdns = Reader::new(subject);
    while !rdns.at_end() {
        let Ok(rdn) = rdns.expect(SET) else {
            return found(None);
        };
        let mut attributes = Reader::new(rdn);
        while !attributes.at_end() {
            let Ok(attribute) = attributes.expect(SEQUENCE) else {
                return found(None);
            };
            let mut attribute = Reader::new(attribute);
            let Ok(id) = attribute.expect(OID) else {
                return found(None);
            };
            if may_be(id, &EMAIL_ADDRESS) {
                let value = attribute.expect(IA5_STRING).ok();
                let whole = id == EMAIL_ADDRESS && attribute.at_end();
                found(value.filter(|_| whole).and_then(Address::ascii))?;
            }
        }
    }
    Ok(())
}

/// Whether a subject holds an emailAddress, whatever its value, or may hold
/// one: every `each_email_address` finds counts.
pub(super) fn holds_email_address(subject: &[u8]) -> bool {
    each_email_address(subject, |_| Err(PathError::NameConstraintViolation)).is_err()
}

/// The directoryNames a search compared, constraints and certificates' names,
/// each prepared once however many subtrees, paths and constraints it meets
/// (`each_directory_name_is_prepared_once_for_a_search`). A name is told by
/// where its octets stand, so finding it reads none of them. It holds at most
/// two for each comparison made, which `Limits` bounds.
#[derive(Default)]
pub(super) struct Directories<'a> {
    prepared: BTreeMap<(usize, usize), Option<NamePrefix>>,
    /// The octets, which stand where they are while this lives.
    octets: PhantomData<&'a [u8]>,
}

impl<'a> Directories<'a> {
    /// Whether a certificate's `name`, a subject or a directoryName, is within
    /// the directoryName subtree `base` (PATH-022; RFC 5280 section 7.1): its
    /// leading RDNs are those of `base`, compared as an issuer's name is
    /// (PATH-037). On two points the stricter reference decides: a `base` of no
    /// RDN permits none and excludes every one, and one only OpenSSL finds
    /// within an excluded subtree is excluded. One that does not decode fails
    /// the path.
    fn within(&mut self, name: Name<'a>, base: &'a [u8], kind: Kind) -> Result<bool, PathError> {
        let (place, subject) = match name {
            Name::Subject(name) => (name, true),
            Name::Directory(name) => (name, false),
            _ => return Err(PathError::NameConstraintViolation),
        };
        let place_of = |octets: &[u8]| (octets.as_ptr() as usize, octets.len());
        for (octets, content) in [(place, subject), (base, false)] {
            self.prepared.entry(place_of(octets)).or_insert_with(|| {
                let der = if content {
                    name_der(octets)
                } else {
                    octets.to_vec()
                };
                CanonicalName::new(der).prefix()
            });
        }
        let read = |octets| {
            self.prepared
                .get(&place_of(octets))
                .and_then(Option::as_ref)
        };
        let (Some(name), Some(base)) = (read(place), read(base)) else {
            return Err(PathError::NameConstraintViolation);
        };
        Ok(match kind {
            Kind::Permitted => !base.is_empty() && name.begins_with(base),
            Kind::Excluded => name.openssl_begins_with(base),
        })
    }
}

/// Whether a subtree permits or excludes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Permitted,
    Excluded,
}

/// Apply every name constraint on a path: the anchor's to every certificate
/// on it, and each issuer's to the certificates it issued, down to the
/// signer, but for those `exempt` says are self-issued intermediates
/// (PATH-005; RFC 5280 section 6.1.3 (b) and (c)), whose own constraints apply
/// below them all the same. `path` runs from the certificate the anchor
/// issued down to the signer, and `exempt` beside it. The signer's own
/// constraints apply to nothing: rssig refuses a
/// signer that carries any before a path is built (`signer_constraints`,
/// PATH-036).
pub(super) fn check_path<'a>(
    path: &[&Cert<'a>],
    exempt: &[bool],
    anchor_constraints: Option<&'a [u8]>,
    directories: &mut Directories<'a>,
    limits: &mut Limits,
    reading: Reading,
) -> Result<(), PathError> {
    let mut constraints = anchor_constraints;
    for (at, cert) in path.iter().enumerate() {
        // The constraints of the certificate above apply to this one and to
        // every one below it.
        let judged = path[at..].iter().zip(&exempt[at..]);
        let judged = judged
            .filter(|(_, exempt)| !**exempt)
            .map(|(cert, _)| *cert);
        #[cfg(feature = "path-differential")]
        if constraints.is_some() && exempt[at..].contains(&true) {
            limits.departs("PATH-005");
        }
        read_all_optional(constraints, PathError::BadDer, |value| {
            check_certificates(value, judged, directories, limits, reading)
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
/// does not take them for. The subject's are compared only where the value has
/// an rfc822Name subtree, each charged as any other name. Octets after the subtrees fail it, but only once every certificate has
/// passed (`read_all_optional`). Under `Reading::Rssig`, a value that is
/// otherwise read whole but has neither subtree list, or a list with no
/// subtree, fails before any name is compared (PATH-023); webpki 0.103.16
/// reads an absent or empty list as no constraint.
fn check_certificates<'p, 'v: 'p>(
    value: Option<&mut Reader<'v>>,
    certificates: impl Iterator<Item = &'p Cert<'v>>,
    directories: &mut Directories<'v>,
    limits: &mut Limits,
    reading: Reading,
) -> Result<(), PathError> {
    let Some(value) = value else {
        return Ok(());
    };
    let permitted = subtrees(value, CONTEXT_0)?;
    let excluded = subtrees(value, CONTEXT_1)?;
    if reading == Reading::Rssig && value.at_end() && empty(permitted, excluded) {
        #[cfg(feature = "path-differential")]
        limits.departs("PATH-023");
        return Err(PathError::EmptyNameConstraints);
    }
    for cert in certificates {
        if let Some(names) = cert.extension(Remembered::SubjectAltName) {
            let mut names = Reader::new(names);
            while !names.at_end() {
                let mut name = general_name(&mut names)?;
                if reading == Reading::Rssig {
                    name = name.presented();
                }
                conforms(name, permitted, excluded, directories, limits, reading)?;
            }
        }
        // The subject, an empty one too, is checked as a directoryName.
        let subject = Name::Subject(cert.subject);
        let constrains_email =
            conforms(subject, permitted, excluded, directories, limits, reading)?;
        if constrains_email && reading == Reading::Rssig && cert.subject_holds_email() {
            #[cfg(feature = "path-differential")]
            limits.departs("PATH-022");
            each_email_address(cert.subject, |address| {
                let name = Name::Email(address);
                conforms(name, permitted, excluded, directories, limits, reading).map(|_| ())
            })?;
        }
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
/// rfc822Name subtree, whether a directoryName one and whether a URI one, as
/// far as it reads. The path differential's prediction (`differential.rs`,
/// `PredictedDifference::of_search`).
#[cfg(feature = "path-differential")]
pub(super) fn constrained_forms(value: &[u8]) -> ConstrainedForms {
    fn search(value: &[u8], found: &mut ConstrainedForms) -> Result<(), PathError> {
        let mut value = Reader::new(value);
        for tag in [CONTEXT_0, CONTEXT_1] {
            let mut list = Reader::new(subtrees(&mut value, tag)?.unwrap_or_default());
            while !list.at_end() {
                let base = general_name(&mut Reader::new(list.expect(SEQUENCE)?))?;
                found.email |= matches!(base, Name::Rfc822(_));
                found.directory |= matches!(base, Name::Directory(_));
                found.uri |= matches!(base, Name::Uri(_));
            }
        }
        Ok(())
    }
    let mut found = ConstrainedForms::default();
    // What stands before the octets that do not read counts.
    let _ = search(value, &mut found);
    found
}

/// Test-only: which of the name forms rssig compares and webpki 0.103.16
/// fails under any constraint a NameConstraints value has a subtree of.
#[cfg(feature = "path-differential")]
#[derive(Default)]
pub(super) struct ConstrainedForms {
    pub(super) email: bool,
    pub(super) directory: bool,
    pub(super) uri: bool,
}

/// Test-only: whether `der`, read as a signer or candidate is, has an email
/// name, which webpki 0.103.16 does not compare with an rfc822Name constraint
/// as rssig does: an emailAddress in its subject, or an rfc822Name or a
/// SmtpUTF8Mailbox in its subjectAltName as far as that reads. A certificate that does not read has none: it is on no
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
            Ok(Name::Rfc822(_)) => return true,
            Ok(Name::Other(other)) if is_mailbox(other) => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    false
}

/// Test-only: whether `der`, read as a signer or candidate is, has a URI in its
/// subjectAltName as far as that reads. A certificate that does not read has
/// none: it is on no path.
#[cfg(feature = "path-differential")]
pub(super) fn holds_uri(der: &[u8]) -> bool {
    let Ok(cert) = Cert::read(der) else {
        return false;
    };
    let names = cert.extension(Remembered::SubjectAltName);
    let mut names = Reader::new(names.unwrap_or_default());
    while !names.at_end() {
        match general_name(&mut names) {
            Ok(Name::Uri(_)) => return true,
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
/// it. Every subtree read counts against the comparison limit. Returns whether
/// some subtree is an rfc822Name.
fn conforms<'a>(
    name: Name<'a>,
    permitted: Option<&'a [u8]>,
    excluded: Option<&'a [u8]>,
    directories: &mut Directories<'a>,
    limits: &mut Limits,
    reading: Reading,
) -> Result<bool, PathError> {
    let mut constrains_email = false;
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
            constrains_email |= matches!(base, Name::Rfc822(_));
            #[cfg(feature = "path-differential")]
            if reading == Reading::Rssig
                && matches!((name, base), (Name::Dns(_), Name::Dns([b'.', ..])))
            {
                limits.departs("PATH-023");
            }
            // What only rssig compares.
            let alone = match (name, base) {
                (Name::Directory(_) | Name::Subject(_), Name::Directory(base))
                    if reading == Reading::Rssig =>
                {
                    Some(directories.within(name, base, kind))
                }
                (Name::UriHost(host), Name::Uri(base)) => Some(uri_matches(host, base)),
                (Name::Email(name), Name::Rfc822(base)) => {
                    Some(email_matches(name, false, base, kind))
                }
                (Name::Mailbox(name), Name::Rfc822(base)) => {
                    Some(email_matches(name, true, base, kind))
                }
                _ => None,
            };
            #[cfg(feature = "path-differential")]
            if alone.as_ref().is_some_and(|ours| departs(name, kind, ours)) {
                limits.departs("PATH-022");
            }
            let matches = if let Some(ours) = alone {
                ours?
            } else {
                match (name, base) {
                    (Name::Dns(name), Name::Dns(base)) => dns_matches(name, base, kind, reading)?,
                    (Name::Ip(name), Name::Ip(base)) => ip_matches(name, base)?,
                    // webpki processes no directoryName or URI constraint: one
                    // never permits, and always excludes, a name of its form.
                    (Name::Directory(_) | Name::Subject(_), Name::Directory(_))
                    | (Name::Uri(_), Name::Uri(_)) => kind == Kind::Excluded,
                    (Name::Unsupported(name), Name::Unsupported(base)) if name == base => {
                        return Err(PathError::NameConstraintViolation);
                    }
                    (Name::Other(_) | Name::Mailbox(_), Name::Other(_))
                    | (Name::Rfc822(_), Name::Rfc822(_)) => {
                        return Err(PathError::NameConstraintViolation);
                    }
                    _ => continue,
                }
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
    Ok(constrains_email)
}

/// Test-only: whether webpki 0.103.16 may do otherwise with `name` and a
/// subtree of `kind` than rssig, which made `ours` of the two: webpki takes a
/// directoryName or URI to be outside each permitted subtree and within each
/// excluded one, fails an rfc822Name under either, and skips a mailbox. A
/// failure of `ours` is the one a name within an excluded subtree has.
#[cfg(feature = "path-differential")]
fn departs(name: Name<'_>, kind: Kind, ours: &Result<bool, PathError>) -> bool {
    match (name, kind) {
        (Name::Mailbox(_), Kind::Permitted) => true,
        (Name::Mailbox(_), Kind::Excluded) => *ours != Ok(false),
        (Name::Email(_), Kind::Permitted) => ours.is_ok(),
        (_, Kind::Permitted) => *ours != Ok(false),
        (_, Kind::Excluded) => *ours == Ok(false),
    }
}

/// Whether an email name is within an rfc822Name subtree (PATH-022; RFC 5280
/// section 4.2.1.10): of one mailbox, of every mailbox at a host, or, with a
/// leading period, of every mailbox at a host below a domain. Hosts compare
/// without regard to ASCII case. A name or constraint that does not read as
/// one of those fails the path.
///
/// A constraint of one mailbox permits only its own local part, octet for
/// octet, and no SmtpUTF8Mailbox (`utf8`); it excludes that local part in any
/// ASCII case, and every SmtpUTF8Mailbox at its host.
fn email_matches(
    name: Option<Address<'_>>,
    utf8: bool,
    constraint: &[u8],
    kind: Kind,
) -> Result<bool, PathError> {
    let name = name.ok_or(PathError::NameConstraintViolation)?;
    if constraint.contains(&b'@') {
        let mailbox = Address::ascii(constraint).ok_or(PathError::NameConstraintViolation)?;
        let local = match kind {
            Kind::Permitted => !utf8 && name.local == mailbox.local,
            Kind::Excluded => utf8 || name.local.eq_ignore_ascii_case(mailbox.local),
        };
        return Ok(local && name.host.eq_ignore_ascii_case(mailbox.host));
    }
    host_matches(name.host, constraint)
}

/// Whether a URI, by its host, is within a URI subtree (PATH-022; RFC 5280
/// section 4.2.1.10): of one host, or, with a leading period, of every host
/// below a domain. A URI whose host does not read (`uri_host`) fails the path,
/// as does a constraint of neither form; a host of one label is not the "fully
/// qualified domain name" the section asks for, in either.
fn uri_matches(host: Option<&[u8]>, constraint: &[u8]) -> Result<bool, PathError> {
    match host {
        Some(host) if constraint.contains(&b'.') => host_matches(host, constraint),
        _ => Err(PathError::NameConstraintViolation),
    }
}

/// Whether `host` is the constraint's host, or, where it has a leading period,
/// below its domain, without regard to ASCII case. A constraint of neither form
/// fails the path.
fn host_matches(host: &[u8], constraint: &[u8]) -> Result<bool, PathError> {
    if !valid_host(constraint.strip_prefix(b".").unwrap_or(constraint)) {
        return Err(PathError::NameConstraintViolation);
    }
    Ok(if constraint.starts_with(b".") {
        // A host starts with no period, so one that ends in the constraint
        // has at least one label more.
        let below = host.len().checked_sub(constraint.len());
        below
            .and_then(|at| host.get(at..))
            .is_some_and(|end| end.eq_ignore_ascii_case(constraint))
    } else {
        host.eq_ignore_ascii_case(constraint)
    })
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
            // An underscore is a letter here (PATH-047).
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
