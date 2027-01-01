//! What TSA-006 compares with a token's `tsa` name, kept with the TSA's
//! certificate (LIMIT-T068): the signers of an RDP file share its
//! certificates, and the token of each may ask one of them for another name.
//!
//! OpenSSL 3a3f1356 decodes the subjectAltNames again for each token, but keeps
//! with a name the form it compares it in (`canon_enc`, `crypto/x509/x509_cmp.c`,
//! `X509_NAME_cmp`). Here it is that form's digest, and no name is kept.
use super::{
    DecodedCertificate,
    extensions::{subject_alt_name_decodes, with_extension_defect},
    names::NameDigest,
    policy::DOES_NOT_DECODE,
};
use crate::{
    der,
    domain::{ErrorCode, Stage, VerificationError},
    x509_model::extensions::SubjectAltName,
};
use alloc::{format, vec::Vec};

/// A certificate's subjectAltNames up to the first that is not read.
#[derive(Default)]
pub(crate) struct AlternativeNames {
    /// The digest of each directoryName, once and sorted.
    directories: Vec<NameDigest>,
    /// How many of the extensions are read.
    extensions: usize,
    /// Whether the next does not decode.
    malformed: bool,
}

/// The values of the certificate's subjectAltNames: each is searched, as
/// OpenSSL searches them (TSA-006).
fn values(cert: &DecodedCertificate) -> impl Iterator<Item = &[u8]> {
    use ::der::oid::AssociatedOid;
    let extensions = cert.tbs_certificate.extensions.iter().flatten();
    extensions
        .filter(|extension| extension.extn_id == SubjectAltName::OID)
        .map(|extension| extension.extn_value.as_bytes())
}

/// The GeneralNames of a subjectAltName that decodes, however many.
fn entries(value: &[u8]) -> impl Iterator<Item = der::Node<'_>> {
    let mut rest = der::one(value, 0x30).map_or(&[][..], |names| names.body);
    core::iter::from_fn(move || der::take(&mut rest).ok())
}

/// The Name a directoryName (`[4] EXPLICIT Name`) holds, or `None` for any
/// other GeneralName. Only called on a GeneralName that decodes.
pub(crate) fn directory_name(node: der::Node<'_>) -> Option<&[u8]> {
    if node.tag != 0xa4 {
        return None;
    }
    der::one(node.body, 0x30).ok().map(|name| name.full)
}

impl AlternativeNames {
    pub(super) fn of(cert: &DecodedCertificate) -> Self {
        let mut names = Self::read(cert);
        names.once();
        names.directories.shrink_to_fit();
        names
    }

    fn read(cert: &DecodedCertificate) -> Self {
        /// The octets of the shortest directoryName that has an attribute.
        const SHORTEST: usize = 13;
        // Room for each name that can differ from the others, but for those of
        // empty RDNs alone, which are few: a list as long as the names when they
        // repeat would take ten times their octets.
        let octets: usize = values(cert).map(<[u8]>::len).sum();
        let mut names = Self {
            directories: Vec::with_capacity(octets / SHORTEST),
            ..Self::default()
        };
        for value in values(cert) {
            // The whole extension decodes before any entry compares, so a
            // malformed entry after the matching one still fails the token.
            if !subject_alt_name_decodes(value) {
                names.malformed = true;
                break;
            }
            // Walked, not listed: a list of them has no bound but the octets.
            for name in entries(value).filter_map(directory_name) {
                if names.directories.len() == names.directories.capacity() {
                    names.once();
                }
                names.directories.push(NameDigest::of(name));
            }
            names.extensions += 1;
        }
        names
    }

    /// Sorts the names and leaves one of each.
    fn once(&mut self) {
        self.directories.sort_unstable();
        self.directories.dedup();
    }

    /// Whether the directoryName of this digest is there.
    pub(crate) fn find(&self, name: &NameDigest) -> bool {
        self.directories.binary_search(name).is_ok()
    }

    /// Whether an entry of the extensions read has the encoding `name`. They are
    /// walked each time, which decodes nothing: a digest of each would be many
    /// times as long as the shortest.
    pub(crate) fn holds(&self, cert: &DecodedCertificate, name: &[u8]) -> bool {
        values(cert)
            .take(self.extensions)
            .any(|value| entries(value).any(|entry| entry.full == name))
    }

    /// The failure of a token whose name none of the extensions read holds,
    /// when the next does not decode: PATH-013's details, at the timestamp
    /// (TSA-008).
    pub(crate) fn defect(&self, cert: &DecodedCertificate) -> Option<VerificationError> {
        use ::der::oid::AssociatedOid;
        self.malformed.then(|| {
            let oid = SubjectAltName::OID.into();
            let error = VerificationError::new(
                ErrorCode::InvalidTimestamp,
                Stage::Timestamp,
                format!(
                    "TSA certificate extension {} {DOES_NOT_DECODE}",
                    crate::quoted::oid_in_words(&oid)
                ),
            );
            with_extension_defect(error, cert, "malformed_extension", crate::quoted::oid(&oid))
                .about(cert)
        })
    }

    /// The octets it holds, for a test that bounds them.
    #[cfg(test)]
    pub(super) fn kept(&self) -> usize {
        self.directories.capacity() * size_of::<NameDigest>()
    }

    /// How many names it has room for while `cert` is read, for a test.
    #[cfg(test)]
    pub(super) fn room(cert: &DecodedCertificate) -> usize {
        Self::read(cert).directories.capacity()
    }
}
