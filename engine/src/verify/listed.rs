//! A file verified through the security catalog that lists it (CAT-005): what
//! of the file is compared with the catalog's members, and the match.
#[cfg(feature = "appx")]
use crate::appx::Appx;
#[cfg(feature = "msi")]
use crate::msi::Msi;

use super::{
    VerifyOptions,
    authenticode::{TOP_LEVEL, verify_container_budget},
    budget::Budget,
    container::{Container, cms_der},
    tagged,
};
use crate::{
    cab::Cab,
    cms::{self, SignedData},
    crypto::Hash,
    domain::*,
    format::Format,
    navx::Navx,
    parse::{Rdp, catalog},
    pe::Pe,
    powershell::Powershell,
    quoted,
    result::Verification,
    wsh::Wsh,
};
use alloc::{boxed::Box, vec, vec::Vec};
use anyhow::Result;

/// Verify `bytes` by the signature of `catalog` alone. The file's own
/// signature, if it has one, is not read.
pub(super) fn verify(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
    format: Format,
    catalog: &[u8],
    budget: &Budget,
) -> Result<Verification> {
    let file = Listed::read(bytes, format)?;
    // Under `any` a nested signature could stand for a primary one that signs
    // something else, in a file that detection takes for no catalog (CLI-005).
    if !catalog::is_catalog(catalog) {
        return Err(VerificationError::new(
            ErrorCode::MalformedCms,
            Stage::Cms,
            "the file given as the catalog is not a security catalog",
        )
        .into());
    }
    let mut verification = verify_container_budget(
        catalog,
        options,
        Format::Catalog,
        Container::Catalog(catalog, Some(Box::new(file))),
        budget,
        TOP_LEVEL,
    )?;
    verification.format = format.report_format();
    verification.catalog = Some(ListingCatalog {
        sha256: core::mem::replace(
            &mut verification.file_sha256,
            hex(&Hash::Sha256.digest(bytes)),
        ),
    });
    Ok(verification)
}

#[cfg(test)]
std::thread_local! {
    /// How often the file, its pages or what an error quotes of them was
    /// digested.
    pub(crate) static DIGESTED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Which octets of a file the digest of a member is of (CAT-006).
enum Compared<'a> {
    /// The Authenticode digest of a PE image.
    Image(Pe<'a>),
    /// The Authenticode digest of a cabinet, which these octets have.
    Cabinet(Vec<&'a [u8]>),
    /// The digest of the whole file.
    Whole(&'a [u8]),
}

/// A well-formed file, and its digests, each computed when a member first
/// names its algorithm.
pub(super) struct Listed<'a> {
    compared: Compared<'a>,
    digests: [Option<Vec<u8>>; 4],
    pages: [Option<core::result::Result<Vec<u8>, VerificationError>>; 4],
}

/// What the list of one signature says of a file.
#[derive(Default)]
pub(super) struct Found {
    /// The digests of the member that lists it; none when no member does.
    pub(super) digests: Option<Digests>,
    /// Why the first member of its digest does not list it, such as SHA-1.
    pub(super) refused: Option<Box<VerificationError>>,
}

/// The error of a file that no list which may decide holds.
pub(super) fn not_listed() -> VerificationError {
    VerificationError::new(
        ErrorCode::FileNotInCatalog,
        Stage::Catalog,
        "no verified signature of the catalog lists the file",
    )
}

impl<'a> Listed<'a> {
    /// Read a file by its format's rules (CAT-007). What a digest leaves out
    /// of a PE or a cabinet may hold one signature and nothing else, and that
    /// signature is framed only. Each rule that is no signature's is checked,
    /// those a file's own verification meets after its digest too.
    fn read(bytes: &'a [u8], format: Format) -> Result<Self> {
        // A fault of the file's own signature is named as the file's, so that
        // one at `cms` is always the catalog's.
        let signed = |signature: &[u8], code, stage| -> Result<()> {
            cms_der(signature, format).map_err(|error| {
                let error = VerificationError::from_internal(error, code, stage);
                VerificationError::new(code, stage, error.message)
            })?;
            Ok(())
        };
        let whole = Compared::Whole(bytes);
        let compared = match format {
            Format::Pe => {
                let pe = Pe::parse_listed(bytes).map_err(VerificationError::from)?;
                if pe.has_certificate_table() {
                    let (code, stage) =
                        (ErrorCode::InvalidCertificateTable, Stage::CertificateTable);
                    signed(tagged(pe.certificate(), code, stage)?, code, stage)?;
                }
                Compared::Image(pe)
            }
            Format::Cab => {
                let (chunks, signature) = Cab::listed(bytes).map_err(VerificationError::from)?;
                if let Some(signature) = signature {
                    signed(signature, ErrorCode::InvalidCab, Stage::Cab)?;
                }
                Compared::Cabinet(chunks)
            }
            Format::Navx => well_formed(Navx::parse(bytes), whole)?,
            Format::Powershell => well_formed(Powershell::parse(bytes), whole)?,
            Format::PowershellXml => well_formed(Powershell::parse_xml(bytes), whole)?,
            Format::Wsh(kind) => well_formed(Wsh::well_formed(bytes, kind), whole)?,
            Format::Rdp => well_formed(Rdp::parse(bytes), whole)?,
            #[cfg(feature = "msi")]
            Format::Msi => {
                let msi = Msi::parse_listed(bytes).map_err(VerificationError::from)?;
                crate::msi::well_formed(&msi).map_err(VerificationError::from)?;
                whole
            }
            #[cfg(feature = "appx")]
            Format::Appx => {
                let appx = Appx::parse_listed(bytes).map_err(VerificationError::from)?;
                super::appx::well_formed(&appx)?;
                whole
            }
            Format::Catalog if catalog::is_catalog(bytes) => {
                tagged(
                    cms::read_catalog(bytes),
                    ErrorCode::MalformedCms,
                    Stage::Input,
                )?;
                whole
            }
            Format::Catalog => {
                return Err(VerificationError::new(
                    ErrorCode::UnsupportedFormat,
                    Stage::Input,
                    "the file is not a security catalog",
                )
                .into());
            }
            #[cfg(not(all(feature = "msi", feature = "appx")))]
            _ => return Err(super::disabled(format).into()),
        };
        Ok(Self {
            compared,
            digests: Default::default(),
            pages: Default::default(),
        })
    }

    /// Look the file up in the trust list `sd` signs, which is read to its
    /// end whether or not a member matches (CAT-003).
    pub(super) fn find(&mut self, sd: &SignedData<'_>, allow_sha1: bool) -> Result<Found> {
        let mut found = Found::default();
        sd.catalog_members(&mut |member| {
            if found.digests.is_some() {
                return;
            }
            // A list can repeat a member that is refused: what its error quotes
            // is digested for the one that is kept.
            match self.compare(&member, allow_sha1, found.refused.is_none()) {
                Ok(digests) => found.digests = digests,
                Err(error) => {
                    found.refused.get_or_insert_with(|| {
                        Box::new(VerificationError::from_internal(
                            error,
                            ErrorCode::MalformedCms,
                            Stage::Catalog,
                        ))
                    });
                }
            }
        })?;
        Ok(found)
    }

    /// The digests by which `member` lists the file, `None` when its digest
    /// is another's, and an error when it is the file's and does not count.
    fn compare(
        &mut self,
        member: &catalog::MemberDigest<'_>,
        allow_sha1: bool,
        quote: bool,
    ) -> Result<Option<Digests>> {
        let hash = Hash::from_oid(member.algorithm)?;
        let compared = &self.compared;
        let computed = self.digests[hash.index()].get_or_insert_with(|| {
            #[cfg(test)]
            DIGESTED.with(|count| count.set(count.get() + 1));
            compared.digest(hash)
        });
        if computed != member.value {
            return Ok(None);
        }
        let weak =
            |stage, message| VerificationError::new(ErrorCode::WeakAlgorithm, stage, message);
        if !allow_sha1 && hash == Hash::Sha1 {
            return Err(weak(
                Stage::Catalog,
                "the catalog lists the file by its SHA-1 digest alone, which requires --allow-sha1",
            )
            .into());
        }
        let digest = Some(Digest::new(hash.algorithm(), hex(computed)));
        let mut digests = Digests::default();
        match compared {
            Compared::Cabinet(_) => digests.package = digest,
            Compared::Whole(_) => digests.file = digest,
            Compared::Image(pe) => {
                digests.image = digest;
                let pages = tagged(
                    cms::member_page_hashes(member.indirect),
                    ErrorCode::MalformedCms,
                    Stage::PageHashes,
                )?;
                if let Some((hash, expected)) = pages {
                    if !allow_sha1 && hash == Hash::Sha1 {
                        return Err(weak(
                            Stage::PageHashes,
                            "SHA-1 page hashes require --allow-sha1",
                        )
                        .into());
                    }
                    // A failure is kept too: a list can repeat the member.
                    let computed = self.pages[hash.index()]
                        .get_or_insert_with(|| {
                            #[cfg(test)]
                            DIGESTED.with(|count| count.set(count.get() + 1));
                            pe.page_hashes(hash).map_err(|error| {
                                VerificationError::from_internal(
                                    error,
                                    ErrorCode::InvalidPe,
                                    Stage::PageHashes,
                                )
                            })
                        })
                        .as_ref()
                        .map_err(Clone::clone)?;
                    if computed != expected {
                        let error = VerificationError::new(
                            ErrorCode::PageHashMismatch,
                            Stage::PageHashes,
                            "PE page hash mismatch",
                        );
                        if !quote {
                            return Err(error.into());
                        }
                        #[cfg(test)]
                        DIGESTED.with(|count| count.set(count.get() + 1));
                        let hashes =
                            quoted::digests(hash.algorithm(), expected, computed, quoted::WRITTEN);
                        return Err(error.detail("page_hashes", hashes).into());
                    }
                    digests.page_hashes = Some(Digest::new(hash.algorithm(), hex(computed)));
                }
            }
        }
        Ok(Some(digests))
    }
}

impl Compared<'_> {
    fn digest(&self, hash: Hash) -> Vec<u8> {
        let chunks = match self {
            Self::Image(pe) => return pe.listed_digest(hash),
            Self::Cabinet(chunks) => chunks.clone(),
            Self::Whole(bytes) => vec![*bytes],
        };
        let mut digest = hash.hasher();
        for chunk in chunks {
            digest.update(chunk);
        }
        digest.finalize().to_vec()
    }
}

/// `compared` when the format's parser read the file, or found no more wrong
/// with it than that it has no signature.
fn well_formed<'a, T>(
    parsed: core::result::Result<T, crate::parse::Error>,
    compared: Compared<'a>,
) -> Result<Compared<'a>> {
    match parsed.map_err(VerificationError::from) {
        Err(error) if error.code != ErrorCode::Unsigned => Err(error.into()),
        _ => Ok(compared),
    }
}
