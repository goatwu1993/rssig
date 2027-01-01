//! Hashing lives on the verification side of the PE parsing boundary.
use crate::crypto::Hash;
pub(crate) use crate::parse::Pe;
use alloc::{vec, vec::Vec};
use anyhow::{Context, Result, ensure};

// Adapt the verifier's runtime-selected RustCrypto hasher to the public sink.
struct DigestSink<'a>(&'a mut dyn digest::DynDigest);
impl digest::Update for DigestSink<'_> {
    fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
}

/// An offset as the page hash table writes it, in 32 bits. A file of 4 GiB or
/// more can hold one that does not fit, which fails and never wraps.
fn table_offset(offset: usize) -> Result<[u8; 4]> {
    let offset = u32::try_from(offset).context("PE page offset does not fit its hash table")?;
    Ok(offset.to_le_bytes())
}

impl Pe<'_> {
    pub(crate) fn digest(&self, algorithm: Hash) -> Result<Vec<u8>> {
        let mut digest = algorithm.hasher();
        crate::parse::authenticode_digest(self, &mut DigestSink(digest.as_mut()))?;
        Ok(digest.finalize().to_vec())
    }

    /// The digest a catalog lists the image by (CAT-006): without a certificate
    /// table, that of the image with zeros up to a multiple of 8 bytes, where a
    /// table would start.
    pub(crate) fn listed_digest(&self, algorithm: Hash) -> Vec<u8> {
        let mut digest = algorithm.hasher();
        for chunk in self.authenticode_chunks() {
            digest.update(chunk);
        }
        digest.update(&[0; 7][..self.cert_start.wrapping_neg() % 8]);
        digest.finalize().to_vec()
    }

    pub(crate) fn page_hashes(&self, hash: Hash) -> Result<Vec<u8>> {
        ensure!(
            self.headers_end <= self.page_size,
            "PE headers exceed page size"
        );
        let mut header = Vec::new();
        header.extend_from_slice(&self.data[..self.checksum]);
        header.extend_from_slice(&self.data[self.checksum + 4..self.directory]);
        header.extend_from_slice(&self.data[self.directory + 8..self.headers_end]);
        header.resize(self.page_size - 12, 0);
        let mut result = 0u32.to_le_bytes().to_vec();
        result.extend(hash.digest(&header));
        let mut end = 0;
        for &(start, size) in &self.sections {
            for offset in (start..start + size).step_by(self.page_size) {
                let count = (start + size - offset).min(self.page_size);
                let mut page = self.data[offset..offset + count].to_vec();
                page.resize(self.page_size, 0);
                result.extend(table_offset(offset)?);
                result.extend(hash.digest(&page));
            }
            end = start + size;
        }
        result.extend(table_offset(end)?);
        result.extend(vec![0; hash.digest(&[]).len()]);
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    /// A library caller's file has no size limit (LIMIT-005 is the command
    /// line's), so a section can end past what the table's 32 bits hold.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn a_page_offset_past_32_bits_is_refused_and_does_not_wrap() {
        let last = u32::MAX as usize;
        assert_eq!(super::table_offset(last).unwrap(), [0xff; 4]);
        assert!(super::table_offset(last + 1).is_err());
    }
}
