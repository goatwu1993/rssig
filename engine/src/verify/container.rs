//! Supported Authenticode containers and their embedded CMS framing rules.
#[cfg(feature = "appx")]
use crate::appx::Appx;
#[cfg(feature = "msi")]
use crate::msi::Msi;

use super::tagged;
use crate::{
    cab::Cab, der, domain::*, format::Format, navx::Navx, parse::catalog, pe::Pe,
    powershell::Powershell, wsh::Wsh,
};
use alloc::{borrow::Cow, boxed::Box};
use anyhow::Result;

pub(super) enum Container<'a, 'p> {
    // Carry the verification borrow lifetime even without package adapters.
    Pe(Pe<'a>, core::marker::PhantomData<&'p ()>),
    #[cfg(feature = "appx")]
    Appx(&'p Appx<'a>),
    Cab(Cab<'a>),
    Navx(Navx<'a>),
    Powershell(Powershell<'a>),
    Wsh(Wsh<'a>),
    /// A security catalog, which is its own SignedData, and the file that is
    /// verified through it, if one is (CAT-005).
    Catalog(&'a [u8], Option<Box<super::listed::Listed<'p>>>),
    #[cfg(feature = "msi")]
    Msi(&'p Msi<'a>),
}

impl<'a, 'p> Container<'a, 'p>
where
    'a: 'p,
{
    /// The one signature the container embeds: a PE's certificate table
    /// holds one entry (PE-008).
    pub(super) fn signature(&self) -> Result<Cow<'p, [u8]>> {
        Ok(match self {
            Container::Pe(pe, _) => Cow::Borrowed(tagged(
                pe.certificate(),
                ErrorCode::InvalidCertificateTable,
                Stage::CertificateTable,
            )?),
            #[cfg(feature = "msi")]
            Container::Msi(msi) => Cow::Owned(msi.signature().to_vec()),
            #[cfg(feature = "appx")]
            Container::Appx(appx) => Cow::Borrowed(appx.signature()),
            Container::Navx(navx) => Cow::Borrowed(navx.signature()),
            Container::Cab(cab) => Cow::Borrowed(cab.signature()),
            Container::Powershell(script) => Cow::Owned(script.signature().to_vec()),
            Container::Wsh(script) => Cow::Owned(script.signature().to_vec()),
            Container::Catalog(bytes, _) => {
                // CAT-004.
                if catalog::is_unsigned(bytes) {
                    return Err(VerificationError::new(
                        ErrorCode::Unsigned,
                        Stage::Cms,
                        "the security catalog has no signer",
                    )
                    .into());
                }
                Cow::Borrowed(*bytes)
            }
        })
    }
}

/// Validate a CMS frame immediately before verifying it. For PE the table
/// walk has already framed the one entry (PE-004, PE-008); its payload, one
/// DER object and only zero bytes after it, is checked here.
pub(super) fn cms_der(certificate: &[u8], format: Format) -> Result<&[u8]> {
    // Some signers count zero padding inside dwLength. Only permit zeroes
    // after one complete DER object, never arbitrary unsigned payloads.
    let mut rest = certificate;
    let node = tagged(der::take(&mut rest), ErrorCode::MalformedCms, Stage::Cms)?;
    if matches!(
        format,
        Format::Powershell
            | Format::PowershellXml
            | Format::Wsh(_)
            | Format::Appx
            | Format::Navx
            | Format::Catalog
    ) && !rest.is_empty()
    {
        return Err(VerificationError::new(
            ErrorCode::MalformedCms,
            Stage::Cms,
            "trailing data in embedded CMS signature",
        )
        .into());
    }
    if matches!(format, Format::Msi) && !rest.is_empty() {
        return Err(VerificationError::new(
            ErrorCode::MalformedCms,
            Stage::Cms,
            "trailing data in MSI signature stream",
        )
        .into());
    }
    if matches!(format, Format::Cab) && (rest.len() > 7 || !rest.iter().all(|b| *b == 0)) {
        return Err(VerificationError::new(
            ErrorCode::MalformedCms,
            Stage::Cms,
            "invalid trailing data in CAB signature",
        )
        .into());
    }
    if !rest.iter().all(|b| *b == 0) {
        return Err(VerificationError::new(
            ErrorCode::InvalidCertificateTable,
            Stage::CertificateTable,
            "nonzero trailing data in WIN_CERTIFICATE",
        )
        .detail("trailing_bytes", rest.len())
        .into());
    }
    Ok(node.full)
}

#[cfg(all(test, feature = "appx"))]
mod borrowing_tests {
    use super::*;

    #[test]
    fn signature_copy_measurements() {
        let pe = Pe::parse(include_bytes!("../../../tests/fixtures/good-pe64.exe")).unwrap();
        let cab = Cab::parse(include_bytes!("../../../tests/fixtures/good.cab")).unwrap();
        let navx = Navx::parse(include_bytes!("../../../tests/fixtures/good.navx")).unwrap();
        let appx = Appx::parse(include_bytes!("../../../tests/fixtures/good.msix")).unwrap();
        let cab_pointer = cab.signature().as_ptr();
        let navx_pointer = navx.signature().as_ptr();
        let pe_pointer = pe.certificate().unwrap().as_ptr();
        for (name, container, expected) in [
            (
                "pe",
                Container::Pe(pe, core::marker::PhantomData),
                Some(pe_pointer),
            ),
            ("cab", Container::Cab(cab), Some(cab_pointer)),
            ("navx", Container::Navx(navx), Some(navx_pointer)),
            (
                "appx",
                Container::Appx(&appx),
                Some(appx.signature().as_ptr()),
            ),
        ] {
            let signature = container.signature().unwrap();
            let copied = match &signature {
                Cow::Owned(owned) => owned.len(),
                Cow::Borrowed(_) => 0,
            };
            assert_eq!(copied, 0);
            if let Some(expected) = expected {
                assert_eq!(signature.as_ptr(), expected);
            }
            println!(
                "{name}: {} signature bytes, {copied} copied",
                signature.len()
            );
        }
    }
}
