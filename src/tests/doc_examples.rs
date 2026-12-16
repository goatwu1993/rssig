//! The Rust examples of `docs/testing.md`, which drive `rssig::cli`, compiled
//! and run as doc tests by `cargo test --locked` (TEST-T050). The engine's
//! `engine/src/tests/doc_examples.rs` runs those of the documents that show its API;
//! `tests/repository/doc_examples.rs` requires every document's Rust
//! examples to be run by one of the two.

/// `docs/testing.md`: in-process CLI tests.
#[cfg(feature = "cli")]
#[doc = include_str!("../../docs/testing.md")]
pub struct Testing;

/// `docs/library.md`'s CRL-source migration example, run by the engine,
/// stands in for the application's `check_public_http_url` with this
/// signature, as the engine cannot name this package:
///
/// ```
/// use rssig::engine::retrieval::CrlSourceError;
/// let _: fn(&str) -> Result<(), CrlSourceError> = rssig::crl::check_public_http_url;
/// ```
#[cfg(feature = "crl-fetch")]
pub struct CheckPublicHttpUrl;
