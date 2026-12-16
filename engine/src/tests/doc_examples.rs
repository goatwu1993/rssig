//! The Rust examples of the documents that show the engine's API, compiled
//! and run as doc tests by `cargo test --locked` (TEST-T050), so an API change
//! that breaks one fails the suite. Each document is the doc text of an item
//! here; rustdoc runs its `rust` blocks, with `# `-prefixed lines hidden.
//! An example that needs a feature the build lacks is compiled out: the
//! document's item, or a `# #[cfg(..)]` line in the block, says which. The
//! `rssig` package runs the examples of `docs/testing.md`, which use its CLI;
//! `tests/repository/doc_examples.rs` requires every document's Rust
//! examples to be run by one of the two.

/// `README.md`: inspection and verification through the engine.
#[cfg(feature = "verify")]
#[doc = include_str!("../../../README.md")]
pub struct Readme;

/// `docs/library.md`: the library API.
#[cfg(feature = "verify-core")]
#[doc = include_str!("../../../docs/library.md")]
pub struct Library;

/// `docs/logging.md`: the injected logger.
#[cfg(feature = "verify-core")]
#[doc = include_str!("../../../docs/logging.md")]
pub struct Logging;
