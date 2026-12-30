//! Tests of what is read of a CRL, and how often.
mod crl_entries_found_by_serial;
mod crl_names_read_one_at_a_time;
pub(in crate::trust) mod crl_scopes_read_once;
mod crl_signatures_checked_once;
pub(in crate::trust) mod crls_read_whole_once;
pub(in crate::trust) mod fresh_crl_scope;
mod names_openssl_alone_finds_equal;
