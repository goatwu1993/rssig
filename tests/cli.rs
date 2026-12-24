//! All fixture cases are native Rust tests; no test executable is spawned.
#[path = "cli/appx.rs"]
mod appx;
#[path = "cli/appx_bundle.rs"]
mod appx_bundle;
#[path = "cli/cab.rs"]
mod cab;
#[path = "cli/compatibility.rs"]
mod compatibility;
#[path = "common/crosscheck.rs"]
mod crosscheck;
#[path = "cli/format_detection.rs"]
mod format_detection;
#[path = "cli/msi.rs"]
mod msi;
#[path = "cli/msp.rs"]
mod msp;
#[path = "cli/pe.rs"]
mod pe;
#[path = "cli/powershell.rs"]
mod powershell;
#[path = "cli/psxml.rs"]
mod psxml;
#[path = "cli/rdp.rs"]
mod rdp;
#[path = "cli/support.rs"]
mod support;
#[path = "cli/wsh.rs"]
mod wsh;

#[path = "cli/navx.rs"]
mod navx;

#[path = "cli/parse.rs"]
mod parse;

#[path = "cli/package_parsing.rs"]
mod package_parsing;

#[path = "cli/policy.rs"]
mod policy;

#[path = "cli/include.rs"]
mod include;
#[path = "cli/signature_policy.rs"]
mod signature_policy;
#[path = "cli/signer_certificates.rs"]
mod signer_certificates;

#[path = "cli/budgets.rs"]
mod budgets;

#[path = "cli/host_limits.rs"]
mod host_limits;

#[path = "cli/crl_fetch.rs"]
mod crl_fetch;

#[path = "cli/cms_audit.rs"]
mod cms_audit;

#[path = "cli/signer_selection.rs"]
mod signer_selection;

#[path = "cli/coverage_inventory.rs"]
mod coverage_inventory;

#[path = "cli/certificate_paths.rs"]
mod certificate_paths;

#[path = "cli/trust_loading.rs"]
mod trust_loading;

#[path = "cli/timestamp_structure.rs"]
mod timestamp_structure;

#[path = "cli/crl_applicability.rs"]
mod crl_applicability;

#[path = "cli/validation_time.rs"]
mod validation_time;

#[path = "cli/logging.rs"]
mod logging;

#[path = "cli/input_files.rs"]
mod input_files;
