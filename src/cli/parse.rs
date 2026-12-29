//! Inspection arguments deliberately have no verification policy or root loading.
use super::batch;
use anyhow::Result;
use clap::ValueEnum;
use rssig_engine::{
    domain::{CommandName, ParseFileResult, ParseFileSuccess},
    inspect,
};
use serde_json::Value;
use std::path::PathBuf;

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Pe,
    Cms,
    Cab,
    Navx,
}

/// `--include`: what the result holds whole when asked.
#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum Include {
    /// The DER of each part, as hex.
    Der,
}

#[derive(clap::Args)]
pub(super) struct Args {
    #[arg(required = true)]
    files: Vec<PathBuf>,
    #[command(flatten)]
    limits: super::limits::Limits,
    /// Input structure: signed PE/CAB/NAVX, or standalone DER CMS SignedData.
    #[arg(long, value_enum, default_value = "pe")]
    format: Format,
    /// Add the octets of each part to the result, as hex: `der`, its DER.
    #[arg(long, value_enum)]
    include: Vec<Include>,
}

pub(super) fn execute(args: Args) -> Result<(Value, u8)> {
    args.limits.validate(&args.files)?;
    batch::execute(
        CommandName::Parse,
        args.files,
        &args.limits,
        |_, bytes| {
            let inspection = match args.format {
                Format::Pe => inspect::pe(bytes),
                Format::Cms => inspect::cms(bytes),
                Format::Cab => inspect::cab(bytes),
                Format::Navx => inspect::navx(bytes),
            };
            inspection.map(|inspection| {
                if args.include.contains(&Include::Der) {
                    inspection.report_with_der()
                } else {
                    inspection.report()
                }
            })
        },
        |file, file_hex, parse| {
            ParseFileResult::Success(ParseFileSuccess::new(file, parse).with_file_hex(file_hex))
        },
        ParseFileResult::Failure,
    )
}

#[cfg(test)]
mod tests {
    use super::Format;
    use clap::ValueEnum;
    use rssig_engine::domain::InspectedFormat;

    /// INSPECT-T005: docs/library.md says a `parse` result's `format` is the
    /// `--format` the file was read as. Each value is named, with no alias,
    /// as the `InspectedFormat` its inspector reports (the cases
    /// `inspect-003-pe-named`, `inspect-003-cms`, `inspect-003-cab` and
    /// `inspect-003-navx` pin those pairings end to end), so a value added
    /// under another name fails here, and a new value fails to compile until
    /// it is paired.
    #[test]
    fn each_format_value_is_named_as_the_format_it_reports() {
        let reports = |value: Format| match value {
            Format::Pe => InspectedFormat::Pe,
            Format::Cms => InspectedFormat::Cms,
            Format::Cab => InspectedFormat::Cab,
            Format::Navx => InspectedFormat::Navx,
        };
        for value in Format::value_variants() {
            let possible = value.to_possible_value().unwrap();
            let names: Vec<&str> = possible.get_name_and_aliases().collect();
            assert_eq!(names, [reports(*value).as_str()]);
        }
    }
}
