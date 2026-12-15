mod startup;

use std::{io, process::ExitCode};

fn main() -> ExitCode {
    ExitCode::from(rssig::cli::run_process(
        std::env::args_os(),
        startup::stdout(),
        io::stderr().lock(),
    ))
}
