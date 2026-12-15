use std::{io, process::ExitCode};

fn main() -> ExitCode {
    ExitCode::from(rssig::cli::run_process(
        std::env::args_os(),
        io::stdout().lock(),
        io::stderr().lock(),
    ))
}
