//! `sw-broker`: brokered access's data plane, which `swd` starts and supervises. It
//! reads `swd`'s lines on standard input and writes its own on standard output, and stops
//! when `swd` closes its input. `--roots <file>` names PEM certificates it trusts beside
//! the system's.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

use std::process::ExitCode;

fn roots() -> Result<Vec<u8>, String> {
    let mut args = std::env::args().skip(1);
    let mut roots = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--roots" => {
                let path = args.next().ok_or("--roots names a file")?;
                roots = std::fs::read(&path).map_err(|e| format!("--roots {path}: {e}"))?;
            }
            other => {
                return Err(format!("sw-broker takes --roots <file> only, not {other}"));
            }
        }
    }
    Ok(roots)
}

fn main() -> ExitCode {
    let roots = match roots() {
        Ok(roots) => roots,
        Err(message) => {
            eprintln!("sw-broker: {message}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("sw-broker: the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let options = sw_broker::Options {
        roots,
        ..sw_broker::Options::default()
    };
    match runtime.block_on(sw_broker::run(
        tokio::io::stdin(),
        tokio::io::stdout(),
        options,
    )) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sw-broker: {e}");
            ExitCode::FAILURE
        }
    }
}
