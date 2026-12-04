//! `ferrum` command line.
//!
//! Exit codes (stable): 0 success; 1 configuration, asset or startup failure;
//! 2 usage error.

mod admin_host;

use std::{env, path::Path, process::ExitCode};

const HELP: &str = "Ferrum Gateway\n\nUsage:\n  ferrum check [--deep] <config.yaml>\n  ferrum run <config.yaml>\n  ferrum version\n  ferrum [--help | --version]\n\n`check` validates the schema and cross-references without reading secrets;\n`check --deep` also validates referenced files (JWKS, HMAC and admin token files,\nadmin mTLS material) exactly as `run` does before serving.\n\nExit codes: 0 success, 1 invalid config or startup failure, 2 usage error.";

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let args: Vec<&std::ffi::OsStr> = args.iter().map(|arg| arg.as_os_str()).collect();
    match args.as_slice() {
        [] => println!("{HELP}"),
        [arg] if *arg == "-h" || *arg == "--help" || *arg == "help" => println!("{HELP}"),
        [arg] if *arg == "-V" || *arg == "--version" || *arg == "version" => {
            println!("ferrum {}", env!("CARGO_PKG_VERSION"));
        }
        [cmd, path] if *cmd == "check" && *path != "--deep" => {
            return check(Path::new(path), false);
        }
        [cmd, flag, path] if *cmd == "check" && *flag == "--deep" => {
            return check(Path::new(path), true);
        }
        [cmd, path] if *cmd == "run" => return run(Path::new(path)),
        _ => {
            eprintln!("{HELP}");
            return ExitCode::from(2);
        }
    }

    ExitCode::SUCCESS
}

fn check(path: &Path, deep: bool) -> ExitCode {
    let config = match ferrum_config::load(path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{}: {error}", path.display());
            return ExitCode::FAILURE;
        }
    };
    if deep && let Err(error) = ferrum_config::validate_assets(&config) {
        eprintln!("{}: {error}", path.display());
        return ExitCode::FAILURE;
    }
    println!("Configuration is valid.");
    ExitCode::SUCCESS
}

fn run(path: &Path) -> ExitCode {
    // Absolute so file references recorded in persisted state survive a changed cwd.
    let path = match std::path::absolute(path) {
        Ok(path) => path,
        Err(error) => {
            eprintln!("{}: {error}", path.display());
            return ExitCode::FAILURE;
        }
    };
    let (config, assets) = match ferrum_config::load_with_assets(&path) {
        Ok(loaded) => loaded,
        Err(error) => {
            eprintln!("{}: {error}", path.display());
            return ExitCode::FAILURE;
        }
    };
    // Deep asset checks (secret files, JWKS, admin credentials) gate serving, not `check`.
    if let Err(error) = ferrum_config::validate_assets(&config) {
        eprintln!("{}: {error}", path.display());
        return ExitCode::FAILURE;
    }
    let prepared = match admin_host::prepare(config, assets) {
        Ok(prepared) => prepared,
        Err(error) => {
            eprintln!("{}: {error}", path.display());
            return ExitCode::FAILURE;
        }
    };
    match ferrum_proxy::run(prepared.config, prepared.assets, &path, prepared.extras) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}: {error}", path.display());
            ExitCode::FAILURE
        }
    }
}
