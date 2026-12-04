use std::{env, path::Path, process::ExitCode};

const HELP: &str = "Ferrum Gateway\n\nUsage:\n  ferrum check <config.yaml>\n  ferrum run <config.yaml>\n  ferrum [--help | --version]";

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    match (args.next().as_deref(), args.next(), args.next()) {
        (None, None, None) => println!("{HELP}"),
        (Some(arg), None, None) if arg == "-h" || arg == "--help" => println!("{HELP}"),
        (Some(arg), None, None) if arg == "-V" || arg == "--version" || arg == "version" => {
            println!("ferrum {}", env!("CARGO_PKG_VERSION"));
        }
        (Some(arg), Some(path), None) if arg == "check" => return check(Path::new(&path)),
        (Some(arg), Some(path), None) if arg == "run" => return run(Path::new(&path)),
        _ => {
            eprintln!("{HELP}");
            return ExitCode::from(2);
        }
    }

    ExitCode::SUCCESS
}

fn check(path: &Path) -> ExitCode {
    match ferrum_config::load(path) {
        Ok(_) => {
            println!("Configuration is valid.");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{}: {error}", path.display());
            ExitCode::FAILURE
        }
    }
}

fn run(path: &Path) -> ExitCode {
    let config = match ferrum_config::load(path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{}: {error}", path.display());
            return ExitCode::FAILURE;
        }
    };
    match ferrum_proxy::run(config, path) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}: {error}", path.display());
            ExitCode::FAILURE
        }
    }
}
