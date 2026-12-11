//! `ferrum` command line.
//!
//! Exit codes (stable): 0 success; 1 configuration, asset or startup failure;
//! 2 usage error. `ferrum admin` adds 3 (differences found) and 4 (revision conflict).

mod admin_host;

/// Linux: jemalloc instead of glibc malloc. glibc keeps the peak working set of every config apply / reconcile
/// resident in per-thread arenas (measured in docs/benchmarks/memory.md); jemalloc decays and returns it.
#[cfg(target_os = "linux")]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::{env, path::Path, process::ExitCode};

const HELP: &str = "Ferrum Gateway\n\nUsage:\n  ferrum check [--deep] <config.yaml>\n  ferrum run <config.yaml>\n  ferrum admin <command> ...       (ferrum admin --help)\n  ferrum schema <config | tenant-slice | tenancy>\n  ferrum version\n  ferrum [--help | --version]\n\n`admin` inspects and changes a running gateway through its admin API: status, get, diff, apply, rollback.\n`schema` prints the JSON Schema of a configuration document, for editors (yaml-language-server).\n\n`run --kubernetes-secret` (build feature `kubernetes`) boots from a Kubernetes config Secret, watches it, and\nreports ACK/NACK into the status ConfigMap; it excludes a config path.\n\n`check` validates the schema and cross-references without reading secrets;\n`check --deep` also validates referenced files (JWKS, HMAC and admin token files,\nadmin mTLS material) exactly as `run` does before serving.\n\nExit codes: 0 success, 1 invalid config or startup failure, 2 usage error (`admin` adds 3 and 4, see its help).";

/// Soft fd limit this process aims for; the hard limit caps it.
const NOFILE_TARGET: u64 = 1_048_576;

/// Raise the soft `RLIMIT_NOFILE` towards `min(hard, NOFILE_TARGET)`. Returns `(before, after)` soft limits, or
/// `None` when the limits cannot be read or raised (the process then keeps what it has; never fatal).
#[cfg(unix)]
fn raise_nofile_limit() -> Option<(u64, u64)> {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};
    let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE).ok()?;
    let mut want = hard.min(NOFILE_TARGET);
    if want <= soft {
        return Some((soft, soft));
    }
    // macOS rejects values above kern.maxfilesperproc even when the hard limit is "infinity": step down.
    while want > soft {
        if setrlimit(Resource::RLIMIT_NOFILE, want, hard).is_ok() {
            return Some((soft, want));
        }
        want = soft.max(want / 2);
        if want == soft {
            break;
        }
    }
    Some((soft, soft))
}

#[cfg(not(unix))]
fn raise_nofile_limit() -> Option<(u64, u64)> {
    None
}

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
        [cmd, path] if *cmd == "run" && !path.to_string_lossy().starts_with("--") => {
            note_nofile(raise_nofile_limit());
            return run(Path::new(path));
        }
        [cmd, rest @ ..] if *cmd == "run" => {
            note_nofile(raise_nofile_limit());
            return run_kubernetes(rest);
        }
        [cmd, rest @ ..] if *cmd == "admin" => {
            return ExitCode::from(ferrum_admin_client::cli::run(rest));
        }
        [cmd, name] if *cmd == "schema" => {
            let document = name
                .to_str()
                .and_then(ferrum_config::schema::Document::from_name);
            match document {
                Some(document) => print!("{}", document.text()),
                None => {
                    let names: Vec<_> = ferrum_config::schema::Document::ALL
                        .iter()
                        .map(|d| d.name())
                        .collect();
                    eprintln!("ferrum schema: expected one of {}", names.join(", "));
                    return ExitCode::from(2);
                }
            }
        }
        _ => {
            eprintln!("{HELP}");
            return ExitCode::from(2);
        }
    }

    ExitCode::SUCCESS
}

fn note_nofile(r: Option<(u64, u64)>) {
    match r {
        Some((before, after)) if after > before => {
            eprintln!("ferrum: raised the open-file soft limit from {before} to {after}");
        }
        Some((_, after)) if after < 8192 => {
            eprintln!(
                "ferrum: open-file limit is {after}; each proxied connection needs two descriptors, so \
                 about {} concurrent connections will exhaust it (raise the hard limit, ulimit -Hn)",
                after / 2
            );
        }
        _ => {}
    }
}

fn check(path: &Path, deep: bool) -> ExitCode {
    let config = match ferrum_config::load(path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{}: {error}", path.display());
            return ExitCode::FAILURE;
        }
    };
    // Delegated mode keeps tenant slices in the admin persistence directory.
    if config.tenancy.is_some()
        && config
            .admin
            .as_ref()
            .is_some_and(|admin| admin.persistence_dir.is_none())
    {
        eprintln!(
            "{}: admin.persistenceDir: required when a tenancy section is configured",
            path.display()
        );
        return ExitCode::FAILURE;
    }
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

/// `ferrum run --kubernetes-secret ns/name [--kubernetes-status ns/name]` (design section 10).
/// Flags accept `--flag value` and `--flag=value`; a config path cannot be combined with them.
#[cfg(any(feature = "kubernetes", test))]
#[derive(Debug, Default, PartialEq, Eq)]
struct KubeFlags {
    secret: Option<String>,
    status: Option<String>,
}

#[cfg(any(feature = "kubernetes", test))]
fn parse_kube_flags(args: &[&std::ffi::OsStr]) -> Result<KubeFlags, String> {
    let mut flags = KubeFlags::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let arg = arg.to_str().ok_or("arguments must be valid UTF-8")?;
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (arg, None),
        };
        let slot = match name {
            "--kubernetes-secret" => &mut flags.secret,
            "--kubernetes-status" => &mut flags.status,
            _ if name.starts_with("--") => return Err(format!("unknown flag {name}")),
            _ => return Err("a config path cannot be combined with --kubernetes-secret".into()),
        };
        let value = match inline {
            Some(value) => value,
            None => iter
                .next()
                .and_then(|value| value.to_str())
                .ok_or_else(|| format!("{name} needs a value"))?
                .to_owned(),
        };
        if slot.replace(value).is_some() {
            return Err(format!("{name} given twice"));
        }
    }
    if flags.secret.is_none() {
        return Err(if flags.status.is_some() {
            "--kubernetes-status needs --kubernetes-secret"
        } else {
            "run needs a config path or --kubernetes-secret"
        }
        .into());
    }
    Ok(flags)
}

#[cfg(feature = "kubernetes")]
fn run_kubernetes(args: &[&std::ffi::OsStr]) -> ExitCode {
    use ferrum_k8s_provider::{ProviderArgs, parse_object_ref};

    let parsed = parse_kube_flags(args).and_then(|flags| {
        let secret = parse_object_ref(flags.secret.as_deref().unwrap_or_default())
            .map_err(|e| format!("--kubernetes-secret: {e}"))?;
        let status = flags
            .status
            .as_deref()
            .map(parse_object_ref)
            .transpose()
            .map_err(|e| format!("--kubernetes-status: {e}"))?;
        Ok(ProviderArgs { secret, status })
    });
    match parsed {
        Ok(args) => match ferrum_k8s_provider::run(args) {
            0 => ExitCode::SUCCESS,
            code => ExitCode::from(code as u8),
        },
        Err(message) => {
            eprintln!("ferrum: {message}\n\n{HELP}");
            ExitCode::from(2)
        }
    }
}

#[cfg(not(feature = "kubernetes"))]
fn run_kubernetes(args: &[&std::ffi::OsStr]) -> ExitCode {
    let asked = args
        .iter()
        .any(|arg| arg.to_str().is_some_and(|a| a.starts_with("--kubernetes-")));
    if asked {
        eprintln!(
            "ferrum: --kubernetes-secret and --kubernetes-status need a build with the `kubernetes` feature"
        );
    } else {
        eprintln!("{HELP}");
    }
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    fn parse(args: &[&str]) -> Result<KubeFlags, String> {
        let owned: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        parse_kube_flags(&owned)
    }

    #[test]
    fn fr16_kube_flags_forms_and_errors() {
        let ok = parse(&["--kubernetes-secret", "a/b", "--kubernetes-status=a/c"]).unwrap();
        assert_eq!(ok.secret.as_deref(), Some("a/b"));
        assert_eq!(ok.status.as_deref(), Some("a/c"));
        assert!(parse(&[]).is_err());
        assert!(parse(&["--kubernetes-status", "a/c"]).is_err());
        assert!(parse(&["--kubernetes-secret", "a/b", "cfg.yaml"]).is_err());
        assert!(parse(&["--kubernetes-secret"]).is_err());
        assert!(parse(&["--kubernetes-secret", "a/b", "--kubernetes-secret", "a/c"]).is_err());
        assert!(parse(&["--bogus", "x"]).is_err());
    }
}

#[cfg(all(test, unix))]
mod nofile_tests {
    use super::*;

    #[test]
    fn nfr_nofile_soft_limit_is_raised_to_hard_or_target() {
        use nix::sys::resource::{Resource, getrlimit, setrlimit};
        let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE).expect("getrlimit");
        // Start from a container-like low soft limit (lowering it is always allowed), so the raise is exercised even
        // when the test runner already inherits a high one.
        let low = soft.min(256);
        setrlimit(Resource::RLIMIT_NOFILE, low, hard).expect("lower the soft limit");
        let (before, after) = raise_nofile_limit().expect("limits readable");
        assert_eq!(before, low);
        if hard > low {
            assert!(
                after > before,
                "soft limit stayed at {before} below hard {hard}"
            );
        }
        let (soft_now, _) = getrlimit(Resource::RLIMIT_NOFILE).expect("getrlimit");
        assert!(after >= before);
        assert_eq!(soft_now, after);
        // either the target or the hard limit was reached, or the platform capped it (macOS maxfilesperproc)
        assert!(after >= before.min(hard));
        assert!(after >= 256);
    }
}
