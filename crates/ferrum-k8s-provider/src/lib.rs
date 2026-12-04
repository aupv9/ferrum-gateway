//! Kubernetes config provider for the data plane (v0.3 design section 10).
//!
//! `ferrum run --kubernetes-secret ns/name [--kubernetes-status ns/name]` boots from the per-Gateway
//! config Secret, keeps watching it, applies new revisions through the same preflight/install path
//! as SIGHUP and the admin API, and reports ACK/NACK records into the status ConfigMap.
//!
//! Secret key material only ever lives in the per-Gateway Secret and in a private (0700/0600)
//! directory under `FERRUM_K8S_RUN_DIR` (default `/run/ferrum`, an in-memory emptyDir). It is
//! never logged.

mod serve;
mod state;

use std::{fmt, path::PathBuf, sync::Arc, time::Duration};

use ferrum_proxy::{Extension, Extras, ProxyPlane};
use k8s_openapi::api::core::v1::Secret;
use kube::Api;

/// Re-export so callers (and tests) can build Secrets without a second dependency.
pub use ferrum_k8s_contract as contract;
pub use serve::{Initial, PodIdentity, ServeConfig, Target, Timing, make_client, serve};
pub use state::{Failure, Verdict};

/// Environment variable overriding the materialisation root (default `/run/ferrum`).
pub const ENV_RUN_DIR: &str = "FERRUM_K8S_RUN_DIR";
const DEFAULT_RUN_DIR: &str = "/run/ferrum";
const BOOT_RETRY_LIMIT: Duration = Duration::from_secs(120);

/// `namespace/name` reference parsed from `--kubernetes-secret` / `--kubernetes-status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectRef {
    pub namespace: String,
    pub name: String,
}

/// Parses `<ns>/<name>`; both parts non-empty, exactly one slash.
pub fn parse_object_ref(s: &str) -> Result<ObjectRef, ProviderError> {
    match s.split_once('/') {
        Some((ns, name)) if !ns.is_empty() && !name.is_empty() && !name.contains('/') => {
            Ok(ObjectRef {
                namespace: ns.to_string(),
                name: name.to_string(),
            })
        }
        _ => Err(ProviderError::Usage(format!(
            "expected <namespace>/<name>, got {s:?}"
        ))),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderArgs {
    pub secret: ObjectRef,
    pub status: Option<ObjectRef>,
}

#[derive(Debug)]
pub enum ProviderError {
    /// CLI misuse: exit code 2.
    Usage(String),
    /// Boot or runtime failure: exit code 1.
    Fatal(String),
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(m) | Self::Fatal(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ProviderError {}

/// Boots the data plane from the config Secret and runs until shutdown (design section 10):
/// in-cluster client, GET with retry, decode, materialise under `/run/ferrum/rev-<n>/`, validate,
/// run the proxy with the watch-loop extension. Returns the process exit code
/// (1 boot/startup failure, 2 usage error).
pub fn run(args: ProviderArgs) -> i32 {
    match run_inner(args) {
        Ok(()) => 0,
        Err(ProviderError::Usage(message)) => {
            eprintln!("ferrum: {message}");
            2
        }
        Err(ProviderError::Fatal(message)) => {
            eprintln!("ferrum: {message}");
            1
        }
    }
}

fn run_dir() -> Result<PathBuf, ProviderError> {
    let dir = std::env::var_os(ENV_RUN_DIR)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_RUN_DIR));
    std::path::absolute(&dir).map_err(|e| ProviderError::Fatal(format!("{}: {e}", dir.display())))
}

struct Booted {
    config: ferrum_model::Config,
    assets: ferrum_config::TlsAssets,
    config_path: PathBuf,
    initial: Initial,
}

fn run_inner(args: ProviderArgs) -> Result<(), ProviderError> {
    let pod = PodIdentity::from_env();
    if args.status.is_some() && pod.is_none() {
        return Err(ProviderError::Usage(
            "--kubernetes-status needs FERRUM_POD_NAME, FERRUM_POD_NAMESPACE and FERRUM_POD_UID"
                .into(),
        ));
    }
    let root = run_dir()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| ProviderError::Fatal(format!("runtime: {e}")))?;
    // SIGTERM/SIGINT must work while we still wait for the config Secret: Pingora's own signal
    // handling only starts after bootstrap, so without this a pod deleted during boot would sit
    // in the retry loop until SIGKILL.
    let booted = runtime.block_on(async {
        tokio::select! {
            booted = boot(&args, pod.as_ref(), &root) => booted,
            () = termination() => Err(ProviderError::Fatal(
                "terminated by signal while waiting for the initial configuration".to_owned(),
            )),
        }
    })?;
    // The boot client belongs to this short-lived runtime; the extension builds its own.
    drop(runtime);

    let plane = ProxyPlane::new();
    plane.set_start_revision(booted.initial.revision);
    let extension = K8sExtension {
        cfg: ServeConfig {
            secret: args.secret,
            status: args.status,
            pod,
            run_dir: root,
            timing: Timing::default(),
        },
        initial: booted.initial,
    };
    let extras = Extras {
        plane,
        reload: None,
        extensions: vec![("ferrum-k8s".to_owned(), Arc::new(extension))],
    };
    ferrum_proxy::run(booted.config, booted.assets, &booted.config_path, extras)
        .map_err(|e| ProviderError::Fatal(e.to_string()))
}

/// Resolves on SIGTERM or SIGINT; pends forever if the handlers cannot be installed.
async fn termination() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

async fn boot(
    args: &ProviderArgs,
    pod: Option<&PodIdentity>,
    root: &std::path::Path,
) -> Result<Booted, ProviderError> {
    let client = make_client().await.map_err(ProviderError::Fatal)?;
    let secrets: Api<Secret> = Api::namespaced(client.clone(), &args.secret.namespace);
    let started = std::time::Instant::now();
    let mut delay = Duration::from_secs(1);
    let secret = loop {
        match secrets.get(&args.secret.name).await {
            Ok(secret) => break secret,
            Err(error) => {
                if started.elapsed() >= BOOT_RETRY_LIMIT {
                    return Err(ProviderError::Fatal(format!(
                        "secret {}/{} unavailable after {}s: {error}",
                        args.secret.namespace,
                        args.secret.name,
                        BOOT_RETRY_LIMIT.as_secs()
                    )));
                }
                eprintln!(
                    "ferrum: waiting for secret {}/{}: {error}",
                    args.secret.namespace, args.secret.name
                );
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(10));
            }
        }
    };
    let data = state::secret_data(&secret);
    let root_owned = root.to_path_buf();
    let result = tokio::task::spawn_blocking(move || state::boot_load(&root_owned, &data))
        .await
        .map_err(|e| ProviderError::Fatal(format!("boot task: {e}")))?;
    match result {
        Ok(loaded) => Ok(Booted {
            config: loaded.config,
            assets: loaded.assets,
            config_path: loaded.config_path,
            initial: Initial {
                revision: loaded.meta.revision,
                digest: loaded.meta.digest,
                listener_hash: loaded.meta.listener_hash,
                dir: loaded.dir,
            },
        }),
        Err(failure) => {
            // No last good exists yet: report the rejection, then let CrashLoopBackOff signal it.
            if let (Some(status), Some(pod)) = (&args.status, pod) {
                let record = state::rejected_boot_record(pod, &failure);
                let writer = serve::AckWriter::new(client, status, pod);
                let _ = writer.write(&record).await;
            }
            Err(ProviderError::Fatal(format!(
                "boot configuration rejected ({}): {}",
                failure.reason, failure.message
            )))
        }
    }
}

struct K8sExtension {
    cfg: ServeConfig,
    initial: Initial,
}

impl Extension for K8sExtension {
    // Hand-expanded `#[async_trait]` signature (the provider does not depend on async-trait).
    fn run<'life0, 'async_trait>(
        &'life0 self,
        plane: ProxyPlane,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let mut shutdown = shutdown;
            let client = loop {
                match make_client().await {
                    Ok(client) => break client,
                    Err(error) => {
                        eprintln!("ferrum: kubernetes client: {error}");
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                            _ = shutdown.wait_for(|stopping| *stopping) => return,
                        }
                    }
                }
            };
            serve(
                client,
                self.cfg.clone(),
                Arc::new(plane),
                self.initial.clone(),
                shutdown,
            )
            .await;
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fr16_object_ref_parsing() {
        assert_eq!(
            parse_object_ref("ns/name").unwrap(),
            ObjectRef {
                namespace: "ns".into(),
                name: "name".into()
            }
        );
        for bad in ["", "ns", "/n", "ns/", "a/b/c"] {
            assert!(matches!(
                parse_object_ref(bad),
                Err(ProviderError::Usage(_))
            ));
        }
    }
}
