//! `ferrum admin`: inspect and change a running gateway through its admin API (design section 3).

mod args;

use std::ffi::OsStr;
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

use crate::client::{Client, Document, Revisioned};
use crate::diff;
use crate::error::{ClientError, exit};
use crate::render::{self, Kind};
use crate::transport::{DEFAULT_TIMEOUT, Target, TlsSettings, Transport};

use args::Args;

/// Largest file `-f` reads (the gateway's own limit for a configuration or a slice).
const MAX_FILE_BYTES: u64 = ferrum_config::MAX_CONFIG_BYTES as u64;
/// Largest token file.
const MAX_TOKEN_BYTES: u64 = 4096;

pub const HELP: &str = "\
Inspect and change a running Ferrum gateway through its admin API.

Usage:
  ferrum admin status
  ferrum admin get [--composed] [-o yaml|json]
  ferrum admin validate -f FILE
  ferrum admin diff -f FILE
  ferrum admin apply -f FILE [--dry-run] [--yes]
  ferrum admin rollback --to REVISION [--yes]
  ferrum admin metrics [--tenant ID]
  ferrum admin tenants
  ferrum admin tenant (status | get | audit [--limit N]) --tenant ID
  ferrum admin tenant (validate | diff | apply [--dry-run] [--yes]) -f FILE --tenant ID
  ferrum admin tenant rollback --to REVISION [--yes] --tenant ID
  ferrum admin tenant assets (list | put NAME -f FILE | delete NAME) --tenant ID

Connection (flags override environment variables; there is no default server):
  --server URL           FERRUM_ADMIN_URL         http://127.0.0.1:9901, https://host:port or unix:///path
  --token-file PATH      FERRUM_ADMIN_TOKEN_FILE  bearer token (or FERRUM_ADMIN_TOKEN with the token itself)
  --cacert PATH          FERRUM_ADMIN_CACERT      extra CA certificates to trust (https)
  --cert PATH --key PATH FERRUM_ADMIN_CERT/_KEY   client certificate for mutual TLS
  --tls-server-name NAME FERRUM_ADMIN_TLS_SERVER_NAME  name to verify instead of the URL's host
  --tenant ID            FERRUM_ADMIN_TENANT      tenant for `tenant` commands and `metrics`
  --timeout SECONDS      (default 30)

Output: -o text|yaml|json (`get` prints YAML by default), --no-color.

`diff` and `apply` compare the file with the live configuration as `GET` shows it (secrets redacted, defaults
filled in). `apply` shows the difference, asks before writing (or takes --yes), writes nothing when nothing
changed, and sends the revision it compared against: if someone else changed the configuration meanwhile, it
stops with exit code 4. `--dry-run` asks the server to validate the file instead of applying it (for a tenant,
validation spends the tenant's write budget).

Exit codes: 0 success or no difference, 1 failure, 2 usage error, 3 differences found (diff, apply --dry-run),
4 the configuration changed since it was read.";

/// Runs `ferrum admin` with the arguments after `admin`.
pub fn run(raw: &[&OsStr]) -> u8 {
    let args = match Args::parse(raw) {
        Ok(args) => args,
        Err(error) => return report(&error),
    };
    if args.words.is_empty()
        || args.words == ["help"]
        || (args.has("help") && args.words.is_empty())
    {
        println!("{HELP}");
        return exit::OK;
    }
    if args.has("help") {
        println!("{HELP}");
        return exit::OK;
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: cannot start the runtime: {error}");
            return exit::FAILURE;
        }
    };
    match runtime.block_on(dispatch(&args)) {
        Ok(code) => code,
        Err(error) => report(&error),
    }
}

fn report(error: &ClientError) -> u8 {
    eprintln!("error: {error}");
    if matches!(error, ClientError::Usage(_)) {
        eprintln!("Run `ferrum admin --help` for usage.");
    }
    error.exit_code()
}

async fn dispatch(args: &Args) -> Result<u8, ClientError> {
    let words: Vec<&str> = args.words.iter().map(String::as_str).collect();
    let out = Output::new(args)?;
    match words.as_slice() {
        ["status"] => {
            args.only("status", &[])?;
            status(&connect(args)?, &out).await
        }
        ["get"] => {
            args.only("get", &["composed"])?;
            get(&connect(args)?, &out, args.has("composed")).await
        }
        ["validate"] => {
            args.only("validate", &["file"])?;
            let (path, document) = read_file(args)?;
            validate(&connect(args)?, &out, Scope::Platform, &path, document).await
        }
        ["diff"] => {
            args.only("diff", &["file"])?;
            let (path, document) = read_file(args)?;
            diff(&connect(args)?, &out, Scope::Platform, &path, &document).await
        }
        ["apply"] => {
            args.only("apply", &["file", "dry-run", "yes"])?;
            let (path, document) = read_file(args)?;
            apply(
                &connect(args)?,
                &out,
                Scope::Platform,
                &path,
                document,
                args,
            )
            .await
        }
        ["rollback"] => {
            args.only("rollback", &["to", "yes"])?;
            rollback(
                &connect(args)?,
                &out,
                Scope::Platform,
                target_revision(args)?,
                args.has("yes"),
            )
            .await
        }
        ["metrics"] => {
            args.only("metrics", &["tenant"])?;
            let tenant = args.value("tenant");
            print!("{}", connect(args)?.metrics(tenant).await?);
            Ok(exit::OK)
        }
        ["tenants"] => {
            args.only("tenants", &[])?;
            tenants(&connect(args)?, &out).await
        }
        ["tenant", rest @ ..] => tenant(args, &out, rest).await,
        _ => Err(ClientError::Usage(format!(
            "unknown command `{}`",
            words.join(" ")
        ))),
    }
}

async fn tenant(args: &Args, out: &Output, words: &[&str]) -> Result<u8, ClientError> {
    let id = args
        .value_or_env("tenant", "FERRUM_ADMIN_TENANT")
        .ok_or_else(|| {
            ClientError::Usage("tenant commands need --tenant ID (or FERRUM_ADMIN_TENANT)".into())
        })?;
    let scope = Scope::Tenant(&id);
    match words {
        ["status"] => {
            args.only("tenant status", &["tenant"])?;
            out.data(&connect(args)?.tenant_status(&id).await?);
            Ok(exit::OK)
        }
        ["get"] => {
            args.only("tenant get", &["tenant"])?;
            let read = connect(args)?.tenant_config(&id).await?;
            out.document(Kind::Slice, &read);
            Ok(exit::OK)
        }
        ["audit"] => {
            args.only("tenant audit", &["tenant", "limit"])?;
            let limit = args
                .number("limit")?
                .map(|limit| limit.min(u64::from(u32::MAX)) as u32);
            out.data(&connect(args)?.tenant_audit(&id, limit).await?);
            Ok(exit::OK)
        }
        ["validate"] => {
            args.only("tenant validate", &["tenant", "file"])?;
            let (path, document) = read_file(args)?;
            validate(&connect(args)?, out, scope, &path, document).await
        }
        ["diff"] => {
            args.only("tenant diff", &["tenant", "file"])?;
            let (path, document) = read_file(args)?;
            diff(&connect(args)?, out, scope, &path, &document).await
        }
        ["apply"] => {
            args.only("tenant apply", &["tenant", "file", "dry-run", "yes"])?;
            let (path, document) = read_file(args)?;
            apply(&connect(args)?, out, scope, &path, document, args).await
        }
        ["rollback"] => {
            args.only("tenant rollback", &["tenant", "to", "yes"])?;
            rollback(
                &connect(args)?,
                out,
                scope,
                target_revision(args)?,
                args.has("yes"),
            )
            .await
        }
        ["assets", "list"] => {
            args.only("tenant assets list", &["tenant"])?;
            out.data(&connect(args)?.tenant_assets(&id).await?);
            Ok(exit::OK)
        }
        ["assets", "put", name] => {
            args.only("tenant assets put", &["tenant", "file"])?;
            let (_, document) = read_file(args)?;
            out.data(
                &connect(args)?
                    .put_tenant_asset(&id, name, document.bytes.to_vec())
                    .await?,
            );
            Ok(exit::OK)
        }
        ["assets", "delete", name] => {
            args.only("tenant assets delete", &["tenant", "yes"])?;
            out.data(&connect(args)?.delete_tenant_asset(&id, name).await?);
            Ok(exit::OK)
        }
        _ => Err(ClientError::Usage(format!(
            "unknown command `tenant {}`",
            words.join(" ")
        ))),
    }
}

/// Platform or tenant: which endpoints a command uses.
#[derive(Clone, Copy)]
enum Scope<'a> {
    Platform,
    Tenant(&'a str),
}

impl Scope<'_> {
    fn kind(self) -> Kind {
        match self {
            Scope::Platform => Kind::Config,
            Scope::Tenant(_) => Kind::Slice,
        }
    }

    fn label(self) -> String {
        match self {
            Scope::Platform => "configuration".to_owned(),
            Scope::Tenant(tenant) => format!("slice of tenant {tenant}"),
        }
    }
}

async fn status(client: &Client, out: &Output) -> Result<u8, ClientError> {
    let ready = client.ready().await?;
    let status = client.status().await?;
    if out.format != Format::Text {
        out.data(&serde_json::json!({ "ready": ready, "status": status }));
        return Ok(exit::OK);
    }
    let number = |key: &str| {
        status
            .get(key)
            .map(Value::to_string)
            .unwrap_or_else(|| "?".into())
    };
    println!("ready:      {}", if ready { "yes" } else { "no" });
    println!(
        "revision:   committed {}, applied {}",
        number("committedRevision"),
        number("appliedRevision")
    );
    let retained = status
        .get("retainedRevisions")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    println!(
        "rollback:   {}",
        if retained.is_empty() {
            "no earlier revision retained".to_owned()
        } else {
            retained
        }
    );
    if let Some(persistence) = status.get("persistence") {
        let text = persistence
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| persistence.to_string());
        println!("persistence: {text}");
    }
    if status.get("recoveredFromBackup").and_then(Value::as_bool) == Some(true) {
        println!("note:       the state was recovered from its backup at start");
    }
    if let Some(tenancy) = status.get("tenancy") {
        println!(
            "tenancy:    platform revision {}, {} tenant(s)",
            tenancy
                .get("platformRevision")
                .map(Value::to_string)
                .unwrap_or_else(|| "?".into()),
            tenancy
                .get("tenants")
                .and_then(Value::as_u64)
                .unwrap_or_default()
        );
    }
    Ok(exit::OK)
}

async fn get(client: &Client, out: &Output, composed: bool) -> Result<u8, ClientError> {
    let read = client.config(composed).await?;
    out.document(Kind::Config, &read);
    Ok(exit::OK)
}

async fn tenants(client: &Client, out: &Output) -> Result<u8, ClientError> {
    let list = client.tenants().await?;
    if out.format != Format::Text {
        out.data(&list);
        return Ok(exit::OK);
    }
    println!("{:<34} {:>9} {:>9}", "TENANT", "REVISION", "EXCLUDED");
    for tenant in list.as_array().into_iter().flatten() {
        println!(
            "{:<34} {:>9} {:>9}",
            tenant.get("id").and_then(Value::as_str).unwrap_or("?"),
            tenant
                .get("tenantRevision")
                .map(Value::to_string)
                .unwrap_or_default(),
            tenant
                .get("excludedCount")
                .map(Value::to_string)
                .unwrap_or_default(),
        );
    }
    Ok(exit::OK)
}

async fn validate(
    client: &Client,
    out: &Output,
    scope: Scope<'_>,
    path: &str,
    document: Document,
) -> Result<u8, ClientError> {
    render::local(scope.kind(), &document.bytes).map_err(|e| in_file(path, e))?;
    let answer = match scope {
        Scope::Platform => client.validate(&document).await?,
        Scope::Tenant(tenant) => client.tenant_validate(tenant, &document).await?,
    };
    if out.format != Format::Text {
        out.data(&answer);
    } else {
        match answer.get("digest").and_then(Value::as_str) {
            Some(digest) => println!("{path}: valid (digest {digest})"),
            None => println!("{path}: valid"),
        }
        print_excluded(&answer);
    }
    Ok(exit::OK)
}

/// The live document, the local one, and their difference.
struct Comparison {
    live: Revisioned,
    redacted: bool,
    diff: Option<String>,
}

async fn compare(
    client: &Client,
    out: &Output,
    scope: Scope<'_>,
    path: &str,
    document: &Document,
) -> Result<Comparison, ClientError> {
    let local = render::local(scope.kind(), &document.bytes).map_err(|e| in_file(path, e))?;
    let live = match scope {
        Scope::Platform => client.config(false).await?,
        Scope::Tenant(tenant) => client.tenant_config(tenant).await?,
    };
    let live_text = render::yaml(scope.kind(), live.document());
    let local_text = render::yaml(scope.kind(), &local.value);
    let diff = diff::unified(
        &format!("live {} (revision {})", scope.label(), live.revision),
        path,
        &live_text,
        &local_text,
        3,
        out.color,
    );
    Ok(Comparison {
        live,
        redacted: local.redacted,
        diff,
    })
}

async fn diff(
    client: &Client,
    out: &Output,
    scope: Scope<'_>,
    path: &str,
    document: &Document,
) -> Result<u8, ClientError> {
    let comparison = compare(client, out, scope, path, document).await?;
    if comparison.redacted {
        eprintln!(
            "note: {path} holds credentials that the server shows redacted; their values are not compared"
        );
    }
    match comparison.diff {
        Some(text) => {
            print!("{text}");
            Ok(exit::DIFFERENCES)
        }
        None => {
            eprintln!("no difference with revision {}", comparison.live.revision);
            Ok(exit::OK)
        }
    }
}

async fn apply(
    client: &Client,
    out: &Output,
    scope: Scope<'_>,
    path: &str,
    document: Document,
    args: &Args,
) -> Result<u8, ClientError> {
    let comparison = compare(client, out, scope, path, &document).await?;
    let revision = comparison.live.revision;
    match (&comparison.diff, comparison.redacted) {
        (None, false) => {
            println!("unchanged: {path} matches revision {revision}; nothing applied");
            return Ok(exit::OK);
        }
        (None, true) => eprintln!(
            "note: {path} holds credentials that the server shows redacted, so it cannot tell whether they changed; \
             the file will be applied"
        ),
        (Some(text), _) => print!("{text}"),
    }
    if args.has("dry-run") {
        let answer = match scope {
            Scope::Platform => client.validate(&document).await?,
            Scope::Tenant(tenant) => client.tenant_validate(tenant, &document).await?,
        };
        println!("dry run: the server accepts {path}; nothing applied");
        print_excluded(&answer);
        return Ok(if comparison.diff.is_some() {
            exit::DIFFERENCES
        } else {
            exit::OK
        });
    }
    if !args.has("yes") {
        let stdin = std::io::stdin();
        if path == "-" || !stdin.is_terminal() {
            return Err(ClientError::Usage(
                "apply asks for confirmation on a terminal; pass --yes to apply without asking"
                    .into(),
            ));
        }
        print!(
            "Apply {path} to the {} at revision {revision}? [y/N] ",
            scope.label()
        );
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        stdin
            .lock()
            .read_line(&mut answer)
            .map_err(|e| ClientError::Invalid(e.to_string()))?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            eprintln!("not applied");
            return Ok(exit::FAILURE);
        }
    }
    let answer = match scope {
        Scope::Platform => client.put_config(&document, revision).await?,
        Scope::Tenant(tenant) => {
            client
                .put_tenant_config(tenant, &document, revision)
                .await?
        }
    };
    if out.format != Format::Text {
        out.data(&answer);
        return Ok(exit::OK);
    }
    let field = |key: &str| answer.get(key).map(Value::to_string);
    match scope {
        Scope::Platform => match field("platformRevision") {
            Some(platform) => println!(
                "applied: platform revision {revision} -> {platform} (composed revision {})",
                field("composedRevision")
                    .or_else(|| field("revision"))
                    .unwrap_or_default()
            ),
            None => println!(
                "applied: revision {revision} -> {} (digest {})",
                field("revision").unwrap_or_default(),
                answer.get("digest").and_then(Value::as_str).unwrap_or("?")
            ),
        },
        Scope::Tenant(_) => println!(
            "applied: tenant revision {revision} -> {} (composed revision {})",
            field("tenantRevision").unwrap_or_default(),
            field("composedRevision").unwrap_or_default()
        ),
    }
    print_excluded(&answer);
    Ok(exit::OK)
}

async fn rollback(
    client: &Client,
    out: &Output,
    scope: Scope<'_>,
    target: u64,
    yes: bool,
) -> Result<u8, ClientError> {
    let current = match scope {
        Scope::Platform => {
            let status = client.status().await?;
            if let Some(retained) = status.get("retainedRevisions").and_then(Value::as_array)
                && !retained
                    .iter()
                    .any(|revision| revision.as_u64() == Some(target))
            {
                let list: Vec<String> = retained.iter().map(Value::to_string).collect();
                return Err(ClientError::Usage(format!(
                    "revision {target} is not retained; rollback targets: {}",
                    if list.is_empty() {
                        "none".to_owned()
                    } else {
                        list.join(", ")
                    }
                )));
            }
            // In tenancy mode `If-Match` carries the platform revision, while the target is a composed revision.
            status
                .pointer("/tenancy/platformRevision")
                .or_else(|| status.get("committedRevision"))
                .and_then(Value::as_u64)
                .ok_or_else(|| ClientError::Invalid("the status has no current revision".into()))?
        }
        Scope::Tenant(tenant) => client
            .tenant_status(tenant)
            .await?
            .get("tenantRevision")
            .and_then(Value::as_u64)
            .ok_or_else(|| ClientError::Invalid("the tenant status has no revision".into()))?,
    };
    if !yes {
        let stdin = std::io::stdin();
        if !stdin.is_terminal() {
            return Err(ClientError::Usage(
                "rollback asks for confirmation on a terminal; pass --yes to roll back without asking".into(),
            ));
        }
        print!(
            "Roll the {} back to revision {target} (current {current})? [y/N] ",
            scope.label()
        );
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        stdin
            .lock()
            .read_line(&mut answer)
            .map_err(|e| ClientError::Invalid(e.to_string()))?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            eprintln!("not rolled back");
            return Ok(exit::FAILURE);
        }
    }
    let answer = match scope {
        Scope::Platform => client.rollback(target, current).await?,
        Scope::Tenant(tenant) => client.tenant_rollback(tenant, target, current).await?,
    };
    if out.format != Format::Text {
        out.data(&answer);
    } else {
        let new = answer
            .get("platformRevision")
            .or_else(|| answer.get("tenantRevision"))
            .or_else(|| answer.get("revision"))
            .map(Value::to_string)
            .unwrap_or_default();
        println!("rolled back: content of revision {target} is now revision {new}");
        print_excluded(&answer);
    }
    Ok(exit::OK)
}

fn print_excluded(answer: &Value) {
    let Some(excluded) = answer.get("excluded").and_then(Value::as_array) else {
        return;
    };
    if excluded.is_empty() {
        return;
    }
    eprintln!(
        "warning: {} tenant object(s) excluded from the composed configuration:",
        excluded.len()
    );
    for item in excluded {
        let text = |key: &str| {
            item.get(key)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned()
        };
        eprintln!(
            "  - {}/{} {}: {}",
            text("tenant"),
            text("id"),
            text("kind"),
            text("message")
        );
    }
}

fn in_file(path: &str, error: ClientError) -> ClientError {
    match error {
        ClientError::Invalid(message) => ClientError::Invalid(format!("{path}: {message}")),
        other => other,
    }
}

fn target_revision(args: &Args) -> Result<u64, ClientError> {
    args.number("to")?
        .ok_or_else(|| ClientError::Usage("rollback needs --to REVISION".into()))
}

/// Reads `-f FILE` (`-` for standard input), at most [`MAX_FILE_BYTES`].
fn read_file(args: &Args) -> Result<(String, Document), ClientError> {
    let path = args
        .value("file")
        .ok_or_else(|| ClientError::Usage("this command needs -f FILE".into()))?;
    let mut bytes = Vec::new();
    let result = if path == "-" {
        std::io::stdin()
            .take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
    } else {
        std::fs::File::open(path)
            .and_then(|file| file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes))
    };
    result.map_err(|e| ClientError::Invalid(format!("{path}: {e}")))?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(ClientError::Invalid(format!(
            "{path}: larger than {MAX_FILE_BYTES} bytes"
        )));
    }
    Ok((path.to_owned(), Document::from_file(Path::new(path), bytes)))
}

/// Builds the client from flags and environment variables.
fn connect(args: &Args) -> Result<Client, ClientError> {
    let server = args.value_or_env("server", "FERRUM_ADMIN_URL").ok_or_else(|| {
        ClientError::Usage("no admin server: pass --server URL or set FERRUM_ADMIN_URL (e.g. http://127.0.0.1:9901)".into())
    })?;
    let target = Target::parse(&server)?;
    let path = |flag: &str, variable: &str| args.value_or_env(flag, variable).map(PathBuf::from);
    let tls = TlsSettings {
        ca_file: path("cacert", "FERRUM_ADMIN_CACERT"),
        cert_file: path("cert", "FERRUM_ADMIN_CERT"),
        key_file: path("key", "FERRUM_ADMIN_KEY"),
        server_name: args.value_or_env("tls-server-name", "FERRUM_ADMIN_TLS_SERVER_NAME"),
    };
    let timeout = match args.number("timeout")? {
        Some(0) => {
            return Err(ClientError::Usage(
                "--timeout must be at least 1 second".into(),
            ));
        }
        Some(seconds) => Duration::from_secs(seconds),
        None => DEFAULT_TIMEOUT,
    };
    let transport = Transport::new(target, &tls, timeout)?;
    Client::new(transport, token(args)?)
}

/// The bearer token: `--token-file`, `FERRUM_ADMIN_TOKEN_FILE`, then `FERRUM_ADMIN_TOKEN`.
fn token(args: &Args) -> Result<Option<String>, ClientError> {
    if let Some(path) = args.value_or_env("token-file", "FERRUM_ADMIN_TOKEN_FILE") {
        let mut text = String::new();
        let file = std::fs::File::open(&path)
            .map_err(|e| ClientError::Invalid(format!("token file {path}: {e}")))?;
        warn_if_shared(&file, &path);
        file.take(MAX_TOKEN_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|e| ClientError::Invalid(format!("token file {path}: {e}")))?;
        if text.len() as u64 > MAX_TOKEN_BYTES {
            return Err(ClientError::Invalid(format!(
                "token file {path}: larger than {MAX_TOKEN_BYTES} bytes"
            )));
        }
        let token = text.trim().to_owned();
        if token.is_empty() {
            return Err(ClientError::Invalid(format!("token file {path} is empty")));
        }
        return Ok(Some(token));
    }
    Ok(std::env::var("FERRUM_ADMIN_TOKEN")
        .ok()
        .map(|token| token.trim().to_owned())
        .filter(|t| !t.is_empty()))
}

#[cfg(unix)]
fn warn_if_shared(file: &std::fs::File, path: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(metadata) = file.metadata()
        && metadata.permissions().mode() & 0o077 != 0
    {
        eprintln!("warning: token file {path} is readable by other users; chmod 600 it");
    }
}

#[cfg(not(unix))]
fn warn_if_shared(_: &std::fs::File, _: &str) {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Text,
    Yaml,
    Json,
}

struct Output {
    format: Format,
    color: bool,
}

impl Output {
    fn new(args: &Args) -> Result<Output, ClientError> {
        let format = match args.value("output") {
            None | Some("text") => Format::Text,
            Some("yaml") => Format::Yaml,
            Some("json") => Format::Json,
            Some(other) => {
                return Err(ClientError::Usage(format!(
                    "-o {other:?}: expected text, yaml or json"
                )));
            }
        };
        let color = !args.has("no-color")
            && std::env::var_os("NO_COLOR").is_none()
            && std::io::stdout().is_terminal();
        Ok(Output { format, color })
    }

    /// Prints an API answer: YAML for people, JSON on request.
    fn data(&self, value: &Value) {
        match self.format {
            Format::Json => print!("{}", render::to_json(value)),
            Format::Text | Format::Yaml => print!("{}", render::to_yaml(value)),
        }
    }

    /// Prints a configuration or slice in canonical form, and its revision on standard error.
    fn document(&self, kind: Kind, read: &Revisioned) {
        eprintln!("revision {}", read.revision);
        match self.format {
            Format::Json => print!("{}", render::to_json(read.document())),
            Format::Text | Format::Yaml => print!("{}", render::yaml(kind, read.document())),
        }
    }
}
